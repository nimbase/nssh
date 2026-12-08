## TCP remote-forwarding loopback: handshake, auth, `tcpip-forward`,
## an originator dials the requested port, and the forwarded-tcpip
## channel bridges to a real echo target (`ssh -R` shape, roles played
## by both ends in-process).
##
## No SSH sockets: two `SshSession` state machines pumped against each
## other; only the echo target, the forward listener and the originator
## use a powpow Loop.
## Compile with `clue build examples/fwd_rloopback.nim`.

import std/net
import std/os
import std/tables

import powpow

import nssh/session
import nssh/auth
import nssh/channel
import nssh/forward
import nssh/hostkeys

proc freePort(): int =
  var s = newSocket()
  s.setSockOpt(OptReuseAddr, true)
  s.bindAddr(Port(0), "127.0.0.1")
  let (_, port) = s.getLocalAddr()
  s.close()
  result = port.int

proc pump(cli, srv: var SshSession) =
  for _ in 0 ..< 20:
    var moved = false
    for pkt in cli.takeOutbox():
      moved = true
      discard srv.receiveBytes(pkt)
    for pkt in srv.takeOutbox():
      moved = true
      discard cli.receiveBytes(pkt)
    if not moved:
      break

proc pumpUpper(cli, srv: var SshSession, ca: var AuthClient,
               sa: var AuthServer, cm, sm: var ChannelMux,
               onSrvChan: proc(ev: ChanEvent) {.closure.} = nil,
               onCliChan: proc(ev: ChanEvent) {.closure.} = nil) =
  for _ in 0 ..< 30:
    var moved = false
    for pkt in cli.takeOutbox():
      moved = true
      for ev in srv.receiveBytes(pkt):
        if ev.kind == evPacket:
          if ev.payload[0] < 80:
            discard sa.authFeed(ev.payload, ev.seqno)
          else:
            for ce in sm.feed(ev.payload, ev.seqno):
              if onSrvChan != nil:
                onSrvChan(ce)
    for p in sa.takeOutbox():
      srv.sendPayload(p)
      moved = true
    for p in sm.takeOutbox():
      srv.sendPayload(p)
      moved = true
    for pkt in srv.takeOutbox():
      moved = true
      for ev in cli.receiveBytes(pkt):
        if ev.kind == evPacket:
          if ev.payload[0] < 80:
            discard ca.authFeed(ev.payload, ev.seqno)
          else:
            for ce in cm.feed(ev.payload, ev.seqno):
              if onCliChan != nil:
                onCliChan(ce)
    for p in ca.takeOutbox():
      cli.sendPayload(p)
      moved = true
    for p in cm.takeOutbox():
      cli.sendPayload(p)
      moved = true
    if not moved:
      break

var fwdLoop = newLoop()
let echoPort = freePort()
let echoSrv = newTcpServer(fwdLoop,
  onData = proc(conn: Connection, data: openArray[byte]) =
    discard conn.send(data))
echoSrv.listen("127.0.0.1", echoPort)

let hostKey = generateEdKey()
let userKey = generateEdKey()
var cli = initClient(autoTrust = true)
var srv = initServer(hostKey)
cli.startHandshake()
srv.startHandshake()
pump(cli, srv)
doAssert cli.stage == stOpen and srv.stage == stOpen

var ca = initAuthClient("rfwd-user", cli.sessionId, userKey)
var sa = initAuthServer(srv.sessionId,
  checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true)
var cm = initMux(false)
var sm = initMux(true)
ca.authStart()
pumpUpper(cli, srv, ca, sa, cm, sm)
doAssert ca.done and sa.done
echo "authenticated as ", sa.user

var listeners: seq[ForwardListener] = @[]
var cliBridges: seq[ForwardBridge] = @[]

proc pumpFwd() =
  fwdLoop.poll(10)
  pumpUpper(cli, srv, ca, sa, cm, sm,
    onSrvChan = proc(ev: ChanEvent) {.closure.} =
      case ev.kind
      of cevTcpipForward:
        proc fl() =
          for p in sm.takeOutbox():
            srv.sendPayload(p)
        let l = serveTcpipForward(fwdLoop, addr sm, ev,
          proc(h: string, p: int): bool = h == "127.0.0.1",
          fl, proc(b: ForwardBridge) = discard)
        if l != nil:
          listeners.add(l)
      of cevCancelTcpipForward:
        for l in listeners:
          if l.host == ev.fwdHost and
              (l.port == int(ev.fwdPort) or l.bound == int(ev.fwdPort)):
            l.closeListener()
            if ev.wantReply:
              sm.answerCancelTcpipForward(true)
      of cevOpened, cevOpenFailure, cevData, cevEof, cevClose:
        for l in listeners:
          if l.routeChannel(ev):
            break
      else:
        discard,
    onCliChan = proc(ev: ChanEvent) {.closure.} =
      case ev.kind
      of cevForwardedTcpip:
        proc fl() =
          for p in cm.takeOutbox():
            cli.sendPayload(p)
        serveForwardedTcpip(fwdLoop, addr cm, ev, "127.0.0.1", echoPort,
          fl, proc(b: ForwardBridge) = cliBridges.add(b))
      of cevData:
        for b in cliBridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelData(ev.data)
            break
      of cevEof:
        for b in cliBridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelEof()
            break
      of cevClose:
        for b in cliBridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelClose()
            break
      else:
        discard)

# Client requests the remote forward (port 0: server allocates).
cm.requestTcpipForward("127.0.0.1", 0)
var bound = 0
for _ in 0 ..< 200:
  pumpFwd()
  # scan happens inside pumpFwd closures; poll bound here instead:
  if listeners.len == 1:
    bound = listeners[0].bound
    break
doAssert bound != 0
echo "remote forward listening on ", bound

# Originator dials the forwarded port and sends immediately.
let want = @[byte('v'), byte('i'), byte('a'), byte('-'), byte('r')]
var back: seq[byte] = @[]
var origDone = false
fwdLoop.connect("127.0.0.1", bound,
  onConnect = proc(c: Connection) =
    discard c.send(want),
  onData = proc(c: Connection, d: openArray[byte]) =
    let off = back.len
    back.setLen(off + d.len)
    copyMem(addr back[off], unsafeAddr d[0], d.len)
    if back == want:
      origDone = true
      c.close(),
  onError = proc(e: string) =
    doAssert false, "originator must connect: " & e)
for _ in 0 ..< 400:
  pumpFwd()
  if origDone:
    break
doAssert back == want
echo "echo ok"

# Cancel: the listener stops accepting.
cm.requestCancelTcpipForward("127.0.0.1", bound)
var cancelOk = false
for _ in 0 ..< 200:
  pumpFwd()
  if listeners.len == 1 and listeners[0].closed:
    cancelOk = true
    break
doAssert cancelOk
echo "cancel ok"

echoSrv.close()
fwdLoop.close()
echo "remote forward loopback ok"
