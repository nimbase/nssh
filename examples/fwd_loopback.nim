## TCP forwarding loopback: handshake, auth, then a direct-tcpip channel
## (`ssh -L` shape) bridged to a real echo server through ForwardBridge.
##
## No SSH sockets: two `SshSession` state machines pumped against each
## other; only the echo target and the forward dial use a powpow Loop.
## Compile with `clue build examples/fwd_loopback.nim`.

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

# Echo target on its own loop (dialing needs one too).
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

var ca = initAuthClient("fwd-user", cli.sessionId, userKey)
var sa = initAuthServer(srv.sessionId,
  checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true)
var cm = initMux(false)
var sm = initMux(true)
ca.authStart()
pumpUpper(cli, srv, ca, sa, cm, sm)
doAssert ca.done and sa.done
echo "authenticated as ", sa.user

var bridges: seq[ForwardBridge] = @[]
proc pumpFwd(onCliChan: proc(ev: ChanEvent) {.closure.} = nil) =
  fwdLoop.poll(10)
  pumpUpper(cli, srv, ca, sa, cm, sm,
    onSrvChan = proc(ev: ChanEvent) {.closure.} =
      case ev.kind
      of cevDirectTcpip:
        proc flushIt() =
          for p in sm.takeOutbox():
            srv.sendPayload(p)
        proc keepBridge(b: ForwardBridge) =
          bridges.add(b)
        serveDirectTcpip(fwdLoop, addr sm, ev,
          proc(h: string, p: int): bool = true, flushIt, keepBridge)
      of cevData:
        for b in bridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelData(ev.data)
      of cevEof:
        for b in bridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelEof()
      of cevClose:
        for b in bridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelClose()
      else:
        discard,
    onCliChan = onCliChan)

let dialId = cm.openDirectTcpipChannel("127.0.0.1", echoPort)
var opened = false
for _ in 0 ..< 200:
  pumpFwd(proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevOpened:
      opened = true)
  if opened and bridges.len == 1:
    break
doAssert opened and bridges.len == 1
echo "forward channel open"

discard cm.sendData(dialId, @[byte('h'), byte('i')])
var echoed: seq[byte] = @[]
for _ in 0 ..< 200:
  pumpFwd(proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevData:
      echoed.add(ev.data))
  if echoed == @[byte('h'), byte('i')]:
    break
doAssert echoed == @[byte('h'), byte('i')]
echo "echo ok"

# Peer half-close: the echo target sees EOF, closes, and we get EOF+CLOSE.
cm.sendEof(dialId)
var sawEof = false
var sawClose = false
for _ in 0 ..< 200:
  pumpFwd(proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevEof:
      sawEof = true
    if ev.kind == cevClose:
      sawClose = true)
  if sawEof and sawClose:
    break
doAssert sawEof and sawClose
echo "teardown ok"

echoSrv.close()
fwdLoop.close()
echo "forward loopback ok"
