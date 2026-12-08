## Offline exec round trip: handshake, publickey auth, channel exec.
##
## No sockets, no powpow loop — two `SshSession` state machines pumped
## against each other, with `AuthServer`/`AuthClient` and `ChannelMux`
## on top. Compile with `clue build examples/exec_loopback.nim`.

import nssh/session
import nssh/auth
import nssh/channel
import nssh/hostkeys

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

let hostKey = generateEdKey()
let userKey = generateEdKey()
var cli = initClient(autoTrust = true)
var srv = initServer(hostKey)
cli.startHandshake()
srv.startHandshake()
pump(cli, srv)
doAssert cli.stage == stOpen and srv.stage == stOpen

var ca = initAuthClient("example", cli.sessionId, userKey)
var sa = initAuthServer(srv.sessionId,
  checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true)
var cm = initMux(false)
var sm = initMux(true)
ca.authStart()
pumpUpper(cli, srv, ca, sa, cm, sm)
doAssert ca.done and sa.done
echo "authenticated as ", sa.user

let chId = cm.openSessionChannel()
var srvChId: uint32 = high(uint32)
var gotCmd = ""
pumpUpper(cli, srv, ca, sa, cm, sm,
  onSrvChan = proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevOpened:
      srvChId = ev.localId)
cm.requestExec(chId, "echo hi")
pumpUpper(cli, srv, ca, sa, cm, sm,
  onSrvChan = proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevExec:
      gotCmd = ev.text)
doAssert gotCmd == "echo hi"
echo "server ran: ", gotCmd

# Server answers with data + status; client collects the reply.
var cliData: seq[byte] = @[]
var cliStatus = -1
discard sm.sendData(srvChId, @[byte('h'), byte('i'), byte('\n')])
sm.sendExitStatus(srvChId, 0)
sm.sendEof(srvChId)
sm.sendClose(srvChId)
pumpUpper(cli, srv, ca, sa, cm, sm,
  onCliChan = proc(ev: ChanEvent) {.closure.} =
    case ev.kind
    of cevData: cliData.add(ev.data)
    of cevExitStatus: cliStatus = int(ev.status)
    else: discard)
doAssert cliStatus == 0
echo "client got status ", cliStatus, " and ", cliData.len, " bytes"
