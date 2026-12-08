## SFTP client loopback: handshake, auth, subsystem, then a file
## upload + download through `SftpClient` (no manual packet builders).
##
## No sockets: two `SshSession` state machines pumped against each other,
## `AuthClient`/`AuthServer`, `ChannelMux` and `SftpServer` on top.
## Compile with `clue build examples/sftp_client_loopback.nim`.

import std/os
import std/tables

import nssh/session
import nssh/auth
import nssh/channel
import nssh/sftp
import nssh/sftp_client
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

let root = getTempDir() / "nssh-sftp-client-loopback"
createDir(root)

let hostKey = generateEdKey()
let userKey = generateEdKey()
var cli = initClient(autoTrust = true)
var srv = initServer(hostKey)
cli.startHandshake()
srv.startHandshake()
pump(cli, srv)
doAssert cli.stage == stOpen and srv.stage == stOpen

var ca = initAuthClient("sftp-user", cli.sessionId, userKey)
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
pumpUpper(cli, srv, ca, sa, cm, sm,
  onSrvChan = proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevOpened:
      srvChId = ev.localId)
cm.requestSubsystem(chId, "sftp")
var gotSub = false
pumpUpper(cli, srv, ca, sa, cm, sm,
  onSrvChan = proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevSubsystem and ev.text == "sftp":
      gotSub = true
      sm.replyChannelRequest(ev.localId, true))
doAssert gotSub
pumpUpper(cli, srv, ca, sa, cm, sm)
echo "subsystem sftp accepted"

var sfx = initSftpServer(newOsBackend(root))
var scli = initSftpClient()
var cliBuf: seq[byte] = @[]

proc transact(req: seq[byte]): seq[byte] =
  ## Round-trip one framed SFTP request through the encrypted channel.
  discard cm.sendData(chId, req)
  for _ in 0 ..< 60:
    pumpUpper(cli, srv, ca, sa, cm, sm,
      onSrvChan = proc(ev: ChanEvent) {.closure.} =
        if ev.kind == cevData:
          sfx.sftpFeed(ev.data)
          for resp in sfx.takeSftpOutbox():
            discard sm.sendData(srvChId, resp),
      onCliChan = proc(ev: ChanEvent) {.closure.} =
        if ev.kind == cevData:
          cliBuf.add(ev.data))
    if cliBuf.len >= 4:
      let n = (int(cliBuf[0]) shl 24) or (int(cliBuf[1]) shl 16) or
        (int(cliBuf[2]) shl 8) or int(cliBuf[3])
      if cliBuf.len >= 4 + n:
        result = cliBuf[0 ..< 4 + n]
        cliBuf = cliBuf[4 + n ..^ 1]
        return
  doAssert false, "no SFTP response"

# INIT via the client.
scli.outbox.add(clientInitPacket(3))
let verRaw = transact(scli.takeSftpOutbox()[0])
scli.sftpFeed(verRaw)
discard scli.takeResponses()
echo "sftp version ", scli.serverVersion, " (",
  scli.extensions.len, " extensions)"

# Write + read through the client builders (no manual framing).
let src = root / "src.txt"
writeFile(src, "hi via sftp-client\n")
scli.uploadFile(src, "/hello.txt", transact)
echo "upload ok"
let dst = root / "dst.txt"
scli.downloadFile("/hello.txt", dst, transact)
doAssert readFile(dst) == "hi via sftp-client\n"
echo "download ok"

# Extensions through the client.
let vId = scli.statvfs("/")
var sresp = scli.transactWith(vId, transact)
doAssert sresp.kind == rspExtended
echo "statvfs namemax=", sresp.readStatvfsReply().namemax
let lId = scli.limits()
sresp = scli.transactWith(lId, transact)
doAssert sresp.kind == rspExtended
echo "limits maxWrite=", sresp.readLimitsReply().maxWriteLen

removeDir(root)
echo "client loopback ok"
