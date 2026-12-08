## Streaming SFTP upload: `StreamUploader` pipelines WRITEs without
## waiting for each STATUS, with backpressure from `mux.pendingBytes`.
##
## Offline loopback (no sockets). The same pattern drives live
## connections: on `IoStream.onData` call `u.push(data)` and `pause()`
## when `u.needsPause()`; on `cevWindowAdjust` resume; drain STATUS
## replies with `u.drainAcks()` whenever channel DATA arrives.
## Compile with `clue build examples/sftp_stream.nim`.

import std/os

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

let root = getTempDir() / "nssh-sftp-stream"
createDir(root)

let hostKey = generateEdKey()
let userKey = generateEdKey()
var cliSess = initClient(autoTrust = true)
var srvSess = initServer(hostKey)
cliSess.startHandshake()
srvSess.startHandshake()
pump(cliSess, srvSess)

var ca = initAuthClient("u", cliSess.sessionId, userKey)
var sa = initAuthServer(srvSess.sessionId,
  checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true)
var cm = initMux(false)
var sm = initMux(true)
ca.authStart()
pumpUpper(cliSess, srvSess, ca, sa, cm, sm)

let chId = cm.openSessionChannel()
var srvChId: uint32 = high(uint32)
pumpUpper(cliSess, srvSess, ca, sa, cm, sm,
  onSrvChan = proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevOpened:
      srvChId = ev.localId)
cm.requestSubsystem(chId, "sftp")
pumpUpper(cliSess, srvSess, ca, sa, cm, sm,
  onSrvChan = proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevSubsystem and ev.text == "sftp":
      sm.replyChannelRequest(ev.localId, true))
pumpUpper(cliSess, srvSess, ca, sa, cm, sm)

var sfx = initSftpServer(newOsBackend(root))
var scli = initSftpClient()
scli.outbox.add(clientInitPacket(3))

proc pumpSftp() =
  ## Move every queued SFTP request/response through the channel.
  for req in scli.takeSftpOutbox():
    discard cm.sendData(chId, req)
  for _ in 0 ..< 60:
    var moved = false
    for pkt in cliSess.takeOutbox():
      moved = true
      for ev in srvSess.receiveBytes(pkt):
        if ev.kind == evPacket and ev.payload[0] >= 80:
          for ce in sm.feed(ev.payload, ev.seqno):
            if ce.kind == cevData:
              sfx.sftpFeed(ce.data)
              for resp in sfx.takeSftpOutbox():
                discard sm.sendData(srvChId, resp)
    for p in sm.takeOutbox():
      srvSess.sendPayload(p)
      moved = true
    for pkt in srvSess.takeOutbox():
      moved = true
      for ev in cliSess.receiveBytes(pkt):
        if ev.kind == evPacket and ev.payload[0] >= 80:
          for ce in cm.feed(ev.payload, ev.seqno):
            if ce.kind == cevData:
              scli.sftpFeed(ce.data)
            elif ce.kind == cevWindowAdjust:
              discard # live apps resume their IoStream here
    for p in cm.takeOutbox():
      cliSess.sendPayload(p)
      moved = true
    if not moved:
      break

pumpSftp()
discard scli.takeResponses()

# OPEN the remote file, then stream 1 MB in 32 KB pushes.
let oid = scli.openFile("/big.bin", OpenWrite or OpenCreat or OpenTrunc)
pumpSftp()
var rsps = scli.takeResponses()
doAssert rsps.len == 1 and rsps[0].kind == rspHandle
let handle = rsps[0].handle

var uploader = initStreamUploader(addr scli, addr cm, chId, handle)
var chunk = newSeq[byte](32 * 1024)
for i in 0 ..< chunk.len:
  chunk[i] = byte(i and 0xFF)
for _ in 0 ..< 32: # 32 * 32 KB = 1 MB
  uploader.push(chunk)
  if uploader.needsPause():
    pumpSftp() # drain the peer window, like cevWindowAdjust would
    uploader.drainAcks()
pumpSftp()
uploader.drainAcks()
doAssert uploader.outstanding == 0
echo "streamed 1 MB in ", 32, " pipelined WRITEs"

let cid = scli.close(handle)
pumpSftp()
discard scli.takeResponses()
doAssert getFileSize(root / "big.bin") == 1024 * 1024
removeDir(root)
echo "stream ok"
