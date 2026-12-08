## Offline SFTP round trip: handshake, publickey auth, subsystem sftp,
## then a file write + read through the encrypted channel.
##
## No sockets, no powpow loop — two `SshSession` state machines pumped
## against each other, with `AuthClient`/`AuthServer`, `ChannelMux` and
## `SftpServer` on top. Compile with `clue build examples/sftp_loopback.nim`.

import std/os

import nssh/session
import nssh/auth
import nssh/channel
import nssh/sftp
import nssh/hostkeys
import nssh/codec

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

proc sftpPkt(typ: byte, id: uint32,
    body: proc(w: var Writer) {.closure.} = nil): seq[byte] =
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(typ)
  if typ != SshFxpInit:
    w.writeUint32(id)
  if body != nil:
    body(w)
  w.patchUint32At(at, uint32(w.len() - 4))
  result = w.toBytes()

proc takePacket(buf: var seq[byte]): seq[byte] =
  ## Pop one complete SFTP packet from a stream buffer.
  doAssert buf.len >= 4
  let n = (int(buf[0]) shl 24) or (int(buf[1]) shl 16) or
    (int(buf[2]) shl 8) or int(buf[3])
  doAssert buf.len >= 4 + n
  result = buf[0 ..< 4 + n]
  buf = buf[4 + n ..^ 1]

proc statusOf(p: seq[byte]): uint32 =
  var r = initReader(p)
  discard r.readUint32()
  doAssert r.readByte() == SshFxpStatus
  discard r.readUint32()
  result = r.readUint32()

let root = getTempDir() / "nssh-sftp-loopback"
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

# Open a session channel and request the sftp subsystem.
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
# Drain the SUCCESS reply to the client.
pumpUpper(cli, srv, ca, sa, cm, sm)
echo "subsystem sftp accepted"

# Server-side SFTP session serving the temp root.
var sfx = initSftpServer(newOsBackend(root))

var cliBuf: seq[byte] = @[]
proc roundTrip(req: seq[byte]): seq[byte] =
  ## Send one client request, return the complete response packet.
  discard cm.sendData(chId, req)
  for _ in 0 ..< 30:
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
        return takePacket(cliBuf)
  doAssert false, "no SFTP response"

# INIT -> VERSION
var w0 = initWriter()
let a0 = w0.reserve(4)
w0.writeByte(SshFxpInit)
w0.writeUint32(3)
w0.patchUint32At(a0, uint32(w0.len() - 4))
let ver = roundTrip(w0.toBytes())
var rv = initReader(ver)
discard rv.readUint32()
doAssert rv.readByte() == SshFxpVersion
doAssert rv.readUint32() == 3
echo "sftp version 3 negotiated"

# OPEN for write+creat, WRITE, CLOSE
let openW = roundTrip(sftpPkt(SshFxpOpen, 1,
  proc(w: var Writer) {.closure.} =
    w.writeString("/hello.txt")
    w.writeUint32(OpenWrite or OpenCreat or OpenTrunc)
    w.writeUint32(0)))
var ro = initReader(openW)
discard ro.readUint32()
doAssert ro.readByte() == SshFxpHandle
discard ro.readUint32()
let wh = ro.readStringStr()
let wr = roundTrip(sftpPkt(SshFxpWrite, 2,
  proc(w: var Writer) {.closure.} =
    w.writeString(wh)
    w.writeUint64(0)
    w.writeString("hi via sftp")))
doAssert statusOf(wr) == FxOk
let cl = roundTrip(sftpPkt(SshFxpClose, 3,
  proc(w: var Writer) {.closure.} = w.writeString(wh)))
doAssert statusOf(cl) == FxOk

# OPEN for read, READ back
let openR = roundTrip(sftpPkt(SshFxpOpen, 4,
  proc(w: var Writer) {.closure.} =
    w.writeString("/hello.txt")
    w.writeUint32(OpenRead)
    w.writeUint32(0)))
var rr = initReader(openR)
discard rr.readUint32()
doAssert rr.readByte() == SshFxpHandle
discard rr.readUint32()
let rh = rr.readStringStr()
let data = roundTrip(sftpPkt(SshFxpRead, 5,
  proc(w: var Writer) {.closure.} =
    w.writeString(rh)
    w.writeUint64(0)
    w.writeUint32(64)))
var rd = initReader(data)
discard rd.readUint32()
doAssert rd.readByte() == SshFxpData
discard rd.readUint32()
doAssert rd.readStringStr() == "hi via sftp"
echo "file round trip ok"

removeDir(root)
