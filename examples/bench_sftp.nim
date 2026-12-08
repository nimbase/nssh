## SFTP bulk-transfer bench: 32 MB upload + 32 MB download through the
## encrypted loopback, measuring wall time and peak RSS.
##
## The point is memory behavior, not absolute speed: the client streams
## from disk in 32 KB chunks, the server writes straight to disk, and
## the download is verified incrementally, so peak RSS should stay far
## below the transferred size. Build with -d:release for real numbers:
##   clue build --release examples/bench_sftp.nim  (or nim c -d:release ...)

import std/os
import std/monotimes
import std/times

import nssh/session
import nssh/auth
import nssh/channel
import nssh/sftp
import nssh/hostkeys
import nssh/codec

when defined(posix):
  import std/posix

const
  TotalBytes = 32 * 1024 * 1024
  WriteChunk = 32 * 1024
  ReadChunk = 256 * 1024

proc peakRssMb(): float =
  when defined(posix):
    var u: Rusage
    if getrusage(RUSAGE_SELF, addr u) == 0:
      # macOS reports bytes, Linux kilobytes.
      when defined(macosx):
        return float(u.ru_maxrss) / (1024 * 1024)
      else:
        return float(u.ru_maxrss) / 1024
  return -1.0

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

let root = getTempDir() / "nssh-sftp-bench"
createDir(root)
# Deterministic 32 MB source (never held in memory during transfer).
let srcPath = root / "src.bin"
block:
  var f = open(srcPath, fmWrite)
  var blk = newSeq[byte](65536)
  for i in 0 ..< blk.len:
    blk[i] = byte(i and 0xFF)
  var left = TotalBytes
  while left > 0:
    let n = min(left, blk.len)
    discard f.writeBytes(blk, 0, n)
    left -= n
  f.close()

let hostKey = generateEdKey()
let userKey = generateEdKey()
var cli = initClient(autoTrust = true)
var srv = initServer(hostKey)
cli.startHandshake()
srv.startHandshake()
pump(cli, srv)
doAssert cli.stage == stOpen and srv.stage == stOpen

var ca = initAuthClient("bench", cli.sessionId, userKey)
var sa = initAuthServer(srv.sessionId,
  checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true)
var cm = initMux(false)
var sm = initMux(true)
ca.authStart()
pumpUpper(cli, srv, ca, sa, cm, sm)
doAssert ca.done and sa.done

let chId = cm.openSessionChannel()
var srvChId: uint32 = high(uint32)
pumpUpper(cli, srv, ca, sa, cm, sm,
  onSrvChan = proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevOpened:
      srvChId = ev.localId)
cm.requestSubsystem(chId, "sftp")
pumpUpper(cli, srv, ca, sa, cm, sm,
  onSrvChan = proc(ev: ChanEvent) {.closure.} =
    if ev.kind == cevSubsystem and ev.text == "sftp":
      sm.replyChannelRequest(ev.localId, true))
pumpUpper(cli, srv, ca, sa, cm, sm)

var sfx = initSftpServer(newOsBackend(root))
var cliBuf: seq[byte] = @[]
proc roundTrip(req: seq[byte]): seq[byte] =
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
        return takePacket(cliBuf)
  doAssert false, "no SFTP response"

var w0 = initWriter()
let a0 = w0.reserve(4)
w0.writeByte(SshFxpInit)
w0.writeUint32(3)
w0.patchUint32At(a0, uint32(w0.len() - 4))
discard roundTrip(w0.toBytes())

# OPEN remote file for write.
let openW = roundTrip(sftpPkt(SshFxpOpen, 1,
  proc(w: var Writer) {.closure.} =
    w.writeString("/up.bin")
    w.writeUint32(OpenWrite or OpenCreat or OpenTrunc)
    w.writeUint32(0)))
var ro = initReader(openW)
discard ro.readUint32()
doAssert ro.readByte() == SshFxpHandle
discard ro.readUint32()
let wh = ro.readStringStr()

# UPLOAD: stream the source file in 32 KB WRITEs, never whole in RAM.
var id = 2'u32
var src = open(srcPath, fmRead)
var wchunk = newSeq[byte](WriteChunk)
var off = 0
var t0 = getMonoTime()
while true:
  let n = src.readBytes(wchunk, 0, WriteChunk)
  if n == 0:
    break
  let wr = roundTrip(sftpPkt(SshFxpWrite, id,
    proc(w: var Writer) {.closure.} =
      w.writeString(wh)
      w.writeUint64(uint64(off))
      w.writeString(wchunk.toOpenArray(0, n - 1))))
  doAssert statusOf(wr) == FxOk
  off += n
  inc id
src.close()
let upSecs = (getMonoTime() - t0).inMilliseconds.float / 1000
doAssert statusOf(roundTrip(sftpPkt(SshFxpClose, id,
  proc(w: var Writer) {.closure.} = w.writeString(wh)))) == FxOk
inc id
echo "upload: ", TotalBytes div (1024 * 1024), " MB in ", upSecs,
  " s (", float(TotalBytes) / upSecs / (1024 * 1024), " MB/s), peak RSS ",
  peakRssMb(), " MB"

# OPEN for read; DOWNLOAD in 256 KB READs, verified incrementally.
let openR = roundTrip(sftpPkt(SshFxpOpen, id,
  proc(w: var Writer) {.closure.} =
    w.writeString("/up.bin")
    w.writeUint32(OpenRead)
    w.writeUint32(0)))
var rr = initReader(openR)
discard rr.readUint32()
doAssert rr.readByte() == SshFxpHandle
discard rr.readUint32()
let rh = rr.readStringStr()
inc id
src = open(srcPath, fmRead)
var expect = newSeq[byte](ReadChunk)
var at = 0
t0 = getMonoTime()
while at < TotalBytes:
  let n = min(ReadChunk, TotalBytes - at)
  let m = src.readBytes(expect, 0, n)
  doAssert m == n
  let data = roundTrip(sftpPkt(SshFxpRead, id,
    proc(w: var Writer) {.closure.} =
      w.writeString(rh)
      w.writeUint64(uint64(at))
      w.writeUint32(uint32(n))))
  inc id
  var rd = initReader(data)
  discard rd.readUint32()
  doAssert rd.readByte() == SshFxpData
  discard rd.readUint32()
  let got = rd.readString()
  doAssert got.len == n
  for i in 0 ..< n:
    doAssert got[i] == expect[i]
  at += n
src.close()
let downSecs = (getMonoTime() - t0).inMilliseconds.float / 1000
echo "download: ", TotalBytes div (1024 * 1024), " MB in ", downSecs,
  " s (", float(TotalBytes) / downSecs / (1024 * 1024), " MB/s), peak RSS ",
  peakRssMb(), " MB"
doAssert statusOf(roundTrip(sftpPkt(SshFxpClose, id,
  proc(w: var Writer) {.closure.} = w.writeString(rh)))) == FxOk

removeDir(root)
echo "bench ok"
