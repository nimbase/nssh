# SFTP client (protocol v3 + OpenSSH extensions, PROTOCOL §4).
#
# Same outbox style as the server: feed channel DATA bytes with
# `sftpFeed`, ship `takeSftpOutbox` via `mux.sendData`. Responses are
# decoded into `SftpResponse` and queued in `responses`.
#
# Sync streaming (`uploadFile`/`downloadFile`) is memory-flat: local
# files are read/written in chunks, SFTP WRITE/READ in capped sizes.
# Async variants offload local file I/O to powpow's `ThreadPool` so the
# event loop never blocks; `IoStream` helpers pipe arbitrary fds.

import std/os
import std/tables
import std/sequtils

import nssh/codec
import nssh/sftp
import nssh/channel

export sftp

when not defined(powpowNoThreads):
  import powpow/threadpool

const
  DefaultWriteChunk* = 32 * 1024
  DefaultReadChunk* = 256 * 1024

type
  SftpResponseKind* = enum
    rspStatus, rspHandle, rspData, rspName, rspAttrs, rspExtended

  SftpResponse* = object
    kind*: SftpResponseKind
    id*: uint32
    status*: uint32
    message*: string
    handle*: string
    data*: seq[byte]
    names*: seq[SftpName]
    attrs*: SftpAttrs
    extBody*: seq[byte]

  SftpClient* = object
    ## One SFTP conversation on a channel (client side).
    version*: uint32
    serverVersion*: uint32
    extensions*: Table[string, string]
    nextId*: uint32
    buf*: seq[byte]
    outbox*: seq[seq[byte]]
    responses*: seq[SftpResponse]
    limits*: SftpLimits ## last negotiated via `negotiateLimits`
    hasLimits*: bool

proc initSftpClient*(): SftpClient =
  result.nextId = 1

proc clientInitPacket*(version = SftpVersion3): seq[byte] =
  ## INIT packet to start the conversation.
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpInit)
  w.writeUint32(version)
  w.patchUint32At(at, uint32(w.len() - 4))
  w.toBytes()

proc takeSftpOutbox*(c: var SftpClient): seq[seq[byte]] =
  result = c.outbox
  c.outbox = @[]

proc takeResponses*(c: var SftpClient): seq[SftpResponse] =
  result = c.responses
  c.responses = @[]

proc allocId(c: var SftpClient): uint32 =
  result = c.nextId
  inc c.nextId
  if c.nextId == 0:
    c.nextId = 1

# ── request builders (each returns the request id) ──

proc openFile*(c: var SftpClient, path: string, pflags: uint32,
    attrs = SftpAttrs()): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpOpen)
  w.writeUint32(id)
  w.writeString(path)
  w.writeUint32(pflags)
  w.writeAttrs(attrs)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc close*(c: var SftpClient, handle: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpClose)
  w.writeUint32(id)
  w.writeString(handle)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc read*(c: var SftpClient, handle: string, offset: uint64,
    len: uint32): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpRead)
  w.writeUint32(id)
  w.writeString(handle)
  w.writeUint64(offset)
  w.writeUint32(len)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc write*(c: var SftpClient, handle: string, offset: uint64,
    data: openArray[byte]): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpWrite)
  w.writeUint32(id)
  w.writeString(handle)
  w.writeUint64(offset)
  w.writeString(data)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc stat*(c: var SftpClient, path: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpStat)
  w.writeUint32(id)
  w.writeString(path)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc lstat*(c: var SftpClient, path: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpLstat)
  w.writeUint32(id)
  w.writeString(path)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc fstat*(c: var SftpClient, handle: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpFstat)
  w.writeUint32(id)
  w.writeString(handle)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc setstat*(c: var SftpClient, path: string, attrs: SftpAttrs): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpSetstat)
  w.writeUint32(id)
  w.writeString(path)
  w.writeAttrs(attrs)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc fsetstat*(c: var SftpClient, handle: string, attrs: SftpAttrs): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpFsetstat)
  w.writeUint32(id)
  w.writeString(handle)
  w.writeAttrs(attrs)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc opendir*(c: var SftpClient, path: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpOpendir)
  w.writeUint32(id)
  w.writeString(path)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc readdir*(c: var SftpClient, handle: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpReaddir)
  w.writeUint32(id)
  w.writeString(handle)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc remove*(c: var SftpClient, path: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpRemove)
  w.writeUint32(id)
  w.writeString(path)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc mkdir*(c: var SftpClient, path: string, attrs = SftpAttrs()): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpMkdir)
  w.writeUint32(id)
  w.writeString(path)
  w.writeAttrs(attrs)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc rmdir*(c: var SftpClient, path: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpRmdir)
  w.writeUint32(id)
  w.writeString(path)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc realpath*(c: var SftpClient, path: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpRealpath)
  w.writeUint32(id)
  w.writeString(path)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc rename*(c: var SftpClient, oldpath, newpath: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpRename)
  w.writeUint32(id)
  w.writeString(oldpath)
  w.writeString(newpath)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc readlink*(c: var SftpClient, path: string): uint32 =
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpReadlink)
  w.writeUint32(id)
  w.writeString(path)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc symlink*(c: var SftpClient, targetpath, linkpath: string): uint32 =
  ## OpenSSH order: target first, link second (PROTOCOL §4.1).
  let id = c.allocId()
  var w = initWriter()
  let at = w.reserve(4)
  w.writeByte(SshFxpSymlink)
  w.writeUint32(id)
  w.writeString(targetpath)
  w.writeString(linkpath)
  w.patchUint32At(at, uint32(w.len() - 4))
  c.outbox.add(w.toBytes())
  id

proc extended*(c: var SftpClient, ext: string,
    writeArgs: proc(w: var Writer) {.closure.} = nil): uint32 =
  let id = c.allocId()
  c.outbox.add(buildExtended(id, ext, writeArgs))
  id

# ── extension request builders ──

proc posixRename*(c: var SftpClient, oldpath, newpath: string): uint32 =
  c.extended(ExtPosixRename, proc(w: var Writer) {.closure.} =
    w.writeString(oldpath)
    w.writeString(newpath))

proc statvfs*(c: var SftpClient, path: string): uint32 =
  c.extended(ExtStatvfs, proc(w: var Writer) {.closure.} =
    w.writeString(path))

proc fstatvfs*(c: var SftpClient, handle: string): uint32 =
  c.extended(ExtFstatvfs, proc(w: var Writer) {.closure.} =
    w.writeString(handle))

proc hardlink*(c: var SftpClient, oldpath, newpath: string): uint32 =
  c.extended(ExtHardlink, proc(w: var Writer) {.closure.} =
    w.writeString(oldpath)
    w.writeString(newpath))

proc fsync*(c: var SftpClient, handle: string): uint32 =
  c.extended(ExtFsync, proc(w: var Writer) {.closure.} =
    w.writeString(handle))

proc lsetstat*(c: var SftpClient, path: string, attrs: SftpAttrs): uint32 =
  c.extended(ExtLsetstat, proc(w: var Writer) {.closure.} =
    w.writeString(path)
    w.writeAttrs(attrs))

proc limits*(c: var SftpClient): uint32 =
  c.extended(ExtLimits)

proc expandPath*(c: var SftpClient, path: string): uint32 =
  c.extended(ExtExpandPath, proc(w: var Writer) {.closure.} =
    w.writeString(path))

proc homeDirectory*(c: var SftpClient, user = ""): uint32 =
  c.extended(ExtHomeDirectory, proc(w: var Writer) {.closure.} =
    w.writeString(user))

proc copyData*(c: var SftpClient, fromHandle: string, fromOff, dataLen: uint64,
    toHandle: string, toOff: uint64): uint32 =
  c.extended(ExtCopyData, proc(w: var Writer) {.closure.} =
    w.writeString(fromHandle)
    w.writeUint64(fromOff)
    w.writeUint64(dataLen)
    w.writeString(toHandle)
    w.writeUint64(toOff))

proc usersGroupsById*(c: var SftpClient, uids, gids: seq[uint32]): uint32 =
  c.extended(ExtUsersGroupsById, proc(w: var Writer) {.closure.} =
    var uw = initWriter()
    for u in uids:
      uw.writeUint32(u)
    var gw = initWriter()
    for g in gids:
      gw.writeUint32(g)
    w.writeString(uw.toBytes())
    w.writeString(gw.toBytes()))

# ── reply decoding ──

proc decodeOne(c: var SftpClient, typ: byte,
    payload: openArray[byte]) =
  ## Decode one complete packet body into `responses`.
  if typ == SshFxpVersion:
    var r = initReader(payload)
    c.serverVersion = r.readUint32()
    c.version = min(c.serverVersion, SftpVersion3)
    c.extensions.clear()
    while not r.isExhausted():
      let name = r.readStringStr()
      let ver = r.readStringStr()
      c.extensions[name] = ver
    return
  var r = initReader(payload)
  let id = r.readUint32()
  case typ
  of SshFxpStatus:
    let code = r.readUint32()
    let msg = r.readStringStr()
    discard r.readStringStr() # language
    c.responses.add(SftpResponse(kind: rspStatus, id: id, status: code,
      message: msg))
  of SshFxpHandle:
    let h = r.readStringStr()
    c.responses.add(SftpResponse(kind: rspHandle, id: id, handle: h))
  of SshFxpData:
    let d = r.readString()
    c.responses.add(SftpResponse(kind: rspData, id: id, data: d))
  of SshFxpName:
    let n = r.readUint32()
    var names: seq[SftpName] = @[]
    for _ in 0 ..< n:
      let fn = r.readStringStr()
      let ln = r.readStringStr()
      let a = r.readAttrs()
      names.add(SftpName(filename: fn, longname: ln, attrs: a))
    c.responses.add(SftpResponse(kind: rspName, id: id, names: names))
  of SshFxpAttrs:
    let a = r.readAttrs()
    c.responses.add(SftpResponse(kind: rspAttrs, id: id, attrs: a))
  of SshFxpExtendedReply:
    c.responses.add(SftpResponse(kind: rspExtended, id: id,
      extBody: payload.toOpenArray(4, payload.high).toSeq()))
  else:
    # Unknown reply: surface as a failure status so callers never hang.
    c.responses.add(SftpResponse(kind: rspStatus, id: id,
      status: FxOpUnsupported, message: "unknown reply " & $typ))

proc sftpFeed*(c: var SftpClient, data: openArray[byte]) =
  ## Feed raw channel DATA bytes; complete replies append to `responses`.
  let off = c.buf.len
  c.buf.setLen(off + data.len)
  if data.len > 0:
    copyMem(addr c.buf[off], unsafeAddr data[0], data.len)
  while true:
    if c.buf.len < 5:
      return
    let pktLen = (uint32(c.buf[0]) shl 24) or (uint32(c.buf[1]) shl 16) or
      (uint32(c.buf[2]) shl 8) or uint32(c.buf[3])
    if pktLen < 1 or pktLen > MaxSftpPacket:
      raise sftpError(FxConnectionLost, "bad SFTP packet length")
    if c.buf.len < int(4 + pktLen):
      return
    let typ = c.buf[4]
    let total = 4 + int(pktLen)
    c.decodeOne(typ, c.buf.toOpenArray(5, total - 1))
    let left = c.buf.len - total
    if left > 0:
      copyMem(addr c.buf[0], addr c.buf[total], left)
    c.buf.setLen(left)

# ── decoded extension helpers ──

proc readStatvfsReply*(resp: SftpResponse): SftpStatvfs =
  ## Decode an EXTENDED_REPLY body for statvfs/fstatvfs.
  if resp.kind != rspExtended:
    raise sftpError(FxBadMessage,
      "statvfs: expected EXTENDED_REPLY, got " & $resp.kind)
  var r = initReader(resp.extBody)
  r.readStatvfs()

proc readLimitsReply*(resp: SftpResponse): SftpLimits =
  if resp.kind != rspExtended:
    raise sftpError(FxBadMessage,
      "limits: expected EXTENDED_REPLY, got " & $resp.kind)
  var r = initReader(resp.extBody)
  r.readLimits()

proc readUsersGroupsReply*(resp: SftpResponse):
    tuple[users, groups: seq[string]] =
  ## Decode a `users-groups-by-id` EXTENDED_REPLY: two outer strings,
  ## each holding concatenated inner strings in request order.
  if resp.kind != rspExtended:
    raise sftpError(FxBadMessage,
      "users-groups-by-id: expected EXTENDED_REPLY, got " & $resp.kind)
  var r = initReader(resp.extBody)
  let us = r.readString()
  let gs = r.readString()
  if not r.isExhausted():
    raise sftpError(FxBadMessage, "users-groups-by-id: trailing bytes")
  var ru = initReader(us)
  while not ru.isExhausted():
    result.users.add(ru.readStringStr())
  var rg = initReader(gs)
  while not rg.isExhausted():
    result.groups.add(rg.readStringStr())

proc expectStatus*(resp: SftpResponse): uint32 =
  if resp.kind != rspStatus:
    raise sftpError(FxBadMessage,
      "expected STATUS, got " & $resp.kind)
  resp.status

proc checkStatusOk*(resp: SftpResponse, what: string) =
  ## Raise SftpError unless `resp` is STATUS/FxOk.
  if resp.kind != rspStatus:
    raise sftpError(FxFailure, what & ": expected STATUS, got " & $resp.kind)
  if resp.status != FxOk:
    raise sftpError(resp.status, what & ": " & resp.message)

proc requireHandle*(resp: SftpResponse, what: string): string =
  if resp.kind == rspStatus:
    raise sftpError(resp.status, what & ": " & resp.message)
  if resp.kind != rspHandle:
    raise sftpError(FxBadMessage, what & ": expected HANDLE, got " & $resp.kind)
  resp.handle

proc requireAttrs*(resp: SftpResponse, what: string): SftpAttrs =
  if resp.kind == rspStatus:
    raise sftpError(resp.status, what & ": " & resp.message)
  if resp.kind != rspAttrs:
    raise sftpError(FxBadMessage, what & ": expected ATTRS, got " & $resp.kind)
  resp.attrs

proc requireData*(resp: SftpResponse, what: string): seq[byte] =
  if resp.kind == rspStatus:
    raise sftpError(resp.status, what & ": " & resp.message)
  if resp.kind != rspData:
    raise sftpError(FxBadMessage, what & ": expected DATA, got " & $resp.kind)
  resp.data

proc requireNames*(resp: SftpResponse, what: string): seq[SftpName] =
  if resp.kind == rspStatus:
    raise sftpError(resp.status, what & ": " & resp.message)
  if resp.kind != rspName:
    raise sftpError(FxBadMessage, what & ": expected NAME, got " & $resp.kind)
  resp.names

proc requireNameFirst*(resp: SftpResponse, what: string): string =
  ## First filename of a NAME reply (realpath/readlink/expand-path/...).
  let names = resp.requireNames(what)
  if names.len == 0:
    raise sftpError(FxFailure, what & ": empty NAME reply")
  names[0].filename

# ── sync streaming (memory-flat, blocking file I/O) ──

type
  Transact* = proc(req: seq[byte]): seq[byte] {.closure.}
    ## Round-trip one request packet to a full response packet
    ## (channel send + pump + reassembly), as in the loopback examples.

proc packetId*(pkt: seq[byte]): uint32 =
  ## Request id embedded in a framed SFTP packet (length prefix + type).
  var r = initReader(pkt.toOpenArray(4, pkt.high))
  discard r.readByte()
  r.readUint32()

proc expectResponse*(c: var SftpClient, id: uint32): SftpResponse =
  ## Remove and return the queued response with `id`. Raises SftpError
  ## when no such response has arrived yet — feed more channel DATA
  ## (or poll the connection) and retry. Responses for other ids stay
  ## queued, so pipelined requests resolve independently.
  for i, resp in c.responses:
    if resp.id == id:
      c.responses.delete(i)
      return resp
  raise sftpError(FxNoConnection, "sftp: no response yet for id " & $id)

proc roundTrip*(c: var SftpClient, req: seq[byte],
    transact: Transact): SftpResponse =
  ## Send `req` (already framed), pump once via `transact`, feed the reply.
  ## The reply is matched by request id; a mismatch raises SftpError.
  let id = packetId(req)
  let raw = transact(req)
  var r = initReader(raw)
  discard r.readUint32()
  let typ = r.readByte()
  var body = newSeq[byte](raw.len - 5)
  if body.len > 0:
    copyMem(addr body[0], unsafeAddr raw[5], body.len)
  c.decodeOne(typ, body)
  c.expectResponse(id)

proc transactWith*(c: var SftpClient,
    id: uint32, transact: Transact): SftpResponse =
  ## Send the queued request with `id` and round-trip it. Raises SftpError
  ## when `id` is not queued or the reply id mismatches.
  var idx = -1
  for i, pkt in c.outbox:
    if packetId(pkt) == id:
      idx = i
      break
  if idx < 0:
    raise sftpError(FxBadMessage, "sftp: request id not queued: " & $id)
  let req = c.outbox[idx]
  c.outbox.delete(idx)
  c.roundTrip(req, transact)

proc effectiveChunk*(c: SftpClient, want: int, read: bool): int

proc uploadFile*(c: var SftpClient, localPath, remotePath: string,
    transact: Transact, chunkSize = DefaultWriteChunk,
    onProgress: proc(sent, total: int64) {.closure.} = nil) =
  ## Stream a local file to `remotePath` in `chunkSize` WRITEs.
  let total = getFileSize(localPath)
  var f = open(localPath, fmRead)
  defer: f.close()
  let openId = c.openFile(remotePath, OpenWrite or OpenCreat or OpenTrunc)
  let h = c.transactWith(openId, transact).requireHandle("open for write")
  let wChunk = c.effectiveChunk(chunkSize, read = false)
  try:
    var chunk = newSeq[byte](wChunk)
    var off = 0'i64
    while true:
      let n = f.readBytes(chunk, 0, wChunk)
      if n == 0:
        break
      let wid = c.write(h, uint64(off), chunk.toOpenArray(0, n - 1))
      c.transactWith(wid, transact).checkStatusOk("write")
      off += int64(n)
      if onProgress != nil:
        onProgress(off, total)
    let fid = c.fsync(h)
    let fr = c.transactWith(fid, transact)
    # fsync may be unsupported by old servers: tolerate OpUnsupported.
    if fr.kind == rspStatus and fr.status != FxOk and
        fr.status != FxOpUnsupported:
      raise sftpError(fr.status, "fsync: " & fr.message)
    elif fr.kind != rspStatus:
      raise sftpError(FxBadMessage, "fsync: expected STATUS")
  finally:
    discard c.transactWith(c.close(h), transact)

proc downloadFile*(c: var SftpClient, remotePath, localPath: string,
    transact: Transact, chunkSize = DefaultReadChunk,
    onProgress: proc(got, total: int64) {.closure.} = nil) =
  ## Stream `remotePath` to a local file in `chunkSize` READs.
  let openId = c.openFile(remotePath, OpenRead)
  let h = c.transactWith(openId, transact).requireHandle("open for read")
  var f = open(localPath, fmWrite)
  let rChunk = c.effectiveChunk(chunkSize, read = true)
  try:
    var off = 0'u64
    var total = -1'i64
    let sid = c.fstat(h)
    let sresp = c.transactWith(sid, transact)
    if sresp.kind == rspAttrs and (sresp.attrs.mask and AttrSize) != 0:
      total = int64(sresp.attrs.size)
    elif sresp.kind == rspStatus:
      raise sftpError(sresp.status, "fstat: " & sresp.message)
    else:
      raise sftpError(FxBadMessage, "fstat: expected ATTRS")
    while true:
      let rid = c.read(h, off, uint32(rChunk))
      let resp = c.transactWith(rid, transact)
      if resp.kind == rspStatus and resp.status == FxEof:
        break
      let data = resp.requireData("read")
      if data.len == 0:
        break
      discard f.writeBytes(data, 0, data.len)
      off += uint64(data.len)
      if onProgress != nil:
        onProgress(int64(off), total)
  finally:
    f.close()
    discard c.transactWith(c.close(h), transact)

# ── one-shot request helpers (builder + round trip + check) ──

proc statPath*(c: var SftpClient, path: string,
    transact: Transact): SftpAttrs =
  c.transactWith(c.stat(path), transact).requireAttrs("stat")

proc lstatPath*(c: var SftpClient, path: string,
    transact: Transact): SftpAttrs =
  c.transactWith(c.lstat(path), transact).requireAttrs("lstat")

proc fstatHandle*(c: var SftpClient, handle: string,
    transact: Transact): SftpAttrs =
  c.transactWith(c.fstat(handle), transact).requireAttrs("fstat")

proc setstatPath*(c: var SftpClient, path: string, attrs: SftpAttrs,
    transact: Transact) =
  c.transactWith(c.setstat(path, attrs), transact).checkStatusOk("setstat")

proc fsetstatHandle*(c: var SftpClient, handle: string, attrs: SftpAttrs,
    transact: Transact) =
  c.transactWith(c.fsetstat(handle, attrs), transact).checkStatusOk("fsetstat")

proc removePath*(c: var SftpClient, path: string, transact: Transact) =
  c.transactWith(c.remove(path), transact).checkStatusOk("remove")

proc mkdirPath*(c: var SftpClient, path: string, transact: Transact,
    attrs = SftpAttrs()) =
  c.transactWith(c.mkdir(path, attrs), transact).checkStatusOk("mkdir")

proc rmdirPath*(c: var SftpClient, path: string, transact: Transact) =
  c.transactWith(c.rmdir(path), transact).checkStatusOk("rmdir")

proc renamePath*(c: var SftpClient, oldpath, newpath: string,
    transact: Transact) =
  c.transactWith(c.rename(oldpath, newpath), transact).checkStatusOk("rename")

proc realpathStr*(c: var SftpClient, path: string,
    transact: Transact): string =
  c.transactWith(c.realpath(path), transact).requireNameFirst("realpath")

proc readlinkStr*(c: var SftpClient, path: string,
    transact: Transact): string =
  c.transactWith(c.readlink(path), transact).requireNameFirst("readlink")

proc symlinkPath*(c: var SftpClient, targetpath, linkpath: string,
    transact: Transact) =
  c.transactWith(c.symlink(targetpath, linkpath),
    transact).checkStatusOk("symlink")

proc posixRenamePath*(c: var SftpClient, oldpath, newpath: string,
    transact: Transact) =
  c.transactWith(c.posixRename(oldpath, newpath),
    transact).checkStatusOk("posix-rename")

proc hardlinkPath*(c: var SftpClient, oldpath, newpath: string,
    transact: Transact) =
  c.transactWith(c.hardlink(oldpath, newpath),
    transact).checkStatusOk("hardlink")

proc fsyncHandle*(c: var SftpClient, handle: string, transact: Transact) =
  c.transactWith(c.fsync(handle), transact).checkStatusOk("fsync")

proc lsetstatPath*(c: var SftpClient, path: string, attrs: SftpAttrs,
    transact: Transact) =
  c.transactWith(c.lsetstat(path, attrs), transact).checkStatusOk("lsetstat")

proc expandPathStr*(c: var SftpClient, path: string,
    transact: Transact): string =
  c.transactWith(c.expandPath(path), transact).requireNameFirst("expand-path")

proc homeDirStr*(c: var SftpClient, user = "",
    transact: Transact): string =
  c.transactWith(c.homeDirectory(user), transact).requireNameFirst(
    "home-directory")

proc copyDataRange*(c: var SftpClient, fromHandle: string, fromOff,
    dataLen: uint64, toHandle: string, toOff: uint64, transact: Transact) =
  c.transactWith(c.copyData(fromHandle, fromOff, dataLen, toHandle, toOff),
    transact).checkStatusOk("copy-data")

proc statvfsPath*(c: var SftpClient, path: string,
    transact: Transact): SftpStatvfs =
  c.transactWith(c.statvfs(path), transact).readStatvfsReply()

proc fstatvfsHandle*(c: var SftpClient, handle: string,
    transact: Transact): SftpStatvfs =
  c.transactWith(c.fstatvfs(handle), transact).readStatvfsReply()

proc usersGroups*(c: var SftpClient, uids, gids: seq[uint32],
    transact: Transact): tuple[users, groups: seq[string]] =
  c.transactWith(c.usersGroupsById(uids, gids),
    transact).readUsersGroupsReply()

proc listDir*(c: var SftpClient, path: string,
    transact: Transact): seq[SftpName] =
  ## Full directory listing: OPENDIR, READDIR until EOF, CLOSE (always).
  let h = c.transactWith(c.opendir(path), transact).requireHandle("opendir")
  try:
    while true:
      let resp = c.transactWith(c.readdir(h), transact)
      if resp.kind == rspStatus and resp.status == FxEof:
        break
      result.add(resp.requireNames("readdir"))
  finally:
    discard c.transactWith(c.close(h), transact)

proc readAll*(c: var SftpClient, remotePath: string, transact: Transact,
    maxBytes = 64 * 1024 * 1024): seq[byte] =
  ## Read a whole remote file into memory, capped at `maxBytes`.
  let h = c.transactWith(c.openFile(remotePath, OpenRead),
    transact).requireHandle("open for read")
  let rChunk = c.effectiveChunk(DefaultReadChunk, read = true)
  try:
    var off = 0'u64
    while true:
      let resp = c.transactWith(c.read(h, off, uint32(rChunk)), transact)
      if resp.kind == rspStatus and resp.status == FxEof:
        break
      let data = resp.requireData("read")
      if data.len == 0:
        break
      if result.len + data.len > maxBytes:
        raise sftpError(FxFailure, "readAll: file exceeds cap")
      let start = result.len
      result.setLen(start + data.len)
      copyMem(addr result[start], unsafeAddr data[0], data.len)
      off += uint64(data.len)
  finally:
    discard c.transactWith(c.close(h), transact)

proc negotiateLimits*(c: var SftpClient, transact: Transact): SftpLimits =
  ## Query `limits@openssh.com` and cache it for chunk clamping.
  ## Old servers answer OpUnsupported: fall back to our own caps.
  let resp = c.transactWith(c.limits(), transact)
  if resp.kind == rspStatus:
    c.limits = defaultLimits()
  else:
    c.limits = resp.readLimitsReply()
  c.hasLimits = true
  c.limits

proc effectiveChunk*(c: SftpClient, want: int, read: bool): int =
  ## Clamp a chunk size to the negotiated server limits (no-op until
  ## `negotiateLimits` has run or when the server reports no cap).
  if not c.hasLimits:
    return want
  let cap = if read: c.limits.maxReadLen else: c.limits.maxWriteLen
  if cap == 0:
    return want
  min(want, int(min(cap, uint64(high(int)))))

# ── async file I/O via powpow ThreadPool ──
#
# Local disk reads/writes run on workers; SFTP framing stays on the
# caller's thread. The chunk helpers below are the primitives: the
# worker opens/seeks/reads (or writes) one chunk, the dispatch-thread
# callback hands the bytes back. Chain them with `postToLoop(sshLoop)`
# to pace SFTP WRITEs without ever blocking the event loop.

when not defined(powpowNoThreads):
  import powpow/loop

  proc readChunkAsync*(pool: ThreadPool, path: string, offset: int64,
      len: int, cb: proc(data: seq[byte]) {.closure.},
      onError: proc(err: ref CatchableError) {.closure.} = nil): bool =
    ## Read `[offset, offset+len)` on a worker; `cb` fires on the pool's
    ## dispatch thread with the bytes (possibly short at EOF).
    let job = proc(): seq[byte] {.closure.} =
      var f = open(path, fmRead)
      defer: f.close()
      f.setFilePos(offset)
      var buf = newSeq[byte](len)
      let n = f.readBytes(buf, 0, len)
      buf.setLen(n)
      buf
    pool.submitWork(job, cb, onError)

  proc writeChunkAsync*(pool: ThreadPool, path: string, offset: int64,
      data: seq[byte], cb: proc() {.closure.},
      onError: proc(err: ref CatchableError) {.closure.} = nil): bool =
    ## Write `data` at `offset` on a worker; `cb` fires on completion.
    let job = proc(): bool {.closure.} =
      var f: File
      if not open(f, path, fmReadWriteExisting):
        f = open(path, fmWrite)
        f.close()
        if not open(f, path, fmReadWriteExisting):
          raise newException(IOError, "cannot open " & path)
      defer: f.close()
      f.setFilePos(offset)
      var pos = 0
      while pos < data.len:
        let n = f.writeBytes(data, pos, data.len - pos)
        if n <= 0:
          raise newException(IOError, "short write " & path)
        pos += n
      true
    let wrap = proc(res: bool) {.closure.} =
      if cb != nil:
        cb()
    pool.submitWork(job, wrap, onError)

  type
    AsyncUpload* = ref object
      ## Memory-flat async upload: one chunk in flight at a time.
      ## Disk reads run on `pool` workers, SFTP WRITEs on `sshLoop`
      ## via `postToLoop`, so neither loop ever blocks.
      pool*: ThreadPool
      sshLoop*: Loop
      client*: ptr SftpClient
      handle*: string
      path*: string
      offset*: int64
      chunkSize*: int
      transact*: Transact
      onDone*: proc() {.closure.}
      onError*: proc(err: ref CatchableError) {.closure.}
      failed*: bool

  proc stepUpload(u: AsyncUpload)

  proc writCb(u: AsyncUpload, id: uint32) =
    # Runs on sshLoop: complete one WRITE round-trip, then read next.
    # `u.offset` was already advanced when the WRITE was issued.
    if u.failed:
      return
    var resp: SftpResponse
    try:
      resp = u.client[].transactWith(id, u.transact)
    except CatchableError as e:
      u.failed = true
      if u.onError != nil:
        u.onError(e)
      return
    if resp.kind != rspStatus or resp.status != FxOk:
      u.failed = true
      if u.onError != nil:
        u.onError(sftpError(resp.status, "async write: " & resp.message))
      return
    if resp.id != id:
      u.failed = true
      if u.onError != nil:
        u.onError(sftpError(FxFailure, "async write: id mismatch"))
      return
    u.stepUpload()

  proc stepUpload(u: AsyncUpload) =
    if u.failed:
      return
    let u2 = u
    let off = u.offset
    let n = u.chunkSize
    discard u.pool.readChunkAsync(u.path, off, n,
      proc(data: seq[byte]) {.closure.} =
        if data.len == 0:
          # EOF: fsync + close on the ssh loop, then done.
          u2.sshLoop.postToLoop(proc() {.closure.} =
            try:
              let fid = u2.client[].fsync(u2.handle)
              let fr = u2.client[].transactWith(fid, u2.transact)
              if fr.kind == rspStatus and fr.status != FxOk and
                  fr.status != FxOpUnsupported:
                raise sftpError(fr.status, "fsync: " & fr.message)
              let cid = u2.client[].close(u2.handle)
              discard u2.client[].transactWith(cid, u2.transact)
              if u2.onDone != nil:
                u2.onDone()
            except CatchableError as e:
              if u2.onError != nil:
                u2.onError(e))
          return
        let got = data.len
        u2.sshLoop.postToLoop(proc() {.closure.} =
          try:
            let wid = u2.client[].write(u2.handle, uint64(off), data)
            # Fix up offset by actual bytes (last chunk may be short).
            u2.offset = off + int64(got)
            u2.writCb(wid)
          except CatchableError as e:
            u2.failed = true
            if u2.onError != nil:
              u2.onError(e)),
      proc(err: ref CatchableError) {.closure.} =
        u2.failed = true
        if u2.onError != nil:
          u2.onError(err))

  proc uploadFileAsync*(pool: ThreadPool, sshLoop: Loop,
      client: ptr SftpClient, localPath, remotePath: string,
      transact: Transact, onDone: proc() {.closure.},
      onError: proc(err: ref CatchableError) {.closure.} = nil,
      chunkSize = DefaultWriteChunk): bool =
    ## Start a memory-flat async upload. OPEN runs synchronously on the
    ## caller thread, chunk reads fan out to `pool`, WRITEs complete on
    ## `sshLoop`. Returns false when the pool is torn down.
    if pool == nil:
      return false
    var c = client[]
    let openId =
      try:
        c.openFile(remotePath, OpenWrite or OpenCreat or OpenTrunc)
      except CatchableError as e:
        if onError != nil:
          onError(e)
        return true
    var resp: SftpResponse
    try:
      resp = c.transactWith(openId, transact)
    except CatchableError as e:
      if onError != nil:
        onError(e)
      return true
    if resp.kind != rspHandle:
      if onError != nil:
        onError(sftpError(FxFailure, "open: " & resp.message))
      return true
    client[] = c
    let u = AsyncUpload(pool: pool, sshLoop: sshLoop, client: client,
      handle: resp.handle, path: localPath, offset: 0,
      chunkSize: chunkSize, transact: transact, onDone: onDone,
      onError: onError)
    u.stepUpload()
    true

  type
    AsyncDownload* = ref object
      ## Memory-flat async download: one READ in flight at a time.
      ## SFTP READs run on `sshLoop` (via `transact`), local writes fan
      ## out to `pool` workers, so neither loop ever blocks on disk.
      pool*: ThreadPool
      sshLoop*: Loop
      client*: ptr SftpClient
      handle*: string
      path*: string
      offset*: int64
      chunkSize*: int
      transact*: Transact
      onDone*: proc() {.closure.}
      onError*: proc(err: ref CatchableError) {.closure.}
      failed*: bool

  proc stepDownload(d: AsyncDownload)

  proc readCb(d: AsyncDownload, id: uint32) =
    # Runs on sshLoop: complete one READ round-trip, hand bytes to a
    # worker for the local write, then issue the next READ on completion.
    if d.failed:
      return
    var resp: SftpResponse
    try:
      resp = d.client[].transactWith(id, d.transact)
    except CatchableError as e:
      d.failed = true
      if d.onError != nil:
        d.onError(e)
      return
    if resp.kind == rspStatus and resp.status == FxEof:
      let d2 = d
      d2.sshLoop.postToLoop(proc() {.closure.} =
        try:
          let cid = d2.client[].close(d2.handle)
          discard d2.client[].transactWith(cid, d2.transact)
          if d2.onDone != nil:
            d2.onDone()
        except CatchableError as e:
          if d2.onError != nil:
            d2.onError(e))
      return
    var data: seq[byte]
    try:
      data = resp.requireData("async read")
    except CatchableError as e:
      d.failed = true
      if d.onError != nil:
        d.onError(e)
      return
    if data.len == 0:
      # Treat empty DATA as EOF (servers should send FxEof instead).
      let d2 = d
      d2.sshLoop.postToLoop(proc() {.closure.} =
        try:
          let cid = d2.client[].close(d2.handle)
          discard d2.client[].transactWith(cid, d2.transact)
          if d2.onDone != nil:
            d2.onDone()
        except CatchableError as e:
          if d2.onError != nil:
            d2.onError(e))
      return
    let d2 = d
    let off = d.offset
    let got = data.len
    discard d.pool.writeChunkAsync(d.path, off, data,
      proc() {.closure.} =
        d2.sshLoop.postToLoop(proc() {.closure.} =
          d2.offset = off + int64(got)
          d2.stepDownload()),
      proc(err: ref CatchableError) {.closure.} =
        d2.failed = true
        if d2.onError != nil:
          d2.onError(err))

  proc stepDownload(d: AsyncDownload) =
    if d.failed:
      return
    let rChunk = d.client[].effectiveChunk(d.chunkSize, read = true)
    var rid = 0'u32
    try:
      rid = d.client[].read(d.handle, uint64(d.offset), uint32(rChunk))
    except CatchableError as e:
      d.failed = true
      if d.onError != nil:
        d.onError(e)
      return
    d.readCb(rid)

  proc downloadFileAsync*(pool: ThreadPool, sshLoop: Loop,
      client: ptr SftpClient, remotePath, localPath: string,
      transact: Transact, onDone: proc() {.closure.},
      onError: proc(err: ref CatchableError) {.closure.} = nil,
      chunkSize = DefaultReadChunk): bool =
    ## Start a memory-flat async download. OPEN runs synchronously on the
    ## caller thread (truncating `localPath`), READs complete on `sshLoop`,
    ## local writes fan out to `pool`. Returns false when torn down.
    if pool == nil:
      return false
    try:
      writeFile(localPath, "")
    except CatchableError as e:
      if onError != nil:
        onError(e)
      return true
    var c = client[]
    let openId =
      try:
        c.openFile(remotePath, OpenRead)
      except CatchableError as e:
        if onError != nil:
          onError(e)
        return true
    var resp: SftpResponse
    try:
      resp = c.transactWith(openId, transact)
    except CatchableError as e:
      if onError != nil:
        onError(e)
      return true
    if resp.kind != rspHandle:
      if onError != nil:
        onError(sftpError(FxFailure, "open: " & resp.message))
      return true
    client[] = c
    let d = AsyncDownload(pool: pool, sshLoop: sshLoop, client: client,
      handle: resp.handle, path: localPath, offset: 0,
      chunkSize: chunkSize, transact: transact, onDone: onDone,
      onError: onError)
    d.stepDownload()
    true

# ── Streaming uploads over a live channel (event-driven, no transact) ──
#
# For real connections there is no `transact` pump: requests go out via
# `mux.sendData` and replies arrive later as channel DATA. `StreamUploader`
# frames one pipelined WRITE per `push`; the app drains the matching
# STATUS replies with `drainAcks` (usually when channel DATA arrives).
# Pause the source when `needsPause` is true (`mux.pendingBytes`
# high-water) and resume on `cevWindowAdjust`.

type
  StreamUploader* = ref object
    client*: ptr SftpClient
    mux*: ptr ChannelMux
    chId*: uint32
    handle*: string
    offset*: uint64
    highWater*: int
    outstanding*: int
    pendingIds*: seq[uint32]

proc initStreamUploader*(client: ptr SftpClient, mux: ptr ChannelMux,
    chId: uint32, handle: string,
    highWater = 2 * 1024 * 1024): StreamUploader =
  StreamUploader(client: client, mux: mux, chId: chId, handle: handle,
    highWater: highWater, pendingIds: @[])

proc needsPause*(u: StreamUploader): bool =
  ## True when the peer window stash exceeds the high-water mark.
  u.mux[].pendingBytes(u.chId) > u.highWater or u.outstanding > 64

proc push*(u: StreamUploader, data: openArray[byte]) =
  ## Frame one WRITE at the current offset and send it. Pipelined:
  ## the STATUS reply arrives later; drain it with `drainAcks`.
  if data.len == 0:
    return
  let wid = u.client[].write(u.handle, u.offset, data)
  var found = -1
  for i, pkt in u.client[].outbox:
    if packetId(pkt) == wid:
      found = i
      break
  if found < 0:
    raise sftpError(FxBadMessage, "stream write: request not queued")
  let req = u.client[].outbox[found]
  u.client[].outbox.delete(found)
  discard u.mux[].sendData(u.chId, req)
  u.offset += uint64(data.len)
  u.pendingIds.add(wid)
  inc u.outstanding

proc drainAcks*(u: StreamUploader) =
  ## Pop completed STATUS replies for this uploader's WRITEs, raising on
  ## the first failure. Responses for other ids (or non-STATUS replies
  ## belonging to other ops on a shared client) stay queued.
  var keep: seq[SftpResponse] = @[]
  var firstErr: ref SftpError = nil
  for resp in u.client[].takeResponses():
    if resp.kind != rspStatus:
      keep.add(resp)
      continue
    let idx = u.pendingIds.find(resp.id)
    if idx < 0:
      keep.add(resp) # not ours; leave it for its owner
      continue
    u.pendingIds.delete(idx)
    dec u.outstanding
    if resp.status != FxOk and firstErr == nil:
      firstErr = sftpError(resp.status, "stream write: " & resp.message)
  for k in keep:
    u.client[].responses.add(k)
  if firstErr != nil:
    raise firstErr

when not defined(windows):
  import powpow/stream

  proc wireIoStream*(u: StreamUploader, s: IoStream,
      onDone: proc() {.closure.} = nil) =
    ## Documented pattern (not a constructor: `IoStream` owns its
    ## callbacks at creation). In your `onData`, call `u.push(data)`
    ## and `s.pause()` when `u.needsPause()`; on `cevWindowAdjust`
    ## call `s.resume()`. On stream `onClose`, fsync/close the remote
    ## handle and call `onDone`. See `examples/sftp_stream.nim`.
    discard
