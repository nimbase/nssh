# Async SFTP server: dispatch on powpow ThreadPool workers, responses
# posted back to the SSH event loop. Reassembly stays on the loop
# thread; only `serveOne` (backend dispatch) runs in the background.
#
# One op at a time per connection (FIFO) so `OsBackend` handle tables
# and `File` positions are never touched concurrently.

import std/locks

import powpow/loop
import powpow/threadpool

import nssh/codec
import nssh/sftp

export sftp

type
  PendingOp = object
    typ: byte
    payload: seq[byte]

  SftpAsyncServer* = ref object
    server*: SftpServer
    pool*: ThreadPool
    sshLoop*: Loop
    lock: Lock
    queue*: seq[PendingOp]
    busy*: bool
    buf*: seq[byte]

proc initSftpAsyncServer*(backend: SftpBackend, pool: ThreadPool,
    sshLoop: Loop, maxVersion = SftpVersion3): SftpAsyncServer =
  result = SftpAsyncServer(pool: pool, sshLoop: sshLoop)
  result.server = initSftpServer(backend, maxVersion)
  initLock(result.lock)

proc close*(a: SftpAsyncServer) =
  deinitLock(a.lock)

proc kick(a: SftpAsyncServer,
    respond: proc(responses: seq[seq[byte]]) {.closure.})

proc feedAsync*(a: SftpAsyncServer, data: openArray[byte],
    respond: proc(responses: seq[seq[byte]]) {.closure.}) =
  ## Reassemble on the caller (SSH loop) thread, queue complete packets,
  ## and kick the worker chain.
  let off = a.buf.len
  a.buf.setLen(off + data.len)
  if data.len > 0:
    copyMem(addr a.buf[off], unsafeAddr data[0], data.len)
  var ops: seq[PendingOp] = @[]
  while true:
    if a.buf.len < 5:
      break
    let pktLen = (uint32(a.buf[0]) shl 24) or (uint32(a.buf[1]) shl 16) or
      (uint32(a.buf[2]) shl 8) or uint32(a.buf[3])
    if pktLen < 1 or pktLen > MaxSftpPacket:
      raise sftpError(FxConnectionLost, "bad SFTP packet length")
    if a.buf.len < int(4 + pktLen):
      break
    let typ = a.buf[4]
    let total = 4 + int(pktLen)
    var payload = newSeq[byte](total - 5)
    if payload.len > 0:
      copyMem(addr payload[0], unsafeAddr a.buf[5], payload.len)
    ops.add(PendingOp(typ: typ, payload: payload))
    let left = a.buf.len - total
    if left > 0:
      copyMem(addr a.buf[0], addr a.buf[total], left)
    a.buf.setLen(left)
  if ops.len == 0:
    return
  withLock(a.lock):
    for op in ops:
      a.queue.add(op)
  a.kick(respond)

proc kick(a: SftpAsyncServer,
    respond: proc(responses: seq[seq[byte]]) {.closure.}) =
  var op: PendingOp
  var hasOp = false
  withLock(a.lock):
    if a.busy or a.queue.len == 0:
      return
    a.busy = true
    op = a.queue[0]
    a.queue.delete(0)
    hasOp = true
  if not hasOp:
    return
  let typ = op.typ
  let payload = op.payload
  let ok = a.pool.submitWork(
    job = proc(): seq[seq[byte]] {.closure.} =
      try:
        a.server.serveOne(typ, payload)
      except SftpError as e:
        # Framing-level failure outside dispatch: synthesize STATUS.
        # The id is unknown here; use 0 (client matches leniently).
        var w = initWriter()
        let at = w.reserve(4)
        w.writeByte(SshFxpStatus)
        w.writeUint32(0)
        w.writeUint32(e.code)
        w.writeString(e.msg)
        w.writeString("en")
        w.patchUint32At(at, uint32(w.len() - 4))
        @[w.toBytes()],
    cb = proc(res: seq[seq[byte]]) {.closure.} =
      a.sshLoop.postToLoop(proc() {.closure.} =
        try:
          respond(res)
        finally:
          withLock(a.lock):
            a.busy = false
          a.kick(respond)),
    onError = proc(err: ref CatchableError) {.closure.} =
      a.sshLoop.postToLoop(proc() {.closure.} =
        try:
          respond(@[])
        finally:
          withLock(a.lock):
            a.busy = false
          a.kick(respond)))
  if not ok:
    # Pool torn down: run inline so the client never hangs.
    let res =
      try:
        a.server.serveOne(typ, payload)
      except SftpError as e:
        @[]
    respond(res)
    withLock(a.lock):
      a.busy = false
    a.kick(respond)
