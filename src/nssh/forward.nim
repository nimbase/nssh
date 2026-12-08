# TCP forwarding, slice A: local forwarding (`ssh -L` shape).
#
# The client opens `direct-tcpip` (RFC 4254 §7.2); the server
# policy-checks the target, dials it with powpow's `loop.connect`, and
# bridges both directions until either side closes. The bridge itself is
# symmetric — (mux, channel) <-> (socket) pumps — so the same object
# serves client-side bridging too.
#
# Policy is an explicit callback with default deny: a nil policy refuses
# every target with administratively-prohibited.

import std/tables

import powpow/loop
import powpow/net
import powpow/net/tcp

import nssh/channel

export channel

type
  DirectTcpipPolicy* = proc(host: string, port: int): bool {.closure.}
    ## Allow dialing `host:port`. nil denies everything (default deny).

  ForwardBridge* = ref object
    ## One live forwarded stream. Owned by the app (e.g. a per-connection
    ## table keyed by channel id); route cevData/cevEof/cevClose and the
    ## socket's onData/onClose into the pump procs below.
    mux*: ptr ChannelMux
    chId*: uint32
    conn*: Connection
    flush*: proc() {.closure.} ## ship mux outbox to the wire
    closed*: bool

proc ship(b: ForwardBridge) =
  if b.flush != nil:
    b.flush()

proc closeBoth*(b: ForwardBridge) =
  ## Idempotent teardown: close the socket, EOF + close the channel.
  ## Safe to call from any side's close path; guards make double
  ## delivery (EOF then CLOSE, socket close after channel close) a no-op.
  if b.closed:
    return
  b.closed = true
  if b.conn != nil:
    try: b.conn.close()
    except CatchableError: discard
  if b.mux != nil and b.chId in b.mux[].channels:
    try:
      b.mux[].sendEof(b.chId)
      b.mux[].sendClose(b.chId)
    except SshChannelError:
      discard
  b.ship()

proc newForwardBridge*(mux: ptr ChannelMux, chId: uint32, conn: Connection,
    flush: proc() {.closure.}): ForwardBridge =
  ForwardBridge(mux: mux, chId: chId, conn: conn, flush: flush)

proc pumpChannelData*(b: ForwardBridge, data: openArray[byte]) =
  ## cevData from the peer -> TCP target. powpow buffers internally, so a
  ## short/error return means the socket is gone: tear down.
  if b.closed or data.len == 0:
    return
  if b.conn == nil or b.conn.send(data) != data.len:
    b.closeBoth()

proc pumpSocketData*(b: ForwardBridge, data: openArray[byte]) =
  ## Socket bytes -> SSH channel. A shut peer window fails fast: the
  ## stash is bounded (MaxPendingSend) and overflow tears the bridge
  ## down instead of growing memory without bound.
  if b.closed or data.len == 0:
    return
  try:
    discard b.mux[].sendData(b.chId, data)
  except SshChannelError:
    b.closeBoth()
    return
  b.ship()

proc pumpChannelEof*(b: ForwardBridge) =
  ## Peer half-closed: half-close the socket too (drain writes, SHUT_WR)
  ## so the target sees EOF promptly (many protocols reply only after
  ## it). Limitation: powpow discards socket bytes arriving after our
  ## SHUT_WR, so a target that replies *after* observing EOF loses its
  ## reply. In practice the peer's EOF coincides with session end, where
  ## the target closes and the close path below delivers EOF + CLOSE.
  ## The bridge closes fully when the target goes away or the peer
  ## sends CLOSE.
  if b.closed:
    return
  if b.conn != nil:
    try: b.conn.shutdown()
    except CatchableError: b.closeBoth()

proc pumpChannelClose*(b: ForwardBridge) =
  b.closeBoth()

proc pumpSocketClosed*(b: ForwardBridge) =
  ## Target went away: EOF + close the channel so the peer sees it.
  b.closeBoth()

proc serveDirectTcpip*(loop: Loop, mux: ptr ChannelMux, ev: ChanEvent,
    policy: DirectTcpipPolicy,
    flush: proc() {.closure.},
    onBridge: proc(b: ForwardBridge) {.closure.},
    onError: proc(msg: string) {.closure.} = nil) =
  ## Handle one incoming direct-tcpip open: policy-check, then async dial.
  ## Denied (nil policy counts as deny-all) -> OPEN_FAILURE
  ## administratively-prohibited. Allowed -> `loop.connect`; onConnect ->
  ## confirmChannel + bridge via onBridge; dial failure -> OPEN_FAILURE
  ## connect-failed. The app keeps the bridge (keyed by channel id) and
  ## routes later events into it.
  let host = ev.fwdHost
  let port = int(ev.fwdPort)
  let chId = ev.localId
  var allowed = false
  if policy != nil:
    try:
      allowed = policy(host, port)
    except CatchableError as e:
      if onError != nil:
        onError("forward policy: " & e.msg)
  if not allowed:
    try:
      mux[].denyChannel(chId, OpenAdminProhibited, "forwarding denied")
    except SshChannelError as e:
      if onError != nil:
        onError("forward deny: " & e.msg)
    flush()
    return
  # Each dial owns its closures and one bridge slot: socket-side events
  # route themselves, so the app only handles channel-side events
  # (cevData/cevEof/cevClose via its own chId -> bridge table).
  var b: ForwardBridge = nil
  loop.connect(host, port,
    onConnect = proc(conn: Connection) =
      try:
        mux[].confirmChannel(chId)
      except SshChannelError as e:
        if onError != nil:
          onError("forward confirm: " & e.msg)
        try: conn.close()
        except CatchableError: discard
        return
      flush()
      b = newForwardBridge(mux, chId, conn, flush)
      if onBridge != nil:
        onBridge(b)
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      # Reads arm only after onConnect, so `b` is set for any data.
      if b != nil:
        b.pumpSocketData(data)
    ,
    onClose = proc(conn: Connection) =
      if b != nil:
        b.pumpSocketClosed()
      else:
        # Died before connect completed: don't leave the open hanging.
        try:
          mux[].denyChannel(chId, OpenConnectFailed, "connection closed")
        except SshChannelError:
          discard
        flush()
    ,
    onError = proc(err: string) =
      try:
        mux[].denyChannel(chId, OpenConnectFailed, "connect failed: " & err)
      except SshChannelError as e:
        if onError != nil:
          onError("forward deny: " & e.msg)
      flush()
      if onError != nil:
        onError("forward dial " & host & ":" & $port & ": " & err)
  )
