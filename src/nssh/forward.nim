# TCP forwarding: local (`ssh -L` shape, slice A) and remote
# (`ssh -R` shape, slice B).
#
# Local: the client opens `direct-tcpip` (RFC 4254 §7.2); the server
# policy-checks the target, dials it with powpow's `loop.connect`, and
# bridges both directions until either side closes.
#
# Remote: the client sends `tcpip-forward` (RFC 4254 §7.1); the server
# policy-checks the bind, listens with a powpow `TcpServer`, and opens
# `forwarded-tcpip` toward the client per accepted socket. The client
# dials its statically configured local target and bridges.
#
# The bridge itself is symmetric — (mux, channel) <-> (socket) pumps —
# so the same object serves both directions. Policy is an explicit
# callback with default deny: a nil policy refuses everything.

import std/tables
import std/posix as uposix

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

proc dialAndBridge*(loop: Loop, mux: ptr ChannelMux, chId: uint32,
    host: string, port: int,
    flush: proc() {.closure.},
    onBridge: proc(b: ForwardBridge) {.closure.},
    onError: proc(msg: string) {.closure.} = nil) =
  ## Confirm a pending (chOpening) channel once the async dial to
  ## `host:port` succeeds, then hand the app a bridge via onBridge.
  ## Dial failure -> OPEN_FAILURE connect-failed. Shared by the server
  ## side (direct-tcpip, after the policy check) and the client side
  ## (forwarded-tcpip, toward its configured local target).
  ## Each dial owns its closures and one bridge slot: socket-side events
  ## route themselves, so the app only handles channel-side events
  ## (cevData/cevEof/cevClose via its own chId -> bridge table).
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

proc serveDirectTcpip*(loop: Loop, mux: ptr ChannelMux, ev: ChanEvent,
    policy: DirectTcpipPolicy,
    flush: proc() {.closure.},
    onBridge: proc(b: ForwardBridge) {.closure.},
    onError: proc(msg: string) {.closure.} = nil) =
  ## Handle one incoming direct-tcpip open: policy-check, then async dial.
  ## Denied (nil policy counts as deny-all) -> OPEN_FAILURE
  ## administratively-prohibited. Allowed -> dialAndBridge (confirm on
  ## connect, connect-failed on error). The app keeps the bridge (keyed
  ## by channel id) and routes later events into it.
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
  dialAndBridge(loop, mux, chId, host, port, flush, onBridge, onError)

proc serveForwardedTcpip*(loop: Loop, mux: ptr ChannelMux, ev: ChanEvent,
    host: string, port: int,
    flush: proc() {.closure.},
    onBridge: proc(b: ForwardBridge) {.closure.},
    onError: proc(msg: string) {.closure.} = nil) =
  ## Handle one incoming forwarded-tcpip open (client side): dial the
  ## statically configured local target and bridge. The server's claimed
  ## connected address (`ev.fwdHost`/`ev.fwdPort`) is informational; the
  ## client always dials its own `host:port` (like `ssh -R`, which maps
  ## one remote port to one fixed local target).
  dialAndBridge(loop, mux, ev.localId, host, port, flush, onBridge, onError)

# ── remote forwarding (`ssh -R` shape, slice B) ─────────────────────────

type
  TcpipForwardPolicy* = proc(host: string, port: int): bool {.closure.}
    ## Allow binding `host:port` for a remote forward. nil denies
    ## everything (default deny). Port 0 asks for server allocation.

  ForwardListener* = ref object
    ## One live requested forward: a powpow listener plus the channels
    ## opened for its accepted sockets. Owned by the app (e.g. keyed by
    ## "host:bound" in a per-connection table); route cevOpened /
    ## cevOpenFailure for its channels via `routeForwardedTcpip`, and
    ## answer cancel requests from the table.
    mux*: ptr ChannelMux
    tcp*: TcpServer
    host*: string ## requested bind address
    port*: int ## requested bind port (0 = allocate)
    bound*: int ## actual bound port (reported in SUCCESS)
    flush*: proc() {.closure.}
    onBridge*: proc(b: ForwardBridge) {.closure.}
    onError*: proc(msg: string) {.closure.}
    pending*: Table[uint32, Connection] ## opened, awaiting client confirm
    pendingBuf*: Table[uint32, seq[byte]] ## early socket bytes per pending
    sockBridges*: Table[uint, ForwardBridge] ## confirmed, keyed by conn
    chBridges*: Table[uint32, ForwardBridge] ## confirmed, keyed by channel
    closed*: bool

proc connKey(conn: Connection): uint {.inline.} =
  cast[uint](cast[pointer](conn))

proc listenerShip(l: ForwardListener) =
  if l.flush != nil:
    l.flush()

proc forgetBridge(l: ForwardListener, b: ForwardBridge) =
  ## Drop a dead bridge from the listener tables (closeBoth already ran).
  l.chBridges.del(b.chId)
  if b.conn != nil:
    l.sockBridges.del(connKey(b.conn))

proc closeListener*(l: ForwardListener) =
  ## Idempotent teardown: stop listening and drop pending opens (denied
  ## so the peer's channels don't hang). Established bridges keep
  ## working — their socket callbacks check the bridge tables first and
  ## never depend on the listener staying open — until either side
  ## closes; the app may also close them via its own onBridge table.
  if l.closed:
    return
  l.closed = true
  try: l.tcp.close()
  except CatchableError: discard
  for chId, conn in l.pending:
    try: conn.close()
    except CatchableError: discard
    try:
      l.mux[].denyChannel(chId, OpenAdminProhibited, "forward closed")
    except SshChannelError:
      discard
  l.pending.clear()
  l.pendingBuf.clear()
  l.listenerShip()

proc netPort(p: uint16): int {.inline.} =
  ## Network-order uint16 to host int (byte swap is its own inverse).
  int((p shr 8) or ((p shl 8) and 0xFF00'u16))

proc sockPort(sa: Sockaddr_storage): int =
  ## Local/peer port from a raw socket address; -1 when unknown.
  let fam = int(cast[ptr uposix.Sockaddr](unsafeAddr sa).sa_family)
  if fam == int(uposix.AF_INET):
    let sin = cast[ptr uposix.Sockaddr_in](unsafeAddr sa)
    result = netPort(sin.sin_port)
  elif fam == int(uposix.AF_INET6):
    let sin6 = cast[ptr uposix.Sockaddr_in6](unsafeAddr sa)
    result = netPort(sin6.sin6_port)
  else:
    result = -1

proc boundTcpPort*(srv: TcpServer): int =
  ## Actual local port of a listening server (for port-0 allocation,
  ## reported back in the tcpip-forward SUCCESS reply).
  var sa: Sockaddr_storage
  var len = SockLen(sizeof(sa))
  if getsockname(srv.fd, cast[ptr uposix.Sockaddr](addr sa),
      addr len) != 0:
    raise newException(OSError, "getsockname failed")
  result = sockPort(sa)
  if result < 0:
    raise newException(OSError, "unexpected socket family")

proc routeForwardedTcpip*(l: ForwardListener, ev: ChanEvent): bool =
  ## Route a cevOpened / cevOpenFailure for one of this listener's
  ## channels. Returns true when the event belonged to it. On confirm,
  ## replays any socket bytes that arrived early, then bridges; on
  ## refusal, drops the socket. Prefer `routeChannel`, which also
  ## handles data/EOF/close for established bridges.
  if ev.kind == cevOpened:
    if l.closed or ev.localId notin l.pending:
      return false
    let conn = l.pending[ev.localId]
    l.pending.del(ev.localId)
    let early =
      if ev.localId in l.pendingBuf:
        l.pendingBuf[ev.localId]
      else:
        @[]
    l.pendingBuf.del(ev.localId)
    let b = newForwardBridge(l.mux, ev.localId, conn, l.flush)
    l.sockBridges[connKey(conn)] = b
    l.chBridges[ev.localId] = b
    if l.onBridge != nil:
      l.onBridge(b)
    if early.len > 0:
      b.pumpSocketData(early)
    return true
  if ev.kind == cevOpenFailure:
    if l.closed or ev.localId notin l.pending:
      return false
    let conn = l.pending[ev.localId]
    l.pending.del(ev.localId)
    l.pendingBuf.del(ev.localId)
    try: conn.close()
    except CatchableError: discard
    return true
  return false

proc routeChannel*(l: ForwardListener, ev: ChanEvent): bool =
  ## Route any channel event belonging to this listener: pending opens
  ## via routeForwardedTcpip, data/EOF/close into the established
  ## bridge. Works for established bridges even after `closeListener`
  ## (cancel stops new accepts, not live streams). Returns true when
  ## the event belonged here.
  case ev.kind
  of cevOpened, cevOpenFailure:
    result = l.routeForwardedTcpip(ev)
  of cevData:
    if ev.localId in l.chBridges:
      l.chBridges[ev.localId].pumpChannelData(ev.data)
      result = true
  of cevEof:
    if ev.localId in l.chBridges:
      l.chBridges[ev.localId].pumpChannelEof()
      result = true
  of cevClose:
    if ev.localId in l.chBridges:
      let b = l.chBridges[ev.localId]
      b.pumpChannelClose()
      l.forgetBridge(b)
      result = true
  else:
    discard

proc serveTcpipForward*(loop: Loop, mux: ptr ChannelMux, ev: ChanEvent,
    policy: TcpipForwardPolicy,
    flush: proc() {.closure.},
    onBridge: proc(b: ForwardBridge) {.closure.},
    onError: proc(msg: string) {.closure.} = nil): ForwardListener =
  ## Handle one incoming tcpip-forward request: policy-check, then
  ## listen. Denied (nil policy counts as deny-all) -> FAILURE, except
  ## fire-and-forget requests (wantReply=false) which get no reply at
  ## all per RFC 4254 §4. A fire-and-forget port-0 allocation is
  ## declined (reported via onError): without a reply the client could
  ## never learn the bound port, so the forward would be unusable.
  ## Allowed -> `TcpServer.listen`; bind failure -> FAILURE (onError
  ## only, when no reply is wanted). Success -> SUCCESS with the bound
  ## port (equals the request except for port 0), omitted entirely when
  ## silent, and a live listener. Accepted sockets open forwarded-tcpip toward
  ## the client immediately; bytes arriving before the client confirms
  ## are buffered (bounded by MaxPendingSend) and replayed on confirm,
  ## and confirmed streams route through the listener's bridge tables
  ## (see `routeChannel`) even after the listener closes. Returns nil on
  ## deny/failure. Answer cancel-tcpip-forward from the app's listener
  ## table with `closeListener` + `answerCancelTcpipForward`.
  let host = ev.fwdHost
  let port = int(ev.fwdPort)
  let silent = not ev.wantReply
  if silent and port == 0:
    # Nowhere to report the allocation: decline without a reply.
    if onError != nil:
      onError("tcpip-forward without reply needs an explicit port")
    return nil
  var allowed = false
  if policy != nil:
    try:
      allowed = policy(host, port)
    except CatchableError as e:
      if onError != nil:
        onError("forward policy: " & e.msg)
  if not allowed:
    if not silent:
      mux[].answerTcpipForward(false)
      flush()
    elif onError != nil:
      onError("forward denied: " & host & ":" & $port)
    return nil
  var l = ForwardListener(mux: mux, host: host, port: port,
    flush: flush, onBridge: onBridge, onError: onError,
    pending: initTable[uint32, Connection](),
    pendingBuf: initTable[uint32, seq[byte]](),
    sockBridges: initTable[uint, ForwardBridge](),
    chBridges: initTable[uint32, ForwardBridge]())
  let li = l
  li.tcp = newTcpServer(loop,
    onData = proc(conn: Connection, data: openArray[byte]) =
      let key = connKey(conn)
      if key in li.sockBridges:
        # Established: the bridge pumps directly, even after the
        # listener closed (cancel stops accepts, not live streams).
        li.sockBridges[key].pumpSocketData(data)
        return
      if li.closed:
        return
      # Find the pending channel for this socket (linear scan: pending
      # count is tiny next to an RTT).
      var chId = high(uint32)
      for id, c in li.pending:
        if c == conn:
          chId = id
          break
      if chId == high(uint32):
        return # unknown socket: drop
      if data.len == 0:
        return
      if chId in li.pendingBuf:
        if li.pendingBuf[chId].len + data.len > MaxPendingSend:
          li.pending.del(chId)
          li.pendingBuf.del(chId)
          try: conn.close()
          except CatchableError: discard
          try:
            li.mux[].denyChannel(chId, OpenResourceShortage, "overflow")
          except SshChannelError:
            discard
          li.listenerShip()
          return
        let off = li.pendingBuf[chId].len
        li.pendingBuf[chId].setLen(off + data.len)
        copyMem(addr li.pendingBuf[chId][off], unsafeAddr data[0], data.len)
      else:
        li.pendingBuf[chId] = @data
    ,
    onAccept = proc(conn: Connection) =
      if li.closed:
        try: conn.close()
        except CatchableError: discard
        return
      var originHost = ""
      try:
        originHost = conn.getClientIp()
      except CatchableError:
        originHost = ""
      var originPort = 0
      try:
        let p = sockPort(conn.getClientSockAddr())
        if p >= 0:
          originPort = p
      except CatchableError:
        discard
      let chId = li.mux[].openForwardedTcpipChannel(li.host, li.bound,
        originHost, originPort)
      li.pending[chId] = conn
      li.listenerShip()
    ,
    onClose = proc(conn: Connection) =
      let key = connKey(conn)
      if key in li.sockBridges:
        # Established: the bridge owns teardown now.
        let b = li.sockBridges[key]
        li.sockBridges.del(key)
        b.pumpSocketClosed()
        li.forgetBridge(b)
        return
      if li.closed:
        return
      # Find and drop the pending open (confirmed channels route their
      # own onClose through their bridge).
      var chId = high(uint32)
      for id, c in li.pending:
        if c == conn:
          chId = id
          break
      if chId == high(uint32):
        return
      li.pending.del(chId)
      li.pendingBuf.del(chId)
      try:
        li.mux[].denyChannel(chId, OpenConnectFailed, "target went away")
      except SshChannelError:
        discard
      li.listenerShip()
  )
  try:
    li.tcp.listen(host, port)
  except CatchableError as e:
    if onError != nil:
      onError("forward listen " & host & ":" & $port & ": " & e.msg)
    if not silent:
      mux[].answerTcpipForward(false)
      flush()
    return nil
  try:
    li.bound = boundTcpPort(li.tcp)
  except OSError as e:
    if onError != nil:
      onError("forward bound port: " & e.msg)
    try: li.tcp.close()
    except CatchableError: discard
    if not silent:
      mux[].answerTcpipForward(false)
      flush()
    return nil
  if not silent:
    mux[].answerTcpipForward(true, li.bound)
    flush()
  return li
