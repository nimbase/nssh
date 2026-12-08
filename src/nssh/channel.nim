# SSH connection channels (RFC 4254): session open, requests (exec/shell/
# pty-req/env/exit-status), data with window flow control, eof/close.
#
# Same outbox style as session/auth: feed inbound payloads, take response
# payloads, send them with `session.sendPayload`.

import std/tables

import nssh/codec

const
  MsgChannelOpen* = 90'u8
  MsgChannelOpenConfirmation* = 91'u8
  MsgChannelOpenFailure* = 92'u8
  MsgChannelWindowAdjust* = 93'u8
  MsgChannelData* = 94'u8
  MsgChannelExtendedData* = 95'u8
  MsgChannelEof* = 96'u8
  MsgChannelClose* = 97'u8
  MsgChannelRequest* = 98'u8
  MsgChannelSuccess* = 99'u8
  MsgChannelFailure* = 100'u8

  MsgGlobalRequest* = 80'u8
  MsgRequestSuccess* = 81'u8
  MsgRequestFailure* = 82'u8

  # Transport keepalives (RFC 4253 §11) that may arrive on the connection
  # stream; surfaced as packets by session, ignored here.
  MsgIgnore* = 2'u8
  MsgDebug* = 4'u8

  # Reply for unimplemented packet types (RFC 4253 §11.4). Private: the
  # sequence number comes from the caller (session stamps evPacket).
  MsgUnimplemented = 3'u8

  OpenAdminProhibited* = 1'u32
  OpenConnectFailed* = 2'u32
  OpenUnknownType* = 3'u32
  OpenResourceShortage* = 4'u32

  DefaultWindow* = 1_048_576'u32
  DefaultMaxPacket* = 32_768'u32

  # Cap on bytes stashed per channel while the peer's window is shut.
  # sendData auto-queues overflow instead of dropping it, so without a
  # bound a stalled peer means unbounded growth. Bulk senders should
  # pace on cevWindowAdjust instead of leaning on this.
  MaxPendingSend* = 4 * 1024 * 1024

type
  SshChannelError* = object of ValueError

  ChanState* = enum
    chOpening, chOpen, chEofReceived, chClosed

  Channel* = object
    localId*: uint32
    remoteId*: uint32
    hasRemote*: bool
    localWindow*: uint32   ## how much the peer may still send us
    localMaxPkt*: uint32
    remoteWindow*: uint32  ## how much we may still send
    remoteMaxPkt*: uint32
    pendingSend*: seq[byte] ## accepted but unframed (window shut)
    pendingExt*: seq[byte]  ## same, for extended (stderr) data
    pendingExtType*: uint32 ## dataType tag for the extended stash
    state*: ChanState
    eofSent*: bool
    closeSent*: bool

  ChanEventKind* = enum
    cevOpened, cevOpenFailure, cevData, cevExtendedData, cevEof, cevClose,
    cevExec, cevShell, cevEnv, cevPty, cevExitStatus, cevExitSignal,
    cevWindowChange, cevSignal, cevSubsystem, cevWindowAdjust,
    cevRequestOk, cevRequestFail, cevGlobalRequest, cevDirectTcpip,
    cevTcpipForward, cevCancelTcpipForward, cevForwardedTcpip,
    cevGlobalOk, cevGlobalFail

  ChanEvent* = object
    kind*: ChanEventKind
    localId*: uint32
    data*: seq[byte]
    dataType*: uint32
    text*: string
    text2*: string
    status*: uint32 ## exit-status, WINDOW_ADJUST inc, OPEN_FAILURE
      ## reason on cevOpenFailure, bound port on cevGlobalOk
    cols*: uint32
    rows*: uint32
    widthPx*: uint32
    heightPx*: uint32
    fwdHost*: string ## direct-tcpip target / tcpip-forward bind address /
      ## forwarded-tcpip connected host
    fwdPort*: uint32 ## direct-tcpip target port / tcpip-forward bind
      ## port / forwarded-tcpip connected port
    originHost*: string ## direct-tcpip / forwarded-tcpip originator address
    originPort*: uint32 ## direct-tcpip / forwarded-tcpip originator port
    wantReply*: bool ## global/channel request expects a reply

  ChannelMux* = object
    isServer*: bool
    channels*: Table[uint32, Channel]
    nextId*: uint32
    outbox*: seq[seq[byte]]

proc initMux*(isServer: bool): ChannelMux =
  result.isServer = isServer
  result.channels = initTable[uint32, Channel]()
  result.nextId = 0

proc takeOutbox*(m: var ChannelMux): seq[seq[byte]] =
  result = m.outbox
  m.outbox = @[]

proc get(m: ChannelMux, id: uint32): Channel =
  if id notin m.channels:
    raise newException(SshChannelError, "ssh channel: unknown id")
  result = m.channels[id]

# ── senders ─────────────────────────────────────────────────────────────────

proc openSessionChannel*(m: var ChannelMux): uint32 =
  ## Client: open a session channel. Returns the local id.
  let id = m.nextId
  inc m.nextId
  m.channels[id] = Channel(localId: id, localWindow: DefaultWindow,
    localMaxPkt: DefaultMaxPacket, state: chOpening)
  var w = initWriter()
  w.writeByte(MsgChannelOpen)
  w.writeString("session")
  w.writeUint32(id)
  w.writeUint32(DefaultWindow)
  w.writeUint32(DefaultMaxPacket)
  m.outbox.add(w.toBytes())
  result = id

proc openDirectTcpipChannel*(m: var ChannelMux, host: string, port: int,
    originHost = "127.0.0.1", originPort = 0): uint32 =
  ## Client: open a direct-tcpip channel (RFC 4254 §7.2, `ssh -L` shape).
  ## Returns the local id; the server replies OPEN_CONFIRMATION (cevOpened)
  ## or OPEN_FAILURE (cevOpenFailure with the reason in `status`).
  let id = m.nextId
  inc m.nextId
  m.channels[id] = Channel(localId: id, localWindow: DefaultWindow,
    localMaxPkt: DefaultMaxPacket, state: chOpening)
  var w = initWriter()
  w.writeByte(MsgChannelOpen)
  w.writeString("direct-tcpip")
  w.writeUint32(id)
  w.writeUint32(DefaultWindow)
  w.writeUint32(DefaultMaxPacket)
  w.writeString(host)
  w.writeUint32(uint32(port))
  w.writeString(originHost)
  w.writeUint32(uint32(originPort))
  m.outbox.add(w.toBytes())
  result = id

proc confirmChannel*(m: var ChannelMux, id: uint32) =
  ## Server: accept a pending (chOpening) channel open, e.g. direct-tcpip
  ## after the policy check and target dial succeed.
  var c = m.get(id)
  if c.state != chOpening or not c.hasRemote:
    raise newException(SshChannelError, "ssh channel: nothing to confirm")
  var w = initWriter()
  w.writeByte(MsgChannelOpenConfirmation)
  w.writeUint32(c.remoteId)
  w.writeUint32(c.localId)
  w.writeUint32(DefaultWindow)
  w.writeUint32(DefaultMaxPacket)
  m.outbox.add(w.toBytes())
  c.state = chOpen
  m.channels[id] = c

proc denyChannel*(m: var ChannelMux, id: uint32, reason = OpenAdminProhibited,
    description = "prohibited") =
  ## Server: refuse a pending (chOpening) channel open with OPEN_FAILURE.
  var c = m.get(id)
  if c.state != chOpening or not c.hasRemote:
    raise newException(SshChannelError, "ssh channel: nothing to deny")
  var w = initWriter()
  w.writeByte(MsgChannelOpenFailure)
  w.writeUint32(c.remoteId)
  w.writeUint32(reason)
  w.writeString(description)
  w.writeString("")
  m.outbox.add(w.toBytes())
  m.channels.del(id)

proc openForwardedTcpipChannel*(m: var ChannelMux, connectedHost: string,
    connectedPort: int, originHost = "127.0.0.1", originPort = 0): uint32 =
  ## Server: open a forwarded-tcpip channel (RFC 4254 §7.2, `ssh -R`
  ## shape) toward the client for one accepted socket on a requested
  ## forward. Returns the local id; the client confirms (cevOpened) or
  ## refuses (cevOpenFailure).
  let id = m.nextId
  inc m.nextId
  m.channels[id] = Channel(localId: id, localWindow: DefaultWindow,
    localMaxPkt: DefaultMaxPacket, state: chOpening)
  var w = initWriter()
  w.writeByte(MsgChannelOpen)
  w.writeString("forwarded-tcpip")
  w.writeUint32(id)
  w.writeUint32(DefaultWindow)
  w.writeUint32(DefaultMaxPacket)
  w.writeString(connectedHost)
  w.writeUint32(uint32(connectedPort))
  w.writeString(originHost)
  w.writeUint32(uint32(originPort))
  m.outbox.add(w.toBytes())
  result = id

proc sendGlobalRequest(m: var ChannelMux, name: string, wantReply: bool,
    body: proc(w: var Writer) {.closure.} = nil) =
  ## Client: queue a GLOBAL_REQUEST (RFC 4254 §4). Only one may be
  ## outstanding per connection: the reply is a bare SUCCESS/FAILURE
  ## with no id, so the app must correlate by order.
  var w = initWriter()
  w.writeByte(MsgGlobalRequest)
  w.writeString(name)
  w.writeBool(wantReply)
  if body != nil:
    body(w)
  m.outbox.add(w.toBytes())

proc requestTcpipForward*(m: var ChannelMux, address: string, port: int,
    wantReply = true) =
  ## Client: ask the server to listen on address:port (RFC 4254 §7.1,
  ## `ssh -R` shape). Port 0 asks the server to allocate one and report
  ## it in the SUCCESS reply (cevGlobalOk.status).
  m.sendGlobalRequest("tcpip-forward", wantReply,
    proc(w: var Writer) {.closure.} =
      w.writeString(address)
      w.writeUint32(uint32(port)))

proc requestCancelTcpipForward*(m: var ChannelMux, address: string,
    port: int, wantReply = true) =
  ## Client: release a forward previously requested with
  ## requestTcpipForward. Replies bare SUCCESS/FAILURE.
  m.sendGlobalRequest("cancel-tcpip-forward", wantReply,
    proc(w: var Writer) {.closure.} =
      w.writeString(address)
      w.writeUint32(uint32(port)))

proc answerTcpipForward*(m: var ChannelMux, ok: bool, boundPort = 0) =
  ## Server: answer a tcpip-forward request. On success with an
  ## allocated port (requested port 0), report the bound port in the
  ## SUCCESS payload per RFC 4254 §7.1. Only call when the request had
  ## wantReply=true: an unsolicited reply would be misattributed to the
  ## peer's next global request (only one may be outstanding).
  var w = initWriter()
  if ok:
    w.writeByte(MsgRequestSuccess)
    w.writeUint32(uint32(boundPort))
  else:
    w.writeByte(MsgRequestFailure)
  m.outbox.add(w.toBytes())

proc answerCancelTcpipForward*(m: var ChannelMux, ok: bool) =
  ## Server: answer a cancel-tcpip-forward request (bare
  ## SUCCESS/FAILURE). Only call when the request had wantReply=true
  ## (see answerTcpipForward).
  var w = initWriter()
  w.writeByte(if ok: MsgRequestSuccess else: MsgRequestFailure)
  m.outbox.add(w.toBytes())

proc sendRequest(m: var ChannelMux, id: uint32, name: string, wantReply: bool,
                 body: proc(w: var Writer) {.closure.} = nil) =
  let c = m.get(id)
  var w = initWriter()
  w.writeByte(MsgChannelRequest)
  w.writeUint32(c.remoteId)
  w.writeString(name)
  w.writeBool(wantReply)
  if body != nil:
    body(w)
  m.outbox.add(w.toBytes())

proc requestExec*(m: var ChannelMux, id: uint32, command: string) =
  m.sendRequest(id, "exec", true, proc(w: var Writer) {.closure.} =
    w.writeString(command))

proc requestShell*(m: var ChannelMux, id: uint32) =
  m.sendRequest(id, "shell", true)

proc requestEnv*(m: var ChannelMux, id: uint32, name, value: string,
    wantReply = true) =
  m.sendRequest(id, "env", wantReply, proc(w: var Writer) {.closure.} =
    w.writeString(name)
    w.writeString(value))

proc requestPty*(m: var ChannelMux, id: uint32, term: string,
    cols, rows, widthPx, heightPx: uint32, modes: seq[byte] = @[],
    wantReply = true) =
  ## RFC 4254 §6.2 pty-req sender (dims + modes preserved, not discarded).
  m.sendRequest(id, "pty-req", wantReply, proc(w: var Writer) {.closure.} =
    w.writeString(term)
    w.writeUint32(cols)
    w.writeUint32(rows)
    w.writeUint32(widthPx)
    w.writeUint32(heightPx)
    w.writeString(modes))

proc requestWindowChange*(m: var ChannelMux, id: uint32,
    cols, rows, widthPx, heightPx: uint32) =
  ## RFC 4254 §6.7 window-change (no reply per spec).
  m.sendRequest(id, "window-change", false,
    proc(w: var Writer) {.closure.} =
      w.writeUint32(cols)
      w.writeUint32(rows)
      w.writeUint32(widthPx)
      w.writeUint32(heightPx))

proc requestSignal*(m: var ChannelMux, id: uint32, signame: string) =
  ## RFC 4254 §6.9 signal (no reply per spec, e.g. "INT", "TERM", "WINCH").
  m.sendRequest(id, "signal", false, proc(w: var Writer) {.closure.} =
    w.writeString(signame))

proc requestSubsystem*(m: var ChannelMux, id: uint32, name: string,
    wantReply = true) =
  ## RFC 4254 §6.5 subsystem (e.g. "sftp"); peer replies SUCCESS/FAILURE.
  m.sendRequest(id, "subsystem", wantReply,
    proc(w: var Writer) {.closure.} =
      w.writeString(name))

proc sendExitSignal*(m: var ChannelMux, id: uint32, signame: string,
    coreDumped = false, message = "", language = "") =
  ## RFC 4254 §6.10 exit-signal sender (no reply per spec).
  m.sendRequest(id, "exit-signal", false,
    proc(w: var Writer) {.closure.} =
      w.writeString(signame)
      w.writeBool(coreDumped)
      w.writeString(message)
      w.writeString(language))

proc sendExitStatus*(m: var ChannelMux, id: uint32, status: uint32) =
  m.sendRequest(id, "exit-status", false, proc(w: var Writer) {.closure.} =
    w.writeUint32(status))

proc frameData(m: var ChannelMux, c: var Channel, data: openArray[byte],
    first: var int, extended = false, dataType = 0'u32) =
  ## Frame as much of data[first..^1] as window + max packet allow.
  ## Advances `first`; the caller stashes the remainder.
  while first < data.len and c.remoteWindow > 0:
    let take = min(min(data.len - first, int(c.remoteWindow)),
                   int(c.remoteMaxPkt))
    if take <= 0:
      break
    var w = initWriter()
    if extended:
      w.writeByte(MsgChannelExtendedData)
      w.writeUint32(c.remoteId)
      w.writeUint32(dataType)
    else:
      w.writeByte(MsgChannelData)
      w.writeUint32(c.remoteId)
    w.writeString(data.toOpenArray(first, first + take - 1))
    m.outbox.add(w.toBytes())
    c.remoteWindow -= uint32(take)
    first += take

proc stash(m: var ChannelMux, c: var Channel, id: uint32,
    data: openArray[byte], first: int) =
  ## Stash unframed tail so no byte is ever dropped. Bounded: a peer
  ## that never reopens its window fails fast instead of growing us.
  if first < data.len:
    if c.pendingSend.len + (data.len - first) > MaxPendingSend:
      raise newException(SshChannelError,
        "ssh channel: send stash full, peer window shut")
    let off = c.pendingSend.len
    c.pendingSend.setLen(off + (data.len - first))
    copyMem(addr c.pendingSend[off], unsafeAddr data[first],
      data.len - first)
  m.channels[id] = c

proc sendData*(m: var ChannelMux, id: uint32, data: openArray[byte]): int =
  ## Queue all of `data` (framing what the window allows now, stashing
  ## the rest) and return data.len. Stashed bytes flush automatically on
  ## WINDOW_ADJUST; bulk senders should still pace on cevWindowAdjust
  ## instead of outrunning the peer. Raises if the stash would exceed
  ## MaxPendingSend.
  var c = m.get(id)
  if c.state != chOpen and c.state != chEofReceived:
    raise newException(SshChannelError, "ssh channel: not open")
  if c.pendingSend.len > 0:
    # Older bytes first: everything joins the stash, then it drains.
    if data.len > 0:
      if c.pendingSend.len + data.len > MaxPendingSend:
        raise newException(SshChannelError,
          "ssh channel: send stash full, peer window shut")
      let off = c.pendingSend.len
      c.pendingSend.setLen(off + data.len)
      copyMem(addr c.pendingSend[off], unsafeAddr data[0], data.len)
    var first = 0
    m.frameData(c, c.pendingSend.toOpenArray(0, c.pendingSend.high), first)
    if first >= c.pendingSend.len:
      c.pendingSend.setLen(0)
    elif first > 0:
      let left = c.pendingSend.len - first
      copyMem(addr c.pendingSend[0], addr c.pendingSend[first], left)
      c.pendingSend.setLen(left)
    m.channels[id] = c
    return data.len
  var first = 0
  m.frameData(c, data, first)
  m.stash(c, id, data, first)
  result = data.len

proc flushPending(m: var ChannelMux, c: var Channel, id: uint32) =
  ## Frame stashed bytes after the window reopened. No-op when empty.
  ## Normal and extended stashes are independent streams, so each keeps
  ## its own framing (and its own tag).
  if c.pendingSend.len > 0:
    var first = 0
    m.frameData(c, c.pendingSend.toOpenArray(0, c.pendingSend.high), first)
    if first >= c.pendingSend.len:
      c.pendingSend.setLen(0) # keep capacity for reuse
    elif first > 0:
      let left = c.pendingSend.len - first
      copyMem(addr c.pendingSend[0], addr c.pendingSend[first], left)
      c.pendingSend.setLen(left)
  if c.pendingExt.len > 0:
    var first = 0
    m.frameData(c, c.pendingExt.toOpenArray(0, c.pendingExt.high), first,
      extended = true, dataType = c.pendingExtType)
    if first >= c.pendingExt.len:
      c.pendingExt.setLen(0)
    elif first > 0:
      let left = c.pendingExt.len - first
      copyMem(addr c.pendingExt[0], addr c.pendingExt[first], left)
      c.pendingExt.setLen(left)
  m.channels[id] = c

proc sendExtendedData*(m: var ChannelMux, id: uint32, dataType: uint32,
                        data: openArray[byte]): int =
  ## Same queue-all contract as sendData, for extended (stderr) data.
  ## Uses its own stash so the dataType tag survives a shut window.
  var c = m.get(id)
  if c.state != chOpen and c.state != chEofReceived:
    raise newException(SshChannelError, "ssh channel: not open")
  if c.pendingExt.len > 0:
    if dataType != c.pendingExtType:
      raise newException(SshChannelError,
        "ssh channel: extended dataType changed mid-stash")
    if data.len > 0:
      if c.pendingExt.len + data.len > MaxPendingSend:
        raise newException(SshChannelError,
          "ssh channel: send stash full, peer window shut")
      let off = c.pendingExt.len
      c.pendingExt.setLen(off + data.len)
      copyMem(addr c.pendingExt[off], unsafeAddr data[0], data.len)
    m.flushPending(c, id)
    return data.len
  c.pendingExtType = dataType
  var first = 0
  m.frameData(c, data, first, extended = true, dataType = dataType)
  if first < data.len:
    if data.len - first > MaxPendingSend:
      raise newException(SshChannelError,
        "ssh channel: send stash full, peer window shut")
    c.pendingExt.setLen(data.len - first)
    copyMem(addr c.pendingExt[0], unsafeAddr data[first],
      data.len - first)
  m.channels[id] = c
  result = data.len

proc sendEof*(m: var ChannelMux, id: uint32) =
  ## Best-effort flush of stashed bytes first (EOF must not overtake
  ## data). Bulk senders: drain via cevWindowAdjust pacing, then EOF.
  var c = m.get(id)
  if c.eofSent:
    return
  m.flushPending(c, id)
  c = m.get(id)
  var w = initWriter()
  w.writeByte(MsgChannelEof)
  w.writeUint32(c.remoteId)
  m.outbox.add(w.toBytes())
  c.eofSent = true
  m.channels[id] = c

proc sendClose*(m: var ChannelMux, id: uint32) =
  var c = m.get(id)
  if c.closeSent:
    return
  var w = initWriter()
  w.writeByte(MsgChannelClose)
  w.writeUint32(c.remoteId)
  m.outbox.add(w.toBytes())
  c.closeSent = true
  c.state = chClosed
  c.pendingSend.setLen(0) # undeliverable now; free the memory
  c.pendingExt.setLen(0)
  m.channels[id] = c

proc pendingBytes*(m: ChannelMux, id: uint32): int =
  ## Bytes stashed behind a shut peer window (normal + extended).
  ## Streaming uploaders pause when this grows and resume on
  ## `cevWindowAdjust`.
  if id notin m.channels:
    return 0
  let c = m.channels[id]
  c.pendingSend.len + c.pendingExt.len

proc maybeReap(m: var ChannelMux, id: uint32) =
  ## Drop fully-closed channels (close sent and received).
  let c = m.channels.getOrDefault(id, Channel(state: chClosed, closeSent: true))
  if c.closeSent and c.state == chClosed and id in m.channels:
    m.channels.del(id)

# ── receiver ────────────────────────────────────────────────────────────────

proc replyRequest(m: var ChannelMux, c: Channel, ok: bool) =
  var w = initWriter()
  w.writeByte(if ok: MsgChannelSuccess else: MsgChannelFailure)
  w.writeUint32(c.remoteId)
  m.outbox.add(w.toBytes())

proc replyChannelRequest*(m: var ChannelMux, id: uint32, ok: bool) =
  ## Reply SUCCESS/FAILURE to a channel request by local id (e.g. decline
  ## a subsystem with `ok=false`).
  let c = m.get(id)
  m.replyRequest(c, ok)

proc buildUnimplemented(seqno: uint32): seq[byte] =
  var w = initWriter()
  w.writeByte(MsgUnimplemented)
  w.writeUint32(seqno)
  result = w.toBytes()

proc feedInner(m: var ChannelMux, payload: openArray[byte],
               seqno: uint32): seq[ChanEvent] =
  ## Inner dispatch; raises SshChannelError/SshCodecError. Unknown packet
  ## types queue UNIMPLEMENTED (with the caller's seqno) before raising, so
  ## the peer gets its RFC 4253 §11.4 reply via takeOutbox.
  result = @[]
  if payload.len == 0:
    return
  var r = initReader(payload)
  case r.readByte()
  of MsgChannelOpen:
    let typ = r.readStringStr()
    let sender = r.readUint32()
    let win = r.readUint32()
    let maxpkt = r.readUint32()
    case typ
    of "session":
      if not m.isServer:
        raise newException(SshChannelError, "ssh channel: client got session OPEN")
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: OPEN trailing bytes")
      let id = m.nextId
      inc m.nextId
      m.channels[id] = Channel(localId: id, remoteId: sender, hasRemote: true,
        localWindow: DefaultWindow, localMaxPkt: DefaultMaxPacket,
        remoteWindow: win, remoteMaxPkt: maxpkt, state: chOpen)
      var w = initWriter()
      w.writeByte(MsgChannelOpenConfirmation)
      w.writeUint32(sender)
      w.writeUint32(id)
      w.writeUint32(DefaultWindow)
      w.writeUint32(DefaultMaxPacket)
      m.outbox.add(w.toBytes())
      result.add(ChanEvent(kind: cevOpened, localId: id))
    of "direct-tcpip":
      # RFC 4254 §7.2: host/port to connect plus originator address/port.
      # Server-only: clients never receive channel opens of this type.
      # No auto-confirm: the app policy-checks (and dials) first, then
      # answers with confirmChannel/denyChannel.
      if not m.isServer:
        raise newException(SshChannelError, "ssh channel: client got direct-tcpip")
      let host = r.readStringStr()
      let port = r.readUint32()
      let origHost = r.readStringStr()
      let origPort = r.readUint32()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: OPEN trailing bytes")
      let id = m.nextId
      inc m.nextId
      m.channels[id] = Channel(localId: id, remoteId: sender, hasRemote: true,
        localWindow: DefaultWindow, localMaxPkt: DefaultMaxPacket,
        remoteWindow: win, remoteMaxPkt: maxpkt, state: chOpening)
      result.add(ChanEvent(kind: cevDirectTcpip, localId: id, fwdHost: host,
        fwdPort: port, originHost: origHost, originPort: origPort))
    of "forwarded-tcpip":
      # RFC 4254 §7.2: a connection arrived on a requested forward.
      # Client-only (servers never receive this type). No auto-confirm:
      # the app dials its configured local target first, then answers
      # with confirmChannel/denyChannel.
      if m.isServer:
        raise newException(SshChannelError, "ssh channel: server got forwarded-tcpip")
      let connectedHost = r.readStringStr()
      let connectedPort = r.readUint32()
      let origHost = r.readStringStr()
      let origPort = r.readUint32()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: OPEN trailing bytes")
      let id = m.nextId
      inc m.nextId
      m.channels[id] = Channel(localId: id, remoteId: sender, hasRemote: true,
        localWindow: DefaultWindow, localMaxPkt: DefaultMaxPacket,
        remoteWindow: win, remoteMaxPkt: maxpkt, state: chOpening)
      result.add(ChanEvent(kind: cevForwardedTcpip, localId: id,
        fwdHost: connectedHost, fwdPort: connectedPort,
        originHost: origHost, originPort: origPort))
    else:
      # Unknown type (e.g. forwarded-tcpip, x11): the type-specific tail
      # is opaque to us — ignore it and refuse cleanly. Never raise
      # here: a peer request we simply don't serve must not kill the
      # connection's poll loop.
      var w = initWriter()
      w.writeByte(MsgChannelOpenFailure)
      w.writeUint32(sender)
      w.writeUint32(OpenUnknownType)
      w.writeString("unsupported channel type: " & typ)
      w.writeString("")
      m.outbox.add(w.toBytes())
      return
  of MsgChannelOpenConfirmation:
    let recipient = r.readUint32()
    var c = m.get(recipient)
    if c.state != chOpening:
      raise newException(SshChannelError, "ssh channel: unexpected CONFIRMATION")
    c.remoteId = r.readUint32()
    c.hasRemote = true
    c.remoteWindow = r.readUint32()
    c.remoteMaxPkt = r.readUint32()
    if not r.isExhausted():
      raise newException(SshChannelError, "ssh channel: CONFIRMATION trailing")
    c.state = chOpen
    m.channels[recipient] = c
    result.add(ChanEvent(kind: cevOpened, localId: recipient))
  of MsgChannelOpenFailure:
    let recipient = r.readUint32()
    let reason = r.readUint32()
    discard r.readStringStr() # description
    discard r.readStringStr() # language
    if recipient in m.channels:
      m.channels.del(recipient)
    result.add(ChanEvent(kind: cevOpenFailure, localId: recipient,
      status: reason))
  of MsgChannelWindowAdjust:
    let recipient = r.readUint32()
    let inc = r.readUint32()
    if not r.isExhausted():
      raise newException(SshChannelError, "ssh channel: ADJUST trailing bytes")
    var c = m.get(recipient)
    c.remoteWindow += inc
    m.channels[recipient] = c
    # Stashed bytes (if any) frame now; bulk senders learn the window
    # reopened so they can pace instead of filling the stash.
    m.flushPending(c, recipient)
    result.add(ChanEvent(kind: cevWindowAdjust, localId: recipient,
      status: inc))
  of MsgChannelData:
    let recipient = r.readUint32()
    let data = r.readString()
    if not r.isExhausted():
      raise newException(SshChannelError, "ssh channel: DATA trailing bytes")
    var c = m.get(recipient)
    if data.len > int(c.localWindow):
      raise newException(SshChannelError, "ssh channel: window exceeded")
    c.localWindow -= uint32(data.len)
    m.channels[recipient] = c
    var w = initWriter()
    w.writeByte(MsgChannelWindowAdjust)
    w.writeUint32(c.remoteId)
    w.writeUint32(uint32(data.len))
    m.outbox.add(w.toBytes())
    # Consumed immediately: re-grant what we took so streams wider
    # than one window keep flowing (bounded: one in-flight window).
    c.localWindow += uint32(data.len)
    m.channels[recipient] = c
    result.add(ChanEvent(kind: cevData, localId: recipient, data: data))
  of MsgChannelExtendedData:
    let recipient = r.readUint32()
    let dt = r.readUint32()
    let data = r.readString()
    if not r.isExhausted():
      raise newException(SshChannelError, "ssh channel: EXTENDED trailing")
    var c = m.get(recipient)
    if data.len > int(c.localWindow):
      raise newException(SshChannelError, "ssh channel: window exceeded")
    c.localWindow -= uint32(data.len)
    m.channels[recipient] = c
    var w = initWriter()
    w.writeByte(MsgChannelWindowAdjust)
    w.writeUint32(c.remoteId)
    w.writeUint32(uint32(data.len))
    m.outbox.add(w.toBytes())
    c.localWindow += uint32(data.len) # re-grant: consumed immediately
    m.channels[recipient] = c
    result.add(ChanEvent(kind: cevExtendedData, localId: recipient,
                         dataType: dt, data: data))
  of MsgChannelEof:
    let recipient = r.readUint32()
    if not r.isExhausted():
      raise newException(SshChannelError, "ssh channel: EOF trailing bytes")
    var c = m.get(recipient)
    c.state = chEofReceived
    m.channels[recipient] = c
    result.add(ChanEvent(kind: cevEof, localId: recipient))
  of MsgChannelClose:
    let recipient = r.readUint32()
    if not r.isExhausted():
      raise newException(SshChannelError, "ssh channel: CLOSE trailing bytes")
    if recipient in m.channels:
      var c = m.channels[recipient]
      if not c.closeSent:
        var w = initWriter()
        w.writeByte(MsgChannelClose)
        w.writeUint32(c.remoteId)
        m.outbox.add(w.toBytes())
        c.closeSent = true
      c.state = chClosed
      m.channels[recipient] = c
      m.maybeReap(recipient)
    result.add(ChanEvent(kind: cevClose, localId: recipient))
  of MsgChannelRequest:
    let recipient = r.readUint32()
    let name = r.readStringStr()
    let wantReply = r.readBool()
    let c = m.get(recipient)
    case name
    of "exec":
      let cmd = r.readStringStr()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: exec trailing bytes")
      if wantReply:
        m.replyRequest(c, true)
      result.add(ChanEvent(kind: cevExec, localId: recipient, text: cmd))
    of "shell":
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: shell trailing bytes")
      if wantReply:
        m.replyRequest(c, true)
      result.add(ChanEvent(kind: cevShell, localId: recipient))
    of "env":
      let k = r.readStringStr()
      let v = r.readStringStr()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: env trailing bytes")
      if wantReply:
        m.replyRequest(c, true)
      result.add(ChanEvent(kind: cevEnv, localId: recipient, text: k, text2: v))
    of "pty-req":
      let term = r.readStringStr()
      let cols = r.readUint32()
      let rows = r.readUint32()
      let wpx = r.readUint32()
      let hpx = r.readUint32()
      let modes = r.readString()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: pty trailing bytes")
      if wantReply:
        m.replyRequest(c, true)
      result.add(ChanEvent(kind: cevPty, localId: recipient, text: term,
        cols: cols, rows: rows, widthPx: wpx, heightPx: hpx, data: modes))
    of "window-change":
      # RFC 4254 §6.7: cols rows widthPx heightPx, no reply.
      let cols = r.readUint32()
      let rows = r.readUint32()
      let wpx = r.readUint32()
      let hpx = r.readUint32()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: window-change trailing")
      if wantReply:
        m.replyRequest(c, false)
      result.add(ChanEvent(kind: cevWindowChange, localId: recipient,
        cols: cols, rows: rows, widthPx: wpx, heightPx: hpx))
    of "signal":
      # RFC 4254 §6.9: signal name, no reply.
      let signame = r.readStringStr()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: signal trailing")
      if wantReply:
        m.replyRequest(c, false)
      result.add(ChanEvent(kind: cevSignal, localId: recipient, text: signame))
    of "subsystem":
      # RFC 4254 §6.5: subsystem name. No auto-reply: the app authorizes
      # (user/group Match, unknown subsystem) and answers explicitly
      # with replyChannelRequest(id, ok). A missing reply leaves the
      # client hanging, so apps must always answer wantReply requests.
      let name = r.readStringStr()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: subsystem trailing")
      result.add(ChanEvent(kind: cevSubsystem, localId: recipient, text: name))
    of "exit-status":
      let st = r.readUint32()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: status trailing")
      result.add(ChanEvent(kind: cevExitStatus, localId: recipient, status: st))
    of "exit-signal":
      let signame = r.readStringStr()
      discard r.readBool() # core dumped
      discard r.readStringStr() # message
      discard r.readStringStr() # language
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: signal trailing")
      result.add(ChanEvent(kind: cevExitSignal, localId: recipient, text: signame))
    else:
      if wantReply:
        m.replyRequest(c, false)
  of MsgChannelSuccess:
    let recipient = r.readUint32()
    result.add(ChanEvent(kind: cevRequestOk, localId: recipient))
  of MsgChannelFailure:
    let recipient = r.readUint32()
    result.add(ChanEvent(kind: cevRequestFail, localId: recipient))
  of MsgGlobalRequest:
    # RFC 4254 §4: server announcements like hostkeys-00@openssh.com,
    # or tcpip-forward / cancel-tcpip-forward (RFC 4254 §7.1).
    # Anything unrecognized is declined when a reply is wanted and
    # surfaced to the app otherwise.
    let name = r.readStringStr()
    let wantReply = r.readBool()
    case name
    of "tcpip-forward":
      let address = r.readStringStr()
      let port = r.readUint32()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: forward trailing")
      result.add(ChanEvent(kind: cevTcpipForward, fwdHost: address,
        fwdPort: port, wantReply: wantReply))
    of "cancel-tcpip-forward":
      let address = r.readStringStr()
      let port = r.readUint32()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: forward trailing")
      result.add(ChanEvent(kind: cevCancelTcpipForward, fwdHost: address,
        fwdPort: port, wantReply: wantReply))
    else:
      if wantReply:
        var w = initWriter()
        w.writeByte(MsgRequestFailure)
        m.outbox.add(w.toBytes())
      result.add(ChanEvent(kind: cevGlobalRequest, text: name,
        wantReply: wantReply))
  of MsgRequestSuccess:
    # Reply to one of our global requests (only one may be
    # outstanding). A tcpip-forward success carries the bound port
    # (nonzero when the server allocated from port 0); other replies
    # are bare.
    var boundPort = 0'u32
    if not r.isExhausted():
      boundPort = r.readUint32()
      if not r.isExhausted():
        raise newException(SshChannelError, "ssh channel: SUCCESS trailing")
    result.add(ChanEvent(kind: cevGlobalOk, status: boundPort))
  of MsgRequestFailure:
    # Reply to one of our global requests.
    if not r.isExhausted():
      raise newException(SshChannelError, "ssh channel: FAILURE trailing")
    result.add(ChanEvent(kind: cevGlobalFail))
  of MsgIgnore, MsgDebug:
    # Transport keepalives; nothing to do.
    discard
  else:
    m.outbox.add(buildUnimplemented(seqno))
    raise newException(SshChannelError,
      "ssh channel: unexpected message " & $payload[0])

proc feed*(m: var ChannelMux, payload: openArray[byte],
           seqno: uint32): seq[ChanEvent] =
  ## Feed one inbound payload. `seqno` is the packet's sequence number
  ## (session stamps it on evPacket); used for UNIMPLEMENTED replies.
  ## Raises only SshChannelError on malformed input.
  try:
    result = feedInner(m, payload, seqno)
  except ValueError as e:
    raise newException(SshChannelError, "ssh channel: " & e.msg)
