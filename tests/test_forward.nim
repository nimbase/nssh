## TCP forwarding, slice A: direct-tcpip codec, policy, and bridging.

import std/net
import std/tables
import std/unittest

import powpow

import nssh/codec
import nssh/forward

proc openPair(): tuple[cm, sm: ChannelMux, cliId, srvId: uint32] =
  var cm = initMux(false)
  var sm = initMux(true)
  let cliId = cm.openSessionChannel()
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      discard ev
  for p in sm.takeOutbox():
    for ev in cm.feed(p, 0):
      discard ev
  assert cm.channels[cliId].state == chOpen
  var srvId = high(uint32)
  for id, c in sm.channels:
    if c.state == chOpen:
      srvId = id
  assert srvId != high(uint32)
  result = (cm, sm, cliId, srvId)

proc deliver(src: var ChannelMux, dst: var ChannelMux): seq[ChanEvent] =
  result = @[]
  for p in src.takeOutbox():
    for ev in dst.feed(p, 7):
      result.add(ev)

proc freePort(): int =
  var s = newSocket()
  s.setSockOpt(OptReuseAddr, true)
  s.bindAddr(Port(0), "127.0.0.1")
  let (_, port) = s.getLocalAddr()
  s.close()
  result = port.int

test "direct-tcpip open parses host/port/originator, no auto-confirm":
  var cm = initMux(false)
  var sm = initMux(true)
  let id = cm.openDirectTcpipChannel("example.com", 8080,
    "10.0.0.7", 54321)
  check id in cm.channels
  check cm.channels[id].state == chOpening
  var evs: seq[ChanEvent] = @[]
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      evs.add(ev)
  check evs.len == 1
  check evs[0].kind == cevDirectTcpip
  check evs[0].fwdHost == "example.com"
  check evs[0].fwdPort == 8080
  check evs[0].originHost == "10.0.0.7"
  check evs[0].originPort == 54321
  # pending: server must confirm/deny explicitly, nothing auto-queued
  check sm.channels[evs[0].localId].state == chOpening
  check sm.takeOutbox().len == 0

test "confirm opens both sides, deny carries reason":
  var cm = initMux(false)
  var sm = initMux(true)
  let id = cm.openDirectTcpipChannel("h", 80)
  var sev: ChanEvent
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      sev = ev
  sm.confirmChannel(sev.localId)
  check sm.channels[sev.localId].state == chOpen
  let back = deliver(sm, cm)
  check back.len == 1
  check back[0].kind == cevOpened
  check cm.channels[id].state == chOpen
  # second channel, denied
  let id2 = cm.openDirectTcpipChannel("blocked", 22)
  var sev2: ChanEvent
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      sev2 = ev
  sm.denyChannel(sev2.localId, OpenAdminProhibited, "nope")
  check sev2.localId notin sm.channels
  let back2 = deliver(sm, cm)
  check back2.len == 1
  check back2[0].kind == cevOpenFailure
  check back2[0].status == OpenAdminProhibited
  check id2 notin cm.channels

test "confirm/deny on settled channels raise":
  var sm = initMux(true)
  let pending = sm.openSessionChannel() # chOpening but no remote (client-style)
  expect SshChannelError:
    sm.confirmChannel(pending)
  expect SshChannelError:
    sm.denyChannel(999999'u32) # unknown id

test "session open still auto-confirms":
  let o = openPair()
  check o.cm.channels[o.cliId].state == chOpen
  check o.sm.channels[o.srvId].state == chOpen

test "unknown channel type refused cleanly, no raise":
  var cm = initMux(false)
  var sm = initMux(true)
  var w = initWriter()
  w.writeByte(MsgChannelOpen)
  w.writeString("x11")
  w.writeUint32(41)
  w.writeUint32(1_048_576)
  w.writeUint32(32_768)
  w.writeString("x") # opaque type-specific tail, ignored
  let evs = sm.feed(w.toBytes(), 3)
  check evs.len == 0
  let box = sm.takeOutbox()
  check box.len == 1
  var r = initReader(box[0])
  check r.readByte() == MsgChannelOpenFailure
  check r.readUint32() == 41
  check r.readUint32() == OpenUnknownType

test "nil policy denies with administratively-prohibited":
  var cm = initMux(false)
  var sm = initMux(true)
  let id = cm.openDirectTcpipChannel("h", 80)
  var sev: ChanEvent
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      sev = ev
  var loop = newLoop()
  var bridged = 0
  var got: seq[ChanEvent] = @[]
  proc flushIt() =
    for p in sm.takeOutbox():
      for ev in cm.feed(p, 0):
        got.add(ev)
  proc bridgeIt(b: ForwardBridge) =
    inc bridged
  serveDirectTcpip(loop, addr sm, sev, nil, flushIt, bridgeIt)
  check bridged == 0
  check sev.localId notin sm.channels # refused server-side
  check got.len == 1
  check got[0].kind == cevOpenFailure
  check got[0].localId == id
  check got[0].status == OpenAdminProhibited
  check id notin cm.channels
  loop.close()

test "dial failure denies with connect-failed":
  var cm = initMux(false)
  var sm = initMux(true)
  let dead = freePort() # nothing listening
  let id = cm.openDirectTcpipChannel("127.0.0.1", dead)
  var sev: ChanEvent
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      sev = ev
  var loop = newLoop()
  var got: seq[ChanEvent] = @[]
  var diags: seq[string] = @[]
  proc flushDead() =
    for p in sm.takeOutbox():
      for ev in cm.feed(p, 0):
        got.add(ev)
  proc noBridge(b: ForwardBridge) =
    doAssert false, "must not bridge a dead target"
  proc logDiag(m: string) =
    diags.add(m)
  serveDirectTcpip(loop, addr sm, sev,
    proc(h: string, p: int): bool = true, flushDead, noBridge, logDiag)
  for _ in 0 ..< 200:
    loop.poll(25)
    if got.len > 0:
      break
  check got.len == 1
  check got[0].kind == cevOpenFailure
  check got[0].localId == id
  check got[0].status == OpenConnectFailed
  check diags.len > 0
  loop.close()

test "bridge channel data with dead socket tears down":
  var (cm, sm, cliId, srvId) = openPair()
  let b = newForwardBridge(addr sm, srvId, nil, nil)
  b.pumpChannelData(@[1'u8, 2, 3])
  check b.closed
  check sm.takeOutbox().len == 2 # EOF + CLOSE

test "bridge socket close EOFs and closes the channel":
  var (cm, sm, cliId, srvId) = openPair()
  var got: seq[ChanEvent] = @[]
  let b = newForwardBridge(addr sm, srvId, nil,
    proc() =
      for p in sm.takeOutbox():
        for ev in cm.feed(p, 0):
          got.add(ev))
  b.pumpSocketClosed()
  check b.closed
  check got.len == 2
  check got[0].kind == cevEof
  check got[1].kind == cevClose
  # second close from either side is a no-op, no packet storm
  b.pumpSocketClosed()
  b.pumpChannelClose()
  check sm.takeOutbox().len == 0

test "bridge overflow on shut window tears down instead of growing":
  var (cm, sm, cliId, srvId) = openPair()
  var c = sm.channels[srvId]
  c.remoteWindow = 0 # peer grants nothing
  sm.channels[srvId] = c
  var flushed = 0
  let b = newForwardBridge(addr sm, srvId, nil,
    proc() = inc flushed)
  var blob = newSeq[byte](MaxPendingSend + 1_000_000)
  b.pumpSocketData(blob)
  check b.closed
  check flushed == 1
  check sm.takeOutbox().len == 2 # EOF + CLOSE, no unbounded stash

test "loopback: channel bridged to real TCP echo, half-close survives":
  var loop = newLoop()
  let echoPort = freePort()
  var echoConn: Connection = nil
  let echoSrv = newTcpServer(loop,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data),
    onAccept = proc(conn: Connection) =
      echoConn = conn)
  echoSrv.listen("127.0.0.1", echoPort)
  var cm = initMux(false)
  var sm = initMux(true)
  let dialId = cm.openDirectTcpipChannel("127.0.0.1", echoPort,
    "127.0.0.1", 1111)
  var sev: ChanEvent
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      sev = ev
  check sev.kind == cevDirectTcpip
  check sev.fwdPort == uint32(echoPort)
  var cliEvs: seq[ChanEvent] = @[]
  var seen = 0
  var bridges: seq[ForwardBridge] = @[]
  proc flushLoop() =
    for p in sm.takeOutbox():
      for ev in cm.feed(p, 0):
        cliEvs.add(ev)
  proc keepBridge(b: ForwardBridge) =
    bridges.add(b)
  serveDirectTcpip(loop, addr sm, sev,
    proc(h: string, p: int): bool = true, flushLoop, keepBridge)
  for _ in 0 ..< 200:
    loop.poll(25)
    if cliEvs.len > 0:
      break
  check cliEvs.len == 1
  check cliEvs[0].kind == cevOpened
  check bridges.len == 1
  seen = cliEvs.len
  let b = bridges[0]
  # client -> target -> client round trip through the bridge
  discard cm.sendData(dialId, @[byte('h'), byte('i')])
  var echoed: seq[byte] = @[]
  for _ in 0 ..< 200:
    for p in cm.takeOutbox():
      for ev in sm.feed(p, 0):
        if ev.kind == cevData:
          b.pumpChannelData(ev.data)
    loop.poll(25)
    while seen < cliEvs.len:
      if cliEvs[seen].kind == cevData:
        echoed.add(cliEvs[seen].data)
      inc seen
    if echoed == @[byte('h'), byte('i')]:
      break
  check echoed == @[byte('h'), byte('i')]
  # peer half-closes: the socket half-closes too, the echo target sees
  # EOF and (like most servers) closes, and the peer must see EOF+CLOSE
  cm.sendEof(dialId)
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      if ev.kind == cevEof:
        b.pumpChannelEof()
  var sawEof = false
  var sawClose = false
  for _ in 0 ..< 200:
    loop.poll(25)
    while seen < cliEvs.len:
      if cliEvs[seen].kind == cevEof:
        sawEof = true
      if cliEvs[seen].kind == cevClose:
        sawClose = true
      inc seen
    if sawEof and sawClose:
      break
  check sawEof
  check sawClose
  check b.closed
  # peer CLOSE after our EOF+CLOSE is a no-op, no packet storm
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      if ev.kind == cevClose:
        b.pumpChannelClose()
  check sm.takeOutbox().len == 0
  echoSrv.close()
  loop.close()

# ── slice B: remote forwarding (`ssh -R` shape) ─────────────────────────

test "tcpip-forward request parses address, port, wantReply":
  var cm = initMux(false)
  var sm = initMux(true)
  cm.requestTcpipForward("127.0.0.1", 4022)
  var evs: seq[ChanEvent] = @[]
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      evs.add(ev)
  check evs.len == 1
  check evs[0].kind == cevTcpipForward
  check evs[0].fwdHost == "127.0.0.1"
  check evs[0].fwdPort == 4022
  check evs[0].wantReply
  check sm.takeOutbox().len == 0 # app answers explicitly
  cm.requestCancelTcpipForward("127.0.0.1", 4022)
  evs.setLen(0)
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      evs.add(ev)
  check evs.len == 1
  check evs[0].kind == cevCancelTcpipForward
  check evs[0].fwdHost == "127.0.0.1"
  check evs[0].fwdPort == 4022

test "forward answers decode: bound port or bare, failure":
  var cm = initMux(false)
  var sm = initMux(true)
  sm.answerTcpipForward(true, 4222)
  var evs: seq[ChanEvent] = @[]
  for p in sm.takeOutbox():
    for ev in cm.feed(p, 0):
      evs.add(ev)
  check evs.len == 1
  check evs[0].kind == cevGlobalOk
  check evs[0].status == 4222
  # bare SUCCESS (servers that report no port) decodes to 0
  var w = initWriter()
  w.writeByte(MsgRequestSuccess)
  for ev in cm.feed(w.toBytes(), 1):
    evs.add(ev)
  check evs[^1].kind == cevGlobalOk
  check evs[^1].status == 0
  sm.answerTcpipForward(false)
  evs.setLen(0)
  for p in sm.takeOutbox():
    for ev in cm.feed(p, 0):
      evs.add(ev)
  check evs.len == 1
  check evs[0].kind == cevGlobalFail
  sm.answerCancelTcpipForward(true)
  evs.setLen(0)
  for p in sm.takeOutbox():
    for ev in cm.feed(p, 0):
      evs.add(ev)
  check evs.len == 1
  check evs[^1].kind == cevGlobalOk

test "forwarded-tcpip opens only on client mux":
  var cm = initMux(false)
  var sm = initMux(true)
  discard sm.openForwardedTcpipChannel("127.0.0.1", 8080,
    "10.0.0.9", 5000)
  var evs: seq[ChanEvent] = @[]
  for p in sm.takeOutbox():
    for ev in cm.feed(p, 0):
      evs.add(ev)
  check evs.len == 1
  check evs[0].kind == cevForwardedTcpip
  check evs[0].fwdHost == "127.0.0.1"
  check evs[0].fwdPort == 8080
  check evs[0].originHost == "10.0.0.9"
  check evs[0].originPort == 5000
  check cm.channels[evs[0].localId].state == chOpening
  check cm.takeOutbox().len == 0 # app confirms explicitly
  cm.confirmChannel(evs[0].localId)
  var back: seq[ChanEvent] = @[]
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      back.add(ev)
  check back.len == 1
  check back[0].kind == cevOpened
  # wrong sides raise instead of misrouting
  var sm2 = initMux(true)
  discard sm2.openForwardedTcpipChannel("h", 1)
  expect SshChannelError:
    for p in sm2.takeOutbox():
      discard sm.feed(p, 0) # server got forwarded-tcpip
  var cm2 = initMux(false)
  let d = cm2.openDirectTcpipChannel("h", 1)
  expect SshChannelError:
    for p in cm2.takeOutbox():
      discard cm.feed(p, 0) # client got direct-tcpip
  check d in cm2.channels # refused at parse, channel untouched

test "serveTcpipForward denies without policy":
  var sm = initMux(true)
  var loop = newLoop()
  let ev = ChanEvent(kind: cevTcpipForward, fwdHost: "127.0.0.1",
    fwdPort: 4022, wantReply: true)
  var answered: seq[ChanEvent] = @[]
  var cm = initMux(false)
  proc fl() =
    for p in sm.takeOutbox():
      for e in cm.feed(p, 0):
        answered.add(e)
  proc noBridge(b: ForwardBridge) =
    doAssert false, "denied forward must not bridge"
  let l = serveTcpipForward(loop, addr sm, ev, nil, fl, noBridge)
  check l == nil
  check answered.len == 1
  check answered[0].kind == cevGlobalFail
  loop.close()

test "serveTcpipForward serves fire-and-forget explicit ports silently":
  var sm = initMux(true)
  var cm = initMux(false)
  var loop = newLoop()
  let reqPort = freePort()
  cm.requestTcpipForward("127.0.0.1", reqPort, wantReply = false)
  var sev: ChanEvent
  for p in cm.takeOutbox():
    for ev in sm.feed(p, 0):
      sev = ev
  check sev.kind == cevTcpipForward
  check not sev.wantReply
  var srvEvts: seq[ChanEvent] = @[]
  var notes: seq[string] = @[]
  proc fl() =
    for p in sm.takeOutbox():
      for e in cm.feed(p, 0):
        srvEvts.add(e)
  proc ignBridge(b: ForwardBridge) = discard
  proc note(m: string) = notes.add(m)
  let l = serveTcpipForward(loop, addr sm, sev,
    proc(h: string, p: int): bool = true, fl, ignBridge, note)
  check l != nil
  check l.bound == reqPort
  check srvEvts.len == 0 # no reply whatsoever per wantReply=false
  # ... yet the forward is live: an originator gets a channel open
  var gotOpen = false
  loop.connect("127.0.0.1", reqPort,
    onConnect = proc(c: Connection) =
      discard c.send(@[byte('x')]),
    onData = proc(c: Connection, d: openArray[byte]) = discard,
    onError = proc(e: string) =
      doAssert false, "silent forward must accept: " & e)
  for _ in 0 ..< 200:
    loop.poll(25)
    for e in srvEvts:
      if e.kind == cevForwardedTcpip:
        gotOpen = true
    if gotOpen:
      break
  check gotOpen
  check srvEvts.len == 1 # just the open: still no global reply
  l.closeListener()
  loop.close()

test "fire-and-forget port 0 is declined without a reply":
  var sm = initMux(true)
  var loop = newLoop()
  let ev = ChanEvent(kind: cevTcpipForward, fwdHost: "127.0.0.1",
    fwdPort: 0, wantReply: false)
  var notes: seq[string] = @[]
  var answered = 0
  proc fl() =
    for p in sm.takeOutbox():
      inc answered
  let l = serveTcpipForward(loop, addr sm, ev,
    proc(h: string, p: int): bool = true, fl,
    proc(b: ForwardBridge) = discard,
    proc(m: string) = notes.add(m))
  check l == nil
  check answered == 0
  check notes.len == 1
  loop.close()

test "serveTcpipForward listens, allocates port 0, reports bound":
  var sm = initMux(true)
  var cm = initMux(false)
  var loop = newLoop()
  let reqPort = freePort()
  let ev = ChanEvent(kind: cevTcpipForward, fwdHost: "127.0.0.1",
    fwdPort: uint32(reqPort), wantReply: true)
  var answered: seq[ChanEvent] = @[]
  proc fl() =
    for p in sm.takeOutbox():
      for e in cm.feed(p, 0):
        answered.add(e)
  proc ignBridge(b: ForwardBridge) = discard
  let l = serveTcpipForward(loop, addr sm, ev,
    proc(h: string, p: int): bool = true, fl, ignBridge)
  check l != nil
  check l.bound == reqPort
  check answered.len == 1
  check answered[0].kind == cevGlobalOk
  check answered[0].status == uint32(reqPort)
  # port 0 allocates and reports a real, connectable port
  let ev0 = ChanEvent(kind: cevTcpipForward, fwdHost: "127.0.0.1",
    fwdPort: 0, wantReply: true)
  answered.setLen(0)
  let l0 = serveTcpipForward(loop, addr sm, ev0,
    proc(h: string, p: int): bool = true, fl, ignBridge)
  check l0 != nil
  check l0.bound != 0
  check answered[^1].kind == cevGlobalOk
  check answered[^1].status == uint32(l0.bound)
  var connected = false
  loop.connect("127.0.0.1", l0.bound,
    onConnect = proc(c: Connection) =
      connected = true
      c.close(),
    onData = proc(c: Connection, d: openArray[byte]) = discard,
    onError = proc(e: string) =
      doAssert false, "allocated port must accept: " & e)
  for _ in 0 ..< 200:
    loop.poll(25)
    if connected:
      break
  check connected
  # unbindable address fails cleanly with FAILURE, not a raise
  let evBad = ChanEvent(kind: cevTcpipForward, fwdHost: "256.0.0.1",
    fwdPort: 9999, wantReply: true)
  answered.setLen(0)
  let lBad = serveTcpipForward(loop, addr sm, evBad,
    proc(h: string, p: int): bool = true, fl, ignBridge)
  check lBad == nil
  check answered[^1].kind == cevGlobalFail
  l.closeListener()
  l0.closeListener()
  check l.closed and l0.closed
  loop.close()

test "loopback: remote forward round trip, cancel stops accepts":
  var loop = newLoop()
  let echoPort = freePort()
  let echoSrv = newTcpServer(loop,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data))
  echoSrv.listen("127.0.0.1", echoPort)
  var cm = initMux(false)
  var sm = initMux(true)
  var cliEvs: seq[ChanEvent] = @[]
  var srvEvs: seq[ChanEvent] = @[]
  proc flushCli() =
    for p in cm.takeOutbox():
      for ev in sm.feed(p, 0):
        srvEvs.add(ev)
  proc flushSrv() =
    for p in sm.takeOutbox():
      for ev in cm.feed(p, 0):
        cliEvs.add(ev)
  var listeners: seq[ForwardListener] = @[]
  var cliBridges: seq[ForwardBridge] = @[]
  var si = 0
  var ci = 0
  proc routeSrv() =
    while si < srvEvs.len:
      let ev = srvEvs[si]
      inc si
      case ev.kind
      of cevTcpipForward:
        proc fl() = flushSrv()
        proc ob(b: ForwardBridge) = discard
        let l = serveTcpipForward(loop, addr sm, ev,
          proc(h: string, p: int): bool = true, fl, ob)
        if l != nil:
          listeners.add(l)
      of cevCancelTcpipForward:
        for l in listeners:
          if l.host == ev.fwdHost and
              (l.port == int(ev.fwdPort) or l.bound == int(ev.fwdPort)):
            l.closeListener()
            if ev.wantReply:
              sm.answerCancelTcpipForward(true)
        flushSrv()
      of cevOpened, cevOpenFailure, cevData, cevEof, cevClose:
        for l in listeners:
          if l.routeChannel(ev):
            break
        flushSrv()
      else:
        discard
  proc routeCli() =
    while ci < cliEvs.len:
      let ev = cliEvs[ci]
      inc ci
      case ev.kind
      of cevForwardedTcpip:
        proc fl() = flushCli()
        proc ob(b: ForwardBridge) =
          cliBridges.add(b)
        serveForwardedTcpip(loop, addr cm, ev, "127.0.0.1", echoPort,
          fl, ob)
      of cevData:
        for b in cliBridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelData(ev.data)
            break
        flushCli()
      of cevEof:
        for b in cliBridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelEof()
            break
      of cevClose:
        for b in cliBridges:
          if b.chId == ev.localId and not b.closed:
            b.pumpChannelClose()
            break
      else:
        discard
  proc pumpOnce() =
    loop.poll(10)
    flushCli()
    flushSrv()
    routeSrv()
    routeCli()
  # client requests the remote forward
  let fwdPort = freePort()
  cm.requestTcpipForward("127.0.0.1", fwdPort)
  var fwdOk = false
  var bound = 0
  for _ in 0 ..< 400:
    pumpOnce()
    for ev in cliEvs:
      if ev.kind == cevGlobalOk:
        fwdOk = true
        bound = int(ev.status)
    if fwdOk and listeners.len == 1:
      break
  check fwdOk
  check bound == fwdPort
  check listeners.len == 1
  check listeners[0].bound == fwdPort
  # originator connects and sends immediately (pre-confirm race:
  # bytes must buffer, then replay on confirm)
  let want = @[byte('v'), byte('i'), byte('a'), byte('-'), byte('r')]
  var back: seq[byte] = @[]
  var origDone = false
  loop.connect("127.0.0.1", bound,
    onConnect = proc(c: Connection) =
      discard c.send(want),
    onData = proc(c: Connection, d: openArray[byte]) =
      let off = back.len
      back.setLen(off + d.len)
      copyMem(addr back[off], unsafeAddr d[0], d.len)
      if back == want:
        origDone = true
        c.close(),
    onError = proc(e: string) =
      doAssert false, "originator must connect: " & e)
  for _ in 0 ..< 400:
    pumpOnce()
    if origDone:
      break
  check back == want
  # full circle closed: originator EOF tore everything down
  var cliClosed = false
  for _ in 0 ..< 200:
    pumpOnce()
    for ev in cliEvs:
      if ev.kind == cevClose:
        cliClosed = true
    if cliClosed:
      break
  check cliClosed
  # cancel stops the listener: new connects are refused
  cm.requestCancelTcpipForward("127.0.0.1", fwdPort)
  var cancelOk = false
  for _ in 0 ..< 200:
    pumpOnce()
    for ev in cliEvs:
      if ev.kind == cevGlobalOk:
        cancelOk = true
    if cancelOk:
      break
  check cancelOk
  check listeners[0].closed
  # fire-and-forget cancel: the close runs, but no answer may be queued
  # (a stray SUCCESS would corrupt the peer's next global request)
  let cliSeen = cliEvs.len
  cm.requestCancelTcpipForward("127.0.0.1", fwdPort, wantReply = false)
  for _ in 0 ..< 60:
    pumpOnce()
  check cliEvs.len == cliSeen
  check sm.takeOutbox().len == 0
  var refused = false
  loop.connect("127.0.0.1", bound,
    onConnect = proc(c: Connection) =
      c.close(),
    onData = proc(c: Connection, d: openArray[byte]) = discard,
    onError = proc(e: string) =
      refused = true)
  for _ in 0 ..< 200:
    loop.poll(25)
    if refused:
      break
  check refused
  echoSrv.close()
  loop.close()
