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
  w.writeString("forwarded-tcpip")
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
