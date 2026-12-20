import std/strutils
import std/sequtils
import std/unittest

import nssh/session
import nssh/codec
import nssh/ciphers
import nssh/kex
import nssh/hostkeys
import nssh/transport

proc pump(cli, srv: var SshSession, chunkSize = 0,
          maxRounds = 20): tuple[cEv, sEv: seq[SessionEvent]] =
  ## Exchange outboxes until quiescent. chunkSize>0 splits writes to prove
  ## streaming reassembly (incl. through encryption).
  result.cEv = @[]
  result.sEv = @[]
  for _ in 0 ..< maxRounds:
    var moved = false
    for pkt in cli.takeOutbox():
      moved = true
      if chunkSize <= 0:
        for ev in srv.receiveBytes(pkt):
          result.sEv.add(ev)
      else:
        var i = 0
        while i < pkt.len:
          let j = min(i + chunkSize, pkt.len)
          for ev in srv.receiveBytes(pkt.toOpenArray(i, j - 1)):
            result.sEv.add(ev)
          i = j
    for pkt in srv.takeOutbox():
      moved = true
      if chunkSize <= 0:
        for ev in cli.receiveBytes(pkt):
          result.cEv.add(ev)
      else:
        var i = 0
        while i < pkt.len:
          let j = min(i + chunkSize, pkt.len)
          for ev in cli.receiveBytes(pkt.toOpenArray(i, j - 1)):
            result.cEv.add(ev)
          i = j
    if not moved:
      break

proc hasReady(ev: seq[SessionEvent]): bool =
  for e in ev:
    if e.kind == evReady:
      return true
  return false

proc hasError(ev: seq[SessionEvent]): bool =
  for e in ev:
    if e.kind == evErrorMsg:
      return true
  return false

test "strict-kex and ext-info negotiate in loopback":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.stage == stOpen
  check srv.stage == stOpen
  # Each side saw the peer's strict indicator; only the client offers
  # ext-info-c, so only the server records it.
  check cli.peerStrictKex
  check srv.peerStrictKex
  check srv.peerExtInfoC
  check not cli.peerExtInfoC
  # The server advertised server-sig-algs right after its NEWKEYS.
  check cli.serverSigAlgs == @[HostKeyEd25519, RsaSigSha256, RsaSigSha512]
  check srv.serverSigAlgs.len == 0 # servers never receive EXT_INFO here
  # Strict reset actually happened: post-handshake counters restarted.
  check cli.sendSeq == 0
  check srv.sendSeq == 1 # + EXT_INFO after its NEWKEYS

test "peer KEXINIT without indicators leaves strict flags off":
  let hk = generateEdKey()
  var srv = initServer(hk)
  srv.startHandshake()
  for ev in srv.receiveBytes(encodeVersionLine("SSH-2.0-fake")):
    check ev.kind != evErrorMsg
  check srv.stage == stKexInit
  var cookie: array[16, byte]
  let kexPayload = buildKexInit(cookie,
    @[KexCurve25519Sha256], @[HostKeyEd25519],
    @[$ckAes128Ctr], @[$ckAes128Ctr],
    @[$mkHmacSha256], @[$mkHmacSha256],
    @["none"], @["none"], @[], @[])
  let ev = srv.receiveBytes(encodePacket(kexPayload, 8))
  check not hasError(ev)
  check not srv.peerStrictKex
  check not srv.peerExtInfoC
  check srv.stage == stKexDh

test "malformed EXT_INFO closes with error, not defect":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  discard pump(cli, srv)
  check cli.stage == stOpen
  var w = initWriter()
  w.writeByte(MsgExtInfo)
  w.writeUint32(1)
  w.writeString("server-sig-algs")
  w.writeString(HostKeyEd25519)
  w.writeByte(0xFF) # trailing garbage
  let ev = cli.receiveBytes(encodePacket(w.toBytes(), 8))
  check hasError(ev)
  check cli.stage == stClosed

test "loopback handshake diffie-hellman-group14-sha256":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.kexOffer = @[KexGroup14Sha256]
  srv.kexOffer = @[KexGroup14Sha256]
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.stage == stOpen
  check srv.stage == stOpen
  check cli.kexName == KexGroup14Sha256
  check srv.kexName == KexGroup14Sha256
  check cli.sessionId == srv.sessionId
  check cli.K == srv.K
  check cli.K.len == 256 # full-size group14 shared secret
  cli.sendIgnore("g14-ok")
  let r1 = pump(cli, srv)
  var got = false
  for e in r1.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      got = true
  check got

test "loopback handshake chacha20-poly1305":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.stage == stOpen
  check srv.stage == stOpen
  check cli.sessionId == srv.sessionId
  check cli.H == srv.H
  check cli.K == srv.K
  check cli.cipherC2s == ckChacha20Poly1305
  check cli.cipherS2c == ckChacha20Poly1305
  check srv.cipherC2s == ckChacha20Poly1305
  check srv.cipherS2c == ckChacha20Poly1305
  # encrypted traffic both ways
  cli.sendIgnore("hello-srv")
  let r1 = pump(cli, srv)
  var gotSrv = false
  for e in r1.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      var r = initReader(e.payload)
      discard r.readByte()
      check r.readStringStr() == "hello-srv"
      gotSrv = true
  check gotSrv
  srv.sendIgnore("hello-cli")
  let r2 = pump(cli, srv)
  var gotCli = false
  for e in r2.cEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      var r = initReader(e.payload)
      discard r.readByte()
      check r.readStringStr() == "hello-cli"
      gotCli = true
  check gotCli

test "loopback handshake aes128-gcm, chunked":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.cipherOffer = @[ckAes128Gcm]
  srv.cipherOffer = @[ckAes128Gcm]
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv, chunkSize = 7)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.cipherC2s == ckAes128Gcm
  check cli.cipherS2c == ckAes128Gcm
  check cli.K == srv.K
  cli.sendIgnore("gcm-ok")
  let r1 = pump(cli, srv, chunkSize = 7)
  var got = false
  for e in r1.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      got = true
  check got

test "loopback handshake aes128-ctr, 5-byte chunks":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.cipherOffer = @[ckAes128Ctr]
  srv.cipherOffer = @[ckAes128Ctr]
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv, chunkSize = 5)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.cipherC2s == ckAes128Ctr
  check cli.cipherS2c == ckAes128Ctr
  check cli.K == srv.K
  check cli.sessionId == srv.sessionId
  cli.sendIgnore("ctr-ok")
  let r1 = pump(cli, srv, chunkSize = 5)
  var got = false
  for e in r1.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      got = true
  check got

test "loopback handshake aes256-ctr hmac-sha2-512-etm":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.cipherOffer = @[ckAes256Ctr]
  srv.cipherOffer = @[ckAes256Ctr]
  cli.macOffer = @[mkHmacSha512Etm]
  srv.macOffer = @[mkHmacSha512Etm]
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.macC2s == mkHmacSha512Etm
  check cli.macS2c == mkHmacSha512Etm
  cli.sendIgnore("etm-ok")
  let r1 = pump(cli, srv)
  var got = false
  for e in r1.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      got = true
  check got

test "loopback handshake aes256-gcm, chunked":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.cipherOffer = @[ckAes256Gcm]
  srv.cipherOffer = @[ckAes256Gcm]
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv, chunkSize = 7)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.cipherC2s == ckAes256Gcm
  check cli.cipherS2c == ckAes256Gcm
  check cli.K == srv.K
  cli.sendIgnore("gcm256-ok")
  srv.sendIgnore("gcm256-back")
  let r1 = pump(cli, srv, chunkSize = 7)
  var gotSrv = false
  var gotCli = false
  for e in r1.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      gotSrv = true
  for e in r1.cEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      gotCli = true
  check gotSrv
  check gotCli

test "loopback handshake aes256-ctr hmac-sha2-256":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.cipherOffer = @[ckAes256Ctr]
  srv.cipherOffer = @[ckAes256Ctr]
  cli.macOffer = @[mkHmacSha256]
  srv.macOffer = @[mkHmacSha256]
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.macC2s == mkHmacSha256
  check cli.macS2c == mkHmacSha256
  check srv.macC2s == mkHmacSha256
  check srv.macS2c == mkHmacSha256
  cli.sendIgnore("ctr256-ok")
  let r1 = pump(cli, srv)
  var got = false
  for e in r1.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      got = true
  check got

test "loopback handshake aes128-ctr hmac-sha2-256-etm":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.cipherOffer = @[ckAes128Ctr]
  srv.cipherOffer = @[ckAes128Ctr]
  cli.macOffer = @[mkHmacSha256Etm]
  srv.macOffer = @[mkHmacSha256Etm]
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv)
  check hasReady(cEv)
  check hasReady(sEv)
  check cli.macC2s == mkHmacSha256Etm
  check cli.macS2c == mkHmacSha256Etm
  cli.sendIgnore("etm128-ok")
  let r1 = pump(cli, srv)
  var got = false
  for e in r1.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      got = true
  check got

test "asymmetric directions negotiated independently per RFC4253 7.1":
  let hk = generateEdKey()
  var srv = initServer(hk)
  srv.startHandshake()
  for ev in srv.receiveBytes(encodeVersionLine("SSH-2.0-fake")):
    check ev.kind != evErrorMsg
  check srv.stage == stKexInit
  # Peer offers direction-specific lists: c2s aes128-ctr, s2c aes256-ctr.
  var cookie: array[16, byte]
  let kexPayload = buildKexInit(cookie,
    @[KexCurve25519Sha256], @[HostKeyEd25519],
    @[$ckAes128Ctr], @[$ckAes256Ctr],
    @[$mkHmacSha256], @[$mkHmacSha256Etm],
    @["none"], @["none"], @[], @[])
  let ev = srv.receiveBytes(encodePacket(kexPayload, 8))
  check not hasError(ev)
  check srv.stage == stKexDh
  check srv.cipherC2s == ckAes128Ctr
  check srv.cipherS2c == ckAes256Ctr
  check srv.macC2s == mkHmacSha256
  check srv.macS2c == mkHmacSha256Etm

test "disjoint cipher offers fail negotiation":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.cipherOffer = @[ckAes128Ctr]
  srv.cipherOffer = @[ckAes256Ctr]
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, sEv) = pump(cli, srv)
  check hasError(cEv) or hasError(sEv)

test "asymmetric transport carries both directions with mixed ciphers/MACs":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  discard pump(cli, srv)
  check cli.stage == stOpen
  # Switch both sides to agreed asymmetric algorithms (C2S aes128-ctr +
  # hmac-sha2-256, S2C aes256-ctr + hmac-sha2-512-etm), same K/H/sessionId.
  # Exercises per-direction ETM framing and CTR states on the wire.
  cli.cipherC2s = ckAes128Ctr
  cli.cipherS2c = ckAes256Ctr
  cli.macC2s = mkHmacSha256
  cli.macS2c = mkHmacSha512Etm
  srv.cipherC2s = ckAes128Ctr
  srv.cipherS2c = ckAes256Ctr
  srv.macC2s = mkHmacSha256
  srv.macS2c = mkHmacSha512Etm
  let sid = cli.sessionId.toSeq()
  cli.keys = newSessionKeysAsym(cli.K, cli.H, sid, ckAes128Ctr, ckAes256Ctr,
    mkHmacSha256, mkHmacSha512Etm, true)
  srv.keys = newSessionKeysAsym(srv.K, srv.H, sid, ckAes128Ctr, ckAes256Ctr,
    mkHmacSha256, mkHmacSha512Etm, false)
  cli.sendIgnore("c2s-mixed")
  srv.sendIgnore("s2c-mixed")
  let r = pump(cli, srv, chunkSize = 5)
  var gotC2s = false
  var gotS2c = false
  for e in r.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      var rd = initReader(e.payload)
      discard rd.readByte()
      if rd.readStringStr() == "c2s-mixed":
        gotC2s = true
  for e in r.cEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      var rd = initReader(e.payload)
      discard rd.readByte()
      if rd.readStringStr() == "s2c-mixed":
        gotS2c = true
  check gotC2s
  check gotS2c

test "rekey KEXINIT performs RFC4253 re-exchange, not disconnect":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  discard pump(cli, srv)
  check cli.stage == stOpen
  check srv.stage == stOpen
  let sidBefore = cli.sessionId
  check cli.requestRekey()
  let r1 = pump(cli, srv)
  var rekeyed = 0
  for e in r1.cEv:
    if e.kind == evRekeyDone:
      inc rekeyed
  for e in r1.sEv:
    if e.kind == evRekeyDone:
      inc rekeyed
  check rekeyed == 2
  check cli.stage == stOpen
  check srv.stage == stOpen
  check cli.sessionId == sidBefore
  check srv.sessionId == sidBefore
  check cli.K == srv.K
  # Traffic flows under the new keys with continuing sequence numbers.
  cli.sendIgnore("post-rekey")
  let r2 = pump(cli, srv)
  var got = false
  for e in r2.sEv:
    if e.kind == evPacket and e.msgType == MsgIgnore:
      got = true
  check got

test "receive sequence rollover refused, not wrapped":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  discard pump(cli, srv)
  check srv.stage == stOpen
  srv.recvSeq = high(uint32)
  cli.sendIgnore("last")
  let r1 = pump(cli, srv)
  check hasError(r1.sEv)
  check srv.stage == stClosed
  check srv.recvSeq == high(uint32)

test "graceful disconnect carries reason":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  discard pump(cli, srv)
  check cli.stage == stOpen
  cli.sendDisconnect(11'u32, "admin bye")
  check cli.stage == stClosed
  let (_, sEv) = pump(cli, srv)
  var gotDisc = ""
  for e in sEv:
    if e.kind == evDisconnect:
      gotDisc = e.message
  check gotDisc.contains("admin bye")
  check srv.stage == stClosed

test "untrusted host key aborts":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = false)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  let (cEv, _) = pump(cli, srv)
  check hasError(cEv)
  check cli.stage == stClosed

test "tampered ciphertext aborts session":
  let hk = generateEdKey()
  var cli = initClient(autoTrust = true)
  var srv = initServer(hk)
  cli.startHandshake()
  srv.startHandshake()
  discard pump(cli, srv)
  check cli.stage == stOpen
  cli.sendIgnore("secret")
  var wire = cli.takeOutbox()
  check wire.len == 1
  wire[0][7] = wire[0][7] xor 0xFF
  let ev = srv.receiveBytes(wire[0])
  check hasError(ev)
  check srv.stage == stClosed

proc exchangePayload(cli, srv: var SshSession, fromCli: bool,
                     data: seq[byte]): seq[seq[byte]] =
  ## Send one app payload one way; return payloads the peer delivered.
  if fromCli:
    cli.sendPayload(data)
  else:
    srv.sendPayload(data)
  let (cEv, sEv) = pump(cli, srv)
  for ev in (if fromCli: sEv else: cEv):
    if ev.kind == evPacket:
      result.add(ev.payload)

test "compression opt-in requires -d:nsshCompression build":
  var cli = initClient(autoTrust = true)
  when defined(nsshCompression):
    cli.setCompression(true)
    check cli.compOffer == @[CompZlibDelayed, CompZlib, CompNone]
  else:
    expect ValueError:
      cli.setCompression(true)

when defined(nsshCompression):
  test "delayed zlib compression activates after auth success (loopback)":
    let hk = generateEdKey()
    var cli = initClient(autoTrust = true)
    var srv = initServer(hk)
    cli.setCompression(true)
    srv.setCompression(true)
    cli.startHandshake()
    srv.startHandshake()
    discard pump(cli, srv)
    check cli.stage == stOpen and srv.stage == stOpen
    check cli.compC2s == CompZlibDelayed
    check srv.compS2c == CompZlibDelayed
    check not cli.compSendActive and not srv.compSendActive
    # Pre-auth traffic rides uncompressed and verbatim.
    let pre = @[50'u8, 1, 2, 3]
    check exchangePayload(cli, srv, true, pre) == @[pre]
    check not cli.compSendActive and not srv.compSendActive
    # USERAUTH_SUCCESS (52) from the server flips both directions.
    check exchangePayload(cli, srv, false, @[52'u8]) == @[@[52'u8]]
    check cli.compSendActive and cli.compRecvActive
    check srv.compSendActive and srv.compRecvActive
    # Large compressible payloads round-trip in both directions.
    var big = @[94'u8]
    for _ in 0 ..< 20000:
      big.add(byte('a'))
    check exchangePayload(cli, srv, true, big) == @[big]
    check exchangePayload(cli, srv, false, big) == @[big]
    # A second, different payload reuses the stream (window carries).
    var big2 = @[94'u8]
    for _ in 0 ..< 5000:
      big2.add(byte('b'))
    check exchangePayload(cli, srv, true, big2) == @[big2]

  test "immediate zlib compression active from NEWKEYS (loopback)":
    let hk = generateEdKey()
    var cli = initClient(autoTrust = true)
    var srv = initServer(hk)
    cli.compOffer = @[CompZlib, CompNone]
    srv.compOffer = @[CompZlib, CompNone]
    cli.startHandshake()
    srv.startHandshake()
    discard pump(cli, srv)
    check cli.compC2s == CompZlib and srv.compC2s == CompZlib
    check cli.compSendActive and cli.compRecvActive
    check srv.compSendActive and srv.compRecvActive
    var big = @[94'u8]
    for _ in 0 ..< 20000:
      big.add(byte('z'))
    check exchangePayload(cli, srv, true, big) == @[big]
    check exchangePayload(cli, srv, false, big) == @[big]
