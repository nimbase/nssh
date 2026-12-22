## Interop against system OpenSSH (skipped if tools are missing).
##
## A: `ssh` command runs a remote exec against OUR server (tests our
##    handshake + service + publickey auth + channel/exec/exit-status).
## B: OUR client runs a remote exec against system `sshd`.

import std/net
import std/os
import std/osproc
import std/streams
import std/tables
import std/times
import std/unittest

import powpow

import nssh/client
import nssh/server
import nssh/ciphers
import nssh/auth
import nssh/channel
import nssh/codec
import nssh/sftp
import nssh/sftp_client
import nssh/forward

proc freePort(): int =
  var s = newSocket()
  s.setSockOpt(OptReuseAddr, true)
  s.bindAddr(Port(0), "127.0.0.1")
  let (_, port) = s.getLocalAddr()
  s.close()
  result = port.int

proc haveTool(name: string): bool =
  findExe(name) != ""

type
  SrvApp = ref object
    auth: AuthServer
    mux: ChannelMux
    execCmd: string
    execCh: uint32
    hasExec: bool

proc routeSrvApp(srv: SshServer, c: ServerConn, app: SrvApp,
                 msgType: byte, payload: seq[byte], seqno: uint32) =
  if msgType < 80:
    let ev = app.auth.authFeed(payload, seqno)
    if ev.kind == asSuccess:
      discard
    for p in app.auth.takeOutbox():
      srv.sendRaw(c, p)
  else:
    for ev in app.mux.feed(payload, seqno):
      case ev.kind
      of cevExec:
        app.execCmd = ev.text
        app.execCh = ev.localId
        app.hasExec = true
        # canned response + clean exit
        discard app.mux.sendData(ev.localId, @[byte('o'), byte('k'), byte('\n')])
        app.mux.sendExitStatus(ev.localId, 0)
        app.mux.sendEof(ev.localId)
        app.mux.sendClose(ev.localId)
      else:
        discard
    for p in app.mux.takeOutbox():
      srv.sendRaw(c, p)

proc sanitize(s: string): string =
  for ch in s:
    case ch
    of 'a'..'z', 'A'..'Z', '0'..'9', '-', '_': result.add(ch)
    else: result.add('_')

proc runSshExecOnOurServer(kexAlgo, cipher: string, mac = ""): bool =
  ## Full `ssh` exec round trip against our server with forced algorithms.
  ## Returns true only when exec observed, exit 0, and stdout matches.
  ## Must be wrapped in `check` at the call site: `check` inside a helper
  ## proc does not fail the suite (vacuous OKs).
  let tag = sanitize(kexAlgo) & "-" & sanitize(cipher) &
    (if mac.len > 0: "-" & sanitize(mac) else: "") &
    "-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-a-" & tag)
  createDir(tmp)
  defer: removeDir(tmp)
  let keyPath = tmp / "id_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & keyPath) == 0

  let port = freePort()
  let hk = generateEdKey()
  var apps = initTable[pointer, SrvApp]()
  var sawExec = ""
  var sawStrict = false
  var srv: SshServer
  srv = newSshServer(hk, "127.0.0.1", port,
    kexOffer = @[kexAlgo],
    onReady = proc(c: ServerConn) =
      apps[cast[pointer](c)] = SrvApp(
        auth: initAuthServer(c.session.sessionId,
          checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true),
        mux: initMux(true))
    ,
    onPacket = proc(c: ServerConn, m: byte, p: seq[byte], q: uint32) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        routeSrvApp(srv, c, app, m, p, q)
        if app.hasExec:
          sawExec = app.execCmd
        # Modern ssh advertises kex-strict-c: we must have armed reset.
        if c.session.peerStrictKex:
          sawStrict = true
    ,
    onClose = proc(c: ServerConn) =
      apps.del(cast[pointer](c))
    ,
  )

  var sshArgs = @["-p", $port, "-i", keyPath,
             "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=10",
             "-o", "LogLevel=ERROR",
             "-o", "KexAlgorithms=" & kexAlgo,
             "-o", "Ciphers=" & cipher]
  if mac.len > 0:
    sshArgs.add(["-o", "MACs=" & mac])
  sshArgs.add(["interop@localhost", "echo hello-interop"])
  var sshOut = ""
  var sshErr = ""
  var sshCode = -1
  try:
    let sshProc = startProcess("ssh", args = sshArgs, options = {poUsePath})
    for _ in 0 ..< 1200:
      srv.poll(25)
      sshCode = sshProc.peekExitCode()
      if sshCode != -1:
        break
    if sshCode == -1:
      sshProc.kill()
      srv.poll(50)
    sshOut = sshProc.outputStream().readAll()
    try:
      sshErr = sshProc.errorStream().readAll()
    except ValueError:
      discard
    sshCode = sshProc.peekExitCode()
    sshProc.close()
    result = sawExec == "echo hello-interop" and sshCode == 0 and
      sshOut == "ok\n" and sawStrict
    if not result:
      echo "INTEROP DIAG kex=", kexAlgo, " cipher=", cipher, " mac=", mac,
        " code=", sshCode, " out=", repr(sshOut), " err=", repr(sshErr),
        " strict=", sawStrict
  finally:
    srv.close()

test "A: openssh client runs exec on our server":
  if not (haveTool("ssh") and haveTool("ssh-keygen")):
    skip()
  check runSshExecOnOurServer("curve25519-sha256", "chacha20-poly1305@openssh.com")

test "A2: openssh client runs exec on our server via group14-sha256":
  if not (haveTool("ssh") and haveTool("ssh-keygen")):
    skip()
  check runSshExecOnOurServer("diffie-hellman-group14-sha256", "aes128-ctr")

test "A3: cipher matrix (aes256-ctr, gcm, etm)":
  if not (haveTool("ssh") and haveTool("ssh-keygen")):
    skip()
  check runSshExecOnOurServer("curve25519-sha256", "aes256-ctr")
  check runSshExecOnOurServer("curve25519-sha256", "aes128-ctr",
    "hmac-sha2-256-etm@openssh.com")
  check runSshExecOnOurServer("curve25519-sha256", "aes128-gcm@openssh.com")
  check runSshExecOnOurServer("curve25519-sha256", "aes256-gcm@openssh.com")

test "A4: group14 with gcm and etm":
  if not (haveTool("ssh") and haveTool("ssh-keygen")):
    skip()
  check runSshExecOnOurServer("diffie-hellman-group14-sha256",
    "aes128-gcm@openssh.com")
  check runSshExecOnOurServer("diffie-hellman-group14-sha256",
    "aes256-gcm@openssh.com")
  check runSshExecOnOurServer("diffie-hellman-group14-sha256", "aes128-ctr",
    "hmac-sha2-256-etm@openssh.com")

test "A5: hmac-sha2-512 family and non-etm hmac-sha2-256":
  if not (haveTool("ssh") and haveTool("ssh-keygen")):
    skip()
  check runSshExecOnOurServer("curve25519-sha256", "aes256-ctr",
    "hmac-sha2-512-etm@openssh.com")
  check runSshExecOnOurServer("curve25519-sha256", "aes256-ctr",
    "hmac-sha2-512")
  check runSshExecOnOurServer("curve25519-sha256", "aes128-ctr",
    "hmac-sha2-256")

proc runOurClientOnSshd(kexAlgo, cipher: string, mac = ""): bool =
  ## Our client runs a remote exec against system `sshd` with forced
  ## algorithms. Returns true only on auth + exec output + status 0 + close.
  ## Must be wrapped in `check` at the call site.
  let tag = "b-" & sanitize(kexAlgo) & "-" & sanitize(cipher) &
    (if mac.len > 0: "-" & sanitize(mac) else: "") &
    "-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  setFilePermissions(tmp, {fpUserExec, fpUserWrite, fpUserRead})
  defer: removeDir(tmp)
  let hostKeyPath = tmp / "host_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & hostKeyPath) == 0
  # user key generated in-process; authorized via our own encoder
  let userKey = generateEdKey()
  writeFile(tmp / "authorized_keys", encodeAuthorizedKeysLine(userKey.pubkey) & "\n")
  setFilePermissions(tmp / "authorized_keys",
    {fpUserWrite, fpUserRead})
  let cfgPath = tmp / "sshd_config"
  let port = freePort()
  var cfg =
    "Port " & $port & "\n" &
    "ListenAddress 127.0.0.1\n" &
    "HostKey " & hostKeyPath & "\n" &
    "PidFile " & tmp / "sshd.pid" & "\n" &
    "AuthorizedKeysFile " & tmp / "authorized_keys" & "\n" &
    "PasswordAuthentication no\n" &
    "PubkeyAuthentication yes\n" &
    "ChallengeResponseAuthentication no\n" &
    "StrictModes no\n" &  # fixtures live under world-writable /tmp; we test our client, not sshd perms
    "UsePAM no\n" &
    "HostKeyAlgorithms ssh-ed25519\n" &
    "PubkeyAcceptedAlgorithms ssh-ed25519\n"
  # Pin the algorithms under test so negotiation cannot drift.
  if kexAlgo.len > 0:
    cfg.add("KexAlgorithms " & kexAlgo & "\n")
  if cipher.len > 0:
    cfg.add("Ciphers " & cipher & "\n")
  if mac.len > 0:
    cfg.add("MACs " & mac & "\n")
  writeFile(cfgPath, cfg)
  let logPath = tmp / "sshd.log"
  let sshdBin = findExe("sshd")
  doAssert sshdBin != ""
  let sshdProc = startProcess(sshdBin,
    args = @["-f", cfgPath, "-E", logPath], options = {poUsePath})
  defer:
    sshdProc.kill()
    sshdProc.close()
  # wait for listen
  var up = false
  for _ in 0 ..< 100:
    var probe = newSocket()
    try:
      probe.connect("127.0.0.1", Port(port))
      up = true
      probe.close()
      break
    except OSError:
      sleep(50)
  check up

  let user = getEnv("USER", "nobody")
  var authed = false
  var gotData = ""
  var gotStatus = -1
  var gotClosed = false
  var authDone = false
  var chanOpened = false
  var execSent = false
  var ca = initAuthClient("", [0'u8, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    userKey)
  var cm = initMux(false)
  var chId: uint32 = 0
  var cli: SshClient
  var dialKex: seq[string] = @[]
  var dialCipher: seq[CipherKind] = @[]
  var dialMac: seq[MacKind] = @[]
  if kexAlgo.len > 0:
    dialKex = @[kexAlgo]
  if cipher.len > 0:
    dialCipher = @[parseCipherKind(cipher)]
  if mac.len > 0:
    dialMac = @[parseMacKind(mac)]
  cli = dial("127.0.0.1", port, autoTrust = true,
    onReady = proc(c: SshClient) =
      ca = initAuthClient(user, c.session.sessionId, userKey)
      ca.authStart()
      for p in ca.takeOutbox():
        c.sendRaw(p)
    ,
    onPacket = proc(c: SshClient, m: byte, p: seq[byte], q: uint32) =
      if m < 80 and not authDone:
        let ev = ca.authFeed(p, q)
        for q in ca.takeOutbox():
          c.sendRaw(q)
        if ev.kind == acSuccess:
          authDone = true
          authed = true
          chId = cm.openSessionChannel()
          for q in cm.takeOutbox():
            c.sendRaw(q)
      elif m >= 90:
        for ev in cm.feed(p, q):
          case ev.kind
          of cevOpened:
            if not execSent:
              execSent = true
              chanOpened = true
              cm.requestExec(ev.localId, "echo from-nssh")
              for q in cm.takeOutbox():
                c.sendRaw(q)
          of cevData:
            for b in ev.data:
              gotData.add(char(b))
          of cevExitStatus:
            gotStatus = int(ev.status)
          of cevClose:
            gotClosed = true
          else:
            discard
        for q in cm.takeOutbox():
          c.sendRaw(q)
    ,
    onError = proc(c: SshClient, msg: string) =
      echo "client err: ", msg
    ,
    kexOffer = dialKex,
    cipherOffer = dialCipher,
    macOffer = dialMac,
  )
  try:
    for _ in 0 ..< 800:
      if gotClosed and gotStatus == 0:
        break
      cli.poll(25)
  finally:
    cli.close()
  result = authed and chanOpened and gotData == "from-nssh\n" and
    gotStatus == 0 and gotClosed and cli.session.peerStrictKex and
    "ssh-ed25519" in cli.session.serverSigAlgs
  if not result:
    echo "INTEROP DIAG client kex=", kexAlgo, " cipher=", cipher, " mac=", mac,
      " authed=", authed, " chan=", chanOpened, " data=", repr(gotData),
      " status=", gotStatus, " closed=", gotClosed,
      " strict=", cli.session.peerStrictKex,
      " sigalgs=", cli.session.serverSigAlgs

test "B: our client runs exec on system sshd":
  if not (haveTool("sshd") and haveTool("ssh-keygen")):
    skip()
  check runOurClientOnSshd("", "", "")

test "B2: our client with forced algorithms":
  if not (haveTool("sshd") and haveTool("ssh-keygen")):
    skip()
  check runOurClientOnSshd("curve25519-sha256",
    "chacha20-poly1305@openssh.com")
  check runOurClientOnSshd("curve25519-sha256", "aes128-ctr",
    "hmac-sha2-256-etm@openssh.com")
  check runOurClientOnSshd("curve25519-sha256", "aes128-gcm@openssh.com")
  check runOurClientOnSshd("diffie-hellman-group14-sha256", "aes256-ctr",
    "hmac-sha2-512")

# ── C: system sftp client against OUR server ──────────────────────────────────

type
  SftpSrvApp = ref object
    auth: AuthServer
    mux: ChannelMux
    sftp: SftpServer
    hasSftp: bool
    sftpCh: uint32

proc routeSftpSrvApp(srv: SshServer, c: ServerConn, app: SftpSrvApp,
                     msgType: byte, payload: seq[byte], seqno: uint32) =
  if msgType < 80:
    discard app.auth.authFeed(payload, seqno)
    for p in app.auth.takeOutbox():
      srv.sendRaw(c, p)
  else:
    for ev in app.mux.feed(payload, seqno):
      case ev.kind
      of cevSubsystem:
        if ev.text == "sftp":
          app.hasSftp = true
          app.sftpCh = ev.localId
          app.mux.replyChannelRequest(ev.localId, true)
        else:
          app.mux.replyChannelRequest(ev.localId, false)
      of cevData:
        if app.hasSftp and ev.localId == app.sftpCh:
          app.sftp.sftpFeed(ev.data)
          for resp in app.sftp.takeSftpOutbox():
            discard app.mux.sendData(app.sftpCh, resp)
      of cevEof:
        # Half-close handshake (RFC 4254 §5.3): client sent EOF and
        # waits for our EOF+CLOSE before sending its CLOSE.
        if app.hasSftp and ev.localId == app.sftpCh:
          app.mux.sendEof(ev.localId)
          app.mux.sendClose(ev.localId)
      of cevClose:
        app.hasSftp = false
      else:
        discard
    for p in app.mux.takeOutbox():
      srv.sendRaw(c, p)

proc runSftpOnOurServer(): bool =
  ## System `sftp` batch session against our SFTP subsystem. Returns
  ## true on clean put/get/rename/remove/mkdir/rmdir round trip.
  let tag = "sftp-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-c-" & tag)
  createDir(tmp)
  defer: removeDir(tmp)
  let keyPath = tmp / "id_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & keyPath) == 0
  let srvRoot = tmp / "srv"
  createDir(srvRoot)
  writeFile(tmp / "local.txt", "sftp-interop-payload\n")
  writeFile(tmp / "batch",
    "put local.txt up.txt\nls\nrename up.txt down.txt\n" &
    "get down.txt got.txt\nrm down.txt\nmkdir subdir\nrmdir subdir\n")

  let port = freePort()
  let hk = generateEdKey()
  var apps = initTable[pointer, SftpSrvApp]()
  var srv: SshServer
  srv = newSshServer(hk, "127.0.0.1", port,
    onReady = proc(c: ServerConn) =
      apps[cast[pointer](c)] = SftpSrvApp(
        auth: initAuthServer(c.session.sessionId,
          checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true),
        mux: initMux(true),
        sftp: initSftpServer(newOsBackend(srvRoot)))
    ,
    onPacket = proc(c: ServerConn, m: byte, p: seq[byte], q: uint32) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        routeSftpSrvApp(srv, c, app, m, p, q)
    ,
    onClose = proc(c: ServerConn) =
      apps.del(cast[pointer](c))
    ,
  )
  let sftpArgs = @["-P", $port, "-i", keyPath,
             "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=10",
             "-o", "LogLevel=ERROR",
             "-b", tmp / "batch",
             "interop@127.0.0.1"]
  var sftpCode = -1
  var sftpOut = ""
  try:
    let sftpProc = startProcess("sftp", args = sftpArgs,
      workingDir = tmp, options = {poUsePath})
    for _ in 0 ..< 1200:
      srv.poll(25)
      sftpCode = sftpProc.peekExitCode()
      if sftpCode != -1:
        break
    if sftpCode == -1:
      sftpProc.kill()
      srv.poll(50)
    sftpOut = sftpProc.outputStream().readAll()
    sftpCode = sftpProc.peekExitCode()
    sftpProc.close()
    let gotOk = fileExists(tmp / "got.txt") and
      readFile(tmp / "got.txt") == "sftp-interop-payload\n"
    result = sftpCode == 0 and gotOk and not fileExists(srvRoot / "down.txt")
    if not result:
      echo "INTEROP DIAG sftp code=", sftpCode, " out=", repr(sftpOut)
  finally:
    srv.close()

test "C: openssh sftp client round trips on our server":
  if not (haveTool("sftp") and haveTool("ssh-keygen")):
    skip()
  check runSftpOnOurServer()

# ── D: OUR sftp client against system sshd/sftp-server ─────────────────────────

proc runOurSftpClientOnSshd(): bool =
  ## Our SftpClient runs a full file + extension round trip against the
  ## system `sshd` sftp subsystem. Returns true only when every op
  ## succeeds with id-matched responses.
  let tag = "d-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  setFilePermissions(tmp, {fpUserExec, fpUserWrite, fpUserRead})
  defer: removeDir(tmp)
  let hostKeyPath = tmp / "host_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & hostKeyPath) == 0
  let userKey = generateEdKey()
  writeFile(tmp / "authorized_keys", encodeAuthorizedKeysLine(userKey.pubkey) & "\n")
  setFilePermissions(tmp / "authorized_keys",
    {fpUserWrite, fpUserRead})
  var sftpSrv = ""
  for p in ["/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server",
            "/usr/lib/ssh/sftp-server"]:
    if fileExists(p):
      sftpSrv = p
      break
  if sftpSrv.len == 0:
    let f = findExe("sftp-server")
    if f != "":
      sftpSrv = f
  let cfgPath = tmp / "sshd_config"
  let port = freePort()
  var cfg =
    "Port " & $port & "\n" &
    "ListenAddress 127.0.0.1\n" &
    "HostKey " & hostKeyPath & "\n" &
    "PidFile " & tmp / "sshd.pid" & "\n" &
    "AuthorizedKeysFile " & tmp / "authorized_keys" & "\n" &
    "PasswordAuthentication no\n" &
    "PubkeyAuthentication yes\n" &
    "ChallengeResponseAuthentication no\n" &
    "StrictModes no\n" &  # fixtures live under world-writable /tmp; we test our client, not sshd perms
    "UsePAM no\n"
  if sftpSrv.len > 0:
    cfg.add("Subsystem sftp " & sftpSrv & "\n")
  writeFile(cfgPath, cfg)
  let logPath = tmp / "sshd.log"
  let sshdBin = findExe("sshd")
  doAssert sshdBin != ""
  let sshdProc = startProcess(sshdBin,
    args = @["-f", cfgPath, "-E", logPath], options = {poUsePath})
  defer:
    sshdProc.kill()
    sshdProc.close()
  var up = false
  for _ in 0 ..< 100:
    var probe = newSocket()
    try:
      probe.connect("127.0.0.1", Port(port))
      up = true
      probe.close()
      break
    except OSError:
      sleep(50)
  if not up:
    echo "INTEROP DIAG D: sshd never listened"
    return false

  let user = getEnv("USER", "nobody")
  let base = getTempDir() / ("nssh-interop-d-" & tag)
  var diags: seq[string] = @[]
  proc fail(msg: string) =
    diags.add(msg)

  var authed = false
  var authDone = false
  var subSent = false
  var subFailed = false
  var initSent = false
  var gotClosed = false
  var ca = initAuthClient("", [0'u8, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    userKey)
  var cm = initMux(false)
  var scli = initSftpClient()
  var schId: uint32 = 0
  var cli: SshClient
  cli = dial("127.0.0.1", port, autoTrust = true,
    onReady = proc(c: SshClient) =
      ca = initAuthClient(user, c.session.sessionId, userKey)
      ca.authStart()
      for p in ca.takeOutbox():
        c.sendRaw(p)
    ,
    onPacket = proc(c: SshClient, m: byte, p: seq[byte], q: uint32) =
      if m < 80 and not authDone:
        let ev = ca.authFeed(p, q)
        for q in ca.takeOutbox():
          c.sendRaw(q)
        if ev.kind == acSuccess:
          authDone = true
          authed = true
          schId = cm.openSessionChannel()
          for q in cm.takeOutbox():
            c.sendRaw(q)
      elif m >= 90:
        for ev in cm.feed(p, q):
          case ev.kind
          of cevOpened:
            if not subSent:
              subSent = true
              cm.requestSubsystem(ev.localId, "sftp")
              for q in cm.takeOutbox():
                c.sendRaw(q)
          of cevRequestOk:
            if subSent and not initSent:
              initSent = true
              scli.outbox.add(clientInitPacket(3))
              for req in scli.takeSftpOutbox():
                discard cm.sendData(ev.localId, req)
              for q in cm.takeOutbox():
                c.sendRaw(q)
          of cevRequestFail:
            subFailed = true
          of cevData:
            scli.sftpFeed(ev.data)
          of cevEof, cevClose:
            gotClosed = true
          else:
            discard
        for q in cm.takeOutbox():
          c.sendRaw(q)
    ,
    onError = proc(c: SshClient, msg: string) =
      diags.add("client err: " & msg)
    ,
  )

  proc flushSftp() =
    for req in scli.takeSftpOutbox():
      discard cm.sendData(schId, req)
    for q in cm.takeOutbox():
      cli.sendRaw(q)

  proc waitResp(id: uint32): SftpResponse =
    for _ in 0 ..< 240:
      cli.poll(25)
      try:
        return scli.expectResponse(id)
      except SftpError:
        discard
    raise newException(ValueError, "timeout waiting sftp id " & $id)

  template sc(op: untyped): SftpResponse =
    block:
      let theId = op
      flushSftp()
      waitResp(theId)

  var ok = true
  try:
    for _ in 0 ..< 240:
      cli.poll(25)
      if scli.serverVersion == 3 or subFailed:
        break
    if scli.serverVersion != 3:
      fail("no VERSION (subFailed=" & $subFailed & ")")
      ok = false
    elif ExtPosixRename notin scli.extensions:
      fail("server hides posix-rename")
      ok = false
    if ok:
      sc(scli.mkdir(base)).checkStatusOk("mkdir")
      let wh = sc(scli.openFile(base / "f.txt",
        OpenWrite or OpenCreat or OpenTrunc)).requireHandle("open w")
      sc(scli.write(wh, 0, @[byte('h'), byte('e'), byte('l'),
        byte('l'), byte('o'), byte('-'), byte('d'), byte('\n')]
        )).checkStatusOk("write")
      sc(scli.close(wh)).checkStatusOk("close")
      let st = sc(scli.stat(base / "f.txt")).requireAttrs("stat")
      if (st.mask and AttrSize) == 0 or st.size != 8:
        fail("stat size")
        ok = false
      let rh = sc(scli.openFile(base / "f.txt",
        OpenRead)).requireHandle("open r")
      let data = sc(scli.read(rh, 0, 64)).requireData("read")
      if data != @[byte('h'), byte('e'), byte('l'), byte('l'),
          byte('o'), byte('-'), byte('d'), byte('\n')]:
        fail("read bytes")
        ok = false
      sc(scli.close(rh)).checkStatusOk("close r")
      let rp = sc(scli.realpath(base)).requireNameFirst("realpath")
      if rp != expandFilename(base):
        fail("realpath: " & rp)
        ok = false
      sc(scli.rename(base / "f.txt", base / "g.txt")).checkStatusOk("rename")
      discard sc(scli.lstat(base / "g.txt")).requireAttrs("lstat")
      sc(scli.symlink(base / "g.txt", base / "l")).checkStatusOk("symlink")
      let tgt = sc(scli.readlink(base / "l")).requireNameFirst("readlink")
      if tgt != base / "g.txt":
        fail("readlink: " & tgt)
        ok = false
      let vfs = sc(scli.statvfs(base)).readStatvfsReply()
      if vfs.namemax == 0 or vfs.bsize == 0:
        fail("statvfs zeros")
        ok = false
      let lim = sc(scli.limits()).readLimitsReply()
      if lim.maxWriteLen == 0 or lim.maxReadLen == 0:
        fail("limits zeros")
        ok = false
      let fh = sc(scli.openFile(base / "g.txt",
        OpenRead)).requireHandle("open fstatvfs")
      discard sc(scli.fstatvfs(fh)).readStatvfsReply()
      sc(scli.close(fh)).checkStatusOk("close fh")
      sc(scli.posixRename(base / "g.txt",
        base / "h.txt")).checkStatusOk("posix-rename")
      let ug = sc(scli.usersGroupsById(@[0'u32], @[])).readUsersGroupsReply()
      if ug.users != @["root"]:
        fail("users-groups: " & $ug.users)
        ok = false
      if sc(scli.homeDirectory("")).requireNameFirst(
          "home-directory").len == 0:
        fail("home-directory empty")
        ok = false
      if sc(scli.expandPath(".")).requireNameFirst("expand-path").len == 0:
        fail("expand-path empty")
        ok = false
      # server-to-server copy on one connection
      let chr = sc(scli.openFile(base / "h.txt",
        OpenRead)).requireHandle("open copy-src")
      let chw = sc(scli.openFile(base / "c2.txt",
        OpenWrite or OpenCreat or OpenTrunc)).requireHandle("open copy-dst")
      sc(scli.copyData(chr, 0, 8, chw, 0)).checkStatusOk("copy-data")
      sc(scli.close(chr)).checkStatusOk("close copy-src")
      sc(scli.close(chw)).checkStatusOk("close copy-dst")
      let copied = sc(scli.openFile(base / "c2.txt",
        OpenRead)).requireHandle("open copied")
      let cdata = sc(scli.read(copied, 0, 64)).requireData("read copied")
      if cdata != @[byte('h'), byte('e'), byte('l'), byte('l'),
          byte('o'), byte('-'), byte('d'), byte('\n')]:
        fail("copy-data bytes")
        ok = false
      sc(scli.close(copied)).checkStatusOk("close copied")
      sc(scli.remove(base / "c2.txt")).checkStatusOk("rm c2")
      sc(scli.remove(base / "h.txt")).checkStatusOk("rm h")
      sc(scli.remove(base / "l")).checkStatusOk("rm link")
      sc(scli.rmdir(base)).checkStatusOk("rmdir")
      cm.sendEof(schId)
      cm.sendClose(schId)
      for q in cm.takeOutbox():
        cli.sendRaw(q)
      for _ in 0 ..< 200:
        cli.poll(25)
        if gotClosed:
          break
  except ValueError as e:
    fail("driver: " & e.msg)
    ok = false
  except SftpError as e:
    fail("sftp: code=" & $e.code & " " & e.msg)
    ok = false
  except CatchableError as e:
    fail("unexpected: " & e.msg)
    ok = false
  try:
    cli.close()
  except CatchableError:
    discard
  if dirExists(base):
    try:
      removeDir(base)
    except CatchableError:
      discard
  result = ok and authed and not subFailed
  if not result:
    echo "INTEROP DIAG D: ok=", ok, " authed=", authed,
      " subFailed=", subFailed, " diags=", diags

test "D: our sftp client round trips on system sshd":
  if not (haveTool("sshd") and haveTool("ssh-keygen")):
    skip()
  check runOurSftpClientOnSshd()

# ── E: system ssh -L forwards through OUR server ─────────────────────────────

type
  FwdApp = ref object
    auth: AuthServer
    mux: ChannelMux
    bridges: Table[uint32, ForwardBridge]
    listeners: seq[ForwardListener]
    authed: bool

proc routeFwdApp(srv: SshServer, c: ServerConn, app: FwdApp,
                 msgType: byte, payload: seq[byte], seqno: uint32,
                 echoPort: int) =
  if msgType < 80:
    let aev = app.auth.authFeed(payload, seqno)
    if aev.kind == asSuccess:
      app.authed = true
    for p in app.auth.takeOutbox():
      srv.sendRaw(c, p)
  else:
    for ev in app.mux.feed(payload, seqno):
      case ev.kind
      of cevDirectTcpip:
        proc flushIt() =
          for p in app.mux.takeOutbox():
            srv.sendRaw(c, p)
        proc keepBridge(b: ForwardBridge) =
          app.bridges[b.chId] = b
        serveDirectTcpip(srv.loop, addr app.mux, ev,
          proc(h: string, p: int): bool =
            h == "127.0.0.1" and p == echoPort,
          flushIt, keepBridge)
      of cevTcpipForward:
        proc flushIt() =
          for p in app.mux.takeOutbox():
            srv.sendRaw(c, p)
        let l = serveTcpipForward(srv.loop, addr app.mux, ev,
          proc(h: string, p: int): bool = h == "127.0.0.1",
          flushIt, proc(b: ForwardBridge) = discard)
        if l != nil:
          app.listeners.add(l)
      of cevCancelTcpipForward:
        for l in app.listeners:
          if l.host == ev.fwdHost and
              (l.port == int(ev.fwdPort) or l.bound == int(ev.fwdPort)):
            l.closeListener()
            if ev.wantReply:
              app.mux.answerCancelTcpipForward(true)
      of cevOpened, cevOpenFailure, cevData, cevEof, cevClose:
        var owned = false
        for l in app.listeners:
          if l.routeChannel(ev):
            owned = true
            break
        if not owned:
          let b = app.bridges.getOrDefault(ev.localId)
          if b != nil:
            case ev.kind
            of cevData:
              b.pumpChannelData(ev.data)
            of cevEof:
              b.pumpChannelEof()
            of cevClose:
              b.pumpChannelClose()
              app.bridges.del(ev.localId)
            else:
              discard
      else:
        discard
    for p in app.mux.takeOutbox():
      srv.sendRaw(c, p)

proc runSshForwardOnOurServer(): bool =
  ## System `ssh -L` forwards a TCP echo through our server (tests our
  ## direct-tcpip accept + policy + dial + bridge against real OpenSSH).
  let tag = "e-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  defer: removeDir(tmp)
  let keyPath = tmp / "id_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & keyPath) == 0

  let port = freePort()
  let echoPort = freePort()
  let listenPort = freePort()
  let hk = generateEdKey()
  var apps = initTable[pointer, FwdApp]()
  var srv: SshServer
  srv = newSshServer(hk, "127.0.0.1", port,
    onReady = proc(c: ServerConn) =
      apps[cast[pointer](c)] = FwdApp(
        auth: initAuthServer(c.session.sessionId,
          checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true),
        mux: initMux(true),
        bridges: initTable[uint32, ForwardBridge](),
      listeners: @[])
    ,
    onPacket = proc(c: ServerConn, m: byte, p: seq[byte], q: uint32) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        routeFwdApp(srv, c, app, m, p, q, echoPort)
    ,
    onClose = proc(c: ServerConn) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        for _, b in app.bridges:
          b.closeBoth()
        for l in app.listeners:
          l.closeListener()
        apps.del(cast[pointer](c))
    ,
  )
  # echo target on the server's own loop (no extra threads)
  let echoSrv = newTcpServer(srv.loop,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data))
  echoSrv.listen("127.0.0.1", echoPort)

  let sshArgs = @["-p", $port, "-i", keyPath,
             "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=10",
             "-o", "LogLevel=ERROR",
             "-o", "ExitOnForwardFailure=yes",
             "-L", "127.0.0.1:" & $listenPort & ":127.0.0.1:" & $echoPort,
             "interop@localhost", "-N"]
  var got = ""
  var diag = ""
  try:
    let sshProc = startProcess("ssh", args = sshArgs, options = {poUsePath})
    let t0 = epochTime()
    # Phase 1: wait for ssh to authenticate (its -L listener accepts
    # local connections even earlier; an OPEN arriving before our app
    # entry exists would be dropped, so don't connect before auth).
    var authed = false
    while epochTime() - t0 < 15:
      srv.poll(25)
      if sshProc.peekExitCode() != -1:
        break
      for _, app in apps:
        if app.authed:
          authed = true
          break
      if authed:
        break
    # Phase 2: drive the forwarded echo with an event-driven local
    # client (a blocking stdlib recv would stall the server pump, and
    # timeout-recv drops partially-read bytes on TimeoutError).
    # The -L listener comes up asynchronously post-auth, so dial with
    # retries until the first successful connect (or the deadline).
    var gotLocal: seq[byte] = @[]
    var localDone = false
    var localErr = ""
    var dialing = false
    proc dialOrigin() =
      if localDone or dialing:
        return
      dialing = true
      gotLocal.setLen(0) # fresh attempt: drop any partial reply
      srv.loop.connect("127.0.0.1", listenPort,
        onConnect = proc(conn: Connection) =
          # Keep dialing=true until close/error/reply: clearing it here
          # lets the pump loop open a second originator whose reply
          # would append to this one's buffer.
          discard conn.send("hello-fwd\n"),
        onData = proc(conn: Connection, data: openArray[byte]) =
          let off = gotLocal.len
          gotLocal.setLen(off + data.len)
          if data.len > 0:
            copyMem(addr gotLocal[off], unsafeAddr data[0], data.len)
          if gotLocal == @[byte('h'), byte('e'), byte('l'), byte('l'),
              byte('o'), byte('-'), byte('f'), byte('w'), byte('d'),
              byte('\n')]:
            localDone = true
            try: conn.close()
            except CatchableError: discard
        ,
        onClose = proc(conn: Connection) =
          if not localDone:
            dialing = false # dropped before reply: allow another attempt
        ,
        onError = proc(err: string) =
          dialing = false
          localErr = err
      )
    while authed and not localDone and epochTime() - t0 < 30:
      srv.poll(25)
      if sshProc.peekExitCode() != -1:
        break
      dialOrigin()
    got = cast[string](gotLocal)
    let code = sshProc.peekExitCode()
    if code != -1:
      try:
        diag = sshProc.errorStream().readAll()
      except ValueError:
        discard
    sshProc.kill()
    sshProc.close()
    result = got == "hello-fwd\n"
    if not result:
      echo "INTEROP DIAG E: got=", repr(got), " sshCode=", code,
        " err=", repr(diag), " localErr=", localErr
  finally:
    echoSrv.close()
    srv.close()

test "E: system ssh -L forwards through our server":
  if not (haveTool("ssh") and haveTool("ssh-keygen")):
    skip()
  check runSshForwardOnOurServer()

# ── F: system ssh -R forwards through OUR listener ───────────────────────────

proc runSshRemoteForwardOnOurServer(): bool =
  ## System `ssh -R` asks our server to listen; the test dials that port
  ## as originator and the bytes round-trip back through the tunnel to
  ## an echo target next to the ssh client.
  let tag = "f-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  defer: removeDir(tmp)
  let keyPath = tmp / "id_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & keyPath) == 0

  let port = freePort()
  let echoPort = freePort()
  let fwdPort = freePort()
  let hk = generateEdKey()
  var apps = initTable[pointer, FwdApp]()
  var srv: SshServer
  srv = newSshServer(hk, "127.0.0.1", port,
    onReady = proc(c: ServerConn) =
      apps[cast[pointer](c)] = FwdApp(
        auth: initAuthServer(c.session.sessionId,
          checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true),
        mux: initMux(true),
        bridges: initTable[uint32, ForwardBridge](),
        listeners: @[])
    ,
    onPacket = proc(c: ServerConn, m: byte, p: seq[byte], q: uint32) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        routeFwdApp(srv, c, app, m, p, q, echoPort)
    ,
    onClose = proc(c: ServerConn) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        for _, b in app.bridges:
          b.closeBoth()
        for l in app.listeners:
          l.closeListener()
        apps.del(cast[pointer](c))
    ,
  )
  # echo target next to the ssh client (same machine here)
  let echoSrv = newTcpServer(srv.loop,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data))
  echoSrv.listen("127.0.0.1", echoPort)

  let sshArgs = @["-p", $port, "-i", keyPath,
             "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=10",
             "-o", "LogLevel=ERROR",
             "-o", "ExitOnForwardFailure=yes",
             "-R", "127.0.0.1:" & $fwdPort & ":127.0.0.1:" & $echoPort,
             "interop@localhost", "-N"]
  var got: seq[byte] = @[]
  var done = false
  var localErr = ""
  try:
    let sshProc = startProcess("ssh", args = sshArgs, options = {poUsePath})
    let t0 = epochTime()
    # wait for our listener to come up (ssh requests post-auth)
    var listening = false
    while epochTime() - t0 < 20:
      srv.poll(25)
      if sshProc.peekExitCode() != -1:
        break
      for _, app in apps:
        for l in app.listeners:
          if not l.closed and l.bound == fwdPort:
            listening = true
      if listening:
        break
    # originator dials the remote-forwarded port on our server
    if listening:
      srv.loop.connect("127.0.0.1", fwdPort,
        onConnect = proc(conn: Connection) =
          discard conn.send("hello-r\n"),
        onData = proc(conn: Connection, data: openArray[byte]) =
          let off = got.len
          got.setLen(off + data.len)
          if data.len > 0:
            copyMem(addr got[off], unsafeAddr data[0], data.len)
          if got == @[byte('h'), byte('e'), byte('l'), byte('l'),
              byte('o'), byte('-'), byte('r'), byte('\n')]:
            done = true
            try: conn.close()
            except CatchableError: discard
        ,
        onClose = proc(conn: Connection) =
          discard
        ,
        onError = proc(err: string) =
          localErr = err
      )
      while not done and epochTime() - t0 < 30:
        srv.poll(25)
        if sshProc.peekExitCode() != -1:
          break
    let code = sshProc.peekExitCode()
    var diag = ""
    if code != -1 and not done:
      try:
        diag = sshProc.errorStream().readAll()
      except ValueError:
        discard
    sshProc.kill()
    sshProc.close()
    result = done
    if not result:
      echo "INTEROP DIAG F: got=", repr(got), " sshCode=", code,
        " err=", repr(diag), " localErr=", localErr
  finally:
    echoSrv.close()
    srv.close()

test "F: system ssh -R forwards through our listener":
  if not (haveTool("ssh") and haveTool("ssh-keygen")):
    skip()
  check runSshRemoteForwardOnOurServer()

# ── G: OUR client requests a remote forward from system sshd ────────────────

proc runOurRemoteForwardOnSshd(): bool =
  ## Our client asks system `sshd` to listen (tcpip-forward), an
  ## originator dials that port, and we bridge the forwarded-tcpip
  ## channel to a local echo target. Tests our global-request sender
  ## and client-side forwarded-tcpip accept against real OpenSSH.
  let tag = "g-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  setFilePermissions(tmp, {fpUserExec, fpUserWrite, fpUserRead})
  defer: removeDir(tmp)
  let hostKeyPath = tmp / "host_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & hostKeyPath) == 0
  let userKey = generateEdKey()
  writeFile(tmp / "authorized_keys", encodeAuthorizedKeysLine(userKey.pubkey) & "\n")
  setFilePermissions(tmp / "authorized_keys",
    {fpUserWrite, fpUserRead})
  let cfgPath = tmp / "sshd_config"
  let port = freePort()
  let fwdPort = freePort()
  let echoPort = freePort()
  writeFile(cfgPath,
    "Port " & $port & "\n" &
    "ListenAddress 127.0.0.1\n" &
    "HostKey " & hostKeyPath & "\n" &
    "PidFile " & tmp / "sshd.pid" & "\n" &
    "AuthorizedKeysFile " & tmp / "authorized_keys" & "\n" &
    "PasswordAuthentication no\n" &
    "PubkeyAuthentication yes\n" &
    "ChallengeResponseAuthentication no\n" &
    "StrictModes no\n" &  # fixtures live under world-writable /tmp; we test our client, not sshd perms
    "UsePAM no\n")
  let sshdBin = findExe("sshd")
  doAssert sshdBin != ""
  let sshdProc = startProcess(sshdBin,
    args = @["-f", cfgPath, "-E", tmp / "sshd.log"], options = {poUsePath})
  defer:
    sshdProc.kill()
    sshdProc.close()
  var up = false
  for _ in 0 ..< 100:
    var probe = newSocket()
    try:
      probe.connect("127.0.0.1", Port(port))
      up = true
      probe.close()
      break
    except OSError:
      sleep(50)
  if not up:
    echo "INTEROP DIAG G: sshd never listened"
    return false

  let user = getEnv("USER", "nobody")
  var diags: seq[string] = @[]
  proc fail(msg: string) =
    diags.add(msg)

  var authed = false
  var authDone = false
  var fwdUp = false
  var fwdFailed = false
  var boundPort = 0
  var cancelOk = false
  var ca = initAuthClient("", [0'u8, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    userKey)
  var cm = initMux(false)
  var cliBridges: seq[ForwardBridge] = @[]
  var cli: SshClient
  proc flushCli() =
    for p in cm.takeOutbox():
      cli.sendRaw(p)
  cli = dial("127.0.0.1", port, autoTrust = true,
    onReady = proc(c: SshClient) =
      ca = initAuthClient(user, c.session.sessionId, userKey)
      ca.authStart()
      for p in ca.takeOutbox():
        c.sendRaw(p)
    ,
    onPacket = proc(c: SshClient, m: byte, p: seq[byte], q: uint32) =
      if m < 80 and not authDone:
        let ev = ca.authFeed(p, q)
        for q in ca.takeOutbox():
          c.sendRaw(q)
        if ev.kind == acSuccess:
          authDone = true
          authed = true
          cm.requestTcpipForward("127.0.0.1", fwdPort)
          flushCli()
      elif m >= 80:
        # Channel packets (90+) and global replies (81/82) both route
        # through the mux; the < 80 / >= 90 split used by the exec/sftp
        # tests would drop tcpip-forward answers on the floor.
        for ev in cm.feed(p, q):
          case ev.kind
          of cevGlobalOk:
            if not fwdUp:
              fwdUp = true
              # Requested an explicit port: some servers (this sshd)
              # answer bare SUCCESS with no port; fall back to what we
              # asked for. A port-0 allocation without a reported port
              # would leave the client blind (never requested here).
              boundPort = if ev.status != 0: int(ev.status) else: fwdPort
            else:
              cancelOk = true
          of cevGlobalFail:
            fwdFailed = true
          of cevForwardedTcpip:
            proc fl() = flushCli()
            proc ob(b: ForwardBridge) =
              cliBridges.add(b)
            serveForwardedTcpip(cli.loop, addr cm, ev, "127.0.0.1",
              echoPort, fl, ob)
          of cevData:
            for b in cliBridges:
              if b.chId == ev.localId and not b.closed:
                b.pumpChannelData(ev.data)
                break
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
        for q in cm.takeOutbox():
          c.sendRaw(q)
    ,
    onError = proc(c: SshClient, msg: string) =
      diags.add("client err: " & msg)
    ,
  )
  # echo target next to our client
  let echoSrv = newTcpServer(cli.loop,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data))
  echoSrv.listen("127.0.0.1", echoPort)

  var ok = false
  try:
    for _ in 0 ..< 240:
      cli.poll(25)
      if fwdUp or fwdFailed:
        break
    if not fwdUp:
      fail("no forward (failed=" & $fwdFailed & ")")
    elif boundPort <= 0:
      fail("no usable bound port")
    else:
      let want = @[byte('h'), byte('e'), byte('l'), byte('l'),
        byte('o'), byte('-'), byte('g'), byte('\n')]
      var back: seq[byte] = @[]
      var gotIt = false
      var origErr = ""
      var dialing = false
      # sshd confirms before (or as) it listens; retry until connected.
      proc dialOrigin() =
        if gotIt or dialing:
          return
        dialing = true
        back.setLen(0) # fresh attempt: drop any partial reply
        cli.loop.connect("127.0.0.1", boundPort,
          onConnect = proc(conn: Connection) =
            # Keep dialing=true until close/error/reply (see E).
            discard conn.send(want),
          onData = proc(conn: Connection, data: openArray[byte]) =
            let off = back.len
            back.setLen(off + data.len)
            if data.len > 0:
              copyMem(addr back[off], unsafeAddr data[0], data.len)
            if back == want:
              gotIt = true
              try: conn.close()
              except CatchableError: discard
          ,
          onClose = proc(conn: Connection) =
            if not gotIt:
              dialing = false
          ,
          onError = proc(err: string) =
            dialing = false
            origErr = err
        )
      for _ in 0 ..< 240:
        cli.poll(25)
        dialOrigin()
        if gotIt:
          break
      if not gotIt:
        fail("no echo (origErr=" & origErr & ")")
      else:
        cm.requestCancelTcpipForward("127.0.0.1", fwdPort)
        flushCli()
        for _ in 0 ..< 200:
          cli.poll(25)
          if cancelOk:
            break
        if not cancelOk:
          fail("no cancel confirm")
        else:
          ok = true
  except SshChannelError as e:
    fail("channel: " & e.msg)
  except CatchableError as e:
    fail("unexpected: " & e.msg)
  try:
    echoSrv.close()
  except CatchableError:
    discard
  try:
    cli.close()
  except CatchableError:
    discard
  result = ok and authed
  if not result:
    echo "INTEROP DIAG G: ok=", ok, " authed=", authed,
      " fwdUp=", fwdUp, " bound=", boundPort, " diags=", diags

test "G: our client requests a remote forward from system sshd":
  if not (haveTool("sshd") and haveTool("ssh-keygen")):
    skip()
  check runOurRemoteForwardOnSshd()

# ── H: OUR client verifies an RSA host key on system sshd ───────────────────

proc runOurClientOnRsaSshd(hashPin = false): bool =
  ## System `sshd` with an RSA host key only; our client verifies the
  ## rsa-sha2 signature and pins the key via a strict known_hosts file
  ## (exercises the generalized blob-based known-hosts path too).
  let tag = "h-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  setFilePermissions(tmp, {fpUserExec, fpUserWrite, fpUserRead})
  defer: removeDir(tmp)
  doAssert execShellCmd("ssh-keygen -q -t rsa -b 2048 -N '' -f " &
    tmp / "host_rsa") == 0
  let userKey = generateEdKey()
  writeFile(tmp / "authorized_keys", encodeAuthorizedKeysLine(userKey.pubkey) & "\n")
  setFilePermissions(tmp / "authorized_keys",
    {fpUserWrite, fpUserRead})
  # known_hosts pin built from sshd's own .pub via our parsers
  let pubLine = readFile(tmp / "host_rsa.pub")
  let (pubAlg, pubBlob, _) = parseAuthorizedKeysBlob(pubLine)
  doAssert pubAlg == HostKeyRsa
  let cfgPath = tmp / "sshd_config"
  let port = freePort()
  writeFile(cfgPath,
    "Port " & $port & "\n" &
    "ListenAddress 127.0.0.1\n" &
    "HostKey " & tmp / "host_rsa" & "\n" &
    "PidFile " & tmp / "sshd.pid" & "\n" &
    "AuthorizedKeysFile " & tmp / "authorized_keys" & "\n" &
    "PasswordAuthentication no\n" &
    "PubkeyAuthentication yes\n" &
    "ChallengeResponseAuthentication no\n" &
    "StrictModes no\n" &  # fixtures live under world-writable /tmp; we test our client, not sshd perms
    "UsePAM no\n" &
    "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n" &
    "PubkeyAcceptedAlgorithms ssh-ed25519\n")
  writeFile(tmp / "known_hosts",
    encodeKnownHostsLine("127.0.0.1", port, HostKeyRsa, pubBlob) & "\n")
  if hashPin:
    doAssert execShellCmd("ssh-keygen -q -H -f " & tmp / "known_hosts") == 0
  let sshdBin = findExe("sshd")
  doAssert sshdBin != ""
  let sshdProc = startProcess(sshdBin,
    args = @["-f", cfgPath, "-E", tmp / "sshd.log"], options = {poUsePath})
  defer:
    sshdProc.kill()
    sshdProc.close()
  var up = false
  for _ in 0 ..< 100:
    var probe = newSocket()
    try:
      probe.connect("127.0.0.1", Port(port))
      up = true
      probe.close()
      break
    except OSError:
      sleep(50)
  if not up:
    echo "INTEROP DIAG H: sshd never listened"
    return false

  let user = getEnv("USER", "nobody")
  var authed = false
  var gotData = ""
  var gotStatus = -1
  var gotClosed = false
  var authDone = false
  var chanOpened = false
  var execSent = false
  var ca = initAuthClient("", [0'u8, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    userKey)
  var cm = initMux(false)
  var cli: SshClient
  cli = dial("127.0.0.1", port,
    knownHostsFile = tmp / "known_hosts",
    onReady = proc(c: SshClient) =
      ca = initAuthClient(user, c.session.sessionId, userKey)
      ca.authStart()
      for p in ca.takeOutbox():
        c.sendRaw(p)
    ,
    onPacket = proc(c: SshClient, m: byte, p: seq[byte], q: uint32) =
      if m < 80 and not authDone:
        let ev = ca.authFeed(p, q)
        for q in ca.takeOutbox():
          c.sendRaw(q)
        if ev.kind == acSuccess:
          authDone = true
          authed = true
          discard cm.openSessionChannel()
          for q in cm.takeOutbox():
            c.sendRaw(q)
      elif m >= 90:
        for ev in cm.feed(p, q):
          case ev.kind
          of cevOpened:
            if not execSent:
              execSent = true
              chanOpened = true
              cm.requestExec(ev.localId, "echo from-rsa")
              for q in cm.takeOutbox():
                c.sendRaw(q)
          of cevData:
            for b in ev.data:
              gotData.add(char(b))
          of cevExitStatus:
            gotStatus = int(ev.status)
          of cevClose:
            gotClosed = true
          else:
            discard
        for q in cm.takeOutbox():
          c.sendRaw(q)
    ,
    onError = proc(c: SshClient, msg: string) =
      echo "client err: ", msg
    ,
  )
  try:
    for _ in 0 ..< 800:
      if gotClosed and gotStatus == 0:
        break
      cli.poll(25)
  finally:
    cli.close()
  result = authed and chanOpened and gotData == "from-rsa\n" and
    gotStatus == 0 and gotClosed and cli.session.peerStrictKex
  if not result:
    echo "INTEROP DIAG H: authed=", authed, " chan=", chanOpened,
      " data=", repr(gotData), " status=", gotStatus,
      " closed=", gotClosed, " strict=", cli.session.peerStrictKex

test "H: our client verifies an RSA host key on system sshd":
  if not (haveTool("sshd") and haveTool("ssh-keygen")):
    skip()
  check runOurClientOnRsaSshd()

test "L: our client strict-verifies a hashed known_hosts pin":
  if not (haveTool("sshd") and haveTool("ssh-keygen")):
    skip()
  check runOurClientOnRsaSshd(hashPin = true)

# ── I: system ssh verifies OUR rsa-sha2 host-key signatures ─────────────────

proc runSshOnRsaOurServer(alg: string): bool =
  ## System `ssh` with HostKeyAlgorithms forced to one rsa-sha2 variant
  ## + strict known_hosts pin against our RSA-only server. The server
  ## key comes from a real ssh-keygen file through loadRsaPrivateKey.
  let tag = sanitize(alg) & "-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-i-" & tag)
  createDir(tmp)
  defer: removeDir(tmp)
  let keyPath = tmp / "id_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & keyPath) == 0
  doAssert execShellCmd("ssh-keygen -q -t rsa -b 2048 -N '' -f " &
    tmp / "host_rsa") == 0
  let rsaKey = loadRsaPrivateKey(tmp / "host_rsa")
  let (pubAlg, pubBlob, _) = parseAuthorizedKeysBlob(readFile(tmp / "host_rsa.pub"))
  doAssert pubAlg == HostKeyRsa

  let port = freePort()
  writeFile(tmp / "known_hosts",
    encodeKnownHostsLine("localhost", port, HostKeyRsa, pubBlob) & "\n")
  var apps = initTable[pointer, SrvApp]()
  var sawExec = ""
  var srv: SshServer
  srv = newSshServer(rsaKey, "127.0.0.1", port,
    onReady = proc(c: ServerConn) =
      apps[cast[pointer](c)] = SrvApp(
        auth: initAuthServer(c.session.sessionId,
          checkKey = proc(u, a: string, blob: seq[byte]): bool {.closure.} = true),
        mux: initMux(true))
    ,
    onPacket = proc(c: ServerConn, m: byte, p: seq[byte], q: uint32) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        routeSrvApp(srv, c, app, m, p, q)
        if app.hasExec:
          sawExec = app.execCmd
    ,
    onClose = proc(c: ServerConn) =
      apps.del(cast[pointer](c))
    ,
  )

  let sshArgs = @["-p", $port, "-i", keyPath,
             "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=yes",
             "-o", "UserKnownHostsFile=" & tmp / "known_hosts",
             "-o", "GlobalKnownHostsFile=/dev/null",
             "-o", "HostKeyAlgorithms=" & alg,
             "-o", "ConnectTimeout=10",
             "-o", "LogLevel=ERROR",
             "interop@localhost", "echo hello-rsa"]
  var sshOut = ""
  var sshErr = ""
  var sshCode = -1
  try:
    let sshProc = startProcess("ssh", args = sshArgs, options = {poUsePath})
    for _ in 0 ..< 1200:
      srv.poll(25)
      sshCode = sshProc.peekExitCode()
      if sshCode != -1:
        break
    if sshCode == -1:
      sshProc.kill()
      srv.poll(50)
    sshOut = sshProc.outputStream().readAll()
    try:
      sshErr = sshProc.errorStream().readAll()
    except ValueError:
      discard
    sshCode = sshProc.peekExitCode()
    sshProc.close()
    result = sawExec == "echo hello-rsa" and sshCode == 0 and sshOut == "ok\n"
    if not result:
      echo "INTEROP DIAG I alg=", alg, " code=", sshCode,
        " out=", repr(sshOut), " err=", repr(sshErr), " exec=", repr(sawExec)
  finally:
    srv.close()

test "I: openssh client verifies our RSA host key (both sha2 variants)":
  if not (haveTool("ssh") and haveTool("ssh-keygen")):
    skip()
  check runSshOnRsaOurServer("rsa-sha2-256")
  check runSshOnRsaOurServer("rsa-sha2-512")

# ── J: RSA user authentication against / from real OpenSSH ──────────────────

proc runOurRsaClientOnSshd(): bool =
  ## Our client authenticates to system sshd with an RSA user key
  ## (loaded from a real ssh-keygen file) and runs an exec.
  let tag = "j1-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  setFilePermissions(tmp, {fpUserExec, fpUserWrite, fpUserRead})
  defer: removeDir(tmp)
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " &
    tmp / "host_ed") == 0
  doAssert execShellCmd("ssh-keygen -q -t rsa -b 2048 -N '' -f " &
    tmp / "id_rsa") == 0
  let rsaUser = loadRsaPrivateKey(tmp / "id_rsa")
  writeFile(tmp / "authorized_keys",
    encodeAuthorizedKeysLineRsa(rsaUser.e, rsaUser.n) & "\n")
  setFilePermissions(tmp / "authorized_keys", {fpUserWrite, fpUserRead})
  let cfgPath = tmp / "sshd_config"
  let port = freePort()
  writeFile(cfgPath,
    "Port " & $port & "\n" &
    "ListenAddress 127.0.0.1\n" &
    "HostKey " & tmp / "host_ed" & "\n" &
    "PidFile " & tmp / "sshd.pid" & "\n" &
    "AuthorizedKeysFile " & tmp / "authorized_keys" & "\n" &
    "PasswordAuthentication no\n" &
    "PubkeyAuthentication yes\n" &
    "ChallengeResponseAuthentication no\n" &
    "StrictModes no\n" &
    "UsePAM no\n" &
    "HostKeyAlgorithms ssh-ed25519\n" &
    "PubkeyAcceptedAlgorithms rsa-sha2-256,rsa-sha2-512\n")
  let sshdBin = findExe("sshd")
  doAssert sshdBin != ""
  let sshdProc = startProcess(sshdBin,
    args = @["-f", cfgPath, "-E", tmp / "sshd.log"], options = {poUsePath})
  defer:
    sshdProc.kill()
    sshdProc.close()
  var up = false
  for _ in 0 ..< 100:
    var probe = newSocket()
    try:
      probe.connect("127.0.0.1", Port(port))
      up = true
      probe.close()
      break
    except OSError:
      sleep(50)
  if not up:
    echo "INTEROP DIAG J1: sshd never listened"
    return false

  let user = getEnv("USER", "nobody")
  var authed = false
  var gotData = ""
  var gotStatus = -1
  var gotClosed = false
  var authDone = false
  var execSent = false
  var ca = initAuthClient("", default(array[32, byte]), rsaKey = rsaUser)
  var cm = initMux(false)
  var cli: SshClient
  cli = dial("127.0.0.1", port, autoTrust = true,
    onReady = proc(c: SshClient) =
      ca = initAuthClient(user, c.session.sessionId, rsaKey = rsaUser)
      ca.authStart()
      for p in ca.takeOutbox():
        c.sendRaw(p)
    ,
    onPacket = proc(c: SshClient, m: byte, p: seq[byte], q: uint32) =
      if m < 80 and not authDone:
        let ev = ca.authFeed(p, q)
        for q in ca.takeOutbox():
          c.sendRaw(q)
        if ev.kind == acSuccess:
          authDone = true
          authed = true
          discard cm.openSessionChannel()
          for q in cm.takeOutbox():
            c.sendRaw(q)
      elif m >= 90:
        for ev in cm.feed(p, q):
          case ev.kind
          of cevOpened:
            if not execSent:
              execSent = true
              cm.requestExec(ev.localId, "echo from-rsa-user")
              for q in cm.takeOutbox():
                c.sendRaw(q)
          of cevData:
            for b in ev.data:
              gotData.add(char(b))
          of cevExitStatus:
            gotStatus = int(ev.status)
          of cevClose:
            gotClosed = true
          else:
            discard
        for q in cm.takeOutbox():
          c.sendRaw(q)
    ,
    onError = proc(c: SshClient, msg: string) =
      echo "client err: ", msg
    ,
  )
  try:
    for _ in 0 ..< 800:
      if gotClosed and gotStatus == 0:
        break
      cli.poll(25)
  finally:
    cli.close()
  result = authed and gotData == "from-rsa-user\n" and gotStatus == 0 and
    gotClosed
  if not result:
    echo "INTEROP DIAG J1: authed=", authed, " data=", repr(gotData),
      " status=", gotStatus, " closed=", gotClosed

proc runSshRsaUserOnOurServer(alg: string): bool =
  ## System `ssh -i rsa_key` (sig alg forced) against our server:
  ## AuthServer must verify the RSA publickey signature.
  let tag = sanitize(alg) & "-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-j2-" & tag)
  createDir(tmp)
  defer: removeDir(tmp)
  doAssert execShellCmd("ssh-keygen -q -t rsa -b 2048 -N '' -f " &
    tmp / "id_rsa") == 0
  let rsaUser = loadRsaPrivateKey(tmp / "id_rsa")
  let wantBlob = rsaPubBlob(rsaUser)

  let port = freePort()
  let hk = generateEdKey()
  var apps = initTable[pointer, SrvApp]()
  var sawExec = ""
  var srv: SshServer
  srv = newSshServer(hk, "127.0.0.1", port,
    onReady = proc(c: ServerConn) =
      apps[cast[pointer](c)] = SrvApp(
        auth: initAuthServer(c.session.sessionId,
          checkKey = proc(u, a: string, blob: seq[byte]): bool {.closure.} =
            blob == wantBlob),
        mux: initMux(true))
    ,
    onPacket = proc(c: ServerConn, m: byte, p: seq[byte], q: uint32) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        routeSrvApp(srv, c, app, m, p, q)
        if app.hasExec:
          sawExec = app.execCmd
    ,
    onClose = proc(c: ServerConn) =
      apps.del(cast[pointer](c))
    ,
  )

  let sshArgs = @["-p", $port, "-i", tmp / "id_rsa",
             "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "PubkeyAcceptedAlgorithms=" & alg,
             "-o", "IdentitiesOnly=yes",
             "-o", "ConnectTimeout=10",
             "-o", "LogLevel=ERROR",
             "interop@localhost", "echo hello-j"]
  var sshOut = ""
  var sshErr = ""
  var sshCode = -1
  try:
    let sshProc = startProcess("ssh", args = sshArgs, options = {poUsePath})
    for _ in 0 ..< 1200:
      srv.poll(25)
      sshCode = sshProc.peekExitCode()
      if sshCode != -1:
        break
    if sshCode == -1:
      sshProc.kill()
      srv.poll(50)
    sshOut = sshProc.outputStream().readAll()
    try:
      sshErr = sshProc.errorStream().readAll()
    except ValueError:
      discard
    sshCode = sshProc.peekExitCode()
    sshProc.close()
    result = sawExec == "echo hello-j" and sshCode == 0 and sshOut == "ok\n"
    if not result:
      echo "INTEROP DIAG J2 alg=", alg, " code=", sshCode,
        " out=", repr(sshOut), " err=", repr(sshErr), " exec=", repr(sawExec)
  finally:
    srv.close()

test "J: RSA userauth both directions vs OpenSSH":
  if not (haveTool("ssh") and haveTool("ssh-keygen") and haveTool("sshd")):
    skip()
  check runOurRsaClientOnSshd()
  check runSshRsaUserOnOurServer("rsa-sha2-256")
  check runSshRsaUserOnOurServer("rsa-sha2-512")

# ── K: delayed zlib compression vs real OpenSSH, both directions ────────────

proc runSshCompressedOnOurServer(): bool =
  ## System `ssh -o Compression=yes` against our server built with
  ## compression opted in: delayed zlib activates after auth.
  let tag = "k1-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  defer: removeDir(tmp)
  let keyPath = tmp / "id_ed"
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " & keyPath) == 0

  let port = freePort()
  let hk = generateEdKey()
  var apps = initTable[pointer, SrvApp]()
  var sawExec = ""
  var sawComp = ""
  var srv: SshServer
  srv = newSshServer(hk, "127.0.0.1", port, compression = true,
    onReady = proc(c: ServerConn) =
      apps[cast[pointer](c)] = SrvApp(
        auth: initAuthServer(c.session.sessionId,
          checkKey = proc(u, alg: string, blob: seq[byte]): bool {.closure.} = true),
        mux: initMux(true))
    ,
    onPacket = proc(c: ServerConn, m: byte, p: seq[byte], q: uint32) =
      let app = apps.getOrDefault(cast[pointer](c))
      if app != nil:
        routeSrvApp(srv, c, app, m, p, q)
        if app.hasExec:
          sawExec = app.execCmd
          sawComp = c.session.compC2s
    ,
    onClose = proc(c: ServerConn) =
      apps.del(cast[pointer](c))
    ,
  )

  let sshArgs = @["-p", $port, "-i", keyPath,
             "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "Compression=yes",
             "-o", "ConnectTimeout=10",
             "-o", "LogLevel=ERROR",
             "interop@localhost", "echo hello-k"]
  var sshOut = ""
  var sshErr = ""
  var sshCode = -1
  try:
    let sshProc = startProcess("ssh", args = sshArgs, options = {poUsePath})
    for _ in 0 ..< 1200:
      srv.poll(25)
      sshCode = sshProc.peekExitCode()
      if sshCode != -1:
        break
    if sshCode == -1:
      sshProc.kill()
      srv.poll(50)
    sshOut = sshProc.outputStream().readAll()
    try:
      sshErr = sshProc.errorStream().readAll()
    except ValueError:
      discard
    sshCode = sshProc.peekExitCode()
    sshProc.close()
    result = sawExec == "echo hello-k" and sshCode == 0 and sshOut == "ok\n" and
      sawComp == CompZlibDelayed
    if not result:
      echo "INTEROP DIAG K1: code=", sshCode, " out=", repr(sshOut),
        " err=", repr(sshErr), " exec=", repr(sawExec), " comp=", sawComp
  finally:
    srv.close()

proc runOurCompressedClientOnSshd(): bool =
  ## Our client with compression opted in runs exec on system sshd
  ## (delayed zlib negotiated; channel data rides compressed).
  let tag = "k2-" & $getCurrentProcessId()
  let tmp = getTempDir() / ("nssh-interop-" & tag)
  createDir(tmp)
  setFilePermissions(tmp, {fpUserExec, fpUserWrite, fpUserRead})
  defer: removeDir(tmp)
  doAssert execShellCmd("ssh-keygen -q -t ed25519 -N '' -f " &
    tmp / "host_ed") == 0
  let userKey = generateEdKey()
  writeFile(tmp / "authorized_keys", encodeAuthorizedKeysLine(userKey.pubkey) & "\n")
  setFilePermissions(tmp / "authorized_keys", {fpUserWrite, fpUserRead})
  let cfgPath = tmp / "sshd_config"
  let port = freePort()
  writeFile(cfgPath,
    "Port " & $port & "\n" &
    "ListenAddress 127.0.0.1\n" &
    "HostKey " & tmp / "host_ed" & "\n" &
    "PidFile " & tmp / "sshd.pid" & "\n" &
    "AuthorizedKeysFile " & tmp / "authorized_keys" & "\n" &
    "PasswordAuthentication no\n" &
    "PubkeyAuthentication yes\n" &
    "ChallengeResponseAuthentication no\n" &
    "StrictModes no\n" &
    "UsePAM no\n" &
    "HostKeyAlgorithms ssh-ed25519\n" &
    "PubkeyAcceptedAlgorithms ssh-ed25519\n")
  let sshdBin = findExe("sshd")
  doAssert sshdBin != ""
  let sshdProc = startProcess(sshdBin,
    args = @["-f", cfgPath, "-E", tmp / "sshd.log"], options = {poUsePath})
  defer:
    sshdProc.kill()
    sshdProc.close()
  var up = false
  for _ in 0 ..< 100:
    var probe = newSocket()
    try:
      probe.connect("127.0.0.1", Port(port))
      up = true
      probe.close()
      break
    except OSError:
      sleep(50)
  if not up:
    echo "INTEROP DIAG K2: sshd never listened"
    return false

  let user = getEnv("USER", "nobody")
  var authed = false
  var gotData = ""
  var gotStatus = -1
  var gotClosed = false
  var authDone = false
  var execSent = false
  var ca = initAuthClient("", default(array[32, byte]), userKey)
  var cm = initMux(false)
  var cli: SshClient
  cli = dial("127.0.0.1", port, autoTrust = true, compression = true,
    onReady = proc(c: SshClient) =
      ca = initAuthClient(user, c.session.sessionId, userKey)
      ca.authStart()
      for p in ca.takeOutbox():
        c.sendRaw(p)
    ,
    onPacket = proc(c: SshClient, m: byte, p: seq[byte], q: uint32) =
      if m < 80 and not authDone:
        let ev = ca.authFeed(p, q)
        for q in ca.takeOutbox():
          c.sendRaw(q)
        if ev.kind == acSuccess:
          authDone = true
          authed = true
          discard cm.openSessionChannel()
          for q in cm.takeOutbox():
            c.sendRaw(q)
      elif m >= 90:
        for ev in cm.feed(p, q):
          case ev.kind
          of cevOpened:
            if not execSent:
              execSent = true
              cm.requestExec(ev.localId, "echo from-k2")
              for q in cm.takeOutbox():
                c.sendRaw(q)
          of cevData:
            for b in ev.data:
              gotData.add(char(b))
          of cevExitStatus:
            gotStatus = int(ev.status)
          of cevClose:
            gotClosed = true
          else:
            discard
        for q in cm.takeOutbox():
          c.sendRaw(q)
    ,
    onError = proc(c: SshClient, msg: string) =
      echo "client err: ", msg
    ,
  )
  try:
    for _ in 0 ..< 800:
      if gotClosed and gotStatus == 0:
        break
      cli.poll(25)
  finally:
    cli.close()
  result = authed and gotData == "from-k2\n" and gotStatus == 0 and gotClosed and
    cli.session.compC2s == CompZlibDelayed
  if not result:
    echo "INTEROP DIAG K2: authed=", authed, " data=", repr(gotData),
      " status=", gotStatus, " closed=", gotClosed,
      " comp=", cli.session.compC2s

test "K: delayed compression vs OpenSSH (both directions)":
  if not (haveTool("ssh") and haveTool("ssh-keygen") and haveTool("sshd")):
    skip()
  when defined(nsshCompression):
    check runSshCompressedOnOurServer()
    check runOurCompressedClientOnSshd()
  else:
    # Built without compression: opting in must fail loudly, not vanish.
    expect ValueError:
      discard dial("127.0.0.1", 1, compression = true)
