import std/os
import std/unittest

import nssh/codec
import nssh/sftp
import nssh/sftp_client

proc tmpRoot(): string =
  result = getTempDir() / "nssh-sftp-ext-" & $getCurrentProcessId()
  createDir(result)

proc handshake(root: string, s: var SftpServer, c: var SftpClient) =
  s = initSftpServer(newOsBackend(root))
  c = initSftpClient()
  s.sftpFeed(clientInitPacket(3))
  c.sftpFeed(s.takeSftpOutbox()[0])
  discard c.takeResponses()

proc roundTrip(c: var SftpClient, s: var SftpServer): SftpResponse =
  let box = c.takeSftpOutbox()
  doAssert box.len >= 1
  let req = box[^1]
  var r = initReader(req)
  discard r.readUint32()
  let typ = r.readByte()
  var body = newSeq[byte](req.len - 5)
  if body.len > 0:
    copyMem(addr body[0], unsafeAddr req[5], body.len)
  let resps = s.serveOne(typ, body)
  doAssert resps.len == 1
  c.sftpFeed(resps[0])
  let rs = c.takeResponses()
  doAssert rs.len == 1
  rs[0]

test "VERSION advertises extensions":
  let root = tmpRoot()
  var s = initSftpServer(newOsBackend(root))
  s.sftpFeed(clientInitPacket(3))
  let v = s.takeSftpOutbox()[0]
  var r = initReader(v)
  discard r.readUint32()
  check r.readByte() == SshFxpVersion
  check r.readUint32() == 3
  var exts: seq[string] = @[]
  while not r.isExhausted():
    exts.add(r.readStringStr())
    discard r.readStringStr()
  check ExtPosixRename in exts
  check ExtStatvfs in exts
  check ExtFstatvfs in exts
  check ExtHardlink in exts
  check ExtFsync in exts
  check ExtLsetstat in exts
  check ExtLimits in exts
  removeDir(root)

test "posix-rename atomically replaces":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  writeFile(root / "a.txt", "aaa")
  writeFile(root / "b.txt", "bbb")
  discard c.posixRename("/a.txt", "/b.txt")
  check c.roundTrip(s).status == FxOk
  check readFile(root / "b.txt") == "aaa"
  check not fileExists(root / "a.txt")
  removeDir(root)

test "statvfs returns full 11-field struct":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  discard c.statvfs("/")
  let resp = c.roundTrip(s)
  check resp.kind == rspExtended
  let v = resp.readStatvfsReply()
  check v.namemax > 0
  check v.bsize > 0
  removeDir(root)

test "fstatvfs on open handle":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  writeFile(root / "f.txt", "data")
  discard c.openFile("/f.txt", OpenRead)
  var resp = c.roundTrip(s)
  check resp.kind == rspHandle
  discard c.fstatvfs(resp.handle)
  resp = c.roundTrip(s)
  check resp.kind == rspExtended
  check resp.readStatvfsReply().namemax > 0
  removeDir(root)

test "hardlink creates second directory entry":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  writeFile(root / "orig.txt", "content")
  discard c.hardlink("/orig.txt", "/link.txt")
  check c.roundTrip(s).status == FxOk
  check readFile(root / "link.txt") == "content"
  removeDir(root)

test "fsync on open handle is Ok":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  discard c.openFile("/w.txt", OpenWrite or OpenCreat or OpenTrunc)
  var resp = c.roundTrip(s)
  check resp.kind == rspHandle
  discard c.fsync(resp.handle)
  check c.roundTrip(s).status == FxOk
  removeDir(root)

test "limits advertises server caps":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  discard c.limits()
  let resp = c.roundTrip(s)
  check resp.kind == rspExtended
  let l = resp.readLimitsReply()
  check l.maxPacketLen == uint64(MaxSftpPacket + 4)
  check l.maxReadLen == uint64(MaxSftpRead)
  check l.maxWriteLen == uint64(MaxSftpRead)
  check l.maxOpenHandles > 0
  removeDir(root)

test "denyExtensions rejects posix-rename":
  let root = tmpRoot()
  var s = initSftpServer(newOsBackend(root))
  s.denyExtensions = @[ExtPosixRename]
  var c = initSftpClient()
  s.sftpFeed(clientInitPacket(3))
  c.sftpFeed(s.takeSftpOutbox()[0])
  discard c.takeResponses()
  writeFile(root / "a.txt", "a")
  discard c.posixRename("/a.txt", "/b.txt")
  let box = c.takeSftpOutbox()
  doAssert box.len == 1
  let req = box[^1]
  var r = initReader(req)
  discard r.readUint32()
  let typ = r.readByte()
  var body = newSeq[byte](req.len - 5)
  copyMem(addr body[0], unsafeAddr req[5], body.len)
  let resps = s.serveOne(typ, body)
  c.sftpFeed(resps[0])
  check c.takeResponses()[0].status == FxOpUnsupported
  check not fileExists(root / "b.txt")
  removeDir(root)

test "symlink follows OpenSSH order target-then-link":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  writeFile(root / "real.txt", "real")
  discard c.symlink("/real.txt", "/alias")
  check c.roundTrip(s).status == FxOk
  when defined(posix):
    check symlinkExists(root / "alias")
    # Raw target is stored as sent (client-visible path); the backend
    # re-roots absolute targets on follow (chroot semantics).
    check s.backend.readlink("/alias") == "/real.txt"
    let h = s.backend.openFile("/alias", OpenRead, SftpAttrs())
    check s.backend.read(h, 0, 64) == @[byte('r'), byte('e'),
      byte('a'), byte('l')]
    s.backend.close(h)
  removeDir(root)

test "uploadFile/downloadFile stream without holding all bytes":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  let src = root / "src.bin"
  block:
    var f = open(src, fmWrite)
    for i in 0 ..< 1000:
      f.write("0123456789")
    f.close()
  proc transact(req: seq[byte]): seq[byte] =
    var r = initReader(req)
    discard r.readUint32()
    let typ = r.readByte()
    var body = newSeq[byte](req.len - 5)
    if body.len > 0:
      copyMem(addr body[0], unsafeAddr req[5], body.len)
    let resps = s.serveOne(typ, body)
    doAssert resps.len == 1
    resps[0]
  c.uploadFile(src, "/up.bin", transact)
  check fileExists(root / "up.bin")
  check getFileSize(root / "up.bin") == 10000
  let dst = root / "down.bin"
  c.downloadFile("/up.bin", dst, transact)
  check readFile(dst) == readFile(src)
  removeDir(root)

test "one-shot helpers round trip":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  proc transact(req: seq[byte]): seq[byte] =
    var r = initReader(req)
    discard r.readUint32()
    let typ = r.readByte()
    var body = newSeq[byte](req.len - 5)
    if body.len > 0:
      copyMem(addr body[0], unsafeAddr req[5], body.len)
    let resps = s.serveOne(typ, body)
    doAssert resps.len == 1
    resps[0]
  writeFile(root / "base.txt", "12345678")
  let st = c.statPath("/base.txt", transact)
  check (st.mask and AttrSize) != 0
  check st.size == 8
  let lst = c.lstatPath("/base.txt", transact)
  check lst.size == 8
  c.mkdirPath("/d", transact)
  check dirExists(root / "d")
  check c.realpathStr("/d", transact) == "/d"
  c.symlinkPath("/base.txt", "/alias", transact)
  check c.readlinkStr("/alias", transact) == "/base.txt"
  let names = c.listDir("/", transact)
  check names.len >= 3
  c.removePath("/alias", transact)
  check not symlinkExists(root / "alias")
  c.renamePath("/base.txt", "/renamed.txt", transact)
  check fileExists(root / "renamed.txt")
  c.rmdirPath("/d", transact)
  check not dirExists(root / "d")
  check c.expandPathStr("/renamed.txt", transact) == "/renamed.txt"
  check c.homeDirStr("", transact) == "/"
  removeDir(root)

test "listDir and readAll":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  proc transact(req: seq[byte]): seq[byte] =
    var r = initReader(req)
    discard r.readUint32()
    let typ = r.readByte()
    var body = newSeq[byte](req.len - 5)
    if body.len > 0:
      copyMem(addr body[0], unsafeAddr req[5], body.len)
    let resps = s.serveOne(typ, body)
    doAssert resps.len == 1
    resps[0]
  writeFile(root / "a.txt", "aa")
  writeFile(root / "b.txt", "bbbb")
  let names = c.listDir("/", transact)
  var got: seq[string] = @[]
  for n in names:
    got.add(n.filename)
  check "a.txt" in got
  check "b.txt" in got
  let all = c.readAll("/a.txt", transact)
  check all == @[byte('a'), byte('a')]
  expect SftpError:
    discard c.readAll("/b.txt", transact, maxBytes = 2)
  removeDir(root)

test "negotiateLimits caches and clamps chunks":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  proc transact(req: seq[byte]): seq[byte] =
    var r = initReader(req)
    discard r.readUint32()
    let typ = r.readByte()
    var body = newSeq[byte](req.len - 5)
    if body.len > 0:
      copyMem(addr body[0], unsafeAddr req[5], body.len)
    let resps = s.serveOne(typ, body)
    doAssert resps.len == 1
    resps[0]
  check not c.hasLimits
  let l = c.negotiateLimits(transact)
  check c.hasLimits
  check l.maxWriteLen == uint64(MaxSftpRead)
  check c.effectiveChunk(1_000_000, read = true) == MaxSftpRead
  check c.effectiveChunk(1024, read = true) == 1024
  removeDir(root)

test "responses match by id even when pipelined":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  writeFile(root / "p1.txt", "1")
  writeFile(root / "p2.txt", "2")
  let id1 = c.openFile("/p1.txt", OpenRead)
  let id2 = c.openFile("/p2.txt", OpenRead)
  let box = c.takeSftpOutbox()
  doAssert box.len == 2
  # Serve second request first, feed both replies.
  for req in [box[1], box[0]]:
    var r = initReader(req)
    discard r.readUint32()
    let typ = r.readByte()
    var body = newSeq[byte](req.len - 5)
    copyMem(addr body[0], unsafeAddr req[5], body.len)
    for resp in s.serveOne(typ, body):
      c.sftpFeed(resp)
  # Out-of-order arrival still resolves by id.
  let r1 = c.expectResponse(id1)
  let r2 = c.expectResponse(id2)
  check r1.kind == rspHandle
  check r2.kind == rspHandle
  check r1.id == id1
  check r2.id == id2
  expect SftpError:
    discard c.expectResponse(id1)
  expect SftpError:
    discard c.transactWith(999999'u32, proc(req: seq[byte]): seq[byte] =
      doAssert false, "must not transact"
      @[])
  removeDir(root)

test "requireData raises SftpError on failure status":
  let root = tmpRoot()
  var s: SftpServer
  var c: SftpClient
  handshake(root, s, c)
  let rid = c.read("nope-handle", 0, 32)
  var box = c.takeSftpOutbox()
  var r = initReader(box[^1])
  discard r.readUint32()
  let typ = r.readByte()
  var body = newSeq[byte](box[^1].len - 5)
  copyMem(addr body[0], unsafeAddr box[^1][5], body.len)
  c.sftpFeed(s.serveOne(typ, body)[0])
  let resp = c.expectResponse(rid)
  check resp.kind == rspStatus
  expect SftpError:
    discard resp.requireData("read")
  expect SftpError:
    discard resp.requireHandle("open")
  removeDir(root)
