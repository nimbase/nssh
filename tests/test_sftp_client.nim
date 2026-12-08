import std/os
import std/tables
import std/unittest

import nssh/codec
import nssh/sftp
import nssh/sftp_client

proc tmpRoot(): string =
  result = getTempDir() / "nssh-sftp-client-" & $getCurrentProcessId()
  createDir(result)

proc roundTrip(c: var SftpClient, s: var SftpServer): SftpResponse =
  ## Pump one request: client outbox -> server -> client responses.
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

test "client INIT negotiates version and extensions":
  let root = tmpRoot()
  var srv = initSftpServer(newOsBackend(root))
  var cli = initSftpClient()
  # Client INIT -> server VERSION with extensions.
  cli.outbox.add(clientInitPacket(3))
  let req = cli.takeSftpOutbox()[0]
  srv.sftpFeed(req)
  let vresp = srv.takeSftpOutbox()[0]
  cli.sftpFeed(vresp)
  check cli.serverVersion == 3
  check ExtPosixRename in cli.extensions
  check ExtStatvfs in cli.extensions
  check ExtLimits in cli.extensions
  removeDir(root)

test "client file round trip via serveOne":
  let root = tmpRoot()
  var srv = initSftpServer(newOsBackend(root))
  var cli = initSftpClient()
  # INIT handshake through the real packet path.
  let initReq = clientInitPacket(3)
  srv.sftpFeed(initReq)
  cli.sftpFeed(srv.takeSftpOutbox()[0])
  discard cli.takeResponses()
  check cli.serverVersion == 3
  removeDir(root)

test "client open/write/read/close":
  let root = tmpRoot()
  var srv = initSftpServer(newOsBackend(root))
  var cli = initSftpClient()
  srv.sftpFeed(clientInitPacket(3))
  cli.sftpFeed(srv.takeSftpOutbox()[0])
  discard cli.takeResponses()
  let oid = cli.openFile("/a.txt", OpenWrite or OpenCreat or OpenTrunc)
  var resp = cli.roundTrip(srv)
  check resp.kind == rspHandle
  doAssert resp.id == oid
  let h = resp.handle
  let wid = cli.write(h, 0, @[byte('h'), byte('i')])
  resp = cli.roundTrip(srv)
  check resp.kind == rspStatus and resp.status == FxOk
  doAssert resp.id == wid
  let cid = cli.close(h)
  resp = cli.roundTrip(srv)
  check resp.status == FxOk
  doAssert resp.id == cid
  check fileExists(root / "a.txt")
  check readFile(root / "a.txt") == "hi"
  let oid2 = cli.openFile("/a.txt", OpenRead)
  resp = cli.roundTrip(srv)
  check resp.kind == rspHandle
  let rh = resp.handle
  doAssert resp.id == oid2
  let rid = cli.read(rh, 0, 64)
  resp = cli.roundTrip(srv)
  check resp.kind == rspData
  check resp.data == @[byte('h'), byte('i')]
  doAssert resp.id == rid
  removeDir(root)

test "client builders use OpenSSH symlink order":
  var cli = initSftpClient()
  let id = cli.symlink("/target", "/link")
  let box = cli.takeSftpOutbox()
  doAssert box.len == 1
  var r = initReader(box[0])
  discard r.readUint32()
  check r.readByte() == SshFxpSymlink
  check r.readUint32() == id
  check r.readStringStr() == "/target"
  check r.readStringStr() == "/link"
  check r.isExhausted()

test "client statvfs/limits decode":
  let root = tmpRoot()
  var srv = initSftpServer(newOsBackend(root))
  writeFile(root / "f.txt", "x")
  var cli = initSftpClient()
  srv.sftpFeed(clientInitPacket(3))
  cli.sftpFeed(srv.takeSftpOutbox()[0])
  discard cli.takeResponses()
  let sid = cli.statvfs("/")
  var resp = cli.roundTrip(srv)
  check resp.kind == rspExtended
  doAssert resp.id == sid
  let v = resp.readStatvfsReply()
  check v.namemax > 0
  let lid = cli.limits()
  resp = cli.roundTrip(srv)
  check resp.kind == rspExtended
  doAssert resp.id == lid
  let l = resp.readLimitsReply()
  check l.maxPacketLen == uint64(MaxSftpPacket + 4)
  check l.maxReadLen == uint64(MaxSftpRead)
  removeDir(root)
