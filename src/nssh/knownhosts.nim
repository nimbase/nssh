# SSH known_hosts: parse, match, persist ssh-ed25519 and ssh-rsa pins.
#
# File format (OpenSSH CLIENT.INPUT): one line per key:
#   hosts SP alg SP base64 [SP comment]
# where hosts is a comma-separated list of host patterns, each either
# `host`, `host,host2`, `[host]:port`, or hashed `|1|salt|hash`.
# MVP scope: plain hosts + `[host]:port` + hashed `|1|` entries;
# ed25519 and RSA keys. Markers (@revoked/@cert-authority) and other
# key types raise a descriptive error instead of being silently skipped.

import std/base64
import std/sequtils
import std/strutils
import std/os

import ./hostkeys
import ./session

type
  KnownHostsError* = object of ValueError

proc parseHostPattern*(pat: string): tuple[host: string, port: int] =
  ## `example.com` -> ("example.com", -1); `[example.com]:2222` -> host+port.
  let p = pat.strip()
  if p.len == 0:
    raise newException(KnownHostsError, "ssh known_hosts: empty host pattern")
  if p[0] == '[':
    let closeIdx = p.find(']')
    if closeIdx < 0:
      raise newException(KnownHostsError, "ssh known_hosts: bad [host]:port " & p)
    let host = p[1 ..< closeIdx]
    let rest = p[closeIdx + 1 .. ^1]
    if rest.len == 0:
      return (host, -1)
    if rest.len < 2 or rest[0] != ':':
      raise newException(KnownHostsError, "ssh known_hosts: bad [host]:port " & p)
    try:
      return (host, parseInt(rest[1 .. ^1]))
    except ValueError:
      raise newException(KnownHostsError, "ssh known_hosts: bad port " & p)
  if p.startsWith("|1|") or p.startsWith("|"):
    raise newException(KnownHostsError,
      "ssh known_hosts: hashed host pattern (use parseHashedHostPattern)")
  if p.startsWith("@"):
    raise newException(KnownHostsError,
      "ssh known_hosts: markers unsupported: " & p)
  return (p, -1)

proc decodeHashedPart(s, what: string): seq[byte] =
  try:
    result = cast[seq[byte]](base64.decode(s))
  except ValueError as e:
    raise newException(KnownHostsError,
      "ssh known_hosts: bad base64 in hashed host " & what & ": " & e.msg)
  if base64.encode(result) != s:
    raise newException(KnownHostsError,
      "ssh known_hosts: non-canonical base64 in hashed host " & what)

proc parseHashedHostPattern*(pat: string):
    tuple[salt, hostHash: seq[byte]] =
  ## `|1|base64-salt|base64-hash` from a hashed known_hosts entry.
  ## Salt and HMAC-SHA1 hash are both the 20-byte SHA-1 size OpenSSH
  ## writes; anything else is malformed and fails closed.
  let p = pat.strip()
  let parts = p.split('|')
  if parts.len != 4 or parts[0].len != 0:
    raise newException(KnownHostsError,
      "ssh known_hosts: malformed hashed host pattern")
  if parts[1] != "1":
    raise newException(KnownHostsError,
      "ssh known_hosts: unsupported hashed host version " & parts[1])
  result.salt = decodeHashedPart(parts[2], "salt")
  result.hostHash = decodeHashedPart(parts[3], "hash")
  if result.salt.len != 20 or result.hostHash.len != 20:
    raise newException(KnownHostsError,
      "ssh known_hosts: hashed host salt/hash must be 20 bytes")

proc parseKnownHostsLine*(line: string): seq[KnownHostEntry] =
  ## Expand one line into entries (one per host pattern). Raises on
  ## empty/comment lines, malformed hashed hosts, markers, or
  ## non-ed25519/non-RSA algorithms.
  result = @[]
  let s = line.strip()
  if s.len == 0 or s[0] == '#':
    raise newException(KnownHostsError, "ssh known_hosts: empty or comment line")
  let parts = s.splitWhitespace(maxsplit = 3)
  if parts.len < 3:
    raise newException(KnownHostsError, "ssh known_hosts: bad line: " & line)
  if parts[0].startsWith("@"):
    raise newException(KnownHostsError,
      "ssh known_hosts: markers unsupported: " & parts[0])
  if parts[1] != HostKeyEd25519 and parts[1] != HostKeyRsa:
    raise newException(KnownHostsError,
      "ssh known_hosts: unsupported algorithm " & parts[1])
  let blob =
    try:
      base64.decode(parts[2])
    except ValueError as e:
      raise newException(KnownHostsError, "ssh known_hosts: bad base64: " & e.msg)
  if blob.len == 0:
    raise newException(KnownHostsError, "ssh known_hosts: empty key blob")
  # Validate the blob parses for its algorithm (rejects garbage early).
  if parts[1] == HostKeyEd25519:
    discard parsePubBlob(blob.toOpenArrayByte(0, blob.high))
  else:
    discard parseRsaPubBlob(blob.toOpenArrayByte(0, blob.high))
  for pat in parts[0].split(','):
    let p = pat.strip()
    if p.startsWith("|"):
      let (salt, hostHash) = parseHashedHostPattern(p)
      result.add(KnownHostEntry(host: "", port: -1, alg: parts[1],
        blob: blob.toOpenArrayByte(0, blob.high).toSeq(),
        hostSalt: salt, hostHash: hostHash))
    else:
      let (host, port) = parseHostPattern(p)
      result.add(KnownHostEntry(host: host, port: port, alg: parts[1],
        blob: blob.toOpenArrayByte(0, blob.high).toSeq()))

proc loadKnownHosts*(path: string): seq[KnownHostEntry] =
  ## Load a known_hosts file, skipping blanks/comments, failing on
  ## malformed data lines (fail-closed: never silently accept).
  result = @[]
  if not fileExists(path):
    return @[]
  for line in readFile(path).splitLines():
    let s = line.strip()
    if s.len == 0 or s[0] == '#':
      continue
    for e in parseKnownHostsLine(s):
      result.add(e)

proc matchKnownHostEntry*(entries: openArray[KnownHostEntry], host: string,
    port: int, alg: string, blob: openArray[byte]): bool =
  for e in entries:
    if e.alg != alg:
      continue
    if e.blob != blob:
      continue
    if e.port != -1 and port != 0 and e.port != port:
      continue
    if not e.hostMatchesKnownEntry(host, port):
      continue
    return true
  return false

proc encodeKnownHostsLine*(host: string, port: int,
    alg: string, blob: openArray[byte]): string =
  ## `host alg BASE64` or `[host]:port alg BASE64` (any key algorithm).
  let b64 = base64.encode(blob)
  let h = if port > 0 and port != 22: "[" & host & "]:" & $port else: host
  result = h & " " & alg & " " & b64

proc appendKnownHost*(path: string, host: string, port: int,
    alg: string, blob: openArray[byte]) =
  ## Append one pin, creating parent dirs. Caller should have verified
  ## out-of-band (TOFU prompt / fingerprint check) before calling.
  let (dir, _) = splitPath(path)
  if dir.len > 0:
    createDir(dir)
  var f = open(path, fmAppend)
  defer: f.close()
  f.writeLine(encodeKnownHostsLine(host, port, alg, blob))
