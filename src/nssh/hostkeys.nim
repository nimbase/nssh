# SSH host/user keys: ssh-ed25519 and RSA (sign + verify) blobs,
# signatures, authorized_keys lines, OpenSSH fingerprints, and RSA
# private-key generation/loading. Ed crypto via nimcypher true
# Ed25519 (SHA-512). RSA backend: OpenSSL (default, via powpow's
# compile-time-linked bindings) or pure nimcypher (-d:nsshPureRsa).

import std/base64
import std/sequtils
import std/sysrand
import std/strutils

import nimcypher/algos/ed25519 as edAlgo
import nimcypher/hash as hashApi
import nimcypher/algos/rsa as rsaAlgo
import nimcypher/algos/bigint_ext as rsaBigints
import bigints

when not defined(nsshPureRsa):
  # Default backend: OpenSSL via powpow's compile-time-linked bindings
  # (deterministic single TLS lib, unlike stdlib's dlopen wrapper).
  # Generation and private-key parsing stay backend-neutral (pure Nim
  # math over the same BE components).
  import powpow/net/tlsapi as tlsRsa

import ./codec

const
  HostKeyEd25519* = "ssh-ed25519"
  EdPubLen* = 32
  EdSigLen* = 64
  EdSeedLen* = 32
  EdSecLen* = 64
  HostKeyRsa* = "ssh-rsa"
  RsaSigSha256* = "rsa-sha2-256"
  RsaSigSha512* = "rsa-sha2-512"

type
  SshKeyError* = object of ValueError

  EdKeyPair* = object
    seed*: array[32, byte]   ## keep secret
    seckey*: array[64, byte] ## seed || pubkey, keep secret
    pubkey*: array[32, byte]

  RsaKeyPair* = object
    ## RSA private key as unsigned big-endian magnitudes. `p`/`q` feed
    ## the pure backend's CRT signing; `d` feeds both backends.
    n*: seq[byte]
    e*: seq[byte]
    d*: seq[byte] ## keep secret
    p*: seq[byte] ## keep secret
    q*: seq[byte] ## keep secret

proc generateEdKey*(): EdKeyPair =
  let rnd = urandom(32)
  var seed: array[32, byte]
  copyMem(addr seed[0], unsafeAddr rnd[0], 32)
  let (seckey, pubkey) = edAlgo.ed25519KeyPair(seed)
  result = EdKeyPair(seed: seed, seckey: seckey, pubkey: pubkey)

proc edKeyFromSeed*(seed: array[32, byte]): EdKeyPair =
  let (seckey, pubkey) = edAlgo.ed25519KeyPair(seed)
  result = EdKeyPair(seed: seed, seckey: seckey, pubkey: pubkey)

proc edSign*(key: EdKeyPair, message: openArray[byte]): array[64, byte] =
  edAlgo.ed25519Sign(message, key.seckey)

proc edVerify*(pubkey: array[32, byte], message: openArray[byte],
               sig: array[64, byte]): bool =
  edAlgo.ed25519Check(sig, pubkey, message)

# ── SSH wire blobs (RFC 4253 §6.6) ──────────────────────────────────────────

proc encodePubBlob*(pubkey: array[32, byte]): seq[byte] =
  ## string "ssh-ed25519" || string pubkey.
  var w = initWriter()
  w.writeString(HostKeyEd25519)
  w.writeString(pubkey)
  result = w.toBytes()

proc hostKeyAlg*(blob: openArray[byte]): string =
  ## First string of a public key blob ("ssh-ed25519" / "ssh-rsa").
  var r = initReader(blob)
  result = r.readStringStr()

proc parsePubBlob*(blob: openArray[byte]): array[32, byte] =
  var r = initReader(blob)
  let alg = r.readStringStr()
  if alg != HostKeyEd25519:
    raise newException(SshKeyError, "ssh key: unsupported algorithm " & alg)
  let key = r.readString()
  if key.len != EdPubLen:
    raise newException(SshKeyError, "ssh key: bad ed25519 key length")
  if not r.isExhausted():
    raise newException(SshKeyError, "ssh key: trailing bytes in key blob")
  copyMem(addr result[0], unsafeAddr key[0], EdPubLen)

proc encodeSignature*(sig: array[64, byte]): seq[byte] =
  ## string "ssh-ed25519" || string signature.
  var w = initWriter()
  w.writeString(HostKeyEd25519)
  w.writeString(sig)
  result = w.toBytes()

proc parseSignature*(blob: openArray[byte]): array[64, byte] =
  var r = initReader(blob)
  let alg = r.readStringStr()
  if alg != HostKeyEd25519:
    raise newException(SshKeyError, "ssh key: unsupported signature algorithm")
  let sig = r.readString()
  if sig.len != EdSigLen:
    raise newException(SshKeyError, "ssh key: bad ed25519 signature length")
  if not r.isExhausted():
    raise newException(SshKeyError, "ssh key: trailing bytes in signature")
  copyMem(addr result[0], unsafeAddr sig[0], EdSigLen)

# ── RSA host keys (verify-only) ─────────────────────────────────────────────

proc parseRsaPubBlob*(blob: openArray[byte]): tuple[e, n: seq[byte]] =
  ## string "ssh-rsa" || mpint e || mpint n. Returns minimal unsigned
  ## magnitudes (sign padding stripped), suitable for BN_bin2bn/BigInt.
  var r = initReader(blob)
  let alg = r.readStringStr()
  if alg != HostKeyRsa:
    raise newException(SshKeyError, "ssh key: unsupported algorithm " & alg)
  result.e = mpintToUnsigned(r.readMpint())
  result.n = mpintToUnsigned(r.readMpint())
  if result.e.len == 0 or result.n.len == 0:
    raise newException(SshKeyError, "ssh key: empty RSA parameter")
  if not r.isExhausted():
    raise newException(SshKeyError, "ssh key: trailing bytes in key blob")

proc encodeRsaPubBlob*(e, n: openArray[byte]): seq[byte] =
  ## string "ssh-rsa" || mpint e || mpint n.
  var w = initWriter()
  w.writeString(HostKeyRsa)
  w.writeMpint(e)
  w.writeMpint(n)
  result = w.toBytes()

proc parseSigBlob*(blob: openArray[byte]): tuple[alg: string, sig: seq[byte]] =
  ## string alg || string signature (variable-length RSA or fixed ed25519).
  var r = initReader(blob)
  result.alg = r.readStringStr()
  result.sig = r.readString()
  if result.sig.len == 0:
    raise newException(SshKeyError, "ssh key: empty signature")
  if not r.isExhausted():
    raise newException(SshKeyError, "ssh key: trailing bytes in signature")

proc encodeSigBlob*(alg: string, sig: openArray[byte]): seq[byte] =
  var w = initWriter()
  w.writeString(alg)
  w.writeString(sig)
  result = w.toBytes()

proc bigIntFromBytesBE(b: openArray[byte]): BigInt =
  ## Unsigned big-endian bytes to BigInt (OS2IP), via nimcypher's
  ## conversion so key math stays consistent with the verifying lib.
  rsaBigints.fromBytesBE(b)

when defined(nsshPureRsa):
  proc rsaVerifyDigest(e, n, exchangeHash, sig: openArray[byte],
                       sha512: bool): bool =
    if e.len == 0 or n.len == 0 or exchangeHash.len == 0 or sig.len == 0:
      raise newException(SshKeyError, "ssh key: empty RSA input")
    let key = rsaAlgo.rsaPublicKey(bigIntFromBytesBE(n),
      bigIntFromBytesBE(e))
    let h = if sha512: rsaAlgo.rhSha512 else: rsaAlgo.rhSha256
    # pkcs1v15Verify hashes the exchange hash itself (EMSA-PKCS1-v1_5).
    rsaAlgo.pkcs1v15Verify(key, h, exchangeHash, sig)
else:
  proc rsaVerifyDigest(e, n, exchangeHash, sig: openArray[byte],
                       sha512: bool): bool =
    if e.len == 0 or n.len == 0 or exchangeHash.len == 0 or sig.len == 0:
      raise newException(SshKeyError, "ssh key: empty RSA input")
    # RSA_verify takes the finished digest: hash the exchange hash here.
    let digest: seq[byte] =
      if sha512: @(hashApi.sha512(exchangeHash))
      else: @(hashApi.sha256(exchangeHash))
    var rsa = tlsRsa.RSA_new()
    if rsa == nil:
      raise newException(SshKeyError, "ssh key: RSA allocation failed")
    var bnN = tlsRsa.BN_bin2bn(unsafeAddr n[0], n.len.cint, nil)
    if bnN == nil:
      tlsRsa.RSA_free(rsa)
      raise newException(SshKeyError, "ssh key: bad RSA modulus")
    var bnE = tlsRsa.BN_bin2bn(unsafeAddr e[0], e.len.cint, nil)
    if bnE == nil:
      tlsRsa.BN_free(bnN)
      tlsRsa.RSA_free(rsa)
      raise newException(SshKeyError, "ssh key: bad RSA exponent")
    if tlsRsa.RSA_set0_key(rsa, bnN, bnE, nil) != 1:
      # Ownership NOT transferred on failure: free everything.
      tlsRsa.BN_free(bnN)
      tlsRsa.BN_free(bnE)
      tlsRsa.RSA_free(rsa)
      raise newException(SshKeyError, "ssh key: bad RSA key")
    let nid = if sha512: tlsRsa.NID_sha512 else: tlsRsa.NID_sha256
    let rc = tlsRsa.RSA_verify(nid.cint,
      unsafeAddr digest[0], digest.len.cuint,
      unsafeAddr sig[0], sig.len.cuint, rsa)
    tlsRsa.RSA_free(rsa)
    result = rc == 1

proc rsaVerify*(e, n: openArray[byte], exchangeHash: openArray[byte],
                sig: openArray[byte], sha512: bool): bool =
  ## Verify an rsa-sha2-256/512 host signature: PKCS#1 v1.5 over the
  ## SHA-2 digest of the exchange hash. Returns false on bad signature;
  ## raises SshKeyError on malformed input. Each backend hashes exactly
  ## once (OpenSSL takes a finished digest, nimcypher hashes internally).
  rsaVerifyDigest(e, n, exchangeHash, sig, sha512)

# ── RSA private keys: construct, generate, sign, load ───────────────────────

proc rsaKeyPair*(n, e, d, p, q: openArray[byte]): RsaKeyPair =
  ## Build a key from unsigned BE magnitudes (leading zeros stripped).
  ## Validates p*q == n so a mismatched key fails at construction.
  result.n = mpintToUnsigned(n)
  result.e = mpintToUnsigned(e)
  result.d = mpintToUnsigned(d)
  result.p = mpintToUnsigned(p)
  result.q = mpintToUnsigned(q)
  if result.n.len == 0 or result.e.len == 0 or result.d.len == 0 or
      result.p.len == 0 or result.q.len == 0:
    raise newException(SshKeyError, "ssh key: empty RSA parameter")
  if bigIntFromBytesBE(result.p) * bigIntFromBytesBE(result.q) !=
      bigIntFromBytesBE(result.n):
    raise newException(SshKeyError, "ssh key: RSA p*q != n")

proc generateRsaKeyPair*(bits = 2048): RsaKeyPair =
  ## Fresh RSA key via nimcypher's generator (rejects < 2048 bits).
  ## Backend-neutral: the components feed either signing backend.
  let k = rsaAlgo.generateRsaKeyPair(bits)
  result = RsaKeyPair(
    n: rsaBigints.toBytesBETrimmed(k.n),
    e: rsaBigints.toBytesBETrimmed(k.e),
    d: rsaBigints.toBytesBETrimmed(k.d),
    p: rsaBigints.toBytesBETrimmed(k.p),
    q: rsaBigints.toBytesBETrimmed(k.q))

proc rsaPubBlob*(key: RsaKeyPair): seq[byte] =
  ## Public blob (string "ssh-rsa" || mpint e || mpint n) for `key`.
  encodeRsaPubBlob(key.e, key.n)

proc hasRsaKey*(key: RsaKeyPair): bool {.inline.} =
  key.n.len > 0 and key.d.len > 0

when defined(nsshPureRsa):
  proc rsaSignDigest(key: RsaKeyPair, msg: openArray[byte],
                     sha512: bool): seq[byte] =
    if msg.len == 0:
      raise newException(SshKeyError, "ssh key: empty RSA input")
    var priv: rsaAlgo.RsaPrivateKey
    try:
      priv = rsaAlgo.rsaPrivateKey(bigIntFromBytesBE(key.n),
        bigIntFromBytesBE(key.e), bigIntFromBytesBE(key.d),
        bigIntFromBytesBE(key.p), bigIntFromBytesBE(key.q))
    except ValueError as e:
      raise newException(SshKeyError, "ssh key: bad RSA key: " & e.msg)
    let h = if sha512: rsaAlgo.rhSha512 else: rsaAlgo.rhSha256
    # pkcs1v15Sign hashes the message itself (EMSA-PKCS1-v1_5).
    result = rsaAlgo.pkcs1v15Sign(priv, h, msg)
else:
  proc rsaSignDigest(key: RsaKeyPair, msg: openArray[byte],
                     sha512: bool): seq[byte] =
    if msg.len == 0:
      raise newException(SshKeyError, "ssh key: empty RSA input")
    # RSA_sign takes the finished digest: hash the message here.
    let digest: seq[byte] =
      if sha512: @(hashApi.sha512(msg))
      else: @(hashApi.sha256(msg))
    var rsa = tlsRsa.RSA_new()
    if rsa == nil:
      raise newException(SshKeyError, "ssh key: RSA allocation failed")
    var bnN = tlsRsa.BN_bin2bn(unsafeAddr key.n[0], key.n.len.cint, nil)
    var bnE = tlsRsa.BN_bin2bn(unsafeAddr key.e[0], key.e.len.cint, nil)
    var bnD = tlsRsa.BN_bin2bn(unsafeAddr key.d[0], key.d.len.cint, nil)
    if bnN == nil or bnE == nil or bnD == nil or
        tlsRsa.RSA_set0_key(rsa, bnN, bnE, bnD) != 1:
      # Ownership transfers only on RSA_set0_key success; on failure
      # free the BIGNUMs ourselves (double-free safe: success path
      # leaves them owned by `rsa`).
      if bnN != nil: tlsRsa.BN_free(bnN)
      if bnE != nil: tlsRsa.BN_free(bnE)
      if bnD != nil: tlsRsa.BN_free(bnD)
      tlsRsa.RSA_free(rsa)
      raise newException(SshKeyError, "ssh key: bad RSA key")
    let nid = if sha512: tlsRsa.NID_sha512 else: tlsRsa.NID_sha256
    var sigbuf = newSeq[byte](key.n.len) ## modulus width = RSA_size
    var siglen: cuint = 0
    let rc = tlsRsa.RSA_sign(nid.cint, unsafeAddr digest[0],
      digest.len.cuint, unsafeAddr sigbuf[0], addr siglen, rsa)
    tlsRsa.RSA_free(rsa)
    if rc != 1 or siglen == 0:
      raise newException(SshKeyError, "ssh key: RSA signing failed")
    sigbuf.setLen(siglen.int)
    result = sigbuf

proc rsaSign*(key: RsaKeyPair, msg: openArray[byte], sha512 = false):
    seq[byte] =
  ## Sign `msg` RSASSA-PKCS1-v1_5 with SHA-256 (or SHA-512): the
  ## rsa-sha2-256/512 signature body. Deterministic (v1.5 padding has
  ## no randomness), so both backends produce identical bytes for the
  ## same key and message. Each backend hashes exactly once.
  if not hasRsaKey(key):
    raise newException(SshKeyError, "ssh key: no RSA private key")
  rsaSignDigest(key, msg, sha512)

const OpenSshKeyMagic = "openssh-key-v1\x00"

proc unarmorOpenSshKey(data: openArray[byte]): seq[byte] =
  ## PEM-armored (`BEGIN OPENSSH PRIVATE KEY`) or raw openssh-key-v1
  ## bytes -> binary payload. Non-OpenSSH armor is rejected.
  let s = cast[string](data.toSeq())
  if not s.startsWith("-----BEGIN "):
    return data.toSeq()
  if not s.startsWith("-----BEGIN OPENSSH PRIVATE KEY-----"):
    raise newException(SshKeyError,
      "ssh key: unsupported private key armor (expected OPENSSH PRIVATE KEY)")
  var b64 = ""
  for line in s.splitLines():
    let t = line.strip()
    if t.len == 0 or t.startsWith("-----"):
      continue
    b64.add(t)
  try:
    result = cast[seq[byte]](base64.decode(b64))
  except ValueError as e:
    raise newException(SshKeyError, "ssh key: bad base64 in private key: " & e.msg)
  if result.len == 0:
    raise newException(SshKeyError, "ssh key: empty private key")

proc parseRsaPrivateBlobInner(data: openArray[byte]):
    tuple[key: RsaKeyPair, comment: string] =
  ## Parse an OpenSSH private key (openssh-key-v1, PEM-armored or raw)
  ## holding one unencrypted `ssh-rsa` key. Encrypted keys (bcrypt KDF)
  ## and other key types raise SshKeyError.
  let raw = unarmorOpenSshKey(data)
  var r = initReader(raw)
  let magic = cast[string](r.readRaw(OpenSshKeyMagic.len))
  if magic != OpenSshKeyMagic:
    raise newException(SshKeyError, "ssh key: not an openssh-key-v1 private key")
  let cipher = r.readStringStr()
  if cipher != "none":
    raise newException(SshKeyError,
      "ssh key: encrypted OpenSSH private keys unsupported (cipher " & cipher & ")")
  let kdf = r.readStringStr()
  if kdf != "none":
    raise newException(SshKeyError,
      "ssh key: encrypted OpenSSH private keys unsupported (kdf " & kdf & ")")
  discard r.readString() # kdfoptions (empty for cipher none)
  let nkeys = r.readUint32()
  if nkeys != 1:
    raise newException(SshKeyError,
      "ssh key: expected exactly 1 key in private key file, got " & $nkeys)
  let pubRaw = r.readString()
  discard parseRsaPubBlob(pubRaw) # validate public section shape
  let privRaw = r.readString()
  if not r.isExhausted():
    raise newException(SshKeyError, "ssh key: trailing bytes in private key")
  var pr = initReader(privRaw)
  if pr.readUint32() != pr.readUint32():
    raise newException(SshKeyError, "ssh key: private key checkints differ")
  let ktype = pr.readStringStr()
  if ktype != HostKeyRsa:
    raise newException(SshKeyError,
      "ssh key: unsupported private key type " & ktype)
  let n = mpintToUnsigned(pr.readMpint())
  let e = mpintToUnsigned(pr.readMpint())
  let d = mpintToUnsigned(pr.readMpint())
  discard mpintToUnsigned(pr.readMpint()) # iqmp = q^-1 mod p (unused)
  let p = mpintToUnsigned(pr.readMpint())
  let q = mpintToUnsigned(pr.readMpint())
  result.key = rsaKeyPair(n, e, d, p, q)
  result.comment = pr.readStringStr()
  # Padding: 1, 2, 3, ... up to the block size; validate what remains.
  var expect = 1'u8
  while not pr.isExhausted():
    if pr.readByte() != expect:
      raise newException(SshKeyError, "ssh key: bad private key padding")
    inc expect

proc parseRsaPrivateBlob*(data: openArray[byte]):
    tuple[key: RsaKeyPair, comment: string] =
  ## Public wrapper: malformed input surfaces as SshKeyError (never
  ## raw codec errors) so loaders can fail closed on untrusted files.
  try:
    result = parseRsaPrivateBlobInner(data)
  except SshCodecError as e:
    raise newException(SshKeyError, "ssh key: malformed private key: " & e.msg)

proc loadRsaPrivateKey*(path: string): RsaKeyPair =
  ## Load an unencrypted OpenSSH `ssh-rsa` private key from `path`
  ## (the format `ssh-keygen -t rsa` writes by default).
  var data: string
  try:
    data = readFile(path)
  except IOError as e:
    raise newException(SshKeyError, "ssh key: cannot read " & path & ": " & e.msg)
  result = parseRsaPrivateBlob(cast[seq[byte]](data)).key

# ── authorized_keys / known_hosts text lines ─────────────────────────────────

proc encodeAuthorizedKeysLine*(pubkey: array[32, byte],
                               comment = ""): string =
  ## "ssh-ed25519 BASE64 [comment]".
  let b64 = base64.encode(encodePubBlob(pubkey))
  if comment.len > 0:
    result = HostKeyEd25519 & " " & b64 & " " & comment
  else:
    result = HostKeyEd25519 & " " & b64

proc parseAuthorizedKeysLine*(line: string): tuple[pubkey: array[32, byte],
    comment: string] =
  ## Parses "alg base64 [comment]"; ignores options? No: options (with spaces)
  ## are out of scope for MVP — line must start with the algorithm name.
  let s = line.strip()
  if s.len == 0 or s[0] == '#':
    raise newException(SshKeyError, "ssh key: empty or comment line")
  let parts = s.split(' ', maxsplit = 2)
  if parts.len < 2 or parts[0] != HostKeyEd25519:
    raise newException(SshKeyError, "ssh key: unsupported authorized_keys algorithm")
  let blob = base64.decode(parts[1])
  if blob.len == 0:
    raise newException(SshKeyError, "ssh key: empty key blob")
  result.pubkey = parsePubBlob(blob.toOpenArrayByte(0, blob.high))
  result.comment = if parts.len > 2: parts[2] else: ""

proc fingerprintSha256*(pubkey: array[32, byte]): string =
  ## OpenSSH-style "SHA256:<base64-nopad>".
  let digest = hashApi.sha256(encodePubBlob(pubkey))
  var b64 = base64.encode(digest)
  while b64.len > 0 and b64[^1] == '=':
    b64.setLen(b64.len - 1)
  result = "SHA256:" & b64

proc fingerprintSha256Blob*(blob: openArray[byte]): string =
  ## OpenSSH fingerprint over an arbitrary public key blob (e.g. ssh-rsa).
  let digest = hashApi.sha256(blob)
  var b64 = base64.encode(digest)
  while b64.len > 0 and b64[^1] == '=':
    b64.setLen(b64.len - 1)
  result = "SHA256:" & b64

proc encodeAuthorizedKeysLineRsa*(e, n: openArray[byte],
                                  comment = ""): string =
  ## "ssh-rsa BASE64 [comment]".
  let b64 = base64.encode(encodeRsaPubBlob(e, n))
  if comment.len > 0:
    result = HostKeyRsa & " " & b64 & " " & comment
  else:
    result = HostKeyRsa & " " & b64

proc parseAuthorizedKeysBlob*(line: string): tuple[alg: string,
    blob: seq[byte], comment: string] =
  ## Parses "alg base64 [comment]" for any algorithm; the caller
  ## dispatches on alg (parsePubBlob / parseRsaPubBlob).
  let s = line.strip()
  if s.len == 0 or s[0] == '#':
    raise newException(SshKeyError, "ssh key: empty or comment line")
  let parts = s.split(' ', maxsplit = 2)
  if parts.len < 2:
    raise newException(SshKeyError, "ssh key: bad authorized_keys line")
  let raw = base64.decode(parts[1])
  if raw.len == 0:
    raise newException(SshKeyError, "ssh key: empty key blob")
  result = (parts[0], raw.toOpenArrayByte(0, raw.high).toSeq(),
    if parts.len > 2: parts[2] else: "")
