# SSH host/user keys: ssh-ed25519 blobs, RSA host keys (verify-only for
# now; server signing lands next), signatures, authorized_keys lines,
# OpenSSH fingerprints. Ed crypto via nimcypher true Ed25519 (SHA-512).

import std/base64
import std/sequtils
import std/sysrand
import std/strutils

import nimcypher/algos/ed25519 as edAlgo
import nimcypher/hash as hashApi
import bigints

when defined(nsshPureRsa):
  # Pure-Nim RSA backend: no OpenSSL headers or libcrypto needed.
  import nimcypher/algos/rsa as rsaAlgo
  import nimcypher/algos/bigint_ext as rsaBigints
else:
  # Default backend: OpenSSL via powpow's compile-time-linked bindings
  # (deterministic single TLS lib, unlike stdlib's dlopen wrapper).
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

when defined(nsshPureRsa):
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
