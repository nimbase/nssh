## RSA host keys: ssh-rsa blob codec plus rsa-sha2-256/512 verification.
## The vectors below come from an independent stack: key generated with
## system ssh-keygen; H is SHA-256("nssh-rsa-test-vector") and the
## signatures are OpenSSL PKCS#1 v1.5 of that digest (`dgst -sha256/
## -sha512 -sign` over the raw digest, exactly the SSH wire design);
## fingerprint cross-checked against `ssh-keygen -l -E sha256`.
## Both backends (default OpenSSL FFI, `-d:nsshPureRsa` nimcypher) must
## pass this file unchanged.

import std/unittest
import std/strutils

import nimcypher/hash as hashApi

import nssh/hostkeys

proc hxb(s: string): seq[byte] =
  proc hv(c: char): int =
    case c
    of '0'..'9': int(c) - 48
    of 'a'..'f': int(c) - 87
    of 'A'..'F': int(c) - 55
    else: raise newException(ValueError, "bad hex")
  doAssert s.len mod 2 == 0
  result = newSeq[byte](s.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(hv(s[2*i]) * 16 + hv(s[2*i+1]))

# 2048-bit key, e = 65537.
const RsaN = "9A90582027D565130570799591322C39C851A97C2E9FE0314BE7C7081BE2B0AFECA9E2134CB214331D68AF5C1498B5A4C48FF6B6D2A76B70E72BC8BDB147DB6422891DB001B94CD6FD31EC48C4C2AAEF4E9095541A9C1D99E165445FAE0163258513B88ACEDFB074B78F5526FE0CB16AA6F6A5FCB0CD4437E71545FD05D9B39D0F55292F078A7940FDADF32027C5542C082C43BF2C334E2C973E18FE5520FF195A8BB3813A0D635C561ADA9B90DE517B39FAF4D9DF93DE3DCCE96744D4283EA184AB9C42F2CB8B445ADB820F5ED1C83018984374DA9892BA14B4721C6FF40989A6B09174645A97BA3AF511E2C522F7CB7D1A4FC4191B788CC88DB57FF0A4E393"
const RsaE = "010001"
const Sig256 = "406a868111af9ec11465a25755d41a4ceab367d0779bdc8ba9b9f48526f4c77f9f30f736a0c45640e980355005127bb7d17e45659d55542d09393e25bfbce82c48e7d257c52ff0b7c51bbea96b65eaf83644d395df3ee1e477a2b7391c2c3853fecd367bbec5bc578e32495a0888435ebbe056386e51195b1d4b4651692d20be66e02101051c35953a96239f0eb41c1c5320a2652bc113a24f7ec39657d101406311d3a9b368425c6d47beb4e4e37533cc6606e483825d51cf2befbe7605d97c52ddc7df86fc4e3bff5f055f2f701e1f6049b5827f300e4ac0189c93bdd78d57ed4238ac816f90ee1f6c5b5e3b58c147048362122f879921b9026050c75af1de"
const Sig512 = "25c4be9785e5670e9a5d8359f9a3da122bf4bc8f94757fb08d84a5254c06cd92d80d71b3e91d51511889d33d50effeda4029262569b9092e5cba63c68f1ccece4a4c3a28c397563ca823c6f253b3e7a9f5514e420f6e1fad0d8612d0b227829654ce749ec043ec709433eeb4bd273b18b28084df9d32998be571aba91cd855adc6043cb792ee935b09940649581489e951901507270b8e47a9744160adb7d72fb22942f4f88ff57f7812d933317330ff2d68d2b8e5a581a83b1a4777278ff71ea6fe005dc8fddc19dff8680704415460638a4c8b7bb8f87d28a77b635f4c77b8180d6567cc56ceef8fd4be6ccc31fb6b3bd902f738e9f4e40eee93c12cc7719b"
const RsaFingerprint = "SHA256:KO3VX15OU0vC4MLf3eqZi6EiNbSsAeV+kkxoVfrSFvA"

let RsaNBytes = hxb(RsaN)
let RsaEBytes = hxb(RsaE)
let Sig256Bytes = hxb(Sig256)
let Sig512Bytes = hxb(Sig512)
let HBytes = @(hashApi.sha256("nssh-rsa-test-vector"))

test "ssh-rsa blob round trip":
  let blob = encodeRsaPubBlob(RsaEBytes, RsaNBytes)
  let (e, n) = parseRsaPubBlob(blob)
  check e == RsaEBytes
  check n == RsaNBytes
  expect SshKeyError:
    discard parseRsaPubBlob(encodePubBlob(default(array[32, byte])))

test "rsa-sha2-256 verify against openssl-signed vector":
  check rsaVerify(RsaEBytes, RsaNBytes, HBytes, Sig256Bytes, false)
  var bad = Sig256Bytes
  bad[^1] = bad[^1] xor 1
  check not rsaVerify(RsaEBytes, RsaNBytes, HBytes, bad, false)
  check not rsaVerify(RsaEBytes, RsaNBytes, HBytes, Sig256Bytes, true)
  expect SshKeyError:
    discard rsaVerify(@[], RsaNBytes, HBytes, Sig256Bytes, false)

test "rsa-sha2-512 verify against openssl-signed vector":
  check rsaVerify(RsaEBytes, RsaNBytes, HBytes, Sig512Bytes, true)
  var bad = Sig512Bytes
  bad[0] = bad[0] xor 1
  check not rsaVerify(RsaEBytes, RsaNBytes, HBytes, bad, true)
  check not rsaVerify(RsaEBytes, RsaNBytes, HBytes, Sig512Bytes, false)

test "signature blob round trip with algorithm tag":
  let blob = encodeSigBlob(RsaSigSha256, Sig256Bytes)
  let (alg, sig) = parseSigBlob(blob)
  check alg == RsaSigSha256
  check sig == Sig256Bytes

test "authorized_keys ssh-rsa round trip":
  let line = encodeAuthorizedKeysLineRsa(RsaEBytes, RsaNBytes, "test")
  let (alg, blob, comment) = parseAuthorizedKeysBlob(line)
  check alg == HostKeyRsa
  check comment == "test"
  let (e, n) = parseRsaPubBlob(blob)
  check e == RsaEBytes
  check n == RsaNBytes

test "fingerprint matches ssh-keygen":
  let blob = encodeRsaPubBlob(RsaEBytes, RsaNBytes)
  check fingerprintSha256Blob(blob) == RsaFingerprint
