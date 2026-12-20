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

# ── Signing: second throwaway key (generated for these vectors only;
# never use embedded private material anywhere else). Signatures are
# OpenSSL PKCS#1 v1.5 over SHA-256/512 of HBytes, computed with the
# cryptography (OpenSSL) stack; v1.5 signing is deterministic, so the
# compiled backend (OpenSSL FFI or pure nimcypher) must reproduce the
# exact bytes — a true cross-backend check in both builds.

const Key2N = "E486C4317CCB693B16A9B96AC9F78E5EF54DF1AEF4ABBDA28501C3B3AFF526A7BBA675DC5BB4BE9503C2FE36CB368E23337571E0A22CB4A348BF084072BDB822DB3A9667F26068820B0D146CE2541F58E9E78CD3D345BF114B8B708189511F6035D0B1EBC353275A7E747157A86FF7295E3D041A073902567ADF50CEA94C28E04B6C9FB2B4DF94C916E80393E530876C9E556763DD3048F751EC318171E95595389107238AF9B68671D33AADD0B425C4F7A6CE77DE513241EC24DDF8893420C4C985A8527632437F959B70AE0E455102849D5775FE1937AF513193634C507CB5AB76FCF992553593B0F9F407CF176B32F9D723A214761512D8F63F684A2265C9"
const Key2E = "010001"
const Key2D = "05EDC222C78A4E6F5841EC7BCB0417673AC57C26EE15938CA71739E0CC4897A963DAA875A05272DC5255E97AF9F02F2556252EA0658CB3DE0599E128ACE163A8D1D7B605B9D9CAF44EBD96E15148DDEC545B2BC1E61A09E034BDC81C303810D091ECD964D4B33052EE736E6A5806199B32E4F1D98C04EC5CDA80B72BB9642EAE40705C906A4C3AAF0195E92798614E82E3900DDDFD579410FFE6D864AAD0187B19C9675165240CD40E61E960C28DC79D2CF085160C75EDC6548A1CDF469A12F7B899CBF808777ED27B43D6C5F9742593E49A550AB8CF64D65D6BCC29C7E28454207F426B19CDFC3C03EEF6830CD3A5073F35DEBFA8ABECFD6B51A48DD4578D85"
const Key2P = "F94DB8BEEEDE738B41DF620199AFCC24386185E6EC83B5C9A80C58D6CD8F5BA7113C1A5D6C7FCD0240FB79867E8D952CDEDAA2E928116AA4B044ED47B67617772E5E87ACDADD11DEDB6A665B034F86E9D5BAE1FAC6128753C661D25F97BDD254BB2A2FF61C7E478FE52EE4E6075A34DD8371C46BA2F26B985340EB9B7B8E597D"
const Key2Q = "EAAA2CE2DB0636D99703533D11BCE62A2935330CF675EEE62643EDAB2CF35BE1B10FB959272DFE6DD66EC54E53E9EFCBD88D3ACABE3B874891848F5430FB4E67FB83302E4AF6BED31DBE2712ADE45B4FB9BAA6683B6F1F35E6418816B504761C4E88A9E09BBB4B842A80A6694928B35B8FE6399ABB813A88E47AF6E7A937CF3D"
const Key2Sig256 = "894A54352C9757D56A4CDA29B0C2F347D571C236C67F32C78158E72C37F0ACCBC5DF3B212E719F51B0A86C57AAFF5F8DDCE29D085FF26E9D0865CFB87A15C3DFE606B062F2F8032299DAD90BC32A5EF8BDC781CE0E2ADBA1642C2FC98C48A2EAF1247C05E9E1779EDAFA1C4914C2796AB3A8530B4A3D6EEFC8E57D64E2E30CBC97E7671CA83AF124D0C47333E0461B8B8E957B00DD064F6BFC26BA73848A79CC45A546DCCD718E64A48894B3CD61D7DCFC6393893F61EB29B3E8F9B7119C917D1A7D3255F72355F497664263A1E193447C474EF7F75D2C56428F2B28B647F233887E2CF06F4D1E83406D9B1A4783BE61F4A75CFFE6850917325717AAF93A98B7"
const Key2Sig512 = "DC5135ED9340A9C0ECCF56B0E3CCDC5795E1C936307AFD258415CDA4A40AD390A61E68B792E761FA0EF806F970376834BA6175CEB5354018FCFBF48023A4C691D9A08824F0CC9EC0D8C4AAF7D16213526C5A820E064E979F30CCFF6FD63C01C28EC46F17EEE4E16F1BB903A34AC2A85D9F79006B88220049F384FB8B67D7A8CC3F6E5C3A92CC5FA27E0BC1CD543BC9D7EA9A2C8E6AA3852DFF56DC92256483CA538D19F39B367DA5A8F4D0F104EBE0AE41025BD8BA20F50498D8A5BEA2CFCB7BC30F762DF9F57EC9DE7F801B3AD555D2003680B407ADE429582AED6F70F3E8A4D309E6C39F6A0DD921ADA4BF6AD4AE0BBF4678387A671E4446AAAEA84B94739D"

let key2 = rsaKeyPair(hxb(Key2N), hxb(Key2E), hxb(Key2D), hxb(Key2P), hxb(Key2Q))

test "rsa-sha2-256 sign matches OpenSSL vector and verifies":
  let sig = rsaSign(key2, HBytes, false)
  check sig == hxb(Key2Sig256)
  check rsaVerify(key2.e, key2.n, HBytes, sig, false)
  check not rsaVerify(key2.e, key2.n, HBytes, sig, true)

test "rsa-sha2-512 sign matches OpenSSL vector and verifies":
  let sig = rsaSign(key2, HBytes, true)
  check sig == hxb(Key2Sig512)
  check rsaVerify(key2.e, key2.n, HBytes, sig, true)
  check not rsaVerify(key2.e, key2.n, HBytes, sig, false)

test "rsaKeyPair rejects p*q != n":
  expect SshKeyError:
    discard rsaKeyPair(hxb(Key2N), hxb(Key2E), hxb(Key2D), hxb(Key2P), hxb(Key2P))

test "OpenSSH private key loader round-trips the same key":
  let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" &
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdz\n" &
    "c2gtcnNhAAAAAwEAAQAAAQEA5IbEMXzLaTsWqblqyfeOXvVN8a70q72ihQHDs6/1\n" &
    "Jqe7pnXcW7S+lQPC/jbLNo4jM3Vx4KIstKNIvwhAcr24Its6lmfyYGiCCw0UbOJU\n" &
    "H1jp54zT00W/EUuLcIGJUR9gNdCx68NTJ1p+dHFXqG/3KV49BBoHOQJWet9QzqlM\n" &
    "KOBLbJ+ytN+UyRboA5PlMIdsnlVnY90wSPdR7DGBcelVlTiRByOK+baGcdM6rdC0\n" &
    "JcT3ps533lEyQewk3fiJNCDEyYWoUnYyQ3+Vm3CuDkVRAoSdV3X+GTevUTGTY0xQ\n" &
    "fLWrdvz5klU1k7D59AfPF2sy+dcjohR2FRLY9j9oSiJlyQAAA7gTlz2fE5c9nwAA\n" &
    "AAdzc2gtcnNhAAABAQDkhsQxfMtpOxapuWrJ945e9U3xrvSrvaKFAcOzr/Ump7um\n" &
    "ddxbtL6VA8L+Nss2jiMzdXHgoiy0o0i/CEByvbgi2zqWZ/JgaIILDRRs4lQfWOnn\n" &
    "jNPTRb8RS4twgYlRH2A10LHrw1MnWn50cVeob/cpXj0EGgc5AlZ631DOqUwo4Ets\n" &
    "n7K035TJFugDk+Uwh2yeVWdj3TBI91HsMYFx6VWVOJEHI4r5toZx0zqt0LQlxPem\n" &
    "znfeUTJB7CTd+Ik0IMTJhahSdjJDf5WbcK4ORVEChJ1Xdf4ZN69RMZNjTFB8tat2\n" &
    "/PmSVTWTsPn0B88XazL51yOiFHYVEtj2P2hKImXJAAAAAwEAAQAAAQAF7cIix4pO\n" &
    "b1hB7HvLBBdnOsV8Ju4Vk4ynFzngzEiXqWPaqHWgUnLcUlXpevnwLyVWJS6gZYyz\n" &
    "3gWZ4Sis4WOo0de2BbnZyvROvZbhUUjd7FRbK8HmGgngNL3IHDA4ENCR7Nlk1LMw\n" &
    "Uu5zbmpYBhmbMuTx2YwE7FzagLcruWQurkBwXJBqTDqvAZXpJ5hhToLjkA3d/VeU\n" &
    "EP/m2GSq0Bh7GclnUWUkDNQOYelgwo3HnSzwhRYMde3GVIoc30aaEve4mcv4CHd+\n" &
    "0ntD1sX5dCWT5JpVCrjPZNZda8wpx+KEVCB/QmsZzfw8A+72gwzTpQc/Nd6/qKvs\n" &
    "/WtRpI3UV42FAAAAgQDtu9K+MXa1q4/LHGA4RkZhsOSsZQYkadf3ntQvIi21Me8U\n" &
    "D4aSJfqjW5LciHK1+gXWjCnpmn7DvkHx4zu2IU7+eEWPaN0mGg0cOxBPwewtl8ef\n" &
    "L9yJmiypY+pHDIVI8njzTOY3Q+IGI0YznUIZJwSAGWqNqarQhCHiTxhy3X6GeAAA\n" &
    "AIEA+U24vu7ec4tB32IBma/MJDhhhebsg7XJqAxY1s2PW6cRPBpdbH/NAkD7eYZ+\n" &
    "jZUs3tqi6SgRaqSwRO1HtnYXdy5eh6za3RHe22pmWwNPhunVuuH6xhKHU8Zh0l+X\n" &
    "vdJUuyov9hx+R4/lLuTmB1o03YNxxGui8muYU0Drm3uOWX0AAACBAOqqLOLbBjbZ\n" &
    "lwNTPRG85iopNTMM9nXu5iZD7ass81vhsQ+5WSct/m3WbsVOU+nvy9iNOsq+O4dI\n" &
    "kYSPVDD7Tmf7gzAuSva+0x2+JxKt5FtPubqmaDtvHzXmQYgWtQR2HE6IqeCbu0uE\n" &
    "KoCmaUkos1uP5jmau4E6iOR69uepN889AAAAAAEC\n" &
    "-----END OPENSSH PRIVATE KEY-----\n"
  let (loaded, _) = parseRsaPrivateBlob(cast[seq[byte]](pem))
  check loaded.n == key2.n
  check loaded.e == key2.e
  check loaded.d == key2.d
  check loaded.p == key2.p
  check loaded.q == key2.q
  check rsaSign(loaded, HBytes, false) == hxb(Key2Sig256)
  expect SshKeyError:
    discard parseRsaPrivateBlob(cast[seq[byte]]("not a key"))
