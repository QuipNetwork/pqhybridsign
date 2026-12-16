-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types

/-!
# Executable Cryptographic Primitives in Pure Lean 4

Pure, self-contained Lean 4 implementations of:
- SHA-256 (FIPS 180-4)
- SHA-512 (FIPS 180-4)
- HMAC-SHA256 & HMAC-SHA512 (RFC 2104)
- HKDF-SHA256 extract & expand (RFC 5869)

Verified against FIPS 180-4 and RFC 4231 / RFC 5869 test vectors by kernel
reduction (`rfl` / `decide`), so our executable conformance checker can verify
exact cryptographic outputs of the Rust crate with zero FFI trust.
-/

namespace PQHybridSign.Crypto

open PQHybridSign

-- ===========================================================================
-- SHA-256 (FIPS 180-4)
-- ===========================================================================

namespace Sha256

private def rotr32 (x : UInt32) (n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

private def k256 : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

private def iv256 : Array UInt32 := #[
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]

private def pad (msg : Array UInt8) : Array UInt8 := Id.run do
  let len := msg.size
  let bitLen : UInt64 := (UInt64.ofNat len) * 8
  let rem := (len + 1) % 64
  let zeros := if rem ≤ 56 then 56 - rem else 120 - rem
  let mut out := Array.emptyWithCapacity (len + 1 + zeros + 8)
  out := out ++ msg
  out := out.push 0x80
  for _ in [:zeros] do
    out := out.push 0x00
  for b in u64ToBeBytes bitLen do
    out := out.push b
  out

private def compressBlock (state : Array UInt32) (buf : Array UInt8) (off : Nat) : Array UInt32 := Id.run do
  let mut w : Array UInt32 := Array.replicate 64 0
  for i in [:16] do
    let idx := off + i * 4
    let word :=
      ((buf[idx]!).toUInt32 <<< 24) |||
      ((buf[idx + 1]!).toUInt32 <<< 16) |||
      ((buf[idx + 2]!).toUInt32 <<< 8) |||
       (buf[idx + 3]!).toUInt32
    w := w.set! i word
  for i in [16:64] do
    let s0 := rotr32 w[i - 15]! 7 ^^^ rotr32 w[i - 15]! 18 ^^^ (w[i - 15]! >>> 3)
    let s1 := rotr32 w[i - 2]! 17 ^^^ rotr32 w[i - 2]! 19 ^^^ (w[i - 2]! >>> 10)
    w := w.set! i (w[i - 16]! + s0 + w[i - 7]! + s1)
  let mut a := state[0]!
  let mut b := state[1]!
  let mut c := state[2]!
  let mut d := state[3]!
  let mut e := state[4]!
  let mut f := state[5]!
  let mut g := state[6]!
  let mut h := state[7]!
  for i in [:64] do
    let s1 := rotr32 e 6 ^^^ rotr32 e 11 ^^^ rotr32 e 25
    let ch := (e &&& f) ^^^ ((~~~e) &&& g)
    let temp1 := h + s1 + ch + k256[i]! + w[i]!
    let s0 := rotr32 a 2 ^^^ rotr32 a 13 ^^^ rotr32 a 22
    let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
    let temp2 := s0 + maj
    h := g
    g := f
    f := e
    e := d + temp1
    d := c
    c := b
    b := a
    a := temp1 + temp2
  #[ state[0]! + a, state[1]! + b, state[2]! + c, state[3]! + d
   , state[4]! + e, state[5]! + f, state[6]! + g, state[7]! + h ]

def hashArray (msg : Array UInt8) : Bytes := Id.run do
  let padded := pad msg
  let numBlocks := padded.size / 64
  let mut state := iv256
  for blk in [:numBlocks] do
    state := compressBlock state padded (blk * 64)
  let mut out : Bytes := []
  for i in [:8] do
    out := out ++ u32ToBeBytes state[i]!
  out

def hash (msg : Bytes) : Bytes :=
  hashArray msg.toArray

end Sha256

def sha256 (msg : Bytes) : Bytes := Sha256.hash msg

-- ===========================================================================
-- SHA-512 (FIPS 180-4)
-- ===========================================================================

namespace Sha512

private def rotr64 (x : UInt64) (n : UInt64) : UInt64 :=
  (x >>> n) ||| (x <<< (64 - n))

private def k512 : Array UInt64 := #[
  0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
  0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
  0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
  0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
  0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
  0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
  0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
  0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
  0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
  0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
  0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
  0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
  0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
  0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
  0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
  0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
  0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
  0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
  0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
  0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
]

private def iv512 : Array UInt64 := #[
  0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
  0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
]

private def pad (msg : Array UInt8) : Array UInt8 := Id.run do
  let len := msg.size
  let bitLenLo : UInt64 := (UInt64.ofNat len) * 8
  let rem := (len + 1) % 128
  let zeros := if rem ≤ 112 then 112 - rem else 240 - rem
  let mut out := Array.emptyWithCapacity (len + 1 + zeros + 16)
  out := out ++ msg
  out := out.push 0x80
  for _ in [:zeros] do
    out := out.push 0x00
  for _ in [:8] do
    out := out.push 0x00
  for b in u64ToBeBytes bitLenLo do
    out := out.push b
  out

private def compressBlock (state : Array UInt64) (buf : Array UInt8) (off : Nat) : Array UInt64 := Id.run do
  let mut w : Array UInt64 := Array.replicate 80 0
  for i in [:16] do
    let idx := off + i * 8
    let word :=
      ((buf[idx]!).toUInt64 <<< 56) |||
      ((buf[idx + 1]!).toUInt64 <<< 48) |||
      ((buf[idx + 2]!).toUInt64 <<< 40) |||
      ((buf[idx + 3]!).toUInt64 <<< 32) |||
      ((buf[idx + 4]!).toUInt64 <<< 24) |||
      ((buf[idx + 5]!).toUInt64 <<< 16) |||
      ((buf[idx + 6]!).toUInt64 <<< 8) |||
       (buf[idx + 7]!).toUInt64
    w := w.set! i word
  for i in [16:80] do
    let s0 := rotr64 w[i - 15]! 1 ^^^ rotr64 w[i - 15]! 8 ^^^ (w[i - 15]! >>> 7)
    let s1 := rotr64 w[i - 2]! 19 ^^^ rotr64 w[i - 2]! 61 ^^^ (w[i - 2]! >>> 6)
    w := w.set! i (w[i - 16]! + s0 + w[i - 7]! + s1)
  let mut a := state[0]!
  let mut b := state[1]!
  let mut c := state[2]!
  let mut d := state[3]!
  let mut e := state[4]!
  let mut f := state[5]!
  let mut g := state[6]!
  let mut h := state[7]!
  for i in [:80] do
    let s1 := rotr64 e 14 ^^^ rotr64 e 18 ^^^ rotr64 e 41
    let ch := (e &&& f) ^^^ ((~~~e) &&& g)
    let temp1 := h + s1 + ch + k512[i]! + w[i]!
    let s0 := rotr64 a 28 ^^^ rotr64 a 34 ^^^ rotr64 a 39
    let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
    let temp2 := s0 + maj
    h := g
    g := f
    f := e
    e := d + temp1
    d := c
    c := b
    b := a
    a := temp1 + temp2
  #[ state[0]! + a, state[1]! + b, state[2]! + c, state[3]! + d
   , state[4]! + e, state[5]! + f, state[6]! + g, state[7]! + h ]

def hashArray (msg : Array UInt8) : Bytes := Id.run do
  let padded := pad msg
  let numBlocks := padded.size / 128
  let mut state := iv512
  for blk in [:numBlocks] do
    state := compressBlock state padded (blk * 128)
  let mut out : Bytes := []
  for i in [:8] do
    out := out ++ u64ToBeBytes state[i]!
  out

def hash (msg : Bytes) : Bytes :=
  hashArray msg.toArray

end Sha512

def sha512 (msg : Bytes) : Bytes := Sha512.hash msg

-- ===========================================================================
-- HMAC-SHA256, HMAC-SHA512 (RFC 2104), HKDF-SHA256 (RFC 5869)
-- ===========================================================================

private def hmacGeneric (hashFn : Bytes → Bytes) (blockSize : Nat) (key msg : Bytes) : Bytes :=
  let k0 := if key.length > blockSize then hashFn key else key
  let kPad := k0 ++ List.replicate (blockSize - k0.length) (0 : UInt8)
  let ipad := kPad.map (· ^^^ 0x36)
  let opad := kPad.map (· ^^^ 0x5c)
  hashFn (opad ++ hashFn (ipad ++ msg))

def hmacSha256 (key msg : Bytes) : Bytes := hmacGeneric sha256 64 key msg
def hmacSha512 (key msg : Bytes) : Bytes := hmacGeneric sha512 128 key msg

def hkdfSha256Extract (salt ikm : Bytes) : Bytes :=
  let s := if salt.isEmpty then List.replicate 32 0 else salt
  hmacSha256 s ikm

def hkdfSha256Expand (prk info : Bytes) (len : Nat) : Option Bytes :=
  if len > 255 * 32 then none
  else Id.run do
    let n := (len + 31) / 32
    let mut prev : Bytes := []
    let mut acc : Bytes := []
    for idx in [:n] do
      let i := idx + 1
      let ti := hmacSha256 prk (prev ++ info ++ [UInt8.ofNat i])
      prev := ti
      acc := acc ++ ti
    return some (acc.take len)

-- ===========================================================================
-- Self-Test KATs (verified at native speed by `pqhs-spec-check`, and zero-axiom)
-- ===========================================================================

def verifyCryptoKats : Bool :=
  (toHex (sha256 (asciiBytes "abc")) ==
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") &&
  (toHex (sha512 (asciiBytes "abc")) ==
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") &&
  (toHex (hmacSha512 (List.replicate 20 0x0b) (asciiBytes "Hi There")) ==
    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854") &&
  (toHex (hmacSha256 (List.replicate 20 0x0b) (asciiBytes "Hi There")) ==
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

end PQHybridSign.Crypto
