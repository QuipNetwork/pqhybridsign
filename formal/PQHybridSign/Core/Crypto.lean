-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types

/-!
# Executable Cryptographic Primitives in Pure Lean 4

Pure, structurally recursive Lean 4 implementations of:
- SHA-256 (FIPS 180-4)
- SHA-512 (FIPS 180-4)
- BLAKE2b-256 (RFC 7693)
- HMAC-SHA256 & HMAC-SHA512 (RFC 2104)
- HKDF-SHA256 extract & expand (RFC 5869)
- PBKDF2-HMAC-SHA512 (RFC 2898 / BIP-39)

Verified against NIST FIPS 180-4, RFC 4231, RFC 5869 (Test Cases 1–3), and
RFC 7693 test vectors by kernel reduction (`decide +kernel`), depending solely
on Lean's core axioms `[propext, Classical.choice, Quot.sound]`.
-/

namespace PQHybridSign.Crypto

open PQHybridSign

-- ===========================================================================
-- SHA-256 (FIPS 180-4)
-- ===========================================================================

namespace Sha256

private def rotr32 (x n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

private structure State where
  a : UInt32
  b : UInt32
  c : UInt32
  d : UInt32
  e : UInt32
  f : UInt32
  g : UInt32
  h : UInt32

private def k256 : List UInt32 := [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

private def iv256 : State :=
  ⟨0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19⟩

private def pad (msg : Bytes) : Bytes :=
  let len := msg.length
  let rem := (len + 1) % 64
  let zeros := if rem ≤ 56 then 56 - rem else 120 - rem
  msg ++ [0x80] ++ List.replicate zeros 0 ++ u64ToBeBytes (UInt64.ofNat (len * 8))

private def bytesToWords : Bytes → List UInt32
  | b0 :: b1 :: b2 :: b3 :: rest =>
    ((b0.toUInt32 <<< 24) ||| (b1.toUInt32 <<< 16) ||| (b2.toUInt32 <<< 8) ||| b3.toUInt32)
      :: bytesToWords rest
  | _ => []

private def expandW (wRev : List UInt32) : Nat → List UInt32
  | 0 => wRev.reverse
  | n + 1 =>
    let w15 := wRev.getD 14 0
    let w2 := wRev.getD 1 0
    let w16 := wRev.getD 15 0
    let w7 := wRev.getD 6 0
    let s0 := rotr32 w15 7 ^^^ rotr32 w15 18 ^^^ (w15 >>> 3)
    let s1 := rotr32 w2 17 ^^^ rotr32 w2 19 ^^^ (w2 >>> 10)
    expandW ((w16 + s0 + w7 + s1) :: wRev) n

private def step (st : State) (k w : UInt32) : State :=
  let s1 := rotr32 st.e 6 ^^^ rotr32 st.e 11 ^^^ rotr32 st.e 25
  let ch := (st.e &&& st.f) ^^^ ((~~~st.e) &&& st.g)
  let temp1 := st.h + s1 + ch + k + w
  let s0 := rotr32 st.a 2 ^^^ rotr32 st.a 13 ^^^ rotr32 st.a 22
  let maj := (st.a &&& st.b) ^^^ (st.a &&& st.c) ^^^ (st.b &&& st.c)
  let temp2 := s0 + maj
  ⟨temp1 + temp2, st.a, st.b, st.c, st.d + temp1, st.e, st.f, st.g⟩

private def rounds : State → List UInt32 → List UInt32 → State
  | st, k :: ks, w :: ws => rounds (step st k w) ks ws
  | st, _, _ => st

private def compressBlock (st : State) (blk : Bytes) : State :=
  let ws := expandW (bytesToWords blk).reverse 48
  let r := rounds st k256 ws
  ⟨st.a + r.a, st.b + r.b, st.c + r.c, st.d + r.d,
   st.e + r.e, st.f + r.f, st.g + r.g, st.h + r.h⟩

private def hashBlocks : Nat → State → Bytes → State
  | 0, st, _ => st
  | n + 1, st, bs => hashBlocks n (compressBlock st (bs.take 64)) (bs.drop 64)

def hash (msg : Bytes) : Bytes :=
  let padded := pad msg
  let st := hashBlocks (padded.length / 64) iv256 padded
  u32ToBeBytes st.a ++ u32ToBeBytes st.b ++ u32ToBeBytes st.c ++ u32ToBeBytes st.d ++
  u32ToBeBytes st.e ++ u32ToBeBytes st.f ++ u32ToBeBytes st.g ++ u32ToBeBytes st.h

end Sha256

def sha256 (msg : Bytes) : Bytes := Sha256.hash msg

-- ===========================================================================
-- SHA-512 (FIPS 180-4)
-- ===========================================================================

namespace Sha512

private def rotr64 (x n : UInt64) : UInt64 :=
  (x >>> n) ||| (x <<< (64 - n))

private structure State where
  a : UInt64
  b : UInt64
  c : UInt64
  d : UInt64
  e : UInt64
  f : UInt64
  g : UInt64
  h : UInt64

private def k512 : List UInt64 := [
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

private def iv512 : State :=
  ⟨0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
   0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179⟩

private def pad (msg : Bytes) : Bytes :=
  let len := msg.length
  let rem := (len + 1) % 128
  let zeros := if rem ≤ 112 then 112 - rem else 240 - rem
  msg ++ [0x80] ++ List.replicate (zeros + 8) 0 ++ u64ToBeBytes (UInt64.ofNat (len * 8))

private def bytesToWords : Bytes → List UInt64
  | b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: rest =>
    ((b0.toUInt64 <<< 56) ||| (b1.toUInt64 <<< 48) ||| (b2.toUInt64 <<< 40) |||
     (b3.toUInt64 <<< 32) ||| (b4.toUInt64 <<< 24) ||| (b5.toUInt64 <<< 16) |||
     (b6.toUInt64 <<< 8) ||| b7.toUInt64) :: bytesToWords rest
  | _ => []

private def expandW (wRev : List UInt64) : Nat → List UInt64
  | 0 => wRev.reverse
  | n + 1 =>
    let w15 := wRev.getD 14 0
    let w2 := wRev.getD 1 0
    let w16 := wRev.getD 15 0
    let w7 := wRev.getD 6 0
    let s0 := rotr64 w15 1 ^^^ rotr64 w15 8 ^^^ (w15 >>> 7)
    let s1 := rotr64 w2 19 ^^^ rotr64 w2 61 ^^^ (w2 >>> 6)
    expandW ((w16 + s0 + w7 + s1) :: wRev) n

private def step (st : State) (k w : UInt64) : State :=
  let s1 := rotr64 st.e 14 ^^^ rotr64 st.e 18 ^^^ rotr64 st.e 41
  let ch := (st.e &&& st.f) ^^^ ((~~~st.e) &&& st.g)
  let temp1 := st.h + s1 + ch + k + w
  let s0 := rotr64 st.a 28 ^^^ rotr64 st.a 34 ^^^ rotr64 st.a 39
  let maj := (st.a &&& st.b) ^^^ (st.a &&& st.c) ^^^ (st.b &&& st.c)
  let temp2 := s0 + maj
  ⟨temp1 + temp2, st.a, st.b, st.c, st.d + temp1, st.e, st.f, st.g⟩

private def rounds : State → List UInt64 → List UInt64 → State
  | st, k :: ks, w :: ws => rounds (step st k w) ks ws
  | st, _, _ => st

private def compressBlock (st : State) (blk : Bytes) : State :=
  let ws := expandW (bytesToWords blk).reverse 64
  let r := rounds st k512 ws
  ⟨st.a + r.a, st.b + r.b, st.c + r.c, st.d + r.d,
   st.e + r.e, st.f + r.f, st.g + r.g, st.h + r.h⟩

private def hashBlocks : Nat → State → Bytes → State
  | 0, st, _ => st
  | n + 1, st, bs => hashBlocks n (compressBlock st (bs.take 128)) (bs.drop 128)

def hash (msg : Bytes) : Bytes :=
  let padded := pad msg
  let st := hashBlocks (padded.length / 128) iv512 padded
  u64ToBeBytes st.a ++ u64ToBeBytes st.b ++ u64ToBeBytes st.c ++ u64ToBeBytes st.d ++
  u64ToBeBytes st.e ++ u64ToBeBytes st.f ++ u64ToBeBytes st.g ++ u64ToBeBytes st.h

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

private def hkdfExpandLoop (prk info : Bytes) : Nat → Nat → Bytes → Bytes → Bytes
  | 0, _, _, acc => acc
  | remaining + 1, counter, prev, acc =>
    let ti := hmacSha256 prk (prev ++ info ++ [UInt8.ofNat counter])
    hkdfExpandLoop prk info remaining (counter + 1) ti (acc ++ ti)

def hkdfSha256Expand (prk info : Bytes) (len : Nat) : Option Bytes :=
  if len > 255 * 32 then none
  else
    let n := (len + 31) / 32
    some ((hkdfExpandLoop prk info n 1 [] []).take len)

-- ===========================================================================
-- PBKDF2-HMAC-SHA512 (RFC 2898 / BIP-39)
-- ===========================================================================

private def xorBytes (a b : Bytes) : Bytes :=
  List.zipWith (· ^^^ ·) a b

private def pbkdf2Loop (password : Bytes) : Nat → Bytes → Bytes → Bytes
  | 0, _, acc => acc
  | n + 1, prev, acc =>
    let next := hmacSha512 password prev
    pbkdf2Loop password n next (xorBytes acc next)

def pbkdf2HmacSha512Block (password salt : Bytes) (rounds blockIndex : Nat) : Bytes :=
  let u1 := hmacSha512 password (salt ++ u32ToBeBytes (UInt32.ofNat blockIndex))
  pbkdf2Loop password (rounds - 1) u1 u1

private def pbkdf2Blocks (password salt : Bytes) (rounds : Nat) : Nat → Nat → Bytes → Bytes
  | 0, _, acc => acc
  | n + 1, idx, acc =>
    pbkdf2Blocks password salt rounds n (idx + 1) (acc ++ pbkdf2HmacSha512Block password salt rounds idx)

def pbkdf2HmacSha512 (password salt : Bytes) (rounds outLen : Nat) : Bytes :=
  let blocks := (outLen + 63) / 64
  (pbkdf2Blocks password salt rounds blocks 1 []).take outLen

-- ===========================================================================
-- BLAKE2b-256 (RFC 7693, unkeyed 32-byte digest matching `SecretBlake2b256`)
-- ===========================================================================

namespace Blake2b256

private def rotr64 (x n : UInt64) : UInt64 :=
  (x >>> n) ||| (x <<< (64 - n))

private structure State where
  h0 : UInt64
  h1 : UInt64
  h2 : UInt64
  h3 : UInt64
  h4 : UInt64
  h5 : UInt64
  h6 : UInt64
  h7 : UInt64

private structure Work where
  v0  : UInt64
  v1  : UInt64
  v2  : UInt64
  v3  : UInt64
  v4  : UInt64
  v5  : UInt64
  v6  : UInt64
  v7  : UInt64
  v8  : UInt64
  v9  : UInt64
  v10 : UInt64
  v11 : UInt64
  v12 : UInt64
  v13 : UInt64
  v14 : UInt64
  v15 : UInt64

private def iv0 : UInt64 := 0x6a09e667f3bcc908
private def iv1 : UInt64 := 0xbb67ae8584caa73b
private def iv2 : UInt64 := 0x3c6ef372fe94f82b
private def iv3 : UInt64 := 0xa54ff53a5f1d36f1
private def iv4 : UInt64 := 0x510e527fade682d1
private def iv5 : UInt64 := 0x9b05688c2b3e6c1f
private def iv6 : UInt64 := 0x1f83d9abfb41bd6b
private def iv7 : UInt64 := 0x5be0cd19137e2179

private def gQuad (a b c d x y : UInt64) : UInt64 × UInt64 × UInt64 × UInt64 :=
  let a1 := a + b + x
  let d1 := rotr64 (d ^^^ a1) 32
  let c1 := c + d1
  let b1 := rotr64 (b ^^^ c1) 24
  let a2 := a1 + b1 + y
  let d2 := rotr64 (d1 ^^^ a2) 16
  let c2 := c1 + d2
  let b2 := rotr64 (b1 ^^^ c2) 63
  (a2, b2, c2, d2)

private def sigma : List (List Nat) := [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]
]

private def round (m : List UInt64) (w : Work) (s : List Nat) : Work :=
  let ms (i : Nat) : UInt64 := m.getD (s.getD i 0) 0
  let (v0, v4, v8, v12) := gQuad w.v0 w.v4 w.v8 w.v12 (ms 0) (ms 1)
  let (v1, v5, v9, v13) := gQuad w.v1 w.v5 w.v9 w.v13 (ms 2) (ms 3)
  let (v2, v6, v10, v14) := gQuad w.v2 w.v6 w.v10 w.v14 (ms 4) (ms 5)
  let (v3, v7, v11, v15) := gQuad w.v3 w.v7 w.v11 w.v15 (ms 6) (ms 7)
  let (v0, v5, v10, v15) := gQuad v0 v5 v10 v15 (ms 8) (ms 9)
  let (v1, v6, v11, v12) := gQuad v1 v6 v11 v12 (ms 10) (ms 11)
  let (v2, v7, v8, v13) := gQuad v2 v7 v8 v13 (ms 12) (ms 13)
  let (v3, v4, v9, v14) := gQuad v3 v4 v9 v14 (ms 14) (ms 15)
  ⟨v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15⟩

private def bytesToLeWords : Bytes → List UInt64
  | b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: rest =>
    (b0.toUInt64 ||| (b1.toUInt64 <<< 8) ||| (b2.toUInt64 <<< 16) |||
     (b3.toUInt64 <<< 24) ||| (b4.toUInt64 <<< 32) ||| (b5.toUInt64 <<< 40) |||
     (b6.toUInt64 <<< 48) ||| (b7.toUInt64 <<< 56)) :: bytesToLeWords rest
  | _ => []

private def compressBlock (st : State) (blk : Bytes) (t0 t1 : UInt64) (isLast : Bool) : State :=
  let m := bytesToLeWords blk
  let v14 := if isLast then ~~~iv6 else iv6
  let w0 : Work := ⟨st.h0, st.h1, st.h2, st.h3, st.h4, st.h5, st.h6, st.h7,
                    iv0, iv1, iv2, iv3, iv4 ^^^ t0, iv5 ^^^ t1, v14, iv7⟩
  let w := sigma.foldl (round m) w0
  ⟨st.h0 ^^^ w.v0 ^^^ w.v8,
   st.h1 ^^^ w.v1 ^^^ w.v9,
   st.h2 ^^^ w.v2 ^^^ w.v10,
   st.h3 ^^^ w.v3 ^^^ w.v11,
   st.h4 ^^^ w.v4 ^^^ w.v12,
   st.h5 ^^^ w.v5 ^^^ w.v13,
   st.h6 ^^^ w.v6 ^^^ w.v14,
   st.h7 ^^^ w.v7 ^^^ w.v15⟩

private def hashLoop : Nat → State → Bytes → Nat → State
  | 0, st, rem, processed =>
    let padded := rem ++ List.replicate (128 - rem.length) 0
    compressBlock st padded (UInt64.ofNat (processed + rem.length)) 0 true
  | n + 1, st, bs, processed =>
    let nextProcessed := processed + 128
    let st' := compressBlock st (bs.take 128) (UInt64.ofNat nextProcessed) 0 false
    hashLoop n st' (bs.drop 128) nextProcessed

def hash (msg : Bytes) : Bytes :=
  let init : State := ⟨iv0 ^^^ 0x01010020, iv1, iv2, iv3, iv4, iv5, iv6, iv7⟩
  let st :=
    if msg.isEmpty then
      compressBlock init (List.replicate 128 0) 0 0 true
    else
      let nonFinalBlocks := (msg.length - 1) / 128
      hashLoop nonFinalBlocks init msg 0
  u64ToLeBytes st.h0 ++ u64ToLeBytes st.h1 ++ u64ToLeBytes st.h2 ++ u64ToLeBytes st.h3

end Blake2b256

def blake2b256 (msg : Bytes) : Bytes := Blake2b256.hash msg

-- ===========================================================================
-- Kernel-Checked Cryptographic KAT Theorems (FIPS 180-4, RFC 4231, 5869, 7693)
-- ===========================================================================

private def seqBytes (start count : Nat) : Bytes :=
  (List.range count).map fun i => UInt8.ofNat (start + i)

theorem sha256_kat_abc :
    toHex (sha256 (asciiBytes "abc")) =
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" := by
  decide +kernel

theorem sha512_kat_abc :
    toHex (sha512 (asciiBytes "abc")) =
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" := by
  decide +kernel

theorem hmacSha256_kat_rfc4231_tc1 :
    toHex (hmacSha256 (List.replicate 20 0x0b) (asciiBytes "Hi There")) =
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7" := by
  decide +kernel

theorem hmacSha512_kat_rfc4231_tc1 :
    toHex (hmacSha512 (List.replicate 20 0x0b) (asciiBytes "Hi There")) =
      "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854" := by
  decide +kernel

/-- RFC 5869 Appendix A.1 (Test Case 1: basic test case with SHA-256). -/
theorem hkdfSha256_kat_rfc5869_tc1 :
    let ikm := List.replicate 22 (0x0b : UInt8)
    let salt := seqBytes 0x00 13
    let info := seqBytes 0xf0 10
    let prk := hkdfSha256Extract salt ikm
    toHex prk = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5" ∧
    (hkdfSha256Expand prk info 42).map toHex =
      some "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" := by
  decide +kernel

/-- RFC 5869 Appendix A.2 (Test Case 2: longer inputs/outputs with SHA-256). -/
theorem hkdfSha256_kat_rfc5869_tc2 :
    let ikm := seqBytes 0x00 80
    let salt := seqBytes 0x60 80
    let info := seqBytes 0xb0 80
    let prk := hkdfSha256Extract salt ikm
    toHex prk = "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244" ∧
    (hkdfSha256Expand prk info 82).map toHex =
      some "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87" := by
  decide +kernel

/-- RFC 5869 Appendix A.3 (Test Case 3: zero-length salt/info with SHA-256). -/
theorem hkdfSha256_kat_rfc5869_tc3 :
    let ikm := List.replicate 22 (0x0b : UInt8)
    let prk := hkdfSha256Extract [] ikm
    toHex prk = "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04" ∧
    (hkdfSha256Expand prk [] 42).map toHex =
      some "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8" := by
  decide +kernel

/-- RFC 7693 BLAKE2b-256 KATs (empty input and `"abc"`). -/
theorem blake2b256_kat_empty :
    toHex (blake2b256 []) =
      "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8" := by
  decide +kernel

theorem blake2b256_kat_abc :
    toHex (blake2b256 (asciiBytes "abc")) =
      "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319" := by
  decide +kernel

-- ===========================================================================
-- Self-Test KATs (verified at native speed by `pqhs-spec-check`, and kernel-proved)
-- ===========================================================================

def verifyCryptoKats : Bool :=
  (toHex (sha256 (asciiBytes "abc")) ==
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") &&
  (toHex (sha512 (asciiBytes "abc")) ==
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") &&
  (toHex (hmacSha512 (List.replicate 20 0x0b) (asciiBytes "Hi There")) ==
    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854") &&
  (toHex (hmacSha256 (List.replicate 20 0x0b) (asciiBytes "Hi There")) ==
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") &&
  ((hkdfSha256Expand (hkdfSha256Extract (seqBytes 0x00 13) (List.replicate 22 0x0b)) (seqBytes 0xf0 10) 42).map toHex ==
    some "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865") &&
  ((hkdfSha256Expand (hkdfSha256Extract (seqBytes 0x60 80) (seqBytes 0x00 80)) (seqBytes 0xb0 80) 82).map toHex ==
    some "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87") &&
  ((hkdfSha256Expand (hkdfSha256Extract [] (List.replicate 22 0x0b)) [] 42).map toHex ==
    some "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8") &&
  (toHex (blake2b256 []) ==
    "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8") &&
  (toHex (blake2b256 (asciiBytes "abc")) ==
    "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")

theorem verifyCryptoKats_sound : verifyCryptoKats = true := by
  unfold verifyCryptoKats
  simp only [sha256_kat_abc, sha512_kat_abc, hmacSha256_kat_rfc4231_tc1,
    hmacSha512_kat_rfc4231_tc1, blake2b256_kat_empty, blake2b256_kat_abc,
    hkdfSha256_kat_rfc5869_tc1.2, hkdfSha256_kat_rfc5869_tc2.2, hkdfSha256_kat_rfc5869_tc3.2,
    beq_self_eq_true, Bool.and_self]

end PQHybridSign.Crypto
