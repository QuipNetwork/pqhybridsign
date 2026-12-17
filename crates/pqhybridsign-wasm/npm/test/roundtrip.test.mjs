// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Exercises the Promise-based API this package ships, through the built
// Node.js (CommonJS) entry point at dist/index.node.cjs -- the same file
// package.json's "main" and exports["."].node point a consumer at. Run
// after `npm run build` (wired into "npm test" via the "build" script
// being a separate step -- see package.json):
//
//   npm run build
//   npm test
//
// Every seed below is a fixed byte pattern, not random: a signing test
// that only sometimes fails is worse than one that never runs.

import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const pqhs = require(join(here, "..", "dist", "index.node.cjs"));

const STATELESS_SUITES = ["ED-ML-44", "ED-FN-512", "SR-ML-44", "SR-FN-512"];
const STATEFUL_SUITES = ["ED-SH", "SR-SH"];
const MSG = new TextEncoder().encode("the message the npm roundtrip test signs");
const MSG2 = new TextEncoder().encode("a second npm roundtrip message");
const CTX = new TextEncoder().encode("npm-roundtrip-test");
const NONCE = new TextEncoder().encode("fixed-npm-roundtrip-nonce");

function seed(byte) {
  return new Uint8Array(32).fill(byte);
}

// A synchronous in-memory LeafJournal, the shape signStateful drives. Not
// durable -- a real integrator persists commit()/bindKey() to storage that
// survives a restart -- but it exercises the identity binding and lockstep
// counter checks within a session exactly as a durable one would.
class MemoryLeafJournal {
  #next = 0;
  #bound = null;
  commit(leaf) {
    if (leaf + 1 > this.#next) this.#next = leaf + 1;
  }
  nextLeaf() {
    return this.#next;
  }
  boundKey() {
    return this.#bound === null ? null : this.#bound.slice();
  }
  bindKey(identity) {
    this.#bound = identity.slice();
  }
}

test("suite names are the algorithm pairs, and the old names are gone", async () => {
  const { publicKey } = await pqhs.keygenFromSeed("ED-ML-44", new Uint8Array(32));
  assert.ok(publicKey.length > 0);
  await assert.rejects(() => pqhs.keygenFromSeed("H1", new Uint8Array(32)));
});

test("ED-FN-512: golden vector", async () => {
  const suite = "ED-FN-512";
  const directory = "../../../pqhybridsign/tests/vectors";
  const vector = require(`${directory}/h${STATELESS_SUITES.indexOf(suite) + 1}.json`);
  assert.equal(vector.suite, suite);
  const msg = Buffer.from(vector.msg_hex, "hex");
  const ctx = Buffer.from(vector.ctx_hex, "hex");
  const nonce = Buffer.from(vector.nonce_hex, "hex");
  const expected = Buffer.from(vector.signature_hex, "hex");
  const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, Buffer.from(vector.root_seed_hex, "hex"));
  assert.equal(Buffer.from(publicKey).toString("hex"), vector.public_key_hex);
  const signed = await pqhs.signDeterministic(suite, secretKey, msg, ctx, nonce);
  assert.deepEqual(Buffer.from(signed), expected);
  assert.equal(await pqhs.verify(suite, publicKey, msg, ctx, expected), true);
});

for (const [i, suite] of STATELESS_SUITES.entries()) {
  test(`${suite}: keygenFromSeed -> sign -> verify resolves true`, async () => {
    const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(i + 1));
    const sig = await pqhs.sign(suite, secretKey, MSG, CTX);
    assert.equal(await pqhs.verify(suite, publicKey, MSG, CTX, sig), true);
  });
}

// The core and ABI tests pin the cryptography per suite. Past one successful
// dispatch per suite above, each behaviour runs on one suite here.
test("ED-FN-512: verify resolves false for a tampered message", async () => {
  const suite = "ED-FN-512";
  const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(2));
  const sig = await pqhs.sign(suite, secretKey, MSG, CTX);
  const tampered = new TextEncoder().encode("a different message entirely");
  assert.equal(await pqhs.verify(suite, publicKey, tampered, CTX, sig), false);
});

test("SR-ML-44: signDeterministic with a fixed nonce is repeatable", async () => {
  const suite = "SR-ML-44";
  const { secretKey } = await pqhs.keygenFromSeed(suite, seed(3));
  const sigA = await pqhs.signDeterministic(suite, secretKey, MSG, CTX, NONCE);
  const sigB = await pqhs.signDeterministic(suite, secretKey, MSG, CTX, NONCE);
  assert.deepEqual(sigA, sigB);
});

for (const suite of STATEFUL_SUITES) {
  test(`${suite}: the stateless entry points reject and name the stateful ones`, async () => {
    // keygenFromSeed/sign/signDeterministic are the stateless path; each must
    // reject ED-SH/SR-SH rather than silently spend a one-time leaf. sign() rejects
    // before it inspects the placeholder key's length.
    for (const call of [
      () => pqhs.keygenFromSeed(suite, seed(1)),
      () => pqhs.sign(suite, new Uint8Array(32), MSG, CTX),
      () => pqhs.signDeterministic(suite, new Uint8Array(32), MSG, CTX, NONCE),
    ]) {
      await assert.rejects(call, /signStateful/);
    }
  });

  test(`${suite}: stateful round trip -- keygen, adopt, sign, verify`, async () => {
    const { secretKey, publicKey } = await pqhs.keygenStatefulFromSeed(suite, seed(0x50), 4);
    const journal = new MemoryLeafJournal();
    await pqhs.adoptKey(journal, await pqhs.keyIdentity(suite, publicKey));

    const { signature, nextSecretKey } = await pqhs.signStateful(
      suite,
      secretKey,
      journal,
      MSG,
      CTX,
    );
    assert.equal(nextSecretKey.length, await pqhs.secretKeyLen(suite));
    assert.equal(journal.nextLeaf(), 1);
    assert.equal(await pqhs.verify(suite, publicKey, MSG, CTX, signature), true);
  });

  test(`${suite}: reusing a stale blob is rejected, not signed`, async () => {
    const { secretKey, publicKey } = await pqhs.keygenStatefulFromSeed(suite, seed(0x70), 4);
    const journal = new MemoryLeafJournal();
    await pqhs.adoptKey(journal, await pqhs.keyIdentity(suite, publicKey));

    await pqhs.signStateful(suite, secretKey, journal, MSG, CTX);
    // The original blob is now stale; signing with it again is refused rather
    // than reissuing the spent leaf.
    await assert.rejects(
      () => pqhs.signStateful(suite, secretKey, journal, MSG2, CTX),
      /diverged/,
    );
  });
}

test('storedPublicKeyLen("ED-SH") resolves to a positive length', async () => {
  const len = await pqhs.storedPublicKeyLen("ED-SH");
  assert.ok(len > 0);
});

test("profileName resolves to a non-empty string", async () => {
  const name = await pqhs.profileName();
  assert.equal(typeof name, "string");
  assert.ok(name.length > 0);
});

test("a stateful key handle signs twice and both signatures verify", async () => {
  const suite = "ED-SH";
  const { publicKey, secretKey } = await pqhs.keygenStatefulFromSeed(suite, seed(0x21), 4);

  const key = await pqhs.openStatefulKey(suite, secretKey);
  try {
    const journal = new MemoryLeafJournal();
    await pqhs.adoptKey(journal, await key.keyIdentity());

    const before = await key.export();
    assert.deepEqual(before, secretKey);

    const sig1 = await key.signStateful(journal, MSG, CTX);
    assert.equal(await pqhs.verify(suite, publicKey, MSG, CTX, sig1), true);

    const after = await key.export();
    assert.notDeepEqual(after, before, "the key did not advance");

    const sig2 = await key.signStateful(journal, MSG2, CTX);
    assert.equal(await pqhs.verify(suite, publicKey, MSG2, CTX, sig2), true);
    assert.notDeepEqual(sig1, sig2);
  } finally {
    key.free();
  }
});

test("a stateful key handle rejects a stateless suite", async () => {
  await assert.rejects(() => pqhs.openStatefulKey("ED-ML-44", new Uint8Array(32)));
});

// A synchronous in-memory StatelessBudgetStore. Not durable -- a real
// integrator persists record() -- but it exercises the few-time budget
// path the ED-SH/SR-SH VRF spends on every evaluation.
class MemoryStatelessBudget {
  #counts = new Map();
  static #hex(bytes) {
    let s = "";
    for (const b of bytes) s += b.toString(16).padStart(2, "0");
    return s;
  }
  consumed(key) {
    const v = this.#counts.get(MemoryStatelessBudget.#hex(key));
    return v === undefined ? null : v;
  }
  record(key, count) {
    this.#counts.set(MemoryStatelessBudget.#hex(key), count);
  }
}

const VRF_INPUT = new TextEncoder().encode("epoch-7/slot-42/randomness");
const VRF_CTX = new TextEncoder().encode("leadership-score");

// Mnemonic seeds: core KATs through this binding. The core crate pins the rest.
const LEGAL = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const LEGAL_PQ_SR_FN_512 = "742631f4c9c30deeaa966c0e1a449be8b9c2466bd87f3b55d8076d713e32d9e4";
const LEGAL_BIP44_1_7 = "906963256a91397f8846e3437b39db0da5a5c7f5472144fffe094b3fb927aa5c";
const LEGAL_ED_POLKADOT_0 = "6bb6c89c43244b2f94e4b770f8ea1df6174053293cb699b1f8e6ef9aebf85a51";
// The polkadot.js sr25519 account LEGAL//0.
const LEGAL_SR_ACCOUNT_0 = "2621d61eb7dc578366e21f197a343b49dfeb4c0aade440c014f67ead72ce642c";
const hex = (bytes) => Buffer.from(bytes).toString("hex");

test("mnemonic seeds reach the core KATs and feed keygenFromComponentSeeds", async () => {
  const root = await pqhs.bip39RootSeedFromMnemonic(LEGAL);
  assert.equal(root.length, 64);
  assert.deepEqual(await pqhs.bip39RootSeedFromMnemonic(LEGAL, ""), root);
  const pq = await pqhs.pqSeed("SR-FN-512", root);
  assert.equal(hex(pq), LEGAL_PQ_SR_FN_512);
  assert.deepEqual(await pqhs.pqSeed("SR-FN-512", root, 0, 0), pq);
  assert.equal(hex(await pqhs.ed25519Bip44Seed(root, 1, 7)), LEGAL_BIP44_1_7);
  assert.equal(hex(await pqhs.substrateEd25519Seed(LEGAL, null, "//polkadot//0")), LEGAL_ED_POLKADOT_0);
  const classical = await pqhs.substrateSr25519Seed(LEGAL, null, "//0");
  const { publicKey } = await pqhs.keygenFromComponentSeeds("SR-FN-512", classical, pq);
  assert.equal(hex(publicKey.subarray(0, 32)), LEGAL_SR_ACCOUNT_0);
  await assert.rejects(() => pqhs.keygenFromComponentSeeds("SR-FN-512", classical.subarray(0, 31), pq));
});

test("mnemonic seeds refuse stateful suites, bad levels, paths and phrases", async () => {
  const root = await pqhs.bip39RootSeedFromMnemonic(LEGAL);
  await assert.rejects(() => pqhs.pqSeed("ED-SH", root), /does not accept this suite/);
  await assert.rejects(() => pqhs.pqSeed("ED-SH", new Uint8Array(4)), /does not accept this suite/);
  await assert.rejects(() => pqhs.pqSeed("XX-YY", root), /unknown suite/);
  await assert.rejects(() => pqhs.pqSeed("SR-FN-512", root.subarray(0, 63)), /length/);
  for (const bad of [-1, 2 ** 31, 2 ** 32 + 1, 1.5, Number.NaN]) {
    await assert.rejects(() => pqhs.pqSeed("SR-FN-512", root, bad), /account/);
    await assert.rejects(() => pqhs.ed25519Bip44Seed(root, 0, bad), /index/);
  }
  for (const derive of [
    () => pqhs.bip39RootSeedFromMnemonic("legal winner"),
    () => pqhs.substrateSr25519Seed("legal winner"),
    () => pqhs.substrateEd25519Seed("legal winner"),
  ]) {
    await assert.rejects(derive, /not a valid English BIP39/);
  }
  await assert.rejects(() => pqhs.substrateSr25519Seed(LEGAL, null, "/0"), /derivation path/);
});

test("mnemonic seeds refuse wrong-typed arguments with a TypeError", async () => {
  await assert.rejects(() => pqhs.bip39RootSeedFromMnemonic(42), TypeError);
  await assert.rejects(() => pqhs.bip39RootSeedFromMnemonic(LEGAL, 1234), TypeError);
  await assert.rejects(() => pqhs.substrateSr25519Seed(LEGAL, 1234), TypeError);
  await assert.rejects(() => pqhs.substrateEd25519Seed(LEGAL, null, 0), TypeError);
  const root = await pqhs.bip39RootSeedFromMnemonic(LEGAL);
  await assert.rejects(() => pqhs.pqSeed(42, root), TypeError);
  for (const bad of ["", "1", true]) {
    await assert.rejects(() => pqhs.pqSeed("SR-FN-512", root, bad), TypeError);
    await assert.rejects(() => pqhs.ed25519Bip44Seed(root, 0, bad), TypeError);
  }
  await assert.rejects(() => pqhs.pqSeed("SR-FN-512", "a".repeat(64)), TypeError);
  await assert.rejects(() => pqhs.ed25519Bip44Seed(Array.from(root)), TypeError);
  const seed = new Uint8Array(32);
  await assert.rejects(() => pqhs.keygenFromComponentSeeds("SR-FN-512", "a".repeat(32), seed), TypeError);
});

test("a junction child differs from its parent and its sibling", async () => {
  const parent = new Uint8Array(32).fill(3);
  const a = await pqhs.deriveHardJunction(parent, new Uint8Array(32).fill(1));
  const b = await pqhs.deriveHardJunction(parent, new Uint8Array(32).fill(2));
  assert.notDeepEqual(a, parent);
  assert.notDeepEqual(a, b);
});

test("a junction path equals the stepwise derivation", async () => {
  const parent = new Uint8Array(32).fill(3);
  const first = new Uint8Array(32).fill(1);
  const second = new Uint8Array(32).fill(2);

  const intermediate = await pqhs.deriveHardJunction(parent, first);
  const stepwise = await pqhs.deriveHardJunction(intermediate, second);
  const path = await pqhs.deriveHardJunctionPath(parent, [first, second]);
  assert.deepEqual(stepwise, path);

  const reversed = await pqhs.deriveHardJunctionPath(parent, [second, first]);
  assert.notDeepEqual(path, reversed);
});

test("an empty junction path returns the parent", async () => {
  const parent = new Uint8Array(32).fill(3);
  const out = await pqhs.deriveHardJunctionPath(parent, []);
  assert.deepEqual(out, parent);
});

test("a wrong-length chain code raises naming the index", async () => {
  const parent = new Uint8Array(32).fill(3);
  await assert.rejects(
    () => pqhs.deriveHardJunctionPath(parent, [new Uint8Array(32).fill(1), new Uint8Array(16)]),
    /index 1/,
  );
});

for (const [i, suite] of STATELESS_SUITES.entries()) {
  test(`${suite}: vrfProofLen bounds the proof vrfProve returns`, async () => {
    const { secretKey } = await pqhs.keygenFromSeed(suite, seed(i + 1));
    const proof = await pqhs.vrfProve(suite, secretKey, VRF_INPUT);
    const maxLen = await pqhs.vrfProofLen(suite);
    assert.ok(maxLen > 0);
    assert.ok(proof.length <= maxLen);
  });

  test(`${suite}: a VRF proof verifies`, async () => {
    const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(i + 1));
    const proof = await pqhs.vrfProve(suite, secretKey, VRF_INPUT);
    assert.equal(await pqhs.vrfVerify(suite, publicKey, VRF_INPUT, proof), true);
  });
}

test("ED-ML-44: a tampered VRF proof does not verify", async () => {
  const suite = "ED-ML-44";
  const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(1));
  const proof = await pqhs.vrfProve(suite, secretKey, VRF_INPUT);
  proof[0] ^= 0x01;
  assert.equal(await pqhs.vrfVerify(suite, publicKey, VRF_INPUT, proof), false);
});

test("SR-FN-512: vrfProveDeterministic repeats byte-for-byte and verifies", async () => {
  const suite = "SR-FN-512";
  const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(4));
  const proofA = await pqhs.vrfProveDeterministic(suite, secretKey, VRF_INPUT);
  const proofB = await pqhs.vrfProveDeterministic(suite, secretKey, VRF_INPUT);
  assert.deepEqual(proofA, proofB);
  assert.equal(await pqhs.vrfVerify(suite, publicKey, VRF_INPUT, proofA), true);
});

// One fixed-length lattice vector. The bindings share one ABI, so the Rust
// tests carry every vector, and the C and Python tests each carry another
// suite.
test("ED-ML-44: the VRF vector is reproduced", async () => {
  const suite = "ED-ML-44";
  const vector = require("../../../pqhybridsign/tests/vectors/vrf/h1.json");
  const input = Buffer.from(vector.input_hex, "hex");
  const proof = Buffer.from(vector.proof_hex, "hex");
  assert.equal(vector.suite, suite);

  const { secretKey, publicKey } = await pqhs.keygenFromSeed(suite, Buffer.from(vector.root_seed_hex, "hex"));
  assert.equal(hex(publicKey), vector.public_key_hex);
  assert.equal(hex(await pqhs.vrfProveDeterministic(suite, secretKey, input)), vector.proof_hex);
  assert.equal(await pqhs.vrfVerify(suite, publicKey, input, proof), true);
  const context = Buffer.from(vector.output_context_hex, "hex");
  assert.equal(hex(await pqhs.vrfMakeBytes(suite, publicKey, input, proof, context)), vector.output_hex);
});

test("vrfMakeBytes is stable across two proofs of one input", async () => {
  const suite = "SR-ML-44";
  const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(3));
  const proofA = await pqhs.vrfProve(suite, secretKey, VRF_INPUT);
  const proofB = await pqhs.vrfProve(suite, secretKey, VRF_INPUT);
  const outA = await pqhs.vrfMakeBytes(suite, publicKey, VRF_INPUT, proofA, VRF_CTX);
  const outB = await pqhs.vrfMakeBytes(suite, publicKey, VRF_INPUT, proofB, VRF_CTX);
  assert.equal(outA.length, 32);
  assert.deepEqual(outA, outB);
});

test("a different VRF output context gives different bytes", async () => {
  const suite = "SR-ML-44";
  const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(3));
  const proof = await pqhs.vrfProve(suite, secretKey, VRF_INPUT);
  const score = await pqhs.vrfMakeBytes(
    suite,
    publicKey,
    VRF_INPUT,
    proof,
    new TextEncoder().encode("leadership"),
  );
  const randomness = await pqhs.vrfMakeBytes(
    suite,
    publicKey,
    VRF_INPUT,
    proof,
    new TextEncoder().encode("randomness"),
  );
  assert.notDeepEqual(score, randomness);
});

test("vrfMakeBytes refuses a proof that does not verify", async () => {
  const suite = "SR-ML-44";
  const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(3));
  const proof = await pqhs.vrfProve(suite, secretKey, VRF_INPUT);
  proof[proof.length - 1] ^= 0x01;
  await assert.rejects(
    () => pqhs.vrfMakeBytes(suite, publicKey, VRF_INPUT, proof, VRF_CTX),
    /did not verify/,
  );
});

test("vrfProve and vrfProveDeterministic refuse ED-SH and SR-SH and name deriveVrfStatelessKey", async () => {
  // The placeholder key is 32 bytes, not a valid ED-SH/SR-SH secret key -- but the
  // suite gate runs before the key length is ever inspected, exactly as the
  // sibling sign() test above documents, so the placeholder is safe here.
  for (const prove of [pqhs.vrfProve, pqhs.vrfProveDeterministic]) {
    for (const suite of STATEFUL_SUITES) {
      await assert.rejects(
        () => prove(suite, new Uint8Array(32), VRF_INPUT),
        /deriveVrfStatelessKey/,
        `${prove.name} ${suite}`,
      );
    }
  }
});

for (const suite of STATELESS_SUITES) {
  test(`${suite}: deriveVrfStatelessKey rejects a stateless suite`, async () => {
    await assert.rejects(() => pqhs.deriveVrfStatelessKey(suite, seed(0x13)));
  });
}

for (const suite of STATEFUL_SUITES) {
  test(`${suite}: a derived VRF stateless key proves and verifies`, async () => {
    const { key, publicKey } = await pqhs.deriveVrfStatelessKey(suite, seed(0x13));
    try {
      const budget = new MemoryStatelessBudget();
      const proof = await key.prove(budget, VRF_INPUT);
      assert.equal(await pqhs.vrfVerify(suite, publicKey, VRF_INPUT, proof), true);
    } finally {
      key.free();
    }
  });
}

test("budget read failures do not record or sign", async () => {
  const suite = "ED-SH";
  const { secretKey } = await pqhs.keygenStatefulFromSeed(suite, seed(0x32), 4);
  const handle = await pqhs.openStatefulKey(suite, secretKey);
  const { key: vrfKey } = await pqhs.deriveVrfStatelessKey(suite, seed(0x32));
  try {
    // `undefined` is not `null`: a callback that forgets to return must not
    // read as a key that has never spent anything.
    for (const invalid of ["exception", undefined, "invalid count", -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      let count = 42;
      let writes = 0;
      const budget = {
        consumed() {
          if (invalid === "exception") throw new Error("read failed");
          return invalid;
        },
        record(_key, next) { writes++; count = next; },
      };
      const error = invalid === "exception" ? /read failed/ : /non-negative integer/;
      await assert.rejects(() => pqhs.signStateless(suite, secretKey, budget, MSG, CTX), error);
      if (invalid === undefined) {
        await assert.rejects(() => handle.signStateless(budget, MSG, CTX), error);
        await assert.rejects(() => vrfKey.prove(budget, VRF_INPUT), error);
      }
      assert.equal(writes, 0);
      assert.equal(count, 42);
    }
  } finally {
    handle.free();
    vrfKey.free();
  }
});

test("all seed-accepting entry points refuse 32-character strings and non-Uint8Array inputs", async () => {
  const str32 = "a".repeat(32);
  const bytes32 = new Uint8Array(32).fill(1);
  await assert.rejects(() => pqhs.keygenFromSeed("ED-ML-44", str32), TypeError);
  await assert.rejects(() => pqhs.keygenStatefulFromSeed("ED-SH", str32, 4), TypeError);
  await assert.rejects(() => pqhs.deriveHardJunction(str32, bytes32), TypeError);
  await assert.rejects(() => pqhs.deriveHardJunction(bytes32, str32), TypeError);
  await assert.rejects(() => pqhs.deriveHardJunctionPath(str32, [bytes32]), TypeError);
  await assert.rejects(() => pqhs.deriveHardJunctionPath(bytes32, str32), TypeError);
  await assert.rejects(() => pqhs.deriveHardJunctionPath(bytes32, [str32]), TypeError);
  await assert.rejects(() => pqhs.deriveVrfStatelessKey("ED-SH", str32), TypeError);
});

test("wrapper invokes secret-key getters once and wipes intermediate Uint8Array copies", async () => {
  const makePair = (skFill, pkFill) => {
    const rawSecret = new Uint8Array(16).fill(skFill);
    const rawPublic = new Uint8Array(8).fill(pkFill);
    let secretGetterCalls = 0;
    let freed = false;
    return {
      rawSecret,
      get secretGetterCalls() {
        return secretGetterCalls;
      },
      get freed() {
        return freed;
      },
      pair: {
        get secretKey() {
          secretGetterCalls += 1;
          return rawSecret;
        },
        get publicKey() {
          return rawPublic;
        },
        free() {
          freed = true;
        },
      },
    };
  };

  const makeSignResult = (skFill, sigFill) => {
    const rawNextSecret = new Uint8Array(16).fill(skFill);
    const rawSig = new Uint8Array(12).fill(sigFill);
    let secretGetterCalls = 0;
    let freed = false;
    return {
      rawNextSecret,
      get secretGetterCalls() {
        return secretGetterCalls;
      },
      get freed() {
        return freed;
      },
      result: {
        get nextSecretKey() {
          secretGetterCalls += 1;
          return rawNextSecret;
        },
        get signature() {
          return rawSig;
        },
        free() {
          freed = true;
        },
      },
    };
  };

  const p1 = makePair(0x11, 0x21);
  const p2 = makePair(0x22, 0x22);
  const p3 = makePair(0x33, 0x23);
  const s1 = makeSignResult(0x44, 0x55);

  const mockApi = pqhs.createApi(async () => ({
    keygenFromSeed: () => p1.pair,
    keygenFromComponentSeeds: () => p2.pair,
    keygenStatefulFromSeed: () => p3.pair,
    signStateful: () => s1.result,
  }));

  const bytes32 = new Uint8Array(32).fill(9);
  const out1 = await mockApi.keygenFromSeed("ED-ML-44", bytes32);
  assert.deepEqual(out1.secretKey, new Uint8Array(16).fill(0x11));
  assert.equal(p1.secretGetterCalls, 1);
  assert.ok(p1.rawSecret.every((b) => b === 0), "keygenFromSeed raw secret must be zeroed");
  assert.equal(p1.freed, true);

  const out2 = await mockApi.keygenFromComponentSeeds("ED-ML-44", bytes32, bytes32);
  assert.deepEqual(out2.secretKey, new Uint8Array(16).fill(0x22));
  assert.equal(p2.secretGetterCalls, 1);
  assert.ok(
    p2.rawSecret.every((b) => b === 0),
    "keygenFromComponentSeeds raw secret must be zeroed",
  );
  assert.equal(p2.freed, true);

  const out3 = await mockApi.keygenStatefulFromSeed("ED-SH", bytes32, 4);
  assert.deepEqual(out3.secretKey, new Uint8Array(16).fill(0x33));
  assert.equal(p3.secretGetterCalls, 1);
  assert.ok(
    p3.rawSecret.every((b) => b === 0),
    "keygenStatefulFromSeed raw secret must be zeroed",
  );
  assert.equal(p3.freed, true);

  const out4 = await mockApi.signStateful("ED-SH", bytes32, new MemoryLeafJournal(), MSG, CTX);
  assert.deepEqual(out4.nextSecretKey, new Uint8Array(16).fill(0x44));
  assert.equal(s1.secretGetterCalls, 1);
  assert.ok(
    s1.rawNextSecret.every((b) => b === 0),
    "signStateful raw nextSecretKey must be zeroed",
  );
  assert.equal(s1.freed, true);
});

// Stored public key helper matching SHRINCS layout: ClassicalPK(32) || commitment(32 at bundle offset 68).
function splitStoredPublicKey(publicKey) {
  const classicalPk = publicKey.subarray(0, 32);
  const bundle = publicKey.subarray(32);
  const stored = new Uint8Array(64);
  stored.set(classicalPk, 0);
  stored.set(bundle.subarray(68, 100), 32);
  return { stored, bundle };
}

for (const suite of STATEFUL_SUITES) {
  test(`${suite}: path-separated verifiers accept matching path, reject cross-path and foreign bundles`, async () => {
    const { secretKey, publicKey } = await pqhs.keygenStatefulFromSeed(suite, seed(0x61), 4);
    const { publicKey: otherPublicKey } = await pqhs.keygenStatefulFromSeed(suite, seed(0x62), 4);
    const { stored, bundle } = splitStoredPublicKey(publicKey);
    const { bundle: foreignBundle } = splitStoredPublicKey(otherPublicKey);

    const journal = new MemoryLeafJournal();
    await pqhs.adoptKey(journal, await pqhs.keyIdentity(suite, publicKey));
    const { signature: statefulSig } = await pqhs.signStateful(suite, secretKey, journal, MSG, CTX);

    const budget = new MemoryStatelessBudget();
    const statelessSig = await pqhs.signStateless(suite, secretKey, budget, MSG, CTX);

    // Matching path succeeds.
    assert.equal(await pqhs.verifyStateful(suite, publicKey, MSG, CTX, statefulSig), true);
    assert.equal(await pqhs.verifyStateless(suite, publicKey, MSG, CTX, statelessSig), true);
    assert.equal(
      await pqhs.verifyWithStoredPublicKeyStateful(suite, stored, bundle, MSG, CTX, statefulSig),
      true,
    );
    assert.equal(
      await pqhs.verifyWithStoredPublicKeyStateless(suite, stored, bundle, MSG, CTX, statelessSig),
      true,
    );

    // Cross-path signatures are rejected.
    assert.equal(await pqhs.verifyStateful(suite, publicKey, MSG, CTX, statelessSig), false);
    assert.equal(await pqhs.verifyStateless(suite, publicKey, MSG, CTX, statefulSig), false);
    assert.equal(
      await pqhs.verifyWithStoredPublicKeyStateful(suite, stored, bundle, MSG, CTX, statelessSig),
      false,
    );
    assert.equal(
      await pqhs.verifyWithStoredPublicKeyStateless(suite, stored, bundle, MSG, CTX, statefulSig),
      false,
    );

    // Foreign bundle is rejected even with valid signature and stored key.
    assert.equal(
      await pqhs.verifyWithStoredPublicKeyStateful(
        suite,
        stored,
        foreignBundle,
        MSG,
        CTX,
        statefulSig,
      ),
      false,
    );
    assert.equal(
      await pqhs.verifyWithStoredPublicKeyStateless(
        suite,
        stored,
        foreignBundle,
        MSG,
        CTX,
        statelessSig,
      ),
      false,
    );
  });
}

test("all entry points and handles refuse non-Uint8Array byte inputs, non-string suites, and invalid u32 bounds", async () => {
  const bytes = new Uint8Array(32);
  const journal = new MemoryLeafJournal();
  const budget = new MemoryStatelessBudget();

  // Non-Uint8Array byte parameters across signing, verification, VRF, and stateful APIs.
  await assert.rejects(() => pqhs.sign("ED-ML-44", bytes, "ALLOW", CTX), TypeError);
  await assert.rejects(() => pqhs.sign("ED-ML-44", bytes, MSG, "prod"), TypeError);
  await assert.rejects(() => pqhs.sign("ED-ML-44", "secret", MSG, CTX), TypeError);
  await assert.rejects(() => pqhs.signDeterministic("ED-ML-44", bytes, MSG, CTX, "nonce"), TypeError);
  await assert.rejects(() => pqhs.verify("ED-ML-44", "pk", MSG, CTX, bytes), TypeError);
  await assert.rejects(() => pqhs.verify("ED-ML-44", bytes, "BLOCK", CTX, bytes), TypeError);
  await assert.rejects(() => pqhs.verify("ED-ML-44", bytes, MSG, "test", bytes), TypeError);
  await assert.rejects(() => pqhs.verify("ED-ML-44", bytes, MSG, CTX, "sig"), TypeError);
  await assert.rejects(() => pqhs.verifyStateful("ED-SH", bytes, "msg", CTX, bytes), TypeError);
  await assert.rejects(() => pqhs.verifyStateless("ED-SH", bytes, MSG, "ctx", bytes), TypeError);
  await assert.rejects(
    () => pqhs.verifyWithStoredPublicKeyStateful("ED-SH", "stored", bytes, MSG, CTX, bytes),
    TypeError,
  );
  await assert.rejects(
    () => pqhs.verifyWithStoredPublicKeyStateless("ED-SH", bytes, "bundle", MSG, CTX, bytes),
    TypeError,
  );
  await assert.rejects(() => pqhs.vrfProve("ED-ML-44", bytes, "input"), TypeError);
  await assert.rejects(() => pqhs.vrfProveDeterministic("ED-ML-44", "sk", bytes), TypeError);
  await assert.rejects(() => pqhs.vrfVerify("ED-ML-44", bytes, bytes, "proof"), TypeError);
  await assert.rejects(() => pqhs.vrfMakeBytes("ED-ML-44", bytes, bytes, bytes, "leader__"), TypeError);
  await assert.rejects(() => pqhs.openStatefulKey("ED-SH", "secret"), TypeError);
  await assert.rejects(() => pqhs.keyIdentity("ED-SH", "pk"), TypeError);
  await assert.rejects(() => pqhs.keyIdentityFromSecretKey("ED-SH", "sk"), TypeError);
  await assert.rejects(() => pqhs.adoptKey(journal, "a".repeat(32)), TypeError);
  await assert.rejects(() => pqhs.signStateful("ED-SH", bytes, journal, "msg", CTX), TypeError);
  await assert.rejects(() => pqhs.signStateless("ED-SH", bytes, budget, MSG, "ctx"), TypeError);

  // Handle methods reject string inputs.
  const { secretKey } = await pqhs.keygenStatefulFromSeed("ED-SH", seed(0x63), 4);
  const handle = await pqhs.openStatefulKey("ED-SH", secretKey);
  const { key: vrfKey } = await pqhs.deriveVrfStatelessKey("ED-SH", seed(0x63));
  try {
    await assert.rejects(() => handle.signStateful(journal, "msg", CTX), TypeError);
    await assert.rejects(() => handle.signStateful(journal, MSG, "ctx"), TypeError);
    await assert.rejects(() => handle.signStateless(budget, "msg", CTX), TypeError);
    await assert.rejects(() => vrfKey.prove(budget, "input"), TypeError);
  } finally {
    handle.free();
    vrfKey.free();
  }

  // Non-string suite is rejected cleanly without trapping WASM.
  for (const call of [
    () => pqhs.publicKeyLen(42),
    () => pqhs.secretKeyLen(null),
    () => pqhs.signatureLen(undefined),
    () => pqhs.storedPublicKeyLen({}),
    () => pqhs.vrfProofLen(123),
    () => pqhs.verify(42, bytes, MSG, CTX, bytes),
    () => pqhs.verifyStateful(42, bytes, MSG, CTX, bytes),
    () => pqhs.verifyStateless(42, bytes, MSG, CTX, bytes),
    () => pqhs.verifyWithStoredPublicKeyStateful(42, bytes, bytes, MSG, CTX, bytes),
    () => pqhs.verifyWithStoredPublicKeyStateless(42, bytes, bytes, MSG, CTX, bytes),
    () => pqhs.openStatefulKey(42, bytes),
    () => pqhs.sign(42, bytes, MSG, CTX),
  ]) {
    await assert.rejects(call, TypeError);
  }
  assert.equal(typeof (await pqhs.profileName()), "string");

  // maxStatefulSignatures rejects non-numbers with TypeError and non-u32 integers with RangeError.
  for (const badType of ["4", true, null, undefined]) {
    await assert.rejects(() => pqhs.keygenStatefulFromSeed("ED-SH", bytes, badType), TypeError);
  }
  for (const badRange of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 32 + 1]) {
    await assert.rejects(() => pqhs.keygenStatefulFromSeed("ED-SH", bytes, badRange), RangeError);
  }

  // account / index reject non-u32 integers with RangeError.
  const root = await pqhs.bip39RootSeedFromMnemonic(LEGAL);
  for (const badRange of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 32 + 1]) {
    await assert.rejects(() => pqhs.pqSeed("SR-FN-512", root, badRange), RangeError);
    await assert.rejects(() => pqhs.ed25519Bip44Seed(root, 0, badRange), RangeError);
  }
});

test("journal boundKey() returning undefined fails closed and never calls bindKey()", async () => {
  let bindCalls = 0;
  const brokenJournal = {
    commit() {},
    nextLeaf() {
      return 0;
    },
    boundKey() {
      return undefined;
    },
    bindKey() {
      bindCalls += 1;
    },
  };
  const { publicKey, secretKey } = await pqhs.keygenStatefulFromSeed("ED-SH", seed(0x64), 4);
  const id = await pqhs.keyIdentity("ED-SH", publicKey);
  await assert.rejects(
    () => pqhs.adoptKey(brokenJournal, id),
    /boundKey\(\) must return a 32-byte Uint8Array or null/,
  );
  assert.equal(bindCalls, 0, "bindKey must not run when boundKey returns undefined");
  await assert.rejects(
    () => pqhs.signStateful("ED-SH", secretKey, brokenJournal, MSG, CTX),
    /boundKey\(\) must return a 32-byte Uint8Array or null/,
  );
});
