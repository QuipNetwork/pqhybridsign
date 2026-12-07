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

for (const [i, suite] of STATELESS_SUITES.entries()) {
  test(`${suite}: v2 interoperability vector`, async () => {
    const directory = "../../../pqhybridsign/tests/vectors";
    const filename = `h${i + 1}.json`;
    const vector = require(`${directory}/v2/${filename}`);
    const legacy = Buffer.from(require(`${directory}/${filename}`).signature_hex, "hex");
    assert.equal(vector.suite, suite);
    assert.equal(vector.signature_version, "v2");
    const msg = Buffer.from(vector.msg_hex, "hex");
    const ctx = Buffer.from(vector.ctx_hex, "hex");
    const nonce = Buffer.from(vector.nonce_hex, "hex");
    const expected = Buffer.from(vector.signature_hex, "hex");
    const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, Buffer.from(vector.root_seed_hex, "hex"));
    assert.equal(Buffer.from(publicKey).toString("hex"), vector.public_key_hex);
    const signed = await pqhs.signDeterministicVersioned("v2", suite, secretKey, msg, ctx, nonce);
    assert.deepEqual(Buffer.from(signed), expected);
    assert.equal(await pqhs.verifyVersioned("v2", suite, publicKey, msg, ctx, expected), true);
    assert.equal(await pqhs.verifyVersioned("v1", suite, publicKey, msg, ctx, legacy), true);
    assert.equal(await pqhs.verifyVersioned("v1", suite, publicKey, msg, ctx, expected), false);
    assert.equal(await pqhs.verifyVersioned("v2", suite, publicKey, msg, ctx, legacy), false);
  });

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

test("versioned lattice signatures require the matching verifier", async () => {
  for (const suite of STATELESS_SUITES) {
    const { secretKey, publicKey } = await pqhs.keygenFromSeed(suite, seed(5));
    const legacy = await pqhs.signDeterministic(suite, secretKey, MSG, CTX, NONCE);
    assert.equal(await pqhs.verifyVersioned("v2", suite, publicKey, MSG, CTX, legacy), false);
    const sig = await pqhs.signVersioned("v2", suite, secretKey, MSG, CTX);
    const det = await pqhs.signDeterministicVersioned("v2", suite, secretKey, MSG, CTX, NONCE);
    for (const signed of [sig, det]) {
      assert.equal(await pqhs.verifyVersioned("v2", suite, publicKey, MSG, CTX, signed), true);
      assert.equal(await pqhs.verify(suite, publicKey, MSG, CTX, signed), false);
    }
  }
});

test("v2 stateful calls share leaf and budget state across blobs and handles", async () => {
  const suite = "ED-SH";
  const { publicKey, secretKey } = await pqhs.keygenStatefulFromSeed(suite, seed(0), 4);
  const journal = new MemoryLeafJournal();
  const budget = new MemoryStatelessBudget();
  await pqhs.adoptKey(journal, await pqhs.keyIdentity(suite, publicKey));
  const { signature, nextSecretKey } =
    await pqhs.signStatefulVersioned("v2", suite, secretKey, journal, MSG, CTX);
  assert.equal(await pqhs.verifyVersioned("v2", suite, publicKey, MSG, CTX, signature), true);
  assert.equal(await pqhs.verify(suite, publicKey, MSG, CTX, signature), false);
  const sig = await pqhs.signStatelessVersioned("v2", suite, nextSecretKey, budget, MSG, CTX);
  assert.equal(await pqhs.verifyStatelessVersioned("v2", suite, publicKey, MSG, CTX, sig), true);
  assert.equal(await pqhs.verifyStatefulVersioned("v2", suite, publicKey, MSG, CTX, sig), false);
  // The stored commitment fixture uses this same seed and leaf limit.
  const fixture = require("../../tests/node/verify_with_stored_public_key.fixture.json");
  const stored = Buffer.from(fixture.stored, "hex");
  const bundle = Buffer.from(fixture.bundle, "hex");
  for (const [verify, accepted, rejected] of [
    [pqhs.verifyWithStoredPublicKeyStatefulVersioned, signature, sig],
    [pqhs.verifyWithStoredPublicKeyStatelessVersioned, sig, signature],
  ]) {
    assert.equal(await verify("v2", suite, stored, bundle, MSG, CTX, accepted), true);
    assert.equal(await verify("v2", suite, stored, bundle, MSG, CTX, rejected), false);
  }
  const key = await pqhs.openStatefulKey(suite, nextSecretKey);
  try {
    await assert.rejects(() => key.signStatefulVersioned("v3", journal, MSG, CTX), /version/);
    assert.equal(journal.nextLeaf(), 1);
    const next = await key.signStatefulVersioned("v2", journal, MSG2, CTX);
    assert.equal(await pqhs.verifyStatefulVersioned("v2", suite, publicKey, MSG2, CTX, next), true);
    const fewTime = await key.signStatelessVersioned("v2", budget, MSG2, CTX);
    assert.equal(await pqhs.verifyStatelessVersioned("v2", suite, publicKey, MSG2, CTX, fewTime), true);
    assert.equal(journal.nextLeaf(), 2);
  } finally {
    key.free();
  }
});
