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
import { readFile } from "node:fs/promises";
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
    const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, Buffer.from(vector.master_seed_hex, "hex"));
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

  test(`${suite}: verify resolves false for a tampered message`, async () => {
    const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(i + 1));
    const sig = await pqhs.sign(suite, secretKey, MSG, CTX);
    const tampered = new TextEncoder().encode("a different message entirely");
    assert.equal(await pqhs.verify(suite, publicKey, tampered, CTX, sig), false);
  });

  test(`${suite}: signDeterministic with a fixed nonce is repeatable`, async () => {
    const { secretKey } = await pqhs.keygenFromSeed(suite, seed(i + 1));
    const sigA = await pqhs.signDeterministic(suite, secretKey, MSG, CTX, NONCE);
    const sigB = await pqhs.signDeterministic(suite, secretKey, MSG, CTX, NONCE);
    assert.deepEqual(sigA, sigB);
  });
}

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
  get counts() {
    return [...this.#counts.values()];
  }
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

// The standard all-zero-entropy BIP39 test vector.
const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const VRF_INPUT = new TextEncoder().encode("epoch-7/slot-42/randomness");
const VRF_CTX = new TextEncoder().encode("leadership-score");

async function checkVrfVersions(suite, publicKey, legacy, bound) {
  const args = [suite, publicKey, VRF_INPUT];
  assert.equal(await pqhs.vrfVerify(...args, legacy), true);
  assert.equal(await pqhs.vrfVerifyVersioned("v1", ...args, legacy), true);
  assert.equal(await pqhs.vrfVerifyVersioned("v2", ...args, bound), true);
  assert.equal(await pqhs.vrfVerify(...args, bound), false);
  assert.equal(await pqhs.vrfVerifyVersioned("v1", ...args, bound), false);
  assert.equal(await pqhs.vrfVerifyVersioned("v2", ...args, legacy), false);

  const legacyOutput = await pqhs.vrfMakeBytes(...args, legacy, VRF_CTX);
  assert.deepEqual(await pqhs.vrfMakeBytesVersioned("v1", ...args, legacy, VRF_CTX), legacyOutput);
  const boundOutput = await pqhs.vrfMakeBytesVersioned("v2", ...args, bound, VRF_CTX);
  assert.equal(boundOutput.length, 32);
  assert.notDeepEqual(boundOutput, legacyOutput);
  await assert.rejects(pqhs.vrfMakeBytes(...args, bound, VRF_CTX), /did not verify/);
  await assert.rejects(pqhs.vrfMakeBytesVersioned("v2", ...args, legacy, VRF_CTX), /did not verify/);
  return boundOutput;
}

test("the standard BIP39 test vector produces a stable master seed", async () => {
  const seed = await pqhs.masterSeedFromMnemonic(PHRASE);
  assert.equal(seed.length, 32);
  assert.notDeepEqual(seed, new Uint8Array(32));

  const again = await pqhs.masterSeedFromMnemonic(PHRASE);
  assert.deepEqual(seed, again);
});

test("an invalid recovery phrase is refused", async () => {
  await assert.rejects(() => pqhs.masterSeedFromMnemonic("not a mnemonic at all"));
});

test("a password changes the master seed", async () => {
  const without = await pqhs.masterSeedFromMnemonic(PHRASE);
  const withPw = await pqhs.masterSeedFromMnemonic(PHRASE, "pw");
  assert.notDeepEqual(without, withPw);
});

// QUIP HD (design v2 §2): the core crate's KATs (crates/pqhybridsign/src/
// quip_hd.rs, cross-checked by scripts/quip-hd-leaf-crosscheck.py).
const LEGAL = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const hex = (bytes) => Buffer.from(bytes).toString("hex");

test("hybridLeaf reaches the core KATs and feeds keygenFromSeed", async () => {
  const kats = [
    ["ED-ML-44", "f5f4703d2e6926a78e1ee7fd916fcbd17f2b1652b5bfbac71f917a1fad5c869f"],
    ["ED-FN-512", "ffca289f66e2473a3353d7f726f2bc45ec1d488570f78737361bae455b69a92c"],
    ["SR-ML-44", "e76268538ea1d8aa6553daa3c559ea8e25102b5e7a228d1e6635f1af145bbcda"],
    ["SR-FN-512", "6e1129fa46fceba24607c5b056e9a327d91b1390783c40786d86d405b0ed4dce"],
  ];
  for (const [suite, want] of kats) {
    const leaf = await pqhs.hybridLeaf(suite, LEGAL);
    assert.equal(hex(leaf), want, suite);
    assert.deepEqual(await pqhs.hybridLeaf(suite, LEGAL, "", 0, 0), leaf);
    const pair = await pqhs.keygenFromSeed(suite, leaf);
    assert.ok(pair.publicKey.length > 0);
  }
  assert.equal(
    hex(await pqhs.hybridLeaf("SR-FN-512", LEGAL, null, 1)),
    "27e3e9e7815d8071d6d92e3c2df0411ad664923d04527d0958a41f8abc1059ce",
  );
  assert.equal(
    hex(await pqhs.hybridLeaf("SR-FN-512", LEGAL, null, 0, 7)),
    "9a50171dc4a2349ee7fa3aa2efb139f7e7236b8f4572461b957359f92cad77f4",
  );
  assert.deepEqual(
    await pqhs.hybridLeaf("SR-FN-512", LEGAL, "caf\u00e9"),
    await pqhs.hybridLeaf("SR-FN-512", LEGAL, "cafe\u0301"),
  );
});

test("hybridLeaf refuses stateful suites, bad levels and bad phrases", async () => {
  await assert.rejects(() => pqhs.hybridLeaf("ED-SH", LEGAL), /does not accept this suite/);
  await assert.rejects(() => pqhs.hybridLeaf("SR-SH", LEGAL), /does not accept this suite/);
  await assert.rejects(() => pqhs.hybridLeaf("XX-YY", LEGAL), /unknown suite/);
  for (const bad of [-1, 2 ** 31, 2 ** 32 + 1, 1.5, Number.NaN]) {
    await assert.rejects(() => pqhs.hybridLeaf("SR-FN-512", LEGAL, null, bad), /account/);
    await assert.rejects(() => pqhs.hybridLeaf("SR-FN-512", LEGAL, null, 0, bad), /index/);
  }
  await assert.rejects(() => pqhs.hybridLeaf("SR-FN-512", "legal winner"));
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

  test(`${suite}: a tampered VRF proof does not verify`, async () => {
    const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(i + 1));
    const proof = await pqhs.vrfProve(suite, secretKey, VRF_INPUT);
    proof[0] ^= 0x01;
    assert.equal(await pqhs.vrfVerify(suite, publicKey, VRF_INPUT, proof), false);
  });

  test(`${suite}: vrfProveDeterministic repeats byte-for-byte and verifies`, async () => {
    const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(i + 1));
    const proofA = await pqhs.vrfProveDeterministic(suite, secretKey, VRF_INPUT);
    const proofB = await pqhs.vrfProveDeterministic(suite, secretKey, VRF_INPUT);
    assert.deepEqual(proofA, proofB);
    assert.equal(await pqhs.vrfVerify(suite, publicKey, VRF_INPUT, proofA), true);
  });

  test(`${suite}: v2 VRF proving paths agree on the output`, async () => {
    const { secretKey, publicKey } = await pqhs.keygenFromSeed(suite, seed(i + 1));
    const args = [suite, secretKey, VRF_INPUT];
    const legacy = await pqhs.vrfProveDeterministic(...args);
    assert.deepEqual(await pqhs.vrfProveDeterministicVersioned("v1", ...args), legacy);
    const bound = await pqhs.vrfProveDeterministicVersioned("v2", ...args);
    assert.deepEqual(await pqhs.vrfProveDeterministicVersioned("v2", ...args), bound);
    const output = await checkVrfVersions(suite, publicKey, legacy, bound);
    const hedged = await pqhs.vrfProveVersioned("v2", ...args);
    assert.deepEqual(await pqhs.vrfMakeBytesVersioned("v2", suite, publicKey, VRF_INPUT, hedged, VRF_CTX), output);
  });
}

test("VRF operations reject an unknown version", async () => {
  const suite = "ED-ML-44";
  const bytes = new Uint8Array(0);
  for (const [fn, args] of [
    [pqhs.vrfProveVersioned, [suite, bytes, VRF_INPUT]],
    [pqhs.vrfProveDeterministicVersioned, [suite, bytes, VRF_INPUT]],
    [pqhs.vrfVerifyVersioned, [suite, bytes, VRF_INPUT, bytes]],
    [pqhs.vrfMakeBytesVersioned, [suite, bytes, VRF_INPUT, bytes, VRF_CTX]],
  ]) {
    await assert.rejects(fn("v3", ...args), /version must be v1 or v2/);
  }
});

async function loadWebApi() {
  const { initSync } = await import("../web/pqhybridsign_wasm.js");
  initSync({ module: await readFile(new URL("../web/pqhybridsign_wasm_bg.wasm", import.meta.url)) });
  return import("../dist/index.web.mjs");
}

async function checkVrfVector(api, suite, vector) {
  const seed = Buffer.from(vector.master_seed_hex, "hex");
  const pk = Buffer.from(vector.public_key_hex, "hex");
  const input = Buffer.from(vector.input_hex, "hex");
  const context = Buffer.from(vector.output_context_hex, "hex");
  const proof = Buffer.from(vector.proof_hex, "hex");
  const output = Buffer.from(vector.output_hex, "hex");

  assert.equal(vector.suite, suite);
  assert.equal(vector.vrf_version, "v2");
  assert.equal(await api.vrfVerifyVersioned("v2", suite, pk, input, proof), true);
  const derived = await api.vrfMakeBytesVersioned("v2", suite, pk, input, proof, context);
  assert.deepEqual(Buffer.from(derived), output);
  assert.equal(await api.vrfVerifyVersioned("v1", suite, pk, input, proof), false);
  await assert.rejects(api.vrfMakeBytesVersioned("v1", suite, pk, input, proof, context), /did not verify/);

  if (STATELESS_SUITES.includes(suite)) {
    const { secretKey, publicKey } = await api.keygenFromSeed(suite, seed);
    assert.deepEqual(Buffer.from(publicKey), pk);
    const generated = await api.vrfProveDeterministicVersioned("v2", suite, secretKey, input);
    assert.deepEqual(Buffer.from(generated), proof);
    return;
  }

  assert.equal(vector.profile_name, await api.profileName());
  const { key, publicKey } = await api.deriveVrfStatelessKey(suite, seed);
  try {
    assert.deepEqual(Buffer.from(publicKey), pk);
    const budget = new MemoryStatelessBudget();
    const fresh = await key.proveVersioned("v2", budget, input);
    assert.deepEqual(budget.counts, [1]);
    assert.equal(await api.vrfVerifyVersioned("v2", suite, pk, input, fresh), true);
    const freshOutput = await api.vrfMakeBytesVersioned("v2", suite, pk, input, fresh, context);
    assert.deepEqual(Buffer.from(freshOutput), output);
  } finally {
    key.free();
  }
}

for (const entry of ["node", "web"]) {
  test(`${entry} v2 VRF interoperability vectors`, async (t) => {
    const api = entry === "node" ? pqhs : await loadWebApi();
    const directory = "../../../pqhybridsign/tests/vectors/vrf/v2";
    const profile = await api.profileName();
    for (const [index, suite] of [...STATELESS_SUITES, ...STATEFUL_SUITES].entries()) {
      const subdir = STATEFUL_SUITES.includes(suite) ? profile : "";
      const path = join(directory, subdir, `h${index + 1}.json`);
      await t.test(suite, () => checkVrfVector(api, suite, require(path)));
    }
  });
}

test("the web entry point exchanges v2 VRF proofs and outputs with Node", async () => {
  const web = await loadWebApi();
  const suite = "ED-ML-44";
  const { publicKey, secretKey } = await pqhs.keygenFromSeed(suite, seed(42));
  const args = ["v2", suite, secretKey, VRF_INPUT];
  const proof = await pqhs.vrfProveDeterministicVersioned(...args);
  assert.deepEqual(await web.vrfProveDeterministicVersioned(...args), proof);
  assert.equal(await web.vrfVerifyVersioned("v2", suite, publicKey, VRF_INPUT, proof), true);
  const hedged = await web.vrfProveVersioned(...args);
  assert.deepEqual(
    await pqhs.vrfMakeBytesVersioned("v2", suite, publicKey, VRF_INPUT, hedged, VRF_CTX),
    await web.vrfMakeBytesVersioned("v2", suite, publicKey, VRF_INPUT, proof, VRF_CTX),
  );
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

test("vrfProve refuses ED-SH and SR-SH and names deriveVrfStatelessKey", async () => {
  // The placeholder key is 32 bytes, not a valid ED-SH/SR-SH secret key -- but the
  // suite gate runs before the key length is ever inspected, exactly as the
  // sibling sign() test above documents, so the placeholder is safe here.
  for (const suite of STATEFUL_SUITES) {
    await assert.rejects(
      () => pqhs.vrfProve(suite, new Uint8Array(32), VRF_INPUT),
      /deriveVrfStatelessKey/,
    );
  }
});

test("vrfProveDeterministic refuses ED-SH and SR-SH and names deriveVrfStatelessKey", async () => {
  for (const suite of STATEFUL_SUITES) {
    await assert.rejects(
      () => pqhs.vrfProveDeterministic(suite, new Uint8Array(32), VRF_INPUT),
      /deriveVrfStatelessKey/,
    );
  }
});

for (const suite of STATELESS_SUITES) {
  test(`${suite}: deriveVrfStatelessKey rejects a stateless suite`, async () => {
    await assert.rejects(() => pqhs.deriveVrfStatelessKey(suite, seed(0x13)));
  });
}

for (const suite of STATEFUL_SUITES) {
  test(`${suite}: both VRF versions spend the same dedicated key's budget`, async () => {
    const { key, publicKey } = await pqhs.deriveVrfStatelessKey(suite, seed(0x13));
    try {
      const budget = new MemoryStatelessBudget();
      const legacy = await key.prove(budget, VRF_INPUT);
      assert.deepEqual(budget.counts, [1]);
      await assert.rejects(key.proveVersioned("v3", budget, VRF_INPUT), /version must be v1 or v2/);
      assert.deepEqual(budget.counts, [1]);
      const bound = await key.proveVersioned("v2", budget, VRF_INPUT);
      assert.deepEqual(budget.counts, [2]);
      await checkVrfVersions(suite, publicKey, legacy, bound);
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
    for (const invalid of ["exception", undefined, "invalid count", -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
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
      await assert.rejects(() => handle.signStateless(budget, MSG, CTX), error);
      await assert.rejects(() => vrfKey.prove(budget, VRF_INPUT), error);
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
