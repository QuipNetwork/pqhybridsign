// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Checks that a failing random source reaches the caller as an ordinary
// rejection that names the entropy failure, and that the module still
// works afterwards.
//
// The hedged paths read their seed through a call that can report an
// error. A read that cannot report one panics instead, the instance traps,
// and the wrapper raises a PqHybridSignPanic. A caller cannot tell that
// apart from a real crash, and it costs a module reload.
//
// The wasm build reaches entropy through the `getrandom` crate. When
// `globalThis.crypto` exists, which is every supported Node.js version,
// `getrandom` calls its `getRandomValues`, so that is the function this
// test replaces. If a later build reads another source, the hedged calls
// below succeed and the test fails.

import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const pqhs = require(join(here, "..", "dist", "index.node.cjs"));

const MSG = new TextEncoder().encode("the message the entropy test signs");
const CTX = new TextEncoder().encode("npm-entropy-test");
const INPUT = new TextEncoder().encode("npm-entropy-test/vrf-input");

// The thrown Error has no code and no class of its own, so this text is the
// only thing a caller can match. The API docs state the same text.
const ENTROPY_FAILURE_MESSAGE = "the entropy source failed; nothing spent, safe to retry";

// One call per hedged read in the library. ed25519 reads no entropy, so
// under an ED suite the failing read belongs to the post-quantum component.
const HEDGED_CALLS = [
  ["ED-ML-44", "sign", (key) => pqhs.sign("ED-ML-44", key, MSG, CTX)],
  ["ED-FN-512", "sign", (key) => pqhs.sign("ED-FN-512", key, MSG, CTX)],
  ["SR-ML-44", "sign", (key) => pqhs.sign("SR-ML-44", key, MSG, CTX)],
  ["SR-ML-44", "vrfProve", (key) => pqhs.vrfProve("SR-ML-44", key, INPUT)],
];

test("a failing random source rejects a hedged call and leaves the module usable", async () => {
  const keys = {};
  for (const [suite] of HEDGED_CALLS) {
    keys[suite] = await pqhs.keygenFromSeed(suite, new Uint8Array(32).fill(37));
  }

  const cryptoPrototype = Object.getPrototypeOf(globalThis.crypto);
  const original = Object.getOwnPropertyDescriptor(cryptoPrototype, "getRandomValues");
  assert.ok(original, "getRandomValues is not where this test expects it");
  Object.defineProperty(cryptoPrototype, "getRandomValues", {
    configurable: true,
    value() {
      throw new Error("the test random source is unavailable");
    },
  });
  try {
    for (const [suite, name, call] of HEDGED_CALLS) {
      const label = `${suite} ${name}`;
      await assert.rejects(
        () => call(keys[suite].secretKey),
        (err) => {
          assert.ok(!(err instanceof pqhs.PqHybridSignPanic), `${label} trapped the module`);
          assert.ok(!(err instanceof WebAssembly.RuntimeError), `${label} threw a raw trap`);
          assert.ok(err instanceof Error, `${label} did not throw an Error`);
          assert.equal(err.message, ENTROPY_FAILURE_MESSAGE, label);
          return true;
        },
      );
    }
  } finally {
    Object.defineProperty(cryptoPrototype, "getRandomValues", original);
  }

  const { secretKey, publicKey } = keys["SR-ML-44"];
  const sig = await pqhs.sign("SR-ML-44", secretKey, MSG, CTX);
  assert.equal(await pqhs.verify("SR-ML-44", publicKey, MSG, CTX, sig), true);
});
