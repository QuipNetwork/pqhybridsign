/* SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Links against the built pqhybridsign-cffi archive, exercises the happy
 * path under ED-ML-44 (stateless) and ED-SH (stateful), and then walks the error
 * cases a C integrator is most likely to hit by accident: a short or
 * oversized output buffer, the wrong entry point for a suite, a null
 * out-parameter, an exhausted leaf budget, a journal that refuses to
 * commit, a journal that does not belong to the key it was handed, a
 * journal with a null callback, an aliased sk/sk_out pair, and
 * malformed verify input.
 *
 * The error cases matter more than the happy path here. Every one of them
 * is a defect this file failed to catch at least once, and each asserts the
 * same property: a call that reports an error must have changed nothing --
 * no leaf spent, no key advanced, no signature half-written -- so that the
 * error code is safe to act on. Exits nonzero on any failure. See
 * tests/c/run.sh for how this is built and run.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqhybridsign.h"

static int fail(const char *what, int rc) {
    fprintf(stderr, "FAIL: %s (rc=%d: %s)\n", what, rc, pqhs_error_message(rc));
    return 1;
}

/* Asserts `rc == expected` and names the case on mismatch. */
static int expect_rc(const char *what, int rc, int expected) {
    if (rc == expected) return 0;
    fprintf(stderr, "FAIL: %s: expected rc=%d (%s), got rc=%d (%s)\n", what, expected,
            pqhs_error_message(expected), rc, pqhs_error_message(rc));
    return 1;
}

static int expect_true(const char *what, int condition) {
    if (condition) return 0;
    fprintf(stderr, "FAIL: %s\n", what);
    return 1;
}

/* Whether every byte of `buf` is zero: the state of a signature or proof
 * buffer after any nonzero return. */
static int all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) return 0;
    }
    return 1;
}

struct byte_span {
    const uint8_t *data;
    size_t len;
};

struct lattice_vector {
    uint8_t suite;
    struct byte_span root_seed, msg, ctx, nonce, public_key, signature;
};

/* `profile` names the SHRINCS profile the vector was made under. */
struct vrf_vector {
    uint8_t suite;
    const char *profile;
    struct byte_span root_seed, public_key, input, proof, output_context, output;
};

#include "vectors.inc"

static int check_lattice_vector(const struct lattice_vector *v) {
    size_t sk_len, pk_len, sig_capacity;
    if (pqhs_secret_key_len(v->suite, &sk_len) != PQHS_OK ||
        pqhs_public_key_len(v->suite, &pk_len) != PQHS_OK ||
        pqhs_signature_len(v->suite, &sig_capacity) != PQHS_OK) {
        return expect_true("vector key and signature sizes", 0);
    }
    uint8_t *sk = malloc(sk_len), *pk = malloc(pk_len), *sig = malloc(sig_capacity);
    int failures = 0;
    if (!sk || !pk || !sig) {
        failures = expect_true("vector allocation", 0);
        goto done;
    }
    int rc = pqhs_keygen_from_seed(v->suite, v->root_seed.data, v->root_seed.len,
                                   sk, sk_len, pk, pk_len);
    if ((failures = expect_rc("vector keygen", rc, PQHS_OK))) goto done;
    failures += expect_true("vector public key bytes", pk_len == v->public_key.len &&
                            memcmp(pk, v->public_key.data, pk_len) == 0);

    size_t written = 0;
    rc = pqhs_sign_deterministic(v->suite, sk, sk_len, v->msg.data, v->msg.len,
                                 v->ctx.data, v->ctx.len, v->nonce.data, v->nonce.len,
                                 sig, sig_capacity, &written);
    failures += expect_rc("vector sign", rc, PQHS_OK);
    failures += expect_true("vector signature bytes", rc == PQHS_OK && written <= sig_capacity &&
                            written == v->signature.len &&
                            memcmp(sig, v->signature.data, written) == 0);
    bool valid = false;
    rc = pqhs_verify(v->suite, v->public_key.data, v->public_key.len, v->msg.data, v->msg.len,
                     v->ctx.data, v->ctx.len, v->signature.data, v->signature.len, &valid);
    failures += expect_rc("vector verify", rc, PQHS_OK);
    failures += expect_true("vector signature verified", valid);
done:
    free(sk);
    free(pk);
    free(sig);
    if (failures) fprintf(stderr, "FAIL: H%u golden vector\n", (unsigned)v->suite);
    return failures;
}

/* ------------------------------------------------------------------ */
/* ED-ML-44: stateless sign and verify                                       */
/* ------------------------------------------------------------------ */

static int check_ed_ml44(void) {
    size_t sk_len, pk_len, sig_max_len;
    if (pqhs_secret_key_len(1, &sk_len) != PQHS_OK) return fail("ed_ml44 secret_key_len", 1);
    if (pqhs_public_key_len(1, &pk_len) != PQHS_OK) return fail("ed_ml44 public_key_len", 1);
    if (pqhs_signature_len(1, &sig_max_len) != PQHS_OK) return fail("ed_ml44 signature_len", 1);

    int failures = 0;
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *pk = calloc(1, pk_len);
    uint8_t *sig = calloc(1, sig_max_len);
    if (!sk || !pk || !sig) {
        fprintf(stderr, "FAIL: ed_ml44 allocation\n");
        failures = 1;
        goto done;
    }

    uint8_t seed[32];
    memset(seed, 0x42, sizeof(seed));

    int rc = pqhs_keygen_from_seed(1, seed, sizeof(seed), sk, sk_len, pk, pk_len);
    if (rc != PQHS_OK) {
        failures = fail("ed_ml44 keygen_from_seed", rc);
        goto done;
    }

    const uint8_t msg[] = "the message the C test signs";
    const uint8_t ctx[] = "c-abi-test";
    size_t sig_len = 0;
    rc = pqhs_sign_deterministic(1, sk, sk_len, msg, sizeof(msg), ctx, sizeof(ctx),
                                  (const uint8_t *)"nonce", 5, sig, sig_max_len, &sig_len);
    if (rc != PQHS_OK) {
        failures = fail("ed_ml44 sign_deterministic", rc);
        goto done;
    }

    bool valid = false;
    rc = pqhs_verify(1, pk, pk_len, msg, sizeof(msg), ctx, sizeof(ctx), sig, sig_len, &valid);
    failures += expect_rc("ed_ml44 verify call", rc, PQHS_OK);
    failures += expect_true("ed_ml44 signature verified", valid);

    /* A tampered message must fail to verify, not error. */
    const uint8_t other[] = "a different message";
    bool still_valid = true;
    rc = pqhs_verify(1, pk, pk_len, other, sizeof(other), ctx, sizeof(ctx), sig, sig_len,
                      &still_valid);
    failures += expect_rc("ed_ml44 verify (tampered) call", rc, PQHS_OK);
    failures += expect_true("ed_ml44 tampered message rejected", !still_valid);

done:
    free(sk);
    free(pk);
    free(sig);
    return failures;
}

/* ------------------------------------------------------------------ */
/* An in-memory leaf journal                                           */
/* ------------------------------------------------------------------ */

/* Fine for a smoke test, never appropriate for real key material, since it
 * does not survive a crash. The callbacks return `int` because that is what
 * the header declares; `int32_t` is the same type on every platform this
 * builds for today, but the C standard does not promise it. */
static uint32_t g_committed_leaf = 0;
static int g_have_committed = 0;
static int g_commit_calls = 0;
/* The durable binding, alongside the counter: which key this journal is the
 * leaf record for. `g_have_bound == 0` is a journal that has never been
 * bound to any key. */
static uint8_t g_bound_key[PQHS_KEY_IDENTITY_LEN];
static int g_have_bound = 0;

static void journal_reset(void) {
    g_committed_leaf = 0;
    g_have_committed = 0;
    g_commit_calls = 0;
    memset(g_bound_key, 0, sizeof(g_bound_key));
    g_have_bound = 0;
}

static int journal_commit(void *ctx, uint32_t leaf) {
    (void)ctx;
    g_commit_calls += 1;
    g_committed_leaf = leaf;
    g_have_committed = 1;
    return 0;
}

static uint32_t journal_next_leaf(void *ctx) {
    (void)ctx;
    return g_have_committed ? g_committed_leaf + 1 : 0;
}

static int journal_bound_key(void *ctx, uint8_t *out, size_t out_len) {
    (void)ctx;
    if (!g_have_bound) return 1;
    if (out == NULL || out_len != PQHS_KEY_IDENTITY_LEN) return 1;
    memcpy(out, g_bound_key, out_len);
    return 0;
}

static int journal_bind_key(void *ctx, const uint8_t *key, size_t key_len) {
    (void)ctx;
    if (key == NULL || key_len != PQHS_KEY_IDENTITY_LEN) return 1;
    memcpy(g_bound_key, key, key_len);
    g_have_bound = 1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* An in-memory stateless budget store                                 */
/* ------------------------------------------------------------------ */

/* The stateless counterpart of the journal above, and just as unfit for real
 * key material: it does not survive a crash, and a store that forgets lets
 * the few-time bound of specification section 21 be exceeded silently after
 * a restart. One entry is enough here -- these tests use one key at a time.
 *
 * `budget_consumed` writes zero for untracked material and returns nonzero
 * for a read failure. */
static uint8_t g_budget_key[PQHS_BUDGET_KEY_LEN];
static uint64_t g_budget_count = 0;
static int g_have_budget_entry = 0;
/* When set, `budget_record` reports that nothing was stored. */
static int g_budget_record_fails = 0;
/* 1: `budget_consumed` reports a read failure. 2: it reports success
 * without writing the count, which must not read as a fresh key. */
static int g_budget_read_fails = 0;

static void budget_reset(void) {
    memset(g_budget_key, 0, sizeof(g_budget_key));
    g_budget_count = 0;
    g_have_budget_entry = 0;
    g_budget_record_fails = 0;
    g_budget_read_fails = 0;
}

static int budget_consumed(void *ctx, const uint8_t *key, size_t key_len,
                           uint64_t *out_consumed) {
    (void)ctx;
    if (key == NULL || key_len != PQHS_BUDGET_KEY_LEN || out_consumed == NULL) return 1;
    if (g_budget_read_fails == 1) return 1;
    if (g_budget_read_fails == 2) return 0;
    if (!g_have_budget_entry || memcmp(key, g_budget_key, key_len) != 0) {
        *out_consumed = 0;
        return 0;
    }
    *out_consumed = g_budget_count;
    return 0;
}

static int budget_record(void *ctx, const uint8_t *key, size_t key_len, uint64_t count) {
    (void)ctx;
    if (key == NULL || key_len != PQHS_BUDGET_KEY_LEN) return 1;
    if (g_budget_record_fails) return 1;
    memcpy(g_budget_key, key, key_len);
    g_budget_count = count;
    g_have_budget_entry = 1;
    return 0;
}

static PqhsStatelessBudget make_budget(void) {
    PqhsStatelessBudget budget = {
        .ctx = NULL,
        .consumed = budget_consumed,
        .record = budget_record,
    };
    return budget;
}

/* Reset the journal and bind it to the key `pk` names, as an integrator does
 * once when a key's durable store is created. Returns the number of
 * failures. */
static int journal_provision(uint8_t suite, const uint8_t *pk, size_t pk_len) {
    PqhsLeafJournal journal = {
        .ctx = NULL,
        .commit = journal_commit,
        .next_leaf = journal_next_leaf,
        .bound_key = journal_bound_key,
        .bind_key = journal_bind_key,
    };
    uint8_t identity[PQHS_KEY_IDENTITY_LEN];
    int failures = 0;
    journal_reset();
    failures += expect_rc("key_identity", pqhs_key_identity(suite, pk, pk_len, identity,
                                                            sizeof(identity)),
                          PQHS_OK);
    failures += expect_rc("adopt_key", pqhs_adopt_key(&journal, identity, sizeof(identity)),
                          PQHS_OK);
    return failures;
}

/* Reports failure without recording anything, as the contract requires. */
static int journal_refuse_commit(void *ctx, uint32_t leaf) {
    (void)ctx;
    (void)leaf;
    g_commit_calls += 1;
    return 1;
}

/* ------------------------------------------------------------------ */
/* ED-SH: stateful sign and verify                                        */
/* ------------------------------------------------------------------ */

static int check_ed_sh(void) {
    size_t sk_len, pk_len, sig_max_len;
    if (pqhs_secret_key_len(5, &sk_len) != PQHS_OK) return fail("ed_sh secret_key_len", 1);
    if (pqhs_public_key_len(5, &pk_len) != PQHS_OK) return fail("ed_sh public_key_len", 1);
    if (pqhs_signature_len(5, &sig_max_len) != PQHS_OK) return fail("ed_sh signature_len", 1);

    int failures = 0;
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *pk = calloc(1, pk_len);
    uint8_t *sk_out = calloc(1, sk_len);
    uint8_t *sig = calloc(1, sig_max_len);
    if (!sk || !pk || !sk_out || !sig) {
        fprintf(stderr, "FAIL: ed_sh allocation\n");
        failures = 1;
        goto done;
    }

    uint8_t seed[32];
    memset(seed, 0x99, sizeof(seed));

    int rc = pqhs_keygen_stateful_from_seed(5, seed, sizeof(seed), 4, sk, sk_len, pk, pk_len);
    if (rc != PQHS_OK) {
        failures = fail("ed_sh keygen_stateful_from_seed", rc);
        goto done;
    }
    failures += journal_provision(5, pk, pk_len);

    PqhsLeafJournal journal = {
        .ctx = NULL,
        .commit = journal_commit,
        .next_leaf = journal_next_leaf,
        .bound_key = journal_bound_key,
        .bind_key = journal_bind_key,
    };

    const uint8_t msg[] = "a stateful message";
    size_t sig_len = 0;
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, &sig_len);
    if (rc != PQHS_OK) {
        failures = fail("ed_sh sign_stateful", rc);
        goto done;
    }
    failures += expect_true("ed_sh exported key advanced past the spent leaf",
                            memcmp(sk, sk_out, sk_len) != 0);

    bool valid = false;
    rc = pqhs_verify(5, pk, pk_len, msg, sizeof(msg), NULL, 0, sig, sig_len, &valid);
    failures += expect_rc("ed_sh verify call", rc, PQHS_OK);
    failures += expect_true("ed_sh stateful signature verified", valid);

    /* pqhs_stored_public_key_len and pqhs_verify_with_stored_public_key_stateful,
     * against the same key and signature check_ed_sh already built: `pk` is
     * `ClassicalPK || PqVerifyKey` (see pqhs_public_key_len); the stored
     * form is `ClassicalPK || commitment`, where the 32-byte commitment
     * sits at a fixed offset (68) inside the bundle that follows the
     * classical prefix -- the SHRINCS `statefulPublicKey(68) ||
     * commitment(32) || pkSeed || hypertreeRoot` layout, the same one
     * pqhybridsign-abi's own stateful_suites tests use. */
    size_t stored_len = 0;
    rc = pqhs_stored_public_key_len(5, &stored_len);
    if (rc != PQHS_OK) {
        failures += fail("ed_sh stored_public_key_len", rc);
        goto done;
    }
    size_t classical_len = stored_len - 32;
    size_t bundle_len = pk_len - classical_len;
    uint8_t *stored = calloc(1, stored_len);
    if (!stored) {
        fprintf(stderr, "FAIL: ed_sh stored allocation\n");
        failures = 1;
        goto done;
    }
    memcpy(stored, pk, classical_len);
    memcpy(stored + classical_len, pk + classical_len + 68, 32);
    const uint8_t *bundle = pk + classical_len;

    bool stored_valid = false;
    rc = pqhs_verify_with_stored_public_key_stateful(5, stored, stored_len, bundle, bundle_len, msg,
                                                      sizeof(msg), NULL, 0, sig, sig_len,
                                                      &stored_valid);
    failures += expect_rc("ed_sh verify_with_stored_public_key_stateful call", rc, PQHS_OK);
    failures += expect_true("ed_sh stateful signature verified against its stored form",
                            stored_valid);

    bool stored_valid_wrong_path = true;
    rc = pqhs_verify_with_stored_public_key_stateless(5, stored, stored_len, bundle, bundle_len,
                                                       msg, sizeof(msg), NULL, 0, sig, sig_len,
                                                       &stored_valid_wrong_path);
    failures += expect_rc("ed_sh verify_with_stored_public_key_stateless call", rc, PQHS_OK);
    failures += expect_true("the stateless entry point refuses a stateful-path signature",
                            !stored_valid_wrong_path);
    free(stored);

done:
    free(sk);
    free(pk);
    free(sk_out);
    free(sig);
    return failures;
}

/* ------------------------------------------------------------------ */
/* ED-SH: opaque handle -- open once, sign twice, export, reopen          */
/* ------------------------------------------------------------------ */

static int check_ed_sh_handle(void) {
    size_t sk_len, pk_len, sig_max_len;
    if (pqhs_secret_key_len(5, &sk_len) != PQHS_OK) return fail("ed_sh handle secret_key_len", 1);
    if (pqhs_public_key_len(5, &pk_len) != PQHS_OK) return fail("ed_sh handle public_key_len", 1);
    if (pqhs_signature_len(5, &sig_max_len) != PQHS_OK) return fail("ed_sh handle signature_len", 1);

    int failures = 0;
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *pk = calloc(1, pk_len);
    uint8_t *exported = calloc(1, sk_len);
    uint8_t *sig = calloc(1, sig_max_len);
    if (!sk || !pk || !exported || !sig) {
        fprintf(stderr, "FAIL: ed_sh handle allocation\n");
        failures = 1;
        goto done;
    }

    uint8_t seed[32];
    memset(seed, 0xaa, sizeof(seed));

    int rc = pqhs_keygen_stateful_from_seed(5, seed, sizeof(seed), 4, sk, sk_len, pk, pk_len);
    if (rc != PQHS_OK) {
        failures = fail("ed_sh handle keygen_stateful_from_seed", rc);
        goto done;
    }
    failures += journal_provision(5, pk, pk_len);

    PqhsLeafJournal journal = {
        .ctx = NULL,
        .commit = journal_commit,
        .next_leaf = journal_next_leaf,
        .bound_key = journal_bound_key,
        .bind_key = journal_bind_key,
    };

    PqhsStatefulKey *key = NULL;
    rc = pqhs_stateful_key_open(5, sk, sk_len, &key);
    if (rc != PQHS_OK) {
        failures = fail("ed_sh handle open", rc);
        goto done;
    }
    failures += expect_true("ed_sh handle open returned a pointer", key != NULL);

    uint8_t identity[PQHS_KEY_IDENTITY_LEN];
    rc = pqhs_stateful_key_identity(key, identity, sizeof(identity));
    failures += expect_rc("ed_sh handle identity", rc, PQHS_OK);

    const uint8_t ctx[] = "ctx";
    const uint8_t first[] = "first";
    size_t sig_len = 0;
    rc = pqhs_stateful_key_sign(key, &journal, first, sizeof(first), ctx, sizeof(ctx), sig,
                                 sig_max_len, &sig_len);
    if (rc != PQHS_OK) {
        failures = fail("ed_sh handle sign first", rc);
        pqhs_stateful_key_free(key);
        goto done;
    }
    bool valid = false;
    rc = pqhs_verify(5, pk, pk_len, first, sizeof(first), ctx, sizeof(ctx), sig, sig_len, &valid);
    failures += expect_rc("ed_sh handle verify first call", rc, PQHS_OK);
    failures += expect_true("ed_sh handle first signature verified", valid);

    const uint8_t second[] = "second";
    sig_len = 0;
    rc = pqhs_stateful_key_sign(key, &journal, second, sizeof(second), ctx, sizeof(ctx), sig,
                                 sig_max_len, &sig_len);
    if (rc != PQHS_OK) {
        failures = fail("ed_sh handle sign second", rc);
        pqhs_stateful_key_free(key);
        goto done;
    }
    valid = false;
    rc = pqhs_verify(5, pk, pk_len, second, sizeof(second), ctx, sizeof(ctx), sig, sig_len, &valid);
    failures += expect_rc("ed_sh handle verify second call", rc, PQHS_OK);
    failures += expect_true("ed_sh handle second signature verified", valid);

    size_t export_written = 0;
    rc = pqhs_stateful_key_export(key, exported, sk_len, &export_written);
    failures += expect_rc("ed_sh handle export", rc, PQHS_OK);
    failures += expect_true("ed_sh handle export wrote the secret-key length",
                            export_written == sk_len);
    failures += expect_true("ed_sh handle export advanced past the spent leaves",
                            memcmp(sk, exported, sk_len) != 0);
    pqhs_stateful_key_free(key);

    PqhsStatefulKey *reopened = NULL;
    rc = pqhs_stateful_key_open(5, exported, export_written, &reopened);
    if (rc != PQHS_OK) {
        failures = fail("ed_sh handle reopen", rc);
        goto done;
    }

    const uint8_t third[] = "third";
    sig_len = 0;
    rc = pqhs_stateful_key_sign(reopened, &journal, third, sizeof(third), ctx, sizeof(ctx), sig,
                                 sig_max_len, &sig_len);
    if (rc != PQHS_OK) {
        failures = fail("ed_sh handle sign after reopen", rc);
        pqhs_stateful_key_free(reopened);
        goto done;
    }
    valid = false;
    rc = pqhs_verify(5, pk, pk_len, third, sizeof(third), ctx, sizeof(ctx), sig, sig_len, &valid);
    failures += expect_rc("ed_sh handle verify third call", rc, PQHS_OK);
    failures += expect_true("ed_sh handle signature after reopen verified", valid);

    /* Output buffers overlapping PqhsStatefulKey, PqhsLeafJournal, or
     * PqhsStatelessBudget must return PQHS_ERR_ALIASED_BUFFERS without
     * mutating the handle or vtable. */
    rc = pqhs_stateful_key_identity(reopened, (uint8_t *)reopened, PQHS_KEY_IDENTITY_LEN);
    failures += expect_rc("stateful_key_identity aliased with handle", rc,
                          PQHS_ERR_ALIASED_BUFFERS);
    rc = pqhs_stateful_key_sign(reopened, &journal, third, sizeof(third), ctx, sizeof(ctx),
                                (uint8_t *)&journal, sizeof(journal), &sig_len);
    failures += expect_rc("stateful_key_sign aliased with journal", rc,
                          PQHS_ERR_ALIASED_BUFFERS);
    PqhsStatelessBudget handle_budget = make_budget();
    rc = pqhs_stateful_key_sign_stateless(reopened, &handle_budget, third, sizeof(third), ctx,
                                          sizeof(ctx), (uint8_t *)&handle_budget,
                                          sizeof(handle_budget), &sig_len);
    failures += expect_rc("stateful_key_sign_stateless aliased with budget", rc,
                          PQHS_ERR_ALIASED_BUFFERS);

    pqhs_stateful_key_free(reopened);

    /* A null handle is a documented no-op. */
    pqhs_stateful_key_free(NULL);

done:
    free(sk);
    free(pk);
    free(exported);
    free(sig);
    return failures;
}

/* ------------------------------------------------------------------ */
/* Error cases on the stateless entry points                           */
/* ------------------------------------------------------------------ */

static int check_stateless_error_cases(void) {
    size_t sk_len, pk_len, sig_max_len;
    if (pqhs_secret_key_len(1, &sk_len) != PQHS_OK) return fail("ed_ml44 secret_key_len", 1);
    if (pqhs_public_key_len(1, &pk_len) != PQHS_OK) return fail("ed_ml44 public_key_len", 1);
    if (pqhs_signature_len(1, &sig_max_len) != PQHS_OK) return fail("ed_ml44 signature_len", 1);

    int failures = 0;
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *pk = calloc(1, pk_len);
    uint8_t *sig = calloc(1, sig_max_len);
    if (!sk || !pk || !sig) {
        fprintf(stderr, "FAIL: stateless error-case allocation\n");
        failures = 1;
        goto done;
    }

    uint8_t seed[32];
    memset(seed, 0x11, sizeof(seed));
    int rc = pqhs_keygen_from_seed(1, seed, sizeof(seed), sk, sk_len, pk, pk_len);
    if (rc != PQHS_OK) {
        failures = fail("stateless error-case keygen", rc);
        goto done;
    }

    const uint8_t msg[] = "m";
    size_t sig_len = 0;

    /* A keygen output buffer of the wrong length, short and long. Both are
     * exact-length parameters, so an oversized buffer is as wrong as a
     * short one -- a caller who sizes from a different suite gets told. */
    rc = pqhs_keygen_from_seed(1, seed, sizeof(seed), sk, sk_len - 1, pk, pk_len);
    failures += expect_rc("short sk_out rejected", rc, PQHS_ERR_BAD_LENGTH);
    rc = pqhs_keygen_from_seed(1, seed, sizeof(seed), sk, sk_len, pk, pk_len - 1);
    failures += expect_rc("short pk_out rejected", rc, PQHS_ERR_BAD_LENGTH);

    /* The oversized case needs a buffer that really is that long, since the
     * length is what the library is told to write through. */
    uint8_t *sk_long = calloc(1, sk_len + 1);
    if (!sk_long) {
        fprintf(stderr, "FAIL: oversized-buffer allocation\n");
        failures += 1;
        goto done;
    }
    rc = pqhs_keygen_from_seed(1, seed, sizeof(seed), sk_long, sk_len + 1, pk, pk_len);
    failures += expect_rc("oversized sk_out rejected", rc, PQHS_ERR_BAD_LENGTH);
    free(sk_long);

    /* A short signature buffer. */
    rc = pqhs_sign(1, sk, sk_len, msg, sizeof(msg), NULL, 0, sig, 1, &sig_len);
    failures += expect_true("short sig_out rejected", rc != PQHS_OK);

    /* A null sig_written, on a call that would otherwise succeed. Because this
     * fails before pointer/aliasing validation succeeds, sig_out is left
     * untouched so an aliased input buffer cannot be overwritten. */
    memset(sig, 0xa5, sig_max_len);
    rc = pqhs_sign(1, sk, sk_len, msg, sizeof(msg), NULL, 0, sig, sig_max_len, NULL);
    failures += expect_rc("null sig_written rejected", rc, PQHS_ERR_NULL_POINTER);
    failures += expect_true("null sig_written left sig_out untouched", sig[0] == 0xa5);

    rc = pqhs_sign_deterministic(1, sk, sk_len, msg, sizeof(msg), NULL, 0, NULL, 0, sig,
                                  sig_max_len, NULL);
    failures += expect_rc("null sig_written rejected (deterministic)", rc, PQHS_ERR_NULL_POINTER);

    /* The wrong entry point for the suite, in both directions. Post-aliasing
     * errors zero sig_out. */
    memset(sig, 0xa5, sig_max_len);
    rc = pqhs_sign(5, sk, sk_len, msg, sizeof(msg), NULL, 0, sig, sig_max_len, &sig_len);
    failures += expect_rc("pqhs_sign rejects ED-SH", rc, PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE);
    failures += expect_true("wrong suite after aliasing left sig_out zeroed",
                            all_zero(sig, sig_max_len));
    rc = pqhs_keygen_from_seed(5, seed, sizeof(seed), sk, sk_len, pk, pk_len);
    failures += expect_rc("pqhs_keygen_from_seed rejects ED-SH", rc,
                          PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE);
    rc = pqhs_keygen_stateful_from_seed(1, seed, sizeof(seed), 4, sk, sk_len, pk, pk_len);
    failures += expect_rc("pqhs_keygen_stateful_from_seed rejects ED-ML-44", rc,
                          PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE);

    /* An unknown suite code fails before aliasing validation and leaves
     * sig_out untouched. */
    memset(sig, 0xa5, sig_max_len);
    rc = pqhs_sign(99, sk, sk_len, msg, sizeof(msg), NULL, 0, sig, sig_max_len, &sig_len);
    failures += expect_rc("unknown suite rejected", rc, PQHS_ERR_INVALID_SUITE);
    failures += expect_true("unknown suite left sig_out untouched", sig[0] == 0xa5);

    /* Aliased sig_out == sk must be rejected without modifying sk, including
     * when a pre-overlap error (invalid suite or NULL sig_written) triggers
     * first. */
    uint8_t *sk_copy = malloc(sk_len);
    if (!sk_copy) {
        fprintf(stderr, "FAIL: aliased sign allocation\n");
        failures += 1;
        goto done;
    }
    memcpy(sk_copy, sk, sk_len);
    rc = pqhs_sign(1, sk, sk_len, msg, sizeof(msg), NULL, 0, sk, sk_len, &sig_len);
    failures += expect_rc("aliased sig_out/sk rejected", rc, PQHS_ERR_ALIASED_BUFFERS);
    failures += expect_true("aliased sig_out/sk left sk untouched",
                            memcmp(sk, sk_copy, sk_len) == 0);
    rc = pqhs_sign(99, sk, sk_len, msg, sizeof(msg), NULL, 0, sk, sk_len, &sig_len);
    failures += expect_rc("invalid suite with aliased sig_out/sk rejected", rc,
                          PQHS_ERR_INVALID_SUITE);
    failures += expect_true("invalid suite with aliased sig_out/sk left sk untouched",
                            memcmp(sk, sk_copy, sk_len) == 0);
    rc = pqhs_sign(1, sk, sk_len, msg, sizeof(msg), NULL, 0, sk, sk_len, NULL);
    failures += expect_rc("null sig_written with aliased sig_out/sk rejected", rc,
                          PQHS_ERR_NULL_POINTER);
    failures += expect_true("null sig_written with aliased sig_out/sk left sk untouched",
                            memcmp(sk, sk_copy, sk_len) == 0);
    free(sk_copy);

    /* valid_out aliasing pk, msg, or sig must return PQHS_ERR_ALIASED_BUFFERS
     * without mutating the input byte. */
    uint8_t v_pk[32], v_msg[8], v_sig[16];
    memset(v_pk, 0x42, sizeof(v_pk));
    memset(v_msg, 0x55, sizeof(v_msg));
    memset(v_sig, 0x77, sizeof(v_sig));
    rc = pqhs_verify(1, v_pk, sizeof(v_pk), v_msg, sizeof(v_msg), NULL, 0, v_sig, sizeof(v_sig),
                     (bool *)v_pk);
    failures += expect_rc("verify valid_out aliased with pk rejected", rc,
                          PQHS_ERR_ALIASED_BUFFERS);
    failures += expect_true("verify valid_out aliased with pk left pk intact", v_pk[0] == 0x42);
    rc = pqhs_verify(1, v_pk, sizeof(v_pk), v_msg, sizeof(v_msg), NULL, 0, v_sig, sizeof(v_sig),
                     (bool *)v_msg);
    failures += expect_rc("verify valid_out aliased with msg rejected", rc,
                          PQHS_ERR_ALIASED_BUFFERS);
    failures += expect_true("verify valid_out aliased with msg left msg intact", v_msg[0] == 0x55);
    rc = pqhs_verify(1, v_pk, sizeof(v_pk), v_msg, sizeof(v_msg), NULL, 0, v_sig, sizeof(v_sig),
                     (bool *)v_sig);
    failures += expect_rc("verify valid_out aliased with sig rejected", rc,
                          PQHS_ERR_ALIASED_BUFFERS);
    failures += expect_true("verify valid_out aliased with sig left sig intact", v_sig[0] == 0x77);

    /* Two NULL pointers with nonzero lengths must return NULL_POINTER (100),
     * never ALIASED_BUFFERS (102). */
    rc = pqhs_keygen_from_seed(1, NULL, sizeof(seed), NULL, sk_len, pk, pk_len);
    failures += expect_rc("two NULL buffers in keygen return NULL_POINTER", rc,
                          PQHS_ERR_NULL_POINTER);

    /* Aliased pk_out == root in pqhs_vrf_key_derive. */
    size_t ed_sh_pk_len = 0;
    if (pqhs_public_key_len(5, &ed_sh_pk_len) == PQHS_OK) {
        uint8_t *vrf_buf = calloc(1, ed_sh_pk_len);
        PqhsVrfKey *vrf_key = NULL;
        if (!vrf_buf) {
            fprintf(stderr, "FAIL: vrf aliasing allocation\n");
            failures += 1;
            goto done;
        }
        rc = pqhs_vrf_key_derive(5, vrf_buf, PQHS_ROOT_SEED_LEN, vrf_buf, ed_sh_pk_len, &vrf_key);
        failures += expect_rc("aliased pk_out/root in vrf_key_derive rejected", rc,
                              PQHS_ERR_ALIASED_BUFFERS);
        failures += expect_true("aliased vrf_key_derive left handle NULL", vrf_key == NULL);
        rc = pqhs_vrf_key_derive(5, NULL, PQHS_ROOT_SEED_LEN, NULL, ed_sh_pk_len, &vrf_key);
        failures += expect_rc("two NULL buffers in vrf_key_derive return NULL_POINTER", rc,
                              PQHS_ERR_NULL_POINTER);
        free(vrf_buf);
    } else {
        failures += expect_true("ed_sh public_key_len for vrf aliasing check", 0);
    }

done:
    free(sk);
    free(pk);
    free(sig);
    return failures;
}

/* ------------------------------------------------------------------ */
/* Error cases on the stateful entry points                            */
/* ------------------------------------------------------------------ */

static int check_stateful_error_cases(void) {
    size_t sk_len, pk_len, sig_max_len;
    if (pqhs_secret_key_len(5, &sk_len) != PQHS_OK) return fail("ed_sh secret_key_len", 1);
    if (pqhs_public_key_len(5, &pk_len) != PQHS_OK) return fail("ed_sh public_key_len", 1);
    if (pqhs_signature_len(5, &sig_max_len) != PQHS_OK) return fail("ed_sh signature_len", 1);

    int failures = 0;
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *pk = calloc(1, pk_len);
    uint8_t *sk_out = calloc(1, sk_len);
    uint8_t *sig = calloc(1, sig_max_len);
    if (!sk || !pk || !sk_out || !sig) {
        fprintf(stderr, "FAIL: stateful error-case allocation\n");
        failures = 1;
        goto done;
    }

    uint8_t seed[32];
    memset(seed, 0x5a, sizeof(seed));

    /* A budget of one leaf, so the budget can be exhausted cheaply. */
    int rc = pqhs_keygen_stateful_from_seed(5, seed, sizeof(seed), 1, sk, sk_len, pk, pk_len);
    if (rc != PQHS_OK) {
        failures = fail("stateful error-case keygen", rc);
        goto done;
    }
    failures += journal_provision(5, pk, pk_len);
    budget_reset();
    PqhsStatelessBudget budget = make_budget();

    PqhsLeafJournal journal = {
        .ctx = NULL,
        .commit = journal_commit,
        .next_leaf = journal_next_leaf,
        .bound_key = journal_bound_key,
        .bind_key = journal_bind_key,
    };
    const uint8_t msg[] = "m";
    size_t sig_len = 0;

    /* --- A wrong-length sk_out must not spend a leaf. ---
     *
     * This is the case that used to brick the key: the length was checked
     * after the signer had committed a leaf, so the journal advanced and
     * the caller never got the advanced key back. */
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out,
                             sk_len - 1, sig, sig_max_len, &sig_len);
    failures += expect_rc("short sk_out rejected", rc, PQHS_ERR_BAD_LENGTH);
    failures += expect_true("short sk_out spent no leaf", g_commit_calls == 0);

    /* The oversized case needs a buffer that really is that long: the
     * length is what the library is told to write through, so handing it a
     * length past the end of the allocation would be the test's own bug. */
    uint8_t *sk_out_long = calloc(1, sk_len + 1);
    if (!sk_out_long) {
        fprintf(stderr, "FAIL: oversized-buffer allocation\n");
        failures += 1;
        goto done;
    }
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out_long,
                             sk_len + 1, sig, sig_max_len, &sig_len);
    failures += expect_rc("oversized sk_out rejected", rc, PQHS_ERR_BAD_LENGTH);
    failures += expect_true("oversized sk_out spent no leaf", g_commit_calls == 0);
    free(sk_out_long);

    rc = pqhs_sign_stateful(5, sk, sk_len - 1, &journal, msg, sizeof(msg), NULL, 0, sk_out,
                             sk_len, sig, sig_max_len, &sig_len);
    failures += expect_rc("short sk rejected", rc, PQHS_ERR_BAD_LENGTH);
    failures += expect_true("short sk spent no leaf", g_commit_calls == 0);

    /* --- A null sig_written must not spend a leaf. --- */
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, NULL);
    failures += expect_rc("null sig_written rejected", rc, PQHS_ERR_NULL_POINTER);
    failures += expect_true("null sig_written spent no leaf", g_commit_calls == 0);

    /* --- An aliased sk/sk_out pair must be refused, not silently work. ---
     *
     * Passing one buffer as both is the most natural way to write an
     * in-place key update in C, and it is undefined behaviour. */
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk, sk_len, sig,
                             sig_max_len, &sig_len);
    failures += expect_rc("aliased sk/sk_out rejected", rc, PQHS_ERR_ALIASED_BUFFERS);
    failures += expect_true("aliased sk/sk_out spent no leaf", g_commit_calls == 0);

    /* Partial overlap is the same defect and the likelier accident. */
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk + sk_len / 2,
                             sk_len / 2, sig, sig_max_len, &sig_len);
    failures += expect_true("partially aliased sk/sk_out rejected", rc != PQHS_OK);
    failures += expect_true("partially aliased sk/sk_out spent no leaf", g_commit_calls == 0);

    /* Overlapping sk_out and sig_out must also be rejected before any leaf is
     * spent or either mutable slice is created. */
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sig, sk_len, sig,
                             sig_max_len, &sig_len);
    failures += expect_rc("aliased sk_out/sig_out rejected", rc, PQHS_ERR_ALIASED_BUFFERS);
    failures += expect_true("aliased sk_out/sig_out spent no leaf", g_commit_calls == 0);

    /* --- The wrong entry point for the suite. --- */
    rc = pqhs_sign_stateful(1, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, &sig_len);
    failures += expect_rc("pqhs_sign_stateful rejects ED-ML-44", rc,
                          PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE);
    rc = pqhs_sign_stateless(1, sk, sk_len, &budget, msg, sizeof(msg), NULL, 0, sig, sig_max_len,
                              &sig_len);
    failures += expect_rc("pqhs_sign_stateless rejects ED-ML-44", rc,
                          PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE);

    /* --- A null journal, and a journal with a null callback. --- */
    rc = pqhs_sign_stateful(5, sk, sk_len, NULL, msg, sizeof(msg), NULL, 0, sk_out, sk_len, sig,
                             sig_max_len, &sig_len);
    failures += expect_rc("null journal rejected", rc, PQHS_ERR_NULL_POINTER);

    PqhsLeafJournal no_commit = {.ctx = NULL,
                                 .commit = NULL,
                                 .next_leaf = journal_next_leaf,
                                 .bound_key = journal_bound_key,
                                 .bind_key = journal_bind_key};
    rc = pqhs_sign_stateful(5, sk, sk_len, &no_commit, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, &sig_len);
    failures += expect_rc("null commit callback rejected", rc, PQHS_ERR_NULL_POINTER);

    PqhsLeafJournal no_next = {.ctx = NULL,
                               .commit = journal_commit,
                               .next_leaf = NULL,
                               .bound_key = journal_bound_key,
                               .bind_key = journal_bind_key};

    PqhsLeafJournal no_bound_key = {.ctx = NULL,
                                    .commit = journal_commit,
                                    .next_leaf = journal_next_leaf,
                                    .bound_key = NULL,
                                    .bind_key = journal_bind_key};
    rc = pqhs_sign_stateful(5, sk, sk_len, &no_bound_key, msg, sizeof(msg), NULL, 0, sk_out,
                             sk_len, sig, sig_max_len, &sig_len);
    failures += expect_rc("null bound_key callback rejected", rc, PQHS_ERR_NULL_POINTER);

    PqhsLeafJournal no_bind_key = {.ctx = NULL,
                                   .commit = journal_commit,
                                   .next_leaf = journal_next_leaf,
                                   .bound_key = journal_bound_key,
                                   .bind_key = NULL};
    rc = pqhs_sign_stateful(5, sk, sk_len, &no_bind_key, msg, sizeof(msg), NULL, 0, sk_out,
                             sk_len, sig, sig_max_len, &sig_len);
    failures += expect_rc("null bind_key callback rejected", rc, PQHS_ERR_NULL_POINTER);
    rc = pqhs_sign_stateful(5, sk, sk_len, &no_next, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, &sig_len);
    failures += expect_rc("null next_leaf callback rejected", rc, PQHS_ERR_NULL_POINTER);
    failures += expect_true("no rejected call spent a leaf", g_commit_calls == 0);

    /* --- A journal that refuses to commit spends nothing. --- */
    PqhsLeafJournal refusing = {
        .ctx = NULL,
        .commit = journal_refuse_commit,
        .next_leaf = journal_next_leaf,
        .bound_key = journal_bound_key,
        .bind_key = journal_bind_key,
    };
    rc = pqhs_sign_stateful(5, sk, sk_len, &refusing, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, &sig_len);
    failures += expect_rc("refusing journal reports JOURNAL_FAILED", rc, PQHS_ERR_JOURNAL_FAILED);
    failures += expect_true("refusing journal recorded nothing", !g_have_committed);

    /* --- The key still signs, and then its budget is exhausted. ---
     *
     * Every call above reported an error; if any of them had quietly spent
     * the single leaf this key was given, this call would fail. */
    failures += journal_provision(5, pk, pk_len);
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, &sig_len);
    failures += expect_rc("the key still signs after every rejected call", rc, PQHS_OK);

    bool valid = false;
    rc = pqhs_verify(5, pk, pk_len, msg, sizeof(msg), NULL, 0, sig, sig_len, &valid);
    failures += expect_rc("verify call after the surviving signature", rc, PQHS_OK);
    failures += expect_true("the surviving signature verifies", valid);

    /* The budget was one leaf and it is now spent. Signing again with the
     * advanced key must say so, rather than reissuing the leaf. */
    uint8_t *sk_out2 = calloc(1, sk_len);
    if (!sk_out2) {
        fprintf(stderr, "FAIL: exhausted-budget allocation\n");
        failures += 1;
        goto done;
    }
    rc = pqhs_sign_stateful(5, sk_out, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out2,
                             sk_len, sig, sig_max_len, &sig_len);
    failures += expect_rc("an exhausted leaf budget is reported", rc, PQHS_ERR_LEAVES_EXHAUSTED);
    free(sk_out2);

    /* --- The stateless few-time path spends no leaf, but does spend
     * budget: it draws on its own bound, which is shared with rotation and
     * recovery. --- */
    failures += expect_true("stateless path starts with nothing on record",
                            g_have_budget_entry == 0);
    rc = pqhs_sign_stateless(5, sk, sk_len, &budget, msg, sizeof(msg), NULL, 0, sig, sig_max_len,
                              &sig_len);
    failures += expect_rc("stateless path signs", rc, PQHS_OK);
    failures += expect_true("stateless path charged one unit",
                            g_have_budget_entry && g_budget_count == 1);
    rc = pqhs_sign_stateless(5, sk, sk_len, &budget, msg, sizeof(msg), NULL, 0, sig, sig_max_len,
                              &sig_len);
    failures += expect_rc("stateless path repeats", rc, PQHS_OK);
    failures += expect_true("stateless path charged a second unit", g_budget_count == 2);

    /* A read the store cannot answer refuses the signature. Reading it as
     * "never tracked" would hand out a full budget again. */
    for (int mode = 1; mode <= 2; mode++) {
        g_budget_read_fails = mode;
        memset(sig, 0xa5, sig_max_len);
        sig_len = 0;
        rc = pqhs_sign_stateless(5, sk, sk_len, &budget, msg, sizeof(msg), NULL, 0, sig,
                                 sig_max_len, &sig_len);
        failures += expect_rc("a failed budget read refuses the signature", rc,
                              PQHS_ERR_BUDGET_STORE_FAILED);
        failures += expect_true("a failed budget read leaves sig_out zeroed",
                                sig_len == 0 && all_zero(sig, sig_max_len));
        failures += expect_true("a failed budget read keeps the count", g_budget_count == 2);
    }
    g_budget_read_fails = 0;

    /* A store that cannot make the spend durable must refuse the signature
     * and leave the count where it was: a signature released against a
     * spend a restart forgets is a signature the bound never saw. */
    g_budget_record_fails = 1;
    rc = pqhs_sign_stateless(5, sk, sk_len, &budget, msg, sizeof(msg), NULL, 0, sig, sig_max_len,
                              &sig_len);
    failures += expect_rc("a failed budget record refuses the signature", rc,
                          PQHS_ERR_BUDGET_STORE_FAILED);
    failures += expect_true("a failed budget record spends nothing", g_budget_count == 2);
    g_budget_record_fails = 0;

    /* A null budget, and a budget with a null callback: both are refused
     * before anything is read or charged, and neither is reported as a
     * storage fault, which would send an integrator to look at their disk
     * for a vtable they never filled in. */
    rc = pqhs_sign_stateless(5, sk, sk_len, NULL, msg, sizeof(msg), NULL, 0, sig, sig_max_len,
                              &sig_len);
    failures += expect_rc("null budget rejected", rc, PQHS_ERR_NULL_POINTER);
    PqhsStatelessBudget no_record = {
        .ctx = NULL, .consumed = budget_consumed, .record = NULL};
    rc = pqhs_sign_stateless(5, sk, sk_len, &no_record, msg, sizeof(msg), NULL, 0, sig,
                              sig_max_len, &sig_len);
    failures += expect_rc("budget with a null record callback rejected", rc,
                          PQHS_ERR_NULL_POINTER);
    PqhsStatelessBudget no_consumed = {.ctx = NULL, .consumed = NULL, .record = budget_record};
    rc = pqhs_sign_stateless(5, sk, sk_len, &no_consumed, msg, sizeof(msg), NULL, 0, sig,
                              sig_max_len, &sig_len);
    failures += expect_rc("budget with a null consumed callback rejected", rc,
                          PQHS_ERR_NULL_POINTER);
    failures += expect_true("a rejected vtable never reached the store",
                            g_budget_count == 2);
    rc = pqhs_sign_stateless(5, sk, sk_len, &budget, msg, sizeof(msg), NULL, 0, sig, 1, &sig_len);
    failures += expect_true("stateless path rejects a short sig_out", rc != PQHS_OK);
    rc = pqhs_sign_stateless(5, sk, sk_len, &budget, msg, sizeof(msg), NULL, 0, sig, sig_max_len, NULL);
    failures += expect_rc("stateless path rejects a null sig_written", rc,
                          PQHS_ERR_NULL_POINTER);

done:
    free(sk);
    free(pk);
    free(sk_out);
    free(sig);
    return failures;
}

/* ------------------------------------------------------------------ */
/* A journal must belong to the key it spends for                      */
/* ------------------------------------------------------------------ */

/* One key blob, two journals that have each recorded nothing. Both report
 * leaf 0, truthfully, so no counter check can separate a journal correctly
 * reopened for its own key from a brand-new one handed the same key by
 * mistake. Only the binding can, and signing under an unbound journal is
 * refused with PQHS_ERR_JOURNAL_KEY_MISMATCH before anything is spent.
 *
 * Every leaf index here is signer-side and zero-based, not the one-based
 * LeafCount a signature carries on the wire. */
static int check_journal_key_binding(void) {
    size_t sk_len, pk_len, sig_max_len;
    if (pqhs_secret_key_len(5, &sk_len) != PQHS_OK) return fail("binding secret_key_len", 1);
    if (pqhs_public_key_len(5, &pk_len) != PQHS_OK) return fail("binding public_key_len", 1);
    if (pqhs_signature_len(5, &sig_max_len) != PQHS_OK) return fail("binding signature_len", 1);

    int failures = 0;
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *pk = calloc(1, pk_len);
    uint8_t *other_pk = calloc(1, pk_len);
    uint8_t *other_sk = calloc(1, sk_len);
    uint8_t *sk_out = calloc(1, sk_len);
    uint8_t *sig = calloc(1, sig_max_len);
    if (!sk || !pk || !other_pk || !other_sk || !sk_out || !sig) {
        fprintf(stderr, "FAIL: binding allocation\n");
        failures = 1;
        goto done;
    }

    uint8_t seed[32];
    memset(seed, 0x71, sizeof(seed));
    int rc = pqhs_keygen_stateful_from_seed(5, seed, sizeof(seed), 4, sk, sk_len, pk, pk_len);
    if (rc != PQHS_OK) {
        failures = fail("binding keygen", rc);
        goto done;
    }
    failures += journal_provision(5, pk, pk_len);

    PqhsLeafJournal journal = {
        .ctx = NULL,
        .commit = journal_commit,
        .next_leaf = journal_next_leaf,
        .bound_key = journal_bound_key,
        .bind_key = journal_bind_key,
    };

    /* The key's own journal signs. */
    const uint8_t msg[] = "message one";
    size_t sig_len = 0;
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, &sig_len);
    failures += expect_rc("the key's own journal signs", rc, PQHS_OK);
    failures += expect_true("the first signature spent leaf 0",
                            g_have_committed && g_committed_leaf == 0);

    /* A second store: never committed anything, never bound to any key. Its
     * counter agrees with the key's, which is the whole difficulty. */
    journal_reset();
    failures += expect_true("the fresh journal reports leaf 0", journal_next_leaf(NULL) == 0);
    const uint8_t msg_two[] = "message two";
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg_two, sizeof(msg_two), NULL, 0, sk_out,
                             sk_len, sig, sig_max_len, &sig_len);
    failures += expect_rc("an unbound journal cannot spend this key's leaves", rc,
                          PQHS_ERR_JOURNAL_KEY_MISMATCH);
    failures += expect_true("the refusal spent nothing", g_commit_calls == 0);

    /* A journal bound to a different key is refused on the same terms. */
    memset(seed, 0x72, sizeof(seed));
    rc = pqhs_keygen_stateful_from_seed(5, seed, sizeof(seed), 4, other_sk, sk_len, other_pk,
                                        pk_len);
    failures += expect_rc("second keygen", rc, PQHS_OK);
    failures += journal_provision(5, other_pk, pk_len);
    rc = pqhs_sign_stateful(5, sk, sk_len, &journal, msg, sizeof(msg), NULL, 0, sk_out, sk_len,
                             sig, sig_max_len, &sig_len);
    failures += expect_rc("another key's journal is refused", rc,
                          PQHS_ERR_JOURNAL_KEY_MISMATCH);
    failures += expect_true("that refusal spent nothing too", g_commit_calls == 0);

    /* Adopting a second key over an existing binding is refused, and the
     * existing binding stands. */
    uint8_t identity[PQHS_KEY_IDENTITY_LEN];
    rc = pqhs_key_identity(5, pk, pk_len, identity, sizeof(identity));
    failures += expect_rc("key_identity for the first key", rc, PQHS_OK);
    rc = pqhs_adopt_key(&journal, identity, sizeof(identity));
    failures += expect_rc("a journal belongs to one key", rc, PQHS_ERR_JOURNAL_KEY_MISMATCH);

    /* The public key and the secret key blob name the same identity. */
    uint8_t from_sk[PQHS_KEY_IDENTITY_LEN];
    rc = pqhs_key_identity_from_secret_key(5, sk, sk_len, from_sk, sizeof(from_sk));
    failures += expect_rc("key_identity_from_secret_key", rc, PQHS_OK);
    failures += expect_true("public and secret name the same key",
                            memcmp(identity, from_sk, sizeof(identity)) == 0);

    /* And two keys do not share an identity. */
    uint8_t other_identity[PQHS_KEY_IDENTITY_LEN];
    rc = pqhs_key_identity(5, other_pk, pk_len, other_identity, sizeof(other_identity));
    failures += expect_rc("key_identity for the second key", rc, PQHS_OK);
    failures += expect_true("two keys have two identities",
                            memcmp(identity, other_identity, sizeof(identity)) != 0);

done:
    free(sk);
    free(pk);
    free(other_pk);
    free(other_sk);
    free(sk_out);
    free(sig);
    return failures;
}

/* ------------------------------------------------------------------ */
/* Malformed verify input                                              */
/* ------------------------------------------------------------------ */

/* Writes a public key for `suite` and a signature over `msg` that verifies
 * under it. A stateless suite signs deterministically. A stateful suite
 * signs on the stateful path, the only one pqhs_verify accepts for it.
 * Returns the number of failures. */
static int make_genuine_pair(uint8_t suite, const uint8_t *msg, size_t msg_len, uint8_t *pk,
                             size_t pk_len, uint8_t *sig, size_t sig_cap, size_t *sig_len) {
    size_t sk_len;
    if (pqhs_secret_key_len(suite, &sk_len) != PQHS_OK) return fail("secret_key_len", 1);
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *sk_out = calloc(1, sk_len);
    int failures = 0;
    if (!sk || !sk_out) {
        fprintf(stderr, "FAIL: genuine-pair allocation\n");
        failures = 1;
        goto done;
    }
    uint8_t seed[32];
    memset(seed, 0x77, sizeof(seed));

    int rc;
    if (suite <= 4) {
        rc = pqhs_keygen_from_seed(suite, seed, sizeof(seed), sk, sk_len, pk, pk_len);
        if (rc == PQHS_OK) {
            rc = pqhs_sign_deterministic(suite, sk, sk_len, msg, msg_len, NULL, 0, NULL, 0, sig,
                                          sig_cap, sig_len);
        }
    } else {
        rc = pqhs_keygen_stateful_from_seed(suite, seed, sizeof(seed), 4, sk, sk_len, pk, pk_len);
        if (rc == PQHS_OK) {
            failures += journal_provision(suite, pk, pk_len);
            PqhsLeafJournal journal = {
                .ctx = NULL,
                .commit = journal_commit,
                .next_leaf = journal_next_leaf,
                .bound_key = journal_bound_key,
                .bind_key = journal_bind_key,
            };
            rc = pqhs_sign_stateful(suite, sk, sk_len, &journal, msg, msg_len, NULL, 0, sk_out,
                                     sk_len, sig, sig_cap, sig_len);
        }
    }
    if (rc != PQHS_OK) failures += fail("genuine-pair setup", rc);

done:
    free(sk);
    free(sk_out);
    return failures;
}

/* pqhs_verify promises never to error and never to crash on a malformed pk
 * or sig: it reports `false` and PQHS_OK, so that a caller cannot learn
 * which component or encoding rejected from the error code. Each suite
 * starts from its own pair that verifies, and each case replaces exactly
 * one operand, so a verifier that ignores the signature fails the
 * signature rows. */
static int check_malformed_verify_input(void) {
    int failures = 0;

    /* Every buffer handed to pqhs_verify comes from an allocation of
     * `scratch_len` bytes, which covers the oversized case of the largest
     * key or signature of any suite -- a length past the end of the
     * allocation would be the test's own out-of-bounds read, not the
     * library's. */
    size_t scratch_len = 4096;
    for (uint8_t suite = 1; suite <= 6; suite++) {
        size_t n = 0;
        if (pqhs_public_key_len(suite, &n) == PQHS_OK && 2 * n > scratch_len) scratch_len = 2 * n;
        if (pqhs_signature_len(suite, &n) == PQHS_OK && 2 * n > scratch_len) scratch_len = 2 * n;
    }

    uint8_t *zeros = calloc(1, scratch_len);
    uint8_t *ones = calloc(1, scratch_len);
    uint8_t *pk = calloc(1, scratch_len);
    uint8_t *sig = calloc(1, scratch_len);
    uint8_t *work = calloc(1, scratch_len);
    if (!zeros || !ones || !pk || !sig || !work) {
        fprintf(stderr, "FAIL: malformed-verify allocation\n");
        failures = 1;
        goto done;
    }
    memset(ones, 0xff, scratch_len);

    const uint8_t msg[] = "m";
    for (uint8_t suite = 1; suite <= 6; suite++) {
        size_t pk_len, sig_max_len, sig_len = 0;
        if (pqhs_public_key_len(suite, &pk_len) != PQHS_OK ||
            pqhs_signature_len(suite, &sig_max_len) != PQHS_OK) {
            failures += fail("malformed-verify sizes", 1);
            continue;
        }
        memset(pk, 0, scratch_len);
        memset(sig, 0, scratch_len);
        int setup = make_genuine_pair(suite, msg, sizeof(msg), pk, pk_len, sig, sig_max_len,
                                      &sig_len);
        failures += setup;
        if (setup) continue;

        char what[128];
        bool valid = false;
        int rc = pqhs_verify(suite, pk, pk_len, msg, sizeof(msg), NULL, 0, sig, sig_len, &valid);
        snprintf(what, sizeof(what), "genuine pair (suite %u)", (unsigned)suite);
        failures += expect_rc(what, rc, PQHS_OK);
        failures += expect_true(what, valid);

        for (int operand = 0; operand <= 1; operand++) {
            const uint8_t *genuine = operand ? sig : pk;
            size_t actual = operand ? sig_len : pk_len;
            /* `work` holds the genuine operand followed by zeros, so the
             * length cases below change only the length the call sees. */
            memset(work, 0, scratch_len);
            memcpy(work, genuine, actual);

            struct {
                const char *name;
                const uint8_t *buf;
                size_t len;
            } cases[] = {
                {"empty", work, 0},
                {"one byte", work, 1},
                {"one byte short", work, actual - 1},
                {"one byte long", work, actual + 1},
                {"oversized", work, scratch_len},
                {"all 0x00", zeros, actual},
                {"all 0xff", ones, actual},
            };
            for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                valid = true;
                if (operand) {
                    rc = pqhs_verify(suite, pk, pk_len, msg, sizeof(msg), NULL, 0, cases[i].buf,
                                      cases[i].len, &valid);
                } else {
                    rc = pqhs_verify(suite, cases[i].buf, cases[i].len, msg, sizeof(msg), NULL, 0,
                                      sig, sig_len, &valid);
                }
                snprintf(what, sizeof(what), "malformed %s (suite %u, %s, len %zu)",
                         operand ? "sig" : "pk", (unsigned)suite, cases[i].name, cases[i].len);
                failures += expect_rc(what, rc, PQHS_OK);
                failures += expect_true(what, !valid);
            }
        }
    }

done:
    free(zeros);
    free(ones);
    free(pk);
    free(sig);
    free(work);
    return failures;
}

/* ------------------------------------------------------------------ */
/* Null pointers, fail-closed verify, and the profile string           */
/* ------------------------------------------------------------------ */

static int check_null_pointer_and_profile(void) {
    int failures = 0;

    /* A null pk paired with a nonzero length is a null-pointer error, never
     * a dereference -- and valid_out must still be written `false`, so that
     * a caller who ignores the return code fails closed. */
    bool valid = true;
    int rc = pqhs_verify(1, NULL, 64, (const uint8_t *)"m", 1, NULL, 0, (const uint8_t *)"s", 1,
                          &valid);
    failures += expect_rc("null pk rejected", rc, PQHS_ERR_NULL_POINTER);
    failures += expect_true("null pk left valid_out false", !valid);

    /* An unknown suite likewise. */
    valid = true;
    rc = pqhs_verify(99, (const uint8_t *)"p", 1, (const uint8_t *)"m", 1, NULL, 0,
                      (const uint8_t *)"s", 1, &valid);
    failures += expect_rc("unknown suite rejected by verify", rc, PQHS_ERR_INVALID_SUITE);
    failures += expect_true("unknown suite left valid_out false", !valid);

    /* A null valid_out is the one case that cannot fail closed. */
    rc = pqhs_verify(1, (const uint8_t *)"p", 1, (const uint8_t *)"m", 1, NULL, 0,
                      (const uint8_t *)"s", 1, NULL);
    failures += expect_rc("null valid_out rejected", rc, PQHS_ERR_NULL_POINTER);

    /* A null out-parameter on the size queries. */
    rc = pqhs_secret_key_len(1, NULL);
    failures += expect_rc("null size out-parameter rejected", rc, PQHS_ERR_NULL_POINTER);

    const char *profile = pqhs_profile_name();
    if (!profile || strncmp(profile, "shrincs-", 8) != 0) {
        fprintf(stderr, "FAIL: unexpected profile name: %s\n", profile ? profile : "(null)");
        failures += 1;
    }
    return failures;
}

/* ------------------------------------------------------------------ */
/* Root seed -> junction -> keypair -> VRF, end to end                */
/* ------------------------------------------------------------------ */

/* A hard junction derives a child of a fixed root seed, an SR-ML-44
 * keypair is generated from that child, and the VRF is evaluated, verified,
 * and turned into output bytes. SR-ML-44 rather than
 * ED-SH/SR-SH: this path needs no stateless budget store, so it exercises the
 * seed and VRF entry points without dragging in the budget vtable checked
 * elsewhere in this file. */
static int check_seed_and_vrf(void) {
    const uint8_t input[] = "epoch-7/slot-42/randomness";
    const uint8_t out_ctx[] = "leadership-score";

    int failures = 0;
    uint8_t *sk = NULL;
    uint8_t *pk = NULL;
    uint8_t *proof = NULL;

    uint8_t root[PQHS_ROOT_SEED_LEN];
    memset(root, 0x42, sizeof(root));
    int rc;

    uint8_t chain_code[PQHS_CHAIN_CODE_LEN];
    memset(chain_code, 0x24, sizeof(chain_code));
    uint8_t child[PQHS_ROOT_SEED_LEN];
    rc = pqhs_derive_hard_junction(root, sizeof(root), chain_code, sizeof(chain_code), child,
                                    sizeof(child));
    if (rc != PQHS_OK) return fail("derive_hard_junction", rc);
    failures += expect_true("the child seed differs from its parent",
                            memcmp(root, child, sizeof(root)) != 0);

    size_t sk_len, pk_len, proof_len;
    if (pqhs_secret_key_len(3, &sk_len) != PQHS_OK) return fail("sr_ml44 secret_key_len", 1);
    if (pqhs_public_key_len(3, &pk_len) != PQHS_OK) return fail("sr_ml44 public_key_len", 1);
    if (pqhs_vrf_proof_len(3, &proof_len) != PQHS_OK) return fail("sr_ml44 vrf_proof_len", 1);

    sk = calloc(1, sk_len);
    pk = calloc(1, pk_len);
    proof = calloc(1, proof_len);
    if (!sk || !pk || !proof) {
        fprintf(stderr, "FAIL: seed-and-vrf allocation\n");
        failures = 1;
        goto done;
    }

    rc = pqhs_keygen_from_seed(3, child, sizeof(child), sk, sk_len, pk, pk_len);
    if (rc != PQHS_OK) {
        failures = fail("sr_ml44 keygen_from_seed", rc);
        goto done;
    }

    size_t proof_written = 0;
    rc = pqhs_vrf_prove(3, sk, sk_len, input, sizeof(input), proof, proof_len, &proof_written);
    if (rc != PQHS_OK) {
        failures = fail("vrf_prove", rc);
        goto done;
    }

    bool valid = false;
    rc = pqhs_vrf_verify(3, pk, pk_len, input, sizeof(input), proof, proof_written, &valid);
    failures += expect_rc("vrf_verify call", rc, PQHS_OK);
    failures += expect_true("the VRF proof verified", valid);

    uint8_t out[PQHS_VRF_OUTPUT_LEN];
    rc = pqhs_vrf_make_bytes(3, pk, pk_len, input, sizeof(input), proof, proof_written, out_ctx,
                             sizeof(out_ctx), out, sizeof(out));
    failures += expect_rc("vrf_make_bytes call", rc, PQHS_OK);
    /* make_bytes verifies before it derives. A proof with its
     * last byte flipped still carries a decodable pre-output, so only a
     * check over the whole proof refuses it. */
    proof[proof_written - 1] ^= 0x01;
    rc = pqhs_vrf_make_bytes(3, pk, pk_len, input, sizeof(input), proof, proof_written, out_ctx,
                             sizeof(out_ctx), out, sizeof(out));
    failures += expect_rc("vrf_make_bytes refuses a tampered proof", rc, PQHS_ERR_INVALID_PROOF);

done:
    free(sk);
    free(pk);
    free(proof);
    return failures;
}

/* The ED-SH vector of one profile, from the root seed to the output. The
 * published proof verifies and gives the published output, the root seed
 * derives the published dedicated key, and a fresh proof is the published
 * proof byte for byte. ED-SH proving is reproducible although this API draws
 * the prover's randomness itself: the Ed25519 VRF derives its nonce from the
 * key and the input, and the SHRINCS stateless signature takes no randomness.
 * This function tampers with nothing. check_seed_and_vrf checks that
 * pqhs_vrf_make_bytes refuses a tampered proof, and the Rust tests of this
 * crate check that pqhs_vrf_verify clears *valid for one. */
static int check_vrf_vector(const struct vrf_vector *v) {
    uint8_t suite = v->suite;
    struct byte_span seed = v->root_seed, input = v->input, context = v->output_context;
    size_t pk_len, capacity, written = 0;
    if (pqhs_public_key_len(suite, &pk_len) != PQHS_OK ||
        pqhs_vrf_proof_len(suite, &capacity) != PQHS_OK) {
        return expect_true("vector VRF sizes", 0);
    }
    uint8_t *pk = malloc(pk_len), *proof = malloc(capacity);
    PqhsVrfKey *key = NULL;
    int rc, failures = 0;
    if (!pk || !proof) {
        failures = expect_true("vector VRF allocation", 0);
        goto done;
    }

    bool valid = false;
    rc = pqhs_vrf_verify(suite, v->public_key.data, v->public_key.len, input.data, input.len,
                         v->proof.data, v->proof.len, &valid);
    failures += expect_rc("vector VRF verify", rc, PQHS_OK);
    failures += expect_true("vector VRF proof verified", valid);
    uint8_t out[PQHS_VRF_OUTPUT_LEN] = {0};
    rc = pqhs_vrf_make_bytes(suite, v->public_key.data, v->public_key.len, input.data, input.len,
                             v->proof.data, v->proof.len, context.data, context.len,
                             out, sizeof(out));
    failures += expect_rc("vector VRF output", rc, PQHS_OK);
    failures += expect_true("vector VRF output bytes", v->output.len == sizeof(out) &&
                            memcmp(out, v->output.data, sizeof(out)) == 0);

    budget_reset();
    PqhsStatelessBudget budget = make_budget();
    rc = pqhs_vrf_key_derive(suite, seed.data, seed.len, pk, pk_len, &key);
    if (rc != PQHS_OK) {
        failures += expect_rc("vector VRF key derivation", rc, PQHS_OK);
        goto done;
    }
    failures += expect_true("vector VRF public key bytes", pk_len == v->public_key.len &&
                            memcmp(pk, v->public_key.data, pk_len) == 0);
    rc = pqhs_vrf_prove_stateless(key, &budget, input.data, input.len,
                                  proof, capacity, &written);
    /* `proof` holds `capacity` bytes. A longer reported length must stop the
     * check here, before anything reads `written` bytes from it. */
    if (rc != PQHS_OK || written > capacity) {
        failures += expect_rc("vector VRF stateless prove", rc, PQHS_OK);
        failures += expect_true("the proof fits its buffer", written <= capacity);
        goto done;
    }
    failures += expect_true("the proof spent one budget unit", g_budget_count == 1);
    failures += expect_true("a fresh ED-SH proof is the published proof",
                            written == v->proof.len &&
                            memcmp(proof, v->proof.data, written) == 0);
done:
    pqhs_vrf_key_free(key);
    free(proof);
    free(pk);
    if (failures) fprintf(stderr, "FAIL: %s VRF vector\n", v->profile);
    return failures;
}

/* Run the ED-SH vector of the profile this library was built with. The
 * Python and npm tests each carry one lattice vector, and the Rust tests
 * carry all of them. */
static int check_vrf_vectors(void) {
    const char *profile = pqhs_profile_name();
    size_t matched = 0;
    int failures = 0;
    for (size_t i = 0; i < sizeof(vrf_vectors) / sizeof(vrf_vectors[0]); ++i) {
        const struct vrf_vector *v = &vrf_vectors[i];
        if (!profile || strcmp(v->profile, profile) != 0) continue;
        failures += check_vrf_vector(v);
        ++matched;
    }
    return failures + expect_true("one VRF vector for the active profile", matched == 1);
}

/* Mnemonic seeds: each function reaches a core KAT, the component keygen
 * gives the polkadot.js sr25519 account LEGAL//0, and each refusal maps to
 * its own code. The core crate pins the derivations themselves. */
static int check_mnemonic_seeds(void) {
    const char *mnemonic =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    static const uint8_t want_pq_sr_fn512[PQHS_ROOT_SEED_LEN] = {
        0x74, 0x26, 0x31, 0xf4, 0xc9, 0xc3, 0x0d, 0xee, 0xaa, 0x96, 0x6c, 0x0e, 0x1a, 0x44, 0x9b, 0xe8,
        0xb9, 0xc2, 0x46, 0x6b, 0xd8, 0x7f, 0x3b, 0x55, 0xd8, 0x07, 0x6d, 0x71, 0x3e, 0x32, 0xd9, 0xe4,
    };
    static const uint8_t want_bip44_1_7[PQHS_ROOT_SEED_LEN] = {
        0x90, 0x69, 0x63, 0x25, 0x6a, 0x91, 0x39, 0x7f, 0x88, 0x46, 0xe3, 0x43, 0x7b, 0x39, 0xdb, 0x0d,
        0xa5, 0xa5, 0xc7, 0xf5, 0x47, 0x21, 0x44, 0xff, 0xfe, 0x09, 0x4b, 0x3f, 0xb9, 0x27, 0xaa, 0x5c,
    };
    static const uint8_t want_ed_polkadot_0[PQHS_ROOT_SEED_LEN] = {
        0x6b, 0xb6, 0xc8, 0x9c, 0x43, 0x24, 0x4b, 0x2f, 0x94, 0xe4, 0xb7, 0x70, 0xf8, 0xea, 0x1d, 0xf6,
        0x17, 0x40, 0x53, 0x29, 0x3c, 0xb6, 0x99, 0xb1, 0xf8, 0xe6, 0xef, 0x9a, 0xeb, 0xf8, 0x5a, 0x51,
    };
    static const uint8_t want_sr_account_0[32] = {
        0x26, 0x21, 0xd6, 0x1e, 0xb7, 0xdc, 0x57, 0x83, 0x66, 0xe2, 0x1f, 0x19, 0x7a, 0x34, 0x3b, 0x49,
        0xdf, 0xeb, 0x4c, 0x0a, 0xad, 0xe4, 0x40, 0xc0, 0x14, 0xf6, 0x7e, 0xad, 0x72, 0xce, 0x64, 0x2c,
    };
    int failures = 0;
    uint8_t root[PQHS_BIP39_ROOT_SEED_LEN];
    int rc = pqhs_bip39_root_seed_from_mnemonic(mnemonic, NULL, root, sizeof(root));
    if (rc != PQHS_OK) return fail("bip39_root_seed_from_mnemonic", rc);
    uint8_t again[PQHS_BIP39_ROOT_SEED_LEN];
    rc = pqhs_bip39_root_seed_from_mnemonic(mnemonic, "", again, sizeof(again));
    failures += expect_rc("root with an empty passphrase", rc, PQHS_OK);
    failures += expect_true("a null and an empty passphrase agree",
                            memcmp(root, again, sizeof(root)) == 0);

    uint8_t pq[PQHS_ROOT_SEED_LEN];
    rc = pqhs_pq_seed(4, root, sizeof(root), 0, 0, pq, sizeof(pq));
    if (rc != PQHS_OK) return fail("pq_seed SR-FN-512", rc);
    failures += expect_true("the SR-FN-512 PQ seed matches the core KAT",
                            memcmp(pq, want_pq_sr_fn512, sizeof(pq)) == 0);

    uint8_t bip44[PQHS_ROOT_SEED_LEN];
    rc = pqhs_ed25519_bip44_seed(root, sizeof(root), 1, 7, bip44, sizeof(bip44));
    failures += expect_rc("ed25519_bip44_seed", rc, PQHS_OK);
    failures += expect_true("the BIP-44 seed matches the core KAT",
                            memcmp(bip44, want_bip44_1_7, sizeof(bip44)) == 0);

    uint8_t ed[PQHS_ROOT_SEED_LEN];
    rc = pqhs_substrate_ed25519_seed(mnemonic, NULL, "//polkadot//0", ed, sizeof(ed));
    failures += expect_rc("substrate_ed25519_seed", rc, PQHS_OK);
    failures += expect_true("the ed25519 //polkadot//0 seed matches the core KAT",
                            memcmp(ed, want_ed_polkadot_0, sizeof(ed)) == 0);

    uint8_t classical[PQHS_ROOT_SEED_LEN];
    rc = pqhs_substrate_sr25519_seed(mnemonic, NULL, "//0", classical, sizeof(classical));
    if (rc != PQHS_OK) return fail("substrate_sr25519_seed", rc);
    size_t sk_len, pk_len;
    if (pqhs_secret_key_len(4, &sk_len) != PQHS_OK) return fail("sr_fn512 secret_key_len", 1);
    if (pqhs_public_key_len(4, &pk_len) != PQHS_OK) return fail("sr_fn512 public_key_len", 1);
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *pk = calloc(1, pk_len);
    if (!sk || !pk) {
        free(sk);
        free(pk);
        return fail("mnemonic keygen allocation", 1);
    }
    rc = pqhs_keygen_from_component_seeds(4, classical, sizeof(classical), pq, sizeof(pq), sk,
                                          sk_len, pk, pk_len);
    failures += expect_rc("keygen_from_component_seeds", rc, PQHS_OK);
    failures += expect_true("the classical half is the polkadot.js account LEGAL//0",
                            memcmp(pk, want_sr_account_0, sizeof(want_sr_account_0)) == 0);
    failures += expect_rc("a short classical seed",
                          pqhs_keygen_from_component_seeds(4, classical, sizeof(classical) - 1, pq,
                                                           sizeof(pq), sk, sk_len, pk, pk_len),
                          PQHS_ERR_BAD_LENGTH);
    free(sk);
    free(pk);

    failures += expect_rc("ED-SH has no QUIP HD level",
                          pqhs_pq_seed(5, root, sizeof(root), 0, 0, pq, sizeof(pq)),
                          PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE);
    failures += expect_rc("an unknown suite code",
                          pqhs_pq_seed(9, root, sizeof(root), 0, 0, pq, sizeof(pq)),
                          PQHS_ERR_INVALID_SUITE);
    failures += expect_rc("an account of 2^31",
                          pqhs_ed25519_bip44_seed(root, sizeof(root), 0x80000000u, 0, pq, sizeof(pq)),
                          PQHS_ERR_HD_INDEX_OUT_OF_RANGE);
    failures += expect_rc("an invalid mnemonic",
                          pqhs_substrate_sr25519_seed("legal winner", NULL, NULL, pq, sizeof(pq)),
                          PQHS_ERR_INVALID_MNEMONIC);
    failures += expect_rc("a soft junction",
                          pqhs_substrate_sr25519_seed(mnemonic, NULL, "/0", pq, sizeof(pq)),
                          PQHS_ERR_INVALID_DERIVATION_PATH);
    failures += expect_rc("a short root",
                          pqhs_pq_seed(4, root, sizeof(root) - 1, 0, 0, pq, sizeof(pq)),
                          PQHS_ERR_BAD_LENGTH);
    failures += expect_rc("a short output buffer",
                          pqhs_pq_seed(4, root, sizeof(root), 0, 0, pq, sizeof(pq) - 1),
                          PQHS_ERR_BAD_LENGTH);
    failures += expect_rc("a null mnemonic",
                          pqhs_bip39_root_seed_from_mnemonic(NULL, NULL, root, sizeof(root)),
                          PQHS_ERR_NULL_POINTER);
    failures += expect_rc("a null output",
                          pqhs_pq_seed(4, root, sizeof(root), 0, 0, NULL, sizeof(pq)),
                          PQHS_ERR_NULL_POINTER);
    return failures;
}

int main(void) {
    int failures = 0;
    for (size_t i = 0; i < sizeof(lattice_vectors) / sizeof(lattice_vectors[0]); ++i) {
        failures += check_lattice_vector(&lattice_vectors[i]);
    }
    failures += check_ed_ml44();
    failures += check_ed_sh();
    failures += check_ed_sh_handle();
    failures += check_stateless_error_cases();
    failures += check_stateful_error_cases();
    failures += check_journal_key_binding();
    failures += check_malformed_verify_input();
    failures += check_null_pointer_and_profile();
    failures += check_seed_and_vrf();
    failures += check_vrf_vectors();
    failures += check_mnemonic_seeds();

    if (failures == 0) {
        printf("OK: all C ABI checks passed\n");
        return 0;
    }
    fprintf(stderr, "%d C ABI check(s) failed\n", failures);
    return 1;
}
