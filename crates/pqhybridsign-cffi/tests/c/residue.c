/* SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Looks for secret key material that the linked release library leaves in
 * process memory after a call returns and the caller has wiped its own
 * buffers. A source-level argument that a value is zeroized does not cover
 * what the optimizer and the dependencies do, so this runs against the
 * library a C integrator links.
 *
 * For each operation:
 *
 *   1. Prepare. Generate the secret inputs, and run the library once to
 *      learn the secret values the operation derives. Every such value
 *      becomes a set of needles: 16-byte windows spread over the value, so a
 *      partial copy is caught as well as a whole one.
 *   2. Scrub. Zero the operation stack, every freed heap block and the dead
 *      part of the main stack, then scan once to prove the needles survive
 *      only in the caller's own buffers.
 *   3. Run the operation, on a stack of its own.
 *   4. Scan. Every needle the caller holds must be found in the caller's
 *      buffers, which proves the needle and the scan are both real.
 *   5. Wipe the caller's buffers and scan again. Anything found now is
 *      residue the library left behind.
 *
 * The scan reads every writable mapping in /proc/self/maps through
 * /proc/self/mem, so it covers the heap, the static data of the library, the
 * thread-local block and both stacks including the frames below the stack
 * pointer, and no read is undefined behaviour.
 *
 * Two things make a dead copy stay where the scan can see it:
 *
 *   - The library runs on a dedicated stack. The scanner runs on the main
 *     stack, so its own frames never overwrite the frames the library left.
 *   - malloc is replaced by an allocator that never reuses a freed block and
 *     never writes to one. Every heap copy the library frees without wiping
 *     stays readable, where a production allocator would overwrite some.
 *
 * Needles are stored XORed with a constant, and the scan XORs each chunk of
 * memory before it searches, so the scanner never holds a needle in the
 * clear and cannot find itself.
 *
 * Residue inside a dependency cannot be fixed here. residue-allowlist.txt
 * names each such copy with its reason. Residue that is not on the list
 * fails the run, and a list entry that matches nothing is reported as stale.
 *
 * Linux only: it needs /proc. See tests/c/residue.sh for the build.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <malloc.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#include "pqhybridsign.h"

static void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
static void die(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    fprintf(stderr, "residue: harness error: ");
    vfprintf(stderr, fmt, args);
    fprintf(stderr, "\n");
    va_end(args);
    exit(2);
}

/* ------------------------------------------------------------------ */
/* The allocator: never reuses and never writes to a freed block       */
/* ------------------------------------------------------------------ */

/* These definitions replace the C library's malloc family for the whole
 * process, the Rust library included, which allocates through malloc. A
 * freed block keeps its bytes until `arena_scrub`, so the scan sees every
 * copy the library frees. The harness is single-threaded and the library
 * starts no thread, so there is no lock. */
#define ARENA_SIZE ((size_t)1 << 30)
#define BLOCK_ALIGN ((size_t)16)

struct block {
    size_t size; /* payload bytes, a multiple of BLOCK_ALIGN */
    size_t live;
};

static uint8_t *g_arena;
static size_t g_arena_used;
/* The most the arena has ever held. Bytes past it were never handed out. */
static size_t g_arena_high;

static void *arena_alloc(size_t align, size_t n) {
    if (g_arena == NULL) {
        void *p = mmap(NULL, ARENA_SIZE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED) return NULL;
        g_arena = p;
    }
    if (align < BLOCK_ALIGN) align = BLOCK_ALIGN;
    size_t size = (n + BLOCK_ALIGN - 1) & ~(BLOCK_ALIGN - 1);
    size_t payload = (g_arena_used + sizeof(struct block) + align - 1) & ~(align - 1);
    if (size < n || payload > ARENA_SIZE || size > ARENA_SIZE - payload) {
        errno = ENOMEM;
        return NULL;
    }
    /* Alignment padding becomes a dead block, so a walk over the headers
     * still reaches every block. */
    size_t gap = payload - sizeof(struct block) - g_arena_used;
    if (gap != 0) {
        struct block *pad = (struct block *)(g_arena + g_arena_used);
        pad->size = gap - sizeof(struct block);
        pad->live = 0;
    }
    struct block *header = (struct block *)(g_arena + payload - sizeof(struct block));
    header->size = size;
    header->live = 1;
    g_arena_used = payload + size;
    if (g_arena_used > g_arena_high) g_arena_high = g_arena_used;
    return g_arena + payload;
}

static struct block *block_of(void *p) {
    uint8_t *byte = p;
    if (g_arena == NULL || byte < g_arena + sizeof(struct block) || byte >= g_arena + ARENA_SIZE) {
        return NULL;
    }
    return (struct block *)(byte - sizeof(struct block));
}

void *malloc(size_t n) { return arena_alloc(BLOCK_ALIGN, n); }

void free(void *p) {
    struct block *header = block_of(p);
    if (header != NULL) header->live = 0;
}

void *calloc(size_t count, size_t size) {
    size_t n;
    if (__builtin_mul_overflow(count, size, &n)) {
        errno = ENOMEM;
        return NULL;
    }
    void *p = arena_alloc(BLOCK_ALIGN, n);
    if (p != NULL) memset(p, 0, n);
    return p;
}

/* Always moves, and leaves the old bytes behind as a freed block does. */
void *realloc(void *old, size_t n) {
    void *p = arena_alloc(BLOCK_ALIGN, n);
    struct block *header = block_of(old);
    if (p != NULL && header != NULL) {
        memcpy(p, old, header->size < n ? header->size : n);
        header->live = 0;
    }
    return p;
}

void *aligned_alloc(size_t align, size_t n) { return arena_alloc(align, n); }
void *memalign(size_t align, size_t n) { return arena_alloc(align, n); }

int posix_memalign(void **out, size_t align, size_t n) {
    if (align < sizeof(void *) || (align & (align - 1)) != 0) return EINVAL;
    void *p = arena_alloc(align, n);
    if (p == NULL) return ENOMEM;
    *out = p;
    return 0;
}

size_t malloc_usable_size(void *p) {
    struct block *header = block_of(p);
    return header == NULL ? 0 : header->size;
}

/* Zero every freed block, and hand back the tail that holds no live block. */
static void arena_scrub(void) {
    size_t at = 0;
    size_t live_end = 0;
    while (at < g_arena_used) {
        struct block *header = (struct block *)(g_arena + at);
        size_t end = at + sizeof(struct block) + header->size;
        if (header->live) {
            live_end = end;
        } else {
            memset(header + 1, 0, header->size);
        }
        at = end;
    }
    memset(g_arena + live_end, 0, g_arena_used - live_end);
    g_arena_used = live_end;
}

/* ------------------------------------------------------------------ */
/* The operation stack                                                 */
/* ------------------------------------------------------------------ */

#define OP_STACK_SIZE ((size_t)8 << 20)
/* Frame space kept between the top of the operation stack and the first
 * library frame. The C library switches back to the main stack from inside
 * this space, so that switch cannot overwrite a frame the library left. */
#define OP_STACK_PAD 16384

static uint8_t *g_op_stack;
static ucontext_t g_main_context;
static ucontext_t g_op_context;
static void (*g_op_function)(void);

static void op_stack_entry(void) {
    volatile uint8_t pad[OP_STACK_PAD];
    pad[0] = 0;
    pad[OP_STACK_PAD - 1] = 0;
    g_op_function();
    /* A read after the call, so the call is not a tail call and the padding
     * stays allocated across it. */
    (void)pad[0];
}

static void on_op_stack(void (*function)(void)) {
    g_op_function = function;
    if (getcontext(&g_op_context) != 0) die("getcontext: %s", strerror(errno));
    g_op_context.uc_stack.ss_sp = g_op_stack;
    g_op_context.uc_stack.ss_size = OP_STACK_SIZE;
    g_op_context.uc_link = &g_main_context;
    makecontext(&g_op_context, op_stack_entry, 0);
    if (swapcontext(&g_main_context, &g_op_context) != 0) die("swapcontext: %s", strerror(errno));
}

/* Zero the dead part of the main stack. The library never runs here, so
 * this only ever removes what the harness itself computed. */
static void __attribute__((noinline)) main_stack_scrub(void) {
    volatile uint8_t dead[256 * 1024];
    for (size_t i = 0; i < sizeof(dead); i++) dead[i] = 0;
    (void)dead[0];
}

static void scrub_all(void) {
    /* The kernel refills a private anonymous page with zeros after this. */
    if (madvise(g_op_stack, OP_STACK_SIZE, MADV_DONTNEED) != 0) {
        die("madvise: %s", strerror(errno));
    }
    arena_scrub();
    main_stack_scrub();
}

/* ------------------------------------------------------------------ */
/* Caller-owned buffers                                                */
/* ------------------------------------------------------------------ */

#define SK_MAX 4096
#define PHRASE_MAX 256

/* Everything here holds a secret at some point, and `wipe_secrets` clears
 * all of it. */
static struct {
    uint8_t seed[64];
    uint8_t seed2[64];
    uint8_t sk[SK_MAX];
    uint8_t sk_next[SK_MAX];
    uint8_t out[64];
    char phrase[PHRASE_MAX];
    char password[64];
    uint8_t scratch[64];
} g_secret;

/* Public outputs. Never wiped, so a needle found here is a mistake in the
 * needle list, and the scan reports it. */
static struct {
    uint8_t pk[8192];
    uint8_t sig[256 * 1024];
    size_t sig_len;
} g_public;

static void wipe_secrets(void) { explicit_bzero(&g_secret, sizeof(g_secret)); }

/* ------------------------------------------------------------------ */
/* Needles                                                             */
/* ------------------------------------------------------------------ */

#define NEEDLE_MASK 0x5a
#define WINDOW_LEN 16
#define WINDOWS_PER_VALUE 8
#define NEEDLE_MAX 256

struct needle {
    const char *name; /* the secret value this window is cut from */
    size_t offset;    /* of the window inside that value */
    bool held;        /* the caller holds it in g_secret when the operation returns */
    uint8_t masked[WINDOW_LEN];
};

static struct needle g_needles[NEEDLE_MAX];
static size_t g_needle_count;

/* Cut `value` into windows and store each one masked. A window that matches
 * one already stored is dropped, so one secret reached under two names is
 * reported once. */
static void needle_add(const char *name, const uint8_t *value, size_t len, bool held) {
    if (len < WINDOW_LEN) die("needle %s is shorter than a window", name);
    size_t count = (len + WINDOW_LEN - 1) / WINDOW_LEN;
    if (count > WINDOWS_PER_VALUE) count = WINDOWS_PER_VALUE;
    for (size_t i = 0; i < count; i++) {
        size_t offset = count == 1 ? 0 : i * (len - WINDOW_LEN) / (count - 1);
        struct needle candidate = {.name = name, .offset = offset, .held = held};
        for (size_t j = 0; j < WINDOW_LEN; j++) {
            candidate.masked[j] = value[offset + j] ^ NEEDLE_MASK;
        }
        bool known = false;
        for (size_t k = 0; k < g_needle_count; k++) {
            if (memcmp(g_needles[k].masked, candidate.masked, WINDOW_LEN) == 0) known = true;
        }
        if (known) continue;
        if (g_needle_count == NEEDLE_MAX) die("too many needles");
        g_needles[g_needle_count++] = candidate;
    }
}

/* ------------------------------------------------------------------ */
/* The scan                                                            */
/* ------------------------------------------------------------------ */

enum where {
    WHERE_CALLER,     /* g_secret */
    WHERE_PUBLIC,     /* g_public */
    WHERE_OP_STACK,   /* the stack the library ran on */
    WHERE_MAIN_STACK, /* the process stack */
    WHERE_HEAP,       /* the allocator above, or the brk heap */
    WHERE_OTHER,      /* static data, thread-local storage, anonymous maps */
};

/* The class an allowlist entry names. Both stacks are one class. */
static const char *where_class(enum where where) {
    switch (where) {
    case WHERE_CALLER:
        return "caller";
    case WHERE_PUBLIC:
        return "public";
    case WHERE_OP_STACK:
    case WHERE_MAIN_STACK:
        return "stack";
    case WHERE_HEAP:
        return "heap";
    default:
        return "other";
    }
}

struct hit {
    size_t needle;
    enum where where;
    uintptr_t address;
    char place[96]; /* mapping name and offset, for the report */
};

#define HIT_MAX 4096
static struct hit g_hits[HIT_MAX];
static size_t g_hit_count;

#define SCAN_CHUNK ((size_t)1 << 20)
static uint8_t *g_scan_buffer; /* SCAN_CHUNK + WINDOW_LEN bytes, never scanned */
static int g_memory_fd = -1;
static char g_maps[1 << 18];
static uint64_t g_bytes_unreadable;
static unsigned g_scan_count;

struct text_map {
    uintptr_t lo, hi, bias; /* bias: load address minus file offset */
    char path[128];
};
static struct text_map g_text[32];
static size_t g_text_count;

static bool inside(uintptr_t address, const void *base, size_t size) {
    return address >= (uintptr_t)base && address < (uintptr_t)base + size;
}

static void record_hit(size_t needle, uintptr_t address, uintptr_t map_lo, const char *map_name) {
    if (g_hit_count == HIT_MAX) die("more than %d hits in one scan", HIT_MAX);
    struct hit *hit = &g_hits[g_hit_count++];
    hit->needle = needle;
    hit->address = address;
    if (inside(address, &g_secret, sizeof(g_secret))) {
        hit->where = WHERE_CALLER;
        snprintf(hit->place, sizeof(hit->place), "caller secret buffers +0x%zx",
                 (size_t)(address - (uintptr_t)&g_secret));
    } else if (inside(address, &g_public, sizeof(g_public))) {
        hit->where = WHERE_PUBLIC;
        snprintf(hit->place, sizeof(hit->place), "caller public buffers +0x%zx",
                 (size_t)(address - (uintptr_t)&g_public));
    } else if (inside(address, g_op_stack, OP_STACK_SIZE)) {
        hit->where = WHERE_OP_STACK;
        snprintf(hit->place, sizeof(hit->place), "operation stack, 0x%zx below its top",
                 (size_t)((uintptr_t)g_op_stack + OP_STACK_SIZE - address));
    } else if (inside(address, g_arena, ARENA_SIZE)) {
        hit->where = WHERE_HEAP;
        snprintf(hit->place, sizeof(hit->place), "heap +0x%zx",
                 (size_t)(address - (uintptr_t)g_arena));
    } else {
        hit->where = strcmp(map_name, "[stack]") == 0   ? WHERE_MAIN_STACK
                     : strcmp(map_name, "[heap]") == 0 ? WHERE_HEAP
                                                       : WHERE_OTHER;
        snprintf(hit->place, sizeof(hit->place), "%.64s +0x%zx",
                 map_name[0] != '\0' ? map_name : "anonymous mapping",
                 (size_t)(address - map_lo));
    }
}

static bool all_zero(const uint8_t *p, size_t n) {
    return n == 0 || (p[0] == 0 && memcmp(p, p + 1, n - 1) == 0);
}

/* Search [lo, hi) of this process's memory for every needle. */
static void scan_span(uintptr_t lo, uintptr_t hi, uintptr_t map_lo, const char *map_name) {
    /* `carry` bytes at the start of the buffer are the masked tail of the
     * previous chunk, so a needle that straddles two chunks is found. */
    size_t carry = 0;
    bool carry_is_zero = true;
    uintptr_t at = lo;
    while (at < hi) {
        size_t want = hi - at < SCAN_CHUNK ? hi - at : SCAN_CHUNK;
        ssize_t got = pread(g_memory_fd, g_scan_buffer + carry, want, (off_t)at);
        if (got <= 0) {
            size_t page = (size_t)sysconf(_SC_PAGESIZE);
            size_t skip = page - at % page;
            if (skip > want) skip = want;
            g_bytes_unreadable += skip;
            at += skip;
            carry = 0;
            carry_is_zero = true;
            continue;
        }
        uint8_t *fresh = g_scan_buffer + carry;
        size_t fresh_len = (size_t)got;
        bool fresh_is_zero = all_zero(fresh, fresh_len);
        at += fresh_len;
        /* No needle is all zeros, so a run of zeros holds none. */
        if (fresh_is_zero && carry_is_zero) {
            carry = 0;
            continue;
        }
        for (size_t i = 0; i < fresh_len; i++) fresh[i] ^= NEEDLE_MASK;
        size_t total = carry + fresh_len;
        uintptr_t base = at - total;
        for (size_t n = 0; n < g_needle_count; n++) {
            const uint8_t *p = g_scan_buffer;
            while ((p = memmem(p, total - (size_t)(p - g_scan_buffer), g_needles[n].masked,
                               WINDOW_LEN)) != NULL) {
                /* A match that ends inside the carry was reported with the
                 * previous chunk. */
                if ((size_t)(p - g_scan_buffer) + WINDOW_LEN > carry) {
                    record_hit(n, base + (uintptr_t)(p - g_scan_buffer), map_lo, map_name);
                }
                p++;
            }
        }
        size_t keep = total < WINDOW_LEN - 1 ? total : WINDOW_LEN - 1;
        memmove(g_scan_buffer, g_scan_buffer + total - keep, keep);
        carry = keep;
        carry_is_zero = fresh_is_zero && fresh_len >= keep;
    }
}

/* Scan every writable mapping. Two ranges are left out: the scan buffer,
 * which holds a copy of what is being scanned, and the part of the arena
 * that was never handed out. The kernel can merge adjacent anonymous
 * mappings into one line, so both are cut out by address. */
static void scan(void) {
    g_hit_count = 0;
    g_text_count = 0;
    g_scan_count++;

    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) die("open /proc/self/maps: %s", strerror(errno));
    size_t len = 0;
    for (;;) {
        ssize_t got = read(fd, g_maps + len, sizeof(g_maps) - 1 - len);
        if (got < 0) die("read /proc/self/maps: %s", strerror(errno));
        if (got == 0) break;
        len += (size_t)got;
        if (len == sizeof(g_maps) - 1) die("/proc/self/maps is larger than the buffer");
    }
    close(fd);
    g_maps[len] = '\0';

    const uintptr_t skip[2][2] = {
        {(uintptr_t)g_scan_buffer, (uintptr_t)g_scan_buffer + SCAN_CHUNK + WINDOW_LEN},
        {(uintptr_t)g_arena + g_arena_high, (uintptr_t)g_arena + ARENA_SIZE},
    };

    for (char *line = g_maps; *line != '\0';) {
        char *end = strchr(line, '\n');
        if (end != NULL) *end = '\0';
        unsigned long lo, hi, offset;
        char perms[8];
        char name[128] = "";
        if (sscanf(line, "%lx-%lx %7s %lx %*s %*s %127[^\n]", &lo, &hi, perms, &offset, name) < 4) {
            die("cannot parse a /proc/self/maps line: %s", line);
        }
        if (perms[2] == 'x' && g_text_count < sizeof(g_text) / sizeof(g_text[0])) {
            struct text_map *text = &g_text[g_text_count++];
            text->lo = lo;
            text->hi = hi;
            text->bias = lo - offset;
            snprintf(text->path, sizeof(text->path), "%s", name);
        }
        if (perms[0] == 'r' && perms[1] == 'w') {
            uintptr_t at = lo;
            while (at < hi) {
                uintptr_t stop = hi;
                bool skipped = false;
                for (size_t i = 0; i < 2; i++) {
                    if (at >= skip[i][0] && at < skip[i][1]) {
                        at = skip[i][1];
                        skipped = true;
                    } else if (skip[i][0] > at && skip[i][0] < stop) {
                        stop = skip[i][0];
                    }
                }
                if (skipped) continue;
                scan_span(at, stop, lo, name);
                at = stop;
            }
        }
        if (end == NULL) break;
        line = end + 1;
    }
    /* The buffer held a copy of the caller's secrets during the scan. */
    explicit_bzero(g_scan_buffer, SCAN_CHUNK + WINDOW_LEN);
}

static size_t hits_in(size_t needle, enum where where) {
    size_t count = 0;
    for (size_t i = 0; i < g_hit_count; i++) {
        if (g_hits[i].needle == needle && g_hits[i].where == where) count++;
    }
    return count;
}

/* With RESIDUE_TRACE set, print the code addresses that sit above a stack
 * hit. They are the return addresses of the frames around the dead copy,
 * nearest first, in the form `addr2line -e <file>` takes. */
static void trace_stack_hit(const struct hit *hit) {
    if (hit->where != WHERE_OP_STACK) return;
    uintptr_t top = (uintptr_t)g_op_stack + OP_STACK_SIZE;
    unsigned printed = 0;
    for (uintptr_t at = (hit->address + 7) & ~(uintptr_t)7; at < top && printed < 12; at += 8) {
        uintptr_t word;
        memcpy(&word, (const void *)at, sizeof(word));
        for (size_t i = 0; i < g_text_count; i++) {
            if (word >= g_text[i].lo && word < g_text[i].hi) {
                printf("        +0x%zx above: %s 0x%zx\n", (size_t)(at - hit->address),
                       g_text[i].path, (size_t)(word - g_text[i].bias));
                printed++;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* SHA-512, for the secrets RFC 8032 derives from an Ed25519 seed      */
/* ------------------------------------------------------------------ */

static const uint64_t SHA512_K[80] = {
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
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
};

static uint64_t rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64 - n)); }

/* SHA-512 of a message shorter than one block, which is all this needs. */
static void sha512_short(const uint8_t *message, size_t len, uint8_t out[64]) {
    if (len > 111) die("sha512_short: the message needs more than one block");
    uint64_t state[8] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b,
                         0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
                         0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};
    uint8_t block[128] = {0};
    memcpy(block, message, len);
    block[len] = 0x80;
    block[126] = (uint8_t)(len >> 5);
    block[127] = (uint8_t)(len << 3);
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = 0;
        for (int j = 0; j < 8; j++) w[i] = (w[i] << 8) | block[8 * i + j];
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t v[8];
    memcpy(v, state, sizeof(v));
    for (int i = 0; i < 80; i++) {
        uint64_t s1 = rotr64(v[4], 14) ^ rotr64(v[4], 18) ^ rotr64(v[4], 41);
        uint64_t t1 = v[7] + s1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + SHA512_K[i] + w[i];
        uint64_t s0 = rotr64(v[0], 28) ^ rotr64(v[0], 34) ^ rotr64(v[0], 39);
        uint64_t t2 = s0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 7 * sizeof(v[0]));
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++) {
        state[i] += v[i];
        for (int j = 0; j < 8; j++) out[8 * i + j] = (uint8_t)(state[i] >> (56 - 8 * j));
    }
    /* The dead frame is cleared by `main_stack_scrub` before any scan. */
}

/* A needle computed here that is wrong matches nothing and fails silent,
 * so check the hash against the FIPS 180-4 "abc" vector before using it. */
static void sha512_self_test(void) {
    static const uint8_t want[16] = {0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
                                     0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31};
    static const uint8_t want_tail[4] = {0xa5, 0x4c, 0xa4, 0x9f};
    uint8_t digest[64];
    sha512_short((const uint8_t *)"abc", 3, digest);
    if (memcmp(digest, want, sizeof(want)) != 0 || memcmp(digest + 60, want_tail, 4) != 0) {
        die("the SHA-512 self-test failed");
    }
}

/* ------------------------------------------------------------------ */
/* Library calls. Each runs on the operation stack.                    */
/* ------------------------------------------------------------------ */

static const uint8_t MESSAGE[] = "the message the residue check signs";
static const uint8_t CONTEXT[] = "residue-check";
static const uint8_t NONCE[] = "residue-check-nonce";
/* Chain codes are public path elements, so they are not needles. */
static const uint8_t CHAIN_CODES[2][PQHS_CHAIN_CODE_LEN] = {"residue-check-chain-code-one",
                                                             "residue-check-chain-code-two"};
/* A 24-word BIP-39 test vector, and the entropy it encodes. Both live in
 * read-only data, which the scan does not read. */
static const char PHRASE[] =
    "void come effort suffer camp survey warrior heavy shoot primary clutch crush "
    "open amazing screen patrol group space point ten exist slush involve unfold";
static const uint8_t PHRASE_ENTROPY[32] = {
    0xf5, 0x85, 0xc1, 0x1a, 0xec, 0x52, 0x0d, 0xb5, 0x7d, 0xd3, 0x53, 0xc6, 0x95, 0x54, 0xb2, 0x1a,
    0x89, 0xb2, 0x0f, 0xb0, 0x65, 0x09, 0x66, 0xfa, 0x0a, 0x9d, 0x6f, 0x74, 0xfd, 0x98, 0x9d, 0x8f,
};
static const char PASSWORD[] = "Nq7#residue-check-passphrase-v3Rk!";

static struct {
    uint8_t suite;
    size_t sk_len, pk_len, proof_len;
    const char *path;
} g_call;
static int g_rc;

static void call_keygen(void) {
    g_rc = pqhs_keygen_from_seed(g_call.suite, g_secret.seed, PQHS_ROOT_SEED_LEN, g_secret.sk,
                                 g_call.sk_len, g_public.pk, g_call.pk_len);
}

static void call_keygen_components(void) {
    g_rc = pqhs_keygen_from_component_seeds(g_call.suite, g_secret.seed, 32, g_secret.seed2, 32,
                                            g_secret.sk, g_call.sk_len, g_public.pk,
                                            g_call.pk_len);
}

static void call_sign(void) {
    g_rc = pqhs_sign(g_call.suite, g_secret.sk, g_call.sk_len, MESSAGE, sizeof(MESSAGE), CONTEXT,
                     sizeof(CONTEXT), g_public.sig, sizeof(g_public.sig), &g_public.sig_len);
}

static void call_sign_deterministic(void) {
    g_rc = pqhs_sign_deterministic(g_call.suite, g_secret.sk, g_call.sk_len, MESSAGE,
                                   sizeof(MESSAGE), CONTEXT, sizeof(CONTEXT), NONCE, sizeof(NONCE),
                                   g_public.sig, sizeof(g_public.sig), &g_public.sig_len);
}

static void call_vrf_prove(void) {
    g_rc = pqhs_vrf_prove(g_call.suite, g_secret.sk, g_call.sk_len, MESSAGE, sizeof(MESSAGE),
                          g_public.sig, g_call.proof_len, &g_public.sig_len);
}

static void call_vrf_prove_deterministic(void) {
    g_rc = pqhs_vrf_prove_deterministic(g_call.suite, g_secret.sk, g_call.sk_len, MESSAGE,
                                        sizeof(MESSAGE), g_public.sig, g_call.proof_len,
                                        &g_public.sig_len);
}

static void call_bip39_root(void) {
    g_rc = pqhs_bip39_root_seed_from_mnemonic(g_secret.phrase, g_secret.password, g_secret.out,
                                              PQHS_BIP39_ROOT_SEED_LEN);
}

static void call_pq_seed(void) {
    g_rc = pqhs_pq_seed(g_call.suite, g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN, 3, 5, g_secret.out,
                        PQHS_ROOT_SEED_LEN);
}

static void call_bip44_seed(void) {
    g_rc = pqhs_ed25519_bip44_seed(g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN, 3, 5, g_secret.out,
                                   PQHS_ROOT_SEED_LEN);
}

static void call_substrate_sr25519(void) {
    g_rc = pqhs_substrate_sr25519_seed(g_secret.phrase, g_secret.password, g_call.path,
                                       g_secret.out, PQHS_ROOT_SEED_LEN);
}

static void call_substrate_ed25519(void) {
    g_rc = pqhs_substrate_ed25519_seed(g_secret.phrase, g_secret.password, g_call.path,
                                       g_secret.out, PQHS_ROOT_SEED_LEN);
}

static void call_hard_junction(void) {
    g_rc = pqhs_derive_hard_junction(g_secret.seed, PQHS_ROOT_SEED_LEN, CHAIN_CODES[0],
                                     PQHS_CHAIN_CODE_LEN, g_secret.out, PQHS_ROOT_SEED_LEN);
}

static void call_hard_junction_path(void) {
    g_rc = pqhs_derive_hard_junction_path(g_secret.seed, PQHS_ROOT_SEED_LEN, CHAIN_CODES[0],
                                          sizeof(CHAIN_CODES), g_secret.out, PQHS_ROOT_SEED_LEN);
}

/* An in-memory leaf journal, as in main.c. Fine for a test, never for a
 * real key, because it does not survive a crash. */
static uint32_t g_committed_leaf;
static int g_have_committed;
static uint8_t g_bound_key[PQHS_KEY_IDENTITY_LEN];
static int g_have_bound;

static int journal_commit(void *ctx, uint32_t leaf) {
    (void)ctx;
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
    if (!g_have_bound || out_len != PQHS_KEY_IDENTITY_LEN) return 1;
    memcpy(out, g_bound_key, out_len);
    return 0;
}

static int journal_bind_key(void *ctx, const uint8_t *key, size_t key_len) {
    (void)ctx;
    if (key_len != PQHS_KEY_IDENTITY_LEN) return 1;
    memcpy(g_bound_key, key, key_len);
    g_have_bound = 1;
    return 0;
}

static const PqhsLeafJournal JOURNAL = {
    .ctx = NULL,
    .commit = journal_commit,
    .next_leaf = journal_next_leaf,
    .bound_key = journal_bound_key,
    .bind_key = journal_bind_key,
};

static void call_keygen_stateful(void) {
    g_rc = pqhs_keygen_stateful_from_seed(g_call.suite, g_secret.seed, PQHS_ROOT_SEED_LEN, 4,
                                          g_secret.sk, g_call.sk_len, g_public.pk, g_call.pk_len);
}

/* Bind a fresh journal to the key in g_public.pk. */
static void call_journal_provision(void) {
    uint8_t identity[PQHS_KEY_IDENTITY_LEN];
    g_have_committed = 0;
    g_have_bound = 0;
    g_rc = pqhs_key_identity(g_call.suite, g_public.pk, g_call.pk_len, identity, sizeof(identity));
    if (g_rc == PQHS_OK) g_rc = pqhs_adopt_key(&JOURNAL, identity, sizeof(identity));
}

static void call_sign_stateful(void) {
    g_rc = pqhs_sign_stateful(g_call.suite, g_secret.sk, g_call.sk_len, &JOURNAL, MESSAGE,
                              sizeof(MESSAGE), NULL, 0, g_secret.sk_next, g_call.sk_len,
                              g_public.sig, sizeof(g_public.sig), &g_public.sig_len);
}

/* Run a library call whose result the preparation needs. */
static void must(void (*call)(void), const char *what) {
    on_op_stack(call);
    if (g_rc != PQHS_OK) die("%s: rc=%d (%s)", what, g_rc, pqhs_error_message(g_rc));
}

/* ------------------------------------------------------------------ */
/* Operations                                                          */
/* ------------------------------------------------------------------ */

static uint64_t g_random_state;

/* splitmix64, one byte per step, so the harness never holds more than one
 * byte of a secret outside g_secret. */
static void fill_random(uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uint64_t z = (g_random_state += 0x9e3779b97f4a7c15);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
        z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
        out[i] = (uint8_t)(z ^ (z >> 31));
    }
}

static bool suite_is_ed25519(uint8_t suite) { return suite == 1 || suite == 2 || suite == 5; }

/* The secret parts of the key in g_secret.sk. The layout is the classical
 * secret key, 64 bytes, then the post-quantum secret key. The public parts
 * of each are left out: a needle that is public would match the public key
 * the caller keeps. */
static void add_secret_key_needles(void) {
    const uint8_t *sk = g_secret.sk;
    if (suite_is_ed25519(g_call.suite)) {
        /* RFC 8032: seed, then the public key. */
        needle_add("ed25519-seed", sk, 32, true);
        /* SHA-512(seed) is the scalar before clamping and the nonce prefix.
         * Clamping changes bytes 0 and 31 only, so bytes 1 to 30 match the
         * scalar either way. The library never hands this to the caller. */
        sha512_short(sk, 32, g_secret.scratch);
        needle_add("ed25519-expanded-scalar", g_secret.scratch + 1, 30, false);
        needle_add("ed25519-nonce-prefix", g_secret.scratch + 32, 32, false);
        explicit_bzero(g_secret.scratch, sizeof(g_secret.scratch));
    } else {
        /* schnorrkel: the scalar, then the nonce seed. */
        needle_add("sr25519-scalar", sk, 32, true);
        needle_add("sr25519-nonce", sk + 32, 32, true);
    }
    const uint8_t *pq = sk + 64;
    size_t pq_len = g_call.sk_len - 64;
    switch (g_call.suite) {
    case 1:
    case 3:
        /* FIPS 204: rho(32) K(32) tr(64) s1(384) s2(384) t0(1664). rho and
         * tr are public. */
        if (pq_len != 2560) die("unexpected ML-DSA-44 secret key length %zu", pq_len);
        needle_add("mldsa-K", pq + 32, 32, true);
        needle_add("mldsa-s1", pq + 128, 384, true);
        needle_add("mldsa-s2", pq + 512, 384, true);
        needle_add("mldsa-t0", pq + 896, 1664, true);
        break;
    case 2:
    case 4:
        /* FN-DSA-512: header(1) f(384) g(384) F(512), then a 64-byte hash
         * of the public key. */
        if (pq_len != 1345) die("unexpected FN-DSA-512 secret key length %zu", pq_len);
        needle_add("fndsa-f", pq + 1, 384, true);
        needle_add("fndsa-g", pq + 385, 384, true);
        needle_add("fndsa-F", pq + 769, 512, true);
        break;
    default:
        /* SHRINCS: stateful sk_seed(32) prf_seed(32), then 72 bytes of
         * public key and counters, then stateless sk_seed(32) prf_seed(32),
         * then the stateless public key. */
        needle_add("shrincs-stateful-sk-seed", pq, 32, true);
        needle_add("shrincs-stateful-prf-seed", pq + 32, 32, true);
        needle_add("shrincs-stateless-sk-seed", pq + 136, 32, true);
        needle_add("shrincs-stateless-prf-seed", pq + 168, 32, true);
        break;
    }
}

static void prepare_keygen(void) {
    fill_random(g_secret.seed, PQHS_ROOT_SEED_LEN);
    needle_add("root-seed", g_secret.seed, PQHS_ROOT_SEED_LEN, true);
    must(g_call.suite >= 5 ? call_keygen_stateful : call_keygen, "keygen");
    add_secret_key_needles();
    explicit_bzero(g_secret.sk, sizeof(g_secret.sk));
}

static void prepare_keygen_components(void) {
    fill_random(g_secret.seed, 32);
    fill_random(g_secret.seed2, 32);
    needle_add("classical-seed", g_secret.seed, 32, true);
    needle_add("pq-seed", g_secret.seed2, 32, true);
    must(call_keygen_components, "keygen from component seeds");
    add_secret_key_needles();
    explicit_bzero(g_secret.sk, sizeof(g_secret.sk));
}

/* A key to sign with. The seed it came from is not an input of the signing
 * operation, so it is wiped and is not a needle. */
static void prepare_key(void) {
    fill_random(g_secret.seed, PQHS_ROOT_SEED_LEN);
    must(g_call.suite >= 5 ? call_keygen_stateful : call_keygen, "keygen");
    explicit_bzero(g_secret.seed, sizeof(g_secret.seed));
    add_secret_key_needles();
    if (g_call.suite >= 5) must(call_journal_provision, "journal provision");
}

static void load_phrase(void) {
    memcpy(g_secret.phrase, PHRASE, sizeof(PHRASE));
    memcpy(g_secret.password, PASSWORD, sizeof(PASSWORD));
    needle_add("mnemonic", (const uint8_t *)g_secret.phrase, sizeof(PHRASE) - 1, true);
    needle_add("mnemonic-password", (const uint8_t *)g_secret.password, sizeof(PASSWORD) - 1,
               true);
    needle_add("mnemonic-entropy", PHRASE_ENTROPY, sizeof(PHRASE_ENTROPY), false);
}

/* Learn the output of `call` as a needle, then wipe it. */
static void learn_output(void (*call)(void), const char *name, size_t len, bool held) {
    must(call, name);
    needle_add(name, g_secret.out, len, held);
    explicit_bzero(g_secret.out, sizeof(g_secret.out));
}

static void prepare_bip39_root(void) {
    load_phrase();
    learn_output(call_bip39_root, "bip39-root-seed", PQHS_BIP39_ROOT_SEED_LEN, true);
}

static void prepare_pq_seed(void) {
    fill_random(g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN);
    needle_add("bip39-root-seed", g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN, true);
    learn_output(call_pq_seed, "pq-hd-seed", PQHS_ROOT_SEED_LEN, true);
}

static void prepare_bip44_seed(void) {
    fill_random(g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN);
    needle_add("bip39-root-seed", g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN, true);
    learn_output(call_bip44_seed, "ed25519-bip44-seed", PQHS_ROOT_SEED_LEN, true);
}

/* The Substrate derivations pass through the mini-secret and one child per
 * junction. The library returns each of them for a shorter path, which is
 * how they become needles for the full path. */
static void prepare_substrate(void (*call)(void)) {
    load_phrase();
    g_call.path = "";
    learn_output(call, "substrate-mini-secret", PQHS_ROOT_SEED_LEN, false);
    g_call.path = "//polkadot";
    learn_output(call, "substrate-first-junction", PQHS_ROOT_SEED_LEN, false);
    g_call.path = "//polkadot//0";
    learn_output(call, "substrate-seed", PQHS_ROOT_SEED_LEN, true);
}

static void prepare_substrate_sr25519(void) { prepare_substrate(call_substrate_sr25519); }
static void prepare_substrate_ed25519(void) { prepare_substrate(call_substrate_ed25519); }

static void prepare_hard_junction(void) {
    fill_random(g_secret.seed, PQHS_ROOT_SEED_LEN);
    needle_add("parent-seed", g_secret.seed, PQHS_ROOT_SEED_LEN, true);
    learn_output(call_hard_junction, "child-seed", PQHS_ROOT_SEED_LEN, true);
}

static void prepare_hard_junction_path(void) {
    fill_random(g_secret.seed, PQHS_ROOT_SEED_LEN);
    needle_add("parent-seed", g_secret.seed, PQHS_ROOT_SEED_LEN, true);
    learn_output(call_hard_junction, "first-child-seed", PQHS_ROOT_SEED_LEN, false);
    learn_output(call_hard_junction_path, "child-seed", PQHS_ROOT_SEED_LEN, true);
}

struct operation {
    const char *name;
    uint8_t suite; /* 0 when the operation takes no suite */
    void (*prepare)(void);
    void (*run)(void);
};

#define LATTICE(name, prepare, run) \
    {name "/ED-ML-44", 1, prepare, run}, {name "/ED-FN-512", 2, prepare, run}, \
    {name "/SR-ML-44", 3, prepare, run}, {name "/SR-FN-512", 4, prepare, run}

static const struct operation OPERATIONS[] = {
    LATTICE("keygen", prepare_keygen, call_keygen),
    LATTICE("keygen-components", prepare_keygen_components, call_keygen_components),
    LATTICE("sign-deterministic", prepare_key, call_sign_deterministic),
    LATTICE("sign-hedged", prepare_key, call_sign),
    LATTICE("vrf-prove-deterministic", prepare_key, call_vrf_prove_deterministic),
    LATTICE("vrf-prove-hedged", prepare_key, call_vrf_prove),
    {"keygen-stateful/ED-SH", 5, prepare_keygen, call_keygen_stateful},
    {"sign-stateful/ED-SH", 5, prepare_key, call_sign_stateful},
    {"bip39-root-seed", 0, prepare_bip39_root, call_bip39_root},
    {"pq-seed", 1, prepare_pq_seed, call_pq_seed},
    {"ed25519-bip44-seed", 0, prepare_bip44_seed, call_bip44_seed},
    {"substrate-sr25519-seed", 0, prepare_substrate_sr25519, call_substrate_sr25519},
    {"substrate-ed25519-seed", 0, prepare_substrate_ed25519, call_substrate_ed25519},
    {"hard-junction", 0, prepare_hard_junction, call_hard_junction},
    {"hard-junction-path", 0, prepare_hard_junction_path, call_hard_junction_path},
};

/* ------------------------------------------------------------------ */
/* The allowlist and the findings                                      */
/* ------------------------------------------------------------------ */

struct allowed {
    char operation[64]; /* an fnmatch pattern */
    char needle[48];
    char where[8]; /* stack, heap or other */
    char reason[256];
    bool matched;
};

static struct allowed g_allowed[256];
static size_t g_allowed_count;

static void load_allowlist(const char *path) {
    FILE *file = fopen(path, "r");
    if (file == NULL) die("open %s: %s", path, strerror(errno));
    char line[512];
    unsigned number = 0;
    while (fgets(line, sizeof(line), file) != NULL) {
        number++;
        if (line[0] == '#' || line[0] == '\n') continue;
        if (g_allowed_count == sizeof(g_allowed) / sizeof(g_allowed[0])) {
            die("%s has too many entries", path);
        }
        struct allowed *entry = &g_allowed[g_allowed_count++];
        if (sscanf(line, "%63s %47s %7s %255[^\n]", entry->operation, entry->needle, entry->where,
                   entry->reason) != 4) {
            die("%s:%u: expected `operation needle where reason`", path, number);
        }
    }
    fclose(file);
}

static const char *allowed_reason(const char *operation, const char *needle, const char *where) {
    for (size_t i = 0; i < g_allowed_count; i++) {
        struct allowed *entry = &g_allowed[i];
        if (strcmp(entry->needle, needle) == 0 && strcmp(entry->where, where) == 0 &&
            fnmatch(entry->operation, operation, 0) == 0) {
            entry->matched = true;
            return entry->reason;
        }
    }
    return NULL;
}

static unsigned g_residue_allowed;
static unsigned g_residue_new;

/* Report the residue of one operation, one line for each needle and class
 * of memory, with the place of the first copy and the number of copies. */
static void report_residue(const char *operation) {
    bool trace = getenv("RESIDUE_TRACE") != NULL;
    for (size_t i = 0; i < g_hit_count; i++) {
        const struct hit *hit = &g_hits[i];
        const char *name = g_needles[hit->needle].name;
        const char *class = where_class(hit->where);
        size_t copies = 0;
        bool first = true;
        for (size_t j = 0; j < g_hit_count; j++) {
            if (strcmp(g_needles[g_hits[j].needle].name, name) != 0 ||
                strcmp(where_class(g_hits[j].where), class) != 0) {
                continue;
            }
            if (j < i) first = false;
            copies++;
        }
        if (first) {
            const char *reason = allowed_reason(operation, name, class);
            if (reason != NULL) {
                g_residue_allowed++;
                printf("  allowed  %s: %s in %s memory, %zu window copies, first at %s\n"
                       "           reason: %s\n",
                       operation, name, class, copies, hit->place, reason);
            } else {
                g_residue_new++;
                printf("  RESIDUE  %s: %s in %s memory, %zu window copies, first at %s\n",
                       operation, name, class, copies, hit->place);
            }
        }
        if (trace) {
            printf("      %s+%zu at %s\n", name, g_needles[hit->needle].offset, hit->place);
            trace_stack_hit(hit);
        }
    }
}

static void run_operation(size_t index) {
    const struct operation *operation = &OPERATIONS[index];
    g_needle_count = 0;
    wipe_secrets();
    memset(&g_call, 0, sizeof(g_call));
    g_call.suite = operation->suite;
    if (operation->suite != 0) {
        size_t sig_len;
        if (pqhs_secret_key_len(operation->suite, &g_call.sk_len) != PQHS_OK ||
            pqhs_public_key_len(operation->suite, &g_call.pk_len) != PQHS_OK ||
            pqhs_signature_len(operation->suite, &sig_len) != PQHS_OK) {
            die("%s: cannot read the key sizes", operation->name);
        }
        if (g_call.sk_len > SK_MAX || g_call.pk_len > sizeof(g_public.pk) ||
            sig_len > sizeof(g_public.sig)) {
            die("%s: a key or signature is larger than its buffer", operation->name);
        }
        if (operation->suite <= 4 &&
            pqhs_vrf_proof_len(operation->suite, &g_call.proof_len) != PQHS_OK) {
            die("%s: cannot read the proof size", operation->name);
        }
    }
    /* A different secret for each operation, the same on every run. */
    g_random_state = 0x7265736964756521 + index;

    operation->prepare();
    scrub_all();
    scan();
    for (size_t i = 0; i < g_hit_count; i++) {
        enum where where = g_hits[i].where;
        if (where == WHERE_OP_STACK || where == WHERE_MAIN_STACK || where == WHERE_HEAP) {
            die("%s: %s is still in scrubbed memory at %s", operation->name,
                g_needles[g_hits[i].needle].name, g_hits[i].place);
        }
    }

    must(operation->run, operation->name);
    scan();
    for (size_t n = 0; n < g_needle_count; n++) {
        if (g_needles[n].held && hits_in(n, WHERE_CALLER) == 0) {
            die("%s: %s+%zu is not in the caller's buffers before the wipe", operation->name,
                g_needles[n].name, g_needles[n].offset);
        }
    }

    wipe_secrets();
    scan();
    printf("%-36s %3zu needles, %3zu window copies left\n", operation->name, g_needle_count,
           g_hit_count);
    report_residue(operation->name);
}

/* ------------------------------------------------------------------ */
/* Positive controls                                                   */
/* ------------------------------------------------------------------ */

static void plant_in_op_stack_frame(void) {
    volatile uint8_t frame[32];
    for (size_t i = 0; i < sizeof(frame); i++) frame[i] = g_secret.seed[i];
    (void)frame[0];
}

/* A frame deeper than any the scanner itself uses, so the scan does not
 * overwrite the copy before it reads it. */
static void __attribute__((noinline)) plant_in_main_stack_frame(void) {
    volatile uint8_t frame[96 * 1024];
    for (size_t i = 0; i < 32; i++) frame[i] = g_secret.seed[i];
    frame[sizeof(frame) - 1] = 0;
    (void)frame[0];
}

static void expect_control(const char *what, enum where where, bool present) {
    for (size_t n = 0; n < g_needle_count; n++) {
        if ((hits_in(n, where) != 0) != present) {
            die("control: %s: the pattern is %s", what, present ? "not found" : "still found");
        }
    }
}

/* A scanner that finds nothing proves nothing. Leave a known pattern in a
 * freed heap block and in a dead frame of each stack, and require the scan
 * to find all three. Then require the wipe and the scrub to remove them. */
static void run_controls(void) {
    g_needle_count = 0;
    g_random_state = 0x636f6e74726f6c21;
    fill_random(g_secret.seed, 32);
    needle_add("control", g_secret.seed, 32, true);

    /* Volatile, or the compiler drops a store to a block that is freed
     * straight after. */
    volatile uint8_t *block = malloc(32);
    if (block == NULL) die("control: malloc failed");
    for (size_t i = 0; i < 32; i++) block[i] = g_secret.seed[i];
    free((void *)block);
    on_op_stack(plant_in_op_stack_frame);
    plant_in_main_stack_frame();

    scan();
    expect_control("caller buffer", WHERE_CALLER, true);
    expect_control("freed heap block", WHERE_HEAP, true);
    expect_control("dead operation-stack frame", WHERE_OP_STACK, true);
    expect_control("dead main-stack frame", WHERE_MAIN_STACK, true);

    wipe_secrets();
    scan();
    expect_control("caller buffer after the wipe", WHERE_CALLER, false);
    expect_control("freed heap block after the wipe", WHERE_HEAP, true);
    expect_control("dead operation-stack frame after the wipe", WHERE_OP_STACK, true);
    expect_control("dead main-stack frame after the wipe", WHERE_MAIN_STACK, true);

    scrub_all();
    scan();
    if (g_hit_count != 0) {
        die("control: the pattern is still found after the scrub, at %s", g_hits[0].place);
    }
    printf("controls: found in a freed heap block, a dead operation-stack frame and a dead "
           "main-stack frame; gone after the scrub\n");
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <allowlist>\n", argv[0]);
        return 2;
    }
    /* Line buffered into static storage, so output never allocates. */
    static char output[1 << 16];
    setvbuf(stdout, output, _IOLBF, sizeof(output));

    g_op_stack = mmap(NULL, OP_STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1,
                      0);
    g_scan_buffer = mmap(NULL, SCAN_CHUNK + WINDOW_LEN, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_op_stack == MAP_FAILED || g_scan_buffer == MAP_FAILED) die("mmap: %s", strerror(errno));
    g_memory_fd = open("/proc/self/mem", O_RDONLY);
    if (g_memory_fd < 0) die("open /proc/self/mem: %s", strerror(errno));

    sha512_self_test();
    load_allowlist(argv[1]);
    printf("library profile: %s\n", pqhs_profile_name());
    run_controls();
    for (size_t i = 0; i < sizeof(OPERATIONS) / sizeof(OPERATIONS[0]); i++) run_operation(i);

    unsigned stale = 0;
    for (size_t i = 0; i < g_allowed_count; i++) {
        if (g_allowed[i].matched) continue;
        stale++;
        printf("STALE allowlist entry, no residue matches it: %s %s %s\n", g_allowed[i].operation,
               g_allowed[i].needle, g_allowed[i].where);
    }
    /* The number of bytes read is left out: it follows the layout of the
     * address space, which changes from run to run, and the output of two
     * runs should compare equal. A scan that read nothing would have failed
     * the controls. */
    printf("%u scans, %llu bytes unreadable\n", g_scan_count,
           (unsigned long long)g_bytes_unreadable);
    printf("residue: %u allowlisted, %u not allowlisted, %u stale allowlist entries\n",
           g_residue_allowed, g_residue_new, stale);
    if (g_residue_new != 0) {
        printf("FAIL: the library left secret material that is not on the allowlist\n");
        return 1;
    }
    printf("PASS\n");
    return 0;
}
