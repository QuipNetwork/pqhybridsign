/* SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Looks for secret key material that the linked release library leaves in
 * process memory after a call returns and the caller has wiped its own
 * buffers. A source-level argument that a value is zeroized does not cover
 * what the optimizer and the dependencies do, so this runs against the
 * library a C integrator links.
 *
 * For each operation, which is one library call:
 *
 *   1. Prepare. Generate the secret inputs, and run the library once to
 *      learn the secret values the operation derives. Every such value
 *      becomes a set of needles: 16-byte windows spread over the value, so a
 *      partial copy is caught as well as a whole one.
 *   2. Scrub. Fill the operation stack with a marker byte, zero every freed
 *      heap block and the dead part of the main stack, then scan once to
 *      prove the needles survive only in the caller's own buffers.
 *   3. Run the operation, on a stack of its own.
 *   4. Measure the operation stack, then scan. Every needle the caller
 *      holds must be found in the caller's buffers, which proves the needle
 *      and the scan are both real.
 *   5. Wipe the caller's buffers and scan again. Anything found now is
 *      residue the library left behind.
 *
 * The library erases the stack below each secret-handling call before the
 * call returns (crates/pqhybridsign-abi/src/stack.rs). Step 4 checks that
 * directly, for every byte and not only for the values that have a needle.
 * After the call the operation stack must read, from the call downward: at
 * most UNERASED_MAX bytes of frames that were not erased, then zeros, then
 * at most BELOW_MAX bytes, then the marker. A call that goes deeper than the
 * wipe reaches leaves bytes below the zeros, and a call with no wipe leaves
 * no zeros, so either one fails the run.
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
 * residue-allowlist.txt names each copy that this workspace cannot erase,
 * with its reason. Residue that is not on the list fails the run, and a
 * list entry that matches nothing is reported as stale. A stack finding of
 * step 4 cannot be listed.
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
/* The byte the operation stack holds before a call. A byte that still has
 * this value after the call was never written. */
#define STACK_FILL 0xa5

static uint8_t *g_op_stack;
static ucontext_t g_main_context;
static ucontext_t g_op_context;
static void (*g_op_function)(void);
/* The lowest address of the padding. Every frame of a call is below it, so
 * stack depths are measured down from here. */
static uintptr_t g_op_floor;

static void op_stack_entry(void) {
    volatile uint8_t pad[OP_STACK_PAD];
    pad[0] = 0;
    pad[OP_STACK_PAD - 1] = 0;
    g_op_floor = (uintptr_t)&pad[0];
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

/* What a call left on the operation stack. The library erases the stack
 * its secret-handling calls used, so from the call downward the stack reads:
 * frames that were not erased, then the erased region, which is all zeros,
 * then the few bytes the erasing function itself left, then STACK_FILL. */
struct stack_use {
    size_t written;  /* depth of the deepest byte that no longer holds STACK_FILL */
    size_t below;    /* bytes written below the erased region */
    size_t erased;   /* size of the erased region */
    size_t unerased; /* depth of the top of the erased region */
};

/* The shortest run of zeros that counts as the erased region. */
#define ERASED_MIN 4096
/* The most stack a call may leave unerased, counted down from the call.
 * These are the frames of the C entry point and of the wrappers above the
 * wipe, which hold pointers, lengths and return addresses. The largest seen
 * is 0x1c2. A larger figure means a frame with real work in it has moved
 * above the wipe. */
#define UNERASED_MAX 1024
/* The most a call may write below the erased region: the return address
 * that the erasing function's own call to memset leaves. More than that
 * means the call went deeper than the wipe reaches. */
#define BELOW_MAX 8

static struct stack_use measure_op_stack(void) {
    struct stack_use use = {0, 0, 0, 0};
    const uint8_t *floor = (const uint8_t *)g_op_floor;
    const uint8_t *deepest = g_op_stack;
    while (deepest < floor && *deepest == STACK_FILL) deepest++;
    use.written = (size_t)(floor - deepest);
    /* The lowest run of at least ERASED_MIN zeros. */
    const uint8_t *run = deepest;
    for (const uint8_t *p = deepest; p <= floor; p++) {
        if (p < floor && *p == 0) continue;
        if ((size_t)(p - run) >= ERASED_MIN) {
            /* Every wipe depth is a whole multiple of ERASED_MIN, so the
             * region is counted in those units. A byte just above it that
             * happens to be zero, in a saved pointer, then changes no
             * figure from one run or one linkage to the next. */
            use.below = (size_t)(run - deepest);
            use.erased = (size_t)(p - run) / ERASED_MIN * ERASED_MIN;
            use.unerased = (size_t)(floor - run) - use.erased;
            return use;
        }
        run = p + 1;
    }
    use.unerased = use.written;
    return use;
}

static void scrub_all(void) {
    memset(g_op_stack, STACK_FILL, OP_STACK_SIZE);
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
        bool uniform = true;
        for (size_t j = 0; j < WINDOW_LEN; j++) {
            candidate.masked[j] = value[offset + j] ^ NEEDLE_MASK;
            if (value[offset + j] != value[offset]) uniform = false;
        }
        /* The scan skips memory that holds one byte value throughout. */
        if (uniform) die("needle %s has a window of one repeated byte", name);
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
        if (address < g_op_floor) {
            snprintf(hit->place, sizeof(hit->place), "operation stack, 0x%zx below the call",
                     (size_t)(g_op_floor - address));
        } else {
            snprintf(hit->place, sizeof(hit->place), "operation stack, 0x%zx above the call",
                     (size_t)(address - g_op_floor));
        }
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

/* The byte value that all of p[0..n) holds, or -1 if it holds more than one. */
static int uniform_byte(const uint8_t *p, size_t n) {
    return memcmp(p, p + 1, n - 1) == 0 ? p[0] : -1;
}

/* Search [lo, hi) of this process's memory for every needle. */
static void scan_span(uintptr_t lo, uintptr_t hi, uintptr_t map_lo, const char *map_name) {
    /* `carry` bytes at the start of the buffer are the masked tail of the
     * previous chunk, so a needle that straddles two chunks is found. */
    size_t carry = 0;
    int carry_fill = -1; /* the one unmasked byte value the carry holds, if it has one */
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
            continue;
        }
        uint8_t *fresh = g_scan_buffer + carry;
        size_t fresh_len = (size_t)got;
        int fresh_fill = uniform_byte(fresh, fresh_len);
        at += fresh_len;
        /* No needle window is one repeated byte, so memory that holds one
         * byte value throughout holds no needle. This skips the zero pages
         * and the untouched part of the operation stack. */
        if (fresh_fill >= 0 && (carry == 0 || carry_fill == fresh_fill)) {
            carry = fresh_len < WINDOW_LEN - 1 ? fresh_len : WINDOW_LEN - 1;
            memset(g_scan_buffer, fresh_fill ^ NEEDLE_MASK, carry);
            carry_fill = fresh_fill;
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
        carry_fill = fresh_fill >= 0 && fresh_len >= keep ? fresh_fill : -1;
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

/* The header of the heap block that holds `address`, or NULL. */
static const struct block *heap_block_at(uintptr_t address) {
    if (!inside(address, g_arena, g_arena_high)) return NULL;
    size_t target = (size_t)(address - (uintptr_t)g_arena);
    for (size_t at = 0; at < g_arena_high;) {
        const struct block *header = (const struct block *)(g_arena + at);
        size_t payload = at + sizeof(struct block);
        if (target >= payload && target < payload + header->size) return header;
        at = payload + header->size;
    }
    return NULL;
}

/* With RESIDUE_TRACE set, print the size of the heap block that holds a
 * hit, which narrows down the type that was allocated. */
static void trace_heap_hit(const struct hit *hit) {
    const struct block *header = hit->where == WHERE_HEAP ? heap_block_at(hit->address) : NULL;
    if (header == NULL) return;
    printf("        %s block of %zu bytes, at +%zu in it\n", header->live ? "live" : "freed",
           header->size, (size_t)(hit->address - (uintptr_t)(header + 1)));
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
/* A 24-word BIP-39 test vector. It lives in read-only data, which the scan
 * does not read. */
static const char PHRASE[] =
    "void come effort suffer camp survey warrior heavy shoot primary clutch crush "
    "open amazing screen patrol group space point ten exist slush involve unfold";
static const char PASSWORD[] = "Nq7#residue-check-passphrase-v3Rk!";

static struct {
    uint8_t suite;
    size_t sk_len, pk_len, proof_len;
    const char *path;
    uint32_t account;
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
    g_rc = pqhs_pq_seed(g_call.suite, g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN, g_call.account, 5,
                        g_secret.out, PQHS_ROOT_SEED_LEN);
}

static void call_bip44_seed(void) {
    g_rc = pqhs_ed25519_bip44_seed(g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN, g_call.account, 5,
                                   g_secret.out, PQHS_ROOT_SEED_LEN);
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

/* When set, `journal_commit` reports that nothing was stored. */
static int g_journal_fails;

static int journal_commit(void *ctx, uint32_t leaf) {
    (void)ctx;
    if (g_journal_fails) return 1;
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

/* An in-memory stateless budget store, as in main.c. The key it files a
 * count under is a public digest, so it is not a needle. */
static uint8_t g_budget_key[PQHS_BUDGET_KEY_LEN];
static uint64_t g_budget_count;
static int g_have_budget_entry;
/* When set, `budget_record` reports that nothing was stored. */
static int g_budget_fails;

static int budget_consumed(void *ctx, const uint8_t *key, size_t key_len, uint64_t *out) {
    (void)ctx;
    if (key_len != PQHS_BUDGET_KEY_LEN) return 1;
    /* Material never tracked has a count of zero. A nonzero return is a
     * read failure. */
    if (!g_have_budget_entry || memcmp(key, g_budget_key, key_len) != 0) {
        *out = 0;
        return 0;
    }
    *out = g_budget_count;
    return 0;
}

static int budget_record(void *ctx, const uint8_t *key, size_t key_len, uint64_t count) {
    (void)ctx;
    if (g_budget_fails || key_len != PQHS_BUDGET_KEY_LEN) return 1;
    memcpy(g_budget_key, key, key_len);
    g_budget_count = count;
    g_have_budget_entry = 1;
    return 0;
}

static const PqhsStatelessBudget BUDGET = {
    .ctx = NULL,
    .consumed = budget_consumed,
    .record = budget_record,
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
    g_journal_fails = 0;
    g_have_budget_entry = 0;
    g_budget_fails = 0;
    g_rc = pqhs_key_identity(g_call.suite, g_public.pk, g_call.pk_len, identity, sizeof(identity));
    if (g_rc == PQHS_OK) g_rc = pqhs_adopt_key(&JOURNAL, identity, sizeof(identity));
}

static void call_sign_stateful(void) {
    g_rc = pqhs_sign_stateful(g_call.suite, g_secret.sk, g_call.sk_len, &JOURNAL, MESSAGE,
                              sizeof(MESSAGE), NULL, 0, g_secret.sk_next, g_call.sk_len,
                              g_public.sig, sizeof(g_public.sig), &g_public.sig_len);
}

static void call_sign_stateless(void) {
    g_rc = pqhs_sign_stateless(g_call.suite, g_secret.sk, g_call.sk_len, &BUDGET, MESSAGE,
                               sizeof(MESSAGE), NULL, 0, g_public.sig, sizeof(g_public.sig),
                               &g_public.sig_len);
}

/* The identity is a digest of the public key, so it goes to a public buffer. */
static void call_key_identity_from_secret_key(void) {
    g_rc = pqhs_key_identity_from_secret_key(g_call.suite, g_secret.sk, g_call.sk_len,
                                             g_public.pk, PQHS_KEY_IDENTITY_LEN);
}

/* A handle keeps its key on the heap until it is freed. An operation that
 * leaves one open has it freed by `release_handles` before the last scan. */
static PqhsStatefulKey *g_handle;
static PqhsVrfKey *g_vrf_key;

static void call_handle_open(void) {
    g_rc = pqhs_stateful_key_open(g_call.suite, g_secret.sk, g_call.sk_len, &g_handle);
}

static void call_handle_sign(void) {
    g_rc = pqhs_stateful_key_sign(g_handle, &JOURNAL, MESSAGE, sizeof(MESSAGE), NULL, 0,
                                  g_public.sig, sizeof(g_public.sig), &g_public.sig_len);
}

static void call_handle_sign_stateless(void) {
    g_rc = pqhs_stateful_key_sign_stateless(g_handle, &BUDGET, MESSAGE, sizeof(MESSAGE), NULL, 0,
                                            g_public.sig, sizeof(g_public.sig),
                                            &g_public.sig_len);
}

static void call_handle_export(void) {
    size_t written = 0;
    g_rc = pqhs_stateful_key_export(g_handle, g_secret.sk_next, g_call.sk_len, &written);
}

static void call_handle_free(void) {
    pqhs_stateful_key_free(g_handle);
    g_handle = NULL;
    g_rc = PQHS_OK;
}

static void call_vrf_key_derive(void) {
    g_rc = pqhs_vrf_key_derive(g_call.suite, g_secret.seed, PQHS_ROOT_SEED_LEN, g_public.pk,
                               g_call.pk_len, &g_vrf_key);
}

static void call_vrf_prove_stateless(void) {
    g_rc = pqhs_vrf_prove_stateless(g_vrf_key, &BUDGET, MESSAGE, sizeof(MESSAGE), g_public.sig,
                                    sizeof(g_public.sig), &g_public.sig_len);
}

/* The proof is the one a prepare step left in g_public.sig. */
static void call_vrf_make_bytes(void) {
    g_rc = pqhs_vrf_make_bytes(g_call.suite, g_public.pk, g_call.pk_len, MESSAGE, sizeof(MESSAGE),
                               g_public.sig, g_public.sig_len, CONTEXT, sizeof(CONTEXT),
                               g_secret.out, PQHS_VRF_OUTPUT_LEN);
}

static void call_vrf_key_free(void) {
    pqhs_vrf_key_free(g_vrf_key);
    g_vrf_key = NULL;
    g_rc = PQHS_OK;
}

/* Free the handles an operation left open. This runs on the main stack, so
 * it does not disturb what the operation left on the operation stack. */
static void release_handles(void) {
    pqhs_stateful_key_free(g_handle);
    g_handle = NULL;
    pqhs_vrf_key_free(g_vrf_key);
    g_vrf_key = NULL;
}

/* Error paths. Each one is a single call that fails, most of them after
 * the library has started to work on a secret, so the scan covers what an
 * error return leaves behind. */

static void call_sign_short_key(void) {
    g_rc = pqhs_sign_deterministic(g_call.suite, g_secret.sk, g_call.sk_len - 1, MESSAGE,
                                   sizeof(MESSAGE), CONTEXT, sizeof(CONTEXT), NONCE, sizeof(NONCE),
                                   g_public.sig, sizeof(g_public.sig), &g_public.sig_len);
}

static void call_keygen_short_output(void) {
    g_rc = pqhs_keygen_from_seed(g_call.suite, g_secret.seed, PQHS_ROOT_SEED_LEN, g_secret.sk,
                                 g_call.sk_len - 1, g_public.pk, g_call.pk_len);
}

static void call_vrf_prove_small_output(void) {
    g_rc = pqhs_vrf_prove_deterministic(g_call.suite, g_secret.sk, g_call.sk_len, MESSAGE,
                                        sizeof(MESSAGE), g_public.sig, g_call.proof_len - 1,
                                        &g_public.sig_len);
}

static void call_handle_open_short_key(void) {
    g_rc = pqhs_stateful_key_open(g_call.suite, g_secret.sk, g_call.sk_len - 1, &g_handle);
}

/* Run a library call on the operation stack and require the result `want`. */
static void expect(void (*call)(void), const char *what, int want) {
    on_op_stack(call);
    if (g_rc != want) {
        die("%s: rc=%d (%s), expected %d", what, g_rc, pqhs_error_message(g_rc), want);
    }
}

/* Run a library call whose result the preparation needs. */
static void must(void (*call)(void), const char *what) { expect(call, what, PQHS_OK); }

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
}

/* Learn the output of `call` as a needle, then wipe it. */
static void learn_output(void (*call)(void), const char *name, size_t len, bool held) {
    must(call, name);
    needle_add(name, g_secret.out, len, held);
    explicit_bzero(g_secret.out, sizeof(g_secret.out));
}

/* A FN-DSA key whose header byte is wrong. The byte is in no needle. */
static void prepare_bad_key(void) {
    prepare_key();
    g_secret.sk[64] ^= 0xff;
}

static void prepare_journal_fails(void) {
    prepare_key();
    g_journal_fails = 1;
}

static void prepare_budget_fails(void) {
    prepare_key();
    g_budget_fails = 1;
}

static void prepare_root_seed(void) {
    fill_random(g_secret.seed, PQHS_ROOT_SEED_LEN);
    needle_add("root-seed", g_secret.seed, PQHS_ROOT_SEED_LEN, true);
}

/* An open handle on the key in g_secret.sk, which stays there. */
static void prepare_handle(void) {
    prepare_key();
    must(call_handle_open, "handle open");
}

/* A handle on the VRF key of a root seed, which stays in g_secret.seed. The
 * key itself is derived inside the library and has no name here. */
static void prepare_vrf_key(void) {
    prepare_root_seed();
    must(call_vrf_key_derive, "vrf key derive");
}

/* A proof to derive output bytes from. A caller may use those bytes as a
 * secret, so the output is a needle. The verifier takes no secret key, and
 * the key that made the proof is wiped or freed first. */
static void make_vrf_output(bool held) {
    if (g_call.suite >= 5) {
        prepare_vrf_key();
        must(call_vrf_prove_stateless, "vrf prove stateless");
        must(call_vrf_key_free, "vrf key free");
    } else {
        fill_random(g_secret.seed, PQHS_ROOT_SEED_LEN);
        must(call_keygen, "keygen");
        must(call_vrf_prove_deterministic, "vrf prove");
        explicit_bzero(g_secret.seed, sizeof(g_secret.seed));
        explicit_bzero(g_secret.sk, sizeof(g_secret.sk));
    }
    learn_output(call_vrf_make_bytes, "vrf-output", PQHS_VRF_OUTPUT_LEN, held);
}

static void prepare_vrf_output(void) { make_vrf_output(true); }

/* The last proof byte is changed, so the proof does not verify and the
 * caller's buffer ends with zeros in it. */
static void prepare_vrf_output_bad_proof(void) {
    make_vrf_output(false);
    g_public.sig[g_public.sig_len - 1] ^= 1;
}

static void prepare_bip39_root(void) {
    load_phrase();
    learn_output(call_bip39_root, "bip39-root-seed", PQHS_BIP39_ROOT_SEED_LEN, true);
}

/* The last word is changed, so the checksum is wrong. */
static void prepare_bip39_bad_checksum(void) {
    static const char WORD[] = "void";
    load_phrase();
    char *last = strrchr(g_secret.phrase, ' ') + 1;
    memcpy(last, WORD, sizeof(WORD));
    g_needle_count = 0;
    needle_add("mnemonic", (const uint8_t *)g_secret.phrase, strlen(g_secret.phrase), true);
    needle_add("mnemonic-password", (const uint8_t *)g_secret.password, sizeof(PASSWORD) - 1,
               true);
}

static void prepare_pq_seed(void) {
    fill_random(g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN);
    needle_add("bip39-root-seed", g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN, true);
    g_call.account = 3;
    learn_output(call_pq_seed, "pq-hd-seed", PQHS_ROOT_SEED_LEN, true);
}

/* An account of 2^31 is out of range. */
static void prepare_pq_seed_bad_account(void) {
    fill_random(g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN);
    needle_add("bip39-root-seed", g_secret.seed, PQHS_BIP39_ROOT_SEED_LEN, true);
    g_call.account = (uint32_t)1 << 31;
}

static void prepare_bip44_seed(void) {
    g_call.account = 3;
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

/* A soft junction after a hard one. The library refuses the path. */
static void prepare_substrate_bad_path(void) {
    load_phrase();
    g_call.path = "";
    learn_output(call_substrate_sr25519, "substrate-mini-secret", PQHS_ROOT_SEED_LEN, false);
    g_call.path = "//polkadot";
    learn_output(call_substrate_sr25519, "substrate-first-junction", PQHS_ROOT_SEED_LEN, false);
    g_call.path = "//polkadot/soft";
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
    learn_output(call_hard_junction_path, "child-seed", PQHS_ROOT_SEED_LEN, true);
}

struct operation {
    const char *name;
    uint8_t suite; /* 0 when the operation takes no suite */
    void (*prepare)(void);
    void (*run)(void);
    int want; /* the result `run` must end with: not PQHS_OK for an error path */
};

#define LATTICE(name, prepare, run) \
    {name "/ED-ML-44", 1, prepare, run, PQHS_OK}, {name "/ED-FN-512", 2, prepare, run, PQHS_OK}, \
    {name "/SR-ML-44", 3, prepare, run, PQHS_OK}, {name "/SR-FN-512", 4, prepare, run, PQHS_OK}
#define STATEFUL(name, prepare, run, want) \
    {name "/ED-SH", 5, prepare, run, want}, {name "/SR-SH", 6, prepare, run, want}

static const struct operation OPERATIONS[] = {
    LATTICE("keygen", prepare_keygen, call_keygen),
    LATTICE("keygen-components", prepare_keygen_components, call_keygen_components),
    LATTICE("sign-deterministic", prepare_key, call_sign_deterministic),
    LATTICE("sign-hedged", prepare_key, call_sign),
    LATTICE("vrf-prove-deterministic", prepare_key, call_vrf_prove_deterministic),
    LATTICE("vrf-prove-hedged", prepare_key, call_vrf_prove),
    STATEFUL("keygen-stateful", prepare_keygen, call_keygen_stateful, PQHS_OK),
    STATEFUL("sign-stateful", prepare_key, call_sign_stateful, PQHS_OK),
    STATEFUL("sign-stateless", prepare_key, call_sign_stateless, PQHS_OK),
    STATEFUL("key-identity-from-secret-key", prepare_key, call_key_identity_from_secret_key,
             PQHS_OK),
    STATEFUL("handle-open", prepare_key, call_handle_open, PQHS_OK),
    STATEFUL("handle-sign", prepare_handle, call_handle_sign, PQHS_OK),
    STATEFUL("handle-sign-stateless", prepare_handle, call_handle_sign_stateless, PQHS_OK),
    STATEFUL("handle-export", prepare_handle, call_handle_export, PQHS_OK),
    STATEFUL("handle-free", prepare_handle, call_handle_free, PQHS_OK),
    STATEFUL("vrf-key-derive", prepare_root_seed, call_vrf_key_derive, PQHS_OK),
    STATEFUL("vrf-prove-stateless", prepare_vrf_key, call_vrf_prove_stateless, PQHS_OK),
    STATEFUL("vrf-key-free", prepare_vrf_key, call_vrf_key_free, PQHS_OK),
    LATTICE("vrf-make-bytes", prepare_vrf_output, call_vrf_make_bytes),
    STATEFUL("vrf-make-bytes", prepare_vrf_output, call_vrf_make_bytes, PQHS_OK),
    {"bip39-root-seed", 0, prepare_bip39_root, call_bip39_root, PQHS_OK},
    {"pq-seed", 1, prepare_pq_seed, call_pq_seed, PQHS_OK},
    {"ed25519-bip44-seed", 0, prepare_bip44_seed, call_bip44_seed, PQHS_OK},
    {"substrate-sr25519-seed", 0, prepare_substrate_sr25519, call_substrate_sr25519, PQHS_OK},
    {"substrate-ed25519-seed", 0, prepare_substrate_ed25519, call_substrate_ed25519, PQHS_OK},
    {"hard-junction", 0, prepare_hard_junction, call_hard_junction, PQHS_OK},
    {"hard-junction-path", 0, prepare_hard_junction_path, call_hard_junction_path, PQHS_OK},

    /* Error paths. */
    {"error/keygen-short-output/ED-ML-44", 1, prepare_root_seed, call_keygen_short_output,
     PQHS_ERR_BAD_LENGTH},
    {"error/sign-short-key/ED-ML-44", 1, prepare_key, call_sign_short_key, PQHS_ERR_BAD_LENGTH},
    {"error/sign-short-key/SR-ML-44", 3, prepare_key, call_sign_short_key, PQHS_ERR_BAD_LENGTH},
    {"error/sign-bad-key/ED-FN-512", 2, prepare_bad_key, call_sign_deterministic,
     PQHS_ERR_COMPONENT_FAILURE},
    {"error/sign-bad-key/SR-FN-512", 4, prepare_bad_key, call_sign, PQHS_ERR_COMPONENT_FAILURE},
    {"error/vrf-prove-small-output/ED-ML-44", 1, prepare_key, call_vrf_prove_small_output,
     PQHS_ERR_OUTPUT_BUFFER_TOO_SMALL},
    {"error/vrf-prove-bad-key/ED-FN-512", 2, prepare_bad_key, call_vrf_prove,
     PQHS_ERR_COMPONENT_FAILURE},
    {"error/vrf-make-bytes-bad-proof/ED-ML-44", 1, prepare_vrf_output_bad_proof,
     call_vrf_make_bytes, PQHS_ERR_INVALID_PROOF},
    {"error/vrf-make-bytes-bad-proof/SR-FN-512", 4, prepare_vrf_output_bad_proof,
     call_vrf_make_bytes, PQHS_ERR_INVALID_PROOF},
    STATEFUL("error/sign-stateful-journal-fails", prepare_journal_fails, call_sign_stateful,
             PQHS_ERR_JOURNAL_FAILED),
    STATEFUL("error/sign-stateless-budget-fails", prepare_budget_fails, call_sign_stateless,
             PQHS_ERR_BUDGET_STORE_FAILED),
    {"error/handle-open-short-key/ED-SH", 5, prepare_key, call_handle_open_short_key,
     PQHS_ERR_BAD_LENGTH},
    {"error/bip39-root-seed-bad-checksum", 0, prepare_bip39_bad_checksum, call_bip39_root,
     PQHS_ERR_INVALID_MNEMONIC},
    {"error/pq-seed-bad-account", 1, prepare_pq_seed_bad_account, call_pq_seed,
     PQHS_ERR_HD_INDEX_OUT_OF_RANGE},
    {"error/substrate-sr25519-seed-bad-path", 0, prepare_substrate_bad_path,
     call_substrate_sr25519, PQHS_ERR_INVALID_DERIVATION_PATH},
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
static unsigned g_stack_failures;

/* The stack findings name no secret, so no allowlist entry can excuse one:
 * they say the wipe is missing, too shallow or too far down the call
 * chain, and each of those is fixed in this workspace. */
static void report_stack(const char *operation, struct stack_use stack) {
    if (stack.below > BELOW_MAX) {
        g_stack_failures++;
        printf("  UNERASED %s: the call wrote 0x%zx bytes of stack below the erased region.\n"
               "           It used 0x%zx bytes. Raise the depth for this operation in\n"
               "           crates/pqhybridsign-abi/src/stack.rs, by the rule given there.\n",
               operation, stack.below, stack.written);
    }
    if (stack.unerased > UNERASED_MAX) {
        g_stack_failures++;
        printf("  UNERASED %s: 0x%zx bytes of stack below the call are not erased, and the\n"
               "           limit is 0x%x. The call is not wrapped in the stack wipe, or a frame\n"
               "           above the wipe has grown.\n",
               operation, stack.unerased, UNERASED_MAX);
    }
}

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
            trace_heap_hit(hit);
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
        /* An open handle holds its key in a live heap block. */
        bool in_handle = where == WHERE_HEAP && (g_handle != NULL || g_vrf_key != NULL) &&
                         heap_block_at(g_hits[i].address) != NULL &&
                         heap_block_at(g_hits[i].address)->live;
        if (in_handle) continue;
        if (where == WHERE_OP_STACK || where == WHERE_MAIN_STACK || where == WHERE_HEAP) {
            die("%s: %s is still in scrubbed memory at %s", operation->name,
                g_needles[g_hits[i].needle].name, g_hits[i].place);
        }
    }

    expect(operation->run, operation->name, operation->want);
    struct stack_use stack = measure_op_stack();
    scan();
    for (size_t n = 0; n < g_needle_count; n++) {
        if (g_needles[n].held && hits_in(n, WHERE_CALLER) == 0) {
            die("%s: %s+%zu is not in the caller's buffers before the wipe", operation->name,
                g_needles[n].name, g_needles[n].offset);
        }
    }

    release_handles();
    wipe_secrets();
    scan();
    printf("%-42s %3zu needles, %3zu window copies left, stack 0x%zx used, 0x%zx erased, "
           "0x%zx above it, 0x%zx below it\n",
           operation->name, g_needle_count, g_hit_count, stack.written, stack.erased,
           stack.unerased, stack.below);
    report_stack(operation->name, stack);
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
    printf("residue: %u allowlisted, %u not allowlisted, %u stale allowlist entries, "
           "%u stack findings\n",
           g_residue_allowed, g_residue_new, stale, g_stack_failures);
    if (g_residue_new != 0) {
        printf("FAIL: the library left secret material that is not on the allowlist\n");
    }
    if (g_stack_failures != 0) {
        printf("FAIL: the library left stack that it did not erase\n");
    }
    if (g_residue_new != 0 || g_stack_failures != 0) return 1;
    printf("PASS\n");
    return 0;
}
