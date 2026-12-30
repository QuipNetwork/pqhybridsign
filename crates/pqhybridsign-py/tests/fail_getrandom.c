/* SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Test-only LD_PRELOAD shim. While the environment variable
 * PQHS_TEST_FAIL_ENTROPY is set, the getrandom system call fails with EIO,
 * through both the libc wrapper and the raw syscall() entry. That is the only
 * way a Python test can make the operating-system random source report a
 * failure. The switch is an environment variable so the interpreter can start
 * normally, since it reads the same source for its hash seed. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/types.h>

static int entropy_fails(void) { return getenv("PQHS_TEST_FAIL_ENTROPY") != NULL; }

long syscall(long number, ...) {
    static long (*real)(long, ...) = NULL;
    if (!real) real = (long (*)(long, ...))dlsym(RTLD_NEXT, "syscall");
    va_list ap;
    va_start(ap, number);
    long a = va_arg(ap, long), b = va_arg(ap, long), c = va_arg(ap, long);
    long d = va_arg(ap, long), e = va_arg(ap, long), f = va_arg(ap, long);
    va_end(ap);
    if (number == SYS_getrandom && entropy_fails()) {
        errno = EIO;
        return -1;
    }
    return real(number, a, b, c, d, e, f);
}

ssize_t getrandom(void *buf, size_t len, unsigned int flags) {
    static ssize_t (*real)(void *, size_t, unsigned int) = NULL;
    if (!real) real = (ssize_t (*)(void *, size_t, unsigned int))dlsym(RTLD_NEXT, "getrandom");
    if (entropy_fails()) {
        errno = EIO;
        return -1;
    }
    return real(buf, len, flags);
}
