/* The debugger's fixture (binbun-debugger's tests): a breakpoint at
 * parse_header with the input in its first argument, a signal the program
 * handles itself, a chain of three calls (frames with depth), and, with
 * `crash`, a fault at a known address; with `crash-libc`, a fault inside
 * libc's memset, called from fault_in_libc. */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static char buffer[4096];
static volatile sig_atomic_t alarmed;
/* Read through volatiles: GCC neither stores in place of the call nor
 * sees the address. */
static void *volatile low = (void *)0x10;
static volatile size_t low_size = 64;

static void on_alarm(int signal) {
    (void)signal;
    alarmed = 1;
}

/* The first line's length, or the input's if it has none. */
__attribute__((noinline)) size_t parse_header(const char *buf, size_t n) {
    const char *end = memchr(buf, '\n', n);
    return end ? (size_t)(end - buf) : n;
}

/* The chain: each one a frame of its own (noipa: neither inlined, cloned
 * nor tail-called, as the work after each call keeps them), level_two
 * with a frame of locals. */
__attribute__((noipa)) int level_three(int x) {
    return x * 3;
}

__attribute__((noipa)) int level_two(int x) {
    volatile int scratch[16];
    for (int i = 0; i < 16; i++)
        scratch[i] = x + i;
    return level_three(scratch[x & 15]) + 1;
}

__attribute__((noipa)) int level_one(int x) {
    return level_two(x + 1) + 2;
}

/* memset faults inside libc; the barrier after it keeps the call a call
 * (not a jump), so this function is its caller's frame. */
__attribute__((noipa)) void fault_in_libc(void) {
    memset(low, 0, low_size);
    __asm__ volatile("" ::: "memory");
}

int main(int argc, char **argv) {
    size_t n = 0;
    ssize_t got;
    while (n < sizeof buffer && (got = read(0, buffer + n, sizeof buffer - n)) > 0)
        n += (size_t)got;
    size_t header = parse_header(buffer, n);
    if (level_one((int)n) < 0)
        puts("negative");
    signal(SIGALRM, on_alarm);
    raise(SIGALRM);
    if (alarmed)
        puts("alarm");
    if (argc > 1 && strcmp(argv[1], "crash") == 0)
        *(volatile int *)0x10 = 1;
    if (argc > 1 && strcmp(argv[1], "crash-libc") == 0)
        fault_in_libc();
    printf("header %zu of %zu\n", header, n);
    return 3;
}
