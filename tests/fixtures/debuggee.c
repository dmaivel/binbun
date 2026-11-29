/* The debugger's fixture (binbun-debugger's tests): a breakpoint at
 * parse_header with the input in its first argument, a signal the program
 * handles itself, a chain of three calls (frames with depth), and, with
 * `crash`, a fault at a known address; with `crash-libc`, a fault inside
 * libc's memset, called from fault_in_libc. With `dynamic`, a frame sized
 * at run time (a VLA: its stack pointer known only through rbp) between a
 * caller keeping a value in rbx across the call and a leaf; with `pops`, a
 * call whose callee pops its stack argument (`ret 8`); with `fail`, a call
 * that does not return. With `values`, the request's first line parsed
 * into a struct in its caller's frame and read through a pointer, its
 * codes weighed one call each (the debugger's typed values); with
 * `reuse`, one stack slot holding two values one after the other; with
 * `heap`, three blocks of known sizes allocated (one through the wrapper
 * xmalloc, freed through xfree), written, one freed and looked at before
 * and after (the debugger's allocation tracking). Built
 * at -O2, and at -O0 with debug information (every local in a slot). */
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

/* The dynamic chain: keeps_rbx keeps its value in rbx across its call;
 * dynamic_frame's frame is a VLA's (rsp moved by a register, rbp its
 * base), and it keeps a value of its own in rbx (saving the caller's)
 * across its call of dynamic_leaf. */
__attribute__((noipa)) int dynamic_leaf(volatile int *values, int n) {
    return values[n] + 1;
}

__attribute__((noipa)) int dynamic_frame(int n) {
    volatile int values[n + 1];
    for (int i = 0; i <= n; i++)
        values[i] = i * 3;
    int kept = n * 11;
    int got = dynamic_leaf(values, n);
    return kept + got + values[0];
}

__attribute__((noipa)) long keeps_rbx(long x) {
    long kept = x * 5 + 3;
    long got = dynamic_frame((int)(x & 15));
    return kept ^ got;
}

/* A callee that pops its stack argument on return (`ret 8`, as a
 * callee-pops convention's would), and a caller pushing it one: the
 * caller's stack pointer after the call is above where it was at it. */
long pushes_argument(long x);
__asm__(
    ".text\n"
    ".globl pops_argument\n"
    ".type pops_argument, @function\n"
    "pops_argument:\n"
    "    movq 8(%rsp), %rax\n"
    "    addq $1, %rax\n"
    "    ret $8\n"
    ".size pops_argument, .-pops_argument\n"
    ".globl pushes_argument\n"
    ".type pushes_argument, @function\n"
    "pushes_argument:\n"
    "    pushq %rdi\n"
    "    call pops_argument\n"
    "    ret\n"
    ".size pushes_argument, .-pushes_argument\n");

/* Does not return. */
__attribute__((noipa, noreturn)) void fail(const char *why) {
    fputs(why, stderr);
    exit(2);
}

/* The values chain: describe_request keeps a request in its frame and
 * passes its address; count_request reads it through the pointer and
 * weighs each code with a call (its caller read at the call). */
struct request {
    const char *buf;
    size_t len;
    int codes[4];
};

__attribute__((noipa)) int weigh(int code, int scale) {
    return code * scale;
}

__attribute__((noipa)) long count_request(const struct request *req, int scale) {
    long total = 0;
    for (int i = 0; i < 4; i++)
        total += weigh(req->codes[i], scale);
    return total + req->codes[req->len & 3];
}

__attribute__((noipa)) long describe_request(const char *buf, size_t n) {
    struct request req;
    req.buf = buf;
    req.len = parse_header(buf, n);
    for (int i = 0; i < 4; i++)
        req.codes[i] = (int)req.len + i;
    return count_request(&req, 2);
}

/* One stack slot (rsp+8) holding 3x across a call, then weigh(3x, 5) +
 * 3x across another; rbx saved above it. */
long reuses_slot(long x);
__asm__(
    ".text\n"
    ".globl reuses_slot\n"
    ".type reuses_slot, @function\n"
    "reuses_slot:\n"
    "    pushq %rbx\n"
    "    subq $16, %rsp\n"
    "    leaq (%rdi,%rdi,2), %rax\n"
    "    movq %rax, 8(%rsp)\n"
    "    movl %eax, %edi\n"
    "    movl $5, %esi\n"
    "    call weigh\n"
    "    cltq\n"
    "    addq 8(%rsp), %rax\n"
    "    movq %rax, 8(%rsp)\n"
    "    movl %eax, %edi\n"
    "    movl $7, %esi\n"
    "    call weigh\n"
    "    cltq\n"
    "    addq 8(%rsp), %rax\n"
    "    addq $16, %rsp\n"
    "    popq %rbx\n"
    "    ret\n"
    ".size reuses_slot, .-reuses_slot\n");

/* The heap chain: 24 bytes by xmalloc (malloc's wrapper: its result and
 * its size passed through), 100 by calloc (25 ints), 4000 by malloc, each
 * written; the calloc'd block shown to heap_seen (a stop with the block in
 * its first argument) before and after its free; the first freed by
 * xfree (free's wrapper). */
static volatile int frees;

__attribute__((noipa)) void *xmalloc(size_t size) {
    void *block = malloc(size);
    if (!block)
        abort();
    return block;
}

__attribute__((noipa)) void xfree(void *block) {
    free(block);
    frees++;
}

__attribute__((noipa)) void heap_seen(const void *block) {
    __asm__ volatile("" ::"r"(block) : "memory");
}

__attribute__((noipa)) long heap_blocks(void) {
    char *name = xmalloc(24);
    int *squares = calloc(25, sizeof *squares);
    char *page = malloc(4000);
    if (!name || !squares || !page)
        return -1;
    strcpy(name, "binbun heap");
    for (int i = 0; i < 25; i++)
        squares[i] = i * i;
    memset(page, 'x', 4000);
    heap_seen(squares);
    long sum = squares[24] + name[0] + page[3999];
    uintptr_t kept = (uintptr_t)squares;
    free(squares);
    heap_seen((const void *)kept);
    printf("heap %s %ld\n", name, sum);
    xfree(name);
    free(page);
    return sum;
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
    if (argc > 1 && strcmp(argv[1], "dynamic") == 0)
        printf("dynamic %ld\n", keeps_rbx((long)n));
    if (argc > 1 && strcmp(argv[1], "pops") == 0)
        printf("pops %ld\n", pushes_argument((long)n));
    if (argc > 1 && strcmp(argv[1], "fail") == 0)
        fail("failed\n");
    if (argc > 1 && strcmp(argv[1], "values") == 0)
        printf("values %ld\n", describe_request(buffer, n));
    if (argc > 1 && strcmp(argv[1], "reuse") == 0)
        printf("reuse %ld\n", reuses_slot((long)n));
    if (argc > 1 && strcmp(argv[1], "heap") == 0)
        heap_blocks();
    printf("header %zu of %zu\n", header, n);
    return 3;
}
