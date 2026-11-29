/* The debugger's fixture (binbun-debugger's tests): a breakpoint at
 * parse_header with the input in its first argument, a signal the program
 * handles itself, and, with `crash`, a fault at a known address. */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static char buffer[4096];
static volatile sig_atomic_t alarmed;

static void on_alarm(int signal) {
    (void)signal;
    alarmed = 1;
}

/* The first line's length, or the input's if it has none. */
__attribute__((noinline)) size_t parse_header(const char *buf, size_t n) {
    const char *end = memchr(buf, '\n', n);
    return end ? (size_t)(end - buf) : n;
}

int main(int argc, char **argv) {
    size_t n = 0;
    ssize_t got;
    while (n < sizeof buffer && (got = read(0, buffer + n, sizeof buffer - n)) > 0)
        n += (size_t)got;
    size_t header = parse_header(buffer, n);
    signal(SIGALRM, on_alarm);
    raise(SIGALRM);
    if (alarmed)
        puts("alarm");
    if (argc > 1 && strcmp(argv[1], "crash") == 0)
        *(volatile int *)0x10 = 1;
    printf("header %zu of %zu\n", header, n);
    return 3;
}
