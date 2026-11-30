/* The source of gs-x86_64.exe, built by scripts/build-fixtures.sh with
   MSVC's default /GS: functions with arrays on the stack, which MSVC
   protects with the security cookie (stored XORed with the stack pointer
   at entry, passed to __security_check_cookie before the return). Keep it
   in sync with crates/binbun/tests/decompile.rs. */
#include <stdio.h>

/* buf[k & 31] of a local array of 32. */
__declspec(noinline) long long local_array(int n, int k)
{
    long long buf[32];
    for (int i = 0; i < 32; i++)
        buf[i] = (long long)i * n;
    return buf[k & 31];
}

/* A local string passed to a call: the frame escapes. */
__declspec(noinline) int greet(const char *name)
{
    char line[64];
    int i = 0;
    for (; name[i] != 0 && i < 63; i++)
        line[i] = name[i];
    line[i] = 0;
    return puts(line);
}

int main(int argc, char **argv)
{
    return (int)local_array(argc, argc) + greet(argv[0]);
}
