/* The source of guarded-x86_64.so, built by scripts/build-fixtures.sh:
   exported functions (their callers unseen) with a buffer on the stack,
   which GCC's -fstack-protector-strong guards with a canary checked in
   rax before the return. Keep it in sync with
   crates/binbun/tests/decompile.rs. */
#include <stdio.h>
#include <string.h>

/* Returns nothing: rax holds the check's difference at the return. */
void greet(const char *name)
{
    char line[64];
    snprintf(line, sizeof line, "hello %s", name);
    puts(line);
}

/* Returns a value through the same check. */
int measure(const char *name)
{
    char line[64];
    snprintf(line, sizeof line, "%s", name);
    return (int)strlen(line);
}
