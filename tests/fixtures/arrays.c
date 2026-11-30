/* The source of arrays-x86_64.elf and arrays-aarch64.elf, built by
   scripts/build-fixtures.sh: an array on the stack read through a masked
   index, and a struct's field holding an array of strings read through
   an index. Keep it in sync with crates/binbun/tests/decompile.rs. */

#include <stdint.h>

struct table {
    int32_t count;
    char **names;
};

/* buf[k & 31] of a local array of 32. */
__attribute__((noinline)) int64_t local_array(int n, int k)
{
    int64_t buf[32];
    for (int i = 0; i < 32; i++)
        buf[i] = (int64_t)i * n;
    return buf[k & 31];
}

/* The second character of the i-th name. */
__attribute__((noinline)) int first_char(struct table *t, int i)
{
    return t->names[i][1];
}

int main(int argc, char **argv)
{
    struct table t = { argc, argv };
    return (int)local_array(argc, argc) + first_char(&t, 0);
}
