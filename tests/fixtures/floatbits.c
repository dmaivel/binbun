/* The source of floatbits-x86_64.so, built by scripts/build-fixtures.sh:
   a function computing in float registers that returns a float's bits
   in eax, and a caller of it. Keep it in sync with
   crates/binbun/tests/decompile.rs. */
#include <stdint.h>

/* y - x, computed in xmm1, its bits returned in eax. */
__attribute__((noinline)) uint32_t bits2(float x, float y)
{
    __asm__("subss %1,%0" : "+x"(y) : "x"(x));
    uint32_t r;
    __builtin_memcpy(&r, &y, 4);
    return r;
}

uint32_t caller(float a)
{
    return bits2(a, 2.0f) + 1;
}
