// The source of counters-x86_64.elf, built by scripts/build-fixtures.sh:
// loops whose index is a count of bytes stepped by an element's size, as
// GCC strength-reduces `p[i]` into one offset for two arrays. Keep it in
// sync with crates/binbun/tests/decompile.rs.

    .text
    .globl _start
    .type _start, %function
_start:
    lea     buf(%rip), %rdi
    lea     ints(%rip), %rsi
    mov     $4, %edx
    call    copy
    lea     longs(%rip), %rdi
    mov     $3, %esi
    call    back
    // exit(back(longs, 3))
    mov     %eax, %edi
    mov     $60, %eax
    syscall
    .size _start, . - _start

// copy(dst, src, n): dst[i] = src[i] for each i below n, the 32-bit
// elements at one offset that steps by 4 up to n << 2.
    .globl copy
    .type copy, %function
copy:
    test    %edx, %edx
    jle     .Lcopied
    movslq  %edx, %rdx
    shl     $2, %rdx
    xor     %eax, %eax
.Lcopy:
    mov     (%rsi,%rax), %ecx
    mov     %ecx, (%rdi,%rax)
    add     $4, %rax
    cmp     %rax, %rdx
    jne     .Lcopy
.Lcopied:
    ret
    .size copy, . - copy

// back(p, n): the sum of the 64-bit p[n - 1] down to p[0], at an offset
// that starts at n << 3 and steps back by 8.
    .globl back
    .type back, %function
back:
    xor     %eax, %eax
    test    %rsi, %rsi
    je      .Lsummed
    mov     %rsi, %rcx
    shl     $3, %rcx
.Lback:
    sub     $8, %rcx
    add     (%rdi,%rcx), %rax
    test    %rcx, %rcx
    jne     .Lback
.Lsummed:
    ret
    .size back, . - back

    .data
ints:
    .long   1, 2, 3, 4
longs:
    .quad   1, 2, 3
buf:
    .zero   16
