// The source of switch-aarch64.elf, built by scripts/build-fixtures.sh: a
// switch compiled to a table whose guard is a condition made a number and
// tested again (`cset`, then `tbnz` of its bit 0), as Apple's clang
// compiles an option parser on `argv[i][1] - 'a'`. Keep it in sync with
// crates/binbun/tests/tables.rs.

    .text
    .globl _start
    .type _start, %function
_start:
    mov     w0, #'s'
    bl      pick
    // exit(pick('s'))
    mov     x8, #93
    svc     #0
    .size _start, . - _start

// pick(c): 1 for 'a' and 's', 2 for 'b' and 'l', 3 for 'c', 'm' and 'v',
// else 0. `c - 'a'` above 21 goes to the default; the table's other 15
// entries go there too.
    .globl pick
    .type pick, %function
pick:
    sub     w8, w0, #0x61
    cmp     w8, #21
    cset    w9, hi
    tbnz    w9, #0, .Ldefault
    adr     x10, .Ltable
    ldrsw   x9, [x10, w8, uxtw #2]
    adr     x10, .L0
    add     x10, x10, x9
    br      x10
.L0:
    mov     w0, #1
    ret
.L1:
    mov     w0, #2
    ret
.L2:
    mov     w0, #3
    ret
.Ldefault:
    mov     w0, #0
    ret
    .p2align 2
.Ltable:
    .word   .L0 - .L0           // a
    .word   .L1 - .L0           // b
    .word   .L2 - .L0           // c
    .rept 8                     // d to k
    .word   .Ldefault - .L0
    .endr
    .word   .L1 - .L0           // l
    .word   .L2 - .L0           // m
    .rept 5                     // n to r
    .word   .Ldefault - .L0
    .endr
    .word   .L0 - .L0           // s
    .word   .Ldefault - .L0     // t
    .word   .Ldefault - .L0     // u
    .word   .L2 - .L0           // v
    .size pick, . - pick
