// The source of switch-x86_64.elf, built by scripts/build-fixtures.sh: a
// switch on a string's first character compiled to a table whose index
// is the low byte of the character less 'a' (`lea`, `cmp dl`, `movzx`),
// as GCC compiles bash's `decode_prompt_string`. Keep it in sync with
// crates/binbun/tests/tables.rs.

    .text
    .globl _start
    .type _start, %function
_start:
    lea     word(%rip), %rdi
    call    kind
    // exit(kind("s"))
    mov     %eax, %edi
    mov     $60, %eax
    syscall
    .size _start, . - _start

// kind(s): 1 for 'a' and 's', 2 for 'b' and 'l', 3 for 'c', 'm' and 'v',
// else 0, by s[0]. Its low byte less 'a' above 21 goes to the default;
// the table's other 15 entries go there too.
    .globl kind
    .type kind, %function
kind:
    movsbl  (%rdi), %eax
    lea     -0x61(%rax), %edx
    cmp     $21, %dl
    ja      .Ldefault
    movzbl  %dl, %edx
    lea     .Ltable(%rip), %rcx
    movslq  (%rcx,%rdx,4), %rax
    add     %rcx, %rax
    jmp     *%rax
.L0:
    mov     $1, %eax
    ret
.L1:
    mov     $2, %eax
    ret
.L2:
    mov     $3, %eax
    ret
.Ldefault:
    xor     %eax, %eax
    ret
    .size kind, . - kind

    .section .rodata
    .p2align 2
.Ltable:
    .long   .L0 - .Ltable       // a
    .long   .L1 - .Ltable       // b
    .long   .L2 - .Ltable       // c
    .rept 8                     // d to k
    .long   .Ldefault - .Ltable
    .endr
    .long   .L1 - .Ltable       // l
    .long   .L2 - .Ltable       // m
    .rept 5                     // n to r
    .long   .Ldefault - .Ltable
    .endr
    .long   .L0 - .Ltable       // s
    .long   .Ldefault - .Ltable // t
    .long   .Ldefault - .Ltable // u
    .long   .L2 - .Ltable       // v
word:
    .asciz  "s"
