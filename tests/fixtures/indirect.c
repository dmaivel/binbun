/* The source of indirect-x86_64.so, built by scripts/build-fixtures.sh:
   calls through function pointers no prototype describes, passed a
   stack array's address and a struct member's; one of them twice,
   where the first call may pass more registers than the second (the
   pointer is still in rsi). Keep it in sync with
   crates/binbun/tests/decompile.rs. */

struct state {
    long id;
    unsigned names[4];
};

long (*hook)(long, const void *);

long frame(long n)
{
    char buffer[16];
    for (int i = 0; i < 16; i++)
        buffer[i] = (char)(n + i);
    return hook(n, buffer);
}

void member(struct state *s, void (*generate)(int, unsigned *))
{
    s->id++;
    generate(1, &s->names[1]);
}

void twice(struct state *s, void (*report)(unsigned *))
{
    s->id++;
    report(&s->names[0]);
    report(&s->names[2]);
}

/* An import no declaration describes, passed a string. */
void declared_nowhere(const char *, long);

void imported(long n)
{
    declared_nowhere("text", n * 3);
}
