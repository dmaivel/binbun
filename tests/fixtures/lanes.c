/* The source of lanes-x86_64.so (with DWARF), built by
   scripts/build-fixtures.sh: arrays on the stack that GCC fills from
   constants several elements at a time (16 and 8 bytes per move). Keep
   it in sync with crates/binbun/tests/debug.rs. */

void use(float *, unsigned *);

void fill(void)
{
    float vertices[] = {1, 1, 0, 1, -1, 0, -1, -1, 0, -1, 1, 0};
    unsigned indices[] = {0, 1, 3, 1, 2, 3};
    use(vertices, indices);
}
