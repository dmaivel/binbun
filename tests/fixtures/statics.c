/* The source of statics-x86_64.so, built by scripts/build-fixtures.sh:
   functions returning the address of a static buffer, which the code
   computes from the program counter (`lea kseq(%rip)`) on one path, or
   on several that meet at the return; and one storing a pointer into a
   static array at a count's index. Keep it in sync with
   crates/binbun/tests/decompile.rs. */

static char buf[16];
static char kseq[16];

/* One `lea`, returned. */
__attribute__((noinline)) char *one(int c)
{
    buf[0] = c;
    buf[1] = 0;
    return buf;
}

/* `lea` on each path, the paths meeting at the return (readline's
   rl_untranslate_keyseq). */
__attribute__((noinline)) char *untranslate(int c)
{
    int i = 0;
    if (c >= 128) {
        kseq[i++] = 'M';
        kseq[i++] = '-';
        c -= 128;
    }
    if (c == 27) {
        kseq[i++] = '\\';
        kseq[i++] = 'e';
    } else if (c < 32) {
        kseq[i++] = '^';
        kseq[i++] = c + 64;
    } else
        kseq[i++] = c;
    kseq[i] = 0;
    return kseq;
}

struct device {
    int id;
};

/* Hidden, not static: the store stays (another file may read it). */
__attribute__((visibility("hidden"))) struct device *devices[8];
static int count;

/* The device, kept at the next index (a kernel's driver list). */
__attribute__((noinline)) int enlist(struct device *d)
{
    if (d->id < 0)
        return -1;
    int n = count++;
    devices[n] = d;
    return n;
}
