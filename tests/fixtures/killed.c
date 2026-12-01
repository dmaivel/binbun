/* The source of killed-x86_64.so, built by scripts/build-fixtures.sh:
   exported functions (their callers unseen) in which a register an
   earlier call may change reaches a later call, or the return, on some
   paths only. Keep it in sync with crates/binbun/tests/decompile.rs. */
#include <stdlib.h>

struct list {
    char **items;
    int length;
};

/* Calls `each` with one argument: `rsi` is `each` itself (the entry
   value) on the first call and what the previous call left on the
   others. */
void walk(struct list *list, int (*each)(char *))
{
    if (list == 0)
        return;
    for (int i = 0; i < list->length; i++)
        if (each(list->items[i]) < 0)
            break;
}

static int started;
char *buffer;

/* Returns nothing: `eax` holds `started` where it returns early, and
   what `free` left after the call. */
void start(void)
{
    if (started == 0) {
        free(buffer);
        started = 1;
    }
}
