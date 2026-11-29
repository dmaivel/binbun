/* macOS's allocators, imported (binbun's allocator table resolved
 * against a Mach-O): the malloc family and malloc zones (libSystem). */
typedef unsigned long size_t;
typedef struct malloc_zone malloc_zone_t;
void *malloc(size_t);
void *calloc(size_t, size_t);
void *realloc(void *, size_t);
void free(void *);
int posix_memalign(void **, size_t, size_t);
void *valloc(size_t);
malloc_zone_t *malloc_default_zone(void);
void *malloc_zone_malloc(malloc_zone_t *, size_t);
void *malloc_zone_calloc(malloc_zone_t *, size_t, size_t);
void *malloc_zone_realloc(malloc_zone_t *, void *, size_t);
void *malloc_zone_memalign(malloc_zone_t *, size_t, size_t);
void malloc_zone_free(malloc_zone_t *, void *);

void *volatile sink;

int main(void) {
    void *a = malloc(24);
    a = realloc(a, 48);
    sink = a;
    free(a);
    sink = calloc(4, 8);
    free(sink);
    void *b;
    if (posix_memalign(&b, 64, 100) == 0)
        free(b);
    sink = valloc(16);
    free(sink);
    malloc_zone_t *zone = malloc_default_zone();
    void *c = malloc_zone_malloc(zone, 32);
    c = malloc_zone_realloc(zone, c, 64);
    sink = c;
    malloc_zone_free(zone, c);
    sink = malloc_zone_calloc(zone, 2, 16);
    malloc_zone_free(zone, sink);
    sink = malloc_zone_memalign(zone, 64, 128);
    malloc_zone_free(zone, sink);
    return 0;
}
