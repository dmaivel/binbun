/* Windows' allocators, imported (binbun's allocator table resolved
 * against a PE): the process heap's HeapAlloc, HeapReAlloc and HeapFree
 * (KERNEL32), ntdll's RtlAllocateHeap, RtlReAllocateHeap and RtlFreeHeap,
 * the CRT's malloc family (msvcrt), and MSVC's operator new and delete. */
typedef unsigned long long size_t;
typedef void *HANDLE;
extern "C" {
__declspec(dllimport) HANDLE __stdcall GetProcessHeap(void);
__declspec(dllimport) void *__stdcall HeapAlloc(HANDLE, unsigned long, size_t);
__declspec(dllimport) void *__stdcall HeapReAlloc(HANDLE, unsigned long, void *, size_t);
__declspec(dllimport) int __stdcall HeapFree(HANDLE, unsigned long, void *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) void *__stdcall RtlAllocateHeap(void *, unsigned long, size_t);
__declspec(dllimport) void *__stdcall RtlReAllocateHeap(void *, unsigned long, void *, size_t);
__declspec(dllimport) unsigned char __stdcall RtlFreeHeap(void *, unsigned long, void *);
__declspec(dllimport) void *malloc(size_t);
__declspec(dllimport) void *calloc(size_t, size_t);
__declspec(dllimport) void *realloc(void *, size_t);
__declspec(dllimport) void free(void *);
__declspec(dllimport) void *_aligned_malloc(size_t, size_t);
__declspec(dllimport) void _aligned_free(void *);
}
__declspec(dllimport) void *operator new(size_t);
__declspec(dllimport) void *operator new[](size_t);
__declspec(dllimport) void operator delete(void *, size_t) noexcept;
__declspec(dllimport) void operator delete[](void *) noexcept;

static void *volatile sink;

extern "C" void mainCRTStartup(void) {
    HANDLE heap = GetProcessHeap();
    void *a = HeapAlloc(heap, 0, 24);
    a = HeapReAlloc(heap, 0, a, 48);
    sink = a;
    HeapFree(heap, 0, a);
    void *b = RtlAllocateHeap(heap, 0, 32);
    b = RtlReAllocateHeap(heap, 0, b, 64);
    sink = b;
    RtlFreeHeap(heap, 0, b);
    void *c = calloc(4, 8);
    c = realloc(c, 64);
    sink = c;
    free(c);
    void *m = malloc(16);
    sink = m;
    free(m);
    _aligned_free(_aligned_malloc(100, 64));
    long *d = new long(7);
    sink = d;
    delete d;
    int *e = new int[25];
    sink = e;
    delete[] e;
    ExitProcess(0);
}
