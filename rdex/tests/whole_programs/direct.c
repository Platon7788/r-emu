/* Memory asked of the system itself: through ntdll, and by system calls the program
   makes on its own, with the numbers it reads in ntdll. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef LONG(NTAPI *ALLOCATE)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
typedef LONG(NTAPI *RELEASE)(HANDLE, void **, SIZE_T *, ULONG);
typedef LONG(NTAPI *PROTECT)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
typedef LONG(NTAPI *QUERY)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);

#define OWN ((HANDLE)(LONG_PTR)-1)

static void *function(const char *name) {
    return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}

static void *direct(const char *name) {
#ifdef _WIN64
    /* mov r10, rcx; mov eax, number; syscall; ret */
    static const BYTE start[] = {0x4c, 0x8b, 0xd1, 0xb8};
    static const BYTE end[] = {0x0f, 0x05, 0xc3};
    static BYTE *code;
    const BYTE *own = function(name);
    BYTE *at;
    if (!code) code = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (memcmp(own, start, sizeof start)) printf("%s begins otherwise\n", name);
    at = code;
    memcpy(at, own, 8);
    memcpy(at + 8, end, sizeof end);
    code += 16;
    return at;
#else
    return function(name);
#endif
}

static void memory(void *(*find)(const char *)) {
    ALLOCATE allocate = (ALLOCATE)find("NtAllocateVirtualMemory");
    RELEASE release = (RELEASE)find("NtFreeVirtualMemory");
    PROTECT protect = (PROTECT)find("NtProtectVirtualMemory");
    QUERY query = (QUERY)find("NtQueryVirtualMemory");
    MEMORY_BASIC_INFORMATION facts = {0};
    void *base = NULL, *other, *page;
    SIZE_T size = 5000, length = 0;
    ULONG old = 0;
    LONG status;
    SetLastError(77);
    status = allocate(OWN, &base, 0, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    printf("allocate %lx: %d, size %d\n", status, base != NULL, (int)size);
    strcpy(base, "written");
    page = base, size = 1;
    status = protect(OWN, &page, &size, PAGE_READONLY, &old);
    printf("protect %lx: size %d, was %lx\n", status, (int)size, old);
    status = query(OWN, (char *)base + 100, 0, &facts, sizeof facts, &length);
    printf("query %lx: %d %d %lx %lx %lx %d, %d\n", status, facts.BaseAddress == base, (int)facts.RegionSize,
           facts.State, facts.Protect, facts.AllocationProtect, facts.AllocationBase == base,
           length == sizeof facts);
    printf("too short %lx\n", query(OWN, base, 0, &facts, 8, NULL));
    printf("too high %lx\n", query(OWN, (void *)~(ULONG_PTR)0xfff, 0, &facts, sizeof facts, NULL));

    other = base, size = 4096;
    printf("taken %lx\n", allocate(OWN, &other, 0, &size, MEM_RESERVE, PAGE_READWRITE));
    other = NULL, size = 0;
    printf("no size %lx\n", allocate(OWN, &other, 0, &size, MEM_RESERVE, PAGE_READWRITE));
    other = NULL, size = 4096;
    printf("no protection %lx\n", allocate(OWN, &other, 0, &size, MEM_RESERVE, 0));
    printf("no kind %lx\n", allocate(OWN, &other, 0, &size, 0, PAGE_READWRITE));
    other = (void *)0x1000;
    printf("too low %lx\n", allocate(OWN, &other, 0, &size, MEM_RESERVE, PAGE_READWRITE));
    other = (char *)base + 4096, size = 1;
    status = release(OWN, &other, &size, MEM_DECOMMIT);
    printf("decommit %lx: size %d\n", status, (int)size);
    printf("no such kind %lx\n", release(OWN, &other, &size, 5));
    other = (char *)base + 4096, size = 1 << 20;
    printf("decommit too much %lx", release(OWN, &other, &size, MEM_DECOMMIT));
    other = (char *)base + 4096;
    size = 0;
    printf(" %lx", release(OWN, &other, &size, MEM_DECOMMIT));
    printf(" %lx", release(OWN, &other, &size, MEM_RELEASE));
    puts("");
    other = base, size = 0;
    status = release(OWN, &other, &size, MEM_RELEASE);
    printf("release %lx: %d, size %d\n", status, other == base, (int)size);
    printf("again %lx\n", release(OWN, &other, &size, MEM_RELEASE));
    printf("last error %lu\n", GetLastError());
}

int main(void) {
    memory(function);
    memory(direct);
    return 0;
}
