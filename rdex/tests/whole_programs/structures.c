/* What the system's functions write into a program's structures, at the
   program's own pointer size. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

typedef void (*Fill)(void *);

static void section(void *p) { InitializeCriticalSectionAndSpinCount(p, 4000); }
static void entered(void *p) { section(p); EnterCriticalSection(p); EnterCriticalSection(p); }
static void lock(void *p) { InitializeSRWLock(p); }
static void held(void *p) { InitializeSRWLock(p); AcquireSRWLockExclusive(p); }
static void list(void *p) { InitializeSListHead(p); }
static void module(void *p) { GetModuleHandleExW(0, NULL, p); }
static void missing(void *p) { GetModuleHandleExW(0, L"missing.dll", p); }
static void machine(void *p) { GetSystemInfo(p); }
static void query(void *p) { VirtualQuery((void *)section, p, sizeof(MEMORY_BASIC_INFORMATION)); }

/* Which bytes of 64 the function wrote. */
static void show(const char *name, Fill fill) {
    __declspec(align(16)) unsigned char a[64], b[64];
    memset(a, 0xCC, sizeof a);
    memset(b, 0x33, sizeof b);
    fill(a);
    fill(b);
    printf("%-9s", name);
    for (int i = 0; i < 64; i++)
        putchar(a[i] == 0xCC && b[i] == 0x33 ? '.' : '#');
    putchar('\n');
}

int main(void) {
    show("section", section);
    show("entered", entered);
    show("lock", lock);
    show("held", held);
    show("list", list);
    show("module", module);
    show("missing", missing);
    show("machine", machine);
    show("query", query);

    CRITICAL_SECTION s;
    entered(&s);
    printf("%ld %ld %d\n", s.LockCount, s.RecursionCount,
           (DWORD)(ULONG_PTR)s.OwningThread == GetCurrentThreadId());
    LeaveCriticalSection(&s);
    LeaveCriticalSection(&s);
    printf("%ld %ld %p\n", s.LockCount, s.RecursionCount, s.OwningThread);

    SYSTEM_INFO i;
    GetSystemInfo(&i);
    printf("%u %lu %p %p %lu %lu\n", i.wProcessorArchitecture, i.dwPageSize,
           i.lpMinimumApplicationAddress, i.lpMaximumApplicationAddress, i.dwProcessorType,
           i.dwAllocationGranularity);

    char *p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    MEMORY_BASIC_INFORMATION m;
    SIZE_T size = VirtualQuery(p + 0x1234, &m, sizeof m);
    printf("%u %d %d %lx %u %lx %lx %lx\n", (unsigned)size, (char *)m.BaseAddress == p + 0x1000,
           m.AllocationBase == p, m.AllocationProtect, (unsigned)m.RegionSize, m.State, m.Protect,
           m.Type);
    return 0;
}
