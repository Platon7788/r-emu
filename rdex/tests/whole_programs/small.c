/* Small questions about the program, its memory and the machine. */
#include <windows.h>
#include <stdio.h>

#define SAY(call) do { SetLastError(0); printf("%s: %ld", #call, (long)(call)); printf(", error %lu\n", GetLastError()); } while (0)

static void heaps(void) {
    HANDLE heap = HeapCreate(0, 4096, 0);
    char *block = HeapAlloc(heap, HEAP_ZERO_MEMORY, 100), *other;
    ULONG value = 2, kind = 99;
    SIZE_T size = 0;
    printf("heap %d, block %d, size %d\n", heap != NULL && heap != GetProcessHeap(), block[99], (int)HeapSize(heap, 0, block));
    block[0] = 'x';
    other = HeapReAlloc(heap, 0, block, 5000);
    printf("grown %d, %d\n", other[0], (int)HeapSize(heap, 0, other));
    SAY(HeapValidate(heap, 0, NULL));
    SAY(HeapValidate(heap, 0, other));
    SAY(HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0));
    SAY(HeapSetInformation(heap, HeapCompatibilityInformation, &value, sizeof value));
    SAY(HeapQueryInformation(GetProcessHeap(), HeapCompatibilityInformation, &kind, sizeof kind, &size));
    printf("kind %lu, size %d\n", kind, (int)size);
    SAY(HeapQueryInformation(GetProcessHeap(), HeapCompatibilityInformation, &kind, 2, &size));
    SAY(HeapFree(heap, 0, other));
    HeapAlloc(heap, 0, 10);
    SAY(HeapDestroy(heap));
    SAY(GetProcessHeap() == HeapCreate(0, 0, 0));
}

/* Where a block was before it grew is free for another heap. */
static void moved(void) {
    HANDLE heap = HeapCreate(0, 0, 0);
    char *first = HeapAlloc(heap, 0, 64), *next = HeapAlloc(heap, 0, 64), *grown, *blocks[200];
    int i;
    grown = HeapReAlloc(heap, 0, first, 50000);
    for (i = 0; i < 200; i++) blocks[i] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 64);
    for (i = 0; i < 100; i++) HeapFree(GetProcessHeap(), 0, blocks[i]);
    printf("%d\n", HeapDestroy(heap) && grown != next);
    for (; i < 200; i++) HeapFree(GetProcessHeap(), 0, blocks[i]);
}

static void texts(void) {
    SAY(CompareStringOrdinal(L"abc", -1, L"ABD", -1, FALSE));
    SAY(CompareStringOrdinal(L"abc", -1, L"ABC", -1, TRUE));
    SAY(CompareStringOrdinal(L"abc", 2, L"abd", 2, FALSE));
    SAY(CompareStringOrdinal(L"a\0b", 3, L"a\0c", 3, FALSE));
    SAY(CompareStringOrdinal(L"ab", -1, L"a", -1, FALSE));
    SAY(CompareStringOrdinal(L"_", -1, L"a", -1, TRUE));
    SAY(CompareStringOrdinal(L"\x0451", -1, L"\x0401", -1, TRUE));
    SAY(CompareStringOrdinal(NULL, -1, L"a", -1, FALSE));
    SAY(CompareStringOrdinal(L"a", -2, L"a", -1, FALSE));
}

static void numbers(void) {
    SAY(MulDiv(7, 3, 2));
    SAY(MulDiv(-7, 3, 2));
    SAY(MulDiv(5, 1, 10));
    SAY(MulDiv(4, 1, 10));
    SAY(MulDiv(1, 1, 0));
    SAY(MulDiv(0x7fffffff, 0x7fffffff, 1));
    SAY(MulDiv(0x7fffffff, 0x7fffffff, 0x7fffffff));
    SAY(MulDiv(7, 3, -2));
    SAY(MulDiv((int)0x80000000, 1, 1));
}

static void process(void) {
    DWORD code = 1, id = 0;
    DWORD_PTR own, all;
    FILETIME made, ended, kernel, user, now;
    SYSTEM_INFO info = {0};
    SAY(GetExitCodeProcess(GetCurrentProcess(), &code));
    printf("%lu\n", code);
    SAY(GetExitCodeThread(GetCurrentThread(), &code));
    printf("%lu\n", code);
    SAY(GetProcessId(GetCurrentProcess()) == GetCurrentProcessId());
    SAY(GetThreadId(GetCurrentThread()) == GetCurrentThreadId());
    SAY(GetPriorityClass(GetCurrentProcess()));
    SAY(GetThreadPriority(GetCurrentThread()));
    SAY(SetThreadPriority(GetCurrentThread(), 2));
    SAY(GetThreadPriority(GetCurrentThread()));
    SAY(SetThreadPriority(GetCurrentThread(), 77));
    SAY(ProcessIdToSessionId(GetCurrentProcessId(), &id));
    SAY(GetProcessAffinityMask(GetCurrentProcess(), &own, &all));
    printf("%d\n", own != 0 && (own & ~all) == 0);
    SAY(FlushInstructionCache(GetCurrentProcess(), NULL, 0));
    SAY(GetProcessTimes(GetCurrentProcess(), &made, &ended, &kernel, &user));
    GetSystemTimeAsFileTime(&now);
    printf("%d %lu\n", CompareFileTime(&made, &now) <= 0, kernel.dwHighDateTime | user.dwHighDateTime);
    GetSystemTimePreciseAsFileTime(&made);
    printf("%d\n", CompareFileTime(&now, &made) <= 0);
    GetNativeSystemInfo(&info);
    printf("%u %lu %lu %p %p\n", info.wProcessorArchitecture, info.dwPageSize, info.dwProcessorType,
           info.lpMinimumApplicationAddress, info.lpMaximumApplicationAddress);
    SAY(GetThreadLocale() == GetUserDefaultLCID());
    SAY(GetUserDefaultLangID() == LANGIDFROMLCID(GetUserDefaultLCID()));
    SAY(SetThreadExecutionState(ES_CONTINUOUS) != 0);
    SAY(SetHandleCount(20));
    SAY(GetLargePageMinimum());
    SAY(DisableThreadLibraryCalls(GetModuleHandleA(NULL)));
}

int main(void) {
    heaps();
    moved();
    texts();
    numbers();
    process();
    return 0;
}
