// Task K2 fix round G5b: the dllimport witness, standalone (not in the
// DUMP-CORPUS matrix). imp16.dll exports Imp16, whose constructor is inline
// (__forceinline); parker.dll has no vftable of its own and constructs one:
// MSVC loads the IMPORTED vftable (mov r8,[__imp_??_7Imp16@@6B@]), stores it,
// and calls imp16_park, which parks the thread there. This program writes a
// full-memory dump while that thread is parked. Plain C++ by MSVC; nothing is
// written into executable memory.
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include "imp16.h"
extern "C" __declspec(dllimport) Imp16 *parker_build(volatile long *ready, volatile long *release);
static volatile long g_ready, g_release;
static Imp16 *volatile g_live;
static DWORD WINAPI worker(void *) { parker_build(&g_ready, &g_release); return 0; }
int main(int argc, char **argv) {
    static long r2, rel2 = 1;           // a finished one, for contrast: live
    g_live = parker_build(&r2, &rel2);
    HANDLE t = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
    while (InterlockedCompareExchange(&g_ready, 0, 0) == 0) Sleep(5);
    Sleep(50);
    HANDLE f = CreateFileA(argv[1], GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    MINIDUMP_TYPE type = (MINIDUMP_TYPE)(MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo | MiniDumpWithThreadInfo);
    BOOL ok = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), f, type, nullptr, nullptr, nullptr);
    CloseHandle(f);
    printf("dump %d live %p worker %lu\n", ok, (void *)g_live, GetThreadId(t));
    InterlockedExchange(&g_release, 1);
    WaitForSingleObject(t, INFINITE);
    return ok ? 0 : 1;
}
