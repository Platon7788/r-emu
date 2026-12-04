/* What code calls that goes round the usual functions: ntdll's own loader, copies and
   waits, and the memory functions that name a process. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    USHORT length, room;
    void *text;
} COUNTED;

typedef LONG(NTAPI *LOAD)(const WCHAR *, ULONG *, COUNTED *, HMODULE *);
typedef LONG(NTAPI *HANDLE_OF)(const WCHAR *, ULONG *, COUNTED *, HMODULE *);
typedef LONG(NTAPI *ADDRESS)(HMODULE, COUNTED *, ULONG, void **);
typedef LONG(NTAPI *DELAY)(BOOLEAN, LARGE_INTEGER *);
typedef LONG(NTAPI *TIME)(LARGE_INTEGER *);
typedef LONG(NTAPI *COUNTER)(LARGE_INTEGER *, LARGE_INTEGER *);
typedef void(NTAPI *MOVE)(void *, const void *, SIZE_T);
typedef void(NTAPI *FILL)(void *, SIZE_T, int);
typedef void(NTAPI *ZERO)(void *, SIZE_T);
typedef SIZE_T(NTAPI *COMPARE)(const void *, const void *, SIZE_T);
typedef ULONG(NTAPI *SUM)(ULONG, const void *, int);
typedef LONG(NTAPI *END)(HANDLE, LONG);

static void *function(const char *name) {
    return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}

static COUNTED wide(const WCHAR *text) {
    COUNTED own = {(USHORT)(2 * wcslen(text)), (USHORT)(2 * wcslen(text) + 2), (void *)text};
    return own;
}

static COUNTED narrow(const char *text) {
    COUNTED own = {(USHORT)strlen(text), (USHORT)(strlen(text) + 1), (void *)text};
    return own;
}

static void loader(void) {
    LOAD load = (LOAD)function("LdrLoadDll");
    HANDLE_OF handle = (HANDLE_OF)function("LdrGetDllHandle");
    ADDRESS address = (ADDRESS)function("LdrGetProcedureAddress");
    COUNTED kernel = wide(L"kernel32.dll"), none = wide(L"no-such-file.dll");
    COUNTED sleep = narrow("GetTickCount");
    HMODULE module = NULL, same = NULL;
    void *at = NULL;
    LONG status;
    SetLastError(77);
    status = load(NULL, NULL, &kernel, &module);
    printf("load %lx %d\n", status, module == GetModuleHandleA("kernel32.dll"));
    status = handle(NULL, NULL, &kernel, &same);
    printf("handle %lx %d\n", status, module == same);
    printf("no handle %lx\n", handle(NULL, NULL, &none, &same));
    status = address(module, &sleep, 0, &at);
    printf("address %lx %d\n", status, at == (void *)GetProcAddress(module, "GetTickCount"));
    printf("last error %lu\n", GetLastError());
}

static void copies(void) {
    char text[20] = "0123456789";
    ((MOVE)function("RtlMoveMemory"))(text + 2, text, 5);
    printf("%s\n", text);
    ((FILL)function("RtlFillMemory"))(text, 3, 'x');
    printf("%s\n", text);
    ((ZERO)function("RtlZeroMemory"))(text + 4, 3);
    printf("%s %s\n", text, text + 7);
    printf("same %d\n", (int)((COMPARE)function("RtlCompareMemory"))("abcdef", "abcxef", 6));
    printf("sum %lx\n", ((SUM)function("RtlComputeCrc32"))(0, "123456789", 9));
}

static void waits(void) {
    LARGE_INTEGER wait, before, after, frequency;
    DWORD began = GetTickCount();
    FILETIME now;
    wait.QuadPart = -200000;
    printf("wait %lx", ((DELAY)function("NtDelayExecution"))(FALSE, &wait));
    printf(" %d\n", GetTickCount() - began >= 10);
    GetSystemTimeAsFileTime(&now);
    printf("time %lx", ((TIME)function("NtQuerySystemTime"))(&after));
    printf(" %d\n", after.QuadPart - (now.dwLowDateTime | (LONGLONG)now.dwHighDateTime << 32) < 10000000);
    QueryPerformanceCounter(&before);
    printf("counter %lx", ((COUNTER)function("NtQueryPerformanceCounter"))(&after, &frequency));
    printf(" %d", after.QuadPart >= before.QuadPart);
    QueryPerformanceFrequency(&before);
    printf(" %d\n", before.QuadPart == frequency.QuadPart);
}

static void memory(void) {
    HANDLE own = GetCurrentProcess();
    char *base = VirtualAllocEx(own, NULL, 100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old = 0;
    strcpy(base, "written");
    printf("protect %d", VirtualProtectEx(own, base, 100, PAGE_READONLY, &old));
    printf(" %lu %s\n", old, base);
    printf("free %d", VirtualFreeEx(own, base, 0, MEM_RELEASE));
    printf(" %d", VirtualFreeEx(own, base, 0, MEM_RELEASE));
    printf(" %lu\n", GetLastError());
}

int main(void) {
    loader();
    copies();
    waits();
    memory();
    fflush(stdout);
    ((END)function("NtTerminateProcess"))(GetCurrentProcess(), 9);
    return 0;
}
