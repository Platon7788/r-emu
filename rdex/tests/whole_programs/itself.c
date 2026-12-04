/* Threads, waits and handlers asked of ntdll itself. */
#include <windows.h>
#include <stdio.h>

typedef LONG(NTAPI *CREATE)(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
typedef LONG(NTAPI *CREATE_USER)(HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *);
typedef LONG(NTAPI *WAIT)(HANDLE, BOOLEAN, LARGE_INTEGER *);
typedef LONG(NTAPI *COUNT)(HANDLE, ULONG *);
typedef LONG(NTAPI *REGISTERS)(HANDLE, CONTEXT *);
typedef void *(NTAPI *ADD)(ULONG, void *);
typedef ULONG(NTAPI *REMOVE)(void *);
typedef void(NTAPI *NUMBERS)(DWORD *, DWORD *, DWORD *);
typedef LONG(NTAPI *OPEN)(HANDLE *, ACCESS_MASK, void *, void *);
typedef LONG(NTAPI *YIELD)(void);
typedef void(NTAPI *LEAVE)(LONG);
typedef LONG(NTAPI *CLOSE)(HANDLE);

static void *function(const char *name) {
    return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}

/* A handle that was closed. */
static HANDLE gone(void) {
    HANDLE own = CreateEventA(NULL, FALSE, FALSE, NULL);
    CloseHandle(own);
    return own;
}

static volatile LONG seen;

static DWORD WINAPI body(void *argument) {
    InterlockedExchangeAdd(&seen, (LONG)(LONG_PTR)argument);
    return 5;
}

static DWORD WINAPI leaves(void *argument) {
    ((LEAVE)function("RtlExitUserThread"))(6 + (LONG)(LONG_PTR)argument);
    return 5;
}

static LONG CALLBACK handler(EXCEPTION_POINTERS *facts) {
    if (facts->ExceptionRecord->ExceptionCode != 0xe0001234) return EXCEPTION_CONTINUE_SEARCH;
    seen = 100;
    return EXCEPTION_CONTINUE_EXECUTION;
}

int main(void) {
    HANDLE own = GetCurrentProcess(), thread = NULL, event = CreateEventA(NULL, FALSE, FALSE, NULL);
    WAIT wait = (WAIT)function("NtWaitForSingleObject");
    COUNT resume = (COUNT)function("NtResumeThread"), suspend = (COUNT)function("NtSuspendThread");
    LARGE_INTEGER time;
    ULONG count = 9;
    DWORD code = 0, major, minor, build;
    CONTEXT context = {0};
    void *added;
    struct { HANDLE process, thread; } id = {0};
    ULONG_PTR attributes[6] = {sizeof attributes};
    LONG status = ((CREATE)function("NtCreateThreadEx"))(&thread, THREAD_ALL_ACCESS, NULL, own, (void *)body, (void *)3, 1, 0, 0, 0, NULL);
    printf("create %lx %d\n", status, thread != NULL);
    time.QuadPart = -100000;
    printf("wait %lx", wait(thread, FALSE, &time));
    printf(" suspend %lx", suspend(thread, &count));
    printf(" %lu", count);
    printf(" resume %lx", resume(thread, &count));
    printf(" %lu", count);
    printf(" %lx", resume(thread, NULL));
    printf(" wait %lx", wait(thread, FALSE, NULL));
    GetExitCodeThread(thread, &code);
    printf(" %lu %ld\n", code, seen);
    status = ((CREATE_USER)function("RtlCreateUserThread"))(own, NULL, FALSE, 0, 0, 0, (void *)leaves, (void *)2, &thread, &id);
    printf("create %lx %d", status, (ULONG_PTR)id.process == GetCurrentProcessId() && id.thread);
    printf(" %lx", wait(thread, FALSE, NULL));
    GetExitCodeThread(thread, &code);
    printf(" %lu\n", code);
    time.QuadPart = 0;
    printf("event %lx", wait(event, FALSE, &time));
    SetEvent(event);
    printf(" %lx", wait(event, FALSE, &time));
    printf(" no handle %lx", wait(gone(), FALSE, &time));
    printf(" %lx\n", resume(gone(), &count));
    context.ContextFlags = CONTEXT_CONTROL;
    printf("registers %lx", ((REGISTERS)function("NtGetContextThread"))(GetCurrentThread(), &context));
    printf(" %lx\n", ((REGISTERS)function("NtGetContextThread"))(gone(), &context));
    added = ((ADD)function("RtlAddVectoredExceptionHandler"))(1, (void *)handler);
    RaiseException(0xe0001234, 0, 0, NULL);
    printf("handled %ld", seen);
    printf(" %lu", ((REMOVE)function("RtlRemoveVectoredExceptionHandler"))(added));
    printf(" %lu\n", ((REMOVE)function("RtlRemoveVectoredExceptionHandler"))(added));
    ((NUMBERS)function("RtlGetNtVersionNumbers"))(&major, &minor, &build);
    printf("version %lu %lu %lx\n", major, minor, build >> 28);
    id.process = (HANDLE)(ULONG_PTR)GetCurrentProcessId(), id.thread = NULL;
    printf("open %lx", ((OPEN)function("NtOpenProcess"))(&thread, PROCESS_QUERY_INFORMATION, attributes, &id));
    printf(" %d", GetProcessId(thread) == GetCurrentProcessId());
    id.process = (HANDLE)(ULONG_PTR)3333332;
    printf(" %lx\n", ((OPEN)function("NtOpenProcess"))(&thread, PROCESS_QUERY_INFORMATION, attributes, &id));
    printf("yield %d\n", ((YIELD)function("NtYieldExecution"))() >= 0);
    printf("the same %d", function("ZwClose") == function("NtClose"));
    printf(" %lx", ((CLOSE)function("ZwClose"))(event));
    printf(" %lx\n", ((CLOSE)function("ZwClose"))(gone()));
    return 0;
}
