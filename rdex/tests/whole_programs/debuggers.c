/* How programs look for a debugger, and end or look at threads. */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#pragma comment(lib, "ntdll")

NTSTATUS NTAPI NtSetInformationThread(HANDLE, ULONG, PVOID, ULONG);
NTSTATUS NTAPI NtClose(HANDLE);
NTSTATUS NTAPI NtQueryObject(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);

static void ask(const char *what, ULONG class, ULONG size) {
    ULONG_PTR value[8] = {77, 77, 77, 77, 77, 77, 77, 77};
    ULONG length = 99;
    NTSTATUS status = NtQueryInformationProcess(GetCurrentProcess(), class, value, size, &length);
    printf("%s %lx %d", what, status, status >= 0 ? (int)length : -1);
    if (class) printf(" %lx", status >= 0 ? (ULONG)value[0] : 0);
    printf("\n");
}

static void process(void) {
    PROCESS_BASIC_INFORMATION basic;
    PEB *peb;
    BOOL present = 5;
    ULONG length;
    NTSTATUS status = NtQueryInformationProcess(GetCurrentProcess(), 0, &basic, sizeof basic, &length);
#ifdef _WIN64
    peb = (PEB *)__readgsqword(0x60);
#else
    peb = (PEB *)__readfsdword(0x30);
#endif
    printf("%lx %d %d\n", status, basic.PebBaseAddress == peb, basic.UniqueProcessId == GetCurrentProcessId());
    ask("port", 7, sizeof(ULONG_PTR));
    ask("port", 7, 3);
    ask("object", 30, sizeof(ULONG_PTR));
    ask("flags", 31, 4);
    ask("wrong", 999, 4);
    printf("%d", CheckRemoteDebuggerPresent(GetCurrentProcess(), &present));
    printf(" %d %d\n", present, IsDebuggerPresent());
    printf("%d\n", peb->BeingDebugged);
}

static void thread(void) {
    ULONG hidden = 0;
    printf("hide %lx\n", NtSetInformationThread(GetCurrentThread(), 17, NULL, 0));
    printf("hide %lx\n", NtSetInformationThread(GetCurrentThread(), 17, &hidden, 4));
}

static void machine(void) {
    struct { BOOLEAN enabled, absent; } kernel = {5, 5};
    SYSTEM_BASIC_INFORMATION basic;
    ULONG length = 0;
    NTSTATUS status = NtQuerySystemInformation(35, &kernel, sizeof kernel, &length);
    printf("%lx %lu %d %d\n", status, length, kernel.enabled, kernel.absent);
    status = NtQuerySystemInformation(SystemBasicInformation, &basic, sizeof basic, &length);
    printf("%lx %d %d\n", status, length == sizeof basic, basic.NumberOfProcessors > 0);
    status = NtQuerySystemInformation(SystemBasicInformation, &basic, 4, &length);
    printf("%lx\n", status);
}

static void processes(void) {
    static char all[4 << 20];
    ULONG length = 0, parent = 0;
    char *at = all;
    NTSTATUS status = NtQuerySystemInformation(SystemProcessInformation, all, 100, &length);
    printf("%lx %d\n", status, length > 100);
    printf("%lx\n", NtQuerySystemInformation(SystemProcessInformation, all, sizeof all, &length));
    for (;;) {
        SYSTEM_PROCESS_INFORMATION *p = (void *)at;
        if ((ULONG_PTR)p->UniqueProcessId == GetCurrentProcessId())
            printf("%d %.4ls\n", p->NumberOfThreads > 0, p->ImageName.Buffer + p->ImageName.Length / 2 - 4);
        if ((ULONG_PTR)p->UniqueProcessId == 4) printf("%.*ls\n", p->ImageName.Length / 2, p->ImageName.Buffer);
        if (!p->NextEntryOffset) break;
        at += p->NextEntryOffset;
    }
    (void)parent;
}

static void object(void) {
    char text[300];
    ULONG length = 0;
    HANDLE event = CreateEventA(NULL, FALSE, FALSE, NULL);
    PUBLIC_OBJECT_TYPE_INFORMATION *type = (void *)text;
    NTSTATUS status = NtQueryObject(event, ObjectTypeInformation, text, sizeof text, &length);
    printf("%lx %.*ls\n", status, type->TypeName.Length / 2, type->TypeName.Buffer);
    printf("%lx\n", NtClose(event));
}

static volatile LONG started;

static DWORD WINAPI sleeper(LPVOID unused) {
    started = 1;
    Sleep(INFINITE);
    return 1;
}

static DWORD WINAPI spinner(LPVOID counter) {
    for (;;) ++*(volatile LONG *)counter;
}

static void threads(void) {
    DWORD id, code;
    volatile LONG counter = 0;
    CONTEXT context = {0};
    HANDLE one = CreateThread(NULL, 0, sleeper, NULL, 0, &id), same, two;
    /* A thread ended while the loader still starts it leaves the loader's locks held. */
    while (!started) Sleep(1);
    same = OpenThread(THREAD_ALL_ACCESS, FALSE, id);
    printf("same %d\n", GetThreadId(same) == id);
    printf("end %d\n", TerminateThread(same, 7));
    printf("%lu", WaitForSingleObject(one, INFINITE));
    GetExitCodeThread(one, &code);
    printf(" %lu\n", code);
    two = CreateThread(NULL, 0, spinner, (LPVOID)&counter, 0, &id);
    while (!counter) Sleep(1);
    printf("stop %lu\n", SuspendThread(two));
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    printf("context %d\n", GetThreadContext(two, &context));
#ifdef _WIN64
    printf("%d\n", context.Rip - (ULONG_PTR)spinner < 100);
    context.Rip = (ULONG_PTR)ExitThread;
    context.Rcx = 9;
    context.Rsp = context.Rsp / 16 * 16 - 0x108;
#else
    printf("%d\n", context.Eip - (ULONG_PTR)spinner < 100);
    context.Eip = (ULONG_PTR)ExitThread;
    context.Esp -= 0x100;
    ((DWORD *)context.Esp)[1] = 9;
#endif
    printf("context %d\n", SetThreadContext(two, &context));
    printf("go %lu\n", ResumeThread(two));
    WaitForSingleObject(two, INFINITE);
    GetExitCodeThread(two, &code);
    printf("%lu\n", code);
    SetLastError(0);
    same = OpenThread(THREAD_ALL_ACCESS, FALSE, 0x7FFFFFFC);
    printf("none %d %lu\n", same != NULL, GetLastError());
}

int main(void) {
    process();
    thread();
    machine();
    processes();
    object();
    threads();
    return 0;
}
