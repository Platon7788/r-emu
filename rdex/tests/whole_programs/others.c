/* What programs do to another process: give it memory, write there, and change where it
   begins. The other one is this program again, which never runs a line of its own. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef LONG(NTAPI *UNMAP)(HANDLE, void *);
typedef LONG(NTAPI *FACTS)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG(NTAPI *COPY)(HANDLE, void *, void *, SIZE_T, SIZE_T *);
typedef LONG(NTAPI *ALLOCATE)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);

#ifdef _WIN64
#define ENTRY Rcx
#define BLOCK Rdx
#else
#define ENTRY Eax
#define BLOCK Ebx
#endif

static void *function(const char *name) {
    return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}

static PROCESS_INFORMATION begin(void) {
    char path[MAX_PATH];
    STARTUPINFOA start = {sizeof start};
    PROCESS_INFORMATION info = {0};
    GetModuleFileNameA(NULL, path, sizeof path);
    printf("start %d\n", CreateProcessA(path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &start, &info));
    return info;
}

static void end(PROCESS_INFORMATION *info) {
    printf("end %d", TerminateProcess(info->hProcess, 3));
    printf(" %lu\n", WaitForSingleObject(info->hProcess, INFINITE));
    CloseHandle(info->hThread);
    CloseHandle(info->hProcess);
}

static void memory(HANDLE own) {
    char text[20] = {0};
    SIZE_T count = 7;
    DWORD old = 0;
    void *at = NULL;
    SIZE_T size = 100;
    char *base = VirtualAllocEx(own, NULL, 10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *next = VirtualAllocEx(own, NULL, 100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    printf("allocate %d %d\n", base != NULL, next != NULL && next != base);
    printf("write %d", WriteProcessMemory(own, base + 4090, "across pages", 13, &count));
    printf(" %d\n", (int)count);
    printf("read %d", ReadProcessMemory(own, base + 4088, text, 15, &count));
    printf(" %d %d%d%s\n", (int)count, text[0], text[1], text + 2);
    printf("write %d", WriteProcessMemory(own, base + 4094, "SS", 2, NULL));
    printf(" %d", WriteProcessMemory(own, base + 4102, "!", 2, NULL));
    printf(" %d", ReadProcessMemory(own, base + 4090, text, 13, NULL));
    printf(" %s\n", text);
    printf("too far %d", WriteProcessMemory(own, base + 12280, "0123456789", 10, &count));
    printf(" %d %lu\n", (int)count, GetLastError());
    printf("protect %d", VirtualProtectEx(own, base + 4096, 100, PAGE_EXECUTE_READ, &old));
    printf(" %lx", old);
    printf(" %d", VirtualProtectEx(own, base + 4096, 100, PAGE_READWRITE, &old));
    printf(" %lx\n", old);
    printf("free %d", VirtualFreeEx(own, base, 0, MEM_RELEASE));
    printf(" %d", VirtualFreeEx(own, base, 0, MEM_RELEASE));
    printf(" %lu\n", GetLastError());
    printf("gone %d", ReadProcessMemory(own, base, text, 4, &count));
    printf(" %d %lu\n", (int)count, GetLastError());
    printf("itself %lx %d", ((ALLOCATE)function("NtAllocateVirtualMemory"))(own, &at, 0, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), at != NULL);
    printf(" %d", (int)size);
    printf(" %lx", ((COPY)function("NtWriteVirtualMemory"))(own, at, "itself", 7, &count));
    printf(" %lx %s\n", ((COPY)function("NtReadVirtualMemory"))(own, at, text, 7, &count), text);
}

static void begins(PROCESS_INFORMATION *info) {
    ULONG_PTR facts[6] = {0}, base = 0;
    CONTEXT context = {0};
    char *room;
    LONG status = ((FACTS)function("NtQueryInformationProcess"))(info->hProcess, 0, facts, sizeof facts, NULL);
    printf("facts %lx %d\n", status, facts[4] == info->dwProcessId && facts[5] == GetCurrentProcessId());
    context.ContextFlags = CONTEXT_FULL;
    printf("registers %d", GetThreadContext(info->hThread, &context));
    printf(" %d", (ULONG_PTR)context.BLOCK == facts[1]);
    printf(" %d", ReadProcessMemory(info->hProcess, (char *)facts[1] + 2 * sizeof base, &base, sizeof base, NULL));
    printf(" %d\n", base != 0 && context.ENTRY > base && context.ENTRY < base + 0x100000);
    printf("taken %d\n", VirtualAllocEx(info->hProcess, (void *)base, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) != NULL);
    printf("unmap %lx", ((UNMAP)function("NtUnmapViewOfSection"))(info->hProcess, (void *)base));
    printf(" %lx\n", ((UNMAP)function("NtUnmapViewOfSection"))(info->hProcess, (void *)base));
    room = VirtualAllocEx(info->hProcess, (void *)base, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    printf("room %d", (ULONG_PTR)room == base);
    printf(" %d\n", WriteProcessMemory(info->hProcess, room, "MZ", 2, NULL));
    context.ENTRY = base + 0x1234;
    printf("set %d", SetThreadContext(info->hThread, &context));
    context.ENTRY = 0;
    printf(" %d", GetThreadContext(info->hThread, &context));
    printf(" %d\n", context.ENTRY == base + 0x1234);
}

int main(void) {
    PROCESS_INFORMATION info = begin();
    HANDLE thread;
    DWORD id = 0;
    memory(info.hProcess);
    begins(&info);
    end(&info);
    info = begin();
    thread = CreateRemoteThread(info.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"), (void *)1, 0, &id);
    printf("thread %d %d", thread != NULL, id != 0);
    printf(" %lu\n", WaitForSingleObject(thread, INFINITE));
    end(&info);
    return 0;
}
