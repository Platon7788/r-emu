/* More of what programs ask: their own memory and file, hard links, attributes of new
   programs, services and the event log. */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "ntdll")
#pragma comment(lib, "advapi32")

LONG NTAPI RtlGetLastNtStatus(void);
LONG NTAPI RtlGetVersion(OSVERSIONINFOW *);

static void say(const char *what, DWORD value) {
    printf("%s %lu %lu\n", what, value, GetLastError());
    SetLastError(0);
}

static void own(void) {
    char text[300], tiny[5];
    WCHAR wide[300];
    DWORD size = 300;
    SIZE_T count = 99;
    MEMORY_BASIC_INFORMATION info;
    HANDLE self = GetCurrentProcess();
    say("image", QueryFullProcessImageNameA(self, 0, text, &size));
    printf("%d %d\n", size == strlen(text), GetModuleFileNameW(NULL, wide, 300) == size);
    size = 5;
    say("image", QueryFullProcessImageNameA(self, 0, tiny, &size));
    printf("%lu\n", size);
    say("read", ReadProcessMemory(self, "some text", text, 10, &count));
    printf("%s %d\n", text, (int)count);
    say("read", ReadProcessMemory(self, (void *)8, text, 10, &count));
    printf("%d\n", (int)count);
    say("write", WriteProcessMemory(self, text, "other", 6, &count));
    printf("%s %d\n", text, (int)count);
    say("query", VirtualQueryEx(self, text, &info, sizeof info) == sizeof info);
    printf("%lx %lx\n", info.State, info.Protect);
    say("class", SetPriorityClass(self, ABOVE_NORMAL_PRIORITY_CLASS));
    say("class", GetPriorityClass(self));
    say("class", SetPriorityClass(self, 5));
    say("class", SetPriorityClass(self, NORMAL_PRIORITY_CLASS));
}

static void links(void) {
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE file;
    DWORD count;
    char text[10] = "";
    CREATEFILE2_EXTENDED_PARAMETERS more = {sizeof more};
    file = CreateFileA("first", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(file, "shared", 6, &count, NULL);
    CloseHandle(file);
    SetLastError(0);
    say("link", CreateHardLinkA("second", "first", NULL));
    say("again", CreateHardLinkW(L"second", L"first", NULL));
    say("none", CreateHardLinkA("third", "missing", NULL));
    file = CreateFile2(L"second", GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, &more);
    say("open", file != INVALID_HANDLE_VALUE);
    GetFileInformationByHandle(file, &info);
    ReadFile(file, text, 9, &count, NULL);
    printf("%lu %s\n", info.nNumberOfLinks, text);
    CloseHandle(file);
    SetLastError(0);
    say("delete", DeleteFileA("first"));
    file = CreateFile2(L"second", GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, NULL);
    GetFileInformationByHandle(file, &info);
    printf("%lu\n", info.nNumberOfLinks);
    CloseHandle(file);
    say("delete", DeleteFileA("second"));
}

static void attributes(void) {
    SIZE_T size = 0;
    LPPROC_THREAD_ATTRIBUTE_LIST list;
    HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    say("size", InitializeProcThreadAttributeList(NULL, 2, 0, &size));
    printf("%d\n", (int)size);
    list = HeapAlloc(GetProcessHeap(), 0, size);
    say("list", InitializeProcThreadAttributeList(list, 2, 0, &size));
    say("update", UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handle, sizeof handle, NULL, NULL));
    say("again", UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handle, sizeof handle, NULL, NULL));
    say("short", UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &handle, 1, NULL, NULL));
    DeleteProcThreadAttributeList(list);
}

static void machine(void) {
    OSVERSIONINFOEXW version = {sizeof version};
    WCHAR name[100];
    char narrow[100];
    DWORD size = 0, i;
    HANDLE semaphore = CreateSemaphoreA(NULL, 1, 2, "a semaphore"), other;
    printf("%lx %d\n", RtlGetVersion((OSVERSIONINFOW *)&version), version.dwMajorVersion >= 10);
    say("name", GetComputerNameExW(ComputerNameNetBIOS, NULL, &size));
    printf("%d\n", size > 1);
    for (i = 0; i < 9; i++) {
        size = 100;
        if (!GetComputerNameExW(i, name, &size)) break;
    }
    say("names", i);
    size = 100;
    say("name", GetComputerNameExA(ComputerNamePhysicalNetBIOS, narrow, &size));
    printf("%d\n", strlen(narrow) == size);
    say("wrong", GetComputerNameExW(9, name, &size));
    other = OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, FALSE, "a semaphore");
    say("semaphore", other != NULL);
    say("wait", WaitForSingleObject(other, 0));
    say("wait", WaitForSingleObject(semaphore, 0));
    say("none", OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, FALSE, "another") != NULL);
    printf("%d %d\n", IsDBCSLeadByte(0x81), IsDBCSLeadByteEx(932, 0x81));
    CreateFileA("missing", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    printf("%lx\n", RtlGetLastNtStatus());
    SetLastError(0);
}

static void heaps(void) {
    HANDLE heap = HeapCreate(0, 0, 0);
    PROCESS_HEAP_ENTRY entry;
    void *block = HeapAlloc(heap, 0, 100), *other = HeapAlloc(heap, 0, 20);
    int found = 0;
    entry.lpData = NULL;
    while (HeapWalk(heap, &entry)) {
        if (!(entry.wFlags & PROCESS_HEAP_ENTRY_BUSY)) continue;
        if (entry.lpData == block) found += (int)entry.cbData;
        if (entry.lpData == other) found += (int)entry.cbData;
    }
    say("end", found);
    HeapDestroy(heap);
}

static void services(void) {
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), service;
    HANDLE log;
    const char *text[] = {"a message"};
    say("manager", manager != NULL);
    service = OpenServiceW(manager, L"No such service", SERVICE_QUERY_STATUS);
    say("service", service != NULL);
    service = OpenServiceA(manager, "a / name", SERVICE_QUERY_STATUS);
    say("service", service != NULL);
    say("close", CloseServiceHandle(manager));
    say("close", CloseServiceHandle(NULL));
    log = RegisterEventSourceA(NULL, "a program");
    say("log", log != NULL);
    say("close", DeregisterEventSource(log));
    (void)text;
}

int main(void) {
    SetLastError(0);
    own();
    links();
    attributes();
    machine();
    heaps();
    services();
    return 0;
}
