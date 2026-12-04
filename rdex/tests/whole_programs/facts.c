/* Smaller facts of the machine, the process and its thread. */
#include <windows.h>
#include <psapi.h>
#include <winioctl.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "ntdll")

static void say(const char *what, DWORD value) {
    printf("%s %lu %lu\n", what, value, GetLastError());
    SetLastError(0);
}

static void processors(void) {
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION all[256];
    char more[8000];
    DWORD size = 0;
    DWORD_PTR own, machine;
    say("count", GetLogicalProcessorInformation(NULL, &size));
    printf("%d\n", size != 0 && size % sizeof all[0] == 0);
    size = sizeof all;
    say("processors", GetLogicalProcessorInformation(all, &size));
    size = 0;
    say("count", GetLogicalProcessorInformationEx(RelationProcessorCore, NULL, &size));
    printf("%d\n", size != 0);
    size = sizeof more;
    say("processors", GetLogicalProcessorInformationEx(RelationProcessorCore, (void *)more, &size));
    GetProcessAffinityMask(GetCurrentProcess(), &own, &machine);
    say("affinity", SetProcessAffinityMask(GetCurrentProcess(), own));
    say("affinity", SetProcessAffinityMask(GetCurrentProcess(), 0));
    say("affinity", SetThreadAffinityMask(GetCurrentThread(), 1) == own);
    say("affinity", SetThreadAffinityMask(GetCurrentThread(), 0) == 0);
}

static void languages(void) {
    ULONG count = 0, size = 0;
    WCHAR text[100];
    say("set", SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"en-US\0", &count));
    say("count", count);
    say("size", GetThreadPreferredUILanguages(MUI_LANGUAGE_NAME | MUI_THREAD_LANGUAGES, &count, NULL, &size));
    printf("%lu %lu\n", count, size);
    say("get", GetThreadPreferredUILanguages(MUI_LANGUAGE_NAME | MUI_THREAD_LANGUAGES, &count, text, &size));
    printf("%lu %lu %ls\n", count, size, text);
    say("set", SetThreadPreferredUILanguages(0, NULL, &count));
}

static void files(void) {
    OVERLAPPED place = {0};
    HANDLE file = CreateFileA("locked", GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL), other;
    DWORD count, sectors, bytes, free, all;
    char text[20] = "some text";
    WriteFile(file, text, 10, &count, NULL);
    SetLastError(0);
    other = CreateFileA("locked", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    say("lock", LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 5, 0, &place));
    say("again", LockFileEx(other, LOCKFILE_FAIL_IMMEDIATELY, 0, 5, 0, &place));
    place.Offset = 5;
    say("beside", LockFileEx(other, LOCKFILE_FAIL_IMMEDIATELY, 0, 5, 0, &place));
    say("read", ReadFile(other, text, 3, &count, NULL));
    SetFilePointer(other, 5, NULL, FILE_BEGIN);
    say("read", ReadFile(other, text, 3, &count, NULL));
    place.Offset = 0;
    say("unlock", UnlockFileEx(file, 0, 5, 0, &place));
    say("unlock", UnlockFileEx(file, 0, 5, 0, &place));
    say("lock", LockFile(other, 0, 0, 100, 0));
    say("unlock", UnlockFile(other, 0, 0, 100, 0));
    say("control", DeviceIoControl(file, FSCTL_GET_REPARSE_POINT, NULL, 0, text, 20, &count, NULL));
    CloseHandle(other);
    CloseHandle(file);
    say("space", GetDiskFreeSpaceA(NULL, &sectors, &bytes, &free, &all));
    printf("%lu %lu\n", sectors, bytes);
}

static void memory(void) {
    PROCESS_MEMORY_COUNTERS_EX own;
    ULONG_PTR low, high;
    say("memory", GetProcessMemoryInfo(GetCurrentProcess(), (PPROCESS_MEMORY_COUNTERS)&own, sizeof own));
    printf("%d %d\n", own.cb == sizeof own, own.WorkingSetSize != 0 && own.PeakWorkingSetSize >= own.WorkingSetSize);
    say("memory", GetProcessMemoryInfo(GetCurrentProcess(), (PPROCESS_MEMORY_COUNTERS)&own, 10));
    GetCurrentThreadStackLimits(&low, &high);
    printf("%d\n", low < (ULONG_PTR)&low && (ULONG_PTR)&low < high);
}

static void texts(void) {
    UNICODE_STRING text = {1, 2, NULL};
    ANSI_STRING narrow;
    RtlInitUnicodeString(&text, L"letters");
    printf("%u %u %ls\n", text.Length, text.MaximumLength, text.Buffer);
    RtlInitUnicodeString(&text, NULL);
    printf("%u %u %d\n", text.Length, text.MaximumLength, text.Buffer == NULL);
    RtlInitAnsiString(&narrow, "letters");
    printf("%u %u %s\n", narrow.Length, narrow.MaximumLength, narrow.Buffer);
    printf("%lx\n", RtlAnsiStringToUnicodeString(&text, &narrow, TRUE));
    printf("%u %u %ls\n", text.Length, text.MaximumLength, text.Buffer);
    RtlFreeUnicodeString(&text);
    printf("%u %d\n", text.Length, text.Buffer == NULL);
    printf("%lu %lu\n", RtlNtStatusToDosError(0xC0000022), RtlNtStatusToDosError(0xC0000034));
}

int main(void) {
    SetLastError(0);
    processors();
    languages();
    files();
    memory();
    texts();
    return 0;
}
