/* Files and folders through their handles, and timers. */
#include <windows.h>
#include <stdio.h>

static const char *const names[] = {"basic", "standard", "name", "", "", "", "", "", "", "tag"};

static HANDLE open(const wchar_t *path, DWORD access) {
    return CreateFileW(path, access, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
}

static void ask(HANDLE file, int class, DWORD size) {
    DWORD data[64] = {0};
    BOOL result;
    SetLastError(0);
    result = GetFileInformationByHandleEx(file, class, data, size);
    printf("%s %lu: %d, error %lu", names[class], size, result, GetLastError());
    if (class == FileStandardInfo)
        printf(", size %lu, %d, links %lu, %lx", data[2], data[0] >= data[2], data[4], data[5] & 0xffff);
    if (class == FileBasicInfo) printf(", attributes %lx", data[8] & ~0x2000);
    if (class == FileAttributeTagInfo) printf(", %lx %lx", data[0] & ~0x2000, data[1]);
    /* Where the test runs is not the same. */
    if (class == FileNameInfo) printf(", %d", data[0] != 0 && data[0] < 500);
    printf("\n");
}

static void list(HANDLE folder, DWORD size) {
    static BYTE data[1024];
    int class = FileIdBothDirectoryRestartInfo;
    SetLastError(0);
    while (GetFileInformationByHandleEx(folder, class, data, size)) {
        FILE_ID_BOTH_DIR_INFO *info = (FILE_ID_BOTH_DIR_INFO *)data;
        for (;;) {
            printf(" [%.*ls %lld %lx +%lu]", (int)(info->FileNameLength / 2), info->FileName,
                   info->FileNameLength > 4 ? info->EndOfFile.QuadPart : 0,
                   info->FileAttributes & ~0x2000, info->NextEntryOffset);
            if (!info->NextEntryOffset) break;
            info = (FILE_ID_BOTH_DIR_INFO *)((BYTE *)info + info->NextEntryOffset);
        }
        printf(" |");
        class = FileIdBothDirectoryInfo;
    }
    printf(" error %lu\n", GetLastError());
}

static void delete(const wchar_t *path, DWORD access, int ex) {
    FILE_DISPOSITION_INFO plain = {TRUE};
    FILE_DISPOSITION_INFO_EX more = {ex};
    HANDLE file = open(path, access);
    BOOL result;
    SetLastError(0);
    result = ex ? SetFileInformationByHandle(file, FileDispositionInfoEx, &more, sizeof more)
                : SetFileInformationByHandle(file, FileDispositionInfo, &plain, sizeof plain);
    printf("delete %ls %d: %d, error %lu", path, ex, result, GetLastError());
    CloseHandle(file);
    printf(", left %d\n", GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
}

static void times(HANDLE file) {
    FILETIME a = {1, 0x1d00000}, b = {2, 0x1d00000}, read[3] = {0};
    BOOL result;
    SetLastError(0);
    result = SetFileTime(file, &a, NULL, &b);
    printf("set time %d, error %lu\n", result, GetLastError());
    result = GetFileTime(file, read, NULL, read + 2);
    printf("got %d: %lx %lx\n", result, read[0].dwLowDateTime, read[2].dwLowDateTime);
}

static void timers(void) {
    LARGE_INTEGER due;
    HANDLE pair[2];
    ULONGLONG start = GetTickCount64();
    pair[0] = CreateWaitableTimerW(NULL, FALSE, NULL);
    pair[1] = CreateWaitableTimerExW(NULL, NULL, 1, TIMER_ALL_ACCESS);
    printf("not set: %lu\n", WaitForSingleObject(pair[0], 0));
    due.QuadPart = -2000000;
    printf("set %d", SetWaitableTimer(pair[0], &due, 0, NULL, NULL, FALSE));
    due.QuadPart = -4000000;
    printf(" %d\n", SetWaitableTimer(pair[1], &due, 0, NULL, NULL, FALSE));
    printf("early: %lu\n", WaitForSingleObject(pair[1], 1));
    printf("any: %lu\n", WaitForMultipleObjects(2, pair, FALSE, INFINITE));
    printf("again: %lu\n", WaitForSingleObject(pair[0], 1));
    printf("other: %lu", WaitForSingleObject(pair[1], INFINITE));
    printf(" %lu\n", WaitForSingleObject(pair[1], 0));
    printf("%d\n", GetTickCount64() - start >= 300);
    SetWaitableTimer(pair[0], &due, 0, NULL, NULL, FALSE);
    SetWaitableTimer(pair[1], &due, 0, NULL, NULL, FALSE);
    printf("all: %lu\n", WaitForMultipleObjects(2, pair, TRUE, INFINITE));
    SetWaitableTimer(pair[0], &due, 0, NULL, NULL, FALSE);
    printf("cancel %d", CancelWaitableTimer(pair[0]));
    printf(": %lu\n", WaitForSingleObject(pair[0], 500));
}

int main(void) {
    static const DWORD sizes[] = {0, 4, 8, 23, 24, 39, 40, 250};
    LARGE_INTEGER length = {.QuadPart = 5000};
    wchar_t path[300] = L"";
    HANDLE file, folder;
    DWORD written, n;
    int i, size;
    CreateDirectoryW(L"dir", NULL);
    file = CreateFileW(L"dir\\File.txt", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(file, "hello", 5, &written, NULL);
    folder = open(L"dir", GENERIC_READ);
    for (i = 0; i < 10; i++)
        for (size = 0; names[i][0] && size < 8; size++)
            if (i != FileNameInfo || size < 3 || size == 7) ask(file, i, sizes[size]);
    ask(folder, FileStandardInfo, 24);
    ask(folder, FileAttributeTagInfo, 8);
    n = GetFinalPathNameByHandleW(file, path, 300, 0);
    printf("%d %.4ls %ls\n", n == wcslen(path), path, path + n - 13);
    printf("%d\n", GetFinalPathNameByHandleW(file, path, 5, 0) == n + 1);
    times(file);
    CloseHandle(file);

    file = open(L"dir\\File.txt", GENERIC_READ);
    times(file);
    CloseHandle(file);
    file = open(L"dir\\File.txt", GENERIC_WRITE);
    SetFileInformationByHandle(file, FileEndOfFileInfo, &length, sizeof length);
    ask(file, FileStandardInfo, 24);
    CloseHandle(file);

    CloseHandle(CreateFileW(L"dir\\b", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL));
    CreateDirectoryW(L"dir\\a longer name of a folder", NULL);
    list(folder, 1024);
    list(folder, 260);
    list(folder, 120);
    list(folder, 111);
    CloseHandle(folder);
    folder = open(L"dir\\b", GENERIC_READ);
    list(folder, 1024);
    CloseHandle(folder);

    delete(L"dir", DELETE, 0);
    delete(L"dir\\b", GENERIC_READ, 0);
    SetFileAttributesW(L"dir\\b", FILE_ATTRIBUTE_READONLY);
    delete(L"dir\\b", DELETE, 0);
    delete(L"dir\\b", DELETE, 3);
    delete(L"dir\\b", DELETE, 0x13);
    delete(L"dir\\File.txt", DELETE, 0);
    delete(L"dir\\a longer name of a folder", DELETE, 3);
    delete(L"dir", DELETE, 0);
    timers();

    for (i = 0; i < 8; i++) {
        static const ULONG asked[] = {0, 100, 8193, 20000, 4096, 40000, 5000000, 0};
        n = asked[i];
        SetLastError(0);
        size = SetThreadStackGuarantee(&n);
        printf("%d %lu %lu\n", size, n, GetLastError());
    }
    SetErrorMode(1);
    printf("%u", SetErrorMode(0));
    printf(" %u\n", GetErrorMode());
    printf("%d", IsWow64Process(GetCurrentProcess(), &i));
    printf(" %d\n", i);
    return 0;
}
