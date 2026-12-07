/* Calls that only a run with a simulated world answers. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <sddl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <wininet.h>
#define PSAPI_VERSION 1
#include <psapi.h>
#pragma comment(lib, "advapi32")
#pragma comment(lib, "bcrypt")
#pragma comment(lib, "ntdll")
#pragma comment(lib, "psapi")
#pragma comment(lib, "shell32")
#pragma comment(lib, "urlmon")
#pragma comment(lib, "user32")
#pragma comment(lib, "winhttp")
#pragma comment(lib, "wininet")
#pragma comment(lib, "ws2_32")

#define EXPORT __declspec(dllexport) unsigned __cdecl

/* The same on every Windows, so the host runs it too. */
EXPORT s_environment(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char *a = (char *)out + 64;
    WCHAR *w = (WCHAR *)(out + 96), *block, *p;
    SetLastError(0);
    n[0] = GetEnvironmentVariableA("os", a, 32);
    n[1] = GetEnvironmentVariableA("OS", a + 16, 11);
    n[2] = GetEnvironmentVariableA("OS", a + 28, 10);
    n[3] = GetEnvironmentVariableW(L"OS", w, 11);
    n[4] = GetEnvironmentVariableW(L"OS", NULL, 0);
    n[5] = GetEnvironmentVariableW(L"No such variable", w, 11);
    n[6] = GetLastError();
    block = GetEnvironmentStringsW();
    for (p = block; *p; p++) {
        if (p[0] == 'O' && p[1] == 'S' && p[2] == '=') n[7] = p[3];
        while (*p) p++;
    }
    n[8] = FreeEnvironmentStringsW(block);
    return 1;
}

EXPORT s_start(unsigned char *out) {
    DWORD *n = (DWORD *)(out + 128);
    char *a = GetCommandLineA();
    WCHAR *w = GetCommandLineW();
    STARTUPINFOA sa;
    STARTUPINFOW sw;
    int i;
    for (i = 0; a[i]; i++) out[i] = a[i];
    for (i = 0; w[i]; i++) out[64 + i] = (unsigned char)w[i];
    GetStartupInfoA(&sa);
    GetStartupInfoW(&sw);
    n[0] = sa.cb == sizeof sa && sw.cb == sizeof sw;
    n[1] = sa.dwFlags;
    n[2] = sw.lpDesktop[0] == sa.lpDesktop[0] && sw.lpTitle[0] == sa.lpTitle[0];
    n[3] = sw.hStdOutput == sa.hStdOutput && a == GetCommandLineA();
    return 1;
}

EXPORT s_streams(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), o = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE e = GetStdHandle(STD_ERROR_HANDLE);
    n[0] = GetFileType(in) | GetFileType(o) << 8 | GetFileType(e) << 16;
    n[1] = GetConsoleMode(o, n + 2);
    n[2] = GetLastError();
    n[3] = WriteFile(o, "output", 6, n + 4, NULL);
    n[5] = FlushFileBuffers(o);
    n[6] = ReadFile(in, out + 64, 8, n + 7, NULL);
    n[8] = GetLastError();
    n[9] = SetStdHandle(STD_OUTPUT_HANDLE, e);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "errors", 6, n + 10, NULL);
    n[11] = GetStdHandle(5) == INVALID_HANDLE_VALUE;
    n[12] = GetLastError();
    n[13] = GetConsoleOutputCP() != 0;
    return 1;
}

EXPORT s_exit(unsigned char *out) {
    ExitProcess(7);
}

EXPORT s_terminate(unsigned char *out) {
    typedef LONG(WINAPI * Policy)(HANDLE, int *);
    HMODULE base = GetModuleHandleW(L"kernelbase.dll");
    Policy policy = (Policy)GetProcAddress(base, "AppPolicyGetProcessTerminationMethod");
    int method = 9;
    if (policy((HANDLE)(LONG_PTR)-6, &method) == 0 && method == 0)
        TerminateProcess(GetCurrentProcess(), 8);
    return 1;
}

/* Files. `C:\given.txt` is there and holds "given". The answers are compared
   with Windows in `whole_programs`; here every function is called by name. */
EXPORT s_position(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    LARGE_INTEGER by, at;
    HANDLE f = CreateFileW(L"C:\\new.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    WriteFile(f, "0123456789", 10, n, NULL);
    n[1] = SetFilePointer(f, -4, NULL, FILE_END);
    SetEndOfFile(f);
    n[2] = GetFileSize(f, NULL);
    by.QuadPart = -5;
    n[3] = SetFilePointerEx(f, by, &at, FILE_CURRENT);
    n[4] = (DWORD)at.QuadPart;
    ReadFile(f, out + 64, 16, n + 5, NULL);
    GetFileSizeEx(f, &at);
    n[6] = (DWORD)at.QuadPart;
    n[7] = CloseHandle(f);
    return 1;
}

EXPORT s_attributes(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    BY_HANDLE_FILE_INFORMATION info;
    WIN32_FILE_ATTRIBUTE_DATA data;
    HANDLE f = CreateFileA("c:/GIVEN.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    GetFileInformationByHandle(f, &info);
    n[0] = info.nFileSizeLow | info.nNumberOfLinks << 8 | info.dwFileAttributes << 16;
    n[1] = GetFileAttributesA("given.txt");
    n[2] = SetFileAttributesA("given.txt", FILE_ATTRIBUTE_READONLY);
    n[3] = GetFileAttributesW(L"given.txt");
    n[4] = SetFileAttributesW(L"given.txt", FILE_ATTRIBUTE_HIDDEN);
    GetFileAttributesExA("given.txt", GetFileExInfoStandard, &data);
    n[5] = data.dwFileAttributes | data.nFileSizeLow << 16;
    GetFileAttributesExW(L"Windows", GetFileExInfoStandard, &data);
    n[6] = data.dwFileAttributes;
    return 1;
}

EXPORT s_names(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = CopyFileA("given.txt", "a.txt", TRUE);
    n[1] = CopyFileW(L"given.txt", L"a.txt", TRUE);
    n[2] = MoveFileA("a.txt", "b.txt");
    n[3] = MoveFileW(L"b.txt", L"given.txt");
    n[4] = MoveFileExA("b.txt", "given.txt", MOVEFILE_REPLACE_EXISTING);
    n[5] = MoveFileExW(L"given.txt", L"c.txt", 0);
    n[6] = DeleteFileA("given.txt");
    n[7] = DeleteFileW(L"c.txt");
    return 1;
}

EXPORT s_folders(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = CreateDirectoryA("one", NULL);
    n[1] = CreateDirectoryW(L"one\\two", NULL);
    n[2] = RemoveDirectoryA("one");
    n[3] = SetCurrentDirectoryA("one");
    n[4] = GetCurrentDirectoryA(32, (char *)out + 64);
    n[5] = RemoveDirectoryW(L"two");
    n[6] = SetCurrentDirectoryW(L"..");
    n[7] = GetCurrentDirectoryW(16, (WCHAR *)(out + 96));
    return 1;
}

EXPORT s_search(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    WIN32_FIND_DATAA a;
    WIN32_FIND_DATAW w;
    HANDLE f = FindFirstFileA("C:\\*", &a);
    out[64] = a.cFileName[0];
    n[0] = FindNextFileA(f, &a);
    out[65] = a.cFileName[0];
    n[1] = FindNextFileW(f, &w);
    out[66] = (unsigned char)w.cFileName[0];
    n[2] = FindClose(f);
    f = FindFirstFileW(L"C:\\*.txt", &w);
    out[67] = (unsigned char)w.cFileName[0];
    n[3] = w.nFileSizeLow;
    n[4] = FindNextFileW(f, &w);
    n[5] = FindFirstFileExA("C:\\w*", FindExInfoBasic, &a, FindExSearchNameMatch, NULL, 0) != f;
    out[68] = a.cFileName[0];
    n[6] = FindFirstFileExW(L"C:\\x*", FindExInfoStandard, &w, FindExSearchNameMatch, NULL, 0) ==
           INVALID_HANDLE_VALUE;
    return 1;
}

EXPORT s_paths(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char a[MAX_PATH], *last;
    WCHAR w[MAX_PATH], *wide_last;
    n[0] = GetFullPathNameA("x\\..\\y.txt", MAX_PATH, (char *)out + 64, &last);
    n[1] = (DWORD)(last - (char *)out);
    n[2] = GetFullPathNameW(L"/a/b/", MAX_PATH, w, &wide_last);
    n[3] = wide_last == NULL;
    n[4] = GetTempFileNameA("C:\\", "pre", 0xAB, (char *)out + 96);
    n[5] = GetTempFileNameW(L"C:\\", L"p", 0, w);
    n[6] = GetTempPathA(MAX_PATH, a) == GetTempPathW(MAX_PATH, w);
    n[7] = GetTempPath2A(MAX_PATH, a) == GetTempPath2W(3, w) - 1;
    return 1;
}

EXPORT s_drives(unsigned char *out) {
    DWORD *n = (DWORD *)out, serial, again;
    ULARGE_INTEGER available, total, space;
    n[0] = GetLogicalDrives();
    n[1] = GetDriveTypeA("C:\\") << 8 | GetDriveTypeW(L"D:\\");
    n[2] = GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, (char *)out + 64, 8);
    n[3] = GetVolumeInformationW(NULL, NULL, 0, &again, n + 4, NULL, NULL, 0);
    n[5] = serial == again;
    n[6] = GetDiskFreeSpaceExA("C:\\", &available, &total, &space);
    n[7] = GetDiskFreeSpaceExW(NULL, NULL, NULL, &available);
    n[8] = available.QuadPart == space.QuadPart && space.QuadPart < total.QuadPart;
    return 1;
}

EXPORT s_system(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    WCHAR w[MAX_PATH];
    n[0] = GetSystemDirectoryA((char *)out + 64, 32);
    n[1] = GetSystemDirectoryW(w, 3);
    n[2] = GetWindowsDirectoryA((char *)out + 96, 32);
    n[3] = GetWindowsDirectoryW(w, MAX_PATH);
    n[4] = SetEnvironmentVariableA("own", "1");
    n[5] = SetEnvironmentVariableW(L"Own2", L"2");
    n[6] = ExpandEnvironmentStringsA("%OWN%%own2%", (char *)out + 112, 8);
    n[7] = ExpandEnvironmentStringsW(L"%own%", w, 8);
    return 1;
}

EXPORT s_local_time(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    TIME_ZONE_INFORMATION zone;
    SYSTEMTIME date, local;
    FILETIME time = {0x12345678, 0x01D00000}, other;
    GetLocalTime(&date);
    n[0] = date.wYear << 16 | date.wMonth << 8 | date.wDay;
    n[1] = FileTimeToLocalFileTime(&time, &other);
    n[2] = CompareFileTime(&time, &other);
    n[3] = LocalFileTimeToFileTime(&time, &other);
    n[4] = SystemTimeToTzSpecificLocalTime(NULL, &date, &local) && local.wHour == date.wHour;
    n[5] = TzSpecificLocalTimeToSystemTime(NULL, &date, &local) && local.wHour == date.wHour;
    n[6] = GetTimeZoneInformation(&zone);
    n[7] = zone.Bias << 16 | zone.StandardName[0] << 8 | zone.DaylightName[1];
    return 1;
}

/* The same on every machine, and without a world too. */
EXPORT s_dates(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    SYSTEMTIME *date = (SYSTEMTIME *)(out + 64), now;
    FILETIME time = {0x12345678, 0x01D00000}, *back = (FILETIME *)(out + 96);
    n[0] = FileTimeToSystemTime(&time, date);
    n[1] = SystemTimeToFileTime(date, back);
    n[2] = CompareFileTime(&time, back);
    GetSystemTime(&now);
    n[3] = now.wYear >= 2020 && now.wDay <= 31;
    return 1;
}

/* A position far behind the end, and what was never there. */
static HANDLE far_away(void) {
    LARGE_INTEGER by;
    HANDLE f = CreateFileW(L"C:/far", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    by.QuadPart = 1ll << 40;
    SetFilePointerEx(f, by, NULL, FILE_BEGIN);
    return f;
}

EXPORT s_far(unsigned char *out) {
    return WriteFile(far_away(), "x", 1, (DWORD *)out, NULL);
}

EXPORT s_far_end(unsigned char *out) {
    return SetEndOfFile(far_away());
}

/* A duplicate that closes its source, and a file that goes with its last handle. */
EXPORT s_last_handle(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE self = GetCurrentProcess(), copy;
    HANDLE f = CreateFileW(L"C:/once", GENERIC_WRITE, 0, NULL, CREATE_NEW,
                           FILE_FLAG_DELETE_ON_CLOSE, NULL);
    n[0] = DuplicateHandle(self, f, self, &copy, 0, FALSE,
                           DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
    n[1] = GetFileAttributesW(L"C:/once") != INVALID_FILE_ATTRIBUTES;
    n[2] = DuplicateHandle(self, copy, self, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
    n[3] = GetFileAttributesW(L"C:/once") != INVALID_FILE_ATTRIBUTES;
    f = CreateFileW(L"C:/once", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    n[4] = f != INVALID_HANDLE_VALUE;
    return 1;
}

/* The registry. `HKEY_CURRENT_USER\Software\Given` is there with the text "a" of
   its value `text`. The answers are compared with Windows in `whole_programs`. */
static HKEY given(void) {
    HKEY key = NULL;
    RegOpenKeyExW(HKEY_CURRENT_USER, L"software\\GIVEN", 0, KEY_ALL_ACCESS, &key);
    return key;
}

EXPORT s_values(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 8;
    HKEY key = given();
    n[0] = RegQueryValueExW(key, L"TEXT", NULL, n + 1, out + 64, &size);
    size = 8;
    n[2] = RegQueryValueExA(key, "none", NULL, NULL, out + 72, &size);
    n[3] = RegSetValueExW(key, L"new", 0, REG_DWORD, (BYTE *)"\1\2\3\4", 4);
    n[4] = RegSetValueExA(key, "text", 0, REG_SZ, (BYTE *)"xyz", 4);
    size = 4;
    n[5] = RegGetValueW(HKEY_CURRENT_USER, L"Software\\Given", L"new", RRF_RT_REG_DWORD,
                        NULL, n + 6, &size);
    size = 8;
    n[7] = RegGetValueA(key, NULL, "text", RRF_RT_REG_SZ, NULL, out + 72, &size);
    n[8] = RegDeleteValueW(key, L"new");
    n[9] = RegDeleteValueA(key, "new");
    return 1;
}

EXPORT s_keys(unsigned char *out) {
    DWORD *n = (DWORD *)out, how = 0;
    HKEY a, b, root = given();
    n[0] = RegCreateKeyExW(root, L"One\\Two", 0, NULL, 0, KEY_READ, NULL, &a, &how);
    n[1] = how;
    n[2] = RegCreateKeyExA(root, "one", 0, NULL, 0, KEY_READ, NULL, &b, &how);
    n[3] = how;
    n[4] = RegOpenKeyExA(b, "two", 0, KEY_READ, &b);
    n[5] = RegFlushKey(b);
    n[6] = RegCloseKey(b);
    n[7] = RegDeleteKeyW(root, L"one");
    n[8] = RegDeleteKeyA(root, "one\\two");
    n[9] = RegDeleteTreeW(root, L"One");
    n[10] = RegDeleteTreeA(root, "One");
    return 1;
}

EXPORT s_old_keys(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HKEY a = NULL, b = NULL;
    n[0] = RegCreateKeyW(HKEY_LOCAL_MACHINE, L"Software\\Old", &a);
    n[1] = RegCreateKeyA(a, "One", &b);
    n[2] = RegOpenKeyW(a, L"one", &b);
    n[3] = RegOpenKeyA(a, "none", &b);
    n[4] = RegEnumKeyW(a, 0, (WCHAR *)(out + 64), 8);
    n[5] = RegEnumKeyA(a, 0, (char *)out + 80, 8);
    n[6] = RegDeleteKeyExW(a, L"One", 0, 0);
    n[7] = RegDeleteKeyExA(a, "One", 0, 0);
    return 1;
}

EXPORT s_listing(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 8, kind;
    HKEY key;
    n[0] = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0, KEY_READ, &key);
    n[1] = RegEnumKeyExW(key, 0, (WCHAR *)(out + 64), &size, NULL, NULL, NULL, NULL);
    size = 16;
    n[2] = RegEnumKeyExA(key, 1, (char *)out + 80, &size, NULL, NULL, NULL, NULL);
    n[3] = RegQueryInfoKeyW(key, NULL, NULL, NULL, n + 4, NULL, NULL, n + 5, NULL, NULL, NULL, NULL);
    key = given();
    n[6] = RegQueryInfoKeyA(key, NULL, NULL, NULL, n + 7, NULL, NULL, n + 8, NULL, NULL, NULL, NULL);
    size = 8;
    n[9] = RegEnumValueW(key, 0, (WCHAR *)(out + 96), &size, NULL, &kind, NULL, NULL);
    size = 8;
    n[10] = RegEnumValueA(key, 1, (char *)out + 112, &size, NULL, &kind, NULL, NULL);
    return 1;
}

#pragma warning(disable : 4996)
EXPORT s_versions(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    OSVERSIONINFOA narrow = {sizeof narrow};
    OSVERSIONINFOEXW wide = {sizeof wide};
    DWORDLONG mask;
    n[0] = GetVersion();
    n[1] = GetVersionExA(&narrow);
    n[2] = narrow.dwMinorVersion;
    n[3] = GetVersionExW((OSVERSIONINFOW *)&wide);
    n[4] = wide.dwBuildNumber;
    mask = VerSetConditionMask(0, VER_MINORVERSION, VER_GREATER_EQUAL);
    n[5] = (DWORD)mask;
    n[6] = VerifyVersionInfoW(&wide, VER_MINORVERSION, mask);
    wide.dwMinorVersion = 3;
    n[7] = VerifyVersionInfoW(&wide, VER_MINORVERSION, mask);
    n[8] = GetLastError();
    return 1;
}

static BOOL WINAPI interrupted(DWORD kind) {
    return kind == 0;
}

EXPORT s_interrupts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = SetConsoleCtrlHandler(interrupted, TRUE);
    n[1] = SetConsoleCtrlHandler(interrupted, FALSE);
    n[2] = SetConsoleCtrlHandler(interrupted, FALSE);
    n[3] = GetLastError();
    return 1;
}

/* Only newer headers have it. */
EXPORT s_by_name(unsigned char *out) {
    typedef BOOL(WINAPI * Function)(PCWSTR, int, PVOID, ULONG);
    HMODULE dll = GetModuleHandleA("kernel32.dll");
    Function function = (Function)GetProcAddress(dll, "GetFileInformationByName");
    DWORD *n = (DWORD *)out;
    DWORD info[26];
    n[0] = function(L"given.txt", 3, info, sizeof info);
    n[1] = info[12];
    n[2] = info[14];
    n[3] = function(L"none", 3, info, sizeof info);
    n[4] = GetLastError();
    return 1;
}

EXPORT s_handles(unsigned char *out) {
    DWORD *n = (DWORD *)out, info[10], written;
    LARGE_INTEGER length;
    FILETIME time = {5, 6}, read = {0, 0};
    HANDLE file = CreateFileW(L"given.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    length.QuadPart = 3;
    n[0] = SetFileInformationByHandle(file, FileEndOfFileInfo, &length, sizeof length);
    n[1] = GetFileInformationByHandleEx(file, FileStandardInfo, info, 24);
    n[2] = info[2];
    n[3] = SetFileTime(file, NULL, &time, NULL);
    n[4] = GetFileTime(file, NULL, &read, NULL);
    n[5] = read.dwHighDateTime;
    n[6] = GetFinalPathNameByHandleW(file, (WCHAR *)(out + 64), 20, 0);
    n[7] = GetFinalPathNameByHandleA(file, (char *)out + 104, 20, VOLUME_NAME_NONE);
    written = 0;
    n[8] = WriteFile(file, "abcd", 4, &written, NULL);
    return 1;
}

typedef struct {
    ULONG length;
    HANDLE root;
    void *name;
    ULONG attributes;
    void *security, *quality;
} Object;
typedef struct {
    USHORT length, room;
    WCHAR *text;
} Text;
typedef struct {
    void *status;
    ULONG_PTR count;
} Block;
#define CALL __declspec(dllimport) LONG NTAPI
CALL NtOpenFile(HANDLE *, ULONG, Object *, Block *, ULONG, ULONG);
CALL NtReadFile(HANDLE, HANDLE, void *, void *, Block *, void *, ULONG, LARGE_INTEGER *, ULONG *);
CALL NtWriteFile(HANDLE, HANDLE, void *, void *, Block *, void *, ULONG, LARGE_INTEGER *, ULONG *);

EXPORT s_system_calls(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE file = NULL, root;
    Text name = {18, 18, L"given.txt"}, none = {8, 8, L"none"}, whole = {34, 34, L"\\??\\C:\\given.txt"};
    Object object = {sizeof object, NULL, &name};
    Block block = {0};
    root = CreateFileW(L"C:\\", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    object.root = root;
    n[0] = NtOpenFile(&file, GENERIC_READ | GENERIC_WRITE, &object, &block, 7, 0);
    n[1] = NtReadFile(file, NULL, NULL, NULL, &block, out + 64, 20, NULL, NULL);
    n[2] = (DWORD)block.count;
    n[3] = NtReadFile(file, NULL, NULL, NULL, &block, out + 64, 20, NULL, NULL);
    n[4] = NtWriteFile(file, NULL, NULL, NULL, &block, "more", 4, NULL, NULL);
    n[5] = (DWORD)block.count;
    object.name = &none;
    n[6] = NtOpenFile(&file, GENERIC_READ, &object, &block, 7, 0);
    object.root = NULL;
    object.name = &whole;
    whole.length = whole.room = 32;
    n[7] = NtOpenFile(&file, GENERIC_READ, &object, &block, 7, 0);
    /* It must be a folder, or a file. */
    n[8] = NtOpenFile(&file, GENERIC_READ, &object, &block, 7, 1);
    whole.length = 14;
    n[9] = NtOpenFile(&file, GENERIC_READ, &object, &block, 7, 0x40);
    return 1;
}

EXPORT s_console(unsigned char *out) {
    DWORD *n = (DWORD *)out, count;
    HANDLE to = GetStdHandle(STD_OUTPUT_HANDLE), from = GetStdHandle(STD_INPUT_HANDLE);
    n[0] = SetConsoleMode(to, 1);
    n[1] = WriteConsoleA(to, "a", 1, &count, NULL);
    n[2] = WriteConsoleW(to, L"a", 1, &count, NULL);
    n[3] = ReadConsoleA(from, out + 64, 1, &count, NULL);
    n[4] = ReadConsoleW(from, out + 64, 1, &count, NULL);
    n[5] = GetLastError();
    return 1;
}

BOOLEAN NTAPI SystemFunction036(void *, ULONG);

EXPORT s_random(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = BCryptGenRandom(NULL, out + 64, 16, 2);
    n[1] = SystemFunction036(out + 80, 13);
    /* No library to link with has it. */
    n[2] = ((BOOL(WINAPI *)(void *, SIZE_T))GetProcAddress(
        LoadLibraryA("bcryptprimitives.dll"), "ProcessPrng"))(out + 96, 8);
    return 1;
}

EXPORT s_machine(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    BOOL narrow;
    MEMORYSTATUSEX memory = {sizeof memory};
    SYSTEM_INFO info;
    n[0] = GlobalMemoryStatusEx(&memory);
    n[1] = (DWORD)(memory.ullTotalPhys >> 30);
    n[2] = SetErrorMode(5);
    n[3] = GetErrorMode();
    n[4] = IsWow64Process(GetCurrentProcess(), &narrow);
    n[5] = narrow == (sizeof(void *) == 4);
    GetNativeSystemInfo(&info);
    n[6] = info.wProcessorArchitecture;
    n[7] = (DWORD)GetLargePageMinimum();
    return 1;
}

EXPORT s_own_thread(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    ULONG size = 100;
    n[0] = SetThreadStackGuarantee(&size);
    n[1] = size;
    n[2] = SwitchToThread();
    n[3] = SetThreadDescription(GetCurrentThread(), L"main");
    return 1;
}

EXPORT s_people(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 16;
    n[0] = GetComputerNameA((char *)out + 64, &size);
    n[1] = size;
    n[2] = GetComputerNameW((WCHAR *)(out + 80), &size);
    n[3] = size;
    n[4] = GetUserNameA((char *)out + 80, &size);
    n[5] = size;
    size = 4;
    n[6] = GetUserNameW((WCHAR *)(out + 80), &size);
    n[7] = size;
    n[8] = MessageBoxA(NULL, "text", "title", MB_YESNO);
    n[9] = MessageBoxW(NULL, L"text", L"title", MB_OK);
    return 1;
}

EXPORT s_messages(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    WCHAR *text;
    n[0] = FormatMessageA(0x1200, NULL, 5, 0, (char *)out + 64, 40, NULL);
    n[1] = FormatMessageA(0x1200, NULL, 5, 0, (char *)out + 64, 19, NULL);
    n[2] = GetLastError();
    n[3] = FormatMessageW(0x1300, NULL, 2, 0, (WCHAR *)&text, 0, NULL);
    n[4] = text[4];
    n[5] = LocalFree(text) == NULL;
    return 1;
}

EXPORT s_timers(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    LARGE_INTEGER due;
    HANDLE a = CreateWaitableTimerW(NULL, FALSE, NULL);
    HANDLE b = CreateWaitableTimerExW(NULL, NULL, 1, TIMER_ALL_ACCESS);
    due.QuadPart = -100000;
    n[0] = SetWaitableTimer(a, &due, 0, NULL, NULL, FALSE);
    n[1] = WaitForSingleObject(a, 5000);
    n[2] = WaitForSingleObject(a, 1);
    SetWaitableTimer(b, &due, 0, NULL, NULL, FALSE);
    n[3] = CancelWaitableTimer(b);
    n[4] = WaitForSingleObject(b, 50);
    return 1;
}

EXPORT s_mappings(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE file = CreateFileW(L"given.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE a = CreateFileMappingW(file, NULL, PAGE_READWRITE, 0, 0, NULL);
    HANDLE b = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 10, "name");
    char *view = MapViewOfFile(a, FILE_MAP_WRITE, 0, 0, 0);
    char *other = MapViewOfFileEx(b, FILE_MAP_WRITE, 0, 0, 0, NULL);
    /* Nothing but the run's end puts it in the file. */
    view[0] = 'G';
    other[0] = 'x';
    n[0] = FlushViewOfFile(other, 0);
    n[1] = UnmapViewOfFile(other);
    other = MapViewOfFile(OpenFileMappingW(FILE_MAP_READ, FALSE, L"name"), FILE_MAP_READ, 0, 0, 0);
    n[2] = other[0];
    n[3] = OpenFileMappingA(FILE_MAP_READ, FALSE, "none") == NULL;
    return 1;
}

/* The program is told that both are the same bytes; they would have to be. */
EXPORT s_two_views(unsigned char *out) {
    HANDLE a = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 10, NULL);
    MapViewOfFile(a, FILE_MAP_WRITE, 0, 0, 0);
    MapViewOfFile(a, FILE_MAP_READ, 0, 0, 0);
    return 1;
}

EXPORT s_heaps(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    FILETIME time = {0, 0};
    HANDLE heap = HeapCreate(0, 0, 0);
    char *block = HeapAlloc(heap, 0, 10);
    n[0] = HeapValidate(heap, 0, block);
    n[1] = HeapValidate(heap, 0, block + 1);
    n[2] = HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0);
    n[3] = HeapQueryInformation(heap, HeapCompatibilityInformation, n + 4, 4, NULL);
    n[5] = HeapDestroy(heap);
    GetSystemTimePreciseAsFileTime(&time);
    n[6] = time.dwHighDateTime != 0;
    return 1;
}

EXPORT s_another_heap(unsigned char *out) {
    return HeapFree(GetProcessHeap(), 0, HeapAlloc(HeapCreate(0, 0, 0), 0, 10));
}

EXPORT s_plain(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE process = (HANDLE)-1, thread = (HANDLE)-2;
    n[0] = MulDiv(-7, 3, 2);
    n[1] = CompareStringOrdinal(L"a", -1, L"B", 1, TRUE);
    n[2] = GetExitCodeProcess(process, n + 3);
    n[4] = GetExitCodeThread(thread, n + 5);
    n[6] = GetProcessId(process) != 0 && GetThreadId(thread) != 0;
    n[7] = FlushInstructionCache(process, NULL, 0);
    n[8] = SetHandleCount(20);
    return 1;
}

EXPORT s_priority(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE process = (HANDLE)-1, thread = (HANDLE)-2;
    DWORD_PTR own, all;
    FILETIME times[4];
    n[0] = SetThreadPriority(thread, -2);
    n[1] = GetThreadPriority(thread);
    n[2] = SetThreadPriority(thread, 3);
    n[3] = GetPriorityClass(process);
    n[4] = SetThreadExecutionState(ES_CONTINUOUS);
    n[5] = ProcessIdToSessionId(GetCurrentProcessId(), n + 6);
    n[7] = GetProcessAffinityMask(process, &own, &all);
    n[8] = (DWORD)(own + all);
    n[9] = GetProcessTimes(process, times, times + 1, times + 2, times + 3);
    n[10] = DisableThreadLibraryCalls(NULL);
    return 1;
}

EXPORT s_language(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = GetThreadLocale();
    n[1] = GetUserDefaultLCID();
    n[2] = GetSystemDefaultLCID();
    n[3] = GetUserDefaultLangID();
    n[4] = GetSystemDefaultLangID();
    n[5] = GetUserDefaultUILanguage();
    n[6] = GetSystemDefaultUILanguage();
    return 1;
}

static DWORD WINAPI leaves(void *event) {
    if (event) SetEvent(event);
    if (event) FreeLibraryAndExitThread(NULL, 5);
    ExitThread(4);
}

EXPORT s_threads(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE a = CreateThread(NULL, 0, leaves, event, 0, n);
    HANDLE b = CreateThread(NULL, 0, leaves, NULL, CREATE_SUSPENDED, n + 1);
    n[2] = SuspendThread(b);
    n[3] = WaitForSingleObject(b, 10);
    n[4] = ResumeThread(b);
    n[5] = ResumeThread(b);
    n[6] = WaitForSingleObject(event, INFINITE);
    n[7] = WaitForSingleObject(a, INFINITE) + WaitForSingleObject(b, INFINITE);
    GetExitCodeThread(a, n + 8);
    GetExitCodeThread(b, n + 9);
    n[0] = n[1] - n[0];
    n[1] = 1;
    return 1;
}

static volatile LONG done;

static VOID CALLBACK pool_work(PTP_CALLBACK_INSTANCE instance, void *step, PTP_WORK work) {
    FreeLibraryWhenCallbackReturns(instance, NULL);
    done += (LONG)(LONG_PTR)step;
}

static VOID CALLBACK pool_callback(PTP_CALLBACK_INSTANCE instance, void *step) {
    done += (LONG)(LONG_PTR)step;
}

static DWORD WINAPI pool_item(void *step) {
    done += (LONG)(LONG_PTR)step;
    return 0;
}

EXPORT s_pool(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    PTP_WORK work = CreateThreadpoolWork(pool_work, (void *)1, NULL);
    SubmitThreadpoolWork(work);
    SubmitThreadpoolWork(work);
    WaitForThreadpoolWorkCallbacks(work, FALSE);
    CloseThreadpoolWork(work);
    n[0] = done;
    n[1] = TrySubmitThreadpoolCallback(pool_callback, (void *)10, NULL);
    n[2] = QueueUserWorkItem(pool_item, (void *)100, 0);
    while (done < 112) SwitchToThread();
    n[3] = done;
    return 1;
}

static DWORD WINAPI forever(void *event) {
    return WaitForSingleObject(event, INFINITE);
}

EXPORT s_deadlock(unsigned char *out) {
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    return WaitForSingleObject(CreateThread(NULL, 0, forever, event, 0, NULL), INFINITE);
}

EXPORT s_exit_thread(unsigned char *out) {
    typedef LONG(WINAPI * Policy)(HANDLE, int *);
    HMODULE base = GetModuleHandleW(L"kernelbase.dll");
    Policy policy = (Policy)GetProcAddress(base, "AppPolicyGetThreadInitializationType");
    int type = 9;
    if (policy((HANDLE)(LONG_PTR)-6, &type) == 0 && type == 0) ExitThread(3);
    return 1;
}

/* Programs that are started. */
EXPORT s_processes(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char line[] = "cmd.exe /c one";
    WCHAR wide[] = L"notepad two.txt";
    STARTUPINFOA a = {sizeof a};
    STARTUPINFOW w = {sizeof w};
    PROCESS_INFORMATION info;
    HANDLE process;
    n[0] = CreateProcessA(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &a, &info);
    n[1] = WaitForSingleObject(info.hProcess, INFINITE);
    n[2] = CreateProcessW(NULL, wide, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, L"C:\\Windows", &w, &info);
    process = OpenProcess(PROCESS_TERMINATE, FALSE, info.dwProcessId);
    n[3] = WaitForSingleObject(process, 0);
    n[4] = WinExec("none.exe", SW_HIDE);
    n[5] = WinExec("cmd /c three", SW_HIDE);
    n[6] = (DWORD)(ULONG_PTR)ShellExecuteA(NULL, "open", "https://example.com/a", NULL, NULL, 0);
    n[7] = (DWORD)(ULONG_PTR)ShellExecuteW(NULL, L"runas", L"reg.exe", L"query a", NULL, 0);
    return 1;
}

EXPORT s_running(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    PROCESSENTRY32 a = {sizeof a};
    PROCESSENTRY32W w = {sizeof w};
    HANDLE list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    n[0] = Process32First(list, &a);
    n[1] = Process32Next(list, &a);
    n[2] = a.th32ProcessID;
    lstrcpynA((char *)out + 64, a.szExeFile, 32);
    n[3] = Process32FirstW(list, &w);
    do n[4] += w.th32ProcessID == GetCurrentProcessId();
    while (Process32NextW(list, &w));
    n[5] = GetLastError();
    return 1;
}

/* What a language does to texts. */
EXPORT s_order(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = CompareStringEx(L"en-US", 0, L"co-op", -1, L"coop", -1, NULL, NULL, 0);
    n[1] = CompareStringA(0x409, NORM_IGNORECASE, "Letter", -1, "lETTER", -1);
    n[2] = CompareStringW(0x7f, 0, L"B", 1, L"a", 1);
    n[3] = lstrcmpA("a", "B");
    n[4] = lstrcmpW(L"a", L"A");
    n[5] = lstrcmpiA("cmd.EXE", "CMD.exe");
    n[6] = lstrcmpiW(L"b", NULL);
    return 1;
}

static BOOL CALLBACK language(LPWSTR name, DWORD flags, LPARAM out) {
    lstrcpynW((WCHAR *)out, name, 10);
    return TRUE;
}

static BOOL CALLBACK old_language(LPWSTR name) {
    done = name[5] == '4';
    return TRUE;
}

EXPORT s_languages(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    WCHAR *w = (WCHAR *)(out + 64);
    n[0] = EnumSystemLocalesEx(language, LOCALE_ALL, (LPARAM)w, NULL) && w[4] == 'S';
    n[1] = EnumSystemLocalesW(old_language, LCID_SUPPORTED) && done;
    return 1;
}

EXPORT s_language_facts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    WCHAR w[20];
    n[0] = GetLocaleInfoA(0x409, LOCALE_SENGCOUNTRY, (char *)out + 64, 64);
    n[1] = GetLocaleInfoW(0x409, LOCALE_SISO639LANGNAME, w, 20);
    n[2] = GetLocaleInfoEx(L"en-US", LOCALE_SDECIMAL, w, 20);
    n[3] = GetUserDefaultLocaleName(w, 20);
    n[4] = GetSystemDefaultLocaleName(w, 5);
    n[5] = LCIDToLocaleName(0x409, w, 20, 0);
    n[6] = LocaleNameToLCID(w, 0);
    n[7] = IsValidLocale(0x409, LCID_INSTALLED);
    n[8] = IsValidLocaleName(L"nonsense");
    return 1;
}

EXPORT s_calendar(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    SYSTEMTIME when = {2024, 3, 0, 7, 15, 5, 8, 4};
    WCHAR w[64];
    n[0] = GetDateFormatA(0x409, DATE_LONGDATE, &when, NULL, (char *)out + 64, 64);
    n[1] = GetDateFormatW(0x409, 0, &when, L"yyyy-MM", w, 64);
    n[2] = GetDateFormatEx(L"en-US", 0, &when, NULL, NULL, 0, NULL);
    n[3] = GetTimeFormatA(0x409, TIME_NOSECONDS, &when, NULL, (char *)out + 128, 64);
    n[4] = GetTimeFormatW(0x409, 0, &when, L"HH", w, 64);
    n[5] = GetTimeFormatEx(L"en-US", 0, &when, NULL, w, 2);
    return 1;
}

/* Who may do what. */
static SID_IDENTIFIER_AUTHORITY nt = {{0, 0, 0, 0, 0, 5}};

EXPORT s_sids(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    BYTE sid[SECURITY_MAX_SID_SIZE], other[SECURITY_MAX_SID_SIZE];
    PSID made;
    n[0] = AllocateAndInitializeSid(&nt, 2, 32, 544, 0, 0, 0, 0, 0, 0, &made);
    n[1] = GetLengthSid(made);
    n[2] = InitializeSid(sid, &nt, 2);
    *GetSidSubAuthority(sid, 0) = 32;
    *GetSidSubAuthority(sid, 1) = 544;
    n[3] = EqualSid(sid, made);
    n[4] = CopySid(sizeof other, other, made);
    n[5] = IsValidSid(other);
    n[6] = *GetSidSubAuthorityCount(other);
    n[7] = GetSidLengthRequired(4);
    n[8] = FreeSid(made) == NULL;
    return 1;
}

EXPORT s_sid_texts(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 68;
    BYTE sid[SECURITY_MAX_SID_SIZE];
    char *text;
    WCHAR *wide;
    PSID made;
    n[0] = CreateWellKnownSid(WinLocalSystemSid, NULL, sid, &size);
    n[1] = IsWellKnownSid(sid, WinLocalSystemSid);
    n[2] = GetSidIdentifierAuthority(sid)->Value[5];
    ConvertSidToStringSidA(sid, &text);
    lstrcpynA((char *)out + 64, text, 32);
    ConvertSidToStringSidW(sid, &wide);
    n[3] = wide[7];
    n[4] = ConvertStringSidToSidA("S-1-1", &made);
    n[5] = ConvertStringSidToSidA("BA", &made);
    n[6] = ConvertStringSidToSidW(L"S-1-5-18", &made) && IsWellKnownSid(made, WinLocalSystemSid);
    return 1;
}

EXPORT s_lists(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 68, space[20];
    BYTE sid[SECURITY_MAX_SID_SIZE];
    PACL list = (PACL)space;
    ACL_SIZE_INFORMATION info;
    ACCESS_ALLOWED_ACE *entry;
    CreateWellKnownSid(WinWorldSid, NULL, sid, &size);
    n[0] = InitializeAcl(list, 40, ACL_REVISION);
    n[1] = AddAccessAllowedAce(list, ACL_REVISION, 5, sid);
    n[2] = AddAccessAllowedAceEx(list, ACL_REVISION, 0, 6, sid);
    n[3] = IsValidAcl(list);
    GetAclInformation(list, &info, sizeof info, AclSizeInformation);
    n[4] = info.AclBytesFree;
    n[5] = GetAce(list, 0, (void **)&entry) ? entry->Mask : 0;
    return 1;
}

EXPORT s_descriptor(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 68;
    BYTE sid[SECURITY_MAX_SID_SIZE];
    SECURITY_DESCRIPTOR descriptor;
    BOOL present = 9, defaulted = 9;
    PSID owner = NULL, group = NULL;
    PACL list = (PACL)1;
    CreateWellKnownSid(WinWorldSid, NULL, sid, &size);
    n[0] = InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION);
    n[1] = SetSecurityDescriptorDacl(&descriptor, TRUE, NULL, FALSE);
    n[2] = SetSecurityDescriptorOwner(&descriptor, sid, FALSE);
    n[3] = SetSecurityDescriptorGroup(&descriptor, sid, TRUE);
    n[4] = IsValidSecurityDescriptor(&descriptor);
    GetSecurityDescriptorDacl(&descriptor, &present, &list, &defaulted);
    n[5] = present && !list && !defaulted;
    GetSecurityDescriptorOwner(&descriptor, &owner, &defaulted);
    n[6] = owner == sid && !defaulted;
    GetSecurityDescriptorGroup(&descriptor, &group, &defaulted);
    n[7] = group == sid && defaulted;
    return 1;
}

EXPORT s_token(unsigned char *out) {
    DWORD *n = (DWORD *)out, size, elevation = 0;
    BYTE user[80];
    HANDLE token, thread;
    n[0] = OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token);
    n[1] = GetTokenInformation(token, TokenElevation, &elevation, 4, &size) && elevation;
    n[2] = GetTokenInformation(token, TokenUser, user, sizeof user, &size) &&
           IsValidSid(((TOKEN_USER *)user)->User.Sid);
    n[3] = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread);
    return 1;
}

EXPORT s_privileges(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 32;
    TOKEN_PRIVILEGES wanted = {1};
    char text[32];
    HANDLE token;
    LUID id;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token);
    n[0] = LookupPrivilegeValueA(NULL, SE_DEBUG_NAME, &id) ? id.LowPart : 0;
    n[1] = LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &wanted.Privileges[0].Luid);
    wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    n[2] = AdjustTokenPrivileges(token, FALSE, &wanted, 0, NULL, NULL);
    n[3] = GetLastError();
    n[4] = LookupPrivilegeNameA(NULL, &id, text, &size);
    size = 5;
    n[5] = LookupPrivilegeNameW(NULL, &id, (WCHAR *)text, &size);
    return 1;
}

EXPORT s_member(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 68;
    BYTE sid[SECURITY_MAX_SID_SIZE];
    BOOL is;
    CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &size);
    n[0] = CheckTokenMembership(NULL, sid, &is) && is;
    n[1] = ((BOOL(WINAPI *)(void))GetProcAddress(GetModuleHandleW(L"shell32.dll"), "IsUserAnAdmin"))();
    return 1;
}

/* The network. A port of 0x5000 is 80. */
EXPORT s_addresses(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    BYTE address[16];
    WCHAR wide[32];
    struct in_addr a;
    n[0] = htons(0x1234);
    n[1] = ntohs(0x5000);
    n[2] = htonl(0x12345678);
    n[3] = ntohl(1);
    n[4] = a.s_addr = inet_addr("1.2.3");
    *(DWORD *)(out + 64) = *(DWORD *)inet_ntoa(a);
    n[5] = inet_pton(AF_INET6, "::1", address);
    n[6] = inet_ntop(AF_INET6, address, (char *)out + 80, 16) != NULL;
    n[7] = InetPtonW(AF_INET, L"1.2.3", address);
    n[8] = InetNtopW(AF_INET6, address, wide, 32) ? wide[2] : 0;
    return 1;
}

static struct sockaddr_in web(ULONG address) {
    struct sockaddr_in a = {AF_INET, 0x5000};
    a.sin_addr.s_addr = address;
    return a;
}

EXPORT s_itself(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    struct sockaddr_in a = {AF_INET};
    SOCKET server, client, other;
    int size = sizeof a;
    WSADATA data;
    n[0] = WSAStartup(0x202, &data);
    server = socket(AF_INET, SOCK_STREAM, 0);
    n[1] = bind(server, (struct sockaddr *)&a, size);
    n[2] = listen(server, 1);
    n[3] = getsockname(server, (struct sockaddr *)&a, &size);
    a.sin_addr.s_addr = 0x0100007F;
    client = socket(AF_INET, SOCK_STREAM, 0);
    n[4] = connect(client, (struct sockaddr *)&a, size);
    other = accept(server, NULL, NULL);
    n[5] = send(client, "hello", 6, 0);
    n[6] = recv(other, (char *)out + 64, 32, 0);
    n[7] = closesocket(client);
    n[8] = recv(other, (char *)out + 80, 32, 0);
    return 1;
}

EXPORT s_server(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    struct hostent *host;
    struct sockaddr_in a;
    int size = sizeof a;
    WSADATA data;
    fd_set set;
    SOCKET s;
    n[0] = WSAStartup(0x202, &data);
    n[1] = gethostbyname("elsewhere.com") != NULL;
    host = gethostbyname("example.com");
    a = web(*(ULONG *)host->h_addr_list[0]);
    s = socket(AF_INET, SOCK_STREAM, 0);
    n[2] = connect(s, (struct sockaddr *)&a, size);
    n[3] = send(s, "GET /", 5, 0);
    n[4] = shutdown(s, SD_SEND);
    n[5] = getpeername(s, (struct sockaddr *)&a, &size) == 0 && a.sin_port == 0x5000;
    FD_ZERO(&set);
    FD_SET(s, &set);
    n[6] = select(0, &set, NULL, NULL, NULL);
    n[7] = __WSAFDIsSet(s, &set);
    n[8] = recv(s, (char *)out + 64, 32, 0);
    n[9] = recv(s, (char *)out + 64, 32, 0);
    a.sin_port = 1;
    s = socket(AF_INET, SOCK_STREAM, 0);
    n[10] = connect(s, (struct sockaddr *)&a, size);
    return 1;
}

EXPORT s_datagrams(unsigned char *out) {
    DWORD *n = (DWORD *)out, value = 3;
    struct sockaddr_in a = web(0x08080808);
    int size = sizeof a;
    WSADATA data;
    u_long on = 1;
    SOCKET s;
    n[0] = WSAStartup(0x202, &data);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    n[1] = ioctlsocket(s, FIONBIO, &on);
    n[2] = setsockopt(s, SOL_SOCKET, SO_BROADCAST, (char *)&value, 4);
    size = 4;
    n[3] = getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&n[4], &size);
    n[5] = sendto(s, "question", 8, 0, (struct sockaddr *)&a, sizeof a);
    size = sizeof a;
    n[6] = recvfrom(s, (char *)out + 64, 32, 0, (struct sockaddr *)&a, &size);
    WSASetLastError(0);
    n[7] = recvfrom(s, (char *)out + 64, 32, 0, (struct sockaddr *)&a, &size) == SOCKET_ERROR;
    n[8] = WSAGetLastError();
    n[9] = WSACleanup();
    return 1;
}

EXPORT s_parts(unsigned char *out) {
    DWORD *n = (DWORD *)out, flags = 0;
    struct sockaddr_in a = web(0x08080808);
    WSABUF parts[2] = {{3, "GET"}, {2, " /"}};
    WSADATA data;
    SOCKET s, t;
    n[0] = WSAStartup(0x202, &data);
    n[1] = gethostname((char *)out + 64, 16);
    s = WSASocketA(AF_INET, SOCK_STREAM, 0, NULL, 0, 0);
    t = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, 0);
    n[2] = WSAConnect(s, (struct sockaddr *)&a, sizeof a, NULL, NULL, NULL, NULL);
    n[3] = WSASend(s, parts, 2, &n[4], 0, NULL, NULL);
    parts[0].buf = (char *)out + 80;
    parts[1].buf = (char *)out + 96;
    n[5] = WSARecv(s, parts, 2, &n[6], &flags, NULL, NULL);
    return 1;
}

EXPORT s_hosts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    struct addrinfo *found;
    ADDRINFOW *wide;
    struct sockaddr_in a = web(0x0100007F);
    WCHAR name[32];
    WSADATA data;
    n[0] = WSAStartup(0x202, &data);
    n[1] = getaddrinfo("example.com", "http", NULL, &found);
    n[2] = ((struct sockaddr_in *)found->ai_addr)->sin_port;
    freeaddrinfo(found);
    n[3] = GetAddrInfoW(L"elsewhere.com", L"80", NULL, &wide);
    GetAddrInfoW(L"8.8.8.8", L"80", NULL, &wide);
    n[4] = ((struct sockaddr_in *)wide->ai_addr)->sin_addr.s_addr;
    FreeAddrInfoW(wide);
    n[5] = getnameinfo((struct sockaddr *)&a, sizeof a, (char *)out + 64, 16, NULL, 0, NI_NUMERICHOST);
    n[6] = GetNameInfoW((struct sockaddr *)&a, sizeof a, NULL, 0, name, 32, 0);
    n[7] = name[0];
    n[8] = (u_short)getservbyname("https", "tcp")->s_port;
    return 1;
}

/* Web servers. winhttp.h and wininet.h do not go together. */
#define WINHTTP(type) __declspec(dllimport) type WINAPI
WINHTTP(HINTERNET) WinHttpOpen(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
WINHTTP(HINTERNET) WinHttpConnect(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
WINHTTP(HINTERNET) WinHttpOpenRequest(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
WINHTTP(BOOL) WinHttpAddRequestHeaders(HINTERNET, LPCWSTR, DWORD, DWORD);
WINHTTP(BOOL) WinHttpSendRequest(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
WINHTTP(BOOL) WinHttpWriteData(HINTERNET, LPCVOID, DWORD, LPDWORD);
WINHTTP(BOOL) WinHttpReceiveResponse(HINTERNET, LPVOID);
WINHTTP(BOOL) WinHttpQueryHeaders(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
WINHTTP(BOOL) WinHttpQueryDataAvailable(HINTERNET, LPDWORD);
WINHTTP(BOOL) WinHttpReadData(HINTERNET, LPVOID, DWORD, LPDWORD);
WINHTTP(BOOL) WinHttpCloseHandle(HINTERNET);
WINHTTP(BOOL) WinHttpSetTimeouts(HINTERNET, int, int, int, int);
WINHTTP(BOOL) WinHttpSetOption(HINTERNET, DWORD, LPVOID, DWORD);
HRESULT WINAPI URLDownloadToFileA(void *, LPCSTR, LPCSTR, DWORD, void *);
HRESULT WINAPI URLDownloadToFileW(void *, LPCWSTR, LPCWSTR, DWORD, void *);

EXPORT s_web(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HINTERNET session = WinHttpOpen(L"Agent", 1, NULL, NULL, 0);
    HINTERNET server = WinHttpConnect(session, L"example.com", 80, 0);
    HINTERNET request = WinHttpOpenRequest(server, L"POST", L"page", NULL, NULL, NULL, 0);
    n[0] = WinHttpAddRequestHeaders(request, L"X: 1", (DWORD)-1, 0);
    n[1] = WinHttpSendRequest(request, NULL, 0, "ab", 2, 3, 0);
    n[2] = WinHttpWriteData(request, "c", 1, &n[3]);
    n[4] = WinHttpReceiveResponse(request, NULL);
    n[5] = WinHttpReadData(request, out + 64, 32, &n[6]);
    n[7] = WinHttpCloseHandle(request);
    return 1;
}

EXPORT s_web_facts(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 4;
    HINTERNET session = WinHttpOpen(NULL, 1, NULL, NULL, 0), server, request;
    n[0] = WinHttpSetTimeouts(session, 1, 1, 1, 1);
    n[1] = WinHttpSetOption(session, 3, &size, 4);
    server = WinHttpConnect(session, L"example.com", 443, 0);
    request = WinHttpOpenRequest(server, NULL, L"/", NULL, NULL, NULL, 0x800000);
    n[2] = WinHttpSendRequest(request, NULL, 0, NULL, 0, 0, 0);
    n[3] = WinHttpReceiveResponse(request, NULL);
    n[4] = WinHttpQueryHeaders(request, 19 | 0x20000000, NULL, &n[5], &size, NULL);
    n[6] = WinHttpQueryDataAvailable(request, &n[7]);
    return 1;
}

EXPORT s_old_web(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 32;
    HINTERNET session = InternetOpenA("Old", 1, NULL, NULL, 0);
    HINTERNET server = InternetConnectA(session, "example.com", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET request = HttpOpenRequestA(server, NULL, "/page", NULL, NULL, NULL, 0, 0);
    n[0] = InternetSetOptionA(session, INTERNET_OPTION_CONNECT_TIMEOUT, &size, 4);
    n[1] = HttpAddRequestHeadersA(request, "X: 1", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD);
    n[2] = HttpSendRequestA(request, NULL, 0, NULL, 0);
    n[3] = HttpQueryInfoA(request, HTTP_QUERY_STATUS_TEXT, out + 64, &size, NULL);
    n[4] = InternetQueryDataAvailable(request, &n[5], 0, 0);
    n[6] = InternetReadFile(request, out + 80, 32, &n[7]);
    n[8] = InternetCloseHandle(request);
    return 1;
}

EXPORT s_old_web_wide(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 32;
    HINTERNET session = InternetOpenW(L"Old", 1, NULL, NULL, 0);
    HINTERNET server = InternetConnectW(session, L"example.com", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET request = HttpOpenRequestW(server, NULL, L"/page", NULL, NULL, NULL, 0, 0);
    n[0] = InternetSetOptionW(session, INTERNET_OPTION_CONNECT_TIMEOUT, &size, 4);
    n[1] = HttpAddRequestHeadersW(request, L"X: 1", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD);
    n[2] = HttpSendRequestW(request, NULL, 0, NULL, 0);
    n[3] = HttpQueryInfoW(request, HTTP_QUERY_STATUS_TEXT, out + 64, &size, NULL);
    n[4] = size;
    n[5] = InternetGetConnectedState(&n[6], 0);
    return 1;
}

EXPORT s_downloads(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HINTERNET session = InternetOpenA("Old", 1, NULL, NULL, 0);
    n[0] = InternetOpenUrlA(session, "http://example.com/page", NULL, 0, 0, 0) != NULL;
    n[1] = InternetOpenUrlW(session, L"http://elsewhere.com/", NULL, 0, 0, 0) != NULL;
    n[2] = URLDownloadToFileA(NULL, "http://example.com/page", "C:\\a.txt", 0, NULL);
    n[3] = URLDownloadToFileW(NULL, L"http://elsewhere.com/", L"C:\\b.txt", 0, NULL);
    return 1;
}

/* Hashes and ciphers. */
static const unsigned char fips_text[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

typedef struct {
    BLOBHEADER head;
    DWORD size;
    BYTE key[32];
} PLAIN_KEY;

static HCRYPTKEY a_key(HCRYPTPROV provider, ALG_ID kind, const char *key, DWORD size, DWORD flags) {
    PLAIN_KEY blob;
    HCRYPTKEY made = 0;
    DWORD i;
    blob.head.bType = PLAINTEXTKEYBLOB;
    blob.head.bVersion = CUR_BLOB_VERSION;
    blob.head.reserved = 0;
    blob.head.aiKeyAlg = kind;
    blob.size = size;
    for (i = 0; i < size; i++) blob.key[i] = key ? key[i] : (BYTE)i;
    CryptImportKey(provider, (BYTE *)&blob, 12 + size, 0, flags, &made);
    return made;
}

EXPORT s_old_hash(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 16;
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    n[0] = CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    n[1] = CryptCreateHash(provider, CALG_MD5, 0, 0, &hash);
    n[2] = CryptHashData(hash, (const BYTE *)"abc", 3, 0);
    n[3] = CryptGetHashParam(hash, HP_HASHVAL, out + 64, &size, 0);
    n[4] = CryptDestroyHash(hash);
    n[5] = CryptReleaseContext(provider, 0);
    return 1;
}

EXPORT s_old_keyed_hash(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 16;
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    HCRYPTKEY key;
    HMAC_INFO info = {CALG_MD5, NULL, 0, NULL, 0};
    n[0] = CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    key = a_key(provider, CALG_RC2, "Jefe", 4, CRYPT_IPSEC_HMAC_KEY);
    n[1] = CryptCreateHash(provider, CALG_HMAC, key, 0, &hash);
    n[2] = CryptSetHashParam(hash, HP_HMAC_INFO, (const BYTE *)&info, 0);
    n[3] = CryptHashData(hash, (const BYTE *)"what do ya want for nothing?", 28, 0);
    n[4] = CryptGetHashParam(hash, HP_HASHVAL, out + 64, &size, 0);
    n[5] = CryptDestroyKey(key);
    return 1;
}

EXPORT s_old_cipher(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 16, mode = CRYPT_MODE_ECB;
    HCRYPTPROV provider = 0;
    HCRYPTKEY key;
    int i;
    n[0] = CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    key = a_key(provider, CALG_AES_128, NULL, 16, CRYPT_EXPORTABLE);
    for (i = 0; i < 16; i++) out[64 + i] = fips_text[i];
    n[1] = CryptSetKeyParam(key, KP_MODE, (const BYTE *)&mode, 0);
    n[2] = CryptEncrypt(key, 0, FALSE, 0, out + 64, &size, 16);
    for (i = 0; i < 16; i++) out[80 + i] = out[64 + i];
    n[3] = CryptDecrypt(key, 0, FALSE, 0, out + 80, &size);
    size = 4;
    n[4] = CryptGetKeyParam(key, KP_KEYLEN, (BYTE *)&n[5], &size, 0);
    return 1;
}

EXPORT s_derived_key(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 28;
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    HCRYPTKEY key = 0;
    n[0] = CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    n[1] = CryptCreateHash(provider, CALG_MD5, 0, 0, &hash);
    n[2] = CryptHashData(hash, (const BYTE *)"abc", 3, 0);
    n[3] = CryptDeriveKey(provider, CALG_RC4, hash, CRYPT_EXPORTABLE, &key);
    n[4] = CryptExportKey(key, 0, PLAINTEXTKEYBLOB, 0, out + 52, &size);
    return 1;
}

EXPORT s_own_random(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HCRYPTPROV provider = 0;
    n[0] = CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    n[1] = CryptGenRandom(provider, 16, out + 64);
    return 1;
}

EXPORT s_new_hash(unsigned char *out) {
    DWORD *n = (DWORD *)out, size;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    n[0] = BCryptOpenAlgorithmProvider(&algorithm, L"SHA256", NULL, 0);
    n[1] = BCryptGetProperty(algorithm, L"HashDigestLength", (BYTE *)&n[2], 4, &size, 0);
    n[3] = BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0);
    n[4] = BCryptHashData(hash, (BYTE *)"abc", 3, 0);
    n[5] = BCryptFinishHash(hash, out + 64, 32, 0);
    n[6] = BCryptDestroyHash(hash);
    n[7] = BCryptCloseAlgorithmProvider(algorithm, 0);
    return 1;
}

EXPORT s_new_cipher(unsigned char *out) {
    DWORD *n = (DWORD *)out, size;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BYTE bytes[32];
    int i;
    for (i = 0; i < 32; i++) bytes[i] = (BYTE)i;
    n[0] = BCryptOpenAlgorithmProvider(&algorithm, L"AES", NULL, 0);
    n[1] = BCryptSetProperty(algorithm, L"ChainingMode", (BYTE *)L"ChainingModeECB", 32, 0);
    n[2] = BCryptGenerateSymmetricKey(algorithm, &key, NULL, 0, bytes, 32, 0);
    n[3] = BCryptEncrypt(key, (BYTE *)fips_text, 16, NULL, NULL, 0, out + 64, 16, &size, 0);
    n[4] = BCryptDecrypt(key, out + 64, 16, NULL, NULL, 0, out + 80, 16, &size, 0);
    n[5] = BCryptDestroyKey(key);
    return 1;
}

/* Looking files up. */
EXPORT s_lookups(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char text[64];
    WCHAR wide[64];
    n[0] = SearchPathA("C:\\Windows", "system32", NULL, 64, text, NULL);
    n[1] = SearchPathW(L"C:\\Windows", L"nothing", L".txt", 64, wide, NULL);
    n[2] = GetLongPathNameA("C:\\WINDOWS", (char *)out + 64, 32);
    n[3] = GetLongPathNameW(L"C:\\nothing", wide, 64);
    n[4] = GetShortPathNameA("C:\\Windows", text, 64);
    n[5] = GetShortPathNameW(L"C:\\Windows", wide, 4);
    n[6] = GetVolumePathNameA("C:\\Windows", (char *)out + 96, 32);
    n[7] = GetVolumePathNameW(L"C:\\Windows", wide, 64);
    return 1;
}

EXPORT s_jobs(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    HANDLE job = CreateJobObjectA(NULL, "job"), same = CreateJobObjectW(NULL, L"job");
    unsigned i;
    BOOL in = 9;
    for (i = 0; i < sizeof limits; i++) ((volatile char *)&limits)[i] = 0;
    limits.BasicLimitInformation.LimitFlags = 0x400;
    n[0] = SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits);
    limits.BasicLimitInformation.LimitFlags = 0;
    n[1] = QueryInformationJobObject(same, JobObjectExtendedLimitInformation, &limits, sizeof limits, NULL);
    n[2] = limits.BasicLimitInformation.LimitFlags;
    n[3] = TerminateJobObject(job, 1);
    n[4] = AssignProcessToJobObject(job, GetCurrentProcess());
    n[5] = IsProcessInJob(GetCurrentProcess(), same, &in);
    n[6] = in;
    n[7] = OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, "job") != NULL;
    n[8] = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, L"other") != NULL;
    return 1;
}

EXPORT s_no_console(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    CONSOLE_SCREEN_BUFFER_INFO info;
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    n[0] = GetConsoleScreenBufferInfo(output, &info);
    n[1] = SetConsoleTextAttribute(output, 7);
    n[2] = GetLastError();
    return 1;
}

/* Memory that has to be locked before use. */
EXPORT s_movable(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, 20);
    char *text = GlobalLock(memory);
    n[0] = (void *)text != memory;
    n[1] = GlobalFlags(memory);
    n[2] = GlobalHandle(text) == memory;
    n[3] = GlobalUnlock(memory);
    n[4] = GlobalFree(memory) == NULL;
    return 1;
}

EXPORT s_local_movable(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HLOCAL memory = LocalAlloc(LMEM_MOVEABLE, 20);
    char *text = LocalLock(memory);
    n[0] = (void *)text != memory;
    n[1] = LocalFlags(memory);
    n[2] = LocalHandle(text) == memory;
    n[3] = LocalUnlock(memory);
    n[4] = LocalFree(memory) == NULL;
    return 1;
}

/* Settings in a file. */
EXPORT s_settings(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = WritePrivateProfileStringA("One", "key", "12", "C:\\own.ini");
    n[1] = WritePrivateProfileStringW(L"One", L"other", L"x", L"C:\\own.ini");
    n[2] = GetPrivateProfileIntA("one", "KEY", 5, "C:\\own.ini");
    n[3] = GetPrivateProfileIntW(L"One", L"missing", 5, L"C:\\own.ini");
    n[4] = GetPrivateProfileStringA("One", "other", "", (char *)out + 64, 16, "C:\\own.ini");
    n[5] = GetPrivateProfileStringW(L"Two", L"other", L"no", (WCHAR *)(out + 80), 8, L"C:\\own.ini");
    return 1;
}

EXPORT s_sections(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = WritePrivateProfileStringA("One", "key", "12", "C:\\own.ini");
    n[1] = GetPrivateProfileSectionA("One", (char *)out + 64, 16, "C:\\own.ini");
    n[2] = GetPrivateProfileSectionW(L"One", (WCHAR *)(out + 80), 8, L"C:\\own.ini");
    n[3] = GetPrivateProfileSectionNamesA((char *)out + 96, 16, "C:\\own.ini");
    n[4] = GetPrivateProfileSectionNamesW((WCHAR *)(out + 112), 8, L"C:\\own.ini");
    return 1;
}

/* Pipes. */
EXPORT s_pipes(unsigned char *out) {
    DWORD *n = (DWORD *)out, count;
    HANDLE in, end;
    n[0] = CreatePipe(&in, &end, NULL, 0);
    n[1] = WriteFile(end, "through a pipe", 14, &count, NULL);
    n[2] = PeekNamedPipe(in, NULL, 0, NULL, &n[3], NULL);
    n[4] = ReadFile(in, out + 64, 32, &n[5], NULL);
    n[6] = CloseHandle(end);
    n[7] = ReadFile(in, out + 64, 32, &n[8], NULL);
    return 1;
}

EXPORT s_named_pipes(unsigned char *out) {
    DWORD *n = (DWORD *)out, mode = PIPE_READMODE_MESSAGE;
    HANDLE server = CreateNamedPipeA("\\\\.\\pipe\\own", PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE, 1, 64, 64, 0, NULL), client;
    n[0] = CreateNamedPipeW(L"\\\\.\\pipe\\own", PIPE_ACCESS_DUPLEX, 0, 1, 64, 64, 0, NULL) == INVALID_HANDLE_VALUE;
    n[1] = WaitNamedPipeA("\\\\.\\pipe\\own", 1);
    n[2] = WaitNamedPipeW(L"\\\\.\\pipe\\other", 1);
    client = CreateFileA("\\\\.\\pipe\\own", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    n[3] = SetNamedPipeHandleState(client, &mode, NULL, NULL);
    n[4] = ConnectNamedPipe(server, NULL);
    n[5] = GetLastError();
    n[6] = DisconnectNamedPipe(server);
    return 1;
}

/* Smaller facts. */
WINBASEAPI BOOL WINAPI K32GetProcessMemoryInfo(HANDLE, PPROCESS_MEMORY_COUNTERS, DWORD);

EXPORT s_processors(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    DWORD size = 0;
    ULONG_PTR low = 0, high = 0;
    PROCESS_MEMORY_COUNTERS own;
    n[0] = GetLogicalProcessorInformation(NULL, &size);
    size = 0;
    n[1] = GetLogicalProcessorInformationEx(RelationAll, NULL, &size);
    n[2] = SetProcessAffinityMask(GetCurrentProcess(), 1);
    n[3] = (DWORD)SetThreadAffinityMask(GetCurrentThread(), 1);
    n[4] = K32GetProcessMemoryInfo(GetCurrentProcess(), &own, sizeof own);
    n[5] = GetProcessMemoryInfo(GetCurrentProcess(), &own, sizeof own) && own.cb == sizeof own;
    GetCurrentThreadStackLimits(&low, &high);
    n[6] = low < (ULONG_PTR)&low && (ULONG_PTR)&low < high;
#ifdef _WIN64
    n[7] = __readgsqword(8) == high;
#else
    n[7] = __readfsdword(4) == high;
#endif
    return 1;
}

EXPORT s_ui_languages(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 16;
    n[0] = SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"en-US\0", &n[1]);
    n[2] = GetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, &n[3], (WCHAR *)(out + 64), &size);
    n[4] = size;
    return 1;
}

EXPORT s_locks(unsigned char *out) {
    DWORD *n = (DWORD *)out, count;
    OVERLAPPED place = {0};
    HANDLE file = CreateFileA("locked", GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE other = CreateFileA("locked", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    n[0] = LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK, 0, 5, 0, &place);
    n[1] = LockFile(other, 0, 0, 5, 0);
    n[2] = WriteFile(other, "x", 1, &count, NULL);
    n[3] = UnlockFileEx(file, 0, 5, 0, &place);
    n[4] = LockFile(other, 0, 0, 5, 0);
    n[5] = UnlockFile(other, 0, 0, 5, 0);
    n[6] = DeviceIoControl(file, 0x900A8, NULL, 0, NULL, 0, &count, NULL);
    return 1;
}

EXPORT s_clusters(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = GetDiskFreeSpaceA(NULL, &n[1], &n[2], NULL, NULL);
    n[3] = GetDiskFreeSpaceW(L"C:\\", NULL, NULL, &n[4], &n[5]);
    n[4] = n[4] <= n[5];
    n[5] = 0;
    return 1;
}

typedef struct {
    USHORT Length, MaximumLength;
    void *Buffer;
} COUNTED;
void NTAPI RtlInitAnsiString(COUNTED *, const char *);
void NTAPI RtlInitUnicodeString(COUNTED *, const WCHAR *);
LONG NTAPI RtlAnsiStringToUnicodeString(COUNTED *, const COUNTED *, BOOLEAN);
LONG NTAPI RtlUnicodeStringToAnsiString(COUNTED *, const COUNTED *, BOOLEAN);
void NTAPI RtlFreeUnicodeString(COUNTED *);
void NTAPI RtlFreeAnsiString(COUNTED *);

EXPORT s_counted(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    COUNTED narrow, back, wide;
    RtlInitAnsiString(&narrow, "counted");
    n[0] = RtlAnsiStringToUnicodeString(&wide, &narrow, TRUE);
    n[1] = wide.Length;
    back.Length = 0;
    back.MaximumLength = 7;
    back.Buffer = (char *)out + 64;
    n[2] = RtlUnicodeStringToAnsiString(&back, &wide, FALSE);
    back.MaximumLength = 8;
    n[3] = RtlUnicodeStringToAnsiString(&back, &wide, FALSE);
    RtlFreeUnicodeString(&wide);
    RtlInitUnicodeString(&wide, L"four");
    n[4] = wide.Length | wide.MaximumLength << 16;
    n[5] = RtlUnicodeStringToAnsiString(&back, &wide, TRUE);
    n[6] = back.Length;
    RtlFreeAnsiString(&back);
    n[7] = back.Buffer == NULL;
    return 1;
}

void NTAPI DbgBreakPoint(void);

static LONG breaks;

static LONG CALLBACK step_over(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    breaks++;
#ifdef _WIN64
    p->ContextRecord->Rip++;
#else
    p->ContextRecord->Eip++;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

EXPORT s_breaks(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    void *handler = AddVectoredExceptionHandler(1, step_over);
    breaks = 0;
    DebugBreak();
    n[0] = breaks;
    DbgBreakPoint();
    n[1] = breaks;
    RemoveVectoredExceptionHandler(handler);
    return 1;
}

/* The thread pool. */
static volatile LONG ticks;

static VOID CALLBACK tick(PTP_CALLBACK_INSTANCE instance, PVOID argument, PTP_TIMER timer) {
    ticks++;
}

static VOID CALLBACK tock(PVOID argument, BOOLEAN fired) {
    *(DWORD *)argument = 10 + fired;
}

EXPORT s_pool_timer(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    FILETIME now = {(DWORD)-1, (DWORD)-1};
    PTP_TIMER timer = CreateThreadpoolTimer(tick, NULL, NULL);
    ticks = 0;
    n[0] = IsThreadpoolTimerSet(timer);
    SetThreadpoolTimer(timer, &now, 5, 0);
    Sleep(12);
    n[1] = IsThreadpoolTimerSet(timer);
    SetThreadpoolTimer(timer, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(timer, TRUE);
    CloseThreadpoolTimer(timer);
    n[2] = ticks;
    Sleep(20);
    n[3] = ticks;
    return 1;
}

EXPORT s_pool_queue(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE timer, wait, event = CreateEventA(NULL, FALSE, TRUE, NULL);
    n[0] = CreateTimerQueueTimer(&timer, NULL, tock, &n[1], 1, 0, 0);
    n[2] = RegisterWaitForSingleObject(&wait, event, tock, &n[3], INFINITE, WT_EXECUTEONLYONCE);
    Sleep(5);
    n[4] = DeleteTimerQueueTimer(NULL, timer, NULL);
    n[5] = UnregisterWaitEx(wait, INVALID_HANDLE_VALUE);
    n[6] = RegisterWaitForSingleObject(&wait, event, tock, &n[7], INFINITE, 0);
    n[8] = UnregisterWait(wait);
    SetEvent(event);
    Sleep(5);
    return 1;
}

EXPORT s_ports(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    OVERLAPPED_ENTRY entries[2];
    OVERLAPPED *at;
    ULONG_PTR key;
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    n[0] = PostQueuedCompletionStatus(port, 1, 2, NULL);
    PostQueuedCompletionStatus(port, 3, 4, NULL);
    PostQueuedCompletionStatus(port, 5, 6, NULL);
    n[1] = GetQueuedCompletionStatus(port, &n[2], &key, &at, 0);
    n[3] = GetQueuedCompletionStatusEx(port, entries, 2, &n[4], 0, FALSE);
    n[5] = entries[1].dwNumberOfBytesTransferred;
    n[6] = (DWORD)entries[1].lpCompletionKey;
    return 1;
}

/* More of what programs ask. */
static __declspec(noinline) int patched(void) {
    return 0x11223344;
}

EXPORT s_own_memory(unsigned char *out) {
    DWORD *n = (DWORD *)out, value = 0;
    unsigned char *code = (unsigned char *)patched;
    MEMORY_BASIC_INFORMATION info;
    SIZE_T count = 0;
    int i;
    n[0] = ReadProcessMemory(GetCurrentProcess(), &count, &value, 4, &count) && count == 4;
    n[1] = ReadProcessMemory(GetCurrentProcess(), (void *)16, &value, 4, &count);
    value = 5;
    for (i = 0; i < 32; i++)
        if (*(DWORD *)(code + i) == 0x11223344) break;
    n[2] = WriteProcessMemory(GetCurrentProcess(), code + i, &value, 4, NULL);
    n[3] = patched();
    n[4] = VirtualQueryEx(GetCurrentProcess(), code, &info, sizeof info) == sizeof info;
    n[5] = info.State;
    return 1;
}

EXPORT s_heap_walk(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    PROCESS_HEAP_ENTRY entry;
    HANDLE heap = HeapCreate(0, 0, 0);
    HeapAlloc(heap, 0, 40);
    HeapAlloc(heap, 0, 2);
    entry.lpData = NULL;
    while (HeapWalk(heap, &entry)) {
        n[0]++;
        n[1] += entry.cbData;
    }
    n[2] = HeapDestroy(heap);
    return 1;
}

EXPORT s_names_a(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = CreateSemaphoreA(NULL, 0, 1, "one") != NULL;
    n[1] = OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, FALSE, "one") != NULL;
    n[2] = CreateEventA(NULL, TRUE, FALSE, "two") != NULL;
    n[3] = OpenEventA(EVENT_ALL_ACCESS, FALSE, "two") != NULL;
    n[4] = OpenEventA(EVENT_ALL_ACCESS, FALSE, "one") != NULL;
    return 1;
}

LONG NTAPI RtlGetVersion(OSVERSIONINFOW *);
LONG NTAPI RtlGetLastNtStatus(void);

EXPORT s_machine_names(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 32;
    OSVERSIONINFOW version = {sizeof version};
    WCHAR wide[100];
    n[0] = GetComputerNameExA(ComputerNameDnsHostname, (char *)out + 64, &size);
    n[1] = size;
    size = 100;
    n[2] = GetComputerNameExW(ComputerNameDnsDomain, wide, &size) && !size;
    size = 100;
    n[3] = QueryFullProcessImageNameW(GetCurrentProcess(), 0, wide, &size);
    size = 40;
    n[4] = QueryFullProcessImageNameA(GetCurrentProcess(), 0, (char *)out + 96, &size);
    RtlGetVersion(&version);
    n[5] = version.dwMajorVersion;
    n[6] = SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    n[7] = GetPriorityClass(GetCurrentProcess());
    return 1;
}

EXPORT s_console_pages(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    SetLastError(0);
    n[0] = GetConsoleCP() == GetConsoleOutputCP();
    n[1] = RtlGetLastNtStatus();
    n[2] = IsDBCSLeadByte(0x81);
    n[3] = IsDBCSLeadByteEx(936, 0x81);
    return 1;
}

EXPORT s_links(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE file = CreateFileA("one", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    n[0] = CreateHardLinkA("two", "one", NULL);
    n[1] = CreateHardLinkW(L"three", L"two", NULL);
    file = CreateFile2(L"three", GENERIC_READ, 7, OPEN_EXISTING, NULL);
    n[2] = GetFileInformationByHandle(file, &info);
    n[3] = info.nNumberOfLinks;
    return 1;
}

EXPORT s_attribute_list(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE handle = NULL;
    SIZE_T size = 256;
    char list[256];
    LPPROC_THREAD_ATTRIBUTE_LIST all = (LPPROC_THREAD_ATTRIBUTE_LIST)list;
    n[0] = InitializeProcThreadAttributeList(all, 1, 0, &size);
    n[1] = UpdateProcThreadAttribute(all, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &handle, sizeof handle, NULL, NULL);
    DeleteProcThreadAttributeList(all);
    return 1;
}

EXPORT s_services(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    SC_HANDLE manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    HANDLE log = RegisterEventSourceA(NULL, "a program");
    n[0] = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT) != NULL;
    n[1] = OpenServiceA(manager, "VBoxService", SERVICE_QUERY_STATUS) != NULL;
    n[2] = OpenServiceW(manager, L"VBoxService", SERVICE_QUERY_STATUS) != NULL;
    n[3] = CloseServiceHandle(manager);
    n[4] = RegisterEventSourceW(NULL, L"a program") != NULL;
    n[5] = ReportEventA(log, 0, 0, 0, NULL, 0, 0, NULL, NULL);
    n[6] = ReportEventW(log, 0, 0, 0, NULL, 0, 0, NULL, NULL);
    n[7] = DeregisterEventSource(log);
    return 1;
}

/* Looking for a debugger, and one thread's power over another. */
LONG NTAPI NtQueryInformationProcess(HANDLE, ULONG, PVOID, ULONG, PULONG);
LONG NTAPI ZwQueryInformationProcess(HANDLE, ULONG, PVOID, ULONG, PULONG);
LONG NTAPI NtSetInformationThread(HANDLE, ULONG, PVOID, ULONG);
LONG NTAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
LONG NTAPI NtQueryObject(HANDLE, ULONG, PVOID, ULONG, PULONG);

EXPORT s_debuggers(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    ULONG_PTR port = 7;
    ULONG flags = 7;
    BOOL present = 7;
    n[0] = NtQueryInformationProcess(GetCurrentProcess(), 7, &port, sizeof port, NULL);
    n[1] = (DWORD)port;
    n[2] = ZwQueryInformationProcess(GetCurrentProcess(), 31, &flags, 4, NULL);
    n[3] = flags;
    n[4] = CheckRemoteDebuggerPresent(GetCurrentProcess(), &present);
    n[5] = present;
    n[6] = NtSetInformationThread(GetCurrentThread(), 17, NULL, 0);
    return 1;
}

EXPORT s_system_facts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    unsigned char kernel[2] = {5, 5};
    static char text[300];
    ULONG length = 0;
    n[0] = NtQuerySystemInformation(35, kernel, 2, &length);
    n[1] = kernel[0] * 10 + kernel[1];
    n[2] = NtQuerySystemInformation(5, text, 4, &length);
    n[3] = length > 100;
    n[4] = NtQueryObject(GetCurrentProcess(), 2, text, sizeof text, &length);
    n[5] = ((USHORT *)text)[0];
    return 1;
}

static DWORD WINAPI counts(LPVOID counter) {
    for (;;) ++*(volatile LONG *)counter;
}

EXPORT s_thread_control(unsigned char *out) {
    DWORD *n = (DWORD *)out, id, code = 0;
    volatile LONG counter = 0;
    static CONTEXT context;
    HANDLE thread = CreateThread(NULL, 0, counts, (LPVOID)&counter, 0, &id);
    HANDLE same = OpenThread(THREAD_ALL_ACCESS, FALSE, id);
    while (!counter) Sleep(1);
    SuspendThread(same);
    context.ContextFlags = CONTEXT_FULL;
    n[0] = GetThreadContext(same, &context);
    n[1] = SetThreadContext(same, &context);
    n[2] = TerminateThread(same, 7);
    n[3] = WaitForSingleObject(thread, INFINITE);
    GetExitCodeThread(thread, &code);
    n[4] = code;
    return 1;
}

/* A function that others need first. */
static char *prepared;

EXPORT s_prepare(unsigned char *out) {
    DWORD count;
    HANDLE file = CreateFileA("kept", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(file, "file", 4, &count, NULL);
    CloseHandle(file);
    prepared = HeapAlloc(GetProcessHeap(), 0, 5);
    prepared[0] = 'h';
    out[0] = 1;
    return 1;
}

EXPORT s_prepared(unsigned char *out) {
    DWORD count;
    HANDLE file = CreateFileA("kept", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(file, out, 4, &count, NULL);
    CloseHandle(file);
    DeleteFileA("kept");
    out[4] = prepared ? prepared[0]++ : '-';
    return 1;
}

/* Transfers at a place of a file. */
EXPORT s_transfers(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    OVERLAPPED place = {0};
    HANDLE file = CreateFileA("placed", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    place.Offset = 3;
    WriteFile(file, "abc", 3, NULL, &place);
    n[0] = GetOverlappedResult(file, &place, &n[1], TRUE);
    place.Offset = 4;
    ReadFile(file, &n[2], 4, NULL, &place);
    n[3] = GetOverlappedResultEx(file, &place, &n[4], INFINITE, FALSE);
    n[5] = CancelIoEx(file, &place);
    n[6] = CancelIo(file);
    n[7] = CancelSynchronousIo((HANDLE)-2);
    return 1;
}

/* Memory asked of the system itself. */
LONG NTAPI NtAllocateVirtualMemory(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
LONG NTAPI NtQueryVirtualMemory(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
LONG NTAPI NtFreeVirtualMemory(HANDLE, void **, SIZE_T *, ULONG);

EXPORT s_system_memory(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    MEMORY_BASIC_INFORMATION info;
    HANDLE own = (HANDLE)(LONG_PTR)-1;
    void *base = NULL;
    SIZE_T size = 5000;
    n[0] = NtAllocateVirtualMemory(own, &base, 0, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    n[1] = (DWORD)size;
    *(DWORD *)base = 7;
    n[2] = NtQueryVirtualMemory(own, base, 0, &info, sizeof info, NULL);
    n[3] = (DWORD)info.RegionSize + info.Protect;
    n[4] = *(DWORD *)base;
    size = 0;
    n[5] = NtFreeVirtualMemory(own, &base, &size, MEM_RELEASE);
    n[6] = NtFreeVirtualMemory(own, &base, &size, MEM_RELEASE);
    return 1;
}

/* Functions nothing answers: the user does. */
EXPORT s_unknown(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = GetSysColor(COLOR_WINDOW) + 1;
    n[1] = GetSystemMetrics(SM_CXSCREEN) + n[0];
    return 1;
}

/* What code calls that goes round the usual functions. */
typedef struct {
    USHORT length, room;
    const void *text;
} NATIVE_TEXT;
#undef RtlMoveMemory
#undef RtlFillMemory
#undef RtlZeroMemory
#undef RtlCompareMemory
NTSYSAPI void NTAPI RtlMoveMemory(void *, const void *, SIZE_T);
NTSYSAPI void NTAPI RtlFillMemory(void *, SIZE_T, int);
NTSYSAPI void NTAPI RtlZeroMemory(void *, SIZE_T);
NTSYSAPI SIZE_T NTAPI RtlCompareMemory(const void *, const void *, SIZE_T);
NTSYSAPI ULONG NTAPI RtlComputeCrc32(ULONG, const void *, int);
NTSYSAPI LONG NTAPI NtDelayExecution(BOOLEAN, LARGE_INTEGER *);
NTSYSAPI LONG NTAPI NtQuerySystemTime(LARGE_INTEGER *);
NTSYSAPI LONG NTAPI NtQueryPerformanceCounter(LARGE_INTEGER *, LARGE_INTEGER *);
NTSYSAPI LONG NTAPI LdrLoadDll(const WCHAR *, ULONG *, NATIVE_TEXT *, HMODULE *);
NTSYSAPI LONG NTAPI LdrGetDllHandle(const WCHAR *, ULONG *, NATIVE_TEXT *, HMODULE *);
NTSYSAPI LONG NTAPI LdrGetProcedureAddress(HMODULE, NATIVE_TEXT *, ULONG, void **);
NTSYSAPI LONG NTAPI NtTerminateProcess(HANDLE, LONG);
NTSYSAPI void NTAPI RtlExitUserProcess(LONG);

EXPORT s_native_memory(unsigned char *out) {
    DWORD *n = (DWORD *)out, old = 0;
    HANDLE own = (HANDLE)(LONG_PTR)-1;
    void *base;
    RtlMoveMemory(out + 3, "a", 1);
    RtlFillMemory(out, 1, 'x');
    RtlZeroMemory(out + 1, 2);
    n[1] = (DWORD)RtlCompareMemory("abcdef", "abcxef", 6);
    n[2] = RtlComputeCrc32(0, "123456789", 9);
    base = VirtualAllocEx(own, NULL, 100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    n[3] = VirtualProtectEx(own, base, 100, PAGE_READONLY, &old);
    n[4] = old;
    n[5] = VirtualFreeEx(own, base, 0, MEM_RELEASE);
    return 1;
}

EXPORT s_native_time(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    LARGE_INTEGER wait, before, after, frequency;
    wait.QuadPart = -200000;
    NtQuerySystemTime(&before);
    n[0] = NtDelayExecution(FALSE, &wait);
    n[1] = NtQuerySystemTime(&after);
    n[2] = after.QuadPart - before.QuadPart >= 200000;
    n[3] = NtQueryPerformanceCounter(&after, &frequency);
    n[4] = frequency.QuadPart == 10000000;
    return 1;
}

EXPORT s_native_loader(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    NATIVE_TEXT kernel = {24, 26, L"kernel32.dll"}, none = {16, 18, L"none.dll"};
    NATIVE_TEXT tick = {12, 13, "GetTickCount"};
    HMODULE module = NULL, same = NULL;
    void *at = NULL;
    n[0] = LdrLoadDll(NULL, NULL, &kernel, &module);
    n[2] = LdrGetDllHandle(NULL, NULL, &kernel, &same);
    n[1] = module && module == same;
    n[3] = LdrLoadDll(NULL, NULL, &none, &same);
    n[4] = LdrGetProcedureAddress(module, &tick, 0, &at);
    n[5] = at != NULL;
    return 1;
}

EXPORT s_end_process(unsigned char *out) {
    NtTerminateProcess((HANDLE)(LONG_PTR)-1, 9);
    return 1;
}

EXPORT s_exit_process(unsigned char *out) {
    RtlExitUserProcess(6);
    return 1;
}

/* Bytes written as text, and packed ones. */
#include <wincrypt.h>
#pragma comment(lib, "crypt32")
NTSYSAPI LONG NTAPI RtlDecompressBuffer(USHORT, void *, ULONG, const void *, ULONG, ULONG *);

EXPORT s_codes(unsigned char *out) {
    static const BYTE packed[] = {0x05, 0xb0, 0x08, 'a', 'b', 'c', 0x0c, 0x20, 0, 0};
    DWORD *n = (DWORD *)out, size = 4;
    char text[20];
    WCHAR wide[20];
    CryptStringToBinaryA("YWJjZA==", 0, CRYPT_STRING_BASE64, out, &size, NULL, NULL);
    size = 4;
    CryptStringToBinaryW(L"61 62 63 64", 0, CRYPT_STRING_HEX, out + 4, &size, NULL, NULL);
    size = 20;
    CryptBinaryToStringA(out, 4, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, text, &size);
    n[2] = size == 8 && !lstrcmpA(text, "YWJjZA==");
    size = 20;
    CryptBinaryToStringW(out, 4, CRYPT_STRING_HEXRAW | CRYPT_STRING_NOCRLF, wide, &size);
    n[3] = size == 8 && wide[7] == '4';
    n[4] = RtlDecompressBuffer(COMPRESSION_FORMAT_LZNT1, text, 20, packed, sizeof packed, &size);
    n[5] = size == 18 && text[17] == 'c';
    return 1;
}

/* What programs do to another process. */
NTSYSAPI LONG NTAPI NtWriteVirtualMemory(HANDLE, void *, const void *, SIZE_T, SIZE_T *);
NTSYSAPI LONG NTAPI NtReadVirtualMemory(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
NTSYSAPI LONG NTAPI NtUnmapViewOfSection(HANDLE, void *);

EXPORT s_injects(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    STARTUPINFOA start = {sizeof start};
    PROCESS_INFORMATION info;
    LPTHREAD_START_ROUTINE load;
    void *image = (void *)(sizeof image == 8 ? (ULONG_PTR)0x40000000 * 5 : 0x400000);
    char *text;
    HANDLE own;
    CreateProcessA(NULL, "notepad.exe", NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &start, &info);
    own = info.hProcess;
    load = (LPTHREAD_START_ROUTINE)(void *)LoadLibraryA;
    text = VirtualAllocEx(own, NULL, 100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    n[0] = NtWriteVirtualMemory(own, text, "C:/a.dll", 9, NULL);
    n[1] = NtReadVirtualMemory(own, text, &n[2], 4, NULL);
    n[3] = NtUnmapViewOfSection(own, image);
    VirtualAllocEx(own, image, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    NtWriteVirtualMemory(own, image, "MZ", 2, NULL);
    n[4] = CreateRemoteThread(own, NULL, 0, load, text, 0, NULL) != NULL;
    n[5] = CreateRemoteThreadEx(own, NULL, 0, load, (void *)1, 0, NULL, NULL) != NULL;
    n[6] = QueueUserAPC((PAPCFUNC)(void *)load, info.hThread, 2);
    n[7] = QueueUserAPC((PAPCFUNC)(ULONG_PTR)((char *)image + 0x1000), info.hThread, 3);
    return 1;
}

/* Threads as ntdll has them. */
NTSYSAPI LONG NTAPI NtCreateThreadEx(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
NTSYSAPI LONG NTAPI RtlCreateUserThread(HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *);
NTSYSAPI LONG NTAPI NtWaitForSingleObject(HANDLE, BOOLEAN, LARGE_INTEGER *);
NTSYSAPI LONG NTAPI NtSuspendThread(HANDLE, ULONG *);
NTSYSAPI LONG NTAPI NtResumeThread(HANDLE, ULONG *);
NTSYSAPI LONG NTAPI NtGetContextThread(HANDLE, CONTEXT *);
NTSYSAPI LONG NTAPI NtSetContextThread(HANDLE, CONTEXT *);
NTSYSAPI LONG NTAPI NtQueueApcThread(HANDLE, void *, void *, void *, void *);
NTSYSAPI LONG NTAPI NtOpenProcess(HANDLE *, ACCESS_MASK, void *, void *);
NTSYSAPI LONG NTAPI NtYieldExecution(void);
NTSYSAPI void NTAPI RtlExitUserThread(LONG);
NTSYSAPI void NTAPI RtlGetNtVersionNumbers(DWORD *, DWORD *, DWORD *);
NTSYSAPI void *NTAPI RtlAddVectoredExceptionHandler(ULONG, void *);
NTSYSAPI ULONG NTAPI RtlRemoveVectoredExceptionHandler(void *);

static DWORD WINAPI s_itself_body(void *argument) {
    *(DWORD *)argument += 1;
    RtlExitUserThread(0);
    return 0;
}

EXPORT s_itself_threads(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE own = (HANDLE)(LONG_PTR)-1, thread = NULL;
    CONTEXT context;
    n[0] = NtCreateThreadEx(&thread, THREAD_ALL_ACCESS, NULL, own, (void *)s_itself_body, &n[7], 1, 0, 0, 0, NULL);
    n[1] = NtSuspendThread(thread, &n[2]);
    n[3] = NtResumeThread(thread, &n[4]);
    NtResumeThread(thread, NULL);
    NtWaitForSingleObject(thread, FALSE, NULL);
    n[5] = RtlCreateUserThread(own, NULL, FALSE, 0, 0, 0, (void *)s_itself_body, &n[7], &thread, NULL);
    NtWaitForSingleObject(thread, FALSE, NULL);
    NtYieldExecution();
    context.ContextFlags = CONTEXT_CONTROL;
    n[6] = NtGetContextThread((HANDLE)(LONG_PTR)-2, &context);
    context.ContextFlags = 0;
    n[6] += NtSetContextThread((HANDLE)(LONG_PTR)-2, &context);
    return 1;
}

EXPORT s_itself_processes(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    ULONG_PTR attributes[6] = {sizeof attributes};
    struct { ULONG_PTR process, thread; } id = {3333332};
    STARTUPINFOA start = {sizeof start};
    PROCESS_INFORMATION info;
    HANDLE opened;
    RtlGetNtVersionNumbers(&n[0], &n[1], &n[2]);
    n[2] >>= 28;
    n[3] = NtOpenProcess(&opened, PROCESS_QUERY_INFORMATION, attributes, &id);
    CreateProcessA(NULL, "notepad.exe", NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &start, &info);
    id.process = info.dwProcessId;
    n[4] = NtOpenProcess(&opened, PROCESS_QUERY_INFORMATION, attributes, &id);
    n[5] = NtQueueApcThread(info.hThread, (void *)0x1234, (void *)1, NULL, NULL);
    return 1;
}

EXPORT s_itself_handlers(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    void *added = RtlAddVectoredExceptionHandler(1, (void *)s_itself_body);
    n[0] = RtlRemoveVectoredExceptionHandler(added);
    n[1] = RtlRemoveVectoredExceptionHandler(added);
    return 1;
}

/* The strings of WinRT, and the start of COM. */
#include <winstring.h>
#include <roapi.h>
#include <ole2.h>
#pragma comment(lib, "runtimeobject")
#pragma comment(lib, "ole32")

EXPORT s_hstring(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HSTRING one, two, both;
    WindowsCreateString(L"abc", 3, &one);
    WindowsDuplicateString(one, &two);
    n[0] = one == two;
    WindowsConcatString(one, two, &both);
    n[1] = WindowsGetStringLen(both);
    n[2] = WindowsGetStringRawBuffer(both, NULL)[5];
    WindowsDeleteString(one);
    WindowsDeleteString(two);
    n[3] = WindowsIsStringEmpty(both);
    return 1;
}

EXPORT s_hstring_parts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HSTRING_HEADER header;
    HSTRING one, two, three;
    INT32 order;
    BOOL has;
    WindowsCreateStringReference(L"abcd", 4, &header, &one);
    WindowsSubstring(one, 2, &two);
    WindowsSubstringWithSpecifiedLength(one, 2, 2, &three);
    WindowsCompareStringOrdinal(two, three, &order);
    n[0] = order;
    WindowsCompareStringOrdinal(two, one, &order);
    n[1] = order;
    WindowsStringHasEmbeddedNull(one, &has);
    n[2] = has;
    return 1;
}

EXPORT s_com(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = CoInitialize(NULL);
    n[1] = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    n[2] = OleInitialize(NULL);
    n[3] = RoInitialize(RO_INIT_SINGLETHREADED);
    RoUninitialize();
    OleUninitialize();
    CoUninitialize();
    return 1;
}

EXPORT s_contexts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    ACTCTXA a = {sizeof a, 0, "none.manifest"};
    ACTCTXW w = {sizeof w, 0, L"none.manifest"};
    HANDLE current;
    ULONG_PTR cookie;
    n[0] = GetCurrentActCtx(&current);
    n[1] = CreateActCtxA(&a) == INVALID_HANDLE_VALUE;
    n[2] = CreateActCtxW(&w) == INVALID_HANDLE_VALUE;
    n[3] = ActivateActCtx(NULL, &cookie);
    n[4] = DeactivateActCtx(0, cookie);
    GetProductInfo(10, 0, 0, 0, &n[5]);
    return 1;
}

EXPORT s_trace(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    void *at = NULL;
    n[0] = CaptureStackBackTrace(0, 1, &at, &n[1]);
    n[2] = n[1] == (DWORD)(ULONG_PTR)at;
    n[1] = (char *)at > (char *)s_trace && (char *)at < (char *)s_trace + 200;
    return 1;
}

/* Who may do what, written as text. */

EXPORT s_rights(unsigned char *out) {
    static SECURITY_DESCRIPTOR own;
    DWORD *n = (DWORD *)out;
    void *one, *two;
    ACL *acl;
    BOOL has, other;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)", 1, &one, NULL);
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(ML;;NW;;;LW)", 1, &two, NULL);
    n[0] = GetSecurityDescriptorLength(one);
    GetSecurityDescriptorControl(one, &control, &n[2]);
    n[1] = control;
    GetSecurityDescriptorSacl(two, &has, &acl, &other);
    n[3] = acl->AceCount;
    InitializeSecurityDescriptor(&own, 1);
    n[4] = SetSecurityDescriptorSacl(&own, TRUE, acl, FALSE);
    return 1;
}

/* Identifiers and their texts. */
#include <rpc.h>
#pragma comment(lib, "rpcrt4")
#pragma comment(lib, "user32")
#undef IsEqualGUID
BOOL WINAPI IsEqualGUID(const GUID *one, const GUID *other);

EXPORT s_guids(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    GUID one, other;
    WCHAR room[50], *text, *same;
    CLSIDFromString(L"{00112233-4455-6677-8899-AABBCCDDEEFF}", &one);
    IIDFromString(L"{00112233-4455-6677-8899-AABBCCDDEEFF}", &other);
    n[0] = IsEqualGUID(&one, &other);
    n[1] = StringFromGUID2(&one, room, 50);
    StringFromCLSID(&one, &text);
    StringFromIID(&one, &same);
    n[2] = text[1] == room[1];
    n[3] = same[37] == '}';
    return 1;
}

EXPORT s_uuids(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    UUID one, other;
    unsigned char *text;
    unsigned short *wide;
    UuidFromStringA((unsigned char *)"00112233-4455-6677-8899-aabbccddeeff", &one);
    UuidFromStringW((unsigned short *)L"00112233-4455-6677-8899-aabbccddeeff", &other);
    n[0] = one.Data1 == other.Data1;
    UuidToStringA(&one, &text);
    UuidToStringW(&other, &wide);
    n[1] = text[35] == wide[35];
    RpcStringFreeA(&text);
    RpcStringFreeW(&wide);
    n[2] = text == NULL && wide == NULL;
    return 1;
}

EXPORT s_new_ids(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    GUID one, other;
    n[0] = CoCreateGuid(&one);
    n[1] = UuidCreate(&other);
    n[2] = one.Data3 >> 12;
    n[3] = one.Data1 == other.Data1;
    return 1;
}

/* Letters. */
EXPORT s_cases(unsigned char *out) {
    char *text = (char *)out;
    WCHAR *wide = (WCHAR *)(out + 16);
    text[0] = 'a', text[1] = 'B', text[2] = 'c';
    wide[0] = 'a', wide[1] = 'B', wide[2] = 'c';
    CharUpperA(text);
    CharLowerA(text + 1);
    CharUpperBuffA(text + 2, 1);
    CharLowerBuffA(text, 1);
    CharUpperW(wide);
    CharLowerW(wide + 1);
    CharUpperBuffW(wide + 2, 1);
    CharLowerBuffW(wide, 1);
    return 1;
}

EXPORT s_steps(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static const char text[] = "abc";
    static const WCHAR wide[] = L"abc";
    n[0] = (DWORD)(CharNextA(text) - text);
    n[1] = (DWORD)(CharNextW(wide) - wide);
    n[2] = (DWORD)(CharPrevA(text, text + 3) - text);
    n[3] = (DWORD)(CharPrevW(wide, wide + 3) - wide);
    return 1;
}

EXPORT s_kinds(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = !!IsCharAlphaA('a') + !!IsCharAlphaW('1');
    n[1] = !!IsCharAlphaNumericA('1') + !!IsCharAlphaNumericW('-');
    n[2] = !!IsCharUpperA('A') + !!IsCharUpperW('a');
    n[3] = !!IsCharLowerA('a') + !!IsCharLowerW('A');
    return 1;
}

static int listed(char *to, WCHAR *wide, int number) {
    va_list arguments;
    arguments = (va_list)&number;
    return wvsprintfA(to, "%d", arguments) + wvsprintfW(wide, L"%d", arguments);
}

EXPORT s_printed(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char text[50];
    WCHAR wide[50];
    n[0] = wsprintfA(text, "%s is %05d", "five", 5);
    n[1] = text[12];
    n[2] = wsprintfW(wide, L"%s is %#x", L"six", 6);
    n[3] = wide[9];
    n[4] = listed(text, wide, 77);
    n[5] = text[1];
    return 1;
}

/* What needs no world. */
EXPORT s_odds(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    FILETIME time = {0xd53e8000, 0x1dc0000};
    WORD date, hours;
    n[0] = FindStringOrdinal(FIND_FROMSTART, L"one Two", -1, L"two", -1, TRUE);
    n[1] = GetCurrentProcessorNumber();
    n[2] = SetDllDirectoryA("") + SetDllDirectoryW(L"") + SetDefaultDllDirectories(0x800);
    n[3] = HeapLock(GetProcessHeap()) + HeapUnlock(GetProcessHeap());
    FileTimeToDosDateTime(&time, &date, &hours);
    n[4] = date;
    n[5] = DosDateTimeToFileTime(date, hours, &time);
    return 1;
}

/* Texts with numbers. */
EXPORT s_atoms(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    ATOM one = AddAtomA("one"), two = AddAtomW(L"ONE");
    char text[20];
    WCHAR wide[20];
    n[0] = one == two;
    n[1] = FindAtomA("one") == FindAtomW(L"one");
    n[2] = GetAtomNameA(one, text, 20) + GetAtomNameW(one, wide, 20);
    n[3] = DeleteAtom(one);
    return 1;
}

EXPORT s_global_atoms(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    ATOM one = GlobalAddAtomA("one"), two = GlobalAddAtomW(L"ONE");
    char text[20];
    WCHAR wide[20];
    n[0] = one == two;
    n[1] = GlobalFindAtomA("one") == GlobalFindAtomW(L"one");
    n[2] = GlobalGetAtomNameA(one, text, 20) + GlobalGetAtomNameW(one, wide, 20);
    n[3] = GlobalDeleteAtom(one);
    return 1;
}

/* The program's modules, by the old names and the new. */
BOOL WINAPI K32EnumProcessModules(HANDLE, HMODULE *, DWORD, DWORD *);
BOOL WINAPI K32EnumProcessModulesEx(HANDLE, HMODULE *, DWORD, DWORD *, DWORD);
BOOL WINAPI K32EnumProcesses(DWORD *, DWORD, DWORD *);
BOOL WINAPI K32GetModuleInformation(HANDLE, HMODULE, MODULEINFO *, DWORD);
DWORD WINAPI K32GetModuleBaseNameA(HANDLE, HMODULE, char *, DWORD);
DWORD WINAPI K32GetModuleBaseNameW(HANDLE, HMODULE, WCHAR *, DWORD);
DWORD WINAPI K32GetModuleFileNameExA(HANDLE, HMODULE, char *, DWORD);
DWORD WINAPI K32GetModuleFileNameExW(HANDLE, HMODULE, WCHAR *, DWORD);
#define OWN_PROCESS ((HANDLE)(LONG_PTR)-1)

EXPORT s_module_lists(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static HMODULE all[200];
    static DWORD ids[200];
    DWORD size, same;
    EnumProcessModules(OWN_PROCESS, all, sizeof all, &size);
    K32EnumProcessModules(OWN_PROCESS, all, sizeof all, &same);
    n[0] = size == same;
    EnumProcessModulesEx(OWN_PROCESS, all, sizeof all, &size, 3);
    K32EnumProcessModulesEx(OWN_PROCESS, all, sizeof all, &same, 3);
    n[1] = size == same;
    EnumProcesses(ids, sizeof ids, &size);
    K32EnumProcesses(ids, sizeof ids, &same);
    n[2] = size == same;
    return 1;
}

EXPORT s_module_names(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char text[260];
    WCHAR wide[260];
    n[0] = GetModuleBaseNameA(OWN_PROCESS, NULL, text, 260) == K32GetModuleBaseNameA(OWN_PROCESS, NULL, text, 260);
    n[1] = GetModuleBaseNameW(OWN_PROCESS, NULL, wide, 260) == K32GetModuleBaseNameW(OWN_PROCESS, NULL, wide, 260);
    n[2] = GetModuleFileNameExA(OWN_PROCESS, NULL, text, 260) == K32GetModuleFileNameExA(OWN_PROCESS, NULL, text, 260);
    n[3] = GetModuleFileNameExW(OWN_PROCESS, NULL, wide, 260) == K32GetModuleFileNameExW(OWN_PROCESS, NULL, wide, 260);
    return 1;
}

EXPORT s_module_facts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char text[260];
    WCHAR wide[260];
    MODULEINFO facts;
    HMODULE all[1];
    DWORD size;
    K32EnumProcessModules(OWN_PROCESS, all, sizeof all, &size);
    n[0] = GetModuleInformation(OWN_PROCESS, all[0], &facts, sizeof facts);
    n[1] = K32GetModuleInformation(OWN_PROCESS, all[0], &facts, sizeof facts);
    n[2] = facts.lpBaseOfDll == all[0];
    n[3] = GetSystemWindowsDirectoryA(text, 260) + GetSystemWindowsDirectoryW(wide, 260);
    return 1;
}

#undef MODULEENTRY32
#undef Module32First
#undef Module32Next
EXPORT s_module_snapshot(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static MODULEENTRY32 entry;
    static MODULEENTRY32W wide;
    HANDLE all = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
    entry.dwSize = sizeof entry;
    wide.dwSize = sizeof wide;
    n[0] = Module32First(all, &entry);
    n[1] = Module32FirstW(all, &wide);
    n[2] = entry.modBaseAddr == wide.modBaseAddr;
    n[3] = Module32Next(all, &entry);
    n[4] = Module32NextW(all, &wide);
    return 1;
}

/* What shlwapi does with paths and texts, in both widths: 77 if they differ. */
#include <shlwapi.h>
#pragma comment(lib, "shlwapi")

EXPORT s_path_places(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(PathFindFileNameA(pa) - pa);
    other = (DWORD)(PathFindFileNameW(pw) - pw);
    n[0] = one == other ? one : 77;
    one = (DWORD)(PathFindExtensionA(pa) - pa);
    other = (DWORD)(PathFindExtensionW(pw) - pw);
    n[1] = one == other ? one : 77;
    one = (DWORD)(PathGetArgsA(pa) - pa);
    other = (DWORD)(PathGetArgsW(pw) - pw);
    n[2] = one == other ? one : 77;
    one = (DWORD)(PathFindNextComponentA(pa) - pa);
    other = (DWORD)(PathFindNextComponentW(pw) - pw);
    n[3] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_path_kinds(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(PathIsRelativeA(pa));
    other = (DWORD)(PathIsRelativeW(pw));
    n[0] = one == other ? one : 77;
    one = (DWORD)(PathIsUNCA(pa));
    other = (DWORD)(PathIsUNCW(pw));
    n[1] = one == other ? one : 77;
    one = (DWORD)(PathIsRootA(pa));
    other = (DWORD)(PathIsRootW(pw));
    n[2] = one == other ? one : 77;
    one = (DWORD)(PathIsFileSpecA(pa));
    other = (DWORD)(PathIsFileSpecW(pw));
    n[3] = one == other ? one : 77;
    one = (DWORD)(PathIsURLA(pa));
    other = (DWORD)(PathIsURLW(pw));
    n[4] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_path_drives(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(PathGetDriveNumberA(pa));
    other = (DWORD)(PathGetDriveNumberW(pw));
    n[0] = one == other ? one : 77;
    one = (DWORD)(PathBuildRootA(ta, 2) == ta);
    other = (DWORD)(PathBuildRootW(tw, 2) == tw);
    n[1] = one == other ? one : 77;
    one = (DWORD)(PathMatchSpecA(pa, "*.txt"));
    other = (DWORD)(PathMatchSpecW(pw, L"*.txt"));
    n[2] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_path_cuts(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(PathRemoveFileSpecA(ta));
    other = (DWORD)(PathRemoveFileSpecW(tw));
    n[0] = one == other ? one : 77;
    one = (DWORD)(PathStripToRootA(ta));
    other = (DWORD)(PathStripToRootW(tw));
    n[1] = one == other ? one : 77;
    one = (DWORD)(PathAddBackslashA(ta) - ta);
    other = (DWORD)(PathAddBackslashW(tw) - tw);
    n[2] = one == other ? one : 77;
    one = (DWORD)(PathRemoveBackslashA(ta) - ta);
    other = (DWORD)(PathRemoveBackslashW(tw) - tw);
    n[3] = one == other ? one : 77;
    one = (DWORD)(PathCanonicalizeA(ta, pa));
    other = (DWORD)(PathCanonicalizeW(tw, pw));
    n[4] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_path_extensions(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(PathRenameExtensionA(ta, ".x"));
    other = (DWORD)(PathRenameExtensionW(tw, L".x"));
    n[0] = one == other ? one : 77;
    one = (DWORD)(PathAddExtensionA(ta, ".y"));
    other = (DWORD)(PathAddExtensionW(tw, L".y"));
    n[1] = one == other ? one : 77;
    one = (DWORD)((PathRemoveExtensionA(ta), ta[10]));
    other = (DWORD)((PathRemoveExtensionW(tw), tw[10]));
    n[2] = one == other ? one : 77;
    one = (DWORD)((PathStripPathA(ta), ta[0]));
    other = (DWORD)((PathStripPathW(tw), tw[0]));
    n[3] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_path_joins(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(PathCombineA(ta, pa, "x") == ta);
    other = (DWORD)(PathCombineW(tw, pw, L"x") == tw);
    n[0] = one == other ? one : 77;
    one = (DWORD)(PathAppendA(ta, "y"));
    other = (DWORD)(PathAppendW(tw, L"y"));
    n[1] = one == other ? one : 77;
    one = (DWORD)(PathQuoteSpacesA(ta));
    other = (DWORD)(PathQuoteSpacesW(tw));
    n[2] = one == other ? one : 77;
    one = (DWORD)(PathUnquoteSpacesA(ta));
    other = (DWORD)(PathUnquoteSpacesW(tw));
    n[3] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_path_pairs(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(PathIsPrefixA("C:\\one", pa));
    other = (DWORD)(PathIsPrefixW(L"C:\\one", pw));
    n[0] = one == other ? one : 77;
    one = (DWORD)(PathIsSameRootA(pa, "C:\\x"));
    other = (DWORD)(PathIsSameRootW(pw, L"C:\\x"));
    n[1] = one == other ? one : 77;
    one = (DWORD)(PathCommonPrefixA(pa, "C:\\one\\x", NULL));
    other = (DWORD)(PathCommonPrefixW(pw, L"C:\\one\\x", NULL));
    n[2] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_searches(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(StrStrA(pa, "two") - pa);
    other = (DWORD)(StrStrW(pw, L"two") - pw);
    n[0] = one == other ? one : 77;
    one = (DWORD)(StrStrIA(pa, "TWO") - pa);
    other = (DWORD)(StrStrIW(pw, L"TWO") - pw);
    n[1] = one == other ? one : 77;
    one = (DWORD)(StrRStrIA(pa, NULL, "T") - pa);
    other = (DWORD)(StrRStrIW(pw, NULL, L"T") - pw);
    n[2] = one == other ? one : 77;
    one = (DWORD)(StrChrA(pa, '.') - pa);
    other = (DWORD)(StrChrW(pw, '.') - pw);
    n[3] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_letters_found(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(StrChrIA(pa, 'T') - pa);
    other = (DWORD)(StrChrIW(pw, 'T') - pw);
    n[0] = one == other ? one : 77;
    one = (DWORD)(StrRChrA(pa, NULL, 't') - pa);
    other = (DWORD)(StrRChrW(pw, NULL, 't') - pw);
    n[1] = one == other ? one : 77;
    one = (DWORD)(StrSpnA(pa, "C:"));
    other = (DWORD)(StrSpnW(pw, L"C:"));
    n[2] = one == other ? one : 77;
    one = (DWORD)(StrCSpnA(pa, "."));
    other = (DWORD)(StrCSpnW(pw, L"."));
    n[3] = one == other ? one : 77;
    one = (DWORD)(StrCSpnIA(pa, "T"));
    other = (DWORD)(StrCSpnIW(pw, L"T"));
    n[4] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_compared(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(StrCmpNA(pa, "C:x", 2));
    other = (DWORD)(StrCmpNW(pw, L"C:x", 2));
    n[0] = one == other ? one : 77;
    one = (DWORD)(StrCmpNIA(pa, "c:x", 2));
    other = (DWORD)(StrCmpNIW(pw, L"c:x", 2));
    n[1] = one == other ? one : 77;
    one = (DWORD)(StrToIntA("55"));
    other = (DWORD)(StrToIntW(L"55"));
    n[2] = one == other ? one : 77;
    one = (DWORD)(StrToIntExA("0x10", 1, (int *)&number));
    other = (DWORD)(StrToIntExW(L"0x10", 1, (int *)&number));
    n[3] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_changed(unsigned char *out) {
    DWORD *n = (DWORD *)out, one, other;
    int number = 0;
    static const char pa[] = "C:\\one\\two.txt";
    static const WCHAR pw[] = L"C:\\one\\two.txt";
    char ta[260];
    WCHAR tw[260];
    int i;
    for (i = 0; i < 15; i++) ta[i] = pa[i], tw[i] = pw[i];
    one = (DWORD)(StrTrimA(ta, "Ct"));
    other = (DWORD)(StrTrimW(tw, L"Ct"));
    n[0] = one == other ? one : 77;
    one = (DWORD)(StrNCatA(ta, "abc", 2) == ta);
    other = (DWORD)(StrNCatW(tw, L"abc", 2) == tw);
    n[1] = one == other ? one : 77;
    one = (DWORD)(StrDupA(pa)[0]);
    other = (DWORD)(StrDupW(pw)[0]);
    n[2] = one == other ? one : 77;
    (void)number;
    return 1;
}

EXPORT s_wide_texts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    WCHAR text[50];
    StrCpyW(text, L"one");
    StrCatW(text, L"two");
    n[0] = StrCmpW(text, L"onetwo");
    n[1] = StrCmpIW(text, L"ONETWO");
    StrCpyNW(text, L"abcdef", 3);
    n[2] = text[1];
    n[3] = text[2];
    return 1;
}

static int room(char *to, WCHAR *wide, int number) {
    va_list arguments;
    arguments = (va_list)&number;
    return wvnsprintfA(to, 50, "%d", arguments) + wvnsprintfW(wide, 50, L"%d", arguments);
}

EXPORT s_room_printed(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char text[50];
    WCHAR wide[50], *made;
    n[0] = wnsprintfA(text, 50, "%s", "five");
    n[1] = wnsprintfW(wide, 3, L"%d", 12345);
    n[2] = room(text, wide, 77);
    SHStrDupA("a", &made);
    n[3] = made[0];
    SHStrDupW(L"b", &made);
    n[4] = made[0];
    return 1;
}

EXPORT s_path_exists(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = PathFileExistsA("C:/Windows");
    n[0] += PathFileExistsW(L"C:/none");
    n[1] = PathIsDirectoryA("C:/Windows");
    n[1] += PathIsDirectoryW(L"C:/none");
    return 1;
}

/* Folders, command lines, counted texts and variants. */
#include <shlobj.h>
#include <oleauto.h>
#include <mmsystem.h>
#pragma comment(lib, "oleaut32")
#pragma comment(lib, "winmm")

EXPORT s_user_folders(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char text[260];
    WCHAR wide[260], *known;
    n[0] = SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, text);
    n[1] = SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, wide);
    SHGetKnownFolderPath(&FOLDERID_RoamingAppData, 0, NULL, &known);
    n[2] = known[20] == text[20];
    n[3] = SHGetSpecialFolderPathA(NULL, text, CSIDL_WINDOWS, FALSE);
    n[4] = SHGetSpecialFolderPathW(NULL, wide, CSIDL_WINDOWS, FALSE);
    n[5] = text[3] == wide[3];
    return 1;
}

EXPORT s_arguments(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    int count = 0;
    WCHAR **all = CommandLineToArgvW(L"one \"two three\"", &count);
    n[0] = count;
    n[1] = all[1][4];
    n[2] = timeBeginPeriod(1);
    n[3] = timeEndPeriod(1);
    n[4] = timeGetTime() <= timeGetTime();
    return 1;
}

EXPORT s_counted_texts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    BSTR one = SysAllocString(L"letters"), two = SysAllocStringLen(L"letters", 3), bytes = SysAllocStringByteLen("abc", 3);
    n[0] = SysStringLen(one);
    n[1] = SysStringByteLen(bytes);
    SysReAllocString(&one, L"again");
    SysReAllocStringLen(&two, L"again", 2);
    n[2] = SysStringLen(one) + SysStringLen(two);
    SysFreeString(one);
    return 1;
}

EXPORT s_variants(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    VARIANT one, two;
    VariantInit(&one);
    VariantInit(&two);
    one.vt = VT_I4;
    one.lVal = 55;
    n[0] = VariantCopy(&two, &one);
    n[1] = two.lVal;
    n[2] = VariantClear(&one);
    n[3] = one.vt;
    return 1;
}

/* The screen of a machine nobody works at. */
EXPORT s_screen(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    POINT point;
    LASTINPUTINFO last = {sizeof last};
    n[0] = GetSystemMetrics(SM_CXSCREEN);
    n[1] = GetSysColor(COLOR_WINDOW);
    n[2] = GetAsyncKeyState('A') + GetKeyState('A');
    n[3] = GetCursorPos(&point);
    n[4] = GetLastInputInfo(&last);
    n[5] = point.x;
    return 1;
}

EXPORT s_windows(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    RECT rect;
    DWORD process = 0;
    HWND desktop = GetDesktopWindow();
    n[0] = IsWindow(desktop);
    n[1] = GetForegroundWindow() == desktop;
    n[2] = GetActiveWindow() == GetFocus();
    n[3] = GetWindowRect(desktop, &rect);
    n[4] = GetClientRect(desktop, &rect);
    n[5] = rect.right;
    GetWindowThreadProcessId(desktop, &process);
    n[6] = process;
    n[7] = ShowWindow(desktop, SW_SHOW);
    return 1;
}

EXPORT s_window_names(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = FindWindowA("x", NULL) == FindWindowW(L"x", NULL);
    n[1] = FindWindowExA(NULL, NULL, "x", NULL) == FindWindowExW(NULL, NULL, L"x", NULL);
    n[2] = RegisterClipboardFormatA("x") == RegisterClipboardFormatW(L"X");
    n[3] = RegisterWindowMessageA("y") == RegisterWindowMessageW(L"Y");
    return 1;
}

EXPORT s_pictures(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = LoadCursorA(NULL, (char *)IDC_ARROW) == LoadCursorW(NULL, (WCHAR *)IDC_ARROW);
    n[1] = LoadIconA(NULL, (char *)IDI_APPLICATION) == LoadIconW(NULL, (WCHAR *)IDI_APPLICATION);
    return 1;
}

EXPORT s_no_strings(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char text[20];
    WCHAR wide[20];
    n[0] = LoadStringA(NULL, 1, text, 20);
    n[1] = LoadStringW(NULL, 1, wide, 20);
    return 1;
}

/* The version in a file: 77 if the widths differ. */
#pragma comment(lib, "version")

EXPORT s_file_versions(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    char own[260];
    WCHAR wide[260];
    unsigned char block[16];
    GetModuleFileNameA(NULL, own, 260);
    GetModuleFileNameW(NULL, wide, 260);
    n[0] = GetFileVersionInfoSizeA(own, NULL);
    n[0] += GetFileVersionInfoSizeW(wide, NULL);
    n[1] = GetFileVersionInfoA("C:/none", 0, 16, block);
    n[1] += GetFileVersionInfoW(L"C:/none", 0, 16, block);
    n[2] = GetLastError();
    return 1;
}

EXPORT s_version_values(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static const WORD block[] = {24, 4, 0, 'a', 'b', 0, 5, 6, 8, 0, 0, 0};
    WORD *found = NULL;
    UINT size = 0;
    n[0] = VerQueryValueA(block, "/" + 1, &found, &size);
    n[1] = size;
    n[2] = found[0];
    n[3] = VerQueryValueW(block, L"none", &found, &size);
    return 1;
}

/* Windows of a program. Every message is answered with 1. */
static LRESULT CALLBACK w_answer(HWND window, UINT kind, WPARAM wide, LPARAM narrow) {
    return kind < WM_USER ? 1 : wide + narrow;
}

#define W_DESKTOP ((HWND)0x10010)
#define W_PROGRAMS ((HWND)0x10102)

EXPORT w_classes(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static WNDCLASSA a = {0, w_answer, 0, 8, 0, 0, 0, 0, 0, "narrow"};
    static WNDCLASSW w = {0, w_answer, 0, 8, 0, 0, 0, 0, 0, L"wide"};
    static WNDCLASSEXA ax = {sizeof ax, 0, w_answer, 0, 4, 0, 0, 0, 0, 0, "more narrow"};
    static WNDCLASSEXW wx = {sizeof wx, 0, w_answer, 0, 4, 0, 0, 0, 0, 0, L"more wide"};
    n[0] = RegisterClassA(&a) != 0;
    n[1] = RegisterClassW(&w) != 0;
    n[2] = RegisterClassExA(&ax) != 0;
    n[3] = RegisterClassExW(&wx) != 0;
    a.cbWndExtra = w.cbWndExtra = ax.cbWndExtra = wx.cbWndExtra = 0;
    GetClassInfoA(NULL, "Narrow", &a);
    GetClassInfoW(NULL, L"Wide", &w);
    GetClassInfoExA(NULL, "more narrow", &ax);
    GetClassInfoExW(NULL, L"more wide", &wx);
    n[4] = a.cbWndExtra + w.cbWndExtra + ax.cbWndExtra + wx.cbWndExtra;
    n[5] = UnregisterClassA("narrow", NULL);
    n[6] = UnregisterClassW(L"wide", NULL);
    return 1;
}

EXPORT w_windows(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static WNDCLASSA a = {0, w_answer, 0, 8, 0, 0, 0, 0, 0, "narrow"};
    static WNDCLASSW w = {0, w_answer, 0, 8, 0, 0, 0, 0, 0, L"wide"};
    HWND one, two;
    char name[20];
    WCHAR wide[20];
    RegisterClassA(&a);
    RegisterClassW(&w);
    one = CreateWindowExA(0, "narrow", "", WS_POPUP, 0, 0, 1, 1, 0, 0, 0, 0);
    two = CreateWindowExW(0, L"wide", L"", WS_POPUP, 0, 0, 1, 1, 0, 0, 0, 0);
    n[0] = GetClassNameA(one, name, 20);
    n[1] = GetClassNameW(two, wide, 20);
    SetWindowLongA(one, 4, 5);
    SetWindowLongW(two, 4, 6);
    n[2] = GetWindowLongA(one, 4);
    n[3] = GetWindowLongW(two, 4);
    return 1;
}

#ifdef _WIN64
EXPORT w_pointers(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    SetWindowLongPtrA(W_DESKTOP, GWLP_USERDATA, 5);
    n[0] = (DWORD)SetWindowLongPtrW(W_DESKTOP, GWLP_USERDATA, 6);
    n[1] = (DWORD)GetWindowLongPtrA(W_DESKTOP, GWLP_USERDATA);
    n[2] = (DWORD)GetWindowLongPtrW(W_DESKTOP, GWLP_USERDATA);
    return 1;
}
#endif

EXPORT w_places(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static WNDCLASSA a = {0, w_answer, 0, 8, 0, 0, 0, 0, 0, "narrow"};
    HWND one, two;
    RegisterClassA(&a);
    one = CreateWindowExA(0, "narrow", "", WS_POPUP, 0, 0, 1, 1, 0, 0, 0, 0);
    two = CreateWindowExA(0, "narrow", "", WS_CHILD, 0, 0, 1, 1, one, 0, 0, 0);
    n[0] = ShowWindow(one, SW_SHOW);
    n[1] = IsWindowVisible(one);
    n[2] = MoveWindow(one, 1, 2, 3, 4, FALSE);
    n[3] = SetWindowPos(one, NULL, 1, 2, 3, 4, 0);
    n[4] = IsChild(one, two);
    n[5] = GetParent(two) == one;
    n[6] = IsWindowUnicode(one);
    n[7] = DestroyWindow(one);
    return 1;
}

static BOOL CALLBACK w_count(HWND window, LPARAM to) {
    ++*(DWORD *)to;
    return TRUE;
}

EXPORT w_each(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = n[1] = n[2] = 0;
    EnumWindows(w_count, (LPARAM)&n[0]);
    EnumChildWindows(W_DESKTOP, w_count, (LPARAM)&n[1]);
    EnumThreadWindows(4044, w_count, (LPARAM)&n[2]);
    n[3] = EnableWindow(W_PROGRAMS, FALSE);
    n[4] = EnableWindow(W_PROGRAMS, TRUE);
    n[5] = SetForegroundWindow(W_PROGRAMS);
    n[6] = UpdateWindow(W_PROGRAMS);
    n[7] = InvalidateRect(W_PROGRAMS, NULL, FALSE);
    return 1;
}

EXPORT w_queue(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    MSG message;
    PostMessageA(NULL, WM_USER, 5, 6);
    PostMessageW(NULL, WM_USER, 7, 8);
    PostQuitMessage(9);
    n[0] = PeekMessageA(&message, NULL, 0, 0, PM_REMOVE);
    n[1] = (DWORD)message.wParam;
    n[2] = PeekMessageW(&message, NULL, 0, 0, PM_NOREMOVE);
    n[3] = GetMessageA(&message, NULL, 0, 0);
    n[4] = (DWORD)message.lParam;
    n[5] = TranslateMessage(&message);
    n[6] = (DWORD)DispatchMessageA(&message) + (DWORD)DispatchMessageW(&message);
    n[7] = GetMessageW(&message, NULL, 0, 0) + (DWORD)message.wParam;
    return 1;
}

static void CALLBACK w_ring(HWND window, UINT kind, UINT_PTR number, DWORD time) {
}

EXPORT w_calls(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    UINT_PTR timer;
    n[0] = PostThreadMessageA(77777, 0, 0, 0);
    n[1] = PostThreadMessageW(77777, 0, 0, 0);
    n[2] = (DWORD)SendMessageA(W_PROGRAMS, WM_USER, 0, 0);
    n[3] = (DWORD)SendMessageW(W_PROGRAMS, WM_USER, 0, 0);
    n[4] = (DWORD)CallWindowProcA(w_answer, W_PROGRAMS, WM_USER, 5, 6);
    n[5] = (DWORD)CallWindowProcW(w_answer, W_PROGRAMS, WM_USER, 7, 8);
    n[6] = (DWORD)DefWindowProcA(W_PROGRAMS, WM_NCACTIVATE, 0, 0);
    n[6] += (DWORD)DefWindowProcW(W_PROGRAMS, WM_NCACTIVATE, 0, 0);
    timer = SetTimer(NULL, 0, 10, w_ring);
    n[7] = KillTimer(NULL, timer);
    return 1;
}

EXPORT w_texts(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static WNDCLASSA a = {0, w_answer, 0, 8, 0, 0, 0, 0, 0, "narrow"};
    char text[20];
    WCHAR wide[20];
    n[0] = GetWindowTextA(W_PROGRAMS, text, 20);
    n[1] = GetWindowTextW(W_PROGRAMS, wide, 20);
    n[2] = GetWindowTextLengthA(W_PROGRAMS);
    n[3] = GetWindowTextLengthW(W_PROGRAMS);
    n[4] = SetWindowTextA(NULL, "") + SetWindowTextW(NULL, L"");
    n[5] = text[3] == wide[3];
    return 1;
}

/* Waits for messages and objects at once. */
EXPORT w_msg_wait(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    MSG message;
    HANDLE on = CreateEventW(NULL, TRUE, TRUE, NULL), off = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE many[64];
    DWORD i, start;
    for (i = 0; i < 64; i++) many[i] = off;
    n[0] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_ALLINPUT);
    PostMessageW(NULL, WM_USER, 1, 2);
    n[1] = GetQueueStatus(QS_ALLINPUT);
    n[2] = GetQueueStatus(QS_ALLINPUT);
    PostMessageW(NULL, WM_USER + 1, 3, 4);
    n[3] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_ALLINPUT);
    n[4] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_TIMER);
    n[5] = MsgWaitForMultipleObjects(1, &on, FALSE, 0, QS_ALLINPUT);
    PeekMessageW(&message, NULL, 0x500, 0x500, PM_NOREMOVE);
    n[6] = MsgWaitForMultipleObjects(1, &on, FALSE, 0, QS_POSTMESSAGE);
    n[7] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_ALLPOSTMESSAGE);
    n[8] = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE);
    n[9] = MsgWaitForMultipleObjectsEx(1, &off, 0, QS_ALLINPUT, 0x20);
    n[10] = GetLastError();
    n[11] = MsgWaitForMultipleObjects(64, many, FALSE, 0, QS_ALLINPUT);
    n[12] = GetQueueStatus(0x10000);
    n[13] = GetLastError();
    start = GetTickCount();
    n[14] = MsgWaitForMultipleObjects(1, &off, FALSE, 30, QS_ALLINPUT);
    n[15] = GetTickCount() - start >= 30;
    return 1;
}

/* A timer's message, and what WM_QUIT leaves behind. */
EXPORT w_msg_timer(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    MSG message;
    UINT_PTR timer = SetTimer(NULL, 0, 10, NULL);
    n[0] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_TIMER);
    n[1] = MsgWaitForMultipleObjects(0, NULL, FALSE, 200, QS_TIMER);
    n[2] = GetQueueStatus(QS_ALLINPUT);
    n[3] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_TIMER);
    n[4] = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_TIMER, MWMO_INPUTAVAILABLE);
    n[5] = PeekMessageW(&message, NULL, 0, 0, PM_REMOVE);
    n[6] = message.message;
    KillTimer(NULL, timer);
    PostQuitMessage(3);
    n[7] = GetQueueStatus(QS_ALLINPUT);
    n[8] = GetMessageW(&message, NULL, 0, 0);
    n[9] = GetQueueStatus(QS_ALLINPUT | QS_ALLPOSTMESSAGE);
    n[10] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE);
    n[11] = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE);
    n[12] = PeekMessageW(&message, NULL, 0, 0, PM_NOREMOVE);
    n[13] = GetQueueStatus(QS_ALLINPUT);
    return 1;
}

static DWORD WINAPI w_poster(void *to) {
    Sleep(20);
    PostThreadMessageW((DWORD)(ULONG_PTR)to, WM_USER, 5, 6);
    return 0;
}

/* Another thread's message ends a wait. */
EXPORT w_msg_woken(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    MSG message;
    HANDLE off = CreateEventW(NULL, TRUE, FALSE, NULL), thread;
    PeekMessageW(&message, NULL, 0, 0, PM_NOREMOVE);
    thread = CreateThread(NULL, 0, w_poster, (void *)(ULONG_PTR)GetCurrentThreadId(), 0, NULL);
    n[0] = MsgWaitForMultipleObjects(1, &off, FALSE, INFINITE, QS_POSTMESSAGE);
    n[1] = PeekMessageW(&message, NULL, 0, 0, PM_REMOVE);
    n[2] = (DWORD)message.wParam;
    n[3] = WaitForSingleObject(thread, INFINITE);
    n[4] = MsgWaitForMultipleObjects(1, &thread, FALSE, 1000, QS_POSTMESSAGE);
    CloseHandle(thread);
    return 1;
}

/* What a peek looks at, and when a timer it left is new again. */
EXPORT w_msg_kinds(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    MSG message;
    UINT_PTR timer;
    PostMessageW(NULL, WM_USER, 1, 2);
    n[0] = PeekMessageW(&message, NULL, 0, 0, PM_NOREMOVE | PM_QS_INPUT);
    n[1] = GetQueueStatus(QS_ALLPOSTMESSAGE | QS_POSTMESSAGE);
    n[2] = PeekMessageW(&message, NULL, 0, 0, PM_NOREMOVE | PM_QS_POSTMESSAGE);
    n[3] = GetQueueStatus(QS_ALLPOSTMESSAGE | QS_POSTMESSAGE);
    PeekMessageW(&message, NULL, 0, 0, PM_REMOVE);
    timer = SetTimer(NULL, 0, 10, NULL);
    Sleep(50);
    n[4] = PeekMessageW(&message, NULL, 0, 0, PM_NOREMOVE);
    n[5] = message.message;
    n[6] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_TIMER);
    Sleep(50);
    n[7] = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_TIMER);
    SetLastError(77);
    n[8] = GetQueueStatus(0x4000);
    n[9] = GetLastError();
    KillTimer(NULL, timer);
    return 1;
}

/* Every object and a message. */
EXPORT w_msg_all(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE on = CreateEventW(NULL, TRUE, TRUE, NULL);
    n[0] = MsgWaitForMultipleObjects(1, &on, TRUE, 0, QS_ALLINPUT);
    return 1;
}

/* A message that nobody sends. */
EXPORT w_msg_never(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = MsgWaitForMultipleObjects(0, NULL, FALSE, INFINITE, QS_ALLINPUT);
    return 1;
}

/* ntdll's own events. */
#define NT_TEXT(s) {sizeof s - 2, sizeof s - 2, s}
CALL NtCreateEvent(HANDLE *, ULONG, Object *, ULONG, BOOLEAN);
CALL NtOpenEvent(HANDLE *, ULONG, Object *);
CALL NtSetEvent(HANDLE, LONG *);
CALL NtResetEvent(HANDLE, LONG *);
CALL NtClearEvent(HANDLE);
CALL NtQueryEvent(HANDLE, ULONG, void *, ULONG, ULONG *);
CALL NtCreateMutant(HANDLE *, ULONG, Object *, BOOLEAN);
CALL NtOpenMutant(HANDLE *, ULONG, Object *);
CALL NtReleaseMutant(HANDLE, LONG *);
CALL NtQueryMutant(HANDLE, ULONG, void *, ULONG, ULONG *);
CALL NtCreateSemaphore(HANDLE *, ULONG, Object *, LONG, LONG);
CALL NtOpenSemaphore(HANDLE *, ULONG, Object *);
CALL NtReleaseSemaphore(HANDLE, LONG, LONG *);
CALL NtQuerySemaphore(HANDLE, ULONG, void *, ULONG, ULONG *);
CALL NtWaitForSingleObject(HANDLE, BOOLEAN, LARGE_INTEGER *);
CALL NtWaitForMultipleObjects(ULONG, HANDLE *, ULONG, BOOLEAN, LARGE_INTEGER *);
CALL NtDuplicateObject(HANDLE, HANDLE, HANDLE, HANDLE *, ULONG, ULONG, ULONG);

EXPORT s_nt_events(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    Text global = NT_TEXT(L"\\BaseNamedObjects\\ntA"), mixed = NT_TEXT(L"\\BaseNamedObjects\\NTA");
    Text local = NT_TEXT(L"\\Sessions\\1\\BaseNamedObjects\\ntB"), relative = NT_TEXT(L"ntC");
    Object named = {sizeof named, NULL, &global, 0, NULL, NULL};
    HANDLE event, other = (HANDLE)0x77;
    LONG before = 99, words[2];
    ULONG size = 0;
    n[0] = sizeof(void *);
    n[1] = NtCreateEvent(&event, EVENT_ALL_ACCESS, NULL, 1, FALSE);
    n[2] = NtSetEvent(event, &before);
    n[2] += before;
    n[3] = NtSetEvent(event, &before);
    n[3] += before;
    n[4] = NtQueryEvent(event, 0, words, 8, &size);
    n[5] = words[0] * 16 + words[1] * 4 + size / 4;
    n[6] = NtQueryEvent(event, 0, words, 7, &size);
    n[7] = NtQueryEvent(event, 1, words, 8, &size);
    n[8] = NtResetEvent(event, &before);
    n[8] += before;
    n[9] = NtSetEvent(event, NULL);
    n[9] += NtClearEvent(event);
    n[10] = NtCreateEvent(&event, EVENT_ALL_ACCESS, NULL, 2, FALSE);
    n[11] = NtCreateEvent(&event, EVENT_ALL_ACCESS, &named, 0, TRUE);
    n[12] = NtCreateEvent(&other, EVENT_ALL_ACCESS, &named, 0, FALSE);
    n[13] = (DWORD)(ULONG_PTR)other;
    named.attributes = 0x80 /* OBJ_OPENIF */;
    n[14] = NtCreateEvent(&other, EVENT_ALL_ACCESS, &named, 1, FALSE);
    n[15] = NtQueryEvent(other, 0, words, 8, NULL);
    n[15] += words[0] * 2 + words[1];
    named.name = &mixed;
    named.attributes = 0;
    other = (HANDLE)0x77;
    n[16] = NtOpenEvent(&other, EVENT_ALL_ACCESS, &named);
    n[17] = (DWORD)(ULONG_PTR)other;
    named.attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;
    n[18] = NtOpenEvent(&other, EVENT_ALL_ACCESS, &named);
    named.attributes = 0;
    named.name = &local;
    n[19] = NtCreateEvent(&other, EVENT_ALL_ACCESS, &named, 0, FALSE);
    n[20] = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"ntB") != NULL;
    n[21] = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Global\\ntA") != NULL;
    named.name = &relative;
    n[22] = NtCreateEvent(&other, EVENT_ALL_ACCESS, &named, 0, FALSE);
    n[23] = NtOpenEvent(&other, EVENT_ALL_ACCESS, NULL);
    n[24] = NtSetEvent(NULL, NULL);
    return 1;
}

/* ntdll's own mutants. */
EXPORT s_nt_mutants(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    Text global = NT_TEXT(L"\\BaseNamedObjects\\ntM");
    Object named = {sizeof named, NULL, &global, 0, NULL, NULL};
    HANDLE mutant, event = (HANDLE)0x77, other = (HANDLE)0x77;
    LONG before = 99, words[2];
    LARGE_INTEGER now = {0};
    n[0] = sizeof(void *);
    n[1] = NtCreateMutant(&mutant, MUTANT_ALL_ACCESS, &named, TRUE);
    n[2] = NtQueryMutant(mutant, 0, words, 8, NULL);
    n[3] = (DWORD)words[0] + 16 * (DWORD)words[1];
    n[4] = NtWaitForSingleObject(mutant, FALSE, &now);
    n[5] = NtQueryMutant(mutant, 0, words, 8, NULL);
    n[5] += (DWORD)words[0];
    n[6] = NtReleaseMutant(mutant, &before);
    n[6] += (DWORD)before;
    n[7] = NtReleaseMutant(mutant, &before);
    n[7] += (DWORD)before;
    before = 99;
    n[8] = NtReleaseMutant(mutant, &before);
    n[8] += (DWORD)before;
    n[9] = NtQueryMutant(mutant, 0, words, 8, NULL);
    n[9] += (DWORD)words[0] + 16 * (DWORD)words[1];
    n[10] = NtOpenMutant(&other, MUTANT_ALL_ACCESS, &named);
    n[11] = NtCreateEvent(&event, EVENT_ALL_ACCESS, &named, 0, FALSE);
    n[12] = (DWORD)(ULONG_PTR)event;
    n[13] = NtOpenEvent(&event, EVENT_ALL_ACCESS, &named);
    n[14] = NtReleaseMutant(other, NULL);
    n[15] = NtCreateEvent(&event, EVENT_ALL_ACCESS, NULL, 0, FALSE);
    n[16] = NtReleaseMutant(event, NULL);
    n[17] = NtSetEvent(mutant, NULL);
    return 1;
}

/* ntdll's own semaphores, and waits for many. */
EXPORT s_nt_semaphores(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    Text global = NT_TEXT(L"\\BaseNamedObjects\\ntS");
    Object named = {sizeof named, NULL, &global, 0, NULL, NULL};
    HANDLE semaphore, other, two[2];
    LONG before = 99, words[2];
    LARGE_INTEGER now = {0};
    n[0] = NtCreateSemaphore(&semaphore, SEMAPHORE_ALL_ACCESS, &named, 1, 2);
    n[1] = NtReleaseSemaphore(semaphore, 1, &before);
    n[1] += (DWORD)before;
    before = 99;
    n[2] = NtReleaseSemaphore(semaphore, 1, &before);
    n[2] += (DWORD)before;
    n[3] = NtReleaseSemaphore(semaphore, 0, &before);
    n[4] = NtOpenSemaphore(&other, SEMAPHORE_ALL_ACCESS, &named);
    n[5] = NtQuerySemaphore(other, 0, words, 8, NULL);
    n[5] += (DWORD)words[0] * 16 + (DWORD)words[1];
    n[6] = NtCreateSemaphore(&other, SEMAPHORE_ALL_ACCESS, NULL, 3, 2);
    n[7] = NtCreateSemaphore(&other, SEMAPHORE_ALL_ACCESS, NULL, 0, 0);
    NtCreateEvent(&two[0], EVENT_ALL_ACCESS, NULL, 1, FALSE);
    NtCreateEvent(&two[1], EVENT_ALL_ACCESS, NULL, 0, TRUE);
    n[8] = NtWaitForMultipleObjects(2, two, 1, FALSE, &now);
    n[9] = NtWaitForMultipleObjects(2, two, 0, FALSE, &now);
    NtSetEvent(two[0], NULL);
    n[10] = NtWaitForMultipleObjects(2, two, 0, FALSE, &now);
    n[11] = NtWaitForMultipleObjects(2, two, 0, FALSE, &now);
    n[12] = NtWaitForMultipleObjects(0, two, 1, FALSE, &now);
    n[13] = NtWaitForMultipleObjects(65, two, 1, FALSE, &now);
    n[14] = NtWaitForMultipleObjects(2, two, 2, FALSE, &now);
    two[1] = semaphore;
    n[15] = NtWaitForMultipleObjects(2, two, 1, FALSE, NULL);
    return 1;
}

/* ntdll's own copies of handles. */
EXPORT s_nt_duplicates(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HANDLE event, copy = NULL, again = NULL;
    LONG before = 99;
    NtCreateEvent(&event, EVENT_ALL_ACCESS, NULL, 0, FALSE);
    n[0] = NtDuplicateObject(GetCurrentProcess(), event, GetCurrentProcess(), &copy, 0, 0, DUPLICATE_SAME_ACCESS);
    n[1] = copy != NULL && copy != event;
    n[2] = NtSetEvent(copy, &before);
    n[2] += before;
    n[3] = NtSetEvent(event, &before);
    n[3] += before;
    n[4] = NtDuplicateObject(GetCurrentProcess(), copy, GetCurrentProcess(), &again, 0, 0, DUPLICATE_CLOSE_SOURCE);
    n[5] = again != NULL;
    n[6] = NtDuplicateObject(GetCurrentProcess(), again, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
    n[7] = NtSetEvent(again, NULL);
    n[8] = NtDuplicateObject(GetCurrentProcess(), NULL, GetCurrentProcess(), &copy, 0, 0, 0);
    return 1;
}

/* ntdll's own threads, and what it does once. */
typedef struct {
    HANDLE process, thread;
} Cid;
CALL NtOpenThread(HANDLE *, ULONG, Object *, Cid *);
CALL NtTerminateThread(HANDLE, LONG);
CALL NtQueryInformationThread(HANDLE, ULONG, void *, ULONG, ULONG *);
CALL RtlRunOnceInitialize(void *);
CALL RtlRunOnceExecuteOnce(void *, ULONG(NTAPI *)(void *, void *, void **), void *, void **);
CALL RtlRunOnceBeginInitialize(void *, ULONG, void **);
CALL RtlRunOnceComplete(void *, ULONG, void *);

/* Past its start, where the loader is not held, it waits for good. */
static DWORD WINAPI w_nt_idle(void *events) {
    SetEvent(((HANDLE *)events)[0]);
    WaitForSingleObject(((HANDLE *)events)[1], INFINITE);
    return 0;
}

static DWORD WINAPI w_nt_quick(void *nothing) {
    return 5;
}

/* Threads opened by id, asked about and ended. */
EXPORT w_nt_threads(unsigned char *out) {
    DWORD *n = (DWORD *)out, id;
    HANDLE events[2] = {CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL)};
    HANDLE never = events[1], worker, done, opened = NULL, t = (HANDLE)0x77;
    HANDLE own = (HANDLE)(LONG_PTR)-2;
    Cid cid = {0};
    Object object = {sizeof object, NULL, NULL, 0, NULL, NULL};
    ULONG_PTR p[8];
    ULONG length = 0, basic = sizeof(void *) == 8 ? 48 : 28;
    BYTE *b = (BYTE *)p;
    ULONG_PTR *teb = (ULONG_PTR *)NtCurrentTeb() + 8; /* its ClientId */
    worker = CreateThread(NULL, 0, w_nt_idle, events, 0, &id);
    WaitForSingleObject(events[0], INFINITE);
    n[0] = sizeof(void *);
    cid.thread = (HANDLE)(ULONG_PTR)id;
    n[1] = NtOpenThread(&opened, THREAD_ALL_ACCESS, &object, &cid);
    n[2] = NtQueryInformationThread(opened, 9, p, sizeof(void *), &length);
    n[2] += (p[0] == (ULONG_PTR)w_nt_idle) * 16 + length * 256;
    n[3] = NtQueryInformationThread(opened, 20, p, 4, &length);
    n[3] += *(ULONG *)p * 16;
    cid.thread = (HANDLE)(ULONG_PTR)0x7ffff0;
    n[4] = NtOpenThread(&t, THREAD_ALL_ACCESS, &object, &cid);
    n[5] = (DWORD)(ULONG_PTR)t;
    cid.thread = (HANDLE)(ULONG_PTR)id;
    cid.process = (HANDLE)(ULONG_PTR)4;
    n[6] = NtOpenThread(&t, THREAD_ALL_ACCESS, &object, &cid);
    n[7] = NtOpenThread(&t, THREAD_ALL_ACCESS, NULL, &cid);
    n[8] = NtOpenThread(&t, THREAD_ALL_ACCESS, &object, NULL);
    length = 0;
    n[9] = NtQueryInformationThread(own, 0, p, 64, &length);
    n[10] = length;
    n[11] = NtQueryInformationThread(own, 0, p, basic, &length);
    n[11] += length * 256;
    n[12] = (DWORD)p[0] + (p[2] == teb[0]) * 0x1000 + (p[3] == teb[1]) * 0x2000;
    n[13] = NtQueryInformationThread(own, 17, p, 1, &length);
    n[13] += b[0] * 16;
    n[14] = NtSetInformationThread(own, 17, NULL, 0);
    n[15] = NtQueryInformationThread(own, 17, p, 1, &length);
    n[15] += b[0] * 16;
    n[16] = NtSetInformationThread(own, 17, p, 1);
    n[17] = NtQueryInformationThread(own, 99, p, 4, &length);
    n[18] = NtTerminateThread(worker, 7);
    WaitForSingleObject(worker, INFINITE);
    n[19] = NtQueryInformationThread(opened, 0, p, basic, &length);
    n[19] += (DWORD)p[0] * 16;
    n[20] = NtTerminateThread(worker, 8);
    n[21] = NtQueryInformationThread(worker, 20, p, 4, &length);
    n[21] += *(ULONG *)p * 16;
    done = CreateThread(NULL, 0, w_nt_quick, NULL, 0, NULL);
    WaitForSingleObject(done, INFINITE);
    n[22] = NtQueryInformationThread(done, 0, p, basic, &length);
    n[22] += (DWORD)p[0] * 16;
    n[23] = NtQueryInformationThread(never, 0, p, basic, &length);
    n[24] = NtQueryInformationThread(NULL, 0, p, basic, &length);
    CloseHandle(done);
    n[25] = NtQueryInformationThread(done, 0, p, basic, &length);
    return 1;
}

static ULONG NTAPI s_once_body(void *once, void *parameter, void **context) {
    *context = (void *)0x1230;
    return (ULONG)(ULONG_PTR)parameter;
}

/* What is done once, as ntdll says it. */
EXPORT s_run_once(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    ULONG_PTR run = 5;
    void *context = NULL;
    RtlRunOnceInitialize(&run);
    n[0] = (DWORD)run;
    n[1] = RtlRunOnceExecuteOnce(&run, s_once_body, (void *)0, &context);
    n[2] = (DWORD)run + (DWORD)(ULONG_PTR)context * 16;
    n[3] = RtlRunOnceExecuteOnce(&run, s_once_body, (void *)1, &context);
    n[4] = (DWORD)run;
    context = NULL;
    n[5] = RtlRunOnceExecuteOnce(&run, s_once_body, (void *)0, &context);
    n[6] = (DWORD)(ULONG_PTR)context;
    run = 0;
    n[7] = RtlRunOnceBeginInitialize(&run, 0, &context);
    n[8] = (DWORD)run;
    n[9] = RtlRunOnceComplete(&run, 0, (void *)0x40);
    n[10] = (DWORD)run;
    context = NULL;
    n[11] = RtlRunOnceBeginInitialize(&run, 0, &context);
    n[12] = (DWORD)(ULONG_PTR)context;
    run = 0;
    n[13] = RtlRunOnceBeginInitialize(&run, 1, &context);
    n[14] = RtlRunOnceBeginInitialize(&run, 2, &context);
    n[15] = RtlRunOnceBeginInitialize(&run, 2, &context);
    n[16] = RtlRunOnceBeginInitialize(&run, 0, &context);
    n[17] = RtlRunOnceComplete(&run, 0, (void *)0x41);
    n[18] = RtlRunOnceComplete(&run, 0, (void *)0x40);
    n[19] = RtlRunOnceComplete(&run, 6, NULL);
    n[20] = RtlRunOnceComplete(&run, 2, (void *)0x40);
    n[21] = (DWORD)run;
    n[22] = RtlRunOnceComplete(&run, 2, (void *)0x50);
    run = 0;
    RtlRunOnceBeginInitialize(&run, 0, &context);
    n[23] = RtlRunOnceComplete(&run, 4, (void *)0x40);
    n[24] = RtlRunOnceComplete(&run, 4, NULL);
    n[25] = (DWORD)run;
    n[26] = RtlRunOnceBeginInitialize(&run, 4, &context);
    return 1;
}

/* The registry, files and memory, asked of ntdll itself. */
CALL NtOpenKey(HANDLE *, ULONG, Object *);
CALL NtOpenKeyEx(HANDLE *, ULONG, Object *, ULONG);
CALL NtCreateKey(HANDLE *, ULONG, Object *, ULONG, Text *, ULONG, ULONG *);
CALL NtQueryKey(HANDLE, ULONG, void *, ULONG, ULONG *);
CALL NtEnumerateKey(HANDLE, ULONG, ULONG, void *, ULONG, ULONG *);
CALL NtFlushKey(HANDLE);
CALL NtDeleteKey(HANDLE);
CALL NtSetValueKey(HANDLE, Text *, ULONG, ULONG, void *, ULONG);
CALL NtQueryValueKey(HANDLE, Text *, ULONG, void *, ULONG, ULONG *);
CALL NtEnumerateValueKey(HANDLE, ULONG, ULONG, void *, ULONG, ULONG *);
CALL NtDeleteValueKey(HANDLE, Text *);
CALL RtlFormatCurrentUserKeyPath(Text *);
CALL NtCreateFile(HANDLE *, ULONG, Object *, Block *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
CALL NtQueryInformationFile(HANDLE, Block *, void *, ULONG, ULONG);
CALL NtSetInformationFile(HANDLE, Block *, void *, ULONG, ULONG);
CALL NtQueryAttributesFile(Object *, void *);
CALL NtQueryFullAttributesFile(Object *, void *);
CALL NtFlushBuffersFile(HANDLE, Block *);
CALL NtDeleteFile(Object *);
CALL NtCreateSection(HANDLE *, ULONG, Object *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
CALL NtMapViewOfSection(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
__declspec(dllimport) BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(const WCHAR *, Text *, WCHAR **, void *);

static Text x_text = {6, 6, L"own"};

EXPORT x_keys(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static DWORD about[64];
    Text user;
    Object object = {sizeof object, NULL, &user};
    HANDLE key = NULL;
    ULONG size;
    RtlFormatCurrentUserKeyPath(&user);
    n[0] = NtOpenKey(&key, KEY_ALL_ACCESS, &object);
    object.root = key;
    object.name = &x_text;
    n[1] = NtCreateKey(&key, KEY_ALL_ACCESS, &object, 0, NULL, 0, &n[2]);
    n[3] = NtOpenKeyEx(&key, KEY_ALL_ACCESS, &object, 0);
    n[4] = NtQueryKey(key, 3, about, sizeof about, &size);
    n[4] += size == about[0] + 4 && about[0] == user.length + 8u;
    n[5] = NtEnumerateKey(key, 0, 0, about, sizeof about, &size);
    n[6] = NtFlushKey(key);
    n[7] = NtDeleteKey(key);
    return 1;
}

EXPORT x_values(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static DWORD about[64];
    Text path;
    Object object = {sizeof object, NULL, &path};
    HANDLE key = NULL;
    ULONG size;
    RtlFormatCurrentUserKeyPath(&path);
    n[0] = NtOpenKey(&key, KEY_ALL_ACCESS, &object);
    n[1] = NtSetValueKey(key, &x_text, 0, REG_BINARY, "four", 4);
    n[2] = NtQueryValueKey(key, &x_text, 2, about, sizeof about, &size);
    n[3] = about[3];
    n[4] = NtEnumerateValueKey(key, 0, 0, about, sizeof about, &size);
    n[5] = size;
    n[6] = NtDeleteValueKey(key, &x_text);
    n[7] = NtDeleteValueKey(key, &x_text);
    return 1;
}

EXPORT x_files(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static LARGE_INTEGER about[8];
    Text path;
    Object object = {sizeof object, NULL, &path};
    Block block;
    HANDLE file = NULL;
    RtlDosPathNameToNtPathName_U(L"given.txt", &path, NULL, NULL);
    n[0] = NtCreateFile(&file, GENERIC_READ | GENERIC_WRITE, &object, &block, NULL, 0x80, 7, 1, 0x60, NULL, 0);
    n[1] = NtQueryInformationFile(file, &block, about, sizeof about, 5);
    n[2] = about[1].LowPart;
    about[0].LowPart = 3;
    n[3] = NtSetInformationFile(file, &block, about, 8, 20);
    n[4] = NtQueryAttributesFile(&object, about);
    n[4] += about[4].LowPart;
    n[5] = NtQueryFullAttributesFile(&object, about);
    n[5] += about[5].LowPart;
    n[6] = NtFlushBuffersFile(file, &block);
    n[7] = NtDeleteFile(&object);
    return 1;
}

/* Code for another process, in memory that both have. */
EXPORT x_shares(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    STARTUPINFOA start = {sizeof start};
    PROCESS_INFORMATION info;
    LARGE_INTEGER room = {0x1800};
    HANDLE section = NULL;
    void *own = NULL, *other = NULL;
    SIZE_T size = 0;
    CreateProcessA(NULL, "notepad.exe", NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &start, &info);
    n[0] = NtCreateSection(&section, SECTION_ALL_ACCESS, NULL, &room, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
    n[1] = NtMapViewOfSection(section, GetCurrentProcess(), &own, 0, 0, NULL, &size, 2, 0, PAGE_READWRITE);
    n[2] = (DWORD)size;
    size = 0;
    n[3] = NtMapViewOfSection(section, info.hProcess, &other, 0, 0, NULL, &size, 2, 0, PAGE_EXECUTE_READ);
    lstrcpyA(own, "payload");
    n[4] = NtReadVirtualMemory(info.hProcess, other, &n[5], 4, NULL);
    lstrcpyA((char *)own + 3, "ment");
    n[6] = NtUnmapViewOfSection(GetCurrentProcess(), own);
    n[7] = CreateRemoteThread(info.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)other, NULL, 0, NULL) != NULL;
    return 1;
}

/* Services, installed and looked at. */
EXPORT y_installs(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    SERVICE_STATUS about;
    SERVICE_DESCRIPTIONA what = {"looks useful"};
    SC_HANDLE all = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SC_HANDLE own = CreateServiceA(all, "own", "Own service", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, 0, "notepad.exe -k", NULL, NULL, NULL, NULL, NULL);
    n[0] = ChangeServiceConfig2A(own, SERVICE_CONFIG_DESCRIPTION, &what);
    n[1] = StartServiceA(own, 0, NULL);
    n[2] = QueryServiceStatus(own, &about);
    n[2] = about.dwCurrentState;
    n[3] = ControlService(own, SERVICE_CONTROL_STOP, &about);
    n[4] = about.dwCurrentState;
    n[5] = DeleteService(own);
    n[6] = CloseServiceHandle(own);
    n[7] = OpenServiceA(all, "own", SERVICE_QUERY_STATUS) != NULL;
    return 1;
}

EXPORT y_changes(unsigned char *out) {
    DWORD *n = (DWORD *)out, size;
    static union {
        QUERY_SERVICE_CONFIGA a;
        QUERY_SERVICE_CONFIGW w;
        BYTE room[1000];
    } about;
    static SERVICE_STATUS_PROCESS status;
    SERVICE_DESCRIPTIONW what = {L"looks useful"};
    SC_HANDLE all = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SC_HANDLE own = CreateServiceW(all, L"own", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, 0, L"notepad.exe", NULL, NULL, NULL, NULL, NULL);
    n[0] = ChangeServiceConfig2W(own, SERVICE_CONFIG_DESCRIPTION, &what);
    n[1] = ChangeServiceConfigA(own, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, "shown");
    n[2] = ChangeServiceConfigW(own, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, L"notepad.exe x", NULL, NULL, NULL, NULL, NULL, NULL);
    n[3] = StartServiceW(own, 0, NULL);
    QueryServiceStatusEx(own, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof status, &size);
    n[4] = status.dwProcessId != 0;
    QueryServiceConfigA(own, &about.a, sizeof about, &size);
    n[5] = about.a.dwStartType + about.a.lpDisplayName[0];
    QueryServiceConfigW(own, &about.w, sizeof about, &size);
    n[6] = about.w.lpBinaryPathName[12];
    return 1;
}

EXPORT y_lists(unsigned char *out) {
    DWORD *n = (DWORD *)out, size = 0, next = 0;
    char text[20];
    WCHAR wide[20];
    SC_HANDLE all = OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    n[0] = EnumServicesStatusExA(all, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, NULL, 0, &size, &n[1], &next, NULL);
    n[2] = EnumServicesStatusExW(all, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE, NULL, 0, &size, &n[1], &next, NULL);
    size = 20;
    n[3] = GetServiceKeyNameA(all, "Security Center", text, &size);
    n[4] = GetServiceKeyNameW(all, L"Security Center", wide, &size);
    n[5] = GetServiceDisplayNameA(all, "vss", text, &size);
    size = 20;
    n[6] = GetServiceDisplayNameW(all, L"vss", wide, &size);
    n[7] = wide[0];
    return 1;
}

static void WINAPI y_narrow(DWORD count, char **texts) {
}

static void WINAPI y_wide(DWORD count, WCHAR **texts) {
}

static void WINAPI y_control(DWORD what) {
}

static DWORD WINAPI y_control_ex(DWORD what, DWORD kind, void *data, void *context) {
    return 0;
}

EXPORT y_is_none(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    SERVICE_TABLE_ENTRYA a[2] = {{"own", y_narrow}};
    SERVICE_TABLE_ENTRYW w[2] = {{L"own", y_wide}};
    SERVICE_STATUS about = {SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING};
    n[0] = StartServiceCtrlDispatcherA(a);
    n[0] += StartServiceCtrlDispatcherW(w);
    n[1] = GetLastError();
    n[2] = RegisterServiceCtrlHandlerA("own", y_control) != NULL;
    n[3] = RegisterServiceCtrlHandlerW(L"own", y_control) != NULL;
    n[4] = RegisterServiceCtrlHandlerExA("own", y_control_ex, NULL) != NULL;
    n[5] = RegisterServiceCtrlHandlerExW(L"own", y_control_ex, NULL) != NULL;
    n[6] = SetServiceStatus(NULL, &about);
    n[7] = GetLastError();
    return 1;
}

/* Programs opened as a click on them does. */
EXPORT y_opens(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static SHELLEXECUTEINFOA a;
    static SHELLEXECUTEINFOW w;
    a.cbSize = sizeof a;
    a.fMask = SEE_MASK_NOCLOSEPROCESS;
    a.lpFile = "notepad.exe";
    a.lpParameters = "given.txt";
    w.cbSize = sizeof w;
    w.lpFile = L"missing.exe";
    n[0] = ShellExecuteExA(&a);
    n[1] = a.hProcess != NULL;
    n[2] = (DWORD)(ULONG_PTR)a.hInstApp > 32;
    n[3] = ShellExecuteExW(&w);
    n[4] = GetLastError();
    n[5] = (DWORD)(ULONG_PTR)w.hInstApp;
    return 1;
}

/* The clipboard: what is there, and something else instead. */
EXPORT z_pastes(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HGLOBAL own = GlobalAlloc(GMEM_MOVEABLE, 8);
    const char *text;
    n[0] = OpenClipboard(NULL);
    text = GlobalLock(GetClipboardData(CF_TEXT));
    n[1] = text == NULL ? 0 : *(DWORD *)text;
    EmptyClipboard();
    lstrcpyA(GlobalLock(own), "other");
    GlobalUnlock(own);
    n[2] = SetClipboardData(CF_TEXT, own) == own;
    n[3] = CloseClipboard();
    return 1;
}

EXPORT z_formats(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    n[0] = OpenClipboard(NULL);
    n[1] = EnumClipboardFormats(0);
    n[1] = n[1] << 8 | EnumClipboardFormats(n[1]);
    n[2] = CountClipboardFormats();
    n[3] = IsClipboardFormatAvailable(CF_TEXT);
    n[4] = GetClipboardOwner() != NULL;
    n[5] = GetClipboardSequenceNumber() != 0;
    n[6] = AddClipboardFormatListener(NULL);
    n[7] = RemoveClipboardFormatListener(NULL);
    return 1;
}

/* What writes keys down, and what presses them. */
static LRESULT CALLBACK z_hook(int code, WPARAM wide, LPARAM about) {
    return CallNextHookEx(NULL, code, wide, about);
}

EXPORT z_listens(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    HHOOK own = SetWindowsHookExA(WH_KEYBOARD_LL, z_hook, NULL, 0);
    HHOOK wide = SetWindowsHookExW(WH_MOUSE, z_hook, NULL, GetCurrentThreadId());
    RAWINPUTDEVICE device = {1, 6, 0, NULL};
    UINT size = 0;
    n[0] = own != NULL && wide != NULL && own != wide;
    n[1] = (DWORD)z_hook(0, 0, 0);
    n[2] = UnhookWindowsHookEx(own);
    n[3] = UnhookWindowsHookEx(own);
    n[4] = GetLastError();
    n[5] = RegisterRawInputDevices(&device, 1, sizeof device);
    n[6] = GetRawInputData(NULL, RID_INPUT, NULL, &size, sizeof(RAWINPUTHEADER));
    return 1;
}

EXPORT z_presses(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static INPUT key[2] = {{INPUT_KEYBOARD}, {INPUT_KEYBOARD}};
    n[0] = SendInput(2, key, sizeof *key);
    n[1] = SendInput(2, key, 3);
    keybd_event('A', 0, 0, 0);
    mouse_event(MOUSEEVENTF_MOVE, 1, 1, 0, 0);
    n[2] = BlockInput(TRUE);
    return 1;
}

EXPORT z_names_keys(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static BYTE keys[256];
    char name[16];
    WCHAR wide[16];
    n[0] = GetKeyboardState(keys);
    n[0] += MapVirtualKeyA('A', MAPVK_VK_TO_VSC);
    n[1] = MapVirtualKeyW(0x1E, MAPVK_VSC_TO_VK);
    n[2] = GetKeyNameTextA(0x1C0000, name, 16);
    n[3] = *(DWORD *)name;
    n[4] = GetKeyNameTextW(0x11C0000, wide, 5);
    n[5] = wide[3];
    n[6] = (WORD)VkKeyScanA('A');
    n[7] = (WORD)VkKeyScanW(L'!');
    return 1;
}

EXPORT z_types(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static BYTE keys[256];
    HKL own = GetKeyboardLayout(0), all[2];
    char name[KL_NAMELENGTH];
    WCHAR wide[KL_NAMELENGTH];
    keys[VK_SHIFT] = 0x80;
    n[0] = ToUnicode('A', 0x1E, keys, (WCHAR *)&n[1], 2, 0);
    n[2] = ToAscii('1', 2, keys, (WORD *)&n[3], 0);
    n[4] = GetKeyboardLayoutList(2, all);
    n[5] = all[0] == own;
    n[6] = GetKeyboardLayoutNameA(name) + name[5];
    n[7] = GetKeyboardLayoutNameW(wide) + wide[5];
    return 1;
}

EXPORT z_types_so(unsigned char *out) {
    DWORD *n = (DWORD *)out;
    static BYTE keys[256];
    HKL own = GetKeyboardLayout(0);
    n[0] = ToUnicodeEx('A', 0x1E, keys, (WCHAR *)&n[1], 2, 0, own);
    n[2] = ToAsciiEx('1', 2, keys, (WORD *)&n[3], 0, own);
    n[4] = MapVirtualKeyExA('A', MAPVK_VK_TO_VSC, own);
    n[5] = MapVirtualKeyExW('A', MAPVK_VK_TO_CHAR, own);
    n[6] = (WORD)VkKeyScanExA('A', own);
    n[7] = (WORD)VkKeyScanExW(L'a', own);
    return 1;
}
