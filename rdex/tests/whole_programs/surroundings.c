// Environment variables, temporary names, drives and dates: what is the same on
// every Windows.
#include <stdio.h>
#include <windows.h>

static void said(const char *what, DWORD answer) {
    printf("%s %lu %lu\n", what, answer, GetLastError());
    SetLastError(0);
}

static void show(const wchar_t *text, DWORD room) {
    wchar_t wide[64] = L"#########";
    char narrow[64] = "#########", ansi[64];
    DWORD n;
    sprintf(ansi, "%ls", text);
    n = ExpandEnvironmentStringsW(text, wide, room);
    if (n > room)
        wide[0] = 0;
    printf("%lu [%ls] ", n, wide);
    n = ExpandEnvironmentStringsA(ansi, narrow, room);
    if (n > room)
        narrow[0] = 0;
    printf("%lu [%s] ", n, narrow);
    said("expand", 0);
}

static void date(unsigned long long time) {
    SYSTEMTIME s = {0};
    FILETIME back = {0};
    BOOL ok = FileTimeToSystemTime((FILETIME *)&time, &s);
    printf("%llx %d %d-%d-%d (%d) %d:%d:%d.%d ", time, ok, s.wYear, s.wMonth, s.wDay, s.wDayOfWeek,
           s.wHour, s.wMinute, s.wSecond, s.wMilliseconds);
    s.wDayOfWeek = 9;
    ok = SystemTimeToFileTime(&s, &back);
    printf("%d %d %08lx%08lx\n", ok, (int)CompareFileTime(&back, (FILETIME *)&time),
           back.dwHighDateTime, back.dwLowDateTime);
}

static void wrong(WORD year, WORD month, WORD day, WORD hour, WORD minute, WORD second, WORD ms) {
    SYSTEMTIME s = {year, month, 0, day, hour, minute, second, ms};
    FILETIME out = {1, 2};
    BOOL ok = SystemTimeToFileTime(&s, &out);
    printf("%d %08lx%08lx ", ok, out.dwHighDateTime, out.dwLowDateTime);
    said("date", 0);
}

static BOOL WINAPI interrupted(DWORD kind) {
    return kind == 0;
}

int main(void) {
    wchar_t name[MAX_PATH], folder[MAX_PATH], buffer[32];
    unsigned long long time;
    DWORD n;
    int i;

    SetLastError(0);
    said("set", SetEnvironmentVariableW(L"Rdex", L"one"));
    said("get", GetEnvironmentVariableW(L"RDEX", buffer, 32));
    said("set", SetEnvironmentVariableA("rDEX", "two words"));
    said("get", GetEnvironmentVariableW(L"Rdex", buffer, 32));
    printf("%ls\n", buffer);
    said("empty", SetEnvironmentVariableW(L"Rdex2", L""));
    said("get", GetEnvironmentVariableW(L"Rdex2", buffer, 32));
    said("no name", SetEnvironmentVariableW(L"", L"x"));
    said("equals", SetEnvironmentVariableW(L"a=b", L"x"));
    said("hidden", SetEnvironmentVariableW(L"=Q:", L"Q:\\x"));
    said("get", GetEnvironmentVariableW(L"=q:", buffer, 32));
    show(L"a %rdex% b", 64);
    show(L"%none% %rdex%%", 64);
    show(L"%%rdex%", 64);
    show(L"%rdex% %", 64);
    show(L"plain", 6);
    show(L"plain", 5);
    said("delete", SetEnvironmentVariableW(L"RDEX", NULL));
    said("delete", SetEnvironmentVariableW(L"RDEX", NULL));
    said("get", GetEnvironmentVariableW(L"RDEX", buffer, 32));

    GetCurrentDirectoryW(MAX_PATH, folder);
    n = GetTempFileNameW(folder, L"abcdef", 0x1234F, name);
    printf("%ls\n", wcsrchr(name, 92) + 1);
    said("temp", n);
    n = GetTempFileNameW(L".", L"", 0, name);
    printf("%d %d %ls\n", n != 0, GetFileAttributesW(name) != -1, name + wcslen(name) - 4);
    said("made", DeleteFileW(name));
    said("nowhere", GetTempFileNameW(L"none", L"a", 0, name));
    said("nowhere", GetTempFileNameW(L"none", L"a", 5, name));

    said("type", GetDriveTypeW(L"C:\\"));
    said("type", GetDriveTypeW(L"C:"));
    said("type", GetDriveTypeA("c:/"));
    said("type", GetDriveTypeW(L"C:\\none"));
    said("type", GetDriveTypeW(L"C:\\Windows"));
    said("type", GetDriveTypeW(L"1:\\"));
    said("drives", GetLogicalDrives() & 4);

    for (i = 0; i < 64; i++)
        date(1ull << i);
    for (time = 0, i = 0; i < 60; i++, time += 0x1234567890ABCDEull)
        date(time);
    // Around the ends of leap years and centuries.
    for (i = 0; i < 12; i++)
        date(94354848000000000ull + i * 432000000000ull);
    for (i = 0; i < 12; i++)
        date(125963424000000000ull + i * 432000000000ull);
    wrong(1600, 1, 1, 0, 0, 0, 0);
    wrong(1601, 1, 1, 0, 0, 0, 0);
    wrong(2100, 2, 29, 0, 0, 0, 0);
    wrong(2000, 2, 29, 23, 59, 59, 999);
    wrong(2001, 0, 1, 0, 0, 0, 0);
    wrong(2001, 13, 1, 0, 0, 0, 0);
    wrong(2001, 4, 0, 0, 0, 0, 0);
    wrong(2001, 4, 31, 0, 0, 0, 0);
    wrong(2001, 4, 30, 24, 0, 0, 0);
    wrong(2001, 4, 30, 0, 60, 0, 0);
    wrong(2001, 4, 30, 0, 0, 60, 0);
    wrong(2001, 4, 30, 0, 0, 0, 1000);
    wrong(30827, 12, 31, 0, 0, 0, 0);
    wrong(30828, 1, 1, 0, 0, 0, 0);
    SetLastError(0);
    printf("%d ", SetConsoleCtrlHandler(interrupted, FALSE));
    printf("%lu\n", GetLastError());
    printf("%d ", SetConsoleCtrlHandler(interrupted, TRUE));
    printf("%d ", SetConsoleCtrlHandler(NULL, TRUE));
    printf("%d\n", SetConsoleCtrlHandler(interrupted, FALSE));
    return 0;
}
