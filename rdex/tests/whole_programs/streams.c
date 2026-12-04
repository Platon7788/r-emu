/* What a program learns about its standard streams and its start. */
#include <stdio.h>
#include <windows.h>

int main(void) {
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 5, done = 5, error;
    char c[8];
    STARTUPINFOW s;
    GetStartupInfoW(&s);
    printf("%d %lx %d\n", s.cb == sizeof s, s.dwFlags, s.hStdOutput == out);
    printf("%lu %lu\n", GetFileType(in), GetFileType(out));
    BOOL ok = GetConsoleMode(out, &mode);
    error = GetLastError();
    printf("%d %lu %lu\n", ok, error, mode);
    fflush(stdout);
    ok = WriteFile(out, "direct\n", 7, &done, NULL);
    printf("%d %lu %d\n", ok, done, FlushFileBuffers(out));
    ok = ReadFile(in, c, 8, &done, NULL);
    error = GetLastError();
    printf("%d %lu %lu\n", ok, done, error);
    ok = SetStdHandle(STD_OUTPUT_HANDLE, in);
    printf("%d %d\n", ok, GetStdHandle(STD_OUTPUT_HANDLE) == in);
    ok = GetStdHandle(5) == INVALID_HANDLE_VALUE;
    printf("%d %lu\n", ok, GetLastError());
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 8);
    return 0;
}
