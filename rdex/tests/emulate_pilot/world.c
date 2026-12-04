/* Calls that only a run with a simulated world answers. */
#include <windows.h>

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
