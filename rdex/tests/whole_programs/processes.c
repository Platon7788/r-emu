/* Programs that a program starts. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tlhelp32.h>

static PROCESS_INFORMATION start(const wchar_t *program, const wchar_t *line, DWORD flags, const wchar_t *folder) {
    STARTUPINFOW startup = {sizeof startup};
    PROCESS_INFORMATION info = {0};
    wchar_t own[400];
    BOOL result;
    if (line) wcscpy(own, line);
    SetLastError(0);
    result = CreateProcessW(program, line ? own : NULL, NULL, NULL, FALSE, flags, NULL, folder, &startup, &info);
    printf("[%ls] [%ls]: %d, error %lu", program ? program : L"-", line ? line : L"-", result, GetLastError());
    if (result)
        printf(", ids %d %d", info.dwProcessId == GetProcessId(info.hProcess),
               info.dwThreadId == GetThreadId(info.hThread));
    printf("\n");
    return info;
}

static void finish(PROCESS_INFORMATION info) {
    DWORD waited, code = 99;
    if (!info.hProcess) return;
    waited = WaitForSingleObject(info.hProcess, INFINITE);
    WaitForSingleObject(info.hThread, INFINITE);
    GetExitCodeProcess(info.hProcess, &code);
    printf("  waited %lu, code %lu", waited, code);
    GetExitCodeThread(info.hThread, &code);
    printf(" %lu\n", code);
    CloseHandle(info.hThread);
    CloseHandle(info.hProcess);
}

static void file(const char *path, const char *text) {
    DWORD written;
    HANDLE file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(file, text, (DWORD)strlen(text), &written, NULL);
    CloseHandle(file);
}

int main(void) {
    static const wchar_t *const lines[] = {
        L"cmd.exe /c exit 0", L"cmd /c exit 0", L"CMD.EXE", L"none.exe", L"none", L"notes.txt", L"notes.txt a",
        L"program x", L"folder", L"folder\\none.exe", L"none\\none.exe", L"\"cmd.exe\" /c exit 0",
        L"\"C:\\Windows\\System32\\cmd.exe\"/c exit 0", L"C:\\Windows\\System32\\cmd.exe /c exit 0",
        L"\"notes.txt\"", L"two words.txt", L"\"two words.txt\" more", L" cmd.exe /c exit 0", L"empty.exe",
        L"bare", L"notepad.exe.none", L""};
    PROCESSENTRY32W entry = {sizeof entry};
    PROCESS_INFORMATION info;
    DWORD code, i, found = 0, parent = 0;
    HANDLE list, process;
    CreateDirectoryA("folder", NULL);
    file("notes.txt", "some text that is no program");
    file("two words.txt", "some text that is no program");
    file("program", "some text that is no program");
    file("empty.exe", "");
    file("bare", "x");

    for (i = 0; i < sizeof lines / sizeof *lines; i++) {
        if (!wcscmp(lines[i], L"CMD.EXE")) continue;
        finish(start(NULL, lines[i], CREATE_NO_WINDOW, NULL));
    }
    finish(start(L"C:\\Windows\\System32\\cmd.exe", L"cmd /c exit 0", 0, NULL));
    finish(start(L"C:\\Windows\\System32\\cmd", L"cmd /c exit 0", 0, NULL));
    finish(start(L"cmd.exe", L"cmd /c exit 0", 0, NULL));
    finish(start(L"notes.txt", NULL, 0, NULL));
    finish(start(L"folder", NULL, 0, NULL));
    finish(start(L"none.exe", NULL, 0, NULL));
    finish(start(NULL, L"cmd /c exit 0", 0, L"folder"));
    finish(start(NULL, L"cmd /c exit 0", 0, L"none"));
    finish(start(NULL, L"cmd /c exit 0", 0, L"notes.txt"));

    info = start(NULL, L"cmd /c exit 0", CREATE_SUSPENDED, NULL);
    printf("suspended: %lu", WaitForSingleObject(info.hProcess, 50));
    GetExitCodeProcess(info.hProcess, &code);
    printf(" %lu", code);
    process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, info.dwProcessId);
    printf(", opened %d", process != NULL);
    printf(" %d\n", GetProcessId(process) == info.dwProcessId);
    printf("resumed %lu\n", ResumeThread(info.hThread));
    finish(info);
    info = start(NULL, L"cmd /c exit 0", CREATE_SUSPENDED, NULL);
    printf("end %d\n", TerminateProcess(info.hProcess, 7));
    WaitForSingleObject(info.hProcess, INFINITE);
    printf("again %d", TerminateProcess(info.hProcess, 8));
    printf(" %lu\n", GetLastError());
    finish(info);

    SetLastError(0);
    printf("open %d", OpenProcess(PROCESS_TERMINATE, FALSE, 3) == NULL);
    printf(" %lu", GetLastError());
    printf(" %d", OpenProcess(PROCESS_TERMINATE, FALSE, 0) == NULL);
    printf(" %lu", GetLastError());
    process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    GetExitCodeProcess(process, &code);
    printf(" %lu %d\n", code, GetProcessId(process) == GetCurrentProcessId());

    list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (Process32FirstW(list, &entry)) {
        printf("%lu %ls\n", entry.th32ProcessID, entry.szExeFile);
        do {
            if (entry.th32ProcessID == GetCurrentProcessId()) parent = entry.th32ParentProcessID;
            if (!_wcsicmp(entry.szExeFile, L"explorer.exe") || !_wcsicmp(entry.szExeFile, L"lsass.exe")) found |= 1;
        } while (Process32NextW(list, &entry));
        printf("%lu, parent %d, %lu\n", found, parent != 0, GetLastError());
    }
    CloseHandle(list);

    printf("%d", WinExec("cmd /c exit 0", SW_HIDE) > 31);
    printf(" %u", WinExec("none", SW_HIDE));
    printf(" %u\n", WinExec("notes.txt", SW_HIDE));
    fflush(stdout);
    printf("system %d", system("exit 0"));
    printf(" %d\n", system(NULL) != 0);
    return 0;
}
