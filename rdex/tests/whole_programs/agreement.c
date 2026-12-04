/* What the registry, the environment, the disk and the PEB say of one machine agrees. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <intrin.h>
#pragma comment(lib, "advapi32.lib")

#define NT "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
#define WINDOWS "SOFTWARE\\Microsoft\\Windows\\CurrentVersion"

static const char *in_registry(const char *key, const char *name) {
    static char text[MAX_PATH];
    DWORD size = sizeof text;
    text[0] = 0;
    RegGetValueA(HKEY_LOCAL_MACHINE, key, name, RRF_RT_REG_SZ, NULL, text, &size);
    return text;
}

static const char *in_environment(const char *name) {
    static char text[MAX_PATH];
    text[0] = 0;
    GetEnvironmentVariableA(name, text, sizeof text);
    return text;
}

static void folder(const char *what, const char *a, const char *b) {
    DWORD attributes = GetFileAttributesA(a);
    int there = attributes != INVALID_FILE_ATTRIBUTES && attributes & FILE_ATTRIBUTE_DIRECTORY;
    printf("%s: the same %d, a folder %d\n", what, _stricmp(a, b) == 0, there);
}

int main(void) {
#ifdef _WIN64
    const char *peb = (const char *)__readgsqword(0x60);
    const DWORD *version = (const DWORD *)(peb + 0x118);
    const WORD *build = (const WORD *)(peb + 0x120);
#else
    const char *peb = (const char *)__readfsdword(0x30);
    const DWORD *version = (const DWORD *)(peb + 0xa4);
    const WORD *build = (const WORD *)(peb + 0xac);
#endif
    char text[MAX_PATH];
    GetWindowsDirectoryA(text, sizeof text);
    folder("Windows, registry", text, in_registry(NT, "SystemRoot"));
    folder("Windows, SystemRoot", text, in_environment("SystemRoot"));
    folder("Windows, windir", text, in_environment("windir"));
    folder("programs", in_environment("ProgramFiles"), in_registry(WINDOWS, "ProgramFilesDir"));
    GetTempPathA(sizeof text, text);
    text[strlen(text) - 1] = 0;
    folder("temporary files", text, in_environment("TMP"));
    printf("version %lu.%lu\n", version[0], version[1]);
    printf("build: the same %d\n", atoi(in_registry(NT, "CurrentBuild")) == *build);
    printf("build: the same %d\n", atoi(in_registry(NT, "CurrentBuildNumber")) == *build);
    return 0;
}
