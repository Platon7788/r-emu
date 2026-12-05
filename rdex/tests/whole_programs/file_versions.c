/* What a program reads of the version in its own file. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "version")

static void value(void *block, const char *name) {
    void *found = NULL;
    UINT size = 77;
    SetLastError(77);
    printf("[%s] %d", name, VerQueryValueA(block, name, &found, &size));
    printf(" %u", size);
    if (found && size > 1 && size < 40) printf(" %.*s", (int)size, (char *)found);
    printf(" %lu\n", GetLastError());
}

int main(void) {
    char path[MAX_PATH], *block;
    WCHAR wide[MAX_PATH], *wide_block;
    void *found;
    DWORD handle = 77, size, i, *pair;
    UINT length;
    VS_FIXEDFILEINFO *fixed;
    GetModuleFileNameA(NULL, path, MAX_PATH);
    GetModuleFileNameW(NULL, wide, MAX_PATH);
    size = GetFileVersionInfoSizeA(path, &handle);
    printf("size %lu %lu", size, handle);
    printf(" %lu\n", GetFileVersionInfoSizeW(wide, &handle));
    block = calloc(1, size + 16);
    wide_block = calloc(1, size + 16);
    printf("read %d", GetFileVersionInfoA(path, 0, size, block));
    printf(" %d\n", GetFileVersionInfoW(wide, 0, size, wide_block));
    for (i = 0; i < size; i++) if (block[i] != ((char *)wide_block)[i]) break;
    printf("same %d\n", i == size);
    printf("fixed %d", VerQueryValueA(block, "\\", (void **)&fixed, &length));
    printf(" %u %lx %lx %lx\n", length, fixed->dwSignature, fixed->dwFileVersionMS, fixed->dwFileVersionLS);
    printf("pair %d", VerQueryValueA(block, "\\VarFileInfo\\Translation", (void **)&pair, &length));
    printf(" %u %lx\n", length, *pair);
    value(block, "\\StringFileInfo\\040904b0\\FileDescription");
    value(block, "\\StringFileInfo\\040904B0\\filedescription");
    value(block, "\\StringFileInfo\\040904b0\\CompanyName");
    value(block, "StringFileInfo\\040904b0\\CompanyName");
    value(block, "\\StringFileInfo\\\\040904b0\\CompanyName\\");
    value(block, "\\StringFileInfo\\040904b0\\Empty");
    value(block, "\\StringFileInfo\\040904b0\\None");
    value(block, "\\StringFileInfo\\040904e4\\CompanyName");
    value(block, "\\None");
    printf("wide %d", VerQueryValueW(wide_block, L"\\StringFileInfo\\040904b0\\CompanyName", &found, &length));
    printf(" %u %ls", length, (WCHAR *)found);
    printf(" %d", VerQueryValueW(wide_block, L"\\StringFileInfo\\040904b0\\Empty", &found, &length));
    printf(" %u\n", length);
    SetLastError(77);
    printf("missing %lu", GetFileVersionInfoSizeA("C:\\no such file.exe", &handle));
    printf(" %lu", GetLastError());
    printf(" %d", GetFileVersionInfoA("C:\\no such file.exe", 0, size, block));
    printf(" %lu\n", GetLastError());
    return 0;
}
