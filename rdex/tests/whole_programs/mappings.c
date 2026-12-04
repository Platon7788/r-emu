/* Files in memory, and memory with a name. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static HANDLE open(const char *path, DWORD access) {
    return CreateFileA(path, access, 7, NULL, OPEN_ALWAYS, 0, NULL);
}

static HANDLE map(const char *what, HANDLE file, DWORD protect, DWORD size, const char *name) {
    HANDLE mapping;
    SetLastError(99);
    mapping = CreateFileMappingA(file, NULL, protect, 0, size, name);
    printf("%s, protect %lx, size %lu: %d, error %lu\n", what, protect, size, mapping != NULL, GetLastError());
    return mapping;
}

static char *view(HANDLE mapping, DWORD access, DWORD offset, SIZE_T size) {
    MEMORY_BASIC_INFORMATION info = {0};
    char *at;
    SetLastError(0);
    at = MapViewOfFile(mapping, access, 0, offset, size);
    printf("  view %lx, %lu + %lu: %d, error %lu", access, offset, (DWORD)size, at != NULL, GetLastError());
    if (at) {
        VirtualQuery(at, &info, sizeof info);
        printf(", %lu bytes, protect %lx of %lx, type %lx, base %d, aligned %d", (DWORD)info.RegionSize,
               info.Protect, info.AllocationProtect, info.Type, info.AllocationBase == at,
               ((ULONG_PTR)at & 0xffff) == 0);
    }
    printf("\n");
    return at;
}

static void unmap(const char *what, void *at) {
    BOOL result;
    SetLastError(0);
    result = UnmapViewOfFile(at);
    printf("  unmap %s: %d, error %lu\n", what, result, GetLastError());
}

static void content(const char *path) {
    char data[32] = "";
    DWORD count = 0, size;
    HANDLE file = open(path, GENERIC_READ);
    size = GetFileSize(file, NULL);
    ReadFile(file, data, 10, &count, NULL);
    printf("  %s: %lu bytes, %.*s\n", path, size, (int)count, data);
    CloseHandle(file);
}

int main(void) {
    static const DWORD protects[] = {0, 1, 2, 4, 8, 0x20, 0x40, 0x80, 6, 0x08000004};
    static const DWORD accesses[] = {0, 1, 2, 4, 6, 7, 0xf001f, 0x24};
    HANDLE file, empty, reader, mapping, other;
    DWORD written, old;
    char *at;
    unsigned i, j;

    file = open("a", GENERIC_READ | GENERIC_WRITE);
    reader = open("a", GENERIC_READ);
    empty = open("empty", GENERIC_READ | GENERIC_WRITE);
    WriteFile(file, "some text", 9, &written, NULL);

    map("empty", empty, PAGE_READONLY, 0, NULL);
    map("no file", (HANDLE)12346, PAGE_READONLY, 0, NULL);
    map("no size", INVALID_HANDLE_VALUE, PAGE_READWRITE, 0, NULL);
    map("too long", reader, PAGE_READONLY, 100, NULL);
    map("cannot write", reader, PAGE_READWRITE, 0, NULL);
    for (i = 0; i < 10; i++) {
        mapping = map("file", file, protects[i], 0, NULL);
        for (j = 0; mapping && j < 8; j++) {
            at = view(mapping, accesses[j], 0, 0);
            if (at) UnmapViewOfFile(at);
        }
        if (mapping) CloseHandle(mapping);
    }
    mapping = map("memory", INVALID_HANDLE_VALUE, PAGE_EXECUTE_READWRITE, 70000, NULL);
    at = view(mapping, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0);
    if (at) {
        at[0] = (char)0xc3;
        ((void (*)(void))at)();
        unmap("inside", at + 5000);
    }
    at = view(mapping, FILE_MAP_READ, 65536, 0);
    if (at) {
        printf("  %d\n", at[0]);
        unmap("it", at);
        unmap("it again", at);
    }
    view(mapping, FILE_MAP_READ, 4096, 0);
    view(mapping, FILE_MAP_READ, 65536, 4465);
    view(mapping, FILE_MAP_READ, 0x20000, 0);
    view(mapping, FILE_MAP_READ, 0, 80000);
    at = view(mapping, FILE_MAP_READ, 0, 1);
    if (at) {
        printf("  first %d\n", at[0] == (char)0xc3);
        SetLastError(0);
        printf("  free %d", VirtualFree(at, 0, MEM_RELEASE));
        printf(", error %lu\n", GetLastError());
        unmap("it", at);
    }
    CloseHandle(mapping);

    /* A write is seen in the file at once, and after everything was closed. */
    mapping = map("shared", file, PAGE_READWRITE, 0, NULL);
    at = view(mapping, FILE_MAP_WRITE, 0, 0);
    CloseHandle(mapping);
    memcpy(at, "SOME", 4);
    at[20] = 'x';
    content("a");
    printf("  flush %d", FlushViewOfFile(at, 0));
    printf(" %d\n", FlushViewOfFile(at + 1, 2));
    SetFilePointer(file, 5, NULL, FILE_BEGIN);
    SetLastError(0);
    printf("  cut %d", SetEndOfFile(file));
    printf(", error %lu\n", GetLastError());
    at[5] = 'T';
    unmap("it", at);
    content("a");

    mapping = map("copied", file, PAGE_READONLY, 0, NULL);
    at = view(mapping, FILE_MAP_COPY, 0, 0);
    if (at) {
        at[0] = 'q';
        printf("  %.9s\n", at);
        unmap("it", at);
    }
    content("a");
    CloseHandle(mapping);

    mapping = map("grown", file, PAGE_READWRITE, 20, NULL);
    content("a");
    at = view(mapping, FILE_MAP_WRITE, 0, 10);
    if (at) {
        at[19] = 'z';
        printf("  protect %d", VirtualProtect(at, 1, PAGE_READONLY, &old));
        printf(" %lx\n", old);
        unmap("it", at);
    }
    content("a");
    CloseHandle(mapping);

    mapping = map("named", INVALID_HANDLE_VALUE, PAGE_READWRITE, 5000, "Local\\remu64 mapping");
    other = map("named again", INVALID_HANDLE_VALUE, PAGE_READWRITE, 100, "Local\\remu64 mapping");
    at = view(other, FILE_MAP_WRITE, 0, 0);
    if (at) {
        strcpy(at, "kept");
        unmap("it", at);
    }
    CloseHandle(other);
    other = OpenFileMappingA(FILE_MAP_READ, FALSE, "Local\\remu64 mapping");
    at = view(other, FILE_MAP_READ, 0, 0);
    if (at) {
        printf("  %s\n", at);
        unmap("it", at);
    }
    CloseHandle(other);
    CloseHandle(mapping);
    SetLastError(0);
    other = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\remu64 mapping");
    printf("gone %d, error %lu\n", other == NULL, GetLastError());
    at = view(NULL, FILE_MAP_READ, 0, 0);
    at = view(file, FILE_MAP_READ, 0, 0);

    /* It ends with a file still in memory. */
    mapping = map("left", empty, PAGE_READWRITE, 10, NULL);
    at = view(mapping, FILE_MAP_WRITE, 0, 0);
    if (at) strcpy(at, "left");
    return 0;
}
