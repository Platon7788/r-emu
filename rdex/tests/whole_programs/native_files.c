/* Files and sections asked of ntdll itself. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "ntdll")

typedef struct { USHORT size, room; WCHAR *text; } NAME;
typedef struct { ULONG size; HANDLE root; NAME *name; ULONG flags; void *security, *quality; } OBJECT;
typedef struct { ULONG_PTR status, information; } BLOCK;
#define NT NTSYSAPI LONG NTAPI
NT NtCreateFile(HANDLE *, ACCESS_MASK, OBJECT *, BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
NT NtQueryInformationFile(HANDLE, BLOCK *, void *, ULONG, ULONG);
NT NtSetInformationFile(HANDLE, BLOCK *, void *, ULONG, ULONG);
NT NtQueryAttributesFile(OBJECT *, void *);
NT NtQueryFullAttributesFile(OBJECT *, void *);
NT NtDeleteFile(OBJECT *);
NT NtFlushBuffersFile(HANDLE, BLOCK *);
NT NtReadFile(HANDLE, HANDLE, void *, void *, BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
NT NtWriteFile(HANDLE, HANDLE, void *, void *, BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
NT NtCreateSection(HANDLE *, ACCESS_MASK, OBJECT *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
NT NtOpenSection(HANDLE *, ACCESS_MASK, OBJECT *);
NT NtMapViewOfSection(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
NT NtUnmapViewOfSection(HANDLE, void *);
NT NtClose(HANDLE);
NTSYSAPI BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(const WCHAR *, NAME *, WCHAR **, void *);
NTSYSAPI void NTAPI RtlFreeUnicodeString(NAME *);

static NAME names[8];
static int last;

static OBJECT *object(HANDLE root, WCHAR *text) {
    static OBJECT own;
    own.size = sizeof own;
    own.root = root;
    own.name = &names[last++ & 7];
    own.flags = 0x40;
    if (root || *text == '\\' || !*text) {
        own.name->size = (USHORT)(2 * wcslen(text));
        own.name->room = own.name->size + 2;
        own.name->text = text;
    } else {
        RtlDosPathNameToNtPathName_U(text, own.name, NULL, NULL);
    }
    return &own;
}

/* Ask for a file, and say what came of it. */
static HANDLE make(HANDLE root, WCHAR *text, ACCESS_MASK access, ULONG how, ULONG options) {
    HANDLE file = (HANDLE)5;
    BLOCK block = {77, 77};
    LONG status = NtCreateFile(&file, access | SYNCHRONIZE, object(root, text), &block, NULL, 0x80, 7, how, options, NULL, 0);
    printf("%ls %lu/%lx: %lx", text, how, options, status);
    if (status >= 0) printf(" %lx %d", (long)block.status, (int)block.information);
    puts("");
    return status >= 0 ? file : NULL;
}

/* Bytes as text: one printf for each would take millions of instructions. */
static const char *hex(const BYTE *data, ULONG from, ULONG to) {
    static char text[700];
    char *next = text;
    for (; from < to; from++) {
        *next++ = ' ';
        *next++ = "0123456789abcdef"[data[from] >> 4];
        *next++ = "0123456789abcdef"[data[from] & 15];
    }
    *next = 0;
    return text;
}

static void ask(HANDLE file, ULONG kind, ULONG room) {
    BYTE data[200];
    BLOCK block = {77, 77};
    ULONG i;
    LONG status;
    memset(data, 0xee, sizeof data);
    status = NtQueryInformationFile(file, &block, data, room, kind);
    printf("class %lu/%lu: %lx", kind, room, status);
    if (status >= 0 || status == (LONG)0x80000005) {
        printf(" %d:", (int)block.information);
        /* Not the times and not the room it takes. */
        /* Not whether it is indexed. */
        data[kind == 4 ? 33 : kind == 34 ? 49 : kind == 35 ? 1 : 199] = 0;
        i = kind == 34 ? 40 : kind == 4 ? 32 : kind == 5 ? 8 : 0;
        printf("%s", hex(data, i, (ULONG)block.information));
    }
    puts("");
}

static void set(HANDLE file, ULONG kind, void *data, ULONG size) {
    BLOCK block = {77, 77};
    printf("set %lu/%lu: %lx\n", kind, size, NtSetInformationFile(file, &block, data, size, kind));
}

static void files(void) {
    HANDLE file, folder, other;
    BLOCK block;
    BYTE data[100];
    LARGE_INTEGER place;
    ULONG kind;
    DWORD basic[10] = {0};
    static const ULONG sizes[][2] = {{4, 40}, {5, 24}, {7, 4}, {14, 8}, {34, 56}, {35, 8}};
    make(NULL, L"missing.txt", GENERIC_READ, 1, 0x20);
    make(NULL, L"no\\missing.txt", GENERIC_READ, 1, 0x20);
    file = make(NULL, L"own.txt", GENERIC_READ | GENERIC_WRITE | DELETE, 2, 0x60);
    make(NULL, L"own.txt", GENERIC_READ, 2, 0x60);
    printf("write %lx", NtWriteFile(file, NULL, NULL, NULL, &block, "some words", 10, NULL, NULL));
    printf(" %d\n", (int)block.information);
    for (kind = 0; kind < sizeof sizes / sizeof *sizes; kind++) {
        ask(file, sizes[kind][0], sizes[kind][1]);
        ask(file, sizes[kind][0], sizes[kind][1] + 8);
        ask(file, sizes[kind][0], sizes[kind][1] - 1);
    }
    place.QuadPart = 5;
    set(file, 14, &place, 8);
    set(file, 14, &place, 7);
    printf("read %lx", NtReadFile(file, NULL, NULL, NULL, &block, data, 50, NULL, NULL));
    printf(" %d %.5s\n", (int)block.information, data);
    place.QuadPart = 7;
    set(file, 20, &place, 8);
    ask(file, 5, 24);
    basic[8] = 3;
    set(file, 4, basic, 40);
    ask(file, 4, 40);
    basic[8] = 0x80;
    set(file, 4, basic, 40);
    printf("flush %lx\n", NtFlushBuffersFile(file, &block));
    NtClose(file);
    NtClose(make(NULL, L"own.txt", GENERIC_READ, 1, 0x60));
    NtClose(make(NULL, L"own.txt", GENERIC_READ, 3, 0x60));
    file = make(NULL, L"own.txt", GENERIC_READ | GENERIC_WRITE, 4, 0x60);
    ask(file, 5, 24);
    NtClose(file);
    NtClose(make(NULL, L"own.txt", GENERIC_READ | GENERIC_WRITE, 5, 0x60));
    NtClose(make(NULL, L"own.txt", GENERIC_READ | GENERIC_WRITE, 0, 0x60));
    NtClose(make(NULL, L"new.txt", GENERIC_READ | GENERIC_WRITE, 5, 0x60));
    make(NULL, L"missing.txt", GENERIC_READ | GENERIC_WRITE, 4, 0x60);
    make(NULL, L"own.txt", GENERIC_READ, 1, 0x21);
    folder = make(NULL, L"own folder", FILE_LIST_DIRECTORY, 2, 0x21);
    make(NULL, L"own folder", GENERIC_READ, 1, 0x60);
    ask(folder, 5, 24);
    other = make(folder, L"inside.txt", GENERIC_WRITE | DELETE, 2, 0x1020);
    ask(other, 5, 24);
    NtClose(other);
    make(folder, L"inside.txt", GENERIC_READ, 1, 0x20);
    make(folder, L"\\inside.txt", GENERIC_READ, 1, 0x20);
    memset(data, 0xee, sizeof data);
    printf("attributes %lx", NtQueryAttributesFile(object(NULL, L"own.txt"), data));
    printf(" %lx", *(ULONG *)(data + 32) & ~0x2000);
    printf(" %lx", NtQueryAttributesFile(object(NULL, L"missing.txt"), data));
    printf(" %lx", NtQueryFullAttributesFile(object(NULL, L"own folder"), data));
    printf(" %lx %lx\n", *(ULONG *)(data + 40), *(ULONG *)(data + 48) & ~0x2000);
    printf("delete %lx", NtDeleteFile(object(NULL, L"own.txt")));
    printf(" %lx\n", NtDeleteFile(object(NULL, L"own.txt")));
    file = make(NULL, L"new.txt", DELETE, 1, 0x20);
    data[0] = 1;
    set(file, 13, data, 1);
    NtClose(file);
    make(NULL, L"new.txt", GENERIC_READ, 1, 0x20);
}

static void view(HANDLE section, SIZE_T size, LONGLONG offset, ULONG protect) {
    MEMORY_BASIC_INFORMATION info;
    LARGE_INTEGER from;
    void *at = NULL;
    LONG status;
    from.QuadPart = offset;
    status = NtMapViewOfSection(section, GetCurrentProcess(), &at, 0, 0, &from, &size, 2, 0, protect);
    printf("view %lx", status);
    if (status >= 0) {
        VirtualQuery(at, &info, sizeof info);
        printf(" %lx %lx %lx %.5s", (ULONG)size, info.Protect, info.Type, (char *)at);
        printf(" %lx", NtUnmapViewOfSection(GetCurrentProcess(), at));
        printf(" %lx", NtUnmapViewOfSection(GetCurrentProcess(), at));
    }
    puts("");
}

static void sections(void) {
    HANDLE section = NULL, other, file = make(NULL, L"data.txt", GENERIC_READ | GENERIC_WRITE, 2, 0x60);
    BLOCK block;
    LARGE_INTEGER size;
    SIZE_T shown = 0;
    void *at = NULL;
    NtWriteFile(file, NULL, NULL, NULL, &block, "some words", 10, NULL, NULL);
    size.QuadPart = 0x2345;
    printf("section %lx\n", NtCreateSection(&section, SECTION_ALL_ACCESS, NULL, &size, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL));
    printf("map %lx", NtMapViewOfSection(section, GetCurrentProcess(), &at, 0, 0, NULL, &shown, 2, 0, PAGE_READWRITE));
    printf(" %lx\n", (ULONG)shown);
    strcpy(at, "hello");
    printf("unmap %lx\n", NtUnmapViewOfSection(GetCurrentProcess(), (char *)at + 5));
    view(section, 0, 0, PAGE_READONLY);
    view(section, 0x1000, 0, PAGE_EXECUTE_READ);
    view(section, 0, 0x10000, PAGE_READONLY);
    view(section, 0x10000, 0, PAGE_READONLY);
    view(section, 0, 0x100, PAGE_READONLY);
    view(section, 0, 0, 0x55);
    NtClose(section);
    size.QuadPart = 0;
    printf("empty %lx\n", NtCreateSection(&section, SECTION_ALL_ACCESS, NULL, &size, PAGE_READWRITE, SEC_COMMIT, NULL));
    printf("no size %lx\n", NtCreateSection(&section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, NULL));
    printf("no kind %lx\n", NtCreateSection(&section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, 0, file));
    printf("file %lx\n", NtCreateSection(&section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_COMMIT, file));
    view(section, 0, 0, PAGE_READONLY);
    view(section, 0, 0, PAGE_WRITECOPY);
    view(section, 0, 0, PAGE_READWRITE);
    NtClose(section);
    printf("image %lx\n", NtCreateSection(&section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE, file));
    NtClose(file);
    size.QuadPart = 0x1000;
    section = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, "own section");
    other = OpenFileMappingA(FILE_MAP_READ, FALSE, "own section");
    view(other, 0, 0, PAGE_READONLY);
    DeleteFileA("data.txt");
}

int main(void) {
    files();
    sections();
    return 0;
}
