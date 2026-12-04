/* Files through the system's own functions: every way to open one, sharing,
   positions, sizes, attributes, names, deleting and renaming. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

#define SHARE (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)

static HANDLE open(const WCHAR *name, DWORD access, DWORD share, DWORD how, DWORD flags) {
    SetLastError(77);
    HANDLE h = CreateFileW(name, access, share, NULL, how, flags, NULL);
    printf(" %s%lu", h == INVALID_HANDLE_VALUE ? "-" : "+", GetLastError());
    return h;
}

static void result(const char *what, BOOL ok) {
    DWORD error = GetLastError();
    printf(" %s=%d/%lu", what, ok, ok ? 0 : error);
    SetLastError(77);
}

static void make(const WCHAR *name, const char *text) {
    HANDLE h = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(h);
}

static void content(const WCHAR *name) {
    char b[64] = {0};
    DWORD n = 0;
    HANDLE h = CreateFileW(name, GENERIC_READ, SHARE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        printf(" <%lu>", GetLastError());
        return;
    }
    ReadFile(h, b, 63, &n, NULL);
    printf(" [%lu:%s]", n, b);
    CloseHandle(h);
}

static void dispositions(void) {
    static const DWORD access[] = {0, GENERIC_READ, GENERIC_WRITE, GENERIC_READ | GENERIC_WRITE,
                                   FILE_APPEND_DATA, DELETE, GENERIC_ALL};
    for (int how = 0; how <= 6; how++)
        for (int a = 0; a < 7; a++) {
            printf("open %d %d:", how, a);
            DeleteFileW(L"none");
            make(L"some", "text");
            HANDLE h = open(L"none", access[a], 0, how, 0);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            h = open(L"some", access[a], 0, how, 0);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            h = open(L"nodir\\x", access[a], 0, how, 0);
            h = open(L"dir", access[a], SHARE, how, 0);
            h = open(L"dir", access[a], SHARE, how, FILE_FLAG_BACKUP_SEMANTICS);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            h = open(L"some\\x", access[a], 0, how, 0);
            content(L"some");
            putchar('\n');
        }
}

static void sharing(void) {
    static const DWORD access[] = {0, GENERIC_READ, GENERIC_WRITE, DELETE};
    for (int a = 0; a < 4; a++)
        for (DWORD s = 0; s < 8; s++) {
            printf("share %d %lu:", a, s);
            HANDLE first = open(L"some", access[a], s, OPEN_EXISTING, 0);
            for (int b = 0; b < 4; b++)
                for (DWORD t = 0; t < 8; t += 1) {
                    HANDLE h = CreateFileW(L"some", access[b], t, NULL, OPEN_EXISTING, 0, NULL);
                    putchar(h == INVALID_HANDLE_VALUE ? GetLastError() == 32 ? '-' : '?' : '+');
                    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
                }
            CloseHandle(first);
            putchar('\n');
        }
}

static void positions(void) {
    char b[32] = {0};
    DWORD n = 9, high = 0;
    LARGE_INTEGER to, at;
    make(L"p", "0123456789");
    HANDLE h = open(L"p", GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING, 0);
    result("read", ReadFile(h, b, 4, &n, NULL));
    printf("%lu%s", n, b);
    to.QuadPart = -2;
    result("seek", SetFilePointerEx(h, to, &at, FILE_CURRENT));
    printf("%lld", at.QuadPart);
    result("seek", SetFilePointerEx(h, to, &at, FILE_BEGIN));
    result("seek", SetFilePointerEx(h, to, &at, FILE_END));
    printf("%lld", at.QuadPart);
    result("seek", SetFilePointerEx(h, to, &at, 3));
    result("write", WriteFile(h, "abcd", 4, &n, NULL));
    printf("%lu", n);
    result("read", ReadFile(h, b, 4, &n, NULL));
    printf("%lu", n);
    printf(" %lu", SetFilePointer(h, 3, NULL, FILE_END));
    result("write", WriteFile(h, "z", 1, &n, NULL));
    printf(" %lu", SetFilePointer(h, -100, NULL, FILE_CURRENT));
    result("", FALSE);
    printf(" %lu %lu", SetFilePointer(h, 5, &high, FILE_BEGIN), high);
    result("end", SetEndOfFile(h));
    printf(" %lu", GetFileSize(h, &high));
    result("size", GetFileSizeEx(h, &at));
    printf("%lld", at.QuadPart);
    result("flush", FlushFileBuffers(h));
    printf(" type %lu", GetFileType(h));
    result("mode", GetConsoleMode(h, &n));
    result("close", CloseHandle(h));
    content(L"p");
    h = open(L"p", FILE_APPEND_DATA, 0, OPEN_EXISTING, 0);
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    result("append", WriteFile(h, "+", 1, &n, NULL));
    result("read", ReadFile(h, b, 1, &n, NULL));
    result("end", SetEndOfFile(h));
    CloseHandle(h);
    h = open(L"p", GENERIC_READ, 0, OPEN_EXISTING, 0);
    result("write", WriteFile(h, "+", 1, &n, NULL));
    result("end", SetEndOfFile(h));
    result("flush", FlushFileBuffers(h));
    HANDLE twin;
    DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &twin, 0, 0, DUPLICATE_SAME_ACCESS);
    ReadFile(h, b, 2, &n, NULL);
    CloseHandle(h);
    result("twin", ReadFile(twin, b, 2, &n, NULL));
    printf("%.2s", b);
    CloseHandle(twin);
    content(L"p");
    putchar('\n');
}

static void names(void) {
    static const WCHAR *const name[] = {L"some", L"SOME", L"./some", L"dir\\..\\some", L"some.", L"some ",
                                        L"dir", L"dir\\", L"dir/.", L"some\\", L"", L"a*b", L"a?b", L"a<b",
                                        L"nodir\\x", L"none", L"nodir\\..\\some", L"..\\..\\..\\..\\..\\..\\..\\..\\..\\..",
                                        L"a|b", L"a\"b", L"a:b:c:d"};
    for (int i = 0; i < sizeof name / sizeof *name; i++) {
        SetLastError(77);
        DWORD a = GetFileAttributesW(name[i]);
        printf("name %ls: %lx %lu", name[i], a == INVALID_FILE_ATTRIBUTES ? a : a & 0x11, a + 1 ? 0 : GetLastError());
        WIN32_FILE_ATTRIBUTE_DATA d;
        SetLastError(77);
        BOOL ok = GetFileAttributesExW(name[i], GetFileExInfoStandard, &d);
        printf(" %d %lu %lu\n", ok, ok ? 0 : GetLastError(), ok && !(a & 16) ? d.nFileSizeLow : 0);
    }
}

static void removing(void) {
    printf("remove:");
    make(L"r", "r");
    result("delete", DeleteFileW(L"r"));
    result("delete", DeleteFileW(L"r"));
    result("delete", DeleteFileW(L"dir"));
    result("delete", DeleteFileW(L"nodir\\x"));
    make(L"r", "r");
    result("readonly", SetFileAttributesW(L"r", FILE_ATTRIBUTE_READONLY));
    result("delete", DeleteFileW(L"r"));
    HANDLE h = open(L"r", GENERIC_WRITE, SHARE, OPEN_EXISTING, 0);
    h = open(L"r", GENERIC_WRITE, SHARE, CREATE_ALWAYS, 0);
    result("normal", SetFileAttributesW(L"r", FILE_ATTRIBUTE_NORMAL));
    h = open(L"r", GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, 0);
    result("delete", DeleteFileW(L"r"));
    CloseHandle(h);
    h = open(L"r", GENERIC_READ, SHARE, OPEN_EXISTING, 0);
    result("delete", DeleteFileW(L"r"));
    content(L"r");
    CloseHandle(h);
    content(L"r");
    h = open(L"t", GENERIC_WRITE, 0, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE);
    CloseHandle(h);
    content(L"t");
    printf("\nfolder:");
    result("make", CreateDirectoryW(L"d", NULL));
    result("make", CreateDirectoryW(L"d", NULL));
    result("make", CreateDirectoryW(L"some", NULL));
    result("make", CreateDirectoryW(L"nodir\\d", NULL));
    make(L"d\\x", "x");
    result("remove", RemoveDirectoryW(L"d"));
    result("remove", RemoveDirectoryW(L"d\\x"));
    result("remove", RemoveDirectoryW(L"nodir"));
    DeleteFileW(L"d\\x");
    result("remove", RemoveDirectoryW(L"d"));
    printf("\nmove:");
    make(L"m", "m");
    make(L"n", "n");
    DeleteFileW(L"none");
    result("over", MoveFileExW(L"m", L"n", 0));
    result("replace", MoveFileExW(L"m", L"n", MOVEFILE_REPLACE_EXISTING));
    content(L"m");
    content(L"n");
    result("none", MoveFileExW(L"none", L"o", 0));
    result("away", MoveFileExW(L"n", L"nodir\\n", 0));
    result("case", MoveFileExW(L"n", L"N", 0));
    result("copy", CopyFileW(L"n", L"o", TRUE));
    result("copy", CopyFileW(L"n", L"o", TRUE));
    result("copy", CopyFileW(L"some", L"o", FALSE));
    result("copy", CopyFileW(L"none", L"o", FALSE));
    content(L"o");
    DeleteFileW(L"n");
    DeleteFileW(L"o");
    putchar('\n');
}

static void find(const WCHAR *pattern) {
    WIN32_FIND_DATAW d;
    SetLastError(77);
    HANDLE h = FindFirstFileW(pattern, &d);
    printf("find %ls:", pattern);
    if (h == INVALID_HANDLE_VALUE) {
        printf(" <%lu>\n", GetLastError());
        return;
    }
    do
        printf(" %ls:%lx:%lu", d.cFileName, d.dwFileAttributes & 0x11, d.nFileSizeLow);
    while (FindNextFileW(h, &d));
    printf(" <%lu>", GetLastError());
    result("close", FindClose(h));
    putchar('\n');
}

// A path, and a part of one, can only be so long.
static void lengths(void) {
    static const WCHAR *before[] = {L"C:\\", L"\\\\?\\C:\\"};
    static const int sizes[] = {255, 256, 259, 260, 300};
    WCHAR name[400];
    int i, j, k;
    for (i = 0; i < 2; i++) {
        for (j = 0; j < 5; j++) {
            wcscpy(name, before[i]);
            for (k = (int)wcslen(name); (int)wcslen(before[i]) + sizes[j] > k; k++)
                name[k] = 'a';
            name[k] = 0;
            SetLastError(0);
            printf("%d %d: ", i, sizes[j]);
            result("long", GetFileAttributesW(name) != INVALID_FILE_ATTRIBUTES);
            name[k - 8] = '\\';
            result("parts", GetFileAttributesW(name) != INVALID_FILE_ATTRIBUTES);
        }
    }
}

/* `FILE_STAT_BASIC_INFORMATION`, which only newer headers have. */
typedef struct {
    LONGLONG id, created, read, written, changed, allocated, size;
    DWORD attributes, reparse, links, type, characteristics, reserved;
    LONGLONG serial, id128[2];
} Basic;

static void by_name(const wchar_t *path, ULONG size) {
    typedef BOOL(WINAPI * Function)(PCWSTR, int, PVOID, ULONG);
    HMODULE dll = GetModuleHandleW(L"kernel32.dll");
    Function function = (Function)GetProcAddress(dll, "GetFileInformationByName");
    Basic info = {0};
    SetLastError(0);
    printf("by name %ls: %d", path, function(path, 3, &info, size));
    printf(" error %lu, size %lld, attributes %lx, reparse %lx, links %lu, type %lu %lx\n",
           GetLastError(), info.size, info.attributes & ~0x2000, info.reparse, info.links, info.type,
           info.characteristics);
    printf("%d %d %d\n", info.id != 0, info.created && info.created <= info.written,
           info.allocated >= info.size);
}

int main(void) {
    CreateDirectoryW(L"dir", NULL);
    dispositions();
    sharing();
    positions();
    names();
    lengths();
    removing();
    make(L"dir\\one.txt", "1");
    make(L"dir\\Two.TXT", "22");
    make(L"dir\\three", "333");
    make(L"dir\\a.b.c", "");
    CreateDirectoryW(L"dir\\sub", NULL);
    by_name(L"dir\\three", sizeof(Basic));
    by_name(L"dir\\sub", sizeof(Basic));
    by_name(L"dir\\none", sizeof(Basic));
    by_name(L"none\\none", sizeof(Basic));
    by_name(L"dir\\three", sizeof(Basic) - 1);
    find(L"dir\\*");
    find(L"dir\\*.*");
    find(L"dir\\*.txt");
    find(L"dir\\t*");
    find(L"dir\\T???e");
    find(L"dir\\*.");
    find(L"dir\\one.txt");
    find(L"dir\\none");
    find(L"dir\\");
    find(L"dir");
    find(L"nodir\\*");
    find(L"dir\\???.*");
    find(L"dir\\*.b*");
    return 0;
}
