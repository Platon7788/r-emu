/* The registry asked of ntdll itself. On Windows the keys are in a file of the test's own. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "advapi32")
#pragma comment(lib, "ntdll")

typedef struct { USHORT size, room; WCHAR *text; } NAME;
typedef struct { ULONG size; HANDLE root; NAME *name; ULONG flags; void *security, *quality; } OBJECT;
#define NT NTSYSAPI LONG NTAPI
NT NtOpenKey(HANDLE *, ACCESS_MASK, OBJECT *);
NT NtOpenKeyEx(HANDLE *, ACCESS_MASK, OBJECT *, ULONG);
NT NtCreateKey(HANDLE *, ACCESS_MASK, OBJECT *, ULONG, NAME *, ULONG, ULONG *);
NT NtQueryValueKey(HANDLE, NAME *, ULONG, void *, ULONG, ULONG *);
NT NtSetValueKey(HANDLE, NAME *, ULONG, ULONG, void *, ULONG);
NT NtDeleteValueKey(HANDLE, NAME *);
NT NtDeleteKey(HANDLE);
NT NtEnumerateKey(HANDLE, ULONG, ULONG, void *, ULONG, ULONG *);
NT NtEnumerateValueKey(HANDLE, ULONG, ULONG, void *, ULONG, ULONG *);
NT NtQueryKey(HANDLE, ULONG, void *, ULONG, ULONG *);
NT NtFlushKey(HANDLE);
NT NtClose(HANDLE);

static NAME names[8];
static int last;

static NAME *name(WCHAR *text) {
    NAME *own = &names[last++ & 7];
    own->size = (USHORT)(2 * wcslen(text));
    own->room = own->size + 2;
    own->text = text;
    return own;
}

static OBJECT *object(HANDLE root, WCHAR *text) {
    static OBJECT own;
    own.size = sizeof own;
    own.root = root;
    own.name = name(text);
    own.flags = 0x40;
    return &own;
}

static HKEY root(void) {
    WCHAR hive[MAX_PATH];
    HKEY key = NULL;
    if (GetEnvironmentVariableW(L"RDEX_HIVE", hive, MAX_PATH)) {
        typedef LSTATUS(WINAPI * Load)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);
        ((Load)GetProcAddress(LoadLibraryW(L"advapi32.dll"), "RegLoadAppKeyW"))(hive, &key, KEY_ALL_ACCESS, 0, 0);
    } else {
        RegCreateKeyExW(HKEY_CURRENT_USER, L"Test", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL);
    }
    return key;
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

static void show(const char *what, LONG status, ULONG needed, const BYTE *data, ULONG from, ULONG to) {
    int told = status == 0 || status == (LONG)0x80000005;
    printf("%s %lx %lu:%s\n", what, status, needed, told ? hex(data, from, to) : "");
}

static void value(HANDLE key, WCHAR *text, ULONG kind, ULONG room) {
    BYTE data[200];
    ULONG needed = 77;
    LONG status;
    memset(data, 0xee, sizeof data);
    status = NtQueryValueKey(key, name(text), kind, data, room, &needed);
    printf("%ls %lu/%lu ", text, kind, room);
    show("is", status, needed, data, 0, needed < room + 2 ? needed : room + 2);
}

static void subkey(HANDLE key, ULONG index, ULONG kind, ULONG room) {
    BYTE data[200];
    ULONG needed = 77;
    LONG status;
    memset(data, 0xee, sizeof data);
    status = NtEnumerateKey(key, index, kind, data, room, &needed);
    printf("key %lu %lu/%lu ", index, kind, room);
    /* Not the time of the last change. */
    show("is", status, needed, data, 8, needed < room + 2 ? needed : room + 2);
}

static void nth(HANDLE key, ULONG index, ULONG kind, ULONG room) {
    BYTE data[200];
    ULONG needed = 77;
    LONG status;
    memset(data, 0xee, sizeof data);
    status = NtEnumerateValueKey(key, index, kind, data, room, &needed);
    printf("value %lu %lu/%lu ", index, kind, room);
    show("is", status, needed, data, 0, needed < room + 2 ? needed : room + 2);
}

/* A handle that was closed. */
static HANDLE gone(void) {
    HANDLE own = CreateEventA(NULL, FALSE, FALSE, NULL);
    CloseHandle(own);
    return own;
}

int main(void) {
    HANDLE own = root(), key = (HANDLE)5, other = (HANDLE)5;
    ULONG how = 9, kind, room;
    BYTE data[200];
    WCHAR *text = L"words", *none = L"";
    LONG status = NtOpenKey(&key, KEY_ALL_ACCESS, object(own, L"native"));
    printf("open %lx %d\n", status, key == NULL);
    status = NtCreateKey(&key, KEY_ALL_ACCESS, object(own, L"native"), 0, NULL, 0, &how);
    printf("create %lx %lu\n", status, how);
    status = NtCreateKey(&other, KEY_READ, object(own, L"Native"), 0, NULL, 0, &how);
    printf("again %lx %lu\n", status, how);
    printf("deep %lx\n", NtCreateKey(&key, KEY_ALL_ACCESS, object(own, L"a\\b\\c"), 0, NULL, 0, &how));
    printf("kept %d\n", key == NULL);
    printf("slash %lx\n", NtOpenKey(&key, KEY_ALL_ACCESS, object(own, L"\\native")));
    printf("slash after %lx\n", NtOpenKey(&key, KEY_ALL_ACCESS, object(own, L"native\\")));
    printf("bad root %lx\n", NtOpenKey(&key, KEY_ALL_ACCESS, object(gone(), L"native")));
    printf("relative %lx\n", NtOpenKey(&key, KEY_READ, object(NULL, L"native")));
    printf("machine %lx\n", NtOpenKey(&key, KEY_READ, object(NULL, L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")));
    value(key, L"SystemRoot", 2, 100);
    NtClose(key);
    printf("machine, small %lx\n", NtOpenKeyEx(&key, KEY_READ, object(NULL, L"\\REGISTRY\\MACHINE\\software"), 0));
    NtClose(key);
    printf("machine, missing %lx\n", NtOpenKey(&key, KEY_READ, object(NULL, L"\\Registry\\Machine\\missing\\deeper")));
    NtOpenKey(&key, KEY_ALL_ACCESS, object(own, L"native"));
    printf("set %lx", NtSetValueKey(key, name(L"text"), 0, REG_SZ, text, 12));
    printf(" %lx", NtSetValueKey(key, name(L"half"), 0, REG_SZ, text, 10));
    printf(" %lx", NtSetValueKey(key, name(L"number"), 0, REG_DWORD, &how, 4));
    printf(" %lx", NtSetValueKey(key, name(none), 0, REG_BINARY, text, 3));
    printf(" %lx", NtSetValueKey(key, name(L"empty"), 0, REG_BINARY, NULL, 0));
    printf(" %lx\n", NtSetValueKey(other, name(L"refused"), 0, REG_DWORD, &how, 4));
    for (kind = 0; kind < 6; kind++) for (room = 0; room < 60; room += 2 + room / 4 * 2) value(key, L"text", kind, room);
    value(key, L"half", 2, 100);
    value(key, L"NUMBER", 2, 100);
    value(key, L"number", 1, 100);
    value(key, none, 1, 100);
    value(key, L"empty", 1, 100);
    value(key, L"missing", 2, 100);
    value(key, L"missing", 2, 0);
    for (kind = 0; kind < 3; kind++) for (room = 0; room < 80; room += 10) nth(key, 1, kind, room);
    nth(key, 4, 1, 100);
    nth(key, 5, 1, 100);
    for (kind = 0; kind < 4; kind++) for (room = 6; room < 80; room += 14) subkey(own, 0, kind, room);
    subkey(own, 1, 0, 100);
    subkey(own, 70, 0, 100);
    for (kind = 0; kind < 4; kind++) if (kind != 3) for (room = 0; room < 80; room += 10) {
        memset(data, 0xee, sizeof data);
        status = NtQueryKey(key, kind, data, room, &how);
        printf("about %lu/%lu ", kind, room);
        show("is", status, how, data, 8, how < room + 2 ? how : room + 2);
    }
    printf("flush %lx\n", NtFlushKey(key));
    printf("delete value %lx", NtDeleteValueKey(key, name(L"text")));
    printf(" %lx", NtDeleteValueKey(key, name(L"text")));
    printf(" %lx\n", NtDeleteValueKey(other, name(L"half")));
    printf("delete refused %lx\n", NtDeleteKey(other));
    printf("create below %lx\n", NtCreateKey(&other, KEY_ALL_ACCESS, object(key, L"below"), 0, NULL, 0, NULL));
    printf("delete full %lx\n", NtDeleteKey(key));
    printf("delete %lx", NtDeleteKey(other));
    printf(" %lx", NtDeleteKey(other));
    value(other, L"text", 2, 100);
    printf("then %lx\n", NtDeleteKey(key));
    printf("open %lx\n", NtOpenKey(&key, KEY_ALL_ACCESS, object(own, L"native")));
    printf("gone %lx", NtDeleteKey(gone()));
    printf(" %lx\n", NtFlushKey(NULL));
    return 0;
}
