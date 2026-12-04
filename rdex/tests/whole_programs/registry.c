// The registry. On Windows the keys are in a file of the test's own
// (`RDEX_HIVE`), so nothing of the machine's registry is touched.
#include <stdio.h>
#include <windows.h>
#pragma comment(lib, "advapi32")

static HKEY root(void) {
    WCHAR hive[MAX_PATH];
    HKEY key = NULL;
    if (GetEnvironmentVariableW(L"RDEX_HIVE", hive, MAX_PATH)) {
        HMODULE dll = LoadLibraryW(L"advapi32.dll");
        typedef LSTATUS(WINAPI * Load)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);
        Load load = (Load)GetProcAddress(dll, "RegLoadAppKeyW");
        LSTATUS status = load(hive, &key, KEY_ALL_ACCESS, 0, 0);
        if (status) printf("no hive: %ld\n", status);
    } else {
        RegCreateKeyExW(HKEY_CURRENT_USER, L"Test", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL);
    }
    return key;
}

// What a call answered. What it left behind the answer's end is not shown.
static void answer(LSTATUS status, DWORD type, DWORD size, const BYTE *data, BOOL wide) {
    DWORD i;
    printf(" %ld %lu %lu ", status, type, size);
    if (status) return;
    if (type == REG_SZ || type == REG_EXPAND_SZ)
        printf(wide ? "[%ls]" : "[%s]", data);
    else
        for (i = 0; i < size; i++) printf("%02x", data[i]);
}

static void query(HKEY key, const WCHAR *name, DWORD room) {
    BYTE data[64];
    char narrow[32];
    DWORD type = 99, size = room;
    LSTATUS status;
    memset(data, 0xEE, sizeof data);
    status = RegQueryValueExW(key, name, NULL, &type, data, &size);
    printf("%ls/%lu:", name ? name : L"(null)", room);
    answer(status, type, size, data, TRUE);
    memset(data, 0xEE, sizeof data);
    type = 99, size = room;
    sprintf(narrow, "%ls", name ? name : L"");
    status = RegQueryValueExA(key, narrow, NULL, &type, data, &size);
    answer(status, type, size, data, FALSE);
    printf("\n");
}

static void get(HKEY key, const WCHAR *sub, const WCHAR *name, DWORD flags, DWORD room) {
    BYTE data[64];
    char narrow_sub[16], narrow[16];
    DWORD type = 99, size = room;
    LSTATUS status;
    memset(data, 0xEE, sizeof data);
    status = RegGetValueW(key, sub, name, flags, &type, data, &size);
    printf("get %ls %lx/%lu:", name, flags, room);
    answer(status, type, size, data, TRUE);
    size = 5;
    status = RegGetValueW(key, sub, name, flags, &type, NULL, &size);
    printf(" size %ld %lu", status, size);
    sprintf(narrow_sub, "%ls", sub ? sub : L"");
    sprintf(narrow, "%ls", name);
    memset(data, 0xEE, sizeof data);
    type = 99, size = room;
    status = RegGetValueA(key, sub ? narrow_sub : NULL, narrow, flags, &type, data, &size);
    answer(status, type, size, data, FALSE);
    size = 5;
    status = RegGetValueA(key, sub ? narrow_sub : NULL, narrow, flags, &type, NULL, &size);
    printf(" size %ld %lu\n", status, size);
}

static void list(HKEY key) {
    WCHAR name[64], class[8];
    BYTE data[32];
    DWORD i, n, size, type, c, values[7];
    LSTATUS status;
    for (i = 0; i < 12; i++) {
        n = 64;
        status = RegEnumKeyExW(key, i, name, &n, NULL, NULL, NULL, NULL);
        if (status) break;
        printf("key %ls %lu; ", name, n);
    }
    printf("%ld\n", status);
    for (i = 0; i < 20; i++) {
        n = 64, size = sizeof data;
        status = RegEnumValueW(key, i, name, &n, NULL, &type, data, &size);
        if (status) break;
        printf("value %ls %lu %lu %lu; ", name, n, type, size);
    }
    printf("%ld\n", status);
    c = 8;
    status = RegQueryInfoKeyW(key, class, &c, NULL, values, values + 1, values + 2, values + 3,
                              values + 4, values + 5, NULL, NULL);
    printf("info %ld %lu: %lu %lu %lu %lu %lu %lu\n", status, c, values[0], values[1], values[2],
           values[3], values[4], values[5]);
    status = RegQueryInfoKeyA(key, NULL, NULL, NULL, values, values + 1, values + 2, values + 3,
                              values + 4, values + 5, NULL, NULL);
    printf("info A %ld: %lu %lu %lu %lu %lu %lu\n", status, values[0], values[1], values[2],
           values[3], values[4], values[5]);
}

static void create(HKEY key, const WCHAR *name) {
    HKEY made = NULL;
    DWORD how = 9;
    LSTATUS status = RegCreateKeyExW(key, name, 0, NULL, 0, KEY_READ, NULL, &made, &how);
    printf("create %ls: %ld %lu %d\n", name ? name : L"(null)", status, how, made != NULL);
    if (made) RegCloseKey(made);
}

static void open(HKEY key, const WCHAR *name) {
    HKEY made = (HKEY)5;
    LSTATUS status = RegOpenKeyExW(key, name, 0, KEY_READ, &made);
    printf("open %ls: %ld %d\n", name ? name : L"(null)", status, made == NULL ? 0 : made == (HKEY)5 ? 5 : 1);
    if (status == 0) RegCloseKey(made);
}

int main(void) {
    HKEY key = root(), sub, other;
    DWORD number = 0x12345678, n, size, type, i;
    WCHAR name[300];
    char narrow[32];
    BYTE data[16];
    LSTATUS status;

    create(key, L"One");
    create(key, L"ONE");
    create(key, L"a\\b\\c");
    create(key, L"a\\b\\c\\");
    create(key, L"\\x");
    create(key, L"a\\\\d");
    create(key, L"");
    create(key, NULL);
    create(key, L"dots..");
    create(key, L"sp ace ");
    create(key, L"sl/ash");
    create(key, L"\\");
    open(key, L"one");
    open(key, L"one\\");
    open(key, L"\\one");
    open(key, L"a\\b");
    open(key, L"a\\\\b");
    open(key, L"none");
    open(key, L"none\\b");
    open(key, L"");
    open(key, NULL);
    open(NULL, L"one");
    for (i = 254; i < 258; i++) {
        for (n = 0; n < i; n++) name[n] = L'k';
        name[i] = 0;
        status = RegOpenKeyExW(key, name, 0, KEY_READ, &other);
        printf("long %lu: %ld", i, status);
        status = RegCreateKeyExW(key, name, 0, NULL, 0, KEY_READ, NULL, &other, NULL);
        printf(" %ld\n", status);
        if (!status) RegCloseKey(other), RegDeleteKeyW(key, name);
    }
    list(key);

    RegOpenKeyExW(key, L"One", 0, KEY_ALL_ACCESS, &sub);
    printf("set %ld", RegSetValueExW(sub, L"text", 0, REG_SZ, (BYTE *)L"abc", 8));
    printf(" %ld", RegSetValueExW(sub, L"Bare", 0, REG_SZ, (BYTE *)L"abc", 6));
    printf(" %ld", RegSetValueExW(sub, L"odd", 0, REG_SZ, (BYTE *)L"abc", 5));
    printf(" %ld", RegSetValueExW(sub, L"number", 0, REG_DWORD, (BYTE *)&number, 4));
    printf(" %ld", RegSetValueExW(sub, L"short", 0, REG_DWORD, (BYTE *)&number, 2));
    printf(" %ld", RegSetValueExW(sub, NULL, 0, REG_SZ, (BYTE *)L"def", 8));
    printf(" %ld", RegSetValueExW(sub, L"binary", 0, REG_BINARY, (BYTE *)"\1\2\3", 3));
    printf(" %ld", RegSetValueExW(sub, L"empty", 0, REG_BINARY, NULL, 0));
    printf(" %ld", RegSetValueExW(sub, L"env", 0, REG_EXPAND_SZ, (BYTE *)L"%OS%", 10));
    printf(" %ld", RegSetValueExW(sub, L"multi", 0, REG_MULTI_SZ, (BYTE *)L"a\0b\0", 10));
    printf(" %ld", RegSetValueExW(sub, L"own", 0, 77, (BYTE *)"\1\2\3", 3));
    printf(" %ld", RegSetValueExA(sub, "narrow", 0, REG_SZ, (BYTE *)"xyz", 4));
    printf(" %ld", RegSetValueExA(sub, "narrow2", 0, REG_SZ, (BYTE *)"xyz", 3));
    printf(" %ld", RegSetValueExW(sub, L"cut", 0, REG_SZ, (BYTE *)L"abcdef", 6));
    printf(" %ld", RegSetValueExA(sub, "cut2", 0, REG_SZ, (BYTE *)"abcdef", 3));
    printf(" %ld", RegSetValueExW(sub, L"cut3", 0, REG_MULTI_SZ, (BYTE *)L"abc", 6));
    printf(" %ld\n", RegSetValueExW(sub, L"null", 0, REG_SZ, NULL, 4));
    for (i = 0; i < 3; i++) {
        static const DWORD rooms[] = {64, 4, 0};
        query(sub, L"TEXT", rooms[i]);
        query(sub, L"bare", rooms[i]);
        query(sub, L"odd", rooms[i]);
        query(sub, L"number", rooms[i]);
        query(sub, L"short", rooms[i]);
        query(sub, NULL, rooms[i]);
        query(sub, L"binary", rooms[i]);
        query(sub, L"empty", rooms[i]);
        query(sub, L"env", rooms[i]);
        query(sub, L"multi", rooms[i]);
        query(sub, L"own", rooms[i]);
        query(sub, L"narrow", rooms[i]);
        query(sub, L"narrow2", rooms[i]);
        query(sub, L"cut", rooms[i]);
        query(sub, L"cut2", rooms[i]);
        query(sub, L"cut3", rooms[i]);
        query(sub, L"none", rooms[i]);
    }
    size = 1;
    printf("no data %ld", RegQueryValueExW(sub, L"text", NULL, &type, NULL, &size));
    printf(" %lu %lu", type, size);
    printf(" %ld", RegQueryValueExW(sub, L"text", NULL, NULL, NULL, NULL));
    printf(" %ld", RegQueryValueExW(sub, L"text", NULL, NULL, data, NULL));
    size = 16;
    printf(" %ld\n", RegQueryValueExW(sub, L"text", &size, NULL, data, &size));
    list(sub);
    RegSetValueExW(sub, L"TEXT", 0, REG_SZ, (BYTE *)L"longer", 14);
    printf("delete %ld", RegDeleteValueW(sub, L"BARE"));
    printf(" %ld", RegDeleteValueW(sub, L"bare"));
    printf(" %ld\n", RegDeleteValueA(sub, "odd"));
    RegSetValueExW(sub, L"last", 0, REG_SZ, (BYTE *)L"", 2);
    list(sub);

    get(key, L"One", L"text", RRF_RT_REG_SZ, 64);
    get(key, L"One", L"text", RRF_RT_REG_DWORD, 64);
    get(key, L"One", L"text", RRF_RT_ANY, 14);
    get(key, L"One", L"text", RRF_RT_ANY, 13);
    get(key, L"none", L"text", RRF_RT_ANY, 64);
    get(key, L"One", L"none", RRF_RT_ANY, 64);
    get(sub, NULL, L"number", RRF_RT_REG_DWORD, 4);
    get(sub, NULL, L"short", RRF_RT_REG_DWORD, 4);
    get(sub, NULL, L"short", RRF_RT_DWORD, 4);
    get(sub, NULL, L"env", RRF_RT_REG_SZ, 64);
    get(sub, NULL, L"env", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, 64);
    get(sub, NULL, L"env", RRF_RT_ANY, 64);
    get(sub, NULL, L"env", RRF_RT_ANY, 12);
    get(sub, NULL, L"binary", RRF_RT_ANY, 64);
    get(sub, NULL, L"own", RRF_RT_ANY, 64);
    get(sub, NULL, L"own", RRF_RT_REG_BINARY, 64);
    get(sub, NULL, L"cut", RRF_RT_REG_SZ, 64);
    get(sub, NULL, L"cut", RRF_RT_REG_SZ, 7);
    get(sub, NULL, L"cut", RRF_RT_REG_SZ, 6);
    get(sub, NULL, L"cut3", RRF_RT_ANY, 64);
    get(sub, NULL, L"multi", RRF_RT_ANY, 64);
    get(sub, NULL, L"empty", RRF_RT_ANY, 64);
    get(sub, NULL, L"env", RRF_RT_REG_EXPAND_SZ, 64);
    get(sub, NULL, L"narrow2", RRF_RT_REG_SZ, 64);
    get(sub, NULL, L"narrow2", RRF_RT_REG_SZ | RRF_ZEROONFAILURE, 4);

    n = 3;
    printf("small %ld", RegEnumKeyExW(key, 2, name, &n, NULL, NULL, NULL, NULL));
    printf(" %lu", n);
    n = 4;
    printf(" %ld", RegEnumKeyExA(key, 2, narrow, &n, NULL, NULL, NULL, NULL));
    printf(" %lu", n);
    n = 4;
    printf(" %ld", RegEnumValueW(sub, 0, name, &n, NULL, NULL, NULL, NULL));
    printf(" %lu", n);
    n = 32, size = 2;
    printf(" %ld", RegEnumValueA(sub, 0, narrow, &n, NULL, &type, data, &size));
    printf(" %lu %lu %lu\n", n, type, size);

    RegOpenKeyExW(key, L"One", 0, KEY_READ, &other);
    printf("read only %ld", RegSetValueExW(other, L"x", 0, REG_SZ, (BYTE *)L"", 2));
    printf(" %ld", RegDeleteValueW(other, L"text"));
    printf(" %ld", RegCreateKeyExW(other, L"x", 0, NULL, 0, KEY_READ, NULL, &other, NULL));
    RegOpenKeyExW(key, L"One", 0, KEY_SET_VALUE, &other);
    size = 16;
    printf(" %ld", RegQueryValueExW(other, L"text", NULL, NULL, data, &size));
    n = 64;
    printf(" %ld\n", RegEnumKeyExW(other, 0, name, &n, NULL, NULL, NULL, NULL));

    printf("short %ld", RegCreateKeyW(key, L"Old", &other));
    printf(" %ld", RegSetValueExW(other, L"x", 0, REG_SZ, (BYTE *)L"", 2));
    printf(" %ld", RegCloseKey(other));
    printf(" %ld", RegOpenKeyW(key, L"old", &other));
    printf(" %ld", RegDeleteValueW(other, L"x"));
    printf(" %ld", RegOpenKeyA(key, "old", &other));
    printf(" %ld", RegCreateKeyA(key, "old", &other));
    printf(" %ld", RegEnumKeyW(key, 1, name, 5));
    printf(" %ld", RegEnumKeyA(key, 0, narrow, 32));
    printf(" %ld", RegEnumKeyW(key, 0, name, 1));
    printf(" %ld", RegDeleteKeyExW(key, L"old", KEY_WOW64_64KEY, 0));
    printf(" %ld\n", RegDeleteKeyExA(key, "old", 0, 0));
    printf("delete %ld", RegDeleteKeyW(key, L"a"));
    printf(" %ld", RegDeleteKeyW(key, L"none"));
    printf(" %ld", RegDeleteKeyW(key, L"a\\b\\c"));
    printf(" %ld", RegDeleteKeyA(key, "one"));
    printf(" %ld", RegDeleteKeyW(sub, L"x"));
    printf(" %ld", RegDeleteKeyA(key, "one"));
    printf(" %ld", RegDeleteKeyW(key, L""));
    printf(" %ld", RegDeleteKeyW(key, NULL));
    putchar(10);
    open(key, L"one");
    size = 16;
    printf("gone %ld", RegQueryValueExW(sub, L"text", NULL, NULL, data, &size));
    printf(" %ld", RegSetValueExW(sub, L"x", 0, REG_SZ, (BYTE *)L"", 2));
    n = 64;
    printf(" %ld", RegEnumKeyExW(sub, 0, name, &n, NULL, NULL, NULL, NULL));
    printf(" %ld", RegCreateKeyExW(sub, L"x", 0, NULL, 0, KEY_READ, NULL, &other, NULL));
    printf(" %ld", RegOpenKeyExW(sub, L"", 0, KEY_READ, &other));
    printf(" %ld\n", RegCloseKey(sub));
    create(key, L"t\\u");
    create(key, L"t\\v\\w");
    printf("tree %ld", RegDeleteTreeW(key, L"t"));
    printf(" %ld", RegDeleteTreeW(key, L"a"));
    printf(" %ld", RegFlushKey(key));
    list(key);
    printf("close %ld", RegCloseKey(key));
    printf(" %ld", RegCloseKey(HKEY_CURRENT_USER));
    printf(" %ld\n", RegCloseKey(NULL));
    return 0;
}
