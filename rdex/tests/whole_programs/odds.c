/* Small functions that many programs call. */
#include <windows.h>
#include <objbase.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <stdio.h>
#pragma comment(lib, "ole32")
#pragma comment(lib, "user32")
#pragma comment(lib, "rpcrt4")
#pragma comment(lib, "advapi32")

static void guids(void) {
    static const WCHAR *texts[] = {L"{00112233-4455-6677-8899-aAbBcCdDeEfF}", L"{00112233-4455-6677-8899-aabbccddeeff", L"",
                                   L"00112233-4455-6677-8899-aabbccddeeff", L"{0011223-4455-6677-8899-aabbccddeeff}"};
    CLSID id;
    WCHAR *text = NULL;
    int i;
    unsigned n;
    for (i = 0; i < 5; i++) {
        memset(&id, 7, sizeof id);
        printf("class %lx", CLSIDFromString(texts[i], &id));
        for (n = 0; i == 0 && n < sizeof id; n++) printf("%s%02x", n ? "" : " ", ((BYTE *)&id)[n]);
        memset(&id, 7, sizeof id);
        printf(" %lx", IIDFromString(texts[i], &id));
        printf(" %08lx\n", id.Data1);
    }
    printf("null %lx", CLSIDFromString(NULL, &id));
    printf(" %08lx\n", id.Data1);
    CLSIDFromString(texts[0], &id);
    printf("text %lx", StringFromCLSID(&id, &text));
    printf(" %ls\n", text);
    CoTaskMemFree(text);
    StringFromIID(&id, &text);
    printf("%ls\n", text);
    CoTaskMemFree(text);
}

static void uuids(void) {
    unsigned char *text = NULL;
    unsigned short *wide = NULL;
    UUID id, other;
    WCHAR room[50] = L"";
    UuidFromStringA((unsigned char *)"00112233-4455-6677-8899-aabbccddeeff", &id);
    printf("uuid %lx", UuidToStringA(&id, &text));
    printf(" %s", text);
    printf(" %ld", RpcStringFreeA(&text));
    printf(" %d", text == NULL);
    UuidToStringW(&id, &wide);
    printf(" %ls", (WCHAR *)wide);
    RpcStringFreeW(&wide);
    printf(" %ld", UuidFromStringW((unsigned short *)L"{00112233-4455-6677-8899-aabbccddeeff}", &other));
    printf(" %d", StringFromGUID2(&id, room, 38));
    printf(" %d", StringFromGUID2(&id, room, 39));
    printf(" %ls\n", room);
    printf("new %ld", UuidCreate(&id));
    printf(" %lx", CoCreateGuid(&other));
    printf(" %d %x %x\n", !memcmp(&id, &other, sizeof id), id.Data3 >> 12, other.Data4[0] >> 6);
}

static void modules(void) {
    HMODULE all[500], own = GetModuleHandleA(NULL);
    MODULEINFO facts;
    DWORD needed = 0, i, found = 0;
    WCHAR wide[MAX_PATH];
    char name[MAX_PATH];
    HANDLE snapshot;
    MODULEENTRY32 entry = {sizeof entry};
    printf("modules %d", EnumProcessModules(GetCurrentProcess(), all, sizeof all, &needed));
    for (i = 0; i < needed / sizeof *all; i++) found |= all[i] == GetModuleHandleA("kernel32.dll");
    printf(" %d %lu\n", all[0] == own, found);
    printf("facts %d", GetModuleInformation(GetCurrentProcess(), own, &facts, sizeof facts));
    printf(" %d %d %d\n", facts.lpBaseOfDll == (void *)own, facts.SizeOfImage > 4096, facts.EntryPoint != NULL);
    GetModuleFileNameW(NULL, wide, MAX_PATH);
    i = GetModuleFileNameExA(GetCurrentProcess(), NULL, name, MAX_PATH);
    printf("file %d\n", i == wcslen(wide));
    i = GetModuleBaseNameA(GetCurrentProcess(), GetModuleHandleA("kernel32.dll"), name, MAX_PATH);
    printf("base %lu %d\n", i, !_stricmp(name, "kernel32.dll"));
    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
    printf("first %d", Module32First(snapshot, &entry));
    printf(" %d %d", entry.hModule == own, entry.modBaseAddr == (BYTE *)own);
    for (found = 0; Module32Next(snapshot, &entry);) found |= !_stricmp(entry.szModule, "kernel32.dll");
    printf(" %lu %lu\n", found, GetLastError());
    CloseHandle(snapshot);
}

static void atoms(void) {
    ATOM one, two;
    char name[20] = "";
    SetLastError(77);
    one = GlobalAddAtomA("rdex-own-atom");
    two = GlobalAddAtomW(L"RDEX-OWN-ATOM");
    printf("atoms %d %d", one >= 0xc000, one == two);
    printf(" %d", GlobalFindAtomA("rdex-own-atom") == one);
    printf(" %u %s", GlobalGetAtomNameA(one, name, sizeof name), name);
    printf(" %u", GlobalDeleteAtom(one));
    printf(" %d", GlobalFindAtomA("rdex-own-atom") == one);
    printf(" %u", GlobalDeleteAtom(one));
    printf(" %u", GlobalFindAtomW(L"rdex-own-atom"));
    printf(" %lu\n", GetLastError());
    one = AddAtomA("local");
    printf("local %d %d", one >= 0xc000, FindAtomA("LOCAL") == one);
    printf(" %u %s", GetAtomNameA(one, name, sizeof name), name);
    printf(" %u", DeleteAtom(one));
    printf(" %u\n", FindAtomA("local"));
    printf("number %u %u\n", GlobalAddAtomA("#123"), GlobalAddAtomA((char *)456));
}

static void dates(void) {
    FILETIME time = {0xd53e8000, 0x1dc0000};
    SYSTEMTIME parts;
    WORD date = 0, hours = 0;
    printf("dos %d", FileTimeToDosDateTime(&time, &date, &hours));
    printf(" %x %x", date, hours);
    printf(" %d", DosDateTimeToFileTime(date, hours, &time));
    FileTimeToSystemTime(&time, &parts);
    printf(" %u-%u-%u %u:%u:%u\n", parts.wYear, parts.wMonth, parts.wDay, parts.wHour, parts.wMinute, parts.wSecond);
    printf("wrong %d", DosDateTimeToFileTime(0, 0, &time));
    time.dwHighDateTime = 0;
    printf(" %d %lu\n", FileTimeToDosDateTime(&time, &date, &hours), GetLastError());
}

static void others(void) {
    char text[] = "MiXeD";
    WCHAR wide[] = L"MiXeD", windows[MAX_PATH], same[MAX_PATH];
    UINT length;
    HANDLE heap = GetProcessHeap();
    printf("lower %lu %s", CharLowerBuffA(text, 3), text);
    printf(" %lu %ls\n", CharUpperBuffW(wide, 3), wide);
    length = GetSystemWindowsDirectoryW(windows, MAX_PATH);
    GetWindowsDirectoryW(same, MAX_PATH);
    printf("windows %d %d\n", length == wcslen(same), !wcscmp(windows, same));
    printf("heap %d", HeapLock(heap));
    printf(" %d\n", HeapUnlock(heap));
    printf("libraries %d", SetDllDirectoryW(L""));
    printf(" %d\n", SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));
    printf("find %d %d\n", FindStringOrdinal(FIND_FROMSTART, L"one Two", -1, L"two", -1, TRUE),
           FindStringOrdinal(FIND_FROMSTART, L"one Two", -1, L"two", -1, FALSE));
    printf("processor %d\n", GetCurrentProcessorNumber() < 64);
}

int main(void) {
    guids();
    uuids();
    modules();
    atoms();
    dates();
    others();
    return 0;
}
