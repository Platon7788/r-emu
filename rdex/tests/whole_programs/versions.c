/* What Windows says its version is to a program without a manifest. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#pragma warning(disable : 4996)

static void verify(const char *what, DWORD types, DWORDLONG mask, const OSVERSIONINFOEXW *version) {
    OSVERSIONINFOEXW asked = *version;
    BOOL result;
    SetLastError(0);
    result = VerifyVersionInfoW(&asked, types, mask);
    printf("%s: %d, error %lu\n", what, result, GetLastError());
}

int main(void) {
    static const DWORD types[] = {1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 3, 0x33, 0xff, 0, 0x100};
    static const DWORD versions[][4] = {{6, 2, 0, 0}, {6, 3, 0, 0}, {6, 1, 9, 9}, {5, 9, 0, 0},
                                        {7, 0, 0, 0}, {6, 2, 1, 0}, {6, 2, 0, 1}, {10, 0, 0, 0}};
    OSVERSIONINFOEXW version = {0};
    OSVERSIONINFOA narrow = {0};
    DWORD v = GetVersion();
    int i, condition;
    printf("version %lu.%lu build %lu\n", v & 0xff, v >> 8 & 0xff, v >> 16);
    i = GetVersionExW((OSVERSIONINFOW *)&version);
    printf("too small: %d, error %lu\n", i, GetLastError());
    version.dwOSVersionInfoSize = sizeof version;
    printf("got %d\n", GetVersionExW((OSVERSIONINFOW *)&version));
    printf("%lu.%lu build %lu platform %lu [%ls] service pack %u.%u type %u %u\n",
           version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber,
           version.dwPlatformId, version.szCSDVersion, version.wServicePackMajor,
           version.wServicePackMinor, version.wProductType, version.wReserved);
    narrow.dwOSVersionInfoSize = sizeof narrow;
    printf("got %d\n", GetVersionExA(&narrow));
    printf("%lu.%lu build %lu\n", narrow.dwMajorVersion, narrow.dwMinorVersion,
           narrow.dwBuildNumber);
    for (i = 0; i < 13; i++)
        for (condition = 0; condition < 9; condition += 2)
            printf("mask %lx %d: %llx\n", types[i], condition,
                   VerSetConditionMask(0x10000, types[i], (BYTE)condition));
    for (i = 0; i < 8; i++) {
        OSVERSIONINFOEXW asked = {sizeof asked, versions[i][0], versions[i][1]};
        asked.wServicePackMajor = (WORD)versions[i][2];
        asked.wServicePackMinor = (WORD)versions[i][3];
        printf("%lu.%lu %lu.%lu\n", versions[i][0], versions[i][1], versions[i][2], versions[i][3]);
        for (condition = 1; condition < 6; condition++) {
            DWORDLONG mask = 0;
            mask = VerSetConditionMask(mask, VER_MAJORVERSION, (BYTE)condition);
            verify("major", VER_MAJORVERSION, mask, &asked);
            mask = VerSetConditionMask(mask, VER_MINORVERSION, (BYTE)condition);
            verify("and minor", VER_MAJORVERSION | VER_MINORVERSION, mask, &asked);
            mask = VerSetConditionMask(mask, VER_SERVICEPACKMAJOR, (BYTE)condition);
            verify("and service pack", VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR,
                   mask, &asked);
            verify("minor", VER_MINORVERSION, mask, &asked);
        }
    }
    version.dwMajorVersion = 6;
    verify("no condition", VER_MAJORVERSION, 0, &version);
    verify("nothing", 0, 0, &version);
    version.dwPlatformId = 2;
    verify("platform", VER_PLATFORMID, VerSetConditionMask(0, VER_PLATFORMID, VER_EQUAL), &version);
    version.wProductType = 1;
    verify("type", VER_PRODUCT_TYPE, VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL), &version);
    version.wProductType = 3;
    verify("server", VER_PRODUCT_TYPE, VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL), &version);
    version.dwBuildNumber = 9200;
    verify("build", VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_EQUAL), &version);
    return 0;
}
