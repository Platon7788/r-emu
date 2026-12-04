/* What Windows says its version is to a program whose manifest names Windows 10. */
#include <windows.h>
#include <stdio.h>
#pragma warning(disable : 4996)

int main(void) {
    OSVERSIONINFOEXW version = {sizeof version};
    DWORDLONG mask = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
    DWORD v = GetVersion();
    printf("%lu.%lu\n", v & 0xff, v >> 8 & 0xff);
    printf("%d", GetVersionExW((OSVERSIONINFOW *)&version));
    printf(" %lu.%lu\n", version.dwMajorVersion, version.dwMinorVersion);
    printf("%d", VerifyVersionInfoW(&version, VER_MAJORVERSION, mask));
    version.dwMajorVersion = 11;
    printf(" %d\n", VerifyVersionInfoW(&version, VER_MAJORVERSION, mask));
    return 0;
}
