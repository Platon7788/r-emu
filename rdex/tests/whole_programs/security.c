/* Who the program runs as, and who may do what. */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "advapi32")

static void show(const char *what, PSID sid) {
    char *text = NULL;
    BOOL result;
    SetLastError(0);
    result = ConvertSidToStringSidA(sid, &text);
    printf("%s: %d %s, %lu bytes, error %lu\n", what, result, result ? text : "", result ? GetLengthSid(sid) : 0,
           GetLastError());
    if (result) LocalFree(text);
}

static void sids(void) {
    static SID_IDENTIFIER_AUTHORITY nt = {{0, 0, 0, 0, 0, 5}}, big = {{1, 2, 3, 4, 5, 6}};
    static const char *const texts[] = {"S-1-5-18", "S-1-5-32-544", "s-1-1-0", "S-1-5", "S-1-", "text", "",
                                        "S-1-5-4294967295", "S-1-5-4294967296", "S-1-0x10000000000-7", "S-1-5-1-",
                                        "BA", "SY", "WD", "BU", "AU", "NS", "LS", "S-1-5-0x20-544", " S-1-5-18",
                                        "S-1-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16"};
    BYTE space[SECURITY_MAX_SID_SIZE], copy[SECURITY_MAX_SID_SIZE];
    PSID admins, other, made;
    DWORD size;
    int i;
    printf("%d\n", AllocateAndInitializeSid(&nt, 2, 32, 544, 0, 0, 0, 0, 0, 0, &admins));
    AllocateAndInitializeSid(&big, 8, 1, 2, 3, 4, 5, 6, 7, 8, &other);
    show("admins", admins);
    show("other", other);
    show("null", NULL);
    for (i = 0; i < 69; i++) {
        /* These depend on the machine or the session. */
        if (i >= 38 && i <= 50 && i != 22 || i == 21 || i > 58 && i < 65) continue;
        size = sizeof space;
        SetLastError(0);
        printf("%d: %d", i, CreateWellKnownSid((WELL_KNOWN_SID_TYPE)i, NULL, space, &size));
        printf(" %lu %lu ", size, GetLastError());
        show("", space);
        if (!IsWellKnownSid(space, (WELL_KNOWN_SID_TYPE)i)) printf("not known\n");
    }
    CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, space, (size = sizeof space, &size));
    printf("equal %d %d, valid %d %d\n", EqualSid(admins, space), EqualSid(admins, other), IsValidSid(admins),
           IsValidSid("\x02\x01"));
    size = 3;
    SetLastError(0);
    printf("small %d", CreateWellKnownSid(WinWorldSid, NULL, space, &size));
    printf(" %lu %lu\n", size, GetLastError());
    SetLastError(0);
    printf("copy %d", CopySid(15, copy, admins));
    printf(" %lu", GetLastError());
    printf(" %d %d\n", CopySid(16, copy, admins), EqualSid(copy, admins));
    printf("%lu %d %lu\n", GetSidLengthRequired(3), *GetSidSubAuthorityCount(other), *GetSidSubAuthority(other, 6));
    printf("%d\n", GetSidIdentifierAuthority(other)->Value[2]);
    printf("init %d", InitializeSid(copy, &nt, 1));
    *GetSidSubAuthority(copy, 0) = 18;
    show("", copy);
    for (i = 0; i < sizeof texts / sizeof *texts; i++) {
        BOOL result;
        made = NULL;
        SetLastError(0);
        result = ConvertStringSidToSidA(texts[i], &made);
        printf("[%s] %d %lu ", texts[i], result, GetLastError());
        show("", made);
        LocalFree(made);
    }
    printf("%d %d\n", FreeSid(admins) == NULL, FreeSid(other) == NULL);
}

static void lists(void) {
    SID_IDENTIFIER_AUTHORITY world = {{0, 0, 0, 0, 0, 1}};
    ACL_SIZE_INFORMATION info;
    SECURITY_DESCRIPTOR descriptor;
    ACCESS_ALLOWED_ACE *entry;
    BYTE space[60];
    PACL list = (PACL)space;
    BOOL present, defaulted;
    PSID everyone, owner;
    int i;
    AllocateAndInitializeSid(&world, 1, 0, 0, 0, 0, 0, 0, 0, 0, &everyone);
    SetLastError(0);
    printf("acl %d", InitializeAcl(list, 7, ACL_REVISION));
    printf(" %lu", GetLastError());
    printf(" %d", InitializeAcl(list, 60, 1));
    printf(" %lu", GetLastError());
    printf(" %d\n", InitializeAcl(list, 60, ACL_REVISION));
    for (i = 0; i < 4; i++) {
        SetLastError(0);
        printf("add %d", i & 1 ? AddAccessAllowedAceEx(list, ACL_REVISION, 3, 0x1200a9, everyone)
                               : AddAccessAllowedAce(list, ACL_REVISION, GENERIC_ALL, everyone));
        printf(" %lu\n", GetLastError());
    }
    GetAclInformation(list, &info, sizeof info, AclSizeInformation);
    printf("%lu %lu %lu, valid %d\n", info.AceCount, info.AclBytesInUse, info.AclBytesFree, IsValidAcl(list));
    for (i = 0; i < 4; i++)
        if (GetAce(list, i, (void **)&entry))
            printf("%d %d %d %lx\n", entry->Header.AceType, entry->Header.AceFlags, entry->Header.AceSize, entry->Mask);
        else
            printf("none %lu\n", GetLastError());

    printf("descriptor %d", InitializeSecurityDescriptor(&descriptor, 1));
    printf(" %d", SetSecurityDescriptorDacl(&descriptor, TRUE, list, FALSE));
    printf(" %d", SetSecurityDescriptorOwner(&descriptor, everyone, FALSE));
    printf(" %d\n", SetSecurityDescriptorGroup(&descriptor, everyone, TRUE));
    printf("control %x, revision %d\n", descriptor.Control, descriptor.Revision);
    GetSecurityDescriptorDacl(&descriptor, &present, &list, &defaulted);
    printf("%d %d %d", present, list == (PACL)space, defaulted);
    GetSecurityDescriptorOwner(&descriptor, &owner, &defaulted);
    printf(" %d %d, valid %d\n", owner == everyone, defaulted, IsValidSecurityDescriptor(&descriptor));
    FreeSid(everyone);
}

static void privileges(HANDLE token) {
    static const char *const names[] = {"SeDebugPrivilege", "sechangenotifyPRIVILEGE", "SeShutdownPrivilege",
                                        "SeTcbPrivilege", "SeNothing", ""};
    TOKEN_PRIVILEGES wanted = {1}, before = {0};
    char name[40];
    DWORD size;
    int i;
    for (i = 0; i < 6; i++) {
        LUID id = {0};
        SetLastError(0);
        printf("%s %d", names[i], LookupPrivilegeValueA(NULL, names[i], &id));
        printf(" %lu, error %lu\n", id.LowPart, GetLastError());
    }
    for (i = 1; i < 38; i++) {
        LUID id = {i, 0};
        size = sizeof name;
        SetLastError(0);
        printf("%d %d", i, LookupPrivilegeNameA(NULL, &id, name, &size));
        printf(" %lu %s\n", GetLastError(), GetLastError() ? "" : name);
    }
    wanted.Privileges[0].Luid.LowPart = 23;
    wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    SetLastError(5);
    printf("adjust %d", AdjustTokenPrivileges(token, FALSE, &wanted, sizeof before, &before, &size));
    printf(" %lu, %lu changed\n", GetLastError(), before.PrivilegeCount);
    /* Nobody has this one. */
    wanted.Privileges[0].Luid.LowPart = 2;
    printf("adjust %d", AdjustTokenPrivileges(token, FALSE, &wanted, 0, NULL, NULL));
    printf(" %lu\n", GetLastError());
}

int main(void) {
    BYTE data[2000];
    HANDLE token = NULL;
    DWORD size, value = 9;
    int i;
    sids();
    lists();
    printf("open %d\n", OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token));
    for (i = 1; i < 30; i++) {
        /* Lengths that are not everyone's. */
        if (i > 1 && i < 8 || i == 9 || i > 12 && i < 18 || i == 19 || i == 22 || i == 25 || i == 28 || i == 10 || i == 11) continue;
        SetLastError(0);
        size = 77;
        printf("%d: %d", i, GetTokenInformation(token, (TOKEN_INFORMATION_CLASS)i, NULL, 0, &size));
        if (i == 1) printf(" %d", size > 20);
        else printf(" %lu", size);
        printf(" %lu", GetLastError());
        if (i != 1) {
            SetLastError(0);
            printf(", %d", GetTokenInformation(token, (TOKEN_INFORMATION_CLASS)i, &value, 4, &size));
            printf(" %lu %lu", size, GetLastError());
        }
        printf("\n");
    }
    if (GetTokenInformation(token, TokenUser, data, sizeof data, &size)) {
        char *text;
        ConvertSidToStringSidA(((TOKEN_USER *)data)->User.Sid, &text);
        printf("user %.9s\n", text);
    }
    if (GetTokenInformation(token, TokenGroups, data, sizeof data, &size)) {
        TOKEN_GROUPS *groups = (TOKEN_GROUPS *)data;
        for (i = 0; i < (int)groups->GroupCount; i++)
            if (IsWellKnownSid(groups->Groups[i].Sid, WinAuthenticatedUserSid)) show("in", groups->Groups[i].Sid);
    }
    privileges(token);
    printf("member %d", CheckTokenMembership(NULL, "\x01\x01\0\0\0\0\0\x01\0\0\0", &i));
    printf(" %d\n", i);
    printf("close %d\n", CloseHandle(token));
    SetLastError(0);
    printf("closed %d", GetTokenInformation(token, TokenUser, data, 0, &size));
    printf(" %lu\n", GetLastError());
    SetLastError(0);
    printf("thread %d", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token));
    printf(" %lu\n", GetLastError());
    return 0;
}
