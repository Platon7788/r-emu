/* Security descriptors written as text, and what is in them. */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#pragma comment(lib, "advapi32")

static void show(const char *text) {
    BYTE *made = NULL;
    ULONG size = 0, i;
    BOOL done;
    SetLastError(77);
    done = ConvertStringSecurityDescriptorToSecurityDescriptorA(text, SDDL_REVISION_1, (void **)&made, &size);
    printf("%s: %d %lu %lu ", text, done, done ? 0 : GetLastError(), size);
    if (!done) {
        puts("");
        return;
    }
    for (i = 0; i < size; i++) printf("%02x", made[i]);
    printf(" %lu %d\n", GetSecurityDescriptorLength(made), IsValidSecurityDescriptor(made));
    LocalFree(made);
}

static void parts(void) {
    void *made;
    ACL *acl = NULL;
    BOOL has = 5, other = 5;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    SECURITY_DESCRIPTOR own;
    BYTE room[64];
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)(D;;GR;;;BG)", 1, &made, NULL);
    printf("dacl %d", GetSecurityDescriptorDacl(made, &has, &acl, &other));
    printf(" %d %d %d\n", has, acl->AceCount, other);
    printf("control %d", GetSecurityDescriptorControl(made, &control, &revision));
    printf(" %x %lu\n", control, revision);
    printf("sacl %d", GetSecurityDescriptorSacl(made, &has, &acl, &other));
    printf(" %d\n", has);
    printf("set %d", SetSecurityDescriptorDacl(made, TRUE, NULL, FALSE));
    printf(" %lu\n", GetLastError());
    LocalFree(made);
    InitializeSecurityDescriptor(&own, 1);
    printf("own %d", GetSecurityDescriptorLength(&own) == sizeof own);
    InitializeAcl((ACL *)room, sizeof room, 2);
    printf(" %d", SetSecurityDescriptorSacl(&own, TRUE, (ACL *)room, TRUE));
    printf(" %d", (int)(GetSecurityDescriptorLength(&own) - sizeof own));
    GetSecurityDescriptorSacl(&own, &has, &acl, &other);
    printf(" %d %d %d\n", has, acl == (ACL *)room, other);
}

int main(void) {
    static const char *texts[] = {
        "", "D:", "D:(A;;GA;;;WD)", "D:(A;OICI;GA;;;WD)", "D:P(A;;GRGWGX;;;BA)(D;;0x1f01ff;;;SY)",
        "O:BAG:SYD:(A;;FA;;;AU)", "D:(A;;KA;;;S-1-5-32-545)", "S:(ML;;NW;;;LW)", "D:NO_ACCESS_CONTROL",
        "O:S-1-5-21-1-2-3-1001", "D:AI(A;ID;FR;;;BU)", "D:PAI(A;CIIONP;FW;;;AN)", "G:BUO:BA", "D:(A;;RCSDWDWO;;;CO)",
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;IU)", "D:(A;;GA;;;XX)", "D:(X;;GA;;;WD)", "D:(A;;QQ;;;WD)",
        "D:(A;;GA;;WD)", "D:(A;;GA;;;WD", "X:", " D:(A;;GA;;;WD)", "D: (A;;GA;;;WD)", "d:(a;;ga;;;wd)",
        "D:(A;;GA;;;WD)S:(ML;;NW;;;ME)", "D:(A;;FX;;;WD)(A;;KR;;;WD)(A;;KW;;;WD)(A;;KX;;;WD)",
        "D:(A;;GA;;;AC)(A;;GA;;;OW)(A;;GA;;;LS)(A;;GA;;;NS)(A;;GA;;;NU)(A;;GA;;;PU)(A;;GA;;;RC)(A;;GA;;;PS)(A;;GA;;;SU)(A;;GA;;;CG)(A;;GA;;;ED)(A;;GA;;;BO)(A;;GA;;;RD)",
        "S:(ML;;NWNRNX;;;HI)(AU;SAFA;GA;;;WD)", "S:(ML;;NW;;;SI)", "D:(A;;8;;;WD)", "D:(A;;010;;;WD)", "D:ARAI", "S:PAI", "D:(A;QQ;GA;;;WD)",
        "D:QQ", "D:(A;;;;;WD)", "O:", "O:XX", "D:(A;;GA;;;)", "D:(A;;GA;;;WD)x", "x", "O:BAO:SY", "D:(A;;G;;;WD)", "D:(;;GA;;;WD)",
        "D:(A;;0x;;;WD)", "D:(A;;0xFFFFFFFFFF;;;WD)", "D:( A ; ; GA ; ; ; WD )", "S:NO_ACCESS_CONTROL", "D:PNO_ACCESS_CONTROL",
    };
    int i;
    for (i = 0; i < sizeof texts / sizeof *texts; i++) show(texts[i]);
    parts();
    return 0;
}
