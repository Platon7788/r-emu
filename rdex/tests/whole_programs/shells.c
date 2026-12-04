/* Command lines, folders, counted texts and variants. */
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <stdio.h>
#pragma comment(lib, "shell32")
#pragma comment(lib, "oleaut32")
#pragma comment(lib, "ole32")
#pragma comment(lib, "winmm")

static void lines(void) {
    static const WCHAR *texts[] = {
        L"one two", L"\"one two\" three", L"one  two ", L"a\\\\b c\\\"d e", L"x \"a\\\\\" b", L"x \"a \"\"b\" c", L"\"a\"b c", L"one\ttwo",
        L" lead x", L"x \\\\\\\"y", L"x \"\" y", L"x a\"b c\"d", L"x \"unclosed y", L"x \"a\"\"\"b c", L"x \"\"\"a b\"\"\" c",
    };
    int i, k, count;
    for (i = 0; i < sizeof texts / sizeof *texts; i++) {
        WCHAR **all = CommandLineToArgvW(texts[i], &count);
        printf("%d:", count);
        for (k = 0; k < count; k++) printf(" [%ls]", all[k]);
        printf(" %d\n", all[count] == NULL);
        LocalFree(all);
    }
}

static int ends(const char *text, const char *end) {
    size_t length = strlen(text), own = strlen(end);
    return length >= own && !_stricmp(text + length - own, end);
}

static void folder(int number, const char *end) {
    char text[MAX_PATH] = "";
    WCHAR wide[MAX_PATH] = L"";
    int i;
    printf("%d: %lx", number, SHGetFolderPathA(NULL, number, NULL, SHGFP_TYPE_CURRENT, text));
    printf(" %d", ends(text, end));
    printf(" %lx", SHGetFolderPathW(NULL, number, NULL, SHGFP_TYPE_CURRENT, wide));
    for (i = 0; text[i] && text[i] == (char)wide[i]; i++);
    printf(" %d", !text[i] && !wide[i]);
    printf(" %d", SHGetSpecialFolderPathA(NULL, text, number, FALSE));
    printf(" %d\n", ends(text, end));
}

static void folders(void) {
    WCHAR *text = NULL;
    char narrow[MAX_PATH];
    folder(CSIDL_APPDATA, "\\AppData\\Roaming");
    folder(CSIDL_LOCAL_APPDATA, "\\AppData\\Local");
    folder(CSIDL_COMMON_APPDATA, "\\ProgramData");
    folder(CSIDL_WINDOWS, "\\Windows");
    folder(CSIDL_SYSTEM, "\\system32");
    folder(CSIDL_PROFILE, "");
    folder(CSIDL_STARTUP, "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
    folder(CSIDL_INTERNET_CACHE, "\\INetCache");
    printf("known %lx", SHGetKnownFolderPath(&FOLDERID_RoamingAppData, 0, NULL, &text));
    WideCharToMultiByte(CP_ACP, 0, text, -1, narrow, MAX_PATH, NULL, NULL);
    printf(" %d\n", ends(narrow, "\\AppData\\Roaming"));
    CoTaskMemFree(text);
    printf("made %lx\n", SHGetFolderPathA(NULL, 0xfff, NULL, 0, narrow));
}

static void counted(void) {
    BSTR one = SysAllocString(L"letters"), two = SysAllocStringLen(L"letters", 3), bytes = SysAllocStringByteLen("abc", 3);
    BSTR none = SysAllocString(NULL), room = SysAllocStringLen(NULL, 4);
    printf("%u %u %ls", SysStringLen(one), SysStringByteLen(one), one);
    printf(" %u %ls", SysStringLen(two), two);
    printf(" %u %u %s", SysStringLen(bytes), SysStringByteLen(bytes), (char *)bytes);
    printf(" %d %u %d", none == NULL, SysStringLen(none), room[4]);
    printf(" %d", SysReAllocString(&two, L"again"));
    printf(" %ls", two);
    printf(" %d", SysReAllocStringLen(&two, L"again", 2));
    printf(" %ls\n", two);
    SysFreeString(one);
    SysFreeString(two);
    SysFreeString(bytes);
    SysFreeString(room);
    SysFreeString(NULL);
}

static void variants(void) {
    VARIANT one, two;
    memset(&one, 7, sizeof one);
    VariantInit(&one);
    printf("variant %u", one.vt);
    one.vt = VT_BSTR;
    one.bstrVal = SysAllocString(L"inside");
    VariantInit(&two);
    printf(" %lx", VariantCopy(&two, &one));
    printf(" %u %ls %d", two.vt, two.bstrVal, two.bstrVal == one.bstrVal);
    printf(" %lx", VariantClear(&one));
    printf(" %u", one.vt);
    printf(" %lx", VariantClear(&two));
    two.vt = 200;
    printf(" %lx\n", VariantClear(&two));
}

int main(void) {
    DWORD began;
    lines();
    folders();
    counted();
    variants();
    began = timeGetTime();
    printf("time %u", timeBeginPeriod(1));
    Sleep(20);
    printf(" %d", timeGetTime() - began >= 10);
    printf(" %u\n", timeEndPeriod(1));
    return 0;
}
