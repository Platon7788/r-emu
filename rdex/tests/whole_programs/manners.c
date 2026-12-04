/* Activation contexts, the Windows edition, and the strings of WinRT. */
#include <windows.h>
#include <stdio.h>
#include <winstring.h>
#include <roapi.h>
#include <ole2.h>
#pragma comment(lib, "runtimeobject")
#pragma comment(lib, "ole32")

static void contexts(void) {
    ACTCTXW wanted = {sizeof wanted};
    ULONG_PTR cookie = 7;
    HANDLE current = (HANDLE)7, made;
    SetLastError(77);
    printf("current %d", GetCurrentActCtx(&current));
    printf(" %d\n", current == NULL);
    wanted.lpSource = L"none.manifest";
    made = CreateActCtxW(&wanted);
    printf("none %d %lu\n", made == INVALID_HANDLE_VALUE, GetLastError());
    printf("activate %d", ActivateActCtx(NULL, &cookie));
    printf(" %d", cookie != 0);
    printf(" %d\n", DeactivateActCtx(0, cookie));
}

static void edition(void) {
    DWORD kind = 77;
    printf("edition %d", GetProductInfo(10, 0, 0, 0, &kind));
    printf(" %d\n", kind != 0 && kind != 77);
}

static void strings(void) {
    HSTRING one = NULL, two = NULL, both = NULL, none = NULL, part = NULL;
    HSTRING_HEADER header;
    UINT32 length = 9;
    INT32 order = 9;
    BOOL has = 5;
    HRESULT result = WindowsCreateString(L"letters", 7, &one);
    printf("create %lx %d\n", result, one != NULL);
    printf("text %ls", WindowsGetStringRawBuffer(one, &length));
    printf(" %u", length);
    printf(" %u\n", WindowsGetStringLen(one));
    printf("none %lx", WindowsCreateString(NULL, 0, &none));
    printf(" %d [%ls]", none == NULL, WindowsGetStringRawBuffer(none, &length));
    printf(" %u\n", length);
    printf("null %lx\n", WindowsCreateString(NULL, 3, &none));
    printf("copy %lx", WindowsDuplicateString(one, &two));
    printf(" %d\n", one == two);
    printf("delete %lx", WindowsDeleteString(one));
    printf(" %ls\n", WindowsGetStringRawBuffer(two, NULL));
    printf("header %lx", WindowsCreateStringReference(L"more", 4, &header, &part));
    printf(" %lx", WindowsCreateStringReference(L"more", 3, &header, &none));
    printf(" %ls\n", WindowsGetStringRawBuffer(part, NULL));
    printf("both %lx", WindowsConcatString(two, part, &both));
    printf(" %ls\n", WindowsGetStringRawBuffer(both, &length));
    printf("compare %lx", WindowsCompareStringOrdinal(two, part, &order));
    printf(" %d", order);
    printf(" %lx", WindowsCompareStringOrdinal(two, two, &order));
    printf(" %d\n", order);
    printf("empty %d %d", WindowsIsStringEmpty(two), WindowsIsStringEmpty(NULL));
    printf(" %lx", WindowsStringHasEmbeddedNull(two, &has));
    printf(" %d\n", has);
    printf("part %lx", WindowsSubstringWithSpecifiedLength(two, 2, 3, &one));
    printf(" %ls\n", WindowsGetStringRawBuffer(one, NULL));
    printf("ends %lx %lx %lx\n", WindowsDeleteString(both), WindowsDeleteString(two), WindowsDeleteString(NULL));
    printf("com %lx", CoInitialize(NULL));
    printf(" %lx", CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE));
    printf(" %lx", CoInitializeEx(NULL, COINIT_MULTITHREADED));
    printf(" %lx", OleInitialize(NULL));
    printf(" %lx", RoInitialize(RO_INIT_SINGLETHREADED));
    OleUninitialize();
    RoUninitialize();
    CoUninitialize();
    CoUninitialize();
    CoUninitialize();
    printf(" %lx", CoInitializeEx(NULL, COINIT_MULTITHREADED));
    printf(" %lx\n", OleInitialize(NULL));
    CoUninitialize();
    printf("start %lx", RoInitialize(RO_INIT_MULTITHREADED));
    printf(" %lx", RoInitialize(RO_INIT_MULTITHREADED));
    printf(" %lx\n", RoInitialize(RO_INIT_SINGLETHREADED));
    RoUninitialize();
    RoUninitialize();
}

int main(void) {
    contexts();
    edition();
    strings();
    return 0;
}
