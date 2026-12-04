/* What a program asks about the screen, the keys and windows of others. Only answers that
   every machine gives are printed. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32")

static void strings(void) {
    char text[20] = "";
    WCHAR wide[20] = L"";
    const WCHAR *inside = NULL;
    printf("text %d", LoadStringA(GetModuleHandleA(NULL), 1, text, sizeof text));
    printf(" %s", text);
    printf(" %d", LoadStringW(GetModuleHandleA(NULL), 2, wide, 20));
    printf(" %ls", wide);
    printf(" %d", LoadStringA(GetModuleHandleA(NULL), 2, text, 4));
    printf(" %s", text);
    printf(" %d", LoadStringW(GetModuleHandleA(NULL), 1, (WCHAR *)&inside, 0));
    printf(" %.10ls", inside);
    SetLastError(77);
    printf(" %d", LoadStringA(GetModuleHandleA(NULL), 5, text, sizeof text));
    printf(" [%s] %lu", text, GetLastError());
    printf(" %d", LoadStringA(GetModuleHandleA(NULL), 500, text, sizeof text));
    printf(" [%s] %lu\n", text, GetLastError());
}

int main(void) {
    POINT point = {-7, -7};
    RECT rect = {-7, -7, -7, -7};
    LASTINPUTINFO last = {sizeof last, 0};
    DWORD process = 77;
    UINT format;
    SetLastError(77);
    printf("screen %d %d\n", GetSystemMetrics(SM_CXSCREEN) >= 640, GetSystemMetrics(SM_CYSCREEN) >= 480);
    printf("metrics %d %d %d\n", GetSystemMetrics(SM_CLEANBOOT), GetSystemMetrics(SM_REMOTESESSION), GetSystemMetrics(9999));
    printf("desktop %d", GetDesktopWindow() != NULL);
    printf(" %d", IsWindow(GetDesktopWindow()));
    printf(" %lu", GetWindowThreadProcessId(GetDesktopWindow(), &process) != 0);
    printf(" %d", process != 77 && process != GetCurrentProcessId());
    printf(" %d", GetWindowRect(GetDesktopWindow(), &rect));
    printf(" %ld %ld %d\n", rect.left, rect.top, rect.right == GetSystemMetrics(SM_CXSCREEN));
    SetLastError(77);
    printf("find %d", FindWindowA("NoSuchClass", NULL) != NULL);
    printf(" %lu", GetLastError());
    SetLastError(77);
    printf(" %d", FindWindowW(NULL, L"no such window title") != NULL);
    printf(" %lu", GetLastError());
    SetLastError(77);
    printf(" %d", FindWindowExA(NULL, NULL, "NoSuchClass", NULL) != NULL);
    printf(" %lu\n", GetLastError());
    printf("cursor %d", GetCursorPos(&point));
    printf(" %d\n", point.x != -7);
    printf("input %d", GetLastInputInfo(&last));
    printf(" %d\n", GetTickCount() - last.dwTime < 1u << 31);
    SetLastError(77);
    printf("wrong %d", IsWindow((HWND)0x7fff1234));
    printf(" %lu", GetWindowThreadProcessId((HWND)0x7fff1234, NULL));
    printf(" %lu", GetLastError());
    printf(" %d", ShowWindow((HWND)0x7fff1234, SW_HIDE));
    printf(" %lu\n", GetLastError());
    format = RegisterClipboardFormatA("rdex own format");
    printf("format %d %d\n", format >= 0xc000, format == RegisterClipboardFormatW(L"RDEX OWN FORMAT"));
    printf("cursors %d %d", LoadCursorA(NULL, IDC_ARROW) != NULL, LoadCursorW(NULL, IDC_ARROW) == LoadCursorA(NULL, IDC_ARROW));
    printf(" %d\n", LoadIconA(NULL, IDI_APPLICATION) != NULL);
    printf("color %d\n", GetSysColor(COLOR_WINDOW) == 0xffffff);
    strings();
    return 0;
}
