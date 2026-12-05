/* A program with windows: classes, messages, timers and texts. The messages that depend on the
   machine's screen are not printed. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32")

#ifndef _WIN64
#define SetWindowLongPtrA SetWindowLongA
#define GetWindowLongPtrA GetWindowLongA
#endif

static int quiet, refuses_first, refuses_second;

static int is_printed(UINT kind) {
    static const UINT kinds[] = {1, 2, 3, 5, 0x10, 0xc, 0xd, 0xe, 0x18, 0x81, 0x82, 0x83, 0x90, 0x210, 0x113, 0x401, 0x402, 0x403, 0x404};
    int i;
    for (i = 0; i < sizeof kinds / sizeof *kinds; i++) if (kinds[i] == kind) return !quiet;
    return 0;
}

static DWORD WINAPI work(void *argument) {
    *(int *)argument = 55;
    return 5;
}

static LRESULT CALLBACK procedure(HWND window, UINT kind, WPARAM wide, LPARAM narrow) {
    if (is_printed(kind) && (kind != WM_NCCALCSIZE || !wide)) printf("<%x", kind);
    if (kind == WM_NCCREATE && !quiet) {
        CREATESTRUCTA *made = (CREATESTRUCTA *)narrow;
        printf(" %d %d %d %d", made->cx, made->cy, made->x, made->y);
        printf(" %s %s %d %08lx %lx", made->lpszName, made->lpszClass, (int)(size_t)made->lpCreateParams, made->style, made->dwExStyle);
    }
    if ((kind == WM_SIZE || kind == WM_MOVE) && !quiet) printf(" %d %d", LOWORD(narrow), HIWORD(narrow));
    if (kind == WM_NCCREATE && refuses_first) return 0;
    if (kind == WM_CREATE && refuses_second) return -1;
    if (kind == 0x401) {
        /* It waits for another thread, in the middle of a message. */
        int value = 0;
        HANDLE thread = CreateThread(NULL, 0, work, &value, 0, NULL);
        printf(" wait %lu", WaitForSingleObject(thread, INFINITE));
        printf(" %d", value);
        CloseHandle(thread);
        return 77;
    }
    if (kind == 0x402) return SendMessageA(window, 0x403, wide + 1, narrow) + 1;
    if (kind == 0x403) return wide * 10 + narrow;
    if (kind == WM_DESTROY) PostQuitMessage(9);
    return DefWindowProcA(window, kind, wide, narrow);
}

static WNDPROC before;

static LRESULT CALLBACK around(HWND window, UINT kind, WPARAM wide, LPARAM narrow) {
    if (kind == 0x403) printf("(around)");
    return CallWindowProcA(before, window, kind, wide, narrow);
}

static void CALLBACK ring(HWND window, UINT kind, UINT_PTR number, DWORD time) {
    printf("ring %d %x %d\n", window == NULL, kind, number != 0);
}

static HWND make(const char *what, DWORD style, HWND parent) {
    HWND window;
    printf("%s: ", what);
    SetLastError(77);
    window = CreateWindowExA(0, "own class", "title", style, 10, 20, 300, 200, parent, NULL, GetModuleHandleA(NULL), (void *)0x1234);
    printf(" %d\n", window != NULL);
    return window;
}

static BOOL CALLBACK count(HWND window, LPARAM to) {
    ++*(int *)to;
    return TRUE;
}

static BOOL CALLBACK look(HWND window, LPARAM to) {
    char name[50] = "";
    GetClassNameA(window, name, sizeof name);
    if (strcmp(name, "own class")) return TRUE;
    *(HWND *)to = window;
    return FALSE;
}

static void facts(HWND window) {
    RECT all, inside;
    GetWindowRect(window, &all);
    GetClientRect(window, &inside);
    printf("%ld %ld %ld %ld, %ld %ld", all.left, all.top, all.right, all.bottom, inside.right, inside.bottom);
    printf(", %lx %lx", GetWindowLongA(window, GWL_STYLE), GetWindowLongA(window, GWL_EXSTYLE));
    printf(", %d %d %d\n", IsWindow(window), IsWindowVisible(window), GetWindowThreadProcessId(window, NULL) == GetCurrentThreadId());
}

static void classes(void) {
    WNDCLASSEXA class = {sizeof class};
    WNDCLASSA old = {0}, found;
    ATOM atom;
    old.lpfnWndProc = procedure;
    old.hInstance = GetModuleHandleA(NULL);
    old.lpszClassName = "own class";
    old.cbWndExtra = 16;
    atom = RegisterClassA(&old);
    printf("class %d", atom >= 0xc000);
    printf(" %d", RegisterClassA(&old));
    printf(" %lu", GetLastError());
    printf(" %d", GetClassInfoA(old.hInstance, "OWN CLASS", &found) != 0);
    printf(" %d %d", found.cbWndExtra, found.lpfnWndProc == procedure);
    class.lpfnWndProc = DefWindowProcA;
    class.hInstance = old.hInstance;
    class.lpszClassName = "plain class";
    printf(" %d", RegisterClassExA(&class) != 0);
    class.cbSize = 5;
    printf(" %d", RegisterClassExA(&class));
    printf(" %lu\n", GetLastError());
}

static void answers(HWND window) {
    char text[20] = "old";
    printf("send %d\n", (int)SendMessageA(window, 0x402, 5, 3));
    printf("wait %d\n", (int)SendMessageA(window, 0x401, 0, 0));
    before = (WNDPROC)SetWindowLongPtrA(window, GWLP_WNDPROC, (LONG_PTR)around);
    printf("around %d\n", (int)SendMessageA(window, 0x403, 5, 3));
    SetWindowLongPtrA(window, GWLP_WNDPROC, (LONG_PTR)before);
    printf("text %d", SetWindowTextA(window, "other title"));
    printf(" %d", GetWindowTextA(window, text, 6));
    printf(" %s", text);
    printf(" %d\n", GetWindowTextLengthA(window));
    SetLastError(0);
    printf("data %d", (int)SetWindowLongPtrA(window, GWLP_USERDATA, 5));
    printf(" %d", (int)GetWindowLongPtrA(window, GWLP_USERDATA));
    printf(" %ld %ld", SetWindowLongA(window, 4, -6), GetWindowLongA(window, 4));
    printf(" %ld", GetWindowLongA(window, 14));
    printf(" %lu\n", GetLastError());
    printf("move %d\n", MoveWindow(window, 15, 25, 310, 210, FALSE));
    printf("place %d\n", SetWindowPos(window, NULL, 1, 2, 320, 220, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    facts(window);
}

static void queue(HWND window) {
    MSG message;
    UINT_PTR number;
    int i, got;
    quiet = 1;
    while (PeekMessageA(&message, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&message);
    quiet = 0;
    PostQuitMessage(7);
    PostMessageA(window, 0x404, 1, 2);
    PostMessageA(NULL, 0x405, 3, 4);
    PostThreadMessageA(GetCurrentThreadId(), 0x406, 5, 6);
    SetTimer(window, 3, 10, NULL);
    number = SetTimer(NULL, 0, 10, ring);
    Sleep(60);
    printf("peek %d", PeekMessageA(&message, NULL, 0x405, 0x406, PM_NOREMOVE));
    printf(" %x\n", message.message);
    for (i = 0; i < 6;) {
        got = GetMessageA(&message, NULL, 0, 0);
        /* Windows has some of its own. */
        if (message.message < 0x400 && message.message != WM_TIMER && message.message != WM_QUIT) continue;
        printf("got %d %x %d %d %d\n", got, message.message, message.hwnd == window, message.message == WM_TIMER ? 0 : (int)message.wParam, message.message == WM_TIMER ? 0 : (int)message.lParam);
        TranslateMessage(&message);
        if (message.message == WM_TIMER && message.hwnd == NULL) DispatchMessageA(&message);
        i++;
    }
    printf("kill %d", KillTimer(window, 3));
    printf(" %d", KillTimer(window, 3));
    printf(" %d\n", KillTimer(NULL, number));
}

static void others(HWND window) {
    HWND found = NULL;
    int all = 0;
    printf("each %d", EnumWindows(count, (LPARAM)&all));
    printf(" %d", all > 2);
    printf(" %d", EnumWindows(look, (LPARAM)&found));
    printf(" %d", found == window);
    printf(" %d", FindWindowA("own class", NULL) == window);
    printf(" %d", FindWindowA(NULL, "other title") == window);
    printf(" %d", FindWindowA("Shell_TrayWnd", NULL) != NULL);
    all = 0;
    printf(" %d", EnumThreadWindows(GetCurrentThreadId(), look, (LPARAM)&found));
    printf(" %d\n", found == window);
}

int main(void) {
    HWND window, child, gone;
    MSG message;
    classes();
    window = make("messages only", 0, HWND_MESSAGE);
    printf("destroy %d\n", DestroyWindow(window));
    refuses_first = 1;
    make("refused first", 0, HWND_MESSAGE);
    refuses_first = 0, refuses_second = 1;
    make("refused", 0, HWND_MESSAGE);
    refuses_second = 0;
    window = make("popup", WS_POPUP, NULL);
    facts(window);
    child = make("child", WS_CHILD, window);
    facts(child);
    printf("parent %d %d\n", GetParent(child) == window, IsChild(window, child));
    printf("destroy %d", DestroyWindow(window));
    printf(" %d\n", IsWindow(child));
    gone = make("bordered", WS_POPUP | WS_CAPTION, NULL);
    facts(gone);
    DestroyWindow(gone);
    window = make("plain", WS_OVERLAPPEDWINDOW, NULL);
    facts(window);
    answers(window);
    others(window);
    queue(window);
    printf("close %d", (int)SendMessageA(window, WM_CLOSE, 0, 0));
    printf(" %d\n", IsWindow(window));
    while (GetMessageA(&message, NULL, 0, 0) > 0) DispatchMessageA(&message);
    printf("quit %x %d\n", message.message, (int)message.wParam);
    window = CreateWindowExA(0, "plain class", "by Windows", 0, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    printf("plain %d", window != NULL);
    printf(" %d\n", GetWindowTextLengthA(window));
    DestroyWindow(window);
    SetLastError(77);
    printf("gone %d", DestroyWindow(window));
    printf(" %lu", GetLastError());
    printf(" %d", UnregisterClassA("own class", GetModuleHandleA(NULL)));
    printf(" %d", UnregisterClassA("own class", GetModuleHandleA(NULL)));
    printf(" %lu", GetLastError());
    printf(" %d", CreateWindowExA(0, "own class", "", 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL) != NULL);
    printf(" %lu\n", GetLastError());
    SetLastError(77);
    printf("send %d", (int)SendMessageA((HWND)0x7777777, WM_USER, 0, 0));
    printf(" %lu", GetLastError());
    printf(" %d", PostMessageA((HWND)0x7777777, WM_USER, 0, 0));
    printf(" %lu", GetLastError());
    printf(" %d", PostThreadMessageA(77777, WM_USER, 0, 0));
    printf(" %lu\n", GetLastError());
    return 0;
}
