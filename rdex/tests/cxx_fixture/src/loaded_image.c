/* The loaded-image oracle's own DLL (task ARCH-AUDIT-2a0,
 * `tests/loaded_image_host_oracle.rs`): one module this test builds that is
 * sure to carry each structure the loader writes into after mapping — an
 * import address table, a delay-load import that has been resolved
 * (`rdex_call_delay` goes through the delay-load helper, which writes the
 * delay IAT slot and the module handle), a static TLS block (its index
 * slot), the `/GS` cookie and Control Flow Guard's check pointer
 * (`/guard:cf` instruments the indirect call in `rdex_indirect`).
 *
 * Built with `/DELAYLOAD:version.dll version.lib delayimp.lib`.
 *
 * `rdex_hold` is the WoW64 leg's entry: `SysWOW64\rundll32.exe
 * loaded_image.dll,rdex_hold <ready> <done> <dll>...` resolves the delay
 * import, loads each `<dll>`, sets the event `<ready>` and waits at most two
 * minutes for `<done>`, so a parent that dies leaves no process behind for
 * long. */

#include <windows.h>

__declspec(thread) int rdex_tls_value = 0x1234;

__declspec(dllexport) DWORD rdex_call_delay(void)
{
    DWORD handle = 0;
    return GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\kernel32.dll", &handle);
}

__declspec(dllexport) int rdex_tls_read(void)
{
    return rdex_tls_value;
}

typedef int (*rdex_thunk)(void);

__declspec(dllexport) int rdex_indirect(rdex_thunk thunk)
{
    return thunk();
}

__declspec(dllexport) int rdex_buffer(const char *text)
{
    char buffer[64];
    lstrcpynA(buffer, text, sizeof buffer);
    return lstrlenA(buffer);
}

#ifdef _M_IX86
#pragma comment(linker, "/EXPORT:rdex_hold=_rdex_hold@16")
#endif

/* The next space-separated word of `*cursor`, NUL-terminated in place. */
static char *next_word(char **cursor)
{
    char *start = *cursor;
    while (*start == ' ')
        start++;
    if (*start == 0)
        return NULL;
    char *end = start;
    while (*end != 0 && *end != ' ')
        end++;
    if (*end != 0)
        *end++ = 0;
    *cursor = end;
    return start;
}

/* Task ARCH-AUDIT-2a1, the cross-capture oracle (`cross_capture_host_oracle.rs`):
 * sixty-four bytes of `.rdata` whose middle sixteen `rdex_park` inverts behind
 * `VirtualProtect` — the positive control, a read-only change no loader table
 * explains — exported so the oracle finds their RVA. */
__declspec(dllexport) const unsigned char rdex_rdata_mark[64] = {
    0x52, 0x44, 0x45, 0x58, 0x2d, 0x32, 0x61, 0x31, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
};

/* Heap objects the snapshot's heaps legs (task 2b) will find. */
static void *rdex_heap_objects[8];

#ifdef _M_IX86
#pragma comment(linker, "/EXPORT:rdex_park=_rdex_park@16")
#endif

/* F3's opt-in offset witnesses must own their data, not borrow the ambient
 * desktop's population. These objects are made once before ready and held
 * unchanged until the process exits. No window is shown, no churn thread
 * runs, and 4,160 objects remain below the default 10,000 USER quota.
 * Resolve dynamically: the other consumers of this source need no new
 * linker library and do not opt in. The parent owns and reaps this child;
 * process teardown releases every USER object, including on failure. */
static void rdex_populate_gui(void)
{
    typedef HMENU(WINAPI *create_menu_fn)(void);
    typedef BOOL(WINAPI *append_menu_fn)(HMENU, UINT, UINT_PTR, LPCWSTR);
    typedef HWND(WINAPI *create_window_fn)(DWORD, LPCWSTR, LPCWSTR, DWORD,
                                         int, int, int, int, HWND, HMENU,
                                         HINSTANCE, LPVOID);
    static HMENU menus[4096];
    static HWND windows[64];
    HMODULE user = LoadLibraryA("user32.dll");
    if (user == NULL)
        ExitProcess(8);
    create_menu_fn create_menu = (create_menu_fn)GetProcAddress(user, "CreatePopupMenu");
    append_menu_fn append_menu = (append_menu_fn)GetProcAddress(user, "AppendMenuW");
    create_window_fn create_window = (create_window_fn)GetProcAddress(user, "CreateWindowExW");
    if (create_menu == NULL || append_menu == NULL || create_window == NULL)
        ExitProcess(8);
    for (int i = 0; i < 64; i++) {
        /* No WS_VISIBLE and no ShowWindow. The system STATIC class needs
         * no registration or application window procedure. */
        windows[i] = create_window(0, L"STATIC", L"", WS_POPUP,
                                   0, 0, 1, 1, NULL, NULL, NULL, NULL);
        if (windows[i] == NULL)
            ExitProcess(8);
    }
    for (int i = 0; i < 4096; i++) {
        WCHAR text[513];
        /* Nonperiodic per-object text: identical strings or repeated
         * all-zero pages would be poor page-offset discriminators. */
        unsigned long state = 0x9e3779b9UL ^ (unsigned long)(i + 1);
        for (int j = 0; j < 512; j++) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            text[j] = (WCHAR)(0x100 + state % 0x7000);
        }
        text[512] = 0;
        menus[i] = create_menu();
        if (menus[i] == NULL || !append_menu(menus[i], MF_STRING, (UINT_PTR)(i + 1), text))
            ExitProcess(8);
    }
}

/* The cross-capture oracle's entry: `rundll32 loaded_image.dll,rdex_park
 * <ready> <done> <dll>...` does what `rdex_hold` does, then allocates a few
 * heap objects, inverts `rdex_rdata_mark[16..32]` behind `VirtualProtect`,
 * sets `<ready>` and waits at most two minutes for `<done>`. */
__declspec(dllexport) void CALLBACK rdex_park(HWND window, HINSTANCE instance, LPSTR line, int show)
{
    (void)window;
    (void)instance;
    (void)show;
    char *cursor = line;
    char *ready_name = next_word(&cursor);
    char *done_name = next_word(&cursor);
    if (ready_name == NULL || done_name == NULL)
        ExitProcess(2);
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    HANDLE done = OpenEventA(SYNCHRONIZE, FALSE, done_name);
    if (ready == NULL || done == NULL)
        ExitProcess(3);
    if (rdex_call_delay() == 0)
        ExitProcess(4);
    char *dll;
    int populate_gui = 0;
    while ((dll = next_word(&cursor)) != NULL) {
        if (lstrcmpA(dll, "--xcap-populate-gui") == 0) {
            populate_gui = 1;
            continue;
        }
        if (LoadLibraryA(dll) == NULL)
            ExitProcess(5);
    }
    if (populate_gui)
        rdex_populate_gui();
    for (int i = 0; i < 8; i++) {
        rdex_heap_objects[i] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x40 + 0x10 * i);
        if (rdex_heap_objects[i] == NULL)
            ExitProcess(6);
    }
    DWORD old = 0;
    unsigned char *mark = (unsigned char *)rdex_rdata_mark;
    if (!VirtualProtect(mark + 16, 16, PAGE_READWRITE, &old))
        ExitProcess(7);
    for (int i = 16; i < 32; i++)
        mark[i] = (unsigned char)~mark[i];
    VirtualProtect(mark + 16, 16, old, &old);
    SetEvent(ready);
    WaitForSingleObject(done, 120000);
}

__declspec(dllexport) void CALLBACK rdex_hold(HWND window, HINSTANCE instance, LPSTR line, int show)
{
    (void)window;
    (void)instance;
    (void)show;
    char *cursor = line;
    char *ready_name = next_word(&cursor);
    char *done_name = next_word(&cursor);
    if (ready_name == NULL || done_name == NULL)
        ExitProcess(2);
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    HANDLE done = OpenEventA(SYNCHRONIZE, FALSE, done_name);
    if (ready == NULL || done == NULL)
        ExitProcess(3);
    if (rdex_call_delay() == 0)
        ExitProcess(4);
    char *dll;
    while ((dll = next_word(&cursor)) != NULL) {
        if (LoadLibraryA(dll) == NULL)
            ExitProcess(5);
    }
    SetEvent(ready);
    WaitForSingleObject(done, 120000);
}
