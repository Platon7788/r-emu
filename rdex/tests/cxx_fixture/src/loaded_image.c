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
