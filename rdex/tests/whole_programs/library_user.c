/* A program that uses a library of its own. */
#include <windows.h>
#include <stdio.h>

__declspec(dllimport) int next_own(void);
__declspec(dllimport) extern int shared;
__declspec(dllimport) const char *state(void);
__declspec(dllimport) int __stdcall twice(int value);
__declspec(dllimport) void set_callback(int (*function)(int));
__declspec(dllimport) int call_back(int value);
__declspec(dllimport) void fail(void);
__declspec(dllimport) int format(char *out, size_t size, double value);

static int triple(int value) {
    return value * 3;
}

static DWORD WINAPI in_thread(void *argument) {
    return next_own();
}

int main(void) {
    DWORD code;
    HANDLE thread = CreateThread(NULL, 0, in_thread, NULL, 0, NULL);
    WaitForSingleObject(thread, INFINITE);
    GetExitCodeThread(thread, &code);
    printf("thread %lu\n", code);
    printf("%d", next_own());
    printf(" %d\n", next_own());
    char text[32];
    int length;
    HMODULE library = GetModuleHandleW(L"LIBRARY");
    printf("%s\n", state());
    printf("%d %d\n", shared, twice(10));
    shared = 1;
    printf("%d\n", twice(10));
    set_callback(triple);
    printf("%d\n", call_back(5));
    length = format(text, sizeof text, 2.5);
    printf("%d %s\n", length, text);
    printf("%d\n", GetProcAddress(library, "state") == (FARPROC)state);
    printf("%d %lu\n", GetProcAddress(library, "none") == NULL, GetLastError());
    printf("%d\n", LoadLibraryW(L"library.dll") == library);
    __try {
        fail();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("%lx\n", GetExceptionCode());
    }
    return 3;
}
