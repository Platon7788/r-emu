/* A library of `library_user.c`, with the C runtime inside it. */
#include <windows.h>
#include <stdio.h>

__declspec(dllexport) int shared = 5;
static const char *started = "not started";
static int (*callback)(int);

__declspec(dllexport) const char *state(void) {
    return started;
}

__declspec(dllexport) int __stdcall twice(int value) {
    return value * 2 + shared;
}

__declspec(dllexport) void set_callback(int (*function)(int)) {
    callback = function;
}

__declspec(dllexport) int call_back(int value) {
    return callback(value) + 1;
}

__declspec(dllexport) void fail(void) {
    RaiseException(0xE0001234, 0, 0, NULL);
}

/* Its own copy of the runtime formats this. */
__declspec(dllexport) int format(char *out, size_t size, double value) {
    return snprintf(out, size, "<%.3f>", value);
}

static __declspec(thread) int own = 3;

__declspec(dllexport) int next_own(void) {
    return ++own;
}

static void NTAPI callback_of_thread(void *module, DWORD reason, void *reserved) {
    char text[] = "library's callback 0\r\n";
    DWORD written;
    text[19] = (char)('0' + reason);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, 22, &written, NULL);
}

#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:own_callback")
#pragma const_seg(".CRT$XLF")
const PIMAGE_TLS_CALLBACK own_callback = callback_of_thread;
#pragma const_seg()
#else
#pragma comment(linker, "/INCLUDE:_own_callback")
#pragma data_seg(".CRT$XLF")
PIMAGE_TLS_CALLBACK own_callback = callback_of_thread;
#pragma data_seg()
#endif

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, void *reserved) {
    static char text[64];
    own += 10;
    if (reason == DLL_THREAD_ATTACH || reason == DLL_THREAD_DETACH) {
        callback_of_thread(module, reason + 2, reserved);
    } else if (reason == DLL_PROCESS_ATTACH) {
        snprintf(text, sizeof text, "started, %s, %s", reserved ? "static" : "dynamic",
                 module == GetModuleHandleW(L"library.dll") ? "found" : "not found");
        started = text;
        shared = 7;
    } else if (reason == DLL_PROCESS_DETACH) {
        printf("the end, %s\n", reserved ? "of the program" : "of the library");
    }
    return TRUE;
}
