/* What is called when the program ends, and in which order. */
#include <windows.h>
#include <stdlib.h>
#include <string.h>

static void say(const char *text) {
    DWORD count;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, (DWORD)strlen(text), &count, NULL);
}

static DWORD first, second, third;

static void NTAPI told(void *module, DWORD reason, void *rest) {
    if (reason == DLL_THREAD_ATTACH) say("a thread starts\r\n");
    if (reason == DLL_THREAD_DETACH) say("a thread ends\r\n");
    if (reason != DLL_THREAD_ATTACH) say(FlsGetValue(first) ? "thread-local, kept\r\n" : "thread-local\r\n");
}

#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK callback = told;
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used /INCLUDE:callback")
#else
#pragma comment(linker, "/INCLUDE:__tls_used /INCLUDE:_callback")
#endif

static void WINAPI ended(void *value) {
    say((char *)value);
    say(FlsGetValue(first) ? "  first is there\r\n" : "  first is gone\r\n");
    /* Another value for a slot that had its turn, or did not yet. */
    if (value == (void *)"one\r\n" || !strcmp(value, "one\r\n")) FlsSetValue(third, "three again\r\n");
}

static void at_exit(void) {
    say("at exit\r\n");
}

static DWORD WINAPI thread(void *argument) {
    FlsSetValue(first, "one of a thread\r\n");
    FlsSetValue(second, "two of a thread\r\n");
    return 0;
}

int main(void) {
    first = FlsAlloc(ended);
    second = FlsAlloc(ended);
    third = FlsAlloc(ended);
    FlsAlloc(ended);
    FlsSetValue(first, "one\r\n");
    FlsSetValue(second, "two\r\n");
    FlsSetValue(third, "three\r\n");
    atexit(at_exit);
    WaitForSingleObject(CreateThread(NULL, 0, thread, NULL, 0, NULL), INFINITE);
    return 0;
}
