/* An exception in a window's procedure, and who catches it. */
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
#pragma comment(lib, "user32")

static jmp_buf out;

static LRESULT CALLBACK procedure(HWND window, UINT kind, WPARAM wide, LPARAM narrow) {
    if (kind == 0x401) {
        __try {
            *(volatile int *)wide = 1;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("inside %lx\n", GetExceptionCode());
        }
        return 5;
    }
    if (kind == 0x402) *(volatile int *)wide = 1;
    if (kind == 0x403) longjmp(out, 3);
    return DefWindowProcA(window, kind, wide, narrow);
}

int main(void) {
    WNDCLASSA class = {0};
    HWND window;
    int i;
    class.lpfnWndProc = procedure;
    class.lpszClassName = "own class";
    RegisterClassA(&class);
    window = CreateWindowExA(0, "own class", "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    printf("%d\n", (int)SendMessageA(window, 0x401, 0, 0));
    fflush(stdout);
    for (i = 0; i < 3; i++) {
        __try {
            SendMessageA(window, 0x402, 0, 0);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("outside %lx\n", GetExceptionCode());
        }
    }
    if (!setjmp(out)) SendMessageA(window, 0x403, 0, 0);
    else printf("jumped\n");
    printf("%d\n", (int)SendMessageA(window, 0x401, 0, 0));
    return 0;
}
