/* Breakpoints a program raises itself, and the end it makes on purpose. */
#include <windows.h>
#include <intrin.h>
#include <stdio.h>

static int seen(EXCEPTION_POINTERS *p) {
    EXCEPTION_RECORD *r = p->ExceptionRecord;
    printf("code %lx, flags %lx, %lu parameters, first %d\n", r->ExceptionCode, r->ExceptionFlags,
           r->NumberParameters, r->NumberParameters ? (int)r->ExceptionInformation[0] : -1);
#ifdef _WIN64
    printf("there %d\n", p->ContextRecord->Rip == (ULONG_PTR)r->ExceptionAddress);
#else
    printf("there %d\n", p->ContextRecord->Eip == (ULONG_PTR)r->ExceptionAddress);
#endif
    return EXCEPTION_EXECUTE_HANDLER;
}

static LONG CALLBACK over(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    printf("over it\n");
#ifdef _WIN64
    p->ContextRecord->Rip++;
#else
    p->ContextRecord->Eip++;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

int main(void) {
    void *handler;
    setvbuf(stdout, NULL, _IONBF, 0);
    __try {
        DebugBreak();
        printf("not here\n");
    } __except (seen(GetExceptionInformation())) {
        printf("caught\n");
    }
    __try {
        __debugbreak();
        printf("not here\n");
    } __except (seen(GetExceptionInformation())) {
        printf("caught\n");
    }
    handler = AddVectoredExceptionHandler(1, over);
    DebugBreak();
    printf("after it\n");
    __debugbreak();
    printf("after it\n");
    RemoveVectoredExceptionHandler(handler);
    return 0;
}
