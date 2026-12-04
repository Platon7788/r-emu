/* The destructors of fibre-local slots. */
#include <windows.h>
#include <stdio.h>

static DWORD slot;

static void WINAPI ended(void *value) {
    printf("ended %s, the slot has %s\n", (const char *)value,
           FlsGetValue(slot) ? "a value" : "none");
    SetLastError(5);
}

int main(void) {
    slot = FlsAlloc(ended);
    FlsSetValue(slot, "one");
    SetLastError(3);
    printf("freed %d\n", FlsFree(slot));
    printf("error %lu\n", GetLastError());
    printf("freed %d\n", FlsFree(slot));
    slot = FlsAlloc(ended);
    printf("freed without a value %d\n", FlsFree(slot));
    slot = FlsAlloc(NULL);
    FlsSetValue(slot, "two");
    printf("freed without a destructor %d\n", FlsFree(slot));
    return 0;
}
