/* Which functions called this one. */
#include <windows.h>
#include <stdio.h>

static void *frames[62];
static ULONG sum;

__declspec(noinline) static int own(int skip, int count) {
    return CaptureStackBackTrace(skip, count, frames, &sum);
}

__declspec(noinline) static int caller(int skip, int count) {
    char room[64];
    int found = own(skip, count);
    room[0] = (char)found;
    return found + room[0] - (char)found;
}

static int inside(void *at, void *function) {
    return (char *)at > (char *)function && (char *)at < (char *)function + 1000;
}

int main(void) {
    int found = caller(0, 3);
    printf("%d %d %d %d", found, inside(frames[0], (void *)own), inside(frames[1], (void *)caller), inside(frames[2], (void *)main));
    printf(" %d\n", sum == (ULONG)((ULONG_PTR)frames[0] + (ULONG_PTR)frames[1] + (ULONG_PTR)frames[2]));
    found = caller(1, 1);
    printf("%d %d\n", found, inside(frames[0], (void *)caller));
    found = caller(0, 62);
    printf("%d %d\n", found > 3, inside(frames[2], (void *)main));
    printf("%d\n", caller(60, 2));
    printf("%d\n", caller(0, 0));
    return 0;
}
