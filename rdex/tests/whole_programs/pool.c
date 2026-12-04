/* Timers and waits of the thread pool, and completion ports. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>

static volatile LONG count;
static HANDLE done;

static VOID CALLBACK once(PTP_CALLBACK_INSTANCE instance, PVOID argument, PTP_TIMER timer) {
    printf("%s\n", (char *)argument);
    SetEvent(done);
}

static VOID CALLBACK often(PTP_CALLBACK_INSTANCE instance, PVOID argument, PTP_TIMER timer) {
    if (InterlockedIncrement(&count) == 3) {
        SetThreadpoolTimer(timer, NULL, 0, 0);
        SetEvent(done);
    }
}

static VOID CALLBACK queued(PVOID argument, BOOLEAN fired) {
    printf("%s %d\n", (char *)argument, fired);
    SetEvent(done);
}

static FILETIME after(int ms) {
    LARGE_INTEGER due;
    FILETIME time;
    due.QuadPart = ms * -10000LL;
    time.dwLowDateTime = due.LowPart;
    time.dwHighDateTime = due.HighPart;
    return time;
}

static void timers(void) {
    FILETIME due = after(20);
    PTP_TIMER timer = CreateThreadpoolTimer(once, "once", NULL);
    printf("set %d\n", IsThreadpoolTimerSet(timer));
    SetThreadpoolTimer(timer, &due, 0, 0);
    printf("set %d\n", IsThreadpoolTimerSet(timer));
    WaitForSingleObject(done, INFINITE);
    WaitForThreadpoolTimerCallbacks(timer, FALSE);
    printf("set %d\n", IsThreadpoolTimerSet(timer));
    due = after(100000);
    SetThreadpoolTimer(timer, &due, 0, 0);
    SetThreadpoolTimer(timer, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(timer, TRUE);
    CloseThreadpoolTimer(timer);
    timer = CreateThreadpoolTimer(often, NULL, NULL);
    due = after(0);
    SetThreadpoolTimer(timer, &due, 10, 0);
    WaitForSingleObject(done, INFINITE);
    WaitForThreadpoolTimerCallbacks(timer, TRUE);
    CloseThreadpoolTimer(timer);
    printf("count %ld\n", count);
}

static void queues(void) {
    HANDLE event = CreateEventA(NULL, FALSE, FALSE, NULL), timer, wait;
    printf("%d\n", CreateTimerQueueTimer(&timer, NULL, queued, "timer", 10, 0, WT_EXECUTEONLYONCE));
    WaitForSingleObject(done, INFINITE);
    printf("%d\n", DeleteTimerQueueTimer(NULL, timer, INVALID_HANDLE_VALUE));
    printf("%d\n", RegisterWaitForSingleObject(&wait, event, queued, "event", INFINITE, WT_EXECUTEONLYONCE));
    SetEvent(event);
    WaitForSingleObject(done, INFINITE);
    printf("%d\n", UnregisterWaitEx(wait, INVALID_HANDLE_VALUE));
    printf("%d\n", RegisterWaitForSingleObject(&wait, event, queued, "late", 10, WT_EXECUTEONLYONCE));
    WaitForSingleObject(done, INFINITE);
    printf("%d\n", UnregisterWaitEx(wait, INVALID_HANDLE_VALUE));
}

static DWORD WINAPI worker(LPVOID port) {
    for (;;) {
        DWORD size;
        ULONG_PTR key;
        OVERLAPPED *at;
        if (!GetQueuedCompletionStatus(port, &size, &key, &at, INFINITE)) return 1;
        if (!key) return 2;
        printf("%lu %lu %lu\n", size, (DWORD)key, (DWORD)(ULONG_PTR)at);
        SetEvent(done);
    }
}

static void ports(void) {
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1), thread;
    DWORD size = 5, code;
    ULONG_PTR key = 5;
    OVERLAPPED *at = (OVERLAPPED *)5;
    SetLastError(0);
    printf("%d", GetQueuedCompletionStatus(port, &size, &key, &at, 0));
    printf(" %lu %lu %d\n", GetLastError(), size, at == NULL);
    printf("%d\n", PostQueuedCompletionStatus(port, 1, 2, (OVERLAPPED *)3));
    printf("%d\n", PostQueuedCompletionStatus(port, 4, 5, NULL));
    printf("%d", GetQueuedCompletionStatus(port, &size, &key, &at, 0));
    printf(" %lu %lu %lu\n", size, (DWORD)key, (DWORD)(ULONG_PTR)at);
    printf("%d", GetQueuedCompletionStatus(port, &size, &key, &at, 10));
    printf(" %lu %lu %lu\n", size, (DWORD)key, (DWORD)(ULONG_PTR)at);
    thread = CreateThread(NULL, 0, worker, port, 0, NULL);
    PostQueuedCompletionStatus(port, 7, 8, (OVERLAPPED *)9);
    WaitForSingleObject(done, INFINITE);
    PostQueuedCompletionStatus(port, 0, 0, NULL);
    WaitForSingleObject(thread, INFINITE);
    GetExitCodeThread(thread, &code);
    printf("code %lu\n", code);
    printf("close %d\n", CloseHandle(port));
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    done = CreateEventA(NULL, FALSE, FALSE, NULL);
    timers();
    queues();
    ports();
    return 0;
}
