/* Threads that wait for each other, with everything there is to wait for. */
#include <windows.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>

#pragma comment(lib, "synchronization")

static CRITICAL_SECTION section;
static SRWLOCK lock = SRWLOCK_INIT;
static CONDITION_VARIABLE changed = CONDITION_VARIABLE_INIT;
static CONDITION_VARIABLE section_changed = CONDITION_VARIABLE_INIT;
static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
static HANDLE turn[2], mutex, semaphore;
static int count, queue, sum;
static volatile LONG flag, word;
static __declspec(thread) int own = 7;
static DWORD slot, fls;

static VOID WINAPI ended(void *value) { printf("slot %d ended\n", *(int *)value); }

static DWORD WINAPI plain(void *argument) {
    int value = own++;
    SetLastError(5);
    return (DWORD)(ULONG_PTR)argument + value;
}

static DWORD WINAPI ping(void *argument) {
    int i, me = (int)(ULONG_PTR)argument;
    for (i = 0; i < 3; i++) {
        WaitForSingleObject(turn[me], INFINITE);
        printf("%s %d\n", me ? "pong" : "ping", i);
        SetEvent(turn[!me]);
    }
    return me;
}

static unsigned __stdcall adds(void *argument) {
    int i, seen;
    for (i = 0; i < 200; i++) {
        EnterCriticalSection(&section);
        seen = count;
        if (i % 50 == 0) Sleep(0);
        count = seen + 1;
        LeaveCriticalSection(&section);
        AcquireSRWLockExclusive(&lock);
        seen = sum;
        if (i % 50 == 0) SwitchToThread();
        sum = seen + 2;
        ReleaseSRWLockExclusive(&lock);
    }
    _endthreadex(3);
    return 0;
}

static DWORD WINAPI consumes(void *argument) {
    int i, taken = 0;
    for (i = 0; i < 5; i++) {
        AcquireSRWLockExclusive(&lock);
        while (!queue) SleepConditionVariableSRW(&changed, &lock, INFINITE, 0);
        queue--;
        taken++;
        ReleaseSRWLockExclusive(&lock);
        EnterCriticalSection(&section);
        count++;
        LeaveCriticalSection(&section);
        WakeAllConditionVariable(&section_changed);
    }
    return taken;
}

static DWORD WINAPI owner(void *argument) {
    WaitForSingleObject(mutex, INFINITE);
    if (argument) ExitThread(9);
    SetEvent(turn[0]);
    WaitForSingleObject(turn[1], INFINITE);
    ReleaseMutex(mutex);
    return 0;
}

static DWORD WINAPI spins(void *argument) {
    while (!flag) {
    }
    return 4;
}

static DWORD WINAPI sleeps(void *argument) {
    Sleep(2);
    flag = 1;
    return 5;
}

static DWORD WINAPI holds(void *argument) {
    static int value = 12;
    TlsSetValue(slot, &value);
    FlsSetValue(fls, &value);
    SetEvent(turn[0]);
    WaitForSingleObject(turn[1], INFINITE);
    return TlsGetValue(slot) == NULL;
}

static DWORD WINAPI values(void *argument) {
    static int value = 11;
    int before = TlsGetValue(slot) == NULL && FlsGetValue(fls) == NULL;
    TlsSetValue(slot, &value);
    FlsSetValue(fls, &value);
    return before;
}

static BOOL CALLBACK first(INIT_ONCE *at, void *argument, void **context) {
    printf("once\n");
    return TRUE;
}

static DWORD WINAPI waits_on_word(void *argument) {
    LONG before = 0;
    InitOnceExecuteOnce(&once, first, NULL, NULL);
    while (word == before) WaitOnAddress(&word, &before, 4, INFINITE);
    return word;
}

static DWORD WINAPI ends(void *argument) {
    Sleep(10);
    exit(6);
}

static VOID CALLBACK work(PTP_CALLBACK_INSTANCE instance, void *argument, PTP_WORK own) {
    InterlockedAdd(&word, *(int *)argument);
}

static VOID CALLBACK callback(PTP_CALLBACK_INSTANCE instance, void *argument) {
    ReleaseSemaphore(argument, 1, NULL);
}

static DWORD WINAPI item(void *argument) {
    ReleaseSemaphore(argument, 1, NULL);
    return 0;
}

static void pool(HANDLE *threads) {
    static int step = 2;
    PTP_WORK own = CreateThreadpoolWork(work, &step, NULL);
    int i;
    word = 0;
    for (i = 0; i < 5; i++) SubmitThreadpoolWork(own);
    WaitForThreadpoolWorkCallbacks(own, FALSE);
    CloseThreadpoolWork(own);
    printf("pool %ld", word);
    printf(", %d", TrySubmitThreadpoolCallback(callback, semaphore, NULL));
    printf(" %d", QueueUserWorkItem(item, semaphore, 0));
    for (i = 0; i < 2; i++) printf(" %lu", WaitForSingleObject(semaphore, INFINITE));
    printf("\n");
}

static DWORD finish(const char *what, HANDLE thread) {
    DWORD code = 0, waited = WaitForSingleObject(thread, INFINITE);
    GetExitCodeThread(thread, &code);
    printf("%s: %lu, code %lu\n", what, waited, code);
    CloseHandle(thread);
    return code;
}

int main(void) {
    HANDLE threads[4];
    DWORD id, code, i;
    LONG before = 0;
    InitializeCriticalSection(&section);
    mutex = CreateMutexW(NULL, FALSE, NULL);
    semaphore = CreateSemaphoreW(NULL, 0, 5, NULL);
    turn[0] = CreateEventW(NULL, FALSE, TRUE, NULL);
    turn[1] = CreateEventW(NULL, FALSE, FALSE, NULL);

    own = 1;
    SetLastError(77);
    threads[0] = CreateThread(NULL, 0, plain, (void *)100, CREATE_SUSPENDED, &id);
    GetExitCodeThread(threads[0], &code);
    printf("%lu, %d %d\n", code, id == GetThreadId(threads[0]), id != GetCurrentThreadId());
    printf("suspended: %lu\n", WaitForSingleObject(threads[0], 20));
    printf("resumed %lu", ResumeThread(threads[0]));
    printf(" error %d\n", GetLastError() != 5);
    finish("plain", threads[0]);
    printf("own %d\n", own);

    for (i = 0; i < 2; i++) threads[i] = CreateThread(NULL, 0, ping, (void *)(ULONG_PTR)i, 0, NULL);
    printf("all: %lu\n", WaitForMultipleObjects(2, threads, TRUE, INFINITE));
    for (i = 0; i < 2; i++) finish("ping", threads[i]);

    for (i = 0; i < 4; i++) threads[i] = (HANDLE)_beginthreadex(NULL, 0, adds, NULL, 0, NULL);
    for (i = 0; i < 4; i++) finish("adds", threads[i]);
    printf("count %d, sum %d\n", count, sum);

    count = 0;
    for (i = 0; i < 2; i++) threads[i] = CreateThread(NULL, 0, consumes, NULL, 0, NULL);
    for (i = 0; i < 10; i++) {
        AcquireSRWLockExclusive(&lock);
        queue++;
        ReleaseSRWLockExclusive(&lock);
        WakeConditionVariable(&changed);
    }
    EnterCriticalSection(&section);
    while (count < 10) SleepConditionVariableCS(&section_changed, &section, INFINITE);
    LeaveCriticalSection(&section);
    for (i = 0; i < 2; i++) finish("consumes", threads[i]);

    ResetEvent(turn[0]);
    threads[0] = CreateThread(NULL, 0, owner, NULL, 0, NULL);
    WaitForSingleObject(turn[0], INFINITE);
    printf("owned: %lu", WaitForSingleObject(mutex, 10));
    printf(", release %d", ReleaseMutex(mutex));
    printf(", error %lu\n", GetLastError());
    SetEvent(turn[1]);
    printf("free: %lu\n", WaitForSingleObject(mutex, INFINITE));
    ReleaseMutex(mutex);
    finish("owner", threads[0]);
    finish("leaves it", CreateThread(NULL, 0, owner, (void *)1, 0, NULL));
    printf("abandoned: %lx", WaitForSingleObject(mutex, INFINITE));
    printf(" %lx\n", WaitForSingleObject(mutex, INFINITE));

    threads[0] = CreateThread(NULL, 0, spins, NULL, 0, NULL);
    threads[1] = CreateThread(NULL, 0, sleeps, NULL, 0, NULL);
    finish("spins", threads[0]);
    finish("sleeps", threads[1]);

    slot = TlsAlloc();
    fls = FlsAlloc(ended);
    TlsSetValue(slot, &id);
    finish("values", CreateThread(NULL, 0, values, NULL, 0, NULL));
    printf("kept %d\n", TlsGetValue(slot) == &id);

    threads[0] = CreateThread(NULL, 0, holds, NULL, 0, NULL);
    WaitForSingleObject(turn[0], INFINITE);
    i = 13;
    FlsSetValue(fls, &i);
    printf("free %d", FlsFree(fls));
    printf(" %d", TlsFree(slot));
    printf(" %d", TlsAlloc() == slot);
    printf(" %d\n", TlsGetValue(slot) == NULL);
    SetEvent(turn[1]);
    finish("holds", threads[0]);

    for (i = 0; i < 3; i++) threads[i] = CreateThread(NULL, 0, waits_on_word, NULL, 0, NULL);
    Sleep(20);
    InterlockedExchange(&word, 6);
    WakeByAddressAll((void *)&word);
    for (i = 0; i < 3; i++) finish("word", threads[i]);
    printf("timeout %d", WaitOnAddress(&word, (void *)&word, 4, 10));
    printf(" %lu\n", GetLastError());

    pool(threads);
    /* Any thread can end the program. */
    CreateThread(NULL, 0, ends, NULL, 0, NULL);
    WaitForSingleObject(turn[0], INFINITE);
    return 1;
}
