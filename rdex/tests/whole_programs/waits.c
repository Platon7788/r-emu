/* Waits that nothing ends, and things done once. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "synchronization")

static INIT_ONCE once = INIT_ONCE_STATIC_INIT;

static void show(const char *what, BOOL result) {
    printf("%s: %d, error %lu\n", what, result, GetLastError());
    SetLastError(0);
}

static void conditions(void) {
    CONDITION_VARIABLE condition = CONDITION_VARIABLE_INIT;
    SRWLOCK lock = SRWLOCK_INIT;
    CRITICAL_SECTION section;
    InitializeConditionVariable(&condition);
    InitializeCriticalSection(&section);
    WakeConditionVariable(&condition);
    WakeAllConditionVariable(&condition);
    AcquireSRWLockExclusive(&lock);
    show("condition, lock", SleepConditionVariableSRW(&condition, &lock, 10, 0));
    show("still locked", !TryAcquireSRWLockExclusive(&lock));
    ReleaseSRWLockExclusive(&lock);
    AcquireSRWLockShared(&lock);
    show("condition, shared lock", SleepConditionVariableSRW(&condition, &lock, 0,
                                                             CONDITION_VARIABLE_LOCKMODE_SHARED));
    ReleaseSRWLockShared(&lock);
    EnterCriticalSection(&section);
    show("condition, section", SleepConditionVariableCS(&condition, &section, 10));
    LeaveCriticalSection(&section);
    printf("condition %d\n", condition.Ptr == NULL);
}

static void addresses(void) {
    ULONGLONG value = 0x1122334455667788, other = 0x1122334400000088;
    show("one byte", WaitOnAddress(&value, &other, 1, 10));
    show("two bytes", WaitOnAddress(&value, &other, 2, 10));
    show("four bytes", WaitOnAddress(&value, &other, 4, 10));
    show("eight bytes", WaitOnAddress(&value, &other, 8, 10));
    show("the same", WaitOnAddress(&value, &value, 8, 0));
    show("three bytes", WaitOnAddress(&value, &other, 3, 10));
    WakeByAddressSingle(&value);
    WakeByAddressAll(&value);
}

static void begin(const char *what, DWORD flags) {
    BOOL pending = 7;
    void *context = (void *)0x70;
    BOOL result = InitOnceBeginInitialize(&once, flags, &pending, &context);
    show(what, result);
    printf("pending %d, context %p, state %p\n", pending, context, once.Ptr);
}

static void complete(const char *what, DWORD flags, void *context) {
    show(what, InitOnceComplete(&once, flags, context));
    printf("state %p\n", once.Ptr);
}

static BOOL CALLBACK first(PINIT_ONCE own, void *parameter, void **context) {
    printf("called: %d, %s, state %p\n", own == &once, (const char *)parameter, own->Ptr);
    if (context) *context = (void *)0x40;
    SetLastError(9);
    return *(const char *)parameter == 'y';
}

static void execute(const char *parameter, BOOL with_context) {
    void *context = (void *)0x70;
    show("execute", InitOnceExecuteOnce(&once, first, (void *)parameter,
                                        with_context ? &context : NULL));
    printf("context %p, state %p\n", context, once.Ptr);
}

int main(void) {
    SetLastError(0);
    conditions();
    addresses();
    begin("only a check", INIT_ONCE_CHECK_ONLY);
    complete("complete too early", 0, NULL);
    begin("begin", 0);
    complete("failed", INIT_ONCE_INIT_FAILED, NULL);
    begin("begin again", 0);
    begin("a check meanwhile", INIT_ONCE_CHECK_ONLY);
    begin("another kind meanwhile", INIT_ONCE_ASYNC);
    complete("an odd context", 0, (void *)0x31);
    complete("complete", 0, (void *)0x30);
    complete("complete twice", 0, (void *)0x30);
    begin("begin when done", 0);
    begin("a check when done", INIT_ONCE_CHECK_ONLY);
    InitOnceInitialize(&once);
    begin("async", INIT_ONCE_ASYNC);
    begin("async again", INIT_ONCE_ASYNC);
    begin("not async", 0);
    complete("failed async", INIT_ONCE_INIT_FAILED | INIT_ONCE_ASYNC, NULL);
    complete("not async", 0, NULL);
    complete("async", INIT_ONCE_ASYNC, (void *)0x50);
    complete("async twice", INIT_ONCE_ASYNC, (void *)0x60);
    begin("async when done", INIT_ONCE_ASYNC);
    begin("wrong flags", 8);
    begin("both flags", INIT_ONCE_CHECK_ONLY | INIT_ONCE_ASYNC);
    InitOnceInitialize(&once);
    complete("async too early", INIT_ONCE_ASYNC, NULL);
    begin("begin", 0);
    complete("async for sync", INIT_ONCE_ASYNC, NULL);
    complete("failed with a context", INIT_ONCE_INIT_FAILED, (void *)0x30);
    InitOnceInitialize(&once);
    execute("no", TRUE);
    execute("yes", TRUE);
    execute("yes", TRUE);
    InitOnceInitialize(&once);
    execute("yes", FALSE);
    return 0;
}
