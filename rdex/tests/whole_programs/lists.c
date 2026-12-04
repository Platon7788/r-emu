/* Interlocked singly linked lists, with every bit of their header. */
#include <windows.h>
#include <stdio.h>

static __declspec(align(16)) SLIST_HEADER head;
static __declspec(align(16)) struct {
    SLIST_ENTRY entry;
    void *rest[sizeof(void *) == 8 ? 1 : 3];
} entries[4];

/* An entry's number, not its address. */
static int number(const void *entry) {
    return entry ? (int)(((const char *)entry - (const char *)entries) / 16) + 1 : 0;
}

static void show(const char *what, const void *returned) {
    const ULONG_PTR *words = (const ULONG_PTR *)&head;
    int first = sizeof(void *) == 8;
    printf("%s: %d, first %d, count %llx, depth %u\n", what, number(returned),
           number((const void *)words[first]), (ULONGLONG)words[!first], QueryDepthSList(&head));
}

int main(void) {
    int i;
    InitializeSListHead(&head);
    show("pop", InterlockedPopEntrySList(&head));
    show("flush", InterlockedFlushSList(&head));
    for (i = 0; i < 4; i++) {
        show("push", InterlockedPushEntrySList(&head, &entries[i].entry));
        printf("next %d\n", number(entries[i].entry.Next));
    }
    show("pop", InterlockedPopEntrySList(&head));
    show("flush", InterlockedFlushSList(&head));
    show("push", InterlockedPushEntrySList(&head, &entries[1].entry));
    show("pop", InterlockedPopEntrySList(&head));
    return 0;
}
