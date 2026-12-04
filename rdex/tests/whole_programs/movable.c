/* Memory that has to be locked before use. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static void say(const char *what, DWORD_PTR value) {
    printf("%s %lu %lu\n", what, (DWORD)value, GetLastError());
    SetLastError(0);
}

int main(void) {
    HGLOBAL memory, other;
    char *text;
    SetLastError(0);
    memory = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 20);
    say("made", memory != NULL);
    printf("low bits %d\n", (int)((DWORD_PTR)memory & (2 * sizeof(void *) - 1)));
    say("size", GlobalSize(memory));
    say("flags", GlobalFlags(memory));
    text = GlobalLock(memory);
    say("locked", text != NULL);
    say("another", (void *)text != memory);
    say("again", GlobalLock(memory) == text);
    say("flags", GlobalFlags(memory));
    say("handle", GlobalHandle(text) == memory);
    say("zero", text[0] == 0 && text[19] == 0);
    strcpy(text, "some text");
    say("unlock", GlobalUnlock(memory));
    say("unlock", GlobalUnlock(memory));
    say("unlock", GlobalUnlock(memory));
    other = GlobalReAlloc(memory, 4000, GMEM_MOVEABLE | GMEM_ZEROINIT);
    say("same handle", other == memory);
    say("size", GlobalSize(memory));
    text = GlobalLock(memory);
    say("kept", strcmp(text, "some text") == 0 && text[3999] == 0);
    GlobalUnlock(memory);
    say("free", GlobalFree(memory) == NULL);
    memory = GlobalAlloc(GMEM_FIXED, 10);
    say("fixed lock", GlobalLock(memory) == memory);
    say("fixed unlock", GlobalUnlock(memory));
    say("fixed handle", GlobalHandle(memory) == memory);
    say("fixed flags", GlobalFlags(memory));
    say("free", GlobalFree(memory) == NULL);
    memory = GlobalAlloc(GMEM_MOVEABLE, 0);
    say("empty", memory != NULL);
    say("size", GlobalSize(memory));
    say("flags", GlobalFlags(memory));
    say("lock", GlobalLock(memory) != NULL);
    say("free", GlobalFree(memory) == NULL);
    memory = LocalAlloc(LMEM_MOVEABLE, 5);
    text = LocalLock(memory);
    say("local", text != NULL && (void *)text != memory);
    say("handle", LocalHandle(text) == memory);
    say("size", LocalSize(memory));
    say("flags", LocalFlags(memory));
    say("unlock", LocalUnlock(memory));
    say("free", LocalFree(memory) == NULL);
    memory = LocalAlloc(LMEM_FIXED, 5);
    say("fixed lock", LocalLock(memory) == memory);
    say("fixed unlock", LocalUnlock(memory));
    say("free", LocalFree(memory) == NULL);
    memory = GlobalAlloc(GMEM_MOVEABLE | 0x100, 5);
    say("flags", GlobalFlags(memory));
    say("inside", *(void **)memory == GlobalLock(memory));
    other = GlobalReAlloc(memory, 5000, 0);
    say("locked", other == memory || other == NULL);
    GlobalUnlock(memory);
    say("moves", GlobalReAlloc(memory, 100000, 0) == memory);
    other = GlobalReAlloc(memory, 0, GMEM_MOVEABLE);
    say("discarded", other == memory);
    say("flags", GlobalFlags(memory));
    say("size", GlobalSize(memory));
    other = GlobalReAlloc(memory, 9, GMEM_MOVEABLE);
    say("back", other == memory);
    say("size", GlobalSize(memory));
    GlobalLock(memory);
    say("free locked", GlobalFree(memory) == NULL);
    say("null", (DWORD_PTR)GlobalLock(NULL));
    say("null", GlobalUnlock(NULL));
    say("null", GlobalFlags(NULL));
    return 0;
}
