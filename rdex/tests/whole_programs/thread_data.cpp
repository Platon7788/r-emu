// Data each thread has its own copy of, and what runs when a thread starts and ends.
#include <windows.h>
#include <cstdio>

static thread_local int number = 41;
static thread_local int zero;

struct Object {
    const char *name;
    Object(const char *n) : name(n) { std::printf("made %s\n", name); }
    ~Object() { std::printf("gone %s\n", name); }
};

static thread_local Object each("each");
static thread_local alignas(64) char aligned[100] = "aligned";

static Object &once() {
    static Object object("once");
    return object;
}

static void NTAPI callback(void *, DWORD reason, void *) {
    // No C runtime here: it may not have started yet, or may have ended.
    char text[] = "callback 0\r\n";
    DWORD written;
    text[9] = static_cast<char>('0' + reason);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, 12, &written, nullptr);
}

#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:own_callback")
#pragma const_seg(".CRT$XLF")
extern "C" const PIMAGE_TLS_CALLBACK own_callback = callback;
#pragma const_seg()
#else
#pragma comment(linker, "/INCLUDE:_own_callback")
#pragma data_seg(".CRT$XLF")
extern "C" PIMAGE_TLS_CALLBACK own_callback = callback;
#pragma data_seg()
#endif

int main() {
    std::printf("main\n");
    std::printf("%d %d\n", ++number, ++zero);
    std::printf("%s\n", each.name);
    std::printf("%s %d\n", aligned, static_cast<int>(reinterpret_cast<size_t>(aligned) % 64));
    std::printf("%s\n", once().name);
    std::printf("%s\n", once().name);
    return number;
}
