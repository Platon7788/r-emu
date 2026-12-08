/* C++ and structured exceptions, for the frames the compiler builds. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdexcept>
#include <windows.h>

struct Name {
    char *text;
    Name(const char *t) : text(_strdup(t)) {}
    ~Name() { free(text); }
};

__declspec(noinline) int number(const char *text) {
    if (!*text) throw "empty";
    if (*text == '-') throw atoi(text);
    return atoi(text);
}

__declspec(noinline) int destroys(const char *text) {
    Name name(text);
    return number(name.text);
}

__declspec(noinline) int catches(const char *text) {
    int result = 1;
    try {
        result = destroys(text);
    } catch (int &n) {
        result = -n;
    } catch (const char *) {
        return 1000;
    } catch (...) {
        result = 2000;
    }
    return result + 1;
}

/* Every clause throws again: no path goes on. */
__declspec(noinline) int rethrows(const char *text) {
    try {
        return destroys(text);
    } catch (int &n) {
        if (n < -5) throw;
        throw n * 2;
    } catch (...) {
        throw;
    }
}

/* One clause, two places to go on. */
__declspec(noinline) int forks(const char *text) {
    int result = 3;
    try {
        result = destroys(text);
    } catch (int &n) {
        if (n == -7) return 7;
        result = n;
    }
    return result * 5;
}

__declspec(noinline) int guarded(const char *text) {
    char copy[40];
    Name name(text);
    strcpy_s(copy, text);
    return number(copy);
}

__declspec(noinline) int structured(const char *text) {
    __try {
        return *(volatile int *)text;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

/* At /O2 these read fs:[0] before the pushes of the record, the others after. */
__declspec(noinline) int branch_state(const char *text, int n) {
    int r = 0;
    if (n > 3) {
        Name a(text);
        r = number(a.text) + n;
    } else {
        Name b(text);
        r = number(b.text) - n;
    }
    return r;
}

__declspec(noinline) int loops(const char *text, int n) {
    int r = 0;
    for (int i = 0; i < n; i++) {
        Name a(text);
        r += number(a.text);
    }
    return r;
}

/* Each kind of thing a clause can catch, for the names its descriptors give. Nothing
   here is thrown on a run: the program is read, not run. */
__declspec(noinline) int kinds(const char *text) {
    try {
        if (*text == 'e') throw std::runtime_error(text);
        if (*text == 'v') throw 7;
        return number(text);
    } catch (const std::exception &) {
        return 1;
    } catch (Name) {
        return 2;
    } catch (Name *) {
        return 3;
    } catch (volatile int &) {
        return 4;
    } catch (char *) {
        return 5;
    } catch (...) {
        return 6;
    }
}

/* Two functions that end in a jump to `catches`: neither builds a frame. */
__declspec(noinline) int tail_bare(const char *text) {
    return catches(text + 1);
}

__declspec(noinline) int tail_framed(const char *text) {
    volatile char local[8];
    local[0] = *text;
    return catches(text + local[0] % 2);
}

int main(int argc, char **argv) {
    printf("%d %d %d\n", catches(argv[argc - 1]), guarded(argv[0]), structured(argv[argc]));
    printf("%d %d\n", rethrows(argv[0]), forks(argv[0]));
    printf("%d %d\n", branch_state(argv[0], argc), loops(argv[0], argc));
    printf("%d\n", kinds(argv[0]));
    printf("%d %d\n", tail_bare(argv[0]), tail_framed(argv[0]));
    return 0;
}
