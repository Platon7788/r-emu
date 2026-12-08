// C++ exceptions, with the runtime's own handlers inside the program.
#include <cstdio>
#include <exception>
#include <stdexcept>
#include <string>
#include <vector>

struct Noisy {
    int number;
    explicit Noisy(int number) : number(number) { printf("make %d\n", number); }
    Noisy(const Noisy &other) : number(other.number + 100) { printf("copy %d\n", number); }
    ~Noisy() { printf("end %d\n", number); }
};

struct Base {
    virtual ~Base() {}
    virtual const char *name() const { return "base"; }
};
struct Derived : Base {
    const char *name() const override { return "derived"; }
};

static void deep(int level, int what) {
    Noisy local(level);
    if (level)
        return deep(level - 1, what);
    switch (what) {
    case 0: throw 42;
    case 1: throw std::runtime_error("runtime");
    case 2: throw Derived();
    case 3: throw std::string("text");
    }
}

static void kinds() {
    for (int what = 0; what < 5; what++) {
        try {
            deep(2, what);
            printf("nothing\n");
        } catch (int value) {
            printf("int %d\n", value);
        } catch (const std::exception &error) {
            printf("error %s\n", error.what());
        } catch (const Base &base) {
            printf("%s\n", base.name());
        } catch (...) {
            printf("other\n");
        }
    }
}

static void rethrow() {
    try {
        try {
            throw Noisy(7);
        } catch (Noisy &noisy) {
            noisy.number = 8;
            throw;
        }
    } catch (Noisy noisy) {
        printf("again %d\n", noisy.number);
    }
}

static void inside() {
    try {
        throw 1;
    } catch (int first) {
        try {
            throw first + 1;
        } catch (int second) {
            printf("%d %d\n", first, second);
        }
        printf("still %d\n", first);
    }
}

static int function_level() try {
    throw 'x';
} catch (char letter) {
    return letter;
}

struct Watcher {
    ~Watcher() { printf("unwinding %d\n", std::uncaught_exceptions()); }
};

struct Half {
    Noisy first;
    Noisy second;
    Half() : first(20), second((throw 21, 22)) {}
};

static void more() {
    try {
        static Derived derived;
        throw static_cast<Base *>(&derived);
    } catch (Base *base) {
        printf("pointer %s\n", base->name());
    }
    try {
        Half half;
    } catch (int value) {
        printf("half %d\n", value);
    }
    std::exception_ptr saved;
    try {
        Watcher watcher;
        throw std::logic_error("kept");
    } catch (...) {
        saved = std::current_exception();
    }
    try {
        std::rethrow_exception(saved);
    } catch (const std::logic_error &error) {
        printf("again %s %d\n", error.what(), std::uncaught_exceptions());
    }
}

int main() {
    kinds();
    more();
    rethrow();
    inside();
    printf("%c\n", function_level());
    try {
        std::vector<int>(3).at(5);
    } catch (const std::out_of_range &) {
        printf("range\n");
    }
    return 6;
}
