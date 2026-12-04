/* Structured exceptions, with the runtime's own handlers inside the program. */
#include <windows.h>
#include <stdio.h>

static volatile int zero;

static int filter(const char *name, DWORD code, int answer) {
    printf("filter %s %lx\n", name, code);
    return answer;
}

static void raise_it(DWORD code) {
    __try {
        RaiseException(code, 0, 0, NULL);
        printf("continued\n");
    } __finally {
        printf("finally, abnormal %d\n", AbnormalTermination());
    }
}

static void nested(void) {
    __try {
        __try {
            raise_it(0xE0000001);
        } __except (filter("inner", GetExceptionCode(), EXCEPTION_CONTINUE_SEARCH)) {
            printf("not here\n");
        }
    } __except (filter("outer", GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER)) {
        printf("caught %lx\n", GetExceptionCode());
    }
}

static void again(void) {
    __try {
        __try {
            raise_it(0xE0000002);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("first %lx\n", GetExceptionCode());
            raise_it(0xE0000003);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("second %lx\n", GetExceptionCode());
    }
}

static int leave(int value) {
    __try {
        if (value == 1)
            return 10;
        if (value == 2)
            __leave;
        value = 1 / zero;
    } __except (GetExceptionCode() == EXCEPTION_INT_DIVIDE_BY_ZERO) {
        return 30;
    }
    return 20;
}

static int early(void) {
    __try {
        return 1;
    } __finally {
        printf("finally, abnormal %d\n", AbnormalTermination());
    }
}

int main(void) {
    int i;
    nested();
    again();
    for (i = 0; i < 3; i++) {
        __try {
            *(volatile int *)(size_t)(i * 4) = 1;
        } __except (filter("write", GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER)) {
            printf("%d\n", i);
        }
    }
    __try {
        raise_it(0xE0000004);
    } __except (filter("continue", GetExceptionCode(), EXCEPTION_CONTINUE_EXECUTION)) {
        printf("not here\n");
    }
    printf("%d %d %d\n", leave(1), leave(2), leave(3));
    printf("%d\n", early());
    return 5;
}
