/* Output, the error stream, an input with nothing in it, an exit code. */
#include <stdio.h>
#include <stdlib.h>

static void last(void) { puts("at exit"); }

int main(int argc, char **argv) {
    atexit(last);
    printf("hello %d %s %.3f\n", argc, argv[argc] ? "?" : "end", 2.0 / 3);
    fputs("to the error stream\n", stderr);
    printf("read %d\n", getchar());
    return 42;
}
