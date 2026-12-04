/* What the C library computes: numbers, texts, dates. */
#define _CRT_SECURE_NO_WARNINGS
#include <ctype.h>
#include <locale.h>
#include <math.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

static int by_text(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void numbers(void) {
    static const double values[] = {0.0,  -0.0, 0.1,    0.5,     1.0,   1.5,   2.0,    -2.5,
                                    10.0, 1e10, 1e-310, 12345.678, 3.14, 700.0, -1e300, 0.99999};
    int i;
    for (i = 0; i < 16; i++) {
        double x = values[i], whole;
        int power;
        printf("%g: %.17g %.17g %.17g %.17g %.17g\n", x, sin(x), cos(x), tan(x), atan(x), exp(x));
        printf("  %.17g %.17g %.17g %.17g\n", log(fabs(x)), log10(fabs(x) + 1), sqrt(fabs(x)),
               pow(fabs(x), 0.3));
        printf("  %.17g %.17g %.17g %.17g\n", sinh(x), tanh(x), asin(x), atan2(x, 2));
        printf("  %.17g %.17g %.17g %.17g\n", floor(x), ceil(x), fmod(x, 0.7), cbrt(x));
        printf("  %.17g", frexp(x, &power));
        printf(" %d %.17g", power, modf(x, &whole));
        printf(" %.17g %ld %.17g\n", whole, lround(fmod(x, 1000)), erf(x));
        printf("  %.9g %.9g %.9g\n", sinf((float)x), expf((float)x), powf(fabsf((float)x), 1.7f));
    }
}

static void formats(void) {
    static const char *const texts[] = {"0.1",  "1e400",  "-1e-400", "0x1.8p3", "nan", "inf",
                                        "12ab", "  +7.5", ".",       "2.5e",    "1e22"};
    char *end;
    wchar_t wide[32];
    int i, a, b;
    for (i = 0; i < 11; i++) {
        double value = strtod(texts[i], &end);
        printf("%s: %.17g, rest [%s]\n", texts[i], value, end);
    }
    printf("[%5d] [%-5d] [%05d] [%+d] [%x] [%#X] [%o]\n", 42, 42, 42, 42, 255, 255, 8);
    printf("[%10.3f] [%-10.2e] [%G] [%a] [%.0f] [%.0f]\n", 3.14159, 31415.9, 1e-5, 1.0, 0.5, 1.5);
    printf("[%.40f]\n[%.3g] [%f]\n", 0.1, 123456.0, 1e22);
    printf("[%5s] [%-5s] [%.2s] [%c] [%%] [%ls] [%lld]\n", "ab", "ab", "abc", 'x', L"wide",
           -9000000000000000000LL);
    printf("%ld %lld %lu\n", strtol("-2147483649", NULL, 10), strtoll("7fffffffffffffffff", NULL, 16),
           strtoul("0777", NULL, 0));
    printf("%d", sscanf("12 ab 3.5", "%d %*s %lf", &a, (double[1]){0}));
    printf(" %d", sscanf("x=10,y=-3", "x=%i,y=%d", &a, &b));
    printf(" %d %d\n", a, b);
    swprintf(wide, 32, L"%ls-%hs-%d", L"one", "two", 3);
    printf("%ls %d\n", wide, (int)wcslen(wide));
    printf("%s %s\n", _itoa(-255, (char[40]){0}, 10), _ui64toa(0xfedcba9876543210u, (char[70]){0}, 2));
}

static void strings(void) {
    const char *words[] = {"pear", "apple", "fig", "Zebra", "apple pie", "", "banana"};
    char text[64] = "one,two;;three", copy[64];
    char *part;
    int i, letters = 0;
    qsort(words, 7, sizeof *words, by_text);
    for (i = 0; i < 7; i++) printf("[%s]", words[i]);
    printf("\n");
    for (part = strtok(text, ",;"); part; part = strtok(NULL, ",;")) printf("%s ", part);
    strcpy(copy, "The Quick Brown Fox");
    printf("%s %s", _strupr(copy), _strlwr(copy));
    printf(" %s %s\n", strstr("haystack", "st"), strrchr("a/b/c", '/'));
    printf("%d %d %d\n", strcmp("a", "b"), _stricmp("ABC", "abd"), strncmp("abc", "abd", 2));
    printf("%d %d\n", (int)strspn("12ab", "0123456789"), (int)strcspn("ab12", "0123456789"));
    memmove(copy + 2, copy, 10);
    printf("%.12s %p\n", copy, memchr("abc", 'z', 3));
    for (i = 0; i < 256; i++)
        letters += !!isalpha(i) + 3 * !!isupper(i) + 5 * !!isspace(i) + 7 * !!ispunct(i);
    printf("%d %c %c\n", letters, toupper('q'), tolower('Q'));
}

static void dates(void) {
    time_t when = 1700000000;
    struct tm parts = *gmtime(&when);
    char text[80];
    strftime(text, sizeof text, "%Y-%m-%d %H:%M:%S %a %A %b %B %j %U %p %y %%", &parts);
    printf("%s\n%s", text, asctime(&parts));
    parts.tm_mday += 40;
    printf("%lld\n", (long long)_mkgmtime(&parts));
    printf("%s %s\n", setlocale(LC_ALL, NULL), localeconv()->decimal_point);
}

static jmp_buf back;

static void interrupted(int signal) {
    printf("signal %d\n", signal);
}

int main(void) {
    int i;
    numbers();
    formats();
    strings();
    dates();
    srand(7);
    for (i = 0; i < 5; i++) printf("%d ", rand());
    printf("\n");
    fflush(stdout);
    if ((i = setjmp(back)) < 3) longjmp(back, i + 1);
    printf("jumped %d\n", i);
    fflush(stdout);
    signal(SIGINT, interrupted);
    raise(SIGINT);
    fflush(stdout);
    printf("%lld %d\n", _abs64(-5), div(-7, 2).rem);
    fprintf(stderr, "to errors\n");
    return 5;
}
