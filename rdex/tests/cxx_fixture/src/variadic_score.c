/* Ordinary arithmetic only. The reference caller lets MSVC supply both
 * the va_list layout and the default argument promotions without rdex. */
#include <stdarg.h>

__declspec(dllexport) __declspec(noinline)
int variadic_score(float head, int tag, ...) {
    va_list ap;
    va_start(ap, tag);
    double a = va_arg(ap, double);
    double b = va_arg(ap, double);
    double c = va_arg(ap, double);
    va_end(ap);
    return (int)(head * 4) + tag + 3*(int)(a * 4)
        + 5*(int)(b * 4) + 7*(int)(c * 4);
}

__declspec(dllexport) int reference_score(void) {
    return variadic_score(1.25f, 3, 2.5f, -3.5, 4.25f);
}
