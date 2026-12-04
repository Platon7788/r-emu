/* Every x87 helper the compiler calls at /O2 /arch:IA32. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#pragma intrinsic(pow, sqrt, atan2, fmod, sin, cos, tan, exp, log, log10, asin, acos, atan)

int main(int argc, char **argv) {
    double d = atof(argv[1]), e = atof(argv[argc - 1]);
    printf("%d %u %I64d %I64u\n", (int)d, (unsigned)d, (__int64)d, (unsigned __int64)d);
    printf("%g %g %g %g %g %g %g\n", pow(d, e), sqrt(d), atan2(d, e), fmod(d, e), sin(d), cos(d), tan(d));
    printf("%g %g %g %g %g %g\n", exp(d), log(d), log10(d), asin(d), acos(d), atan(d));
    return 0;
}
