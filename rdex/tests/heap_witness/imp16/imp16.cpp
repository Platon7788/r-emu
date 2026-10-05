#define IMP16_BUILD
#include <windows.h>
#include "imp16.h"
Imp16::~Imp16() { value = 0; }
int Imp16::get() const { return value; }
extern "C" void imp16_park(volatile long *ready, volatile long *release) {
    InterlockedExchange(ready, 1);
    while (InterlockedCompareExchange(release, 0, 0) == 0) Sleep(10);
}
