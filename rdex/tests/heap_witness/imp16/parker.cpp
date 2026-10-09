// A module with no vftable of its own: it only constructs an Imp16.
#include <windows.h>
#include <new>
#include "imp16.h"
extern "C" __declspec(dllexport) Imp16 *parker_build(volatile long *ready, volatile long *release) {
    Imp16 *p = (Imp16 *)HeapAlloc(GetProcessHeap(), 0, sizeof(Imp16));
    return new (p) Imp16(ready, release);
}
