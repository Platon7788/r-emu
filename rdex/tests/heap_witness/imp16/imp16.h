// Task K2 fix round G5b: a dllimport class whose constructor is inline, so a
// module that constructs one stores the IMPORTED vftable itself.
#pragma once
#ifdef IMP16_BUILD
#define IMP16_API __declspec(dllexport)
#else
#define IMP16_API __declspec(dllimport)
#endif
extern "C" IMP16_API void imp16_park(volatile long *ready, volatile long *release);
class IMP16_API Imp16 {
public:
    // Inline: the constructing module stores `??_7Imp16@@6B@` through its
    // import slot, then parks (the park is the DLL's, called from here).
    __forceinline Imp16(volatile long *ready, volatile long *release) : value(16) {
        imp16_park(ready, release);
    }
    virtual ~Imp16();
    virtual int get() const;
    int value;
};
