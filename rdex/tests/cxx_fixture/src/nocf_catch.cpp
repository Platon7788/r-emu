// rdex C++ fixture for X86-NOCF-D2 rule (b): one try/catch, compiled AT
// TEST TIME (x86, /O2 /MD /EHsc, without /guard:cf) by
// tests/x86_nocf_witness.rs. The catch funclet returns the address where
// its parent resumes; that address is code of the parent, not a function.

#define EXPORT extern "C" __declspec(dllexport)

struct Failure {
    int code;
};

__declspec(noinline) static int checked(int x) {
    if (x > 3) {
        throw Failure{x};
    }
    return x * 2;
}

EXPORT int nocf_catch(int x) {
    int r;
    try {
        r = checked(x);
    } catch (const Failure &f) {
        r = -f.code;
    }
    return r + 1;
}
