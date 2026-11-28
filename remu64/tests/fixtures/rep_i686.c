// Reference for paused_mode32_rep_memory_matches_each_i686_prefix.
// From an x86 MSVC developer prompt: cl /nologo /O2 /Oi /W4 /WX rep_i686.c
// Print width, copy (1=MOVS, 0=STOS), element count, salt, and both complete
// arrays. No addresses or flags are compared between processes. A length-k
// native operation is the byte witness for a 12-element guest paused after k.
// The word and dword operations use aligned, separate arrays of their real
// types.
#include <intrin.h>
#include <stdint.h>
#include <stdio.h>
#ifndef _M_IX86
#error This fixture must be a normal Win32 x86 process.
#endif
static void emit(const unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; ++i)
    printf("%02x", (unsigned)p[i]);
}
#define ROW(T, S, ST, MV)                                                      \
  __declspec(noinline) static void row_##S(unsigned copy, unsigned n,          \
                                           unsigned salt) {                    \
    T src[16], dst[16];                                                        \
    if (n > 12)                                                                \
      return;                                                                  \
    for (size_t i = 0; i < sizeof(src); ++i) {                                 \
      ((unsigned char *)src)[i] = (unsigned char)(37 * i + salt);              \
      ((unsigned char *)dst)[i] = (unsigned char)(11 * i + 3 * salt + 7);      \
    }                                                                          \
    if (copy) {                                                                \
      MV(dst + 1, src + 2, n);                                                 \
    } else {                                                                   \
      ST(dst + 1, (T)(0x89abcdefu ^ (salt * 0x01010101u)), n);                 \
    }                                                                          \
    printf("%u %u %u %u ", (unsigned)sizeof(T), copy, n, salt);                \
    emit((const unsigned char *)src, sizeof(src));                             \
    putchar(' ');                                                              \
    emit((const unsigned char *)dst, sizeof(dst));                             \
    putchar('\n');                                                             \
  }
ROW(unsigned char, b, __stosb, __movsb)
ROW(unsigned short, w, __stosw, __movsw)
ROW(unsigned long, d, __stosd, __movsd)
int main(void) {
  const unsigned salts[] = {0, 1, 127, 128, 255};
  for (unsigned i = 0; i < 5; ++i)
    for (unsigned n = 0; n <= 12; ++n)
      for (unsigned copy = 0; copy <= 1; ++copy) {
        row_b(copy, n, salts[i]);
        row_w(copy, n, salts[i]);
        row_d(copy, n, salts[i]);
      }
  return ferror(stdout) != 0;
}
