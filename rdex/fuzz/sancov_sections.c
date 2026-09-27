/*
 * The section bounds LLVM's SanitizerCoverage refers to on Windows (task
 * FUZZ).
 *
 * On an ELF or Mach-O target the linker synthesises `__start_<section>` and
 * `__stop_<section>` for the coverage counters and the PC table. The MSVC
 * linker does not: LLVM's `SanitizerCoverage.cpp` declares them external on
 * COFF and says "Windows defines the start/stop symbols in compiler-rt"
 * (`sanitizer_coverage_win_sections.cpp`), which a Rust fuzz build does not
 * link, because libfuzzer-sys ships libFuzzer's sources and not
 * compiler-rt's. Without them the link fails with four unresolved symbols.
 *
 * This is compiler-rt's own definition of the four markers. Each array LLVM
 * writes (`.SCOV$CM` for the 8-bit counters, `.SCOVP$M` for the PC table)
 * lies between a start marker in the `$A` subsection and a stop marker in
 * the `$Z` one, because the linker orders subsections by the text after the
 * `$`. A start marker is a `uint64_t`, so no padding is needed to align the
 * array after it (LLVM skips those 8 bytes on COFF); a stop marker is one
 * byte aligned to one, so the linker adds no padding before it either —
 * measured: with an 8-byte stop marker libFuzzer counted one counter more
 * than PCs (5,824 against 5,823) and refused to start.
 */

#include <stdint.h>

#pragma section(".SCOV$CA", read, write)
__declspec(allocate(".SCOV$CA")) uint64_t __start___sancov_cntrs = 0;
#pragma section(".SCOV$CZ", read, write)
__declspec(allocate(".SCOV$CZ")) __declspec(align(1)) uint8_t __stop___sancov_cntrs = 0;

#pragma section(".SCOVP$A", read)
__declspec(allocate(".SCOVP$A")) uint64_t __start___sancov_pcs = 0;
#pragma section(".SCOVP$Z", read)
__declspec(allocate(".SCOVP$Z")) __declspec(align(1)) uint8_t __stop___sancov_pcs = 0;
