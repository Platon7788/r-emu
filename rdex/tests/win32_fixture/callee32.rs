//! The 32-bit fixture for `rdex/tests/win32_abi_oracle.rs`.
//!
//! Cross-compiled once at test time by a single `rustc` invocation —
//! `--target i686-pc-windows-msvc --crate-type cdylib`, no cargo and no
//! dependency — and then used twice: its **callees** are run under `remu64` in
//! `Mode32` with arguments marshalled by `rdex`, and its **drivers** are run on
//! the host CPU through a compatibility-mode excursion, where MSVC's own call
//! sequence places the arguments.
//!
//! That is the whole method: `rustc` is the reference. Nothing in the oracle
//! names a stack slot or a register, because the compiler decides where every
//! argument goes and the two runs simply have to agree.
//!
//! # How the functions here are written, and why
//!
//! - **Every callee is `#[inline(never)]`.** A driver that inlined its callee
//!   would place no arguments at all and the comparison would be of two
//!   constants.
//! - **Every driver passes its arguments through `black_box`.** Otherwise LLVM
//!   constant-folds the call and the "native" answer is computed at compile
//!   time rather than by a call sequence.
//! - **Every callee mixes its arguments with a distinct odd constant.** A
//!   permutation of the arguments has to be a different answer; `a + b + c`
//!   would agree with any ordering, which is precisely the bug class this
//!   exists to catch.
//! - **Every value is read out of `ARGUMENTS` rather than written twice.** The
//!   test reads that array out of the mapped image and feeds the same numbers
//!   to the emulated side, so the two runs cannot drift apart by one side's
//!   literal being edited.
//! - **Nothing calls anything.** No allocation, no panic path, no formatting.
//!   The DLL's `DllMain` never runs — neither side loads it as a library — so
//!   anything needing initialisation would be reading uninitialised memory.

#![allow(non_snake_case)]
#![allow(clippy::missing_safety_doc)]

use core::hint::black_box;

/// The argument values every driver uses, exported so the oracle can read them
/// out of the image instead of keeping a second copy.
///
/// Deliberately large and asymmetric: values that fit in a byte would agree
/// with a marshaller that wrote the wrong width, and values that repeat would
/// agree with one that read the wrong slot.
#[unsafe(no_mangle)]
pub static ARGUMENTS: [u32; 8] = [
    0x0123_4567,
    0x89AB_CDEF,
    0xFEDC_BA98,
    0x7654_3210,
    0x1357_9BDF,
    0x2468_ACE0,
    0xDEAD_BEEF,
    0xC0FF_EE01,
];

/// The `double` and `float` values, for the same reason. Chosen so that
/// reading half of one, or reading it as the other width, is a different
/// number rather than a slightly different one.
#[unsafe(no_mangle)]
pub static DOUBLE_ARGUMENT: f64 = -1.234_567_890_123_45e-17;
#[unsafe(no_mangle)]
pub static FLOAT_ARGUMENT: f32 = 3.141_592_7e12;

/// A 16-byte aggregate: too wide for any register pair, so it is returned
/// through a caller-allocated block whose address the convention passes as a
/// hidden argument — in a *different place* in each convention, which is what
/// the pair of struct-returning cases below is for.
#[repr(C)]
pub struct Wide {
    pub a: u32,
    pub b: u32,
    pub c: u32,
    pub d: u32,
}

const K0: u32 = 0x9E37_79B1;
const K1: u32 = 0x85EB_CA77;
const K2: u32 = 0xC2B2_AE3D;
const K3: u32 = 0x27D4_EB2F;

// ---------------------------------------------------------------------------
// __stdcall: four integers.
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn stdcall_four_integers(a: u32, b: u32, c: u32, d: u32) -> u32 {
    a.wrapping_mul(K0)
        ^ b.wrapping_mul(K1)
        ^ c.wrapping_mul(K2)
        ^ d.wrapping_mul(K3)
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_stdcall_four_integers() -> u32 {
    stdcall_four_integers(
        black_box(ARGUMENTS[0]),
        black_box(ARGUMENTS[1]),
        black_box(ARGUMENTS[2]),
        black_box(ARGUMENTS[3]),
    )
}

// ---------------------------------------------------------------------------
// __stdcall with a `double` in the middle. The double takes two slots, and
// there is no SSE argument register to put it in.
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn stdcall_integer_double_integer(a: u32, b: f64, c: u32) -> u32 {
    let bits = b.to_bits();
    a.wrapping_mul(K0)
        ^ (bits as u32).wrapping_mul(K1)
        ^ ((bits >> 32) as u32).wrapping_mul(K2)
        ^ c.wrapping_mul(K3)
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_stdcall_integer_double_integer() -> u32 {
    stdcall_integer_double_integer(
        black_box(ARGUMENTS[0]),
        black_box(DOUBLE_ARGUMENT),
        black_box(ARGUMENTS[1]),
    )
}

// ---------------------------------------------------------------------------
// __cdecl with a `float`. A `float` is one slot and its own four bytes, not a
// widened double.
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "cdecl" fn cdecl_float_integer(a: f32, b: u32) -> u32 {
    a.to_bits().wrapping_mul(K0) ^ b.wrapping_mul(K1)
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_cdecl_float_integer() -> u32 {
    cdecl_float_integer(black_box(FLOAT_ARGUMENT), black_box(ARGUMENTS[2]))
}

// ---------------------------------------------------------------------------
// __fastcall: the register bank as a cursor. The `double` first is the whole
// point — it is not eligible for a register, so the two integers behind it
// take ECX and EDX.
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "fastcall" fn fastcall_double_then_integers(a: f64, b: u32, c: u32, d: u32) -> u32 {
    let bits = a.to_bits();
    (bits as u32).wrapping_mul(K0)
        ^ ((bits >> 32) as u32).wrapping_mul(K1)
        ^ b.wrapping_mul(K2)
        ^ c.wrapping_mul(K3)
        ^ d.wrapping_mul(K0)
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_fastcall_double_then_integers() -> u32 {
    fastcall_double_then_integers(
        black_box(DOUBLE_ARGUMENT),
        black_box(ARGUMENTS[3]),
        black_box(ARGUMENTS[4]),
        black_box(ARGUMENTS[5]),
    )
}

/// `__fastcall` with integers only, so ECX and EDX go to arguments zero and
/// one and everything after them is on the stack. The pair with the case above
/// is what separates a cursor from an index.
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "fastcall" fn fastcall_four_integers(a: u32, b: u32, c: u32, d: u32) -> u32 {
    a.wrapping_mul(K0)
        ^ b.wrapping_mul(K1)
        ^ c.wrapping_mul(K2)
        ^ d.wrapping_mul(K3)
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_fastcall_four_integers() -> u32 {
    fastcall_four_integers(
        black_box(ARGUMENTS[4]),
        black_box(ARGUMENTS[5]),
        black_box(ARGUMENTS[6]),
        black_box(ARGUMENTS[7]),
    )
}

// ---------------------------------------------------------------------------
// An aggregate passed **by value**. A 32-bit convention copies the struct's
// bytes inline into the argument area; Win64 would pass a pointer to a copy,
// and a marshaller that did that here would hand the callee an address where it
// reads four fields.
//
// The trailing integer is not decoration: it is the argument *after* the
// aggregate, so a struct given the wrong number of slots moves it and the
// answer changes.
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn stdcall_takes_wide(w: Wide, tail: u32) -> u32 {
    w.a.wrapping_mul(K0)
        ^ w.b.wrapping_mul(K1)
        ^ w.c.wrapping_mul(K2)
        ^ w.d.wrapping_mul(K3)
        ^ tail.wrapping_mul(K0)
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_stdcall_takes_wide() -> u32 {
    stdcall_takes_wide(
        Wide {
            a: black_box(ARGUMENTS[0]),
            b: black_box(ARGUMENTS[1]),
            c: black_box(ARGUMENTS[2]),
            d: black_box(ARGUMENTS[3]),
        },
        black_box(ARGUMENTS[4]),
    )
}

// ---------------------------------------------------------------------------
// Returns: the two shapes Win64 has no equivalent for.
// ---------------------------------------------------------------------------

/// An `__int64` return, which comes back in the **EDX:EAX** pair.
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn stdcall_returns_int64(a: u32, b: u32) -> u64 {
    (u64::from(a).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(b).wrapping_mul(0xBF58_476D_1CE4_E5B9))
        | 1
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_stdcall_returns_int64() -> u64 {
    stdcall_returns_int64(black_box(ARGUMENTS[0]), black_box(ARGUMENTS[1]))
}

/// A `double` return, which comes back on the **x87 stack** in ST(0): 32-bit
/// MSVC has no SSE return register.
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn stdcall_returns_double(a: u32, b: f64) -> f64 {
    b * f64::from(a) + 1.5
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_stdcall_returns_double() -> f64 {
    stdcall_returns_double(black_box(ARGUMENTS[2]), black_box(DOUBLE_ARGUMENT))
}

/// A 16-byte aggregate return under `__stdcall`, where the hidden pointer is
/// the first **stack** slot and the callee pops it along with everything else.
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn stdcall_returns_wide(a: u32, b: u32) -> Wide {
    Wide {
        a: a.wrapping_mul(K0),
        b: b.wrapping_mul(K1),
        c: a.wrapping_add(b).wrapping_mul(K2),
        d: (a ^ b).wrapping_mul(K3),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_stdcall_returns_wide() -> u32 {
    let wide = stdcall_returns_wide(black_box(ARGUMENTS[0]), black_box(ARGUMENTS[3]));
    wide.a
        .wrapping_add(wide.b)
        .wrapping_add(wide.c)
        .wrapping_add(wide.d)
}

/// The same return under `__fastcall`, where the hidden pointer goes in a
/// **register** and pushes every declared argument one place to the right.
/// Which register, and whether it does, is exactly what this case measures
/// rather than asserts.
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "fastcall" fn fastcall_returns_wide(a: u32, b: u32) -> Wide {
    Wide {
        a: a.wrapping_mul(K1),
        b: b.wrapping_mul(K2),
        c: a.wrapping_add(b).wrapping_mul(K3),
        d: (a ^ b).wrapping_mul(K0),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn drive_fastcall_returns_wide() -> u32 {
    let wide = fastcall_returns_wide(black_box(ARGUMENTS[1]), black_box(ARGUMENTS[2]));
    wide.a
        .wrapping_add(wide.b)
        .wrapping_add(wide.c)
        .wrapping_add(wide.d)
}
