//! What an emulated import's callee does to the stack, and where the number
//! comes from.
//!
//! # Why a registration cannot be made without one
//!
//! A Win32 API is `__stdcall`: the **callee** pops its own arguments, and the
//! `ret imm16` at the end of the real function is where the byte count lives.
//! An emulated import has no such instruction — it is one `INT3` byte and a
//! Rust handler — so
//! [`service_trampoline`](super::WindowsEnvironment::service_trampoline) has to
//! do the pop by hand, and the trampoline table has no idea how many arguments
//! an API takes.
//!
//! A trampoline that pops nothing leaves the guest's ESP wrong by `4 * argc`
//! from that call onwards. Nothing in the return value shows it. The guest's
//! next `ret` reads a stack slot that is not its return address, and the run
//! ends somewhere unrelated to the cause — or does not end.
//!
//! So [`WindowsEnvironment::register`](super::WindowsEnvironment::register)
//! takes a [`ShimAbi`] as an argument rather than looking one up. There is no
//! default and no fallback: a new shim cannot be registered without its author
//! writing the count down, next to the handler whose signature it came from.
//!
//! # Where the numbers come from, and how they are checked
//!
//! **Not from the handler bodies.** A handler's highest
//! [`ApiCall::arg`](super::ApiCall::arg) index is a *lower bound* on the
//! argument count and nothing more — a shim that ignores a trailing parameter
//! reads fewer arguments than the callee was declared with, and taking the
//! maximum index as the count would pop too little, in exactly the direction
//! that is invisible.
//!
//! Two sources:
//!
//! 1. **The API's own declaration.** Each `register` call in
//!    [`register_defaults`](super::WindowsEnvironment) sits under a comment
//!    naming the signature the count was read from, and the handler beside it
//!    was written from the same declaration.
//! 2. **The host's own import libraries**, which is what makes (1) worth
//!    trusting. A 32-bit `__stdcall` import is decorated `_Name@N`, where `N`
//!    is the argument-area size **in bytes**, and `kernel32.lib` / `ntdll.lib`
//!    carry the decoration Microsoft compiled. `rdex/tests/win32_abi_oracle.rs`
//!    asks a live [`WindowsEnvironment`](super::WindowsEnvironment) for every
//!    name it registered and the count registered with it, generates one
//!    `i686-pc-windows-msvc` program declaring each with that arity, and links
//!    it. A count that is wrong asks the linker for a symbol that does not
//!    exist and the link fails naming it. Nothing is transcribed into the test:
//!    the list it checks is the list the crate actually registered.
//!
//! The `__cdecl` rows carry **no count on purpose**. Under `__cdecl` the caller
//! pops, so the pop is zero whatever the arity is: there is no count that can
//! be wrong, and writing one down would be an unchecked number sitting beside
//! checked ones.
//!
//! The [`X64Only`](ShimAbi::X64Only) rows carry no count for a third reason:
//! there is no 32-bit callee at all. `RtlLookupFunctionEntry` is the first —
//! x86 has no `.pdata`, and the name occurs in no x86 import library of the
//! SDK and in neither `SysWOW64\ntdll.dll` nor `SysWOW64\kernel32.dll`
//! (measured 2026-09-18, this host) — so the link check has nothing to look
//! up, and instead checks the *absence*: a name registered as 64-bit-only
//! that the x86 libraries do decorate is a wrong registration, the same as a
//! count that disagrees.

/// The size of one 32-bit argument slot.
const SLOT: u64 = 4;

/// Which convention an emulated import's *callee* was declared with, and
/// therefore who pops its arguments.
///
/// Only the conventions this crate's shim set contains. There is no
/// `Fastcall`/`Thiscall` variant because no emulated import is one: a Win32 API
/// is `__stdcall` and the CRT is `__cdecl`. Adding one later is a variant here
/// and a compile error at every `match`, which is the point of it being an
/// enum. (The *outbound* direction — calling a 32-bit function this crate did
/// not write — has all four, in [`crate::win32_call`].)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimAbi {
    /// `__stdcall` taking `argc` arguments, each occupying one 4-byte slot: the
    /// **callee** pops `4 * argc` bytes.
    ///
    /// Every shim registered with this variant takes only 4-byte parameters, so
    /// `4 * argc` is the whole argument area. An API with an `__int64` or a
    /// `double` parameter needs two slots for it and this shorthand would
    /// understate the pop — which is what the link check in
    /// `rdex/tests/win32_abi_oracle.rs` catches, because the decorated name it
    /// asks the linker for carries **bytes**, not arguments.
    Stdcall {
        /// Four-byte **slots** the callee pops, not declared parameters. The
        /// two differ for any parameter wider than a slot; see the variant's
        /// own doc and [`arg_u64`](super::ApiCall::arg_u64).
        argc: u8,
    },
    /// `__cdecl`: the **caller** pops, so the trampoline pops nothing and the
    /// arity does not enter into it.
    Cdecl,
    /// An export that exists only in the 64-bit system DLLs, so there is no
    /// 32-bit callee whose stack discipline this could describe.
    ///
    /// In a 64-bit guest nothing pops anything, as for every other row. In a
    /// 32-bit guest the handler refuses the call by name before any stack
    /// arithmetic: the guest cannot have imported the name from any 32-bit
    /// DLL — it is in none — so the only way it reaches the trampoline is
    /// through this layer's `GetProcAddress`, which resolves by name alone,
    /// and Windows would have answered that lookup with `NULL`. Returning a
    /// value there would model a function the 32-bit host does not have, and
    /// popping any number of bytes for it would be a number checked against
    /// nothing.
    X64Only,
}

impl ShimAbi {
    /// `__stdcall` with `argc` 4-byte arguments.
    pub const fn stdcall(argc: u8) -> Self {
        ShimAbi::Stdcall { argc }
    }

    /// Bytes the callee pops before returning, in a 32-bit guest.
    ///
    /// Zero for `__cdecl`, where the caller pops, and `4 * argc` for
    /// `__stdcall`. In a 64-bit guest nothing pops anything — Win64 has no
    /// callee-pop convention — which is why this is asked only on the 32-bit
    /// path. Zero for a 64-bit-only export too, and never reached for one: its
    /// handler has refused the 32-bit call before the pop is computed.
    pub fn callee_pop_bytes(self) -> u64 {
        match self {
            ShimAbi::Cdecl | ShimAbi::X64Only => 0,
            ShimAbi::Stdcall { argc } => SLOT * u64::from(argc),
        }
    }

    /// The declared argument count, for the convention that has one that
    /// matters.
    ///
    /// `None` for `__cdecl` and for a 64-bit-only export; see the module docs
    /// for why neither is an omission.
    pub fn argc(self) -> Option<u8> {
        match self {
            ShimAbi::Cdecl | ShimAbi::X64Only => None,
            ShimAbi::Stdcall { argc } => Some(argc),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pop is the argument area, and `__cdecl` pops nothing.
    #[test]
    fn the_pop_is_four_bytes_per_argument_and_zero_for_cdecl() {
        assert_eq!(ShimAbi::Cdecl.callee_pop_bytes(), 0);
        assert_eq!(ShimAbi::Cdecl.argc(), None);
        assert_eq!(ShimAbi::stdcall(0).callee_pop_bytes(), 0);
        assert_eq!(ShimAbi::stdcall(3).callee_pop_bytes(), 12);
        assert_eq!(ShimAbi::stdcall(5).argc(), Some(5));
        assert_eq!(ShimAbi::X64Only.callee_pop_bytes(), 0);
        assert_eq!(ShimAbi::X64Only.argc(), None);
    }

    /// Three rows that pop nothing in a 32-bit guest are three different
    /// answers: a checked count of zero, a caller-pop convention, and no
    /// 32-bit callee at all. The link check treats each differently.
    #[test]
    fn a_64_bit_only_export_is_neither_a_cdecl_nor_a_zero_argument_stdcall() {
        assert_ne!(ShimAbi::X64Only, ShimAbi::Cdecl);
        assert_ne!(ShimAbi::X64Only, ShimAbi::stdcall(0));
    }

    /// A zero-argument `__stdcall` and a `__cdecl` pop the same number of
    /// bytes and are still different answers: the first is a count that was
    /// checked against the host's decoration and happens to be zero, the second
    /// is a convention with no count at all. Collapsing them would lose the
    /// distinction the link check relies on.
    #[test]
    fn a_zero_argument_stdcall_is_not_the_same_as_a_cdecl() {
        assert_eq!(
            ShimAbi::stdcall(0).callee_pop_bytes(),
            ShimAbi::Cdecl.callee_pop_bytes()
        );
        assert_ne!(ShimAbi::stdcall(0), ShimAbi::Cdecl);
    }
}
