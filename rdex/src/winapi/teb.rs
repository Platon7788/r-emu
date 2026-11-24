//! Where the fields this layer reads live inside a TEB, chosen by the guest's
//! architecture.
//!
//! # Why this exists
//!
//! Every offset here used to be a `const` with `on x64` in its doc comment and
//! no branch anywhere. That is not a wrong answer for a 32-bit guest, it is a
//! **live field that is not the one meant**: a 32-bit TEB has a `ULONG` at
//! `+0x68` too — `TEB.Win32ThreadInfo`'s neighbourhood — so `GetLastError`
//! reading `TEB+0x68` returns a number, the guest branches on it, and nothing
//! anywhere reports a problem. The whole of Stage 6.3 is that failure class,
//! and this module is where it is removed: the offsets become a function of
//! [`ProcessArchitecture`](crate::ProcessArchitecture), and a caller that has not said which architecture
//! it means cannot reach one.
//!
//! # The numbers are measured, not tabulated
//!
//! `rdex/tests/winapi_host_oracle.rs` finds the **x64** offsets by writing a
//! sentinel through the host's own `SetLastError` / `TlsSetValue` and searching
//! this thread's TEB for the word that changed. `rdex/tests/wow64_host_oracle.rs`
//! does exactly the same thing for **x86**, in a real 32-bit process: it builds
//! a small `i686-pc-windows-msvc` probe, runs it, and the probe reports which
//! byte of its own TEB each API moved. Both files then require the values below
//! to be the ones the host used. A constant with no measurement behind it is
//! what this module exists to stop being.
//!
//! The x86 numbers were first produced that way on 2026-09-06:
//! `NtTib.Self` `0x18`, `ClientId` `0x20`/`0x24`, `ProcessEnvironmentBlock`
//! `0x30`, `LastErrorValue` `0x34`, `TlsSlots` `0xE10` at a 4-byte stride, 64
//! inline slots — the same slot count as x64, which is the one number that does
//! *not* change with the width and so is not repeated here.
//!
//! # What a slot's width means
//!
//! [`TebLayout::pointer_bytes`] is both the TLS slot stride and the width of
//! every pointer-shaped TEB field. A `TlsGetValue` that reads eight bytes out of
//! a 32-bit slot array returns slot `i` with slot `i+1` in its high half — a
//! value the guest's own inlined `mov eax, fs:[0xE10 + 4*i]` would never see.
//! That is the same disagreement between the called and the inlined path that
//! [`tls`](super::tls) exists to prevent, arriving through the width instead of
//! through the base.

use remu64::memory::MemoryTrait;

use crate::syscall::GuestEngine;

/// The number of slots in `TEB.TlsSlots` itself, before the expansion array at
/// `TEB.TlsExpansionSlots` is involved.
///
/// **The same on both architectures**, which is why it is not a field of
/// [`TebLayout`]: `TLS_MINIMUM_AVAILABLE` is 64 on x64 and 64 on x86, both
/// measured rather than assumed — `winapi_host_oracle.rs` counts the host's
/// inline slots and `wow64_host_oracle.rs` counts a 32-bit process's. Re-stating
/// it per architecture would invite the two copies to drift apart while nothing
/// checked them.
pub use super::tls::TLS_MINIMUM_AVAILABLE;

// Defined in `teb_worlds`, which sits below `winapi` and reads TEBs out of a
// dump with it (task ARCH-AUDIT-1).
pub use crate::teb_worlds::TebLayout;

/// Read a pointer-shaped value out of guest memory at the guest's own width,
/// zero-extended.
///
/// **The one statement of that dispatch in the crate.** A TEB field, a TLS
/// slot and an in/out `PVOID*` parameter are all the same question — how many
/// bytes is a pointer here — and answering it in three places would let the
/// three drift. Reading eight bytes where the guest holds four does not fail:
/// it returns the next four bytes of whatever follows in the high half, which
/// for a TLS slot is the next slot and for a stack out-parameter is the next
/// local.
pub fn read_pointer(engine: &GuestEngine, layout: &TebLayout, address: u64) -> remu64::Result<u64> {
    match layout.pointer_bytes() {
        4 => Ok(u64::from(engine.memory.read_u32(address)?)),
        _ => engine.memory.read_u64(address),
    }
}

/// Write a pointer-shaped value into guest memory at the guest's own width.
///
/// The low half of `value` for a 32-bit guest, exactly as the guest's own
/// `mov [..], eax` would store it. Writing eight bytes there would overwrite
/// the four bytes after the destination.
pub fn write_pointer(
    engine: &mut GuestEngine,
    layout: &TebLayout,
    address: u64,
    value: u64,
) -> remu64::Result<()> {
    match layout.pointer_bytes() {
        4 => engine.memory.write_u32(address, value as u32),
        _ => engine.memory.write_u64(address, value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::thread_context::ProcessArchitecture;

    /// The two layouts must not agree on a single offset that matters.
    ///
    /// Not decoration: the defect this module removes is one architecture's
    /// offsets used for the other, and a test that only checked "the x64 values
    /// are still the x64 values" would pass against a `for_architecture` whose
    /// `X86` arm returned `X64`.
    #[test]
    fn no_field_sits_at_the_same_offset_in_both_layouts() {
        let x64 = TebLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        let x86 = TebLayout::for_architecture(ProcessArchitecture::X86).unwrap();

        type Field = fn(&TebLayout, u64) -> u64;
        let fields: [(&str, Field); 8] = [
            ("NtTib.Self", TebLayout::self_pointer),
            ("NtTib.StackBase", TebLayout::stack_base),
            ("NtTib.StackLimit", TebLayout::stack_limit),
            ("ClientId.UniqueProcess", TebLayout::client_id_process),
            ("ClientId.UniqueThread", TebLayout::client_id_thread),
            ("ProcessEnvironmentBlock", TebLayout::peb),
            ("LastErrorValue", TebLayout::last_error),
            ("TlsSlots", TebLayout::tls_slots),
        ];
        for (name, field) in fields {
            assert_ne!(
                field(&x64, 0),
                field(&x86, 0),
                "{name} is at the same offset in both layouts, so nothing here would notice one \
                 architecture's offsets being used for the other"
            );
        }
        assert_ne!(x64.pointer_bytes(), x86.pointer_bytes());
    }

    /// The stride is the pointer width, and a TLS index is scaled by it. A
    /// stride of 8 in a 32-bit layout reads slot `i` with slot `i+1` in its
    /// high half.
    #[test]
    fn a_tls_index_is_scaled_by_the_guests_pointer_width() {
        let x86 = TebLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        assert_eq!(x86.tls_slot(0, 0), x86.tls_slots(0));
        assert_eq!(x86.tls_slot(0, 1) - x86.tls_slot(0, 0), 4);

        let x64 = TebLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        assert_eq!(x64.tls_slot(0, 1) - x64.tls_slot(0, 0), 8);
    }

    /// The address arithmetic is relative to the TEB it is given, not to zero.
    #[test]
    fn every_field_is_relative_to_the_teb_it_is_asked_about() {
        let layout = TebLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        const BASE: u64 = 0x7020_0000;
        assert_eq!(layout.last_error(BASE), BASE + 0x34);
        assert_eq!(layout.tls_slot(BASE, 7), BASE + 0xE10 + 28);
        assert_eq!(layout.peb(BASE), BASE + 0x30);
    }

    /// An engine over an empty owned memory, for the width tests below.
    fn new_engine() -> GuestEngine {
        use remu64::memory::{CowMemory, OwnedMemory};
        let backing: crate::process_trait::VmMemory = std::sync::Arc::new(OwnedMemory::new());
        let mut engine =
            remu64::Engine::new_memory(remu64::EngineMode::Mode32, CowMemory::new(backing));
        engine
            .memory
            .map(
                0x1000,
                0x1000,
                remu64::Permission::READ | remu64::Permission::WRITE,
            )
            .unwrap();
        engine
    }

    /// A 32-bit write touches four bytes and a 64-bit write touches eight.
    ///
    /// **What this is about is the neighbour**, not the destination: a
    /// pointer-width write that is eight bytes wide in a 32-bit guest destroys
    /// the next slot, the next local, or the caller's saved register — and then
    /// reads back correctly, because the value it wrote is still there.
    ///
    /// So the neighbour is written *first*, with a sentinel, and checked
    /// afterwards. The first version of this test wrote the two slots in
    /// address order and asserted both read back; a `write_u32` mutated to
    /// `write_u64` survived it, because the second write landed on top of the
    /// first one's overflow. That mutant is the reason this comment exists.
    #[test]
    fn a_pointer_write_touches_exactly_the_guests_pointer_width() {
        const AT: u64 = 0x1100;
        const NEIGHBOUR: u64 = 0xFEED_FACE;

        let mut engine = new_engine();
        write_pointer(&mut engine, &TebLayout::X86, AT + 4, NEIGHBOUR).unwrap();
        write_pointer(&mut engine, &TebLayout::X86, AT, 0xAAAA_BBBB).unwrap();
        assert_eq!(
            read_pointer(&engine, &TebLayout::X86, AT).unwrap(),
            0xAAAA_BBBB
        );
        assert_eq!(
            read_pointer(&engine, &TebLayout::X86, AT + 4).unwrap(),
            NEIGHBOUR,
            "the 32-bit write reached four bytes past itself and overwrote the next slot"
        );

        // And the same sequence at 64 bits *does* overwrite the neighbour,
        // which is what makes the assertion above a check rather than a
        // property of the fixture.
        let mut engine = new_engine();
        write_pointer(&mut engine, &TebLayout::X86, AT + 4, NEIGHBOUR).unwrap();
        write_pointer(&mut engine, &TebLayout::X64, AT, 0x1111_2222_3333_4444).unwrap();
        assert_eq!(
            read_pointer(&engine, &TebLayout::X64, AT).unwrap(),
            0x1111_2222_3333_4444
        );
        assert_eq!(
            read_pointer(&engine, &TebLayout::X86, AT + 4).unwrap(),
            0x1111_2222,
            "a 64-bit write does take the neighbour's four bytes"
        );
    }

    /// A 32-bit read is zero-extended and does **not** take the following four
    /// bytes into its high half.
    #[test]
    fn a_32_bit_pointer_read_does_not_swallow_the_next_word() {
        let mut engine = new_engine();
        const AT: u64 = 0x1200;
        write_pointer(&mut engine, &TebLayout::X64, AT, 0xDEAD_BEEF_1234_5678).unwrap();
        assert_eq!(
            read_pointer(&engine, &TebLayout::X86, AT).unwrap(),
            0x1234_5678,
            "a 32-bit read is the low word, zero-extended — what the guest's own `mov eax, [..]` \
             leaves in RAX"
        );
    }

    #[test]
    fn there_is_no_teb_layout_for_an_architecture_this_emulator_cannot_execute() {
        let error = TebLayout::for_architecture(ProcessArchitecture::Arm64)
            .expect_err("rdex does not emulate ARM64");
        assert!(
            error.to_string().to_lowercase().contains("arm64"),
            "the refusal must name the architecture, but said: {error}"
        );
    }
}
