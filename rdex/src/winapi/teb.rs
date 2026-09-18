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
//! [`ProcessArchitecture`], and a caller that has not said which architecture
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

use anyhow::{Result, bail};
use remu64::memory::MemoryTrait;

use crate::process_trait::ProcessArchitecture;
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

/// Where the TEB fields this layer touches sit, for one guest architecture.
///
/// Build one with [`for_architecture`](Self::for_architecture), or take one
/// from [`AddressSpaceLayout::teb_fields`](crate::AddressSpaceLayout::teb_fields)
/// — which is the route that cannot disagree with the band the TEB was mapped
/// in, because both come from the same architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TebLayout {
    architecture: ProcessArchitecture,
    self_pointer: u64,
    client_id_process: u64,
    client_id_thread: u64,
    peb: u64,
    last_error: u64,
    tls_slots: u64,
    stack_base: u64,
    stack_limit: u64,
    pointer_bytes: u64,
}

/// The x86-64 TEB, as `winapi_host_oracle.rs` measures it on the host.
const X64: TebLayout = TebLayout {
    architecture: ProcessArchitecture::X64,
    self_pointer: 0x30,
    client_id_process: 0x40,
    client_id_thread: 0x48,
    peb: 0x60,
    last_error: 0x68,
    tls_slots: 0x1480,
    stack_base: 0x08,
    stack_limit: 0x10,
    pointer_bytes: 8,
};

/// The 32-bit TEB, as `wow64_host_oracle.rs` measures it in a real WoW64
/// process on the host.
const X86: TebLayout = TebLayout {
    architecture: ProcessArchitecture::X86,
    self_pointer: 0x18,
    client_id_process: 0x20,
    client_id_thread: 0x24,
    peb: 0x30,
    last_error: 0x34,
    tls_slots: 0xE10,
    stack_base: 0x04,
    stack_limit: 0x08,
    pointer_bytes: 4,
};

impl TebLayout {
    /// The x86-64 TEB shape, as a constant.
    ///
    /// [`for_architecture`](Self::for_architecture) is the route a caller with
    /// an architecture in hand takes; these two exist so that a *constant* can
    /// be derived from this module rather than copied out of it — a test that
    /// needs `0x68` at compile time writes `TebLayout::X64.last_error(0)` and
    /// is then checking this file rather than agreeing with itself.
    pub const X64: TebLayout = X64;

    /// The 32-bit TEB shape. See [`X64`](Self::X64).
    pub const X86: TebLayout = X86;

    /// The TEB layout for `architecture`.
    ///
    /// `Arm64` is an error and not a default, for the reason
    /// [`AddressSpaceLayout::for_architecture`](crate::AddressSpaceLayout::for_architecture)
    /// gives: answering with the x64 offsets would hand back a plausible TEB
    /// for a guest whose first instruction cannot be decoded.
    pub fn for_architecture(architecture: ProcessArchitecture) -> Result<Self> {
        match architecture {
            ProcessArchitecture::X64 => Ok(X64),
            ProcessArchitecture::X86 => Ok(X86),
            ProcessArchitecture::Arm64 => bail!(
                "rdex has no TEB layout for ARM64: this emulator executes x86 and x86-64 only, \
                 and an ARM64 thread's TEB has neither of these shapes"
            ),
        }
    }

    /// Which guest this layout is for.
    pub const fn architecture(&self) -> ProcessArchitecture {
        self.architecture
    }

    /// How wide a pointer — and a TLS slot — is in this guest.
    pub const fn pointer_bytes(&self) -> u64 {
        self.pointer_bytes
    }

    /// `TEB.NtTib.Self`: the TEB's own address, stored inside itself.
    pub const fn self_pointer(&self, teb: u64) -> u64 {
        teb + self.self_pointer
    }

    /// `TEB.ClientId.UniqueProcess`.
    pub const fn client_id_process(&self, teb: u64) -> u64 {
        teb + self.client_id_process
    }

    /// `TEB.ClientId.UniqueThread`.
    pub const fn client_id_thread(&self, teb: u64) -> u64 {
        teb + self.client_id_thread
    }

    /// `TEB.ProcessEnvironmentBlock`.
    pub const fn peb(&self, teb: u64) -> u64 {
        teb + self.peb
    }

    /// `TEB.LastErrorValue`. A `ULONG` at both widths — what moves is *where*
    /// it is, not how big it is.
    pub const fn last_error(&self, teb: u64) -> u64 {
        teb + self.last_error
    }

    /// The base of `TEB.TlsSlots`.
    pub const fn tls_slots(&self, teb: u64) -> u64 {
        teb + self.tls_slots
    }

    /// `TEB.NtTib.StackBase`: the **top** of the thread's stack (the higher
    /// address). The second pointer of the TIB, right after
    /// `ExceptionList` — which is offset zero at both widths and so is not
    /// a field this layout chooses (`crate::peb::teb_link` states it).
    /// Not measured by the TEB probes, which move a field through an API
    /// and look for it; these two are `winnt.h`'s `NT_TIB` and are
    /// exercised by the 32-bit dispatcher's chain-bounds check in
    /// `tests/seh32_host_oracle.rs`.
    pub const fn stack_base(&self, teb: u64) -> u64 {
        teb + self.stack_base
    }

    /// `TEB.NtTib.StackLimit`: the lowest committed address of the stack.
    pub const fn stack_limit(&self, teb: u64) -> u64 {
        teb + self.stack_limit
    }

    /// The address of TLS slot `index`, which is the base plus `index` strides.
    ///
    /// The caller is responsible for rejecting an index at or above
    /// [`TLS_MINIMUM_AVAILABLE`]; [`tls::slot_address`](super::tls::slot_address)
    /// is the one that does, and this is the arithmetic under it.
    pub const fn tls_slot(&self, teb: u64, index: u32) -> u64 {
        self.tls_slots(teb) + self.pointer_bytes * index as u64
    }

    /// One past the last byte of the TEB this layer will read or write.
    ///
    /// The TLS array is the highest field here at both widths, so this is where
    /// it ends. [`PeProcess`](crate::PeProcess) maps a synthetic TEB and needs
    /// to know it is big enough; asking is better than a second constant that
    /// has to be kept in step by hand.
    pub const fn highest_field_end(&self, teb: u64) -> u64 {
        self.tls_slot(teb, TLS_MINIMUM_AVAILABLE)
    }
}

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
