//! The guest: an engine, its memory, and the address-space layout both were
//! built from.
//!
//! [`VMContext`] is what makes the architecture a fact the crate reads rather
//! than assumes — the decode width, which segment register carries the TEB,
//! and where the stack and heap bands are all come from
//! [`crate::ProcessTrait::get_architecture`]
//! through [`AddressSpaceLayout`], in one place, so a 32-bit guest cannot end
//! up decoded at bitness 64 with its TEB on the wrong segment.

use crate::address_space::AddressSpaceLayout;
use crate::process_trait::{ProcessArchitecture, ProcessTrait, VmMemory};
use anyhow::{Result, bail};
use remu64::memory::{CowMemory, MemoryTrait};
use remu64::{Engine, EngineMode, Permission, Register};

/// The CS selector of 32-bit (compatibility-mode) code on 64-bit Windows.
const WOW64_CS32: u16 = 0x23;
/// The CS selector of 64-bit code on 64-bit Windows — the value
/// `RtlCaptureContext` reports on the host (see `VMContext::new`).
const WOW64_CS64: u16 = 0x33;

/// Where a Microsoft x64 **call site** sits on a stack whose top is
/// `stack_top`, leaving `headroom` bytes of slack above it.
///
/// One definition, because there was nearly a second. The ABI requires
/// `RSP % 16 == 0` at a call site, which is what makes the callee see
/// `RSP % 16 == 8` once the `call` has pushed its 8-byte return address — the
/// invariant [`VMContext::reserve_call_frame`] re-establishes and that every
/// `movaps` against a spilled `__m128` depends on. The rounding is therefore
/// part of the rule and not a tidy-up: `stack_top - headroom` alone is aligned
/// only when both happen to be multiples of 16, and a caller whose headroom is
/// configurable (the TUI's `[stack] initial_offset`) can make it not be.
///
/// Rounding is **downwards**, into the mapped region, so the slack above RSP is
/// never smaller than `headroom` and the call site never moves up past the top
/// of the stack.
///
/// `headroom` is a parameter rather than a constant because its two callers
/// choose it differently — [`FunctionExecutor`](crate::FunctionExecutor) takes
/// one page, `remu64-tui` takes whatever the config file says — and the thing
/// worth sharing is the alignment rule, which neither of them should restate.
///
/// # Panics
///
/// In debug builds, if `headroom` exceeds `stack_top`. A headroom past the
/// bottom of the address space is a misconfiguration, and the subtraction
/// would otherwise wrap to a call site near `u64::MAX`.
pub fn call_site_rsp(stack_top: u64, headroom: u64) -> u64 {
    (stack_top - headroom) & !0xf
}

/// A guest address space with an engine attached, built over a process source.
pub struct VMContext {
    /// The engine, over copy-on-write memory whose base is the process image
    /// and whose overlay holds everything this crate wrote — the stack, the
    /// heap, the trampoline page and any synthesized zero page.
    ///
    /// Public because reading results back out of guest memory after a call is
    /// the normal thing to do, and because
    /// [`FunctionExecutor::heap_alloc`](crate::FunctionExecutor::heap_alloc)
    /// relies on borrowing it disjointly from its sibling fields.
    pub engine: Engine<CowMemory<VmMemory>>,
    /// The guest's architecture, as its process source reported it, and the
    /// address-space bands chosen from it. Public because
    /// [`FunctionExecutor`](crate::FunctionExecutor) and
    /// [`WindowsEnvironment`](crate::WindowsEnvironment) both lay memory out
    /// from it, and a second copy of the answer is a second thing that can
    /// disagree.
    pub layout: AddressSpaceLayout,
}

// Pure address calculation: do not materialize any host or guest storage until
// both rounding and subtraction succeeded.
fn stack_blob_range(top: u64, size: usize) -> Result<(u64, usize)> {
    let aligned = size
        .checked_add(15)
        .ok_or_else(|| anyhow::anyhow!("stack blob size overflow"))?
        & !15;
    let start = top
        .checked_sub(u64::try_from(aligned)?)
        .ok_or_else(|| anyhow::anyhow!("stack blob does not fit below the stack pointer"))?;
    Ok((start, aligned))
}

impl VMContext {
    /// Build an engine for `process`, in the mode and with the segment base its
    /// architecture calls for.
    ///
    /// # Why this branches, and on what
    ///
    /// This used to hardcode `Mode64` and `set_gs_base` and never ask.
    /// `get_architecture` had zero callers anywhere in the workspace, so a
    /// 32-bit process would have been decoded at bitness 64 and had its TEB
    /// hung off the wrong segment register — two wrong answers that both run to
    /// completion. This is the call that makes the architecture a fact the
    /// crate reads rather than a field nobody looks at.
    ///
    /// The two differences are not cosmetic:
    ///
    /// - **The mode** picks iced-x86's decoder bitness, which is where almost
    ///   everything mode-dependent actually happens: `0x40-0x47` is INC/DEC and
    ///   not REX, `0xC4/0xC5` is LES/LDS and not VEX, `mod=00 rm=101` is an
    ///   absolute disp32 and not RIP-relative.
    /// - **The segment** is the whole of how guest code finds its TEB. 32-bit
    ///   Windows puts it at `FS:[0]` and 64-bit Windows at `GS:[0]`, and remu64
    ///   adds a segment base only when the instruction carries an explicit
    ///   prefix — so setting the wrong one does not fault, it reads whatever
    ///   happens to be at the unprefixed address.
    ///
    /// `set_fs_base` had **zero callers and zero tests** before this. See
    /// `rdex/tests/vm_context_arch_test.rs`, which proves it through a guest
    /// `mov eax, fs:[..]` rather than through a getter — a setter observed only
    /// by its own getter has not been shown to reach the CPU at all.
    pub fn new(process: &dyn ProcessTrait) -> Result<Self> {
        let architecture = process.get_architecture();
        let layout = AddressSpaceLayout::for_architecture(architecture)?;

        let base_memory = process.create_memory()?;
        // The stack band is placed against the memory the process really has
        // (wave 6 task BAND): it is the one band mapped for every guest, and
        // the band the layout prefers can hold a dump's memory or an image the
        // host loader put there. The heap and the trampolines are placed the
        // same way (H10): their preferred bases are inside the range Windows
        // loads 64-bit DLLs into. Placed here, before anything is mapped over
        // the base, so every user of this layout — the executor, the SEH
        // chain's bounds, the environment's heap and trampolines, a caller
        // mapping `layout.stack()` itself — names the band that is mapped.
        let layout = layout.with_bands_placed(process, |address| base_memory.is_mapped(address))?;
        let mut cow_memory = CowMemory::new(base_memory);
        if let Some(peb) = process.synthetic_peb() {
            cow_memory.begin_write_watch(peb.base())?;
        }

        let mode = match architecture {
            ProcessArchitecture::X86 => EngineMode::Mode32,
            ProcessArchitecture::X64 => EngineMode::Mode64,
            // Unreachable: `for_architecture` above refuses ARM64 first. Kept
            // as a refusal rather than a `_ =>` arm so that adding a fourth
            // architecture is a compile error here and not a silent Mode64.
            ProcessArchitecture::Arm64 => bail!(
                "rdex cannot build an engine for an ARM64 process: remu64 decodes x86 and x86-64"
            ),
        };
        let mut engine = Engine::new_memory(mode, cow_memory);

        // The WOW64 code segments: `0x23` is 32-bit compatibility mode and
        // `0x33` is 64-bit mode, for a 32-bit and a 64-bit Windows process
        // alike. Which selector means which width is the OS's knowledge — the
        // engine has no GDT — so it is registered here, and the engine uses
        // it to tell a same-width far transfer (runs) from one that would
        // switch the code width: a 32-bit guest's `jmp 0x33:…` ("Heaven's
        // Gate") or a 64-bit guest's `retf` to `0x23`. The engine does not
        // switch, so those stop with `EmulatorError::FarTransferChangesCodeWidth`
        // instead of running on in the old width.
        engine.set_code_segment_width(WOW64_CS32, EngineMode::Mode32);
        engine.set_code_segment_width(WOW64_CS64, EngineMode::Mode64);

        // The proven TEB when the source proves one (a dump: never the other
        // world's TEB, task PEB-TEB64), else the one it built. VMContext has
        // no diagnostics sink: an `Unverified` TEB's `PE0180` is what
        // `FunctionExecutor::teb_notes` reports, and a caller building a
        // VMContext by hand reads `process.teb_proof()` itself.
        let teb_address = match process.teb_proof()? {
            Some(proven) => proven.address,
            None => process.get_teb_address()?,
        };
        match architecture {
            ProcessArchitecture::X86 => {
                engine.set_fs_base(teb_address);
                // A 32-bit Windows process runs under WOW64 on the 32-bit
                // (compatibility-mode) code selector `0x23` — the selector
                // the code-segment model above names as 32-bit code. Left
                // on the engine's default `0x10`, which the model does not
                // name, a same-segment `call far 0x23:f` / `retf` could not
                // come back. The other 32-bit selectors (DS/ES/SS `0x2b`,
                // FS `0x53` under WOW64) are not measured here and stay the
                // engine's defaults.
                engine.reg_write(Register::CS, WOW64_CS32 as u64);
            }
            ProcessArchitecture::X64 => {
                engine.set_gs_base(teb_address);
                // The segment selectors of a 64-bit user-mode Windows
                // thread, as the host's own `RtlCaptureContext` reports
                // them (measured 2026-09-18 in
                // `rdex/tests/unwind_host_oracle.rs`): `CS 0x33`,
                // `DS/ES/GS/SS 0x2b`, `FS 0x53`. The engine derives nothing
                // from a selector (its addressing is flat and a far branch
                // records the selector without loading a descriptor), so
                // these are what a guest reads with `mov ax, cs` and what
                // the `RtlCaptureContext` shim writes into `SegCs` — and
                // without them the shim's record would disagree with the
                // host's. For the 32-bit (WOW64) arm see above: CS is set to
                // 0x23, the rest were not measured and stay the defaults.
                for (register, selector) in [
                    (Register::CS, WOW64_CS64 as u64),
                    (Register::DS, 0x2b),
                    (Register::ES, 0x2b),
                    (Register::FS, 0x53),
                    (Register::GS, 0x2b),
                    (Register::SS, 0x2b),
                ] {
                    engine.reg_write(register, selector);
                }
                // The x87 control word a 64-bit Windows thread starts with:
                // `0x27f` — 53-bit precision, every exception masked, round
                // to nearest — as the host's own `RtlCaptureContext`
                // reports it (measured 2026-09-18 in
                // `rdex/tests/unwind_host_oracle.rs`, which until wave 5
                // task 3 exempted this byte from its byte-for-byte
                // comparison because the engine's default is the
                // architectural `0x37f`, 64-bit precision). `_controlfp`,
                // `fldcw` and every x87 result a guest computes at the
                // default precision depend on it. The 32-bit (WOW64) default
                // is `0x27f` on Windows too, but was not measured here and
                // stays the engine's.
                engine.cpu.fpu.control_word = 0x27f;
            }
            ProcessArchitecture::Arm64 => unreachable!("refused above"),
        }

        Ok(VMContext { engine, layout })
    }

    /// The guest's architecture, as its process source reported it.
    pub fn architecture(&self) -> ProcessArchitecture {
        self.layout.architecture()
    }

    /// Map `size` bytes of read/write stack **below** `base`, which is the
    /// stack's top.
    ///
    /// The mapped range is `base - size .. base`. Passing the lowest address
    /// instead maps a region the stack pointer is not inside, and the first
    /// push faults — see
    /// [`FunctionExecutor::stack_base`](crate::FunctionExecutor), which is the
    /// value this is meant to be called with.
    ///
    /// Does not move `RSP`; the caller places the stack pointer, because where
    /// it goes is a property of the frame being built rather than of the
    /// mapping.
    pub fn setup_stack(&mut self, base: u64, size: u64) -> Result<()> {
        self.engine.memory.map(
            base - size,
            size as usize,
            Permission::READ | Permission::WRITE,
        )?;
        Ok(())
    }

    /// Push raw bytes to the stack and return a pointer to them.
    ///
    /// This is the *data blob* helper — it is what a by-reference argument
    /// (`FName`, `FString`, an output buffer) is marshalled with, so it keeps
    /// the data area 16-byte aligned: every blob is rounded up to a multiple of
    /// 16 and the tail padding is zeroed. It is deliberately **not** how the
    /// Win64 stack-argument area is built; that area has an 8-byte stride (see
    /// [`reserve_call_frame`](Self::reserve_call_frame) and
    /// [`write_u64_at`](Self::write_u64_at)).
    pub fn push_bytes_to_stack(&mut self, data: &[u8]) -> Result<u64> {
        self.push_stack_blob(data, data.len())
    }

    pub(crate) fn push_zeroed_stack(&mut self, size: usize) -> Result<u64> {
        self.push_stack_blob(&[], size)
    }

    fn push_stack_blob(&mut self, prefix: &[u8], size: usize) -> Result<u64> {
        let (rsp, aligned) = stack_blob_range(self.engine.reg_read(Register::RSP), size)?;
        self.engine
            .memory
            .write_zero_padded(rsp, prefix, aligned - prefix.len())?;
        self.engine.reg_write(Register::RSP, rsp);
        Ok(rsp)
    }

    /// Check the address arithmetic used by the legacy infallible frame
    /// helpers before marshalling a fallible public call.
    pub(crate) fn try_reserve_call_frame(&mut self, size: u64, abi32: bool) -> Result<u64> {
        let residue = if abi32 { 12 } else { 8 };
        if self
            .engine
            .reg_read(Register::RSP)
            .checked_sub(size)
            .is_none_or(|raw| raw < residue)
        {
            bail!("aligned call frame does not fit below the stack pointer");
        }
        Ok(if abi32 {
            self.reserve_call_frame32(size)
        } else {
            self.reserve_call_frame(size)
        })
    }

    /// Push a 64-bit value, moving RSP down by exactly 8 bytes — what the
    /// hardware `push` does.
    ///
    /// A single push therefore *flips* the 16-byte alignment of RSP, and that
    /// is correct: Win64 aligns RSP to 16 at the call site, and the `call`'s
    /// pushed return address is precisely what makes the callee see
    /// `RSP % 16 == 8`. Callers that need a whole aligned frame should use
    /// [`reserve_call_frame`](Self::reserve_call_frame) rather than a run of
    /// pushes.
    pub fn push_u64(&mut self, value: u64) -> Result<()> {
        let new_rsp = self.engine.reg_read(Register::RSP) - 8;
        self.engine.memory.write(new_rsp, &value.to_le_bytes())?;
        self.engine.reg_write(Register::RSP, new_rsp);
        Ok(())
    }

    /// Carve a `size`-byte call frame off the stack and leave RSP where the
    /// callee expects to find it on entry: `RSP % 16 == 8`.
    ///
    /// The Microsoft x64 ABI guarantees `RSP % 16 == 0` *at the call site*, so
    /// once the `call` has pushed its 8-byte return address the callee starts
    /// with `RSP % 16 == 8`. RSP is rounded *down* to the nearest such address,
    /// so the frame is never smaller than `size`.
    ///
    /// The frame is reserved, not written: the caller fills the return-address
    /// slot and the argument slots with [`write_u64_at`](Self::write_u64_at)
    /// and leaves the shadow space uninitialised, exactly as a real `call`
    /// does. Returns the callee's entry RSP.
    pub fn reserve_call_frame(&mut self, size: u64) -> u64 {
        let raw = self.engine.reg_read(Register::RSP) - size;
        let entry_rsp = ((raw - 8) & !15) + 8;
        self.engine.reg_write(Register::RSP, entry_rsp);
        entry_rsp
    }

    /// Carve a `size`-byte call frame off the stack and leave ESP where a
    /// 32-bit callee expects to find it on entry.
    ///
    /// The 32-bit sibling of [`reserve_call_frame`](Self::reserve_call_frame),
    /// and a sibling rather than a parameterisation for the reason
    /// [`crate::win32_call`] gives: the Win64 path is the one with a hardware
    /// oracle behind it and is not worth risking to save a branch.
    ///
    /// The invariant is different at 32 bits. There is no shadow space and the
    /// slots are four bytes, so what matters is that the **argument area**
    /// starts 16-byte aligned: `(entry_esp + 4) % 16 == 0`, the return address
    /// occupying the four bytes below it. That is what a compiler-generated
    /// caller keeping the stack aligned for SSE produces, and it satisfies the
    /// 4-byte minimum the platform actually requires. ESP is rounded *down*, so
    /// the frame is never smaller than `size`.
    pub fn reserve_call_frame32(&mut self, size: u64) -> u64 {
        let raw = self.engine.reg_read(Register::RSP) - size;
        let entry_esp = ((raw - 12) & !15) + 12;
        self.engine.reg_write(Register::RSP, entry_esp);
        entry_esp
    }

    /// Write a 32-bit value at an absolute address without moving ESP.
    ///
    /// The 32-bit counterpart of [`write_u64_at`](Self::write_u64_at). Writing
    /// eight bytes into a 32-bit frame would overwrite the slot above — the
    /// next argument, or the return address.
    pub fn write_u32_at(&mut self, address: u64, value: u32) -> Result<()> {
        self.engine.memory.write(address, &value.to_le_bytes())?;
        Ok(())
    }

    /// Write a 64-bit value at an absolute address without moving RSP.
    ///
    /// This is how a frame carved by
    /// [`reserve_call_frame`](Self::reserve_call_frame) is filled in: Win64
    /// gives every stack argument exactly 8 bytes, so the slots are *addressed*
    /// rather than pushed.
    pub fn write_u64_at(&mut self, address: u64, value: u64) -> Result<()> {
        self.engine.memory.write(address, &value.to_le_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stack_blob_geometry_checks_rounding_and_subtraction_without_allocating() {
        assert_eq!(stack_blob_range(16, 0).unwrap(), (16, 0));
        assert_eq!(stack_blob_range(16, 15).unwrap(), (0, 16));
        assert_eq!(stack_blob_range(32, 17).unwrap(), (0, 32));
        assert!(stack_blob_range(31, 17).is_err());
        assert!(stack_blob_range(u64::MAX, usize::MAX).is_err());
    }

    use crate::fastcall::{ArgumentType, CallingConvention, ReturnKind};
    use remu64::memory::OwnedMemory;

    // Mock process for testing
    struct MockProcess;

    impl MockProcess {
        fn new() -> Self {
            Self
        }
    }

    impl ProcessTrait for MockProcess {
        fn get_module_by_name(&self, _name: &str) -> Option<crate::process_trait::ModuleInfo> {
            None
        }

        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }

        fn list_modules(&self) -> Vec<crate::process_trait::ModuleInfo> {
            Vec::new()
        }

        fn find_module_for_address(
            &self,
            _address: u64,
        ) -> Option<crate::process_trait::ModuleHit> {
            None
        }

        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }

        fn get_teb_address(&self) -> Result<u64> {
            Ok(0x7fff_0000_0000)
        }

        fn get_architecture(&self) -> crate::process_trait::ProcessArchitecture {
            crate::process_trait::ProcessArchitecture::X64
        }
    }

    const STACK_BASE: u64 = 0x0001_0000_0000;
    const STACK_SIZE: u64 = 0x100000; // 1 MiB
    const RETURN_ADDRESS: u64 = 0xFFFF_8000_0000_0000;

    /// A context whose RSP sits where the ABI says a call site's RSP sits:
    /// 16-byte aligned, with room below it for the whole frame.
    fn context_at_a_call_site() -> VMContext {
        let mut ctx = VMContext::new(&MockProcess::new()).unwrap();
        ctx.setup_stack(STACK_BASE, STACK_SIZE).unwrap();

        let call_site_rsp = STACK_BASE - 0x1000;
        assert_eq!(
            call_site_rsp % 16,
            0,
            "the ABI requires RSP % 16 == 0 at the call site, so the fixture must start there"
        );
        ctx.engine.reg_write(Register::RSP, call_site_rsp);
        ctx
    }

    #[test]
    fn setup_fastcall_leaves_rsp_at_8_mod_16_because_the_call_pushed_a_return_address() {
        let mut ctx = context_at_a_call_site();

        CallingConvention::setup_fastcall(
            &mut ctx,
            vec![ArgumentType::Integer(1), ArgumentType::Integer(2)],
            RETURN_ADDRESS,
            ReturnKind::InRegister,
        )
        .unwrap();

        let entry_rsp = ctx.engine.reg_read(Register::RSP);
        assert_eq!(
            entry_rsp % 16,
            8,
            "Win64 aligns RSP to 16 *before* the call, so with the return address pushed the \
             callee must see RSP % 16 == 8, but entry RSP is {:#x}",
            entry_rsp
        );
    }

    #[test]
    fn setup_fastcall_holds_the_entry_alignment_for_every_argument_count() {
        // Both parities of the stack-argument count matter: an odd number of
        // 8-byte slots is what a frame built with an 8-byte stride has to pad
        // for, and getting that wrong is invisible until the callee executes an
        // aligned SSE spill.
        for argc in 0..=10usize {
            let mut ctx = context_at_a_call_site();
            let args = (0..argc)
                .map(|i| ArgumentType::Integer(i as u64))
                .collect::<Vec<_>>();

            CallingConvention::setup_fastcall(
                &mut ctx,
                args,
                RETURN_ADDRESS,
                ReturnKind::InRegister,
            )
            .unwrap();

            let entry_rsp = ctx.engine.reg_read(Register::RSP);
            assert_eq!(
                entry_rsp % 16,
                8,
                "the ABI's entry invariant RSP % 16 == 8 must hold for every argument count, but \
                 with {} arguments entry RSP is {:#x}",
                argc,
                entry_rsp
            );
        }
    }

    #[test]
    fn setup_fastcall_lays_out_the_return_address_shadow_space_and_8_byte_argument_slots() {
        let mut ctx = context_at_a_call_site();

        CallingConvention::setup_fastcall(
            &mut ctx,
            vec![
                ArgumentType::Integer(1),
                ArgumentType::Integer(2),
                ArgumentType::Integer(3),
                ArgumentType::Integer(4),
                ArgumentType::Integer(5),
                ArgumentType::Integer(6),
            ],
            RETURN_ADDRESS,
            ReturnKind::InRegister,
        )
        .unwrap();

        let entry_rsp = ctx.engine.reg_read(Register::RSP);
        let read = |ctx: &mut VMContext, addr: u64| {
            let mut bytes = [0u8; 8];
            ctx.engine.memory.read(addr, &mut bytes).unwrap();
            u64::from_le_bytes(bytes)
        };

        assert_eq!(
            read(&mut ctx, entry_rsp),
            RETURN_ADDRESS,
            "the ABI puts the return address at [RSP] on entry"
        );
        assert_eq!(
            read(&mut ctx, entry_rsp + 0x28),
            5,
            "the ABI puts the fifth argument at [RSP+0x28], just above the 32-byte shadow space"
        );
        assert_eq!(
            read(&mut ctx, entry_rsp + 0x30),
            6,
            "the ABI gives each stack argument exactly 8 bytes, so the sixth lands at [RSP+0x30]"
        );

        // The shadow space is the callee's to spill RCX/RDX/R8/R9 into: it must
        // be mapped and writable even though the caller leaves it undefined.
        for offset in (8..0x28).step_by(8) {
            ctx.write_u64_at(entry_rsp + offset, 0xdead_beef).unwrap();
            assert_eq!(
                read(&mut ctx, entry_rsp + offset),
                0xdead_beef,
                "the 32-byte shadow space at [RSP+8..RSP+0x28] must be writable home space"
            );
        }
    }

    #[test]
    fn push_bytes_to_stack_keeps_the_data_area_16_byte_aligned() {
        let mut ctx = context_at_a_call_site();

        // A by-reference argument's storage must be 16-byte aligned so the
        // callee can use aligned SSE loads on it, whatever the blob's length.
        for &size in &[1usize, 5, 8, 12, 16, 17, 24, 32, 33] {
            let pointer = ctx.push_bytes_to_stack(&vec![0x42u8; size]).unwrap();

            assert_eq!(
                pointer % 16,
                0,
                "a {}-byte data blob must be handed out 16-byte aligned, but it landed at {:#x}",
                size,
                pointer
            );
            assert_eq!(
                ctx.engine.reg_read(Register::RSP) % 16,
                0,
                "the data area must stay 16-byte aligned after pushing {} bytes",
                size
            );
        }
    }

    #[test]
    fn push_u64_moves_rsp_by_exactly_eight_bytes_like_the_hardware_push() {
        let mut ctx = context_at_a_call_site();
        let before = ctx.engine.reg_read(Register::RSP);

        ctx.push_u64(0x1234_5678_90ab_cdef).unwrap();

        let after = ctx.engine.reg_read(Register::RSP);
        assert_eq!(
            before - after,
            8,
            "a 64-bit push moves RSP by 8 — padding it to 16 would make every stack slot twice \
             the width the ABI gives it"
        );

        let mut bytes = [0u8; 8];
        ctx.engine.memory.read(after, &mut bytes).unwrap();
        assert_eq!(
            u64::from_le_bytes(bytes),
            0x1234_5678_90ab_cdef,
            "the pushed value belongs at the new [RSP]"
        );
    }

    #[test]
    fn a_data_blob_pushed_before_a_call_survives_the_frame_setup_and_stays_aligned() {
        let mut ctx = context_at_a_call_site();

        let blob = b"hello"; // deliberately not a multiple of 16
        let blob_pointer = ctx.push_bytes_to_stack(blob).unwrap();
        assert_eq!(
            blob_pointer % 16,
            0,
            "the data area is 16-byte granular, so a 5-byte blob is still 16-byte aligned"
        );

        CallingConvention::setup_fastcall(
            &mut ctx,
            vec![ArgumentType::Pointer(blob_pointer)],
            RETURN_ADDRESS,
            ReturnKind::InRegister,
        )
        .unwrap();

        let entry_rsp = ctx.engine.reg_read(Register::RSP);
        assert_eq!(
            entry_rsp % 16,
            8,
            "a 16-byte-granular data area must not disturb the ABI's RSP % 16 == 8 on entry"
        );
        assert!(
            entry_rsp < blob_pointer,
            "the call frame must be carved out below the data area, leaving the blob intact"
        );
        assert_eq!(
            ctx.engine.reg_read(Register::RCX),
            blob_pointer,
            "the first argument is passed in RCX"
        );

        let mut bytes = [0u8; 5];
        ctx.engine.memory.read(blob_pointer, &mut bytes).unwrap();
        assert_eq!(&bytes, blob, "the frame setup must not overwrite the blob");
    }
}
