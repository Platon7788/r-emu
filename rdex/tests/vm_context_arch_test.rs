//! Stage 6.2: the engine `VMContext` builds is chosen by the guest's
//! architecture, and the segment base it sets is observed **by the guest**.
//!
//! # Why the guest read, and not a getter
//!
//! `Engine::set_fs_base` had **zero callers and zero tests** in the whole
//! workspace before this — the API the 32-bit TEB needs existed and had never
//! been exercised. A test that sets it and reads it back through a getter
//! proves the field round-trips through a struct; it does not prove the base
//! ever reaches address translation, which is the only thing anyone wants from
//! it. So every assertion here runs an instruction with an explicit segment
//! prefix and looks at what the guest got.
//!
//! Each read is arranged so that the *unset* answer is also a mapped, readable
//! address holding a different, recognisable value. A segment base that never
//! reaches the effective-address computation therefore produces
//! [`DECOY`] rather than a fault — because a fault would be a test that passes
//! for the wrong reason on any implementation that happens to leave the low
//! pages unmapped.

use anyhow::Result;
use iced_x86::code_asm::*;
use rdex::process_trait::{ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory};
use rdex::{AddressSpaceLayout, VMContext};
use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{Permission, Register};

/// Where the fixture's code goes. Below 4 GiB so the same address works for a
/// 32-bit guest and a 64-bit one.
const CODE_BASE: u64 = 0x0010_0000;

/// The offset the guest reads through its TEB segment. An arbitrary probe, not
/// a claim about the TEB's layout — the layout by architecture is Stage 6.3.
const PROBE_OFFSET: u64 = 0x2018;

/// What sits at `teb + PROBE_OFFSET`. Seeing this means the segment base
/// reached the effective address.
const THROUGH_THE_SEGMENT: u64 = 0xF00D_FACE;

/// What sits at `PROBE_OFFSET` with no base added. Seeing this means the
/// segment base was never applied — the failure a getter-based test cannot
/// tell apart from success.
const DECOY: u64 = 0xDEAD_BEEF;

/// A process source that reports whatever architecture the test asks for.
///
/// `VMContext::new` reads exactly two things off a process — its architecture
/// and its TEB — so this is the whole surface the branch under test sees.
struct FakeProcess {
    architecture: ProcessArchitecture,
    teb: u64,
}

impl ProcessTrait for FakeProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        Vec::new()
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> Result<VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> Result<u64> {
        Ok(self.teb)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        self.architecture
    }
}

/// Which segment prefix the probe instruction carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Through {
    Fs,
    Gs,
}

/// Assemble `mov <acc>, <seg>:[<cx>]` for `bits`, with the offset loaded into
/// CX first so the address is a plain register and cannot be confused with a
/// RIP-relative or absolute-disp32 encoding.
fn probe(bits: u32, through: Through) -> Vec<u8> {
    let mut asm = CodeAssembler::new(bits).expect("iced accepts bitness 32 and 64");
    if bits == 32 {
        asm.mov(ecx, PROBE_OFFSET as u32).unwrap();
        match through {
            Through::Fs => asm.mov(eax, dword_ptr(ecx).fs()).unwrap(),
            Through::Gs => asm.mov(eax, dword_ptr(ecx).gs()).unwrap(),
        }
    } else {
        asm.mov(rcx, PROBE_OFFSET).unwrap();
        match through {
            Through::Fs => asm.mov(rax, qword_ptr(rcx).fs()).unwrap(),
            Through::Gs => asm.mov(rax, qword_ptr(rcx).gs()).unwrap(),
        }
    }
    let bytes = asm.assemble(CODE_BASE).expect("the probe assembles");

    // Decode-back: an instruction assembled at the wrong bitness would still
    // execute and would still produce *an* answer, and the answer would be
    // about a different instruction than this function's name claims.
    let mut decoder = iced_x86::Decoder::with_ip(bits, &bytes, CODE_BASE, 0);
    let _load_ecx = decoder.decode();
    let load = decoder.decode();
    assert!(
        load.has_segment_prefix(),
        "the probe must carry an explicit segment prefix, or remu64 adds no base at all"
    );
    assert_eq!(
        load.segment_prefix(),
        match through {
            Through::Fs => iced_x86::Register::FS,
            Through::Gs => iced_x86::Register::GS,
        },
        "the probe must read through the segment the test names"
    );

    bytes
}

/// Build a context for `architecture`, lay out the two readable answers, and
/// run the probe. Returns what the accumulator holds afterwards.
fn read_through_segment(architecture: ProcessArchitecture, through: Through) -> u64 {
    let layout = AddressSpaceLayout::for_architecture(architecture).unwrap();
    let teb = layout.teb().base;

    let mut ctx = VMContext::new(&FakeProcess { architecture, teb }).unwrap();
    let bits = architecture.pointer_width_bits();

    let code = probe(bits, through);
    ctx.engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::all())
        .unwrap();
    ctx.engine.memory.write(CODE_BASE, &code).unwrap();

    // The answer a working segment base produces.
    ctx.engine
        .memory
        .map(teb, 0x3000, Permission::READ | Permission::WRITE)
        .unwrap();
    ctx.engine
        .memory
        .write(teb + PROBE_OFFSET, &THROUGH_THE_SEGMENT.to_le_bytes())
        .unwrap();

    // The answer a base of zero produces — mapped and readable, so that
    // "the base was never applied" is a wrong *value* and not a fault.
    ctx.engine
        .memory
        .map(0x2000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    ctx.engine
        .memory
        .write(PROBE_OFFSET, &DECOY.to_le_bytes())
        .unwrap();

    ctx.engine.reg_write(Register::RAX, 0);
    ctx.engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap_or_else(|error| panic!("the probe must run: {error}"));

    ctx.engine.reg_read(Register::RAX) & 0xFFFF_FFFF
}

/// **The first test `set_fs_base` has ever had**, and it observes the base
/// through a guest read.
#[test]
fn a_32_bit_guest_reaches_its_teb_through_fs() {
    let seen = read_through_segment(ProcessArchitecture::X86, Through::Fs);
    assert_eq!(
        seen, THROUGH_THE_SEGMENT,
        "a 32-bit guest's FS base must reach address translation; reading {DECOY:#x} would mean \
         set_fs_base wrote a field nothing consults"
    );
}

/// The 64-bit half, unchanged, asserted the same way — so that "the branch
/// picked the right segment" is a claim about both arms rather than about one.
#[test]
fn a_64_bit_guest_reaches_its_teb_through_gs() {
    let seen = read_through_segment(ProcessArchitecture::X64, Through::Gs);
    assert_eq!(
        seen, THROUGH_THE_SEGMENT,
        "a 64-bit guest's GS base must reach address translation"
    );
}

/// Setting *both* bases would make the two tests above pass while the branch
/// was doing nothing. These are what make them mean something: the segment the
/// architecture does **not** use is left alone, so a read through it lands on
/// the decoy.
#[test]
fn a_32_bit_guest_has_no_gs_base_set() {
    let seen = read_through_segment(ProcessArchitecture::X86, Through::Gs);
    assert_eq!(
        seen, DECOY,
        "32-bit Windows hangs the TEB off FS; setting GS as well would make the FS test pass \
         for a VMContext that set both and chose neither"
    );
}

#[test]
fn a_64_bit_guest_has_no_fs_base_set() {
    let seen = read_through_segment(ProcessArchitecture::X64, Through::Fs);
    assert_eq!(
        seen, DECOY,
        "64-bit Windows hangs the TEB off GS; FS must be left where it was"
    );
}

/// The other half of the architecture branch: the decoder's bitness.
///
/// `0x40` is `inc eax` in 32-bit mode and a REX prefix in 64-bit mode — the
/// cleanest single byte that tells the two decoders apart. Running it proves
/// `VMContext` chose `EngineMode::Mode32`, which is what almost everything
/// mode-dependent in this emulator actually hangs off.
#[test]
fn a_32_bit_guest_decodes_0x40_as_inc_eax_and_not_as_a_rex_prefix() {
    let teb = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86)
        .unwrap()
        .teb()
        .base;
    let mut ctx = VMContext::new(&FakeProcess {
        architecture: ProcessArchitecture::X86,
        teb,
    })
    .unwrap();

    // `40` (inc eax in 32-bit mode) followed by `90` (nop). Read as 64-bit
    // code this is a single `xchg eax, eax` with a REX.B prefix and EAX stays
    // put.
    let code = [0x40u8, 0x90];
    ctx.engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::all())
        .unwrap();
    ctx.engine.memory.write(CODE_BASE, &code).unwrap();
    ctx.engine.reg_write(Register::RAX, 41);
    ctx.engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(
        ctx.engine.reg_read(Register::RAX) & 0xFFFF_FFFF,
        42,
        "0x40 must decode as INC EAX, which it only does at decoder bitness 32"
    );
}

/// The layout travels with the context, so a caller that lays memory out does
/// not have to ask the architecture a second time and get a second answer.
#[test]
fn the_context_carries_the_layout_its_architecture_chose() {
    for architecture in [ProcessArchitecture::X86, ProcessArchitecture::X64] {
        let layout = AddressSpaceLayout::for_architecture(architecture).unwrap();
        let ctx = VMContext::new(&FakeProcess {
            architecture,
            teb: layout.teb().base,
        })
        .unwrap();

        assert_eq!(ctx.architecture(), architecture);
        assert_eq!(ctx.layout, layout);
    }
}

/// ARM64 is an architecture a minidump can honestly report. It is not one
/// remu64 can decode, and answering with a 64-bit x86 engine would put the
/// failure at the first instruction of the run instead of here.
#[test]
fn a_context_is_refused_for_an_architecture_remu64_cannot_decode() {
    let error = match VMContext::new(&FakeProcess {
        architecture: ProcessArchitecture::Arm64,
        teb: 0x1000,
    }) {
        Ok(_) => panic!("rdex must not build an x86 engine for an ARM64 process"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.to_lowercase().contains("arm64"),
        "the refusal must name the architecture, but said: {error}"
    );
}

/// A context for `architecture` with one page of code at `CODE_BASE` and one
/// page of stack below `STACK_TOP`, RSP at `stack_ptr`.
fn context_with_code(architecture: ProcessArchitecture, code: &[u8], stack_ptr: u64) -> VMContext {
    let layout = AddressSpaceLayout::for_architecture(architecture).unwrap();
    let mut ctx = VMContext::new(&FakeProcess {
        architecture,
        teb: layout.teb().base,
    })
    .unwrap();
    ctx.engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::all())
        .unwrap();
    ctx.engine.memory.write(CODE_BASE, code).unwrap();
    ctx.engine
        .memory
        .map(
            STACK_TOP - 0x1000,
            0x1000,
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
    ctx.engine.reg_write(Register::RSP, stack_ptr);
    ctx
}

/// Where the far transfers below go, inside the code page.
const FAR_TARGET: u64 = CODE_BASE + 0x100;
const STACK_TOP: u64 = 0x0020_0000;

/// `jmp far <selector>:FAR_TARGET` (`EA` ptr16:32), as 32-bit code.
fn jmp_far_32(selector: u16) -> Vec<u8> {
    let mut bytes = vec![0xEA];
    bytes.extend_from_slice(&(FAR_TARGET as u32).to_le_bytes());
    bytes.extend_from_slice(&selector.to_le_bytes());
    bytes
}

/// The WOW64 model is registered on the engines rdex builds: a 32-bit
/// guest's `jmp 0x33:…` — Heaven's Gate into 64-bit code — stops with the
/// named refusal that says the switch is not implemented, instead of decoding
/// the 64-bit target as 32-bit code.
#[test]
fn a_32_bit_guest_s_jump_into_64_bit_code_is_refused_by_name() {
    let mut ctx = context_with_code(ProcessArchitecture::X86, &jmp_far_32(0x33), STACK_TOP);
    match ctx.engine.emu_start(CODE_BASE, 0, 0, 1) {
        Err(remu64::EmulatorError::FarTransferChangesCodeWidth(detail))
            if (detail.to_selector, detail.to_width, detail.from_width)
                == (
                    0x33,
                    Some(remu64::EngineMode::Mode64),
                    remu64::EngineMode::Mode32,
                ) => {}
        other => panic!(
            "jmp 0x33:… from a 32-bit guest must be refused as a switch to 64-bit code, got {other:?}"
        ),
    }
    assert_eq!(ctx.engine.mode(), remu64::EngineMode::Mode32);
}

/// The same-width half: `jmp 0x23:…` from a 32-bit guest stays in 32-bit
/// code, so the model lets it run and CS records it.
#[test]
fn a_32_bit_guest_s_jump_to_the_32_bit_selector_runs() {
    let mut ctx = context_with_code(ProcessArchitecture::X86, &jmp_far_32(0x23), STACK_TOP);
    ctx.engine
        .emu_start(CODE_BASE, 0, 0, 1)
        .unwrap_or_else(|error| panic!("jmp 0x23:… is a same-width transfer: {error}"));
    assert_eq!(ctx.engine.reg_read(Register::RIP), FAR_TARGET);
    assert_eq!(ctx.engine.reg_read(Register::CS), 0x23);
}

/// The mirror: a 64-bit guest's `retfq` to `0x23` — the way back through the
/// gate — is refused as a switch to 32-bit code, and pops nothing; a `retfq`
/// to its own `0x33` runs.
#[test]
fn a_64_bit_guest_s_far_return_into_32_bit_code_is_refused_and_to_its_own_cs_runs() {
    for (selector, runs) in [(0x23u64, false), (0x33, true)] {
        let stack_ptr = STACK_TOP - 0x100;
        let mut ctx = context_with_code(ProcessArchitecture::X64, &[0x48, 0xCB], stack_ptr);
        let mut frame = FAR_TARGET.to_le_bytes().to_vec();
        frame.extend_from_slice(&selector.to_le_bytes());
        ctx.engine.memory.write(stack_ptr, &frame).unwrap();

        let result = ctx.engine.emu_start(CODE_BASE, 0, 0, 1);
        if runs {
            result.unwrap_or_else(|error| panic!("retfq to 0x33 from 0x33: {error}"));
            assert_eq!(ctx.engine.reg_read(Register::RIP), FAR_TARGET);
            assert_eq!(ctx.engine.reg_read(Register::RSP), stack_ptr + 16);
        } else {
            match result {
                Err(remu64::EmulatorError::FarTransferChangesCodeWidth(detail))
                    if (detail.from_selector, detail.to_selector, detail.to_width)
                        == (0x33, 0x23, Some(remu64::EngineMode::Mode32)) => {}
                other => panic!(
                    "retfq to 0x23 from a 64-bit guest must be refused as a switch to 32-bit code, got {other:?}"
                ),
            }
            assert_eq!(
                ctx.engine.reg_read(Register::RSP),
                stack_ptr,
                "nothing popped"
            );
            assert_eq!(ctx.engine.reg_read(Register::CS), 0x33);
        }
    }
}

/// A 32-bit guest starts on the WOW64 32-bit code selector, `0x23` — the one
/// its own code-segment model names — so a same-segment far call and return
/// round-trips. On `0x10`, which the model does not name, the `retf` back was
/// refused as a transfer to an unknown segment.
#[test]
fn a_32_bit_guest_starts_on_cs_0x23_and_a_far_call_round_trips() {
    // call far 0023h:FAR_TARGET, and at FAR_TARGET a bare retf.
    let mut code = vec![0x9A];
    code.extend_from_slice(&(FAR_TARGET as u32).to_le_bytes());
    code.extend_from_slice(&0x23u16.to_le_bytes());
    let mut ctx = context_with_code(ProcessArchitecture::X86, &code, STACK_TOP);
    assert_eq!(
        ctx.engine.reg_read(Register::CS),
        0x23,
        "the WOW64 32-bit CS"
    );
    ctx.engine.memory.write(FAR_TARGET, &[0xCB]).unwrap();

    ctx.engine
        .emu_start(CODE_BASE, 0, 0, 2)
        .unwrap_or_else(|error| panic!("call far 0x23:f + retf must round-trip: {error}"));
    assert_eq!(ctx.engine.reg_read(Register::RIP), CODE_BASE + 7);
    assert_eq!(ctx.engine.reg_read(Register::RSP), STACK_TOP);
    assert_eq!(ctx.engine.reg_read(Register::CS), 0x23);
}
