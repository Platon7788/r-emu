//! The system under test: run the blob under test through remu64 from the same
//! input state the oracle is given.
//!
//! Execution stops at the address one past the blob rather than after a fixed
//! instruction count, because a branch sequence executes a different number of
//! instructions depending on which way it goes. Both paths of a generated
//! sequence converge on that address, so it is the one stop condition that means
//! the same thing for a single instruction and for a branch.

use remu64::memory::{CowMemory, MemoryTrait};
use remu64::{
    Budget, Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, Register,
};
use std::sync::Arc;

use super::oracle::{STACK_HI, STACK_LO};
use super::state::{GPR_REGS, X86State, XMM_REGS, YMM_REGS};

/// Low memory, which VirtualAlloc never hands out, so it cannot collide with
/// the oracle's data page even though both live in the same address space.
pub const CODE_BASE: u64 = 0x1_0000;

/// Backstop so a mis-emulated branch that loops forever fails the test instead
/// of hanging it. Far above the longest generated sequence; if it ever trips,
/// the end-address check in the harness turns it into a reported divergence.
const MAX_STEPS: usize = 512;

/// Returns the final state, the scratch stack, and the address execution
/// stopped at — which the caller checks, since stopping anywhere but one past
/// the blob means remu64 branched somewhere the sequence never should.
pub fn run(
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
    wide: bool,
) -> remu64::Result<(X86State, Vec<u8>, u64)> {
    run_with_rep_profile(insn, state, data_base, stack, wide, Default::default())
}

pub(super) fn run_with_rep_profile(
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
    wide: bool,
    policy: remu64::RepEntryWriteback,
) -> remu64::Result<(X86State, Vec<u8>, u64)> {
    assert!(
        !(CODE_BASE..CODE_BASE + 0x1000).contains(&data_base),
        "oracle data page collided with the emulated code page"
    );

    let plain = run64(
        Engine::new(EngineMode::Mode64).with_rep_entry_writeback(policy),
        false,
        insn,
        state,
        data_base,
        stack,
        wide,
    );
    let hooked = run64(
        hooked_engine(EngineMode::Mode64).with_rep_entry_writeback(policy),
        true,
        insn,
        state,
        data_base,
        stack,
        wide,
    );
    shadow_agrees(insn, "Mode64", &plain, &hooked);
    plain
}

thread_local! {
    static LAST_X87: std::cell::Cell<Option<(u8, u8)>> = const { std::cell::Cell::new(None) };
}

/// TOP and the abridged tag word remu64's x87 unit held when the last 64-bit
/// run on this thread stopped with an error: the state a fault left behind.
pub fn last_x87_at_error() -> Option<(u8, u8)> {
    LAST_X87.with(std::cell::Cell::get)
}

/// One 64-bit run of the case, on any memory, plain or through hooks.
fn run64<M: MemoryTrait>(
    mut engine: Engine<M>,
    hooked: bool,
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
    wide: bool,
) -> remu64::Result<(X86State, Vec<u8>, u64)> {
    engine.memory.map(CODE_BASE, 0x1000, Permission::ALL)?;
    engine
        .memory
        .map(data_base, 0x1000, Permission::READ | Permission::WRITE)?;
    engine.memory.write(CODE_BASE, insn)?;
    engine.memory.write(data_base + STACK_LO as u64, stack)?;

    for (i, reg) in GPR_REGS.iter().enumerate() {
        engine.reg_write(*reg, state.gpr[i]);
    }
    // A 256-bit case has to be given the upper halves too, and through the YMM
    // accessor rather than the XMM one — writing XMM would leave the upper half
    // at whatever the fresh engine started with, which is zero, and a VEX.256
    // instruction reading it would see a different operand from the hardware.
    if wide {
        for (i, reg) in YMM_REGS.iter().enumerate() {
            engine.ymm_write(*reg, [state.xmm[i], state.ymm_hi[i]]);
        }
    } else {
        for (i, reg) in XMM_REGS.iter().enumerate() {
            engine.xmm_write(*reg, state.xmm[i]);
        }
    }
    engine.reg_write(Register::RFLAGS, state.rflags);
    // The rounding mode the hardware side is about to be given. For every case
    // but the square roots this is the architectural default and installing it
    // changes nothing; for those it is the whole point of the case. See
    // `Case::rounding`.
    engine.cpu.mxcsr = state.mxcsr;
    // The six selectors this process is executing with, so an instruction that
    // *reads* one is given the same input on both sides. This is
    // `data_base`'s shape on a second host fact — see `oracle::host_selectors`
    // for why the host is the source of them and why nothing is hard-coded.
    //
    // Unconditional, because it is inert for every case but those seven: a
    // selector is not part of the compared state, and remu64 keeps a segment's
    // base separately from its selector and leaves every base at zero, so no
    // address computation on either side moves. `run_mode32` does the same
    // thing with one selector changed; the paragraph that used to stand here
    // said the excursion "runs under selectors it installs itself" and was
    // wrong about five of the six. See [`run_mode32`].
    let sel = super::oracle::host_selectors();
    for (reg, value) in [
        (Register::CS, sel.cs),
        (Register::SS, sel.ss),
        (Register::DS, sel.ds),
        (Register::ES, sel.es),
        (Register::FS, sel.fs),
        (Register::GS, sel.gs),
    ] {
        engine.reg_write(reg, value as u64);
    }

    let end = CODE_BASE + insn.len() as u64;
    if !hooked {
        LAST_X87.with(|c| c.set(None));
    }
    if let Err(e) = start(&mut engine, hooked, end) {
        // From the plain run only: it is the one whose error is returned.
        if hooked {
            return Err(e);
        }
        let fpu = &engine.cpu.fpu;
        let abridged = (0..8).fold(0u8, |w, i| {
            if fpu.tag_word >> (2 * i) & 3 != 3 {
                w | 1 << i
            } else {
                w
            }
        });
        LAST_X87.with(|c| c.set(Some((fpu.top, abridged))));
        return Err(e);
    }

    let mut out = X86State::zeroed();
    for (i, reg) in GPR_REGS.iter().enumerate() {
        out.gpr[i] = engine.reg_read(*reg);
    }
    for (i, reg) in XMM_REGS.iter().enumerate() {
        out.xmm[i] = engine.xmm_read(*reg);
    }
    if wide {
        for (i, reg) in YMM_REGS.iter().enumerate() {
            out.ymm_hi[i] = engine.ymm_read(*reg)[1];
        }
    }
    out.rflags = engine.flags_read().bits();
    // The second output every SSE and AVX floating-point instruction has: the
    // sticky exception flags it OR-ed into MXCSR[5:0]. Read back for the same
    // reason the registers are - the hardware side captures them with a
    // STMXCSR, and until this line remu64's answer was never looked at.
    out.mxcsr = engine.cpu.mxcsr;

    let mut stack_out = vec![0u8; STACK_HI - STACK_LO];
    engine
        .memory
        .read(data_base + STACK_LO as u64, &mut stack_out)?;

    Ok((out, stack_out, engine.reg_read(Register::RIP)))
}

/// The same run one mode down: `EngineMode::Mode32`, so the identical bytes are
/// decoded as 32-bit code — which for the BCD adjusts is the difference between
/// an instruction and a #UD.
///
/// Only the eight architectural GPRs, the eight low XMMs and EFLAGS are written,
/// because those are all a compatibility-mode excursion can carry; see
/// `oracle::assert_mode32_expressible`. Everything above them is left at the
/// fresh engine's zero, which is what the input state holds for them too, so the
/// harness can afterwards check remu64 did not write a register that does not
/// exist in this mode.
///
/// All sixteen of each file are read *back*, for exactly that check.
pub fn run_mode32(
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
) -> remu64::Result<(X86State, Vec<u8>, u64)> {
    run_mode32_with_selectors(insn, state, data_base, stack, compat_selectors())
}

pub(super) fn run_mode32_with_selectors(
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
    selectors: [u16; 6],
) -> remu64::Result<(X86State, Vec<u8>, u64)> {
    let plain = run32(
        Engine::new(EngineMode::Mode32),
        false,
        insn,
        state,
        data_base,
        stack,
        selectors,
    );
    let hooked = run32(
        hooked_engine(EngineMode::Mode32),
        true,
        insn,
        state,
        data_base,
        stack,
        selectors,
    );
    shadow_agrees(insn, "Mode32", &plain, &hooked);
    plain
}

/// One 32-bit run of the case, on any memory, plain or through hooks.
fn run32<M: MemoryTrait>(
    engine: Engine<M>,
    hooked: bool,
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
    selectors: [u16; 6],
) -> remu64::Result<(X86State, Vec<u8>, u64)> {
    let mut engine = prepare_mode32_on(engine, insn, state, data_base, stack, selectors)?;
    let end = CODE_BASE + insn.len() as u64;
    start(&mut engine, hooked, end)?;

    let mut out = X86State::zeroed();
    for (i, reg) in GPR_REGS.iter().enumerate() {
        out.gpr[i] = engine.reg_read(*reg);
    }
    for (i, reg) in XMM_REGS.iter().enumerate() {
        out.xmm[i] = engine.xmm_read(*reg);
    }
    out.rflags = engine.flags_read().bits();
    out.mxcsr = engine.cpu.mxcsr;

    let mut stack_out = vec![0u8; STACK_HI - STACK_LO];
    engine
        .memory
        .read(data_base + STACK_LO as u64, &mut stack_out)?;

    Ok((out, stack_out, engine.reg_read(Register::RIP)))
}

/// Use the same engine setup as the normal differential, but keep the engine
/// after a refusal: accepting an error after changing IF is still wrong.
pub(super) fn fixed_refusal(
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
    native: &super::veh::HostFault,
) -> remu64::EmulatorError {
    let mut engine = prepare_mode32(insn, state, data_base, stack, compat_selectors())
        .expect("fixed Mode32 guest setup");
    let error = engine
        .emu_start(CODE_BASE, CODE_BASE + insn.len() as u64, 0, MAX_STEPS)
        .expect_err("fixed guest instruction unexpectedly completed");
    if insn == [0xce] {
        assert!(
            matches!(&error,remu64::EmulatorError::FaultsInUserMode(why) if why.starts_with("INTO ")),
            "wrong overflow refusal: {error:?}"
        );
        assert_eq!(native.code, 0xc0000095);
        assert_eq!(
            native.rip.checked_sub(native.address),
            Some(1),
            "exception record and continuation are different PCs"
        );
        assert_eq!(
            engine.reg_read(Register::RIP) - CODE_BASE,
            native.rip - native.address,
            "guest overflow continuation"
        );
        assert_eq!(engine.reg_read(Register::RSP), state.gpr[4]);
    } else if !matches!(insn, [0xfa | 0xfb]) {
        use remu64::{AccessKind, EmulatorError};
        let access = native.access.expect("missing native data address");
        let maskstore = insn.starts_with(&[0x66, 0x0f, 0x74, 0xc9]);
        let width = if matches!(insn.last(), Some(0xa5 | 0xab | 0xad))
            || matches!(insn, [0x67, 0x8b | 0x89 | 0xff, ..])
        {
            4
        } else if maskstore {
            // MASKMOVDQU proves all sixteen bytes before writing one, so the
            // fault size runs to the end of the operand or the 16-bit wrap.
            (0x1_0000 - access.address).min(16) as usize
        } else {
            1
        };
        if maskstore || insn == [0x67, 0xd7] {
            let byte = if maskstore {
                state.gpr[7] & 0xffff
            } else {
                (state.gpr[3] + (state.gpr[0] & 255)) & 0xffff
            };
            assert_eq!((access.kind, access.address), (u64::from(maskstore), byte));
        }
        for (i, r) in GPR_REGS[..8].iter().enumerate() {
            assert_eq!(
                engine.reg_read(*r),
                state.gpr[i],
                "changed GPR at data fault"
            );
        }
        assert_eq!(engine.xmm_read(Register::XMM0), state.xmm[0]);
        assert_eq!(
            engine.xmm_read(Register::XMM1),
            if maskstore { u128::MAX } else { state.xmm[1] }
        );
        let expected = match access.kind {
            0 => AccessKind::Read,
            1 => AccessKind::Write,
            _ => panic!("not a native data access"),
        };
        assert!(
            matches!(&error,EmulatorError::UnmappedMemory{address,size,kind} if *address==access.address && *size==width && *kind==expected),
            "addr16 access disagrees: {error:?}, native {access:?}"
        );
    } else {
        let name = match insn {
            [0xfa] => "Cli",
            [0xfb] => "Sti",
            _ => panic!("not a fixed refusal"),
        };
        assert!(
            matches!(&error,remu64::EmulatorError::FaultsInUserMode(why) if why.split_whitespace().next()==Some(name)),
            "expected {name} privilege refusal, got {error:?}"
        );
    }
    // RF is applied by native exception dispatch; it isn't a result of the faulting subject.
    let mask = super::state::STATE_FLAGS | super::state::RFLAGS_BASE | (3 << 12);
    assert_eq!(
        engine.flags_read().bits() & mask,
        u64::from(native.eflags) & mask,
        "guest flags at refusal: {insn:02x?}"
    );
    let guest = [0, 1, 6, 7].map(|i| engine.reg_read(GPR_REGS[i]));
    assert_eq!(
        guest,
        [native.rax, native.rcx, native.rsi, native.rdi],
        "guest registers at refusal: {insn:02x?}"
    );
    let mut page = [0u8; STACK_HI];
    engine
        .memory
        .read(data_base, &mut page)
        .expect("guest page after fixed fault");
    // Data-fault witnesses checked their page; INTO has no data operand.
    // In both cases the guest scratch page must remain unchanged.
    assert!(
        page[..STACK_LO].iter().all(|b| *b == 0) && &page[STACK_LO..] == stack,
        "guest data at refusal: {insn:02x?}"
    );
    error
}

/// Legacy far transfer changes only CS. The remaining selectors belong to
/// the calling thread, unlike the independent WHP partition's selectors.
pub(super) fn compat_selectors() -> [u16; 6] {
    let s = super::oracle::host_selectors();
    [super::mode32::COMPAT32_CS, s.ss, s.ds, s.es, s.fs, s.gs]
}

/// Replay at the actual native instruction address, so relative targets and the
/// two return-address bytes are comparable without a normalization formula.
#[cfg(target_env = "msvc")]
pub(super) struct BranchWitness<'a> {
    pub ip: u64,
    pub delta: i32,
    pub fault: &'a super::veh::HostFault,
    pub page: &'a [u8],
}

#[cfg(target_env = "msvc")]
pub(super) fn branch_refusal(
    insn: &[u8],
    state: &X86State,
    base: u64,
    stack: &[u8],
    witness: BranchWitness<'_>,
) -> remu64::EmulatorError {
    use remu64::{AccessKind, EmulatorError};
    let mut e = prepare_mode32(insn, state, base, stack, compat_selectors()).unwrap();
    let BranchWitness {
        ip,
        delta,
        fault: f,
        page,
    } = witness;
    let codepage = ip & !4095;
    assert!(codepage >= 65536 && codepage != base);
    // Native .text and a guest-only scratch page cannot alias.
    if codepage != CODE_BASE {
        e.memory
            .map(codepage, 4096, Permission::READ | Permission::EXEC)
            .unwrap();
    }
    if ip + insn.len() as u64 > codepage + 4096 {
        e.memory
            .map(codepage + 4096, 4096, Permission::READ | Permission::EXEC)
            .unwrap();
    }
    e.memory.write_code(ip, insn).unwrap();
    let end = ip + insn.len() as u64;
    let err = e
        .emu_start(ip, end, 0, 2)
        .expect_err("taken branch must fetch from low memory");
    let a = f.access.unwrap();
    assert!(
        matches!(err,EmulatorError::UnmappedMemory{kind:AccessKind::Fetch,address,..} if address==a.address),
        "wrong fetch: {insn:x?} {err:?} {f:?}"
    );
    assert_eq!(
        (f.code, a.kind, f.address, f.rip),
        (0xc0000005, 8, a.address, a.address)
    );
    assert!(a.address < 65536 && f.cs & 3 == 3 && f.ss & 3 == 3);
    assert_eq!(e.reg_read(Register::RIP), f.rip);
    for (i, &r) in GPR_REGS[..8].iter().enumerate() {
        let want = match i {
            0 => f.rax,
            1 => f.rcx,
            4 => state.gpr[4].checked_add_signed(i64::from(delta)).unwrap(),
            6 => f.rsi,
            7 => f.rdi,
            _ => state.gpr[i],
        };
        assert_eq!(e.reg_read(r), want, "{r:?}: {insn:x?}");
    }
    let mask = crate::state::STATE_FLAGS | 0x3202;
    assert_eq!(
        e.reg_read(Register::RFLAGS) & mask,
        u64::from(f.eflags) & mask
    );
    let mut got = [0u8; 4096];
    e.memory.read(base, &mut got).unwrap();
    assert!(
        got == page,
        "branch stack or surrounding memory differs: {insn:x?}"
    );
    err
}

/// WHP intercepted the architectural fault before guest handler delivery.
#[cfg(target_env = "msvc")]
pub(super) fn compare_fixed_exception(
    insn: &[u8],
    input: &X86State,
    base: u64,
    stack: &[u8],
    native: &X86State,
    native_stack: &[u8],
) {
    use remu64::EmulatorError;
    let mut e = prepare_mode32(insn, input, base, stack, crate::fixed_whp::SELECTORS).unwrap();
    let err = e
        .emu_start(CODE_BASE, CODE_BASE + insn.len() as u64, 0, 1)
        .expect_err("faulting subject completed");
    match insn {
        [0x0f, 0x0b] => assert!(matches!(err, EmulatorError::InvalidOpcode), "{err:?}"),
        [0xcf] | [0x66, 0xcf] => {
            assert!(matches!(err, EmulatorError::FaultsInUserMode(_)), "{err:?}")
        }
        _ => panic!("unexpected exception subject"),
    }
    assert_eq!(
        e.reg_read(Register::RIP),
        CODE_BASE,
        "architectural fault PC: {insn:x?}"
    );
    for (i, &r) in GPR_REGS[..8].iter().enumerate() {
        assert_eq!(e.reg_read(r), native.gpr[i]);
        assert_eq!(native.gpr[i], input.gpr[i]);
    }
    let mask = crate::state::STATE_FLAGS | 0x3202;
    assert_eq!(e.reg_read(Register::RFLAGS) & mask, native.rflags & mask);
    assert_eq!(
        e.reg_read(Register::CS),
        u64::from(crate::fixed_whp::SELECTORS[0])
    );
    assert_eq!(
        e.reg_read(Register::SS),
        u64::from(crate::fixed_whp::SELECTORS[1])
    );
    let mut got = [0; 4096];
    e.memory.read(base, &mut got).unwrap();
    assert!(
        got[..STACK_LO].iter().all(|&b| b == 0)
            && &got[STACK_LO..] == native_stack
            && native_stack == stack,
        "fault changed stack"
    );
}
fn prepare_mode32(
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
    selectors: [u16; 6],
) -> remu64::Result<Engine<OwnedMemory>> {
    prepare_mode32_on(
        Engine::new(EngineMode::Mode32),
        insn,
        state,
        data_base,
        stack,
        selectors,
    )
}

fn prepare_mode32_on<M: MemoryTrait>(
    mut engine: Engine<M>,
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
    selectors: [u16; 6],
) -> remu64::Result<Engine<M>> {
    assert!(
        !(CODE_BASE..CODE_BASE + 0x1000).contains(&data_base),
        "oracle data page collided with the emulated code page"
    );

    engine.memory.map(CODE_BASE, 0x1000, Permission::ALL)?;
    engine
        .memory
        .map(data_base, 0x1000, Permission::READ | Permission::WRITE)?;
    engine.memory.write(CODE_BASE, insn)?;
    engine.memory.write(data_base + STACK_LO as u64, stack)?;

    for (i, reg) in GPR_REGS.iter().take(8).enumerate() {
        engine.reg_write(*reg, state.gpr[i]);
    }
    for (i, reg) in XMM_REGS.iter().take(8).enumerate() {
        engine.xmm_write(*reg, state.xmm[i]);
    }
    engine.reg_write(Register::RFLAGS, state.rflags);
    // The rounding mode the hardware side is about to be given. For every case
    // but the square roots this is the architectural default and installing it
    // changes nothing; for those it is the whole point of the case. See
    // `Case::rounding`.
    engine.cpu.mxcsr = state.mxcsr;
    for (reg, value) in [
        Register::CS,
        Register::SS,
        Register::DS,
        Register::ES,
        Register::FS,
        Register::GS,
    ]
    .into_iter()
    .zip(selectors)
    {
        engine.reg_write(reg, value as u64);
    }

    Ok(engine)
}

/// Test-stand calibration, never a production CPU default. Pick one whole
/// predeclared signature, independently of the instruction/input under test.
/// A mixed or unknown result is not permission to mask a register or skip.
pub(super) mod rep_profile {
    use remu64::RepEntryWriteback::{self, AfterFirstElement, Eager};
    use std::sync::OnceLock;

    const C: u64 = 0x1357_2468_0000_0000;
    const S: u64 = 0x1357_2468_0102_0304;
    const D: u64 = 0x1357_2468_0506_0708;
    type Signature = [[u64; 3]; 7];
    const KEEP: Signature = [[C, S, D]; 7];
    const EARLY: Signature = [
        [0, S as u32 as u64, D as u32 as u64], // movs
        [0, S, D as u32 as u64],               // stos
        [0, S, D],                             // lods
        [0, S, D],
        [0, S, D], // cmps, both conditions
        [0, S, D],
        [0, S, D], // scas, both conditions
    ];

    fn classify(observed: Signature) -> Option<RepEntryWriteback> {
        match observed {
            EARLY => Some(Eager),
            KEEP => Some(AfterFirstElement),
            _ => None,
        }
    }

    pub(crate) fn measured() -> RepEntryWriteback {
        static POLICY: OnceLock<RepEntryWriteback> = OnceLock::new();
        *POLICY.get_or_init(|| {
            macro_rules! row {
                ($op:literal) => {{
                    let (mut c, mut s, mut d) = (C, S, D);
                    // SAFETY: fixed long-mode addr32 byte instructions and
                    // ECX=0: no memory operand is accessed. No guest bytes,
                    // stack manipulation, exception handler or mode switch.
                    unsafe {
                        std::arch::asm!(concat!("addr32 ", $op),
                            inout("rcx") c, inout("rsi") s, inout("rdi") d,
                            inout("rax") 0u64 => _, options(nostack));
                    }
                    [c,s,d]
                }};
            }
            let rows = [
                row!("rep movsb"),
                row!("rep stosb"),
                row!("rep lodsb"),
                row!("repe cmpsb"),
                row!("repne cmpsb"),
                row!("repe scasb"),
                row!("repne scasb"),
            ];
            classify(rows)
                .unwrap_or_else(|| panic!("unsupported host addr32 REP entry signature: {rows:x?}"))
        })
    }

    #[test]
    fn classification_requires_an_exact_whole_signature() {
        for (rows, policy) in [(EARLY, Eager), (KEEP, AfterFirstElement)] {
            assert_eq!(classify(rows), Some(policy));
            for i in 0..rows.len() {
                for j in 0..3 {
                    for bit in [0, 32, 63] {
                        let mut changed = rows;
                        changed[i][j] ^= 1 << bit;
                        assert_eq!(classify(changed), None);
                    }
                }
            }
            let mut mixed = rows;
            mixed[0] = if policy == Eager { KEEP[0] } else { EARLY[0] };
            assert_eq!(classify(mixed), None);
        }
    }

    #[test]
    fn calibration_and_comparison_are_separate() {
        use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};
        let policy = measured();
        // Different element width and different sentinels from calibration.
        let input = [
            0x7654_3210_0000_0000u64,
            0xaaaa_aaaa_1234_5678,
            0xbbbb_bbbb_8765_4321,
        ];
        let [mut c, mut s, mut d] = input;
        // SAFETY: the fixed instruction has zero effective count (ECX).
        unsafe {
            std::arch::asm!("addr32 rep movsd",inout("rcx") c, inout("rsi") s,
                           inout("rdi") d, options(nostack));
        }
        let mut e = Engine::new(EngineMode::Mode64).with_rep_entry_writeback(policy);
        e.memory.map(0x1000, 4096, Permission::ALL).unwrap();
        e.memory.write(0x1000, &[0x67, 0xf3, 0xa5]).unwrap();
        let regs = [Register::RCX, Register::RSI, Register::RDI];
        for (r, v) in regs.into_iter().zip(input) {
            e.reg_write(r, v);
        }
        e.emu_start(0x1000, 0x1003, 0, 1).unwrap();
        assert_eq!(regs.map(|r| e.reg_read(r)), [c, s, d]);
        assert_eq!(e.reg_read(Register::RIP), 0x1003);
    }
}

/// The hooked shadow (task V.1, `openspec/changes/engine-speed-tiers`).
///
/// The single-instruction oracle holds the plain path to the host CPU. Every
/// rdex run, and so every VectRE emulation, takes the other path: hooks on
/// every event, a copy-on-write memory over a shared `dyn` base, and all four
/// budget limits armed. Nothing compared that path against anything until
/// this. So every case also runs that way, and must end exactly as the plain
/// run ended: the same registers, flags, MXCSR, stack bytes, stop address, or
/// the same error. The plain run is the reference because it is the one the
/// host checked.
struct PassThrough;
/// Task C5: on every step of every case, in both modes, the bytes the engine
/// says it dispatched are the instruction's own, `size` of them, and equal a
/// read of memory at its address. rdex reads them from here instead of
/// re-reading memory, so this is what makes that substitution an identity.
impl<M: MemoryTrait> HookManager<M> for PassThrough {
    fn on_code(
        &mut self,
        engine: &mut Engine<M>,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        let fetched = engine.instruction_bytes(address).map(<[u8]>::to_vec);
        assert_eq!(
            fetched.as_ref().map(Vec::len),
            Some(size),
            "instruction_bytes({address:#x}) during on_code: {fetched:02x?}, want {size} bytes"
        );
        assert!(
            engine.instruction_bytes(address.wrapping_add(1)).is_none(),
            "instruction_bytes answers for an address that is not the one dispatched"
        );
        let mut read = vec![0; size];
        if engine.memory.read(address, &mut read).is_ok() {
            assert_eq!(
                fetched.as_deref(),
                Some(&read[..]),
                "instruction_bytes({address:#x}) differs from a read of memory there"
            );
        }
        Ok(HookAction::Continue)
    }
}

fn hooked_engine(mode: EngineMode) -> Engine<CowMemory<Arc<dyn MemoryTrait + Send + Sync>>> {
    let base: Arc<dyn MemoryTrait + Send + Sync> = Arc::new(OwnedMemory::new());
    let mut engine = Engine::new_memory(mode, CowMemory::new(base));
    // VectRE's shape: every limit armed, none reachable by one case.
    let budget = Budget {
        instructions: Some(1 << 40),
        wall_time: Some(std::time::Duration::from_secs(24 * 3600)),
        calls: Some(1 << 40),
        host_bytes: Some(1 << 40),
    };
    engine
        .set_budget(budget)
        .expect("the shadow's budget is accepted");
    engine
}

fn start<M: MemoryTrait>(engine: &mut Engine<M>, hooked: bool, end: u64) -> remu64::Result<()> {
    if hooked {
        engine.emu_start_with_hooks(CODE_BASE, end, 0, MAX_STEPS, &mut PassThrough)
    } else {
        engine.emu_start(CODE_BASE, end, 0, MAX_STEPS)
    }
}

fn shadow_agrees(
    insn: &[u8],
    mode: &str,
    plain: &remu64::Result<(X86State, Vec<u8>, u64)>,
    hooked: &remu64::Result<(X86State, Vec<u8>, u64)>,
) {
    let same = match (plain, hooked) {
        (Ok(p), Ok(h)) => p == h,
        (Err(p), Err(h)) => format!("{p:?}") == format!("{h:?}"),
        _ => false,
    };
    if !same {
        let show = |r: &remu64::Result<(X86State, Vec<u8>, u64)>| match r {
            Ok((s, stack, rip)) => format!(
                "Ok(rip {rip:#x}, gpr {:x?}, xmm {:x?}, ymm_hi {:x?}, rflags {:#x}, mxcsr {:#x}, stack {:02x?})",
                s.gpr, s.xmm, s.ymm_hi, s.rflags, s.mxcsr, stack
            ),
            Err(e) => format!("Err({e:?})"),
        };
        panic!(
            "{mode} {insn:02x?}: the hooked, budgeted, copy-on-write run disagrees with the plain run the host checked.\nplain:  {}\nhooked: {}",
            show(plain),
            show(hooked)
        );
    }
}
