//! What the guest is allowed to learn about the machine, and who decides.
//!
//! `CPUID`, `RDTSC` and `RDTSCP` are the three instructions a packed or
//! VM-obfuscated binary uses to ask what it is running on, and they are the
//! first thing it asks. remu64 answers them **for remu64**: the vendor string
//! is `"RemuEmulator"`, the maximum basic leaf is the highest one that answers
//! anything, a feature bit is set only where an instruction dispatches, and the
//! time-stamp counter is a deterministic emulated counter rather than the host
//! clock so that a trace which branches on it takes the same path every run.
//!
//! Every one of those is deliberate and none of them changes here.
//! [`HookManager::on_cpuid`] and [`HookManager::on_rdtsc`] add the one thing
//! that was missing — an *embedder* that wants to answer differently now can —
//! and answering differently is the analyst's decision rather than the
//! engine's.
//!
//! # What this file has to prove, and why in this order
//!
//! **The defaults must not have moved.** That is the load-bearing property of
//! the change, so it is pinned by the *values*, leaf by leaf and word by word,
//! in two independent ways: through [`Engine::cpuid_default`] (the answer as a
//! value) and through an executed `0F A2` (the answer as the guest sees it),
//! in both bitnesses. "It did not panic" would pin nothing.
//!
//! **A hook that is never consulted is worse than no hook**, because it looks
//! like a feature. This branch has found that exact shape twice — an
//! alignment-rule arm that could not fire because the handler took a different
//! path, and an oracle module whose comparisons were not compiled while its
//! strict variable claimed they ran. So the test that matters is not "the arm
//! exists" but **"the arm was called, and what it returned is what the guest
//! saw"**, at *every* encoding that reaches it. There are six: `Cpuid`,
//! `Rdtsc` and `Rdtscp`, each carrying a `CODE64` and a `CODE32` row in
//! `tests/isa_surface.expected`. [`the_hook_is_reached_at_every_encoding`]
//! walks all six, counts them against a floor of six, and caps at zero the
//! bucket meaning "could not check whether the hook was reached".
//!
//! The run goes through [`Engine::emu_start_with_hooks`] rather than calling
//! the arm directly, which is the point: a user hook reaches the handler only
//! if `OrchestratingHooks` in `engine.rs` forwards the arm. Forwarding is
//! precisely the step that is easy to leave out and impossible to notice, and
//! omitting it makes every row of that test red.

use remu64::hooks::{CpuidOutcome, CpuidResult, HookManager, TscOutcome, TscRead};
use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, Register, Result, memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;

/// `cpuid`.
const CPUID: &[u8] = &[0x0F, 0xA2];
/// `rdtsc`.
const RDTSC: &[u8] = &[0x0F, 0x31];
/// `rdtscp`.
const RDTSCP: &[u8] = &[0x0F, 0x01, 0xF9];

/// The step the emulated counter advances by per read. Written down here rather
/// than imported so that a change to the constant fails this file too — the
/// counter's *rate* is guest-visible and an anti-debug timing check reads it.
const TSC_STEP: u64 = 100;

fn engine(mode: EngineMode, code: &[u8]) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, code).unwrap();
    engine
}

fn words(engine: &Engine<OwnedMemory>) -> CpuidResult {
    CpuidResult {
        eax: engine.reg_read(Register::RAX) as u32,
        ebx: engine.reg_read(Register::RBX) as u32,
        ecx: engine.reg_read(Register::RCX) as u32,
        edx: engine.reg_read(Register::RDX) as u32,
    }
}

// ---------------------------------------------------------------------------
// The defaults, by value
// ---------------------------------------------------------------------------

/// Every `(leaf, subleaf)` remu64 answers, and the four words it answers with.
///
/// Sixteen rows: the twelve arms of the match in `system.rs` plus four that
/// have to fall through to zeros — leaf 7 at a subleaf it does not enumerate,
/// leaf `0x0D` at a component it does not hold, a basic leaf above the reported
/// maximum, and an extended leaf above the extended maximum.
///
/// This is the table the whole change is measured against. Nothing in it moved
/// when the two hooks were added, and if a future edit moves a word it has to
/// move this row and say why in the same commit.
const DEFAULTS: &[(u32, u32, CpuidResult)] = &[
    // Leaf 0: maximum basic leaf, then the vendor string in EBX:EDX:ECX.
    (
        0x00,
        0,
        CpuidResult {
            eax: 0x0000_000D,
            ebx: 0x756D_6552,
            ecx: 0x726F_7461,
            edx: 0x6C75_6D45,
        },
    ),
    // Leaf 1: version info, brand/cache info, and the two feature words.
    (
        0x01,
        0,
        CpuidResult {
            eax: 0x0009_06EA,
            ebx: 0x0004_0800,
            ecx: 0x3ED8_3203,
            edx: 0xBFEB_F3DF, // bit 23, MMX, since task MMX
        },
    ),
    // Leaf 2 answered all zeros until 4581383; AL is architecturally 01H —
    // the number of times the leaf must be executed (SDM Vol. 2A, CPUID
    // leaf 02H) — and a zero would tell a guest to run it zero times.
    // "One iteration, no descriptors" is what the engine says now; see
    // `cpuid_test::leaf_two_reports_one_iteration`.
    (
        0x02,
        0,
        CpuidResult {
            eax: 0x0000_0001,
            ebx: 0,
            ecx: 0,
            edx: 0,
        },
    ),
    // Leaf 7 subleaf 0: the extended feature words.
    (
        0x07,
        0,
        CpuidResult {
            eax: 0x0000_0000,
            ebx: 0x2298_23EA,
            ecx: 0x0000_0600,
            edx: 0x0000_0000,
        },
    ),
    // Leaf 7 subleaf 1: EAX above says zero further sub-leaves, so this is
    // zeros — and it is zeros by falling through the match, not by an arm.
    (0x07, 1, ZERO),
    // Leaf 0x0D subleaf 0: XCR0's component bitmap and the XSAVE area size.
    (
        0x0D,
        0,
        CpuidResult {
            eax: 0x0000_0007,
            ebx: 0x0000_0340,
            ecx: 0x0000_0340,
            edx: 0x0000_0000,
        },
    ),
    // Leaf 0x0D subleaf 1: XSAVEC claimed (bit 1), and the compacted size.
    (
        0x0D,
        1,
        CpuidResult {
            eax: 0x0000_0002,
            ebx: 0x0000_0340,
            ecx: 0x0000_0000,
            edx: 0x0000_0000,
        },
    ),
    // Leaf 0x0D subleaf 2: YMM_Hi128's size and offset.
    (
        0x0D,
        2,
        CpuidResult {
            eax: 0x0000_0100,
            ebx: 0x0000_0240,
            ecx: 0x0000_0000,
            edx: 0x0000_0000,
        },
    ),
    // Leaf 0x0D subleaf 3: no such component, so zeros.
    (0x0D, 3, ZERO),
    // Leaf 0x0E: above the reported basic maximum of 0x0D.
    (0x0E, 0, ZERO),
    // Leaf 0x80000000: the maximum extended leaf.
    (
        0x8000_0000,
        0,
        CpuidResult {
            eax: 0x8000_0004,
            ebx: 0x0000_0000,
            ecx: 0x0000_0000,
            edx: 0x0000_0000,
        },
    ),
    // Leaf 0x80000001: the extended feature words.
    (
        0x8000_0001,
        0,
        CpuidResult {
            eax: 0x0000_0000,
            ebx: 0x0000_0000,
            ecx: 0x0000_0121,
            edx: 0x2C10_0800,
        },
    ),
    // Leaves 0x80000002..=0x80000004: the brand string, four words each.
    (
        0x8000_0002,
        0,
        CpuidResult {
            // `A M D 6` and `4 ' ' E m` — corrected 2026-09-07; these two read
            // `0x3444_4D41` / `0x6D45_2036` until then, which spells `AMD46`.
            eax: 0x3644_4D41,
            ebx: 0x6D45_2034,
            ecx: 0x7461_6C75,
            edx: 0x2020_726F,
        },
    ),
    (
        0x8000_0003,
        0,
        CpuidResult {
            eax: 0x5020_6E69,
            ebx: 0x2065_7275,
            ecx: 0x7473_7552,
            edx: 0x2020_2020,
        },
    ),
    (
        0x8000_0004,
        0,
        CpuidResult {
            eax: 0x2020_2020,
            ebx: 0x2020_2020,
            ecx: 0x2020_2020,
            edx: 0x2020_2020,
        },
    ),
    // Leaf 0x80000008: above the reported extended maximum of 0x80000004.
    (0x8000_0008, 0, ZERO),
];

const ZERO: CpuidResult = CpuidResult {
    eax: 0,
    ebx: 0,
    ecx: 0,
    edx: 0,
};

/// The engine's answer as a *value*, with no instruction and no hook in the
/// way. [`Engine::cpuid_default`] reads no guest state, so this is the whole of
/// what remu64 says about the machine.
///
/// **It does read the engine's *mode*, in exactly one bit, since task 113**, so
/// [`DEFAULTS`] is the `Mode64` answer and [`expected_in`] below is what the
/// other two modes give. See that function for which bit and why.
#[test]
fn cpuid_default_answers_exactly_these_words() {
    let engine = Engine::new(EngineMode::Mode64);
    for &(leaf, subleaf, expected) in DEFAULTS {
        assert_eq!(
            engine.cpuid_default(leaf, subleaf),
            expected,
            "CPUID.({leaf:#010X},{subleaf}) — the default answer moved"
        );
    }
}

/// One bit of [`DEFAULTS`] that is **not** a constant, and the only one.
///
/// `CPUID.80000001H:EDX[11]` advertises `SYSCALL`/`SYSRET`. Until task 113 it
/// was set unconditionally and this file's table said so, which was right while
/// `execute_syscall` ran in every mode — and that was itself the defect
/// `dual-architecture.md`'s 4B.5 reported: `0F 05` at bitness 32 wrote `RCX` and
/// `R11`, registers that do not exist there, and returned `Ok`. It now raises
/// `#UD` outside `Mode64`, and the advertisement follows it.
///
/// **The old assertion is inverted here rather than deleted, and it was not
/// wrong when it was written — it was describing an engine whose `CPUID` was
/// mode-independent.** It no longer is, for one bit, for a reason the manual
/// states outright: the SDM's table for leaf `0x80000001` carries the footnote
/// that Intel processors support `SYSCALL`/`SYSRET` only in 64-bit mode and
/// that this flag is *always enumerated as 0 outside 64-bit mode*. So the rest
/// of the word still has to be identical in all three modes — it describes the
/// processor, which a mode switch does not change — and this function narrows
/// the claim to that one bit rather than dropping it.
fn expected_in(mode: EngineMode, leaf: u32, expected: CpuidResult) -> CpuidResult {
    const SYSCALL_BIT: u32 = 1 << 11;
    if leaf == 0x8000_0001 && mode != EngineMode::Mode64 {
        CpuidResult {
            edx: expected.edx & !SYSCALL_BIT,
            ..expected
        }
    } else {
        expected
    }
}

/// The same table, through an executed `0F A2`, in both bitnesses.
///
/// Separate from the test above rather than folded into it: `cpuid_default` is
/// the answer and `execute_cpuid` is the path from the answer to the guest's
/// registers, and it is the second one the hook was threaded through. A change
/// that made the handler stop calling `cpuid_default` — or start ignoring what
/// it returned — leaves the first test green.
#[test]
fn cpuid_with_no_hook_writes_exactly_the_default_words() {
    for mode in [EngineMode::Mode64, EngineMode::Mode32] {
        for &(leaf, subleaf, expected) in DEFAULTS {
            let mut engine = engine(mode, CPUID);
            // Poison every destination, so a word that is not written is
            // visible rather than accidentally right.
            engine.reg_write(Register::RAX, u64::from(leaf));
            engine.reg_write(Register::RCX, u64::from(subleaf));
            engine.reg_write(Register::RBX, 0xDEAD_BEEF_DEAD_BEEF);
            engine.reg_write(Register::RDX, 0xDEAD_BEEF_DEAD_BEEF);

            engine.emu_start(CODE, 0, 0, 1).unwrap();

            assert_eq!(
                words(&engine),
                expected_in(mode, leaf, expected),
                "{mode:?} CPUID.({leaf:#010X},{subleaf}) — the guest-visible answer moved"
            );
        }
    }
}

/// The vendor string, spelled out.
///
/// It is already a row of [`DEFAULTS`], but as three hex words nobody reads as
/// text — and the vendor string is the single most load-bearing thing in this
/// file. `"RemuEmulator"` is honesty-by-default and an immediate tell to
/// anything looking for an emulator, both at once; the hook exists so an
/// embedder can decide which of those matters more, and this assertion is what
/// stops the engine deciding it for them by drift.
#[test]
fn the_vendor_string_is_still_remu_emulator() {
    let engine = Engine::new(EngineMode::Mode64);
    let leaf0 = engine.cpuid_default(0, 0);

    // EBX:EDX:ECX, which is the order real hardware puts the chunks in.
    let mut vendor = Vec::new();
    vendor.extend_from_slice(&leaf0.ebx.to_le_bytes());
    vendor.extend_from_slice(&leaf0.edx.to_le_bytes());
    vendor.extend_from_slice(&leaf0.ecx.to_le_bytes());

    assert_eq!(
        std::str::from_utf8(&vendor).unwrap(),
        "RemuEmulator",
        "the vendor string is a decision, not an accident; changing it is a \
         change to what remu64 claims to be"
    );
    assert_eq!(
        leaf0.eax, 0x0D,
        "the maximum basic leaf is the highest one that answers anything; \
         raising it over leaves that answer zeros invites software to trust a \
         zero"
    );
}

/// The brand string, spelled out as text — which is the only way the bug this
/// test was born pinning could ever have been seen.
///
/// Until 2026-09-07 leaf `0x80000002` spelled `AMD46`: EAX `0x34444D41` is
/// `A M D 4` and EBX `0x6D452036` is `6 ' ' E m`, so the digits sat the wrong
/// way round **across the register boundary** while each word looked perfectly
/// plausible on its own. The comment beside them claimed `"AMD64 Emulator  "`
/// for the file's whole life and nobody caught it, because reading four hex
/// constants is not reading a string. This assertion is what reads the string.
///
/// The transposition was pinned as-is by the commit that added the hooks —
/// under protest, since that commit's whole claim was that no default answer
/// moved — and corrected in its own commit immediately after. Keeping the test
/// pointed at the *bytes* rather than at either spelling is what makes it
/// useful in both worlds.
#[test]
fn the_brand_string_reads_as_the_text_the_source_says_it_does() {
    let engine = Engine::new(EngineMode::Mode64);

    let mut brand = Vec::new();
    for leaf in [0x8000_0002u32, 0x8000_0003, 0x8000_0004] {
        let words = engine.cpuid_default(leaf, 0);
        for word in [words.eax, words.ebx, words.ecx, words.edx] {
            brand.extend_from_slice(&word.to_le_bytes());
        }
    }

    assert_eq!(
        std::str::from_utf8(&brand).unwrap(),
        "AMD64 Emulator  in Pure Rust                    ",
        "the brand string moved. If it reads AMD46, the 2026-09-07 fix has been \
         reverted: EAX must be 0x36444D41 and EBX 0x6D452034, not 0x34444D41 \
         and 0x6D452036 — the digits transpose across the register boundary and \
         each word looks right alone"
    );
}

/// The time-stamp counter, by value: a fresh engine starts at zero and every
/// read advances it by [`TSC_STEP`], through the instructions and through
/// [`Engine::tsc_default`] alike.
#[test]
fn the_tsc_with_no_hook_still_counts_from_zero_in_fixed_steps() {
    // Through the API.
    let mut bare = Engine::new(EngineMode::Mode64);
    assert_eq!(bare.tsc_default(), 0);
    assert_eq!(bare.tsc_default(), TSC_STEP);
    assert_eq!(bare.tsc_default(), 2 * TSC_STEP);

    // Through the instructions, in both bitnesses: rdtsc ; rdtscp ; rdtsc.
    for mode in [EngineMode::Mode64, EngineMode::Mode32] {
        let mut code = Vec::new();
        code.extend_from_slice(RDTSC);
        code.extend_from_slice(RDTSCP);
        code.extend_from_slice(RDTSC);
        let mut engine = engine(mode, &code);
        engine.reg_write(Register::RCX, 0xDEAD_BEEF_DEAD_BEEF);

        let mut seen = Vec::new();
        let mut ip = CODE;
        for _ in 0..3 {
            engine.emu_start(ip, 0, 0, 1).unwrap();
            ip = engine.reg_read(Register::RIP);
            let lo = engine.reg_read(Register::RAX) & 0xFFFF_FFFF;
            let hi = engine.reg_read(Register::RDX) & 0xFFFF_FFFF;
            seen.push((hi << 32) | lo);
        }

        assert_eq!(
            seen,
            vec![0, TSC_STEP, 2 * TSC_STEP],
            "{mode:?}: the emulated counter's start and step are guest-visible"
        );
        assert_eq!(
            engine.reg_read(Register::RCX),
            0,
            "{mode:?}: RDTSCP reports 0 for IA32_TSC_AUX, and the third \
             instruction is a plain RDTSC which must have left ECX alone"
        );
    }
}

/// `RDTSC` writes EDX:EAX and nothing else — ECX is `RDTSCP`'s alone.
#[test]
fn plain_rdtsc_with_no_hook_does_not_touch_ecx() {
    const POISON: u64 = 0xDEAD_BEEF_DEAD_BEEF;
    for mode in [EngineMode::Mode64, EngineMode::Mode32] {
        let mut engine = engine(mode, RDTSC);
        engine.reg_write(Register::RCX, POISON);
        engine.emu_start(CODE, 0, 0, 1).unwrap();
        assert_eq!(
            engine.reg_read(Register::RCX),
            POISON,
            "{mode:?}: RDTSC must not write ECX"
        );
    }
}

// ---------------------------------------------------------------------------
// The hook is reached, and what it returned is what the guest saw
// ---------------------------------------------------------------------------

/// Records every call and answers with whatever it was configured with.
///
/// One hook for both arms so that a single run proves the arm that fired *and*
/// that the other one did not.
#[derive(Default)]
struct Recording {
    cpuid_calls: Vec<(u32, u32)>,
    tsc_calls: Vec<TscRead>,
    /// `None` declines.
    cpuid_answer: Option<CpuidResult>,
    /// `None` declines.
    tsc_answer: Option<(u64, u32)>,
}

impl HookManager<OwnedMemory> for Recording {
    fn on_cpuid(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        leaf: u32,
        subleaf: u32,
    ) -> Result<CpuidOutcome> {
        self.cpuid_calls.push((leaf, subleaf));
        Ok(match self.cpuid_answer {
            Some(values) => CpuidOutcome::Values(values),
            None => CpuidOutcome::Declined,
        })
    }

    fn on_rdtsc(&mut self, _engine: &mut Engine<OwnedMemory>, kind: TscRead) -> Result<TscOutcome> {
        self.tsc_calls.push(kind);
        Ok(match self.tsc_answer {
            Some((tsc, aux)) => TscOutcome::Value { tsc, aux },
            None => TscOutcome::Declined,
        })
    }
}

/// The answer the hook gives, chosen to look like nothing the engine would ever
/// say so that "the guest saw the hook's value" cannot be satisfied by accident.
const HOOK_CPUID: CpuidResult = CpuidResult {
    eax: 0xA1A1_A1A1,
    ebx: 0xB2B2_B2B2,
    ecx: 0xC3C3_C3C3,
    edx: 0xD4D4_D4D4,
};
const HOOK_TSC: u64 = 0x1234_5678_9ABC_DEF0;
const HOOK_AUX: u32 = 0x0000_00C7;

/// The leaf the hooked `CPUID` rows ask for. Sub-leaf-sensitive, so the arm has
/// to have been handed both halves of the question and not just EAX.
const HOOK_LEAF: u32 = 0x0D;
const HOOK_SUBLEAF: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Cpuid,
    Rdtsc,
    Rdtscp,
}

impl Row {
    fn bytes(self) -> &'static [u8] {
        match self {
            Row::Cpuid => CPUID,
            Row::Rdtsc => RDTSC,
            Row::Rdtscp => RDTSCP,
        }
    }
}

/// Every `(bitness, encoding)` row of `tests/isa_surface.expected` that reaches
/// one of the two new arms. Six, and the floor below is six.
const ROWS: &[(EngineMode, &str, Row)] = &[
    (EngineMode::Mode64, "CODE64", Row::Cpuid),
    (EngineMode::Mode64, "CODE64", Row::Rdtsc),
    (EngineMode::Mode64, "CODE64", Row::Rdtscp),
    (EngineMode::Mode32, "CODE32", Row::Cpuid),
    (EngineMode::Mode32, "CODE32", Row::Rdtsc),
    (EngineMode::Mode32, "CODE32", Row::Rdtscp),
];

const ECX_POISON: u64 = 0xDEAD_BEEF_DEAD_BEEF;

/// Run one row with an answering hook installed.
///
/// `Err` means **the check could not be made** — the run did not complete, so
/// nothing can be concluded about whether the hook was reached. That bucket is
/// capped at zero by the caller. A hook that was *not* reached, or whose answer
/// the guest did not see, is a failed assertion in here and not an `Err`: those
/// are findings, not gaps.
fn check_row(mode: EngineMode, mode_name: &str, row: Row) -> std::result::Result<(), String> {
    let mut engine = engine(mode, row.bytes());
    engine.reg_write(Register::RAX, u64::from(HOOK_LEAF));
    engine.reg_write(Register::RCX, ECX_POISON);
    if row == Row::Cpuid {
        engine.reg_write(Register::RCX, u64::from(HOOK_SUBLEAF));
    }

    let mut hooks = Recording {
        cpuid_answer: Some(HOOK_CPUID),
        tsc_answer: Some((HOOK_TSC, HOOK_AUX)),
        ..Recording::default()
    };

    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .map_err(|e| format!("{mode_name} {row:?}: the run did not complete: {e:?}"))?;

    let where_ = format!("{mode_name} {row:?}");

    match row {
        Row::Cpuid => {
            assert_eq!(
                hooks.cpuid_calls,
                vec![(HOOK_LEAF, HOOK_SUBLEAF)],
                "{where_}: on_cpuid must be called exactly once, with EAX as the \
                 leaf and ECX as the sub-leaf"
            );
            assert!(
                hooks.tsc_calls.is_empty(),
                "{where_}: CPUID must not reach on_rdtsc"
            );
            assert_eq!(
                words(&engine),
                HOOK_CPUID,
                "{where_}: the guest must see the hook's four words, not the \
                 engine's"
            );
            // The assertion above is only worth anything because the hook's
            // answer differs from the engine's in all four words.
            assert_ne!(
                engine.cpuid_default(HOOK_LEAF, HOOK_SUBLEAF),
                HOOK_CPUID,
                "{where_}: the hook's answer coincides with the default, so the \
                 check above proves nothing"
            );
        }
        Row::Rdtsc | Row::Rdtscp => {
            let expected_kind = if row == Row::Rdtsc {
                TscRead::Rdtsc
            } else {
                TscRead::Rdtscp
            };
            assert_eq!(
                hooks.tsc_calls,
                vec![expected_kind],
                "{where_}: on_rdtsc must be called exactly once, naming the \
                 encoding that asked"
            );
            assert!(
                hooks.cpuid_calls.is_empty(),
                "{where_}: a time-stamp read must not reach on_cpuid"
            );
            assert_eq!(
                engine.reg_read(Register::RAX) & 0xFFFF_FFFF,
                HOOK_TSC & 0xFFFF_FFFF,
                "{where_}: EAX must hold the low half of the hook's counter"
            );
            assert_eq!(
                engine.reg_read(Register::RDX) & 0xFFFF_FFFF,
                HOOK_TSC >> 32,
                "{where_}: EDX must hold the high half of the hook's counter"
            );
            if row == Row::Rdtscp {
                assert_eq!(
                    engine.reg_read(Register::RCX),
                    u64::from(HOOK_AUX),
                    "{where_}: ECX must hold the hook's IA32_TSC_AUX"
                );
            } else {
                assert_eq!(
                    engine.reg_read(Register::RCX),
                    ECX_POISON,
                    "{where_}: RDTSC writes no ECX, so a hook's aux must not \
                     reach it either"
                );
            }
            // The engine's own counter is untouched when the hook answers, so
            // a hook that owns the clock is not racing a second one running
            // underneath it. Fresh engine, so it is still at its start value.
            assert_eq!(
                engine.cpu.tsc, 0,
                "{where_}: an answered read must not advance the engine's \
                 emulated counter"
            );
        }
    }

    Ok(())
}

/// The one that matters: the arm was called, at every encoding that reaches it,
/// and what it returned is what the guest saw.
///
/// The floor is six because `tests/isa_surface.expected` carries six rows for
/// the three encodings — `Cpuid`, `Rdtsc` and `Rdtscp` at `CODE64` and
/// `CODE32`. The zero-cap is on rows whose run did not complete, because such a
/// row proves nothing either way and must not be able to hide inside a passing
/// total.
#[test]
fn the_hook_is_reached_at_every_encoding() {
    let mut reached = 0usize;
    let mut could_not_check: Vec<String> = Vec::new();

    for &(mode, mode_name, row) in ROWS {
        match check_row(mode, mode_name, row) {
            Ok(()) => reached += 1,
            Err(why) => could_not_check.push(why),
        }
    }

    assert!(
        could_not_check.is_empty(),
        "rows where it could not be checked whether the hook was reached \
         (cap: 0): {could_not_check:#?}"
    );
    assert_eq!(
        reached,
        ROWS.len(),
        "every encoding that reaches on_cpuid/on_rdtsc must be shown to reach it"
    );
    assert_eq!(
        reached, 6,
        "floor: three encodings — Cpuid, Rdtsc, Rdtscp — at CODE64 and CODE32, \
         which is what isa_surface.expected lists. Lowering this floor means \
         an encoding stopped reaching a hook the docs say it reaches."
    );
}

/// A hook that declines must be indistinguishable from no hook at all, at every
/// row — the negative direction of the test above, and the one that says the
/// defaults did not move *on the hooked path* rather than only on the path with
/// no hook installed.
#[test]
fn a_declining_hook_is_indistinguishable_from_no_hook() {
    for &(mode, mode_name, row) in ROWS {
        let seed = |engine: &mut Engine<OwnedMemory>| {
            engine.reg_write(Register::RAX, u64::from(HOOK_LEAF));
            engine.reg_write(Register::RCX, u64::from(HOOK_SUBLEAF));
            engine.reg_write(Register::RBX, 0xDEAD_BEEF_DEAD_BEEF);
            engine.reg_write(Register::RDX, 0xDEAD_BEEF_DEAD_BEEF);
        };

        let mut bare = engine(mode, row.bytes());
        seed(&mut bare);
        bare.emu_start(CODE, 0, 0, 1).unwrap();

        let mut hooked = engine(mode, row.bytes());
        seed(&mut hooked);
        let mut hooks = Recording::default();
        hooked
            .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
            .unwrap();

        assert_eq!(
            words(&hooked),
            words(&bare),
            "{mode_name} {row:?}: a declining hook changed the answer"
        );
        assert_eq!(
            hooked.cpu.tsc, bare.cpu.tsc,
            "{mode_name} {row:?}: a declining hook changed the emulated counter"
        );

        // And it really was consulted — otherwise this test would pass just as
        // well with the arms never wired up, which is the failure mode the
        // whole file exists to rule out.
        let consulted = hooks.cpuid_calls.len() + hooks.tsc_calls.len();
        assert_eq!(
            consulted, 1,
            "{mode_name} {row:?}: the declining hook was consulted {consulted} \
             times, not once"
        );
    }
}

/// The documented pattern: start from the engine's answer and change one bit.
///
/// This is what an embedder actually writes, and it is only possible because
/// [`Engine::cpuid_default`] is public — the reason it is public.
#[test]
fn a_hook_can_start_from_the_engines_answer_and_change_one_bit() {
    /// Clears `CPUID.(01H):ECX` bit 31, the hypervisor-present bit, and leaves
    /// every other word of every other leaf exactly as remu64 answers it.
    struct MaskHypervisor;

    impl HookManager<OwnedMemory> for MaskHypervisor {
        fn on_cpuid(
            &mut self,
            engine: &mut Engine<OwnedMemory>,
            leaf: u32,
            subleaf: u32,
        ) -> Result<CpuidOutcome> {
            let mut answer = engine.cpuid_default(leaf, subleaf);
            if leaf == 1 {
                answer.ecx &= !(1 << 31);
            }
            Ok(CpuidOutcome::Values(answer))
        }
    }

    let mut engine = engine(EngineMode::Mode64, CPUID);
    engine.reg_write(Register::RAX, 1);
    engine.reg_write(Register::RCX, 0);
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut MaskHypervisor)
        .unwrap();

    let default = engine.cpuid_default(1, 0);
    let seen = words(&engine);
    assert_eq!(
        seen,
        CpuidResult {
            ecx: default.ecx & !(1 << 31),
            ..default
        },
        "the hook changed exactly the bit it meant to and nothing else"
    );
    // remu64 does not set the hypervisor bit, so this particular mask is a
    // no-op today. Saying so here is the point: the test proves the *pattern*
    // works, not that the bit was set.
    assert_eq!(
        seen, default,
        "remu64 does not advertise the hypervisor bit, so masking it changes \
         nothing — if this ever fails, leaf 1's ECX gained bit 31"
    );
}
