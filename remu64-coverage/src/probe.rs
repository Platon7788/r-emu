//! What remu64 does with one real encoding, decided by running it.
//!
//! # Why by execution and not by reading `engine.rs`
//!
//! Every previous attempt in this project to say what the emulator supports by
//! reading its dispatch table was wrong, qualitatively, five times out of five.
//! So nothing here reads source. Each distinct encoding is written into an
//! [`Engine`] **as the exact bytes that appear in the shipped binary** and
//! executed for one instruction; the classification is a reading of what came
//! back.
//!
//! The load-bearing fact is that `execute_instruction`'s `Mnemonic` match has a
//! *single* fall-through arm, and its payload is exactly `format!("{:?}",
//! mnemonic)`. No handler in the engine formats a bare mnemonic debug name and
//! nothing else, so an `UnsupportedInstruction` carrying precisely that string
//! identifies the fall-through and nothing else. `tests/cpuid_honesty_test.rs`
//! argues that at length and `tests/isa_surface.rs` relies on the same fact;
//! this module is the third user of it, deliberately, rather than a fourth
//! criterion.
//!
//! # Why the vocabulary is `isa_surface.rs`'s
//!
//! [`Class`] is `tests/isa_surface.rs`'s `Class`, term for term. Two tools in
//! one repository that classify the same thing must not classify it into two
//! different vocabularies, or the day they disagree nobody can tell whether the
//! engine moved or the definitions did. The one addition is
//! [`Class::Executes::refused_form`], and it is an extra *record*, not an extra
//! class: `isa_surface` asks "did a handler run", which is all it claims, while
//! this tool also has to answer "would the guest have halted here", and a
//! handler that runs and then declines this particular operand form halts the
//! guest just as surely as a missing arm. Keeping it inside `Executes` keeps the
//! two tools agreeing on the class while letting the coverage headline stay
//! honest about the halt.

use std::sync::mpsc;
use std::time::Duration;

use iced_x86::{Decoder, DecoderOptions};
use remu64::memory::MemoryTrait as _;
use remu64::{EmulatorError, Engine, EngineMode, Permission, Register};

/// Where the encoding under test is written and executed from.
const CODE_ADDR: u64 = 0x2000;
/// A mapped, readable/writable/executable playground every register points
/// into, so an unmapped-memory error can never be mistaken for a dispatch
/// failure.
const SCRATCH: u64 = 0x3000;
const SCRATCH_LEN: usize = 0x2000;

/// The prefix and suffix `engine/evex.rs`'s guard wraps its feature list in.
///
/// Mirrored from that message rather than shared, because this crate must not
/// reach into the engine's internals — and `isa_surface.rs` mirrors the same two
/// strings for the same reason, with a test that fails if the guard's wording
/// ever moves. If the wording did move, this tool would file guard refusals
/// under `Executes { refused_form: Some(..) }` instead; the headline rates would
/// not shift by a single instruction, because both spellings count as "reached
/// an arm" and neither counts as "ran without halting". Only the label would be
/// wrong, and `isa_surface`'s test is the thing that catches that.
const GUARD_MARK: &str = "this EVEX encoding carries ";
const GUARD_TAIL: &str = ", which remu64";

/// What remu64 did with an encoding.
///
/// The four outcomes of `tests/isa_surface.rs`, same names, same meanings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Class {
    /// A handler ran.
    ///
    /// `refused_form` is `Some(message)` when that handler ran and then declined
    /// this particular operand form — an MM register it does not model, an
    /// operand-size combination it never implemented. `isa_surface.rs` calls
    /// that `Executes` too, because a handler did run; for the coverage
    /// question it is still a halt, so the message is kept.
    Executes { refused_form: Option<String> },
    /// `engine/evex.rs`'s guard refused it, naming the EVEX feature the handler
    /// does not model. Deliberate behaviour, and a halt.
    RefusedByGuard(String),
    /// Dispatch reached the single fall-through arm: no handler for this
    /// mnemonic at all.
    NoArm,
    /// remu64's own decoder rejected the bytes. Reported on its own rather than
    /// folded into either side, because it is a statement about the decoder and
    /// not about the dispatch table.
    DecoderRejects(&'static str),
}

impl Class {
    /// Did dispatch reach a `Mnemonic` arm? The plan's word for this is
    /// "dispatches", and a guard refusal counts: the arm exists, the guard
    /// inside it is a decision.
    pub fn reaches_arm(&self) -> bool {
        matches!(self, Class::Executes { .. } | Class::RefusedByGuard(_))
    }

    /// Did the instruction run without halting the guest? The stricter of the
    /// two questions, and the one the "99.8% executes" headline answers.
    pub fn runs_without_halting(&self) -> bool {
        matches!(self, Class::Executes { refused_form: None })
    }

    /// A short, stable, greppable tag for the tables.
    pub fn tag(&self) -> &'static str {
        match self {
            Class::Executes { refused_form: None } => "Executes",
            Class::Executes { .. } => "Executes(form-refused)",
            Class::RefusedByGuard(_) => "RefusedByGuard",
            Class::NoArm => "NoArm",
            Class::DecoderRejects(_) => "DecoderRejects",
        }
    }
}

/// A probe that did not produce a classification at all.
///
/// Neither of these is a coverage result and neither may be quietly folded into
/// one: a number computed over encodings where the engine crashed or wedged is
/// not the number it claims to be. The driver reports them and exits non-zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anomaly {
    /// A handler panicked.
    Panicked,
    /// The single-instruction run did not return inside [`PROBE_TIMEOUT`].
    TimedOut,
}

impl Anomaly {
    pub fn tag(self) -> &'static str {
        match self {
            Anomaly::Panicked => "PANICKED",
            Anomaly::TimedOut => "TIMED-OUT",
        }
    }
}

/// Generous on purpose. One instruction with `RCX = 1` cannot legitimately take
/// this long, so tripping it means something is wrong, not that the machine was
/// busy — and the driver treats it as a failure rather than as a class.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Map one `emu_start` result onto the four classes.
///
/// Pure, and separated from the engine on purpose: this mapping *is* the
/// measurement's definition, so it is the part that has to be testable without
/// a binary, an engine or a host.
///
/// `mnemonic_debug` is `format!("{:?}", inst.mnemonic())` for the instruction
/// that was actually run — the fall-through arm's exact payload.
pub fn classify(outcome: &Result<(), EmulatorError>, mnemonic_debug: &str) -> Class {
    match outcome {
        Err(EmulatorError::UnsupportedInstruction(what)) => {
            if what == mnemonic_debug {
                Class::NoArm
            } else if let Some(why) = guard_reason(what) {
                Class::RefusedByGuard(why)
            } else {
                Class::Executes {
                    refused_form: Some(what.clone()),
                }
            }
        }
        Err(EmulatorError::InvalidInstruction(_)) | Err(EmulatorError::InvalidOpcode) => {
            Class::DecoderRejects("the engine's decoder rejected the bytes")
        }
        // A far transfer the engine refused rather than run in the wrong code
        // width or at the wrong privilege level: the handler ran, so the class
        // is `Executes` as in `isa_surface`, but the guest halts here, so it
        // is a refused form with the engine's own message — a Heaven's Gate
        // the engine refused must not be counted as one it ran.
        Err(
            err @ (EmulatorError::FarTransferChangesCodeWidth(_)
            | EmulatorError::FarReturnToOuterPrivilege(_)),
        ) => Class::Executes {
            refused_form: Some(err.to_string()),
        },
        // Everything else — `Ok`, a fault, a bad operand, a division by zero —
        // means a handler ran and had an opinion. That is exactly what
        // `isa_surface.rs` records as `Executes`, and it is all either tool
        // claims: correctness is the differential oracle's job.
        _ => Class::Executes { refused_form: None },
    }
}

/// The feature list out of an EVEX guard refusal, or `None` if this is not one.
fn guard_reason(message: &str) -> Option<String> {
    let start = message.find(GUARD_MARK)? + GUARD_MARK.len();
    let rest = &message[start..];
    let end = rest.find(GUARD_TAIL)?;
    Some(rest[..end].to_string())
}

/// Run one encoding in a fresh engine and classify the result.
fn run_once(bytes: &[u8], bitness: u32) -> Class {
    let mut decoder = Decoder::with_ip(bitness, bytes, CODE_ADDR, DecoderOptions::NONE);
    let inst = decoder.decode();
    if inst.is_invalid() {
        return Class::DecoderRejects("iced could not decode the sample bytes");
    }
    let mnemonic_debug = format!("{:?}", inst.mnemonic());

    let mode = if bitness == 64 {
        EngineMode::Mode64
    } else {
        EngineMode::Mode32
    };
    let mut engine = Engine::new(mode);
    // The samples are Windows binaries, and on 64-bit Windows a PE32 runs
    // under WOW64: code selector 0x23 is 32-bit code and 0x33 is 64-bit code
    // (the pair rdex's `VMContext` registers too). Start on the selector of
    // the probe's own width, so a far transfer within it runs and one through
    // the gate is refused as the mode switch it is, not as an unknown segment.
    engine.set_code_segment_width(0x23, EngineMode::Mode32);
    engine.set_code_segment_width(0x33, EngineMode::Mode64);
    engine.cpu.segments.cs.selector = if bitness == 64 { 0x33 } else { 0x23 };
    engine
        .memory
        .map(CODE_ADDR, 0x1000, Permission::ALL)
        .expect("the probe's code page must map");
    engine
        .memory
        .map(SCRATCH, SCRATCH_LEN, Permission::ALL)
        .expect("the probe's scratch page must map");
    engine
        .memory
        .write(CODE_ADDR, bytes)
        .expect("the encoding must fit the probe's code page");

    for reg in [
        Register::RAX,
        Register::RBX,
        Register::RSI,
        Register::RDI,
        Register::RBP,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
        Register::R12,
        Register::R13,
        Register::R14,
        Register::R15,
    ] {
        engine.reg_write(reg, SCRATCH);
    }
    engine.reg_write(Register::RSP, SCRATCH + SCRATCH_LEN as u64 - 0x800);
    // RCX and RDX carry counts for the string instructions. One keeps a
    // REP-prefixed handler from running a several-billion-iteration loop that
    // would be reported as a hang rather than as the dispatch it is.
    engine.reg_write(Register::RCX, 1);
    engine.reg_write(Register::RDX, 1);

    classify(&engine.emu_start(CODE_ADDR, 0, 0, 1), &mnemonic_debug)
}

/// Classify one encoding, isolated from a handler that panics or wedges.
///
/// The isolation is not defensive tidiness: without it a single out-of-range
/// index inside one handler ends the measurement, and a measurement that dies
/// two-thirds of the way through a corpus is the failure mode this whole tool
/// exists to remove. Both anomalies are surfaced to the caller rather than
/// classified.
pub fn probe(bytes: Vec<u8>, bitness: u32) -> Result<Class, Anomaly> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(run_once(&bytes, bitness));
    });
    match rx.recv_timeout(PROBE_TIMEOUT) {
        Ok(class) => Ok(class),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Anomaly::TimedOut),
        // The sender was dropped without sending: the probe thread unwound.
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(Anomaly::Panicked),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsupported(what: &str) -> Result<(), EmulatorError> {
        Err(EmulatorError::UnsupportedInstruction(what.to_string()))
    }

    /// The fall-through arm, and the only thing that may be called `NoArm`.
    #[test]
    fn a_bare_mnemonic_payload_is_the_fall_through_arm() {
        assert_eq!(
            classify(&unsupported("Vpconflictd"), "Vpconflictd"),
            Class::NoArm
        );
    }

    /// The near miss the whole criterion turns on. `Vaddps` is dispatched; a
    /// message that merely *mentions* it is a handler talking, not the
    /// fall-through, and calling it `NoArm` would invent a coverage gap.
    #[test]
    fn a_message_that_merely_contains_the_mnemonic_is_not_the_fall_through_arm() {
        let class = classify(&unsupported("Vaddps with an MM operand"), "Vaddps");
        assert_ne!(class, Class::NoArm);
        assert!(matches!(
            class,
            Class::Executes {
                refused_form: Some(_)
            }
        ));
    }

    #[test]
    fn an_evex_guard_refusal_is_recognised_and_names_its_features() {
        let message = "Vaddps: this EVEX encoding carries an opmask, embedded rounding, \
                       which remu64's handler for Vaddps does not model; refusing rather \
                       than executing it as if the field were absent";
        assert_eq!(
            classify(&unsupported(message), "Vaddps"),
            Class::RefusedByGuard("an opmask, embedded rounding".to_string())
        );
    }

    /// A handler that ran and declined this operand form is `Executes` — the
    /// class `isa_surface.rs` gives it — but it still halts the guest, and the
    /// coverage headline must not count it as running.
    #[test]
    fn a_handler_form_refusal_reaches_an_arm_but_does_not_run() {
        let class = classify(&unsupported("Enter: only imm8 nesting level 0"), "Enter");
        assert!(class.reaches_arm());
        assert!(!class.runs_without_halting());
        assert_eq!(class.tag(), "Executes(form-refused)");
    }

    #[test]
    fn a_guard_refusal_reaches_an_arm_but_does_not_run() {
        let class = Class::RefusedByGuard("a ZMM register".to_string());
        assert!(class.reaches_arm());
        assert!(!class.runs_without_halting());
    }

    #[test]
    fn a_missing_arm_neither_reaches_an_arm_nor_runs() {
        assert!(!Class::NoArm.reaches_arm());
        assert!(!Class::NoArm.runs_without_halting());
    }

    /// A handler ran and reported something of its own — a fault, a bad
    /// operand, a divide by zero. Coverage is about dispatch, not about whether
    /// the probe's synthetic register state made the instruction happy.
    #[test]
    fn a_handlers_own_error_still_counts_as_a_handler_having_run() {
        for outcome in [
            Ok(()),
            Err(EmulatorError::DivisionByZero),
            Err(EmulatorError::UnmappedMemory {
                address: 0,
                size: 8,
                kind: remu64::AccessKind::Read,
            }),
            Err(EmulatorError::FaultsInUserMode("Hlt".to_string())),
        ] {
            let class = classify(&outcome, "Whatever");
            assert!(class.runs_without_halting(), "{class:?}");
            assert_eq!(class.tag(), "Executes");
        }
    }

    /// The engine's decoder refusing the bytes is not a dispatch gap, and
    /// smuggling it into either side of the ratio would be the quiet kind of
    /// wrong.
    #[test]
    fn the_engines_decoder_refusing_is_its_own_class() {
        for outcome in [
            Err(EmulatorError::InvalidOpcode),
            Err(EmulatorError::InvalidInstruction(0x2000)),
        ] {
            let class = classify(&outcome, "Ud2");
            assert!(matches!(class, Class::DecoderRejects(_)), "{class:?}");
            assert!(!class.reaches_arm());
            assert!(!class.runs_without_halting());
        }
    }

    /// End to end against the real engine, so the pure mapping above cannot
    /// drift away from what the engine actually returns. `90` is `NOP`, which
    /// remu64 has dispatched since before this tool existed.
    #[test]
    fn a_nop_probed_through_the_real_engine_executes() {
        assert_eq!(
            probe(vec![0x90], 64),
            Ok(Class::Executes { refused_form: None })
        );
    }

    /// And an encoding nothing decodes is classified, not crashed on.
    #[test]
    fn undecodable_bytes_are_classified_rather_than_panicked_on() {
        let class = probe(vec![0xff, 0xff, 0xff, 0xff], 64).expect("must not be an anomaly");
        assert!(matches!(class, Class::DecoderRejects(_)), "{class:?}");
    }

    /// A far transfer the engine refused because it would change the code
    /// width (or the privilege level) is a halt, not a run: a real-binary
    /// sweep has to be able to tell a Heaven's Gate it refused from one it
    /// ran. It still reaches an arm — `isa_surface`'s `Executes` — and keeps
    /// the engine's message.
    #[test]
    fn a_refused_far_transfer_reaches_an_arm_but_does_not_run() {
        for outcome in [
            Err(EmulatorError::FarTransferChangesCodeWidth(Box::new(
                remu64::FarTransferDetail {
                    address: CODE_ADDR,
                    instruction: "Jmp_ptr1632".to_string(),
                    from_selector: 0x23,
                    to_selector: 0x33,
                    target: 0x1000,
                    from_width: EngineMode::Mode32,
                    to_width: Some(EngineMode::Mode64),
                },
            ))),
            Err(EmulatorError::FarReturnToOuterPrivilege(Box::new(
                remu64::FarReturnDetail {
                    address: CODE_ADDR,
                    instruction: "Retfd".to_string(),
                    from_selector: 0x20,
                    to_selector: 0x23,
                    target: 0x1000,
                },
            ))),
        ] {
            let class = classify(&outcome, "Jmp");
            assert!(class.reaches_arm(), "{class:?}");
            assert!(!class.runs_without_halting(), "{class:?}");
            assert_eq!(class.tag(), "Executes(form-refused)");
        }
    }

    /// End to end: the probe runs PE32 code on the WOW64 32-bit selector with
    /// the WOW64 code-segment model, so `jmp 0x33:…` — 32-bit code entering
    /// 64-bit code — is recorded as the refused mode switch it is, and a far
    /// jump within 0x23 runs.
    #[test]
    fn heavens_gate_is_probed_as_a_refused_mode_switch() {
        let gate = vec![0xEA, 0x00, 0x20, 0x00, 0x00, 0x33, 0x00];
        match probe(gate, 32) {
            Ok(Class::Executes {
                refused_form: Some(why),
            }) => assert!(why.contains("not implemented"), "{why}"),
            other => panic!("jmp 0x33:… from PE32 code must be a refused form, got {other:?}"),
        }
        let same = vec![0xEA, 0x00, 0x20, 0x00, 0x00, 0x23, 0x00];
        assert_eq!(probe(same, 32), Ok(Class::Executes { refused_form: None }));
    }
}
