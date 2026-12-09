//! Slice S0's tests: the properties the skeleton already decides. The
//! per-ending tests of the R21 design (§4.1) arrive with the slices that
//! build the run.

use super::*;
use crate::limits::{
    PROBE_MAX_ACCESSES_CEILING, PROBE_MAX_BYTES_WRITTEN_CEILING, PROBE_MAX_CALLS_RECORDED_CEILING,
    PROBE_MAX_STEPS_CEILING, PROBE_MAX_WRITES_RECORDED_CEILING,
};

/// Answers whether `T` is `Send` (or `Sync`) without failing to compile when
/// it is not: the inherent constant exists only under the bound, and wins
/// over the trait's when it does (the `impls` crate's construction).
trait Fallback {
    const SEND: bool = false;
    const SYNC: bool = false;
}

struct IsSend<T: ?Sized>(std::marker::PhantomData<T>);
impl<T: ?Sized + Send> IsSend<T> {
    const SEND: bool = true;
}
impl<T: ?Sized> Fallback for IsSend<T> {}

struct IsSync<T: ?Sized>(std::marker::PhantomData<T>);
impl<T: ?Sized + Sync> IsSync<T> {
    const SYNC: bool = true;
}
impl<T: ?Sized> Fallback for IsSync<T> {}

/// T-F1 without rustdoc: the environment is neither `Send` nor `Sync`, by
/// decision (one environment per thread); the detector itself answers
/// `true` for a type that is.
#[test]
fn the_environment_is_neither_send_nor_sync() {
    // Private probe records must preserve this published type's auto traits.
    fn public_state<T: Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    public_state::<crate::winapi::WinEnvState>();
    // Decided at compile time: a change that made the environment `Send`
    // fails this crate's test build, not only a run.
    const { assert!(!IsSend::<ProbeEnvironment<'static>>::SEND) };
    const { assert!(!IsSync::<ProbeEnvironment<'static>>::SYNC) };
    // The detector answers `true` where the bound holds.
    const { assert!(IsSend::<ProbeReport>::SEND && IsSync::<ProbeReport>::SYNC) };
}

/// The options are owned and shareable across threads (HANDOFF §7).
#[test]
fn the_options_and_the_report_are_send_and_sync() {
    const { assert!(IsSend::<ProbeOptions>::SEND && IsSync::<ProbeOptions>::SYNC) };
    const { assert!(IsSend::<ProbeInput<'static>>::SEND && IsSync::<ProbeInput<'static>>::SYNC) };
}

/// The defaults are the registry's constants, written here as literals so a
/// changed constant is a changed test.
#[test]
fn the_default_limits_are_the_documented_figures_and_below_their_ceilings() {
    let limits = ProbeLimits::default();
    assert_eq!(limits.max_steps, 20_000);
    assert_eq!(limits.max_bytes_written, 1 << 20);
    assert_eq!(limits.max_accesses, 1 << 20);
    assert_eq!(limits.max_writes_recorded, 4_096);
    assert_eq!(limits.max_calls_recorded, 1_024);
    assert!(limits.max_steps < PROBE_MAX_STEPS_CEILING);
    assert!(limits.max_bytes_written < PROBE_MAX_BYTES_WRITTEN_CEILING);
    assert!(limits.max_accesses < PROBE_MAX_ACCESSES_CEILING);
    assert!(limits.max_writes_recorded < PROBE_MAX_WRITES_RECORDED_CEILING);
    assert!(limits.max_calls_recorded < PROBE_MAX_CALLS_RECORDED_CEILING);
    assert_eq!(UnmodelledPolicy::default(), UnmodelledPolicy::Stop);
}

fn report(width: AddressWidth, sp_after_minus_entry: Option<i64>) -> ProbeReport {
    let file = RegisterFile {
        width,
        gpr: Vec::new(),
        xmm: Vec::new(),
        rflags: 0x202,
    };
    ProbeReport {
        ending: ProbeEnding::Returned,
        regs_entry: file.clone(),
        stack_entry: Vec::new(),
        regs_after: file,
        reg_provenance: RegisterProvenance {
            gpr: Vec::new(),
            xmm: Vec::new(),
        },
        sp_after_minus_entry,
        calls: Vec::new(),
        guest_handler_dispatches: 0,
        handler_runs: vec![],
        handler_runs_truncated: 0,
        calls_truncated: 0,
        imports: Vec::new(),
        api_steps: 0,
        writes: Vec::new(),
        writes_truncated: 0,
        steps: 0,
        bytes_written: 0,
        accesses: 0,
        unchecked_from_step: None,
        sentinel_base: 0,
        poison_base: 0,
        run_id: String::new(),
        findings: Diagnostics::new(),
    }
}

/// The HANDOFF row's worked example (review I-3): `__stdcall f(a, b, c)`
/// ending `ret 0Ch` leaves the stack 16 bytes above its entry, and the
/// callee popped 12; a Win64 `ret` pops nothing; no return, no pop.
#[test]
fn callee_pop_subtracts_the_return_address_at_the_images_width() {
    assert_eq!(
        report(AddressWidth::Bits32, Some(16)).callee_pop(),
        Some(12)
    );
    assert_eq!(report(AddressWidth::Bits32, Some(4)).callee_pop(), Some(0));
    assert_eq!(report(AddressWidth::Bits64, Some(8)).callee_pop(), Some(0));
    assert_eq!(report(AddressWidth::Bits64, None).callee_pop(), None);
}

#[test]
fn import_pops_answer_what_the_caller_gave() {
    let pops = ImportPops::new()
        .with("kernel32!sleep", 4)
        .with("!declared", 8);
    assert_eq!(pops.get("kernel32!sleep"), Some(4));
    assert_eq!(pops.get("!declared"), Some(8));
    assert_eq!(pops.get("kernel32!other"), None);
}
