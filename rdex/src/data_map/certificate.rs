//! The emulation certificate (task K3d, design D2's T2): a local function
//! is certified by **running** it in remu64 on inputs rdex lays out, and
//! watching what it does, not by recognising its bytes.
//!
//! # The sandbox
//!
//! The runs happen in [`crate::sandbox`] (moved there by task R22 S1): the
//! image paged in read-only, every import a stub that ends the run, a page
//! of sentinels and tripwires, a synthetic table, a stack and a thread
//! block. This module lays each certificate's inputs and judges its runs.
//! The thread block's plausible fields (`StackBase`, `StackLimit`, `Self`,
//! a zeroed process block) apply to these runs too; a 726-image comparison
//! against the old block, which held only the TLS array, gave byte-identical
//! data map output (the R22 S1 review, 2026-10-23).
//!
//! # The certificates
//!
//! * **`_initterm` and `_initterm_e`** ([`certify_initterm`]): two runs on
//!   synthetic tables framed by tripwires. The first, `[0, S0, S1, 0, S2]`
//!   with every sentinel returning 0, must call `S0, S1, S2` in that order and
//!   return with the stack balanced. The second, `[S3, S4, S5]` with `S4`
//!   returning non-zero, tells the two apart: `_initterm` calls all three;
//!   `_initterm_e` stops after `S4` and returns its value (and returned 0 in
//!   the first run). Anything else is no certificate.
//! * **`__dyn_tls_init`** ([`certify_dyn_tls_init`]): a TLS callback run with
//!   `DLL_THREAD_ATTACH` while the image's own `__xd` slots between the
//!   brackets a source stated hold sentinels and the end bracket a tripwire.
//!   It must call every sentinel in order and return with the stack balanced.
//! * **The `atexit` wrapper** ([`certify_atexit`]): run with a sentinel
//!   function as its argument, it must reach a CRT `atexit`-family import
//!   (`_crt_atexit`, `_register_onexit_function`, `_onexit`, `__dllonexit`,
//!   `atexit`) with that sentinel in the import's function argument, never
//!   having called it.
//! * **The vector constructor iterator** ([`certify_vector_constructor`],
//!   task K3e): run as `(array, 0x18, 3, S0, T0)` — the array a page it may
//!   not write, the constructor a sentinel, the destructor a tripwire — it
//!   must call `S0` three times with `this` = `array`, `array + 0x18`,
//!   `array + 0x30`, in that order, and return with the stack balanced
//!   (`__stdcall` on x86).

use crate::cancel::{Cancelled, Checkpoint};
use crate::limits::{MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_STEPS};
use crate::sandbox::{Arith, Ending, Run, SENTINELS, Sandbox, SandboxError, Spec, Word, add, mul};

/// `DLL_THREAD_ATTACH`, the reason a TLS callback runs `__xd` with.
const DLL_THREAD_ATTACH: u64 = 2;

/// The CRT functions an `atexit` wrapper registers through, and which of
/// their arguments (0 or 1) is the function registered.
const ATEXIT_IMPORTS: [(&str, usize); 5] = [
    ("_crt_atexit", 0),
    ("_register_onexit_function", 1),
    ("_onexit", 0),
    ("__dllonexit", 0),
    ("atexit", 0),
];

/// What a certificate found a function to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    /// It walks `[first, last)` calling every non-null slot, whatever they
    /// return.
    Initterm,
    /// It walks `[first, last)` calling every non-null slot, and stops on a
    /// non-zero return, which it returns.
    InittermE,
    /// A TLS callback that walks the `__xd` table on a thread attach.
    DynTlsInit,
    /// It hands its argument to a CRT `atexit`-family import.
    Atexit,
    /// `eh vector constructor iterator'(array, size, count, ctor, dtor):
    /// it calls `ctor` once per element with `this` the element (task K3e).
    VectorConstructor,
}

impl Role {
    /// The name the certificate's proof step and messages give the role.
    pub(super) fn name(self) -> &'static str {
        match self {
            Role::Initterm => "_initterm",
            Role::InittermE => "_initterm_e",
            Role::DynTlsInit => "__dyn_tls_init",
            Role::Atexit => "atexit",
            Role::VectorConstructor => "`eh vector constructor iterator'",
        }
    }
}

/// A certificate's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Certified, with the instructions its runs took.
    Certified { role: Role, steps: u64 },
    /// Not certified: why, in a sentence.
    Refused(String),
    /// A budget ended a run: which constant, its value, the count reached.
    Budget {
        limit: &'static str,
        cap: u64,
        reached: u64,
    },
    /// An address, size, count or offset the image or the run supplied did
    /// not fit its arithmetic: the sentence names the field. Not certified,
    /// and a note rather than a gap: no layout of the sandbox holds it.
    Arithmetic(String),
}

impl From<Arith> for Verdict {
    fn from(arith: Arith) -> Self {
        Verdict::Arithmetic(arith.0)
    }
}

impl From<SandboxError> for Verdict {
    fn from(error: SandboxError) -> Self {
        match error {
            SandboxError::Refused(why) => Verdict::Refused(why),
            SandboxError::Arithmetic(why) => Verdict::Arithmetic(why),
        }
    }
}

/// The verdict of a run that did not end as a certificate wants, or
/// `None` when it did (`Returned`, or an import for `atexit`).
fn ended_wrong(sandbox: &Sandbox<'_>, run: &Run, want_import: bool) -> Option<Verdict> {
    Some(match &run.ending {
        Ending::Returned if !want_import => {
            if run.balanced {
                return None;
            }
            Verdict::Refused(
                "it returned with the stack pointer away from where the calling convention puts it"
                    .to_string(),
            )
        }
        Ending::Returned => {
            Verdict::Refused("it returned without reaching an atexit-family import".to_string())
        }
        Ending::Import(_) if want_import => return None,
        Ending::Import(i) => Verdict::Refused(format!(
            "it reached the import `{}`, which the sandbox does not run",
            sandbox.import_name(*i).unwrap_or_else(|| "?".to_string())
        )),
        Ending::Steps => Verdict::Budget {
            limit: "MAX_CERTIFICATE_STEPS",
            cap: MAX_CERTIFICATE_STEPS,
            reached: run.steps.min(MAX_CERTIFICATE_STEPS),
        },
        Ending::Pages => Verdict::Budget {
            limit: "MAX_CERTIFICATE_PAGES",
            cap: MAX_CERTIFICATE_PAGES as u64,
            reached: run.pages as u64,
        },
        Ending::Tripwire(i) => Verdict::Refused(format!(
            "it called the tripwire {i}, a word outside the bounds it was given"
        )),
        // A page the sandbox could not map: refused, as a fault was before
        // the sandbox told the two apart (task R22 fix round 1).
        Ending::Fault(why) | Ending::Room(why) => Verdict::Refused(why.clone()),
        Ending::Interrupt { vector, .. } => Verdict::Refused(format!(
            "an interrupt or system call ({vector:#x}): the sandbox makes no host call"
        )),
        Ending::Arithmetic(why) => Verdict::Arithmetic(why.clone()),
        Ending::Cancelled => unreachable!("a cancel is answered before the verdict"),
    })
}

fn calls_text(calls: &[usize]) -> String {
    if calls.is_empty() {
        "none".to_string()
    } else {
        calls
            .iter()
            .map(|c| format!("S{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Certify the function at `entry` as `_initterm` or `_initterm_e`.
pub(super) fn certify_initterm(
    sandbox: &Sandbox<'_>,
    entry: u64,
    checkpoint: &Checkpoint<'_>,
) -> Result<Verdict, Cancelled> {
    let w = sandbox.width();
    let table = sandbox.table();
    let at = |slot: u64| -> Result<u64, Arith> {
        add(
            table,
            mul(slot, w, "table slot's offset")?,
            "table slot's address",
        )
    };
    let bounds = (|| Ok::<_, Arith>([at(1)?, at(6)?, at(4)?]))();
    let [first_slot, first_end, second_end] = match bounds {
        Ok(bounds) => bounds,
        Err(arith) => return Ok(arith.into()),
    };
    // Run 1: [T0] 0 S0 S1 0 S2 [T1].
    let first = [
        Word::Tripwire(0),
        Word::Null,
        Word::Sentinel(0),
        Word::Sentinel(1),
        Word::Null,
        Word::Sentinel(2),
        Word::Tripwire(1),
    ];
    let spec = Spec {
        entry,
        args: &[first_slot, first_end],
        callee_pops: false,
        table: &first,
        overrides: &[],
        returns: &[],
        stack_limit: None,
        registers: &[],
        sp_bias: 0,
        x87: None,
    };
    let one = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(error) => return Ok(error.into()),
    };
    if one.ending == Ending::Cancelled {
        return Err(Cancelled);
    }
    if let Some(verdict) = ended_wrong(sandbox, &one, false) {
        return Ok(verdict);
    }
    if one.calls != [0, 1, 2] {
        return Ok(Verdict::Refused(format!(
            "on the table [0, S0, S1, 0, S2] it called {}, not S0, S1, S2 in order",
            calls_text(&one.calls)
        )));
    }
    // Run 2: [T0] S3 S4 S5 [T1], S4 returning non-zero.
    let second = [
        Word::Tripwire(0),
        Word::Sentinel(3),
        Word::Sentinel(4),
        Word::Sentinel(5),
        Word::Tripwire(1),
    ];
    const NONZERO: u32 = 0x5A;
    let spec = Spec {
        entry,
        args: &[first_slot, second_end],
        callee_pops: false,
        table: &second,
        overrides: &[],
        returns: &[(4, NONZERO)],
        stack_limit: None,
        registers: &[],
        sp_bias: 0,
        x87: None,
    };
    let two = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(error) => return Ok(error.into()),
    };
    if two.ending == Ending::Cancelled {
        return Err(Cancelled);
    }
    if let Some(verdict) = ended_wrong(sandbox, &two, false) {
        return Ok(verdict);
    }
    let steps = match add(
        one.steps,
        two.steps,
        "certificate's instructions over its two runs",
    ) {
        Ok(steps) => steps,
        Err(arith) => return Ok(arith.into()),
    };
    let role = match two.calls.as_slice() {
        [3, 4, 5] => Role::Initterm,
        [3, 4] if (two.rax as u32) == NONZERO && (one.rax as u32) == 0 => Role::InittermE,
        calls => {
            return Ok(Verdict::Refused(format!(
                "on the table [S3, S4, S5] with S4 returning {NONZERO:#x} it called {} and returned {:#x}: neither `_initterm` (all three) nor `_initterm_e` (S3, S4, then S4's value, after 0 on a table that succeeds)",
                calls_text(calls),
                two.rax as u32
            )));
        }
    };
    Ok(Verdict::Certified { role, steps })
}

/// Certify the TLS callback at `entry` as `__dyn_tls_init` walking the
/// `__xd` table between the null brackets at the VAs `a` and `z`.
pub(super) fn certify_dyn_tls_init(
    sandbox: &Sandbox<'_>,
    entry: u64,
    (a, z): (u64, u64),
    checkpoint: &Checkpoint<'_>,
) -> Result<Verdict, Cancelled> {
    let w = sandbox.width();
    let slots = (z.saturating_sub(a) / w).saturating_sub(1) as usize;
    if slots == 0 {
        return Ok(Verdict::Refused(
            "the table holds no slot between its brackets, so no walk can be observed".to_string(),
        ));
    }
    if slots > SENTINELS {
        return Ok(Verdict::Refused(format!(
            "the table holds {slots} slots, more than the sandbox's {SENTINELS} sentinels (MAX_CERTIFICATE_SENTINELS)"
        )));
    }
    let overrides: Result<Vec<(u64, Word)>, Arith> = (0..slots)
        .map(|i| {
            let offset = mul(w, i as u64 + 1, "`__xd` slot's offset")?;
            Ok((add(a, offset, "`__xd` slot's address")?, Word::Sentinel(i)))
        })
        .collect();
    let mut overrides = match overrides {
        Ok(overrides) => overrides,
        Err(arith) => return Ok(arith.into()),
    };
    overrides.push((z, Word::Tripwire(0)));
    let base = sandbox.image().base();
    let spec = Spec {
        entry,
        args: &[base, DLL_THREAD_ATTACH, 0],
        callee_pops: true,
        table: &[],
        overrides: &overrides,
        returns: &[],
        stack_limit: None,
        registers: &[],
        sp_bias: 0,
        x87: None,
    };
    let run = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(error) => return Ok(error.into()),
    };
    if run.ending == Ending::Cancelled {
        return Err(Cancelled);
    }
    if let Some(verdict) = ended_wrong(sandbox, &run, false) {
        return Ok(verdict);
    }
    let want: Vec<usize> = (0..slots).collect();
    if run.calls != want {
        return Ok(Verdict::Refused(format!(
            "with its {slots} slot(s) holding sentinels it called {}, not each in order",
            calls_text(&run.calls)
        )));
    }
    Ok(Verdict::Certified {
        role: Role::DynTlsInit,
        steps: run.steps,
    })
}

/// Whether `sandbox`'s image imports an `atexit`-family function from a
/// CRT library: without one, no wrapper can be certified.
pub(super) fn imports_atexit(sandbox: &Sandbox<'_>) -> bool {
    (0..sandbox.import_count()).any(|i| {
        sandbox
            .import_name(i)
            .is_some_and(|name| atexit_import(&name).is_some())
    })
}

/// The function argument's position, when `name` (`library!function`) is a
/// CRT `atexit`-family import.
pub(super) fn atexit_import(name: &str) -> Option<usize> {
    let (library, function) = name.split_once('!')?;
    if !super::crt::is_crt_library(library) {
        return None;
    }
    ATEXIT_IMPORTS
        .iter()
        .find(|(f, _)| *f == function)
        .map(|(_, at)| *at)
}

/// Certify the function at `entry` as an `atexit` wrapper.
pub(super) fn certify_atexit(
    sandbox: &Sandbox<'_>,
    entry: u64,
    checkpoint: &Checkpoint<'_>,
) -> Result<Verdict, Cancelled> {
    let function = match sandbox.sentinel(0) {
        Ok(function) => function,
        Err(arith) => return Ok(arith.into()),
    };
    let spec = Spec {
        entry,
        args: &[function],
        callee_pops: false,
        table: &[],
        overrides: &[],
        returns: &[],
        stack_limit: None,
        registers: &[],
        sp_bias: 0,
        x87: None,
    };
    let run = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(error) => return Ok(error.into()),
    };
    if run.ending == Ending::Cancelled {
        return Err(Cancelled);
    }
    if let Some(verdict) = ended_wrong(sandbox, &run, true) {
        return Ok(verdict);
    }
    if !run.calls.is_empty() {
        return Ok(Verdict::Refused(
            "it called the function it was handed to register".to_string(),
        ));
    }
    let Ending::Import(i) = run.ending else {
        unreachable!("ended_wrong passes only an import here")
    };
    let name = sandbox.import_name(i).unwrap_or_else(|| "?".to_string());
    match atexit_import(&name) {
        Some(at) if run.import_args[at] == function => Ok(Verdict::Certified {
            role: Role::Atexit,
            steps: run.steps,
        }),
        Some(at) => Ok(Verdict::Refused(format!(
            "it reached `{name}` with {:#x} as the function argument {at}, not the function it was handed",
            run.import_args[at]
        ))),
        None => Ok(Verdict::Refused(format!(
            "it reached the import `{name}`, which is no CRT atexit-family function"
        ))),
    }
}

/// The element size the vector constructor certificate hands the iterator.
const VECTOR_SIZE: u64 = 0x18;
/// The element count it hands it.
const VECTOR_COUNT: u64 = 3;

/// Certify the function at `entry` as the vector constructor iterator
/// (`eh vector constructor iterator'(array, size, count, ctor, dtor)`, task
/// K3e): handed an array it may not write, an element size and count, a
/// sentinel constructor and a tripwire destructor, it must call the
/// constructor once per element, in order, with `this` the element, and
/// return with the stack balanced (`__stdcall` on x86).
pub(super) fn certify_vector_constructor(
    sandbox: &Sandbox<'_>,
    entry: u64,
    checkpoint: &Checkpoint<'_>,
) -> Result<Verdict, Cancelled> {
    let array = sandbox.table();
    let (ctor, dtor) = match (sandbox.sentinel(0), sandbox.tripwire(0)) {
        (Ok(ctor), Ok(dtor)) => (ctor, dtor),
        (Err(arith), _) | (_, Err(arith)) => return Ok(arith.into()),
    };
    let want: Result<Vec<u64>, Arith> = (0..VECTOR_COUNT)
        .map(|i| {
            add(
                array,
                mul(i, VECTOR_SIZE, "element's offset")?,
                "element's address",
            )
        })
        .collect();
    let want = match want {
        Ok(want) => want,
        Err(arith) => return Ok(arith.into()),
    };
    let spec = Spec {
        entry,
        args: &[array, VECTOR_SIZE, VECTOR_COUNT, ctor, dtor],
        callee_pops: true,
        table: &[],
        overrides: &[],
        returns: &[],
        stack_limit: None,
        registers: &[],
        sp_bias: 0,
        x87: None,
    };
    let run = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(error) => return Ok(error.into()),
    };
    if run.ending == Ending::Cancelled {
        return Err(Cancelled);
    }
    if let Some(verdict) = ended_wrong(sandbox, &run, false) {
        return Ok(verdict);
    }
    if run.calls != [0, 0, 0] || run.this_args != want {
        return Ok(Verdict::Refused(format!(
            "handed an array of {VECTOR_COUNT} elements of {VECTOR_SIZE:#x} bytes at {array:#x} and a sentinel constructor, it called {} with this = {:x?}, not the constructor once per element in order",
            calls_text(&run.calls),
            run.this_args
        )));
    }
    Ok(Verdict::Certified {
        role: Role::VectorConstructor,
        steps: run.steps,
    })
}
