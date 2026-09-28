//! The stack the external demanglers run on (wave 6 task H1).
//!
//! # Why a thread, and not a lowered limit
//!
//! A stack overflow is not a panic: the process dies (`0xC00000FD` on
//! Windows, `SIGSEGV` on the guard page elsewhere) and `catch_unwind`
//! cannot catch it. `msvc-demangler` 0.11.0 (rdex's MSVC demangler until task
//! DEMANGLE-UNDNAME) recursed once per pointer letter with no depth counter
//! — a 774-byte pointer chain killed a release build (G6-1) — and `cpp_demangle`'s own counter (parse 96,
//! print 128) assumes release frame sizes: a 69-byte pointer chain killed a
//! debug build (G6-2). Neither can be fixed from outside by a constant,
//! because the only number rdex controls is the input's length, and what
//! that costs in stack depends on the frame sizes of whichever build the
//! consumer runs. What rdex *can* own is the stack itself.
//!
//! So every call into the three demangling crates runs here: on a
//! long-lived helper thread, one per calling thread, whose stack is
//! [`DEMANGLER_STACK_SIZE`] — sized for the deepest recursion **measured**
//! at each entry point's length ceiling in a **debug** build, with a margin
//! (the figures are on the constant). The caller's own stack is not used,
//! so the guarantee does not depend on what stack the caller happens to
//! have: `tests/hostile_input_test.rs` calls every public entry point with
//! the worst shape at its ceiling from a thread with a 256 KiB stack, far
//! below what the demangler needs.
//!
//! # Cost
//!
//! Two channel operations per name, and a wake-up only when the helper had
//! been idle for longer than [`SPIN`]. Measured on the largest PDB on this
//! host (`combase.pdb`: 56,589 names, 19,567 of them mangled) through
//! [`any`](super::any), which is what
//! [`ResolvedSymbol::demangled`](crate::symbolizer::ResolvedSymbol::demangled)
//! calls, release build, five rounds interleaved with the build before this
//! module (2026-09-22): every name on one thread 0.087 s → 0.110 s (about
//! 1.2 µs a mangled name, ×1.26); on eight threads 0.033 s → 0.044 s
//! (×1.33). Blocking at once instead of polling first measured about ×3 on
//! one thread.
//! The stack is **reserved, not committed**: a thread touches only the
//! pages its deepest call reached.
//!
//! A job that panics is caught here and answered as a refusal naming the
//! panic; the helper thread lives on. A helper that cannot be started (the
//! host is out of threads or address space) is a named refusal too — never
//! a fallback to the caller's stack, which is the thing this module exists
//! to never do.

use std::any::Any;
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, Sender, channel};

use crate::limits::DEMANGLER_STACK_SIZE;

type Job = Box<dyn FnOnce() -> Box<dyn Any + Send> + Send>;
type Reply = std::thread::Result<Box<dyn Any + Send>>;

/// One helper thread and the two ends that talk to it.
struct Helper {
    jobs: Sender<Job>,
    replies: Receiver<Reply>,
}

impl Helper {
    fn start() -> std::io::Result<Helper> {
        let (jobs, job_rx) = channel::<Job>();
        let (reply_tx, replies) = channel::<Reply>();
        std::thread::Builder::new()
            .name("rdex-demangle".into())
            .stack_size(DEMANGLER_STACK_SIZE)
            .spawn(move || {
                // Ends when the calling thread's `Helper` is dropped (its
                // thread-local destructor closes `jobs`).
                while let Some(job) = briefly_spinning(&job_rx) {
                    let reply = catch_unwind(AssertUnwindSafe(job));
                    if reply_tx.send(reply).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Helper { jobs, replies })
    }
}

thread_local! {
    /// This thread's helper, started on first use.
    static HELPER: RefCell<Option<Helper>> = const { RefCell::new(None) };
}

/// Why a job did not run: the helper could not be started or reached.
/// The caller turns it into [`DemangleError::NoStack`](super::DemangleError::NoStack).
pub(super) struct NoStack(pub(super) String);

/// Run `job` on this thread's demangler stack and hand back what it
/// returned — `Ok(Err(message))` when it panicked (the helper survives
/// that), `Err` when it could not be run at all.
pub(super) fn run<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<Result<T, String>, NoStack> {
    let job: Job = Box::new(move || Box::new(job()) as Box<dyn Any + Send>);
    let reply = on_the_helper(job)?;
    Ok(match reply {
        Ok(value) => Ok(*value
            .downcast::<T>()
            .expect("the helper answers with what the job returned")),
        Err(payload) => Err(panic_message(payload.as_ref())),
    })
}

fn on_the_helper(job: Job) -> Result<Reply, NoStack> {
    HELPER
        .try_with(|slot| {
            let mut slot = slot.try_borrow_mut().map_err(|_| {
                NoStack("the demangler stack was re-entered from the thread that owns it".into())
            })?;
            if slot.is_none() {
                let helper = Helper::start().map_err(|error| {
                    NoStack(format!(
                        "a thread with a {DEMANGLER_STACK_SIZE}-byte stack (DEMANGLER_STACK_SIZE) could not be started: {error}"
                    ))
                })?;
                *slot = Some(helper);
            }
            let helper = slot.as_ref().expect("started above");
            let answer = helper
                .jobs
                .send(job)
                .ok()
                .and_then(|()| briefly_spinning(&helper.replies));
            match answer {
                Some(reply) => Ok(reply),
                None => {
                    // The helper is gone; the next call starts another.
                    *slot = None;
                    Err(NoStack(
                        "the demangler thread ended before it answered".into(),
                    ))
                }
            }
        })
        .unwrap_or_else(|_| {
            Err(NoStack(
                "this thread is exiting and its demangler stack is already gone".into(),
            ))
        })
}

/// How long either side polls for the other's message before it blocks.
///
/// A name is demangled in a few microseconds, and a symbolizer or an RTTI
/// scan asks for names back to back; a thread that blocks at once pays a
/// wake-up (about ten microseconds on this host, measured) on every hop.
/// Polling this long first means a burst of names never sleeps, and a
/// thread that stops asking costs this much spinning once.
const SPIN: std::time::Duration = std::time::Duration::from_micros(50);

/// The next message on `from`, polled for [`SPIN`] before blocking; `None`
/// once the other end is gone.
fn briefly_spinning<T>(from: &Receiver<T>) -> Option<T> {
    use std::sync::mpsc::TryRecvError;
    let start = std::time::Instant::now();
    loop {
        match from.try_recv() {
            Ok(message) => return Some(message),
            Err(TryRecvError::Disconnected) => return None,
            Err(TryRecvError::Empty) if start.elapsed() < SPIN => std::hint::spin_loop(),
            Err(TryRecvError::Empty) => return from.recv().ok(),
        }
    }
}

/// The message of a caught panic payload.
fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic with no message".to_string())
}
