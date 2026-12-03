//! Run one function of an image on chosen inputs, and see what it did:
//! decrypt a string, hash a name, unpack a buffer (VectRE's R34).
//!
//! The guest runs in an emulated process. It reaches no file, registry key,
//! network address or process of this machine, and the door reads nothing from
//! disk. A call to an API rdex does not model ends the run and names the API.
//!
//! ```
//! use rdex::emulate::{Arg, Call, EmulateOptions, EmulationEnvironment};
//! use rdex::function_probe::{ProbeAbi, ProbeEnding, ProbeRefusal};
//!
//! fn decrypt(
//!     process: &rdex::PeProcess,
//!     function: u64,
//!     cipher: Vec<u8>,
//! ) -> Result<Option<Vec<u8>>, ProbeRefusal> {
//!     let options = EmulateOptions::new();
//!     let mut env = EmulationEnvironment::new(process, process.image(), &options)?;
//!     let size = cipher.len();
//!     let call = Call::new(function, ProbeAbi::Win64)
//!         .arg(Arg::buffer(cipher))
//!         .arg(Arg::out(size))
//!         .arg(Arg::Int(size as u64));
//!     let mut run = env.call(&call, &options)?;
//!     Ok((run.ending == ProbeEnding::Returned).then(|| run.buffers.remove(1)))
//! }
//! ```
//!
//! An environment is built once per process and image. Every call starts from
//! the state it was built with: nothing is kept between two calls. Like
//! [`ProbeEnvironment`], it is not `Send`.

use remu64::F80;

use crate::cancel::{CancelProbe, Checkpoint};
use crate::function_probe::run::{Door, ProbeCancelGuard};
use crate::function_probe::{
    CallModel, ProbeAbi, ProbeArg, ProbeEnding, ProbeEnvironment, ProbeInput, ProbeLimitName,
    ProbeLimits, ProbeOptions, ProbeRefusal, ProbeSentinels, SentinelKind, WriteRegion,
};
use crate::limits::{
    EMULATE_MAX_ACCESSES, EMULATE_MAX_BYTES_WRITTEN, EMULATE_MAX_COMMIT, EMULATE_MAX_RETURNED,
    EMULATE_MAX_RETURNED_CEILING, EMULATE_MAX_STEPS, MAX_GUEST_COMMIT, PROBE_MAX_CALLS_RECORDED,
};
use crate::pe_image::PeImage;
use crate::process_trait::ProcessTrait;
pub use crate::winapi::probe_trail::Author;
use crate::winapi::probe_trail::bytes_at;

#[cfg(test)]
mod tests;

const PAGE: u64 = 0x1000;

/// The door's options.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct EmulateOptions {
    probe: ProbeOptions,
}

impl EmulateOptions {
    /// No cancel.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asked during the work; `true` ends it with [`ProbeRefusal::Cancelled`].
    pub fn with_cancel(mut self, cancel: CancelProbe) -> Self {
        self.probe = self.probe.with_cancel(cancel);
        self
    }
}

/// The bounds of one run. A value above its ceiling is refused.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmulateLimits {
    /// Instructions; 1,000,000 by default.
    pub max_steps: u64,
    /// Data reads and writes, one per element of a REP form; 2^24 by default.
    pub max_accesses: u64,
    /// Bytes written; 16 MiB by default.
    pub max_bytes_written: u64,
    /// Memory committed through `VirtualAlloc` at once; 128 MiB by default, at
    /// most [`MAX_GUEST_COMMIT`]. Past it `VirtualAlloc` fails.
    pub max_commit: u64,
    /// Bytes of [`Emulated::written`]; 16 MiB by default. Each range costs 64
    /// more. The buffer arguments together may be no larger either.
    pub max_returned: usize,
    /// Calls listed; 1,024 by default.
    pub max_calls: usize,
}

impl Default for EmulateLimits {
    fn default() -> Self {
        Self {
            max_steps: EMULATE_MAX_STEPS,
            max_accesses: EMULATE_MAX_ACCESSES,
            max_bytes_written: EMULATE_MAX_BYTES_WRITTEN,
            max_commit: EMULATE_MAX_COMMIT,
            max_returned: EMULATE_MAX_RETURNED,
            max_calls: PROBE_MAX_CALLS_RECORDED,
        }
    }
}

/// One argument.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    /// One register or stack slot. An x86 64-bit value is two, low half first.
    Int(u64),
    /// The bytes are copied into guest memory and their address is passed.
    Buffer(Vec<u8>),
    /// This many zero bytes, and their address is passed.
    Out(usize),
}

impl Arg {
    /// [`Arg::Buffer`].
    pub fn buffer(bytes: impl Into<Vec<u8>>) -> Self {
        Arg::Buffer(bytes.into())
    }

    /// [`Arg::Out`].
    pub fn out(size: usize) -> Self {
        Arg::Out(size)
    }
}

/// What to run.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The function's first instruction.
    pub entry_va: u64,
    /// The calling convention.
    pub abi: ProbeAbi,
    /// The arguments in declaration order.
    pub args: Vec<Arg>,
    /// Starting values of general registers, by number.
    pub registers: Vec<(u8, u64)>,
    /// The run's bounds.
    pub limits: EmulateLimits,
}

impl Call {
    /// The function at `entry_va`, without arguments.
    pub fn new(entry_va: u64, abi: ProbeAbi) -> Self {
        Self {
            entry_va,
            abi,
            args: Vec::new(),
            registers: Vec::new(),
            limits: EmulateLimits::default(),
        }
    }

    /// The next argument.
    pub fn arg(mut self, arg: Arg) -> Self {
        self.args.push(arg);
        self
    }

    /// General register `number` (`rax` 0, `rcx` 1, `rdx` 2, `rbx` 3, `rbp` 5,
    /// `rsi` 6, `rdi` 7, `r8` 8, …) starts with `value`, whatever the ABI put
    /// there. The stack pointer, 4, cannot be set. A register nobody sets holds
    /// a value that is no mapped address.
    pub fn register(mut self, number: u8, value: u64) -> Self {
        self.registers.push((number, value));
        self
    }

    /// The run's bounds.
    pub fn limits(mut self, limits: EmulateLimits) -> Self {
        self.limits = limits;
        self
    }
}

/// What one run did. Everything but `result` and `sp_delta` is filled whatever
/// the ending.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emulated {
    /// How the run ended.
    pub ending: ProbeEnding,
    /// The registers a result is returned in; only for [`ProbeEnding::Returned`].
    pub result: Option<ReturnRegisters>,
    /// Bytes the function popped beyond its return address (`ret 12` gives 12);
    /// only for [`ProbeEnding::Returned`].
    pub sp_delta: Option<i64>,
    /// What the run wrote: freed memory first, in the order it was freed, then
    /// the rest by address.
    pub written: Vec<Written>,
    /// Each buffer argument's contents after the run, in argument order.
    pub buffers: Vec<Vec<u8>>,
    /// The API calls, in order.
    pub calls: Vec<ApiCalled>,
    /// What a limit cut off.
    pub truncated: Truncated,
    /// Instructions executed.
    pub steps: u64,
}

/// The registers a result is returned in. Only the one the function's prototype
/// names holds a result; the others hold whatever the run left there.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReturnRegisters {
    /// RAX, or EAX.
    pub rax: u64,
    /// RDX, or EDX.
    pub rdx: u64,
    /// XMM0.
    pub xmm0: u128,
    /// The top of the x87 stack; `None` when it is empty.
    pub st0: Option<F80>,
}

/// Adjacent bytes the run wrote, as they were at the end or at the free.
///
/// Guest stores and the API layer's copies and fills are listed whatever they
/// wrote. Any other write of the API layer is listed where it changed a byte.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The first byte's address.
    pub va: u64,
    /// The bytes.
    pub bytes: Vec<u8>,
    /// Where they lie.
    pub region: WriteRegion,
    /// Who wrote them last.
    pub by: Author,
    /// The memory was freed, with these contents.
    pub freed: bool,
    /// Some of it was written more than once: an earlier text may be gone.
    pub rewritten: bool,
}

/// One API call.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiCalled {
    /// The API's name; empty for a dump's import with no name.
    pub name: String,
    /// Every library the name was imported from.
    pub libraries: Vec<String>,
    /// The instruction that made the call.
    pub call_site: u64,
    /// The first eight argument slots as they were laid. rdex does not know how
    /// many the API takes, so the later ones may be no arguments.
    pub args: Vec<u64>,
    /// What answered it.
    pub answered: CallModel,
    /// The answer, when there was one.
    pub returned: Option<u64>,
}

/// What a limit cut off; zeros when nothing was.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Truncated {
    /// Written bytes past `max_returned`.
    pub written: u64,
    /// Calls past `max_calls`.
    pub calls: u64,
}

/// An emulated process around one image.
pub struct EmulationEnvironment<'p> {
    probe: ProbeEnvironment<'p>,
}

impl<'p> EmulationEnvironment<'p> {
    /// The environment for running functions of `image` in `process`: a PE the
    /// caller loaded or patched, or a dump's module.
    pub fn new(
        process: &'p dyn ProcessTrait,
        image: &PeImage,
        options: &EmulateOptions,
    ) -> Result<Self, ProbeRefusal> {
        let probe = ProbeEnvironment::new_with(process, image, &options.probe)?;
        Ok(Self { probe })
    }

    /// Run `call` once. A cancel is [`ProbeRefusal::Cancelled`], never a
    /// partial answer.
    pub fn call(
        &mut self,
        call: &Call,
        options: &EmulateOptions,
    ) -> Result<Emulated, ProbeRefusal> {
        let checkpoint = Checkpoint::new(options.probe.cancel());
        if checkpoint.poll() {
            return Err(ProbeRefusal::Cancelled);
        }
        let limits = &call.limits;
        let contents: Vec<&Arg> = call
            .args
            .iter()
            .filter(|arg| !matches!(arg, Arg::Int(_)))
            .collect();
        let size = |arg: &Arg| match arg {
            Arg::Int(_) => 0,
            Arg::Buffer(bytes) => bytes.len() as u64,
            Arg::Out(size) => *size as u64,
        };
        let total = contents
            .iter()
            .fold(0u64, |sum, arg| sum.saturating_add(size(arg)));
        for (limit, value, ceiling) in [
            (
                ProbeLimitName::MaxCommit,
                limits.max_commit,
                MAX_GUEST_COMMIT,
            ),
            (
                ProbeLimitName::MaxReturned,
                limits.max_returned as u64,
                EMULATE_MAX_RETURNED_CEILING as u64,
            ),
            (
                ProbeLimitName::BufferBytes,
                total,
                limits.max_returned as u64,
            ),
        ] {
            if value > ceiling {
                return Err(ProbeRefusal::LimitAboveCeiling {
                    limit,
                    value,
                    ceiling,
                });
            }
        }
        let registers = if call.abi == ProbeAbi::Win64 { 16 } else { 8 };
        if let Some(&(register, _)) = call
            .registers
            .iter()
            .find(|(register, _)| *register >= registers || *register == 4)
        {
            return Err(ProbeRefusal::RegisterNotSettable { register });
        }

        let process = self.probe.process;
        let guard = ProbeCancelGuard {
            state: &mut self.probe.state,
        };
        // Each buffer has pages of its own and an unmapped page on both sides.
        let mapped = |arg: &Arg| size(arg).max(1).next_multiple_of(PAGE);
        let mut buffers: Vec<(u64, u64, &[u8])> = Vec::new();
        if !contents.is_empty() {
            guard.state.restore();
            let room = contents.iter().map(|arg| mapped(arg) + PAGE).sum::<u64>() + PAGE;
            let mut va = guard.state.place(process, room)? + PAGE;
            for arg in &contents {
                let bytes = match arg {
                    Arg::Buffer(bytes) => &bytes[..],
                    _ => &[],
                };
                buffers.push((va, mapped(arg), bytes));
                va += mapped(arg) + PAGE;
            }
        }

        let mut pointers = buffers.iter().map(|(va, ..)| *va);
        let args = call.args.iter().map(|arg| match arg {
            Arg::Int(value) => ProbeArg::Int(*value),
            _ => ProbeArg::Int(pointers.next().expect("one address per buffer")),
        });
        let mut input = ProbeInput::new(call.entry_va, call.abi)
            .with_args(args.collect())
            .with_limits(ProbeLimits {
                max_steps: limits.max_steps,
                max_bytes_written: limits.max_bytes_written,
                max_accesses: limits.max_accesses,
                max_writes_recorded: 0,
                max_calls_recorded: limits.max_calls,
            });
        // A pointer the caller did not give must fault, not read zeros.
        input.sentinels = ProbeSentinels {
            kind: SentinelKind::Plain,
            ..ProbeSentinels::default()
        };
        let mut door = Door {
            buffers,
            registers: &call.registers,
            max_commit: limits.max_commit,
            max_returned: limits.max_returned,
            out: None,
        };
        let report = guard.state.probe(
            process,
            &self.probe.slots,
            &input,
            &checkpoint,
            &options.probe,
            Some(&mut door),
        )?;
        let run = door.out.expect("the run filled it");

        let engine = guard.state.engine();
        let mut stride = checkpoint.stride(64);
        let mut trail = run.work.trail().expect("the door keeps a trail");
        let runs = trail
            .finish(&engine.memory, &mut stride)
            .ok_or(ProbeRefusal::Cancelled)?;
        let region = |va: u64| {
            let buffer = door
                .buffers
                .iter()
                .position(|(start, size, _)| (*start..start + size).contains(&va));
            match buffer {
                Some(index) => WriteRegion::Buffer {
                    index: index as u16,
                },
                None => run.regions.classify(va),
            }
        };
        let written = runs
            .into_iter()
            .map(|run| Written {
                va: run.va,
                region: region(run.va),
                bytes: run.bytes,
                by: run.by,
                freed: run.freed,
                rewritten: run.rewritten,
            })
            .collect();
        let buffers = door
            .buffers
            .iter()
            .zip(&contents)
            .map(|((va, ..), arg)| bytes_at(&engine.memory, *va, size(arg), &mut stride))
            .collect::<Option<_>>()
            .ok_or(ProbeRefusal::Cancelled)?;
        let returned = report.ending == ProbeEnding::Returned;
        let fpu = &engine.cpu.fpu;
        let result = returned.then(|| ReturnRegisters {
            rax: report.regs_after.gpr[0],
            rdx: report.regs_after.gpr[2],
            xmm0: report.regs_after.xmm[0],
            st0: (fpu.tag_of(0) != remu64::cpu::FPU_TAG_EMPTY).then(|| fpu.read_st(0)),
        });
        Ok(Emulated {
            result,
            sp_delta: report.callee_pop(),
            written,
            buffers,
            truncated: Truncated {
                written: trail.cut,
                calls: report.calls_truncated,
            },
            calls: report
                .calls
                .into_iter()
                .map(|call| ApiCalled {
                    args: run.args[call.index as usize].clone(),
                    name: call.name,
                    libraries: call.libraries,
                    call_site: call.call_site,
                    answered: call.modelled,
                    returned: call.returned,
                })
                .collect(),
            ending: report.ending,
            steps: report.steps,
        })
    }
}
