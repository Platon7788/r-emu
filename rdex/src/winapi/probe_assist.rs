//! Per-run records. Always compiled so the public environment has one shape.
use super::probe_pop::{Catalog, Origin, Pop, Refused, Request};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use remu64::{Register, Result};

use super::GuestEngine;

/// Why the dispatcher called guest code.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerRole {
    /// A table-based exception handler.
    LanguageHandler,
    /// An unwind pass handler.
    UnwindHandler,
    /// An exception scope filter.
    ScopeFilter,
    /// A termination scope handler.
    ScopeFinally,
    /// An x86 registration-chain handler.
    SehHandler,
    /// A vectored exception handler.
    VectoredHandler,
    /// The final exception filter.
    UnhandledFilter,
    /// Another dispatcher-owned call.
    GuestCall,
}

/// Original selection metadata, using guest VAs except explicitly named RVAs.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandlerRegistration {
    /// An exception pass through a runtime-function entry.
    #[non_exhaustive]
    Pdata {
        /// Control PC used to select the frame.
        control_pc: u64,
        /// Base of the image containing the table.
        image_base: u64,
        /// Runtime-function entry VA.
        function_entry: u64,
        /// Selected handler VA.
        handler: u64,
        /// Optional language-data VA.
        language_data: Option<u64>,
    },
    /// An unwind pass through a runtime-function entry.
    #[non_exhaustive]
    PdataUnwind {
        /// Control PC used to select the frame.
        control_pc: u64,
        /// Base of the image containing the table.
        image_base: u64,
        /// Runtime-function entry VA.
        function_entry: u64,
        /// Selected handler VA.
        handler: u64,
        /// Optional language-data VA.
        language_data: Option<u64>,
    },
    /// A file-declared exception scope.
    #[non_exhaustive]
    ScopeFilter {
        /// Control PC used to select the frame.
        control_pc: u64,
        /// Base of the image containing the table.
        image_base: u64,
        /// Original scope-table VA.
        scope_table: u64,
        /// Index in the file scope table.
        index: u32,
        /// Inclusive protected-range RVA.
        begin_rva: u32,
        /// Exclusive protected-range RVA.
        end_rva: u32,
        /// Exception filter RVA.
        handler_rva: u32,
        /// Nonzero exception landing RVA.
        jump_rva: u32,
    },
    /// A file-declared termination scope.
    #[non_exhaustive]
    ScopeFinally {
        /// Control PC used to select the frame.
        control_pc: u64,
        /// Base of the image containing the table.
        image_base: u64,
        /// Original scope-table VA.
        scope_table: u64,
        /// Index in the file scope table.
        index: u32,
        /// Inclusive protected-range RVA.
        begin_rva: u32,
        /// Exclusive protected-range RVA.
        end_rva: u32,
        /// Termination handler RVA.
        handler_rva: u32,
    },
    /// A guest x86 stack registration (independent file validation may be unavailable).
    #[non_exhaustive]
    SehChain {
        /// Registration record VA.
        frame: u64,
        /// Next registration VA.
        next: u64,
        /// Selected handler VA.
        handler: u64,
        /// Inclusive low and exclusive high stack-band bounds.
        stack_band: (u64, u64),
    },
}
impl HandlerRegistration {
    pub(crate) fn role(&self) -> HandlerRole {
        match self {
            Self::Pdata { .. } => HandlerRole::LanguageHandler,
            Self::PdataUnwind { .. } => HandlerRole::UnwindHandler,
            Self::ScopeFilter { .. } => HandlerRole::ScopeFilter,
            Self::ScopeFinally { .. } => HandlerRole::ScopeFinally,
            Self::SehChain { .. } => HandlerRole::SehHandler,
        }
    }
}

/// A decoded instruction the engine cannot execute in this run.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedInstructionKind {
    /// The encoding or operand form is not implemented.
    NotImplemented,
    /// A far transfer would change the engine's code width.
    CodeWidthChange,
    /// A far return would enter an outer privilege level.
    OuterPrivilegeReturn,
}

/// One dispatcher-owned guest call, retained for nested-path review.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeHandlerRun {
    /// Dispatched exception code.
    pub code: u32,
    /// Flags passed to this handler (including the nested-call flag).
    pub flags: u32,
    /// Exception parameters.
    pub information: Vec<u64>,
    /// Faulting instruction in the dispatched record.
    pub fault: u64,
    /// Handler entry address.
    pub handler: u64,
    /// Guest-call depth of the handler.
    pub depth: usize,
    /// Dispatcher role, independent of diagnostic wording.
    pub role: HandlerRole,
    /// Original selection metadata; absence means unaudited.
    pub registration: Option<HandlerRegistration>,
    /// The handler's return value, if it returned.
    pub returned: Option<u64>,
    /// Instruction to which an explicit unwind landed, if any.
    pub resumed: Option<u64>,
    /// Whether the handler itself ended with an error.
    pub failed: bool,
}

impl ProbeHandlerRun {
    /// How the handler ended, read by its role: the same return value means
    /// different things to an x86 or table-based handler (an
    /// `EXCEPTION_DISPOSITION`), and to a vectored handler or a filter
    /// (`EXCEPTION_CONTINUE_EXECUTION` -1, `EXCEPTION_CONTINUE_SEARCH` 0,
    /// `EXCEPTION_EXECUTE_HANDLER` 1). Only the low 32 bits of a return value
    /// count.
    pub fn ended(&self) -> HandlerEnd {
        if self.failed {
            return HandlerEnd::Failed;
        }
        if let Some(at) = self.resumed {
            return HandlerEnd::Unwound { at };
        }
        let Some(value) = self.returned else {
            return HandlerEnd::Unfinished;
        };
        let value = value as u32;
        match self.role {
            HandlerRole::LanguageHandler | HandlerRole::SehHandler => match value {
                0 => HandlerEnd::ContinueExecution,
                1 => HandlerEnd::ContinueSearch,
                2 => HandlerEnd::NestedException,
                3 => HandlerEnd::CollidedUnwind,
                _ => HandlerEnd::Unknown { value },
            },
            HandlerRole::VectoredHandler
            | HandlerRole::ScopeFilter
            | HandlerRole::UnhandledFilter => match value as i32 {
                -1 => HandlerEnd::ContinueExecution,
                0 => HandlerEnd::ContinueSearch,
                1 if self.role != HandlerRole::VectoredHandler => HandlerEnd::ExecuteHandler,
                _ => HandlerEnd::Unknown { value },
            },
            HandlerRole::UnwindHandler | HandlerRole::ScopeFinally | HandlerRole::GuestCall => {
                HandlerEnd::Returned
            }
        }
    }
}

/// How one handler the dispatcher ran ended; see [`ProbeHandlerRun::ended`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerEnd {
    /// Go on at the faulting instruction (or where the handler set the context).
    ContinueExecution,
    /// Not this handler's exception: ask the next one.
    ContinueSearch,
    /// A filter chose its `__except` block: the stack unwinds to it.
    ExecuteHandler,
    /// An unwind the handler asked for landed at `at`.
    #[non_exhaustive]
    Unwound {
        /// The instruction it landed at.
        at: u64,
    },
    /// `ExceptionNestedException`.
    NestedException,
    /// `ExceptionCollidedUnwind`.
    CollidedUnwind,
    /// A handler whose return carries no verdict (an unwind pass, a `__finally`,
    /// another dispatcher call) returned.
    Returned,
    /// A value its role does not define.
    #[non_exhaustive]
    Unknown {
        /// The low 32 bits of what it returned.
        value: u32,
    },
    /// It ended with an error.
    Failed,
    /// It had not returned when the run ended.
    Unfinished,
}

/// A declared import reached without a model, for every environment caller.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoModel {
    /// The declared symbol, empty for an unnamed dump slot.
    pub name: String,
    /// All libraries importing the symbol.
    pub libraries: Vec<String>,
    /// Stack pointer at trampoline entry.
    pub entry_rsp: u64,
    /// The trampoline address.
    pub site: u64,
    pub(crate) context: Option<String>,
}

impl fmt::Display for NoModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unimplemented Windows API `{}` called at {:#x}: the import was declared so the guest could resolve it, but this environment has no handler for it",
            self.name, self.entry_rsp
        )
    }
}
impl std::error::Error for NoModel {}

#[derive(Clone, Default)]
pub(crate) struct RunRecords {
    pub shim_refusal: Option<ShimRefusal>,
    pub nested_unhandled: Option<super::exceptions::DetailedUnhandledException>,
    pub nested_error: Option<SourceErrorId>,
    pub unsupported_error: Option<SourceErrorId>,
    pub unsupported_source: Option<Arc<remu64::EmulatorError>>,
    pub unsupported: Option<(Option<u64>, String, UnsupportedInstructionKind)>,
    pub handler_registration: Option<HandlerRegistration>,
    pub handler_role: Option<HandlerRole>,
    pub no_model: Option<NoModel>,
    pub work: Option<std::sync::Arc<super::probe_work::Work>>,
    pub assist: Option<TrampolineAssist>,
    pub fatal: Option<FatalInterrupt>,
    pub unbound_syscall: Option<UnboundSyscall>,
    /// The run stopped between two instructions of its own, and can go on.
    pub paused: bool,
    /// The simulated world, during a run that asked for one.
    pub world: Option<super::world::WorldState>,
    pub crypto: super::world::crypto::Crypto,
    pub dispatch_site: Option<u64>,
    /// The run was stopped to go on at this address.
    pub redirected: Option<u64>,
    pub libraries: Arc<BTreeMap<u64, BTreeSet<String>>>,
}

/// Identity carried in the existing engine HookError envelope. Matching
/// parses this explicit field, never the error's Display text. Allocation is
/// process-wide, so idle resets, other environments and restored snapshots
/// cannot reissue a retained token. Public diagnostics strip this envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SourceErrorId(u64);

const ERROR_ID_PREFIX: &str = "[rdex-source:";
static LAST_ERROR_ID: AtomicU64 = AtomicU64::new(0);

/// Zero is the invalid sentinel. Exhaustion leaves the allocator at MAX and
/// retains the ordinary unpromoted error, rather than wrapping or panicking.
fn allocate_error_id(last: &AtomicU64) -> Option<SourceErrorId> {
    last.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .ok()
        .map(|id| SourceErrorId(id + 1))
}

pub(crate) fn source_error_id(error: &remu64::EmulatorError) -> Option<SourceErrorId> {
    let remu64::EmulatorError::HookError(raw) = error else {
        return None;
    };
    let (id, _) = raw.strip_prefix(ERROR_ID_PREFIX)?.split_once("] ")?;
    let id = id.parse().ok()?;
    (id != 0).then_some(SourceErrorId(id))
}

pub(crate) fn source_error_message(error: &remu64::EmulatorError) -> String {
    match error {
        remu64::EmulatorError::HookError(raw) if source_error_id(error).is_some() => format!(
            "Hook error: {}",
            raw.split_once("] ").expect("validated envelope").1
        ),
        _ => error.to_string(),
    }
}

/// Strip internal identity before an error crosses a public rdex door.
pub(crate) fn public_error(error: remu64::EmulatorError) -> remu64::EmulatorError {
    if source_error_id(&error).is_some() {
        let remu64::EmulatorError::HookError(raw) = error else {
            unreachable!()
        };
        remu64::EmulatorError::HookError(
            raw.split_once("] ")
                .expect("validated envelope")
                .1
                .to_owned(),
        )
    } else {
        error
    }
}

impl SourceErrorId {
    pub(crate) fn wrap(self, message: impl fmt::Display) -> remu64::EmulatorError {
        if self.0 == 0 {
            return remu64::EmulatorError::HookError(message.to_string());
        }
        remu64::EmulatorError::HookError(format!("{ERROR_ID_PREFIX}{}] {message}", self.0))
    }
}

impl RunRecords {
    pub(crate) fn reset_error_ids(&mut self) {
        self.nested_error = None;
        self.unsupported_error = None;
        self.unsupported_source = None;
    }
    pub(crate) fn tag_error(
        &mut self,
        error: remu64::EmulatorError,
    ) -> (remu64::EmulatorError, SourceErrorId) {
        let id = allocate_error_id(&LAST_ERROR_ID).unwrap_or(SourceErrorId(0));
        let message = match error {
            remu64::EmulatorError::HookError(raw) => raw,
            other => other.to_string(),
        };
        (id.wrap(message), id)
    }

    /// Only the owned controller's terminal Engine error may select a cause.
    /// Diagnostic tuples and equal messages are not evidence of ownership.
    pub(crate) fn terminal_source(&self, error: &remu64::EmulatorError) -> Option<anyhow::Error> {
        let id = source_error_id(error)?;
        match (
            self.nested_error == Some(id),
            self.unsupported_error == Some(id),
        ) {
            (true, false) => self
                .nested_unhandled
                .clone()
                .map(super::exceptions::DetailedUnhandledException::into_error),
            (false, true) => {
                let source = self.unsupported_source.as_deref()?;
                let instruction = unsupported_instruction(source)?;
                if self.unsupported.as_ref() != Some(&instruction) {
                    return None;
                }
                copy_unsupported_source_error(source).map(anyhow::Error::new)
            }
            // Missing, stale or inconsistent records must not invent a cause.
            _ => None,
        }
    }
}

/// Materialize only the unsupported families captured by this boundary, without
/// a public Clone trait, an Arc-rooted error or unique ownership. Other engine
/// errors keep their existing routes; they must not acquire a source here.
fn copy_unsupported_source_error(error: &remu64::EmulatorError) -> Option<remu64::EmulatorError> {
    use remu64::EmulatorError as E;
    Some(match error {
        E::UnsupportedInstruction(text) => E::UnsupportedInstruction(text.clone()),
        E::UnsupportedOperandType => E::UnsupportedOperandType,
        E::FarTransferChangesCodeWidth(detail) => {
            E::FarTransferChangesCodeWidth(Box::new(remu64::FarTransferDetail {
                address: detail.address,
                instruction: detail.instruction.clone(),
                from_selector: detail.from_selector,
                to_selector: detail.to_selector,
                target: detail.target,
                from_width: detail.from_width,
                to_width: detail.to_width,
            }))
        }
        E::FarReturnToOuterPrivilege(detail) => {
            E::FarReturnToOuterPrivilege(Box::new(remu64::FarReturnDetail {
                address: detail.address,
                instruction: detail.instruction.clone(),
                from_selector: detail.from_selector,
                to_selector: detail.to_selector,
                target: detail.target,
            }))
        }
        _ => return None,
    })
}

/// Why a shim cannot model the input supplied by the guest.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimRefusalReason {
    /// The environment never issued this heap handle.
    UnknownHeapHandle,
    /// The environment never issued or captured this kernel-object handle.
    UnknownObjectHandle,
    /// The operation requires a process other than this environment.
    ForeignProcess,
    /// The address is not a currently live allocation.
    NotALiveBlock,
    /// The requested module is absent from the process.
    ModuleNotInProcess,
    /// A contract module name requires an API-set mapping unavailable to this lookup.
    UnresolvedModuleName,
}

impl fmt::Display for ShimRefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownHeapHandle => "unknown heap handle",
            Self::UnknownObjectHandle => "unknown object handle",
            Self::ForeignProcess => "foreign process",
            Self::NotALiveBlock => "not a live allocation",
            Self::ModuleNotInProcess => "module not in process",
            Self::UnresolvedModuleName => "module name cannot be resolved",
        })
    }
}
#[derive(Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "read by the probe (feature oracle)")
)]
pub(crate) struct ShimRefusal {
    pub api: String,
    pub at: Option<u64>,
    pub error: SourceErrorId,
    pub reason: ShimRefusalReason,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "read by the probe (feature oracle)")
)]
pub(crate) struct FatalInterrupt {
    pub vector: u64,
    pub code: u64,
    pub site: u64,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "read by the probe (feature oracle)")
)]
pub(crate) struct UnboundSyscall {
    pub number: u64,
    pub site: u64,
}

pub(crate) fn unsupported_instruction(
    error: &remu64::EmulatorError,
) -> Option<(Option<u64>, String, UnsupportedInstructionKind)> {
    use remu64::EmulatorError;
    match error {
        EmulatorError::UnsupportedInstruction(mnemonic) => Some((
            None,
            mnemonic.clone(),
            UnsupportedInstructionKind::NotImplemented,
        )),
        EmulatorError::FarTransferChangesCodeWidth(detail) => Some((
            Some(detail.address),
            detail.instruction.clone(),
            UnsupportedInstructionKind::CodeWidthChange,
        )),
        EmulatorError::FarReturnToOuterPrivilege(detail) => Some((
            Some(detail.address),
            detail.instruction.clone(),
            UnsupportedInstructionKind::OuterPrivilegeReturn,
        )),
        EmulatorError::UnsupportedOperandType => Some((
            None,
            "unsupported operand type".into(),
            UnsupportedInstructionKind::NotImplemented,
        )),
        _ => None,
    }
}

impl RunRecords {
    pub fn missing(&mut self, name: &str, entry_rsp: u64, site: u64) -> remu64::EmulatorError {
        let record = NoModel {
            name: name.to_string(),
            libraries: self
                .libraries
                .get(&site)
                .map(|v| v.iter().cloned().collect())
                .unwrap_or_default(),
            entry_rsp,
            site,
            context: None,
        };
        let error = remu64::EmulatorError::HookError(record.to_string());
        self.no_model = Some(record);
        error
    }

    pub fn bind_library(&mut self, site: u64, library: &str) {
        Arc::make_mut(&mut self.libraries)
            .entry(site)
            .or_default()
            .insert(library.to_string());
    }
}

#[derive(Clone)]
pub(crate) struct AssistEntry {
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "read by the probe (feature oracle)")
    )]
    pub site: u64,
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "read by the probe (feature oracle)")
    )]
    pub exception_address: Option<u64>,
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "read by the probe (feature oracle)")
    )]
    pub modelled: bool,
    pub returned: Option<u64>,
    pub unchecked: Option<Pop>,
    pub contract: Option<super::probe_contract::Contract>,
    pub after_unchecked: bool,
    pub dispatcher: bool,
    pub resumed: bool,
    /// The answer rests on the simulated world.
    pub world: bool,
    pub poisoned_gpr: u16,
    pub poisoned_xmm: u16,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "read by the probe (feature oracle)")
)]
pub(crate) struct AssistStop {
    pub index: u64,
    pub by_dispatcher: bool,
    pub exception_address: Option<u64>,
    pub unbound: Option<u64>,
    pub refused: Option<Refused>,
}

#[derive(Clone)]
pub(crate) struct TrampolineAssist {
    pub is_x86: bool,
    pub poison_base: u64,
    pub unbound: BTreeMap<u64, u64>,
    pub log: Vec<AssistEntry>,
    /// The call in it that is answered now.
    pub answers: Option<u64>,
    pub model_values: BTreeMap<u64, u64>,
    pub stop: Option<AssistStop>,
    pub continue_unchecked: bool,
    pub pops: BTreeMap<String, u32>,
    pub requests: BTreeMap<u64, Vec<Request>>,
    pub catalog: Option<Arc<Mutex<Catalog>>>,
    pub fallbacks: BTreeMap<u64, std::result::Result<Pop, Refused>>,
    pub unchecked_used: u32,
    pub contracts: BTreeMap<u64, std::result::Result<super::probe_contract::Contract, ()>>,
    pub preconditions: BTreeMap<u64, (std::collections::BTreeSet<u64>, Option<u8>)>,
    pub guest_handler_dispatches: u64,
    pub handler_runs: Vec<ProbeHandlerRun>,
    pub max_handler_runs: usize,
    pub handler_runs_truncated: u64,
    pub contract_stop: Option<(u64, super::probe_contract::ContractStop)>,
}

impl TrampolineAssist {
    pub fn alignment_at(&self, site: Option<u64>) -> std::result::Result<Option<u8>, ()> {
        let mut result = None;
        for (body, align) in self.preconditions.values() {
            if site.is_some_and(|site| body.contains(&site)) {
                let align = align.ok_or(())?;
                if result.is_some_and(|old| old != align) {
                    return Err(());
                }
                result = Some(align);
            }
        }
        Ok(result)
    }
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "only the probe (feature oracle) builds an assist")
    )]
    pub fn new(is_x86: bool, poison_base: u64, unbound: BTreeMap<u64, u64>) -> Self {
        Self {
            is_x86,
            poison_base,
            unbound,
            log: Vec::new(),
            answers: None,
            model_values: BTreeMap::new(),
            stop: None,
            continue_unchecked: false,
            pops: BTreeMap::new(),
            requests: BTreeMap::new(),
            catalog: None,
            fallbacks: BTreeMap::new(),
            unchecked_used: 0,
            contracts: BTreeMap::new(),
            preconditions: BTreeMap::new(),
            guest_handler_dispatches: 0,
            handler_runs: vec![],
            max_handler_runs: 0,
            handler_runs_truncated: 0,
            contract_stop: None,
        }
    }

    pub fn begin(
        &mut self,
        site: u64,
        dispatcher: bool,
        exception_address: Option<u64>,
        modelled: bool,
    ) -> u64 {
        let index = self.log.len() as u64;
        self.log.push(AssistEntry {
            site,
            returned: None,
            unchecked: None,
            contract: None,
            after_unchecked: self.unchecked_used != 0,
            exception_address,
            modelled,
            dispatcher,
            resumed: false,
            world: false,
            poisoned_gpr: 0,
            poisoned_xmm: 0,
        });
        index
    }

    pub fn fallback(&mut self, site: u64, name: &str) -> std::result::Result<Pop, Refused> {
        if self.unchecked_used >= crate::limits::PROBE_MAX_UNCHECKED_CALLS {
            return Err(Refused::Cap);
        }
        if !self.is_x86 {
            return Ok(Pop {
                bytes: 0,
                origin: Origin::Caller,
            });
        }
        if let Some(cached) = self.fallbacks.get(&site) {
            return cached.clone();
        }
        let result = if let Some(requests) = self.requests.get(&site) {
            let mut result: Option<Pop> = None;
            let mut failure = None;
            for request in requests {
                let pop = if let Some(&bytes) = self.pops.get(&request.caller_key) {
                    Ok(Pop {
                        bytes,
                        origin: Origin::Caller,
                    })
                } else {
                    self.catalog
                        .as_ref()
                        .ok_or(Refused::Unknown)
                        .and_then(|catalog| {
                            catalog
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .resolve(request)
                        })
                };
                match pop {
                    Ok(pop) => {
                        if result.as_ref().is_some_and(|old| old.bytes != pop.bytes) {
                            failure = Some(Refused::Ambiguous);
                            break;
                        }
                        result = Some(pop);
                    }
                    Err(Refused::Cancelled) => {
                        failure = Some(Refused::Cancelled);
                        break;
                    }
                    Err(why) => {
                        failure = Some(why);
                    }
                }
            }
            if let Some(why) = failure {
                Err(why)
            } else {
                result.ok_or(Refused::Unknown)
            }
        } else if let Some(&bytes) = self.pops.get(&format!("!{name}")) {
            Ok(Pop {
                bytes,
                origin: Origin::Caller,
            })
        } else {
            self.catalog
                .as_ref()
                .ok_or(Refused::Unknown)
                .and_then(|catalog| {
                    catalog
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .declared(name)
                })
        };
        self.fallbacks.insert(site, result.clone());
        result
    }

    pub fn unchecked(&mut self, engine: &mut GuestEngine, index: u64, pop: Pop) -> Result<u64> {
        let value = gpr_poison(self.is_x86, self.poison_base, index, 0);
        self.returned(engine, index, value, false)?;
        engine.try_reg_write(
            if self.is_x86 {
                Register::EAX
            } else {
                Register::RAX
            },
            value,
        )?;
        let entry = &mut self.log[index as usize];
        entry.unchecked = Some(pop);
        entry.after_unchecked = true;
        entry.poisoned_gpr |= 1;
        self.unchecked_used += 1;
        Ok(value)
    }

    pub(super) fn model_value(&mut self, value: u64, index: u64) {
        let max = if self.is_x86 {
            u64::from(u32::MAX)
        } else {
            u64::MAX
        };
        let value = value & max;
        // Exclude common booleans, statuses and their negative equivalents.
        if value >= 0x1_0000 && value <= max - 0xffff {
            self.model_values.insert(value, index);
        }
    }

    pub fn returned(
        &mut self,
        engine: &mut GuestEngine,
        index: u64,
        value: u64,
        wide: bool,
    ) -> Result<()> {
        self.log[index as usize].returned = Some(if self.is_x86 {
            value & 0xffff_ffff
        } else {
            value
        });
        if self.log[index as usize].dispatcher {
            return Ok(());
        }
        self.model_value(value, index);
        if self.is_x86 && wide {
            self.model_value(value >> 32, index);
        }
        let gprs: &[(u8, Register)] = if self.is_x86 {
            &[(1, Register::ECX), (2, Register::EDX)]
        } else {
            &[
                (1, Register::RCX),
                (2, Register::RDX),
                (8, Register::R8),
                (9, Register::R9),
                (10, Register::R10),
                (11, Register::R11),
            ]
        };
        for &(n, register) in gprs {
            if self.is_x86 && wide && n == 2 {
                continue;
            }
            engine.try_reg_write(
                register,
                gpr_poison(self.is_x86, self.poison_base, index, n),
            )?;
            self.log[index as usize].poisoned_gpr |= 1 << n;
        }
        let xmms = [
            Register::XMM0,
            Register::XMM1,
            Register::XMM2,
            Register::XMM3,
            Register::XMM4,
            Register::XMM5,
            Register::XMM6,
            Register::XMM7,
        ];
        for (n, register) in xmms
            .iter()
            .enumerate()
            .take(if self.is_x86 { 8 } else { 6 })
        {
            engine.xmm_write(*register, xmm_poison(index, n as u8));
            self.log[index as usize].poisoned_xmm |= 1 << n;
        }
        Ok(())
    }
}

pub(crate) fn gpr_poison(is_x86: bool, base: u64, index: u64, n: u8) -> u64 {
    base + if is_x86 {
        0x9015_0000 | (index & 0xfff) << 4 | u64::from(n & 0xf)
    } else {
        0x9015_0000_0000_0000 | (index & 0xffff_ffff) << 16 | u64::from(n) << 8
    }
}

pub(crate) fn xmm_poison(index: u64, n: u8) -> u128 {
    let half = gpr_poison(false, 0, index, 0x10 + n);
    u128::from(half) << 64 | u128::from(half)
}

/// VectRE's API-knowledge list, not measured on a corpus. Names without a
/// registered shim acquire no implementation from being listed here.
pub(crate) const RETURNS_EDX_EAX: &[&str] = &[
    "GETTICKCOUNT64",
    "VERSETCONDITIONMASK",
    "_ALLMUL",
    "_ALLDIV",
    "_AULLDIV",
    "_ALLREM",
    "_AULLREM",
    "_ALLDVRM",
    "_AULLDVRM",
    "_ALLSHL",
    "_ALLSHR",
    "_AULLSHR",
];

#[cfg(test)]
mod nested_typed_source_identity_tests {
    use super::{RunRecords, source_error_id};
    use remu64::EmulatorError;

    #[test]
    fn an_idle_reset_does_not_reissue_a_previous_error_identity() {
        let mut records = RunRecords::default();
        let (old_error, old_id) =
            records.tag_error(EmulatorError::HookError("same message".into()));
        assert_eq!(source_error_id(&old_error), Some(old_id));
        records.reset_error_ids();
        let (new_error, new_id) =
            records.tag_error(EmulatorError::HookError("same message".into()));
        assert_eq!(source_error_id(&new_error), Some(new_id));
        assert_ne!(
            old_id, new_id,
            "a new run must not alias a retained old token"
        );
    }

    #[test]
    fn separate_record_owners_do_not_issue_the_same_error_identity() {
        let mut first = RunRecords::default();
        let mut second = RunRecords::default();
        let (_, first_id) = first.tag_error(EmulatorError::HookError("same message".into()));
        let (_, second_id) = second.tag_error(EmulatorError::HookError("same message".into()));
        assert_ne!(
            first_id, second_id,
            "separate environments must not alias tokens"
        );
    }

    #[test]
    fn a_cloned_record_snapshot_does_not_replay_a_future_error_identity() {
        let mut original = RunRecords::default();
        let _ = original.tag_error(EmulatorError::HookError("before snapshot".into()));
        let mut restored = original.clone();
        let (_, first_id) = original.tag_error(EmulatorError::HookError("after snapshot".into()));
        let (_, replay_id) = restored.tag_error(EmulatorError::HookError("after snapshot".into()));
        assert_ne!(
            first_id, replay_id,
            "snapshot clones must not rewind identity allocation"
        );
    }
}

#[cfg(test)]
#[path = "../../tests/support/nested_source_errors.rs"]
mod nested_source_errors;

#[cfg(test)]
mod nested_typed_payload_tests {
    use super::nested_source_errors::{far_return, far_transfer, source_error_variants};
    use super::*;
    use remu64::{EmulatorError as E, EngineMode};

    fn unsupported(error: E) -> (RunRecords, E) {
        let mut records = RunRecords {
            unsupported: unsupported_instruction(&error),
            unsupported_source: Some(Arc::new(error)),
            ..RunRecords::default()
        };
        let (wrapped, id) = records.tag_error(E::HookError("legacy outer diagnostic".into()));
        records.unsupported_error = Some(id);
        (records, wrapped)
    }

    #[test]
    fn a_checked_local_allocator_never_wraps_or_reissues_the_last_identity() {
        let last = AtomicU64::new(u64::MAX - 1);
        assert_eq!(allocate_error_id(&last), Some(SourceErrorId(u64::MAX)));
        assert_eq!(allocate_error_id(&last), None);
        assert_eq!(allocate_error_id(&last), None);
        assert_eq!(last.load(Ordering::Relaxed), u64::MAX);
        let empty = AtomicU64::new(0);
        assert_eq!(allocate_error_id(&empty), Some(SourceErrorId(1)));
    }

    #[test]
    fn exhaustion_sentinel_is_untagged_unpromoted_and_keeps_the_message() {
        let (mut records, _) = unsupported(E::UnsupportedInstruction("Femms".into()));
        records.unsupported_error = Some(SourceErrorId(0));
        let error = SourceErrorId(0).wrap("legacy diagnostic");
        assert_eq!(error.to_string(), "Hook error: legacy diagnostic");
        assert_eq!(source_error_id(&error), None);
        assert!(records.terminal_source(&error).is_none());
        assert_eq!(
            public_error(error).to_string(),
            "Hook error: legacy diagnostic"
        );
        assert_eq!(
            source_error_id(&E::HookError("[rdex-source:0] forged".into())),
            None
        );
    }

    #[test]
    fn every_engine_variant_is_admitted_only_by_the_four_supported_families() {
        let errors = source_error_variants();
        assert_eq!(errors.len(), 18);
        for (index, error) in errors.into_iter().enumerate() {
            // Independent fixture positions, not the production classifier.
            let admitted = matches!(index, 3 | 11 | 15 | 16);
            let copy = copy_unsupported_source_error(&error);
            assert_eq!(copy.is_some(), admitted, "variant {index}: {error:?}");
            if let Some(copy) = copy {
                assert_eq!(
                    std::mem::discriminant(&copy),
                    std::mem::discriminant(&error)
                );
                assert_eq!(format!("{copy:?}"), format!("{error:?}"));
                assert_eq!(copy.to_string(), error.to_string());
            }
            let expected = format!("{error:?}");
            let (records, wrapped) = unsupported(error);
            let source = records.terminal_source(&wrapped);
            assert_eq!(
                source.is_some(),
                admitted,
                "terminal variant {index}: {expected}"
            );
            if let Some(source) = source {
                assert_eq!(
                    format!("{:?}", source.downcast_ref::<E>().unwrap()),
                    expected
                );
            }
        }
    }

    #[test]
    fn all_four_unsupported_families_survive_shared_snapshot_ownership() {
        for error in [
            E::UnsupportedInstruction("Femms".into()),
            far_transfer(None),
            far_transfer(Some(EngineMode::Mode64)),
            far_return(),
            E::UnsupportedOperandType,
        ] {
            let expected = format!("{error:?}");
            let (original, wrapped) = unsupported(error);
            let snapshot = original.clone();
            assert_eq!(
                Arc::strong_count(original.unsupported_source.as_ref().unwrap()),
                2
            );
            for records in [&original, &snapshot] {
                let source = records.terminal_source(&wrapped).unwrap();
                let concrete = source
                    .downcast_ref::<E>()
                    .expect("concrete error, not Arc root");
                assert_eq!(format!("{concrete:?}"), expected);
            }
        }
    }

    #[test]
    fn complete_nested_exception_is_materialized_as_the_existing_public_type() {
        use super::super::exceptions::{ExceptionRecord, UnhandledException};
        let original = UnhandledException {
            record: ExceptionRecord {
                code: 0xc0000005,
                flags: 2,
                address: 0x1234,
                information: vec![0, 0x300000],
                chained: 0x9876,
            },
            frames: vec![],
            ending: "bounded walk".into(),
            depth: 3,
            engine_error: Some("read hole".into()),
        };
        let mut records = RunRecords::default();
        let (wrapped, id) = records.tag_error(E::HookError("nested exception diagnostic".into()));
        records.nested_unhandled = Some(original.clone().into());
        records.nested_error = Some(id);
        let snapshot = records.clone();
        for r in [&records, &snapshot] {
            let source = r.terminal_source(&wrapped).unwrap();
            assert_eq!(source.downcast_ref::<UnhandledException>(), Some(&original));
        }
    }

    #[test]
    fn equal_text_unrelated_errors_and_other_owners_do_not_select_a_source() {
        let (records, wrapped) = unsupported(E::UnsupportedInstruction("Femms".into()));
        let mut other = RunRecords::default();
        let (unrelated, _) = other.tag_error(E::HookError("legacy outer diagnostic".into()));
        for error in [E::HookError("legacy outer diagnostic".into()), unrelated]
            .into_iter()
            .chain(source_error_variants())
        {
            assert!(records.terminal_source(&error).is_none());
        }
        assert!(other.terminal_source(&wrapped).is_none());
    }

    #[test]
    fn idle_reset_discards_payload_and_does_not_promote_a_retained_token() {
        let (mut records, old) = unsupported(E::UnsupportedInstruction("Femms".into()));
        records.reset_error_ids();
        assert!(records.unsupported_source.is_none());
        assert!(records.terminal_source(&old).is_none());
        let (_, new_id) = records.tag_error(E::HookError("legacy outer diagnostic".into()));
        assert_ne!(Some(new_id), source_error_id(&old));
    }

    #[test]
    fn absent_wrong_class_or_ambiguous_records_fail_closed() {
        let (mut records, wrapped) = unsupported(E::UnsupportedInstruction("Femms".into()));
        records.unsupported = None;
        assert!(records.terminal_source(&wrapped).is_none());
        records.unsupported = unsupported_instruction(&E::UnsupportedOperandType);
        assert!(records.terminal_source(&wrapped).is_none());
        records.unsupported = unsupported_instruction(&E::UnsupportedInstruction("Femms".into()));
        records.nested_error = records.unsupported_error;
        assert!(records.terminal_source(&wrapped).is_none());
        records.nested_error = None;
        records.unsupported_source = None;
        assert!(records.terminal_source(&wrapped).is_none());
        records.unsupported_source = Some(Arc::new(E::HookError("not unsupported".into())));
        assert!(records.terminal_source(&wrapped).is_none());
        records.unsupported_error = None;
        records.nested_error = source_error_id(&wrapped);
        assert!(records.terminal_source(&wrapped).is_none());
    }
}
