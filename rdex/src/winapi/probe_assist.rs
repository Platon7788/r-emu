//! Per-run records. Always compiled so the public environment has one shape.
use super::probe_pop::{Catalog, Origin, Pop, Refused, Request};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use remu64::{Register, Result};

use super::GuestEngine;

/// One dispatcher-owned guest call, retained for nested-path review.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeHandlerRun {
    /// Dispatched exception code.
    pub code: u32,
    /// Exception parameters (access operation and address for access violations).
    pub information: Vec<u64>,
    /// Faulting instruction in the dispatched record.
    pub fault: u64,
    /// Handler entry address.
    pub handler: u64,
    /// Guest-call depth of the handler.
    pub depth: usize,
    /// Description of the dispatcher role.
    pub purpose: String,
    /// Registration kind and original selection metadata, in guest VAs unless named RVA.
    /// `pdata` / `pdata-unwind`: control PC, image base, function-entry VA,
    /// handler VA, language-data VA. `scope-filter` / `scope-finally`: control
    /// PC, image base, scope-table VA, scope index, begin/end/handler/jump RVAs.
    /// `seh-chain`: registration VA, next VA, handler VA, recorded next/handler
    /// words, stack-band low/high. Missing metadata is explicitly unaudited.
    pub registration: Option<(String, Vec<u64>)>,
    /// The handler's return value, if it returned.
    pub returned: Option<u64>,
    /// Instruction to which an explicit unwind landed, if any.
    pub resumed: Option<u64>,
    /// Whether the handler itself ended with an error.
    pub failed: bool,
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
    pub nested_unhandled: Option<super::exceptions::UnhandledException>,
    pub unsupported: Option<(Option<u64>, String)>,
    pub handler_registration: Option<(String, Vec<u64>)>,
    pub no_model: Option<NoModel>,
    pub work: Option<std::sync::Arc<super::probe_work::Work>>,
    pub assist: Option<TrampolineAssist>,
    pub fatal: Option<FatalInterrupt>,
    pub unbound_syscall: Option<UnboundSyscall>,
    pub dispatch_site: Option<u64>,
    pub libraries: Arc<BTreeMap<u64, BTreeSet<String>>>,
}

/// Why a shim cannot model the input supplied by the guest.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimRefusalReason {
    /// The environment never issued this heap handle.
    UnknownHeapHandle,
    /// The environment never issued or captured this kernel-object handle.
    UnknownObjectHandle,
    /// The address is not a currently live allocation.
    NotALiveBlock,
    /// The requested module is absent from the process.
    ModuleNotInProcess,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "oracle"),
    expect(dead_code, reason = "read by the probe (feature oracle)")
)]
pub(crate) struct ShimRefusal {
    pub api: String,
    pub reason: ShimRefusalReason,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "oracle"),
    expect(dead_code, reason = "read by the probe (feature oracle)")
)]
pub(crate) struct FatalInterrupt {
    pub vector: u64,
    pub code: u64,
    pub site: u64,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "oracle"),
    expect(dead_code, reason = "read by the probe (feature oracle)")
)]
pub(crate) struct UnboundSyscall {
    pub number: u64,
    pub site: u64,
}

pub(crate) fn unsupported_instruction(
    error: &remu64::EmulatorError,
) -> Option<(Option<u64>, String)> {
    use remu64::EmulatorError;
    match error {
        EmulatorError::UnsupportedInstruction(mnemonic) => Some((None, mnemonic.clone())),
        EmulatorError::FarTransferChangesCodeWidth(detail) => {
            Some((Some(detail.address), detail.instruction.clone()))
        }
        EmulatorError::FarReturnToOuterPrivilege(detail) => {
            Some((Some(detail.address), detail.instruction.clone()))
        }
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
        not(feature = "oracle"),
        expect(dead_code, reason = "read by the probe (feature oracle)")
    )]
    pub site: u64,
    #[cfg_attr(
        not(feature = "oracle"),
        expect(dead_code, reason = "read by the probe (feature oracle)")
    )]
    pub exception_address: Option<u64>,
    #[cfg_attr(
        not(feature = "oracle"),
        expect(dead_code, reason = "read by the probe (feature oracle)")
    )]
    pub modelled: bool,
    pub returned: Option<u64>,
    pub unchecked: Option<Pop>,
    pub contract: Option<super::probe_contract::Contract>,
    pub after_unchecked: bool,
    pub dispatcher: bool,
    pub resumed: bool,
    pub poisoned_gpr: u16,
    pub poisoned_xmm: u16,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "oracle"),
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
    pub model_values: BTreeMap<u64, u64>,
    pub stop: Option<AssistStop>,
    pub continue_unchecked: bool,
    pub pops: BTreeMap<String, u32>,
    pub requests: BTreeMap<u64, Vec<Request>>,
    pub catalog: Option<Arc<Mutex<Catalog>>>,
    pub fallbacks: BTreeMap<u64, std::result::Result<Pop, Refused>>,
    pub unchecked_used: u32,
    pub contracts: BTreeMap<u64, std::result::Result<super::probe_contract::Contract, ()>>,
    pub preconditions: BTreeMap<u64, (std::collections::BTreeSet<u64>, u8)>,
    pub guest_handler_dispatches: u64,
    pub handler_runs: Vec<ProbeHandlerRun>,
    pub contract_stop: Option<(u64, super::probe_contract::ContractStop)>,
}

impl TrampolineAssist {
    pub fn alignment_at(&self, site: Option<u64>) -> std::result::Result<Option<u8>, ()> {
        let mut result = None;
        for (body, align) in self.preconditions.values() {
            if site.is_some_and(|site| body.contains(&site)) {
                if *align == 0 || result.is_some_and(|old| old != *align) {
                    return Err(());
                }
                result = Some(*align);
            }
        }
        Ok(result)
    }
    #[cfg_attr(
        not(feature = "oracle"),
        expect(dead_code, reason = "only the probe (feature oracle) builds an assist")
    )]
    pub fn new(is_x86: bool, poison_base: u64, unbound: BTreeMap<u64, u64>) -> Self {
        Self {
            is_x86,
            poison_base,
            unbound,
            log: Vec::new(),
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
