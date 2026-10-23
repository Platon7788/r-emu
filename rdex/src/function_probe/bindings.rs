//! Bind only the probed module, using captured loader targets on dumps.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
use remu64::{CowMemory, Permission, memory::MemoryTrait};

use super::*;
use crate::executor::FunctionExecutor;
use crate::limits::{MAX_IAT_SLOTS, MAX_IMPORT_DESCRIPTORS, PROBE_MAX_FORWARD_HOPS};
use crate::pe_exports::{PeExport, PeExportTarget, read_pe_exports_from_memory};
use crate::pe_image::{PeImage, mapped_data_directory, mapped_headers};
use crate::pe_imports::{
    ImportName, ThunkWidth, read_pe_delay_imports, read_pe_delay_imports_from_memory,
    read_pe_imports, read_pe_imports_from_memory,
};
use crate::process_trait::{ModuleInfo, VmMemory};

pub(super) fn library_key(name: &str) -> String {
    let name = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    name.strip_suffix(".dll").unwrap_or(&name).to_string()
}

fn symbol(name: &ImportName) -> String {
    match name {
        ImportName::Named(name) => name.clone(),
        ImportName::Ordinal(n) => format!("#{n}"),
    }
}

fn token(library: &str, name: &ImportName) -> String {
    format!("{}!{}", library_key(library), symbol(name))
}

/// The appendix is producer metadata, never executable guest memory.
fn witness_memory(process: &dyn ProcessTrait, base: u64) -> Result<VmMemory> {
    let backing = process.create_memory()?;
    let Some((rva, bytes)) = process.import_directory_appendix(base) else {
        return Ok(backing);
    };
    let end = u64::from(rva)
        .checked_add(bytes.len() as u64)
        .context("appendix RVA overflow")?;
    let size = u32::try_from(end).context("appendix exceeds PE RVA space")?;
    if end > crate::limits::MAX_IMAGE_SIZE {
        bail!("producer appendix exceeds the image size ceiling");
    }
    let mut memory = CowMemory::new(backing);
    let headers = mapped_headers(&memory, base)?;
    for page in (u64::from(rva) & !0xfff..end.saturating_add(0xfff) & !0xfff).step_by(0x1000) {
        if !memory.is_mapped(base + page) {
            memory.map(base + page, 0x1000, Permission::READ | Permission::WRITE)?;
        }
    }
    memory.write_code(base + u64::from(rva), bytes)?;
    memory.write_code(
        base + u64::from(headers.optional_header_rva) + 56,
        &size.max(headers.size_of_image).to_le_bytes(),
    )?;
    Ok(Arc::new(memory))
}

fn word(memory: &dyn MemoryTrait, va: u64, width: ThunkWidth) -> Result<u64> {
    let mut bytes = [0; 8];
    memory.read(va, &mut bytes[..width.bytes()])?;
    Ok(u64::from_le_bytes(bytes))
}

/// Includes FirstThunk even when the loader has destroyed its name table.
fn iat_slots(memory: &dyn MemoryTrait, base: u64, width: ThunkWidth) -> Result<BTreeSet<u64>> {
    let headers = mapped_headers(memory, base)?;
    let mut slots = BTreeSet::new();
    let mut visited = 0u32;
    for (directory, stride, field) in [(1, 20u64, 16u64), (13, 32, 12)] {
        let Some((rva, _)) = mapped_data_directory(memory, base, directory)? else {
            continue;
        };
        for descriptor in 0..MAX_IMPORT_DESCRIPTORS {
            let at = u64::from(rva) + descriptor as u64 * stride;
            if at + stride > u64::from(headers.size_of_image) {
                bail!("import descriptor lies outside the image");
            }
            let mut bytes = [0; 32];
            memory.read(base + at, &mut bytes[..stride as usize])?;
            if bytes[..stride as usize].iter().all(|b| *b == 0) {
                break;
            }
            if descriptor + 1 == MAX_IMPORT_DESCRIPTORS {
                bail!("import descriptor ceiling reached");
            }
            let first = u64::from(u32::from_le_bytes(
                bytes[field as usize..field as usize + 4].try_into()?,
            ));
            if first == 0 {
                continue;
            }
            let first = if directory == 13 && bytes[0] & 1 == 0 {
                first
                    .checked_sub(base)
                    .context("delay IAT VA precedes image")?
            } else {
                first
            };
            for k in 0..=MAX_IAT_SLOTS {
                let slot = first + k as u64 * width.bytes() as u64;
                if slot + width.bytes() as u64 > u64::from(headers.size_of_image) {
                    bail!("IAT lies outside the image");
                }
                if word(memory, base + slot, width)? == 0 {
                    break;
                }
                if visited >= MAX_IAT_SLOTS {
                    bail!("IAT slot ceiling reached");
                }
                visited += 1;
                slots.insert(base + slot);
            }
        }
    }
    Ok(slots)
}

struct Module {
    info: ModuleInfo,
    exports: Vec<PeExport>,
    iat: BTreeSet<u64>,
    by_address: BTreeMap<u64, usize>,
    by_name: BTreeMap<String, usize>,
    by_ordinal: BTreeMap<u16, usize>,
    unreadable: bool,
}

impl Module {
    fn new(
        memory: &dyn MemoryTrait,
        info: ModuleInfo,
        exports: Vec<PeExport>,
        iat: BTreeSet<u64>,
    ) -> Result<Self> {
        let mut by_address = BTreeMap::new();
        let mut by_name = BTreeMap::new();
        let mut by_ordinal = BTreeMap::new();
        for (index, export) in exports.iter().enumerate() {
            if let PeExportTarget::Address { rva } = export.target {
                by_address
                    .entry(info.base_address + u64::from(rva))
                    .or_insert(index);
            }
            by_ordinal.insert(export.ordinal, index);
            for name in export.names() {
                by_name.entry(name.to_string()).or_insert(index);
            }
        }
        // Several EAT entries may point at the same address. Choose by the
        // name pointer table's order, not ordinal order (also on unsorted PEs).
        if let Some((rva, _)) = mapped_data_directory(memory, info.base_address, 0)? {
            let directory = info.base_address + u64::from(rva);
            let count = memory.read_u32(directory + 24)?;
            let ordinal_base = memory.read_u32(directory + 16)?;
            let ordinal_table = info.base_address + u64::from(memory.read_u32(directory + 36)?);
            let mut named = BTreeSet::new();
            // The export reader already validated this count and table.
            for n in 0..count {
                let ordinal =
                    ordinal_base + u32::from(memory.read_u16(ordinal_table + u64::from(n) * 2)?);
                if let Ok(ordinal) = u16::try_from(ordinal)
                    && let Some(&index) = by_ordinal.get(&ordinal)
                    && exports[index].name.is_some()
                    && let PeExportTarget::Address { rva } = exports[index].target
                {
                    let va = info.base_address + u64::from(rva);
                    if named.insert(va) {
                        by_address.insert(va, index);
                    }
                }
            }
        }
        Ok(Self {
            info,
            exports,
            iat,
            by_address,
            by_name,
            by_ordinal,
            unreadable: false,
        })
    }
}

struct Loader<'a> {
    memory: &'a dyn MemoryTrait,
    modules: Vec<Module>,
    width: ThunkWidth,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    module: usize,
    export: usize,
    hops: u8,
}

impl Loader<'_> {
    fn module(&self, va: u64) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| va >= m.info.base_address && va - m.info.base_address < m.info.size)
    }

    fn at(&self, va: u64) -> Result<Target, UnboundReason> {
        let mut va = va;
        for hops in 0..=PROBE_MAX_FORWARD_HOPS {
            let Some(module) = self.module(va) else {
                return Err(if hops == 0 {
                    UnboundReason::OutsideModules
                } else {
                    UnboundReason::ExportRedirected
                });
            };
            let m = &self.modules[module];
            if m.unreadable {
                return Err(UnboundReason::Unreadable);
            }
            let export = m.by_address.get(&va).copied();
            let instruction = instruction_at(self.memory, self.width, va);
            if let Some(i) = instruction
                && i.mnemonic() == Mnemonic::Jmp
            {
                let slot = if i.op0_kind() == OpKind::Memory
                    && i.memory_index() == Register::None
                    && i.memory_size().size() == self.width.bytes()
                    && !matches!(i.memory_segment(), Register::FS | Register::GS)
                {
                    if i.is_ip_rel_memory_operand() {
                        Some(i.ip_rel_memory_address())
                    } else if i.memory_base() == Register::None {
                        Some(i.memory_displacement64())
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(slot) = slot
                    && m.iat.contains(&slot)
                    && hops < PROBE_MAX_FORWARD_HOPS
                {
                    va = word(self.memory, slot, self.width)
                        .map_err(|_| UnboundReason::ExportRedirected)?;
                    continue;
                }
                return Err(if export.is_some() || hops > 0 {
                    UnboundReason::ExportRedirected
                } else {
                    UnboundReason::NotAnExport
                });
            }
            // Other indirect/direct unconditional jumps are redirects too.
            if instruction.is_some_and(|i| {
                matches!(
                    i.flow_control(),
                    FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
                )
            }) {
                return Err(UnboundReason::ExportRedirected);
            }
            return export
                .map(|export| Target {
                    module,
                    export,
                    hops,
                })
                .ok_or(if hops == 0 {
                    UnboundReason::NotAnExport
                } else {
                    UnboundReason::ExportRedirected
                });
        }
        Err(UnboundReason::ExportRedirected)
    }

    fn named(&self, library: &str, name: &ImportName, steps: u8) -> Option<Target> {
        let module = self
            .modules
            .iter()
            .position(|m| library_key(&m.info.name) == library_key(library))?;
        let m = &self.modules[module];
        let index = match name {
            ImportName::Named(name) => m.by_name.get(name),
            ImportName::Ordinal(ordinal) => m.by_ordinal.get(ordinal),
        }?;
        let export = &m.exports[*index];
        match &export.target {
            PeExportTarget::Address { rva } => {
                let target = self.at(m.info.base_address + u64::from(*rva)).ok()?;
                (steps + target.hops <= PROBE_MAX_FORWARD_HOPS).then_some(target)
            }
            PeExportTarget::ForwardByName { library, name } if steps < PROBE_MAX_FORWARD_HOPS => {
                self.named(library, &ImportName::Named(name.clone()), steps + 1)
            }
            PeExportTarget::ForwardByOrdinal { library, ordinal }
                if steps < PROBE_MAX_FORWARD_HOPS =>
            {
                self.named(library, &ImportName::Ordinal(*ordinal), steps + 1)
            }
            _ => None,
        }
    }
}

pub(super) struct BoundSlots {
    pub slots: Vec<ProbeImportSlot>,
    pub unbound: BTreeMap<u64, u64>,
    pub findings: Diagnostics,
    pub unreadable_ranges: Vec<(u64, u64)>,
}

pub(super) fn bind(
    process: &dyn ProcessTrait,
    image: &PeImage,
    executor: &mut FunctionExecutor<'_>,
) -> Result<BoundSlots> {
    let base = image.base();
    let width = ThunkWidth::of(image);
    let dump = !process.teb_is_synthetic();
    let memory = witness_memory(process, base)?;
    let mut imports = if dump {
        read_pe_imports_from_memory(memory.as_ref(), base)?
    } else {
        read_pe_imports(image)?
    };
    let delays = if dump {
        read_pe_delay_imports_from_memory(memory.as_ref(), base)?
    } else {
        read_pe_delay_imports(image)?
    };
    let delay_slots: BTreeSet<_> = delays.iter().map(|i| base + u64::from(i.iat_rva)).collect();
    imports.extend(delays);
    let mut sites = if dump {
        iat_slots(memory.as_ref(), base, width)?
    } else {
        BTreeSet::new()
    };
    let witness: BTreeMap<_, _> = imports
        .into_iter()
        .map(|i| (base + u64::from(i.iat_rva), i))
        .collect();
    sites.extend(witness.keys().copied());
    let captured = process.create_memory()?;
    let mut modules = Vec::new();
    let mut findings = Diagnostics::new();
    if dump {
        for info in process.list_modules() {
            // The witnesses' appendix is irrelevant to export target lookup,
            // but may be needed to recognise this module's own-IAT stubs.
            let parsed = (|| {
                let view = witness_memory(process, info.base_address)?;
                let iat = iat_slots(view.as_ref(), info.base_address, width)?;
                let exports = read_pe_exports_from_memory(captured.as_ref(), info.base_address)?;
                Module::new(captured.as_ref(), info.clone(), exports, iat)
            })();
            match parsed {
                Ok(module) => modules.push(module),
                Err(error) => {
                    findings.push(crate::diagnostics::Refusal::degraded(
                        format!("module {} at {:#x}", info.name, info.base_address),
                        format!("module metadata is unreadable; no exports or own-IAT slots are used: {error:#}"),
                        crate::diagnostics::PROBE_MODULE_UNREADABLE,
                    ));
                    modules.push(Module {
                        info,
                        exports: Vec::new(),
                        iat: BTreeSet::new(),
                        by_address: BTreeMap::new(),
                        by_name: BTreeMap::new(),
                        by_ordinal: BTreeMap::new(),
                        unreadable: true,
                    });
                }
            }
        }
    }
    let loader = Loader {
        memory: captured.as_ref(),
        modules,
        width,
    };
    let environment = executor
        .environment
        .as_mut()
        .context("Windows environment not installed")?;
    let mut result = BoundSlots {
        slots: Vec::new(),
        unbound: BTreeMap::new(),
        unreadable_ranges: loader
            .modules
            .iter()
            .filter(|m| m.unreadable)
            .map(|m| {
                (
                    m.info.base_address,
                    m.info.base_address.saturating_add(m.info.size),
                )
            })
            .collect(),
        findings,
    };
    for iat_va in sites {
        let imported_as = witness.get(&iat_va).cloned();
        let original_target = if dump {
            Some(word(captured.as_ref(), iat_va, width)?)
        } else {
            None
        };
        let delay_unresolved = delay_slots.contains(&iat_va)
            && original_target.is_some_and(|target| {
                is_delay_thunk(captured.as_ref(), image, width, target, iat_va)
            });
        let (binding, agreement, trampoline) = if !dump || delay_unresolved {
            let import = imported_as
                .as_ref()
                .context("named file or delay slot has no import name")?;
            let name = import.trampoline_name();
            let implemented = environment.is_implemented(&name);
            let tramp = environment.declare(&name)?;
            (
                SlotBinding::Named {
                    bound_as: BoundAs {
                        loader_name: token(&import.library, &import.name),
                        shim_found_under: implemented.then(|| token(&import.library, &import.name)),
                    },
                    by: NameSource::ImportDirectory,
                },
                None,
                tramp,
            )
        } else {
            match loader.at(original_target.expect("dump")) {
                Ok(target) => {
                    let m = &loader.modules[target.module];
                    let export = &m.exports[target.export];
                    let name = export
                        .name
                        .clone()
                        .map(ImportName::Named)
                        .unwrap_or(ImportName::Ordinal(export.ordinal));
                    let loader_name = token(&m.info.name, &name);
                    let loader_symbol = PeImport {
                        library: m.info.name.clone(),
                        name,
                        iat_rva: 0,
                    }
                    .trampoline_name();
                    let agreement = imported_as.as_ref().map(|i| {
                        let same_name = match &i.name {
                            ImportName::Named(name) => m
                                .by_name
                                .get(name)
                                .is_some_and(|index| m.exports[*index].target == export.target),
                            ImportName::Ordinal(_) => false,
                        };
                        if same_name
                            || loader.named(&i.library, &i.name, 0).is_some_and(|t| {
                                t.module == target.module
                                    && loader.modules[t.module].exports[t.export].target
                                        == loader.modules[target.module].exports[target.export]
                                            .target
                            })
                        {
                            NameAgreement::Agree
                        } else {
                            NameAgreement::Disagree
                        }
                    });
                    let (symbol, under) = if environment.is_implemented(&loader_symbol) {
                        (loader_symbol, Some(loader_name.clone()))
                    } else if agreement == Some(NameAgreement::Agree)
                        && imported_as
                            .as_ref()
                            .is_some_and(|i| environment.is_implemented(&i.trampoline_name()))
                    {
                        let i = imported_as.as_ref().expect("agreement requires witness");
                        (i.trampoline_name(), Some(token(&i.library, &i.name)))
                    } else {
                        (loader_symbol, None)
                    };
                    let tramp = environment.declare(&symbol)?;
                    let PeExportTarget::Address { rva } = export.target else {
                        unreachable!("address lookup returns code exports")
                    };
                    (
                        SlotBinding::Named {
                            bound_as: BoundAs {
                                loader_name,
                                shim_found_under: under,
                            },
                            by: NameSource::LoaderExport {
                                module: m.info.name.clone(),
                                export_rva: rva,
                                stub_hops: target.hops,
                            },
                        },
                        agreement,
                        tramp,
                    )
                }
                Err(reason) => {
                    let tramp = environment.declare(&format!("<unbound:{iat_va:x}>"))?;
                    result.unbound.insert(tramp, iat_va);
                    (SlotBinding::Unnamed { reason }, None, tramp)
                }
            }
        };
        let library = match &binding {
            SlotBinding::Named {
                bound_as,
                by: NameSource::LoaderExport { module, .. },
            } => {
                if bound_as
                    .shim_found_under
                    .as_ref()
                    .is_some_and(|name| *name != bound_as.loader_name)
                {
                    imported_as.as_ref().map(|i| i.library.as_str())
                } else {
                    Some(module.as_str())
                }
            }
            _ => imported_as.as_ref().map(|i| i.library.as_str()),
        };
        if let Some(library) = library {
            environment
                .state_mut()
                .run_records
                .bind_library(trampoline, library);
        }
        executor
            .vm_context
            .engine
            .memory
            .write_code(iat_va, &width.encode(trampoline)?)?;
        result.slots.push(ProbeImportSlot {
            iat_va,
            original_target,
            binding,
            imported_as,
            agreement,
            delay_unresolved,
        });
    }
    Ok(result)
}

fn instruction_at(
    memory: &dyn MemoryTrait,
    width: ThunkWidth,
    va: u64,
) -> Option<iced_x86::Instruction> {
    let mut bytes = [0; 15];
    let len = if memory.read(va, &mut bytes).is_ok() {
        bytes.len()
    } else {
        let mut len = 0;
        while len < bytes.len() {
            let Some(at) = va.checked_add(len as u64) else {
                break;
            };
            if memory.read(at, &mut bytes[len..len + 1]).is_err() {
                break;
            }
            len += 1;
        }
        len
    };
    (len != 0).then(|| {
        Decoder::with_ip(
            if width.bytes() == 8 { 64 } else { 32 },
            &bytes[..len],
            va,
            DecoderOptions::NONE,
        )
        .decode()
    })
}

/// Linker delay-load thunks name their own IAT slot, then transfer to the
/// library's tail-merge code. An arbitrary executable address is no witness.
fn is_delay_thunk(
    memory: &dyn MemoryTrait,
    image: &PeImage,
    width: ThunkWidth,
    target: u64,
    iat: u64,
) -> bool {
    let code = |va: u64| {
        va.checked_sub(image.base())
            .and_then(|rva| u32::try_from(rva).ok())
            .is_some_and(|rva| image.is_code_rva(rva))
    };
    if !code(target) {
        return false;
    }
    let Some(first) = instruction_at(memory, width, target) else {
        return false;
    };
    let names_slot = if width.bytes() == 8 {
        first.mnemonic() == Mnemonic::Lea
            && first.op0_register() == Register::RAX
            && first.is_ip_rel_memory_operand()
            && first.ip_rel_memory_address() == iat
    } else {
        first.mnemonic() == Mnemonic::Mov
            && first.op0_register() == Register::EAX
            && first.op1_kind() == OpKind::Immediate32
            && u64::from(first.immediate32()) == iat
    };
    if !names_slot {
        return false;
    }
    instruction_at(memory, width, first.next_ip()).is_some_and(|jump| {
        jump.mnemonic() == Mnemonic::Jmp
            && matches!(jump.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64)
            && code(jump.near_branch_target())
    })
}
