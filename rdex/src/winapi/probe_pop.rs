//! Bounded x86 callee-pop derivation. Captured bytes or explicitly named files only.
//!
//! This is an Inferred rule: a call is assumed to return to its fallthrough.
//! A noreturn call followed by 0x90 padding and a neighbouring function's RET
//! is the named case in which that assumption can yield the wrong pop.
use crate::apiset::ApiSetMap;
use crate::cancel::{CancelProbe, Checkpoint};
use crate::disk_image::DiskImageOptions;
use crate::limits::{PROBE_MAX_FORWARD_HOPS, PROBE_POP_DECODE_MAX_INSTRUCTIONS};
use crate::pe_debug::{DebugPayload, read_pe_debug_directory};
use crate::pe_exports::{PeExport, PeExportTarget, read_pe_exports_from_memory};
use crate::pe_image::{PeImage, mapped_headers, mapped_sections};
use crate::pe_imports::{ImportName, PeImport, read_pe_imports_from_memory};
use crate::process_trait::{ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use remu64::memory::MemoryTrait;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    Unknown,
    Ambiguous,
    Cap,
    Cancelled,
}
#[derive(Debug, Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "proof read by probe")
)]
pub(crate) struct FileProof {
    pub path: PathBuf,
    pub sha256: [u8; 32],
    pub rsds: Option<([u8; 16], u32)>,
}
#[derive(Debug, Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "proof read by probe")
)]
pub(crate) struct ExportProof {
    pub module: String,
    pub rva: u32,
    pub file: Option<FileProof>,
    pub stub_hops: u8,
}
#[derive(Debug, Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "proof read by probe")
)]
pub(crate) enum Origin {
    Caller,
    Export(ExportProof),
}
#[derive(Debug, Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "proof read by probe")
)]
pub(crate) struct Pop {
    pub bytes: u32,
    pub origin: Origin,
}
#[derive(Clone)]
pub(crate) struct Request {
    pub caller_key: String,
    pub library: String,
    pub symbol: String,
    pub target: Option<(String, u32, u8)>,
}
struct Module {
    name: String,
    base: u64,
    size: u64,
    captured: VmMemory,
    image: Option<PeImage>,
    file: Option<FileProof>,
    exports: Vec<PeExport>,
    imports: Vec<PeImport>,
    iat: BTreeSet<u64>,
    executable: Vec<(u64, u64)>,
}
impl Module {
    fn with_memory<T>(&self, f: impl FnOnce(&dyn MemoryTrait) -> T) -> T {
        match &self.image {
            Some(image) => f(&image.as_memory()),
            None => f(self.captured.as_ref()),
        }
    }
    fn code(&self, va: u64) -> bool {
        self.executable
            .iter()
            .any(|(start, end)| *start <= va && va < *end)
    }
    fn instruction(&self, va: u64) -> Option<Instruction> {
        let mut b = [0; 15];
        let mut len = 0;
        self.with_memory(|memory| {
            while len < b.len() {
                let Some(at) = va.checked_add(len as u64) else {
                    break;
                };
                if memory.read(at, &mut b[len..len + 1]).is_err() {
                    break;
                }
                len += 1;
            }
        });
        if len == 0 {
            return None;
        }
        let i = Decoder::with_ip(32, &b[..len], va, DecoderOptions::NONE).decode();
        (!i.is_invalid()).then_some(i)
    }
    fn make(
        info: ModuleInfo,
        captured: VmMemory,
        image: Option<PeImage>,
        file: Option<FileProof>,
    ) -> Option<Self> {
        // This catalog decodes x86 only. A captured module spanning past
        // its address space cannot supply a valid target, even on a u64 host.
        if info.base_address.checked_add(info.size)? > (1u64 << 32) {
            return None;
        }
        let mut m = Self {
            name: info.name,
            base: info.base_address,
            size: info.size,
            captured,
            image,
            file,
            exports: vec![],
            imports: vec![],
            iat: BTreeSet::new(),
            executable: vec![],
        };
        let (exports, imports, sections, iat) = m.with_memory(|memory| {
            let headers = mapped_headers(memory, m.base).ok()?;
            if headers.is_64_bit {
                return None;
            }
            Some((
                read_pe_exports_from_memory(memory, m.base).ok()?,
                read_pe_imports_from_memory(memory, m.base).unwrap_or_default(),
                mapped_sections(memory, m.base).ok()?,
                crate::pe_imports::captured_iat_slots(
                    memory,
                    m.base,
                    crate::pe_imports::ThunkWidth::Bits32,
                )
                .ok()?,
            ))
        })?;
        m.exports = exports;
        m.imports = imports;
        m.iat = iat;
        m.executable = sections
            .into_iter()
            .filter(|s| s.characteristics & 0x20000000 != 0)
            .filter_map(|s| {
                let start = m.base.checked_add(u64::from(s.rva))?;
                let end = start.checked_add(u64::from(s.mapped_size.max(s.virtual_size)))?;
                (end <= (1u64 << 32)).then_some((start, end))
            })
            .collect();
        Some(m)
    }
}
pub(crate) struct Catalog {
    modules: Vec<Module>,
    captured_count: usize,
    dump: bool,
    importer: String,
    disk: Option<DiskImageOptions>,
    build_disk: Option<DiskImageOptions>,
    api_sets: Option<ApiSetMap>,
    loaded: BTreeMap<String, Option<usize>>,
    cache: BTreeMap<(String, String, u8, bool), Result<Pop, Refused>>,
    pub cancel: Option<CancelProbe>,
}
pub(crate) fn library_key(name: &str) -> String {
    let name = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    name.strip_suffix(".dll").unwrap_or(&name).to_string()
}
impl Catalog {
    #[cfg_attr(not(feature = "emulate"), expect(dead_code, reason = "built by probe"))]
    pub fn new(
        process: &dyn ProcessTrait,
        image_base: u64,
        disk: Option<DiskImageOptions>,
    ) -> anyhow::Result<Self> {
        let memory = process.create_memory()?;
        let infos = process.list_modules();
        let importer = infos
            .iter()
            .find(|m| m.base_address == image_base)
            .map(|m| m.name.clone())
            .unwrap_or_default();
        let modules: Vec<_> = infos
            .into_iter()
            .filter_map(|info| Module::make(info, memory.clone(), None, None))
            .collect();
        let dump = process.synthetic_peb().is_none();
        let api_sets = if dump {
            process
                .get_teb_address()
                .ok()
                .and_then(|teb| memory.read_u32(teb.checked_add(0x30)?).ok())
                .and_then(|peb| {
                    ApiSetMap::from_peb(memory.as_ref(), u64::from(peb), ProcessArchitecture::X86)
                        .ok()
                })
        } else {
            None
        };
        let captured_count = modules.len();
        Ok(Self {
            modules,
            captured_count,
            dump,
            importer,
            build_disk: disk.clone(),
            disk,
            api_sets,
            loaded: BTreeMap::new(),
            cache: BTreeMap::new(),
            cancel: None,
        })
    }
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "configured by probe")
    )]
    pub fn configure(&mut self, disk: Option<&DiskImageOptions>, cancel: Option<CancelProbe>) {
        let selected = disk.cloned().or_else(|| self.build_disk.clone());
        if self.disk != selected {
            self.disk = selected;
            self.modules.truncate(self.captured_count);
            self.loaded.clear();
            self.cache.clear();
        }
        self.cancel = cancel;
    }
    fn host(&self, library: &str, importer: &str) -> Option<String> {
        if !ApiSetMap::is_contract_name(library) {
            return Some(library.to_string());
        }
        let map = if self.dump {
            self.api_sets.as_ref()
        } else {
            self.disk.as_ref().and_then(|d| d.probe_api_sets())
        }?;
        map.resolve(library, Some(importer)).map(str::to_string)
    }
    fn load(
        &mut self,
        library: &str,
        importer: &str,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Option<usize>, Refused> {
        let Some(host) = self.host(library, importer) else {
            return Ok(None);
        };
        let key = library_key(&host);
        if let Some(index) = self
            .modules
            .iter()
            .position(|m| library_key(&m.name) == key)
        {
            return Ok(Some(index));
        }
        if self.dump {
            return Ok(None);
        }
        if let Some(index) = self.loaded.get(&key) {
            return Ok(*index);
        }
        let result = (|| {
            let Some(disk) = self.disk.as_ref() else {
                return Ok(None);
            };
            let Some((path, bytes)) = disk
                .dependency_bytes(&host, checkpoint)
                .map_err(|_| Refused::Cancelled)?
            else {
                return Ok(None);
            };
            let Ok(image) = PeImage::load(&bytes) else {
                return Ok(None);
            };
            if image.is_64_bit() {
                return Ok(None);
            }
            let rsds = read_pe_debug_directory(&image).ok().and_then(|v| {
                v.into_iter().find_map(|entry| match entry.payload {
                    DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                    _ => None,
                })
            });
            let mut digest = Sha256::new();
            for chunk in bytes.chunks(65536) {
                if checkpoint.poll() {
                    return Err(Refused::Cancelled);
                }
                digest.update(chunk);
            }
            let file = FileProof {
                path,
                sha256: digest.finalize().into(),
                rsds,
            };
            let info = ModuleInfo {
                name: host.clone(),
                base_address: image.base(),
                size: image.size_of_image(),
                path: None,
            };
            let captured = self
                .modules
                .first()
                .map(|m| m.captured.clone())
                .unwrap_or_else(|| Arc::new(remu64::memory::OwnedMemory::new()) as VmMemory);
            let Some(module) = Module::make(info, captured, Some(image), Some(file)) else {
                return Ok(None);
            };
            let index = self.modules.len();
            self.modules.push(module);
            Ok(Some(index))
        })()?;
        self.loaded.insert(key, result);
        Ok(result)
    }
    pub fn resolve(&mut self, request: &Request) -> Result<Pop, Refused> {
        let cancel = self.cancel.clone();
        let checkpoint = Checkpoint::new(cancel.as_ref());
        if checkpoint.poll() {
            return Err(Refused::Cancelled);
        }
        let (library, symbol, hops) = request
            .target
            .as_ref()
            .map(|(m, r, h)| (m.clone(), format!("@{r:x}"), *h))
            .unwrap_or_else(|| (request.library.clone(), request.symbol.clone(), 0));
        let key = (
            library_key(&library),
            symbol.clone(),
            hops,
            request.target.is_some(),
        );
        if let Some(cached) = self.cache.get(&key) {
            return cached.clone();
        }
        let result = if let Some((name, rva, hops)) = &request.target {
            self.modules
                .iter()
                .position(|m| library_key(&m.name) == library_key(name))
                .ok_or(Refused::Unknown)
                .and_then(|index| self.body(index, *rva, *hops, *hops, &checkpoint))
        } else {
            let importer = self.importer.clone();
            self.named(&library, &symbol, 0, 0, &importer, &checkpoint)
        };
        if result.as_ref().err() != Some(&Refused::Cancelled) {
            self.cache.insert(key, result.clone());
        }
        result
    }
    pub fn declared(&mut self, name: &str) -> Result<Pop, Refused> {
        let candidates: Vec<_> = self.modules[..self.captured_count]
            .iter()
            .filter(|m| m.exports.iter().any(|e| e.names().any(|n| n == name)))
            .map(|m| m.name.clone())
            .collect();
        let mut result = None;
        for library in candidates {
            let pop = self.resolve(&Request {
                caller_key: String::new(),
                library,
                symbol: name.into(),
                target: None,
            })?;
            if result
                .as_ref()
                .is_some_and(|previous: &Pop| previous.bytes != pop.bytes)
            {
                return Err(Refused::Ambiguous);
            }
            result = Some(pop);
        }
        result.ok_or(Refused::Unknown)
    }
    fn named(
        &mut self,
        library: &str,
        symbol: &str,
        hops: u8,
        stub_hops: u8,
        importer: &str,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Pop, Refused> {
        if hops > PROBE_MAX_FORWARD_HOPS {
            return Err(Refused::Unknown);
        }
        let index = self
            .load(library, importer, checkpoint)?
            .ok_or(Refused::Unknown)?;
        let target = self.modules[index]
            .exports
            .iter()
            .find(|e| {
                if let Some(ordinal) = symbol.strip_prefix('#') {
                    ordinal.parse::<u16>().ok() == Some(e.ordinal)
                } else {
                    e.names().any(|n| n == symbol)
                }
            })
            .map(|e| e.target.clone())
            .ok_or(Refused::Unknown)?;
        let forwarding_importer = self.modules[index].name.clone();
        match target {
            PeExportTarget::Address { rva } => self.body(index, rva, hops, stub_hops, checkpoint),
            PeExportTarget::ForwardByName { library, name } => self.named(
                &library,
                &name,
                hops + 1,
                stub_hops,
                &forwarding_importer,
                checkpoint,
            ),
            PeExportTarget::ForwardByOrdinal { library, ordinal } => self.named(
                &library,
                &format!("#{ordinal}"),
                hops + 1,
                stub_hops,
                &forwarding_importer,
                checkpoint,
            ),
        }
    }
    fn body(
        &mut self,
        index: usize,
        rva: u32,
        hops: u8,
        stub_hops: u8,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Pop, Refused> {
        if hops > PROBE_MAX_FORWARD_HOPS {
            return Err(Refused::Unknown);
        }
        let module = &self.modules[index];
        let start = module
            .base
            .checked_add(u64::from(rva))
            .ok_or(Refused::Unknown)?;
        if !module.code(start) {
            return Err(Refused::Unknown);
        }
        let first = module.instruction(start).ok_or(Refused::Unknown)?;
        if first.mnemonic() == Mnemonic::Jmp
            && first.op0_kind() == OpKind::Memory
            && first.memory_size().size() == 4
            && first.memory_base() == Register::None
            && first.memory_index() == Register::None
            && !matches!(first.memory_segment(), Register::FS | Register::GS)
        {
            let slot = first.memory_displacement64();
            if module.iat.contains(&slot) {
                if module.image.is_some() {
                    let import = module
                        .imports
                        .iter()
                        .find(|i| module.base.checked_add(u64::from(i.iat_rva)) == Some(slot))
                        .ok_or(Refused::Unknown)?;
                    let library = import.library.clone();
                    let name = match &import.name {
                        ImportName::Named(name) => name.clone(),
                        ImportName::Ordinal(n) => format!("#{n}"),
                    };
                    let importer = module.name.clone();
                    return self.named(
                        &library,
                        &name,
                        hops + 1,
                        stub_hops + 1,
                        &importer,
                        checkpoint,
                    );
                }
                let target = module
                    .with_memory(|m| m.read_u32(slot).ok())
                    .map(u64::from)
                    .ok_or(Refused::Unknown)?;
                let next = self
                    .modules
                    .iter()
                    .position(|m| m.base <= target && target - m.base < m.size)
                    .ok_or(Refused::Unknown)?;
                let rva = u32::try_from(target - self.modules[next].base)
                    .map_err(|_| Refused::Unknown)?;
                return self.body(next, rva, hops + 1, stub_hops + 1, checkpoint);
            }
        }
        if hops>0 && !module.exports.iter().any(|export|matches!(export.target,PeExportTarget::Address {rva:export_rva} if export_rva==rva)) {return Err(Refused::Unknown);}
        let mut visited = BTreeSet::new();
        let mut pending = vec![start];
        let mut pop = None;
        while let Some(pc) = pending.pop() {
            if visited.contains(&pc) {
                continue;
            }
            if visited.len() >= PROBE_POP_DECODE_MAX_INSTRUCTIONS || !module.code(pc) {
                return Err(Refused::Unknown);
            }
            if visited.len().is_multiple_of(64) && checkpoint.poll() {
                return Err(Refused::Cancelled);
            }
            visited.insert(pc);
            let i = module.instruction(pc).ok_or(Refused::Unknown)?;
            if i.mnemonic() == Mnemonic::Ret {
                let n = if i.op_count() == 0 {
                    0
                } else {
                    u32::from(i.immediate16())
                };
                if pop.is_some_and(|previous| previous != n) {
                    return Err(Refused::Unknown);
                }
                pop = Some(n);
                continue;
            }
            if matches!(i.mnemonic(), Mnemonic::Int3 | Mnemonic::Ud2 | Mnemonic::Hlt)
                || (i.mnemonic() == Mnemonic::Int && i.immediate8() == 0x29)
            {
                continue;
            }
            match i.flow_control() {
                FlowControl::UnconditionalBranch => pending.push(i.near_branch_target()),
                FlowControl::ConditionalBranch => {
                    pending.push(i.near_branch_target());
                    pending.push(i.next_ip());
                }
                FlowControl::IndirectBranch
                | FlowControl::Return
                | FlowControl::Exception
                | FlowControl::Interrupt => return Err(Refused::Unknown),
                _ => pending.push(i.next_ip()),
            }
        }
        Ok(Pop {
            bytes: pop.ok_or(Refused::Unknown)?,
            origin: Origin::Export(ExportProof {
                module: module.name.clone(),
                rva,
                file: module.file.clone(),
                stub_hops,
            }),
        })
    }
}
