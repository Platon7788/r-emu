//! The x86 CRT functions that set up and take down their caller's frame:
//! `__SEH_prolog4`, `__EH_prolog3` and their kin with their epilogues.
//!
//! They move the caller's `ESP` and `EBP`, which no calling convention
//! allows. A function that links or unlinks an exception record on a path
//! without a branch is run on several inputs, and what every run shows is
//! its effect. No name is used.

use remu64::Register;
use remu64::cpu::FpuState;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

use super::{CrtHelpers, GprSet};
use crate::cancel::{CancelProbe, Cancelled, Checkpoint};
use crate::parsed_image::ParsedImage;
use crate::pe_cxx_eh::{
    CxxFuncInfo, HandlerTargetKind, NoReturnBasis, PeCxxEhError, PrologForm, RecordAt, RecordBase,
    RecordGap, RecordPlace, TargetGap, ThrowSites, X86CxxFrame, cxx_func_info_of_typed,
    find_continuations, find_x64_continuations, x86_cxx_frame,
};
use crate::pe_exception::{
    PeRuntimeFunction, RUNTIME_FUNCTION_INDIRECT, UNW_FLAG_CHAININFO, chain_parent,
    read_pe_exception_directory, read_unwind_info_typed, resolve_handler_kind,
};
use crate::pe_exports::{PeExportTarget, read_pe_exports};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, read_pe_imports_typed};
use crate::pe_imports_rebuild::ExportsOf;
use crate::process_trait::ModuleInfo;
use crate::sandbox::{Ending, GPRS, Run, Sandbox, SandboxError, Spec};

/// An x86 function that sets up or takes down its caller's exception frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FrameHelper {
    /// Its first instruction.
    pub rva: u32,
    /// What a call of it does, as observed on every run.
    pub effect: FrameEffect,
}

/// What a call of a [`FrameHelper`] does to its caller. `S` is `ESP` just
/// before the `call`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameEffect {
    /// Sets the frame up, as `__SEH_prolog4` and `__EH_prolog3` do.
    Enter(FrameEntry),
    /// Takes the frame down, as `__SEH_epilog4` and `__EH_epilog3` do: `EBP`
    /// is read back from `[EBP]`, and `ESP` becomes the old `EBP` plus 4,
    /// where the return address is.
    #[non_exhaustive]
    Leave {
        /// The registers read back from the stack, in encoding order, each
        /// with its place above `S`.
        restored: Vec<(u8, i32)>,
        /// The registers changed beside those, `ESP` and `EBP`.
        clobbered: GprSet,
    },
}

/// The frame a [`FrameEffect::Enter`] leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FrameEntry {
    /// `EBP` afterwards, above `S`. The caller's `EBP` is saved at `[EBP]`.
    pub ebp: i32,
    /// `ESP` afterwards, above `S`, for a frame of no local bytes.
    pub esp: i32,
    /// Which stack argument holds the bytes of locals, which are taken off
    /// `ESP` too: 0 is the one at `[S]`.
    pub locals: Option<u8>,
    /// Which stack argument holds the scope table (`__SEH_prolog4`).
    pub scope_table: Option<u8>,
    /// The exception record's place from the new `EBP`.
    pub record: i32,
    /// The exception handler in the record.
    pub handler: FrameHandler,
    /// The registers saved, in encoding order, each with its place above the
    /// new `ESP`.
    pub saved: Vec<(u8, i32)>,
    /// The registers changed, `ESP` and `EBP` apart.
    pub clobbered: GprSet,
}

/// Where a [`FrameEntry`] takes its exception handler from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameHandler {
    /// The caller gives it in this register (`eax`).
    Register(u8),
    /// The caller gives it in this stack argument.
    Argument(u8),
    /// Always this function (`_except_handler4`).
    Function {
        /// Its first instruction.
        rva: u32,
    },
}

/// [`x86_cxx_frame`], with the record of a frame that a helper builds placed where
/// the helper, as `helpers` measured it, puts it ([`FrameEntry::record`]). A helper
/// `helpers` does not have as one that sets a frame up leaves the record
/// [`RecordGap::HelperNotMeasured`]; with no `helpers`, it stays
/// [`RecordGap::HelperNotJoined`].
pub fn x86_cxx_frame_with(
    image: &PeImage,
    function_rva: u32,
    helpers: Option<&CrtHelpers>,
) -> Result<Option<X86CxxFrame>, PeCxxEhError> {
    let Some(mut frame) = x86_cxx_frame(image, function_rva)? else {
        return Ok(None);
    };
    if let (PrologForm::Helper { rva }, Some(helpers)) = (frame.prolog.form, helpers) {
        let entry = helpers
            .frames
            .iter()
            .find_map(|helper| match &helper.effect {
                FrameEffect::Enter(entry) if helper.rva == rva => Some(entry),
                _ => None,
            });
        frame.prolog.record = match entry {
            Some(entry) => RecordAt::Known(RecordPlace::starting_at(RecordBase::Ebp, entry.record)),
            None => RecordAt::Unknown {
                reason: RecordGap::HelperNotMeasured,
            },
        };
    }
    Ok(Some(frame))
}

/// Whether `library` is where `RaiseException` lives: `kernel32`, `kernelbase`, or the
/// api-set contract that hosts it (`api-ms-win-core-errorhandling-*`).
fn raises_from(library: &str) -> bool {
    let library = library.to_ascii_lowercase();
    matches!(library.as_str(), "kernel32.dll" | "kernelbase.dll")
        || library.starts_with("api-ms-win-core-errorhandling-")
}

/// What [`x86_cxx_frame_in`] and [`x64_cxx_func_info_in`] join a function's C++
/// exception data with, read once per image.
pub struct CxxContext<'a> {
    helpers: Option<&'a CrtHelpers>,
    /// The import slots of `_CxxThrowException`, which does not return.
    throws: BTreeSet<u32>,
    /// The import slots of `kernel32!RaiseException`, through which a body of the image
    /// may throw a C++ exception (a statically linked `_CxxThrowException`).
    raises: BTreeSet<u32>,
    /// `kernel32!RaiseException`'s addresses in the process a dump was taken of
    /// ([`CxxContext::with_process`]).
    raise_addresses: BTreeSet<u64>,
    /// The bodies already judged, by RVA: why each does not return, or `None`.
    bodies: Mutex<BTreeMap<u32, Option<NoReturnBasis>>>,
    /// The image's relocation sites, read once when a body's template is judged.
    relocations: OnceLock<Option<Vec<u32>>>,
    /// The library and name of each import slot, or `None` when the imports could not
    /// be read.
    imports: Option<BTreeMap<u32, (String, ImportName)>>,
    /// The named exports by RVA, which name a handler the image defines.
    exports: BTreeMap<u32, String>,
    /// x64: each `RUNTIME_FUNCTION` by its first byte. Empty for x86.
    functions: BTreeMap<u32, PeRuntimeFunction>,
    /// x64: the bytes of each function, by its first byte: its own range and its
    /// chained parts'.
    parts: BTreeMap<u32, Vec<(u32, u32)>>,
}

impl<'a> CxxContext<'a> {
    /// The context of `image`: its imports, exports and, for x64, its
    /// `RUNTIME_FUNCTION`s, read here, and the frame helpers rdex measured in it, when
    /// given. What cannot be read is left out.
    pub fn new(image: &PeImage, helpers: Option<&'a CrtHelpers>) -> Self {
        let imports: Option<BTreeMap<u32, (String, ImportName)>> =
            read_pe_imports_typed(image).ok().map(|imports| {
                imports
                    .into_iter()
                    .map(|import| (import.iat_rva, (import.library, import.name)))
                    .collect()
            });
        let throws = imports
            .iter()
            .flatten()
            .filter(|(_, (_, name))| matches!(name, ImportName::Named(name) if name == "_CxxThrowException"))
            .map(|(slot, _)| *slot)
            .collect();
        let raises = imports
            .iter()
            .flatten()
            .filter(|(_, (library, name))| {
                matches!(name, ImportName::Named(name) if name == "RaiseException")
                    && raises_from(library)
            })
            .map(|(slot, _)| *slot)
            .collect();
        let exports = read_pe_exports(image)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|export| match (export.name, export.target) {
                (Some(name), PeExportTarget::Address { rva }) => Some((rva, name)),
                _ => None,
            })
            .collect();
        let (functions, parts) = match image.is_64_bit() {
            true => functions_of(image),
            false => Default::default(),
        };
        CxxContext {
            helpers,
            throws,
            raises,
            raise_addresses: BTreeSet::new(),
            bodies: Mutex::new(BTreeMap::new()),
            relocations: OnceLock::new(),
            imports,
            exports,
            functions,
            parts,
        }
    }

    /// The name of the function at `va`: an export at that RVA, or the import an
    /// `FF 25` thunk there jumps through.
    /// The context of an image taken from a process, whose calls into other modules may
    /// have been bound to direct calls (a dump of a protected module): a direct call to
    /// the address `kernel32!RaiseException` has in the process is a raise too.
    /// `modules` are the process's modules, and `exports_of` gives a module's exports by
    /// its base, as for the import rebuild; only the modules named `kernel32.dll` and
    /// `kernelbase.dll` are asked.
    pub fn with_process(mut self, modules: &[ModuleInfo], exports_of: &ExportsOf<'_>) -> Self {
        for module in modules {
            let name = module
                .name
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&module.name);
            if !matches!(
                name.to_ascii_lowercase().as_str(),
                "kernel32.dll" | "kernelbase.dll"
            ) {
                continue;
            }
            for export in exports_of(module.base_address).unwrap_or_default() {
                let named = export.name.as_deref() == Some("RaiseException")
                    || export.aliases.iter().any(|alias| alias == "RaiseException");
                if let (true, PeExportTarget::Address { rva }) = (named, export.target)
                    && let Some(address) = module.base_address.checked_add(u64::from(rva))
                {
                    self.raise_addresses.insert(address);
                }
            }
        }
        self.bodies = Mutex::new(BTreeMap::new());
        self
    }

    /// What a clause walk learns which calls throw from.
    fn throw_sites(&self) -> ThrowSites<'_> {
        ThrowSites {
            imports: &self.throws,
            raises: &self.raises,
            raise_addresses: &self.raise_addresses,
            bodies: &self.bodies,
            relocations: &self.relocations,
        }
    }

    fn name_at(&self, image: &PeImage, va: u64) -> Option<String> {
        let rva = u32::try_from(va.checked_sub(image.base())?).ok()?;
        if let Some(name) = self.exports.get(&rva) {
            return Some(name.clone());
        }
        let start = rva as usize;
        let thunk = image.image().get(start..start.checked_add(6)?)?;
        if thunk[0] != 0xFF || thunk[1] != 0x25 {
            return None;
        }
        let disp = i32::from_le_bytes(thunk[2..6].try_into().ok()?);
        let slot = match image.is_64_bit() {
            true => u32::try_from(i64::from(rva) + 6 + i64::from(disp)).ok()?,
            false => u32::try_from(u64::from(disp as u32).checked_sub(image.base())?).ok()?,
        };
        let (library, name) = self.imports.as_ref()?.get(&slot)?;
        Some(match name {
            ImportName::Named(name) => name.clone(),
            ImportName::Ordinal(ordinal) => format!("{library}#{ordinal}"),
        })
    }
}

/// [`functions_of`]: the `RUNTIME_FUNCTION`s by first byte, and the bytes of each
/// primary one.
type Functions = (
    BTreeMap<u32, PeRuntimeFunction>,
    BTreeMap<u32, Vec<(u32, u32)>>,
);

/// An x64 image's `RUNTIME_FUNCTION`s by first byte, and the bytes of each primary
/// one: its range and those of the parts chained to it. A table that cannot be read
/// gives none, and a part whose primary cannot be told is left out.
fn functions_of(image: &PeImage) -> Functions {
    let table = read_pe_exception_directory(image).unwrap_or_default();
    let memory = image.as_memory();
    let mut parts: BTreeMap<u32, Vec<(u32, u32)>> = BTreeMap::new();
    for (index, entry) in table.iter().enumerate() {
        let primary = match chain_parent(&table, &memory, image.base(), index) {
            Ok(Some(primary)) => table.get(primary).map(|primary| primary.begin),
            Ok(None) => Some(entry.begin),
            Err(_) => None,
        };
        if let Some(primary) = primary {
            parts
                .entry(primary)
                .or_default()
                .push((entry.begin, entry.end));
        }
    }
    let functions = table
        .into_iter()
        .map(|entry| (entry.begin, entry))
        .collect();
    (functions, parts)
}

/// The C++ exception data of the x64 function that starts at `function_rva`, with each
/// `catch` clause's code walked: its [`CatchHandler::funclet`](crate::pe_cxx_eh::CatchHandler::funclet)
/// and the continuations the walk reads.
///
/// The function is found by its `RUNTIME_FUNCTION`, its handler is told by name
/// (an export, or the import its thunk jumps through) or by code shape
/// ([`resolve_handler_kind`]), and its FuncInfo is read as
/// [`cxx_func_info_of_typed`] reads it. Each clause is then walked within its own
/// `.pdata` range and its chained parts; a call to the import `_CxxThrowException`
/// ends a path, and a path that runs past the clause's end after a call ends there
/// ([`FuncletExit::PastEnd`](crate::pe_cxx_eh::FuncletExit::PastEnd)).
///
/// * **v3** and **v4 without recorded continuations:** the clause returns the address
///   in `rax` (`lea rax, [rip+label]`), and the continuations are the addresses its
///   `ret`s hand back.
/// * **v4 with recorded continuations:** the clause returns an index into them, and
///   the continuations are the recorded ones some path reaches, in the recorded order;
///   the others are [`CatchFunclet::unreached`](crate::pe_cxx_eh::CatchFunclet::unreached).
///   A walk that stops short leaves the recorded ones as they are.
///
/// `None` when no `RUNTIME_FUNCTION` starts at `function_rva`, its unwind data is
/// indirect or chained, its handler is not a C++ one, or the image is not x64. A
/// refused `UNWIND_INFO` or FuncInfo is an error.
pub fn x64_cxx_func_info_in(
    image: &PeImage,
    function_rva: u32,
    context: &CxxContext<'_>,
) -> Result<Option<CxxFuncInfo>, PeCxxEhError> {
    let Some(entry) = context.functions.get(&function_rva) else {
        return Ok(None);
    };
    if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
        return Ok(None);
    }
    let memory = image.as_memory();
    let base = image.base();
    let info = read_unwind_info_typed(&memory, base, entry.unwind_info).map_err(|error| {
        PeCxxEhError::UnwindInfo {
            function_rva,
            error,
        }
    })?;
    if info.flags & UNW_FLAG_CHAININFO != 0 {
        return Ok(None);
    }
    let names = |va: u64| context.name_at(image, va);
    let kind = |va: u64| {
        let rva = u32::try_from(va.checked_sub(base)?).ok()?;
        resolve_handler_kind(&memory, base, rva, &names)
    };
    let Some(mut func_info) = cxx_func_info_of_typed(&memory, base, &info, function_rva, &kind)?
    else {
        return Ok(None);
    };
    let try_blocks = match &mut func_info {
        CxxFuncInfo::V3(info) => &mut info.try_blocks,
        CxxFuncInfo::V4(info) => &mut info.try_blocks,
    };
    let bound = |rva: u32| context.parts.get(&rva).cloned();
    find_x64_continuations(image, try_blocks, &context.throw_sites(), &bound);
    Ok(Some(func_info))
}

/// [`x86_cxx_frame_with`] with the context's helpers, and the handler's target named
/// when it jumps through an import slot that a descriptor of the image owns.
pub fn x86_cxx_frame_in(
    image: &PeImage,
    function_rva: u32,
    context: &CxxContext<'_>,
) -> Result<Option<X86CxxFrame>, PeCxxEhError> {
    let Some(mut frame) = x86_cxx_frame_with(image, function_rva, context.helpers)? else {
        return Ok(None);
    };
    let throws = context.throw_sites();
    if !throws.is_empty() {
        find_continuations(image, &mut frame.try_blocks, &throws);
    }
    let target = &mut frame.handler_target;
    if let HandlerTargetKind::Unknown {
        reason: TargetGap::ImportsNotJoined,
        iat_rva: Some(slot),
    } = target.via
    {
        target.via = match &context.imports {
            None => HandlerTargetKind::Unknown {
                reason: TargetGap::ImportsUnreadable,
                iat_rva: Some(slot),
            },
            Some(imports) => match imports.get(&slot) {
                Some((library, name)) => HandlerTargetKind::Import {
                    iat_rva: slot,
                    library: library.clone(),
                    name: name.clone(),
                },
                None => HandlerTargetKind::Unknown {
                    reason: TargetGap::SlotNotOwned,
                    iat_rva: Some(slot),
                },
            },
        };
    }
    Ok(Some(frame))
}

/// How many instructions [`links_a_record`] reads.
const LOOK: usize = 40;
/// How many bytes it reads at once, how often, and how many an instruction can have.
const WINDOW: usize = 64;
const WINDOWS: usize = 5;
const LONGEST: usize = 15;

/// Whether the function at `rva` writes the thread's exception list
/// (`fs:[0]`) on a path without a conditional branch that returns after at
/// most one call.
pub(super) fn links_a_record(image: &PeImage, rva: u32) -> bool {
    use iced_x86::{Mnemonic as M, OpKind, Register as R};
    let memory = crate::work_meter::image(image);
    let mut at = u64::from(rva);
    let (mut links, mut calls) = (false, 0);
    let (mut start, mut window, mut windows) = (at, None, 0);
    for _ in 0..LOOK {
        let held = |window: &[u8]| {
            let from = usize::try_from(at.checked_sub(start)?).ok()?;
            let code = window.get(from..)?;
            (code.len() >= LONGEST).then_some(from)
        };
        let from = match window.as_deref().and_then(held) {
            Some(from) => from,
            None if windows == WINDOWS => return false,
            None => {
                windows += 1;
                let read = |size| {
                    let at = usize::try_from(at).ok()?;
                    memory.get(at..at.checked_add(size)?)
                };
                window = read(WINDOW).or_else(|| read(LONGEST));
                start = at;
                0
            }
        };
        let Some(code) = window.as_deref() else {
            return false;
        };
        let code = &code[from..];
        let mut decoder = iced_x86::Decoder::with_ip(32, code, at, iced_x86::DecoderOptions::NONE);
        let instruction = crate::work_meter::decode(&mut decoder);
        at = instruction.next_ip();
        match instruction.mnemonic() {
            M::Ret => return links,
            M::Jmp if instruction.is_jmp_short_or_near() => at = instruction.near_branch_target(),
            M::Call if calls == 0 => calls = 1,
            M::INVALID | M::Jmp | M::Call | M::Int3 => return false,
            _ if instruction.is_jcc_short_or_near() => return false,
            M::Mov if instruction.op0_kind() == OpKind::Memory => {
                links |= instruction.memory_segment() == R::FS
                    && instruction.memory_base() == R::None
                    && instruction.memory_index() == R::None
                    && instruction.memory_displacement64() == 0;
            }
            _ => {}
        }
    }
    false
}

/// The registers a frame may save: `ebx`, `esi`, `edi`.
const SAVED: [usize; 3] = [3, 6, 7];
/// Words laid as the caller's frame for an epilogue, and which is `[EBP]`.
const FRAME: usize = 48;
const EBP_AT: usize = 36;
/// Where a frame may keep the stack cookie, in words below `[EBP]`.
const COOKIE_AT: std::ops::RangeInclusive<usize> = 4..=9;
/// What laying one run costs of the image's step budget.
const LAYING: u64 = 64;

/// What a register holds before a run.
fn marker(n: usize) -> u32 {
    0x5a00_1100 + n as u32 * 0x0101
}

struct Runner<'s, 'a, 'c> {
    sandbox: &'s Sandbox<'a>,
    entry: u64,
    checkpoint: &'s Checkpoint<'c>,
    spent: u64,
}

/// A run could not be laid, or the caller cancelled.
enum Stop {
    Cancelled,
    NotRun,
}

impl From<SandboxError> for Stop {
    fn from(_: SandboxError) -> Self {
        Stop::NotRun
    }
}

impl Runner<'_, '_, '_> {
    /// `ESP` before the call when `args` arguments are on the stack.
    fn start(&self, args: usize) -> u32 {
        (self.sandbox.start_top() as u32).wrapping_sub(4 * args as u32)
    }

    fn run(&mut self, args: &[u32], ebp: u32) -> Result<Run, Stop> {
        let args: Vec<u64> = args.iter().map(|&a| a.into()).collect();
        let registers: Vec<(Register, u64)> = (0..8)
            .filter(|&n| n != 4)
            .map(|n| (GPRS[n], if n == 5 { ebp } else { marker(n) }.into()))
            .collect();
        // Stated for what it also keeps: the stack and the words read.
        let x87 = FpuState::default();
        let run = self.sandbox.run(
            &Spec {
                entry: self.entry,
                args: &args,
                callee_pops: false,
                table: &[],
                overrides: &[],
                returns: &[],
                stack_limit: None,
                registers: &registers,
                sp_bias: 0,
                x87: Some(&x87),
            },
            self.checkpoint,
        )?;
        self.spent = self.spent.saturating_add(run.steps + LAYING);
        match run.ending {
            Ending::Cancelled => Err(Stop::Cancelled),
            _ => Ok(run),
        }
    }

    /// The frame one run on `args` left; `None` when it left none.
    fn entered(&mut self, args: [u32; 4]) -> Result<Option<FrameEntry>, Stop> {
        let run = self.run(&args, marker(5))?;
        if run.ending != Ending::Returned {
            return Ok(None);
        }
        let start = self.start(args.len());
        let after = |n: usize| run.registers[n] as u32;
        let (esp, ebp) = (after(4), after(5));
        let word = |at: u32| {
            let at = at.checked_sub(esp)?;
            run.stack_words.get(at as usize / 4).copied()
        };
        let record = run.exception_list;
        if word(ebp) != Some(marker(5)) || !(esp..ebp).contains(&record) {
            return Ok(None);
        }
        let Some(handler) = word(record + 4) else {
            return Ok(None);
        };
        let argument = |value: u32| args.iter().position(|&a| a == value).map(|i| i as u8);
        let base = self.sandbox.image().base() as u32;
        let handler = if let Some(n) = (0..8).find(|&n| marker(n) == handler) {
            FrameHandler::Register(n as u8)
        } else if let Some(i) = argument(handler) {
            FrameHandler::Argument(i)
        } else {
            let rva = handler.wrapping_sub(base);
            if !self.sandbox.image().is_code_rva(rva) {
                return Ok(None);
            }
            FrameHandler::Function { rva }
        };
        let scope_table = word(record + 8).and_then(|stored| {
            let cookies = run.image_words_read.iter().map(|&(_, cookie)| cookie);
            std::iter::once(0)
                .chain(cookies)
                .find_map(|cookie| argument(stored ^ cookie))
        });
        let place = |n: usize| {
            let at = (esp..ebp)
                .step_by(4)
                .find(|&at| word(at) == Some(marker(n)))?;
            Some((n as u8, (at - esp) as i32))
        };
        Ok(Some(FrameEntry {
            ebp: ebp.wrapping_sub(start) as i32,
            esp: esp.wrapping_sub(start) as i32,
            locals: None,
            scope_table,
            record: record.wrapping_sub(ebp) as i32,
            handler,
            saved: SAVED.into_iter().filter_map(place).collect(),
            clobbered: changed(&run, &[4, 5]),
        }))
    }

    /// The effect of an entry, the same on every run but for the locals.
    fn enter(&mut self) -> Result<Option<FrameEntry>, Stop> {
        const ARGS: [u32; 4] = [0x120, 0x140, 0x160, 0x180];
        const MORE: u32 = 0x40;
        let Some(mut entry) = self.entered(ARGS)? else {
            return Ok(None);
        };
        for i in 0..ARGS.len() {
            let mut args = ARGS;
            args[i] += MORE;
            let Some(mut other) = self.entered(args)? else {
                return Ok(None);
            };
            if other.esp == entry.esp - MORE as i32 && entry.locals.is_none() {
                entry.locals = Some(i as u8);
                other.esp = entry.esp;
            }
            other.locals = entry.locals;
            if other != entry {
                return Ok(None);
            }
        }
        if let Some(i) = entry.locals {
            entry.esp += ARGS[i as usize] as i32;
        }
        Ok(Some(entry))
    }

    fn leave(&mut self) -> Result<Option<FrameEffect>, Stop> {
        let mut frame: Vec<u32> = (0..FRAME).map(|i| 0x6b00_0000 + i as u32 * 0x107).collect();
        let start = self.start(FRAME);
        let ebp = start + 4 * EBP_AT as u32;
        let mut run = self.run(&frame, ebp)?;
        if run.ending != Ending::Returned {
            // It checks the stack cookie, which is one of the words it read.
            for (_, cookie) in std::mem::take(&mut run.image_words_read) {
                for below in COOKIE_AT {
                    frame[EBP_AT - below] = cookie ^ ebp;
                }
                run = self.run(&frame, ebp)?;
                if run.ending == Ending::Returned {
                    break;
                }
            }
        }
        let after = |n: usize| run.registers[n] as u32;
        if run.ending != Ending::Returned
            || after(4) != ebp + 4
            || after(5) != frame[EBP_AT]
            || !frame[..EBP_AT].contains(&run.exception_list)
        {
            return Ok(None);
        }
        let restored: Vec<(u8, i32)> = SAVED
            .into_iter()
            .filter_map(|n| {
                let at = frame.iter().position(|&word| word == after(n))?;
                Some((n as u8, 4 * at as i32))
            })
            .collect();
        let mut known = vec![4, 5];
        known.extend(restored.iter().map(|&(n, _)| usize::from(n)));
        Ok(Some(FrameEffect::Leave {
            clobbered: changed(&run, &known),
            restored,
        }))
    }
}

/// The registers `run` changed, those in `known` apart.
fn changed(run: &Run, known: &[usize]) -> GprSet {
    let changed = (0..8).filter(|n| !known.contains(n) && run.registers[*n] as u32 != marker(*n));
    GprSet(changed.fold(0, |set, n| set | 1 << n))
}

/// Run the body at `rva`; its effect when it is a frame helper, and the
/// instructions spent.
pub(super) fn observe(
    parsed: &ParsedImage<'_>,
    rva: u32,
    cancel: Option<&CancelProbe>,
) -> Result<(Option<FrameEffect>, u64), Cancelled> {
    let checkpoint = Checkpoint::new(cancel);
    let imports = parsed.imports_with_notes().map(|(i, _)| i).ok();
    let image = parsed.image();
    let Ok(sandbox) = Sandbox::new(image, imports) else {
        return Ok((None, 0));
    };
    let mut runner = Runner {
        sandbox: &sandbox,
        entry: image.base().saturating_add(u64::from(rva)),
        checkpoint: &checkpoint,
        spent: 0,
    };
    let effect = match runner.enter() {
        Ok(Some(entry)) => Ok(Some(FrameEffect::Enter(entry))),
        Ok(None) => runner.leave(),
        Err(stop) => Err(stop),
    };
    match effect {
        Ok(effect) => Ok((effect, runner.spent)),
        Err(Stop::Cancelled) => Err(Cancelled),
        Err(Stop::NotRun) => Ok((None, runner.spent)),
    }
}

#[cfg(test)]
mod raise_tests {
    use super::raises_from;

    /// Only the libraries `RaiseException` lives in give a slot a body may throw
    /// through; a same-named import from anywhere else is not one.
    #[test]
    fn raise_exception_counts_only_from_where_it_lives() {
        for library in [
            "KERNEL32.dll",
            "kernel32.dll",
            "KernelBase.dll",
            "api-ms-win-core-errorhandling-l1-1-0.dll",
            "API-MS-WIN-CORE-ERRORHANDLING-L1-1-3.DLL",
        ] {
            assert!(raises_from(library), "{library}");
        }
        for library in [
            "ntdll.dll",
            "evil.dll",
            "kernel32.dll.bak",
            "api-ms-win-core-heap-l1-1-0.dll",
        ] {
            assert!(!raises_from(library), "{library}");
        }
    }
}
