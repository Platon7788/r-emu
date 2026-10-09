//! The emulation certificate (task K3d, design D2's T2): a local function
//! is certified by **running** it in remu64 on inputs rdex lays out, and
//! watching what it does, not by recognising its bytes.
//!
//! # The sandbox
//!
//! One fresh [`OwnedMemory`] per run, holding:
//!
//! * the image, paged in on first touch, read-only: an executable section's
//!   pages are `READ | EXEC`, every other page `READ`. A write to the image
//!   ends the run uncertified;
//! * every import address table slot rewritten to a **stub address** of its
//!   own, which is mapped to nothing: reaching one ends the run, naming the
//!   import and its arguments. No import, and no host function, ever runs;
//! * a page of **sentinels**, each `mov eax, imm32; ret` (the immediate is
//!   the value the sentinel returns), and **tripwires**, whose call ends the
//!   run uncertified;
//! * a synthetic table page, a stack, and (for a TLS callback) a thread
//!   environment block whose TLS array points at a writable copy of the
//!   image's TLS template. These and the stack are the only writable memory;
//! * a return address mapped to nothing: fetching it is the return.
//!
//! An interrupt or a system call, a fetch or a read outside the image and
//! the sandbox's pages, or a write anywhere but the stack, the thread block
//! and the TLS copy ends the run uncertified. The run is bounded by
//! [`MAX_CERTIFICATE_STEPS`] instructions and [`MAX_CERTIFICATE_PAGES`]
//! mapped pages; reaching either ends it uncertified, and the caller reports
//! the count reached. The cancel probe is asked every 64 instructions.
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

use std::collections::HashMap;

use object::pe;
use remu64::memory::MemoryTrait;
use remu64::{
    AccessKind, Engine, EngineMode, FaultOutcome, HookAction, HookManager, OwnedMemory, Permission,
    Register,
};

use crate::cancel::{Cancelled, Checkpoint, Stride};
use crate::limits::{MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_STEPS};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport};

const PAGE: u64 = 0x1000;
/// The return address: never mapped, so fetching it is the return.
const RET: u64 = 0;
/// The sentinel and tripwire stubs, 16 bytes each.
const SENTINELS_AT: u64 = 0x1000;
/// The synthetic table.
const TABLE_AT: u64 = 0x2000;
/// The thread environment block.
const TEB_AT: u64 = 0x3000;
/// The TLS array the block names.
const TLS_ARRAY_AT: u64 = 0x4000;
/// The stack, `[STACK_AT, STACK_TOP)`.
const STACK_AT: u64 = 0x1_0000;
const STACK_TOP: u64 = 0x2_0000;
/// The copy of the TLS template, up to `IMPORTS_AT`.
const TLS_BLOCK_AT: u64 = 0x2_0000;
/// The import stubs: one byte each, never mapped.
const IMPORTS_AT: u64 = 0x10_0000;
/// How many sentinels a run may lay; the tripwires follow them.
pub(super) const SENTINELS: usize = 192;
const STUB: u64 = 16;
/// The offset of a sentinel's `ret`, after its five-byte `mov eax, imm32`.
const SENTINEL_RET: u64 = 5;
/// The span of the sandbox below its import stubs.
const SPAN: u64 = IMPORTS_AT;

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
}

impl Role {
    /// The name the certificate's proof step and messages give the role.
    pub(super) fn name(self) -> &'static str {
        match self {
            Role::Initterm => "_initterm",
            Role::InittermE => "_initterm_e",
            Role::DynTlsInit => "__dyn_tls_init",
            Role::Atexit => "atexit",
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
}

/// One word laid in a table or over the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Null,
    Sentinel(usize),
    Tripwire(usize),
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ending {
    Returned,
    Import(usize),
    Steps,
    Pages,
    Tripwire(usize),
    Fault(String),
    Cancelled,
}

/// What one run saw.
#[derive(Debug)]
struct Run {
    /// The sentinels called, in order.
    calls: Vec<usize>,
    ending: Ending,
    steps: u64,
    pages: usize,
    /// `RAX` at the return.
    rax: u64,
    /// Whether the stack pointer at the return is where the convention puts
    /// it.
    balanced: bool,
    /// The first two arguments when an import stub was reached.
    import_args: [u64; 2],
}

/// One run's inputs.
struct Spec<'s> {
    entry: u64,
    args: &'s [u64],
    /// x86: the callee pops its arguments (`__stdcall`).
    callee_pops: bool,
    /// The synthetic table's words, laid from [`TABLE_AT`].
    table: &'s [Word],
    /// Words of the image replaced, by VA.
    overrides: &'s [(u64, Word)],
    /// What each sentinel returns (absent: 0).
    returns: &'s [(usize, u32)],
}

/// The image, ready to be paged into one run after another.
pub(super) struct Sandbox<'a> {
    image: &'a PeImage,
    width: u64,
    /// Where the sandbox's own pages start.
    region: u64,
    /// Each named import, by stub index.
    imports: Vec<String>,
    /// The IAT words rewritten, by page: `(va, stub address)`.
    patches: HashMap<u64, Vec<(u64, u64)>>,
    /// The TLS template (raw data and zero fill), when the image has one.
    tls_template: Option<Vec<u8>>,
}

impl<'a> Sandbox<'a> {
    /// The sandbox for `image`, or why there can be none (no room in a
    /// 32-bit address space).
    pub(super) fn new(image: &'a PeImage, imports: Option<&[PeImport]>) -> Result<Self, String> {
        let base = image.base();
        let size = image.size_of_image();
        let is_64 = image.is_64_bit();
        let imports = imports.unwrap_or(&[]);
        let span = SPAN + imports.len() as u64 + PAGE;
        let limit: u64 = if is_64 { 1 << 47 } else { 1 << 32 };
        let above = (base + size + 0xFFFF) & !0xFFFF;
        let above = above + 0x1_0000;
        let region = if above.checked_add(span).is_some_and(|end| end <= limit) {
            above
        } else if base >= span + 0x2_0000 {
            (base - span - 0x1_0000) & !0xFFFF
        } else {
            return Err(format!(
                "the image at {base:#x} ({size:#x} bytes) leaves no room for the sandbox's {span:#x} bytes in the address space"
            ));
        };
        let width = if is_64 { 8 } else { 4 };
        let mut names = Vec::new();
        let mut patches: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for (i, import) in imports.iter().enumerate() {
            let name = match &import.name {
                ImportName::Named(name) => name.clone(),
                ImportName::Ordinal(ordinal) => format!("#{ordinal}"),
            };
            names.push(format!("{}!{name}", import.library));
            let va = base + u64::from(import.iat_rva);
            patches
                .entry(va & !(PAGE - 1))
                .or_default()
                .push((va, region + IMPORTS_AT + i as u64));
        }
        let tls_template = match image.tls_directory() {
            Ok(Some(tls)) => tls.template_size().and_then(|total| {
                let start = tls.raw_data_start.checked_sub(base)?;
                let raw = tls.raw_data_end.checked_sub(tls.raw_data_start)?;
                if total > IMPORTS_AT - TLS_BLOCK_AT {
                    return None;
                }
                let mut bytes = image
                    .image()
                    .get(start as usize..(start + raw) as usize)
                    .map(|b| b.into_owned())?;
                bytes.resize(total as usize, 0);
                Some(bytes)
            }),
            _ => None,
        };
        Ok(Sandbox {
            image,
            width,
            region,
            imports: names,
            patches,
            tls_template,
        })
    }

    fn is_64(&self) -> bool {
        self.width == 8
    }

    fn sentinel(&self, index: usize) -> u64 {
        self.region + SENTINELS_AT + STUB * index as u64
    }

    fn tripwire(&self, index: usize) -> u64 {
        self.sentinel(SENTINELS + index)
    }

    fn word(&self, word: Word) -> u64 {
        match word {
            Word::Null => 0,
            Word::Sentinel(i) => self.sentinel(i),
            Word::Tripwire(i) => self.tripwire(i),
        }
    }

    fn word_bytes(&self, value: u64) -> Vec<u8> {
        if self.is_64() {
            value.to_le_bytes().to_vec()
        } else {
            (value as u32).to_le_bytes().to_vec()
        }
    }

    /// Run `spec` once.
    fn run(&self, spec: &Spec<'_>, checkpoint: &Checkpoint<'_>) -> Result<Run, String> {
        let mode = if self.is_64() {
            EngineMode::Mode64
        } else {
            EngineMode::Mode32
        };
        let mut engine = Engine::new(mode);
        let r = self.region;
        let fail = |what: &str, e: remu64::EmulatorError| {
            format!("the sandbox's {what} could not be laid: {e}")
        };
        let mut pages = 0usize;
        let mut map =
            |engine: &mut Engine<OwnedMemory>, at: u64, len: u64, perms: Permission, what: &str| {
                pages += len.div_ceil(PAGE) as usize;
                engine
                    .memory
                    .map(at, len as usize, perms)
                    .map_err(|e| fail(what, e))
            };
        // The sentinels and tripwires.
        map(
            &mut engine,
            r + SENTINELS_AT,
            PAGE,
            Permission::READ | Permission::EXEC,
            "sentinels",
        )?;
        let mut stubs = vec![0xCCu8; PAGE as usize];
        for i in 0..SENTINELS {
            let value = spec
                .returns
                .iter()
                .find(|(s, _)| *s == i)
                .map_or(0, |(_, v)| *v);
            let at = i * STUB as usize;
            stubs[at] = 0xB8;
            stubs[at + 1..at + 5].copy_from_slice(&value.to_le_bytes());
            stubs[at + 5] = 0xC3;
        }
        engine
            .memory
            .write_code(r + SENTINELS_AT, &stubs)
            .map_err(|e| fail("sentinels", e))?;
        // The table.
        map(&mut engine, r + TABLE_AT, PAGE, Permission::READ, "table")?;
        let mut table = Vec::new();
        for word in spec.table {
            table.extend(self.word_bytes(self.word(*word)));
        }
        if table.len() as u64 > PAGE {
            return Err("the synthetic table is larger than its page".to_string());
        }
        engine
            .memory
            .write_code(r + TABLE_AT, &table)
            .map_err(|e| fail("table", e))?;
        // The thread block, its TLS array, the TLS copy.
        map(
            &mut engine,
            r + TEB_AT,
            PAGE,
            Permission::READ | Permission::WRITE,
            "thread block",
        )?;
        map(
            &mut engine,
            r + TLS_ARRAY_AT,
            PAGE,
            Permission::READ,
            "TLS array",
        )?;
        let tls_array_offset = if self.is_64() { 0x58 } else { 0x2C };
        engine
            .memory
            .write_code(
                r + TEB_AT + tls_array_offset,
                &self.word_bytes(r + TLS_ARRAY_AT),
            )
            .map_err(|e| fail("thread block", e))?;
        if let Some(template) = &self.tls_template {
            let len = (template.len() as u64).max(1).div_ceil(PAGE) * PAGE;
            map(
                &mut engine,
                r + TLS_BLOCK_AT,
                len,
                Permission::READ | Permission::WRITE,
                "TLS block",
            )?;
            engine
                .memory
                .write_code(r + TLS_BLOCK_AT, template)
                .map_err(|e| fail("TLS block", e))?;
            // Whatever index the loader would assign, it finds the copy.
            let slot = self.word_bytes(r + TLS_BLOCK_AT);
            let array: Vec<u8> = slot.iter().copied().cycle().take(PAGE as usize).collect();
            engine
                .memory
                .write_code(r + TLS_ARRAY_AT, &array)
                .map_err(|e| fail("TLS array", e))?;
        }
        if self.is_64() {
            engine.set_gs_base(r + TEB_AT);
        } else {
            engine.set_fs_base(r + TEB_AT);
        }
        // The stack, the arguments and the return address.
        map(
            &mut engine,
            r + STACK_AT,
            STACK_TOP - STACK_AT,
            Permission::READ | Permission::WRITE,
            "stack",
        )?;
        let top = r + STACK_TOP - 0x200;
        let expected_sp;
        if self.is_64() {
            let registers = [Register::RCX, Register::RDX, Register::R8, Register::R9];
            for (register, value) in registers.iter().zip(spec.args) {
                engine.reg_write(*register, *value);
            }
            let sp = top - 8;
            engine
                .memory
                .write_code(sp, &(r + RET).to_le_bytes())
                .map_err(|e| fail("stack", e))?;
            engine.reg_write(Register::RSP, sp);
            expected_sp = top;
        } else {
            let mut sp = top;
            for value in spec.args.iter().rev() {
                sp -= 4;
                engine
                    .memory
                    .write_code(sp, &(*value as u32).to_le_bytes())
                    .map_err(|e| fail("stack", e))?;
            }
            expected_sp = if spec.callee_pops { top } else { sp };
            sp -= 4;
            engine
                .memory
                .write_code(sp, &((r + RET) as u32).to_le_bytes())
                .map_err(|e| fail("stack", e))?;
            engine.reg_write(Register::RSP, sp);
        }
        let mut overrides: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for (va, word) in spec.overrides {
            overrides
                .entry(va & !(PAGE - 1))
                .or_default()
                .push((*va, self.word(*word)));
        }
        let mut hooks = Hooks {
            sandbox: self,
            overrides,
            stride: checkpoint.stride(64),
            steps: 0,
            pages,
            calls: Vec::new(),
            ending: None,
            import_args: [0; 2],
        };
        let result = engine.emu_start_with_hooks(
            spec.entry,
            0,
            0,
            (MAX_CERTIFICATE_STEPS + 1) as usize,
            &mut hooks,
        );
        let ending = match (hooks.ending.take(), result) {
            (Some(ending), _) => ending,
            (None, Ok(())) => Ending::Steps,
            (None, Err(error)) => Ending::Fault(format!("the run stopped: {error}")),
        };
        let sp = engine.reg_read(Register::RSP);
        Ok(Run {
            calls: hooks.calls,
            ending,
            steps: hooks.steps,
            pages: hooks.pages,
            rax: engine.reg_read(Register::RAX),
            balanced: sp == expected_sp,
            import_args: hooks.import_args,
        })
    }
}

/// The hooks one run installs.
struct Hooks<'s, 'a, 'c, 'p> {
    sandbox: &'s Sandbox<'a>,
    overrides: HashMap<u64, Vec<(u64, u64)>>,
    stride: Stride<'c, 'p>,
    steps: u64,
    pages: usize,
    calls: Vec<usize>,
    ending: Option<Ending>,
    import_args: [u64; 2],
}

impl Hooks<'_, '_, '_, '_> {
    fn end(&mut self, engine: &mut Engine<OwnedMemory>, ending: Ending) {
        if self.ending.is_none() {
            self.ending = Some(ending);
        }
        engine.emu_stop();
    }

    /// Map the image page holding `va`, its IAT slots rewritten and the
    /// run's overrides laid; `false` past the page budget.
    fn page_in(&mut self, engine: &mut Engine<OwnedMemory>, va: u64) -> Result<bool, String> {
        let image = self.sandbox.image;
        let page = va & !(PAGE - 1);
        if engine.memory.is_mapped(page) {
            return Ok(true);
        }
        if self.pages >= MAX_CERTIFICATE_PAGES {
            return Ok(false);
        }
        let rva = page - image.base();
        let end = (rva + PAGE).min(image.size_of_image());
        let executable = image.sections().iter().any(|s| {
            s.characteristics & (pe::IMAGE_SCN_MEM_EXECUTE.0 | pe::IMAGE_SCN_CNT_CODE.0) != 0
                && u64::from(s.rva) < end
                && rva < u64::from(s.end_rva())
        });
        let perms = if executable {
            Permission::READ | Permission::EXEC
        } else {
            Permission::READ
        };
        let mut bytes = image
            .image()
            .get(rva as usize..end as usize)
            .map(|b| b.into_owned())
            .unwrap_or_default();
        bytes.resize(PAGE as usize, 0);
        let width = self.sandbox.width as usize;
        let words = self
            .sandbox
            .patches
            .get(&page)
            .into_iter()
            .flatten()
            .chain(self.overrides.get(&page).into_iter().flatten());
        for (at, value) in words {
            let offset = (at - page) as usize;
            if offset + width <= bytes.len() {
                bytes[offset..offset + width]
                    .copy_from_slice(&self.sandbox.word_bytes(*value)[..width]);
            }
        }
        engine
            .memory
            .map(page, PAGE as usize, perms)
            .and_then(|()| engine.memory.write_code(page, &bytes))
            .map_err(|e| format!("the image page {page:#x} could not be mapped: {e}"))?;
        self.pages += 1;
        Ok(true)
    }

    fn in_image(&self, va: u64) -> bool {
        let image = self.sandbox.image;
        va.checked_sub(image.base())
            .is_some_and(|rva| rva < image.size_of_image())
    }
}

impl HookManager<OwnedMemory> for Hooks<'_, '_, '_, '_> {
    fn on_code(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        _size: usize,
    ) -> remu64::Result<HookAction> {
        self.steps += 1;
        if self.stride.tick() {
            self.end(engine, Ending::Cancelled);
            return Ok(HookAction::Stop);
        }
        if self.steps > MAX_CERTIFICATE_STEPS {
            self.end(engine, Ending::Steps);
            return Ok(HookAction::Stop);
        }
        let stubs = self.sandbox.region + SENTINELS_AT;
        if (stubs..stubs + PAGE).contains(&address) {
            let offset = address - stubs;
            let index = (offset / STUB) as usize;
            if offset % STUB == SENTINEL_RET && index < SENTINELS {
                // The sentinel's own `ret`.
                return Ok(HookAction::Continue);
            }
            if !offset.is_multiple_of(STUB) {
                self.end(
                    engine,
                    Ending::Fault(format!(
                        "execution entered a sentinel at {address:#x}, not at its first byte"
                    )),
                );
                return Ok(HookAction::Stop);
            }
            if index >= SENTINELS {
                self.end(engine, Ending::Tripwire(index - SENTINELS));
                return Ok(HookAction::Stop);
            }
            // A sentinel is entered by a call from the image's code.
            let sp = engine.reg_read(Register::RSP);
            let mut word = [0u8; 8];
            let width = self.sandbox.width as usize;
            let back = engine
                .memory
                .read(sp, &mut word[..width])
                .ok()
                .map(|()| u64::from_le_bytes(word));
            let image = self.sandbox.image;
            let from_code = back.is_some_and(|va| {
                va.checked_sub(image.base())
                    .and_then(|rva| u32::try_from(rva).ok())
                    .is_some_and(|rva| image.is_code_rva(rva))
            });
            if !from_code {
                self.end(
                    engine,
                    Ending::Fault(format!(
                        "the sentinel {index} was entered without a call from the image's code (the word at the stack's top is {:#x})",
                        back.unwrap_or(0)
                    )),
                );
                return Ok(HookAction::Stop);
            }
            self.calls.push(index);
        }
        Ok(HookAction::Continue)
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        let r = self.sandbox.region;
        if kind == AccessKind::Fetch && address == r + RET {
            self.end(engine, Ending::Returned);
            return Ok(FaultOutcome::Stop);
        }
        let imports = r + IMPORTS_AT;
        if kind == AccessKind::Fetch
            && address >= imports
            && address < imports + self.sandbox.imports.len() as u64
        {
            let sp = engine.reg_read(Register::RSP);
            self.import_args = if self.sandbox.is_64() {
                [
                    engine.reg_read(Register::RCX),
                    engine.reg_read(Register::RDX),
                ]
            } else {
                let mut words = [0u8; 8];
                let _ = engine.memory.read(sp + 4, &mut words);
                [
                    u64::from(u32::from_le_bytes(words[0..4].try_into().unwrap_or([0; 4]))),
                    u64::from(u32::from_le_bytes(words[4..8].try_into().unwrap_or([0; 4]))),
                ]
            };
            self.end(engine, Ending::Import((address - imports) as usize));
            return Ok(FaultOutcome::Stop);
        }
        let last = address.saturating_add(size.max(1) as u64 - 1);
        if kind != AccessKind::Write && self.in_image(address) {
            for va in [address, last] {
                if !self.in_image(va) {
                    continue;
                }
                match self.page_in(engine, va) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.end(engine, Ending::Pages);
                        return Ok(FaultOutcome::Stop);
                    }
                    Err(why) => {
                        self.end(engine, Ending::Fault(why));
                        return Ok(FaultOutcome::Stop);
                    }
                }
            }
            return Ok(FaultOutcome::Handled);
        }
        let what = match kind {
            AccessKind::Read => "a read",
            AccessKind::Write => "a write",
            AccessKind::Fetch => "a fetch",
        };
        self.end(
            engine,
            Ending::Fault(format!(
                "{what} of {size} byte(s) at {address:#x}, outside the image and the sandbox"
            )),
        );
        Ok(FaultOutcome::Stop)
    }

    fn on_prot_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        let what = match kind {
            AccessKind::Write => "a write",
            AccessKind::Fetch => "execution",
            AccessKind::Read => "a read",
        };
        self.end(
            engine,
            Ending::Fault(format!(
                "{what} of {size} byte(s) at {address:#x}, which the sandbox does not allow (only its stack, thread block and TLS copy are writable, only the image's code and the sentinels executable)"
            )),
        );
        Ok(FaultOutcome::Stop)
    }

    fn on_interrupt(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        intno: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        self.end(
            engine,
            Ending::Fault(format!(
                "an interrupt or system call ({intno:#x}): the sandbox makes no host call"
            )),
        );
        Ok(())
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
            sandbox.imports.get(*i).map_or("?", String::as_str)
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
        Ending::Fault(why) => Verdict::Refused(why.clone()),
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
    let w = sandbox.width;
    let table = sandbox.region + TABLE_AT;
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
        args: &[table + w, table + 6 * w],
        callee_pops: false,
        table: &first,
        overrides: &[],
        returns: &[],
    };
    let one = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(why) => return Ok(Verdict::Refused(why)),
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
        args: &[table + w, table + 4 * w],
        callee_pops: false,
        table: &second,
        overrides: &[],
        returns: &[(4, NONZERO)],
    };
    let two = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(why) => return Ok(Verdict::Refused(why)),
    };
    if two.ending == Ending::Cancelled {
        return Err(Cancelled);
    }
    if let Some(verdict) = ended_wrong(sandbox, &two, false) {
        return Ok(verdict);
    }
    let steps = one.steps + two.steps;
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
    let w = sandbox.width;
    let slots = (z.saturating_sub(a) / w).saturating_sub(1) as usize;
    if slots == 0 {
        return Ok(Verdict::Refused(
            "the table holds no slot between its brackets, so no walk can be observed".to_string(),
        ));
    }
    if slots > SENTINELS {
        return Ok(Verdict::Refused(format!(
            "the table holds {slots} slots, more than the sandbox's {SENTINELS} sentinels"
        )));
    }
    let mut overrides: Vec<(u64, Word)> = (0..slots)
        .map(|i| (a + w * (i as u64 + 1), Word::Sentinel(i)))
        .collect();
    overrides.push((z, Word::Tripwire(0)));
    let base = sandbox.image.base();
    let spec = Spec {
        entry,
        args: &[base, DLL_THREAD_ATTACH, 0],
        callee_pops: true,
        table: &[],
        overrides: &overrides,
        returns: &[],
    };
    let run = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(why) => return Ok(Verdict::Refused(why)),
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
    sandbox
        .imports
        .iter()
        .any(|name| atexit_import(name).is_some())
}

/// The function argument's position, when `name` (`library!function`) is a
/// CRT `atexit`-family import.
fn atexit_import(name: &str) -> Option<usize> {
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
    let function = sandbox.sentinel(0);
    let spec = Spec {
        entry,
        args: &[function],
        callee_pops: false,
        table: &[],
        overrides: &[],
        returns: &[],
    };
    let run = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(why) => return Ok(Verdict::Refused(why)),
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
    let name = sandbox.imports.get(i).map_or("?", String::as_str);
    match atexit_import(name) {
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
