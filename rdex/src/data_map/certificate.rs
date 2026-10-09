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
//! Every address, size, count and offset derived from the image's bytes,
//! its headers or the emulator's state is computed with checked arithmetic.
//! One that does not fit is no certificate: [`Verdict::Arithmetic`], a
//! `PE0250` note naming the field, never a panic.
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

use std::collections::HashMap;

use object::pe;
use remu64::memory::MemoryTrait;
use remu64::{
    AccessKind, Engine, EngineMode, FaultOutcome, HookAction, HookManager, OwnedMemory, Permission,
    Register,
};

use crate::cancel::{Cancelled, Checkpoint, Stride};
use crate::limits::{MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_SENTINELS, MAX_CERTIFICATE_STEPS};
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
/// How many sentinels a run may lay ([`MAX_CERTIFICATE_SENTINELS`]); the
/// tripwires follow them.
pub(super) const SENTINELS: usize = MAX_CERTIFICATE_SENTINELS;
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

/// A checked operation on a value derived from the image's bytes, its
/// headers or the emulator's state failed: the sentence naming the field.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Arith(String);

impl From<Arith> for Verdict {
    fn from(arith: Arith) -> Self {
        Verdict::Arithmetic(arith.0)
    }
}

impl From<Arith> for Ending {
    fn from(arith: Arith) -> Self {
        Ending::Arithmetic(arith.0)
    }
}

fn arith(field: &str, a: u64, op: char, b: u64) -> Arith {
    Arith(format!(
        "the {field} cannot be computed: {a:#x} {op} {b:#x} leaves the 64-bit range"
    ))
}

/// `a + b`, or the field it was computing.
fn add(a: u64, b: u64, field: &str) -> Result<u64, Arith> {
    a.checked_add(b).ok_or_else(|| arith(field, a, '+', b))
}

/// `a - b`, or the field it was computing.
fn sub(a: u64, b: u64, field: &str) -> Result<u64, Arith> {
    a.checked_sub(b).ok_or_else(|| arith(field, a, '-', b))
}

/// `a * b`, or the field it was computing.
fn mul(a: u64, b: u64, field: &str) -> Result<u64, Arith> {
    a.checked_mul(b).ok_or_else(|| arith(field, a, '*', b))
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
    /// A checked operation on the run's state failed (see [`Arith`]).
    Arithmetic(String),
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
    /// `this` (`rcx`, x86 `ecx`) at each sentinel call, in order.
    this_args: Vec<u64>,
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
    /// The sandbox's own pages: each is the region the layout chose plus
    /// its offset, computed once in [`Sandbox::new`], checked.
    stubs: u64,
    stubs_end: u64,
    table: u64,
    teb: u64,
    tls_array: u64,
    stack: u64,
    stack_top: u64,
    tls_block: u64,
    import_stubs: u64,
    import_stubs_end: u64,
    ret: u64,
    /// Each named import, by stub index.
    imports: Vec<String>,
    /// The IAT words rewritten, by page: `(va, stub address)`.
    patches: HashMap<u64, Vec<(u64, u64)>>,
    /// The TLS template (raw data and zero fill), when the image has one.
    tls_template: Option<Vec<u8>>,
}

impl<'a> Sandbox<'a> {
    /// The sandbox for `image`, or why there can be none: no room in the
    /// address space ([`Verdict::Refused`]), or a header value whose
    /// arithmetic does not fit ([`Verdict::Arithmetic`]).
    pub(super) fn new(image: &'a PeImage, imports: Option<&[PeImport]>) -> Result<Self, Verdict> {
        let base = image.base();
        let size = image.size_of_image();
        let is_64 = image.is_64_bit();
        let imports = imports.unwrap_or(&[]);
        let span = add(
            add(SPAN, imports.len() as u64, "sandbox's span (import count)")?,
            PAGE,
            "sandbox's span (import count)",
        )?;
        let limit: u64 = if is_64 { 1 << 47 } else { 1 << 32 };
        let end = add(base, size, "image's end (ImageBase + SizeOfImage)")?;
        let above = add(
            end,
            0xFFFF,
            "sandbox's start above the image (ImageBase + SizeOfImage, rounded up to 64 KiB)",
        )? & !0xFFFF;
        let above = add(
            above,
            0x1_0000,
            "sandbox's start above the image (ImageBase + SizeOfImage + a 64 KiB guard)",
        )?;
        let room_below = add(span, 0x2_0000, "sandbox's span below the image")?;
        let region = if above.checked_add(span).is_some_and(|end| end <= limit) {
            above
        } else if base >= room_below {
            sub(
                sub(
                    base,
                    span,
                    "sandbox's start below the image (ImageBase - span)",
                )?,
                0x1_0000,
                "sandbox's start below the image (ImageBase - span - a 64 KiB guard)",
            )? & !0xFFFF
        } else {
            return Err(Verdict::Refused(format!(
                "the image at {base:#x} ({size:#x} bytes) leaves no room for the sandbox's {span:#x} bytes in the address space"
            )));
        };
        let at = |offset: u64, what: &str| add(region, offset, what);
        let stubs = at(SENTINELS_AT, "sandbox's sentinel page")?;
        let stubs_end = add(stubs, PAGE, "sandbox's sentinel page end")?;
        let import_stubs = at(IMPORTS_AT, "sandbox's import stubs")?;
        let import_stubs_end = add(
            import_stubs,
            imports.len() as u64,
            "sandbox's import stubs end (import count)",
        )?;
        let width = if is_64 { 8 } else { 4 };
        let mut names = Vec::new();
        let mut patches: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for (i, import) in imports.iter().enumerate() {
            let name = match &import.name {
                ImportName::Named(name) => name.clone(),
                ImportName::Ordinal(ordinal) => format!("#{ordinal}"),
            };
            names.push(format!("{}!{name}", import.library));
            let va = add(
                base,
                u64::from(import.iat_rva),
                "import address table slot (ImageBase + IAT RVA)",
            )?;
            let stub = add(import_stubs, i as u64, "import stub address (import index)")?;
            patches
                .entry(va & !(PAGE - 1))
                .or_default()
                .push((va, stub));
        }
        let tls_template = match image.tls_directory() {
            Ok(Some(tls)) => Self::tls_template(image, &tls)?,
            _ => None,
        };
        Ok(Sandbox {
            image,
            width,
            stubs,
            stubs_end,
            table: at(TABLE_AT, "sandbox's table page")?,
            teb: at(TEB_AT, "sandbox's thread block")?,
            tls_array: at(TLS_ARRAY_AT, "sandbox's TLS array")?,
            stack: at(STACK_AT, "sandbox's stack")?,
            stack_top: at(STACK_TOP, "sandbox's stack top")?,
            tls_block: at(TLS_BLOCK_AT, "sandbox's TLS block")?,
            import_stubs,
            import_stubs_end,
            ret: at(RET, "sandbox's return address")?,
            imports: names,
            patches,
            tls_template,
        })
    }

    /// The image's TLS template, raw data then zero fill; `None` when the
    /// directory states none the sandbox can copy.
    fn tls_template(
        image: &PeImage,
        tls: &crate::pe_image::TlsDirectory,
    ) -> Result<Option<Vec<u8>>, Verdict> {
        let Some(total) = tls.template_size() else {
            return Ok(None);
        };
        let Some(start) = tls.raw_data_start.checked_sub(image.base()) else {
            return Ok(None);
        };
        let Some(raw) = tls.raw_data_end.checked_sub(tls.raw_data_start) else {
            return Ok(None);
        };
        if total > IMPORTS_AT - TLS_BLOCK_AT {
            return Ok(None);
        }
        let end = add(
            start,
            raw,
            "TLS template's end (StartAddressOfRawData + its length)",
        )?;
        let (Ok(start), Ok(end)) = (usize::try_from(start), usize::try_from(end)) else {
            return Ok(None);
        };
        let Some(mut bytes) = crate::work_meter::image(image)
            .get(start..end)
            .map(|b| b.into_owned())
        else {
            return Ok(None);
        };
        bytes.resize(total as usize, 0);
        Ok(Some(bytes))
    }

    fn is_64(&self) -> bool {
        self.width == 8
    }

    fn sentinel(&self, index: usize) -> Result<u64, Arith> {
        let offset = mul(STUB, index as u64, "sentinel's offset (index * 16)")?;
        add(self.stubs, offset, "sentinel's address")
    }

    fn tripwire(&self, index: usize) -> Result<u64, Arith> {
        self.sentinel(add(SENTINELS as u64, index as u64, "tripwire's stub index")? as usize)
    }

    fn word(&self, word: Word) -> Result<u64, Arith> {
        match word {
            Word::Null => Ok(0),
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
    fn run(&self, spec: &Spec<'_>, checkpoint: &Checkpoint<'_>) -> Result<Run, Verdict> {
        let mode = if self.is_64() {
            EngineMode::Mode64
        } else {
            EngineMode::Mode32
        };
        let mut engine = Engine::new(mode);
        let fail = |what: &str, e: remu64::EmulatorError| {
            Verdict::Refused(format!("the sandbox's {what} could not be laid: {e}"))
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
            self.stubs,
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
            .write_code(self.stubs, &stubs)
            .map_err(|e| fail("sentinels", e))?;
        // The table.
        map(&mut engine, self.table, PAGE, Permission::READ, "table")?;
        let mut table = Vec::new();
        for word in spec.table {
            table.extend(self.word_bytes(self.word(*word)?));
        }
        if table.len() as u64 > PAGE {
            return Err(Verdict::Refused(
                "the synthetic table is larger than its page".to_string(),
            ));
        }
        engine
            .memory
            .write_code(self.table, &table)
            .map_err(|e| fail("table", e))?;
        // The thread block, its TLS array, the TLS copy.
        map(
            &mut engine,
            self.teb,
            PAGE,
            Permission::READ | Permission::WRITE,
            "thread block",
        )?;
        map(
            &mut engine,
            self.tls_array,
            PAGE,
            Permission::READ,
            "TLS array",
        )?;
        let tls_array_offset = if self.is_64() { 0x58 } else { 0x2C };
        engine
            .memory
            .write_code(
                add(self.teb, tls_array_offset, "thread block's TLS array field")?,
                &self.word_bytes(self.tls_array),
            )
            .map_err(|e| fail("thread block", e))?;
        if let Some(template) = &self.tls_template {
            let len = mul(
                (template.len() as u64).max(1).div_ceil(PAGE),
                PAGE,
                "TLS block's length (the template's pages)",
            )?;
            map(
                &mut engine,
                self.tls_block,
                len,
                Permission::READ | Permission::WRITE,
                "TLS block",
            )?;
            engine
                .memory
                .write_code(self.tls_block, template)
                .map_err(|e| fail("TLS block", e))?;
            // Whatever index the loader would assign, it finds the copy.
            let slot = self.word_bytes(self.tls_block);
            let array: Vec<u8> = slot.iter().copied().cycle().take(PAGE as usize).collect();
            engine
                .memory
                .write_code(self.tls_array, &array)
                .map_err(|e| fail("TLS array", e))?;
        }
        if self.is_64() {
            engine.set_gs_base(self.teb);
        } else {
            engine.set_fs_base(self.teb);
        }
        // The stack, the arguments and the return address.
        map(
            &mut engine,
            self.stack,
            STACK_TOP - STACK_AT,
            Permission::READ | Permission::WRITE,
            "stack",
        )?;
        let top = sub(self.stack_top, 0x200, "stack's starting top")?;
        let expected_sp;
        if self.is_64() {
            let registers = [Register::RCX, Register::RDX, Register::R8, Register::R9];
            for (register, value) in registers.iter().zip(spec.args) {
                engine.reg_write(*register, *value);
            }
            let sp = sub(top, 8, "stack pointer below the return address")?;
            engine
                .memory
                .write_code(sp, &self.ret.to_le_bytes())
                .map_err(|e| fail("stack", e))?;
            // A fifth argument and on: above the 32-byte home area.
            for (i, value) in spec.args.iter().enumerate().skip(4) {
                let offset = mul(i as u64, 8, "stack argument's offset")?;
                let at = add(top, offset, "stack argument's address")?;
                engine
                    .memory
                    .write_code(at, &value.to_le_bytes())
                    .map_err(|e| fail("stack", e))?;
            }
            engine.reg_write(Register::RSP, sp);
            expected_sp = top;
        } else {
            let mut sp = top;
            for value in spec.args.iter().rev() {
                sp = sub(sp, 4, "stack pointer below an argument")?;
                engine
                    .memory
                    .write_code(sp, &(*value as u32).to_le_bytes())
                    .map_err(|e| fail("stack", e))?;
            }
            expected_sp = if spec.callee_pops { top } else { sp };
            sp = sub(sp, 4, "stack pointer below the return address")?;
            engine
                .memory
                .write_code(sp, &(self.ret as u32).to_le_bytes())
                .map_err(|e| fail("stack", e))?;
            engine.reg_write(Register::RSP, sp);
        }
        let mut overrides: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for (va, word) in spec.overrides {
            overrides
                .entry(va & !(PAGE - 1))
                .or_default()
                .push((*va, self.word(*word)?));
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
            this_args: Vec::new(),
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
            this_args: hooks.this_args,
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
    this_args: Vec<u64>,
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
    fn page_in(&mut self, engine: &mut Engine<OwnedMemory>, va: u64) -> Result<bool, Ending> {
        let image = self.sandbox.image;
        let page = va & !(PAGE - 1);
        if engine.memory.is_mapped(page) {
            return Ok(true);
        }
        if self.pages >= MAX_CERTIFICATE_PAGES {
            return Ok(false);
        }
        let rva = sub(
            page,
            image.base(),
            "image page's RVA (the page below ImageBase)",
        )?;
        let end = add(rva, PAGE, "image page's end RVA")?.min(image.size_of_image());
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
        let range = usize::try_from(rva)
            .ok()
            .zip(usize::try_from(end).ok())
            .map(|(rva, end)| rva..end);
        let mut bytes = range
            .and_then(|range| crate::work_meter::image(image).get(range))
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
            let offset = sub(*at, page, "patched word's offset in its page")? as usize;
            if offset
                .checked_add(width)
                .is_some_and(|end| end <= bytes.len())
            {
                bytes[offset..offset + width]
                    .copy_from_slice(&self.sandbox.word_bytes(*value)[..width]);
            }
        }
        engine
            .memory
            .map(page, PAGE as usize, perms)
            .and_then(|()| engine.memory.write_code(page, &bytes))
            .map_err(|e| {
                Ending::Fault(format!("the image page {page:#x} could not be mapped: {e}"))
            })?;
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
        crate::work_meter::emulated(1);
        if self.stride.tick() {
            self.end(engine, Ending::Cancelled);
            return Ok(HookAction::Stop);
        }
        if self.steps > MAX_CERTIFICATE_STEPS {
            self.end(engine, Ending::Steps);
            return Ok(HookAction::Stop);
        }
        let stubs = self.sandbox.stubs;
        if (stubs..self.sandbox.stubs_end).contains(&address) {
            let offset = match sub(address, stubs, "sentinel's offset in its page") {
                Ok(offset) => offset,
                Err(arith) => {
                    self.end(engine, arith.into());
                    return Ok(HookAction::Stop);
                }
            };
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
            if let Some(tripwire) = index.checked_sub(SENTINELS) {
                self.end(engine, Ending::Tripwire(tripwire));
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
            let this = engine.reg_read(Register::RCX);
            self.this_args.push(if self.sandbox.is_64() {
                this
            } else {
                this & 0xFFFF_FFFF
            });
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
        if kind == AccessKind::Fetch && address == self.sandbox.ret {
            self.end(engine, Ending::Returned);
            return Ok(FaultOutcome::Stop);
        }
        let imports = self.sandbox.import_stubs;
        if kind == AccessKind::Fetch
            && address >= imports
            && address < self.sandbox.import_stubs_end
        {
            let sp = engine.reg_read(Register::RSP);
            let index = match sub(address, imports, "import stub's index") {
                Ok(index) => index as usize,
                Err(arith) => {
                    self.end(engine, arith.into());
                    return Ok(FaultOutcome::Stop);
                }
            };
            self.import_args = if self.sandbox.is_64() {
                [
                    engine.reg_read(Register::RCX),
                    engine.reg_read(Register::RDX),
                ]
            } else {
                let at = match add(sp, 4, "import's first argument (stack pointer + 4)") {
                    Ok(at) => at,
                    Err(arith) => {
                        self.end(engine, arith.into());
                        return Ok(FaultOutcome::Stop);
                    }
                };
                let mut words = [0u8; 8];
                let _ = engine.memory.read(at, &mut words);
                [
                    u64::from(u32::from_le_bytes(words[0..4].try_into().unwrap_or([0; 4]))),
                    u64::from(u32::from_le_bytes(words[4..8].try_into().unwrap_or([0; 4]))),
                ]
            };
            self.end(engine, Ending::Import(index));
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
                    Err(ending) => {
                        self.end(engine, ending);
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
    let w = sandbox.width;
    let table = sandbox.table;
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
    };
    let one = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(verdict) => return Ok(verdict),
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
    };
    let two = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(verdict) => return Ok(verdict),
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
    let w = sandbox.width;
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
        Err(verdict) => return Ok(verdict),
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
    };
    let run = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(verdict) => return Ok(verdict),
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
    let array = sandbox.table;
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
    };
    let run = match sandbox.run(&spec, checkpoint) {
        Ok(run) => run,
        Err(verdict) => return Ok(verdict),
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
