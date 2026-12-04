//! The certificate sandbox (task K3d, moved down from `data_map` by task R22
//! S1): one function of an image is **run** in remu64 on inputs the caller
//! lays out, and what it does is recorded. The certificates that judge a run
//! live with their consumers (`data_map`'s role certifiers); this module
//! only lays the sandbox, runs it and says what it saw.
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
//! * a synthetic table page, a stack, and a thread environment block whose
//!   TLS array points at a writable copy of the image's TLS template. These
//!   and the stack are the only writable memory. The stack's reservation is
//!   2 MiB; its top 64 KiB is mapped when the run is laid, and a page below
//!   that is mapped when the run first reads or writes it (task R22 S0b);
//! * a return address mapped to nothing: fetching it is the return.
//!
//! # The thread block
//!
//! The block carries plausible fields (task R22 §3.4), so the cheapest test
//! a body could make of its environment finds one:
//!
//! | field | x64 | x86 | value |
//! |---|---|---|---|
//! | `StackBase` | `gs:[0x8]` | `fs:[0x4]` | the stack's top |
//! | `StackLimit` | `gs:[0x10]` | `fs:[0x8]` | the top less 16 KiB, or [`Spec::stack_limit`] |
//! | `Self` | `gs:[0x30]` | `fs:[0x18]` | the block's own address |
//! | `ProcessEnvironmentBlock` | `gs:[0x60]` | `fs:[0x30]` | a zeroed, read-only page |
//! | `ThreadLocalStoragePointer` | `gs:[0x58]` | `fs:[0x2C]` | the TLS array |
//!
//! The process block's page is mapped on its first read and counted against
//! [`MAX_CERTIFICATE_PAGES`] then, like an image page, so a run that never
//! reads it maps what it always did.
//!
//! # What a run records
//!
//! Besides how it ended ([`Ending`]), its sentinel calls and its stack
//! pointer at the return, a [`Run`] carries:
//!
//! * the **stack-page log** ([`Run::stack_log`]): every data access to a
//!   stack page, in order, as the page and whether it wrote, consecutive
//!   repeats of one entry folded;
//! * the **executed encodings** ([`Run::encodings`]): every
//!   `iced_x86::Code` the run executed in the image, with whether it carried
//!   an `F2`, an `F3` or a segment prefix (task R22 §3.5: each is to be held
//!   to the differential oracle's census);
//! * since task R22 S0b: every **general register** and `RFLAGS` at the end
//!   ([`Run::registers`], [`Run::rflags`]), the **span of the stack
//!   writes** ([`Run::stack_write_span`]), and the
//!   **unconditional transfers** the image's code made ([`Run::transfers`]),
//!   with the `call`s among them whose callee came back ([`Run::resumed`]).
//!
//! A run states its registers ([`Spec::registers`], laid after the
//! arguments) and may start below the usual stack pointer
//! ([`Spec::sp_bias`]).
//!
//! An interrupt or a system call ends the run as [`Ending::Interrupt`]; a
//! fetch or a read outside the image and the sandbox's pages, or a write
//! anywhere but the stack, the thread block and the TLS copy ends it as a
//! fault. The run is bounded by [`MAX_CERTIFICATE_STEPS`] instructions and
//! [`MAX_CERTIFICATE_PAGES`] mapped pages; reaching either ends it, and the
//! caller reports the count reached. The cancel probe is asked every 64
//! instructions.
//!
//! Every address, size, count and offset derived from the image's bytes,
//! its headers or the emulator's state is computed with checked arithmetic.
//! One that does not fit is [`Arith`], naming the field, never a panic.
//!
//! # The listed endings
//!
//! [`FAST_FAIL_IMPORTS`] and [`Sandbox::listed_ending`] are the closed list
//! of endings a cookie-mismatch run may stop at (task R22 §2.7): `int 29h`
//! with code 2, a call through `IsProcessorFeaturePresent` asking for
//! `PF_FASTFAIL_AVAILABLE`, or a call through `RaiseFailFastException`. A
//! `const` predicate, not a store: adding an ending is a one-line edit with
//! its measurement.

use std::collections::{BTreeSet, HashMap, HashSet};

use object::pe;
use remu64::cpu::FpuState;
use remu64::memory::MemoryTrait;
use remu64::{
    AccessKind, Engine, EngineMode, FaultOutcome, HookAction, HookManager, OwnedMemory, Permission,
    Register,
};

use crate::cancel::{Checkpoint, Stride};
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
/// The process environment block the thread block names: zeroed, read-only,
/// mapped on its first read.
const PEB_AT: u64 = 0x5000;
/// The stack's reservation, `[STACK_FLOOR, STACK_TOP)`: 2 MiB (task R22
/// S0b, for probe runs over a large size). Its top 64 KiB, `[STACK_AT,
/// STACK_TOP)`, is mapped when the run is laid; a read or a write below
/// `STACK_AT` and inside the reservation maps its page then, counted
/// against [`MAX_CERTIFICATE_PAGES`] like an image page.
const STACK_FLOOR: u64 = 0x1_0000;
const STACK_AT: u64 = 0x20_0000;
const STACK_TOP: u64 = 0x21_0000;
/// The thread block's `StackLimit` below the stack's top, unless the run
/// states its own: 16 KiB, so 48 KiB of the mapped stack lie below it.
pub(crate) const STACK_LIMIT_BELOW_TOP: u64 = 0x4000;
/// How far below the stack's top a run starts.
const START_BELOW_TOP: u64 = 0x200;
/// The copy of the TLS template, up to `IMPORTS_AT` (896 KiB, as before the
/// stack's reservation grew).
const TLS_BLOCK_AT: u64 = 0x21_0000;
/// The import stubs: one byte each, never mapped.
const IMPORTS_AT: u64 = 0x2F_0000;
/// How many unconditional transfers a run keeps ([`Run::transfers`]).
pub(crate) const TRANSFERS_KEPT: usize = 64;
/// The general registers in encoding order (`rax`, `rcx`, `rdx`, `rbx`,
/// `rsp`, `rbp`, `rsi`, `rdi`, `r8`..`r15`): the order of
/// [`Run::registers`] and of a register's number elsewhere.
pub(crate) const GPRS: [Register; 16] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RBX,
    Register::RSP,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];
/// How many sentinels a run may lay ([`MAX_CERTIFICATE_SENTINELS`]); the
/// tripwires follow them.
pub(crate) const SENTINELS: usize = MAX_CERTIFICATE_SENTINELS;
const STUB: u64 = 16;
/// The offset of a sentinel's `ret`, after its five-byte `mov eax, imm32`.
const SENTINEL_RET: u64 = 5;
/// The span of the sandbox below its import stubs.
const SPAN: u64 = IMPORTS_AT;

/// The thread block's fields the sandbox fills: `(StackBase, StackLimit,
/// Self, ProcessEnvironmentBlock, ThreadLocalStoragePointer)` offsets.
const TEB_FIELDS_64: [u64; 5] = [0x8, 0x10, 0x30, 0x60, 0x58];
const TEB_FIELDS_32: [u64; 5] = [0x4, 0x8, 0x18, 0x30, 0x2C];

/// `int 29h`: `__fastfail`.
pub(crate) const FAST_FAIL_VECTOR: u64 = 0x29;
/// `FAST_FAIL_STACK_COOKIE_CHECK_FAILURE`, the code `__fastfail` takes in
/// `rcx` (`ecx`) on a cookie mismatch.
pub(crate) const FAST_FAIL_STACK_COOKIE_CHECK_FAILURE: u64 = 2;
/// `PF_FASTFAIL_AVAILABLE`, the feature `IsProcessorFeaturePresent` is asked
/// for before a fast fail.
pub(crate) const PF_FASTFAIL_AVAILABLE: u64 = 23;

/// The imports a run may end at as a listed ending (task R22 §2.7), and
/// the libraries each may come from, lowercase, `.dll` dropped; a name
/// ending in `-` is a prefix (an API set's versions).
///
/// The lists were measured on this host (the R22 S1 review, 2026-10-23:
/// dumpbin 14.52 over the export tables at both widths, and the SDK
/// 10.0.28000 umbrella import libraries):
/// * `kernelbase` exports both functions;
/// * `kernel32` exports `IsProcessorFeaturePresent` and forwards
///   `RaiseFailFastException` to `kernelbase`;
/// * `ntdll` exports neither, so it is not listed;
/// * the SDK maps `IsProcessorFeaturePresent` to
///   `api-ms-win-core-processthreads-l1-1-1` (System32 DLLs import it from
///   there) and `RaiseFailFastException` to
///   `api-ms-win-core-errorhandling-l1-1-2`.
///
/// Which of them a real CRT body reaches is R22 S0b's measurement.
pub(crate) const FAST_FAIL_IMPORTS: [(&str, &[&str]); 2] = [
    (
        "IsProcessorFeaturePresent",
        &["kernel32", "kernelbase", "api-ms-win-core-processthreads-"],
    ),
    (
        "RaiseFailFastException",
        &["kernel32", "kernelbase", "api-ms-win-core-errorhandling-"],
    ),
];

/// One of the closed list of endings (task R22 §2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListedEnding {
    /// E1: `int 29h` with code 2 (`FAST_FAIL_STACK_COOKIE_CHECK_FAILURE`).
    FastFail,
    /// E2: a call through `IsProcessorFeaturePresent` asking for
    /// `PF_FASTFAIL_AVAILABLE` (23).
    ProcessorFeatureTest,
    /// E3: a call through `RaiseFailFastException`.
    RaiseFailFast,
}

/// The listed ending a `library!function` import is, given its first
/// argument; `None` for any other import or argument.
pub(crate) fn listed_import_ending(name: &str, first_argument: u64) -> Option<ListedEnding> {
    let (library, function) = name.split_once('!')?;
    let library = library.to_ascii_lowercase();
    let library = library.strip_suffix(".dll").unwrap_or(&library);
    let (_, libraries) = FAST_FAIL_IMPORTS.iter().find(|(f, _)| *f == function)?;
    let listed = libraries.iter().any(|listed| {
        if listed.ends_with('-') {
            library.starts_with(listed) && library.len() > listed.len()
        } else {
            library == *listed
        }
    });
    if !listed {
        return None;
    }
    match function {
        "IsProcessorFeaturePresent" if first_argument == PF_FASTFAIL_AVAILABLE => {
            Some(ListedEnding::ProcessorFeatureTest)
        }
        "IsProcessorFeaturePresent" => None,
        _ => Some(ListedEnding::RaiseFailFast),
    }
}

/// The sandbox could not be laid, or a run could not start: why, in a
/// sentence. A consumer turns it into its own verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SandboxError {
    /// No room in the address space, or a page that could not be laid.
    Refused(String),
    /// A header value or input whose arithmetic does not fit (see [`Arith`]).
    Arithmetic(String),
}

/// A checked operation on a value derived from the image's bytes, its
/// headers or the emulator's state failed: the sentence naming the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Arith(pub(crate) String);

impl From<Arith> for SandboxError {
    fn from(arith: Arith) -> Self {
        SandboxError::Arithmetic(arith.0)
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
pub(crate) fn add(a: u64, b: u64, field: &str) -> Result<u64, Arith> {
    a.checked_add(b).ok_or_else(|| arith(field, a, '+', b))
}

/// `a - b`, or the field it was computing.
pub(crate) fn sub(a: u64, b: u64, field: &str) -> Result<u64, Arith> {
    a.checked_sub(b).ok_or_else(|| arith(field, a, '-', b))
}

/// `a * b`, or the field it was computing.
pub(crate) fn mul(a: u64, b: u64, field: &str) -> Result<u64, Arith> {
    a.checked_mul(b).ok_or_else(|| arith(field, a, '*', b))
}

/// One word laid in a table or over the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Word {
    Null,
    Sentinel(usize),
    Tripwire(usize),
    /// A value of the caller's: a cookie, a count (task R22).
    Value(u64),
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ending {
    Returned,
    Import(usize),
    Steps,
    Pages,
    Tripwire(usize),
    Fault(String),
    /// A page the run needed (the stack's, the image's, the process
    /// block's) could not be mapped: the sandbox had no room, which is
    /// nothing the body did (task R22 fix round 1, review I2).
    Room(String),
    /// An interrupt or a system call: its vector (`int n`'s `n`; remu64's
    /// numbering for `int3`, `syscall` and the rest) and `rcx` (x86: `ecx`)
    /// when it was raised, which is `__fastfail`'s code.
    Interrupt {
        vector: u64,
        code: u64,
    },
    /// A checked operation on the run's state failed (see [`Arith`]).
    Arithmetic(String),
    Cancelled,
}

/// One entry of a run's stack-page log: a data access to the stack page at
/// `page`, and whether it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StackAccess {
    pub(crate) page: u64,
    pub(crate) write: bool,
}

/// One encoding a run executed in the image, with the prefixes that change
/// what it decodes to or does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Encoding {
    pub(crate) code: iced_x86::Code,
    /// An `F2` (`repne`, or `bnd` on a branch).
    pub(crate) f2: bool,
    /// An `F3` (`rep`/`repe`).
    pub(crate) f3: bool,
    /// A segment override.
    pub(crate) segment: bool,
}

impl Encoding {
    /// The `iced_x86::Code`'s name, as the differential census spells it.
    pub(crate) fn name(&self) -> String {
        format!("{:?}", self.code)
    }
}

/// What one run saw.
#[derive(Debug)]
pub(crate) struct Run {
    /// The sentinels called, in order.
    pub(crate) calls: Vec<usize>,
    pub(crate) ending: Ending,
    pub(crate) steps: u64,
    pub(crate) pages: usize,
    /// `RAX` at the return.
    pub(crate) rax: u64,
    /// Whether the stack pointer at the return is where the convention puts
    /// it.
    pub(crate) balanced: bool,
    /// The first two arguments when an import stub was reached.
    pub(crate) import_args: [u64; 2],
    /// `this` (`rcx`, x86 `ecx`) at each sentinel call, in order.
    pub(crate) this_args: Vec<u64>,
    /// Every data access to a stack page, in order, consecutive repeats
    /// folded.
    pub(crate) stack_log: Vec<StackAccess>,
    /// Every encoding executed in the image.
    pub(crate) encodings: BTreeSet<Encoding>,
    /// Every general register at the end, in encoding order ([`GPRS`]).
    pub(crate) registers: [u64; 16],
    /// `RFLAGS` at the end.
    pub(crate) rflags: u64,
    /// The lowest address and the end of the highest of every write to the
    /// stack; `None` when the run wrote none.
    pub(crate) stack_write_span: Option<(u64, u64)>,
    /// The first [`TRANSFERS_KEPT`] unconditional near `jmp`s and `call`s
    /// the image's code executed, as (the instruction, where it went), in
    /// order. A transfer to an import stub or the return address is not
    /// here: it ended the run.
    pub(crate) transfers: Vec<(u64, u64)>,
    /// The `call`s of [`Run::transfers`] (by the call's own address) whose
    /// return address execution later reached: the callee came back (task
    /// R22, ruling C: a cookie check's mismatch arm must leave the check
    /// without coming back to it). In the order first reached.
    pub(crate) resumed: Vec<u64>,
    /// Every image address the run executed an instruction at, in the
    /// order first executed (task R22 fix round 1, review I1: where a
    /// cookie check's own code ends, so a transfer inside it is not where
    /// it leaves).
    pub(crate) executed: Vec<u64>,
    /// The x87 state at the end.
    pub(crate) x87: FpuState,
    /// The first [`IMAGE_WORDS_KEPT`] 32-bit words read from the image, by
    /// address, with their values. Kept only when
    /// [`Spec::x87`] is stated.
    pub(crate) image_words_read: Vec<(u64, u32)>,
    /// The stack from the stack pointer on, up to [`STACK_WORDS_KEPT`] words,
    /// and the x86 thread's exception list. Kept as the words above.
    pub(crate) stack_words: Vec<u32>,
    pub(crate) exception_list: u32,
}

/// One run's inputs.
pub(crate) struct Spec<'s> {
    pub(crate) entry: u64,
    pub(crate) args: &'s [u64],
    /// x86: the callee pops its arguments (`__stdcall`).
    pub(crate) callee_pops: bool,
    /// The synthetic table's words, laid from the table page.
    pub(crate) table: &'s [Word],
    /// Words of the image replaced, by VA.
    pub(crate) overrides: &'s [(u64, Word)],
    /// What each sentinel returns (absent: 0).
    pub(crate) returns: &'s [(usize, u32)],
    /// The thread block's `StackLimit`; absent, the stack's top less
    /// [`STACK_LIMIT_BELOW_TOP`].
    pub(crate) stack_limit: Option<u64>,
    /// Registers set after the arguments, overriding them (task R22 S0b: a
    /// probe's size in `rax`, a cookie in `rcx`). `RSP` is the sandbox's and
    /// is refused here.
    pub(crate) registers: &'s [(Register, u64)],
    /// How many bytes below the usual starting stack pointer the run
    /// starts (task R22 S0b: an aligned probe's two alignments of `esp`).
    pub(crate) sp_bias: u64,
    /// The x87 state the run starts with; absent, the reset one. Stated, the
    /// run also keeps [`Run::image_words_read`].
    pub(crate) x87: Option<&'s FpuState>,
}

/// How many words [`Run::stack_words`] keeps.
const STACK_WORDS_KEPT: u64 = 256;

/// How many addresses [`Run::image_words_read`] keeps.
const IMAGE_WORDS_KEPT: usize = 64;

/// The image, ready to be paged into one run after another.
pub(crate) struct Sandbox<'a> {
    image: &'a PeImage,
    width: u64,
    /// The sandbox's own pages: each is the region the layout chose plus
    /// its offset, computed once in [`Sandbox::new`], checked.
    stubs: u64,
    stubs_end: u64,
    table: u64,
    teb: u64,
    tls_array: u64,
    peb: u64,
    stack_floor: u64,
    stack: u64,
    stack_top: u64,
    tls_block: u64,
    import_stubs: u64,
    import_stubs_end: u64,
    ret: u64,
    /// The imports, by stub index, borrowed: a name is spelled only when a
    /// run reaches it (task R22 fix round 2, a fuzz finding: spelling each
    /// as `library!function` up front held 53 MB for a 12,288-slot import
    /// table whose names each take 4 KiB).
    imports: &'a [PeImport],
    /// The IAT words rewritten, by page: `(va, stub address)`.
    patches: HashMap<u64, Vec<(u64, u64)>>,
    /// The TLS template (raw data and zero fill), when the image has one.
    tls_template: Option<Vec<u8>>,
}

impl<'a> Sandbox<'a> {
    /// The sandbox for `image`, or why there can be none: no room in the
    /// address space ([`SandboxError::Refused`]), or a header value whose
    /// arithmetic does not fit ([`SandboxError::Arithmetic`]).
    pub(crate) fn new(
        image: &'a PeImage,
        imports: Option<&'a [PeImport]>,
    ) -> Result<Self, SandboxError> {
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
            return Err(SandboxError::Refused(format!(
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
        let mut patches: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for (i, import) in imports.iter().enumerate() {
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
            peb: at(PEB_AT, "sandbox's process block")?,
            stack_floor: at(STACK_FLOOR, "sandbox's stack reservation")?,
            stack: at(STACK_AT, "sandbox's stack")?,
            stack_top: at(STACK_TOP, "sandbox's stack top")?,
            tls_block: at(TLS_BLOCK_AT, "sandbox's TLS block")?,
            import_stubs,
            import_stubs_end,
            ret: at(RET, "sandbox's return address")?,
            imports,
            patches,
            tls_template,
        })
    }

    /// The image's TLS template, raw data then zero fill; `None` when the
    /// directory states none the sandbox can copy.
    fn tls_template(
        image: &PeImage,
        tls: &crate::pe_image::TlsDirectory,
    ) -> Result<Option<Vec<u8>>, SandboxError> {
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

    /// The image the sandbox runs.
    pub(crate) fn image(&self) -> &'a PeImage {
        self.image
    }

    /// The width of a pointer, 8 or 4.
    pub(crate) fn width(&self) -> u64 {
        self.width
    }

    /// The synthetic table page's address.
    pub(crate) fn table(&self) -> u64 {
        self.table
    }

    /// The thread block's address.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "task R22 S0b's certificates read it; until then only the sandbox's tests do"
        )
    )]
    pub(crate) fn teb(&self) -> u64 {
        self.teb
    }

    /// The process block's address.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "task R22 S0b's certificates read it; until then only the sandbox's tests do"
        )
    )]
    pub(crate) fn peb(&self) -> u64 {
        self.peb
    }

    /// The stack's range mapped when a run is laid, `[bottom, top)`.
    pub(crate) fn stack(&self) -> (u64, u64) {
        (self.stack, self.stack_top)
    }

    /// The lowest address of the stack's reservation: a page between it
    /// and [`Sandbox::stack`]'s bottom is mapped on its first access.
    pub(crate) fn stack_floor(&self) -> u64 {
        self.stack_floor
    }

    /// The stack pointer a run starts at (before its arguments and its
    /// return address are pushed), less the run's [`Spec::sp_bias`].
    pub(crate) fn start_top(&self) -> u64 {
        self.stack_top - START_BELOW_TOP
    }

    /// The import at stub index `i` as `library!function` (an ordinal as
    /// `#n`), spelled when asked.
    pub(crate) fn import_name(&self, i: usize) -> Option<String> {
        let import = self.imports.get(i)?;
        Some(match &import.name {
            ImportName::Named(name) => format!("{}!{name}", import.library),
            ImportName::Ordinal(ordinal) => format!("{}!#{ordinal}", import.library),
        })
    }

    /// How many imports the sandbox stubs.
    pub(crate) fn import_count(&self) -> usize {
        self.imports.len()
    }

    /// The listed ending `run` stopped at, if any (task R22 §2.7).
    pub(crate) fn listed_ending(&self, run: &Run) -> Option<ListedEnding> {
        match run.ending {
            Ending::Interrupt { vector, code }
                if vector == FAST_FAIL_VECTOR && code == FAST_FAIL_STACK_COOKIE_CHECK_FAILURE =>
            {
                Some(ListedEnding::FastFail)
            }
            Ending::Import(i) => listed_import_ending(&self.import_name(i)?, run.import_args[0]),
            _ => None,
        }
    }

    fn is_64(&self) -> bool {
        self.width == 8
    }

    /// The address of the sentinel `index`.
    pub(crate) fn sentinel(&self, index: usize) -> Result<u64, Arith> {
        let offset = mul(STUB, index as u64, "sentinel's offset (index * 16)")?;
        add(self.stubs, offset, "sentinel's address")
    }

    /// The address of the tripwire `index`.
    pub(crate) fn tripwire(&self, index: usize) -> Result<u64, Arith> {
        self.sentinel(add(SENTINELS as u64, index as u64, "tripwire's stub index")? as usize)
    }

    fn word(&self, word: Word) -> Result<u64, Arith> {
        match word {
            Word::Null => Ok(0),
            Word::Sentinel(i) => self.sentinel(i),
            Word::Tripwire(i) => self.tripwire(i),
            Word::Value(value) => Ok(value),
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
    pub(crate) fn run(
        &self,
        spec: &Spec<'_>,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Run, SandboxError> {
        let mode = if self.is_64() {
            EngineMode::Mode64
        } else {
            EngineMode::Mode32
        };
        let mut engine = Engine::new(mode);
        let fail = |what: &str, e: remu64::EmulatorError| {
            SandboxError::Refused(format!("the sandbox's {what} could not be laid: {e}"))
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
            return Err(SandboxError::Refused(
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
        let stack_limit = match spec.stack_limit {
            Some(limit) => limit,
            None => sub(
                self.stack_top,
                STACK_LIMIT_BELOW_TOP,
                "thread block's StackLimit",
            )?,
        };
        let offsets = if self.is_64() {
            TEB_FIELDS_64
        } else {
            TEB_FIELDS_32
        };
        let values = [
            self.stack_top,
            stack_limit,
            self.teb,
            self.peb,
            self.tls_array,
        ];
        for (offset, value) in offsets.into_iter().zip(values) {
            engine
                .memory
                .write_code(
                    add(self.teb, offset, "thread block's field")?,
                    &self.word_bytes(value),
                )
                .map_err(|e| fail("thread block", e))?;
        }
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
        // A bias leaves at least a page of the mapped stack above the start.
        if spec.sp_bias > STACK_TOP - STACK_AT - START_BELOW_TOP - PAGE {
            return Err(SandboxError::Refused(format!(
                "the run's stack bias {:#x} leaves the mapped stack",
                spec.sp_bias
            )));
        }
        let top = sub(
            sub(self.stack_top, START_BELOW_TOP, "stack's starting top")?,
            spec.sp_bias,
            "stack's starting top less the run's bias",
        )?;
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
        for &(register, value) in spec.registers {
            if register.parent_64() == Some(Register::RSP) {
                return Err(SandboxError::Refused(
                    "a run may not state the stack pointer: it is the sandbox's".to_string(),
                ));
            }
            engine.reg_write(register, value);
        }
        if let Some(x87) = spec.x87 {
            engine.cpu.fpu = x87.clone();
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
            repeated: 0,
            stack_log: Vec::new(),
            visited: HashSet::new(),
            visit_order: Vec::new(),
            encodings: BTreeSet::new(),
            stack_write_span: None,
            transfers: Vec::new(),
            transfer_at: HashMap::new(),
            pending_transfer: None,
            awaiting: HashMap::new(),
            resumed: Vec::new(),
            image_words: spec.x87.is_some().then(Vec::new),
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
        let word = |at: u64| engine.memory.read_u32(at).ok();
        let kept = if spec.x87.is_some() {
            STACK_WORDS_KEPT
        } else {
            0
        };
        let stack_words = (0..kept)
            .map_while(|i| word(sp.checked_add(4 * i)?))
            .collect();
        let exception_list = word(self.teb).unwrap_or(0);
        let image_words_read = hooks
            .image_words
            .unwrap_or_default()
            .into_iter()
            .filter_map(|va| Some((va, engine.memory.read_u32(va).ok()?)))
            .collect();
        let mut registers = [0u64; 16];
        for (slot, register) in registers.iter_mut().zip(GPRS) {
            *slot = engine.reg_read(register);
        }
        Ok(Run {
            calls: hooks.calls,
            ending,
            steps: hooks.steps,
            pages: hooks.pages,
            rax: engine.reg_read(Register::RAX),
            balanced: sp == expected_sp,
            import_args: hooks.import_args,
            this_args: hooks.this_args,
            stack_log: hooks.stack_log,
            encodings: hooks.encodings,
            registers,
            rflags: engine.reg_read(Register::RFLAGS),
            stack_write_span: hooks.stack_write_span,
            transfers: hooks.transfers,
            resumed: hooks.resumed,
            executed: hooks.visit_order,
            x87: engine.cpu.fpu.clone(),
            image_words_read,
            stack_words,
            exception_list,
        })
    }
}

/// The hooks one run installs.
struct Hooks<'s, 'a, 'c, 'p> {
    sandbox: &'s Sandbox<'a>,
    overrides: HashMap<u64, Vec<(u64, u64)>>,
    stride: Stride<'c, 'p>,
    /// REP elements repeated so far.
    repeated: u64,
    steps: u64,
    pages: usize,
    calls: Vec<usize>,
    ending: Option<Ending>,
    import_args: [u64; 2],
    this_args: Vec<u64>,
    stack_log: Vec<StackAccess>,
    /// The image addresses whose instruction is already in `encodings`.
    visited: HashSet<u64>,
    /// The same, in the order first executed.
    visit_order: Vec<u64>,
    encodings: BTreeSet<Encoding>,
    stack_write_span: Option<(u64, u64)>,
    transfers: Vec<(u64, u64)>,
    /// The visited image addresses whose instruction is an unconditional
    /// near `jmp` or `call`, each with its return address when it is a
    /// `call`.
    transfer_at: HashMap<u64, Option<u64>>,
    /// The `jmp` or `call` the previous instruction was, if it was one,
    /// with its return address when it is a `call`.
    pending_transfer: Option<(u64, Option<u64>)>,
    /// The return addresses of the kept `call`s, each with its call's
    /// address, not yet reached.
    awaiting: HashMap<u64, u64>,
    resumed: Vec<u64>,
    image_words: Option<Vec<u64>>,
}

impl Hooks<'_, '_, '_, '_> {
    /// Widen the span of the stack writes by one write.
    fn log_stack_write(&mut self, address: u64, size: usize) {
        let (floor, top) = (self.sandbox.stack_floor, self.sandbox.stack_top);
        if !(floor..top).contains(&address) {
            return;
        }
        let end = address.saturating_add(size.max(1) as u64);
        self.stack_write_span = Some(match self.stack_write_span {
            Some((low, high)) => (low.min(address), high.max(end)),
            None => (address, end),
        });
    }

    /// Map the stack's page holding `va`, below the part mapped when the
    /// run was laid; `false` past the page budget.
    fn page_in_stack(&mut self, engine: &mut Engine<OwnedMemory>, va: u64) -> Result<bool, Ending> {
        let page = va & !(PAGE - 1);
        if engine.memory.is_mapped(page) {
            return Ok(true);
        }
        if self.pages >= MAX_CERTIFICATE_PAGES {
            return Ok(false);
        }
        engine
            .memory
            .map(page, PAGE as usize, Permission::READ | Permission::WRITE)
            .map_err(|e| {
                Ending::Room(format!("the stack page {page:#x} could not be mapped: {e}"))
            })?;
        self.pages += 1;
        Ok(true)
    }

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
                Ending::Room(format!("the image page {page:#x} could not be mapped: {e}"))
            })?;
        self.pages += 1;
        Ok(true)
    }

    /// Map the process block's zeroed, read-only page; `false` past the
    /// page budget.
    fn page_in_peb(&mut self, engine: &mut Engine<OwnedMemory>) -> Result<bool, Ending> {
        let peb = self.sandbox.peb;
        if engine.memory.is_mapped(peb) {
            return Ok(true);
        }
        if self.pages >= MAX_CERTIFICATE_PAGES {
            return Ok(false);
        }
        engine
            .memory
            .map(peb, PAGE as usize, Permission::READ)
            .map_err(|e| {
                Ending::Room(format!(
                    "the process block's page {peb:#x} could not be mapped: {e}"
                ))
            })?;
        self.pages += 1;
        Ok(true)
    }

    fn in_image(&self, va: u64) -> bool {
        let image = self.sandbox.image;
        va.checked_sub(image.base())
            .is_some_and(|rva| rva < image.size_of_image())
    }

    /// Keep the address of a 32-bit read from the image.
    fn log_image_word(&mut self, address: u64, size: usize) {
        let in_image = self.in_image(address);
        let Some(words) = &mut self.image_words else {
            return;
        };
        if size != 4 || words.len() >= IMAGE_WORDS_KEPT || words.contains(&address) {
            return;
        }
        if in_image {
            words.push(address);
        }
    }

    /// Log a data access of `size` bytes at `address` when it touches the
    /// stack: each stack page it touches, in ascending order.
    fn log_stack(&mut self, address: u64, size: usize, write: bool) {
        let (bottom, top) = (self.sandbox.stack_floor, self.sandbox.stack_top);
        let last = address.saturating_add((size.max(1) - 1) as u64);
        let mut page = address & !(PAGE - 1);
        while page <= last {
            if (bottom..top).contains(&page) {
                let access = StackAccess { page, write };
                if self.stack_log.last() != Some(&access) {
                    self.stack_log.push(access);
                }
            }
            match page.checked_add(PAGE) {
                Some(next) => page = next,
                None => break,
            }
        }
    }

    /// Add the instruction of `size` bytes at `address` to the run's
    /// encodings, when it is in the image and not yet seen.
    fn record_encoding(&mut self, engine: &Engine<OwnedMemory>, address: u64, size: usize) {
        if !self.in_image(address) || !self.visited.insert(address) {
            return;
        }
        self.visit_order.push(address);
        let mut bytes = [0u8; 15];
        let Some(bytes) = bytes.get_mut(..size) else {
            return;
        };
        if engine.memory.read(address, bytes).is_err() {
            return;
        }
        let bitness = if self.sandbox.is_64() { 64 } else { 32 };
        let mut decoder =
            iced_x86::Decoder::with_ip(bitness, bytes, address, iced_x86::DecoderOptions::NONE);
        let instruction = crate::work_meter::decode(&mut decoder);
        if instruction.is_invalid() {
            return;
        }
        if instruction.is_call_near() || instruction.is_call_near_indirect() {
            self.transfer_at
                .insert(address, Some(instruction.next_ip()));
        } else if instruction.is_jmp_near()
            || instruction.is_jmp_short()
            || instruction.is_jmp_near_indirect()
        {
            self.transfer_at.insert(address, None);
        }
        self.encodings.insert(Encoding {
            code: instruction.code(),
            f2: instruction.has_repne_prefix(),
            f3: instruction.has_rep_prefix() || instruction.has_repe_prefix(),
            segment: instruction.segment_prefix() != iced_x86::Register::None,
        });
    }
}

impl HookManager<OwnedMemory> for Hooks<'_, '_, '_, '_> {
    fn on_code(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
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
        if let Some((from, back)) = self.pending_transfer.take()
            && self.transfers.len() < TRANSFERS_KEPT
        {
            self.transfers.push((from, address));
            if let Some(back) = back {
                self.awaiting.insert(back, from);
            }
        }
        if let Some(call) = self.awaiting.remove(&address) {
            self.resumed.push(call);
        }
        self.record_encoding(engine, address, size);
        if let Some(&back) = self.transfer_at.get(&address) {
            self.pending_transfer = Some((address, back));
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

    /// A REP is one instruction and up to 2^64 elements. A run may repeat as
    /// many as its page budget holds bytes, and a cancel is seen between them.
    fn on_rep_iteration(
        &mut self,
        _engine: &Engine<OwnedMemory>,
        _address: u64,
    ) -> remu64::Result<HookAction> {
        self.repeated += 1;
        let ending = if self.stride.tick() {
            Ending::Cancelled
        } else if self.repeated > MAX_CERTIFICATE_PAGES as u64 * PAGE {
            Ending::Steps
        } else {
            return Ok(HookAction::Continue);
        };
        self.ending.get_or_insert(ending);
        Ok(HookAction::Stop)
    }

    fn on_mem_read(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<()> {
        self.log_stack(address, size, false);
        self.log_image_word(address, size);
        Ok(())
    }

    fn on_mem_write(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        self.log_stack(address, data.len(), true);
        self.log_stack_write(address, data.len());
        Ok(())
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
        let peb = self.sandbox.peb;
        let in_peb = address >= peb && last < peb.saturating_add(PAGE);
        if in_peb && kind != AccessKind::Read {
            // Only a read maps the page; a write or a fetch never would.
            let what = if kind == AccessKind::Write {
                "a write"
            } else {
                "a fetch"
            };
            self.end(
                engine,
                Ending::Fault(format!(
                    "{what} of {size} byte(s) at {address:#x}, the sandbox's process block, which is read-only and not executable"
                )),
            );
            return Ok(FaultOutcome::Stop);
        }
        if in_peb {
            return match self.page_in_peb(engine) {
                Ok(true) => Ok(FaultOutcome::Handled),
                Ok(false) => {
                    self.end(engine, Ending::Pages);
                    Ok(FaultOutcome::Stop)
                }
                Err(ending) => {
                    self.end(engine, ending);
                    Ok(FaultOutcome::Stop)
                }
            };
        }
        let reserved = self.sandbox.stack_floor..self.sandbox.stack;
        if kind != AccessKind::Fetch && reserved.contains(&address) {
            for va in [address, last] {
                if !reserved.contains(&va) {
                    continue;
                }
                match self.page_in_stack(engine, va) {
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
        let rcx = engine.reg_read(Register::RCX);
        // The mask is likely equivalent in Mode32, where a 32-bit write
        // leaves `rcx`'s upper half clear (review M-2 found the mutant that
        // drops it surviving); it stays as the statement of what `code` is.
        let code = if self.sandbox.is_64() {
            rcx
        } else {
            rcx & 0xFFFF_FFFF
        };
        self.end(
            engine,
            Ending::Interrupt {
                vector: intno,
                code,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests;
