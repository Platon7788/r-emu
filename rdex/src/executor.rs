//! Calling a function inside a captured process, and reading the answer back.
//!
//! [`FunctionExecutor`] is the top of `rdex`: it takes a
//! [`ProcessTrait`] — a minidump, or a PE loaded from disk — builds a guest
//! address space over it, marshals a call frame, runs the engine until the
//! callee returns to a sentinel address, and hands back what it left behind.
//!
//! Two entry points, because the two ABIs are not variations on each other.
//! [`execute_function`](FunctionExecutor::execute_function) and its
//! `_with_return` sibling build a Microsoft x64 frame via
//! [`crate::fastcall`], except for their zero-argument, in-register x86
//! compatibility path, which uses a 32-bit cdecl frame. Other x86 calls must
//! name their ABI through [`execute_win32_function`](FunctionExecutor::execute_win32_function), which
//! builds one of the four 32-bit frames via [`crate::win32_call`] and returns a
//! [`Win32CallOutcome`], because at 32 bits *which register holds the answer*
//! is a property of the callee's return type that the executor cannot know.

use crate::execution_controller::{ExecutionController, ExecutionHooks};
use crate::fastcall::{ArgumentType, CallingConvention, FString, ReturnKind, Win64Arguments};
use crate::pe_image::PeImage;
use crate::pe_imports::{
    BoundImport, ImportBinding, PeImport, ThunkWidth, read_pe_delay_imports, read_pe_imports,
};
use crate::process_trait::{ProcessArchitecture, ProcessTrait};
use crate::symbolizer::Symbolizer;
use crate::tracer::InstructionTracer;
use crate::vm_context::{VMContext, call_site_rsp};
use crate::win32_call::{Abi, MarshalledWin32Call, SLOT, Win32Argument, setup_win32_call};
use crate::winapi::{WindowsEnvironment, exceptions::RunEnd};
use crate::zero_fill::ZeroPageFiller;
use anyhow::{Context, Result, anyhow, bail};
use remu64::Register;
use remu64::memory::MemoryTrait as _;

/// A previous Windows environment installation did not finish. Retry installation
/// or discard the executor before invoking a function or using its heap/import helpers.
/// The original installation error carries the reason setup failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncompleteEnvironmentInstall;

impl std::fmt::Display for IncompleteEnvironmentInstall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Windows environment installation is incomplete; retry installation or discard the executor")
    }
}

impl std::error::Error for IncompleteEnvironmentInstall {}

// Defined beside the run that produces them, so the controller's typed entry
// points can return them without the controller depending on this module.
pub use crate::execution_controller::{FunctionCallOutcome, FunctionStoppedEarly};

/// RAX and the low 64 bits of XMM0 as the engine holds them now.
fn win64_registers_of(engine: &crate::syscall::GuestEngine) -> Win64ScalarRegisters {
    Win64ScalarRegisters {
        rax: engine.reg_read(Register::RAX),
        xmm0_low64: engine.xmm_read(Register::XMM0) as u64,
    }
}

/// Keep whether a call completed and drop what it returned.
fn completion_only<T>(outcome: FunctionCallOutcome<T>) -> FunctionCallOutcome<()> {
    match outcome {
        FunctionCallOutcome::ReachedReturnAddress(_) => {
            FunctionCallOutcome::ReachedReturnAddress(())
        }
        FunctionCallOutcome::StoppedEarly { rip } => FunctionCallOutcome::StoppedEarly { rip },
    }
}

/// An owned snapshot of the two register locations used for ordinary Win64
/// scalar results. The prototype determines which view is meaningful.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Win64ScalarRegisters {
    /// Raw RAX (e.g. an integer or pointer, not a floating-point return).
    pub rax: u64,
    /// Low 64 bits of XMM0, without a floating-point conversion.
    pub xmm0_low64: u64,
}

impl Win64ScalarRegisters {
    /// Interpret only the low 32 bits as the declared C `float`.
    pub fn xmm0_f32(self) -> f32 {
        f32::from_bits(self.xmm0_low64 as u32)
    }

    /// Interpret the low 64 bits as the declared C `double`.
    pub fn xmm0_f64(self) -> f64 {
        f64::from_bits(self.xmm0_low64)
    }
}

/// A Win32 callee returned with an ESP inconsistent with the requested ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Win32StackMismatch {
    /// Calling convention requested by the caller.
    pub abi: Abi,
    /// ESP on entry to the callee, pointing at its return address.
    pub entry_esp: u64,
    /// ESP observed after the return.
    pub esp_after: u64,
    /// ESP required after popping the return address and the callee's share of the arguments.
    pub expected_esp: u64,
    /// Number of argument bytes the requested ABI assigns to the callee to pop.
    pub expected_callee_pop: u64,
}

impl Win32StackMismatch {
    /// Observed minus expected ESP in bytes: positive means the callee popped too much.
    pub fn difference(&self) -> i128 {
        i128::from(self.esp_after) - i128::from(self.expected_esp)
    }
}

impl std::fmt::Display for Win32StackMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let abi = self.abi;
        write!(
            f,
            "{abi:?}: the callee left ESP at {:#x} but this call's frame requires {:#x} — entry \
             ESP {:#x}, plus {SLOT} bytes of return address, plus the {} bytes of argument area \
             the callee was expected to pop. The difference is {} bytes. Under a callee-pop \
             convention the `ret imm16` in the callee's own bytes is the *compiler's* view of \
             the argument-area size, so a disagreement here means this call marshalled a \
             different number of bytes than the callee was compiled to read — which no return \
             value can show, and which leaves the guest's stack pointer wrong from here on",
            self.esp_after,
            self.expected_esp,
            self.entry_esp,
            self.expected_callee_pop,
            self.difference(),
        )
    }
}

impl std::error::Error for Win32StackMismatch {}

/// What a 32-bit call left behind, captured the instant the callee returned.
///
/// The three return registers are read *before* anything else touches the
/// engine, because which one holds the answer is a property of the callee's
/// return type and not something the executor can know: EAX for a value up to
/// 32 bits, the EDX:EAX pair for an `__int64` or an 8-byte aggregate, and ST(0)
/// for every `float` and `double` — 32-bit MSVC has no SSE return register.
/// Reading the wrong one is a plausible number rather than an error, so all
/// three are handed back and the caller says which its callee promised.
#[derive(Debug, Clone, PartialEq)]
pub struct Win32CallOutcome {
    /// ESP as the callee saw it on entry.
    pub entry_esp: u64,
    /// ESP once the callee's `ret` had executed.
    pub esp_after: u64,
    /// EAX: the whole answer for a callee returning up to 32 bits, and the low
    /// half of one returning 64.
    pub eax: u32,
    /// EDX: the high half of a [`ReturnKind::InRegisterPair`] return, and
    /// meaningless for any other return type — a `__stdcall` callee is free to
    /// leave whatever it likes here.
    pub edx: u32,
    /// ST(0) narrowed to an `f64`: the answer for a
    /// [`ReturnKind::OnFpuStack`] return.
    pub st0: f64,
    /// The frame this call was built from, including
    /// [`MarshalledWin32Call::expected_callee_pop`].
    pub marshalled: MarshalledWin32Call,
}

impl Win32CallOutcome {
    /// The 64-bit value a callee returning an `__int64` left in EDX:EAX.
    pub fn return_pair(&self) -> u64 {
        u64::from(self.eax) | u64::from(self.edx) << 32
    }

    /// Fail unless ESP moved by exactly the return address plus whatever the
    /// convention says the callee pops.
    ///
    /// See [`FunctionExecutor::execute_win32_function`] for why this is the
    /// gate. The error names both numbers and the difference, because the
    /// difference is the diagnosis: a multiple of four is an argument-count
    /// disagreement, and four itself is usually a `double` given one slot.
    fn check_stack_discipline(&self, abi: Abi) -> std::result::Result<(), Win32StackMismatch> {
        let expected = self.entry_esp + SLOT + self.marshalled.expected_callee_pop;
        if self.esp_after == expected {
            return Ok(());
        }
        Err(Win32StackMismatch {
            abi,
            entry_esp: self.entry_esp,
            esp_after: self.esp_after,
            expected_esp: expected,
            expected_callee_pop: self.marshalled.expected_callee_pop,
        })
    }
}

/// Runs a function inside a captured process and reads the result back.
///
/// Holds the guest — engine, memory and address-space layout, in
/// [`vm_context`](Self::vm_context) — for as long as it lives, so successive
/// calls see each other's writes. [`reset_for_reuse`](Self::reset_for_reuse)
/// is how a caller gets a clean guest without re-reading the dump.
///
/// It starts without limits: a guest that never ends never returns, unless
/// [`set_budget`](Self::set_budget) gave it some. To run code nobody trusts,
/// use `rdex::emulate` (feature `emulate`), which has limits and a cancel.
pub struct FunctionExecutor<'a> {
    /// The guest itself: the engine, its copy-on-write memory over the
    /// process image, and the address-space layout the two were built from.
    ///
    /// Public because reading guest memory back after a call is the normal
    /// thing to do with a result — `executor.vm_context.engine.memory` — and
    /// because [`heap_alloc`](Self::heap_alloc) documents borrowing it
    /// disjointly from [`environment`](Self::environment) as a supported move.
    pub vm_context: VMContext,
    process: &'a dyn ProcessTrait,
    /// The **top** of the guest stack, not its lowest mapped address.
    ///
    /// Named for what a Windows `TEB` calls its stack base, which is the
    /// higher address — the stack grows down from here. `StackBase` in a
    /// minidump's thread record means the same thing, and reading it as a
    /// lower bound is a mistake this crate has recorded before; see
    /// [`AddressSpaceLayout`](crate::AddressSpaceLayout).
    ///
    /// Not a constant. It is the top of the layout's stack band as
    /// `VMContext::new` placed it: `0x7000_0000_0000` for a 64-bit guest whose
    /// process has nothing mapped in the 256 MiB below that (it was
    /// `0x7FFF_F000_0000` until wave 6 task BAND, inside the range Windows
    /// loads DLLs into), and lower when the process does. The same process
    /// gets the same value every time.
    pub stack_base: u64,
    tracer: InstructionTracer,
    fstring_addresses: Vec<u64>,
    symbolizer: Option<Box<dyn Symbolizer>>,
    /// The emulated Windows API layer, once
    /// [`install_windows_environment`](Self::install_windows_environment) has
    /// put one in. Absent by default: a caller who does not ask for it gets the
    /// engine's own behaviour, where a `SYSCALL` is a no-op.
    /// After a failed installation this field can retain partially applied setup
    /// for retry. Its presence does not establish readiness.
    pub environment: Option<WindowsEnvironment>,
    /// The opt-in zero-page responder for pages the dump never captured.
    /// Disabled until [`enable_zero_fill`](Self::enable_zero_fill) turns it on,
    /// and [`disable_zero_fill`](Self::disable_zero_fill) turns it back off.
    pub zero_fill: ZeroPageFiller,
    /// Where the last call's returned aggregate was left, and how big it is —
    /// `None` unless that call was made with
    /// [`ReturnKind::ViaHiddenPointer`]. Read it back with
    /// [`read_return_struct`](Self::read_return_struct).
    return_slot: Option<(u64, usize)>,
    require_masked_simd: bool,
}

impl<'a> FunctionExecutor<'a> {
    /// Require all six guest MXCSR exceptions to remain masked at instruction
    /// admission. Default is false. Applies to fixed, variadic, Win32 and same-engine
    /// nested runs; refusal is downcastable to [`crate::MaskedSimdRunError`].
    /// This refuses an unsupported profile, not an architectural SIMD trap.
    pub fn set_require_masked_simd(&mut self, required: bool) {
        self.require_masked_simd = required;
    }
    /// Whether function execution uses the masked SIMD profile.
    pub fn requires_masked_simd(&self) -> bool {
        self.require_masked_simd
    }

    /// Atomically replace absolute engine ceilings. The executor begins with
    /// no ceilings. Calls, nested guest runs and later invocations share the
    /// same ledgers; a failed replacement does not replenish any resource.
    pub fn set_budget(&mut self, budget: crate::Budget) -> Result<()> {
        Ok(self.vm_context.engine.set_budget(budget)?)
    }
    /// The effective policy of this executor's actual engine and backing.
    pub fn budget(&self) -> crate::Budget {
        self.vm_context.engine.budget()
    }
    /// Remove ceilings without resetting measurements.
    pub fn clear_budget(&mut self) -> Result<()> {
        Ok(self.vm_context.engine.clear_budget()?)
    }
    /// Measured usage, including guest work before the first policy was set.
    pub fn budget_spent(&self) -> Result<crate::BudgetSpent> {
        Ok(self.vm_context.engine.budget_spent()?)
    }
    /// True if execution must continue on a fresh worker, not by repeating
    /// an externally observable operation on this one.
    pub fn requires_discard(&self) -> bool {
        self.vm_context.engine.requires_discard()
    }

    /// Bytes left unused between the top of the mapped stack and this
    /// executor's call site: one page.
    ///
    /// Slack, deliberately. Nothing this crate writes goes above RSP, but a
    /// guest routine that pokes above the stack pointer — a red-zone-style
    /// scratch write, a debugger stub, a `push` inside an interrupt frame the
    /// dump was taken in the middle of — would otherwise land outside the
    /// mapping and fault for a reason that has nothing to do with the call
    /// under test. A page is the granularity the mapping is made in, so it
    /// costs nothing smaller.
    const CALL_SITE_HEADROOM: u64 = 0x1000;

    /// Build a guest over `process` and map its stack, ready to be called
    /// into.
    ///
    /// Fails for an architecture that cannot be executed — see
    /// [`ProcessArchitecture::pointer_width_bits`] — rather than proceeding
    /// with a layout that would truncate every address.
    pub fn new(process: &'a dyn ProcessTrait) -> Result<Self> {
        let vm_context = VMContext::new(process)?;
        // The stack's address is the layout's, not a constant here: a 32-bit
        // guest cannot reach a 64-bit stack at all, and the failure would be a
        // truncated stack pointer rather than a refusal. And it is the layout
        // `VMContext::new` placed against the process's memory, so a process
        // holding the preferred band gets a stack beside it rather than a
        // refusal (wave 6 task BAND).
        let stack_base = vm_context.layout.stack_top();
        let tracer = InstructionTracer::new(false);

        let mut executor = FunctionExecutor {
            vm_context,
            process,
            stack_base,
            tracer,
            fstring_addresses: Vec::new(),
            symbolizer: None,
            environment: None,
            zero_fill: ZeroPageFiller::new(),
            return_slot: None,
            require_masked_simd: false,
        };

        executor.setup_stack()?;
        Ok(executor)
    }

    /// Give the guest an emulated Windows to call into.
    ///
    /// Reserves the API trampoline page, maps a heap, and registers the default
    /// API set against this executor's engine, then leaves the environment in
    /// place so the caller can register or declare more imports before running
    /// anything. Idempotent: calling it twice returns the same environment.
    ///
    /// Nothing about this happens implicitly. Without it a `SYSCALL` stays the
    /// engine's no-op and there are no emulated imports, which is the behaviour
    /// every existing caller already has.
    ///
    /// # The process's handle table is seeded here, and one bad entry fails the install
    ///
    /// On the first install the emulated object table is seeded from
    /// [`ProcessTrait::handles`] — a dump's `HandleDataStream`, empty for
    /// every other source — through
    /// [`WindowsEnvironment::seed_handles_from`], and an entry that table
    /// cannot bind (a sentinel value, one at or above
    /// [`FIRST_OBJECT_HANDLE`](crate::winapi::FIRST_OBJECT_HANDLE), a value
    /// listed twice) is an **error from this call**, naming the entry, rather
    /// than a handle quietly left out. Fail-loud is the deliberate choice: a
    /// skipped entry would make the guest's next use of that value the
    /// "handle from nowhere" stop, far from the cause and with the dump's
    /// own record of it discarded, whereas every such entry is one no
    /// `dbghelp` table produces — so the error is a finding about the dump,
    /// and the loader has still loaded it (the wave-3 ruling is about the
    /// loader; this is the environment, which the caller asked for).
    pub fn install_windows_environment(&mut self) -> Result<&mut WindowsEnvironment> {
        if self.environment.is_none() {
            // In the executor's own layout, so the environment's stack band is
            // the one `VMContext::new` placed and this executor mapped.
            let mut environment =
                WindowsEnvironment::from_process_in_layout(self.process, &self.vm_context.layout)?;
            // The dumped process's own handles, bound at the values it held
            // them, so a HANDLE the dump's memory carries resolves to an
            // object of its kind and name rather than to "a handle this
            // environment never issued". Empty for every source that is not a
            // dump with a handle table, which seeds nothing and changes
            // nothing. Once, here, on the first install: the environment is
            // built once, and a second seed would find every value taken.
            environment.seed_handles_from(&self.process.handles())?;
            self.environment = Some(environment);
        }

        let environment = self
            .environment
            .as_mut()
            .expect("the environment was just installed");
        // `install` republishes `PEB.ProcessHeap` as the heap it installed
        // (H10 fix round 1: it used to be done here, which left a caller who
        // installs an environment from `WindowsEnvironment::from_process`
        // itself with a stale field), and adopts into its layout wherever
        // install's retry had to move the heap or the trampolines.
        environment.install(&mut self.vm_context.engine)?;
        // One statement of where the bands are: the executor's layout follows
        // the environment's, which differs only if the retry moved something.
        self.vm_context.layout = *environment.layout();

        Ok(self
            .environment
            .as_mut()
            .expect("the environment was just installed"))
    }

    /// The installed or caller-configured Windows layer. A partially installed
    /// layer is retained for retry, but is not exposed here as usable.
    pub fn windows_environment(&mut self) -> Option<&mut WindowsEnvironment> {
        self.environment
            .as_mut()
            .filter(|env| !env.install_incomplete())
    }

    fn check_environment_install(&self) -> Result<()> {
        if self
            .environment
            .as_ref()
            .is_some_and(WindowsEnvironment::install_incomplete)
        {
            return Err(IncompleteEnvironmentInstall.into());
        }
        Ok(())
    }

    /// Answer a read or write of a page the dump never captured with a zeroed
    /// page instead of failing the run.
    ///
    /// Off by default, and deliberately so: the alternative to failing is
    /// inventing data the process never had. Every page invented while this is
    /// on is recorded and readable back through
    /// [`synthesized_pages`](Self::synthesized_pages), and any result that
    /// depends on one should be reported as resting on invented zeroes.
    ///
    /// `captured_ranges` are the `(start, end)` spans the backing really holds,
    /// and let the filler record a refusal on a whole page even when only a
    /// window was captured. The minidump backing also refuses overlapping
    /// maps, but a failed map is not a captured-range policy diagnostic.
    ///
    /// Most callers want
    /// [`enable_zero_fill_from_process`](Self::enable_zero_fill_from_process),
    /// which asks the process for its own ranges. This explicit form stays for
    /// the case that one cannot serve: a backing whose captured ranges the
    /// [`ProcessTrait`] does not know — a hand-built `OwnedMemory`, or a
    /// process implementation whose `captured_ranges` is still the empty
    /// default. Pass an empty iterator only for a backing that genuinely has no
    /// captured ranges to declare.
    pub fn enable_zero_fill(&mut self, captured_ranges: impl IntoIterator<Item = (u64, u64)>) {
        self.zero_fill.set_captured_ranges(captured_ranges);
        self.zero_fill.set_enabled(true);
    }

    /// Turn the zero-page responder on with the captured ranges this
    /// executor's own process reports.
    ///
    /// Same guarantees and the same warning as
    /// [`enable_zero_fill`](Self::enable_zero_fill) — the ranges are simply
    /// fetched rather than demanded. For a `MinidumpLoader` they are exactly
    /// `MinidumpMemory::memory_ranges`, so this is what a minidump caller
    /// should use.
    ///
    /// One caveat worth knowing: a [`ProcessTrait`] implementation that has not
    /// overridden [`captured_ranges`](ProcessTrait::captured_ranges) returns
    /// the empty default. The filler cannot record policy refusals for ranges
    /// it was not given. For such a source, supply the known extents explicitly.
    pub fn enable_zero_fill_from_process(&mut self) {
        let captured_ranges = self.process.captured_ranges();
        self.enable_zero_fill(captured_ranges);
    }

    /// Whether the memory permissions behind this executor are guessed rather
    /// than recorded — see
    /// [`ProcessTrait::protections_are_synthetic`]. `true` means no conclusion
    /// about what a page was allowed to do is worth drawing.
    pub fn protections_are_synthetic(&self) -> bool {
        self.process.protections_are_synthetic()
    }

    /// Whether the TEB behind this executor was built rather than captured —
    /// see [`ProcessTrait::teb_is_synthetic`]. `true` for a process loaded from
    /// a PE file, where the `ClientId` is invented, the stack bounds are zero,
    /// and the PEB is the one [`synthetic_peb`](Self::synthetic_peb) describes.
    pub fn teb_is_synthetic(&self) -> bool {
        self.process.teb_is_synthetic()
    }

    /// What this executor's TEB — the one `VMContext` hung FS (x86) or GS
    /// (x86-64) off — is noted for: `PE0180` (`teb-unverified`, a note) when
    /// the process proves it only at the
    /// [`Unverified`](crate::teb_worlds::TebProof::Unverified) tier (a dump
    /// that carries no TEB page: the thread list's address, by the standard
    /// writers' convention); empty for every other tier and for a process
    /// that builds its own TEB. Task PEB-TEB64 fix round 1: an unverified
    /// TEB is never used silently.
    pub fn teb_notes(&self) -> crate::diagnostics::Diagnostics {
        let mut notes = crate::diagnostics::Diagnostics::new();
        if let Ok(Some(proven)) = self.process.teb_proof()
            && let Some(note) = proven.unverified_note()
        {
            notes.push(note);
        }
        notes
    }

    /// The account of the synthetic PEB behind this executor, or `None` when
    /// the PEB is a real one out of a dump.
    ///
    /// `Some` is the *complete* list of what is modelled and what is refused —
    /// see [`crate::peb`] — so a caller reporting a result that rested on a PEB
    /// field can say which fields those were. Every field not listed there
    /// fails the run rather than being read, so there is no third category to
    /// report.
    pub fn synthetic_peb(&self) -> Option<crate::peb::SyntheticPeb> {
        self.process.synthetic_peb()
    }

    /// The individual `(base_address, size)` ranges whose permission was
    /// guessed — see [`ProcessTrait::guessed_protection_regions`].
    pub fn guessed_protection_regions(&self) -> Vec<(u64, usize)> {
        self.process.guessed_protection_regions()
    }

    /// Go back to failing the run on a page the dump never captured.
    pub fn disable_zero_fill(&mut self) {
        self.zero_fill.set_enabled(false);
    }

    /// Whether the zero-page responder is on.
    pub fn is_zero_fill_enabled(&self) -> bool {
        self.zero_fill.is_enabled()
    }

    /// Every page the zero-page responder invented, as `(page_base, size)`.
    pub fn synthesized_pages(&self) -> &[(u64, usize)] {
        self.zero_fill.synthesized_pages()
    }

    /// Every page base the responder refused because it overlaps a captured
    /// range. A non-empty list means a fault hit bytes the dump really has,
    /// which usually points at something else being wrong.
    pub fn declined_pages(&self) -> &[u64] {
        self.zero_fill.declined_pages()
    }

    /// [`new`](Self::new), plus a symbolizer so trace lines carry
    /// `module!function+0x…` instead of a bare address.
    ///
    /// The symbolizer is consulted only while tracing, so installing one costs
    /// nothing on a run with tracing off.
    pub fn new_with_symbolizer(
        process: &'a dyn ProcessTrait,
        symbolizer: Box<dyn Symbolizer>,
    ) -> Result<Self> {
        let mut executor = Self::new(process)?;
        executor.symbolizer = Some(symbolizer);
        Ok(executor)
    }

    /// Map the stack and put RSP where a Microsoft x64 *call site* would have
    /// it: 16-byte aligned, one page below the top of the mapped region.
    ///
    /// `setup_fastcall` builds the callee's entry frame downwards from here and
    /// re-establishes the entry invariant `RSP % 16 == 8` itself, so the only
    /// thing this has to get right is that RSP starts inside the mapping with
    /// the alignment the ABI specifies at a call site. The page of headroom
    /// above RSP is slack for anything that pokes above the stack pointer.
    fn setup_stack(&mut self) -> Result<()> {
        let stack_size = self.vm_context.layout.stack().size;
        self.vm_context.setup_stack(self.stack_base, stack_size)?;
        self.reset_call_stack();
        Ok(())
    }

    /// Put RSP back where this executor's own call site is, without touching
    /// the stack mapping or anything else in the engine.
    ///
    /// The one caller that needs this is "restore a dumped thread, then call a
    /// function into it". [`apply_thread_context`](crate::apply_thread_context)
    /// faithfully overwrites RSP with the dumped thread's stack pointer, which
    /// points into the dump's own stack — not into the region this executor
    /// mapped, and not at a frame this call may overwrite. Before Stage 2 the
    /// only way through was to read RSP off the engine before applying the
    /// context and write it back afterwards, because the arithmetic lived in
    /// the private `setup_stack`. Now the value is computed here and
    /// `setup_stack` delegates, so there is exactly one definition of "where a
    /// call starts" and no caller has to keep a copy of it.
    ///
    /// The alignment half of that rule lives one level further out still, in
    /// [`call_site_rsp`], because a caller
    /// outside this type did keep a copy of it and dropped the `& !0xf` from
    /// it — `remu64-tui`, whose headroom is a config-file field and so need not
    /// be a multiple of 16.
    ///
    /// Applying the dumped context first and calling this second is the right
    /// order: everything else the context carries (the callee-saved registers,
    /// RFLAGS, the XMM file, MXCSR) is what the call should run under, and only
    /// RSP has to be taken back.
    ///
    /// This does *not* re-map or clear the stack — the bytes already written to
    /// it stay written. For a full teardown use
    /// [`reset_for_reuse`](Self::reset_for_reuse).
    pub fn reset_call_stack(&mut self) {
        let rsp = call_site_rsp(self.stack_base, Self::CALL_SITE_HEADROOM);
        self.vm_context.engine.reg_write(Register::RSP, rsp);
    }

    /// Call `function_address` with `args`, for a callee that returns its value
    /// in a register.
    ///
    /// At 32 bits this convenience method accepts only an empty argument list and
    /// builds the same frame as a zero-argument [`Abi::Cdecl32`] call. Arguments
    /// (including `this`) require [`execute_win32_function`](Self::execute_win32_function)
    /// with an explicit ABI rather than an inferred Win64 register assignment.
    ///
    /// A callee returning an aggregate wider than a register needs
    /// [`execute_function_with_return`](Self::execute_function_with_return):
    /// Win64 gives such a call a hidden pointer argument, and calling it this
    /// way puts every declared argument one register too far left.
    pub fn execute_function(
        &mut self,
        function_address: u64,
        args: Vec<ArgumentType>,
    ) -> Result<()> {
        self.execute_function_with_return(function_address, args, ReturnKind::InRegister)
    }

    /// Call `function_address` with `args`, stating how the callee returns.
    ///
    /// The x86 compatibility path accepts only no arguments and
    /// [`ReturnKind::InRegister`]. Hidden-pointer, register-pair and x87 returns
    /// require [`execute_win32_function`](Self::execute_win32_function), whose
    /// explicit ABI and [`Win32CallOutcome`] describe the 32-bit call boundary.
    ///
    /// For [`ReturnKind::ViaHiddenPointer`] this allocates the return block in
    /// guest memory, passes its address as the hidden first argument, and
    /// leaves it addressable through
    /// [`read_return_struct`](Self::read_return_struct) after normal completion.
    /// A clean stop is a [`FunctionStoppedEarly`] error. Use
    /// [`execute_function_with_return_outcome`](Self::execute_function_with_return_outcome)
    /// to handle it explicitly without converting it into an error.
    pub fn execute_function_with_return(
        &mut self,
        function_address: u64,
        args: Vec<ArgumentType>,
        return_kind: ReturnKind,
    ) -> Result<()> {
        self.execute_fixed_call(function_address, args, return_kind, true)?
            .require_return()
            .map_err(Into::into)
    }

    /// Call a fixed-argument function and report whether it reached its return
    /// address. Hidden result and output-string addresses are not published
    /// on a stopped run. For an explicit Win32 ABI, use
    /// [`execute_win32_function_with_outcome`](Self::execute_win32_function_with_outcome).
    pub fn execute_function_with_return_outcome(
        &mut self,
        function_address: u64,
        args: Vec<ArgumentType>,
        return_kind: ReturnKind,
    ) -> Result<FunctionCallOutcome<()>> {
        self.execute_fixed_call(function_address, args, return_kind, false)
    }

    fn execute_fixed_call(
        &mut self,
        function_address: u64,
        args: Vec<ArgumentType>,
        return_kind: ReturnKind,
        trace_win32_summary: bool,
    ) -> Result<FunctionCallOutcome<()>> {
        if self.vm_context.architecture() == ProcessArchitecture::X86 {
            // All four 32-bit conventions agree on the no-argument frame.
            // Refuse any other signature before changing registers or memory.
            Self::check_x86_compatibility_args(&args, return_kind)?;
            return self
                .execute_win32_function_inner(
                    function_address,
                    Abi::Cdecl32,
                    vec![],
                    return_kind,
                    trace_win32_summary,
                )
                .map(completion_only);
        }

        self.execute_win64_frame(function_address, Win64Arguments::Fixed(args), return_kind)
            .map(completion_only)
    }

    /// Call a fixed-argument Win64 function and hand back its return registers
    /// **only if it returned**.
    ///
    /// The Win64 sibling of
    /// [`execute_win32_function_with_outcome`](Self::execute_win32_function_with_outcome):
    /// [`FunctionCallOutcome::ReachedReturnAddress`] carries the
    /// [`Win64ScalarRegisters`] captured the moment the callee reached its
    /// return address, and a clean stop is
    /// [`FunctionCallOutcome::StoppedEarly`] with nothing a caller could
    /// mistake for a return value. [`get_return_value`](Self::get_return_value)
    /// and [`win64_scalar_registers`](Self::win64_scalar_registers) read
    /// whatever the registers hold now, completed call or not; this is the
    /// call whose type says which. Hidden-pointer and output-string addresses
    /// are published as by
    /// [`execute_function_with_return_outcome`](Self::execute_function_with_return_outcome).
    /// Refuses an x86 process before changing the current frame.
    pub fn execute_win64_function_with_registers(
        &mut self,
        function_address: u64,
        args: Vec<ArgumentType>,
        return_kind: ReturnKind,
    ) -> Result<FunctionCallOutcome<Win64ScalarRegisters>> {
        if self.vm_context.architecture() != ProcessArchitecture::X64 {
            bail!(
                "execute_win64_function_with_registers requires a Win64 process; use execute_win32_function_with_outcome for x86"
            );
        }
        self.execute_win64_frame(function_address, Win64Arguments::Fixed(args), return_kind)
    }

    fn check_x86_compatibility_args(args: &[ArgumentType], return_kind: ReturnKind) -> Result<()> {
        if !args.is_empty() || return_kind != ReturnKind::InRegister {
            bail!(
                "an x86 call with {} argument(s) and {return_kind:?} must use execute_win32_function_with_outcome with an explicit 32-bit Abi and Win32Argument values",
                args.len()
            );
        }
        Ok(())
    }

    /// Call a prototyped Microsoft x64 variadic function. Pass the declared
    /// parameters in `named` and only the ellipsis arguments in `tail`.
    /// Floating register arguments are copied to both register banks; a
    /// [`Float32`](ArgumentType::Float32) in the tail is promoted to double,
    /// including when it spills to the stack. Supply integer arguments with
    /// the signedness/value required by the C prototype and default promotions.
    /// Hidden return pointers are inserted by `return_kind`, not by the caller.
    /// Rejects an x86 process before changing the current frame. A clean stop
    /// is a [`FunctionStoppedEarly`] error.
    pub fn execute_win64_variadic_function(
        &mut self,
        function_address: u64,
        named: Vec<ArgumentType>,
        tail: Vec<ArgumentType>,
        return_kind: ReturnKind,
    ) -> Result<()> {
        self.execute_win64_variadic_function_with_outcome(
            function_address,
            named,
            tail,
            return_kind,
        )?
        .require_return()
        .map_err(Into::into)
    }

    /// Variadic Win64 call with an explicit completion outcome; like the
    /// fixed-argument typed call, publishes outputs only on return.
    /// [`execute_win64_variadic_function_with_registers`](Self::execute_win64_variadic_function_with_registers)
    /// also carries the return registers in the completed outcome.
    pub fn execute_win64_variadic_function_with_outcome(
        &mut self,
        function_address: u64,
        named: Vec<ArgumentType>,
        tail: Vec<ArgumentType>,
        return_kind: ReturnKind,
    ) -> Result<FunctionCallOutcome<()>> {
        self.execute_win64_variadic_function_with_registers(
            function_address,
            named,
            tail,
            return_kind,
        )
        .map(completion_only)
    }

    /// The variadic form of
    /// [`execute_win64_function_with_registers`](Self::execute_win64_function_with_registers):
    /// the return registers arrive inside
    /// [`FunctionCallOutcome::ReachedReturnAddress`] and nowhere else.
    pub fn execute_win64_variadic_function_with_registers(
        &mut self,
        function_address: u64,
        named: Vec<ArgumentType>,
        tail: Vec<ArgumentType>,
        return_kind: ReturnKind,
    ) -> Result<FunctionCallOutcome<Win64ScalarRegisters>> {
        if self.vm_context.architecture() != ProcessArchitecture::X64 {
            bail!("execute_win64_variadic_function requires a Win64 process");
        }
        self.execute_win64_frame(
            function_address,
            Win64Arguments::Variadic { named, tail },
            return_kind,
        )
    }

    fn execute_win64_frame(
        &mut self,
        function_address: u64,
        args: Win64Arguments,
        return_kind: ReturnKind,
    ) -> Result<FunctionCallOutcome<Win64ScalarRegisters>> {
        self.check_environment_install()?;
        let return_address = self.vm_context.layout.return_sentinel();

        self.clear_frame_outputs();
        let marshalled = CallingConvention::setup_win64_frame(
            &mut self.vm_context,
            args,
            return_address,
            return_kind,
        )?;

        self.vm_context
            .engine
            .reg_write(Register::RIP, function_address);

        let symbolizer: Option<&mut dyn Symbolizer> = match &mut self.symbolizer {
            Some(symbolizer) => Some(symbolizer.as_mut()),
            None => None,
        };
        let mut hooks = ExecutionHooks::new(self.process, &mut self.tracer, symbolizer)
            .with_zero_fill(&mut self.zero_fill);
        if let Some(environment) = self.environment.as_mut() {
            hooks = hooks.with_environment(environment);
        }

        let end = ExecutionController::execute_guest_with_profile(
            self.require_masked_simd,
            &mut self.vm_context.engine,
            function_address,
            return_address,
            &mut hooks,
        )?;

        if end == RunEnd::Stopped {
            return Ok(FunctionCallOutcome::StoppedEarly {
                rip: self.vm_context.engine.reg_read(Register::RIP),
            });
        }
        // Captured before anything else can touch the engine, as the Win32
        // frame captures EAX, EDX and ST(0).
        let registers = win64_registers_of(&self.vm_context.engine);

        if hooks.tracer.is_enabled() {
            hooks
                .tracer
                .write_call_summary(hooks.instruction_count)
                .map_err(|error| {
                    remu64::EmulatorError::HookError(format!("trace sink: {error}"))
                })?;
        }

        self.fstring_addresses = marshalled.fstring_addresses;
        self.return_slot = match (marshalled.return_slot, return_kind) {
            (Some(address), ReturnKind::ViaHiddenPointer { size }) => Some((address, size)),
            _ => None,
        };
        Ok(FunctionCallOutcome::ReachedReturnAddress(registers))
    }

    /// Call `function_address` under one of the four 32-bit conventions, with
    /// `args` marshalled by [`setup_win32_call`].
    ///
    /// The 32-bit sibling of
    /// [`execute_function_with_return`](Self::execute_function_with_return),
    /// and a sibling for the reason [`crate::win32_call`] gives at length.
    ///
    /// # The ESP check is the gate
    ///
    /// This refuses a call whose ESP did not move by exactly
    /// `4 + expected_callee_pop`, and that refusal is the point of the method
    /// rather than a safety net around it. Three of the four conventions are
    /// **callee-pop**: the callee's own `ret imm16` carries the compiler's
    /// statement of how big the argument area is, fixed when the callee was
    /// compiled and owing nothing to this marshaller. If the two disagree — a
    /// slot too many, a `double` given one slot instead of two, an aggregate
    /// not padded — the *return value is unaffected* and the damage is a guest
    /// ESP wrong by the difference, with the corruption surfacing far from its
    /// cause. Nothing else in a call's result can see that, so it is checked
    /// here, once, for every 32-bit call that reaches its return address. On disagreement the
    /// error can be downcast to [`Win32StackMismatch`]; other execution errors
    /// retain their own causes. A clean stop is [`FunctionStoppedEarly`],
    /// not a stack mismatch.
    pub fn execute_win32_function(
        &mut self,
        function_address: u64,
        abi: Abi,
        args: Vec<Win32Argument>,
        return_kind: ReturnKind,
    ) -> Result<Win32CallOutcome> {
        self.execute_win32_function_with_outcome(function_address, abi, args, return_kind)?
            .require_return()
            .map_err(Into::into)
    }

    /// Like the explicit Win32 call, but a clean stop before the return
    /// sentinel reports the guest RIP rather than attempting an ESP check or
    /// publishing return data from an unfinished frame.
    pub fn execute_win32_function_with_outcome(
        &mut self,
        function_address: u64,
        abi: Abi,
        args: Vec<Win32Argument>,
        return_kind: ReturnKind,
    ) -> Result<FunctionCallOutcome<Win32CallOutcome>> {
        self.execute_win32_function_inner(function_address, abi, args, return_kind, false)
    }

    // Share the complete 32-bit call path, including metadata and ESP checks.
    // The register-only convenience entry retains its per-call trace summary.
    fn execute_win32_function_inner(
        &mut self,
        function_address: u64,
        abi: Abi,
        args: Vec<Win32Argument>,
        return_kind: ReturnKind,
        trace_summary: bool,
    ) -> Result<FunctionCallOutcome<Win32CallOutcome>> {
        let (marshalled, end, instructions) =
            self.run_win32_frame(function_address, abi, args, return_kind)?;
        match end {
            RunEnd::Reached => self
                .finish_win32_frame(
                    marshalled,
                    abi,
                    return_kind,
                    trace_summary.then_some(instructions),
                )
                .map(FunctionCallOutcome::ReachedReturnAddress),
            RunEnd::Stopped => Ok(FunctionCallOutcome::StoppedEarly {
                rip: self.vm_context.engine.reg_read(Register::RIP),
            }),
        }
    }

    fn run_win32_frame(
        &mut self,
        function_address: u64,
        abi: Abi,
        args: Vec<Win32Argument>,
        return_kind: ReturnKind,
    ) -> Result<(MarshalledWin32Call, RunEnd, u64)> {
        if self.vm_context.architecture() != ProcessArchitecture::X86 {
            return Err(anyhow!(
                "execute_win32_function is the 32-bit path, but this executor's guest is {:?}: a \
                 4-byte return address and a callee-pop `ret imm16` are not what a 64-bit callee \
                 does. Use execute_function_with_return",
                self.vm_context.architecture()
            ));
        }

        self.check_environment_install()?;
        let return_address = self.vm_context.layout.return_sentinel();
        self.clear_frame_outputs();
        let marshalled =
            setup_win32_call(&mut self.vm_context, abi, args, return_address, return_kind)?;

        self.vm_context
            .engine
            .reg_write(Register::RIP, function_address);

        let symbolizer: Option<&mut dyn Symbolizer> = match &mut self.symbolizer {
            Some(symbolizer) => Some(symbolizer.as_mut()),
            None => None,
        };
        let mut hooks = ExecutionHooks::new(self.process, &mut self.tracer, symbolizer)
            .with_zero_fill(&mut self.zero_fill);
        if let Some(environment) = self.environment.as_mut() {
            hooks = hooks.with_environment(environment);
        }

        let end = ExecutionController::execute_guest_with_profile(
            self.require_masked_simd,
            &mut self.vm_context.engine,
            function_address,
            return_address,
            &mut hooks,
        )?;
        Ok((marshalled, end, hooks.instruction_count))
    }

    fn finish_win32_frame(
        &mut self,
        marshalled: MarshalledWin32Call,
        abi: Abi,
        return_kind: ReturnKind,
        trace_summary: Option<u64>,
    ) -> Result<Win32CallOutcome> {
        let outcome = Win32CallOutcome {
            entry_esp: marshalled.entry_esp,
            esp_after: self.vm_context.engine.reg_read(Register::ESP),
            eax: self.vm_context.engine.reg_read(Register::EAX) as u32,
            edx: self.vm_context.engine.reg_read(Register::EDX) as u32,
            st0: self.vm_context.engine.cpu.fpu.read_st_f64(0),
            marshalled,
        };
        outcome.check_stack_discipline(abi)?;
        if let Some(instructions) = trace_summary
            && self.tracer.is_enabled()
        {
            self.tracer
                .write_call_summary(instructions)
                .map_err(|error| {
                    remu64::EmulatorError::HookError(format!("trace sink: {error}"))
                })?;
        }
        self.return_slot = match (outcome.marshalled.return_slot, return_kind) {
            (Some(address), ReturnKind::ViaHiddenPointer { size }) => Some((address, size)),
            _ => None,
        };
        Ok(outcome)
    }

    // A new frame may reuse the storage of the last completed call, even
    // when marshalling itself fails. Keep addresses private until success.
    fn clear_frame_outputs(&mut self) {
        self.return_slot = None;
        self.fstring_addresses.clear();
    }

    /// RAX as the last call left it — the Win64 return value.
    ///
    /// For an integer, interpret only the bits defined by the Win64 callee's
    /// declared return type: for example, use `as u32` for a C `uint32_t`.
    /// The unused high bits need not be zero. A hidden-pointer return hands
    /// the whole address back in RAX. **Wrong for a floating-point return**, which
    /// arrives in XMM0, and wrong for every 32-bit call — use
    /// [`Win32CallOutcome`] there, which captures all three candidate
    /// registers because the executor cannot know which one the callee
    /// promised.
    ///
    /// It reads RAX as it is now, whether or not the last call returned: after
    /// a clean stop it is whatever the guest left there. A caller that wants
    /// the type to say whether the value is a return value calls
    /// [`execute_win64_function_with_registers`](Self::execute_win64_function_with_registers),
    /// whose completed outcome carries RAX and XMM0.
    pub fn get_return_value(&self) -> u64 {
        self.vm_context.engine.reg_read(Register::RAX)
    }

    /// Snapshot the current Win64 scalar return registers without changing the VM.
    /// After a successful fixed or variadic call, select the field or floating
    /// view that matches the declared result. Like [`Self::get_return_value`],
    /// this is register inspection, **not** evidence that a callee returned:
    /// after a guest error these are diagnostic registers, not a return value.
    /// [`execute_win64_function_with_registers`](Self::execute_win64_function_with_registers)
    /// hands back the same snapshot, and only inside a completed outcome.
    /// An x86 guest uses a different ABI (see [`Win32CallOutcome`]).
    pub fn win64_scalar_registers(&self) -> Result<Win64ScalarRegisters> {
        if self.vm_context.architecture() != ProcessArchitecture::X64 {
            bail!("Win64 scalar registers require an x64 process");
        }
        Ok(win64_registers_of(&self.vm_context.engine))
    }

    /// Guest address of the block the last call returned its aggregate into, or
    /// `None` before a call, after reset, on a register return, or when a call
    /// that entered marshalling failed. A wrong-entry refusal before frame
    /// preparation leaves the previous call's outputs alone. Registers and
    /// guest memory are not rolled back on error.
    ///
    /// Win64 also requires the callee to hand this same address back in RAX, so
    /// a caller that wants to check the callee honoured the contract can
    /// compare this against [`get_return_value`](Self::get_return_value).
    pub fn return_slot(&self) -> Option<u64> {
        self.return_slot.map(|(address, _)| address)
    }

    /// Read the aggregate returned through the last completed frame's hidden pointer.
    /// An absent aggregate is an error, not an empty value. To reuse existing
    /// storage, see [`Self::read_return_struct_into`].
    pub fn read_return_struct(&self) -> Result<Vec<u8>> {
        let (address, size) = self.current_return_block()?;
        let mut bytes = vec![0u8; size];
        self.read_return_block_at(address, &mut bytes)?;
        Ok(bytes)
    }

    /// Read the current hidden return block into caller-owned storage, without
    /// allocating a result vector. The slice must match the declared aggregate
    /// size exactly (not its padded stack size).
    ///
    /// If there is no published aggregate, or the length is wrong, no guest
    /// read is attempted and `out` is unchanged. After a guest memory error,
    /// discard the contents of `out`: a prefix may already have been copied.
    /// The underlying [`crate::EmulatorError`] remains available for downcasting.
    /// This reads live guest bytes; it does not snapshot the result at return.
    pub fn read_return_struct_into(&self, out: &mut [u8]) -> Result<()> {
        let (address, size) = self.current_return_block()?;
        if out.len() != size {
            bail!("aggregate return requires {size} bytes, got {}", out.len());
        }
        self.read_return_block_at(address, out)
    }

    fn current_return_block(&self) -> Result<(u64, usize)> {
        self.return_slot.ok_or_else(|| {
            anyhow!(
                "there is no current aggregate return block to read; \
                 pass ReturnKind::ViaHiddenPointer to execute_function_with_return for a \
                 callee that returns an aggregate"
            )
        })
    }

    fn read_return_block_at(&self, address: u64, out: &mut [u8]) -> Result<()> {
        self.vm_context
            .engine
            .memory
            .read(address, out)
            .with_context(|| {
                format!(
                    "reading the {}-byte return block at {address:#x}",
                    out.len()
                )
            })
    }

    /// Replace the destination for this executor's text trace, returning the
    /// previous writer (stdout by default). Instruction lines and any per-call
    /// trace summary go to the same destination. Pass the returned writer back
    /// to restore it. This does not flush either writer or change tracing,
    /// full-register display, the instruction count, or guest state.
    ///
    /// A buffered writer may still hold output when returned: call
    /// [`flush`](std::io::Write::flush) on it to observe any write error.
    /// The selected destination survives [`reset_for_reuse`](Self::reset_for_reuse).
    #[must_use = "keep the previous writer to restore or flush it, or explicitly drop it"]
    pub fn replace_trace_output(
        &mut self,
        output: Box<dyn std::io::Write>,
    ) -> Box<dyn std::io::Write> {
        self.tracer.replace_output(output)
    }

    /// Write a line per executed instruction to the selected trace destination.
    /// Off by default. Disassembly follows the engine's current mode; see
    /// [`InstructionTracer::trace_instruction`].
    pub fn enable_tracing(&mut self, enabled: bool) {
        self.tracer.set_enabled(enabled);
    }

    /// Add the general-purpose register dump under each traced line. Does
    /// nothing on its own: [`enable_tracing`](Self::enable_tracing) still has
    /// to be on.
    pub fn enable_full_trace(&mut self, enabled: bool) {
        self.tracer.set_full_trace(enabled);
    }

    /// Instructions the tracer counted, which is **instructions traced, not
    /// instructions executed**: the counter only advances while tracing is
    /// enabled, and [`reset_for_reuse`](Self::reset_for_reuse) does not clear
    /// it, so it accumulates across calls.
    pub fn get_instruction_count(&self) -> usize {
        self.tracer.get_instruction_count()
    }

    /// Re-read every [`FString`] that was passed to the last call, after the
    /// callee has had a chance to fill it in.
    ///
    /// This is the output half of an in/out parameter: the marshaller recorded
    /// where each header landed, and the callee wrote through the header's
    /// data pointer, so the edited characters are only reachable by going back
    /// to the guest. The results are in argument order, and a call with no
    /// `FString` arguments yields an empty vector, as does a failed frame.
    /// Use [`Self::read_fstring_outputs_bounded`] to limit guest-controlled output.
    pub fn read_fstring_outputs(&mut self) -> Result<Vec<FString>> {
        let mut outputs = Vec::new();
        for &addr in &self.fstring_addresses {
            outputs.push(CallingConvention::read_fstring_output(
                &mut self.vm_context.engine,
                addr,
            )?);
        }
        Ok(outputs)
    }

    /// Read the last call's Win64 `FString` outputs in argument order, or
    /// return an error without returning a partial list. `max_total_units` is
    /// shared across outputs and counts initialized UTF-16 code units, not
    /// bytes, capacity, or Unicode scalar values. See [`FString::read_bounded`].
    pub fn read_fstring_outputs_bounded(&self, max_total_units: usize) -> Result<Vec<FString>> {
        let mut remaining = max_total_units;
        self.fstring_addresses
            .iter()
            .map(|&address| {
                let output =
                    FString::read_bounded(&self.vm_context.engine.memory, address, remaining)?;
                remaining -= output.num as usize;
                Ok(output)
            })
            .collect()
    }

    /// Clear the guest memory overlay and rebuild the stack on the same base.
    ///
    /// This is not a fresh CPU: for example, guest MXCSR rounding control is
    /// retained. For an independent job, create a new [`FunctionExecutor`]
    /// on the same process and configure its execution policies and budget.
    ///
    /// The overlay is where the trampoline page, the heap and every synthesized
    /// zero page live, so all three go with it. The environment is therefore
    /// dropped and the filler's record cleared, and a caller that wants an
    /// emulated Windows for the next run must call
    /// [`install_windows_environment`](Self::install_windows_environment)
    /// again. Keeping the old environment would leave it holding addresses that
    /// are no longer mapped and a heap whose blocks no longer exist.
    pub fn reset_for_reuse(&mut self) -> Result<()> {
        self.vm_context.engine.memory.reset_to_base();
        // These addresses and services belonged to the discarded overlay.
        // Invalidate them before the fallible stack rebuild.
        self.clear_frame_outputs();
        self.environment = None;
        self.zero_fill.clear();
        self.setup_stack()
    }

    /// Push raw bytes to the stack and return a pointer to them
    /// Convenience method that delegates to VMContext
    pub fn push_bytes_to_stack(&mut self, data: &[u8]) -> Result<u64> {
        self.vm_context.push_bytes_to_stack(data)
    }

    /// Take a block out of the emulated process heap — the same allocator the
    /// guest's own `HeapAlloc` is serviced by, and the same handle
    /// `GetProcessHeap` hands out.
    ///
    /// The block is zeroed, which is `HEAP_ZERO_MEMORY`: a fresh block
    /// otherwise holds whatever the last owner left, exactly as on Windows, and
    /// a host-side caller reading a result back out of a buffer that was never
    /// zeroed has no reliable terminator to stop at. A caller that wants the
    /// uninitialised behaviour on purpose can still reach
    /// [`environment`](Self::environment) and `vm_context.engine` as the
    /// disjoint fields they are and call `heap.allocate(.., false)` itself.
    ///
    /// Errors if [`install_windows_environment`](Self::install_windows_environment)
    /// has not run — there is no heap before it does — or if the heap region is
    /// exhausted.
    pub fn heap_alloc(&mut self, bytes: u64) -> Result<u64> {
        // Two disjoint field borrows, deliberately. The heap lives in the
        // environment and zeroes the block *through the engine*, and those are
        // separate fields of this struct — so the borrows do not overlap and
        // the compiler can see it. Going through `windows_environment()`
        // instead would borrow all of `self` and leave the engine unreachable
        // for the rest of the expression. Doing the dance here is why callers
        // no longer have to.
        self.check_environment_install()?;
        let environment = self.environment.as_mut().context(
            "install_windows_environment() must run before there is a heap to allocate from",
        )?;
        let engine = &mut self.vm_context.engine;

        environment
            .state_mut()
            .heap
            .allocate(engine, bytes, true)?
            .with_context(|| format!("the emulated process heap could not satisfy {bytes} bytes"))
    }

    /// Return a block [`heap_alloc`](Self::heap_alloc) handed out.
    ///
    /// Unlike the allocation path this needs no engine — the heap's bookkeeping
    /// is host-side — so it is symmetric in shape only, not in why it exists.
    ///
    /// Errors on an address this heap never handed out, or one already freed.
    /// That is a real bug in whatever asked, not something to shrug at, which
    /// is why it is an error rather than a `bool` a caller can drop.
    pub fn heap_free(&mut self, address: u64) -> Result<()> {
        self.check_environment_install()?;
        let environment = self.environment.as_mut().context(
            "install_windows_environment() must run before there is a heap to free a block back to",
        )?;

        if environment.state_mut().heap.free(address) {
            Ok(())
        } else {
            Err(anyhow!(
                "{address:#x} is not a live block of the emulated process heap \
                 (never allocated, or already freed)"
            ))
        }
    }
}

// Here rather than in `pe_imports`, which sits below the executor (task
// ARCH-AUDIT-1): binding writes trampolines into a running guest.
impl FunctionExecutor<'_> {
    /// Give every import of `image` a trampoline and write it into the image's
    /// import address table.
    ///
    /// Must run **after**
    /// [`install_windows_environment`](Self::install_windows_environment) —
    /// there are no trampoline addresses before it — and again after any
    /// [`reset_for_reuse`](Self::reset_for_reuse), which drops both the
    /// environment and the overlay the IAT was written into. Both facts are
    /// argued in [`crate::pe_imports`]'s module header.
    ///
    /// Idempotent: [`WindowsEnvironment::declare`] returns the address a name
    /// already has, so re-binding the same image writes the same values back.
    ///
    /// `image` is the caller's, not this executor's, because a
    /// [`FunctionExecutor`] holds `&dyn ProcessTrait` and cannot ask a trait
    /// object for a `PeImage`. Pass [`PeProcess::image`](crate::PeProcess::image).
    /// Nothing checks that it is the *same* image the executor's process
    /// mapped — it cannot — so passing a different one writes addresses into
    /// wherever that image's IAT would be, which is a caller error the type
    /// system here has no way to refuse.
    pub fn bind_pe_imports(&mut self, image: &PeImage) -> Result<ImportBinding> {
        let imports = read_pe_imports(image)?;
        self.bind_import_list(image, imports)
    }

    /// Like [`Self::bind_pe_imports`], but for the delay-load IAT.
    ///
    /// Optional: Windows normally fills these slots on first use. Call this when
    /// the host wants delay-loaded APIs bound up front (analysis, or images that
    /// skip the delay helper). An image with no delay-load directory binds
    /// nothing and returns an empty [`ImportBinding`].
    pub fn bind_pe_delay_imports(&mut self, image: &PeImage) -> Result<ImportBinding> {
        let imports = read_pe_delay_imports(image)?;
        self.bind_import_list(image, imports)
    }

    /// Shared binder for ordinary and delay-load import lists.
    fn bind_import_list(
        &mut self,
        image: &PeImage,
        imports: Vec<PeImport>,
    ) -> Result<ImportBinding> {
        // The check that replaced "is this AMD64" when X6 lifted the PE32
        // refusal, and it is a **stronger** one: the image's width has to agree
        // with the *guest's*, not with a constant.
        //
        // `image` is the caller's, and this function has no way to prove it is
        // the image the executor's process mapped — the doc comment on
        // [`Self::bind_pe_imports`] says so. But it can prove the two are the
        // same width, and that is the failure that matters: a PE32 image bound
        // in an x64 executor takes its trampolines from the x64 band above
        // 4 GiB, and a PE32+ image bound in a 32-bit one gets a `Mode32` guest
        // calling through 8-byte slots. The first is caught again at the store
        // by `ThunkWidth::encode`, loudly; the second is not caught anywhere
        // else at all.
        let image_architecture = if image.is_64_bit() {
            ProcessArchitecture::X64
        } else {
            ProcessArchitecture::X86
        };
        let guest = self.vm_context.architecture();
        if image_architecture != guest {
            bail!(
                "this image is machine {:#06x} ({image_architecture:?}) and this executor's guest is {guest:?}. Binding across the two would take the trampoline addresses from the {guest:?} address-space layout and store them in {}-byte import slots, which at best refuses at the first slot and at worst writes a plausible address the guest calls",
                image.machine(),
                ThunkWidth::of(image).bytes(),
            );
        }

        let width = ThunkWidth::of(image);
        let base = image.base();

        // Two disjoint field borrows, the same dance `heap_alloc` does and for
        // the same reason: the environment and the engine are separate fields,
        // and going through `windows_environment()` would borrow all of `self`.
        self.check_environment_install()?;
        let environment: &mut WindowsEnvironment = self.environment.as_mut().context(
            "install_windows_environment() must run before there are trampolines to bind imports \
             to — the trampoline region's address is chosen by probing the guest address space \
             when the environment is installed, so it does not exist until then",
        )?;
        let engine = &mut self.vm_context.engine;

        let mut entries = Vec::with_capacity(imports.len());
        for import in imports {
            let name = import.trampoline_name();

            // `declare` reserves a slot without a handler and returns the
            // existing address if the name already has one, so a shimmed import
            // keeps its handler and an unshimmed one gets a real address to
            // fail at. This one call is the "every import gets a trampoline"
            // rule.
            let trampoline = environment
                .declare(&name)
                .with_context(|| format!("reserving a trampoline for `{name}`"))?;
            let implemented = environment.is_implemented(&name);
            environment
                .state_mut()
                .run_records
                .bind_library(trampoline, &import.library);

            let iat_address = base + u64::from(import.iat_rva);
            let bytes = width.encode(trampoline).with_context(|| {
                format!("writing the trampoline for `{name}` into the import address table")
            })?;
            debug_assert_eq!(bytes.len(), width.bytes());

            // `write_code`, not `write`: the IAT normally lives in `.rdata`,
            // which is mapped read-only, and on Windows the loader writes it
            // before the page rights are what the section table asked for. A
            // permission-respecting write would fail on every ordinary image.
            engine
                .memory
                .write_code(iat_address, &bytes)
                .with_context(|| {
                    format!(
                        "writing the import address table slot for `{name}` at {iat_address:#x}"
                    )
                })?;

            entries.push(BoundImport {
                import,
                name,
                iat_address,
                trampoline,
                implemented,
            });
        }

        Ok(ImportBinding { entries })
    }
}
