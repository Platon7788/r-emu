//! A differential oracle for the Microsoft x64 calling convention.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' loader, its dumps, its ABI, its API — and what is being
//! compared is `rdex`'s reading of it. A red case in this file is a
//! **loader / ABI / shim** defect until a *single instruction or short
//! sequence* has been shown to diverge on a bare `remu64::Engine` with no PE
//! and no dump behind it; the instruction oracle for that is
//! `remu64/tests/differential/`, and `docs/CLAIMS.md` draws the line. Fix the
//! machine layer first, and go into `remu64/src/engine` only with that bare
//! reproduction in hand.
//!
//! # Why this exists
//!
//! `remu64`'s instruction semantics are checked against the host CPU
//! (`remu64/tests/differential/`) precisely because a hand-written test is
//! written by someone who shares the implementation's misreadings. The Win64
//! marshalling in [`rdex::CallingConvention::setup_fastcall`] had exactly that
//! problem one level up: it shipped four independent bugs, and the suite
//! written to prove the fix contained a test that wrote its argument to the
//! *call-site* stack slot rather than the *callee-entry* slot and passed
//! anyway. A test that expects `0x28` because the implementation computes
//! `0x28` is not a check, it is a copy.
//!
//! So this file does for the ABI what the instruction oracle does for the ISA:
//! it never names an offset, a register or a slot at all.
//!
//! # The reference
//!
//! `rustc` itself. Each callee below is an ordinary Rust `extern "win64" fn`,
//! so the *compiler* — not the test author, and not `fastcall.rs` — decides
//! where every argument lives. Each case then:
//!
//! 1. calls that function **natively**, straight through its function pointer,
//!    letting `rustc`'s own call sequence place the arguments;
//! 2. lifts the same function's machine code out of this process's `.text` and
//!    runs it **under the emulator**, with the arguments marshalled by
//!    `setup_fastcall` through the real [`rdex::FunctionExecutor::execute_function`]
//!    path;
//! 3. compares the return value bit-for-bit, and — where the signature has an
//!    output buffer — every byte the callee wrote into it.
//!
//! Nothing here derives an expectation from `INTEGER_REGISTERS`,
//! `SSE_REGISTERS`, `SHADOW_SPACE_SIZE` or `FIRST_STACK_ARG_OFFSET`. The
//! expectation is whatever the native run produced. If `setup_fastcall` puts a
//! value anywhere other than where `rustc`'s caller puts it, the identical
//! bytes of callee read a different value and the two runs disagree.
//!
//! # Getting at the callee's machine code
//!
//! By reading this process's own `.text` through the function pointer — the
//! most direct form available, and the one that cannot drift: the bytes the
//! emulator runs are *literally* the bytes the host ran, not a second
//! description of them. Hand-assembling an equivalent body with `iced_x86` was
//! the sanctioned fallback; it was not needed.
//!
//! A function's length is not directly knowable, so [`callee_code`] recovers it
//! by decoding forward from the entry point to the `ret`, and refuses anything
//! it cannot faithfully relocate: a branch, a call, an invalid encoding, a
//! RIP-relative operand, or an absolute-address memory operand. That refusal is
//! the safety net — a callee that a future compiler emits as something other
//! than a straight-line leaf makes this file fail loudly rather than quietly
//! compare two different programs.
//!
//! Staying inside that envelope constrains how the callees are written, and the
//! constraints are not the obvious ones. As measured on the pinned toolchain,
//! in the **debug** profile `cargo test` actually uses:
//!
//! - `u64::rotate_left` and `f64::to_bits` are `#[inline]`, not
//!   `#[inline(always)]`, so they become out-of-line **calls**. `wrapping_mul`,
//!   `wrapping_add` and the shift operators do inline, so the callees mix their
//!   arguments with `wrapping_mul` by distinct odd constants, and reach a
//!   `double`'s bits through [`bits`] rather than `to_bits`.
//! - `+`/`*` on integers carry a debug overflow check, which is a **branch**;
//!   `wrapping_*` and `^` do not.
//! - Dereferencing a **raw pointer** emits the debug null/alignment UB check,
//!   which is a branch into a cold panic path full of RIP-relative operands.
//!   Taking the argument as a **reference** does not: the check happens where
//!   the reference is created, which is the caller. So every by-reference
//!   argument below is `&T`/`&mut T`, and the emulated side simply passes a
//!   guest address for it.
//! - Indexing a fixed-size array by a constant is check-free; indexing a slice
//!   is not.
//! - A `const` **array** is materialised by copying it out of `.rodata`, which
//!   is a RIP-relative `lea` plus a `memcpy` call. A `const` scalar is an
//!   immediate, so the mixing constants below are eight separate scalars.
//!
//! # Host requirements
//!
//! x86-64. **Not** Windows — a deliberate divergence from the task brief, and
//! the reason is that `extern "win64"` is an explicit ABI `rustc` honours on
//! every x86-64 target while nothing here needs an OS service: no JIT page, no
//! `VirtualAlloc`, no kernel32. The native side is a plain Rust call and the
//! emulated side is `remu64`. Gating on Windows as well would switch the oracle
//! off on a host that can run it perfectly well. See [`oracle_check`] for the
//! skip and for `RDEX_REQUIRE_WIN64_ORACLE=1`, which turns the skip into a
//! failure.
//!
//! # How the skip actually works here, and why it is not shaped like `avx.rs`
//!
//! **The `#[cfg(target_arch = "x86_64")]` on `mod oracle` is the skip.** On any
//! other architecture the cases do not exist; on x86-64 every one of them runs,
//! unconditionally. The strict-mode failure is the single
//! `#[cfg(not(target_arch = "x86_64"))]` test below, which is the only thing
//! that can observe a host the module was compiled away on.
//!
//! So no case in `mod oracle` calls [`host_can_run_the_oracle`], and none
//! should. `remu64/tests/differential/avx.rs` opens each case with a runtime
//! guard because AVX is a *runtime* property of the executing CPU: the module
//! compiles either way and the guard genuinely decides something. x86-64 is a
//! *compile-time* property, so the same guard inside a `cfg`-gated module is a
//! condition that is false by construction — a branch that can never be taken,
//! wearing the costume of a check. Nine of them stood here once. In a file
//! whose entire reason for existing is that a test which cannot fail is not a
//! test, they were the worst possible thing to leave lying around for the next
//! person to copy. [`oracle_check`] is still exercised — directly, by the unit
//! tests below, which feed it both answers.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests in this binary have skipped for want of an x86-64 host.
///
/// Nothing reads it at runtime; it exists so a skip is *countable* rather than
/// only an `eprintln!` that `cargo test` swallows for a passing test. The loud
/// alternative is the environment variable on [`oracle_check`].
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether this machine can run the comparisons below at all.
///
/// Only the `cfg(not(target_arch = "x86_64"))` test below calls this, which is
/// why it carries an `allow` for the host builds where nothing does. On an
/// x86-64 host the module-level `#[cfg]` has already decided, and a runtime
/// call would be the always-false condition the module docs describe.
#[cfg_attr(target_arch = "x86_64", allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(target_arch = "x86_64"),
        std::env::var("RDEX_REQUIRE_WIN64_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised by a unit test on an
/// x86-64 host — there is otherwise no way to prove that path works without a
/// machine that genuinely is not one.
///
/// The default (`strict = false`) is a quiet, harmless skip: a contributor on
/// an aarch64 laptop should see clean `ok`s, not spurious red. But a skip and a
/// real pass produce the identical `ok` in `cargo test`'s default output, which
/// stops being harmless the moment something depends on these comparisons
/// having actually run — a change to `setup_fastcall` can only be trusted by
/// this file if this file ran. `RDEX_REQUIRE_WIN64_ORACLE=1` is the opt-in for
/// whoever needs that proof: it turns the skip into a panic naming the test
/// that skipped, instead of a bare `ok`. Same shape, and the same reasoning, as
/// `REMU64_REQUIRE_AVX` in `remu64/tests/differential/avx.rs`.
fn oracle_check(host_is_x86_64: bool, strict: bool) -> bool {
    if host_is_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_WIN64_ORACLE=1 but this host is not x86-64: the Win64 ABI \
             comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not x86-64, so an `extern \"win64\"` callee can be executed \
         neither natively nor under the emulator"
    );
    false
}

/// The path a non-x86-64 host would take with the opt-in set — the one thing
/// this file cannot otherwise prove on an x86-64 machine.
///
/// `ORACLE_SKIPPED` is process-global and `cargo test` runs this binary's tests
/// in parallel, so an exact `before + 1` would race whichever sibling lands
/// between the two reads. `>` is the invariant this call actually owns.
#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

/// The unchanged default: not x86-64, no opt-in, a quiet `false`.
#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

/// The opt-in must never fire on a host that can run the cases.
#[test]
fn an_x86_64_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

/// On a host that cannot run the oracle, the only thing left to check is that
/// the gate says so, rather than the cases silently not existing.
#[cfg(not(target_arch = "x86_64"))]
#[test]
fn the_win64_abi_oracle_needs_an_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not x86-64, so the gate must refuse"
    );
}

#[cfg(target_arch = "x86_64")]
mod oracle {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so
    /// a host the gate says can run the oracle whose comparisons are
    /// nonetheless not compiled is a named build error rather than a binary
    /// that reports `ok` having compared nothing.
    ///
    /// Measured, not feared: adding one false term to this module's
    /// `#[cfg]` took this file from its full comparison count down to the
    /// three `oracle_check` unit tests, and it still reported `ok` with all
    /// twenty-seven strict-mode variables set.
    pub(super) const COMPILED: () = ();
    use anyhow::Result;
    use iced_x86::{
        Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind,
        Register as IcedRegister,
    };
    use rdex::process_trait::VmMemory;
    use rdex::{
        ArgumentType, FName, FString, FunctionExecutor, ModuleInfo, ProcessArchitecture,
        ProcessTrait, ReturnKind,
    };
    use remu64::Register;
    use remu64::memory::{MemoryTrait as _, OwnedMemory, Permission};
    use std::hint::black_box;

    // -----------------------------------------------------------------------
    // Lifting a callee out of this process's `.text`.
    // -----------------------------------------------------------------------

    /// The longest legal x86 instruction. Every read this file makes of its own
    /// `.text` is bounded by this, so the furthest it can ever look past the
    /// callee's final `ret` is 14 bytes — inside the same `.text` mapping the
    /// `ret` itself lives in.
    const MAX_INSN_LEN: usize = 15;

    /// A ceiling on how long a callee may be before this file concludes it has
    /// lost the thread and is decoding whatever followed the function. The
    /// callees below are a few dozen bytes even unoptimised.
    const MAX_CALLEE_BYTES: usize = 512;

    /// Decode the single instruction at `addr` in this process's own text.
    ///
    /// # Safety
    ///
    /// `addr` must be an instruction boundary inside a readable, executable
    /// mapping with at least [`MAX_INSN_LEN`] readable bytes remaining, which
    /// holds for every instruction of a function in this image's `.text`.
    unsafe fn decode_at(addr: usize) -> Instruction {
        let window = unsafe { std::slice::from_raw_parts(addr as *const u8, MAX_INSN_LEN) };
        let mut decoder = Decoder::with_ip(64, window, addr as u64, DecoderOptions::NONE);
        decoder.decode()
    }

    /// Follow a `jmp` thunk to the body it forwards to.
    ///
    /// A debug build behind an incremental linker can hand out the address of a
    /// one-instruction `jmp` thunk rather than the body. Follow at most a
    /// couple of those. (A genuine tail call looks the same, and following it
    /// would still land on the code that does the work.)
    fn resolve_entry(entry: usize) -> usize {
        let mut entry = entry;
        for _ in 0..2 {
            let insn = unsafe { decode_at(entry) };
            if insn.mnemonic() == Mnemonic::Jmp && insn.op0_kind() == OpKind::NearBranch64 {
                entry = insn.near_branch64() as usize;
            } else {
                break;
            }
        }
        entry
    }

    /// The machine code of the callee entered at `entry`, byte for byte as the
    /// host executes it.
    ///
    /// Recovers the length by decoding forward to the `ret`, and rejects
    /// anything that would not mean the same thing at the emulator's load
    /// address: control flow other than the final return, a RIP-relative
    /// operand, an absolute-address operand, or an encoding that does not
    /// decode. What it accepts is position-independent straight-line code,
    /// which is the only kind whose behaviour is identical in the two runs by
    /// construction.
    fn callee_code(entry: usize) -> Vec<u8> {
        let entry = resolve_entry(entry);

        let mut bytes = Vec::new();
        let mut addr = entry;
        loop {
            assert!(
                bytes.len() < MAX_CALLEE_BYTES,
                "no `ret` within {MAX_CALLEE_BYTES} bytes of the callee at {entry:#x}: the \
                 decoder has almost certainly run off the end of the function"
            );

            let insn = unsafe { decode_at(addr) };
            assert!(
                !insn.is_invalid(),
                "undecodable byte at {addr:#x} inside the callee at {entry:#x}"
            );
            reject_position_dependent(&insn, entry);

            let len = insn.len();
            bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(addr as *const u8, len) });

            match insn.flow_control() {
                FlowControl::Next => addr += len,
                FlowControl::Return => break,
                other => panic!(
                    "the callee at {entry:#x} contains {other:?} at {addr:#x} ({insn}); this \
                     oracle can only relocate straight-line leaf code. Rewrite the callee to \
                     avoid whatever produced it — see the module docs for the debug-profile \
                     constructs that do (an overflow check, a raw-pointer UB check, a bounds \
                     check, or a std method that is `#[inline]` rather than \
                     `#[inline(always)]`) — rather than relaxing this"
                ),
            }
        }
        bytes
    }

    /// Refuse an instruction whose meaning depends on *where* it is loaded.
    ///
    /// The emulator maps the extracted bytes at [`CODE`], not at the address
    /// they were linked for, so a RIP-relative displacement would name a
    /// different byte in the two runs and an absolute-address operand would
    /// name a host address the guest has never mapped. Both are silently wrong
    /// answers if they slip through, which is why they are checked rather than
    /// assumed away.
    fn reject_position_dependent(insn: &Instruction, entry: usize) {
        assert!(
            !insn.is_ip_rel_memory_operand(),
            "the callee at {entry:#x} has a RIP-relative operand ({insn}); it would name a \
             different byte at the emulator's load address. A floating-point literal in the \
             body is the usual cause — pass the value as an argument instead"
        );
        for index in 0..insn.op_count() {
            if insn.op_kind(index) == OpKind::Memory
                && insn.memory_base() == IcedRegister::None
                && insn.memory_index() == IcedRegister::None
            {
                panic!(
                    "the callee at {entry:#x} addresses an absolute host address ({insn}); the \
                     guest has nothing mapped there"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // The emulated side.
    // -----------------------------------------------------------------------

    /// Where the lifted callee is mapped in the guest. Well away from the stack
    /// the executor maps for itself, and deliberately not the host address the
    /// code was linked at — a case that only passed because the two agreed
    /// would be proving nothing.
    const CODE: u64 = 0x1_4000_0000;

    /// A scratch page for the caller-supplied output buffer.
    const DATA: u64 = 0x1_4100_0000;
    const PAGE: u64 = 0x1000;

    /// A process with no modules and no memory of its own — the lifted callee
    /// and the scratch page are the only things mapped besides the executor's
    /// own stack.
    struct BareProcess;

    impl ProcessTrait for BareProcess {
        fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
            None
        }

        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }

        fn list_modules(&self) -> Vec<ModuleInfo> {
            Vec::new()
        }

        fn find_module_for_address(&self, _address: u64) -> Option<(String, u64, u64)> {
            None
        }

        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }

        fn get_teb_address(&self) -> Result<u64> {
            Ok(0x7fff_0000_0000)
        }

        fn get_architecture(&self) -> ProcessArchitecture {
            ProcessArchitecture::X64
        }
    }

    static PROCESS: BareProcess = BareProcess;

    /// Run the lifted bytes of the callee at `entry` under the emulator, with
    /// `args` marshalled by the real `setup_fastcall` path, and hand back the
    /// executor so the caller can read whatever the callee left behind.
    fn run_under_emulator(entry: usize, args: Vec<ArgumentType>) -> FunctionExecutor<'static> {
        let code = callee_code(entry);
        assert!(
            code.len() as u64 <= PAGE,
            "the lifted callee is {} bytes, which does not fit the page mapped for it",
            code.len()
        );

        let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
        let memory = &mut executor.vm_context.engine.memory;
        memory.map(CODE, PAGE as usize, Permission::ALL).unwrap();
        memory.write(CODE, &code).unwrap();
        memory
            .map(DATA, PAGE as usize, Permission::READ | Permission::WRITE)
            .unwrap();

        executor.execute_function(CODE, args).unwrap();
        executor
    }

    /// As [`run_under_emulator`], but for a callee whose return value the ABI
    /// moves through a caller-allocated slot rather than through a register.
    fn run_under_emulator_returning(
        entry: usize,
        args: Vec<ArgumentType>,
        return_kind: ReturnKind,
    ) -> FunctionExecutor<'static> {
        let code = callee_code(entry);
        assert!(
            code.len() as u64 <= PAGE,
            "the lifted callee is {} bytes, which does not fit the page mapped for it",
            code.len()
        );

        let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
        let memory = &mut executor.vm_context.engine.memory;
        memory.map(CODE, PAGE as usize, Permission::ALL).unwrap();
        memory.write(CODE, &code).unwrap();
        memory
            .map(DATA, PAGE as usize, Permission::READ | Permission::WRITE)
            .unwrap();

        executor
            .execute_function_with_return(CODE, args, return_kind)
            .unwrap();
        executor
    }

    /// The integer return value of the emulated run.
    fn guest_rax(executor: &FunctionExecutor<'_>) -> u64 {
        executor.get_return_value()
    }

    /// The `double` return value of the emulated run, as raw bits so a NaN
    /// payload or a signed zero is compared rather than glossed over.
    fn guest_xmm0_bits(executor: &FunctionExecutor<'_>) -> u64 {
        executor.vm_context.engine.xmm_read(Register::XMM0) as u64
    }

    /// Describe a call **once** and get both renderings of it: the native call,
    /// with `rustc` placing the arguments, and the `Vec<ArgumentType>` the
    /// emulated call marshals. Writing the value list twice is exactly the
    /// drift this oracle exists to remove, so it is written once, here.
    ///
    /// Each value is expanded into both renderings, so it must be a literal or
    /// a constant — anything with a side effect would happen twice.
    macro_rules! both_ways {
        ($callee:ident ( $($kind:ident $value:expr),* $(,)? )) => {{
            let native = $callee( $( both_ways!(@native $kind $value) ),* );
            let args: Vec<ArgumentType> = vec![ $( both_ways!(@guest $kind $value) ),* ];
            (native, args)
        }};
        (@native int $value:expr) => { black_box($value) };
        (@native flt $value:expr) => { black_box($value) };
        (@native flt32 $value:expr) => { black_box($value) };
        // A 32-bit integer argument. Win64 puts it in the low half of the
        // register and leaves the upper half undefined, so the caller picks;
        // this one zero-extends, which is what rustc's caller does too.
        (@native int32 $value:expr) => { black_box($value) };
        (@guest  int32 $value:expr) => { ArgumentType::Integer($value as u64) };
        (@guest  int $value:expr) => { ArgumentType::Integer($value) };
        (@guest  flt $value:expr) => { ArgumentType::Float($value) };
        (@guest  flt32 $value:expr) => { ArgumentType::Float32($value) };
    }

    // -----------------------------------------------------------------------
    // The callees. `rustc` decides where every argument goes.
    // -----------------------------------------------------------------------

    /// A `double`'s bit pattern, without the out-of-line call that
    /// `f64::to_bits` becomes in a debug build (it is `#[inline]`, not
    /// `#[inline(always)]`, and this file's callees must contain no calls).
    /// `transmute` is an intrinsic and inlines at every optimisation level.
    #[allow(
        unnecessary_transmutes,
        reason = "f64::to_bits is exactly this transmute, but as an out-of-line \
                  call in the debug profile, which callee_code must reject"
    )]
    #[inline(always)]
    fn bits(x: f64) -> u64 {
        // SAFETY: f64 and u64 have the same size and every bit pattern of a u64
        // is a valid u64.
        unsafe { core::mem::transmute::<f64, u64>(x) }
    }

    /// A `float`'s bit pattern, zero-extended. Same reasoning as [`bits`]:
    /// `f32::to_bits` is `#[inline]`, not `#[inline(always)]`, so the debug
    /// profile makes it a call, and this file's callees must contain none.
    ///
    /// The zero extension is what makes a `float` case *sharp*: the fold sees
    /// only the 32 bits the ABI actually delivers, so a marshaller that widened
    /// the argument to a `double` and wrote 64 bits of it into the register
    /// produces a different answer here rather than an accidentally equal one.
    #[allow(
        unnecessary_transmutes,
        reason = "f32::to_bits is exactly this transmute, but as an out-of-line \
                  call in the debug profile, which callee_code must reject"
    )]
    #[inline(always)]
    fn bits32(x: f32) -> u64 {
        // SAFETY: f32 and u32 have the same size and every bit pattern of a u32
        // is a valid u32.
        unsafe { core::mem::transmute::<f32, u32>(x) as u64 }
    }

    // Odd multipliers, one per argument *position*. Each callee folds argument
    // `i` in as `arg.wrapping_mul(MIX_i)` and XORs the products, so two
    // arguments that land in each other's slots produce a different answer —
    // which a commutative fold such as a plain sum or XOR would not.
    //
    // `wrapping_mul` rather than `*` because the debug profile's overflow check
    // on `*` is a branch, and `callee_code` cannot relocate one. Eight separate
    // scalars rather than one `[u64; 8]` for a related reason: the debug
    // profile materialises a const array by copying it out of `.rodata`, which
    // is a RIP-relative `lea` (and a `memcpy` call), where a scalar const is
    // just an immediate.
    const MIX_0: u64 = 0x9e37_79b9_7f4a_7c15;
    const MIX_1: u64 = 0xc2b2_ae3d_27d4_eb4f;
    const MIX_2: u64 = 0x1656_67b1_9e37_79f9;
    const MIX_3: u64 = 0xff51_afd7_ed55_8ccd;
    const MIX_4: u64 = 0xc4ce_b9fe_1a85_ec53;
    const MIX_5: u64 = 0xd6e8_feb8_6659_fd93;
    const MIX_6: u64 = 0xa076_1d64_78bd_642f;
    const MIX_7: u64 = 0xe703_7ed1_a0b4_28db;

    /// Four register arguments and an *even* number of stack arguments.
    #[inline(never)]
    extern "win64" fn six_integers(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
        a.wrapping_mul(MIX_0)
            ^ b.wrapping_mul(MIX_1)
            ^ c.wrapping_mul(MIX_2)
            ^ d.wrapping_mul(MIX_3)
            ^ e.wrapping_mul(MIX_4)
            ^ f.wrapping_mul(MIX_5)
    }

    /// An *odd* number of stack arguments — where a frame that pads its slots
    /// to 16 bytes, or pads at the wrong end, comes apart.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    extern "win64" fn seven_integers(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
    ) -> u64 {
        a.wrapping_mul(MIX_0)
            ^ b.wrapping_mul(MIX_1)
            ^ c.wrapping_mul(MIX_2)
            ^ d.wrapping_mul(MIX_3)
            ^ e.wrapping_mul(MIX_4)
            ^ f.wrapping_mul(MIX_5)
            ^ g.wrapping_mul(MIX_6)
    }

    /// The simplest float shape, and the one that fails outright if a `double`
    /// is routed into an integer register. Subtraction, so the two positions
    /// are distinguishable.
    #[inline(never)]
    extern "win64" fn two_doubles(x: f64, y: f64) -> f64 {
        x - y
    }

    /// Six doubles: four in XMM registers, two in stack slots, result returned
    /// in XMM0. No literal appears in the body, because a floating-point
    /// constant would be a RIP-relative load.
    #[inline(never)]
    extern "win64" fn six_doubles(a: f64, b: f64, c: f64, d: f64, e: f64, f: f64) -> f64 {
        a - b * c + d / e - f
    }

    /// Four `float`s, one per SSE argument register. Each is folded through the
    /// mixer for its own *position*, so two floats that land in each other's
    /// registers give a different answer.
    ///
    /// The fold reads the 32 bits the callee actually receives. A `float`
    /// argument delivered as a widened `double` — which is the only thing a
    /// marshaller with no 32-bit carrier can do — puts the low half of an
    /// `f64` mantissa where the number should be, and this disagrees.
    #[inline(never)]
    extern "win64" fn four_floats(a: f32, b: f32, c: f32, d: f32) -> u64 {
        bits32(a).wrapping_mul(MIX_0)
            ^ bits32(b).wrapping_mul(MIX_1)
            ^ bits32(c).wrapping_mul(MIX_2)
            ^ bits32(d).wrapping_mul(MIX_3)
    }

    /// Six `float`s: four in XMM0-3 and two in stack slots. A `float` spilled
    /// to the stack occupies an ordinary 8-byte slot holding its 4-byte
    /// pattern, so this is the half of the rule the registers cannot test.
    #[inline(never)]
    extern "win64" fn six_floats(a: f32, b: f32, c: f32, d: f32, e: f32, f: f32) -> u64 {
        bits32(a).wrapping_mul(MIX_0)
            ^ bits32(b).wrapping_mul(MIX_1)
            ^ bits32(c).wrapping_mul(MIX_2)
            ^ bits32(d).wrapping_mul(MIX_3)
            ^ bits32(e).wrapping_mul(MIX_4)
            ^ bits32(f).wrapping_mul(MIX_5)
    }

    /// `(float, double, float, double)` — adjacent positions in the same
    /// register bank at different widths. Neither may be converted to the
    /// other's width on the way in: XMM1 must hold eight meaningful bytes and
    /// XMM0 four, and a marshaller that treats "float" as one thing gets one
    /// of the two wrong.
    #[inline(never)]
    extern "win64" fn float_double_float_double(a: f32, x: f64, b: f32, y: f64) -> u64 {
        bits32(a).wrapping_mul(MIX_0)
            ^ bits(x).wrapping_mul(MIX_1)
            ^ bits32(b).wrapping_mul(MIX_2)
            ^ bits(y).wrapping_mul(MIX_3)
    }

    /// `(int, double, int, double)` — the positional case. The ABI gives this
    /// RCX, XMM1, R8, XMM3; an implementation walking a separate per-bank
    /// counter would use RCX, XMM0, RDX, XMM1 and get a different answer here.
    ///
    /// Returns `u64` folded from the doubles' *bits*, so the case can pass
    /// hostile values (a NaN with a payload, a negative zero) that arithmetic
    /// would flatten.
    #[inline(never)]
    extern "win64" fn int_double_int_double(a: u64, x: f64, b: u64, y: f64) -> u64 {
        a.wrapping_mul(MIX_0)
            ^ bits(x).wrapping_mul(MIX_1)
            ^ b.wrapping_mul(MIX_2)
            ^ bits(y).wrapping_mul(MIX_3)
    }

    /// Where [`record_every_argument`] writes what it was handed. `#[repr(C)]`
    /// and all-8-byte fields, so it is 56 bytes with no padding and the same
    /// layout on both sides of the comparison.
    #[repr(C)]
    #[derive(Default)]
    struct Recorded {
        a: u64,
        x: f64,
        b: u64,
        y: f64,
        c: u64,
        z: f64,
        d: u64,
    }

    /// The full mixed frame, and the one case with an observable side effect:
    /// every argument after the output reference is stored into a
    /// caller-supplied buffer, so the comparison is 56 bytes of "what did the
    /// callee actually receive" rather than one folded number.
    ///
    /// Eight arguments: `out` and `a` in RCX/RDX, `x` in XMM2, `b` in R9, then
    /// `y`, `c`, `z`, `d` in stack slots — a `double` in a stack slot twice
    /// over, interleaved with integers, so a slot-stride mistake surfaces as a
    /// float where an integer belongs.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    extern "win64" fn record_every_argument(
        out: &mut Recorded,
        a: u64,
        x: f64,
        b: u64,
        y: f64,
        c: u64,
        z: f64,
        d: u64,
    ) -> u64 {
        out.a = a;
        out.x = x;
        out.b = b;
        out.y = y;
        out.c = c;
        out.z = z;
        out.d = d;

        a.wrapping_mul(MIX_1)
            ^ bits(x).wrapping_mul(MIX_2)
            ^ b.wrapping_mul(MIX_3)
            ^ bits(y).wrapping_mul(MIX_4)
            ^ c.wrapping_mul(MIX_5)
            ^ bits(z).wrapping_mul(MIX_6)
            ^ d.wrapping_mul(MIX_7)
    }

    /// Sixteen bytes, so Win64 returns it through a hidden pointer the caller
    /// allocates and passes in RCX — which shifts every declared argument one
    /// register right.
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct Wide16 {
        lo: u64,
        hi: u64,
    }

    /// Twenty-four bytes, and used with five declared arguments so the shift
    /// pushes the fifth off the registers and into the first stack slot. The
    /// hidden pointer and the stack area have to agree about where the frame
    /// starts for this to come out right.
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct Wide24 {
        a: u64,
        b: u64,
        c: u64,
    }

    /// Four bytes, so it comes back **in RAX** and nothing shifts. The half of
    /// the rule a size-only implementation gets wrong in the safe-looking
    /// direction: passing a hidden pointer for this would move both arguments
    /// one register right and quietly produce a wrong answer.
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct Narrow4 {
        v: u32,
    }

    #[inline(never)]
    extern "win64" fn wide16_of_three(a: u64, b: u64, c: u64) -> Wide16 {
        Wide16 {
            lo: a.wrapping_mul(MIX_0) ^ b.wrapping_mul(MIX_1),
            hi: c.wrapping_mul(MIX_2) ^ a.wrapping_mul(MIX_3),
        }
    }

    #[inline(never)]
    extern "win64" fn wide24_of_five(a: u64, b: u64, c: u64, d: u64, e: u64) -> Wide24 {
        Wide24 {
            a: a.wrapping_mul(MIX_0) ^ b.wrapping_mul(MIX_1),
            b: c.wrapping_mul(MIX_2) ^ d.wrapping_mul(MIX_3),
            c: e.wrapping_mul(MIX_4) ^ a.wrapping_mul(MIX_5),
        }
    }

    #[inline(never)]
    extern "win64" fn narrow4_of_two(a: u32, b: u32) -> Narrow4 {
        Narrow4 {
            v: a.wrapping_mul(MIX_0 as u32) ^ b.wrapping_mul(MIX_1 as u32),
        }
    }

    /// Unreal Engine's `FName`, laid out by `rustc` rather than by
    /// `fastcall.rs`. `ArgumentType::FName` is one of the two argument kinds
    /// `setup_fastcall` marshals *itself*, so this compares its idea of the
    /// struct's bytes against a compiler's.
    #[repr(C)]
    struct FNameRepr {
        comparison_index: i32,
        value: i32,
    }

    /// Takes `&FNameRepr` rather than `*const FNameRepr` on purpose: a raw
    /// pointer dereference carries the debug UB check, which is a branch.
    #[inline(never)]
    extern "win64" fn read_fname(name: &FNameRepr, salt: u64) -> u64 {
        // The two fields kept apart in the result, so swapping them fails
        // rather than folding to the same total.
        (((name.comparison_index as u32 as u64) << 32) | (name.value as u32 as u64))
            ^ salt.wrapping_mul(MIX_1)
    }

    /// Unreal Engine's `FString`, again laid out by `rustc`: a pointer at 0, an
    /// `i32 num` at 8, an `i32 max` at 12. The pointer necessarily differs
    /// between the two runs; everything reached *through* it must not.
    ///
    /// `data` is `&[u16; 4]` rather than `*const u16` for the same reason
    /// [`read_fname`] takes a reference — and a fixed-size array indexed by a
    /// constant carries no bounds check, where a slice would.
    #[repr(C)]
    struct FStringRepr<'a> {
        data: &'a [u16; 4],
        num: i32,
        max: i32,
    }

    #[inline(never)]
    extern "win64" fn read_fstring(string: &FStringRepr<'_>) -> u64 {
        ((string.data[0] as u64) << 48)
            | ((string.data[3] as u64) << 32)
            | ((string.num as u32 as u64) << 16)
            | (string.max as u32 as u64)
    }

    // -----------------------------------------------------------------------
    // The cases.
    // -----------------------------------------------------------------------

    #[test]
    fn six_integer_arguments_land_where_rustc_puts_them() {
        let (native, args) = both_ways!(six_integers(
            int 0x0123_4567_89ab_cdef,
            int 0xfedc_ba98_7654_3210,
            int 0x0000_0000_ffff_ffff,
            int 0xffff_ffff_0000_0000,
            int 0xdead_beef_cafe_babe,
            int 0x8000_0000_0000_0001,
        ));

        let executor = run_under_emulator(six_integers as *const () as usize, args);
        assert_eq!(
            guest_rax(&executor),
            native,
            "six integer arguments: the emulated frame delivered something other than what \
             rustc's own call sequence delivered"
        );
    }

    #[test]
    fn seven_integer_arguments_survive_an_odd_stack_argument_count() {
        let (native, args) = both_ways!(seven_integers(
            int 0x1111_1111_1111_1111,
            int 0x2222_2222_2222_2222,
            int 0x4444_4444_4444_4444,
            int 0x8888_8888_8888_8888,
            int 0x0f0f_0f0f_0f0f_0f0f,
            int 0xf0f0_f0f0_f0f0_f0f0,
            int 0x0123_4567_89ab_cdef,
        ));

        let executor = run_under_emulator(seven_integers as *const () as usize, args);
        assert_eq!(
            guest_rax(&executor),
            native,
            "seven integer arguments: three stack slots at an 8-byte stride, and the emulated \
             frame disagreed with rustc's"
        );
    }

    #[test]
    fn two_doubles_travel_in_the_sse_register_bank() {
        let (native, args) = both_ways!(two_doubles(flt 1.5, flt 0.25));

        let executor = run_under_emulator(two_doubles as *const () as usize, args);
        assert_eq!(
            guest_xmm0_bits(&executor),
            native.to_bits(),
            "(double, double): rustc passes these in XMM0/XMM1 and returns in XMM0"
        );
    }

    #[test]
    fn six_doubles_reach_two_stack_slots_as_bit_patterns() {
        // Exactly representable, so the comparison is about placement rather
        // than about rounding.
        let (native, args) = both_ways!(six_doubles(
            flt 1.5, flt 0.25, flt 3.0, flt 7.0, flt 2.0, flt 0.125,
        ));

        let executor = run_under_emulator(six_doubles as *const () as usize, args);
        assert_eq!(
            guest_xmm0_bits(&executor),
            native.to_bits(),
            "a `double` past the fourth argument occupies an ordinary 8-byte stack slot holding \
             its IEEE-754 bit pattern; a slot written from the wrong end, or holding the value \
             converted to an integer, diverges here"
        );
    }

    #[test]
    fn four_floats_travel_as_four_byte_patterns_in_the_sse_registers() {
        // Exactly representable, and each distinct, so a swap between two
        // positions is visible; the mixer is positional, so it would be.
        let (native, args) = both_ways!(four_floats(
            flt32 1.5, flt32 0.25, flt32 -3.0, flt32 7.5,
        ));

        let executor = run_under_emulator(four_floats as *const () as usize, args);
        assert_eq!(
            guest_rax(&executor),
            native,
            "four `float` arguments: rustc puts each one's 4-byte pattern in the low half of \
             XMM0-3, and a marshaller that widens them to `double` writes the wrong 32 bits \
             where the callee reads"
        );
    }

    #[test]
    fn a_float_past_the_fourth_argument_occupies_an_ordinary_stack_slot() {
        // A quiet NaN with a payload and a negative zero, both in *stack*
        // slots: nothing on either path may convert them, and a path that
        // widened them to `double` and back would change these bits.
        let (native, args) = both_ways!(six_floats(
            flt32 1.5,
            flt32 0.25,
            flt32 -3.0,
            flt32 7.5,
            flt32 f32::from_bits(0x7fc0_dead),
            flt32 -0.0,
        ));

        let executor = run_under_emulator(six_floats as *const () as usize, args);
        assert_eq!(
            guest_rax(&executor),
            native,
            "a `float` past the fourth argument gets an 8-byte stack slot holding its 4-byte \
             IEEE-754 pattern; a slot written from the wrong end, or holding the value widened \
             to a `double`, diverges here"
        );
    }

    #[test]
    fn floats_and_doubles_keep_their_own_widths_at_adjacent_positions() {
        let (native, args) = both_ways!(float_double_float_double(
            flt32 f32::from_bits(0x7fc0_dead),
            flt f64::from_bits(0x7ff8_0000_dead_beef),
            flt32 -0.0,
            flt -0.0,
        ));

        let executor = run_under_emulator(float_double_float_double as *const () as usize, args);
        assert_eq!(
            guest_rax(&executor),
            native,
            "(float, double, float, double): the width is the argument's own, not the bank's — \
             XMM0 and XMM2 carry four meaningful bytes each and XMM1 and XMM3 carry eight"
        );
    }

    #[test]
    fn a_sixteen_byte_return_shifts_every_argument_one_register_right() {
        let (native, args) = both_ways!(wide16_of_three(
            int 0x0123_4567_89ab_cdef,
            int 0xfedc_ba98_7654_3210,
            int 0x8000_0000_0000_0001,
        ));

        let executor = run_under_emulator_returning(
            wide16_of_three as *const () as usize,
            args,
            ReturnKind::for_aggregate(size_of::<Wide16>()),
        );

        let slot = executor
            .return_slot()
            .expect("a hidden-pointer call must have allocated a return slot");
        let bytes = executor.read_return_struct().unwrap();

        assert_eq!(
            (
                u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
                u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            ),
            (native.lo, native.hi),
            "a 16-byte return travels through a caller-allocated slot whose address is a \
             hidden first argument in RCX; every declared argument moves one register right, \
             and a marshaller that skips the shift hands the callee its own arguments in the \
             wrong places"
        );
        assert_eq!(
            guest_rax(&executor),
            slot,
            "Win64 requires the callee to return the hidden pointer it was given in RAX"
        );
    }

    #[test]
    fn a_hidden_pointer_pushes_the_fifth_argument_into_the_first_stack_slot() {
        let (native, args) = both_ways!(wide24_of_five(
            int 0x1111_1111_1111_1111,
            int 0x2222_2222_2222_2222,
            int 0x4444_4444_4444_4444,
            int 0x8888_8888_8888_8888,
            int 0x0f0f_0f0f_0f0f_0f0f,
        ));

        let executor = run_under_emulator_returning(
            wide24_of_five as *const () as usize,
            args,
            ReturnKind::for_aggregate(size_of::<Wide24>()),
        );

        let bytes = executor.read_return_struct().unwrap();
        assert_eq!(
            (
                u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
                u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            ),
            (native.a, native.b, native.c),
            "five declared arguments plus a hidden pointer is six: the fifth declared one is \
             pushed off the registers into [RSP+0x28], so the frame has to be one slot larger \
             than the argument count alone suggests"
        );
    }

    #[test]
    fn a_four_byte_return_comes_back_in_rax_and_shifts_nothing() {
        assert_eq!(
            ReturnKind::for_aggregate(size_of::<Narrow4>()),
            ReturnKind::InRegister,
            "Win64 returns an aggregate of exactly 1, 2, 4 or 8 bytes in RAX; classifying this \
             one as indirect would shift the arguments for no reason and corrupt the call"
        );

        let (native, args) = both_ways!(narrow4_of_two(int32 0x0123_4567u32, int32 0x89ab_cdefu32));

        let executor = run_under_emulator_returning(
            narrow4_of_two as *const () as usize,
            args,
            ReturnKind::for_aggregate(size_of::<Narrow4>()),
        );

        assert_eq!(
            guest_rax(&executor) as u32,
            native.v,
            "a 4-byte aggregate is an RAX return, so the two arguments belong in RCX and RDX \
             with no hidden pointer in front of them"
        );
        assert!(
            executor.return_slot().is_none(),
            "an in-register return must not allocate a slot"
        );
    }

    #[test]
    fn a_mixed_signature_picks_registers_by_position() {
        // A quiet NaN with a payload, and a negative zero: both survive the
        // journey intact, and both are values an implementation routing a float
        // through an integer path would mangle.
        let (native, args) = both_ways!(int_double_int_double(
            int 0x0123_4567_89ab_cdef,
            flt f64::from_bits(0x7ff8_0000_dead_beef),
            int 0xfedc_ba98_7654_3210,
            flt -0.0,
        ));

        let executor = run_under_emulator(int_double_int_double as *const () as usize, args);
        assert_eq!(
            guest_rax(&executor),
            native,
            "(int, double, int, double): the register index is the argument's position, so this \
             is RCX, XMM1, R8, XMM3 — not a separate running count per bank"
        );
    }

    #[test]
    fn every_argument_of_a_mixed_eight_argument_frame_arrives_byte_for_byte() {
        const A: u64 = 0x0123_4567_89ab_cdef;
        const B: u64 = 0xfedc_ba98_7654_3210;
        const C: u64 = 0x8000_0000_0000_0001;
        const D: u64 = 0x0000_0000_ffff_ffff;
        const X: f64 = 1.5;
        const Z: f64 = -0.125;

        // A signalling NaN in a *stack* slot: nothing on either path may
        // convert it, and a path that round-tripped it through the x87 stack,
        // or through `value as u64`, would quietly change these bits.
        let y = f64::from_bits(0x7ff0_0000_0000_0001);

        let mut host_out = Recorded::default();
        let native = record_every_argument(
            black_box(&mut host_out),
            black_box(A),
            black_box(X),
            black_box(B),
            black_box(y),
            black_box(C),
            black_box(Z),
            black_box(D),
        );

        let args = vec![
            ArgumentType::Pointer(DATA),
            ArgumentType::Integer(A),
            ArgumentType::Float(X),
            ArgumentType::Integer(B),
            ArgumentType::Float(y),
            ArgumentType::Integer(C),
            ArgumentType::Float(Z),
            ArgumentType::Integer(D),
        ];

        let executor = run_under_emulator(record_every_argument as *const () as usize, args);

        assert_eq!(
            size_of::<Recorded>(),
            56,
            "seven 8-byte fields and no padding is what makes the byte comparison below meaningful"
        );
        let mut guest_out = [0u8; size_of::<Recorded>()];
        executor
            .vm_context
            .engine
            .memory
            .read(DATA, &mut guest_out)
            .unwrap();

        // SAFETY: `Recorded` is `#[repr(C)]`, has no padding, and every byte of
        // it was written by the native call above.
        let host_bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&host_out).cast::<u8>(),
                size_of::<Recorded>(),
            )
        };
        assert_eq!(
            guest_out.as_slice(),
            host_bytes,
            "the callee recorded a different set of arguments under the emulator than it did \
             natively; each 8-byte group is one argument, in order (a, x, b, y, c, z, d)"
        );
        assert_eq!(
            guest_rax(&executor),
            native,
            "the folded witness must agree too, so a buffer that matched by accident of ordering \
             still fails"
        );
    }

    #[test]
    fn an_fname_marshalled_by_reference_matches_a_compiler_laid_out_struct() {
        const COMPARISON_INDEX: i32 = 0x1234_5678;
        // Negative, so a marshaller writing anything other than the two's
        // complement little-endian bytes shows up here.
        const VALUE: i32 = -2;
        const SALT: u64 = 0xdead_beef_cafe_babe;

        let host_name = FNameRepr {
            comparison_index: COMPARISON_INDEX,
            value: VALUE,
        };
        let native = read_fname(black_box(&host_name), SALT);

        let args = vec![
            ArgumentType::FName(FName {
                comparison_index: COMPARISON_INDEX,
                value: VALUE,
            }),
            ArgumentType::Integer(SALT),
        ];

        let executor = run_under_emulator(read_fname as *const () as usize, args);
        assert_eq!(
            guest_rax(&executor),
            native,
            "an `FName` argument is passed by reference, and the 8 bytes `setup_fastcall` writes \
             must be the 8 bytes a `#[repr(C)] struct {{ i32, i32 }}` is"
        );
    }

    #[test]
    fn an_fstring_marshalled_by_reference_matches_a_compiler_laid_out_struct() {
        const NUM: i32 = 4;
        // Deliberately not equal to `num`: a marshaller writing the same value
        // into both fields, or reading one where the other lives, passes when
        // they agree.
        const MAX: i32 = 16;

        let host_chars: [u16; 4] = [b'r' as u16, b'e' as u16, b'm' as u16, b'u' as u16];
        let host_string = FStringRepr {
            data: &host_chars,
            num: NUM,
            max: MAX,
        };
        let native = read_fstring(black_box(&host_string));

        let args = vec![ArgumentType::FString(FString {
            data: Some(host_chars.to_vec()),
            num: NUM,
            max: MAX,
        })];

        let executor = run_under_emulator(read_fstring as *const () as usize, args);
        assert_eq!(
            guest_rax(&executor),
            native,
            "an `FString` argument is a pointer to {{ wchar_t* data @ 0; i32 num @ 8; i32 max @ \
             12 }}, and the wide characters behind the pointer must arrive unchanged"
        );
    }

    // -----------------------------------------------------------------------
    // The extractor checking itself.
    // -----------------------------------------------------------------------

    /// The instruction sequence at `addr` in this process's own text, walked
    /// independently of [`callee_code`]: mnemonic and encoded length, up to and
    /// including the first return.
    ///
    /// Deliberately *not* built by calling `callee_code` and decoding what came
    /// back — that is the thing under test. This walks the host image directly.
    /// Entry resolution ([`resolve_entry`]) is shared, because "which address
    /// is the body" is not what this check is about; everything after it —
    /// where the walk stops, and therefore how many bytes get lifted — is
    /// derived here on its own.
    fn host_instruction_shape(addr: usize) -> Vec<(Mnemonic, usize)> {
        let mut shape = Vec::new();
        let mut addr = resolve_entry(addr);
        loop {
            let insn = unsafe { decode_at(addr) };
            assert!(!insn.is_invalid(), "undecodable byte at {addr:#x}");
            shape.push((insn.mnemonic(), insn.len()));
            match insn.flow_control() {
                FlowControl::Return => break,
                _ => addr += insn.len(),
            }
            assert!(
                shape.len() < MAX_CALLEE_BYTES,
                "no return within {MAX_CALLEE_BYTES} instructions of the callee body at {addr:#x}"
            );
        }
        shape
    }

    /// Everything above rests on `callee_code` lifting the *same* program the
    /// host ran. If it quietly returned something short — a prologue and
    /// nothing else — every case would still be comparing two runs of
    /// something, and might well agree.
    ///
    /// So: re-decode the lifted bytes *at the guest address they will be mapped
    /// at*, and require the resulting instruction sequence — mnemonics and
    /// encoded lengths, in order — to be exactly the sequence a separate walk
    /// of the host image produces from the same entry point. A lift that
    /// stopped early, started late, or landed off an instruction boundary
    /// disagrees here; so does one whose bytes mean something different at
    /// `CODE` than they did where they were linked.
    ///
    /// This replaces an assertion that the last byte was `0xc3`, which could
    /// not fail: `callee_code`'s loop has exactly one non-panicking exit,
    /// `FlowControl::Return`, and appends that instruction's bytes last, so
    /// `0xc3` was guaranteed by the loop's own control flow. (Its `0xc2`
    /// alternative was wrong as well — `ret imm16` is `C2 iw`, so its *last*
    /// byte is the high half of the immediate.)
    #[test]
    fn the_lifted_bytes_are_a_whole_function() {
        for (name, entry) in [
            ("six_integers", six_integers as *const () as usize),
            ("two_doubles", two_doubles as *const () as usize),
            (
                "record_every_argument",
                record_every_argument as *const () as usize,
            ),
            ("read_fstring", read_fstring as *const () as usize),
        ] {
            let code = callee_code(entry);
            assert!(
                code.len() >= 4,
                "{name}: {} bytes is too short to be the body of this function",
                code.len()
            );

            let expected = host_instruction_shape(entry);

            let mut lifted = Vec::new();
            let mut decoder = Decoder::with_ip(64, &code, CODE, DecoderOptions::NONE);
            while decoder.can_decode() {
                let insn = decoder.decode();
                assert!(
                    !insn.is_invalid(),
                    "{name}: the lifted bytes do not decode at {CODE:#x} — byte {} of {} \
                     begins an invalid instruction, so the lift is not aligned to instruction \
                     boundaries",
                    insn.ip() - CODE,
                    code.len()
                );
                lifted.push((insn.mnemonic(), insn.len()));
            }

            assert_eq!(
                lifted,
                expected,
                "{name}: the lifted bytes are not the callee. Decoded at {CODE:#x} they are {} \
                 instruction(s) in {} bytes; the host image holds {} instruction(s) from the \
                 same entry point. A truncated, over-long or misaligned lift means every case \
                 above compared the emulator against a different program than the host ran",
                lifted.len(),
                code.len(),
                expected.len()
            );

            let (last, _) = *lifted.last().unwrap();
            assert!(
                last == Mnemonic::Ret,
                "{name}: the lifted bytes must end at the callee's return, not at {last:?}"
            );
        }
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(target_arch = "x86_64")]
const _: &[()] = &[oracle::COMPILED];
