//! The exception dispatcher against Windows itself: hand-assembled
//! functions with hand-built `RUNTIME_FUNCTION`s, `UNWIND_INFO`s naming
//! `__C_specific_handler` and `SCOPE_TABLE_AMD64`s are registered on the
//! host with `RtlAddFunctionTable` and run natively — the host dispatches
//! the fault over that table, through `ntdll`'s real `__C_specific_handler`,
//! to the fixture's own filters, `__finally` blocks, vectored handlers and
//! unhandled filter — and run under the emulator from the same bytes at the
//! same addresses, where `rdex::winapi::exceptions` dispatches it to the same
//! handlers through its own `__C_specific_handler` shim. What each side's
//! handlers recorded is compared: the record (code, flags, address,
//! parameters), the context (`Rip`, `Rsp`, `ContextFlags`), the establisher
//! frame, the order of filter, handler, `__finally` and vectored-handler
//! invocations, the `GetExceptionCode()` value at the landing pad, and the
//! return value.
//!
//! # The layer this compares
//!
//! The reference is the host's own dispatcher on the host's own CPU. A red
//! case here is a **dispatcher / shim** defect (the record built for a fault,
//! the order of handlers, the scope-table search, the unwind) until a single
//! instruction has been shown to diverge on a bare `remu64::Engine`; the
//! instruction oracle for that is `remu64/tests/differential/`.
//!
//! # What was measured, and where the host overruled the brief
//!
//! - Every row of `record_for_fault`'s mapping: an access violation's
//!   `ExceptionInformation[0]` is 0/1/8 for read/write/fetch with `[1]` the
//!   address; `ud2` and undecodable bytes are `STATUS_ILLEGAL_INSTRUCTION`
//!   with no parameters; `cli` and `in` are `STATUS_PRIVILEGED_INSTRUCTION`;
//!   `div` by zero is `STATUS_INTEGER_DIVIDE_BY_ZERO`; the context's `Rip`
//!   is the faulting instruction for every fault.
//! - `int3` is a trap the kernel reports like a fault: `ExceptionAddress`
//!   **and** the context's `Rip` are on the `int3`, with one parameter (the
//!   controller expected `Rip` past it; measured on the host first, and
//!   the host overruled it).
//! - `RaiseException`'s record carries `EXCEPTION_SOFTWARE_ORIGINATE`; its
//!   `ExceptionAddress` and the context's `Rip` are one value inside
//!   `kernelbase` on the host, and `Rsp` is inside its frames; here the
//!   address is the trampoline's byte (outside the guest's image, as the
//!   host's is), `Rip` the caller's return address and `Rsp` the caller's
//!   (the frame the host has does not exist under the emulator; pinned per
//!   side).
//! - A frame handler that continues an `EXCEPTION_NONCONTINUABLE` exception
//!   is answered with `STATUS_NONCONTINUABLE_EXCEPTION` — flags `0x81`, no
//!   parameters, `ExceptionRecord` `NULL` (it chains to nothing), context
//!   flags `0x10000f` — dispatched to the same handlers; a vectored
//!   handler's continue of the same exception is obeyed.
//! - A `__try` whose last instruction is the faulting `call` — return
//!   address equal to `EndAddress` — is not caught by its own scope, on
//!   either side.
//! - The vectored handlers run before the frame handlers, a `First = 1`
//!   registration runs before an earlier one, and the first
//!   `EXCEPTION_CONTINUE_EXECUTION` wins.
//! - The scope table is searched inner scope first; a `__finally` runs once
//!   with `AbnormalTermination` true, after the filter that chose the
//!   handler and before the landing pad; the landing pad sees
//!   `Rax = ExceptionCode`.
//!
//! # Host requirements
//!
//! Windows on x86-64: the reference is the host's own `RtlDispatchException`,
//! `RtlAddFunctionTable`, `ntdll!__C_specific_handler`, `RaiseException`,
//! `AddVectoredExceptionHandler` and `SetUnhandledExceptionFilter`. The gate
//! is `RDEX_REQUIRE_SEH_ORACLE=1`, which turns the skip into a failure; the
//! unhandled-filter case additionally needs no debugger attached, because a
//! debugger takes an unhandled exception before the process's filter sees
//! it, and says so.

#[cfg(all(windows, target_arch = "x86_64"))]
mod host_span;
#[cfg(all(windows, target_arch = "x86_64"))]
mod seh_fixture;

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(cfg!(all(windows, target_arch = "x86_64")), strict())
}

/// Whether `RDEX_REQUIRE_SEH_ORACLE=1` is set.
fn strict() -> bool {
    std::env::var("RDEX_REQUIRE_SEH_ORACLE").as_deref() == Ok("1")
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that
/// genuinely is Windows. Same shape as `RDEX_REQUIRE_UNWIND_ORACLE`'s.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_SEH_ORACLE=1 but this host is not Windows on x86-64: the exception-dispatch comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its own exception dispatcher cannot be the reference"
    );
    false
}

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

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

/// Set in the child [`an_arena_is_placed_whatever_else_holds_its_preferred_address`]
/// starts.
#[cfg(all(windows, target_arch = "x86_64"))]
const OCCUPY_ROLE_ENV: &str = "RDEX_SEH_ARENA_OCCUPIED_CHILD";

/// **An arena is placed whatever else holds its preferred address** (task
/// FLAKE-ROOT): the same fixed-address arenas as `unwind_host_oracle`'s,
/// whose arena 16 a thread stack took in the HOSTREAD gate (error 487).
/// The child reserves arena 20's preferred address before any arena is
/// placed, then asks for arena 20 and uses it.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn an_arena_is_placed_whatever_else_holds_its_preferred_address() {
    use seh_fixture::{ARENA_FIRST, ARENA_SIZE, ARENA_STRIDE, Arena};
    if !host_can_run_the_oracle() {
        return;
    }
    if std::env::var_os(OCCUPY_ROLE_ENV).is_some() {
        let preferred = ARENA_FIRST + 20 * ARENA_STRIDE;
        if std::env::var_os(seh_fixture::PREFERRED_SQUATTED_ENV).is_some() {
            // A region ASLR placed in the middle of the arena's address,
            // not at its start.
            host_span::squat(
                preferred + 0x20_0000,
                0x10_0000,
                seh_fixture::PREFERRED_SQUATTED_ENV,
            );
        }
        // Held by this child or, where a region already sits in it, by that
        // region: either keeps arena 20 off it (task SEH-PREFERRED-TAKEN-FLAKE).
        let holding = host_span::hold(preferred, ARENA_SIZE as u64);
        host_span::report(&holding.describe("seh arena 20"));
        let arena = Arena::new(20);
        assert_ne!(
            arena.base, preferred,
            "arena 20 sits at its preferred address although the child held it"
        );
        arena.host_fill(arena.base, 16, 0xc3);
        assert_eq!(arena.host_read(arena.base, 1), vec![0xc3]);
        return;
    }
    the_arena_20_child_passes(&[]);
}

/// **An arena is placed when another region already holds part of its
/// preferred address** (task SEH-PREFERRED-TAKEN-FLAKE): the child of the
/// test above asserted that it got arena 20's address for itself, which a
/// region ASLR placed there first would refuse.
/// [`seh_fixture::PREFERRED_SQUATTED_ENV`] places one inside it first.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn an_arena_is_placed_when_another_region_already_holds_part_of_its_preferred_address() {
    if !host_can_run_the_oracle() || std::env::var_os(OCCUPY_ROLE_ENV).is_some() {
        return;
    }
    let text = the_arena_20_child_passes(&[(seh_fixture::PREFERRED_SQUATTED_ENV, "1")]);
    assert!(
        text.contains("is already held by another region"),
        "the squatted child did not report arena 20's address as already held:\n{text}"
    );
}

/// Re-run [`an_arena_is_placed_whatever_else_holds_its_preferred_address`]
/// as its child (with `extra_env`); it must pass. Returns its report (see
/// [`host_span::report`]).
#[cfg(all(windows, target_arch = "x86_64"))]
fn the_arena_20_child_passes(extra_env: &[(&str, &str)]) -> String {
    let report = host_span::ReportFile::new("seh-arena-20");
    let mut command = std::process::Command::new(std::env::current_exe().expect("this binary"));
    command
        .args([
            "an_arena_is_placed_whatever_else_holds_its_preferred_address",
            "--exact",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(OCCUPY_ROLE_ENV, "1")
        .env(host_span::REPORT_ENV, report.path());
    for (name, value) in extra_env {
        command.env(name, value);
    }
    let output = command.output().expect("re-running this binary");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let reported = report.read();
    assert!(
        output.status.success() && text.contains("1 passed"),
        "with arena 20's preferred address taken, the child could not place arena 20 ({}):\n{text}\nits report:\n{reported}",
        output.status
    );
    assert!(
        reported.contains("seh arena 20: the preferred span")
            && (reported.contains("is occupied by us")
                || reported.contains("is already held by another region")),
        "the child did not report who holds arena 20's preferred address:\n{reported}\nits output:\n{text}"
    );
    reported
}

/// **Every case passes with its arena away from its preferred address**
/// (task FLAKE-ROOT): the fallback placement is held to the whole oracle,
/// not to one arena. A re-run of this binary under
/// [`seh_fixture::PREFERRED_TAKEN_ENV`] occupies the preferred span before
/// any arena, so every case runs at an address the host chose. (The first
/// fallback tried, one reservation for all arenas, passed the arena test
/// above and ended this whole run with an access violation in
/// `a_try_ending_on_the_faulting_call_is_not_caught_on_either_side`.)
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn every_case_passes_with_its_arena_away_from_its_preferred_address() {
    if !host_can_run_the_oracle() || std::env::var_os(seh_fixture::PREFERRED_TAKEN_ENV).is_some() {
        return;
    }
    the_oracle_passes_with_its_preferred_span_taken(&[]);
}

/// **Every case passes when another region already holds part of the
/// preferred span** (task SEH-PREFERRED-TAKEN-FLAKE): 2 of 500 children of
/// the test above failed before any case ran, because something ASLR placed
/// already sat in the span the child meant to occupy. That already keeps
/// every arena off its preferred address, which is what the child is for.
/// [`seh_fixture::PREFERRED_SQUATTED_ENV`] reserves strides inside the span
/// as a separate region before the child occupies it.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn every_case_passes_with_its_preferred_span_already_held_by_another_region() {
    if !host_can_run_the_oracle() || std::env::var_os(seh_fixture::PREFERRED_TAKEN_ENV).is_some() {
        return;
    }
    let text = the_oracle_passes_with_its_preferred_span_taken(&[(
        seh_fixture::PREFERRED_SQUATTED_ENV,
        "1",
    )]);
    assert!(
        text.contains("is already held by another region"),
        "the squatted child did not report the span as already held:\n{text}"
    );
}

/// **The walk survives an allocation landing inside a free part between
/// its query and its reservation** (task SEH-PREFERRED-TAKEN-FLAKE, review
/// m1): another thread's allocation can land in the middle of the part the
/// walk just found free, so the part's reservation is refused while the
/// part's first page is still free. The walk must ask again and hold the
/// span, reporting the newcomer as held, and never call the part free.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn the_span_walk_holds_a_span_an_allocation_lands_in_mid_walk() {
    // A span of its own, clear of every arena's: 0x5_0000_0000, 16 MiB.
    const SPAN: u64 = 0x5_0000_0000;
    const SIZE: u64 = 0x100_0000;
    if !host_can_run_the_oracle() {
        return;
    }
    let mut landed = None;
    let holding = host_span::hold_with(SPAN, SIZE, |part| {
        if landed.is_none() && part.end - part.base >= 2 * host_span::GRANULARITY {
            let middle =
                (part.base + (part.end - part.base) / 2).next_multiple_of(host_span::GRANULARITY);
            host_span::squat(middle, host_span::GRANULARITY, "the mid-walk newcomer");
            landed = Some(middle);
        }
    });
    let middle = landed.expect("the walk found a free part to reserve");
    assert!(
        holding
            .others
            .iter()
            .any(|region| region.base <= middle && middle < region.end),
        "the newcomer at {middle:#x} is not reported held: {}",
        holding.describe("mid-walk span")
    );
    // The whole span is held now: nothing in it is free.
    let mut cursor = SPAN;
    while cursor < SPAN + SIZE {
        let region = host_span::query(cursor);
        assert!(
            !region.is_free() || region.end.min(SPAN + SIZE) - cursor < host_span::GRANULARITY,
            "{region} is still free after the walk"
        );
        cursor = region.end;
    }
}

/// Re-run this binary's cases under [`seh_fixture::PREFERRED_TAKEN_ENV`]
/// (and `extra_env`), and hold the run to its intent: it passes, it says
/// who holds the preferred span, and every arena it reports sits outside
/// that span. Returns the child's report (see [`host_span::report`]): its
/// stderr is shared with every case's panic message, which the default hook
/// writes without the lock `eprintln!` holds, so the lines the parent parses
/// come from a file only the child's reporter writes, and a line in it that
/// is none of the three kinds below is a failure.
#[cfg(all(windows, target_arch = "x86_64"))]
fn the_oracle_passes_with_its_preferred_span_taken(extra_env: &[(&str, &str)]) -> String {
    use seh_fixture::{ARENA_FIRST, PREFERRED_SPAN_SIZE};
    let report = host_span::ReportFile::new("seh-preferred-taken");
    let mut command = std::process::Command::new(std::env::current_exe().expect("this binary"));
    command
        .args([
            "--nocapture",
            "--skip",
            "every_case_passes_with_its_arena_away_from_its_preferred_address",
            "--skip",
            "every_case_passes_with_its_preferred_span_already_held_by_another_region",
            "--skip",
            "an_arena_is_placed_",
            "--skip",
            "the_span_walk_",
            "--skip",
            "every_arena_line_reaches_the_parent_whole_",
        ])
        .env(seh_fixture::PREFERRED_TAKEN_ENV, "1")
        .env(host_span::REPORT_ENV, report.path());
    for (name, value) in extra_env {
        command.env(name, value);
    }
    let output = command.output().expect("re-running this binary");
    let output_text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = report.read();
    assert!(
        output.status.success() && output_text.contains(" 0 failed"),
        "with every arena away from its preferred address, the oracle did not pass ({}):\n{output_text}\nits report:\n{text}",
        output.status
    );
    let holder_lines = text
        .lines()
        .filter(|line| line.starts_with("seh arenas: the preferred span "))
        .count();
    assert!(
        holder_lines == 1
            && (text.contains("is occupied by us")
                || text.contains("is already held by another region")),
        "the child did not report who holds the preferred span, once ({}):\n{text}",
        output.status
    );
    let span_end = ARENA_FIRST + PREFERRED_SPAN_SIZE;
    // Every line the child reported is one the parent knows.
    for line in text.lines() {
        assert!(
            line.starts_with("seh arenas: the preferred span ")
                || (line.starts_with("seh arena ")
                    && (line.ends_with(": asked for its arena") || line.contains("it sits at "))),
            "a report line of no known kind: {line:?}\n{text}"
        );
    }
    let index_of = arena_index;
    // Every arena the child asked for, and every one it reports placed away:
    // the same arenas, so that no arena escapes the address check below by
    // not being reported, whatever the child's own assertion does.
    let mut asked: Vec<u64> = text
        .lines()
        .filter(|line| line.ends_with(": asked for its arena"))
        .map(index_of)
        .collect();
    let mut placed_at: Vec<u64> = text
        .lines()
        .filter(|line| line.contains("it sits at "))
        .map(index_of)
        .collect();
    asked.sort_unstable();
    placed_at.sort_unstable();
    assert!(
        !asked.is_empty() && asked == placed_at,
        "the child asked for {} arena(s) {asked:?} but reported {} placed away from their preferred addresses {placed_at:?}:\n{text}",
        asked.len(),
        placed_at.len()
    );
    let mut placed = 0usize;
    for line in text.lines().filter(|line| line.contains("it sits at ")) {
        let hex = line
            .split("it sits at ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|word| word.strip_prefix("0x"))
            .unwrap_or_else(|| panic!("an arena line without an address: {line}"));
        let base = u64::from_str_radix(hex, 16).unwrap_or_else(|error| {
            panic!("an arena line whose address does not parse ({error}): {line}")
        });
        assert!(
            !(ARENA_FIRST..span_end).contains(&base),
            "an arena sits inside the preferred span {ARENA_FIRST:#x}..{span_end:#x}: {line}\n{text}"
        );
        placed += 1;
    }
    assert!(
        placed > 0,
        "the child reported no arena placed away from its preferred address:\n{text}"
    );
    text
}

/// Which arena a "seh arena <index>: ..." line is about; a line without its
/// index is a failure, never skipped.
#[cfg(all(windows, target_arch = "x86_64"))]
fn arena_index(line: &str) -> u64 {
    line.split("seh arena ")
        .nth(1)
        .and_then(|rest| rest.split(':').next())
        .and_then(|index| index.parse().ok())
        .unwrap_or_else(|| panic!("an arena line without its index: {line}"))
}

/// Set in the child of
/// [`every_arena_line_reaches_the_parent_whole_while_another_thread_panics`].
#[cfg(all(windows, target_arch = "x86_64"))]
const LINE_RACE_ROLE_ENV: &str = "RDEX_SEH_ARENA_LINE_RACE_CHILD";

/// How many "asked for its arena" lines that child says.
#[cfg(all(windows, target_arch = "x86_64"))]
const LINE_RACE_LINES: u64 = 2000;

/// **Every arena line reaches the parent whole while another thread
/// panics** (task SEH-PREFERRED-TAKEN-FLAKE, the split line): in a publish
/// gate the preferred-taken child's "seh arena 36: asked for its arena"
/// reached the parent as "36: asked for its arena". The default panic hook
/// writes to the raw stderr without the lock `eprintln!` holds, and
/// `eprintln!` writes a line in pieces; `strict_mode_panics_on_skip` panics
/// on purpose in that same child. The child here says its lines while a
/// second thread panics under `catch_unwind`, and the parent requires every
/// line, each once.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn every_arena_line_reaches_the_parent_whole_while_another_thread_panics() {
    if std::env::var_os(LINE_RACE_ROLE_ENV).is_some() {
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let _ = std::panic::catch_unwind(|| panic!("a panic beside the arena lines"));
                }
            });
            for index in 0..LINE_RACE_LINES {
                seh_fixture::say_asked(index);
            }
            done.store(true, Ordering::Relaxed);
        });
        return;
    }
    if std::env::var_os(seh_fixture::PREFERRED_TAKEN_ENV).is_some() {
        return;
    }
    let report = host_span::ReportFile::new("seh-line-race");
    let output = std::process::Command::new(std::env::current_exe().expect("this binary"))
        .args([
            "every_arena_line_reaches_the_parent_whole_while_another_thread_panics",
            "--exact",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(LINE_RACE_ROLE_ENV, "1")
        .env(host_span::REPORT_ENV, report.path())
        .output()
        .expect("re-running this binary");
    let output_text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success() && output_text.contains("1 passed"),
        "the line-race child did not pass ({})",
        output.status
    );
    let text = report.read();
    let mut asked: Vec<u64> = text
        .lines()
        .map(|line| {
            assert!(
                line.starts_with("seh arena ") && line.ends_with(": asked for its arena"),
                "a report line of no known kind: {line:?}"
            );
            arena_index(line)
        })
        .collect();
    asked.sort_unstable();
    assert_eq!(
        asked,
        (0..LINE_RACE_LINES).collect::<Vec<_>>(),
        "the child said every arena line once"
    );
}

#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_seh_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

// ===========================================================================
// Host-free: a 32-bit guest is dispatched, not refused
// ===========================================================================

/// A 32-bit guest's fault is dispatched over its `FS:[0]` chain (hardening
/// wave 5 task 6; `seh32_host_oracle.rs` compares that walk with a real
/// 32-bit process): with the chain empty — the terminator `PeProcess`
/// writes — the fault is the run's typed `Unhandled` error carrying the
/// x86 record, with no frame walked and the chain named. Until task 6 this
/// test pinned the refusal by name that stood here; the fault is now
/// reported *typed* rather than inside a refusal.
#[test]
fn seh_dispatch_for_a_32_bit_guest_walks_its_fs0_chain() {
    use rdex::process_trait::VmMemory;
    use rdex::winapi::UnhandledException;
    use rdex::{Abi, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait, ReturnKind};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait, OwnedMemory};

    struct Bare32;
    impl ProcessTrait for Bare32 {
        fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
            None
        }
        fn create_memory(&self) -> anyhow::Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> anyhow::Result<u64> {
            Ok(0x7020_0000)
        }
        fn get_architecture(&self) -> ProcessArchitecture {
            ProcessArchitecture::X86
        }
    }
    static PROCESS: Bare32 = Bare32;
    const CODE: u64 = 0x0060_0000;

    let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
    executor.install_windows_environment().unwrap();
    let memory = &mut executor.vm_context.engine.memory;
    memory.map(0x7020_0000, 0x2000, Permission::ALL).unwrap();
    // `NtTib.ExceptionList`: the empty chain.
    memory.write_u32(0x7020_0000, 0xFFFF_FFFF).unwrap();
    memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    // `xor eax, eax; mov [eax], eax; ret`: a write to address zero.
    memory.write(CODE, &[0x31, 0xc0, 0x89, 0x00, 0xc3]).unwrap();

    let error = executor
        .execute_win32_function(CODE, Abi::Cdecl32, vec![], ReturnKind::InRegister)
        .expect_err("a fault in a 32-bit guest nothing handles must fail the run");
    let unhandled = error
        .downcast_ref::<UnhandledException>()
        .unwrap_or_else(|| panic!("the run's error is not an UnhandledException: {error:#}"));
    assert_eq!(
        unhandled.record.code, 0xC000_0005,
        "STATUS_ACCESS_VIOLATION"
    );
    assert_eq!(unhandled.record.address, CODE + 2, "the faulting store");
    assert_eq!(
        unhandled.record.information,
        [1, 0],
        "a write, to address zero"
    );
    assert!(
        unhandled.frames.is_empty(),
        "the chain is empty, so no frame is walked: {:?}",
        unhandled.frames
    );
    let text = error.to_string();
    for needle in [
        "unhandled exception STATUS_ACCESS_VIOLATION (0xc0000005)",
        "0 frame(s) walked",
        "the walk reached the end of the FS:[0] chain after 0 record(s)",
    ] {
        assert!(
            text.contains(needle),
            "the typed error must say `{needle}`; it says: {text}"
        );
    }
    assert!(
        !text.contains("not implemented"),
        "the 32-bit refusal of wave 5 task 3 must be gone: {text}"
    );
}

// ===========================================================================
// The oracle
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It ties this module's `#[cfg]` to the gate that
    /// claims these comparisons are running (see `unwind_host_oracle.rs`).
    pub(super) const COMPILED: () = ();

    use iced_x86::IcedError;
    use iced_x86::code_asm::*;
    use rdex::winapi::UnhandledException;

    use crate::seh_fixture::results::*;
    use crate::seh_fixture::{
        self as fx, Arena, Guest, ModuleBuilder, Recorded, Scope, SynthModule, UNW_FLAG_EHANDLER,
        UNW_FLAG_UHANDLER, guarded_epilogue, guarded_prologue, guarded_unwind_info, host_export,
        log, record_pointers, scope_table, win32,
    };

    const STATUS_BREAKPOINT: u32 = 0x8000_0003;
    const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
    const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
    const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xC000_0094;
    const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;
    const EXCEPTION_SOFTWARE_ORIGINATE: u32 = 0x80;
    /// What the host hands a handler as `ContextFlags` for a hardware
    /// exception: `CONTEXT_FULL | CONTEXT_SEGMENTS | CONTEXT_DEBUG_REGISTERS
    /// | CONTEXT_XSTATE`. Measured 2026-09-18; the first draft assumed the
    /// capture's `0x10000f`.
    const HARDWARE_CONTEXT_FLAGS: u32 = 0x0010_005f;
    /// And for `RaiseException`: the same without the debug registers.
    const SOFTWARE_CONTEXT_FLAGS: u32 = 0x0010_004f;
    const EXCEPTION_EXECUTE_HANDLER: i32 = 1;
    const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
    const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
    /// Both handler flags, as MSVC sets them for a function with `__try`.
    const BOTH_HANDLERS: u8 = UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER;

    // -----------------------------------------------------------------------
    // The pieces
    // -----------------------------------------------------------------------

    /// A guarded function: its entry, the try range, the landing pad and
    /// its end.
    struct Guarded {
        function: u64,
        try_begin: u64,
        try_end: u64,
        landing: u64,
        end: u64,
    }

    /// `f(rcx, rdx, r8, r9)`: the guarded prologue, `body` inside the try
    /// range, a fall-through return of `0x11`, and a landing pad that
    /// records `rax`, logs, and returns 7.
    fn guarded(
        builder: &mut ModuleBuilder<'_>,
        body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Guarded {
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut try_begin = a.create_label();
            let mut try_end = a.create_label();
            let mut landing = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut try_begin)?;
            body(a)?;
            // MSVC never ends a `__try` on a `call`: the return address must
            // fall inside the half-open scope for the frame above a faulting
            // callee to find its handler (measured: without this, the host
            // walks past the frame and the fault into a called reserved page
            // is unhandled).
            a.nop()?;
            a.set_label(&mut try_end)?;
            a.mov(eax, 0x11)?;
            a.jmp(done)?;
            a.set_label(&mut landing)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + LANDING_RAX), rax)?;
            log(a, results, TAG_LANDING)?;
            a.mov(eax, 7)?;
            a.set_label(&mut done)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![try_begin, try_end, landing, end])
        });
        Guarded {
            function,
            try_begin: labels[0],
            try_end: labels[1],
            landing: labels[2],
            end: labels[3],
        }
    }

    /// An `__except` filter: `filter(rcx = EXCEPTION_POINTERS*, rdx =
    /// establisher)` records the pointers and the frame, logs `tag`, and
    /// answers `value`.
    fn filter(builder: &mut ModuleBuilder<'_>, tag: i32, value: i32) -> u64 {
        let results = builder.results();
        let (address, _) = builder.code(|a| {
            log(a, results, tag)?;
            record_pointers(a, results)?;
            a.mov(qword_ptr(rax + ESTABLISHER), rdx)?;
            a.mov(eax, value as u32)?;
            a.ret()?;
            Ok(vec![])
        });
        address
    }

    /// A `__finally`: `finally(rcx = AbnormalTermination, rdx =
    /// establisher)` counts, records both, and logs.
    fn finally(builder: &mut ModuleBuilder<'_>) -> u64 {
        let results = builder.results();
        let (address, _) = builder.code(|a| {
            a.mov(rax, results)?;
            a.inc(qword_ptr(rax + FINALLY_COUNT))?;
            a.mov(qword_ptr(rax + FINALLY_ABNORMAL), rcx)?;
            a.mov(qword_ptr(rax + ESTABLISHER), rdx)?;
            log(a, results, TAG_FINALLY)?;
            a.ret()?;
            Ok(vec![])
        });
        address
    }

    /// What a vectored handler does to the context before continuing.
    #[derive(Debug, Clone, Copy)]
    enum Fix {
        /// Nothing.
        None,
        /// `Rax = value`.
        Rax(u64),
        /// `Rip += 1`.
        AdvanceRip,
        /// `Rip = address`.
        RipTo(u64),
    }

    /// A vectored handler (or the unhandled filter): `handler(rcx =
    /// EXCEPTION_POINTERS*)` answers `EXCEPTION_CONTINUE_SEARCH` unless the
    /// record's code is `code` and — when `inside` is given — its address is
    /// inside that range; then it logs `tag`, records the pointers, counts
    /// a hit, applies `fix`, and answers `answer`.
    fn vectored(
        builder: &mut ModuleBuilder<'_>,
        tag: i32,
        code: u32,
        inside: Option<(u64, u64)>,
        fix: Fix,
        answer: i32,
    ) -> u64 {
        let results = builder.results();
        let (address, _) = builder.code(|a| {
            let mut search = a.create_label();
            a.mov(r8, qword_ptr(rcx))?;
            a.cmp(dword_ptr(r8), code as i32)?;
            a.jne(search)?;
            if let Some((low, high)) = inside {
                a.mov(r10, qword_ptr(r8 + 0x10))?;
                a.mov(rax, low)?;
                a.cmp(r10, rax)?;
                a.jb(search)?;
                a.mov(rax, high)?;
                a.cmp(r10, rax)?;
                a.jae(search)?;
            }
            log(a, results, tag)?;
            record_pointers(a, results)?;
            a.inc(qword_ptr(rax + HITS))?;
            match fix {
                Fix::None => {}
                Fix::Rax(value) => {
                    a.mov(r10, value)?;
                    a.mov(qword_ptr(r9 + 0x78), r10)?;
                }
                Fix::AdvanceRip => {
                    a.add(qword_ptr(r9 + 0xf8), 1)?;
                }
                Fix::RipTo(target) => {
                    a.mov(r10, target)?;
                    a.mov(qword_ptr(r9 + 0xf8), r10)?;
                }
            }
            a.mov(eax, answer as u32)?;
            a.ret()?;
            a.set_label(&mut search)?;
            a.xor(eax, eax)?;
            a.ret()?;
            Ok(vec![])
        });
        address
    }

    /// The faulting instruction sequences the table of hardware faults is
    /// measured on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        WriteNull,
        ReadNull,
        Cli,
        In,
        Ud2,
        InvalidBytes,
        DivZero,
        ReadReserved,
        WriteReserved,
        CallReserved,
        CallNoExec,
        AddReserved,
    }

    impl Fault {
        const ALL: [Fault; 12] = [
            Fault::WriteNull,
            Fault::ReadNull,
            Fault::Cli,
            Fault::In,
            Fault::Ud2,
            Fault::InvalidBytes,
            Fault::DivZero,
            Fault::ReadReserved,
            Fault::WriteReserved,
            Fault::CallReserved,
            Fault::CallNoExec,
            Fault::AddReserved,
        ];

        fn emit(
            self,
            a: &mut CodeAssembler,
            reserved: u64,
            data_page: u64,
        ) -> Result<(), IcedError> {
            match self {
                Fault::WriteNull => {
                    a.xor(ecx, ecx)?;
                    a.mov(dword_ptr(rcx), 1)
                }
                Fault::ReadNull => {
                    a.xor(ecx, ecx)?;
                    a.mov(eax, dword_ptr(rcx))
                }
                Fault::Cli => a.cli(),
                Fault::In => {
                    a.mov(edx, 0x80)?;
                    a.in_(al, dx)
                }
                Fault::Ud2 => a.ud2(),
                Fault::InvalidBytes => {
                    // `06` is `push es`, invalid in 64-bit mode.
                    a.db(&[0x06])
                }
                Fault::DivZero => {
                    a.xor(ecx, ecx)?;
                    a.xor(edx, edx)?;
                    a.mov(eax, 1)?;
                    a.div(ecx)
                }
                Fault::ReadReserved => {
                    a.mov(rcx, reserved + 0x10)?;
                    a.mov(eax, dword_ptr(rcx))
                }
                Fault::WriteReserved => {
                    a.mov(rcx, reserved + 0x20)?;
                    a.mov(dword_ptr(rcx), 1)
                }
                // A read and a write, which is a write to the processor.
                Fault::AddReserved => {
                    a.mov(rcx, reserved + 0x20)?;
                    a.add(dword_ptr(rcx), 1)
                }
                Fault::CallReserved => {
                    a.mov(rax, reserved + 0x30)?;
                    a.call(rax)
                }
                Fault::CallNoExec => {
                    a.mov(rax, data_page)?;
                    a.call(rax)
                }
            }
        }

        /// The host's record, pinned by hand before the emulator is
        /// compared with it: the status, the parameter count, and
        /// `ExceptionInformation[0]` when there is one.
        ///
        /// The `Cli` and `In` rows are also what holds
        /// `record_for_fault`'s reading of the engine's
        /// `FaultsInUserMode` *message* (`(#GP: I/O privilege level)`): the
        /// engine's error carries no fault class, only its string, so a
        /// rename there would demote `cli` to the run's error — and these
        /// two rows would go red. The `InvalidBytes` row holds the `#UD`
        /// reading the same way.
        fn expected(self, reserved: u64, data_page: u64) -> (u32, u32, Option<(u64, u64)>) {
            match self {
                Fault::WriteNull => (STATUS_ACCESS_VIOLATION, 2, Some((1, 0))),
                Fault::ReadNull => (STATUS_ACCESS_VIOLATION, 2, Some((0, 0))),
                Fault::Cli | Fault::In => (STATUS_PRIVILEGED_INSTRUCTION, 0, None),
                Fault::Ud2 | Fault::InvalidBytes => (STATUS_ILLEGAL_INSTRUCTION, 0, None),
                Fault::DivZero => (STATUS_INTEGER_DIVIDE_BY_ZERO, 0, None),
                Fault::ReadReserved => (STATUS_ACCESS_VIOLATION, 2, Some((0, reserved + 0x10))),
                Fault::WriteReserved | Fault::AddReserved => {
                    (STATUS_ACCESS_VIOLATION, 2, Some((1, reserved + 0x20)))
                }
                Fault::CallReserved => (STATUS_ACCESS_VIOLATION, 2, Some((8, reserved + 0x30))),
                Fault::CallNoExec => (STATUS_ACCESS_VIOLATION, 2, Some((8, data_page))),
            }
        }

        /// Whether the faulting `Rip` is the target of the call rather than
        /// the instruction inside the try range.
        fn faults_at_target(self) -> bool {
            matches!(self, Fault::CallReserved | Fault::CallNoExec)
        }
    }

    // -----------------------------------------------------------------------
    // Running both sides
    // -----------------------------------------------------------------------

    /// Run `function(0, 0, 0, 0)` natively, with the thunk pointing at
    /// `ntdll`'s `__C_specific_handler`.
    fn run_host(module: &SynthModule, arena: &Arena, function: u64) -> u64 {
        // Under the process-wide handler lock: a host run that raises is
        // dispatched through whatever vectored handler another test thread
        // has registered at that moment, and a `CONTINUE_EXECUTION` from
        // that handler swallows this run's exception (measured: the frame-
        // handler noncontinuable case saw `["after RaiseException"]` for
        // `["filter(inner)", "filter(outer)", "landing"]`, 10 of 40 rounds
        // with only the registrations locked). Re-entrant, so a run inside
        // `with_host_vectored` takes nothing new.
        let _one_at_a_time = host_handlers_lock();
        module.host_handler(arena);
        // SAFETY: the function is complete machine code with registered
        // unwind data, its fault is dispatched to handlers in the same
        // module that return or land inside it, and it preserves every
        // nonvolatile register.
        let stub: win32::Stub = unsafe { std::mem::transmute(function) };
        // SAFETY: as above.
        unsafe { stub(0, 0, 0, 0) }
    }

    /// Run the same under the emulator, with the thunk pointing at the
    /// shim's trampoline.
    fn run_guest(module: &SynthModule, guest: &mut Guest, function: u64) -> anyhow::Result<u64> {
        module.guest_handler(guest);
        guest.run(function, [0, 0, 0, 0])
    }

    /// Exercise the public plain-hooks door; hardware faults in a handler
    /// still enter the handler's nested owned run, not an owned outer run.
    fn run_plain_hooks(
        module: &SynthModule,
        guest: &mut Guest,
        function: u64,
    ) -> anyhow::Result<u64> {
        use rdex::{CallingConvention, ExecutionController, ExecutionHooks, ReturnKind};
        module.guest_handler(guest);
        let sentinel = guest.executor.vm_context.layout.return_sentinel();
        CallingConvention::setup_fastcall(
            &mut guest.executor.vm_context,
            vec![],
            sentinel,
            ReturnKind::InRegister,
        )
        .unwrap();
        let mut tracer = rdex::tracer::InstructionTracer::new(false);
        let environment = guest.executor.environment.as_mut().unwrap();
        let mut hooks =
            ExecutionHooks::new(&fx::BARE, &mut tracer, None).with_environment(environment);
        ExecutionController::execute_with_hooks_outcome(
            &mut guest.executor.vm_context.engine,
            function,
            sentinel,
            &mut hooks,
        )?
        .require_return()?;
        Ok(guest
            .executor
            .vm_context
            .engine
            .reg_read(remu64::Register::RAX))
    }

    /// One host-side handler registration at a time across this binary's
    /// test threads. A vectored handler and the unhandled-exception filter
    /// are **process-wide**, and `cargo test` runs these cases on parallel
    /// threads: with two vectored cases in flight at once, each handler
    /// saw the *other* thread's exception and logged a second `veh` into
    /// its own arena — `["veh", "after RaiseException", "veh"]` against the
    /// expected two, red on 2 of 4 full-gate runs on 2026-09-19 (wave 6
    /// task 0's gate), and 18 of 40 rounds of the two `continuing` cases on
    /// four threads once provoked on purpose. Every host run, and every
    /// registration around one, happens under this lock, so what a handler
    /// sees is its own thread's exceptions. Re-entrant per thread through
    /// [`host_handlers_lock`]: the two-handler cases nest one registration
    /// inside another on the same thread, and every run sits inside its
    /// registration.
    static HOST_HANDLERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    thread_local! {
        /// How deep this thread is inside [`host_handlers_lock`]; only the
        /// outermost level holds [`HOST_HANDLERS`].
        static HOST_HANDLERS_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// The process-wide handler lock, taken once per thread: the outermost
    /// caller locks, nested callers on the same thread pass, and the guard
    /// releases when the outermost one drops.
    struct HostHandlersGuard {
        outer: Option<std::sync::MutexGuard<'static, ()>>,
    }

    fn host_handlers_lock() -> HostHandlersGuard {
        let depth = HOST_HANDLERS_DEPTH.with(|d| {
            let depth = d.get();
            d.set(depth + 1);
            depth
        });
        let outer = (depth == 0).then(|| {
            HOST_HANDLERS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        });
        HostHandlersGuard { outer }
    }

    impl Drop for HostHandlersGuard {
        fn drop(&mut self) {
            HOST_HANDLERS_DEPTH.with(|d| d.set(d.get() - 1));
            self.outer.take();
        }
    }

    /// Register a vectored handler on the host for the duration of `run`.
    fn with_host_vectored<T>(first: bool, handler: u64, run: impl FnOnce() -> T) -> T {
        let _one_at_a_time = host_handlers_lock();
        // SAFETY: the handler is a leaf in the arena with the documented
        // signature, and is removed before the arena could go away (it
        // never does).
        let registered = unsafe {
            win32::AddVectoredExceptionHandler(
                u32::from(first),
                std::mem::transmute::<u64, win32::VectoredHandler>(handler),
            )
        };
        assert!(
            !registered.is_null(),
            "AddVectoredExceptionHandler refused the handler"
        );
        let value = run();
        // SAFETY: the handle is the one registered above.
        let removed = unsafe { win32::RemoveVectoredExceptionHandler(registered) };
        assert!(
            removed != 0,
            "RemoveVectoredExceptionHandler refused the handle"
        );
        value
    }

    /// The fields two sides' handlers must agree on, with the stack
    /// pointers stated relative to the guarded frame. `software` excludes
    /// the address and `Rip`, which differ by construction for
    /// `RaiseException` (see the module docs).
    fn assert_agree(theirs: &Recorded, ours: &Recorded, what: &str, software: bool) {
        assert_eq!(
            ours.log_names(),
            theirs.log_names(),
            "{what}: the order of handler invocations under the emulator (left) is not the host's (right)"
        );
        assert_eq!(ours.code, theirs.code, "{what}: ExceptionCode");
        assert_eq!(ours.flags, theirs.flags, "{what}: ExceptionFlags");
        if !software {
            assert_eq!(
                ours.address, theirs.address,
                "{what}: ExceptionAddress (left: emulator, right: host)"
            );
            assert_eq!(
                ours.context_rip, theirs.context_rip,
                "{what}: the context's Rip (left: emulator, right: host)"
            );
        }
        assert_eq!(
            ours.number_parameters, theirs.number_parameters,
            "{what}: NumberParameters"
        );
        let parameters = (theirs.number_parameters as usize).min(2);
        assert_eq!(
            &ours.information[..parameters],
            &theirs.information[..parameters],
            "{what}: ExceptionInformation"
        );
        assert_eq!(
            ours.context_flags, theirs.context_flags,
            "{what}: the context's ContextFlags"
        );
        if !software {
            assert_eq!(
                ours.context_rsp.wrapping_sub(ours.frame_rsp),
                theirs.context_rsp.wrapping_sub(theirs.frame_rsp),
                "{what}: the context's Rsp relative to the guarded frame"
            );
        }
        assert_eq!(
            ours.establisher == 0,
            theirs.establisher == 0,
            "{what}: whether a frame handler recorded an establisher frame (left: emulator, right: host)"
        );
        if theirs.establisher != 0 {
            assert_eq!(
                ours.establisher.wrapping_sub(ours.frame_rsp),
                theirs.establisher.wrapping_sub(theirs.frame_rsp),
                "{what}: the establisher frame relative to the guarded frame"
            );
        }
        assert_eq!(
            ours.landing_rax, theirs.landing_rax,
            "{what}: rax at the landing pad"
        );
        assert_eq!(
            ours.finally_count, theirs.finally_count,
            "{what}: __finally count"
        );
        assert_eq!(
            ours.finally_abnormal, theirs.finally_abnormal,
            "{what}: AbnormalTermination"
        );
        assert_eq!(
            ours.rax_after, theirs.rax_after,
            "{what}: rax after the continue"
        );
        assert_eq!(ours.hits, theirs.hits, "{what}: handler hits");
        assert_eq!(
            ours.chained_code, theirs.chained_code,
            "{what}: the code of the record the handler's record chains to"
        );
    }

    // -----------------------------------------------------------------------
    // (a), (g) and the table of faults: a fault under __try
    // -----------------------------------------------------------------------

    /// Every hardware fault the engine can raise, under `__try` with a
    /// filter that executes the handler: the host's record is pinned by
    /// hand (the status, the parameter count, `ExceptionInformation`), then
    /// the emulator's record, context, establisher, landing `rax`, order
    /// and return value are compared with it.
    #[test]
    fn a_fault_under_try_reaches_the_except_as_the_host_dispatches_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        for (index, fault) in Fault::ALL.iter().copied().enumerate() {
            let arena = Arena::new(index as u64);
            let mut guest = Guest::bare(&arena);
            let mut builder = ModuleBuilder::new(&arena, &mut guest);
            let reserved = arena.reserved();
            let data_page = builder.base() + u64::from(fx::SYNTH_DATA_PAGE);
            let (thunk_rva, slot) = builder.handler_thunk();
            let guarded = guarded(&mut builder, |a| fault.emit(a, reserved, data_page));
            let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
            let scopes = scope_table(&[Scope {
                begin: builder.rva(guarded.try_begin),
                end: builder.rva(guarded.try_end),
                handler: builder.rva(filter_at),
                jump_target: builder.rva(guarded.landing),
            }]);
            builder.function(
                guarded.function,
                guarded.end,
                guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
            );
            let module = builder.finish(thunk_rva, slot);
            let what = format!("{fault:?}");

            module.clear_results(&arena, &mut guest);
            let host_value = run_host(&module, &arena, guarded.function);
            let theirs = module.host_results(&arena);
            let (code, parameters, information) = fault.expected(reserved, data_page);
            assert_eq!(theirs.code, code, "{what}: the host's status");
            assert_eq!(
                theirs.number_parameters, parameters,
                "{what}: the host's parameter count"
            );
            if let Some((kind, address)) = information {
                assert_eq!(
                    theirs.information,
                    [kind, address],
                    "{what}: the host's ExceptionInformation"
                );
            }
            assert_eq!(
                theirs.log_names(),
                ["filter", "landing"],
                "{what}: the host runs the filter, then lands"
            );
            assert!(
                theirs.address >= guarded.try_begin && theirs.address < guarded.try_end
                    || fault.faults_at_target(),
                "{what}: the host's ExceptionAddress {:#x} is inside the try range",
                theirs.address
            );
            assert_eq!(
                theirs.context_rip, theirs.address,
                "{what}: a fault's Rip is the faulting instruction on the host"
            );
            assert_eq!(
                theirs.context_flags, HARDWARE_CONTEXT_FLAGS,
                "{what}: the host's ContextFlags"
            );
            assert_eq!(
                theirs.landing_rax as u32, code,
                "{what}: the host lands with Rax = ExceptionCode"
            );
            assert_eq!(
                theirs.establisher, theirs.frame_rsp,
                "{what}: the host's establisher frame is the guarded frame"
            );
            assert_eq!(host_value, 7, "{what}: the host returns from the __except");

            module.clear_results(&arena, &mut guest);
            let guest_value =
                run_guest(&module, &mut guest, guarded.function).unwrap_or_else(|error| {
                    panic!("{what}: the emulator did not reach the __except: {error:#}")
                });
            let ours = module.guest_results(&guest);
            assert_agree(&theirs, &ours, &what, false);
            assert_eq!(guest_value, host_value, "{what}: the return value");
            eprintln!(
                "seh oracle ({what}): {} ({:#010x}) at {:#x}, {} parameter(s) {:x?}, ContextFlags {:#x}: filter then landing with rax {:#x}, returned {host_value} on both sides",
                status_name(theirs.code),
                theirs.code,
                theirs.address,
                theirs.number_parameters,
                &theirs.information[..(theirs.number_parameters as usize).min(2)],
                theirs.context_flags,
                theirs.landing_rax
            );
        }
    }

    fn status_name(code: u32) -> &'static str {
        match code {
            STATUS_BREAKPOINT => "STATUS_BREAKPOINT",
            STATUS_ACCESS_VIOLATION => "STATUS_ACCESS_VIOLATION",
            STATUS_ILLEGAL_INSTRUCTION => "STATUS_ILLEGAL_INSTRUCTION",
            STATUS_INTEGER_DIVIDE_BY_ZERO => "STATUS_INTEGER_DIVIDE_BY_ZERO",
            STATUS_PRIVILEGED_INSTRUCTION => "STATUS_PRIVILEGED_INSTRUCTION",
            _ => "?",
        }
    }

    // -----------------------------------------------------------------------
    // (b): nested scopes
    // -----------------------------------------------------------------------

    /// An inner `__except(EXCEPTION_CONTINUE_SEARCH)` inside an outer
    /// `__except(EXCEPTION_EXECUTE_HANDLER)`: the scope table is searched
    /// inner scope first, so the inner filter runs, declines, the outer
    /// runs, and the outer landing pad is reached — on both sides.
    #[test]
    fn nested_scopes_are_searched_inner_first() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(20);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        // The outer try holds the inner try and the inner landing pad; the
        // inner landing pad is never reached and logs itself if it is.
        let (function, labels) = builder.code(|a| {
            let mut outer_begin = a.create_label();
            let mut inner_begin = a.create_label();
            let mut inner_end = a.create_label();
            let mut inner_landing = a.create_label();
            let mut outer_end = a.create_label();
            let mut outer_landing = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut outer_begin)?;
            a.nop()?;
            a.set_label(&mut inner_begin)?;
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)?;
            a.set_label(&mut inner_end)?;
            a.jmp(outer_end)?;
            a.set_label(&mut inner_landing)?;
            log(a, results, TAG_LANDING_INNER)?;
            a.set_label(&mut outer_end)?;
            a.mov(eax, 0x11)?;
            a.jmp(done)?;
            a.set_label(&mut outer_landing)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + LANDING_RAX), rax)?;
            log(a, results, TAG_LANDING)?;
            a.mov(eax, 7)?;
            a.set_label(&mut done)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![
                outer_begin,
                inner_begin,
                inner_end,
                inner_landing,
                outer_end,
                outer_landing,
                end,
            ])
        });
        let inner_filter = filter(&mut builder, TAG_FILTER_INNER, EXCEPTION_CONTINUE_SEARCH);
        let outer_filter = filter(&mut builder, TAG_FILTER_OUTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[
            Scope {
                begin: builder.rva(labels[1]),
                end: builder.rva(labels[2]),
                handler: builder.rva(inner_filter),
                jump_target: builder.rva(labels[3]),
            },
            Scope {
                begin: builder.rva(labels[0]),
                end: builder.rva(labels[4]),
                handler: builder.rva(outer_filter),
                jump_target: builder.rva(labels[5]),
            },
        ]);
        builder.function(
            function,
            labels[6],
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let host_value = run_host(&module, &arena, function);
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["filter(inner)", "filter(outer)", "landing"],
            "the host searches the inner scope first"
        );
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not reach the outer __except: {error:#}")
        });
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "nested scopes", false);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (nested scopes): {:?} on both sides, returned {host_value}",
            theirs.log_names()
        );
    }

    // -----------------------------------------------------------------------
    // A frame set on Rax, which the host's dispatcher cannot be compared on
    // -----------------------------------------------------------------------
    //
    // `.setframe rax, 0` under dispatch has no host answer to hold ours to,
    // and these cases do not run one: it can take the test process with it.
    // Measured 2026-11-06 on Windows 10.0.26200, twelve processes a row, on the
    // fixtures below, with the filter stepping over the fault so no unwind
    // pass follows:
    //
    // | the frame | `Rax` in the fault's context | filter once | repeatedly | died |
    // |---|---|---|---|---|
    // | has the scope, a callee faults | the frame | 9 | 3 | 0 |
    // | has the scope, a callee faults | 1 | 8 | 4 | 0 |
    // | has the scope, a callee faults | non-canonical | 9 | 3 | 0 |
    // | its caller has the scope, a callee faults | the frame | 0 | 0 | 12 |
    // | its caller has the scope, it faults itself | the frame | 0 | 0 | 12 |
    // | has the scope, `FrameRegister` `rdx` | the frame | 3 | 0 | 9 |
    //
    // So the outcome does not follow the context's `Rax`: the first three rows
    // are one distribution over three values, one of them right, and even the
    // right value in the faulting frame itself does not reach the caller. The
    // dispatcher unwinds a working copy that holds what the unwind needs of
    // the nonvolatile state, and what it reads as `Rax` differs from process
    // to process. An `EXCEPTION_EXECUTE_HANDLER` at the frame's own scope, which
    // sends the unwind pass across it, overflowed the host's stack.
    //
    // The other volatile registers, measured the same day on the same shape
    // with a callee that leaves the register alone: the frame has the scope, the
    // register holds the frame in the fault's context, and the filter records
    // the `EstablisherFrame` it is handed. 24 processes a row, the control 12:
    //
    // | the frame | filter once | repeatedly | died |
    // |---|---|---|---|
    // | no frame register (the control) | 12 | 0 | 0 |
    // | `FrameRegister` `rdx` | 5 | 0 | 19 |
    // | `FrameRegister` `rcx` | 7 | 0 | 17 |
    // | `FrameRegister` `r8` | 17 | 0 | 7 |
    // | `FrameRegister` `r9` | 5 | 0 | 19 |
    // | `FrameRegister` `r10` | 10 | 0 | 14 |
    // | `FrameRegister` `r11` | 7 | 0 | 17 |
    // | a chained fragment on `rcx` that replays nothing | 7 | 0 | 17 |
    // | the same, `rcx` holding `0x5151` | 7 | 0 | 17 |
    //
    // Every death was an access violation. All twelve filters of the control
    // were handed the frame, and none of the 65 that ran on a volatile register
    // was, though the context held it; the three values read out sat `0x13d0`
    // below it, on the dispatcher's own stack. That is one fault shape and, but
    // for the last row, one value of each register, so refusing every
    // other shape and value is a conservative policy and not a measurement.
    //
    // So a dispatcher that reads the guest's register there is inventing an
    // answer. Ours ends the walk by name: for `Rax` as it did before
    // `virtual_unwind` learned these frames, and for the others newly, since
    // the unwinder used to take them from the context as it takes a nonvolatile
    // one. `RtlVirtualUnwind` itself is a different question,
    // and has its answer on the context it is given:
    // `virtual_unwind_host_oracle.rs` and `the_set_fpreg_records_refused_as_facts_unwind_as_the_host_unwinds_them`.

    /// `UWOP_SET_FPREG`.
    const UWOP_SET_FPREG: u8 = 3;

    /// The `UNWIND_INFO` of [`rax_framed`]: `ALLOC_SMALL 0x28` at 4, `SET_FPREG`
    /// at 7, and `FrameRegister` zero, which is `.setframe rax, 0`.
    fn rax_frame_info(flags: u8, handler: Option<(u32, &[u8])>) -> Vec<u8> {
        let slots = [
            fx::code(7, UWOP_SET_FPREG, 0),
            fx::code(4, fx::UWOP_ALLOC_SMALL, (0x28 / 8) - 1),
        ];
        let mut bytes = vec![1 | (flags << 3), 7, slots.len() as u8, 0];
        for slot in slots {
            bytes.extend_from_slice(&slot.to_le_bytes());
        }
        if let Some((rva, language_data)) = handler {
            bytes.extend_from_slice(&rva.to_le_bytes());
            bytes.extend_from_slice(language_data);
        }
        bytes
    }

    /// `sub rsp, 0x28; mov rax, rsp`, the frame recorded, a `call` of `callee`
    /// inside a try range, and the shape of [`guarded`] after it. `Rax` holds
    /// the frame at the call, as a hand-written `.setframe rax, 0` keeps it.
    fn rax_framed(builder: &mut ModuleBuilder<'_>, callee: u64) -> Guarded {
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut try_begin = a.create_label();
            let mut try_end = a.create_label();
            let mut landing = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            a.sub(rsp, 0x28)?;
            a.mov(rax, rsp)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + FRAME_RSP), rsp)?;
            a.set_label(&mut try_begin)?;
            a.call(callee)?;
            a.nop()?;
            a.set_label(&mut try_end)?;
            a.mov(eax, 0x11)?;
            a.jmp(done)?;
            a.set_label(&mut landing)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + LANDING_RAX), rax)?;
            log(a, results, TAG_LANDING)?;
            a.mov(eax, 7)?;
            a.set_label(&mut done)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![try_begin, try_end, landing, end])
        });
        Guarded {
            function,
            try_begin: labels[0],
            try_end: labels[1],
            landing: labels[2],
            end: labels[3],
        }
    }

    /// A leaf with no `RUNTIME_FUNCTION`: a write to null, `Rax` as it came.
    fn faulting_leaf(builder: &mut ModuleBuilder<'_>) -> u64 {
        let (leaf, _) = builder.code(|a| {
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)?;
            a.ret()?;
            Ok(vec![])
        });
        leaf
    }

    /// The refusal a dispatcher gives at such a frame.
    fn assert_refused_at_the_rax_frame(error: &str, what: &str) {
        for needle in [
            "reads volatile register 0",
            "what the host's dispatcher reads there is not the context's",
        ] {
            assert!(
                error.contains(needle),
                "{what}: the refusal must say `{needle}`; it says: {error}"
            );
        }
    }

    /// The search pass reaches a `.setframe rax, 0` with `Rax` holding the
    /// frame, the best case there is, and ends there by name: the fault is
    /// reported unhandled with the walk's reason, no filter runs at the frame
    /// or past it. Before this the guest ran the filter and walked on, in
    /// shapes where the host dies (the table above).
    #[test]
    fn the_search_pass_ends_by_name_at_a_frame_set_on_rax() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        for (arena_index, own_scope) in [(50, true), (51, false)] {
            let what = if own_scope {
                "the frame's own scope"
            } else {
                "its caller's scope"
            };
            let arena = Arena::new(arena_index);
            let mut guest = Guest::bare(&arena);
            let mut builder = ModuleBuilder::new(&arena, &mut guest);
            let (thunk_rva, slot) = builder.handler_thunk();
            let leaf = faulting_leaf(&mut builder);
            let framed = rax_framed(&mut builder, leaf);
            let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
            let top = if own_scope {
                let scopes = scope_table(&[Scope {
                    begin: builder.rva(framed.try_begin),
                    end: builder.rva(framed.try_end),
                    handler: builder.rva(filter_at),
                    jump_target: builder.rva(framed.landing),
                }]);
                builder.function(
                    framed.function,
                    framed.end,
                    rax_frame_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
                );
                framed.function
            } else {
                builder.function(framed.function, framed.end, rax_frame_info(0, None));
                let caller = guarded(&mut builder, |a| a.call(framed.function));
                let scopes = scope_table(&[Scope {
                    begin: builder.rva(caller.try_begin),
                    end: builder.rva(caller.try_end),
                    handler: builder.rva(filter_at),
                    jump_target: builder.rva(caller.landing),
                }]);
                builder.function(
                    caller.function,
                    caller.end,
                    guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
                );
                caller.function
            };
            let module = builder.finish(thunk_rva, slot);
            module.clear_results(&arena, &mut guest);
            let error = run_guest(&module, &mut guest, top)
                .expect_err("the walk ends, so the fault is unhandled")
                .to_string();
            assert_refused_at_the_rax_frame(&error, what);
            assert!(
                error.contains("STATUS_ACCESS_VIOLATION"),
                "{what}: the fault stays the fault: {error}"
            );
            assert_eq!(
                module.guest_results(&guest).log_names(),
                Vec::<&str>::new(),
                "{what}: no filter ran"
            );
        }
    }

    /// `RtlUnwindEx` from a callee, across a `.setframe rax, 0`: the unwind
    /// pass reads the frame the same way, and is refused the same way.
    #[test]
    fn an_unwind_across_a_frame_set_on_rax_is_refused_by_name() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(52);
        let mut guest = Guest::bare(&arena);
        let unwind_ex = guest.trampoline("RtlUnwindEx");
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let context_buffer = builder.base() + 0x8000;
        // RtlUnwindEx(TargetFrame = above the frame, TargetIp = this function's
        // own `ret`, NULL, 0, a context buffer, NULL).
        let (unwinder, labels) = builder.code(|a| {
            let mut after = a.create_label();
            let mut end = a.create_label();
            a.sub(rsp, 0x38)?;
            a.mov(rax, results)?;
            a.mov(rcx, qword_ptr(rax + FRAME_RSP))?;
            a.add(rcx, 0x30)?;
            a.lea(rdx, qword_ptr(after))?;
            a.xor(r8d, r8d)?;
            a.xor(r9d, r9d)?;
            a.mov(rax, context_buffer)?;
            a.mov(qword_ptr(rsp + 0x20), rax)?;
            a.mov(qword_ptr(rsp + 0x28), 0)?;
            a.mov(rax, unwind_ex)?;
            a.call(rax)?;
            a.set_label(&mut after)?;
            a.add(rsp, 0x38)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![end])
        });
        let mut info = vec![1, 4, 1, 0];
        info.extend_from_slice(&fx::code(4, fx::UWOP_ALLOC_SMALL, (0x38 / 8) - 1).to_le_bytes());
        info.extend_from_slice(&[0, 0]);
        builder.function(unwinder, labels[0], info);
        let framed = rax_framed(&mut builder, unwinder);
        builder.function(framed.function, framed.end, rax_frame_info(0, None));
        let caller = guarded(&mut builder, |a| a.call(framed.function));
        builder.function(caller.function, caller.end, guarded_unwind_info(0, None));
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let error = run_guest(&module, &mut guest, caller.function)
            .expect_err("the unwind cannot cross the frame")
            .to_string();
        assert_refused_at_the_rax_frame(&error, "RtlUnwindEx");
    }

    // -----------------------------------------------------------------------
    // An establisher frame taken from a volatile register
    // -----------------------------------------------------------------------
    //
    // A frame can name a volatile frame register and not need it to find its
    // caller: `call_stack_host_oracle.rs` walks through such a chained fragment,
    // which replays no save. Its establisher frame still comes from the
    // register, and a dispatcher uses that value where a walk does not: it hands
    // it to a language handler, and the unwind pass compares it to `TargetFrame`.

    /// `UNW_FLAG_CHAININFO`.
    const UNW_FLAG_CHAININFO: u8 = 4;

    /// What [`rcx_established`] leaves in `rcx`: no frame of this stack.
    const STALE_RCX: u64 = 0x5151;

    /// [`rcx_established`]'s two table entries, and the shape of [`guarded`].
    struct Fragmented {
        fragment: u64,
        body: Guarded,
    }

    /// `sub rsp, 0x28`, the primary, then a fragment that records the frame,
    /// leaves [`STALE_RCX`] in `rcx` and calls `callee` inside a try range.
    fn rcx_established(builder: &mut ModuleBuilder<'_>, callee: u64) -> Fragmented {
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut fragment = a.create_label();
            let mut try_begin = a.create_label();
            let mut try_end = a.create_label();
            let mut landing = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            a.sub(rsp, 0x28)?;
            a.set_label(&mut fragment)?;
            a.mov(rax, results)?;
            a.mov(qword_ptr(rax + FRAME_RSP), rsp)?;
            a.mov(rcx, STALE_RCX)?;
            a.set_label(&mut try_begin)?;
            a.call(callee)?;
            a.nop()?;
            a.set_label(&mut try_end)?;
            a.mov(eax, 0x11)?;
            a.jmp(done)?;
            a.set_label(&mut landing)?;
            log(a, results, TAG_LANDING)?;
            a.mov(eax, 7)?;
            a.set_label(&mut done)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![fragment, try_begin, try_end, landing, end])
        });
        Fragmented {
            fragment: labels[0],
            body: Guarded {
                function,
                try_begin: labels[1],
                try_end: labels[2],
                landing: labels[3],
                end: labels[4],
            },
        }
    }

    /// Register [`rcx_established`]: the primary with `primary_info`, which
    /// lands at `primary_info_rva`, and a fragment chained to it that has `rcx`
    /// as its frame register and no codes of its own, so nothing it replays
    /// reads the register.
    fn register_rcx_established(
        builder: &mut ModuleBuilder<'_>,
        framed: &Fragmented,
        primary_info: Vec<u8>,
        primary_info_rva: u32,
    ) {
        builder.function(framed.body.function, framed.fragment, primary_info);
        let mut chained = vec![1 | (UNW_FLAG_CHAININFO << 3), 0, 0, 1];
        for word in [
            builder.rva(framed.body.function),
            builder.rva(framed.fragment),
            primary_info_rva,
        ] {
            chained.extend_from_slice(&word.to_le_bytes());
        }
        builder.function(framed.fragment, framed.body.end, chained);
    }

    /// A leaf with no `RUNTIME_FUNCTION`: a write to null that leaves `rcx` alone.
    fn faulting_leaf_keeping_rcx(builder: &mut ModuleBuilder<'_>) -> u64 {
        let (leaf, _) = builder.code(|a| {
            a.xor(eax, eax)?;
            a.mov(dword_ptr(rax), 1)?;
            a.ret()?;
            Ok(vec![])
        });
        leaf
    }

    /// The refusal a dispatcher gives before it uses such a frame.
    fn assert_refused_at_the_rcx_establisher(error: &str, what: &str) {
        for needle in [
            "takes its establisher frame from volatile register 1",
            "what the host's dispatcher reads there is not the context's",
        ] {
            assert!(
                error.contains(needle),
                "{what}: the refusal must say `{needle}`; it says: {error}"
            );
        }
    }

    /// The primary's handler answers for the fragment, and would be called with
    /// what `rcx` holds as `EstablisherFrame`: the search ends there by name.
    #[test]
    fn a_handler_is_not_called_with_an_establisher_frame_off_a_volatile_register() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(53);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let leaf = faulting_leaf_keeping_rcx(&mut builder);
        let framed = rcx_established(&mut builder, leaf);
        let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(framed.body.try_begin),
            end: builder.rva(framed.body.try_end),
            handler: builder.rva(filter_at),
            jump_target: builder.rva(framed.body.landing),
        }]);
        let info = guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes)));
        register_rcx_established(&mut builder, &framed, info, fx::SYNTH_INFO);
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let outcome = run_guest(&module, &mut guest, framed.body.function);
        let results = module.guest_results(&guest);
        assert_eq!(
            results.log_names(),
            Vec::<&str>::new(),
            "no filter ran, so none saw an establisher frame of {:#x}; the run answered {outcome:?}",
            results.establisher
        );
        let error = outcome
            .expect_err("the search ends, so the fault is unhandled")
            .to_string();
        assert_refused_at_the_rcx_establisher(&error, "the search pass");
        assert!(
            error.contains("STATUS_ACCESS_VIOLATION"),
            "the fault stays the fault: {error}"
        );
    }

    /// With no handler, the frame costs a search nothing: its caller is found
    /// without the register, and the caller's filter runs. The unwind that
    /// filter asks for compares every frame to its target, so it stops here.
    #[test]
    fn a_search_goes_past_such_a_frame_with_no_handler_and_the_unwind_stops_at_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(54);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let leaf = faulting_leaf_keeping_rcx(&mut builder);
        let framed = rcx_established(&mut builder, leaf);
        let info = guarded_unwind_info(0, None);
        register_rcx_established(&mut builder, &framed, info, fx::SYNTH_INFO);
        let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
        let caller = guarded(&mut builder, |a| a.call(framed.body.function));
        let scopes = scope_table(&[Scope {
            begin: builder.rva(caller.try_begin),
            end: builder.rva(caller.try_end),
            handler: builder.rva(filter_at),
            jump_target: builder.rva(caller.landing),
        }]);
        builder.function(
            caller.function,
            caller.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let outcome = run_guest(&module, &mut guest, caller.function);
        assert_eq!(
            module.guest_results(&guest).log_names(),
            vec!["filter"],
            "the caller's filter ran and its landing pad did not; the run answered {outcome:?}"
        );
        let error = outcome
            .expect_err("the unwind cannot cross the frame")
            .to_string();
        assert_refused_at_the_rcx_establisher(&error, "the unwind pass");
    }

    /// With no handler anywhere the search runs out past such a frame, and the
    /// report it leaves holds what `rcx` held as that frame's establisher frame.
    /// The value is kept, and marked: an analyst or a typed consumer must not
    /// take `0x5151` for a recovered frame, and the frames either side of it
    /// must not read as untrusted.
    #[test]
    fn an_unhandled_report_marks_an_establisher_frame_off_a_volatile_register() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(56);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let leaf = faulting_leaf_keeping_rcx(&mut builder);
        let framed = rcx_established(&mut builder, leaf);
        let info = guarded_unwind_info(0, None);
        register_rcx_established(&mut builder, &framed, info, fx::SYNTH_INFO);
        let caller = guarded(&mut builder, |a| a.call(framed.body.function));
        builder.function(caller.function, caller.end, guarded_unwind_info(0, None));
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let error =
            run_guest(&module, &mut guest, caller.function).expect_err("nothing handles the fault");
        let unhandled = error
            .downcast_ref::<UnhandledException>()
            .unwrap_or_else(|| panic!("the run's error is not an UnhandledException: {error:#}"));
        let report = unhandled.to_string();
        let in_range = |pc: u64, begin: u64, end: u64| (begin..end).contains(&pc);
        let marked = UnhandledException::reported_frames(&error)
            .expect("typed unhandled walk")
            .find(|frame| in_range(frame.frame.pc, framed.fragment, framed.body.end))
            .unwrap_or_else(|| panic!("the search reached the fragment: {report}"));
        let beyond = UnhandledException::reported_frames(&error)
            .expect("typed unhandled walk")
            .find(|frame| in_range(frame.frame.pc, caller.function, caller.end))
            .unwrap_or_else(|| panic!("the search went through the fragment: {report}"));
        assert_eq!(marked.frame.establisher_frame, STALE_RCX, "{report}");
        assert_eq!(marked.frame.establisher_read, Some(1), "{report}");
        assert_eq!(beyond.frame.establisher_read, None, "{report}");
        assert_eq!(
            marked.establisher_read,
            Some(1),
            "a typed reader must be told the value came from rcx: {report}"
        );
        assert_eq!(
            beyond.establisher_read, None,
            "the caller's establisher frame came from no volatile register: {report}"
        );
        for needle in ["establisher 0x5151 (untrusted", "volatile register 1, rcx"] {
            assert!(
                marked.to_string().contains(needle),
                "the frame must say `{needle}`; it says: {marked}"
            );
            assert!(
                report.contains(needle),
                "the report must say `{needle}`; it says: {report}"
            );
        }
        assert!(
            !beyond.to_string().contains("untrusted"),
            "the caller's establisher frame came from no volatile register: {beyond}"
        );
    }

    /// `RtlUnwindEx` leaves `TargetFrame` in `rcx`, its first argument, and no
    /// unwind changes it, so at this frame the register equals the target: a
    /// frame that is not the target, with no handler, must not be taken for it.
    #[test]
    fn a_target_frame_is_not_matched_against_an_establisher_frame_off_a_volatile_register() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(55);
        let mut guest = Guest::bare(&arena);
        let unwind_ex = guest.trampoline("RtlUnwindEx");
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let context_buffer = builder.base() + 0x8000;
        // RtlUnwindEx(TargetFrame = above the frame, TargetIp = this function's
        // own `ret`, NULL, 0, a context buffer, NULL).
        let (unwinder, labels) = builder.code(|a| {
            let mut after = a.create_label();
            let mut end = a.create_label();
            a.sub(rsp, 0x38)?;
            a.mov(rax, results)?;
            a.mov(rcx, qword_ptr(rax + FRAME_RSP))?;
            a.add(rcx, 0x100)?;
            a.lea(rdx, qword_ptr(after))?;
            a.xor(r8d, r8d)?;
            a.xor(r9d, r9d)?;
            a.mov(rax, context_buffer)?;
            a.mov(qword_ptr(rsp + 0x20), rax)?;
            a.mov(qword_ptr(rsp + 0x28), 0)?;
            a.mov(rax, unwind_ex)?;
            a.call(rax)?;
            a.set_label(&mut after)?;
            a.add(rsp, 0x38)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![end])
        });
        let mut info = vec![1, 4, 1, 0];
        info.extend_from_slice(&fx::code(4, fx::UWOP_ALLOC_SMALL, (0x38 / 8) - 1).to_le_bytes());
        info.extend_from_slice(&[0, 0]);
        let unwinder_info_size = info.len() as u32;
        builder.function(unwinder, labels[0], info);
        let framed = rcx_established(&mut builder, unwinder);
        register_rcx_established(
            &mut builder,
            &framed,
            guarded_unwind_info(0, None),
            fx::SYNTH_INFO + unwinder_info_size,
        );
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let error = run_guest(&module, &mut guest, framed.body.function)
            .expect_err("the unwind cannot take that frame for its target")
            .to_string();
        assert_refused_at_the_rcx_establisher(&error, "RtlUnwindEx");
    }

    // -----------------------------------------------------------------------
    // (c): __finally
    // -----------------------------------------------------------------------

    /// A `__try { __try { fault } __finally { count++ } } __except(1) {}`:
    /// the outer filter chooses the handler, the unwind runs the
    /// `__finally` once with `AbnormalTermination` true, then the landing
    /// pad — on both sides.
    #[test]
    fn a_finally_runs_once_on_the_way_to_the_except() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(21);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut outer_begin = a.create_label();
            let mut inner_begin = a.create_label();
            let mut inner_end = a.create_label();
            let mut outer_end = a.create_label();
            let mut outer_landing = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut outer_begin)?;
            a.nop()?;
            a.set_label(&mut inner_begin)?;
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)?;
            a.set_label(&mut inner_end)?;
            a.nop()?;
            a.set_label(&mut outer_end)?;
            a.mov(eax, 0x11)?;
            a.jmp(done)?;
            a.set_label(&mut outer_landing)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + LANDING_RAX), rax)?;
            log(a, results, TAG_LANDING)?;
            a.mov(eax, 7)?;
            a.set_label(&mut done)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![
                outer_begin,
                inner_begin,
                inner_end,
                outer_end,
                outer_landing,
                end,
            ])
        });
        let finally_at = finally(&mut builder);
        let outer_filter = filter(&mut builder, TAG_FILTER_OUTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[
            Scope {
                begin: builder.rva(labels[1]),
                end: builder.rva(labels[2]),
                handler: builder.rva(finally_at),
                jump_target: 0,
            },
            Scope {
                begin: builder.rva(labels[0]),
                end: builder.rva(labels[3]),
                handler: builder.rva(outer_filter),
                jump_target: builder.rva(labels[4]),
            },
        ]);
        builder.function(
            function,
            labels[5],
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let host_value = run_host(&module, &arena, function);
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["filter(outer)", "finally", "landing"],
            "the host runs the filter, the __finally, then lands"
        );
        assert_eq!(theirs.finally_count, 1, "the host runs the __finally once");
        assert_eq!(theirs.finally_abnormal, 1, "with AbnormalTermination true");
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let guest_value = run_guest(&module, &mut guest, function)
            .unwrap_or_else(|error| panic!("the emulator did not reach the __except: {error:#}"));
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "__finally", false);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (__finally): {:?}, the __finally ran {} time(s) with AbnormalTermination {} on both sides",
            theirs.log_names(),
            theirs.finally_count,
            theirs.finally_abnormal
        );
    }

    // -----------------------------------------------------------------------
    // (d): RaiseException under a vectored handler
    // -----------------------------------------------------------------------

    /// `RaiseException(0xE0DE0002, 0, 1, &arg)` caught by a vectored
    /// handler that sets `Rax` and continues: the function sees the new
    /// `Rax` after the call. The record's code, flags, parameter and the
    /// continuation are the host's; the address rule is pinned per side.
    #[test]
    fn raise_exception_reaches_a_vectored_handler_that_fixes_rax_and_continues() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        const CODE: u32 = 0xE0DE_0002;
        const FIXED_RAX: u64 = 0x5EED_0000_0000_0002;
        let arena = Arena::new(22);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut raise_slot = a.create_label();
            let mut after = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.mov(qword_ptr(rax + RAISE_ARGUMENT), 0x1234)?;
            a.lea(r9, qword_ptr(rax + RAISE_ARGUMENT))?;
            a.mov(r8d, 1)?;
            a.xor(edx, edx)?;
            a.mov(ecx, CODE)?;
            a.call(qword_ptr(raise_slot))?;
            a.set_label(&mut after)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + RAX_AFTER), rax)?;
            log(a, results, TAG_AFTER_RAISE)?;
            a.mov(eax, 7)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            a.set_label(&mut raise_slot)?;
            a.dq(&[0])?;
            Ok(vec![after, end, raise_slot])
        });
        builder.function(function, labels[1], guarded_unwind_info(0, None));
        let veh = vectored(
            &mut builder,
            TAG_VEH,
            CODE,
            None,
            Fix::Rax(FIXED_RAX),
            EXCEPTION_CONTINUE_EXECUTION,
        );
        let module = builder.finish(thunk_rva, slot);
        let after = labels[0];
        let raise_slot = labels[2];

        module.clear_results(&arena, &mut guest);
        let host_raise = host_export("kernel32.dll", c"RaiseException");
        arena.host_put(raise_slot, &host_raise.to_le_bytes());
        let host_value = with_host_vectored(true, veh, || run_host(&module, &arena, function));
        let theirs = module.host_results(&arena);
        assert_eq!(theirs.log_names(), ["veh", "after RaiseException"]);
        assert_eq!(theirs.code, CODE);
        assert_eq!(
            theirs.flags, EXCEPTION_SOFTWARE_ORIGINATE,
            "the host's RaiseException record carries EXCEPTION_SOFTWARE_ORIGINATE and nothing else for flags 0"
        );
        assert_eq!(theirs.number_parameters, 1);
        assert_eq!(theirs.information[0], 0x1234);
        assert_eq!(
            theirs.address, theirs.context_rip,
            "on the host, ExceptionAddress and the context's Rip are one value"
        );
        assert!(
            !arena.contains(theirs.address),
            "and it is inside the host's RaiseException, not the caller: {:#x}",
            theirs.address
        );
        assert!(
            theirs.context_rsp < theirs.frame_rsp,
            "the host's context Rsp {:#x} is below the caller's frame {:#x}: the capture is inside RtlRaiseException's frames",
            theirs.context_rsp,
            theirs.frame_rsp
        );
        assert_eq!(
            theirs.context_flags, SOFTWARE_CONTEXT_FLAGS,
            "the host's ContextFlags for a raised exception"
        );
        assert_eq!(
            theirs.rax_after, FIXED_RAX,
            "the host continues with the handler's Rax"
        );
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let guest_raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &guest_raise.to_le_bytes());
        let handle = guest
            .call_api("AddVectoredExceptionHandler", [1, veh, 0, 0])
            .expect("AddVectoredExceptionHandler");
        assert_ne!(handle, 0);
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not continue past RaiseException: {error:#}")
        });
        let removed = guest
            .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        assert_eq!(removed, 1);
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "RaiseException", true);
        // The emulator's rule, per field — what a guest can observe. The
        // address is outside the guest's image on both sides (a handler that
        // range-checks it sees the same class of answer); `Rip` is the
        // caller's return address here, where the host's is inside
        // kernelbase (a handler comparing the two sees them equal only on
        // the host); `Rsp` is the caller's here, inside kernelbase's frames
        // there.
        assert_eq!(
            ours.address, guest_raise,
            "under the emulator, ExceptionAddress is the RaiseException trampoline's own byte"
        );
        assert!(
            !arena.contains(ours.address),
            "which is outside the guest's image, as the host's is"
        );
        assert_eq!(
            ours.context_rip, after,
            "and the context's Rip is the caller's return address, where a continue must resume"
        );
        assert_eq!(
            ours.context_rsp, ours.frame_rsp,
            "and the context's Rsp is the caller's, the frame the shim has no code of its own below"
        );
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (RaiseException): code {CODE:#x}, flags {:#x}, 1 parameter {:#x}, ContextFlags {:#x}; the host's address {:#x} is inside kernelbase (== its Rip) and the emulator's {guest_raise:#x} is the trampoline (Rip {after:#x}, the caller's return address); both continue with Rax {FIXED_RAX:#x} and return {host_value}",
            theirs.flags, theirs.information[0], theirs.context_flags, theirs.address
        );
    }

    // -----------------------------------------------------------------------
    // (e): int3 under a vectored handler
    // -----------------------------------------------------------------------

    /// `int3` with a vectored handler that advances `Rip` by one and
    /// continues: `STATUS_BREAKPOINT`, `ExceptionAddress` on the `int3`,
    /// the context's `Rip` past it — measured on the host and pinned — and
    /// the run continues on both sides.
    #[test]
    fn int3_reaches_a_vectored_handler_that_advances_rip_and_continues() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(23);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut int3_at = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut int3_at)?;
            a.int3()?;
            a.nop()?;
            log(a, results, TAG_AFTER_INT3)?;
            a.mov(eax, 7)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![int3_at, end])
        });
        builder.function(function, labels[1], guarded_unwind_info(0, None));
        let veh = vectored(
            &mut builder,
            TAG_VEH,
            STATUS_BREAKPOINT,
            Some((arena.base, arena.base + fx::ARENA_SIZE as u64)),
            Fix::AdvanceRip,
            EXCEPTION_CONTINUE_EXECUTION,
        );
        let module = builder.finish(thunk_rva, slot);
        let int3_at = labels[0];

        module.clear_results(&arena, &mut guest);
        let host_value = with_host_vectored(true, veh, || run_host(&module, &arena, function));
        let theirs = module.host_results(&arena);
        assert_eq!(theirs.log_names(), ["veh", "after int3"]);
        assert_eq!(theirs.code, STATUS_BREAKPOINT);
        assert_eq!(
            theirs.address, int3_at,
            "the host's ExceptionAddress is the int3"
        );
        // **Measured, and not what the brief said:** the kernel takes the
        // trap's return address back by one, so the context's `Rip` is on
        // the `int3` like `ExceptionAddress`, and a handler's `Rip += 1`
        // lands on the byte after it.
        assert_eq!(
            theirs.context_rip, int3_at,
            "the host's context Rip is on the int3, not past it"
        );
        assert_eq!(theirs.flags, 0);
        assert_eq!(theirs.context_flags, HARDWARE_CONTEXT_FLAGS);
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let handle = guest
            .call_api("AddVectoredExceptionHandler", [1, veh, 0, 0])
            .expect("AddVectoredExceptionHandler");
        let guest_value = run_guest(&module, &mut guest, function)
            .unwrap_or_else(|error| panic!("the emulator did not continue past int3: {error:#}"));
        guest
            .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "int3", false);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (int3): STATUS_BREAKPOINT, ExceptionAddress {int3_at:#x} (the int3), Rip {:#x} (on it, not past it), {} parameter(s) {:x?}; both sides continue at Rip + 1 and return {host_value}",
            theirs.context_rip,
            theirs.number_parameters,
            &theirs.information[..(theirs.number_parameters as usize).min(2)]
        );
    }

    // -----------------------------------------------------------------------
    // Pending x87 exceptions
    // -----------------------------------------------------------------------

    /// Where the x87 cases keep their `FLDENV` image and the two `FXSAVE`
    /// images, past the recorded results.
    const X87_ENV: u32 = 0x400;
    const X87_IN_HANDLER: u32 = 0x600;
    const X87_AFTER: u32 = 0x800;

    /// With `rax` = the results: two values on the x87 stack, the environment
    /// at [`X87_ENV`], and the waiting instruction that meets what it left
    /// pending.
    fn x87_fault(a: &mut CodeAssembler) -> Result<(), IcedError> {
        // fninit; fld1; fldpi; fldenv [rax + X87_ENV]
        a.db(&[0xdb, 0xe3, 0xd9, 0xe8, 0xd9, 0xeb, 0xd9, 0xa0])?;
        a.db(&X87_ENV.to_le_bytes())?;
        a.wait()
    }

    fn x87_environment(control: u16, status: u16) -> [u8; 28] {
        let mut env = [0u8; 28];
        env[0..2].copy_from_slice(&control.to_le_bytes());
        env[4..6].copy_from_slice(&(status | 0x3000).to_le_bytes());
        env[8..10].copy_from_slice(&0x0fff_u16.to_le_bytes());
        env
    }

    /// An `FXSAVE` image without FOP, FIP and FDP (the host loses them on a
    /// task switch) and without MXCSR.
    fn x87_half(image: &[u8]) -> Vec<u8> {
        [&image[..6], &image[32..160]].concat()
    }

    /// Every pending status under every single mask, continued by a vectored
    /// handler that edits the x87 state: the record, the state the handler
    /// finds in the context and the state the thread continues with are the
    /// host's.
    #[test]
    fn a_pending_x87_exception_reaches_a_handler_and_continues_with_its_edits() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(57);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            x87_fault(a)?;
            // fxsave [rax + X87_AFTER]; fninit
            a.mov(rax, results)?;
            a.db(&[0x0f, 0xae, 0x80])?;
            a.db(&X87_AFTER.to_le_bytes())?;
            a.db(&[0xdb, 0xe3])?;
            a.mov(eax, 7)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![end])
        });
        builder.function(function, labels[0], guarded_unwind_info(0, None));
        let (low, high) = (arena.base, arena.base + fx::ARENA_SIZE as u64);
        let (veh, _) = builder.code(|a| {
            let mut search = a.create_label();
            a.mov(r8, qword_ptr(rcx))?;
            a.mov(r10, qword_ptr(r8 + 0x10))?;
            a.mov(rax, low)?;
            a.cmp(r10, rax)?;
            a.jb(search)?;
            a.mov(rax, high)?;
            a.cmp(r10, rax)?;
            a.jae(search)?;
            log(a, results, TAG_VEH)?;
            record_pointers(a, results)?;
            for at in (0..0xa0).step_by(8) {
                a.mov(r10, qword_ptr(r9 + 0x100 + at))?;
                a.mov(qword_ptr(rax + X87_IN_HANDLER as i32 + at), r10)?;
            }
            // FCW 0x27f, FSW with TOP 5, three registers in use, ST0 = 3.0.
            a.mov(dword_ptr(r9 + 0x100), 0x2800_027f)?;
            a.mov(byte_ptr(r9 + 0x104), 0xe0u32 as i32)?;
            a.mov(r10, 0xc000_0000_0000_0000u64)?;
            a.mov(qword_ptr(r9 + 0x120), r10)?;
            a.mov(dword_ptr(r9 + 0x128), 0x4000)?;
            a.mov(eax, EXCEPTION_CONTINUE_EXECUTION as u32)?;
            a.ret()?;
            a.set_label(&mut search)?;
            a.xor(eax, eax)?;
            a.ret()?;
            Ok(vec![])
        });
        let module = builder.finish(thunk_rva, slot);
        let handle = guest
            .call_api("AddVectoredExceptionHandler", [1, veh, 0, 0])
            .expect("AddVectoredExceptionHandler");

        let mut codes = std::collections::BTreeMap::<u32, u32>::new();
        for control in [0x340u16, 0x37e, 0x37d, 0x37b, 0x377, 0x36f, 0x35f] {
            for status in 0..0x80u16 {
                let what = format!("control {control:#x}, status {status:#x}");
                module.clear_results(&arena, &mut guest);
                let images = results + u64::from(X87_IN_HANDLER);
                fx::fill_both(&arena, &mut guest, images, 0x400, 0);
                fx::put_both(
                    &arena,
                    &mut guest,
                    results + u64::from(X87_ENV),
                    &x87_environment(control, status),
                );
                let host_value =
                    with_host_vectored(true, veh, || run_host(&module, &arena, function));
                let guest_value = run_guest(&module, &mut guest, function)
                    .unwrap_or_else(|error| panic!("{what}: the emulator stopped: {error:#}"));
                assert_eq!(guest_value, host_value, "{what}: the return value");
                let theirs = module.host_results(&arena);
                let ours = module.guest_results(&guest);
                if theirs.code == 0 {
                    assert_eq!(ours.code, 0, "{what}: the host raised nothing");
                } else {
                    assert_agree(&theirs, &ours, &what, false);
                }
                for (image, name) in [
                    (X87_IN_HANDLER, "in the handler's context"),
                    (X87_AFTER, "after the continue"),
                ] {
                    let at = results + u64::from(image);
                    assert_eq!(
                        x87_half(&guest.read(at, 0xa0)),
                        x87_half(&arena.host_read(at, 0xa0)),
                        "{what}: the x87 state {name} (left: emulator, right: host)"
                    );
                }
                *codes.entry(theirs.code).or_default() += 1;
            }
        }
        guest
            .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        // Zero is "nothing pending"; the rest are the six x87 statuses.
        assert_eq!(codes.len(), 7, "the codes the host raised: {codes:x?}");
        eprintln!("seh oracle (x87): {codes:x?}");
    }

    /// An `__except` around a pending x87 exception lands with the x87 state
    /// as the fault left it, exceptions still pending: an unwind does not
    /// touch it.
    #[test]
    fn an_except_lands_with_the_x87_exception_still_pending() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(58);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let guarded = guarded(&mut builder, x87_fault);
        let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(guarded.try_begin),
            end: builder.rva(guarded.try_end),
            handler: builder.rva(filter_at),
            jump_target: builder.rva(guarded.landing),
        }]);
        builder.function(
            guarded.function,
            guarded.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let env = builder.results() + u64::from(X87_ENV);
        let module = builder.finish(thunk_rva, slot);
        fx::put_both(&arena, &mut guest, env, &x87_environment(0x37b, 0x04));

        module.clear_results(&arena, &mut guest);
        #[repr(align(16))]
        struct Image([u8; 512]);
        let mut left = Image([0; 512]);
        let host_value = run_host(&module, &arena, guarded.function);
        // SAFETY: the image is 512 bytes, 16-byte aligned; `fninit` clears the
        // exception the case left pending on this thread.
        unsafe {
            std::arch::x86_64::_fxsave(left.0.as_mut_ptr());
            std::arch::asm!("fninit");
        }
        let guest_value = run_guest(&module, &mut guest, guarded.function)
            .unwrap_or_else(|error| panic!("the emulator did not reach the __except: {error:#}"));
        assert_eq!((host_value, guest_value), (7, 7));
        let theirs = module.host_results(&arena);
        assert_eq!(theirs.log_names(), ["filter", "landing"]);
        assert_agree(
            &theirs,
            &module.guest_results(&guest),
            "x87 __except",
            false,
        );
        let mut ours = [0u8; 512];
        let fpu = &guest.executor.vm_context.engine.cpu.fpu;
        fpu.store_fxsave(&mut ours, true);
        assert_eq!(
            x87_half(&ours),
            x87_half(&left.0),
            "left: emulator, right: host"
        );
        assert_eq!(left.0[2] & 0x84, 0x84, "the host left #Z pending");
    }

    // -----------------------------------------------------------------------
    // (f): ud2 with no handler
    // -----------------------------------------------------------------------

    /// `ud2` with no handler at all: the emulator reports `Unhandled` with
    /// the record the host built — the host's is captured by a vectored
    /// handler that records it and continues past by redirecting `Rip` to a
    /// recovery stub, so the host process survives.
    #[test]
    fn ud2_with_no_handler_is_unhandled_with_the_record_the_host_built() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(24);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut ud2_at = a.create_label();
            let mut recovery = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut ud2_at)?;
            a.ud2()?;
            a.set_label(&mut recovery)?;
            log(a, results, TAG_RECOVERED)?;
            a.mov(eax, 0xF)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![ud2_at, recovery, end])
        });
        builder.function(function, labels[2], guarded_unwind_info(0, None));
        let recovery = labels[1];
        let veh = vectored(
            &mut builder,
            TAG_VEH,
            STATUS_ILLEGAL_INSTRUCTION,
            Some((arena.base, arena.base + fx::ARENA_SIZE as u64)),
            Fix::RipTo(recovery),
            EXCEPTION_CONTINUE_EXECUTION,
        );
        let module = builder.finish(thunk_rva, slot);
        let ud2_at = labels[0];

        module.clear_results(&arena, &mut guest);
        let host_value = with_host_vectored(true, veh, || run_host(&module, &arena, function));
        let theirs = module.host_results(&arena);
        assert_eq!(theirs.log_names(), ["veh", "recovered"]);
        assert_eq!(theirs.code, STATUS_ILLEGAL_INSTRUCTION);
        assert_eq!(theirs.address, ud2_at);
        assert_eq!(theirs.context_rip, ud2_at);
        assert_eq!(theirs.number_parameters, 0);
        assert_eq!(host_value, 0xF);

        module.clear_results(&arena, &mut guest);
        let error = run_guest(&module, &mut guest, function).expect_err(
            "with no handler registered the emulator must report the exception unhandled",
        );
        let unhandled = error
            .downcast_ref::<UnhandledException>()
            .unwrap_or_else(|| panic!("the run's error is not an UnhandledException: {error:#}"));
        assert_eq!(
            unhandled.record.code, theirs.code,
            "the unhandled record's code"
        );
        assert_eq!(unhandled.record.flags, theirs.flags, "flags");
        assert_eq!(unhandled.record.address, theirs.address, "address");
        assert_eq!(
            unhandled.record.information.len(),
            theirs.number_parameters as usize,
            "parameter count"
        );
        assert_eq!(unhandled.depth, 0);
        assert!(
            !unhandled.frames.is_empty() && unhandled.frames[0].pc == ud2_at,
            "the first frame walked is the faulting one: {:?}",
            unhandled.frames
        );
        assert!(
            unhandled.frames[0].function_entry.is_some() && unhandled.frames[0].handler.is_none(),
            "the faulting frame has an entry and no handler: {:?}",
            unhandled.frames[0]
        );
        assert_eq!(
            unhandled.frames.len(),
            1,
            "the walk ends at the executor's return sentinel after the one frame: {:?}",
            unhandled.frames
        );
        let text = error.to_string();
        for needle in [
            "unhandled exception STATUS_ILLEGAL_INSTRUCTION (0xc000001d)",
            "1 frame(s) walked",
            "return sentinel",
        ] {
            assert!(
                text.contains(needle),
                "the error must say `{needle}`; it says: {text}"
            );
        }
        let ours = module.guest_results(&guest);
        assert!(
            ours.log.is_empty(),
            "no handler ran under the emulator: {:?}",
            ours.log_names()
        );
        eprintln!(
            "seh oracle (ud2, no handler): the host's record — STATUS_ILLEGAL_INSTRUCTION at {ud2_at:#x}, flags {:#x}, 0 parameters, Rip on the ud2 — is the emulator's Unhandled record, with {} frame walked",
            theirs.flags,
            unhandled.frames.len()
        );
    }

    // -----------------------------------------------------------------------
    // Two vectored handlers, First = 1
    // -----------------------------------------------------------------------

    /// Handler A registered first with `First = 0`, handler B after it with
    /// `First = 1`: B runs first and declines, A runs and continues. Both
    /// sides record the same order and the same continuation.
    #[test]
    fn a_first_registration_runs_before_an_earlier_one() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        const CODE: u32 = 0xE0DE_0003;
        const FIXED_RAX: u64 = 0xA;
        let arena = Arena::new(25);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut raise_slot = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.xor(r9d, r9d)?;
            a.xor(r8d, r8d)?;
            a.xor(edx, edx)?;
            a.mov(ecx, CODE)?;
            a.call(qword_ptr(raise_slot))?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + RAX_AFTER), rax)?;
            log(a, results, TAG_AFTER_RAISE)?;
            a.mov(eax, 7)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            a.set_label(&mut raise_slot)?;
            a.dq(&[0])?;
            Ok(vec![end, raise_slot])
        });
        builder.function(function, labels[0], guarded_unwind_info(0, None));
        let veh_a = vectored(
            &mut builder,
            TAG_VEH_A,
            CODE,
            None,
            Fix::Rax(FIXED_RAX),
            EXCEPTION_CONTINUE_EXECUTION,
        );
        let veh_b = vectored(
            &mut builder,
            TAG_VEH_B,
            CODE,
            None,
            Fix::None,
            EXCEPTION_CONTINUE_SEARCH,
        );
        let module = builder.finish(thunk_rva, slot);
        let raise_slot = labels[1];

        module.clear_results(&arena, &mut guest);
        let host_raise = host_export("kernel32.dll", c"RaiseException");
        arena.host_put(raise_slot, &host_raise.to_le_bytes());
        let host_value = with_host_vectored(false, veh_a, || {
            with_host_vectored(true, veh_b, || run_host(&module, &arena, function))
        });
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["veh B", "veh A", "after RaiseException"],
            "the host runs the First = 1 registration before the earlier one"
        );
        assert_eq!(theirs.rax_after, FIXED_RAX);
        assert_eq!(
            theirs.number_parameters, 0,
            "no arguments: NumberParameters 0"
        );
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let guest_raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &guest_raise.to_le_bytes());
        let handle_a = guest
            .call_api("AddVectoredExceptionHandler", [0, veh_a, 0, 0])
            .expect("AddVectoredExceptionHandler A");
        let handle_b = guest
            .call_api("AddVectoredExceptionHandler", [1, veh_b, 0, 0])
            .expect("AddVectoredExceptionHandler B");
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not continue past RaiseException: {error:#}")
        });
        for handle in [handle_a, handle_b] {
            guest
                .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
                .expect("RemoveVectoredExceptionHandler");
        }
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "two vectored handlers", true);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (two vectored handlers): {:?} on both sides; A's Rax {FIXED_RAX:#x} continues",
            theirs.log_names()
        );
    }

    // -----------------------------------------------------------------------
    // Two vectored handlers, both First = 0
    // -----------------------------------------------------------------------

    /// The twin of [`a_first_registration_runs_before_an_earlier_one`] with
    /// both registrations at the tail: handler A registered first with
    /// `First = 0` and declining, handler B after it with `First = 0` and
    /// continuing. The host runs them in registration order — A, then B —
    /// which is the fact the unit test `first_puts_a_vectored_handler_at_the_head`
    /// pins against the emulator alone; this is the host-compared case for it
    /// (final review, L4). An emulator that inserted every registration at
    /// the head would log `["veh B", "after RaiseException"]` here — B first,
    /// and B continues, so A never runs — and be red against the host.
    #[test]
    fn two_tail_registrations_run_in_registration_order() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        const CODE: u32 = 0xE0DE_0003;
        const FIXED_RAX: u64 = 0xB;
        let arena = Arena::new(43);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut raise_slot = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.xor(r9d, r9d)?;
            a.xor(r8d, r8d)?;
            a.xor(edx, edx)?;
            a.mov(ecx, CODE)?;
            a.call(qword_ptr(raise_slot))?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + RAX_AFTER), rax)?;
            log(a, results, TAG_AFTER_RAISE)?;
            a.mov(eax, 7)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            a.set_label(&mut raise_slot)?;
            a.dq(&[0])?;
            Ok(vec![end, raise_slot])
        });
        builder.function(function, labels[0], guarded_unwind_info(0, None));
        let veh_a = vectored(
            &mut builder,
            TAG_VEH_A,
            CODE,
            None,
            Fix::None,
            EXCEPTION_CONTINUE_SEARCH,
        );
        let veh_b = vectored(
            &mut builder,
            TAG_VEH_B,
            CODE,
            None,
            Fix::Rax(FIXED_RAX),
            EXCEPTION_CONTINUE_EXECUTION,
        );
        let module = builder.finish(thunk_rva, slot);
        let raise_slot = labels[1];

        module.clear_results(&arena, &mut guest);
        let host_raise = host_export("kernel32.dll", c"RaiseException");
        arena.host_put(raise_slot, &host_raise.to_le_bytes());
        let host_value = with_host_vectored(false, veh_a, || {
            with_host_vectored(false, veh_b, || run_host(&module, &arena, function))
        });
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["veh A", "veh B", "after RaiseException"],
            "the host runs two First = 0 registrations in registration order"
        );
        assert_eq!(theirs.rax_after, FIXED_RAX);
        assert_eq!(
            theirs.number_parameters, 0,
            "no arguments: NumberParameters 0"
        );
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let guest_raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &guest_raise.to_le_bytes());
        let handle_a = guest
            .call_api("AddVectoredExceptionHandler", [0, veh_a, 0, 0])
            .expect("AddVectoredExceptionHandler A");
        let handle_b = guest
            .call_api("AddVectoredExceptionHandler", [0, veh_b, 0, 0])
            .expect("AddVectoredExceptionHandler B");
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not continue past RaiseException: {error:#}")
        });
        for handle in [handle_a, handle_b] {
            guest
                .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
                .expect("RemoveVectoredExceptionHandler");
        }
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "two tail vectored handlers", true);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (two tail vectored handlers): {:?} on both sides; B's Rax {FIXED_RAX:#x} continues",
            theirs.log_names()
        );
    }

    // -----------------------------------------------------------------------
    // A vectored handler before the frame handlers
    // -----------------------------------------------------------------------

    /// A write to address zero under `__try`, with a vectored handler that
    /// logs and declines: the vectored handler runs before the filter, on
    /// both sides.
    #[test]
    fn a_vectored_handler_runs_before_the_frame_handlers() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(26);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let guarded = guarded(&mut builder, |a| {
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)
        });
        let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(guarded.try_begin),
            end: builder.rva(guarded.try_end),
            handler: builder.rva(filter_at),
            jump_target: builder.rva(guarded.landing),
        }]);
        builder.function(
            guarded.function,
            guarded.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let veh = vectored(
            &mut builder,
            TAG_VEH,
            STATUS_ACCESS_VIOLATION,
            Some((arena.base, arena.base + fx::ARENA_SIZE as u64)),
            Fix::None,
            EXCEPTION_CONTINUE_SEARCH,
        );
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let host_value =
            with_host_vectored(false, veh, || run_host(&module, &arena, guarded.function));
        let theirs = module.host_results(&arena);
        assert_eq!(theirs.log_names(), ["veh", "filter", "landing"]);
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let handle = guest
            .call_api("AddVectoredExceptionHandler", [0, veh, 0, 0])
            .expect("AddVectoredExceptionHandler");
        let guest_value = run_guest(&module, &mut guest, guarded.function)
            .unwrap_or_else(|error| panic!("the emulator did not reach the __except: {error:#}"));
        guest
            .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "vectored before frames", false);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (vectored before frames): {:?} on both sides",
            theirs.log_names()
        );
    }

    // -----------------------------------------------------------------------
    // The unhandled-exception filter
    // -----------------------------------------------------------------------

    /// `ud2` in a function with no handler, with a filter installed by
    /// `SetUnhandledExceptionFilter` that records, redirects `Rip` to a
    /// recovery stub and continues: the filter is the last resort on both
    /// sides. Needs no debugger attached on the host.
    #[test]
    fn the_unhandled_exception_filter_is_the_last_resort() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        if !unhandled_filter_cases_can_run() {
            return;
        }
        let arena = Arena::new(27);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut ud2_at = a.create_label();
            let mut recovery = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut ud2_at)?;
            a.ud2()?;
            a.set_label(&mut recovery)?;
            log(a, results, TAG_RECOVERED)?;
            a.mov(eax, 0x1F)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![ud2_at, recovery, end])
        });
        builder.function(function, labels[2], guarded_unwind_info(0, None));
        let recovery = labels[1];
        let uef = vectored(
            &mut builder,
            TAG_UNHANDLED_FILTER,
            STATUS_ILLEGAL_INSTRUCTION,
            Some((arena.base, arena.base + fx::ARENA_SIZE as u64)),
            Fix::RipTo(recovery),
            EXCEPTION_CONTINUE_EXECUTION,
        );
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let one_at_a_time = host_handlers_lock();
        // SAFETY: the filter is a leaf in the arena with the documented
        // signature; the previous filter is restored right after.
        let previous = unsafe {
            win32::SetUnhandledExceptionFilter(Some(std::mem::transmute::<
                u64,
                win32::VectoredHandler,
            >(uef)))
        };
        let host_value = run_host(&module, &arena, function);
        // SAFETY: restoring what was there.
        unsafe { win32::SetUnhandledExceptionFilter(previous) };
        drop(one_at_a_time);
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["unhandled filter", "recovered"],
            "the host reaches the unhandled filter"
        );
        assert_eq!(theirs.code, STATUS_ILLEGAL_INSTRUCTION);
        assert_eq!(theirs.address, labels[0]);
        assert_eq!(host_value, 0x1F);

        module.clear_results(&arena, &mut guest);
        let before = guest
            .call_api("SetUnhandledExceptionFilter", [uef, 0, 0, 0])
            .expect("SetUnhandledExceptionFilter");
        assert_eq!(before, 0, "no filter was installed before");
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not reach the unhandled filter: {error:#}")
        });
        let restored = guest
            .call_api("SetUnhandledExceptionFilter", [0, 0, 0, 0])
            .expect("SetUnhandledExceptionFilter");
        assert_eq!(restored, uef, "the previous filter is returned");
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "unhandled filter", false);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (unhandled filter): {:?} on both sides, returned {host_value}",
            theirs.log_names()
        );
    }

    // -----------------------------------------------------------------------
    // Guest-only: UnhandledExceptionFilter called by the guest
    // -----------------------------------------------------------------------

    /// A guest that calls `UnhandledExceptionFilter(&pointers)` itself — the
    /// CRT's `abort` path does — gets the installed filter's answer, and
    /// `EXCEPTION_EXECUTE_HANDLER` when none is installed (what the host
    /// answers with no debugger once error reporting has run; not called
    /// natively here, because that would invoke Windows Error Reporting).
    #[test]
    fn a_guest_calling_unhandled_exception_filter_gets_the_installed_filters_answer() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        const CODE: u32 = 0xE0DE_0004;
        let arena = Arena::new(30);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        // A record and a context in the module's data, and the pointers to
        // them: the record's code is `CODE`, the context's flags `0x10000f`.
        let record_at = builder.base() + 0x8000;
        let context_at = builder.base() + 0x8100;
        let pointers_at = builder.base() + 0x8600;
        let (caller, labels) = builder.code(|a| {
            let mut filter_slot = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.mov(rcx, pointers_at)?;
            a.call(qword_ptr(filter_slot))?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + RAX_AFTER), rax)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            a.set_label(&mut filter_slot)?;
            a.dq(&[0])?;
            Ok(vec![end, filter_slot])
        });
        builder.function(caller, labels[0], guarded_unwind_info(0, None));
        let uef = vectored(
            &mut builder,
            TAG_UNHANDLED_FILTER,
            CODE,
            None,
            Fix::None,
            0x77,
        );
        let module = builder.finish(thunk_rva, slot);
        let filter_slot = labels[1];

        let mut record = vec![0u8; 0x98];
        record[0..4].copy_from_slice(&CODE.to_le_bytes());
        record[0x10..0x18].copy_from_slice(&caller.to_le_bytes());
        guest.put(record_at, &record);
        let mut context = vec![0u8; 0x4d0];
        context[0x30..0x34].copy_from_slice(&0x0010_000fu32.to_le_bytes());
        guest.put(context_at, &context);
        guest.put(pointers_at, &record_at.to_le_bytes());
        guest.put(pointers_at + 8, &context_at.to_le_bytes());
        let trampoline = guest.trampoline("UnhandledExceptionFilter");
        guest.put(filter_slot, &trampoline.to_le_bytes());

        module.clear_results(&arena, &mut guest);
        let none = guest
            .run(caller, [0, 0, 0, 0])
            .unwrap_or_else(|error| panic!("UnhandledExceptionFilter with no filter: {error:#}"));
        assert_eq!(
            none as u32 as i32, EXCEPTION_EXECUTE_HANDLER,
            "with no filter installed the answer is EXCEPTION_EXECUTE_HANDLER"
        );
        assert!(module.guest_results(&guest).log.is_empty());

        module.clear_results(&arena, &mut guest);
        guest
            .call_api("SetUnhandledExceptionFilter", [uef, 0, 0, 0])
            .expect("SetUnhandledExceptionFilter");
        let answer = guest
            .run(caller, [0, 0, 0, 0])
            .unwrap_or_else(|error| panic!("UnhandledExceptionFilter with a filter: {error:#}"));
        assert_eq!(
            answer as u32, 0x77,
            "the installed filter's answer is returned"
        );
        let ours = module.guest_results(&guest);
        assert_eq!(ours.log_names(), ["unhandled filter"]);
        assert_eq!(ours.code, CODE, "the filter saw the guest's record");
        assert_eq!(ours.address, caller);
        assert_eq!(ours.context_flags, 0x0010_000f, "and the guest's context");
        eprintln!(
            "seh oracle (UnhandledExceptionFilter by the guest): EXCEPTION_EXECUTE_HANDLER with no filter, the filter's {answer:#x} with one"
        );
    }

    // -----------------------------------------------------------------------
    // Guest-only: the depth limit
    // -----------------------------------------------------------------------

    /// A vectored handler that itself faults is dispatched again for its own
    /// fault, one depth deeper each time, until the guest-call depth limit
    /// refuses the recursion by name — sixteen entries, never a silent
    /// swallow. Guest-only: the host would exhaust its stack.
    #[test]
    fn a_vectored_handler_that_faults_recurses_to_the_depth_limit() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(28);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)?;
            a.mov(eax, 7)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![end])
        });
        builder.function(function, labels[0], guarded_unwind_info(0, None));
        // The handler counts a hit, then faults itself.
        let (veh, _) = builder.code(|a| {
            a.mov(rax, results)?;
            a.inc(qword_ptr(rax + HITS))?;
            a.xor(r10d, r10d)?;
            a.mov(dword_ptr(r10), eax)?;
            a.mov(eax, 0xffff_ffffu32)?;
            a.ret()?;
            Ok(vec![])
        });
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let handle = guest
            .call_api("AddVectoredExceptionHandler", [1, veh, 0, 0])
            .expect("AddVectoredExceptionHandler");
        let error = run_guest(&module, &mut guest, function)
            .expect_err("a handler that faults at every depth must fail the run")
            .to_string();
        guest
            .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        for needle in [
            "guest calls are nested 16 deep",
            "the handlers are recursing",
            "(guest-call depth 16) failed",
            "STATUS_ACCESS_VIOLATION",
        ] {
            assert!(
                error.contains(needle),
                "the depth refusal must say `{needle}`; it says: {error}"
            );
        }
        let ours = module.guest_results(&guest);
        assert_eq!(
            ours.hits, 16,
            "the handler was entered once per depth up to the limit"
        );
        eprintln!(
            "seh oracle (recursion): the faulting vectored handler was entered {} times and the seventeenth call was refused by name",
            ours.hits
        );
    }

    // -----------------------------------------------------------------------
    // EXCEPTION_NONCONTINUABLE continued
    // -----------------------------------------------------------------------

    const NONCONTINUABLE_CODE: u32 = 0xE0DE_0005;
    const STATUS_NONCONTINUABLE_EXCEPTION: u32 = 0xC000_0025;
    const EXCEPTION_NONCONTINUABLE: u32 = 1;

    /// `f`: `__try { RaiseException(NONCONTINUABLE_CODE, EXCEPTION_NONCONTINUABLE, 0, NULL) }
    /// __except(filter) { landing }` — with the filter the case supplies,
    /// plus whatever else it assembles (a vectored handler), returned
    /// beside it. Returns the arena, the guest, the module, the function,
    /// the `RaiseException` slot to fill per side, and the extra.
    fn noncontinuable_fixture(
        index: u64,
        handlers: impl FnOnce(&mut ModuleBuilder<'_>) -> (u64, u64),
    ) -> (Arena, Guest, SynthModule, u64, u64, u64) {
        let arena = Arena::new(index);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let (function, labels) = builder.code(|a| {
            let mut raise_slot = a.create_label();
            let mut try_begin = a.create_label();
            let mut try_end = a.create_label();
            let mut landing = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut try_begin)?;
            a.xor(r9d, r9d)?;
            a.xor(r8d, r8d)?;
            a.mov(edx, EXCEPTION_NONCONTINUABLE)?;
            a.mov(ecx, NONCONTINUABLE_CODE)?;
            a.call(qword_ptr(raise_slot))?;
            log(a, results, TAG_AFTER_RAISE)?;
            a.set_label(&mut try_end)?;
            a.mov(eax, 0x11)?;
            a.jmp(done)?;
            a.set_label(&mut landing)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + LANDING_RAX), rax)?;
            log(a, results, TAG_LANDING)?;
            a.mov(eax, 7)?;
            a.set_label(&mut done)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            a.set_label(&mut raise_slot)?;
            a.dq(&[0])?;
            Ok(vec![try_begin, try_end, landing, end, raise_slot])
        });
        let (filter_at, extra) = handlers(&mut builder);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(labels[0]),
            end: builder.rva(labels[1]),
            handler: builder.rva(filter_at),
            jump_target: builder.rva(labels[2]),
        }]);
        builder.function(
            function,
            labels[3],
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);
        (arena, guest, module, function, labels[4], extra)
    }

    /// A **vectored** handler continuing a noncontinuable `RaiseException`
    /// is obeyed: the call returns to its caller and the frame's filter is
    /// never consulted. **Measured 2026-09-18, and not what this task's
    /// first draft did:** the draft raised `STATUS_NONCONTINUABLE_EXCEPTION`
    /// on every continue; the host raises it on the frame-handler path
    /// only (the case below), and the vectored path continues.
    #[test]
    fn a_vectored_handler_continuing_a_noncontinuable_exception_is_obeyed() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let (arena, mut guest, module, function, raise_slot, veh) =
            noncontinuable_fixture(31, |builder| {
                let filter_at = filter(builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
                let veh = vectored(
                    builder,
                    TAG_VEH,
                    NONCONTINUABLE_CODE,
                    None,
                    Fix::None,
                    EXCEPTION_CONTINUE_EXECUTION,
                );
                (filter_at, veh)
            });

        module.clear_results(&arena, &mut guest);
        let host_raise = host_export("kernel32.dll", c"RaiseException");
        arena.host_put(raise_slot, &host_raise.to_le_bytes());
        let host_value = with_host_vectored(true, veh, || run_host(&module, &arena, function));
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["veh", "after RaiseException"],
            "the host obeys the vectored handler's continue of a noncontinuable exception; the filter never runs"
        );
        assert_eq!(theirs.code, NONCONTINUABLE_CODE);
        assert_eq!(
            theirs.flags,
            EXCEPTION_NONCONTINUABLE | EXCEPTION_SOFTWARE_ORIGINATE,
            "the record the handler saw: noncontinuable, software-originated"
        );
        assert_eq!(
            host_value, 0x11,
            "RaiseException returned and the function fell through"
        );

        module.clear_results(&arena, &mut guest);
        let guest_raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &guest_raise.to_le_bytes());
        let handle = guest
            .call_api("AddVectoredExceptionHandler", [1, veh, 0, 0])
            .expect("AddVectoredExceptionHandler");
        let guest_value = run_guest(&module, &mut guest, function)
            .unwrap_or_else(|error| panic!("the emulator did not obey the continue: {error:#}"));
        guest
            .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        let ours = module.guest_results(&guest);
        assert_agree(
            &theirs,
            &ours,
            "noncontinuable continued by a vectored handler",
            true,
        );
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (noncontinuable, vectored continue): {:?} on both sides, flags {:#x}, returned {host_value} — the host obeys the continue",
            theirs.log_names(),
            theirs.flags
        );
    }

    /// A **frame handler** continuing a noncontinuable `RaiseException` —
    /// the `__except` filter answering `EXCEPTION_CONTINUE_EXECUTION` —
    /// is answered with `STATUS_NONCONTINUABLE_EXCEPTION`: noncontinuable
    /// and software-originated (`0x81`), no parameters, `ExceptionRecord`
    /// `NULL` (measured: it chains to nothing, not to the record the
    /// filter tried to continue), `ContextFlags` `0x10000f`, dispatched to
    /// the same handlers — where the same filter sees it and executes the
    /// handler. Measured on the host first (the filter records what the
    /// chain pointer names), then the emulator is compared; the address
    /// rule is the `RaiseException` one, per side.
    #[test]
    fn a_frame_handler_continuing_a_noncontinuable_exception_raises_status_noncontinuable_exception()
     {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let (arena, mut guest, module, function, raise_slot, _) =
            noncontinuable_fixture(39, |builder| {
                // filter(rcx = pointers, rdx = frame): continue the raised
                // code; record and execute the handler for anything else.
                let results = builder.results();
                let (address, _) = builder.code(|a| {
                    let mut other = a.create_label();
                    a.mov(r8, qword_ptr(rcx))?;
                    a.cmp(dword_ptr(r8), NONCONTINUABLE_CODE as i32)?;
                    a.jne(other)?;
                    log(a, results, TAG_FILTER_INNER)?;
                    a.mov(eax, 0xffff_ffffu32)?;
                    a.ret()?;
                    a.set_label(&mut other)?;
                    log(a, results, TAG_FILTER_OUTER)?;
                    record_pointers(a, results)?;
                    a.mov(qword_ptr(rax + ESTABLISHER), rdx)?;
                    a.mov(eax, 1)?;
                    a.ret()?;
                    Ok(vec![])
                });
                (address, 0)
            });

        module.clear_results(&arena, &mut guest);
        let host_raise = host_export("kernel32.dll", c"RaiseException");
        arena.host_put(raise_slot, &host_raise.to_le_bytes());
        let host_value = run_host(&module, &arena, function);
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["filter(inner)", "filter(outer)", "landing"],
            "the host: the filter continues, is called again with what that raised, and executes the handler"
        );
        assert_eq!(
            theirs.code, STATUS_NONCONTINUABLE_EXCEPTION,
            "the host raises STATUS_NONCONTINUABLE_EXCEPTION for a frame handler's continue"
        );
        assert_eq!(
            theirs.flags,
            EXCEPTION_NONCONTINUABLE | EXCEPTION_SOFTWARE_ORIGINATE,
            "the host's record is itself noncontinuable and software-originated (raised through RtlRaiseException), and nothing else"
        );
        assert_eq!(theirs.number_parameters, 0, "and carries no parameters");
        // **Measured, and not what the review expected:** the record the
        // filter sees chains to nothing — its `ExceptionRecord` is `NULL`
        // (the kernel copies the raised record to the user stack without
        // the pointer `RtlDispatchException` set), so the record the filter
        // tried to continue is not reachable from the new one.
        assert_eq!(
            theirs.chained_code, 0,
            "the host's record chains to nothing: ExceptionRecord is NULL"
        );
        assert!(
            !arena.contains(theirs.address),
            "the host's ExceptionAddress {:#x} is inside ntdll's dispatcher, not the guest's image",
            theirs.address
        );
        assert_eq!(
            theirs.context_flags, 0x0010_000f,
            "the host's ContextFlags for the nested exception are the capture's, not RaiseException's 0x10004f"
        );
        assert_eq!(
            theirs.landing_rax as u32, STATUS_NONCONTINUABLE_EXCEPTION,
            "the landing pad sees the nested exception's code"
        );
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let guest_raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &guest_raise.to_le_bytes());
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not reach the __except with STATUS_NONCONTINUABLE_EXCEPTION: {error:#}")
        });
        let ours = module.guest_results(&guest);
        assert_agree(
            &theirs,
            &ours,
            "noncontinuable continued by a frame handler",
            true,
        );
        assert_eq!(
            ours.address, guest_raise,
            "under the emulator the nested record's address is the first record's: the RaiseException trampoline"
        );
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (noncontinuable, frame-handler continue): the host answers the filter's continue with STATUS_NONCONTINUABLE_EXCEPTION, flags {:#x}, {} parameters, chained to {:#x}, ContextFlags {:#x}, at {:#x} (inside ntdll); {:?} and the landing pad's rax {:#x} on both sides, returned {host_value}",
            theirs.flags,
            theirs.number_parameters,
            theirs.chained_code,
            theirs.context_flags,
            theirs.address,
            theirs.log_names(),
            theirs.landing_rax
        );
    }

    /// A handler that answers `EXCEPTION_CONTINUE_EXECUTION` to **every**
    /// record, `STATUS_NONCONTINUABLE_EXCEPTION` included: counts itself in
    /// `HITS`, records the pointers it was handed, and continues. No log,
    /// because the log has sixteen slots and this runs more times than
    /// that.
    fn continues_everything(builder: &mut ModuleBuilder<'_>) -> u64 {
        let results = builder.results();
        let (address, _) = builder.code(|a| {
            record_pointers(a, results)?;
            a.inc(qword_ptr(rax + HITS))?;
            a.mov(eax, EXCEPTION_CONTINUE_EXECUTION as u32)?;
            a.ret()?;
            Ok(vec![])
        });
        address
    }

    /// Task H1, G-S1: a **frame handler** that continues everything. Each
    /// continue of a noncontinuable record is answered with
    /// `STATUS_NONCONTINUABLE_EXCEPTION`, which the same filter continues
    /// too — a chain with no end. It used to re-enter the host's dispatcher
    /// once per link in the first exception's context, so the guest stack
    /// did not grow and the host stack did, until the process died
    /// (`0xC00000FD`, uncatchable). It now ends in the named refusal at
    /// `MAX_DISPATCH_NESTING`. Guest only: the host would recurse inside
    /// its own dispatcher until the thread's stack is exhausted, which is
    /// not a run this process can survive.
    #[test]
    fn a_frame_handler_that_continues_everything_ends_in_the_named_refusal() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let (arena, mut guest, module, function, raise_slot, _) =
            noncontinuable_fixture(44, |builder| (continues_everything(builder), 0));
        module.clear_results(&arena, &mut guest);
        let guest_raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &guest_raise.to_le_bytes());
        let error = run_guest(&module, &mut guest, function)
            .expect_err("a chain of continues with no end is refused");
        let message = format!("{error:#}");
        assert!(
            message.contains(&format!(
                "nested MAX_DISPATCH_NESTING ({}) deep",
                rdex::limits::MAX_DISPATCH_NESTING
            )),
            "{message}"
        );
        assert!(
            message.contains("the guest stack does not grow"),
            "{message}"
        );
        let ours = module.guest_results(&guest);
        assert_eq!(
            ours.hits,
            rdex::limits::MAX_DISPATCH_NESTING as u64,
            "the filter continued once per dispatch up to the ceiling"
        );
        assert_eq!(
            ours.code, STATUS_NONCONTINUABLE_EXCEPTION,
            "what it was continuing at the end is the dispatcher's own answer"
        );
        eprintln!(
            "seh (continue everything, frame handler): {} continues, then: {message}",
            ours.hits
        );
    }

    #[test]
    fn plain_hooks_reset_keeps_the_noncontinuable_dispatch_bound() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let (arena, mut guest, module, function, raise_slot, _) =
            noncontinuable_fixture(50, |builder| {
                let results = builder.results();
                let (handler, _) = builder.code(|a| {
                    let mut done = a.create_label();
                    record_pointers(a, results)?;
                    a.inc(qword_ptr(rax + HITS))?;
                    // A test-only escape makes the old reset fail finitely.
                    // Correct code refuses at MAX_DISPATCH_NESTING before this.
                    a.cmp(
                        qword_ptr(rax + HITS),
                        (rdex::limits::MAX_DISPATCH_NESTING + 2) as i32,
                    )?;
                    a.jb(done)?;
                    a.mov(ecx, 0xB101u32)?;
                    a.int(0x29)?;
                    a.set_label(&mut done)?;
                    a.mov(eax, EXCEPTION_CONTINUE_EXECUTION as u32)?;
                    a.ret()?;
                    Ok(vec![])
                });
                (handler, 0)
            });
        module.clear_results(&arena, &mut guest);
        let raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &raise.to_le_bytes());
        let error = run_plain_hooks(&module, &mut guest, function)
            .expect_err("a plain run must refuse the recursive dispatch");
        assert!(
            error.to_string().contains("nested MAX_DISPATCH_NESTING"),
            "{error:#}"
        );
        assert_eq!(
            module.guest_results(&guest).hits,
            rdex::limits::MAX_DISPATCH_NESTING as u64
        );
    }

    /// The same chain through the **unhandled-exception filter**: the frame
    /// filter passes (`EXCEPTION_CONTINUE_SEARCH`), the filter
    /// `SetUnhandledExceptionFilter` installed continues everything, and the
    /// other caller of the re-dispatch (`run_unhandled_filter`) ends in the
    /// same refusal. Guest only, for the reason above.
    #[test]
    fn an_unhandled_filter_that_continues_everything_ends_in_the_named_refusal() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let (arena, mut guest, module, function, raise_slot, uef) =
            noncontinuable_fixture(45, |builder| {
                let passes = filter(builder, TAG_FILTER, EXCEPTION_CONTINUE_SEARCH);
                (passes, continues_everything(builder))
            });
        module.clear_results(&arena, &mut guest);
        let guest_raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &guest_raise.to_le_bytes());
        guest
            .call_api("SetUnhandledExceptionFilter", [uef, 0, 0, 0])
            .expect("SetUnhandledExceptionFilter");
        let outcome = run_guest(&module, &mut guest, function);
        guest
            .call_api("SetUnhandledExceptionFilter", [0, 0, 0, 0])
            .expect("SetUnhandledExceptionFilter");
        let error = outcome.expect_err("a chain of continues with no end is refused");
        let message = format!("{error:#}");
        assert!(
            message.contains(&format!(
                "nested MAX_DISPATCH_NESTING ({}) deep",
                rdex::limits::MAX_DISPATCH_NESTING
            )),
            "{message}"
        );
        let ours = module.guest_results(&guest);
        assert_eq!(
            ours.hits,
            rdex::limits::MAX_DISPATCH_NESTING as u64,
            "the unhandled filter continued once per dispatch up to the ceiling"
        );
        assert_eq!(ours.code, STATUS_NONCONTINUABLE_EXCEPTION);
    }

    /// Task H1 fix round 1, item 3: many ordinary handled exceptions in a
    /// row on **one** environment do not accumulate dispatch nesting.
    /// `MAX_DISPATCH_NESTING` counts dispatches *in flight*; a run that ends
    /// (lands in the `__except`) must put the count back, or the N-th
    /// sequential exception would be refused. 120 is far past the ceiling
    /// (34), so a dropped restore would trip well before the loop ends.
    #[test]
    fn a_hundred_handled_exceptions_in_a_row_never_hit_the_dispatch_ceiling() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(46);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let reserved = arena.reserved();
        let data_page = builder.base() + u64::from(fx::SYNTH_DATA_PAGE);
        let (thunk_rva, slot) = builder.handler_thunk();
        // An ordinary access violation under `__try`, handled to the landing.
        let guarded = guarded(&mut builder, |a| {
            Fault::WriteNull.emit(a, reserved, data_page)
        });
        let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(guarded.try_begin),
            end: builder.rva(guarded.try_end),
            handler: builder.rva(filter_at),
            jump_target: builder.rva(guarded.landing),
        }]);
        builder.function(
            guarded.function,
            guarded.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);

        for round in 0..120 {
            module.clear_results(&arena, &mut guest);
            let value = run_guest(&module, &mut guest, guarded.function).unwrap_or_else(|error| {
                panic!("round {round}: a handled exception was refused — dispatch nesting did not reset: {error:#}")
            });
            assert_eq!(value, 7, "round {round}: the __except landed");
            let results = module.guest_results(&guest);
            assert_eq!(
                results.log_names(),
                ["filter", "landing"],
                "round {round}: the filter ran and the handler landed"
            );
        }
        eprintln!(
            "seh (sequential dispatch): 120 handled exceptions on one environment, none refused (ceiling is {})",
            rdex::limits::MAX_DISPATCH_NESTING
        );
    }

    // -----------------------------------------------------------------------
    // The scope's upper bound: a __try ending on the faulting call
    // -----------------------------------------------------------------------

    /// Whether the unhandled-filter cases can run: a debugger takes an
    /// unhandled exception before the process's filter sees it.
    fn unhandled_filter_cases_can_run() -> bool {
        if fx::debugger_present() {
            let message = "a debugger is attached, and Windows hands an unhandled exception to it before the process's filter sees it; the unhandled-filter comparison cannot run";
            assert!(!super::strict(), "RDEX_REQUIRE_SEH_ORACLE=1 but {message}");
            eprintln!("skipping: {message}");
            return false;
        }
        true
    }

    /// A `__try` whose last instruction is a `call` into a reserved page —
    /// so the return address, the `ControlPc` the frame is searched with,
    /// equals the scope's `EndAddress` and lies outside the half-open
    /// range: the frame's own filter is **not** consulted, on either side,
    /// and the fault reaches the unhandled filter (which records and
    /// recovers). The negative fixture that holds `[BeginAddress,
    /// EndAddress)` — MSVC always leaves an instruction after a call inside
    /// `__try`, and the positive fixtures do too.
    #[test]
    fn a_try_ending_on_the_faulting_call_is_not_caught_on_either_side() {
        if !super::host_can_run_the_oracle() || !unhandled_filter_cases_can_run() {
            return;
        }
        let arena = Arena::new(32);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let reserved = arena.reserved();
        let (function, labels) = builder.code(|a| {
            let mut try_begin = a.create_label();
            let mut try_end = a.create_label();
            let mut landing = a.create_label();
            let mut recovery = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut try_begin)?;
            a.mov(rax, reserved + 0x30)?;
            a.call(rax)?;
            a.set_label(&mut try_end)?;
            a.mov(eax, 0x11)?;
            a.jmp(done)?;
            a.set_label(&mut landing)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + LANDING_RAX), rax)?;
            log(a, results, TAG_LANDING)?;
            a.mov(eax, 7)?;
            a.jmp(done)?;
            a.set_label(&mut recovery)?;
            // The fault is at the call's target, with the return address
            // pushed: drop it before the epilogue.
            a.add(rsp, 8)?;
            log(a, results, TAG_RECOVERED)?;
            a.mov(eax, 0x2F)?;
            a.set_label(&mut done)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![try_begin, try_end, landing, recovery, end])
        });
        let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(labels[0]),
            end: builder.rva(labels[1]),
            handler: builder.rva(filter_at),
            jump_target: builder.rva(labels[2]),
        }]);
        builder.function(
            function,
            labels[4],
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let recovery = labels[3];
        let uef = vectored(
            &mut builder,
            TAG_UNHANDLED_FILTER,
            STATUS_ACCESS_VIOLATION,
            Some((reserved, reserved + fx::RESERVED_SIZE as u64)),
            Fix::RipTo(recovery),
            EXCEPTION_CONTINUE_EXECUTION,
        );
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let one_at_a_time = host_handlers_lock();
        // SAFETY: the filter is a leaf in the arena with the documented
        // signature; the previous filter is restored right after.
        let previous = unsafe {
            win32::SetUnhandledExceptionFilter(Some(std::mem::transmute::<
                u64,
                win32::VectoredHandler,
            >(uef)))
        };
        let host_value = run_host(&module, &arena, function);
        // SAFETY: restoring what was there.
        unsafe { win32::SetUnhandledExceptionFilter(previous) };
        drop(one_at_a_time);
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["unhandled filter", "recovered"],
            "the host does not consult the frame's filter: the return address is EndAddress, outside the scope"
        );
        assert_eq!(theirs.information, [8, reserved + 0x30]);
        assert_eq!(host_value, 0x2F);

        module.clear_results(&arena, &mut guest);
        guest
            .call_api("SetUnhandledExceptionFilter", [uef, 0, 0, 0])
            .expect("SetUnhandledExceptionFilter");
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not reach the unhandled filter: {error:#}")
        });
        guest
            .call_api("SetUnhandledExceptionFilter", [0, 0, 0, 0])
            .expect("SetUnhandledExceptionFilter");
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "scope ending on the call", false);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (scope ending on the call): {:?} on both sides — the frame's filter never ran; returned {host_value}",
            theirs.log_names()
        );
    }

    // -----------------------------------------------------------------------
    // Guest-only: the refusals by name
    // -----------------------------------------------------------------------

    /// A language handler on the dispatch pass answering
    /// `ExceptionNestedException`, `ExceptionCollidedUnwind` or a value that
    /// is no disposition at all: each refused by name (the host raises
    /// `STATUS_INVALID_DISPOSITION` for the last and resumes a collided
    /// unwind from the handler's dispatcher context, neither modelled).
    #[test]
    fn a_language_handler_answering_no_disposition_is_refused_by_name() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        for (index, answer, needles) in [
            (
                33u64,
                2u32,
                [
                    "answered ExceptionNestedException (2)",
                    "which this dispatcher does not model",
                ],
            ),
            (
                34,
                3,
                [
                    "answered ExceptionCollidedUnwind (3)",
                    "which this dispatcher does not model",
                ],
            ),
            (
                35,
                7,
                [
                    "answered 0x7, which is no EXCEPTION_DISPOSITION",
                    "the host raises STATUS_INVALID_DISPOSITION",
                ],
            ),
        ] {
            let arena = Arena::new(index);
            let mut guest = Guest::bare(&arena);
            let mut builder = ModuleBuilder::new(&arena, &mut guest);
            let (thunk_rva, slot) = builder.handler_thunk();
            let guarded = guarded(&mut builder, |a| {
                a.xor(ecx, ecx)?;
                a.mov(dword_ptr(rcx), 1)
            });
            // The frame's own language handler: not the thunk, a funclet
            // answering `answer`.
            let (handler, _) = builder.code(|a| {
                a.mov(eax, answer)?;
                a.ret()?;
                Ok(vec![])
            });
            let handler_rva = builder.rva(handler);
            builder.function(
                guarded.function,
                guarded.end,
                guarded_unwind_info(BOTH_HANDLERS, Some((handler_rva, &[]))),
            );
            let module = builder.finish(thunk_rva, slot);
            module.clear_results(&arena, &mut guest);
            let error = run_guest(&module, &mut guest, guarded.function)
                .expect_err("a disposition the dispatcher does not model must fail the run")
                .to_string();
            for needle in needles {
                assert!(
                    error.contains(needle),
                    "disposition {answer}: the refusal must say `{needle}`; it says: {error}"
                );
            }
            assert!(
                error.contains(&format!("the language handler at {handler:#x}")),
                "disposition {answer}: the refusal names the handler; it says: {error}"
            );
            eprintln!("seh oracle (disposition {answer}): refused by name");
        }
    }

    /// A vectored handler that calls `RtlUnwindEx` to the faulting
    /// function's frame — a frame of the run *above* the handler's own: the
    /// walk from the handler reaches its run's return sentinel first and
    /// refuses by name rather than crossing into frames it does not own.
    #[test]
    fn an_unwind_to_a_frame_above_the_handlers_run_is_refused_by_name() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(36);
        let mut guest = Guest::bare(&arena);
        let unwind_ex = guest.trampoline("RtlUnwindEx");
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let guarded = guarded(&mut builder, |a| {
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)
        });
        builder.function(guarded.function, guarded.end, guarded_unwind_info(0, None));
        let context_buffer = builder.base() + 0x8000;
        let landing = guarded.landing;
        // veh(rcx = pointers): RtlUnwindEx(TargetFrame = the guarded frame,
        // TargetIp = its landing pad, NULL, 0, a context buffer, NULL).
        let (veh, _) = builder.code(|a| {
            a.sub(rsp, 0x38)?;
            a.mov(rax, results)?;
            a.mov(rcx, qword_ptr(rax + FRAME_RSP))?;
            a.mov(rdx, landing)?;
            a.xor(r8d, r8d)?;
            a.xor(r9d, r9d)?;
            a.mov(rax, context_buffer)?;
            a.mov(qword_ptr(rsp + 0x20), rax)?;
            a.mov(qword_ptr(rsp + 0x28), 0)?;
            a.mov(rax, unwind_ex)?;
            a.call(rax)?;
            a.mov(eax, 0xffff_ffffu32)?;
            a.add(rsp, 0x38)?;
            a.ret()?;
            Ok(vec![])
        });
        let module = builder.finish(thunk_rva, slot);

        module.clear_results(&arena, &mut guest);
        let handle = guest
            .call_api("AddVectoredExceptionHandler", [1, veh, 0, 0])
            .expect("AddVectoredExceptionHandler");
        let error = run_guest(&module, &mut guest, guarded.function)
            .expect_err("an unwind out of the handler's own run must fail the run")
            .to_string();
        guest
            .call_api("RemoveVectoredExceptionHandler", [handle, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        for needle in [
            "RtlUnwindEx",
            "is a return sentinel",
            "the walk reached the end of this run's stack without meeting TargetFrame",
            "belongs to a run above the handler being unwound, which this dispatcher does not cross",
            "the vectored exception handler at",
            "(guest-call depth 1) failed",
        ] {
            assert!(
                error.contains(needle),
                "the refusal must say `{needle}`; it says: {error}"
            );
        }
        eprintln!("seh oracle (unwind above the handler's run): refused by name");
    }

    /// An unwind handler that, while the unwind pass is in progress, makes
    /// the dispatcher land — by calling `__C_specific_handler` itself with a
    /// dispatching record and a scope that executes the handler in the
    /// frame being unwound to — abandons its own run with that landing: a
    /// collided unwind, refused by name in the unwind that called it.
    #[test]
    fn an_unwind_handler_that_lands_during_an_unwind_is_refused_as_collided() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(37);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let base = builder.base();
        let thunk = base + u64::from(thunk_rva);
        // f: `__try { g(); } __except(EXCEPTION_EXECUTE_HANDLER) { landing }`.
        let (f, f_labels) = builder.code(|a| {
            let mut try_begin = a.create_label();
            let mut after_call = a.create_label();
            let mut try_end = a.create_label();
            let mut landing = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            let mut g_slot = a.create_label();
            guarded_prologue(a, results)?;
            a.set_label(&mut try_begin)?;
            a.call(qword_ptr(g_slot))?;
            a.set_label(&mut after_call)?;
            a.nop()?;
            a.set_label(&mut try_end)?;
            a.mov(eax, 0x11)?;
            a.jmp(done)?;
            a.set_label(&mut landing)?;
            a.mov(rcx, results)?;
            a.mov(qword_ptr(rcx + LANDING_RAX), rax)?;
            log(a, results, TAG_LANDING)?;
            a.mov(eax, 7)?;
            a.set_label(&mut done)?;
            guarded_epilogue(a)?;
            a.set_label(&mut end)?;
            a.nop()?;
            a.set_label(&mut g_slot)?;
            a.dq(&[0])?;
            Ok(vec![try_begin, after_call, try_end, landing, end, g_slot])
        });
        let f_resume = f_labels[1];
        let landing_rva = builder.rva(f_labels[3]);
        // g: faults; its info carries UNW_FLAG_UHANDLER naming `h`.
        let (g, g_labels) = builder.code(|a| {
            let mut end = a.create_label();
            a.sub(rsp, 0x28)?;
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)?;
            a.nop()?;
            a.add(rsp, 0x28)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![end])
        });
        // h(rcx = record, rdx = establisher, r8 = context, r9 = dispatcher):
        // g's unwind handler. Builds, on its own stack, a copy of the
        // context patched to f's frame (Rip after the call, Rsp = f's
        // frame), a dispatching record, a dispatcher context naming that
        // context, and a scope table whose one scope covers everything with
        // `EXCEPTION_EXECUTE_HANDLER` and f's landing pad — and calls
        // `__C_specific_handler` with them, as if dispatching a new
        // exception in f: the shim unwinds to f's frame and lands, which
        // abandons h's run.
        let (h, _) = builder.code(|a| {
            a.sub(rsp, 0x6c8)?;
            a.mov(rsi, r8)?;
            a.lea(rdi, qword_ptr(rsp + 0x150))?;
            a.mov(ecx, 0x4d0u32)?;
            a.rep().movsb()?;
            a.mov(rax, f_resume)?;
            a.mov(qword_ptr(rsp + 0x150 + 0xf8), rax)?;
            a.mov(rax, results)?;
            a.mov(rdx, qword_ptr(rax + FRAME_RSP))?;
            a.mov(qword_ptr(rsp + 0x150 + 0x98), rdx)?;
            // The record: a private code, flags 0 (dispatching), nothing
            // chained, no parameters.
            a.mov(dword_ptr(rsp + 0x40), 0xE0DE_0006u32 as i32)?;
            a.mov(dword_ptr(rsp + 0x44), 0)?;
            a.mov(qword_ptr(rsp + 0x48), 0)?;
            a.mov(qword_ptr(rsp + 0x50), rax)?;
            a.mov(dword_ptr(rsp + 0x58), 0)?;
            // The dispatcher context.
            a.mov(rax, f_resume)?;
            a.mov(qword_ptr(rsp + 0xe0), rax)?;
            a.mov(rax, base)?;
            a.mov(qword_ptr(rsp + 0xe8), rax)?;
            a.mov(qword_ptr(rsp + 0xf0), 0)?;
            a.mov(qword_ptr(rsp + 0xf8), rdx)?;
            a.mov(qword_ptr(rsp + 0x100), 0)?;
            a.lea(rax, qword_ptr(rsp + 0x150))?;
            a.mov(qword_ptr(rsp + 0x108), rax)?;
            a.mov(qword_ptr(rsp + 0x110), 0)?;
            a.lea(rax, qword_ptr(rsp + 0x130))?;
            a.mov(qword_ptr(rsp + 0x118), rax)?;
            a.mov(qword_ptr(rsp + 0x120), 0)?;
            a.mov(qword_ptr(rsp + 0x128), 0)?;
            // The scope table: one scope over every RVA, EXECUTE_HANDLER,
            // jump to f's landing pad.
            a.mov(dword_ptr(rsp + 0x130), 1)?;
            a.mov(dword_ptr(rsp + 0x134), 0)?;
            a.mov(dword_ptr(rsp + 0x138), -1)?;
            a.mov(dword_ptr(rsp + 0x13c), 1)?;
            a.mov(dword_ptr(rsp + 0x140), landing_rva as i32)?;
            a.lea(rcx, qword_ptr(rsp + 0x40))?;
            a.lea(r8, qword_ptr(rsp + 0x150))?;
            a.lea(r9, qword_ptr(rsp + 0xe0))?;
            a.mov(rax, thunk)?;
            a.call(rax)?;
            a.mov(eax, 1)?;
            a.add(rsp, 0x6c8)?;
            a.ret()?;
            Ok(vec![])
        });
        let h_rva = builder.rva(h);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(f_labels[0]),
            end: builder.rva(f_labels[2]),
            handler: 1,
            jump_target: landing_rva,
        }]);
        builder.function(
            f,
            f_labels[4],
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        builder.function(
            g,
            g_labels[0],
            guarded_unwind_info(UNW_FLAG_UHANDLER, Some((h_rva, &[]))),
        );
        let module = builder.finish(thunk_rva, slot);
        guest.put(f_labels[5], &g.to_le_bytes());

        module.clear_results(&arena, &mut guest);
        let error = run_guest(&module, &mut guest, f)
            .expect_err("a collided unwind must fail the run")
            .to_string();
        for needle in [
            "the unwind handler at",
            "unwound past its own call while an unwind was in progress",
            "a collided unwind, which this dispatcher does not model",
        ] {
            assert!(
                error.contains(needle),
                "the refusal must say `{needle}`; it says: {error}"
            );
        }
        eprintln!("seh oracle (collided unwind): refused by name");
    }

    /// Bounded native measurement of a frame filter fault. A second entry
    /// declines so a host redispatch can be observed without infinite recursion.
    fn faulting_frame_filter_measurement(plain: bool) {
        use remu64::memory::MemoryTrait as _;
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(43);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let guarded = guarded(&mut builder, |a| {
            if plain {
                a.int3()
            } else {
                a.xor(ecx, ecx)?;
                a.mov(dword_ptr(rcx), 1)
            }
        });
        let (faulting, _) = builder.code(|a| {
            let mut done = a.create_label();
            log(a, results, TAG_FILTER_INNER)?;
            record_pointers(a, results)?;
            a.mov(r11, qword_ptr(rax + HITS))?;
            a.mov(r10, qword_ptr(rax + FLAGS))?;
            a.mov(qword_ptr(rax + r11 * 8 + 0x1a0), r10)?;
            a.inc(qword_ptr(rax + HITS))?;
            a.cmp(qword_ptr(rax + HITS), 1)?;
            a.jne(done)?;
            a.xor(r10d, r10d)?;
            a.mov(dword_ptr(r10), 1)?;
            a.set_label(&mut done)?;
            a.xor(eax, eax)?;
            a.ret()?;
            Ok(vec![])
        });
        let outer = filter(&mut builder, TAG_FILTER_OUTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[
            Scope {
                begin: builder.rva(guarded.try_begin),
                end: builder.rva(guarded.try_end),
                handler: builder.rva(faulting),
                jump_target: builder.rva(guarded.landing),
            },
            Scope {
                begin: builder.rva(guarded.try_begin),
                end: builder.rva(guarded.try_end),
                handler: builder.rva(outer),
                jump_target: builder.rva(guarded.landing),
            },
        ]);
        builder.function(
            guarded.function,
            guarded.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);
        module.clear_results(&arena, &mut guest);
        let host_value = run_host(&module, &arena, guarded.function);
        let theirs = module.host_results(&arena);
        let host_flags = [
            arena.host_u64(results + 0x1a0),
            arena.host_u64(results + 0x1a8),
        ];
        assert_eq!(
            host_flags,
            [0, 0x10],
            "native first and repeated inner flags"
        );
        eprintln!("nested x64 HOST: {theirs:?}; returned {host_value}");
        module.clear_results(&arena, &mut guest);
        let guest_value = if plain {
            run_plain_hooks(&module, &mut guest, guarded.function)
        } else {
            run_guest(&module, &mut guest, guarded.function)
        };
        let ours = module.guest_results(&guest);
        eprintln!("nested x64 GUEST: {ours:?}; outcome {guest_value:?}");
        if plain {
            // The literal is the host's filter order up to the refused landing.
            assert_eq!(
                ours.log_names(),
                ["filter(inner)", "filter(inner)", "filter(outer)"]
            );
        } else {
            assert_eq!(ours.log_names(), theirs.log_names(), "nested filter order");
        }
        assert_eq!(ours.flags, theirs.flags, "nested filter flags");
        let memory = &guest.executor.vm_context.engine.memory;
        let guest_flags = [
            memory.read_u64(results + 0x1a0).unwrap(),
            memory.read_u64(results + 0x1a8).unwrap(),
        ];
        assert_eq!(guest_flags, host_flags, "flags on each inner invocation");
        assert!(
            !guest
                .executor
                .windows_environment()
                .unwrap()
                .state()
                .exceptions
                .has_pending_landing()
        );
        if plain {
            let message = guest_value.unwrap_err().to_string();
            assert!(message.contains("in a run rdex does not own"), "{message}");
        } else {
            assert_eq!(guest_value.unwrap(), host_value, "nested filter outcome");
        }
    }

    #[test]
    fn faulting_frame_filter_native_redispatch_measurement() {
        faulting_frame_filter_measurement(false);
    }

    #[test]
    fn plain_hooks_reset_preserves_the_x64_filter_bridge() {
        faulting_frame_filter_measurement(true);
    }

    /// A's filter faults while B owns the eventual landing. Measure before
    /// comparing: ownership and the termination pass are host observations.
    fn outer_function_after_faulting_filter(with_finally: bool, edit_record: bool) {
        use remu64::memory::MemoryTrait as _;
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(44 + u64::from(with_finally) + 2 * u64::from(edit_record));
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let results = builder.results();
        let (thunk, slots) = builder.code(|a| {
            let mut slot = a.create_label();
            let mut full = a.create_label();
            a.mov(rax, results)?;
            a.mov(r11, qword_ptr(rax + 0x400))?;
            a.cmp(r11, 8)?;
            a.jae(full)?;
            a.inc(qword_ptr(rax + 0x400))?;
            a.imul_3(r11, r11, 24)?;
            a.mov(r10, qword_ptr(r8 + 0xf8))?;
            a.mov(qword_ptr(rax + r11 + 0x408), r10)?;
            a.mov(r10, qword_ptr(r9 + 0x28))?;
            a.mov(r10, qword_ptr(r10 + 0xf8))?;
            a.mov(qword_ptr(rax + r11 + 0x410), r10)?;
            a.mov(r10d, dword_ptr(rcx + 4))?;
            a.mov(qword_ptr(rax + r11 + 0x418), r10)?;
            a.set_label(&mut full)?;
            a.jmp(qword_ptr(slot))?;
            a.set_label(&mut slot)?;
            a.dq(&[0])?;
            Ok(vec![slot])
        });
        let (thunk_rva, slot) = (builder.rva(thunk), slots[0]);
        let a_frame = guarded(&mut builder, |a| {
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)
        });
        let (faulting, _) = builder.code(|a| {
            let mut search = a.create_label();
            log(a, results, TAG_FILTER_INNER)?;
            record_pointers(a, results)?;
            a.mov(r11, qword_ptr(rax + HITS))?;
            a.mov(r10, qword_ptr(rax + FLAGS))?;
            a.mov(qword_ptr(rax + r11 * 8 + 0x1a0), r10)?;
            a.inc(qword_ptr(rax + HITS))?;
            a.cmp(qword_ptr(rax + HITS), 1)?;
            a.jne(search)?;
            a.xor(r10d, r10d)?;
            a.mov(dword_ptr(r10), 1)?;
            a.set_label(&mut search)?;
            if edit_record {
                // record_pointers leaves r8 pointing at EXCEPTION_RECORD.
                a.mov(qword_ptr(r8 + 0x20), 0x1234_5678)?;
            }
            a.xor(eax, eax)?;
            a.ret()?;
            Ok(vec![])
        });
        let mut a_scopes = Vec::new();
        if with_finally {
            let termination = finally(&mut builder);
            a_scopes.push(Scope {
                begin: builder.rva(a_frame.try_begin),
                end: builder.rva(a_frame.try_end),
                handler: builder.rva(termination),
                jump_target: 0,
            });
        }
        a_scopes.push(Scope {
            begin: builder.rva(a_frame.try_begin),
            end: builder.rva(a_frame.try_end),
            handler: builder.rva(faulting),
            jump_target: builder.rva(a_frame.landing),
        });
        builder.function(
            a_frame.function,
            a_frame.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scope_table(&a_scopes)))),
        );
        let b_frame = guarded(&mut builder, |a| {
            a.mov(rax, a_frame.function)?;
            a.call(rax)
        });
        let outer = filter(&mut builder, TAG_FILTER_OUTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(b_frame.try_begin),
            end: builder.rva(b_frame.try_end),
            handler: builder.rva(outer),
            jump_target: builder.rva(b_frame.landing),
        }]);
        builder.function(
            b_frame.function,
            b_frame.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);
        module.clear_results(&arena, &mut guest);
        let host_value = run_host(&module, &arena, b_frame.function);
        let theirs = module.host_results(&arena);
        let host_flags = [
            arena.host_u64(results + 0x1a0),
            arena.host_u64(results + 0x1a8),
        ];
        eprintln!(
            "S8fix x64 HOST finally={with_finally} edit={edit_record}: {theirs:?}; inner flags={host_flags:?}; returned={host_value}"
        );
        assert_eq!(host_value, 7);
        let count = arena.host_u64(results + 0x400);
        let contexts: Vec<_> = (0..count)
            .map(|i| {
                [
                    arena.host_u64(results + 0x408 + i * 24),
                    arena.host_u64(results + 0x410 + i * 24),
                    arena.host_u64(results + 0x418 + i * 24),
                ]
            })
            .collect();
        eprintln!("S8fix x64 HOST [Context.Rip, Dispatcher.Context.Rip, flags]: {contexts:x?}");
        module.clear_results(&arena, &mut guest);
        let value = run_guest(&module, &mut guest, b_frame.function);
        let ours = module.guest_results(&guest);
        let count = guest
            .executor
            .vm_context
            .engine
            .memory
            .read_u64(results + 0x400)
            .unwrap();
        let our_contexts: Vec<_> = (0..count)
            .map(|i| {
                [
                    guest
                        .executor
                        .vm_context
                        .engine
                        .memory
                        .read_u64(results + 0x408 + i * 24)
                        .unwrap(),
                    guest
                        .executor
                        .vm_context
                        .engine
                        .memory
                        .read_u64(results + 0x410 + i * 24)
                        .unwrap(),
                    guest
                        .executor
                        .vm_context
                        .engine
                        .memory
                        .read_u64(results + 0x418 + i * 24)
                        .unwrap(),
                ]
            })
            .collect();
        eprintln!(
            "S8fix x64 GUEST [Context.Rip, Dispatcher.Context.Rip, flags]: {our_contexts:x?}"
        );
        assert_eq!(
            our_contexts.len(),
            contexts.len(),
            "language-handler invocation count"
        );
        for (ours, host) in our_contexts.iter().zip(&contexts) {
            assert_eq!(
                (ours[0], ours[2]),
                (host[0], host[2]),
                "handler fault/unwind context and flags"
            );
            if (module.base..module.base + 0x10000).contains(&host[1]) {
                assert_eq!(
                    ours[1], host[1],
                    "Dispatcher.ContextRecord is the virtual-unwind caller, not always the fault"
                );
            } else {
                assert_eq!(
                    ours[1],
                    guest.executor.vm_context.layout.return_sentinel(),
                    "the outer caller is native test code or the guest executor sentinel"
                );
            }
        }
        eprintln!(
            "S8fix x64 GUEST finally={with_finally} edit={edit_record}: {ours:?}; returned={value:?}"
        );
        assert_eq!(ours.log_names(), theirs.log_names(), "frame order/landing");
        assert_eq!(ours.finally_count, theirs.finally_count, "termination pass");
        assert_eq!(ours.information, theirs.information, "ContinueSearch edits");
        assert_eq!(ours.flags, theirs.flags, "outer flags");
        let memory = &guest.executor.vm_context.engine.memory;
        assert_eq!(
            [
                memory.read_u64(results + 0x1a0).unwrap(),
                memory.read_u64(results + 0x1a8).unwrap()
            ],
            host_flags
        );
        assert_eq!(value.unwrap(), host_value, "landing belongs to B");
        assert!(
            !guest
                .executor
                .windows_environment()
                .unwrap()
                .state()
                .exceptions
                .has_pending_landing()
        );
    }

    #[test]
    fn caller_except_lands_after_a_callees_filter_faults_native() {
        outer_function_after_faulting_filter(false, false);
    }

    #[test]
    fn callee_finally_runs_when_a_faulting_filter_lands_in_its_caller_native() {
        outer_function_after_faulting_filter(true, false);
    }

    #[test]
    fn continue_search_edits_survive_a_nested_frame_boundary_native() {
        outer_function_after_faulting_filter(false, true);
    }

    #[test]
    fn guest_written_context_bridge_cycles_are_refused_by_name() {
        for two in [false, true] {
            let arena = Arena::new(48 + u64::from(two));
            let mut guest = Guest::bare(&arena);
            let specific = guest.trampoline("__C_specific_handler");
            let mut builder = ModuleBuilder::new(&arena, &mut guest);
            let base = builder.base();
            let (thunk, slot) = builder.handler_thunk();
            let record = base + 0x8000;
            let dc = base + 0x8100;
            let ctx = base + 0x8200;
            let dc2 = base + 0x8800;
            let ctx2 = base + 0x8900;
            let scopes = base + 0x9000;
            let scopes2 = base + 0x9100;
            let (fault, _) = builder.code(|a| {
                a.xor(eax, eax)?;
                a.mov(dword_ptr(rax), 1)?;
                a.ret()?;
                Ok(vec![])
            });
            let (second, _) = builder.code(|a| {
                a.sub(rsp, 0x28)?;
                a.mov(rax, ctx2)?;
                a.mov(r10, 0xffff_8000_0001_0010u64)?;
                a.mov(qword_ptr(rax + 0xf8), r10)?;
                a.mov(qword_ptr(rax + 0x98), rsp)?;
                a.mov(rcx, record)?;
                a.mov(rdx, rsp)?;
                a.mov(r8, ctx2)?;
                a.mov(r9, dc2)?;
                a.mov(rax, specific)?;
                a.call(rax)?;
                a.add(rsp, 0x28)?;
                a.ret()?;
                Ok(vec![])
            });
            let (entry, _) = builder.code(|a| {
                a.sub(rsp, 0x28)?;
                a.mov(rax, ctx)?;
                a.mov(
                    r10,
                    if two {
                        0xffff_8000_0001_0020u64
                    } else {
                        0xffff_8000_0001_0010u64
                    },
                )?;
                a.mov(qword_ptr(rax + 0xf8), r10)?;
                a.mov(qword_ptr(rax + 0x98), rsp)?;
                a.mov(rcx, record)?;
                a.mov(rdx, rsp)?;
                a.mov(r8, ctx)?;
                a.mov(r9, dc)?;
                a.mov(rax, specific)?;
                a.call(rax)?;
                a.add(rsp, 0x28)?;
                a.ret()?;
                Ok(vec![])
            });
            let filter_rva = builder.rva(if two { second } else { fault });
            let fault_rva = builder.rva(fault);
            let module = builder.finish(thunk, slot);
            guest.put(record, &0xc000_0005u32.to_le_bytes());
            for (dispatcher, context, table, filter) in [
                (dc, ctx, scopes, filter_rva),
                (dc2, ctx2, scopes2, fault_rva),
            ] {
                guest.put(context + 0x30, &0x0010_000fu32.to_le_bytes());
                guest.put(dispatcher, &(base + 0x1000).to_le_bytes());
                guest.put(dispatcher + 8, &base.to_le_bytes());
                guest.put(dispatcher + 0x28, &context.to_le_bytes());
                guest.put(dispatcher + 0x38, &table.to_le_bytes());
                guest.put(
                    table,
                    &scope_table(&[Scope {
                        begin: 0,
                        end: u32::MAX,
                        handler: filter,
                        jump_target: 0x1000,
                    }]),
                );
            }
            let error = run_guest(&module, &mut guest, entry)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("scope-bridge cycle or non-decreasing run depth"),
                "two={two}: {error}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // An exception caught inside a handler: the landing is the handler's
    // run's, not the outer run's (the fix-round-1 regression)
    // -----------------------------------------------------------------------

    /// What the handler's `__try` body does: raise a private code through
    /// `RaiseException`, or execute `int3`.
    #[derive(Debug, Clone, Copy)]
    enum InsideHandler {
        Raise,
        Int3,
    }

    /// `f: __try { *(int*)0 = 1 } __except(filter(outer)) { landing }` with
    /// a vectored handler that, for `STATUS_ACCESS_VIOLATION` only, does
    /// `__try { body } __except(filter(inner)) { landing }` and answers
    /// `EXCEPTION_CONTINUE_SEARCH`. Returns the module, `f`, the handler,
    /// and the `RaiseException` slot to fill per side.
    fn handler_with_its_own_try(
        arena: &Arena,
        guest: &mut Guest,
        body: InsideHandler,
    ) -> (SynthModule, u64, u64, u64) {
        let arena_low = arena.base;
        let arena_high = arena.base + fx::ARENA_SIZE as u64;
        let mut builder = ModuleBuilder::new(arena, guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let results = builder.results();
        let guarded = guarded(&mut builder, |a| {
            a.xor(ecx, ecx)?;
            a.mov(dword_ptr(rcx), 1)
        });
        let outer_filter = filter(&mut builder, TAG_FILTER_OUTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(guarded.try_begin),
            end: builder.rva(guarded.try_end),
            handler: builder.rva(outer_filter),
            jump_target: builder.rva(guarded.landing),
        }]);
        builder.function(
            guarded.function,
            guarded.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        // The vectored handler, a guarded function of its own: the same
        // four-byte prologue, so `guarded_unwind_info` describes it, and no
        // record of its frame (the outer filter's establisher is compared
        // against `f`'s).
        let (handler, labels) = builder.code(|a| {
            let mut search = a.create_label();
            let mut try_begin = a.create_label();
            let mut try_end = a.create_label();
            let mut landing = a.create_label();
            let mut done = a.create_label();
            let mut end = a.create_label();
            let mut raise_slot = a.create_label();
            a.sub(rsp, 0x28)?;
            a.mov(r8, qword_ptr(rcx))?;
            a.cmp(dword_ptr(r8), STATUS_ACCESS_VIOLATION as i32)?;
            a.jne(search)?;
            // Only this arena's fault: vectored handlers are process-wide,
            // and another case's access violation in another thread would
            // otherwise run this one (it did, and doubled the log).
            a.mov(r10, qword_ptr(r8 + 0x10))?;
            a.mov(rax, arena_low)?;
            a.cmp(r10, rax)?;
            a.jb(search)?;
            a.mov(rax, arena_high)?;
            a.cmp(r10, rax)?;
            a.jae(search)?;
            a.set_label(&mut try_begin)?;
            match body {
                InsideHandler::Raise => {
                    a.xor(r9d, r9d)?;
                    a.xor(r8d, r8d)?;
                    a.xor(edx, edx)?;
                    a.mov(ecx, 0xE0DE_0010u32)?;
                    a.call(qword_ptr(raise_slot))?;
                }
                InsideHandler::Int3 => {
                    a.int3()?;
                }
            }
            a.nop()?;
            a.set_label(&mut try_end)?;
            a.jmp(done)?;
            a.set_label(&mut landing)?;
            log(a, results, TAG_LANDING)?;
            a.set_label(&mut done)?;
            a.mov(eax, 7)?;
            a.add(rsp, 0x28)?;
            a.ret()?;
            a.set_label(&mut search)?;
            a.xor(eax, eax)?;
            a.add(rsp, 0x28)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            a.set_label(&mut raise_slot)?;
            a.dq(&[0])?;
            Ok(vec![try_begin, try_end, landing, end, raise_slot])
        });
        let inner_filter = filter(&mut builder, TAG_FILTER_INNER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(labels[0]),
            end: builder.rva(labels[1]),
            handler: builder.rva(inner_filter),
            jump_target: builder.rva(labels[2]),
        }]);
        builder.function(
            handler,
            labels[3],
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);
        (module, guarded.function, handler, labels[4])
    }

    /// The re-review's probe: a vectored handler catching its own
    /// `RaiseException` under `__try/__except` while handling `f`'s access
    /// violation. Both landings happen, each in its own run, and `f`'s
    /// `__except` returns 7 — on both sides. At `87866ea` the handler's
    /// landing was applied to the outer run and the handler's `ret` went
    /// through the wrong sentinel.
    #[test]
    fn a_handler_catching_its_own_raise_exception_lands_in_its_own_run() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(40);
        let mut guest = Guest::bare(&arena);
        let (module, function, handler, raise_slot) =
            handler_with_its_own_try(&arena, &mut guest, InsideHandler::Raise);

        module.clear_results(&arena, &mut guest);
        let host_raise = host_export("kernel32.dll", c"RaiseException");
        arena.host_put(raise_slot, &host_raise.to_le_bytes());
        let host_value = with_host_vectored(true, handler, || run_host(&module, &arena, function));
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["filter(inner)", "landing", "filter(outer)", "landing"],
            "the host: the handler's own __except lands inside the handler, then f's"
        );
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let guest_raise = guest.trampoline("RaiseException");
        guest.put(raise_slot, &guest_raise.to_le_bytes());
        let registered = guest
            .call_api("AddVectoredExceptionHandler", [1, handler, 0, 0])
            .expect("AddVectoredExceptionHandler");
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not land in the handler's own run: {error:#}")
        });
        guest
            .call_api("RemoveVectoredExceptionHandler", [registered, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        let ours = module.guest_results(&guest);
        assert_agree(
            &theirs,
            &ours,
            "RaiseException caught inside a handler",
            false,
        );
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (RaiseException caught inside a handler): {:?} on both sides, returned {host_value}",
            theirs.log_names()
        );
    }

    /// The same shape with `int3` under the handler's `__try`.
    #[test]
    fn a_handler_catching_its_own_int3_lands_in_its_own_run() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(41);
        let mut guest = Guest::bare(&arena);
        let (module, function, handler, _) =
            handler_with_its_own_try(&arena, &mut guest, InsideHandler::Int3);

        module.clear_results(&arena, &mut guest);
        let host_value = with_host_vectored(true, handler, || run_host(&module, &arena, function));
        let theirs = module.host_results(&arena);
        assert_eq!(
            theirs.log_names(),
            ["filter(inner)", "landing", "filter(outer)", "landing"],
            "the host: the handler's own __except lands inside the handler, then f's"
        );
        assert_eq!(host_value, 7);

        module.clear_results(&arena, &mut guest);
        let registered = guest
            .call_api("AddVectoredExceptionHandler", [1, handler, 0, 0])
            .expect("AddVectoredExceptionHandler");
        let guest_value = run_guest(&module, &mut guest, function).unwrap_or_else(|error| {
            panic!("the emulator did not land in the handler's own run: {error:#}")
        });
        guest
            .call_api("RemoveVectoredExceptionHandler", [registered, 0, 0, 0])
            .expect("RemoveVectoredExceptionHandler");
        let ours = module.guest_results(&guest);
        assert_agree(&theirs, &ours, "int3 caught inside a handler", false);
        assert_eq!(guest_value, host_value);
        eprintln!(
            "seh oracle (int3 caught inside a handler): {:?} on both sides, returned {host_value}",
            theirs.log_names()
        );
    }

    /// An `__except` that would unwind, reached from a run rdex does not
    /// own — `ExecutionController::execute_with_hooks` with rdex's hooks
    /// inside a caller's — is refused by name: the nested handler call
    /// stopped the engine and no loop can restart it at the landing.
    #[test]
    fn an_unwind_on_the_plain_hooks_path_is_refused_by_name() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        use rdex::{CallingConvention, ExecutionController, ExecutionHooks, ReturnKind};
        let arena = Arena::new(42);
        let mut guest = Guest::bare(&arena);
        let mut builder = ModuleBuilder::new(&arena, &mut guest);
        let (thunk_rva, slot) = builder.handler_thunk();
        let guarded = guarded(&mut builder, |a| a.int3());
        let filter_at = filter(&mut builder, TAG_FILTER, EXCEPTION_EXECUTE_HANDLER);
        let scopes = scope_table(&[Scope {
            begin: builder.rva(guarded.try_begin),
            end: builder.rva(guarded.try_end),
            handler: builder.rva(filter_at),
            jump_target: builder.rva(guarded.landing),
        }]);
        builder.function(
            guarded.function,
            guarded.end,
            guarded_unwind_info(BOTH_HANDLERS, Some((thunk_rva, &scopes))),
        );
        let module = builder.finish(thunk_rva, slot);
        module.guest_handler(&mut guest);
        module.clear_results(&arena, &mut guest);

        let sentinel = guest.executor.vm_context.layout.return_sentinel();
        CallingConvention::setup_fastcall(
            &mut guest.executor.vm_context,
            vec![],
            sentinel,
            ReturnKind::InRegister,
        )
        .unwrap();
        let mut tracer = rdex::tracer::InstructionTracer::new(false);
        let environment = guest.executor.environment.as_mut().unwrap();
        let mut hooks =
            ExecutionHooks::new(&fx::BARE, &mut tracer, None).with_environment(environment);
        let error = ExecutionController::execute_with_hooks_outcome(
            &mut guest.executor.vm_context.engine,
            guarded.function,
            sentinel,
            &mut hooks,
        )
        .expect_err("an __except reached on the plain-hooks path must be refused")
        .to_string();
        for needle in [
            "an exception handler unwound to",
            "in a run rdex does not own",
            "run through ExecutionController::execute_guest",
        ] {
            assert!(
                error.contains(needle),
                "the refusal must say `{needle}`; it says: {error}"
            );
        }
        assert_eq!(
            module.guest_results(&guest).log_names(),
            ["filter"],
            "the filter ran and chose the handler before the refusal"
        );
        eprintln!("seh oracle (unwind on the plain-hooks path): refused by name");
    }

    // -----------------------------------------------------------------------
    // The registrations
    // -----------------------------------------------------------------------

    /// The six names are registered, `__C_specific_handler` resolves under
    /// both module names a guest imports it by, and the trampoline for it
    /// is one slot.
    #[test]
    fn the_shims_are_registered_under_the_names_a_guest_imports() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(29);
        let mut guest = Guest::bare(&arena);
        let environment = guest.executor.windows_environment().unwrap();
        for name in [
            "AddVectoredExceptionHandler",
            "RemoveVectoredExceptionHandler",
            "RaiseException",
            "SetUnhandledExceptionFilter",
            "UnhandledExceptionFilter",
            "__C_specific_handler",
        ] {
            assert!(environment.is_implemented(name), "`{name}` is implemented");
        }
        let (thunk_rva, slot) = ModuleBuilder::new(&arena, &mut guest).handler_thunk();
        assert!(thunk_rva > 0 && slot > 0);
        // `GetProcAddress` ignores the module: `ntdll!__C_specific_handler`
        // and `vcruntime140!__C_specific_handler` are the same slot.
        let ntdll = guest.trampoline("__C_specific_handler");
        assert_eq!(ntdll, guest.trampoline("__C_SPECIFIC_HANDLER"));
        assert!(
            host_export("ntdll.dll", c"__C_specific_handler") != 0,
            "the host's ntdll exports __C_specific_handler"
        );
    }
}

/// Ties the oracle module's compilation to the gate's condition.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
