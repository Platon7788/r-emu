//! x86 call stacks against the host's own walker (x86-parity B.1).
//!
//! `win32_fixture/stack32.rs`, built for i686 with frame pointers forced and
//! without, parks a worker thread in a known chain that passes through a
//! system DLL's callback. The fixture walks the worker with the 32-bit
//! `dbghelp`'s `StackWalk64`, with symbols where the local stores hold them
//! (FPO and FrameData: the host's best answer). Then it writes a full and a
//! normal dump of itself with that 32-bit writer. Here each dump is loaded,
//! and the worker's `call_stack_of` is held to that walk:
//!
//! - **Precision 1.0.** Frame 0 is the context the fixture read. Every later
//!   frame is one of `StackWalk64`'s, the same `eip` and `esp`, in the same
//!   order. A frame the host does not have is a failure: a wrong frame is
//!   worse than a stop.
//! - **Recall is measured and floored.** In the full dumps every frame of
//!   the fixture's own chain is found, with frame pointers forced, without
//!   them, and in MSVC `/O2` code. In the normal dumps the count is floored
//!   at what was measured.
//!
//! The host-free rules are `x86_call_stack_test.rs`.
//!
//! # Host requirements
//!
//! Windows on x86-64 with the `i686-pc-windows-msvc` target installed.
//! `RDEX_REQUIRE_SEH32_ORACLE=1` turns the skip into a failure; the gate
//! sets it.

use std::sync::atomic::{AtomicUsize, Ordering};

mod cxx_fixture;

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

fn strict() -> bool {
    std::env::var("RDEX_REQUIRE_SEH32_ORACLE").as_deref() == Ok("1")
}

fn oracle_check(capable: bool, strict: bool, what: &str) -> bool {
    if capable {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_SEH32_ORACLE=1 but this host cannot {what}: the x86 call-stack comparisons that depend on it did not run, so they verified nothing"
        );
    }
    eprintln!("skipping: this host cannot {what}");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true, "do the thing"));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false, "do the thing"));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_x86_call_stack_oracle_needs_a_windows_x86_64_host() {
    assert!(!oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        strict(),
        "start a 32-bit Windows process"
    ));
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    use super::{oracle_check, strict};
    use rdex::minidump_modules::DiskImageOptions;
    use rdex::{Frame, FrameKind, MinidumpLoader, ProcessTrait};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::OnceLock;

    /// One `StackWalk64` frame.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct HostFrame {
        pc: u64,
        stack: u64,
        name: String,
    }

    /// One run of the fixture.
    #[derive(Debug)]
    struct Run {
        label: &'static str,
        tid: u32,
        eip: u64,
        esp: u64,
        /// The fixture's own read of the parked worker: the byte at EIP,
        /// the word at ESP, dbghelp's name for that word, and the count a
        /// `ret imm16` there pops.
        parked: (u8, u64, String, u64),
        host: Vec<HostFrame>,
        full: PathBuf,
        normal: PathBuf,
    }

    fn field<'a>(line: &'a str, name: &str) -> &'a str {
        line.split(' ')
            .find_map(|part| {
                part.strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix('='))
            })
            .unwrap_or_else(|| panic!("no {name}= in {line}"))
    }

    fn hex(text: &str) -> u64 {
        u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("the fixture prints hex")
    }

    fn symbol_path(directory: &Path) -> String {
        let mut parts = vec![directory.display().to_string()];
        if let Ok(stores) = std::env::var("RDEX_SYMBOL_STORE") {
            parts.extend(
                stores
                    .split(';')
                    .filter(|store| !store.is_empty())
                    .map(|store| format!("srv*{store}")),
            );
        }
        parts.join(";")
    }

    fn run_one(
        directory: &Path,
        label: &'static str,
        frame_pointers: bool,
        chain: Option<&Path>,
    ) -> Result<Run, String> {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("win32_fixture")
            .join("stack32.rs");
        let exe = directory.join(format!("stack32_{label}.exe"));
        let mut rustc = Command::new("rustc");
        rustc
            .args([
                "--edition",
                "2024",
                "--target",
                "i686-pc-windows-msvc",
                "-O",
            ])
            .args(["-C", "debuginfo=2"]);
        if frame_pointers {
            rustc.args(["-C", "force-frame-pointers=yes"]);
        }
        let output = rustc
            .arg(&source)
            .arg("-o")
            .arg(&exe)
            .output()
            .map_err(|error| format!("rustc could not be run: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "rustc could not build the fixture (`rustup target add i686-pc-windows-msvc` is what it wants): {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let full = directory.join(format!("stack32_{label}_full.dmp"));
        let normal = directory.join(format!("stack32_{label}_normal.dmp"));
        let mut fixture = Command::new(&exe);
        fixture.arg(&full).arg(&normal);
        let mut symbols = symbol_path(directory);
        if let Some(dll) = chain {
            fixture.arg(dll);
            // The DLL's PDB is beside it: dbghelp's FPO and FrameData for
            // the frameless chain come from there.
            if let Some(beside) = dll.parent() {
                symbols = format!("{};{symbols}", beside.display());
            }
        }
        let output = fixture
            .env("STACK32_SYMBOL_PATH", symbols)
            .output()
            .map_err(|error| format!("the fixture could not start: {error}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if !output.status.success() || !stdout.lines().any(|line| line == "done") {
            return Err(format!(
                "the fixture failed ({:?}): {stdout}{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let worker = stdout
            .lines()
            .find(|line| line.starts_with("worker "))
            .ok_or("no worker line")?;
        let host = stdout
            .lines()
            .filter(|line| line.starts_with("frame "))
            .map(|line| HostFrame {
                pc: hex(field(line, "pc")),
                stack: hex(field(line, "stack")),
                name: line
                    .split_once(" name=")
                    .map_or("?", |(_, name)| name)
                    .to_string(),
            })
            .collect();
        let parked = stdout
            .lines()
            .find(|line| line.starts_with("parked "))
            .ok_or("no parked line")?;
        let parked = (
            hex(field(parked, "at_eip")) as u8,
            hex(field(parked, "at_esp")),
            parked
                .split_once(" name=")
                .map_or("?", |(_, name)| name)
                .to_string(),
            hex(field(parked, "pops")),
        );
        Ok(Run {
            label,
            parked,
            tid: hex(field(worker, "tid")) as u32,
            eip: hex(field(worker, "eip")),
            esp: hex(field(worker, "esp")),
            host,
            full,
            normal,
        })
    }

    fn runs() -> Option<&'static [Run]> {
        static RUNS: OnceLock<Result<Vec<Run>, String>> = OnceLock::new();
        let runs = RUNS.get_or_init(|| {
            let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
                .join("x86-call-stack-oracle")
                .join(format!("run-{}", std::process::id()));
            std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
            // The MSVC chain: cl.exe x86 at /O2 (frame pointers omitted),
            // with SEH, C++ EH, a jump table, `_alloca` and stdcall.
            let built = crate::cxx_fixture::build(
                "stack32_chain.cpp",
                crate::cxx_fixture::Target::MSVC_X86.optimized(),
            )
            .map_err(|skip| format!("the MSVC chain did not build: {skip:?}"))?;
            Ok(vec![
                run_one(&directory, "fp", true, None)?,
                run_one(&directory, "nofp", false, None)?,
                run_one(&directory, "msvc", false, Some(&built.dll))?,
            ])
        });
        match runs {
            Ok(runs) => Some(runs),
            Err(reason) => {
                oracle_check(
                    false,
                    strict(),
                    &format!("run the x86 stack fixture ({reason})"),
                );
                None
            }
        }
    }

    fn load(path: &Path) -> MinidumpLoader<'static> {
        MinidumpLoader::load(path)
            .map(|loader| loader.with_disk_images(DiskImageOptions::searching()))
            .expect("the dump the fixture wrote must load")
    }

    /// The fixture's own chain, by `dbghelp`'s names: the Rust one, or
    /// for the `msvc` run the DLL's.
    fn is_chain(label: &str, name: &str) -> bool {
        let names: &[&str] = if label == "msvc" {
            &[
                "msvc_chain",
                "m_entry",
                "m_seh",
                "m_switch",
                "m_alloca",
                "m_stdcall",
                "m_leaf",
                "park",
                "level_d",
            ]
        } else {
            &["level_a", "level_b", "level_c", "level_d", "callback"]
        };
        names.iter().any(|function| name.contains(function))
    }

    /// Precision: `ours[1..]` is an ordered subsequence of `host`, by `(pc,
    /// esp)`. Returns how many of the host's chain frames ours has, of how
    /// many.
    fn compare(run: &Run, which: &str, ours: &[Frame]) -> (usize, usize) {
        let label = format!("{} {which}", run.label);
        let report = || {
            let ours: Vec<_> = ours.iter().map(|f| (f.rip, f.rsp, f.how)).collect();
            format!("ours {ours:#x?}\nhost {:#x?}", run.host)
        };
        assert!(!ours.is_empty(), "{label}: no frames");
        assert_eq!(
            (ours[0].rip, ours[0].rsp, ours[0].how),
            (run.eip, run.esp, FrameKind::Context),
            "{label}: frame 0\n{}",
            report()
        );
        let mut from = 0;
        for frame in &ours[1..] {
            let found = run.host[from..]
                .iter()
                .position(|host| (host.pc, host.stack) == (frame.rip, frame.rsp));
            match found {
                Some(index) => from += index + 1,
                // A frame the host walk skips is accepted only as the one the
                // fixture witnessed itself: the context stood on a `ret`
                // (C2/C3 at EIP), and this frame is the word at ESP, which
                // dbghelp names. That is where the thread returns, by the
                // instruction's definition; StackWalk64 on x86 resumes from
                // EBP there and drops it.
                None if frame.how == FrameKind::LeafReturn
                    && matches!(run.parked.0, 0xC2 | 0xC3)
                    && frame.rip == run.parked.1
                    && frame.rsp == run.esp + 4 + run.parked.3
                    && run.parked.2 != "?" =>
                {
                    eprintln!(
                        "{label}: frame {:#x} ({}) is proven by the ret at EIP; StackWalk64 does not have it",
                        frame.rip, run.parked.2
                    );
                }
                None => panic!(
                    "{label}: frame {:#x}/{:#x} ({:?}) is not one of StackWalk64's, in order: a frame the host does not have\n{}",
                    frame.rip,
                    frame.rsp,
                    frame.how,
                    report()
                ),
            }
        }
        let chain: Vec<_> = run
            .host
            .iter()
            .filter(|host| is_chain(run.label, &host.name))
            .collect();
        let found = chain
            .iter()
            .filter(|host| ours.iter().any(|f| (f.rip, f.rsp) == (host.pc, host.stack)))
            .count();
        // Recall over the host walk, printed with its denominator: how many
        // of StackWalk64's frames ours has. On x86 `EndOfStack` after
        // heuristic frames does not mean the walk is complete; this does.
        let host_found = run
            .host
            .iter()
            .filter(|host| ours.iter().any(|f| (f.rip, f.rsp) == (host.pc, host.stack)))
            .count();
        eprintln!(
            "{label}: {} frames, host frames found {host_found}/{}, chain {found}/{}, stop {:?}\n{}",
            ours.len(),
            run.host.len(),
            chain.len(),
            ours.last().and_then(|f| f.stop.clone()),
            report()
        );
        (found, chain.len())
    }

    #[test]
    fn every_x86_frame_is_one_the_host_walk_has_and_the_framed_chain_is_whole() {
        let Some(runs) = runs() else { return };
        for run in runs {
            assert!(
                run.host
                    .iter()
                    .filter(|host| is_chain(run.label, &host.name))
                    .count()
                    >= 5,
                "{}: StackWalk64 found the fixture's chain with its symbols: {:#x?}",
                run.label,
                run.host
            );
            for (which, path) in [("full", &run.full), ("normal", &run.normal)] {
                let loader = load(path);
                assert_eq!(
                    loader.get_architecture(),
                    rdex::ProcessArchitecture::X86,
                    "a 32-bit writer presents the 32-bit view"
                );
                let frames = loader
                    .call_stack_of(run.tid, 64)
                    .expect("an x86 thread is walked");
                let (found, chain) = compare(run, which, &frames);
                // Floors measured on 2026-12-10 with tier 2 (stack height
                // from code, entry and forward): the full dumps give every
                // chain frame with frame pointers or without, MSVC `/O2`
                // included. The normal dumps carry no module pages and fewer
                // are found there (3 of 5 and 5 of 9); they must not fall
                // silently.
                let floor = match (run.label, which) {
                    (_, "full") | ("fp", _) => chain,
                    ("nofp", _) => 3,
                    _ => 5,
                };
                assert!(
                    found >= floor,
                    "{} {which}: chain frames found fell below the floor of {floor}: {found}/{chain}",
                    run.label
                );
                let all = loader.thread_stacks_all(64);
                let mine = all.iter().find(|(tid, _)| *tid == run.tid);
                assert_eq!(
                    mine.map(|(_, frames)| frames),
                    Some(&frames),
                    "thread_stacks_all gives the same walk"
                );
            }
        }
    }

    /// The normal dump carries no module page, so the walk's `call` check
    /// reads code from disk: every module the dump lists must be found at its
    /// own base, the 32-bit system DLLs from SysWOW64 and not System32.
    #[test]
    fn every_module_of_the_normal_x86_dump_is_found_on_disk_at_its_own_base() {
        let Some(runs) = runs() else { return };
        for run in runs {
            let loader = load(&run.normal);
            let mut missing = Vec::new();
            for module in loader.get_modules() {
                use minidump::Module as _;
                let info = rdex::ModuleInfo {
                    name: module.code_file().to_string(),
                    base_address: module.base_address(),
                    size: module.size(),
                    path: None,
                };
                match loader.module_image_from_disk_with(&info, &DiskImageOptions::searching()) {
                    Ok((Some(image), _)) => {
                        assert_eq!(image.base(), info.base_address, "{}", info.name);
                        assert_eq!(image.size_of_image(), info.size, "{}", info.name);
                    }
                    Ok((None, diagnostics)) => {
                        missing.push(format!("{}: {diagnostics}", info.name))
                    }
                    Err(error) => missing.push(format!("{}: {error:#}", info.name)),
                }
            }
            assert!(
                missing.is_empty(),
                "{}: modules with no matching file on disk: {missing:#?}",
                run.label
            );
        }
    }
}
