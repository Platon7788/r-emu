//! The PEB and TEB of each world of a dumped process, against the host OS
//! (task PEB-TEB64).
//!
//! # The defect this holds shut
//!
//! `MinidumpLoader::peb_address` chose the TEB layout from the dump's
//! system-info stream and read `TEB.ProcessEnvironmentBlock` at that layout's
//! offset out of whatever TEB the thread list named. A writer's thread list
//! names the TEB of the writer's own world, and that is not always the world
//! the system-info stream names: an owner's dump of a WOW64 process reports
//! x86 and lists every thread's 64-bit TEB, so `+0x30` landed on the TEB64's
//! own `NtTib.Self` and the "PEB" was the TEB. Nothing failed.
//!
//! # The reference
//!
//! The witness (`tests/peb_teb_witness/peb_teb_witness.c`, built at test time
//! by the host's `cl.exe` for x64 and for x86) asks the OS about itself at its
//! own width — `ProcessBasicInformation.PebBaseAddress` and
//! `ThreadBasicInformation.TebBaseAddress` — and has the 64-bit build ask
//! about it from outside: the 64-bit PEB, `ProcessWow64Information` (the
//! 32-bit PEB, zero when the process is not WOW64) and the main thread's
//! 64-bit TEB. No TEB offset is on the reference side. Then a writer of the
//! width under test writes the dump with `MiniDumpWriteDump`.
//!
//! # The legs
//!
//! | leg | witness | writer | what the thread list holds |
//! |---|---|---|---|
//! | `x64` | x64 | 64-bit | the TEB64 of a native process |
//! | `wow64-writer64` | x86 | 64-bit | the TEB64 of a WOW64 process (`load_native_view_of_wow64`) |
//! | `wow64-writer32` | x86 | 32-bit | the TEB32 of a WOW64 process |
//! | `wow64-writer32-normal` | x86 | 32-bit, `MiniDumpNormal` | the TEB32, its pages perhaps not captured |
//! | `x64-normal` | x64 | 64-bit, `MiniDumpNormal` | the TEB64, its pages perhaps not captured |
//! | `wow64-x86-sysinfo` | x86 | 64-bit, system-info patched to x86 | the TEB64 under an x86 system-info stream: the owner's dump's shape |
//!
//! A 32-bit writer on a 32-bit Windows cannot run on this host (every 32-bit
//! process here is WOW64), so the native 32-bit shape is held by a dump
//! assembled byte by byte in `host_free` below.
//!
//! Skipped on a host that is not Windows x64 or has no MSVC for either
//! width; with `RDEX_REQUIRE_WOW64_ORACLE=1` the skip is a failure (the
//! WOW64 oracle's variable: this file's subject is the two worlds of a WOW64
//! process).

/// Builds that two builders can share (task FLAKE-ROOT).
mod staged_build;

/// The per-process run directory (task FLAKE-ROOT): `dump_directory`.
#[allow(dead_code)]
mod dump_fixture;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use rdex::MinidumpLoader;
use sha2::{Digest, Sha256};

const STRICT: &str = "RDEX_REQUIRE_WOW64_ORACLE";

fn skip(reason: &str) {
    if std::env::var(STRICT).as_deref() == Ok("1") {
        panic!("{STRICT}=1 but the PEB/TEB oracle cannot run on this host: {reason}");
    }
    eprintln!("skipping the PEB/TEB oracle: {reason}");
}

/// Build the witness for `target` with the host's `cl.exe`, cached by the
/// source's hash and the compiler's path.
fn build(target: &str, label: &str) -> Result<PathBuf, String> {
    let tool = cc::windows_registry::find_tool(target, "cl.exe")
        .ok_or_else(|| format!("no cl.exe for {target}"))?;
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/peb_teb_witness/peb_teb_witness.c");
    let bytes = std::fs::read(&source).map_err(|e| format!("reading {}: {e}", source.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hasher.update(tool.path().to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let key: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    // Published whole by one rename (task FLAKE-ROOT, `staged_build`): two
    // processes of this binary on a cold cache each get a whole witness.
    // A new root name, so no build made in place before is found under it.
    let cache = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("peb-teb-witness-staged")
        .join(format!("{label}-{key}"));
    if cache.join("peb_teb_witness.exe").is_file() {
        return Ok(cache.join("peb_teb_witness.exe"));
    }
    let directory = staged_build::staging(&cache)?;
    let exe = directory.join("peb_teb_witness.exe");
    let mut command = Command::new(tool.path());
    for (k, v) in tool.env() {
        command.env(k, v);
    }
    command.current_dir(&directory);
    command.args(["/nologo", "/W3", "/MD", "/O1"]);
    command.arg(format!("/Fo{}\\", directory.display()));
    command.arg(format!("/Fe{}", exe.display()));
    command.arg(&source);
    let output = command
        .output()
        .map_err(|e| format!("running cl.exe: {e}"))?;
    if !output.status.success() || !exe.is_file() {
        panic!(
            "the PEB/TEB witness did not build for {target}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    staged_build::publish(&directory, &cache, "peb_teb_witness.exe")
}

/// What the OS said about the witness.
#[derive(Debug, Clone, Copy)]
struct Truth {
    /// The witness's own width, 32 or 64.
    width: u64,
    /// The main thread's id.
    tid: u32,
    /// The 32-bit PEB and the main thread's 32-bit TEB, for a WOW64 witness.
    peb32: Option<u64>,
    teb32: Option<u64>,
    /// The 64-bit PEB and the main thread's 64-bit TEB.
    peb64: u64,
    teb64: u64,
}

fn parse(tsv: &str) -> BTreeMap<String, u64> {
    tsv.lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(k, v)| {
            (
                k.to_string(),
                u64::from_str_radix(v.trim(), 16).unwrap_or_else(|_| panic!("hex field {v:?}")),
            )
        })
        .collect()
}

/// Run the witness: its report and its dump.
fn run(witness: &Path, writer: &Path, query: &Path, label: &str, kind: &str) -> (Truth, PathBuf) {
    // This process's own directory (task FLAKE-ROOT): a fixed one was
    // removed and re-created by every process of this binary, so two at
    // once — two `cargo test` runs in one worktree — removed each other's
    // dumps. `dump_directory` sweeps the ones an hour old.
    let directory = dump_fixture::dump_directory("peb-teb-oracle-").join(label);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("creating the run directory");
    let tsv = directory.join("report.tsv");
    let dmp = directory.join("witness.dmp");
    let status = Command::new(witness)
        .arg(&tsv)
        .arg(&dmp)
        .arg(writer)
        .arg(query)
        .arg(kind)
        .status()
        .expect("running the PEB/TEB witness");
    assert!(status.success(), "{label}: the witness exited {status}");
    let own = parse(&std::fs::read_to_string(&tsv).expect("reading the report"));
    let mut query_path = tsv.clone().into_os_string();
    query_path.push(".query");
    let outside = parse(&std::fs::read_to_string(&query_path).expect("reading the query"));
    assert_eq!(
        own.get("done"),
        Some(&1),
        "{label}: the report was cut short"
    );
    assert_eq!(
        outside.get("query_done"),
        Some(&1),
        "{label}: the query was cut short"
    );
    assert_eq!(
        outside["query_width"], 64,
        "{label}: the query is the 64-bit build"
    );
    let width = own["self_width"];
    let wow64_peb = outside["query_wow64_peb"];
    let truth = if width == 32 {
        // The OS, asked from both sides, names the same 32-bit PEB.
        assert_eq!(
            wow64_peb, own["self_peb"],
            "{label}: ProcessWow64Information and the process's own ProcessBasicInformation disagree"
        );
        Truth {
            width,
            tid: own["self_tid"] as u32,
            peb32: Some(own["self_peb"]),
            teb32: Some(own["self_teb"]),
            peb64: outside["query_peb"],
            teb64: outside["query_teb"],
        }
    } else {
        assert_eq!(wow64_peb, 0, "{label}: a 64-bit process is not WOW64");
        assert_eq!(
            outside["query_peb"], own["self_peb"],
            "{label}: two answers for the PEB"
        );
        assert_eq!(
            outside["query_teb"], own["self_teb"],
            "{label}: two answers for the TEB"
        );
        Truth {
            width,
            tid: own["self_tid"] as u32,
            peb32: None,
            teb32: None,
            peb64: own["self_peb"],
            teb64: own["self_teb"],
        }
    };
    (truth, dmp)
}

/// The two builds, or the skip.
fn builds() -> Option<(PathBuf, PathBuf)> {
    if !cfg!(all(windows, target_arch = "x86_64")) {
        skip("not a Windows x86-64 host");
        return None;
    }
    let x64 = match build("x86_64-pc-windows-msvc", "x64") {
        Ok(exe) => exe,
        Err(reason) => {
            skip(&reason);
            return None;
        }
    };
    let x86 = match build("i686-pc-windows-msvc", "x86") {
        Ok(exe) => exe,
        Err(reason) => {
            skip(&reason);
            return None;
        }
    };
    Some((x64, x86))
}

/// `SystemInfoStream`'s `ProcessorArchitecture`, rewritten in place: the
/// owner's dump's shape (an x86 system-info stream over a thread list of
/// TEB64s) out of a real 64-bit writer's dump, by one field.
fn patch_processor_architecture(dump: &Path, to: &Path, architecture: u16) {
    let mut bytes = std::fs::read(dump).expect("reading the dump");
    let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let streams = word(&bytes, 8) as usize;
    let directory = word(&bytes, 12) as usize;
    let mut patched = false;
    for index in 0..streams {
        let entry = directory + index * 12;
        if word(&bytes, entry) == 7 {
            let at = word(&bytes, entry + 8) as usize;
            bytes[at..at + 2].copy_from_slice(&architecture.to_le_bytes());
            patched = true;
        }
    }
    assert!(patched, "the dump has no system-info stream");
    std::fs::write(to, bytes).expect("writing the patched dump");
}

/// The legs' dumps, taken once per test binary.
struct Legs {
    x64: (Truth, PathBuf),
    wow64_writer64: (Truth, PathBuf),
    wow64_writer32: (Truth, PathBuf),
    wow64_writer32_normal: (Truth, PathBuf),
    x64_normal: (Truth, PathBuf),
    /// The `wow64_writer64` dump with an x86 system-info stream.
    wow64_x86_sysinfo: (Truth, PathBuf),
}

fn legs() -> Option<&'static Legs> {
    static LEGS: std::sync::OnceLock<Option<Legs>> = std::sync::OnceLock::new();
    LEGS.get_or_init(|| {
        let (x64, x86) = builds()?;
        let wow64_writer64 = run(&x86, &x64, &x64, "wow64-writer64", "full");
        let patched = wow64_writer64.1.with_file_name("witness-x86-sysinfo.dmp");
        patch_processor_architecture(&wow64_writer64.1, &patched, 0);
        Some(Legs {
            x64: run(&x64, &x64, &x64, "x64", "full"),
            wow64_x86_sysinfo: (wow64_writer64.0, patched),
            wow64_writer64,
            wow64_writer32: run(&x86, &x86, &x64, "wow64-writer32", "full"),
            wow64_writer32_normal: run(&x86, &x86, &x64, "wow64-writer32-normal", "normal"),
            x64_normal: run(&x64, &x64, &x64, "x64-normal", "normal"),
        })
    })
    .as_ref()
}

/// The first thread of the dump is the witness's main thread, so the
/// loader's thread-0 doors are about the thread the truth names.
fn first_thread_is_main(loader: &MinidumpLoader<'_>, truth: &Truth, label: &str) {
    assert_eq!(
        loader.thread_ids().first().copied(),
        Some(truth.tid),
        "{label}: the dump's first thread is not the witness's main thread"
    );
}

/// Set in the two children of
/// [`two_processes_of_this_binary_at_once_each_get_their_own_legs`].
const TWIN_ROLE_ENV: &str = "RDEX_PEB_TEB_TWIN_CHILD";

/// **Two processes of this binary at once each get their own legs** (task
/// FLAKE-ROOT). The legs ran in one fixed directory per label, removed and
/// re-created by every process, so two processes at once — two `cargo test`
/// runs in one worktree, as on 2026-10-13 in `D:\wa2a0` — removed each
/// other's run: measured on the old binary, 8 of 8 concurrent pairs both red
/// (the witness exited 26, its writer refused the dump file another process
/// held, or 38, or `cl.exe` raced on the cold witness cache with C1083).
/// Here two children start together and each takes all its legs.
#[test]
fn two_processes_of_this_binary_at_once_each_get_their_own_legs() {
    if std::env::var_os(TWIN_ROLE_ENV).is_some() {
        let _ = legs();
        return;
    }
    if builds().is_none() {
        return;
    }
    let spawn = || {
        std::process::Command::new(std::env::current_exe().expect("this binary"))
            .args([
                "two_processes_of_this_binary_at_once_each_get_their_own_legs",
                "--exact",
                "--nocapture",
            ])
            .env(TWIN_ROLE_ENV, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("starting a twin")
    };
    let twins = [spawn(), spawn()];
    let mut failures = Vec::new();
    for (index, twin) in twins.into_iter().enumerate() {
        let output = twin.wait_with_output().expect("waiting for a twin");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !(output.status.success() && text.contains("1 passed")) {
            failures.push(format!("twin {index} ({}):\n{text}", output.status));
        }
    }
    assert!(
        failures.is_empty(),
        "two processes of this binary at once:\n{}",
        failures.join("\n")
    );
}

#[test]
fn peb_address_is_the_presented_worlds_peb_for_every_writer_shape() {
    let Some(legs) = legs() else { return };
    // (leg, label, loader, the presented world's PEB and TEB)
    let cases: [(&(Truth, PathBuf), &str, bool); 4] = [
        (&legs.x64, "x64", false),
        (&legs.wow64_writer64, "wow64-writer64", true),
        (&legs.wow64_writer32, "wow64-writer32", false),
        (&legs.wow64_x86_sysinfo, "wow64-x86-sysinfo", false),
    ];
    let mut wrong = Vec::new();
    for ((truth, dump), label, native_view) in cases {
        let loader = if native_view {
            MinidumpLoader::load_native_view_of_wow64(dump)
        } else {
            MinidumpLoader::load(dump)
        }
        .unwrap_or_else(|e| panic!("{label}: loading: {e:#}"));
        first_thread_is_main(&loader, truth, label);
        let presented_is_32 = matches!(
            loader.wow64_view(),
            rdex::minidump_loader::Wow64View::Emulated32
        );
        let (peb, teb) = if presented_is_32 {
            (truth.peb32.unwrap(), truth.teb32.unwrap())
        } else {
            (truth.peb64, truth.teb64)
        };
        let got_peb = loader.peb_address().ok();
        let got_teb = loader.get_teb_address().ok();
        let got_context_teb = loader.main_thread_context().ok().map(|c| c.teb);
        if got_peb != Some(peb) {
            wrong.push(format!(
                "{label}: peb_address {got_peb:x?}, the OS says {peb:#x}"
            ));
        }
        if got_teb != Some(teb) {
            wrong.push(format!(
                "{label}: get_teb_address {got_teb:x?}, the OS says {teb:#x}"
            ));
        }
        // The patched leg's thread contexts are the 64-bit writer's
        // CONTEXT_AMD64 under an x86 system-info stream, which no reader can
        // parse as the CONTEXT_X86 the owner's dump carries: its context TEB
        // is held by the assembled dump in `host_free` instead.
        if label != "wow64-x86-sysinfo" && got_context_teb != Some(teb) {
            wrong.push(format!(
                "{label}: main_thread_context().teb {got_context_teb:x?}, the OS says {teb:#x}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Which TEB the thread list holds in a leg, and so how each world is proven.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Listed {
    Teb64,
    Teb32,
}

/// Every world of every full-memory leg is the OS's: the PEB the OS names,
/// read out of the main thread's TEB the OS names, with the proof the thread
/// list's TEB implies; a native x64 process has no 32-bit world, by name.
#[test]
fn both_worlds_are_the_oses_for_every_writer_shape() {
    use rdex::teb_worlds::{TebProof, TebRefusal, TebWidth, WOW64_TEB_DISTANCE};
    let Some(legs) = legs() else { return };
    let cases: [(&(Truth, PathBuf), &str, bool, Listed); 4] = [
        (&legs.x64, "x64", false, Listed::Teb64),
        (&legs.wow64_writer64, "wow64-writer64", true, Listed::Teb64),
        (&legs.wow64_writer32, "wow64-writer32", false, Listed::Teb32),
        (
            &legs.wow64_x86_sysinfo,
            "wow64-x86-sysinfo",
            false,
            Listed::Teb64,
        ),
    ];
    for ((truth, dump), label, native_view, listed) in cases {
        let loader = if native_view {
            MinidumpLoader::load_native_view_of_wow64(dump)
        } else {
            MinidumpLoader::load(dump)
        }
        .unwrap_or_else(|e| panic!("{label}: loading: {e:#}"));
        first_thread_is_main(&loader, truth, label);
        let blocks = loader.process_environment_blocks();

        let wide = blocks
            .bits64
            .as_ref()
            .unwrap_or_else(|refusal| panic!("{label}: the 64-bit world is refused: {refusal}"));
        assert_eq!(wide.address, truth.peb64, "{label}: the 64-bit PEB");
        assert_eq!(wide.teb.address, truth.teb64, "{label}: the 64-bit TEB");
        assert_eq!(
            wide.teb.thread_id, truth.tid,
            "{label}: the 64-bit TEB's thread"
        );
        assert_eq!(wide.teb.width, TebWidth::Bits64);

        match (truth.peb32, truth.teb32) {
            (Some(peb32), Some(teb32)) => {
                // The distance the sibling rule uses, measured.
                assert_eq!(
                    teb32 - truth.teb64,
                    WOW64_TEB_DISTANCE,
                    "{label}: the OS puts the TEB32 somewhere else relative to the TEB64"
                );
                let narrow = blocks.bits32.as_ref().unwrap_or_else(|refusal| {
                    panic!("{label}: the 32-bit world is refused: {refusal}")
                });
                assert_eq!(narrow.address, peb32, "{label}: the 32-bit PEB");
                assert_eq!(narrow.teb.address, teb32, "{label}: the 32-bit TEB");
                assert_eq!(narrow.teb.thread_id, truth.tid);
                assert_eq!(narrow.teb.width, TebWidth::Bits32);
                let (proof32, proof64) = match listed {
                    Listed::Teb64 => (
                        TebProof::Wow64Sibling {
                            listed: truth.teb64,
                        },
                        TebProof::Listed,
                    ),
                    Listed::Teb32 => (TebProof::Listed, TebProof::Wow64Sibling { listed: teb32 }),
                };
                assert_eq!(narrow.teb.proof, proof32, "{label}: the 32-bit TEB's proof");
                assert_eq!(wide.teb.proof, proof64, "{label}: the 64-bit TEB's proof");
                assert_eq!(blocks.peb32(), Some(peb32));
            }
            _ => {
                assert_eq!(truth.width, 64);
                assert_eq!(wide.teb.proof, TebProof::Listed);
                assert!(
                    matches!(
                        blocks.bits32,
                        Err(TebRefusal::NoSuchWorld {
                            width: TebWidth::Bits32,
                            ..
                        })
                    ),
                    "{label}: a native x64 process has no 32-bit world: {:?}",
                    blocks.bits32
                );
            }
        }
        assert_eq!(blocks.peb64(), Some(truth.peb64));
        eprintln!(
            "{label}: 32-bit world {}, 64-bit world {}",
            if blocks.bits32.is_ok() {
                "proven"
            } else {
                "refused"
            },
            if blocks.bits64.is_ok() {
                "proven"
            } else {
                "refused"
            },
        );
    }
}

/// A `MiniDumpNormal` dump does not promise the TEB pages. Whatever this
/// host's writers capture, every world is the OS's PEB or a typed refusal,
/// never another pointer, and the presented TEB is the OS's.
#[test]
fn a_dump_that_may_not_carry_the_tebs_answers_the_os_or_refuses() {
    use rdex::teb_worlds::TebRefusal;
    let Some(legs) = legs() else { return };
    for ((truth, dump), label) in [
        (&legs.wow64_writer32_normal, "wow64-writer32-normal"),
        (&legs.x64_normal, "x64-normal"),
    ] {
        let loader =
            MinidumpLoader::load(dump).unwrap_or_else(|e| panic!("{label}: loading: {e:#}"));
        first_thread_is_main(&loader, truth, label);
        let blocks = loader.process_environment_blocks();
        let mut seen = Vec::new();
        for (world, answer, expected) in [
            ("32-bit", &blocks.bits32, truth.peb32),
            ("64-bit", &blocks.bits64, Some(truth.peb64)),
        ] {
            match answer {
                Ok(peb) => {
                    assert_eq!(Some(peb.address), expected, "{label}: the {world} PEB");
                    seen.push(format!("{world} proven"));
                }
                Err(refusal) => seen.push(format!("{world} refused ({refusal})")),
            }
        }
        let (presented_peb, presented_teb) = if truth.width == 32 {
            (truth.peb32.unwrap(), truth.teb32.unwrap())
        } else {
            (truth.peb64, truth.teb64)
        };
        match loader.peb_address() {
            Ok(peb) => assert_eq!(peb, presented_peb, "{label}: peb_address"),
            Err(error) => assert!(
                error.downcast_ref::<TebRefusal>().is_some(),
                "{label}: peb_address refused without a TebRefusal: {error:#}"
            ),
        }
        // The presented TEB is the OS's; when no TEB page is captured it is
        // the `Unverified` tier, with its note (fix round 1, ruling B).
        assert_eq!(
            loader.get_teb_address().ok(),
            Some(presented_teb),
            "{label}: get_teb_address"
        );
        let proven = loader.main_thread_teb().expect("the presented TEB");
        assert_eq!(proven.address, presented_teb, "{label}: main_thread_teb");
        if proven.proof == rdex::teb_worlds::TebProof::Unverified {
            assert!(proven.unverified_note().is_some());
            seen.push("TEB unverified (PE0180)".to_string());
        } else {
            seen.push(format!("TEB {:?}", proven.proof));
        }
        // The call stack stays, whatever the TEB's answer (an x86 context
        // has no call stack to walk: `call_stack` refuses it on its own).
        if truth.width == 64 {
            let frames = loader.call_stack_of(truth.tid, 8);
            assert!(
                frames.is_ok(),
                "{label}: the main thread's call stack: {:#}",
                frames.unwrap_err()
            );
        }
        eprintln!("{label}: {}", seen.join(", "));
    }
}

/// Dumps assembled byte by byte: the native 32-bit shape this host cannot
/// write, and the owner's dump's shape with the `CONTEXT_X86` it carries.
mod host_free {
    use rdex::MinidumpLoader;
    use rdex::teb_worlds::{TebProof, TebRefusal, TebWidth};
    use std::path::PathBuf;

    const SYSTEM_INFO_STREAM: u32 = 7;
    const THREAD_LIST_STREAM: u32 = 3;
    const MEMORY_LIST_STREAM: u32 = 5;
    const SYSTEM_INFO_SIZE: usize = 56;
    const CONTEXT_X86_SIZE: usize = 716;
    /// `CONTEXT_i386 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS`.
    const CONTEXT_X86_FLAGS: u32 = 0x0001_0007;
    const PROCESSOR_ARCHITECTURE_INTEL: u16 = 0;
    const PROCESSOR_ARCHITECTURE_AMD64: u16 = 9;
    const CONTEXT_AMD64_SIZE: usize = 0x4d0;
    /// `CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER`, at `+0x30`.
    const CONTEXT_AMD64_FLAGS: u32 = 0x0010_0003;

    const TID: u32 = 0x1234;
    const TEB64: u64 = 0x0037_4000;
    const TEB32: u64 = TEB64 + 0x2000;
    const PEB64: u64 = 0x0037_1000;
    const PEB32: u64 = 0x0037_0000;

    /// A page holding a TEB that names itself at `width` and its PEB.
    fn teb_page(teb: u64, width: TebWidth, peb: u64) -> (u64, Vec<u8>) {
        let mut page = vec![0u8; 0x1000];
        match width {
            TebWidth::Bits32 => {
                page[0x18..0x1c].copy_from_slice(&(teb as u32).to_le_bytes());
                page[0x30..0x34].copy_from_slice(&(peb as u32).to_le_bytes());
            }
            TebWidth::Bits64 => {
                page[0x30..0x38].copy_from_slice(&teb.to_le_bytes());
                page[0x60..0x68].copy_from_slice(&peb.to_le_bytes());
            }
        }
        (teb, page)
    }

    /// An x86 dump: system info `INTEL`, one thread listing `listed` with a
    /// `CONTEXT_X86`, the captured `ranges`, no module list.
    fn build(listed: u64, ranges: &[(u64, Vec<u8>)]) -> Vec<u8> {
        build_threads(&[(TID, listed)], ranges)
    }

    /// [`build`] with one thread per `(id, listed TEB)`, each with a
    /// `CONTEXT_X86`.
    fn build_threads(threads: &[(u32, u64)], ranges: &[(u64, Vec<u8>)]) -> Vec<u8> {
        build_as(false, threads, ranges)
    }

    /// [`build_threads`] as an x86 (`x64` false) or an x86-64 dump, with a
    /// `CONTEXT_AMD64` per thread for the second.
    fn build_as(x64: bool, threads: &[(u32, u64)], ranges: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let stream_count = 3u32;
        let header = 32usize;
        let mut file = vec![0u8; header + 12 * stream_count as usize];
        let mut directory: Vec<(u32, u32, u32)> = Vec::new();
        let rva = |file: &Vec<u8>| u32::try_from(file.len()).unwrap();

        let at = rva(&file);
        let mut system_info = vec![0u8; SYSTEM_INFO_SIZE];
        let architecture = if x64 {
            PROCESSOR_ARCHITECTURE_AMD64
        } else {
            PROCESSOR_ARCHITECTURE_INTEL
        };
        system_info[..2].copy_from_slice(&architecture.to_le_bytes());
        file.extend_from_slice(&system_info);
        directory.push((SYSTEM_INFO_STREAM, SYSTEM_INFO_SIZE as u32, at));

        let context_at = rva(&file);
        let (context_size, flags_at, flags) = if x64 {
            (CONTEXT_AMD64_SIZE, 0x30, CONTEXT_AMD64_FLAGS)
        } else {
            (CONTEXT_X86_SIZE, 0, CONTEXT_X86_FLAGS)
        };
        let mut context = vec![0u8; context_size];
        context[flags_at..flags_at + 4].copy_from_slice(&flags.to_le_bytes());
        file.extend_from_slice(&context);

        let at = rva(&file);
        file.extend_from_slice(&(threads.len() as u32).to_le_bytes());
        for &(thread_id, listed) in threads {
            for word in [thread_id, 0, 0, 0] {
                file.extend_from_slice(&word.to_le_bytes());
            }
            file.extend_from_slice(&listed.to_le_bytes());
            file.extend_from_slice(&0u64.to_le_bytes()); // stack start
            file.extend_from_slice(&0u32.to_le_bytes()); // stack size
            file.extend_from_slice(&0u32.to_le_bytes()); // stack rva
            file.extend_from_slice(&(context_size as u32).to_le_bytes());
            file.extend_from_slice(&context_at.to_le_bytes());
        }
        directory.push((THREAD_LIST_STREAM, rva(&file) - at, at));

        let mut descriptors = Vec::new();
        for (start, bytes) in ranges {
            let data_at = rva(&file);
            file.extend_from_slice(bytes);
            descriptors.push((*start, bytes.len() as u32, data_at));
        }
        let at = rva(&file);
        file.extend_from_slice(&(descriptors.len() as u32).to_le_bytes());
        for (start, size, data_at) in &descriptors {
            file.extend_from_slice(&start.to_le_bytes());
            file.extend_from_slice(&size.to_le_bytes());
            file.extend_from_slice(&data_at.to_le_bytes());
        }
        directory.push((MEMORY_LIST_STREAM, rva(&file) - at, at));

        let mut head = Vec::new();
        for word in [0x504d_444du32, 0xa793, stream_count, header as u32, 0, 0] {
            head.extend_from_slice(&word.to_le_bytes());
        }
        head.extend_from_slice(&0u64.to_le_bytes());
        for (stream_type, size, at) in directory {
            for word in [stream_type, size, at] {
                head.extend_from_slice(&word.to_le_bytes());
            }
        }
        file[..head.len()].copy_from_slice(&head);
        file
    }

    /// The dump on disk under `CARGO_TARGET_TMPDIR`, loaded.
    fn load(name: &str, bytes: &[u8]) -> MinidumpLoader<'static> {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("peb-teb-host-free");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{name}-{}.dmp", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        MinidumpLoader::load(&path).expect("the assembled dump loads")
    }

    /// The native 32-bit shape (a 32-bit writer on a 32-bit Windows, which
    /// this host cannot run): a TEB32 listed, the page where a TEB64 would
    /// sit below it captured and holding none, no WOW64 module. One world,
    /// the other named absent on that evidence.
    #[test]
    fn a_native_32_bit_dump_has_the_32_bit_world_only() {
        let dump = build(
            TEB32,
            &[
                (TEB64, vec![0u8; 0x1000]),
                teb_page(TEB32, TebWidth::Bits32, PEB32),
            ],
        );
        let loader = load("native32", &dump);
        let blocks = loader.process_environment_blocks();
        assert_eq!(blocks.peb32(), Some(PEB32));
        assert_eq!(blocks.bits32.unwrap().teb.proof, TebProof::Listed);
        assert_eq!(
            blocks.bits64,
            Err(TebRefusal::NoSuchWorld {
                width: TebWidth::Bits64,
                thread_id: TID,
                listed: TEB32
            })
        );
        assert_eq!(loader.peb_address().unwrap(), PEB32);
        assert_eq!(loader.get_teb_address().unwrap(), TEB32);
        assert_eq!(loader.get_thread_context(TID).unwrap().teb, TEB32);
    }

    /// The owner's dump's shape: an x86 system-info stream, `CONTEXT_X86`
    /// per thread, and the thread list's TEB the TEB64. The x86 guest gets
    /// the TEB32 and the PEB32, never the TEB64 or the TEB64's own address
    /// read as a PEB.
    #[test]
    fn an_x86_dump_listing_teb64s_presents_the_32_bit_teb_and_peb() {
        let dump = build(
            TEB64,
            &[
                teb_page(TEB64, TebWidth::Bits64, PEB64),
                teb_page(TEB32, TebWidth::Bits32, PEB32),
            ],
        );
        let loader = load("x86-teb64", &dump);
        assert_eq!(loader.peb_address().unwrap(), PEB32);
        assert_eq!(loader.get_teb_address().unwrap(), TEB32);
        assert_eq!(loader.get_thread_context(TID).unwrap().teb, TEB32);
        assert_eq!(loader.main_thread_context().unwrap().teb, TEB32);
        let blocks = loader.process_environment_blocks();
        assert_eq!(blocks.peb64(), Some(PEB64));
        assert_eq!(
            blocks.bits32.unwrap().teb.proof,
            TebProof::Wow64Sibling { listed: TEB64 }
        );
    }

    /// The same shape with the TEB32 not captured: every door that would
    /// hand the x86 guest a TEB or a PEB refuses by name.
    #[test]
    fn an_x86_dump_listing_a_teb64_without_its_teb32_refuses() {
        let dump = build(TEB64, &[teb_page(TEB64, TebWidth::Bits64, PEB64)]);
        let loader = load("x86-teb64-alone", &dump);
        let expected = TebRefusal::SiblingNotProven {
            thread_id: TID,
            listed: TEB64,
            listed_width: TebWidth::Bits64,
            sibling: Some(TEB32),
        };
        for (door, error) in [
            ("peb_address", loader.peb_address().unwrap_err()),
            ("get_teb_address", loader.get_teb_address().unwrap_err()),
            (
                "get_thread_context",
                loader.get_thread_context(TID).unwrap_err(),
            ),
        ] {
            assert_eq!(
                error.downcast_ref::<TebRefusal>(),
                Some(&expected),
                "{door}: {error:#}"
            );
        }
        // The 64-bit world is still the dump's.
        assert_eq!(loader.process_environment_blocks().peb64(), Some(PEB64));
    }

    /// Fix round 1 (ruling B): a dump that carries no TEB page and in which
    /// no thread proves anything either way (a `MiniDumpNormal` dump) yields
    /// the thread list's address at the lowest tier, `Unverified`, by the
    /// standard writers' convention, with its `PE0180` note; the PEB, which
    /// needs the TEB's bytes, is refused by name.
    #[test]
    fn a_dump_carrying_no_teb_page_yields_the_unverified_tier_and_its_note() {
        use rdex::process_trait::ProcessTrait;
        let dump = build(TEB32, &[]);
        let loader = load("uncaptured", &dump);
        let proven = loader.main_thread_teb().unwrap();
        assert_eq!(proven.address, TEB32);
        assert_eq!(proven.proof, TebProof::Unverified);
        assert_eq!(ProcessTrait::teb_proof(&loader).unwrap(), Some(proven));
        // The borrowed loader answers the same (an executor over a borrowed
        // dump holds one).
        assert_eq!(ProcessTrait::teb_proof(&&loader).unwrap(), Some(proven));
        let note = proven
            .unverified_note()
            .expect("the unverified tier's note");
        assert_eq!(note.code, "PE0180");
        assert_eq!(note.severity, rdex::diagnostics::Severity::Note);
        assert_eq!(loader.get_teb_address().unwrap(), TEB32);
        assert_eq!(loader.get_thread_context(TID).unwrap().teb, TEB32);
        let error = loader.peb_address().unwrap_err();
        assert_eq!(
            error.downcast_ref::<TebRefusal>(),
            Some(&TebRefusal::NotCaptured {
                thread_id: TID,
                teb: TEB32
            }),
            "{error:#}"
        );
        // The executor that hangs FS off it says so.
        let mut executor = rdex::FunctionExecutor::new(&loader).expect("an executor");
        assert_eq!(
            executor.teb_notes().by_code("PE0180").len(),
            1,
            "{}",
            executor.teb_notes()
        );
        // And so does the Windows environment that reads last-error, TLS,
        // FLS and the SEH stack bounds through it.
        let environment = executor
            .install_windows_environment()
            .expect("the environment installs");
        assert_eq!(environment.teb_proof(), Some(proven));
        assert_eq!(environment.teb_notes().by_code("PE0180").len(), 1);
    }

    /// The residual risk of the `Unverified` tier, stated as a test: L2's
    /// shape (an x86 system-info stream over a list of TEB64s) with **no**
    /// TEB page captured and so no thread proving anything. Nothing in the
    /// dump can tell it from a standard 32-bit writer's `MiniDumpNormal`
    /// dump, so the listed TEB64 is handed out as the x86 world's TEB — at
    /// the `Unverified` tier, with its note, never as a proven one.
    #[test]
    fn l2s_shape_without_any_teb_page_is_unverified_and_says_so() {
        let dump = build(TEB64, &[]);
        let loader = load("l2-shape-no-teb-page", &dump);
        let proven = loader.main_thread_teb().unwrap();
        assert_eq!(
            (proven.address, proven.width, proven.proof),
            (TEB64, TebWidth::Bits32, TebProof::Unverified)
        );
        assert!(proven.unverified_note().is_some());
    }

    /// Fix round 1, I1. L2's shape with a thread whose TEB is not captured:
    /// the other threads prove the list holds TEB64s, so that thread's
    /// listed address is a TEB64, and an x86 guest must not get it.
    #[test]
    fn an_uncaptured_teb_in_a_list_proven_to_hold_the_other_world_is_refused() {
        const OTHER: u32 = 0x5678;
        const OTHER_TEB64: u64 = 0x0040_0000;
        let dump = build_threads(
            &[(OTHER, TEB64), (TID, OTHER_TEB64)],
            &[
                teb_page(TEB64, TebWidth::Bits64, PEB64),
                teb_page(TEB32, TebWidth::Bits32, PEB32),
            ],
        );
        let loader = load("listed-other-world-uncaptured", &dump);
        let error = loader.get_thread_context(TID).unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<TebRefusal>(),
                Some(TebRefusal::SiblingNotProven {
                    listed: OTHER_TEB64,
                    listed_width: TebWidth::Bits64,
                    ..
                })
            ),
            "{error:#}"
        );
        // The proven thread still answers.
        assert_eq!(loader.get_thread_context(OTHER).unwrap().teb, TEB32);
    }

    /// Fix round 1, I1: the other side. The other threads prove the list
    /// holds TEB32s, so an uncaptured listed TEB32 is accepted, and the door
    /// that returns it says on what (the weakest tier), as does
    /// `ProcessTrait::teb_proof`, which `VMContext` and the Windows
    /// environment read.
    #[test]
    fn an_uncaptured_teb_in_a_list_proven_to_hold_the_presented_world_is_named_so() {
        use rdex::process_trait::ProcessTrait;
        const OTHER: u32 = 0x5678;
        const UNCAPTURED: u64 = 0x0040_0000;
        let dump = build_threads(
            &[(TID, UNCAPTURED), (OTHER, TEB32)],
            &[teb_page(TEB32, TebWidth::Bits32, PEB32)],
        );
        let loader = load("listed-presented-world-uncaptured", &dump);
        let proven = loader.main_thread_teb().unwrap();
        assert_eq!(proven.address, UNCAPTURED);
        assert_eq!(
            proven.proof,
            TebProof::ListedWidthProvenByOtherThreads { by: OTHER }
        );
        assert_eq!(loader.thread_teb(TID), Ok(proven));
        assert_eq!(loader.get_teb_address().unwrap(), UNCAPTURED);
        assert_eq!(loader.get_thread_context(TID).unwrap().teb, UNCAPTURED);
        assert_eq!(ProcessTrait::teb_proof(&loader).unwrap(), Some(proven));
        assert_eq!(loader.thread_teb(OTHER).unwrap().proof, TebProof::Listed);
    }

    /// Fix round 1, I2. A thread whose TEB is refused keeps its registers
    /// and its call stack: the unwinder never reads the TEB.
    #[test]
    fn a_thread_with_a_refused_teb_still_has_its_call_stack() {
        // x86-64: `call_stack` refuses every x86 context (no `.pdata`), so the
        // TEB is the only thing that can drop this one. Its page is captured
        // and names no TEB: refused as `NotATeb`.
        let dump = build_as(true, &[(TID, TEB64)], &[(TEB64, vec![0u8; 0x1000])]);
        let loader = load("refused-teb-call-stack", &dump);
        let refused = loader.get_teb_address().unwrap_err();
        assert!(
            matches!(
                refused.downcast_ref::<TebRefusal>(),
                Some(TebRefusal::NotATeb { .. })
            ),
            "{refused:#}"
        );
        assert!(loader.get_thread_context(TID).is_err());
        let frames = loader.call_stack_of(TID, 8);
        let frames = frames.unwrap_or_else(|error| panic!("{error:#}"));
        // The walk ran: its first frame is the context's own (RIP 0 here).
        assert!(!frames.is_empty(), "the walk returned no frame");
        assert_eq!(frames[0].rip, 0);
        assert!(
            loader
                .thread_stacks_all(8)
                .iter()
                .any(|(thread, frames)| *thread == TID && !frames.is_empty()),
            "thread_stacks_all left the thread out"
        );
    }

    /// Fix round 1, M1. `child_overlay.dmp`'s shape written as
    /// `MiniDumpNormal`: a TEB32 listed and not captured. Nothing proves
    /// there is no 64-bit world, so it is not `NoSuchWorld`.
    #[test]
    fn an_uncaptured_teb_is_not_evidence_that_a_world_is_absent() {
        let dump = build(TEB32, &[]);
        let loader = load("absent-without-evidence", &dump);
        let blocks = loader.process_environment_blocks();
        for answer in [&blocks.bits32, &blocks.bits64] {
            assert_eq!(
                answer,
                &Err(TebRefusal::NotCaptured {
                    thread_id: TID,
                    teb: TEB32
                })
            );
        }
    }

    /// Fix round 1, M3. A dump with an empty thread list: the refusal is
    /// `NoThreads`, through the downcast every door promises.
    #[test]
    fn no_threads_is_the_typed_refusal_of_get_teb_address() {
        let dump = build_threads(&[], &[]);
        let loader = load("no-threads", &dump);
        let error = loader.get_teb_address().unwrap_err();
        assert_eq!(
            error.downcast_ref::<TebRefusal>(),
            Some(&TebRefusal::NoThreads),
            "{error:#}"
        );
    }

    /// Fix round 1, WOW64 classification. `child_overlay.dmp`'s shape: an
    /// x86 dump listing TEB32s whose TEB64 siblings prove, with no WOW64
    /// support module in the list (here, no module list): WOW64 by its
    /// TEBs.
    #[test]
    fn a_proven_sibling_teb_makes_the_dump_wow64() {
        let dump = build(
            TEB32,
            &[
                teb_page(TEB64, TebWidth::Bits64, PEB64),
                teb_page(TEB32, TebWidth::Bits32, PEB32),
            ],
        );
        let loader = load("wow64-by-teb", &dump);
        assert_eq!(loader.wow64_view(), rdex::Wow64View::Emulated32);
        // And a native one stays native.
        let dump = build(
            TEB32,
            &[
                (TEB64, vec![0u8; 0x1000]),
                teb_page(TEB32, TebWidth::Bits32, PEB32),
            ],
        );
        let loader = load("native-by-teb", &dump);
        assert_eq!(loader.wow64_view(), rdex::Wow64View::Native);
    }
}

/// Task MODSRC fix round M-FINAL: the module set reads **both** worlds' `Ldr`
/// where the dump proves the other world's PEB. Where that world's loader data
/// is captured, every image its lists name is in the set and no `PE0235` is
/// said; where it is not (a 32-bit writer does not capture the 64-bit
/// `ntdll`'s data), a `PE0235` note names the world that was not read.
#[test]
fn the_module_set_reads_the_other_worlds_loader_lists_or_says_why_not() {
    use rdex::teb_worlds::TebWidth;
    use rdex::{LdrList, ProcessArchitecture, ldr_pointer, walk_ldr_list};
    let Some(legs) = legs() else { return };
    let cases: [(&(Truth, PathBuf), &str, bool, TebWidth); 3] = [
        (
            &legs.wow64_writer64,
            "wow64-writer64",
            true,
            TebWidth::Bits32,
        ),
        (
            &legs.wow64_writer32,
            "wow64-writer32",
            false,
            TebWidth::Bits64,
        ),
        (
            &legs.wow64_x86_sysinfo,
            "wow64-x86-sysinfo",
            false,
            TebWidth::Bits64,
        ),
    ];
    let mut read_somewhere = false;
    for ((_, dump), label, native_view, other) in cases {
        let loader = if native_view {
            MinidumpLoader::load_native_view_of_wow64(dump)
        } else {
            MinidumpLoader::load(dump)
        }
        .unwrap_or_else(|e| panic!("{label}: loading: {e:#}"));
        let set = loader
            .module_set()
            .unwrap_or_else(|e| panic!("{label}: module_set: {e:#}"));
        let unread = set.diagnostics.by_code("PE0235");
        let peb = loader
            .process_environment_blocks()
            .of_width(other)
            .as_ref()
            .map(|peb| peb.address)
            .unwrap_or_else(|refusal| {
                panic!("{label}: the other world's PEB is proven: {refusal}")
            });
        let architecture = match other {
            TebWidth::Bits32 => ProcessArchitecture::X86,
            TebWidth::Bits64 => ProcessArchitecture::X64,
        };
        let memory = rdex::minidump_memory::MinidumpMemory::new(loader.get_dump());
        let entries = ldr_pointer(&memory, peb, architecture)
            .and_then(|ldr| walk_ldr_list(&memory, ldr, architecture, LdrList::InLoadOrder));
        match entries {
            Ok(entries) => {
                read_somewhere = true;
                assert!(unread.is_empty(), "{label}: {unread:?}");
                assert!(!entries.is_empty(), "{label}");
                for entry in &entries {
                    assert!(
                        set.by_base(entry.base).is_some(),
                        "{label}: the {}-bit Ldr's {} at {:#x} is in the set",
                        other.bits(),
                        entry.name,
                        entry.base
                    );
                }
                eprintln!(
                    "{label}: the {}-bit world's Ldr names {} images, all in the set of {}",
                    other.bits(),
                    entries.len(),
                    set.modules.len()
                );
            }
            Err(error) => {
                assert_eq!(unread.len(), 1, "{label}: {error:#} must be named");
                assert!(
                    unread[0].message.contains(&format!(
                        "the {}-bit world's loader lists were not read",
                        other.bits()
                    )),
                    "{}",
                    unread[0].message
                );
            }
        }
    }
    assert!(read_somewhere, "some leg reads the other world");
}
