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
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("peb-teb-witness")
        .join(format!("{label}-{key}"));
    let exe = directory.join("peb_teb_witness.exe");
    if exe.is_file() {
        return Ok(exe);
    }
    std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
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
    Ok(exe)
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
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("peb-teb-oracle")
        .join(label);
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
    assert_eq!(own.get("done"), Some(&1), "{label}: the report was cut short");
    assert_eq!(
        outside.get("query_done"),
        Some(&1),
        "{label}: the query was cut short"
    );
    assert_eq!(outside["query_width"], 64, "{label}: the query is the 64-bit build");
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
        assert_eq!(outside["query_peb"], own["self_peb"], "{label}: two answers for the PEB");
        assert_eq!(outside["query_teb"], own["self_teb"], "{label}: two answers for the TEB");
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
            wrong.push(format!("{label}: peb_address {got_peb:x?}, the OS says {peb:#x}"));
        }
        if got_teb != Some(teb) {
            wrong.push(format!("{label}: get_teb_address {got_teb:x?}, the OS says {teb:#x}"));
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
