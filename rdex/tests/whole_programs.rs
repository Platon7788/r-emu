//! Whole programs, run from their entry point in a simulated world and by this
//! Windows. What they print and the code they end with must be the same.

#![cfg(all(windows, target_arch = "x86_64", feature = "emulate"))]

use rdex::PeProcess;
use rdex::emulate::{Call, EmulateLimits, EmulateOptions, EmulationEnvironment, World};
use rdex::function_probe::{ProbeAbi, ProbeEnding};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// `source`, built with the C runtime inside it.
fn build(source: &str, width: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("whole-programs");
    std::fs::create_dir_all(&dir).unwrap();
    let target = match width {
        "x64" => "x86_64-pc-windows-msvc",
        _ => "i686-pc-windows-msvc",
    };
    let name = format!("{source}-{width}");
    let tool = cc::windows_registry::find_tool(target, "cl.exe").expect("cl.exe");
    let file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/whole_programs/{source}.c"));
    let output = tool
        .to_command()
        .current_dir(&dir)
        .args(["/nologo", "/W3", "/MT", "/Od"])
        .arg(file)
        .args([format!("/Fe{name}.exe"), format!("/Fo{name}.obj")])
        .output()
        .expect("cl.exe runs");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    dir.join(format!("{name}.exe"))
}

fn compare(source: &str) {
    for width in ["x64", "x86"] {
        let path = build(source, width);
        // A folder of its own, empty, for what it does with files.
        let folder = path.with_extension("run");
        _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let host = std::process::Command::new(&path)
            .current_dir(&folder)
            .env("RDEX_HIVE", folder.join("registry"))
            .stdin(Stdio::piped())
            .output()
            .unwrap();
        let file = std::fs::read(&path).unwrap();
        let process = PeProcess::from_bytes("program.exe", &file).unwrap();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let abi = match width {
            "x64" => ProbeAbi::Win64,
            _ => ProbeAbi::Stdcall,
        };
        let entry = process.entry_point().unwrap();
        let mut limits = EmulateLimits::default();
        limits.max_steps = 10_000_000;
        let call = Call::new(entry, abi).world(World::default()).limits(limits);
        let run = env.call(&call, &options).unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let stopped = format!("{source} {width}: {:?}", run.ending);
        assert_eq!(text(&run.output), text(&host.stdout), "{stopped}");
        assert_eq!(text(&run.errors), text(&host.stderr), "{stopped}");
        let code = host.status.code().unwrap() as u32;
        assert!(
            matches!(run.ending, ProbeEnding::Exited { code: c, .. } if c == code),
            "{stopped}, and {code} on the host"
        );
    }
}

#[test]
fn a_program_prints_and_ends_as_it_does_on_windows() {
    compare("hello");
}

#[test]
fn structures_are_written_at_the_programs_own_pointer_size() {
    compare("structures");
}

#[test]
fn standard_streams_are_the_pipes_windows_gives() {
    compare("streams");
}

#[test]
fn files_behave_as_on_windows() {
    compare("files");
}

#[test]
fn the_c_runtime_has_its_files() {
    compare("runtime");
}

#[test]
fn a_program_finds_the_same_surroundings() {
    compare("surroundings");
}

#[test]
fn the_registry_behaves_as_on_windows() {
    compare("registry");
}
