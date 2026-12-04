//! Whole programs, run from their entry point in a simulated world and by this
//! Windows. What they print and the code they end with must be the same.

#![cfg(all(windows, target_arch = "x86_64", feature = "emulate"))]

use rdex::PeProcess;
use rdex::emulate::{Call, EmulateLimits, EmulateOptions, EmulationEnvironment, World};
use rdex::function_probe::{ProbeAbi, ProbeEnding};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// `source`, built with the C runtime inside it (`/MT`) or in its DLLs (`/MD`), and
/// the library it uses.
fn build(source: &str, width: &str, runtime: &str, library: Option<&Path>) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("whole-programs");
    std::fs::create_dir_all(&dir).unwrap();
    let target = match width {
        "x64" => "x86_64-pc-windows-msvc",
        _ => "i686-pc-windows-msvc",
    };
    // The library's name is inside the program: it is the same at both widths.
    let name = match source {
        "library" => format!("{width}/library"),
        _ => format!("{source}-{width}{}", runtime.replace('/', "-")),
    };
    std::fs::create_dir_all(dir.join(width)).unwrap();
    let tool = cc::windows_registry::find_tool(target, "cl.exe").expect("cl.exe");
    let extension = match source {
        "library" => ".dll",
        _ => ".exe",
    };
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/whole_programs");
    let mut file = sources.join(format!("{source}.rs"));
    if file.exists() {
        let path = dir.join(format!("{name}.exe"));
        let linked = if runtime == "/MT" { "+" } else { "-" };
        let output = std::process::Command::new("rustc")
            .args(["--edition=2024", "-Copt-level=1", "--target", target])
            .arg(format!("-Ctarget-feature={linked}crt-static"))
            .args([&file, Path::new("-o"), &path])
            .output()
            .expect("rustc runs");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{text}");
        return path;
    }
    file.set_extension("c");
    if !file.exists() {
        file.set_extension("cpp");
    }
    let manifest = sources.join("manifest.xml");
    let manifest = format!("/MANIFESTINPUT:{}", manifest.display());
    let output = tool
        .to_command()
        .current_dir(&dir)
        .args(["/nologo", "/W3", runtime, "/Od", "/EHsc"])
        .arg(file)
        .args([format!("/Fe{name}{extension}"), format!("/Fo{name}.obj")])
        .args(library.map(|path| path.with_extension("lib")))
        .args((source == "library").then_some("/LD"))
        .args(
            (source == "manifest")
                .then_some(["/link", "/MANIFEST:EMBED", &manifest])
                .iter()
                .flatten(),
        )
        .output()
        .expect("cl.exe runs");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    dir.join(format!("{name}{extension}"))
}

/// The C runtime's DLLs of this Windows. They are only read.
fn runtime_libraries(width: &str) -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let folder = match width {
        "x64" => r"C:\Windows\System32",
        _ => r"C:\Windows\SysWOW64",
    };
    let names = [
        "ucrtbase.dll",
        "vcruntime140.dll",
        "msvcp140.dll",
        "vcruntime140_1.dll",
    ];
    let names = names.into_iter().take(if width == "x64" { 4 } else { 3 });
    names.map(move |name| (name, std::fs::read(Path::new(folder).join(name)).unwrap()))
}

fn compare(source: &str) {
    for runtime in ["/MT", "/MD"] {
        compare_with(source, runtime, false);
    }
}

fn compare_with(source: &str, runtime: &str, library: bool) {
    for width in ["x64", "x86"] {
        let library = library.then(|| build("library", width, "/MT", None));
        let path = build(source, width, runtime, library.as_deref());
        // A folder of its own, empty, for what it does with files.
        let folder = path.with_extension("run");
        _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let mut world = World::default();
        if runtime == "/MD" {
            for (name, file) in runtime_libraries(width) {
                world = world.with_library(name, file);
            }
        }
        if let Some(library) = &library {
            std::fs::copy(library, folder.join("library.dll")).unwrap();
            world = world.with_library("library.dll", std::fs::read(library).unwrap());
        }
        let host = std::process::Command::new(&path)
            .current_dir(&folder)
            .env("RDEX_HIVE", folder.join("registry"))
            .env_remove("NoDefaultCurrentDirectoryInExePath")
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
        let call = Call::new(entry, abi).world(world).limits(limits);
        let run = env.call(&call, &options).unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let stopped = format!("{source} {width} {runtime}: {:?}", run.ending);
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

#[test]
fn a_librarys_own_code_runs() {
    compare_with("library_user", "/MT", true);
}

#[test]
fn exceptions_are_handled_as_on_windows() {
    compare("exceptions");
}

#[test]
fn cxx_exceptions_are_handled_as_on_windows() {
    compare("throws");
}

#[test]
fn what_the_world_says_of_its_machine_agrees() {
    compare("agreement");
}

#[test]
fn interlocked_lists_behave_as_on_windows() {
    compare("lists");
}

#[test]
fn a_slots_destructor_runs_when_it_is_freed() {
    compare("slots");
}

#[test]
fn waits_that_nothing_ends_do_as_on_windows() {
    compare("waits");
}

#[test]
fn the_version_is_the_one_windows_says() {
    compare("versions");
}

#[test]
fn the_c_library_computes_what_it_does_on_windows() {
    compare("c_library");
}

#[test]
fn the_cxx_library_works_as_on_windows() {
    compare("cxx_library");
}

#[test]
fn a_manifest_decides_the_version_a_program_hears() {
    compare("manifest");
}

#[test]
fn a_thread_has_its_own_data() {
    compare("thread_data");
}

#[test]
fn a_rust_program_runs_as_on_windows() {
    compare("in_rust");
}

#[test]
fn files_and_timers_have_handles_as_on_windows() {
    compare("handles");
}

#[test]
fn files_are_in_memory_as_on_windows() {
    compare("mappings");
}

#[test]
fn a_program_ends_as_on_windows() {
    compare("endings");
}

#[test]
fn small_answers_are_those_of_windows() {
    compare("small");
}

#[test]
fn threads_wait_for_each_other_as_on_windows() {
    compare("threads");
}

#[test]
fn cxx_threads_work_as_on_windows() {
    compare("cxx_threads");
}

#[test]
fn rust_threads_work_as_on_windows() {
    compare("rust_threads");
}

#[test]
fn a_program_starts_others() {
    compare("processes");
}

#[test]
fn a_language_orders_and_writes_as_on_windows() {
    compare("languages");
}

#[test]
fn a_program_runs_as_somebody() {
    compare("security");
}

#[test]
fn a_program_speaks_to_itself_over_the_network() {
    compare("network");
}
