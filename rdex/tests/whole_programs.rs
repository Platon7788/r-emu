//! Whole programs, run from their entry point in a simulated world and by this
//! Windows. What they print and the code they end with must be the same.

#![cfg(all(windows, target_arch = "x86_64", feature = "emulate"))]

#[path = "whole_programs/unpacking.rs"]
mod unpacking;

use rdex::PeProcess;
use rdex::emulate::{Call, EmulateLimits, EmulateOptions, Emulated, EmulationEnvironment, World};
use rdex::function_probe::{ProbeAbi, ProbeEnding};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
    let resource = match source {
        "desktop" => Some(resource_file(6, &strings_resource())),
        "file_versions" => Some(resource_file(16, &version_resource())),
        _ => None,
    };
    let resource = resource.map(|bytes| {
        let path = dir.join(format!("{name}.res"));
        std::fs::write(&path, bytes).unwrap();
        path
    });
    let output = tool
        .to_command()
        .current_dir(&dir)
        .args(["/nologo", "/W3", runtime, "/Od", "/EHsc"])
        .arg(file)
        .args([format!("/Fe{name}{extension}"), format!("/Fo{name}.obj")])
        .args(library.map(|path| path.with_extension("lib")))
        .args((source == "library").then_some("/LD"))
        .args(resource)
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

/// A table of texts that has the texts 1 and 2.
fn strings_resource() -> Vec<u8> {
    let texts = ["", "first text", "the second"];
    let mut data = Vec::new();
    for n in 0..16 {
        let text = Vec::from_iter(texts.get(n).unwrap_or(&"").encode_utf16());
        data.extend((text.len() as u16).to_le_bytes());
        data.extend(text.iter().flat_map(|unit| unit.to_le_bytes()));
    }
    data
}

/// A part of a version: `value` has `size` bytes or units.
fn version_part(name: &str, value: &[u8], size: usize, inside: &[Vec<u8>]) -> Vec<u8> {
    let is_text = u16::from(value.len() != size || value.is_empty());
    let mut part = vec![0; 6];
    part.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    for inner in [value].into_iter().chain(inside.iter().map(Vec::as_slice)) {
        part.resize(part.len().next_multiple_of(4), 0);
        part.extend(inner);
    }
    let head = [part.len() as u16, size as u16, is_text];
    part[..6].copy_from_slice(&head.map(u16::to_le_bytes).concat());
    part
}

/// The version of a program.
fn version_resource() -> Vec<u8> {
    let text = |name, text: &str| {
        let units = Vec::from_iter(text.encode_utf16().chain([0]));
        let units = if text.is_empty() { &[] } else { &units[..] };
        let bytes = units.iter().flat_map(|unit| unit.to_le_bytes());
        version_part(name, &Vec::from_iter(bytes), units.len(), &[])
    };
    let texts = [
        text("CompanyName", "Some Company"),
        text("FileDescription", "What it does"),
        text("Empty", ""),
    ];
    let pair = version_part("Translation", &[9, 4, 0xB0, 4], 4, &[]);
    let fixed = [
        0xFEEF_04BD_u32,
        0x10000,
        0x10002,
        0x30004,
        0x10002,
        0x30004,
        0x3F,
        0,
        0x40004,
        1,
        0,
        0,
        0,
    ];
    let fixed = Vec::from_iter(fixed.iter().flat_map(|word| word.to_le_bytes()));
    let inside = [
        version_part(
            "StringFileInfo",
            &[],
            0,
            &[version_part("040904b0", &[], 0, &texts)],
        ),
        version_part("VarFileInfo", &[], 0, &[pair]),
    ];
    version_part("VS_VERSION_INFO", &fixed, fixed.len(), &inside)
}

/// A compiled resource file (`.res`) with one resource, which has the number 1.
fn resource_file(kind: u32, data: &[u8]) -> Vec<u8> {
    // An empty resource says what kind of file it is.
    let mut file = Vec::new();
    for (kind, name, language, data) in [(0, 0, 0, &[][..]), (kind, 1, 0x409, data)] {
        let size = data.len() as u32;
        let names = [0xFFFF | kind << 16, 0xFFFF | name << 16];
        for word in [size, 32, names[0], names[1], 0, language << 16, 0, 0] {
            file.extend(word.to_le_bytes());
        }
        file.extend(data);
        file.resize(file.len().next_multiple_of(4), 0);
    }
    file
}

/// The C runtime's DLLs of this Windows. They are only read.
fn runtime_libraries(width: &str) -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let names = [
        "ucrtbase.dll",
        "vcruntime140.dll",
        "msvcp140.dll",
        "vcruntime140_1.dll",
    ];
    let names = names.into_iter().take(if width == "x64" { 4 } else { 3 });
    names.map(move |name| (name, of_windows(width, name)))
}

/// A library of this Windows. It is only read.
fn of_windows(width: &str, name: &str) -> Vec<u8> {
    let folder = match width {
        "x64" => r"C:\Windows\System32",
        _ => r"C:\Windows\SysWOW64",
    };
    std::fs::read(Path::new(folder).join(name)).unwrap()
}

type Requests = Arc<Mutex<Vec<Vec<u8>>>>;

/// A web server on this machine, which keeps what it was asked.
fn serve(pages: &'static [(&str, &str)]) -> (u16, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Requests::default();
    let kept = requests.clone();
    if pages.is_empty() {
        return (port, requests);
    }
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let (mut sent, mut chunk) = (Vec::new(), [0; 4096]);
            // The whole head, and as much after it as it says.
            let whole = |sent: &[u8]| {
                let text = String::from_utf8_lossy(sent);
                let (head, body) = text.split_once("\r\n\r\n")?;
                let length = head.split_once("Content-Length: ");
                let length = length.map_or("0", |(_, rest)| rest.lines().next().unwrap());
                (body.len() >= length.parse().unwrap()).then_some(())
            };
            while whole(&sent).is_none() {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => sent.extend(&chunk[..count]),
                }
            }
            let text = String::from_utf8_lossy(&sent).into_owned();
            let path = text.split([' ', '?']).nth(1).unwrap_or_default();
            let page = pages.iter().find(|(own, _)| *own == path);
            kept.lock().unwrap().push(sent);
            _ = stream.write_all(page.map_or("", |(_, page)| page).as_bytes());
        }
    });
    (port, requests)
}

fn compare(source: &str) {
    for runtime in ["/MT", "/MD"] {
        compare_with(source, runtime, false);
    }
}

fn compare_with(source: &str, runtime: &str, library: bool) {
    compare_all(source, runtime, library, &[]);
}

/// The same for a program that asks for web pages. What it sent has to agree too.
fn compare_all(source: &str, runtime: &str, library: bool, pages: &'static [(&str, &str)]) {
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
        if ["by_hash", "direct"].contains(&source) {
            for name in ["ntdll.dll", "kernel32.dll", "KernelBase.dll"] {
                world = world.with_system_library(name, of_windows(width, name));
            }
        }
        if let Some(library) = &library {
            std::fs::copy(library, folder.join("library.dll")).unwrap();
            world = world.with_library("library.dll", std::fs::read(library).unwrap());
        }
        let (port, requests) = serve(pages);
        if !pages.is_empty() {
            std::fs::write(folder.join("port"), port.to_string()).unwrap();
            world = world.with_file(r"C:\port", port.to_string());
        }
        for (path, page) in pages {
            world = world.with_server(format!("127.0.0.1:{port}{path}"), *page);
        }
        let host = std::process::Command::new(&path)
            .current_dir(&folder)
            .env("RDEX_HIVE", folder.join("registry"))
            .env_remove("NoDefaultCurrentDirectoryInExePath")
            .stdin(Stdio::piped())
            .output()
            .unwrap();
        let file = std::fs::read(&path).unwrap();
        if source == "others" {
            // It starts itself.
            world = world.with_file(r"C:\program.exe", file.clone());
        }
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
        if !pages.is_empty() {
            let host = requests.lock().unwrap();
            let host = Vec::from_iter(host.iter().map(|sent| text(sent)));
            let ours = run.connections.iter().map(|contact| text(&contact.sent));
            assert_eq!(Vec::from_iter(ours), host, "{stopped}");
        }
        in_pieces(&mut env, &call, &run, &stopped);
    }
}

/// Run `call` again, stopping and going on from saved states: it must end as `whole`.
fn in_pieces(env: &mut EmulationEnvironment<'_>, call: &Call, whole: &Emulated, what: &str) {
    let options = EmulateOptions::new();
    let piece = whole.steps / 5 + 1;
    let (mut part, mut steps, mut saved) = (call.clone(), 0, 0);
    part.limits.max_steps = piece;
    let last = loop {
        let run = env.call(&part, &options).unwrap();
        if !matches!(run.ending, ProbeEnding::StepLimit { .. }) {
            steps += run.steps;
            break run;
        }
        if let Some(state) = env.save() {
            if let Some(old) = part.start {
                env.forget(old);
            }
            (steps, saved) = (steps + run.steps, saved + 1);
            part = call.clone().resume(state);
            part.limits.max_steps = piece;
        } else {
            // It stopped in a function that was called back: a little later, then.
            part.limits.max_steps += piece / 5;
        }
    };
    assert!(saved > 0, "{what}");
    assert_eq!(last.ending, whole.ending, "{what}");
    assert_eq!((&last.output, &last.errors), (&whole.output, &whole.errors));
    assert_eq!(
        (&last.files, &last.registry),
        (&whole.files, &whole.registry)
    );
    assert_eq!(last.connections, whole.connections, "{what}");
    assert_eq!(steps, whole.steps, "{what}");
}

#[test]
fn a_program_prints_and_ends_as_it_does_on_windows() {
    compare("hello");
}

#[test]
fn functions_are_found_by_hash() {
    compare("by_hash");
}

#[test]
fn programs_make_system_calls_themselves() {
    compare("direct");
}

#[test]
fn programs_go_round_the_usual_functions() {
    compare("native");
}

#[test]
fn hidden_data_is_decoded() {
    compare("codes");
}

#[test]
fn programs_change_other_processes() {
    compare("others");
}

#[test]
fn threads_are_asked_of_the_system_itself() {
    compare("itself");
}

#[test]
fn functions_know_their_callers() {
    compare("trace");
}

#[test]
fn descriptors_are_written_as_text() {
    compare("rights");
}

#[test]
fn letters_and_numbers_are_written() {
    compare("letters");
}

#[test]
fn paths_are_taken_apart() {
    compare("paths");
}

#[test]
fn folders_and_arguments_are_told() {
    compare("shells");
}

#[test]
fn a_program_reads_its_version() {
    compare("file_versions");
}

#[test]
fn a_program_has_windows() {
    compare("window_program");
}

#[test]
fn exceptions_leave_a_window() {
    compare("window_faults");
}

#[test]
fn the_desktop_is_asked() {
    compare("desktop");
}

#[test]
fn small_functions_answer() {
    compare("odds");
}

#[test]
fn programs_start_com() {
    compare("manners");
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
fn the_registry_is_asked_through_ntdll() {
    compare("native_registry");
}

#[test]
fn files_are_asked_for_through_ntdll() {
    compare("native_files");
}

#[test]
fn programs_know_the_keyboard() {
    compare("keyboard");
}

#[test]
fn programs_see_services() {
    compare("services");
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
fn files_are_read_and_written_at_a_place() {
    compare("overlapped");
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

#[test]
fn a_program_hashes_and_encrypts_as_on_windows() {
    compare("crypto");
}

#[test]
fn a_program_looks_files_up_and_makes_jobs_as_on_windows() {
    compare("lookups");
}

#[test]
fn memory_that_moves_is_locked_as_on_windows() {
    compare("movable");
}

#[test]
fn a_program_keeps_settings_as_on_windows() {
    compare("settings");
}

#[test]
fn a_program_asks_for_smaller_facts_as_on_windows() {
    compare("facts");
}

#[test]
fn a_program_breaks_as_on_windows() {
    compare("breaks");
}

#[test]
fn a_program_uses_the_thread_pool_as_on_windows() {
    compare("pool");
}

#[test]
fn a_program_asks_for_more_as_on_windows() {
    compare("more");
}

#[test]
fn a_program_finds_no_debugger() {
    compare("debuggers");
}

#[test]
fn a_program_speaks_to_itself_over_pipes() {
    compare("pipes");
}

#[test]
fn a_program_asks_web_servers_as_on_windows() {
    const PAGES: &[(&str, &str)] = &[
        (
            "/plain",
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Own: one\r\nContent-Length: 21\r\nConnection: close\r\n\r\nsome text of the page",
        ),
        (
            "/chunks",
            "HTTP/1.1 201 Made\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nfirst\r\n7;a=b\r\n second\r\n0\r\n\r\n",
        ),
        (
            "/moved",
            "HTTP/1.1 302 Found\r\nLocation: /plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
        (
            "/missing",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnone",
        ),
        (
            "/many",
            "HTTP/1.1 200 OK\r\nX-Own: one\r\nServer: s\r\nDate: Fri, 04 Dec 2026 10:00:00 GMT\r\nX-Own: two\r\nETag: \"e\"\r\nCache-Control: no-store\r\nVary: *\r\nLast-Modified: Fri, 04 Dec 2026 10:00:00 GMT\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
        ),
        ("/wrong", "no web server\r\n"),
    ];
    compare_all("http", "/MT", false, PAGES);
}
