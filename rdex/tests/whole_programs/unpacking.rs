//! Packed programs, unpacked by running them.

use super::{of_windows, runtime_libraries};
use rdex::PeProcess;
use rdex::emulate::{Call, EmulateLimits, EmulateOptions, EmulationEnvironment, World};
use rdex::function_probe::{ProbeAbi, ProbeEnding};
use rdex::pe_image::PeImage;
use rdex::pe_imports::{PeImport, read_pe_imports};
use std::path::{Path, PathBuf};

const IMAGE: u32 = 0x1000_0000;
const STUB: u32 = 0x1010_0000;
const DATA: u32 = 0x1011_0000;

fn compile(width: &str, source: &Path, name: &str, options: &[String]) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("unpacking");
    std::fs::create_dir_all(&dir).unwrap();
    let target = match width {
        "x64" => "x86_64-pc-windows-msvc",
        _ => "i686-pc-windows-msvc",
    };
    let output = cc::windows_registry::find_tool(target, "cl.exe")
        .expect("cl.exe")
        .to_command()
        .current_dir(&dir)
        .args(["/nologo", "/O1", "/GS-"])
        .args([format!("/Fe{name}.exe"), format!("/Fo{name}.obj")])
        .arg(source)
        .args(options)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    std::fs::read(dir.join(format!("{name}.exe"))).unwrap()
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// As `stub.c` unpacks it.
fn pack(bytes: &[u8]) -> Vec<u8> {
    let (mut out, mut at, mut key) = (Vec::new(), 0, 0x5au8);
    let mut seen = std::collections::HashMap::new();
    while at < bytes.len() {
        let bits = out.len();
        out.push(0);
        for n in 0..8 {
            if at == bytes.len() {
                break;
            }
            let next = bytes.get(at..at + 3);
            let earlier = next.and_then(|three| seen.insert(three.to_vec(), at));
            let back = earlier.map(|earlier| at - earlier).filter(|b| *b < 0x10000);
            if let Some(back) = back {
                let same = |n: &usize| bytes.get(at + n) == Some(&bytes[at + n - back]);
                let count = (0..258).take_while(same).count();
                out[bits] |= 1 << n;
                out.extend([back as u8, (back >> 8) as u8, (count - 3) as u8]);
                at += count;
            } else {
                out.push(bytes[at] ^ key);
                key = key.wrapping_add(1);
                at += 1;
            }
        }
    }
    out
}

/// The header fields of an image mapped at its addresses.
struct Headers {
    pe: usize,
    directories: usize,
    sections: usize,
}

fn headers(image: &[u8]) -> Headers {
    let pe = word(image, 0x3c) as usize;
    let wide = image[pe + 24] == 0x0b && image[pe + 25] == 2;
    let optional = u16::from_le_bytes([image[pe + 20], image[pe + 21]]) as usize;
    Headers {
        pe,
        directories: pe + 24 + if wide { 112 } else { 96 },
        sections: pe + 24 + optional,
    }
}

/// `file` as it is in memory, without its relocations applied.
fn mapped(file: &[u8]) -> Vec<u8> {
    let at = headers(file);
    let mut image = vec![0; word(file, at.pe + 80) as usize];
    let first = word(file, at.pe + 84) as usize;
    image[..first].copy_from_slice(&file[..first]);
    for n in 0..usize::from(file[at.pe + 6]) {
        let section = at.sections + 40 * n;
        let (rva, size) = (word(file, section + 12), word(file, section + 16));
        let (from, size) = (word(file, section + 20) as usize, size as usize);
        image[rva as usize..][..size].copy_from_slice(&file[from..from + size]);
    }
    image
}

/// A packed program: the headers of `program`, room for it, the code of `stub.c`
/// and the packed bytes.
fn packed(width: &str, program: &[u8]) -> Vec<u8> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/whole_programs/stub.c");
    let options = [
        "/MT".into(),
        format!("/DIMAGE={IMAGE:#x}"),
        format!("/DDATA={DATA:#x}"),
        "/link".into(),
        "/NODEFAULTLIB".into(),
        "/ENTRY:start".into(),
        "/SUBSYSTEM:CONSOLE".into(),
        format!("/BASE:{STUB:#x}"),
        "/FIXED".into(),
        "/DYNAMICBASE:NO".into(),
        "kernel32.lib".into(),
    ];
    let mut stub = mapped(&compile(width, &source, &format!("stub-{width}"), &options));
    let delta = STUB - IMAGE;
    let of = headers(&stub);
    let pointer = if width == "x64" { 8 } else { 4 };
    let imports = word(&stub, of.directories + 8) as usize;
    let mut at = imports;
    while word(&stub, at + 12) != 0 {
        for field in [0, 16] {
            let mut thunk = word(&stub, at + field) as usize;
            while word(&stub, thunk) != 0 {
                let name = word(&stub, thunk);
                put(&mut stub, thunk, name + delta);
                thunk += pointer;
            }
        }
        for field in [0, 12, 16] {
            let value = word(&stub, at + field);
            put(&mut stub, at + field, value + delta);
        }
        at += 20;
    }

    let image = mapped(program);
    let old = headers(&image);
    let mut blob = vec![0; 4096];
    put(&mut blob, 0, word(&image, old.pe + 40));
    put(&mut blob, 4, word(&image, old.directories + 8));
    let count = usize::from(image[old.pe + 6]);
    put(&mut blob, 8, count as u32);
    for n in 0..count {
        let section = old.sections + 40 * n;
        let (size, rva) = (word(&image, section + 8), word(&image, section + 12));
        let part = [rva, size, blob.len() as u32];
        for (i, value) in part.into_iter().enumerate() {
            put(&mut blob, 12 + 12 * n + 4 * i, value);
        }
        blob.extend(pack(&image[rva as usize..][..size as usize]));
    }

    let aligned = |size: usize| size.next_multiple_of(0x1000);
    let mut out = image[..0x1000].to_vec();
    let start = word(&image, old.sections + 12);
    let parts = [
        (start, delta - start, 0, &[][..]),
        (delta, DATA - STUB, aligned(stub.len()), &stub[..]),
        (
            DATA - IMAGE,
            aligned(blob.len()) as u32,
            aligned(blob.len()),
            &blob[..],
        ),
    ];
    out[old.sections..].fill(0);
    for (n, (rva, size, raw, bytes)) in parts.into_iter().enumerate() {
        let section = old.sections + 40 * n;
        out[section..section + 4].copy_from_slice(b".pac");
        let offset = out.len() as u32;
        for (field, value) in [(8, size), (12, rva), (16, raw as u32), (20, offset)] {
            put(
                &mut out,
                section + field,
                if field == 20 && raw == 0 { 0 } else { value },
            );
        }
        put(&mut out, section + 36, 0xe000_0060);
        out.extend(bytes);
        out.resize(offset as usize + raw, 0);
    }
    out[old.pe + 6] = 3;
    put(&mut out, old.pe + 40, delta + word(&stub, of.pe + 40));
    put(
        &mut out,
        old.pe + 80,
        DATA - IMAGE + aligned(blob.len()) as u32,
    );
    put(&mut out, old.pe + 84, 0x1000);
    // The alignment in the file, and no relocations, load settings or old slots.
    put(&mut out, old.pe + 60, 0x200);
    for directory in [1, 5, 6, 10, 12] {
        put(&mut out, old.directories + 8 * directory, 0);
        put(&mut out, old.directories + 8 * directory + 4, 0);
    }
    put(&mut out, old.directories + 8, imports as u32 + delta);
    put(&mut out, old.directories + 12, (at + 20 - imports) as u32);
    out
}

fn host(name: &str, program: &[u8]) -> (String, Option<i32>) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("unpacking");
    let path: PathBuf = dir.join(name);
    std::fs::write(&path, program).unwrap();
    let output = std::process::Command::new(&path).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    (text, output.status.code())
}

#[test]
fn an_unpacked_program_runs_as_the_one_that_was_packed() {
    for (width, runtime) in [
        ("x64", "/MT"),
        ("x64", "/MD"),
        ("x86", "/MT"),
        ("x86", "/MD"),
    ] {
        let what = format!("{width}{}", runtime.replace('/', "-"));
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/whole_programs/hello.c");
        let options = [
            runtime.into(),
            "/link".into(),
            format!("/BASE:{IMAGE:#x}"),
            "/FIXED".into(),
            "/DYNAMICBASE:NO".into(),
        ];
        let program = compile(width, &source, &format!("program-{what}"), &options);
        let packed = packed(width, &program);
        let known = host(&format!("known-{what}.exe"), &program);
        assert_eq!(host(&format!("packed-{what}.exe"), &packed), known);

        let process = PeProcess::from_bytes("program.exe", &packed).unwrap();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let abi = match width {
            "x64" => ProbeAbi::Win64,
            _ => ProbeAbi::Stdcall,
        };
        let mut limits = EmulateLimits::default();
        limits.max_steps = 10_000_000;
        let mut world = World::default();
        if runtime == "/MD" {
            for (name, file) in runtime_libraries(width) {
                world = world.with_library(name, file);
            }
        } else {
            for name in ["ntdll.dll", "kernel32.dll", "KernelBase.dll"] {
                world = world.with_system_library(name, of_windows(width, name));
            }
        }
        let call = Call::new(process.entry_point().unwrap(), abi)
            .world(world)
            .limits(limits);
        // In pieces: what one of them wrote counts in the next.
        let mut part = call.clone().until_written_code();
        part.limits.max_steps = 100_000;
        let mut pieces = 0;
        let run = loop {
            let run = env.call(&part, &options).unwrap();
            if !matches!(run.ending, ProbeEnding::StepLimit { .. }) {
                break run;
            }
            // It may have stopped in a library's start function.
            match env.save() {
                Some(state) => (part, pieces) = (part.resume(state), pieces + 1),
                None => part.limits.max_steps += 100_000,
            }
        };
        assert!(pieces > 0, "{what}");
        let entry = u64::from(IMAGE + word(&program, headers(&program).pe + 40));
        assert!(
            matches!(run.ending, ProbeEnding::WrittenCode { at, .. } if at == entry),
            "{what}: {:x?}, not {entry:#x}",
            run.ending
        );
        let state = env.save().unwrap();

        let unpacked = env.program_file(state, entry, &options).unwrap();
        assert_eq!(unpacked.unresolved, [], "{what}");
        let image = PeImage::load(&program).unwrap();
        for import in read_pe_imports(&image).unwrap() {
            let same = |own: &&PeImport| own.iat_rva == import.iat_rva;
            let found = unpacked.imports.iter().find(same);
            assert_eq!(found.map(|own| &own.name), Some(&import.name), "{what}");
        }
        assert_eq!(host(&format!("unpacked-{what}.exe"), &unpacked.file), known);

        let run = env.call(&call.resume(state), &options).unwrap();
        assert_eq!(String::from_utf8_lossy(&run.output), known.0);
        let code = known.1.unwrap() as u32;
        assert!(matches!(run.ending, ProbeEnding::Exited { code: own, .. } if own == code));
    }
}
