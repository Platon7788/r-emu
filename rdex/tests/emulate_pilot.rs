//! The decryptor pilot (openspec `emulate-call`, EMU-0): functions that
//! decrypt strings, run one by one, the text compared with the text that was
//! encrypted.
//!
//! The cipher bytes are made here, by encryptors written apart from the C
//! decryptors, and every x64 function is also run on the host CPU. So a wrong
//! answer is the emulator's and not the fixture's.

#![cfg(all(windows, target_arch = "x86_64", feature = "emulate"))]

mod synth_dump;

use rdex::emulate::{
    Arg, Author, Call, EmulateLimits, EmulateOptions, Emulated, EmulationEnvironment, OriginWriter,
    Place, Reg, Trace, World, WorldFile, WorldRegistry,
};
use rdex::function_probe::{CallModel, ProbeAbi, ProbeEnding, ProbeRefusal, WriteRegion};
use rdex::pe_exports::{PeExportTarget, read_pe_exports};
use rdex::pe_image::PeImage;
use rdex::{MinidumpLoader, PeProcess};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn fnv(bytes: &[u8]) -> u32 {
    bytes.iter().fold(2_166_136_261, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(16_777_619)
    })
}

fn rc4(key: &[u8], text: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    text.iter()
        .map(|b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[usize::from(i)]);
            s.swap(usize::from(i), usize::from(j));
            b ^ s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))]
        })
        .collect()
}

fn xtea(key: [u32; 4], text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for block in text.as_chunks::<8>().0 {
        let mut v0 = u32::from_le_bytes(block[..4].try_into().unwrap());
        let mut v1 = u32::from_le_bytes(block[4..].try_into().unwrap());
        let mix = |v: u32| ((v << 4) ^ (v >> 5)).wrapping_add(v);
        let mut sum = 0u32;
        for _ in 0..32 {
            v0 = v0.wrapping_add(mix(v1) ^ sum.wrapping_add(key[(sum & 3) as usize]));
            sum = sum.wrapping_add(0x9E37_79B9);
            v1 = v1.wrapping_add(mix(v0) ^ sum.wrapping_add(key[(sum >> 11 & 3) as usize]));
        }
        out.extend(v0.to_le_bytes());
        out.extend(v1.to_le_bytes());
    }
    out
}

fn base64(text: &[u8]) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in text.chunks(3) {
        let mut word = [0u8; 4];
        word[1..=chunk.len()].copy_from_slice(chunk);
        let word = u32::from_be_bytes(word);
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                alphabet[(word >> (18 - 6 * i) & 63) as usize]
            } else {
                b'='
            });
        }
    }
    out
}

/// `(function, plain text as the function leaves it, cipher array)`.
fn corpus() -> Vec<(&'static str, Vec<u8>, &'static str, Vec<u8>)> {
    let map = |text: &[u8], f: &dyn Fn(usize, u8) -> u8| -> Vec<u8> {
        text.iter().enumerate().map(|(i, &b)| f(i, b)).collect()
    };
    let mut all = Vec::new();
    let mut add = |function, array, text: &[u8], cipher: Vec<u8>| {
        all.push((function, text.to_vec(), array, cipher));
    };
    let t = b"http://example.invalid/update";
    add("d_xor1", "xor1", t, map(t, &|_, b| b ^ 0x5A));
    let t = b"Software\\Example\\Settings";
    let mut cipher = map(t, &|i, b| b ^ b"k3y!"[i & 3]);
    assert!(!cipher.contains(&0), "the cipher is zero-terminated");
    cipher.push(0);
    add("d_xorkey", "xorkey", t, cipher);
    let t = b"rolling key, one byte at a time";
    let mut k = 0x21u8;
    let cipher = t
        .iter()
        .map(|b| {
            let c = b ^ k;
            k = k.wrapping_mul(5).wrapping_add(1);
            c
        })
        .collect();
    add("d_xorroll", "xorroll", t, cipher);
    let t = b"add and rotate";
    let cipher = map(t, &|i, b| {
        b.wrapping_add(i as u8).wrapping_add(7).rotate_left(3)
    });
    add("d_addrot", "addrot", t, cipher);
    let t = b"RC4 with a short key";
    add("d_rc4", "rc4", t, rc4(b"pilot", t));
    let t = b"XTEA in whole blocks....";
    add("d_xtea", "xtea", t, xtea([1, 22, 333, 4444], t));
    let t = b"base64 is an encoding";
    add("d_base64", "base64", t, base64(t));
    let t = b"decrypted where it lies";
    add("d_inplace", "inplace", t, map(t, &|_, b| b ^ 0x33));
    let t = b"into a global";
    add("d_global", "global", t, map(t, &|_, b| b.wrapping_add(13)));
    let t = b"only ever on the stack";
    let cipher = map(t, &|i, b| b ^ 0xA5u8.wrapping_add(i as u8));
    add("d_stack", "stack", t, cipher);
    let t = b"into the heap";
    add("d_heap", "heap", t, map(t, &|_, b| !b));
    let t = b"into pages of its own";
    add("d_virtual", "virtual", t, map(t, &|_, b| b ^ 0x77));
    let t = b"gone from the heap";
    add("d_heapfree", "heapfree", t, map(t, &|_, b| b ^ 0x3C));
    let t = b"gone with its pages";
    add("d_pagesfree", "pagesfree", t, map(t, &|_, b| b ^ 0x3D));
    let t = b"wide text";
    let wide: Vec<u8> = t.iter().flat_map(|&b| [b, 0]).collect();
    add("d_wide", "wide", &wide, map(t, &|_, b| b ^ 0x42));
    let t = b"its length comes first";
    let mut cipher = (t.len() as u16).to_le_bytes().to_vec();
    cipher.extend(t.iter().map(|b| b ^ 0x11));
    add("d_prefixed", "prefixed", t, cipher);
    let t = b"the key is computed";
    let key = b"not a literal key"
        .iter()
        .fold(5381u32, |k, &b| k.wrapping_mul(33).wrapping_add(b.into()));
    let cipher = map(t, &|i, b| b ^ key.to_le_bytes()[i & 3]);
    add("d_runtimekey", "runtimekey", t, cipher);
    let t = [b"bulk text, long enough for a vector loop! ".as_slice(); 2].concat();
    let t = &t[..64];
    let cipher = map(t, &|i, b| b ^ 0xDEAD_BEEFu32.to_le_bytes()[i & 3]);
    add("d_bulk", "bulk", t, cipher);
    let t = b"keys from floating point";
    let mut x = 0.5f64;
    let cipher = t
        .iter()
        .map(|b| {
            x = x * 1.5 + 1.25;
            if x > 200.0 {
                x -= 190.5;
            }
            b ^ (x as i32 as u8)
        })
        .collect();
    add("d_float", "float", t, cipher);
    let t = b"an API found by its hash";
    add("d_byhash", "byhash", t, map(t, &|_, b| b ^ (7 * 9)));
    let t = b"before the API nobody models";
    add("d_unknown", "unknown", t, map(t, &|_, b| b ^ 0x61));
    all
}

fn header() -> String {
    let mut h = format!("#define H_LSTRLENA {}u\n", fnv(b"lstrlenA"));
    for (_, _, array, cipher) in corpus() {
        let constness = if array == "inplace" { "" } else { "const " };
        let bytes: Vec<String> = cipher.iter().map(|b| b.to_string()).collect();
        writeln!(
            h,
            "#define E_{}_LEN {}\nstatic {constness}unsigned char e_{array}[] = {{{}}};",
            array.to_uppercase(),
            cipher.len(),
            bytes.join(",")
        )
        .unwrap();
    }
    h
}

struct Build {
    name: String,
    x64: bool,
    dll: PathBuf,
    file: Vec<u8>,
}

impl Build {
    fn new(dll: &Path) -> Build {
        let name = dll.file_stem().unwrap().to_str().unwrap().to_string();
        Build {
            x64: name.contains("x64"),
            name,
            dll: dll.to_path_buf(),
            file: std::fs::read(dll).unwrap(),
        }
    }

    fn process(&self) -> PeProcess {
        PeProcess::from_bytes("pilot.dll", &self.file).unwrap()
    }

    /// `function(out)`, with `out` of 256 zero bytes.
    fn call(&self, image: &PeImage, function: &str) -> Call {
        let exports = read_pe_exports(image).unwrap();
        let export = exports.iter().find(|e| e.name.as_deref() == Some(function));
        let Some(PeExportTarget::Address { rva }) = export.map(|e| &e.target) else {
            panic!("{function} is not exported");
        };
        let abi = if self.x64 {
            ProbeAbi::Win64
        } else {
            ProbeAbi::Cdecl
        };
        let mut limits = EmulateLimits::default();
        limits.max_steps = 200_000;
        Call::new(image.base() + u64::from(*rva), abi)
            .arg(Arg::out(256))
            .limits(limits)
    }

    fn run(&self, function: &str) -> Emulated {
        let process = self.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = self.call(process.image(), function);
        env.call(&call, &options).unwrap()
    }
}

/// Each source at `/Od` and `/O2`, for both widths.
fn builds() -> &'static [Build] {
    static BUILDS: OnceLock<Vec<Build>> = OnceLock::new();
    BUILDS.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emulate-pilot");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("data.h"), header()).unwrap();
        let mut all = Vec::new();
        for (source, crt) in [("decryptors", "/MT"), ("writes", "/MD"), ("world", "/MD")] {
            for (width, target, arch) in [
                ("x64", "x86_64-pc-windows-msvc", None),
                ("x86", "i686-pc-windows-msvc", Some("/arch:IA32")),
            ] {
                for optimize in ["/Od", "/O2"] {
                    let name = format!("{source}-{width}{}", optimize.replace('/', "-"));
                    let tool = cc::windows_registry::find_tool(target, "cl.exe").expect("cl.exe");
                    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join(format!("tests/emulate_pilot/{source}.c"));
                    let output = tool
                        .to_command()
                        .current_dir(&dir)
                        .args(["/nologo", "/LD", "/W3", "/I.", crt, optimize])
                        .args(arch)
                        .arg(file)
                        .args([format!("/Fe{name}.dll"), format!("/Fo{name}.obj")])
                        .output()
                        .expect("cl.exe runs");
                    let text = String::from_utf8_lossy(&output.stdout);
                    assert!(output.status.success(), "{text}");
                    all.push(Build::new(&dir.join(format!("{name}.dll"))));
                }
            }
        }
        all
    })
}

fn decryptors() -> impl Iterator<Item = &'static Build> {
    builds().iter().filter(|b| b.name.starts_with("decryptors"))
}

fn writes() -> impl Iterator<Item = &'static Build> {
    builds().iter().filter(|b| b.name.starts_with("writes"))
}

/// The function's answer on the host CPU, and what it left in `out`.
fn native(dll: &Path, function: &str) -> (u32, [u8; 256]) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut u8;
        fn GetProcAddress(module: *mut u8, name: *const u8) -> *const u8;
    }
    use std::os::windows::ffi::OsStrExt as _;
    let wide: Vec<u16> = dll.as_os_str().encode_wide().chain([0]).collect();
    let name = format!("{function}\0");
    let mut out = [0u8; 256];
    // SAFETY: the DLL is this test's own, built from the source beside it; every
    // export takes one pointer to at least 256 writable bytes.
    let answer = unsafe {
        let module = LoadLibraryW(wide.as_ptr());
        assert!(!module.is_null(), "{}", dll.display());
        let address = GetProcAddress(module, name.as_ptr());
        assert!(!address.is_null(), "{function}");
        let function: extern "C" fn(*mut u8) -> u32 = std::mem::transmute(address);
        function(out.as_mut_ptr())
    };
    (answer, out)
}

/// The text exactly where the function left it, or what is wrong.
fn text_is(run: &Emulated, function: &str, text: &[u8]) -> Result<(), String> {
    let written = |freed: bool, of: &dyn Fn(&WriteRegion) -> bool| {
        run.written
            .iter()
            .any(|w| w.freed == freed && w.by == Author::Guest && of(&w.region) && w.bytes == text)
    };
    let found = match function {
        "d_inplace" | "d_global" => {
            written(false, &|region| matches!(region, WriteRegion::Image { .. }))
        }
        "d_heap" => written(false, &|region| *region == WriteRegion::Heap),
        "d_heapfree" => written(true, &|region| *region == WriteRegion::Heap),
        "d_virtual" => written(false, &|region| *region == WriteRegion::Other),
        "d_pagesfree" => written(true, &|region| *region == WriteRegion::Other),
        // The frame is one range; the text is somewhere in it.
        "d_stack" => run.written.iter().any(|w| {
            w.region == WriteRegion::OwnFrame && w.bytes.windows(text.len()).any(|w| w == text)
        }),
        _ => {
            let (head, rest) = run.buffers[0].split_at(text.len());
            head == text && rest.iter().all(|&b| b == 0)
        }
    };
    found.then_some(()).ok_or_else(|| format!("{run:?}"))
}

#[test]
fn each_decryptor_gives_the_text_that_was_encrypted() {
    let mut wrong = Vec::new();
    let mut right = 0;
    for build in decryptors() {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        for (function, text, ..) in corpus() {
            let unknown = function == "d_unknown";
            let (answer, out) = if build.x64 {
                native(&build.dll, function)
            } else {
                (fnv(&text), [0; 256])
            };
            if build.x64 && !unknown {
                assert_eq!(answer, fnv(&text), "{} {function}: the fixture", build.name);
            }
            let call = build.call(process.image(), function);
            let run = env.call(&call, &options).unwrap();
            let verdict = text_is(&run, function, &text).and_then(|()| match &run.ending {
                ProbeEnding::StoppedAtUnmodelledImport { name, .. }
                    if unknown && name == "GetDriveTypeA" =>
                {
                    Ok(())
                }
                ProbeEnding::Returned if run.result.unwrap().rax as u32 == answer => Ok(()),
                ending => Err(format!("{ending:?}")),
            });
            if build.x64 && run.buffers[0] != out {
                wrong.push(format!("{} {function}: not the host's bytes", build.name));
            }
            match verdict {
                Ok(()) => right += 1,
                Err(why) => wrong.push(format!("{} {function}: {why:.600}", build.name)),
            }
        }
        let call = build.call(process.image(), "d_forever");
        let run = env.call(&call, &options).unwrap();
        assert!(
            matches!(run.ending, ProbeEnding::StepLimit { steps: 200_000, .. }),
            "{:?}",
            run.ending
        );
        assert_eq!(run.result, None);
        assert!(!run.written.is_empty());
    }
    println!("{right} texts right");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(right, 4 * corpus().len());
}

/// A wiped text is gone; that it was there is not.
#[test]
fn every_write_is_listed_with_its_bytes_and_author() {
    for build in writes() {
        let run = build.run("w_authors");
        assert_eq!(run.ending, ProbeEnding::Returned, "{}", build.name);
        let of = |bytes: &[u8]| {
            let found: Vec<_> = run.written.iter().filter(|w| w.bytes == bytes).collect();
            assert_eq!(
                found.len(),
                1,
                "{}: {bytes:?} in {:?}",
                build.name,
                run.written
            );
            found[0]
        };
        let guest = of(b"by the guest");
        assert_eq!(guest.by, Author::Guest);
        assert!(matches!(guest.region, WriteRegion::Buffer { index: 0, .. }));
        let api = of(b"by memcpy\0with zeros\0\0");
        assert_eq!((api.by, api.rewritten), (Author::Api, false));
        assert_eq!(api.va, guest.va + 32);
        let pages = of(b"in pages of its own");
        assert_eq!(
            (pages.by, pages.region),
            (Author::Guest, WriteRegion::Other)
        );
        let wiped = run
            .written
            .iter()
            .find(|w| w.va == guest.va + 128)
            .expect("the wiped text's range");
        assert_eq!(wiped.bytes, [0; 16]);
        assert!(wiped.rewritten && !guest.rewritten);
        // The red control: `GetSystemTimeAsFileTime` writes memory directly,
        // past everything that notes writes.
        let time = run
            .written
            .iter()
            .find(|w| (guest.va + 192..guest.va + 200).contains(&w.va))
            .expect("a handler that notes nothing is seen");
        assert_eq!(time.by, Author::Api);
        let at = (time.va - guest.va) as usize;
        assert_eq!(time.bytes, run.buffers[0][at..at + time.bytes.len()]);
        let calls: Vec<&str> = run.calls.iter().map(|call| call.name.as_str()).collect();
        assert_eq!(
            calls,
            [
                "memcpy",
                "VirtualAlloc",
                "VirtualProtect",
                "GetSystemTimeAsFileTime"
            ]
        );
        assert_eq!(run.calls[0].args[0], guest.va + 32);
        assert_eq!(run.calls[0].args[2] as u32, 22);
        assert_eq!(run.calls[3].args[0], guest.va + 192);
    }
}

#[test]
fn a_function_finds_its_threads_data() {
    for build in writes() {
        let run = build.run("w_thread");
        assert_eq!(run.ending, ProbeEnding::Returned, "{}", build.name);
        assert_eq!(run.result.unwrap().rax as u32, 6, "{}", build.name);
    }
}

/// `function` of every build of `world.c`, run with a simulated world, and the
/// APIs it called. Without a world the run ends at the first of `only_there`.
fn with_a_world(
    function: &str,
    only_there: &[&str],
    ending: ProbeEnding,
) -> Vec<(&'static Build, Emulated)> {
    let mut runs = Vec::new();
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = build.call(process.image(), function);
        let without = call.clone();
        let alone = env.call(&call, &options);
        let before = format!("{alone:?}");
        let alone = alone.unwrap();
        let what = format!("{} {function}: {:?}", build.name, alone.ending);
        assert!(
            matches!(&alone.ending, ProbeEnding::StoppedAtUnmodelledImport { name, .. } if name == only_there[0]),
            "{what}"
        );
        let world = World::default()
            .with_file(r"C:\given.txt", "given")
            .with_clipboard("copied")
            .with_server("example.com:80", "page")
            .with_server("example.com:80/page", "HTTP/1.1 200 OK\r\n\r\nthe page")
            .with_server("example.com:443", "HTTP/1.1 201 Made\r\n\r\nsecret")
            .with_server("8.8.8.8:80", "answer")
            .with_registry_text(r"HKEY_CURRENT_USER\Software\Given", "text", "a");
        let call = call.world(world);
        let run = env.call(&call, &options).unwrap();
        assert_eq!(run, env.call(&call, &options).unwrap(), "{what}, again");
        assert_eq!(run.ending, ending, "{} {function}", build.name);
        few_calls(function, &run);
        // Nothing of it is left for the next run.
        assert_eq!(
            format!("{:?}", env.call(&without, &options)),
            before,
            "{what}"
        );
        for name in only_there {
            let mut called = run.calls.iter().filter(|call| call.name == *name);
            let model = called.next().map(|call| call.answered.clone());
            assert_eq!(model, Some(CallModel::World), "{} {name}", build.name);
        }
        runs.push((build, run));
    }
    assert_eq!(runs.len(), 4);
    runs
}

/// `api_census` lets a test call ten APIs at most, and takes much longer to say so.
fn few_calls(function: &str, run: &Emulated) {
    let names = run.calls.iter().map(|call| call.name.to_uppercase());
    let names = BTreeSet::from_iter(names);
    assert!(names.len() <= 10, "{function} calls {names:?}");
}

/// The first numbers a function of `world.c` left.
fn numbers<const N: usize>(run: &Emulated) -> [u32; N] {
    let numbers = run.buffers[0].as_chunks::<4>().0;
    std::array::from_fn(|n| u32::from_le_bytes(numbers[n]))
}

/// The text a function of `world.c` left at `at`.
fn text_at(run: &Emulated, at: usize) -> &str {
    let bytes = run.buffers[0][at..].split(|byte| *byte == 0).next();
    std::str::from_utf8(bytes.unwrap()).unwrap()
}

/// A file as the run's result names it.
fn file<'a>(run: &'a Emulated, path: &str) -> &'a WorldFile {
    run.files.iter().find(|file| file.path == path).unwrap()
}

#[test]
fn a_world_has_an_environment() {
    let apis = [
        "GetEnvironmentVariableA",
        "GetEnvironmentVariableW",
        "GetEnvironmentStringsW",
    ];
    for (build, run) in with_a_world("s_environment", &apis, ProbeEnding::Returned) {
        let free = run
            .calls
            .iter()
            .find(|c| c.name == "FreeEnvironmentStringsW");
        assert_eq!(free.and_then(|call| call.returned), Some(1));
        if build.x64 {
            assert_eq!(run.buffers[0], native(&build.dll, "s_environment").1);
        }
    }
}

#[test]
fn a_world_says_how_the_program_was_started() {
    let apis = [
        "GetCommandLineA",
        "GetCommandLineW",
        "GetStartupInfoA",
        "GetStartupInfoW",
    ];
    for (_, run) in with_a_world("s_start", &apis, ProbeEnding::Returned) {
        let out = &run.buffers[0];
        for at in [0, 64] {
            assert!(out[at..].starts_with(b"\"C:\\pilot.dll\"\0"));
        }
        let numbers: Vec<u8> = out[128..144].to_vec();
        assert_eq!(numbers, [1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
    }
}

#[test]
fn a_world_has_standard_streams() {
    let apis = [
        "GetStdHandle",
        "GetFileType",
        "GetConsoleMode",
        "WriteFile",
        "FlushFileBuffers",
        "ReadFile",
        "SetStdHandle",
        "GetConsoleOutputCP",
    ];
    for (_, run) in with_a_world("s_streams", &apis, ProbeEnding::Returned) {
        // `whole_programs` compares the same answers with Windows.
        assert_eq!(
            numbers::<14>(&run),
            [0x30303, 0, 6, 1, 6, 1, 0, 0, 109, 1, 6, 1, 6, 1]
        );
        assert_eq!(run.output, b"output");
        assert_eq!(run.errors, b"errors");
    }
}

#[test]
fn a_world_keeps_what_a_program_writes_to_a_file() {
    let apis = [
        "CreateFileW",
        "WriteFile",
        "SetFilePointer",
        "SetEndOfFile",
        "GetFileSize",
        "SetFilePointerEx",
        "ReadFile",
        "GetFileSizeEx",
    ];
    for (_, run) in with_a_world("s_position", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [10, 6, 6, 1, 1, 5, 6, 1]);
        assert_eq!(text_at(&run, 64), "12345");
        let [new] = &run.files[..] else {
            panic!("{:?}", run.files);
        };
        assert_eq!(new.path, r"C:\new.txt");
        assert!(!new.existed && new.exists);
        assert_eq!(new.written.as_deref(), Some(&b"012345"[..]));
    }
}

#[test]
fn a_world_says_what_a_file_is() {
    let apis = [
        "CreateFileA",
        "GetFileInformationByHandle",
        "GetFileAttributesA",
        "SetFileAttributesA",
        "GetFileAttributesW",
        "SetFileAttributesW",
        "GetFileAttributesExA",
        "GetFileAttributesExW",
    ];
    for (_, run) in with_a_world("s_attributes", &apis, ProbeEnding::Returned) {
        let expected = [0x20_0105, 0x20, 1, 1, 1, 0x5_0002, 0x10];
        assert_eq!(numbers(&run), expected);
        // It was only read.
        let given = file(&run, r"C:\GIVEN.txt");
        assert!(given.existed && given.exists && given.written.is_none());
    }
}

#[test]
fn a_world_copies_moves_and_deletes_files() {
    let apis = [
        "CopyFileA",
        "CopyFileW",
        "MoveFileA",
        "MoveFileW",
        "MoveFileExA",
        "MoveFileExW",
        "DeleteFileA",
        "DeleteFileW",
    ];
    for (_, run) in with_a_world("s_names", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0, 1, 0, 1, 1, 0, 1]);
        let given = file(&run, r"C:\given.txt");
        assert!(given.existed && !given.exists);
        let last = file(&run, r"C:\c.txt");
        assert!(!last.existed && !last.exists && last.written.is_none());
    }
}

#[test]
fn a_world_has_folders() {
    let apis = [
        "CreateDirectoryA",
        "CreateDirectoryW",
        "RemoveDirectoryA",
        "SetCurrentDirectoryA",
        "GetCurrentDirectoryA",
        "RemoveDirectoryW",
        "SetCurrentDirectoryW",
        "GetCurrentDirectoryW",
    ];
    for (_, run) in with_a_world("s_folders", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 0, 1, 6, 1, 1, 3]);
        assert_eq!(text_at(&run, 64), r"C:\one");
    }
}

#[test]
fn a_world_can_be_searched() {
    let apis = [
        "FindFirstFileA",
        "FindNextFileA",
        "FindNextFileW",
        "FindClose",
        "FindFirstFileW",
        "FindFirstFileExA",
        "FindFirstFileExW",
    ];
    for (_, run) in with_a_world("s_search", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 5, 0, 1, 1]);
        // given.txt, Program Files, ProgramData; given.txt; Windows.
        assert_eq!(text_at(&run, 64), "gPPgW");
    }
}

#[test]
fn a_world_names_paths() {
    let apis = [
        "GetFullPathNameA",
        "GetFullPathNameW",
        "GetTempFileNameA",
        "GetTempFileNameW",
        "GetTempPathA",
        "GetTempPathW",
        "GetTempPath2A",
        "GetTempPath2W",
    ];
    for (_, run) in with_a_world("s_paths", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [8, 67, 7, 1, 0xAB, 1, 1, 1]);
        assert_eq!(text_at(&run, 64), r"C:\y.txt");
        assert_eq!(text_at(&run, 96), r"C:\preAB.tmp");
        assert!(file(&run, r"C:\p1.tmp").exists);
    }
}

#[test]
fn a_world_has_one_drive() {
    let apis = [
        "GetLogicalDrives",
        "GetDriveTypeA",
        "GetDriveTypeW",
        "GetVolumeInformationA",
        "GetVolumeInformationW",
        "GetDiskFreeSpaceExA",
        "GetDiskFreeSpaceExW",
    ];
    for (_, run) in with_a_world("s_drives", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [4, 0x301, 1, 1, 255, 1, 1, 1, 1]);
        assert_eq!(text_at(&run, 64), "NTFS");
    }
}

#[test]
fn a_world_has_system_folders_and_takes_variables() {
    let apis = [
        "GetSystemDirectoryA",
        "GetSystemDirectoryW",
        "GetWindowsDirectoryA",
        "GetWindowsDirectoryW",
        "SetEnvironmentVariableA",
        "SetEnvironmentVariableW",
        "ExpandEnvironmentStringsA",
        "ExpandEnvironmentStringsW",
    ];
    for (_, run) in with_a_world("s_system", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [19, 20, 10, 10, 1, 1, 3, 2]);
        assert_eq!(text_at(&run, 64), r"C:\Windows\System32");
        assert_eq!(text_at(&run, 96), r"C:\Windows");
        assert_eq!(text_at(&run, 112), "12");
    }
}

#[test]
fn a_worlds_local_time_is_utc() {
    let apis = [
        "GetLocalTime",
        "FileTimeToLocalFileTime",
        "LocalFileTimeToFileTime",
        "SystemTimeToTzSpecificLocalTime",
        "TzSpecificLocalTimeToSystemTime",
        "GetTimeZoneInformation",
    ];
    for (_, run) in with_a_world("s_local_time", &apis, ProbeEnding::Returned) {
        let names = u32::from_be_bytes([0, 0, b'C', b'o']);
        assert_eq!(numbers(&run), [0x7E4_0101, 1, 0, 1, 1, 1, 0, names]);
    }
}

#[test]
fn a_worlds_file_goes_with_its_last_handle() {
    let apis = ["CreateFileW", "GetFileAttributesW"];
    for (_, run) in with_a_world("s_last_handle", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 0, 1]);
    }
}

/// The zeros between a file's end and a far position are this machine's memory.
#[test]
fn a_file_cannot_grow_past_what_a_run_may_write() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        for function in ["s_far", "s_far_end"] {
            let process = build.process();
            let options = EmulateOptions::new();
            let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
            let call = build.call(process.image(), function);
            let run = env.call(&call.world(World::default()), &options).unwrap();
            assert!(
                matches!(run.ending, ProbeEnding::WorkLimit { .. }),
                "{} {function}: {:?}",
                build.name,
                run.ending
            );
        }
    }
}

#[test]
fn a_worlds_registry_has_values() {
    let apis = [
        "RegOpenKeyExW",
        "RegQueryValueExW",
        "RegQueryValueExA",
        "RegSetValueExW",
        "RegSetValueExA",
        "RegGetValueW",
        "RegGetValueA",
        "RegDeleteValueW",
        "RegDeleteValueA",
    ];
    for (_, run) in with_a_world("s_values", &apis, ProbeEnding::Returned) {
        let expected = [0, 1, 2, 0, 0, 0, 0x0403_0201, 0, 0, 2];
        assert_eq!(numbers(&run), expected);
        assert_eq!(run.buffers[0][64..68], *b"a\0\0\0");
        assert_eq!(text_at(&run, 72), "xyz");
        let key = r"HKEY_CURRENT_USER\software\GIVEN";
        let asked = |name: Option<&str>| {
            let mut all = run.registry.iter();
            let found = all.find(|e| e.key == key && e.name.as_deref() == name);
            let found = found.unwrap();
            (found.existed, found.exists, found.written.clone())
        };
        assert_eq!(asked(None), (true, true, None));
        let text = b"x\0y\0z\0\0\0".to_vec();
        assert_eq!(asked(Some("TEXT")), (true, true, Some((1, text))));
        assert_eq!(asked(Some("none")), (false, false, None));
        assert_eq!(asked(Some("new")), (false, false, None));
    }
}

#[test]
fn a_worlds_registry_has_keys() {
    let apis = [
        "RegOpenKeyExW",
        "RegCreateKeyExW",
        "RegCreateKeyExA",
        "RegOpenKeyExA",
        "RegFlushKey",
        "RegCloseKey",
        "RegDeleteKeyW",
        "RegDeleteKeyA",
        "RegDeleteTreeW",
        "RegDeleteTreeA",
    ];
    for (_, run) in with_a_world("s_keys", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 1, 0, 2, 0, 0, 0, 5, 0, 0, 2]);
    }
}

#[test]
fn a_worlds_registry_has_the_old_functions() {
    let apis = [
        "RegCreateKeyW",
        "RegCreateKeyA",
        "RegOpenKeyW",
        "RegOpenKeyA",
        "RegEnumKeyW",
        "RegEnumKeyA",
        "RegDeleteKeyExW",
        "RegDeleteKeyExA",
    ];
    for (_, run) in with_a_world("s_old_keys", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 0, 2, 0, 0, 0, 2]);
        assert_eq!(run.buffers[0][64..72], *b"O\0n\0e\0\0\0");
        assert_eq!(text_at(&run, 80), "One");
    }
}

#[test]
fn a_worlds_registry_can_be_listed() {
    let apis = [
        "RegOpenKeyExW",
        "RegEnumKeyExW",
        "RegEnumKeyExA",
        "RegQueryInfoKeyW",
        "RegQueryInfoKeyA",
        "RegEnumValueW",
        "RegEnumValueA",
    ];
    for (_, run) in with_a_world("s_listing", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 259]);
        assert_eq!(run.buffers[0][64..70], *b"C\0l\0a\0");
        assert_eq!(text_at(&run, 80), "Microsoft");
        assert_eq!(run.buffers[0][96..106], *b"t\0e\0x\0t\0\0\0");
    }
}

#[test]
fn a_value_with_no_place_in_a_registry_is_refused() {
    let build = builds().iter().find(|b| b.name.starts_with("world"));
    let build = build.unwrap();
    let process = build.process();
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    for key in ["", "Software", r"HKEY_CURRENT_USER\", r"HKCU\Software"] {
        let world = World::default().with_registry_text(key, "name", "text");
        let call = build.call(process.image(), "s_values").world(world);
        let refused = env.call(&call, &options).unwrap_err();
        assert!(
            format!("{refused:?}").contains("no place"),
            "{key}: {refused:?}"
        );
    }
}

/// `whole_programs` has every day's end and every refusal.
#[test]
fn dates_are_the_hosts() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let run = build.run("s_dates");
        assert_eq!(run.ending, ProbeEnding::Returned, "{}", build.name);
        let called: BTreeSet<&str> = run.calls.iter().map(|call| call.name.as_str()).collect();
        let all = [
            "CompareFileTime",
            "FileTimeToSystemTime",
            "GetSystemTime",
            "SystemTimeToFileTime",
        ];
        assert!(called.into_iter().eq(all), "{}", build.name);
        if build.x64 {
            assert_eq!(run.buffers[0], native(&build.dll, "s_dates").1);
        }
    }
}

#[test]
fn a_file_with_no_place_in_a_world_is_refused() {
    let build = builds().iter().find(|b| b.name.starts_with("world"));
    let build = build.unwrap();
    let process = build.process();
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    for path in [
        "a.txt",
        r"D:\a.txt",
        r"C:\a\..\b",
        r"C:\a*b",
        r"C:\Windows",
        r"C:\",
        r"C:\a.txt\b",
        "",
    ] {
        let world = World::default()
            .with_file(r"C:\a.txt", "")
            .with_file(path, "x");
        let call = build.call(process.image(), "s_position").world(world);
        let refused = env.call(&call, &options).unwrap_err();
        assert!(
            format!("{refused:?}").contains("no place"),
            "{path}: {refused:?}"
        );
    }
}

#[test]
fn a_world_has_a_version() {
    let apis = [
        "GetVersion",
        "GetVersionExA",
        "GetVersionExW",
        "VerSetConditionMask",
        "VerifyVersionInfoW",
    ];
    for (_, run) in with_a_world("s_versions", &apis, ProbeEnding::Returned) {
        let expected = [9200 << 16 | 0x206, 1, 2, 1, 9200, 3, 1, 0, 1150];
        assert_eq!(numbers(&run), expected);
    }
}

#[test]
fn a_world_takes_a_handler_of_interrupts() {
    let apis = ["SetConsoleCtrlHandler"];
    for (_, run) in with_a_world("s_interrupts", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 0, 87]);
    }
}

#[test]
fn a_world_says_what_a_named_file_is() {
    let apis = ["GetFileInformationByName"];
    for (_, run) in with_a_world("s_by_name", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 5, 0x20, 0, 2]);
    }
}

#[test]
fn a_worlds_files_have_facts_by_handle() {
    let apis = [
        "CreateFileW",
        "SetFileInformationByHandle",
        "GetFileInformationByHandleEx",
        "SetFileTime",
        "GetFileTime",
        "GetFinalPathNameByHandleW",
        "GetFinalPathNameByHandleA",
        "WriteFile",
    ];
    for (_, run) in with_a_world("s_handles", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 3, 1, 1, 6, 16, 10, 1]);
        assert_eq!(run.buffers[0][64..72], *b"\\\0\\\0?\0\\\0");
        assert_eq!(text_at(&run, 104), r"\given.txt");
    }
}

#[test]
fn a_world_answers_system_calls_about_files() {
    let apis = ["CreateFileW", "NtOpenFile", "NtReadFile", "NtWriteFile"];
    for (_, run) in with_a_world("s_system_calls", &apis, ProbeEnding::Returned) {
        let expected = [
            0,
            0,
            5,
            0xC000_0011,
            0,
            4,
            0xC000_0034,
            0,
            0xC000_0103,
            0xC000_00BA,
        ];
        assert_eq!(numbers(&run), expected);
        assert_eq!(text_at(&run, 64), "given");
    }
}

#[test]
fn a_world_has_no_console() {
    let apis = [
        "GetStdHandle",
        "SetConsoleMode",
        "WriteConsoleA",
        "WriteConsoleW",
        "ReadConsoleA",
        "ReadConsoleW",
    ];
    for (_, run) in with_a_world("s_console", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 0, 0, 0, 6]);
    }
}

#[test]
fn a_worlds_random_numbers_are_the_same_in_every_run() {
    let apis = ["BCryptGenRandom", "SystemFunction036", "ProcessPrng"];
    let runs = with_a_world("s_random", &apis, ProbeEnding::Returned);
    for (_, run) in &runs {
        assert_eq!(numbers(run), [0, 1, 1]);
        assert_eq!(run.buffers[0], runs[0].1.buffers[0]);
        let numbers: BTreeSet<&[u8]> = run.buffers[0][64..88].chunks(8).collect();
        assert_eq!(numbers.len(), 3);
        // Not past the end.
        assert_eq!(run.buffers[0][93..96], [0; 3]);
    }
}

#[test]
fn a_world_has_a_machine() {
    let apis = [
        "GlobalMemoryStatusEx",
        "SetErrorMode",
        "GetErrorMode",
        "IsWow64Process",
        "GetNativeSystemInfo",
        "GetLargePageMinimum",
    ];
    for (_, run) in with_a_world("s_machine", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 8, 0, 5, 1, 1, 9, 2 << 20]);
    }
}

#[test]
fn a_world_lets_a_thread_describe_itself() {
    let apis = [
        "SetThreadStackGuarantee",
        "SwitchToThread",
        "SetThreadDescription",
    ];
    for (_, run) in with_a_world("s_own_thread", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0, 0, 0]);
    }
}

#[test]
fn a_world_has_names_and_presses_buttons() {
    let apis = [
        "GetComputerNameA",
        "GetComputerNameW",
        "GetUserNameA",
        "GetUserNameW",
        "MessageBoxA",
        "MessageBoxW",
    ];
    for (_, run) in with_a_world("s_people", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 7, 0, 8, 1, 5, 0, 5, 6, 1]);
        assert_eq!(text_at(&run, 64), "DESKTOP");
        assert_eq!(text_at(&run, 80), "User");
    }
}

#[test]
fn a_world_has_the_texts_of_errors() {
    let apis = ["FormatMessageA", "FormatMessageW"];
    for (_, run) in with_a_world("s_messages", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [19, 0, 122, 44, u32::from(b's'), 1]);
        assert_eq!(text_at(&run, 64), "Access is denied.\r\n");
    }
}

/// `whole_programs` has more than one at a time.
#[test]
fn a_wait_moves_the_clock_to_a_timer() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let run = build.run("s_timers");
        assert_eq!(run.ending, ProbeEnding::Returned, "{}", build.name);
        assert_eq!(numbers(&run), [1, 0, 258, 1, 258]);
        let called: BTreeSet<&str> = run.calls.iter().map(|call| call.name.as_str()).collect();
        let all = [
            "CancelWaitableTimer",
            "CreateWaitableTimerExW",
            "CreateWaitableTimerW",
            "SetWaitableTimer",
            "WaitForSingleObject",
        ];
        assert!(called.into_iter().eq(all), "{}", build.name);
    }
}

#[test]
fn a_world_has_files_in_memory() {
    let apis = [
        "CreateFileW",
        "CreateFileMappingW",
        "CreateFileMappingA",
        "MapViewOfFile",
        "MapViewOfFileEx",
        "FlushViewOfFile",
        "UnmapViewOfFile",
        "OpenFileMappingW",
        "OpenFileMappingA",
    ];
    for (_, run) in with_a_world("s_mappings", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, u32::from(b'x'), 1]);
        let given = file(&run, r"C:\given.txt");
        assert_eq!(given.written.as_deref(), Some(&b"Given"[..]));
    }
}

#[test]
fn two_views_of_bytes_that_change_end_the_run() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = build.call(process.image(), "s_two_views");
        let run = env.call(&call.world(World::default()), &options).unwrap();
        let ending = format!("{:?}", run.ending);
        assert!(ending.contains("two views"), "{}: {ending}", build.name);
    }
}

/// What `function` does without a world, when it calls `all` and nothing else.
fn plain(function: &str, all: &[&str]) -> Vec<Emulated> {
    let worlds = builds().iter().filter(|b| b.name.starts_with("world"));
    let run = |build: &Build| {
        let run = build.run(function);
        assert_eq!(run.ending, ProbeEnding::Returned, "{}", build.name);
        few_calls(function, &run);
        let called: BTreeSet<&str> = run.calls.iter().map(|call| call.name.as_str()).collect();
        assert_eq!(called, all.iter().copied().collect(), "{}", build.name);
        run
    };
    worlds.map(run).collect()
}

/// What a failed `ntdll` call leaves where the handle goes: the guest's own value at x64, 0
/// at x86, where the 32-bit layer writes its own back. The first number is the width.
fn left(run: &Emulated) -> u32 {
    if numbers::<1>(run)[0] == 8 { 0x77 } else { 0 }
}

/// The answers were taken from Windows 11 26300, x64 and x86, here and in the three after.
#[test]
fn ntdll_has_events_of_its_own() {
    let apis = [
        "NtCreateEvent",
        "NtSetEvent",
        "NtQueryEvent",
        "NtResetEvent",
        "NtClearEvent",
        "NtOpenEvent",
        "OpenEventW",
    ];
    for run in plain("s_nt_events", &apis) {
        let [width, left] = [numbers::<1>(&run)[0], left(&run)];
        let wanted = [
            width,
            0,
            0,
            1,
            0,
            0x16,
            0xC000_0004,
            0xC000_0003,
            1,
            0,
            0xC000_000D,
            0,
            0xC000_0035,
            left,
            0x4000_0000,
            1,
            0xC000_0034,
            left,
            0,
            0,
            1,
            1,
            0xC000_003B,
            0xC000_000D,
            0xC000_0008,
        ];
        assert_eq!(numbers(&run), wanted);
    }
}

#[test]
fn ntdll_has_mutants_of_its_own() {
    let apis = [
        "NtCreateMutant",
        "NtQueryMutant",
        "NtWaitForSingleObject",
        "NtReleaseMutant",
        "NtOpenMutant",
        "NtCreateEvent",
        "NtOpenEvent",
        "NtSetEvent",
    ];
    for run in plain("s_nt_mutants", &apis) {
        let [width, left] = [numbers::<1>(&run)[0], left(&run)];
        let (minus, mismatch) = (u32::MAX, 0xC000_0024);
        let wanted = [
            width,
            0,
            0,
            0x10,
            0,
            minus,
            minus,
            0,
            0xC000_00A9,
            1,
            0,
            mismatch,
            left,
            mismatch,
            0xC000_0046,
            0,
            mismatch,
            mismatch,
        ];
        assert_eq!(numbers(&run), wanted);
    }
}

#[test]
fn ntdll_has_semaphores_and_waits_for_many() {
    let apis = [
        "NtCreateSemaphore",
        "NtReleaseSemaphore",
        "NtOpenSemaphore",
        "NtQuerySemaphore",
        "NtCreateEvent",
        "NtWaitForMultipleObjects",
        "NtSetEvent",
    ];
    for run in plain("s_nt_semaphores", &apis) {
        let invalid = 0xC000_000D;
        let wanted = [
            0,
            1,
            0xC000_00AA,
            invalid,
            0,
            0x22,
            invalid,
            invalid,
            1,
            0x102,
            0,
            0x102,
            0xC000_00EF,
            0xC000_00EF,
            0xC000_00F1,
            1,
        ];
        assert_eq!(numbers(&run), wanted);
    }
}

#[test]
fn ntdll_copies_handles() {
    let apis = [
        "NtCreateEvent",
        "NtDuplicateObject",
        "NtSetEvent",
        "GetCurrentProcess",
    ];
    for run in plain("s_nt_duplicates", &apis) {
        assert_eq!(
            numbers(&run),
            [0, 1, 0, 1, 0, 1, 0, 0xC000_0008, 0xC000_0008]
        );
    }
}

#[test]
fn ntdll_opens_asks_about_and_ends_threads() {
    let apis = [
        "CreateThread",
        "NtOpenThread",
        "NtQueryInformationThread",
        "NtSetInformationThread",
        "NtTerminateThread",
    ];
    for (_, run) in with_a_world("w_nt_threads", &apis, ProbeEnding::Returned) {
        let [width, left] = [numbers::<1>(&run)[0], left(&run)];
        let (basic, told) = if width == 8 { (48, 0) } else { (28, 28) };
        let (cid, mismatch) = (0xC000_000B, 0xC000_0004);
        let wanted = [
            width,
            0,
            0x10 + width * 0x100,
            0,
            cid,
            left,
            cid,
            0xC000_0005,
            0xC000_0030,
            mismatch,
            told,
            basic * 0x100,
            0x3103,
            0,
            0,
            0x10,
            mismatch,
            0xC000_0003,
            0,
            0x70,
            0,
            0x10,
            0x50,
            0xC000_0024,
            0xC000_0008,
            0xC000_0008,
        ];
        assert_eq!(numbers(&run), wanted);
    }
}

#[test]
fn ntdll_does_things_once() {
    let apis = [
        "RtlRunOnceInitialize",
        "RtlRunOnceExecuteOnce",
        "RtlRunOnceBeginInitialize",
        "RtlRunOnceComplete",
    ];
    let (failed, second, third) = (0xC000_0001, 0xC000_00F0, 0xC000_00F1);
    for run in plain("s_run_once", &apis) {
        let wanted = [
            0, failed, 0x1_2300, 0, 0x1232, 0, 0x1230, 0x103, 1, 0, 0x42, 0, 0x40, failed, 0x103,
            0x103, second, third, second, second, 0, 0x42, failed, third, 0, 0, second,
        ];
        assert_eq!(numbers(&run), wanted);
    }
}

#[test]
fn a_program_can_have_heaps_of_its_own() {
    let apis = [
        "GetSystemTimePreciseAsFileTime",
        "HeapAlloc",
        "HeapCreate",
        "HeapDestroy",
        "HeapQueryInformation",
        "HeapSetInformation",
        "HeapValidate",
    ];
    for run in plain("s_heaps", &apis) {
        assert_eq!(numbers(&run), [1, 0, 1, 1, 2, 1, 1]);
    }
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let ending = format!("{:?}", build.run("s_another_heap").ending);
        assert!(ending.contains("NotALiveBlock"), "{}: {ending}", build.name);
    }
}

#[test]
fn some_answers_need_no_world() {
    let apis = [
        "CompareStringOrdinal",
        "FlushInstructionCache",
        "GetExitCodeProcess",
        "GetExitCodeThread",
        "GetProcessId",
        "GetThreadId",
        "MulDiv",
        "SetHandleCount",
    ];
    for run in plain("s_plain", &apis) {
        let expected = [-11i32 as u32, 1, 1, 259, 1, 259, 1, 1, 20];
        assert_eq!(numbers(&run), expected);
    }
}

#[test]
fn plain_letters_have_an_order() {
    let apis = [
        "CompareStringA",
        "CompareStringEx",
        "CompareStringW",
        "lstrcmpA",
        "lstrcmpW",
        "lstrcmpiA",
        "lstrcmpiW",
    ];
    for run in plain("s_order", &apis) {
        let less = -1i32 as u32;
        assert_eq!(numbers(&run), [3, 2, 3, less, less, 0, 1]);
    }
    for run in plain(
        "s_languages",
        &["EnumSystemLocalesEx", "EnumSystemLocalesW", "lstrcpynW"],
    ) {
        assert_eq!(numbers(&run), [1, 1]);
    }
}

#[test]
fn a_world_knows_its_language() {
    let apis = [
        "GetLocaleInfoA",
        "GetLocaleInfoW",
        "GetLocaleInfoEx",
        "GetUserDefaultLocaleName",
        "GetSystemDefaultLocaleName",
        "LCIDToLocaleName",
        "LocaleNameToLCID",
        "IsValidLocale",
        "IsValidLocaleName",
    ];
    for (_, run) in with_a_world("s_language_facts", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [14, 3, 2, 6, 0, 6, 0x409, 1, 0]);
        assert_eq!(text_at(&run, 64), "United States");
    }
}

#[test]
fn a_world_writes_dates() {
    let apis = [
        "GetDateFormatA",
        "GetDateFormatW",
        "GetDateFormatEx",
        "GetTimeFormatA",
        "GetTimeFormatW",
        "GetTimeFormatEx",
    ];
    for (_, run) in with_a_world("s_calendar", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [24, 8, 9, 8, 3, 0]);
        assert_eq!(text_at(&run, 64), "Thursday, March 7, 2024");
        assert_eq!(text_at(&run, 128), "3:05 PM");
    }
}

#[test]
fn identifiers_of_users_are_memory() {
    let apis = [
        "AllocateAndInitializeSid",
        "CopySid",
        "EqualSid",
        "FreeSid",
        "GetLengthSid",
        "GetSidLengthRequired",
        "GetSidSubAuthority",
        "GetSidSubAuthorityCount",
        "InitializeSid",
        "IsValidSid",
    ];
    for run in plain("s_sids", &apis) {
        assert_eq!(numbers(&run), [1, 16, 1, 1, 1, 1, 2, 24, 1]);
    }
}

#[test]
fn identifiers_of_users_have_texts() {
    let apis = [
        "ConvertSidToStringSidA",
        "ConvertSidToStringSidW",
        "ConvertStringSidToSidA",
        "ConvertStringSidToSidW",
        "CreateWellKnownSid",
        "GetSidIdentifierAuthority",
        "IsWellKnownSid",
        "lstrcpynA",
    ];
    for run in plain("s_sid_texts", &apis) {
        assert_eq!(numbers(&run), [1, 1, 5, u32::from(b'8'), 0, 1, 1]);
        assert_eq!(text_at(&run, 64), "S-1-5-18");
    }
}

#[test]
fn lists_say_who_may_do_what() {
    let apis = [
        "AddAccessAllowedAce",
        "AddAccessAllowedAceEx",
        "CreateWellKnownSid",
        "GetAce",
        "GetAclInformation",
        "InitializeAcl",
        "IsValidAcl",
    ];
    for run in plain("s_lists", &apis) {
        assert_eq!(numbers(&run), [1, 1, 0, 1, 12, 5]);
    }
}

#[test]
fn a_descriptor_has_an_owner_and_a_list() {
    let apis = [
        "CreateWellKnownSid",
        "GetSecurityDescriptorDacl",
        "GetSecurityDescriptorGroup",
        "GetSecurityDescriptorOwner",
        "InitializeSecurityDescriptor",
        "IsValidSecurityDescriptor",
        "SetSecurityDescriptorDacl",
        "SetSecurityDescriptorGroup",
        "SetSecurityDescriptorOwner",
    ];
    for run in plain("s_descriptor", &apis) {
        assert_eq!(numbers(&run), [1; 8]);
    }
}

#[test]
fn a_worlds_user_is_an_administrator() {
    let apis = ["OpenProcessToken", "GetTokenInformation", "OpenThreadToken"];
    for (_, run) in with_a_world("s_token", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 0]);
    }
}

#[test]
fn a_worlds_user_has_privileges() {
    let apis = [
        "OpenProcessToken",
        "LookupPrivilegeValueA",
        "LookupPrivilegeValueW",
        "AdjustTokenPrivileges",
        "LookupPrivilegeNameA",
        "LookupPrivilegeNameW",
    ];
    for (_, run) in with_a_world("s_privileges", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [20, 1, 1, 0, 1, 0]);
    }
}

#[test]
fn a_worlds_user_is_in_the_group_of_administrators() {
    let apis = ["CheckTokenMembership", "IsUserAnAdmin"];
    for (_, run) in with_a_world("s_member", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1]);
    }
}

#[test]
fn addresses_are_text_and_numbers() {
    let apis = [
        "htons",
        "ntohs",
        "htonl",
        "ntohl",
        "inet_addr",
        "inet_ntoa",
        "inet_pton",
        "inet_ntop",
        "InetPtonW",
        "InetNtopW",
    ];
    for run in plain("s_addresses", &apis) {
        let wanted = [
            0x3412,
            80,
            0x7856_3412,
            0x0100_0000,
            0x0300_0201,
            1,
            1,
            0,
            0x31,
        ];
        assert_eq!(numbers(&run), wanted);
        assert_eq!([text_at(&run, 64), text_at(&run, 80)], ["1.2.", "::1"]);
    }
}

/// Who a run spoke to, what it sent, and whether somebody answered.
fn contacts(run: &Emulated) -> Vec<(&str, Option<u16>, &[u8], bool)> {
    let all = run.connections.iter();
    all.map(|c| (c.host.as_str(), c.port, &c.sent[..], c.answered))
        .collect()
}

#[test]
fn a_world_connects_a_program_with_itself() {
    let apis = [
        "WSAStartup",
        "socket",
        "bind",
        "listen",
        "getsockname",
        "connect",
        "accept",
        "send",
        "recv",
        "closesocket",
    ];
    for (_, run) in with_a_world("s_itself", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 0, 0, 0, 6, 6, 0, 0]);
        assert_eq!(text_at(&run, 64), "hello");
        assert_eq!(contacts(&run), []);
    }
}

#[test]
fn a_world_has_the_servers_it_was_given() {
    let apis = [
        "WSAStartup",
        "gethostbyname",
        "socket",
        "connect",
        "send",
        "shutdown",
        "getpeername",
        "select",
        "recv",
    ];
    for (_, run) in with_a_world("s_server", &apis, ProbeEnding::Returned) {
        let failed = u32::MAX;
        assert_eq!(numbers(&run), [0, 0, 0, 5, 0, 1, 1, 1, 4, 0, failed]);
        assert!(run.calls.iter().any(|call| call.name == "__WSAFDIsSet"));
        assert_eq!(text_at(&run, 64), "page");
        let wanted = [
            ("elsewhere.com", None, &b""[..], false),
            ("example.com", None, b"", true),
            ("example.com", Some(80), b"GET /", true),
            ("example.com", Some(256), b"", false),
        ];
        assert_eq!(contacts(&run), wanted);
    }
}

#[test]
fn a_world_answers_datagrams() {
    let apis = [
        "WSAStartup",
        "socket",
        "ioctlsocket",
        "setsockopt",
        "getsockopt",
        "sendto",
        "recvfrom",
        "WSACleanup",
    ];
    for (_, run) in with_a_world("s_datagrams", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 0, 0, 2, 8, 6, 1, 10035, 0]);
        assert_eq!(text_at(&run, 64), "answer");
        let called = |name: &str| run.calls.iter().any(|call| call.name == name);
        assert!(called("WSASetLastError") && called("WSAGetLastError"));
        let wanted = [("8.8.8.8", Some(80), &b"question"[..], true)];
        assert_eq!(contacts(&run), wanted);
    }
}

#[test]
fn a_world_sends_and_receives_in_parts() {
    let apis = [
        "WSAStartup",
        "gethostname",
        "WSASocketA",
        "WSASocketW",
        "WSAConnect",
        "WSASend",
        "WSARecv",
    ];
    for (_, run) in with_a_world("s_parts", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 0, 0, 5, 0, 5]);
        let texts = [64, 80, 96].map(|at| text_at(&run, at));
        assert_eq!(texts, ["DESKTOP", "ans", "we"]);
        assert_eq!(run.connections[0].sent, b"GET /");
    }
}

#[test]
fn a_world_knows_the_addresses_of_names() {
    let apis = [
        "WSAStartup",
        "getaddrinfo",
        "GetAddrInfoW",
        "getnameinfo",
        "GetNameInfoW",
        "getservbyname",
    ];
    for (_, run) in with_a_world("s_hosts", &apis, ProbeEnding::Returned) {
        let wanted = [
            0,
            0,
            0x5000,
            11001,
            0x0808_0808,
            0,
            0,
            u32::from(b'h'),
            0xBB01,
        ];
        assert_eq!(numbers(&run), wanted);
        assert_eq!(text_at(&run, 64), "127.0.0.1");
        let called = |name: &str| run.calls.iter().any(|call| call.name == name);
        assert!(called("freeaddrinfo") && called("FreeAddrInfoW"));
    }
}

#[test]
fn a_world_answers_web_requests() {
    let apis = [
        "WinHttpOpen",
        "WinHttpConnect",
        "WinHttpOpenRequest",
        "WinHttpAddRequestHeaders",
        "WinHttpSendRequest",
        "WinHttpWriteData",
        "WinHttpReceiveResponse",
        "WinHttpReadData",
        "WinHttpCloseHandle",
    ];
    for (_, run) in with_a_world("s_web", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 1, 1, 8, 1]);
        assert_eq!(text_at(&run, 64), "the page");
        let sent = "POST /page HTTP/1.1\r\nConnection: Keep-Alive\r\nUser-Agent: Agent\r\nX: 1\r\nContent-Length: 3\r\nHost: example.com\r\n\r\nabc";
        let wanted = [("example.com", Some(80), sent.as_bytes(), true)];
        assert_eq!(contacts(&run), wanted);
    }
}

#[test]
fn a_world_says_what_a_web_server_answered() {
    let apis = [
        "WinHttpOpen",
        "WinHttpSetTimeouts",
        "WinHttpSetOption",
        "WinHttpQueryHeaders",
        "WinHttpQueryDataAvailable",
    ];
    for (_, run) in with_a_world("s_web_facts", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 1, 201, 1, 6]);
    }
}

#[test]
fn a_world_answers_older_web_requests() {
    let apis = [
        "InternetOpenA",
        "InternetConnectA",
        "HttpOpenRequestA",
        "InternetSetOptionA",
        "HttpAddRequestHeadersA",
        "HttpSendRequestA",
        "HttpQueryInfoA",
        "InternetQueryDataAvailable",
        "InternetReadFile",
        "InternetCloseHandle",
    ];
    for (_, run) in with_a_world("s_old_web", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 1, 8, 1, 8, 1]);
        assert_eq!([text_at(&run, 64), text_at(&run, 80)], ["OK", "the page"]);
        let sent = &run.connections[0].sent;
        let wanted = b"GET /page HTTP/1.1\r\nX: 1\r\nUser-Agent: Old\r\nHost: example.com\r\n\r\n";
        assert_eq!(sent, wanted);
    }
}

#[test]
fn older_web_requests_have_wide_texts() {
    let apis = [
        "InternetOpenW",
        "InternetConnectW",
        "HttpOpenRequestW",
        "InternetSetOptionW",
        "HttpAddRequestHeadersW",
        "HttpSendRequestW",
        "HttpQueryInfoW",
        "InternetGetConnectedState",
    ];
    for (_, run) in with_a_world("s_old_web_wide", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 4, 1, 0x42]);
        assert_eq!(run.buffers[0][64..70], *b"O\0K\0\0\0");
    }
}

#[test]
fn a_world_downloads_files() {
    let apis = [
        "InternetOpenA",
        "InternetOpenUrlA",
        "InternetOpenUrlW",
        "URLDownloadToFileA",
        "URLDownloadToFileW",
    ];
    for (_, run) in with_a_world("s_downloads", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0, 0, 0x800C_0005]);
        assert_eq!(
            file(&run, r"C:\a.txt").written.as_deref(),
            Some(&b"the page"[..])
        );
    }
}

/// The bytes after the numbers, in hexadecimal.
fn hex_at(run: &Emulated, at: usize, size: usize) -> String {
    let bytes = run.buffers[0][at..at + size].iter();
    bytes.map(|byte| format!("{byte:02x}")).collect()
}

/// The example of FIPS 197, which a key of 0, 1, 2… encrypts.
const FIPS_TEXT: &str = "00112233445566778899aabbccddeeff";

#[test]
fn a_program_can_hash() {
    let apis = [
        "CryptAcquireContextA",
        "CryptCreateHash",
        "CryptDestroyHash",
        "CryptGetHashParam",
        "CryptHashData",
        "CryptReleaseContext",
    ];
    for run in plain("s_old_hash", &apis) {
        assert_eq!(numbers(&run), [1; 6]);
        // RFC 1321.
        assert_eq!(hex_at(&run, 64, 16), "900150983cd24fb0d6963f7d28e17f72");
    }
}

#[test]
fn a_program_can_hash_with_a_key() {
    let apis = [
        "CryptAcquireContextW",
        "CryptCreateHash",
        "CryptDestroyKey",
        "CryptGetHashParam",
        "CryptHashData",
        "CryptImportKey",
        "CryptSetHashParam",
    ];
    for run in plain("s_old_keyed_hash", &apis) {
        assert_eq!(numbers(&run), [1; 6]);
        // RFC 2202.
        assert_eq!(hex_at(&run, 64, 16), "750c783e6ab0b503eaa86e310a5db738");
    }
}

#[test]
fn a_program_can_encrypt() {
    let apis = [
        "CryptAcquireContextA",
        "CryptDecrypt",
        "CryptEncrypt",
        "CryptGetKeyParam",
        "CryptImportKey",
        "CryptSetKeyParam",
    ];
    for run in plain("s_old_cipher", &apis) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 1, 128]);
        assert_eq!(hex_at(&run, 64, 16), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(hex_at(&run, 80, 16), FIPS_TEXT);
    }
}

#[test]
fn a_program_can_make_a_key_of_a_hash() {
    let apis = [
        "CryptAcquireContextA",
        "CryptCreateHash",
        "CryptDeriveKey",
        "CryptExportKey",
        "CryptHashData",
    ];
    for run in plain("s_derived_key", &apis) {
        assert_eq!(numbers(&run), [1; 5]);
        assert_eq!(hex_at(&run, 64, 16), "900150983cd24fb0d6963f7d28e17f72");
    }
}

#[test]
fn a_provider_has_random_numbers() {
    for (_, run) in with_a_world("s_own_random", &["CryptGenRandom"], ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1]);
        assert_ne!(run.buffers[0][64..80], [0; 16]);
    }
}

#[test]
fn a_program_can_hash_the_newer_way() {
    let apis = [
        "BCryptCloseAlgorithmProvider",
        "BCryptCreateHash",
        "BCryptDestroyHash",
        "BCryptFinishHash",
        "BCryptGetProperty",
        "BCryptHashData",
        "BCryptOpenAlgorithmProvider",
    ];
    for run in plain("s_new_hash", &apis) {
        assert_eq!(numbers(&run), [0, 0, 32]);
        // FIPS 180.
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(hex_at(&run, 64, 32), expected);
    }
}

#[test]
fn a_program_can_encrypt_the_newer_way() {
    let apis = [
        "BCryptDecrypt",
        "BCryptDestroyKey",
        "BCryptEncrypt",
        "BCryptGenerateSymmetricKey",
        "BCryptOpenAlgorithmProvider",
        "BCryptSetProperty",
    ];
    for run in plain("s_new_cipher", &apis) {
        assert_eq!(run.buffers[0][..24], [0; 24]);
        assert_eq!(hex_at(&run, 64, 16), "8ea2b7ca516745bfeafc49904b496089");
        assert_eq!(hex_at(&run, 80, 16), FIPS_TEXT);
    }
}

#[test]
fn a_world_looks_files_up() {
    let apis = [
        "SearchPathA",
        "SearchPathW",
        "GetLongPathNameA",
        "GetLongPathNameW",
        "GetShortPathNameA",
        "GetShortPathNameW",
        "GetVolumePathNameA",
        "GetVolumePathNameW",
    ];
    for (_, run) in with_a_world("s_lookups", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [19, 0, 10, 0, 10, 11, 1, 1]);
        let texts = [text_at(&run, 64), text_at(&run, 96)];
        assert_eq!(texts, [r"C:\Windows", r"C:\"]);
    }
}

#[test]
fn a_world_has_jobs() {
    let apis = [
        "CreateJobObjectA",
        "CreateJobObjectW",
        "SetInformationJobObject",
        "QueryInformationJobObject",
        "TerminateJobObject",
        "AssignProcessToJobObject",
        "IsProcessInJob",
        "OpenJobObjectA",
        "OpenJobObjectW",
    ];
    for (_, run) in with_a_world("s_jobs", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 0x400, 1, 1, 1, 1, 1, 0]);
    }
}

#[test]
fn a_world_has_no_console_to_color() {
    let apis = [
        "GetStdHandle",
        "GetConsoleScreenBufferInfo",
        "SetConsoleTextAttribute",
    ];
    for (_, run) in with_a_world("s_no_console", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 6]);
    }
}

#[test]
fn memory_that_moves_has_to_be_locked() {
    let apis = [
        "GlobalAlloc",
        "GlobalFlags",
        "GlobalFree",
        "GlobalHandle",
        "GlobalLock",
        "GlobalUnlock",
    ];
    for run in plain("s_movable", &apis) {
        assert_eq!(numbers(&run), [1, 1, 1, 0, 1]);
    }
}

#[test]
fn local_memory_that_moves_has_to_be_locked() {
    let apis = [
        "LocalAlloc",
        "LocalFlags",
        "LocalFree",
        "LocalHandle",
        "LocalLock",
        "LocalUnlock",
    ];
    for run in plain("s_local_movable", &apis) {
        assert_eq!(numbers(&run), [1, 1, 1, 0, 1]);
    }
}

#[test]
fn a_world_keeps_settings() {
    let apis = [
        "WritePrivateProfileStringA",
        "WritePrivateProfileStringW",
        "GetPrivateProfileIntA",
        "GetPrivateProfileIntW",
        "GetPrivateProfileStringA",
        "GetPrivateProfileStringW",
    ];
    for (_, run) in with_a_world("s_settings", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 12, 5, 1, 2]);
        assert_eq!(text_at(&run, 64), "x");
        let kept = b"[One]\r\nkey=12\r\nother=x\r\n";
        assert_eq!(
            file(&run, r"C:\own.ini").written.as_deref(),
            Some(&kept[..])
        );
    }
}

#[test]
fn a_world_lists_settings() {
    let apis = [
        "WritePrivateProfileStringA",
        "GetPrivateProfileSectionA",
        "GetPrivateProfileSectionW",
        "GetPrivateProfileSectionNamesA",
        "GetPrivateProfileSectionNamesW",
    ];
    for (_, run) in with_a_world("s_sections", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 7, 6, 4, 4]);
        assert_eq!([text_at(&run, 64), text_at(&run, 96)], ["key=12", "One"]);
    }
}

#[test]
fn a_world_has_pipes() {
    let apis = ["CreatePipe", "WriteFile", "PeekNamedPipe", "ReadFile"];
    for (_, run) in with_a_world("s_pipes", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 14, 1, 14, 1, 0, 0]);
        assert_eq!(text_at(&run, 64), "through a pipe");
    }
}

#[test]
fn a_world_has_pipes_with_names() {
    let apis = [
        "CreateNamedPipeA",
        "CreateNamedPipeW",
        "WaitNamedPipeA",
        "WaitNamedPipeW",
        "CreateFileA",
        "SetNamedPipeHandleState",
        "ConnectNamedPipe",
        "DisconnectNamedPipe",
    ];
    for (_, run) in with_a_world("s_named_pipes", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 0, 1, 0, 535, 1]);
    }
}

#[test]
fn a_world_has_one_processor() {
    let apis = [
        "GetLogicalProcessorInformation",
        "GetLogicalProcessorInformationEx",
        "SetProcessAffinityMask",
        "SetThreadAffinityMask",
        "K32GetProcessMemoryInfo",
        "GetProcessMemoryInfo",
        "GetCurrentThreadStackLimits",
    ];
    for (_, run) in with_a_world("s_processors", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 1, 1, 1, 1, 1, 1]);
    }
}

#[test]
fn a_thread_prefers_languages() {
    let apis = [
        "SetThreadPreferredUILanguages",
        "GetThreadPreferredUILanguages",
    ];
    for (_, run) in with_a_world("s_ui_languages", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 2, 10]);
        let wide = hex_at(&run, 64, 20);
        assert_eq!(wide, "65006e002d0055005300000065006e0000000000");
    }
}

#[test]
fn a_program_locks_parts_of_files() {
    let apis = [
        "CreateFileA",
        "LockFileEx",
        "LockFile",
        "WriteFile",
        "UnlockFileEx",
        "UnlockFile",
        "DeviceIoControl",
    ];
    for (_, run) in with_a_world("s_locks", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0, 0, 1, 1, 1, 0]);
    }
}

#[test]
fn a_world_counts_the_drive_in_clusters() {
    let apis = ["GetDiskFreeSpaceA", "GetDiskFreeSpaceW"];
    for (_, run) in with_a_world("s_clusters", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 8, 512, 1, 1]);
    }
}

#[test]
fn a_program_steps_over_its_own_breakpoints() {
    for run in builds().iter().filter(|b| b.name.starts_with("world")) {
        let run = run.run("s_breaks");
        assert_eq!(run.ending, ProbeEnding::Returned);
        assert_eq!(numbers(&run), [1, 2]);
        let called = |name: &str| run.calls.iter().any(|call| call.name == name);
        assert!(called("DebugBreak") && called("DbgBreakPoint"));
    }
}

#[test]
fn texts_can_carry_their_length() {
    let apis = [
        "RtlInitAnsiString",
        "RtlAnsiStringToUnicodeString",
        "RtlUnicodeStringToAnsiString",
        "RtlFreeUnicodeString",
        "RtlInitUnicodeString",
        "RtlFreeAnsiString",
    ];
    for run in plain("s_counted", &apis) {
        assert_eq!(numbers(&run), [0, 14, 0x8000_0005, 0, 0xA_0008, 0, 4, 1]);
        assert_eq!(text_at(&run, 64), "counted");
    }
}

#[test]
fn the_pool_has_timers() {
    let apis = [
        "CreateThreadpoolTimer",
        "IsThreadpoolTimerSet",
        "SetThreadpoolTimer",
        "WaitForThreadpoolTimerCallbacks",
        "CloseThreadpoolTimer",
    ];
    for (_, run) in with_a_world("s_pool_timer", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 1, 3, 3]);
    }
}

#[test]
fn the_pool_waits_for_a_program() {
    let apis = [
        "CreateTimerQueueTimer",
        "RegisterWaitForSingleObject",
        "DeleteTimerQueueTimer",
        "UnregisterWaitEx",
        "UnregisterWait",
    ];
    for (_, run) in with_a_world("s_pool_queue", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 11, 1, 10, 1, 1, 1, 0, 1]);
    }
}

#[test]
fn a_program_posts_to_itself() {
    let apis = [
        "CreateIoCompletionPort",
        "PostQueuedCompletionStatus",
        "GetQueuedCompletionStatus",
        "GetQueuedCompletionStatusEx",
    ];
    for (_, run) in with_a_world("s_ports", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 2, 5, 6]);
    }
}

#[test]
fn a_program_reads_and_patches_itself() {
    let apis = [
        "GetCurrentProcess",
        "ReadProcessMemory",
        "WriteProcessMemory",
        "VirtualQueryEx",
    ];
    for run in plain("s_own_memory", &apis) {
        assert_eq!(numbers(&run), [1, 0, 1, 5, 1, 0x1000]);
    }
}

#[test]
fn the_system_gives_memory() {
    let apis = [
        "NtAllocateVirtualMemory",
        "NtQueryVirtualMemory",
        "NtFreeVirtualMemory",
    ];
    for run in plain("s_system_memory", &apis) {
        let missing = 0xc000_00a0;
        assert_eq!(numbers(&run), [0, 8192, 0, 8196, 7, 0, missing]);
    }
}

#[test]
fn programs_go_round_the_usual_functions() {
    let memory = [
        "RtlMoveMemory",
        "RtlFillMemory",
        "RtlZeroMemory",
        "RtlCompareMemory",
        "RtlComputeCrc32",
        "VirtualAllocEx",
        "VirtualProtectEx",
        "VirtualFreeEx",
    ];
    for run in plain("s_native_memory", &memory) {
        let text = u32::from_le_bytes(*b"x\0\0a");
        assert_eq!(numbers(&run), [text, 3, 0xCBF4_3926, 1, 4, 1]);
    }
}

#[test]
fn programs_ask_the_system_itself_for_the_time() {
    let time = [
        "NtDelayExecution",
        "NtQuerySystemTime",
        "NtQueryPerformanceCounter",
    ];
    for run in plain("s_native_time", &time) {
        assert_eq!(numbers(&run), [0, 0, 1, 0, 1]);
    }
}

#[test]
fn programs_ask_the_system_itself_for_libraries() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = build.call(process.image(), "s_native_loader");
        // No library is known without a world, so this cannot say that there is none.
        let alone = env.call(&call, &options).unwrap().ending;
        assert!(matches!(alone, ProbeEnding::ShimRefused { api, .. } if api == "LdrLoadDll"));
        let run = env.call(&call.world(World::default()), &options).unwrap();
        for name in ["LdrLoadDll", "LdrGetDllHandle", "LdrGetProcedureAddress"] {
            assert!(run.calls.iter().any(|call| call.name == name), "{name}");
        }
        assert_eq!(numbers(&run), [0, 1, 0, 0xC000_0135, 0, 1]);
    }
}

#[test]
fn hidden_data_is_decoded() {
    let apis = [
        "CryptStringToBinaryA",
        "CryptStringToBinaryW",
        "CryptBinaryToStringA",
        "CryptBinaryToStringW",
        "RtlDecompressBuffer",
        "lstrcmpA",
    ];
    for run in plain("s_codes", &apis) {
        let text = u32::from_le_bytes(*b"abcd");
        assert_eq!(numbers(&run), [text, text, 1, 1, 0, 1]);
    }
}

#[test]
fn what_is_done_to_another_process_is_told() {
    let memory = [
        "CreateProcessA",
        "NtWriteVirtualMemory",
        "NtReadVirtualMemory",
        "NtUnmapViewOfSection",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "QueueUserAPC",
    ];
    for (build, run) in with_a_world("s_injects", &memory, ProbeEnding::Returned) {
        let [process] = &run.processes[..] else {
            panic!("{}: {:?}", build.name, run.processes);
        };
        let mut written = process.written.clone();
        written.sort_by_key(|(_, bytes)| bytes.len());
        let [(image, start), (text, bytes)] = &written[..] else {
            panic!("{}: {:?}", build.name, process.written);
        };
        assert_eq!(bytes, b"C:/a.dll\0", "{}", build.name);
        assert_eq!(start, b"MZ");
        assert_eq!(
            numbers(&run),
            [0, 0, u32::from_le_bytes(*b"C:/a"), 0, 1, 1, 1, 1]
        );
        let threads = Vec::from_iter(process.threads.iter().map(|thread| {
            let function = thread.function.as_deref();
            (function, thread.va == image + 0x1000, thread.argument)
        }));
        let load = Some("LoadLibraryA");
        let own = [
            (load, false, *text),
            (load, false, 1),
            (load, false, 2),
            (None, true, 3),
        ];
        assert_eq!(threads, own, "{}", build.name);
        assert!(process.suspended && !process.ran_before);
    }
}

#[test]
fn threads_are_asked_of_the_system_itself() {
    let threads = [
        "NtCreateThreadEx",
        "RtlCreateUserThread",
        "NtSuspendThread",
        "NtResumeThread",
        "NtGetContextThread",
        "NtSetContextThread",
        "NtYieldExecution",
        "RtlExitUserThread",
    ];
    for (_, run) in with_a_world("s_itself_threads", &threads, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 1, 0, 2, 0, 0, 2]);
        assert!(
            run.calls
                .iter()
                .any(|call| call.name == "NtWaitForSingleObject")
        );
    }
}

#[test]
fn processes_are_asked_of_the_system_itself() {
    let processes = [
        "RtlGetNtVersionNumbers",
        "NtOpenProcess",
        "CreateProcessA",
        "NtQueueApcThread",
    ];
    for (_, run) in with_a_world("s_itself_processes", &processes, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [10, 0, 15, 0xC000_000B, 0, 0]);
        let thread = &run.processes[0].threads[0];
        assert_eq!((thread.va, thread.argument), (0x1234, 1));
    }
}

#[test]
fn handlers_are_given_to_the_system_itself() {
    let apis = [
        "RtlAddVectoredExceptionHandler",
        "RtlRemoveVectoredExceptionHandler",
    ];
    for run in plain("s_itself_handlers", &apis) {
        assert_eq!(numbers(&run), [1, 0]);
    }
}

#[test]
fn a_function_knows_its_caller() {
    for run in plain("s_trace", &["RtlCaptureStackBackTrace"]) {
        assert_eq!(numbers(&run), [1, 1, 1]);
    }
}

#[test]
fn rights_are_written_as_text() {
    let apis = [
        "ConvertStringSecurityDescriptorToSecurityDescriptorA",
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        "GetSecurityDescriptorLength",
        "GetSecurityDescriptorControl",
        "GetSecurityDescriptorSacl",
        "InitializeSecurityDescriptor",
        "SetSecurityDescriptorSacl",
    ];
    for run in plain("s_rights", &apis) {
        assert_eq!(numbers(&run), [48, 0x8004, 1, 1, 1]);
    }
}

#[test]
fn identifiers_have_texts() {
    let apis = [
        "CLSIDFromString",
        "IIDFromString",
        "IsEqualGUID",
        "StringFromGUID2",
        "StringFromCLSID",
        "StringFromIID",
    ];
    for run in plain("s_guids", &apis) {
        assert_eq!(numbers(&run), [1, 39, 1, 1]);
    }
}

#[test]
fn identifiers_have_plain_texts() {
    let apis = [
        "UuidFromStringA",
        "UuidFromStringW",
        "UuidToStringA",
        "UuidToStringW",
        "RpcStringFreeA",
        "RpcStringFreeW",
    ];
    for run in plain("s_uuids", &apis) {
        assert_eq!(numbers(&run), [1, 1, 1]);
    }
}

#[test]
fn new_identifiers_are_random() {
    let apis = ["CoCreateGuid", "UuidCreate"];
    for (_, run) in with_a_world("s_new_ids", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 4, 0]);
    }
}

#[test]
fn letters_have_cases() {
    let apis = [
        "CharUpperA",
        "CharLowerA",
        "CharUpperBuffA",
        "CharLowerBuffA",
        "CharUpperW",
        "CharLowerW",
        "CharUpperBuffW",
        "CharLowerBuffW",
    ];
    for run in plain("s_cases", &apis) {
        let text = &run.buffers[0][..22];
        assert_eq!(text[..3], *b"abC");
        assert_eq!(text[16..], *b"a\0b\0C\0");
    }
}

#[test]
fn letters_follow_each_other() {
    let apis = ["CharNextA", "CharNextW", "CharPrevA", "CharPrevW"];
    for run in plain("s_steps", &apis) {
        assert_eq!(numbers(&run), [1, 1, 2, 2]);
    }
}

#[test]
fn letters_have_kinds() {
    let apis = [
        "IsCharAlphaA",
        "IsCharAlphaW",
        "IsCharAlphaNumericA",
        "IsCharAlphaNumericW",
        "IsCharUpperA",
        "IsCharUpperW",
        "IsCharLowerA",
        "IsCharLowerW",
    ];
    for run in plain("s_kinds", &apis) {
        assert_eq!(numbers(&run), [1, 1, 1, 1]);
    }
}

#[test]
fn numbers_are_written_by_a_format() {
    let apis = ["wsprintfA", "wsprintfW", "wvsprintfA", "wvsprintfW"];
    for run in plain("s_printed", &apis) {
        assert_eq!(
            numbers(&run),
            [13, u32::from(b'5'), 10, u32::from(b'6'), 4, u32::from(b'7')]
        );
    }
}

#[test]
fn small_questions_have_answers() {
    let apis = [
        "FindStringOrdinal",
        "GetCurrentProcessorNumber",
        "SetDllDirectoryA",
        "SetDllDirectoryW",
        "SetDefaultDllDirectories",
        "HeapLock",
        "HeapUnlock",
        "GetProcessHeap",
        "FileTimeToDosDateTime",
        "DosDateTimeToFileTime",
    ];
    for run in plain("s_odds", &apis) {
        assert_eq!(numbers(&run), [4, 0, 3, 2, 0x5AFC, 1]);
    }
}

#[test]
fn texts_have_numbers() {
    let apis = [
        "AddAtomA",
        "AddAtomW",
        "FindAtomA",
        "FindAtomW",
        "GetAtomNameA",
        "GetAtomNameW",
        "DeleteAtom",
    ];
    for (_, run) in with_a_world("s_atoms", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 6, 0]);
    }
}

#[test]
fn texts_have_numbers_for_everyone() {
    let apis = [
        "GlobalAddAtomA",
        "GlobalAddAtomW",
        "GlobalFindAtomA",
        "GlobalFindAtomW",
        "GlobalGetAtomNameA",
        "GlobalGetAtomNameW",
        "GlobalDeleteAtom",
    ];
    for (_, run) in with_a_world("s_global_atoms", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 6, 0]);
    }
}

#[test]
fn a_program_lists_its_modules() {
    let apis = [
        "EnumProcessModules",
        "K32EnumProcessModules",
        "EnumProcessModulesEx",
        "K32EnumProcessModulesEx",
        "EnumProcesses",
        "K32EnumProcesses",
    ];
    for (_, run) in with_a_world("s_module_lists", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1]);
    }
}

#[test]
fn modules_have_names() {
    let apis = [
        "GetModuleBaseNameA",
        "K32GetModuleBaseNameA",
        "GetModuleBaseNameW",
        "K32GetModuleBaseNameW",
        "GetModuleFileNameExA",
        "K32GetModuleFileNameExA",
        "GetModuleFileNameExW",
        "K32GetModuleFileNameExW",
    ];
    for (_, run) in with_a_world("s_module_names", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1]);
    }
}

#[test]
fn modules_have_places() {
    let apis = [
        "K32EnumProcessModules",
        "GetModuleInformation",
        "K32GetModuleInformation",
        "GetSystemWindowsDirectoryA",
        "GetSystemWindowsDirectoryW",
    ];
    for (_, run) in with_a_world("s_module_facts", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 20]);
    }
}

#[test]
fn a_program_takes_a_snapshot_of_its_modules() {
    let apis = [
        "CreateToolhelp32Snapshot",
        "Module32First",
        "Module32FirstW",
        "Module32Next",
        "Module32NextW",
    ];
    for (_, run) in with_a_world("s_module_snapshot", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 1]);
    }
}

#[test]
fn shlwapi_path_places() {
    let apis = [
        "PathFindFileNameA",
        "PathFindFileNameW",
        "PathFindExtensionA",
        "PathFindExtensionW",
        "PathGetArgsA",
        "PathGetArgsW",
        "PathFindNextComponentA",
        "PathFindNextComponentW",
    ];
    for run in plain("s_path_places", &apis) {
        assert_eq!(numbers(&run), [7, 10, 14, 3]);
    }
}

#[test]
fn shlwapi_path_kinds() {
    let apis = [
        "PathIsRelativeA",
        "PathIsRelativeW",
        "PathIsUNCA",
        "PathIsUNCW",
        "PathIsRootA",
        "PathIsRootW",
        "PathIsFileSpecA",
        "PathIsFileSpecW",
        "PathIsURLA",
        "PathIsURLW",
    ];
    for run in plain("s_path_kinds", &apis) {
        assert_eq!(numbers(&run), [0, 0, 0, 0, 0]);
    }
}

#[test]
fn shlwapi_path_drives() {
    let apis = [
        "PathGetDriveNumberA",
        "PathGetDriveNumberW",
        "PathBuildRootA",
        "PathBuildRootW",
        "PathMatchSpecA",
        "PathMatchSpecW",
    ];
    for run in plain("s_path_drives", &apis) {
        assert_eq!(numbers(&run), [2, 1, 1]);
    }
}

#[test]
fn shlwapi_path_cuts() {
    let apis = [
        "PathRemoveFileSpecA",
        "PathRemoveFileSpecW",
        "PathStripToRootA",
        "PathStripToRootW",
        "PathAddBackslashA",
        "PathAddBackslashW",
        "PathRemoveBackslashA",
        "PathRemoveBackslashW",
        "PathCanonicalizeA",
        "PathCanonicalizeW",
    ];
    for run in plain("s_path_cuts", &apis) {
        assert_eq!(numbers(&run), [1, 1, 3, 2, 1]);
    }
}

#[test]
fn shlwapi_path_extensions() {
    let apis = [
        "PathRenameExtensionA",
        "PathRenameExtensionW",
        "PathAddExtensionA",
        "PathAddExtensionW",
        "PathRemoveExtensionA",
        "PathRemoveExtensionW",
        "PathStripPathA",
        "PathStripPathW",
    ];
    for run in plain("s_path_extensions", &apis) {
        assert_eq!(numbers(&run), [1, 0, 0, u32::from(b't')]);
    }
}

#[test]
fn shlwapi_path_joins() {
    let apis = [
        "PathCombineA",
        "PathCombineW",
        "PathAppendA",
        "PathAppendW",
        "PathQuoteSpacesA",
        "PathQuoteSpacesW",
        "PathUnquoteSpacesA",
        "PathUnquoteSpacesW",
    ];
    for run in plain("s_path_joins", &apis) {
        assert_eq!(numbers(&run), [1, 1, 0, 0]);
    }
}

#[test]
fn shlwapi_path_pairs() {
    let apis = [
        "PathIsPrefixA",
        "PathIsPrefixW",
        "PathIsSameRootA",
        "PathIsSameRootW",
        "PathCommonPrefixA",
        "PathCommonPrefixW",
    ];
    for run in plain("s_path_pairs", &apis) {
        assert_eq!(numbers(&run), [1, 1, 6]);
    }
}

#[test]
fn shlwapi_searches() {
    let apis = [
        "StrStrA",
        "StrStrW",
        "StrStrIA",
        "StrStrIW",
        "StrRStrIA",
        "StrRStrIW",
        "StrChrA",
        "StrChrW",
    ];
    for run in plain("s_searches", &apis) {
        assert_eq!(numbers(&run), [7, 7, 13, 10]);
    }
}

#[test]
fn shlwapi_letters_found() {
    let apis = [
        "StrChrIA",
        "StrChrIW",
        "StrRChrA",
        "StrRChrW",
        "StrSpnA",
        "StrSpnW",
        "StrCSpnA",
        "StrCSpnW",
        "StrCSpnIA",
        "StrCSpnIW",
    ];
    for run in plain("s_letters_found", &apis) {
        assert_eq!(numbers(&run), [7, 13, 2, 10, 7]);
    }
}

#[test]
fn shlwapi_compared() {
    let apis = [
        "StrCmpNA",
        "StrCmpNW",
        "StrCmpNIA",
        "StrCmpNIW",
        "StrToIntA",
        "StrToIntW",
        "StrToIntExA",
        "StrToIntExW",
    ];
    for run in plain("s_compared", &apis) {
        assert_eq!(numbers(&run), [0, 0, 55, 1]);
    }
}

#[test]
fn shlwapi_changed() {
    let apis = [
        "StrTrimA", "StrTrimW", "StrNCatA", "StrNCatW", "StrDupA", "StrDupW",
    ];
    for run in plain("s_changed", &apis) {
        assert_eq!(numbers(&run), [1, 1, u32::from(b'C')]);
    }
}

#[test]
fn shlwapi_wide_texts() {
    let apis = ["StrCpyW", "StrCatW", "StrCmpW", "StrCmpIW", "StrCpyNW"];
    for run in plain("s_wide_texts", &apis) {
        assert_eq!(numbers(&run), [0, 0, u32::from(b'b'), 0]);
    }
}

#[test]
fn shlwapi_prints_in_a_room() {
    let apis = [
        "wnsprintfA",
        "wnsprintfW",
        "wvnsprintfA",
        "wvnsprintfW",
        "SHStrDupA",
        "SHStrDupW",
    ];
    for run in plain("s_room_printed", &apis) {
        assert_eq!(
            numbers(&run),
            [4, u32::MAX, 4, u32::from(b'a'), u32::from(b'b')]
        );
    }
}

#[test]
fn shlwapi_looks_at_the_disk() {
    let apis = [
        "PathFileExistsA",
        "PathFileExistsW",
        "PathIsDirectoryA",
        "PathIsDirectoryW",
    ];
    for (_, run) in with_a_world("s_path_exists", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 16]);
    }
}

#[test]
fn users_have_folders() {
    let apis = [
        "SHGetFolderPathA",
        "SHGetFolderPathW",
        "SHGetKnownFolderPath",
        "SHGetSpecialFolderPathA",
        "SHGetSpecialFolderPathW",
    ];
    for (_, run) in with_a_world("s_user_folders", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 1, 1, 1, 1]);
    }
}

#[test]
fn a_command_line_has_arguments() {
    let apis = [
        "CommandLineToArgvW",
        "timeBeginPeriod",
        "timeEndPeriod",
        "timeGetTime",
    ];
    for run in plain("s_arguments", &apis) {
        assert_eq!(numbers(&run), [2, u32::from(b't'), 0, 0, 1]);
    }
}

#[test]
fn texts_know_their_lengths() {
    let apis = [
        "SysAllocString",
        "SysAllocStringLen",
        "SysAllocStringByteLen",
        "SysStringLen",
        "SysStringByteLen",
        "SysReAllocString",
        "SysReAllocStringLen",
        "SysFreeString",
    ];
    for run in plain("s_counted_texts", &apis) {
        assert_eq!(numbers(&run), [7, 3, 7]);
    }
}

#[test]
fn values_have_kinds() {
    let apis = ["VariantInit", "VariantCopy", "VariantClear"];
    for run in plain("s_variants", &apis) {
        assert_eq!(numbers(&run), [0, 55, 0, 0]);
    }
}

#[test]
fn nobody_works_at_the_machine() {
    let apis = [
        "GetSystemMetrics",
        "GetSysColor",
        "GetAsyncKeyState",
        "GetKeyState",
        "GetCursorPos",
        "GetLastInputInfo",
    ];
    for (_, run) in with_a_world("s_screen", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1920, 0xFF_FFFF, 0, 1, 1, 960]);
    }
}

#[test]
fn the_desktop_is_the_only_window() {
    let apis = [
        "GetDesktopWindow",
        "IsWindow",
        "GetForegroundWindow",
        "GetActiveWindow",
        "GetFocus",
        "GetWindowRect",
        "GetClientRect",
        "GetWindowThreadProcessId",
        "ShowWindow",
    ];
    for (_, run) in with_a_world("s_windows", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 1, 1920, 640, 1]);
    }
}

#[test]
fn no_window_has_a_name() {
    let apis = [
        "FindWindowA",
        "FindWindowW",
        "FindWindowExA",
        "FindWindowExW",
        "RegisterClipboardFormatA",
        "RegisterClipboardFormatW",
        "RegisterWindowMessageA",
        "RegisterWindowMessageW",
    ];
    for (_, run) in with_a_world("s_window_names", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1]);
    }
}

#[test]
fn windows_has_pictures() {
    let apis = ["LoadCursorA", "LoadCursorW", "LoadIconA", "LoadIconW"];
    for (_, run) in with_a_world("s_pictures", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1]);
    }
}

#[test]
fn a_library_without_texts_has_none() {
    let apis = ["LoadStringA", "LoadStringW"];
    for run in plain("s_no_strings", &apis) {
        assert_eq!(numbers(&run), [0, 0]);
    }
}

#[test]
fn a_library_without_a_version_has_none() {
    let apis = [
        "GetFileVersionInfoSizeA",
        "GetFileVersionInfoSizeW",
        "GetFileVersionInfoA",
        "GetFileVersionInfoW",
    ];
    for (_, run) in with_a_world("s_file_versions", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 2]);
    }
}

#[test]
fn versions_have_parts() {
    let apis = ["VerQueryValueA", "VerQueryValueW"];
    for run in plain("s_version_values", &apis) {
        assert_eq!(numbers(&run), [1, 4, 5, 0]);
    }
}

#[test]
fn windows_have_classes() {
    let apis = [
        "RegisterClassA",
        "RegisterClassW",
        "RegisterClassExA",
        "RegisterClassExW",
        "GetClassInfoA",
        "GetClassInfoW",
        "GetClassInfoExA",
        "GetClassInfoExW",
        "UnregisterClassA",
        "UnregisterClassW",
    ];
    for (_, run) in with_a_world("w_classes", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 24, 1, 1]);
    }
}

#[test]
fn windows_keep_numbers() {
    let apis = [
        "RegisterClassA",
        "RegisterClassW",
        "CreateWindowExA",
        "CreateWindowExW",
        "GetClassNameA",
        "GetClassNameW",
        "SetWindowLongA",
        "SetWindowLongW",
        "GetWindowLongA",
        "GetWindowLongW",
    ];
    for (_, run) in with_a_world("w_windows", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [6, 4, 5, 6]);
    }
}

/// On x86 they are the functions without `Ptr`.
#[test]
fn windows_keep_pointers() {
    let of_64_bits = |b: &&Build| b.x64 && b.name.starts_with("world");
    for build in builds().iter().filter(of_64_bits) {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = build.call(process.image(), "w_pointers");
        let run = env.call(&call.world(World::default()), &options).unwrap();
        assert_eq!(numbers(&run), [5, 6, 6], "{}", build.name);
        let names = Vec::from_iter(run.calls.iter().map(|call| &*call.name));
        let expected = [
            "SetWindowLongPtrA",
            "SetWindowLongPtrW",
            "GetWindowLongPtrA",
            "GetWindowLongPtrW",
        ];
        assert_eq!(names, expected, "{}", build.name);
    }
}

#[test]
fn windows_have_places() {
    let apis = [
        "RegisterClassA",
        "CreateWindowExA",
        "ShowWindow",
        "IsWindowVisible",
        "MoveWindow",
        "SetWindowPos",
        "IsChild",
        "GetParent",
        "IsWindowUnicode",
        "DestroyWindow",
    ];
    for (_, run) in with_a_world("w_places", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 1, 1, 1, 1, 1, 0, 1]);
    }
}

#[test]
fn a_program_looks_at_every_window() {
    let apis = [
        "EnumWindows",
        "EnumChildWindows",
        "EnumThreadWindows",
        "EnableWindow",
        "SetForegroundWindow",
        "UpdateWindow",
        "InvalidateRect",
    ];
    for (_, run) in with_a_world("w_each", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [2, 2, 2, 0, 1, 1, 1, 1]);
        // The enumerations call the program back; a return from it is a step
        // at a trampoline and no call, so every call keeps its own name.
        for call in &run.calls {
            assert!(apis.contains(&call.name.as_str()), "{:?}", call.name);
        }
        let stats = &run.stats;
        let counted: u64 = stats.imports.iter().map(|import| import.calls).sum();
        assert_eq!(counted, stats.calls_listed.used + run.truncated.calls);
        assert!(stats.api_steps > counted, "{} {counted}", stats.api_steps);
        assert_eq!(stats.guest_steps + stats.api_steps, run.steps);
    }
}

#[test]
fn messages_wait_in_a_queue() {
    let apis = [
        "PostMessageA",
        "PostMessageW",
        "PostQuitMessage",
        "PeekMessageA",
        "PeekMessageW",
        "GetMessageA",
        "TranslateMessage",
        "DispatchMessageA",
        "DispatchMessageW",
        "GetMessageW",
    ];
    for (_, run) in with_a_world("w_queue", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 5, 1, 1, 8, 0, 0, 9]);
    }
}

#[test]
fn messages_are_sent() {
    let apis = [
        "PostThreadMessageA",
        "PostThreadMessageW",
        "SendMessageA",
        "SendMessageW",
        "CallWindowProcA",
        "CallWindowProcW",
        "DefWindowProcA",
        "DefWindowProcW",
        "SetTimer",
        "KillTimer",
    ];
    for (_, run) in with_a_world("w_calls", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 0, 0, 11, 15, 2, 1]);
    }
}

/// The answers were taken from Windows 11 26300, x64 and x86, one thread for each function.
#[test]
fn a_wait_takes_a_message() {
    let apis = [
        "MsgWaitForMultipleObjects",
        "PostMessageW",
        "GetQueueStatus",
        "PeekMessageW",
        "MsgWaitForMultipleObjectsEx",
    ];
    for (_, run) in with_a_world("w_msg_wait", &apis, ProbeEnding::Returned) {
        let failed = u32::MAX;
        let wanted = [
            0x102, 0x8_0008, 0x8_0000, 0, 0x102, 1, 0, 0, 0, failed, 87, failed, 0, 1004, 0x102, 1,
        ];
        assert_eq!(numbers(&run), wanted);
    }
}

#[test]
fn a_timer_and_a_quit_are_news() {
    let apis = [
        "SetTimer",
        "MsgWaitForMultipleObjects",
        "GetQueueStatus",
        "MsgWaitForMultipleObjectsEx",
        "PeekMessageW",
        "KillTimer",
        "PostQuitMessage",
        "GetMessageW",
    ];
    for (_, run) in with_a_world("w_msg_timer", &apis, ProbeEnding::Returned) {
        let wanted = [
            0x102, 0, 0x10_0010, 0x102, 0, 1, 0x113, 0x8_0008, 0, 0x108_0000, 0x102, 0, 0, 0,
        ];
        assert_eq!(numbers(&run), wanted);
    }
}

#[test]
fn a_message_of_another_thread_ends_a_wait() {
    let apis = [
        "PeekMessageW",
        "CreateThread",
        "MsgWaitForMultipleObjects",
        "PostThreadMessageW",
    ];
    for (_, run) in with_a_world("w_msg_woken", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 5, 0, 0]);
    }
}

/// On the host the seventh answer is 0x102 in 14 runs of 16: a timer of ten
/// milliseconds can tick between the peek and the wait. Here time moves only with the
/// program.
#[test]
fn a_peek_looks_at_some_kinds() {
    let apis = [
        "PostMessageW",
        "PeekMessageW",
        "GetQueueStatus",
        "SetTimer",
        "MsgWaitForMultipleObjects",
        "KillTimer",
    ];
    for (_, run) in with_a_world("w_msg_kinds", &apis, ProbeEnding::Returned) {
        let wanted = [0, 0x108_0108, 1, 0x108_0000, 1, 0x113, 0x102, 0, 0, 77];
        assert_eq!(numbers(&run), wanted);
    }
}

#[test]
fn a_wait_for_a_message_refuses_what_it_cannot_answer() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        for (function, stop) in [
            ("w_msg_all", "a wait for every object and a message"),
            ("w_msg_never", "an INFINITE wait on a message that"),
        ] {
            let call = build
                .call(process.image(), function)
                .world(World::default());
            let ending = env.call(&call, &options).unwrap().ending;
            let what = format!("{} {function}: {ending:?}", build.name);
            assert!(
                matches!(&ending, ProbeEnding::EngineStopped { reason, .. } if reason.message.contains(&format!("MsgWaitForMultipleObjects: {stop}"))),
                "{what}"
            );
        }
    }
}

#[test]
fn windows_have_texts() {
    let apis = [
        "GetWindowTextA",
        "GetWindowTextW",
        "GetWindowTextLengthA",
        "GetWindowTextLengthW",
        "SetWindowTextA",
        "SetWindowTextW",
    ];
    for (_, run) in with_a_world("w_texts", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [15, 15, 15, 15, 0, 1]);
    }
}

#[test]
fn winrt_strings_have_owners() {
    let apis = [
        "WindowsCreateString",
        "WindowsDuplicateString",
        "WindowsConcatString",
        "WindowsGetStringLen",
        "WindowsGetStringRawBuffer",
        "WindowsDeleteString",
        "WindowsIsStringEmpty",
    ];
    for run in plain("s_hstring", &apis) {
        assert_eq!(numbers(&run), [1, 6, u32::from(b'c'), 0]);
    }
}

#[test]
fn winrt_strings_have_parts() {
    let apis = [
        "WindowsCreateStringReference",
        "WindowsSubstring",
        "WindowsSubstringWithSpecifiedLength",
        "WindowsCompareStringOrdinal",
        "WindowsStringHasEmbeddedNull",
    ];
    for run in plain("s_hstring_parts", &apis) {
        assert_eq!(numbers(&run), [0, 1, 0]);
    }
}

#[test]
fn a_program_starts_com() {
    let apis = [
        "CoInitialize",
        "CoInitializeEx",
        "OleInitialize",
        "RoInitialize",
        "RoUninitialize",
        "OleUninitialize",
        "CoUninitialize",
    ];
    for (_, run) in with_a_world("s_com", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0x8001_0106, 0, 1]);
    }
}

#[test]
fn a_program_asks_for_its_surroundings() {
    let apis = [
        "GetCurrentActCtx",
        "CreateActCtxA",
        "CreateActCtxW",
        "ActivateActCtx",
        "DeactivateActCtx",
        "GetProductInfo",
    ];
    for (_, run) in with_a_world("s_contexts", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 1, 1, 48]);
    }
}

#[test]
fn a_program_walks_its_heap() {
    for run in plain(
        "s_heap_walk",
        &["HeapCreate", "HeapAlloc", "HeapWalk", "HeapDestroy"],
    ) {
        assert_eq!(numbers(&run), [2, 42, 1]);
    }
}

#[test]
fn objects_have_narrow_names_too() {
    let apis = [
        "CreateSemaphoreA",
        "OpenSemaphoreA",
        "CreateEventA",
        "OpenEventA",
    ];
    for run in plain("s_names_a", &apis) {
        assert_eq!(numbers(&run), [1, 1, 1, 1]);
    }
}

#[test]
fn a_worlds_machine_and_program_have_names() {
    let apis = [
        "GetComputerNameExA",
        "GetComputerNameExW",
        "QueryFullProcessImageNameW",
        "QueryFullProcessImageNameA",
        "RtlGetVersion",
        "SetPriorityClass",
        "GetPriorityClass",
    ];
    for (_, run) in with_a_world("s_machine_names", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 7, 1, 1, 1, 10, 1, 0x80]);
        assert_eq!(text_at(&run, 64), "DESKTOP");
        assert!(text_at(&run, 96).starts_with("C:\\"));
    }
}

#[test]
fn a_world_has_code_pages() {
    let apis = ["GetConsoleCP", "RtlGetLastNtStatus", "IsDBCSLeadByte"];
    for (_, run) in with_a_world("s_console_pages", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0, 0, 1]);
        assert!(run.calls.iter().any(|call| call.name == "IsDBCSLeadByteEx"));
    }
}

#[test]
fn a_worlds_file_has_more_names() {
    let apis = [
        "CreateFileA",
        "CreateHardLinkA",
        "CreateHardLinkW",
        "CreateFile2",
        "GetFileInformationByHandle",
    ];
    for (_, run) in with_a_world("s_links", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 3]);
    }
}

#[test]
fn a_program_lists_attributes_for_another() {
    let apis = [
        "InitializeProcThreadAttributeList",
        "UpdateProcThreadAttribute",
        "DeleteProcThreadAttributeList",
    ];
    for (_, run) in with_a_world("s_attribute_list", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1]);
    }
}

#[test]
fn a_world_has_no_services_of_others() {
    let apis = [
        "OpenSCManagerA",
        "RegisterEventSourceA",
        "OpenSCManagerW",
        "OpenServiceA",
        "OpenServiceW",
        "CloseServiceHandle",
        "RegisterEventSourceW",
        "ReportEventA",
        "ReportEventW",
        "DeregisterEventSource",
    ];
    for (_, run) in with_a_world("s_services", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0, 0, 1, 1, 1, 1, 1]);
    }
}

#[test]
fn a_world_has_no_debugger() {
    let apis = [
        "NtQueryInformationProcess",
        "CheckRemoteDebuggerPresent",
        "NtSetInformationThread",
    ];
    for (_, run) in with_a_world("s_debuggers", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 0, 1, 1, 0, 0]);
    }
}

#[test]
fn a_world_answers_for_its_system() {
    let apis = ["NtQuerySystemInformation", "NtQueryObject"];
    for (_, run) in with_a_world("s_system_facts", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 1, 0xC000_0004, 1, 0, 14]);
    }
}

#[test]
fn a_thread_controls_another() {
    let apis = [
        "CreateThread",
        "OpenThread",
        "GetThreadContext",
        "SetThreadContext",
        "TerminateThread",
    ];
    for (_, run) in with_a_world("s_thread_control", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 0, 7]);
    }
}

#[test]
fn a_function_finds_what_another_prepared() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let first = build.call(process.image(), "s_prepare");
        let run = env.call(&first.world(World::default()), &options).unwrap();
        assert_eq!(run.ending, ProbeEnding::Returned, "{}", build.name);
        let state = env.save().unwrap();
        let call = build.call(process.image(), "s_prepared").after(state);
        let one = env.call(&call, &options).unwrap();
        assert_eq!(one.ending, ProbeEnding::Returned, "{}", build.name);
        assert_eq!(text_at(&one, 0), "fileh");
        // Each starts from the same state, whatever the others did to theirs.
        assert_eq!(env.call(&call, &options), Ok(one));
        let later = call.clone().after(env.save().unwrap());
        let gone = env.call(&later, &options).unwrap();
        assert_eq!(gone.buffers.last().unwrap()[4], b'i', "{}", build.name);
        assert_eq!(gone.buffers.last().unwrap()[0], 0);
    }
}

#[test]
fn the_user_answers_for_an_unknown_function() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = build.call(process.image(), "s_unknown");
        let mut next = call.clone();
        for (name, value) in [("GetSysColor", 40), ("GetSystemMetrics", 1000)] {
            let run = env.call(&next, &options).unwrap();
            let ProbeEnding::StoppedAtUnmodelledImport {
                name: own,
                call_site,
                ..
            } = &run.ending
            else {
                panic!("{}: {:?}", build.name, run.ending);
            };
            assert_eq!(own, name, "{}", build.name);
            let state = env.save().unwrap();
            let unanswered = env.call(&call.clone().resume(state), &options);
            assert!(matches!(
                unanswered,
                Err(ProbeRefusal::StateNotUsable { .. })
            ));
            // The same place again, this time by its address.
            let run = env.call(&next.clone().until(*call_site), &options).unwrap();
            let at = *call_site;
            assert!(matches!(run.ending, ProbeEnding::ReachedAddress { at: own, .. } if own == at));
            let before = call.clone().resume(env.save().unwrap()).until(at);
            let run = env.call(&before, &options).unwrap();
            assert!(matches!(
                run.ending,
                ProbeEnding::StoppedAtUnmodelledImport { .. }
            ));
            next = call.clone().resume(state).answer(value, 1);
        }
        let run = env.call(&next, &options).unwrap();
        assert_eq!(run.ending, ProbeEnding::Returned, "{}", build.name);
        assert_eq!(numbers(&run), [41, 1041], "{}", build.name);
        let late = call.clone().after(env.save().unwrap()).answer(0, 0);
        for call in [late, call.answer(0, 0)] {
            let refused = env.call(&call, &options);
            assert!(matches!(refused, Err(ProbeRefusal::StateNotUsable { .. })));
        }
    }
}

#[test]
fn a_world_transfers_at_a_place_of_a_file() {
    let apis = [
        "CreateFileA",
        "WriteFile",
        "GetOverlappedResult",
        "ReadFile",
        "GetOverlappedResultEx",
        "CancelIoEx",
        "CancelIo",
        "CancelSynchronousIo",
    ];
    for (build, run) in with_a_world("s_transfers", &apis, ProbeEnding::Returned) {
        let bc = u32::from_le_bytes(*b"bc  ");
        assert_eq!(numbers(&run), [1, 3, bc, 1, 2, 0, 1, 0], "{}", build.name);
    }
}

#[test]
fn a_world_schedules_one_thread() {
    let apis = [
        "SetThreadPriority",
        "GetThreadPriority",
        "GetPriorityClass",
        "SetThreadExecutionState",
        "ProcessIdToSessionId",
        "GetProcessAffinityMask",
        "GetProcessTimes",
        "DisableThreadLibraryCalls",
    ];
    for (_, run) in with_a_world("s_priority", &apis, ProbeEnding::Returned) {
        let expected = [1, -2i32 as u32, 0, 0x20, 1 << 31, 1, 1, 1, 2, 1, 1];
        assert_eq!(numbers(&run), expected);
    }
}

#[test]
fn a_world_speaks_english() {
    let apis = [
        "GetThreadLocale",
        "GetUserDefaultLCID",
        "GetSystemDefaultLCID",
        "GetUserDefaultLangID",
        "GetSystemDefaultLangID",
        "GetUserDefaultUILanguage",
        "GetSystemDefaultUILanguage",
    ];
    for (_, run) in with_a_world("s_language", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0x409; 7]);
    }
}

#[test]
fn a_world_has_threads() {
    let apis = [
        "CreateThread",
        "ExitThread",
        "FreeLibraryAndExitThread",
        "SuspendThread",
        "ResumeThread",
    ];
    for (_, run) in with_a_world("s_threads", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [4, 1, 1, 258, 2, 1, 0, 0, 5, 4]);
    }
}

#[test]
fn a_world_has_a_thread_pool() {
    let apis = [
        "CreateThreadpoolWork",
        "SubmitThreadpoolWork",
        "WaitForThreadpoolWorkCallbacks",
        "CloseThreadpoolWork",
        "FreeLibraryWhenCallbackReturns",
        "TrySubmitThreadpoolCallback",
        "QueueUserWorkItem",
        "SwitchToThread",
    ];
    for (_, run) in with_a_world("s_pool", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [2, 1, 1, 112]);
    }
}

#[test]
fn a_world_keeps_the_programs_that_were_started() {
    let apis = [
        "CreateProcessA",
        "CreateProcessW",
        "OpenProcess",
        "WinExec",
        "ShellExecuteA",
        "ShellExecuteW",
    ];
    for (_, run) in with_a_world("s_processes", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0, 1, 258, 2, 33, 42, 42]);
        let found = run.processes.iter().map(|process| {
            let folder = process.folder.as_str();
            (
                process.path.as_str(),
                process.command.as_str(),
                folder,
                process.suspended,
            )
        });
        let cmd = r"C:\Windows\System32\cmd.exe";
        assert_eq!(
            Vec::from_iter(found),
            [
                (cmd, "cmd.exe /c one", r"C:\", false),
                (
                    r"C:\Windows\System32\notepad.exe",
                    "notepad two.txt",
                    r"C:\Windows",
                    true
                ),
                (cmd, "cmd /c three", r"C:\", false),
                ("https://example.com/a", "", r"C:\", false),
                (r"C:\Windows\System32\reg.exe", "query a", r"C:\", false),
            ]
        );
    }
}

#[test]
fn a_world_has_other_programs_running() {
    let apis = [
        "CreateToolhelp32Snapshot",
        "Process32First",
        "Process32Next",
        "Process32FirstW",
        "Process32NextW",
    ];
    for (_, run) in with_a_world("s_running", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 4, 1, 1, 18]);
        assert_eq!(text_at(&run, 64), "System");
    }
}

#[test]
fn threads_that_all_wait_end_the_run() {
    for build in builds().iter().filter(|b| b.name.starts_with("world")) {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = build.call(process.image(), "s_deadlock");
        let run = env.call(&call.world(World::default()), &options).unwrap();
        let ending = format!("{:?}", run.ending);
        assert!(
            ending.contains("no thread can go on"),
            "{}: {ending}",
            build.name
        );
    }
}

#[test]
fn a_world_lets_a_program_end() {
    for (function, api, code) in [
        ("s_exit", "ExitProcess", 7),
        ("s_terminate", "AppPolicyGetProcessTerminationMethod", 8),
        ("s_exit_thread", "AppPolicyGetThreadInitializationType", 3),
        ("s_end_process", "NtTerminateProcess", 9),
        ("s_exit_process", "RtlExitUserProcess", 6),
    ] {
        for build in builds().iter().filter(|b| b.name.starts_with("world")) {
            let process = build.process();
            let options = EmulateOptions::new();
            let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
            let call = build
                .call(process.image(), function)
                .world(World::default());
            let run = env.call(&call, &options).unwrap();
            assert!(
                matches!(run.ending, ProbeEnding::Exited { code: c, .. } if c == code),
                "{} {function}: {:?}",
                build.name,
                run.ending
            );
            let answered = run.calls.iter().find(|call| call.name == api).unwrap();
            assert_eq!(answered.answered, CallModel::World);
            if code == 8 {
                assert_eq!(run.calls.last().unwrap().name, "TerminateProcess");
            }
        }
    }
}

/// Every answer about `dll`'s functions, as text.
fn answers(build: &Build) -> Vec<Emulated> {
    let process = build.process();
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    let names: Vec<&str> = if build.name.starts_with("writes") {
        vec!["w_authors"]
    } else {
        corpus()
            .iter()
            .map(|row| row.0)
            .chain(["d_forever"])
            .collect()
    };
    names
        .into_iter()
        .map(|function| {
            let call = build.call(process.image(), function);
            let first = env.call(&call, &options).unwrap();
            assert_eq!(first, env.call(&call, &options).unwrap(), "{function}");
            first
        })
        .collect()
}

const CHILD: &str = "RDEX_EMULATE_PILOT_CHILD";

#[test]
fn a_decryptor_called_again_gives_the_same_answer() {
    same_answers("a_decryptor_called_again_gives_the_same_answer", decryptors);
}

#[test]
fn a_writer_called_again_gives_the_same_answer() {
    same_answers("a_writer_called_again_gives_the_same_answer", writes);
}

/// Twice in one environment, in a new one, and in another process, which runs `test`.
fn same_answers<I: Iterator<Item = &'static Build>>(test: &str, builds: fn() -> I) {
    if let Some(dll) = std::env::var_os(CHILD) {
        let answers = format!("{:?}", answers(&Build::new(Path::new(&dll))));
        std::fs::write(Path::new(&dll).with_extension("answers"), answers).unwrap();
        return;
    }
    for build in builds() {
        let here = answers(build);
        assert_eq!(here, answers(build), "{}", build.name);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test])
            .env(CHILD, &build.dll)
            .status()
            .unwrap();
        assert!(status.success());
        let child = std::fs::read_to_string(build.dll.with_extension("answers")).unwrap();
        assert!(
            child == format!("{here:?}"),
            "{}: another process",
            build.name
        );
    }
}

/// The caller's own image: a file it changed, and a module of a dump.
#[test]
fn a_patched_file_and_a_dump_module_run_like_the_file() {
    // `d_xorkey`: an optimizer cannot fold its zero-terminated loop.
    let (function, text, _, cipher) = corpus().swap_remove(1);
    for build in decryptors() {
        let at = build.file.windows(cipher.len()).position(|w| w == cipher);
        let at = at.expect("the cipher is in the file");
        let mut patched = build.file.clone();
        patched[at] ^= b'S' ^ b's';
        let patched = Build {
            file: patched,
            name: String::new(),
            dll: PathBuf::new(),
            ..*build
        };
        let run = patched.run(function);
        assert_eq!(run.buffers[0][..text.len()], [b"s", &text[1..]].concat());

        let process = build.process();
        let image = process.image();
        let bytes = image.image().to_flat();
        let teb_va = 0x10_0000u64;
        let mut teb = vec![0; 0x3000];
        let own = if build.x64 { 0x30 } else { 0x18 };
        teb[own..own + 4].copy_from_slice(&(teb_va as u32).to_le_bytes());
        let mut context = synth_dump::context_x64(0, 0);
        if !build.x64 {
            context = vec![0; 0x2cc];
            context[..4].copy_from_slice(&0x1_0007u32.to_le_bytes());
        }
        let dump = synth_dump::Dump {
            x86: !build.x64,
            modules: vec![synth_dump::Module {
                path: "C:\\sample\\pilot.dll".to_string(),
                base: image.base(),
                size_of_image: bytes.len() as u32,
                time_date_stamp: 0,
                rsds: None,
            }],
            memory: vec![(teb_va, teb), (image.base(), bytes)],
            info: None,
            threads: Some(vec![synth_dump::Thread {
                id: 1,
                teb: teb_va,
                stack_start: 0,
                stack_len: 0,
                context,
            }]),
        };
        let loader = MinidumpLoader::load(
            dump.write(build.dll.parent().unwrap(), &format!("{}.dmp", build.name)),
        )
        .unwrap();
        let memory = rdex::ProcessTrait::create_memory(&loader).unwrap();
        let module = PeImage::from_mapped_memory(&*memory, image.base()).unwrap();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&loader, &module, &options).unwrap();
        let run = env.call(&build.call(&module, function), &options).unwrap();
        assert_eq!(run.ending, ProbeEnding::Returned);
        assert_eq!(run.buffers[0][..text.len()], text);
    }
}

/// The bytes of `[cipher, cipher + length)` that the byte at `va` was made from.
fn made_from(
    env: &mut EmulationEnvironment<'_>,
    call: &Call,
    va: u64,
    cipher: std::ops::Range<u64>,
) -> BTreeSet<u64> {
    let options = EmulateOptions::new();
    let mut reached = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::from([(Place::memory(va, 1), None)]);
    while let Some((place, before)) = queue.pop_front() {
        for origin in env.origin(call, place, before, &options).unwrap() {
            let record = match &origin.written {
                OriginWriter::Guest(record) => record,
                _ => {
                    if let Place::Memory { va, size, .. } = origin.place {
                        reached.extend((va..va + size).filter(|va| cipher.contains(va)));
                    }
                    continue;
                }
            };
            for input in &record.inputs {
                // Where the stack is says nothing about what is in it.
                let follow = !matches!(input.register, Reg::General(4 | 5) | Reg::Flags);
                if follow && seen.insert((record.step, input.register)) {
                    queue.push_back((Place::Register(input.register), Some(record.step)));
                }
            }
            for read in &record.accesses {
                if read.direction == remu64::AccessDirection::Read {
                    let from = Place::memory(read.address, read.data.len() as u64);
                    queue.push_back((from, Some(record.step)));
                }
            }
        }
    }
    reached
}

/// Asked again and again where a value came from, the door leads from a letter
/// of the text to its own byte of the cipher.
#[test]
fn a_letter_is_followed_back_to_its_byte_of_the_cipher() {
    for build in decryptors() {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        for (function, _, _, cipher) in corpus() {
            if !["d_xorkey", "d_runtimekey"].contains(&function) {
                continue;
            }
            let call = build.call(process.image(), function);
            let run = env.call(&call, &options).unwrap();
            let out = run
                .written
                .iter()
                .find(|w| matches!(w.region, WriteRegion::Buffer { .. }))
                .unwrap();
            let image = process.image().image().to_flat();
            let at = image.windows(cipher.len()).position(|w| w == cipher);
            let at = process.image().base() + at.unwrap() as u64;
            // Nobody wrote the cipher: that is one answer, not one for each byte.
            let place = Place::memory(at, cipher.len() as u64);
            let origins = env.origin(&call, place, None, &options).unwrap();
            assert_eq!(origins.iter().map(|o| o.place).collect::<Vec<_>>(), [place]);
            let n = 5;
            let from = made_from(&mut env, &call, out.va + n, at..at + cipher.len() as u64);
            assert_eq!(from, BTreeSet::from([at + n]), "{} {function}", build.name);
        }
    }
}

/// What each step is said to have read is what the steps before it left there,
/// and listing the steps changes nothing.
#[test]
fn the_steps_of_a_decryptor_fit_together() {
    let (steps, _) = steps_fit_together(decryptors());
    assert!(steps > 100_000);
}

#[test]
fn the_steps_of_a_writer_fit_together() {
    let (_, by_api) = steps_fit_together(writes());
    assert!(by_api > 10);
}

/// How many steps there were, and how many ranges an API wrote.
fn steps_fit_together(builds: impl Iterator<Item = &'static Build>) -> (usize, usize) {
    let (mut steps, mut by_api) = (0, 0);
    for build in builds {
        let process = build.process();
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let exports = read_pe_exports(process.image()).unwrap();
        let names = exports.iter().filter_map(|e| e.name.as_deref());
        for function in names {
            let mut call = build.call(process.image(), function);
            call.limits.max_steps = 20_000;
            let Ok(plain) = env.call(&call, &options) else {
                continue; // an exported variable
            };
            let all = Trace::of(0..u64::MAX).max(usize::MAX);
            let traced = env.trace(&call, &all, &options).unwrap();
            assert_eq!(traced.run, plain, "{} {function}", build.name);
            assert_eq!(traced.cut, 0);
            let mut counted = BTreeMap::new();
            let mut registers = BTreeMap::new();
            let mut memory: BTreeMap<u64, u8> = BTreeMap::new();
            let mut last = 0;
            for step in &traced.steps {
                *counted.entry(step.va).or_insert(0) += 1;
                if step.step != last + 1 || !step.completed {
                    // The API layer ran in between.
                    registers.clear();
                    memory.clear();
                }
                last = step.step;
                for input in &step.inputs {
                    let held = registers.insert(input.register, *input);
                    assert!(
                        held.is_none_or(|held| held == *input),
                        "{step:x?} {held:x?}"
                    );
                }
                for access in &step.accesses {
                    for (va, byte) in (access.address..).zip(&access.data) {
                        let held = memory.insert(va, *byte);
                        let read = access.direction == remu64::AccessDirection::Read;
                        assert!(!read || held.is_none_or(|held| held == *byte), "{step:x?}");
                    }
                }
                registers.extend(step.changed.iter().map(|now| (now.register, *now)));
            }
            assert_eq!(counted.into_iter().collect::<Vec<_>>(), plain.executed);
            assert_eq!(
                traced.steps.len() + plain.calls.len(),
                plain.steps as usize,
                "{} {function}",
                build.name
            );
            steps += traced.steps.len();
            for written in plain.written.iter().filter(|w| !w.freed) {
                let size = written.bytes.len().min(64) as u64;
                let place = Place::memory(written.va, size);
                for origin in env.origin(&call, place, None, &options).unwrap() {
                    let by = match origin.written {
                        OriginWriter::Api { step, .. } => {
                            by_api += 1;
                            assert!(plain.calls.iter().any(|call| call.step == step));
                            Author::Api
                        }
                        OriginWriter::Guest(_) => Author::Guest,
                        _ => panic!("nobody wrote {written:x?}"),
                    };
                    assert_eq!(by, written.by, "{} {function}: {written:x?}", build.name);
                }
            }
        }
    }
    println!("{steps} steps, {by_api} ranges written by an API");
    (steps, by_api)
}

#[test]
fn the_registry_is_asked_of_the_system_itself() {
    let keys = [
        "RtlFormatCurrentUserKeyPath",
        "NtOpenKey",
        "NtCreateKey",
        "NtOpenKeyEx",
        "NtQueryKey",
        "NtEnumerateKey",
        "NtFlushKey",
        "NtDeleteKey",
    ];
    for (_, run) in with_a_world("x_keys", &keys, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 1, 0, 1, 0x8000_001A]);
    }
}

#[test]
fn values_are_asked_of_the_system_itself() {
    let values = [
        "RtlFormatCurrentUserKeyPath",
        "NtSetValueKey",
        "NtQueryValueKey",
        "NtEnumerateValueKey",
        "NtDeleteValueKey",
    ];
    for (_, run) in with_a_world("x_values", &values, ProbeEnding::Returned) {
        let four = u32::from_le_bytes(*b"four");
        assert_eq!(numbers(&run), [0, 0, 0, four, 0, 18, 0, 0xC000_0034]);
    }
}

#[test]
fn a_file_is_asked_of_the_system_itself() {
    let apis = [
        "RtlDosPathNameToNtPathName_U",
        "NtCreateFile",
        "NtQueryInformationFile",
        "NtSetInformationFile",
        "NtQueryAttributesFile",
        "NtQueryFullAttributesFile",
        "NtFlushBuffersFile",
        "NtDeleteFile",
    ];
    for (_, run) in with_a_world("x_files", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 0, 5, 0, 0x20, 3]);
    }
}

#[test]
fn memory_is_shared_with_another_process() {
    let apis = [
        "CreateProcessA",
        "NtCreateSection",
        "NtMapViewOfSection",
        "NtUnmapViewOfSection",
    ];
    for (build, run) in with_a_world("x_shares", &apis, ProbeEnding::Returned) {
        let pay = u32::from_le_bytes(*b"payl");
        assert_eq!(numbers(&run), [0, 0, 0x2000, 0, 0, pay, 0, 1]);
        let process = &run.processes[0];
        let [(at, bytes)] = &process.written[..] else {
            panic!("{}: {:?}", build.name, process.written);
        };
        assert!(bytes.starts_with(b"payment\0"), "{}", build.name);
        assert_eq!(process.threads[0].va, *at, "{}", build.name);
    }
}

#[test]
fn a_program_installs_a_service() {
    let narrow = [
        "OpenSCManagerA",
        "CreateServiceA",
        "ChangeServiceConfig2A",
        "StartServiceA",
        "QueryServiceStatus",
        "ControlService",
        "DeleteService",
    ];
    for (_, run) in with_a_world("y_installs", &narrow, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 4, 1, 3, 1, 1]);
        assert_eq!(run.processes[0].command, "notepad.exe -k");
        let mut own = run.registry.iter().filter(|own| own.key.ends_with("\\own"));
        assert!(own.any(|own| own.name.as_deref() == Some("ImagePath") && !own.exists));
    }
}

#[test]
fn a_program_changes_its_service() {
    let wide = [
        "OpenSCManagerW",
        "CreateServiceW",
        "ChangeServiceConfig2W",
        "ChangeServiceConfigA",
        "ChangeServiceConfigW",
        "StartServiceW",
        "QueryServiceStatusEx",
        "QueryServiceConfigA",
        "QueryServiceConfigW",
    ];
    for (_, run) in with_a_world("y_changes", &wide, ProbeEnding::Returned) {
        let (s, x) = (u32::from(b's'), u32::from(b'x'));
        assert_eq!(numbers(&run), [1, 1, 1, 1, 1, 2 + s, x]);
        let path = |own: &&WorldRegistry| own.name.as_deref() == Some("ImagePath");
        let path = run.registry.iter().find(path).unwrap();
        let written = path.written.as_ref().unwrap();
        assert_eq!((written.0, written.1.len()), (2, 28));
    }
}

#[test]
fn a_program_looks_at_services() {
    let lists = [
        "OpenSCManagerA",
        "EnumServicesStatusExA",
        "EnumServicesStatusExW",
        "GetServiceKeyNameA",
        "GetServiceKeyNameW",
        "GetServiceDisplayNameA",
        "GetServiceDisplayNameW",
    ];
    for (_, run) in with_a_world("y_lists", &lists, ProbeEnding::Returned) {
        let v = u32::from(b'V');
        assert_eq!(numbers(&run), [0, 0, 1, 1, 0, 0, 1, v]);
    }
}

#[test]
fn a_program_is_no_service() {
    let is_none = [
        "StartServiceCtrlDispatcherA",
        "StartServiceCtrlDispatcherW",
        "RegisterServiceCtrlHandlerA",
        "RegisterServiceCtrlHandlerW",
        "RegisterServiceCtrlHandlerExA",
        "RegisterServiceCtrlHandlerExW",
        "SetServiceStatus",
    ];
    for (_, run) in with_a_world("y_is_none", &is_none, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [0, 1063, 0, 0, 0, 0, 0, 6]);
    }
}

#[test]
fn a_program_opens_others_as_a_click_does() {
    let apis = ["ShellExecuteExA", "ShellExecuteExW"];
    for (_, run) in with_a_world("y_opens", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 1, 1, 0, 2, 2]);
        assert_eq!(run.processes[0].command, "given.txt");
    }
}

#[test]
fn a_program_changes_the_clipboard() {
    let apis = [
        "OpenClipboard",
        "GetClipboardData",
        "EmptyClipboard",
        "SetClipboardData",
        "CloseClipboard",
    ];
    for (build, run) in with_a_world("z_pastes", &apis, ProbeEnding::Returned) {
        let copied = u32::from_le_bytes(*b"copi");
        assert_eq!(numbers(&run), [1, copied, 1, 1], "{}", build.name);
        assert_eq!(run.clipboard.as_deref(), Some("other"), "{}", build.name);
    }
}

#[test]
fn a_program_asks_what_the_clipboard_has() {
    let apis = [
        "OpenClipboard",
        "EnumClipboardFormats",
        "CountClipboardFormats",
        "IsClipboardFormatAvailable",
        "GetClipboardOwner",
        "GetClipboardSequenceNumber",
        "AddClipboardFormatListener",
        "RemoveClipboardFormatListener",
    ];
    for (_, run) in with_a_world("z_formats", &apis, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0xD10, 4, 1, 0, 1, 0, 0]);
        assert_eq!(run.clipboard, None);
    }
}

#[test]
fn a_program_listens_to_keys() {
    let listens = [
        "SetWindowsHookExA",
        "SetWindowsHookExW",
        "CallNextHookEx",
        "UnhookWindowsHookEx",
        "RegisterRawInputDevices",
        "GetRawInputData",
    ];
    for (_, run) in with_a_world("z_listens", &listens, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0, 1, 0, 1404, 1, u32::MAX]);
    }
}

#[test]
fn a_program_presses_keys() {
    let presses = ["SendInput", "keybd_event", "mouse_event", "BlockInput"];
    for (_, run) in with_a_world("z_presses", &presses, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [2, 0, 1]);
    }
}

#[test]
fn a_program_knows_what_keys_mean() {
    let names = [
        "GetKeyboardState",
        "MapVirtualKeyA",
        "MapVirtualKeyW",
        "GetKeyNameTextA",
        "GetKeyNameTextW",
        "VkKeyScanA",
        "VkKeyScanW",
    ];
    for (_, run) in with_a_world("z_names_keys", &names, ProbeEnding::Returned) {
        let enter = u32::from_le_bytes(*b"Ente");
        assert_eq!(
            numbers(&run),
            [0x1F, 0x41, 5, enter, 4, u32::from(b' '), 0x141, 0x131]
        );
    }
}

#[test]
fn a_program_asks_what_keys_type() {
    let types = [
        "GetKeyboardLayout",
        "ToUnicode",
        "ToAscii",
        "GetKeyboardLayoutList",
        "GetKeyboardLayoutNameA",
        "GetKeyboardLayoutNameW",
    ];
    let (a, mark, four) = (u32::from(b'A'), u32::from(b'!'), u32::from(b'4') + 1);
    for (_, run) in with_a_world("z_types", &types, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, a, 1, mark, 1, 1, four, four]);
    }
}

#[test]
fn a_program_asks_what_keys_type_with_a_layout() {
    let so = [
        "GetKeyboardLayout",
        "ToUnicodeEx",
        "ToAsciiEx",
        "MapVirtualKeyExA",
        "MapVirtualKeyExW",
        "VkKeyScanExA",
        "VkKeyScanExW",
    ];
    for (_, run) in with_a_world("z_types_so", &so, ProbeEnding::Returned) {
        assert_eq!(numbers(&run), [1, 0x61, 1, 0x31, 0x1E, 0x41, 0x141, 0x41]);
    }
}
