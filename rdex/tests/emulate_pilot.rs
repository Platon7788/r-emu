//! The decryptor pilot (openspec `emulate-call`, EMU-0): functions that
//! decrypt strings, run one by one, the text compared with the text that was
//! encrypted.
//!
//! The cipher bytes are made here, by encryptors written apart from the C
//! decryptors, and every x64 function is also run on the host CPU. So a wrong
//! answer is the emulator's and not the fixture's.

#![cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]

use rdex::PeProcess;
use rdex::function_probe::{
    ProbeAbi, ProbeArg, ProbeEnding, ProbeEnvironment, ProbeInput, ProbeLimits, probe_function,
};
use rdex::pe_exports::{PeExportTarget, read_pe_exports};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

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

fn build(dir: &Path, target: &str, flags: &[&str], name: &str) -> PathBuf {
    let tool = cc::windows_registry::find_tool(target, "cl.exe").expect("cl.exe");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/emulate_pilot/decryptors.c");
    let mut command = tool.to_command();
    let output = command
        .current_dir(dir)
        .args(["/nologo", "/LD", "/MT", "/W3", "/I."])
        .args(flags)
        .arg(source)
        .args([format!("/Fe{name}.dll"), format!("/Fo{name}.obj")])
        .output()
        .expect("cl.exe runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    dir.join(format!("{name}.dll"))
}

/// The function's answer on the host CPU.
fn native(dll: &Path, function: &str) -> u32 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut u8;
        fn GetProcAddress(module: *mut u8, name: *const u8) -> *const u8;
    }
    use std::os::windows::ffi::OsStrExt as _;
    let wide: Vec<u16> = dll.as_os_str().encode_wide().chain([0]).collect();
    let name = format!("{function}\0");
    unsafe {
        let module = LoadLibraryW(wide.as_ptr());
        assert!(!module.is_null(), "{}", dll.display());
        let address = GetProcAddress(module, name.as_ptr());
        assert!(!address.is_null(), "{function}");
        let function: extern "C" fn(*mut u8) -> u32 = std::mem::transmute(address);
        function([0u8; 256].as_mut_ptr())
    }
}

#[test]
fn each_decryptor_gives_the_text_that_was_encrypted() {
    let dir = std::env::temp_dir().join(format!("emu-pilot-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("data.h"), header()).unwrap();
    let x64 = "x86_64-pc-windows-msvc";
    let x86 = "i686-pc-windows-msvc";
    let mut table = Vec::new();
    let mut wrong = Vec::new();
    for (name, target, flags) in [
        ("x64-od", x64, &["/Od"][..]),
        ("x64-o2", x64, &["/O2"]),
        ("x86-od", x86, &["/Od", "/arch:IA32"]),
        ("x86-o2", x86, &["/O2", "/arch:IA32"]),
    ] {
        let dll = build(&dir, target, flags, name);
        let file = std::fs::read(&dll).unwrap();
        let process = PeProcess::from_bytes("pilot.dll", &file).unwrap();
        let image = process.image();
        let exports = read_pe_exports(image).unwrap();
        let mut env = ProbeEnvironment::new(&process, image).unwrap();
        let mut functions: Vec<(&str, Option<u32>)> = corpus()
            .iter()
            .map(|(function, text, ..)| (*function, Some(fnv(text))))
            .collect();
        functions.extend([("d_unknown", None), ("d_forever", None)]);
        for (function, expected) in functions {
            if let Some(expected) = expected
                && target == x64
            {
                assert_eq!(
                    native(&dll, function),
                    expected,
                    "{name} {function}: the fixture"
                );
            }
            let rva = exports
                .iter()
                .find(|e| e.name.as_deref() == Some(function))
                .map(|e| match e.target {
                    PeExportTarget::Address { rva } => rva,
                    _ => panic!("{function} is forwarded"),
                })
                .unwrap_or_else(|| panic!("{function} is not exported"));
            let abi = if target == x64 {
                ProbeAbi::Win64
            } else {
                ProbeAbi::Cdecl
            };
            let mut limits = ProbeLimits::default();
            limits.max_steps = 200_000;
            let input = ProbeInput::new(image.base() + u64::from(rva), abi)
                .with_args(vec![ProbeArg::Sentinel])
                .with_limits(limits);
            let report = probe_function(&mut env, &input).unwrap();
            let sum = report.regs_after.gpr[0] as u32;
            let verdict = match (&report.ending, expected) {
                (ProbeEnding::Returned, Some(expected)) if sum == expected => "right".to_string(),
                (ProbeEnding::Returned, _) => format!("WRONG TEXT ({sum:#x})"),
                (ending, _) => format!("{ending:?}"),
            };
            if verdict.starts_with("WRONG") {
                wrong.push(format!("{name} {function}"));
            }
            table.push(format!(
                "{name} {function:13} {:6} steps  {verdict}",
                report.steps
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    println!("{}", table.join("\n"));
    assert!(wrong.is_empty(), "wrong text: {wrong:?}");
}
