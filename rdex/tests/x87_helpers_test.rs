//! The x87 helpers of the C runtime: found by name and without names in a
//! program built here, and in the system's 32-bit libraries.
//!
//! The linker's map is the truth about the program. What the helpers do was
//! measured on the processor on 2026-12-04, by calling the libraries' own.

#![cfg(all(windows, target_arch = "x86_64"))]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use rdex::crt_helpers::{
    CrtHelperOptions, HelperBody, X87Effect, X87Function, X87Helper, X87Role, crt_helpers,
};
use rdex::function_map::FunctionMap;
use rdex::parsed_image::ParsedImage;
use rdex::pe_image::PeImage;

fn helpers(file: &Path, options: &CrtHelperOptions) -> Vec<X87Helper> {
    let file = std::fs::read(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let image = PeImage::load(&file).unwrap();
    let parsed = ParsedImage::new(&image);
    let map = FunctionMap::of_parsed(&parsed, None);
    let all = crt_helpers(&parsed, &map, options).unwrap();
    assert!(all.partial.is_empty(), "{:?}", all.partial);
    all.x87
}

fn rva(helper: &X87Helper) -> u32 {
    match helper.body {
        HelperBody::InImage { rva, .. } => rva,
        _ => panic!("{helper:?}"),
    }
}

/// What the compiler calls, and what each is.
const CALLED: [(&str, &str); 16] = [
    ("__ftol2_sse", "ToInteger { bits: 32, signed: true }"),
    ("__ftol2", "ToInteger { bits: 64, signed: true }"),
    ("__ftoul2_legacy", "ToInteger { bits: 64, signed: false }"),
    ("__CIpow", "Math(Pow)"),
    ("__CIsqrt", "Math(Sqrt)"),
    ("__CIatan2", "Math(Atan2)"),
    ("__CIfmod", "Math(Fmod)"),
    ("__CIsin", "Math(Sin)"),
    ("__CIcos", "Math(Cos)"),
    ("__CItan", "Math(Tan)"),
    ("__CIexp", "Math(Exp)"),
    ("__CIlog", "Math(Log)"),
    ("__CIlog10", "Math(Log10)"),
    ("__CIasin", "Math(Asin)"),
    ("__CIacos", "Math(Acos)"),
    ("__CIatan", "Math(Atan)"),
];

#[test]
fn a_static_programs_helpers_are_found_with_and_without_names() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("x87-helpers");
    std::fs::create_dir_all(&dir).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/x87_helpers/calls.c");
    let output = cc::windows_registry::find_tool("i686-pc-windows-msvc", "cl.exe")
        .expect("cl.exe")
        .to_command()
        .current_dir(&dir)
        .args(["/nologo", "/W3", "/O2", "/MT", "/arch:IA32", "/Fecalls.exe"])
        .arg(source)
        .args(["/link", "/MAP:calls.map", "/INCREMENTAL:NO"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    // ` 0001:00000190       __ftol2_sse       00401190 f   LIBCMT:ftol2.obj`
    let map = std::fs::read_to_string(dir.join("calls.map")).unwrap();
    let symbols: BTreeMap<u64, String> = map
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace().skip(1);
            let name = words.next().filter(|n| n.starts_with("__"))?;
            Some((u64::from_str_radix(words.next()?, 16).ok()?, name.into()))
        })
        .collect();

    let blind = CrtHelperOptions::new().ignore_image_names(true);
    let resolve = symbols.clone();
    let named = blind
        .clone()
        .with_symbols(Arc::new(move |va| resolve.get(&va).cloned()));
    for options in [&blind, &named] {
        let found = helpers(&dir.join("calls.exe"), options);
        for helper in &found {
            assert!(
                matches!(helper.effect, X87Effect::Observed(_)),
                "{helper:?}"
            );
        }
        for (name, role) in CALLED {
            let va = symbols.iter().find(|(_, n)| *n == name).unwrap().0;
            let roles: Vec<String> = found
                .iter()
                .filter(|h| 0x40_0000 + u64::from(rva(h)) == *va)
                .map(|h| format!("{:?}", h.role))
                .collect();
            assert_eq!(roles, [role], "{name}");
        }
    }

    // A name that lies is refuted, and so are swapped arguments: `fmod` and
    // `atan2` differ from `pow` on the same operands.
    for (real, claimed) in [
        ("__CIsin", "__CIcos"),
        ("__CIfmod", "__CIpow"),
        ("__ftol2", "__ftoul2"),
        ("__CIpow", "__ftol2"),
    ] {
        let at = *symbols.iter().find(|(_, n)| *n == real).unwrap().0;
        let lying = blind
            .clone()
            .with_symbols(Arc::new(move |va| (va == at).then(|| claimed.into())));
        let found = helpers(&dir.join("calls.exe"), &lying);
        let helper = found.iter().find(|h| 0x40_0000 + u64::from(rva(h)) == at);
        let effect = &helper.unwrap().effect;
        assert!(
            matches!(effect, X87Effect::Refuted { .. }),
            "{real}: {effect:?}"
        );
    }
}

#[test]
fn the_systems_libraries_do_what_was_measured() {
    let library = |name: &'static str| {
        let found = helpers(
            &Path::new("C:/Windows/SysWOW64").join(name),
            &CrtHelperOptions::new(),
        );
        for helper in &found {
            let refuted = matches!(helper.effect, X87Effect::Refuted { .. });
            assert!(!refuted, "{name}: {helper:?}");
        }
        move |wanted: &str| {
            let helper = found.iter().find(|h| {
                format!("{:?}", h.identity.decided_by).contains(&format!("\"{wanted}\""))
            });
            let helper = helper.unwrap_or_else(|| panic!("{name}: no {wanted}"));
            match helper.effect {
                X87Effect::Observed(seen) => (helper.role, seen),
                _ => panic!("{name}: {helper:?}"),
            }
        }
    };
    let (msvcrt, ntdll) = (library("msvcrt.dll"), library("ntdll.dll"));
    const INDEFINITE: Option<u64> = Some(1 << 63);
    for find in [&msvcrt as &dyn Fn(&str) -> _, &ntdll] {
        let (role, pow) = find("_CIpow");
        assert_eq!(role, X87Role::Math(X87Function::Pow));
        assert_eq!((role.pops(), role.pushes(), pow.nan), (2, 1, None));
        let (role, ftol) = find("_ftol");
        assert_eq!((role.pops(), role.pushes()), (1, 0));
        assert_eq!((ftol.nan, ftol.overflow), (INDEFINITE, INDEFINITE));
        // It returns in edx:eax and leaves ecx alone.
        assert_eq!(ftol.clobbered.names(false), ["eax", "edx"]);
    }
    // msvcrt's returns 0x80000000 on a processor with SSE2 and 0 without:
    // neither is promised. ntdll's has one way.
    assert_eq!(msvcrt("_ftol2_sse").1.nan, None);
    assert_eq!(ntdll("_ftol2_sse").1.nan, Some(0));
}
