//! `cargo xtask demangle-witness`: the compiler witness for the MSVC
//! demangler's meaning (task DEMANGLE-UNDNAME, phase B fix round 2).
//!
//! Controller ruling (2026-09-29): a meaning verdict comes from a compiler
//! witness, and dbghelp judges spelling only. This command compiles
//! `vendor/undname/tests/witness/declarations.cpp` with `cl.exe`, reads the
//! manglings back with `dumpbin /symbols`, and writes
//! `vendor/undname/tests/witness/cl.tsv`: `mangled \t meaning \t declaration`
//! per line, the meaning being the `//` comment of the declaration whose name
//! the mangling carries. `tests/compiler_witness.rs` holds the crate to that
//! file with no compiler at run time. Off-line and Windows-only, not a gate
//! step; `CL_EXE` names a `cl.exe` (its `dumpbin.exe` beside it), otherwise
//! the newest one `vswhere` finds.

use crate::util::workspace_root;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const DECLARATIONS: &str = "vendor/undname/tests/witness/declarations.cpp";
const OUTPUT: &str = "vendor/undname/tests/witness/cl.tsv";

/// One declaration of `declarations.cpp`: the declared name, the source
/// line, and the meaning after its `//`.
#[derive(Debug, PartialEq, Eq)]
struct Declaration {
    name: String,
    source: String,
    meaning: String,
}

/// The declarations of `text`: every line that is code followed by a `//`
/// meaning. A line of code with no meaning (a template's definition) is
/// compiled but witnesses nothing; an `extern` line must carry a meaning.
fn declarations(text: &str) -> Result<Vec<Declaration>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let Some((source, meaning)) = line.split_once("//") else {
            if line.starts_with("extern ") {
                return Err(format!("declarations.cpp:{}: no `// meaning`", i + 1));
            }
            continue;
        };
        let source = source.trim();
        // The declared name: the last identifier before an initialiser or a
        // parameter list (`p1` in `const int* p1 = 0`, `f19` in
        // `int* volatile f19() {...}`, `v21` in `int T21<...>::v21 = 0`).
        let before_init = source.split(['=', '(']).next().unwrap_or(source).trim();
        let name = before_init
            .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
            .next()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| format!("declarations.cpp:{}: no declared name", i + 1))?;
        // Task DEMANGLE-SIG: one definition can emit two symbols of one
        // name, a virtual function and its adjustor thunk; a second meaning
        // after ` // ` is the thunk's (it begins `[thunk]:`).
        for meaning in meaning.split(" // ") {
            out.push(Declaration {
                name: name.to_string(),
                source: source.to_string(),
                meaning: meaning.trim().to_string(),
            });
        }
    }
    Ok(out)
}

/// The external symbols defined in `dumpbin /symbols` output that are MSVC
/// names.
fn mangled_symbols(dump: &str) -> Vec<String> {
    dump.lines()
        // Defined here: a referenced one (`UNDEF`) may share a defined one's
        // leading name (`B29::h29` beside `D29::h29`).
        .filter(|l| l.contains("External") && !l.contains("UNDEF"))
        .filter_map(|l| l.split('|').nth(1))
        .filter_map(|rest| rest.split_whitespace().next())
        .filter(|s| s.starts_with('?'))
        .map(str::to_string)
        .collect()
}

/// The name a variable's mangling carries: `?p1@@3PEBHEB` -> `p1`.
fn mangled_name_of(mangled: &str) -> Option<&str> {
    mangled.strip_prefix('?')?.split('@').next()
}

/// Whether a function's mangling is a thunk's: its function class, after
/// the name's `@@`, is an adjustor's (`G`, `H`, `O`, `P`, `W`, `X`) or a
/// vtordisp's (`$`).
fn is_thunk(mangled: &str) -> bool {
    mangled
        .split_once("@@")
        .and_then(|(_, rest)| rest.bytes().next())
        .is_some_and(|c| b"GHOPWX$".contains(&c))
}

/// `cl.tsv`'s text: the witness, one declaration per line, in the order of
/// `declarations.cpp`; an error names a declaration the object file lacks.
fn witness(decls: &[Declaration], symbols: &[String], compiler: &str) -> Result<String, String> {
    let mut out = format!(
        "# mangled\tmeaning\tdeclaration: written by `cargo xtask demangle-witness` from declarations.cpp, compiled by {compiler}\n"
    );
    for d in decls {
        let thunk = d.meaning.starts_with("[thunk]:");
        let mangled = symbols
            .iter()
            .find(|s| mangled_name_of(s) == Some(d.name.as_str()) && is_thunk(s) == thunk)
            .ok_or_else(|| format!("the object file has no symbol for `{}`", d.source))?;
        out.push_str(&format!("{mangled}\t{}\t{}\n", d.meaning, d.source));
    }
    Ok(out)
}

fn find_cl() -> Result<PathBuf, String> {
    if let Some(explicit) = std::env::var_os("CL_EXE") {
        return Ok(PathBuf::from(explicit));
    }
    let vswhere =
        Path::new(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe");
    let out = Command::new(vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-find",
            r"VC\Tools\MSVC\**\bin\Hostx64\x64\cl.exe",
        ])
        .output()
        .map_err(|e| format!("{}: {e}; set CL_EXE", vswhere.display()))?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .max()
        .map(PathBuf::from)
        .ok_or_else(|| "vswhere found no cl.exe; set CL_EXE".to_string())
}

pub(crate) fn run_demangle_witness(args: &[String]) -> ExitCode {
    if !args.is_empty() {
        eprintln!("xtask: `demangle-witness` takes no arguments, got {args:?}");
        return ExitCode::from(2);
    }
    match generate() {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xtask demangle-witness: {e}");
            ExitCode::from(1)
        }
    }
}

fn generate() -> Result<String, String> {
    let root = workspace_root();
    let text = std::fs::read_to_string(root.join(DECLARATIONS))
        .map_err(|e| format!("{DECLARATIONS}: {e}"))?;
    let decls = declarations(&text)?;
    let cl = find_cl()?;
    let dumpbin = cl.with_file_name("dumpbin.exe");
    let scratch = std::env::temp_dir().join(format!("xtask-witness-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
    let compiled = Command::new(&cl)
        .current_dir(&scratch)
        .args(["/nologo", "/c", "/Fowitness.obj"])
        .arg(root.join(DECLARATIONS))
        .output()
        .map_err(|e| format!("{}: {e}", cl.display()))?;
    if !compiled.status.success() {
        return Err(format!(
            "{} failed: {}",
            cl.display(),
            String::from_utf8_lossy(&compiled.stdout)
        ));
    }
    let dump = Command::new(&dumpbin)
        .current_dir(&scratch)
        .args(["/nologo", "/symbols", "witness.obj"])
        .output()
        .map_err(|e| format!("{}: {e}", dumpbin.display()))?;
    let _ = std::fs::remove_dir_all(&scratch);
    let symbols = mangled_symbols(&String::from_utf8_lossy(&dump.stdout));
    let version = cl
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .map_or_else(
            || "cl.exe".to_string(),
            |v| format!("cl.exe {}", v.to_string_lossy()),
        );
    let out = witness(&decls, &symbols, &version)?;
    std::fs::write(root.join(OUTPUT), &out).map_err(|e| format!("{OUTPUT}: {e}"))?;
    Ok(format!(
        "{OUTPUT}: {} witnessed declarations ({version})",
        decls.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::steps::GATE;

    #[test]
    fn a_declaration_line_gives_its_name_and_meaning() {
        let d = declarations("// comment\nextern int* const p2 = 0; // int * const p2\n").unwrap();
        assert_eq!(
            d,
            vec![Declaration {
                name: "p2".into(),
                source: "extern int* const p2 = 0;".into(),
                meaning: "int * const p2".into(),
            }]
        );
        assert!(
            declarations("extern int x = 0;\n").is_err(),
            "a declaration without a meaning"
        );
    }

    #[test]
    fn dumpbin_symbols_are_read_and_matched_by_name() {
        // dumpbin pads its columns with runs of blanks; one blank each here.
        let dump = "008 00000000 SECT3 notype External | ?p1@@3PEBHEB (int const * const p1)\n00B 00000000 SECT4 notype Static | .bss\n";
        let symbols = mangled_symbols(dump);
        assert_eq!(symbols, vec!["?p1@@3PEBHEB".to_string()]);
        let decls = declarations("extern const int* p1 = 0; // int const * p1\n").unwrap();
        let out = witness(&decls, &symbols, "cl.exe test").unwrap();
        assert!(
            out.ends_with("?p1@@3PEBHEB\tint const * p1\textern const int* p1 = 0;\n"),
            "{out}"
        );
        let missing = declarations("extern int* p9 = 0; // int * p9\n").unwrap();
        assert!(witness(&missing, &symbols, "x").is_err());
    }

    /// Task DEMANGLE-SIG: a virtual function and its adjustor thunk, one
    /// definition, two meanings, matched each to its own symbol.
    #[test]
    fn a_second_meaning_is_the_thunks() {
        let decls = declarations(
            "void D::h() {} // public: virtual void __cdecl D::h(void) // [thunk]:public: virtual void __cdecl D::h`adjustor{8}' (void)\n",
        )
        .unwrap();
        assert_eq!(decls.len(), 2);
        assert!(decls.iter().all(|d| d.name == "h"));
        let symbols = vec!["?h@D@@W7EAAXXZ".to_string(), "?h@D@@UEAAXXZ".to_string()];
        let out = witness(&decls, &symbols, "x").unwrap();
        let lines: Vec<&str> = out.lines().skip(1).collect();
        assert!(lines[0].starts_with("?h@D@@UEAAXXZ\tpublic:"), "{out}");
        assert!(lines[1].starts_with("?h@D@@W7EAAXXZ\t[thunk]:"), "{out}");
        assert!(is_thunk("?f@D@@$4PPPPPPPM@A@EAAXXZ"));
        assert!(!is_thunk("?p1@@3PEBHEB") && !is_thunk("?f@@YAXXZ"));
    }

    #[test]
    fn demangle_witness_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "demangle-witness"),
            "the witness needs cl.exe; the gate reads its committed output instead"
        );
    }
}
