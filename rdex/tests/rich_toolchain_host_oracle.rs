//! The Rich header's toolchain passport held to the tools that wrote it
//! (task R-RICH, `openspec/changes/rdex-kuna-gaps/design.md`).
//!
//! # The truth
//!
//! Every MSVC toolset installed beside the one `cc::windows_registry`
//! finds (`VC\Tools\MSVC\*`, enumerated, not listed by hand) is set up with
//! its own `vcvarsall.bat <arch> -vcvars_ver=<folder>`, at both widths, and
//! builds the inputs under `rich_toolchain/`, each linked alone the way the
//! R-RICH probe did:
//!
//! | image | input | the entry it must carry, at whose build |
//! |---|---|---|
//! | `c.exe` | `hello.c` | `CCompiler`, `cl`'s |
//! | `cpp.exe` | `hello.cpp` | `CppCompiler`, `cl`'s |
//! | `asm.exe` | `a64.asm`/`a86.asm` (`ml64`/`ml`) + `m.c` | `Masm`, the assembler's |
//! | `res.exe` | `r.rc` (`rc`, then `cvtres` inside `link`) + `hello.c` | `ResourceConverter`, `cvtres`'s |
//! | `imp.exe` | `my.def` (`lib /def`) + `u.c` | `ImportLibrary`, `lib`'s |
//! | `cnoref.exe`, `inoref.exe` | `c.exe`'s and `imp.exe`'s, linked `/OPT:NOREF` | as theirs |
//!
//! and every image carries one `Linker` entry at `link`'s build, which
//! [`RichHeader::linker`] must return. Each tool's version is read off its
//! own banner, whose words are localised (Russian on the host this was
//! written on), so only the `NN.NN.NNNNN` number is read and a `(` after
//! it marks a preview. A preview toolset's `cl` and `link` carry the mark
//! and its `ml` and `cvtres` do not (14.53), so the toolset's mark is
//! `link`'s, held equal to `cl`'s. The expected [`MsvcBuild`] is made from the banner
//! and the toolset folder, never from rdex's table: a table row that maps
//! a build to the wrong toolset is red here (the red control in the task's
//! record), and a buildable toolset whose build the table does not know is
//! red naming that build, never a silent `None`.
//!
//! The `0x0001` entry's count is compared with the number of imported
//! functions rdex's import reader lists. It is the imports the linker
//! resolved, not the ones the image keeps: equal under `/OPT:NOREF`, no
//! fewer after `/OPT:REF`, the same with and without it, and one more for
//! `myfn`. (The first draft of this test compared it with the `/OPT:REF`
//! image's table and was red by 15 to 16 on every toolset.) Every entry of
//! an MSVC-only image must have a named kind.
//!
//! A toolset folder with no `bin\` (14.50.35717 on the host this was
//! written on: an ATL/MFC-only remnant) cannot build anything and is
//! skipped by name.
//!
//! # clang-cl
//!
//! The clang-cl [`cxx_fixture::discover_clang_cl`] finds (`RDEX_CLANG_CL`,
//! else `PATH`, else the stock LLVM) compiles `hello.c` at both widths
//! against MSVC [`cxx_fixture::CLANG_CL_MSVC_TOOLSET`], and the object is
//! linked by `link.exe` and by the `lld-link.exe` beside that clang-cl.
//! What was measured, and is asserted as the fact it is:
//! - `link.exe` writes a Rich header, whose linker is the `0x0102` entry at
//!   `link`'s build, and counts the clang object as one entry `0x0000` at
//!   build 0 (`Unknown`): clang-cl writes no `@comp.id`, so it contributes
//!   no compiler entry;
//! - `lld-link` writes no Rich header at all, for a clang object and for an
//!   MSVC one alike.
//!
//! # The strict gate
//!
//! A host without MSVC, or without the clang-cl, skips quietly, unless
//! `RDEX_REQUIRE_TOOLCHAIN_ORACLE=1`, which `cargo xtask gate` sets: then
//! the skip is a failure naming the variable.

#![cfg(windows)]

const STRICT: &str = "RDEX_REQUIRE_TOOLCHAIN_ORACLE";

/// The cache root under `CARGO_TARGET_TMPDIR`: a build per toolset and
/// width, published whole through `shared_tmp`.
const CACHE_ROOT: &str = "rich-toolchain";

/// Bumped when the build steps change, so an old cache is not answered.
const RECIPE: &str = "r-rich-2";

mod cxx_fixture;
mod shared_tmp;

use rdex::pe_image::PeImage;
use rdex::pe_imports::read_pe_imports;
use rdex::pe_rich::{MsvcBuild, RichEntry, RichHeader, RichToolKind, read_rich_header};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The skip, or under [`STRICT`] the failure.
fn unavailable(reason: &str) {
    let strict = std::env::var(STRICT).as_deref() == Ok("1");
    assert!(
        !strict,
        "{STRICT}=1 but {reason}; the toolchain comparisons did not run, so the test verified nothing"
    );
    eprintln!("skipping the toolchain oracle: {reason}");
}

// ===========================================================================
// Finding the toolsets
// ===========================================================================

/// The `VC\Tools\MSVC` directory of the Visual Studio install
/// `cc::windows_registry` finds, and that install's `vcvarsall.bat`.
fn msvc_install() -> Result<(PathBuf, PathBuf), String> {
    let tool = cc::windows_registry::find_tool("x86_64-pc-windows-msvc", "cl.exe")
        .ok_or("cc::windows_registry::find_tool found no Visual Studio with the C++ toolset")?;
    let toolset = tool
        .path()
        .ancestors()
        .find(|dir| {
            dir.parent()
                .and_then(Path::file_name)
                .is_some_and(|name| name.eq_ignore_ascii_case("MSVC"))
        })
        .ok_or_else(|| {
            format!(
                "find_tool's cl.exe {} is not under a VC\\Tools\\MSVC\\<version> directory, so the toolsets beside it cannot be listed",
                tool.path().display()
            )
        })?;
    let root = toolset.parent().expect("a child of MSVC").to_path_buf();
    // `<install>\VC\Tools\MSVC`: three levels up is the install.
    let install = root
        .ancestors()
        .nth(3)
        .ok_or_else(|| format!("{} has no install directory above it", root.display()))?;
    let vcvarsall = install
        .join("VC")
        .join("Auxiliary")
        .join("Build")
        .join("vcvarsall.bat");
    if !vcvarsall.is_file() {
        return Err(format!("{} does not exist", vcvarsall.display()));
    }
    Ok((root, vcvarsall))
}

/// The toolset folders under `root`, oldest first.
fn toolset_folders(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .unwrap_or_else(|error| panic!("listing {}: {error}", root.display()))
        .map(|entry| entry.unwrap_or_else(|error| panic!("listing {}: {error}", root.display())))
        .filter(|entry| entry.path().is_dir())
        .map(|entry| {
            entry
                .file_name()
                .into_string()
                .unwrap_or_else(|name| panic!("a toolset folder named {name:?}"))
        })
        .collect();
    names.sort_by_key(|name| version_key(name));
    names
}

fn version_key(name: &str) -> Vec<u64> {
    name.split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

/// A width: the name the test prints, `vcvarsall`'s argument (x64 host
/// tools for both, so the tools live in `bin\Hostx64\<dir>`), and that
/// directory.
#[derive(Clone, Copy)]
struct Width {
    name: &'static str,
    vcvars: &'static str,
    bin: &'static str,
}

const WIDTHS: [Width; 2] = [
    Width {
        name: "x64",
        vcvars: "x64",
        bin: "x64",
    },
    Width {
        name: "x86",
        vcvars: "x64_x86",
        bin: "x86",
    },
];

/// The environment `vcvarsall.bat <arch> -vcvars_ver=<version>` leaves, read
/// through `set` in the same `cmd`. `/u` makes `set` write UTF-16, so a path
/// outside the console's code page arrives intact.
fn vcvars_environment(
    vcvarsall: &Path,
    width: Width,
    version: &str,
) -> Result<Vec<(OsString, OsString)>, String> {
    use std::os::windows::process::CommandExt;
    let script = format!(
        "\"\"{}\" {} -vcvars_ver={version} >nul 2>&1 & set\"",
        vcvarsall.display(),
        width.vcvars
    );
    let output = Command::new("cmd")
        .raw_arg("/d /u /s /c")
        .raw_arg(&script)
        .output()
        .map_err(|error| format!("running cmd for vcvarsall: {error}"))?;
    let units: Vec<u16> = output
        .stdout
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let text = String::from_utf16_lossy(&units);
    let env: Vec<(OsString, OsString)> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| !key.is_empty())
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
    let chosen = env
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("VCToolsVersion"))
        .map(|(_, value)| value.to_string_lossy().trim().to_string());
    if chosen.as_deref() != Some(version) {
        return Err(format!(
            "vcvarsall {} -vcvars_ver={version} set VCToolsVersion to {chosen:?}, not the toolset asked for",
            width.vcvars
        ));
    }
    Ok(env)
}

/// `name` on the `PATH` of `env`.
fn on_path(env: &[(OsString, OsString)], name: &str) -> Result<PathBuf, String> {
    let path = env
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .map(|(_, value)| value.clone())
        .ok_or("the environment has no PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| format!("no {name} on the toolset environment's PATH"))
}

// ===========================================================================
// Banners
// ===========================================================================

/// A tool's version as its banner prints it: `19.44.35230` for `cl`,
/// `14.44.35230.0` for the others, and whether a `(…)` follows the number
/// (`(PREVIEW)`, `(ПРЕДВАРИТЕЛЬНАЯ ВЕРСИЯ)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ToolVersion {
    major: u32,
    minor: u32,
    build: u32,
    preview: bool,
}

/// The first `major.minor.build[.rev]` number in `line` whose major is
/// `major`, read as numbers only: the words around it are localised.
fn parse_version(line: &str, major: u32) -> Option<ToolVersion> {
    let mut offset = 0;
    for word in line.split_whitespace() {
        let at = offset + line[offset..].find(word).expect("a word of the line");
        offset = at + word.len();
        let parts: Vec<&str> = word.split('.').collect();
        if !(3..=4).contains(&parts.len())
            || !parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let numbers: Vec<u32> = parts
            .iter()
            .map(|p| p.parse().unwrap_or(u32::MAX))
            .collect();
        if numbers[0] != major {
            continue;
        }
        return Some(ToolVersion {
            major: numbers[0],
            minor: numbers[1],
            build: numbers[2],
            preview: line[offset..].contains('('),
        });
    }
    None
}

/// The tools whose banners are read: the name the record uses, the
/// executable, its arguments, and the major its version starts with.
fn banner_tools(width: Width) -> [(&'static str, &'static str, &'static [&'static str], u32); 5] {
    [
        ("cl", "cl.exe", &[], 19),
        ("link", "link.exe", &[], 14),
        (
            "ml",
            if width.name == "x64" {
                "ml64.exe"
            } else {
                "ml.exe"
            },
            &[],
            14,
        ),
        ("lib", "lib.exe", &[], 14),
        ("cvtres", "cvtres.exe", &["/?"], 14),
    ]
}

/// The line of `program`'s output that carries its version.
fn banner_line(
    program: &Path,
    args: &[&str],
    env: &[(OsString, OsString)],
    major: u32,
) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .output()
        .map_err(|error| format!("running {}: {error}", program.display()))?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    text.lines()
        .find(|line| parse_version(line, major).is_some())
        .map(|line| line.trim().to_string())
        .ok_or_else(|| {
            format!(
                "{} printed no {major}.NN.NNNNN version: {}",
                program.display(),
                text.trim()
            )
        })
}

// ===========================================================================
// The cached build
// ===========================================================================

/// The file every finished build writes last: one `tool<TAB>line` per
/// banner. A build directory without it is not a build.
const RECORD: &str = "banners.txt";

/// `dir` (under [`CACHE_ROOT`]) holding a whole build, building it with
/// `build` into a staging directory when the cache has none. `build` writes
/// its outputs and returns the record's text.
fn cached_build(
    dir_name: &str,
    build: impl FnOnce(&Path) -> Result<String, String>,
) -> Result<PathBuf, String> {
    let cache = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(CACHE_ROOT)
        .join(dir_name);
    if cache.join(RECORD).is_file() {
        return Ok(cache);
    }
    std::fs::create_dir_all(cache.parent().expect("under the root"))
        .map_err(|error| format!("creating the cache root: {error}"))?;
    let staged = shared_tmp::staging(&cache)?;
    let record = build(&staged)?;
    std::fs::write(staged.join(RECORD), record)
        .map_err(|error| format!("writing {}: {error}", staged.join(RECORD).display()))?;
    let published = shared_tmp::publish(&staged, &cache, RECORD)?;
    Ok(published
        .parent()
        .expect("a file in a directory")
        .to_path_buf())
}

/// The record's `tool -> banner line`.
fn read_record(dir: &Path) -> BTreeMap<String, String> {
    let path = dir.join(RECORD);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()))
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(tool, line)| (tool.to_string(), line.to_string()))
        .collect()
}

/// A short digest over `parts`, for a cache directory's name.
fn digest(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A checked-in input of this oracle.
fn source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("rich_toolchain")
        .join(name)
}

const SOURCES: &[&str] = &[
    "hello.c",
    "hello.cpp",
    "m.c",
    "u.c",
    "a64.asm",
    "a86.asm",
    "my.def",
    "r.rc",
];

/// The sources' bytes, for a cache key.
fn sources_key() -> Vec<u8> {
    let mut all = Vec::new();
    for name in SOURCES {
        let path = source(name);
        all.extend_from_slice(name.as_bytes());
        all.extend(
            std::fs::read(&path)
                .unwrap_or_else(|error| panic!("reading {}: {error}", path.display())),
        );
    }
    all
}

/// The length and modification time of each tool executable in `bin`, for a
/// cache key: a toolset updated in place is rebuilt.
fn tools_key(bin: &Path, names: &[&str]) -> Result<Vec<u8>, String> {
    let mut key = Vec::new();
    for name in names {
        let path = bin.join(name);
        let meta =
            std::fs::metadata(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let modified = meta
            .modified()
            .map_err(|error| format!("{}: {error}", path.display()))?
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        key.extend_from_slice(name.as_bytes());
        key.extend_from_slice(&meta.len().to_le_bytes());
        key.extend_from_slice(&modified.to_le_bytes());
    }
    Ok(key)
}

/// Run one build step in `dir`; a failure carries the command and what the
/// tool printed.
fn run(
    dir: &Path,
    env: &[(OsString, OsString)],
    program: &Path,
    args: &[&str],
) -> Result<(), String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(dir)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .output()
        .map_err(|error| format!("running {}: {error}", program.display()))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "`{} {}` in {} failed ({}): {}{}",
        program.display(),
        args.join(" "),
        dir.display(),
        output.status,
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn path_arg(name: &str) -> String {
    source(name).display().to_string()
}

/// Build the five images of the module doc's table with toolset `version`
/// at `width`, cached.
fn build_msvc_set(
    root: &Path,
    vcvarsall: &Path,
    version: &str,
    width: Width,
) -> Result<PathBuf, String> {
    let bin = root
        .join(version)
        .join("bin")
        .join("Hostx64")
        .join(width.bin);
    let tools = banner_tools(width);
    let tool_files: Vec<&str> = tools.iter().map(|(_, file, _, _)| *file).collect();
    let key = digest(&[
        RECIPE.as_bytes(),
        &sources_key(),
        vcvarsall.display().to_string().as_bytes(),
        root.join(version).display().to_string().as_bytes(),
        width.vcvars.as_bytes(),
        &tools_key(&bin, &tool_files)?,
    ]);
    cached_build(&format!("{version}-{}-{key}", width.name), |dir| {
        let env = vcvars_environment(vcvarsall, width, version)?;
        let mut record = String::new();
        for (tool, file, args, major) in tools {
            let line = banner_line(&on_path(&env, file)?, args, &env, major)?;
            record.push_str(&format!("{tool}\t{line}\n"));
        }
        let cl = on_path(&env, "cl.exe")?;
        let link = on_path(&env, "link.exe")?;
        let ml = on_path(&env, tools[2].1)?;
        let lib = on_path(&env, "lib.exe")?;
        let rc = on_path(&env, "rc.exe")?;
        let asm = if width.name == "x64" {
            "a64.asm"
        } else {
            "a86.asm"
        };
        let machine = format!("/machine:{}", width.name);
        let steps: Vec<(&Path, Vec<String>)> = vec![
            (
                &cl,
                vec![
                    "/nologo".into(),
                    "/c".into(),
                    path_arg("hello.c"),
                    "/Foc.obj".into(),
                ],
            ),
            (
                &link,
                vec!["/nologo".into(), "c.obj".into(), "/OUT:c.exe".into()],
            ),
            (
                &cl,
                vec![
                    "/nologo".into(),
                    "/c".into(),
                    "/EHsc".into(),
                    path_arg("hello.cpp"),
                    "/Focpp.obj".into(),
                ],
            ),
            (
                &link,
                vec!["/nologo".into(), "cpp.obj".into(), "/OUT:cpp.exe".into()],
            ),
            (
                &ml,
                vec![
                    "/nologo".into(),
                    "/c".into(),
                    "/Foa.obj".into(),
                    path_arg(asm),
                ],
            ),
            (
                &cl,
                vec![
                    "/nologo".into(),
                    "/c".into(),
                    path_arg("m.c"),
                    "/Fom.obj".into(),
                ],
            ),
            (
                &link,
                vec![
                    "/nologo".into(),
                    "m.obj".into(),
                    "a.obj".into(),
                    "/OUT:asm.exe".into(),
                ],
            ),
            (
                &rc,
                vec!["/nologo".into(), "/for.res".into(), path_arg("r.rc")],
            ),
            (
                &link,
                vec![
                    "/nologo".into(),
                    "c.obj".into(),
                    "r.res".into(),
                    "/OUT:res.exe".into(),
                ],
            ),
            (
                &lib,
                vec![
                    "/nologo".into(),
                    format!("/def:{}", path_arg("my.def")),
                    machine.clone(),
                    "/out:my.lib".into(),
                ],
            ),
            (
                &cl,
                vec![
                    "/nologo".into(),
                    "/c".into(),
                    path_arg("u.c"),
                    "/Fou.obj".into(),
                ],
            ),
            (
                &link,
                vec![
                    "/nologo".into(),
                    "u.obj".into(),
                    "my.lib".into(),
                    "/OUT:imp.exe".into(),
                ],
            ),
            // The same two links with `/OPT:NOREF`, whose import table keeps
            // every import the linker resolved: the `0x0001` count's truth.
            (
                &link,
                vec![
                    "/nologo".into(),
                    "/OPT:NOREF".into(),
                    "c.obj".into(),
                    "/OUT:cnoref.exe".into(),
                ],
            ),
            (
                &link,
                vec![
                    "/nologo".into(),
                    "/OPT:NOREF".into(),
                    "u.obj".into(),
                    "my.lib".into(),
                    "/OUT:inoref.exe".into(),
                ],
            ),
        ];
        for (program, args) in &steps {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            run(dir, &env, program, &args)?;
        }
        Ok(record)
    })
}

// ===========================================================================
// The comparison
// ===========================================================================

/// Whether rdex's answer is what the banner says the tool is: the toolset
/// minor from the banner (checked against the folder separately), its
/// build, its preview mark. The expectation is the banner's, never rdex's
/// table.
fn is_banner(got: MsvcBuild, banner: ToolVersion) -> bool {
    u32::from(got.toolset_minor) == banner.minor
        && u32::from(got.build) == banner.build
        && got.preview == banner.preview
}

/// The banner's version, spelled as [`MsvcBuild`]'s `Display` spells one.
fn banner_text(banner: ToolVersion) -> String {
    format!(
        "MSVC 14.{minor} (19.{minor}.{build}){preview}",
        minor = banner.minor,
        build = banner.build,
        preview = if banner.preview { " preview" } else { "" }
    )
}

/// A built image and the label its differences are reported under.
struct Image<'a> {
    label: String,
    file: &'a Path,
}

fn load(image: &Image) -> (Vec<u8>, RichHeader) {
    let bytes = std::fs::read(image.file)
        .unwrap_or_else(|error| panic!("reading {}: {error}", image.file.display()));
    let rich = read_rich_header(&bytes)
        .unwrap_or_else(|| panic!("{}: link.exe wrote no Rich header", image.label));
    (bytes, rich)
}

fn show(rich: &RichHeader) -> String {
    rich.entries
        .iter()
        .map(|e| format!("{:#06x}/{}x{}", e.tool_id, e.build, e.count))
        .collect::<Vec<_>>()
        .join(" ")
}

/// What one image must carry: a product id, its kind, the tool that writes
/// it, and that tool's banner version.
type Want<'a> = (u16, RichToolKind, &'a str, ToolVersion);

/// `rich` carries exactly one `tool_id` entry at `banner`'s build, of `kind`,
/// whose version is the banner's; `count` when given.
fn expect_entry(
    failures: &mut Vec<String>,
    label: &str,
    rich: &RichHeader,
    (tool_id, kind, tool, banner): Want,
    count: Option<u32>,
) {
    let at: Vec<&RichEntry> = rich
        .entries
        .iter()
        .filter(|e| e.tool_id == tool_id && u32::from(e.build) == banner.build)
        .collect();
    let [entry] = at.as_slice() else {
        failures.push(format!(
            "{label}: {} entries {tool_id:#06x} at {tool}'s build {} (want one): {}",
            at.len(),
            banner.build,
            show(rich)
        ));
        return;
    };
    if entry.kind() != kind {
        failures.push(format!(
            "{label}: {tool_id:#06x}/{} is {:?}, {tool} wrote it so it is {kind:?}",
            entry.build,
            entry.kind()
        ));
    }
    if let Some(count) = count
        && entry.count != count
    {
        failures.push(format!(
            "{label}: {tool_id:#06x}/{} counts {}, want {count}",
            entry.build, entry.count
        ));
    }
    match entry.msvc_version() {
        None => failures.push(format!(
            "{label}: {tool} is {}.{}.{}, and rdex's MSVC build table has no row for build {}: msvc_version() is None for {tool_id:#06x}/{}. Add a host-verified row for build {} (toolset 14.{}).",
            banner.major, banner.minor, banner.build, banner.build, entry.build, banner.build, banner.minor
        )),
        Some(got) if !is_banner(got, banner) => failures.push(format!(
            "{label}: {tool_id:#06x}/{} reads as {got} ({got:?}), but {tool}'s banner says {}",
            entry.build,
            banner_text(banner)
        )),
        Some(_) => {}
    }
}

/// Every installed toolset × both widths × every tool kind, named exactly.
#[test]
fn every_installed_msvc_toolset_is_named_exactly_by_its_rich_entries() {
    let (root, vcvarsall) = match msvc_install() {
        Ok(found) => found,
        Err(reason) => return unavailable(&format!("no MSVC install was found: {reason}")),
    };
    let mut failures = Vec::new();
    let mut exercised = Vec::new();
    let mut skipped = Vec::new();
    for version in toolset_folders(&root) {
        if !root.join(&version).join("bin").is_dir() {
            skipped.push(version);
            continue;
        }
        let folder_minor: u32 = version
            .split('.')
            .nth(1)
            .and_then(|m| m.parse().ok())
            .unwrap_or_else(|| panic!("toolset folder {version} is not 14.NN.NNNNN"));
        for width in WIDTHS {
            let label = format!("{version} {}", width.name);
            let dir = match build_msvc_set(&root, &vcvarsall, &version, width) {
                Ok(dir) => dir,
                Err(error) => {
                    failures.push(format!(
                        "{label}: the toolset has bin\\ but did not build: {error}"
                    ));
                    continue;
                }
            };
            let record = read_record(&dir);
            let banner = |tool: &str, major: u32| -> ToolVersion {
                let line = record
                    .get(tool)
                    .unwrap_or_else(|| panic!("{label}: no {tool} banner in {}", dir.display()));
                parse_version(line, major)
                    .unwrap_or_else(|| panic!("{label}: {tool} banner {line:?} has no version"))
            };
            let cl = banner("cl", 19);
            let link = banner("link", 14);
            // A preview toolset's `cl` and `link` say so after the number;
            // `ml` and `cvtres` of 14.53 do not, so the toolset's mark is
            // link's, held equal to cl's.
            if cl.preview != link.preview {
                failures.push(format!(
                    "{label}: cl's banner says preview {}, link's says {}",
                    cl.preview, link.preview
                ));
            }
            let of_toolset = |v: ToolVersion| ToolVersion {
                preview: link.preview,
                ..v
            };
            let ml = of_toolset(banner("ml", 14));
            let lib = of_toolset(banner("lib", 14));
            let cvtres = of_toolset(banner("cvtres", 14));
            for (tool, v) in [
                ("cl", cl),
                ("link", link),
                ("ml", ml),
                ("lib", lib),
                ("cvtres", cvtres),
            ] {
                if v.minor != folder_minor {
                    failures.push(format!(
                        "{label}: {tool} says {}.{}.{}, which is not toolset 14.{folder_minor}",
                        v.major, v.minor, v.build
                    ));
                }
            }
            let images = [
                ("c.exe", vec![(0x0104, RichToolKind::CCompiler, "cl", cl)]),
                (
                    "cnoref.exe",
                    vec![(0x0104, RichToolKind::CCompiler, "cl", cl)],
                ),
                (
                    "cpp.exe",
                    vec![(0x0105, RichToolKind::CppCompiler, "cl", cl)],
                ),
                (
                    "asm.exe",
                    vec![
                        (0x0103, RichToolKind::Masm, "ml", ml),
                        (0x0104, RichToolKind::CCompiler, "cl", cl),
                    ],
                ),
                (
                    "res.exe",
                    vec![
                        (0x00FF, RichToolKind::ResourceConverter, "cvtres", cvtres),
                        (0x0104, RichToolKind::CCompiler, "cl", cl),
                    ],
                ),
                (
                    "imp.exe",
                    vec![
                        (0x0101, RichToolKind::ImportLibrary, "lib", lib),
                        (0x0104, RichToolKind::CCompiler, "cl", cl),
                    ],
                ),
                (
                    "inoref.exe",
                    vec![
                        (0x0101, RichToolKind::ImportLibrary, "lib", lib),
                        (0x0104, RichToolKind::CCompiler, "cl", cl),
                    ],
                ),
            ];
            let mut import_counts: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
            for (name, wanted) in images {
                let file = dir.join(name);
                let image = Image {
                    label: format!("{label} {name}"),
                    file: &file,
                };
                let (bytes, rich) = load(&image);
                eprintln!("{}: {}", image.label, show(&rich));
                if !rich.checksum_ok {
                    failures.push(format!("{}: the Rich key does not verify", image.label));
                }
                for (tool_id, kind, tool, v) in wanted {
                    // One object of each of the user's inputs. The import
                    // library's member count is lib's business, not asserted.
                    let count = (kind != RichToolKind::ImportLibrary).then_some(1);
                    expect_entry(
                        &mut failures,
                        &image.label,
                        &rich,
                        (tool_id, kind, tool, v),
                        count,
                    );
                }
                // The linker: exactly one, at link's build, and linker() is it.
                expect_entry(
                    &mut failures,
                    &image.label,
                    &rich,
                    (0x0102, RichToolKind::Linker, "link", link),
                    Some(1),
                );
                match rich.linker() {
                    Some(entry)
                        if entry.tool_id == 0x0102 && u32::from(entry.build) == link.build => {}
                    other => failures.push(format!(
                        "{}: linker() is {other:?}, want the 0x0102 entry at link's build {}",
                        image.label, link.build
                    )),
                }
                // Every entry of an MSVC-only image has a proven kind.
                for entry in &rich.entries {
                    if entry.kind() == RichToolKind::Unknown {
                        failures.push(format!(
                            "{}: {:#06x}/{} has no named kind",
                            image.label, entry.tool_id, entry.build
                        ));
                    }
                }
                // The 0x0001 entry counts the imports the linker resolved:
                // what the import table lists under /OPT:NOREF, and no
                // fewer than it lists after /OPT:REF dropped the unused.
                let imports = PeImage::load(&bytes)
                    .and_then(|pe| read_pe_imports(&pe))
                    .unwrap_or_else(|error| panic!("{}: reading imports: {error}", image.label))
                    .len();
                let imports = u32::try_from(imports).expect("a small count");
                let counts: Vec<u32> = rich
                    .entries
                    .iter()
                    .filter(|e| e.kind() == RichToolKind::ImportedFunctions)
                    .map(|e| e.count)
                    .collect();
                let noref = name.contains("noref");
                let agrees = match counts.as_slice() {
                    [count] if noref => *count == imports,
                    [count] => *count >= imports,
                    _ => false,
                };
                if !agrees {
                    failures.push(format!(
                        "{}: the imported-functions entries count {counts:?}, the import reader lists {imports} ({})",
                        image.label,
                        if noref { "want equal under /OPT:NOREF" } else { "want one entry, no fewer" }
                    ));
                }
                import_counts.insert(name, counts);
            }
            // /OPT:REF does not move the count: it is the linker's, not the
            // final table's.
            for (with_ref, without) in [("c.exe", "cnoref.exe"), ("imp.exe", "inoref.exe")] {
                if import_counts[with_ref] != import_counts[without] {
                    failures.push(format!(
                        "{label}: {with_ref} counts {:?} imported functions, {without} {:?}",
                        import_counts[with_ref], import_counts[without]
                    ));
                }
            }
            // One more imported function (`myfn`, from `lib /def`) is one
            // more in the count; puts is the static CRT's, not an import.
            let (c, imp) = (&import_counts["c.exe"], &import_counts["imp.exe"]);
            if !matches!((c.as_slice(), imp.as_slice()), ([c], [imp]) if *imp == *c + 1) {
                failures.push(format!(
                    "{label}: imp.exe counts {imp:?} imported functions, c.exe {c:?}; myfn should add one"
                ));
            }
            exercised.push(format!(
                "{label}: cl {}.{}.{}{}, link/ml/lib/cvtres build {}/{}/{}/{}",
                cl.major,
                cl.minor,
                cl.build,
                if cl.preview { " (preview)" } else { "" },
                link.build,
                ml.build,
                lib.build,
                cvtres.build
            ));
        }
    }
    for version in &skipped {
        eprintln!(
            "skipped toolset {version}: {} has no bin\\, so nothing can be built with it",
            root.join(version).display()
        );
    }
    eprintln!("exercised:\n  {}", exercised.join("\n  "));
    if exercised.is_empty() && failures.is_empty() {
        return unavailable(&format!(
            "no toolset under {} has a bin\\ (skipped: {})",
            root.display(),
            skipped.join(", ")
        ));
    }
    assert!(
        failures.is_empty(),
        "{} difference(s) between the Rich passport and the tools' banners:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// ===========================================================================
// clang-cl
// ===========================================================================

/// clang-cl's object linked by `link.exe` and by `lld-link`, at both widths:
/// the measured facts of the module doc.
#[test]
fn clang_cl_objects_are_unmarked_and_lld_link_writes_no_rich_header() {
    let (clang, clang_banner) = match cxx_fixture::discover_clang_cl(
        std::env::var_os(cxx_fixture::CLANG_CL_OVERRIDE),
        std::env::var_os("PATH"),
        cxx_fixture::CLANG_CL_MAJOR,
    ) {
        Ok(found) => found,
        Err(skip) => return unavailable(&skip.reason),
    };
    let lld = clang.with_file_name("lld-link.exe");
    if !lld.is_file() {
        return unavailable(&format!(
            "there is no lld-link.exe beside {}",
            clang.display()
        ));
    }
    let (root, vcvarsall) = match msvc_install() {
        Ok(found) => found,
        Err(reason) => return unavailable(&format!("no MSVC install was found: {reason}")),
    };
    let toolset = cxx_fixture::CLANG_CL_MSVC_TOOLSET;
    let Some(version) = toolset_folders(&root).into_iter().rev().find(|name| {
        name.starts_with(&format!("{toolset}.")) && root.join(name).join("bin").is_dir()
    }) else {
        return unavailable(&format!(
            "MSVC {toolset}, whose libraries clang-cl links against, is not installed under {}",
            root.display()
        ));
    };
    let mut failures = Vec::new();
    for width in WIDTHS {
        let label = format!("clang-cl {} on MSVC {version}", width.name);
        let bin = root
            .join(&version)
            .join("bin")
            .join("Hostx64")
            .join(width.bin);
        let tools_key =
            tools_key(&bin, &["cl.exe", "link.exe"]).unwrap_or_else(|e| panic!("{label}: {e}"));
        let clang_key = tools_key_of(&clang).unwrap_or_else(|e| panic!("{label}: {e}"));
        let key = digest(&[
            RECIPE.as_bytes(),
            &sources_key(),
            root.join(&version).display().to_string().as_bytes(),
            width.vcvars.as_bytes(),
            &tools_key,
            &clang_key,
            clang_banner.as_bytes(),
        ]);
        let target = if width.name == "x64" {
            "--target=x86_64-pc-windows-msvc"
        } else {
            "--target=i686-pc-windows-msvc"
        };
        let built = cached_build(&format!("clang-{version}-{}-{key}", width.name), |dir| {
            let env = vcvars_environment(&vcvarsall, width, &version)?;
            let cl = on_path(&env, "cl.exe")?;
            let link = on_path(&env, "link.exe")?;
            let mut record = String::new();
            for (tool, program, major) in [("cl", &cl, 19), ("link", &link, 14)] {
                record.push_str(&format!(
                    "{tool}\t{}\n",
                    banner_line(program, &[], &env, major)?
                ));
            }
            run(
                dir,
                &env,
                &clang,
                &[target, "/c", &path_arg("hello.c"), "/Foch.obj"],
            )?;
            run(
                dir,
                &env,
                &cl,
                &["/nologo", "/c", &path_arg("hello.c"), "/Foh.obj"],
            )?;
            run(
                dir,
                &env,
                &link,
                &["/nologo", "ch.obj", "/OUT:clang-link.exe"],
            )?;
            run(
                dir,
                &env,
                &lld,
                &["/nologo", "ch.obj", "/OUT:clang-lld.exe"],
            )?;
            run(dir, &env, &lld, &["/nologo", "h.obj", "/OUT:msvc-lld.exe"])?;
            Ok(record)
        });
        let dir = match built {
            Ok(dir) => dir,
            Err(error) => {
                failures.push(format!("{label}: did not build: {error}"));
                continue;
            }
        };
        let record = read_record(&dir);
        let link = parse_version(&record["link"], 14).expect("link banner");
        let cl = parse_version(&record["cl"], 19).expect("cl banner");

        let file = dir.join("clang-link.exe");
        let image = Image {
            label: format!("{label} + link.exe"),
            file: &file,
        };
        let (_, rich) = load(&image);
        eprintln!("{}: {}", image.label, show(&rich));
        if !rich.checksum_ok {
            failures.push(format!("{}: the Rich key does not verify", image.label));
        }
        // link.exe names itself as it does for MSVC objects.
        match rich.linker() {
            Some(entry) if entry.tool_id == 0x0102 && u32::from(entry.build) == link.build => {
                if !entry.msvc_version().is_some_and(|got| is_banner(got, link)) {
                    failures.push(format!(
                        "{}: the linker entry reads as {:?}, link's banner says {}",
                        image.label,
                        entry.msvc_version(),
                        banner_text(link)
                    ));
                }
            }
            other => failures.push(format!(
                "{}: linker() is {other:?}, want the 0x0102 entry at link's build {}",
                image.label, link.build
            )),
        }
        // The clang object: one unmarked object, 0x0000 at build 0, Unknown.
        let unmarked: Vec<&RichEntry> = rich.entries.iter().filter(|e| e.tool_id == 0).collect();
        match unmarked.as_slice() {
            [entry] if entry.build == 0 && entry.count == 1 && entry.kind() == RichToolKind::Unknown && entry.msvc_version().is_none() => {}
            other => failures.push(format!(
                "{}: want one 0x0000/0 x1 entry (the clang object, Unknown, no version), found {other:?}",
                image.label
            )),
        }
        // No compiler entry at the toolset's compiler build: the clang
        // object is not counted as cl's.
        if let Some(entry) = rich.entries.iter().find(|e| {
            matches!(
                e.kind(),
                RichToolKind::CCompiler | RichToolKind::CppCompiler
            ) && u32::from(e.build) == cl.build
        }) {
            failures.push(format!(
                "{}: a compiler entry {:#06x}/{} at cl's build: the clang object was counted as cl's",
                image.label, entry.tool_id, entry.build
            ));
        }

        // lld-link writes no Rich header, for clang's object and for cl's.
        for name in ["clang-lld.exe", "msvc-lld.exe"] {
            let file = dir.join(name);
            let bytes = std::fs::read(&file)
                .unwrap_or_else(|error| panic!("reading {}: {error}", file.display()));
            if let Err(error) = PeImage::load(&bytes) {
                failures.push(format!(
                    "{label} {name}: lld-link's output is not a PE rdex loads: {error}"
                ));
            }
            match read_rich_header(&bytes) {
                None => eprintln!("{label} {name}: no Rich header"),
                Some(rich) => failures.push(format!(
                    "{label} {name}: lld-link wrote a Rich header after all: {}",
                    show(&rich)
                )),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} difference(s) from the measured clang-cl facts:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The length and modification time of one executable, for a cache key.
fn tools_key_of(path: &Path) -> Result<Vec<u8>, String> {
    let dir = path.parent().ok_or("a tool path with no directory")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("a tool path with no file name")?;
    tools_key(dir, &[name])
}

/// The banner reader reads numbers, not words: localised and English lines,
/// the linker's four-part number, and a preview mark after the number.
#[test]
fn a_banner_is_read_for_its_number_in_any_language() {
    let ru = parse_version(
        "Оптимизирующий компилятор Microsoft (R) C/C++ версии 19.44.35230 для x86",
        19,
    )
    .expect("ru");
    assert_eq!(
        (ru.major, ru.minor, ru.build, ru.preview),
        (19, 44, 35230, false)
    );
    let en = parse_version(
        "Microsoft (R) C/C++ Optimizing Compiler Version 19.52.37029 for x64",
        19,
    )
    .expect("en");
    assert_eq!((en.minor, en.build, en.preview), (52, 37029, false));
    let pre = parse_version("Оптимизирующий компилятор Microsoft (R) C/C++ версии 19.53.36930 для x64 (ПРЕДВАРИТЕЛЬНАЯ ВЕРСИЯ)", 19).expect("preview");
    assert_eq!((pre.minor, pre.build, pre.preview), (53, 36930, true));
    let link = parse_version(
        "Microsoft (R) Incremental Linker Version 14.53.36930.0 (PREVIEW)",
        14,
    )
    .expect("link");
    assert_eq!(
        (link.major, link.minor, link.build, link.preview),
        (14, 53, 36930, true)
    );
    // The OEM bytes of a localised line read lossily still carry the number.
    let lossy = parse_version(
        "\u{FFFD}\u{FFFD} Windows (Microsoft (R)), \u{FFFD} 14.44.35230.0",
        14,
    )
    .expect("lossy");
    assert_eq!((lossy.build, lossy.preview), (35230, false));
    // A copyright year or another major is not the version.
    assert_eq!(parse_version("(C) Microsoft Corporation 2025.", 14), None);
    assert_eq!(parse_version("Version 19.44.35230", 14), None);
}
