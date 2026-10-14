//! C/C++ fixtures compiled at test time by the host's own compilers.
//!
//! # Why the host compiles the fixture instead of the repo shipping a DLL
//!
//! Wave 6, audit decision D2. A checked-in binary is ground truth nobody can
//! re-derive: when the RTTI reader disagrees with it, the argument is about
//! what some compiler did years ago. A checked-in **source** compiled by the
//! compiler on this machine is ground truth *by construction* — the class
//! hierarchy, the catch tables, the switch shapes and the scope tables are
//! what they are because `src/*.cpp` says so, and the PDB beside the DLL
//! names every function. The four sources under `src/` are:
//!
//! * `hierarchy.cpp` — MSVC RTTI, C++ EH, COM interfaces, two vtables for
//!   one object, virtual and diamond inheritance, constructor displacement,
//!   templates, nested namespaces;
//! * `seh.c` — `__try`/`__except`/`__finally` of every shape, with `/GS`;
//! * `seeds.c` — every function *seed* outside the exports: TLS callbacks,
//!   address-taken functions (the CFG table), a `setjmp` (the long-jump
//!   table), an address-taken import (the IAT-entry table), an `__except`
//!   landing pad (the EH-continuation table) — wave 6 task 2, built with
//!   [`Target::with_xfg`] on x64;
//! * `switches.c` — a `switch` of each jump-table shape;
//! * `cxx_eh.cpp` — the C++ EH shapes `hierarchy.cpp` does not need: a
//!   `/GS` buffer beside a try, a try inside a catch, destructors without a
//!   try, a catch by pointer, `noexcept` — wave 6 task 3, built with
//!   `/EHsc` (`__CxxFrameHandler4`) and `/d2FH4-` (`__CxxFrameHandler3`);
//! * `itanium_rtti.cpp` — the same hierarchy under the Itanium ABI, built by
//!   clang for the gnu target with dummy `__cxxabiv1` vtables so it links
//!   without a MinGW sysroot.
//!
//! # How a compiler is found
//!
//! `cl.exe` through [`cc::windows_registry::find_tool`] — the same code
//! every `build.rs` in the ecosystem uses to find MSVC without `vcvars`; it
//! reads the VS installer's records and hands back the tool with `INCLUDE`,
//! `LIB` and `PATH` set. Asked once for `x86_64-pc-windows-msvc` and once for
//! `i686-pc-windows-msvc`. `clang++` through `LLVM_PATH` (`<LLVM_PATH>/bin`),
//! then `PATH`, then the stock install directory. A host with neither says
//! so in a [`Skip`] whose `reason` names what was looked for and where.
//!
//! # The cache, and why the flags are in its key
//!
//! Builds land under `target/cxx-fixtures/<key>/`, where `<key>` is the
//! SHA-256 of the source bytes, every compiler flag, the compiler's path and
//! its version banner. A key without the flags would let an `/O2` request
//! reuse an `/Od` build — the two are different programs to every reader
//! this fixture exists for — and a key without the compiler would survive a
//! toolset update unnoticed. `cxx_fixture_test.rs` injects exactly the first
//! of those (rule 3) and watches the `.text` sizes collapse together.
//!
//! # The strict gate
//!
//! [`Skip::require`] is the shape every rdex fixture uses: a host without
//! the compiler prints a skip and the test reports `ok`, unless the caller's
//! strict-mode variable — `RDEX_REQUIRE_CXX_FIXTURES` for the fixture test,
//! each oracle's own name for its comparisons — is set, in which case the
//! skip is a panic naming the variable. `cargo xtask gate` sets every one.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

/// Which compiler, for which width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Toolchain {
    /// `cl.exe` for `x86_64-pc-windows-msvc`.
    MsvcX64,
    /// `cl.exe` for `i686-pc-windows-msvc`.
    MsvcX86,
    /// `clang++ --target=x86_64-w64-windows-gnu` with lld.
    ClangGnuX64,
}

/// `/Od` or `/O2` (`-O0` or `-O2` for clang).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opt {
    /// No optimisation: every construct in the source is in the binary.
    Debug,
    /// Full optimisation: what a shipped binary looks like.
    Release,
}

/// What to build: a toolchain, an optimisation level, and whether the
/// modern control-flow metadata is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Target {
    /// The compiler and width.
    pub toolchain: Toolchain,
    /// `/Od` or `/O2`.
    pub opt: Opt,
    /// `/guard:xfg /guard:ehcont` on top of `/guard:cf` — **x64 MSVC only**:
    /// the x86 linker refuses `/GUARD:XFG` (LNK1246, measured with 14.51),
    /// so on every other toolchain this is ignored and the label does not
    /// carry it. Wave 6 task 2 measured that `cl.exe` 14.44, 14.51 and 14.52
    /// all accept the flag, set `IMAGE_GUARD_XFG_ENABLED`, and emit no XFG
    /// hash and no `FID_XFG` entry — the EH-continuation table is the part
    /// that really appears.
    pub xfg: bool,
    /// Extra compiler switches after the standard set (`/GS-`, `/guard:cf-`),
    /// for a build that turns one mitigation off — wave 6 task 4's
    /// `security_features` evidence. In the cache key.
    pub extra_compile_flags: &'static [&'static str],
    /// Extra linker switches after [`MSVC_LINK_FLAGS`] (`/DYNAMICBASE:NO`,
    /// `/CETCOMPAT`); the later switch wins in `link.exe`. In the cache key.
    pub extra_link_flags: &'static [&'static str],
}

impl Target {
    /// `cl.exe` x64, `/Od`.
    pub const MSVC_X64: Target = Target {
        toolchain: Toolchain::MsvcX64,
        opt: Opt::Debug,
        xfg: false,
        extra_compile_flags: &[],
        extra_link_flags: &[],
    };
    /// `cl.exe` x86, `/Od`.
    pub const MSVC_X86: Target = Target {
        toolchain: Toolchain::MsvcX86,
        opt: Opt::Debug,
        xfg: false,
        extra_compile_flags: &[],
        extra_link_flags: &[],
    };
    /// clang for the gnu target, `-O0`.
    pub const CLANG_GNU_X64: Target = Target {
        toolchain: Toolchain::ClangGnuX64,
        opt: Opt::Debug,
        xfg: false,
        extra_compile_flags: &[],
        extra_link_flags: &[],
    };

    /// The same toolchain at `/O2`.
    pub const fn optimized(self) -> Target {
        Target {
            opt: Opt::Release,
            ..self
        }
    }

    /// The same build with extra compiler and linker switches. MSVC: the
    /// first list after the compiler flags, the second after
    /// [`MSVC_LINK_FLAGS`] on the `/link` line. clang: both lists are
    /// appended to the one command line as given, compile flags first —
    /// a linker switch must be spelled `-Wl,…` (fix round 1, L6: the first
    /// draft dropped both on clang while its doc said otherwise).
    pub const fn with_flags(
        self,
        extra_compile_flags: &'static [&'static str],
        extra_link_flags: &'static [&'static str],
    ) -> Target {
        Target {
            extra_compile_flags,
            extra_link_flags,
            ..self
        }
    }

    /// The same build with `/guard:xfg /guard:ehcont` (x64 MSVC; a no-op
    /// elsewhere — see [`Target::xfg`]).
    pub const fn with_xfg(self) -> Target {
        Target { xfg: true, ..self }
    }

    /// Whether the XFG/EHCONT flags really go on the command line.
    fn xfg_applies(self) -> bool {
        self.xfg && matches!(self.toolchain, Toolchain::MsvcX64)
    }

    fn label(self) -> String {
        format!(
            "{}-{}{}",
            match self.toolchain {
                Toolchain::MsvcX64 => "msvc-x64",
                Toolchain::MsvcX86 => "msvc-x86",
                Toolchain::ClangGnuX64 => "clang-gnu-x64",
            },
            match self.opt {
                Opt::Debug => "Od",
                Opt::Release => "O2",
            },
            if self.xfg_applies() { "-xfg" } else { "" }
        )
    }
}

/// A fixture that built (or was found in the cache).
#[derive(Debug, Clone)]
pub struct Built {
    /// The DLL.
    pub dll: PathBuf,
    /// Its PDB — every toolchain here produces one (clang through
    /// `-gcodeview -Wl,--pdb=`), but a caller must not assume so.
    pub pdb: Option<PathBuf>,
    /// The compiler that built it: its path and the first line of its
    /// version banner, for the test printout.
    pub compiler: String,
    /// The command line, for the test printout and for reproducing a build
    /// by hand.
    pub command: String,
    /// `true` when the cache already held this key and nothing was compiled.
    pub cached: bool,
}

impl Built {
    /// The DLL's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.dll)
            .unwrap_or_else(|error| panic!("reading {}: {error}", self.dll.display()))
    }
}

/// Why a fixture could not be built here.
#[derive(Debug, Clone)]
pub struct Skip {
    /// Human-readable, naming what was looked for and where.
    pub reason: String,
}

impl Skip {
    /// The strict gate: with `strict_var` set to `1` the skip is a panic
    /// naming the variable and the reason; otherwise the skip is printed and
    /// the caller returns.
    pub fn require(&self, strict_var: &str) {
        let strict = std::env::var(strict_var).as_deref() == Ok("1");
        skip_decision(strict_var, strict, &self.reason);
    }
}

/// The decision behind [`Skip::require`], with the environment read taken
/// as an argument so a unit test can exercise the panic on a host that has
/// the compilers.
pub fn skip_decision(strict_var: &str, strict: bool, reason: &str) {
    if strict {
        panic!(
            "{strict_var}=1 but this host cannot build the C/C++ fixture: {reason}. The comparisons that need it did not run, so the test verified nothing."
        );
    }
    eprintln!("skipping: this host cannot build the C/C++ fixture: {reason}");
}

/// Where the sources are.
pub fn source_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("cxx_fixture")
        .join("src")
        .join(name)
}

/// The cache root: `target/cxx-fixtures/`.
fn cache_root() -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("CARGO_TARGET_TMPDIR is target/tmp")
        .join("cxx-fixtures");
    std::fs::create_dir_all(&root)
        .unwrap_or_else(|error| panic!("creating {}: {error}", root.display()));
    root
}

/// Every class `hierarchy.cpp` gives a type descriptor to, as the
/// `.?A…@@` strings MSVC writes them — the demangle oracle's ground truth
/// for the MSVC leg, and the RTTI reader's class list later. Not the CRT's
/// own (`std::exception`, `type_info`), which are in the DLL too and are
/// compared, but are not ours to list.
pub const HIERARCHY_TYPE_DESCRIPTORS: &[(&str, &str)] = &[
    (".?AVBase@rdex_fixture@@", "class rdex_fixture::Base"),
    (".?AVSingle@rdex_fixture@@", "class rdex_fixture::Single"),
    (".?AVMulti@rdex_fixture@@", "class rdex_fixture::Multi"),
    (".?AVLeft@rdex_fixture@@", "class rdex_fixture::Left"),
    (".?AVRight@rdex_fixture@@", "class rdex_fixture::Right"),
    (".?AVDiamond@rdex_fixture@@", "class rdex_fixture::Diamond"),
    (".?AVVBase@rdex_fixture@@", "class rdex_fixture::VBase"),
    (
        ".?AVDisplaced@rdex_fixture@@",
        "class rdex_fixture::Displaced",
    ),
    (
        ".?AV?$Boxed@H@rdex_fixture@@",
        "class rdex_fixture::Boxed<int>",
    ),
    (
        ".?AV?$Boxed@N@rdex_fixture@@",
        "class rdex_fixture::Boxed<double>",
    ),
    (
        ".?AVNested@deep@inner@rdex_fixture@@",
        "class rdex_fixture::inner::deep::Nested",
    ),
    (
        ".?AUIUnknownLike@rdex_fixture@@",
        "struct rdex_fixture::IUnknownLike",
    ),
    (".?AUIWidget@rdex_fixture@@", "struct rdex_fixture::IWidget"),
    (".?AUIGadget@rdex_fixture@@", "struct rdex_fixture::IGadget"),
    (
        ".?AUPlainError@rdex_fixture@@",
        "struct rdex_fixture::PlainError",
    ),
    (".?AUOuter@rdex_fixture@@", "struct rdex_fixture::Outer"),
    (".?AW4Reason@rdex_fixture@@", "enum rdex_fixture::Reason"),
];

/// Every class `itanium_rtti.cpp` gives a typeinfo to, as the `_ZTS` symbol
/// clang exports and the name it stands for — the demangle oracle's ground
/// truth for the Itanium leg.
pub const ITANIUM_TYPEINFO_NAMES: &[(&str, &str)] = &[
    ("_ZTSN12rdex_fixture4BaseE", "rdex_fixture::Base"),
    ("_ZTSN12rdex_fixture6SingleE", "rdex_fixture::Single"),
    ("_ZTSN12rdex_fixture7IWidgetE", "rdex_fixture::IWidget"),
    ("_ZTSN12rdex_fixture5MultiE", "rdex_fixture::Multi"),
    ("_ZTSN12rdex_fixture4LeftE", "rdex_fixture::Left"),
    ("_ZTSN12rdex_fixture5RightE", "rdex_fixture::Right"),
    ("_ZTSN12rdex_fixture7DiamondE", "rdex_fixture::Diamond"),
    ("_ZTSN12rdex_fixture5BoxedIiEE", "rdex_fixture::Boxed<int>"),
    (
        "_ZTSN12rdex_fixture5BoxedIdEE",
        "rdex_fixture::Boxed<double>",
    ),
    (
        "_ZTSN12rdex_fixture5inner4deep6NestedE",
        "rdex_fixture::inner::deep::Nested",
    ),
    ("_ZTSN12rdex_fixture6HiddenE", "rdex_fixture::Hidden"),
    ("_ZTSSt9type_info", "std::type_info"),
    (
        "_ZTSN10__cxxabiv117__class_type_infoE",
        "__cxxabiv1::__class_type_info",
    ),
    (
        "_ZTSN10__cxxabiv120__si_class_type_infoE",
        "__cxxabiv1::__si_class_type_info",
    ),
    (
        "_ZTSN10__cxxabiv121__vmi_class_type_infoE",
        "__cxxabiv1::__vmi_class_type_info",
    ),
];

/// A found compiler: the executable, the environment it needs, and its
/// banner.
struct Compiler {
    path: PathBuf,
    env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    banner: String,
}

fn find_msvc(target: &str) -> Result<Compiler, Skip> {
    let tool = cc::windows_registry::find_tool(target, "cl.exe").ok_or_else(|| Skip {
        reason: format!(
            "cc::windows_registry::find_tool({target:?}, \"cl.exe\") found no Visual Studio with the C++ toolset for that target; install the MSVC v14x build tools for it, or set VCToolsVersion"
        ),
    })?;
    let path = tool.path().to_path_buf();
    let env: Vec<_> = tool
        .env()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut command = Command::new(&path);
    for (key, value) in &env {
        command.env(key, value);
    }
    let output = command.output().map_err(|error| Skip {
        reason: format!("{} could not be run: {error}", path.display()),
    })?;
    // `cl.exe` with no arguments prints its banner on stderr and exits 0.
    let banner = String::from_utf8_lossy(&output.stderr)
        .lines()
        .find(|line| line.contains("Version"))
        .unwrap_or("(no banner)")
        .trim()
        .to_string();
    Ok(Compiler { path, env, banner })
}

fn find_clang() -> Result<Compiler, Skip> {
    let (path, banner) = find_llvm_tool("clang++.exe")?;
    Ok(Compiler {
        path,
        env: Vec::new(),
        banner,
    })
}

/// An LLVM tool by file name — `clang++.exe`, `llvm-cxxfilt.exe` — under
/// `LLVM_PATH` (`<LLVM_PATH>/bin` and `<LLVM_PATH>`), then every `PATH`
/// entry, then the stock install directory; with the first line of its
/// `--version`. One finder for every LLVM tool a test needs, so the
/// demangle oracle's `llvm-cxxfilt` and the builder's clang are found in
/// the same places and a host that has one has the other.
pub fn find_llvm_tool(file_name: &str) -> Result<(PathBuf, String), Skip> {
    let mut looked = Vec::new();
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(llvm) = std::env::var_os("LLVM_PATH") {
        candidates.push(Path::new(&llvm).join("bin").join(file_name));
        candidates.push(Path::new(&llvm).join(file_name));
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            candidates.push(dir.join(file_name));
        }
    }
    candidates.push(Path::new(r"C:\Program Files\LLVM\bin").join(file_name));
    for candidate in candidates {
        if candidate.is_file() {
            let output = Command::new(&candidate).arg("--version").output();
            if let Ok(output) = output
                && output.status.success()
            {
                // `clang++ --version` starts with `clang version …`;
                // `llvm-cxxfilt --version` starts with its own path and says
                // `LLVM version …` on line three. The line that says
                // "version" is the banner.
                let text = String::from_utf8_lossy(&output.stdout);
                let banner = text
                    .lines()
                    .map(str::trim)
                    .find(|line| line.to_ascii_lowercase().contains("version"))
                    .or_else(|| text.lines().map(str::trim).find(|line| !line.is_empty()))
                    .unwrap_or("(no banner)")
                    .to_string();
                return Ok((candidate, banner));
            }
        }
        looked.push(candidate.display().to_string());
    }
    Err(Skip {
        reason: format!(
            "no {file_name} under LLVM_PATH, on PATH, or in the stock install directory (looked at {} places, first {})",
            looked.len(),
            looked.first().map(String::as_str).unwrap_or("nowhere")
        ),
    })
}

/// The compiler flags for `target` over `source`, **without** the paths
/// (those are per build directory and are appended at build time). This is
/// the flag list that goes into the cache key.
fn flags(target: Target, source: &Path) -> Vec<String> {
    let is_cxx = source.extension().and_then(|e| e.to_str()) == Some("cpp");
    match target.toolchain {
        Toolchain::MsvcX64 | Toolchain::MsvcX86 => {
            let mut flags = vec![
                "/nologo".to_string(),
                "/LD".to_string(),
                "/Zi".to_string(),
                "/GS".to_string(),
                "/guard:cf".to_string(),
                "/MD".to_string(),
                "/W4".to_string(),
            ];
            if is_cxx {
                flags.push("/EHsc".to_string());
            }
            if target.xfg_applies() {
                flags.push("/guard:xfg".to_string());
                flags.push("/guard:ehcont".to_string());
            }
            flags.push(
                match target.opt {
                    Opt::Debug => "/Od",
                    Opt::Release => "/O2",
                }
                .to_string(),
            );
            flags.extend(target.extra_compile_flags.iter().map(|f| f.to_string()));
            flags
        }
        Toolchain::ClangGnuX64 => {
            let mut flags = vec![
                "--target=x86_64-w64-windows-gnu".to_string(),
                "-shared".to_string(),
                "-nostdlib".to_string(),
                "-nostdinc".to_string(),
                "-nostdinc++".to_string(),
                "-fno-exceptions".to_string(),
                "-fno-threadsafe-statics".to_string(),
                "-fuse-ld=lld".to_string(),
                "-g".to_string(),
                "-gcodeview".to_string(),
                match target.opt {
                    Opt::Debug => "-O0",
                    Opt::Release => "-O2",
                }
                .to_string(),
                "-Wl,--export-all-symbols".to_string(),
            ];
            flags.extend(target.extra_compile_flags.iter().map(|f| f.to_string()));
            flags.extend(target.extra_link_flags.iter().map(|f| f.to_string()));
            flags
        }
    }
}

/// The MSVC linker flags, after `/link`.
const MSVC_LINK_FLAGS: &[&str] = &["/DEBUG:FULL", "/INCREMENTAL:NO", "/guard:cf"];

/// The linker flags [`Target::with_xfg`] adds after [`MSVC_LINK_FLAGS`].
const MSVC_XFG_LINK_FLAGS: &[&str] = &["/guard:xfg", "/guard:ehcont"];

/// The linker flags for `target`: [`MSVC_LINK_FLAGS`], plus
/// [`MSVC_XFG_LINK_FLAGS`] where they apply.
fn link_flags(target: Target) -> Vec<&'static str> {
    let mut flags = MSVC_LINK_FLAGS.to_vec();
    if target.xfg_applies() {
        flags.extend_from_slice(MSVC_XFG_LINK_FLAGS);
    }
    // Task 4's per-build switches come last so the later switch wins in
    // `link.exe` (`/DYNAMICBASE:NO` after `/DYNAMICBASE`); they are in the
    // cache key through this list.
    flags.extend_from_slice(target.extra_link_flags);
    flags
}

/// The cache key: SHA-256 over the source bytes, the flags, the compiler's
/// path and its banner. The first sixteen hex digits name the directory.
fn cache_key(source_bytes: &[u8], flags: &[String], link: &[&str], compiler: &Compiler) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source_bytes);
    hasher.update(b"\0flags\0");
    for flag in flags {
        hasher.update(flag.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(link.join(" ").as_bytes());
    hasher.update(b"\0compiler\0");
    hasher.update(compiler.path.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(compiler.banner.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::new();
    for byte in &digest[..8] {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// One build at a time per process: two tests asking for the same key at
/// once would otherwise both compile into the same directory.
static BUILD_LOCK: Mutex<()> = Mutex::new(());

/// Where `build(source, target)` would put its output: the cache directory
/// for that key, whether or not anything has been built there. For tests
/// that need to clear one key's cache without touching another's.
pub fn cache_directory(source: &str, target: Target) -> Result<PathBuf, Skip> {
    let source_path = source_path(source);
    let source_bytes = std::fs::read(&source_path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", source_path.display()));
    let compiler = match target.toolchain {
        Toolchain::MsvcX64 => find_msvc("x86_64-pc-windows-msvc")?,
        Toolchain::MsvcX86 => find_msvc("i686-pc-windows-msvc")?,
        Toolchain::ClangGnuX64 => find_clang()?,
    };
    let flags = flags(target, &source_path);
    let key = cache_key(&source_bytes, &flags, &link_flags(target), &compiler);
    let stem = source_path
        .file_stem()
        .and_then(|s| s.to_str())
        .expect("a source file has a stem");
    Ok(cache_root().join(format!("{key}-{}-{stem}", target.label())))
}

/// Build `source` (a file name under `src/`, e.g. `"hierarchy.cpp"`) for
/// `target`, or say why this host cannot.
///
/// The result is cached by the key described in the module doc; a hit
/// compiles nothing and says `cached: true`.
pub fn build(source: &str, target: Target) -> Result<Built, Skip> {
    let source_path = source_path(source);
    let compiler = match target.toolchain {
        Toolchain::MsvcX64 => find_msvc("x86_64-pc-windows-msvc")?,
        Toolchain::MsvcX86 => find_msvc("i686-pc-windows-msvc")?,
        Toolchain::ClangGnuX64 => find_clang()?,
    };
    let flags = flags(target, &source_path);
    let stem = source_path
        .file_stem()
        .and_then(|s| s.to_str())
        .expect("a source file has a stem")
        .to_string();
    let directory = cache_directory(source, target)?;
    let dll = directory.join(format!("{stem}.dll"));
    let pdb = directory.join(format!("{stem}.pdb"));
    let done = directory.join("built.ok");
    let compiler_line = format!("{} — {}", compiler.path.display(), compiler.banner);

    let _guard = BUILD_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cached = |command: String| Built {
        dll: dll.clone(),
        pdb: pdb.is_file().then_some(pdb.clone()),
        compiler: compiler_line.clone(),
        command,
        cached: true,
    };
    if done.is_file() && dll.is_file() {
        return Ok(cached(std::fs::read_to_string(&done).unwrap_or_default()));
    }
    // Across processes: a lock file beside the directory, taken with
    // `create_new`. The in-process mutex covers this binary's threads;
    // `cargo nextest`, or `cargo test --test cxx_fixture_test` in a second
    // terminal beside a running gate, is a second process on the same cold
    // cache, and without this both would `remove_dir_all` and compile into
    // one directory — a loud false red ("did not build … fixture defect")
    // as one deletes the other's half-linked objects. A stale lock (an
    // interrupted build) is older than the wait and is taken over.
    let lock = ProcessLock::acquire(&directory.with_extension("lock"));
    // Whoever held the lock may have finished the build we wanted.
    if done.is_file() && dll.is_file() {
        drop(lock);
        return Ok(cached(std::fs::read_to_string(&done).unwrap_or_default()));
    }

    // Built **in place**, not in a staging directory renamed afterwards: the
    // linker writes the PDB's path into the DLL's RSDS record, and a PDB that
    // moves after linking is a PDB the symbolizer cannot find by that record
    // (measured: the first draft staged and renamed, and `PeSymbolizer` fell
    // back to exports without a word). The marker file is written last, so a
    // directory without it is an interrupted build and is rebuilt, under the
    // two locks above.
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory)
        .unwrap_or_else(|error| panic!("creating {}: {error}", directory.display()));

    let mut command = Command::new(&compiler.path);
    for (key, value) in &compiler.env {
        command.env(key, value);
    }
    command.current_dir(&directory);
    command.args(&flags);
    match target.toolchain {
        Toolchain::MsvcX64 | Toolchain::MsvcX86 => {
            command.arg(format!("/Fo{}\\", directory.display()));
            command.arg(format!(
                "/Fd{}",
                directory.join(format!("{stem}-compiler.pdb")).display()
            ));
            command.arg(format!("/Fe{}", dll.display()));
            command.arg(&source_path);
            command.arg("/link");
            command.args(link_flags(target));
            command.arg(format!("/PDB:{}", pdb.display()));
        }
        Toolchain::ClangGnuX64 => {
            command.arg("-o").arg(&dll);
            command.arg(&source_path);
            command.arg(format!("-Wl,--pdb={}", pdb.display()));
        }
    }
    let command_line = format!(
        "{} {}",
        compiler.path.display(),
        command
            .get_args()
            .map(|arg| {
                let arg = arg.to_string_lossy();
                if arg.contains(' ') {
                    format!("\"{arg}\"")
                } else {
                    arg.into_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    );
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("running {}: {error}", compiler.path.display()));
    if !output.status.success() || !dll.is_file() {
        panic!(
            "the C/C++ fixture `{source}` did not build for {} — this is a fixture defect, not a host capability, so it is a failure and not a skip. {} exited {} and said:
{}{}
command: {command_line}",
            target.label(),
            compiler.path.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    std::fs::write(&done, &command_line)
        .unwrap_or_else(|error| panic!("writing the marker {}: {error}", done.display()));
    drop(lock);
    Ok(Built {
        dll,
        pdb: pdb.is_file().then_some(pdb),
        compiler: compiler_line,
        command: command_line,
        cached: false,
    })
}

/// A cross-process lock: a file created with `create_new`, removed on
/// drop. A lock whose file is older than [`ProcessLock::STALE_AFTER`] was
/// left by a holder that died and is taken over — by **renaming** it away
/// first, so of two waiters that see the same stale file only the one whose
/// rename succeeds takes it (fix round 2, R3: with `remove_file` both
/// removed, and the second removed the first's fresh lock). Staleness is the
/// file's age and nothing else: a waiter's own elapsed time says nothing
/// about the holder, and a live build slower than the wait must not be
/// stolen from under it. A waiter that has waited [`ProcessLock::GIVE_UP`]
/// on a lock that keeps being refreshed panics naming the file rather than
/// taking it.
pub struct ProcessLock {
    path: PathBuf,
}

impl ProcessLock {
    /// Longer than any fixture build (the slowest, `hierarchy.cpp` x64
    /// `/O2`, is about two seconds on the reference host); a lock file older
    /// than this has no live holder.
    pub const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(120);
    /// How long a waiter waits on a lock that stays fresh before giving up
    /// loudly — never by taking it.
    pub const GIVE_UP: std::time::Duration = std::time::Duration::from_secs(600);

    fn acquire(path: &Path) -> ProcessLock {
        Self::acquire_with(path, Self::STALE_AFTER, Self::GIVE_UP)
    }

    /// [`acquire`](Self::acquire) with the two durations as arguments, so a
    /// test can watch a stale lock be taken and a live one be waited on
    /// without waiting minutes.
    pub fn acquire_with(
        path: &Path,
        stale_after: std::time::Duration,
        give_up: std::time::Duration,
    ) -> ProcessLock {
        let started = std::time::Instant::now();
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut file) => {
                    use std::io::Write as _;
                    let _ = writeln!(file, "{}", std::process::id());
                    return ProcessLock {
                        path: path.to_path_buf(),
                    };
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = std::fs::metadata(path)
                        .and_then(|m| m.modified())
                        .map(|when| when.elapsed().map(|age| age > stale_after).unwrap_or(false))
                        .unwrap_or(false);
                    if stale {
                        // One taker: the rename succeeds for exactly one
                        // waiter; the others see the file gone and race for
                        // `create_new` above, which again admits one.
                        let taken = path.with_extension(format!(
                            "stale-{}-{}",
                            std::process::id(),
                            started.elapsed().as_nanos()
                        ));
                        if std::fs::rename(path, &taken).is_ok() {
                            let _ = std::fs::remove_file(&taken);
                        }
                        continue;
                    }
                    assert!(
                        started.elapsed() <= give_up,
                        "waited {:?} on the fixture lock {} and it kept being refreshed; a live holder is not stolen from — look at who holds it",
                        started.elapsed(),
                        path.display()
                    );
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                // A name whose file is still being deleted (task FLAKE-ROOT).
                // On Windows `CreateFile(CREATE_NEW)` of a delete-pending name
                // answers ERROR_ACCESS_DENIED, not ERROR_ALREADY_EXISTS, and
                // the holder's own `remove_file` in `Drop` makes that state
                // for the moment between setting the delete disposition and
                // closing its handle (any other open handle stretches it). It
                // is the lock being released, so it is waited on under the
                // same `give_up` as a held lock, at a short pace because the
                // moment is short; a denial that lasts past `give_up` is
                // named as what it then is.
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    assert!(
                        started.elapsed() <= give_up,
                        "waited {:?} on the fixture lock {} while creating it was refused ({error}): the name is still being deleted (a handle to the old file is open), or this directory refuses the creation",
                        started.elapsed(),
                        path.display()
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => panic!("creating the lock file {}: {error}", path.display()),
            }
        }
    }
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
