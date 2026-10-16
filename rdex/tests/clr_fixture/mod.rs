//! The managed fixture, compiled at test time by the host's own C# compiler,
//! and the host's own metadata reader, compiled beside it — wave 6 task 12.
//!
//! # Why the host compiles the fixture
//!
//! The shape `cxx_fixture` has for C++ (audit decision D2): a checked-in
//! **source** compiled on this machine is ground truth by construction. The
//! namespaces, the nesting, the generic arities, the explicit interface
//! implementation, the `[DllImport]` and the `Main` of `src/fixture.cs` are
//! what they are because the source says so, and [`FIXTURE_TYPES`] lists
//! them — `clr_metadata_test.rs` holds that list to the source text in one
//! direction and to the compiled assembly in the other.
//!
//! # The four builds
//!
//! * [`Variant::Small`] — `fixture.cs` alone, `/platform:anycpu` (a PE32
//!   image): every heap index and every table index two bytes wide;
//! * [`Variant::SmallX64`] — the same, `/platform:x64` (PE32+);
//! * [`Variant::Large`] — `fixture.cs` and [`LARGE_FILLER`] generated types,
//!   each with a constructor, a method and a `[Note]` attribute: the
//!   `#Strings` and `#Blob` heaps cross 64 KiB, so `HeapSizes` makes their
//!   indexes four bytes, and `MethodDef` crosses 2,048 rows, so the
//!   `HasCustomAttribute` coded index (five tag bits) is four bytes — while
//!   every simple table index stays two;
//! * [`Variant::Huge`] — [`HUGE_FILLER`] generated types: `TypeDef` crosses
//!   16,384 rows and `MethodDef` 65,536, so every coded index that can name
//!   either (`TypeDefOrRef`, `MemberRefParent`, `TypeOrMethodDef`,
//!   `MethodDefOrRef`, `CustomAttributeType`, …) and the simple
//!   `MethodList` index are four bytes.
//!
//! A reader that takes one width for the other is red on the first variant
//! that crosses its boundary.
//!
//! # The host's reader
//!
//! This host has the .NET **runtime** and no SDK, so nothing can be
//! `dotnet build`-ed. The reference is `System.Reflection.Metadata` from the
//! shared framework (`Microsoft.NETCore.App`), called by `src/srm_dump.cs` —
//! compiled by the Framework `csc.exe` with `-nostdlib` against the shared
//! framework's own `System.Private.CoreLib`, `System.Runtime`,
//! `System.Reflection.Metadata`, `System.Collections.Immutable` and
//! `System.Console`, and run by `dotnet` through a generated
//! `runtimeconfig.json`.
//!
//! # The strict gate
//!
//! A host without `csc.exe` or without `dotnet` is a [`Skip`] naming what
//! was looked for; under `RDEX_REQUIRE_CLR_ORACLE=1` (`cargo xtask gate`
//! sets it) the skip is a panic naming the variable.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use rdex::clr_metadata::{ManagedImage, Token, table};
use sha2::{Digest, Sha256};

// Every child this module starts — `csc` and the `srm_dump` helper — runs
// under the shared runner: killed when it stops making progress, named
// with its last lines, and nothing it starts outlives it (task R9 slice
// T2; the wave's rule since GATEFLAKE A).
#[path = "../child_run/mod.rs"]
mod child_run;

// A build is made in a staging directory and published whole by
// `shared_tmp` (task FLAKE-ROOT-2).
#[path = "../shared_tmp/mod.rs"]
#[allow(dead_code)]
mod shared_tmp;

/// The stall window of a child here: no CPU and no output for this long.
/// The slowest child, the helper over the host's 555 assemblies, prints
/// nothing until it ends but is never idle.
const CHILD_STALL: std::time::Duration = std::time::Duration::from_secs(120);

/// Run `command` as `name` under [`child_run`]: its exit status, stdout and
/// stderr. A child that stalls or cannot start is a failure naming it. A
/// child the host would not put in a job (`Finished::job_refused`) is
/// accepted here: `csc` and the helper start no process of their own, so
/// nothing can outlive them, and a pipe still held after the exit is a
/// failure below regardless.
fn run_child(command: Command, name: &str) -> (std::process::ExitStatus, String, String) {
    match child_run::run(
        command,
        name,
        CHILD_STALL,
        std::time::Duration::from_secs(60),
    ) {
        child_run::Outcome::Finished(done) => {
            if let Some(text) = &done.pipes_left_open {
                panic!("{name}: {text}");
            }
            (done.status, done.stdout, done.stderr)
        }
        child_run::Outcome::TimedOut { report, .. }
        | child_run::Outcome::WaitFailed { report, .. } => panic!("{name}: {report}"),
        child_run::Outcome::NotStarted(why) => panic!("{name}: {why}"),
    }
}

/// Generated types in [`Variant::Large`].
pub const LARGE_FILLER: usize = 2_100;
/// Generated types in [`Variant::Huge`].
pub const HUGE_FILLER: usize = 33_000;

/// Why a fixture or the helper could not be built or run here.
#[derive(Debug, Clone)]
pub struct Skip {
    /// Human-readable, naming what was looked for and where.
    pub reason: String,
}

impl Skip {
    /// With `strict_var` set to `1` the skip is a panic naming it;
    /// otherwise it is printed and the caller returns.
    pub fn require(&self, strict_var: &str) {
        let strict = std::env::var(strict_var).as_deref() == Ok("1");
        if strict {
            panic!(
                "{strict_var}=1 but this host cannot build or run the managed fixture: {}. The comparisons that need it did not run, so the test verified nothing.",
                self.reason
            );
        }
        eprintln!(
            "skipping: this host cannot build or run the managed fixture: {}",
            self.reason
        );
    }
}

/// Which build of the fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variant {
    /// `fixture.cs`, AnyCPU (PE32).
    Small,
    /// `fixture.cs`, x64 (PE32+).
    SmallX64,
    /// `fixture.cs` and [`LARGE_FILLER`] generated types.
    Large,
    /// `fixture.cs` and [`HUGE_FILLER`] generated types.
    Huge,
}

impl Variant {
    /// Every variant.
    pub const ALL: [Variant; 4] = [
        Variant::Small,
        Variant::SmallX64,
        Variant::Large,
        Variant::Huge,
    ];

    fn label(self) -> &'static str {
        match self {
            Variant::Small => "small",
            Variant::SmallX64 => "small-x64",
            Variant::Large => "large",
            Variant::Huge => "huge",
        }
    }

    /// How many filler types it carries.
    pub fn filler(self) -> usize {
        match self {
            Variant::Small | Variant::SmallX64 => 0,
            Variant::Large => LARGE_FILLER,
            Variant::Huge => HUGE_FILLER,
        }
    }

    fn platform(self) -> &'static str {
        match self {
            Variant::SmallX64 => "/platform:x64",
            _ => "/platform:anycpu",
        }
    }
}

/// A built fixture.
#[derive(Debug, Clone)]
pub struct Built {
    /// The assembly.
    pub exe: PathBuf,
    /// The source it was compiled from (`fixture.cs` and the filler).
    pub source: String,
    /// The command line.
    pub command: String,
}

impl Built {
    /// The assembly's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.exe)
            .unwrap_or_else(|error| panic!("reading {}: {error}", self.exe.display()))
    }
}

/// The namespace of the generated types.
pub const FILLER_NAMESPACE: &str = "Rdex.Fixture.Filler";

/// The generated type `index`'s name, its method's name, and its `[Note]`
/// text. Long on purpose: at [`LARGE_FILLER`] types the names alone put
/// `#Strings` past 64 KiB (2,100 × 2 × 37 bytes ≈ 155 KB) and the notes put
/// `#Blob` past it (2,100 × about 70 bytes ≈ 147 KB) — the two heaps whose
/// index width `HeapSizes` then doubles.
pub fn filler_names(index: usize) -> (String, String, String) {
    (
        format!("Filler{index:05}_WidensTheStringsHeapIndex"),
        format!("Method{index:05}_WidensTheStringsHeapIndex"),
        format!("filler {index:05}: a note long enough that the blob heap passes 64 KiB"),
    )
}

/// The generated part of a variant's source.
pub fn filler_source(count: usize) -> String {
    let mut out = String::new();
    if count == 0 {
        return out;
    }
    out.push_str("\nnamespace ");
    out.push_str(FILLER_NAMESPACE);
    out.push_str("\n{\n");
    for index in 0..count {
        let (ty, method, note) = filler_names(index);
        out.push_str(&format!(
            "    [Rdex.Fixture.Note(\"{note}\")] public class {ty} {{ public {ty}() {{ }} public int {method}() {{ return {index}; }} }}\n"
        ));
    }
    out.push_str("}\n");
    out
}

/// One type of the fixture: its namespace, its name as the metadata spells
/// it (with the arity suffix), the enclosing type's full name, and its
/// methods by name.
#[derive(Debug, Clone, Copy)]
pub struct FixtureType {
    /// `TypeNamespace` (empty for a nested type).
    pub namespace: &'static str,
    /// `TypeName`.
    pub name: &'static str,
    /// Reflection's full name (`Ns.Outer+Inner`).
    pub full_name: &'static str,
    /// Its generic parameters' names, by position.
    pub generic_params: &'static [&'static str],
    /// Its methods' names, in declaration order.
    pub methods: &'static [&'static str],
    /// Where the source spells each method, for the source check: the
    /// substring of `fixture.cs` that declares it (`.ctor` is the
    /// constructor's `Name(`).
    pub spelled: &'static [&'static str],
}

/// Every type `fixture.cs` defines, with every method, and the one row the
/// compiler adds (`<Module>`, spelled nowhere: it is the module's own type
/// and every assembly has it).
pub const FIXTURE_TYPES: &[FixtureType] = &[
    FixtureType {
        namespace: "",
        name: "<Module>",
        full_name: "<Module>",
        generic_params: &[],
        methods: &[],
        spelled: &[],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "NoteAttribute",
        full_name: "Rdex.Fixture.NoteAttribute",
        generic_params: &[],
        methods: &[".ctor"],
        spelled: &["public NoteAttribute(string text)"],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "IShape",
        full_name: "Rdex.Fixture.IShape",
        generic_params: &[],
        methods: &["Area"],
        spelled: &["double Area();"],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "IScalable",
        full_name: "Rdex.Fixture.IScalable",
        generic_params: &[],
        methods: &["Scale"],
        spelled: &["void Scale(double factor);"],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "Circle",
        full_name: "Rdex.Fixture.Circle",
        generic_params: &[],
        methods: &[".ctor", "Area", "Rdex.Fixture.IScalable.Scale"],
        spelled: &[
            "public Circle(double radius)",
            "public double Area()",
            "void IScalable.Scale(double factor)",
        ],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "Shape`1",
        full_name: "Rdex.Fixture.Shape`1",
        generic_params: &["T"],
        methods: &[".ctor", "Measure", "Convert"],
        spelled: &[
            "protected Shape()",
            "public abstract T Measure();",
            "public TOut Convert<TOut>(",
        ],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "Box`2",
        full_name: "Rdex.Fixture.Box`2",
        generic_params: &["TKey", "TValue"],
        methods: &[".ctor", "Put"],
        spelled: &["public Box()", "public void Put(TKey key, TValue value)"],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "Point",
        full_name: "Rdex.Fixture.Point",
        generic_params: &[],
        methods: &["Sum"],
        spelled: &["public int Sum()"],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "Color",
        full_name: "Rdex.Fixture.Color",
        generic_params: &[],
        methods: &[],
        spelled: &[],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "Native",
        full_name: "Rdex.Fixture.Native",
        generic_params: &[],
        methods: &["GetTickCount"],
        spelled: &["public static extern uint GetTickCount();"],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "Program",
        full_name: "Rdex.Fixture.Program",
        generic_params: &[],
        methods: &["Main"],
        spelled: &["public static void Main(string[] args)"],
    },
    FixtureType {
        namespace: "Rdex.Fixture",
        name: "Bodies",
        full_name: "Rdex.Fixture.Bodies",
        generic_params: &[],
        methods: &["Empty", "Guarded"],
        spelled: &[
            "public static void Empty() { }",
            "public static int Guarded(int value)",
        ],
    },
    FixtureType {
        namespace: "",
        name: "Builder",
        full_name: "Rdex.Fixture.Circle+Builder",
        generic_params: &[],
        methods: &[".ctor", "Build"],
        spelled: &["public Builder()", "public Circle Build(double r)"],
    },
    FixtureType {
        namespace: "",
        name: "Step",
        full_name: "Rdex.Fixture.Circle+Builder+Step",
        generic_params: &[],
        methods: &[".ctor", "Next"],
        spelled: &["public Step()", "public int Next(int value)"],
    },
    FixtureType {
        namespace: "",
        name: "Entry",
        full_name: "Rdex.Fixture.Box`2+Entry",
        // C# gives a type nested in a generic type its enclosing type's
        // parameters again (ECMA-335 II.10.7.1), so `Entry` has two.
        generic_params: &["TKey", "TValue"],
        methods: &[".ctor", "Key"],
        spelled: &["public Entry()", "public TKey Key()"],
    },
    FixtureType {
        namespace: "Rdex.Fixture.Deep.Inner",
        name: "Leaf",
        full_name: "Rdex.Fixture.Deep.Inner.Leaf",
        generic_params: &[],
        methods: &[".ctor", "Describe"],
        spelled: &["public Leaf()", "public string Describe()"],
    },
];

/// The namespaces `fixture.cs` declares.
pub const FIXTURE_NAMESPACES: &[&str] = &["Rdex.Fixture", "Rdex.Fixture.Deep.Inner"];

/// The method `Main` is the entry point of.
pub const ENTRY_POINT: (&str, &str) = ("Rdex.Fixture.Program", "Main");

/// The P/Invoke: a method with no RVA.
pub const PINVOKE: (&str, &str) = ("Rdex.Fixture.Native", "GetTickCount");

/// `src/<name>`.
pub fn source_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("clr_fixture")
        .join("src")
        .join(name)
}

/// `fixture.cs` as checked in.
pub fn fixture_source() -> String {
    std::fs::read_to_string(source_path("fixture.cs"))
        .unwrap_or_else(|error| panic!("reading fixture.cs: {error}"))
}

fn cache_root() -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("CARGO_TARGET_TMPDIR is target/tmp")
        .join("clr-fixtures");
    std::fs::create_dir_all(&root)
        .unwrap_or_else(|error| panic!("creating {}: {error}", root.display()));
    root
}

/// The .NET Framework 4 C# compiler, where Windows installs it.
pub fn find_csc() -> Result<PathBuf, Skip> {
    let windir = std::env::var_os("WINDIR")
        .or_else(|| std::env::var_os("SystemRoot"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let csc = windir
        .join("Microsoft.NET")
        .join("Framework64")
        .join("v4.0.30319")
        .join("csc.exe");
    if csc.is_file() {
        Ok(csc)
    } else {
        Err(Skip {
            reason: format!(
                "no .NET Framework 4 C# compiler at {} (the .NET Framework 4.x, which every supported Windows ships)",
                csc.display()
            ),
        })
    }
}

/// `dotnet` and the newest `Microsoft.NETCore.App` shared framework beside
/// it.
#[derive(Debug, Clone)]
pub struct Dotnet {
    /// `dotnet.exe`.
    pub host: PathBuf,
    /// `shared/Microsoft.NETCore.App/<version>`.
    pub framework: PathBuf,
    /// `<version>`.
    pub version: String,
}

/// Find `dotnet` (`DOTNET_ROOT`, then `%ProgramFiles%\dotnet`) and its
/// newest shared framework.
pub fn find_dotnet() -> Result<Dotnet, Skip> {
    let mut roots = Vec::new();
    if let Some(root) = std::env::var_os("DOTNET_ROOT") {
        roots.push(PathBuf::from(root));
    }
    if let Some(program_files) = std::env::var_os("ProgramFiles") {
        roots.push(PathBuf::from(program_files).join("dotnet"));
    }
    roots.push(PathBuf::from(r"C:\Program Files\dotnet"));
    for root in &roots {
        let host = root.join("dotnet.exe");
        let shared = root.join("shared").join("Microsoft.NETCore.App");
        if !host.is_file() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&shared) else {
            continue;
        };
        let mut versions: Vec<(Vec<u32>, String)> = entries
            .filter_map(Result::ok)
            .filter(|e| e.path().join("System.Reflection.Metadata.dll").is_file())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let key: Option<Vec<u32>> = name
                    .split(['.', '-'])
                    .take(3)
                    .map(|p| p.parse().ok())
                    .collect();
                key.map(|k| (k, name))
            })
            .collect();
        versions.sort();
        if let Some((_, version)) = versions.pop() {
            return Ok(Dotnet {
                host,
                framework: shared.join(&version),
                version,
            });
        }
    }
    Err(Skip {
        reason: format!(
            "no dotnet.exe with a Microsoft.NETCore.App shared framework holding System.Reflection.Metadata.dll under {}",
            roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    })
}

static BUILD_LOCK: Mutex<()> = Mutex::new(());

fn hash_key(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher
        .finalize()
        .iter()
        .take(12)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Compile `sources` (written to `<dir>/<file name>`) with `csc` and `args`
/// into `<dir>/<output>`, cached by the key: the build is made in a staging
/// directory and published whole (`shared_tmp::publish`), so an interrupted
/// or concurrent build never leaves a half-written output under the key.
fn compile(
    key: &str,
    label: &str,
    source_name: &str,
    source: &str,
    output: &str,
    args: &[String],
) -> Result<(PathBuf, String), Skip> {
    let csc = find_csc()?;
    let directory = cache_root().join(format!("{key}-{label}"));
    let built = directory.join(output);
    let command_file = directory.join("command.txt");
    let _guard = BUILD_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if built.is_file() && command_file.is_file() {
        let command = std::fs::read_to_string(&command_file).unwrap_or_default();
        return Ok((built, command));
    }
    let staging = shared_tmp::staging(&directory).unwrap_or_else(|error| panic!("{error}"));
    let source_path = staging.join(source_name);
    std::fs::write(&source_path, source)
        .unwrap_or_else(|error| panic!("writing {}: {error}", source_path.display()));
    let mut command = Command::new(&csc);
    command.current_dir(&staging);
    command.arg("-nologo");
    command.args(args);
    command.arg(format!("-out:{output}"));
    command.arg(source_name);
    let command_line = format!(
        "{} {}",
        csc.display(),
        command
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let (status, stdout, stderr) = run_child(command, &format!("csc building `{label}`"));
    if !status.success() || !staging.join(output).is_file() {
        panic!(
            "the managed fixture `{label}` did not build — a fixture defect, not a host capability, so a failure and not a skip. {} exited {status} and said:\n{stdout}{stderr}\ncommand: {command_line}",
            csc.display(),
        );
    }
    std::fs::write(staging.join("command.txt"), &command_line)
        .unwrap_or_else(|error| panic!("writing the command file: {error}"));
    // Another process may have published its own build first; its output
    // is the same key's, so either is the answer. Until task FLAKE-ROOT-2 a
    // rename refused while a handle was open inside the staged directory
    // (os error 5) left nothing published and panicked here; `publish`
    // answers it with this build where it is.
    let built =
        shared_tmp::publish(&staging, &directory, output).unwrap_or_else(|error| panic!("{error}"));
    Ok((built, command_line))
}

/// Build `variant`, or say why this host cannot.
pub fn build(variant: Variant) -> Result<Built, Skip> {
    let csc = find_csc()?;
    let mut source = fixture_source();
    source.push_str(&filler_source(variant.filler()));
    let args = vec![
        variant.platform().to_string(),
        "-target:exe".to_string(),
        "-optimize-".to_string(),
        "-debug-".to_string(),
    ];
    let key = hash_key(&[
        source.as_bytes(),
        args.join(" ").as_bytes(),
        csc.to_string_lossy().as_bytes(),
    ]);
    let (exe, command) = compile(
        &key,
        variant.label(),
        "fixture.cs",
        &source,
        "fixture.exe",
        &args,
    )?;
    Ok(Built {
        exe,
        source,
        command,
    })
}

/// Build `src/signatures.cs` (R9 slice T1): a library with one member per
/// signature shape the C# 5 compiler writes, `-unsafe` for its pointers.
pub fn build_signatures() -> Result<Built, Skip> {
    let csc = find_csc()?;
    let source = std::fs::read_to_string(source_path("signatures.cs"))
        .unwrap_or_else(|error| panic!("reading signatures.cs: {error}"));
    let args = vec![
        "/platform:anycpu".to_string(),
        "-target:library".to_string(),
        "-unsafe".to_string(),
        "-optimize-".to_string(),
        "-debug-".to_string(),
    ];
    let key = hash_key(&[
        source.as_bytes(),
        args.join(" ").as_bytes(),
        csc.to_string_lossy().as_bytes(),
    ]);
    let (exe, command) = compile(
        &key,
        "signatures",
        "signatures.cs",
        &source,
        "signatures.dll",
        &args,
    )?;
    Ok(Built {
        exe,
        source,
        command,
    })
}

/// Build `src/interop.cs` (R9 slice T2): a library with every shape of the
/// interop tables and of custom-attribute values the C# 5 compiler writes.
pub fn build_interop() -> Result<Built, Skip> {
    let csc = find_csc()?;
    let source = std::fs::read_to_string(source_path("interop.cs"))
        .unwrap_or_else(|error| panic!("reading interop.cs: {error}"));
    let args = vec![
        "/platform:anycpu".to_string(),
        "-target:library".to_string(),
        "-optimize-".to_string(),
        "-debug-".to_string(),
    ];
    let key = hash_key(&[
        source.as_bytes(),
        args.join(" ").as_bytes(),
        csc.to_string_lossy().as_bytes(),
    ]);
    let (exe, command) = compile(&key, "interop", "interop.cs", &source, "interop.dll", &args)?;
    Ok(Built {
        exe,
        source,
        command,
    })
}

/// One `--attrblobs` case: a constructor signature, a value blob, and the
/// generic attribute type's `TypeSpec` when there is one.
pub type AttrBlobCase = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

/// The `srm_dump` helper, built and ready to run.
#[derive(Debug, Clone)]
pub struct Helper {
    /// The helper's assembly.
    pub dll: PathBuf,
    /// The `dotnet` it runs under.
    pub dotnet: Dotnet,
}

/// Build `src/srm_dump.cs` against the newest shared framework.
pub fn build_helper() -> Result<Helper, Skip> {
    let dotnet = find_dotnet()?;
    let source = std::fs::read_to_string(source_path("srm_dump.cs"))
        .unwrap_or_else(|error| panic!("reading srm_dump.cs: {error}"));
    let reference = |name: &str| format!("-r:{}", dotnet.framework.join(name).display());
    let args = vec![
        "-nostdlib+".to_string(),
        "-noconfig".to_string(),
        "-target:exe".to_string(),
        // `--blobs` builds a `BlobReader` over a byte array, which takes a
        // pointer (R9 slice T1).
        "-unsafe".to_string(),
        reference("System.Private.CoreLib.dll"),
        reference("System.Runtime.dll"),
        reference("System.Reflection.Metadata.dll"),
        reference("System.Collections.Immutable.dll"),
        reference("System.Console.dll"),
    ];
    let key = hash_key(&[
        source.as_bytes(),
        args.join(" ").as_bytes(),
        dotnet.version.as_bytes(),
    ]);
    let (dll, _) = compile(
        &key,
        "srm-dump",
        "srm_dump.cs",
        &source,
        "srm_dump.dll",
        &args,
    )?;
    let config = dll.with_file_name("srm_dump.runtimeconfig.json");
    if !config.is_file() {
        // `version` is the framework found; roll-forward is not asked for.
        let text = format!(
            "{{\"runtimeOptions\":{{\"framework\":{{\"name\":\"Microsoft.NETCore.App\",\"version\":\"{}\"}}}}}}",
            dotnet.version
        );
        std::fs::write(&config, text)
            .unwrap_or_else(|error| panic!("writing {}: {error}", config.display()));
    }
    Ok(Helper { dll, dotnet })
}

impl Helper {
    /// Run the helper over `assemblies` (passed as a list file: the host's
    /// shipped assemblies are more than one command line holds) and return
    /// the path of its output, which the caller reads and removes.
    pub fn dump(&self, assemblies: &[PathBuf]) -> PathBuf {
        self.run_over_list(None, assemblies)
    }

    /// [`dump`](Self::dump) in the helper's `--signatures` mode: every
    /// `Field`, `MethodDef`, `MemberRef` and `TypeSpec` signature decoded by
    /// SRM's `SignatureDecoder` (R9 slice T1).
    pub fn dump_signatures(&self, assemblies: &[PathBuf]) -> PathBuf {
        self.run_over_list(Some("--signatures"), assemblies)
    }

    /// The helper's `--blobs` mode over `blobs` (`(kind, bytes)`, kind
    /// `method`, `field`, `memberref` or `typespec`): the path of its
    /// output, one `blob\t<line>\t<kind>\t<answer>` line per blob, numbered
    /// from 1 (R9 slice T1).
    pub fn dump_blobs(&self, blobs: &[(&str, Vec<u8>)]) -> PathBuf {
        let stem = self.stem("blobs");
        let out = self.dll.with_file_name(format!("{stem}.txt"));
        let input = self.dll.with_file_name(format!("{stem}.in"));
        let mut text = String::new();
        for (kind, bytes) in blobs {
            text.push_str(kind);
            text.push('\t');
            for b in bytes {
                text.push_str(&format!("{b:02x}"));
            }
            text.push('\n');
        }
        std::fs::write(&input, text)
            .unwrap_or_else(|error| panic!("writing {}: {error}", input.display()));
        self.run(&["--blobs".as_ref(), out.as_os_str(), input.as_os_str()]);
        let _ = std::fs::remove_file(&input);
        out
    }

    /// The shared framework's `System.Private.CoreLib.dll`, where the
    /// runtime's own enums (`AttributeTargets`, `CallingConvention`, …) are
    /// defined: in every resolution list of the `--interop` mode.
    pub fn corelib(&self) -> PathBuf {
        self.dotnet.framework.join("System.Private.CoreLib.dll")
    }

    /// The helper's `--interop` mode over `assemblies`, its enums resolved
    /// from `resolution` (R9 slice T2): the path of its output.
    pub fn dump_interop(&self, resolution: &[PathBuf], assemblies: &[PathBuf]) -> PathBuf {
        let stem = self.stem("interop");
        let out = self.dll.with_file_name(format!("{stem}.txt"));
        let write_list = |suffix: &str, paths: &[PathBuf]| {
            let list = self.dll.with_file_name(format!("{stem}.{suffix}"));
            let mut text = String::new();
            for path in paths {
                text.push_str(&path.to_string_lossy());
                text.push('\n');
            }
            std::fs::write(&list, text)
                .unwrap_or_else(|error| panic!("writing {}: {error}", list.display()));
            list
        };
        let resolution_list = write_list("resolution", resolution);
        let assembly_list = write_list("list", assemblies);
        let resolution_arg = std::ffi::OsString::from(format!("@{}", resolution_list.display()));
        let assembly_arg = std::ffi::OsString::from(format!("@{}", assembly_list.display()));
        self.run(&[
            "--interop".as_ref(),
            out.as_os_str(),
            &resolution_arg,
            &assembly_arg,
        ]);
        let _ = std::fs::remove_file(&resolution_list);
        let _ = std::fs::remove_file(&assembly_list);
        out
    }

    /// The helper's `--attrblobs` mode over `cases` (`(constructor
    /// signature, value, generic attribute TypeSpec)`): the path of its
    /// output and of the metadata image it built (R9 slice T2).
    pub fn dump_attr_blobs(&self, cases: &[AttrBlobCase]) -> (PathBuf, PathBuf) {
        let stem = self.stem("attrblobs");
        let out = self.dll.with_file_name(format!("{stem}.txt"));
        let input = self.dll.with_file_name(format!("{stem}.in"));
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut text = String::new();
        for (signature, value, spec) in cases {
            text.push_str(&hex(signature));
            text.push('\t');
            text.push_str(&hex(value));
            text.push('\t');
            text.push_str(&spec.as_deref().map_or("-".to_string(), hex));
            text.push('\n');
        }
        std::fs::write(&input, text)
            .unwrap_or_else(|error| panic!("writing {}: {error}", input.display()));
        self.run(&["--attrblobs".as_ref(), out.as_os_str(), input.as_os_str()]);
        let _ = std::fs::remove_file(&input);
        let image = self.dll.with_file_name(format!("{stem}.txt.md"));
        (out, image)
    }

    /// The helper's `--interophostile` mode (R9 slice T2 fix round 1): the
    /// path of its `--interop` lines and of the metadata image it built.
    pub fn dump_interop_hostile(&self) -> (PathBuf, PathBuf) {
        let stem = self.stem("interophostile");
        let out = self.dll.with_file_name(format!("{stem}.txt"));
        self.run(&["--interophostile".as_ref(), out.as_os_str()]);
        let image = self.dll.with_file_name(format!("{stem}.txt.md"));
        (out, image)
    }

    /// The helper's `--slice` mode (task FUZZ): a metadata root built by
    /// SRM's `MetadataBuilder` from `types` `TypeDef`s of `input` from row
    /// `first` (and `<Module>`), each with at most `members` fields and
    /// methods — the fuzz seeds' "small slices of the pinned winmd".
    pub fn slice(&self, input: &Path, first: u32, types: u32, members: u32) -> Vec<u8> {
        let out = self
            .dll
            .with_file_name(format!("{}.md", self.stem("slice")));
        let numbers = [first.to_string(), types.to_string(), members.to_string()];
        self.run(&[
            "--slice".as_ref(),
            input.as_os_str(),
            out.as_os_str(),
            numbers[0].as_ref(),
            numbers[1].as_ref(),
            numbers[2].as_ref(),
        ]);
        let root = std::fs::read(&out)
            .unwrap_or_else(|error| panic!("reading {}: {error}", out.display()));
        let _ = std::fs::remove_file(&out);
        root
    }

    fn stem(&self, what: &str) -> String {
        format!(
            "{what}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        )
        .replace(['(', ')'], "")
    }

    fn run_over_list(&self, mode: Option<&str>, assemblies: &[PathBuf]) -> PathBuf {
        let stem = self.stem(mode.map_or("dump", |m| m.trim_start_matches('-')));
        let out = self.dll.with_file_name(format!("{stem}.txt"));
        let list = self.dll.with_file_name(format!("{stem}.list"));
        let mut text = String::new();
        for path in assemblies {
            text.push_str(&path.to_string_lossy());
            text.push('\n');
        }
        std::fs::write(&list, text)
            .unwrap_or_else(|error| panic!("writing {}: {error}", list.display()));
        let list_arg = std::ffi::OsString::from(format!("@{}", list.display()));
        let mut args: Vec<&std::ffi::OsStr> = Vec::new();
        if let Some(mode) = mode {
            args.push(mode.as_ref());
        }
        args.push(out.as_os_str());
        args.push(&list_arg);
        self.run(&args);
        let _ = std::fs::remove_file(&list);
        out
    }

    fn run(&self, args: &[&std::ffi::OsStr]) {
        let mut command = Command::new(&self.dotnet.host);
        command.arg(&self.dll).args(args);
        let (status, stdout, stderr) = run_child(command, "the srm_dump helper");
        assert!(
            status.success(),
            "the srm_dump helper exited {status}: {stdout}{stderr}"
        );
    }
}

/// The fixture with two names changed in `#Strings` — what an obfuscator
/// writes: `Circle` becomes `C`, 0xFF, 0xC3, `cle` (a byte no UTF-8 has, then
/// a lead byte with no continuation) and `Point` becomes `Po`, TAB, `nt` (a
/// control character in a name). Both readers must read the same text out
/// of them. Found by their own terminators (`\0Circle\0` is in no other
/// heap: `#US` is UTF-16).
pub fn odd_names_fixture(clean: &[u8]) -> Vec<u8> {
    let mut bytes = clean.to_vec();
    for (name, patch) in [
        (&b"\0Circle\0"[..], &[(2usize, 0xFFu8), (3, 0xC3)][..]),
        (&b"\0Point\0"[..], &[(3usize, b'\t')][..]),
    ] {
        let at = bytes
            .windows(name.len())
            .position(|w| w == name)
            .unwrap_or_else(|| panic!("{:?} is in the fixture's #Strings", name));
        for &(offset, byte) in patch {
            bytes[at + offset] = byte;
        }
    }
    bytes
}

/// The method whose body is a tiny header with two bytes of code
/// (`nop; ret`), and the one whose body is a fat header with a local and an
/// exception section — see `Bodies` in `fixture.cs`.
pub const TINY_BODY: (&str, &str) = ("Rdex.Fixture.Bodies", "Empty");
/// See [`TINY_BODY`].
pub const FAT_BODY: (&str, &str) = ("Rdex.Fixture.Bodies", "Guarded");

// ---------------------------------------------------------------------------
// Where the metadata is, found without the reader under test
// ---------------------------------------------------------------------------

/// The file offset of `rva`, through `object`'s section table; `None` when
/// no section's raw data holds it.
pub fn try_file_offset(bytes: &[u8], rva: u32) -> Option<usize> {
    use object::pe::{ImageNtHeaders32, ImageNtHeaders64};
    use object::read::pe::PeFile;
    let range = match object::read::pe::optional_header_magic(bytes).ok()? {
        object::pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => PeFile::<ImageNtHeaders64>::parse(bytes)
            .ok()?
            .section_table()
            .pe_file_range_at(rva),
        _ => PeFile::<ImageNtHeaders32>::parse(bytes)
            .ok()?
            .section_table()
            .pe_file_range_at(rva),
    };
    range.map(|(offset, _)| offset as usize)
}

/// [`try_file_offset`], for an RVA the fixture is known to hold.
pub fn file_offset(bytes: &[u8], rva: u32) -> usize {
    try_file_offset(bytes, rva).unwrap_or_else(|| panic!("RVA {rva:#x} is in no section"))
}

/// Where a fixture's metadata is in the file, found through `object` and a
/// parser of the root written here — not through the reader under test.
pub struct Located {
    /// The CLR header's file offset.
    pub clr_header: usize,
    /// The metadata root's file offset.
    pub root: usize,
    /// `(name, header's file offset, stream's file offset, size)`.
    pub streams: Vec<(String, usize, usize, u32)>,
}

/// The COM descriptor's RVA and size, through `object`.
pub fn com_descriptor(bytes: &[u8]) -> Option<(u32, u32)> {
    use object::LittleEndian as LE;
    use object::pe::{ImageNtHeaders32, ImageNtHeaders64};
    use object::read::pe::PeFile;
    let dir = match object::read::pe::optional_header_magic(bytes).ok()? {
        object::pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => *PeFile::<ImageNtHeaders64>::parse(bytes)
            .ok()?
            .data_directory(14)?,
        _ => *PeFile::<ImageNtHeaders32>::parse(bytes)
            .ok()?
            .data_directory(14)?,
    };
    Some((dir.virtual_address.get(LE), dir.size.get(LE)))
}

/// [`Located`] for any managed image, or `None` where the bytes do not lay
/// it out (the shipped population is read through this too, so it never
/// panics on a file).
pub fn try_locate(bytes: &[u8]) -> Option<Located> {
    let (rva, _) = com_descriptor(bytes)?;
    let clr_header = try_file_offset(bytes, rva)?;
    let u32_at = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    let u16_at = |at: usize| -> Option<u16> {
        Some(u16::from_le_bytes(
            bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
        ))
    };
    let root = try_file_offset(bytes, u32_at(clr_header.checked_add(8)?)?)?;
    if bytes.get(root..root.checked_add(4)?)? != b"BSJB" {
        return None;
    }
    let version_length = u32_at(root + 12)? as usize;
    let count = u16_at(root.checked_add(16 + version_length + 2)?)?;
    let mut at = root + 16 + version_length + 4;
    let mut streams = Vec::new();
    for _ in 0..count {
        let offset = u32_at(at)? as usize;
        let size = u32_at(at + 4)?;
        let name_bytes = bytes.get(at + 8..)?;
        let name_end = name_bytes.iter().take(32).position(|&b| b == 0)?;
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
        streams.push((name, at, root.checked_add(offset)?, size));
        at += 8 + (name_end + 1).div_ceil(4) * 4;
    }
    Some(Located {
        clr_header,
        root,
        streams,
    })
}

/// [`try_locate`], for the fixture.
pub fn locate(bytes: &[u8]) -> Located {
    try_locate(bytes).expect("the fixture's metadata is where its headers say")
}

impl Located {
    /// `(header's file offset, stream's file offset, size)` of `name`.
    pub fn stream(&self, name: &str) -> (usize, usize, u32) {
        let (_, header, data, size) = self
            .streams
            .iter()
            .find(|s| s.0 == name)
            .unwrap_or_else(|| panic!("no stream {name}"));
        (*header, *data, *size)
    }

    /// The file offset of row `rid`'s byte `column` of `table`, from the
    /// clean read's table places (which the host oracle holds to SRM).
    pub fn cell(&self, image: &ManagedImage, t: u8, rid: u32, column: usize) -> usize {
        let place = image.tables[usize::from(t)];
        assert!(rid >= 1 && rid <= place.rows, "row {rid} of table {t:#x}");
        self.root + place.offset as usize + (rid as usize - 1) * place.row_size as usize + column
    }
}

/// Write a little-endian `u16` at `at`.
pub fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

/// Write a little-endian `u32` at `at`.
pub fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_clean(clean: &[u8]) -> ManagedImage {
    rdex::clr_metadata::read_managed_image(clean)
        .unwrap_or_else(|error| panic!("the clean fixture was refused: {error}"))
        .expect("the fixture is a managed image")
}

/// The token and RVA of `ty::name` in `image`.
pub fn method_at(image: &ManagedImage, (ty, name): (&str, &str)) -> (Token, u32) {
    image
        .methods()
        .find(|(t, m)| t.full_name == ty && m.name == name)
        .and_then(|(_, m)| Some((m.token, m.rva?)))
        .unwrap_or_else(|| panic!("no method {ty}::{name} with a body"))
}

// ---------------------------------------------------------------------------
// Hostile copies: what the review of task 12 probed, as bytes
// ---------------------------------------------------------------------------

/// `Large` with `CustomAttribute` row 1's `Parent` (a four-byte
/// `HasCustomAttribute` index there, five tag bits) naming `TypeDef` row
/// `0x0100_0001` — a row part above 24 bits, which masking turns into
/// `TypeDef` row 1 (review I1). SRM refuses it ("Invalid coded index").
pub fn coded_row_above_24_bits(large: &[u8]) -> Vec<u8> {
    let image = read_clean(large);
    assert_eq!(
        image.tables[usize::from(table::CUSTOM_ATTRIBUTE)].row_size,
        10,
        "Large's HasCustomAttribute index is four bytes"
    );
    let at = locate(large);
    let mut bytes = large.to_vec();
    put32(
        &mut bytes,
        at.cell(&image, table::CUSTOM_ATTRIBUTE, 1, 0),
        (0x0100_0001 << 5) | 3,
    );
    bytes
}

/// `Small` with its `#~` stream renamed `#-` (review M5): the same tables,
/// read as the uncompressed stream several obfuscators write.
pub fn uncompressed_table_stream(small: &[u8]) -> Vec<u8> {
    let at = locate(small);
    let (header, _, _) = at.stream("#~");
    let mut bytes = small.to_vec();
    assert_eq!(&bytes[header + 8..header + 12], b"#~\0\0");
    bytes[header + 9] = b'-';
    bytes
}

/// The IL method with the lowest body RVA.
fn first_il_body(image: &ManagedImage) -> (Token, u32) {
    image
        .methods()
        .filter(|(_, m)| !m.is_native())
        .filter_map(|(_, m)| Some((m.token, m.rva?)))
        .min_by_key(|&(_, rva)| rva)
        .expect("an IL body")
}

/// `Small` with its first IL body's first byte set to 0x00 — "neither tiny
/// nor fat", what a body encrypted in place reads as (review I2's probe).
/// Returns the bytes and the method's token.
pub fn first_body_byte_zeroed(small: &[u8]) -> (Vec<u8>, Token) {
    let image = read_clean(small);
    let (token, rva) = first_il_body(&image);
    let mut bytes = small.to_vec();
    bytes[file_offset(small, rva)] = 0x00;
    (bytes, token)
}

/// `Small` with `MethodDef` row 1's RVA outside every section.
pub fn method_rva_outside_sections(small: &[u8]) -> (Vec<u8>, Token) {
    let image = read_clean(small);
    let at = locate(small);
    let mut bytes = small.to_vec();
    put32(
        &mut bytes,
        at.cell(&image, table::METHOD_DEF, 1, 0),
        0x7FFF_FFF0,
    );
    (bytes, Token::new(table::METHOD_DEF, 1))
}

/// `Small` with [`FAT_BODY`]'s `CodeSize` at 1 MiB: its code runs past the
/// end of its section.
pub fn body_past_section_end(small: &[u8]) -> (Vec<u8>, Token) {
    let image = read_clean(small);
    let (token, rva) = method_at(&image, FAT_BODY);
    let mut bytes = small.to_vec();
    let header = file_offset(small, rva);
    assert_eq!(bytes[header] & 3, 3, "a fat header");
    put32(&mut bytes, header + 4, 0x0010_0000);
    (bytes, token)
}

/// `Small` with [`FAT_BODY`]'s `LocalVarSigTok` set to `local` (review M8:
/// `0x1100_0000` is the nil `StandAloneSig`, `0x0200_0001` a `TypeDef`).
pub fn local_signature(small: &[u8], local: u32) -> (Vec<u8>, Token) {
    let image = read_clean(small);
    let (token, rva) = method_at(&image, FAT_BODY);
    let mut bytes = small.to_vec();
    put32(&mut bytes, file_offset(small, rva) + 8, local);
    (bytes, token)
}

/// `Small` with the last two bytes of `#Strings`' last name zeroed — so the
/// trimmed heap (SRM's `StringHeap.TrimEnd`) ends two bytes earlier and
/// those bytes are padding — and `Circle`'s `TypeName` pointing `past`
/// bytes past the trimmed end: 0 is the empty name to SRM, 1 is outside
/// its heap (review M8). Returns the bytes and the offset written.
pub fn name_in_trimmed_padding(small: &[u8], past: u32) -> (Vec<u8>, u32) {
    let image = read_clean(small);
    let at = locate(small);
    let (_, strings, size) = at.stream("#Strings");
    let mut bytes = small.to_vec();
    let heap = &mut bytes[strings..strings + size as usize];
    let last = heap.iter().rposition(|&b| b != 0).expect("a name");
    assert!(
        heap[last - 2] != 0,
        "the last name is longer than two bytes"
    );
    heap[last - 1] = 0;
    heap[last] = 0;
    // The trimmed heap now ends at `last`: its last name's terminator is
    // at `last - 1`.
    let offset = last as u32 + past;
    let circle = image
        .types
        .iter()
        .find(|t| t.full_name == "Rdex.Fixture.Circle")
        .expect("Circle")
        .token
        .rid();
    assert!(offset <= 0xFFFF, "a two-byte #Strings index in Small");
    put16(
        &mut bytes,
        at.cell(&image, table::TYPE_DEF, circle, 4),
        offset as u16,
    );
    (bytes, offset)
}

/// `Small` with `MemberRef` row 1's `Class` the nil `TypeRef` (tag 1, row
/// 0) and `CustomAttribute` row 1's `Parent` the nil `TypeDef` and `Type`
/// the nil `MemberRef` — nil coded indexes with non-zero tags (review M8).
pub fn nil_coded_indexes_with_tags(small: &[u8]) -> Vec<u8> {
    let image = read_clean(small);
    let at = locate(small);
    let mut bytes = small.to_vec();
    put16(&mut bytes, at.cell(&image, table::MEMBER_REF, 1, 0), 1);
    put16(
        &mut bytes,
        at.cell(&image, table::CUSTOM_ATTRIBUTE, 1, 0),
        3,
    );
    put16(
        &mut bytes,
        at.cell(&image, table::CUSTOM_ATTRIBUTE, 1, 2),
        3,
    );
    bytes
}

/// `Small` with [`TINY_BODY`]'s `ImplFlags` code type set to `Native`: a
/// crafted mixed-mode method (review M7) — no C++/CLI compiler builds one
/// here, so this is the fixture that allows the assertion.
pub fn method_marked_native(small: &[u8]) -> (Vec<u8>, Token) {
    let image = read_clean(small);
    let at = locate(small);
    let (token, _) = method_at(&image, TINY_BODY);
    let mut bytes = small.to_vec();
    put16(
        &mut bytes,
        at.cell(&image, table::METHOD_DEF, token.rid(), 4),
        0x0001,
    );
    (bytes, token)
}

/// `Small` with every byte of `#Strings` from its last name's terminator to
/// the heap's end set to `A`: the heap's last byte is not zero, so neither
/// reader trims it, and the last name has no terminator before the end
/// (fix round 1b). Returns the bytes and the last name as it now reads to
/// the end of the heap.
pub fn last_name_unterminated(small: &[u8]) -> (Vec<u8>, String) {
    let at = locate(small);
    let (_, strings, size) = at.stream("#Strings");
    let mut bytes = small.to_vec();
    let heap = &mut bytes[strings..strings + size as usize];
    let last = heap.iter().rposition(|&b| b != 0).expect("a name");
    let start = heap[..last]
        .iter()
        .rposition(|&b| b == 0)
        .expect("a terminator")
        + 1;
    for b in &mut heap[last + 1..] {
        *b = b'A';
    }
    let name = String::from_utf8_lossy(&heap[start..]).into_owned();
    (bytes, name)
}

/// `Small` with [`ENTRY_POINT`]'s fat header stating `dwords` four-byte
/// words instead of 3 (fix round 1b). `Main` has a local and no exception
/// section, so a fat header with nothing after its code. Returns the bytes
/// and the method's token.
pub fn fat_header_size(small: &[u8], dwords: u16) -> (Vec<u8>, Token) {
    let image = read_clean(small);
    let (token, rva) = method_at(&image, ENTRY_POINT);
    let mut bytes = small.to_vec();
    let header = file_offset(small, rva);
    let flags = u16::from_le_bytes([bytes[header], bytes[header + 1]]);
    assert_eq!(flags & 3, 3, "Main has a fat header");
    assert_eq!(flags >> 12, 3, "of three dwords");
    assert_eq!(flags & 0x08, 0, "and no exception section");
    put16(&mut bytes, header, (flags & 0x0FFF) | (dwords << 12));
    (bytes, token)
}

/// The `.text` section's `(VirtualAddress, VirtualSize, PointerToRawData,
/// SizeOfRawData)`, through `object`.
pub fn text_section(bytes: &[u8]) -> (u32, u32, u32, u32) {
    use object::LittleEndian as LE;
    use object::pe::{ImageNtHeaders32, ImageNtHeaders64};
    use object::read::pe::PeFile;
    let find = |table: &object::read::pe::SectionTable<'_>| {
        table
            .iter()
            .find(|s| &s.name == b".text\0\0\0")
            .map(|s| {
                (
                    s.virtual_address.get(LE),
                    s.virtual_size.get(LE),
                    s.pointer_to_raw_data.get(LE),
                    s.size_of_raw_data.get(LE),
                )
            })
            .expect("a .text section")
    };
    match object::read::pe::optional_header_magic(bytes).expect("a PE") {
        object::pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => find(
            &PeFile::<ImageNtHeaders64>::parse(bytes)
                .unwrap()
                .section_table(),
        ),
        _ => find(
            &PeFile::<ImageNtHeaders32>::parse(bytes)
                .unwrap()
                .section_table(),
        ),
    }
}

/// `Small` with [`TINY_BODY`] moved to the last byte of `.text`'s
/// `VirtualSize`: a tiny header there (`0A 00 2A`, two bytes of code) whose code
/// lies past `VirtualSize` and inside `SizeOfRawData` (fix round 1b).
/// Returns the bytes, the method's token and the RVA written.
pub fn body_past_virtual_size(small: &[u8]) -> (Vec<u8>, Token, u32) {
    let image = read_clean(small);
    let at = locate(small);
    let (token, _) = method_at(&image, TINY_BODY);
    let (va, vsize, raw_ptr, raw_size) = text_section(small);
    assert!(
        raw_size >= vsize + 2,
        "raw data past VirtualSize for the code"
    );
    let rva = va + vsize - 1;
    let mut bytes = small.to_vec();
    // `0A` (tiny, two bytes), then `nop; ret`: the `ret` is a non-zero byte
    // past VirtualSize, so a mapping that zero-fills there is visible.
    let at_header = (raw_ptr + vsize - 1) as usize;
    bytes[at_header..at_header + 3].copy_from_slice(&[0x0A, 0x00, 0x2A]);
    put32(
        &mut bytes,
        at.cell(&image, table::METHOD_DEF, token.rid(), 0),
        rva,
    );
    (bytes, token, rva)
}

/// The file offset of section `name`'s header in the section table, through
/// `object`.
fn section_header_offset(bytes: &[u8], name: &[u8; 8]) -> usize {
    let pe = u32::from_le_bytes(bytes[0x3C..0x40].try_into().unwrap()) as usize;
    let sections = u16::from_le_bytes(bytes[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(bytes[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let table = pe + 24 + optional;
    (0..sections)
        .map(|i| table + 40 * i)
        .find(|&at| &bytes[at..at + 8] == name)
        .unwrap_or_else(|| panic!("no section named {}", String::from_utf8_lossy(name)))
}

/// `Small` with [`TINY_BODY`] at the first RVA past `.text`'s
/// `VirtualSize` (inside its `SizeOfRawData`, so the file holds the bytes)
/// **and** `.reloc` moved to cover that RVA virtually: the body's bytes
/// come from `.text` and a reader that picks the bounding section by
/// another rule takes `.reloc`'s, so the `VirtualSize` bound never bites
/// (re-review N1). SRM refuses the body. Returns the bytes, the method's
/// token and the RVA written.
pub fn overlapping_sections(small: &[u8]) -> (Vec<u8>, Token, u32) {
    let image = read_clean(small);
    let at = locate(small);
    let (token, _) = method_at(&image, TINY_BODY);
    let (va, vsize, raw_ptr, raw_size) = text_section(small);
    assert!(
        raw_size >= vsize + 4,
        "raw data past VirtualSize for the body"
    );
    let rva = va + vsize;
    let mut bytes = small.to_vec();
    bytes[(raw_ptr + vsize) as usize..(raw_ptr + vsize + 3) as usize]
        .copy_from_slice(&[0x0A, 0x00, 0x2A]);
    put32(
        &mut bytes,
        at.cell(&image, table::METHOD_DEF, token.rid(), 0),
        rva,
    );
    // `.reloc`: VirtualSize at +8, VirtualAddress at +12.
    let reloc = section_header_offset(&bytes, b".reloc\0\0");
    put32(&mut bytes, reloc + 8, 0x0010_0000);
    put32(&mut bytes, reloc + 12, va);
    (bytes, token, rva)
}

/// `Small` with `.text`'s `VirtualSize` set to 0 — which the Windows
/// loader and `PeImage::load` read as "the section occupies its raw data"
/// and `System.Reflection.Metadata` reads as no section at all, so SRM
/// answers that the image has no metadata (re-review N2, measured).
pub fn text_virtual_size_zero(small: &[u8]) -> Vec<u8> {
    let mut bytes = small.to_vec();
    let text = section_header_offset(&bytes, b".text\0\0\0");
    put32(&mut bytes, text + 8, 0);
    bytes
}

/// `Small` with the RVA of the first `count` `MethodDef` rows pointed
/// outside every section: `count` unreadable bodies in one image
/// (re-review N6). Returns the bytes and the methods' tokens.
pub fn bodies_outside_sections(small: &[u8], count: u32) -> (Vec<u8>, Vec<Token>) {
    let image = read_clean(small);
    let at = locate(small);
    let mut bytes = small.to_vec();
    let mut tokens = Vec::new();
    for rid in 1..=count {
        put32(
            &mut bytes,
            at.cell(&image, table::METHOD_DEF, rid, 0),
            0x7FFF_FFF0,
        );
        tokens.push(Token::new(table::METHOD_DEF, rid));
    }
    (bytes, tokens)
}

/// What the two readers must answer for a hostile copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// Both read it, line for line equal.
    Agree,
    /// Both refuse the whole image: rdex's refusal (its code, a space, its
    /// text) starts with `rdex`, and SRM's (exception type, a tab, its
    /// message) with `srm`.
    BothRefuse {
        /// rdex's refusal's start.
        rdex: &'static str,
        /// SRM's refusal's start.
        srm: &'static str,
    },
    /// The two readers answer **differently**, and that is the measured,
    /// chosen behaviour: each side's answer, as the oracle describes one,
    /// contains its string. A divergence is pinned here rather than left
    /// to the disagreement count, so it cannot change unnoticed.
    Divergence {
        /// What rdex's answer must contain.
        rdex: &'static str,
        /// What SRM's must contain.
        srm: &'static str,
    },
}

/// One hostile copy for the host oracle's population.
pub struct Hostile {
    /// Its file name.
    pub label: &'static str,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// What both readers must answer.
    pub expect: Expect,
    /// For [`Expect::Agree`]: the facts the copy exists to show, each a
    /// set of pieces one of SRM's lines must all contain — so a copy whose
    /// mutation missed its mark cannot pass as agreement.
    pub witness: Vec<Vec<String>>,
}

/// Every hostile copy fix round 1 pins against SRM, from the clean `Small`
/// and `Large` builds.
pub fn hostile_copies(small: &[u8], large: &[u8]) -> Vec<Hostile> {
    use Expect::*;
    let refused_body = |token: Token| vec![vec![format!("body\t{:08X}\trefused", token.0)]];
    let image = read_clean(small);
    let circle = image
        .types
        .iter()
        .find(|t| t.full_name == "Rdex.Fixture.Circle")
        .expect("Circle")
        .token;
    let (zeroed, zeroed_method) = first_body_byte_zeroed(small);
    let (outside, outside_method) = method_rva_outside_sections(small);
    let (past, past_method) = body_past_section_end(small);
    let (native, native_method) = method_marked_native(small);
    let (nil_local, fat_method) = local_signature(small, 0x1100_0000);
    let (typedef_local, _) = local_signature(small, 0x0200_0001);
    let (overlapping, overlapping_method, _) = overlapping_sections(small);
    let (unterminated, last_name) = last_name_unterminated(small);
    let (fat16, main) = fat_header_size(small, 4);
    let (fat8, _) = fat_header_size(small, 2);
    let (past_virtual, past_virtual_method, _) = body_past_virtual_size(small);
    vec![
        Hostile {
            label: "i1-coded-row-above-24-bits.exe",
            bytes: coded_row_above_24_bits(large),
            expect: BothRefuse {
                rdex: "PE0100 row 0x0C000001's HasCustomAttribute coded index names row 0x1000001, which does not fit a token's 24 bits",
                srm: "BadImageFormatException\tInvalid coded index",
            },
            witness: Vec::new(),
        },
        Hostile {
            label: "i2-first-body-byte-zeroed.exe",
            bytes: zeroed,
            expect: Agree,
            witness: refused_body(zeroed_method),
        },
        Hostile {
            label: "i2-method-rva-outside-sections.exe",
            bytes: outside,
            expect: Agree,
            witness: refused_body(outside_method),
        },
        Hostile {
            label: "i2-body-past-section-end.exe",
            bytes: past,
            expect: Agree,
            witness: refused_body(past_method),
        },
        Hostile {
            label: "m5-uncompressed-table-stream.exe",
            bytes: uncompressed_table_stream(small),
            expect: Agree,
            witness: vec![vec!["tables\t".to_string(), "\tUncompressed".to_string()]],
        },
        Hostile {
            label: "m7-method-marked-native.exe",
            bytes: native,
            expect: Agree,
            witness: vec![vec![
                format!("method\t{:08X}\t", native_method.0),
                "\t0001\t".to_string(),
            ]],
        },
        Hostile {
            label: "m8-local-signature-nil.exe",
            bytes: nil_local,
            expect: Agree,
            witness: vec![vec![
                format!("body\t{:08X}\t", fat_method.0),
                ",00000000,".to_string(),
            ]],
        },
        Hostile {
            label: "m8-local-signature-typedef.exe",
            bytes: typedef_local,
            expect: Agree,
            witness: refused_body(fat_method),
        },
        Hostile {
            label: "m8-name-at-trimmed-end.exe",
            bytes: name_in_trimmed_padding(small, 0).0,
            expect: Agree,
            witness: vec![vec![
                format!("typedef\t{:08X}\t", circle.0),
                "\tRdex.Fixture\t\t".to_string(),
            ]],
        },
        Hostile {
            label: "m8-name-in-trimmed-padding.exe",
            bytes: name_in_trimmed_padding(small, 1).0,
            expect: BothRefuse {
                rdex: "PE0100 #Strings offset",
                srm: "BadImageFormatException\t",
            },
            witness: Vec::new(),
        },
        Hostile {
            label: "m8-nil-coded-indexes-with-tags.exe",
            bytes: nil_coded_indexes_with_tags(small),
            expect: Agree,
            witness: vec![
                vec!["memberref\t0A000001\t00000000\t".to_string()],
                vec!["attribute\t0C000001\t00000000\t00000000\t".to_string()],
            ],
        },
        Hostile {
            label: "r1b-last-name-unterminated.exe",
            bytes: unterminated,
            expect: Agree,
            witness: vec![vec![format!("\t{last_name}")]],
        },
        Hostile {
            label: "r1b-fat-header-16-bytes.exe",
            bytes: fat16,
            expect: Agree,
            witness: refused_body(main),
        },
        Hostile {
            label: "r1b-fat-header-8-bytes.exe",
            bytes: fat8,
            expect: Agree,
            witness: refused_body(main),
        },
        Hostile {
            label: "r1b-body-past-virtual-size.exe",
            bytes: past_virtual,
            expect: Agree,
            witness: refused_body(past_virtual_method),
        },
        Hostile {
            label: "r2-overlapping-sections.exe",
            bytes: overlapping,
            expect: Agree,
            witness: refused_body(overlapping_method),
        },
        Hostile {
            label: "r2-text-virtual-size-zero.exe",
            bytes: text_virtual_size_zero(small),
            expect: Divergence {
                rdex: "lines",
                srm: "native (no metadata)",
            },
            witness: Vec::new(),
        },
    ]
}

// ---------------------------------------------------------------------------
// Synthetic roots: what no compiler writes
// ---------------------------------------------------------------------------

/// A metadata root built here: a table stream declaring `rows` (table
/// number and count, any order) followed by `table_data` (the rows' bytes,
/// in table order, and whatever else a case needs), and the two heaps.
pub struct Synthetic {
    /// `(table, rows)`.
    pub rows: Vec<(u8, u32)>,
    /// `HeapSizes`.
    pub heap_sizes: u8,
    /// The `EXTRA_DATA` word, when `heap_sizes` has 0x40.
    pub extra: Option<u32>,
    /// Everything after the row counts (and the extra word).
    pub table_data: Vec<u8>,
    /// `#Strings`.
    pub strings: Vec<u8>,
    /// `#Blob`.
    pub blob: Vec<u8>,
}

impl Synthetic {
    /// `rows` with `padding` zero bytes of table data and empty heaps.
    pub fn zeroed(rows: &[(u8, u32)], padding: usize) -> Synthetic {
        Synthetic {
            rows: rows.to_vec(),
            heap_sizes: 0,
            extra: None,
            table_data: vec![0; padding],
            strings: vec![0, 0, 0, 0],
            blob: vec![0, 0, 0, 0],
        }
    }

    /// The root's bytes, its table stream compressed (`#~`).
    pub fn root(&self) -> Vec<u8> {
        self.root_with_table_stream("#~")
    }

    /// The root's bytes, its table stream uncompressed (`#-`): the one kind
    /// that may list the edit-and-continue indirection tables (task FUZZ).
    pub fn root_uncompressed(&self) -> Vec<u8> {
        self.root_with_table_stream("#-")
    }

    fn root_with_table_stream(&self, table_stream: &str) -> Vec<u8> {
        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&[2, 0, self.heap_sizes, 1]);
        let valid: u64 = self.rows.iter().map(|(t, _)| 1u64 << t).sum();
        tables.extend_from_slice(&valid.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes());
        let mut sorted_rows = self.rows.clone();
        sorted_rows.sort();
        for (_, count) in &sorted_rows {
            tables.extend_from_slice(&count.to_le_bytes());
        }
        if let Some(extra) = self.extra {
            tables.extend_from_slice(&extra.to_le_bytes());
        }
        tables.extend_from_slice(&self.table_data);
        let version = b"v4.0.30319\0\0";
        let streams: [(&str, &[u8]); 3] = [
            (table_stream, &tables),
            ("#Strings", &self.strings),
            ("#Blob", &self.blob),
        ];
        let mut header = Vec::new();
        header.extend_from_slice(b"BSJB");
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&(version.len() as u32).to_le_bytes());
        header.extend_from_slice(version);
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&(streams.len() as u16).to_le_bytes());
        let names_size: usize = streams
            .iter()
            .map(|(n, _)| 8 + (n.len() + 1).div_ceil(4) * 4)
            .sum();
        let mut offset = header.len() + names_size;
        let mut body = Vec::new();
        for (name, data) in &streams {
            header.extend_from_slice(&(offset as u32).to_le_bytes());
            header.extend_from_slice(&(data.len() as u32).to_le_bytes());
            let mut padded = name.as_bytes().to_vec();
            padded.resize((name.len() + 1).div_ceil(4) * 4, 0);
            header.extend_from_slice(&padded);
            body.extend_from_slice(data);
            offset += data.len();
        }
        header.extend_from_slice(&body);
        header
    }
}
