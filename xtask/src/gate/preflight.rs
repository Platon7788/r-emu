//! What the gate refuses to run on: the host's facts, and the one decision
//! over them.

use crate::facts::FACTS_CLONE_REFS;
use crate::gate::metadata_store::{WIN32_METADATA_SOURCE, metadata_facts, metadata_store_root};
use crate::gate::room::{
    BUILD_COLD_MEASURED, BUILD_COLD_NEEDED, BUILD_WARM_MEASURED, BUILD_WARM_NEEDED, Room,
    SEMVER_SCRATCH_DEPTH, SEMVER_SCRATCH_MEASURED, TEMP_PATH_MAX, TEMP_ROOM_NEEDED, cargo_dirs,
    dir_size, drive_of, gb, gb_up, path_units, temp_dir,
};
use crate::gate::symbol_store::{check_gate_pdbs, symbol_store_roots};
use crate::gate::x86_optout_host::{X86_OPTOUT_RECORD, x86_optout_host_of, x86_optout_system_root};
use crate::util::{cargo_bin, workspace_root};
use std::path::Path;
use std::process::Command;

/// What the host can offer the differential oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostFacts {
    /// The oracle allocates and marks its stub executable through the Win32
    /// API; the whole module is `cfg(windows)`.
    pub(crate) windows: bool,
    /// It assembles x86-64 and jumps into it.
    pub(crate) x86_64: bool,
    /// The 256-bit cases need it, and `REMU64_REQUIRE_AVX=1` turns its absence
    /// from a skip into a panic.
    pub(crate) avx: bool,
    /// The Mode32 oracle leaves long mode through a far jump into a 32-bit code
    /// segment and returns through a `retf`; without such a descriptor its
    /// cases skip, and `REMU64_REQUIRE_MODE32=1` turns that skip into a panic.
    ///
    /// Unlike `avx`, this one is **not measured here, and the difference
    /// matters**. Asking the question means executing `LAR` on the excursion's
    /// selector, and this binary has no dependencies and admits `unsafe`
    /// only where it is required (one FFI call since task HOSTGUARD) —
    /// neither of which is worth trading for an earlier error message. So what `detect` records is the *necessary* condition it can
    /// establish, and the sufficient one is enforced where the machine is
    /// actually in hand: `REMU64_REQUIRE_MODE32=1` on the test step, which
    /// fails the gate loudly on a host whose descriptor turns out to be
    /// missing. Read this term as "the excursion is not impossible by
    /// construction here", not as "this host has the segment".
    pub(crate) mode32: bool,
    /// `cargo semver-checks` answers `--version`: the `api` step (wave 6)
    /// cannot run without it, and a step that cannot run must be a refusal
    /// here rather than a skip there — the same argument as AVX, for a tool
    /// instead of a CPU bit.
    pub(crate) semver_checks: bool,
    /// `python -c "import pefile"` (or `python3`, or `py -3`) exits 0: the
    /// `pefile` legs of `rdex/tests/pe_provenance_host_oracle.rs` — the
    /// reference implementation of the import-hash and Rich-header
    /// conventions — cannot run without it, and under
    /// `RDEX_REQUIRE_PE_PROVENANCE_ORACLE=1` they red by name at step 5,
    /// twenty minutes in. The pre-flight exists to say that at `[1/6]`
    /// (wave 6 task 4, fix round 1, M2): a pip package, the first gate
    /// requirement outside cargo, MSVC and the SDK, named with its install
    /// line like `cargo-semver-checks` above.
    pub(crate) pefile: bool,
    /// The images of `GATE_IMAGES` in `rdex/tests/symbol_store/mod.rs` whose
    /// PDB, by the exact name, GUID and age of the image's `RSDS` record, no
    /// root of the local symbol store holds — one line each, with the
    /// `symchk` command that fetches it (task HOS). The strict PDB legs of
    /// three rdex oracles compare against these PDBs, and under their
    /// `RDEX_REQUIRE_*` variables a missing one is a failure at step 5 — or,
    /// before task HOS, a leg that read zero and stayed green. Keyed by the
    /// image, not the PDB name, because `System32\combase.dll` and
    /// `SysWOW64\combase.dll` both name `combase.pdb` with different keys,
    /// and a monthly update changes every key while every name stays (fix
    /// round 1).
    pub(crate) missing_pdbs: Vec<String>,
    /// The images of `GATE_IMAGES` whose PDB key could not be read at all
    /// (the image is not on this host, or its `RSDS` record is not there or
    /// not well formed), one line each — counted apart from `missing_pdbs`,
    /// because no store could answer for them (fix round 2).
    pub(crate) unreadable_pdb_keys: Vec<String>,
    /// How many images' PDBs were found by their exact key.
    pub(crate) verified_pdbs: usize,
    /// The roots `missing_pdbs` was looked for in: `RDEX_SYMBOL_STORE`'s,
    /// else the `DEFAULT_ROOTS` of the same file.
    pub(crate) symbol_roots: Vec<String>,
    /// `origin/main` or `main` resolves in this clone (R11 fix round 3). The
    /// `api` step holds `rdex/facts.recorded` to the copy the branch
    /// inherited from what was pushed and from what a green gate on `main`
    /// published; with neither ref there is nothing pushed and no `main` to
    /// publish from, and a guard that measured nothing must be a refusal
    /// here, not a pass or a red at step 6.
    pub(crate) published_ref: bool,
    /// Every failed check of the Windows metadata store the R9 oracles read
    /// (task R9, slice T0), one line each and every one at once: a pinned
    /// file missing, a file whose SHA-256 is not the one `PINNED` in
    /// `rdex/tests/win32_metadata/mod.rs` gives, and a `SHA256SUMS` line
    /// that is absent, malformed or says another digest. The files are
    /// under the Windows SDK licence and are placed by hand, so a host
    /// without them is refused here, at `[1/N]`, and never a leg that
    /// skipped under the gate.
    pub(crate) metadata_problems: Vec<String>,
    /// How many pinned files were verified.
    pub(crate) verified_metadata: usize,
    /// The store checked: `RDEX_WIN32_METADATA`, else the `DEFAULT_ROOT` of
    /// the same file.
    pub(crate) metadata_root: String,
    /// The intermediate build directory reported by Cargo,
    /// the free bytes on its drive and the host debug build credit (task
    /// HOSTGUARD): a drive that fills mid-build crashed rustc with an access
    /// violation that named no disk.
    pub(crate) build_room: Room,
    /// Final artifact directory when Cargo separates it from intermediates.
    pub(crate) artifact_room: Option<Room>,
    /// The temp directory (`TMP`, else `TEMP`, as Windows resolves it) under
    /// which the test step's api-scratch test checks out a worktree and runs
    /// `cargo-semver-checks` in it, and the free bytes on its drive; its
    /// length is checked too, because a deep one made link.exe fail with
    /// LNK1104 (task HOSTGUARD). The `api` step itself builds under the
    /// build directory (`target/semver-checks/`), measured.
    pub(crate) temp_room: Room,
    /// The administrative share of the temp directory's drive, reached
    /// through the loopback (`\\localhost\D$\`): `Ok(path)` when it answers,
    /// `Err(why)` when it does not. The share leg of `rdex/src/piece_memory.rs`
    /// reads a file through it, and under `RDEX_REQUIRE_ADMIN_SHARE=1` an
    /// unreachable share fails that leg at step 5, forty minutes in; the
    /// pre-flight says it at `[1/N]` (task ARCH-AUDIT-2a1 fix round 2, review
    /// I1). It needs the Server service, administrative shares not disabled
    /// (`AutoShareWks`), and the account allowed onto them over loopback.
    pub(crate) admin_share: Result<String, String>,
    /// The local dumper-folder corpus (task ARCH-AUDIT-2a2, the owner's O5;
    /// outside git, the owner's ruling of 2026-10-19): `Ok(root)` when
    /// `RDEX_DUMP_FOLDER_CORPUS` names a directory and
    /// `RDEX_DUMP_FOLDER_RECORDS` one holding `taxonomy.tsv`, `Err(why)`
    /// naming what is missing. The dump folder's corpus and parity tests
    /// read them, and under
    /// `RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1` its absence fails them at step 5;
    /// the pre-flight says it at `[1/N]`.
    pub(crate) dump_folder_corpus: Result<String, String>,
    /// Whether a process on this host can put itself in a kill-on-close job
    /// (task GATELOCK fix round 2, m2): the host lock's holder does so before
    /// its tests, and a host that refuses — a CI runner or sandbox whose job
    /// forbids nesting — would otherwise first be seen at step 4. Asked of a
    /// child (`xtask __job-probe`), so the gate itself joins no job here.
    pub(crate) job: Result<(), String>,
    /// The SysWOW64 rows of the x86 opt-out record (task X86-RECALL C1d2):
    /// `Ok(rows)` when each of this host's files is the one the record names
    /// by SHA-256, `Err(why)` naming each that is not.
    /// `rdex/tests/x86_optout_sets.rs` compares only a recorded file, and
    /// under `RDEX_REQUIRE_X86_OPTOUT_HOST=1` a row it skipped fails step 5;
    /// a Windows update that moves one is said here, at `[1/N]`.
    pub(crate) x86_optout_host: Result<usize, String>,
}

/// The host the administrative-share probe asks: `localhost`, or
/// `XTASK_ADMIN_SHARE_HOST` when set, the seam a test or an injection uses to
/// name a host that does not answer.
fn admin_share_host() -> String {
    std::env::var("XTASK_ADMIN_SHARE_HOST").unwrap_or_else(|_| "localhost".to_string())
}

/// The root the dump-folder corpus probe looks under:
/// `XTASK_DUMP_FOLDER_CORPUS` when set (the seam a test or an injection
/// uses to name a root that does not hold it), else
/// `RDEX_DUMP_FOLDER_CORPUS`, the root the tests themselves read (review m5).
/// No default: the corpus is local, outside git, and its place is the
/// host's to say (the owner's ruling of 2026-10-19).
fn dump_folder_corpus_root() -> Option<String> {
    corpus_root_from(
        std::env::var("XTASK_DUMP_FOLDER_CORPUS").ok(),
        std::env::var("RDEX_DUMP_FOLDER_CORPUS").ok(),
    )
}

/// [`dump_folder_corpus_root`] over the two variables' values.
fn corpus_root_from(xtask: Option<String>, rdex: Option<String>) -> Option<String> {
    xtask
        .filter(|v| !v.is_empty())
        .or(rdex.filter(|v| !v.is_empty()))
}

/// Whether this host has the local dump-folder corpus the strict tests
/// read: `root` (the corpus) a directory, and `records`
/// (`RDEX_DUMP_FOLDER_RECORDS`) a directory holding `taxonomy.tsv`. `Err`
/// names what is missing.
pub(crate) fn dump_folder_corpus_of(
    root: Option<&str>,
    records: Option<&str>,
) -> Result<String, String> {
    let mut missing = Vec::new();
    match root {
        None => missing.push("RDEX_DUMP_FOLDER_CORPUS is not set".to_string()),
        Some(root) if !Path::new(root).is_dir() => missing.push(format!(
            "{root} (RDEX_DUMP_FOLDER_CORPUS) is not a directory"
        )),
        Some(_) => {}
    }
    match records.filter(|r| !r.is_empty()) {
        None => missing.push("RDEX_DUMP_FOLDER_RECORDS is not set".to_string()),
        Some(records) if !Path::new(records).join("taxonomy.tsv").is_file() => missing.push(
            format!("{records} (RDEX_DUMP_FOLDER_RECORDS) holds no taxonomy.tsv"),
        ),
        Some(_) => {}
    }
    match (missing.is_empty(), root) {
        (true, Some(root)) => Ok(root.to_string()),
        _ => Err(missing.join("; ")),
    }
}

/// Whether `\\<host>\<drive>$\` of `dir`'s drive answers.
pub(crate) fn admin_share_of(host: &str, dir: &Path) -> Result<String, String> {
    let text = dir.to_string_lossy();
    let drive = text
        .strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .chars()
        .next()
        .filter(|c| c.is_ascii_alphabetic() && text.contains(':'))
        .ok_or_else(|| {
            format!(
                "the temp directory {text} is not on a drive letter, so it has no administrative share"
            )
        })?;
    let share = format!(r"\\{host}\{drive}$\");
    std::fs::metadata(&share)
        .map(|_| share.clone())
        .map_err(|error| format!("{share} does not answer: {error}"))
}

impl HostFacts {
    pub(crate) fn detect() -> Self {
        Self::detect_with(metadata_store_root(
            std::env::var("RDEX_WIN32_METADATA").ok(),
            WIN32_METADATA_SOURCE,
        ))
    }

    /// [`HostFacts::detect`] with the metadata store's root handed in, so a
    /// test can run the real detection against a scratch store and hold the
    /// wiring from the store check into `preflight` (fix round 1, M5): a
    /// `detect` that stopped carrying the check would move the refusal from
    /// `[1/N]` to step 5, and every test that builds `HostFacts` by hand would
    /// stay green.
    fn detect_with(metadata_root: Result<String, String>) -> Self {
        let (metadata_root, metadata) = metadata_facts(metadata_root);
        let symbol_roots = symbol_store_roots();
        let check = check_gate_pdbs(&symbol_roots);
        let (build_room, artifact_room) = build_rooms(&workspace_root());
        HostFacts {
            windows: cfg!(windows),
            x86_64: cfg!(target_arch = "x86_64"),
            avx: host_has_avx(),
            // Compatibility mode is an x86-64 processor mode, and the selector
            // the excursion uses is the one Windows keeps for 32-bit user code.
            // See the field's doc for why this is a necessary condition rather
            // than a measurement.
            mode32: cfg!(windows) && cfg!(target_arch = "x86_64"),
            semver_checks: semver_checks_version().is_some(),
            pefile: pefile_version().is_some(),
            missing_pdbs: check.missing,
            unreadable_pdb_keys: check.unreadable,
            verified_pdbs: check.verified,
            symbol_roots,
            published_ref: published_ref_present(&workspace_root()),
            metadata_problems: metadata.problems,
            verified_metadata: metadata.verified,
            metadata_root,
            build_room,
            artifact_room,
            temp_room: Room::measure(&temp_dir(), 0),
            admin_share: admin_share_of(&admin_share_host(), &temp_dir()),
            dump_folder_corpus: dump_folder_corpus_of(
                dump_folder_corpus_root().as_deref(),
                std::env::var("RDEX_DUMP_FOLDER_RECORDS").ok().as_deref(),
            ),
            job: std::env::current_exe()
                .map_err(|e| format!("cannot name this executable to probe with: {e}"))
                .and_then(|exe| crate::job::probe_in_child(&exe)),
            x86_optout_host: x86_optout_host_of(X86_OPTOUT_RECORD, &x86_optout_system_root()),
        }
    }
}

/// Measure the resolved output directories; count reusable files only where
/// Cargo puts its intermediates, even when both directories share a drive.
fn build_rooms(workspace: &Path) -> (Room, Option<Room>) {
    match cargo_dirs(workspace) {
        Ok((build, target)) => measure_build_rooms(&build, &target),
        Err(why) => (
            Room {
                path: workspace.display().to_string(),
                used: 0,
                free: Err(why),
            },
            None,
        ),
    }
}

fn measure_build_rooms(build: &Path, target: &Path) -> (Room, Option<Room>) {
    (
        Room::measure(build, host_debug_credit(build)),
        (target != build).then(|| Room::measure(target, 0)),
    )
}

/// The measured bound covers both types of output together. On distinct
/// volumes we don't know their individual peaks: allow for the full cold
/// bound on the final-artifact volume rather than inventing a split ratio.
fn artifact_problem(build: &Room, target: &Room, temp: &Room) -> Option<String> {
    let drive = drive_of(&target.path);
    // On a shared volume, compare both observations to the same bound. Do
    // not charge it twice or silently ignore an unreadable target path.
    let output_need = if drive == drive_of(&build.path) {
        build_room_needed(build.used)
    } else {
        BUILD_COLD_NEEDED
    };
    let need = output_need
        + if drive == drive_of(&temp.path) {
            TEMP_ROOM_NEEDED
        } else {
            0
        };
    match &target.free {
        Ok(free) if *free >= need => None,
        available => {
            let free = match available {
                Ok(bytes) => gb(*bytes),
                Err(why) => format!("unknown ({why})"),
            };
            Some(format!(
                "  - split Cargo target directory {} on {drive}: {free} available; {} needed conservatively for final artifacts and any temp scratch on that volume",
                target.path,
                gb(need)
            ))
        }
    }
}

fn host_debug_credit(dir: &Path) -> u64 {
    // Check each entry point before descending: dir_size skips links inside
    // a tree, but read_dir on a junction at its root would follow it.
    let plain_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir());
    let debug = dir.join("debug");
    if !plain_dir(dir) || !plain_dir(&debug) {
        return 0;
    }
    ["deps", "build"]
        .map(|name| debug.join(name))
        .iter()
        .filter(|p| plain_dir(p))
        .map(|p| dir_size(p).0)
        .fold(0, u64::saturating_add)
}

/// What the build directory's drive must have free: what a cold gate run
/// writes less the host debug credit, but never less than what a warm run
/// was measured to add — both with their margin.
pub(crate) fn build_room_needed(used: u64) -> u64 {
    BUILD_COLD_NEEDED
        .saturating_sub(used)
        .max(BUILD_WARM_NEEDED)
}

/// One line per room problem: a drive without room for what the gate
/// writes there (summed when the build and temp directories share a
/// drive), free space that cannot be read, a temp path too long to link
/// under. Empty when the host has room.
pub(crate) fn room_problems(build: &Room, temp: &Room) -> Vec<String> {
    let mut lines = Vec::new();
    let build_drive = drive_of(&build.path);
    let temp_drive = drive_of(&temp.path);
    let build_need = build_room_needed(build.used);
    let shared = build_drive == temp_drive;
    let fix_build = "`cargo xtask worktrees` lists every worktree's target/ and `--clean --merged` removes the merged ones', or set CARGO_TARGET_DIR to a drive with room";
    let fix_temp = "set TEMP and TMP to a short directory on a drive with room (e.g. TEMP=D:\\w8t TMP=D:\\w8t)";
    let unreadable = |room: &Room, why: &str, need: u64| {
        format!(
            "  - the free space under {} cannot be read ({why}), so nothing says {} has the {} the gate needs there; this check does not skip",
            room.path,
            drive_of(&room.path),
            gb(need)
        )
    };
    if shared {
        let need = build_need.saturating_add(TEMP_ROOM_NEEDED);
        match &build.free {
            Err(why) => lines.push(unreadable(build, why, need)),
            Ok(free) if *free < need => lines.push(format!(
                "  - {build_drive} has {} free and the gate needs {} there: the build directory {} needs {} ({} credited from host debug outputs) and the temp directory {}, where the test step's api-scratch test builds a worktree with cargo-semver-checks, needs {}; a drive that fills mid-run crashes rustc with an access violation or fails that test with os error 112, and neither names the disk. Free {} on {build_drive}; {fix_build}; or {fix_temp}",
                gb(*free),
                gb(need),
                build.path,
                gb(build_need),
                gb(build.used),
                temp.path,
                gb(TEMP_ROOM_NEEDED),
                gb_up(need - free)
            )),
            Ok(_) => {}
        }
    } else {
        match &build.free {
            Err(why) => lines.push(unreadable(build, why, build_need)),
            Ok(free) if *free < build_need => lines.push(format!(
                "  - {build_drive} has {} free and the gate needs {} there: the build directory {} has {} of host debug credit and a cold gate run needs {} (a warm one adds up to {}), and a drive that fills mid-build crashes rustc with an access violation that names no disk. Free {} on {build_drive}; {fix_build}",
                gb(*free),
                gb(build_need),
                build.path,
                gb(build.used),
                gb(BUILD_COLD_MEASURED),
                gb(BUILD_WARM_MEASURED),
                gb_up(build_need - free)
            )),
            Ok(_) => {}
        }
        match &temp.free {
            Err(why) => lines.push(unreadable(temp, why, TEMP_ROOM_NEEDED)),
            Ok(free) if *free < TEMP_ROOM_NEEDED => lines.push(format!(
                "  - {temp_drive} has {} free and the test step needs {} there: its api-scratch test (facts::tests::the_api_step_reds_on_breaking_changes_in_a_scratch_copy) checks out a worktree under the temp directory {} (TMP, else TEMP) and builds it with cargo-semver-checks, {} at its measured peak, and a full drive fails it with os error 112 at step 5. {}, or free {} on {temp_drive}",
                gb(*free),
                gb(TEMP_ROOM_NEEDED),
                temp.path,
                gb(SEMVER_SCRATCH_MEASURED),
                capitalised(fix_temp),
                gb_up(TEMP_ROOM_NEEDED - free)
            )),
            Ok(_) => {}
        }
    }
    let length = path_units(&temp.path);
    if length > TEMP_PATH_MAX {
        lines.push(format!(
            "  - the temp directory {} is {length} characters long and the test step needs at most {TEMP_PATH_MAX}: its api-scratch test links build scripts under it at paths up to {SEMVER_SCRATCH_DEPTH} characters deeper, and link.exe fails with LNK1104 at step 5 on an output path of 260 characters or more (MAX_PATH). {}",
            temp.path,
            capitalised(fix_temp)
        ));
    }
    lines
}

fn capitalised(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The pre-flight's line about room when it passes: each directory, its
/// drive's free bytes and what was demanded of them.
pub(crate) fn room_pass_line(facts: &HostFacts) -> String {
    let free = |room: &Room| match &room.free {
        Ok(bytes) => gb(*bytes),
        Err(_) => "?".to_string(),
    };
    let mut line = format!(
        "room: build directory {} on {} ({} free, {} needed, {} credited from host debug outputs); temp directory {} on {} ({} free, {} needed, {} of at most {TEMP_PATH_MAX} characters)",
        facts.build_room.path,
        drive_of(&facts.build_room.path),
        free(&facts.build_room),
        gb(build_room_needed(facts.build_room.used)),
        gb(facts.build_room.used),
        facts.temp_room.path,
        drive_of(&facts.temp_room.path),
        free(&facts.temp_room),
        gb(TEMP_ROOM_NEEDED),
        path_units(&facts.temp_room.path)
    );
    if let Some(target) = &facts.artifact_room {
        let drive = drive_of(&target.path);
        let requirement = if drive == drive_of(&facts.build_room.path) {
            "covered by the build-volume requirement".to_string()
        } else {
            format!(
                "{} free; {} cold artifact allowance, plus scratch if shared with temp",
                free(target),
                gb(BUILD_COLD_NEEDED)
            )
        };
        line.push_str(&format!(
            "; split Cargo target directory {} on {drive} ({requirement})",
            target.path
        ));
    }
    line
}

/// Whether any of [`FACTS_CLONE_REFS`] resolves to a commit in the
/// clone at `workspace` — [`HostFacts::published_ref`].
pub(crate) fn published_ref_present(workspace: &Path) -> bool {
    FACTS_CLONE_REFS.iter().any(|reference| {
        crate::util::git_in(workspace)
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{reference}^{{commit}}"))
            .output()
            .is_ok_and(|output| output.status.success())
    })
}

/// `pefile.__version__` through the first Python that imports it —
/// `python`, `python3`, `py -3`, the same list the oracle tries — or `None`.
pub(crate) fn pefile_version() -> Option<String> {
    for (program, prefix) in [
        ("python", &[][..]),
        ("python3", &[][..]),
        ("py", &["-3"][..]),
    ] {
        let output = Command::new(program)
            .args(prefix)
            .args(["-c", "import pefile; print(pefile.__version__)"])
            .output();
        if let Ok(output) = output
            && output.status.success()
        {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !version.is_empty() {
                return Some(version);
            }
        }
    }
    None
}

/// `cargo semver-checks --version`, first line, when the tool is installed.
pub(crate) fn semver_checks_version() -> Option<String> {
    let output = Command::new(cargo_bin())
        .args(["semver-checks", "--version"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .map(|line| line.trim().to_string())
}

/// AVX as the running machine reports it.
///
/// Mirrors `host_has_avx()` in `remu64/tests/differential/avx.rs` — deliberately
/// the same detection, so the pre-flight's answer and the oracle's answer cannot
/// disagree. Off x86-64 the question does not arise and the honest answer is
/// `false`; `HostFacts::x86_64` is what names that case in the message.
fn host_has_avx() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this host can run the gate meaningfully.
///
/// Takes its facts as an argument rather than detecting them, so every branch
/// can be tested from the one machine that happens to satisfy all of them.
///
/// The error text names each missing capability *and* what its absence would
/// silently subtract, because the person reading it is being told "no" by a
/// tool that could just as easily have said "ok" and skipped 122 comparisons.
pub(crate) fn preflight(facts: HostFacts) -> Result<(), String> {
    let mut missing = Vec::new();
    if !facts.windows {
        missing.push(
            "  - not Windows: remu64/tests/differential is \
             #![cfg(all(windows, target_arch = \"x86_64\"))], so the entire oracle \
             compiles to nothing here and its binary passes having compared nothing",
        );
    }
    if !facts.x86_64 {
        missing.push(
            "  - not x86-64: the oracle assembles the instruction under test and \
             executes it on this CPU; there is nothing to compare against on \
             another architecture",
        );
    }
    if !facts.avx {
        missing.push(
            "  - no AVX: the 256-bit cases would skip, and REMU64_REQUIRE_AVX=1 \
             turns that skip into a panic rather than a quiet `ok`",
        );
    }
    if !facts.mode32 {
        missing.push(
            "  - no compatibility mode: the Mode32 oracle far-jumps into a 32-bit \
             code segment to run the instructions that do not exist in 64-bit \
             mode at all, so here it would skip, and REMU64_REQUIRE_MODE32=1 \
             turns that skip into a panic rather than a quiet `ok`",
        );
    }
    if !facts.semver_checks {
        missing.push(
            "  - no cargo-semver-checks: the api step compares rdex's public API with the baseline commit in rdex/semver-baseline.rev, and without the tool the VectRE contract is checked by nobody. Install it with `cargo install cargo-semver-checks --locked` (0.50.0 was current on 2026-09-19); this step does not skip",
        );
    }
    if !facts.pefile {
        missing.push(
            "  - no pefile: the imphash and Rich-header legs of rdex/tests/pe_provenance_host_oracle.rs compare rdex with pefile, the reference implementation of the VirusTotal conventions, and RDEX_REQUIRE_PE_PROVENANCE_ORACLE=1 makes their skip a failure at step 5. Install it with `pip install pefile==2024.8.26` (the version the comparisons were measured against, 2026-09-19); this leg does not skip under the gate",
        );
    }
    let symbol_line = format!(
        "  - the symbol store lacks the PDB of {} image(s) the strict PDB legs compare, by the exact name, GUID and age each image's RSDS record gives (a Windows update changes every one). Roots searched: {} (RDEX_SYMBOL_STORE, `;`-separated, else DEFAULT_ROOTS in rdex/tests/symbol_store/mod.rs, whose GATE_IMAGES is the list). Fetch each from the Microsoft public symbol server with the command beside it:\n      {}\n    Under the RDEX_REQUIRE_* variables these legs fail by name at step 5; they do not skip",
        facts.missing_pdbs.len(),
        facts.symbol_roots.join("; "),
        facts.missing_pdbs.join("\n      ")
    );
    if !facts.missing_pdbs.is_empty() {
        missing.push(&symbol_line);
    }
    let unreadable_line = format!(
        "  - {} image(s) whose PDB key could not be read, so no store can be checked for them (the strict PDB legs compare these images, listed in GATE_IMAGES in rdex/tests/symbol_store/mod.rs):\n      {}",
        facts.unreadable_pdb_keys.len(),
        facts.unreadable_pdb_keys.join("\n      ")
    );
    if !facts.unreadable_pdb_keys.is_empty() {
        missing.push(&unreadable_line);
    }
    let metadata_line = format!(
        "  - the Windows metadata store {} is not the pinned one: {} problem(s), every one named. The authority is PINNED in rdex/tests/win32_metadata/mod.rs; the store's own SHA256SUMS is checked against it, never trusted instead of it (RDEX_WIN32_METADATA, else DEFAULT_ROOT in the same file):\n      {}\n    The files are under the Windows SDK licence terms: the owner places them by hand from the NuGet package named beside each, never a script, and none of them goes into git. Under RDEX_REQUIRE_WIN32_METADATA_ORACLE=1 the legs that read them fail by name at step 5; they do not skip",
        facts.metadata_root,
        facts.metadata_problems.len(),
        facts.metadata_problems.join("\n      ")
    );
    if !facts.metadata_problems.is_empty() {
        missing.push(&metadata_line);
    }
    if !facts.published_ref {
        missing.push(
            "  - neither origin/main nor main: the api step holds rdex/facts.recorded (rdex::facts' version history) to the copy this branch inherited from what was pushed and from what a green gate on main published, so without either there is nothing to compare with. Fetch or create main (`git fetch origin main:main`); this check does not skip",
        );
    }
    let share_line = match &facts.admin_share {
        Ok(_) => String::new(),
        Err(why) => format!(
            "  - the administrative share of the temp directory's drive does not answer ({why}): the share leg of rdex/src/piece_memory.rs reads a file through it to hold that a file on a share is read through the windows, never mapped, and RDEX_REQUIRE_ADMIN_SHARE=1 makes its skip a failure at step 5. Start the Server service (LanmanServer), enable administrative shares (AutoShareWks, AutoShareServer) and allow this account onto them over loopback; this leg does not skip under the gate"
        ),
    };
    if facts.admin_share.is_err() {
        missing.push(&share_line);
    }
    let corpus_line = match &facts.dump_folder_corpus {
        Ok(_) => String::new(),
        Err(missing) => format!(
            "  - the local dump-folder corpus is not on this host ({missing}): rdex/tests/dump_folder_corpus.rs and dump_folder_parity.rs read the owner's vex0r folders, read-only, outside git, under RDEX_DUMP_FOLDER_CORPUS, and the records made from them (taxonomy.tsv and the parity recordings) under RDEX_DUMP_FOLDER_RECORDS; RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1 makes their skip a failure at step 5. Set both variables (XTASK_DUMP_FOLDER_CORPUS overrides the corpus root for this check alone); this leg does not skip under the gate"
        ),
    };
    if facts.dump_folder_corpus.is_err() {
        missing.push(&corpus_line);
    }
    let job_line = match &facts.job {
        Ok(()) => String::new(),
        Err(why) => format!(
            "  - this host cannot put a process in a kill-on-close job ({why}): the host lock's holder joins one before its tests run, so that a gate killed by its pid takes its tests with it rather than releasing the lock while they run on (task GATELOCK, xtask/src/job.rs). Run the gate where nested jobs are allowed (Windows 8 or later, outside a job that forbids them)"
        ),
    };
    if facts.job.is_err() {
        missing.push(&job_line);
    }
    let optout_line = match &facts.x86_optout_host {
        Ok(_) => String::new(),
        Err(why) => format!(
            "  - this host's SysWOW64 files are not the ones rdex/tests/x86_optout.recorded names ({why}): rdex/tests/x86_optout_sets.rs compares the x86 opt-out on them only while each is the file recorded, and RDEX_REQUIRE_X86_OPTOUT_HOST=1 makes a row it skipped a failure at step 5. After a Windows update, regenerate the record as rdex/tests/x86_optout_record.rs says (XTASK_X86_OPTOUT_SYSTEM_ROOT overrides the Windows directory for this check alone); this leg does not skip under the gate"
        ),
    };
    if facts.x86_optout_host.is_err() {
        missing.push(&optout_line);
    }
    let mut room_lines = room_problems(&facts.build_room, &facts.temp_room);
    if let Some(target) = &facts.artifact_room
        && let Some(problem) = artifact_problem(&facts.build_room, target, &facts.temp_room)
    {
        room_lines.push(problem);
    }
    missing.extend(room_lines.iter().map(String::as_str));
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "this host cannot run the gate honestly:\n{}\n\n\
         The gate is not a formality that can be satisfied by a green run on a \
         machine that skipped the interesting half. Run it on an x86-64 Windows \
         host with AVX. To push without it, `git push --no-verify` — that is a \
         deliberate, visible bypass, which is the point.",
        missing.join("\n")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::metadata_store::{METADATA_MANIFEST, check_metadata_store};
    use crate::gate::sha256::sha256_hex;
    use crate::test_support::{CAPABLE, ScratchStore};

    #[test]
    fn split_layout_credits_only_the_intermediate_tree() {
        let root = std::env::temp_dir().join(format!("xtask-split-credit-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let _scratch = ScratchStore(root.clone());
        let build = root.join("cold intermediates");
        let target = root.join("final artifacts");
        std::fs::create_dir(&build).unwrap();
        std::fs::create_dir_all(target.join("debug/deps")).unwrap();
        std::fs::write(target.join("debug/deps/stale"), [0; 123]).unwrap();
        let (intermediate, artifact) = measure_build_rooms(&build, &target);
        assert_eq!(intermediate.path, build.display().to_string());
        assert_eq!(intermediate.used, 0);
        assert_eq!(artifact.unwrap().path, target.display().to_string());
        let (together, artifact) = measure_build_rooms(&target, &target);
        assert_eq!(together.used, 123);
        assert!(artifact.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn split_volume_requires_room_on_each_drive_without_double_counting() {
        let build = room(r"D:\intermediate", BUILD_COLD_NEEDED, 0);
        let temp = room(r"C:\temp", u64::MAX, 0);
        let target = |path, free| room(path, free, 0);
        for (path, need) in [
            (r"C:\target", BUILD_COLD_NEEDED + TEMP_ROOM_NEEDED),
            (r"E:\target", BUILD_COLD_NEEDED),
        ] {
            assert!(artifact_problem(&build, &target(path, need), &temp).is_none());
            assert!(artifact_problem(&build, &target(path, need - 1), &temp).is_some());
            let unavailable = Room {
                free: Err("unreadable".into()),
                ..target(path, 0)
            };
            assert!(
                artifact_problem(&build, &unavailable, &temp)
                    .unwrap()
                    .contains("unreadable")
            );
        }
        assert!(artifact_problem(&build, &target(r"d:\other", BUILD_COLD_NEEDED), &temp).is_none());
        let unreadable = Room {
            free: Err("unknown space".into()),
            ..target(r"d:\other", 0)
        };
        assert!(
            artifact_problem(&build, &unreadable, &temp)
                .unwrap()
                .contains("unknown space")
        );
        let refusal = preflight(HostFacts {
            build_room: build,
            artifact_room: Some(target(r"C:\target", BUILD_COLD_NEEDED)),
            temp_room: temp,
            ..CAPABLE
        })
        .unwrap_err();
        assert!(
            refusal.contains(r"split Cargo target directory C:\target"),
            "{refusal}"
        );
    }

    #[test]
    fn host_debug_credit_excludes_unrelated_outputs_from_mixed_targets() {
        let dir = std::env::temp_dir().join(format!("xtask-credit-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let _scratch = ScratchStore(dir.clone());
        assert_eq!(host_debug_credit(&dir), 0);
        for (name, size) in [
            ("verification/kit.zip", 117),
            ("release/deps/lib.rlib", 29),
            ("i686-pc-windows-msvc/debug/deps/lib.rlib", 61),
            ("debug/incremental/old", 37),
            ("debug/deps/libnative.rlib", 193),
            ("debug/build/fixture/out/result", 107),
        ] {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, vec![0u8; size]).unwrap();
        }
        assert_eq!(host_debug_credit(&dir), 300);
    }

    #[cfg(windows)]
    #[test]
    fn host_debug_credit_does_not_enter_directory_junctions() {
        let root = std::env::temp_dir().join(format!("xtask-credit-links-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let _scratch = ScratchStore(root.clone());
        let source = root.join("source");
        let debug = source.join("debug");
        let deps = debug.join("deps");
        std::fs::create_dir_all(&deps).unwrap();
        std::fs::write(deps.join("lib.rlib"), [0u8; 97]).unwrap();
        assert_eq!(host_debug_credit(&source), 97);
        let target = root.join("target");
        let profile = target.join("debug");
        // Work from the leaves outward; each junction is removed before
        // its parent is tested. Build paths with native separators for mklink.
        for (link, dest) in [
            (profile.join("deps"), &deps),
            (profile.join("build"), &deps),
            (profile.clone(), &debug),
            (target.clone(), &source),
        ] {
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            if link.is_dir() {
                std::fs::remove_dir(&link).unwrap();
            }
            crate::worktrees::make_junction(&link, dest).unwrap();
            assert_eq!(host_debug_credit(&target), 0, "followed {}", link.display());
            std::fs::remove_dir(&link).unwrap();
        }
    }

    #[test]
    fn a_capable_host_passes_preflight() {
        assert!(preflight(CAPABLE).is_ok());
    }

    /// Task ARCH-AUDIT-2a1 fix round 2 (review I1): a host whose
    /// administrative share does not answer is refused at the pre-flight by
    /// name, with the variable that would otherwise fail step 5; and the
    /// probe itself answers `Err` for a host that is not there.
    #[test]
    fn a_host_without_the_admin_share_is_refused_by_name() {
        let probed = admin_share_of("no-such-host-2a1", Path::new(r"D:\w8t"));
        assert!(probed.is_err(), "{probed:?}");
        let err = preflight(HostFacts {
            admin_share: probed,
            ..CAPABLE
        })
        .unwrap_err();
        assert!(err.contains("RDEX_REQUIRE_ADMIN_SHARE"), "{err}");
        assert!(err.contains(r"\\no-such-host-2a1\D$\"), "{err}");
    }

    /// Task ARCH-AUDIT-2a2 (the owner's O5): a host without the local
    /// dump-folder corpus is refused at the pre-flight by name, naming what
    /// is missing and the variable that would otherwise fail step 5.
    #[test]
    fn a_host_without_the_dump_folder_corpus_is_refused_by_name() {
        assert_eq!(
            dump_folder_corpus_of(None, None),
            Err(
                "RDEX_DUMP_FOLDER_CORPUS is not set; RDEX_DUMP_FOLDER_RECORDS is not set"
                    .to_string()
            )
        );
        let probed = dump_folder_corpus_of(Some(r"Q:\no-such-corpus-2a2"), Some(r"Q:\no-records"));
        assert_eq!(
            probed,
            Err(r"Q:\no-such-corpus-2a2 (RDEX_DUMP_FOLDER_CORPUS) is not a directory; Q:\no-records (RDEX_DUMP_FOLDER_RECORDS) holds no taxonomy.tsv".to_string())
        );
        let err = preflight(HostFacts {
            dump_folder_corpus: probed,
            ..CAPABLE
        })
        .unwrap_err();
        assert!(err.contains("RDEX_REQUIRE_DUMP_FOLDER_CORPUS"), "{err}");
        assert!(err.contains(r"Q:\no-such-corpus-2a2"), "{err}");
        assert!(err.contains("XTASK_DUMP_FOLDER_CORPUS"), "{err}");
    }

    /// Review m5: the probe looks where the tests look. The seam first, then
    /// the tests' own variable; an empty value is unset, and there is no
    /// default (the corpus is local, its place the host's to say).
    #[test]
    fn the_corpus_probe_honours_the_tests_own_root() {
        let s = |v: &str| Some(v.to_string());
        assert_eq!(corpus_root_from(None, None), None);
        assert_eq!(corpus_root_from(None, s(r"E:\corpus")), s(r"E:\corpus"));
        assert_eq!(
            corpus_root_from(s(r"Q:\seam"), s(r"E:\corpus")),
            s(r"Q:\seam")
        );
        assert_eq!(corpus_root_from(s(""), s(r"E:\corpus")), s(r"E:\corpus"));
    }

    /// GATELOCK fix round 2, m2: a host that cannot contain a process in a
    /// kill-on-close job is refused at the pre-flight by name; and the probe
    /// answers `Err` for a binary that is not a job probe.
    #[test]
    fn a_host_that_cannot_contain_a_process_in_a_job_is_refused_by_name() {
        let probed = crate::job::probe_in_child(Path::new(r"Q:\no\such\xtask.exe"));
        assert!(probed.is_err(), "{probed:?}");
        let err = preflight(HostFacts {
            job: probed,
            ..CAPABLE
        })
        .unwrap_err();
        assert!(
            err.contains("cannot put a process in a kill-on-close job"),
            "{err}"
        );
        assert!(err.contains(r"Q:\no\such\xtask.exe"), "{err}");
    }

    /// Task HOS: a host whose symbol store lacks a PDB a strict leg compares
    /// is refused at the pre-flight, naming each image, the roots it looked
    /// in and the fetch command — never a leg that reads zero, and never a
    /// red twenty minutes later one module per run.
    #[test]
    fn a_host_whose_symbol_store_lacks_a_pdb_is_refused_by_name() {
        let err = preflight(HostFacts {
            missing_pdbs: vec![
                "C:\\Windows\\SysWOW64\\kernelbase.dll needs wkernelbase.pdb\\F1C6 — symchk …"
                    .to_string(),
                "C:\\Windows\\SysWOW64\\user32.dll needs wuser32.pdb\\710C — symchk …".to_string(),
            ],
            symbol_roots: vec!["D:\\empty".to_string()],
            ..CAPABLE
        })
        .expect_err("a store missing a gate PDB must not pass the pre-flight");
        assert!(err.contains("the PDB of 2 image(s)"), "{err}");
        assert!(
            err.contains("SysWOW64\\kernelbase.dll needs wkernelbase.pdb"),
            "{err}"
        );
        assert!(
            err.contains("SysWOW64\\user32.dll needs wuser32.pdb"),
            "{err}"
        );
        assert!(err.contains("Roots searched: D:\\empty"), "{err}");
        assert!(err.contains("do not skip"), "{err}");
    }

    /// Fix round 2: an image whose key cannot be read is counted as such,
    /// not as a PDB the store lacks.
    #[test]
    fn an_unreadable_image_is_counted_apart_from_a_missing_pdb() {
        let err = preflight(HostFacts {
            unreadable_pdb_keys: vec![
                "C:\\Windows\\System32\\gone.dll: cannot be read".to_string(),
            ],
            ..CAPABLE
        })
        .expect_err("an image whose key cannot be read must not pass");
        assert!(
            err.contains("1 image(s) whose PDB key could not be read"),
            "{err}"
        );
        assert!(!err.contains("lacks the PDB"), "{err}");
    }

    /// Task R9, slice T0: a store that is wrong is refused at the pre-flight
    /// naming each failure, all at once. A scratch store of three files whose
    /// digests are NIST's (so the pinned values do not come from the hash
    /// under test) is verified whole; then one file is deleted, one has a
    /// byte flipped and the manifest's line for the third says another
    /// digest, and the refusal names all three, the found and pinned
    /// digests, the package to fetch by hand and the licence.
    #[test]
    fn a_host_whose_metadata_store_is_wrong_is_refused_by_name() {
        let root = std::env::temp_dir().join(format!("xtask-r9t0-store-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let two_block = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let pinned: Vec<Vec<String>> = [
            ("One.winmd", abc, "Pkg.One 1.0.0"),
            ("Two.winmd", two_block, "Pkg.Two 2.0.0"),
            ("three.nupkg", empty, "Pkg.Three 3.0.0"),
        ]
        .iter()
        .map(|(n, d, s)| vec![n.to_string(), d.to_string(), s.to_string()])
        .collect();
        std::fs::write(root.join("One.winmd"), b"abc").unwrap();
        std::fs::write(
            root.join("Two.winmd"),
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        )
        .unwrap();
        std::fs::write(root.join("three.nupkg"), b"").unwrap();
        let manifest = format!("{abc} *One.winmd\n{two_block} *Two.winmd\n{empty} *three.nupkg\n");
        std::fs::write(root.join(METADATA_MANIFEST), &manifest).unwrap();

        // The control: the store as placed is verified, every file.
        let check = check_metadata_store(&root, &pinned);
        assert!(check.problems.is_empty(), "{:#?}", check.problems);
        assert_eq!(check.verified, 3);

        // The three injections, together.
        std::fs::remove_file(root.join("One.winmd")).unwrap();
        std::fs::write(
            root.join("Two.winmd"),
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopr",
        )
        .unwrap();
        let wrong = "1".repeat(64);
        std::fs::write(
            root.join(METADATA_MANIFEST),
            manifest.replace(
                &format!("{empty} *three.nupkg"),
                &format!("{wrong} *three.nupkg"),
            ),
        )
        .unwrap();
        let check = check_metadata_store(&root, &pinned);
        assert_eq!(check.verified, 0, "{:#?}", check.problems);
        assert_eq!(check.problems.len(), 3, "{:#?}", check.problems);
        let flipped = sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopr");
        let err = preflight(HostFacts {
            metadata_problems: check.problems,
            metadata_root: root.display().to_string(),
            ..CAPABLE
        })
        .expect_err("a wrong metadata store must not pass the pre-flight");
        assert!(
            err.contains(&format!(
                "the Windows metadata store {} is not the pinned one: 3 problem(s)",
                root.display()
            )),
            "{err}"
        );
        assert!(
            err.contains("One.winmd is missing from")
                && err.contains("fetch Pkg.One 1.0.0 from nuget.org by hand"),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "Two.winmd has SHA-256 {flipped}, pinned {two_block}; fetch Pkg.Two 2.0.0 from nuget.org by hand"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "SHA256SUMS says three.nupkg is {wrong}, pinned {empty}"
            )),
            "{err}"
        );
        assert!(err.contains("Windows SDK licence"), "{err}");
        assert!(err.contains("never a script"), "{err}");
        assert!(
            err.contains("RDEX_REQUIRE_WIN32_METADATA_ORACLE=1"),
            "{err}"
        );

        // A manifest line in neither `sha256sum` spelling is named by its
        // number, and a manifest that is gone is named, not trusted absent.
        std::fs::write(root.join(METADATA_MANIFEST), "not a manifest line\n").unwrap();
        let check = check_metadata_store(&root, &pinned);
        assert!(
            check.problems.contains(
                &"SHA256SUMS line 1 is not `<sha256> *<name>`: \"not a manifest line\"".to_string()
            ),
            "{:#?}",
            check.problems
        );
        assert!(
            check
                .problems
                .contains(&"SHA256SUMS has no line for three.nupkg".to_string()),
            "{:#?}",
            check.problems
        );
        std::fs::remove_file(root.join(METADATA_MANIFEST)).unwrap();
        let check = check_metadata_store(&root, &pinned);
        assert!(
            check.problems[0].starts_with("SHA256SUMS in ")
                && check.problems[0].contains("cannot be read"),
            "{:#?}",
            check.problems
        );
        assert_eq!(check.verified, 0);
    }

    /// Fix round 1, M5: the real detection carries the store check into the
    /// pre-flight. `HostFacts::detect_with` runs every probe `detect` runs,
    /// against a scratch store holding nothing, and the pre-flight must name
    /// that store and a pinned file missing from it. Every other test builds
    /// `HostFacts` by hand, so without this one a `detect` that dropped the
    /// check would move the refusal from `[1/N]` to step 5 unseen.
    #[test]
    fn detect_carries_the_metadata_store_into_the_preflight() {
        let root = std::env::temp_dir().join(format!("xtask-r9t0-detect-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let named = root.display().to_string();
        let facts = HostFacts::detect_with(Ok(named.clone()));
        assert_eq!(facts.metadata_root, named);
        assert_eq!(facts.verified_metadata, 0);
        let err = preflight(facts).expect_err("an empty store must not pass the pre-flight");
        assert!(
            err.contains(&format!(
                "the Windows metadata store {named} is not the pinned one"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!("Windows.Win32.winmd is missing from {named}")),
            "{err}"
        );
        assert!(err.contains("SHA256SUMS in "), "{err}");
    }

    /// The case the whole pre-flight exists for: an x86-64 Windows box that
    /// simply has no AVX. Everything compiles, everything runs, and the 256-bit
    /// comparisons quietly do not happen.
    #[test]
    fn a_host_without_avx_is_refused_and_told_why() {
        let err = preflight(HostFacts {
            avx: false,
            ..CAPABLE
        })
        .expect_err("no AVX must not pass the gate's pre-flight");
        assert!(err.contains("no AVX"), "{err}");
        assert!(err.contains("REMU64_REQUIRE_AVX=1"), "{err}");
        assert!(
            err.contains("--no-verify"),
            "the refusal must name the deliberate bypass: {err}"
        );
    }

    /// The same failure one stage further out: a host where the excursion has
    /// nowhere to jump. It cannot be produced by `detect` on this machine, which
    /// is exactly why `preflight` takes its facts as an argument.
    #[test]
    fn a_host_without_compatibility_mode_is_refused_and_told_why() {
        let err = preflight(HostFacts {
            mode32: false,
            ..CAPABLE
        })
        .expect_err("no 32-bit code segment must not pass the gate's pre-flight");
        assert!(err.contains("no compatibility mode"), "{err}");
        assert!(err.contains("REMU64_REQUIRE_MODE32=1"), "{err}");
    }

    #[test]
    fn a_non_windows_host_is_refused_and_told_what_vanishes() {
        let err = preflight(HostFacts {
            windows: false,
            ..CAPABLE
        })
        .expect_err("the oracle does not exist off Windows");
        assert!(err.contains("not Windows"), "{err}");
        assert!(err.contains("differential"), "{err}");
    }

    #[test]
    fn a_non_x86_host_is_refused() {
        let err = preflight(HostFacts {
            x86_64: false,
            ..CAPABLE
        })
        .expect_err("there is no host oracle on another architecture");
        assert!(err.contains("not x86-64"), "{err}");
    }

    /// Every missing capability is reported at once. Being told "no AVX", then
    /// after a fix "also not x86-64", is the worst version of this message.
    #[test]
    fn every_missing_capability_is_named_in_one_message() {
        let err = preflight(HostFacts {
            windows: false,
            x86_64: false,
            avx: false,
            mode32: false,
            semver_checks: false,
            pefile: false,
            missing_pdbs: vec!["wntdll.pdb".to_string()],
            unreadable_pdb_keys: vec!["C:/nowhere.dll: cannot be read".to_string()],
            verified_pdbs: 0,
            symbol_roots: Vec::new(),
            published_ref: false,
            metadata_problems: vec!["wdk.nupkg is missing from D:\\nowhere".to_string()],
            verified_metadata: 0,
            metadata_root: "D:\\nowhere".to_string(),
            artifact_room: None,
            build_room: Room {
                path: "D:\\wt\\target".to_string(),
                free: Ok(0),
                used: 0,
            },
            temp_room: Room {
                path: format!("C:\\{}", "t".repeat(300)),
                free: Ok(0),
                used: 0,
            },
            admin_share: Err(r"\\localhost\C$\ does not answer: refused".to_string()),
            dump_folder_corpus: Err("RDEX_DUMP_FOLDER_CORPUS is not set".to_string()),
            job: Err("AssignProcessToJobObject(this process) failed: denied".to_string()),
            x86_optout_host: Err("C:/nowhere/SysWOW64/user32.dll cannot be read".to_string()),
        })
        .expect_err("nothing about this host can run the oracle");
        assert!(err.contains("RDEX_REQUIRE_X86_OPTOUT_HOST"), "{err}");
        assert!(err.contains("RDEX_REQUIRE_ADMIN_SHARE"), "{err}");
        assert!(err.contains("RDEX_REQUIRE_DUMP_FOLDER_CORPUS"), "{err}");
        assert!(err.contains("kill-on-close job"), "{err}");
        assert!(err.contains("D: has 0.0 GB free"), "{err}");
        assert!(err.contains("C: has 0.0 GB free"), "{err}");
        assert!(err.contains("LNK1104"), "{err}");
        assert!(err.contains("the symbol store lacks"), "{err}");
        assert!(
            err.contains("the Windows metadata store D:\\nowhere is not the pinned one"),
            "{err}"
        );
        assert!(err.contains("whose PDB key could not be read"), "{err}");
        assert!(err.contains("not Windows"), "{err}");
        assert!(err.contains("not x86-64"), "{err}");
        assert!(err.contains("no AVX"), "{err}");
        assert!(err.contains("no compatibility mode"), "{err}");
        assert!(err.contains("no cargo-semver-checks"), "{err}");
        assert!(err.contains("no pefile"), "{err}");
        assert!(err.contains("neither origin/main nor main"), "{err}");
    }

    /// R11 fix round 3: a clone with neither `origin/main` nor `main` is
    /// refused at `[1/6]`, not at the `api` step twenty minutes in.
    #[test]
    fn a_clone_without_main_is_refused_at_preflight() {
        let err = preflight(HostFacts {
            published_ref: false,
            ..CAPABLE
        })
        .expect_err("nothing to hold rdex/facts.recorded to must not pass the pre-flight");
        assert!(err.contains("neither origin/main nor main"), "{err}");
        assert!(err.contains("git fetch origin main:main"), "{err}");
        assert!(err.contains("does not skip"), "{err}");
    }

    /// Wave 6 task 4 (fix round 1, M2): a host without `pefile` cannot run
    /// the provenance oracle's pefile legs, and the answer is a refusal at
    /// the pre-flight naming the package, the pinned version and the install
    /// line — never a red twenty minutes later at step 5.
    #[test]
    fn a_host_without_pefile_is_refused_and_told_how_to_install_it() {
        let err = preflight(HostFacts {
            pefile: false,
            ..CAPABLE
        })
        .expect_err("no pefile must not pass the gate's pre-flight");
        assert!(err.contains("no pefile"), "{err}");
        assert!(err.contains("pip install pefile==2024.8.26"), "{err}");
        assert!(err.contains("does not skip"), "{err}");
    }

    fn room(path: &str, free: u64, used: u64) -> Room {
        Room {
            path: path.to_string(),
            free: Ok(free),
            used,
        }
    }

    /// Task HOSTGUARD: a build drive without room for what a cold gate run
    /// writes is refused at the pre-flight, naming the drive, the free and
    /// the needed bytes and the fix — never rustc dying of an access
    /// violation half way through step 3.
    #[test]
    fn a_host_without_room_for_the_build_is_refused_by_drive_and_number() {
        let free = BUILD_COLD_NEEDED - 1;
        let err = preflight(HostFacts {
            build_room: room("D:\\wt\\target", free, 0),
            temp_room: room("E:\\t", u64::MAX, 0),
            ..CAPABLE
        })
        .expect_err("a build drive short of room must not pass the pre-flight");
        let line = err
            .lines()
            .find(|l| l.contains("the build directory"))
            .unwrap_or_else(|| panic!("no build line: {err}"));
        assert!(
            line.starts_with(&format!(
                "  - D: has {} free and the gate needs {} there",
                gb(free),
                gb(BUILD_COLD_NEEDED)
            )),
            "{line}"
        );
        assert!(line.contains("D:\\wt\\target"), "{line}");
        assert!(line.contains("cargo xtask worktrees"), "{line}");
        assert!(line.contains("CARGO_TARGET_DIR"), "{line}");
        assert!(!err.contains("E: has"), "{err}");
        // Exactly the threshold passes; a warm directory needs less, but
        // never less than a warm run adds.
        assert!(
            preflight(HostFacts {
                build_room: room("D:\\wt\\target", BUILD_COLD_NEEDED, 0),
                temp_room: room("E:\\t", u64::MAX, 0),
                ..CAPABLE
            })
            .is_ok()
        );
        assert_eq!(build_room_needed(0), BUILD_COLD_NEEDED);
        assert_eq!(build_room_needed(u64::MAX), BUILD_WARM_NEEDED);
        assert!(
            preflight(HostFacts {
                build_room: room("D:\\wt\\target", BUILD_WARM_NEEDED, BUILD_COLD_NEEDED),
                temp_room: room("E:\\t", u64::MAX, 0),
                ..CAPABLE
            })
            .is_ok()
        );
        assert!(
            preflight(HostFacts {
                build_room: room("D:\\wt\\target", BUILD_WARM_NEEDED - 1, BUILD_COLD_NEEDED),
                temp_room: room("E:\\t", u64::MAX, 0),
                ..CAPABLE
            })
            .is_err()
        );
    }

    /// Task HOSTGUARD: the drive behind TMP/TEMP without room for
    /// cargo-semver-checks' scratch is refused with the TEMP fix — the
    /// failure that was "os error 112" in the api step's own test.
    #[test]
    fn a_host_without_room_for_the_api_scratch_is_refused_with_the_temp_fix() {
        let err = preflight(HostFacts {
            build_room: room("D:\\wt\\target", u64::MAX, 0),
            temp_room: room("C:\\Users\\x\\AppData\\Local\\Temp", 1_700_000_000, 0),
            ..CAPABLE
        })
        .expect_err("a temp drive short of room must not pass the pre-flight");
        assert!(
            err.contains(&format!(
                "  - C: has 1.7 GB free and the test step needs {} there",
                gb(TEMP_ROOM_NEEDED)
            )),
            "{err}"
        );
        assert!(err.contains("os error 112"), "{err}");
        assert!(err.contains("TEMP=D:\\w8t TMP=D:\\w8t"), "{err}");
        assert!(!err.contains("D: has"), "{err}");
    }

    /// When the build and temp directories share a drive, it must hold
    /// both: each alone fits, the sum does not.
    #[test]
    fn a_shared_drive_must_hold_the_build_and_the_scratch_together() {
        let free = BUILD_COLD_NEEDED + TEMP_ROOM_NEEDED - 1;
        let err = preflight(HostFacts {
            build_room: room("D:\\wt\\target", free, 0),
            temp_room: room("D:\\w8t", free, 0),
            ..CAPABLE
        })
        .expect_err("a drive that holds either but not both must not pass");
        assert!(
            err.contains(&format!(
                "D: has {} free and the gate needs {} there",
                gb(free),
                gb(BUILD_COLD_NEEDED + TEMP_ROOM_NEEDED)
            )),
            "{err}"
        );
        assert_eq!(err.matches("  - D: has").count(), 1, "{err}");
    }

    /// Task HOSTGUARD: a temp directory too long to link under is refused
    /// with its length and the limit; one character shorter passes.
    #[test]
    fn an_over_long_temp_path_is_refused_with_its_length() {
        let at_limit = format!("D:\\{}", "t".repeat(TEMP_PATH_MAX - 3));
        assert_eq!(path_units(&at_limit), TEMP_PATH_MAX);
        assert!(
            preflight(HostFacts {
                temp_room: room(&at_limit, u64::MAX, 0),
                ..CAPABLE
            })
            .is_ok()
        );
        let over = format!("{at_limit}t");
        let err = preflight(HostFacts {
            temp_room: room(&over, u64::MAX, 0),
            ..CAPABLE
        })
        .expect_err("an over-long temp path must not pass the pre-flight");
        assert!(
            err.contains(&format!(
                "is {} characters long and the test step needs at most {TEMP_PATH_MAX}",
                TEMP_PATH_MAX + 1
            )),
            "{err}"
        );
        assert!(err.contains("LNK1104"), "{err}");
        assert!(err.contains("TEMP=D:\\w8t TMP=D:\\w8t"), "{err}");
    }

    /// Free space that cannot be read is a refusal, not a pass.
    #[test]
    fn unreadable_free_space_is_refused() {
        let err = preflight(HostFacts {
            temp_room: Room {
                path: "Q:\\t".to_string(),
                free: Err("GetDiskFreeSpaceExW(Q:\\) failed".to_string()),
                used: 0,
            },
            ..CAPABLE
        })
        .expect_err("unknown room must not pass");
        assert!(
            err.contains("the free space under Q:\\t cannot be read"),
            "{err}"
        );
        assert!(err.contains("does not skip"), "{err}");
    }

    /// The real detection carries the room into the pre-flight: the build
    /// directory is this workspace's (or CARGO_TARGET_DIR), the temp
    /// directory is `std::env::temp_dir`'s, and both drives were read.
    #[cfg(windows)]
    #[test]
    fn detect_measures_the_build_and_temp_drives() {
        let facts = HostFacts::detect();
        assert_eq!(
            facts.build_room.path,
            cargo_dirs(&crate::util::workspace_root())
                .unwrap()
                .0
                .display()
                .to_string()
        );
        assert_eq!(facts.temp_room.path, temp_dir().display().to_string());
        assert!(facts.build_room.free.is_ok(), "{:?}", facts.build_room);
        assert!(facts.temp_room.free.is_ok(), "{:?}", facts.temp_room);
        let line = room_pass_line(&facts);
        assert!(line.starts_with("room: build directory "), "{line}");
    }

    /// Wave 6: a host without `cargo-semver-checks` cannot run the `api`
    /// step, and the answer is a refusal at the pre-flight naming the tool
    /// and the install command — never a skipped step under a green run.
    #[test]
    fn a_host_without_semver_checks_is_refused_and_told_how_to_install_it() {
        let err = preflight(HostFacts {
            semver_checks: false,
            ..CAPABLE
        })
        .expect_err("no cargo-semver-checks must not pass the gate's pre-flight");
        assert!(err.contains("no cargo-semver-checks"), "{err}");
        assert!(
            err.contains("cargo install cargo-semver-checks --locked"),
            "{err}"
        );
        assert!(err.contains("does not skip"), "{err}");
    }
}
