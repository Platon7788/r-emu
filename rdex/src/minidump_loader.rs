//! Reading a Windows minidump into something the executor can run against.
//!
//! [`MinidumpLoader`] is the usual [`ProcessTrait`] source: it parses the
//! streams it needs once at load — modules, captured memory ranges,
//! architecture, thread contexts — and refuses at load time when one is
//! missing, rather than answering `None` from inside a run.
//!
//! Two facts about a dump drive almost everything downstream, and both are
//! read here rather than guessed: the **architecture**, which decides decode
//! width and which segment register carries the TEB, and, for a WoW64 process,
//! **which of the two views** the file holds — see [`Wow64View`].
//!
//! What a dump does *not* contain matters as much. A minidump captures a
//! selection of pages, so an address the process really had may have no bytes
//! here. That absence belongs to [`ZeroPageFiller`](crate::ZeroPageFiller),
//! which is opt-in precisely because inventing those bytes is a decision.

use crate::disk_image::DiskImageOptions;
use crate::minidump_memory::MinidumpMemory;
use crate::minidump_streams::{
    MiscInfo, ProcessVmCounters, SystemMemoryInfo, parse_comment_stream_a, parse_comment_stream_w,
    parse_function_table_stream, parse_misc_info, parse_process_vm_counters,
    parse_system_memory_info,
};
use crate::process_trait::{
    DynamicFunctionTable, HandleEntry, ModuleHit, ModuleInfo, ProcessArchitecture, ProcessTrait,
    VmMemory,
};
use crate::teb_worlds::{
    self, MemoryWords, ProcessEnvironmentBlocks, ProvenTeb, TebRefusal, TebWidth,
};
use crate::thread_context::ThreadContext;
use crate::wow64_context::{self, ContextOfWidth, ContextSource, Wow64ContextRefusal};
use anyhow::{Context, Result, anyhow, bail};
use minidump::format::MINIDUMP_STREAM_TYPE;
use minidump::*;
use std::collections::HashMap;

#[cfg(test)]
thread_local! {
    /// The memory views [`MinidumpLoader::memory_view`] built on this
    /// thread: a test of a pass that must build one per call reads it.
    pub(crate) static VIEWS_BUILT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
use std::path::Path;
use std::sync::Arc;

/// How a [`MinidumpLoader`] came by its mapping.
///
/// [`MinidumpLoader::load`] opens the file itself and must keep the mapping
/// alive for as long as the loader — and for as long as any memory view the
/// loader hands out, which can outlive it. [`MinidumpLoader::from_minidump`]
/// is handed a mapping the caller already owns and keeps. One type has to
/// serve both, so it holds either.
///
/// Note what this deliberately is *not*: a `&'a MmapMinidump` pointing into an
/// owned `Arc` in the same struct. Every borrow of the mapping here is derived
/// from the handle on demand and tied to `&self`, so the owning case needs no
/// self-reference and no unsafe. The single lifetime extension this design
/// needs is confined to
/// [`MinidumpMemory::from_arc`](crate::MinidumpMemory::from_arc), which is the
/// one place that must produce a value outliving the loader.
enum DumpHandle<'a> {
    /// The loader owns the mapping and drops it with itself.
    Owned(Arc<MmapMinidump>),
    /// The caller owns the mapping and outlives the loader.
    Borrowed(&'a MmapMinidump),
}

impl DumpHandle<'_> {
    fn get(&self) -> &MmapMinidump {
        match self {
            DumpHandle::Owned(dump) => dump,
            DumpHandle::Borrowed(dump) => dump,
        }
    }
}

/// A parsed minidump, as a [`ProcessTrait`] the executor can run against.
///
/// Owns or borrows the memory mapping (`DumpHandle`, private) and reads the
/// streams it needs — modules, memory ranges, architecture, WoW64 view —
/// once at load, because each is a fact about the file that cannot change and
/// because "the stream is absent" has to be a refusal at load rather than a
/// surprise `None` deep inside a run.
pub struct MinidumpLoader<'a> {
    dump: DumpHandle<'a>,
    modules: Vec<MinidumpModule>,
    memory_regions: HashMap<u64, (u64, usize)>, // (base_address, size)
    /// What the dump's `SystemInfoStream` says the process ran as, read once at
    /// load. See [`architecture_of`] for why this is not computed on demand and
    /// why "absent" is a refusal.
    architecture: ProcessArchitecture,
    /// Which of a WoW64 process's two views this dump carries, read once at
    /// load from the module list. See [`Wow64View`].
    wow64_view: Wow64View,
    /// Where this loader's readers may look for the modules' files.
    disk_images: DiskImageOptions,
}

/// Which view of a process a dump presents, when the process was WoW64.
///
/// # Why this is not settled by the system-info stream
///
/// A WoW64 process has **two** TEBs, two module lists and two register files,
/// and a dump carries whichever the *writer* could see. Production item X7
/// expected `PROCESSOR_ARCHITECTURE_IA32_ON_WIN64` to be the marker. It is not:
/// **measured on this project's host, 2026-09-06**, against a real 32-bit
/// process (`rdex/tests/wow64_host_oracle.rs` builds and runs one) —
///
/// | writer | `processor_architecture` | thread contexts | module list |
/// |---|---|---|---|
/// | 64-bit `dbghelp` | `AMD64` (9) | `CONTEXT_AMD64` | **both worlds**, image listed twice |
/// | 32-bit `dbghelp` | `INTEL` (0) | `CONTEXT_X86` | SysWOW64 only, paths *redirected* to read `System32` |
///
/// `IA32_ON_WIN64` appeared in neither. So Stage 6.1's honest read of the
/// system-info stream is necessary and **not sufficient**: a 64-bit-written
/// dump of a 32-bit process reports x86-64 and is telling the truth about the
/// bytes it contains, while being the wrong answer to "what is this process".
///
/// # What rdex presents, in writing
///
/// **The 32-bit view, and the other is refused by name.** A dump in
/// [`Wow64View::NativeOfWow64`] carries no 32-bit register state at all — its
/// thread contexts are the 64-bit frame inside `wow64cpu.dll`, from which the
/// guest's EIP, ESP and the whole 32-bit register file cannot be recovered — so
/// "present the 32-bit view" is not something this loader could choose to do
/// with it. Loading it as an ordinary x86-64 process is what would happen
/// silently, and it is wrong in the way this crate keeps being bitten by: the
/// module list answers `ntdll.dll` with the *64-bit* ntdll, the image appears
/// twice, and every offset computed from either is about the wrong file.
///
/// [`MinidumpLoader::load_native_view_of_wow64`] is the documented way in for
/// someone who wants exactly those bytes — memory inspection of a
/// 64-bit-written dump is a real use — and it is a different function so that
/// choosing it is an act rather than a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wow64View {
    /// Not a WoW64 process: no WoW64 support DLL is in the module list.
    Native,
    /// A WoW64 process dumped by a 32-bit writer. This is the view rdex runs:
    /// x86 system info, `CONTEXT_X86` per thread, one module world.
    Emulated32,
    /// A WoW64 process dumped by a 64-bit writer. Refused by
    /// [`MinidumpLoader::load`]; see the type docs.
    NativeOfWow64,
}

/// The exception a dump was written for, out of its `ExceptionStream` (6).
///
/// `MiniDumpWriteDump` writes the stream only when handed an `ExceptionParam`
/// — a crash dump from WER or from a process's own unhandled-exception filter
/// has one; a dump taken of a running process (Task Manager, `procdump`
/// without `-e`) does not. The stream carries the `EXCEPTION_RECORD` as the
/// handler saw it and its own copy of the faulting thread's `CONTEXT`, taken
/// at the fault rather than inside the writer; the second is what
/// [`MinidumpLoader::get_thread_context`] hands back for
/// [`thread_id`](Self::thread_id).
///
/// Compared with the process that wrote the dump by
/// `tests/minidump_exception_host_oracle.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ExceptionRecord {
    /// The thread the exception was raised on — `MINIDUMP_EXCEPTION_STREAM::ThreadId`.
    pub thread_id: u32,
    /// `EXCEPTION_RECORD::ExceptionCode`: an `NTSTATUS` such as
    /// `EXCEPTION_ACCESS_VIOLATION` (`0xC000_0005`), or whatever
    /// `RaiseException` was handed.
    pub code: u32,
    /// `EXCEPTION_RECORD::ExceptionFlags`, as the record carried them:
    /// `EXCEPTION_NONCONTINUABLE` (bit 0) is the one an analyst asks about;
    /// a record `RaiseException` built also carries
    /// `EXCEPTION_SOFTWARE_ORIGINATE` (`0x80`) — measured 2026-09-18 on this
    /// project's host, so "continuable" is `flags & 1 == 0`, not `flags == 0`.
    pub flags: u32,
    /// `EXCEPTION_RECORD::ExceptionAddress`: where the exception occurred —
    /// the faulting instruction for a hardware fault, the `RaiseException`
    /// site inside `kernelbase.dll` for a software one.
    pub address: u64,
    /// `ExceptionInformation[..NumberParameters]`: the two `(access, address)`
    /// words of an access violation, the arguments handed to `RaiseException`,
    /// or nothing. Never more than the fifteen the record can hold.
    pub parameters: Vec<u64>,
}

/// One thread's `MINIDUMP_THREAD_INFO`, out of the `ThreadInfoListStream`
/// (17) that `MiniDumpWithThreadInfo` brings. Every time is a `FILETIME`
/// count of 100 ns units: the two absolute ones (`create_time`, `exit_time`)
/// since 1601, the two durations (`kernel_time`, `user_time`) since the
/// thread started — exactly what `GetThreadTimes` hands back for the same
/// thread, which is what `tests/minidump_streams_host_oracle.rs` compares
/// them with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadInfo {
    /// `ThreadId`, the same id [`MinidumpLoader::thread_ids`] lists.
    pub thread_id: u32,
    /// `StartAddress`: the Win32 start address —
    /// `CreateThread`'s `lpStartAddress`, which for a thread the C runtime or
    /// Rust's `std` made is its own trampoline rather than the closure.
    pub start_address: u64,
    /// `Affinity`: the thread's affinity mask, the process's unless
    /// `SetThreadAffinityMask` narrowed it.
    pub affinity: u64,
    /// `CreateTime`, `FILETIME` units since 1601.
    pub create_time: u64,
    /// `ExitTime`: zero for a thread that was alive when the dump was taken.
    pub exit_time: u64,
    /// `KernelTime`, 100 ns units.
    pub kernel_time: u64,
    /// `UserTime`, 100 ns units.
    pub user_time: u64,
    /// `DumpFlags`: the writer's `MINIDUMP_THREAD_INFO_*` bits —
    /// `WRITING_THREAD` (`0x2`) on the thread that called `MiniDumpWriteDump`
    /// (measured), `EXITED_THREAD` (`0x4`), `INVALID_INFO` (`0x8`),
    /// `INVALID_CONTEXT` (`0x10`), `INVALID_TEB` (`0x20`).
    pub dump_flags: u32,
}

/// The DLLs no process that is not WoW64 has mapped.
///
/// `wow64.dll`, `wow64base.dll`, `wow64win.dll` and `wow64con.dll` are the
/// 64-bit half of the thunking layer and appear only in the 64-bit view;
/// `wow64cpu.dll` is mapped below 4 GiB and appears in **both**, which is what
/// makes the 32-bit-written dump identifiable as WoW64 rather than as a dump of
/// a machine that has no 64-bit mode. All five were read out of the two dumps
/// this project measured rather than taken from documentation.
const WOW64_SUPPORT_MODULES: [&str; 5] = [
    "wow64.dll",
    "wow64base.dll",
    "wow64win.dll",
    "wow64con.dll",
    "wow64cpu.dll",
];

/// Which view `modules` describes, given what the system-info stream said.
///
/// A WOW64 support module in the list is one evidence; `tebs_show_wow64` is
/// the other (task PEB-TEB64 fix round 1): some thread's listed TEB proves by
/// its own `NtTib.Self` and so does its sibling of the other width,
/// [`WOW64_TEB_DISTANCE`](crate::teb_worlds::WOW64_TEB_DISTANCE) away — two
/// TEBs per thread is what a WOW64 process has and no native one does. An
/// owner's 32-bit-written dump of a WOW64 game lists no support module and
/// carries both TEBs of every thread.
fn wow64_view_of(
    modules: &[MinidumpModule],
    architecture: ProcessArchitecture,
    tebs_show_wow64: bool,
) -> Wow64View {
    let is_wow64 = tebs_show_wow64
        || modules.iter().any(|module| {
            let leaf = file_name_of(&module.code_file()).to_ascii_lowercase();
            WOW64_SUPPORT_MODULES.contains(&leaf.as_str())
        });
    match (is_wow64, architecture) {
        (false, _) => Wow64View::Native,
        (true, ProcessArchitecture::X86) => Wow64View::Emulated32,
        (true, _) => Wow64View::NativeOfWow64,
    }
}

/// The architecture the dump's `SystemInfoStream` records.
///
/// This is the whole of what makes [`ProcessTrait::get_architecture`] an honest
/// read for a dump. Before it, every implementation in the workspace returned
/// `X64` unconditionally and `ProcessArchitecture::X86` was dead — so a 32-bit
/// dump loaded, reported itself as x86-64, and every later decision (decoder
/// bitness, the segment register the TEB hangs off, which address-space band to
/// map) was taken on a value nobody had checked.
///
/// **An absent system-info stream is an error, not a default.** A dump that
/// does not say what machine it came from cannot be given a right answer here,
/// and the wrong answer is not a crash — it is a run that decodes 32-bit code
/// as 64-bit and produces plausible nonsense.
///
/// `PROCESSOR_ARCHITECTURE_IA32_ON_WIN64` is **X86** and not a special case:
/// where it appears at all it describes a process whose thread contexts are
/// 32-bit `CONTEXT`s.
///
/// **It is not, however, what a WoW64 dump carries — measured, 2026-09-06.**
/// This paragraph used to say that it was, and it was the plan's assumption
/// too. Neither of the two dumps this project took of a real WoW64 process
/// contains it: a 64-bit writer reports `AMD64` and a 32-bit writer reports
/// `INTEL`. Which of those two a dump is, is therefore a fact about the
/// *writer* and not about the process, and the system-info stream cannot
/// distinguish "32-bit process" from "64-bit process" on its own. See
/// [`Wow64View`], which is the item that reads the difference out of the module
/// list, and `rdex/tests/wow64_host_oracle.rs`, which is where both dumps come
/// from.
fn architecture_of(dump: &MmapMinidump) -> Result<ProcessArchitecture> {
    let system_info =
        stream_or_absent::<MinidumpSystemInfo>(dump, "system info")?.ok_or_else(|| {
            anyhow!(
                "minidump has no system-info stream, so it does not say which architecture the process ran as; refusing to guess, because the guess decides the decoder's bitness and every synthetic address in the run"
            )
        })?;

    architecture_from_raw(system_info.raw.processor_architecture)
}

/// The `PROCESSOR_ARCHITECTURE_*` value to a [`ProcessArchitecture`], split out
/// of [`architecture_of`] **so it can be tested without a dump**.
///
/// It was not, once. The mapping landed with the doc comment above arguing that
/// `IA32_ON_WIN64` is X86 and not a special case -- and deleting that arm left
/// the whole `rdex` suite green, because nothing under `rdex/tests/` so much as
/// named WoW64. A documented rule with no gate behind it is the defect class
/// this tree spends its effort removing, so every arm now has one.
fn architecture_from_raw(raw: u16) -> Result<ProcessArchitecture> {
    use minidump::format::ProcessorArchitecture as Pa;

    if raw == Pa::PROCESSOR_ARCHITECTURE_AMD64 as u16 {
        Ok(ProcessArchitecture::X64)
    } else if raw == Pa::PROCESSOR_ARCHITECTURE_INTEL as u16
        || raw == Pa::PROCESSOR_ARCHITECTURE_IA32_ON_WIN64 as u16
    {
        Ok(ProcessArchitecture::X86)
    } else if raw == Pa::PROCESSOR_ARCHITECTURE_ARM64 as u16
        || raw == Pa::PROCESSOR_ARCHITECTURE_ARM64_OLD as u16
    {
        Ok(ProcessArchitecture::Arm64)
    } else {
        bail!(
            "minidump's system-info stream reports processor architecture {raw}, which is not one this crate has a name for; rdex emulates x86 ({}) and x86-64 ({})",
            Pa::PROCESSOR_ARCHITECTURE_INTEL as u16,
            Pa::PROCESSOR_ARCHITECTURE_AMD64 as u16
        )
    }
}

/// Read stream `S` out of `dump`, distinguishing **absent** from **corrupt**.
///
/// `Minidump::get_stream` answers `Err` for both, and the difference is the
/// whole of what separates "this dump does not carry thread contexts" from
/// "this dump's thread list is damaged and nothing here can read it". Every
/// query in this file used to collapse the two — `if let Ok(..) else
/// Vec::new()`, `Err(_) => Vec::new()`, `get_memory()`'s `Option` — and a dump
/// truncated anywhere past its stream directory therefore loaded successfully
/// and reported a process with no modules, no threads and no captured memory.
///
/// `StreamNotFound` is the one error that means absent. Everything else is a
/// refusal that names the stream.
fn stream_or_absent<'a, S: minidump::MinidumpStream<'a>>(
    dump: &'a MmapMinidump,
    what: &str,
) -> Result<Option<S>> {
    match dump.get_stream::<S>() {
        Ok(stream) => Ok(Some(stream)),
        Err(minidump::Error::StreamNotFound) => Ok(None),
        Err(error) => bail!(
            "minidump's {what} stream is present but could not be read ({error}); refusing to report a dump whose {what} would silently be empty"
        ),
    }
}

/// Refuse a dump whose stream directory points past the end of the file.
///
/// A minidump's header and stream directory fit in the first few hundred bytes,
/// so a file cut anywhere after them still parses as a `Minidump`: the damage
/// only shows up as streams that cannot be read, or — worse — as streams that
/// can be read but hold a fraction of what the writer put there. This is the
/// cheap, decisive check the format makes available, and it is what tells a
/// short file apart from a small dump.
///
/// A zero-length stream is skipped: `Unused` directory entries carry a zero size
/// and an RVA no writer promises anything about.
///
/// What this does **not** catch: a `MemoryListStream` whose *descriptors* fit
/// but whose per-descriptor byte ranges do not, since those RVAs are not stream
/// directory entries. Such a dump loses memory ranges quietly, and the
/// `minidump` crate offers no way to count what it dropped.
fn check_streams_are_within_the_file(
    dump: &MmapMinidump,
    file_size: u64,
    path: &Path,
) -> Result<()> {
    for directory in dump.all_streams() {
        let size = u64::from(directory.location.data_size);
        if size == 0 {
            continue;
        }
        let end = u64::from(directory.location.rva) + size;
        if end > file_size {
            bail!(
                "minidump {path:?} is truncated: its stream directory declares stream type {} ending at byte {end}, but the file is {file_size} bytes",
                directory.stream_type
            );
        }
    }
    Ok(())
}

/// The last `/`- or `\`-separated component of `path`, or all of it.
fn file_name_of(path: &str) -> &str {
    path.rsplit_once(['/', '\\'])
        .map(|(_, name)| name)
        .unwrap_or(path)
}

/// Whether a module whose dump entry reads `code_file` is the one `query` names.
///
/// The rule is `GetModuleHandleW`'s, deliberately: `query` matches the module's
/// **file name** case-insensitively, or its full path case-insensitively, and a
/// `query` carrying no extension and no path separator also matches the file
/// name with `.dll` appended — so `"ntdll"`, `"ntdll.dll"`, `"NTDLL.DLL"` and
/// `"C:\Windows\System32\ntdll.dll"` all find `ntdll`.
///
/// # What this replaced, and why
///
/// This used to be `code_file.to_lowercase().contains(&name.to_lowercase())` —
/// a *substring of the full path*. `rdex/tests/minidump_host_oracle.rs` asks
/// this host's own loader about every probe it tries, one-way: a name
/// `GetModuleHandleW` refuses must not resolve here either. Under the substring
/// rule it resolved a great many of them, and to a real module's base with
/// nothing in the answer to say so:
///
/// | query | `GetModuleHandleW` | old rule |
/// |---|---|---|
/// | `"CRUNTIME140.dll"` | NULL | `VCRUNTIME140.dll` |
/// | `"ernel32.dll"` | NULL | `kernel32.dll` |
/// | `"System32"` | NULL | the first system module in the list |
/// | `"dll"`, `"d"`, `"."` | NULL | whichever module came first |
///
/// A misspelling, a truncation, or the name of a *directory* the path happens
/// to pass through therefore came back as a module base — and every symbol,
/// offset and conclusion drawn from it is then about the wrong image. That is
/// the direction that costs an analysis its answer rather than costing it a
/// lookup, so the rule is now the one the platform uses.
///
/// The comparison is ASCII-case-insensitive where Windows is Unicode-case-
/// insensitive. For a non-ASCII module name that makes this *stricter* than the
/// platform — a miss rather than a wrong hit — which is the safe direction, and
/// every Windows system module is ASCII.
pub(crate) fn module_name_matches(code_file: &str, query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    if code_file.eq_ignore_ascii_case(query) {
        return true;
    }
    let file_name = file_name_of(code_file);
    if file_name.eq_ignore_ascii_case(query) {
        return true;
    }
    // The default extension applies only to a bare name: a query that already
    // carries an extension, or that is a path, gets no `.dll` appended.
    if query.contains(['/', '\\']) || query.contains('.') {
        return false;
    }
    // Compare borrowed components: the lookup scans multiple recorded paths,
    // and a miss must not allocate a temporary name for each of them.
    file_name.rsplit_once('.').is_some_and(|(stem, ext)| {
        ext.eq_ignore_ascii_case("dll") && stem.eq_ignore_ascii_case(query)
    })
}

impl<'a> MinidumpLoader<'a> {
    /// Open the minidump at `path` and take ownership of the mapping.
    ///
    /// The returned loader owns its `MmapMinidump`: dropping it (and any
    /// memory view [`create_memory`](ProcessTrait::create_memory) produced from
    /// it) unmaps the file. That is worth stating because it did not used to be
    /// true — this leaked the whole mapping with `Box::leak` to manufacture the
    /// `'static` borrow the [`ProcessTrait`] impl needs, on every call, in
    /// library code. Beyond the obvious unbounded growth for a caller that
    /// loads more than one dump, on Windows a live mapping keeps its file
    /// handle open, so the dump file could not be deleted for the rest of the
    /// process's life.
    ///
    /// The signature is unchanged: `MinidumpLoader<'static>` is still what you
    /// get, since a loader that owns its mapping borrows nothing.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<MinidumpLoader<'static>> {
        let path = path.as_ref();
        let dump = Arc::new(
            MmapMinidump::read_path(path)
                .with_context(|| format!("Failed to read minidump file: {path:?}"))?,
        );
        let file_size = std::fs::metadata(path)
            .with_context(|| format!("Failed to stat minidump file: {path:?}"))?
            .len();
        check_streams_are_within_the_file(&dump, file_size, path)?;
        MinidumpLoader::from_handle(DumpHandle::Owned(dump), false)
    }

    /// Let this loader's readers (call stacks, the crash summary, the data map,
    /// the object census) look for the modules' files as `options` say. By
    /// default they read the captured bytes only: the paths to look at are in
    /// the dump, and reading this machine's disk is the caller's decision.
    pub fn with_disk_images(mut self, options: DiskImageOptions) -> Self {
        self.disk_images = options;
        self
    }

    /// Where this loader's readers may look for the modules' files.
    pub fn disk_images(&self) -> &DiskImageOptions {
        &self.disk_images
    }

    /// Build a loader over a mapping the caller owns and will outlive it with.
    ///
    /// Unlike [`load`](Self::load) this cannot check the dump's streams against
    /// the length of the file they came from: the caller owns the mapping and
    /// the `minidump` crate exposes no way to ask a `Minidump` how many bytes it
    /// is over. The per-stream checks in `from_handle`
    /// still apply, so a stream that fails to parse is still a refusal; what is
    /// not caught here is a file cut in a place where every stream this loader
    /// reads still happens to parse.
    pub fn from_minidump(dump: &'a MmapMinidump) -> Result<MinidumpLoader<'a>> {
        MinidumpLoader::from_handle(DumpHandle::Borrowed(dump), false)
    }

    /// Open a dump that [`load`](Self::load) refuses because it is the **64-bit
    /// view of a WoW64 process**, and read it as the x86-64 process its bytes
    /// literally describe.
    ///
    /// This is not a "load it anyway" switch for arbitrary refusals: every
    /// other check still applies, and a dump that is not
    /// [`Wow64View::NativeOfWow64`] loads through here exactly as it would
    /// through `load`. What it buys is the memory and module contents of a dump
    /// taken by the tools most people actually have — Task Manager's *Create
    /// dump file*, and every 64-bit dump writer — at the cost of accepting that
    /// the register state is `wow64cpu.dll`'s and not the 32-bit program's.
    ///
    /// It is a separate function rather than a flag on `load` so that the
    /// choice appears at the call site, in the caller's own source, where
    /// someone reading it can see which view was asked for.
    pub fn load_native_view_of_wow64<P: AsRef<Path>>(path: P) -> Result<MinidumpLoader<'static>> {
        let path = path.as_ref();
        let dump = Arc::new(
            MmapMinidump::read_path(path)
                .with_context(|| format!("Failed to read minidump file: {path:?}"))?,
        );
        let file_size = std::fs::metadata(path)
            .with_context(|| format!("Failed to stat minidump file: {path:?}"))?
            .len();
        check_streams_are_within_the_file(&dump, file_size, path)?;
        MinidumpLoader::from_handle(DumpHandle::Owned(dump), true)
    }

    /// Which of a WoW64 process's two views this dump carries.
    ///
    /// [`Wow64View::Native`] for the ordinary case — a process that was not
    /// WoW64 at all.
    pub fn wow64_view(&self) -> Wow64View {
        self.wow64_view
    }

    /// What the system-info stream said, read at load — the inherent twin
    /// of [`ProcessTrait::get_architecture`], which is implemented only for a
    /// `'static` loader.
    pub(crate) fn architecture(&self) -> ProcessArchitecture {
        self.architecture
    }

    fn from_handle(
        handle: DumpHandle<'a>,
        allow_native_view_of_wow64: bool,
    ) -> Result<MinidumpLoader<'a>> {
        let dump = handle.get();

        // Absent is fine; unparsable is not. See `stream_or_absent`.
        let modules = match stream_or_absent::<MinidumpModuleList>(dump, "module list")? {
            Some(module_list) => module_list.iter().cloned().collect(),
            None => Vec::new(),
        };

        // Nothing below reads these here, but every later query does, through
        // signatures with no error channel: `thread_ids` returns a bare `Vec`,
        // `captured_ranges` returns a bare `Vec`, and `MinidumpMemory::new` is
        // infallible on purpose. Each of them therefore has to render "this
        // stream is corrupt" as "this dump has none of that", which is the
        // dangerous direction — an empty `captured_ranges` is exactly what
        // `ZeroPageFiller` reads as "nothing is captured, invent freely". The
        // one place that *can* refuse is here, once, at load.
        let thread_list = stream_or_absent::<MinidumpThreadList>(dump, "thread list")?;
        let memory_list = stream_or_absent::<MinidumpMemoryList>(dump, "memory list")?;
        let memory64_list = stream_or_absent::<MinidumpMemory64List>(dump, "64-bit memory list")?;
        // Both lists at once: `Minidump::get_memory` serves the 64-bit one and
        // never looks at the other, so every range in the 32-bit list would be
        // in no region, with nothing saying so (R4 fix round 1). No
        // `MiniDumpWriteDump` shape writes both (measured, task R4); a dump
        // that does describes its memory two ways, and which list is the
        // truth is not knowable here. An empty 32-bit list loses nothing.
        if let (Some(list), Some(_)) = (&memory_list, &memory64_list) {
            let descriptors = list.iter().count();
            if descriptors != 0 {
                bail!(
                    "minidump carries both a MemoryListStream ({descriptors} descriptors) and a Memory64ListStream; rdex reads one address space from one list, and reading the 64-bit one would silently drop every range of the other"
                );
            }
        }
        stream_or_absent::<MinidumpMemoryInfoList>(dump, "memory info list")?;

        // Read once, here, for the same reason as the streams above: the trait
        // method that reports it has no error channel, so the one place that
        // can refuse a dump which cannot answer the question is at load.
        let architecture = architecture_of(dump)?;

        // X7. Read here for the same reason as the architecture, and refused
        // here because every later query — the module list, the thread context,
        // the address-space layout — would otherwise answer plausibly about the
        // wrong one of a WoW64 process's two views. See [`Wow64View`].
        let tebs_show_wow64 = match (&thread_list, TebWidth::of(architecture)) {
            (Some(list), Some(_)) => {
                let threads: Vec<(u32, u64)> = list
                    .threads
                    .iter()
                    .map(|thread| (thread.raw.thread_id, thread.raw.teb))
                    .collect();
                let memory = MinidumpMemory::new(dump);
                teb_worlds::wow64_by_tebs(&MemoryWords(&memory), &threads)
            }
            _ => false,
        };
        let wow64_view = wow64_view_of(&modules, architecture, tebs_show_wow64);
        if wow64_view == Wow64View::NativeOfWow64 && !allow_native_view_of_wow64 {
            bail!(
                "this is a dump of a WoW64 (32-bit) process taken by a 64-bit writer: its system-info stream reports x86-64, its thread contexts are the 64-bit frame inside wow64cpu.dll rather than the 32-bit register file, and its module list holds both worlds with the image itself listed twice. rdex presents the 32-bit view of a WoW64 process, and this file contains no 32-bit view to present. Re-take the dump with the 32-bit writer under SysWOW64 and every thread will carry a CONTEXT_X86, or call MinidumpLoader::load_native_view_of_wow64 to read these bytes as the x86-64 process they literally describe"
            );
        }

        // The memory list is a core stream, so it may refuse. Two captured
        // ranges holding one address is a dump that describes one byte two
        // ways, and every reader here — `MinidumpMemory`'s binary search over its
        // sorted regions, `memory_regions` below keyed by base — assumes it does
        // not happen. `MinidumpMemory::new` stays infallible by leaving such a
        // range out and recording it; this is the one place that can say no
        // instead, before any view is built. Same rule VectRE's `vect-image`
        // applies to the ranges it copies.
        let mut memory_regions = HashMap::new();
        if let Some(memory_list) = dump.get_memory() {
            let mut captured: Vec<(u64, usize)> = memory_list
                .iter()
                .map(|region| match region {
                    UnifiedMemory::Memory(mem) => (mem.base_address, mem.bytes.len()),
                    UnifiedMemory::Memory64(mem) => (mem.base_address, mem.bytes.len()),
                })
                .filter(|&(_, size)| size != 0)
                .collect();
            captured.sort_by_key(|&(base_address, _)| base_address);
            let mut previous: Option<(u64, u64)> = None;
            for &(base_address, size) in &captured {
                // A range whose exclusive end would be 2^64 or more (so a
                // byte at `u64::MAX` can never be captured) has no `u64` end,
                // so it cannot be a region or a `(start, end)` in
                // `captured_ranges`; before task R4 it loaded and those
                // overflowed (see `MinidumpMemory::unaddressable_regions`).
                let Some(end) = base_address.checked_add(size as u64) else {
                    bail!(
                        "minidump's memory list is malformed: captured range at {base_address:#x} of {size:#x} bytes has its exclusive end at 2^64 or beyond, which no (start, end) of u64 can hold, so a byte at u64::MAX can never be captured"
                    );
                };
                if let Some((kept_start, kept_end)) = previous
                    && base_address < kept_end
                {
                    bail!(
                        "minidump's memory list is malformed: captured range {base_address:#x}..{end:#x} overlaps {kept_start:#x}..{kept_end:#x}; a dump that describes one byte two ways cannot be presented as one address space"
                    );
                }
                previous = Some((base_address, end));
                memory_regions.insert(base_address, (base_address, size));
            }
        }

        Ok(MinidumpLoader {
            dump: handle,
            modules,
            memory_regions,
            architecture,
            wow64_view,
            disk_images: DiskImageOptions::new(),
        })
    }

    /// The module `name` refers to, by the rule Windows' own loader uses.
    ///
    /// See `module_name_matches` for the rule and for what it replaced.
    /// The first module in the dump's order wins, which matters only when a
    /// process has two images with the same file name loaded from different
    /// directories; `GetModuleHandleW` resolves that the same way, by load
    /// order.
    pub fn get_module_by_name(&self, name: &str) -> Option<&MinidumpModule> {
        self.modules
            .iter()
            .find(|module| module_name_matches(&module.code_file(), name))
    }

    /// Where a module is loaded, matched by
    /// [`get_module_by_name`](Self::get_module_by_name)'s rules.
    pub fn get_module_base_address(&self, name: &str) -> Option<u64> {
        self.get_module_by_name(name)
            .map(|module| module.base_address())
    }

    /// The captured ranges, keyed by base address, as `(base_address, size)`.
    ///
    /// This is what the dump *has bytes for*, which is not the process's
    /// mapped address space: a minidump captures a selection, and the pages it
    /// left out are the ones
    /// [`ZeroPageFiller`](crate::ZeroPageFiller) exists to argue about. The
    /// value repeats the key as its first element, which is a quirk of the
    /// shape rather than a distinction.
    pub fn get_memory_regions(&self) -> &HashMap<u64, (u64, usize)> {
        &self.memory_regions
    }

    /// The raw `minidump` crate module records, for a caller that needs a
    /// field this loader does not re-expose. [`list_modules`](Self::list_modules)
    /// is the flattened form.
    pub fn get_modules(&self) -> &[MinidumpModule] {
        &self.modules
    }

    /// Every module as `(name, base, size)`, with `name` the **full recorded
    /// path**.
    ///
    /// Note the third element: it is a size here, and
    /// [`find_module_for_address`](Self::find_module_for_address) answers a
    /// [`ModuleHit`] whose `offset` is named as such (it used to be the same
    /// tuple shape). Note the first as well — this one keeps the directory,
    /// and that one trims it.
    pub fn list_modules(&self) -> Vec<(String, u64, u64)> {
        self.modules
            .iter()
            .map(|module| {
                let name = module.code_file().to_string();
                let base = module.base_address();
                let size = module.size();
                (name, base, size)
            })
            .collect()
    }

    /// The module containing `address`, as a [`ModuleHit`] — the inherent
    /// form of [`ProcessTrait::find_module_for_address`], which is where the
    /// answer's shape is documented.
    pub fn find_module_for_address(&self, address: u64) -> Option<ModuleHit> {
        self.modules.iter().find_map(|module| {
            let base = module.base_address();
            let size = module.size();
            if address >= base && address < base + size {
                let name = module.code_file();
                // Just the file name: the dump records a full path, and a caller
                // labelling a trace wants the image, not the directory.
                Some(ModuleHit {
                    name: file_name_of(&name).to_string(),
                    base,
                    offset: address - base,
                })
            } else {
                None
            }
        })
    }

    /// Modules the process had unloaded before the dump was written, as
    /// `(name, base, size)` in the order the stream stored them — the
    /// `UnloadedModuleListStream` that `MiniDumpWithUnloadedModules` brings,
    /// filled from the loader's unload event trace (`RtlGetUnloadEventTraceEx`,
    /// a ring of the last few dozen unloads, dependencies included — freeing
    /// `winhttp.dll` records `sechost.dll` beside it). `name` is whatever the
    /// trace recorded, which is the file name without its directory on the
    /// one host this has been measured on (Windows 11, 2026-09-18); nothing
    /// here normalises it.
    ///
    /// Empty means absent *or unreadable*: a dump written without the flag,
    /// a process that unloaded nothing, or a stream that failed to parse
    /// (the `minidump` crate refuses the whole list over one entry whose
    /// `SizeOfImage` is zero). The core streams — thread list, module list,
    /// the memory lists — are the ones `from_handle`
    /// refuses at load, because an empty answer from those is the dangerous
    /// reading; this one is auxiliary and must not make an analyst's dump
    /// unusable over an unload record.
    ///
    /// An unloaded module is not a module: nothing here is consulted by
    /// [`find_module_for_address`](Self::find_module_for_address), so an
    /// address inside an image the process had already freed still resolves
    /// to `None`. A caller that wants the other answer reads this list.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs`.
    pub fn unloaded_modules(&self) -> Vec<(String, u64, u64)> {
        match self.dump.get().get_stream::<MinidumpUnloadedModuleList>() {
            Ok(list) => list
                .iter()
                .map(|module| {
                    (
                        module.name.clone(),
                        module.raw.base_of_image,
                        u64::from(module.raw.size_of_image),
                    )
                })
                .collect(),
            // Absent or unreadable both read as empty; see the doc.
            Err(_) => Vec::new(),
        }
    }

    /// The exception the dump was written for, when it was (`MiniDumpWriteDump`
    /// with an `ExceptionParam`); `None` for a dump of a running process.
    ///
    /// The faulting thread's context is
    /// [`get_thread_context`](Self::get_thread_context)`(record.thread_id)`:
    /// the stream carries its own copy, and that method returns it in
    /// preference to the thread list's when both exist.
    ///
    /// `None` means absent *or unreadable*: a dump written without an
    /// exception record, or an `ExceptionStream` that failed to parse. The
    /// core streams — thread list, module list, the memory lists — are the
    /// ones `from_handle` refuses at load, because an
    /// empty answer from those is the dangerous reading; this one is
    /// auxiliary, and a damaged exception record must not make an analyst's
    /// dump unusable — the thread list still has a context for every thread,
    /// and `get_thread_context` falls back to it.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_exception_host_oracle.rs`.
    pub fn exception(&self) -> Option<ExceptionRecord> {
        // Absent or unreadable both read as `None`; see the doc.
        let stream = self.dump.get().get_stream::<MinidumpException>().ok()?;
        let raw = &stream.raw.exception_record;
        // `NumberParameters` is the writer's count, and a damaged record can
        // claim more than the fifteen slots the array has.
        let count = (raw.number_parameters as usize).min(raw.exception_information.len());
        Some(ExceptionRecord {
            thread_id: stream.thread_id,
            code: raw.exception_code,
            flags: raw.exception_flags,
            address: raw.exception_address,
            parameters: raw.exception_information[..count].to_vec(),
        })
    }

    /// The function tables the process registered at run time
    /// (`RtlAddFunctionTable`, `RtlAddGrowableFunctionTable`,
    /// `RtlInstallFunctionTableCallback`) — the `FunctionTableStream` (13),
    /// which every dump a modern `dbghelp` writes carries, `MiniDumpNormal`
    /// included (measured 2026-09-18: 3/3 census fixtures), in the order the
    /// writer walked `ntdll`'s dynamic table list. On this host that list is
    /// not empty even for a process that registered nothing itself: sixteen
    /// or so one-page, one-entry tables (the count varies run to run) were
    /// there before the oracle added its own.
    ///
    /// Read by [`parse_function_table_stream`] — the strides come from the
    /// stream's own header, and an entry stride that is not x64's twelve is
    /// refused there by number. Consulted by the `RtlLookupFunctionEntry`
    /// shim (`winapi::unwind`) for a `ControlPc` in no module, through
    /// [`ProcessTrait::dynamic_function_tables`].
    ///
    /// Empty means absent *or unreadable*: no stream, a process with no
    /// dynamic tables, or a stream this crate refused (the reason is what
    /// `parse_function_table_stream` returns, for a caller that wants it).
    /// The core streams — thread list, module list, the memory lists — are
    /// the ones `from_handle` refuses at load; this one
    /// is auxiliary, and a JIT's unwind data must not make an analyst's dump
    /// unusable.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs`.
    pub fn dynamic_function_tables(&self) -> Vec<DynamicFunctionTable> {
        // Absent or unreadable both read as empty; see the doc.
        self.dump
            .get()
            .get_raw_stream(MINIDUMP_STREAM_TYPE::FunctionTable as u32)
            .ok()
            .and_then(|bytes| parse_function_table_stream(bytes).ok())
            .unwrap_or_default()
    }

    /// Per-thread facts the writer read with `MiniDumpWithThreadInfo` —
    /// `ThreadInfoListStream` (17), one `MINIDUMP_THREAD_INFO` per thread,
    /// in the thread list's order: the Win32 start address
    /// (`NtQueryInformationThread(ThreadQuerySetWin32StartAddress)`), the
    /// affinity mask, the `GetThreadTimes` quartet and the writer's own flags
    /// for the thread. Parsed by the `minidump` crate
    /// (`MinidumpThreadInfoList`), which also refuses an entry stride other
    /// than 64.
    ///
    /// Empty means absent *or unreadable*: a dump written without the flag
    /// (measured 2026-09-18: the stream appears with `MiniDumpWithThreadInfo`
    /// and with no other flag the census fixtures use), or a stream that
    /// failed to parse. Auxiliary, like the rest of this group — a trace that
    /// cannot say where a thread started costs a label, not the dump.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs`.
    pub fn thread_info(&self) -> Vec<ThreadInfo> {
        match self.dump.get().get_stream::<MinidumpThreadInfoList>() {
            Ok(list) => list
                .thread_infos
                .iter()
                .map(|info| ThreadInfo {
                    thread_id: info.raw.thread_id,
                    start_address: info.raw.start_address,
                    affinity: info.raw.affinity,
                    create_time: info.raw.create_time,
                    exit_time: info.raw.exit_time,
                    kernel_time: info.raw.kernel_time,
                    user_time: info.raw.user_time,
                    dump_flags: info.raw.dump_flags,
                })
                .collect(),
            // Absent or unreadable both read as empty; see the doc.
            Err(_) => Vec::new(),
        }
    }

    /// What the writer recorded about the *machine* — `SystemMemoryInfoStream`
    /// (21), `MINIDUMP_SYSTEM_MEMORY_INFO_1`: page size, physical pages,
    /// user-mode address range, processor count and mask, the system cache
    /// and commit figures, the performance counters. Written by every modern
    /// `dbghelp` (measured 2026-09-18: 3/3 census fixtures, `MiniDumpNormal`
    /// included). Read by [`parse_system_memory_info`], which is where the
    /// offsets are.
    ///
    /// `None` means absent *or unreadable*; auxiliary, as above.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs` — the basic block against
    /// `GetSystemInfo` and `GlobalMemoryStatusEx`.
    pub fn system_memory_info(&self) -> Option<SystemMemoryInfo> {
        // Absent or unreadable both read as `None`; see the doc.
        let bytes = self
            .dump
            .get()
            .get_raw_stream(MINIDUMP_STREAM_TYPE::SystemMemoryInfoStream as u32)
            .ok()?;
        parse_system_memory_info(bytes).ok()
    }

    /// The process's `VM_COUNTERS` as the writer read them —
    /// `ProcessVmCountersStream` (22), `MINIDUMP_PROCESS_VM_COUNTERS_1`/`_2`
    /// by its revision: page faults, working set and its peak, pool quotas,
    /// commit charge and its peak, and (revision 2, by its flags) virtual
    /// size, private working set, shared commit and the job's commit. Written
    /// by every modern `dbghelp` (measured 2026-09-18: 3/3 census fixtures).
    /// Read by [`parse_process_vm_counters`], which is where the offsets and
    /// the revision rule are.
    ///
    /// `None` means absent *or unreadable*; auxiliary, as above.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs`: the monotone counters sit
    /// between `GetProcessMemoryInfo`'s reads before and after the dump.
    pub fn process_vm_counters(&self) -> Option<ProcessVmCounters> {
        // Absent or unreadable both read as `None`; see the doc.
        let bytes = self
            .dump
            .get()
            .get_raw_stream(MINIDUMP_STREAM_TYPE::ProcessVmCountersStream as u32)
            .ok()?;
        parse_process_vm_counters(bytes).ok()
    }

    /// The process facts the writer put in the header — `MiscInfoStream`
    /// (15): the process id, its creation time and CPU times (in seconds,
    /// not `FILETIME`s — see [`MiscInfo`]), the processor's clock, and
    /// from `MINIDUMP_MISC_INFO_3` on the integrity level, the DEP flags and
    /// whether the process was protected. Read by [`parse_misc_info`],
    /// which honours `Flags1` field by field: a value whose bit the writer
    /// cleared is `None`, not the zero that sits in its slot. Written by
    /// every `dbghelp` this project has measured (3/3 census fixtures,
    /// `MiniDumpNormal` included).
    ///
    /// `None` means absent *or unreadable*; auxiliary, as the rest of this
    /// group. [`parse_misc_info`] says why, for a caller that wants it.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs`: the process id against
    /// `GetCurrentProcessId`, the times bracketed by two `GetProcessTimes`
    /// reads (wave 6 task 8, VectRE item 23).
    pub fn misc_info(&self) -> Option<MiscInfo> {
        // Absent or unreadable both read as `None`; see the doc.
        let bytes = self
            .dump
            .get()
            .get_raw_stream(MINIDUMP_STREAM_TYPE::MiscInfoStream as u32)
            .ok()?;
        parse_misc_info(bytes).ok()
    }

    /// The two comment streams a writer's caller may attach —
    /// `(CommentStreamA (10), CommentStreamW (11))`. For each: `None` when
    /// the stream is absent, `Some(Ok(text))` when it reads, and
    /// **`Some(Err(why))` when it is present and not text this crate can
    /// name** (review M8: a CP1252 comment with one non-ASCII byte used to
    /// vanish as `None`, the same answer as no comment at all). The rest of
    /// the dump never depends on either. `MiniDumpWriteDump` never writes either on its
    /// own; they arrive as `MINIDUMP_USER_STREAM`s through `UserStreamParam`
    /// (a crash reporter's "what the user was doing"). The ANSI one must be
    /// UTF-8 — the code page it was written in is not recorded, and a guess
    /// is not a reading — and both are cut at their first NUL. Read by
    /// [`parse_comment_stream_a`] / [`parse_comment_stream_w`], which say
    /// why they refused (wave 6 task 8, VectRE item 23).
    pub fn comments(&self) -> (Option<Result<String>>, Option<Result<String>>) {
        let dump = self.dump.get();
        let read = |kind: MINIDUMP_STREAM_TYPE, parse: fn(&[u8]) -> Result<String>| match dump
            .get_raw_stream(kind as u32)
        {
            Ok(bytes) => Some(parse(bytes)),
            Err(minidump::Error::StreamNotFound) => None,
            Err(error) => Some(Err(anyhow!(
                "the {kind:?} stream is in the directory but cannot be read: {error}"
            ))),
        };
        (
            read(MINIDUMP_STREAM_TYPE::CommentStreamA, parse_comment_stream_a),
            read(MINIDUMP_STREAM_TYPE::CommentStreamW, parse_comment_stream_w),
        )
    }

    /// The mapping this loader reads from, borrowed for as long as the loader
    /// is borrowed.
    ///
    /// **The elision here is load-bearing.** `&MmapMinidump` means
    /// `&'_ MmapMinidump` tied to `&self`, *not* `&'a MmapMinidump`: `'a` is
    /// the caller's mapping in the `Borrowed` case and
    /// unconstrained in the `Owned` one, where the mapping
    /// dies with the loader. Widening the return to the struct's `'a` would
    /// hand out a borrow that outlives what backs it whenever the loader owns
    /// its `Arc`.
    ///
    /// Rust catches the naive widening: write `-> &'a MmapMinidump` and the
    /// owned arm stops compiling, because a `&MmapMinidump` derived from an
    /// `Arc` this struct owns cannot satisfy an arbitrary `'a`. So this is not
    /// a latent bug — it is a trap for whoever tries to *fix* that compile
    /// error. The tempting fix is the `Arc::as_ptr` lifetime extension
    /// `MinidumpMemory::from_arc` uses,
    /// which would silence the borrow checker and produce exactly the
    /// use-after-unmap the checker was refusing. Do not reach for it. That
    /// extension is sound only inside `from_arc`, where the value it is handed
    /// to owns a clone of the same `Arc`; nothing keeps a bare
    /// `&'a MmapMinidump` returned from here alive that way.
    ///
    /// A caller that needs the mapping to outlive the loader should own it —
    /// keep an `Arc`/`MmapMinidump` of its own and build the loader with
    /// [`from_minidump`](Self::from_minidump) — rather than widening this.
    pub fn get_dump(&self) -> &MmapMinidump {
        self.dump.get()
    }

    /// A fresh memory view of this dump, borrowed from the loader.
    ///
    /// Cheap enough for the occasional metadata question — it walks the memory
    /// and memory-info streams once and builds a sorted `Vec` of slice
    /// references, copying no dump bytes. The `ProcessTrait` queries below
    /// go through it (or, for `captured_regions` and `captured_ranges`,
    /// through [`MinidumpMemory::new`] directly) rather than caching one,
    /// because caching would mean storing a view that borrows `self` inside
    /// `self`.
    ///
    /// [`MinidumpMemory::new`] is infallible, which matters here: these
    /// answer through `ProcessTrait` signatures that have no error channel, so
    /// an error would have had to become an empty/`false` answer — and for
    /// `captured_ranges` empty is the reading that tells the zero-page filler
    /// nothing is protected. There is no such degradation to make.
    pub(crate) fn memory_view(&self) -> MinidumpMemory<'_> {
        #[cfg(test)]
        VIEWS_BUILT.with(|built| built.set(built.get() + 1));
        MinidumpMemory::new(self.dump.get())
    }

    /// Every captured range of this dump as the region of guest memory rdex
    /// builds for it, ascending by address — task R4, VectRE's request R4.
    ///
    /// # The contract
    ///
    /// - **One region per non-empty descriptor** of the memory list the dump
    ///   serves (`Memory64ListStream` when it has one, else
    ///   `MemoryListStream`). A descriptor holding no bytes is no region. A
    ///   dump carrying both lists with a non-empty `MemoryListStream` is
    ///   refused at load: the `minidump` crate reads only the 64-bit one, and
    ///   the other's ranges would be in no region.
    /// - **Never merged, never split.** Two descriptors that touch are two
    ///   regions, not one: a read across the seam crosses two regions, and a
    ///   caller wanting bytes for `[a, b)` gets them from one region only when
    ///   one captured range holds all of it. Not merging is deliberate: the
    ///   writer cuts its descriptors where the protection or the allocation
    ///   changes, so no two adjacent descriptors share both
    ///   (`minidump_host_oracle.rs` asserts it on every run), and a merge
    ///   would give one region two permissions or join two allocations.
    /// - **Ascending and disjoint.** A dump whose descriptors overlap is
    ///   refused at load, so no captured range is partly or wholly missing
    ///   from the regions of a loaded dump.
    /// - [`captured_ranges`](Self::captured_ranges) **is** these regions'
    ///   `(start, end)`, in this order — defined from this iterator, so the
    ///   two cannot drift.
    /// - **They are the regions of [`create_memory`](ProcessTrait::create_memory).**
    ///   The `VmMemory` it returns is built by the same
    ///   [`MinidumpMemory::new`] that builds these, so each captured range
    ///   lies in exactly one region of it — the region with the same start,
    ///   end, bytes and (until a caller re-protects it) permission.
    ///   `find_region` on that memory at any address of a captured range
    ///   answers that range's region.
    /// - **Each region says where its permission came from**
    ///   ([`ProtectionSource`](crate::minidump_memory::ProtectionSource)):
    ///   recorded by the dump, or which of four guesses. A region's one
    ///   permission is the memory-info entry at its base's; when the info
    ///   list describes the rest of the region another way (a different
    ///   protection, or no entry) the source is `Mixed`.
    ///   [`guessed_protection_regions`](Self::guessed_protection_regions) is
    ///   exactly the regions whose source is `Unrecognised`, `Undescribed`
    ///   or `Mixed`.
    ///
    /// The bytes are the dump's, borrowed for as long as the loader: this
    /// belongs to the loader and its base view, not to a
    /// [`CowMemory`](remu64::CowMemory) over the `VmMemory`, whose overlay
    /// may hold writes these do not show.
    ///
    /// **Each call rebuilds the view** — it walks the memory and memory-info
    /// streams and sorts every descriptor, O(n log n) in the number of
    /// ranges, copying no bytes. Call it once and keep the result (or the
    /// ranges); do not call it per lookup.
    ///
    /// Held by `tests/captured_regions_test.rs` (a property over synthetic
    /// memory lists: unsorted, adjacent, empty, overlapping, unaligned) and
    /// by `minidump_host_oracle.rs` on real `MiniDumpWriteDump` output.
    pub fn captured_regions(
        &self,
    ) -> impl ExactSizeIterator<Item = crate::minidump_memory::CapturedRegion<'_>> {
        MinidumpMemory::captured_regions_of(self.dump.get()).into_iter()
    }

    /// The `(start, end)` ranges this dump actually captured, exclusive at the
    /// end — the ranges of [`captured_regions`](Self::captured_regions), in
    /// its order, and under its contract. This is what
    /// [`FunctionExecutor::enable_zero_fill`](crate::FunctionExecutor::enable_zero_fill)
    /// wants.
    ///
    /// Like [`captured_regions`](Self::captured_regions), each call rebuilds
    /// the view and allocates the list: keep the result rather than calling
    /// this per lookup.
    pub fn captured_ranges(&self) -> Vec<(u64, u64)> {
        self.captured_regions()
            .map(|region| (region.start(), region.end()))
            .collect()
    }

    /// Whether this dump's region protections are guessed rather than
    /// recorded — see [`MinidumpMemory::protections_are_synthetic`].
    pub fn protections_are_synthetic(&self) -> bool {
        self.memory_view().protections_are_synthetic()
    }

    /// The individual ranges whose protection was guessed — see
    /// [`MinidumpMemory::guessed_protection_regions`].
    pub fn guessed_protection_regions(&self) -> Vec<(u64, usize)> {
        self.memory_view().guessed_protection_regions().to_vec()
    }

    /// The TEB of the dump's **first** thread, in the world this loader
    /// presents — [`main_thread_teb`](Self::main_thread_teb)'s address.
    ///
    /// A dump records every thread that was running; this takes thread zero,
    /// which is the process's main thread in practice but is not guaranteed to
    /// be by the format. It is what
    /// [`VMContext`](crate::VMContext) hangs off `GS` (or `FS` at 32 bits), so
    /// a guest that reads thread-local state through the TEB reads that
    /// thread's.
    ///
    /// Every error downcasts to a [`TebRefusal`]: `NoThreads` for a dump with
    /// no thread list or no threads (a null TEB is a value a guest will
    /// happily dereference), and the refusal of a TEB that does not prove.
    /// An ARM64 dump's TEB is answered as recorded: there is no x86 TEB to
    /// check it against, and nothing executes it.
    ///
    /// **This door has no diagnostics sink**, and it can hand out a TEB of
    /// the [`Unverified`](crate::teb_worlds::TebProof::Unverified) tier (a
    /// dump that carries no TEB page, `MiniDumpNormal`: the thread list's
    /// address by the standard writers' convention). A caller that uses the
    /// address must check [`main_thread_teb`](Self::main_thread_teb) (or
    /// `ProcessTrait::teb_proof`) and record its
    /// `ProvenTeb::unverified_note` (`PE0180`); `FunctionExecutor::teb_notes`
    /// and `WindowsEnvironment::teb_notes` do so for the executor.
    ///
    /// [`TebRefusal`]: crate::teb_worlds::TebRefusal
    pub fn get_teb_address(&self) -> Result<u64> {
        if TebWidth::of(self.architecture).is_none() {
            let threads = self.listed_tebs();
            let &(_, listed) = threads
                .first()
                .ok_or_else(|| anyhow::Error::new(TebRefusal::NoThreads))?;
            return Ok(listed);
        }
        Ok(self.main_thread_teb()?.address)
    }

    /// The TEB of the dump's first thread in the world this loader presents
    /// (the 32-bit world of an x86 dump, the 64-bit one of an x86-64 dump),
    /// **with how it was proven** — the door behind
    /// [`get_teb_address`](Self::get_teb_address), for a caller that must
    /// see the tier. See [`thread_teb`](Self::thread_teb) for the rule.
    pub fn main_thread_teb(&self) -> std::result::Result<ProvenTeb, TebRefusal> {
        let threads = self.listed_tebs();
        let &(thread_id, _) = threads.first().ok_or(TebRefusal::NoThreads)?;
        self.thread_teb_among(&threads, thread_id)
    }

    /// Thread `thread_id`'s TEB in the world this loader presents, with how
    /// it was proven (task PEB-TEB64). A writer lists the TEB of its own
    /// world, which is not always the presented one — an owner's dump of a
    /// WOW64 process reports x86 and lists TEB64s — so:
    ///
    /// - a listed TEB the dump carries proves its width by its own
    ///   `NtTib.Self` ([`TebProof::Listed`]), and the other world's TEB of the
    ///   same thread, [`WOW64_TEB_DISTANCE`] away, is taken when that one
    ///   proves ([`TebProof::Wow64Sibling`]);
    /// - a listed TEB the dump does **not** carry takes the list's width from
    ///   the other threads, decided once for the dump: the listed address
    ///   when every listed TEB that proves is of the presented width
    ///   ([`TebProof::ListedWidthProvenByOtherThreads`], the weakest tier),
    ///   its sibling when they are all of the other width and the sibling
    ///   proves;
    /// - a listed TEB the dump does not carry, in a dump where **no** thread's
    ///   listed TEB proves anything either way (a `MiniDumpNormal` dump), is
    ///   the listed address by convention — a standard writer lists the TEBs
    ///   of the world its system-info stream names, and the presented world
    ///   is that one — at the lowest tier,
    ///   [`TebProof::Unverified`](crate::teb_worlds::TebProof::Unverified),
    ///   whose every use records `PE0180` (`ProvenTeb::unverified_note`). A
    ///   non-standard writer with no TEB page captured is the residual risk
    ///   that tier names;
    /// - everything else is the [`TebRefusal`] — never a TEB the dump proves
    ///   is of the other world.
    ///
    /// [`WOW64_TEB_DISTANCE`]: crate::teb_worlds::WOW64_TEB_DISTANCE
    /// [`TebProof::Listed`]: crate::teb_worlds::TebProof::Listed
    /// [`TebProof::Wow64Sibling`]: crate::teb_worlds::TebProof::Wow64Sibling
    /// [`TebProof::ListedWidthProvenByOtherThreads`]: crate::teb_worlds::TebProof::ListedWidthProvenByOtherThreads
    pub fn thread_teb(&self, thread_id: u32) -> std::result::Result<ProvenTeb, TebRefusal> {
        self.thread_teb_among(&self.listed_tebs(), thread_id)
    }

    fn thread_teb_among(
        &self,
        threads: &[(u32, u64)],
        thread_id: u32,
    ) -> std::result::Result<ProvenTeb, TebRefusal> {
        let width = TebWidth::of(self.architecture).ok_or(TebRefusal::UnsupportedArchitecture)?;
        let &(_, listed) = threads
            .iter()
            .find(|&&(id, _)| id == thread_id)
            .ok_or(TebRefusal::NoThreads)?;
        let memory = self.memory_view();
        teb_worlds::thread_teb(&MemoryWords(&memory), threads, thread_id, listed, width)
    }

    /// `(thread id, listed TEB)` of every thread, in the thread list's order;
    /// empty for a dump with no thread list.
    pub(crate) fn listed_tebs(&self) -> Vec<(u32, u64)> {
        match self.dump.get().get_stream::<MinidumpThreadList>() {
            Ok(list) => list
                .threads
                .iter()
                .map(|thread| (thread.raw.thread_id, thread.raw.teb))
                .collect(),
            // Absent; a corrupt stream was refused at load.
            Err(_) => Vec::new(),
        }
    }

    /// [`thread_teb`](Self::thread_teb) as an `anyhow` error naming the
    /// thread and the presented world, downcastable to the [`TebRefusal`].
    fn presented_teb(&self, thread_id: u32) -> Result<u64> {
        // Only `get_thread_context` calls this, after `thread_registers` has
        // refused an ARM64 dump, so `thread_teb`'s `UnsupportedArchitecture`
        // is never reached through it.
        self.thread_teb(thread_id)
            .map(|teb| teb.address)
            .map_err(|refusal| {
                anyhow::Error::new(refusal).context(format!(
                    "the TEB of thread {thread_id} in the world this {:?} dump presents",
                    self.architecture
                ))
            })
    }

    /// The PEB of each world of the process — the 32-bit and the 64-bit one,
    /// each proven by a TEB's self-pointer or refused by name (task
    /// PEB-TEB64; see [`crate::teb_worlds`] for the rule). A native process
    /// has one world, and the other is
    /// [`NoSuchWorld`](crate::teb_worlds::TebRefusal::NoSuchWorld) when the
    /// dump's TEBs show it; a WOW64 process has both, whichever world's TEB
    /// its writer listed. Each answer is the first thread's, in the thread
    /// list's order, whose TEB proves it.
    ///
    /// [`peb_address`](Self::peb_address) is the presented world's answer of
    /// this.
    pub fn process_environment_blocks(&self) -> ProcessEnvironmentBlocks {
        if TebWidth::of(self.architecture).is_none() {
            return ProcessEnvironmentBlocks {
                bits32: Err(TebRefusal::UnsupportedArchitecture),
                bits64: Err(TebRefusal::UnsupportedArchitecture),
            };
        }
        let memory = self.memory_view();
        teb_worlds::environment_blocks(&MemoryWords(&memory), &self.listed_tebs())
    }

    /// The identifiers of every thread in the dump, in the order the dump
    /// stored them. The first is the one
    /// [`main_thread_context`](Self::main_thread_context) uses.
    ///
    /// Empty means the dump carries no `ThreadListStream` — not that the stream
    /// could not be read. That distinction is only true because
    /// `from_handle` already refused a dump whose thread
    /// list fails to parse; this signature has no error channel and could not
    /// have told the caller either way.
    pub fn thread_ids(&self) -> Vec<u32> {
        match self.dump.get().get_stream::<MinidumpThreadList>() {
            Ok(thread_list) => thread_list
                .threads
                .iter()
                .map(|thread| thread.raw.thread_id)
                .collect(),
            // Unreachable for a corrupt stream: the constructor rejected that.
            Err(_) => Vec::new(),
        }
    }

    /// The thread descriptions (`SetThreadDescription`) the writer captured,
    /// as `(thread id, description)` in [`thread_ids`](Self::thread_ids)'s
    /// order, for the threads that have one — the `ThreadNamesStream`, which
    /// every dump a modern `dbghelp` writes carries, `MiniDumpNormal`
    /// included, and which is empty when no thread has a description.
    ///
    /// Only threads in the dump's thread list are reported. The `minidump`
    /// crate exposes the names stream as a lookup by id rather than as a
    /// list, so this walks the thread list and asks for each; a name the
    /// stream carries for a thread id the thread list does not is dropped,
    /// which is a shape no writer has been seen to produce (both streams come
    /// from the same enumeration).
    ///
    /// Empty means absent *or unreadable*: no names stream, no named thread,
    /// or a stream that failed to parse. The core streams (thread list,
    /// module list, the memory lists) are the ones
    /// `from_handle` refuses at load; this one is
    /// auxiliary — a trace that cannot name its threads costs a label, not
    /// the dump — and must not make a dump unusable.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs`.
    pub fn thread_names(&self) -> Vec<(u32, String)> {
        let dump = self.dump.get();
        let Ok(names) = dump.get_stream::<MinidumpThreadNames>() else {
            // Absent or unreadable both read as empty; see the doc.
            return Vec::new();
        };
        self.thread_ids()
            .into_iter()
            .filter_map(|thread_id| {
                names
                    .get_name(thread_id)
                    .map(|name| (thread_id, name.into_owned()))
            })
            .collect()
    }

    /// Recover the CPU state of thread `thread_id`.
    ///
    /// **For the faulting thread of a crash dump, this is the state at the
    /// fault.** When [`exception`](Self::exception) names `thread_id` and the
    /// `ExceptionStream` carries a readable context, that context is the one
    /// returned; the thread list's copy of the same thread is the state inside
    /// `MiniDumpWriteDump`'s own frames — the handler, the writer, whatever
    /// called it — which is not what an analyst means by "the crashing
    /// thread". `RIP` in the exception-stream copy is the exception's address
    /// (the faulting instruction, or the `RaiseException` site); `RIP` in the
    /// thread-list copy is somewhere in `dbghelp` (or in `ntdll` beneath it).
    /// For every other thread, and
    /// for a dump with no exception stream or one that cannot be read, the
    /// thread list is the source, as before. The thread must be in the thread
    /// list either way: the TEB comes from there.
    ///
    /// Parsing a CPU context needs the dump's `SystemInfoStream`: the flavour
    /// of the `CONTEXT_` struct is not self-describing, so the `minidump` crate
    /// requires the processor architecture to decide how to read it. A dump
    /// without that stream, or one describing a non-x86-64 process, is an error
    /// here — better a clear refusal than a plausible-looking register file
    /// read at the wrong offsets.
    ///
    /// The `teb` is [`thread_teb`](Self::thread_teb)'s address, which can be
    /// the [`Unverified`](crate::teb_worlds::TebProof::Unverified) tier; this
    /// door has no diagnostics sink, so a caller that applies the context
    /// (FS/GS) must check `thread_teb(thread_id)` and record its `PE0180`.
    pub fn get_thread_context(&self, thread_id: u32) -> Result<ThreadContext> {
        let mut context = self.thread_registers(thread_id)?;
        // The presented world's TEB, as `thread_teb` proves it: the context is
        // applied to a guest of this dump's architecture, which reaches its
        // TEB through FS (x86) or GS (x86-64).
        context.teb = self.presented_teb(thread_id)?;
        Ok(context)
    }

    /// [`get_thread_context`](Self::get_thread_context)'s registers without
    /// a TEB: `teb` is left `0` (unset). For the call-stack walk, which never
    /// reads the TEB, so a thread whose TEB is refused keeps its registers
    /// and its stack (task PEB-TEB64 fix round 1, I2). Never applied to an
    /// engine: the door that feeds FS/GS is `get_thread_context`.
    pub(crate) fn thread_registers(&self, thread_id: u32) -> Result<ThreadContext> {
        let context = self.recorded_context(thread_id, true)?;
        // No TEB here: `get_thread_context` adds the proven one.
        ThreadContext::from_minidump_context(thread_id, 0, &context)
    }

    /// The thread's `CONTEXT` as the dump records it, parsed: the exception
    /// stream's copy for the thread it names when `at_fault`, else (and when
    /// that copy cannot be read) the thread list's.
    fn recorded_context(&self, thread_id: u32, at_fault: bool) -> Result<MinidumpContext> {
        let thread_list = self.thread_list_stream()?;
        let system_info = self.system_info_stream()?;
        self.recorded_context_in(&thread_list, &system_info, thread_id, at_fault)
    }

    /// The thread list, parsed.
    fn thread_list_stream(&self) -> Result<MinidumpThreadList<'_>> {
        self.dump
            .get()
            .get_stream::<MinidumpThreadList>()
            .map_err(|e| anyhow!("failed to get thread list from minidump: {e}"))
    }

    /// The system-info stream, parsed.
    fn system_info_stream(&self) -> Result<MinidumpSystemInfo> {
        self.dump
            .get()
            .get_stream::<MinidumpSystemInfo>()
            .map_err(|e| {
                anyhow!(
                    "minidump has no system-info stream, so its thread contexts cannot be parsed (the CONTEXT flavour is not self-describing): {e}"
                )
            })
    }

    /// [`recorded_context`](Self::recorded_context) over streams the caller
    /// already parsed: one pass over every thread parses the thread list and
    /// the system info once rather than once per thread (task K2 stage GREEN
    /// part 2, the review's quadratic finding).
    fn recorded_context_in(
        &self,
        thread_list: &MinidumpThreadList<'_>,
        system_info: &MinidumpSystemInfo,
        thread_id: u32,
        at_fault: bool,
    ) -> Result<MinidumpContext> {
        let thread = thread_list
            .get_thread(thread_id)
            .ok_or_else(|| anyhow!("minidump has no thread with id {thread_id}"))?;

        // Asked of the value read at load rather than re-derived from the raw
        // field, so there is one statement of "what machine is this dump from"
        // in this file.
        //
        // Stage 6.4 gave `ThreadContext::from_minidump_context` the 32-bit
        // `CONTEXT`, so `X86` is no longer refused here. What remains refused is
        // an architecture remu64 cannot execute: the `minidump` crate would hand
        // back an ARM64 context, and there is nothing honest to do with one.
        if !matches!(
            self.architecture,
            ProcessArchitecture::X64 | ProcessArchitecture::X86
        ) {
            bail!(
                "minidump is of a {:?} process (processor_architecture = {}), and rdex executes x86 and x86-64 only; recovering its register file would produce a thread this emulator cannot step",
                self.architecture,
                system_info.raw.processor_architecture
            );
        }

        let misc = self.dump.get().get_stream::<MinidumpMiscInfo>().ok();

        // The exception stream's copy first, for the thread it names: that is
        // the context at the fault. An exception stream that is absent, that
        // names another thread, or whose context cannot be read (the location
        // descriptor points nowhere, say) leaves the thread list as the source.
        let fault_copy = if at_fault {
            self.dump
                .get()
                .get_stream::<MinidumpException>()
                .ok()
                .filter(|exception| exception.thread_id == thread_id)
                .and_then(|exception| exception.context(system_info, misc.as_ref()))
        } else {
            None
        };

        match fault_copy {
            Some(context) => Ok(context.into_owned()),
            None => thread
                .context(system_info, misc.as_ref())
                .map(|context| context.into_owned())
                .ok_or_else(|| anyhow!("minidump thread {thread_id} has no usable CPU context")),
        }
    }

    /// Thread `thread_id`'s register file **at `width`**, with where it came
    /// from, or the [`Wow64ContextRefusal`] naming why not (task WOW64-CTX).
    ///
    /// - At the presented world's width (x86 for an x86 dump, x86-64 for an
    ///   x86-64 one, including
    ///   [`load_native_view_of_wow64`](Self::load_native_view_of_wow64)): the
    ///   dump's own record, exactly the registers
    ///   [`get_thread_context`](Self::get_thread_context) reads
    ///   ([`ContextSource::Recorded`]; the exception stream's copy for the
    ///   thread it names).
    /// - The **32-bit** context of a thread of a 64-bit writer's dump of a
    ///   WOW64 process: out of the thread's WOW64 CPU area, named by its
    ///   TEB64's `TlsSlots[1]` ([`ContextSource::CpuArea`]), or, when the
    ///   recorded 64-bit context's code segment says the thread was
    ///   executing 32-bit code, the low halves of that recorded frame
    ///   ([`ContextSource::CompatibilityModeFrame`]). The thread's TEB64 and
    ///   its TEB32 sibling must both prove by their own self-pointers (a TEB
    ///   at the [`Unverified`](crate::teb_worlds::TebProof::Unverified) tier
    ///   is not enough: its bytes are what is read), and every byte read must
    ///   be captured. This is the thread's state **when the dump was
    ///   written**: the thread list's copy decides, not the exception
    ///   stream's. See [`crate::wow64_context`] for the layout and the
    ///   measurements.
    /// - The 64-bit context asked of an x86 dump:
    ///   [`Wow64ContextRefusal::NotRecorded`].
    ///
    /// The returned context's `teb` is `0` (unset), as in the call-stack
    /// door: a width's TEB is [`thread_teb`](Self::thread_teb) /
    /// [`process_environment_blocks`](Self::process_environment_blocks)'s
    /// answer, with its own proof.
    ///
    /// [`ContextSource::Recorded`]: crate::wow64_context::ContextSource::Recorded
    /// [`ContextSource::CpuArea`]: crate::wow64_context::ContextSource::CpuArea
    /// [`ContextSource::CompatibilityModeFrame`]: crate::wow64_context::ContextSource::CompatibilityModeFrame
    /// [`Wow64ContextRefusal::NotRecorded`]: crate::wow64_context::Wow64ContextRefusal::NotRecorded
    pub fn thread_context_of_width(
        &self,
        thread_id: u32,
        width: TebWidth,
    ) -> std::result::Result<ContextOfWidth, Wow64ContextRefusal> {
        let presented =
            TebWidth::of(self.architecture).ok_or(Wow64ContextRefusal::UnsupportedArchitecture)?;
        let threads = self.listed_tebs();
        let &(_, listed) = threads
            .iter()
            .find(|&&(id, _)| id == thread_id)
            .ok_or(Wow64ContextRefusal::NoSuchThread { thread_id })?;
        self.context_of_width(thread_id, listed, width, presented, None, None)
    }

    /// Every listed thread's context at `width`, as
    /// [`thread_context_of_width`](Self::thread_context_of_width) answers it,
    /// with the thread list and the system-info stream parsed **once** for
    /// the whole pass rather than once per thread (task K2 stage GREEN part 2:
    /// the object census asks for every thread of every world, and the
    /// per-call parse made that quadratic in the thread count).
    pub(crate) fn contexts_of_width(
        &self,
        width: TebWidth,
    ) -> Vec<(
        u32,
        std::result::Result<ContextOfWidth, Wow64ContextRefusal>,
    )> {
        let listed = self.listed_tebs();
        let Some(presented) = TebWidth::of(self.architecture) else {
            return listed
                .iter()
                .map(|&(id, _)| (id, Err(Wow64ContextRefusal::UnsupportedArchitecture)))
                .collect();
        };
        let streams = match (self.thread_list_stream(), self.system_info_stream()) {
            (Ok(threads), Ok(system_info)) => Some((threads, system_info)),
            _ => None,
        };
        let memory = self.memory_view();
        listed
            .iter()
            .map(|&(id, teb)| {
                (
                    id,
                    self.context_of_width(
                        id,
                        teb,
                        width,
                        presented,
                        streams.as_ref().map(|(t, s)| (t, s)),
                        Some(&memory),
                    ),
                )
            })
            .collect()
    }

    /// The body of [`thread_context_of_width`](Self::thread_context_of_width),
    /// given the thread's listed TEB and the presented width. `streams` are
    /// the thread list and system info when the caller parsed them already.
    fn context_of_width(
        &self,
        thread_id: u32,
        listed: u64,
        width: TebWidth,
        presented: TebWidth,
        streams: Option<(&MinidumpThreadList<'_>, &MinidumpSystemInfo)>,
        memory: Option<&MinidumpMemory<'_>>,
    ) -> std::result::Result<ContextOfWidth, Wow64ContextRefusal> {
        let unreadable = |error: anyhow::Error| Wow64ContextRefusal::RecordedUnreadable {
            thread_id,
            reason: format!("{error:#}"),
        };
        let recorded_at = |at_fault: bool| -> Result<MinidumpContext> {
            match streams {
                Some((threads, system_info)) => {
                    self.recorded_context_in(threads, system_info, thread_id, at_fault)
                }
                None => self.recorded_context(thread_id, at_fault),
            }
        };
        if width == presented {
            // The presented world's register file is the dump's own record,
            // the exception stream's copy for the thread it names.
            let recorded = recorded_at(true).map_err(unreadable)?;
            let context = ThreadContext::from_minidump_context(thread_id, 0, &recorded)
                .map_err(unreadable)?;
            return Ok(ContextOfWidth {
                context,
                source: ContextSource::Recorded,
            });
        }
        if presented == TebWidth::Bits32 {
            return Err(Wow64ContextRefusal::NotRecorded { thread_id, width });
        }
        // The 64-bit dump of a WOW64 thread, asked for its 32-bit state.
        // The census asks once per thread; the caller that already built the
        // view (`contexts_of_width`) passes it, so this path does not build
        // another per thread.
        let built;
        let memory = match memory {
            Some(memory) => memory,
            None => {
                built = self.memory_view();
                &built
            }
        };
        let words = MemoryWords(memory);
        let teb64 = teb_worlds::teb_of_width(&words, thread_id, listed, TebWidth::Bits64)
            .map_err(|refusal| Wow64ContextRefusal::Teb64NotProven { thread_id, refusal })?;
        teb_worlds::teb_of_width(&words, thread_id, listed, TebWidth::Bits32)
            .map_err(|refusal| Wow64ContextRefusal::NotShownWow64 { thread_id, refusal })?;
        let recorded = recorded_at(false).map_err(unreadable)?;
        let MinidumpRawContext::Amd64(raw) = &recorded.raw else {
            return Err(Wow64ContextRefusal::RecordedUnreadable {
                thread_id,
                reason: "the dump presents the 64-bit world and this thread's recorded context is not a CONTEXT_AMD64".to_string(),
            });
        };
        let cs = raw.cs;
        let native =
            ThreadContext::from_minidump_context(thread_id, 0, &recorded).map_err(unreadable)?;
        wow64_context::thirty_two_bit_context(&memory, &native, cs, teb64.address)
    }

    /// Recover the CPU state of the dump's first thread — the same thread
    /// [`get_teb_address`](Self::get_teb_address) reports the TEB of.
    pub fn main_thread_context(&self) -> Result<ThreadContext> {
        let thread_list = self
            .dump
            .get()
            .get_stream::<MinidumpThreadList>()
            .map_err(|e| anyhow!("failed to get thread list from minidump: {e}"))?;

        let first = thread_list
            .threads
            .first()
            .ok_or_else(|| anyhow!("no threads found in minidump"))?;

        MinidumpLoader::get_thread_context(self, first.raw.thread_id)
    }

    /// The process's handle table as the writer captured it — the
    /// `HandleDataStream` (12) that `MiniDumpWithHandleData` brings, one
    /// [`HandleEntry`] per `MINIDUMP_HANDLE_DESCRIPTOR`, in the stream's
    /// order.
    ///
    /// **Which descriptor shape the stream holds is read, not assumed.** The
    /// stream header's `SizeOfDescriptor` says whether each entry is a
    /// 32-byte `MINIDUMP_HANDLE_DESCRIPTOR` or a 40-byte `_2` (which adds
    /// `ObjectInfoRva` and a reserved word); the `minidump` crate branches on
    /// it and both arms land here as the same five fields. This host's
    /// `dbghelp` (10.0.26100, Windows 11 25H2, measured 2026-09-18) writes
    /// the 40-byte form with `SizeOfHeader` 16; the 32-byte form is pinned
    /// by a fixture in `tests/minidump_handles_token_test.rs`, because no
    /// writer here produces it.
    ///
    /// The type and object names are `MINIDUMP_STRING`s (a `u32` byte length,
    /// then UTF-16) at RVAs the descriptor carries, and those RVAs point
    /// **outside the stream's own bytes**: on this host every one of the 109
    /// names in a dump of the test process sat before the stream, not inside
    /// it. They are resolved against the whole file by the `minidump` crate —
    /// the same `MINIDUMP_STRING` reader the module list's paths and the
    /// thread names already come through — which is why this reads the
    /// stream through the crate rather than over `get_raw_stream` the way
    /// [`token`](Self::token) must. A zero RVA is an empty string.
    ///
    /// What the descriptor does *not* deliver: a `_2` entry's
    /// `ObjectInfoRva` chains `MINIDUMP_HANDLE_OBJECT_INFORMATION` records,
    /// and this host's writer does attach a `MiniEventInformation1` to every
    /// event and a `MiniMutantInformation1` to every mutant. Their payload —
    /// which would be the event's signalled state — also lies outside the
    /// stream, and the crate exposes only the record header, so the state is
    /// not read here and the object-table seed says so where it chooses one.
    ///
    /// Empty means absent *or unreadable*: a dump written without the flag,
    /// or a stream that failed to parse. Same rule as
    /// [`thread_names`](Self::thread_names): the core streams are the ones
    /// `from_handle` refuses at load, and this one is
    /// auxiliary — an analyst's dump must not become unusable over one
    /// damaged handle record.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs`, entry by entry against
    /// `NtQueryObject` on the handles the oracle itself created.
    pub fn handles(&self) -> Vec<HandleEntry> {
        let Ok(stream) = self.dump.get().get_stream::<MinidumpHandleDataStream>() else {
            // Absent or unreadable both read as empty; see the doc.
            return Vec::new();
        };
        stream
            .iter()
            .map(|descriptor| HandleEntry {
                // Every accessor answers `Some` for both descriptor shapes;
                // `None` is unreachable for the fields present in both, and
                // is rendered as zero rather than panicking on a shape the
                // crate learns tomorrow.
                handle: descriptor.raw.handle().copied().unwrap_or(0),
                type_name: descriptor.type_name.clone().unwrap_or_default(),
                object_name: descriptor.object_name.clone().unwrap_or_default(),
                attributes: descriptor.raw.attributes().copied().unwrap_or(0),
                granted_access: descriptor.raw.granted_access().copied().unwrap_or(0),
            })
            .collect()
    }

    /// The process's primary token as the writer captured it — the
    /// `TokenStream` (19) that `MiniDumpWithTokenInformation` brings.
    ///
    /// The `minidump` crate lists this stream as unimplemented, so it is read
    /// here over the raw bytes. The documented part is small:
    /// `MINIDUMP_TOKEN_INFO_LIST { TokenListSize, TokenListEntries,
    /// ListHeaderSize, ElementHeaderSize }`, then per entry a
    /// `MINIDUMP_TOKEN_INFO_HEADER { TokenSize, TokenId, TokenHandle }` and
    /// `TokenSize - ElementHeaderSize` bytes of "token data" whose layout
    /// `minidumpapiset.h` does not give. **The rest is measured** (this
    /// host's `dbghelp` 10.0.26100, Windows 11 25H2, 2026-09-18), and every
    /// number is pinned by a fixture in `tests/minidump_handles_token_test.rs`
    /// written from these offsets rather than from this code:
    ///
    /// - `ListHeaderSize` is 16 and `ElementHeaderSize` is **72**, not the 16
    ///   the documented header occupies: the 56 bytes after it are seven
    ///   `(offset, size)` pairs of `u32`, each naming one
    ///   `GetTokenInformation` blob at `offset` bytes from the element's own
    ///   start. The table is read from `ElementHeaderSize`, so a header that
    ///   grows a pair still reads.
    /// - Pair 1 is `TokenUser` and pair 2 is `TokenGroups`, identified by
    ///   comparing each with the host's own answer to the same class; pair 0
    ///   is four bytes that equal `TokenType`, `TokenSessionId` *and*
    ///   `TokenElevationType` on this host and so cannot be named from one
    ///   measurement, and pairs 3–6 are by size and content the primary
    ///   group, the privileges, `TOKEN_STATISTICS` and eight zero bytes. Only
    ///   the two that are identified are read.
    /// - Inside a blob the writer has replaced every `PSID` with a **`u32`
    ///   offset from the blob's start**, and packed each
    ///   `SID_AND_ATTRIBUTES` to `{ u32 SidOffset, u32 Attributes }` — the
    ///   32-bit layout, not the 64-bit one `GetTokenInformation` returns in
    ///   the live process, where the same pair is a pointer and sixteen
    ///   bytes. So `TokenUser` is `{ 8, attributes, SID }`, 36 bytes for a
    ///   five-sub-authority SID, and `TokenGroups` is `{ u32 GroupCount,
    ///   (SidOffset, Attributes)[GroupCount], SIDs }`. The primary-group blob
    ///   is the reason the offsets are *honoured* rather than assumed: its
    ///   offset word says 8 while its SID sits at 4, so a reader that trusted
    ///   the word there would read four bytes into a SID; the user and group
    ///   blobs' words agree with their SIDs, and are bounds-checked before use.
    /// - `TokenId` in the element header is the **process id**, not the
    ///   token's LUID (which is inside the statistics blob).
    ///
    /// A SID is rendered the way `ConvertSidToStringSidW` renders it —
    /// `S-1-5-21-…-1001` — which is what the oracle compares it with.
    ///
    /// `None` means absent *or unreadable*: no stream, or one whose header,
    /// pair table, blob bounds or SID shape do not hold. Same rule as
    /// [`handles`](Self::handles): auxiliary, never a refusal of the dump.
    ///
    /// Compared with the process that wrote the dump by
    /// `tests/minidump_streams_host_oracle.rs`.
    pub fn token(&self) -> Option<TokenInfo> {
        // Absent or unreadable both read as `None`; see the doc.
        let bytes = self
            .dump
            .get()
            .get_raw_stream(minidump::format::MINIDUMP_STREAM_TYPE::TokenStream as u32)
            .ok()?;
        parse_token_stream(bytes)
    }
}

/// The process's primary token, out of the `TokenStream` — see
/// [`MinidumpLoader::token`] for what is documented, what is measured, and
/// how the SIDs are spelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    /// `MINIDUMP_TOKEN_INFO_HEADER::TokenId`, which is the id of the process
    /// the token belongs to (measured; see [`MinidumpLoader::token`]).
    pub token_id: u32,
    /// `MINIDUMP_TOKEN_INFO_HEADER::TokenHandle`: the handle the writer
    /// opened the token through, in the dumped process.
    pub token_handle: u64,
    /// The user SID of `TokenUser`, as `ConvertSidToStringSidW` spells it.
    pub user_sid: String,
    /// `TokenUser`'s `Attributes`, which Windows documents as reserved and
    /// writes as zero.
    pub user_attributes: u32,
    /// `TokenGroups`, in the token's order: each group's SID and its
    /// `SE_GROUP_*` attributes.
    pub groups: Vec<(String, u32)>,
}

/// `TokenInfo` out of the raw bytes of a `TokenStream`, or `None` where the
/// layout [`MinidumpLoader::token`] documents does not hold.
fn parse_token_stream(bytes: &[u8]) -> Option<TokenInfo> {
    fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
        bytes
            .get(offset..offset.checked_add(4)?)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
        let b = bytes.get(offset..offset.checked_add(8)?)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    // MINIDUMP_TOKEN_INFO_LIST.
    const LIST_HEADER: usize = 16;
    const ELEMENT_HEADER: usize = 16;
    /// `(offset, size)` of the blobs the writer identifies; measured, see
    /// the accessor's doc.
    const TOKEN_USER_PAIR: usize = 1;
    const TOKEN_GROUPS_PAIR: usize = 2;

    let list_size = u32_at(bytes, 0)? as usize;
    let entries = u32_at(bytes, 4)? as usize;
    let list_header_size = u32_at(bytes, 8)? as usize;
    let element_header_size = u32_at(bytes, 12)? as usize;
    if entries == 0 || list_header_size < LIST_HEADER || element_header_size < ELEMENT_HEADER {
        return None;
    }
    // The list describes itself: its size fits the stream, and every entry
    // it counts has at least a header's worth of bytes to be in.
    let counted = entries
        .checked_mul(element_header_size)?
        .checked_add(list_header_size)?;
    if list_size > bytes.len() || counted > list_size {
        return None;
    }

    // The first entry is the process token; a writer that lists more is
    // listing something this crate has no name for, and the first is still
    // the one the header documents.
    let element = list_header_size;
    let token_size = u32_at(bytes, element)? as usize;
    let token_id = u32_at(bytes, element + 4)?;
    let token_handle = u64_at(bytes, element + 8)?;
    let element_end = element.checked_add(token_size)?;
    if token_size < element_header_size || element_end > bytes.len() {
        return None;
    }

    // The pair table, and the two blobs it names that this reads.
    let pairs = (element_header_size - ELEMENT_HEADER) / 8;
    let blob = |index: usize| -> Option<&[u8]> {
        if index >= pairs {
            return None;
        }
        let at = element + ELEMENT_HEADER + index * 8;
        let offset = u32_at(bytes, at)? as usize;
        let size = u32_at(bytes, at + 4)? as usize;
        let start = element.checked_add(offset)?;
        let end = start.checked_add(size)?;
        if end > element_end {
            return None;
        }
        bytes.get(start..end)
    };

    // TokenUser: { u32 SidOffset, u32 Attributes, SID }.
    let user = blob(TOKEN_USER_PAIR)?;
    let user_sid = sid_string(user, u32_at(user, 0)? as usize)?;
    let user_attributes = u32_at(user, 4)?;

    // TokenGroups: { u32 GroupCount, (u32 SidOffset, u32 Attributes)[], SIDs }.
    let groups_blob = blob(TOKEN_GROUPS_PAIR)?;
    let count = u32_at(groups_blob, 0)? as usize;
    let mut groups = Vec::with_capacity(count.min(64));
    for index in 0..count {
        let at = 4 + index * 8;
        let sid = sid_string(groups_blob, u32_at(groups_blob, at)? as usize)?;
        let attributes = u32_at(groups_blob, at + 4)?;
        groups.push((sid, attributes));
    }

    Some(TokenInfo {
        token_id,
        token_handle,
        user_sid,
        user_attributes,
        groups,
    })
}

/// A `SID` at `offset` in `blob`, rendered as `ConvertSidToStringSidW`
/// renders it: `S-<revision>-<authority>-<sub-authority>…`, with the 48-bit
/// identifier authority in decimal when it fits in 32 bits and as `0x` plus
/// twelve hex digits otherwise, which is the documented rule.
///
/// `None` for a shape that is not a SID: a revision other than 1, more than
/// `SID_MAX_SUB_AUTHORITIES` (15) sub-authorities, or a body that runs past
/// the blob.
fn sid_string(blob: &[u8], offset: usize) -> Option<String> {
    const SID_REVISION: u8 = 1;
    const SID_MAX_SUB_AUTHORITIES: u8 = 15;

    let head = blob.get(offset..offset.checked_add(8)?)?;
    let revision = head[0];
    let sub_authority_count = head[1];
    if revision != SID_REVISION || sub_authority_count > SID_MAX_SUB_AUTHORITIES {
        return None;
    }
    let authority = head[2..8]
        .iter()
        .fold(0u64, |acc, &byte| (acc << 8) | u64::from(byte));
    let body_end = offset
        .checked_add(8)?
        .checked_add(usize::from(sub_authority_count) * 4)?;
    let body = blob.get(offset + 8..body_end)?;

    let mut text = if authority <= u64::from(u32::MAX) {
        format!("S-{revision}-{authority}")
    } else {
        format!("S-{revision}-0x{authority:012X}")
    };
    for sub_authority in body.as_chunks::<4>().0 {
        let value = u32::from_le_bytes(*sub_authority);
        text.push('-');
        text.push_str(&value.to_string());
    }
    Some(text)
}

impl MinidumpLoader<'static> {
    /// Build one view that can outlive this loader.
    pub(crate) fn shareable_memory(&self) -> MinidumpMemory<'static> {
        // The returned `Arc<dyn MemoryTrait + 'static>` may outlive this loader,
        // so the owning case hands the view its own share of the mapping rather
        // than a borrow. The borrowing case is already `'static` by the `'a:
        // 'static` bound on this impl — the caller is holding the mapping.
        match &self.dump {
            DumpHandle::Owned(dump) => MinidumpMemory::from_arc(Arc::clone(dump)),
            DumpHandle::Borrowed(dump) => MinidumpMemory::new(dump),
        }
    }
}

impl<'a> ProcessTrait for MinidumpLoader<'a>
where
    'a: 'static,
{
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo> {
        MinidumpLoader::get_module_by_name(self, name).map(|module| ModuleInfo {
            name: module.code_file().to_string(),
            base_address: module.base_address(),
            size: module.size(),
            path: Some(module.code_file().to_string()),
        })
    }
    fn get_module_base_address(&self, name: &str) -> Option<u64> {
        MinidumpLoader::get_module_base_address(self, name)
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        self.modules
            .iter()
            .map(|module| ModuleInfo {
                name: module.code_file().to_string(),
                base_address: module.base_address(),
                size: module.size(),
                path: Some(module.code_file().to_string()),
            })
            .collect()
    }
    fn find_module_for_address(&self, address: u64) -> Option<crate::process_trait::ModuleHit> {
        MinidumpLoader::find_module_for_address(self, address)
    }
    fn create_memory(&self) -> Result<VmMemory> {
        Ok(Arc::new(self.shareable_memory()))
    }
    fn get_teb_address(&self) -> Result<u64> {
        MinidumpLoader::get_teb_address(self)
    }
    fn teb_proof(&self) -> Result<Option<ProvenTeb>> {
        match TebWidth::of(self.architecture) {
            Some(_) => Ok(Some(self.main_thread_teb()?)),
            None => Ok(None),
        }
    }
    fn get_thread_context(&self) -> Result<Option<ThreadContext>> {
        MinidumpLoader::main_thread_context(self).map(Some)
    }
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        MinidumpLoader::captured_ranges(self)
    }
    fn protections_are_synthetic(&self) -> bool {
        MinidumpLoader::protections_are_synthetic(self)
    }
    fn guessed_protection_regions(&self) -> Vec<(u64, usize)> {
        MinidumpLoader::guessed_protection_regions(self)
    }
    /// The `FunctionTableStream` (13), through
    /// [`MinidumpLoader::dynamic_function_tables`].
    fn dynamic_function_tables(&self) -> Vec<DynamicFunctionTable> {
        MinidumpLoader::dynamic_function_tables(self)
    }
    /// What the dump's `SystemInfoStream` said, read at load. See
    /// `architecture_of`.
    fn get_architecture(&self) -> ProcessArchitecture {
        self.architecture
    }
    /// The `HandleDataStream`, when the dump carries one. See
    /// [`MinidumpLoader::handles`].
    fn handles(&self) -> Vec<HandleEntry> {
        MinidumpLoader::handles(self)
    }
}

// Also implement for &MinidumpLoader to support borrowing
impl<'a> ProcessTrait for &MinidumpLoader<'a>
where
    'a: 'static,
{
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo> {
        <MinidumpLoader<'a> as ProcessTrait>::get_module_by_name(*self, name)
    }
    fn get_module_base_address(&self, name: &str) -> Option<u64> {
        <MinidumpLoader<'a> as ProcessTrait>::get_module_base_address(*self, name)
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        <MinidumpLoader<'a> as ProcessTrait>::list_modules(*self)
    }
    fn find_module_for_address(&self, address: u64) -> Option<crate::process_trait::ModuleHit> {
        <MinidumpLoader<'a> as ProcessTrait>::find_module_for_address(*self, address)
    }
    fn create_memory(&self) -> Result<VmMemory> {
        <MinidumpLoader<'a> as ProcessTrait>::create_memory(*self)
    }
    fn get_teb_address(&self) -> Result<u64> {
        <MinidumpLoader<'a> as ProcessTrait>::get_teb_address(*self)
    }
    fn teb_proof(&self) -> Result<Option<ProvenTeb>> {
        <MinidumpLoader<'a> as ProcessTrait>::teb_proof(*self)
    }
    fn get_thread_context(&self) -> Result<Option<ThreadContext>> {
        <MinidumpLoader<'a> as ProcessTrait>::get_thread_context(*self)
    }
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        <MinidumpLoader<'a> as ProcessTrait>::captured_ranges(*self)
    }
    fn protections_are_synthetic(&self) -> bool {
        <MinidumpLoader<'a> as ProcessTrait>::protections_are_synthetic(*self)
    }
    // Forwarded rather than left to the trait default, even though both are
    // `false` today: a delegating impl that answers on its own behalf is a
    // second copy of the fact, and the day the owner's answer changes this one
    // silently would not.
    fn teb_is_synthetic(&self) -> bool {
        <MinidumpLoader<'a> as ProcessTrait>::teb_is_synthetic(*self)
    }
    fn guessed_protection_regions(&self) -> Vec<(u64, usize)> {
        <MinidumpLoader<'a> as ProcessTrait>::guessed_protection_regions(*self)
    }
    // Forwarded for the reason `teb_is_synthetic` is: the trait default is
    // "none", and a delegating impl left to it would answer "no dynamic
    // tables" for a dump that has them.
    fn dynamic_function_tables(&self) -> Vec<DynamicFunctionTable> {
        <MinidumpLoader<'a> as ProcessTrait>::dynamic_function_tables(*self)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        <MinidumpLoader<'a> as ProcessTrait>::get_architecture(*self)
    }
    // Forwarded for the reason `teb_is_synthetic` is: the trait default is
    // empty, and a delegating impl that answered empty on its own behalf
    // would seed nothing from a dump that has a handle table.
    fn handles(&self) -> Vec<HandleEntry> {
        <MinidumpLoader<'a> as ProcessTrait>::handles(*self)
    }
}

#[cfg(test)]
mod tests {
    use super::architecture_from_raw;
    use minidump::format::ProcessorArchitecture as Pa;

    /// Every arm of [`architecture_from_raw`], including the one that had no
    /// gate: `IA32_ON_WIN64`.
    ///
    /// A WoW64 process is how a 32-bit dump usually arrives -- the writer runs
    /// 64-bit and records the *emulated* architecture -- so an
    /// `IA32_ON_WIN64` read as anything but X86 gives the whole run a 64-bit
    /// decoder over 32-bit code. Deleting that one `||` arm left the entire
    /// `rdex` suite green before this test existed.
    #[test]
    fn every_processor_architecture_maps_to_the_one_this_crate_names() {
        for (raw, want) in [
            (
                Pa::PROCESSOR_ARCHITECTURE_AMD64 as u16,
                ProcessArchitecture::X64,
            ),
            (
                Pa::PROCESSOR_ARCHITECTURE_INTEL as u16,
                ProcessArchitecture::X86,
            ),
            (
                Pa::PROCESSOR_ARCHITECTURE_IA32_ON_WIN64 as u16,
                ProcessArchitecture::X86,
            ),
            (
                Pa::PROCESSOR_ARCHITECTURE_ARM64 as u16,
                ProcessArchitecture::Arm64,
            ),
            (
                Pa::PROCESSOR_ARCHITECTURE_ARM64_OLD as u16,
                ProcessArchitecture::Arm64,
            ),
        ] {
            assert_eq!(
                architecture_from_raw(raw).unwrap(),
                want,
                "processor architecture {raw} must map to {want:?}"
            );
        }
    }

    /// And an architecture this crate has no name for is refused by number
    /// rather than defaulted, because the default decides the decoder's
    /// bitness and every synthetic address in the run.
    #[test]
    fn an_unnamed_processor_architecture_is_refused_by_number() {
        let err = architecture_from_raw(0x4242).unwrap_err().to_string();
        assert!(
            err.contains("16962"),
            "the refusal must name the value it refused, got: {err}"
        );
    }

    use super::*;

    /// A Windows dump records the full path; a caller names the image.
    #[test]
    fn a_module_is_found_by_its_file_name_in_any_case() {
        const PATH: &str = r"C:\Windows\System32\kernel32.dll";
        assert!(module_name_matches(PATH, "kernel32.dll"));
        assert!(module_name_matches(PATH, "KERNEL32.DLL"));
        assert!(module_name_matches(PATH, "Kernel32.Dll"));
        assert!(module_name_matches(PATH, PATH));
        assert!(module_name_matches(PATH, &PATH.to_uppercase()));
    }

    /// `GetModuleHandleW` appends `.dll` to a bare name, and so does this.
    #[test]
    fn a_bare_name_gets_the_default_extension() {
        const PATH: &str = r"C:\Windows\System32\ntdll.dll";
        assert!(module_name_matches(PATH, "ntdll"));
        assert!(module_name_matches(PATH, "NTDLL"));
        // Only a bare name. A query that already has an extension is taken at
        // its word, and one carrying a path separator is a path.
        assert!(!module_name_matches(PATH, "ntdll.exe"));
        assert!(!module_name_matches(PATH, r"System32\ntdll"));
        assert!(!module_name_matches(
            r"C:\Windows\System32\ntdll.exe",
            "ntdll"
        ));
    }

    #[test]
    fn the_default_dll_extension_preserves_utf8_stems_and_literal_dots() {
        let path = "sub/Écran.DlL";
        assert!(module_name_matches(path, "ÉCRAN"));
        assert!(!module_name_matches(path, "écran"));
        assert!(!module_name_matches(path, "sub/Écran"));
        assert!(!module_name_matches("sub/a.b.DlL", "a.b"));
        assert!(!module_name_matches("sub/音", "音.dll"));
        assert!(!module_name_matches("sub/.DLL", ""));
        assert!(!module_name_matches("sub/é.音", "é"));
    }

    /// The regression this rule exists for. Every one of these resolved to a
    /// real module under the substring-of-the-full-path rule it replaced, and
    /// `GetModuleHandleW` refuses every one of them — see
    /// `rdex/tests/minidump_host_oracle.rs`.
    #[test]
    fn a_name_that_is_merely_part_of_a_path_resolves_to_nothing() {
        const PATH: &str = r"C:\Windows\System32\VCRUNTIME140.dll";
        for query in [
            "CRUNTIME140.dll", // one character bitten off the front
            "RUNTIME140",
            "VCRUNTIME140.dl", // one bitten off the back
            "System32",        // a directory the path passes through
            "Windows",
            "dll", // the extension alone
            "d",
            ".",
            r"\",
            "",
        ] {
            assert!(
                !module_name_matches(PATH, query),
                "{query:?} is not a name for {PATH}"
            );
        }
    }

    /// Two images with the same file name in different directories are told
    /// apart by their full paths, and each still answers to the shared name.
    #[test]
    fn the_full_path_distinguishes_two_images_with_one_file_name() {
        const SYSTEM: &str = r"C:\Windows\System32\version.dll";
        const LOCAL: &str = r"C:\app\version.dll";
        assert!(module_name_matches(SYSTEM, SYSTEM));
        assert!(!module_name_matches(SYSTEM, LOCAL));
        assert!(!module_name_matches(LOCAL, SYSTEM));
        assert!(module_name_matches(SYSTEM, "version.dll"));
        assert!(module_name_matches(LOCAL, "version.dll"));
    }

    /// A dump written on a machine that recorded no directory at all.
    #[test]
    fn a_bare_code_file_still_matches_its_own_name() {
        assert!(module_name_matches("libc.so.6", "libc.so.6"));
        assert!(module_name_matches("ntdll.dll", "ntdll"));
        assert!(!module_name_matches("ntdll.dll", "dll"));
    }

    #[test]
    fn a_file_name_is_the_last_component_under_either_separator() {
        assert_eq!(file_name_of(r"C:\Windows\System32\ntdll.dll"), "ntdll.dll");
        assert_eq!(file_name_of("/usr/lib/libc.so.6"), "libc.so.6");
        assert_eq!(file_name_of("ntdll.dll"), "ntdll.dll");
        assert_eq!(file_name_of(r"C:\Windows\"), "");
    }
}
