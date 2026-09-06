use crate::minidump_memory::MinidumpMemory;
use crate::process_trait::{ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory};
use crate::thread_context::ThreadContext;
use anyhow::{Context, Result, anyhow, bail};
use minidump::*;
use std::collections::HashMap;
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

pub struct MinidumpLoader<'a> {
    dump: DumpHandle<'a>,
    modules: Vec<MinidumpModule>,
    memory_regions: HashMap<u64, (u64, usize)>, // (base_address, size)
    /// What the dump's `SystemInfoStream` says the process ran as, read once at
    /// load. See [`architecture_of`] for why this is not computed on demand and
    /// why "absent" is a refusal.
    architecture: ProcessArchitecture,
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
/// that value is what a dump of a WOW64 process carries, its thread contexts
/// are 32-bit `CONTEXT`s, and it is the single most likely way a 32-bit dump
/// reaches this crate on a modern machine.
fn architecture_of(dump: &MmapMinidump) -> Result<ProcessArchitecture> {
    let system_info =
        stream_or_absent::<MinidumpSystemInfo>(dump, "system info")?.ok_or_else(|| {
            anyhow!(
                "minidump has no system-info stream, so it does not say which architecture the \
                 process ran as; refusing to guess, because the guess decides the decoder's \
                 bitness and every synthetic address in the run"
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
            "minidump's system-info stream reports processor architecture {raw}, which is not \
             one this crate has a name for; rdex emulates x86 ({}) and x86-64 ({})",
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
            "minidump's {what} stream is present but could not be read ({error}); refusing \
             to report a dump whose {what} would silently be empty"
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
                "minidump {path:?} is truncated: its stream directory declares stream type \
                 {} ending at byte {end}, but the file is {file_size} bytes",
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
fn module_name_matches(code_file: &str, query: &str) -> bool {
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
    file_name.eq_ignore_ascii_case(&format!("{query}.dll"))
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
        MinidumpLoader::from_handle(DumpHandle::Owned(dump))
    }

    /// Build a loader over a mapping the caller owns and will outlive it with.
    ///
    /// Unlike [`load`](Self::load) this cannot check the dump's streams against
    /// the length of the file they came from: the caller owns the mapping and
    /// the `minidump` crate exposes no way to ask a `Minidump` how many bytes it
    /// is over. The per-stream checks in [`from_handle`](Self::from_handle)
    /// still apply, so a stream that fails to parse is still a refusal; what is
    /// not caught here is a file cut in a place where every stream this loader
    /// reads still happens to parse.
    pub fn from_minidump(dump: &'a MmapMinidump) -> Result<MinidumpLoader<'a>> {
        MinidumpLoader::from_handle(DumpHandle::Borrowed(dump))
    }

    fn from_handle(handle: DumpHandle<'a>) -> Result<MinidumpLoader<'a>> {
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
        stream_or_absent::<MinidumpThreadList>(dump, "thread list")?;
        stream_or_absent::<MinidumpMemoryList>(dump, "memory list")?;
        stream_or_absent::<MinidumpMemory64List>(dump, "64-bit memory list")?;
        stream_or_absent::<MinidumpMemoryInfoList>(dump, "memory info list")?;

        // Read once, here, for the same reason as the streams above: the trait
        // method that reports it has no error channel, so the one place that
        // can refuse a dump which cannot answer the question is at load.
        let architecture = architecture_of(dump)?;

        let mut memory_regions = HashMap::new();
        if let Some(memory_list) = dump.get_memory() {
            for region in memory_list.iter() {
                let (base_address, size) = match region {
                    UnifiedMemory::Memory(mem) => (mem.base_address, mem.bytes.len()),
                    UnifiedMemory::Memory64(mem) => (mem.base_address, mem.bytes.len()),
                };
                memory_regions.insert(base_address, (base_address, size));
            }
        }

        Ok(MinidumpLoader {
            dump: handle,
            modules,
            memory_regions,
            architecture,
        })
    }

    /// The module `name` refers to, by the rule Windows' own loader uses.
    ///
    /// See [`module_name_matches`] for the rule and for what it replaced.
    /// The first module in the dump's order wins, which matters only when a
    /// process has two images with the same file name loaded from different
    /// directories; `GetModuleHandleW` resolves that the same way, by load
    /// order.
    pub fn get_module_by_name(&self, name: &str) -> Option<&MinidumpModule> {
        self.modules
            .iter()
            .find(|module| module_name_matches(&module.code_file(), name))
    }

    pub fn get_module_base_address(&self, name: &str) -> Option<u64> {
        self.get_module_by_name(name)
            .map(|module| module.base_address())
    }

    pub fn get_memory_regions(&self) -> &HashMap<u64, (u64, usize)> {
        &self.memory_regions
    }

    pub fn get_modules(&self) -> &[MinidumpModule] {
        &self.modules
    }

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

    pub fn find_module_for_address(&self, address: u64) -> Option<(String, u64, u64)> {
        self.modules.iter().find_map(|module| {
            let base = module.base_address();
            let size = module.size();
            if address >= base && address < base + size {
                let name = module.code_file();
                // Just the file name: the dump records a full path, and a caller
                // labelling a trace wants the image, not the directory.
                Some((file_name_of(&name).to_string(), base, address - base))
            } else {
                None
            }
        })
    }

    /// The mapping this loader reads from, borrowed for as long as the loader
    /// is borrowed.
    ///
    /// **The elision here is load-bearing.** `&MmapMinidump` means
    /// `&'_ MmapMinidump` tied to `&self`, *not* `&'a MmapMinidump`: `'a` is
    /// the caller's mapping in the [`Borrowed`](DumpHandle::Borrowed) case and
    /// unconstrained in the [`Owned`](DumpHandle::Owned) one, where the mapping
    /// dies with the loader. Widening the return to the struct's `'a` would
    /// hand out a borrow that outlives what backs it whenever the loader owns
    /// its `Arc`.
    ///
    /// Rust catches the naive widening: write `-> &'a MmapMinidump` and the
    /// owned arm stops compiling, because a `&MmapMinidump` derived from an
    /// `Arc` this struct owns cannot satisfy an arbitrary `'a`. So this is not
    /// a latent bug — it is a trap for whoever tries to *fix* that compile
    /// error. The tempting fix is the `Arc::as_ptr` lifetime extension
    /// [`MinidumpMemory::from_arc`](crate::MinidumpMemory::from_arc) uses,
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
    /// and memory-info streams once and builds a `BTreeMap` of slice
    /// references, copying no dump bytes. The three `ProcessTrait` queries
    /// below go through it rather than caching one, because caching would
    /// mean storing a view that borrows `self` inside `self`.
    ///
    /// [`MinidumpMemory::new`] is infallible, which matters here: these three
    /// answer through `ProcessTrait` signatures that have no error channel, so
    /// an error would have had to become an empty/`false` answer — and for
    /// `captured_ranges` empty is the reading that tells the zero-page filler
    /// nothing is protected. There is no such degradation to make.
    fn memory_view(&self) -> MinidumpMemory<'_> {
        MinidumpMemory::new(self.dump.get())
    }

    /// The `(start, end)` ranges this dump actually captured — exactly
    /// [`MinidumpMemory::memory_ranges`], which is what
    /// [`FunctionExecutor::enable_zero_fill`](crate::FunctionExecutor::enable_zero_fill)
    /// wants.
    pub fn captured_ranges(&self) -> Vec<(u64, u64)> {
        self.memory_view().memory_ranges()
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

    pub fn get_teb_address(&self) -> Result<u64> {
        let thread_list = self
            .dump
            .get()
            .get_stream::<MinidumpThreadList>()
            .with_context(|| "Failed to get thread list from minidump")?;

        if thread_list.threads.is_empty() {
            anyhow::bail!("No threads found in minidump");
        }

        let teb_address = thread_list.threads[0].raw.teb;

        Ok(teb_address)
    }

    /// The identifiers of every thread in the dump, in the order the dump
    /// stored them. The first is the one
    /// [`main_thread_context`](Self::main_thread_context) uses.
    ///
    /// Empty means the dump carries no `ThreadListStream` — not that the stream
    /// could not be read. That distinction is only true because
    /// [`from_handle`](Self::from_handle) already refused a dump whose thread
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

    /// Recover the CPU state of thread `thread_id`.
    ///
    /// Parsing a CPU context needs the dump's `SystemInfoStream`: the flavour
    /// of the `CONTEXT_` struct is not self-describing, so the `minidump` crate
    /// requires the processor architecture to decide how to read it. A dump
    /// without that stream, or one describing a non-x86-64 process, is an error
    /// here — better a clear refusal than a plausible-looking register file
    /// read at the wrong offsets.
    pub fn get_thread_context(&self, thread_id: u32) -> Result<ThreadContext> {
        let thread_list = self
            .dump
            .get()
            .get_stream::<MinidumpThreadList>()
            .map_err(|e| anyhow!("failed to get thread list from minidump: {e}"))?;

        let thread = thread_list
            .get_thread(thread_id)
            .ok_or_else(|| anyhow!("minidump has no thread with id {thread_id}"))?;

        let system_info = self
            .dump
            .get()
            .get_stream::<MinidumpSystemInfo>()
            .map_err(|e| {
                anyhow!(
                    "minidump has no system-info stream, so its thread contexts cannot be \
                 parsed (the CONTEXT flavour is not self-describing): {e}"
                )
            })?;

        // Asked of the value read at load rather than re-derived from the raw
        // field, so there is one statement of "what machine is this dump from"
        // in this file. `ThreadContext::from_minidump_context` still only
        // understands the AMD64 `CONTEXT`; a 32-bit one is Stage 6.4's item and
        // this refusal is what keeps it from being answered wrongly meanwhile.
        if self.architecture != ProcessArchitecture::X64 {
            bail!(
                "minidump is of a {:?} process (processor_architecture = {}), and rdex can only \
                 parse an x86-64 CONTEXT today; reading it as one would produce a register file \
                 at the wrong offsets rather than an error",
                self.architecture,
                system_info.raw.processor_architecture
            );
        }

        let misc = self.dump.get().get_stream::<MinidumpMiscInfo>().ok();

        let context = thread
            .context(&system_info, misc.as_ref())
            .ok_or_else(|| anyhow!("minidump thread {thread_id} has no usable CPU context"))?;

        ThreadContext::from_minidump_context(thread_id, thread.raw.teb, &context)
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
    fn find_module_for_address(&self, address: u64) -> Option<(String, u64, u64)> {
        MinidumpLoader::find_module_for_address(self, address)
    }
    fn create_memory(&self) -> Result<VmMemory> {
        // The returned `Rc<dyn MemoryTrait + 'static>` may outlive this loader,
        // so the owning case hands the view its own share of the mapping rather
        // than a borrow. The borrowing case is already `'static` by the `'a:
        // 'static` bound on this impl — the caller is holding the mapping.
        match &self.dump {
            DumpHandle::Owned(dump) => {
                Ok(std::rc::Rc::new(MinidumpMemory::from_arc(Arc::clone(dump))))
            }
            DumpHandle::Borrowed(dump) => Ok(std::rc::Rc::new(MinidumpMemory::new(dump))),
        }
    }
    fn get_teb_address(&self) -> Result<u64> {
        MinidumpLoader::get_teb_address(self)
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
    /// What the dump's `SystemInfoStream` said, read at load. See
    /// [`architecture_of`].
    fn get_architecture(&self) -> ProcessArchitecture {
        self.architecture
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
    fn find_module_for_address(&self, address: u64) -> Option<(String, u64, u64)> {
        <MinidumpLoader<'a> as ProcessTrait>::find_module_for_address(*self, address)
    }
    fn create_memory(&self) -> Result<VmMemory> {
        <MinidumpLoader<'a> as ProcessTrait>::create_memory(*self)
    }
    fn get_teb_address(&self) -> Result<u64> {
        <MinidumpLoader<'a> as ProcessTrait>::get_teb_address(*self)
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
    fn get_architecture(&self) -> ProcessArchitecture {
        <MinidumpLoader<'a> as ProcessTrait>::get_architecture(*self)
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
