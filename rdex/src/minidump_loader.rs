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
        let dump = Arc::new(
            MmapMinidump::read_path(&path)
                .with_context(|| format!("Failed to read minidump file: {:?}", path.as_ref()))?,
        );
        MinidumpLoader::from_handle(DumpHandle::Owned(dump))
    }

    /// Build a loader over a mapping the caller owns and will outlive it with.
    pub fn from_minidump(dump: &'a MmapMinidump) -> Result<MinidumpLoader<'a>> {
        MinidumpLoader::from_handle(DumpHandle::Borrowed(dump))
    }

    fn from_handle(handle: DumpHandle<'a>) -> Result<MinidumpLoader<'a>> {
        let dump = handle.get();
        let modules = if let Ok(module_list) = dump.get_stream::<MinidumpModuleList>() {
            module_list.iter().cloned().collect()
        } else {
            Vec::new()
        };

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
        })
    }

    pub fn get_module_by_name(&self, name: &str) -> Option<&MinidumpModule> {
        self.modules.iter().find(|module| {
            let code_file = module.code_file();
            code_file.to_lowercase().contains(&name.to_lowercase())
        })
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
                // Extract just the filename from the full path (handle both Unix and Windows separators)
                let filename = name
                    .rsplit_once(['/', '\\'])
                    .map(|(_, name)| name)
                    .unwrap_or(&*name)
                    .to_string();
                Some((filename, base, address - base))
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
    pub fn thread_ids(&self) -> Vec<u32> {
        match self.dump.get().get_stream::<MinidumpThreadList>() {
            Ok(thread_list) => thread_list
                .threads
                .iter()
                .map(|thread| thread.raw.thread_id)
                .collect(),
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

        if system_info.raw.processor_architecture
            != format::ProcessorArchitecture::PROCESSOR_ARCHITECTURE_AMD64 as u16
        {
            bail!(
                "minidump is not an x86-64 process (processor_architecture = {}); \
                 rdex cannot emulate it",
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
    fn get_architecture(&self) -> ProcessArchitecture {
        ProcessArchitecture::X64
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
