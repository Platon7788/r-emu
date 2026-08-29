use crate::minidump_memory::MinidumpMemory;
use crate::process_trait::{ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory};
use crate::thread_context::ThreadContext;
use anyhow::{Context, Result, anyhow, bail};
use minidump::*;
use std::collections::HashMap;
use std::path::Path;

pub struct MinidumpLoader<'a> {
    dump: &'a MmapMinidump,
    modules: Vec<MinidumpModule>,
    memory_regions: HashMap<u64, (u64, usize)>, // (base_address, size)
}

impl<'a> MinidumpLoader<'a> {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<MinidumpLoader<'static>> {
        let dump = Box::leak(Box::new(MmapMinidump::read_path(&path).with_context(
            || format!("Failed to read minidump file: {:?}", path.as_ref()),
        )?));
        MinidumpLoader::from_minidump(dump)
    }

    pub fn from_minidump(dump: &'a MmapMinidump) -> Result<MinidumpLoader<'a>> {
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
            dump,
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

    pub fn get_dump(&self) -> &MmapMinidump {
        self.dump
    }

    pub fn get_teb_address(&self) -> Result<u64> {
        let thread_list = self
            .dump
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
        match self.dump.get_stream::<MinidumpThreadList>() {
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
            .get_stream::<MinidumpThreadList>()
            .map_err(|e| anyhow!("failed to get thread list from minidump: {e}"))?;

        let thread = thread_list
            .get_thread(thread_id)
            .ok_or_else(|| anyhow!("minidump has no thread with id {thread_id}"))?;

        let system_info = self.dump.get_stream::<MinidumpSystemInfo>().map_err(|e| {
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

        let misc = self.dump.get_stream::<MinidumpMiscInfo>().ok();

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
        Ok(std::rc::Rc::new(MinidumpMemory::new(self.dump)?))
    }
    fn get_teb_address(&self) -> Result<u64> {
        MinidumpLoader::get_teb_address(self)
    }
    fn get_thread_context(&self) -> Result<Option<ThreadContext>> {
        MinidumpLoader::main_thread_context(self).map(Some)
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
    fn get_architecture(&self) -> ProcessArchitecture {
        <MinidumpLoader<'a> as ProcessTrait>::get_architecture(*self)
    }
}
