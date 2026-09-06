use crate::thread_context::ThreadContext;
use anyhow::Result;
use remu64::memory::MemoryTrait;
use std::rc::Rc;

/// Type alias for VM memory - using Rc to allow cloning for snapshots
pub type VmMemory = Rc<dyn MemoryTrait + 'static>;

/// Process trait that provides process metadata and creates memory objects
pub trait ProcessTrait {
    /// Module information
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo>;
    fn get_module_base_address(&self, name: &str) -> Option<u64>;
    fn list_modules(&self) -> Vec<ModuleInfo>;
    fn find_module_for_address(&self, address: u64) -> Option<(String, u64, u64)>;

    /// Create memory object for this process (returns Rc trait object)
    fn create_memory(&self) -> Result<VmMemory>;

    /// Thread context (for TEB and other thread-specific data)
    fn get_teb_address(&self) -> Result<u64>;

    /// The captured CPU state of the process's main thread, if this process
    /// source has one.
    ///
    /// Defaults to `Ok(None)` — "I have no register state to offer" — so an
    /// implementor that only knows about modules and memory keeps compiling and
    /// behaving exactly as before. A caller that gets `None` should set up
    /// registers itself rather than assume zeroes were intended.
    ///
    /// `Err` is reserved for "there should be thread state here and it is
    /// broken": a truncated context, or a dump of a process that is not
    /// x86-64.
    fn get_thread_context(&self) -> Result<Option<ThreadContext>> {
        Ok(None)
    }

    /// The `(start, end)` byte ranges this process source actually captured.
    ///
    /// The zero-page filler needs these to know which faults it must *not*
    /// answer, and until this existed there was no way to ask: by the time the
    /// engine holds the memory it is a `CowMemory<Rc<dyn MemoryTrait>>`, which
    /// has erased whichever concrete backing knows the answer. The process is
    /// the one thing a [`FunctionExecutor`](crate::FunctionExecutor) still
    /// holds concretely, so the question belongs here.
    ///
    /// Defaults to empty — "I have no captured-range list to offer" — which is
    /// the honest answer for a source that maps everything it has. Note that
    /// empty is also what the filler treats as "nothing is protected", so a
    /// backing that *does* have partial coverage must override this rather than
    /// leave the default.
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        Vec::new()
    }

    /// Whether the memory permissions this process source reports are invented
    /// rather than recorded.
    ///
    /// `true` means nothing in the source described protections at all, so
    /// every region was stamped with a guess. An analysis that concludes "this
    /// page was writable" off such a source has concluded nothing.
    ///
    /// Defaults to `false`: a source that says nothing about this is taken to
    /// be reporting real permissions, which is the pre-existing assumption
    /// every caller already makes.
    fn protections_are_synthetic(&self) -> bool {
        false
    }

    /// Whether the TEB this source reports was **built** rather than captured.
    ///
    /// A dump records a TEB a real thread really had: its `ClientId` is the id
    /// the process ran under, its PEB pointer reaches the process's own PEB,
    /// its stack bounds are the ones the thread was using. A PE file records
    /// none of that, so [`PeProcess`](crate::PeProcess) invents one — and a
    /// caller that reads a conclusion out of a TEB needs to know which kind it
    /// is holding.
    ///
    /// It is a trait method rather than a doc comment on the implementor
    /// because "recorded as synthetic" has to be something a caller can *ask*.
    /// A [`FunctionExecutor`](crate::FunctionExecutor) holds
    /// `&dyn ProcessTrait` and nothing else, so a fact stated only on the
    /// concrete type is a fact no consumer can reach.
    ///
    /// Defaults to `false`, which is the honest answer for the source that had
    /// one all along.
    fn teb_is_synthetic(&self) -> bool {
        false
    }

    /// Individual `(base_address, size)` ranges whose permission was guessed,
    /// for a source whose protections are otherwise real.
    ///
    /// Always empty when [`protections_are_synthetic`](Self::protections_are_synthetic)
    /// is `true` — there, *every* region is a guess and the flag already says
    /// so. Defaults to empty.
    fn guessed_protection_regions(&self) -> Vec<(u64, usize)> {
        Vec::new()
    }

    /// Architecture information
    fn get_architecture(&self) -> ProcessArchitecture;
}

/// Information about a loaded module
#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub base_address: u64,
    pub size: u64,
    pub path: Option<String>,
}

/// Memory region information
#[derive(Debug, Clone)]
pub struct MemoryRegion {
    pub base_address: u64,
    pub size: usize,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

/// Supported process architectures
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessArchitecture {
    X86,
    X64,
    Arm64,
}
