pub mod execution_controller;
pub mod executor;
pub mod fastcall;
pub mod minidump_loader;
pub mod minidump_memory;
pub mod pe_symbolizer;
pub mod process_trait;
pub mod stack_manager;
pub mod symbolizer;
pub mod syscall;
pub mod thread_context;
pub mod tracer;
pub mod vm_context;
pub mod winapi;
pub mod zero_fill;

pub use execution_controller::{ExecutionController, ExecutionHooks};
pub use executor::FunctionExecutor;
pub use fastcall::{ArgumentType, CallingConvention, FName, FString};
pub use minidump_loader::MinidumpLoader;
pub use minidump_memory::{MinidumpMemory, protection_to_permission};
pub use process_trait::{MemoryRegion, ModuleInfo, ProcessArchitecture, ProcessTrait};
pub use stack_manager::StackManager;
pub use syscall::{CallAbi, GuestEngine, NtStatus, SyscallDispatcher};
pub use thread_context::{ThreadContext, apply_thread_context};
pub use vm_context::VMContext;
pub use winapi::{ApiCall, ApiHandler, WinEnvState, WindowsEnvironment};
pub use zero_fill::ZeroPageFiller;

use anyhow::Result;
use minidump::MmapMinidump;

use crate::symbolizer::Symbolizer;

pub struct DumpExec;

impl DumpExec {
    pub fn load_minidump<P: AsRef<std::path::Path>>(path: P) -> Result<MinidumpLoader<'static>> {
        MinidumpLoader::load(path)
    }

    pub fn from_minidump<'a>(dump: &'a MmapMinidump) -> Result<MinidumpLoader<'a>> {
        MinidumpLoader::from_minidump(dump)
    }

    pub fn create_executor<P: ProcessTrait>(process: &P) -> Result<FunctionExecutor<'_>> {
        FunctionExecutor::new(process)
    }

    pub fn create_executor_with_symbolizer<P: ProcessTrait>(
        process: &P,
        symbolizer: Box<dyn Symbolizer>,
    ) -> Result<FunctionExecutor<'_>> {
        FunctionExecutor::new_with_symbolizer(process, symbolizer)
    }
}
