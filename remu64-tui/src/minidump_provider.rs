use std::path::Path;

use crate::{VmConfig, VmSetupProvider};
use anyhow::Result;
use rdex::{
    DumpExec, MinidumpLoader, ProcessTrait, address_space::RETURN_SENTINEL_64, call_site_rsp,
    pe_symbolizer::PeSymbolizer, process_trait::VmMemory,
};
use remu64::{CowMemory, Engine, Register, hooks::NoHooks, memory::MemoryTrait as _};

use crate::config::ConfigLoader;

/// Map a read/write stack of `size` bytes for a trace over `process`, as
/// close under `preferred_top` as the process's memory allows, and return the
/// top it was actually mapped under.
///
/// The placement is `rdex`'s — [`rdex::AddressSpaceLayout::with_stack_placed`],
/// the same search `rdex`'s executor runs — rather than a second opinion. It
/// exists because this crate used to map its stack at `0x7fff_f000_0000`
/// unconditionally, which is inside the range Windows loads 64-bit DLLs into:
/// on the boot of 2026-09-23 `ntdll` sat there, and every dump that captured
/// it failed to start with "Memory overlap with base" (wave 6 task BAND, fix
/// round 1). A process that holds `preferred_top`'s band gets a stack moved
/// down past what it holds; one that leaves no room is an error, never a
/// stack mapped over a captured page.
///
/// # Errors
///
/// A `preferred_top` or `size` that is not whole pages, a band that lands on
/// one of `rdex`'s other 64-bit bands, a process that leaves no room, or a
/// map that fails.
pub fn map_placed_stack<M: remu64::memory::MemoryTrait>(
    engine: &mut Engine<CowMemory<M>>,
    process: &dyn ProcessTrait,
    preferred_top: u64,
    size: u64,
) -> Result<u64> {
    let stack = rdex::AddressSpaceLayout::for_architecture(process.get_architecture())?
        .with_stack(preferred_top, size)?
        .with_stack_placed(process, |address| engine.memory.is_mapped(address))?
        .stack();
    engine.memory.map(
        stack.base,
        stack.size as usize,
        remu64::memory::Permission::READ | remu64::memory::Permission::WRITE,
    )?;
    Ok(stack.end())
}

/// The [`VmSetupProvider`] the `remu64-tui` binary itself uses: run one
/// function out of a minidump, described by a TOML file.
///
/// It is the worked example of the trait as much as a component — everything a
/// consumer has to decide is visible in
/// [`VmSetupProvider::setup_engine`](VmSetupProvider::setup_engine),
/// which maps a stack, seeds registers from the config, points GS at the TEB
/// the dump recorded, and pushes a **non-canonical return address**
/// ([`rdex::address_space::RETURN_SENTINEL_64`]) to serve as
/// `VmConfig::until_address`. That sentinel is the part worth copying: a real
/// return address could also be reached by the function under test jumping
/// there, and the run would end for the wrong reason without saying so.
///
/// It is taken from `rdex` rather than written out here, and that is not
/// tidiness: the same value decides *where the return address is written* and
/// *what counts as the function having returned*, so a copy that stopped
/// tracking the original would leave the two crates disagreeing about where a
/// trace ends while both looked right on their own.
///
/// Reloading is delegated to the config file's watcher, so editing the TOML
/// re-runs the trace without restarting the process.
pub struct MinidumpSetupProvider {
    config_loader: ConfigLoader,
    minidump_loader: MinidumpLoader<'static>,
    display_name: String,
}

/// What the header line calls this session: the dump's file name and the
/// function being traced out of it.
///
/// Both halves earn their place. The file name says *which capture*; the
/// address says *which function of it*, and without it two windows open on two
/// functions of one dump are indistinguishable — which is the state the TUI
/// shipped in, because `display_name` returned `config.minidump_path`
/// verbatim.
///
/// The directory is dropped rather than shortened. The header is a single line
/// shared with the trace timing, the sparse-entry count and any status
/// message, a Windows dump path is routinely longer than all of those
/// together, and the config file already records where the dump lives. A path
/// with no file-name component — a bare directory, or one ending in a
/// separator — falls back to the whole string, because an empty header names
/// nothing at all.
///
/// A free function rather than a method so that the formatting can be tested
/// without a minidump on disk; `MinidumpSetupProvider` stores the result and
/// rebuilds it on every hot reload, since both inputs come out of the file
/// that just changed.
pub(crate) fn format_display_name(minidump_path: &str, function_address: u64) -> String {
    let file_name = Path::new(minidump_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(minidump_path);

    format!("{file_name} @ {function_address:#x}")
}

impl MinidumpSetupProvider {
    /// Read the TOML at `config_path`, then open the minidump it names.
    ///
    /// Both are loaded here rather than lazily at the first frame, so a bad
    /// path or an unreadable dump is a startup failure with a message rather
    /// than a TUI that draws an empty screen. The dump is memory-mapped for the
    /// process's lifetime — hence `MinidumpLoader<'static>` — because the
    /// engine reads guest bytes straight out of it through
    /// [`CowMemory`](remu64::CowMemory) rather than copying the address space
    /// in.
    pub fn new(config_path: impl AsRef<Path>) -> Result<Self> {
        let config_loader = ConfigLoader::new(config_path)?;
        let minidump_loader = DumpExec::load_minidump(&config_loader.config.minidump_path)?;

        let display_name = format_display_name(
            &config_loader.config.minidump_path,
            config_loader.config.function_address,
        );

        Ok(Self {
            config_loader,
            minidump_loader,
            display_name,
        })
    }
}

/// Everything in a [`VmConfig`] that comes out of the TOML file rather than
/// out of the engine.
///
/// A function of its own, and `pub(crate)` rather than inline in
/// [`MinidumpSetupProvider::setup_engine`], so that the wiring from a config
/// file to a run's settings can be tested without a minidump on disk. Every
/// field here is one a user can get wrong in a text editor, and before task 88
/// one of them — the instruction budget — was not wired up at all.
pub(crate) fn vm_config_from(config: &crate::Config) -> VmConfig<NoHooks> {
    VmConfig {
        until_address: RETURN_SENTINEL_64,
        instruction_actions: config.instruction_actions.clone(),
        max_instructions: config.tracing.max_instructions,
        hooks: NoHooks,
    }
}

impl VmSetupProvider for MinidumpSetupProvider {
    type Memory = VmMemory;
    type Symbolizer = PeSymbolizer;
    type Hooks = NoHooks;

    fn create_backend(&self) -> Result<(Self::Memory, Self::Symbolizer)> {
        // Create memory from minidump
        let memory = self.minidump_loader.create_memory()?;

        // Create symbolizer
        let symbolizer = PeSymbolizer::new(&self.minidump_loader);

        Ok((memory, symbolizer))
    }

    fn setup_engine(
        &mut self,
        engine: &mut Engine<CowMemory<Self::Memory>>,
    ) -> Result<VmConfig<Self::Hooks>> {
        let config = &self.config_loader.config;

        // The stack goes under the configured top if the dump leaves it free,
        // and as close under it as the dump allows if not.
        let stack_base = map_placed_stack(
            engine,
            &self.minidump_loader,
            config.stack.base_address,
            config.stack.size,
        )?;

        // Put RSP where a Microsoft x64 call site would have it. The
        // alignment rule is `rdex`'s — see `rdex::call_site_rsp` — and is not
        // restated here, because the copy this used to keep had dropped the
        // `& !0xf` from it and was 16-byte aligned only because the shipped
        // `initial_offset` happens to be a multiple of 16. A user editing
        // either `base_address` or `initial_offset` to something that is not
        // got a call site at `RSP % 16 != 0`, and the first `movaps` in the
        // traced function faulted with nothing pointing at the config file.
        let call_site = call_site_rsp(stack_base, config.stack.initial_offset);
        engine.reg_write(Register::RSP, call_site);

        // Set initial register values from config
        for (&reg, &value) in &config.registers {
            engine.reg_write(reg, value);
        }

        // Set GS base to TEB (Thread Environment Block) from minidump
        engine.set_gs_base(self.minidump_loader.get_teb_address()?);

        // Set initial RIP to function address
        engine.reg_write(Register::RIP, config.function_address);

        // Push the return address, exactly as a `call` would: eight bytes
        // below the call site, which is what leaves the callee seeing
        // `RSP % 16 == 8` on entry.
        let entry_rsp = call_site - 8;
        engine
            .memory
            .write(entry_rsp, &RETURN_SENTINEL_64.to_le_bytes())?;
        engine.reg_write(Register::RSP, entry_rsp);

        Ok(vm_config_from(config))
    }

    fn check_reload_signal(&mut self) -> Result<bool> {
        let reloaded = self.config_loader.check_watcher_changes()?;
        if reloaded {
            // Both halves of the name come out of the file that just changed,
            // so a header that kept the old one would be reporting a run that
            // is no longer happening.
            self.display_name = format_display_name(
                &self.config_loader.config.minidump_path,
                self.config_loader.config.function_address,
            );
        }
        Ok(reloaded)
    }

    fn display_name(&self) -> &str {
        &self.display_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StackConfig;

    /// The call site a config file produces is 16-byte aligned whatever
    /// `initial_offset` says, and the callee's entry RSP is therefore
    /// `RSP % 16 == 8`.
    ///
    /// Red before task 88 at `initial_offset = 0x1004`, which gave a call site
    /// at `0x7fffefffeffc` — `% 16 == 12`. The provider kept its own copy of
    /// `rdex`'s call-site rule with the `& !0xf` dropped, and the shipped
    /// defaults hid it: `0x7fff_f000_0000 - 0x1000` is a multiple of 16 by
    /// arithmetic luck. A user editing either number to something that is not
    /// got a misaligned call site and a fault in the first `movaps` of the
    /// traced function, with nothing pointing at the config file.
    ///
    /// The offsets below are deliberately a mix: the shipped default, another
    /// multiple of 16, and two that are not.
    #[test]
    fn the_call_site_rsp_is_16_byte_aligned_for_any_configured_offset() {
        let base = StackConfig::default().base_address;
        for offset in [0x1000u64, 0x0ff0, 0x1004, 0x1008] {
            let call_site = call_site_rsp(base, offset);
            assert_eq!(
                call_site % 16,
                0,
                "initial_offset {offset:#x} gives a call site at {call_site:#x}, which is not the 16-byte alignment Win64 requires there"
            );
            assert_eq!(
                (call_site - 8) % 16,
                8,
                "and the callee's entry RSP, one pushed return address below it, must be {} mod 16",
                8
            );
            assert!(
                call_site <= base - offset && call_site > base - offset - 16,
                "rounding is downwards, into the mapping: {call_site:#x} for base {base:#x} and offset {offset:#x}"
            );
        }
    }

    /// The TUI stops on `rdex`'s sentinel, not on a copy of its value.
    ///
    /// The value is load-bearing twice — it is written into the callee's
    /// return-address slot *and* handed back as
    /// [`crate::VmConfig::until_address`] — so a copy that stopped tracking the
    /// original would leave the two crates disagreeing about where a trace ends
    /// while each looked right on its own. The two agreed when task 88 checked;
    /// the red was produced by injection, changing `RETURN_SENTINEL_64` to
    /// `0xFFFF_8000_0000_1000` and watching the TUI's literal not follow.
    #[test]
    fn the_tui_stops_on_rdexs_return_sentinel() {
        let config = crate::Config::create_sample();
        assert_eq!(
            vm_config_from(&config).until_address,
            rdex::address_space::RETURN_SENTINEL_64,
            "the TUI's stop address and rdex's sentinel have diverged"
        );
    }

    /// The sample config the user is handed round-trips, budget included — and
    /// the budget it round-trips is now the one the run obeys.
    #[test]
    fn the_sample_config_carries_the_budget_the_run_obeys() {
        let sample = crate::Config::create_sample();
        let text = toml::to_string_pretty(&sample).expect("the sample serializes");
        let parsed: crate::Config = toml::from_str(&text).expect("and parses back");

        assert_eq!(
            vm_config_from(&parsed).max_instructions,
            sample.tracing.max_instructions
        );
        assert_eq!(
            sample.tracing.max_instructions,
            crate::DEFAULT_MAX_INSTRUCTIONS
        );
    }

    /// The header names the dump and the function, not a file-system path.
    ///
    /// `TODO_REFACTOR.md` listed this as lost functionality and was right: the
    /// provider returned `config.minidump_path` verbatim, so the one line the
    /// TUI always shows was a directory listing — and it did not say which
    /// function of that dump was being traced, which is the other half of what
    /// identifies a session. Two windows open on two functions of the same dump
    /// were indistinguishable.
    ///
    /// The full path is deliberately dropped rather than shortened: the config
    /// file already names it, the header is one line shared with the trace
    /// timing and any status message, and a Windows dump path is routinely
    /// longer than the rest of the line put together.
    #[test]
    fn the_header_names_the_dump_file_and_the_function() {
        let name = format_display_name(r"D:\dumps\Borderlands4.DMP", 0x1_4114_4EE0);

        assert!(
            name.contains("Borderlands4.DMP"),
            "the dump has to be identifiable: {name}"
        );
        assert!(
            !name.contains(r"D:\dumps"),
            "but not by its whole path, which crowds out the rest of the header: {name}"
        );
        assert!(
            name.contains("0x141144ee0"),
            "and the function address is what distinguishes two traces of one dump: {name}"
        );
    }

    /// A path with no file-name component still names something.
    ///
    /// `minidump_path` is free text from a TOML file, so it can be a bare
    /// directory or end in a separator. Falling back to the whole string is
    /// better than an empty header, and the address is still there either way.
    #[test]
    fn a_path_without_a_file_name_falls_back_to_the_whole_string() {
        let name = format_display_name("relative/dir/", 0x140001000);
        assert!(!name.is_empty());
        assert!(name.contains("0x140001000"), "{name}");
    }

    /// A process with nothing to say about itself but its architecture — the
    /// memory it holds is the engine's, which is what `map_placed_stack` asks.
    struct X64Only;

    impl ProcessTrait for X64Only {
        fn get_module_by_name(&self, _name: &str) -> Option<rdex::ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<rdex::ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
            None
        }
        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(remu64::OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> Result<u64> {
            Ok(0)
        }
        fn get_architecture(&self) -> rdex::ProcessArchitecture {
            rdex::ProcessArchitecture::X64
        }
    }

    /// Wave 6 task BAND, fix round 1: a dump that holds a page under the
    /// configured stack top gets a stack moved down past it, not a startup
    /// error and not a stack over its page; a dump that holds nothing there
    /// gets the stack exactly where it was configured.
    #[test]
    fn the_stack_is_placed_past_what_the_dump_holds_under_the_configured_top() {
        let stack = StackConfig::default();
        let taken = stack.base_address - 0x8_0000;
        let mut base = remu64::OwnedMemory::new();
        base.map(taken, 0x1000, remu64::Permission::READ).unwrap();
        let mut engine = Engine::new_memory(remu64::EngineMode::Mode64, CowMemory::new(base));
        let top = map_placed_stack(&mut engine, &X64Only, stack.base_address, stack.size)
            .expect("there is room under the dump's page");
        assert_eq!(
            top, taken,
            "the stack must sit directly under the page the dump holds"
        );
        assert!(engine.memory.is_mapped(top - stack.size));

        let mut engine = Engine::new_memory(
            remu64::EngineMode::Mode64,
            CowMemory::new(remu64::OwnedMemory::new()),
        );
        let top = map_placed_stack(&mut engine, &X64Only, stack.base_address, stack.size).unwrap();
        assert_eq!(top, stack.base_address);
    }
}
