use std::path::Path;

use crate::{VmConfig, VmSetupProvider};
use anyhow::{Context as _, Result};
use rdex::{
    DumpExec, MinidumpLoader, ProcessTrait, address_space::RETURN_SENTINEL_64, call_site_rsp,
    pe_symbolizer::PeSymbolizer, process_trait::VmMemory,
};
use remu64::{CowMemory, Engine, Register, hooks::NoHooks, memory::MemoryTrait as _};

use crate::config::ConfigLoader;

/// The lowest address a Windows user-mode allocation can have (the first
/// 64 KiB are never mapped), and so the floor of the suggestion a refused
/// explicit stack carries.
const LOWEST_USER_ADDRESS: u64 = 0x1_0000;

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
/// The search runs in `rdex`'s **x64** layout whatever the dump's
/// architecture, because the engine this crate builds is always `Mode64`: a
/// 32-bit dump traced here still gets a 64-bit stack, and the 32-bit layout's
/// ceiling would refuse every top this crate prefers.
///
/// # Errors
///
/// A `preferred_top` or `size` that is not whole pages, a band that lands on
/// one of `rdex`'s other 64-bit bands, a process that leaves no room, or a
/// map that fails (named as the stack's).
pub fn map_placed_stack<M: remu64::memory::MemoryTrait>(
    engine: &mut Engine<CowMemory<M>>,
    process: &dyn ProcessTrait,
    preferred_top: u64,
    size: u64,
) -> Result<u64> {
    let stack = rdex::AddressSpaceLayout::for_architecture(rdex::ProcessArchitecture::X64)?
        .with_stack(preferred_top, size)?
        .with_stack_placed(process, |address| engine.memory.is_mapped(address))?
        .stack();
    engine
        .memory
        .map(
            stack.base,
            stack.size as usize,
            remu64::memory::Permission::READ | remu64::memory::Permission::WRITE,
        )
        .with_context(|| {
            format!(
                "mapping the placed stack at {:#x}..{:#x}",
                stack.base,
                stack.end()
            )
        })?;
    Ok(stack.end())
}

/// Where [`map_configured_stack`] put the stack, and what the header should
/// say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StackPlacement {
    /// The top the stack was mapped under — what the call site hangs off.
    pub(crate) top: u64,
    /// A line for the header when the stack is not where the config file or
    /// the default said, `None` when it is.
    pub(crate) note: Option<String>,
}

/// Map the stack `stack` describes for a trace over `process`.
///
/// Wave 6 task BAND, fix round 2. The two cases are different instructions
/// and are kept apart:
///
/// - **`base_address` set:** mapped at exactly `base_address - size ..
///   base_address`. `registers` in the same file are literal values written
///   after RSP, so a config that points RCX at a buffer relative to its own
///   stack depends on the stack being where it said. The only thing checked is
///   what this crate actually maps over — the dump's memory — and a collision
///   is a startup error naming the address and what it collides with (see
///   [`map_exact_stack`]). `rdex`'s own bands are not consulted: the TUI maps
///   none of them.
/// - **`base_address` unset:** placed by `rdex` under
///   [`StackConfig::preferred_top`](crate::StackConfig::preferred_top), moved
///   down past what the dump holds there, and — when it moved — a note for the
///   header saying where it went, which `setup_engine` also logs once.
pub(crate) fn map_configured_stack<M: remu64::memory::MemoryTrait>(
    engine: &mut Engine<CowMemory<M>>,
    process: &dyn ProcessTrait,
    stack: &crate::StackConfig,
) -> Result<StackPlacement> {
    if let Some(top) = stack.base_address {
        map_exact_stack(engine, process, top, stack.size)?;
        return Ok(StackPlacement { top, note: None });
    }
    let preferred = crate::StackConfig::preferred_top();
    let top = map_placed_stack(engine, process, preferred, stack.size)?;
    let note = (top != preferred).then(|| {
        format!(
            "stack placed at {:#x}..{top:#x}: the dump holds memory under the default top {preferred:#x}",
            top - stack.size
        )
    });
    Ok(StackPlacement { top, note })
}

/// Map `size` bytes of read/write stack at exactly `top - size .. top`, or
/// refuse, naming `top` and the first thing the dump holds inside that span —
/// a module by name, a captured range, or a mapped page.
///
/// What "the dump holds" means is asked two ways, because they answer
/// different questions: the process's own account (captured ranges and
/// modules, **byte-exact**, so a range that starts mid-page is seen) and the
/// engine's memory page by page (which also sees anything already mapped
/// over the dump). Nothing else is checked: in particular not `rdex`'s
/// layout, whose heap, trampolines and `VirtualAlloc` band the TUI never maps.
///
/// A refusal carries a way out the function computed: the nearest free top
/// below the configured one, from the same search `rdex` places an unset
/// stack with, or a statement that there is none.
fn map_exact_stack<M: remu64::memory::MemoryTrait>(
    engine: &mut Engine<CowMemory<M>>,
    process: &dyn ProcessTrait,
    top: u64,
    size: u64,
) -> Result<()> {
    let page = remu64::DEFAULT_PAGE_SIZE;
    if size == 0 || !top.is_multiple_of(page) || !size.is_multiple_of(page) {
        anyhow::bail!(
            "stack.base_address {top:#x} with stack.size {size:#x} is not a whole number of {page:#x}-byte pages ending on a page boundary"
        );
    }
    let Some(low) = top.checked_sub(size) else {
        anyhow::bail!("stack.base_address {top:#x} is below stack.size {size:#x}");
    };
    if top - 1 > rdex::address_space::MAX_USER_ADDRESS_64 {
        anyhow::bail!(
            "stack.base_address {top:#x} is past the top of the user address space {:#x}",
            rdex::address_space::MAX_USER_ADDRESS_64
        );
    }
    let collides = |start: u64, end: u64| start < top && low < end;
    let what = process
        .list_modules()
        .into_iter()
        .find(|module| {
            collides(
                module.base_address,
                module.base_address.saturating_add(module.size),
            )
        })
        .map(|module| {
            format!(
                "the module {} at {:#x}..{:#x}",
                module.name,
                module.base_address,
                module.base_address.saturating_add(module.size)
            )
        })
        .or_else(|| {
            process
                .captured_ranges()
                .into_iter()
                .find(|&(start, end)| collides(start, end))
                .map(|(start, end)| format!("memory the dump captured at {start:#x}..{end:#x}"))
        })
        .or_else(|| {
            (low / page..top / page)
                .map(|index| index * page)
                .find(|&address| engine.memory.is_mapped(address))
                .map(|address| format!("a page the dump holds at {address:#x}"))
        });
    if let Some(what) = what {
        // A way out, computed rather than guessed: `rdex`'s placement search
        // run from the user's own top over this function's collision view —
        // the dump's ranges and modules, and the engine's pages — and nothing
        // else. It is text; the configured base is never moved.
        let mut occupied = process.captured_ranges();
        occupied.extend(process.list_modules().iter().map(|module| {
            (
                module.base_address,
                module.base_address.saturating_add(module.size),
            )
        }));
        let way_out = match rdex::address_space::highest_free_top(
            top,
            size,
            LOWEST_USER_ADDRESS,
            &occupied,
            |address| engine.memory.is_mapped(address),
        ) {
            Some(free) => format!(
                "the nearest free top below it is {free:#x}; set stack.base_address to that, or remove it to let the TUI place the stack"
            ),
            None => format!(
                "there is no free top below it for a stack of {size:#x} bytes above {LOWEST_USER_ADDRESS:#x}; remove stack.base_address to let the TUI place the stack"
            ),
        };
        anyhow::bail!(
            "stack.base_address {top:#x} puts the stack at {low:#x}..{top:#x}, which collides with {what}; {way_out}"
        );
    }
    engine
        .memory
        .map(
            low,
            size as usize,
            remu64::memory::Permission::READ | remu64::memory::Permission::WRITE,
        )
        .with_context(|| format!("mapping the stack at {low:#x}..{top:#x} (stack.base_address)"))?;
    Ok(())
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

/// Hang the TEB off the segment `architecture`'s code reaches it through:
/// `FS` for an x86 dump (its TEB is the TEB32 rdex presents), `GS` for an
/// x86-64 one (task PEB-TEB64 fix round 1, M6: this was always `GS`).
pub(crate) fn set_teb_base<M: remu64::memory::MemoryTrait>(
    engine: &mut Engine<M>,
    architecture: rdex::ProcessArchitecture,
    teb: u64,
) {
    match architecture {
        rdex::ProcessArchitecture::X86 => engine.set_fs_base(teb),
        _ => engine.set_gs_base(teb),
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

        // An explicit `stack.base_address` is mapped exactly there; an unset
        // one is placed by rdex, and the header says where if it moved.
        let placement = map_configured_stack(engine, &self.minidump_loader, &config.stack)?;
        let stack_base = placement.top;
        // The header says where the stack went when it is not where the file
        // or the default said, and the log says it once per change rather
        // than once per frame.
        let base_name = format_display_name(&config.minidump_path, config.function_address);
        let header = match &placement.note {
            Some(note) => format!("{base_name} · {note}"),
            None => base_name,
        };
        if header != self.display_name {
            if let Some(note) = &placement.note {
                tracing::info!("{note}");
            }
            self.display_name = header;
        }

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

        // The TEB (Thread Environment Block) of the world the dump presents,
        // on the segment that world reaches it through.
        set_teb_base(
            engine,
            self.minidump_loader.get_architecture(),
            self.minidump_loader.get_teb_address()?,
        );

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
        let base = StackConfig::preferred_top();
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
    /// An x86 dump's TEB goes in FS, an x86-64 dump's in GS, and the other
    /// segment is left alone (task PEB-TEB64 fix round 1, M6).
    #[test]
    fn the_teb_goes_on_the_segment_of_the_dumps_world() {
        let new = || {
            Engine::new_memory(
                remu64::EngineMode::Mode64,
                CowMemory::new(remu64::OwnedMemory::new()),
            )
        };
        let mut engine = new();
        set_teb_base(&mut engine, rdex::ProcessArchitecture::X86, 0x0037_6000);
        assert_eq!(engine.cpu.segments.fs.base, 0x0037_6000);
        assert_eq!(engine.cpu.segments.gs.base, 0);
        let mut engine = new();
        set_teb_base(&mut engine, rdex::ProcessArchitecture::X64, 0x7ff7_0000);
        assert_eq!(engine.cpu.segments.gs.base, 0x7ff7_0000);
        assert_eq!(engine.cpu.segments.fs.base, 0);
    }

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

    /// Wave 6 task BAND, fix round 1: `map_placed_stack` moves a stack down
    /// past a page the process holds under the preferred top, and leaves it
    /// exactly at the top when nothing is there.
    #[test]
    fn map_placed_stack_moves_past_what_the_dump_holds_under_the_preferred_top() {
        let (preferred, size) = (StackConfig::preferred_top(), StackConfig::default().size);
        let taken = preferred - 0x8_0000;
        let mut engine = engine_holding(&[taken]);
        let top = map_placed_stack(&mut engine, &X64Only, preferred, size)
            .expect("there is room under the dump's page");
        assert_eq!(
            top, taken,
            "the stack must sit directly under the page the dump holds"
        );
        assert!(engine.memory.is_mapped(top - size));

        let mut engine = engine_holding(&[]);
        let top = map_placed_stack(&mut engine, &X64Only, preferred, size).unwrap();
        assert_eq!(top, preferred);
    }

    /// An engine over a "dump" that holds one page at each of `pages`.
    fn engine_holding(pages: &[u64]) -> Engine<CowMemory<remu64::OwnedMemory>> {
        let mut base = remu64::OwnedMemory::new();
        for &page in pages {
            base.map(page, 0x1000, remu64::Permission::READ).unwrap();
        }
        Engine::new_memory(remu64::EngineMode::Mode64, CowMemory::new(base))
    }

    fn explicit(top: u64) -> StackConfig {
        StackConfig {
            base_address: Some(top),
            ..StackConfig::default()
        }
    }

    /// **Fix round 2's red, part 1.** An explicit `base_address` is mapped
    /// exactly where it says, even where rdex keeps a band of its own the TUI
    /// never maps — `0x7FF4_0000_0000` is inside rdex's `VirtualAlloc` band,
    /// and a config that ran before wave 6 task BAND with that value must run
    /// the same way now.
    #[test]
    fn an_explicit_stack_base_is_mapped_exactly_where_the_config_puts_it() {
        let top = 0x7FF4_0000_0000;
        let stack = explicit(top);
        let mut engine = engine_holding(&[]);
        let placement = map_configured_stack(&mut engine, &X64Only, &stack)
            .unwrap_or_else(|error| panic!("an explicit base over free memory: {error:#}"));
        assert_eq!(placement.top, top);
        assert_eq!(
            placement.note, None,
            "nothing moved, so there is nothing to say"
        );
        assert!(engine.memory.is_mapped(top - stack.size));
        assert!(engine.memory.is_mapped(top - 0x1000));
    }

    /// **Fix round 2's red, part 2.** An explicit `base_address` whose stack
    /// would cover memory the dump holds is a startup error naming the
    /// configured address and what it collides with — never a stack moved out
    /// from under `registers` values the user computed from it.
    #[test]
    fn an_explicit_stack_base_over_the_dumps_memory_is_refused_naming_both() {
        let stack = explicit(StackConfig::preferred_top());
        let taken = StackConfig::preferred_top() - 0x8_0000;
        let mut engine = engine_holding(&[taken]);
        let error = map_configured_stack(&mut engine, &X64Only, &stack)
            .expect_err("the configured stack covers a page the dump holds")
            .to_string();
        let top = StackConfig::preferred_top();
        assert!(
            error.contains(&format!("{top:#x}")),
            "the refusal must name the configured base_address, but said: {error}"
        );
        assert!(
            error.contains(&format!("{taken:#x}")),
            "the refusal must name what it collides with, but said: {error}"
        );
        assert!(
            !engine.memory.is_mapped(top - stack.size),
            "a refused stack must not be mapped"
        );

        // The refusal suggests a way out it computed: the nearest free top
        // below the configured one. It is text, not applied — and it has to
        // be true, so the test maps a stack there.
        let marker = "the nearest free top below it is ";
        let suggested = error
            .split(marker)
            .nth(1)
            .and_then(|rest| {
                rest.split(|c: char| !c.is_ascii_hexdigit() && c != 'x')
                    .next()
            })
            .and_then(|hex| u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok())
            .unwrap_or_else(|| {
                panic!("the refusal must name a free top as `{marker}0x…`, but said: {error}")
            });
        assert_eq!(
            suggested, taken,
            "the nearest free top below {top:#x} is directly under the page the dump holds"
        );
        let placement = map_configured_stack(&mut engine, &X64Only, &explicit(suggested))
            .unwrap_or_else(|error| {
                panic!("the suggested top {suggested:#x} is not free: {error:#}")
            });
        assert_eq!(placement.top, suggested, "an explicit base is never moved");

        // A dump that leaves no room says so instead of suggesting anything.
        let crowded: Vec<u64> = (0x10u64..0x100).map(|index| index * 0x1000).collect();
        let mut engine = engine_holding(&crowded);
        let error = map_configured_stack(&mut engine, &X64Only, &explicit(0x10_0000))
            .expect_err("the configured stack covers pages the dump holds")
            .to_string();
        assert!(
            !error.contains(marker) && error.contains("no free top"),
            "a dump with no room below the configured top must say so rather than suggest one, but said: {error}"
        );
    }

    /// **Fix round 2's red, part 3.** An unset `base_address` over a dump that
    /// holds the preferred band is placed below it, and the placement carries
    /// a line for the header naming where the stack went, so the move is
    /// visible.
    #[test]
    fn an_unset_stack_base_is_placed_and_the_move_is_reported() {
        let stack = StackConfig::default();
        assert_eq!(stack.base_address, None);
        let taken = StackConfig::preferred_top() - 0x8_0000;
        let mut engine = engine_holding(&[taken]);
        let placement = map_configured_stack(&mut engine, &X64Only, &stack).unwrap();
        assert_eq!(placement.top, taken);
        let note = placement
            .note
            .expect("the stack moved, so the header must say where it went");
        assert!(
            note.contains(&format!("{taken:#x}")),
            "the note must name where the stack went, but said: {note}"
        );

        let mut engine = engine_holding(&[]);
        let placement = map_configured_stack(&mut engine, &X64Only, &stack).unwrap();
        assert_eq!(placement.top, StackConfig::preferred_top());
        assert_eq!(
            placement.note, None,
            "it did not move, so the header says nothing"
        );
    }

    /// A process whose one module sits at `module`, with nothing captured —
    /// so the only way to see the collision is the module list.
    struct WithModule {
        module: (u64, u64),
    }

    impl ProcessTrait for WithModule {
        fn get_module_by_name(&self, _name: &str) -> Option<rdex::ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<rdex::ModuleInfo> {
            vec![rdex::ModuleInfo {
                name: "ntdll.dll".to_string(),
                base_address: self.module.0,
                size: self.module.1,
                path: None,
            }]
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

    /// The refusal names the module a colliding region belongs to, and the
    /// way out it suggests clears the module — including a mid-page end the
    /// engine's page view alone would not see.
    #[test]
    fn a_collision_with_a_module_names_it_and_suggests_a_top_below_it() {
        // `0x7fff_e9a8_0000`, where ntdll sat on 2026-09-23, under the old
        // default top `0x7fff_f000_0000`.
        let module = (0x7FFF_E9A8_0000u64, 0x26_7800u64);
        let process = WithModule { module };
        let stack = StackConfig {
            base_address: Some(0x7FFF_E9B0_0000),
            ..StackConfig::default()
        };
        let mut engine = engine_holding(&[]);
        let error = map_configured_stack(&mut engine, &process, &stack)
            .expect_err("the configured stack covers ntdll")
            .to_string();
        assert!(error.contains("ntdll.dll"), "said: {error}");
        let suggested = format!("the nearest free top below it is {:#x};", module.0);
        assert!(
            error.contains(&suggested),
            "expected `{suggested}` in: {error}"
        );
        let placement = map_configured_stack(
            &mut engine,
            &process,
            &StackConfig {
                base_address: Some(module.0),
                ..StackConfig::default()
            },
        )
        .unwrap();
        assert_eq!(placement.top, module.0);
    }
}
