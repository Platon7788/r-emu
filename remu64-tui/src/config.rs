use anyhow::{Result, anyhow};
use notify_debouncer_full::{
    DebouncedEvent, Debouncer, RecommendedCache, new_debouncer,
    notify::{event::*, *},
};
use remu64::Register;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fs, path::Path, sync::mpsc, time::Duration};

use crate::{InstructionAction, InstructionActions};

/// Configuration for the TUI application
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Path to the minidump file
    pub minidump_path: String,

    /// Function address to execute (in hex format like "0x140001000")
    #[serde(with = "hex_string")]
    pub function_address: u64,

    /// Stack configuration
    #[serde(default)]
    pub stack: StackConfig,

    /// Initial register values (register name -> value)
    #[serde(default, with = "register_map")]
    pub registers: HashMap<Register, u64>,

    /// Instruction actions (skip, etc.) by instruction index
    #[serde(default, with = "instruction_actions_map")]
    pub instruction_actions: InstructionActions,

    /// Tracing configuration
    #[serde(default)]
    pub tracing: TracingConfig,
}

/// Stack configuration options
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackConfig {
    /// The stack's **top** (hex string like "0x7000_0000_0000"), or unset.
    ///
    /// Set: the stack is mapped at exactly `base_address - size ..
    /// base_address`, and a collision with anything the dump holds is a
    /// startup error naming the address and what it collides with — not a
    /// corrupted trace, and not a stack quietly moved out from under
    /// `registers` values computed from it. Unset: the stack is placed by
    /// `rdex` under its preferred top ([`StackConfig::preferred_top`]) and
    /// moved down past what the dump holds there, and the header says where it
    /// went when it moved. See `MinidumpSetupProvider::setup_engine`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_string_opt"
    )]
    pub base_address: Option<u64>,

    /// Stack size in bytes (hex string like "0x100000")
    #[serde(default = "StackConfig::default_stack_size", with = "hex_string")]
    pub size: u64,

    /// Initial stack pointer offset from base (hex string like "0x1000")
    #[serde(default = "StackConfig::default_initial_offset", with = "hex_string")]
    pub initial_offset: u64,
}

impl Default for StackConfig {
    fn default() -> Self {
        Self {
            base_address: None,
            size: Self::default_stack_size(),
            initial_offset: Self::default_initial_offset(),
        }
    }
}

impl StackConfig {
    /// Where the stack goes when `base_address` is unset: `rdex`'s preferred
    /// top for an x64 guest, read from it rather than restated —
    /// [`rdex::AddressSpaceLayout::stack_top`], `0x0000_7000_0000_0000` since
    /// wave 6 task BAND. The default used to be `0x7fff_f000_0000`, inside the
    /// range Windows loads 64-bit DLLs into, where `ntdll` sat on the boot of
    /// 2026-09-23, so every dump that captured it failed to start with
    /// "Memory overlap with base".
    ///
    /// A *preference*: an unset base is placed by `rdex` as close under this as
    /// the dump allows, and the header says where when it moved. An explicit
    /// `base_address` is not a preference and is never moved.
    pub fn preferred_top() -> u64 {
        rdex::AddressSpaceLayout::for_architecture(rdex::ProcessArchitecture::X64)
            .expect("the x64 layout is validated by rdex's own tests")
            .stack_top()
    }

    /// 1 MiB — what `CreateThread` reserves for a thread by default, so a
    /// traced function that overflows this stack would have overflowed on
    /// Windows too. It is the same number and the same argument as
    /// `rdex::address_space`'s `STACK_SIZE_32`.
    ///
    /// It is deliberately **not** `rdex`'s 64-bit band, which is 256 MiB
    /// (`STACK_SIZE_64`, "unchanged from the value
    /// `FunctionExecutor::setup_stack` has always passed"). `rdex` calls
    /// functions with marshalled arguments and wants room it will never need;
    /// the TUI clones this whole region into a snapshot every
    /// `snapshot_interval` instructions, so its size is paid for repeatedly.
    /// The visible consequence of the smaller choice is that a traced function
    /// recursing past 1 MiB faults here where it would not under `rdex` — which
    /// is the behaviour Windows would have given it, and is why the number is
    /// the thread default rather than the roomier one.
    fn default_stack_size() -> u64 {
        0x100000
    }

    /// One page of slack between the top of the mapping and the call site, so
    /// that a routine writing above RSP lands inside the mapping instead of
    /// faulting for a reason unrelated to the function under test. It is the
    /// `headroom` argument of [`rdex::call_site_rsp`], and it is exactly what
    /// `FunctionExecutor::CALL_SITE_HEADROOM` is in `rdex`.
    ///
    /// It does **not** have to be a multiple of 16, and that is the point of
    /// routing it through [`rdex::call_site_rsp`]: the ABI's alignment
    /// requirement is on the call site, not on this offset, and the rounding
    /// is the shared function's job rather than this default's.
    fn default_initial_offset() -> u64 {
        0x1000
    }
}

/// Instruction action configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InstructionActionConfig {
    Skip,
}

impl From<InstructionActionConfig> for InstructionAction {
    fn from(config: InstructionActionConfig) -> Self {
        match config {
            InstructionActionConfig::Skip => InstructionAction::Skip,
        }
    }
}

/// Tracing configuration options
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracingConfig {
    /// Ceiling on instructions executed per trace run.
    ///
    /// Reaches the engine as [`crate::VmConfig::max_instructions`], rebuilt
    /// from this file on every frame. Before task 88 it reached nothing at
    /// all: it parsed, defaulted, was written into the sample file and
    /// survived a save/load round trip, and the number the TUI actually ran
    /// with was a second default on a second struct.
    #[serde(
        default = "TracingConfig::default_max_instructions",
        deserialize_with = "nonzero_budget"
    )]
    pub max_instructions: usize,
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            max_instructions: Self::default_max_instructions(),
        }
    }
}

impl TracingConfig {
    fn default_max_instructions() -> usize {
        crate::DEFAULT_MAX_INSTRUCTIONS
    }
}

/// Refuse `max_instructions = 0` at the file rather than at the trace.
///
/// Zero is not "no limit": the runner compares `instruction_index >= budget`
/// before executing anything, so a budget of zero stops the run before its
/// first instruction and hands the UI a trace of length zero — which
/// `App::run_app_with_provider` then indexes at `len - 1`. A config file is
/// the wrong place to learn that by panicking, and "unlimited" is not a thing
/// this setting can express, so the refusal says what to write instead.
fn nonzero_budget<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = usize::deserialize(deserializer)?;
    if value == 0 {
        return Err(serde::de::Error::custom(
            "tracing.max_instructions must be at least 1: 0 stops the run before its first instruction rather than meaning \"no limit\". Write a large number for an effectively unbounded run",
        ));
    }
    Ok(value)
}

impl Config {
    /// Load configuration from a TOML file
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let contents = fs::read_to_string(&path)
            .map_err(|e| anyhow!("Failed to read config file {:?}: {}", path.as_ref(), e))?;

        let config: Config = toml::from_str(&contents)
            .map_err(|e| anyhow!("Failed to parse config file {:?}: {}", path.as_ref(), e))?;

        Ok(config)
    }

    /// Save configuration to a TOML file
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let contents = toml::to_string_pretty(self)
            .map_err(|e| anyhow!("Failed to serialize config: {}", e))?;

        fs::write(&path, contents)
            .map_err(|e| anyhow!("Failed to write config file {:?}: {}", path.as_ref(), e))?;

        Ok(())
    }

    /// Create a sample configuration file
    pub fn create_sample() -> Self {
        let mut registers = HashMap::new();
        registers.insert(Register::RCX, 0x289836c6200);

        let mut instruction_actions = HashMap::new();
        instruction_actions.insert(5, vec![InstructionAction::Skip]);
        instruction_actions.insert(10, vec![InstructionAction::Skip]);

        Config {
            minidump_path: "path/to/minidump.dmp".to_string(),
            function_address: 0x140001000,
            stack: StackConfig::default(),
            registers,
            instruction_actions,
            tracing: TracingConfig::default(),
        }
    }
}

/// Parse a hex string that may have 0x prefix and underscores for readability
fn parse_hex(s: &str) -> Result<u64> {
    // Remove underscores for readability
    let cleaned = s.replace('_', "");

    if let Some(hex_str) = cleaned.strip_prefix("0x") {
        u64::from_str_radix(hex_str, 16).map_err(|e| anyhow!("Invalid hex string '{}': {}", s, e))
    } else {
        u64::from_str_radix(&cleaned, 16).map_err(|e| anyhow!("Invalid hex string '{}': {}", s, e))
    }
}

/// Parse register name string to Register enum
fn parse_register_name(name: &str) -> Result<Register> {
    match name.to_uppercase().as_str() {
        "RAX" => Ok(Register::RAX),
        "RBX" => Ok(Register::RBX),
        "RCX" => Ok(Register::RCX),
        "RDX" => Ok(Register::RDX),
        "RSI" => Ok(Register::RSI),
        "RDI" => Ok(Register::RDI),
        "RSP" => Ok(Register::RSP),
        "RBP" => Ok(Register::RBP),
        "R8" => Ok(Register::R8),
        "R9" => Ok(Register::R9),
        "R10" => Ok(Register::R10),
        "R11" => Ok(Register::R11),
        "R12" => Ok(Register::R12),
        "R13" => Ok(Register::R13),
        "R14" => Ok(Register::R14),
        "R15" => Ok(Register::R15),
        "RIP" => Ok(Register::RIP),
        _ => Err(anyhow!("Unknown register name: {}", name)),
    }
}

type RecommendedDebouncer = Debouncer<RecommendedWatcher, RecommendedCache>;

/// Structure to support hot-reloading
/// Contains metadata about the config file for change detection
pub struct ConfigLoader {
    config_path: std::path::PathBuf,
    pub(crate) config: Config,
    /// File watcher for hot-reload capability
    #[allow(unused)]
    watcher: Option<RecommendedDebouncer>,
    /// Channel to receive file change events
    change_receiver: Option<
        mpsc::Receiver<Result<Vec<DebouncedEvent>, Vec<notify_debouncer_full::notify::Error>>>,
    >,
}

impl ConfigLoader {
    /// Load the config once and start watching for edits to it.
    ///
    /// # The watcher is on the directory, not the file
    ///
    /// Deliberately, and it is the difference between hot-reload working and
    /// appearing to work. Editors do not modify a config file in place — they
    /// write a temporary file and rename it over the original — so the inode a
    /// file watch was installed on is the one that gets unlinked, and the watch
    /// goes quiet after the first save. Watching the parent directory
    /// non-recursively survives that, at the cost of hearing about every other
    /// file in it; [`check_watcher_changes`](Self::check_watcher_changes)
    /// filters by canonicalised path for exactly that reason.
    ///
    /// The 50 ms debounce is what makes a rename-over look like one event
    /// rather than the create/modify/remove burst it actually is.
    ///
    /// # Errors
    ///
    /// The config failing to parse, or the parent directory being unwatchable.
    /// Both are reported rather than degraded into a loader that silently never
    /// reloads.
    ///
    /// # Panics
    ///
    /// If `config_path` has no parent at all — an empty path, or a bare root
    /// such as `C:\`. A bare relative filename is not that case: `"cfg.toml"`
    /// has the *empty* parent, which reaches the watcher and comes back as an
    /// error instead.
    pub fn new<P: AsRef<Path>>(config_path: P) -> Result<Self> {
        let config_path = config_path.as_ref().to_path_buf();
        let config = Config::load_from_file(&config_path)?;

        let (tx, rx) = mpsc::channel();
        let mut watcher = new_debouncer(Duration::from_millis(50), None, tx)?;

        watcher
            .watch(config_path.parent().unwrap(), RecursiveMode::NonRecursive)
            .map_err(|e| anyhow!("Failed to watch config file {:?}: {}", config_path, e))?;

        Ok(Self {
            config_path,
            config,
            watcher: Some(watcher),
            change_receiver: Some(rx),
        })
    }

    /// Force reload the config
    pub fn reload(&mut self) -> Result<()> {
        self.config = Config::load_from_file(&self.config_path)?;
        Ok(())
    }

    /// Check for config changes via file watcher (non-blocking)
    pub fn check_watcher_changes(&mut self) -> Result<bool> {
        if let Some(ref receiver) = self.change_receiver {
            // Check for any pending file events (non-blocking)
            match receiver.try_recv() {
                Ok(Ok(events)) => {
                    if events.iter().any(|e| {
                        matches!(
                            e.kind,
                            EventKind::Modify(_)
                                | EventKind::Access(AccessKind::Close(AccessMode::Write))
                        ) && e
                            .paths
                            .iter()
                            .any(|p| p.canonicalize().ok() == self.config_path.canonicalize().ok())
                    }) {
                        match self.reload() {
                            Ok(()) => {
                                tracing::info!("Config file reloaded successfully");
                                return Ok(true);
                            }
                            Err(e) => {
                                tracing::warn!("Failed to reload config: {}", e);
                                return Err(e);
                            }
                        }
                    }
                }
                Ok(Err(errors)) => {
                    for err in errors {
                        tracing::warn!("File watcher error: {}", err);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    tracing::warn!("File watcher channel disconnected");
                    return Err(anyhow!("File watcher channel disconnected"));
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hex() {
        assert_eq!(parse_hex("0x1000").unwrap(), 0x1000);
        assert_eq!(parse_hex("1000").unwrap(), 0x1000);
        assert_eq!(parse_hex("0x7fff_f000_0000").unwrap(), 0x7fff_f000_0000);
        assert_eq!(parse_hex("0x140001000").unwrap(), 0x140001000);
    }

    /// Wave 6 task BAND, fix round 1: the default stack top is `rdex`'s
    /// preferred 64-bit stack top, not the `0x7fff_f000_0000` this crate used
    /// to map at — which is inside the range Windows loads 64-bit DLLs into
    /// (`0x7FF8_0000_0000..0x8000_0000_0000`), and held `ntdll` on the boot of
    /// 2026-09-23.
    /// Fix round 2: an absent `base_address` and a written one are different
    /// instructions, so the file has to keep them apart — unset parses to
    /// `None` (placed), set parses to exactly the address written (mapped
    /// there), and a round trip keeps both as they were.
    #[test]
    fn an_unset_stack_base_and_an_explicit_one_parse_apart() {
        let unset: StackConfig = toml::from_str("size = \"0x100000\"").unwrap();
        assert_eq!(unset.base_address, None);
        let explicit: StackConfig =
            toml::from_str("base_address = \"0x7ff4_0000_0000\"\nsize = \"0x100000\"").unwrap();
        assert_eq!(explicit.base_address, Some(0x7ff4_0000_0000));
        for stack in [unset, explicit] {
            let text = toml::to_string(&stack).unwrap();
            let again: StackConfig = toml::from_str(&text).unwrap();
            assert_eq!(again.base_address, stack.base_address, "{text}");
        }
    }

    #[test]
    fn the_default_stack_top_is_rdexs_and_outside_the_dll_range() {
        let rdex_top = rdex::AddressSpaceLayout::for_architecture(rdex::ProcessArchitecture::X64)
            .unwrap()
            .stack_top();
        let top = StackConfig::preferred_top();
        assert_eq!(
            top, rdex_top,
            "the TUI's default stack top is a second opinion about where rdex puts the stack"
        );
        assert!(
            top <= 0x7FF6_0000_0000,
            "the default stack top {top:#x} is inside the range Windows loads 64-bit images into"
        );
    }

    #[test]
    fn test_parse_register_name() {
        assert_eq!(parse_register_name("RAX").unwrap(), Register::RAX);
        assert_eq!(parse_register_name("rax").unwrap(), Register::RAX);
        assert_eq!(parse_register_name("RCX").unwrap(), Register::RCX);
        assert!(parse_register_name("INVALID").is_err());
    }

    #[test]
    fn test_config_serialization() {
        let config = Config::create_sample();
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed_config: Config = toml::from_str(&toml_str).unwrap();

        assert_eq!(config.minidump_path, parsed_config.minidump_path);
        assert_eq!(config.function_address, parsed_config.function_address);
        assert_eq!(config.stack.base_address, parsed_config.stack.base_address);
    }
}

/// Custom deserializer for hex strings
mod hex_string {
    use super::parse_hex;
    use anyhow::Result;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex_str: String = String::deserialize(deserializer)?;
        parse_hex(&hex_str).map_err(serde::de::Error::custom)
    }

    pub fn serialize<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        format!("0x{:x}", value).serialize(serializer)
    }
}

/// [`hex_string`] for an optional value: absent stays absent (`None`), and a
/// present string is parsed exactly as a required one is.
mod hex_string_opt {
    use super::parse_hex;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<String>::deserialize(deserializer)?
            .map(|hex| parse_hex(&hex).map_err(serde::de::Error::custom))
            .transpose()
    }

    pub fn serialize<S>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(value) => serializer.serialize_str(&format!("0x{value:x}")),
            None => serializer.serialize_none(),
        }
    }
}

/// Custom deserializer for register map (string keys to Register enum)
mod register_map {
    use super::{parse_hex, parse_register_name};
    use remu64::Register;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::HashMap;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<HashMap<Register, u64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let string_map: HashMap<String, String> = HashMap::deserialize(deserializer)?;
        let mut register_map = HashMap::new();

        for (reg_name, value_str) in string_map {
            let register = parse_register_name(&reg_name).map_err(serde::de::Error::custom)?;
            let value = parse_hex(&value_str).map_err(serde::de::Error::custom)?;
            register_map.insert(register, value);
        }

        Ok(register_map)
    }

    pub fn serialize<S>(map: &HashMap<Register, u64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let string_map: HashMap<String, String> = map
            .iter()
            .map(|(reg, value)| (format!("{:?}", reg), format!("0x{:x}", value)))
            .collect();
        string_map.serialize(serializer)
    }
}

/// Custom deserializer for instruction actions map
mod instruction_actions_map {
    use super::*;
    use super::{InstructionAction, InstructionActionConfig};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::HashMap;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<InstructionActions, D::Error>
    where
        D: Deserializer<'de>,
    {
        let string_map: HashMap<String, Vec<InstructionActionConfig>> =
            HashMap::deserialize(deserializer)?;
        let mut actions = HashMap::new();

        for (index_str, config_actions) in string_map {
            let index: usize = index_str.parse().map_err(|e| {
                serde::de::Error::custom(format!(
                    "Invalid instruction index '{}': {}",
                    index_str, e
                ))
            })?;

            let runtime_actions: Vec<InstructionAction> = config_actions
                .into_iter()
                .map(|config| config.into())
                .collect();

            if !runtime_actions.is_empty() {
                actions.insert(index, runtime_actions);
            }
        }

        Ok(actions)
    }

    pub fn serialize<S>(map: &InstructionActions, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let toml_map: HashMap<String, Vec<HashMap<String, String>>> = map
            .iter()
            .map(|(index, actions)| {
                let action_objects: Vec<HashMap<String, String>> = actions
                    .iter()
                    .map(|action| {
                        let mut obj = HashMap::new();
                        obj.insert(
                            "type".to_string(),
                            match action {
                                InstructionAction::Skip => "skip".to_string(),
                            },
                        );
                        obj
                    })
                    .collect();
                (index.to_string(), action_objects)
            })
            .collect();

        toml_map.serialize(serializer)
    }
}
