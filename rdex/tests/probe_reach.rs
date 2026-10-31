//! R21 S7: strict system reach ratchet; offline four-column measurement.
//! RDEX_REQUIRE_PROBE_REACH=1 forbids a capability skip. Offline corpus
//! records are separate, never read by the gate, and never written in a corpus.
mod host_files;
#[cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]
mod pe_fixture;

const STRICT: &str = "RDEX_REQUIRE_PROBE_REACH";
const REACH_FUNCTIONS_PER_IMAGE: usize = 400;
// 2026-10-24: sized after the median of three host-locked gate measurements.
const REACH_GATE_FUNCTIONS_PER_IMAGE: usize = 400;
fn stride(len: usize, limit: usize) -> Vec<usize> {
    let count = len.min(limit);
    (0..count).map(|i| i * len / count).collect()
}
fn floor(measured: f64) -> f64 {
    28.0f64.max(measured - 3.0)
}
fn unavailable(reason: &str) {
    assert!(
        std::env::var(STRICT).as_deref() != Ok("1"),
        "{STRICT}=1: {reason}"
    );
    eprintln!("skipping probe reach: {reason}");
}
#[cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]
mod symbol_store;
#[cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]
mod measurement {
    use super::*;
    use rdex::crt_helpers::{CrtHelperOptions, crt_helpers};
    use rdex::function_map::Evidence;
    use rdex::function_probe::*;
    use rdex::{FunctionMap, ParsedImage, PeImage, PeProcess};
    use remu64::memory::MemoryTrait;
    use serde_json::{Value, json};
    use std::{
        collections::{BTreeMap, BTreeSet},
        path::{Path, PathBuf},
        time::Instant,
    };

    const X86_UNJUDGED_CAP_PERCENT: u64 = 15;
    const X64_UNJUDGED_CAP_PERCENT: u64 = 1;

    fn measured_date() -> String {
        if let Ok(date) = std::env::var("RDEX_PROBE_REACH_TEST_DATE") {
            assert!(
                date.len() == 10
                    && date.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 {
                        b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }),
                "test date must be YYYY-MM-DD"
            );
            return date;
        }
        let days = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            / 86400) as i64;
        let z = days + 719468;
        let era = z.div_euclid(146097);
        let doe = z.rem_euclid(146097);
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        format!("{year:04}-{month:02}-{day:02}")
    }
    #[derive(Default, Clone)]
    struct Counts {
        endings: BTreeMap<String, u64>,
        refusals: BTreeMap<String, u64>,
        engine_reasons: BTreeMap<String, u64>,
        engine_sites: BTreeSet<String>,
        typed_reasons: BTreeMap<String, u64>,
        frame_errors: u64,
        saved_unjudged: u64,
        pop_unjudged: u64,
        contracts: u64,
        nested: u64,
        saved_checked: u64,
        saved_mismatch: u64,
        pop_checked: u64,
        pop_mismatch: u64,
        details: BTreeSet<String>,
    }
    fn ending_name(ending: &ProbeEnding) -> &'static str {
        match ending {
            ProbeEnding::Returned => "Returned",
            ProbeEnding::StoppedAtUnmodelledImport { .. } => "StoppedAtUnmodelledImport",
            ProbeEnding::StoppedAtUnboundSlot { .. } => "StoppedAtUnboundSlot",
            ProbeEnding::StackOutOfRange { .. } => "StackOutOfRange",
            ProbeEnding::UnmappedAccess { .. } => "UnmappedAccess",
            ProbeEnding::StepLimit { .. } => "StepLimit",
            ProbeEnding::WorkLimit { .. } => "WorkLimit",
            ProbeEnding::FastFail { .. } => "FastFail",
            ProbeEnding::GuestException { .. } => "GuestException",
            ProbeEnding::EnvironmentRefused { .. } => "EnvironmentRefused",
            ProbeEnding::EngineStopped { .. } => "EngineStopped",
            ProbeEnding::ShimRefused { .. } => "ShimRefused",
            ProbeEnding::UnsupportedInstruction { .. } => "UnsupportedInstruction",
            _ => panic!("unaccounted new ProbeEnding"),
        }
    }
    fn refusal_name(refusal: &ProbeRefusal) -> &'static str {
        match refusal {
            ProbeRefusal::Cancelled => "Cancelled",
            ProbeRefusal::EntryNotExecutable { .. } => "EntryNotExecutable",
            ProbeRefusal::AbiNotForWidth { .. } => "AbiNotForWidth",
            ProbeRefusal::TooManyArguments { .. } => "TooManyArguments",
            ProbeRefusal::LimitAboveCeiling { .. } => "LimitAboveCeiling",
            ProbeRefusal::EnvironmentNotReady { .. } => "EnvironmentNotReady",
            ProbeRefusal::FrameSetup { .. } => "FrameSetup",
            _ => panic!("unaccounted new ProbeRefusal"),
        }
    }
    impl Counts {
        fn runs(&self) -> u64 {
            self.endings.values().sum()
        }
        fn returned(&self) -> u64 {
            *self.endings.get("Returned").unwrap_or(&0)
        }
        fn reach(&self) -> f64 {
            100.0 * self.returned() as f64 / self.runs().max(1) as f64
        }
        fn merge(&mut self, other: &Self) {
            for (k, v) in &other.endings {
                *self.endings.entry(k.clone()).or_default() += v;
            }
            for (k, v) in &other.refusals {
                *self.refusals.entry(k.clone()).or_default() += v;
            }
            for (reason, count) in &other.engine_reasons {
                *self.engine_reasons.entry(reason.clone()).or_default() += count;
            }
            self.engine_sites.extend(other.engine_sites.iter().cloned());
            for (k, v) in &other.typed_reasons {
                *self.typed_reasons.entry(k.clone()).or_default() += v;
            }
            self.frame_errors += other.frame_errors;
            self.saved_unjudged += other.saved_unjudged;
            self.pop_unjudged += other.pop_unjudged;
            self.contracts += other.contracts;
            self.nested += other.nested;
            self.saved_checked += other.saved_checked;
            self.saved_mismatch += other.saved_mismatch;
            self.pop_checked += other.pop_checked;
            self.pop_mismatch += other.pop_mismatch;
            self.details.extend(other.details.iter().cloned());
        }
        fn json(&self) -> Value {
            let mut endings = self.endings.clone();
            for name in [
                "Returned",
                "StoppedAtUnmodelledImport",
                "StoppedAtUnboundSlot",
                "StackOutOfRange",
                "UnmappedAccess",
                "StepLimit",
                "WorkLimit",
                "FastFail",
                "GuestException",
                "EnvironmentRefused",
                "EngineStopped",
                "ShimRefused",
                "UnsupportedInstruction",
            ] {
                endings.entry(name.into()).or_default();
            }
            let mut refusals = self.refusals.clone();
            for name in [
                "Cancelled",
                "EntryNotExecutable",
                "AbiNotForWidth",
                "TooManyArguments",
                "LimitAboveCeiling",
                "EnvironmentNotReady",
                "FrameSetup",
            ] {
                refusals.entry(name.into()).or_default();
            }
            json!({"runs":self.runs(),"returned":self.returned(),"reach_percent":self.reach(),"endings":endings,"refusals":refusals,"crt_contract_calls":self.contracts,"nested_runs":self.nested,"saved_checks":self.saved_checked,"saved_mismatches":self.saved_mismatch,"pop_checks":self.pop_checked,"pop_mismatches":self.pop_mismatch,"frame_errors":self.frame_errors,"saved_unjudged":self.saved_unjudged,"pop_unjudged":self.pop_unjudged,"typed_reasons":self.typed_reasons})
        }
    }
    fn cross_check(
        c: &mut Counts,
        r: &ProbeReport,
        image: &PeImage,
        start: u32,
        pdata: Option<u32>,
        next: u32,
        table: &[rdex::pe_exception::PeRuntimeFunction],
    ) {
        if r.ending != ProbeEnding::Returned {
            return;
        }
        if r.unchecked_from_step.is_some() {
            if image.is_64_bit() {
                c.saved_unjudged += 1;
            } else {
                c.pop_unjudged += 1;
            }
            return;
        }
        if image.is_64_bit() {
            let Some(entry) = table.iter().find(|e| Some(e.begin) == pdata) else {
                c.saved_unjudged += 1;
                c.details.insert(format!("{:x}: no primary pdata", start));
                return;
            };
            let facts =
                match rdex::frame_facts::frame_facts(&image.as_memory(), image.base(), entry) {
                    Ok(facts) => facts,
                    Err(error) => {
                        c.frame_errors += 1;
                        c.saved_unjudged += 1;
                        c.details
                            .insert(format!("{:x}: frame_facts: {error}", start));
                        return;
                    }
                };
            for (xmm, saves) in [(false, &facts.saved_integers), (true, &facts.saved_xmm)] {
                for saved in saves {
                    c.saved_checked += 1;
                    let n = usize::from(saved.register);
                    let good = if xmm {
                        r.regs_entry.xmm[n] == r.regs_after.xmm[n]
                            && r.reg_provenance.xmm[n] == Provenance::Run
                    } else {
                        r.regs_entry.gpr[n] == r.regs_after.gpr[n]
                            && r.reg_provenance.gpr[n] == Provenance::Run
                    };
                    if !good {
                        c.saved_mismatch += 1;
                        c.details.insert(format!(
                            "{:x}: saved {}{} changed or modelled",
                            start,
                            if xmm { "XMM" } else { "GPR" },
                            n
                        ));
                    }
                }
            }
        } else {
            let pops = ret_pops(image, start, next);
            if let Some((at, delta)) = ret_off_entry_stack(image, start, next) {
                c.pop_unjudged += 1;
                c.details.insert(format!(
                    "{:x}: the ret at {:x} is reached {} bytes from the entry's stack, so it returns into the caller's frame and pops no caller's return address; not judged",
                    start,
                    at - image.base(),
                    delta
                ));
            } else if pops.len() == 1 {
                c.pop_checked += 1;
                if r.callee_pop() != pops.first().copied().map(i64::from) {
                    c.pop_mismatch += 1;
                    c.details.insert(format!(
                        "{:x}: callee_pop {:?} != ret {:?}",
                        start,
                        r.callee_pop(),
                        pops
                    ));
                }
            } else {
                c.pop_unjudged += 1;
                c.details.insert(format!(
                    "{:x}: ret immediates {:?}; not judged",
                    start, pops
                ));
            }
        }
    }
    /// X86-FINISH: a `ret` this function's own code reaches with the stack
    /// pointer provably not where it was at entry, and how far from it
    /// (negative: below). Such a function returns through a word it pushed
    /// itself, not its caller's return address, so the bytes its run moved
    /// the stack by are not its `ret` immediate: a frame-setup helper such
    /// as MSVC's `__EH_prolog` (`push -1; push eax; push fs:[0]; ...;
    /// push eax; ret`) returns 16 bytes below. The delta is followed only
    /// through what states its own stack effect (pushes and pops, `add` or
    /// `sub` of an immediate to `esp`); a call (whose callee may pop its
    /// arguments) or any other write of `esp` (`mov`, `lea`, `leave`, ...)
    /// makes it unknown on that path, and an unknown delta judges nothing.
    fn ret_off_entry_stack(image: &PeImage, start: u32, end: u32) -> Option<(u64, i64)> {
        use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
        let mut seen = BTreeSet::new();
        let mut pending = vec![(image.base() + u64::from(start), Some(0i64))];
        let lo = image.base() + u64::from(start);
        let hi = image.base() + u64::from(end);
        while let Some((mut at, mut delta)) = pending.pop() {
            while at >= lo && at < hi && seen.len() < 16384 && seen.insert(at) {
                let mut bytes = [0; 15];
                if image.as_memory().read(at, &mut bytes).is_err() {
                    break;
                }
                let ins = Decoder::with_ip(32, &bytes, at, DecoderOptions::NONE).decode();
                if ins.is_invalid() {
                    break;
                }
                let flow = ins.flow_control();
                if flow == FlowControl::Return {
                    match delta {
                        Some(d) if d != 0 => return Some((at, d)),
                        _ => break,
                    }
                }
                // `esp` as the destination, or as either operand of an
                // exchange; reading it (`mov fs:[0], esp`) changes nothing.
                let is_esp = |n: u32| {
                    ins.op_kind(n) == OpKind::Register
                        && ins.op_register(n).full_register32() == Register::ESP
                };
                let names_esp = (ins.op_count() > 0 && is_esp(0))
                    || (matches!(
                        ins.mnemonic(),
                        Mnemonic::Xchg | Mnemonic::Xadd | Mnemonic::Cmpxchg
                    ) && (0..ins.op_count()).any(is_esp));
                delta = match (flow, ins.mnemonic()) {
                    (FlowControl::Call | FlowControl::IndirectCall, _) => None,
                    (
                        _,
                        Mnemonic::Push
                        | Mnemonic::Pop
                        | Mnemonic::Pushad
                        | Mnemonic::Popad
                        | Mnemonic::Pushfd
                        | Mnemonic::Popfd,
                    ) if !names_esp => delta.map(|d| d + i64::from(ins.stack_pointer_increment())),
                    (_, Mnemonic::Add | Mnemonic::Sub)
                        if ins.op_count() == 2
                            && ins.op0_kind() == OpKind::Register
                            && ins.op0_register() == Register::ESP
                            && ins.op1_kind() != OpKind::Register
                            && ins.op1_kind() != OpKind::Memory =>
                    {
                        let n = ins.immediate(1) as i32 as i64;
                        delta.map(|d| {
                            if ins.mnemonic() == Mnemonic::Add {
                                d + n
                            } else {
                                d - n
                            }
                        })
                    }
                    (_, Mnemonic::Leave | Mnemonic::Enter) => None,
                    _ if names_esp || ins.stack_pointer_increment() != 0 => None,
                    _ => delta,
                };
                match flow {
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::Exception => {
                        break;
                    }
                    FlowControl::UnconditionalBranch => at = ins.near_branch_target(),
                    FlowControl::ConditionalBranch => {
                        pending.push((ins.near_branch_target(), delta));
                        at = ins.next_ip();
                    }
                    _ => at = ins.next_ip(),
                }
            }
        }
        None
    }
    // Follow only this function's reachable instructions, never CALL targets.
    // Indirect tail transfers and functions with no decoded RET are listed.
    fn ret_pops(image: &PeImage, start: u32, end: u32) -> BTreeSet<u16> {
        use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind};
        let mut seen = BTreeSet::new();
        let mut pending = vec![image.base() + u64::from(start)];
        let mut pops = BTreeSet::new();
        let lo = image.base() + u64::from(start);
        let hi = image.base() + u64::from(end);
        while let Some(mut at) = pending.pop() {
            while at >= lo && at < hi && seen.len() < 16384 && seen.insert(at) {
                let mut bytes = [0; 15];
                if image.as_memory().read(at, &mut bytes).is_err() {
                    break;
                }
                let ins = Decoder::with_ip(32, &bytes, at, DecoderOptions::NONE).decode();
                if ins.is_invalid() {
                    break;
                }
                match ins.flow_control() {
                    FlowControl::Return => {
                        pops.insert(if ins.op0_kind() == OpKind::Immediate16 {
                            ins.immediate16()
                        } else {
                            0
                        });
                        break;
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::Exception => break,
                    FlowControl::UnconditionalBranch => at = ins.near_branch_target(),
                    FlowControl::ConditionalBranch => {
                        pending.push(ins.near_branch_target());
                        at = ins.next_ip();
                    }
                    _ => at = ins.next_ip(),
                }
            }
        }
        pops
    }
    fn column(scratch: bool, r22: bool) -> String {
        format!(
            "{} {}",
            if scratch { "L-scratch" } else { "L-sentinel" },
            if r22 { "+R22" } else { "-R22" }
        )
    }
    fn record_path(corpus: bool) -> PathBuf {
        if corpus {
            std::env::var_os("RDEX_PROBE_REACH_VECTRE_RECORD")
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::temp_dir().join("rdex-probe-reach-vectre.recorded"))
        } else {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/probe_reach.recorded")
        }
    }
    fn read_record(path: &Path, optional: bool) -> Option<Value> {
        match host_files::read_to_string(path) {
            Ok(text) => Some(serde_json::from_str(&text).unwrap_or_else(|error| {
                panic!("invalid reach record {}: {error}", path.display())
            })),
            Err(failure)
                if optional && failure.is_absent() && matches!(path.try_exists(), Ok(false)) =>
            {
                eprintln!(
                    "no previous optional reach record: {failure}; collecting a new measurement"
                );
                None
            }
            Err(failure) => panic!("cannot read reach record: {failure}"),
        }
    }
    #[test]
    fn record_read_preserves_failures_and_only_optional_absence_is_allowed() {
        let missing = std::env::temp_dir().join(format!(
            "rdex-reach-no-record-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert_eq!(read_record(&missing, true), None);
        let required = std::panic::catch_unwind(|| read_record(&missing, false)).unwrap_err();
        let message = required.downcast_ref::<String>().expect("string panic");
        assert!(message.contains(&missing.display().to_string()));
        assert!(message.contains("NotFound"));
        // A directory is not an absent optional record; its OS error stays fatal.
        assert!(std::panic::catch_unwind(|| read_record(&std::env::temp_dir(), true)).is_err());
        // Present but invalid data must not quietly reset the ratchet either.
        let invalid = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let error = std::panic::catch_unwind(|| read_record(&invalid, true)).unwrap_err();
        assert!(
            error
                .downcast_ref::<String>()
                .unwrap()
                .contains("invalid reach record")
        );
    }
    fn write_record(path: &Path, value: &Value) {
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(value).unwrap()),
        )
        .unwrap();
        eprintln!("wrote {}", path.display());
    }

    fn bless_enabled(strict: bool, requested: bool) -> bool {
        requested && !strict
    }
    fn record_floor(old: Option<&Value>, mode: &str) -> Result<f64, String> {
        let Some(old) = old else {
            return Ok(28.0);
        };
        if old["schema"] != 2 {
            return Err("existing reach record must declare schema 2".into());
        }
        if old["schema"] == 2 && old[mode]["baseline_reach_percent"].as_f64().is_none() {
            return Err(format!(
                "{mode}.baseline_reach_percent missing from schema-2 record"
            ));
        }
        let n = old[mode]["floor_percent"]
            .as_f64()
            .ok_or_else(|| format!("{mode}.floor_percent missing from existing record"))?;
        if !n.is_finite() || !(28.0..=100.0).contains(&n) {
            return Err("invalid recorded floor".into());
        }
        Ok(n)
    }
    fn total_reach_ratchet(section: &Value, reach: f64) -> Vec<String> {
        match section["baseline_reach_percent"].as_f64() {
            Some(baseline) if reach + 1e-9 >= baseline - 3.0 => vec![],
            baseline => vec![format!(
                "total reach {reach}% below recorded baseline {baseline:?}% minus 3 points"
            )],
        }
    }
    fn image_ratchets(old: &Value, images: &[Value]) -> Vec<String> {
        image_ratchets_resetting(old, images, &[])
    }
    /// [`image_ratchets`], except that an image `resets` names is not held
    /// to its recorded baseline's three points (X86-FINISH): only a blessing
    /// that states a reason for each reset passes one (`baseline_resets`).
    /// Its runs, a zero-return row and a missing image are still violations.
    fn image_ratchets_resetting(old: &Value, images: &[Value], resets: &[String]) -> Vec<String> {
        let mut errors = vec![];
        for image in images.iter().filter(|i| i["bucket"] == "system") {
            let reset = image["label"]
                .as_str()
                .is_some_and(|label| resets.iter().any(|r| r.eq_ignore_ascii_case(label)));
            let Some(previous) = old["images"].as_array().and_then(|rows| {
                rows.iter()
                    .find(|r| r["key"] == image["key"] && r["label"] == image["label"])
                    .or_else(|| rows.iter().find(|r| r["label"] == image["label"]))
            }) else {
                continue;
            };
            let c = &image["columns"]["L-scratch +R22"];
            let before = previous["baseline_reach_percent"]
                .as_f64()
                .filter(|v| v.is_finite() && (0.0..=100.0).contains(v));
            if c["runs"] != image["selected"]
                || before.is_none()
                || (before.is_some_and(|n| n > 0.0) && c["returned"].as_u64().unwrap_or(0) == 0)
                || (!reset
                    && c["reach_percent"].as_f64().unwrap_or(0.0) + 1e-9
                        < before.unwrap_or(100.0) - 3.0)
            {
                errors.push(format!(
                    "per-image ratchet: {} {}: runs {}, selected {}, reach {}%, recorded {:?}%",
                    image["label"],
                    image["key"],
                    c["runs"],
                    image["selected"],
                    c["reach_percent"],
                    before
                ));
            }
        }
        // A formerly measured image cannot disappear from the new row.
        if let Some(previous) = old["images"].as_array() {
            for row in previous.iter().filter(|i| i["bucket"] == "system") {
                if !images.iter().any(|i| i["label"] == row["label"]) {
                    errors.push(format!(
                        "missing recorded image {} {}",
                        row["label"], row["key"]
                    ));
                }
            }
        }
        errors
    }
    // Dated 2026-10-24: 115/877 x86 scratch returns unjudged (13.113%);
    // 59/443 plain (13.318%). 15% allows <2 points headroom. x64: 0%, cap 1%.
    fn check_coverage(label: &str, c: &Counts, require_activity: bool) -> Vec<String> {
        let mut errors = vec![];
        if c.frame_errors > 0 {
            errors.push(format!("frame_facts failed: {label}: {}", c.frame_errors));
        }
        if require_activity && label.starts_with("system ") {
            if label.contains(" x64 ") && c.saved_checked == 0 {
                errors.push(format!("no saved-register checks: {label}"));
            }
            if label.contains(" x86 ") && c.pop_checked == 0 {
                errors.push(format!("no pop checks: {label}"));
            }
            let (unjudged, cap) = if label.contains(" x64 ") {
                (c.saved_unjudged, X64_UNJUDGED_CAP_PERCENT)
            } else {
                (c.pop_unjudged, X86_UNJUDGED_CAP_PERCENT)
            };
            if unjudged * 100 > c.returned() * cap {
                errors.push(format!(
                    "unjudged cap {cap}% exceeded: {label}: {unjudged}/{}",
                    c.returned()
                ));
            }
        }
        errors
    }
    fn resolved_path(path: &Path) -> Result<PathBuf, String> {
        use std::path::Component;
        let absolute = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut normalized = PathBuf::new();
        for part in absolute.components() {
            match part {
                Component::ParentDir => {
                    normalized.pop();
                }
                Component::CurDir => {}
                p => normalized.push(p.as_os_str()),
            }
        }
        let parent = normalized
            .ancestors()
            .find(|p| p.exists())
            .ok_or("no existing parent")?;
        let canonical = parent
            .canonicalize()
            .map_err(|e| format!("{}: {e}", parent.display()))?;
        Ok(canonical.join(normalized.strip_prefix(parent).map_err(|e| e.to_string())?))
    }
    fn validate_record_destination(record: &Path, corpus: &Path) -> Result<(), String> {
        let r = resolved_path(record)?
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        let c = resolved_path(corpus)?
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if r == c || r.starts_with(&(c + "\\")) {
            Err("refusing a record path inside the read-only corpus".into())
        } else {
            Ok(())
        }
    }
    /// The images whose per-image baseline a blessing resets to what it
    /// measures (`RDEX_PROBE_REACH_RESET_IMAGE_BASELINE`, labels separated
    /// by commas) and why (`RDEX_PROBE_REACH_RESET_REASON`, required with
    /// any reset). X86-FINISH: before this the reset was read only once the
    /// measurement had no violation, and a dropped image is one, so it could
    /// never be used.
    fn reset_request(labels: Option<&str>, reason: Option<&str>) -> Result<Resets, String> {
        let labels: Vec<String> = labels
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        let reason = reason.map(str::trim).unwrap_or_default().to_owned();
        if !labels.is_empty() && reason.is_empty() {
            return Err(
                "a per-image baseline reset needs a reason: RDEX_PROBE_REACH_RESET_REASON".into(),
            );
        }
        Ok(Resets { labels, reason })
    }
    #[derive(Default)]
    struct Resets {
        labels: Vec<String>,
        reason: String,
    }
    fn blessed_system(
        mut full: Value,
        previous: Option<&Value>,
        create: bool,
        resets: &Resets,
    ) -> Result<Value, String> {
        if full["violation_count"].as_u64().unwrap_or(0) != 0 {
            return Err("refusing bless: measurement has violations".into());
        }
        if !resets.labels.is_empty() && resets.reason.trim().is_empty() {
            return Err("refusing bless: a baseline reset without a reason".into());
        }
        for label in &resets.labels {
            let measured = full["images"].as_array().is_some_and(|rows| {
                rows.iter().any(|i| {
                    i["bucket"] == "system"
                        && i["label"]
                            .as_str()
                            .is_some_and(|n| n.eq_ignore_ascii_case(label))
                })
            });
            if !measured {
                return Err(format!(
                    "refusing bless: the reset names {label}, which this measurement has no system row for"
                ));
            }
        }
        let mut reset_rows = previous
            .and_then(|old| old["baseline_resets"].as_array().cloned())
            .unwrap_or_default();
        if previous.is_none() && !create {
            return Err(
                "tracked record absent: creation requires RDEX_PROBE_REACH_CREATE_RECORD=1".into(),
            );
        }
        let images = full["images"].as_array().ok_or("missing images")?;
        if !denominator_violations(images).is_empty()
            || full["skipped"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        {
            return Err("refusing bless: denominator or skipped-image violation".into());
        }
        if previous.is_some_and(|old| {
            !image_ratchets(&old["gate"], images)
                .iter()
                .filter(|e| e.starts_with("missing recorded image"))
                .collect::<Vec<_>>()
                .is_empty()
        }) {
            return Err("refusing bless: previously recorded image absent".into());
        }
        let date = measured_date();
        let prior_floor = record_floor(previous, "gate")?;
        let old = previous.unwrap_or(&Value::Null);
        full["floor_percent"] = json!(
            full["floor_percent"]
                .as_f64()
                .expect("measured floor")
                .max(prior_floor)
        );
        for image in full["images"].as_array_mut().expect("images") {
            if image["bucket"] != "system" {
                continue;
            }
            let prior_row = old["gate"]["images"].as_array().and_then(|rows| {
                rows.iter()
                    .find(|r| r["label"] == image["label"] && r["key"] == image["key"])
                    .or_else(|| rows.iter().find(|r| r["label"] == image["label"]))
            });
            let prior = if let Some(row) = prior_row {
                let baseline = row["baseline_reach_percent"]
                    .as_f64()
                    .ok_or("missing per-image baseline_reach_percent")?;
                if row["key"] != image["key"] {
                    eprintln!(
                        "new key for {}: old key {}, old baseline {}, new measured baseline {}",
                        image["label"],
                        row["key"],
                        baseline,
                        image["columns"]["L-scratch +R22"]["reach_percent"]
                    );
                }
                if resets.labels.iter().any(|label| {
                    image["label"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case(label))
                }) && image["columns"]["L-scratch +R22"]["reach_percent"]
                    .as_f64()
                    .is_some_and(|measured| measured < baseline)
                {
                    reset_rows.push(json!({"label":image["label"],"key":image["key"],"from":baseline,"to":image["columns"]["L-scratch +R22"]["reach_percent"],"reason":resets.reason,"dated":date}));
                    0.0
                } else {
                    baseline
                }
            } else {
                0.0
            };
            image["baseline_reach_percent"] = json!(
                image["columns"]["L-scratch +R22"]["reach_percent"]
                    .as_f64()
                    .expect("measured reach")
                    .max(prior)
            );
        }
        full["baseline_reach_percent"] = json!(
            (full["floor_percent"].as_f64().expect("ratchet floor") + 3.0)
                .max(
                    old["gate"]["baseline_reach_percent"]
                        .as_f64()
                        .unwrap_or(0.0)
                )
                .max(
                    old["full"]["baseline_reach_percent"]
                        .as_f64()
                        .unwrap_or(0.0)
                )
        );
        let mut gate = full.clone();
        gate["images"] = json!(
            full["images"]
                .as_array()
                .expect("images")
                .iter()
                .filter(|i| i["bucket"] == "system")
                .map(|i| {
                    let mut image = i.clone();
                    image["columns"] = json!({"L-scratch +R22":i["columns"]["L-scratch +R22"]});
                    image
                })
                .collect::<Vec<_>>()
        );
        gate["totals"] = json!(
            full["totals"]
                .as_object()
                .expect("totals")
                .iter()
                .filter(|(k, _)| k.starts_with("system ") && k.ends_with(" L-scratch +R22"))
                .collect::<BTreeMap<_, _>>()
        );
        gate["seconds"] = Value::Null;
        gate["cost_note"] = json!("derived from full; time gate binary separately");
        let dated = |key: &str, mut content: Value| {
            let mut before = old[key].clone();
            if let Some(fields) = before.as_object_mut() {
                fields.remove("dated");
            }
            content["dated"] = if before == content && old[key]["dated"].is_string() {
                old[key]["dated"].clone()
            } else {
                json!(date)
            };
            content
        };
        Ok(
            json!({"schema":2,"full":full,"gate":gate,"gate_cost":old.get("gate_cost").cloned().unwrap_or_else(||json!({"dated":date,"status":"not measured"})),"nested_review":old.get("nested_review").cloned().unwrap_or(Value::Null),"registration_audit":old.get("registration_audit").cloned().unwrap_or_else(||json!({"unaudited":0})),"baseline_resets":reset_rows,"population":dated("population",json!({"source":"FunctionMap; x64 primary pdata, x86 all starts; deterministic stride","per_image":400})),"cross_check_caps":dated("cross_check_caps",json!({"x86_unjudged_percent":X86_UNJUDGED_CAP_PERCENT,"x64_unjudged_percent":X64_UNJUDGED_CAP_PERCENT}))}),
        )
    }
    struct Starts {
        header: String,
        commit: String,
        rows: Vec<Start>,
    }
    struct Start {
        exe: String,
        guid: String,
        age: u32,
        rva: u32,
        bits: u32,
        reached: String,
        outcome: String,
    }
    impl Start {
        fn matches(&self, path: &Path, key: &str, wide: bool) -> bool {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(&self.exe))
                && self.bits == if wide { 64 } else { 32 }
                && key.eq_ignore_ascii_case(&format!("{}{:X}", self.guid, self.age))
        }
    }
    fn parse_starts(text: &str) -> Result<Starts, String> {
        let mut lines = text.lines();
        let header = lines.next().ok_or("missing population header")?.to_owned();
        let field = |key: &str| -> Result<&str, String> {
            let mut values = header
                .split_ascii_whitespace()
                .filter_map(|word| word.strip_prefix(key));
            let value = values
                .next()
                .ok_or_else(|| format!("header requires {key}"))?;
            if values.next().is_some() {
                return Err(format!("duplicate header key {key}"));
            }
            Ok(value)
        };
        let commit = field("commit=")?;
        if !(7..=40).contains(&commit.len()) || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid commit= hash".into());
        }
        let commit = commit.to_string();
        let count = field("count=")?;
        if count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid count=".into());
        }
        let count: usize = count.parse().map_err(|_| "invalid count=")?;
        let names: Vec<_> = lines
            .next()
            .ok_or("missing column header")?
            .split('\t')
            .collect();
        let at = |name: &str| {
            names
                .iter()
                .position(|n| *n == name)
                .ok_or_else(|| format!("missing TSV column {name}"))
        };
        let cols = [
            at("exe")?,
            at("rsds_guid")?,
            at("age")?,
            at("rva")?,
            at("bits")?,
            at("local_done")?,
            at("reached")?,
            at("outcome")?,
        ];
        let mut rows = vec![];
        let mut seen = BTreeSet::new();
        for (line, text) in lines.enumerate() {
            if text.is_empty() {
                continue;
            }
            let fields: Vec<_> = text.split('\t').collect();
            if fields.len() != names.len() {
                return Err(format!("TSV row {}: wrong field count", line + 3));
            }
            let f = |n: usize| fields[cols[n]];
            if !matches!(f(5), "1" | "true" | "True") {
                return Err(format!("TSV row {} is not local_done", line + 3));
            }
            let guid: String = f(1)
                .chars()
                .filter(|c| !matches!(c, '-' | '{' | '}'))
                .collect::<String>()
                .to_uppercase();
            if guid.len() != 32 || !guid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid RSDS GUID at row {}", line + 3));
            }
            let number = |s: &str| -> Result<u32, String> {
                if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u32::from_str_radix(hex, 16)
                } else {
                    s.parse()
                }
                .map_err(|e| format!("invalid TSV number {s}: {e}"))
            };
            let row = Start {
                exe: f(0).into(),
                guid,
                age: number(f(2))?,
                rva: number(f(3))?,
                bits: number(f(4))?,
                reached: f(6).into(),
                outcome: f(7).into(),
            };
            if ![32, 64].contains(&row.bits) || row.exe.is_empty() || row.exe.contains(['/', '\\'])
            {
                return Err(format!("invalid exe/width at row {}", line + 3));
            }
            if !seen.insert((
                row.exe.to_lowercase(),
                row.guid.clone(),
                row.age,
                row.rva,
                row.bits,
            )) {
                return Err("duplicate population start".into());
            }
            rows.push(row);
        }
        if rows.len() != count {
            return Err(format!("header count {count} != {} rows", rows.len()));
        }
        Ok(Starts {
            header,
            commit,
            rows,
        })
    }
    fn population_coverage(requested: usize, matched: usize, c: &Counts) -> Value {
        assert!(matched <= requested);
        let refused: u64 = c.refusals.values().sum();
        assert_eq!(
            c.runs() + refused,
            matched as u64,
            "every matched TSV start has a verdict"
        );
        json!({"requested":requested,"matched":matched,"unmatched":requested-matched,"runs":c.runs(),"refusals":refused,"returned":c.returned(),"reach_percent_of_requested":100.0*c.returned() as f64/requested.max(1) as f64})
    }
    fn unmatched_reason(row: &Start, images: &[Value], skipped: &[Value]) -> String {
        if skipped.iter().any(|i| {
            i["label"].as_str().is_some_and(|n| {
                n.rsplit(['/', '\\'])
                    .next()
                    .is_some_and(|file| file.eq_ignore_ascii_case(&row.exe))
            })
        }) {
            return "image preparation failed; see skipped image reason".into();
        }
        if let Some(image) = images.iter().find(|i| {
            i["label"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(&row.exe))
        }) {
            return format!(
                "identity/width mismatch: image key {}, width {}; TSV key {}{:X}, bits {}",
                image["key"], image["width"], row.guid, row.age, row.bits
            );
        }
        "exe absent from corpus".into()
    }

    // This is the real blessing door: no branch is allowed to write until
    // the measurement's complete violations vector has passed.
    fn bless_if_clean(violations: &[String], write: impl FnOnce()) {
        assert!(
            violations.is_empty(),
            "refusing bless: all measurement violations must be resolved: {violations:?}"
        );
        write();
    }

    #[test]
    fn every_measurement_violation_refuses_the_real_bless_write_path() {
        for kind in [
            "cross-check mismatch",
            "engine cap",
            "nested review",
            "denominator",
        ] {
            let wrote = std::cell::Cell::new(false);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                bless_if_clean(&[kind.to_owned()], || wrote.set(true));
            }));
            assert!(result.is_err(), "{kind}");
            assert!(!wrote.get(), "{kind} wrote before refusing");
        }
        let wrote = std::cell::Cell::new(false);
        bless_if_clean(&[], || wrote.set(true));
        assert!(wrote.get());
    }

    fn registration_value(registration: &rdex::winapi::HandlerRegistration) -> Value {
        use rdex::winapi::HandlerRegistration::*;
        let jump_rva = match registration {
            ScopeFilter { jump_rva, .. } => *jump_rva,
            _ => 0,
        };
        match registration {
            Pdata {
                control_pc,
                image_base,
                function_entry,
                handler,
                language_data,
                ..
            }
            | PdataUnwind {
                control_pc,
                image_base,
                function_entry,
                handler,
                language_data,
                ..
            } => {
                json!({"kind":if matches!(registration,Pdata{..}) {"pdata"} else {"pdata-unwind"},"control_pc":control_pc,"image_base":image_base,"function_entry":function_entry,"handler":handler,"language_data":language_data})
            }
            ScopeFilter {
                control_pc,
                image_base,
                scope_table,
                index,
                begin_rva,
                end_rva,
                handler_rva,
                ..
            }
            | ScopeFinally {
                control_pc,
                image_base,
                scope_table,
                index,
                begin_rva,
                end_rva,
                handler_rva,
                ..
            } => {
                json!({"kind":if matches!(registration,ScopeFilter{..}) {"scope-filter"} else {"scope-finally"},"control_pc":control_pc,"image_base":image_base,"scope_table":scope_table,"index":index,"begin_rva":begin_rva,"end_rva":end_rva,"handler_rva":handler_rva,"jump_rva":jump_rva})
            }
            SehChain {
                frame,
                next,
                handler,
                stack_band,
                ..
            } => {
                json!({"kind":"seh-chain","frame":frame,"next":next,"handler":handler,"stack_band":stack_band})
            }
            _ => Value::Null,
        }
    }
    fn seh_registration_matches(
        image: &PeImage,
        frame: u64,
        handler: u64,
        called: u64,
        (low, high): (u64, u64),
    ) -> Option<bool> {
        if !frame.is_multiple_of(4)
            || frame < low
            || frame.checked_add(8).is_none_or(|end| end > high)
            || handler != called
        {
            return Some(false);
        }
        if image.dll_characteristics() & rdex::pe_security::IMAGE_DLLCHARACTERISTICS_NO_SEH != 0 {
            return Some(false);
        }
        let table = rdex::pe_load_config::read_se_handler_table(image).ok()?;
        if table.is_empty() {
            return None;
        }
        Some(
            handler
                .checked_sub(image.base())
                .and_then(|r| u32::try_from(r).ok())
                .is_some_and(|r| table.contains(&r)),
        )
    }
    #[test]
    fn seh_registration_file_check_rejects_wrong_handlers_no_seh_and_marks_absent_table_unaudited()
    {
        use super::pe_fixture::*;
        for (has_table, no_seh, expected) in [
            (true, false, Some(true)),
            (true, true, Some(false)),
            (false, false, None),
        ] {
            let mut data = vec![0; 16];
            data[..4].copy_from_slice(&TEXT_RVA.to_le_bytes());
            let mut fixture = Fixture::x86()
                .section(Section::text(vec![0xc3]))
                .section(Section::new(".data", DATA_RVA, 0xc0000040, data));
            if no_seh {
                fixture.dll_characteristics = 0x400;
            }
            if has_table {
                fixture = fixture.load_config(&build_load_config_blob(
                    false,
                    &LoadConfig {
                        size: 0x5c,
                        security_cookie: 0,
                        se_handler_table: (PREFERRED_BASE_32 + u64::from(DATA_RVA), 1),
                        guard_cf_check_function_pointer: 0,
                        guard_cf_function_table: (0, 0),
                        guard_flags: 0,
                    },
                ));
            }
            let p = PeProcess::from_bytes("seh-audit.dll", &fixture.build()).unwrap();
            let handler = p.image().base() + u64::from(TEXT_RVA);
            assert_eq!(
                seh_registration_matches(p.image(), 0x2008, handler, handler, (0x2000, 0x3000)),
                expected
            );
            if has_table && !no_seh {
                assert_eq!(
                    seh_registration_matches(
                        p.image(),
                        0x2008,
                        handler + 1,
                        handler + 1,
                        (0x2000, 0x3000)
                    ),
                    Some(false)
                );
            }
        }
    }
    /// X86-FINISH: the pop cross-check judges no function whose `ret` is
    /// reached off the entry's stack (SysWOW64 ucrtbase's `__EH_prolog`,
    /// whose run moves the stack 16 bytes down behind a `ret` of 0), and
    /// still judges one whose stack effect it cannot follow or that is
    /// balanced.
    #[test]
    fn a_ret_reached_off_the_entry_stack_is_not_judged_and_balanced_code_is() {
        use super::pe_fixture::*;
        let eh_prolog = [
            0x6a, 0xff, 0x50, 0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x8b, 0x44, 0x24, 0x0c, 0x64, 0x89,
            0x25, 0, 0, 0, 0, 0x89, 0x6c, 0x24, 0x0c, 0x8d, 0x6c, 0x24, 0x0c, 0x50, 0xc3,
        ];
        type Case<'a> = (&'a [u8], Option<(u64, i64)>);
        let cases: [Case; 6] = [
            (&eh_prolog, Some((0x1e, -16))),
            // sub esp, 8; ret
            (&[0x83, 0xec, 0x08, 0xc3], Some((3, -8))),
            // push ebx; push esi; pop esi; pop ebx; ret 8
            (&[0x53, 0x56, 0x5e, 0x5b, 0xc2, 0x08, 0x00], None),
            // sub esp, 8; add esp, 8; ret
            (&[0x83, 0xec, 0x08, 0x83, 0xc4, 0x08, 0xc3], None),
            // push 1; call $+5; ret: the callee may pop its argument
            (&[0x6a, 0x01, 0xe8, 0, 0, 0, 0, 0xc3], None),
            // push ebp; mov ebp, esp; sub esp, 8; mov esp, ebp; pop ebp; ret
            (
                &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x08, 0x8b, 0xe5, 0x5d, 0xc3],
                None,
            ),
        ];
        for (code, expected) in cases {
            let fixture = Fixture::x86().section(Section::text(code.to_vec()));
            let p = PeProcess::from_bytes("ret-stack.dll", &fixture.build()).unwrap();
            let base = p.image().base() + u64::from(TEXT_RVA);
            assert_eq!(
                ret_off_entry_stack(p.image(), TEXT_RVA, TEXT_RVA + code.len() as u32),
                expected.map(|(at, delta)| (base + at, delta)),
                "{code:02x?}"
            );
        }
    }
    fn file_scope_table(image: &PeImage, control_pc: u64) -> Option<u64> {
        let pc = control_pc.checked_sub(image.base())?;
        let table = rdex::pe_exception::read_pe_exception_directory(image).ok()?;
        let entry = table
            .iter()
            .find(|entry| u64::from(entry.begin) <= pc && pc < u64::from(entry.end))?;
        let mem = image.as_memory();
        let mut unwind = entry.unwind_info;
        for _ in 0..32 {
            if unwind & 1 != 0 {
                unwind = mem
                    .read_u32(image.base() + u64::from(unwind & !1) + 8)
                    .ok()?;
            }
            let info =
                rdex::pe_exception::read_unwind_info_typed(&mem, image.base(), unwind).ok()?;
            if let Some(chain) = info.chained {
                unwind = chain.unwind_info;
                continue;
            }
            return info
                .language_data_rva
                .map(|rva| image.base() + u64::from(rva));
        }
        None
    }

    #[derive(Clone)]
    struct ScopeWitness {
        control_pc: u64,
        image_base: u64,
        scope_table: u64,
        index: u32,
        begin: u32,
        end: u32,
        handler: u32,
        jump: u32,
        called: u64,
    }
    fn scope_matches_file(witness: &ScopeWitness, image: &PeImage) -> Option<bool> {
        if witness.image_base != image.base()
            || file_scope_table(image, witness.control_pc) != Some(witness.scope_table)
        {
            return Some(false);
        }
        let table =
            rdex::pe_exception::read_scope_table(&image.as_memory(), witness.scope_table).ok()?;
        let Some(scope) = table.entries.get(witness.index as usize) else {
            return Some(false);
        };
        let site = witness.control_pc.checked_sub(image.base())?;
        Some(
            u64::from(scope.begin) <= site
                && site < u64::from(scope.end)
                && witness.called == image.base() + u64::from(scope.handler)
                && (witness.begin, witness.end, witness.handler, witness.jump)
                    == (scope.begin, scope.end, scope.handler, scope.jump_target),
        )
    }
    fn registration_matches(h: &rdex::winapi::ProbeHandlerRun, image: &PeImage) -> Option<bool> {
        use rdex::winapi::HandlerRegistration::*;
        let registration = h.registration.as_ref()?;
        let jump_rva = match registration {
            ScopeFilter { jump_rva, .. } => *jump_rva,
            _ => 0,
        };
        let declared_base = match registration {
            ScopeFilter { image_base, .. }
            | ScopeFinally { image_base, .. }
            | Pdata { image_base, .. }
            | PdataUnwind { image_base, .. } => *image_base,
            _ => image.base(),
        };
        if declared_base != image.base() {
            return Some(false);
        }
        let mem = image.as_memory();
        Some(match *registration {
            ScopeFilter {
                control_pc,
                image_base,
                scope_table,
                index,
                begin_rva,
                end_rva,
                handler_rva,
                ..
            }
            | ScopeFinally {
                control_pc,
                image_base,
                scope_table,
                index,
                begin_rva,
                end_rva,
                handler_rva,
                ..
            } => {
                return scope_matches_file(
                    &ScopeWitness {
                        control_pc,
                        image_base,
                        scope_table,
                        index,
                        begin: begin_rva,
                        end: end_rva,
                        handler: handler_rva,
                        jump: jump_rva,
                        called: h.handler,
                    },
                    image,
                );
            }
            SehChain {
                frame,
                next: _,
                handler,
                stack_band: (low, high),
                ..
            } => {
                return seh_registration_matches(image, frame, handler, h.handler, (low, high));
            }
            Pdata {
                control_pc,
                image_base,
                function_entry,
                handler,
                language_data,
                ..
            }
            | PdataUnwind {
                control_pc,
                image_base,
                function_entry,
                handler,
                language_data,
                ..
            } => {
                let begin = mem.read_u32(function_entry).ok()?;
                let end = mem.read_u32(function_entry + 4).ok()?;
                let mut unwind = mem.read_u32(function_entry + 8).ok()?;
                let pc = control_pc.checked_sub(image_base)?;
                if pc < u64::from(begin) || pc >= u64::from(end) || h.handler != handler {
                    return Some(false);
                }
                let table = rdex::pe_exception::read_pe_exception_directory(image).ok()?;
                if !table
                    .iter()
                    .any(|e| e.begin == begin && e.end == end && e.unwind_info == unwind)
                {
                    return Some(false);
                }
                for _ in 0..32 {
                    if unwind & 1 != 0 {
                        unwind = mem.read_u32(image_base + u64::from(unwind & !1) + 8).ok()?;
                    }
                    let info = rdex::pe_exception::read_unwind_info_typed(&mem, image_base, unwind)
                        .ok()?;
                    if let Some(chain) = info.chained {
                        unwind = chain.unwind_info;
                        continue;
                    }
                    let required = if matches!(registration, Pdata { .. }) {
                        rdex::pe_exception::UNW_FLAG_EHANDLER
                    } else {
                        rdex::pe_exception::UNW_FLAG_UHANDLER
                    };
                    return Some(
                        info.flags & required != 0
                            && info.handler_rva.map(|r| image_base + u64::from(r))
                                == Some(h.handler)
                            && info.language_data_rva.map(|r| image_base + u64::from(r))
                                == language_data,
                    );
                }
                false
            }
            _ => return None,
        })
    }
    fn fault_instruction(image: &PeImage, at: u64) -> Option<String> {
        let mut bytes = [0; 15];
        image.as_memory().read(at, &mut bytes).ok()?;
        let ins = iced_x86::Decoder::with_ip(
            if image.is_64_bit() { 64 } else { 32 },
            &bytes,
            at,
            iced_x86::DecoderOptions::NONE,
        )
        .decode();
        Some(format!("{ins:?}"))
    }
    fn nested_record(
        label: &str,
        key: &str,
        width: &str,
        start: u32,
        r: &ProbeReport,
        image: &PeImage,
    ) -> Value {
        let handlers: Vec<_> = r.handler_runs.iter().map(|h| {
            json!({"code":h.code,"flags":h.flags,"information":h.information,"fault":h.fault,"instruction":fault_instruction(image,h.fault),"handler":h.handler,"depth":h.depth,"role":format!("{:?}",h.role),"registration":h.registration.as_ref().map(registration_value),"metadata_matches":registration_matches(h,image),"returned":h.returned,"resumed":h.resumed,"failed":h.failed})
        }).collect();
        json!({"label":label,"key":key,"width":width,"rva":start,"ending":ending_name(&r.ending),"ending_detail":format!("{:?}",r.ending),"tier":format!("{:?}",r.ending_tier()),"handlers":handlers,"handler_runs_truncated":r.handler_runs_truncated,"steps":r.steps,"unchecked":r.unchecked_from_step,"registers_entry":format!("{:?}",r.regs_entry),"registers_after":format!("{:?}",r.regs_after),"provenance":format!("{:?}",r.reg_provenance),"writes":format!("{:?}",r.writes),"findings":format!("{:?}",r.findings),"calls":format!("{:?}",r.calls)})
    }
    fn registration_ratchet(record: &Value, nested: &[Value]) -> Vec<String> {
        let mut wrong = 0u64;
        let mut unaudited = 0u64;
        let mut checked = 0u64;
        for run in nested {
            unaudited += run["handler_runs_truncated"].as_u64().unwrap_or(0);
            if let Some(handlers) = run["handlers"].as_array() {
                if handlers.is_empty() {
                    unaudited += 1;
                }
                for handler in handlers {
                    match handler["metadata_matches"].as_bool() {
                        Some(true) => checked += 1,
                        Some(false) => wrong += 1,
                        None => unaudited += 1,
                    }
                }
            } else {
                unaudited += 1;
            }
        }
        eprintln!("registration audit: {checked} OK, {unaudited} unaudited, {wrong} wrong");
        let mut errors = vec![];
        if wrong != 0 {
            errors.push(format!(
                "registration check: {wrong} handler registrations disagree with the file"
            ));
        }
        match record["unaudited"].as_u64() {
            Some(limit) if unaudited <= limit => {}
            Some(limit) => errors.push(format!(
                "registration check: {unaudited} unaudited, above recorded {limit}"
            )),
            None => errors.push("registration check: recorded unaudited count missing".into()),
        }
        errors
    }

    #[test]
    fn scope_audit_uses_the_files_pdata_language_data_and_rejects_a_matching_forged_table() {
        use super::pe_fixture::*;
        let mut data = vec![0; 0x100];
        data[0] = 9;
        data[4..8].copy_from_slice(&0x1100u32.to_le_bytes());
        let table: Vec<u8> = [1u32, 0x1000, 0x1010, 0x1200, 0x1040]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        data[8..8 + table.len()].copy_from_slice(&table);
        data[0x40..0x40 + table.len()].copy_from_slice(&table);
        let file = Fixture::x64()
            .section(Section::text(vec![0xc3; 0x300]))
            .section(Section::new(".xdata", 0x3000, 0x40000040, data))
            .exception_directory(0x4000, &build_exception_blob(&[(0x1000, 0x1010, 0x3000)]))
            .build();
        let process = PeProcess::from_bytes("scope-audit.dll", &file).unwrap();
        let image = process.image();
        let good = ScopeWitness {
            control_pc: image.base() + 0x1001,
            image_base: image.base(),
            scope_table: image.base() + 0x3008,
            index: 0,
            begin: 0x1000,
            end: 0x1010,
            handler: 0x1200,
            jump: 0x1040,
            called: image.base() + 0x1200,
        };
        assert_eq!(scope_matches_file(&good, image), Some(true));
        let mut forged = good.clone();
        forged.scope_table = image.base() + 0x3040;
        assert_eq!(
            scope_matches_file(&forged, image),
            Some(false),
            "matching words in an unrelated table are not registration evidence"
        );
        let mut wrong = good.clone();
        wrong.image_base += 0x1000;
        assert_eq!(scope_matches_file(&wrong, image), Some(false));
        let mut wrong = good.clone();
        wrong.control_pc = image.base() + 0x1010;
        assert_eq!(scope_matches_file(&wrong, image), Some(false));
    }

    #[test]
    fn registration_gate_fails_wrong_unaudited_missing_or_truncated_evidence() {
        let record = json!({"unaudited":0});
        let good = json!({"handlers":[{"metadata_matches":true}],"handler_runs_truncated":0});
        assert!(registration_ratchet(&record, std::slice::from_ref(&good)).is_empty());
        for evidence in [
            json!({"handlers":[{"metadata_matches":false}]}),
            json!({"handlers":[{"metadata_matches":null}]}),
            json!({"handlers":[]}),
            json!({"handlers":[{"metadata_matches":true}],"handler_runs_truncated":1}),
        ] {
            assert!(!registration_ratchet(&record, &[evidence]).is_empty());
        }
        assert!(!registration_ratchet(&Value::Null, &[good]).is_empty());
    }

    fn nested_ratchet(review: &Value, nested: &[Value], runs: u64) -> Vec<String> {
        let coherent = (|| {
            let nested = review["nested_runs"].as_u64()?;
            let total = review["total_runs"].as_u64()?;
            let sampled = review["sampled"].as_u64()?;
            let ok = review["ok"].as_u64()?;
            let wrong = review["wrong"].as_u64()?;
            let unclear = review["unclear"].as_u64()?;
            let date = review["date"].as_str()?;
            Some(
                total > 0
                    && nested <= total
                    && sampled > 0
                    && sampled <= nested
                    && ok.checked_add(wrong)?.checked_add(unclear)? == sampled
                    && wrong == 0
                    && unclear == 0
                    && date.len() == 10
                    && date.bytes().enumerate().all(|(i, b)| {
                        if i == 4 || i == 7 {
                            b == b'-'
                        } else {
                            b.is_ascii_digit()
                        }
                    })
                    && (review["percent"].as_f64()? - 100.0 * nested as f64 / total as f64).abs()
                        < 1e-9,
            )
        })()
        .unwrap_or(false);
        if !coherent {
            return vec![
                "new nested review required: review counts, date or verdicts incomplete".into(),
            ];
        }
        let Some(percent) = review["percent"]
            .as_f64()
            .filter(|n| n.is_finite() && (0.0..=100.0).contains(n))
        else {
            return vec!["new nested review required: recorded review missing or invalid".into()];
        };
        let Some(endings) = review["endings"].as_array() else {
            return vec!["new nested review required: ending list missing".into()];
        };
        let mut errors = vec![];
        if 100.0 * nested.len() as f64 / runs.max(1) as f64 > percent + 1.0 + 1e-9 {
            errors.push(
                "new nested review required: reviewed percentage exceeded by more than 1 point"
                    .into(),
            );
        }
        let unknown: BTreeSet<_> = nested
            .iter()
            .filter_map(|n| n["ending"].as_str())
            .filter(|kind| !endings.iter().any(|e| e == kind))
            .collect();
        for ending in unknown {
            errors.push(format!(
                "new nested review required: previously unreviewed ending {ending}"
            ));
        }
        errors
    }
    fn denominator_violations(images: &[Value]) -> Vec<String> {
        images
            .iter()
            .filter(|r| r["bucket"] == "system")
            .filter_map(|row| {
                let c = &row["columns"]["L-scratch +R22"];
                (row["selected"].as_u64().unwrap_or(0) == 0 || c["runs"] != row["selected"]).then(
                    || {
                        format!(
                            "denominator: {} {}: runs {} != nonzero selected {}",
                            row["label"], row["key"], c["runs"], row["selected"]
                        )
                    },
                )
            })
            .collect()
    }
    #[test]
    fn ratchets_denominators_activity_and_bless_are_falsifiable() {
        let old = json!({"schema":2,"gate_cost":{"median_seconds":7.5},"gate":{"floor_percent":33.8,"baseline_reach_percent":36.8,"images":[{"label":"a","key":"old","bucket":"system","baseline_reach_percent":50.0,"columns":{"L-scratch +R22":{"reach_percent":50.0}}}]}});
        assert_eq!(record_floor(Some(&old), "gate").unwrap(), 33.8); // unknown DLL keys do not participate
        assert!(record_floor(Some(&json!({"gate":{}})), "gate").is_err());
        assert!(record_floor(Some(&json!({})), "gate").is_err());
        assert!(record_floor(Some(&Value::Null), "gate").is_err());
        assert_eq!(record_floor(None, "gate").unwrap(), 28.0);
        let image = json!({"label":"a","key":"old","bucket":"system","selected":100,"columns":{"L-scratch +R22":{"runs":100,"returned":46,"reach_percent":46.9}}});
        assert_eq!(
            image_ratchets(&old["gate"], std::slice::from_ref(&image)).len(),
            1
        );
        let mut missing = image.clone();
        missing["columns"]["L-scratch +R22"]["runs"] = json!(99);
        assert!(!image_ratchets(&old["gate"], &[missing]).is_empty());
        let mut unknown = image.clone();
        unknown["key"] = json!("new-build");
        unknown["columns"]["L-scratch +R22"]["runs"] = json!(99);
        assert!(!denominator_violations(&[unknown]).is_empty());
        let mut c = Counts::default();
        assert!(!check_coverage("system x64 L-scratch +R22", &c, true).is_empty());
        assert!(!check_coverage("system x86 L-scratch +R22", &c, true).is_empty());
        c.frame_errors = 1;
        assert!(!check_coverage("vectre x64 L-scratch +R22", &c, false).is_empty());
        c.frame_errors = 0;
        c.pop_checked = 1;
        c.pop_unjudged = 16;
        c.endings.insert("Returned".into(), 100);
        assert!(!check_coverage("system x86 L-scratch +R22", &c, true).is_empty());
        assert!(!bless_enabled(true, true));
        assert!(bless_enabled(false, true));
        let full = json!({"floor_percent":34.0,"images":[image],"totals":{},"seconds":123});
        let blessed = blessed_system(full, Some(&old), false, &Resets::default()).unwrap();
        assert_eq!(blessed["gate"]["floor_percent"], 34.0);
        assert_eq!(blessed["full"]["floor_percent"], 34.0);
        assert!(blessed.get("selection").is_none());
        assert_eq!(blessed["gate"]["images"][0]["baseline_reach_percent"], 50.0);
        assert!(
            !image_ratchets(
                &blessed["gate"],
                blessed["gate"]["images"].as_array().unwrap()
            )
            .is_empty()
        );
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(validate_record_destination(&dir.join("tests/../new.recorded"), dir).is_err());
        assert!(
            validate_record_destination(&std::env::temp_dir().join("outside.recorded"), dir)
                .is_ok()
        );
    }
    /// X86-FINISH: a per-image drop is waived only for the images a
    /// blessing names with a reason, the new baseline is what was measured,
    /// and the record keeps the reset (from, to, reason); a reset without a
    /// reason or naming an image the measurement has no row for is refused.
    #[test]
    fn a_baseline_reset_needs_a_reason_waives_only_its_image_and_is_recorded() {
        let mut old = json!({"schema":2,"gate":{"floor_percent":33.8,"baseline_reach_percent":36.8,"images":[{"label":"a","key":"k","bucket":"system","baseline_reach_percent":50.0},{"label":"b","key":"k","bucket":"system","baseline_reach_percent":50.0}]}});
        old["full"] = old["gate"].clone();
        let row = |label: &str, reach: f64| json!({"label":label,"key":"k","bucket":"system","selected":400,"columns":{"L-scratch +R22":{"runs":400,"returned":(reach * 4.0) as u64,"reach_percent":reach}}});
        let images = [row("a", 40.0), row("b", 40.0)];
        assert_eq!(image_ratchets(&old["gate"], &images).len(), 2);
        let only_a = vec!["A".to_owned()];
        let left = image_ratchets_resetting(&old["gate"], &images, &only_a);
        assert_eq!(left.len(), 1);
        assert!(left[0].contains("\"b\""), "{left:?}");
        // A reset waives the three points, not a row that returned nothing.
        let mut silent = row("a", 0.0);
        silent["columns"]["L-scratch +R22"]["returned"] = json!(0);
        let silent_errors =
            image_ratchets_resetting(&old["gate"], &[silent, row("b", 49.0)], &only_a);
        assert_eq!(silent_errors.len(), 1, "{silent_errors:?}");
        assert!(silent_errors[0].contains(r#""a""#), "{silent_errors:?}");
        assert!(reset_request(Some("a"), None).is_err());
        assert!(reset_request(Some("a"), Some("  ")).is_err());
        assert!(reset_request(None, None).unwrap().labels.is_empty());
        let resets = reset_request(Some(" a , "), Some("population doubled")).unwrap();
        assert_eq!(resets.labels, ["a"]);
        let full = json!({"floor_percent":34.0,"images":[row("a", 40.0), row("b", 49.0)],"totals":{},"skipped":[]});
        let blessed = blessed_system(full.clone(), Some(&old), false, &resets).unwrap();
        assert_eq!(blessed["gate"]["images"][0]["baseline_reach_percent"], 40.0);
        assert_eq!(blessed["gate"]["images"][1]["baseline_reach_percent"], 50.0);
        let recorded = blessed["baseline_resets"].as_array().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0]["label"], "a");
        assert_eq!(recorded[0]["from"], 50.0);
        assert_eq!(recorded[0]["to"], 40.0);
        assert_eq!(recorded[0]["reason"], "population doubled");
        let unreasoned = Resets {
            labels: vec!["a".into()],
            reason: String::new(),
        };
        assert!(blessed_system(full.clone(), Some(&old), false, &unreasoned).is_err());
        let unknown = reset_request(Some("c"), Some("why")).unwrap();
        assert!(blessed_system(full, Some(&old), false, &unknown).is_err());
    }
    #[test]
    fn missing_baselines_creation_rotation_skips_and_nested_review_fail_closed() {
        let mut old = json!({"schema":2,"gate":{"floor_percent":33.8,"baseline_reach_percent":36.8,"images":[{"label":"a","key":"old","bucket":"system","baseline_reach_percent":50.0}]},"gate_cost":{"median_seconds":7.5}});
        let image = json!({"label":"a","key":"new","bucket":"system","selected":100,"columns":{"L-scratch +R22":{"runs":100,"returned":48,"reach_percent":48.0}}});
        let full = json!({"floor_percent":34.0,"images":[image.clone()],"totals":{},"skipped":[]});
        old["population"] = json!({"dated":"2001-01-01","source":"FunctionMap; x64 primary pdata, x86 all starts; deterministic stride","per_image":400});
        old["cross_check_caps"] =
            json!({"dated":"2001-01-01","x86_unjudged_percent":15,"x64_unjudged_percent":1});
        assert!(blessed_system(full.clone(), None, false, &Resets::default()).is_err());
        assert!(blessed_system(full.clone(), None, true, &Resets::default()).is_ok());
        let blessed = blessed_system(full.clone(), Some(&old), false, &Resets::default()).unwrap();
        assert_eq!(blessed["gate"]["images"][0]["baseline_reach_percent"], 50.0);
        assert_eq!(blessed["gate_cost"], old["gate_cost"]);
        assert_eq!(blessed["population"]["dated"], "2001-01-01");
        assert_eq!(blessed["cross_check_caps"]["dated"], "2001-01-01");
        for kind in [
            "saved-register mismatch",
            "pop mismatch",
            "cap",
            "nested ratchet",
            "denominator",
        ] {
            let mut invalid = full.clone();
            invalid["violation_count"] = json!(1);
            assert!(
                blessed_system(invalid, Some(&old), false, &Resets::default()).is_err(),
                "bless must reject {kind}"
            );
        }
        let mut no_schema = old.clone();
        no_schema.as_object_mut().unwrap().remove("schema");
        assert!(record_floor(Some(&no_schema), "gate").is_err());
        assert!(total_reach_ratchet(&json!({"baseline_reach_percent":40.0}), 37.0).is_empty());
        assert!(
            !total_reach_ratchet(
                &json!({"floor_percent":28.0,"baseline_reach_percent":40.0}),
                36.99
            )
            .is_empty()
        );
        let mut higher = old.clone();
        higher["gate"]["baseline_reach_percent"] = json!(40.0);
        let retained =
            blessed_system(full.clone(), Some(&higher), false, &Resets::default()).unwrap();
        assert_eq!(retained["gate"]["baseline_reach_percent"], 40.0);
        assert_eq!(retained["full"]["baseline_reach_percent"], 40.0);
        let mut broken = full.clone();
        broken["skipped"] = json!([{"label":"a"}]);
        assert!(blessed_system(broken, Some(&old), false, &Resets::default()).is_err());
        let mut broken = full.clone();
        broken["images"][0]["columns"]["L-scratch +R22"]["runs"] = json!(99);
        assert!(blessed_system(broken, Some(&old), false, &Resets::default()).is_err());
        let mut zero = image.clone();
        zero["columns"]["L-scratch +R22"]["returned"] = json!(0);
        assert!(!image_ratchets(&old["gate"], &[zero]).is_empty());
        old["gate"]["images"][0]
            .as_object_mut()
            .unwrap()
            .remove("baseline_reach_percent");
        assert!(!image_ratchets(&old["gate"], &[image]).is_empty());
        old["gate"]
            .as_object_mut()
            .unwrap()
            .remove("baseline_reach_percent");
        assert!(record_floor(Some(&old), "gate").is_err());
        let review = json!({"date":"2000-01-01","nested_runs":6,"total_runs":100,"sampled":6,"ok":6,"wrong":0,"unclear":0,"percent":6.0,"endings":["Returned"]});
        let rows = vec![json!({"ending":"Returned"}); 7];
        assert!(nested_ratchet(&review, &rows, 100).is_empty());
        assert!(!nested_ratchet(&review, &rows, 99).is_empty());
        assert!(!nested_ratchet(&review, &[json!({"ending":"GuestException"})], 100).is_empty());
        assert!(!nested_ratchet(&Value::Null, &[], 100).is_empty());
        assert!(
            parse_starts(
                "# abcdef123 0\nexe\trsds_guid\tage\trva\tbits\tlocal_done\treached\toutcome\n"
            )
            .is_err()
        );
        let row = Start {
            exe: "A.exe".into(),
            guid: String::new(),
            age: 1,
            rva: 0,
            bits: 32,
            reached: String::new(),
            outcome: String::new(),
        };
        assert!(
            unmatched_reason(&row, &[], &[json!({"label":"C:/path/a.EXE"})])
                .contains("preparation failed")
        );
        assert!(
            !unmatched_reason(&row, &[], &[json!({"label":"C:/path/notA.exe"})])
                .contains("preparation failed")
        );
    }
    #[test]
    fn population_tsv_preserves_header_exact_starts_and_verdicts() {
        let text = "# VectRE commit=abcdef123456 count=2\nexe\trsds_guid\tage\trva\tbits\tlocal_done\treached\toutcome\textra\na.exe\t00112233-4455-6677-8899-aabbccddeeff\t1\t0x1010\t64\t1\ttrue\treturned\tx\nb.exe\t00112233445566778899aabbccddeeff\t2\t4096\t32\ttrue\tfalse\tfault\ty\n";
        let parsed = parse_starts(text).unwrap();
        assert_eq!(parsed.header, text.lines().next().unwrap());
        assert_eq!(parsed.commit, "abcdef123456");
        assert_eq!(parsed.rows.len(), 2);
        assert_eq!(parsed.rows[0].rva, 0x1010);
        assert_eq!(parsed.rows[1].rva, 4096);
        assert_eq!(parsed.rows[0].reached, "true");
        assert_eq!(parsed.rows[1].outcome, "fault");
        assert!(parsed.rows[0].matches(
            Path::new("a.exe"),
            "00112233445566778899AABBCCDDEEFF1",
            true
        ));
        assert!(!parsed.rows[0].matches(
            Path::new("a.exe"),
            "00112233445566778899AABBCCDDEEFF2",
            true
        ));
        assert!(parse_starts(&text.replace("count=2", "count=3")).is_err());
        assert!(parse_starts(&text.replace("\t1\ttrue\treturned", "\t0\ttrue\treturned")).is_err());
        assert!(parse_starts(&text.replace("\t64\t", "\t16\t")).is_err());
        let mut c = Counts::default();
        c.endings.insert("Returned".into(), 1);
        assert_eq!(
            population_coverage(2, 1, &c)["reach_percent_of_requested"],
            50.0
        );
        c.refusals.insert("EnvironmentNotReady".into(), 1);
        assert_eq!(
            population_coverage(2, 2, &c)["reach_percent_of_requested"],
            50.0
        );
        assert_eq!(population_coverage(2, 2, &c)["refusals"], 1);
    }
    fn prepared_or_skip<T, E: std::fmt::Display>(
        label: &str,
        stage: &str,
        result: Result<T, E>,
        skipped: &mut Vec<Value>,
    ) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                skipped.push(
                    json!({"label":label,"stage":stage,"reason":format!("{stage}: {error}")}),
                );
                None
            }
        }
    }
    #[test]
    fn metadata_failures_are_listed_and_skip_the_image() {
        let mut skipped = vec![];
        for stage in ["RSDS", "exception directory", "crt_helpers"] {
            assert!(
                prepared_or_skip::<(), _>("broken.dll", stage, Err("malformed"), &mut skipped)
                    .is_none()
            );
        }
        assert_eq!(skipped.len(), 3);
        assert!(
            skipped.iter().all(|v| v["label"] == "broken.dll"
                && v["reason"].as_str().unwrap().contains("malformed"))
        );
        assert_eq!(
            prepared_or_skip::<_, String>("good.dll", "RSDS", Ok(12), &mut skipped),
            Some(12)
        );
    }
    pub fn run() {
        let started = Instant::now();
        let offline = std::env::var(STRICT).as_deref() != Ok("1")
            && std::env::var("RDEX_PROBE_REACH_OFFLINE").as_deref() == Ok("1");
        // Gate deliberately never reads corpus variables, even if inherited.
        let corpus = if offline {
            std::env::var_os("RDEX_PROBE_REACH_VECTRE_CORPUS").map(PathBuf::from)
        } else {
            None
        };
        let limit = if offline {
            std::env::var("RDEX_PROBE_REACH_PER_IMAGE")
                .ok()
                .map(|v| v.parse::<usize>().expect("positive per-image count"))
                .unwrap_or(REACH_FUNCTIONS_PER_IMAGE)
        } else {
            REACH_GATE_FUNCTIONS_PER_IMAGE
        };
        assert!(limit > 0 && limit <= REACH_FUNCTIONS_PER_IMAGE);
        let mut paths: Vec<PathBuf> = if let Some(dir) = &corpus {
            let mut paths: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")))
                .collect();
            paths.sort();
            assert!(!paths.is_empty(), "no corpus exe");
            for p in &paths {
                assert!(
                    p.with_extension("pdb").is_file(),
                    "corpus exe lacks adjacent pdb: {}",
                    p.display()
                );
            }
            paths
        } else {
            symbol_store::GATE_IMAGES
                .iter()
                .map(PathBuf::from)
                .collect()
        };
        if offline && let Ok(names) = std::env::var("RDEX_PROBE_REACH_IMAGES") {
            let wanted: Vec<_> = names.split(',').map(str::trim).collect();
            paths.retain(|p| {
                wanted.iter().any(|name| {
                    p.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(name)
                        || p.to_string_lossy().eq_ignore_ascii_case(name)
                })
            });
        }
        assert!(!paths.is_empty(), "no selected images");
        let record_file = record_path(corpus.is_some());
        let strict = std::env::var(STRICT).as_deref() == Ok("1");
        let bless = bless_enabled(
            strict,
            std::env::var("RDEX_PROBE_REACH_BLESS").as_deref() == Ok("1"),
        );
        let create_record = std::env::var("RDEX_PROBE_REACH_CREATE_RECORD").as_deref() == Ok("1");
        let resets = if bless {
            reset_request(
                std::env::var("RDEX_PROBE_REACH_RESET_IMAGE_BASELINE")
                    .ok()
                    .as_deref(),
                std::env::var("RDEX_PROBE_REACH_RESET_REASON")
                    .ok()
                    .as_deref(),
            )
            .unwrap_or_else(|e| panic!("{e}"))
        } else {
            Resets::default()
        };
        let optional_record = corpus.is_some() || (bless && create_record);
        if let Some(dir) = &corpus {
            validate_record_destination(&record_file, dir).expect("record must be outside corpus");
        }
        let previous_record = read_record(&record_file, optional_record);
        let old = previous_record.as_ref().unwrap_or(&Value::Null);
        let starts = if let Some(path) = offline
            .then(|| std::env::var_os("RDEX_PROBE_REACH_STARTS"))
            .flatten()
        {
            assert!(corpus.is_some(), "starts requires a corpus");
            let text = host_files::read_to_string(Path::new(&path))
                .unwrap_or_else(|e| panic!("starts: {e}"));
            Some(parse_starts(&text).expect("valid VectRE population TSV"))
        } else {
            None
        };
        let mut start_results = vec![];
        let mut matched_starts = BTreeSet::new();
        let filtered = offline && std::env::var_os("RDEX_PROBE_REACH_IMAGES").is_some();
        let mode = if filtered {
            "selection"
        } else if offline {
            "full"
        } else {
            "gate"
        };
        eprintln!(
            "Image | width | L-scratch -R22 | L-scratch +R22 | L-sentinel -R22 | L-sentinel +R22 (returned/runs, reach%, CRT calls)"
        );
        let mut images = vec![];
        let mut totals: BTreeMap<String, Counts> = BTreeMap::new();
        let mut primary = Counts::default();
        let mut nested_records = vec![];
        let mut skipped = vec![];
        let mut user_widths = BTreeSet::new();
        for path in paths {
            let process = match PeProcess::open(&path) {
                Ok(process) => process,
                Err(e) => {
                    skipped.push(
                        json!({"label":path.file_name().unwrap_or_default().to_string_lossy(),"stage":"open","reason":format!("open: {e:#}")}),
                    );
                    continue;
                }
            };
            let image = process.image();
            // Native and EFI/boot images are outside the Windows user-mode DLL floor.
            let kernel = matches!(image.subsystem(), 1 | 10..=14 | 16);
            if !offline && kernel {
                continue;
            }
            let bucket = if corpus.is_some() {
                "vectre"
            } else if kernel {
                "kernel"
            } else {
                "system"
            };
            let wide = image.is_64_bit();
            let width = if wide { "x64" } else { "x86" };
            let label = if corpus.is_some() {
                path.file_name().unwrap().to_string_lossy().into_owned()
            } else {
                format!(
                    "{}/{}",
                    path.parent()
                        .unwrap()
                        .file_name()
                        .unwrap()
                        .to_string_lossy(),
                    path.file_name().unwrap().to_string_lossy()
                )
            };
            let Some((_, key)) =
                prepared_or_skip(&label, "RSDS", symbol_store::pdb_key(image), &mut skipped)
            else {
                continue;
            };
            let known = old[mode]["images"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|v| v["key"] == key && v["label"] == label));
            if !known {
                eprintln!(
                    "unknown RSDS: {label} {key}; enforcing build-independent floor/cap; bless: $env:RDEX_PROBE_REACH_BLESS='1'; cargo xtask probe-reach (offline rebuilds full + gate; unset BLESS then run strict gate)"
                );
            }
            let parsed = ParsedImage::new(image);
            // Task X86-REVIEWFIX (adversarial review Medium 5), offline only:
            // RDEX_PROBE_REACH_POPULATION=without-x86-discovery draws the
            // population from the map without x86 discovery, FACTS 29's, so
            // the sample a reset replaced is measured with today's probe.
            let facts_29_population = offline
                && std::env::var("RDEX_PROBE_REACH_POPULATION").as_deref()
                    == Ok("without-x86-discovery");
            let map = if facts_29_population {
                FunctionMap::of_parsed_with(
                    &parsed,
                    None,
                    &rdex::function_map::FunctionMapOptions::new().without_x86_discovery(),
                )
                .expect("no probe")
            } else {
                FunctionMap::of_parsed(&parsed, None)
            };
            let Some(table) = prepared_or_skip(
                &label,
                "exception directory",
                rdex::pe_exception::read_pe_exception_directory(image),
                &mut skipped,
            ) else {
                continue;
            };
            let functions: Vec<_> = map
                .functions()
                .iter()
                .filter(|f| {
                    !wide
                        || f.evidence
                            .iter()
                            .any(|e| matches!(e, Evidence::Pdata { .. }))
                })
                .collect();
            let exported: Vec<_> = starts
                .as_ref()
                .map(|starts| {
                    starts
                        .rows
                        .iter()
                        .enumerate()
                        .filter(|(_, row)| row.matches(&path, &key, wide))
                        .collect()
                })
                .unwrap_or_default();
            let function_starts: Vec<u32> = if starts.is_some() {
                exported.iter().map(|(_, row)| row.rva).collect()
            } else {
                functions.iter().map(|f| f.start).collect()
            };
            let selected = if starts.is_some() {
                (0..function_starts.len()).collect()
            } else {
                stride(function_starts.len(), limit)
            };
            let Some(helpers) = prepared_or_skip(
                &label,
                "crt_helpers",
                crt_helpers(&parsed, &map, &CrtHelperOptions::new()),
                &mut skipped,
            ) else {
                continue;
            };
            let mut columns = BTreeMap::new();
            let mut environment = ProbeEnvironment::new(&process, image);
            for (scratch, r22) in if offline {
                vec![(true, false), (true, true), (false, false), (false, true)]
            } else {
                vec![(true, true)]
            } {
                let mut c = Counts::default();
                for &index in &selected {
                    let start = function_starts[index];
                    let f = map.functions().iter().find(|f| f.start == start);
                    let pdata = f
                        .and_then(|f| {
                            f.evidence.iter().find_map(|e| {
                                if let Evidence::Pdata { begin, .. } = e {
                                    Some(*begin)
                                } else {
                                    None
                                }
                            })
                        })
                        .or_else(|| table.iter().find(|e| e.begin == start).map(|e| e.begin));
                    let next = map
                        .functions()
                        .iter()
                        .filter(|f| f.start > start)
                        .map(|f| f.start)
                        .min()
                        .unwrap_or(image.size_of_image() as u32);
                    let mut input = ProbeInput::new(
                        image.base() + u64::from(start),
                        if wide {
                            ProbeAbi::Win64
                        } else {
                            ProbeAbi::Stdcall
                        },
                    )
                    .with_args(vec![ProbeArg::Sentinel; 4]);
                    input.sentinels.kind = if scratch {
                        SentinelKind::ScratchPointers
                    } else {
                        SentinelKind::Plain
                    };
                    input.unmodelled = UnmodelledPolicy::Stop;
                    if r22 {
                        input.crt_helpers = Some(&helpers);
                    }
                    let result = match &mut environment {
                        Ok(env) => probe_function(env, &input),
                        Err(e) => Err(e.clone()),
                    };
                    if let Some((row_index, row)) = exported.get(index) {
                        matched_starts.insert(*row_index);
                        start_results.push(json!({"row":row_index,"exe":row.exe,"rva":row.rva,"bits":row.bits,"column":column(scratch,r22),"vectre_reached":row.reached,"vectre_outcome":row.outcome,"rdex":result.as_ref().map(|r| ending_name(&r.ending)).unwrap_or_else(|e| refusal_name(e))}));
                    }
                    match result {
                        Err(e) => {
                            *c.refusals.entry(refusal_name(&e).into()).or_default() += 1;
                        }
                        Ok(r) => {
                            *c.endings.entry(ending_name(&r.ending).into()).or_default() += 1;
                            if let ProbeEnding::EngineStopped { at, reason, .. } = &r.ending {
                                *c.typed_reasons
                                    .entry(format!("EngineStopped:{:?}", reason.kind))
                                    .or_default() += 1;
                                *c.engine_reasons.entry(reason.message.clone()).or_default() += 1;
                                c.engine_sites.insert(format!(
                                    "entry={:x}, at={at:x}: {}",
                                    start, reason.message
                                ));
                            }
                            if let ProbeEnding::ShimRefused { api, reason, .. } = &r.ending {
                                *c.typed_reasons
                                    .entry(format!("{api}:{reason:?}"))
                                    .or_default() += 1;
                            }
                            if r.guest_handler_dispatches > 0
                                && scratch
                                && r22
                                && !kernel
                                && corpus.is_none()
                            {
                                nested_records
                                    .push(nested_record(&label, &key, width, start, &r, image));
                            }
                            // Findings are uncapped; the public call log is capped.
                            c.contracts += r
                                .findings
                                .entries
                                .iter()
                                .filter(|f| f.code == "PE0342")
                                .count() as u64;
                            c.nested += u64::from(r.guest_handler_dispatches > 0);
                            cross_check(&mut c, &r, image, start, pdata, next, &table);
                        }
                    }
                }
                let col = column(scratch, r22);
                eprintln!(
                    "{bucket} {label} {width} {col}: {} / {} = {:.3}%, contracts={}, nested={}, endings={:?}, refusals={:?}, saves={}/{}, pops={}/{}",
                    c.returned(),
                    c.runs(),
                    c.reach(),
                    c.contracts,
                    c.nested,
                    c.endings,
                    c.refusals,
                    c.saved_mismatch,
                    c.saved_checked,
                    c.pop_mismatch,
                    c.pop_checked
                );
                for (reason, count) in &c.engine_reasons {
                    eprintln!("  PE0343 {label} {col} count={count}: {reason}");
                }
                for site in &c.engine_sites {
                    eprintln!("  PE0343 site {label} {col}: {site}");
                }
                for detail in &c.details {
                    eprintln!("  cross-check {label} {detail}");
                }
                totals
                    .entry(format!("{bucket} {width} {col}"))
                    .or_default()
                    .merge(&c);
                totals
                    .entry(format!("{bucket} combined {col}"))
                    .or_default()
                    .merge(&c);
                if scratch && r22 && !kernel {
                    primary.merge(&c);
                    user_widths.insert(width);
                }
                columns.insert(col, c.json());
            }
            let cells: Vec<_> = [(true, false), (true, true), (false, false), (false, true)]
                .iter()
                .map(|&(scratch, r22)| {
                    columns
                        .get(&column(scratch, r22))
                        .map(|v| {
                            format!(
                                "{}/{}, {:.3}%, CRT={}",
                                v["returned"],
                                v["runs"],
                                v["reach_percent"].as_f64().unwrap(),
                                v["crt_contract_calls"]
                            )
                        })
                        .unwrap_or_else(|| "unmeasured".into())
                })
                .collect();
            eprintln!("TABLE {label} | {width} | {}", cells.join(" | "));
            images.push(json!({"label":label,"key":key,"width":width,"bucket":bucket,"functions":functions.len(),"selected":selected.len(),"columns":columns}));
        }
        for row in &skipped {
            eprintln!("SKIPPED IMAGE: {row}");
        }
        for (label, c) in &totals {
            eprintln!(
                "TOTAL {label}: {} / {} = {:.3}%, contracts={}, nested={}, endings={:?}, refusals={:?}",
                c.returned(),
                c.runs(),
                c.reach(),
                c.contracts,
                c.nested,
                c.endings,
                c.refusals
            );
        }
        let seconds = started.elapsed().as_secs_f64();
        eprintln!("probe reach binary body: {seconds:.6}s, per-image={limit}");
        let mut violations = vec![];
        if corpus.is_none() && !filtered {
            if primary.runs() == 0 {
                violations.push("no user-mode runs".into());
            }
            if !offline && user_widths.len() != 2 {
                violations.push("gate must measure both widths".into());
            }
            let ratchet = record_floor(previous_record.as_ref(), mode)
                .expect("existing reach record must contain floor_percent");
            violations.extend(image_ratchets_resetting(
                &old[mode],
                &images,
                &resets.labels,
            ));
            violations.extend(denominator_violations(&images));
            for row in &skipped {
                violations.push(format!(
                    "skipped image: {} ({})",
                    row["label"], row["stage"]
                ));
            }
            if primary.reach() + 1e-9 < ratchet {
                violations.push(format!(
                    "falsifier 1: reach {:.3}% below floor {ratchet:.3}% (never lower 28%)",
                    primary.reach()
                ));
            }
            let stopped = *primary.endings.get("EngineStopped").unwrap_or(&0);
            if stopped * 100 > primary.runs() {
                violations.push(format!(
                    "PE0343 cap exceeded: {stopped}/{} = {:.3}% > 1%",
                    primary.runs(),
                    100.0 * stopped as f64 / primary.runs() as f64
                ));
            }
            violations.extend(nested_ratchet(
                &old["nested_review"],
                &nested_records,
                primary.runs(),
            ));
            violations.extend(registration_ratchet(
                &old["registration_audit"],
                &nested_records,
            ));
            violations.extend(total_reach_ratchet(&old[mode], primary.reach()));
        }
        for (label, c) in totals.iter().filter(|(name, _)| !name.contains("combined")) {
            violations.extend(check_coverage(label, c, corpus.is_none() && !filtered));
            if c.saved_mismatch > 0 {
                violations.push(format!(
                    "cross-check (a): {label}: {} mismatches",
                    c.saved_mismatch
                ));
            }
            if c.pop_mismatch > 0 {
                violations.push(format!(
                    "cross-check (b): {label}: {} mismatches",
                    c.pop_mismatch
                ));
            }
        }
        let mut value = json!({"per_image":limit,"violation_count":violations.len(),"engine_stopped_cap_percent":1,"seconds":seconds,"primary_reach_percent":primary.reach(),"floor_percent":if corpus.is_none() {Some(floor(primary.reach()))} else {None},"images":images,"skipped":if corpus.is_some(){skipped.clone()}else{skipped.iter().map(|row|json!({"label":row["label"],"stage":row["stage"]})).collect::<Vec<_>>()},"population_label":starts.as_ref().map(|s| format!("VectRE population @{}",s.commit)).unwrap_or_else(|| if corpus.is_some() { "rdex FunctionMap population, not comparable to the consumer's own population".into() } else { "rdex FunctionMap system population".into() }),"population_header":starts.as_ref().map(|s| &s.header),"population_counts":starts.as_ref().map(|s|json!({"requested":s.rows.len(),"matched":matched_starts.len(),"unmatched":s.rows.len()-matched_starts.len()})),"per_start_verdicts":if starts.is_some(){Some(&start_results)}else{None},"unmatched_starts":starts.as_ref().map(|s| s.rows.iter().enumerate().filter(|(i,_)| !matched_starts.contains(i)).map(|(i,row)| json!({"row":i,"exe":row.exe,"rva":row.rva,"reason":unmatched_reason(row,&images,&skipped)})).collect::<Vec<_>>()),"totals":totals.iter().map(|(k,v)|(k.clone(),v.json())).collect::<BTreeMap<_,_>>()});
        if let Some(starts) = &starts {
            let mut coverage = BTreeMap::new();
            for (name, c) in totals
                .iter()
                .filter(|(name, _)| name.starts_with("vectre combined "))
            {
                let summary = population_coverage(starts.rows.len(), matched_starts.len(), c);
                eprintln!("COMMON POPULATION @{} {name}: {summary}", starts.commit);
                coverage.insert(name, summary);
            }
            value["common_population_coverage"] = json!(coverage);
        }
        if offline {
            write_record(
                &std::env::temp_dir().join("rdex-probe-reach-measurement.json"),
                &value,
            );
        }
        if !nested_records.is_empty() {
            write_record(
                &std::env::temp_dir().join("rdex-probe-nested-runs.json"),
                &json!(nested_records),
            );
        }
        if starts.is_some() {
            write_record(
                &std::env::temp_dir().join("rdex-probe-start-verdicts.json"),
                &json!({"header":starts.as_ref().map(|s| &s.header),"results":start_results}),
            );
        }
        if bless {
            bless_if_clean(&violations, || {
                if corpus.is_some() {
                    write_record(&record_file, &json!({"schema":2,"full":value}));
                } else if filtered || limit != REACH_GATE_FUNCTIONS_PER_IMAGE {
                    write_record(
                        &std::env::temp_dir().join("rdex-probe-reach-selection.recorded"),
                        &value,
                    );
                } else {
                    assert!(
                        offline,
                        "tracked blessing must be an offline full measurement"
                    );
                    write_record(
                        &record_file,
                        &blessed_system(value, previous_record.as_ref(), create_record, &resets)
                            .expect("safe tracked blessing"),
                    );
                }
            });
        }
        for violation in &violations {
            eprintln!("REVIEW REQUIRED: {violation}");
        }
        assert!(
            violations.is_empty(),
            "probe reach violations:\n{}",
            violations.join("\n")
        );
    }
}
#[test]
fn measured_reach_floor_cap_and_frame_cross_checks() {
    let runners: &[fn()] = &[
        #[cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]
        measurement::run,
    ];
    if let Some(run) = runners.first() {
        run()
    } else {
        unavailable("requires Windows x86-64 and oracle")
    }
}
#[test]
fn stride_is_deterministic_unique_and_uses_the_whole_population() {
    assert!(stride(0, REACH_GATE_FUNCTIONS_PER_IMAGE).is_empty());
    assert_eq!(stride(10, 3), vec![0, 3, 6]);
    assert_eq!(stride(3, REACH_FUNCTIONS_PER_IMAGE), vec![0, 1, 2]);
    assert!(stride(0, 400).is_empty());
    let sample = stride(10001, 400);
    assert_eq!(sample.len(), 400);
    assert_eq!(
        sample
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        400
    );
    assert_eq!(sample[399], 399 * 10001 / 400);
    assert_eq!(floor(27.0), 28.0);
    assert_eq!(floor(50.0), 47.0);
}
