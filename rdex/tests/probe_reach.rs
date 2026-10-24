//! R21 S7: strict system reach ratchet; offline four-column measurement.
//! RDEX_REQUIRE_PROBE_REACH=1 forbids a capability skip. Offline corpus
//! records are separate, never read by the gate, and never written in a corpus.
mod host_files;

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
        if r.ending != ProbeEnding::Returned || r.unchecked_from_step.is_some() {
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
            if pops.len() == 1 {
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
        let n = old[mode]["floor_percent"]
            .as_f64()
            .ok_or_else(|| format!("{mode}.floor_percent missing from existing record"))?;
        if !n.is_finite() || !(28.0..=100.0).contains(&n) {
            return Err("invalid recorded floor".into());
        }
        Ok(n)
    }
    fn image_ratchets(old: &Value, images: &[Value]) -> Vec<String> {
        let mut errors = vec![];
        for image in images.iter().filter(|i| i["bucket"] == "system") {
            let Some(previous) = old["images"].as_array().and_then(|rows| {
                rows.iter()
                    .find(|r| r["key"] == image["key"] && r["label"] == image["label"])
            }) else {
                continue;
            };
            let c = &image["columns"]["L-scratch +R22"];
            let before = previous["baseline_reach_percent"]
                .as_f64()
                .or_else(|| previous["columns"]["L-scratch +R22"]["reach_percent"].as_f64());
            if c["runs"] != image["selected"]
                || before.is_none()
                || c["reach_percent"].as_f64().unwrap_or(0.0) + 1e-9 < before.unwrap_or(100.0) - 3.0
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
                (c.saved_unjudged, 1)
            } else {
                (c.pop_unjudged, 15)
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
    fn blessed_system(mut full: Value, previous: Option<&Value>) -> Value {
        let prior_floor = record_floor(previous, "gate").expect("previous gate floor");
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
            let previous = old["gate"]["images"].as_array().and_then(|rows| {
                rows.iter()
                    .find(|r| r["label"] == image["label"] && r["key"] == image["key"])
            });
            let prior = previous
                .and_then(|r| {
                    r["baseline_reach_percent"]
                        .as_f64()
                        .or_else(|| r["columns"]["L-scratch +R22"]["reach_percent"].as_f64())
                })
                .unwrap_or(0.0);
            image["baseline_reach_percent"] = json!(
                image["columns"]["L-scratch +R22"]["reach_percent"]
                    .as_f64()
                    .expect("measured reach")
                    .max(prior)
            );
        }
        full["baseline_reach_percent"] =
            json!(full["floor_percent"].as_f64().expect("ratchet floor") + 3.0);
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
        json!({"schema":2,"full":full,"gate":gate,"gate_cost":{"dated":"2026-10-24","status":"remeasure after source change; per_image=400 retained"},"population":{"dated":"2026-10-24","source":"FunctionMap; x64 primary pdata, x86 all starts; deterministic stride","per_image":400},"cross_check_caps":{"dated":"2026-10-24","x86_unjudged_percent":15,"x64_unjudged_percent":1}})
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
        let words: Vec<_> = header
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect();
        let commit = words
            .iter()
            .find(|w| (7..=40).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("header must name VectRE commit")?
            .to_string();
        let count: usize = words
            .iter()
            .rev()
            .find_map(|w| w.parse().ok())
            .ok_or("header must name population count")?;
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
        if skipped
            .iter()
            .any(|i| i["label"].as_str().is_some_and(|n| n.ends_with(&row.exe)))
        {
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

    fn registration_matches(h: &rdex::winapi::ProbeHandlerRun, image: &PeImage) -> Option<bool> {
        let (kind, v) = h.registration.as_ref()?;
        let mem = image.as_memory();
        Some(match kind.as_str() {
            "scope-filter" | "scope-finally" if v.len() == 8 => {
                let site = v[0].checked_sub(v[1]);
                let at = v[2] + 4 + v[3] * 16;
                site.is_some_and(|site| v[4] <= site && site < v[5])
                    && h.handler == v[1] + v[6]
                    && [v[4], v[5], v[6], v[7]].iter().enumerate().all(|(i, n)| {
                        mem.read_u32(at + i as u64 * 4).ok().map(u64::from) == Some(*n)
                    })
            }
            "seh-chain" if v.len() == 7 => {
                let safeseh = rdex::pe_load_config::read_se_handler_table(image).ok()?;
                let in_table = safeseh.is_empty()
                    || h.handler
                        .checked_sub(image.base())
                        .and_then(|r| u32::try_from(r).ok())
                        .is_some_and(|r| safeseh.contains(&r));
                v[0] % 4 == 0
                    && v[0] >= v[5]
                    && v[0] + 8 <= v[6]
                    && v[1] == v[3]
                    && v[2] == v[4]
                    && h.handler == v[2]
                    && in_table
            }
            "pdata" | "pdata-unwind" if v.len() == 5 => {
                let begin = mem.read_u32(v[2]).ok()?;
                let end = mem.read_u32(v[2] + 4).ok()?;
                let mut unwind = mem.read_u32(v[2] + 8).ok()?;
                let pc = v[0].checked_sub(v[1])?;
                if pc < u64::from(begin) || pc >= u64::from(end) || h.handler != v[3] {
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
                        unwind = mem.read_u32(v[1] + u64::from(unwind & !1) + 8).ok()?;
                    }
                    let info =
                        rdex::pe_exception::read_unwind_info_typed(&mem, v[1], unwind).ok()?;
                    if let Some(chain) = info.chained {
                        unwind = chain.unwind_info;
                        continue;
                    }
                    let required = if kind == "pdata" {
                        rdex::pe_exception::UNW_FLAG_EHANDLER
                    } else {
                        rdex::pe_exception::UNW_FLAG_UHANDLER
                    };
                    return Some(
                        info.flags & required != 0
                            && info.handler_rva.map(|r| v[1] + u64::from(r)) == Some(h.handler)
                            && info.language_data_rva.map(|r| v[1] + u64::from(r)) == Some(v[4]),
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
            json!({"code":h.code,"information":h.information,"fault":h.fault,"instruction":fault_instruction(image,h.fault),"handler":h.handler,"depth":h.depth,"purpose":h.purpose,"registration":h.registration,"metadata_matches":registration_matches(h,image),"returned":h.returned,"resumed":h.resumed,"failed":h.failed})
        }).collect();
        json!({"label":label,"key":key,"width":width,"rva":start,"ending":ending_name(&r.ending),"ending_detail":format!("{:?}",r.ending),"tier":format!("{:?}",r.ending_tier()),"handlers":handlers,"steps":r.steps,"unchecked":r.unchecked_from_step,"registers_entry":format!("{:?}",r.regs_entry),"registers_after":format!("{:?}",r.regs_after),"provenance":format!("{:?}",r.reg_provenance),"writes":format!("{:?}",r.writes),"findings":format!("{:?}",r.findings),"calls":format!("{:?}",r.calls)})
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
        let old = json!({"gate":{"floor_percent":33.8,"images":[{"label":"a","key":"old","bucket":"system","columns":{"L-scratch +R22":{"reach_percent":50.0}}}]}});
        assert_eq!(record_floor(Some(&old), "gate").unwrap(), 33.8); // unknown DLL keys do not participate
        assert!(record_floor(Some(&json!({"gate":{}})), "gate").is_err());
        assert!(record_floor(Some(&json!({})), "gate").is_err());
        assert!(record_floor(Some(&Value::Null), "gate").is_err());
        assert_eq!(record_floor(None, "gate").unwrap(), 28.0);
        let image = json!({"label":"a","key":"old","bucket":"system","selected":100,"columns":{"L-scratch +R22":{"runs":100,"reach_percent":46.9}}});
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
        let blessed = blessed_system(full, Some(&old));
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
        let optional_record = corpus.is_some() || bless;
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
            let map = FunctionMap::of_parsed(&parsed, None);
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
            violations.extend(image_ratchets(&old[mode], &images));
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
            if primary.nested * 100 > primary.runs() * 5 {
                violations.push(format!(
                    "falsifier 10: nested guest-handler runs {}/{} = {:.3}% > 5%",
                    primary.nested,
                    primary.runs(),
                    100.0 * primary.nested as f64 / primary.runs() as f64
                ));
            }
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
        let mut value = json!({"per_image":limit,"violations":violations,"engine_stopped_cap_percent":1,"nested_review_threshold_percent":5,"seconds":seconds,"primary_reach_percent":primary.reach(),"floor_percent":if corpus.is_none() {Some(floor(primary.reach()))} else {None},"images":images,"skipped":if corpus.is_some(){skipped.clone()}else{skipped.iter().map(|row|json!({"label":row["label"],"stage":row["stage"]})).collect::<Vec<_>>()},"population_label":starts.as_ref().map(|s| format!("VectRE population @{}",s.commit)).unwrap_or_else(|| if corpus.is_some() { "rdex FunctionMap population, not comparable to VectRE's 27.3%".into() } else { "rdex FunctionMap system population".into() }),"population_header":starts.as_ref().map(|s| &s.header),"population_counts":starts.as_ref().map(|s|json!({"requested":s.rows.len(),"matched":matched_starts.len(),"unmatched":s.rows.len()-matched_starts.len()})),"per_start_verdicts":if starts.is_some(){Some(&start_results)}else{None},"unmatched_starts":starts.as_ref().map(|s| s.rows.iter().enumerate().filter(|(i,_)| !matched_starts.contains(i)).map(|(i,row)| json!({"row":i,"exe":row.exe,"rva":row.rva,"reason":unmatched_reason(row,&images,&skipped)})).collect::<Vec<_>>()),"totals":totals.iter().map(|(k,v)|(k.clone(),v.json())).collect::<BTreeMap<_,_>>()});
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
        if !nested_records.is_empty() {
            write_record(
                &std::env::temp_dir().join("r21-s7fix-nested-runs.json"),
                &json!(nested_records),
            );
        }
        if starts.is_some() {
            write_record(
                &std::env::temp_dir().join("r21-s7fix-start-verdicts.json"),
                &json!({"header":starts.as_ref().map(|s| &s.header),"results":start_results}),
            );
        }
        if bless {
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
                    &blessed_system(value, previous_record.as_ref()),
                );
            }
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
