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
    use rdex::function_map::{Evidence, Function};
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
        contracts: u64,
        nested: u64,
        saved_checked: u64,
        saved_mismatch: u64,
        pop_checked: u64,
        pop_mismatch: u64,
        details: BTreeSet<String>,
    }
    fn variant(debug: impl std::fmt::Debug) -> String {
        format!("{debug:?}")
            .split([' ', '{', '('])
            .next()
            .unwrap()
            .to_owned()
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
            json!({"runs":self.runs(),"returned":self.returned(),"reach_percent":self.reach(),"endings":endings,"refusals":refusals,"crt_contract_calls":self.contracts,"nested_runs":self.nested,"saved_checks":self.saved_checked,"saved_mismatches":self.saved_mismatch,"pop_checks":self.pop_checked,"pop_mismatches":self.pop_mismatch,"cross_check_notes":self.details,"engine_stop_reasons":self.engine_reasons,"engine_stop_sites":self.engine_sites})
        }
    }
    fn cross_check(
        c: &mut Counts,
        r: &ProbeReport,
        image: &PeImage,
        f: &Function,
        next: u32,
        table: &[rdex::pe_exception::PeRuntimeFunction],
    ) {
        if r.ending != ProbeEnding::Returned || r.unchecked_from_step.is_some() {
            return;
        }
        if image.is_64_bit() {
            let Some(entry) = table.iter().find(|e| {
                f.evidence
                    .iter()
                    .any(|v| matches!(v,Evidence::Pdata{begin,..} if *begin==e.begin))
            }) else {
                c.details.insert(format!("{:x}: no primary pdata", f.start));
                return;
            };
            let facts =
                match rdex::frame_facts::frame_facts(&image.as_memory(), image.base(), entry) {
                    Ok(facts) => facts,
                    Err(error) => {
                        c.details
                            .insert(format!("{:x}: frame_facts: {error}", f.start));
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
                            f.start,
                            if xmm { "XMM" } else { "GPR" },
                            n
                        ));
                    }
                }
            }
        } else {
            let pops = ret_pops(image, f.start, next);
            if pops.len() == 1 {
                c.pop_checked += 1;
                if r.callee_pop() != pops.first().copied().map(i64::from) {
                    c.pop_mismatch += 1;
                    c.details.insert(format!(
                        "{:x}: callee_pop {:?} != ret {:?}",
                        f.start,
                        r.callee_pop(),
                        pops
                    ));
                }
            } else {
                c.details.insert(format!(
                    "{:x}: ret immediates {:?}; not judged",
                    f.start, pops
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
    fn read_record(path: &Path, optional: bool) -> Value {
        match host_files::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .unwrap_or_else(|error| panic!("invalid reach record {}: {error}", path.display())),
            Err(failure)
                if optional && failure.is_absent() && matches!(path.try_exists(), Ok(false)) =>
            {
                eprintln!(
                    "no previous optional reach record: {failure}; collecting a new measurement"
                );
                json!({})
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
        assert_eq!(read_record(&missing, true), json!({}));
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
        let optional_record =
            corpus.is_some() || std::env::var("RDEX_PROBE_REACH_BLESS").as_deref() == Ok("1");
        let old = read_record(&record_file, optional_record);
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
        let mut all_keys_known = true;
        let mut user_widths = BTreeSet::new();
        for path in paths {
            let process = match PeProcess::open(&path) {
                Ok(process) => process,
                Err(e) => {
                    unavailable(&format!("cannot open {}: {e:#}", path.display()));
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
            let (_, key) = symbol_store::pdb_key(image).unwrap_or_else(|e| panic!("{label}: {e}"));
            let known = old[mode]["images"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|v| v["key"] == key && v["label"] == label));
            if !known {
                all_keys_known = false;
                eprintln!(
                    "unknown RSDS: {label} {key}; enforcing build-independent floor/cap; bless: RDEX_PROBE_REACH_BLESS=1 cargo xtask probe-reach (then strict gate)"
                );
            }
            let parsed = ParsedImage::new(image);
            let map = FunctionMap::of_parsed(&parsed, None);
            let table = rdex::pe_exception::read_pe_exception_directory(image).unwrap();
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
            let selected = stride(functions.len(), limit);
            let helpers = crt_helpers(&parsed, &map, &CrtHelperOptions::new()).unwrap();
            let mut columns = BTreeMap::new();
            let mut environment = ProbeEnvironment::new(&process, image);
            for (scratch, r22) in if offline {
                vec![(true, false), (true, true), (false, false), (false, true)]
            } else {
                vec![(true, true)]
            } {
                let mut c = Counts::default();
                for &index in &selected {
                    let f = functions[index];
                    let next = functions
                        .get(index + 1)
                        .map(|f| f.start)
                        .unwrap_or(image.size_of_image() as u32);
                    let mut input = ProbeInput::new(
                        image.base() + u64::from(f.start),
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
                    match result {
                        Err(e) => {
                            *c.refusals.entry(variant(&e)).or_default() += 1;
                        }
                        Ok(r) => {
                            *c.endings.entry(variant(&r.ending)).or_default() += 1;
                            if let ProbeEnding::EngineStopped { at, reason, .. } = &r.ending {
                                *c.engine_reasons.entry(reason.message.clone()).or_default() += 1;
                                c.engine_sites.insert(format!(
                                    "entry={:x}, at={at:x}: {}",
                                    f.start, reason.message
                                ));
                            }
                            // Findings are uncapped; the public call log is capped.
                            c.contracts += r
                                .findings
                                .entries
                                .iter()
                                .filter(|f| f.code == "PE0342")
                                .count() as u64;
                            c.nested += u64::from(r.guest_handler_dispatches > 0);
                            cross_check(&mut c, &r, image, f, next, &table);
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
            let ratchet = if all_keys_known && old[mode]["per_image"] == limit {
                old[mode]["floor_percent"]
                    .as_f64()
                    .unwrap_or(28.0)
                    .max(28.0)
            } else {
                28.0
            };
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
        let value = json!({"per_image":limit,"violations":violations,"engine_stopped_cap_percent":1,"nested_review_threshold_percent":5,"seconds":seconds,"primary_reach_percent":primary.reach(),"floor_percent":if corpus.is_none() {Some(floor(primary.reach()))} else {None},"images":images,"totals":totals.iter().map(|(k,v)|(k.clone(),v.json())).collect::<BTreeMap<_,_>>()});
        if std::env::var("RDEX_PROBE_REACH_BLESS").as_deref() == Ok("1") {
            let mut output = old.clone();
            if !output.is_object() {
                output = json!({});
            }
            output["schema"] = json!(1);
            output[mode] = value;
            write_record(&record_file, &output);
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
