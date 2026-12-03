//! Task ARCH-AUDIT-2a2, brief steps 5 and 6 (design §5.5, §6.1): threads
//! and the PEBs from the manifest, the register groups a context really
//! carries, and the producer's own statements aggregated (`PE0287`), one
//! entry per (code, reason).

#[path = "dump_folder_fixture/mod.rs"]
mod fixture;
#[path = "synth_dump/mod.rs"]
mod synth_dump;

use std::path::Path;

use rdex::cancel::ReadOptions;
use rdex::diagnostics::Severity;
use rdex::dump_folder::DumpFolder;
use rdex::process_snapshot::{ContextGroups, ProcessSnapshot};
use rdex::{DiskImageOptions, ProcessArchitecture};
use serde_json::json;

use fixture::{V2, dir, image};

const BASE: u64 = 0x1040_0000;

fn snapshot(path: &Path) -> ProcessSnapshot {
    DumpFolder::load(path, &ReadOptions::new())
        .expect("the folder loads")
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .expect("the snapshot")
}

fn folder() -> V2 {
    let mut folder = V2::new(32, false);
    folder.module("target-a.bin", BASE, image(false, BASE, true), 0);
    folder
}

/// 5 (a): TEB, TEB64, stack, start address and context from the manifest;
/// a `tid` listed twice keeps the first (`PE0285`).
#[test]
fn a_threads_come_from_the_manifest_and_a_duplicate_keeps_the_first() {
    let root = dir("threads-a");
    let mut f = folder();
    f.thread(1001, 0x3f0000, Some(0x3ee000));
    f.thread(1001, 0x999000, None);
    f.thread(1002, 0x3f3000, Some(0x3f1000));
    f.write(&root);
    let s = snapshot(&root);
    assert_eq!(s.threads().len(), 2);
    let t = s.threads().iter().find(|t| t.id == 1001).unwrap();
    assert_eq!(t.teb, Some(0x3f0000), "the first listed");
    assert_eq!(t.teb64, Some(0x3ee000));
    assert_eq!(t.stack, Some((0x100000, 0x130000)));
    assert_eq!(t.start_address, Some(0x40_1000));
    let context = t.context.as_ref().expect("an x86 context");
    assert_eq!(context.architecture(), ProcessArchitecture::X86);
    assert_eq!(context.rip, 0x40_1234);
    assert_eq!(context.gprs(), &[1, 2, 3, 4, 0x12ff00, 6, 7, 8]);
    assert_eq!(context.rflags, 0x202);
    let overlaps: Vec<String> = s
        .diagnostics()
        .by_code("PE0285")
        .iter()
        .map(|r| r.to_string())
        .collect();
    assert!(
        overlaps
            .iter()
            .any(|d| d.contains("thread listed twice") && d.contains("thread 1001")),
        "{overlaps:?}"
    );
}

/// 5 (b): the context carries no floating-point group although
/// `valid_groups` claims one (`PE0287` note); the minidump producer answers
/// `None`.
#[test]
fn b_a_claimed_unwritten_fp_group_is_disowned_and_a_minidump_says_none() {
    let root = dir("threads-b");
    let mut f = folder();
    f.thread(1, 0x3f0000, Some(0x3ee000));
    f.write(&root);
    let s = snapshot(&root);
    let groups = s.threads()[0].context_groups.expect("the folder says");
    assert_eq!(
        (
            groups.control,
            groups.integer,
            groups.segments,
            groups.debug,
            groups.floating_point
        ),
        (true, true, true, true, false)
    );
    assert_ne!(groups, ContextGroups::default());
    let notes: Vec<String> = s
        .diagnostics()
        .by_code("PE0287")
        .iter()
        .filter(|r| r.severity == Severity::Note)
        .map(|r| r.to_string())
        .collect();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("claims (valid_groups) and does not write: floating_point")),
        "{notes:?}"
    );
    // The minidump producer.
    let dump_dir = dir("threads-b-dump");
    let mut dump = synth_dump::Dump::default();
    dump.memory.push((0x1000, vec![0u8; 0x1000]));
    dump.threads = Some(vec![synth_dump::Thread {
        id: 7,
        teb: 0x7ffd_0000,
        stack_start: 0x1000,
        stack_len: 0x1000,
        context: vec![0u8; 0x4d0],
    }]);
    let path = dump.write(&dump_dir, "t.dmp");
    let minidump = rdex::MinidumpLoader::load(&path)
        .expect("the dump")
        .snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .expect("of_minidump");
    assert_eq!(minidump.threads().len(), 1);
    assert_eq!(minidump.threads()[0].context_groups, None);
}

/// 5 (c): `process.peb` / `peb64` are the declared environment blocks:
/// where no captured TEB proves either, the declaration stands, named.
#[test]
fn c_the_declared_pebs_go_to_the_snapshots_environment_blocks() {
    let root = dir("threads-c");
    let mut f = V2::new(32, true);
    f.module("target-a.bin", BASE, image(false, BASE, true), 0);
    let low64 = 0x7700_0000u64;
    f.module("wow64cpu.dll", low64, image(true, low64, true), 0);
    f.manifest["process"]["peb"] = json!("0x3e0000");
    f.manifest["process"]["peb64"] = json!("0x3df000");
    f.write(&root);
    let s = snapshot(&root);
    let blocks = s.environment_blocks();
    assert_eq!(
        blocks.bits32.as_ref().map(|p| p.address).ok(),
        Some(0x3e0000)
    );
    assert_eq!(
        blocks.bits64.as_ref().map(|p| p.address).ok(),
        Some(0x3df000)
    );
}

/// 6: the producer's statements, aggregated: `dump_status`, the
/// `capture.*` claims, `process_suspended: false` (Degraded), `warnings[]`
/// by code (a count and four examples), the skipped rows by
/// `skip_reason` — one entry per (code, reason).
#[test]
fn producer_findings_are_aggregated_one_entry_per_code_and_reason() {
    let root = dir("threads-6");
    let mut f = folder();
    f.manifest["dumper"]["process_suspended"] = json!(false);
    let warnings: Vec<serde_json::Value> = (0..10)
        .map(|i| json!({"code": "dump_warning", "message": format!("w{i}")}))
        .chain(std::iter::once(json!({"code": "OTHER", "message": "o"})))
        .collect();
    f.manifest["warnings"] = json!(warnings);
    for i in 0..5u64 {
        f.row(
            0x2000_0000 + i * 0x1000,
            0x1000,
            "commit",
            "private",
            4,
            0x2000_0000,
            None,
        );
    }
    f.write(&root);
    let loaded = DumpFolder::load(&root, &ReadOptions::new()).unwrap();
    let d = loaded.diagnostics();
    let all: Vec<String> = d.by_code("PE0287").iter().map(|r| r.to_string()).collect();
    let find = |words: &str| all.iter().find(|m| m.contains(words)).cloned();
    assert!(
        find("dump_status is not ok").is_some_and(|m| m.contains("partial")),
        "{all:?}"
    );
    assert!(
        find("capture is partial")
            .is_some_and(|m| m.contains("(4:") && m.contains("capture.memory = partial")),
        "{all:?}"
    );
    let warning = find("warning dump_warning").expect("aggregated");
    assert!(warning.contains("(10 in all)"), "{warning}");
    assert_eq!(
        warning.matches("process: w").count(),
        4,
        "four examples: {warning}"
    );
    assert!(find("warning OTHER").is_some());
    assert!(
        // One entry for every reason (review m6): the five region_filter
        // rows and the module's covered_by_module row, the producer's
        // reason in each example.
        find("committed rows the dumper listed and did not capture")
            .is_some_and(|m| m.contains("(6: ") && m.contains("skip_reason region_filter")),
        "{all:?}"
    );
    let suspended = d
        .by_code("PE0287")
        .into_iter()
        .find(|r| r.message.contains("not suspended"))
        .expect("named");
    assert_eq!(suspended.severity, Severity::Degraded);
    // One entry per (code, reason): no two alike.
    let mut keys: Vec<(String, String)> = d
        .iter()
        .map(|r| {
            (
                r.code.to_string(),
                r.message.split(" (").next().unwrap_or("").to_string(),
            )
        })
        .collect();
    let before = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), before, "{keys:?}");
}

/// A freshly authored folder, not a minidump, offline file lookup or a live process.
#[test]
fn selected_view_proves_the_listed_thread_from_the_folder_bytes() {
    use rdex::facts::MemoryTrait;
    use rdex::origin::OriginSet;
    use rdex::process_snapshot::ThreadViewRefusal;
    use rdex::teb_worlds::{TebProof, TebWidth};
    let root = dir("listed-thread-view");
    let mut f = folder();
    for (tid, address) in [(1001_u32, 0x3f0000_u32), (1002, 0x3f3000)] {
        let mut page = vec![0; 0x1000];
        page[0x18..0x1c].copy_from_slice(&address.to_le_bytes());
        page[0x24..0x28].copy_from_slice(&tid.to_le_bytes());
        let address = u64::from(address);
        f.thread(tid, address, None);
        f.row(
            address,
            0x1000,
            "commit",
            "private",
            0x04,
            address,
            Some(page),
        );
    }
    f.write(&root);
    let s = snapshot(&root);
    for tid in [1002, 1001] {
        let (teb, mem) = s
            .thread_memory(tid, TebWidth::Bits32, OriginSet::CURRENT)
            .unwrap();
        assert_eq!(teb.proof, TebProof::Listed);
        assert_eq!(mem.read_u32(teb.address + 0x24).unwrap(), tid);
    }
    assert!(matches!(
        s.thread_memory(1001, TebWidth::Bits64, OriginSet::IMAGE),
        Err(ThreadViewRefusal::WorldNotHeld(TebWidth::Bits64))
    ));
    assert!(matches!(
        s.thread_memory(3, TebWidth::Bits32, OriginSet::CURRENT),
        Err(ThreadViewRefusal::UnknownThread(3))
    ));
}

#[test]
fn authored_folder_calls_use_the_selected_thread_and_a_fresh_stack() {
    use rdex::{
        Abi, FunctionExecutor, ProcessTrait, ReturnKind, origin::OriginSet, teb_worlds::TebWidth,
    };
    for wide in [false, true] {
        let width = if wide {
            TebWidth::Bits64
        } else {
            TebWidth::Bits32
        };
        let root = dir(if wide { "call-wide" } else { "call-narrow" });
        let mut f = V2::new(if wide { 64 } else { 32 }, false);
        let mut img = image(wide, BASE, true);
        let code: &[u8] = if wide {
            &[0x65, 0x8b, 4, 0x25, 0x48, 0, 0, 0, 0x83, 0xc0, 7, 0xc3]
        } else {
            &[0x64, 0xa1, 0x24, 0, 0, 0, 0x83, 0xc0, 7, 0xc3]
        };
        img[0x1000..0x1000 + code.len()].copy_from_slice(code);
        f.module("sum.dll", BASE, img, 0);
        for (id, teb) in [(13_u32, 0x30000_u64), (35, 0x31000)] {
            let mut page = vec![0u8; 0x1000];
            if wide {
                page[0x30..0x38].copy_from_slice(&teb.to_le_bytes());
                page[0x48..0x4c].copy_from_slice(&id.to_le_bytes());
            } else {
                page[0x18..0x1c].copy_from_slice(&(teb as u32).to_le_bytes());
                page[0x24..0x28].copy_from_slice(&id.to_le_bytes());
            }
            f.thread(id, teb, None);
            f.row(teb, 0x1000, "commit", "private", 0x04, teb, Some(page));
        }
        f.write(&root);
        let snap = snapshot(&root);
        for id in [35, 13] {
            let src = snap.call_source(id, width, OriginSet::CURRENT).unwrap();
            assert!(
                src.protections_are_synthetic(),
                "normalized folder rights must not attest OS protection"
            );
            assert!(
                src.get_thread_context().unwrap().is_none(),
                "fresh call, not captured-state resume"
            );
            let entry = src.get_module_base_address("sum.dll").unwrap() + 0x1000;
            let mut exec = FunctionExecutor::new(&src).unwrap();
            let value = if wide {
                exec.execute_function(entry, vec![]).unwrap();
                exec.get_return_value()
            } else {
                u64::from(
                    exec.execute_win32_function(
                        entry,
                        Abi::Cdecl32,
                        vec![],
                        ReturnKind::InRegister,
                    )
                    .unwrap()
                    .eax,
                )
            };
            assert_eq!(value, u64::from(id) + 7);
        }
    }
}

#[test]
fn captured_only_minidump_call_source_retains_the_loaders_permission_evidence() {
    use rdex::{ProcessTrait, origin::OriginSet, teb_worlds::TebWidth};
    let root = dir("call-rights");
    let teb = 0x30000u64;
    for info in [
        None,
        Some(vec![synth_dump::Info {
            base: teb,
            allocation_base: teb,
            allocation_protect: 4,
            size: 0x1000,
            state: 0x1000,
            protect: 4,
            kind: 0x20000,
        }]),
    ] {
        let mut page = vec![0u8; 0x1000];
        page[0x30..0x38].copy_from_slice(&teb.to_le_bytes());
        let path = synth_dump::Dump {
            memory: vec![(teb, page), (0x40000, vec![0; 0x1000])],
            info: info.clone(),
            threads: Some(vec![synth_dump::Thread {
                id: 35,
                teb,
                stack_start: 0x40000,
                stack_len: 0x1000,
                context: vec![0; 0x4d0],
            }]),
            ..Default::default()
        }
        .write(
            &root,
            if info.is_some() {
                "partial.dmp"
            } else {
                "guessed.dmp"
            },
        );
        let md = rdex::MinidumpLoader::load(&path).unwrap();
        let snap =
            ProcessSnapshot::of_minidump(&md, &DiskImageOptions::searching().nt_symbol_path(false))
                .unwrap();
        let src = snap
            .call_source(35, TebWidth::Bits64, OriginSet::CURRENT)
            .unwrap();
        assert_eq!(src.protections_are_synthetic(), info.is_none());
        assert_eq!(
            src.guessed_protection_regions(),
            md.guessed_protection_regions()
        );
        if info.is_some() {
            assert!(
                src.guessed_protection_regions()
                    .contains(&(0x40000, 0x1000))
            );
        }
    }
}
