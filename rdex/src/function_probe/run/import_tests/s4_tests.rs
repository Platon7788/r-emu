//! S4: placeholder continuation, x86 pop proofs and explicit disk dependencies.
use super::*;
use crate::disk_image::DiskImageOptions;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

fn continued(p: &PeProcess) -> ProbeInput<'static> {
    let mut i = input(p);
    i.unmodelled = UnmodelledPolicy::ContinueUnchecked;
    i
}
fn has(r: &ProbeReport, code: &str) -> bool {
    r.findings.entries.iter().any(|f| f.code == code)
}
#[test]
fn t_c1_c4_placeholder_continues_at_the_caller_and_splits_write_phases() {
    let blob = imports(true, &["Missing", "Adjacent"]);
    let mut code = vec![0x48, 0x89, 0xcb, 0xc6, 3, 1]; // RBX=argument; checked byte.
    call(&mut code, true, blob.slot_of("Missing"), false);
    code.extend_from_slice(&[0xc6, 0x43, 1, 2, 0xc3]);
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let i = continued(&p).with_args(vec![ProbeArg::Sentinel]);
    let r = probe_function(&mut env, &i).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert_eq!(r.calls.len(), 1);
    assert_eq!(r.calls[0].name, "Missing");
    assert!(
        matches!(r.calls[0].modelled,CallModel::Unchecked {placeholder} if placeholder==gpr_poison(false,r.poison_base,0,0))
    );
    assert_eq!(r.reg_provenance.gpr[0], Provenance::Placeholder { call: 0 });
    for n in [1, 2, 8, 9, 10, 11] {
        assert_eq!(r.reg_provenance.gpr[n], Provenance::Poisoned { call: 0 });
    }
    assert!(
        r.reg_provenance.xmm[..6]
            .iter()
            .all(|p| *p == Provenance::Poisoned { call: 0 })
    );
    assert_eq!(r.ending_tier(), Tier::Candidate);
    assert_eq!(r.sp_after_minus_entry_tier(), Some(Tier::Candidate));
    let scratch: Vec<_> = r
        .writes
        .iter()
        .filter(|w| matches!(w.region, WriteRegion::Scratch { .. }))
        .collect();
    assert_eq!(scratch.len(), 2);
    assert!(!scratch[0].after_unchecked);
    assert!(scratch[1].after_unchecked);
    assert_eq!(scratch[0].end, scratch[1].start);
    assert!(r.calls[0].after_unchecked);
    assert!(r.unchecked_from_step.is_some());
    assert!(has(&r, "PE0338"));
    assert!(!has(&r, "PE0336"));
    assert_eq!(r, probe_function(&mut env, &i).unwrap());
}
#[test]
fn placeholder_copies_and_overlapping_writes_keep_their_provenance_after_log_cap() {
    let blob = imports(true, &["Missing"]);
    let mut code = vec![0x48, 0x89, 0xcf, 0xc6, 7, 1];
    call(&mut code, true, blob.slot_of("Missing"), false);
    code.extend_from_slice(&[0x48, 0x89, 0xc3, 0xc6, 7, 2]);
    call(&mut code, true, blob.slot_of("Missing"), false);
    code.extend_from_slice(&[0x48, 0x89, 0xc3, 0xc3]);
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let mut i = continued(&p).with_args(vec![ProbeArg::Sentinel]);
    i.limits.max_calls_recorded = 1;
    let r = probe_function(&mut env, &i).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert_eq!(r.calls.len(), 1);
    assert_eq!(r.calls_truncated, 1);
    assert_eq!(r.reg_provenance.gpr[3], Provenance::Placeholder { call: 1 });
    let scratch: Vec<_> = r
        .writes
        .iter()
        .filter(|w| matches!(w.region, WriteRegion::Scratch { .. }))
        .collect();
    assert_eq!(scratch.len(), 2);
    assert_eq!(scratch[0].start, scratch[1].start);
    assert_ne!(scratch[0].after_unchecked, scratch[1].after_unchecked);
}
#[test]
fn t_c5_the_seventeenth_unchecked_call_stops_without_poisoning_a_new_value() {
    let blob = imports(true, &["Missing"]);
    let mut code = vec![];
    for _ in 0..17 {
        call(&mut code, true, blob.slot_of("Missing"), false);
    }
    code.push(0xc3);
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let r = probe_function(&mut env, &continued(&p)).unwrap();
    assert!(matches!(
        r.ending,
        ProbeEnding::StoppedAtUnmodelledImport { .. }
    ));
    assert_eq!(
        r.calls
            .iter()
            .filter(|c| matches!(c.modelled, CallModel::Unchecked { .. }))
            .count(),
        16
    );
    assert_eq!(r.calls.len(), 17);
    assert_eq!(r.regs_after.gpr[0], gpr_poison(false, r.poison_base, 15, 0));
    assert!(has(&r, "PE0339") && has(&r, "PE0338"));
    assert!(!has(&r, "PE0336"));
}
fn x86_caller(arguments: u32) -> PeProcess {
    let blob = imports(false, &["Missing"]);
    let mut code = vec![];
    for _ in 0..arguments {
        code.extend_from_slice(&[0x68, 0x11, 0, 0, 0]);
    }
    call(&mut code, false, blob.slot_of("Missing"), false);
    code.push(0xc3);
    file(false, &blob, code)
}
#[test]
fn t_c2_c3_x86_requires_a_pop_and_honors_the_caller_table() {
    let p = x86_caller(2);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let i = continued(&p);
    let r = probe_function(&mut env, &i).unwrap();
    assert!(has(&r, "PE0339"));
    assert!(r.unchecked_from_step.is_none());
    let pops = ImportPops::new().with("kernel32!Missing", 8);
    let mut i = continued(&p);
    i.import_pops = Some(&pops);
    let r = probe_function(&mut env, &i).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert_eq!(r.callee_pop(), Some(0));
    assert_eq!(r.calls[0].callee_pop_used, Some((8, PopSource::Caller)));
    assert_eq!(r.reg_provenance.gpr[0], Provenance::Placeholder { call: 0 });
}
struct Files {
    root: PathBuf,
    files: Vec<PathBuf>,
}
impl Files {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "rdex-probe-pop-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        Self {
            root,
            files: vec![],
        }
    }
    fn put(&mut self, name: &str, bytes: Vec<u8>) {
        let path = self.root.join(name);
        std::fs::write(&path, bytes).unwrap();
        self.files.push(path);
    }
    fn options(&self) -> ProbeOptions {
        ProbeOptions::new().with_disk_images(
            DiskImageOptions::new()
                .nt_symbol_path(false)
                .library_directory(&self.root),
        )
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        for path in &self.files {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir(&self.root);
    }
}
fn dll(_name: &str, code: Vec<u8>, target: Exported) -> Vec<u8> {
    let exports =
        fixture::build_export_blob(0x3000, "pop-target.dll", 1, &[(Some("Missing"), target)]);
    Fixture::x86()
        .section(Section::text(code))
        .exports(&exports)
        .build()
}
#[test]
fn t_c8_c13_bounded_export_walk_agreement_noreturn_and_noncode() {
    let cases = vec![
        (vec![0x85, 0xc9, 0x74, 3, 0xc2, 8, 0, 0xc2, 8, 0], true),
        (vec![0x85, 0xc9, 0x74, 3, 0xc2, 8, 0, 0xc2, 4, 0], false),
        (vec![0xff, 0xe0], false),
        (vec![0xe8, 0, 0, 0, 0, 0xcc, 0xc2, 4, 0], false),
        (vec![0xe8, 0, 0, 0, 0, 0x0f, 0x0b, 0xc2, 4, 0], false),
        (vec![0xe8, 0, 0, 0, 0, 0xf4, 0xc2, 4, 0], false),
        (vec![0xe8, 0, 0, 0, 0, 0xcd, 0x29, 0xc2, 4, 0], false),
        (
            {
                let mut c = vec![0x90; 4096];
                c.extend_from_slice(&[0xc2, 8, 0]);
                c
            },
            false,
        ),
    ];
    for (code, known) in cases {
        let mut files = Files::new();
        files.put(
            "kernel32.dll",
            dll("kernel32.dll", code, Exported::Rva(0x1000)),
        );
        let p = x86_caller(2);
        let mut env = ProbeEnvironment::new_with(&p, p.image(), &files.options()).unwrap();
        let r = probe_function(&mut env, &continued(&p)).unwrap();
        if known {
            assert_eq!(r.ending, ProbeEnding::Returned);
            assert!(
                matches!(&r.calls[0].callee_pop_used,Some((8,PopSource::DerivedFromExport {module,rva:0x1000,file:Some(file),stub_hops:0})) if module=="kernel32.dll" && file.path==files.root.join("kernel32.dll"))
            );
        } else {
            assert!(has(&r, "PE0339"), "{:?}", r.ending);
        }
        let pops = ImportPops::new().with("kernel32!Missing", 12);
        let p = x86_caller(3);
        let mut env = ProbeEnvironment::new_with(&p, p.image(), &files.options()).unwrap();
        let mut i = continued(&p);
        i.import_pops = Some(&pops);
        let r = probe_function(&mut env, &i).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert_eq!(r.calls[0].callee_pop_used, Some((12, PopSource::Caller)));
    }
    let mut files = Files::new();
    let exports = fixture::build_export_blob(
        0x3000,
        "kernel32.dll",
        1,
        &[(Some("Missing"), Exported::Rva(0x4000))],
    );
    files.put(
        "kernel32.dll",
        Fixture::x86()
            .section(Section::text(vec![0xc3]))
            .section(Section::new(".data", 0x4000, 0xc0000040, vec![0xc2, 8, 0]))
            .exports(&exports)
            .build(),
    );
    let p = x86_caller(2);
    let mut env = ProbeEnvironment::new_with(&p, p.image(), &files.options()).unwrap();
    let plain = probe_function(&mut env, &continued(&p)).unwrap();
    assert!(has(&plain, "PE0339"));
}
#[test]
fn t_c9_forwarders_share_the_four_hop_bound() {
    for hops in [4, 5] {
        let mut files = Files::new();
        files.put(
            "kernel32.dll",
            dll(
                "kernel32.dll",
                vec![0xc3],
                Exported::Forward("hop1.Missing"),
            ),
        );
        for n in 1..=hops {
            let name = format!("hop{n}.dll");
            let forward = [
                "",
                "hop2.Missing",
                "hop3.Missing",
                "hop4.Missing",
                "hop5.Missing",
                "hop6.Missing",
            ][n as usize];
            let target = if n == hops {
                Exported::Rva(0x1000)
            } else {
                Exported::Forward(forward)
            };
            files.put(&name, dll(&name, vec![0xc2, 8, 0], target));
        }
        let p = x86_caller(2);
        let mut env = ProbeEnvironment::new_with(&p, p.image(), &files.options()).unwrap();
        let r = probe_function(&mut env, &continued(&p)).unwrap();
        if hops == 4 {
            assert_eq!(r.ending, ProbeEnding::Returned);
            assert!(matches!(
                r.calls[0].callee_pop_used,
                Some((8, PopSource::DerivedFromExport { stub_hops: 0, .. }))
            ));
        } else {
            assert!(has(&r, "PE0339"));
        }
    }
}
#[test]
fn t_c11_file_own_iat_stub_has_a_file_witness_and_needs_explicit_options() {
    let own = fixture::build_import_blob(
        0x2000,
        4,
        &[Library::new("target.dll", &[Wanted::Name("Missing")])],
    );
    let mut code = vec![0xff, 0x25];
    code.extend_from_slice(&(base(false) as u32 + own.slot_of("Missing")).to_le_bytes());
    let exports = fixture::build_export_blob(
        0x3000,
        "kernel32.dll",
        1,
        &[(Some("Missing"), Exported::Rva(0x1000))],
    );
    let mut files = Files::new();
    files.put(
        "kernel32.dll",
        Fixture::x86()
            .section(Section::text(code))
            .imports(&own)
            .exports(&exports)
            .build(),
    );
    let bytes = dll("target.dll", vec![0xc2, 8, 0], Exported::Rva(0x1000));
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    files.put("target.dll", bytes);
    let p = x86_caller(2);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let plain = probe_function(&mut env, &continued(&p)).unwrap();
    assert!(has(&plain, "PE0339"));
    let r = probe_function_with(&mut env, &continued(&p), &files.options()).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    let plain_again = probe_function(&mut env, &continued(&p)).unwrap();
    assert_ne!(plain.run_id, r.run_id);
    assert_eq!(plain.run_id, plain_again.run_id);
    assert!(
        has(&plain_again, "PE0339"),
        "a per-call disk permission must not become the environment default"
    );
    assert!(
        matches!(&r.calls[0].callee_pop_used,Some((8,PopSource::DerivedFromExport {module,file:Some(FileIdentity {key:FileKey::Sha256(key),..}),stub_hops:1,..})) if module=="target.dll" && key==&hash)
    );
}
#[test]
fn t_c7_lazy_get_proc_address_uses_zero_or_the_bare_x86_pop() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcAddress"]);
        let mut code = vec![];
        if !wide {
            code.push(0x68);
            code.extend_from_slice(&(base(false) as u32 + 0x2f00).to_le_bytes());
            code.extend_from_slice(&[0x6a, 0]);
        }
        call(&mut code, wide, blob.slot_of("GetProcAddress"), false);
        if !wide {
            code.extend_from_slice(&[0x6a, 2, 0x6a, 1]);
        }
        code.extend_from_slice(&[0xff, 0xd0, 0xc3]);
        let p = file(wide, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        env.state
            .engine()
            .memory
            .write_code(base(wide) + 0x2f00, b"Fresh\0")
            .unwrap();
        env.state.retake_snapshot();
        let mut i = continued(&p);
        if wide {
            i.args = vec![ProbeArg::Int(0), ProbeArg::Int(base(wide) + 0x2f00)];
        }
        let r = probe_function(&mut env, &i).unwrap();
        if wide {
            assert_eq!(r.ending, ProbeEnding::Returned);
            assert!(matches!(r.calls[1].modelled, CallModel::Unchecked { .. }));
            assert!(r.calls[1].libraries.is_empty());
        } else {
            assert!(has(&r, "PE0339"));
            let pops = ImportPops::new().with("!Fresh", 8);
            i.import_pops = Some(&pops);
            let r = probe_function(&mut env, &i).unwrap();
            assert_eq!(r.ending, ProbeEnding::Returned);
            assert_eq!(r.calls[1].callee_pop_used, Some((8, PopSource::Caller)));
        }
    }
}

#[test]
fn t_c12_api_set_resolution_uses_only_the_caller_map() {
    let contract = "api-ms-win-core-test-l1-1-0";
    let prefix = &contract[..contract.rfind('-').unwrap()];
    let hash = prefix
        .encode_utf16()
        .fold(0u32, |h, c| h.wrapping_mul(31).wrapping_add(u32::from(c)));
    let map = crate::apiset::ApiSetMap::assembled(
        6,
        0,
        31,
        vec![crate::apiset::ApiSetEntry {
            name: contract.into(),
            values: vec![
                ("".into(), "unavailable.dll".into()),
                ("probe-imports.dll".into(), "kernel32.dll".into()),
            ],
            flags: 1,
            hashed_units: prefix.encode_utf16().count(),
        }],
        vec![(hash, 0)],
    )
    .unwrap();
    let blob = fixture::build_import_blob(
        0x2000,
        4,
        &[Library::new(contract, &[Wanted::Name("Missing")])],
    );
    let mut code = vec![0x6a, 2, 0x6a, 1];
    call(&mut code, false, blob.slot_of("Missing"), false);
    code.push(0xc3);
    let p = file(false, &blob, code);
    let mut files = Files::new();
    files.put(
        "kernel32.dll",
        dll("kernel32.dll", vec![0xc2, 8, 0], Exported::Rva(0x1000)),
    );
    let mut env = ProbeEnvironment::new_with(&p, p.image(), &files.options()).unwrap();
    let plain = probe_function(&mut env, &continued(&p)).unwrap();
    assert!(has(&plain, "PE0339"));
    let options = ProbeOptions::new().with_disk_images(
        DiskImageOptions::new()
            .nt_symbol_path(false)
            .library_directory(&files.root)
            .api_set_map(map),
    );
    let r = probe_function_with(&mut env, &continued(&p), &options).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert!(
        matches!(&r.calls[0].callee_pop_used,Some((8,PopSource::DerivedFromExport {module,..})) if module=="kernel32.dll")
    );
}
#[test]
fn captured_export_and_own_iat_pop_work_when_the_oft_is_destroyed() {
    for stub in [false, true] {
        let blob = imports(false, &["Missing"]);
        let p = x86_caller(2);
        let own = fixture::build_import_blob(
            0x2000,
            4,
            &[Library::new("target.dll", &[Wanted::Name("Actual")])],
        );
        let mut code = if stub {
            let mut c = vec![0xff, 0x25];
            c.extend_from_slice(&(0x60000000 + own.slot_of("Actual")).to_le_bytes());
            c
        } else {
            vec![0xc2, 8, 0]
        };
        code.resize(0x800, 0x90);
        let exports = fixture::build_export_blob(
            0x3000,
            "kernel32.dll",
            1,
            &[(Some("Missing"), Exported::Rva(0x1000))],
        );
        let kernel = PeProcess::from_bytes(
            "kernel32.dll",
            &Fixture::x86()
                .image_base(0x60000000)
                .section(Section::text(code))
                .imports(&own)
                .exports(&exports)
                .build(),
        )
        .unwrap();
        let target = dependency(
            false,
            "target.dll",
            0x61000000,
            &[(Some("Actual"), Exported::Rva(0x1000))],
        );
        let mut dump = Dump::new(p, vec![kernel, target]);
        dump.target(blob.slot_of("Missing"), 0x60001000);
        dump.patch(0x61001000, &[0xc2, 8, 0]);
        dump.patch(
            0x60000000 + u64::from(own.slot_of("Actual")),
            &0x61001000u32.to_le_bytes(),
        );
        // Destroy OriginalFirstThunk after the loader filled FirstThunk.
        dump.patch(
            0x60000000 + u64::from(own.directory_rva),
            &0u32.to_le_bytes(),
        );
        let mut env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
        let r = probe_function(&mut env, &continued(&dump.primary)).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert!(matches!(
            &r.calls[0].callee_pop_used,
            Some((8, PopSource::DerivedFromExport { file: None, .. }))
        ));
    }
}
#[test]
fn shared_trampoline_refuses_conflicting_caller_pops_and_shims_still_win() {
    let blob = fixture::build_import_blob(
        0x2000,
        4,
        &[
            Library::new("first.dll", &[Wanted::Name("Missing")]),
            Library::new("second.dll", &[Wanted::Name("Missing")]),
        ],
    );
    let mut code = vec![0x6a, 2, 0x6a, 1];
    call(&mut code, false, blob.slot_of("Missing"), false);
    code.push(0xc3);
    let p = file(false, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let pops = ImportPops::new()
        .with("first!Missing", 8)
        .with("second!Missing", 4);
    let mut i = continued(&p);
    i.import_pops = Some(&pops);
    let r = probe_function(&mut env, &i).unwrap();
    assert!(has(&r, "PE0339"));
    assert!(
        r.findings
            .entries
            .iter()
            .any(|f| f.message.contains("Ambiguous"))
    );
    let blob = imports(false, &["GetProcessHeap"]);
    let mut code = vec![];
    call(&mut code, false, blob.slot_of("GetProcessHeap"), false);
    code.push(0xc3);
    let p = file(false, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let pops = ImportPops::new().with("kernel32!GetProcessHeap", 100);
    let mut i = continued(&p);
    i.import_pops = Some(&pops);
    let r = probe_function(&mut env, &i).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert_eq!(r.calls[0].modelled, CallModel::Shim);
    assert!(r.unchecked_from_step.is_none());
}

#[test]
fn lazy_declared_pop_uses_a_unique_captured_export_and_refuses_conflicts() {
    for ambiguous in [false, true] {
        let blob = imports(false, &["GetProcAddress"]);
        let mut code = vec![0x68];
        code.extend_from_slice(&(base(false) as u32 + 0x2f00).to_le_bytes());
        code.extend_from_slice(&[0x6a, 0]);
        call(&mut code, false, blob.slot_of("GetProcAddress"), false);
        code.extend_from_slice(&[0x6a, 2, 0x6a, 1, 0xff, 0xd0, 0xc3]);
        let p = file(false, &blob, code);
        let kernel = dependency(
            false,
            "kernel32.dll",
            0x60000000,
            &[
                (Some("GetProcAddress"), Exported::Rva(0x1100)),
                (Some("Fresh"), Exported::Rva(0x1000)),
            ],
        );
        let other = dependency(
            false,
            "other.dll",
            0x61000000,
            &[(Some("Fresh"), Exported::Rva(0x1000))],
        );
        let mut dump = Dump::new(
            p,
            if ambiguous {
                vec![kernel, other]
            } else {
                vec![kernel]
            },
        );
        dump.target(blob.slot_of("GetProcAddress"), 0x60001100);
        dump.patch(0x60001000, &[0xc2, 8, 0]);
        dump.patch(base(false) + 0x2f00, b"Fresh\0");
        if ambiguous {
            dump.patch(0x61001000, &[0xc2, 4, 0]);
        }
        let mut env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
        let r = probe_function(&mut env, &continued(&dump.primary)).unwrap();
        if ambiguous {
            assert!(has(&r, "PE0339"));
            assert!(
                r.findings
                    .entries
                    .iter()
                    .any(|f| f.message.contains("Ambiguous"))
            );
        } else {
            assert_eq!(r.ending, ProbeEnding::Returned);
            assert!(
                matches!(&r.calls[1].callee_pop_used,Some((8,PopSource::DerivedFromExport {module,file:None,..})) if module=="kernel32.dll")
            );
        }
    }
}

#[test]
fn computed_register_after_placeholder_is_candidate() {
    let blob = imports(true, &["Missing"]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of("Missing"), false);
    code.extend_from_slice(&[0x85, 0xc0, 0x0f, 0x95, 0xc3, 0xc3]); // test eax,eax; setnz bl; ret
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let r = probe_function(&mut env, &continued(&p)).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert_eq!(r.reg_provenance.gpr[3], Provenance::Run);
    assert_eq!(r.register_tier(3), Some(Tier::Candidate));
    let checked = file(true, &imports(true, &[]), vec![0xc3]);
    let mut env = ProbeEnvironment::new(&checked, checked.image()).unwrap();
    let r = probe_function(&mut env, &input(&checked)).unwrap();
    assert!(matches!(r.register_tier(3), Some(Tier::Observed { .. })));
    assert_eq!(r.register_tier(16), None);
}

#[test]
fn overflowing_x86_capture_range_builds_but_cannot_prove_a_pop() {
    let blob = imports(false, &["Missing"]);
    let p = x86_caller(2);
    let kernel = dependency(
        false,
        "kernel32.dll",
        0xffff0000,
        &[(Some("Missing"), Exported::Rva(0x1000))],
    );
    let mut dump = Dump::new(p, vec![kernel]);
    let mut impossible = dump.modules[1].clone();
    impossible.base_address = u64::MAX - 0x100;
    impossible.size = 0x20000;
    dump.modules.push(impossible);
    dump.modules[1].size = 0x20000; // crosses the x86 address-space end
    dump.target(blob.slot_of("Missing"), 0xffff1000);
    dump.patch(0xffff1000, &[0xc2, 8, 0]);
    let mut env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
    let r = probe_function(&mut env, &continued(&dump.primary)).unwrap();
    assert!(matches!(
        r.ending,
        ProbeEnding::StoppedAtUnmodelledImport { .. }
    ));
    assert!(has(&r, "PE0339"));
}
