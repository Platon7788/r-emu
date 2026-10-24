//! Controller's S3 fixes: shared bulk work, cancellation and scoped isolation.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn bulk(name: &'static str) -> PeProcess {
    let blob = imports(true, &[name]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of(name), true);
    file(true, &blob, code)
}
fn mapped(env: &mut ProbeEnvironment<'_>) {
    env.state
        .engine()
        .memory
        .map(0x10000, 0x20000, Permission::READ | Permission::WRITE)
        .unwrap();
    env.state
        .engine()
        .memory
        .write(0x10000, &vec![1; 0x20000])
        .unwrap();
    env.state.retake_snapshot();
}
#[test]
fn imported_bulk_writes_share_the_byte_budget_without_entering_write_log() {
    for name in ["memset", "memcpy", "memmove", "memcpy_s"] {
        let p = bulk(name);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        mapped(&mut env);
        let args = match name {
            "memset" => vec![
                ProbeArg::Int(0x10000),
                ProbeArg::Int(0x5a),
                ProbeArg::Int(8192),
            ],
            "memcpy_s" => vec![
                ProbeArg::Int(0x10000),
                ProbeArg::Int(8192),
                ProbeArg::Int(0x20000),
                ProbeArg::Int(8192),
            ],
            _ => vec![
                ProbeArg::Int(0x10000),
                ProbeArg::Int(0x20000),
                ProbeArg::Int(8192),
            ],
        };
        env.state
            .engine()
            .memory
            .write(0x20000, &vec![0x5a; 8192])
            .unwrap();
        env.state.retake_snapshot();
        let mut input = input(&p).with_args(args);
        input.limits.max_bytes_written = 1024;
        let r = probe_function(&mut env, &input).unwrap();
        assert_eq!(
            r.ending,
            ProbeEnding::WorkLimit {
                bound: WorkBound::BytesWritten,
                count: 1025,
                at: base(true) + 0x1000
            }
        );
        assert_eq!(r.bytes_written, 1024);
        assert!(r.writes.is_empty());
        assert_eq!(env.state.engine().memory.read_u8(0x103ff).unwrap(), 0x5a);
        assert_eq!(env.state.engine().memory.read_u8(0x10400).unwrap(), 1);
        assert!(env.state.win_state().run_records.work.is_none());
    }
}
#[test]
fn bulk_copy_compare_and_search_obey_the_access_bound() {
    for name in ["memcpy", "memcmp", "memchr", "strstr"] {
        let p = bulk(name);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        mapped(&mut env);
        let mut args = vec![
            ProbeArg::Int(0x10000),
            ProbeArg::Int(0x20000),
            ProbeArg::Int(8192),
        ];
        if name == "memchr" {
            args[1] = ProbeArg::Int(0);
        }
        let mut input = input(&p).with_args(args);
        input.limits.max_accesses = 128;
        let r = probe_function(&mut env, &input).unwrap();
        assert_eq!(
            r.ending,
            ProbeEnding::WorkLimit {
                bound: WorkBound::Accesses,
                count: 129,
                at: base(true) + 0x1000
            }
        );
        assert_eq!(r.bytes_written, 0);
        assert!(r.writes.is_empty());
    }
}
#[test]
fn imported_memset_cancel_is_polled_mid_copy_and_bridge_is_removed() {
    let p = bulk("memset");
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    mapped(&mut env);
    let input = input(&p).with_args(vec![
        ProbeArg::Int(0x10000),
        ProbeArg::Int(0x5a),
        ProbeArg::Int(32768),
    ]);
    let asks = Arc::new(AtomicUsize::new(0));
    let seen = asks.clone();
    let options =
        ProbeOptions::new().with_cancel(Arc::new(move || seen.fetch_add(1, Ordering::Relaxed) > 0));
    assert_eq!(
        probe_function_with(&mut env, &input, &options),
        Err(ProbeRefusal::Cancelled)
    );
    assert_eq!(asks.load(Ordering::Relaxed), 2);
    assert_eq!(env.state.engine().memory.read_u8(0x10000).unwrap(), 0x5a);
    assert_eq!(env.state.engine().memory.read_u8(0x10fff).unwrap(), 1);
    assert!(env.state.win_state().run_records.work.is_none());
    // A subsequent plain public helper has no inherited meter/cancel.
    crate::winapi::crt::fill(env.state.engine(), 0x10000, 0x33, 8192).unwrap();
    assert_eq!(env.state.engine().memory.read_u8(0x11fff).unwrap(), 0x33);
}
#[test]
fn guest_stores_and_shim_work_spend_one_budget() {
    let blob = imports(true, &["memset"]);
    let mut code = vec![0xc6, 1, 0x22]; // guest store into RCX before the tail shim.
    call(&mut code, true, blob.slot_of("memset"), true);
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    mapped(&mut env);
    let mut input = input(&p).with_args(vec![
        ProbeArg::Int(0x10000),
        ProbeArg::Int(0x5a),
        ProbeArg::Int(8192),
    ]);
    input.limits.max_bytes_written = 1024;
    let r = probe_function(&mut env, &input).unwrap();
    assert!(matches!(
        r.ending,
        ProbeEnding::WorkLimit {
            bound: WorkBound::BytesWritten,
            count: 1025,
            ..
        }
    ));
    assert_eq!(r.bytes_written, 1024);
    assert_eq!(r.writes.len(), 1);
    assert_eq!(r.writes[0].end - r.writes[0].start, 1);
    assert_eq!(env.state.engine().memory.read_u8(0x103ff).unwrap(), 1);
}

#[test]
fn virtual_alloc_commit_spends_accesses_but_no_store_bytes() {
    let blob = imports(true, &["VirtualAlloc"]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of("VirtualAlloc"), true);
    code.resize(0x100, 0x90);
    code.extend_from_slice(&[0xc6, 0x01, 0x5a, 0xc3]); // mov byte [rcx], 5a; ret
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let mut i = input(&p).with_args(vec![
        ProbeArg::Int(0),
        ProbeArg::Int(1 << 20),
        ProbeArg::Int(0x3000),
        ProbeArg::Int(4),
    ]);
    i.limits.max_bytes_written = 1;
    let allocated = probe_function(&mut env, &i).unwrap();
    assert_eq!(allocated.ending, ProbeEnding::Returned);
    assert_eq!(allocated.bytes_written, 0);
    assert!(allocated.accesses >= 256);
    let address = allocated.regs_after.gpr[0];
    assert_ne!(address, 0);
    // Freeze the committed allocation, then measure its single guest store.
    env.state.retake_snapshot();
    i.entry_va = base(true) + 0x1100;
    i.args = vec![ProbeArg::Int(address)];
    let stored = probe_function(&mut env, &i).unwrap();
    assert_eq!(stored.ending, ProbeEnding::Returned);
    assert_eq!(stored.bytes_written, 1);
    assert_eq!(env.state.engine().memory.read_u8(address).unwrap(), 0x5a);
}

#[test]
fn virtual_memory_search_stop_wins_over_a_register_only_spin() {
    let blob = imports(true, &["VirtualAlloc"]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of("VirtualAlloc"), false);
    code.extend_from_slice(&[0x31, 0xc0, 0xeb, 0xfc]);
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let mut i = input(&p).with_args(vec![
        ProbeArg::Int(0),
        ProbeArg::Int(1 << 20),
        ProbeArg::Int(0x2000),
        ProbeArg::Int(4),
    ]);
    i.limits.max_accesses = 10;
    let r = probe_function(&mut env, &i).unwrap();
    assert!(matches!(
        r.ending,
        ProbeEnding::WorkLimit {
            bound: WorkBound::Accesses,
            count: 11,
            ..
        }
    ));
    assert!(r.steps < i.limits.max_steps);
}
