# What the stock loop ratio measures

Untimed observation on 16872ff8, Windows x64. Two consecutive calls per engine used the stock benchmark runner (3,000,000 instructions per call, restart at CODE_BASE). The hit counter increments only after a successful validated lookup; the decode counter increments immediately before Decoder::with_ip. Neither counter was present in timing builds.

| Guest | First: hits / decodes | Second: hits / decodes |
|---|---:|---:|
| hot_loop | 2,999,997 / 3 | 3,000,000 / 0 |
| straight_line | 2,998,975 / 1,025 | 3,000,000 / 0 |
| two jumps 4,096 bytes apart (collision control) | 0 / 3,000,000 | 0 / 3,000,000 |

Thus repeated guest decoding cannot explain a steady-state difference between these two stock loops on this engine. This says nothing about CPU hardware caches or the historic reference host. A ratio alone cannot attribute a cause: the hot loop contains two increments and a jump, versus 1,024 increments and a jump in the other. In the direct-mapped collision control both jump addresses deliberately occupy the same slot. The performance record and its tolerances remain unchanged.

## Reproduce in a disposable checkout

Declare zero-initialized public AtomicUsize counters OBS_HITS and OBS_DECODES in remu64/src/lib.rs. In the execution context decode path, increment OBS_HITS inside the successful decode_cache.lookup branch, and OBS_DECODES immediately before constructing the decoder on the fallback path (Ordering::Relaxed). Save the following as remu64/examples/temp_observe_stock_hit.rs and run cargo +stable run --release --frozen -p remu64 --example temp_observe_stock_hit. Do not time this instrumented executable.

```rust
#[allow(dead_code)]
#[path="../benches/common/mod.rs"] mod stock;
use std::sync::atomic::Ordering;
use remu64::{Register, OBS_HITS, OBS_DECODES};
fn observation() -> (usize,usize) {
    (OBS_HITS.swap(0,Ordering::Relaxed),OBS_DECODES.swap(0,Ordering::Relaxed))
}
fn main() {
    const N:usize=3_000_000;
    let hot=stock::hot_loop_code();let straight=stock::straight_line_code(stock::STRAIGHT_LINE_BODY);
    let mut alias=vec![0x90;4096+5];
    alias[..5].copy_from_slice(&[0xe9,0xfb,0x0f,0,0]);
    alias[4096..].copy_from_slice(&[0xe9,0xfb,0xef,0xff,0xff]);
    for (name,code,cold) in [("hot_loop",hot,3),("straight_line",straight,1025),("alias_control",alias,N)] {
        let mut e=stock::engine_with(&code);
        for phase in 0..2 {
            let ip=stock::run_engine(&mut e,N);
            let (hits,decodes)=observation();
            let expected=if phase==0 || name=="alias_control"{cold}else{0};
            assert_eq!((hits,decodes),(N-expected,expected),"{name} phase {phase}");
            if name=="alias_control"{assert_eq!(ip,stock::CODE_BASE);}
            println!("{name} pass={phase} hits={hits} decodes={decodes} rip={ip} rax={} rbx={}",e.reg_read(Register::RAX),e.reg_read(Register::RBX));
        }
    }
}
```
