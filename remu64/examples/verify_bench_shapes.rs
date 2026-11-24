//! Reproduce canonical engine passes without running Criterion or the ratios timer.
#[path = "../benches/shape_contract/mod.rs"]
pub mod contract;
use contract::Shape::{Cold, Hot, Straight};

fn main() {
    for (profile, shape, count) in [
        ("ratios", Hot, 3_000_000),
        ("ratios", Straight, 3_000_000),
        ("ratios", Cold, 3_000_000),
        ("criterion", Hot, 100_000),
        ("criterion", Straight, 100_000),
        ("criterion", Cold, 1_000_000),
    ] {
        for (i, [rip, rax, rbx, flags]) in contract::verify(shape, &[count, count], None)
            .into_iter()
            .enumerate()
        {
            let pass = i + 1;
            println!(
                r#"{{"profile":"{profile}","shape":"{shape:?}","pass":{pass},"count":{count},"rip":{rip},"rax":{rax},"rbx":{rbx},"rflags":{flags}}}"#
            );
        }
    }
}
