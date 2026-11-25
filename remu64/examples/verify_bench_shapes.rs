//! Reproduce canonical engine passes without running Criterion or the ratios timer.
#[path = "../benches/shape_contract/mod.rs"]
pub mod contract;
use contract::Shape::{Cold, Hot, Straight};

fn state(s: &contract::State) -> String {
    format!(
        r#"{{"rip":{},"gprs":{:?},"rflags":{}}}"#,
        s.rip, s.gprs, s.rflags
    )
}

// Losslessly encode the image the engine actually ran. Only the long prefix
// of INC RAX instructions is compressed; the tail is literal x86 bytes.
fn replay(profile: &str, shape: contract::Shape, count: usize, run: &contract::Verified) {
    let repeats = run
        .image
        .as_chunks::<3>()
        .0
        .iter()
        .take_while(|b| **b == [0x48, 0xff, 0xc0])
        .count();
    let tail = &run.image[3 * repeats..];
    let pages = run.image.len().div_ceil(4096);
    let [first, second] = run.after.as_slice() else {
        unreachable!()
    };
    println!(
        concat!(
            r#"{{"schema":1,"profile":"{}","shape":"{:?}","mode":64,"page_size":4096,"base":{},"pages":{},"permissions":"rwx","#,
            r#""image":{{"unit":[72,255,192],"repeat":{},"tail":{:?}}},"begin":{},"until":0,"timeout":0,"count":{},"#,
            r#""initial":{},"after":[{},{}]}}"#
        ),
        profile,
        shape,
        contract::workloads::CODE_BASE,
        pages,
        repeats,
        tail,
        contract::workloads::CODE_BASE,
        count,
        state(&run.initial),
        state(first),
        state(second)
    );
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let export = match args.as_slice() {
        [] => false,
        [arg] if arg == "--replay-jsonl" => true,
        _ => {
            eprintln!("usage: verify_bench_shapes [--replay-jsonl]");
            std::process::exit(2);
        }
    };
    for (profile, shape, count) in [
        ("ratios", Hot, 3_000_000),
        ("ratios", Straight, 3_000_000),
        ("ratios", Cold, 3_000_000),
        ("criterion", Hot, 100_000),
        ("criterion", Straight, 100_000),
        ("criterion", Cold, 1_000_000),
    ] {
        let run = contract::verify(shape, &[count, count], None);
        if export {
            replay(profile, shape, count, &run);
            continue;
        }
        for (i, state) in run.after.iter().enumerate() {
            let (rip, rax, rbx, flags) = (state.rip, state.gprs[0], state.gprs[1], state.rflags);
            let pass = i + 1;
            println!(
                r#"{{"profile":"{profile}","shape":"{shape:?}","pass":{pass},"count":{count},"rip":{rip},"rax":{rax},"rbx":{rbx},"rflags":{flags}}}"#
            );
        }
    }
}
