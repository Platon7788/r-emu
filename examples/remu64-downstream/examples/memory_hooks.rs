//! Untimed public-API memory and hook equivalence. Stdout: eight checked JSONL rows.
#[path = "../../../remu64/tests/common/memory_hook_workload.rs"]
mod workload;

fn main() -> std::io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let out = std::io::stdout().lock();
    match (args.next(), args.next()) {
        (None, None) => workload::verify(out),
        (Some(arg), None) if arg == "--pause-state" => workload::verify_options(out, true),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: memory_hooks [--pause-state]",
        )),
    }
}
