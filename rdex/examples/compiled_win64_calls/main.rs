//! Verify only the trusted Win64 DLL built from rdex/tests/probe_fixture/probe_fns.c.
mod consumer;
use anyhow::{Context, Result, ensure};
use rdex::PeProcess;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .context("usage: compiled_win64_calls <trusted probe_fns.dll>")?;
    ensure!(args.next().is_none(), "only the fixture path is accepted");
    let pe = PeProcess::open(&path).with_context(|| format!("opening fixture {path:?}"))?;
    for (name, value) in consumer::verify(&pe)? {
        println!("{name}={value} returned=true");
    }
    Ok(())
}
