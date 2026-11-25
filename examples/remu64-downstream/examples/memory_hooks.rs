//! Untimed public-API memory and hook equivalence. Stdout: eight checked JSONL rows.
#[path = "../../../remu64/tests/common/memory_hook_workload.rs"]
mod workload;

fn main() -> std::io::Result<()> {
    workload::verify(std::io::stdout().lock())
}
