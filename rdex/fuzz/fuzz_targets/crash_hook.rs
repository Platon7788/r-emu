//! The panic hook that lets libFuzzer see a panic on Windows (task FUZZ).
//!
//! libfuzzer-sys installs a hook that ends the process on a panic with
//! `std::process::abort`, which on Windows is `__fastfail`: the process
//! ends without raising anything libFuzzer handles, so libFuzzer writes no
//! `crash-*` artifact and a finding is lost (measured: the panic's message
//! printed, and the artifact directory stayed empty). The C runtime's
//! `abort` raises `SIGABRT` first, which libFuzzer handles by default
//! (`-handle_abrt=1`): it writes the input as an artifact and exits.

pub fn install() {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("{info}");
        #[cfg(windows)]
        {
            unsafe extern "C" {
                fn abort() -> !;
            }
            // SAFETY: the C runtime's `abort` takes no arguments and touches
            // no Rust state; it raises `SIGABRT` (libFuzzer's handler writes
            // the artifact and exits) and never returns.
            unsafe { abort() }
        }
        #[cfg(not(windows))]
        std::process::abort();
    }));
}
