//! A standalone host check must never start the gate or report a release pass.
use std::process::Command;

#[test]
fn gate_host_reports_missing_prerequisites_without_starting_the_gate() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("gate-host")
        // A regular file is never a valid corpus directory.
        .env("XTASK_DUMP_FOLDER_CORPUS", env!("CARGO_BIN_EXE_xtask"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(err.contains("HOST PREFLIGHT FAILED"), "{err}");
    assert!(
        err.contains("(RDEX_DUMP_FOLDER_CORPUS) is not a directory"),
        "{err}"
    );
    assert!(
        !err.contains("== [1/") && !err.contains("GATE PASSED"),
        "{err}"
    );
}

#[test]
fn gate_host_refuses_gate_flags_and_does_not_probe_the_host() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["gate-host", "--no-host-lock"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("gate-host takes no arguments"), "{err}");
}
