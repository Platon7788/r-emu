use std::{fs, path::Path};

#[test]
fn standalone_core_ships_the_workspace_license_texts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for name in ["LICENSE-MIT", "LICENSE-APACHE"] {
        let workspace = fs::read(root.join(name)).unwrap();
        let packaged = fs::read(root.join("remu64").join(name)).unwrap();
        assert_eq!(
            workspace, packaged,
            "remu64/{name} differs from the workspace text"
        );
    }
}
