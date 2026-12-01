# Selected snapshot thread: two native Windows callers

Both an i686 and an x86_64 MSVC **host process** ran the same external Rust test. In each process the two **guest** Win32 threads returned 20 and 42, and the Win64 guest returned 42. A captured-only Win32 call reported a missing four-byte read at 0x410040; requesting the wrong thread width returned a typed refusal. The ordinary client used its own Cargo.lock and rdex path dependency with default features disabled. This is a fresh function call using an authored 20 KiB snapshot, **not** resumption of captured CPU context, not a test of the engine-only SDK ZIP, and not a performance result.

To replay the archived stdout from the repository root:

    python -IB docs/evidence/selected-thread-bccd999c/verify.py

To build and execute new native clients on Windows with both MSVC Rust targets and their linkers installed, run the following separately in a checkout of the recorded revision. Use previously empty, distinct Cargo target directories. The two processes each exercise both guest widths.

    cargo +stable test --offline --locked --manifest-path examples/rdex-downstream/Cargo.toml --target i686-pc-windows-msvc --target-dir target/selected-i686 --test snapshot_call -- --test-threads=1 --color never --show-output
    cargo +stable test --offline --locked --manifest-path examples/rdex-downstream/Cargo.toml --target x86_64-pc-windows-msvc --target-dir target/selected-x64 --test snapshot_call -- --test-threads=1 --color never --show-output

The receipt records source identity, toolchain, actual executable digests and stdout digests. Native collection built each test with --no-run, checked the PE machine before launch and captured its stdout without re-encoding. Offline replay verifies that output with the embedding pack's ordinary snapshot checker; it does not rebuild or authenticate a Windows executable.
