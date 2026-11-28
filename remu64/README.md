# remu64

A Rust x86 CPU emulator for running guest instructions against memory and registers owned by the caller. The core crate does not load Windows processes or require a native assembler. It uses `iced-x86` to decode instructions; the caller supplies the guest bytes.

## First bounded run

The included [simple example](examples/simple.rs) maps a read/execute page, installs a three-instruction arithmetic program with `write_code`, and runs it with an instruction limit. It checks the stop reason, resumes the same engine at its saved instruction pointer, and reads the result.

From the unpacked crate, with the locked dependencies available locally:

```console
cargo run --offline --locked --example simple
```

Expected program output: `stops=InstructionLimit,Until; RAX=0x1379`.

To try the same example in another Rust application, depend on the **directory containing this crate's Cargo.toml** (adjust the path to your checkout or unpacked archive):

```toml
[dependencies]
remu64 = { path = "../remu64" }
```

The example uses only the public `remu64` dependency. A bounded call returning `Ok` is not by itself evidence of completion: inspect `RunStop` before consuming the final state. `Until` means the requested address was reached, not that an arbitrary function returned.

The [embedding guide](https://github.com/Platon7788/r-emu/blob/main/docs/EMBEDDING.md) describes the workspace adapters and their separate contracts. No adapter or change to the host application is required to run this example.

License: [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
