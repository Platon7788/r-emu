# An external Windows client, the versioned source kit, and an independent answer

**Kit:** source commit 32547c0c, SHA-256 29bc2170b37f3cdf2e38d67fed48152b2f2a67444d47343b1ad57172c9e8940f. Two independent invocations of the stock packager produced identical ZIP bytes. Of the 574 members, 571 were identical to the previously tested b9b450ec ZIP. The only differences were STATUS.json, Cargo's VCS revision, and tests/differential/mode_probe.rs. No shipped engine code, consumer code or vendored dependency changed. release_accepted is false.

After fresh extraction, all 22 declared consumer test targets passed on both x86_64-pc-windows-msvc and i686-pc-windows-msvc: 120/120 per ABI, no ignored or filtered cases. The shipped executable reported EAX=42, the SIMD refusal at RIP=0x1003, and an unmapped fetch at 0x2000. The client used only the kit's locked and vendored dependencies. This is the core SDK, not a VectRE build or a test of its UI.

## Independent integration test

A second Rust workspace lived **outside** the extracted kit, with its own manifest and initially empty Cargo home, an offline lockfile generated there, and default features disabled on the path dependency. Cargo was passed the extracted engine's vendor configuration. Metadata put every dependency under engine-kit, not the maintainer's source checkout. Both native Windows client ABIs ran both 32- and 64-bit guests.

The first guest instruction begins at 0x1fff and crosses between separately mapped executable pages. The fixed six-instruction sequence is ADD EAX,1; ADC ECX,0; SUB EAX,1; SBB ECX,0; INC EAX; DEC ECX. Eight seed pairs include signed boundaries, carry-out and borrow-in. In the 64-bit guest the initial registers also have nonzero upper halves. The independent client checks the reported instruction-limit stop and cumulative retirement, runs one instruction per start using the previous public RIP, then separately runs the whole sequence in one start.

| Evidence | Observations | What was checked |
|---|---:|---|
| Each Remu64 Windows client | 112 each | 96 single-step states and 16 uninterrupted final states |
| Live pinned Unicorn 2.1.4, Windows x64 | 112 | Same fixed bytes, inputs and start schedule |
| Independent integer model | 112 | IP, two destinations, untouched register, and CF/PF/AF/ZF/SF/OF |
| Normal compiled PE32 and PE32+ CPU witnesses | 48 each | Real arithmetic registers and the six status flags after each fixed prefix |

The three emulator CSVs matched byte for byte and independently matched the integer model. The native witnesses matched both emulator clients and Unicorn on their **arithmetic fields**. They execute fixed inline instructions in ordinary process text, without a runtime code loader. Their own IP, stop reason and fetch layout are **not** guest comparisons. No host fault or timing was induced. The native register/flag proof does not certify the full differential harness.

Negative controls: a changed carry was rejected on exactly prefix five; a missing final row was rejected. Both controls also rejected altered native captures after recomputing the copied capture hash: the result is checked, not just its checksum.

## Replay and recapture

From the checkout root, run **python -IB docs/evidence/sdk-32547c0c/verify.py** for offline replay. It uses no installed Unicorn engine and runs no commands from evidence. Rows are (guest bits, seed, schedule, prefix, guest IP, accumulator, counter, sentinel, masked flags); the native rows omit guest IP, sentinel and schedule.

To recapture at the indicated source revision, run python -IB xtask/package_core.py with a new ZIP path under target/verification and extract it to consumer/. Place external_host.rs.txt at independent/src/main.rs, external-Cargo.toml.txt at independent/Cargo.toml and use a fresh Cargo home/target. From independent/ use cargo +stable --config <absolute path to consumer/engine-kit/.cargo/config.toml> generate-lockfile --offline, then run the same Cargo with run --locked --offline --target <abi> for both MSVC targets. Capture stdout to ext-<abi>.csv, and metadata --locked --offline --format-version 1 to ext-meta.json. The package is the only source of build dependencies. Keep each ABI's stdout for comparison.

Copy acquire.py into the containing verification folder and launch it from the checkout root under the already pinned Unicorn environment. It checks the installed DLL hash and version before any emulation. It takes no instruction stream or executable name from an input record. Build native_fixed.rs.txt (renamed native_fixed.rs) with rustc +stable --edition=2024 -C opt-level=2 --target <abi> and run each native executable on Windows. The PE machine identifiers were checked before accepting the native receipts. This material does not assert a release pass, broader ISA coverage or a speed advantage.
