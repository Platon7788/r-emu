# Metered CoW stores: guest faults and host payload exhaustion

The three public-API acceptance tests now live in
[`remu64/tests/cow_payload/gap_client.rs`](../../../remu64/tests/cow_payload/gap_client.rs).
They run as part of the regular workspace `cow_payload_test` target and the
offline integration kit's `cow_payload` target. From the workspace:

    cargo +stable test --offline --locked -p remu64 --test cow_payload_test gap_client::
    cargo +stable test --offline --locked -p remu64 --target i686-pc-windows-msvc --test cow_payload_test gap_client::

The fixture uses only synthetic in-memory data. It checks the exact write fault, retained usage, both ordinary and host code writes, and preserves host exhaustion on a mapped destination. Five progress/unknown span cases are each tested with zero and one page of quota; for a proved guest hole, backing materialization is never called. The fixed MOV store runs with a real repair hook in both guest modes: it reuses an existing page allowance, retries once, and commits the expected data. A mapped over-budget store must stop without invoking that hook. This measures unnecessary copies avoided, not elapsed time.

The three tests passed in native Windows x64 and x86 test executables. For this revision alone, the hardware differential, performance bands, full strict gate, and a release push remain separate qualifications.
