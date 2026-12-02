## ADDED Requirements

### Requirement: Observed completion of Windows guest calls

The Windows-owned execution path SHALL classify a guest call as returned only when the engine reports reaching that invocation's return sentinel. A clean stop, terminal fault, or propagated unwind MUST NOT publish a register value as a return. A clean nested stop with no landing SHALL retain the existing stopped-call error contract.

#### Scenario: An ordinary Win32 or Win64 guest call reaches its sentinel

- **WHEN** a guest called through the public Windows guest-call boundary reaches the current frame's sentinel
- **THEN** the observed reason is `RunStop::Until`, the result is `CallOutcome::Returned`, and the caller's stack pointer is restored

#### Scenario: A user hook stops before or after decoding

- **WHEN** a user hook requests a clean stop before a guest instruction runs, even if it writes the frame's sentinel into IP
- **THEN** the call produces no returned value, it preserves the diagnostic stop state, and it does not invent an exception or an unwind landing

#### Scenario: An exception dispatcher observes an unwind landing

- **WHEN** an owned run stops with a landing for that run or an enclosing frame
- **THEN** it continues with the owned context or propagates the landing to its owner; it never classifies the landing as a normal return

### Requirement: Typed resource refusal while preparing a nested frame

An admitted frame preparation that then exhausts a real host-memory quota MUST preserve the resource, limit, and spent values. If an earlier preparation write cannot be undone, the worker SHALL be marked non-resumable before returning the refusal. Only a proven unchanged frame may be retried on the same worker.

#### Scenario: A shared COW stack hits a real payload ceiling

- **WHEN** writing an argument or sentinel requires a private copy and the backing refuses the allocation
- **THEN** the public call returns the typed resource refusal; no callee instruction executes, and the reported recovery policy reflects any already committed frame writes

### Requirement: Hook and sparse backing behavior is explicit at the execution boundary

The supported public hook and memory contracts SHALL distinguish a cooperative stop, an attempted access, and committed execution. Behavior outside the tested backing or cancellation profile MUST be named rather than inferred from a green partial matrix.

#### Scenario: A Windows guest loop forwards REP checkpoints

- **WHEN** a public hook requests a stop at a REP checkpoint
- **THEN** the boundary preserves the already committed prefix, the restart IP of the same REP instruction, and the remaining count; a clean stop is not completion of the call

#### Scenario: A backing is repaired at a wrapped fetch address

- **WHEN** the current decoded chunk must be refreshed after a repair and guest IP has wrapped
- **THEN** refresh uses the address actually read, at most once without another hook offer; a stop performs no retry, and earlier chunks are not promised to form an atomic snapshot

#### Scenario: A truncated backing offers fewer bytes than the decoder lookahead

- **WHEN** a supported instruction is next to unavailable backing data
- **THEN** tests distinguish bytes needed for that instruction from lookahead and record the precise result or explicit limit of the supported backing contract on both cold and warm cache paths
