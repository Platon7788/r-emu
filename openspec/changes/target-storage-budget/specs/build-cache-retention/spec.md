## ADDED Requirements

### Requirement: Post-build cache retention
The checkout SHALL use a soft limit of 75,000,000,000 bytes without stopping or rejecting a build or changing its result because of this limit.

#### Scenario: Oversized idle checkout
- **WHEN** target exceeds the limit after a build
- **THEN** prune recognized idle compilation caches towards 65 GB and report measured occupancy.

#### Scenario: Active or non-disposable data
- **WHEN** a profile is in use or data cannot be safely identified as reproducible
- **THEN** preserve it even if the tree stays above budget.

#### Scenario: Direct Cargo invocation on Windows
- **WHEN** the current-user maintenance task is installed and a build runs outside the managed wrapper
- **THEN** retry at an idle opportunity; never terminate that build.
