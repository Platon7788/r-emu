# Post-build target retention

## Why
The owner removed a target tree of approximately 300 GB. Replace whole-target cleaning with regular, scoped cache reclamation.

## What Changes
Use a soft 75,000,000,000 byte limit: never stop or reject a build due to this limit. Check after builds and periodically when idle; preserve deliverables and unknown data.

## Impact
Project build tooling, Windows developer setup, and cache placement. No emulator or VectRE changes.
