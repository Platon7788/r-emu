#!/usr/bin/env bash
# The mutation lab for task DEMANGLE-SIG (fix round 1, M3): how the rdex
# survivors in vendor/undname/mutants.recorded were measured, reproducibly.
#
# A mutant of rdex rebuilds all of rdex (three to five minutes a mutant on
# the host that measured it), so rdex's `demangle/msvc_signature.rs` is
# mutated in a small crate that holds, byte for byte, that file, the fork
# (`vendor/undname`) as a workspace member, rdex's `msvc`/`msvc_structured`
# and their helpers as `demangle/mod.rs` writes them (cut out of it by
# their doc lines, not by line numbers), and rdex's
# `tests/demangle_structure.rs` with `rdex::` read as `mutlab::`. What differs
# is only the shell around them: `on_own_stack`'s helper thread is a direct
# call (RUST_MIN_STACK gives the test threads the stack), and the error type
# has only the three variants these paths answer. The lab's own shims
# (`big_stack`, `DemangleError`'s Display) are not rdex code; a survivor in
# them is not a gap in rdex.
#
# Usage: rdex/tests/demangle_oracle/mutation_lab.sh <lab dir> <out dir> [base rev]
#   <lab dir>   a scratch directory, replaced
#   <out dir>   where cargo-mutants writes (<out>/rdex, <out>/fork)
#   [base rev]  the fork's diff is taken against it (default f345d170, the
#               commit task DEMANGLE-SIG started from)
# Then record the survivors, and the digest this prints, under the
# DEMANGLE-SIG section of vendor/undname/mutants.recorded; the test
# `the_mutation_record_measured_this_file` holds the record to the file.
set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
lab=${1:?lab dir}
out=${2:?out dir}
base=${3:-f345d170}

rm -rf "$lab"
mkdir -p "$out"
mkdir -p "$lab/src/demangle" "$lab/tests/demangle_oracle" "$lab/tests/witness"
cp -r "$root/vendor/undname" "$lab/undname"
rm -rf "$lab/undname/target"
cp "$root/rdex/src/demangle/msvc_signature.rs" "$lab/src/demangle/"
cp "$root/rdex/tests/demangle_oracle/"{sample.names,pdb_truth.tsv,pdb_known.tsv} "$lab/tests/demangle_oracle/"
cp "$root/vendor/undname/tests/witness/cl.tsv" "$lab/tests/witness/"
sed -e 's/rdex::/mutlab::/g' \
    -e 's#include_str!("../../vendor/undname/tests/witness/cl.tsv")#include_str!("witness/cl.tsv")#' \
    -e 's#include_str!("../../vendor/undname/mutants.recorded")#include_str!("../undname/mutants.recorded")#' \
    "$root/rdex/tests/demangle_structure.rs" |
  awk '/^fn the_mutation_record_measured_this_file/ { print "#[ignore = \"in the lab the file under test is the mutant\"]" } { print }' > "$lab/tests/demangle_structure.rs"

cat > "$lab/Cargo.toml" <<'TOML'
[workspace]
members = [".", "undname"]
resolver = "2"

[package]
name = "mutlab"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
undname = { package = "rdex-undname", path = "undname" }

[features]
serde = []

[lints.rust]
unexpected_cfgs = "allow"
TOML

mod="$root/rdex/src/demangle/mod.rs"
{
cat <<'RUST'
//! The DEMANGLE-SIG mutation lab (rdex/tests/demangle_oracle/mutation_lab.sh).
pub mod limits {
    pub const MAX_DEMANGLED_LEN: usize = 65_536;
    pub const MAX_MSVC_MANGLED_LENGTH: usize = 4096;
}

pub mod demangle {
    pub mod msvc_signature;
    use crate::limits::{MAX_DEMANGLED_LEN, MAX_MSVC_MANGLED_LENGTH};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Flavor {
        Msvc,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DemangleError {
        Rejected { flavor: Flavor, input: String, reason: String },
        RenderingTooLong { flavor: Flavor, input: String, max: usize },
        TooLong { flavor: Flavor, input: String, max: usize },
    }

    impl std::fmt::Display for DemangleError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }

    fn big_stack<T>(name: &str, f: fn(&str) -> Result<T, DemangleError>) -> Result<T, DemangleError> {
        if name.len() > MAX_MSVC_MANGLED_LENGTH {
            return Err(DemangleError::TooLong { flavor: Flavor::Msvc, input: name.into(), max: MAX_MSVC_MANGLED_LENGTH });
        }
        f(name)
    }

    pub fn msvc(name: &str) -> Result<String, DemangleError> {
        big_stack(name, msvc_here)
    }

    pub fn msvc_structured(name: &str) -> Result<msvc_signature::MsvcStructured, DemangleError> {
        big_stack(name, msvc_structured_here)
    }
RUST
# `msvc_here`, `msvc_refusal`, `msvc_limits` and its assertion; then
# `msvc_structured_here`: from each doc line to the end of its item.
sed -n '/^\/\/\/ \[`msvc`\] on the current stack/,/^const _: () = assert/p' "$mod"
sed -n '/^\/\/\/ \[`msvc_structured`\] on the current stack/,/^}/p' "$mod"
echo "}"
} > "$lab/src/lib.rs"

git -C "$root" diff "$base" -- vendor/undname/src | sed 's#vendor/undname/#undname/#g' > "$lab/fork.diff"

export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_MIN_STACK=67108864
cd "$lab"
cargo test -p mutlab --quiet
cargo mutants -p mutlab -f src/demangle/msvc_signature.rs -f src/lib.rs -j 6 --timeout 300 -o "$out/rdex" || true
cargo mutants -p rdex-undname --in-diff fork.diff --test-package rdex-undname --test-package mutlab -j 6 --timeout 300 -o "$out/fork" || true

echo "record the survivors of $out/rdex/mutants.out/missed.txt and $out/fork/mutants.out/missed.txt;"
echo "the digest to record is printed by: cargo test -p rdex --test demangle_structure the_mutation_record_measured_this_file"
