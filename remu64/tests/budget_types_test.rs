//! The public budget vocabulary and the exact scope of runtime enforcement.
//! Only the enforced resource ledgers may construct refusals; loader code preserves
//! its typed cause instead of manufacturing a different budget error.
//!
//! The three sizes the new variant could have widened — `EmulatorError`,
//! `Result<u64>` and `Result<()>`, all 32 bytes — are pinned as `const _` in
//! `remu64/src/error.rs` beside the enum, where the compiler checks them on
//! every build rather than only when a test is run. They are deliberately not
//! restated here.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use remu64::{Budget, BudgetResource, BudgetSpent, EmulatorError};

/// The four resources, in the order [`Budget`] declares its fields.
const RESOURCES: [BudgetResource; 4] = [
    BudgetResource::Instructions,
    BudgetResource::WallTime,
    BudgetResource::Calls,
    BudgetResource::HostMemory,
];

/// A default budget is *no* budget: every field `None`, which is what "the
/// engine behaves exactly as it did before" is spelled as.
///
/// Written field by field rather than as `Budget::default() == Budget::new()`
/// or against a literal, so that a field which gains a non-`None` default has
/// to be named in the diff that breaks this.
#[test]
fn a_default_budget_is_unlimited_in_every_field() {
    let unlimited = Budget::default();

    assert_eq!(
        unlimited.instructions, None,
        "an unset instruction limit is None, not Some(u64::MAX): the absence of a ceiling is a different thing from a very high one"
    );
    assert_eq!(
        unlimited.wall_time, None,
        "no wall-clock ceiling by default"
    );
    assert_eq!(unlimited.calls, None, "no call ceiling by default");
    assert_eq!(
        unlimited.host_bytes, None,
        "no host-byte ceiling by default"
    );

    assert_eq!(
        unlimited,
        Budget {
            instructions: None,
            wall_time: None,
            calls: None,
            host_bytes: None,
        },
        "and those four are the whole of it, so a fifth field would show here"
    );
}

/// `BudgetSpent::default()` is a run that has spent nothing — the counters are
/// plain, so there is no "unlimited" to express on this side.
#[test]
fn a_default_spent_is_a_run_that_has_spent_nothing() {
    let spent = BudgetSpent::default();
    assert_eq!(spent.instructions, 0);
    assert_eq!(spent.wall_time, Duration::ZERO);
    assert_eq!(spent.calls, 0);
    assert_eq!(spent.host_bytes, 0);
}

/// [`Budget`] is `Copy`, which the doc argues for at the type; this is the part
/// a reader can check.
///
/// It matters because `set_budget(b)` must not cost the caller its `b`, and
/// because a `Duration` field is the only reason the question comes up at all.
#[test]
fn a_budget_is_copy_so_handing_one_over_does_not_consume_it() {
    fn takes_by_value(b: Budget) -> Option<u64> {
        b.instructions
    }

    let budget = Budget {
        instructions: Some(1_000),
        wall_time: Some(Duration::from_millis(500)),
        ..Budget::default()
    };
    assert_eq!(takes_by_value(budget), Some(1_000));
    assert_eq!(
        takes_by_value(budget),
        Some(1_000),
        "the second call proves the first did not move it"
    );
    assert_eq!(
        budget.wall_time,
        Some(Duration::from_millis(500)),
        "and the original is still readable afterwards"
    );
}

/// The four resources are four, and they do not share a name or a unit.
///
/// A table with two entries accidentally the same would make two different
/// refusals read identically, which is the failure a message test cannot see
/// when it only checks one resource.
#[test]
fn each_resource_has_its_own_name_and_its_own_unit() {
    let names: BTreeSet<String> = RESOURCES.iter().map(ToString::to_string).collect();
    assert_eq!(names.len(), 4, "four distinct names, got {names:?}");

    let units: BTreeSet<&str> = RESOURCES.iter().map(|r| r.unit()).collect();
    assert_eq!(units.len(), 4, "four distinct units, got {units:?}");

    assert_eq!(
        BudgetResource::WallTime.unit(),
        "ms",
        "wall time's numbers are milliseconds, and this is the only place that says so"
    );
    assert_eq!(BudgetResource::HostMemory.unit(), "bytes");
}

/// The sentence a budget refusal prints, pinned the way the far-transfer
/// refusal is (see `far_branch_test.rs`): phrases rather than whole sentences,
/// so that rewording the explanation is free and changing what the refusal is
/// *called* — or which numbers it carries — is not.
///
/// Checked for all four resources, because the one thing that varies between
/// them is the pair of words a consumer reads to find out what ran out.
#[test]
fn a_budget_refusal_names_the_resource_the_limit_and_what_was_spent() {
    for (i, resource) in RESOURCES.iter().enumerate() {
        // Distinct per resource, and distinct from each other, so a message
        // that hard-coded one of them cannot pass.
        let limit = 100 + i as u64;
        let spent = 200 + i as u64;
        let unit = resource.unit();
        let message = EmulatorError::BudgetExhausted {
            resource: *resource,
            limit,
            spent,
        }
        .to_string();

        assert!(
            message.starts_with("Budget exhausted: "),
            "{resource}: the refusal introduces itself by that name, which is what a consumer printing the error sees and what a bug report quotes: {message}"
        );
        // Each number is checked *with the words that give it its role*, not
        // merely for being present somewhere. An earlier draft of this test
        // asked only whether the message contained `{limit} {unit}` and
        // `{spent} {unit}`, and a message with the two swapped passed it —
        // both substrings are still there, in the wrong places. That is
        // exactly the bug a consumer reading the sentence would act on.
        assert!(
            message.contains(&format!("{resource} limit of {limit} {unit}")),
            "{resource}: says which of the four ceilings it was and what that ceiling was, in its own unit: {message}"
        );
        assert!(
            message.contains(&format!("{spent} {unit} spent")),
            "{resource}: and what had been spent against it, marked as spent rather than as the limit: {message}"
        );
    }
}

type BudgetSite = (&'static str, &'static str);

// Only these four ledgers may originate the engine error. Pin the resource,
// limit and spent expressions together, not just the error variant's name.
const ORIGINS: &[BudgetSite] = &[
    (
        "remu64/src/engine/call_budget.rs",
        "return Err(EmulatorError::BudgetExhausted {
resource: BudgetResource::Calls,
limit,
spent: b.spent,
});",
    ),
    (
        "remu64/src/engine/instruction_budget.rs",
        "return Err(EmulatorError::BudgetExhausted {
resource: BudgetResource::Instructions,
limit,
spent: self.spent,
});",
    ),
    (
        "remu64/src/engine/wall_time_budget.rs",
        "return Err(EmulatorError::BudgetExhausted {
resource: BudgetResource::WallTime,
limit: millis(limit),
spent: millis(spent),
});",
    ),
    (
        "remu64/src/memory/host_payload.rs",
        "Err(EmulatorError::BudgetExhausted {
resource: BudgetResource::HostMemory,
limit: self.ceiling,
spent: self.used,
})",
    ),
];

// Declaration, observation, original-error forwarding, or projection into
// a distinct rdex type. Each entry admits exactly one reviewed use in its
// named file. No exception for an entire file, a match arm or a test module.
const NON_ORIGINS: &[BudgetSite] = &[
    (
        "remu64/src/engine/host_refusal.rs",
        "matches!(
e,
EmulatorError::BudgetExhausted {
resource: crate::BudgetResource::HostMemory,
..
}
)",
    ),
    (
        "remu64/src/error.rs",
        "BudgetExhausted {
resource: crate::budget::BudgetResource,
limit: u64,
spent: u64,
},",
    ),
    (
        "remu64/src/error.rs",
        "EmulatorError::BudgetExhausted {
resource,
limit,
spent,
} => {",
    ),
    (
        "rdex/src/execution_controller.rs",
        r#"e @ EmulatorError::BudgetExhausted { .. } => {
let message = format!("Emulation error: {e}");
anyhow::Error::new(e).context(message)
}"#,
    ),
    (
        "rdex/src/winapi/exceptions.rs",
        "error @ EmulatorError::BudgetExhausted { .. } => error,",
    ),
    (
        "rdex/src/winapi/thread_data.rs",
        "Err(error @ EmulatorError::BudgetExhausted { .. }) => return Err(error),",
    ),
    (
        "rdex/src/winapi/thread_data.rs",
        "Err(error @ EmulatorError::BudgetExhausted { .. }) => Err(error),",
    ),
    (
        "rdex/src/winapi/thread_data.rs",
        "matches!(
refused,
Err(EmulatorError::BudgetExhausted {
resource: BudgetResource::HostMemory,
limit: 0,
spent: 0,
})
),",
    ),
    (
        "rdex/src/winapi/world/libraries.rs",
        r#"if matches!(
e.downcast_ref::<EmulatorError>(),
Some(EmulatorError::BudgetExhausted { .. })
) {
e.downcast::<EmulatorError>()
.unwrap_or_else(|e| refused(name, format!("{e:#}")))
} else {
refused(name, format!("{e:#}"))
}"#,
    ),
    (
        "rdex/src/emulate/tests.rs",
        "matches!(declined, Err(EmulatorError::BudgetExhausted {
resource: BudgetResource::HostMemory, limit: actual, spent,
}) if actual == limit && spent == retained),",
    ),
    (
        "rdex/src/emulate/tests.rs",
        "matches!(&error, ProbeRefusal::BudgetExhausted {
operation: where_, resource: crate::facts::BudgetResource::HostMemory,
limit, spent, ..
} if *where_ == operation && *limit == ceiling && *spent <= ceiling),",
    ),
    (
        "rdex/src/function_probe.rs",
        "#[non_exhaustive]
BudgetExhausted {
at: u64,
resource: crate::BudgetResource,
limit: u64,
spent: u64,
},",
    ),
    // The setup and frame-refusal enums each declare this shape.
    ("rdex/src/function_probe.rs", OPERATION_REFUSAL_DECLARATION),
    ("rdex/src/function_probe.rs", OPERATION_REFUSAL_DECLARATION),
    (
        "rdex/src/function_probe/run.rs",
        "match error.downcast_ref::<remu64::EmulatorError>() {
Some(remu64::EmulatorError::BudgetExhausted {
resource,
limit,
spent,
}) => Some((*resource, *limit, *spent)),
_ => None,
}",
    ),
    (
        "rdex/src/function_probe/run.rs",
        "let cause = match budget_refusal(&error) {
Some((resource, limit, spent)) => EnvironmentCause::BudgetExhausted {
operation: what,
resource,
limit,
spent,
},",
    ),
    (
        "rdex/src/function_probe/run.rs",
        "match budget_refusal(&error) {
Some((resource, limit, spent)) => ProbeRefusal::BudgetExhausted {
operation: what,
resource,
limit,
spent,
},",
    ),
    (
        "rdex/src/function_probe/run.rs",
        "let ending = if let Err(RunError::Engine(remu64::EmulatorError::BudgetExhausted {
resource,
limit,
spent,
})) = &outcome
{
ProbeEnding::BudgetExhausted {
at: rip,
resource: *resource,
limit: *limit,
spent: *spent,
}",
    ),
    (
        "rdex/src/function_probe/run.rs",
        "ProbeEnding::BudgetExhausted { resource, limit, spent, at, .. } => findings.push(Refusal::degraded(",
    ),
];

const OPERATION_REFUSAL_DECLARATION: &str = "#[non_exhaustive]
BudgetExhausted {
operation: &'static str,
resource: crate::BudgetResource,
limit: u64,
spent: u64,
},";

/// Pin the budget refusal sites across the workspace. This is a conservative
/// source audit, not a Rust parser: unfamiliar spellings fail for review.
#[test]
fn only_enforced_resources_construct_runtime_budget_refusals() {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("remu64/ has a workspace root above it")
        .to_path_buf();
    let sites: Vec<_> = ORIGINS.iter().chain(NON_ORIGINS).copied().collect();
    let mut seen = vec![false; sites.len()];
    let mut unexpected = Vec::new();

    for tree in ["remu64/src", "rdex/src"] {
        let root = workspace.join(tree);
        let mut files = Vec::new();
        collect_rust_files(&root, &mut files);
        assert!(files.len() > 5, "{tree}: incomplete source walk");
        files.sort();
        for file in files {
            let text = fs::read_to_string(&file)
                .unwrap_or_else(|e| panic!("could not read {}: {e}", file.display()));
            let relative = file
                .strip_prefix(&workspace)
                .expect("scanned path under the workspace")
                .to_string_lossy()
                .replace('\\', "/");
            audit_budget_sites(&relative, &text, &sites, &mut seen, &mut unexpected);
        }
    }

    let missing: Vec<_> = sites
        .iter()
        .zip(seen)
        .filter_map(|(site, seen)| (!seen).then_some(site))
        .collect();
    assert!(
        unexpected.is_empty() && missing.is_empty(),
        "Unreviewed budget refusal sites: {unexpected:#?}; missing audited sites: {missing:#?}"
    );
}

fn audit_budget_sites(
    path: &str,
    text: &str,
    sites: &[BudgetSite],
    seen: &mut [bool],
    unexpected: &mut Vec<String>,
) {
    let lines: Vec<_> = text
        .lines()
        .map(str::trim)
        .enumerate()
        .filter(|(_, line)| !line.starts_with("//"))
        .collect();
    let mut at = 0;
    while let Some(&(number, line)) = lines.get(at) {
        let approved = sites
            .iter()
            .zip(seen.iter_mut())
            .find_map(|(&(file, code), seen)| {
                if path != file || *seen {
                    return None;
                }
                let len = code.lines().count();
                let footprint = lines.get(at..at + len)?;
                if footprint.iter().map(|(_, line)| *line).eq(code.lines()) {
                    *seen = true;
                    Some(len)
                } else {
                    None
                }
            });
        if let Some(len) = approved {
            at += len;
        } else {
            // Include the bare name so an imported/aliased or multi-line
            // construction does not slip past a qualified-path test.
            if line.contains("BudgetExhausted") {
                unexpected.push(format!("{path}:{}: {line}", number + 1));
            }
            at += 1;
        }
    }
}

#[test]
fn refusal_site_audit_does_not_confuse_origin_with_forwarding() {
    fn check(path: &str, text: &str, sites: &[BudgetSite]) -> (Vec<bool>, Vec<String>) {
        let mut seen = vec![false; sites.len()];
        let mut unexpected = Vec::new();
        audit_budget_sites(path, text, sites, &mut seen, &mut unexpected);
        (seen, unexpected)
    }

    let (path, origin) = ORIGINS[0];
    assert_eq!(check(path, origin, &ORIGINS[..1]), (vec![true], vec![]));
    let wrong = origin.replace("BudgetResource::Calls", "BudgetResource::HostMemory");
    assert_eq!(check(path, &wrong, &ORIGINS[..1]).0, [false]);
    assert_eq!(check(path, &wrong, &ORIGINS[..1]).1.len(), 1);
    let fake = "Ok(_) => E::BudgetExhausted { resource, limit, spent },";
    let import = "use EmulatorError::BudgetExhausted as Fake;";
    let (path, forwarding) = NON_ORIGINS
        .iter()
        .copied()
        .find(|(path, code)| path.ends_with("exceptions.rs") && code.ends_with("=> error,"))
        .expect("an owned forwarder to check");
    let rule = [(path, forwarding)];
    assert_eq!(check(path, forwarding, &rule), (vec![true], vec![]));
    for impostor in [fake, import, forwarding] {
        let near_forwarding = format!("{forwarding}\n{impostor}");
        assert_eq!(check(path, &near_forwarding, &rule).1.len(), 1);
    }
    let reconstruction = forwarding.replace(
        "=> error,",
        "=> EmulatorError::BudgetExhausted { resource, limit, spent },",
    );
    assert_eq!(check(path, &reconstruction, &rule).0, [false]);
    assert_eq!(check(path, &reconstruction, &rule).1.len(), 1);
    assert_eq!(check("rdex/src/other.rs", forwarding, &rule).1.len(), 1);
}

/// Every `.rs` file under `root`, recursively, in no particular order.
fn collect_rust_files(root: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        fs::read_dir(root).unwrap_or_else(|e| panic!("could not read {}: {e}", root.display()));
    for entry in entries {
        let path = entry.expect("a readable directory entry").path();
        if path.is_dir() {
            collect_rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}
