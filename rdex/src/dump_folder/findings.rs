//! Per-entry findings aggregated (task ARCH-AUDIT-2a2, design §6.1, as
//! VectRE's `Diags` does): one `Refusal` per (code, severity, reason), with
//! a count and up to four examples, so a folder of 10^5 rows keeps a few
//! dozen diagnostics.

use std::collections::BTreeMap;

use crate::diagnostics::{Diagnostics, Refusal, Severity};

/// How many examples one finding keeps.
const EXAMPLES: usize = 4;

/// A finding's key: `(code, severity, reason)`.
type Key = (&'static str, Severity, String);

#[derive(Debug, Default)]
pub(crate) struct Findings {
    /// Each key in first-seen order, with the count and examples.
    entries: Vec<(Key, (u64, Vec<String>))>,
    index: BTreeMap<(&'static str, u8, String), usize>,
}

fn rank(severity: Severity) -> u8 {
    match severity {
        Severity::Note => 0,
        Severity::Degraded => 1,
        _ => 2,
    }
}

impl Findings {
    /// One more of `reason` under `code`, with `example` (an entry's name).
    pub(crate) fn push(
        &mut self,
        code: &'static str,
        severity: Severity,
        reason: impl Into<String>,
        example: impl Into<String>,
    ) {
        let reason = reason.into();
        let key = (code, rank(severity), reason.clone());
        let at = match self.index.get(&key) {
            Some(&at) => at,
            None => {
                self.entries
                    .push(((code, severity, reason), (0, Vec::new())));
                self.index.insert(key, self.entries.len() - 1);
                self.entries.len() - 1
            }
        };
        let entry = &mut self.entries[at].1;
        entry.0 += 1;
        if entry.1.len() < EXAMPLES {
            entry.1.push(example.into());
        }
    }

    /// A note.
    pub(crate) fn note(
        &mut self,
        code: &'static str,
        reason: impl Into<String>,
        example: impl Into<String>,
    ) {
        self.push(code, Severity::Note, reason, example);
    }

    /// A degradation.
    pub(crate) fn degraded(
        &mut self,
        code: &'static str,
        reason: impl Into<String>,
        example: impl Into<String>,
    ) {
        self.push(code, Severity::Degraded, reason, example);
    }

    /// Into the folder's diagnostics: one entry per finding.
    pub(crate) fn into_diagnostics(self) -> Diagnostics {
        let mut out = Diagnostics::new();
        for ((code, severity, reason), (count, examples)) in self.entries {
            let message = if examples.is_empty() {
                format!("{reason} ({count})")
            } else {
                let more = if count as usize > examples.len() {
                    ", ..."
                } else {
                    ""
                };
                format!("{reason} ({count}: {}{more})", examples.join("; "))
            };
            let refusal = match severity {
                Severity::Note => Refusal::note("dump folder", message, code),
                _ => Refusal::degraded("dump folder", message, code),
            };
            out.push(refusal);
        }
        out
    }
}
