//! No rdex reader reserves memory from a count the file declares.

#![cfg(test)]

use crate::test_support::{cfg_test_module_spans, masked, production_files_under};
use crate::util::workspace_root;
use std::path::PathBuf;

// --- No reservation from a count the file declares (task R9 slice T2
// fix round 2, the owner's structural guard) -----------------------------

/// The calls that reserve memory ahead of the entries that fill it.
const RESERVING_CALLS: [&str; 3] = ["with_capacity(", ".reserve(", ".reserve_exact("];

/// One reservation site: its line, the call, and its size argument with
/// whitespace collapsed.
#[derive(Debug, PartialEq, Eq)]
struct Reservation {
    line: usize,
    call: &'static str,
    size: String,
}

/// The text from `open_at` (just past an opening bracket) to its
/// matching `close`, or `None` when the text ends first.
fn bracketed(source: &str, open_at: usize, open: char, close: char) -> Option<&str> {
    let mut depth = 1usize;
    for (at, c) in source[open_at..].char_indices() {
        if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return Some(&source[open_at..open_at + at]);
            }
        }
    }
    None
}

/// A size argument as the scan compares it: whitespace collapsed, and
/// the trailing comma of rustfmt's one-argument-per-line form dropped.
fn collapsed(size: &str) -> String {
    let size = size.split_whitespace().collect::<Vec<_>>().join(" ");
    size.trim_end_matches(',').trim().to_string()
}

/// The code of `source` the scan reads: [`masked`], with the span of
/// every `#[cfg(test)]` module blanked — `mod name { .. }` to its
/// closing brace, or `mod name;` — and nothing else. A test module in
/// the middle of a file hides only itself (review I1), and a
/// `#[cfg(test)]` on a function or a statement hides nothing: that code
/// is compiled into the tests only, but its reservations are reviewed
/// like any other rather than assumed harmless. Also the names of the
/// `mod name;` modules, whose files hold tests only.
fn production_code(source: &str) -> (String, Vec<String>) {
    let mut code: Vec<char> = masked(source).chars().collect();
    let (spans, external) = cfg_test_module_spans(&code);
    for (from, to) in spans {
        for c in &mut code[from..to] {
            if *c != '\n' {
                *c = ' ';
            }
        }
    }
    (code.into_iter().collect(), external)
}

/// Every reservation in the production code of `source`
/// ([`production_code`]): `with_capacity(n)`, `.reserve(n)`,
/// `.reserve_exact(n)`, `.resize(n, _)`, `.resize_with(n, _)`,
/// `vec![x; n]`, `repeat(x).take(n)` and `repeat_n(x, n)`, each with its
/// size argument.
fn reservations_in(source: &str) -> Vec<Reservation> {
    let code = production_code(source).0;
    let line_of = |at: usize| code[..at].matches('\n').count() + 1;
    let mut found = Vec::new();
    // The first argument of a call whose arguments are `inner`.
    let first_argument = |inner: &str| -> String {
        let mut depth = 0i32;
        for (i, c) in inner.char_indices() {
            match c {
                '(' | '[' | '{' | '<' => depth += 1,
                ')' | ']' | '}' | '>' => depth -= 1,
                ',' if depth == 0 => return collapsed(&inner[..i]),
                _ => {}
            }
        }
        collapsed(inner)
    };
    for call in [".resize(", ".resize_with("] {
        for (at, _) in code.match_indices(call) {
            if let Some(inner) = bracketed(&code, at + call.len(), '(', ')') {
                found.push(Reservation {
                    line: line_of(at),
                    call,
                    size: first_argument(inner),
                });
            }
        }
    }
    for (at, _) in code.match_indices("repeat(") {
        if at > 0 && code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let open = at + "repeat(".len();
        let Some(inner) = bracketed(&code, open, '(', ')') else {
            continue;
        };
        let after = &code[open + inner.len() + 1..];
        let trimmed = after.trim_start();
        if let Some(take) = trimmed.strip_prefix(".take(") {
            let take_at = code.len() - take.len();
            if let Some(size) = bracketed(&code, take_at, '(', ')') {
                found.push(Reservation {
                    line: line_of(at),
                    call: "repeat(_).take(",
                    size: collapsed(size),
                });
            }
        }
    }
    for (at, _) in code.match_indices("repeat_n(") {
        if let Some(inner) = bracketed(&code, at + "repeat_n(".len(), '(', ')') {
            let mut depth = 0i32;
            let comma = inner.char_indices().find(|&(_, c)| {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    _ => {}
                }
                c == ',' && depth == 0
            });
            if let Some((i, _)) = comma {
                found.push(Reservation {
                    line: line_of(at),
                    call: "repeat_n(_, ",
                    size: collapsed(&inner[i + 1..]),
                });
            }
        }
    }
    for call in RESERVING_CALLS {
        for (at, _) in code.match_indices(call) {
            if let Some(size) = bracketed(&code, at + call.len(), '(', ')') {
                found.push(Reservation {
                    line: line_of(at),
                    call,
                    size: collapsed(size),
                });
            }
        }
    }
    for (at, _) in code.match_indices("vec![") {
        let Some(inner) = bracketed(&code, at + "vec![".len(), '[', ']') else {
            continue;
        };
        // `vec![x; n]`: the count is after the top-level `;`.
        let mut depth = 0i32;
        let mut semicolon = None;
        for (i, c) in inner.char_indices() {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                ';' if depth == 0 => semicolon = Some(i),
                _ => {}
            }
        }
        if let Some(i) = semicolon {
            found.push(Reservation {
                line: line_of(at),
                call: "vec![_; ",
                size: collapsed(&inner[i + 1..]),
            });
        }
    }
    found.sort_by_key(|r| r.line);
    found
}

/// A size known when the code is compiled: an integer literal (with an
/// optional type suffix) or an upper-case constant, optionally `as` a
/// type.
fn is_compile_time_size(size: &str) -> bool {
    let size = size.split(" as ").next().unwrap_or(size).trim();
    let literal = size.starts_with(|c: char| c.is_ascii_digit())
        && size.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let constant = size.chars().any(|c| c.is_ascii_uppercase())
        && size
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    literal || constant
}

/// The reviewed reservations of `rdex/src/` whose size is not a
/// compile-time constant: `(path under rdex/src/, size, how many sites,
/// why it is bounded by bytes already present)`. An entry applies only in
/// its own file, and only to the number of sites that were reviewed: a
/// new site that reuses a reviewed spelling (a declared count renamed
/// `rows`, say) changes the count and fails, and needs its own review.
/// An entry whose count no longer matches — fewer sites, or none — fails
/// too, so the list cannot outlive the code it excuses (R9-T2's approving
/// review, G1).
///
/// R9-T2 wrote it for `clr_metadata/` alone; task FUZZ extended the scan
/// to every reader of rdex (the controller's addendum: "the end state is
/// the guard covering all of rdex's hostile-input readers"). That review
/// found four sites a hostile input drove — the Guard CF list in
/// `pointer_tables/scan.rs`, the `pe_cxx_eh` lists, the API-set map and
/// the IAT read — and fixed them (`tests/declared_count_reservations.rs`,
/// `tests/fuzz_regressions/pointer_tables/`). Three entries were bounded
/// by a ceiling and not by bytes present — the image buffers sized by
/// `SizeOfImage` (`MAX_IMAGE_SIZE`) — until task FUZZ-F1 made the image
/// hold its present bytes; the one entry below not bounded by bytes
/// present is `SparseImage::to_flat`, which says so and which no reader
/// calls.
const RDEX_RESERVATIONS_REVIEWED: &[(&str, &str, usize, &str)] = &[
    (
        "process_snapshot.rs",
        "2 * PAGE",
        1,
        "coupled_snapshot_copy_refuses_a_capture_lost_after_selection's synthetic capture: PAGE is the local constant 0x1000, so exactly 8192 bytes, never a file-declared count",
    ),
    (
        "winapi/probe_trail.rs",
        "size",
        2,
        "the range an origin question names: `EmulationEnvironment::origin` refuses more than EMULATE_MAX_ORIGIN (4,096 bytes) before the run",
    ),
    (
        "winapi/probe_trail.rs",
        "self.bytes.len()",
        1,
        "a second copy of the range above",
    ),
    (
        "winapi/heap/work_scope_tests.rs",
        "size",
        1,
        "the oracle-only bytes readback helper: every caller supplies a literal, at most 4097 bytes, to inspect the fixed 64 KiB synthetic heap; not a hostile-input reader",
    ),
    (
        "cancel.rs",
        "capacity - values.len()",
        1,
        "a short list grown to the capacity its one caller, the containment index's `list_room`, chose from the list's own length and admitted under the retained-bytes ceiling with its old and new blocks together; no PE-declared count",
    ),
    (
        "cancel.rs",
        "capacity",
        1,
        "a long list's new block beside the old one, at the capacity `list_room` chose from the list's own length and admitted under the retained-bytes ceiling with both blocks counted, so it is the same memory `reserve_exact` takes; no PE-declared count",
    ),
    (
        "function_map/x86/levels.rs",
        "spans.len()",
        1,
        "a level's prefix maximum, one u32 per span the level already holds, each span charged to the relation-entry bound when it was made; no PE-declared count",
    ),
    (
        "function_map/x86/source_rollback.rs",
        "n",
        4,
        "the input/stamp snapshot buffers and their non-growing resize use the actual admitted node count, never a PE-declared count; Held::SourceRollback admits both exact blocks before allocation, and each buffer has capacity n before resize",
    ),
    (
        "function_map/x86/sources.rs",
        "count",
        1,
        "one interval per actual validated loader write, counted by a record-free visitor before allocation and admitted under Held::Sources; not a declared table count",
    ),
    (
        "function_map/x86/sources.rs",
        "metadata.len() + 16",
        1,
        "already read data symbols plus at most sixteen data directories; interval and merge buffers admitted under Held::Sources before allocation",
    ),
    (
        "function_map/x86/sources.rs",
        "capacity - self.root_proposals.len()",
        1,
        "root rows doubled from their own admitted count within the shared proposal bound; old and new blocks admitted under Held::Sources before growth",
    ),
    (
        "function_map/x86/sources.rs",
        "self.nodes.len()",
        2,
        "first-site and R3 rows for nodes already admitted under the candidate allowance and Held::Nodes; their per-node bytes include both arrays",
    ),
    (
        "function_map/x86/components.rs",
        "plans.len()",
        1,
        "one replay cursor per weak component, bounded by already admitted live candidates; no file-declared count (S2b r5b)",
    ),
    (
        "function_map/x86/views.rs",
        "nodes.len()",
        3,
        "one pre-selection relation snapshot, one walked bit and one relation-dirty bit per already admitted candidate, bounded by the candidate allowance; no PE-declared count (S2b r5b, r6a)",
    ),
    (
        "function_map/x86/views.rs",
        "id / 64 + 1",
        1,
        "a node-id bit set grown to an already admitted candidate's id, bounded by the candidate allowance; no PE-declared count (S2b r6a2)",
    ),
    (
        "function_map/x86/validation.rs",
        "ids.len() + 1",
        1,
        "private validation-only frozen 21136b05 graph: one difference cell per already admitted active candidate plus sentinel, bounded by candidate allowance; no PE-declared count (S2b r5)",
    ),
    (
        "function_map/x86/validation.rs",
        "minima.len()",
        1,
        "private validation-only frozen 21136b05 SCC oracle: one flag per component discovered from the already bounded live-node set; no PE-declared count (S2b r5)",
    ),
    (
        "function_map/x86/judgement.rs",
        "nodes.len()",
        1,
        "one cached local judgement per already admitted dense candidate, bounded by the candidate allowance; not a PE-declared count (S2b r4)",
    ),
    (
        "function_map/x86/support.rs",
        "nodes.len()",
        14,
        "the adjacency/evidence fields, call-only incoming adjacency, invalid-target bit and first-rejection identity/reason, the mutable root-admission and refusal arrays, the call-refresh input bit and three fields in each of the two reach caches, per already admitted dense node, bounded by the candidate allowance and stated in limits.rs (review M3: not charged to the relation entries); never a PE declaration (S2b r4, r6a, r6b)",
    ),
    (
        "function_map/x86.rs",
        "capacity - geometry.len()",
        1,
        "instruction geometry grows from actual visited instructions, doubling the existing capacity; one row per fresh instruction of one walk, so at most twice MAX_FUNCTION_DECODE_BYTES rows, stated in limits.rs (review M3: not charged to the relation entries); no PE-declared size (S2b r4, r6b)",
    ),
    (
        "function_map/x86.rs",
        "self.nodes.len()",
        4,
        "dense lowest proposing sites, immutable R2/R3 inputs, source-phase snapshots and publication epochs, per already admitted candidate, bounded by the candidate allowance and charged in NODE_KEPT; no PE-declared count (S2b r6a, r6a2)",
    ),
    (
        "function_map/x86/r4.rs",
        "self.nodes.len()",
        1,
        "one 12-byte R4 row per already admitted candidate, bounded by the candidate allowance; no PE-declared count (S2b r6a)",
    ),
    (
        "function_map/x86/nodes.rs",
        "(id + 1).div_ceil(64)",
        1,
        "three independent source dirty bitmaps, one bit per admitted dense node per phase, candidate-bounded and conservatively charged in the node weight; never a PE declaration",
    ),
    (
        "function_map/x86/nodes.rs",
        "old.len() + new.len()",
        1,
        "the address-order id vector of already admitted candidates, exactly their count, bounded by the candidate allowance (S2b r6a)",
    ),
    (
        "function_map/x86/levels.rs",
        "a.len() + b.len()",
        1,
        "merging two sorted index levels already held in memory: exactly their combined rows, each a strong instruction or span of a retained body charged to the relation-entry bound; no PE-declared count. While a merge into the base runs, the old base and the merged copy are both held, so the index transiently holds up to twice its charged rows (S2b r6a, r6a2)",
    ),
    (
        "function_map/x86/levels.rs",
        "first - head.len()",
        1,
        "the owner chains' first head chunk, one head per decode entry the cache already holds, doubling up to a whole chunk of HEAD_CHUNK heads, charged to the retained-bytes ceiling first, old and new blocks both while the copy runs; every further chunk is a constant HEAD_CHUNK block; no PE-declared count (S2b r6a2, C1, C1b, C1c)",
    ),
    (
        "function_map/x86/levels.rs",
        "in_first",
        1,
        "the first head chunk filled to the decode entries it covers, within the room reserved just above (C1c)",
    ),
    (
        "function_map/x86/bodies.rs",
        "capacity - only.len()",
        1,
        "the body arena's first run block doubled in place from its own capacity up to RUN_BLOCK, one run per instruction visit, only after the retained-bytes ceiling admitted the old and new blocks; no PE-declared count (C1 part 2, C1c)",
    ),
    (
        "function_map/x86/bodies.rs",
        "capacity",
        3,
        "a new block of the body arena: RUN_BLOCK runs, or twice the open body's runs already walked and moved into it when more; CODE_BLOCK instruction starts and flags, or the walked body's instructions when more (one per fresh instruction, at most MAX_FUNCTION_DECODE_BYTES); each admitted by the retained-bytes ceiling first (C1c)",
    ),
    (
        "function_map/x86/bodies.rs",
        "capacity - starts.len()",
        1,
        "the body arena's first code block doubled in place from its own capacity, or to fit a walked body's instructions, up to CODE_BLOCK, after the retained-bytes ceiling admitted it (C1 part 2, C1c)",
    ),
    (
        "function_map/x86/bodies.rs",
        "capacity - flags.len()",
        1,
        "the body arena's first block of instruction flags, as its starts (C1 part 2, C1c)",
    ),
    (
        "function_map/x86/bodies.rs",
        "chunk - only.len()",
        1,
        "the body records' first chunk doubled in place from its own capacity up to RECORD_CHUNK, one record per walked node, after the ceiling admitted it (C1 part 2, C1c)",
    ),
    (
        "function_map/x86/bodies.rs",
        "chunk",
        1,
        "a new chunk of RECORD_CHUNK body records, one per walked node, after the ceiling admitted it (C1c)",
    ),
    (
        "function_map/x86/bodies.rs",
        "by_node - self.by_node.len()",
        1,
        "the record index grown to a walked node's id, bounded by the candidate allowance, after the ceiling admitted it (C1 part 2)",
    ),
    (
        "function_map/x86/bodies.rs",
        "capacity - self.stop_rows.len()",
        1,
        "X86-H9: the stop-row list grown to fit one walked body's stop rows, each a row of that body (at most one per fresh instruction), doubled from its own capacity, after the retained-bytes ceiling admitted the old and new blocks; no PE-declared count",
    ),
    (
        "function_map/x86/cache.rs",
        "capacity - self.pages.len()",
        1,
        "the decode pages doubled from their own count, one per 256 RVAs holding an entry, within the decode-cache allowance and the retained-bytes ceiling; no PE-declared count (C1 part 2)",
    ),
    (
        "function_map/x86/cache.rs",
        "capacity - self.pool.len()",
        1,
        "the decode cache's walk-state pool doubled from its own capacity, one 512-byte block per page quarter the current walk meets, at most one per fresh instruction of the walk (fewer than MAX_FUNCTION_DECODE_BYTES), within the retained-bytes ceiling; no PE-declared count (C1c lever 5)",
    ),
    (
        "function_map/x86/cache.rs",
        "growth",
        1,
        "the first entry chunk doubled from its own capacity up to CHUNK entries, within the allowance and the ceiling (C1 part 2)",
    ),
    (
        "function_map/x86.rs",
        "capacity - pending.len()",
        1,
        "the walk stack doubled from its own capacity, or grown to the entries about to be pushed (at most a jump table's 1,024 or a FuncInfo's targets already read), after the retained-bytes ceiling admitted it (C1 part 2)",
    ),
    (
        "function_map/x86.rs",
        "capacity - len",
        2,
        "the separate per-walk R9 target and violation journals double from actual visited paths, bounded by instruction visits; both retained blocks and the old growing block are admitted under Held::Walk before either reservation",
    ),
    (
        "function_map/x86.rs",
        "capacity - self.proposals.len()",
        1,
        "the proposals doubled from their own count, one per call visit, within the proposal bound and the retained-bytes ceiling (C1 part 2)",
    ),
    (
        "function_map/x86.rs",
        "ranges.len()",
        1,
        "Backed::of: the backed executable ranges already collected from the image's held runs, merged into at most as many (C1 finding 7)",
    ),
    (
        "loader_written.rs",
        "count",
        1,
        "iat_intervals_with: actual validated slots counted by the same import walks, each checked against SizeOfImage and the IAT directory when present, at most MAX_LOADER_WRITTEN_RANGES; both rows and sorting scratch admitted before this allocation (C1e)",
    ),
    (
        "function_map/x86.rs",
        "records",
        1,
        "cxx_records: the targets of one FuncInfo's records already read and kept (admitted from its header's counts, each held to its ceiling), handed to one walk step, a term of X86_UNCOUNTED_BYTES (C1d)",
    ),
    (
        "function_map/x86/support.rs",
        "dirty.len()",
        1,
        "candidates_under: room for the ids of a list already built and held, each a node's, at most the node cap; the extend it replaces grew by the same amount (X86-DUMP-BOUNDS fix round 6)",
    ),
    (
        "function_map/x86.rs",
        "self.word_count()",
        1,
        "Sites::fill: one bit per byte the image holds (an eighth of the bytes present), the size charged to the retained-bytes ceiling before it is made (C1 part 2)",
    ),
    (
        "function_map/x86/levels.rs",
        "capacity - only.len()",
        1,
        "the containment index's first pool block doubled in place from its own capacity up to POOL_BLOCK, to hold a retained owner's arrays (inside runs, ranges, strong starts and lengths) already counted from its body in the arena, after the retained-bytes ceiling admitted the old and new blocks (C1c)",
    ),
    (
        "function_map/x86/levels.rs",
        "capacity",
        1,
        "a new pool block of POOL_BLOCK items, or of exactly one retained owner's array when larger (counted from its body in the arena), after the retained-bytes ceiling admitted it (C1c)",
    ),
    (
        "function_map/x86/bodies.rs",
        "node + 1",
        1,
        "the body arena's record index per already admitted candidate, grown to a walked node's id, bounded by the candidate allowance; no PE-declared count (S2b r6a2)",
    ),
    // --- the decodes of task R39 Phase A ---
    (
        "pe_exception.rs",
        "usize::from(count)",
        1,
        "UNWIND_INFO's CountOfCodes is a u8: at most 255 codes, whose slots were read into the stack buffer before this",
    ),
    (
        "pointer_tables/jump.rs",
        "insns.len()",
        2,
        "CodeIndex::of sizes its per-instruction lists from the instructions already decoded: a list already read",
    ),
    (
        "pointer_tables/jump.rs",
        "bytes.len() / 4 + 1",
        1,
        "the range's bytes are present (bytes_at lent or copied them) and at most MAX_FUNCTION_DECODE_BYTES: a quarter of their count in instructions, proportional to the bytes present",
    ),
    // --- data_map/arbiter.rs (task CANCEL-COLD-GAPS) ---
    (
        "data_map/arbiter.rs",
        "level.len()",
        1,
        "into_items sizes its output by the BTreeMap level it consumes: the length of a list already held, sized once so no doubling copy of millions of items runs between two asks",
    ),
    (
        "data_map/arbiter.rs",
        "items.len()",
        3,
        "sorted_under's merge buffer and ordered_under's key and slot vectors, each sized by the claims, words or metas vector it was handed: the length of a list already held, sized once so no doubling copy runs between two asks",
    ),
    (
        "data_map/arbiter.rs",
        "slots.len()",
        1,
        "ordered_under's gathered output, sized by its slot vector, one per item handed in: the length of a list already held, sized once so no doubling copy runs between two asks",
    ),
    // --- dump_folder/ (task ARCH-AUDIT-2a2) ---
    (
        "dump_folder/manifest.rs",
        "READ_BUFFER, file.take(limit)",
        1,
        "BufReader::with_capacity(capacity, reader): the capacity is READ_BUFFER, a fixed 64 KiB; the second argument is the reader, not a size",
    ),
    // --- clr_metadata/ (task R9 slice T2) ---
    (
        "clr_metadata/interop.rs",
        "rows as usize",
        8,
        "a table's rows, which open_root held to the table stream's bytes (every row is at least two bytes present), to MAX_CLR_TABLE_ROWS and to the rows budget",
    ),
    (
        "clr_metadata/interop.rs",
        "self.tables.rows(t::MODULE_REF) as usize",
        1,
        "the ModuleRef rows, held by open_root as every table's are",
    ),
    (
        "clr_metadata/interop.rs",
        "all.len()",
        1,
        "the keys already read, one per row read",
    ),
    (
        "clr_metadata/mod.rs",
        "rows as usize",
        1,
        "the TypeSpec rows, held by open_root as every table's are",
    ),
    (
        "clr_metadata/mod.rs",
        "usize::from(stream_count)",
        1,
        "the stream headers, held to MAX_CLR_STREAMS before this line",
    ),
    (
        "clr_metadata/mod.rs",
        "owners as usize",
        1,
        "an owner table's rows, held by open_root",
    ),
    (
        "clr_metadata/mod.rs",
        "type_rows as usize",
        3,
        "the TypeDef rows, held by open_root",
    ),
    (
        "clr_metadata/mod.rs",
        "self.tables.rows(t::TYPE_REF) as usize",
        1,
        "the TypeRef rows, held by open_root",
    ),
    (
        "clr_metadata/mod.rs",
        "param_lists.len()",
        1,
        "one list per MethodDef row already read",
    ),
    (
        "clr_metadata/mod.rs",
        "range.len()",
        1,
        "a member list's range, which lists() held inside the member table's rows",
    ),
    (
        "clr_metadata/mod.rs",
        "field_lists[index].len()",
        1,
        "a member list's range, held inside the Field rows",
    ),
    (
        "clr_metadata/mod.rs",
        "method_lists[index].len()",
        1,
        "a member list's range, held inside the MethodDef rows",
    ),
    (
        "clr_metadata/mod.rs",
        "types.len()",
        1,
        "one name per TypeDef already read",
    ),
    (
        "clr_metadata/mod.rs",
        "full_name_len",
        1,
        "a full name's length, charged to MAX_CLR_HEAP_BYTES_COPIED on the line before",
    ),
    (
        "clr_metadata/mod.rs",
        "self.tables.rows(t::MEMBER_REF) as usize",
        1,
        "the MemberRef rows, held by open_root",
    ),
    (
        "clr_metadata/mod.rs",
        "self.tables.rows(t::CUSTOM_ATTRIBUTE) as usize",
        1,
        "the CustomAttribute rows, held by open_root",
    ),
    (
        "clr_metadata/mod.rs",
        "self.tables.rows(t::ASSEMBLY_REF) as usize",
        1,
        "the AssemblyRef rows, held by open_root",
    ),
    // --- pointer_tables/ (task FUZZ; the controller's addendum) ---
    (
        "pointer_tables/jump.rs",
        "positions",
        1,
        "Registry::reserve: the image's read budget, a count of decodes and not memory; the positions' bytes were read by bytes_at on the line before",
    ),
    (
        "pointer_tables/jump.rs",
        "entries - from",
        1,
        "Registry::reserve: the read budget, not memory; the entries' bytes were read by bytes_at above",
    ),
    (
        "pointer_tables/jump.rs",
        "held - have",
        1,
        "Registry::reserve: the read budget, not memory",
    ),
    (
        "pointer_tables/jump.rs",
        "more",
        1,
        "the targets past those the table holds, each an entry whose bytes the check read from the section (at most MAX_JUMP_TABLE_ENTRIES)",
    ),
    (
        "pointer_tables/scan.rs",
        "table.len()",
        4,
        "module.functions: the exception directory, already read",
    ),
    (
        "pointer_tables/scan.rs",
        "sorted.len()",
        1,
        "a unit's ranges, already held",
    ),
    (
        "pointer_tables/scan.rs",
        "chains.primary_of.len()",
        1,
        "the chain map, already held",
    ),
    (
        "pointer_tables/scan.rs",
        "ranges.len()",
        1,
        "the claims, already held",
    ),
    (
        "pointer_tables/scan.rs",
        "module.functions.len()",
        1,
        "the exception directory, already read",
    ),
    (
        "pointer_tables/scan.rs",
        "covered.len()",
        1,
        "the covered ranges, already held",
    ),
    (
        "pointer_tables/scan.rs",
        "n",
        3,
        "a data-scan run's slots, already held",
    ),
    // --- the minidump readers (task FUZZ; the controller's addendum) ---
    (
        "minidump_loader.rs",
        "count.min(64)",
        1,
        "at most 64, a constant; the group list grows past it only as groups are read",
    ),
    (
        "minidump_streams.rs",
        "could_hold( number_of_descriptors, size_of_descriptor.saturating_add(size_of_native_descriptor), )",
        1,
        "capped by could_hold at the stream's bytes over the descriptor stride: no more descriptors than the stream, which is held, has room for",
    ),
    (
        "minidump_streams.rs",
        "could_hold(entry_count, size_of_function_entry)",
        1,
        "capped by could_hold at the stream's bytes over the 12-byte entry: no more entries than the stream, which is held, has room for",
    ),
    // --- the rest of rdex (task FUZZ) ---
    (
        "apiset.rs",
        "count as usize",
        2,
        "the entry and hash-table counts, each checked by range() on the line before to fit in the map, whose bytes are held",
    ),
    (
        "apiset.rs",
        "value_count as usize",
        1,
        "an entry's value count, checked by range() against the map's held bytes on the line before",
    ),
    (
        "cancel.rs",
        "self.len.clamp(Self::FIRST, Self::CHUNK)",
        1,
        "one chunk of Chunked: at most CHUNK, and no more than the list already holds",
    ),
    (
        "cancel.rs",
        "len",
        2,
        "the elements of slices already held (lay_out_under; the merge of a sort under a checkpoint)",
    ),
    (
        "executor.rs",
        "size",
        1,
        "the return block the caller asked for (ReturnKind::ViaHiddenPointer), not a size the guest or a file declares",
    ),
    (
        "fastcall.rs",
        "data.len() * 2",
        1,
        "the caller's FString, two bytes a character",
    ),
    (
        "fastcall.rs",
        "named.len() + tail.len() + 1",
        1,
        "the lengths of the caller-owned named and ellipsis vectors, plus the hidden return slot",
    ),
    (
        "function_map/discovery.rs",
        "functions: usize",
        1,
        "FunctionRanges::with_capacity's own signature, which the text scan reads as a call",
    ),
    (
        "function_map/discovery.rs",
        "functions + 1",
        1,
        "the function extents already built (function_map.rs, its one caller, passes extents.len())",
    ),
    (
        "function_map/discovery.rs",
        "functions",
        1,
        "the function extents already built",
    ),
    (
        "function_map/discovery.rs",
        "ranges.len()",
        1,
        "ranges already held",
    ),
    (
        "function_map/discovery.rs",
        "entries",
        2,
        "the relocation entries already read, each two bytes of .reloc",
    ),
    (
        "function_map/x86.rs",
        "(hi - lo).div_ceil(64) as usize",
        1,
        "Bits::new: one live bit per byte already present in a borrowed executable run, in chunks of at most 64 KiB made with a checkpoint between them, charged to the retained-bytes ceiling before; no stretch copy or allocation for declared virtual holes",
    ),
    (
        "function_map/discovery.rs",
        "len.div_ceil(64)",
        1,
        "Coverage::of (FACTS 29's x86 descent, kept for FunctionMapOptions::without_x86_discovery): one bit per byte of a stretch of executable-section bytes the image holds (bytes present, an eighth of them); the walks' zero-fill ranges are a map grown as they decode (task FUZZ-F1 round 1: this was one bit per byte of SizeOfImage)",
    ),
    (
        "function_map/x86/relations.rs",
        "capacity - stack.len()",
        1,
        "a containment pass's DFS stack doubled from its own capacity, a row per logical edge of nodes already retained, only after the retained-bytes ceiling admitted its old and new blocks (C1c part 3); no PE-declared count",
    ),
    (
        "function_map/x86/relations.rs",
        "minima.len()",
        1,
        "one incoming-edge flag per SCC already built from retained nodes and implicit adjacency; the vector does not expand owner pairs",
    ),
    (
        "function_map/x86/relations.rs",
        "ids.len() + 1",
        1,
        "one range-difference counter per already retained discovery node plus its sentinel; a sweep counts logical interval edges without materializing them",
    ),
    (
        "pe_cxx_eh.rs",
        "cont_count",
        1,
        "a handler's continuation count, 0 to 2 by the format (a larger code is refused above)",
    ),
    (
        "pe_debug.rs",
        "count as usize",
        1,
        "at most MAX_DEBUG_ENTRIES (64), refused above it before this line",
    ),
    (
        "pe_debug.rs",
        "size as usize",
        1,
        "a payload at most MAX_DEBUG_PAYLOAD_SIZE (64 KiB), refused above it before this line",
    ),
    (
        "pe_dvrt.rs",
        "entries.len() / width",
        1,
        "a block's entry bytes, held",
    ),
    (
        "pe_identity.rs",
        "imports.len()",
        1,
        "an import list already read",
    ),
    (
        "pe_image.rs",
        "section_table.len()",
        1,
        "the section headers already parsed",
    ),
    (
        "pe_image.rs",
        "pages.div_ceil(64) as usize",
        1,
        "NOT bytes present, by name: code_page_bitmap, one bit per 4 KiB page of the SizeOfImage the file declares — SizeOfImage / 32,768 bytes, at most 32 KiB at MAX_IMAGE_SIZE; kept flat because is_code_rva is one bit test on every pointer-slot and table-entry sweep",
    ),
    (
        "pe_imports_rebuild.rs",
        "groups.len()",
        2,
        "the import groups already built from slots read",
    ),
    (
        "pe_imports_rebuild.rs",
        "total",
        1,
        "the directory the builder lays out from the groups it holds",
    ),
    (
        "pe_inspect.rs",
        "section_table.len()",
        1,
        "the section headers already parsed",
    ),
    (
        "pe_resources.rs",
        "len as usize",
        1,
        "a fixed-size header or a name of at most 65,535 UTF-16 units (its length is a u16), checked to lie in the directory on the line before",
    ),
    (
        "pe_rich.rs",
        "pair_count",
        1,
        "the whole pairs of the Rich body, which is held, and at most MAX_RICH_ENTRIES",
    ),
    ("pe_seh.rs", "members.len()", 1, "members already read"),
    (
        "peb.rs",
        "length",
        1,
        "a UNICODE_STRING's Length, refused above MAX_LDR_NAME_BYTES (4 KiB) before this line",
    ),
    (
        "rtti/itanium.rs",
        "tis.len()",
        1,
        "the type infos already found",
    ),
    (
        "rtti/itanium.rs",
        "n",
        6,
        "the classes already found, at most MAX_RTTI_CLASSES",
    ),
    (
        "rtti/itanium.rs",
        "groups.len()",
        1,
        "the vtable groups already found",
    ),
    (
        "rtti/mod.rs",
        "self.len()",
        1,
        "the hierarchy's classes, held",
    ),
    (
        "rtti/mod.rs",
        "n",
        4,
        "the hierarchy's classes, held (the fourth: `all_bases.resize(n, ..)`, one list per class, found by the resize form, task FUZZ fix round 1)",
    ),
    (
        "rtti/msvc.rs",
        "n",
        9,
        "the classes already found, at most MAX_RTTI_CLASSES",
    ),
    (
        "rtti/msvc.rs",
        "cols.len()",
        3,
        "the complete object locators already found",
    ),
    (
        "rtti/rust.rs",
        "bytes.len() / width",
        1,
        "a section's words, whose bytes are held",
    ),
    (
        "rtti/code_scan.rs",
        "len",
        1,
        "one function's window for scan_function (task K3e): at most the bytes the code section holds past the entry and MAX_INITIALIZER_BYTES (4096), whatever end the caller passes",
    ),
    (
        "rtti/scan.rs",
        "order.len()",
        1,
        "a permutation of a list held",
    ),
    (
        "rtti/scan.rs",
        "entries.len()",
        1,
        "the Guard CF table already read: its entries whose bytes the image holds (read_guard_table leaves out an entry wholly in zero fill, task FUZZ-F1 round 1), at most MAX_GUARD_CF_ENTRIES",
    ),
    (
        "winapi/exceptions.rs",
        "count",
        2,
        "NumberParameters, held to EXCEPTION_MAXIMUM_PARAMETERS (15) on the line before",
    ),
    (
        "winapi/exceptions.rs",
        "len",
        1,
        "prepare_win32_nested_frame's heap fallback for a Win32 guest-call frame: 4 bytes per entry of the caller's own in-memory `&[u64]` argument slice plus the return address, checked_mul/checked_add on the lines before, used only past the 36-byte inline frame and reserved fallibly with try_reserve_exact; the host's argument list, never a count any file declares (afc056f0)",
    ),
    (
        "winapi/heap.rs",
        "plan.committed as usize",
        1,
        "the allocation plan's block: checked bump end within the installed heap, or a previously committed free block; the same region-sized legacy zero-fill formerly spelled committed",
    ),
    (
        "winapi/heap.rs",
        "(bytes - block.requested) as usize",
        1,
        "inside a block the heap already committed, in its region",
    ),
    (
        "winapi/heap.rs",
        "carried as usize",
        1,
        "the smaller of a block's request and its new size, inside the heap region",
    ),
    (
        "winapi/heap.rs",
        "(bytes - carried) as usize",
        1,
        "inside the block allocate() just placed in the heap region",
    ),
    (
        "winapi/mod.rs",
        "name, Some(abi)",
        1,
        "TrampolineTable::reserve: a trampoline slot for one name, not memory sized by a count",
    ),
    (
        "winapi/mod.rs",
        "name, None",
        1,
        "TrampolineTable::reserve: a trampoline slot for one name",
    ),
    (
        "winapi/loader.rs",
        "name, None",
        1,
        "Trampolines::reserve for one late probe name, bounded by the installed table's slot capacity; not a guest-sized buffer",
    ),
    (
        "winapi/object.rs",
        "count as usize",
        1,
        "WaitForMultipleObjects' count, refused above MAXIMUM_WAIT_OBJECTS (64) before this line",
    ),
    (
        "winapi/trampoline.rs",
        "self.region_size",
        1,
        "the trampoline region's size, the table's own configuration",
    ),
    (
        "winapi/world/disk/by_handle.rs",
        "usize::from(u16::from_le_bytes(length))",
        1,
        "a UNICODE_STRING's length: 65,535 bytes at most",
    ),
    (
        "winapi/world/disk/mapped.rs",
        "view.size as usize",
        2,
        "a view the guest has mapped: no longer than its file or section, whose bytes were counted as written by the run",
    ),
    (
        "winapi/world/disk/mapped.rs",
        "asked as usize",
        1,
        "a section without a file: `grow` counts its bytes against the run's write budget before this line",
    ),
    (
        "winapi/world/back_calls.rs",
        "RETURN, None",
        1,
        "Trampolines::reserve for one constant name, which has one slot; not a guest-sized buffer",
    ),
    (
        "winapi/world/libraries.rs",
        "&import.trampoline_name(), None",
        1,
        "Trampolines::reserve for one import, bounded by the installed table's slot capacity; not a guest-sized buffer",
    ),
    (
        "winapi/world/libraries.rs",
        "symbol, None",
        1,
        "Trampolines::reserve for one export, bounded by the installed table's slot capacity; not a guest-sized buffer",
    ),
    (
        "winapi/world/system.rs",
        "name, None",
        1,
        "Trampolines::reserve for one function called, bounded by the installed table's slot capacity; not a guest-sized buffer",
    ),
    ("zero_fill.rs", "ranges.len()", 1, "ranges already held"),
    // --- task FUZZ fix round 1: the code after a mid-file test module
    // (review I1) and the `resize` / `repeat` forms (review M3) ---
    (
        "function_map.rs",
        "table.len()",
        2,
        "the .pdata entries already read into `table`, one flag or state byte per entry",
    ),
    (
        "pe_seh.rs",
        "table.len()",
        1,
        "the .pdata entries already read into `table`, one state byte per entry (`primaries`, moved from function_map.rs by task ARCH-AUDIT-1)",
    ),
    (
        "function_map.rs",
        "starts.len()",
        2,
        "the function starts already collected, one Function each",
    ),
    (
        "function_map.rs",
        "extents.len()",
        1,
        "the extents already built, one range list entry each",
    ),
    (
        "function_map.rs",
        "extents.len() + fragments.values().map(Vec::len).sum::<usize>()",
        1,
        "the extents and the fragments already built, one range each",
    ),
    (
        "function_map.rs",
        "data.len() * 2",
        1,
        "two boundaries per data symbol already held",
    ),
    (
        "main.rs",
        "capacity",
        2,
        "CLI FString buffer reserve and zero-fill; both use the capacity checked against the remaining shared 65536 UTF-16 unit budget before allocation",
    ),
    (
        "minidump_memory.rs",
        "regions.len()",
        1,
        "one protection source per region already built (a test constructor)",
    ),
    (
        "minidump_modules.rs",
        "spans.len()",
        2,
        "the spans already collected and sorted",
    ),
    (
        "minidump_modules.rs",
        "addresses.len()",
        1,
        "one answer per address the caller holds",
    ),
    (
        "piece_memory.rs",
        "pieces.len()",
        1,
        "the caller's piece list, held to MAX_SNAPSHOT_PIECES before this (PieceRefusal::TooMany, PE0276): one mapping index per piece (task ARCH-AUDIT-2a1)",
    ),
    (
        "piece_memory/window.rs",
        "len",
        1,
        "one window of a file the safe backing reads: at most the window's page (min with self.page on the line before), WINDOW_PAGE bytes in rdex (task ARCH-AUDIT-2a1 fix round 2)",
    ),
    (
        "process_snapshot.rs",
        "len",
        1,
        "a chunk of captured bytes the differences compare at once, at most 64 KiB (min with 0x1_0000 on the line before)",
    ),
    (
        "disk_image.rs",
        "expected",
        1,
        "a disk image's length as the filesystem stated it, held to MAX_DISK_IMAGE_FILE_SIZE before the read (and the read holds that ceiling itself): one buffer for the file, reserved once so a chunked, cancellable read never copies what it has read (task K3h-f)",
    ),
    (
        "pe_exports.rs",
        "addresses.len()",
        1,
        "one export per address already read from the address table",
    ),
    (
        "executor.rs",
        "imports.len()",
        1,
        "one IAT entry per import already resolved (`bind_import_list`, moved from pe_imports.rs by task ARCH-AUDIT-1)",
    ),
    (
        "read_in_pieces.rs",
        "start + piece",
        1,
        "the buffer grown by one PIECE (a page) after the pieces before it were read: at most twice what the memory gave",
    ),
    // --- task FUZZ-F1: the image holds its present bytes; its three
    // buffers sized by SizeOfImage are gone, and a reintroduced one is
    // refused by `no_rdex_reader_sizes_a_buffer_by_the_declared_image` ---
    (
        "sparse_image.rs",
        "range.len()",
        1,
        "SparseImage::get assembling a range across a run's edge: every caller's range is a structure, an instruction window or a table under a ceiling; a declared range is read through slice() and in pieces instead",
    ),
    (
        "sparse_image.rs",
        "self.len",
        1,
        "NOT bytes present, by name: SparseImage::to_flat, the flat buffer a test or a consumer asks for and pays for; no rdex reader calls it (no_rdex_reader_sizes_a_buffer_by_the_declared_image)",
    ),
    (
        "rtti/scan.rs",
        "range.len()",
        1,
        "SectionBytes::get assembling a range across a segment's edge: every bytes_at caller asks for a structure, an instruction window or a table under its ceiling (QI_WINDOW_BYTES, MAX_FUNCTION_DECODE_BYTES, MAX_JUMP_TABLE_ENTRIES)",
    ),
    // --- task FUZZ-F1 fix round 1: the read API, the shared file copy ---
    (
        "module_source.rs",
        "len",
        1,
        "MemoryBytes::hole_reason re-reading, on the failure path only, the range a reader asked read_rva for, to keep the memory's own sentence: the caller's buffer length, already allocated or on its stack (a debug entry's 28 bytes, a payload under MAX_DEBUG_PAYLOAD_SIZE, a .pdata piece of 4,092 bytes; task ARCH-AUDIT-3a)",
    ),
    (
        "byte_source.rs",
        "n as usize",
        1,
        "ModuleBytes::chunk_at copying what no region lends: at most one COPY_PAGE (4 KiB), clipped to the held stretch and the caller's max",
    ),
    (
        "pe_image.rs",
        "end",
        1,
        "LoadSource::share for a file: the file's own bytes up to the last one a section copies, clipped to the file's length — bytes present, copied once however many sections map them",
    ),
    (
        "sparse_image.rs",
        "old.len() + fresh.len() + PATCH_SLACK",
        1,
        "SparseImage::patch_words merging the patch table: the patches already held and the words already collected, one per relocation site (fix round 2, C1)",
    ),
    (
        "sparse_image.rs",
        "capacity + PATCH_SLACK",
        1,
        "SparseImage::patch_words_by: the relocation walk's entries, already decoded into its blocks and capped at half the file (half the bytes present, for a mapped image), one patch a site at most (task FUZZ-F1)",
    ),
    (
        "pe_relocations.rs",
        "blocks.iter().map(|block| block.entries.len()).sum()",
        1,
        "apply_relocations_walk's site records: one per entry already decoded into the blocks it walks, and that walk lists at most half the file (task FUZZ-F1: sized once rather than grown by doubling)",
    ),
    (
        "sparse_image.rs",
        "bytes.len()",
        1,
        "SparseImage::write_all reading what a write replaces, to leave a write that changes nothing unmade: the caller's own bytes, a header field (fix round 3, M2)",
    ),
    (
        "sparse_image.rs",
        "end - rva",
        1,
        "SparseImage::chunk assembling the bytes a patch cuts: at most PATCHED_CHUNK (64 KiB), clipped to the present bytes and the caller's max (fix round 2, C1)",
    ),
    (
        "sparse_image.rs",
        "old.len()",
        1,
        "SparseImage::forget_zero_pages's rebuilt run list: the runs already held",
    ),
    // --- virtual_calls.rs (task P4): every size is a list already in memory ---
    (
        "virtual_calls.rs",
        "self.modules.len()",
        1,
        "the index's per-module list: one per TypeInfo the caller handed the builder",
    ),
    (
        "virtual_calls.rs",
        "n",
        3,
        "one entry per class of a TypeInfo already built (n = types.classes.len()): vtables_of, the inverted closure's counts and the exported-class flags",
    ),
    (
        "virtual_calls.rs",
        "n + 1",
        1,
        "the inverted closure's prefix sums: one per class of a TypeInfo already built, and one more",
    ),
    (
        "virtual_calls.rs",
        "total as usize",
        1,
        "the inverted closure itself: total is the sum of the transitive base lists the TypeInfo already holds (ClassHierarchy::all_bases), counted entry by entry",
    ),
    (
        "virtual_calls.rs",
        "types.classes.len()",
        1,
        "each class's key position, one per class of a TypeInfo already built (fix round 1: the exported-class flags)",
    ),
    (
        "virtual_calls.rs",
        "queries.len()",
        1,
        "resolve_all_with's answers: one per query in the caller's slice",
    ),
    // --- objects/ (task K2): code read a page at a time ---
    (
        "objects/prepare.rs",
        "len.min(PAGE as usize * 4)",
        1,
        "read_up_to's first reservation: at most four pages, whatever the caller asks",
    ),
    (
        "objects/prepare.rs",
        "start + n",
        1,
        "read_up_to grows by one page (n <= PAGE) per step and gives the page back when the memory does not hold it: the vector holds the bytes read and one page more",
    ),
    (
        "objects/prepare.rs",
        "bytes.len()",
        1,
        "flow_from's visited flags: one per byte read_up_to already returned, at most FLOW_WINDOW",
    ),
    // --- sandbox.rs (task K3d; moved out of data_map/ by task R22 S1) ---
    (
        "sandbox.rs",
        "total as usize",
        1,
        "the TLS template's size, held under the sandbox's TLS block (IMPORTS_AT - TLS_BLOCK_AT, 896 KiB, a constant) on the line before",
    ),
    // --- rtti/ (task ARCH-AUDIT-3d): the one body's Rich window ---
    (
        "rtti/scan.rs",
        "zeros as usize",
        1,
        "rich_verified_of assembling the Rich window where the source lends no single slice: one zero-fill chunk inside a window held to min(e_lfanew, the source's length, MAX_RICH_HEADER_SCAN = 1 MiB) on the lines before, once per module - the window pe_rich takes of a file, which the file door borrowed",
    ),
];

/// **No reader in `rdex/src/` reserves memory from a count the file
/// declares** (task R9 slice T2 fix round 2, the owner's structural
/// guard, for `clr_metadata/`; task FUZZ extended it to every reader of
/// rdex). Round 0 of that slice reserved each array's declared count
/// before reading an element: sixteen nested arrays each claiming every
/// byte left held 33.5 MB at the failure of a 64 KiB value whose ceiling
/// promised 3 MiB, and T1's signature decoder did the same (4.1 MB, fix
/// round 2). A ceiling that bounds the result and not the work in flight
/// is T1's I2 again; this makes the class visible where it is written.
///
/// Every `with_capacity(n)`, `.reserve(n)`, `.reserve_exact(n)` and
/// `vec![x; n]` under `rdex/src/` must have a compile-time size or an
/// entry in [`RDEX_RESERVATIONS_REVIEWED`] saying why `n` is bounded by
/// bytes already present.
///
/// The walk is recursive: a module grown into a subdirectory
/// (`clr_metadata/x/y.rs`) is scanned too.
///
/// **What it does not see**, being a text scan: a reservation through a
/// helper or another form (`Vec::from_iter` over a declared range,
/// `iter::repeat(..).take(n).collect()`, `resize(n, ..)`,
/// `String::from_utf8(vec_of_len_n)` built elsewhere); code after a
/// `#[cfg(test)]` line; the rest of a line after a `//` inside a string
/// literal; and whether a reviewed size really is bounded — the entry's
/// reason is a claim a reviewer checks. It sees a reviewed site edited
/// in place so that its size now comes from a declared count under the
/// same name (the count of sites is unchanged): the review of a change
/// to a reviewed line is the reviewer's, not the scan's. A renamed
/// variable leaves its entry matching fewer sites, which fails. A
/// compile-time size of any magnitude passes: a constant size is taken
/// as reviewed by its definition (`vec![x; MAX_CLR_TABLE_ROWS as usize]`
/// would pass here, and is judged where the constant is written). A
/// method of another type spelled `reserve` (the read budget's
/// `Registry::reserve`, the trampoline table's) is found too, and its
/// entry says it is not memory.
#[test]
fn no_rdex_reader_reserves_from_a_count_the_file_declares() {
    let dir = workspace_root().join("rdex/src");
    let files = production_files_under(&dir);
    assert!(
        files.len() >= 60,
        "the scan found {} files in rdex/src; a scan that found nothing to scan proves nothing",
        files.len()
    );
    let mut offences = Vec::new();
    let mut matched = vec![0usize; RDEX_RESERVATIONS_REVIEWED.len()];
    let mut sites = 0usize;
    for path in &files {
        let name = path
            .strip_prefix(&dir)
            .expect("under rdex/src")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(path).expect("reading a source file");
        for r in reservations_in(&text) {
            sites += 1;
            if is_compile_time_size(&r.size) {
                continue;
            }
            match RDEX_RESERVATIONS_REVIEWED
                .iter()
                .position(|&(file, size, _, _)| file == name && size == r.size)
            {
                Some(i) => matched[i] += 1,
                None => offences.push(format!(
                    "rdex/src/{name}:{}: {}{}{}",
                    r.line,
                    r.call,
                    r.size,
                    if r.call.starts_with("vec") { "]" } else { ")" }
                )),
            }
        }
    }
    assert!(
        sites > 100,
        "the scan found {sites} reservation sites; it is not reading the code"
    );
    assert!(
        offences.is_empty(),
        "{} reservation(s) in rdex/src size memory by a value that is not a compile-time constant and is not reviewed. A count the file declares must never size a reservation: nested lists may each claim every byte left, and a value that then fails holds all of them (task R9 slice T2: 33.5 MB for a 64 KiB value; task FUZZ: 8 MB for a 28-byte pointer_tables input). Grow the list as its entries decode (Vec::new and push). If the size is already proved against the bytes present (a table's rows after open_root, a list already read), add an entry to RDEX_RESERVATIONS_REVIEWED in xtask/src/guards/reservations.rs with the reason:\n{}",
        offences.len(),
        offences.join("\n")
    );
    let miscounted: Vec<String> = RDEX_RESERVATIONS_REVIEWED
        .iter()
        .zip(&matched)
        .filter(|((_, _, reviewed, _), found)| *reviewed != **found)
        .map(|((file, size, reviewed, _), found)| {
            format!("rdex/src/{file}: `{size}` reviewed at {reviewed} site(s), found at {found}")
        })
        .collect();
    assert!(
        miscounted.is_empty(),
        "RDEX_RESERVATIONS_REVIEWED entries whose reviewed site count no longer matches the code. More sites: a new reservation reuses a reviewed spelling and has not been reviewed itself (review it, then raise the count, or grow the list as it decodes). Fewer: the code changed and the entry must follow it (lower the count, or remove the entry):\n{}",
        miscounted.join("\n")
    );
}

/// **No reader in `rdex/src/` sizes a buffer by the image a file
/// declares** (task FUZZ-F1). `PeImage` held one buffer of `SizeOfImage`
/// bytes, `from_mapped_memory` another, and type recovery from memory a
/// third per section, each sized by what the headers declare — 1 GiB,
/// 2 GiB and 3 GiB for a file of 1.5 KB
/// (`rdex/tests/fuzz_regressions/pe_image/`). The image now stores its
/// present bytes (`rdex/src/sparse_image.rs`), and this refuses the
/// three back, however they are reviewed:
///
/// * a reservation whose size names `size_of_image` or `SizeOfImage`,
///   anywhere in rdex's production code;
/// * the three sites' own spellings in their files — `size_of_image as
///   usize` and `size` in `pe_image.rs`, `(end - rva) as usize` in
///   `rtti/scan.rs` — in the code or in `RDEX_RESERVATIONS_REVIEWED`;
/// * any mention of `SparseImage::to_flat`, the flat buffer by name,
///   outside its own definition — a call however spaced, the path handed
///   on, an alias ([`flat_mentions`]): it is for a test or a consumer that
///   pays for it, never for a reader.
///
/// Being a text scan, it sees the spellings, not the values: a buffer
/// sized by the declared image under another name is the review's to
/// find, and `no_rdex_reader_reserves_from_a_count_the_file_declares`
/// makes every new reservation come to one.
#[test]
fn no_rdex_reader_sizes_a_buffer_by_the_declared_image() {
    const GONE: [(&str, &str); 3] = [
        ("pe_image.rs", "size_of_image as usize"),
        ("pe_image.rs", "size"),
        ("rtti/scan.rs", "(end - rva) as usize"),
    ];
    let reviewed_again: Vec<String> = RDEX_RESERVATIONS_REVIEWED
        .iter()
        .filter(|(file, size, _, _)| GONE.contains(&(*file, *size)))
        .map(|(file, size, _, _)| format!("rdex/src/{file}: `{size}`"))
        .collect();
    assert!(
        reviewed_again.is_empty(),
        "RDEX_RESERVATIONS_REVIEWED reviews a buffer task FUZZ-F1 removed, sized by the image the file declares: {}",
        reviewed_again.join(", ")
    );
    let dir = workspace_root().join("rdex/src");
    let mut files: Vec<PathBuf> = Vec::new();
    let mut pending = vec![dir.clone()];
    while let Some(at) = pending.pop() {
        for entry in std::fs::read_dir(&at)
            .unwrap_or_else(|error| panic!("reading {}: {error}", at.display()))
            .filter_map(Result::ok)
        {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut offences = Vec::new();
    let mut flat_definitions = 0usize;
    for path in &files {
        let name = path
            .strip_prefix(&dir)
            .expect("under rdex/src")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(path).expect("reading a source file");
        for r in reservations_in(&text) {
            let declared = r.size.contains("size_of_image") || r.size.contains("SizeOfImage");
            if declared || GONE.contains(&(name.as_str(), r.size.as_str())) {
                offences.push(format!(
                    "rdex/src/{name}:{}: {}{}{}",
                    r.line,
                    r.call,
                    r.size,
                    if r.call.starts_with("vec") { "]" } else { ")" }
                ));
            }
        }
        let code = production_code(&text).0;
        for (line, definition) in flat_mentions(&code) {
            if name == "sparse_image.rs" && definition {
                flat_definitions += 1;
            } else {
                offences.push(format!(
                    "rdex/src/{name}:{line}: SparseImage::to_flat, called or named"
                ));
            }
        }
    }
    assert_eq!(
        flat_definitions, 1,
        "SparseImage::to_flat is defined {flat_definitions} time(s) in rdex/src/sparse_image.rs: the scan is not finding what it guards"
    );
    assert!(
        offences.is_empty(),
        "rdex/src sizes a buffer by the image a file declares (task FUZZ-F1: a file of 1.5 KB declares 1 GiB). Read the image's present bytes — SparseImage::runs, slice, read — and leave the zero fill unstored:\n{}",
        offences.join("\n")
    );
}

/// Every mention of the identifier `to_flat` in `code` (production code,
/// comments and strings masked), as `(line, is its definition)`: the token,
/// not a spelling of a call (task FUZZ-F1 fix round 1, M1: the scan matched
/// `to_flat(` and missed `x.to_flat ()`, a path `SparseImage::to_flat`
/// handed to a `map`, and an alias made of either). A mention that is not
/// the definition is a call or a way to make one — `use` of it under
/// another name, a `let` bound to the path — so every one is refused. What
/// a text scan cannot see is a call built by a macro from pieces of the
/// name; that is the review's.
fn flat_mentions(code: &str) -> Vec<(usize, bool)> {
    const NAME: &str = "to_flat";
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(NAME)
        .filter(|&(at, _)| {
            !code[..at].chars().next_back().is_some_and(ident)
                && !code[at + NAME.len()..].chars().next().is_some_and(ident)
        })
        .map(|(at, _)| {
            let before = code[..at].trim_end();
            let definition = before.ends_with("fn")
                && !before[..before.len() - 2]
                    .chars()
                    .next_back()
                    .is_some_and(ident);
            (code[..at].matches('\n').count() + 1, definition)
        })
        .collect()
}

/// The forms [`flat_mentions`] finds, each red on the scan it replaced
/// (task FUZZ-F1 fix round 1, M1), built at run time so this file holds no
/// example of its own.
#[test]
fn every_form_of_a_flat_call_is_found() {
    let name = ["to_", "flat"].concat();
    let source = format!(
        "pub fn {name}(&self) -> Vec<u8> {{ todo!() }}\nlet a = image.{name}();\nlet b = image.{name} ();\nlet c = images.iter().map(SparseImage::{name});\nlet flat = SparseImage::{name}; let h = flat(&image);\nlet d = SparseImage::{name}\n    (&image);\nlet e = image.{name}_not();\nlet f = my_{name}();\n// image.{name}()\nlet g = \"{name}()\";\n"
    );
    let code = production_code(&source).0;
    assert_eq!(
        flat_mentions(&code),
        vec![
            (1, true),
            (2, false),
            (3, false),
            (4, false),
            (5, false),
            (6, false),
        ]
    );
    // The scan it replaced matched the spelling `to_flat(`: the definition,
    // the call on line 2, and line 9, a function whose name only ends in it.
    // Lines 3 to 6 it missed.
    let old: Vec<usize> = code
        .match_indices(&format!("{name}("))
        .map(|(at, _)| code[..at].matches('\n').count() + 1)
        .collect();
    assert_eq!(old, vec![1, 2, 9]);
}

/// A test module in the middle of a file hides nothing after it (task
/// FUZZ fix round 1, review I1: the scan used to stop at the first
/// `#[cfg(test)]` line, and five readers had one on a helper or a module
/// halfway down, with production code — and three declared-size
/// reservations — after it). Only the module's own span is left out; a
/// `#[cfg(test)]` on anything else hides nothing.
#[test]
fn a_reservation_after_a_mid_file_test_module_is_found() {
    let wc = ["with_", "capacity("].concat();
    let source = format!(
        "fn a() {{ let v = Vec::{wc}first); }}\n#[cfg(test)]\nmod tests {{\n    fn t() {{ let s = \"}}\"; let c = '}}'; let v = Vec::{wc}inside); }}\n}}\n#[cfg(test)]\nfn helper() {{}}\nfn b() {{ let v = Vec::{wc}after_the_module); }}\n"
    );
    let sizes: Vec<(usize, String)> = reservations_in(&source)
        .into_iter()
        .map(|r| (r.line, r.size))
        .collect();
    assert_eq!(
        sizes,
        vec![
            (1, "first".to_string()),
            (8, "after_the_module".to_string())
        ]
    );
}

/// The other ways to size memory by a value (review M3): `resize`,
/// `resize_with`, `repeat(..).take(n)` and `repeat_n(.., n)`, besides
/// `with_capacity`, `reserve`, `reserve_exact` and `vec![x; n]`.
#[test]
fn every_sizing_form_is_found() {
    let source = [
        "buf.re",
        "size(declared as usize, 0);\n",
        "buf.re",
        "size_with(rows, Default::default);\n",
        "let v: Vec<u8> = std::iter::re",
        "peat(0).take(count).collect();\n",
        "let w: Vec<u8> = std::iter::re",
        "peat_n(0, n).collect();\n",
    ]
    .concat();
    let found: Vec<(usize, &str, String)> = reservations_in(&source)
        .into_iter()
        .map(|r| (r.line, r.call, r.size))
        .collect();
    assert_eq!(
        found,
        vec![
            (1, ".resize(", "declared as usize".to_string()),
            (2, ".resize_with(", "rows".to_string()),
            (3, "repeat(_).take(", "count".to_string()),
            (4, "repeat_n(_, ", "n".to_string()),
        ]
    );
}

/// The scan's shapes, built at run time so this file holds no example
/// of its own.
#[test]
fn a_reservation_is_found_in_each_shape_and_a_constant_is_told_apart() {
    let wc = ["with_", "capacity("].concat();
    let source = format!(
        "let a = Vec::{wc}count as usize);\nlet b = Vec::{wc}\n    64,\n);\nv.reserve(n.min(left));\nlet c = vec![None; type_rows as usize];\nlet d = vec![0u8; MAX_X];\n// Vec::{wc}hidden)\nlet e = vec![1, 2, 3];\n#[cfg(test)]\nlet f = Vec::{wc}later);\n#[cfg(test)]\nmod t {{ let g = Vec::{wc}in_a_test_module); }}\n"
    );
    let found = reservations_in(&source);
    let sizes: Vec<(usize, &str)> = found.iter().map(|r| (r.line, r.size.as_str())).collect();
    assert_eq!(
        sizes,
        vec![
            (1, "count as usize"),
            (2, "64"),
            (5, "n.min(left)"),
            (6, "type_rows as usize"),
            (7, "MAX_X"),
            (11, "later"),
        ]
    );
    assert!(!is_compile_time_size("count as usize"));
    assert!(!is_compile_time_size("n.min(left)"));
    assert!(!is_compile_time_size("length"));
    assert!(is_compile_time_size("64"));
    assert!(is_compile_time_size("64usize"));
    assert!(is_compile_time_size("MAX_X"));
    assert!(is_compile_time_size("MAX_X as usize"));
}
