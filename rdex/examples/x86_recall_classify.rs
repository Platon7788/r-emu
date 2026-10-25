//! Diagnostic companion to funcpeval's S1 experiment. Reads its *measured*
//! ByteWeight false starts, then classifies them using a separate, GT-wide
//! metadata/branch scan. It neither proposes nor promotes a function.
//! No corpus path or binary is part of this example.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
use rdex::pe_cxx_eh::{Layout, read_func_info3, x86_eh_thunk};
use rdex::pe_image::PeImage;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

fn decode(image: &PeImage, at: u32) -> Option<iced_x86::Instruction> {
    let end = (at as usize).saturating_add(15).min(image.image().len());
    let bytes = image.image().get(at as usize..end)?;
    let mut d = Decoder::with_ip(
        32,
        &bytes,
        image.base() + u64::from(at),
        DecoderOptions::NONE,
    );
    let i = d.decode();
    (!i.is_invalid()).then_some(i)
}
fn rva(image: &PeImage, va: u64) -> Option<u32> {
    va.checked_sub(image.base())
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| image.is_code_rva(v))
}
fn contains(ranges: &[(u32, u32)], at: u32) -> bool {
    let n = ranges.partition_point(|&(lo, _)| lo <= at);
    n != 0 && at < ranges[n - 1].1
}

fn touches_fs(image: &PeImage, mut at: u32) -> bool {
    for _ in 0..64 {
        let Some(i) = decode(image, at) else {
            break;
        };
        if i.segment_prefix() == Register::FS && i.memory_displacement64() == 0 {
            return true;
        }
        if !matches!(
            i.flow_control(),
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
        ) {
            break;
        }
        at += i.len() as u32;
    }
    false
}

fn seh4(image: &PeImage, table: u32, reloc: &BTreeSet<u32>) -> Vec<(u32, &'static str)> {
    let Some(section) = image
        .sections()
        .iter()
        .find(|s| s.rva <= table && table < s.end_rva())
    else {
        return Vec::new();
    };
    if section.characteristics & 0xA000_0000 != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for n in 0..64 {
        let Some(at) = table.checked_add(16 + 12 * n) else {
            break;
        };
        if at.checked_add(12).is_none_or(|end| end > section.end_rva()) {
            break;
        }
        let Some(bytes) = image.image().read_array::<12>(at as usize) else {
            break;
        };
        let level = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let filter = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let handler = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if level < 0xffff_fffe && level >= n {
            break;
        }
        let Some(handler) = rva(image, u64::from(handler)) else {
            break;
        };
        if !reloc.contains(&(at + 8)) {
            break;
        }
        if filter != 0 {
            let Some(filter) = rva(image, u64::from(filter)) else {
                break;
            };
            if !reloc.contains(&(at + 4)) {
                break;
            }
            out.push((filter, "SEH4 filter"));
        }
        out.push((
            handler,
            if filter == 0 {
                "SEH4 finally"
            } else {
                "SEH4 handler"
            },
        ));
    }
    out
}
fn set(row: &Value, name: &str) -> anyhow::Result<BTreeSet<u32>> {
    row[name]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing {name}"))?
        .iter()
        .map(|v| {
            v.as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| anyhow::anyhow!("bad RVA"))
        })
        .collect()
}

fn outside_category(
    first: Option<iced_x86::Instruction>,
    final_flow: Option<FlowControl>,
    has_instruction: bool,
) -> &'static str {
    let adjustor = first.is_some_and(|i| {
        i.op0_register() == Register::ECX
            && (matches!(i.mnemonic(), Mnemonic::Add | Mnemonic::Sub)
                || (i.mnemonic() == Mnemonic::Lea && i.memory_base() == Register::ECX))
    }) && final_flow == Some(FlowControl::UnconditionalBranch);
    let frame_object = first.is_some_and(|i| {
        i.mnemonic() == Mnemonic::Lea
            && i.op0_register() == Register::ECX
            && matches!(i.memory_base(), Register::EBP | Register::ESP)
    }) && final_flow == Some(FlowControl::UnconditionalBranch);
    if adjustor {
        "adjustor-thunk-like; GT omission unproven"
    } else if frame_object {
        "frame-object thunk-like; GT omission unproven"
    } else if first.is_some_and(|i| i.mnemonic() == Mnemonic::Jmp) {
        "jump-thunk-like; GT omission unproven"
    } else if !has_instruction {
        "invalid at target"
    } else if first.is_some_and(|i| matches!(i.mnemonic(), Mnemonic::Int3 | Mnemonic::Hlt)) {
        "trap/filler-like; code unproven"
    } else if matches!(
        final_flow,
        Some(FlowControl::Return | FlowControl::UnconditionalBranch)
    ) {
        "bounded code-like sequence; GT omission unproven"
    } else {
        "undetermined code/data"
    }
}

// Diagnostic only: decoding and proximity cannot prove that the producer
// omitted a function. Keep the raw witnesses beside the syntactic category.
fn outside_case(
    image: &PeImage,
    at: u32,
    row: &Value,
    ranges: &[(u32, u32)],
    reloc: &BTreeSet<u32>,
) -> Value {
    let section = |at| {
        image.sections().iter().find(|s| s.rva <= at && at < s.end_rva()).map(|s| json!({"name":s.name,"rva":s.rva,"end":s.end_rva(),"characteristics":s.characteristics}))
    };
    let bytes = |at: u32, len: usize| {
        image
            .image()
            .get(at as usize..(at as usize + len).min(image.image().len()))
            .unwrap_or_default()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let mut instructions = Vec::new();
    let mut cursor = at;
    let mut final_flow = None;
    for _ in 0..8 {
        let Some(i) = decode(image, cursor) else {
            break;
        };
        instructions.push(format!("{cursor:08x}: {i}"));
        cursor += i.len() as u32;
        if !matches!(
            i.flow_control(),
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
        ) {
            final_flow = Some(i.flow_control());
            break;
        }
    }
    let first = decode(image, at);
    let category = outside_category(first, final_flow, !instructions.is_empty());
    let nearest = ranges.iter().min_by_key(|&&(lo, hi)| if at < lo {lo-at} else {at.saturating_sub(hi)}).map(|&(lo,hi)| json!({"start":lo,"end":hi,"offset_from_start":i64::from(at)-i64::from(lo)}));
    let sites: Vec<_> = reloc.iter().filter_map(|&site| {
        let raw = image.image().read_array::<4>(site as usize)?;
        (rva(image, u64::from(u32::from_le_bytes(raw))) == Some(at)).then(|| {
            let neighborhood: Vec<_> = (-4i64..=4).filter_map(|delta| {
                let p = u32::try_from(i64::from(site)+4*delta).ok()?;
                let raw = image.image().read_array::<4>(p as usize)?;
                let value = u32::from_le_bytes(raw);
                Some(json!({"site":p,"value":value,"relocated":reloc.contains(&p),"code_target":rva(image,u64::from(value))}))
            }).collect();
            let code_slots = neighborhood.iter().filter(|v| v["relocated"] == true && !v["code_target"].is_null()).count();
            json!({"site":site,"section":section(site),"surrounding_bytes":bytes(site.saturating_sub(16),36),"neighborhood":neighborhood,"context":if code_slots>=3 {"vtable-like/table run (syntactic)"} else {"isolated pointer/data"}})
        })
    }).collect();
    json!({"rva":at,"section":section(at),"first_bytes":bytes(at,32),"instructions":instructions,"category":category,"nearest_gt":nearest,"sources":row["discovery_sources"][at.to_string()],"relocation_sites":sites})
}

fn classify(row: &Value, root: &Path) -> anyhow::Result<Value> {
    let sample = row["sample"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("sample"))?;
    let parts: Vec<&str> = sample.split('/').collect();
    anyhow::ensure!(
        parts.len() == 4 && parts[0] == "byteweight" && parts[2] == "x86",
        "only measured ByteWeight x86"
    );
    anyhow::ensure!(
        parts[3] != "." && parts[3] != ".." && !parts[3].contains('\\'),
        "invalid sample name"
    );
    anyhow::ensure!(
        matches!(parts[1], "normal-padding" | "random-padding"),
        "padding"
    );
    let image = PeImage::load(&std::fs::read(
        root.join("binaries")
            .join(parts[1])
            .join("x86")
            .join(parts[3]),
    )?)?;
    let truth = std::fs::read_to_string(root.join("ground-truth/x86").join(parts[3]))?;
    let mut ranges = Vec::<(u32, u32)>::new();
    let mut starts = BTreeSet::new();
    for line in truth.lines().filter(|l| !l.trim().is_empty()) {
        let words: Vec<&str> = line.split_whitespace().collect();
        anyhow::ensure!(words.len() == 2, "truth row");
        let lo = u64::from_str_radix(words[0].trim_start_matches("0x"), 16)?;
        let hi = u64::from_str_radix(words[1].trim_start_matches("0x"), 16)?;
        let lo = u32::try_from(
            lo.checked_sub(image.base())
                .ok_or_else(|| anyhow::anyhow!("GT base"))?,
        )?;
        let hi = u32::try_from(
            hi.checked_sub(image.base())
                .ok_or_else(|| anyhow::anyhow!("GT base"))?,
        )?;
        anyhow::ensure!(hi <= image.size_of_image() as u32 && lo < hi, "GT range");
        starts.insert(lo);
        ranges.push((lo, hi));
    }
    anyhow::ensure!(
        starts.len() == row["gt"].as_u64().unwrap_or(0) as usize,
        "GT differs from S1"
    );
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (lo, hi) in &ranges {
        if let Some(last) = merged.last_mut()
            && *lo <= last.1
        {
            last.1 = last.1.max(*hi);
        } else {
            merged.push((*lo, *hi));
        }
    }
    let discovery = set(row, "discovery")?;
    let measured_starts = set(row, "starts")?;
    let true_discovery = set(row, "discovery_gt")?;
    let false_inside: BTreeSet<u32> = discovery
        .difference(&true_discovery)
        .copied()
        .filter(|&at| contains(&merged, at))
        .collect();
    let expected: usize = row["inside_false_classes"]
        .as_object()
        .unwrap()
        .values()
        .map(|v| v.as_u64().unwrap() as usize)
        .sum();
    anyhow::ensure!(false_inside.len() == expected, "inside set differs from S1");

    let (blocks, _) = rdex::pe_relocations::relocation_blocks(&image)?;
    let reloc: BTreeSet<u32> = blocks
        .into_iter()
        .flat_map(|b| {
            b.entries.into_iter().filter_map(move |(kind, offset)| {
                (kind == 3)
                    .then(|| b.page_rva.checked_add(u32::from(offset)))
                    .flatten()
            })
        })
        .collect();
    let memory = image.as_memory();
    let mut handlers: BTreeMap<u32, (&str, u32, u32)> = BTreeMap::new(); // funclet -> kind,parent,thunk
    let mut seen_thunks = BTreeSet::new();
    let mut refused_thunks = 0;
    let mut seh_handlers = BTreeMap::new();
    let mut seen_scopes = BTreeSet::new();
    let mut fs_cache = BTreeMap::new();
    // This scan uses GT starts solely for attribution. It is deliberately
    // independent of which parent the S1 descent reached.
    for &parent in &starts {
        let mut at = parent;
        let mut pushed = Vec::new();
        let mut manual_scopes = Vec::new();
        let mut fs = false;
        for _ in 0..64 {
            let Some(i) = decode(&image, at) else {
                break;
            };
            if i.segment_prefix() == Register::FS && i.memory_displacement64() == 0 {
                fs = true;
            }
            if i.flow_control() == FlowControl::Call
                && let Some(callee) = rva(&image, i.near_branch_target())
            {
                fs |= *fs_cache
                    .entry(callee)
                    .or_insert_with(|| touches_fs(&image, callee));
            }
            if matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Mov)
                && i.op_count() != 0
                && i.op_kind(i.op_count() - 1) == OpKind::Immediate32
                && reloc.contains(&(at + i.len() as u32 - 4))
                && let Some(target) = rva(&image, u64::from(i.immediate32()))
            {
                pushed.push(target);
            }
            if i.mnemonic() == Mnemonic::Push
                && i.op0_kind() == OpKind::Immediate32
                && reloc.contains(&(at + 1))
                && let Some(table) = u64::from(i.immediate32())
                    .checked_sub(image.base())
                    .and_then(|v| u32::try_from(v).ok())
                && !image.is_code_rva(table)
                && let Some(next) = decode(&image, at + i.len() as u32)
                && next.mnemonic() == Mnemonic::Push
                && next.op0_kind() == OpKind::Immediate32
                && reloc.contains(&(at + i.len() as u32 + 1))
                && let Some(handler) = rva(&image, u64::from(next.immediate32()))
            {
                manual_scopes.push((table, handler));
            }
            if i.mnemonic() == Mnemonic::Push
                && i.op0_kind() == OpKind::Immediate32
                && reloc.contains(&(at + 1))
                && let Some(table) = u64::from(i.immediate32())
                    .checked_sub(image.base())
                    .and_then(|v| u32::try_from(v).ok())
                && !image.is_code_rva(table)
                && let Some(next) = decode(&image, at + i.len() as u32)
                && next.flow_control() == FlowControl::Call
                && let Some(callee) = rva(&image, next.near_branch_target())
                && *fs_cache
                    .entry(callee)
                    .or_insert_with(|| touches_fs(&image, callee))
                && seen_scopes.insert(table)
            {
                for (handler, kind) in seh4(&image, table, &reloc) {
                    seh_handlers.insert(handler, (kind, parent, callee));
                }
            }
            if !matches!(
                i.flow_control(),
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
            ) {
                break;
            }
            at += i.len() as u32;
            if at.saturating_sub(parent) >= 256 {
                break;
            }
        }
        if !fs {
            continue;
        }
        // Attribution can use the GT parent's own FS registration, including
        // the manual push-table/push-handler form. This is not a relaxation
        // of the S1 descent's production-candidate anchor predicate.
        for (table, handler) in manual_scopes {
            if seen_scopes.insert(table) {
                for (target, kind) in seh4(&image, table, &reloc) {
                    seh_handlers.insert(target, (kind, parent, handler));
                }
            }
        }
        for thunk in pushed {
            if !seen_thunks.insert(thunk) {
                continue;
            }
            let Some(t) = x86_eh_thunk(&memory, image.base(), thunk) else {
                continue;
            };
            let Ok(info) =
                read_func_info3(&memory, image.base(), t.func_info_rva, Layout::X86Absolute)
            else {
                refused_thunks += 1;
                continue;
            };
            for u in info.unwind_map {
                if let Some(at) = u.action.action_rva() {
                    handlers.insert(at, ("C++ unwind", parent, thunk));
                }
            }
            for t in info.try_blocks {
                for h in t.handlers {
                    handlers.insert(h.handler_rva, ("C++ catch", parent, thunk));
                }
            }
        }
    }
    let cpp_count = handlers.len();
    let seh4_count = seh_handlers.len();
    handlers.extend(seh_handlers);
    let mut role: BTreeMap<u32, (&str, u32, u32)> = BTreeMap::new();
    let mut continuations = BTreeMap::<u32, u32>::new();
    let mut funclet_cuts = 0;
    for (&start, &(kind, parent, thunk)) in &handlers {
        let mut todo = vec![start];
        let mut visited = BTreeSet::new();
        while let Some(mut at) = todo.pop() {
            loop {
                if visited.len() >= 4096 {
                    funclet_cuts += 1;
                    break;
                }
                if at != start && starts.contains(&at) {
                    break;
                }
                if !visited.insert(at) {
                    break;
                }
                let Some(i) = decode(&image, at) else {
                    break;
                };
                for byte in at..at + i.len() as u32 {
                    if false_inside.contains(&byte) {
                        role.entry(byte).or_insert((kind, parent, thunk));
                    }
                }
                if kind == "C++ catch"
                    && i.mnemonic() == Mnemonic::Mov
                    && i.op0_kind() == OpKind::Register
                    && i.op0_register() == Register::EAX
                    && i.op1_kind() == OpKind::Immediate32
                    && let Some(target) = rva(&image, u64::from(i.immediate32()))
                {
                    continuations.entry(target).or_insert(at);
                }
                let next = at + i.len() as u32;
                match i.flow_control() {
                    FlowControl::ConditionalBranch => {
                        if let Some(t) = rva(&image, i.near_branch_target()) {
                            todo.push(t);
                        }
                        at = next;
                    }
                    FlowControl::UnconditionalBranch => {
                        if let Some(t) = rva(&image, i.near_branch_target()) {
                            todo.push(t);
                        }
                        break;
                    }
                    FlowControl::Next
                    | FlowControl::Call
                    | FlowControl::IndirectCall
                    | FlowControl::XbeginXabortXend => {
                        if i.mnemonic() == Mnemonic::Hlt {
                            break;
                        }
                        at = next;
                    }
                    _ => break,
                }
            }
        }
    }
    // A syntactic branch-target witness is a label classification, not a
    // claim about its C++ meaning. Invalid GT bytes end that linear range.
    let mut labels = BTreeMap::<u32, u32>::new();
    let mut invalid_ranges = 0;
    for &(lo, hi) in &merged {
        let Some(bytes) = image.image().get(lo as usize..hi as usize) else {
            continue;
        };
        let mut d = Decoder::with_ip(
            32,
            &bytes,
            image.base() + u64::from(lo),
            DecoderOptions::NONE,
        );
        while d.can_decode() {
            let i = d.decode();
            if i.is_invalid() {
                invalid_ranges += 1;
                break;
            }
            if matches!(
                i.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) && matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32)
                && let Some(t) = rva(&image, i.near_branch_target())
            {
                labels.entry(t).or_insert((i.ip() - image.base()) as u32);
            }
        }
    }
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut cases = Vec::new();
    for at in false_inside {
        let (category, witness) = if let Some(&(kind, parent, thunk)) = role.get(&at) {
            (
                kind,
                json!({"parent":parent,"anchor_target":thunk,
                "parent_is_measured_start":measured_starts.contains(&parent),"at_funclet_entry":handlers.contains_key(&at)}),
            )
        } else if let Some(&site) = continuations.get(&at) {
            ("catch continuation label", json!({"mov_eax_site":site}))
        } else if let Some(&site) = labels.get(&at) {
            ("branch label", json!({"branch_site":site}))
        } else {
            ("other/unclassified", Value::Null)
        };
        *counts.entry(category).or_default() += 1;
        cases.push(json!({"rva":at,"category":category,"witness":witness}));
    }
    let outside: Vec<_> = discovery
        .difference(&true_discovery)
        .copied()
        .filter(|&at| !contains(&merged, at))
        .map(|at| {
            let mut case = outside_case(&image, at, row, &ranges, &reloc);
            if let Some(&(kind, parent, thunk)) = handlers.get(&at) {
                case["GT_metadata_role"] = json!({"kind":kind,"parent":parent,"anchor_target":thunk,"parent_is_measured_start":measured_starts.contains(&parent)});
                case["category"] = json!(format!("{kind}; GT-parent metadata anchor"));
            }
            case
        })
        .collect();
    Ok(
        json!({"sample":sample,"variant":row["variant"],"counts":counts,"cases":cases,"outside_cases":outside,
        "registered_cpp_funclets":cpp_count,"anchored_seh4_funclets":seh4_count,"refused_funcinfo":refused_thunks,"funclet_walk_cuts":funclet_cuts,
        "invalid_GT_linear_ranges":invalid_ranges,"method":"GT-wide registration/scope anchors; existing rdex FuncInfo reader; EH4 cookie header and relocated records; bounded funclet descent; GT linear branch scan; outside-GT section/byte/relocation-neighborhood witnesses; thunk-like syntax does not prove GT omission; attribution only"}),
    )
}

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    anyhow::ensure!(
        args.len() == 3,
        "usage: x86_recall_classify <s1.jsonl> <ByteWeight dataset> <new.jsonl>"
    );
    let input = std::fs::read_to_string(&args[0])?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[2])?;
    for line in input.lines() {
        let row: Value = serde_json::from_str(line)?;
        if !matches!(
            row["variant"].as_str(),
            Some("R" | "R-inh" | "R-inh-s" | "R-inh-sb" | "S2-scope" | "R-inh-sb-ehu" | "S2-eh")
        ) || !row["sample"]
            .as_str()
            .is_some_and(|s| s.starts_with("byteweight/") && s.contains("/x86/"))
        {
            continue;
        }
        let r = classify(&row, Path::new(&args[1]))?;
        writeln!(out, "{r}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn first(bytes: &[u8]) -> Option<iced_x86::Instruction> {
        Some(Decoder::new(32, bytes, DecoderOptions::NONE).decode())
    }
    #[test]
    fn frame_object_address_is_not_a_this_adjustor() {
        let flow = Some(FlowControl::UnconditionalBranch);
        assert_eq!(
            outside_category(first(&[0x8d, 0x49, 0x04]), flow, true),
            "adjustor-thunk-like; GT omission unproven"
        );
        assert_eq!(
            outside_category(first(&[0x8d, 0x4d, 0xfc]), flow, true),
            "frame-object thunk-like; GT omission unproven"
        );
    }
    #[test]
    fn an_unrelated_address_is_not_a_this_adjustor() {
        assert_eq!(
            outside_category(
                first(&[0x8d, 0x48, 0x04]),
                Some(FlowControl::UnconditionalBranch),
                true
            ),
            "bounded code-like sequence; GT omission unproven"
        );
    }
}
