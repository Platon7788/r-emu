//! Vtables without RTTI (task P2 of the class-recovery plan): the heads the
//! export table names (`??_7…@6B…@`), and the heads a function stores into
//! an object (`mov [this + k], vtable`), each with its slot run cut where
//! the code or the export table names the next object.
//!
//! A head is a vtable only on evidence: a `??_7` name, or a store of the
//! address into `[reg + k]` with a run of code addresses behind it. The
//! class a store binds it to comes from the storing function's own name —
//! an exported (or PDB-named) constructor — and nowhere else;
//! a vtable two such functions of different classes install is reported
//! with both classes (identical-COMDAT folding shares one table between
//! them), never resolved to one.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use remu64::memory::MemoryTrait;

use super::code_scan::{AddressStore, CodeFacts, StoreBase};
use super::scan::{Module, SlotBudget, Stops};
use super::{RttilessVTable, SymbolLookup, VptrWrite};
use crate::cancel::{self, Checkpoint};
use crate::demangle::msvc_signature::{MsvcSymbol, NameComponent, Operator};
use crate::limits::MAX_RTTI_VTABLES;

/// Where the evidence for one head came from (crate-private until task P4's
/// evidence types land; then these become its proof steps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) enum HeadSource {
    /// A `??_7` export at the head.
    Export,
    /// A `??_7` name the [`SymbolLookup`] gives the head.
    Symbol,
    /// A store of the head into memory.
    Store,
}

/// What a constructor or destructor name says about its function.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Special {
    Constructor(String),
    Destructor(String),
}

/// The class a `??_7` name names, and the base of its `{for `…'}`, from the
/// demangled text (`const ns::Foo::`vftable'{for `Bar'}`).
fn vftable_classes(symbol: &str) -> Option<(String, Option<String>)> {
    if !symbol.starts_with("??_7") {
        return None;
    }
    let text = crate::demangle::msvc(symbol).ok()?;
    let text = text.strip_prefix("const ").unwrap_or(&text);
    let (class, rest) = text.split_once("::`vftable'")?;
    let for_base = rest
        .strip_prefix("{for `")
        .and_then(|r| r.strip_suffix("'}"))
        .map(str::to_string);
    Some((class.to_string(), for_base))
}

/// A constructor's or destructor's class, from the function's mangled name.
fn special(name: &str) -> Option<Special> {
    if !(name.starts_with("??0")
        || name.starts_with("??1")
        || name.starts_with("??_G")
        || name.starts_with("??_E"))
    {
        return None;
    }
    let structured = crate::demangle::msvc_structured(name).ok()?;
    let Ok(MsvcSymbol::Function(function)) = &structured.structure else {
        return None;
    };
    let class = function.this_class()?.to_string();
    match function.name.components.last()? {
        NameComponent::Constructor { .. } => Some(Special::Constructor(class)),
        NameComponent::Destructor { .. } => Some(Special::Destructor(class)),
        NameComponent::Operator {
            operator: Operator::ScalarDeletingDestructor | Operator::VectorDeletingDestructor,
            ..
        } => Some(Special::Destructor(class)),
        _ => None,
    }
}

/// The inputs [`find`] reads.
pub(crate) struct Inputs<'a> {
    pub module: &'a Module<'a>,
    pub code: &'a CodeFacts,
    pub stops: Stops<'a>,
    /// Every RTTI vtable's head: those are not found again here.
    pub rtti_heads: &'a HashSet<u64>,
    pub symbols: Option<&'a dyn SymbolLookup>,
    pub memory: Option<&'a dyn MemoryTrait>,
    pub budget: &'a SlotBudget,
}

/// What [`find`] found, and what it left out and why.
#[derive(Debug, Default)]
pub(crate) struct Found {
    pub vtables: Vec<RttilessVTable>,
    /// Heads a store named that hold no slot run.
    pub no_run: usize,
    /// Whether [`MAX_RTTI_VTABLES`] stopped the list.
    pub capped: bool,
    /// Distinct heads a store names that are RTTI vftables: the store rule
    /// agreeing with RTTI where both answer.
    pub rtti_agree: usize,
}

/// Every vtable without RTTI in `inputs.module`, ascending by head. `Err`
/// once `checkpoint` says the call is cancelled.
pub(crate) fn find(
    inputs: &Inputs<'_>,
    checkpoint: &Checkpoint<'_>,
) -> Result<Found, cancel::Cancelled> {
    let module = inputs.module;
    let width = module.width() as u64;
    let mut heads: BTreeMap<u64, BTreeSet<HeadSource>> = BTreeMap::new();
    let mut symbols_at: HashMap<u64, String> = HashMap::new();
    // The export table's `??_7` names.
    let mut exported: Vec<(&String, &u64)> = module
        .exports
        .iter()
        .filter(|(name, _)| name.starts_with("??_7"))
        .collect();
    exported.sort_unstable_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)));
    for (name, &va) in exported {
        if inputs.rtti_heads.contains(&va) {
            continue;
        }
        heads.entry(va).or_default().insert(HeadSource::Export);
        symbols_at.entry(va).or_insert_with(|| name.clone());
    }
    // The stores, grouped by the address stored.
    let mut stores: BTreeMap<u64, Vec<&AddressStore>> = BTreeMap::new();
    let mut agree: HashSet<u64> = HashSet::new();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for store in &inputs.code.stores {
        if stride.tick() {
            return Err(cancel::Cancelled);
        }
        let value = store.value;
        if inputs.rtti_heads.contains(&value) {
            agree.insert(value);
            continue;
        }
        if value % width != 0 {
            continue;
        }
        if !module
            .read_ptr(value)
            .is_some_and(|word| module.is_code_va(word))
        {
            continue;
        }
        stores.entry(value).or_default().push(store);
        heads.entry(value).or_default().insert(HeadSource::Store);
    }
    // The names of the functions that store: exported, or the PDB's.
    let mut names: HashMap<u64, Vec<&str>> = HashMap::new();
    for (name, &va) in &module.exports {
        if name.starts_with("??") {
            names.entry(va).or_default().push(name);
        }
    }
    let mut found = Found {
        rtti_agree: agree.len(),
        ..Found::default()
    };
    let accept = |_: u64, _: u64| None;
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for (&va, sources) in &heads {
        if stride.tick() {
            return Err(cancel::Cancelled);
        }
        if found.vtables.len() >= MAX_RTTI_VTABLES {
            found.capped = true;
            break;
        }
        let (slots, ended_by) = module.walk_slots(
            va,
            inputs.stops,
            &accept,
            inputs.symbols,
            inputs.memory,
            inputs.budget,
        );
        if slots.is_empty() {
            found.no_run += 1;
            continue;
        }
        let mut sources = sources.clone();
        let symbol = symbols_at.get(&va).cloned().or_else(|| {
            inputs
                .symbols
                .and_then(|s| s.symbol_at(va))
                .filter(|s| s.starts_with("??_7"))
                .inspect(|_| {
                    sources.insert(HeadSource::Symbol);
                })
        });
        let mut classes = BTreeSet::new();
        let mut for_base = None;
        if let Some((class, base)) = symbol.as_deref().and_then(vftable_classes) {
            classes.insert(class);
            for_base = base;
        }
        let writes: Vec<VptrWrite> = stores
            .get(&va)
            .map(|list| {
                list.iter()
                    .map(|s| VptrWrite {
                        at: s.at,
                        function: s.function,
                        this_offset: match s.base {
                            StoreBase::This(k) => Some(k),
                            StoreBase::Other(_) => None,
                        },
                    })
                    .collect()
            })
            .unwrap_or_default();
        found.vtables.push(RttilessVTable {
            va,
            classes: classes.into_iter().collect(),
            for_base,
            symbol,
            slots,
            ended_by,
            writes,
            section: module
                .section_of(va)
                .map(|s| s.name.clone())
                .unwrap_or_default(),
            sources: sources.into_iter().collect(),
        });
    }
    bind_by_writers(inputs, &names, &mut found.vtables);
    Ok(found)
}

/// Bind each vtable to the class of every named constructor that installs it
/// as its own: per function and per `this` offset, the **last** store (a
/// base's constructor, inlined, stores the base's vtable first).
///
/// A destructor binds nothing. Its own vptr store is dead whenever the base
/// destructor it inlines stores the base's right after, and `/O2` drops it:
/// measured on the witness `exports-*-nogr-o2` (class-eval, 2026-09-29), the
/// "first store in a destructor" rule bound `UObject`'s vtable to all eight
/// of its derived classes, whose destructors store nothing else.
fn bind_by_writers(
    inputs: &Inputs<'_>,
    names: &HashMap<u64, Vec<&str>>,
    vtables: &mut [RttilessVTable],
) {
    // (function, this offset) -> every (store address, head) in it.
    let mut by_function: BTreeMap<(u64, i64), Vec<(u64, u64)>> = BTreeMap::new();
    for vtable in vtables.iter() {
        for write in &vtable.writes {
            if let (Some(function), Some(offset)) = (write.function, write.this_offset) {
                by_function
                    .entry((function, offset))
                    .or_default()
                    .push((write.at, vtable.va));
            }
        }
    }
    let mut specials: HashMap<u64, Vec<Special>> = HashMap::new();
    let mut bound: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for ((function, _), writes) in &mut by_function {
        let list = specials.entry(*function).or_insert_with(|| {
            let mut out: Vec<Special> = names
                .get(function)
                .into_iter()
                .flatten()
                .filter_map(|n| special(n))
                .collect();
            if out.is_empty()
                && let Some(name) = inputs.symbols.and_then(|s| s.symbol_at(*function))
                && let Some(s) = special(&name)
            {
                out.push(s);
            }
            out
        });
        writes.sort_unstable();
        for s in list.iter() {
            let Special::Constructor(class) = s else {
                continue;
            };
            if let Some(&(_, head)) = writes.last() {
                bound.entry(head).or_default().insert(class.clone());
            }
        }
    }
    for vtable in vtables.iter_mut() {
        if let Some(classes) = bound.remove(&vtable.va) {
            let mut all: BTreeSet<String> = vtable.classes.drain(..).collect();
            all.extend(classes);
            vtable.classes = all.into_iter().collect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vftable_name_gives_its_class_and_its_base() {
        assert_eq!(
            vftable_classes("??_7UEngine@@6BUObject@@@"),
            Some(("UEngine".to_string(), Some("UObject".to_string())))
        );
        assert_eq!(
            vftable_classes("??_7Foo@ns@@6B@"),
            Some(("ns::Foo".to_string(), None))
        );
        assert_eq!(vftable_classes("?f@@YAXXZ"), None);
    }

    #[test]
    fn constructor_and_destructor_names_give_their_class() {
        assert_eq!(
            special("??0UObject@@QAE@XZ"),
            Some(Special::Constructor("UObject".to_string()))
        );
        assert_eq!(
            special("??1UObject@@UAE@XZ"),
            Some(Special::Destructor("UObject".to_string()))
        );
        assert_eq!(
            special("??_GUObject@@UAEPAXI@Z"),
            Some(Special::Destructor("UObject".to_string()))
        );
        assert_eq!(special("?Serialize@UObject@@UAEXAAVFArchive@@@Z"), None);
    }
}
