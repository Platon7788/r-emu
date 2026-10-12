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
use crate::evidence::{ProofStep, Tier};
use crate::limits::MAX_RTTI_VTABLES;

/// What a constructor or destructor name says about its function.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Special {
    Constructor(String),
    Destructor(String),
}

/// The class a `??_7` name names, and the base of its `{for `…'}`, from the
/// demangled text (`const ns::Foo::`vftable'{for `Bar'}`). The split is at
/// the `` ::`vftable' `` outside every template argument list: a template
/// argument may itself name a vftable (`Box<&Foo::`vftable'>`).
fn vftable_classes(symbol: &str) -> Option<(String, Option<String>)> {
    const MARK: &str = "::`vftable'";
    if !symbol.starts_with("??_7") {
        return None;
    }
    let text = crate::demangle::msvc(symbol).ok()?;
    let text = text.strip_prefix("const ").unwrap_or(&text);
    let mut depth = 0usize;
    let mut split = None;
    for (i, c) in text.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ':' if depth == 0 && text[i..].starts_with(MARK) => {
                split = Some(i);
                break;
            }
            _ => {}
        }
    }
    let at = split?;
    let (class, rest) = (&text[..at], &text[at + MARK.len()..]);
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
    // Every head, with whether a store names it (the export table's names are
    // in `symbols_at`).
    let mut heads: BTreeMap<u64, bool> = BTreeMap::new();
    // Every `??_7` name of each head: folded tables have one per class.
    let mut symbols_at: HashMap<u64, BTreeSet<String>> = HashMap::new();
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
        heads.entry(va).or_default();
        symbols_at.entry(va).or_default().insert(name.clone());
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
        *heads.entry(value).or_default() = true;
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
    for &va in heads.keys() {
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
        let exported = symbols_at.get(&va).cloned().unwrap_or_default();
        let mut symbols = exported.clone();
        let mut proof: Vec<ProofStep> = exported
            .iter()
            .map(|name| ProofStep::ExportName { name: name.clone() })
            .collect();
        if let Some(name) = inputs
            .symbols
            .and_then(|s| s.symbol_at(va))
            .filter(|s| s.starts_with("??_7"))
            && symbols.insert(name.clone())
        {
            proof.push(ProofStep::SymbolName { name });
        }
        let mut classes = BTreeSet::new();
        let mut for_bases = BTreeSet::new();
        for (class, base) in symbols.iter().filter_map(|s| vftable_classes(s)) {
            classes.insert(class);
            for_bases.extend(base);
        }
        let writes: Vec<VptrWrite> = stores
            .get(&va)
            .map(|list| {
                list.iter()
                    .map(|s| VptrWrite {
                        at: s.at,
                        function: s.function,
                        function_guessed: s.function_guessed,
                        this_offset: match s.base {
                            StoreBase::This(k) => Some(k),
                            StoreBase::Other(_)
                            | StoreBase::Image(_)
                            | StoreBase::ThisIndexed(_)
                            | StoreBase::ImageIndexed(_) => None,
                        },
                    })
                    .collect()
            })
            .unwrap_or_default();
        proof.extend(writes.iter().map(|w| ProofStep::VptrStore {
            at: w.at,
            function: w.function,
            this_offset: w.this_offset,
        }));
        let tier = if symbols.is_empty() {
            Tier::Inferred
        } else {
            Tier::Proven
        };
        found.vtables.push(RttilessVTable {
            va,
            classes: classes.into_iter().collect(),
            for_bases: for_bases.into_iter().collect(),
            symbols: symbols.into_iter().collect(),
            slots,
            ended_by,
            writes,
            section: module
                .section_of(va)
                .map(|s| s.name.clone())
                .unwrap_or_default(),
            tier,
            proof,
        });
    }
    bind_by_writers(inputs, &names, &mut found.vtables);
    Ok(found)
}

/// Bind each vtable that has no `??_7` name to the class of every named
/// constructor that installs it as its own. MSVC's constructor runs the
/// bases' constructors (each storing its own vptr, inlined or not), then
/// stores the class's own vptrs, then constructs the members (each storing
/// the member's vptr at its offset). So, per constructor: the **last** store
/// at `this + 0` is the class's primary vptr, and the last store at `this +
/// k` *before* it is the vptr of the class's subobject at `k`; a store at
/// `k` after it is a member's, and binds nothing (task P2 fix round 1,
/// review I1: binding the last store at every `k` gave an inlined member's
/// vtable to its owner, and a false `is_shared`). A constructor with no
/// store at `this + 0` binds nothing.
///
/// A head with a `??_7` name keeps the classes its names give: the
/// constructors confirm them and add nothing.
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
    // function -> every (store address, this offset, head) in it.
    let mut by_function: BTreeMap<u64, Vec<(u64, i64, u64)>> = BTreeMap::new();
    for vtable in vtables.iter() {
        for write in &vtable.writes {
            if let (Some(function), Some(offset)) = (write.function, write.this_offset) {
                by_function
                    .entry(function)
                    .or_default()
                    .push((write.at, offset, vtable.va));
            }
        }
    }
    // The classes whose vftable the export table names. A class exported
    // whole (`class __declspec(dllexport) C`, as Unreal Engine 2 exports
    // its classes) has its vftable exported with it; so where the module
    // exports `??_7` names at all, an exported constructor of a class with
    // none is a non-polymorphic class's, and what it stores at `this + 0`
    // is a member's vtable, not its own (task P2 fix round 1, review I1:
    // the witness's `FLevelHandle`, whose first member is polymorphic).
    let exported_vftables: BTreeSet<String> = inputs
        .module
        .exports
        .keys()
        .filter_map(|name| vftable_classes(name).map(|(class, _)| class))
        .collect();
    // head -> (class, constructor, its mangled name) of every binding.
    let mut bound: BTreeMap<u64, BTreeSet<(String, u64, String)>> = BTreeMap::new();
    for (function, writes) in &mut by_function {
        let mut classes: Vec<(String, String)> = names
            .get(function)
            .into_iter()
            .flatten()
            .filter_map(|n| match special(n) {
                Some(Special::Constructor(class)) => Some((class, n.to_string())),
                _ => None,
            })
            .collect();
        if classes.is_empty()
            && let Some(name) = inputs.symbols.and_then(|s| s.symbol_at(*function))
            && let Some(Special::Constructor(class)) = special(&name)
        {
            classes.push((class, name));
        }
        if !exported_vftables.is_empty() && names.contains_key(function) {
            classes.retain(|(class, _)| exported_vftables.contains(class));
        }
        if classes.is_empty() {
            continue;
        }
        writes.sort_unstable();
        let Some(&(primary_at, _, primary)) = writes.iter().rev().find(|(_, k, _)| *k == 0) else {
            continue;
        };
        let mut own: BTreeMap<i64, u64> = BTreeMap::new();
        for &(at, k, head) in writes.iter() {
            if at <= primary_at {
                own.insert(k, head);
            }
        }
        own.insert(0, primary);
        for head in own.into_values() {
            bound.entry(head).or_default().extend(
                classes
                    .iter()
                    .map(|(class, name)| (class.clone(), *function, name.clone())),
            );
        }
    }
    for vtable in vtables.iter_mut() {
        if !vtable.symbols.is_empty() {
            continue;
        }
        if let Some(bindings) = bound.remove(&vtable.va) {
            let mut all: BTreeSet<String> = vtable.classes.drain(..).collect();
            let mut by: BTreeSet<(u64, String)> = BTreeSet::new();
            for (class, function, name) in bindings {
                all.insert(class);
                by.insert((function, name));
            }
            vtable.classes = all.into_iter().collect();
            vtable.proof.extend(
                by.into_iter()
                    .map(|(function, name)| ProofStep::ConstructorStore { function, name }),
            );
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

    /// Task P2 fix round 1: hand-built x86 modules, `.text` at 0x1000 holding
    /// `code` and `.rdata` at 0x2000 holding eight two-slot tables
    /// (`table(i)`), with `exports` named.
    mod named {
        use super::super::super::RecoverOptions;
        use super::super::super::scan::{Module, SectionBytes, SectionView, recover};
        use crate::cancel::Checkpoint;
        use std::borrow::Cow;
        use std::collections::HashMap;

        pub const BASE: u64 = 0x40_0000;

        pub fn table(i: u32) -> u32 {
            0x40_2000 + i * 8
        }

        /// `mov dword ptr [esi + k], table(i)`.
        pub fn store(k: u8, i: u32) -> Vec<u8> {
            let mut out = if k == 0 {
                vec![0xC7, 0x06]
            } else {
                vec![0xC7, 0x46, k]
            };
            out.extend_from_slice(&table(i).to_le_bytes());
            out
        }

        /// A thiscall constructor at 0x1000: `push esi; mov esi, ecx`, the
        /// stores, `mov eax, esi; pop esi; ret`.
        pub fn constructor(stores: &[(u8, u32)]) -> Vec<u8> {
            let mut code = vec![0x56, 0x8B, 0xF1];
            for &(k, i) in stores {
                code.extend(store(k, i));
            }
            code.extend_from_slice(&[0x8B, 0xC6, 0x5E, 0xC3]);
            code
        }

        pub fn recovered(code: Vec<u8>, exports: &[(&str, u64)]) -> crate::rtti::TypeInfo {
            let mut text = code;
            text.resize(0x800, 0xCC);
            text.resize(0x1000, 0xC3);
            let mut rdata = vec![0u8; 0x1000];
            for i in 0..16usize {
                let method = (BASE + 0x1800 + i as u64 * 16) as u32;
                rdata[i * 4..i * 4 + 4].copy_from_slice(&method.to_le_bytes());
            }
            // Each table is two slots; a zero word after the eighth.
            let module = Module {
                base: BASE,
                is_64: false,
                size_of_image: 0x3000,
                sections: vec![
                    SectionView {
                        name: ".text".to_string(),
                        rva: 0x1000,
                        bytes: SectionBytes::whole(Cow::Owned(text)),
                        is_code: true,
                        initialised: true,
                        scanned: false,
                        writable: false,
                    },
                    SectionView {
                        name: ".rdata".to_string(),
                        rva: 0x2000,
                        bytes: SectionBytes::whole(Cow::Owned(rdata)),
                        is_code: false,
                        initialised: true,
                        scanned: true,
                        writable: false,
                    },
                ],
                functions: Vec::new(),
                functions_refused: None,
                exports: exports
                    .iter()
                    .map(|(n, va)| (n.to_string(), *va))
                    .collect::<HashMap<_, _>>(),
                imports: Vec::new(),
                imports_refused: None,
                imports_unnamed: Vec::new(),
                missing: Vec::new(),
                holes: Vec::new(),
                facts_refused: Vec::new(),
                source: "test",
                rich_verified: false,
                guard_fids: None,
                code_relocations: None,
                data_pointers: Vec::new(),
            };
            recover(
                &module,
                None,
                &RecoverOptions::default(),
                None,
                &Checkpoint::never(),
            )
            .expect("recovers")
        }

        pub fn classes_of(info: &crate::rtti::TypeInfo, i: u32) -> Vec<String> {
            info.rttiless
                .iter()
                .find(|v| v.va == u64::from(table(i)))
                .map(|v| v.classes.clone())
                .unwrap_or_else(|| panic!("table {i} not found"))
        }
    }

    /// Review I1: a named constructor binds its primary vptr (the last store
    /// at `this + 0`) and a subobject's (a store at `k` before it); a base's
    /// vptr stored first at `this + 0`, and a member's stored after the
    /// class's own, bind nothing — the old rule (the last store at every
    /// `k`) gave the member's table to `D` and so a false `is_shared` once
    /// the member's own constructor bound it too.
    #[test]
    fn a_constructor_binds_its_own_vptrs_and_not_a_members() {
        // base at 0, secondary at 8, own at 0, member at 16; then the
        // member class's own constructor at 0x1100 storing it at 0.
        let mut code = named::constructor(&[(0, 0), (8, 1), (0, 2), (16, 3)]);
        code.resize(0x100, 0xCC);
        code.extend(named::constructor(&[(0, 3)]));
        let info = named::recovered(
            code,
            &[
                ("??0D@@QAE@XZ", named::BASE + 0x1000),
                ("??0M@@QAE@XZ", named::BASE + 0x1100),
            ],
        );
        assert_eq!(named::classes_of(&info, 2), ["D"]);
        assert_eq!(named::classes_of(&info, 1), ["D"]);
        assert!(named::classes_of(&info, 0).is_empty(), "a base's table");
        assert_eq!(named::classes_of(&info, 3), ["M"], "the member's own");
        assert!(info.rttiless.iter().all(|v| !v.is_shared()));
    }

    /// Review I2: every `??_7` name of a folded table is kept, the classes
    /// are their union, and bases that differ are all reported; a
    /// constructor adds nothing to a named head.
    #[test]
    fn every_name_of_a_folded_table_is_kept() {
        let code = named::constructor(&[(0, 0), (0, 2)]);
        let at = |i: u32| u64::from(named::table(i));
        let info = named::recovered(
            code,
            &[
                ("??_7A@@6B@", at(0)),
                ("??_7B@@6B@", at(0)),
                ("??_7C@@6BX@@@", at(2)),
                ("??_7D@@6BY@@@", at(2)),
                ("??0Z@@QAE@XZ", named::BASE + 0x1000),
            ],
        );
        let folded = info.rttiless.iter().find(|v| v.va == at(0)).unwrap();
        assert_eq!(folded.classes, ["A", "B"]);
        assert!(folded.is_shared());
        assert_eq!(folded.symbols, ["??_7A@@6B@", "??_7B@@6B@"]);
        assert!(folded.for_bases.is_empty());
        let mixed = info.rttiless.iter().find(|v| v.va == at(2)).unwrap();
        assert_eq!(mixed.classes, ["C", "D"], "Z's constructor adds nothing");
        assert_eq!(mixed.for_bases, ["X", "Y"]);
    }

    /// Review I1: in a module that exports vftables, an exported constructor
    /// of a class whose vftable it does not export is a non-polymorphic
    /// class's; what it stores at `this + 0` is a member's table and binds
    /// nothing. Without that evidence (no `??_7` export at all) the store
    /// reads like a primary vptr, and binds.
    #[test]
    fn a_non_polymorphic_owner_of_a_polymorphic_member_binds_nothing() {
        let code = named::constructor(&[(0, 3)]);
        let at5 = u64::from(named::table(5));
        let info = named::recovered(
            code.clone(),
            &[("??_7A@@6B@", at5), ("??0H@@QAE@XZ", named::BASE + 0x1000)],
        );
        assert!(named::classes_of(&info, 3).is_empty());
        let info = named::recovered(code, &[("??0H@@QAE@XZ", named::BASE + 0x1000)]);
        assert_eq!(named::classes_of(&info, 3), ["H"]);
    }

    /// Merge with task P4: each record says how sure it is and why, in
    /// `rdex::evidence` terms — names first (sorted), then the stores in
    /// address order, then the constructors that bind a class.
    #[test]
    fn each_record_carries_its_tier_and_proof() {
        use crate::evidence::{ProofStep, Tier};
        let code = named::constructor(&[(0, 0), (0, 2)]);
        let at = |i: u32| u64::from(named::table(i));
        let info = named::recovered(
            code,
            &[
                ("??_7B@@6B@", at(0)),
                ("??_7A@@6B@", at(0)),
                ("??0D@@QAE@XZ", named::BASE + 0x1000),
            ],
        );
        let rules = |i: u32| -> Vec<&'static str> {
            info.rttiless
                .iter()
                .find(|v| v.va == at(i))
                .unwrap()
                .proof
                .iter()
                .map(ProofStep::rule_id)
                .collect()
        };
        let named_head = info.rttiless.iter().find(|v| v.va == at(0)).unwrap();
        assert_eq!(named_head.tier, Tier::Proven);
        assert_eq!(rules(0), ["export.name", "export.name", "vptr.store"]);
        assert!(matches!(
            &named_head.proof[0],
            ProofStep::ExportName { name } if name == "??_7A@@6B@"
        ));
        // Without `??_7` exports (whose presence would demand `??_7D`), the
        // constructor binds the head it stores.
        let info = named::recovered(
            named::constructor(&[(0, 0), (0, 2)]),
            &[("??0D@@QAE@XZ", named::BASE + 0x1000)],
        );
        let stored = info.rttiless.iter().find(|v| v.va == at(2)).unwrap();
        assert_eq!(stored.tier, Tier::Inferred);
        assert_eq!(stored.classes, ["D"]);
        let rules: Vec<&str> = stored.proof.iter().map(ProofStep::rule_id).collect();
        assert_eq!(rules, ["vptr.store", "ctor.store"]);
        assert!(matches!(
            &stored.proof[1],
            ProofStep::ConstructorStore { function, name }
                if *function == named::BASE + 0x1000 && name == "??0D@@QAE@XZ"
        ));
    }
    /// Review M2: a template argument that names a vftable does not split
    /// the class's name.
    #[test]
    fn a_vftable_inside_a_template_argument_does_not_split_the_name() {
        let name = "??_7?$Box@$1??_7Foo@@6B@@@6B@";
        let text = crate::demangle::msvc(name).expect("demangles");
        let (class, base) = vftable_classes(name).expect("a vftable");
        assert!(
            class.starts_with("Box<") && class.ends_with('>'),
            "{text} -> {class}"
        );
        assert_eq!(base, None);
    }

    /// The layouts the property draws from: vtables laid back to back with
    /// no locator between them (a `/GR-` image), each installed by a
    /// constructor that stores it to `this + k`, some followed by a
    /// `messageMap`-like object (a code address, then data) that a getter
    /// names — all built as plain data, a module of two sections, not a PE.
    mod layouts {
        use super::super::super::RecoverOptions;
        use super::super::super::scan::{Module, SectionBytes, SectionView, recover};
        use crate::cancel::Checkpoint;
        use proptest::prelude::*;
        use std::borrow::Cow;
        use std::collections::HashMap;

        /// One vtable of the layout.
        #[derive(Debug, Clone)]
        pub struct Table {
            pub slots: usize,
            /// Where its constructor stores it.
            pub offset: u8,
            /// A named object after it.
            pub object_after: bool,
        }

        pub fn tables() -> impl Strategy<Value = Vec<Table>> {
            prop::collection::vec(
                (
                    1usize..7,
                    prop::sample::select(vec![0u8, 8, 16, 32, 64]),
                    any::<bool>(),
                )
                    .prop_map(|(slots, offset, object_after)| Table {
                        slots,
                        offset,
                        object_after,
                    }),
                1..9,
            )
        }

        const TEXT: u32 = 0x1000;
        const RDATA: u32 = 0x4000;
        /// Where the methods are: `ret` fill past the functions.
        const METHODS: u32 = 0x3000;

        /// The module, and each table's head.
        pub fn build(is_64: bool, tables: &[Table]) -> (Module<'static>, Vec<u64>) {
            let base: u64 = if is_64 { 0x1_4000_0000 } else { 0x40_0000 };
            let w = if is_64 { 8 } else { 4 };
            let mut rdata = vec![0u8; 0x1000];
            let mut code = Vec::new();
            let mut heads = Vec::new();
            let mut at = 0usize;
            let mut method = 0u64;
            let put = |rdata: &mut Vec<u8>, at: usize, value: u64| {
                rdata[at..at + w].copy_from_slice(&value.to_le_bytes()[..w]);
            };
            for table in tables {
                let head = base + u64::from(RDATA) + at as u64;
                heads.push(head);
                for _ in 0..table.slots {
                    put(&mut rdata, at, base + u64::from(METHODS) + method * 16);
                    method = (method + 1) % 200;
                    at += w;
                }
                // The constructor.
                let ip = base + u64::from(TEXT) + code.len() as u64;
                if is_64 {
                    // lea rax, [rip + head]; mov [rcx + k], rax; mov rax, rcx; ret
                    let disp = (head as i64 - (ip as i64 + 7)) as i32;
                    code.extend_from_slice(&[0x48, 0x8D, 0x05]);
                    code.extend_from_slice(&disp.to_le_bytes());
                    code.extend_from_slice(&[0x48, 0x89, 0x41, table.offset]);
                    code.extend_from_slice(&[0x48, 0x8B, 0xC1, 0xC3]);
                } else {
                    // push esi; mov esi, ecx; mov dword ptr [esi + k], head;
                    // mov eax, esi; pop esi; ret
                    code.extend_from_slice(&[0x56, 0x8B, 0xF1, 0xC7, 0x46, table.offset]);
                    code.extend_from_slice(&(head as u32).to_le_bytes());
                    code.extend_from_slice(&[0x8B, 0xC6, 0x5E, 0xC3]);
                }
                while code.len() % 16 != 0 {
                    code.push(0xCC);
                }
                if table.object_after {
                    // The object: a code address, then a pointer to data.
                    let object = base + u64::from(RDATA) + at as u64;
                    put(&mut rdata, at, base + u64::from(METHODS));
                    put(&mut rdata, at + w, base + u64::from(RDATA) + 0xF00);
                    at += 2 * w;
                    // Its getter names it.
                    let ip = base + u64::from(TEXT) + code.len() as u64;
                    if is_64 {
                        let disp = (object as i64 - (ip as i64 + 7)) as i32;
                        code.extend_from_slice(&[0x48, 0x8D, 0x05]);
                        code.extend_from_slice(&disp.to_le_bytes());
                    } else {
                        code.push(0xB8);
                        code.extend_from_slice(&(object as u32).to_le_bytes());
                    }
                    code.push(0xC3);
                    while code.len() % 16 != 0 {
                        code.push(0xCC);
                    }
                }
            }
            let mut text = code;
            text.resize((METHODS - TEXT) as usize, 0xCC);
            text.resize(0x3000, 0xC3);
            let module = Module {
                base,
                is_64,
                size_of_image: 0x5000,
                sections: vec![
                    SectionView {
                        name: ".text".to_string(),
                        rva: TEXT,
                        bytes: SectionBytes::whole(Cow::Owned(text)),
                        is_code: true,
                        initialised: true,
                        scanned: false,
                        writable: false,
                    },
                    SectionView {
                        name: ".rdata".to_string(),
                        rva: RDATA,
                        bytes: SectionBytes::whole(Cow::Owned(rdata)),
                        is_code: false,
                        initialised: true,
                        scanned: true,
                        writable: false,
                    },
                ],
                functions: Vec::new(),
                functions_refused: None,
                exports: HashMap::new(),
                imports: Vec::new(),
                imports_refused: None,
                imports_unnamed: Vec::new(),
                missing: Vec::new(),
                holes: Vec::new(),
                facts_refused: Vec::new(),
                source: "test",
                rich_verified: false,
                guard_fids: None,
                code_relocations: None,
                data_pointers: Vec::new(),
            };
            (module, heads)
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

            /// Every table is found at its head with exactly its slots — the
            /// run cut at the next head or the named object, never past it —
            /// and with the one store its constructor makes, to `this + k`.
            #[test]
            fn every_vtable_is_found_with_its_slots_and_its_store(
                is_64 in any::<bool>(),
                tables in tables(),
            ) {
                let (module, heads) = build(is_64, &tables);
                let info = recover(&module, None, &RecoverOptions::default(), None, &Checkpoint::never())
                    .expect("recovers");
                prop_assert!(info.vtables.is_empty(), "no RTTI here");
                let found: Vec<u64> = info.rttiless.iter().map(|v| v.va).collect();
                prop_assert_eq!(&found, &heads);
                for (vtable, table) in info.rttiless.iter().zip(&tables) {
                    prop_assert_eq!(vtable.slots.len(), table.slots, "{:#x}: {:?}", vtable.va, vtable.ended_by);
                    prop_assert_eq!(vtable.writes.len(), 1);
                    prop_assert_eq!(vtable.writes[0].this_offset, Some(i64::from(table.offset)));
                    prop_assert!(vtable.classes.is_empty(), "nothing names a class");
                }
                // Without the scan nothing is found.
                let options = RecoverOptions {
                    skip_code_scan: true,
                    ..RecoverOptions::default()
                };
                let without = recover(&module, None, &options, None, &Checkpoint::never()).expect("recovers");
                prop_assert!(without.rttiless.is_empty());
            }
        }

        /// Review I5c: the crate's own callers that read `vtables` only
        /// leave out the vtables without RTTI and keep the scan's cuts;
        /// without the scan neither is there. The options say so in `==`
        /// and `Debug`.
        #[test]
        fn the_crate_s_options_leave_out_what_their_callers_do_not_read() {
            let tables = vec![
                Table {
                    slots: 2,
                    offset: 0,
                    object_after: true,
                },
                Table {
                    slots: 3,
                    offset: 8,
                    object_after: false,
                },
            ];
            let (module, _) = build(false, &tables);
            let note = |info: &crate::rtti::TypeInfo, text: &str| {
                info.diagnostics
                    .entries
                    .iter()
                    .any(|e| e.message.contains(text))
            };
            let full = recover(
                &module,
                None,
                &RecoverOptions::default(),
                None,
                &Checkpoint::never(),
            )
            .expect("recovers");
            assert_eq!(full.rttiless.len(), 2);
            assert!(note(&full, "vtable(s) without RTTI"));
            let lean = RecoverOptions::default().without_rttiless();
            let info = recover(&module, None, &lean, None, &Checkpoint::never()).expect("recovers");
            assert!(info.rttiless.is_empty());
            assert!(!note(&info, "vtable(s) without RTTI"));
            assert!(note(&info, "the code scan decoded"), "the cuts are kept");
            let bare = RecoverOptions::default().without_code_scan();
            let info = recover(&module, None, &bare, None, &Checkpoint::never()).expect("recovers");
            assert!(info.rttiless.is_empty());
            assert!(!note(&info, "the code scan decoded"));
            assert_ne!(lean, RecoverOptions::default());
            assert_ne!(bare, RecoverOptions::default());
            assert_ne!(lean, bare);
            assert_eq!(lean, RecoverOptions::default().without_rttiless());
            assert!(format!("{lean:?}").contains("skip_rttiless: true"));
        }
    }
}
