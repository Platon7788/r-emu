//! The class of a global from its dynamic initializer, and the `atexit`
//! registrations the initializers make (task K3e, design D3).
//!
//! # S1: the final vptr store
//!
//! The initializers are the targets of the `__xc` and `__xi` tables found at
//! `Inferred` or better. Each one is decoded straight from its entry by the
//! P2 scan's data flow in its image mode (`rtti/code_scan.rs`,
//! [`scan_function`]): its stores of a vtable head to a fixed image address
//! ([`StoreBase::Image`]), and its calls that hand `this` = an image
//! address to a constructor. A constructor's own stores through its `this`
//! — its **summary**, by the same data flow — are the global's stores at
//! `this + k`. That is one hop, never more: a constructor that hands its
//! `this` (or `this + k`) to another function **after** its last vptr store
//! is a chain deeper than one hop, and the global is open (`PE0251`); a call
//! before the last store (a base's constructor) is overwritten by it.
//!
//! The vptr stored last at each address is the final one. A head's
//! subobject offset (RTTI's `COL.offset`) places the object: its start is
//! the address less that offset, and an indexed store (a virtual base's
//! vptr, at the displacement the vbtable gives) is placed at its base when
//! the head's offset is not 0. The final heads that place one start must
//! name one class (RTTI names the complete class on every vftable of an
//! object): that class, exact. Two classes are `PE0252`. Starts equally
//! spaced with one class are a class array; any other several starts are
//! `PE0251`.
//!
//! An initializer that calls the vector constructor iterator — certified by
//! emulation (`certify_vector_constructor`): it calls its constructor
//! argument once per element with `this` the element — with an image
//! address, a constant element size and count and a constructor, constructs
//! a class array: the constructor's summary names the element's class.
//!
//! # S4: the `atexit` destructor
//!
//! A call of a CRT `atexit`-family import, or of the local wrapper an
//! emulation certificate identified (task K3d), with a function entry as its
//! argument is a static registration (`init.atexit-call`); an argument that
//! is no function entry by the function map's evidence is `PE0253`. The
//! registered function's stores of heads into a global (directly or by the
//! destructor it calls, one hop) name the global's class or a base of it,
//! since destructors store the bases' heads last: a store of any other class
//! is `PE0252`, and a consistent one is a second proof
//! (`init.atexit-destructor`). S4 alone claims nothing.
//!
//! A global whose vptr the compiler wrote into the image (a relocated word
//! holding a head) has no vptr store at all; when the initializer's
//! registered destructor stores into that word a head of its class or of a
//! base, the two together name it (`data.relocation` and
//! `init.atexit-destructor`). A relocated vptr word alone names nothing.
//!
//! # Tiers and extents
//!
//! Every class claimed here is `Inferred`. A class global's end is the end
//! of the run of bytes its initializer and constructor write from its
//! start, gaps of at most a pointer, cut at [`MAX_GLOBAL_EXTENT_BYTES`] and
//! at the next global this module claims, and says
//! [`ItemExtent::AtLeast`]; a class array's is its count times its stride.
//!
//! # Bounds
//!
//! At most [`MAX_DATA_INITIALIZERS`] initializers are read, each function at
//! most [`MAX_INITIALIZER_BYTES`] bytes, every instruction decoded charged
//! to one budget of [`MAX_INITIALIZER_FLOW_STEPS`]; a summary is decoded
//! once and kept. At most [`MAX_VECTOR_ITERATOR_CERTIFICATES`] iterator
//! candidates are run. Each ceiling reached is a `PE0259` naming the count
//! and a partial map. The probe is asked per initializer and per function
//! decoded. Every address computed from the image's bytes is checked; one
//! that does not fit is a `PE0251` naming it.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};

use super::arbiter::{Claim, Word};
use super::certificate::{self, Role, Verdict};
use super::crt::{fixed_address, gpr, is_crt_library, writes_implicitly};
use super::sources::display_name;
use super::{
    AtexitRegistration, AtexitSource, ClassRef, CrtTableKind, CrtTables, CrtWrapper,
    CrtWrapperRole, GlobalConstruction, GlobalType, ItemExtent, ItemKind, PartialReason,
    PointerTarget,
};
use crate::cancel::{Cancelled, Checkpoint};
use crate::diagnostics::{
    ATEXIT_TARGET_NOT_FUNCTION, DATA_MAP_CEILING, INITIALIZER_CLASS_CONTESTED,
    INITIALIZER_CLASS_OPEN, Refusal,
};
use crate::evidence::{ProofStep, Tier};
use crate::function_map::FunctionMap;
use crate::limits::{
    MAX_DATA_GLOBALS_WORK, MAX_DATA_INITIALIZERS, MAX_DATA_PROOFS_PER_ITEM,
    MAX_GLOBAL_EXTENT_BYTES, MAX_INITIALIZER_BYTES, MAX_INITIALIZER_FLOW_STEPS,
    MAX_VECTOR_ITERATOR_CERTIFICATES,
};
use crate::objects::ClassExactness;
use crate::parsed_image::ParsedImage;
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport};
use crate::rtti::code_scan::{FunctionEnd, StoreBase, ThisArg, scan_function};
use crate::rtti::scan::Module;
use crate::rtti::{ClassId, PeRttiError, RecoverOptions, TypeInfo};
use crate::sandbox::Sandbox;
use crate::virtual_calls::ClassKey;

/// What the search reads.
pub(super) struct Inputs<'a, 'p> {
    pub(super) parsed: &'a ParsedImage<'p>,
    pub(super) functions: &'a FunctionMap,
    pub(super) types: Option<&'a TypeInfo>,
    /// The caller handed the [`TypeInfo`] in: class ids mean something.
    pub(super) caller_types: bool,
    pub(super) tables: &'a CrtTables,
    pub(super) imports: Option<&'a [PeImport]>,
    /// The relocated words.
    pub(super) words: &'a [Word],
    /// The relocation table's `HIGHLOW` sites, sorted (x86; empty on x64).
    pub(super) relocated: &'a [u32],
    pub(super) certificates: bool,
}

/// The ceilings one search runs under: the registry's, small ones in the
/// tests that reach them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) initializers: usize,
    pub(crate) steps: u64,
    pub(crate) bytes: u32,
    pub(crate) iterators: usize,
    /// [`MAX_DATA_GLOBALS_WORK`].
    pub(crate) work: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            initializers: MAX_DATA_INITIALIZERS,
            steps: MAX_INITIALIZER_FLOW_STEPS,
            bytes: MAX_INITIALIZER_BYTES,
            iterators: MAX_VECTOR_ITERATOR_CERTIFICATES,
            work: MAX_DATA_GLOBALS_WORK,
        }
    }
}

/// What the search found.
#[derive(Default)]
pub(super) struct Found {
    /// The class globals and class arrays, as claims.
    pub(super) claims: Vec<Claim>,
    /// Per initializer RVA, the globals it constructs.
    pub(super) constructs: BTreeMap<u32, Vec<GlobalConstruction>>,
    /// Per initializer RVA, the functions it registers with `atexit`.
    pub(super) registers: BTreeMap<u32, Vec<u32>>,
    pub(super) atexit: Vec<AtexitRegistration>,
    /// The vector constructor iterators certified.
    pub(super) wrappers: Vec<CrtWrapper>,
    pub(super) diagnostics: Vec<Refusal>,
    pub(super) partial: Vec<PartialReason>,
    /// Per initializer RVA, why S1 named no class for a global it touches
    /// (read by the tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) open: BTreeMap<u32, Vec<String>>,
    /// The steps the decode spent (read by the tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) steps: u64,
    /// The work steps spent past the decode: comparisons, merges, words
    /// read (read by the tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) work: u64,
    /// The destructor stores actually compared with a global, counted where
    /// the comparison is made, independently of the budget's charge (read
    /// by the hostile test: it must never pass the budget).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) compared: u64,
}

/// What the map knows of one vtable head.
#[derive(Debug, Clone)]
struct Head {
    /// Its class, when a source names one.
    class: Option<(ClassRef, Option<ClassId>)>,
    /// Its subobject offset (`COL.offset`), when known.
    offset: Option<i64>,
}

/// The instruction budget, charged as instructions are decoded.
struct Steps {
    left: u64,
    spent: u64,
    exhausted: bool,
}

impl Steps {
    /// Charge `n` steps; the budget is spent once nothing is left (a decode
    /// handed what was left stops there).
    fn take(&mut self, n: u64) {
        self.spent = self.spent.saturating_add(n);
        self.left = self.left.saturating_sub(n);
        if self.left == 0 {
            self.exhausted = true;
        }
    }
}

/// A constructor's or destructor's own stores and calls through its `this`.
#[derive(Debug, Clone, Default)]
struct Summary {
    /// `(at, k, indexed, head)`: a head stored at `this + k`.
    heads: Vec<(u64, i64, bool, u64)>,
    /// `(k, size)`: a write through `this + k`.
    writes: Vec<(i64, u8)>,
    /// `(at, k, target)`: `this + k` handed to another function (`None`:
    /// an indirect call).
    forwards: Vec<(u64, i64, Option<u64>)>,
    /// Why what it says is not whole.
    open: Option<String>,
}

impl Summary {
    /// The calls that hand `this` on after the summary's last vptr store:
    /// `(at, target)`.
    fn after_last_store(&self) -> Vec<(u64, Option<u64>)> {
        let last = self.heads.iter().map(|h| h.0).max();
        self.forwards
            .iter()
            .filter(|(at, _, _)| last.is_none_or(|last| *at > last))
            .map(|(at, _, target)| (*at, *target))
            .collect()
    }
}

/// A value the argument reader knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Val {
    /// A plain constant.
    Imm(u64),
    /// An address of the image the relocations (or RIP) vouch for.
    Addr(u64),
}

/// Where a call goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Callee {
    Direct(u64),
    /// Through the word at this address (`call [slot]`).
    Slot(u64),
    Indirect,
}

/// One call (or tail jump) and its first four arguments.
#[derive(Debug, Clone, Copy)]
struct ArgCall {
    at: u64,
    callee: Callee,
    args: [Option<Val>; 4],
    this: Option<Val>,
}

/// A vptr store into image memory, with what made it.
#[derive(Debug, Clone, Copy)]
struct HeadStore {
    /// The storing instruction (or the call that reached it).
    at: u64,
    address: u64,
    indexed: bool,
    head: u64,
    /// `(site, constructor, this)` when a constructor's summary made it.
    via: Option<(u64, u64, u64)>,
}

/// A class array an iterator call constructs.
#[derive(Debug, Clone)]
struct ArrayCall {
    site: u64,
    array: u64,
    size: u64,
    count: u64,
    ctor: u64,
    iterator: u64,
}

/// What one top-level function (an initializer, an `atexit` destructor)
/// does to image memory.
#[derive(Debug, Default)]
struct Events {
    stores: Vec<HeadStore>,
    /// `(address, size)` written.
    writes: Vec<(u64, u8)>,
    arrays: Vec<ArrayCall>,
    /// `(address it concerns, when known; why)`.
    opens: Vec<(Option<u64>, String)>,
    /// `(site, function registered, via, the certified wrapper)`.
    atexit: Vec<(u64, u64, String, Option<u64>)>,
}

/// One global an initializer constructs.
#[derive(Debug, Clone)]
struct Constructed {
    start: u64,
    end: u64,
    ty: GlobalType,
    exactness: ClassExactness,
    /// The class id, for the consistency checks.
    id: Option<ClassId>,
    proofs: Vec<ProofStep>,
    initializer: u64,
    stated: bool,
}

/// The search over one image.
struct Search<'i, 'a, 'p> {
    inputs: &'i Inputs<'a, 'p>,
    image: &'p PeImage,
    module: Module<'p>,
    limits: Limits,
    base: u64,
    width: u64,
    heads: HashMap<u64, Head>,
    summaries: HashMap<u64, Summary>,
    steps: Steps,
    /// Every unit of work past the decode — a store compared, a proof
    /// merged, a word read — charged to [`MAX_DATA_GLOBALS_WORK`] (the K3e
    /// security review: a ceiling on the results bounds no work).
    work: Steps,
    sandbox: Option<Result<Sandbox<'i>, Verdict>>,
    iterators: HashMap<u64, Verdict>,
    iterators_skipped: usize,
    /// The VAs of the certified `atexit` wrappers.
    atexit_wrappers: BTreeSet<u64>,
    /// The VAs of the CRT `atexit`-family import slots, with the import's
    /// name.
    atexit_slots: BTreeMap<u64, String>,
    /// Relocated words, by VA: the head they hold.
    vptr_words: BTreeMap<u64, u64>,
    found: Found,
}

/// Every class global, class array and static `atexit` registration of
/// the image the tables' initializers construct and make.
pub(super) fn find(
    inputs: &Inputs<'_, '_>,
    limits: Limits,
    checkpoint: &Checkpoint<'_>,
) -> Result<Found, Cancelled> {
    find_with(
        inputs,
        limits,
        heads_of(inputs.types, inputs.caller_types),
        checkpoint,
    )
}

/// [`find`] with the vtable heads a test lays by hand: `(head, class,
/// subobject offset)`.
#[cfg(test)]
pub(super) fn find_with_heads(
    inputs: &Inputs<'_, '_>,
    limits: Limits,
    heads: &[(u64, &str, i64)],
    checkpoint: &Checkpoint<'_>,
) -> Result<Found, Cancelled> {
    let heads = heads
        .iter()
        .map(|&(va, class, offset)| {
            (
                va,
                Head {
                    class: Some((
                        ClassRef {
                            name: class.to_string(),
                            id: None,
                            key: None,
                        },
                        None,
                    )),
                    offset: Some(offset),
                },
            )
        })
        .collect();
    find_with(inputs, limits, heads, checkpoint)
}

fn find_with(
    inputs: &Inputs<'_, '_>,
    limits: Limits,
    heads: HashMap<u64, Head>,
    checkpoint: &Checkpoint<'_>,
) -> Result<Found, Cancelled> {
    let image = inputs.parsed.image();
    let module = match Module::from_parsed_under(inputs.parsed, &RecoverOptions::new(), checkpoint)
    {
        Ok(module) => module,
        Err(PeRttiError::Cancelled) => return Err(Cancelled),
        Err(error) => {
            let mut found = Found::default();
            found.diagnostics.push(super::sources::source_refused(
                "the initializers' code",
                &error.to_string(),
            ));
            found.partial.push(PartialReason::SourceRefused {
                source: "the initializers' code",
            });
            return Ok(found);
        }
    };
    let mut search = Search {
        inputs,
        image,
        module,
        limits,
        base: image.base(),
        width: if image.is_64_bit() { 8 } else { 4 },
        heads,
        summaries: HashMap::new(),
        steps: Steps {
            left: limits.steps,
            spent: 0,
            exhausted: false,
        },
        work: Steps {
            left: limits.work,
            spent: 0,
            exhausted: false,
        },
        sandbox: None,
        iterators: HashMap::new(),
        iterators_skipped: 0,
        atexit_wrappers: BTreeSet::new(),
        atexit_slots: BTreeMap::new(),
        vptr_words: BTreeMap::new(),
        found: Found::default(),
    };
    search.prepare(checkpoint)?;
    search.run(checkpoint)?;
    let mut found = search.found;
    found.steps = search.steps.spent;
    found.work = search.work.spent;
    Ok(found)
}

/// Every vtable head type recovery knows, with its class and offset. A head
/// two recoveries disagree on keeps no class.
fn heads_of(types: Option<&TypeInfo>, caller_types: bool) -> HashMap<u64, Head> {
    let mut heads: HashMap<u64, Head> = HashMap::new();
    let Some(types) = types else {
        return heads;
    };
    for vtable in &types.vtables {
        let class = vtable.class.and_then(|id| {
            let class = types.try_class(id)?;
            Some((
                ClassRef {
                    name: display_name(&class.name).to_string(),
                    id: caller_types.then_some(id),
                    key: Some(ClassKey::RttiName(class.raw_name.clone())),
                },
                Some(id),
            ))
        });
        let head = Head {
            class,
            offset: Some(vtable.subobject_offset),
        };
        match heads.get_mut(&vtable.va) {
            Some(known) => {
                let same = match (&known.class, &head.class) {
                    (Some((a, _)), Some((b, _))) => a.key == b.key,
                    (None, None) => true,
                    _ => false,
                };
                if !same || known.offset != head.offset {
                    known.class = None;
                    known.offset = None;
                }
            }
            None => {
                heads.insert(vtable.va, head);
            }
        }
    }
    for vtable in &types.rttiless {
        if heads.contains_key(&vtable.va) {
            continue;
        }
        let class = match vtable.classes.as_slice() {
            [one] => Some((
                ClassRef {
                    name: display_name(one).to_string(),
                    id: None,
                    key: None,
                },
                None,
            )),
            _ => None,
        };
        heads.insert(
            vtable.va,
            Head {
                class,
                offset: None,
            },
        );
    }
    heads
}

impl Search<'_, '_, '_> {
    /// Whether `derived` is `base` or derives from it, by type recovery's
    /// hierarchy (by name where either has no id), every class visited
    /// charged to the work budget before the visit: `None` once the budget
    /// is spent.
    fn derives(
        &mut self,
        derived: (&ClassRef, Option<ClassId>),
        base: (&ClassRef, Option<ClassId>),
    ) -> Option<bool> {
        if !self.charge(1) {
            return None;
        }
        if derived.0.name == base.0.name && derived.0.key == base.0.key {
            return Some(true);
        }
        let types = self.inputs.types;
        let (Some(types), Some(from), Some(to)) = (types, derived.1, base.1) else {
            return Some(false);
        };
        let mut seen = BTreeSet::new();
        let mut frontier = vec![from];
        while let Some(id) = frontier.pop() {
            if !self.charge(1) {
                return None;
            }
            if id == to {
                return Some(true);
            }
            if !seen.insert(id.0) || seen.len() > types.classes.len() {
                continue;
            }
            if let Some(class) = types.try_class(id) {
                frontier.extend(class.bases.iter().map(|b| b.base));
            }
        }
        Some(false)
    }

    /// Charge `n` units of work; `false` once the budget is spent.
    fn charge(&mut self, n: usize) -> bool {
        let n = n as u64;
        if self.work.exhausted || n > self.work.left {
            // What is left is spent: the work past it is not done.
            self.work.spent = self.work.spent.saturating_add(self.work.left);
            self.work.left = 0;
            self.work.exhausted = true;
            return false;
        }
        self.work.left -= n;
        self.work.spent = self.work.spent.saturating_add(n);
        true
    }

    /// The atexit callees and the relocated vptr words, a unit of work per
    /// word.
    fn prepare(&mut self, checkpoint: &Checkpoint<'_>) -> Result<(), Cancelled> {
        for wrapper in &self.inputs.tables.wrappers {
            if wrapper.role == CrtWrapperRole::Atexit
                && let Some(va) = self.base.checked_add(u64::from(wrapper.function))
            {
                self.atexit_wrappers.insert(va);
            }
        }
        for import in self.inputs.imports.unwrap_or(&[]) {
            let ImportName::Named(name) = &import.name else {
                continue;
            };
            let text = format!("{}!{name}", import.library);
            if is_crt_library(&import.library)
                && certificate::atexit_import(&text).is_some()
                && let Some(va) = self.base.checked_add(u64::from(import.iat_rva))
            {
                self.atexit_slots.insert(va, name.clone());
            }
        }
        let mut stride = checkpoint.stride(crate::cancel::PER_ITEM);
        for word in self.inputs.words {
            if stride.tick() {
                return Err(Cancelled);
            }
            if !self.charge(1) {
                break;
            }
            if let PointerTarget::Data(rva) = word.target
                && let (Some(at), Some(value)) = (
                    self.base.checked_add(u64::from(word.start)),
                    self.base.checked_add(u64::from(rva)),
                )
                && self.heads.contains_key(&value)
            {
                self.vptr_words.insert(at, value);
            }
        }
        Ok(())
    }

    fn va(&self, rva: u32) -> Option<u64> {
        self.base.checked_add(u64::from(rva))
    }

    fn rva(&self, va: u64) -> Option<u32> {
        let rva = va.checked_sub(self.base)?;
        (rva < self.image.size_of_image())
            .then(|| u32::try_from(rva).ok())
            .flatten()
    }

    /// Whether `va` is in a section that holds data, not code.
    fn is_data(&self, va: u64) -> bool {
        self.rva(va).is_some_and(|rva| {
            !self.image.is_code_rva(rva)
                && self
                    .image
                    .sections()
                    .iter()
                    .any(|s| rva >= s.rva && rva < s.end_rva())
        })
    }

    /// The end of the window a function at `entry` is decoded over: the next
    /// function the map starts, at most the byte ceiling.
    fn window(&self, entry: u64) -> u64 {
        let cap = entry.saturating_add(u64::from(self.limits.bytes));
        let Some(rva) = self.rva(entry) else {
            return cap;
        };
        let functions = self.inputs.functions.functions();
        let after = functions.partition_point(|f| f.start <= rva);
        functions
            .get(after)
            .and_then(|f| self.va(f.start))
            .map_or(cap, |next| next.min(cap))
    }

    /// The initializers, in table order, each once.
    fn initializers(&self) -> Vec<u64> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for table in &self.inputs.tables.found {
            if !matches!(table.kind, CrtTableKind::CxxInit | CrtTableKind::CInit)
                || !matches!(table.tier, Tier::Proven | Tier::Inferred)
            {
                continue;
            }
            for entry in &table.entries {
                if let Some(va) = entry.target.and_then(|rva| self.va(rva))
                    && seen.insert(va)
                {
                    out.push(va);
                }
            }
        }
        out
    }

    fn run(&mut self, checkpoint: &Checkpoint<'_>) -> Result<(), Cancelled> {
        let initializers = self.initializers();
        let mut constructed: Vec<Constructed> = Vec::new();
        let met = initializers.len();
        let mut read = 0usize;
        for initializer in initializers {
            checkpoint.check()?;
            if read >= self.limits.initializers || self.steps.exhausted || self.work.exhausted {
                break;
            }
            read += 1;
            constructed.extend(self.initializer(initializer, checkpoint)?);
        }
        if met > read && !self.steps.exhausted && !self.work.exhausted {
            self.ceiling(
                "MAX_DATA_INITIALIZERS",
                self.limits.initializers as u64,
                met as u64,
                &format!(
                    "the {} initializers past it are not read for the classes they construct",
                    met - read
                ),
            );
        }
        if self.steps.exhausted {
            self.ceiling(
                "MAX_INITIALIZER_FLOW_STEPS",
                self.limits.steps,
                self.steps.spent,
                &format!(
                    "the initializers, constructors and destructors past it are not decoded ({} of {met} initializers read before it)",
                    read
                ),
            );
        }
        if self.iterators_skipped > 0 {
            let met = self.iterators.len() + self.iterators_skipped;
            self.ceiling(
                "MAX_VECTOR_ITERATOR_CERTIFICATES",
                self.limits.iterators as u64,
                met as u64,
                "the vector constructor candidates past it are not run",
            );
        }
        self.settle(constructed, checkpoint)?;
        if self.work.exhausted {
            self.ceiling(
                "MAX_DATA_GLOBALS_WORK",
                self.limits.work,
                self.work.spent,
                &format!(
                    "the stores, proofs and words past it are not compared or merged, and the globals they would have decided are not claimed ({read} of {met} initializers read)"
                ),
            );
        }
        Ok(())
    }

    fn ceiling(&mut self, limit: &'static str, cap: u64, reached: u64, what: &str) {
        self.found.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the data map reached its ceiling {limit} ({cap}): the count reached is {reached}, and {what}"
            ),
            DATA_MAP_CEILING,
        ));
        self.found.partial.push(PartialReason::Ceiling {
            limit,
            cap,
            reached,
        });
    }

    fn open(&mut self, initializer: u64, global: Option<u64>, why: &str) {
        let at = global.map_or_else(String::new, |g| format!(" at {g:#x}"));
        self.found.diagnostics.push(Refusal::degraded(
            format!("global{at}"),
            format!(
                "the initializer at {initializer:#x} constructs the global{at} and its class is not claimed: {why}"
            ),
            INITIALIZER_CLASS_OPEN,
        ));
        if let Some(rva) = self.rva(initializer) {
            self.found
                .open
                .entry(rva)
                .or_default()
                .push(why.to_string());
        }
    }

    fn contested(&mut self, global: u64, why: &str) {
        self.found.diagnostics.push(Refusal::degraded(
            format!("global at {global:#x}"),
            format!(
                "the static sources of the class of the global at {global:#x} disagree: {why}; no class is claimed"
            ),
            INITIALIZER_CLASS_CONTESTED,
        ));
    }

    /// The summary of the function at `entry`: decoded once, kept.
    fn summary(&mut self, entry: u64) -> Summary {
        if let Some(summary) = self.summaries.get(&entry) {
            return summary.clone();
        }
        let end = self.window(entry);
        let (facts, ended, charged) = scan_function(&self.module, entry, end, self.steps.left);
        self.steps.take(charged);
        let mut summary = Summary::default();
        let vouching = self.module.code_relocations.is_some();
        for store in &facts.stores {
            if !self.heads.contains_key(&store.value) || (vouching && !store.vouched) {
                continue;
            }
            match store.base {
                StoreBase::This(k) => summary.heads.push((store.at, k, false, store.value)),
                StoreBase::ThisIndexed(k) => summary.heads.push((store.at, k, true, store.value)),
                _ => {}
            }
        }
        for write in &facts.writes {
            if let StoreBase::This(k) = write.base {
                summary.writes.push((k, write.size));
            }
        }
        for call in &facts.calls {
            if let Some(ThisArg::This(k)) = call.this {
                if call.target.is_none() {
                    summary.open.get_or_insert_with(|| {
                        format!(
                            "the function at {entry:#x} hands this + {k:#x} to an indirect call at {:#x}",
                            call.at
                        )
                    });
                }
                summary.forwards.push((call.at, k, call.target));
            }
        }
        match ended {
            FunctionEnd::Return | FunctionEnd::TailJump => {}
            FunctionEnd::Budget => {
                summary.open.get_or_insert_with(|| {
                    format!("the decode of the function at {entry:#x} reached MAX_INITIALIZER_FLOW_STEPS")
                });
            }
            FunctionEnd::NotCode => {
                summary.open.get_or_insert_with(|| {
                    format!("the function at {entry:#x} is not in a code section")
                });
            }
            FunctionEnd::Open | FunctionEnd::Cut => {
                summary.open.get_or_insert_with(|| {
                    format!(
                        "the decode of the function at {entry:#x} meets an indirect jump, an interrupt or the end of its window ({} bytes) before a return",
                        end.saturating_sub(entry)
                    )
                });
            }
        }
        self.summaries.insert(entry, summary.clone());
        summary
    }

    /// Where a summary used as the last word on its object's vptrs is a
    /// chain deeper than one hop: a call after its last vptr store that
    /// hands `this` on to a function that may store one — an indirect call,
    /// or a callee whose own summary stores a vptr, hands `this` on again,
    /// or is not whole. A callee that stores nothing through `this` and
    /// calls nothing with it (a register left holding `this` across a call
    /// of a function that does not take it) is no hop. The callee's summary
    /// is the second and last level ever decoded.
    fn deeper(&mut self, summary: &Summary) -> Option<u64> {
        for (at, target) in summary.after_last_store() {
            let Some(target) = target else {
                return Some(at);
            };
            let callee = self.summary(target);
            if callee.open.is_some() || !callee.heads.is_empty() || !callee.forwards.is_empty() {
                return Some(at);
            }
        }
        None
    }

    /// The function a direct branch lands in, past one `jmp rel` thunk, or
    /// the import slot a `jmp [slot]` thunk reads. The one instruction it
    /// decodes is charged to the decode budget before it is read; past the
    /// budget the branch is answered as indirect (nothing is known of it).
    fn through_thunk(&mut self, target: u64) -> Callee {
        if self.steps.exhausted {
            return Callee::Indirect;
        }
        self.steps.take(1);
        let bitness = if self.image.is_64_bit() { 64 } else { 32 };
        let Some(rva) = self.rva(target) else {
            return Callee::Direct(target);
        };
        let Some(bytes) = crate::work_meter::image(self.image)
            .get(rva as usize..(rva as usize).saturating_add(16))
        else {
            return Callee::Direct(target);
        };
        let mut decoder = Decoder::with_ip(bitness, &bytes, target, DecoderOptions::NONE);
        let jump = crate::work_meter::decode(&mut decoder);
        if jump.mnemonic() != Mnemonic::Jmp {
            return Callee::Direct(target);
        }
        match jump.op0_kind() {
            OpKind::NearBranch64 | OpKind::NearBranch32 => {
                Callee::Direct(jump.near_branch_target())
            }
            OpKind::Memory => fixed_address(&jump).map_or(Callee::Direct(target), Callee::Slot),
            _ => Callee::Direct(target),
        }
    }

    /// The `atexit` route a call takes, if it takes one: its description,
    /// and the certified wrapper's VA when it is one.
    fn atexit_via(&mut self, callee: Callee) -> Option<(String, Option<u64>)> {
        let resolved = match callee {
            Callee::Direct(target) => self.through_thunk(target),
            other => other,
        };
        match (callee, resolved) {
            (Callee::Direct(target), _) | (_, Callee::Direct(target))
                if self.atexit_wrappers.contains(&target) =>
            {
                Some((format!("the atexit wrapper at {target:#x}"), Some(target)))
            }
            (_, Callee::Slot(slot)) => self
                .atexit_slots
                .get(&slot)
                .map(|name| (format!("the import `{name}`"), None)),
            _ => None,
        }
    }

    /// The verdict on `entry` as a vector constructor iterator, run once;
    /// `None` when certificates are off or the ceiling left it unrun.
    fn iterator(
        &mut self,
        entry: u64,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Option<Verdict>, Cancelled> {
        if !self.inputs.certificates {
            return Ok(None);
        }
        if let Some(verdict) = self.iterators.get(&entry) {
            return Ok(Some(verdict.clone()));
        }
        if self.iterators.len() >= self.limits.iterators {
            self.iterators_skipped += 1;
            return Ok(None);
        }
        checkpoint.check()?;
        let image = self.image;
        let imports = self.inputs.imports;
        let sandbox = self
            .sandbox
            .get_or_insert_with(|| Sandbox::new(image, imports).map_err(Verdict::from));
        let verdict = match sandbox {
            Err(verdict) => verdict.clone(),
            Ok(sandbox) => certificate::certify_vector_constructor(sandbox, entry, checkpoint)?,
        };
        if let Verdict::Certified { role, steps } = &verdict
            && *role == Role::VectorConstructor
            && let Some(function) = self.rva(entry)
        {
            self.found.wrappers.push(CrtWrapper {
                function,
                role: CrtWrapperRole::VectorConstructorIterator,
                tier: Tier::Inferred,
                proofs: vec![ProofStep::CrtEmulationCertificate {
                    function: entry,
                    role: role.name().to_string(),
                    site: None,
                    table: None,
                    steps: *steps,
                }],
            });
        }
        self.iterators.insert(entry, verdict.clone());
        Ok(Some(verdict))
    }

    /// What the top-level function at `entry` does to image memory.
    /// `destructor`: an `atexit` destructor's stores (S4), which need no
    /// last word: the one-hop rule does not apply, and a summary that is
    /// not whole gives what it saw.
    fn events(
        &mut self,
        entry: u64,
        destructor: bool,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Events, Cancelled> {
        let mut events = Events::default();
        let end = self.window(entry);
        let (facts, ended, charged) = scan_function(&self.module, entry, end, self.steps.left);
        self.steps.take(charged);
        match ended {
            FunctionEnd::Return | FunctionEnd::TailJump => {}
            FunctionEnd::NotCode => {
                events.opens.push((
                    None,
                    format!("the initializer at {entry:#x} is not in a code section"),
                ));
                return Ok(events);
            }
            FunctionEnd::Budget => events.opens.push((
                None,
                "its decode reached MAX_INITIALIZER_FLOW_STEPS".to_string(),
            )),
            FunctionEnd::Open | FunctionEnd::Cut => events.opens.push((
                None,
                format!(
                    "its decode meets an indirect jump, an interrupt or the end of its window ({} bytes) before a return",
                    end.saturating_sub(entry)
                ),
            )),
        }
        let vouching = self.module.code_relocations.is_some();
        let mut ordered: Vec<(u64, u8, HeadStore)> = Vec::new();
        for store in &facts.stores {
            if !self.heads.contains_key(&store.value) || (vouching && !store.vouched) {
                continue;
            }
            let (address, indexed) = match store.base {
                StoreBase::Image(a) => (a, false),
                StoreBase::ImageIndexed(a) => (a, true),
                _ => continue,
            };
            ordered.push((
                store.at,
                0,
                HeadStore {
                    at: store.at,
                    address,
                    indexed,
                    head: store.value,
                    via: None,
                },
            ));
        }
        for write in &facts.writes {
            if let StoreBase::Image(address) = write.base {
                events.writes.push((address, write.size));
            }
        }
        let (calls, charged) = arg_calls(self, entry, end);
        self.steps.take(charged);
        for call in calls {
            checkpoint.check()?;
            if self.steps.exhausted {
                events.opens.push((
                    None,
                    "the decode reached MAX_INITIALIZER_FLOW_STEPS".to_string(),
                ));
                break;
            }
            if let Some((via, wrapper)) = self.atexit_via(call.callee) {
                match call.args[0] {
                    Some(Val::Addr(function)) => {
                        events.atexit.push((call.at, function, via, wrapper));
                    }
                    other => events.opens.push((
                        None,
                        format!(
                            "the call at {:#x} reaches the CRT's atexit ({via}) with {other:?} as its argument, not a constant address",
                            call.at
                        ),
                    )),
                }
                continue;
            }
            // The vector constructor iterator: (array, size, count, ctor).
            if let (
                Callee::Direct(target),
                [
                    Some(Val::Addr(array)),
                    Some(Val::Imm(size)),
                    Some(Val::Imm(count)),
                    Some(Val::Addr(ctor)),
                ],
            ) = (call.callee, call.args)
                && !destructor
                && size > 0
                && count > 0
                && self.is_data(array)
                && self
                    .rva(ctor)
                    .is_some_and(|rva| self.image.is_code_rva(rva))
                && let Callee::Direct(target) = self.through_thunk(target)
                && let Some(Verdict::Certified { .. }) = self.iterator(target, checkpoint)?
            {
                events.arrays.push(ArrayCall {
                    site: call.at,
                    array,
                    size,
                    count,
                    ctor,
                    iterator: target,
                });
                continue;
            }
            let Some(Val::Addr(this)) = call.this else {
                continue;
            };
            if !self.is_data(this) {
                continue;
            }
            let target = match call.callee {
                Callee::Direct(target) => match self.through_thunk(target) {
                    Callee::Direct(t) => t,
                    _ => {
                        events.opens.push((
                            Some(this),
                            format!(
                                "the call at {:#x} hands this = {this:#x} to an import",
                                call.at
                            ),
                        ));
                        continue;
                    }
                },
                _ => {
                    events.opens.push((
                        Some(this),
                        format!(
                            "the call at {:#x} hands this = {this:#x} to an indirect call",
                            call.at
                        ),
                    ));
                    continue;
                }
            };
            let summary = self.summary(target);
            if let Some(why) = &summary.open
                && !destructor
            {
                events.opens.push((Some(this), why.clone()));
                continue;
            }
            let deeper = if destructor {
                None
            } else {
                self.deeper(&summary)
            };
            if let Some(at) = deeper {
                events.opens.push((
                    Some(this),
                    format!(
                        "the constructor at {target:#x}, called at {:#x} with this = {this:#x}, hands this on at {at:#x} after its last vptr store: a chain deeper than one hop",
                        call.at
                    ),
                ));
                continue;
            }
            for (i, &(_, k, indexed, head)) in summary.heads.iter().enumerate() {
                let Some(address) = this.checked_add_signed(k) else {
                    events.opens.push((
                        Some(this),
                        format!(
                            "this = {this:#x} plus the constructor's offset {k:#x} does not fit"
                        ),
                    ));
                    continue;
                };
                ordered.push((
                    call.at,
                    u8::try_from(i.min(254) + 1).unwrap_or(u8::MAX),
                    HeadStore {
                        at: call.at,
                        address,
                        indexed,
                        head,
                        via: Some((call.at, target, this)),
                    },
                ));
            }
            for &(k, size) in &summary.writes {
                if let Some(address) = this.checked_add_signed(k) {
                    events.writes.push((address, size));
                }
            }
        }
        ordered.sort_by_key(|(at, seq, _)| (*at, *seq));
        events.stores = ordered.into_iter().map(|(_, _, s)| s).collect();
        Ok(events)
    }

    /// The globals one initializer constructs, its registrations, and its
    /// refusals.
    fn initializer(
        &mut self,
        initializer: u64,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Vec<Constructed>, Cancelled> {
        let events = self.events(initializer, false, checkpoint)?;
        let Some(init_rva) = self.rva(initializer) else {
            return Ok(Vec::new());
        };
        // The `atexit` registrations, and the destructors' stores (S4).
        let mut destructors: Vec<(u64, Vec<HeadStore>)> = Vec::new();
        let first_registration = self.found.atexit.len();
        for (site, function, via, wrapper) in &events.atexit {
            // A function entry by the function map's evidence, or by the
            // CRT's contract: what `atexit` registers, the CRT calls, so a
            // target in an executable section is one.
            let Some(rva) = self.rva(*function).filter(|rva| {
                self.inputs.functions.function_starting_at(*rva).is_some()
                    || self.image.is_code_rva(*rva)
            }) else {
                self.found.diagnostics.push(Refusal::degraded(
                    format!("atexit at {site:#x}"),
                    format!(
                        "the initializer at {initializer:#x} hands {function:#x} to the CRT's atexit at {site:#x} ({via}), and {function:#x} is no function entry: not a start the function map gives, and not in an executable section; no registration is recorded"
                    ),
                    ATEXIT_TARGET_NOT_FUNCTION,
                ));
                continue;
            };
            let destructor = self.events(*function, true, checkpoint)?;
            destructors.push((*function, destructor.stores));
            let mut proofs = vec![ProofStep::InitAtexitCall {
                initializer,
                site: *site,
                function: *function,
                via: via.clone(),
            }];
            if let Some(certified) = wrapper.and_then(|w| self.rva(w)).and_then(|w| {
                self.inputs
                    .tables
                    .wrappers
                    .iter()
                    .find(|c| c.role == CrtWrapperRole::Atexit && c.function == w)
            }) {
                proofs.extend(certified.proofs.iter().cloned());
            }
            self.found.registers.entry(init_rva).or_default().push(rva);
            self.found.atexit.push(AtexitRegistration {
                function: rva,
                source: AtexitSource::Static {
                    initializer: init_rva,
                },
                destroys: None,
                tier: Tier::Inferred,
                proofs,
            });
        }

        let mut out = self.s1(initializer, &events);
        if out.is_empty()
            && events.stores.is_empty()
            && events.arrays.is_empty()
            && events.opens.is_empty()
        {
            out.extend(self.s0(initializer, &events, &destructors));
        }
        // S4: each destructor's stores into a global of this initializer.
        let mut kept = Vec::new();
        for mut global in out {
            checkpoint.check()?;
            let mut consistent = true;
            let mut destroys = None;
            let mut charged = true;
            'destructors: for (function, stores) in &destructors {
                for store in stores {
                    // Each store compared is a unit of work, charged before
                    // it: an initializer's globals times its destructors'
                    // stores is what a hostile image can drive.
                    if !self.charge(1) {
                        charged = false;
                        break 'destructors;
                    }
                    self.found.compared += 1;
                    if store.address < global.start || store.address >= global.end {
                        continue;
                    }
                    let Some(Head {
                        class: Some(stored),
                        ..
                    }) = self.heads.get(&store.head).cloned()
                    else {
                        continue;
                    };
                    let constructed = global.id;
                    let class_ref = match &global.ty {
                        GlobalType::Class { class, .. } | GlobalType::ClassArray { class, .. } => {
                            class.clone()
                        }
                        _ => continue,
                    };
                    let Some(derives) =
                        self.derives((&class_ref, constructed), (&stored.0, stored.1))
                    else {
                        charged = false;
                        break 'destructors;
                    };
                    if derives {
                        destroys = Some(*function);
                        if global.proofs.len() < MAX_DATA_PROOFS_PER_ITEM
                            && !global.proofs.iter().any(|p| matches!(p, ProofStep::InitAtexitDestructor { function: f, .. } if f == function))
                        {
                            global.proofs.push(ProofStep::InitAtexitDestructor {
                                initializer,
                                function: *function,
                                at: store.address,
                                head: store.head,
                            });
                        }
                    } else {
                        consistent = false;
                        let why = format!(
                            "the initializer at {initializer:#x} constructs it as `{}`, and the atexit destructor at {function:#x} it registers stores a vtable of `{}` at {:#x}, which is neither that class nor a base of it",
                            class_ref.name, stored.0.name, store.address
                        );
                        self.contested(global.start, &why);
                    }
                }
            }
            if !charged {
                // Not compared with its destructors: not claimed.
                break;
            }
            // The relocated word the compiler wrote, against the final store.
            let word = self
                .vptr_words
                .get(&global.start)
                .and_then(|head| self.heads.get(head))
                .and_then(|h| h.class.clone());
            if consistent
                && let Some(word_class) = word
                && let GlobalType::Class { class, .. } = &global.ty
                && {
                    let Some(derives) =
                        self.derives((class, global.id), (&word_class.0, word_class.1))
                    else {
                        break;
                    };
                    !derives
                }
            {
                consistent = false;
                let why = format!(
                    "the initializer at {initializer:#x} constructs it as `{}`, and the relocated word there holds a vtable of `{}`, which is neither that class nor a base of it",
                    class.name, word_class.0.name
                );
                self.contested(global.start, &why);
            }
            if !consistent {
                continue;
            }
            if let Some(function) = destroys.and_then(|f| self.rva(f)) {
                let global_rva = self.rva(global.start);
                for registration in self.found.atexit[first_registration..]
                    .iter_mut()
                    .filter(|r| {
                        r.function == function
                            && r.source
                                == AtexitSource::Static {
                                    initializer: init_rva,
                                }
                    })
                {
                    registration.destroys = global_rva;
                }
            }
            kept.push(global);
        }
        Ok(kept)
    }

    /// S1: the final vptr stores, the constructor summaries, the arrays.
    fn s1(&mut self, initializer: u64, events: &Events) -> Vec<Constructed> {
        let mut out = Vec::new();
        // Every open concerns this initializer's one global: nothing is
        // claimed past one.
        let opened = !events.opens.is_empty();
        // The last store at each address, each store charged before it is
        // read.
        let mut finals: BTreeMap<u64, HeadStore> = BTreeMap::new();
        for store in &events.stores {
            if !self.charge(1) {
                return out;
            }
            finals.insert(store.address, *store);
        }
        let mut starts: BTreeMap<u64, Vec<HeadStore>> = BTreeMap::new();
        let mut refused: Vec<(Option<u64>, String)> = Vec::new();
        for store in finals.values() {
            if !self.charge(1) {
                return out;
            }
            let head = self.heads.get(&store.head).cloned();
            let Some(Head {
                class: Some(_),
                offset,
            }) = head
            else {
                refused.push((
                    Some(store.address),
                    format!(
                        "the vtable {:#x} stored at {:#x} names no class (no RTTI locator, no artifact name)",
                        store.head, store.address
                    ),
                ));
                continue;
            };
            let Some(offset) = offset else {
                refused.push((
                    Some(store.address),
                    format!(
                        "the vtable {:#x} stored at {:#x} states no subobject offset",
                        store.head, store.address
                    ),
                ));
                continue;
            };
            let start = if store.indexed {
                // An indexed store is a virtual base's vptr, placed through
                // the vbtable: its base is the object's start.
                if offset == 0 {
                    refused.push((
                        Some(store.address),
                        format!(
                            "the store of the vtable {:#x} at {:#x} plus an index is not a virtual base's (its subobject offset is 0)",
                            store.head, store.address
                        ),
                    ));
                    continue;
                }
                Some(store.address)
            } else {
                u64::try_from(offset)
                    .ok()
                    .and_then(|o| store.address.checked_sub(o))
            };
            let Some(start) = start else {
                refused.push((
                    Some(store.address),
                    format!(
                        "the address {:#x} less the subobject offset {offset:#x} of the vtable {:#x} does not fit",
                        store.address, store.head
                    ),
                ));
                continue;
            };
            starts.entry(start).or_default().push(*store);
        }
        let first = starts.keys().next().copied().or_else(|| {
            events
                .arrays
                .first()
                .map(|a| a.array)
                .or_else(|| events.opens.iter().find_map(|(a, _)| *a))
        });
        if opened || !refused.is_empty() {
            if !starts.is_empty()
                || !events.arrays.is_empty()
                || !refused.is_empty()
                || events.opens.iter().any(|(a, _)| a.is_some())
            {
                let mut why: Vec<String> = events.opens.iter().map(|(_, w)| w.clone()).collect();
                why.extend(refused.into_iter().map(|(_, w)| w));
                self.open(initializer, first, &why.join("; "));
            }
            return out;
        }
        // One start: a class global. Several equally spaced, one class: an
        // array. Anything else is open.
        let mut placed: Vec<(u64, ClassRef, Option<ClassId>, Vec<HeadStore>)> = Vec::new();
        for (start, stores) in &starts {
            let mut classes: Vec<(ClassRef, Option<ClassId>)> = Vec::new();
            for store in stores {
                if !self.charge(1) {
                    return out;
                }
                if let Some(Head {
                    class: Some(class), ..
                }) = self.heads.get(&store.head)
                    && !classes.iter().any(|c| c.0 == class.0)
                {
                    classes.push(class.clone());
                    // Two classes decide the contest: no more are read.
                    if classes.len() > 1 {
                        break;
                    }
                }
            }
            match classes.as_slice() {
                [(class, id)] => placed.push((*start, class.clone(), *id, stores.clone())),
                _ => {
                    let names: Vec<&str> = classes.iter().map(|c| c.0.name.as_str()).collect();
                    self.contested(
                        *start,
                        &format!(
                            "the final vptr stores of the initializer at {initializer:#x} name the classes {names:?} at one start"
                        ),
                    );
                    return out;
                }
            }
        }
        match placed.len() {
            0 => {}
            1 => {
                let (start, class, id, stores) = placed.remove(0);
                let mut proofs = Vec::new();
                for store in &stores {
                    if proofs.len() >= MAX_DATA_PROOFS_PER_ITEM {
                        break;
                    }
                    if !self.charge(1) {
                        return out;
                    }
                    if let Some((site, constructor, this)) = store.via {
                        let step = ProofStep::InitConstructorSummary {
                            site,
                            constructor,
                            this,
                        };
                        if !proofs.contains(&step) {
                            proofs.push(step);
                        }
                    }
                    proofs.push(ProofStep::InitFinalStore {
                        initializer,
                        at: store.at,
                        global: start,
                        head: store.head,
                    });
                }
                proofs.truncate(MAX_DATA_PROOFS_PER_ITEM);
                let Some(end) = self.extent(start, &stores, &events.writes) else {
                    return out;
                };
                out.push(Constructed {
                    start,
                    end,
                    ty: GlobalType::Class {
                        class,
                        exactness: ClassExactness::Exact,
                    },
                    exactness: ClassExactness::Exact,
                    id,
                    proofs,
                    initializer,
                    stated: false,
                });
            }
            _ => {
                let one_class = placed.windows(2).all(|w| w[0].1 == w[1].1);
                let stride = placed[1].0 - placed[0].0;
                let even = placed.windows(2).all(|w| w[1].0 - w[0].0 == stride);
                let count = u32::try_from(placed.len()).ok();
                let total = count.and_then(|c| u64::from(c).checked_mul(stride));
                match (one_class && even, u32::try_from(stride).ok(), count, total) {
                    (true, Some(stride32), Some(count), Some(total)) if stride32 > 0 => {
                        let start = placed[0].0;
                        let (class, id) = (placed[0].1.clone(), placed[0].2);
                        let mut proofs = Vec::new();
                        'proofs: for (_, _, _, stores) in &placed {
                            for store in stores {
                                if proofs.len() >= MAX_DATA_PROOFS_PER_ITEM {
                                    break 'proofs;
                                }
                                if !self.charge(1) {
                                    return out;
                                }
                                proofs.push(ProofStep::InitFinalStore {
                                    initializer,
                                    at: store.at,
                                    global: store.address,
                                    head: store.head,
                                });
                            }
                        }
                        proofs.truncate(MAX_DATA_PROOFS_PER_ITEM);
                        out.push(Constructed {
                            start,
                            end: start.saturating_add(total),
                            ty: GlobalType::ClassArray {
                                class,
                                count,
                                stride: stride32,
                            },
                            exactness: ClassExactness::Exact,
                            id,
                            proofs,
                            initializer,
                            stated: true,
                        });
                    }
                    _ => {
                        let at: Vec<String> =
                            placed.iter().map(|p| format!("{:#x}", p.0)).collect();
                        self.open(
                            initializer,
                            Some(placed[0].0),
                            &format!(
                                "its final vptr stores place objects at {} starts ({}), which are no array of one class",
                                at.len(),
                                at.join(", ")
                            ),
                        );
                        return out;
                    }
                }
            }
        }
        // The iterator's arrays.
        for array in &events.arrays {
            if !self.charge(1) {
                break;
            }
            let summary = self.summary(array.ctor);
            let why = match &summary.open {
                Some(why) => Some(why.clone()),
                None => self.deeper(&summary).map(|at| {
                    format!(
                        "the element constructor at {:#x} hands this on at {at:#x} after its last vptr store: a chain deeper than one hop",
                        array.ctor
                    )
                }),
            };
            if let Some(why) = why {
                self.open(initializer, Some(array.array), &why);
                continue;
            }
            let mut last: BTreeMap<i64, u64> = BTreeMap::new();
            let mut charged = true;
            for &(_, k, _, head) in &summary.heads {
                if !self.charge(1) {
                    charged = false;
                    break;
                }
                last.insert(k, head);
            }
            if !charged {
                break;
            }
            let mut classes: Vec<(ClassRef, Option<ClassId>)> = Vec::new();
            let mut unnamed = false;
            for (k, head) in &last {
                if !self.charge(1) {
                    charged = false;
                    break;
                }
                if classes.len() > 1 {
                    break;
                }
                match self.heads.get(head) {
                    Some(Head {
                        class: Some(class),
                        offset: Some(offset),
                    }) if offset == k => {
                        if !classes.iter().any(|c| c.0 == class.0) {
                            classes.push(class.clone());
                        }
                    }
                    _ => unnamed = true,
                }
            }
            if !charged {
                break;
            }
            let (Ok(count), Ok(stride)) = (u32::try_from(array.count), u32::try_from(array.size))
            else {
                self.open(
                    initializer,
                    Some(array.array),
                    &format!(
                        "the array's count {:#x} or element size {:#x} does not fit 32 bits",
                        array.count, array.size
                    ),
                );
                continue;
            };
            let end = array
                .size
                .checked_mul(array.count)
                .and_then(|total| array.array.checked_add(total));
            match (classes.as_slice(), unnamed, end) {
                ([(class, id)], false, Some(end)) => out.push(Constructed {
                    start: array.array,
                    end,
                    ty: GlobalType::ClassArray {
                        class: class.clone(),
                        count,
                        stride,
                    },
                    exactness: ClassExactness::Exact,
                    id: *id,
                    proofs: vec![
                        ProofStep::CrtEmulationCertificate {
                            function: array.iterator,
                            role: Role::VectorConstructor.name().to_string(),
                            site: Some(array.site),
                            table: None,
                            steps: match self.iterators.get(&array.iterator) {
                                Some(Verdict::Certified { steps, .. }) => *steps,
                                _ => 0,
                            },
                        },
                        ProofStep::InitConstructorSummary {
                            site: array.site,
                            constructor: array.ctor,
                            this: array.array,
                        },
                    ],
                    initializer,
                    stated: true,
                }),
                (_, _, None) => self.open(
                    initializer,
                    Some(array.array),
                    &format!(
                        "the array at {:#x} of {} elements of {:#x} bytes does not fit the address space",
                        array.array, array.count, array.size
                    ),
                ),
                _ => self.open(
                    initializer,
                    Some(array.array),
                    &format!(
                        "the element constructor at {:#x} stores no vtable of one named class at its own offset",
                        array.ctor
                    ),
                ),
            }
        }
        out
    }

    /// The vptr word the compiler wrote, named by the destructor the
    /// initializer registers (no vptr store at all).
    fn s0(
        &mut self,
        initializer: u64,
        events: &Events,
        destructors: &[(u64, Vec<HeadStore>)],
    ) -> Vec<Constructed> {
        let mut out: Vec<Constructed> = Vec::new();
        'destructors: for (function, stores) in destructors {
            for store in stores {
                // Each store read is a unit of work, charged before it; two
                // objects already refuse, so no more are read past them.
                if out.len() > 1 {
                    break 'destructors;
                }
                if !self.charge(1) {
                    return Vec::new();
                }
                let Some(word_head) = self.vptr_words.get(&store.address).copied() else {
                    continue;
                };
                let Some(Head {
                    class: Some((class, id)),
                    offset: Some(offset),
                }) = self.heads.get(&word_head).cloned()
                else {
                    continue;
                };
                let Some(Head {
                    class: Some(stored),
                    ..
                }) = self.heads.get(&store.head).cloned()
                else {
                    continue;
                };
                match self.derives((&class, id), (&stored.0, stored.1)) {
                    None => return Vec::new(),
                    Some(false) => continue,
                    Some(true) => {}
                }
                let Some(start) = u64::try_from(offset)
                    .ok()
                    .and_then(|o| store.address.checked_sub(o))
                else {
                    continue;
                };
                if out.iter().any(|c| c.start == start) {
                    continue;
                }
                let words = [HeadStore {
                    at: store.at,
                    address: store.address,
                    indexed: false,
                    head: word_head,
                    via: None,
                }];
                let Some(end) = self.extent(start, &words, &events.writes) else {
                    return Vec::new();
                };
                out.push(Constructed {
                    start,
                    end,
                    ty: GlobalType::Class {
                        class,
                        exactness: ClassExactness::Exact,
                    },
                    exactness: ClassExactness::Exact,
                    id,
                    proofs: vec![
                        ProofStep::Relocation { at: store.address },
                        ProofStep::InitAtexitDestructor {
                            initializer,
                            function: *function,
                            at: store.address,
                            head: store.head,
                        },
                    ],
                    initializer,
                    stated: false,
                });
            }
        }
        if out.len() > 1 {
            let at: Vec<String> = out.iter().map(|c| format!("{:#x}", c.start)).collect();
            self.open(
                initializer,
                out.first().map(|c| c.start),
                &format!(
                    "its atexit destructor stores into relocated vptr words of {} objects ({})",
                    at.len(),
                    at.join(", ")
                ),
            );
            out.clear();
        }
        out
    }

    /// The end of the run of bytes written from `start`: the vptr words and
    /// the writes, gaps of at most a pointer, at most the extent ceiling.
    /// Each store and write read is a unit of work, charged before it:
    /// `None` once the budget is spent.
    fn extent(&mut self, start: u64, stores: &[HeadStore], writes: &[(u64, u8)]) -> Option<u64> {
        let width = self.width;
        let cap = start.saturating_add(u64::from(MAX_GLOBAL_EXTENT_BYTES));
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for store in stores {
            if !self.charge(1) {
                return None;
            }
            let at = if store.indexed {
                // Its word is at the head's own offset from the start.
                match self.heads.get(&store.head).and_then(|h| h.offset) {
                    Some(o) => u64::try_from(o).ok().and_then(|o| start.checked_add(o)),
                    None => None,
                }
            } else {
                Some(store.address)
            };
            if let Some(at) = at {
                spans.push((at, at.saturating_add(width)));
            }
        }
        for &(at, size) in writes {
            if !self.charge(1) {
                return None;
            }
            if at >= start && at < cap {
                spans.push((at, at.saturating_add(u64::from(size))));
            }
        }
        spans.retain(|(at, _)| *at >= start && *at < cap);
        spans.sort_unstable();
        // The object's own vptr words are inside it, whatever lies between.
        let mut end = stores
            .iter()
            .filter_map(|store| {
                let offset = self.heads.get(&store.head)?.offset?;
                let at = start.checked_add(u64::try_from(offset).ok()?)?;
                Some(at.saturating_add(width))
            })
            .fold(start.saturating_add(width), u64::max)
            .min(cap);
        for (at, to) in spans {
            if at > end.saturating_add(width) {
                break;
            }
            end = end.max(to);
        }
        Some(end.min(cap))
    }

    /// Merge what every initializer constructed: one claim per start whose
    /// constructions agree, `PE0252` where they do not; extents cut at the
    /// next claim.
    fn settle(
        &mut self,
        constructed: Vec<Constructed>,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(), Cancelled> {
        let mut by_start: BTreeMap<u64, Vec<Constructed>> = BTreeMap::new();
        let mut stride = checkpoint.stride(crate::cancel::PER_ITEM);
        for c in constructed {
            if stride.tick() {
                return Err(Cancelled);
            }
            by_start.entry(c.start).or_default().push(c);
        }
        let mut merged: Vec<Constructed> = Vec::new();
        for (start, all) in by_start {
            if stride.tick() {
                return Err(Cancelled);
            }
            // Merging and recording each construction is work, each unit
            // charged before it: a construction compared, a proof compared
            // with the ones kept, a proof list cloned.
            let first = all[0].clone();
            let mut agree = true;
            let mut charged = true;
            for c in &all {
                if !self.charge(1) {
                    charged = false;
                    break;
                }
                if c.ty != first.ty || c.exactness != first.exactness {
                    agree = false;
                    break;
                }
            }
            if !charged {
                break;
            }
            if !agree {
                // The first few are named, the rest counted in the units.
                let initializers: BTreeSet<String> = all
                    .iter()
                    .take(8)
                    .map(|c| format!("{:#x}", c.initializer))
                    .collect();
                let types: BTreeSet<String> = all
                    .iter()
                    .take(8)
                    .map(|c| match &c.ty {
                        GlobalType::Class { class, .. } => class.name.clone(),
                        GlobalType::ClassArray {
                            class,
                            count,
                            stride,
                        } => format!("{}[{count}] by {stride:#x}", class.name),
                        _ => String::new(),
                    })
                    .collect();
                self.contested(
                    start,
                    &format!(
                        "the initializers {} construct it as {}",
                        initializers.into_iter().collect::<Vec<_>>().join(", "),
                        types.into_iter().collect::<Vec<_>>().join(" and ")
                    ),
                );
                continue;
            }
            let mut one = first;
            'merge: for c in all.iter().skip(1) {
                one.end = one.end.max(c.end);
                for proof in &c.proofs {
                    if one.proofs.len() >= MAX_DATA_PROOFS_PER_ITEM {
                        break;
                    }
                    if !self.charge(one.proofs.len().saturating_add(1)) {
                        charged = false;
                        break 'merge;
                    }
                    if !one.proofs.contains(proof) {
                        one.proofs.push(proof.clone());
                    }
                }
            }
            if !charged {
                break;
            }
            let global = self.rva(start).unwrap_or(0);
            for c in &all {
                if !self.charge(c.proofs.len().saturating_add(1)) {
                    charged = false;
                    break;
                }
                if let Some(rva) = self.rva(c.initializer)
                    && let GlobalType::Class { class, .. } | GlobalType::ClassArray { class, .. } =
                        &c.ty
                {
                    self.found
                        .constructs
                        .entry(rva)
                        .or_default()
                        .push(GlobalConstruction {
                            global,
                            class: class.clone(),
                            exactness: c.exactness,
                            tier: Tier::Inferred,
                            proofs: c.proofs.clone(),
                        });
                }
            }
            if !charged {
                break;
            }
            merged.push(one);
        }
        // An extent stops where the next claimed global starts.
        for i in 0..merged.len() {
            if let Some(next) = merged.get(i + 1).map(|n| n.start)
                && !merged[i].stated
            {
                merged[i].end = merged[i].end.min(next);
            }
        }
        for c in merged {
            let (Some(start), Some(end)) = (self.rva(c.start), c.end.checked_sub(self.base)) else {
                self.open(
                    c.initializer,
                    Some(c.start),
                    "the global's range does not lie inside the image",
                );
                continue;
            };
            let Ok(end) = u32::try_from(end) else {
                self.open(
                    c.initializer,
                    Some(c.start),
                    "the global's end does not fit 32 bits",
                );
                continue;
            };
            if end <= start || u64::from(end) > self.image.size_of_image() {
                self.open(
                    c.initializer,
                    Some(c.start),
                    "the global's range does not lie inside the image",
                );
                continue;
            }
            self.found.claims.push(Claim {
                start,
                end,
                extent: if c.stated {
                    ItemExtent::Stated
                } else {
                    ItemExtent::AtLeast
                },
                kind: ItemKind::Global { ty: c.ty },
                name: None,
                tier: Tier::Inferred,
                proofs: c.proofs,
            });
        }
        self.vptr_word_candidates(checkpoint)
    }

    /// The relocated vptr words no initializer accounts for (an object the
    /// compiler initialised whole, `constinit`): each names, at `Candidate`
    /// only, an object of its vtable's class at the word less its subobject
    /// offset, in a writable data section. A word inside a global already
    /// claimed is that global's. The caller drops a candidate another claim
    /// holds (a type descriptor's `type_info` vptr).
    fn vptr_word_candidates(&mut self, checkpoint: &Checkpoint<'_>) -> Result<(), Cancelled> {
        let mut claimed: Vec<(u32, u32)> =
            self.found.claims.iter().map(|c| (c.start, c.end)).collect();
        claimed.sort_unstable();
        // The claims are disjoint (each cut at the next): the one starting
        // last at or before `rva` is the only one that can hold it.
        let held = |rva: u32| {
            let after = claimed.partition_point(|c| c.0 <= rva);
            after
                .checked_sub(1)
                .and_then(|i| claimed.get(i))
                .is_some_and(|c| rva < c.1)
        };
        let image = self.image;
        let writable = |rva: u32| {
            image.sections().iter().any(|s| {
                rva >= s.rva
                    && rva < s.end_rva()
                    && s.characteristics & object::pe::IMAGE_SCN_MEM_WRITE.0 != 0
                    && s.characteristics & object::pe::IMAGE_SCN_MEM_EXECUTE.0 == 0
            })
        };
        let mut by_start: BTreeMap<u32, (ClassRef, Vec<u64>, u32)> = BTreeMap::new();
        let mut conflicted: BTreeSet<u32> = BTreeSet::new();
        let mut stride = checkpoint.stride(crate::cancel::PER_ITEM);
        let words = std::mem::take(&mut self.vptr_words);
        for (&word, &head) in &words {
            if stride.tick() {
                return Err(Cancelled);
            }
            // Each word read is a unit of work, charged before it.
            if !self.charge(1) {
                break;
            }
            let Some(Head {
                class: Some((class, _)),
                offset: Some(offset),
            }) = self.heads.get(&head)
            else {
                continue;
            };
            let Some(start) = u64::try_from(*offset)
                .ok()
                .and_then(|o| word.checked_sub(o))
                .and_then(|start| self.rva(start))
            else {
                continue;
            };
            let Some(word_rva) = self.rva(word) else {
                continue;
            };
            let Some(end) = word_rva.checked_add(self.width as u32) else {
                continue;
            };
            if !writable(word_rva) || held(word_rva) || held(start) {
                continue;
            }
            match by_start.get_mut(&start) {
                Some((known, words, known_end)) => {
                    if known.key != class.key || known.name != class.name {
                        conflicted.insert(start);
                    }
                    if words.len() < MAX_DATA_PROOFS_PER_ITEM {
                        words.push(word);
                    }
                    *known_end = (*known_end).max(end);
                }
                None => {
                    by_start.insert(start, (class.clone(), vec![word], end));
                }
            }
        }
        self.vptr_words = words;
        for (start, (class, words, end)) in by_start {
            if conflicted.contains(&start) {
                continue;
            }
            self.found.claims.push(Claim {
                start,
                end,
                extent: ItemExtent::AtLeast,
                kind: ItemKind::Global {
                    ty: GlobalType::Class {
                        class,
                        exactness: ClassExactness::Exact,
                    },
                },
                name: None,
                tier: Tier::Candidate,
                proofs: words
                    .into_iter()
                    .map(|at| ProofStep::Relocation { at })
                    .collect(),
            });
        }
        Ok(())
    }
}

/// The straight-line argument reader of one function: each call and tail
/// jump with its first four arguments (x64 `rcx rdx r8 r9`; x86 the last
/// four pushed, the first argument last) and `this` (`rcx`/`ecx`); every
/// instruction charged. A constant is an address only where a relocation
/// vouches for it (x86) or it is RIP-relative.
fn arg_calls(search: &Search<'_, '_, '_>, entry: u64, end: u64) -> (Vec<ArgCall>, u64) {
    let image = search.image;
    let is_64 = image.is_64_bit();
    let mut out = Vec::new();
    let Some(start) = search.rva(entry) else {
        return (out, 0);
    };
    let len = u32::try_from(end.saturating_sub(entry)).unwrap_or(u32::MAX);
    let stop = start.saturating_add(len);
    let Some(bytes) = crate::work_meter::image(image).get(start as usize..stop as usize) else {
        return (out, 0);
    };
    let needs_relocation = image.is_relocatable() && !is_64;
    let relocated = search.inputs.relocated;
    let mut decoder = Decoder::with_ip(
        if is_64 { 64 } else { 32 },
        &bytes,
        entry,
        DecoderOptions::NONE,
    );
    let mut regs: [Option<Val>; 16] = [None; 16];
    let mut pushed: Vec<Option<Val>> = Vec::new();
    let mut instruction = Instruction::default();
    let mut charged = 0u64;
    while decoder.can_decode() {
        if charged >= search.steps.left {
            break;
        }
        charged += 1;
        crate::work_meter::decode_out(&mut decoder, &mut instruction);
        if instruction.is_invalid() {
            break;
        }
        let at_rva = |offset: usize| {
            instruction
                .ip()
                .checked_sub(image.base())
                .and_then(|rva| u32::try_from(rva).ok())
                .and_then(|rva| rva.checked_add(u32::try_from(offset).ok()?))
        };
        let offsets = decoder.get_constant_offsets(&instruction);
        let imm_vouched = !needs_relocation
            || (offsets.has_immediate()
                && at_rva(offsets.immediate_offset())
                    .is_some_and(|at| relocated.binary_search(&at).is_ok()));
        let displ_vouched = !needs_relocation
            || instruction.is_ip_rel_memory_operand()
            || (offsets.has_displacement()
                && at_rva(offsets.displacement_offset())
                    .is_some_and(|at| relocated.binary_search(&at).is_ok()));
        let inside = |va: u64| search.rva(va).is_some();
        let constant = |value: u64, vouched: bool| {
            if vouched && inside(value) {
                Val::Addr(value)
            } else {
                Val::Imm(value)
            }
        };
        let flow = instruction.flow_control();
        match flow {
            FlowControl::Call | FlowControl::IndirectCall | FlowControl::UnconditionalBranch => {
                let callee = match instruction.op0_kind() {
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                        Callee::Direct(instruction.near_branch_target())
                    }
                    OpKind::Memory => {
                        fixed_address(&instruction).map_or(Callee::Indirect, Callee::Slot)
                    }
                    _ => Callee::Indirect,
                };
                let tail = flow == FlowControl::UnconditionalBranch;
                let leaves = match callee {
                    Callee::Direct(t) => !(entry..end).contains(&t),
                    _ => true,
                };
                if !tail || leaves {
                    let (args, this) = if is_64 {
                        ([regs[1], regs[2], regs[8], regs[9]], regs[1])
                    } else {
                        let mut args = [None; 4];
                        for (i, value) in pushed.iter().rev().take(4).enumerate() {
                            args[i] = *value;
                        }
                        (args, regs[1])
                    };
                    out.push(ArgCall {
                        at: instruction.ip(),
                        callee,
                        args,
                        this,
                    });
                }
                if tail {
                    break;
                }
                for r in [0usize, 1, 2, 8, 9, 10, 11] {
                    regs[r] = None;
                }
                pushed.clear();
                continue;
            }
            FlowControl::Return
            | FlowControl::IndirectBranch
            | FlowControl::Interrupt
            | FlowControl::Exception => break,
            _ => {}
        }
        let mnemonic = instruction.mnemonic();
        if writes_implicitly(mnemonic) {
            regs = [None; 16];
            pushed.clear();
            continue;
        }
        match mnemonic {
            Mnemonic::Push => {
                let value = match instruction.op0_kind() {
                    OpKind::Immediate32 | OpKind::Immediate32to64 => {
                        Some(constant(u64::from(instruction.immediate32()), imm_vouched))
                    }
                    OpKind::Immediate8to32 | OpKind::Immediate8 | OpKind::Immediate8to64 => {
                        Some(Val::Imm(instruction.immediate(0)))
                    }
                    OpKind::Register => gpr(instruction.op0_register()).and_then(|r| regs[r]),
                    _ => None,
                };
                if pushed.len() < 64 {
                    pushed.push(value);
                }
                continue;
            }
            Mnemonic::Pop => {
                pushed.pop();
                if instruction.op0_kind() == OpKind::Register
                    && let Some(r) = gpr(instruction.op0_register())
                {
                    regs[r] = None;
                }
                continue;
            }
            _ => {}
        }
        if instruction.op_count() == 0 || instruction.op0_kind() != OpKind::Register {
            continue;
        }
        let Some(dst) = gpr(instruction.op0_register()) else {
            continue;
        };
        if dst == 4 {
            // The stack pointer moved: what was pushed is not where it was.
            regs[4] = None;
            if !matches!(mnemonic, Mnemonic::Sub | Mnemonic::Add) {
                pushed.clear();
            }
            continue;
        }
        let wide = instruction.op0_register().size() >= 4;
        let value = match (mnemonic, instruction.op1_kind()) {
            (Mnemonic::Lea, OpKind::Memory) if wide && displ_vouched => {
                fixed_address(&instruction).map(|v| constant(v, true))
            }
            (
                Mnemonic::Mov,
                OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64,
            ) if wide => Some(constant(instruction.immediate(1), imm_vouched)),
            (Mnemonic::Mov, OpKind::Register) if wide => {
                gpr(instruction.op1_register()).and_then(|r| regs[r])
            }
            (Mnemonic::Xor, OpKind::Register)
                if wide && instruction.op1_register() == instruction.op0_register() =>
            {
                Some(Val::Imm(0))
            }
            _ => None,
        };
        regs[dst] = value;
    }
    (out, charged)
}
