//! The virtual-call index, measured (task P4 of the C++ class-recovery
//! plan): what `VirtualCallIndex::build` and `resolve_all` cost on
//! Engine-sized type information, and whether build grows linearly with
//! its input.
//!
//!     cargo bench -p rdex --bench virtual_calls
//!
//! Its own harness, like `region_lookup`: a fixed question (one build, one
//! batch of queries, per image), the images interleaved round by round in
//! one run of one build, the median of the rounds reported. The figures go
//! into `virtual_calls.recorded` beside this file, dated, with the host
//! named. Not a gate step.
//!
//! # The inputs
//!
//! - `Engine.dll` of the owner's Unreal Engine 2 target (Lineage II,
//!   UE2.5-era, x86: 1,530 RTTI classes and 1,564 vftables per
//!   `tests/class_eval.recorded`), a module file from a process dumper,
//!   mapped at its `ImageBase` and read back as the loader reads a mapped
//!   image. `RDEX_BENCH_UE2_DIR` names the dumper's directory; without it,
//!   and without the default below, the UE2 rows are skipped by name. The
//!   same directory's `Core.dll`, `NWindow.DLL`, `Window.dll` and `L2.bin`
//!   give the process row (`build_many` over the five).
//! - System32 and SysWOW64 `mfc140u.dll` and System32
//!   `uiautomationcore.dll`: the shipped images with the most RTTI on the
//!   host.
//!
//! # What is measured
//!
//! - `build`: `VirtualCallIndex::builder().module(types).build()` (no code)
//!   and `.module_with_code(types, SlotCode::of_image(image))` (every
//!   distinct slot value decoded once), each over a `TypeInfo` recovered
//!   before the clock starts. The input size is printed beside it — classes,
//!   the transitive base entries RTTI states, vtables, slots — and the cost
//!   per input element, which is what "linear" means here: flat across
//!   images an order of magnitude apart.
//! - `resolve_all`: every slot of every class's primary vtable as a query,
//!   and the answers' shape (mean candidates, share `Closed`).
//! - The reframing's runner-up, **a walk of the derived edges per query**
//!   (`ClassHierarchy::derived_of`, a visited set, no precomputation), for
//!   the class set alone, against the shipped index's read of its inverted
//!   list for the same receivers: the cost the precomputation saves or
//!   spends.

use std::collections::HashSet;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rdex::pe_image::PeImage;
use rdex::rtti::{ClassId, TypeInfo};
use rdex::virtual_calls::{
    ClassKey, Receiver, SlotCode, SlotRef, VirtualCallIndex, VirtualCallQuery,
};
use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

/// Where the owner's UE2 module files are by default (the directory the
/// class-eval record names).
const UE2_DEFAULT: &str = "D:/Dll_DUMP/AdenLand/L2.bin_dump_09-09-2026_12_42_44";
const UE2_PROCESS: &[&str] = &[
    "Core.dll",
    "Engine.dll",
    "NWindow.DLL",
    "Window.dll",
    "L2.bin",
];
const ROUNDS: usize = 9;

struct Input {
    name: String,
    image: PeImage,
    types: TypeInfo,
    /// The memory a mapped module file lives in, kept alive with its image.
    _memory: Option<OwnedMemory>,
}

fn load_file(path: &str, name: &str) -> Option<Input> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("skipping {name}: {path}: {e}");
            return None;
        }
    };
    let image = PeImage::load(&bytes).ok()?;
    let types = rdex::rtti::recover_types(&image, None).ok()?;
    Some(Input {
        name: name.to_string(),
        image,
        types,
        _memory: None,
    })
}

/// A module file of a process dumper: mapped at its header's `ImageBase`
/// and read back with `PeImage::from_mapped_memory`, as
/// `examples/class_eval_parts/targets.rs` reads it.
fn load_module(path: &Path, name: &str) -> Option<Input> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("skipping {name}: {}: {e}", path.display());
            return None;
        }
    };
    let probe = PeImage::load_lenient(&bytes).ok()?.0;
    let base = probe.preferred_base();
    let size = probe.size_of_image() as usize;
    drop(probe);
    let mut memory = OwnedMemory::new();
    let len = size.max(bytes.len()).div_ceil(0x1000) * 0x1000;
    memory.map(base, len, Permission::READ).ok()?;
    memory.write_code(base, &bytes).ok()?;
    let image = PeImage::from_mapped_memory(&memory, base).ok()?;
    let types = rdex::rtti::recover_types(&image, None).ok()?;
    Some(Input {
        name: name.to_string(),
        image,
        types,
        _memory: Some(memory),
    })
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v[v.len() / 2]
}

/// Every slot of every class's primary vtable.
fn queries_of(types: &TypeInfo) -> Vec<VirtualCallQuery> {
    let mut out = Vec::new();
    for class in &types.classes {
        let Some(primary) = class
            .vtables
            .iter()
            .map(|v| types.vtable(*v))
            .find(|v| v.subobject_offset == 0)
        else {
            continue;
        };
        for slot in 0..primary.slots.len() as u32 {
            out.push(VirtualCallQuery::new(
                Receiver::Class(ClassKey::RttiName(class.raw_name.clone())),
                SlotRef::Primary { index: slot },
            ));
        }
    }
    out
}

/// The runner-up: the classes deriving from `receiver`, by a walk of the
/// derived edges with a visited set.
fn walk_derived(types: &TypeInfo, receiver: ClassId, seen: &mut HashSet<u32>) -> usize {
    seen.clear();
    let mut stack = vec![receiver];
    seen.insert(receiver.0);
    while let Some(at) = stack.pop() {
        for d in types.hierarchy.derived_of(at) {
            if seen.insert(d.0) {
                stack.push(*d);
            }
        }
    }
    seen.len()
}

/// The shipped index's view of the same: the transitive base lists
/// inverted, read for `receiver` (here rebuilt from `all_bases`, which is
/// what the index holds, so the two sides count the same classes).
fn inverted(types: &TypeInfo) -> Vec<Vec<u32>> {
    let mut out = vec![Vec::new(); types.classes.len()];
    for d in 0..types.classes.len() {
        for b in types.hierarchy.all_bases(ClassId(d as u32)) {
            if let Some(list) = out.get_mut(b.base.0 as usize) {
                list.push(d as u32);
            }
        }
    }
    out
}

fn main() {
    let ue2 = std::env::var_os("RDEX_BENCH_UE2_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(UE2_DEFAULT));
    let mut inputs: Vec<Input> = Vec::new();
    if let Some(engine) = load_module(&ue2.join("Engine.dll"), "Engine.dll (UE2, x86)") {
        inputs.push(engine);
    }
    for (path, name) in [
        ("C:/Windows/System32/mfc140u.dll", "mfc140u.dll (x64)"),
        ("C:/Windows/SysWOW64/mfc140u.dll", "mfc140u.dll (x86)"),
        (
            "C:/Windows/System32/uiautomationcore.dll",
            "uiautomationcore.dll (x64)",
        ),
    ] {
        if let Some(input) = load_file(path, name) {
            inputs.push(input);
        }
    }
    if inputs.is_empty() {
        eprintln!("no input: nothing measured");
        return;
    }
    let queries: Vec<Vec<VirtualCallQuery>> = inputs.iter().map(|i| queries_of(&i.types)).collect();
    let mut build_plain = vec![Vec::new(); inputs.len()];
    let mut build_code = vec![Vec::new(); inputs.len()];
    let mut resolve = vec![Vec::new(); inputs.len()];
    for _ in 0..ROUNDS {
        for (k, input) in inputs.iter().enumerate() {
            let t = Instant::now();
            let index = VirtualCallIndex::builder().module(&input.types).build();
            build_plain[k].push(t.elapsed());
            black_box(&index);
            let t = Instant::now();
            let index = VirtualCallIndex::builder()
                .module_with_code(&input.types, SlotCode::of_image(&input.image))
                .build();
            build_code[k].push(t.elapsed());
            let t = Instant::now();
            let answers = index.resolve_all(&queries[k]);
            resolve[k].push(t.elapsed());
            black_box(answers);
        }
    }
    println!(
        "| image | classes | base entries | vtables | slots | build, no code | ns per element | build, with code | queries | resolve_all | ns per query | mean candidates | closed |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    for (k, input) in inputs.iter().enumerate() {
        let t = &input.types;
        let bases: usize = (0..t.classes.len())
            .map(|i| t.hierarchy.all_bases(ClassId(i as u32)).len())
            .sum();
        let slots: usize = t.vtables.iter().map(|v| v.slots.len()).sum();
        let elements = t.classes.len() + bases + t.vtables.len() + slots;
        let index = VirtualCallIndex::builder()
            .module_with_code(t, SlotCode::of_image(&input.image))
            .build();
        let answers = index.resolve_all(&queries[k]);
        let candidates: usize = answers.iter().map(|a| a.candidates.len()).sum();
        let closed = answers
            .iter()
            .filter(|a| a.completeness.is_closed())
            .count();
        let n = queries[k].len().max(1);
        let plain = median(build_plain[k].clone());
        println!(
            "| {} | {} | {} | {} | {} | {:.3} ms | {:.1} | {:.3} ms | {} | {:.3} ms | {:.0} | {:.2} | {:.1}% |",
            input.name,
            t.classes.len(),
            bases,
            t.vtables.len(),
            slots,
            plain.as_secs_f64() * 1e3,
            plain.as_secs_f64() * 1e9 / elements as f64,
            median(build_code[k].clone()).as_secs_f64() * 1e3,
            queries[k].len(),
            median(resolve[k].clone()).as_secs_f64() * 1e3,
            median(resolve[k].clone()).as_secs_f64() * 1e9 / n as f64,
            candidates as f64 / n as f64,
            100.0 * closed as f64 / n as f64,
        );
    }
    // The reframing's two hierarchy shapes, for the class set alone.
    println!();
    println!(
        "| image | receivers | derived walk per query (runner-up) | inverted list read (shipped) | classes reached |"
    );
    println!("|---|---|---|---|---|");
    for input in &inputs {
        let t = &input.types;
        let inv = inverted(t);
        let mut seen = HashSet::new();
        let (mut walk, mut read) = (Vec::new(), Vec::new());
        let mut reached = (0usize, 0usize);
        for _ in 0..ROUNDS {
            let s = Instant::now();
            let mut total = 0usize;
            for c in 0..t.classes.len() {
                total += walk_derived(t, ClassId(c as u32), &mut seen);
            }
            walk.push(s.elapsed());
            reached.0 = total;
            let s = Instant::now();
            let mut total = 0usize;
            for list in &inv {
                let mut distinct: Vec<u32> = list.clone();
                distinct.sort_unstable();
                distinct.dedup();
                total += 1 + black_box(distinct).len();
            }
            read.push(s.elapsed());
            reached.1 = total;
        }
        println!(
            "| {} | {} | {:.3} ms | {:.3} ms | {} / {} |",
            input.name,
            t.classes.len(),
            median(walk).as_secs_f64() * 1e3,
            median(read).as_secs_f64() * 1e3,
            reached.0,
            reached.1,
        );
    }
    // The UE2 process: five modules, and the rest of the process named
    // missing, so every answer is open by name.
    let process: Vec<Input> = UE2_PROCESS
        .iter()
        .filter_map(|m| load_module(&ue2.join(m), m))
        .collect();
    if process.len() == UE2_PROCESS.len() {
        let types: Vec<&TypeInfo> = process.iter().map(|i| &i.types).collect();
        let mut times = Vec::new();
        let mut index = None;
        for _ in 0..ROUNDS {
            let s = Instant::now();
            index = Some(VirtualCallIndex::build_many(&types));
            times.push(s.elapsed());
        }
        let index = index.expect("built");
        let engine = process
            .iter()
            .find(|i| i.name == "Engine.dll")
            .expect("Engine.dll");
        let q = queries_of(&engine.types);
        let s = Instant::now();
        let answers = index.resolve_all(&q);
        let took = s.elapsed();
        let closed = answers
            .iter()
            .filter(|a| a.completeness.is_closed())
            .count();
        let candidates: usize = answers.iter().map(|a| a.candidates.len()).sum();
        println!();
        println!(
            "UE2 process (Core, Engine, NWindow, Window, L2.bin): build_many {:.3} ms; Engine's {} queries {:.3} ms, mean candidates {:.2}, closed {:.1}% (the five taken as the whole process)",
            median(times).as_secs_f64() * 1e3,
            q.len(),
            took.as_secs_f64() * 1e3,
            candidates as f64 / q.len().max(1) as f64,
            100.0 * closed as f64 / q.len().max(1) as f64,
        );
    } else {
        eprintln!("skipping the UE2 process row: not every module of {UE2_PROCESS:?} loaded");
    }
}
