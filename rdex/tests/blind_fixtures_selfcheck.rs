//! The blind fixtures' self-check — wave 6, Tasks 6 and 6b, review protocol
//! seat 2.
//!
//! Loads every RTTI and jump-table fixture image through `PeImage::load`,
//! asserts the decoys are byte-present, runs the switch runner for every
//! fixture and every index (the engine must reach the decoded entry), and
//! pins each `Expected` against the bytes it was laid beside — **without
//! calling any scanner** (none exists). Every check is a function returning
//! `Result<(), String>`, and [`the_fixtures_can_fail`] flips one byte in
//! each family and shows the check go red with the message quoted: a fixture
//! that cannot fail is the dangerous defect, not an absent one.
//!
//! What this file does *not* do: prove that the `Expected`s are what the ABI
//! says. That is what the blind-writer's report argues, clause by clause, and
//! what the controller adjudicates. This file proves that the `Expected`s and
//! the bytes agree with each other, so a scanner that disagrees with an
//! `Expected` is disagreeing with the bytes. The one place the host is asked
//! is [`host_rustc_lays_the_shapes_the_fixture_states`]: the Rust fixture's
//! shapes are re-measured through this process's own `&dyn` fat pointers.
//!
//! How an implementer uses the fixtures: `mod pe_fixture; mod rtti_fixture;`
//! (and `mod jump_table_fixture;`) in the test file, then
//! `rtti_fixture::all_images()` / `jump_table_fixture::all_images()`.

mod jump_table_fixture;
mod pe_fixture;
mod rtti_fixture;

use jump_table_fixture::{ExpectedKind, SwitchImage, Verdict};
use rdex::{ImportName, PeImage, read_pe_exception_directory, read_pe_imports};
use rtti_fixture::{
    ExpectedAbi, ExpectedImage, ExpectedOffset, ExpectedVTableKind, RttiKind, RustVerdict, TdKind,
    Width, file_bytes_at, file_ptr, file_u32, file_u64, msvc_number,
};

use crate::pe_fixture::{DATA_RVA, RDATA_RVA, TEXT_RVA};

fn fail<T>(image: &str, message: String) -> Result<T, String> {
    Err(format!("{image}: {message}"))
}

/// Whether `va` is inside `.text` and, on x64, inside one of the image's
/// `RUNTIME_FUNCTION`s — Task 6b's "code address".
fn is_code(base: u64, width: Width, functions: &[(u32, u32)], va: u64) -> bool {
    let Some(rva) = va.checked_sub(base) else {
        return false;
    };
    let Ok(rva) = u32::try_from(rva) else {
        return false;
    };
    if !(TEXT_RVA..RDATA_RVA).contains(&rva) {
        return false;
    }
    if width.is_64() {
        functions
            .iter()
            .any(|&(begin, end)| rva >= begin && rva < end)
    } else {
        true
    }
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

fn check_loads(
    name: &str,
    file: &[u8],
    base: u64,
    is_64: bool,
    functions: &[(u32, u32)],
) -> Result<(), String> {
    let image = PeImage::load(file)
        .map_err(|error| format!("{name}: PeImage::load refused the fixture: {error:#}"))?;
    if image.base() != base {
        return fail(
            name,
            format!("loaded at {:#x}, the fixture says {base:#x}", image.base()),
        );
    }
    if image.is_64_bit() != is_64 {
        return fail(
            name,
            format!(
                "is_64_bit {} but the fixture is {}",
                image.is_64_bit(),
                if is_64 { "x64" } else { "x86" }
            ),
        );
    }
    let names: Vec<&str> = image.sections().iter().map(|s| s.name.as_str()).collect();
    if !names.contains(&".text") || !names.contains(&".rdata") {
        return fail(name, format!("sections {names:?} lack .text or .rdata"));
    }
    let table = read_pe_exception_directory(&image)
        .map_err(|error| format!("{name}: exception directory: {error:#}"))?;
    let ranges: Vec<(u32, u32)> = table.iter().map(|f| (f.begin, f.end)).collect();
    if ranges != functions {
        return fail(
            name,
            format!(
                "the exception directory reads back {} functions, the fixture laid {}",
                ranges.len(),
                functions.len()
            ),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// MSVC
// ---------------------------------------------------------------------------

fn check_msvc(image: &ExpectedImage) -> Result<(), String> {
    let name = image.name.as_str();
    let file = &image.file;
    let width = image.width;
    let w = width.0 as u32;
    let base = image.base;
    let type_info_vftable = image.type_info_vftable_va.ok_or("no type_info vftable")?;
    // On x64 RTTI pointers are RVAs; on x86 absolute VAs.
    let to_va = |field: u32| -> u64 {
        if width.is_64() {
            base + u64::from(field)
        } else {
            u64::from(field)
        }
    };
    let td_of = |raw: &str| image.class(raw).type_descriptor_va;

    // Every type descriptor, class-like or not, is a type_info object in .data.
    for td in &image.type_descriptors {
        let rva = image.rva(td.va);
        if !(DATA_RVA..DATA_RVA + 0x1000).contains(&rva) {
            return fail(
                name,
                format!(
                    "{}: TypeDescriptor at {:#x} is not in .data",
                    td.raw_name, td.va
                ),
            );
        }
        if file_ptr(file, width, rva) != type_info_vftable {
            return fail(
                name,
                format!(
                    "{}: TypeDescriptor.pVFTable {:#x} is not type_info's vftable {type_info_vftable:#x}",
                    td.raw_name,
                    file_ptr(file, width, rva)
                ),
            );
        }
        if file_ptr(file, width, rva + w) != 0 {
            return fail(
                name,
                format!("{}: TypeDescriptor.spare is not zero", td.raw_name),
            );
        }
        let text = file_bytes_at(file, rva + 2 * w, td.raw_name.len() + 1);
        if &text[..td.raw_name.len()] != td.raw_name.as_bytes() || text[td.raw_name.len()] != 0 {
            return fail(
                name,
                format!(
                    "{}: TypeDescriptor.name bytes differ: {:?}",
                    td.raw_name,
                    String::from_utf8_lossy(&text)
                ),
            );
        }
        let class_like = td.raw_name.starts_with(".?A");
        let in_classes = image.classes.iter().any(|c| c.raw_name == td.raw_name);
        if class_like != in_classes {
            return fail(
                name,
                format!(
                    "{}: class-like {class_like} but in classes {in_classes}",
                    td.raw_name
                ),
            );
        }
        match (&td.kind, td.raw_name.as_str()) {
            (TdKind::Builtin, ".H") | (TdKind::Class, _) | (TdKind::Struct, _) => {}
            other => {
                return fail(
                    name,
                    format!("{}: unexpected kind {:?}", td.raw_name, other.0),
                );
            }
        }
    }
    if image.type_descriptor(".H").demangled != "int" {
        return fail(name, ".H is not int".to_string());
    }

    for class in &image.classes {
        if !class.raw_name.starts_with(".?A") {
            return fail(
                name,
                format!("{}: not a type descriptor name", class.raw_name),
            );
        }
        // The RTTI objects: the TD, the CHD, the BCA, the BCDs, the COLs.
        let object = |kind: RttiKind| -> Vec<&rtti_fixture::ExpectedRttiObject> {
            class
                .rtti_objects
                .iter()
                .filter(|o| o.kind == kind)
                .collect()
        };
        let tds = object(RttiKind::TypeDescriptor);
        if tds.len() != 1
            || tds[0].va != class.type_descriptor_va
            || tds[0].symbol != class.symbols.type_descriptor
        {
            return fail(
                name,
                format!("{}: the TypeDescriptor rtti object is off", class.raw_name),
            );
        }
        let chds = object(RttiKind::ClassHierarchyDescriptor);
        let bcas = object(RttiKind::BaseClassArray);
        let bcds = object(RttiKind::BaseClassDescriptor);
        let cols = object(RttiKind::CompleteObjectLocator);
        if chds.len() != 1
            || bcas.len() != 1
            || bcds.len() != class.bases.len() + 1
            || cols.len() != class.vtable_vas.len()
        {
            return fail(
                name,
                format!(
                    "{}: rtti object counts chd {} bca {} bcd {} col {}",
                    class.raw_name,
                    chds.len(),
                    bcas.len(),
                    bcds.len(),
                    cols.len()
                ),
            );
        }
        let chd_va = chds[0].va;
        let chd = image.rva(chd_va);
        if file_u32(file, chd) != 0 {
            return fail(name, format!("{}: CHD.signature is not 0", class.raw_name));
        }
        let attrs = file_u32(file, chd + 4);
        if (attrs & 1 != 0) != class.is_multiple_inheritance
            || (attrs & 2 != 0) != class.is_virtual_inheritance
            || (attrs & 4 != 0) != class.is_ambiguous_hierarchy
        {
            return fail(
                name,
                format!(
                    "{}: CHD.attributes {attrs:#x} disagrees with MI {} / VI {} / ambiguous {}",
                    class.raw_name,
                    class.is_multiple_inheritance,
                    class.is_virtual_inheritance,
                    class.is_ambiguous_hierarchy
                ),
            );
        }
        let count = file_u32(file, chd + 8) as usize;
        let bca = image.rva(to_va(file_u32(file, chd + 12)));
        if bcas[0].va != base + u64::from(bca) || bcas[0].len != 4 * count {
            return fail(
                name,
                format!("{}: the BCA rtti object is off", class.raw_name),
            );
        }
        if count != class.bases.len() + 1 {
            return fail(
                name,
                format!(
                    "{}: numBaseClasses {count} but the fixture lists {} bases",
                    class.raw_name,
                    class.bases.len()
                ),
            );
        }
        let entries: Vec<u32> = (0..count)
            .map(|i| image.rva(to_va(file_u32(file, bca + 4 * i as u32))))
            .collect();
        for (i, entry) in entries.iter().enumerate() {
            if bcds[i].va != base + u64::from(*entry)
                || bcds[i].len != 28
                || bcds[i].symbol != class.symbols.base_class_descriptors[i]
            {
                return fail(
                    name,
                    format!("{}: BCD rtti object {i} is off", class.raw_name),
                );
            }
        }
        let self_td = to_va(file_u32(file, entries[0]));
        if self_td != class.type_descriptor_va {
            return fail(
                name,
                format!(
                    "{}: base-class array entry 0 is not the class itself",
                    class.raw_name
                ),
            );
        }
        // Its vtables and their COLs.
        for (vi, &va) in class.vtable_vas.iter().enumerate() {
            let vt = image.vtable(va);
            let col_va = file_ptr(file, width, image.rva(va) - w);
            if col_va != vt.locator_va
                || cols[vi].va != col_va
                || cols[vi].symbol != vt.locator_symbol
            {
                return fail(
                    name,
                    format!(
                        "{}: the word before the address point {va:#x} is {col_va:#x}, the fixture says the COL is at {:#x}",
                        class.raw_name, vt.locator_va
                    ),
                );
            }
            let col = image.rva(col_va);
            let signature = file_u32(file, col);
            if signature != u32::from(width.is_64()) {
                return fail(
                    name,
                    format!(
                        "{}: COL.signature {signature} at {col_va:#x}",
                        class.raw_name
                    ),
                );
            }
            if u64::from(file_u32(file, col + 4)) != vt.subobject_offset as u64 {
                return fail(
                    name,
                    format!(
                        "{}: COL.offset {} but the fixture says subobject_offset {}",
                        class.raw_name,
                        file_u32(file, col + 4),
                        vt.subobject_offset
                    ),
                );
            }
            if file_u32(file, col + 8) != vt.constructor_displacement.unwrap_or(0) as u32 {
                return fail(
                    name,
                    format!(
                        "{}: COL.cdOffset {} but the fixture says {:?}",
                        class.raw_name,
                        file_u32(file, col + 8),
                        vt.constructor_displacement
                    ),
                );
            }
            if to_va(file_u32(file, col + 12)) != class.type_descriptor_va {
                return fail(
                    name,
                    format!(
                        "{}: COL.pTypeDescriptor does not name the class's TypeDescriptor",
                        class.raw_name
                    ),
                );
            }
            if to_va(file_u32(file, col + 16)) != chd_va {
                return fail(
                    name,
                    format!(
                        "{}: COL.pClassDescriptor is not the class's CHD",
                        class.raw_name
                    ),
                );
            }
            if width.is_64() {
                let self_rva = file_u32(file, col + 20);
                if self_rva != col {
                    return fail(
                        name,
                        format!(
                            "{}: COL.pSelf {self_rva:#x} is not its own RVA {col:#x}",
                            class.raw_name
                        ),
                    );
                }
            }
            if vt.header_words != 1 {
                return fail(
                    name,
                    format!("{}: an MSVC vftable has one header word", class.raw_name),
                );
            }
            for (i, slot) in vt.slots.iter().enumerate() {
                let word = file_ptr(file, width, image.rva(va) + w * i as u32);
                if word != *slot {
                    return fail(
                        name,
                        format!(
                            "{}: slot {i} at {va:#x} is {word:#x}, the fixture says {slot:#x}",
                            class.raw_name
                        ),
                    );
                }
                if !is_code(base, width, &image.functions, word) {
                    return fail(
                        name,
                        format!(
                            "{}: slot {i} {word:#x} is not a code address",
                            class.raw_name
                        ),
                    );
                }
            }
        }
        // The base-class array, walked in pre-order by numContainedBases.
        let degraded = image
            .degraded
            .iter()
            .any(|d| d.class_raw_name == class.raw_name);
        if degraded {
            let contained: Vec<u32> = entries.iter().map(|e| file_u32(file, e + 4)).collect();
            let mut fits = true;
            let mut stack: Vec<u32> = Vec::new();
            for (i, &c) in contained.iter().enumerate() {
                while stack.last() == Some(&0) {
                    stack.pop();
                }
                if i + 1 + c as usize > count {
                    fits = false;
                }
                for top in stack.iter_mut() {
                    *top -= 1;
                }
                stack.push(c);
            }
            if fits {
                return fail(
                    name,
                    format!(
                        "{}: is listed as degraded but its base-class array {contained:?} is a well-formed tree",
                        class.raw_name
                    ),
                );
            }
            continue;
        }
        let mut depth_stack: Vec<u32> = Vec::new();
        let mut seen_virtual: Vec<u64> = Vec::new();
        let mut seen_fixed: Vec<u64> = Vec::new();
        let mut diamond = false;
        let mut repeated = false;
        for (i, bcd) in entries.iter().enumerate().skip(1) {
            let expected = &class.bases[i - 1];
            let bcd_td = to_va(file_u32(file, *bcd));
            if bcd_td != td_of(&expected.base_raw_name) {
                return fail(
                    name,
                    format!(
                        "{}: base-class array entry {i} names {bcd_td:#x}, the fixture says {}",
                        class.raw_name, expected.base_raw_name
                    ),
                );
            }
            let contained = file_u32(file, bcd + 4);
            let mdisp = file_u32(file, bcd + 8) as i32;
            let pdisp = file_u32(file, bcd + 12) as i32;
            let vdisp = file_u32(file, bcd + 16) as i32;
            let bcd_attrs = file_u32(file, bcd + 20);
            let bcd_chd = to_va(file_u32(file, bcd + 24));
            if bcd_attrs & 0x40 == 0 {
                return fail(
                    name,
                    format!("{}: entry {i} lacks BCD_HASPCHD", class.raw_name),
                );
            }
            if bcd_attrs != expected.raw_attributes
                || expected.is_public != Some(bcd_attrs & 0x0c == 0)
                || expected.is_ambiguous != (bcd_attrs & 0x02 != 0)
                || expected.is_visible != (bcd_attrs & 0x01 == 0)
            {
                return fail(
                    name,
                    format!(
                        "{}: entry {i} attributes {bcd_attrs:#x} disagree with public {:?} / ambiguous {} / visible {} / raw {:#x}",
                        class.raw_name,
                        expected.is_public,
                        expected.is_ambiguous,
                        expected.is_visible,
                        expected.raw_attributes
                    ),
                );
            }
            // The base's CHD is the one the base's own COL names.
            let base_class = image.class(&expected.base_raw_name);
            let base_chd = base_class
                .rtti_objects
                .iter()
                .find(|o| o.kind == RttiKind::ClassHierarchyDescriptor)
                .unwrap();
            if bcd_chd != base_chd.va {
                return fail(
                    name,
                    format!(
                        "{}: entry {i}'s pClassDescriptor is not {}'s CHD",
                        class.raw_name, expected.base_raw_name
                    ),
                );
            }
            while depth_stack.last() == Some(&0) {
                depth_stack.pop();
            }
            let depth = depth_stack.len() as u32 + 1;
            if depth != expected.depth {
                return fail(
                    name,
                    format!(
                        "{}: entry {i} is at pre-order depth {depth}, the fixture says {}",
                        class.raw_name, expected.depth
                    ),
                );
            }
            for top in depth_stack.iter_mut() {
                *top -= 1;
            }
            depth_stack.push(contained);
            match &expected.offset {
                ExpectedOffset::Fixed(off) => {
                    if pdisp != -1 || i64::from(mdisp) != *off || expected.is_virtual {
                        return fail(
                            name,
                            format!(
                                "{}: entry {i} PMD ({mdisp}, {pdisp}, {vdisp}) is not Fixed({off})",
                                class.raw_name
                            ),
                        );
                    }
                    if seen_fixed.contains(&bcd_td) {
                        repeated = true;
                    }
                    seen_fixed.push(bcd_td);
                }
                ExpectedOffset::ThroughVbtable {
                    mdisp: m,
                    pdisp: p,
                    vdisp: v,
                    vbtable_va,
                    resolved,
                } => {
                    if pdisp != *p || vdisp != *v || mdisp != *m || !expected.is_virtual {
                        return fail(
                            name,
                            format!(
                                "{}: entry {i} PMD ({mdisp}, {pdisp}, {vdisp}) is not ThroughVbtable({m}, {p}, {v})",
                                class.raw_name
                            ),
                        );
                    }
                    let word = file_u32(file, image.rva(*vbtable_va) + *v as u32) as i32;
                    if i64::from(*p) + i64::from(word) + i64::from(*m) != *resolved {
                        return fail(
                            name,
                            format!(
                                "{}: vbtable at {vbtable_va:#x}[{v}] = {word}: pdisp + word + mdisp = {} but the fixture says resolved {resolved}",
                                class.raw_name,
                                i64::from(*p) + i64::from(word) + i64::from(*m)
                            ),
                        );
                    }
                    if seen_virtual.contains(&bcd_td) {
                        diamond = true;
                    }
                    seen_virtual.push(bcd_td);
                }
                ExpectedOffset::ItaniumVbaseOffsetInVtable { .. } => {
                    return fail(name, "an Itanium offset in an MSVC class".to_string());
                }
            }
        }
        if diamond != class.is_diamond {
            return fail(
                name,
                format!(
                    "{}: the array {} a virtual base, the fixture says is_diamond {}",
                    class.raw_name,
                    if diamond {
                        "repeats"
                    } else {
                        "does not repeat"
                    },
                    class.is_diamond
                ),
            );
        }
        if repeated != class.is_non_diamond_repeat {
            return fail(
                name,
                format!(
                    "{}: the array {} a non-virtual base, the fixture says repeated {}",
                    class.raw_name,
                    if repeated {
                        "repeats"
                    } else {
                        "does not repeat"
                    },
                    class.is_non_diamond_repeat
                ),
            );
        }
    }
    // Vtable kinds and symbols: one class, one `6B@` vftable unless it has two.
    for vt in &image.vtables {
        let class = image.class(&vt.class_raw_name);
        let qualified = vt.symbol.contains("6B") && !vt.symbol.ends_with("6B@");
        if qualified != (class.vtable_vas.len() > 1) {
            return fail(
                name,
                format!(
                    "{}: symbol {} is {}qualified but the class has {} vftables",
                    class.raw_name,
                    vt.symbol,
                    if qualified { "" } else { "un" },
                    class.vtable_vas.len()
                ),
            );
        }
        if vt.symbol_va != vt.va {
            return fail(
                name,
                format!(
                    "{}: an MSVC vftable symbol is at its address point",
                    vt.symbol
                ),
            );
        }
    }
    // Decoys are byte-present.
    for decoy in &image.decoys {
        let rva = image.rva(decoy.va);
        if decoy.what.starts_with("x64 COL") {
            if file_u32(file, rva) != 1 || file_u32(file, rva + 20) != rva + 4 {
                return fail(
                    name,
                    format!("decoy COL at {:#x} is not laid as described", decoy.va),
                );
            }
        } else {
            if file_ptr(file, width, rva) == type_info_vftable {
                return fail(
                    name,
                    format!(
                        "decoy TypeDescriptor at {:#x} has type_info's vftable",
                        decoy.va
                    ),
                );
            }
            let text = file_bytes_at(file, rva + 2 * w, 14);
            if &text != b".?AVDecoy@fx@@" {
                return fail(
                    name,
                    format!(
                        "decoy TypeDescriptor at {:#x} is not named .?AVDecoy@fx@@",
                        decoy.va
                    ),
                );
            }
        }
        let vtable = decoy
            .vtable_va
            .ok_or("an MSVC decoy has a vtable-shaped run")?;
        let pointed = file_ptr(file, width, image.rva(vtable) - w);
        let is_this = pointed == decoy.va || {
            // the pVFTable decoy's run points at its COL, which names it
            let col = image.rva(pointed);
            to_va(file_u32(file, col + 12)) == decoy.va
        };
        if !is_this {
            return fail(
                name,
                format!(
                    "the run at {vtable:#x} does not point at the decoy at {:#x}",
                    decoy.va
                ),
            );
        }
        if image.vtables.iter().any(|v| v.va == vtable) {
            return fail(
                name,
                format!("the decoy's run {vtable:#x} is also an expected vtable"),
            );
        }
    }
    // COM objects.
    for com in &image.com {
        for (i, slot) in com.slots.iter().enumerate() {
            let word = file_ptr(file, width, image.rva(com.vtable_va) + w * i as u32);
            if word != *slot || !is_code(base, width, &image.functions, word) {
                return fail(
                    name,
                    format!("{}: slot {i} is not the code address {slot:#x}", com.name),
                );
            }
        }
        if com.slots.len() < 3 {
            return fail(
                name,
                format!("{}: fewer than IUnknown's three slots", com.name),
            );
        }
        if file_ptr(file, width, image.rva(com.vtable_va) - w) != 0 {
            return fail(
                name,
                format!("{}: the word before the vtable is not zero", com.name),
            );
        }
        let obj = image.rva(com.object_pointer_va);
        if !(DATA_RVA..DATA_RVA + 0x1000).contains(&obj)
            || file_ptr(file, width, obj) != com.vtable_va
        {
            return fail(
                name,
                format!(
                    "{}: the object's lpVtbl word does not name the vtable",
                    com.name
                ),
            );
        }
        match (
            com.iid,
            com.iid_va,
            com.iid_distance,
            com.interface,
            com.iid_elsewhere_va,
        ) {
            (Some(iid), Some(iid_va), Some(distance), interface, None) => {
                if file_bytes_at(file, image.rva(iid_va), 16) != iid {
                    return fail(
                        name,
                        format!("{}: the IID bytes at {iid_va:#x} differ", com.name),
                    );
                }
                if iid_va as i64 - com.object_pointer_va as i64 != distance
                    || !(0..=64).contains(&distance)
                {
                    return fail(
                        name,
                        format!(
                            "{}: iid distance {distance} is not within 64 bytes",
                            com.name
                        ),
                    );
                }
                if (iid == rtti_fixture::IID_IUNKNOWN) != (interface == Some("IUnknown")) {
                    return fail(
                        name,
                        format!("{}: interface {interface:?} for IID {iid:x?}", com.name),
                    );
                }
            }
            (None, None, None, None, Some(elsewhere)) => {
                if file_bytes_at(file, image.rva(elsewhere), 16) != rtti_fixture::IID_ELSEWHERE {
                    return fail(
                        name,
                        format!("{}: the elsewhere IID bytes differ", com.name),
                    );
                }
                let section_of = |rva: u32| rva / 0x1000;
                if section_of(image.rva(elsewhere)) == section_of(obj) {
                    return fail(
                        name,
                        format!("{}: the IID is in the object's section", com.name),
                    );
                }
                // Nothing within 64 bytes of the pointer holds a known IID.
                let around = file_bytes_at(file, obj, 64 + 16);
                if around.windows(16).any(|window| {
                    window == rtti_fixture::IID_IUNKNOWN || window == rtti_fixture::IID_ELSEWHERE
                }) {
                    return fail(
                        name,
                        format!(
                            "{}: an IID is within 64 bytes of the pointer after all",
                            com.name
                        ),
                    );
                }
            }
            _ => return fail(name, format!("{}: inconsistent iid fields", com.name)),
        }
    }
    // The number encoding, against names from shipped binaries.
    for (value, text) in [
        (0, "A@"),
        (-1, "?0"),
        (4, "3"),
        (0x40, "EA@"),
        (16, "BA@"),
        (10, "9"),
        (11, "L@"),
        (0x100, "BAA@"),
        (0x48, "EI@"),
        (0x42, "EC@"),
    ] {
        if msvc_number(value) != text {
            return fail(
                name,
                format!("msvc_number({value}) = {} not {text}", msvc_number(value)),
            );
        }
    }
    if !image.degraded.is_empty() {
        return Ok(());
    }
    let self_symbol = &image.class(".?AVBase@fx@@").symbols.base_class_descriptors[0];
    if self_symbol != "??_R1A@?0A@EA@Base@fx@@8" {
        return fail(name, format!("Base's own BCD symbol is {self_symbol}"));
    }
    let left_base = &image.class(".?AVLeft@fx@@").symbols.base_class_descriptors[1];
    if left_base != "??_R1A@A@3EA@Base@fx@@8" {
        return fail(name, format!("Left's Base BCD symbol is {left_base}"));
    }
    let hidden = image.class(".?AVHidden@fx@@");
    if hidden.symbols.base_class_descriptors[1] != "??_R1A@?0A@EI@Base@fx@@8"
        || hidden.bases[0].is_public != Some(false)
    {
        return fail(
            name,
            format!(
                "Hidden's private Base: {} / {:?}",
                hidden.symbols.base_class_descriptors[1], hidden.bases[0].is_public
            ),
        );
    }
    let rep = image.class(".?AVRep@fx@@");
    if !rep.is_non_diamond_repeat
        || !rep.is_ambiguous_hierarchy
        || rep.is_diamond
        || !rep.bases[1].is_ambiguous
        || rep.symbols.base_class_descriptors[2] != "??_R1A@?0A@EC@Base@fx@@8"
    {
        return fail(
            name,
            "Rep's repeated non-virtual Base is not laid as described".to_string(),
        );
    }
    let d = image.class(".?AVD@fx@@");
    match &d.bases[2].offset {
        ExpectedOffset::ThroughVbtable {
            mdisp,
            pdisp,
            resolved,
            ..
        } if *mdisp != 0 && *pdisp != -1 && *resolved == 4 * i64::from(w) => {}
        other => {
            return fail(
                name,
                format!("D's Base through the virtual VB is {other:?}"),
            );
        }
    }
    let novt = image.class(".?AUNoVt@fx@@");
    if !novt.vtable_vas.is_empty()
        || novt
            .rtti_objects
            .iter()
            .any(|o| o.kind == RttiKind::CompleteObjectLocator)
    {
        return fail(name, "NoVt has a vtable".to_string());
    }
    let multi = image.class(".?AVMulti@fx@@");
    let multi_vts: Vec<&str> = multi
        .vtable_vas
        .iter()
        .map(|&va| image.vtable(va).symbol.as_str())
        .collect();
    if multi_vts
        != [
            "??_7Multi@fx@@6BBase@fx@@@",
            "??_7Multi@fx@@6BIWidget@fx@@@",
        ]
    {
        return fail(name, format!("Multi's vftable symbols are {multi_vts:?}"));
    }
    let cols: Vec<u64> = multi
        .vtable_vas
        .iter()
        .map(|&va| file_ptr(file, width, image.rva(va) - w))
        .collect();
    if cols[0] == cols[1] {
        return fail(name, "Multi's two vftables share a COL".to_string());
    }
    let displaced = image.class(".?AVDisplaced@fx@@");
    if image
        .vtable(displaced.vtable_vas[0])
        .constructor_displacement
        != Some(4)
    {
        return fail(
            name,
            "Displaced has no constructor displacement".to_string(),
        );
    }
    if image.com.len() != 2 {
        return fail(name, format!("{} COM objects", image.com.len()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Itanium
// ---------------------------------------------------------------------------

const ABI_CLASS: &str = "_ZTVN10__cxxabiv117__class_type_infoE";
const ABI_SI: &str = "_ZTVN10__cxxabiv120__si_class_type_infoE";
const ABI_VMI: &str = "_ZTVN10__cxxabiv121__vmi_class_type_infoE";
const ABI_FUNDAMENTAL: &str = "_ZTVN10__cxxabiv123__fundamental_type_infoE";
const ABI_POINTER: &str = "_ZTVN10__cxxabiv119__pointer_type_infoE";

fn check_itanium(image: &ExpectedImage) -> Result<(), String> {
    let name = image.name.as_str();
    let file = &image.file;
    let width = image.width;
    let w = width.0 as u32;
    let base = image.base;
    let ap_class = image.cxxabi_vtable(ABI_CLASS);
    let ap_si = image.cxxabi_vtable(ABI_SI);
    let ap_vmi = image.cxxabi_vtable(ABI_VMI);
    let abi_aps: Vec<u64> = image.cxxabi_vtables.iter().map(|(_, ap)| *ap).collect();
    let signed = |word: u64| -> i64 {
        if width.is_64() {
            word as i64
        } else {
            word as u32 as i32 as i64
        }
    };
    let imported = !image.cxxabi_imports.is_empty();
    if imported {
        let pe = PeImage::load(file).map_err(|e| format!("{e:#}"))?;
        let imports = read_pe_imports(&pe).map_err(|e| format!("{e:#}"))?;
        for (import_name, slot) in &image.cxxabi_imports {
            let found = imports
                .iter()
                .find(|i| matches!(&i.name, ImportName::Named(n) if n == import_name));
            let Some(found) = found else {
                return fail(name, format!("the image does not import {import_name}"));
            };
            if found.library != "libstdc++-6.dll" || base + u64::from(found.iat_rva) != *slot {
                return fail(
                    name,
                    format!(
                        "{import_name}: imported from {} at {:#x}, the fixture says libstdc++-6.dll at {slot:#x}",
                        found.library,
                        base + u64::from(found.iat_rva)
                    ),
                );
            }
        }
        // The abi address points are IAT slots + 2w, under the width's
        // spelling of the import name.
        for (key, ap) in &image.cxxabi_vtables {
            let wanted = if width.is_64() {
                key.to_string()
            } else {
                format!("_{key}")
            };
            let slot = image
                .cxxabi_imports
                .iter()
                .find(|(n, _)| *n == wanted)
                .map(|(_, s)| *s)
                .ok_or(format!("no import {wanted}"))?;
            if *ap != slot + 2 * u64::from(w) {
                return fail(
                    name,
                    format!("{wanted}: address point {ap:#x} is not slot {slot:#x} + 2w"),
                );
            }
        }
    } else {
        // Statically linked: the chain from the string to the address point.
        for (key, ap) in &image.cxxabi_vtables {
            let string = &key[4..];
            let class = image.class(&format!("_ZTS{string}"));
            let ti = image.rva(class.type_descriptor_va);
            let text = file_bytes_at(
                file,
                image.rva(file_ptr(file, width, ti + w)),
                string.len() + 1,
            );
            if &text[..string.len()] != string.as_bytes() || text[string.len()] != 0 {
                return fail(
                    name,
                    format!("{string}: __type_name does not point at the string"),
                );
            }
            if file_ptr(file, width, image.rva(*ap) - w) != class.type_descriptor_va {
                return fail(
                    name,
                    format!("{string}: the vtable at {ap:#x} does not name the typeinfo"),
                );
            }
            if class.vtable_vas != [*ap] {
                return fail(
                    name,
                    format!(
                        "{string}: vtable_vas {:?} but the abi address point is {ap:#x}",
                        class.vtable_vas
                    ),
                );
            }
        }
    }
    if image.cxxabi_vtables.len() != 7 {
        return fail(
            name,
            format!(
                "{} abi vtables, the fixture lays seven",
                image.cxxabi_vtables.len()
            ),
        );
    }

    for class in &image.classes {
        let ti = image.rva(class.type_descriptor_va);
        let vptr = file_ptr(file, width, ti);
        let kind_is_si = class.bases.len() == 1
            && class.bases[0].is_public == Some(true)
            && !class.bases[0].is_virtual
            && class.bases[0].offset == ExpectedOffset::Fixed(0)
            && !class.is_non_diamond_repeat
            && !class.is_diamond;
        let expected_vptr = if class.bases.is_empty() {
            ap_class
        } else if kind_is_si {
            ap_si
        } else {
            ap_vmi
        };
        if vptr != expected_vptr {
            return fail(
                name,
                format!(
                    "{}: vptr {vptr:#x}, expected the {} vtable {expected_vptr:#x}",
                    class.raw_name,
                    if class.bases.is_empty() {
                        "class"
                    } else if kind_is_si {
                        "si"
                    } else {
                        "vmi"
                    }
                ),
            );
        }
        let string = class
            .raw_name
            .strip_prefix("_ZTS")
            .ok_or("raw_name without _ZTS")?;
        let string_va = file_ptr(file, width, ti + w);
        let text = file_bytes_at(file, image.rva(string_va), string.len() + 1);
        if &text[..string.len()] != string.as_bytes() || text[string.len()] != 0 {
            return fail(
                name,
                format!(
                    "{}: __type_name bytes are {:?}",
                    class.raw_name,
                    String::from_utf8_lossy(&text)
                ),
            );
        }
        // The rtti objects: typeinfo, string, group.
        let find = |kind: RttiKind| class.rtti_objects.iter().find(|o| o.kind == kind);
        let Some(ti_object) = find(RttiKind::TypeDescriptor) else {
            return fail(name, format!("{}: no typeinfo rtti object", class.raw_name));
        };
        if ti_object.va != class.type_descriptor_va
            || ti_object.symbol != class.symbols.type_descriptor
        {
            return fail(
                name,
                format!("{}: the typeinfo rtti object is off", class.raw_name),
            );
        }
        let Some(string_object) = find(RttiKind::TypeName) else {
            return fail(name, format!("{}: no _ZTS rtti object", class.raw_name));
        };
        if string_object.va != string_va
            || string_object.len != string.len() + 1
            || string_object.symbol != class.raw_name
        {
            return fail(
                name,
                format!("{}: the _ZTS rtti object is off", class.raw_name),
            );
        }
        match find(RttiKind::VTableGroup) {
            Some(group) => {
                let first = image.vtable(class.vtable_vas[0]);
                if group.va != first.symbol_va || group.symbol != first.symbol {
                    return fail(
                        name,
                        format!("{}: the _ZTV rtti object is off", class.raw_name),
                    );
                }
                let last = image.vtable(*class.vtable_vas.last().unwrap());
                if group.va + group.len as u64 != last.va + u64::from(w) * last.slots.len() as u64 {
                    return fail(
                        name,
                        format!("{}: the _ZTV rtti object's length is off", class.raw_name),
                    );
                }
            }
            None => {
                if !class.vtable_vas.is_empty() {
                    return fail(
                        name,
                        format!("{}: vtables but no _ZTV rtti object", class.raw_name),
                    );
                }
            }
        }
        if kind_is_si {
            let base_ti = file_ptr(file, width, ti + 2 * w);
            if base_ti
                != image
                    .class(&class.bases[0].base_raw_name)
                    .type_descriptor_va
            {
                return fail(
                    name,
                    format!(
                        "{}: __base_type does not name {}",
                        class.raw_name, class.bases[0].base_raw_name
                    ),
                );
            }
        } else if !class.bases.is_empty() {
            let flags = file_u32(file, ti + 2 * w);
            let expected_flags =
                u32::from(class.is_non_diamond_repeat) | (u32::from(class.is_diamond) << 1);
            if flags != expected_flags {
                return fail(
                    name,
                    format!(
                        "{}: __flags {flags} but the fixture says {expected_flags}",
                        class.raw_name
                    ),
                );
            }
            if file_u32(file, ti + 2 * w + 4) as usize != class.bases.len() {
                return fail(name, format!("{}: __base_count disagrees", class.raw_name));
            }
            for (i, b) in class.bases.iter().enumerate() {
                let entry = ti + 2 * w + 8 + 2 * w * i as u32;
                if file_ptr(file, width, entry) != image.class(&b.base_raw_name).type_descriptor_va
                {
                    return fail(
                        name,
                        format!(
                            "{}: __base_info[{i}].__base_type does not name {}",
                            class.raw_name, b.base_raw_name
                        ),
                    );
                }
                let offset_flags = file_u32(file, entry + w) as i32;
                if width.is_64() && file_u32(file, entry + w + 4) != 0 {
                    return fail(
                        name,
                        format!("{}: __base_info[{i}] pad is not zero", class.raw_name),
                    );
                }
                let (offset, resolved) = match &b.offset {
                    ExpectedOffset::Fixed(o) => (*o, None),
                    ExpectedOffset::ItaniumVbaseOffsetInVtable {
                        vtable_offset,
                        resolved,
                    } => (*vtable_offset, Some(*resolved)),
                    ExpectedOffset::ThroughVbtable { .. } => {
                        return fail(name, "an MSVC offset in an Itanium class".to_string());
                    }
                };
                let expected = ((offset << 8) as i32)
                    | i32::from(b.is_virtual)
                    | (i32::from(b.is_public == Some(true)) << 1);
                if offset_flags != expected
                    || b.raw_attributes != (offset_flags & 0xff) as u32
                    || b.is_ambiguous
                    || !b.is_visible
                {
                    return fail(
                        name,
                        format!(
                            "{}: __base_info[{i}].__offset_flags {offset_flags:#x} but (offset {offset} << 8 | flags) is {expected:#x}",
                            class.raw_name
                        ),
                    );
                }
                if offset_flags >> 8 != offset as i32 {
                    return fail(
                        name,
                        format!("{}: __offset_flags >> 8 is not the offset", class.raw_name),
                    );
                }
                if let Some(resolved) = resolved {
                    if offset >= 0 {
                        return fail(
                            name,
                            format!(
                                "{}: a virtual base's vtable offset must be negative",
                                class.raw_name
                            ),
                        );
                    }
                    let primary = class.vtable_vas[0];
                    let word = signed(file_ptr(
                        file,
                        width,
                        image.rva((primary as i64 + offset) as u64),
                    ));
                    if word != resolved {
                        return fail(
                            name,
                            format!(
                                "{}: the vbase offset word at primary {offset} is {word}, the fixture says {resolved}",
                                class.raw_name
                            ),
                        );
                    }
                }
            }
        }
    }

    // Every typeinfo, class-like or not: `typeid(int)` and `typeid(fx::Base*)`
    // among them.
    for td in &image.type_descriptors {
        let ti = image.rva(td.va);
        let vptr = file_ptr(file, width, ti);
        let string = td
            .raw_name
            .strip_prefix("_ZTS")
            .ok_or("raw_name without _ZTS")?;
        let text = file_bytes_at(
            file,
            image.rva(file_ptr(file, width, ti + w)),
            string.len() + 1,
        );
        if &text[..string.len()] != string.as_bytes() || text[string.len()] != 0 {
            return fail(name, format!("{}: __type_name bytes differ", td.raw_name));
        }
        let in_classes = image.classes.iter().any(|c| c.raw_name == td.raw_name);
        match &td.kind {
            TdKind::Class => {
                if !in_classes {
                    return fail(
                        name,
                        format!("{}: a class typeinfo not in classes", td.raw_name),
                    );
                }
            }
            TdKind::Fundamental => {
                if in_classes
                    || vptr != image.cxxabi_vtable(ABI_FUNDAMENTAL)
                    || td.raw_name != "_ZTSi"
                    || td.demangled != "int"
                {
                    return fail(
                        name,
                        format!(
                            "{}: the fundamental typeinfo is off (vptr {vptr:#x})",
                            td.raw_name
                        ),
                    );
                }
            }
            TdKind::Pointer { pointee } => {
                if in_classes || vptr != image.cxxabi_vtable(ABI_POINTER) {
                    return fail(
                        name,
                        format!(
                            "{}: the pointer typeinfo is off (vptr {vptr:#x})",
                            td.raw_name
                        ),
                    );
                }
                if file_u32(file, ti + 2 * w) != 0 {
                    return fail(name, format!("{}: __flags is not zero", td.raw_name));
                }
                if file_ptr(file, width, ti + 3 * w) != image.class(pointee).type_descriptor_va {
                    return fail(
                        name,
                        format!("{}: __pointee does not name {pointee}", td.raw_name),
                    );
                }
                if td.raw_name != "_ZTSPN2fx4BaseE" || pointee != "_ZTSN2fx4BaseE" {
                    return fail(name, format!("{}: not fx::Base*", td.raw_name));
                }
            }
            other => {
                return fail(
                    name,
                    format!("{}: kind {other:?} in an Itanium image", td.raw_name),
                );
            }
        }
        if !abi_aps.contains(&vptr) {
            return fail(
                name,
                format!("{}: vptr {vptr:#x} names no abi vtable", td.raw_name),
            );
        }
    }
    if image.type_descriptors.len() != image.classes.len() + 2 {
        return fail(
            name,
            format!(
                "{} type descriptors for {} classes",
                image.type_descriptors.len(),
                image.classes.len()
            ),
        );
    }

    for vt in &image.vtables {
        let ap = image.rva(vt.va);
        let offset_to_top = signed(file_ptr(file, width, ap - 2 * w));
        if offset_to_top != -vt.subobject_offset {
            return fail(
                name,
                format!(
                    "{}: offset_to_top {offset_to_top} but subobject_offset {}",
                    vt.symbol, vt.subobject_offset
                ),
            );
        }
        let ti = file_ptr(file, width, ap - w);
        if ti != vt.locator_va || ti != image.class(&vt.class_raw_name).type_descriptor_va {
            return fail(
                name,
                format!(
                    "{}: the header typeinfo {ti:#x} does not name {}",
                    vt.symbol, vt.class_raw_name
                ),
            );
        }
        for (i, slot) in vt.slots.iter().enumerate() {
            let word = file_ptr(file, width, ap + w * i as u32);
            if word != *slot || !is_code(base, width, &image.functions, word) {
                return fail(
                    name,
                    format!(
                        "{}: slot {i} {word:#x} is not the code address {slot:#x}",
                        vt.symbol
                    ),
                );
            }
        }
        if vt.symbol_va > vt.va - 2 * u64::from(w) {
            return fail(
                name,
                format!("{}: the symbol is at or after the header", vt.symbol),
            );
        }
        // The prefix words (vbase/vcall offsets) are not code.
        let mut at = ap - w * vt.header_words as u32;
        if at < image.rva(vt.symbol_va) {
            return fail(
                name,
                format!(
                    "{}: header_words {} reach before the symbol",
                    vt.symbol, vt.header_words
                ),
            );
        }
        while at < ap - 2 * w {
            let word = file_ptr(file, width, at);
            if is_code(base, width, &image.functions, word) {
                return fail(
                    name,
                    format!(
                        "{}: prefix word at {:#x} is a code address",
                        vt.symbol,
                        base + u64::from(at)
                    ),
                );
            }
            at += w;
        }
        match &vt.kind {
            ExpectedVTableKind::Construction { of_class, in_class } => {
                if of_class != &vt.class_raw_name
                    || image.class(of_class).vtable_vas.contains(&vt.va)
                {
                    return fail(
                        name,
                        format!(
                            "{}: a construction vtable is listed among {}'s vtables",
                            vt.symbol, of_class
                        ),
                    );
                }
                if !vt.symbol.starts_with("_ZTC") || in_class != "_ZTSN2fx7DiamondE" {
                    return fail(name, format!("{}: not a _ZTC symbol of Diamond", vt.symbol));
                }
                let derived = image.class(in_class);
                if !derived.rtti_objects.iter().any(|o| {
                    o.kind == RttiKind::ConstructionVTable
                        && o.symbol == vt.symbol
                        && o.va == vt.symbol_va
                }) {
                    return fail(
                        name,
                        format!("{}: not among Diamond's rtti objects", vt.symbol),
                    );
                }
            }
            _ => {
                if !image.class(&vt.class_raw_name).vtable_vas.contains(&vt.va) {
                    return fail(
                        name,
                        format!("{}: not listed in its class's vtables", vt.symbol),
                    );
                }
            }
        }
    }
    let ctors = image
        .vtables
        .iter()
        .filter(|v| matches!(v.kind, ExpectedVTableKind::Construction { .. }))
        .count();
    if ctors != 4 {
        return fail(
            name,
            format!("{ctors} construction vtables, the fixture lays four"),
        );
    }
    // The VTT: pointers to address points, construction vtables among them.
    let (vtt_va, vtt_entries) = image.vtt.as_ref().ok_or("no VTT")?;
    let diamond = image.class("_ZTSN2fx7DiamondE");
    if !diamond.rtti_objects.iter().any(|o| {
        o.kind == RttiKind::Vtt
            && o.va == *vtt_va
            && o.symbol == "_ZTTN2fx7DiamondE"
            && o.len == vtt_entries.len() * width.0
    }) {
        return fail(name, "the VTT rtti object is off".to_string());
    }
    let mut construction_seen = 0;
    for (i, entry) in vtt_entries.iter().enumerate() {
        let word = file_ptr(file, width, image.rva(*vtt_va) + w * i as u32);
        if word != *entry {
            return fail(
                name,
                format!("VTT entry {i} is {word:#x}, the fixture says {entry:#x}"),
            );
        }
        let vt = image.vtable(*entry);
        if matches!(vt.kind, ExpectedVTableKind::Construction { .. }) {
            construction_seen += 1;
        }
        if is_code(base, width, &image.functions, word) {
            return fail(name, format!("VTT entry {i} is a code address"));
        }
    }
    if construction_seen != 4 || vtt_entries.len() != 7 {
        return fail(
            name,
            format!(
                "the VTT names {construction_seen} construction vtables in {} entries",
                vtt_entries.len()
            ),
        );
    }
    for decoy in &image.decoys {
        let vptr = file_ptr(file, width, image.rva(decoy.va));
        if abi_aps.contains(&vptr) {
            return fail(name, format!("decoy at {:#x} has an abi vptr", decoy.va));
        }
        let text = file_bytes_at(
            file,
            image.rva(file_ptr(file, width, image.rva(decoy.va) + w)),
            13,
        );
        if !text.starts_with(b"N2fx6Decoy") {
            return fail(name, format!("decoy at {:#x} is not named", decoy.va));
        }
    }
    // The classes the brief names, present with their flags.
    if !diamond.is_diamond || diamond.bases.len() != 2 {
        return fail(name, "Diamond is not a diamond".to_string());
    }
    let rep = image.class("_ZTSN2fx3RepE");
    if !rep.is_non_diamond_repeat {
        return fail(name, "Rep is not a non-diamond repeat".to_string());
    }
    let hidden = image.class("_ZTSN2fx6HiddenE");
    if hidden.bases[0].is_public != Some(false) {
        return fail(name, "Hidden's base is public".to_string());
    }
    let left = image.class("_ZTSN2fx4LeftE");
    if !left.bases[0].is_virtual || !left.is_virtual_inheritance {
        return fail(name, "Left's base is not virtual".to_string());
    }
    if image.vtable(left.vtable_vas[0]).header_words != 3
        || image.vtable(left.vtable_vas[1]).header_words != 4
    {
        return fail(
            name,
            "Left's vtables lack the vbase / vcall prefix words".to_string(),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Rust
// ---------------------------------------------------------------------------

fn check_rust(image: &ExpectedImage) -> Result<(), String> {
    let name = image.name.as_str();
    let file = &image.file;
    let base = image.base;
    let width = image.width;
    for table in &image.rust_tables {
        let at = image.rva(table.va);
        let words: Vec<u64> = (0..3 + table.methods.len())
            .map(|i| file_u64(file, at + 8 * i as u32))
            .collect();
        if words[0] != table.drop_in_place || words[1] != table.size || words[2] != table.align {
            return fail(
                name,
                format!(
                    "{}: header [{:#x}, {}, {}] is not [{:#x}, {}, {}]",
                    table.name,
                    words[0],
                    words[1],
                    words[2],
                    table.drop_in_place,
                    table.size,
                    table.align
                ),
            );
        }
        if table.drop_in_place != 0 && !is_code(base, width, &image.functions, table.drop_in_place)
        {
            return fail(
                name,
                format!("{}: drop_in_place is neither null nor code", table.name),
            );
        }
        for (i, m) in table.methods.iter().enumerate() {
            if words[3 + i] != *m {
                return fail(name, format!("{}: method {i} differs", table.name));
            }
        }
        let header_ok =
            table.align.is_power_of_two() && table.align <= 4096 && table.size < (1 << 30);
        match &table.verdict {
            RustVerdict::Accept => {
                if !header_ok || table.drop_in_place == 0 {
                    return fail(
                        name,
                        format!(
                            "{}: accepted but drop {:#x} / align {} / size {:#x} fail the shape rule as written",
                            table.name, table.drop_in_place, table.align, table.size
                        ),
                    );
                }
                if !table
                    .methods
                    .iter()
                    .all(|m| is_code(base, width, &image.functions, *m))
                {
                    return fail(name, format!("{}: a method slot is not code", table.name));
                }
            }
            RustVerdict::Reject(reason) => {
                if header_ok {
                    return fail(
                        name,
                        format!(
                            "{}: rejected for {reason:?} but align {} / size {:#x} pass the shape rule",
                            table.name, table.align, table.size
                        ),
                    );
                }
            }
            RustVerdict::Adjudicate(_) => {}
        }
    }
    for (va, slots) in &image.fn_slices {
        for (i, slot) in slots.iter().enumerate() {
            let word = file_u64(file, image.rva(*va) + 8 * i as u32);
            if word != *slot || !is_code(base, width, &image.functions, word) {
                return fail(
                    name,
                    format!("fn slice at {va:#x}: slot {i} is not the code address {slot:#x}"),
                );
            }
        }
        if slots.len() != 3 {
            return fail(name, "a fn slice of other than three".to_string());
        }
    }
    let accepted = image
        .rust_tables
        .iter()
        .filter(|t| t.verdict == RustVerdict::Accept)
        .count();
    let rejected = image
        .rust_tables
        .iter()
        .filter(|t| matches!(t.verdict, RustVerdict::Reject(_)))
        .count();
    if accepted < 8 || rejected < 3 {
        return fail(name, format!("{accepted} accepted, {rejected} rejected"));
    }
    let no_drop = image
        .rust_tables
        .iter()
        .find(|t| t.name == "no_drop_i32_dyn_debug")
        .ok_or("no no-drop table")?;
    if no_drop.drop_in_place != 0
        || no_drop.size != 4
        || no_drop.align != 4
        || no_drop.methods.len() != 1
    {
        return fail(name, "the no-drop table is not [0, 4, 4, fmt]".to_string());
    }
    let upcast = image
        .rust_tables
        .iter()
        .find(|t| t.name == "upcast_sub_a_b")
        .ok_or("no upcast table")?;
    let vptr_slot = file_u64(file, image.rva(upcast.va) + 8 * 5);
    let b_for_t = image
        .rust_tables
        .iter()
        .find(|t| t.name == "vtable_of_b_for_t")
        .ok_or("no B vtable")?;
    if vptr_slot != b_for_t.va {
        return fail(
            name,
            format!(
                "the upcast slot {vptr_slot:#x} does not name <T as B>::{{vtable}} at {:#x}",
                b_for_t.va
            ),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Switches
// ---------------------------------------------------------------------------

fn check_switch_image(image: &SwitchImage) -> Result<(), String> {
    let name = image.name;
    let width = if image.bits == 64 {
        Width::X64
    } else {
        Width::X86
    };
    for switch in &image.switches {
        let table = &switch.table;
        let rva = u32::try_from(table.va - image.base).unwrap();
        // The table's bytes decode to its targets.
        for (i, target) in table.targets.iter().enumerate() {
            let at = rva + (table.entry_size * i) as u32;
            let decoded = match &table.kind {
                ExpectedKind::RvaFromImageBase | ExpectedKind::ByteIndexed { .. }
                    if image.bits == 64 =>
                {
                    image.base + u64::from(file_u32(&image.file, at))
                }
                ExpectedKind::Absolute32 | ExpectedKind::ByteIndexed { .. } => {
                    u64::from(file_u32(&image.file, at))
                }
                ExpectedKind::Absolute64 => file_u64(&image.file, at),
                ExpectedKind::RelativeToTable => {
                    (table.va as i64 + i64::from(file_u32(&image.file, at) as i32)) as u64
                }
                ExpectedKind::RvaFromImageBase => unreachable!(),
            };
            if decoded != *target {
                return fail(
                    name,
                    format!(
                        "{}: entry {i} decodes to {decoded:#x}, the fixture says {target:#x}",
                        switch.name
                    ),
                );
            }
            if !is_code(image.base, width, &image.functions, *target) {
                return fail(
                    name,
                    format!("{}: target {i} {target:#x} is not code", switch.name),
                );
            }
        }
        // The decoded parameters agree with the table.
        let rule = &switch.index;
        let entries = match &table.kind {
            ExpectedKind::ByteIndexed { index_len, .. } => *index_len as usize,
            _ => table.targets.len(),
        };
        if rule.bound as usize + 1 != entries {
            return fail(
                name,
                format!(
                    "{}: bound {} but {entries} indexed entries",
                    switch.name, rule.bound
                ),
            );
        }
        if rule.bias != switch.index_range.0
            || rule.bias + i64::from(rule.bound) != switch.index_range.1
        {
            return fail(
                name,
                format!(
                    "{}: bias {} / bound {} disagree with the index range {:?}",
                    switch.name, rule.bias, rule.bound, switch.index_range
                ),
            );
        }
        if rule.signed != (rule.bias != 0)
            || rule.entry_width as usize != table.entry_size
            || rule.index_width != 4
        {
            return fail(
                name,
                format!("{}: the index rule's widths are off", switch.name),
            );
        }
        if rule.index_entry_width.is_some()
            != matches!(table.kind, ExpectedKind::ByteIndexed { .. })
        {
            return fail(
                name,
                format!("{}: index_entry_width disagrees with the kind", switch.name),
            );
        }
        if let ExpectedKind::ByteIndexed {
            index_table_va,
            index_len,
        } = &table.kind
        {
            let bytes = file_bytes_at(
                &image.file,
                u32::try_from(index_table_va - image.base).unwrap(),
                *index_len as usize,
            );
            if bytes != table.index_table {
                return fail(
                    name,
                    format!("{}: the index table's bytes differ", switch.name),
                );
            }
            if table
                .index_table
                .iter()
                .any(|&b| b as usize >= table.targets.len())
            {
                return fail(
                    name,
                    format!(
                        "{}: an index-table byte is out of the jump table",
                        switch.name
                    ),
                );
            }
        }
        let inside = |target: u64| {
            let rva = (target - image.base) as u32;
            rva >= switch.function.0 && rva < switch.function.1
        };
        match &switch.verdict {
            Verdict::JumpTable => {
                if !table.targets.iter().all(|&t| inside(t)) {
                    return fail(
                        name,
                        format!(
                            "{}: a JumpTable's target is outside its function",
                            switch.name
                        ),
                    );
                }
            }
            Verdict::NotJumpTable(_) => {
                let outside: Vec<u64> = table
                    .targets
                    .iter()
                    .copied()
                    .filter(|&t| !inside(t))
                    .collect();
                if outside.is_empty() {
                    return fail(
                        name,
                        format!(
                            "{}: NotJumpTable but every target is inside the function",
                            switch.name
                        ),
                    );
                }
            }
            Verdict::Adjudicate { .. } => {}
        }
        // The engine reaches the decoded entry for every index, and the
        // guard keeps the two indices just outside the range off the table.
        let (low, high) = switch.index_range;
        for index in (low - 1)..=(high + 1) {
            let reached = image.run(switch, index)?;
            let decoded = switch.decoded_target(index);
            if reached != decoded {
                return fail(
                    name,
                    format!(
                        "{}: index {index}: the engine reached {reached:x?} through the dispatch, the table decodes to {decoded:x?}",
                        switch.name
                    ),
                );
            }
        }
        let site_rva = (rule.dispatch_site - image.base) as u32;
        if site_rva < switch.function.0 || site_rva >= switch.function.1 {
            return fail(
                name,
                format!("{}: the dispatch site is outside its function", switch.name),
            );
        }
        if switch.dispatch_jmp != rule.dispatch_site && image.name != "x64_retpoline_stub" {
            return fail(
                name,
                format!("{}: the dispatch jmp is not the dispatch site", switch.name),
            );
        }
    }
    match image.name {
        "x64_two_adjacent_tables" => {
            let a = &image.switches[0].table;
            let b = &image.switches[1].table;
            if b.va != a.va + a.len() as u64 {
                return fail(
                    name,
                    "the second table is not immediately after the first".to_string(),
                );
            }
        }
        "x86_table_in_text" => {
            let rva = (image.switches[0].table.va - image.base) as u32;
            if !(TEXT_RVA..RDATA_RVA).contains(&rva) {
                return fail(name, "the table is not in .text".to_string());
            }
        }
        "x64_split_function_hot_cold" => {
            // The cold entry's UNWIND_INFO chains to the hot function.
            let pe = PeImage::load(&image.file).map_err(|e| format!("{e:#}"))?;
            let table = read_pe_exception_directory(&pe).map_err(|e| format!("{e:#}"))?;
            let cold = &table[1];
            let flags = file_bytes_at(&image.file, cold.unwind_info, 1)[0] >> 3;
            if flags & 4 == 0 {
                return fail(
                    name,
                    format!("the cold UNWIND_INFO has flags {flags}, not UNW_FLAG_CHAININFO"),
                );
            }
            let chained_begin = file_u32(&image.file, cold.unwind_info + 4);
            let chained_end = file_u32(&image.file, cold.unwind_info + 8);
            if (chained_begin, chained_end) != (table[0].begin, table[0].end) {
                return fail(name, "the chain does not name the hot function".to_string());
            }
        }
        "x64_retpoline_stub" => {
            let switch = &image.switches[0];
            let stub = (switch.dispatch_jmp - image.base) as u32;
            if !(stub >= image.functions[1].0 && stub < image.functions[1].1) {
                return fail(
                    name,
                    "the stub's jmp rax is not in the stub's RUNTIME_FUNCTION".to_string(),
                );
            }
            if file_bytes_at(&image.file, stub, 2) != [0xFF, 0xE0] {
                return fail(name, "the stub is not jmp rax".to_string());
            }
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

#[test]
fn every_fixture_image_loads_through_pe_image() {
    for image in rtti_fixture::all_images() {
        check_loads(
            &image.name,
            &image.file,
            image.base,
            image.width.is_64(),
            &image.functions,
        )
        .unwrap();
    }
    for image in jump_table_fixture::all_images() {
        check_loads(
            image.name,
            &image.file,
            image.base,
            image.bits == 64,
            &image.functions,
        )
        .unwrap();
    }
}

#[test]
fn msvc_fixtures_agree_with_their_bytes() {
    let images: Vec<_> = rtti_fixture::all_images()
        .into_iter()
        .filter(|i| i.abi == ExpectedAbi::Msvc)
        .collect();
    assert_eq!(images.len(), 4);
    for image in &images {
        check_msvc(image).unwrap();
    }
    let main = &images[0];
    assert_eq!(main.classes.len(), 18);
    assert_eq!(main.type_descriptors.len(), 19);
    assert_eq!(main.vtables.len(), 21);
    assert_eq!(main.decoys.len(), 2);
    assert_eq!(main.com.len(), 2);
    assert_eq!(images[1].decoys.len(), 1);
    assert_eq!(images[2].degraded.len(), 2);
}

#[test]
fn itanium_fixtures_agree_with_their_bytes() {
    let images: Vec<_> = rtti_fixture::all_images()
        .into_iter()
        .filter(|i| i.abi == ExpectedAbi::Itanium)
        .collect();
    assert_eq!(images.len(), 4);
    for image in &images {
        check_itanium(image).unwrap();
        assert_eq!(image.classes.len(), 18, "{}", image.name);
        assert_eq!(image.type_descriptors.len(), 20, "{}", image.name);
        assert_eq!(image.decoys.len(), 2, "{}", image.name);
    }
    // 24 vtables in the groups (Multi 2, Left 2, Right 2, Diamond 3, Rep 2,
    // thirteen classes with one) plus four construction vtables; the imported
    // form lacks the seven libstdc++ ones.
    assert_eq!(images[0].vtables.len(), 24 + 4);
    assert_eq!(images[1].vtables.len(), 17 + 4);
}

#[test]
fn rust_fixture_agrees_with_its_bytes() {
    let image = rtti_fixture::rust_image();
    check_rust(&image).unwrap();
    assert_eq!(image.rust_tables.len(), 17);
    assert_eq!(image.fn_slices.len(), 1);
}

#[test]
fn the_switch_runner_reaches_every_decoded_entry() {
    let images = jump_table_fixture::all_images();
    assert_eq!(images.len(), 13);
    let mut switches = 0;
    for image in &images {
        check_switch_image(image).unwrap();
        switches += image.switches.len();
    }
    assert_eq!(switches, 15);
}

// ---------------------------------------------------------------------------
// The host: what rustc actually lays, through this process's fat pointers
// ---------------------------------------------------------------------------

#[allow(dead_code)]
mod host_shapes {
    pub trait A {
        fn a(&self) -> u32;
    }
    pub trait B {
        fn b(&self) -> u32;
    }
    pub trait Sub: A + B {
        fn s(&self) -> u32;
    }
    pub trait Vac {
        fn x(&self) -> u32;
        fn y(&self) -> u32
        where
            Self: Sized;
        fn z(&self) -> u32;
    }
    pub trait Named {
        fn name(&self) -> u32;
    }
    pub trait Animal: Named {
        fn speak(&self) -> u32;
    }
    pub struct T(pub String);
    impl A for T {
        fn a(&self) -> u32 {
            1
        }
    }
    impl B for T {
        fn b(&self) -> u32 {
            2
        }
    }
    impl Sub for T {
        fn s(&self) -> u32 {
            3
        }
    }
    impl Vac for T {
        fn x(&self) -> u32 {
            4
        }
        fn y(&self) -> u32 {
            5
        }
        fn z(&self) -> u32 {
            6
        }
    }
    impl Named for T {
        fn name(&self) -> u32 {
            7
        }
    }
    impl Animal for T {
        fn speak(&self) -> u32 {
            8
        }
    }

    /// The vtable half of a `&dyn` fat pointer.
    pub fn vtable_of<D: ?Sized>(r: &D) -> *const u64 {
        // SAFETY: a `&dyn Trait` is two words, `(data, vtable)`; reading them
        // as `[usize; 2]` is what the shape rule is about, and the test only
        // reads the words the vtable is known to have (header + the trait's
        // declared methods).
        let raw: [usize; 2] = unsafe { core::mem::transmute_copy(&r) };
        raw[1] as *const u64
    }

    pub fn words(vtable: *const u64, count: usize) -> Vec<u64> {
        // SAFETY: `vtable` is a live vtable of this process and `count` never
        // exceeds its declared entries.
        (0..count).map(|i| unsafe { *vtable.add(i) }).collect()
    }
}

/// The Rust fixture's shapes, re-measured on the host: a no-drop type's
/// `drop_in_place` slot is null; a `where Self: Sized` method has no slot;
/// `Sub: A + B` lays `[drop, size, align, a, b, vptr(B), s]`; a supertrait's
/// methods come first; `dyn A + Send` is `dyn A`'s vtable.
#[test]
fn host_rustc_lays_the_shapes_the_fixture_states() {
    use host_shapes::*;
    let t = T("x".into());
    let size = std::mem::size_of::<T>() as u64;
    let align = std::mem::align_of::<T>() as u64;

    // A slot is identified by *calling* it: every method returns its own
    // number, so the order of the slots is what the call returns. (Comparing
    // against `<T as A>::a as usize` is not robust: a debug build may hold a
    // second copy of the function in another codegen unit.)
    let call = |slot: u64| -> u32 {
        // SAFETY: the slot came out of a live vtable of `T` and holds a
        // `fn(&T) -> u32` by the trait declarations above.
        let f: fn(&T) -> u32 = unsafe { core::mem::transmute(slot as usize) };
        f(&t)
    };

    let sub: &dyn Sub = &t;
    let w = words(vtable_of(sub), 7);
    assert_ne!(
        w[0], 0,
        "T has drop glue: drop_in_place::<T> is a code pointer"
    );
    assert_eq!((w[1], w[2]), (size, align));
    assert_eq!(call(w[3]), 1, "supertrait A's method first");
    assert_eq!(call(w[4]), 2, "then supertrait B's");
    let b_vtable: &dyn B = &t;
    assert_eq!(
        w[5],
        vtable_of(b_vtable) as u64,
        "then the upcast pointer to <T as B>::{{vtable}}"
    );
    assert_eq!(call(w[6]), 3, "then Sub's own");

    let vac: &dyn Vac = &t;
    let w = words(vtable_of(vac), 5);
    assert_eq!(call(w[3]), 4);
    assert_eq!(
        call(w[4]),
        6,
        "y (where Self: Sized) has no slot: z follows x"
    );

    let animal: &dyn Animal = &t;
    let w = words(vtable_of(animal), 5);
    assert_eq!(
        (call(w[3]), call(w[4])),
        (7, 8),
        "the supertrait's method first"
    );

    let debug: &dyn std::fmt::Debug = &5i32;
    let w = words(vtable_of(debug), 4);
    assert_eq!(
        w[0], 0,
        "a type with no drop glue has a null drop_in_place slot"
    );
    assert_eq!((w[1], w[2]), (4, 4));
    assert_ne!(w[3], 0);

    let plain: &dyn A = &t;
    let send: &(dyn A + Send) = &t;
    assert_eq!(
        vtable_of(plain),
        vtable_of(send),
        "an auto trait adds nothing"
    );

    // The fixture states the same shapes.
    let image = rtti_fixture::rust_image();
    let table = |name: &str| image.rust_tables.iter().find(|t| t.name == name).unwrap();
    assert_eq!(table("no_drop_i32_dyn_debug").drop_in_place, 0);
    assert_eq!(table("where_self_sized_has_no_slot").methods.len(), 2);
    let upcast = table("upcast_sub_a_b");
    let vptr = file_u64(&image.file, image.rva(upcast.va) + 40);
    assert_eq!(vptr, table("vtable_of_b_for_t").va);
}

/// Rule 3: flip one byte in each family and watch the check go red.
#[test]
fn the_fixtures_can_fail() {
    // MSVC: a real COL's pSelf.
    let mut image = rtti_fixture::msvc_image(Width::X64);
    let col = image
        .vtable(image.class(".?AVSingle@fx@@").vtable_vas[0])
        .locator_va;
    let at = file_offset(&image.file, image.rva(col) + 20);
    image.file[at] ^= 0x04;
    let red = check_msvc(&image).unwrap_err();
    eprintln!("msvc red: {red}");
    assert!(
        red.contains("COL.pSelf") && red.contains("is not its own RVA"),
        "{red}"
    );

    // MSVC: the private bit dropped from Hidden's Base entry.
    let mut image = rtti_fixture::msvc_image(Width::X86);
    let bcd = image
        .class(".?AVHidden@fx@@")
        .rtti_objects
        .iter()
        .filter(|o| o.kind == RttiKind::BaseClassDescriptor)
        .nth(1)
        .unwrap()
        .va;
    let at = file_offset(&image.file, image.rva(bcd) + 20);
    image.file[at] &= !0x08;
    let red = check_msvc(&image).unwrap_err();
    eprintln!("msvc red (attributes): {red}");
    assert!(
        red.contains("attributes 0x40 disagree with public Some(false)"),
        "{red}"
    );

    // Itanium x64: shift __offset_flags by 7 instead of 8 (Left's virtual base).
    let mut image = rtti_fixture::itanium_image(Width::X64, rtti_fixture::Linkage::Static);
    let ti = image.class("_ZTSN2fx4LeftE").type_descriptor_va;
    let at = file_offset(&image.file, image.rva(ti) + 24 + 8);
    let value = i32::from_le_bytes(image.file[at..at + 4].try_into().unwrap());
    let shifted = ((-24i32) << 7) | 3;
    image.file[at..at + 4].copy_from_slice(&shifted.to_le_bytes());
    assert_ne!(value, shifted);
    let red = check_itanium(&image).unwrap_err();
    eprintln!("itanium red: {red}");
    assert!(red.contains("__offset_flags"), "{red}");

    // Rust: align 8 → 3 in an accepted table.
    let mut image = rtti_fixture::rust_image();
    let circle = image
        .rust_tables
        .iter()
        .find(|t| t.name == "circle_dyn_shape")
        .unwrap()
        .va;
    let at = file_offset(&image.file, image.rva(circle) + 16);
    image.file[at] = 3;
    let red = check_rust(&image).unwrap_err();
    eprintln!("rust red: {red}");
    assert!(
        red.contains("circle_dyn_shape") && red.contains("header"),
        "{red}"
    );

    // Switch: an RVA entry moved by six bytes lands on the next arm.
    let mut image = jump_table_fixture::x64_msvc_rva();
    let table = image.switches[0].table.va;
    let at = file_offset(&image.file, (table - image.base) as u32 + 4);
    let entry = u32::from_le_bytes(image.file[at..at + 4].try_into().unwrap());
    image.file[at..at + 4].copy_from_slice(&(entry + 6).to_le_bytes());
    let red = check_switch_image(&image).unwrap_err();
    eprintln!("switch red (table): {red}");
    assert!(red.contains("entry 1 decodes to"), "{red}");

    // Switch, the runner's own red: the `mov eax, [rdx+rcx*4+disp32]` (8B 84 8A
    // disp32) reads four bytes further, so the engine lands on entry i + 1
    // while the table still decodes to entry i.
    let mut image = jump_table_fixture::x64_msvc_rva();
    let text = file_offset(&image.file, TEXT_RVA);
    let at = (text..text + 0x100)
        .find(|&i| image.file[i..i + 3] == [0x8B, 0x84, 0x8A])
        .expect("the MSVC load is in the code")
        + 3;
    let disp = u32::from_le_bytes(image.file[at..at + 4].try_into().unwrap());
    image.file[at..at + 4].copy_from_slice(&(disp + 4).to_le_bytes());
    let red = check_switch_image(&image).unwrap_err();
    eprintln!("switch red (engine): {red}");
    assert!(
        red.contains("index 0") && red.contains("the engine reached"),
        "{red}"
    );
}

/// The file offset of an RVA, through the section table.
fn file_offset(file: &[u8], rva: u32) -> usize {
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let sections = u16::from_le_bytes(file[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optional_size = u16::from_le_bytes(file[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let table = pe + 24 + optional_size;
    for index in 0..sections {
        let header = table + index * 40;
        let virtual_size = u32::from_le_bytes(file[header + 8..header + 12].try_into().unwrap());
        let section_rva = u32::from_le_bytes(file[header + 12..header + 16].try_into().unwrap());
        let raw = u32::from_le_bytes(file[header + 20..header + 24].try_into().unwrap());
        if rva >= section_rva && rva < section_rva + virtual_size {
            return (raw + rva - section_rva) as usize;
        }
    }
    panic!("RVA {rva:#x} is in no section");
}
