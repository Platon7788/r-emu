//! The MSVC RTTI and vftable **symbol shapes** — how the linker names the
//! objects the RTTI reader finds, so a recovered object can be named
//! exactly as `SymFromAddr` names it from a PDB (wave 6 task 6).
//!
//! No demangling happens here: a name built by these functions is handed
//! to [`crate::demangle::msvc`] (`msvc-demangler`) for its readable form,
//! and `tests/demangle_host_oracle.rs` holds every shape below to
//! `UnDecorateSymbolName`. What this module knows is the *grammar of the
//! symbol*, which the RTTI structures determine:
//!
//! | object | symbol |
//! |---|---|
//! | `TypeDescriptor` | `??_R0<name>@8` — `??_R0?AVFoo@ns@@@8` |
//! | `RTTIBaseClassDescriptor` | `??_R1<mdisp><pdisp><vdisp><attributes><qualified>8` — `??_R1A@?0A@EA@Foo@ns@@8` |
//! | `RTTIBaseClassArray` | `??_R2<qualified>8` |
//! | `RTTIClassHierarchyDescriptor` | `??_R3<qualified>8` |
//! | `RTTICompleteObjectLocator` | `??_R4<qualified>6B<path>@` |
//! | vftable | `??_7<qualified>6B<path>@` — `??_7Multi@fx@@6BIWidget@fx@@@` |
//! | vbtable | `??_8<qualified>7B<path>@` |
//!
//! where `<qualified>` is the descriptor name without its `.?AV`/`.?AU`/
//! `.?AT`/`.?AW4` kind prefix (`Foo@ns@@`) and `<path>` is zero or more
//! qualified base names — the vfptr path the compiler computed
//! (`rtti/msvc.rs` reproduces its rule).

/// MSVC's encoding of a signed number inside a mangled name — the four
/// numbers of a `??_R1` symbol:
///
/// * `0` is `A@`;
/// * `1..=10` is the single digit `0..=9` (value − 1);
/// * anything larger is its hex digits with `A`..`P` for `0`..`F`, then `@`;
/// * a negative value is `?` followed by the encoding of its magnitude.
///
/// Held to three names from shipped binaries: `??_R1A@?0A@EA@…` is
/// `(0, -1, 0, 0x40)`, `??_R1A@33EA@…` is `(0, 4, 4, 0x40)`,
/// `??_R1BA@?0A@EA@…` is `(16, -1, 0, 0x40)`.
pub fn msvc_number(value: i64) -> String {
    if value < 0 {
        return format!("?{}", msvc_number(value.unsigned_abs() as i64));
    }
    if value == 0 {
        return "A@".to_string();
    }
    if value <= 10 {
        return ((b'0' + (value - 1) as u8) as char).to_string();
    }
    let mut out = String::new();
    for digit in format!("{value:X}").bytes() {
        let nibble = match digit {
            b'0'..=b'9' => digit - b'0',
            _ => digit - b'A' + 10,
        };
        out.push((b'A' + nibble) as char);
    }
    out.push('@');
    out
}

/// `.?AVBase@fx@@` → `Base@fx@@`: the qualified name without the type-kind
/// prefix, which is what every `??_7`/`??_8`/`??_R1`–`??_R4` shape carries.
/// `None` for a name that is not a class-like descriptor name (`.H`,
/// `.PEAVFoo@@`).
pub fn qualified(raw: &str) -> Option<&str> {
    let body = raw.strip_prefix(".?A")?;
    if let Some(rest) = body.strip_prefix("W4") {
        return Some(rest);
    }
    match body.as_bytes().first() {
        Some(b'V' | b'U' | b'T') => Some(&body[1..]),
        _ => None,
    }
}

/// `??_R0<name>@8` — for any descriptor name, class-like or not.
pub fn type_descriptor(raw: &str) -> String {
    format!("??_R0{}@8", raw.strip_prefix('.').unwrap_or(raw))
}

/// `??_R3<qualified>8`, or `None` for a non-class name.
pub fn class_hierarchy_descriptor(raw: &str) -> Option<String> {
    Some(format!("??_R3{}8", qualified(raw)?))
}

/// `??_R2<qualified>8`, or `None` for a non-class name.
pub fn base_class_array(raw: &str) -> Option<String> {
    Some(format!("??_R2{}8", qualified(raw)?))
}

/// `??_R1<mdisp><pdisp><vdisp><attributes><qualified>8`, or `None` for a
/// non-class name.
pub fn base_class_descriptor(
    raw: &str,
    mdisp: i32,
    pdisp: i32,
    vdisp: i32,
    attributes: u32,
) -> Option<String> {
    Some(format!(
        "??_R1{}{}{}{}{}8",
        msvc_number(i64::from(mdisp)),
        msvc_number(i64::from(pdisp)),
        msvc_number(i64::from(vdisp)),
        msvc_number(i64::from(attributes)),
        qualified(raw)?
    ))
}

/// MSVC back-references: the first ten *identifier* components of a symbol
/// are numbered in order of first appearance and every later occurrence is
/// written as its digit — `??_7Multi@rdex_fixture@@6BSingle@1@@`, not
/// `…6BSingle@rdex_fixture@@@` (measured on this host's cl.exe 19.51 through
/// the PDB; wave 6 task 6). A template unit (`?$Boxed@H@…`) has an argument
/// list only the type grammar can delimit, and this module writes no
/// grammar: from the first template unit of a qualified name on, the
/// components are written verbatim and register nothing. Both spellings
/// undecorate to the same text; a PDB name, when there is one, is taken
/// over the computed one.
struct BackRefs {
    seen: Vec<String>,
    /// A template unit was met: the table is closed for this symbol.
    closed: bool,
}

impl BackRefs {
    fn new() -> Self {
        BackRefs {
            seen: Vec::new(),
            closed: false,
        }
    }

    /// Append `qualified` (`Name@ns@@`) with back-references applied.
    fn push(&mut self, out: &mut String, qualified: &str) {
        let Some(body) = qualified.strip_suffix("@@") else {
            out.push_str(qualified);
            self.closed = true;
            return;
        };
        if self.closed || body.starts_with('?') {
            out.push_str(qualified);
            self.closed = true;
            return;
        }
        for component in body.split('@') {
            if self.closed || !is_identifier(component) {
                self.closed = true;
                out.push_str(component);
                out.push('@');
                continue;
            }
            match self.seen.iter().position(|s| s == component) {
                Some(index) => out.push((b'0' + index as u8) as char),
                None => {
                    out.push_str(component);
                    out.push('@');
                    if self.seen.len() < 10 {
                        self.seen.push(component.to_string());
                    }
                }
            }
        }
        out.push('@');
    }
}

fn is_identifier(component: &str) -> bool {
    !component.is_empty()
        && component
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !component.as_bytes()[0].is_ascii_digit()
}

/// `<prefix><qualified><tail><path>@`: the class name, then the vfptr path's
/// qualified names (outermost first), every identifier after its first
/// appearance as a back-reference.
fn with_path(prefix: &str, raw: &str, tail: &str, path: &[&str]) -> Option<String> {
    let mut out = String::from(prefix);
    let mut refs = BackRefs::new();
    refs.push(&mut out, qualified(raw)?);
    out.push_str(tail);
    for base in path {
        refs.push(&mut out, base);
    }
    out.push('@');
    Some(out)
}

/// `??_7<qualified>6B<path>@`, or `None` for a non-class name. `path` is
/// the qualified base names (`Base@fx@@`) of the vfptr path, empty for a
/// class with one vfptr; identifiers already seen become back-references
/// ([`BackRefs`]).
pub fn vftable(raw: &str, path: &[&str]) -> Option<String> {
    with_path("??_7", raw, "6B", path)
}

/// `??_R4<qualified>6B<path>@`, or `None` for a non-class name.
pub fn complete_object_locator(raw: &str, path: &[&str]) -> Option<String> {
    with_path("??_R4", raw, "6B", path)
}

/// `??_8<qualified>7B<path>@`, or `None` for a non-class name.
pub fn vbtable(raw: &str, path: &[&str]) -> Option<String> {
    with_path("??_8", raw, "7B", path)
}

/// Whether a PDB name is a thunk the slot walk should mark
/// [`crate::rtti::SlotKind::Thunk`]: `[thunk]:…` as the PDB prints it, or the
/// mangled adjustor/vcall shapes (`?f@C@@W…`, `?f@C@@$4…`, `??_9C@@$B…`).
pub fn is_thunk_symbol(symbol: &str) -> bool {
    symbol.starts_with("[thunk]")
        || symbol.starts_with("??_9")
        || symbol.contains("@@W")
        || symbol.contains("@@$4")
        || symbol.contains("@@$R")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_encode_as_the_linker_writes_them() {
        assert_eq!(msvc_number(0), "A@");
        assert_eq!(msvc_number(1), "0");
        assert_eq!(msvc_number(4), "3");
        assert_eq!(msvc_number(10), "9");
        assert_eq!(msvc_number(11), "L@");
        assert_eq!(msvc_number(16), "BA@");
        assert_eq!(msvc_number(0x40), "EA@");
        assert_eq!(msvc_number(0x42), "EC@");
        assert_eq!(msvc_number(0x48), "EI@");
        assert_eq!(msvc_number(0x100), "BAA@");
        assert_eq!(msvc_number(-1), "?0");
        assert_eq!(msvc_number(-16), "?BA@");
    }

    #[test]
    fn the_shapes_are_the_linkers() {
        assert_eq!(type_descriptor(".?AVBase@fx@@"), "??_R0?AVBase@fx@@@8");
        assert_eq!(type_descriptor(".H"), "??_R0H@8");
        assert_eq!(
            class_hierarchy_descriptor(".?AVBase@fx@@").unwrap(),
            "??_R3Base@fx@@8"
        );
        assert_eq!(
            base_class_array(".?AUIWidget@fx@@").unwrap(),
            "??_R2IWidget@fx@@8"
        );
        assert_eq!(
            base_class_descriptor(".?AVBase@fx@@", 0, -1, 0, 0x40).unwrap(),
            "??_R1A@?0A@EA@Base@fx@@8"
        );
        assert_eq!(
            base_class_descriptor(".?AVBase@fx@@", 0, 4, 4, 0x40).unwrap(),
            "??_R1A@33EA@Base@fx@@8"
        );
        assert_eq!(vftable(".?AVBase@fx@@", &[]).unwrap(), "??_7Base@fx@@6B@");
        // Back-references: `fx` is name 1 (Multi is 0), so the path writes `1`.
        assert_eq!(
            vftable(".?AVMulti@fx@@", &["IWidget@fx@@"]).unwrap(),
            "??_7Multi@fx@@6BIWidget@1@@"
        );
        assert_eq!(
            complete_object_locator(".?AVMulti@fx@@", &["IWidget@fx@@"]).unwrap(),
            "??_R4Multi@fx@@6BIWidget@1@@"
        );
        assert_eq!(
            vftable(".?AVD@fx@@", &["VB@fx@@", "X@fx@@"]).unwrap(),
            "??_7D@fx@@6BVB@1@X@1@@"
        );
        assert_eq!(
            vftable(".?AVFoo@@", &["Foo@@"]).unwrap(),
            "??_7Foo@@6B0@@",
            "a repeated class name is back-reference 0"
        );
        // A template unit closes the table: verbatim from there on.
        assert_eq!(
            vftable(".?AV?$Boxed@H@fx@@", &["Base@fx@@"]).unwrap(),
            "??_7?$Boxed@H@fx@@6BBase@fx@@@"
        );
        assert_eq!(vbtable(".?AVLeft@fx@@", &[]).unwrap(), "??_8Left@fx@@7B@");
        assert_eq!(qualified(".?AW4Reason@fx@@"), Some("Reason@fx@@"));
        assert_eq!(qualified(".H"), None);
        assert_eq!(qualified(".PEAVBase@fx@@"), None);
        assert_eq!(vftable(".H", &[]), None);
    }
}
