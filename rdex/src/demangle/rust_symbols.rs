//! The Rust vtable **symbol shapes** (wave 6 task 6): what a PDB calls a
//! trait-object vtable, and the `<T as Trait>` path a consumer wants from
//! it.
//!
//! A Rust vtable is a `private unnamed_addr constant`, so it has no public
//! (mangled) symbol; what a PDB carries for it is the *pretty* debug name
//! in the module's `S_LDATA32` record, in MSVC's own spelling:
//!
//! * `impl$<T, Trait>::vtable$` — rustc's CodeView name for `<T as Trait>`'s
//!   vtable (`impl$<alloc::string::String, core::fmt::Debug>::vtable$`);
//!   the trait may carry its own generics (`impl$<T, Tr<u8> >::vtable$`);
//! * `<T as Trait>::{vtable}` — the v0 spelling, if a symbolizer renders one
//!   (`rustc-demangle` prints a `{vtable}` shim this way);
//! * the legacy `_ZN…E` / v0 `_R…` names name the **methods** and
//!   `drop_in_place::<T>`, never the vtable object — those go through
//!   [`crate::demangle::rust`].
//!
//! No demangling happens here; this is the split of one already-rendered
//! name at its top-level comma.

/// `<T as Trait>` from a vtable's PDB name, or `None` when the name is not
/// a vtable's: `impl$<T, Trait>::vtable$` → `<T as Trait>`;
/// `<T as Trait>::{vtable}` → `<T as Trait>`.
pub fn rust_trait_path(symbol: &str) -> Option<String> {
    if let Some(inner) = symbol
        .strip_prefix("impl$<")
        .and_then(|rest| rest.strip_suffix(">::vtable$"))
    {
        let (ty, trait_) = split_top_level(inner)?;
        return Some(format!("<{ty} as {trait_}>"));
    }
    if let Some(inner) = symbol
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix(">::{vtable}"))
        && inner.contains(" as ")
    {
        return Some(format!("<{inner}>"));
    }
    None
}

/// Whether a PDB name is a Rust vtable's.
pub fn is_vtable_symbol(symbol: &str) -> bool {
    rust_trait_path(symbol).is_some()
}

/// Split `T, Trait` at the one comma that is outside every `<…>`, `(…)`
/// and `[…]`, trimming the halves.
fn split_top_level(inner: &str) -> Option<(&str, &str)> {
    let mut depth = 0i32;
    for (at, ch) in inner.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                return Some((inner[..at].trim(), inner[at + 1..].trim()));
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pdb_shape_becomes_a_trait_path() {
        assert_eq!(
            rust_trait_path("impl$<alloc::string::String, core::fmt::Debug>::vtable$").as_deref(),
            Some("<alloc::string::String as core::fmt::Debug>")
        );
        assert_eq!(
            rust_trait_path("impl$<tuple$<u32,u32>, foo::Tr<u8> >::vtable$").as_deref(),
            Some("<tuple$<u32,u32> as foo::Tr<u8>>")
        );
        assert_eq!(
            rust_trait_path("<i32 as core::fmt::Debug>::{vtable}").as_deref(),
            Some("<i32 as core::fmt::Debug>")
        );
        assert_eq!(rust_trait_path("core::ptr::drop_in_place<i32>"), None);
        assert_eq!(rust_trait_path("impl$<i32>::vtable$"), None);
        assert!(is_vtable_symbol("impl$<i32, core::fmt::Debug>::vtable$"));
    }
}
