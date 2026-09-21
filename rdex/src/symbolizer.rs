//! The object-safe symbol-resolution seam.
//!
//! [`Symbolizer`] is used as a trait object rather than a generic because the
//! tracer holds an optional one behind a `dyn` reference and must not become
//! generic over it. [`PeSymbolizer`](crate::pe_symbolizer::PeSymbolizer) is
//! the implementation; this module is only the vocabulary.
//!
//! `resolve_address` takes memory as an argument rather than capturing it,
//! because resolution may have to *read the guest* — parsing a module's export
//! table on first use — and the memory it must read is the running engine's,
//! not a copy the symbolizer was built with.

use remu64::memory::MemoryTrait;

/// Information about a resolved symbol
#[derive(Debug, Clone)]
pub struct SymbolInfo {
    /// The function's name, or `None` when the address fell inside a known
    /// module but no symbol claimed it.
    ///
    /// `None` is the common case without a PDB: exports and imports are
    /// *point* symbols, so an address a few instructions into a function
    /// matches nothing, and only [`module`](Self::module) plus an offset can
    /// be reported. Function extents come only from a PDB — see
    /// [`crate::pe_symbolizer`].
    pub name: Option<String>,
    /// The image the address belongs to. Always known when a symbol resolves
    /// at all, which is why it is not an `Option` — an address outside every
    /// loaded module yields no [`ResolvedSymbol`] rather than one with a blank
    /// module.
    pub module: String,
}

/// A resolved symbol with offset information
#[derive(Debug)]
pub struct ResolvedSymbol<'a> {
    /// The symbol that claimed the address.
    pub symbol: &'a SymbolInfo,
    /// Distance from whatever [`symbol`](Self::symbol) names — the function's
    /// entry when the name is known, and the **module base** when it is not.
    /// The two are not interchangeable, and which one it is is decided by
    /// whether [`SymbolInfo::name`] is `Some`.
    pub offset: u64, // Offset from the symbol's base address
}

/// Object-safe trait for resolving addresses to symbols
pub trait Symbolizer {
    /// Resolve an address to a symbol if possible, returning the symbol and offset
    fn resolve_address(
        &mut self,
        memory: &dyn MemoryTrait,
        address: u64,
    ) -> Option<ResolvedSymbol<'_>>;
}

impl ResolvedSymbol<'_> {
    /// The symbol's name demangled through [`crate::demangle::any`] —
    /// `class ns::Foo::method(int)`, `vtable for ns::Foo`,
    /// `core::ptr::drop_in_place` — or `None` when the address resolved to
    /// no name or the name is not a mangled one (an export's plain
    /// `CreateFileW` stays as it is: ask [`SymbolInfo::name`] for that).
    /// Wave 6 task 6: a method rather than a field, so [`ResolvedSymbol`]
    /// stays constructible as it was.
    pub fn demangled(&self) -> Option<String> {
        let name = self.symbol.name.as_deref()?;
        crate::demangle::any(name).ok().map(|d| d.name)
    }
}
