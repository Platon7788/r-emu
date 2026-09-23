//! The object-safe symbol-resolution seam.
//!
//! [`Symbolizer`] is used as a trait object rather than a generic because the
//! tracer holds an optional one behind a `dyn` reference and must not become
//! generic over it. [`PeSymbolizer`](crate::pe_symbolizer::PeSymbolizer) is
//! the implementation; this module is only the vocabulary.
//!
//! `resolve_address` takes memory as an argument rather than capturing it,
//! because resolution may have to *read the guest* — a module's tables on
//! first use, from which its function map is built — and the memory it must
//! read is the running engine's, not a copy the symbolizer was built with.

use remu64::memory::MemoryTrait;

/// Information about a resolved symbol.
///
/// `#[non_exhaustive]` since wave 6 task 11, when it gained
/// [`source`](Self::source): build one with [`SymbolInfo::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SymbolInfo {
    /// The function's (or data symbol's) name, or `None` when the address
    /// fell inside a known module but nothing claimed it.
    ///
    /// Without a PDB the name comes from the module's own tables
    /// ([`crate::function_map`]): an export, the entry point, a TLS
    /// callback, an import thunk, a vtable slot, or `sub_<VA>` for a
    /// function a table knows and none names — and [`source`](Self::source)
    /// says which. `None` is what is left: an address no function extent,
    /// no data symbol and no start covers (an x86 function's interior —
    /// x86 has no `.pdata`, so no extent — or a section no table describes).
    pub name: Option<String>,
    /// The image the address belongs to. Always known when a symbol resolves
    /// at all, which is why it is not an `Option` — an address outside every
    /// loaded module yields no [`ResolvedSymbol`] rather than one with a blank
    /// module.
    pub module: String,
    /// Where [`name`](Self::name) came from — a PDB's record, a table of the
    /// image (and which), or nowhere. A consumer must never mistake a name
    /// this crate assembled for one a PDB recorded; this is how it tells.
    pub source: SymbolSource,
    /// Every other name the image's tables give the same address, in rank
    /// order — the export aliases of an identical-code-folded body
    /// (`NtClose`/`ZwClose`, `lstrlen`/`lstrlenA`), a header or TLS name an
    /// export outranked. Empty for a PDB answer and for a module-only one.
    pub aliases: Vec<String>,
}

impl SymbolInfo {
    /// A symbol with every field named.
    pub fn new(name: Option<String>, module: String, source: SymbolSource) -> Self {
        SymbolInfo {
            name,
            module,
            source,
            aliases: Vec::new(),
        }
    }

    /// The same symbol with [`aliases`](Self::aliases).
    pub fn with_aliases(mut self, aliases: Vec<String>) -> Self {
        self.aliases = aliases;
        self
    }
}

/// Where a [`SymbolInfo`]'s name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SymbolSource {
    /// A PDB's record: a procedure (with its extent), a public or a data
    /// symbol. A PDB name always wins over the others.
    Pdb,
    /// The image's own tables, assembled by
    /// [`FunctionMap`](crate::function_map::FunctionMap); the
    /// [`NameSource`](crate::function_map::NameSource) says which table —
    /// [`NameSource::Address`](crate::function_map::NameSource::Address)
    /// when no table names the function and the name is `sub_<VA>`.
    Image(crate::function_map::NameSource),
    /// No name: [`SymbolInfo::name`] is `None` and the offset is from the
    /// module base.
    Module,
}

/// A resolved symbol with offset information
#[derive(Debug)]
pub struct ResolvedSymbol<'a> {
    /// The symbol that claimed the address.
    pub symbol: &'a SymbolInfo,
    /// Distance from whatever [`symbol`](Self::symbol) names — the function's
    /// (or data symbol's) start when the name is known, and the **module
    /// base** when it is not ([`SymbolSource::Module`]). The two are not
    /// interchangeable, and which one it is is decided by whether
    /// [`SymbolInfo::name`] is `Some`.
    ///
    /// One case is measured from somewhere else, and says so in the name.
    /// `.pdata` allows a chained fragment of a function (a cold block, a
    /// separated epilogue) to lie **below** the function's start. An
    /// address in such a fragment answers `<function>$chunk_<fragment VA>`
    /// with the offset from the **fragment's** begin — so `name + offset`
    /// is the fragment's address plus the offset, never an address before
    /// the function, and two addresses never answer the same name and
    /// offset (the function's own `+5` and the chunk's `+5` carry different
    /// names). A fragment **above** the start is measured from the start,
    /// as the rest of the function is. The `int3` filler between a `.pdata`
    /// entry's `BeginAddress` and the start the map moved it to (wave 6 task
    /// PAD) is the same shape: it answers `<function>$filler_<VA>`, measured
    /// from the filler's first byte, so a padding address never answers the
    /// function's entry.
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
