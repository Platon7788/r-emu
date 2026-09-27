//! The interop tables of ECMA-335 metadata — task R9 slice T2.
//!
//! # What this reads
//!
//! The rows a native prototype is made of besides its signature (ECMA-335
//! Partition II, §22):
//!
//! * `ModuleRef` (II.22.31): the DLL names a P/Invoke imports from;
//! * `ImplMap` (II.22.22): per P/Invoke method, the module, the export's
//!   name and the `PInvokeAttributes` — the character set, the calling
//!   convention and `SupportsLastError` among them ([`ImplMapRow`]);
//! * `ClassLayout` (II.22.8): a type's packing and class size
//!   ([`ClassLayoutRow`]);
//! * `FieldLayout` (II.22.16): a field's explicit offset
//!   ([`FieldLayoutRow`]);
//! * `Constant` (II.22.9): a field's, a parameter's or a property's value —
//!   an enum's constants are its fields' ([`ConstantRow`], decoded by
//!   [`super::attributes::decode_constant`]).
//!
//! It also reads, as accessors on rows [`super::read_managed_image`]
//! already returns, the bits of `Param.Flags` (`In`, `Out`, `Optional`,
//! `HasDefault`, `HasFieldMarshal`; [`ManagedParam`]) and the layout bits
//! of `TypeDef.Flags` ([`ManagedType::layout_kind`]). A `Param` row with
//! sequence 0 is the return value's; nothing here changes how those rows
//! are read.
//!
//! The rows are read **beside** [`super::ManagedImage`], as
//! [`super::read_type_specs`] reads the `TypeSpec` rows: the image's shape,
//! which the function map's fingerprint covers, does not change.
//!
//! # Whose answer
//!
//! `System.Reflection.Metadata`'s — `MethodDefinition.GetImport`,
//! `TypeDefinition.GetLayout`, `FieldDefinition.GetOffset`,
//! `GetDefaultValue`, `Parameter.Attributes` — held row for row by
//! `tests/clr_metadata_host_oracle.rs`. Two places depart from it, each
//! named:
//!
//! * **Lookups do not assume the tables are sorted.** SRM finds a method's
//!   `ImplMap` row, a type's `ClassLayout` row, a field's `FieldLayout` row
//!   and a parent's `Constant` row by binary search, which answers wrongly
//!   on a table the file did not sort. This reader indexes the rows itself,
//!   so its answer is the file's, and it records each table that is not
//!   sorted by its key in [`InteropTables::departures`]
//!   ([`InteropDeparture::NotSorted`]) — visible, not accepted silently.
//! * **Two rows for one key withhold that key** ([`InteropDeparture::DuplicateKey`]):
//!   the lookup answers nothing for it, since nothing says which row the
//!   runtime reads, and every other row is kept. SRM's binary search
//!   answers one of the rows; the host oracle's hostile-image leg measures
//!   which, and pins the difference by name.
//! * **A `ClassSize` or `Offset` above `i32::MAX` withholds that row**
//!   ([`InteropDeparture::ValueOutOfRange`]): SRM refuses that one lookup
//!   ("invalid type size", "invalid field offset"), and so does this
//!   reader, which keeps the row's four bytes as written and every other
//!   row. The host oracle's hostile-image leg compares both with SRM.
//! * **An import that names no DLL or no export is withheld** (task FUZZ,
//!   found by the `clr_metadata` fuzz target's batch oracle): an
//!   `ImportScope` past the `ModuleRef` table
//!   ([`InteropDeparture::ImportScopeOutOfRange`]) or an `ImportName` past
//!   the `#Strings` heap ([`InteropDeparture::ImportNameNotInHeap`]). SRM
//!   answers the row and throws naming what it points at. A `ModuleRef`
//!   whose `Name` is past the heap is read with no name
//!   ([`InteropDeparture::ModuleRefNameNotInHeap`]) and every import from
//!   it is withheld ([`InteropDeparture::ImportModuleNameNotInHeap`]; fix
//!   round 1, review M2): SRM's `GetString` of the name throws.
//! * **A `Constant` value the `#Blob` heap does not hold costs that value**
//!   ([`InteropDeparture::ConstantValueNotInHeap`], task FUZZ): the row is
//!   read and its parent's lookup answers it, as SRM's `GetDefaultValue`
//!   does, and its [`ConstantRow::decode`] refuses, as SRM's `ReadConstant`
//!   throws. Both used to refuse the whole read.
//!
//! Each withheld entry is named: every keyed lookup answers an
//! [`InteropEntry`] — the row, [`InteropEntry::Absent`], or
//! [`InteropEntry::Withheld`] with the departure — so a caller cannot read a
//! withheld key as a missing one (fix round 2), and
//! [`InteropTables::diagnostics`] carries one `PE0133` entry per table with
//! withheld keys (how many keys, and the first).
//! One invalid entry never costs the file its other rows — the project's
//! standing rule (fix round 1, review M2).
//!
//! Where SRM is looser than ECMA-335 and this reader agrees with it, the
//! place is recorded in [`InteropTables::departures`] too: a `Constant`
//! whose padding byte is not zero, a `PackingSize` that is not 0 or a power
//! of two up to 128.
//!
//! # Ceilings and cancellation
//!
//! The header is read and refused by the one function every reader of this
//! module shares, with the caller's total-rows budget
//! ([`ClrReadLimits`], `MAX_CLR_TOTAL_ROWS` by default): every table this
//! reads is bounded by it, and every name and blob it copies is charged to
//! `MAX_CLR_HEAP_BYTES_COPIED`. Memory is one row struct per row read.
//!
//! No `_with` door reaches this reader, so no loop here asks an R8
//! `Checkpoint`: the one caller the design plans, the prototype database
//! (slice T4), polls its own `Checkpoint` between the files and signatures
//! it reads (design §7), and a whole `Windows.Win32.winmd` is read here in
//! milliseconds.

use core::fmt;

use super::{
    ClrMetadataError, Coded, ManagedParam, ManagedType, Reader, Result, Token, open_root, table,
    table_name,
};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::MAX_CLR_TOTAL_ROWS;
use crate::pe_clr::read_clr_header_typed;
use crate::pe_file::FileView;

/// `PInvokeAttributes` (ECMA-335 II.23.1.8), the `ImplMap.MappingFlags`
/// bits.
pub mod pinvoke {
    /// `NoMangle`: use the member name as given (`ExactSpelling`).
    pub const NO_MANGLE: u16 = 0x0001;
    /// `CharSetMask`.
    pub const CHAR_SET_MASK: u16 = 0x0006;
    /// `CharSetNotSpec`.
    pub const CHAR_SET_NOT_SPEC: u16 = 0x0000;
    /// `CharSetAnsi`.
    pub const CHAR_SET_ANSI: u16 = 0x0002;
    /// `CharSetUnicode`.
    pub const CHAR_SET_UNICODE: u16 = 0x0004;
    /// `CharSetAuto`.
    pub const CHAR_SET_AUTO: u16 = 0x0006;
    /// `BestFitMask` (not in ECMA-335's list; the runtime's and SRM's
    /// `BestFitMappingMask`).
    pub const BEST_FIT_MASK: u16 = 0x0030;
    /// `SupportsLastError`: the callee sets the thread's last error.
    pub const SUPPORTS_LAST_ERROR: u16 = 0x0040;
    /// `CallConvMask`.
    pub const CALL_CONV_MASK: u16 = 0x0700;
    /// `ThrowOnUnmappableCharMask` (the runtime's and SRM's).
    pub const THROW_ON_UNMAPPABLE_MASK: u16 = 0x3000;
}

/// `ParamAttributes` (ECMA-335 II.23.1.13), the `Param.Flags` bits.
pub mod param_attributes {
    /// `In`.
    pub const IN: u16 = 0x0001;
    /// `Out`.
    pub const OUT: u16 = 0x0002;
    /// `Optional`.
    pub const OPTIONAL: u16 = 0x0010;
    /// `HasDefault`: a `Constant` row holds the default.
    pub const HAS_DEFAULT: u16 = 0x1000;
    /// `HasFieldMarshal`: a `FieldMarshal` row holds the marshalling.
    pub const HAS_FIELD_MARSHAL: u16 = 0x2000;
}

/// `TypeAttributes`' layout bits (ECMA-335 II.23.1.15).
pub mod type_layout {
    /// `LayoutMask`.
    pub const MASK: u32 = 0x0000_0018;
    /// `AutoLayout`.
    pub const AUTO: u32 = 0x0000_0000;
    /// `SequentialLayout`.
    pub const SEQUENTIAL: u32 = 0x0000_0008;
    /// `ExplicitLayout`.
    pub const EXPLICIT: u32 = 0x0000_0010;
}

/// The character set an `ImplMap` row names (`CharSetMask`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CharSet {
    /// `CharSetNotSpec` (0).
    NotSpec,
    /// `CharSetAnsi` (2).
    Ansi,
    /// `CharSetUnicode` (4).
    Unicode,
    /// `CharSetAuto` (6).
    Auto,
}

/// A two-bit switch of `ImplMap.MappingFlags` (`BestFitMask`,
/// `ThrowOnUnmappableCharMask`): unset, enabled, disabled, or both bits set,
/// which no writer means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MappingSwitch {
    /// Neither bit.
    Unspecified,
    /// The low bit: enabled.
    Enabled,
    /// The high bit: disabled.
    Disabled,
    /// Both bits.
    Both,
}

impl MappingSwitch {
    fn of(bits: u16) -> MappingSwitch {
        match bits & 3 {
            0 => MappingSwitch::Unspecified,
            1 => MappingSwitch::Enabled,
            2 => MappingSwitch::Disabled,
            _ => MappingSwitch::Both,
        }
    }
}

/// The calling convention an `ImplMap` row names (`CallConvMask`, bits
/// 8–10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PInvokeCallConv {
    /// 0: none written.
    Unspecified,
    /// 1, `CallConvWinapi`: the platform's default (`__stdcall` on x86).
    Winapi,
    /// 2, `CallConvCdecl`.
    Cdecl,
    /// 3, `CallConvStdcall`.
    Stdcall,
    /// 4, `CallConvThiscall`.
    Thiscall,
    /// 5, `CallConvFastcall`.
    Fastcall,
    /// 6 or 7: a value ECMA-335 does not define, kept.
    Other(u8),
}

/// A `ModuleRef` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ModuleRefRow {
    /// Its token (`0x1A……`).
    pub token: Token,
    /// `Name`: the module's file name, as the file spells it; empty when
    /// the `#Strings` heap does not hold it ([`Self::name_not_in_heap`]).
    pub name: String,
    /// The `#Strings` offset of a `Name` past the heap: the row is kept,
    /// its name empty, and every import whose scope it is withheld
    /// ([`InteropDeparture::ModuleRefNameNotInHeap`],
    /// [`InteropDeparture::ImportModuleNameNotInHeap`]; task FUZZ fix round 1).
    pub name_not_in_heap: Option<u32>,
}

/// An `ImplMap` row: how one P/Invoke method is bound.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImplMapRow {
    /// Its token (`0x1C……`).
    pub token: Token,
    /// `MappingFlags` (`PInvokeAttributes`), as written.
    pub flags: u16,
    /// `MemberForwarded`: the `MethodDef` (or, in a file no compiler
    /// writes, the `Field`) it binds.
    pub member: Token,
    /// `ImportName`: the export's name.
    pub import_name: String,
    /// `ImportScope`: the `ModuleRef` it imports from (nil at 0).
    pub module: Token,
}

impl ImplMapRow {
    /// `NoMangle`.
    pub const fn exact_spelling(&self) -> bool {
        self.flags & pinvoke::NO_MANGLE != 0
    }

    /// `CharSetMask`.
    pub const fn char_set(&self) -> CharSet {
        match self.flags & pinvoke::CHAR_SET_MASK {
            pinvoke::CHAR_SET_ANSI => CharSet::Ansi,
            pinvoke::CHAR_SET_UNICODE => CharSet::Unicode,
            pinvoke::CHAR_SET_AUTO => CharSet::Auto,
            _ => CharSet::NotSpec,
        }
    }

    /// `BestFitMask`.
    pub fn best_fit(&self) -> MappingSwitch {
        MappingSwitch::of((self.flags & pinvoke::BEST_FIT_MASK) >> 4)
    }

    /// `ThrowOnUnmappableCharMask`.
    pub fn throw_on_unmappable(&self) -> MappingSwitch {
        MappingSwitch::of((self.flags & pinvoke::THROW_ON_UNMAPPABLE_MASK) >> 12)
    }

    /// `SupportsLastError`: `GetLastError` after the call is meaningful.
    pub const fn supports_last_error(&self) -> bool {
        self.flags & pinvoke::SUPPORTS_LAST_ERROR != 0
    }

    /// `CallConvMask`.
    pub const fn calling_convention(&self) -> PInvokeCallConv {
        match (self.flags & pinvoke::CALL_CONV_MASK) >> 8 {
            0 => PInvokeCallConv::Unspecified,
            1 => PInvokeCallConv::Winapi,
            2 => PInvokeCallConv::Cdecl,
            3 => PInvokeCallConv::Stdcall,
            4 => PInvokeCallConv::Thiscall,
            5 => PInvokeCallConv::Fastcall,
            other => PInvokeCallConv::Other(other as u8),
        }
    }
}

/// A `ClassLayout` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClassLayoutRow {
    /// Its token (`0x0F……`).
    pub token: Token,
    /// `PackingSize`: 0 (the default) or a power of two up to 128 in
    /// ECMA-335; any other value is kept and recorded
    /// ([`InteropDeparture::PackingSize`]).
    pub packing_size: u16,
    /// `ClassSize`, as written. Above `i32::MAX` the row is withheld:
    /// [`InteropTables::layout_of`] answers [`InteropEntry::Withheld`]
    /// ([`InteropDeparture::ValueOutOfRange`]).
    pub class_size: u32,
    /// `Parent`: the `TypeDef` it lays out.
    pub parent: Token,
}

/// A `FieldLayout` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FieldLayoutRow {
    /// Its token (`0x10……`).
    pub token: Token,
    /// `Offset`, in bytes from the start of the instance, as written. Above
    /// `i32::MAX` the row is withheld: [`InteropTables::offset_of`] answers
    /// [`InteropEntry::Withheld`] ([`InteropDeparture::ValueOutOfRange`]).
    pub offset: u32,
    /// `Field`: the `Field` it places.
    pub field: Token,
}

/// A `Constant` row. Its value is decoded by
/// [`super::attributes::decode_constant`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConstantRow {
    /// Its token (`0x0B……`).
    pub token: Token,
    /// `Type`: an element type (II.22.9: `BOOLEAN` to `STRING`, or `CLASS`
    /// for a null reference).
    pub type_code: u8,
    /// The byte after `Type`, zero in ECMA-335 (a non-zero one is kept and
    /// recorded: [`InteropDeparture::ConstantPadding`]).
    pub padding: u8,
    /// `Parent`: the `Field`, `Param` or `Property`.
    pub parent: Token,
    /// `Value`: the blob; empty when the heap does not hold it.
    pub value: Vec<u8>,
    /// `Some(offset)` when the `#Blob` heap does not hold this row's value
    /// (the offset is past it, or the length runs past it; task FUZZ): the
    /// row is read, its parent's lookup answers it, and its
    /// [`decode`](Self::decode) refuses — as SRM's `GetDefaultValue` answers
    /// the row and its `ReadConstant` throws. Recorded as
    /// [`InteropDeparture::ConstantValueNotInHeap`].
    pub value_not_in_heap: Option<u32>,
}

/// A place the interop tables depart from ECMA-335, read as
/// `System.Reflection.Metadata` reads it and recorded, never refused and
/// never silent (see the module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InteropDeparture {
    /// A table ECMA-335 has sorted by its key is not: SRM's binary search
    /// may miss a row of it; this reader's lookups do not.
    NotSorted {
        /// The table.
        table: u8,
    },
    /// A `Constant` row whose padding byte is not zero.
    ConstantPadding {
        /// The row.
        row: Token,
        /// The byte.
        byte: u8,
    },
    /// A `ClassLayout.PackingSize` that is not 0 or a power of two up to
    /// 128.
    PackingSize {
        /// The row.
        row: Token,
        /// The value.
        value: u16,
    },
    /// Two or more rows of an interop table name one key, where ECMA-335
    /// allows one (II.22.8 `ClassLayout.Parent`, II.22.9 `Constant.Parent`,
    /// II.22.16 `FieldLayout.Field`, II.22.22 `ImplMap.MemberForwarded`):
    /// the key is **withheld**, since nothing says which row the runtime
    /// reads. The rows stay in their table's list.
    DuplicateKey {
        /// The table.
        table: u8,
        /// The key.
        key: Token,
        /// How many rows name it.
        rows: u32,
    },
    /// A `ClassLayout.ClassSize` or `FieldLayout.Offset` above `i32::MAX`,
    /// which the runtime and SRM refuse ("invalid type size", "invalid
    /// field offset"): the row is **withheld** from its lookup, and its
    /// value kept as written, here and in the row.
    ValueOutOfRange {
        /// The row.
        row: Token,
        /// `ClassSize` or `Offset`.
        column: &'static str,
        /// The value.
        value: u32,
    },
    /// An `ImplMap.ImportScope` past the `ModuleRef` table (II.22.22): the
    /// import names no module, so its entry is **withheld** from
    /// [`InteropTables::import_of`]. SRM's `GetImport` answers the row and
    /// its `GetModuleReference` of the scope throws (measured by the
    /// `clr_metadata` fuzz target's batch oracle, task FUZZ); a P/Invoke
    /// without its DLL is not one a caller can build a seed from.
    ImportScopeOutOfRange {
        /// The `ImplMap` row.
        row: Token,
        /// The `ImportScope` as written.
        module: u32,
        /// The `ModuleRef` rows there are.
        module_refs: u32,
    },
    /// An `ImplMap.ImportName` past the `#Strings` heap: the import names no
    /// export, so its entry is **withheld** from
    /// [`InteropTables::import_of`] (its row kept, the name empty). SRM's
    /// `GetString` of it throws (task FUZZ). Before, this refused the whole
    /// read — one row costing the file its other rows.
    ImportNameNotInHeap {
        /// The `ImplMap` row.
        row: Token,
        /// The `#Strings` offset it names.
        offset: u32,
    },
    /// A `Constant.Value` the `#Blob` heap does not hold (its offset past
    /// the heap, or its length running past it): the row is read with
    /// [`ConstantRow::value_not_in_heap`] set, its parent's lookup answers
    /// it, and its decode refuses — SRM's `GetDefaultValue` answers the row
    /// and its `ReadConstant` throws (task FUZZ). Before, this refused the
    /// whole read.
    ConstantValueNotInHeap {
        /// The `Constant` row.
        row: Token,
        /// The `#Blob` offset it names.
        offset: u32,
    },
    /// A `ModuleRef.Name` past the `#Strings` heap: the row is read with
    /// [`ModuleRefRow::name_not_in_heap`] set and its name empty, and every
    /// import whose scope it is withheld
    /// ([`InteropDeparture::ImportModuleNameNotInHeap`]). SRM's
    /// `GetModuleReference` answers the row and its `GetString` of the name
    /// throws (task FUZZ fix round 1, review M2). Before, this refused the
    /// whole read.
    ModuleRefNameNotInHeap {
        /// The `ModuleRef` row.
        row: Token,
        /// The `#Strings` offset it names.
        offset: u32,
    },
    /// An `ImplMap` whose `ImportScope` is a `ModuleRef` with no name in
    /// the heap ([`InteropDeparture::ModuleRefNameNotInHeap`]): the import
    /// names no DLL, so its entry is **withheld** from
    /// [`InteropTables::import_of`], as [`Self::ImportScopeOutOfRange`]'s
    /// is.
    ImportModuleNameNotInHeap {
        /// The `ImplMap` row.
        row: Token,
        /// The `ModuleRef` it names.
        module: Token,
    },
}

impl InteropDeparture {
    /// Whether this departure withholds an entry from a lookup.
    pub const fn withholds(&self) -> bool {
        matches!(
            self,
            InteropDeparture::DuplicateKey { .. }
                | InteropDeparture::ValueOutOfRange { .. }
                | InteropDeparture::ImportScopeOutOfRange { .. }
                | InteropDeparture::ImportNameNotInHeap { .. }
                | InteropDeparture::ImportModuleNameNotInHeap { .. }
        )
    }
}

impl fmt::Display for InteropDeparture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InteropDeparture::NotSorted { table } => write!(
                f,
                "table 0x{table:02X} is not sorted by its key, as ECMA-335 has it"
            ),
            InteropDeparture::ConstantPadding { row, byte } => write!(
                f,
                "Constant row {row}'s padding byte is 0x{byte:02X}, not 0"
            ),
            InteropDeparture::PackingSize { row, value } => write!(
                f,
                "ClassLayout row {row}'s PackingSize is {value}, not 0 or a power of two up to 128"
            ),
            InteropDeparture::DuplicateKey { table, key, rows } => write!(
                f,
                "{rows} {} (0x{table:02X}) rows name {key}, where ECMA-335 allows one; the key is withheld, since nothing says which row the runtime reads",
                table_name(*table)
            ),
            InteropDeparture::ValueOutOfRange { row, column, value } => write!(
                f,
                "row {row}'s {column} is 0x{value:X}, above i32::MAX, which the runtime and System.Reflection.Metadata refuse; the row is withheld"
            ),
            InteropDeparture::ImportScopeOutOfRange {
                row,
                module,
                module_refs,
            } => write!(
                f,
                "ImplMap row {row}'s ImportScope is {module}, past the {module_refs} ModuleRef row(s): the import names no module, and its entry is withheld"
            ),
            InteropDeparture::ImportNameNotInHeap { row, offset } => write!(
                f,
                "ImplMap row {row}'s ImportName at #Strings offset 0x{offset:X} is past the heap: the import names no export, and its entry is withheld"
            ),
            InteropDeparture::ConstantValueNotInHeap { row, offset } => write!(
                f,
                "Constant row {row}'s value at #Blob offset 0x{offset:X} is not in the heap: the row is read and its value refused"
            ),
            InteropDeparture::ModuleRefNameNotInHeap { row, offset } => write!(
                f,
                "ModuleRef row {row}'s Name at #Strings offset 0x{offset:X} is past the heap: the row is read with no name, and every import from it is withheld"
            ),
            InteropDeparture::ImportModuleNameNotInHeap { row, module } => write!(
                f,
                "ImplMap row {row}'s ImportScope {module} has no name in the heap: the import names no module, and its entry is withheld"
            ),
        }
    }
}

/// What a read of the interop tables may spend.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClrReadLimits {
    total_rows: u64,
}

impl Default for ClrReadLimits {
    fn default() -> Self {
        ClrReadLimits::new()
    }
}

impl ClrReadLimits {
    /// The defaults: [`MAX_CLR_TOTAL_ROWS`] rows in all, the budget every
    /// image reader of this module keeps.
    pub const fn new() -> ClrReadLimits {
        ClrReadLimits {
            total_rows: MAX_CLR_TOTAL_ROWS,
        }
    }

    /// A total-rows budget of the caller's own: the metadata is refused
    /// ([`super::ClrMetadataError::RowsBudget`]) when its tables declare more.
    pub const fn with_total_rows(mut self, rows: u64) -> ClrReadLimits {
        self.total_rows = rows;
        self
    }

    /// The total-rows budget.
    pub const fn total_rows(&self) -> u64 {
        self.total_rows
    }
}

/// The interop tables of one module, in table order, and the lookups by
/// key (see the module doc).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InteropTables {
    /// Every `ModuleRef` row.
    pub module_refs: Vec<ModuleRefRow>,
    /// Every `ImplMap` row.
    pub impl_maps: Vec<ImplMapRow>,
    /// Every `ClassLayout` row.
    pub class_layouts: Vec<ClassLayoutRow>,
    /// Every `FieldLayout` row.
    pub field_layouts: Vec<FieldLayoutRow>,
    /// Every `Constant` row.
    pub constants: Vec<ConstantRow>,
    /// Where the tables depart from ECMA-335, in the order found.
    pub departures: Vec<InteropDeparture>,
    /// One `PE0133` entry per table with withheld keys: how many, and the
    /// first; empty when nothing is withheld.
    pub diagnostics: Diagnostics,
    /// `((table, key), index into departures)`, sorted: the withheld keys.
    withheld: Vec<((u8, Token), u32)>,
    /// `(key, index)`, sorted by key, one per table above but `ModuleRef`.
    by_member: Vec<(Token, u32)>,
    by_type: Vec<(Token, u32)>,
    by_field: Vec<(Token, u32)>,
    by_parent: Vec<(Token, u32)>,
}

fn find(index: &[(Token, u32)], key: Token) -> Option<usize> {
    index
        .binary_search_by_key(&key, |&(k, _)| k)
        .ok()
        .map(|at| index[at].1 as usize)
}

/// What a keyed interop lookup answers: the key's row, no row, or a row the
/// reader **withheld** — three answers a caller cannot confuse (task R9
/// slice T2 fix round 2, re-review I1). There is no `Option` form and no
/// `Default`: a withheld key reads as "no row" only where a caller writes
/// so.
///
/// **The rule for the slices built on these lookups** (T3b's layouts and
/// enum constants, T4's imports, T8's `DllImport`s): an
/// [`InteropEntry::Withheld`] answer refuses or degrades the seed built from
/// it, **by name** — the departure carries the row, the column and the
/// value, or the key and how many rows name it — and is never read as
/// [`InteropEntry::Absent`]'s default (default packing, a computed size, no
/// constant, not a P/Invoke).
///
/// **Exhaustive on purpose**, the one public enum of this slice that is not
/// `#[non_exhaustive]` (design §8's rule, departed from by name): a caller
/// must name every answer, so a fourth kind of answer must break every
/// caller rather than fall into a `_` arm that reads it as one of these.
/// Adding a variant is a declared break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum InteropEntry<'a, T> {
    /// The key's one row.
    Row(&'a T),
    /// No row names the key.
    Absent,
    /// Rows name the key, and the reader withheld the answer: why.
    Withheld(&'a InteropDeparture),
}

impl InteropTables {
    /// Why `key` answers nothing in `table`'s lookup (`IMPL_MAP`,
    /// `CLASS_LAYOUT`, `FIELD_LAYOUT` or `CONSTANT`), when it is withheld:
    /// the departure that withheld it. The lookups below answer the same
    /// through [`InteropEntry::Withheld`].
    pub fn withheld(&self, table: u8, key: Token) -> Option<&InteropDeparture> {
        let at = self.withheld.partition_point(|&(k, _)| k < (table, key));
        self.withheld
            .get(at)
            .filter(|&&(k, _)| k == (table, key))
            .map(|&(_, d)| &self.departures[d as usize])
    }

    /// The three-way answer of one keyed lookup.
    fn entry<'a, T>(
        &'a self,
        table: u8,
        index: &[(Token, u32)],
        rows: &'a [T],
        key: Token,
    ) -> InteropEntry<'a, T> {
        if let Some(why) = self.withheld(table, key) {
            return InteropEntry::Withheld(why);
        }
        match find(index, key) {
            Some(at) => InteropEntry::Row(&rows[at]),
            None => InteropEntry::Absent,
        }
    }

    /// The `ImplMap` row of `method` (a `MethodDef` token): its row, none
    /// (the method is not a P/Invoke), or withheld (two rows name it).
    pub fn import_of(&self, method: Token) -> InteropEntry<'_, ImplMapRow> {
        self.entry(table::IMPL_MAP, &self.by_member, &self.impl_maps, method)
    }

    /// The `ModuleRef` row a token names, if it is one of this module's.
    /// Not keyed: a token is a row number, and no `ModuleRef` is ever
    /// withheld, so this is the one lookup without an [`InteropEntry`].
    pub fn module_ref(&self, token: Token) -> Option<&ModuleRefRow> {
        if token.table() != table::MODULE_REF || token.is_nil() {
            return None;
        }
        self.module_refs.get(token.rid() as usize - 1)
    }

    /// The `ClassLayout` row of `ty` (a `TypeDef` token): its row, none (the
    /// default packing and a computed size apply), or withheld (two rows
    /// name it, or its `ClassSize` is past `i32::MAX`).
    pub fn layout_of(&self, ty: Token) -> InteropEntry<'_, ClassLayoutRow> {
        self.entry(table::CLASS_LAYOUT, &self.by_type, &self.class_layouts, ty)
    }

    /// The `FieldLayout` row of `field` (a `Field` token): its row, none (no
    /// explicit offset), or withheld (two rows name it, or its `Offset` is
    /// past `i32::MAX`).
    pub fn offset_of(&self, field: Token) -> InteropEntry<'_, FieldLayoutRow> {
        self.entry(
            table::FIELD_LAYOUT,
            &self.by_field,
            &self.field_layouts,
            field,
        )
    }

    /// The `Constant` row of `parent` (a `Field`, `Param` or `Property`
    /// token): its row, none (no constant), or withheld (two rows name it).
    pub fn constant_of(&self, parent: Token) -> InteropEntry<'_, ConstantRow> {
        self.entry(table::CONSTANT, &self.by_parent, &self.constants, parent)
    }
}

impl ManagedParam {
    /// `In`.
    pub const fn is_in(&self) -> bool {
        self.flags & param_attributes::IN != 0
    }

    /// `Out`.
    pub const fn is_out(&self) -> bool {
        self.flags & param_attributes::OUT != 0
    }

    /// `Optional`.
    pub const fn is_optional(&self) -> bool {
        self.flags & param_attributes::OPTIONAL != 0
    }

    /// `HasDefault`.
    pub const fn has_default(&self) -> bool {
        self.flags & param_attributes::HAS_DEFAULT != 0
    }

    /// `HasFieldMarshal`.
    pub const fn has_field_marshal(&self) -> bool {
        self.flags & param_attributes::HAS_FIELD_MARSHAL != 0
    }

    /// Sequence 0: the row describes the return value, not a parameter.
    pub const fn is_return(&self) -> bool {
        self.sequence == 0
    }
}

/// A type's layout kind (`TypeAttributes.LayoutMask`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LayoutKind {
    /// `AutoLayout`.
    Auto,
    /// `SequentialLayout`.
    Sequential,
    /// `ExplicitLayout`: every instance field has a `FieldLayout` row.
    Explicit,
    /// Both bits (0x18), which ECMA-335 does not define.
    Invalid,
}

impl ManagedType {
    /// Its layout kind.
    pub const fn layout_kind(&self) -> LayoutKind {
        match self.flags & type_layout::MASK {
            type_layout::AUTO => LayoutKind::Auto,
            type_layout::SEQUENTIAL => LayoutKind::Sequential,
            type_layout::EXPLICIT => LayoutKind::Explicit,
            _ => LayoutKind::Invalid,
        }
    }
}

/// The interop tables of the managed image in `file`: `Ok(None)` for a
/// native image, as [`super::read_managed_image`] answers. The metadata is
/// located and its header read and refused as that function does it.
pub fn read_interop(file: &[u8], limits: &ClrReadLimits) -> Result<Option<InteropTables>> {
    let Some(header) = read_clr_header_typed(file)? else {
        return Ok(None);
    };
    let view = FileView::parse(file)?;
    read_clr_interop(header.metadata_root(&view)?, limits).map(Some)
}

/// The interop tables of the metadata at `root` (see
/// [`super::read_clr_metadata`]).
pub fn read_clr_interop(root: &[u8], limits: &ClrReadLimits) -> Result<InteropTables> {
    let (mut reader, _) = open_root(root, limits.total_rows)?;
    reader.interop()
}

/// The index of `keys` (`(key, raw cell, usable)` per row, in table
/// order): sorted by key; a key two rows name withheld and recorded, a row
/// already withheld (`usable` false) left out, and whether the raw cells
/// ascend.
fn index(
    table: u8,
    keys: Vec<(Token, u32, bool)>,
    departures: &mut Vec<InteropDeparture>,
    withheld: &mut Vec<((u8, Token), u32)>,
) -> Vec<(Token, u32)> {
    if keys.windows(2).any(|w| w[1].1 <= w[0].1) {
        departures.push(InteropDeparture::NotSorted { table });
    }
    let mut all: Vec<(Token, u32)> = keys
        .iter()
        .enumerate()
        .map(|(at, &(key, _, _))| (key, at as u32))
        .collect();
    all.sort_unstable();
    let mut index = Vec::with_capacity(all.len());
    for run in all.chunk_by(|a, b| a.0 == b.0) {
        let key = run[0].0;
        if run.len() > 1 {
            withheld.push(((table, key), departures.len() as u32));
            departures.push(InteropDeparture::DuplicateKey {
                table,
                key,
                rows: run.len() as u32,
            });
        } else if keys[run[0].1 as usize].2 {
            index.push(run[0]);
        }
    }
    index
}

/// One `PE0133` entry per table with withheld keys.
fn withheld_diagnostics(
    departures: &[InteropDeparture],
    withheld: &[((u8, Token), u32)],
) -> Diagnostics {
    let mut out = Diagnostics::new();
    for run in withheld.chunk_by(|a, b| a.0.0 == b.0.0) {
        let table = run[0].0.0;
        // Keys, not records: a key both out of range and named twice has two
        // records and is one withheld key (fix round 2, re-review n1).
        let keys = run.chunk_by(|a, b| a.0 == b.0).count();
        out.push(Refusal::degraded(
            "directory 14 (COM_DESCRIPTOR) metadata",
            format!(
                "{} (0x{table:02X}) entries withheld from their lookup: {} (the first: {}); every other row is read",
                table_name(table),
                keys,
                departures[run[0].1 as usize]
            ),
            diagnostics::CLR_INTEROP_ENTRY_WITHHELD,
        ));
    }
    out
}

impl Reader<'_> {
    fn interop(&mut self) -> Result<InteropTables> {
        use table as t;
        let mut departures = Vec::new();
        let mut withheld = Vec::new();

        let mut module_refs = Vec::with_capacity(self.tables.rows(t::MODULE_REF) as usize);
        for rid in 1..=self.tables.rows(t::MODULE_REF) {
            let token = Token::new(t::MODULE_REF, rid);
            // A name past the heap costs the imports from this module, not
            // the read (task FUZZ fix round 1): the standing rule.
            let (name, name_not_in_heap) = match self.string(t::MODULE_REF, rid, 0) {
                Ok(name) => (name, None),
                Err(ClrMetadataError::StringOffsetOutsideHeap { offset, .. }) => {
                    departures
                        .push(InteropDeparture::ModuleRefNameNotInHeap { row: token, offset });
                    (String::new(), Some(offset))
                }
                Err(other) => return Err(other),
            };
            module_refs.push(ModuleRefRow {
                token,
                name,
                name_not_in_heap,
            });
        }

        let rows = self.tables.rows(t::IMPL_MAP);
        let module_rows = module_refs.len() as u32;
        let mut impl_maps = Vec::with_capacity(rows as usize);
        let mut keys = Vec::with_capacity(rows as usize);
        for rid in 1..=rows {
            let token = Token::new(t::IMPL_MAP, rid);
            let member = self
                .tables
                .coded(t::IMPL_MAP, rid, 1, Coded::MemberForwarded)?;
            let module = self.tables.cell(t::IMPL_MAP, rid, 3)?;
            // An import scope past the `ModuleRef` table names no module
            // (task FUZZ): the entry is withheld, as SRM's
            // `GetModuleReference` of it throws. 0 is the nil scope, which
            // both readers answer as no module.
            let mut usable = module <= module_rows;
            if !usable {
                withheld.push(((t::IMPL_MAP, member), departures.len() as u32));
                departures.push(InteropDeparture::ImportScopeOutOfRange {
                    row: token,
                    module,
                    module_refs: module_rows,
                });
            } else if module != 0 && module_refs[module as usize - 1].name_not_in_heap.is_some() {
                usable = false;
                withheld.push(((t::IMPL_MAP, member), departures.len() as u32));
                departures.push(InteropDeparture::ImportModuleNameNotInHeap {
                    row: token,
                    module: Token::new(t::MODULE_REF, module),
                });
            }
            // An import name past the heap costs that import, not the read
            // (task FUZZ): the standing rule of this module's doc.
            let import_name = match self.string(t::IMPL_MAP, rid, 2) {
                Ok(name) => name,
                Err(ClrMetadataError::StringOffsetOutsideHeap { offset, .. }) => {
                    if usable {
                        withheld.push(((t::IMPL_MAP, member), departures.len() as u32));
                    }
                    usable = false;
                    departures.push(InteropDeparture::ImportNameNotInHeap { row: token, offset });
                    String::new()
                }
                Err(other) => return Err(other),
            };
            keys.push((member, self.tables.cell(t::IMPL_MAP, rid, 1)?, usable));
            impl_maps.push(ImplMapRow {
                token,
                flags: self.tables.cell(t::IMPL_MAP, rid, 0)? as u16,
                member,
                import_name,
                module: Token::new(t::MODULE_REF, module),
            });
        }
        let by_member = index(t::IMPL_MAP, keys, &mut departures, &mut withheld);

        let rows = self.tables.rows(t::CLASS_LAYOUT);
        let mut class_layouts = Vec::with_capacity(rows as usize);
        let mut keys = Vec::with_capacity(rows as usize);
        for rid in 1..=rows {
            let token = Token::new(t::CLASS_LAYOUT, rid);
            let packing_size = self.tables.cell(t::CLASS_LAYOUT, rid, 0)? as u16;
            let class_size = self.tables.cell(t::CLASS_LAYOUT, rid, 1)?;
            if packing_size > 128 || (packing_size != 0 && !packing_size.is_power_of_two()) {
                departures.push(InteropDeparture::PackingSize {
                    row: token,
                    value: packing_size,
                });
            }
            let parent_row = self.tables.cell(t::CLASS_LAYOUT, rid, 2)?;
            let parent = Token::new(t::TYPE_DEF, parent_row);
            let usable = class_size <= i32::MAX as u32;
            if !usable {
                withheld.push(((t::CLASS_LAYOUT, parent), departures.len() as u32));
                departures.push(InteropDeparture::ValueOutOfRange {
                    row: token,
                    column: "ClassSize",
                    value: class_size,
                });
            }
            keys.push((parent, parent_row, usable));
            class_layouts.push(ClassLayoutRow {
                token,
                packing_size,
                class_size,
                parent,
            });
        }
        let by_type = index(t::CLASS_LAYOUT, keys, &mut departures, &mut withheld);

        let rows = self.tables.rows(t::FIELD_LAYOUT);
        let mut field_layouts = Vec::with_capacity(rows as usize);
        let mut keys = Vec::with_capacity(rows as usize);
        for rid in 1..=rows {
            let token = Token::new(t::FIELD_LAYOUT, rid);
            let offset = self.tables.cell(t::FIELD_LAYOUT, rid, 0)?;
            let field_row = self.tables.cell(t::FIELD_LAYOUT, rid, 1)?;
            let field = Token::new(t::FIELD, field_row);
            let usable = offset <= i32::MAX as u32;
            if !usable {
                withheld.push(((t::FIELD_LAYOUT, field), departures.len() as u32));
                departures.push(InteropDeparture::ValueOutOfRange {
                    row: token,
                    column: "Offset",
                    value: offset,
                });
            }
            keys.push((field, field_row, usable));
            field_layouts.push(FieldLayoutRow {
                token,
                offset,
                field,
            });
        }
        let by_field = index(t::FIELD_LAYOUT, keys, &mut departures, &mut withheld);

        let rows = self.tables.rows(t::CONSTANT);
        let mut constants = Vec::with_capacity(rows as usize);
        let mut keys = Vec::with_capacity(rows as usize);
        for rid in 1..=rows {
            let token = Token::new(t::CONSTANT, rid);
            let type_and_pad = self.tables.cell(t::CONSTANT, rid, 0)?;
            let padding = (type_and_pad >> 8) as u8;
            if padding != 0 {
                departures.push(InteropDeparture::ConstantPadding {
                    row: token,
                    byte: padding,
                });
            }
            let parent = self.tables.coded(t::CONSTANT, rid, 1, Coded::HasConstant)?;
            keys.push((parent, self.tables.cell(t::CONSTANT, rid, 1)?, true));
            // A value the heap does not hold costs that value, not the read
            // (task FUZZ): the lookup still answers the row, as SRM's does.
            let (value, value_not_in_heap) = match self.blob(t::CONSTANT, rid, 2) {
                Ok(value) => (value, None),
                Err(
                    ClrMetadataError::BlobOffsetOutsideHeap { offset, .. }
                    | ClrMetadataError::BlobMalformed { offset },
                ) => {
                    departures
                        .push(InteropDeparture::ConstantValueNotInHeap { row: token, offset });
                    (Vec::new(), Some(offset))
                }
                Err(other) => return Err(other),
            };
            constants.push(ConstantRow {
                token,
                type_code: type_and_pad as u8,
                padding,
                parent,
                value,
                value_not_in_heap,
            });
        }
        let by_parent = index(t::CONSTANT, keys, &mut departures, &mut withheld);
        // Stable: a key withheld twice (a value out of range, and named by
        // two rows) answers with the first reason found.
        withheld.sort_by_key(|&(key, _)| key);
        let diagnostics = withheld_diagnostics(&departures, &withheld);

        Ok(InteropTables {
            module_refs,
            impl_maps,
            class_layouts,
            field_layouts,
            constants,
            departures,
            diagnostics,
            withheld,
            by_member,
            by_type,
            by_field,
            by_parent,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(flags: u16) -> ImplMapRow {
        ImplMapRow {
            token: Token::new(table::IMPL_MAP, 1),
            flags,
            member: Token::new(table::METHOD_DEF, 1),
            import_name: String::new(),
            module: Token::new(table::MODULE_REF, 1),
        }
    }

    /// Each bit field of `PInvokeAttributes` at its own position (the
    /// host oracle holds them to SRM's `MethodImportAttributes` on every
    /// P/Invoke it compares; this pins each value).
    #[test]
    fn every_pinvoke_bit_field_reads_from_its_own_bits() {
        assert!(row(0x0001).exact_spelling());
        assert!(!row(0x0002).exact_spelling());
        assert_eq!(row(0x0000).char_set(), CharSet::NotSpec);
        assert_eq!(row(0x0002).char_set(), CharSet::Ansi);
        assert_eq!(row(0x0004).char_set(), CharSet::Unicode);
        assert_eq!(row(0x0006).char_set(), CharSet::Auto);
        assert_eq!(row(0x0010).best_fit(), MappingSwitch::Enabled);
        assert_eq!(row(0x0020).best_fit(), MappingSwitch::Disabled);
        assert_eq!(row(0x0030).best_fit(), MappingSwitch::Both);
        assert_eq!(row(0x1000).throw_on_unmappable(), MappingSwitch::Enabled);
        assert_eq!(row(0x2000).throw_on_unmappable(), MappingSwitch::Disabled);
        assert!(row(0x0040).supports_last_error());
        assert!(!row(0x0080).supports_last_error());
        assert_eq!(row(0x0100).calling_convention(), PInvokeCallConv::Winapi);
        assert_eq!(row(0x0200).calling_convention(), PInvokeCallConv::Cdecl);
        assert_eq!(row(0x0300).calling_convention(), PInvokeCallConv::Stdcall);
        assert_eq!(row(0x0400).calling_convention(), PInvokeCallConv::Thiscall);
        assert_eq!(row(0x0500).calling_convention(), PInvokeCallConv::Fastcall);
        assert_eq!(row(0x0700).calling_convention(), PInvokeCallConv::Other(7));
        assert_eq!(row(0).calling_convention(), PInvokeCallConv::Unspecified);
    }

    #[test]
    fn the_default_limits_are_the_image_readers_budget() {
        assert_eq!(ClrReadLimits::default().total_rows(), MAX_CLR_TOTAL_ROWS);
        assert_eq!(ClrReadLimits::new().with_total_rows(5).total_rows(), 5);
    }

    #[test]
    fn a_duplicate_key_is_withheld_and_an_unsorted_table_recorded() {
        let key = |rid| Token::new(table::TYPE_DEF, rid);
        let mut departures = Vec::new();
        let mut withheld = Vec::new();
        let index_of = index(
            table::CLASS_LAYOUT,
            vec![(key(3), 3, true), (key(1), 1, true)],
            &mut departures,
            &mut withheld,
        );
        assert_eq!(index_of, vec![(key(1), 1), (key(3), 0)]);
        assert_eq!(
            departures,
            vec![InteropDeparture::NotSorted {
                table: table::CLASS_LAYOUT
            }]
        );
        assert!(withheld.is_empty());
        let mut departures = Vec::new();
        let index_of = index(
            table::CLASS_LAYOUT,
            vec![
                (key(1), 1, true),
                (key(1), 1, true),
                (key(2), 2, true),
                (key(4), 4, false),
            ],
            &mut departures,
            &mut withheld,
        );
        // Key 1 withheld (named), key 2 kept, key 4 left out (withheld by
        // its caller before).
        assert_eq!(index_of, vec![(key(2), 2)]);
        assert_eq!(
            departures[1],
            InteropDeparture::DuplicateKey {
                table: table::CLASS_LAYOUT,
                key: key(1),
                rows: 2
            }
        );
        assert_eq!(withheld, vec![((table::CLASS_LAYOUT, key(1)), 1)]);
    }
}
