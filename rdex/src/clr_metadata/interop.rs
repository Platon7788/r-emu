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
//! * **Two rows for one key are refused** ([`ClrMetadataError::InteropKeyDuplicate`]);
//!   SRM's binary search answers one of them.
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
};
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
    /// `Name`: the module's file name, as the file spells it.
    pub name: String,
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
    /// `ClassSize`, at most `i32::MAX` (above it the read is refused).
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
    /// `Offset`, in bytes from the start of the instance, at most
    /// `i32::MAX` (above it the read is refused).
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
    /// `Value`: the blob.
    pub value: Vec<u8>,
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
    /// ([`ClrMetadataError::RowsBudget`]) when its tables declare more.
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

impl InteropTables {
    /// The `ImplMap` row of `method` (a `MethodDef` token), if it has one.
    pub fn import_of(&self, method: Token) -> Option<&ImplMapRow> {
        find(&self.by_member, method).map(|at| &self.impl_maps[at])
    }

    /// The `ModuleRef` row a token names, if it is one of this module's.
    pub fn module_ref(&self, token: Token) -> Option<&ModuleRefRow> {
        if token.table() != table::MODULE_REF || token.is_nil() {
            return None;
        }
        self.module_refs.get(token.rid() as usize - 1)
    }

    /// The `ClassLayout` row of `ty` (a `TypeDef` token), if it has one.
    pub fn layout_of(&self, ty: Token) -> Option<&ClassLayoutRow> {
        find(&self.by_type, ty).map(|at| &self.class_layouts[at])
    }

    /// The `FieldLayout` row of `field` (a `Field` token), if it has one.
    pub fn offset_of(&self, field: Token) -> Option<&FieldLayoutRow> {
        find(&self.by_field, field).map(|at| &self.field_layouts[at])
    }

    /// The `Constant` row of `parent` (a `Field`, `Param` or `Property`
    /// token), if it has one.
    pub fn constant_of(&self, parent: Token) -> Option<&ConstantRow> {
        find(&self.by_parent, parent).map(|at| &self.constants[at])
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

/// The index of `keys` (`(key, raw cell)` per row, in table order): sorted
/// by key, a duplicate refused, and whether the raw cells ascend.
fn index(
    table: u8,
    keys: Vec<(Token, u32)>,
    departures: &mut Vec<InteropDeparture>,
) -> Result<Vec<(Token, u32)>> {
    if keys.windows(2).any(|w| w[1].1 <= w[0].1) {
        departures.push(InteropDeparture::NotSorted { table });
    }
    let mut index: Vec<(Token, u32)> = keys
        .iter()
        .enumerate()
        .map(|(at, &(key, _))| (key, at as u32))
        .collect();
    index.sort_unstable();
    if let Some(w) = index.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(ClrMetadataError::InteropKeyDuplicate { table, key: w[0].0 });
    }
    Ok(index)
}

impl Reader<'_> {
    fn interop(&mut self) -> Result<InteropTables> {
        use table as t;
        let mut departures = Vec::new();

        let mut module_refs = Vec::with_capacity(self.tables.rows(t::MODULE_REF) as usize);
        for rid in 1..=self.tables.rows(t::MODULE_REF) {
            module_refs.push(ModuleRefRow {
                token: Token::new(t::MODULE_REF, rid),
                name: self.string(t::MODULE_REF, rid, 0)?,
            });
        }

        let rows = self.tables.rows(t::IMPL_MAP);
        let mut impl_maps = Vec::with_capacity(rows as usize);
        let mut keys = Vec::with_capacity(rows as usize);
        for rid in 1..=rows {
            let member = self
                .tables
                .coded(t::IMPL_MAP, rid, 1, Coded::MemberForwarded)?;
            keys.push((member, self.tables.cell(t::IMPL_MAP, rid, 1)?));
            let module = self.tables.cell(t::IMPL_MAP, rid, 3)?;
            impl_maps.push(ImplMapRow {
                token: Token::new(t::IMPL_MAP, rid),
                flags: self.tables.cell(t::IMPL_MAP, rid, 0)? as u16,
                member,
                import_name: self.string(t::IMPL_MAP, rid, 2)?,
                module: Token::new(t::MODULE_REF, module),
            });
        }
        let by_member = index(t::IMPL_MAP, keys, &mut departures)?;

        let rows = self.tables.rows(t::CLASS_LAYOUT);
        let mut class_layouts = Vec::with_capacity(rows as usize);
        let mut keys = Vec::with_capacity(rows as usize);
        for rid in 1..=rows {
            let token = Token::new(t::CLASS_LAYOUT, rid);
            let packing_size = self.tables.cell(t::CLASS_LAYOUT, rid, 0)? as u16;
            let class_size = self.tables.cell(t::CLASS_LAYOUT, rid, 1)?;
            if class_size > i32::MAX as u32 {
                return Err(ClrMetadataError::LayoutValueOutOfRange {
                    row: token,
                    column: "ClassSize",
                    value: class_size,
                });
            }
            if packing_size > 128 || (packing_size != 0 && !packing_size.is_power_of_two()) {
                departures.push(InteropDeparture::PackingSize {
                    row: token,
                    value: packing_size,
                });
            }
            let parent_row = self.tables.cell(t::CLASS_LAYOUT, rid, 2)?;
            let parent = Token::new(t::TYPE_DEF, parent_row);
            keys.push((parent, parent_row));
            class_layouts.push(ClassLayoutRow {
                token,
                packing_size,
                class_size,
                parent,
            });
        }
        let by_type = index(t::CLASS_LAYOUT, keys, &mut departures)?;

        let rows = self.tables.rows(t::FIELD_LAYOUT);
        let mut field_layouts = Vec::with_capacity(rows as usize);
        let mut keys = Vec::with_capacity(rows as usize);
        for rid in 1..=rows {
            let token = Token::new(t::FIELD_LAYOUT, rid);
            let offset = self.tables.cell(t::FIELD_LAYOUT, rid, 0)?;
            if offset > i32::MAX as u32 {
                return Err(ClrMetadataError::LayoutValueOutOfRange {
                    row: token,
                    column: "Offset",
                    value: offset,
                });
            }
            let field_row = self.tables.cell(t::FIELD_LAYOUT, rid, 1)?;
            let field = Token::new(t::FIELD, field_row);
            keys.push((field, field_row));
            field_layouts.push(FieldLayoutRow {
                token,
                offset,
                field,
            });
        }
        let by_field = index(t::FIELD_LAYOUT, keys, &mut departures)?;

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
            keys.push((parent, self.tables.cell(t::CONSTANT, rid, 1)?));
            constants.push(ConstantRow {
                token,
                type_code: type_and_pad as u8,
                padding,
                parent,
                value: self.blob(t::CONSTANT, rid, 2)?,
            });
        }
        let by_parent = index(t::CONSTANT, keys, &mut departures)?;

        Ok(InteropTables {
            module_refs,
            impl_maps,
            class_layouts,
            field_layouts,
            constants,
            departures,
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
    fn a_duplicate_key_is_refused_and_an_unsorted_table_recorded() {
        let key = |rid| Token::new(table::TYPE_DEF, rid);
        let mut departures = Vec::new();
        let index_of = index(
            table::CLASS_LAYOUT,
            vec![(key(3), 3), (key(1), 1)],
            &mut departures,
        )
        .expect("no duplicate");
        assert_eq!(index_of, vec![(key(1), 1), (key(3), 0)]);
        assert_eq!(
            departures,
            vec![InteropDeparture::NotSorted {
                table: table::CLASS_LAYOUT
            }]
        );
        let error = index(
            table::CLASS_LAYOUT,
            vec![(key(1), 1), (key(1), 1)],
            &mut Vec::new(),
        )
        .expect_err("a duplicate");
        assert_eq!(
            error,
            ClrMetadataError::InteropKeyDuplicate {
                table: table::CLASS_LAYOUT,
                key: key(1)
            }
        );
    }
}
