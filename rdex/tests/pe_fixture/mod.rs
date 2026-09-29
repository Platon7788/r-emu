//! The smallest PE that can prove a loader ran something.
//!
//! `pe_image_test.rs` already has a builder, and it is the right one for what it
//! does: corrupt one header field at a time and check the refusal. This is a
//! different job — build a *well-formed* image with an import directory, at
//! either width, whose section RVAs are fixed constants so that the machine code
//! in it can be hand-assembled against them before the file exists.
//!
//! Everything here is deliberately fixed rather than computed: `.text` is always
//! at [`TEXT_RVA`], the import data always at [`RDATA_RVA`], and so on. A
//! fixture whose layout moved would make every hand-written `call [rip+disp32]`
//! in the tests wrong in a way that looks like an emulator bug.
//!
//! Shared by `pe_process_test.rs` and `pe_imports_test.rs`, which is why it is
//! a directory module rather than a second copy.

#![allow(dead_code)]

/// Section alignment: remu64's page size, the smallest `PeImage` accepts.
pub const SECTION_ALIGNMENT: u32 = 0x1000;
/// File alignment, as MSVC emits it.
pub const FILE_ALIGNMENT: u32 = 0x200;
/// Where the headers stop.
pub const SIZE_OF_HEADERS: u32 = 0x400;

/// Where executable code goes in every fixture below.
pub const TEXT_RVA: u32 = 0x1000;
/// Where the import directory, its thunk tables and its strings go.
pub const RDATA_RVA: u32 = 0x2000;
/// Where a writable global goes — the one a base relocation moves.
pub const DATA_RVA: u32 = 0x3000;
/// Where the relocation block goes.
pub const RELOC_RVA: u32 = 0x4000;
/// Where the exception directory (`.pdata`) goes: the relocation block's
/// page, because no fixture carries both and [`SIZE_OF_IMAGE`] is a number
/// other tests' messages quote. A fixture that did ask for both would be
/// refused by `PeImage`'s overlapping-section check, by name, rather than
/// have one table silently land on the other.
pub const PDATA_RVA: u32 = RELOC_RVA;
/// Where the load configuration directory goes: `.rdata`'s page, which is
/// where a linker puts `_load_config_used`. A fixture that carries a load
/// config carries no import directory — both would be a `.rdata` at the same
/// RVA, and `PeImage`'s overlapping-section check refuses that by name rather
/// than letting one table land on the other.
pub const LOAD_CONFIG_RVA: u32 = RDATA_RVA;
/// Where the resource directory (`.rsrc`) goes: the writable global's page,
/// for the reason [`PDATA_RVA`] shares the relocation block's — no fixture
/// carries both, [`SIZE_OF_IMAGE`] is quoted elsewhere, and a fixture that
/// did ask for both would be refused by `PeImage`'s overlapping-section check
/// by name.
pub const RSRC_RVA: u32 = DATA_RVA;
/// One past the last section.
pub const SIZE_OF_IMAGE: u32 = 0x5000;

/// The preferred base of every 64-bit fixture. A typical MSVC `/DYNAMICBASE`
/// EXE base, so it looks like something an analyst would recognise.
pub const PREFERRED_BASE_64: u64 = 0x0001_4000_0000;
/// The preferred base of every 32-bit fixture.
pub const PREFERRED_BASE_32: u64 = 0x1000_0000;

pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
pub const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
pub const IMAGE_REL_BASED_DIR64: u16 = 10;

pub const DIRECTORY_EXPORT: usize = 0;
pub const DIRECTORY_IMPORT: usize = 1;
pub const DIRECTORY_RESOURCE: usize = 2;
pub const DIRECTORY_EXCEPTION: usize = 3;
pub const DIRECTORY_SECURITY: usize = 4;
pub const DIRECTORY_BASERELOC: usize = 5;
pub const DIRECTORY_DEBUG: usize = 6;
pub const DIRECTORY_LOAD_CONFIG: usize = 10;
pub const DIRECTORY_IAT: usize = 12;
pub const DIRECTORY_DELAY_IMPORT: usize = 13;

/// `IMAGE_DELAYLOAD_DESCRIPTOR.Attributes` bit 0: every field is an RVA.
pub const IMAGE_DELAYLOAD_RVA_BASED: u32 = 1;

pub const MACHINE_AMD64: u16 = 0x8664;
pub const MACHINE_I386: u16 = 0x14c;

/// What one import names.
#[derive(Clone, Debug)]
pub enum Wanted {
    /// Imported by name.
    Name(&'static str),
    /// Imported by ordinal, which carries no name at all.
    Ordinal(u16),
}

/// One library and everything the image imports from it.
#[derive(Clone, Debug)]
pub struct Library {
    pub name: &'static str,
    pub wants: Vec<Wanted>,
}

impl Library {
    pub fn new(name: &'static str, wants: &[Wanted]) -> Self {
        Library {
            name,
            wants: wants.to_vec(),
        }
    }
}

/// A laid-out import directory: the bytes, where the directory starts, and
/// which RVA each import's IAT slot landed at.
///
/// The IAT RVAs are the whole reason this is a separate step. Code that calls an
/// import does it with `call qword ptr [rip+disp32]`, and the displacement has
/// to be computed against the slot's RVA — which means the import layout has to
/// exist before the code does, and both before the file does.
pub struct ImportBlob {
    /// RVA the blob is placed at.
    pub rva: u32,
    /// RVA of the descriptor array, which is what data directory 1 points at.
    pub directory_rva: u32,
    /// Size the data directory declares.
    pub directory_size: u32,
    /// How many libraries the descriptor array holds, before its null
    /// terminator.
    pub libraries: usize,
    pub bytes: Vec<u8>,
    /// `(library, what was wanted, IAT slot RVA)` in the order they were asked
    /// for.
    pub slots: Vec<(&'static str, Wanted, u32)>,
    /// RVA of the first import address table, which the builder lays out
    /// directly after the last lookup table.
    pub iat_rva: u32,
    /// Bytes from `iat_rva` to the end of the last IAT's null terminator: what
    /// a linker declares as `IMAGE_DIRECTORY_ENTRY_IAT`.
    pub iat_size: u32,
}

impl ImportBlob {
    /// The IAT slot RVA of the named import.
    pub fn slot_of(&self, name: &str) -> u32 {
        self.slots
            .iter()
            .find(|(_, wanted, _)| matches!(wanted, Wanted::Name(n) if *n == name))
            .map(|(_, _, rva)| *rva)
            .unwrap_or_else(|| panic!("this fixture does not import `{name}`"))
    }

    /// The same blob with every descriptor's `OriginalFirstThunk` nulled, so the
    /// names can only be read out of `FirstThunk`.
    ///
    /// Several linkers emit this, and every hand-built image does, so the
    /// fallback is a common shape rather than a corner.
    pub fn without_lookup_tables(&self) -> ImportBlob {
        let mut bytes = self.bytes.clone();
        for index in 0..self.libraries {
            let at = index * 20;
            bytes[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        }
        ImportBlob {
            rva: self.rva,
            directory_rva: self.directory_rva,
            directory_size: self.directory_size,
            libraries: self.libraries,
            bytes,
            slots: self.slots.clone(),
            iat_rva: self.iat_rva,
            iat_size: self.iat_size,
        }
    }

    /// RVA of the first import lookup table, which the fixture places
    /// immediately after the descriptor array.
    pub fn lookup_table_rva(&self) -> u32 {
        self.rva + 20 * (self.libraries as u32 + 1)
    }

    /// The IAT slot RVA of the import of `library` by ordinal `ordinal`.
    pub fn ordinal_slot_of(&self, library: &str, ordinal: u16) -> u32 {
        self.slots
            .iter()
            .find(|(lib, wanted, _)| {
                *lib == library && matches!(wanted, Wanted::Ordinal(n) if *n == ordinal)
            })
            .map(|(_, _, rva)| *rva)
            .unwrap_or_else(|| panic!("this fixture does not import {library}#{ordinal}"))
    }
}

/// Lay out an import directory at `rva`, with `thunk_bytes`-wide thunks.
///
/// The order is descriptors, then one import lookup table and one import
/// address table per library, then the hint/name entries, then the library name
/// strings — which is roughly what a linker emits and, more to the point, keeps
/// every forward reference resolvable in one pass because the sizes of the
/// earlier parts are known from the counts alone.
///
/// **Both thunk tables are written**, `OriginalFirstThunk` and `FirstThunk`,
/// with identical contents. That is what a linked image looks like before the
/// loader touches it, and it is what makes "the names come out of one table and
/// the addresses go into the other" observable: after binding, the two disagree,
/// and a binder that wrote to the wrong one leaves them agreeing.
pub fn build_import_blob(rva: u32, thunk_bytes: u32, libraries: &[Library]) -> ImportBlob {
    let descriptor_size = 20u32;
    let descriptors_len = descriptor_size * (libraries.len() as u32 + 1);

    // Every thunk list is null-terminated, so a library with n imports needs
    // n + 1 entries in each of its two tables.
    let mut cursor = rva + descriptors_len;
    let mut ilt_rvas = Vec::new();
    let mut iat_rvas = Vec::new();
    for library in libraries {
        let entries = library.wants.len() as u32 + 1;
        ilt_rvas.push(cursor);
        cursor += entries * thunk_bytes;
    }
    let iat_start = cursor;
    for library in libraries {
        let entries = library.wants.len() as u32 + 1;
        iat_rvas.push(cursor);
        cursor += entries * thunk_bytes;
    }
    let iat_size = cursor - iat_start;

    // The hint/name entries: a u16 hint, the name, a NUL, padded to even.
    let mut hint_name_rvas: Vec<Vec<u32>> = Vec::new();
    let mut hint_name_bytes = Vec::new();
    let hint_name_base = cursor;
    for library in libraries {
        let mut per_library = Vec::new();
        for wanted in &library.wants {
            match wanted {
                Wanted::Ordinal(_) => per_library.push(0),
                Wanted::Name(name) => {
                    per_library.push(hint_name_base + hint_name_bytes.len() as u32);
                    hint_name_bytes.extend_from_slice(&0u16.to_le_bytes());
                    hint_name_bytes.extend_from_slice(name.as_bytes());
                    hint_name_bytes.push(0);
                    if !hint_name_bytes.len().is_multiple_of(2) {
                        hint_name_bytes.push(0);
                    }
                }
            }
        }
        hint_name_rvas.push(per_library);
    }
    cursor += hint_name_bytes.len() as u32;

    // The library name strings.
    let mut library_name_rvas = Vec::new();
    let mut library_name_bytes = Vec::new();
    let library_name_base = cursor;
    for library in libraries {
        library_name_rvas.push(library_name_base + library_name_bytes.len() as u32);
        library_name_bytes.extend_from_slice(library.name.as_bytes());
        library_name_bytes.push(0);
    }
    cursor += library_name_bytes.len() as u32;

    let total = (cursor - rva) as usize;
    let mut bytes = vec![0u8; total];
    let put = |bytes: &mut Vec<u8>, at: u32, value: &[u8]| {
        let at = (at - rva) as usize;
        bytes[at..at + value.len()].copy_from_slice(value);
    };

    for index in 0..libraries.len() {
        let descriptor = rva + descriptor_size * index as u32;
        put(&mut bytes, descriptor, &ilt_rvas[index].to_le_bytes());
        // TimeDateStamp and ForwarderChain stay zero: a non-zero TimeDateStamp
        // is what marks an image as *bound*, and a bound image is precisely the
        // thing this loader must ignore and rewrite.
        put(
            &mut bytes,
            descriptor + 12,
            &library_name_rvas[index].to_le_bytes(),
        );
        put(&mut bytes, descriptor + 16, &iat_rvas[index].to_le_bytes());
    }

    let ordinal_flag: u64 = if thunk_bytes == 8 { 1 << 63 } else { 1 << 31 };
    let mut slots = Vec::new();
    for (index, library) in libraries.iter().enumerate() {
        for (entry, wanted) in library.wants.iter().enumerate() {
            let value: u64 = match wanted {
                Wanted::Ordinal(ordinal) => ordinal_flag | u64::from(*ordinal),
                Wanted::Name(_) => u64::from(hint_name_rvas[index][entry]),
            };
            let encoded = value.to_le_bytes();
            let offset = entry as u32 * thunk_bytes;
            let slice = &encoded[..thunk_bytes as usize];
            put(&mut bytes, ilt_rvas[index] + offset, slice);
            put(&mut bytes, iat_rvas[index] + offset, slice);
            slots.push((library.name, wanted.clone(), iat_rvas[index] + offset));
        }
    }

    put(&mut bytes, hint_name_base, &hint_name_bytes);
    put(&mut bytes, library_name_base, &library_name_bytes);

    ImportBlob {
        rva,
        directory_rva: rva,
        directory_size: descriptors_len,
        libraries: libraries.len(),
        bytes,
        slots,
        iat_rva: iat_start,
        iat_size,
    }
}

/// Lay out a delay-load import directory at `rva`, with `thunk_bytes`-wide
/// thunks, in the same [`ImportBlob`] shape as [`build_import_blob`].
///
/// A delay-load descriptor is 32 bytes and RVA-based (`Attributes` bit 0), and
/// unlike an ordinary descriptor it names its *own* IAT and name table by
/// field rather than by position. The order here is descriptors, then one
/// name table and one IAT per library, then the hint/name entries, then the
/// library strings — the same order as the ordinary blob, so a binder that
/// wrote to the wrong table would leave the same fingerprint.
///
/// `ModuleHandleRVA`, `BoundImportAddressTableRVA`,
/// `UnloadInformationTableRVA` and `TimeDateStamp` are left zero: the first is
/// a writable slot the delay helper fills, and the other three are optional.
pub fn build_delay_import_blob(rva: u32, thunk_bytes: u32, libraries: &[Library]) -> ImportBlob {
    let descriptor_size = 32u32;
    let descriptors_len = descriptor_size * (libraries.len() as u32 + 1);

    let mut cursor = rva + descriptors_len;
    let mut int_rvas = Vec::new();
    let mut iat_rvas = Vec::new();
    for library in libraries {
        let entries = library.wants.len() as u32 + 1;
        int_rvas.push(cursor);
        cursor += entries * thunk_bytes;
    }
    let iat_start = cursor;
    for library in libraries {
        let entries = library.wants.len() as u32 + 1;
        iat_rvas.push(cursor);
        cursor += entries * thunk_bytes;
    }
    let iat_size = cursor - iat_start;

    let mut hint_name_rvas: Vec<Vec<u32>> = Vec::new();
    let mut hint_name_bytes = Vec::new();
    let hint_name_base = cursor;
    for library in libraries {
        let mut per_library = Vec::new();
        for wanted in &library.wants {
            match wanted {
                Wanted::Ordinal(_) => per_library.push(0),
                Wanted::Name(name) => {
                    per_library.push(hint_name_base + hint_name_bytes.len() as u32);
                    hint_name_bytes.extend_from_slice(&0u16.to_le_bytes());
                    hint_name_bytes.extend_from_slice(name.as_bytes());
                    hint_name_bytes.push(0);
                    if !hint_name_bytes.len().is_multiple_of(2) {
                        hint_name_bytes.push(0);
                    }
                }
            }
        }
        hint_name_rvas.push(per_library);
    }
    cursor += hint_name_bytes.len() as u32;

    let mut library_name_rvas = Vec::new();
    let mut library_name_bytes = Vec::new();
    let library_name_base = cursor;
    for library in libraries {
        library_name_rvas.push(library_name_base + library_name_bytes.len() as u32);
        library_name_bytes.extend_from_slice(library.name.as_bytes());
        library_name_bytes.push(0);
    }
    cursor += library_name_bytes.len() as u32;

    let total = (cursor - rva) as usize;
    let mut bytes = vec![0u8; total];
    let put = |bytes: &mut Vec<u8>, at: u32, value: &[u8]| {
        let at = (at - rva) as usize;
        bytes[at..at + value.len()].copy_from_slice(value);
    };

    for index in 0..libraries.len() {
        let descriptor = rva + descriptor_size * index as u32;
        put(
            &mut bytes,
            descriptor,
            &IMAGE_DELAYLOAD_RVA_BASED.to_le_bytes(),
        );
        put(
            &mut bytes,
            descriptor + 4,
            &library_name_rvas[index].to_le_bytes(),
        );
        put(&mut bytes, descriptor + 12, &iat_rvas[index].to_le_bytes());
        put(&mut bytes, descriptor + 16, &int_rvas[index].to_le_bytes());
    }

    let ordinal_flag: u64 = if thunk_bytes == 8 { 1 << 63 } else { 1 << 31 };
    let mut slots = Vec::new();
    for (index, library) in libraries.iter().enumerate() {
        for (entry, wanted) in library.wants.iter().enumerate() {
            let value: u64 = match wanted {
                Wanted::Ordinal(ordinal) => ordinal_flag | u64::from(*ordinal),
                Wanted::Name(_) => u64::from(hint_name_rvas[index][entry]),
            };
            let encoded = value.to_le_bytes();
            let offset = entry as u32 * thunk_bytes;
            let slice = &encoded[..thunk_bytes as usize];
            put(&mut bytes, int_rvas[index] + offset, slice);
            put(&mut bytes, iat_rvas[index] + offset, slice);
            slots.push((library.name, wanted.clone(), iat_rvas[index] + offset));
        }
    }

    put(&mut bytes, hint_name_base, &hint_name_bytes);
    put(&mut bytes, library_name_base, &library_name_bytes);

    ImportBlob {
        rva,
        directory_rva: rva,
        directory_size: descriptors_len,
        libraries: libraries.len(),
        bytes,
        slots,
        iat_rva: iat_start,
        iat_size,
    }
}

/// Lay out an attribute certificate table: one `WIN_CERTIFICATE` per entry,
/// `(revision, type, body)`, each header `dwLength = 8 + body.len()`, and
/// each entry after the first starting on the next 8-byte boundary — the
/// padding is written as zero and is **not** counted in the previous entry's
/// `dwLength`, which is the rule a reader has to know and the one thing a
/// two-entry table pins that a one-entry table cannot.
///
/// The result is what `IMAGE_DIRECTORY_ENTRY_SECURITY` points at, and its
/// length is what the directory's size declares. A test that wants a
/// malformed table edits the bytes afterwards: `write32(&mut blob, 0, 3)` for
/// a `dwLength` below its own header, or a longer `dwLength` for an entry
/// that runs past the table.
pub fn build_certificate_blob(entries: &[(u16, u16, &[u8])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (index, &(revision, kind, body)) in entries.iter().enumerate() {
        if index > 0 {
            let padded = bytes.len().next_multiple_of(8);
            bytes.resize(padded, 0);
        }
        let length = 8 + body.len() as u32;
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&revision.to_le_bytes());
        bytes.extend_from_slice(&kind.to_le_bytes());
        bytes.extend_from_slice(body);
    }
    bytes
}

/// `WIN_CERT_REVISION_2_0`, what every Authenticode signature carries.
pub const CERT_REVISION_2_0: u16 = 0x200;
/// `WIN_CERT_REVISION_1_0`, the legacy value, here so two entries can differ.
pub const CERT_REVISION_1_0: u16 = 0x100;
/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA`.
pub const CERT_TYPE_PKCS_SIGNED_DATA: u16 = 2;
/// `WIN_CERT_TYPE_X509`.
pub const CERT_TYPE_X509: u16 = 1;

/// Nine bytes: with the 8-byte header the first entry is 17 bytes long, so
/// the second entry starts at 24 — and only at 24 under the format's 8-byte
/// rule. A walk that aligned to 4 would put it at 20, to 2 at 18, and one
/// that did not align at all at 17; 17 is the smallest odd length above the
/// header, so every one of those answers differs from the right one. That
/// gap of seven is the whole point of [`two_entry_certificate_blob`].
pub const FIRST_CERT_BODY: &[u8] = b"first-c-9";
/// Five bytes: the second entry is 13 bytes long.
pub const SECOND_CERT_BODY: &[u8] = b"2nd-c";

/// The two-entry certificate table `pe_certificates_test.rs` reads and
/// `pe_certificates_host_oracle.rs` writes to disk for `imagehlp`: a 17-byte
/// PKCS entry at revision 2.0, seven bytes of padding, and a 13-byte X.509
/// entry at revision 1.0 starting at 24. No shipped System32 image in the
/// census sample carries two entries (measured 2026-09-18: one each, and
/// every one a multiple of 8 long), so this table is the only place the
/// alignment rule is observable, on either side of the comparison.
pub fn two_entry_certificate_blob() -> Vec<u8> {
    let blob = build_certificate_blob(&[
        (
            CERT_REVISION_2_0,
            CERT_TYPE_PKCS_SIGNED_DATA,
            FIRST_CERT_BODY,
        ),
        (CERT_REVISION_1_0, CERT_TYPE_X509, SECOND_CERT_BODY),
    ]);
    assert_eq!(
        blob.len(),
        24 + 8 + SECOND_CERT_BODY.len(),
        "17 bytes of first entry, 7 of padding, 13 of second"
    );
    blob
}

/// Where one fixture export points.
#[derive(Clone, Debug)]
pub enum Exported {
    /// A local RVA.
    Rva(u32),
    /// A forwarder string, `DLL.Name` or `DLL.#ordinal`, as the loader spells it.
    Forward(&'static str),
}

/// An export directory laid out at `rva`.
pub struct ExportBlob {
    pub rva: u32,
    pub directory_rva: u32,
    /// The declared size, which covers the tables and the strings: that is
    /// how a loader tells a forwarder (a string *inside* the directory) from
    /// a local address (anything outside it).
    pub directory_size: u32,
    pub bytes: Vec<u8>,
}

/// Lay out an export directory for `entries` — `(name, target)` in address-table
/// order, ordinal `ordinal_base + index`. A `None` name is an ordinal-only
/// export.
///
/// Order: the 40-byte directory, the address table, the name pointer table,
/// the ordinal table, then the strings (module name, export names, forwarder
/// strings). The declared size is the whole of it, which is what MSVC emits and
/// what makes forwarders detectable.
pub fn build_export_blob(
    rva: u32,
    module_name: &'static str,
    ordinal_base: u32,
    entries: &[(Option<&'static str>, Exported)],
) -> ExportBlob {
    let named: Vec<(usize, &'static str)> = entries
        .iter()
        .enumerate()
        .filter_map(|(index, (name, _))| name.map(|name| (index, name)))
        .collect();
    let functions = entries.len() as u32;
    let names = named.len() as u32;

    let address_table = rva + 40;
    let name_table = address_table + 4 * functions;
    let ordinal_table = name_table + 4 * names;
    let strings_base = ordinal_table + 2 * names;

    let mut strings = Vec::new();
    let string_at = |strings: &mut Vec<u8>, text: &str| -> u32 {
        let at = strings_base + strings.len() as u32;
        strings.extend_from_slice(text.as_bytes());
        strings.push(0);
        at
    };
    let module_name_rva = string_at(&mut strings, module_name);
    let mut address_values = Vec::new();
    for (_, target) in entries {
        address_values.push(match target {
            Exported::Rva(rva) => *rva,
            Exported::Forward(text) => string_at(&mut strings, text),
        });
    }
    let mut name_rvas = Vec::new();
    for (_, name) in &named {
        name_rvas.push(string_at(&mut strings, name));
    }
    let end = strings_base + strings.len() as u32;

    let total = (end - rva) as usize;
    let mut bytes = vec![0u8; total];
    let put = |bytes: &mut Vec<u8>, at: u32, value: &[u8]| {
        let at = (at - rva) as usize;
        bytes[at..at + value.len()].copy_from_slice(value);
    };
    put(&mut bytes, rva + 12, &module_name_rva.to_le_bytes());
    put(&mut bytes, rva + 16, &ordinal_base.to_le_bytes());
    put(&mut bytes, rva + 20, &functions.to_le_bytes());
    put(&mut bytes, rva + 24, &names.to_le_bytes());
    put(&mut bytes, rva + 28, &address_table.to_le_bytes());
    put(&mut bytes, rva + 32, &name_table.to_le_bytes());
    put(&mut bytes, rva + 36, &ordinal_table.to_le_bytes());
    for (index, value) in address_values.iter().enumerate() {
        put(
            &mut bytes,
            address_table + 4 * index as u32,
            &value.to_le_bytes(),
        );
    }
    for (slot, ((index, _), name_rva)) in named.iter().zip(&name_rvas).enumerate() {
        put(
            &mut bytes,
            name_table + 4 * slot as u32,
            &name_rva.to_le_bytes(),
        );
        put(
            &mut bytes,
            ordinal_table + 2 * slot as u32,
            &(*index as u16).to_le_bytes(),
        );
    }
    put(&mut bytes, strings_base, &strings);

    ExportBlob {
        rva,
        directory_rva: rva,
        directory_size: end - rva,
        bytes,
    }
}

/// Where the parts of an export directory go when the caller, not the
/// linker's habit, decides — hardening wave 5, task 8. `Engine.dll` keeps
/// its three tables two megabytes *below* its directory, in another
/// section, and its `Name` is 0; a fixture has to be able to say the same.
#[derive(Clone, Debug)]
pub struct ExportLayout {
    /// Where the 40-byte `IMAGE_EXPORT_DIRECTORY` sits.
    pub directory_rva: u32,
    /// The declared size of the directory. `None` means "the directory
    /// itself plus every string that follows it", the extent a forwarder
    /// has to fall in.
    pub directory_size: Option<u32>,
    /// `Name`: the DLL's own name, or `None` for `Name == 0`.
    pub module_name: Option<&'static str>,
    pub ordinal_base: u32,
    /// `AddressOfFunctions`.
    pub functions_rva: u32,
    /// `AddressOfNames`.
    pub names_rva: u32,
    /// `AddressOfNameOrdinals`.
    pub name_ordinals_rva: u32,
    /// Where the strings (module name, export names, forwarders) are laid
    /// out, one after another.
    pub strings_rva: u32,
}

/// The bytes an [`ExportLayout`] produces: pieces at RVAs, to be placed in
/// whatever sections cover them, plus the directory slot to declare.
#[derive(Clone, Debug)]
pub struct ExportPieces {
    /// `(rva, bytes)`, in no particular order.
    pub pieces: Vec<(u32, Vec<u8>)>,
    pub directory_rva: u32,
    pub directory_size: u32,
    /// `AddressOfNames`, so a test can overwrite one name pointer.
    pub names_rva: u32,
    /// `AddressOfNameOrdinals`, so a test can overwrite one index.
    pub name_ordinals_rva: u32,
    /// `AddressOfFunctions`, so a test can overwrite one entry.
    pub functions_rva: u32,
}

impl ExportPieces {
    /// Overwrite four bytes at `rva`, which must fall inside one piece.
    pub fn put_u32(&mut self, rva: u32, value: u32) {
        self.put(rva, &value.to_le_bytes());
    }

    /// Overwrite two bytes at `rva`, which must fall inside one piece.
    pub fn put_u16(&mut self, rva: u32, value: u16) {
        self.put(rva, &value.to_le_bytes());
    }

    fn put(&mut self, rva: u32, bytes: &[u8]) {
        for (at, piece) in &mut self.pieces {
            let end = *at + piece.len() as u32;
            if *at <= rva && rva + bytes.len() as u32 <= end {
                let offset = (rva - *at) as usize;
                piece[offset..offset + bytes.len()].copy_from_slice(bytes);
                return;
            }
        }
        panic!("RVA {rva:#x} is inside no export piece");
    }

    /// The bytes of every piece that falls inside `[rva, rva + size)`, laid
    /// into a buffer of `size` bytes — one section's data.
    pub fn section_data(&self, rva: u32, size: u32) -> Vec<u8> {
        let mut data = vec![0u8; size as usize];
        for (at, piece) in &self.pieces {
            let end = *at + piece.len() as u32;
            if *at >= rva && end <= rva + size {
                let offset = (*at - rva) as usize;
                data[offset..offset + piece.len()].copy_from_slice(piece);
            } else {
                assert!(
                    end <= rva || *at >= rva + size,
                    "export piece at {at:#x}..{end:#x} straddles the section at {rva:#x}+{size:#x}"
                );
            }
        }
        data
    }
}

/// Lay out an export directory whose tables sit wherever `layout` says —
/// [`build_export_blob`] with the placement in the caller's hands. `entries`
/// are `(name, target)` in address-table order, ordinal `Base + index`; the
/// name pointer table lists the named ones **in the order given**, so a
/// caller that wants it unsorted lists them unsorted.
pub fn export_directory_with(
    layout: &ExportLayout,
    entries: &[(Option<&'static str>, Exported)],
) -> ExportPieces {
    let named: Vec<(usize, &'static str)> = entries
        .iter()
        .enumerate()
        .filter_map(|(index, (name, _))| name.map(|name| (index, name)))
        .collect();
    let functions = entries.len() as u32;
    let names = named.len() as u32;

    let mut strings = Vec::new();
    let string_at = |strings: &mut Vec<u8>, text: &str| -> u32 {
        let at = layout.strings_rva + strings.len() as u32;
        strings.extend_from_slice(text.as_bytes());
        strings.push(0);
        at
    };
    let module_name_rva = layout
        .module_name
        .map_or(0, |name| string_at(&mut strings, name));
    let mut address_values = Vec::new();
    for (_, target) in entries {
        address_values.push(match target {
            Exported::Rva(rva) => *rva,
            Exported::Forward(text) => string_at(&mut strings, text),
        });
    }
    let mut name_rvas = Vec::new();
    for (_, name) in &named {
        name_rvas.push(string_at(&mut strings, name));
    }
    let strings_end = layout.strings_rva + strings.len() as u32;

    let mut directory = vec![0u8; 40];
    write32(&mut directory, 12, module_name_rva);
    write32(&mut directory, 16, layout.ordinal_base);
    write32(&mut directory, 20, functions);
    write32(&mut directory, 24, names);
    write32(&mut directory, 28, layout.functions_rva);
    write32(&mut directory, 32, layout.names_rva);
    write32(&mut directory, 36, layout.name_ordinals_rva);

    let mut function_table = Vec::new();
    for value in &address_values {
        function_table.extend_from_slice(&value.to_le_bytes());
    }
    let mut name_table = Vec::new();
    let mut ordinal_table = Vec::new();
    for ((index, _), name_rva) in named.iter().zip(&name_rvas) {
        name_table.extend_from_slice(&name_rva.to_le_bytes());
        ordinal_table.extend_from_slice(&(*index as u16).to_le_bytes());
    }

    let directory_size = layout.directory_size.unwrap_or_else(|| {
        if strings_end > layout.directory_rva && !strings.is_empty() {
            strings_end - layout.directory_rva
        } else {
            40
        }
    });

    let mut pieces = vec![(layout.directory_rva, directory)];
    if functions > 0 {
        pieces.push((layout.functions_rva, function_table));
    }
    if names > 0 {
        pieces.push((layout.names_rva, name_table));
        pieces.push((layout.name_ordinals_rva, ordinal_table));
    }
    if !strings.is_empty() {
        pieces.push((layout.strings_rva, strings));
    }
    ExportPieces {
        pieces,
        directory_rva: layout.directory_rva,
        directory_size,
        names_rva: layout.names_rva,
        name_ordinals_rva: layout.name_ordinals_rva,
        functions_rva: layout.functions_rva,
    }
}

/// One fixture debug directory entry: `(Type, TimeDateStamp, PointerToRawData,
/// payload)`. A `None` payload writes `SizeOfData = 0` and
/// `AddressOfRawData = 0` — an entry whose data the image does not carry.
pub type DebugSpec<'a> = (u32, u32, u32, Option<&'a [u8]>);

/// A debug directory laid out at `rva`.
pub struct DebugBlob {
    pub rva: u32,
    /// `count * 28`: the entries only, which is what a linker declares.
    pub directory_size: u32,
    /// The entries, then each payload at a four-byte boundary.
    pub bytes: Vec<u8>,
    /// `AddressOfRawData` of each entry, zero for a `None` payload.
    pub payload_rvas: Vec<u32>,
}

/// Lay out an `IMAGE_DEBUG_DIRECTORY` array for `entries` at `rva`, each
/// payload after the array, 4-aligned, with `AddressOfRawData` pointing at
/// it. `Characteristics`, `MajorVersion` and `MinorVersion` are zero, as
/// every linker writes them.
pub fn build_debug_blob(rva: u32, entries: &[DebugSpec<'_>]) -> DebugBlob {
    let directory_size = 28 * entries.len() as u32;
    let mut bytes = vec![0u8; directory_size as usize];
    let mut payload_rvas = Vec::with_capacity(entries.len());
    for (index, &(kind, time_date_stamp, file_offset, payload)) in entries.iter().enumerate() {
        let (payload_rva, size) = match payload {
            Some(payload) => {
                let at = bytes.len().next_multiple_of(4);
                bytes.resize(at, 0);
                bytes.extend_from_slice(payload);
                (rva + at as u32, payload.len() as u32)
            }
            None => (0, 0),
        };
        payload_rvas.push(payload_rva);
        let entry = index * 28;
        write32(&mut bytes, entry + 4, time_date_stamp);
        write32(&mut bytes, entry + 12, kind);
        write32(&mut bytes, entry + 16, size);
        write32(&mut bytes, entry + 20, payload_rva);
        write32(&mut bytes, entry + 24, file_offset);
    }
    DebugBlob {
        rva,
        directory_size,
        bytes,
        payload_rvas,
    }
}

/// An `RSDS` CodeView record: signature, GUID, age, NUL-terminated path.
pub fn rsds_record(guid: [u8; 16], age: u32, path: &str) -> Vec<u8> {
    let mut bytes = b"RSDS".to_vec();
    bytes.extend_from_slice(&guid);
    bytes.extend_from_slice(&age.to_le_bytes());
    bytes.extend_from_slice(path.as_bytes());
    bytes.push(0);
    bytes
}

/// Lay out an exception directory: one 12-byte `RUNTIME_FUNCTION` per entry,
/// `(begin, end, unwind_info)` as three little-endian RVAs, in the order given.
///
/// Deliberately nothing more than that — no sorting, no bounds, no
/// `UNWIND_INFO` behind the third RVA — so a test can build the malformed
/// shapes (an unsorted table, a size that is not a multiple of 12 by pushing
/// a byte onto the result) that a linker never emits and a reader must still
/// refuse.
pub fn build_exception_blob(entries: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(entries.len() * 12);
    for &(begin, end, unwind_info) in entries {
        bytes.extend_from_slice(&begin.to_le_bytes());
        bytes.extend_from_slice(&end.to_le_bytes());
        bytes.extend_from_slice(&unwind_info.to_le_bytes());
    }
    bytes
}

/// The fields of an `IMAGE_LOAD_CONFIG_DIRECTORY` a fixture chooses, at
/// whichever width [`build_load_config_blob`] is asked for.
///
/// Every value is written as given — no VA is checked against the image, so
/// a test can name a cookie outside it and require the refusal.
#[derive(Clone, Copy, Debug)]
pub struct LoadConfig {
    /// The structure's own `Size` field, which is also how long the blob is.
    pub size: u32,
    /// `SecurityCookie`, a VA.
    pub security_cookie: u64,
    /// `(SEHandlerTable, SEHandlerCount)`.
    pub se_handler_table: (u64, u64),
    /// `GuardCFCheckFunctionPointer`, a VA.
    pub guard_cf_check_function_pointer: u64,
    /// `(GuardCFFunctionTable, GuardCFFunctionCount)`.
    pub guard_cf_function_table: (u64, u64),
    /// `GuardFlags`.
    pub guard_flags: u32,
}

/// `sizeof(IMAGE_LOAD_CONFIG_DIRECTORY32)` up to and including `GuardFlags`.
pub const LOAD_CONFIG_32_THROUGH_GUARD_FLAGS: u32 = 0x5C;
/// `sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64)` up to and including `GuardFlags`.
pub const LOAD_CONFIG_64_THROUGH_GUARD_FLAGS: u32 = 0x94;

/// Lay out an `IMAGE_LOAD_CONFIG_DIRECTORY32` (`is_64_bit == false`) or
/// `IMAGE_LOAD_CONFIG_DIRECTORY64` of exactly `config.size` bytes, each field
/// at its `winnt.h` offset, written only when `size` covers the whole of it.
///
/// The offsets are stated here a second time, independently of the reader
/// under test, on purpose: a reader and a fixture that shared one table of
/// offsets would agree with each other whatever the table said. These are
/// the ones quoted in `pe_load_config.rs`'s module doc, from
/// `winnt.h` 10.0.28000.0.
///
/// The blob is `size` bytes long, so `Fixture::load_config` declares a
/// directory of exactly that size. A test that wants a structure claiming more
/// than its directory truncates the blob after building it; the bytes the
/// structure then claims past the blob are the section's zero fill.
pub fn build_load_config_blob(is_64_bit: bool, config: &LoadConfig) -> Vec<u8> {
    let mut bytes = vec![0u8; config.size as usize];
    write32(&mut bytes, 0, config.size);
    let mut put = |at: usize, width: usize, value: u64| {
        if at + width <= bytes.len() {
            bytes[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
        }
    };
    if is_64_bit {
        put(0x58, 8, config.security_cookie);
        put(0x60, 8, config.se_handler_table.0);
        put(0x68, 8, config.se_handler_table.1);
        put(0x70, 8, config.guard_cf_check_function_pointer);
        put(0x80, 8, config.guard_cf_function_table.0);
        put(0x88, 8, config.guard_cf_function_table.1);
        put(0x90, 4, u64::from(config.guard_flags));
    } else {
        put(0x3C, 4, config.security_cookie);
        put(0x40, 4, config.se_handler_table.0);
        put(0x44, 4, config.se_handler_table.1);
        put(0x48, 4, config.guard_cf_check_function_pointer);
        put(0x50, 4, config.guard_cf_function_table.0);
        put(0x54, 4, config.guard_cf_function_table.1);
        put(0x58, 4, u64::from(config.guard_flags));
    }
    bytes
}

/// A resource identifier as a fixture spells it: the integer id
/// `MAKEINTRESOURCE` names, or a string name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResName {
    Id(u16),
    Name(&'static str),
}

/// One resource of a fixture: its type, its name, its language, and the bytes
/// `LoadResource` hands out.
#[derive(Clone, Debug)]
pub struct Resource {
    pub kind: ResName,
    pub name: ResName,
    pub language: u16,
    pub code_page: u32,
    pub data: Vec<u8>,
}

impl Resource {
    pub fn new(kind: ResName, name: ResName, language: u16, data: &[u8]) -> Self {
        Resource {
            kind,
            name,
            language,
            code_page: 0,
            data: data.to_vec(),
        }
    }
}

/// A laid-out resource directory: the bytes, and where each input resource's
/// `IMAGE_RESOURCE_DATA_ENTRY` and data landed.
///
/// The entry RVAs are what a test compares an `HRSRC` against — Windows'
/// `FindResource` returns the address of the data entry, so a reader that
/// records the wrong one is off by the width of a data entry, which is
/// invisible until something dereferences it.
pub struct ResourceBlob {
    /// RVA the blob is placed at, which is also the directory root — the
    /// resource directory has no header of its own before the root, so there
    /// is one number here where the import and export blobs carry two.
    pub rva: u32,
    /// The declared size: the whole blob, data included, as a linker declares.
    pub directory_size: u32,
    pub bytes: Vec<u8>,
    /// `(data-entry RVA, data RVA)` for each resource, **in the order they
    /// were given** — not the tree's order, which sorts.
    pub placed: Vec<(u32, u32)>,
}

impl ResourceBlob {
    fn with_u32_at(&self, at: usize, value: u32) -> ResourceBlob {
        let mut bytes = self.bytes.clone();
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        ResourceBlob {
            rva: self.rva,
            directory_size: self.directory_size,
            bytes,
            placed: self.placed.clone(),
        }
    }

    fn with_root_first_entry_offset(&self, offset_to_data: u32) -> ResourceBlob {
        // Offset 16 is the root's first entry; its `OffsetToData` is the
        // second `u32` of that entry.
        self.with_u32_at(20, offset_to_data)
    }

    /// The same blob with resource `index`'s `IMAGE_RESOURCE_DATA_ENTRY`
    /// pointing its data at `data_rva` — past the image, for the test that
    /// wants a well-formed tree whose bytes are not there.
    pub fn with_data_of(&self, index: usize, data_rva: u32) -> ResourceBlob {
        let entry_offset = (self.placed[index].0 - self.rva) as usize;
        self.with_u32_at(entry_offset, data_rva)
    }

    /// The same blob with the root directory's first entry pointing back at
    /// the root: a type whose subdirectory is its own ancestor, which is the
    /// loop a reader has to refuse rather than follow. The high bit says
    /// "subdirectory at this offset from the root", and zero is the root.
    pub fn with_first_type_looping_to_the_root(&self) -> ResourceBlob {
        self.with_root_first_entry_offset(RESOURCE_HIGH_BIT)
    }

    /// The same blob with the root directory's first entry naming a
    /// subdirectory sixteen bytes past the declared directory size.
    pub fn with_first_type_pointing_past_the_directory(&self) -> ResourceBlob {
        self.with_root_first_entry_offset(RESOURCE_HIGH_BIT | (self.directory_size + 0x10))
    }
}

/// `IMAGE_RESOURCE_DIRECTORY_ENTRY.Name` / `.OffsetToData` high bit: a string
/// name at that offset, or a subdirectory at that offset.
pub const RESOURCE_HIGH_BIT: u32 = 0x8000_0000;

/// Lay out a three-level resource tree — type, name, language — at `rva`, in
/// the order a linker emits it: the root directory, every type directory,
/// every name directory, then the `IMAGE_RESOURCE_DATA_ENTRY`s, the
/// `IMAGE_RESOURCE_DIR_STRING_U` strings, and finally the data.
///
/// Every directory lists its **named entries first, sorted by name, then its
/// id entries ascending**, which is the order `winnt.h` requires and the one
/// the loader binary-searches on; a fixture that ignored it would build a
/// tree Windows cannot search, which would then look like a reader bug. Names
/// are stored **as spelled** and two spellings are two names: the loader
/// upper-cases what it is asked for and compares with the stored name as
/// stored (measured in `pe_resources_host_oracle.rs`), so a fixture that
/// wants a name found stores it in upper case, as every resource compiler
/// does, and one that wants to show the unreachable case stores it otherwise.
///
/// Directory offsets are from the root; a data entry's `OffsetToData` is an
/// **RVA**, which is the one field of the format that is not root-relative.
pub fn build_resource_blob(rva: u32, resources: &[Resource]) -> ResourceBlob {
    /// The sort key: named before ids, names by their upper case, ids
    /// ascending.
    fn key(name: &ResName) -> (u8, String, u16) {
        match name {
            ResName::Name(text) => (0, text.to_uppercase(), 0),
            ResName::Id(id) => (1, String::new(), *id),
        }
    }

    // The tree as type → name → (language, input index), each level sorted
    // the way the format requires.
    type Names = Vec<(ResName, Vec<(u16, usize)>)>;
    let mut types: Vec<(ResName, Names)> = Vec::new();
    for (index, resource) in resources.iter().enumerate() {
        let position = match types.iter().position(|(kind, _)| *kind == resource.kind) {
            Some(position) => position,
            None => {
                types.push((resource.kind.clone(), Vec::new()));
                types.len() - 1
            }
        };
        let names = &mut types[position].1;
        let position = match names.iter().position(|(name, _)| *name == resource.name) {
            Some(position) => position,
            None => {
                names.push((resource.name.clone(), Vec::new()));
                names.len() - 1
            }
        };
        let languages = &mut names[position].1;
        assert!(
            !languages
                .iter()
                .any(|(language, _)| *language == resource.language),
            "fixture resource {index} repeats a (type, name, language) triple"
        );
        languages.push((resource.language, index));
    }
    types.sort_by_key(|(kind, _)| key(kind));
    for (_, names) in &mut types {
        names.sort_by_key(|(name, _)| key(name));
        for (_, languages) in names.iter_mut() {
            languages.sort_by_key(|(language, _)| *language);
        }
    }

    let directory_len = |entries: usize| 16 + 8 * entries as u32;

    // Offsets from the root of every directory, level by level.
    let mut cursor = directory_len(types.len());
    let mut type_directory_offsets = Vec::new();
    for (_, names) in &types {
        type_directory_offsets.push(cursor);
        cursor += directory_len(names.len());
    }
    let mut name_directory_offsets: Vec<Vec<u32>> = Vec::new();
    for (_, names) in &types {
        let mut per_type = Vec::new();
        for (_, languages) in names {
            per_type.push(cursor);
            cursor += directory_len(languages.len());
        }
        name_directory_offsets.push(per_type);
    }
    let data_entries_offset = cursor;
    cursor += 16 * resources.len() as u32;

    // Strings: `IMAGE_RESOURCE_DIR_STRING_U`, a u16 length in characters and
    // the UTF-16 characters, no terminator, one per distinct spelling.
    let strings_offset = cursor;
    let mut strings = Vec::new();
    let mut string_offsets: Vec<(&str, u32)> = Vec::new();
    let mut id_or_string = |name: &ResName| -> u32 {
        let text: &str = match name {
            ResName::Id(id) => return u32::from(*id),
            ResName::Name(text) => text,
        };
        if let Some((_, at)) = string_offsets.iter().find(|(known, _)| *known == text) {
            return RESOURCE_HIGH_BIT | *at;
        }
        let at = strings_offset + strings.len() as u32;
        let units: Vec<u16> = text.encode_utf16().collect();
        strings.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for unit in units {
            strings.extend_from_slice(&unit.to_le_bytes());
        }
        string_offsets.push((text, at));
        RESOURCE_HIGH_BIT | at
    };
    let mut type_ids = Vec::new();
    let mut name_ids: Vec<Vec<u32>> = Vec::new();
    for (kind, names) in &types {
        type_ids.push(id_or_string(kind));
        name_ids.push(names.iter().map(|(name, _)| id_or_string(name)).collect());
    }
    cursor += strings.len() as u32;
    cursor = cursor.next_multiple_of(8);

    // The data itself, each 8-aligned, in tree order.
    let mut data_rvas = vec![0u32; resources.len()];
    for (_, names) in &types {
        for (_, languages) in names {
            for (_, index) in languages {
                data_rvas[*index] = rva + cursor;
                cursor += (resources[*index].data.len() as u32).next_multiple_of(8);
            }
        }
    }

    let total = cursor as usize;
    let mut bytes = vec![0u8; total];
    let put = |bytes: &mut Vec<u8>, at: u32, value: &[u8]| {
        let at = at as usize;
        bytes[at..at + value.len()].copy_from_slice(value);
    };
    let directory = |bytes: &mut Vec<u8>, at: u32, ids: &[u32]| {
        let named = ids
            .iter()
            .filter(|id| **id & RESOURCE_HIGH_BIT != 0)
            .count() as u16;
        put(bytes, at + 12, &named.to_le_bytes());
        put(bytes, at + 14, &(ids.len() as u16 - named).to_le_bytes());
    };
    let entry = |bytes: &mut Vec<u8>, at: u32, name: u32, offset: u32| {
        put(bytes, at, &name.to_le_bytes());
        put(bytes, at + 4, &offset.to_le_bytes());
    };

    directory(&mut bytes, 0, &type_ids);
    let mut placed = vec![(0u32, 0u32); resources.len()];
    let mut next_data_entry = data_entries_offset;
    for (type_index, (_, names)) in types.iter().enumerate() {
        let type_directory = type_directory_offsets[type_index];
        entry(
            &mut bytes,
            16 + 8 * type_index as u32,
            type_ids[type_index],
            RESOURCE_HIGH_BIT | type_directory,
        );
        directory(&mut bytes, type_directory, &name_ids[type_index]);
        for (name_index, (_, languages)) in names.iter().enumerate() {
            let name_directory = name_directory_offsets[type_index][name_index];
            entry(
                &mut bytes,
                type_directory + 16 + 8 * name_index as u32,
                name_ids[type_index][name_index],
                RESOURCE_HIGH_BIT | name_directory,
            );
            let language_ids: Vec<u32> = languages
                .iter()
                .map(|(language, _)| u32::from(*language))
                .collect();
            directory(&mut bytes, name_directory, &language_ids);
            for (language_index, (language, index)) in languages.iter().enumerate() {
                let data_entry = next_data_entry;
                next_data_entry += 16;
                entry(
                    &mut bytes,
                    name_directory + 16 + 8 * language_index as u32,
                    u32::from(*language),
                    data_entry,
                );
                let resource = &resources[*index];
                put(&mut bytes, data_entry, &data_rvas[*index].to_le_bytes());
                put(
                    &mut bytes,
                    data_entry + 4,
                    &(resource.data.len() as u32).to_le_bytes(),
                );
                put(
                    &mut bytes,
                    data_entry + 8,
                    &resource.code_page.to_le_bytes(),
                );
                put(&mut bytes, data_rvas[*index] - rva, &resource.data);
                placed[*index] = (rva + data_entry, data_rvas[*index]);
            }
        }
    }
    put(&mut bytes, strings_offset, &strings);

    ResourceBlob {
        rva,
        directory_size: total as u32,
        bytes,
        placed,
    }
}

/// One section as the builder will place it.
pub struct Section {
    pub name: &'static str,
    pub rva: u32,
    pub characteristics: u32,
    pub data: Vec<u8>,
    /// `VirtualSize`; zero means "as big as the data".
    pub virtual_size: u32,
    /// `SizeOfRawData` when the fixture wants one the format forbids —
    /// `bb.dll`'s `.reloc` declares `0x10`; `None` rounds the data up to
    /// [`FILE_ALIGNMENT`] as a linker does. The data is still written in
    /// full, so the bytes past the declared size are there for a loader
    /// that maps to the end of the sector.
    pub size_of_raw_data: Option<u32>,
}

impl Section {
    pub fn new(name: &'static str, rva: u32, characteristics: u32, data: Vec<u8>) -> Self {
        Section {
            name,
            rva,
            characteristics,
            data,
            virtual_size: 0,
            size_of_raw_data: None,
        }
    }

    pub fn text(data: Vec<u8>) -> Self {
        Section::new(
            ".text",
            TEXT_RVA,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data,
        )
    }

    /// The section imports live in, mapped **read-only** — which is where a real
    /// image puts them and which is why binding has to write through
    /// `write_code` rather than through a permission-respecting write.
    pub fn rdata(data: Vec<u8>) -> Self {
        Section::new(
            ".rdata",
            RDATA_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            data,
        )
    }

    pub fn data(data: Vec<u8>) -> Self {
        Section::new(
            ".data",
            DATA_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            data,
        )
    }
}

/// `IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_DLL`:
/// what `link /DLL` writes, and what the Windows loader wants to see before
/// it maps a file as an image (hardening wave 5, task 8 — measured: the
/// image-resource mapping of a fixture without these fell back to a flat
/// datafile view, tag 1, and `pe_resources_host_oracle.rs` had been
/// tolerating both tags for that reason).
pub const HOST_LOADABLE_DLL_CHARACTERISTICS: u16 = 0x0002 | 0x0020 | 0x2000;
/// `IMAGE_SUBSYSTEM_WINDOWS_CUI`.
pub const SUBSYSTEM_WINDOWS_CUI: u16 = 3;
/// `MajorSubsystemVersion.MinorSubsystemVersion` the kernel's image header
/// check accepts: it refuses anything below 3.10 (`STATUS_INVALID_IMAGE_PROTECT`,
/// the Win16 era), and `6.0` is what current linkers write.
pub const SUBSYSTEM_VERSION: (u16, u16) = (6, 0);

/// A well-formed PE assembled from sections at fixed RVAs.
pub struct Fixture {
    pub machine: u16,
    pub image_base: u64,
    pub entry_point: u32,
    pub sections: Vec<Section>,
    /// `(index, rva, size)` data directories.
    pub directories: Vec<(usize, u32, u32)>,
    /// `IMAGE_FILE_HEADER.Characteristics`. Zero by default, which every
    /// reader in this crate accepts; [`HOST_LOADABLE_DLL_CHARACTERISTICS`]
    /// for a file the Windows loader is going to be asked to map.
    pub file_characteristics: u16,
    /// `OptionalHeader.Subsystem`; zero (`UNKNOWN`) by default.
    pub subsystem: u16,
    /// `(MajorSubsystemVersion, MinorSubsystemVersion)`; zero by default.
    pub subsystem_version: (u16, u16),
    /// `OptionalHeader.DllCharacteristics`; zero by default — no
    /// `DYNAMIC_BASE`, so the host maps the file at its preferred base when
    /// that is free and relocates it in `ntdll` (not the kernel) when it is
    /// not, which is the path `pe_relocations.rs` imitates.
    pub dll_characteristics: u16,
    /// `SizeOfImage` when a fixture wants one other than [`SIZE_OF_IMAGE`].
    pub size_of_image: u32,
    /// An attribute certificate table, appended to the **file** after the last
    /// section's raw data and never mapped; `build` writes directory 4 as its
    /// file offset and length. See [`Fixture::certificate_table`].
    pub certificate_table: Option<Vec<u8>>,
    /// Zero bytes written before the certificate table so that it starts at
    /// a file offset the format forbids. See [`Fixture::certificate_table_skew`].
    pub certificate_table_skew: usize,
}

impl Fixture {
    pub fn x64() -> Self {
        Fixture {
            machine: MACHINE_AMD64,
            image_base: PREFERRED_BASE_64,
            entry_point: 0,
            sections: Vec::new(),
            directories: Vec::new(),
            file_characteristics: 0,
            subsystem: 0,
            subsystem_version: (0, 0),
            dll_characteristics: 0,
            size_of_image: SIZE_OF_IMAGE,
            certificate_table: None,
            certificate_table_skew: 0,
        }
    }

    /// The header fields the Windows loader checks before it maps a file as
    /// an image: `IMAGE_FILE_DLL` with the executable and large-address
    /// bits, a console subsystem, subsystem version 6.0. Nothing else
    /// changes, so a fixture that loads in `PeImage` still does.
    pub fn host_loadable(mut self) -> Self {
        self.file_characteristics = HOST_LOADABLE_DLL_CHARACTERISTICS;
        self.subsystem = SUBSYSTEM_WINDOWS_CUI;
        self.subsystem_version = SUBSYSTEM_VERSION;
        self
    }

    /// Map the image at `base` rather than the width's default.
    pub fn image_base(mut self, base: u64) -> Self {
        self.image_base = base;
        self
    }

    /// Declare `SizeOfImage` as `size` — for a fixture whose sections end
    /// below it, or one that wants an export entry to point *past* it.
    pub fn size_of_image(mut self, size: u32) -> Self {
        self.size_of_image = size;
        self
    }

    pub fn x86() -> Self {
        Fixture {
            machine: MACHINE_I386,
            image_base: PREFERRED_BASE_32,
            ..Fixture::x64()
        }
    }

    fn is_64_bit(&self) -> bool {
        self.machine == MACHINE_AMD64
    }

    pub fn section(mut self, section: Section) -> Self {
        self.sections.push(section);
        self
    }

    pub fn imports(mut self, blob: &ImportBlob) -> Self {
        self.sections.push(Section::rdata(blob.bytes.clone()));
        self.directories
            .push((DIRECTORY_IMPORT, blob.directory_rva, blob.directory_size));
        self
    }

    /// Add an import directory whose declared *size* is zero, which Windows
    /// still walks: it follows the descriptor chain by RVA to the null
    /// terminator and never reads the size.
    pub fn imports_with_zero_size(mut self, blob: &ImportBlob) -> Self {
        self.sections.push(Section::rdata(blob.bytes.clone()));
        self.directories
            .push((DIRECTORY_IMPORT, blob.directory_rva, 0));
        self
    }

    /// Add a delay-load import directory from [`build_delay_import_blob`], in
    /// a `.didat` section at the blob's own RVA.
    pub fn delay_imports(mut self, blob: &ImportBlob) -> Self {
        self.sections.push(Section::new(
            ".didat",
            blob.rva,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            blob.bytes.clone(),
        ));
        self.directories.push((
            DIRECTORY_DELAY_IMPORT,
            blob.directory_rva,
            blob.directory_size,
        ));
        self
    }

    /// Add an export directory from [`build_export_blob`], in an `.edata`
    /// section at the blob's own RVA.
    pub fn exports(mut self, blob: &ExportBlob) -> Self {
        self.sections.push(Section::new(
            ".edata",
            blob.rva,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            blob.bytes.clone(),
        ));
        self.directories
            .push((DIRECTORY_EXPORT, blob.directory_rva, blob.directory_size));
        self
    }

    /// Add a resource directory from [`build_resource_blob`], in an `.rsrc`
    /// section at the blob's own RVA, with the directory's declared size the
    /// blob's whole length — data included, which is what a linker declares.
    pub fn resources(mut self, blob: &ResourceBlob) -> Self {
        self.sections.push(Section::new(
            ".rsrc",
            blob.rva,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            blob.bytes.clone(),
        ));
        self.directories
            .push((DIRECTORY_RESOURCE, blob.rva, blob.directory_size));
        self
    }

    /// Add an exception directory from [`build_exception_blob`], in a `.pdata`
    /// section at `rva`, with the directory's declared size exactly the blob's
    /// length — so a blob one byte longer than a whole number of entries
    /// declares a size the reader has to refuse.
    pub fn exception_directory(mut self, rva: u32, blob: &[u8]) -> Self {
        self.sections.push(Section::new(
            ".pdata",
            rva,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            blob.to_vec(),
        ));
        self.directories
            .push((DIRECTORY_EXCEPTION, rva, blob.len() as u32));
        self
    }

    /// Add a debug directory from [`build_debug_blob`], in a read-only
    /// `.rdata` section at the blob's own RVA, with the directory's declared
    /// size the entries alone — the payloads sit after the array, inside the
    /// section but outside the directory, as a linker lays them out.
    pub fn debug_directory(mut self, blob: &DebugBlob) -> Self {
        self.sections.push(Section::new(
            ".rdata",
            blob.rva,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            blob.bytes.clone(),
        ));
        self.directories
            .push((DIRECTORY_DEBUG, blob.rva, blob.directory_size));
        self
    }

    /// Add a load configuration directory from [`build_load_config_blob`], in
    /// a read-only `.rdata` section at [`LOAD_CONFIG_RVA`], with the
    /// directory's declared size exactly the blob's length — so a blob
    /// truncated below the `Size` its first four bytes claim is the
    /// `jscript9.dll` shape, a directory smaller than its structure, which the
    /// reader has to read to the structure's `Size` as the loader does.
    pub fn load_config(mut self, blob: &[u8]) -> Self {
        self.sections.push(Section::new(
            ".rdata",
            LOAD_CONFIG_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            blob.to_vec(),
        ));
        self.directories
            .push((DIRECTORY_LOAD_CONFIG, LOAD_CONFIG_RVA, blob.len() as u32));
        self
    }

    /// Declare data directory `index` as `(rva, size)` without placing any
    /// bytes for it — for the directories that describe a range some other
    /// builder already laid out, such as `IMAGE_DIRECTORY_ENTRY_IAT` over an
    /// [`ImportBlob`]'s `iat_rva..iat_rva + iat_size`.
    pub fn directory(mut self, index: usize, rva: u32, size: u32) -> Self {
        self.directories.push((index, rva, size));
        self
    }

    /// Append an attribute certificate table from [`build_certificate_blob`]
    /// to the file and declare `IMAGE_DIRECTORY_ENTRY_SECURITY` over it.
    ///
    /// The table goes **after the last section's raw data and into no
    /// section**, which is where `signtool` puts it and why the directory
    /// entry is a file offset rather than an RVA: the loader never maps these
    /// bytes, and `PeImage::image()` will not contain them. `build` places it
    /// at the file-alignment boundary after the sections, which is 8-byte
    /// aligned as the format requires, and writes the entry as
    /// `(that offset, blob.len())`.
    pub fn certificate_table(mut self, blob: Vec<u8>) -> Self {
        self.certificate_table = Some(blob);
        self
    }

    /// Start the certificate table `skew` bytes after the aligned place
    /// [`Fixture::certificate_table`] would put it — `4` gives a table at a
    /// file offset that is 4 modulo 8, which the format forbids and which
    /// is the one shape on which absolute and table-relative rounding
    /// between entries give different answers. The directory entry names the
    /// skewed offset; the padding is zero.
    pub fn certificate_table_skew(mut self, skew: usize) -> Self {
        self.certificate_table_skew = skew;
        self
    }

    /// Add a `.reloc` section holding one block for `page_rva` with the given
    /// `(type, offset)` entries.
    pub fn reloc_block(mut self, page_rva: u32, entries: &[(u16, u16)]) -> Self {
        let mut block = Vec::new();
        let size_of_block = 8 + 2 * entries.len() as u32;
        block.extend_from_slice(&page_rva.to_le_bytes());
        block.extend_from_slice(&size_of_block.to_le_bytes());
        for (typ, offset) in entries {
            block.extend_from_slice(&((typ << 12) | (offset & 0xfff)).to_le_bytes());
        }
        let size = block.len() as u32;
        self.sections.push(Section::new(
            ".reloc",
            RELOC_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            block,
        ));
        self.directories
            .push((DIRECTORY_BASERELOC, RELOC_RVA, size));
        self
    }

    /// A `.reloc` section holding `blocks`, each written **exactly as
    /// given**: `(page_rva, size_of_block, entries)` with `SizeOfBlock` the
    /// caller's number, whatever the entries add up to. Padding entries are
    /// not added, so a block of `0xa` bytes with one entry is what the file
    /// holds — the shape `Engine.dll` ships and `object` refuses
    /// (`relocation.rs:41`, `size & 3 != 0`). `trailing` is appended after
    /// the last block, inside the directory's declared size.
    pub fn reloc_blocks_raw(mut self, blocks: &[RawBlock<'_>], trailing: &[u8]) -> Self {
        let mut bytes = Vec::new();
        for &(page_rva, size_of_block, entries) in blocks {
            bytes.extend_from_slice(&page_rva.to_le_bytes());
            bytes.extend_from_slice(&size_of_block.to_le_bytes());
            for (typ, offset) in entries {
                bytes.extend_from_slice(&((typ << 12) | (offset & 0xfff)).to_le_bytes());
            }
        }
        bytes.extend_from_slice(trailing);
        let size = bytes.len() as u32;
        self.sections.push(Section::new(
            ".reloc",
            RELOC_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            bytes,
        ));
        self.directories
            .push((DIRECTORY_BASERELOC, RELOC_RVA, size));
        self
    }

    /// One block with any `SizeOfBlock`: [`Fixture::reloc_blocks_raw`] for
    /// the single-block case.
    pub fn reloc_block_raw(
        self,
        page_rva: u32,
        size_of_block: u32,
        entries: &[(u16, u16)],
    ) -> Self {
        self.reloc_blocks_raw(&[(page_rva, size_of_block, entries)], &[])
    }

    /// File offset of data directory `index`'s `(rva, size)` entry in the
    /// built file — the same arithmetic [`Fixture::build`] writes it with —
    /// for a test that wants to corrupt one field of it after the build.
    pub fn directory_entry_offset(&self, index: usize) -> usize {
        let optional = 0x40 + 4 + 20;
        let directory_offset = if self.is_64_bit() {
            optional + 112
        } else {
            optional + 96
        };
        directory_offset + index * 8
    }

    pub fn build(&self) -> Vec<u8> {
        let dos_size = 0x40usize;
        let pe_offset = dos_size;
        let coff = pe_offset + 4;
        let optional = coff + 20;
        let number_of_rva_and_sizes = 16usize;
        let optional_size = if self.is_64_bit() {
            112 + 8 * number_of_rva_and_sizes
        } else {
            96 + 8 * number_of_rva_and_sizes
        };
        debug_assert_eq!(
            self.directory_entry_offset(0),
            optional + if self.is_64_bit() { 112 } else { 96 }
        );
        let section_table = optional + optional_size;
        assert!(
            section_table + self.sections.len() * 40 <= SIZE_OF_HEADERS as usize,
            "the fixture's headers do not fit in SizeOfHeaders"
        );

        let mut raw_ptr = SIZE_OF_HEADERS;
        let mut placed = Vec::new();
        for section in &self.sections {
            let raw_size = (section.data.len() as u32).next_multiple_of(FILE_ALIGNMENT);
            placed.push((raw_ptr, raw_size));
            raw_ptr += raw_size;
        }

        let mut file = vec![0u8; raw_ptr as usize];
        file[0] = b'M';
        file[1] = b'Z';
        write32(&mut file, 0x3c, pe_offset as u32);
        file[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

        write16(&mut file, coff, self.machine);
        write16(&mut file, coff + 2, self.sections.len() as u16);
        write16(&mut file, coff + 16, optional_size as u16);
        write16(&mut file, coff + 18, self.file_characteristics);

        write16(
            &mut file,
            optional,
            if self.is_64_bit() { 0x20b } else { 0x10b },
        );
        write32(&mut file, optional + 16, self.entry_point);
        let directory_offset = if self.is_64_bit() {
            write64(&mut file, optional + 24, self.image_base);
            optional + 112
        } else {
            write32(&mut file, optional + 28, self.image_base as u32);
            optional + 96
        };
        write32(&mut file, optional + 32, SECTION_ALIGNMENT);
        write32(&mut file, optional + 36, FILE_ALIGNMENT);
        // `MajorSubsystemVersion` / `MinorSubsystemVersion`, at the same
        // offsets in both optional headers.
        write16(&mut file, optional + 48, self.subsystem_version.0);
        write16(&mut file, optional + 50, self.subsystem_version.1);
        write32(&mut file, optional + 56, self.size_of_image);
        write32(&mut file, optional + 60, SIZE_OF_HEADERS);
        write16(&mut file, optional + 68, self.subsystem);
        write16(&mut file, optional + 70, self.dll_characteristics);
        // Stack and heap reserves, the linker's defaults, on a host-loadable
        // fixture only so every other fixture's bytes stay what they were.
        if self.subsystem == 0 {
        } else if self.is_64_bit() {
            write64(&mut file, optional + 72, 0x10_0000);
            write64(&mut file, optional + 80, 0x1000);
            write64(&mut file, optional + 88, 0x10_0000);
            write64(&mut file, optional + 96, 0x1000);
        } else {
            write32(&mut file, optional + 72, 0x10_0000);
            write32(&mut file, optional + 76, 0x1000);
            write32(&mut file, optional + 80, 0x10_0000);
            write32(&mut file, optional + 84, 0x1000);
        }
        write32(
            &mut file,
            directory_offset - 4,
            number_of_rva_and_sizes as u32,
        );

        for (index, section) in self.sections.iter().enumerate() {
            let (raw, raw_size) = placed[index];
            let header = section_table + index * 40;
            let name = section.name.as_bytes();
            file[header..header + name.len()].copy_from_slice(name);
            let virtual_size = if section.virtual_size == 0 {
                section.data.len() as u32
            } else {
                section.virtual_size
            };
            write32(&mut file, header + 8, virtual_size);
            write32(&mut file, header + 12, section.rva);
            write32(
                &mut file,
                header + 16,
                section.size_of_raw_data.unwrap_or(raw_size),
            );
            write32(&mut file, header + 20, raw);
            write32(&mut file, header + 36, section.characteristics);
            let at = raw as usize;
            file[at..at + section.data.len()].copy_from_slice(&section.data);
        }

        for &(index, rva, size) in &self.directories {
            let entry = directory_offset + index * 8;
            write32(&mut file, entry, rva);
            write32(&mut file, entry + 4, size);
        }

        if let Some(table) = &self.certificate_table {
            // `raw_ptr` is the end of the last section's raw data, a multiple
            // of FILE_ALIGNMENT and so of 8; the table is the file's tail,
            // after any deliberate skew.
            assert_eq!(file.len(), raw_ptr as usize);
            file.resize(file.len() + self.certificate_table_skew, 0);
            let at = file.len();
            assert_eq!(
                at % 8,
                self.certificate_table_skew % 8,
                "the certificate table starts 8-byte aligned unless a skew was asked for"
            );
            file.extend_from_slice(table);
            let entry = directory_offset + DIRECTORY_SECURITY * 8;
            write32(&mut file, entry, at as u32);
            write32(&mut file, entry + 4, table.len() as u32);
        }

        file
    }
}

// ---------------------------------------------------------------------------
// The leniency fixtures — hardening wave 5, task 8
// ---------------------------------------------------------------------------

/// One relocation block as [`Fixture::reloc_blocks_raw`] writes it:
/// `(page_rva, size_of_block, entries)`.
pub type RawBlock<'a> = (u32, u32, &'a [(u16, u16)]);

/// `IMAGE_REL_BASED_HIGH`.
pub const IMAGE_REL_BASED_HIGH: u16 = 1;
/// `IMAGE_REL_BASED_LOW`.
pub const IMAGE_REL_BASED_LOW: u16 = 2;
/// `IMAGE_REL_BASED_HIGHADJ`.
pub const IMAGE_REL_BASED_HIGHADJ: u16 = 4;

/// One real DLL file built to carry exactly one shape the Windows loader
/// accepts and `object` (or the PE/COFF specification) does not — or, for
/// the last one, a shape both refuse. `loader_parity_oracle.rs` writes each
/// to disk, asks the host at both bitnesses, and pins the verdict it
/// measured; `structure_census.rs` counts the `LoadNote` codes each one
/// carries when no real corpus is at hand.
pub struct LeniencyFixture {
    pub name: &'static str,
    /// The `LoadNote` codes this file is built to make `rdex` emit, at a base
    /// other than its preferred one for the relocation ones.
    pub codes: &'static [&'static str],
    pub file: Vec<u8>,
    /// `(rva, length)` byte ranges the host's relocated mapping is compared
    /// with ours on — the relocated sites.
    pub probes: Vec<(u32, u32)>,
    /// Export names to ask `GetProcAddress` for, by name.
    pub names: Vec<&'static str>,
    /// Ordinals to ask `GetProcAddress` for, `Base..Base + NumberOfFunctions`.
    pub ordinals: std::ops::Range<u16>,
    /// A fragment of the refusal `PeImage::load_at` gives this file away
    /// from its preferred base, for the fixtures the loader refuses too.
    pub refused: Option<&'static str>,
}

/// The pointer every relocation fixture keeps at [`DATA_RVA`]: the fixture's
/// own `.text` page, as a VA at the preferred base.
fn pointer_bytes(is_64_bit: bool, base: u64) -> Vec<u8> {
    if is_64_bit {
        (base + u64::from(TEXT_RVA)).to_le_bytes().to_vec()
    } else {
        ((base + u64::from(TEXT_RVA)) as u32).to_le_bytes().to_vec()
    }
}

/// A host-loadable fixture at either width: `.text` (a `ret`), `.rdata`
/// (eight zero bytes, so the sections stay contiguous), `.data` holding
/// `data`, and whatever `more` adds.
fn leniency_base(is_64_bit: bool, data: Vec<u8>) -> Fixture {
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    fixture
        .host_loadable()
        .section(Section::text(code.finish()))
        .section(Section::rdata(vec![0u8; 8]))
        .section(Section::data(data))
}

/// The export fixtures' three entries: two locals and a third whose target
/// the individual fixture decides.
const EXPORT_ENTRIES: [(Option<&str>, Exported); 3] = [
    (Some("Alpha"), Exported::Rva(TEXT_RVA)),
    (Some("Beta"), Exported::Rva(TEXT_RVA + 0x10)),
    (None, Exported::Rva(TEXT_RVA + 0x20)),
];

/// A linker-style export directory at [`RDATA_RVA`]: the directory, then
/// the three tables (`functions` slots, `names` names), then the strings.
fn linker_layout(module_name: Option<&'static str>, functions: u32, names: u32) -> ExportLayout {
    ExportLayout {
        directory_rva: RDATA_RVA,
        directory_size: None,
        module_name,
        ordinal_base: 1,
        functions_rva: RDATA_RVA + 40,
        names_rva: RDATA_RVA + 40 + 4 * functions,
        name_ordinals_rva: RDATA_RVA + 40 + 4 * functions + 4 * names,
        strings_rva: RDATA_RVA + 0x80,
    }
}

/// An export fixture: `.text`, the pieces in `.rdata` (and, when the
/// directory sits there, in `.data`), no relocations.
fn export_fixture(is_64_bit: bool, pieces: &ExportPieces) -> Vec<u8> {
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    fixture
        .host_loadable()
        .section(Section::text(code.finish()))
        .section(Section::rdata(pieces.section_data(RDATA_RVA, 0x1000)))
        .section(Section::data(pieces.section_data(DATA_RVA, 0x1000)))
        .directory(
            DIRECTORY_EXPORT,
            pieces.directory_rva,
            pieces.directory_size,
        )
        .build()
}

/// An export directory in which several names name one slot (task R25.3):
/// `(address-table slot, name)` pairs in name-table order, which is the
/// order given — sorted, as a linker writes it, unless the caller lists
/// them otherwise. `slots` are the address-table entries; a
/// [`Exported::Forward`] is laid out as its string inside the directory.
/// One `.rdata` page holds the directory, the tables and the strings.
pub fn aliased_exports(
    is_64_bit: bool,
    slots: &[Exported],
    names: &[(u16, &'static str)],
) -> Vec<u8> {
    let mut rdata = vec![0u8; 0x1000];
    let functions_at = 40usize;
    let names_at = functions_at + 4 * slots.len();
    let ordinals_at = names_at + 4 * names.len();
    let mut strings_at = (ordinals_at + 2 * names.len()).next_multiple_of(16);
    let mut string = |rdata: &mut Vec<u8>, text: &str| -> u32 {
        let at = strings_at;
        rdata[at..at + text.len()].copy_from_slice(text.as_bytes());
        strings_at += text.len() + 1;
        RDATA_RVA + at as u32
    };
    let module_name = string(&mut rdata, "aliases.dll");
    write32(&mut rdata, 12, module_name);
    write32(&mut rdata, 16, 1); // Base
    write32(&mut rdata, 20, slots.len() as u32);
    write32(&mut rdata, 24, names.len() as u32);
    write32(&mut rdata, 28, RDATA_RVA + functions_at as u32);
    write32(&mut rdata, 32, RDATA_RVA + names_at as u32);
    write32(&mut rdata, 36, RDATA_RVA + ordinals_at as u32);
    for (index, slot) in slots.iter().enumerate() {
        let value = match slot {
            Exported::Rva(rva) => *rva,
            Exported::Forward(text) => string(&mut rdata, text),
        };
        write32(&mut rdata, functions_at + 4 * index, value);
    }
    for (position, (slot, name)) in names.iter().enumerate() {
        let at = string(&mut rdata, name);
        write32(&mut rdata, names_at + 4 * position, at);
        write16(&mut rdata, ordinals_at + 2 * position, *slot);
    }
    let directory_size = strings_at as u32;
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixture
        .host_loadable()
        .section(Section::text(code.finish()))
        .section(Section::rdata(rdata))
        .directory(DIRECTORY_EXPORT, RDATA_RVA, directory_size)
        .build()
}

/// Every leniency fixture at one width, in the brief's order.
pub fn leniency_fixtures(is_64_bit: bool) -> Vec<LeniencyFixture> {
    let base = if is_64_bit {
        PREFERRED_BASE_64
    } else {
        PREFERRED_BASE_32
    };
    let pointer_type = if is_64_bit {
        IMAGE_REL_BASED_DIR64
    } else {
        IMAGE_REL_BASED_HIGHLOW
    };
    let pointer_width = if is_64_bit { 8 } else { 4 };
    let pointer = pointer_bytes(is_64_bit, base);
    let mut fixtures = Vec::new();

    // PE1001: one block of 0xa bytes — a header and one entry, no ABSOLUTE
    // padding — which is what Engine.dll's two blocks look like.
    fixtures.push(LeniencyFixture {
        name: "unaligned_block",
        codes: &["PE1001"],
        file: leniency_base(is_64_bit, pointer.clone())
            .reloc_block_raw(DATA_RVA, 0xa, &[(pointer_type, 0)])
            .build(),
        probes: vec![(DATA_RVA, pointer_width)],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    // A real block, then a block whose SizeOfBlock is 0, then eight 0xff
    // bytes that would read as a block for page 0xffffffff of size
    // 0xffffffff if anything walked past the zero. The brief expected the
    // zero to be the loader's terminator (`PE1002`); the host refuses the
    // file (see the oracle), and so does `PeImage`, by name.
    fixtures.push(LeniencyFixture {
        name: "size_zero_terminator",
        codes: &[],
        file: leniency_base(is_64_bit, pointer.clone())
            .reloc_blocks_raw(
                &[(DATA_RVA, 0xa, &[(pointer_type, 0)]), (0, 0, &[])],
                &[0xff; 8],
            )
            .build(),
        probes: vec![(DATA_RVA, pointer_width)],
        names: vec![],
        ordinals: 0..0,
        refused: Some("SizeOfBlock 0x0"),
    });

    // The same zero block followed by zeros rather than 0xff, to tell a
    // fatal zero from fatal garbage.
    fixtures.push(LeniencyFixture {
        name: "size_zero_then_zeros",
        codes: &[],
        file: leniency_base(is_64_bit, pointer.clone())
            .reloc_blocks_raw(
                &[(DATA_RVA, 0xa, &[(pointer_type, 0)]), (0, 0, &[])],
                &[0; 8],
            )
            .build(),
        probes: vec![(DATA_RVA, pointer_width)],
        names: vec![],
        ordinals: 0..0,
        refused: Some("SizeOfBlock 0x0"),
    });

    // PE1004: the tables and strings in `.rdata`, the directory a page
    // above them in `.data`, its declared size the 40 bytes of the
    // structure alone.
    let below = ExportLayout {
        directory_rva: DATA_RVA,
        directory_size: Some(40),
        module_name: Some("fixture.dll"),
        ordinal_base: 1,
        functions_rva: RDATA_RVA,
        names_rva: RDATA_RVA + 0x10,
        name_ordinals_rva: RDATA_RVA + 0x20,
        strings_rva: RDATA_RVA + 0x40,
    };
    fixtures.push(LeniencyFixture {
        name: "tables_below_directory",
        codes: &["PE1004"],
        file: export_fixture(is_64_bit, &export_directory_with(&below, &EXPORT_ENTRIES)),
        probes: vec![],
        names: vec!["Alpha", "Beta"],
        ordinals: 1..4,
        refused: None,
    });

    // PE1005: the linker's layout with `Name == 0`.
    fixtures.push(LeniencyFixture {
        name: "name_zero",
        codes: &["PE1005"],
        file: export_fixture(
            is_64_bit,
            &export_directory_with(&linker_layout(None, 3, 2), &EXPORT_ENTRIES),
        ),
        probes: vec![],
        names: vec!["Alpha", "Beta"],
        ordinals: 1..4,
        refused: None,
    });

    // PE1006: ordinal 3's entry points 0x10 bytes past SizeOfImage.
    let mut pieces =
        export_directory_with(&linker_layout(Some("fixture.dll"), 3, 2), &EXPORT_ENTRIES);
    pieces.put_u32(pieces.functions_rva + 4 * 2, SIZE_OF_IMAGE + 0x10);
    fixtures.push(LeniencyFixture {
        name: "entry_past_image",
        codes: &["PE1006"],
        file: export_fixture(is_64_bit, &pieces),
        probes: vec![],
        names: vec!["Alpha", "Beta"],
        ordinals: 1..4,
        refused: None,
    });

    // PE1007: the second name pointer points past SizeOfImage.
    let mut pieces =
        export_directory_with(&linker_layout(Some("fixture.dll"), 3, 2), &EXPORT_ENTRIES);
    pieces.put_u32(pieces.names_rva + 4, SIZE_OF_IMAGE + 0x40);
    fixtures.push(LeniencyFixture {
        name: "name_pointer_outside",
        codes: &["PE1007"],
        file: export_fixture(is_64_bit, &pieces),
        probes: vec![],
        names: vec!["Alpha", "Beta"],
        ordinals: 1..4,
        refused: None,
    });

    // PE1008: the name pointer table lists `Zeta` before `Alpha`.
    fixtures.push(LeniencyFixture {
        name: "names_unsorted",
        codes: &["PE1008"],
        file: export_fixture(
            is_64_bit,
            &export_directory_with(
                &linker_layout(Some("fixture.dll"), 3, 3),
                &[
                    (Some("Zeta"), Exported::Rva(TEXT_RVA)),
                    (Some("Alpha"), Exported::Rva(TEXT_RVA + 0x10)),
                    (Some("Mid"), Exported::Rva(TEXT_RVA + 0x20)),
                ],
            ),
        ),
        probes: vec![],
        names: vec!["Zeta", "Alpha", "Mid"],
        ordinals: 1..4,
        refused: None,
    });

    // Three names, sorted: the control for the fixture above.
    fixtures.push(LeniencyFixture {
        name: "names_sorted_three",
        codes: &[],
        file: export_fixture(
            is_64_bit,
            &export_directory_with(
                &linker_layout(Some("fixture.dll"), 3, 3),
                &[
                    (Some("Alpha"), Exported::Rva(TEXT_RVA)),
                    (Some("Mid"), Exported::Rva(TEXT_RVA + 0x10)),
                    (Some("Zeta"), Exported::Rva(TEXT_RVA + 0x20)),
                ],
            ),
        ),
        probes: vec![],
        names: vec!["Alpha", "Mid", "Zeta"],
        ordinals: 1..4,
        refused: None,
    });

    // PE1009: a HIGHADJ pair. The site holds the high half of
    // `base + 0x1234`; the next entry is the low half, `0x1234`, which the
    // loader consumes as the addend rather than as a relocation.
    let high_adj = {
        let mut data = vec![0u8; 16];
        write16(&mut data, 0, ((base + 0x1234) >> 16) as u16);
        data
    };
    fixtures.push(LeniencyFixture {
        name: "highadj_pair",
        codes: &["PE1009"],
        file: leniency_base(is_64_bit, high_adj)
            .reloc_block_raw(
                DATA_RVA,
                12,
                &[(IMAGE_REL_BASED_HIGHADJ, 0), (0x1234 >> 12, 0x1234 & 0xfff)],
            )
            .build(),
        // The second probe is where the addend entry, `0x1234`, would land
        // if it were applied as a HIGH relocation at offset 0x234 instead of
        // consumed: the host leaves those bytes alone (rule-3 injection b).
        probes: vec![(DATA_RVA, 2), (DATA_RVA + 0x234, 2)],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    // HIGH and LOW: the two halves of `base + TEXT_RVA` at +0 and +4.
    let high_low = {
        let mut data = vec![0u8; 16];
        let va = (base + u64::from(TEXT_RVA)) as u32;
        write16(&mut data, 0, (va >> 16) as u16);
        write16(&mut data, 4, va as u16);
        data
    };
    fixtures.push(LeniencyFixture {
        name: "high_low_pair",
        codes: &[],
        file: leniency_base(is_64_bit, high_low)
            .reloc_block_raw(
                DATA_RVA,
                12,
                &[(IMAGE_REL_BASED_HIGH, 0), (IMAGE_REL_BASED_LOW, 4)],
            )
            .build(),
        probes: vec![(DATA_RVA, 2), (DATA_RVA + 4, 2)],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    // Relocation type 0xb, which no loader applies.
    fixtures.push(LeniencyFixture {
        name: "unknown_type_0xb",
        codes: &[],
        file: leniency_base(is_64_bit, pointer.clone())
            .reloc_block_raw(DATA_RVA, 12, &[(0xb, 0), (pointer_type, 0)])
            .build(),
        probes: vec![(DATA_RVA, pointer_width)],
        names: vec![],
        ordinals: 0..0,
        refused: Some("type 11"),
    });

    // A section with SizeOfRawData 0 and a non-zero PointerToRawData — the
    // nProtect `.ncg1` shape — in `.rdata`'s place, so the table stays in
    // ascending order (the loader refuses one that is not, measured: a
    // first draft put it after `.data` and got ERROR_BAD_EXE_FORMAT). The
    // loader zeroes the pointer in the mapped header; the probe is that
    // field (the second section's header, +20).
    let mut empty = Section::new(
        ".empty",
        RDATA_RVA,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        Vec::new(),
    );
    empty.virtual_size = 0x1000;
    let section_table = 0x40 + 4 + 20 + if is_64_bit { 112 } else { 96 } + 8 * 16;
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixtures.push(LeniencyFixture {
        name: "empty_raw_section",
        codes: &[],
        file: fixture
            .host_loadable()
            .section(Section::text(code.finish()))
            .section(empty)
            .section(Section::data(pointer.clone()))
            .reloc_block(
                DATA_RVA,
                &[(pointer_type, 0), (IMAGE_REL_BASED_ABSOLUTE, 0)],
            )
            .build(),
        probes: vec![
            (section_table as u32 + 40 + 20, 4),
            (DATA_RVA, pointer_width),
        ],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    // PE1011: `.data` declares SizeOfRawData 0x10 over 0x200 bytes of
    // real data; the loader maps the whole sector.
    let mut short_data: Vec<u8> = (1..=0x200u32).map(|i| i as u8).collect();
    short_data[..pointer.len()].copy_from_slice(&pointer);
    let mut short = Section::data(short_data);
    short.size_of_raw_data = Some(0x10);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixtures.push(LeniencyFixture {
        name: "raw_size_short_of_a_sector",
        codes: &["PE1011"],
        file: fixture
            .host_loadable()
            .section(Section::text(code.finish()))
            .section(Section::rdata(vec![0u8; 8]))
            .section(short)
            .reloc_block(
                DATA_RVA,
                &[(pointer_type, 0), (IMAGE_REL_BASED_ABSOLUTE, 0)],
            )
            .build(),
        probes: vec![(DATA_RVA, 0x200), (DATA_RVA + 0x200, 0x10)],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    // PE1010: `Beta`'s ordinal-table entry indexes slot 9 of a three-slot
    // address table.
    let mut pieces =
        export_directory_with(&linker_layout(Some("fixture.dll"), 3, 2), &EXPORT_ENTRIES);
    pieces.put_u16(pieces.name_ordinals_rva + 2, 9);
    fixtures.push(LeniencyFixture {
        name: "name_index_past_table",
        codes: &["PE1010"],
        file: export_fixture(is_64_bit, &pieces),
        probes: vec![],
        names: vec!["Alpha", "Beta"],
        ordinals: 1..4,
        refused: None,
    });

    // ---- fix round 1 (review B1, B2, B3, L3, L4, L5): seven more shapes,
    // each measured on the host before its verdict was written down. ----

    // B2, `size_of_block_9`: a block that declares SizeOfBlock 9 — zero
    // entries by `(9 - 8) / 2` — followed immediately by a real block.
    // ntdll's next-block pointer moves by `8 + 2 * count` = 8, so it reads
    // the real block; a walk that moved by the declared 9 would read the
    // real block's header one byte in and see garbage. The directory
    // declares 19 bytes (8 + 10 + one trailing zero), so ntdll's running
    // count (19 - 9 - 10) reaches zero exactly.
    fixtures.push(LeniencyFixture {
        name: "size_of_block_9",
        codes: &["PE1001"],
        file: leniency_base(is_64_bit, pointer.clone())
            .reloc_blocks_raw(
                &[(DATA_RVA, 9, &[]), (DATA_RVA, 0xa, &[(pointer_type, 0)])],
                &[0],
            )
            .build(),
        probes: vec![(DATA_RVA, pointer_width)],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    // B2, `trailing_four_bytes`: one real block, then four zero bytes
    // inside the directory's declared size. ntdll's count is 4 after the
    // block, so it reads a header there: page 0, SizeOfBlock from the four
    // bytes past the directory — zeros — and walks the underflow.
    fixtures.push(LeniencyFixture {
        name: "trailing_four_bytes",
        codes: &[],
        file: leniency_base(is_64_bit, pointer.clone())
            .reloc_blocks_raw(&[(DATA_RVA, 0xa, &[(pointer_type, 0)])], &[0; 4])
            .build(),
        probes: vec![(DATA_RVA, pointer_width)],
        names: vec![],
        ordinals: 0..0,
        refused: Some("left after its last block"),
    });

    // B3, `highadj_negative_addend`: the HIGHADJ pair with an addend of
    // 0xf000, which has bit 15 set. Sign-extended (the WRK's `(LONG)(SHORT)`)
    // it is -0x1000; zero-extended it is +0xf000; the stored high half
    // differs by one between the two. The host's bytes decide.
    let high_adj = {
        let mut data = vec![0u8; 16];
        write16(&mut data, 0, ((base + 0x1234) >> 16) as u16);
        data
    };
    fixtures.push(LeniencyFixture {
        name: "highadj_negative_addend",
        codes: &["PE1009"],
        file: leniency_base(is_64_bit, high_adj)
            .reloc_block_raw(
                DATA_RVA,
                12,
                &[(IMAGE_REL_BASED_HIGHADJ, 0), (0xf000 >> 12, 0xf000 & 0xfff)],
            )
            .build(),
        probes: vec![(DATA_RVA, 2)],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    // B1, `raw_size_truncated_file`: `.data` declares SizeOfRawData 0x10
    // and is the last section in the file, and the file ends exactly at
    // its sixteenth byte — bb.dll's `.reloc` declaration, one truncation
    // away. The relocations sit in `.rdata`'s place so `.data` can be last.
    let mut short_data: Vec<u8> = (1..=0x200u32).map(|i| i as u8).collect();
    short_data[..pointer.len()].copy_from_slice(&pointer);
    let mut short = Section::data(short_data);
    short.size_of_raw_data = Some(0x10);
    let reloc = {
        let mut block = Vec::new();
        block.extend_from_slice(&DATA_RVA.to_le_bytes());
        block.extend_from_slice(&12u32.to_le_bytes());
        block.extend_from_slice(&(pointer_type << 12).to_le_bytes());
        block.extend_from_slice(&0u16.to_le_bytes());
        block
    };
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let mut truncated = fixture
        .host_loadable()
        .section(Section::text(code.finish()))
        .section(Section::new(
            ".reloc",
            RDATA_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            reloc,
        ))
        .directory(DIRECTORY_BASERELOC, RDATA_RVA, 12)
        .section(short)
        .build();
    let section_table = 0x40 + 4 + 20 + if is_64_bit { 112 } else { 96 } + 8 * 16;
    let data_raw = u32::from_le_bytes(
        truncated[section_table + 80 + 20..section_table + 80 + 24]
            .try_into()
            .unwrap(),
    ) as usize;
    assert_eq!(
        data_raw + 0x200,
        truncated.len(),
        ".data is the file's last section"
    );
    truncated.truncate(data_raw + 0x10);
    fixtures.push(LeniencyFixture {
        name: "raw_size_truncated_file",
        codes: &["PE1011"],
        file: truncated,
        probes: vec![(DATA_RVA, 0x200), (DATA_RVA + 0x200, 0x10)],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    // L3, `functions_rva_zero`: AddressOfFunctions 0 with NumberOfFunctions
    // 3. The loader reads the address table at RVA 0, over the DOS header:
    // slot 0 is the bytes `MZ\0\0` = 0x5a4d, slots 1 and 2 are zero.
    let mut pieces =
        export_directory_with(&linker_layout(Some("fixture.dll"), 3, 2), &EXPORT_ENTRIES);
    pieces.put_u32(pieces.directory_rva + 28, 0);
    fixtures.push(LeniencyFixture {
        name: "functions_rva_zero",
        codes: &["PE1012"],
        file: export_fixture(is_64_bit, &pieces),
        probes: vec![],
        names: vec!["Alpha", "Beta"],
        ordinals: 1..4,
        refused: None,
    });

    // L4, `name_without_nul`: `Beta`'s name pointer names the last four
    // bytes of the image, `Beta` with no NUL after it — the image ends
    // where the terminator would be.
    let mut pieces =
        export_directory_with(&linker_layout(Some("fixture.dll"), 3, 2), &EXPORT_ENTRIES);
    pieces.put_u32(pieces.names_rva + 4, SIZE_OF_IMAGE - 4);
    let mut tail = vec![0u8; 0x1000];
    tail[0xffc..].copy_from_slice(b"Beta");
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixtures.push(LeniencyFixture {
        name: "name_without_nul",
        codes: &["PE1013"],
        file: fixture
            .host_loadable()
            .section(Section::text(code.finish()))
            .section(Section::rdata(pieces.section_data(RDATA_RVA, 0x1000)))
            .section(Section::data(pieces.section_data(DATA_RVA, 0x1000)))
            .section(Section::new(
                ".tail",
                RELOC_RVA,
                IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                tail,
            ))
            .directory(
                DIRECTORY_EXPORT,
                pieces.directory_rva,
                pieces.directory_size,
            )
            .build(),
        probes: vec![],
        names: vec!["Alpha", "Beta"],
        ordinals: 1..4,
        refused: None,
    });

    // L5, `page_rva_wraps`: a block for page 0xfffff001 with one entry at
    // offset 0xfff, so `VirtualAddress + Offset` is 0x1_0000_0000. The
    // 32-bit loader's pointer arithmetic wraps it to RVA 0 — the DOS
    // header — and the 64-bit loader's lands 4 GiB above the image. Both
    // probes: the header's first bytes and the untouched pointer.
    fixtures.push(LeniencyFixture {
        name: "page_rva_wraps",
        codes: &["PE1001"],
        file: leniency_base(is_64_bit, pointer.clone())
            .reloc_block_raw(0xffff_f001, 0xa, &[(pointer_type, 0xfff)])
            .build(),
        probes: vec![(0, pointer_width), (DATA_RVA, pointer_width)],
        names: vec![],
        ordinals: 0..0,
        refused: Some("above 4 GiB"),
    });

    // ---- task FUZZ-F1 round 1 ----
    // PE1014: four names; the name pointer table ends 8 bytes before the end
    // of `.data`'s raw data and the ordinal table 4 bytes before the end of
    // `.rdata`'s, each section's virtual size a page — so names 2 and 3 have
    // both slots in zero fill: pointer 0 and ordinal index 0, the DOS
    // header's `MZ` for slot 0, twice.
    let mut rdata = vec![0u8; 0x200];
    write32(&mut rdata, 12, RDATA_RVA + 0x100); // Name
    write32(&mut rdata, 16, 1); // Base
    write32(&mut rdata, 20, 3); // NumberOfFunctions
    write32(&mut rdata, 24, 4); // NumberOfNames
    write32(&mut rdata, 28, RDATA_RVA + 0x40); // AddressOfFunctions
    write32(&mut rdata, 32, DATA_RVA + 0x1F8); // AddressOfNames
    write32(&mut rdata, 36, RDATA_RVA + 0x1FC); // AddressOfNameOrdinals
    for (index, rva) in [TEXT_RVA, TEXT_RVA + 0x10, TEXT_RVA + 0x20]
        .iter()
        .enumerate()
    {
        write32(&mut rdata, 0x40 + 4 * index, *rva);
    }
    rdata[0x100..0x10C].copy_from_slice(b"fixture.dll\0");
    rdata[0x120..0x126].copy_from_slice(b"Alpha\0");
    rdata[0x130..0x135].copy_from_slice(b"Beta\0");
    write16(&mut rdata, 0x1FC, 0);
    write16(&mut rdata, 0x1FE, 1);
    let mut data = vec![0u8; 0x200];
    write32(&mut data, 0x1F8, RDATA_RVA + 0x120);
    write32(&mut data, 0x1FC, RDATA_RVA + 0x130);
    let mut rdata = Section::rdata(rdata);
    rdata.virtual_size = 0x1000;
    let mut data = Section::data(data);
    data.virtual_size = 0x1000;
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixtures.push(LeniencyFixture {
        name: "names_into_zero_fill",
        codes: &["PE1004", "PE1014"],
        file: fixture
            .host_loadable()
            .section(Section::text(code.finish()))
            .section(rdata)
            .section(data)
            .directory(DIRECTORY_EXPORT, RDATA_RVA, 40)
            .build(),
        probes: vec![],
        names: vec!["Alpha", "Beta", "MZ"],
        ordinals: 1..4,
        refused: None,
    });

    // ---- task R25.3 ----
    // Two names for slot 0 and one for slot 1, the name table sorted:
    // `Alpha` (slot 0), `Beta` (slot 1), `Gamma` (slot 0). No shipped image on
    // this host has two names on one slot (dumpbin over System32 and
    // SysWOW64, 2026-09-29), so this file is the measurement.
    fixtures.push(LeniencyFixture {
        name: "names_share_a_slot",
        codes: &[],
        file: aliased_exports(
            is_64_bit,
            &[Exported::Rva(TEXT_RVA), Exported::Rva(TEXT_RVA + 0x10)],
            &[(0, "Alpha"), (1, "Beta"), (0, "Gamma")],
        ),
        probes: vec![],
        names: vec!["Alpha", "Beta", "Gamma"],
        ordinals: 1..3,
        refused: None,
    });

    // ---- task R25.4 ----
    // PE1016: 0x384 names, one slot. The name pointer table starts 8 bytes
    // before the end of `.rdata`'s raw data and runs through its zero fill
    // into `.data`, which holds the last two pointers (`Omega`, `Zeta`); the
    // ordinal table lies wholly in `.zero`'s zero fill (every index 0). So
    // names 2..0x382 have both slots in zero fill — a run *inside* the
    // tables, each pointer 0 (`MZ`) — and names 0, 1, 0x382 and 0x383 are
    // read from the file.
    let names = 0x384u32;
    let mut rdata = vec![0u8; 0x200];
    write32(&mut rdata, 12, RDATA_RVA + 0x100); // Name
    write32(&mut rdata, 16, 1); // Base
    write32(&mut rdata, 20, 1); // NumberOfFunctions
    write32(&mut rdata, 24, names); // NumberOfNames
    write32(&mut rdata, 28, RDATA_RVA + 0x40); // AddressOfFunctions
    write32(&mut rdata, 32, RDATA_RVA + 0x1F8); // AddressOfNames
    write32(&mut rdata, 36, RELOC_RVA); // AddressOfNameOrdinals
    write32(&mut rdata, 0x40, TEXT_RVA);
    rdata[0x100..0x10C].copy_from_slice(b"fixture.dll\0");
    rdata[0x120..0x126].copy_from_slice(b"Alpha\0");
    rdata[0x130..0x135].copy_from_slice(b"Beta\0");
    write32(&mut rdata, 0x1F8, RDATA_RVA + 0x120);
    write32(&mut rdata, 0x1FC, RDATA_RVA + 0x130);
    let mut data = vec![0u8; 0x200];
    write32(&mut data, 0, DATA_RVA + 0x100);
    write32(&mut data, 4, DATA_RVA + 0x110);
    data[0x100..0x106].copy_from_slice(b"Omega\0");
    data[0x110..0x115].copy_from_slice(b"Zeta\0");
    assert_eq!(RDATA_RVA + 0x1F8 + 4 * names, DATA_RVA + 8);
    let mut rdata = Section::rdata(rdata);
    rdata.virtual_size = 0x1000;
    let mut zero = Section::new(
        ".zero",
        RELOC_RVA,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        Vec::new(),
    );
    zero.virtual_size = 0x1000;
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixtures.push(LeniencyFixture {
        name: "names_repeat_in_zero_fill",
        codes: &["PE1016"],
        file: fixture
            .host_loadable()
            .section(Section::text(code.finish()))
            .section(rdata)
            .section(Section::data(data))
            .section(zero)
            .directory(DIRECTORY_EXPORT, RDATA_RVA, 40)
            .build(),
        probes: vec![],
        names: vec!["Alpha", "Beta", "MZ", "Omega", "Zeta"],
        ordinals: 1..2,
        refused: None,
    });

    // PE1015: one block for `.data`'s page whose SizeOfBlock runs 0x600
    // bytes past `.reloc`'s raw data into its zero fill: the pointer entry,
    // then zeros the file holds, then zeros it does not.
    let mut block = Vec::new();
    block.extend_from_slice(&DATA_RVA.to_le_bytes());
    block.extend_from_slice(&0x808u32.to_le_bytes());
    block.extend_from_slice(&(pointer_type << 12).to_le_bytes());
    block.resize(0x200, 0);
    let mut reloc = Section::new(
        ".reloc",
        RELOC_RVA,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        block,
    );
    reloc.virtual_size = 0x1000;
    fixtures.push(LeniencyFixture {
        name: "block_into_zero_fill",
        codes: &["PE1015"],
        file: leniency_base(is_64_bit, pointer.clone())
            .size_of_image(RELOC_RVA + 0x1000)
            .section(reloc)
            .directory(DIRECTORY_BASERELOC, RELOC_RVA, 0x808)
            .build(),
        probes: vec![(DATA_RVA, pointer_width)],
        names: vec![],
        ordinals: 0..0,
        refused: None,
    });

    fixtures
}

// ===========================================================================
// The lenient-loading fixtures (wave 6 task 1)
// ===========================================================================

/// A file `PeImage::load_lenient` is for, at one width, and what the two
/// host legs measure Windows doing with it: the memory manager through
/// `pe_image_host_oracle.rs` (`LOAD_LIBRARY_AS_IMAGE_RESOURCE`) and `ntdll`
/// through `loader_parity_oracle.rs` (`DONT_RESOLVE_DLL_REFERENCES`, a child
/// of the fixture's width). Built by [`lenient_fixtures`]; read by
/// `pe_load_lenient_test.rs` (the typed refusals) and by both oracles (the
/// verdicts, pinned).
pub struct LenientFixture {
    pub name: &'static str,
    pub file: Vec<u8>,
    /// `(rva, length)` byte ranges the child leg reads back from the host's
    /// mapping, for a fixture the loader maps: the `.data` pointer, and for
    /// the truncated ones the tail the file does not hold.
    pub probes: Vec<(u32, u32)>,
}

/// The pointer every lenient fixture keeps at [`DATA_RVA`]: the fixture's
/// own `.text` page, as a VA at the preferred base — the one relocation site.
fn lenient_pointer(is_64_bit: bool) -> Vec<u8> {
    let base = if is_64_bit {
        PREFERRED_BASE_64
    } else {
        PREFERRED_BASE_32
    };
    pointer_bytes(is_64_bit, base)
}

/// The relocation type that moves [`lenient_pointer`].
fn lenient_pointer_type(is_64_bit: bool) -> u16 {
    if is_64_bit {
        IMAGE_REL_BASED_DIR64
    } else {
        IMAGE_REL_BASED_HIGHLOW
    }
}

/// `.text` (a `ret`), `.rdata` (eight zero bytes), `.data` (the pointer at
/// its start, then a ramp), host-loadable, no directories — the base every
/// lenient fixture adds one fault to.
pub fn lenient_base(is_64_bit: bool) -> Fixture {
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let mut data: Vec<u8> = (1..=0x200u32).map(|i| i as u8).collect();
    let pointer = lenient_pointer(is_64_bit);
    data[..pointer.len()].copy_from_slice(&pointer);
    fixture
        .host_loadable()
        .section(Section::text(code.finish()))
        .section(Section::rdata(vec![0u8; 8]))
        .section(Section::data(data))
}

/// A `.reloc` section at [`RELOC_RVA`] holding one 12-byte block for
/// [`DATA_RVA`]'s pointer, padded with zeros to `raw_size` bytes, and the
/// directory declared over the block alone (12 bytes). The padding is what
/// the truncated fixtures cut into.
fn lenient_reloc_section(is_64_bit: bool, raw_size: usize) -> Section {
    let mut block = Vec::new();
    block.extend_from_slice(&DATA_RVA.to_le_bytes());
    block.extend_from_slice(&12u32.to_le_bytes());
    block.extend_from_slice(&(lenient_pointer_type(is_64_bit) << 12).to_le_bytes());
    block.extend_from_slice(&0u16.to_le_bytes());
    block.resize(raw_size, 0);
    Section::new(
        ".reloc",
        RELOC_RVA,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        block,
    )
}

/// `broken_chain`: a relocation directory whose one block is for page
/// `0x9000` of a `0x5000`-byte image. At the preferred base nothing reads
/// it; on a rebase `ntdll` would fault writing there.
pub fn lenient_broken_chain(is_64_bit: bool) -> Vec<u8> {
    lenient_base(is_64_bit)
        .reloc_block(0x9000, &[(lenient_pointer_type(is_64_bit), 0)])
        .build()
}

/// `reloc_slot_past_image`: the relocation directory *slot* past the image,
/// with no `.reloc` section at all.
pub fn lenient_reloc_slot_past_image(is_64_bit: bool) -> Vec<u8> {
    lenient_base(is_64_bit)
        .directory(DIRECTORY_BASERELOC, 0x9000, 0x20)
        .build()
}

/// `iat_past_image`: an IAT directory that starts inside the image and ends
/// past it — the item-24 shape, partly inside, dropped whole.
pub fn lenient_iat_past_image(is_64_bit: bool) -> Vec<u8> {
    lenient_base(is_64_bit)
        .reloc_block(DATA_RVA, &[(lenient_pointer_type(is_64_bit), 0)])
        .directory(DIRECTORY_IAT, SIZE_OF_IMAGE - 0x10, 0x40)
        .build()
}

/// `import_size_garbled`: an ordinary import directory (one name from
/// `kernel32.dll`, descriptors inside `.rdata`) whose directory `Size` is
/// `0xffff` — a field Windows never reads for imports (fix round 1, M2).
pub fn lenient_import_size_garbled(is_64_bit: bool) -> Vec<u8> {
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let thunk = if is_64_bit { 8 } else { 4 };
    let blob = build_import_blob(
        RDATA_RVA,
        thunk,
        &[Library::new(
            "kernel32.dll",
            &[Wanted::Name("GetProcAddress")],
        )],
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let mut data: Vec<u8> = (1..=0x200u32).map(|i| i as u8).collect();
    let pointer = lenient_pointer(is_64_bit);
    data[..pointer.len()].copy_from_slice(&pointer);
    fixture
        .host_loadable()
        .section(Section::text(code.finish()))
        .imports(&blob)
        .section(Section::data(data))
        .reloc_block(DATA_RVA, &[(lenient_pointer_type(is_64_bit), 0)])
        .directory(DIRECTORY_IMPORT, blob.directory_rva, 0xffff)
        .build()
}

/// The `.reloc`-last fixture cut to `keep` bytes of `.reloc`'s `raw_size`
/// declared raw bytes: the file ends inside the last section.
fn lenient_truncated(is_64_bit: bool, raw_size: usize, keep: usize) -> Vec<u8> {
    let mut file = lenient_base(is_64_bit)
        .section(lenient_reloc_section(is_64_bit, raw_size))
        .directory(DIRECTORY_BASERELOC, RELOC_RVA, 12)
        .build();
    // DOS stub, `PE\0\0`, COFF, the optional header with sixteen
    // directories, then 40 bytes a section; `.reloc` is the fourth.
    let section_table = 0x40 + 4 + 20 + if is_64_bit { 112 } else { 96 } + 8 * 16;
    let header = section_table + 3 * 40;
    let reloc_raw = u32::from_le_bytes(file[header + 20..header + 24].try_into().unwrap()) as usize;
    let reloc_raw_size =
        u32::from_le_bytes(file[header + 16..header + 20].try_into().unwrap()) as usize;
    assert_eq!(
        reloc_raw_size, raw_size,
        "the section declares what it was given"
    );
    assert_eq!(reloc_raw + reloc_raw_size, file.len(), ".reloc is last");
    file.truncate(reloc_raw + keep);
    file
}

/// `truncated_file`: `.reloc` is the file's last section (12 bytes of
/// block, `0x200` declared) and the file ends `0x10` bytes into it —
/// mid-sector.
pub fn lenient_truncated_file(is_64_bit: bool) -> Vec<u8> {
    lenient_truncated(is_64_bit, 0x200, 0x10)
}

/// `truncated_sector_boundary`: `.reloc` declares `0x400` and the file
/// holds exactly `0x200` of it — the cut is on a sector boundary inside
/// the declared range (fix round 1, L7: separates "any short declared range"
/// from "a range whose last sector is not complete").
pub fn lenient_truncated_sector_boundary(is_64_bit: bool) -> Vec<u8> {
    lenient_truncated(is_64_bit, 0x400, 0x200)
}

/// `truncated_last_sector`: `.reloc` declares `0x400` and the file holds
/// `0x210` of it — the cut is inside the *last* sector of the last section.
pub fn lenient_truncated_last_sector(is_64_bit: bool) -> Vec<u8> {
    lenient_truncated(is_64_bit, 0x400, 0x210)
}

/// Every lenient fixture at one width, by name.
pub fn lenient_fixtures(is_64_bit: bool) -> Vec<LenientFixture> {
    let pointer = lenient_pointer(is_64_bit).len() as u32;
    vec![
        LenientFixture {
            name: "broken_chain",
            file: lenient_broken_chain(is_64_bit),
            probes: vec![(DATA_RVA, pointer)],
        },
        LenientFixture {
            name: "reloc_slot_past_image",
            file: lenient_reloc_slot_past_image(is_64_bit),
            probes: vec![(DATA_RVA, pointer)],
        },
        LenientFixture {
            name: "iat_past_image",
            file: lenient_iat_past_image(is_64_bit),
            probes: vec![(DATA_RVA, pointer)],
        },
        LenientFixture {
            name: "import_size_garbled",
            file: lenient_import_size_garbled(is_64_bit),
            probes: vec![(DATA_RVA, pointer)],
        },
        LenientFixture {
            name: "truncated_file",
            file: lenient_truncated_file(is_64_bit),
            probes: vec![(DATA_RVA, pointer), (RELOC_RVA, 0x200)],
        },
        LenientFixture {
            name: "truncated_sector_boundary",
            file: lenient_truncated_sector_boundary(is_64_bit),
            probes: vec![(DATA_RVA, pointer), (RELOC_RVA, 0x400)],
        },
        LenientFixture {
            name: "truncated_last_sector",
            file: lenient_truncated_last_sector(is_64_bit),
            probes: vec![(DATA_RVA, pointer), (RELOC_RVA, 0x400)],
        },
    ]
}

pub fn write16(buffer: &mut [u8], at: usize, value: u16) {
    buffer[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn write32(buffer: &mut [u8], at: usize, value: u32) {
    buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn write64(buffer: &mut [u8], at: usize, value: u64) {
    buffer[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

// ---------------------------------------------------------------------------
// The handful of x86-64 instructions the fixtures need
// ---------------------------------------------------------------------------

/// A tiny assembler that tracks the RVA it is emitting at, so a RIP-relative
/// displacement can be computed against the *next* instruction without the test
/// counting bytes by hand. Counting them by hand is how a fixture ends up
/// calling one slot short of the one it meant, which looks exactly like the bug
/// these tests are hunting.
pub struct Asm {
    pub rva: u32,
    pub bytes: Vec<u8>,
}

impl Asm {
    /// Start emitting at `rva`.
    pub fn at(rva: u32) -> Self {
        Asm {
            rva,
            bytes: Vec::new(),
        }
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// RVA of the next byte that will be emitted.
    fn here(&self) -> u32 {
        self.rva + self.bytes.len() as u32
    }

    /// Emit `opcode` followed by a RIP-relative `disp32` that resolves to
    /// `target_rva`.
    fn rip_relative(&mut self, opcode: &[u8], target_rva: u32) {
        let next = self.here() + opcode.len() as u32 + 4;
        let displacement = (target_rva as i64) - (next as i64);
        let displacement = i32::try_from(displacement)
            .expect("a fixture's RIP-relative displacement must fit in 32 bits");
        self.emit(opcode);
        self.emit(&displacement.to_le_bytes());
    }

    /// `sub rsp, imm8`
    pub fn sub_rsp(&mut self, amount: u8) -> &mut Self {
        self.emit(&[0x48, 0x83, 0xEC, amount]);
        self
    }

    /// `add rsp, imm8`
    pub fn add_rsp(&mut self, amount: u8) -> &mut Self {
        self.emit(&[0x48, 0x83, 0xC4, amount]);
        self
    }

    /// `call qword ptr [rip + (target_rva - next)]` — exactly what a compiler
    /// emits for a call through an import address table entry.
    pub fn call_indirect(&mut self, target_rva: u32) -> &mut Self {
        self.rip_relative(&[0xFF, 0x15], target_rva);
        self
    }

    /// `mov rcx, qword ptr [rip + (target_rva - next)]`
    pub fn mov_rcx_from(&mut self, target_rva: u32) -> &mut Self {
        self.rip_relative(&[0x48, 0x8B, 0x0D], target_rva);
        self
    }

    /// `add rax, rcx`
    pub fn add_rax_rcx(&mut self) -> &mut Self {
        self.emit(&[0x48, 0x01, 0xC8]);
        self
    }

    /// `xor eax, eax`
    pub fn zero_eax(&mut self) -> &mut Self {
        self.emit(&[0x31, 0xC0]);
        self
    }

    /// `ret`
    pub fn ret(&mut self) -> &mut Self {
        self.emit(&[0xC3]);
        self
    }

    pub fn finish(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

// ---------------------------------------------------------------------------
// Tables past their readers' ceilings (wave 6 task 11, GW-1 / PS-1)
// ---------------------------------------------------------------------------

/// An import directory at `rva` with `descriptors` descriptors, every one
/// naming the library `bulk.dll` and importing `thunks_each` imports by
/// ordinal (`#1`, `#2`, …) through its own lookup table and its own IAT.
/// IAT slot `k` of descriptor `d` holds `iat_value(d, k)` — the address a
/// loader would have written there, which is what a symbolizer reading a
/// mapped module names. `width` is 4 or 8.
///
/// Order: descriptors (and the null one), every lookup table, every IAT,
/// the library name. Returns the section data (which starts at `rva`) and
/// the RVA of the first IAT slot.
pub fn bulk_import_section(
    rva: u32,
    descriptors: u32,
    thunks_each: u32,
    width: u32,
    iat_value: impl Fn(u32, u32) -> u64,
) -> (Vec<u8>, u32) {
    let table_bytes = width * (thunks_each + 1);
    let descriptors_end = rva + 20 * (descriptors + 1);
    let ilt_start = descriptors_end;
    let iat_start = ilt_start + table_bytes * descriptors;
    let name_rva = iat_start + table_bytes * descriptors;
    let end = name_rva + 16;
    let mut data = vec![0u8; (end - rva) as usize];
    let at = |value: u32| (value - rva) as usize;
    let ordinal_flag: u64 = if width == 8 { 1 << 63 } else { 1 << 31 };
    for d in 0..descriptors {
        let descriptor = at(rva + 20 * d);
        let ilt = ilt_start + table_bytes * d;
        let iat = iat_start + table_bytes * d;
        write32(&mut data, descriptor, ilt);
        write32(&mut data, descriptor + 12, name_rva);
        write32(&mut data, descriptor + 16, iat);
        for k in 0..thunks_each {
            let thunk = ordinal_flag | u64::from(k + 1);
            let value = iat_value(d, k);
            if width == 8 {
                write64(&mut data, at(ilt + 8 * k), thunk);
                write64(&mut data, at(iat + 8 * k), value);
            } else {
                write32(&mut data, at(ilt + 4 * k), thunk as u32);
                write32(&mut data, at(iat + 4 * k), value as u32);
            }
        }
    }
    data[at(name_rva)..at(name_rva) + 9].copy_from_slice(b"bulk.dll\0");
    (data, iat_start)
}

/// A delay-load import directory at `rva` with `descriptors` RVA-based
/// descriptors, every one naming `bulk.dll` and importing `thunks_each`
/// imports by ordinal through its own name table and its own IAT. Same
/// order and return as [`bulk_import_section`].
pub fn bulk_delay_import_section(
    rva: u32,
    descriptors: u32,
    thunks_each: u32,
    width: u32,
) -> (Vec<u8>, u32) {
    let table_bytes = width * (thunks_each + 1);
    let descriptors_end = rva + 32 * (descriptors + 1);
    let int_start = descriptors_end;
    let iat_start = int_start + table_bytes * descriptors;
    let name_rva = iat_start + table_bytes * descriptors;
    let end = name_rva + 16;
    let mut data = vec![0u8; (end - rva) as usize];
    let at = |value: u32| (value - rva) as usize;
    let ordinal_flag: u64 = if width == 8 { 1 << 63 } else { 1 << 31 };
    for d in 0..descriptors {
        let descriptor = at(rva + 32 * d);
        let int = int_start + table_bytes * d;
        let iat = iat_start + table_bytes * d;
        write32(&mut data, descriptor, IMAGE_DELAYLOAD_RVA_BASED);
        write32(&mut data, descriptor + 4, name_rva);
        write32(&mut data, descriptor + 12, iat);
        write32(&mut data, descriptor + 16, int);
        for k in 0..thunks_each {
            let thunk = ordinal_flag | u64::from(k + 1);
            if width == 8 {
                write64(&mut data, at(int + 8 * k), thunk);
            } else {
                write32(&mut data, at(int + 4 * k), thunk as u32);
            }
        }
    }
    data[at(name_rva)..at(name_rva) + 9].copy_from_slice(b"bulk.dll\0");
    (data, iat_start)
}

/// An export directory at `rva` written field by field, with no check the
/// format would make: `Base`, the address table (`functions`), and
/// `names` name-table entries that all point at one string, `name`, each
/// through ordinal index `0`. The directory's declared extent is the
/// 40-byte structure alone, so no function RVA is read as a forwarder.
/// Returns the section data (which starts at `rva`) and the directory's
/// `(rva, size)`.
pub fn raw_export_section(
    rva: u32,
    base: u32,
    functions: &[u32],
    names: u32,
    name: &str,
) -> (Vec<u8>, (u32, u32)) {
    let functions_rva = rva + 40;
    let names_rva = functions_rva + 4 * functions.len() as u32;
    let ordinals_rva = names_rva + 4 * names;
    let string_rva = ordinals_rva + 2 * names;
    let end = string_rva + name.len() as u32 + 1;
    let mut data = vec![0u8; (end - rva) as usize];
    let at = |value: u32| (value - rva) as usize;
    write32(&mut data, 16, base);
    write32(&mut data, 20, functions.len() as u32);
    write32(&mut data, 24, names);
    write32(&mut data, 28, functions_rva);
    write32(&mut data, 32, if names == 0 { 0 } else { names_rva });
    write32(&mut data, 36, if names == 0 { 0 } else { ordinals_rva });
    for (index, function) in functions.iter().enumerate() {
        write32(&mut data, at(functions_rva) + 4 * index, *function);
    }
    for index in 0..names as usize {
        write32(&mut data, at(names_rva) + 4 * index, string_rva);
    }
    data[at(string_rva)..at(string_rva) + name.len()].copy_from_slice(name.as_bytes());
    (data, (rva, 40))
}
