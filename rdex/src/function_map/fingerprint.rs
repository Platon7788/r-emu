//! The content fingerprint of a [`FunctionMap`] (task R7, VectRE request R7).
//!
//! # What is hashed
//!
//! The map's **facts**, and nothing else: `base`, `is_64_bit`, every
//! [`Function`], every [`Candidate`], every [`DataSymbol`], and the managed
//! metadata ([`ManagedImage`]) without its diagnostics. Left out, by name in
//! [`FunctionMap::facts_eq`]'s destructuring and in [`fingerprint`]'s:
//!
//! * `ranges` and `data_segments` — lookup indexes built from `functions` and
//!   `data` by a deterministic sort, so they cannot differ where the facts do
//!   not, and hashing them would only cost time;
//! * `work` — the build's own accounting ([`FunctionMap::build_work`]), a
//!   measurement of how the map was made, not a fact about the image;
//! * `diagnostics` (the map's and the managed image's) — what a reader
//!   skipped or noted. They are carried beside the facts, not in them: the
//!   constructors that wrap [`FunctionMap::of`] prepend the loader's notes
//!   after the build (`of_file`, `of_mapped_memory`), so the same facts read
//!   from a file and from a dump's memory would otherwise never be equal.
//!
//! # The encoding
//!
//! A fixed byte encoding, written here field by field, never `std::hash::Hash`
//! (whose `usize` lengths are platform-wide and whose `Hasher`s are not stable
//! across Rust versions): integers little-endian at their own width, every
//! length a `u64`, every string its UTF-8 bytes after its length, every
//! `Option` and `Result` a tag byte, and every enum variant a **tag written
//! out below**, not its discriminant, so reordering a declaration cannot move
//! a fingerprint. Every variable-length item is length-prefixed and every
//! variant tagged, so the encoding decodes back to the facts: two maps with
//! different facts have different encodings, and the same fingerprint for
//! them would be a SHA-256 collision.
//!
//! Every struct is taken apart with an exhaustive `let` pattern and every
//! enum with an exhaustive `match`, so a field or a variant added to any of
//! them is a compile error here until someone decides whether it is a fact.
//! Two rules keep that decision honest, both enforced by
//! `function_map::facts_tests` reading this file: a field bound `_` here must
//! be one of its `NON_FACT_FIELDS`, which `==` leaves out too; and every
//! `Option` is written through [`Encoder::option`], never matched by hand, so
//! each one is asked for a test that changes the value inside `Some`.
//!
//! The encoding opens with [`DOMAIN`], which names its version. A change to
//! what is hashed or how is a new domain string, and the recorded
//! fingerprints (`function_map::facts_tests::the_fingerprint_of_every_variant_is_recorded`,
//! `tests/function_map_test.rs`) go red by name until they are re-taken.

use std::ops::Range;

use sha2::{Digest, Sha256};

use super::{
    Candidate, CandidateReason, DataKind, DataSymbol, Evidence, Function, FunctionCode,
    FunctionMap, FunctionMapFingerprint, HeaderName, Name, NameSource,
};
use crate::cancel::{Cancelled, Checkpoint};
use crate::clr_metadata::{
    AssemblyVersion, ClrStream, ClrTable, HeapBytes, IlBody, IlBodyError, ManagedAssembly,
    ManagedAssemblyRef, ManagedCustomAttribute, ManagedField, ManagedGenericParam, ManagedImage,
    ManagedMemberRef, ManagedMethod, ManagedModule, ManagedParam, ManagedType, ManagedTypeRef,
    Token,
};
use crate::pe_imports::ImportName;
use crate::pe_seeds::{CxxFuncletKind, EntryKind};

/// The first bytes of every encoding: what it is, and its version.
pub(super) const DOMAIN: &[u8] = b"rdex::function_map::FunctionMap facts v2\0";

/// How many encoded bytes are gathered before they are handed to SHA-256:
/// one `update` per field would spend more on calls than on hashing.
const CHUNK: usize = 64 * 1024;

/// The fingerprint of `map`'s facts — see the module doc.
pub(super) fn fingerprint(map: &FunctionMap) -> FunctionMapFingerprint {
    crate::cancel::uncancelled(fingerprint_with(map, &Checkpoint::never()))
}

/// [`fingerprint`] asking `checkpoint` once per [`CHUNK`] hashed (task R8):
/// the last step of a build, 65 ms on Chromium x64's 555,911 functions
/// (task R7), so it is a piece of the build a cancel must be able to stop.
/// A chunk is 64 KiB of encoding, about 0.1 ms of work, so the probe is
/// asked about 10,000 times a second here — each ask a flag load and one
/// call.
pub(super) fn fingerprint_with(
    map: &FunctionMap,
    checkpoint: &Checkpoint<'_>,
) -> Result<FunctionMapFingerprint, Cancelled> {
    let FunctionMap {
        base,
        is_64_bit,
        functions,
        candidates,
        data,
        ranges: _,
        data_segments: _,
        work: _,
        diagnostics: _,
        managed,
        fingerprint: _,
        x86_discovery: _,
    } = map;
    let mut e = Encoder::new(checkpoint);
    e.bytes_raw(DOMAIN);
    e.u64(*base);
    e.bool(*is_64_bit);
    e.seq(functions, Encoder::function);
    e.seq(candidates, Encoder::candidate);
    e.seq(data, Encoder::data_symbol);
    e.option(managed.as_deref(), Encoder::managed);
    let fingerprint = e.finish();
    checkpoint.finish(fingerprint)
}

struct Encoder<'c, 'p> {
    hasher: Sha256,
    buffer: Vec<u8>,
    /// Asked once per chunk hashed; once it says cancelled, `seq` stops.
    checkpoint: &'c Checkpoint<'p>,
    stopped: bool,
}

impl<'c, 'p> Encoder<'c, 'p> {
    fn new(checkpoint: &'c Checkpoint<'p>) -> Self {
        Encoder {
            hasher: Sha256::new(),
            buffer: Vec::with_capacity(CHUNK),
            checkpoint,
            stopped: false,
        }
    }

    fn finish(mut self) -> FunctionMapFingerprint {
        self.hasher.update(&self.buffer);
        FunctionMapFingerprint(self.hasher.finalize().into())
    }

    fn bytes_raw(&mut self, bytes: &[u8]) {
        if self.buffer.len() + bytes.len() > CHUNK {
            self.hasher.update(&self.buffer);
            self.buffer.clear();
            self.stopped = self.checkpoint.poll();
            if bytes.len() > CHUNK {
                self.hasher.update(bytes);
                return;
            }
        }
        self.buffer.extend_from_slice(bytes);
    }

    fn u8(&mut self, v: u8) {
        self.bytes_raw(&[v]);
    }
    fn u16(&mut self, v: u16) {
        self.bytes_raw(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.bytes_raw(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.bytes_raw(&v.to_le_bytes());
    }
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn len(&mut self, len: usize) {
        // `usize` is at most 64 bits on every target Rust supports.
        self.u64(len as u64);
    }
    fn bytes(&mut self, v: &[u8]) {
        self.len(v.len());
        self.bytes_raw(v);
    }
    fn str(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }
    fn range(&mut self, v: &Range<u32>) {
        self.u32(v.start);
        self.u32(v.end);
    }
    fn token(&mut self, v: Token) {
        self.u32(v.0);
    }
    fn seq<T>(&mut self, items: &[T], mut each: impl FnMut(&mut Self, &T)) {
        self.len(items.len());
        for item in items {
            if self.stopped {
                return;
            }
            each(self, item);
        }
    }
    fn option<T>(&mut self, v: Option<T>, each: impl FnOnce(&mut Self, T)) {
        match v {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                each(self, v);
            }
        }
    }

    // --- The map's vocabulary.

    fn function(&mut self, f: &Function) {
        let Function {
            start,
            extent,
            fragments,
            name,
            source,
            aliases,
            evidence,
            code,
        } = f;
        self.u32(*start);
        self.option(extent.as_ref(), Self::range);
        self.seq(fragments, Self::range);
        self.name(name);
        self.name_source(*source);
        self.seq(aliases, |e, (name, source)| {
            e.name(name);
            e.name_source(*source);
        });
        self.seq(evidence, Self::evidence);
        self.function_code(*code);
    }

    fn function_code(&mut self, code: FunctionCode) {
        self.u8(match code {
            FunctionCode::Native => 1,
            FunctionCode::Il => 2,
        });
    }

    fn candidate(&mut self, c: &Candidate) {
        let Candidate {
            start,
            evidence,
            reason,
        } = c;
        self.u32(*start);
        self.seq(evidence, Self::evidence);
        self.candidate_reason(*reason);
    }

    fn candidate_reason(&mut self, reason: CandidateReason) {
        match reason {
            CandidateReason::Unproven => self.u8(0),
            CandidateReason::InsideBody { owner } => {
                self.u8(1);
                self.u32(owner);
            }
            CandidateReason::ProposerDemoted { proposer } => {
                self.u8(2);
                self.u32(proposer);
            }
            CandidateReason::ScopeFunclet { owner } => {
                self.u8(3);
                self.u32(owner);
            }
            CandidateReason::JumpThunkTarget { target } => {
                self.u8(4);
                self.u32(target);
            }
            CandidateReason::ImportThunk { iat_rva } => {
                self.u8(5);
                self.u32(iat_rva);
            }
            CandidateReason::Overlap { instruction } => {
                self.u8(6);
                self.u32(instruction);
            }
            CandidateReason::BodyInconsistent { at } => {
                self.u8(7);
                self.u32(at);
            }
            CandidateReason::NotJudged => self.u8(8),
            CandidateReason::NotInGuardTable => self.u8(9),
            CandidateReason::NoRelocations => self.u8(10),
            CandidateReason::MachineNotI386 => self.u8(11),
            CandidateReason::Data => self.u8(12),
        }
    }

    fn data_symbol(&mut self, d: &DataSymbol) {
        let DataSymbol {
            start,
            extent,
            name,
            source,
            kind,
        } = d;
        self.u32(*start);
        self.option(extent.as_ref(), Self::range);
        self.str(name);
        self.name_source(*source);
        self.data_kind(*kind);
    }

    fn data_kind(&mut self, kind: DataKind) {
        self.u8(match kind {
            DataKind::VTable => 1,
            DataKind::Rtti => 2,
            DataKind::TypeDescriptor => 3,
            DataKind::GuardTable => 4,
            DataKind::IatSlot => 5,
            DataKind::TlsDirectory => 6,
            DataKind::TlsCallbackArray => 7,
            DataKind::LoadConfig => 8,
            DataKind::ExportDirectory => 9,
            DataKind::ExportedData => 10,
        });
    }

    fn name(&mut self, n: &Name) {
        match n {
            Name::Exported(name) => {
                self.u8(1);
                self.str(name);
            }
            Name::ExportedOrdinal(ordinal) => {
                self.u8(2);
                self.u16(*ordinal);
            }
            Name::HeaderDerived(header) => {
                self.u8(3);
                self.header_name(*header);
            }
            Name::TlsCallback { index } => {
                self.u8(4);
                self.u32(*index);
            }
            Name::ImportThunk { library, name } => {
                self.u8(5);
                self.str(library);
                self.import_name(name);
            }
            Name::VtableSlot {
                class,
                for_base,
                slot,
            } => {
                self.u8(6);
                self.str(class);
                self.option(for_base.as_deref(), Self::str);
                self.u16(*slot);
            }
            Name::Synthetic => self.u8(7),
            Name::ManagedMethod { type_name, method } => {
                self.u8(8);
                self.str(type_name);
                self.str(method);
            }
        }
    }

    fn import_name(&mut self, n: &ImportName) {
        match n {
            ImportName::Named(name) => {
                self.u8(1);
                self.str(name);
            }
            ImportName::Ordinal(ordinal) => {
                self.u8(2);
                self.u16(*ordinal);
            }
        }
    }

    fn header_name(&mut self, header: HeaderName) {
        self.u8(match header {
            HeaderName::DllEntryPoint => 1,
            HeaderName::Start => 2,
        });
    }

    fn name_source(&mut self, s: NameSource) {
        self.u8(match s {
            NameSource::ExportTable => 1,
            NameSource::EntryPoint => 2,
            NameSource::TlsDirectory => 3,
            NameSource::ImportDirectory => 4,
            NameSource::Rtti => 5,
            NameSource::LoadConfig => 6,
            NameSource::DataDirectory => 7,
            NameSource::Address => 8,
            NameSource::ClrMetadata => 9,
        });
    }

    fn evidence(&mut self, v: &Evidence) {
        match v {
            Evidence::Pdata { begin, end } => {
                self.u8(1);
                self.u32(*begin);
                self.u32(*end);
            }
            Evidence::Fragment { begin, end } => {
                self.u8(2);
                self.u32(*begin);
                self.u32(*end);
            }
            Evidence::Seed(kind) => {
                self.u8(3);
                self.entry_kind(kind);
            }
            Evidence::DirectCall { site } => {
                self.u8(4);
                self.u32(*site);
            }
            Evidence::DelayLoadStub { iat_rva } => {
                self.u8(5);
                self.u32(*iat_rva);
            }
            Evidence::RelocatedPointer { site } => {
                self.u8(6);
                self.u32(*site);
            }
            Evidence::CodeImmediate { site } => {
                self.u8(10);
                self.u32(*site);
            }
            Evidence::JumpThunkTarget { site } => {
                self.u8(11);
                self.u32(*site);
            }
            Evidence::VtableSlot {
                vtable,
                class,
                slot,
            } => {
                self.u8(7);
                self.u64(*vtable);
                self.option(class.as_deref(), Self::str);
                self.u16(*slot);
            }
            Evidence::ImportThunk { iat_rva } => {
                self.u8(8);
                self.u32(*iat_rva);
            }
            Evidence::MethodDef { token } => {
                self.u8(9);
                self.token(*token);
            }
        }
    }

    fn entry_kind(&mut self, k: &EntryKind) {
        match k {
            EntryKind::EntryPoint => self.u8(1),
            EntryKind::DllMain => self.u8(2),
            EntryKind::TlsCallback => self.u8(3),
            EntryKind::GuardCfFunction { flags, xfg_hash } => {
                self.u8(4);
                self.u8(*flags);
                self.option(*xfg_hash, Self::u64);
            }
            EntryKind::GuardEhContinuation => self.u8(5),
            EntryKind::GuardAddressTakenIatEntry => self.u8(6),
            EntryKind::GuardLongJumpTarget => self.u8(7),
            EntryKind::SeHandler => self.u8(8),
            EntryKind::Export { ordinal } => {
                self.u8(9);
                self.u32(*ordinal);
            }
            EntryKind::ScopeFilter => self.u8(10),
            EntryKind::ScopeHandler => self.u8(11),
            EntryKind::CxxFunclet { kind } => {
                self.u8(12);
                self.cxx_funclet_kind(*kind);
            }
            EntryKind::ExceptionHandler => self.u8(13),
        }
    }

    fn cxx_funclet_kind(&mut self, kind: CxxFuncletKind) {
        self.u8(match kind {
            CxxFuncletKind::Catch => 1,
            CxxFuncletKind::UnwindAction => 2,
            CxxFuncletKind::SeparatedSegment => 3,
        });
    }

    // --- A managed image's metadata, its diagnostics left out.

    fn managed(&mut self, m: &ManagedImage) {
        let ManagedImage {
            version,
            root_version,
            streams,
            uncompressed_tables,
            tables_version,
            heap_sizes,
            valid,
            sorted,
            tables,
            heap_bytes,
            module,
            types,
            type_refs,
            member_refs,
            custom_attributes,
            assembly,
            assembly_refs,
            entry_point,
            native_entry_point,
            diagnostics: _,
        } = m;
        self.str(version);
        self.u16(root_version.0);
        self.u16(root_version.1);
        self.seq(streams, |e, s| {
            let ClrStream { name, offset, size } = s;
            e.str(name);
            e.u32(*offset);
            e.u32(*size);
        });
        self.bool(*uncompressed_tables);
        self.u8(tables_version.0);
        self.u8(tables_version.1);
        self.u8(*heap_sizes);
        self.u64(*valid);
        self.u64(*sorted);
        self.seq(tables, |e, t| {
            let ClrTable {
                rows,
                row_size,
                offset,
            } = t;
            e.u32(*rows);
            e.u32(*row_size);
            e.u32(*offset);
        });
        let HeapBytes {
            strings,
            user_strings,
            guid,
            blob,
        } = heap_bytes;
        self.u32(*strings);
        self.u32(*user_strings);
        self.u32(*guid);
        self.u32(*blob);
        let ManagedModule {
            generation,
            name,
            mvid,
        } = module;
        self.u16(*generation);
        self.str(name);
        self.option(mvid.as_ref(), |e, mvid| e.bytes_raw(mvid));
        self.seq(types, Self::managed_type);
        self.seq(type_refs, |e, r| {
            let ManagedTypeRef {
                token,
                resolution_scope,
                namespace,
                name,
            } = r;
            e.token(*token);
            e.option(*resolution_scope, Self::token);
            e.str(namespace);
            e.str(name);
        });
        self.seq(member_refs, |e, r| {
            let ManagedMemberRef {
                token,
                parent,
                name,
                signature,
            } = r;
            e.token(*token);
            e.token(*parent);
            e.str(name);
            e.bytes(signature);
        });
        self.seq(custom_attributes, |e, a| {
            let ManagedCustomAttribute {
                token,
                parent,
                constructor,
                value,
            } = a;
            e.token(*token);
            e.token(*parent);
            e.token(*constructor);
            e.bytes(value);
        });
        self.option(assembly.as_ref(), |e, a| {
            let ManagedAssembly {
                hash_algorithm,
                version,
                flags,
                public_key,
                name,
                culture,
            } = a;
            e.u32(*hash_algorithm);
            e.assembly_version(*version);
            e.u32(*flags);
            e.bytes(public_key);
            e.str(name);
            e.str(culture);
        });
        self.seq(assembly_refs, |e, r| {
            let ManagedAssemblyRef {
                token,
                version,
                flags,
                public_key_or_token,
                name,
                culture,
                hash_value,
            } = r;
            e.token(*token);
            e.assembly_version(*version);
            e.u32(*flags);
            e.bytes(public_key_or_token);
            e.str(name);
            e.str(culture);
            e.bytes(hash_value);
        });
        self.option(*entry_point, Self::token);
        self.option(*native_entry_point, Self::u32);
    }

    fn assembly_version(&mut self, v: AssemblyVersion) {
        let AssemblyVersion {
            major,
            minor,
            build,
            revision,
        } = v;
        self.u16(major);
        self.u16(minor);
        self.u16(build);
        self.u16(revision);
    }

    fn generic_param(&mut self, p: &ManagedGenericParam) {
        let ManagedGenericParam {
            token,
            number,
            flags,
            name,
        } = p;
        self.token(*token);
        self.u16(*number);
        self.u16(*flags);
        self.str(name);
    }

    fn managed_type(&mut self, t: &ManagedType) {
        let ManagedType {
            token,
            flags,
            namespace,
            name,
            full_name,
            extends,
            enclosing,
            generic_params,
            fields,
            methods,
        } = t;
        self.token(*token);
        self.u32(*flags);
        self.str(namespace);
        self.str(name);
        self.str(full_name);
        self.option(*extends, Self::token);
        self.option(*enclosing, Self::token);
        self.seq(generic_params, Self::generic_param);
        self.seq(fields, |e, f| {
            let ManagedField {
                token,
                flags,
                name,
                signature,
            } = f;
            e.token(*token);
            e.u16(*flags);
            e.str(name);
            e.bytes(signature);
        });
        self.seq(methods, Self::managed_method);
    }

    fn managed_method(&mut self, m: &ManagedMethod) {
        let ManagedMethod {
            token,
            rva,
            impl_flags,
            flags,
            name,
            signature,
            il_body,
            params,
            generic_params,
        } = m;
        self.token(*token);
        self.option(*rva, Self::u32);
        self.u16(*impl_flags);
        self.u16(*flags);
        self.str(name);
        self.bytes(signature);
        self.option(il_body.as_ref(), |e, body| match body {
            Ok(body) => {
                e.u8(0);
                e.il_body(body);
            }
            Err(error) => {
                e.u8(1);
                e.il_body_error(error);
            }
        });
        self.seq(params, |e, p| {
            let ManagedParam {
                token,
                flags,
                sequence,
                name,
            } = p;
            e.token(*token);
            e.u16(*flags);
            e.u16(*sequence);
            e.str(name);
        });
        self.seq(generic_params, Self::generic_param);
    }

    fn il_body(&mut self, b: &IlBody) {
        let IlBody {
            header_size,
            code_size,
            max_stack,
            local_var_sig,
            more_sections,
            init_locals,
        } = b;
        self.u32(*header_size);
        self.u32(*code_size);
        self.u16(*max_stack);
        self.option(*local_var_sig, Self::token);
        self.bool(*more_sections);
        self.bool(*init_locals);
    }

    fn il_body_error(&mut self, error: &IlBodyError) {
        match error {
            IlBodyError::HeaderNotInFile => self.u8(1),
            IlBodyError::NeitherTinyNorFat { first } => {
                self.u8(2);
                self.u8(*first);
            }
            IlBodyError::FatHeaderNotInFile => self.u8(3),
            IlBodyError::FatHeaderNotTwelveBytes { size } => {
                self.u8(4);
                self.u32(*size);
            }
            IlBodyError::LocalSignatureNotStandAloneSig { token } => {
                self.u8(5);
                self.u32(*token);
            }
            IlBodyError::CodeNotInFile {
                header_size,
                code_size,
            } => {
                self.u8(6);
                self.u32(*header_size);
                self.u32(*code_size);
            }
            IlBodyError::PastVirtualSize { end, virtual_end } => {
                self.u8(7);
                self.u32(*end);
                self.u32(*virtual_end);
            }
        }
    }
}

/// `a` and `b` hold the same managed metadata, their diagnostics aside —
/// [`FunctionMap::facts_eq`]'s half for a managed image.
pub(super) fn managed_facts_eq(a: &ManagedImage, b: &ManagedImage) -> bool {
    let ManagedImage {
        version,
        root_version,
        streams,
        uncompressed_tables,
        tables_version,
        heap_sizes,
        valid,
        sorted,
        tables,
        heap_bytes,
        module,
        types,
        type_refs,
        member_refs,
        custom_attributes,
        assembly,
        assembly_refs,
        entry_point,
        native_entry_point,
        diagnostics: _,
    } = a;
    *version == b.version
        && *root_version == b.root_version
        && *streams == b.streams
        && *uncompressed_tables == b.uncompressed_tables
        && *tables_version == b.tables_version
        && *heap_sizes == b.heap_sizes
        && *valid == b.valid
        && *sorted == b.sorted
        && *tables == b.tables
        && *heap_bytes == b.heap_bytes
        && *module == b.module
        && *types == b.types
        && *type_refs == b.type_refs
        && *member_refs == b.member_refs
        && *custom_attributes == b.custom_attributes
        && *assembly == b.assembly
        && *assembly_refs == b.assembly_refs
        && *entry_point == b.entry_point
        && *native_entry_point == b.native_entry_point
}

/// One value of every variant of every enum the encoding tags, each list built
/// by [`every_variant_of!`] from `pattern => value` pairs: the patterns are
/// matched exhaustively, so a variant added to any of these enums does not
/// compile here until it has a sample, and each sample is checked to be the
/// variant its pattern names. Used by the tag test below and by
/// `function_map::facts_tests`, which holds its hand-built map to the same
/// lists.
#[cfg(test)]
pub(super) mod samples {
    use super::*;

    /// `pattern => value` pairs: an exhaustive match over the patterns (a new
    /// variant is a compile error; a repeated one is `unreachable_patterns`),
    /// and each value must be the variant of its own pattern.
    macro_rules! every_variant_of {
        ($ty:ty; $($pat:pat => $value:expr),+ $(,)?) => {{
            fn exhaustive(x: &$ty) {
                match x {
                    $($pat => {}),+
                }
            }
            let values: Vec<$ty> = vec![$($value),+];
            let patterns: Vec<(&str, fn(&$ty) -> bool)> =
                vec![$((stringify!($pat), |v: &$ty| matches!(v, $pat))),+];
            for (value, (pattern, is)) in values.iter().zip(&patterns) {
                exhaustive(value);
                assert!(is(value), "the sample for `{pattern}` is another variant");
            }
            values
        }};
    }

    pub(crate) fn names() -> Vec<Name> {
        every_variant_of!(Name;
            Name::Exported(_) => Name::Exported("a".to_string()),
            Name::ExportedOrdinal(_) => Name::ExportedOrdinal(1),
            Name::HeaderDerived(_) => Name::HeaderDerived(HeaderName::Start),
            Name::TlsCallback { .. } => Name::TlsCallback { index: 1 },
            Name::ImportThunk { .. } => Name::ImportThunk {
                library: "L".to_string(),
                name: ImportName::Ordinal(1),
            },
            Name::VtableSlot { .. } => Name::VtableSlot {
                class: "C".to_string(),
                for_base: None,
                slot: 1,
            },
            Name::Synthetic => Name::Synthetic,
            Name::ManagedMethod { .. } => Name::ManagedMethod {
                type_name: "T".to_string(),
                method: "M".to_string(),
            },
        )
    }

    pub(crate) fn header_names() -> Vec<HeaderName> {
        every_variant_of!(HeaderName;
            HeaderName::DllEntryPoint => HeaderName::DllEntryPoint,
            HeaderName::Start => HeaderName::Start,
        )
    }

    pub(crate) fn import_names() -> Vec<ImportName> {
        every_variant_of!(ImportName;
            ImportName::Named(_) => ImportName::Named("n".to_string()),
            ImportName::Ordinal(_) => ImportName::Ordinal(1),
        )
    }

    pub(crate) fn name_sources() -> Vec<NameSource> {
        every_variant_of!(NameSource;
            NameSource::ExportTable => NameSource::ExportTable,
            NameSource::EntryPoint => NameSource::EntryPoint,
            NameSource::TlsDirectory => NameSource::TlsDirectory,
            NameSource::ImportDirectory => NameSource::ImportDirectory,
            NameSource::Rtti => NameSource::Rtti,
            NameSource::LoadConfig => NameSource::LoadConfig,
            NameSource::DataDirectory => NameSource::DataDirectory,
            NameSource::Address => NameSource::Address,
            NameSource::ClrMetadata => NameSource::ClrMetadata,
        )
    }

    pub(crate) fn candidate_reasons() -> Vec<CandidateReason> {
        every_variant_of!(CandidateReason;
            CandidateReason::Unproven => CandidateReason::Unproven,
            CandidateReason::InsideBody { .. } => CandidateReason::InsideBody { owner: 1 },
            CandidateReason::ProposerDemoted { .. } => CandidateReason::ProposerDemoted { proposer: 1 },
            CandidateReason::ScopeFunclet { .. } => CandidateReason::ScopeFunclet { owner: 1 },
            CandidateReason::JumpThunkTarget { .. } => CandidateReason::JumpThunkTarget { target: 1 },
            CandidateReason::ImportThunk { .. } => CandidateReason::ImportThunk { iat_rva: 1 },
            CandidateReason::Overlap { .. } => CandidateReason::Overlap { instruction: 1 },
            CandidateReason::BodyInconsistent { .. } => CandidateReason::BodyInconsistent { at: 1 },
            CandidateReason::NotJudged => CandidateReason::NotJudged,
            CandidateReason::NotInGuardTable => CandidateReason::NotInGuardTable,
            CandidateReason::NoRelocations => CandidateReason::NoRelocations,
            CandidateReason::MachineNotI386 => CandidateReason::MachineNotI386,
            CandidateReason::Data => CandidateReason::Data,
        )
    }

    pub(crate) fn evidence() -> Vec<Evidence> {
        every_variant_of!(Evidence;
            Evidence::Pdata { .. } => Evidence::Pdata { begin: 1, end: 2 },
            Evidence::Fragment { .. } => Evidence::Fragment { begin: 1, end: 2 },
            Evidence::Seed(_) => Evidence::Seed(EntryKind::EntryPoint),
            Evidence::DirectCall { .. } => Evidence::DirectCall { site: 1 },
            Evidence::DelayLoadStub { .. } => Evidence::DelayLoadStub { iat_rva: 1 },
            Evidence::RelocatedPointer { .. } => Evidence::RelocatedPointer { site: 1 },
            Evidence::CodeImmediate { .. } => Evidence::CodeImmediate { site: 1 },
            Evidence::JumpThunkTarget { .. } => Evidence::JumpThunkTarget { site: 1 },
            Evidence::VtableSlot { .. } => Evidence::VtableSlot {
                vtable: 1,
                class: None,
                slot: 1,
            },
            Evidence::ImportThunk { .. } => Evidence::ImportThunk { iat_rva: 1 },
            Evidence::MethodDef { .. } => Evidence::MethodDef { token: Token(1) },
        )
    }

    pub(crate) fn entry_kinds() -> Vec<EntryKind> {
        every_variant_of!(EntryKind;
            EntryKind::EntryPoint => EntryKind::EntryPoint,
            EntryKind::DllMain => EntryKind::DllMain,
            EntryKind::TlsCallback => EntryKind::TlsCallback,
            EntryKind::GuardCfFunction { .. } => EntryKind::GuardCfFunction {
                flags: 0,
                xfg_hash: None,
            },
            EntryKind::GuardEhContinuation => EntryKind::GuardEhContinuation,
            EntryKind::GuardAddressTakenIatEntry => EntryKind::GuardAddressTakenIatEntry,
            EntryKind::GuardLongJumpTarget => EntryKind::GuardLongJumpTarget,
            EntryKind::SeHandler => EntryKind::SeHandler,
            EntryKind::Export { .. } => EntryKind::Export { ordinal: 1 },
            EntryKind::ScopeFilter => EntryKind::ScopeFilter,
            EntryKind::ScopeHandler => EntryKind::ScopeHandler,
            EntryKind::CxxFunclet { .. } => EntryKind::CxxFunclet {
                kind: CxxFuncletKind::Catch,
            },
            EntryKind::ExceptionHandler => EntryKind::ExceptionHandler,
        )
    }

    pub(crate) fn cxx_funclet_kinds() -> Vec<CxxFuncletKind> {
        every_variant_of!(CxxFuncletKind;
            CxxFuncletKind::Catch => CxxFuncletKind::Catch,
            CxxFuncletKind::UnwindAction => CxxFuncletKind::UnwindAction,
            CxxFuncletKind::SeparatedSegment => CxxFuncletKind::SeparatedSegment,
        )
    }

    pub(crate) fn function_codes() -> Vec<FunctionCode> {
        every_variant_of!(FunctionCode;
            FunctionCode::Native => FunctionCode::Native,
            FunctionCode::Il => FunctionCode::Il,
        )
    }

    pub(crate) fn data_kinds() -> Vec<DataKind> {
        every_variant_of!(DataKind;
            DataKind::VTable => DataKind::VTable,
            DataKind::Rtti => DataKind::Rtti,
            DataKind::TypeDescriptor => DataKind::TypeDescriptor,
            DataKind::GuardTable => DataKind::GuardTable,
            DataKind::IatSlot => DataKind::IatSlot,
            DataKind::TlsDirectory => DataKind::TlsDirectory,
            DataKind::TlsCallbackArray => DataKind::TlsCallbackArray,
            DataKind::LoadConfig => DataKind::LoadConfig,
            DataKind::ExportDirectory => DataKind::ExportDirectory,
            DataKind::ExportedData => DataKind::ExportedData,
        )
    }

    pub(crate) fn il_body_errors() -> Vec<IlBodyError> {
        every_variant_of!(IlBodyError;
            IlBodyError::HeaderNotInFile => IlBodyError::HeaderNotInFile,
            IlBodyError::NeitherTinyNorFat { .. } => IlBodyError::NeitherTinyNorFat { first: 1 },
            IlBodyError::FatHeaderNotInFile => IlBodyError::FatHeaderNotInFile,
            IlBodyError::FatHeaderNotTwelveBytes { .. } => {
                IlBodyError::FatHeaderNotTwelveBytes { size: 1 }
            },
            IlBodyError::LocalSignatureNotStandAloneSig { .. } => {
                IlBodyError::LocalSignatureNotStandAloneSig { token: 1 }
            },
            IlBodyError::CodeNotInFile { .. } => IlBodyError::CodeNotInFile {
                header_size: 1,
                code_size: 1,
            },
            IlBodyError::PastVirtualSize { .. } => IlBodyError::PastVirtualSize {
                end: 1,
                virtual_end: 1,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::samples;
    use super::*;

    /// The bytes `write` hands the encoder (well under one chunk, so all of
    /// them are still in the buffer).
    fn encoded(write: impl FnOnce(&mut Encoder<'_, '_>)) -> Vec<u8> {
        let never = Checkpoint::never();
        let mut e = Encoder::new(&never);
        write(&mut e);
        e.buffer
    }

    /// The first byte each variant writes — its tag — must differ from every
    /// other variant's of the same enum. Payloads are not what this checks:
    /// two variants with the same tag and payloads of different lengths
    /// still encode differently, and the decodability argument in the module
    /// doc needs the tags themselves to be distinct.
    fn tags_are_distinct<T: std::fmt::Debug>(
        what: &str,
        values: &[T],
        write: fn(&mut Encoder, &T),
    ) {
        let mut seen: Vec<(u8, &T)> = Vec::new();
        for value in values {
            let bytes = encoded(|e| write(e, value));
            let tag = *bytes.first().expect("every variant writes a tag");
            if let Some((_, other)) = seen.iter().find(|(t, _)| *t == tag) {
                panic!(
                    "{what}: {value:?} and {other:?} are both written with tag {tag}; every variant of an enum the fingerprint encodes needs its own tag, or two maps with different facts share a fingerprint"
                );
            }
            seen.push((tag, value));
        }
    }

    #[test]
    fn every_variant_of_every_encoded_enum_has_its_own_tag() {
        tags_are_distinct("Name", &samples::names(), |e, v| e.name(v));
        tags_are_distinct("HeaderName", &samples::header_names(), |e, v| {
            e.header_name(*v)
        });
        tags_are_distinct("ImportName", &samples::import_names(), |e, v| {
            e.import_name(v)
        });
        tags_are_distinct("NameSource", &samples::name_sources(), |e, v| {
            e.name_source(*v)
        });
        tags_are_distinct("CandidateReason", &samples::candidate_reasons(), |e, v| {
            e.candidate_reason(*v)
        });
        tags_are_distinct("Evidence", &samples::evidence(), |e, v| e.evidence(v));
        tags_are_distinct("EntryKind", &samples::entry_kinds(), |e, v| e.entry_kind(v));
        tags_are_distinct("CxxFuncletKind", &samples::cxx_funclet_kinds(), |e, v| {
            e.cxx_funclet_kind(*v)
        });
        tags_are_distinct("FunctionCode", &samples::function_codes(), |e, v| {
            e.function_code(*v)
        });
        tags_are_distinct("DataKind", &samples::data_kinds(), |e, v| e.data_kind(*v));
        tags_are_distinct("IlBodyError", &samples::il_body_errors(), |e, v| {
            e.il_body_error(v)
        });
        // `Option` and `Result`: the two tags each writes.
        let none = encoded(|e| e.option(None::<u32>, Encoder::u32));
        let some = encoded(|e| e.option(Some(0u32), Encoder::u32));
        assert_ne!(none[0], some[0], "Option's None and Some share a tag");
    }
}
