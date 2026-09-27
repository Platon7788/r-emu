//! What one metadata row costs the .NET metadata reader in memory — wave 6
//! task 12, fix round 1 (review M1).
//!
//! `MAX_CLR_TOTAL_ROWS` bounds the rows a read walks; this measures what a
//! row walked **holds**: a synthetic root of `ROWS` rows of one table the
//! reader walks is read under a counting global allocator, and the heap at
//! the read's peak (beyond the input's own bytes, allocated before) is
//! divided by the rows. Every row's names point at one short name, so the
//! figure is the struct and bookkeeping a row costs, not the names' bytes —
//! those are bounded apart, by `MAX_CLR_HEAP_BYTES_COPIED`.
//!
//! The figures are printed (`cargo test -p rdex --test clr_metadata_memory
//! -- --nocapture`), quoted in `MAX_CLR_TOTAL_ROWS`'s doc, and each held
//! under [`BYTES_PER_ROW_CAP`], so a change that makes a row dearer is red
//! here rather than a surprise at the ceiling. No `csc.exe` is needed: the
//! roots are built by `clr_fixture::Synthetic`.

mod clr_fixture;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use clr_fixture::Synthetic;
use rdex::clr_metadata::{read_clr_metadata, table};

/// Counts the bytes currently allocated, and the most since [`peak_of`]
/// began.
struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded to `System` unchanged; the counters only
// observe the sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded as received.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded as received.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                let grow = new_size - layout.size();
                let now = CURRENT.fetch_add(grow, Ordering::Relaxed) + grow;
                PEAK.fetch_max(now, Ordering::Relaxed);
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The bytes allocated at the peak of `f`, above what was allocated when it
/// started.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let start = CURRENT.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let out = f();
    (out, PEAK.load(Ordering::Relaxed) - start)
}

/// The counters are process-wide: one measurement at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Rows per measurement: below 2^16, so every simple index stays two
/// bytes and the rows below are laid out by hand.
const ROWS: u32 = 60_000;

/// What the dearest table's row holds at the read's peak, measured
/// 2026-09-22 on this host: `TypeDef`, 243 bytes. **The one place this
/// number is written** (fix round 2, re-review N4): the test asserts the
/// measurement equals it and `MAX_CLR_TOTAL_ROWS`'s doc quotes this test's
/// printout, so the figure cannot drift out of a comment.
const DEAREST_ROW_BYTES: usize = 243;

/// The most bytes one row may hold at the read's peak: the dearest
/// measured plus about a third, so an ordinary change in a row's shape is
/// not a failure and a tenfold one is.
const BYTES_PER_ROW_CAP: usize = DEAREST_ROW_BYTES + 77;

fn u16s(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// One `Module` row (every column two bytes) and one `TypeDef` row named
/// `T` whose field and method lists start at 1.
fn module_and_type() -> Vec<u8> {
    let mut data = vec![0; 10];
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&u16s(&[1, 0, 0, 1, 1]));
    data
}

/// A root of `rows` rows of `measured`, each `row` (bytes), after `before`
/// (the rows of the tables numbered below it) and before `after`.
fn root(tables: &[(u8, u32)], before: Vec<u8>, row: &[u8], rows: u32, after: Vec<u8>) -> Vec<u8> {
    let mut data = before;
    for _ in 0..rows {
        data.extend_from_slice(row);
    }
    data.extend_from_slice(&after);
    Synthetic {
        rows: tables.to_vec(),
        heap_sizes: 0,
        extra: None,
        table_data: data,
        strings: b"\0T\0\0".to_vec(),
        blob: vec![0, 0, 0, 0],
    }
    .root()
}

#[test]
fn a_walked_row_holds_a_bounded_number_of_bytes() {
    let _serial = serial();
    use table as t;
    let n = ROWS;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "TypeDef",
            // `Extends` (TypeDefOrRef, two tag bits) is four bytes at 2^14
            // TypeDef rows and more.
            root(
                &[(t::MODULE, 1), (t::TYPE_DEF, n)],
                vec![0; 10],
                &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0],
                n,
                Vec::new(),
            ),
        ),
        (
            "TypeRef",
            // `ResolutionScope` is four bytes at 2^14 rows and more.
            root(
                &[(t::MODULE, 1), (t::TYPE_REF, n)],
                vec![0; 10],
                &[0, 0, 0, 0, 1, 0, 1, 0],
                n,
                Vec::new(),
            ),
        ),
        (
            "Field",
            root(
                &[(t::MODULE, 1), (t::TYPE_DEF, 1), (t::FIELD, n)],
                module_and_type(),
                &u16s(&[0, 1, 0]),
                n,
                Vec::new(),
            ),
        ),
        (
            "MethodDef",
            root(
                &[(t::MODULE, 1), (t::TYPE_DEF, 1), (t::METHOD_DEF, n)],
                module_and_type(),
                &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0],
                n,
                Vec::new(),
            ),
        ),
        (
            "Param",
            root(
                &[
                    (t::MODULE, 1),
                    (t::TYPE_DEF, 1),
                    (t::METHOD_DEF, 1),
                    (t::PARAM, n),
                ],
                {
                    let mut data = module_and_type();
                    data.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0]);
                    data
                },
                &u16s(&[0, 1, 1]),
                n,
                Vec::new(),
            ),
        ),
        (
            "MemberRef",
            root(
                &[(t::MODULE, 1), (t::MEMBER_REF, n)],
                vec![0; 10],
                &u16s(&[0, 1, 0]),
                n,
                Vec::new(),
            ),
        ),
        (
            "CustomAttribute",
            // Parent: the nil MethodDef (tag 0); Type: the nil MethodDef
            // (tag 2 of CustomAttributeType).
            root(
                &[(t::MODULE, 1), (t::CUSTOM_ATTRIBUTE, n)],
                vec![0; 10],
                &u16s(&[0, 2, 0]),
                n,
                Vec::new(),
            ),
        ),
        (
            "GenericParam",
            // Owner: TypeDef row 1 (tag 0 of TypeOrMethodDef).
            root(
                &[(t::MODULE, 1), (t::TYPE_DEF, 1), (t::GENERIC_PARAM, n)],
                module_and_type(),
                &u16s(&[0, 0, 2, 1]),
                n,
                Vec::new(),
            ),
        ),
        (
            "AssemblyRef",
            root(
                &[(t::MODULE, 1), (t::ASSEMBLY_REF, n)],
                vec![0; 10],
                &u16s(&[1, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
                n,
                Vec::new(),
            ),
        ),
    ];
    let mut worst = (0usize, "");
    let mut lines = Vec::new();
    for (name, bytes) in &cases {
        let (image, peak) = peak_of(|| read_clr_metadata(bytes));
        let image = image.unwrap_or_else(|error| panic!("{name}: {error}"));
        let rows: u64 = image.tables.iter().map(|t| u64::from(t.rows)).sum();
        assert!(rows >= u64::from(n), "{name}: {rows} rows read");
        drop(image);
        let per_row = peak / n as usize;
        lines.push(format!("{name} {per_row}"));
        if per_row > worst.0 {
            worst = (per_row, name);
        }
        assert!(
            per_row <= BYTES_PER_ROW_CAP,
            "{name}: {per_row} bytes a row at the read's peak, above the cap of {BYTES_PER_ROW_CAP}"
        );
    }
    assert_eq!(
        (worst.0, worst.1),
        (DEAREST_ROW_BYTES, "TypeDef"),
        "the dearest row measures {} bytes in {}, and DEAREST_ROW_BYTES (which MAX_CLR_TOTAL_ROWS's doc quotes) says {DEAREST_ROW_BYTES} in TypeDef. Re-take the measurement into both places, or say why a row grew",
        worst.0,
        worst.1
    );
    let at_ceiling = worst.0 as u64 * rdex::limits::MAX_CLR_TOTAL_ROWS;
    eprintln!(
        "bytes a row holds at the read's peak ({n} rows of one table each): {}; the dearest, {} at {} bytes, times MAX_CLR_TOTAL_ROWS ({}) is {} MiB",
        lines.join(", "),
        worst.1,
        worst.0,
        rdex::limits::MAX_CLR_TOTAL_ROWS,
        at_ceiling >> 20
    );
}

// ---------------------------------------------------------------------------
// One signature's tree (task R9 slice T1, fix round 1: review I2)
// ---------------------------------------------------------------------------

use rdex::clr_metadata::sig::{SigError, decode_method_signature};
use rdex::limits::{MAX_CLR_SIG_BYTES, MAX_CLR_SIG_PARAMS};

/// What the dearest signature at `MAX_CLR_SIG_BYTES` holds at the decode's
/// peak, measured 2026-09-24 on this host and re-taken on 2026-09-27 (task
/// R9 slice T2 fix round 2: lists grow as they decode; 4,063,718 before).
/// The one place this number is written; `MAX_CLR_SIG_BYTES`'s doc quotes
/// this test.
const DEAREST_SIGNATURE_BYTES: usize = 4_325_376;

/// The cap: the measurement plus about a third, as for a row above.
const SIGNATURE_BYTES_CAP: usize = DEAREST_SIGNATURE_BYTES + DEAREST_SIGNATURE_BYTES / 3;

fn compressed(value: u32) -> Vec<u8> {
    match value {
        0..=0x7F => vec![value as u8],
        0x80..=0x3FFF => vec![0x80 | (value >> 8) as u8, value as u8],
        _ => (0xC000_0000 | value).to_be_bytes().to_vec(),
    }
}

/// A method signature of 1,024 parameters, each a `GENERICINST` of `I4`
/// with `args` `I4` arguments, and each of those `nest`ed once more when
/// `inner` is given: `GENERICINST I4 inner I4…`.
fn wide_method(args: u32, inner: Option<u32>) -> Vec<u8> {
    let mut blob = vec![0x00];
    blob.extend(compressed(MAX_CLR_SIG_PARAMS));
    blob.push(0x01);
    let argument: Vec<u8> = match inner {
        None => vec![0x08],
        Some(n) => {
            let mut a = vec![0x15, 0x08];
            a.extend(compressed(n));
            a.extend(std::iter::repeat_n(0x08, n as usize));
            a
        }
    };
    let mut param = vec![0x15, 0x08];
    param.extend(compressed(args));
    for _ in 0..args {
        param.extend_from_slice(&argument);
    }
    for _ in 0..MAX_CLR_SIG_PARAMS {
        blob.extend_from_slice(&param);
    }
    blob
}

/// The review's blob: 1,024 parameters, each a `GENERICINST` of 1,024
/// `GENERICINST`s of 64 arguments — about 71 MB of blob and 67 million tree
/// nodes, over 4 GB had it been decoded. It is refused by its length before
/// a byte is read, and the refusal allocates nothing.
#[test]
fn a_signature_past_the_byte_ceiling_is_refused_before_anything_is_allocated() {
    let _serial = serial();
    let blob = wide_method(MAX_CLR_SIG_PARAMS, Some(64));
    assert!(blob.len() > 70_000_000, "{} bytes", blob.len());
    let (result, peak) = peak_of(|| decode_method_signature(&blob));
    assert_eq!(
        result.map(|_| ()),
        Err(SigError::BlobCeiling { len: blob.len() })
    );
    assert_eq!(peak, 0, "the refusal allocated {peak} bytes");
}

/// The dearest tree a signature at the ceiling can hold — every byte a node,
/// 1,024 parameters of 60 arguments each, 64,516 bytes — decodes, and what
/// it holds at the peak is under the cap.
#[test]
fn the_dearest_signature_under_the_byte_ceiling_holds_a_bounded_tree() {
    let _serial = serial();
    let blob = wide_method(60, None);
    assert!(blob.len() <= MAX_CLR_SIG_BYTES, "{} bytes", blob.len());
    assert!(
        blob.len() + 1024 > MAX_CLR_SIG_BYTES,
        "{} bytes",
        blob.len()
    );
    let (result, peak) = peak_of(|| decode_method_signature(&blob).map(drop));
    result.expect("decodes");
    eprintln!(
        "a {}-byte signature of 63,489 tree nodes holds {peak} bytes at the decode's peak ({} a blob byte)",
        blob.len(),
        peak / blob.len()
    );
    assert!(
        peak <= SIGNATURE_BYTES_CAP,
        "{peak} bytes at the decode's peak, above the cap of {SIGNATURE_BYTES_CAP}"
    );
    assert!(
        peak.abs_diff(DEAREST_SIGNATURE_BYTES) * 10 <= DEAREST_SIGNATURE_BYTES,
        "the dearest signature measures {peak} bytes and DEAREST_SIGNATURE_BYTES says {DEAREST_SIGNATURE_BYTES}: re-take it, or say why a node grew"
    );
}

// ---------------------------------------------------------------------------
// One custom attribute's value (task R9 slice T2)
// ---------------------------------------------------------------------------

use rdex::clr_metadata::Token;
use rdex::clr_metadata::attributes::{AttrError, AttributeTypes, Blob, decode_attribute_value};
use rdex::clr_metadata::sig::Primitive;
use rdex::limits::MAX_CLR_ATTR_BLOB_BYTES;

/// What the dearest value at `MAX_CLR_ATTR_BLOB_BYTES` holds at the
/// decode's peak, measured 2026-09-27 on this host (re-taken in fix round
/// 1, when the arrays stopped reserving from their counts: 3,145,440 then).
/// The one place this number is written; `MAX_CLR_ATTR_BLOB_BYTES`'s doc
/// quotes this test.
const DEAREST_VALUE_BYTES: usize = 3_145_760;

/// The cap: the measurement plus about a third, as for a row above.
const VALUE_BYTES_CAP: usize = DEAREST_VALUE_BYTES + DEAREST_VALUE_BYTES / 3;

/// No type of these blobs needs resolving.
struct NoTypes;

impl AttributeTypes for NoTypes {
    fn names_a_row(&mut self, _: Token) -> bool {
        false
    }
    fn is_system_type(&mut self, _: Token) -> bool {
        false
    }
    fn enum_underlying(&mut self, _: Token) -> Option<Primitive> {
        None
    }
    fn enum_underlying_by_name(&mut self, _: &str) -> Option<Primitive> {
        None
    }
}

/// A `.ctor(T[])` value of `count` elements, each `element` bytes, in a
/// blob of `len` bytes (the prolog, the count, the elements, a zero named
/// count, and zero padding after it).
fn array_value(element: &[u8], len: usize) -> Vec<u8> {
    let count = (len - 2 - 4 - 2) / element.len();
    let mut blob = vec![1, 0];
    blob.extend_from_slice(&(count as u32).to_le_bytes());
    for _ in 0..count {
        blob.extend_from_slice(element);
    }
    blob.extend_from_slice(&[0, 0]);
    blob.resize(len, 0);
    blob
}

/// The dearest value shapes a blob at the ceiling can hold, each measured:
/// a `bool[]` (one byte an element), an `object[]` of boxed bools (two
/// bytes an element, each a boxed argument on the heap), and an `object[]`
/// of boxed `bool[]`s of one element (seven bytes, a box and an array
/// each). The dearest per blob is held under the cap; a blob one byte past
/// the ceiling is refused before anything is allocated.
#[test]
fn the_dearest_attribute_value_under_the_byte_ceiling_holds_a_bounded_tree() {
    let _serial = serial();
    let shapes: [(&str, Vec<u8>, Vec<u8>); 3] = [
        ("bool[]", vec![0x20, 1, 1, 0x1D, 0x02], vec![1]),
        (
            "object[] of boxed bools",
            vec![0x20, 1, 1, 0x1D, 0x1C],
            vec![0x02, 1],
        ),
        (
            "object[] of boxed bool[1]s",
            vec![0x20, 1, 1, 0x1D, 0x1C],
            vec![0x1D, 0x02, 1, 0, 0, 0, 1],
        ),
    ];
    let mut dearest = (0usize, "");
    let mut lines = Vec::new();
    for (name, signature, element) in &shapes {
        let blob = array_value(element, MAX_CLR_ATTR_BLOB_BYTES);
        let (result, peak) =
            peak_of(|| decode_attribute_value(signature, None, &blob, &mut NoTypes).map(drop));
        result.unwrap_or_else(|error| panic!("{name}: {error}"));
        lines.push(format!("{name} {peak}"));
        if peak > dearest.0 {
            dearest = (peak, name);
        }
    }
    eprintln!(
        "a {MAX_CLR_ATTR_BLOB_BYTES}-byte attribute value holds at the decode's peak: {}; the dearest, {}, {} bytes ({} a blob byte)",
        lines.join(", "),
        dearest.1,
        dearest.0,
        dearest.0 / MAX_CLR_ATTR_BLOB_BYTES
    );
    assert!(
        dearest.0 <= VALUE_BYTES_CAP,
        "{} bytes at the decode's peak, above the cap of {VALUE_BYTES_CAP}",
        dearest.0
    );
    assert!(
        dearest.0.abs_diff(DEAREST_VALUE_BYTES) * 10 <= DEAREST_VALUE_BYTES,
        "the dearest value measures {} bytes and DEAREST_VALUE_BYTES says {DEAREST_VALUE_BYTES}: re-take it, or say why a node grew",
        dearest.0
    );
    let past = array_value(&[1], MAX_CLR_ATTR_BLOB_BYTES + 1);
    let (result, peak) =
        peak_of(|| decode_attribute_value(&shapes[0].1, None, &past, &mut NoTypes).map(drop));
    assert_eq!(
        result,
        Err(AttrError::BlobCeiling {
            blob: Blob::Value,
            len: MAX_CLR_ATTR_BLOB_BYTES + 1
        })
    );
    assert_eq!(peak, 0, "the refusal allocated {peak} bytes");
}

/// The failing path (task R9 slice T2 fix round 1, review I1): a hostile
/// value at the ceiling whose arrays each claim every byte left — an
/// `object[]` whose first element boxes an `object[]` whose first element
/// boxes another, to the boxing ceiling — and then fails (a zero type code
/// where a box's type stands). Every array open at the failure must hold
/// no more than it read: the decode's peak stays under the same cap as the
/// dearest value that succeeds, and the answer is a refusal.
#[test]
fn a_hostile_value_that_fails_holds_no_more_than_the_dearest_that_succeeds() {
    let _serial = serial();
    let len = MAX_CLR_ATTR_BLOB_BYTES;
    let mut blob = vec![1, 0];
    // The outer object[]'s count: every byte after it.
    let claim = |blob: &Vec<u8>| ((len - blob.len() - 4) as u32).to_le_bytes();
    let count = claim(&blob);
    blob.extend_from_slice(&count);
    // Fifteen boxed object[]s (the outer array is not a box; sixteen boxes
    // is the ceiling, and the sixteenth is the zero code below).
    for _ in 0..rdex::limits::MAX_CLR_ATTR_DEPTH - 1 {
        blob.extend_from_slice(&[0x1D, 0x51]);
        let count = claim(&blob);
        blob.extend_from_slice(&count);
    }
    blob.resize(len, 0);
    let signature = [0x20, 1, 1, 0x1D, 0x1C];
    let (result, nested_peak) =
        peak_of(|| decode_attribute_value(&signature, None, &blob, &mut NoTypes).map(drop));
    assert!(
        matches!(result, Err(AttrError::UnexpectedType { .. })),
        "{result:?}"
    );
    // And the failure that comes last: an `object[]` of boxed bools that
    // claims one element more than the blob holds, so every element but
    // that one decodes first.
    let element = [0x02u8, 1];
    let count = (len - 2 - 4) / element.len();
    let mut late = vec![1, 0];
    late.extend_from_slice(&(count as u32 + 1).to_le_bytes());
    for _ in 0..count {
        late.extend_from_slice(&element);
    }
    late.resize(len, 0);
    let (result, late_peak) =
        peak_of(|| decode_attribute_value(&signature, None, &late, &mut NoTypes).map(drop));
    assert!(result.is_err(), "the late failure decoded: {result:?}");
    eprintln!(
        "a failing hostile {len}-byte value peaks at {nested_peak} bytes (sixteen nested arrays each claiming every byte left) and {late_peak} bytes (an object[] failing at its last element)"
    );
    for (what, peak) in [("nested", nested_peak), ("late", late_peak)] {
        assert!(
            peak <= VALUE_BYTES_CAP,
            "the {what} failing hostile value peaks at {peak} bytes, above the cap of {VALUE_BYTES_CAP} the dearest succeeding value is held to"
        );
    }
}

/// The signature decoder's failing path (task R9 slice T2 fix round 2,
/// re-review m1): 63 nested `GENERICINST`s, each declaring
/// `MAX_CLR_SIG_PARAMS` arguments of which only the first is there (the
/// next level), then an `END` where a type stands, in a blob padded to the
/// ceiling. What the decode read before it failed is 252 bytes; what it
/// holds at the failure must be of that order, not a reservation per
/// declared count.
#[test]
fn a_hostile_signature_that_fails_holds_no_more_than_it_read() {
    let _serial = serial();
    let mut blob = Vec::new();
    for _ in 0..63 {
        blob.extend_from_slice(&[0x15, 0x08]);
        blob.extend(compressed(MAX_CLR_SIG_PARAMS));
    }
    blob.push(0x00);
    blob.resize(MAX_CLR_SIG_BYTES, 0);
    let (result, peak) =
        peak_of(|| rdex::clr_metadata::sig::decode_type_spec_signature(&blob).map(drop));
    assert!(
        matches!(result, Err(SigError::UnexpectedElementType { .. })),
        "{result:?}"
    );
    eprintln!(
        "a failing hostile signature (63 nested lists of 1,024 declared) peaks at {peak} bytes"
    );
    assert!(
        peak <= FAILING_SIGNATURE_CAP,
        "a failing hostile signature peaks at {peak} bytes, above {FAILING_SIGNATURE_CAP}: a list reserved from the count it declares, not from what it read"
    );
}

/// What a signature that read 252 bytes and failed may hold: its lists
/// grown as they decode (one element each here, a few words apiece), with
/// room to spare, and three orders of magnitude under 63 reservations of
/// 1,024 entries.
const FAILING_SIGNATURE_CAP: usize = 64 * 1024;
