//! The manifest reader's JSON layer (task ARCH-AUDIT-2a2, design §4.1,
//! candidate D, the owner's O1): `serde_json`'s streaming `Deserializer`
//! driven by hand-written visitors, no derive and no DOM. Every object is
//! read into its own small record as it streams by, so memory is linear in
//! what is kept, never in the manifest's size; the bounds are ours:
//!
//! * a nesting depth of [`MAX_DEPTH`] (the deepest path seen is 7 levels:
//!   `threads[].context_attempts.legacy.legacy_error.kind`), counted by every
//!   object and array, read or skipped; `serde_json`'s own recursion limit of
//!   128 stays on beneath it;
//! * every list held to a ceiling as it grows, never reserved from a count;
//! * a duplicate key in any object read is refused (two readers that keep a
//!   different one of the two is a known class of disagreement);
//! * `null` is the absent value wherever a field has an empty one;
//! * a key no record reads is looked up in the field table
//!   ([`super::fields::FIELDS`]): ignored by name, or counted as unknown by
//!   its path (the census, `PE0288`).
//!
//! A failure is kept in [`Cx`] with its structure, and the visitor returns a
//! `serde` custom error to stop the parse; `serde_json` attaches the line and
//! column to it.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::fields::{FieldUse, field_use};

// The reader's two ceilings live in the registry (`crate::limits`), under
// their registry names.
pub(crate) use crate::limits::{
    MAX_DUMP_JSON_DEPTH as MAX_DEPTH, MAX_DUMP_SMALL_LIST as MAX_SMALL_LIST,
};

/// One JSON value where a scalar is expected, as the reader saw it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Scalar {
    /// `null` (and an absent field).
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// A non-negative integer that fits a `u64`.
    U64(u64),
    /// A negative integer.
    Neg(i64),
    /// Any other number (a fraction, or an integer past `u64`).
    Float(f64),
    /// A string.
    Str(String),
    /// An object, skipped.
    Object,
    /// An array, skipped.
    Array,
}

impl Scalar {
    fn kind(&self) -> &'static str {
        match self {
            Scalar::Null => "null",
            Scalar::Bool(_) => "a boolean",
            Scalar::U64(_) | Scalar::Neg(_) | Scalar::Float(_) => "a number",
            Scalar::Str(_) => "a string",
            Scalar::Object => "an object",
            Scalar::Array => "an array",
        }
    }

    fn text(&self) -> String {
        match self {
            Scalar::Null => "null".into(),
            Scalar::Bool(b) => b.to_string(),
            Scalar::U64(n) => n.to_string(),
            Scalar::Neg(n) => n.to_string(),
            Scalar::Float(f) => f.to_string(),
            Scalar::Str(s) => format!("{s:?}"),
            Scalar::Object => "{..}".into(),
            Scalar::Array => "[..]".into(),
        }
    }
}

/// A number or an address as read: `None` when absent or `null`,
/// `Some(Err(raw))` when present and not one (negative, past `u64`, a
/// string that does not parse): an entry-level finding (`PE0284`), never a
/// refusal of the folder.
pub(crate) type Num = Option<Result<u64, String>>;

/// Why the parse stopped, with its structure (the message `serde_json`
/// carries has the line and column).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Two values for one key in an object the reader reads.
    DuplicateKey { field: String },
    /// A value of the wrong JSON type where the reader needs one.
    Shape { field: String, expected: String },
    /// A list past its ceiling.
    TooMany {
        what: &'static str,
        count: usize,
        limit: usize,
    },
    /// Nesting past [`MAX_DEPTH`].
    TooDeep { field: String },
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::DuplicateKey { field } => write!(f, "the key {field} appears twice"),
            Failure::Shape { field, expected } => {
                write!(f, "{field} is not {expected}")
            }
            Failure::TooMany { what, count, limit } => {
                write!(f, "more than {limit} {what} ({count} reached)")
            }
            Failure::TooDeep { field } => {
                write!(f, "{field} is nested deeper than {MAX_DEPTH} levels")
            }
        }
    }
}

/// The producer's warnings, aggregated by code as they stream by (design
/// §6.1, VectRE's `Diags`): a count and up to four examples per code, at
/// most `MAX_DUMP_PRODUCER_WARNING_CODES` distinct codes, the rest counted
/// together.
#[derive(Debug, Default, Clone)]
pub(crate) struct WarningTally {
    /// Per code: how many, and up to four `where: message` examples.
    pub(crate) by_code: BTreeMap<String, (u64, Vec<String>)>,
    /// Warnings whose code came past the ceiling of distinct codes.
    pub(crate) other: u64,
}

impl WarningTally {
    pub(crate) fn push(&mut self, code: &str, example: String) {
        let limit = crate::limits::MAX_DUMP_PRODUCER_WARNING_CODES;
        if !self.by_code.contains_key(code) && self.by_code.len() >= limit {
            self.other += 1;
            return;
        }
        let entry = self.by_code.entry(code.to_string()).or_default();
        entry.0 += 1;
        if entry.1.len() < 4 {
            entry.1.push(example);
        }
    }
}

/// The parse's state: depth, the first failure, the census of unknown
/// fields, the holes counted against their ceiling, and the producer's
/// warnings.
#[derive(Debug, Default)]
pub(crate) struct Cx {
    depth: Cell<u32>,
    failure: RefCell<Option<Failure>>,
    /// Unknown field paths and how often each was seen.
    pub(crate) unknown: RefCell<BTreeMap<String, u64>>,
    /// Holes of every entry, held to `MAX_DUMP_HOLES`.
    pub(crate) holes: Cell<usize>,
    /// The producer's coded warnings.
    pub(crate) warnings: RefCell<WarningTally>,
}

impl Cx {
    /// Keep `failure` (the first one wins) and return the error that stops
    /// the parse.
    pub(crate) fn fail<E: de::Error>(&self, failure: Failure) -> E {
        let message = failure.to_string();
        let mut slot = self.failure.borrow_mut();
        if slot.is_none() {
            *slot = Some(failure);
        }
        E::custom(message)
    }

    /// The failure that stopped the parse, if one did.
    pub(crate) fn take_failure(&self) -> Option<Failure> {
        self.failure.borrow_mut().take()
    }

    fn enter<E: de::Error>(&self, path: &str) -> Result<(), E> {
        let depth = self.depth.get() + 1;
        if depth > MAX_DEPTH {
            return Err(self.fail(Failure::TooDeep {
                field: path.to_string(),
            }));
        }
        self.depth.set(depth);
        Ok(())
    }

    fn leave(&self) {
        self.depth.set(self.depth.get().saturating_sub(1));
    }

    /// A key no record read: ignored by name, or counted as unknown.
    fn unread(&self, path: &str, key: &str) {
        let full = join(path, key);
        match field_use(&full) {
            Some(FieldUse::IgnoredByName(_)) => {}
            // A field the table says is read and no record read is the
            // table's error, counted where the census will show it.
            Some(FieldUse::Read) | None => {
                *self.unknown.borrow_mut().entry(full).or_insert(0) += 1;
            }
        }
    }

    /// One more hole, against `MAX_DUMP_HOLES`.
    pub(crate) fn count_hole<E: de::Error>(&self) -> Result<(), E> {
        let count = self.holes.get() + 1;
        let limit = crate::limits::MAX_DUMP_HOLES;
        if count > limit {
            return Err(self.fail(Failure::TooMany {
                what: "holes",
                count,
                limit,
            }));
        }
        self.holes.set(count);
        Ok(())
    }
}

/// `path.key`, the census's spelling.
pub(crate) fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

// ---------------------------------------------------------------------------
// Skipping, with the depth counted
// ---------------------------------------------------------------------------

/// A value skipped whole: its objects and arrays still count against
/// [`MAX_DEPTH`].
pub(crate) struct Skip<'a> {
    pub(crate) cx: &'a Cx,
    pub(crate) path: &'a str,
}

impl<'de> DeserializeSeed<'de> for Skip<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Skip<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.cx.enter(self.path)?;
        while map.next_key::<IgnoredAny>()?.is_some() {
            map.next_value_seed(Skip {
                cx: self.cx,
                path: self.path,
            })?;
        }
        self.cx.leave();
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.cx.enter(self.path)?;
        while seq
            .next_element_seed(Skip {
                cx: self.cx,
                path: self.path,
            })?
            .is_some()
        {}
        self.cx.leave();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------

/// One value where a scalar is expected; an object or array is skipped and
/// answered as such, for the record to refuse by its shape.
pub(crate) struct ScalarSeed<'a> {
    pub(crate) cx: &'a Cx,
    pub(crate) path: &'a str,
}

impl<'de> DeserializeSeed<'de> for ScalarSeed<'_> {
    type Value = Scalar;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Scalar, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ScalarSeed<'_> {
    type Value = Scalar;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON scalar")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Scalar, E> {
        Ok(Scalar::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Scalar, E> {
        Ok(match u64::try_from(v) {
            Ok(v) => Scalar::U64(v),
            Err(_) => Scalar::Neg(v),
        })
    }
    fn visit_u64<E>(self, v: u64) -> Result<Scalar, E> {
        Ok(Scalar::U64(v))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Scalar, E> {
        Ok(Scalar::Float(v))
    }
    fn visit_str<E>(self, v: &str) -> Result<Scalar, E> {
        Ok(Scalar::Str(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Scalar, E> {
        Ok(Scalar::Str(v))
    }
    fn visit_unit<E>(self) -> Result<Scalar, E> {
        Ok(Scalar::Null)
    }
    fn visit_none<E>(self) -> Result<Scalar, E> {
        Ok(Scalar::Null)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Scalar, D::Error> {
        d.deserialize_any(self)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Scalar, A::Error> {
        Skip {
            cx: self.cx,
            path: self.path,
        }
        .visit_map(map)?;
        Ok(Scalar::Object)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Scalar, A::Error> {
        Skip {
            cx: self.cx,
            path: self.path,
        }
        .visit_seq(seq)?;
        Ok(Scalar::Array)
    }
}

// ---------------------------------------------------------------------------
// Records and lists
// ---------------------------------------------------------------------------

/// What a record does with one key of its object: reads its value and
/// answers `true`, or answers `false` and leaves the value to the caller,
/// which skips it and asks the field table about it.
pub(crate) trait Record: Default {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error>;
}

/// An object read into `T`; `null` is `None`.
pub(crate) struct Obj<'a, T> {
    cx: &'a Cx,
    path: &'a str,
    record: PhantomData<T>,
}

impl<'a, T> Obj<'a, T> {
    pub(crate) fn new(cx: &'a Cx, path: &'a str) -> Self {
        Obj {
            cx,
            path,
            record: PhantomData,
        }
    }
}

impl<'de, T: Record> DeserializeSeed<'de> for Obj<'_, T> {
    type Value = Option<T>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Option<T>, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, T: Record> Visitor<'de> for Obj<'_, T> {
    type Value = Option<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an object at {}", self.path)
    }
    fn visit_unit<E>(self) -> Result<Option<T>, E> {
        Ok(None)
    }
    fn visit_none<E>(self) -> Result<Option<T>, E> {
        Ok(None)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Option<T>, D::Error> {
        d.deserialize_any(self)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Option<T>, A::Error> {
        self.cx.enter(self.path)?;
        let mut record = T::default();
        // Objects have tens of keys: a list, searched, is the cheapest set.
        let mut seen: Vec<String> = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            if seen.contains(&key) {
                return Err(self.cx.fail(Failure::DuplicateKey {
                    field: join(self.path, &key),
                }));
            }
            if !record.field(&key, self.path, self.cx, &mut map)? {
                self.cx.unread(self.path, &key);
                let full = join(self.path, &key);
                map.next_value_seed(Skip {
                    cx: self.cx,
                    path: &full,
                })?;
            }
            seen.push(key);
        }
        self.cx.leave();
        Ok(Some(record))
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Option<T>, E> {
        Err(self.shape())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Option<T>, E> {
        Err(self.shape())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Option<T>, E> {
        Err(self.shape())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Option<T>, E> {
        Err(self.shape())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Option<T>, E> {
        Err(self.shape())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<Option<T>, A::Error> {
        Err(self.shape())
    }
}

impl<T> Obj<'_, T> {
    fn shape<E: de::Error>(&self) -> E {
        self.cx.fail(Failure::Shape {
            field: self.path.to_string(),
            expected: "an object".into(),
        })
    }
}

/// An array of `T` objects, held to `limit` as it grows; `null` is empty, a
/// `null` element is skipped.
pub(crate) struct List<'a, T> {
    cx: &'a Cx,
    path: &'a str,
    what: &'static str,
    limit: usize,
    record: PhantomData<T>,
}

impl<'a, T> List<'a, T> {
    pub(crate) fn new(cx: &'a Cx, path: &'a str, what: &'static str, limit: usize) -> Self {
        List {
            cx,
            path,
            what,
            limit,
            record: PhantomData,
        }
    }
}

impl<'de, T: Record> DeserializeSeed<'de> for List<'_, T> {
    type Value = Vec<T>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Vec<T>, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, T: Record> Visitor<'de> for List<'_, T> {
    type Value = Vec<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an array at {}", self.path)
    }
    fn visit_unit<E>(self) -> Result<Vec<T>, E> {
        Ok(Vec::new())
    }
    fn visit_none<E>(self) -> Result<Vec<T>, E> {
        Ok(Vec::new())
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Vec<T>, D::Error> {
        d.deserialize_any(self)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
        self.cx.enter(self.path)?;
        let element = format!("{}[]", self.path);
        // Grown, never reserved from a count the file declares.
        let mut out = Vec::new();
        while let Some(item) = seq.next_element_seed(Obj::<T>::new(self.cx, &element))? {
            let Some(item) = item else { continue };
            if out.len() == self.limit {
                return Err(self.cx.fail(Failure::TooMany {
                    what: self.what,
                    count: self.limit + 1,
                    limit: self.limit,
                }));
            }
            out.push(item);
        }
        self.cx.leave();
        Ok(out)
    }
    fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<Vec<T>, A::Error> {
        Err(self.shape())
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Vec<T>, E> {
        Err(self.shape())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Vec<T>, E> {
        Err(self.shape())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Vec<T>, E> {
        Err(self.shape())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Vec<T>, E> {
        Err(self.shape())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Vec<T>, E> {
        Err(self.shape())
    }
}

impl<T> List<'_, T> {
    fn shape<E: de::Error>(&self) -> E {
        self.cx.fail(Failure::Shape {
            field: self.path.to_string(),
            expected: "an array".into(),
        })
    }
}

/// An array of strings (`hints`, `header_changes`, `valid_groups`), held to
/// [`MAX_SMALL_LIST`]; `null` is empty, a `null` element is skipped, any
/// other non-string element refuses the manifest by its shape.
pub(crate) struct Strings<'a> {
    cx: &'a Cx,
    path: &'a str,
}

impl<'a> Strings<'a> {
    pub(crate) fn new(cx: &'a Cx, path: &'a str) -> Self {
        Strings { cx, path }
    }
}

impl<'de> DeserializeSeed<'de> for Strings<'_> {
    type Value = Vec<String>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Vec<String>, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strings<'_> {
    type Value = Vec<String>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an array of strings at {}", self.path)
    }
    fn visit_unit<E>(self) -> Result<Vec<String>, E> {
        Ok(Vec::new())
    }
    fn visit_none<E>(self) -> Result<Vec<String>, E> {
        Ok(Vec::new())
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Vec<String>, D::Error> {
        d.deserialize_any(self)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<String>, A::Error> {
        self.cx.enter(self.path)?;
        let element = format!("{}[]", self.path);
        let mut out = Vec::new();
        while let Some(item) = seq.next_element_seed(ScalarSeed {
            cx: self.cx,
            path: &element,
        })? {
            match item {
                Scalar::Null => continue,
                Scalar::Str(s) => {
                    if out.len() == MAX_SMALL_LIST {
                        return Err(self.cx.fail(Failure::TooMany {
                            what: "list elements",
                            count: MAX_SMALL_LIST + 1,
                            limit: MAX_SMALL_LIST,
                        }));
                    }
                    out.push(s);
                }
                _ => {
                    return Err(self.cx.fail(Failure::Shape {
                        field: element,
                        expected: "a string".into(),
                    }));
                }
            }
        }
        self.cx.leave();
        Ok(out)
    }
    fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<Vec<String>, A::Error> {
        Err(self.shape())
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Vec<String>, E> {
        Err(self.shape())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Vec<String>, E> {
        Err(self.shape())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Vec<String>, E> {
        Err(self.shape())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Vec<String>, E> {
        Err(self.shape())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Vec<String>, E> {
        Err(self.shape())
    }
}

impl Strings<'_> {
    fn shape<E: de::Error>(&self) -> E {
        self.cx.fail(Failure::Shape {
            field: self.path.to_string(),
            expected: "an array of strings".into(),
        })
    }
}

// ---------------------------------------------------------------------------
// Field conversions
// ---------------------------------------------------------------------------

/// The next value as a scalar.
pub(crate) fn scalar<'de, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    map: &mut A,
) -> Result<Scalar, A::Error> {
    let full = join(path, key);
    map.next_value_seed(ScalarSeed { cx, path: &full })
}

fn wrong<E: de::Error>(cx: &Cx, path: &str, key: &str, expected: &str) -> E {
    cx.fail(Failure::Shape {
        field: join(path, key),
        expected: expected.to_string(),
    })
}

/// A string field; `null` is absent.
pub(crate) fn string<'de, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    map: &mut A,
) -> Result<Option<String>, A::Error> {
    match scalar(cx, path, key, map)? {
        Scalar::Null => Ok(None),
        Scalar::Str(s) if key == "sha256" && s.len() > 64 => {
            Err(wrong(cx, path, key, "a SHA-256 string of at most 64 bytes"))
        }
        Scalar::Str(s) => Ok(Some(s)),
        _ => Err(wrong(cx, path, key, "a string")),
    }
}

/// A boolean field; `null` is absent.
pub(crate) fn boolean<'de, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    map: &mut A,
) -> Result<Option<bool>, A::Error> {
    match scalar(cx, path, key, map)? {
        Scalar::Null => Ok(None),
        Scalar::Bool(b) => Ok(Some(b)),
        _ => Err(wrong(cx, path, key, "a boolean")),
    }
}

/// A number field: a JSON integer; negative, fractional, past `u64` or a
/// string is the entry's finding (`Some(Err)`); an object, array or
/// boolean refuses by its shape.
pub(crate) fn number<'de, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    map: &mut A,
) -> Result<Num, A::Error> {
    let value = scalar(cx, path, key, map)?;
    match value {
        Scalar::Null => Ok(None),
        Scalar::U64(n) => Ok(Some(Ok(n))),
        Scalar::Neg(_) | Scalar::Float(_) | Scalar::Str(_) => Ok(Some(Err(value.text()))),
        _ => Err(wrong(cx, path, key, "a number")),
    }
}

/// An address field: `"0x…"` hex (as the dumper writes it), a decimal
/// string, or a JSON integer (as VectRE reads it), anything past `u64`
/// the entry's finding; an object, array or boolean refuses by its shape.
pub(crate) fn address<'de, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    map: &mut A,
) -> Result<Num, A::Error> {
    let value = scalar(cx, path, key, map)?;
    match &value {
        Scalar::Null => Ok(None),
        Scalar::U64(n) => Ok(Some(Ok(*n))),
        Scalar::Str(s) => Ok(Some(parse_address(s).ok_or_else(|| value.text()))),
        Scalar::Neg(_) | Scalar::Float(_) => Ok(Some(Err(value.text()))),
        other => Err(wrong(
            cx,
            path,
            key,
            &format!("an address, not {}", other.kind()),
        )),
    }
}

/// `"0x…"`/`"0X…"` hex or a decimal string, past `u64` refused.
pub(crate) fn parse_address(text: &str) -> Option<u64> {
    let t = text.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()) => {
            u64::from_str_radix(digits, 16).ok()
        }
        Some(_) => None,
        None if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) => t.parse().ok(),
        None => None,
    }
}

/// A nested record.
pub(crate) fn object<'de, T: Record, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    map: &mut A,
) -> Result<Option<T>, A::Error> {
    let full = join(path, key);
    map.next_value_seed(Obj::<T>::new(cx, &full))
}

/// A nested list of records held to `limit`.
pub(crate) fn list<'de, T: Record, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    what: &'static str,
    limit: usize,
    map: &mut A,
) -> Result<Vec<T>, A::Error> {
    let full = join(path, key);
    map.next_value_seed(List::<T>::new(cx, &full, what, limit))
}

/// A nested list of strings.
pub(crate) fn strings<'de, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    map: &mut A,
) -> Result<Vec<String>, A::Error> {
    let full = join(path, key);
    map.next_value_seed(Strings::new(cx, &full))
}
