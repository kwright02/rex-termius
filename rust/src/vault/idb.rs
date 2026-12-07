//! Locate and read Termius's IndexedDB (LevelDB) tables.
//!
//! Port of `bin/vendor/termius_export/source.py`. Two traps that module documents and that
//! this port reproduces:
//!
//! 1. LevelDB accumulates historical writes, so the same record appears several times; the
//!    fix is to deduplicate on the business key `id` (falling back to `local_id`), keeping the
//!    greatest `updated_at`.
//! 2. An object store is not necessarily named after its database. Python takes each
//!    database's *first* store, and since object stores are enumerated from 1 that is always
//!    the store with id 1. Records from any other store are ignored.

use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{Map, Value};

use super::VaultError;

/// Databases relevant to the export. The rest (history_commands, activities, ...) are not.
pub const WANTED_DATABASES: [&str; 11] = [
    "hosts",
    "keys",
    "ssh_identities",
    "ssh_configs",
    "proxies",
    "groups",
    "tags",
    "tag_hosts",
    "pf_rules",
    "known_hosts",
    // Newer Termius links a config to its identity here instead of ssh_configs.identity.
    "ssh_config_identities",
];

/// The object store python reads from every database: the first one, id 1.
const PRIMARY_OBJECT_STORE: u64 = 1;

/// One table: a list of rows, each row a field-name -> decoded-value map.
pub type Table = Vec<HashMap<String, Value>>;

/// All object stores read from the vault database, keyed by store name.
#[derive(Default)]
pub struct Tables {
    pub tables: HashMap<String, Table>,
    /// `(table, rows read before dedup)` in [`WANTED_DATABASES`] order - python's
    /// `RawTables.counts_before_dedup`, which the model reports as part of its source.
    pub counts_before_dedup: Vec<(String, usize)>,
}

impl Tables {
    /// Python's `RawTables.get`: a missing table is an empty one.
    pub fn get(&self, name: &str) -> &Table {
        static EMPTY: std::sync::OnceLock<Table> = std::sync::OnceLock::new();
        self.tables.get(name).unwrap_or_else(|| EMPTY.get_or_init(Vec::new))
    }
}

/// Accept a Termius data directory, an IndexedDB directory, or the leveldb directory.
///
/// Kept for the documented public signature; it returns an empty path when nothing is found,
/// so callers that must report the failure use [`locate_leveldb_opt`].
#[allow(dead_code)]
pub fn locate_leveldb(data_dir: &str) -> PathBuf {
    locate_leveldb_opt(data_dir).unwrap_or_default()
}

/// As [`locate_leveldb`], but reports python's `IndexedDbNotFound` case as `None`.
pub fn locate_leveldb_opt(data_dir: &str) -> Option<PathBuf> {
    let p = expanduser(data_dir);
    [
        p.clone(),
        p.join("file__0.indexeddb.leveldb"),
        p.join("IndexedDB").join("file__0.indexeddb.leveldb"),
        p.join(".config")
            .join("Termius")
            .join("IndexedDB")
            .join("file__0.indexeddb.leveldb"),
    ]
    .into_iter()
    .find(|c| c.join("CURRENT").is_file())
}

/// The message python's `IndexedDbNotFound` carries.
pub fn not_found_message(data_dir: &str) -> String {
    format!(
        "No IndexedDB found under {}. Point --data-dir at the Termius data directory, e.g.\n  \
         Linux (snap):  ~/snap/termius-app/current/.config/Termius\n  \
         Linux (other): ~/.config/Termius\n  \
         macOS:         ~/Library/Application Support/Termius\n  \
         Windows:       %APPDATA%\\Termius",
        expanduser(data_dir).display()
    )
}

fn expanduser(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix('~') {
        if let Some(home) = dirs::home_dir() {
            let rest = rest.trim_start_matches(['/', '\\']);
            return if rest.is_empty() {
                home
            } else {
                home.join(rest)
            };
        }
    }
    PathBuf::from(p)
}

/// Read every non-deleted record from the vault LevelDB into `Tables`.
#[allow(dead_code)]
pub fn read_tables(dir: &PathBuf) -> Tables {
    read_tables_result(dir).unwrap_or_default()
}

/// As [`read_tables`], but surfaces a reader failure instead of an empty table set.
pub fn read_tables_result(leveldb_path: &PathBuf) -> Result<Tables, VaultError> {
    let records = chromium_storage_indexeddb::read_dir(leveldb_path)
        .map_err(|e| VaultError::NotFound(format!("Failed to read IndexedDB: {e}")))?;

    let mut tables: HashMap<String, Table> = HashMap::new();
    let mut counts_before_dedup: Vec<(String, usize)> = Vec::new();
    // ccl builds `database_ids` from the `__dbnames` meta store, and python only reads a
    // wanted database that is listed there - even an empty one such as `proxies` still gets
    // a (zero) row count. The data records alone cannot show that.
    let manifest: Vec<&str> = records
        .iter()
        .filter(|rec| !rec.deleted && rec.database.as_deref() == Some("__dbnames"))
        .filter_map(|rec| match &rec.key {
            chromium_storage_indexeddb::IdbKey::String(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    for name in WANTED_DATABASES {
        if !manifest.contains(&name) {
            continue;
        }
        let mut rows: Table = Vec::new();
        for rec in &records {
            // Python reads with live_only=False and then keeps only records whose decoded
            // value is a dict; a tombstone has no value, so the same rows survive here.
            if rec.deleted || rec.object_store_id != PRIMARY_OBJECT_STORE {
                continue;
            }
            if rec.database.as_deref() != Some(name) {
                continue;
            }
            if let Some(row) = row_from_record(rec) {
                rows.push(adopt_record_key(row, key_to_value(&rec.key)));
            }
        }
        counts_before_dedup.push((name.to_string(), rows.len()));
        tables.insert(name.to_string(), dedup_latest(rows));
    }
    Ok(Tables {
        tables,
        counts_before_dedup,
    })
}

fn row_from_record(rec: &chromium_storage_indexeddb::IndexedDbRecord) -> Option<HashMap<String, Value>> {
    use chromium_storage_indexeddb::RecordValue;
    let value = match &rec.value {
        RecordValue::V8(v) => v8_to_json(v),
        // `blob-decoder` has no kPadding branch, so every value that holds a double (V8
        // eight-byte-aligns doubles with NUL padding) comes back undecoded. Those raw bytes
        // are decoded here with the ccl-faithful deserializer below.
        RecordValue::Undecoded { raw, .. } => v8dec::decode_record(raw)?,
    };
    match value {
        Value::Object(map) => Some(map.into_iter().collect()),
        _ => None, // python: `isinstance(rec.value, dict)`
    }
}

/// The IndexedDB record key as python's `IdbKey.value` would expose it.
fn key_to_value(key: &chromium_storage_indexeddb::IdbKey) -> Value {
    use chromium_storage_indexeddb::IdbKey as K;
    match key {
        K::Number(f) => number(*f),
        K::String(s) => Value::String(s.clone()),
        // Only ints, integral floats and non-empty strings coerce to an id; dates, binaries
        // and arrays are None there, which JSON null reproduces exactly.
        _ => Value::Null,
    }
}

fn number(f: f64) -> Value {
    serde_json::Number::from_f64(f)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

/// Port of blob-decoder's `V8Value` onto `serde_json::Value`.
///
/// `Undefined`, `Hole`, `Null`, `Date`, `RegExp`, `Map`, `Set` and `ArrayBuffer` all become
/// JSON null: python's readers hand back sentinel or datetime objects for those, and every
/// consumer of a row treats them as empty (`_text` -> "", `_coerce_id` -> None, never an
/// envelope). Integers stay integers and integral doubles keep their float identity, so
/// `_coerce_id` can still tell `145` from `145.0` the way python does.
pub fn v8_to_json(v: &chromium_storage_indexeddb::V8Value) -> Value {
    use chromium_storage_indexeddb::V8Value as V;
    match v {
        V::Null | V::Undefined | V::Hole => Value::Null,
        V::Bool(b) | V::BooleanObject(b) => Value::Bool(*b),
        V::Int(i) => Value::from(*i),
        V::Double(f) | V::NumberObject(f) => number(*f),
        // Python yields a genuine int for these; a decimal string that fits i64 must not
        // become a string id, so try the number first and fall back to the digits.
        V::BigInt(s) | V::BigIntObject(s) => s
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(s.clone())),
        V::String(s) | V::StringObject(s) => Value::String(s.clone()),
        V::Date(_) | V::RegExp { .. } | V::Map(_) | V::Set(_) | V::ArrayBuffer(_) => Value::Null,
        V::Array(items) => Value::Array(items.iter().map(v8_to_json).collect()),
        V::Object(pairs) => {
            let mut map = Map::new();
            for (k, val) in pairs {
                map.insert(k.clone(), v8_to_json(val));
            }
            Value::Object(map)
        }
    }
}

/// Port of `normalize.adopt_record_key`: make a raw row resolvable by reference by
/// normalising `id` and taking `local_id` from the record key when the value lacks one.
pub fn adopt_record_key(
    mut row: HashMap<String, Value>,
    record_key: Value,
) -> HashMap<String, Value> {
    match coerce_id(row.get("id").unwrap_or(&Value::Null)) {
        Some(v) => {
            row.insert("id".into(), v);
        }
        None => {
            row.remove("id");
        }
    }
    match coerce_id(row.get("local_id").unwrap_or(&Value::Null)).or_else(|| coerce_id(&record_key)) {
        Some(v) => {
            row.insert("local_id".into(), v);
        }
        None => {
            row.remove("local_id");
        }
    }
    row
}

/// Port of `normalize._coerce_id`: `bool` and `""` are not ids, integral floats are.
pub fn coerce_id(value: &Value) -> Option<Value> {
    match value {
        Value::Bool(_) => None,
        Value::Number(n) => {
            if n.is_i64() {
                return n.as_i64().map(Value::from);
            }
            match n.as_f64() {
                Some(f) if f.is_finite() && f.fract() == 0.0 => Some(Value::from(f as i64)),
                _ => None,
            }
        }
        Value::String(s) if !s.is_empty() => Some(Value::String(s.clone())),
        _ => None,
    }
}

/// Port of `source._dedup_latest`.
///
/// Python keys a dict by `id`, else by the tuple `("local", local_id)`, else keeps the row in
/// a trailing list. Re-assigning an existing key keeps its original position but takes the new
/// value, and a row replaces the stored one when `str(row["updated_at"] or "") >=
/// str(prev[...] or "")`. `id` and `local_id` are already normalised by `adopt_record_key`, so
/// the serialised JSON of each is a faithful stand-in for the python key - including the
/// distinction between the int `5` and the string `"5"`, which are different dict keys there.
fn dedup_latest(rows: Table) -> Table {
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut values: Vec<HashMap<String, Value>> = Vec::new();
    let mut keyless: Table = Vec::new();

    for row in rows {
        let Some(dk) = dedup_key(&row) else {
            keyless.push(row);
            continue;
        };
        match at.get(&dk) {
            // Re-assignment keeps the slot (and therefore the order) it first took.
            Some(&i) => {
                if updated_at(&row) >= updated_at(&values[i]) {
                    values[i] = row;
                }
            }
            None => {
                at.insert(dk, values.len());
                values.push(row);
            }
        }
    }
    values.extend(keyless);
    values
}

/// `row["id"]`, else `("local", row["local_id"])`, else None for a keyless row.
fn dedup_key(row: &HashMap<String, Value>) -> Option<String> {
    match row.get("id") {
        Some(v) => Some(format!("id:{v}")),
        None => row.get("local_id").map(|lid| format!("local({lid})")),
    }
}

/// `str(row.get("updated_at") or "")`: falsy is "", anything else is python's `str()` of it.
/// Containers never occur in this column, so their JSON rendering is close enough to note.
fn updated_at(row: &HashMap<String, Value>) -> String {
    match row.get("updated_at") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => String::new(),
        Some(Value::Bool(true)) => "True".into(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Array(items)) if items.is_empty() => String::new(),
        Some(Value::Object(m)) if m.is_empty() => String::new(),
        Some(other) => other.to_string(),
    }
}

/// V8 / Blink value deserializer, ported from
/// `ccl_chromium_reader.serialization_formats.ccl_v8_value_deserializer.Deserializer` plus the
/// Blink envelope of `ccl_chromium_indexeddb.IndexedDb.read_record_precursor`.
///
/// `chromium-storage-indexeddb` cannot skip V8's `kPadding` (`\0`) bytes, which Chromium writes
/// before every eight-byte-aligned double, so most Termius rows arrive as
/// [`chromium_storage_indexeddb::RecordValue::Undecoded`]. Where python's deserializer raises,
/// this returns `None`, which is what `source.read_tables`' `isinstance(rec.value, dict)` filter
/// turns into "that record contributes no row".
mod v8dec {
    use serde_json::{Map, Value};

    use super::number;

    /// Blink value wrapping version that means "the real data is external or compressed".
    const BLINK_REQUIRES_PROCESSING: u64 = 0x11;
    /// `BlinkTrailer.MIN_WIRE_FORMAT_VERSION_FOR_TRAILER` / `TRAILER_SIZE`.
    const MIN_VERSION_FOR_TRAILER: u64 = 21;
    const TRAILER_SIZE: usize = 13;

    pub(super) fn decode_record(raw: &[u8]) -> Option<Value> {
        // read_record_precursor: the record body starts with the Blink type tag.
        if raw.first() != Some(&0xff) {
            return None; // ValueError("Blink type tag not present")
        }
        let mut d = Dec {
            b: raw,
            p: 1,
            version: 0,
            ab_len: None,
            objects: Vec::new(),
        };
        let blink_version = d.varint()?;
        if blink_version == BLINK_REQUIRES_PROCESSING {
            // Externally stored blobs and snappy-compressed payloads need the blob files and a
            // snappy decoder, neither of which is available here.
            return None;
        }
        if blink_version >= MIN_VERSION_FOR_TRAILER {
            // BlinkTrailer.from_buffer: 13 bytes, fixed-width, must start with kTrailerOffsetTag.
            let trailer = d.raw(TRAILER_SIZE)?;
            if trailer.first() != Some(&0xfe) {
                return None;
            }
        }

        // Deserializer.__init__ -> _read_header
        if d.tag()? != 0xff {
            return None; // ValueError("Didn't get version tag in the header")
        }
        d.version = d.varint()?;
        d.read_object()
    }

    struct Dec<'a> {
        b: &'a [u8],
        p: usize,
        version: u64,
        /// Length of the array buffer last read, for the array-buffer-view bounds check.
        ab_len: Option<usize>,
        /// ccl's `_objects` reference table; only "objects" (and wrapped primitives) join it.
        objects: Vec<Value>,
    }

    impl<'a> Dec<'a> {
        fn raw(&mut self, n: usize) -> Option<&'a [u8]> {
            let end = self.p.checked_add(n)?;
            if end > self.b.len() {
                return None; // "Could not read all data"
            }
            let s = &self.b[self.p..end];
            self.p = end;
            Some(s)
        }

        /// `read_le_varint`: unsigned LEB128, at most ten bytes, `None` at end of stream.
        fn varint(&mut self) -> Option<u64> {
            let mut result: u64 = 0;
            for i in 0..10u32 {
                let tmp = *self.b.get(self.p)?;
                self.p += 1;
                result |= ((tmp & 0x7f) as u64) << (i * 7);
                if tmp & 0x80 == 0 {
                    return Some(result);
                }
            }
            Some(result)
        }

        fn zigzag(&mut self) -> Option<i64> {
            let u = self.varint()?;
            let half = i64::try_from(u >> 1).unwrap_or(i64::MAX);
            Some(if u & 1 == 1 { -half } else { half })
        }

        fn double(&mut self) -> Option<f64> {
            let r = self.raw(8)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(r);
            Some(f64::from_le_bytes(a))
        }

        /// `_read_tag`: swallow every kPadding byte, then take one byte.
        fn tag(&mut self) -> Option<u8> {
            loop {
                let t = *self.b.get(self.p)?;
                self.p += 1;
                if t != 0 {
                    return Some(t);
                }
            }
        }

        fn peek_tag(&mut self) -> Option<u8> {
            let start = self.p;
            let t = self.tag();
            self.p = start;
            t
        }

        fn utf8(&mut self) -> Option<String> {
            let n = self.varint()? as usize;
            let r = self.raw(n)?;
            Some(String::from_utf8_lossy(r).into_owned())
        }

        fn two_byte(&mut self) -> Option<String> {
            let n = self.varint()? as usize;
            let r = self.raw(n)?;
            if !r.len().is_multiple_of(2) {
                return None;
            }
            let units: Vec<u16> = r
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).ok()
        }

        /// `_read_string`, used by the regexp and string-object tags.
        fn string(&mut self) -> Option<String> {
            if self.version < 12 {
                return self.utf8();
            }
            match self.read_object()? {
                Value::String(s) => Some(s),
                _ => None, // AssertionError
            }
        }

        fn bigint(&mut self) -> Option<Value> {
            let flag = self.varint()?;
            let is_neg = flag & 1 == 1;
            let size = (flag >> 4) as usize;
            let bytes = size.checked_mul(8)?;
            if bytes > 4096 {
                return None;
            }
            let r = self.raw(bytes)?;
            let mut acc: u128 = 0;
            for (i, byte) in r.iter().enumerate() {
                acc |= (*byte as u128) << (i * 8);
            }
            // python hands back an arbitrary-precision int; `_text` renders it as digits, so a
            // decimal string stands in whenever it does not fit an i64.
            if let Ok(m) = i64::try_from(acc) {
                if !is_neg {
                    return Some(Value::from(m));
                }
                if let Some(n) = m.checked_neg() {
                    return Some(Value::from(n));
                }
            }
            let digits = acc.to_string();
            Some(Value::String(if is_neg {
                format!("-{digits}")
            } else {
                digits
            }))
        }

        /// `_read_object`: a value, then an ArrayBufferView tag glued to its tail.
        fn read_object(&mut self) -> Option<Value> {
            let (t, v) = self.read_internal()?;
            if self.peek_tag() == Some(b'V') {
                if self.tag()? != b'V' {
                    return None;
                }
                // Only a preceding array buffer (or a reference to one) may be wrapped; python
                // raises TypeError for anything else.
                match t {
                    b'B' => {
                        let len = self.ab_len?;
                        self.view_bounds(len)?;
                    }
                    b'^' => {
                        self.view_bounds(usize::MAX / 2)?;
                    }
                    _ => return None,
                }
                // python replaces the bytes with the unpacked tuple, which is never text or an id
                return Some(Value::Null);
            }
            Some(v)
        }

        /// `_wrap_js_array_buffer_view`: offset/length (and flags from version 14) must fit.
        fn view_bounds(&mut self, buffer_len: usize) -> Option<u64> {
            let subtag = self.varint()?;
            let element_length = match u8::try_from(subtag) {
                Ok(b'b') | Ok(b'B') | Ok(b'C') | Ok(b'?') => 1,
                Ok(b'w') | Ok(b'W') => 2,
                Ok(b'd') | Ok(b'D') | Ok(b'f') => 4,
                Ok(b'F') | Ok(b'q') | Ok(b'Q') => 8,
                _ => return None, // KeyError in ArrayBufferViewTag.STRUCT_LOOKUP
            };
            let byte_offset = self.varint()?;
            let byte_length = self.varint()?;
            if byte_offset
                .checked_add(byte_length)?
                > buffer_len as u64
            {
                return None; // "Not enough data in the raw data to hold the defined data"
            }
            if self.version >= 14 {
                self.varint()?; // flags
            }
            if byte_length % element_length != 0 {
                return None; // "ArrayBufferView doesn't fit nicely"
            }
            Some(byte_length)
        }

        fn push_ref(&mut self, v: &Value) {
            self.objects.push(v.clone());
        }

        fn read_internal(&mut self) -> Option<(u8, Value)> {
            let t = self.tag()?;
            let v = match t {
                // oddballs: undefined, the hole, null, true, false
                b'_' | b'-' | b'0' => Value::Null,
                b'T' => Value::Bool(true),
                b'F' => Value::Bool(false),
                // wrapped primitives join the reference table, plain primitives do not
                b'y' => {
                    self.push_ref(&Value::Bool(true));
                    Value::Bool(true)
                }
                b'x' => {
                    self.push_ref(&Value::Bool(false));
                    Value::Bool(false)
                }
                b'n' => {
                    let v = number(self.double()?);
                    self.push_ref(&v);
                    v
                }
                b'U' => {
                    let u = self.varint()?;
                    match i64::try_from(u) {
                        Ok(i) => Value::from(i),
                        Err(_) => number(u as f64),
                    }
                }
                b'I' => Value::from(self.zigzag()?),
                b'N' => number(self.double()?),
                b'Z' => self.bigint()?,
                b'z' => {
                    let v = self.bigint()?;
                    self.push_ref(&v);
                    v
                }
                b'S' => Value::String(self.utf8()?),
                b'"' => {
                    // ccl hands back `bytes` when the payload is not ascii, which is not a str to
                    // python's consumers; null reproduces that "never text, never an id" role.
                    let n = self.varint()? as usize;
                    let r = self.raw(n)?;
                    match std::str::from_utf8(r) {
                        Ok(s) if s.is_ascii() => Value::String(s.to_string()),
                        _ => Value::Null,
                    }
                }
                b'c' => Value::String(self.two_byte()?),
                b's' => {
                    let v = Value::String(self.string()?);
                    self.push_ref(&v);
                    v
                }
                b'R' => {
                    // pattern string + flags varint; the compiled pattern is never text to python
                    self.string()?;
                    self.varint()?;
                    self.push_ref(&Value::Null);
                    Value::Null
                }
                b'^' => {
                    let idx = self.varint()? as usize;
                    self.objects.get(idx)?.clone()
                }
                b'o' => self.js_object()?,
                b'a' => self.js_array(b'@', true)?,
                b'A' => self.js_array(b'$', false)?,
                b';' => self.js_map()?,
                b'\'' => self.js_set()?,
                b'B' => {
                    let n = self.varint()? as usize;
                    self.raw(n)?;
                    self.ab_len = Some(n);
                    // python keeps the raw bytes, which are never text nor an id
                    self.push_ref(&Value::Null);
                    Value::Null
                }
                b'\\' => {
                    self.host_object()?;
                    self.push_ref(&Value::Null);
                    Value::Null
                }
                // kSharedObject, kVerifyObjectCount, error/wasm/shared-array-buffer and every
                // legacy-reserved tag all raise in ccl, so the record yields no row.
                _ => return None,
            };
            Some((t, v))
        }

        fn js_object(&mut self) -> Option<Value> {
            let slot = self.objects.len();
            self.objects.push(Value::Null);
            let mut map = Map::new();
            loop {
                if self.peek_tag() == Some(b'{') {
                    break;
                }
                let key = self.read_object()?;
                let value = self.read_object()?;
                map.insert(property_name(&key)?, value);
            }
            if self.tag()? != b'{' {
                return None;
            }
            let count = self.varint()? as usize;
            if count != map.len() {
                return None; // ValueError("Property count mismatch")
            }
            let out = Value::Object(map);
            self.objects[slot] = out.clone();
            Some(out)
        }

        fn js_array(&mut self, end_tag: u8, sparse: bool) -> Option<Value> {
            let length = self.varint()? as usize;
            if length > 1_000_000 {
                return None;
            }
            let slot = self.objects.len();
            self.objects.push(Value::Null);
            let mut items = vec![Value::Null; length];
            let mut prop_count = 0usize;

            if !sparse {
                for item in items.iter_mut() {
                    *item = self.read_object()?;
                }
            }
            loop {
                if self.peek_tag() == Some(end_tag) {
                    break;
                }
                let key = self.read_object()?;
                let value = self.read_object()?;
                let idx = index_of(&key)?;
                if idx >= length {
                    return None; // IndexError
                }
                items[idx] = value;
                prop_count += 1;
            }
            if self.tag()? != end_tag {
                return None;
            }
            if self.varint()? as usize != prop_count {
                return None; // ValueError("Property count mismatch")
            }
            let _expected_length = self.varint()?;
            let out = Value::Array(items);
            self.objects[slot] = out.clone();
            Some(out)
        }

        fn js_map(&mut self) -> Option<Value> {
            let slot = self.objects.len();
            self.objects.push(Value::Null);
            let mut map = Map::new();
            loop {
                if self.peek_tag() == Some(b':') {
                    break;
                }
                let key = self.read_object()?;
                let value = self.read_object()?;
                map.insert(property_name(&key)?, value);
            }
            if self.tag()? != b':' {
                return None;
            }
            if self.varint()? as usize != map.len() * 2 {
                return None; // ValueError("Map count mismatch")
            }
            let out = Value::Object(map);
            self.objects[slot] = out.clone();
            Some(out)
        }

        fn js_set(&mut self) -> Option<Value> {
            let slot = self.objects.len();
            self.objects.push(Value::Null);
            let mut items: Vec<Value> = Vec::new();
            loop {
                if self.peek_tag() == Some(b',') {
                    break;
                }
                let value = self.read_object()?;
                if !items.iter().any(|v| *v == value) {
                    items.push(value);
                }
            }
            if self.tag()? != b',' {
                return None;
            }
            if self.varint()? as usize != items.len() {
                return None; // ValueError("Set count mismatch")
            }
            let out = Value::Array(items);
            self.objects[slot] = out.clone();
            Some(out)
        }

        /// `BlinkV8Deserializer.read`, restricted to the tags ccl itself implements.
        fn host_object(&mut self) -> Option<()> {
            match self.b.get(self.p)? {
                b'i' | b'e' => {
                    self.p += 1;
                    self.varint()?;
                }
                b'L' => {
                    self.p += 1;
                    let n = self.varint()?;
                    if n > 1_000_000 {
                        return None;
                    }
                    for _ in 0..n {
                        self.varint()?; // each entry is a file index (one varint)
                    }
                }
                b'n' | b'N' => {
                    self.p += 1;
                    self.blink_string()?;
                    self.varint()?;
                }
                b'K' => {
                    self.p += 1;
                    self.crypto_key()?;
                }
                _ => return None, // NotImplementedError / Unknown tag
            }
            Some(())
        }

        fn blink_string(&mut self) -> Option<String> {
            let n = self.varint32()? as usize;
            let r = self.raw(n)?;
            Some(String::from_utf8(r.to_vec()).ok()?)
        }

        /// `read_le_varint(stream, is_32bit=True)`: five byte limit.
        fn varint32(&mut self) -> Option<u64> {
            let mut result: u64 = 0;
            for i in 0..5u32 {
                let tmp = *self.b.get(self.p)?;
                self.p += 1;
                result |= ((tmp & 0x7f) as u64) << (i * 7);
                if tmp & 0x80 == 0 {
                    return Some(result);
                }
            }
            Some(result)
        }

        fn crypto_key(&mut self) -> Option<()> {
            let sub_type = *self.b.get(self.p)?;
            self.p += 1;
            match sub_type {
                1 => {
                    // AesKey: algorithm, byte length
                    self.varint32()?;
                    self.varint32()?;
                }
                2 => {
                    // HmacKey: byte length, hash
                    self.varint32()?;
                    self.varint32()?;
                }
                4 => {
                    // RsaHashedKey
                    self.varint32()?;
                    self.p += 1;
                    self.varint32()?;
                    let exp_len = self.varint32()? as usize;
                    self.raw(exp_len)?;
                    self.varint32()?;
                }
                5 => {
                    // EcKey
                    self.varint32()?;
                    self.p += 1;
                    self.varint32()?;
                }
                6 => {
                    self.varint32()?;
                }
                _ => return None, // Unknown V8CryptoKeySubType
            }
            self.varint32()?; // key usage
            let key_len = self.varint32()? as usize;
            self.raw(key_len)?;
            Some(())
        }
    }

    /// `dict[key]` for a JS object / map: python accepts any hashable, the JSON object needs a
    /// string; numbers render as python would render them.
    fn property_name(key: &Value) -> Option<String> {
        Some(match key {
            Value::String(s) => s.clone(),
            Value::Bool(b) => {
                if *b {
                    "True".to_string()
                } else {
                    "False".to_string()
                }
            }
            Value::Number(n) => n.to_string(),
            Value::Null => "None".to_string(),
            _ => return None,
        })
    }

    /// `int(key)` for a sparse/dense array element index.
    fn index_of(key: &Value) -> Option<usize> {
        match key {
            Value::Number(n) => n.as_i64().and_then(|i| usize::try_from(i).ok()),
            Value::String(s) => s.trim().parse::<i64>().ok().and_then(|i| usize::try_from(i).ok()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(items: &[(&str, Value)]) -> HashMap<String, Value> {
        items
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    /// Builds the bytes ccl's `Deserializer` expects: Blink envelope, version header, then a
    /// value. The padding byte before the double is what `blob-decoder` chokes on.
    fn blink_v8(payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0xff, 0x14, 0xff, 0x0f];
        v.extend_from_slice(payload);
        v
    }

    fn js_obj(props: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut v = vec![b'o'];
        for (k, val) in props {
            v.push(b'"');
            v.push(k.len() as u8);
            v.extend_from_slice(k.as_bytes());
            v.extend_from_slice(val);
        }
        v.push(b'{');
        v.push(props.len() as u8);
        v
    }

    #[test]
    fn v8_decoder_reads_padded_doubles_and_ints() {
        let dbl: Vec<u8> = std::iter::once(b'N')
            .chain(7.5f64.to_le_bytes().into_iter())
            .collect();
        let payload = js_obj(&[
            ("id", vec![b'I', 0x1c]),                    // int32 zigzag 14
            ("port", vec![b'U', 0x5a]),                   // uint32 90
            ("weight", dbl.clone()),                      // double, preceded by padding
            ("label", vec![b'"', 0x03, b'a', b'b', b'c']),
            ("is_shared", vec![b'F']),
            ("group", vec![b'0']),
        ]);
        let mut raw = blink_v8(&payload);
        // Chromium aligns doubles to eight bytes with kPadding, which is the tag the crate misses.
        let at = 4 + payload
            .windows(dbl.len())
            .position(|w| w == dbl)
            .expect("double");
        raw.splice(at..at, std::iter::repeat_n(0u8, 5));

        let value = v8dec::decode_record(&raw).expect("decode");
        assert_eq!(
            value,
            json!({
                "id": 14,
                "port": 90,
                "weight": 7.5,
                "label": "abc",
                "is_shared": false,
                "group": null
            })
        );
    }

    #[test]
    fn v8_decoder_reads_arrays_maps_and_references() {
        // {a: [1, "x"], m: {"k": 1}, r: <ref to the array>}
        let dense = {
            let mut v = vec![b'A', 0x02, b'I', 0x02, b'"', 0x01, b'x'];
            v.push(b'$');
            v.push(0x00); // no extra properties
            v.push(0x02); // length
            v
        };
        let map = vec![b';', b'"', 0x01, b'k', b'I', 0x02, b':', 0x02];
        let payload = js_obj(&[
            ("a", dense.clone()),
            ("m", map),
            // reference 0 is the root object itself, so the array it holds is reference 1
            ("r", vec![b'^', 0x01]),
        ]);
        let value = v8dec::decode_record(&blink_v8(&payload)).expect("decode");
        assert_eq!(value["a"], json!([1, "x"]));
        assert_eq!(value["m"], json!({"k": 1}));
        assert_eq!(value["r"], json!([1, "x"]));
    }

    #[test]
    fn v8_decoder_drops_records_ccl_raises_on() {
        // Property count mismatch.
        let mut bad = blink_v8(&js_obj(&[("a", vec![b'T'])]));
        let last = bad.len() - 1;
        bad[last] = 2;
        assert!(v8dec::decode_record(&bad).is_none());
        // Missing blink type tag.
        assert!(v8dec::decode_record(&[0x00, 0x14, 0xff, 0x0f, b'T']).is_none());
        // Truncated stream.
        assert!(v8dec::decode_record(&blink_v8(&[b'S', 0x09, b'a', b'b'])).is_none());
        // Snappy-compressed / externally stored values are not decodable here.
        assert!(v8dec::decode_record(&[0xff, 0x11, 0x02, 0x01]).is_none());
        // A host object only works for the tags ccl itself implements.
        assert!(v8dec::decode_record(&blink_v8(&[b'\\', b'j'])).is_none());
    }

    #[test]
    fn coerce_id_normalises_integral_floats_and_rejects_bool() {
        assert_eq!(coerce_id(&json!(5)), Some(json!(5)));
        assert_eq!(coerce_id(&json!(145.0)), Some(json!(145)));
        assert_eq!(coerce_id(&json!(145.5)), None);
        assert_eq!(coerce_id(&json!(true)), None);
        assert_eq!(coerce_id(&json!(false)), None);
        assert_eq!(coerce_id(&json!("abc")), Some(json!("abc")));
        assert_eq!(coerce_id(&json!("")), None);
        assert_eq!(coerce_id(&Value::Null), None);
        assert_eq!(coerce_id(&json!([1])), None);
    }

    #[test]
    fn adopt_record_key_falls_back_to_the_record_key() {
        let r = adopt_record_key(
            row(&[("id", Value::Null), ("local_id", Value::Null)]),
            json!(145.0),
        );
        assert!(!r.contains_key("id"), "undefined id must be dropped");
        assert_eq!(r.get("local_id"), Some(&json!(145)));

        let r2 = adopt_record_key(row(&[("id", json!(7)), ("x", json!(1))]), Value::Null);
        assert_eq!(r2.get("id"), Some(&json!(7)));
        assert!(!r2.contains_key("local_id"));

        let r3 = adopt_record_key(row(&[("local_id", json!("L1"))]), json!(9.0));
        assert_eq!(r3.get("local_id"), Some(&json!("L1")));
    }

    #[test]
    fn dedup_keeps_the_greatest_updated_at_in_the_first_position() {
        let rows = vec![
            row(&[("id", json!("a")), ("updated_at", json!("1")), ("v", json!(1))]),
            row(&[("id", json!("b")), ("updated_at", json!("1")), ("v", json!(1))]),
            row(&[("id", json!("a")), ("updated_at", json!("2")), ("v", json!(2))]),
            row(&[("local_id", json!(9)), ("v", json!("l1"))]),
            row(&[("v", json!("keyless"))]),
        ];
        let out = dedup_latest(rows);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].get("id"), Some(&json!("a")));
        assert_eq!(out[0].get("v"), Some(&json!(2)), "newer value wins");
        assert_eq!(out[1].get("id"), Some(&json!("b")));
        assert_eq!(out[3].get("v"), Some(&json!("keyless")), "keyless rows trail");
    }

    #[test]
    fn dedup_distinguishes_int_from_string_ids_and_local_keys() {
        let out = dedup_latest(vec![
            row(&[("id", json!(5)), ("v", json!("int"))]),
            row(&[("id", json!("5")), ("v", json!("str"))]),
            row(&[("local_id", json!(5)), ("v", json!("lid"))]),
        ]);
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn equal_or_missing_updated_at_still_replaces() {
        let out = dedup_latest(vec![
            row(&[("id", json!("a")), ("updated_at", json!("1")), ("v", json!(1))]),
            row(&[("id", json!("a")), ("updated_at", json!("1")), ("v", json!(2))]),
        ]);
        assert_eq!(out[0].get("v"), Some(&json!(2)), "python uses >=");

        let out2 = dedup_latest(vec![
            row(&[("id", json!("a")), ("v", json!(1))]),
            row(&[("id", json!("a")), ("updated_at", json!("")), ("v", json!(2))]),
            row(&[("id", json!("a")), ("v", json!(3))]),
        ]);
        assert_eq!(out2.len(), 1);
        assert_eq!(out2[0].get("v"), Some(&json!(3)), "all three compare as \"\"");
    }

    #[test]
    fn older_updated_at_does_not_replace() {
        let out = dedup_latest(vec![
            row(&[("id", json!("a")), ("updated_at", json!("9")), ("v", json!(1))]),
            row(&[("id", json!("a")), ("updated_at", json!("8")), ("v", json!(2))]),
        ]);
        assert_eq!(out[0].get("v"), Some(&json!(1)));
    }

    #[test]
    fn v8_values_map_onto_the_python_equivalents() {
        use chromium_storage_indexeddb::V8Value as V;
        assert_eq!(v8_to_json(&V::Int(7)), json!(7));
        assert_eq!(v8_to_json(&V::String("x".into())), json!("x"));
        assert_eq!(v8_to_json(&V::Bool(true)), json!(true));
        assert_eq!(v8_to_json(&V::BigInt("9".into())), json!(9));
        assert_eq!(v8_to_json(&V::BigInt("nope".into())), json!("nope"));
        assert_eq!(v8_to_json(&V::Undefined), Value::Null);
        assert_eq!(v8_to_json(&V::Date(1.0)), Value::Null);
        assert_eq!(v8_to_json(&V::Set(vec![V::Int(1)])), Value::Null);
        assert_eq!(
            v8_to_json(&V::Object(vec![("a".into(), V::Int(1))])),
            json!({"a": 1})
        );
        assert_eq!(v8_to_json(&V::Array(vec![V::Int(1), V::Double(2.5)])), json!([1, 2.5]));
        // An integral double stays a double, so it is still distinguishable from V8::Int.
        assert_eq!(v8_to_json(&V::Double(145.0)), json!(145.0));
        assert_ne!(v8_to_json(&V::Double(145.0)), v8_to_json(&V::Int(145)));
    }

    #[test]
    fn locate_candidates_include_the_indexeddb_subdirectory() {
        let dir = std::env::temp_dir().join(format!(
            "rex-termius-idb-{}",
            std::process::id()
        ));
        let inner = dir.join("IndexedDB").join("file__0.indexeddb.leveldb");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("CURRENT"), "MANIFEST-000001").unwrap();
        assert_eq!(locate_leveldb_opt(&dir.to_string_lossy()), Some(inner.clone()));
        assert_eq!(locate_leveldb(&dir.to_string_lossy()), inner);
        assert_eq!(locate_leveldb_opt(&dir.join("nope").to_string_lossy()), None);
        assert!(not_found_message(&dir.to_string_lossy()).starts_with("No IndexedDB found under "));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
