//! Input schemas, seeds, generators and mutators for the difffuzz-v1 workers.
//!
//! The C worker in `scripts/suite/fuzz_worker.c` repeats every validation rule
//! here. Records are a sequence of fields, each a little-endian u32 length and
//! its bytes. Sizes are 8-byte and characters 4-byte little-endian integers.
//! `strtol` keeps the strtol-v1 text framing (base line, LF, payload) and also
//! accepts base 1, which strtol must reject with EINVAL.
use crate::{rng::Rng, strtol};

pub const PROTOCOL: &str = "difffuzz-v1";
pub const MAX_BYTES: usize = 4096;
pub const MAX_WIDE: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// strtol base line, 0..=36.
    Base,
    /// NUL-free byte string. The worker appends the terminator.
    Text,
    /// Arbitrary bytes, length bound for memory calls.
    Memory,
    /// Wide string without zero elements. The worker appends L'\0'.
    Wide,
    /// Arbitrary signed 32-bit wide elements.
    WideMemory,
    /// size_t argument.
    Size,
    /// int character argument.
    Char,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    /// size_t result bounded by the first field length.
    Size,
    /// Ordering result compared by sign.
    Order,
    /// Element offset of a returned pointer, or null.
    Offset,
    /// value,consumed,errno.
    Strtol,
}

pub struct Schema {
    pub api: &'static str,
    pub name: &'static str,
    pub fields: &'static [Kind],
    /// The size field may not exceed any buffer field.
    pub bounded: bool,
    pub output: Output,
}

use Kind::*;
const fn schema(
    api: &'static str,
    name: &'static str,
    fields: &'static [Kind],
    bounded: bool,
    output: Output,
) -> Schema {
    Schema {
        api,
        name,
        fields,
        bounded,
        output,
    }
}

pub const SCHEMAS: &[Schema] = &[
    schema("strtol", "strtol-v2", &[Base, Text], false, Output::Strtol),
    schema("strlen", "text-v1", &[Text], false, Output::Size),
    schema(
        "strnlen",
        "text-size-v1",
        &[Text, Size],
        false,
        Output::Size,
    ),
    schema(
        "strcmp",
        "text-text-v1",
        &[Text, Text],
        false,
        Output::Order,
    ),
    schema(
        "strncmp",
        "text-text-size-v1",
        &[Text, Text, Size],
        false,
        Output::Order,
    ),
    schema(
        "memcmp",
        "mem-mem-size-v1",
        &[Memory, Memory, Size],
        true,
        Output::Order,
    ),
    schema(
        "strchr",
        "text-char-v1",
        &[Text, Char],
        false,
        Output::Offset,
    ),
    schema(
        "strrchr",
        "text-char-v1",
        &[Text, Char],
        false,
        Output::Offset,
    ),
    schema(
        "memchr",
        "mem-char-size-v1",
        &[Memory, Char, Size],
        true,
        Output::Offset,
    ),
    schema(
        "strstr",
        "text-text-v1",
        &[Text, Text],
        false,
        Output::Offset,
    ),
    schema("strspn", "text-text-v1", &[Text, Text], false, Output::Size),
    schema(
        "strcspn",
        "text-text-v1",
        &[Text, Text],
        false,
        Output::Size,
    ),
    schema(
        "strpbrk",
        "text-text-v1",
        &[Text, Text],
        false,
        Output::Offset,
    ),
    schema(
        "wmemcmp",
        "wmem-wmem-size-v1",
        &[WideMemory, WideMemory, Size],
        true,
        Output::Order,
    ),
    schema("wcsstr", "wcs-wcs-v1", &[Wide, Wide], false, Output::Offset),
    schema("wcswcs", "wcs-wcs-v1", &[Wide, Wide], false, Output::Offset),
];

pub fn find(api: &str) -> Option<&'static Schema> {
    SCHEMAS.iter().find(|s| s.api == api)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Bytes(Vec<u8>),
    Wide(Vec<i32>),
    Num(u64),
    Char(i32),
}

const WIDE_EXTREMES: &[i32] = &[
    i32::MIN,
    i32::MAX,
    -1,
    0x10FFFF,
    0x110000,
    0xD800,
    0x80,
    0xFF,
    1,
    0,
];

fn validate_field(kind: Kind, value: &Value) -> Result<(), String> {
    match (kind, value) {
        (Base, Value::Num(b)) if *b <= 36 => Ok(()),
        (Base, _) => Err("base must be 0..=36".into()),
        (Text, Value::Bytes(b)) if b.len() > MAX_BYTES => Err("string too long".into()),
        (Text, Value::Bytes(b)) if b.contains(&0) => Err("embedded NUL".into()),
        (Memory, Value::Bytes(b)) if b.len() > MAX_BYTES => Err("memory too long".into()),
        (Text | Memory, Value::Bytes(_)) => Ok(()),
        (Wide | WideMemory, Value::Wide(w)) if w.len() > MAX_WIDE => {
            Err("wide array too long".into())
        }
        (Wide, Value::Wide(w)) if w.contains(&0) => Err("embedded wide NUL".into()),
        (Wide | WideMemory, Value::Wide(_)) => Ok(()),
        (Size, Value::Num(_)) | (Char, Value::Char(_)) => Ok(()),
        _ => Err(format!("field type does not match {kind:?}")),
    }
}

fn elements(value: &Value) -> Option<usize> {
    match value {
        Value::Bytes(b) => Some(b.len()),
        Value::Wide(w) => Some(w.len()),
        _ => None,
    }
}

/// The largest legal size argument for a bounded schema.
pub fn bound(values: &[Value]) -> u64 {
    values.iter().filter_map(elements).min().unwrap_or(0) as u64
}

pub fn validate(schema: &Schema, values: &[Value]) -> Result<(), String> {
    if values.len() != schema.fields.len() {
        return Err("wrong field count".into());
    }
    for (kind, value) in schema.fields.iter().zip(values) {
        validate_field(*kind, value)?;
    }
    if schema.bounded {
        let limit = bound(values);
        if let Some(Value::Num(n)) = values.iter().find(|v| matches!(v, Value::Num(_)))
            && *n > limit
        {
            return Err("size exceeds a buffer".into());
        }
    }
    Ok(())
}

pub fn encode(schema: &Schema, values: &[Value]) -> Vec<u8> {
    if schema.output == Output::Strtol {
        let (Value::Num(base), Value::Bytes(payload)) = (&values[0], &values[1]) else {
            unreachable!("validated strtol input");
        };
        let mut out = format!("{base}\n").into_bytes();
        out.extend(payload);
        return out;
    }
    let mut out = Vec::new();
    for value in values {
        let bytes = match value {
            Value::Bytes(b) => b.clone(),
            Value::Wide(w) => w.iter().flat_map(|x| x.to_le_bytes()).collect(),
            Value::Num(n) => n.to_le_bytes().to_vec(),
            Value::Char(c) => c.to_le_bytes().to_vec(),
        };
        out.extend((bytes.len() as u32).to_le_bytes());
        out.extend(bytes);
    }
    out
}

pub fn decode(schema: &Schema, data: &[u8]) -> Result<Vec<Value>, String> {
    let values = if schema.output == Output::Strtol {
        let end = data
            .iter()
            .take(3)
            .position(|b| *b == b'\n')
            .ok_or("missing base line")?;
        if end == 0 || !data[..end].iter().all(u8::is_ascii_digit) {
            return Err("invalid base line".into());
        }
        let base: u64 = std::str::from_utf8(&data[..end])
            .map_err(|e| e.to_string())?
            .parse()
            .map_err(|_| "invalid base")?;
        vec![Value::Num(base), Value::Bytes(data[end + 1..].to_vec())]
    } else {
        let mut at = 0;
        let mut values = Vec::new();
        for kind in schema.fields {
            if data.len() - at < 4 {
                return Err("bad framing".into());
            }
            let n = u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            if n > data.len() - at {
                return Err("bad framing".into());
            }
            let bytes = &data[at..at + n];
            at += n;
            values.push(match kind {
                Text | Memory => Value::Bytes(bytes.to_vec()),
                Wide | WideMemory => {
                    if !n.is_multiple_of(4) {
                        return Err("misaligned wide array".into());
                    }
                    Value::Wide(
                        bytes
                            .chunks(4)
                            .map(|c| i32::from_le_bytes(c.try_into().unwrap()))
                            .collect(),
                    )
                }
                Size => Value::Num(u64::from_le_bytes(
                    bytes.try_into().map_err(|_| "size field must be 8 bytes")?,
                )),
                Char => Value::Char(i32::from_le_bytes(
                    bytes.try_into().map_err(|_| "int field must be 4 bytes")?,
                )),
                Base => unreachable!(),
            });
        }
        if at != data.len() {
            return Err("bad framing".into());
        }
        values
    };
    validate(schema, &values)?;
    Ok(values)
}

fn quote_bytes(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for b in bytes {
        match b {
            b'"' | b'\\' => out.push_str(&format!("\\{}", *b as char)),
            0x20..=0x7e => out.push(*b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('"');
    out
}

/// A short human-readable rendering for reports. The hex input stays canonical.
pub fn render(schema: &Schema, values: &[Value]) -> String {
    let names = ["a", "b", "c"];
    let mut parts = Vec::new();
    for (i, (kind, value)) in schema.fields.iter().zip(values).enumerate() {
        let name = match kind {
            Base => "base",
            Size => "n",
            Char => "c",
            _ => names[i.min(2)],
        };
        let text = match value {
            Value::Bytes(b) if b.len() > 96 => {
                format!("{}…({} bytes)", quote_bytes(&b[..96]), b.len())
            }
            Value::Bytes(b) => quote_bytes(b),
            Value::Wide(w) => {
                let shown: Vec<_> = w.iter().take(24).map(|x| x.to_string()).collect();
                let more = if w.len() > 24 {
                    format!(",…({} elements)", w.len())
                } else {
                    String::new()
                };
                format!("[{}{more}]", shown.join(","))
            }
            Value::Num(n) => n.to_string(),
            Value::Char(c) => c.to_string(),
        };
        parts.push(format!("{name}={text}"));
    }
    parts.join(" ")
}

/// Reject impossible results before classification ("malformed response").
pub fn check_output(schema: &Schema, values: &[Value], output: &str) -> Result<(), String> {
    let first = values.iter().find_map(elements).unwrap_or(0) as u64;
    let bad = || format!("unexpected {:?} output {output:?}", schema.output);
    match schema.output {
        Output::Size => {
            let n: u64 = output.parse().map_err(|_| bad())?;
            if n > first {
                return Err(bad());
            }
        }
        Output::Order => {
            output.parse::<i32>().map_err(|_| bad())?;
        }
        Output::Offset => {
            if output != "null" {
                let n: u64 = output.parse().map_err(|_| bad())?;
                if n > first {
                    return Err(bad());
                }
            }
        }
        Output::Strtol => {
            let Value::Bytes(payload) = &values[1] else {
                return Err(bad());
            };
            let parts: Vec<_> = output.split(',').collect();
            let [value, consumed, errno] = parts.as_slice() else {
                return Err(bad());
            };
            value.parse::<i64>().map_err(|_| bad())?;
            // "unset": the implementation did not store *endptr.
            let consumed: u64 = match *consumed {
                "unset" => 0,
                other => other.parse().map_err(|_| bad())?,
            };
            let known = matches!(*errno, "none" | "ERANGE" | "EINVAL")
                || (errno.len() > 1
                    && errno.starts_with('E')
                    && errno[1..].bytes().all(|b| b.is_ascii_digit()));
            if consumed > payload.len() as u64 || !known {
                return Err(bad());
            }
        }
    }
    Ok(())
}

/// Interface rule used by shrinking. Python applies the full semantic rules.
pub fn normalize(schema: &Schema, output: &str) -> String {
    match (schema.output, output.parse::<i64>()) {
        (Output::Order, Ok(v)) => v.signum().to_string(),
        _ => output.to_string(),
    }
}

fn length(rng: &mut Rng, max: usize) -> usize {
    let cap = match rng.pick(10) {
        0..=3 => 8,
        4..=7 => 64,
        _ => max,
    };
    rng.pick(cap.min(max) + 1)
}

fn gen_bytes(rng: &mut Rng, max: usize, nul: bool) -> Vec<u8> {
    let n = length(rng, max);
    let mode = rng.pick(6);
    let period: Vec<u8> = (0..1 + rng.pick(4)).map(|_| b"abc"[rng.pick(3)]).collect();
    (0..n)
        .map(|i| {
            let b = match mode {
                0 => b"ab"[rng.pick(2)],
                1 => b"abcdefghijklmnopqrstuvwxyz "[rng.pick(27)],
                2 => rng.pick(256) as u8,
                3 => period[i % period.len()],
                4 => 0x80 + rng.pick(128) as u8,
                _ => b"aab\xff\x80\x01"[rng.pick(6)],
            };
            if b == 0 && !nul { 1 } else { b }
        })
        .collect()
}

fn gen_element(rng: &mut Rng, terminated: bool) -> i32 {
    let v = match rng.pick(8) {
        0..=2 => 'a' as i32 + rng.pick(3) as i32,
        3 | 4 => WIDE_EXTREMES[rng.pick(WIDE_EXTREMES.len())],
        5 => rng.next_u64() as u32 as i32,
        6 => rng.pick(0x110000) as i32,
        _ => 'a' as i32,
    };
    if v == 0 && terminated { 1 } else { v }
}

fn gen_wide(rng: &mut Rng, max: usize, terminated: bool) -> Vec<i32> {
    let n = length(rng, max);
    (0..n).map(|_| gen_element(rng, terminated)).collect()
}

/// A second buffer that shares structure with the first: equal prefixes with a
/// late mismatch, substrings, prefixes or extensions.
fn related<T: Clone>(
    rng: &mut Rng,
    a: &[T],
    fresh: Vec<T>,
    change: impl Fn(&mut Rng) -> T,
) -> Vec<T> {
    match rng.pick(5) {
        0 => fresh,
        1 => {
            let mut b = a.to_vec();
            if b.is_empty() || rng.pick(4) == 0 {
                b.push(change(rng));
            } else {
                let i = b.len() - 1 - rng.pick(b.len().min(3));
                b[i] = change(rng);
            }
            b
        }
        2 if !a.is_empty() => {
            let start = rng.pick(a.len());
            let end = start + 1 + rng.pick(a.len() - start);
            a[start..end].to_vec()
        }
        3 => a[..rng.pick(a.len() + 1)].to_vec(),
        _ => a.to_vec(),
    }
}

fn gen_size(rng: &mut Rng, values: &[Value], bounded: bool) -> u64 {
    let len = values.iter().find_map(elements).unwrap_or(0) as u64;
    if bounded {
        let b = bound(values);
        return match rng.pick(4) {
            0 => 0,
            1 => b,
            2 => b.saturating_sub(1),
            _ => rng.next_u64() % (b + 1),
        };
    }
    match rng.pick(8) {
        0 => 0,
        1 => 1,
        2 => len,
        3 => len + 1,
        4 => u64::MAX,
        5 => 1 << 63,
        _ => rng.next_u64() % (len + 9),
    }
}

fn gen_char(rng: &mut Rng, values: &[Value]) -> i32 {
    if let Some(Value::Bytes(a)) = values.first()
        && !a.is_empty()
        && rng.pick(3) == 0
    {
        let c = a[rng.pick(a.len())] as i32;
        return if rng.pick(4) == 0 { c + 256 } else { c };
    }
    match rng.pick(8) {
        0 => 0,
        1 => 'a' as i32,
        2 => 255,
        3 => -1,
        4 => i32::MIN,
        5 => 256 + rng.pick(256) as i32,
        6 => -(rng.pick(256) as i32),
        _ => rng.pick(256) as i32,
    }
}

fn wide_max(max_len: usize) -> usize {
    (max_len / 4).clamp(1, MAX_WIDE)
}

/// Truncate to the length limits, remove terminators and clamp a bounded size.
pub fn fit(schema: &Schema, values: &mut [Value], max_len: usize) {
    for (kind, value) in schema.fields.iter().zip(values.iter_mut()) {
        match (kind, value) {
            (Base, Value::Num(b)) => *b = (*b).min(36),
            (Text, Value::Bytes(b)) => {
                b.truncate(max_len.min(MAX_BYTES));
                b.iter_mut().filter(|x| **x == 0).for_each(|x| *x = 1);
            }
            (Memory, Value::Bytes(b)) => b.truncate(max_len.min(MAX_BYTES)),
            (Wide, Value::Wide(w)) => {
                w.truncate(wide_max(max_len));
                w.iter_mut().filter(|x| **x == 0).for_each(|x| *x = 1);
            }
            (WideMemory, Value::Wide(w)) => w.truncate(wide_max(max_len)),
            _ => {}
        }
    }
    if schema.bounded {
        let limit = bound(values);
        for value in values.iter_mut() {
            if let Value::Num(n) = value {
                *n = (*n).min(limit);
            }
        }
    }
}

/// Restore every schema invariant after generation or mutation. Bounded sizes
/// are reset to the full common length a third of the time.
pub fn repair(schema: &Schema, values: &mut [Value], max_len: usize, rng: &mut Rng) {
    fit(schema, values, max_len);
    if schema.bounded && rng.pick(3) == 0 {
        let limit = bound(values);
        for value in values.iter_mut() {
            if let Value::Num(n) = value {
                *n = limit;
            }
        }
    }
}

pub fn generate(schema: &Schema, rng: &mut Rng, max_len: usize) -> Vec<Value> {
    if schema.output == Output::Strtol {
        let raw = strtol::generate(rng, usize::MAX, max_len);
        let mut values = decode(schema, &raw).expect("valid strtol-v1 input");
        if rng.pick(37) == 0 {
            values[0] = Value::Num(1);
        }
        return values;
    }
    let mut values: Vec<Value> = Vec::new();
    for kind in schema.fields {
        let previous = values.iter().find_map(|v| match v {
            Value::Bytes(b) => Some(Value::Bytes(b.clone())),
            Value::Wide(w) => Some(Value::Wide(w.clone())),
            _ => None,
        });
        let value = match (kind, previous) {
            (Text | Memory, Some(Value::Bytes(a))) => {
                let nul = *kind == Memory;
                let fresh = gen_bytes(rng, max_len, nul);
                Value::Bytes(related(rng, &a, fresh, |r| b"abcz\x80\xff\x01"[r.pick(7)]))
            }
            (Text | Memory, _) => Value::Bytes(gen_bytes(rng, max_len, *kind == Memory)),
            (Wide | WideMemory, Some(Value::Wide(a))) => {
                let terminated = *kind == Wide;
                let fresh = gen_wide(rng, wide_max(max_len), terminated);
                Value::Wide(related(rng, &a, fresh, |r| gen_element(r, terminated)))
            }
            (Wide | WideMemory, _) => Value::Wide(gen_wide(rng, wide_max(max_len), *kind == Wide)),
            (Size, _) => Value::Num(gen_size(rng, &values, schema.bounded)),
            (Char, _) => Value::Char(gen_char(rng, &values)),
            (Base, _) => unreachable!(),
        };
        values.push(value);
    }
    repair(schema, &mut values, max_len, rng);
    values
}

fn mutate_bytes(rng: &mut Rng, b: &mut Vec<u8>, donor: Option<&[u8]>, max: usize) {
    match rng.pick(8) {
        0 if b.len() < max => {
            let i = rng.pick(b.len() + 1);
            b.insert(i, rng.pick(256) as u8);
        }
        1 if !b.is_empty() => {
            b.remove(rng.pick(b.len()));
        }
        2 if !b.is_empty() => {
            let i = rng.pick(b.len());
            b[i] = rng.pick(256) as u8;
        }
        3 if !b.is_empty() => {
            let i = rng.pick(b.len());
            let n = 1 + rng.pick(32);
            let byte = b[i];
            b.splice(i..i, std::iter::repeat_n(byte, n));
        }
        4 if donor.is_some_and(|d| !d.is_empty()) => {
            let d = donor.unwrap();
            let start = rng.pick(d.len());
            let end = start + 1 + rng.pick(d.len() - start);
            let i = rng.pick(b.len() + 1);
            b.splice(i..i, d[start..end].iter().copied());
        }
        5 if !b.is_empty() => {
            let i = rng.pick(b.len());
            b[i] = [0x80, 0xff, 0x7f, 0x01, 0x00][rng.pick(5)];
        }
        6 => {
            let period: Vec<u8> = (0..1 + rng.pick(3)).map(|_| b"ab"[rng.pick(2)]).collect();
            let n = rng.pick(64);
            let i = rng.pick(b.len() + 1);
            b.splice(i..i, (0..n).map(|k| period[k % period.len()]));
        }
        _ if !b.is_empty() => b.truncate(rng.pick(b.len())),
        _ => b.push(b'a'),
    }
}

fn mutate_wide(rng: &mut Rng, w: &mut Vec<i32>, donor: Option<&[i32]>, terminated: bool) {
    match rng.pick(7) {
        0 => {
            let i = rng.pick(w.len() + 1);
            w.insert(i, gen_element(rng, terminated));
        }
        1 if !w.is_empty() => {
            w.remove(rng.pick(w.len()));
        }
        2 if !w.is_empty() => {
            let i = rng.pick(w.len());
            w[i] = WIDE_EXTREMES[rng.pick(WIDE_EXTREMES.len())];
        }
        3 if !w.is_empty() => {
            let i = rng.pick(w.len());
            let n = 1 + rng.pick(16);
            let x = w[i];
            w.splice(i..i, std::iter::repeat_n(x, n));
        }
        4 if donor.is_some_and(|d| !d.is_empty()) => {
            let d = donor.unwrap();
            let start = rng.pick(d.len());
            let end = start + 1 + rng.pick(d.len() - start);
            let i = rng.pick(w.len() + 1);
            w.splice(i..i, d[start..end].iter().copied());
        }
        5 if !w.is_empty() => {
            let i = rng.pick(w.len());
            w[i] = w[i].wrapping_add([1, -1, i32::MIN][rng.pick(3)]);
        }
        _ if !w.is_empty() => w.truncate(rng.pick(w.len())),
        _ => w.push(gen_element(rng, terminated)),
    }
}

/// One to four structure-aware edits. The donor is another retained input.
pub fn mutate(
    schema: &Schema,
    rng: &mut Rng,
    parent: &[Value],
    donor: Option<&[Value]>,
    max_len: usize,
) -> Vec<Value> {
    if schema.output == Output::Strtol {
        let Value::Num(base) = parent[0] else {
            unreachable!()
        };
        // strtol-v1 mutation cannot represent base 1. Mutate under base 0.
        let mut values = parent.to_vec();
        if base == 1 {
            values[0] = Value::Num(0);
        }
        let raw = strtol::mutate(rng, &encode(schema, &values), max_len);
        let mut out = decode(schema, &raw).expect("strtol-v1 mutation stays valid");
        if (base == 1 && rng.pick(2) == 0) || rng.pick(16) == 0 {
            out[0] = Value::Num(1);
        }
        return out;
    }
    let mut values = parent.to_vec();
    let buffers: Vec<usize> = values
        .iter()
        .enumerate()
        .filter(|(_, v)| elements(v).is_some())
        .map(|(i, _)| i)
        .collect();
    for _ in 0..1 + rng.pick(4) {
        let i = rng.pick(values.len());
        let donor_field = donor.and_then(|d| d.get(i)).cloned();
        if buffers.len() == 2 && rng.pick(6) == 0 {
            // Cross-field edits: equal prefix with a late mismatch, or swap.
            let (x, y) = (buffers[0], buffers[1]);
            if rng.pick(2) == 0 {
                values.swap(x, y);
            } else {
                values[y] = values[x].clone();
                match &mut values[y] {
                    Value::Bytes(b) if !b.is_empty() => {
                        let k = b.len() - 1 - rng.pick(b.len().min(4));
                        b[k] = b[k].wrapping_add(1 + rng.pick(255) as u8);
                    }
                    Value::Wide(w) if !w.is_empty() => {
                        let k = w.len() - 1 - rng.pick(w.len().min(4));
                        w[k] = WIDE_EXTREMES[rng.pick(WIDE_EXTREMES.len())];
                    }
                    _ => {}
                }
            }
            continue;
        }
        let kind = schema.fields[i];
        match &mut values[i] {
            Value::Bytes(b) => {
                let d = match &donor_field {
                    Some(Value::Bytes(d)) => Some(d.as_slice()),
                    _ => None,
                };
                mutate_bytes(rng, b, d, max_len);
            }
            Value::Wide(w) => {
                let d = match &donor_field {
                    Some(Value::Wide(d)) => Some(d.as_slice()),
                    _ => None,
                };
                mutate_wide(rng, w, d, kind == Wide);
            }
            Value::Num(_) => {
                let n = gen_size(rng, parent, schema.bounded);
                values[i] = Value::Num(n);
            }
            Value::Char(_) => {
                let c = gen_char(rng, parent);
                values[i] = Value::Char(c);
            }
        }
    }
    repair(schema, &mut values, max_len, rng);
    values
}

fn text(s: &[u8]) -> Value {
    Value::Bytes(s.to_vec())
}

fn wide(w: &[i32]) -> Value {
    Value::Wide(w.to_vec())
}

fn repeat(s: &[u8], n: usize) -> Vec<u8> {
    s.iter().copied().cycle().take(s.len() * n).collect()
}

/// Built-in seed examples, executed after any frozen corpus and before generation.
pub fn seeds(schema: &Schema, max_len: usize) -> Vec<Vec<Value>> {
    let long_a = repeat(b"a", 63);
    let late_b = [long_a.clone(), b"b".to_vec()].concat();
    let late_c = [long_a.clone(), b"c".to_vec()].concat();
    let periodic = repeat(b"ab", 32);
    let pairs: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"".to_vec(), b"".to_vec()),
        (b"a".to_vec(), b"a".to_vec()),
        (b"abc".to_vec(), b"abd".to_vec()),
        (b"abd".to_vec(), b"abc".to_vec()),
        (b"abc".to_vec(), b"ab".to_vec()),
        (b"ab".to_vec(), b"abc".to_vec()),
        (b"\x80".to_vec(), b"\x7f".to_vec()),
        (b"\xff".to_vec(), b"a".to_vec()),
        (late_b.clone(), late_c.clone()),
        (b"hello world".to_vec(), b"o w".to_vec()),
        (periodic.clone(), repeat(b"ba", 4)),
        (b"aaaaab".to_vec(), b"aab".to_vec()),
        (b"abc".to_vec(), b"xyz".to_vec()),
        (b"abaabaabaabab".to_vec(), b"abaabab".to_vec()),
        (b"a quick brown fox".to_vec(), b"quick".to_vec()),
        (repeat(b"abc", 16), b"cab".to_vec()),
    ];
    let wmin = i32::MIN;
    let wmax = i32::MAX;
    let abc = ['a' as i32, 'b' as i32, 'c' as i32];
    let abd = ['a' as i32, 'b' as i32, 'd' as i32];
    let long: Vec<i32> = (0..63).map(|i| 'a' as i32 + i % 3).collect();
    let long_late = [long.clone(), vec![wmax]].concat();
    let long_min = [long.clone(), vec![wmin]].concat();
    let rows: Vec<Vec<Value>> = match schema.name {
        "strtol-v2" => {
            let bases = std::iter::once(0).chain(1..=36);
            let mut rows = Vec::new();
            for base in bases {
                for payload in strtol::BOUNDARIES {
                    rows.push(vec![Value::Num(base), text(payload)]);
                }
            }
            rows
        }
        "text-v1" => [
            &b""[..],
            b"a",
            b"abc",
            b"hello world",
            &repeat(b"a", 31),
            &repeat(b"a", 32),
            &late_b,
            b"\xff\x80",
            &periodic,
        ]
        .iter()
        .map(|s| vec![text(s)])
        .collect(),
        "text-size-v1" => [
            (&b""[..], 0),
            (b"abc", 0),
            (b"abc", 2),
            (b"abc", 3),
            (b"abc", 4),
            (b"abc", u64::MAX),
            (&late_b, 63),
            (&late_b, 1 << 63),
        ]
        .iter()
        .map(|(s, n)| vec![text(s), Value::Num(*n)])
        .collect(),
        "text-text-v1" => pairs.iter().map(|(a, b)| vec![text(a), text(b)]).collect(),
        "text-text-size-v1" => pairs
            .iter()
            .flat_map(|(a, b)| {
                [0, 1, a.len() as u64, u64::MAX].map(|n| vec![text(a), text(b), Value::Num(n)])
            })
            .collect(),
        "mem-mem-size-v1" => [
            (&b"\0a"[..], &b"\0b"[..], 2),
            (b"\x80", b"\x7f", 1),
            (b"abc", b"abd", 3),
            (b"abc", b"abd", 2),
            (b"", b"", 0),
            (&late_b, &late_c, 64),
            (b"\xff\0", b"\x00\xff", 2),
        ]
        .iter()
        .map(|(a, b, n)| vec![text(a), text(b), Value::Num(*n)])
        .collect(),
        "text-char-v1" => [
            (&b"hello"[..], 'l' as i32),
            (b"hello", 0),
            (b"hello", 'z' as i32),
            (b"hello", 'l' as i32 + 256),
            (b"\xff\x80", -1),
            (b"\xff", 255),
            (b"abcabc", 'c' as i32),
            (b"", 0),
            (&late_b, 'b' as i32),
        ]
        .iter()
        .map(|(a, c)| vec![text(a), Value::Char(*c)])
        .collect(),
        "mem-char-size-v1" => [
            (&b"a\0b"[..], 0, 3),
            (b"abc", 'c' as i32, 2),
            (b"abc", 'c' as i32, 3),
            (b"\xff", -1, 1),
            (b"", 0, 0),
            (&late_b, 'b' as i32, 64),
            (b"abc", 'a' as i32 + 256, 3),
        ]
        .iter()
        .map(|(a, c, n)| vec![text(a), Value::Char(*c), Value::Num(*n)])
        .collect(),
        "wmem-wmem-size-v1" => [
            (vec![wmin], vec![wmax], 1),
            (vec![wmax], vec![wmin], 1),
            (vec![0], vec![0], 1),
            (vec![-1], vec![1], 1),
            (vec![1], vec![-1], 1),
            (abc.to_vec(), abd.to_vec(), 3),
            (abc.to_vec(), abd.to_vec(), 2),
            (long_late.clone(), long_min.clone(), 64),
            (vec![0x10FFFF], vec![0xD800], 1),
            (vec![], vec![], 0),
        ]
        .iter()
        .map(|(a, b, n)| vec![wide(a), wide(b), Value::Num(*n)])
        .collect(),
        "wcs-wcs-v1" => [
            (abc.to_vec(), vec!['b' as i32]),
            (abc.to_vec(), vec![]),
            (vec![], abc.to_vec()),
            (vec![wmin, wmax], vec![wmax]),
            (vec![wmax, wmin, wmax], vec![wmin, wmax]),
            (vec![-1, 1], vec![1]),
            (long_late.clone(), long_min.clone()),
            (long_late.clone(), long_late[60..].to_vec()),
            (vec![0x10FFFF, 0xD800], vec![0xD800]),
            (
                (0..40).map(|i| [1, 2][i % 2]).collect(),
                vec![1, 2, 1, 2, 2],
            ),
        ]
        .iter()
        .map(|(a, b)| vec![wide(a), wide(b)])
        .collect(),
        other => unreachable!("unknown schema {other}"),
    };
    rows.into_iter()
        .map(|mut values| {
            fit(schema, &mut values, max_len);
            values
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_round_trips() {
        for schema in SCHEMAS {
            for max_len in [0, 16, 256] {
                for seed in seeds(schema, max_len) {
                    validate(schema, &seed).unwrap();
                    let bytes = encode(schema, &seed);
                    assert_eq!(decode(schema, &bytes).unwrap(), seed, "{}", schema.api);
                }
            }
        }
    }

    #[test]
    fn generation_and_mutation_stay_valid_and_deterministic() {
        for schema in SCHEMAS {
            for max_len in [0, 1, 64, 256] {
                let mut a = Rng(7);
                let mut b = Rng(7);
                let mut current = generate(schema, &mut a, max_len);
                assert_eq!(current, generate(schema, &mut b, max_len));
                for _ in 0..400 {
                    let donor = generate(schema, &mut a, max_len);
                    assert_eq!(donor, generate(schema, &mut b, max_len));
                    let next = mutate(schema, &mut a, &current, Some(&donor), max_len);
                    assert_eq!(
                        next,
                        mutate(schema, &mut b, &current, Some(&donor), max_len)
                    );
                    validate(schema, &next).unwrap();
                    let bytes = encode(schema, &next);
                    assert_eq!(decode(schema, &bytes).unwrap(), next);
                    for v in &next {
                        if let Value::Bytes(x) = v {
                            assert!(x.len() <= max_len);
                        }
                    }
                    current = next;
                }
            }
        }
    }

    #[test]
    fn boundaries_are_rejected() {
        let s = find("memcmp").unwrap();
        let ok = vec![text(b"ab"), text(b"abc"), Value::Num(2)];
        assert!(validate(s, &ok).is_ok());
        let over = vec![text(b"ab"), text(b"abc"), Value::Num(3)];
        assert!(validate(s, &over).is_err());
        let bytes = encode(s, &ok);
        assert!(decode(s, &bytes[..bytes.len() - 1]).is_err());
        assert!(decode(s, &[bytes.clone(), vec![0]].concat()).is_err());
        let t = find("strlen").unwrap();
        assert!(decode(t, &encode(t, &[text(b"a\0b")])).is_err());
        assert!(decode(t, &encode(t, &[text(&vec![b'a'; MAX_BYTES + 1])])).is_err());
        let w = find("wcsstr").unwrap();
        assert!(decode(w, &encode(w, &[wide(&[1, 0]), wide(&[1])])).is_err());
        let mut misaligned = encode(w, &[wide(&[1]), wide(&[1])]);
        misaligned[0] = 3;
        assert!(decode(w, &misaligned).is_err());
        let m = find("wmemcmp").unwrap();
        assert!(
            decode(
                m,
                &encode(m, &[wide(&[0, i32::MIN]), wide(&[0]), Value::Num(1)])
            )
            .is_ok()
        );
        assert!(decode(m, &encode(m, &[wide(&[0]), wide(&[0]), Value::Num(2)])).is_err());
        let st = find("strtol").unwrap();
        for bad in [&b"37\n1"[..], b"\n1", b"100\n", b"+1\n", b"10\na\0"] {
            assert!(decode(st, bad).is_err(), "{bad:?}");
        }
        assert_eq!(decode(st, b"1\n7").unwrap()[0], Value::Num(1));
        let c = find("strchr").unwrap();
        let mut short = encode(c, &[text(b"a"), Value::Char(1)]);
        short[5] = 3; // declare a 3-byte int
        assert!(decode(c, &short).is_err());
    }

    #[test]
    fn outputs_are_checked() {
        let s = find("strlen").unwrap();
        let v = vec![text(b"abc")];
        assert!(check_output(s, &v, "3").is_ok());
        assert!(check_output(s, &v, "4").is_err());
        assert!(check_output(s, &v, "-1").is_err());
        let o = find("strchr").unwrap();
        let v = vec![text(b"abc"), Value::Char(0)];
        assert!(check_output(o, &v, "3").is_ok());
        assert!(check_output(o, &v, "null").is_ok());
        assert!(check_output(o, &v, "4").is_err());
        let t = find("strtol").unwrap();
        let v = vec![Value::Num(10), text(b"12")];
        assert!(check_output(t, &v, "12,2,none").is_ok());
        assert!(check_output(t, &v, "12,3,none").is_err());
        assert!(check_output(t, &v, "12,2,EIO?").is_err());
        assert!(check_output(t, &v, "0,unset,EINVAL").is_ok());
        assert_eq!(normalize(find("wmemcmp").unwrap(), "-32"), "-1");
        assert_eq!(normalize(o, "7"), "7");
    }
}
