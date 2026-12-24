//! Primitive encoding: varints, strings, UUIDs and chat components.

use serde_json::Value;

pub type Res<T> = Result<T, String>;

pub fn put_varint(out: &mut Vec<u8>, v: i32) {
    let mut v = v as u32;
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_varint(out, b.len() as i32);
    out.extend_from_slice(b);
}

pub fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

/// Returns `(value, bytes used)`, or `None` if the input ends too early.
#[inline]
pub fn peek_varint(b: &[u8], max_len: usize) -> Res<Option<(i32, usize)>> {
    let mut v = 0u32;
    for i in 0..max_len {
        let Some(&x) = b.get(i) else { return Ok(None) };
        v |= ((x & 0x7f) as u32) << (7 * i);
        if x < 0x80 {
            return Ok(Some((v as i32, i + 1)));
        }
    }
    Err("varint too long".into())
}

/// Cursor over a packet payload.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if n > self.0.len() {
            return Err("packet too short".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn varint(&mut self) -> Res<i32> {
        let (v, n) = peek_varint(self.0, 5)?.ok_or("packet too short")?;
        self.0 = &self.0[n..];
        Ok(v)
    }
    pub fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Res<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn bytes(&mut self, max: usize) -> Res<&'a [u8]> {
        let n = self.varint()?;
        if n < 0 || n as usize > max {
            return Err("length out of range".into());
        }
        self.take(n as usize)
    }
    /// `max` is in characters, as in the protocol.
    pub fn str(&mut self, max: usize) -> Res<&'a str> {
        std::str::from_utf8(self.bytes(max * 4)?).map_err(|_| "invalid utf-8".into())
    }
}

pub fn text(s: &str, color: &str) -> Value {
    serde_json::json!({ "text": s, "color": color })
}

/// Chat component as sent after login: JSON on 1.20.2, network NBT afterwards.
pub fn put_component(out: &mut Vec<u8>, protocol: i32, v: &Value) {
    if protocol < 765 {
        put_str(out, &v.to_string());
    } else {
        out.push(nbt_type(v));
        nbt_value(out, v);
    }
}

fn nbt_type(v: &Value) -> u8 {
    match v {
        Value::Bool(_) => 1,
        Value::Number(n) if n.as_i64().is_some_and(|n| i32::try_from(n).is_ok()) => 3,
        Value::Number(_) => 6,
        Value::String(_) | Value::Null => 8,
        Value::Array(_) => 9,
        Value::Object(_) => 10,
    }
}

/// Java's length-prefixed "modified UTF-8", used by NBT and plugin messages.
pub fn nbt_str(out: &mut Vec<u8>, s: &str) {
    let at = out.len();
    out.extend_from_slice(&[0, 0]);
    for u in s.encode_utf16() {
        match u {
            1..=0x7f => out.push(u as u8),
            0 | 0x80..=0x7ff => out.extend_from_slice(&[0xc0 | (u >> 6) as u8, 0x80 | (u & 0x3f) as u8]),
            _ => out.extend_from_slice(&[
                0xe0 | (u >> 12) as u8,
                0x80 | (u >> 6 & 0x3f) as u8,
                0x80 | (u & 0x3f) as u8,
            ]),
        }
        if out.len() - at > 60_000 {
            break;
        }
    }
    let n = (out.len() - at - 2) as u16;
    out[at..at + 2].copy_from_slice(&n.to_be_bytes());
}

fn nbt_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => nbt_str(out, ""),
        Value::Bool(b) => out.push(*b as u8),
        Value::Number(n) if nbt_type(v) == 3 => out.extend_from_slice(&(n.as_i64().unwrap() as i32).to_be_bytes()),
        Value::Number(n) => out.extend_from_slice(&n.as_f64().unwrap_or(0.0).to_be_bytes()),
        Value::String(s) => nbt_str(out, s),
        Value::Array(a) => {
            // NBT lists hold one type, so mixed component lists are wrapped.
            let ty = a.first().map_or(0, nbt_type);
            let mixed = a.iter().any(|x| nbt_type(x) != ty);
            out.push(if mixed { 10 } else { ty });
            out.extend_from_slice(&(a.len() as i32).to_be_bytes());
            for x in a {
                match x {
                    Value::String(s) if mixed => nbt_value(out, &serde_json::json!({ "text": s })),
                    Value::Object(_) => nbt_value(out, x),
                    _ if mixed => nbt_value(out, &serde_json::json!({ "text": x.to_string() })),
                    _ => nbt_value(out, x),
                }
            }
        }
        Value::Object(o) => {
            for (k, x) in o {
                out.push(nbt_type(x));
                nbt_str(out, k);
                nbt_value(out, x);
            }
            out.push(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0, 1, 127, 128, 255, 25565, 2097151, i32::MAX, -1, i32::MIN] {
            let mut b = vec![];
            put_varint(&mut b, v);
            assert_eq!(peek_varint(&b, 5).unwrap(), Some((v, b.len())));
            assert_eq!(peek_varint(&b[..b.len() - 1], 5).unwrap(), None);
        }
        assert!(peek_varint(&[0xff; 6], 5).is_err());
    }

    #[test]
    fn component_nbt() {
        let mut b = vec![];
        put_component(&mut b, 765, &serde_json::json!({ "text": "hi" }));
        assert_eq!(b, b"\x0a\x08\x00\x04text\x00\x02hi\x00");
    }

    #[test]
    fn reader_rejects_bad_lengths() {
        assert!(Reader(&[0xff, 0xff, 0xff, 0xff, 0x0f]).bytes(10).is_err());
        assert!(Reader(&[5, 1, 2]).bytes(10).is_err());
    }
}
