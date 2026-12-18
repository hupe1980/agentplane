//! Decode tool input before a map can overwrite a repeated member.
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Decode once and reject repeated object names after unescaping at every depth.
///
/// # Errors
/// Invalid JSON, repeated names and out-of-range numbers are refused.
pub fn parse_arguments(bytes: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice::<Unique>(bytes).map(|v| v.0)
}

struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Decode).map(Self)
    }
}
struct Decode;
impl<'de> Visitor<'de> for Decode {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON with unique member names")
    }
    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }
    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_string<E: Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Value, S::Error> {
        let mut items = Vec::new();
        while let Some(Unique(v)) = seq.next_element()? {
            items.push(v);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let mut fields = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if fields.contains_key(&key) {
                return Err(M::Error::custom("duplicate JSON member"));
            }
            fields.insert(key, map.next_value::<Unique>()?.0);
        }
        Ok(Value::Object(fields))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ambiguous_members_never_reach_a_guard() {
        for raw in [
            r#"{"id":1,"id":2}"#,
            r#"[{"i\u0064":null,"id":false}]"#,
            r#"{"x":{"a":1,"a":1}}"#,
        ] {
            assert!(parse_arguments(raw.as_bytes()).is_err());
        }
        let raw = br#"[{"a":1},{"a":true},null,-8,2.5,"text",18446744073709551615]"#;
        assert_eq!(
            parse_arguments(raw).unwrap(),
            serde_json::from_slice::<Value>(raw).unwrap()
        );
    }
}
