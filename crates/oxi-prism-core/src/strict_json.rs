use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StrictJsonError {
    #[error("duplicate JSON key '{key}'")]
    DuplicateKey { key: String },
    #[error("invalid JSON syntax: {message}")]
    Syntax { message: String },
}

const DUP_KEY_PREFIX: &str = "prism_duplicate_json_key:";

struct StrictValueSeed;

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor)
    }
}

struct StrictValueVisitor;

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed)? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut obj = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!("{DUP_KEY_PREFIX}{key}")));
            }
            let val = map.next_value_seed(StrictValueSeed)?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

/// Strictly parse JSON while rejecting duplicate object keys at any nesting depth
/// and rejecting trailing bytes after the root value.
pub fn parse_strict_json(raw: &str) -> Result<Value, StrictJsonError> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let val = StrictValueSeed
        .deserialize(&mut de)
        .map_err(classify_serde_error)?;
    de.end().map_err(classify_serde_error)?;
    Ok(val)
}

fn classify_serde_error(err: serde_json::Error) -> StrictJsonError {
    let msg = err.to_string();
    if let Some(rest) = msg.strip_prefix(DUP_KEY_PREFIX) {
        let key = rest
            .split(" at line ")
            .next()
            .unwrap_or(rest)
            .trim()
            .to_string();
        return StrictJsonError::DuplicateKey { key };
    }
    StrictJsonError::Syntax { message: msg }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_nested_json() {
        let val = parse_strict_json(r#"{"a":1,"b":[{"c":"ok","d":true}]}"#).unwrap();
        assert_eq!(val["a"], 1);
        assert_eq!(val["b"][0]["c"], "ok");
    }

    #[test]
    fn rejects_top_level_duplicate_key() {
        let err = parse_strict_json(r#"{"method":"tools/list","method":"tools/call"}"#)
            .expect_err("duplicate key must fail");
        assert_eq!(
            err,
            StrictJsonError::DuplicateKey {
                key: "method".to_string()
            }
        );
    }

    #[test]
    fn rejects_nested_duplicate_key_inside_array() {
        let err = parse_strict_json(r#"{"params":{"items":[{"name":"a","name":"b"}]}}"#)
            .expect_err("nested duplicate key must fail");
        assert_eq!(
            err,
            StrictJsonError::DuplicateKey {
                key: "name".to_string()
            }
        );
    }

    #[test]
    fn rejects_trailing_garbage_and_invalid_syntax() {
        assert!(matches!(
            parse_strict_json(r#"{"a":1} {"b":2}"#),
            Err(StrictJsonError::Syntax { .. })
        ));
        assert!(matches!(
            parse_strict_json(r#"{"a": }"#),
            Err(StrictJsonError::Syntax { .. })
        ));
    }
}
