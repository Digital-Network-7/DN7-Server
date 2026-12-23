//! Serde accepts named fields in positional arrays by default. Require a
//! real JSON object without first turning the input into a map of values,
//! which would discard duplicate keys.
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{fmt, marker::PhantomData};

pub(crate) struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OnlyMap<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for OnlyMap<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(OnlyMap(PhantomData))
    }
}

pub(crate) fn read<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> crate::error::Result<T> {
    serde_json::from_slice(bytes)
        .map(|Object(value)| value)
        .map_err(|_| crate::error::Error::InvalidInput)
}

pub(crate) fn object<'de, T: Deserialize<'de>, D: Deserializer<'de>>(de: D) -> Result<T, D::Error> {
    Object::deserialize(de).map(|Object(value)| value)
}

pub(crate) fn objects<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    de: D,
) -> Result<Vec<T>, D::Error> {
    let items = Vec::<Object<T>>::deserialize(de)?;
    Ok(items.into_iter().map(|Object(item)| item).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Leaf {
        name: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        #[serde(deserialize_with = "objects")]
        entries: Vec<Leaf>,
    }
    #[test]
    fn nested_objects_retain_duplicate_key_checks_and_reject_positional_arrays() {
        for raw in [
            r#"[ [{"name":"alpha"}] ]"#,
            r#"{"entries":[["alpha"]]}"#,
            r#"{"entries":[{"name":"alpha","name":"beta"}]}"#,
            r#"{"entries":[{"name":"alpha","extra":"beta"}]}"#,
            r#"{"entries":[],"entries":[]}"#,
        ] {
            assert!(read::<Config>(raw.as_bytes()).is_err());
        }
        let config: Config = read(br#"{"entries":[{"name":"kept"}]}"#).unwrap();
        assert_eq!(config.entries[0].name, "kept");
    }
}
