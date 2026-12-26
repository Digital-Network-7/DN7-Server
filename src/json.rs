//! Serde accepts named fields in positional arrays by default. Require a
//! real JSON object without first turning the input into a map of values,
//! which would discard duplicate keys.
pub(crate) use dn7_protocol::strict::{Object, object, objects};

pub(crate) fn read<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> crate::error::Result<T> {
    dn7_protocol::strict::from_slice(bytes).map_err(|_| crate::error::Error::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    #[test]
    fn duplicate_keys_in_nested_maps_cannot_be_silently_replaced() {
        let raw = br#"{"items":[{"name":1,"\u006eame":2}]}"#;
        assert!(read::<serde_json::Value>(raw).is_err());
        assert!(read::<serde_json::Value>(br#"{"items":[{"name":1},{"name":2}]}"#).is_ok());
    }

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
