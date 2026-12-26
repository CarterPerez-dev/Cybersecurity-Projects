// ©AngelaMos | 2026
// address.rs
//
// Addresses as hexadecimal text in JSON
//
// An address can use all 64 bits, but JavaScript and many
// other JSON readers turn every number into a double, which
// is exact only up to 2^53. A kernel address would lose its
// last digits on the way to the browser, and all instructions
// of a function would seem to share one address. This module
// serves the with attribute of serde: itself for a u64,
// optional for an Option<u64>, and list for a Vec<u64>. An
// address is written as "0xffffffff81000000" and read back
// from the same text. Sizes and file offsets stay numbers.
//
// Connects to:
//   formats/mod.rs    - entry points, sections, image base
//   passes/imports.rs - imports and exports
//   passes/disasm.rs  - functions, blocks, instructions

use serde::de::{Error, Unexpected};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const PREFIX: &str = "0x";
const RADIX: u32 = 16;

struct Hex(u64);

impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{:#x}", self.0))
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.strip_prefix(PREFIX)
            .and_then(|digits| u64::from_str_radix(digits, RADIX).ok())
            .map(Self)
            .ok_or_else(|| D::Error::invalid_value(Unexpected::Str(&text), &"0x and a u64 in hex"))
    }
}

pub(crate) fn serialize<S: Serializer>(address: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    Hex(*address).serialize(serializer)
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    Ok(Hex::deserialize(deserializer)?.0)
}

pub(crate) mod optional {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        address: &Option<u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        address.map(Hex).serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        Ok(Option::<Hex>::deserialize(deserializer)?.map(|hex| hex.0))
    }
}

pub(crate) mod list {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        addresses: &[u64],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(addresses.iter().copied().map(Hex))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u64>, D::Error> {
        let addresses = Vec::<Hex>::deserialize(deserializer)?;
        Ok(addresses.into_iter().map(|hex| hex.0).collect())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{from_value, json, to_value};

    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Addresses {
        #[serde(with = "super")]
        entry: u64,
        #[serde(with = "super::optional")]
        import: Option<u64>,
        #[serde(with = "super::list")]
        branches: Vec<u64>,
    }

    #[test]
    fn address_of_any_size_survives_the_round_trip() {
        for address in [0, 0x401000, (1 << 53) + 1, 0xffff_ffff_8100_000d, u64::MAX] {
            for import in [Some(address), None] {
                let addresses = Addresses {
                    entry: address,
                    import,
                    branches: vec![address, 1],
                };
                let written = to_value(&addresses).unwrap();
                assert_eq!(written["entry"], format!("{address:#x}"));
                assert_eq!(from_value::<Addresses>(written).unwrap(), addresses);
            }
        }
    }

    #[test]
    fn text_that_is_no_address_is_an_error() {
        for entry in ["", "0x", "401000", "0xg", "0x10000000000000000"] {
            let text = json!({"entry": entry, "import": null, "branches": []});
            assert!(from_value::<Addresses>(text).is_err(), "{entry}");
        }
    }
}
