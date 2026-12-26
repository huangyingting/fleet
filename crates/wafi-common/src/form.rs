//! `application/x-www-form-urlencoded` with serde, replacing
//! serde_urlencoded: [`to_string`] writes a struct, a map, or a sequence
//! of pairs (`&[("k", "v")]`) as a form or query string; [`from_str`] and
//! [`from_bytes`] read one into a struct or map. The encoding and decoding
//! are `codec::percent`'s (`+` is a space).
//!
//! As serde_urlencoded: values are strings, numbers, booleans, characters,
//! unit enum variants, or `Option`s of those (`None` writes nothing, a
//! missing field reads as `None`); nested structures are refused. Reading,
//! numbers and booleans are parsed from the text; unknown keys are ignored
//! unless the type refuses them; a repeated key is a duplicate field.
//!
//! Both directions work in place: values are encoded straight into the
//! output, and pairs are decoded as they are read, borrowed from the input
//! where they have no escapes.

use std::borrow::Cow;
use std::fmt;
use std::io::Write as _;

use serde::de::{self, Deserialize, IntoDeserializer};
use serde::ser::{self, Impossible, Serialize};

use crate::codec::percent::{decode_form_part, push_form_value};

/// Why a value could not be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl ser::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl de::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

fn unsupported<T>(what: &str) -> Result<T, Error> {
    Err(Error(format!("{what} cannot be written as a form")))
}

/// `value` as a form: `a=1&b=x+y`.
pub fn to_string<T: Serialize>(value: T) -> Result<String, Error> {
    let mut out = Vec::new();
    value.serialize(Top { out: &mut out })?;
    Ok(String::from_utf8(out).expect("a form is ASCII"))
}

/// A form read into `T`.
pub fn from_str<'de, T: Deserialize<'de>>(input: &'de str) -> Result<T, Error> {
    from_bytes(input.as_bytes())
}

/// A form (bytes; text not UTF-8 replaced) read into `T`.
pub fn from_bytes<'de, T: Deserialize<'de>>(input: &'de [u8]) -> Result<T, Error> {
    T::deserialize(Form { input })
}

// --- Writing ---

/// Start a pair: the separator, if not the first. Returns where the pair
/// starts, to take it back if its value turns out to be `None`.
fn start(out: &mut Vec<u8>) -> usize {
    let mark = out.len();
    if !out.is_empty() {
        out.push(b'&');
    }
    mark
}

/// The top level: a sequence of pairs, a map or a struct.
struct Top<'o> {
    out: &'o mut Vec<u8>,
}

macro_rules! refuse {
    ($what:expr; $($method:ident($($arg:ty),*)),* $(,)?) => {$(
        fn $method(self, $(_: $arg),*) -> Result<Self::Ok, Error> {
            unsupported($what)
        }
    )*};
}

macro_rules! refuse_compound {
    ($what:expr) => {
        fn serialize_newtype_variant<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> Result<Self::Ok, Error> {
            unsupported($what)
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleStruct, Error> {
            unsupported($what)
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleVariant, Error> {
            unsupported($what)
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStructVariant, Error> {
            unsupported($what)
        }
    };
}

impl<'o> ser::Serializer for Top<'o> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = PairSeq<'o>;
    type SerializeTuple = PairSeq<'o>;
    type SerializeTupleStruct = Impossible<(), Error>;
    type SerializeTupleVariant = Impossible<(), Error>;
    type SerializeMap = Map<'o>;
    type SerializeStruct = Map<'o>;
    type SerializeStructVariant = Impossible<(), Error>;

    refuse!("a top-level value";
        serialize_bool(bool), serialize_i8(i8), serialize_i16(i16), serialize_i32(i32),
        serialize_i64(i64), serialize_u8(u8), serialize_u16(u16), serialize_u32(u32),
        serialize_u64(u64), serialize_f32(f32), serialize_f64(f64), serialize_char(char),
        serialize_str(&str), serialize_bytes(&[u8]), serialize_unit_struct(&'static str),
    );
    refuse_compound!("a top-level value");

    fn serialize_none(self) -> Result<(), Error> {
        Ok(())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Error> {
        Ok(())
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Error> {
        unsupported("a top-level value")
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        value.serialize(self)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<PairSeq<'o>, Error> {
        Ok(PairSeq { out: self.out })
    }
    fn serialize_tuple(self, _: usize) -> Result<PairSeq<'o>, Error> {
        Ok(PairSeq { out: self.out })
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Map<'o>, Error> {
        Ok(Map {
            out: self.out,
            mark: 0,
        })
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Map<'o>, Error> {
        self.serialize_map(None)
    }
}

/// A sequence of `(key, value)` pairs.
struct PairSeq<'o> {
    out: &'o mut Vec<u8>,
}

impl ser::SerializeSeq for PairSeq<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, pair: &T) -> Result<(), Error> {
        let mark = start(self.out);
        pair.serialize(Pair {
            out: self.out,
            mark,
            parts: 0,
        })
    }

    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

impl ser::SerializeTuple for PairSeq<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, pair: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, pair)
    }

    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

/// A pair: a 2-tuple of a key and a value, written as it comes.
struct Pair<'o> {
    out: &'o mut Vec<u8>,
    /// Where the pair starts.
    mark: usize,
    parts: u8,
}

impl ser::SerializeTuple for Pair<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, part: &T) -> Result<(), Error> {
        match self.parts {
            0 => {
                if !part.serialize(Scalar { out: self.out })? {
                    return unsupported("a key that is None");
                }
                self.out.push(b'=');
            }
            1 => {
                if !part.serialize(Scalar { out: self.out })? {
                    self.out.truncate(self.mark);
                }
            }
            _ => return unsupported("a tuple that is not a pair"),
        }
        self.parts += 1;
        Ok(())
    }

    fn end(self) -> Result<(), Error> {
        if self.parts == 2 {
            Ok(())
        } else {
            unsupported("a tuple that is not a pair")
        }
    }
}

impl<'o> ser::Serializer for Pair<'o> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Impossible<(), Error>;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Impossible<(), Error>;
    type SerializeTupleVariant = Impossible<(), Error>;
    type SerializeMap = Impossible<(), Error>;
    type SerializeStruct = Impossible<(), Error>;
    type SerializeStructVariant = Impossible<(), Error>;

    refuse!("an element that is not a (key, value) pair";
        serialize_bool(bool), serialize_i8(i8), serialize_i16(i16), serialize_i32(i32),
        serialize_i64(i64), serialize_u8(u8), serialize_u16(u16), serialize_u32(u32),
        serialize_u64(u64), serialize_f32(f32), serialize_f64(f64), serialize_char(char),
        serialize_str(&str), serialize_bytes(&[u8]), serialize_unit_struct(&'static str),
        serialize_none(), serialize_unit(),
    );
    refuse_compound!("an element that is not a (key, value) pair");

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Error> {
        value.serialize(self)
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Error> {
        unsupported("an element that is not a (key, value) pair")
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        value.serialize(self)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        unsupported("an element that is not a (key, value) pair")
    }
    fn serialize_tuple(self, len: usize) -> Result<Self, Error> {
        if len == 2 {
            Ok(self)
        } else {
            unsupported("a tuple that is not a pair")
        }
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Error> {
        unsupported("an element that is not a (key, value) pair")
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Error> {
        unsupported("an element that is not a (key, value) pair")
    }
}

/// A map's or struct's entries.
struct Map<'o> {
    out: &'o mut Vec<u8>,
    /// Where the current entry starts.
    mark: usize,
}

impl ser::SerializeMap for Map<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Error> {
        self.mark = start(self.out);
        if !key.serialize(Scalar { out: self.out })? {
            return unsupported("a key that is None");
        }
        self.out.push(b'=');
        Ok(())
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        if !value.serialize(Scalar { out: self.out })? {
            self.out.truncate(self.mark);
        }
        Ok(())
    }

    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

impl ser::SerializeStruct for Map<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        let mark = start(self.out);
        push_form_value(self.out, key.as_bytes());
        self.out.push(b'=');
        if !value.serialize(Scalar { out: self.out })? {
            self.out.truncate(mark);
        }
        Ok(())
    }

    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

/// A key or value, written into the form; `false` for `None` (nothing to
/// write).
struct Scalar<'o> {
    out: &'o mut Vec<u8>,
}

/// Integers and booleans are letters, digits and `-`: kept as they are by
/// the form encoding, so written without it.
macro_rules! plain_scalars {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method(self, v: $ty) -> Result<bool, Error> {
            write!(self.out, "{v}").expect("writing to a Vec");
            Ok(true)
        }
    )*};
}

impl ser::Serializer for Scalar<'_> {
    type Ok = bool;
    type Error = Error;
    type SerializeSeq = Impossible<bool, Error>;
    type SerializeTuple = Impossible<bool, Error>;
    type SerializeTupleStruct = Impossible<bool, Error>;
    type SerializeTupleVariant = Impossible<bool, Error>;
    type SerializeMap = Impossible<bool, Error>;
    type SerializeStruct = Impossible<bool, Error>;
    type SerializeStructVariant = Impossible<bool, Error>;

    plain_scalars!(
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
    );
    refuse_compound!("a nested value");

    // (Floats print `.` and maybe `e`, `inf`, `NaN`: through the encoding.)
    fn serialize_f32(self, v: f32) -> Result<bool, Error> {
        push_form_value(self.out, v.to_string().as_bytes());
        Ok(true)
    }
    fn serialize_f64(self, v: f64) -> Result<bool, Error> {
        push_form_value(self.out, v.to_string().as_bytes());
        Ok(true)
    }
    fn serialize_char(self, v: char) -> Result<bool, Error> {
        push_form_value(self.out, v.encode_utf8(&mut [0; 4]).as_bytes());
        Ok(true)
    }
    fn serialize_str(self, v: &str) -> Result<bool, Error> {
        push_form_value(self.out, v.as_bytes());
        Ok(true)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<bool, Error> {
        match std::str::from_utf8(v) {
            Ok(s) => self.serialize_str(s),
            Err(_) => unsupported("bytes that are not UTF-8"),
        }
    }
    fn serialize_none(self) -> Result<bool, Error> {
        Ok(false)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<bool, Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<bool, Error> {
        Ok(true)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<bool, Error> {
        Ok(true)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<bool, Error> {
        self.serialize_str(variant)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<bool, Error> {
        value.serialize(self)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        unsupported("a nested value")
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Error> {
        unsupported("a nested value")
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Error> {
        unsupported("a nested value")
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Error> {
        unsupported("a nested value")
    }
}

// --- Reading ---

/// One part of a pair, decoded: borrowed from the input when it has no
/// escapes and is UTF-8, else owned (invalid sequences replaced).
fn text(part: &[u8]) -> Cow<'_, str> {
    match decode_form_part(part) {
        Cow::Borrowed(b) => String::from_utf8_lossy(b),
        Cow::Owned(v) => Cow::Owned(
            String::from_utf8(v)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        ),
    }
}

/// A form, read pair by pair, as a map (or a sequence of pairs).
struct Form<'de> {
    input: &'de [u8],
}

impl<'de> de::Deserializer<'de> for Form<'de> {
    type Error = Error;

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_map(Pairs {
            input: self.input,
            value: None,
        })
    }

    fn deserialize_seq<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_seq(PairList { input: self.input })
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

/// The next pair at the front of `input` (empty ones skipped): its key and
/// value parts.
fn next_pair<'de>(input: &mut &'de [u8]) -> Option<(&'de [u8], &'de [u8])> {
    loop {
        if input.is_empty() {
            return None;
        }
        let end = input.iter().position(|&b| b == b'&').unwrap_or(input.len());
        let pair = &input[..end];
        *input = input.get(end + 1..).unwrap_or_default();
        if pair.is_empty() {
            continue;
        }
        return Some(match pair.iter().position(|&b| b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &[][..]),
        });
    }
}

struct Pairs<'de> {
    input: &'de [u8],
    value: Option<&'de [u8]>,
}

impl<'de> de::MapAccess<'de> for Pairs<'de> {
    type Error = Error;

    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        let Some((key, value)) = next_pair(&mut self.input) else {
            return Ok(None);
        };
        self.value = Some(value);
        seed.deserialize(Part(text(key))).map(Some)
    }

    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let value = self.value.take().unwrap_or_default();
        seed.deserialize(Part(text(value)))
    }
}

/// A form read as a sequence of `(key, value)` pairs.
struct PairList<'de> {
    input: &'de [u8],
}

impl<'de> de::SeqAccess<'de> for PairList<'de> {
    type Error = Error;

    fn next_element_seed<T: de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        let Some((key, value)) = next_pair(&mut self.input) else {
            return Ok(None);
        };
        let pair =
            de::value::SeqDeserializer::new([Part(text(key)), Part(text(value))].into_iter());
        seed.deserialize(pair).map(Some)
    }
}

/// A value read from a form: text, parsed as the type asks.
struct Part<'de>(Cow<'de, str>);

impl<'de> IntoDeserializer<'de, Error> for Part<'de> {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

macro_rules! parsed {
    ($($method:ident => $visit:ident),* $(,)?) => {$(
        fn $method<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            match self.0.parse() {
                Ok(v) => visitor.$visit(v),
                Err(_) => Err(de::Error::invalid_value(de::Unexpected::Str(&self.0), &visitor)),
            }
        }
    )*};
}

impl<'de> de::Deserializer<'de> for Part<'de> {
    type Error = Error;

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
            Cow::Owned(s) => visitor.visit_string(s),
        }
    }

    fn deserialize_option<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_some(self)
    }

    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_enum(de::value::CowStrDeserializer::<Error>::new(self.0))
    }

    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    parsed!(
        deserialize_bool => visit_bool,
        deserialize_i8 => visit_i8,
        deserialize_i16 => visit_i16,
        deserialize_i32 => visit_i32,
        deserialize_i64 => visit_i64,
        deserialize_u8 => visit_u8,
        deserialize_u16 => visit_u16,
        deserialize_u32 => visit_u32,
        deserialize_u64 => visit_u64,
        deserialize_f32 => visit_f32,
        deserialize_f64 => visit_f64,
        deserialize_char => visit_char,
    );

    serde::forward_to_deserialize_any! {
        i128 u128 str string bytes byte_buf unit unit_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn writes_pairs_maps_and_structs() {
        assert_eq!(
            to_string([("a", "1"), ("b", "x y&z")]).unwrap(),
            "a=1&b=x+y%26z"
        );
        assert_eq!(to_string(vec![("k", 7)]).unwrap(), "k=7");
        assert_eq!(to_string([("a", None), ("b", Some("1"))]).unwrap(), "b=1");
        let mut map = BTreeMap::new();
        map.insert("é", true);
        assert_eq!(to_string(&map).unwrap(), "%C3%A9=true");
        #[derive(serde::Serialize)]
        struct S {
            a: u32,
            b: Option<String>,
            c: Option<String>,
            d: f64,
        }
        let s = S {
            a: 1,
            b: None,
            c: Some("x".into()),
            d: 1.5,
        };
        assert_eq!(to_string(&s).unwrap(), "a=1&c=x&d=1.5");
        assert!(to_string([("a", vec![1])]).is_err());
        assert!(to_string("text").is_err());
    }

    #[test]
    fn reads_into_structs() {
        #[derive(serde::Deserialize, Debug, PartialEq)]
        #[serde(rename_all = "lowercase")]
        enum Stage {
            Canary,
            All,
        }
        #[derive(serde::Deserialize, Debug, PartialEq)]
        struct Q {
            name: String,
            n: Option<u8>,
            #[serde(default)]
            flag: bool,
            stage: Option<Stage>,
            #[serde(rename = "return", default)]
            back: String,
            f: Option<f64>,
        }
        let q: Q = from_str("name=a+b%26c&n=7&flag=true&stage=canary&return=%2Fx&f=0.25&unknown=1")
            .unwrap();
        assert_eq!(
            q,
            Q {
                name: "a b&c".into(),
                n: Some(7),
                flag: true,
                stage: Some(Stage::Canary),
                back: "/x".into(),
                f: Some(0.25),
            }
        );
        let q: Q = from_str("name=").unwrap();
        assert_eq!((q.n, q.flag, q.stage), (None, false, None));
        assert!(from_str::<Q>("n=1").is_err()); // name missing
        assert!(from_str::<Q>("name=a&n=300").is_err());
        assert!(from_str::<Q>("name=a&stage=other").is_err());
        assert!(from_str::<Q>("name=a&name=b").is_err());
        let map: BTreeMap<String, String> = from_bytes(b"a=1&b=%FF").unwrap();
        assert_eq!(map["a"], "1");
        assert_eq!(map["b"], "\u{FFFD}");
        let pairs: Vec<(String, String)> = from_str("a=1&&b&c=x+y").unwrap();
        assert_eq!(
            pairs,
            [("a", "1"), ("b", ""), ("c", "x y")].map(|(k, v)| (k.to_string(), v.to_string()))
        );
    }
}
