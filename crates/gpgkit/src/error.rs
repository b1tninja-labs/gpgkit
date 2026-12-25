//! Why a command cannot be built or an answer read.

use std::error::Error;
use std::fmt;

use crate::DataObject;

/// A refusal to frame. None of these carry the bytes that were offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameError {
    /// GET DATA does not read this object on its own.
    NotReadable(DataObject),
    /// PUT DATA does not write this object with a value.
    NotWritable(DataObject),
    /// Only the cardholder certificate has a second or third instance.
    Occurrence,
    /// The signature key cannot be given to another operation.
    NotAssignable,
    /// The specification does not allow a value of this length for this object.
    ValueLength(DataObject),
    /// The private key has other parts than the card's algorithm attributes ask for.
    KeyForm,
    /// The private key part with this tag has a length the card's algorithm attributes do not allow.
    PartLength(u16),
    /// A field that must have content is empty.
    Empty,
    /// The input is not a whole number of AES blocks.
    BlockLength,
    /// The data does not fit its length field.
    TooLong,
    /// An answer is shorter than a status word.
    ShortResponse,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReadable(object) => write!(f, "GET DATA does not read {object:?}"),
            Self::NotWritable(object) => write!(f, "PUT DATA does not write {object:?}"),
            Self::Occurrence => f.write_str("this data object has one instance only"),
            Self::NotAssignable => f.write_str("the signature key cannot be reassigned"),
            Self::ValueLength(object) => write!(f, "wrong length for {object:?}"),
            Self::KeyForm => f.write_str("the key parts do not match the algorithm attributes"),
            Self::PartLength(tag) => write!(f, "key part {tag:02X} has a wrong length"),
            Self::Empty => f.write_str("a required field is empty"),
            Self::BlockLength => f.write_str("not a whole number of AES blocks"),
            Self::TooLong => f.write_str("too long for the length field"),
            Self::ShortResponse => f.write_str("an answer without a status word"),
        }
    }
}

impl Error for FrameError {}

/// Why the data field of an answer is not the object asked for. None of these carry the bytes that were offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The data ends before a tag, a length or a value does.
    Truncated,
    /// A tag of more than two bytes.
    Tag,
    /// A length field in none of the three forms the specification gives.
    LengthField,
    /// Bytes follow the object that should end the answer.
    Trailing,
    /// The object with this tag is not there.
    Missing(u16),
    /// The object with this tag is there more than once.
    Duplicate(u16),
    /// The object with this tag has a length the specification does not allow.
    Length(u16),
    /// The object with this tag holds a value or a structure the specification does not define.
    Value(u16),
    /// The answer of PSO: ENCIPHER is not the AES padding indicator and whole blocks.
    Cryptogram,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("the data ends inside a data object"),
            Self::Tag => f.write_str("a tag of more than two bytes"),
            Self::LengthField => f.write_str("a length field of an unknown form"),
            Self::Trailing => f.write_str("bytes after the data object"),
            Self::Missing(tag) => write!(f, "data object {tag:04X} is missing"),
            Self::Duplicate(tag) => write!(f, "data object {tag:04X} is there twice"),
            Self::Length(tag) => write!(f, "data object {tag:04X} has a wrong length"),
            Self::Value(tag) => write!(f, "data object {tag:04X} has an undefined content"),
            Self::Cryptogram => f.write_str("not an AES cryptogram with its indicator byte"),
        }
    }
}

impl Error for ParseError {}
