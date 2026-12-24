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
            Self::Empty => f.write_str("a required field is empty"),
            Self::BlockLength => f.write_str("not a whole number of AES blocks"),
            Self::TooLong => f.write_str("too long for the length field"),
            Self::ShortResponse => f.write_str("an answer without a status word"),
        }
    }
}

impl Error for FrameError {}
