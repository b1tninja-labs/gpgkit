//! Writing and reading tag, length and value (specification section 4.4.4).

use crate::{FrameError, ParseError};

/// A tag and a length field; a one-byte tag is in the low byte.
pub(crate) fn header(tag: u16, length: usize) -> Result<Vec<u8>, FrameError> {
    let length = u16::try_from(length).map_err(|_| FrameError::TooLong)?;
    let [tag_high, tag_low] = tag.to_be_bytes();
    let mut out = Vec::new();
    if tag_high != 0 {
        out.push(tag_high);
    }
    out.push(tag_low);
    let [high, low] = length.to_be_bytes();
    match length {
        0..=0x7F => out.push(low),
        0x80..=0xFF => out.extend([0x81, low]),
        _ => out.extend([0x82, high, low]),
    }
    Ok(out)
}

/// A whole data object.
pub(crate) fn encode(tag: u16, value: &[u8]) -> Result<Vec<u8>, FrameError> {
    let mut out = header(tag, value.len())?;
    out.extend_from_slice(value);
    Ok(out)
}

/// Takes one data object off the front: its tag, its value and what follows.
pub(crate) fn split(bytes: &[u8]) -> Result<(u16, &[u8], &[u8]), ParseError> {
    let (tag, length, rest) = split_header(bytes)?;
    if length > rest.len() {
        return Err(ParseError::Truncated);
    }
    let (value, rest) = rest.split_at(length);
    Ok((tag, value, rest))
}

/// Takes a tag and a length field off the front, as the private key template lists them without values.
///
/// A tag whose first byte has its five low bits set has a second byte (`Rec. ITU-T X.690` section 8.1.2.4); longer tags
/// are refused. The length field is one of the three forms of section 4.4.4.
pub(crate) fn split_header(bytes: &[u8]) -> Result<(u16, usize, &[u8]), ParseError> {
    let (&first, mut rest) = bytes.split_first().ok_or(ParseError::Truncated)?;
    let mut tag = u16::from(first);
    if first & 0x1F == 0x1F {
        let (&second, after) = rest.split_first().ok_or(ParseError::Truncated)?;
        if second & 0x80 != 0 {
            return Err(ParseError::Tag);
        }
        tag = u16::from_be_bytes([first, second]);
        rest = after;
    }
    let (length, rest) = match *rest {
        [short @ 0..=0x7F, ref after @ ..] => (usize::from(short), after),
        [0x81, low, ref after @ ..] => (usize::from(low), after),
        [0x82, high, low, ref after @ ..] => (usize::from(u16::from_be_bytes([high, low])), after),
        [] | [0x81 | 0x82, ..] => return Err(ParseError::Truncated),
        _ => return Err(ParseError::LengthField),
    };
    Ok((tag, length, rest))
}

/// The content of an answer that may or may not be wrapped in its constructed object's tag and length.
pub(crate) fn unwrap(outer: u16, data: &[u8]) -> Result<&[u8], ParseError> {
    match split(data) {
        Ok((tag, value, rest)) if tag == outer => {
            if rest.is_empty() {
                Ok(value)
            } else {
                Err(ParseError::Trailing)
            }
        }
        _ => Ok(data),
    }
}

/// The data objects that follow one another in a value.
pub(crate) struct Objects<'a>(Vec<(u16, &'a [u8])>);

impl<'a> Objects<'a> {
    pub(crate) fn parse(mut bytes: &'a [u8]) -> Result<Self, ParseError> {
        let mut objects = Vec::new();
        while !bytes.is_empty() {
            let (tag, value, rest) = split(bytes)?;
            objects.push((tag, value));
            bytes = rest;
        }
        Ok(Self(objects))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u16, &'a [u8])> + '_ {
        self.0.iter().copied()
    }

    /// Appends the objects of a nested template, so that they are found beside these.
    pub(crate) fn append(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    /// The value of the object with this tag, if there is exactly one.
    pub(crate) fn get(&self, tag: u16) -> Result<Option<&'a [u8]>, ParseError> {
        let mut found = self.iter().filter(|&(other, _)| other == tag);
        let value = found.next().map(|(_, value)| value);
        if found.next().is_some() {
            return Err(ParseError::Duplicate(tag));
        }
        Ok(value)
    }
}

/// A value whose length the specification fixes.
pub(crate) fn exact<const N: usize>(tag: u16, value: &[u8]) -> Result<[u8; N], ParseError> {
    value.try_into().map_err(|_| ParseError::Length(tag))
}
