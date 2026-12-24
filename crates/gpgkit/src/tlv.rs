//! Writing tag, length and value (specification section 4.4.4).

use crate::FrameError;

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
