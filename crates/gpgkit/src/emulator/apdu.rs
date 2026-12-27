//! Taking a command apart (specification sections 7.4 and 7.7, and the command blocks of section 7.2).

use super::MAX_APDU;
use crate::Status;

/// A command the card received.
pub(super) struct Apdu<'a> {
    /// Whether this is a command of a chain before the last.
    pub(super) chained: bool,
    pub(super) instruction: u8,
    pub(super) p1: u8,
    pub(super) p2: u8,
    pub(super) data: &'a [u8],
    /// How many bytes of answer are asked for; 0 without a length field for them.
    pub(super) expected: usize,
}

impl<'a> Apdu<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> Result<Self, Status> {
        if bytes.len() > usize::from(MAX_APDU) {
            return Err(Status::WrongLength);
        }
        let [class, instruction, p1, p2, body @ ..] = bytes else {
            return Err(Status::WrongLength);
        };
        let chained = match class {
            0x00 => false,
            0x10 => true,
            0x0C | 0x1C => return Err(Status::SecureMessagingNotSupported),
            _ => return Err(Status::ClassNotSupported),
        };
        let (data, expected) = lengths(body).ok_or(Status::WrongLength)?;
        Ok(Self {
            chained,
            instruction: *instruction,
            p1: *p1,
            p2: *p2,
            data,
            expected,
        })
    }

    pub(super) fn parameters(&self, p1: u8, p2: u8) -> Result<(), Status> {
        if (self.p1, self.p2) == (p1, p2) {
            Ok(())
        } else {
            Err(Status::WrongParameters)
        }
    }

    pub(super) fn no_data(&self) -> Result<(), Status> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(Status::WrongLength)
        }
    }
}

/// The data field and the expected length, from the short or the extended length fields.
fn lengths(body: &[u8]) -> Option<(&[u8], usize)> {
    let short = |le: u8| if le == 0 { 0x100 } else { usize::from(le) };
    let extended = |high: u8, low: u8| match u16::from_be_bytes([high, low]) {
        0 => 0x1_0000,
        le => usize::from(le),
    };
    match *body {
        [] => Some((&[], 0)),
        [le] => Some((&[], short(le))),
        [0x00, high, low] => Some((&[], extended(high, low))),
        [0x00, high, low, ref rest @ ..] => {
            let length = usize::from(u16::from_be_bytes([high, low]));
            if length == 0 || length > rest.len() {
                return None;
            }
            let (data, le) = rest.split_at(length);
            match *le {
                [] => Some((data, 0)),
                [high, low] => Some((data, extended(high, low))),
                _ => None,
            }
        }
        [0x00, ..] => None,
        [length, ref rest @ ..] => {
            let length = usize::from(length);
            if length > rest.len() {
                return None;
            }
            let (data, le) = rest.split_at(length);
            match *le {
                [] => Some((data, 0)),
                [le] => Some((data, short(le))),
                _ => None,
            }
        }
    }
}
