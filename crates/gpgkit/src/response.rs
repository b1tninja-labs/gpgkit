//! Answer framing (specification sections 7.2.6, 7.2.9 and 7.9).

use std::fmt;

use crate::{Command, FrameError, Status};

/// A card's answer: the data field and the status word.
///
/// The data can be a plain text or a shared secret, so the `Debug` output never shows it or its length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Response<'a> {
    /// The data field, possibly empty. When [`Response::follow_up`] gives a command, this is only the first part.
    pub data: &'a [u8],
    /// The status word.
    pub status: Status,
}

impl<'a> Response<'a> {
    /// Splits an answer into its data field and the two status bytes that end it.
    ///
    /// # Errors
    ///
    /// [`FrameError::ShortResponse`] for fewer than two bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FrameError> {
        let [data @ .., sw1, sw2] = bytes else {
            return Err(FrameError::ShortResponse);
        };
        Ok(Self {
            data,
            status: Status::from_word(u16::from_be_bytes([*sw1, *sw2])),
        })
    }

    /// The GET RESPONSE to send next, if the card said there is more. The data fields are joined in order.
    #[must_use]
    pub fn follow_up(&self) -> Option<Command> {
        match self.status {
            Status::MoreData(remaining) => Some(Command::get_response(remaining)),
            _ => None,
        }
    }
}

impl fmt::Debug for Response<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}
