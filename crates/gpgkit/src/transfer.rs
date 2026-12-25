//! What a card accepts in one command (specification sections 4.1.3.1, 6.1 and 7.7).

use crate::{ApplicationRelatedData, CardCapabilities, ExtendedLength, ParseError};

/// What a card reports about the commands it takes, for [`crate::Command::frame`].
///
/// The default is a card that reports nothing: one short command and no chaining.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TransferLimits {
    pub(crate) chaining: bool,
    pub(crate) extended: bool,
    pub(crate) max_command: Option<u16>,
}

impl TransferLimits {
    /// The limits from the card capabilities of the historical bytes and the extended length information.
    ///
    /// The extended length fields are used only if the card announces them and sends the information, which the
    /// specification requires of a card that announces them.
    #[must_use]
    pub fn new(
        capabilities: Option<CardCapabilities>,
        extended_length: Option<ExtendedLength>,
    ) -> Self {
        Self {
            chaining: capabilities.is_some_and(CardCapabilities::command_chaining),
            extended: capabilities.is_some_and(CardCapabilities::extended_length)
                && extended_length.is_some(),
            max_command: extended_length.map(|length| length.max_command),
        }
    }

    /// The limits a card's application related data reports.
    ///
    /// # Errors
    ///
    /// As [`crate::HistoricalBytes::parse`], for historical bytes that are there and wrong.
    pub fn from_card(data: &ApplicationRelatedData<'_>) -> Result<Self, ParseError> {
        let capabilities = data.historical()?.and_then(|bytes| bytes.capabilities);
        Ok(Self::new(capabilities, data.extended_length))
    }
}
