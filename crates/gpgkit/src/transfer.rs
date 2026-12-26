//! What a card accepts in one command (specification sections 4.1.3.1, 4.4.3.7, 6.1 and 7.7, and the password status
//! bytes of section 4.4.2).

use crate::{
    ApplicationRelatedData, CardCapabilities, ExtendedCapabilities, ExtendedLength, ParseError,
    PasswordStatus,
};

/// What a card reports about the commands it takes, for [`crate::Command::frame`].
///
/// The default is a card that reports nothing: one short command, no chaining and no announced maximum to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TransferLimits {
    pub(crate) chaining: bool,
    pub(crate) extended: bool,
    pub(crate) max_command: Option<u16>,
    pub(crate) capabilities: Option<ExtendedCapabilities>,
    pub(crate) password_status: Option<PasswordStatus>,
}

impl TransferLimits {
    /// The limits from the card capabilities of the historical bytes and the extended length information.
    ///
    /// The extended length fields are used only if the card announces them and sends the information, which the
    /// specification requires of a card that announces them.
    ///
    /// The maximum lengths of objects, passwords and challenges are added with [`TransferLimits::with_capabilities`]
    /// and [`TransferLimits::with_password_status`].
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
            capabilities: None,
            password_status: None,
        }
    }

    /// The same limits with the maximum lengths of the extended capabilities.
    #[must_use]
    pub const fn with_capabilities(mut self, capabilities: ExtendedCapabilities) -> Self {
        self.capabilities = Some(capabilities);
        self
    }

    /// The same limits with the maximum lengths and formats of the password status bytes.
    #[must_use]
    pub const fn with_password_status(mut self, status: PasswordStatus) -> Self {
        self.password_status = Some(status);
        self
    }

    /// The limits a card's application related data reports.
    ///
    /// # Errors
    ///
    /// As [`crate::HistoricalBytes::parse`], for historical bytes that are there and wrong.
    pub fn from_card(data: &ApplicationRelatedData<'_>) -> Result<Self, ParseError> {
        let capabilities = data.historical()?.and_then(|bytes| bytes.capabilities);
        Ok(Self {
            capabilities: data.capabilities,
            password_status: data.password_status,
            ..Self::new(capabilities, data.extended_length)
        })
    }
}
