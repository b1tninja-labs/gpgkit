//! Historical bytes (specification chapter 6).

use crate::ParseError;
use crate::tlv;

/// The tag of the historical bytes data object.
const TAG: u16 = 0x5F52;

/// Whether the card can be terminated and activated again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifeCycle {
    /// `00`: no information; TERMINATE DF and ACTIVATE FILE are not supported.
    NoInformation,
    /// `03`: initialisation state; ACTIVATE FILE resets the application.
    Initialisation,
    /// `05`: operational; TERMINATE DF and ACTIVATE FILE are available.
    Operational,
    /// A value the specification does not define.
    Other(u8),
}

/// The card capabilities, three software function tables. The application evaluates the third.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CardCapabilities(pub [u8; 3]);

impl CardCapabilities {
    /// Whether command chaining is supported.
    #[must_use]
    pub const fn command_chaining(self) -> bool {
        self.0[2] & 0x80 != 0
    }

    /// Whether the extended length fields are supported.
    #[must_use]
    pub const fn extended_length(self) -> bool {
        self.0[2] & 0x40 != 0
    }

    /// Whether `EF.ATR/INFO` holds the extended length information.
    #[must_use]
    pub const fn extended_length_in_atr_info(self) -> bool {
        self.0[2] & 0x20 != 0
    }
}

/// The card service data byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CardServiceData(pub u8);

impl CardServiceData {
    /// Whether the application is selected by its full name.
    #[must_use]
    pub const fn selection_by_full_name(self) -> bool {
        self.0 & 0x80 != 0
    }

    /// Whether the application is selected by a partial name.
    #[must_use]
    pub const fn selection_by_partial_name(self) -> bool {
        self.0 & 0x40 != 0
    }
}

/// The historical bytes in the one format the application assumes, category indicator `00`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HistoricalBytes {
    /// The card capabilities, if announced.
    pub capabilities: Option<CardCapabilities>,
    /// The card service data, if announced.
    pub service_data: Option<CardServiceData>,
    /// The life cycle status indicator.
    pub life_cycle: LifeCycle,
    /// The processing status bytes that end the historical bytes, `SW1` in the high byte.
    pub status_word: u16,
}

impl HistoricalBytes {
    /// Reads the value of the historical bytes data object. Objects other than capabilities and service data are
    /// skipped.
    ///
    /// # Errors
    ///
    /// [`ParseError::Length`] unless there are 4 to 15 bytes and capabilities and service data have 3 bytes and 1,
    /// [`ParseError::Value`] for another category indicator, and [`ParseError::Truncated`] or
    /// [`ParseError::Duplicate`] for the objects between.
    pub fn parse(value: &[u8]) -> Result<Self, ParseError> {
        if value.len() > 15 {
            return Err(ParseError::Length(TAG));
        }
        let [category, objects @ .., indicator, sw1, sw2] = value else {
            return Err(ParseError::Length(TAG));
        };
        if *category != 0x00 {
            return Err(ParseError::Value(TAG));
        }
        let mut capabilities = None;
        let mut service_data = None;
        let mut rest = objects;
        while let Some((&head, after)) = rest.split_first() {
            let length = usize::from(head & 0x0F);
            if length > after.len() {
                return Err(ParseError::Truncated);
            }
            let (content, next) = after.split_at(length);
            match head >> 4 {
                0x7 => {
                    let tables = CardCapabilities(tlv::exact(TAG, content)?);
                    if capabilities.replace(tables).is_some() {
                        return Err(ParseError::Duplicate(TAG));
                    }
                }
                0x3 => {
                    let [byte] = tlv::exact(TAG, content)?;
                    if service_data.replace(CardServiceData(byte)).is_some() {
                        return Err(ParseError::Duplicate(TAG));
                    }
                }
                _ => {}
            }
            rest = next;
        }
        Ok(Self {
            capabilities,
            service_data,
            life_cycle: match *indicator {
                0x00 => LifeCycle::NoInformation,
                0x03 => LifeCycle::Initialisation,
                0x05 => LifeCycle::Operational,
                other => LifeCycle::Other(other),
            },
            status_word: u16::from_be_bytes([*sw1, *sw2]),
        })
    }
}
