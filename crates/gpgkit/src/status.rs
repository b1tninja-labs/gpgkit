//! Status words (specification section 7.9).

/// The two status bytes that end a card's answer.
///
/// The named cases are the ones the specification lists. It also allows any coding of `ISO 7816-4`, so every other
/// value is kept in [`Status::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Status {
    /// The command succeeded.
    Success,
    /// The command succeeded and there is more to read; holds the second status byte as sent.
    MoreData(u8),
    /// The selected file or data object is in the termination state.
    Terminated,
    /// The password is not verified; this many further tries are allowed (0 to 15).
    NotVerified {
        /// The tries left.
        retries: u8,
    },
    /// Triggering by the card; holds the second status byte, `0x02` to `0x80`.
    TriggeringByCard(u8),
    /// Memory failure.
    MemoryFailure,
    /// A security related issue; this application uses it for the user interaction flag.
    SecurityRelatedIssue,
    /// Wrong length.
    WrongLength,
    /// Logical channels are not supported.
    LogicalChannelNotSupported,
    /// Secure messaging is not supported.
    SecureMessagingNotSupported,
    /// The last command of the chain was expected.
    LastCommandOfChainExpected,
    /// Command chaining is not supported.
    ChainingNotSupported,
    /// The security status is not satisfied, for instance by a wrong or unchecked password.
    SecurityStatusNotSatisfied,
    /// The authentication method is blocked.
    AuthenticationBlocked,
    /// The conditions of use are not satisfied.
    ConditionsNotSatisfied,
    /// Expected secure messaging data objects are missing.
    SecureMessagingObjectsMissing,
    /// The secure messaging data objects are incorrect.
    SecureMessagingObjectsIncorrect,
    /// The command data has incorrect parameters.
    IncorrectData,
    /// The file or application was not found.
    FileNotFound,
    /// The referenced data or data object was not found.
    ReferencedDataNotFound,
    /// Wrong parameter bytes.
    WrongParameters,
    /// The instruction is not supported or invalid.
    InstructionNotSupported,
    /// The class is not supported.
    ClassNotSupported,
    /// No precise diagnosis.
    NoPreciseDiagnosis,
    /// A status word not named above.
    Other(u16),
}

impl Status {
    /// Reads a status word, `SW1` in the high byte.
    #[must_use]
    pub const fn from_word(word: u16) -> Self {
        match word {
            0x9000 => Self::Success,
            0x6100..=0x61FF => Self::MoreData(word.to_be_bytes()[1]),
            0x6285 => Self::Terminated,
            0x63C0..=0x63CF => Self::NotVerified {
                retries: word.to_be_bytes()[1] & 0x0F,
            },
            0x6402..=0x6480 => Self::TriggeringByCard(word.to_be_bytes()[1]),
            0x6581 => Self::MemoryFailure,
            0x6600 => Self::SecurityRelatedIssue,
            0x6700 => Self::WrongLength,
            0x6881 => Self::LogicalChannelNotSupported,
            0x6882 => Self::SecureMessagingNotSupported,
            0x6883 => Self::LastCommandOfChainExpected,
            0x6884 => Self::ChainingNotSupported,
            0x6982 => Self::SecurityStatusNotSatisfied,
            0x6983 => Self::AuthenticationBlocked,
            0x6985 => Self::ConditionsNotSatisfied,
            0x6987 => Self::SecureMessagingObjectsMissing,
            0x6988 => Self::SecureMessagingObjectsIncorrect,
            0x6A80 => Self::IncorrectData,
            0x6A82 => Self::FileNotFound,
            0x6A88 => Self::ReferencedDataNotFound,
            0x6B00 => Self::WrongParameters,
            0x6D00 => Self::InstructionNotSupported,
            0x6E00 => Self::ClassNotSupported,
            0x6F00 => Self::NoPreciseDiagnosis,
            other => Self::Other(other),
        }
    }

    /// The status word, `SW1` in the high byte.
    ///
    /// A value built by hand outside its case's range is masked (`NotVerified`) or written as given
    /// (`TriggeringByCard`, `Other`), so only values from [`Status::from_word`] are sure to read back unchanged.
    #[must_use]
    pub const fn word(self) -> u16 {
        match self {
            Self::Success => 0x9000,
            Self::MoreData(sw2) => u16::from_be_bytes([0x61, sw2]),
            Self::Terminated => 0x6285,
            Self::NotVerified { retries } => u16::from_be_bytes([0x63, 0xC0 | (retries & 0x0F)]),
            Self::TriggeringByCard(sw2) => u16::from_be_bytes([0x64, sw2]),
            Self::MemoryFailure => 0x6581,
            Self::SecurityRelatedIssue => 0x6600,
            Self::WrongLength => 0x6700,
            Self::LogicalChannelNotSupported => 0x6881,
            Self::SecureMessagingNotSupported => 0x6882,
            Self::LastCommandOfChainExpected => 0x6883,
            Self::ChainingNotSupported => 0x6884,
            Self::SecurityStatusNotSatisfied => 0x6982,
            Self::AuthenticationBlocked => 0x6983,
            Self::ConditionsNotSatisfied => 0x6985,
            Self::SecureMessagingObjectsMissing => 0x6987,
            Self::SecureMessagingObjectsIncorrect => 0x6988,
            Self::IncorrectData => 0x6A80,
            Self::FileNotFound => 0x6A82,
            Self::ReferencedDataNotFound => 0x6A88,
            Self::WrongParameters => 0x6B00,
            Self::InstructionNotSupported => 0x6D00,
            Self::ClassNotSupported => 0x6E00,
            Self::NoPreciseDiagnosis => 0x6F00,
            Self::Other(word) => word,
        }
    }
}
