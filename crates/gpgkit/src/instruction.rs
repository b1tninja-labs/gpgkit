//! Instruction bytes (specification sections 7.1 and 7.2).

macro_rules! instructions {
    ($($(#[$doc:meta])* $name:ident = $code:literal,)*) => {
        /// An instruction byte the `OpenPGP` application uses. Vendor additions are not listed.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        #[repr(u8)]
        pub enum Instruction {
            $($(#[$doc])* $name = $code,)*
        }

        impl Instruction {
            /// The instruction byte.
            #[must_use]
            pub const fn code(self) -> u8 {
                self as u8
            }

            /// The instruction with this byte, if the specification lists one.
            #[must_use]
            pub const fn from_code(code: u8) -> Option<Self> {
                match code {
                    $($code => Some(Self::$name),)*
                    _ => None,
                }
            }
        }
    };
}

instructions! {
    /// SELECT.
    Select = 0xA4,
    /// SELECT DATA.
    SelectData = 0xA5,
    /// GET DATA.
    GetData = 0xCA,
    /// GET DATA with the odd instruction byte.
    GetDataOdd = 0xCB,
    /// GET NEXT DATA.
    GetNextData = 0xCC,
    /// VERIFY.
    Verify = 0x20,
    /// CHANGE REFERENCE DATA.
    ChangeReferenceData = 0x24,
    /// RESET RETRY COUNTER.
    ResetRetryCounter = 0x2C,
    /// PUT DATA.
    PutData = 0xDA,
    /// PUT DATA with the odd instruction byte, used for key import.
    PutDataOdd = 0xDB,
    /// GENERATE ASYMMETRIC KEY PAIR.
    GenerateAsymmetricKeyPair = 0x47,
    /// PERFORM SECURITY OPERATION: sign, decipher or encipher, chosen by the parameter bytes.
    PerformSecurityOperation = 0x2A,
    /// INTERNAL AUTHENTICATE.
    InternalAuthenticate = 0x88,
    /// GET RESPONSE.
    GetResponse = 0xC0,
    /// GET CHALLENGE.
    GetChallenge = 0x84,
    /// TERMINATE DF.
    TerminateDf = 0xE6,
    /// ACTIVATE FILE.
    ActivateFile = 0x44,
    /// MANAGE SECURITY ENVIRONMENT.
    ManageSecurityEnvironment = 0x22,
}
