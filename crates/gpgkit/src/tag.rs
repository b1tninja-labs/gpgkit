//! Data object tags (specification sections 4.4.1 and 4.4.2).

macro_rules! data_objects {
    ($($(#[$doc:meta])* $name:ident = $tag:literal,)*) => {
        /// A data object the specification lists for GET DATA or PUT DATA.
        ///
        /// Which of the two commands reaches it, and under what access condition, is not modelled. Tags the
        /// specification reserves for one vendor's attestation are not listed, and a card may return others.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        #[repr(u16)]
        pub enum DataObject {
            $($(#[$doc])* $name = $tag,)*
        }

        impl DataObject {
            /// The tag, a one-byte tag in the low byte.
            #[must_use]
            pub const fn tag(self) -> u16 {
                self as u16
            }

            /// The data object with this tag, if it is listed.
            #[must_use]
            pub const fn from_tag(tag: u16) -> Option<Self> {
                match tag {
                    $($tag => Some(Self::$name),)*
                    _ => None,
                }
            }
        }
    };
}

data_objects! {
    /// Private use, first of four.
    PrivateUse1 = 0x0101,
    /// Private use, second of four.
    PrivateUse2 = 0x0102,
    /// Private use, third of four.
    PrivateUse3 = 0x0103,
    /// Private use, fourth of four.
    PrivateUse4 = 0x0104,
    /// Full application identifier.
    ApplicationIdentifier = 0x004F,
    /// Login data.
    LoginData = 0x005E,
    /// Uniform resource locator of the public keys.
    Url = 0x5F50,
    /// Historical bytes.
    HistoricalBytes = 0x5F52,
    /// Cardholder related data (constructed).
    CardholderRelatedData = 0x0065,
    /// Cardholder name.
    Name = 0x005B,
    /// Language preferences.
    LanguagePreferences = 0x5F2D,
    /// Sex.
    Sex = 0x5F35,
    /// Application related data (constructed).
    ApplicationRelatedData = 0x006E,
    /// Extended length information (constructed).
    ExtendedLengthInformation = 0x7F66,
    /// General feature management (constructed).
    GeneralFeatureManagement = 0x7F74,
    /// Discretionary data objects (constructed).
    DiscretionaryDataObjects = 0x0073,
    /// Extended capabilities.
    ExtendedCapabilities = 0x00C0,
    /// Algorithm attributes of the signature key.
    AlgorithmAttributesSignature = 0x00C1,
    /// Algorithm attributes of the decryption key.
    AlgorithmAttributesDecryption = 0x00C2,
    /// Algorithm attributes of the authentication key.
    AlgorithmAttributesAuthentication = 0x00C3,
    /// Password status bytes.
    PasswordStatus = 0x00C4,
    /// The fingerprints of the three keys.
    Fingerprints = 0x00C5,
    /// The fingerprints of the trusted certification keys.
    CaFingerprints = 0x00C6,
    /// The generation times of the three keys.
    GenerationTimes = 0x00CD,
    /// Key information: whether each key is present, generated or imported.
    KeyInformation = 0x00DE,
    /// User interaction flag for signing.
    UserInteractionSignature = 0x00D6,
    /// User interaction flag for deciphering.
    UserInteractionDecryption = 0x00D7,
    /// User interaction flag for authentication.
    UserInteractionAuthentication = 0x00D8,
    /// Security support template (constructed).
    SecuritySupportTemplate = 0x007A,
    /// Digital signature counter.
    SignatureCounter = 0x0093,
    /// Cardholder certificate; there is one for each of the three keys.
    CardholderCertificate = 0x7F21,
    /// The key derivation function object.
    Kdf = 0x00F9,
    /// The algorithm attributes the card supports.
    AlgorithmInformation = 0x00FA,
    /// Certificate reserved for secure messaging.
    SecureMessagingCertificate = 0x00FB,
    /// Extended header list, for key import.
    ExtendedHeaderList = 0x004D,
    /// Fingerprint of the signature key.
    FingerprintSignature = 0x00C7,
    /// Fingerprint of the decryption key.
    FingerprintDecryption = 0x00C8,
    /// Fingerprint of the authentication key.
    FingerprintAuthentication = 0x00C9,
    /// First trusted certification key fingerprint.
    CaFingerprint1 = 0x00CA,
    /// Second trusted certification key fingerprint.
    CaFingerprint2 = 0x00CB,
    /// Third trusted certification key fingerprint.
    CaFingerprint3 = 0x00CC,
    /// Generation time of the signature key.
    GenerationTimeSignature = 0x00CE,
    /// Generation time of the decryption key.
    GenerationTimeDecryption = 0x00CF,
    /// Generation time of the authentication key.
    GenerationTimeAuthentication = 0x00D0,
    /// Secure messaging key for encryption.
    SecureMessagingEncryptionKey = 0x00D1,
    /// Secure messaging key for the checksum.
    SecureMessagingMacKey = 0x00D2,
    /// Resetting code.
    ResettingCode = 0x00D3,
    /// AES key for enciphering and deciphering.
    AesKey = 0x00D5,
    /// Container for both secure messaging keys (constructed).
    SecureMessagingKeys = 0x00F4,
}
