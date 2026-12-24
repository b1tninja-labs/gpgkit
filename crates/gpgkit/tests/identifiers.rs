//! The identifiers against values read from the card specification 3.4.1 (`docs/sources.md`), written here a second
//! time so that a changed constant fails.

use gpgkit::{APPLICATION_AID, AidError, ApplicationId, DataObject, Instruction, Status};

#[test]
fn instructions_are_exactly_those_listed() {
    let listed: [u8; 18] = [
        0x20, 0x22, 0x24, 0x2A, 0x2C, 0x44, 0x47, 0x84, 0x88, 0xA4, 0xA5, 0xC0, 0xCA, 0xCB, 0xCC,
        0xDA, 0xDB, 0xE6,
    ];
    let known: Vec<u8> = (0..=u8::MAX)
        .filter_map(Instruction::from_code)
        .map(Instruction::code)
        .collect();
    assert_eq!(known, listed);
    // Each name against its value, since two swapped values leave the set unchanged.
    for (name, value) in [
        (Instruction::Select, 0xA4),
        (Instruction::SelectData, 0xA5),
        (Instruction::GetData, 0xCA),
        (Instruction::GetDataOdd, 0xCB),
        (Instruction::GetNextData, 0xCC),
        (Instruction::Verify, 0x20),
        (Instruction::ChangeReferenceData, 0x24),
        (Instruction::ResetRetryCounter, 0x2C),
        (Instruction::PutData, 0xDA),
        (Instruction::PutDataOdd, 0xDB),
        (Instruction::GenerateAsymmetricKeyPair, 0x47),
        (Instruction::PerformSecurityOperation, 0x2A),
        (Instruction::InternalAuthenticate, 0x88),
        (Instruction::GetResponse, 0xC0),
        (Instruction::GetChallenge, 0x84),
        (Instruction::TerminateDf, 0xE6),
        (Instruction::ActivateFile, 0x44),
        (Instruction::ManageSecurityEnvironment, 0x22),
    ] {
        assert_eq!(name.code(), value, "{name:?}");
    }
}

#[test]
fn data_object_tags_are_exactly_those_listed() {
    let listed: [u16; 49] = [
        0x004D, 0x004F, 0x005B, 0x005E, 0x0065, 0x006E, 0x0073, 0x007A, 0x0093, 0x00C0, 0x00C1,
        0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC,
        0x00CD, 0x00CE, 0x00CF, 0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D5, 0x00D6, 0x00D7, 0x00D8,
        0x00DE, 0x00F4, 0x00F9, 0x00FA, 0x00FB, 0x0101, 0x0102, 0x0103, 0x0104, 0x5F2D, 0x5F35,
        0x5F50, 0x5F52, 0x7F21, 0x7F66, 0x7F74,
    ];
    let known: Vec<u16> = (0..=u16::MAX)
        .filter_map(DataObject::from_tag)
        .map(DataObject::tag)
        .collect();
    assert_eq!(known, listed);
    // Each name against its value, since two swapped values leave the set unchanged.
    for (name, value) in [
        (DataObject::PrivateUse1, 0x0101),
        (DataObject::PrivateUse2, 0x0102),
        (DataObject::PrivateUse3, 0x0103),
        (DataObject::PrivateUse4, 0x0104),
        (DataObject::ApplicationIdentifier, 0x004F),
        (DataObject::LoginData, 0x005E),
        (DataObject::Url, 0x5F50),
        (DataObject::HistoricalBytes, 0x5F52),
        (DataObject::CardholderRelatedData, 0x0065),
        (DataObject::Name, 0x005B),
        (DataObject::LanguagePreferences, 0x5F2D),
        (DataObject::Sex, 0x5F35),
        (DataObject::ApplicationRelatedData, 0x006E),
        (DataObject::ExtendedLengthInformation, 0x7F66),
        (DataObject::GeneralFeatureManagement, 0x7F74),
        (DataObject::DiscretionaryDataObjects, 0x0073),
        (DataObject::ExtendedCapabilities, 0x00C0),
        (DataObject::AlgorithmAttributesSignature, 0x00C1),
        (DataObject::AlgorithmAttributesDecryption, 0x00C2),
        (DataObject::AlgorithmAttributesAuthentication, 0x00C3),
        (DataObject::PasswordStatus, 0x00C4),
        (DataObject::Fingerprints, 0x00C5),
        (DataObject::CaFingerprints, 0x00C6),
        (DataObject::GenerationTimes, 0x00CD),
        (DataObject::KeyInformation, 0x00DE),
        (DataObject::UserInteractionSignature, 0x00D6),
        (DataObject::UserInteractionDecryption, 0x00D7),
        (DataObject::UserInteractionAuthentication, 0x00D8),
        (DataObject::SecuritySupportTemplate, 0x007A),
        (DataObject::SignatureCounter, 0x0093),
        (DataObject::CardholderCertificate, 0x7F21),
        (DataObject::Kdf, 0x00F9),
        (DataObject::AlgorithmInformation, 0x00FA),
        (DataObject::SecureMessagingCertificate, 0x00FB),
        (DataObject::ExtendedHeaderList, 0x004D),
        (DataObject::FingerprintSignature, 0x00C7),
        (DataObject::FingerprintDecryption, 0x00C8),
        (DataObject::FingerprintAuthentication, 0x00C9),
        (DataObject::CaFingerprint1, 0x00CA),
        (DataObject::CaFingerprint2, 0x00CB),
        (DataObject::CaFingerprint3, 0x00CC),
        (DataObject::GenerationTimeSignature, 0x00CE),
        (DataObject::GenerationTimeDecryption, 0x00CF),
        (DataObject::GenerationTimeAuthentication, 0x00D0),
        (DataObject::SecureMessagingEncryptionKey, 0x00D1),
        (DataObject::SecureMessagingMacKey, 0x00D2),
        (DataObject::ResettingCode, 0x00D3),
        (DataObject::AesKey, 0x00D5),
        (DataObject::SecureMessagingKeys, 0x00F4),
    ] {
        assert_eq!(name.tag(), value, "{name:?}");
    }
}

#[test]
fn every_status_word_reads_back() {
    for word in 0..=u16::MAX {
        assert_eq!(Status::from_word(word).word(), word, "{word:04X}");
    }
}

#[test]
fn listed_status_words_are_named() {
    let listed = [
        (0x9000, Status::Success),
        (0x6110, Status::MoreData(0x10)),
        (0x6285, Status::Terminated),
        (0x63C2, Status::NotVerified { retries: 2 }),
        (0x6402, Status::TriggeringByCard(0x02)),
        (0x6480, Status::TriggeringByCard(0x80)),
        (0x6581, Status::MemoryFailure),
        (0x6600, Status::SecurityRelatedIssue),
        (0x6700, Status::WrongLength),
        (0x6881, Status::LogicalChannelNotSupported),
        (0x6882, Status::SecureMessagingNotSupported),
        (0x6883, Status::LastCommandOfChainExpected),
        (0x6884, Status::ChainingNotSupported),
        (0x6982, Status::SecurityStatusNotSatisfied),
        (0x6983, Status::AuthenticationBlocked),
        (0x6985, Status::ConditionsNotSatisfied),
        (0x6987, Status::SecureMessagingObjectsMissing),
        (0x6988, Status::SecureMessagingObjectsIncorrect),
        (0x6A80, Status::IncorrectData),
        (0x6A82, Status::FileNotFound),
        (0x6A88, Status::ReferencedDataNotFound),
        (0x6B00, Status::WrongParameters),
        (0x6D00, Status::InstructionNotSupported),
        (0x6E00, Status::ClassNotSupported),
        (0x6F00, Status::NoPreciseDiagnosis),
        (0x6401, Status::Other(0x6401)),
        (0x6481, Status::Other(0x6481)),
        (0x63D0, Status::Other(0x63D0)),
    ];
    for (word, status) in listed {
        assert_eq!(Status::from_word(word), status, "{word:04X}");
    }
}

#[test]
fn an_application_identifier_comes_apart() {
    assert_eq!(APPLICATION_AID, [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01]);
    // Made up: the test manufacturer number 0 and an arbitrary serial number.
    let bytes = [
        0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00,
        0x00,
    ];
    let expected = ApplicationId {
        version: [0x03, 0x04],
        manufacturer: 0,
        serial: 0x0102_0304,
    };
    assert_eq!(ApplicationId::parse(&bytes), Ok(expected));

    let mut other = bytes;
    other[5] = 0x02;
    assert_eq!(ApplicationId::parse(&other), Err(AidError::NotOpenPgp));
    assert_eq!(
        ApplicationId::parse(&bytes[..15]),
        Err(AidError::Length(15))
    );
    assert_eq!(ApplicationId::parse(&[0; 17]), Err(AidError::Length(17)));
}
