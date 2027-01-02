//! Data object parsers against the layouts read from the card specification 3.4.1 (`docs/sources.md`). Every value
//! here is made up.

use gpgkit::{
    AlgorithmAttributes, AlgorithmInformation, ApplicationId, ApplicationRelatedData,
    CardholderData, Curve, EcUse, GeneralFeatures, HistoricalBytes, Kdf, KdfAlgorithm, KdfHash,
    KeyInformation, KeyRef, KeyStatus, LifeCycle, ParseError, PasswordFormat, PasswordStatus,
    PublicKey, RsaImportFormat, SecureMessagingAlgorithm, SecuritySupport, Sex, TouchPolicy,
    UserInteraction, aes_cryptogram,
};

/// A data object with its tag and length.
fn object(tag: u16, value: &[u8]) -> Vec<u8> {
    let [high, low] = tag.to_be_bytes();
    let mut out = if high == 0 {
        vec![low]
    } else {
        vec![high, low]
    };
    let [long_high, long_low] = u16::try_from(value.len()).unwrap().to_be_bytes();
    match value.len() {
        0..=127 => out.push(long_low),
        128..=255 => out.extend([0x81, long_low]),
        _ => out.extend([0x82, long_high, long_low]),
    }
    out.extend_from_slice(value);
    out
}

const AID: [u8; 16] = [
    0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00,
];
const HISTORICAL: [u8; 10] = [0x00, 0x31, 0xC5, 0x73, 0xC0, 0x01, 0x80, 0x05, 0x90, 0x00];
const CAPABILITIES: [u8; 10] = [0x7D, 0x00, 0x0B, 0xFE, 0x08, 0x00, 0x00, 0xFF, 0x00, 0x01];
const RSA_2048: [u8; 6] = [0x01, 0x08, 0x00, 0x00, 0x20, 0x00];
const ECDH: [u8; 5] = [0x12, 0x2A, 0x86, 0x48, 0xFF];
const PASSWORDS: [u8; 7] = [0x01, 0x7F, 0x08, 0xC0, 0x03, 0x00, 0x02];

fn discretionary() -> Vec<u8> {
    let mut fingerprints = [0; 60];
    fingerprints[..20].fill(0xAA);
    fingerprints[40..].fill(0xCC);
    let mut authorities = [0; 60];
    authorities[20..40].fill(0xBB);
    [
        object(0xC0, &CAPABILITIES),
        object(0xC1, &RSA_2048),
        object(0xC2, &ECDH),
        object(0xC3, &[0x16, 0x2B]),
        object(0xC4, &PASSWORDS),
        object(0xC5, &fingerprints),
        object(0xC6, &authorities),
        object(0xCD, &[0x65, 0, 0, 1, 0, 0, 0, 0, 0x65, 0, 0, 3]),
        object(0xDE, &[1, 1, 2, 2, 3, 0]),
        object(0xD6, &[0x02, 0x20]),
        object(0xD8, &[0x00, 0x20]),
    ]
    .concat()
}

fn application_data() -> Vec<u8> {
    let lengths = [object(0x02, &[0x0B, 0xFE]), object(0x02, &[0x10, 0x00])].concat();
    [
        object(0x4F, &AID),
        object(0x5F52, &HISTORICAL),
        object(0x7F66, &lengths),
        object(0x7F74, &object(0x81, &[0x20])),
        object(0x73, &discretionary()),
    ]
    .concat()
}

#[test]
fn application_related_data_is_taken_apart_with_or_without_its_tag() {
    let bare = application_data();
    let wrapped = object(0x6E, &bare);
    let data = ApplicationRelatedData::parse(&wrapped).unwrap();
    assert_eq!(ApplicationRelatedData::parse(&bare).unwrap(), data);

    let id = data.application_id.unwrap();
    assert_eq!((id.version, id.serial), ([3, 4], 7));
    let lengths = data.extended_length.unwrap();
    assert_eq!((lengths.max_command, lengths.max_response), (3070, 4096));
    assert!(data.general_features.unwrap().button());

    let historical = data.historical().unwrap().unwrap();
    let tables = historical.capabilities.unwrap();
    assert!(tables.command_chaining());
    assert!(!tables.extended_length() && !tables.extended_length_in_atr_info());
    let service = historical.service_data.unwrap();
    assert!(service.selection_by_full_name() && service.selection_by_partial_name());
    assert_eq!(historical.life_cycle, LifeCycle::Operational);
    assert_eq!(historical.status_word, 0x9000);

    let capabilities = data.capabilities.unwrap();
    assert!(!capabilities.secure_messaging() && capabilities.get_challenge());
    assert!(capabilities.key_import() && capabilities.password_status_changeable());
    assert!(capabilities.private_use_objects() && capabilities.algorithm_attributes_changeable());
    assert!(!capabilities.aes() && capabilities.kdf());
    assert_eq!(
        capabilities.secure_messaging_algorithm,
        SecureMessagingAlgorithm::NoneOrProprietary
    );
    assert_eq!(
        (
            capabilities.max_challenge,
            capabilities.max_certificate,
            capabilities.max_special_object
        ),
        (3070, 2048, 255)
    );
    assert!(!capabilities.pin_block_2 && capabilities.manage_security_environment);

    assert_eq!(
        data.algorithms.signature,
        Some(AlgorithmAttributes::Rsa {
            modulus_bits: 2048,
            exponent_bits: 32,
            import: RsaImportFormat::Standard,
        })
    );
    assert_eq!(
        data.algorithms.decryption,
        Some(AlgorithmAttributes::Ec {
            usage: EcUse::Ecdh,
            oid: &[0x2A, 0x86, 0x48],
            import_with_public_key: true,
        })
    );
    assert_eq!(
        data.algorithms.get(KeyRef::Authentication),
        &Some(AlgorithmAttributes::Other {
            id: 0x16,
            rest: &[0x2B]
        })
    );
}

#[test]
fn password_status_fingerprints_and_key_state_are_read() {
    let answer = application_data();
    let data = ApplicationRelatedData::parse(&answer).unwrap();

    let passwords = data.password_status.unwrap();
    assert!(passwords.signing_password_stays_verified);
    assert_eq!(
        (passwords.user_format, passwords.user_max_length),
        (PasswordFormat::Utf8OrDerived, 127)
    );
    assert_eq!(
        (passwords.admin_format, passwords.admin_max_length),
        (PasswordFormat::PinBlock2, 64)
    );
    assert_eq!(passwords.resetting_code_max_length, 8);
    assert_eq!(
        (
            passwords.user_tries,
            passwords.resetting_code_tries,
            passwords.admin_tries
        ),
        (3, 0, 2)
    );

    let fingerprints = data.fingerprints.unwrap();
    assert_eq!(fingerprints.signature, Some([0xAA; 20]));
    assert_eq!(fingerprints.decryption, None);
    assert_eq!(fingerprints.authentication, Some([0xCC; 20]));
    assert_eq!(data.ca_fingerprints, Some([None, Some([0xBB; 20]), None]));
    let times = data.generation_times.unwrap();
    assert_eq!(
        [times.signature, times.decryption, times.authentication],
        [Some(0x6500_0001), None, Some(0x6500_0003)]
    );
    let keys = data.key_information.unwrap();
    assert_eq!(keys.status(KeyRef::Signature), Some(KeyStatus::Generated));
    assert_eq!(keys.status(KeyRef::Decryption), Some(KeyStatus::Imported));
    assert_eq!(
        keys.status(KeyRef::Authentication),
        Some(KeyStatus::NotPresent)
    );
    let signing = data.user_interaction.signature.unwrap();
    assert_eq!(
        (signing.policy, signing.features),
        (TouchPolicy::Permanent, GeneralFeatures(0x20))
    );
    assert_eq!(data.user_interaction.decryption, None);
    assert_eq!(
        data.user_interaction.authentication.unwrap().policy,
        TouchPolicy::Disabled
    );
}

#[test]
fn fixed_lengths_are_checked() {
    // Each object with a length the specification fixes, at that length and one byte to either side.
    for (tag, length) in [
        (0x4F_u16, 16),
        (0xC0, 10),
        (0xC1, 6),
        (0xC4, 7),
        (0xC5, 60),
        (0xC6, 60),
        (0xCD, 12),
        (0xD6, 2),
        (0xD7, 2),
        (0xD8, 2),
    ] {
        for wrong in [length - 1, length + 1] {
            let mut value = vec![0; wrong];
            if tag == 0xC1 {
                value[0] = 0x01;
            }
            assert_eq!(
                ApplicationRelatedData::parse(&object(tag, &value)),
                Err(ParseError::Length(tag)),
                "tag {tag:04X} with {wrong} bytes"
            );
        }
    }
    for wrong in [vec![0; 4], vec![0; 7]] {
        assert_eq!(KeyInformation::parse(&wrong), Err(ParseError::Length(0xDE)));
    }
    let historical = object(0x5F52, &[0; 16]);
    assert_eq!(
        ApplicationRelatedData::parse(&historical),
        Err(ParseError::Length(0x5F52))
    );
    let short = [object(0x02, &[1]), object(0x02, &[1, 0])].concat();
    assert_eq!(
        ApplicationRelatedData::parse(&object(0x7F66, &short)),
        Err(ParseError::Length(0x7F66))
    );
    assert_eq!(
        CardholderData::parse(&object(0x5B, &[b'A'; 40])),
        Err(ParseError::Length(0x5B))
    );
    assert!(CardholderData::parse(&object(0x5B, &[b'A'; 39])).is_ok());
    for wrong in [1, 3, 10] {
        assert_eq!(
            CardholderData::parse(&object(0x5F2D, &vec![b'e'; wrong])),
            Err(ParseError::Length(0x5F2D))
        );
    }
    assert_eq!(
        CardholderData::parse(&object(0x5F35, b"11")),
        Err(ParseError::Length(0x5F35))
    );
    assert_eq!(
        SecuritySupport::parse(&object(0x93, &[0; 4])),
        Err(ParseError::Length(0x93))
    );
}

#[test]
fn undefined_values_and_broken_structures_are_refused() {
    let mut passwords = PASSWORDS;
    passwords[0] = 0x02;
    assert_eq!(
        PasswordStatus::parse(&passwords),
        Err(ParseError::Value(0xC4))
    );
    let mut capabilities = CAPABILITIES;
    capabilities[8] = 0x02;
    assert_eq!(
        ApplicationRelatedData::parse(&object(0xC0, &capabilities)),
        Err(ParseError::Value(0xC0))
    );
    assert_eq!(
        AlgorithmAttributes::parse(KeyRef::Decryption, &[0x01, 8, 0, 0, 32, 4]),
        Err(ParseError::Value(0xC2))
    );
    assert_eq!(
        AlgorithmAttributes::parse(KeyRef::Signature, &[0x13, 0xFF]),
        Err(ParseError::Length(0xC1))
    );
    assert_eq!(
        KeyInformation::parse(&[1, 0, 1, 0, 3, 0]),
        Err(ParseError::Value(0xDE))
    );

    let twice = [object(0xC4, &PASSWORDS), object(0xC4, &PASSWORDS)].concat();
    assert_eq!(
        ApplicationRelatedData::parse(&twice),
        Err(ParseError::Duplicate(0xC4))
    );
    let beside_and_inside = [
        object(0xC4, &PASSWORDS),
        object(0x73, &object(0xC4, &PASSWORDS)),
    ]
    .concat();
    assert_eq!(
        ApplicationRelatedData::parse(&beside_and_inside),
        Err(ParseError::Duplicate(0xC4))
    );

    let mut followed = object(0x6E, &application_data());
    followed.push(0);
    assert_eq!(
        ApplicationRelatedData::parse(&followed),
        Err(ParseError::Trailing)
    );
    for (bytes, error) in [
        (&[0xC4][..], ParseError::Truncated),
        (&[0x5F], ParseError::Truncated),
        (&[0xC4, 0x07, 0x00], ParseError::Truncated),
        (&[0xC4, 0x82, 0x00], ParseError::Truncated),
        (&[0xC4, 0x80], ParseError::LengthField),
        (&[0xC4, 0x83, 0, 0, 0], ParseError::LengthField),
        (&[0x5F, 0x81, 0x01, 0x00], ParseError::Tag),
    ] {
        assert_eq!(
            ApplicationRelatedData::parse(bytes),
            Err(error),
            "{bytes:02X?}"
        );
    }
    // Objects the specification does not name are passed over.
    let unknown = object(0x9F7F, &[1, 2, 3]);
    assert!(ApplicationRelatedData::parse(&unknown).is_ok());
}

#[test]
fn historical_bytes_need_the_category_the_application_assumes() {
    assert_eq!(
        HistoricalBytes::parse(&[0x80, 0x05, 0x90, 0x00]),
        Err(ParseError::Value(0x5F52))
    );
    assert_eq!(
        HistoricalBytes::parse(&[0x00, 0x90, 0x00]),
        Err(ParseError::Length(0x5F52))
    );
    assert_eq!(
        HistoricalBytes::parse(&[0x00, 0x72, 0, 0, 5, 0x90, 0x00]),
        Err(ParseError::Length(0x5F52))
    );
    assert_eq!(
        HistoricalBytes::parse(&[0x00, 0x73, 0, 5, 0x90, 0x00]),
        Err(ParseError::Truncated)
    );
    let bare = HistoricalBytes::parse(&[0x00, 0x00, 0x90, 0x00]).unwrap();
    assert_eq!(bare.life_cycle, LifeCycle::NoInformation);
    assert_eq!((bare.capabilities, bare.service_data), (None, None));
    // A proprietary format does not fail the rest of the application related data.
    let data = object(0x5F52, &[0x12]);
    let data = ApplicationRelatedData::parse(&data).unwrap();
    assert!(data.historical().is_err());
}

#[test]
fn cardholder_data_and_the_security_support_template_are_read() {
    let answer = [
        object(0x5B, b"Example<<Erin"),
        object(0x5F2D, b"deen"),
        object(0x5F35, b"9"),
    ]
    .concat();
    let data = CardholderData::parse(&answer).unwrap();
    assert_eq!(CardholderData::parse(&object(0x65, &answer)), Ok(data));
    assert_eq!(data.name, Some(&b"Example<<Erin"[..]));
    assert_eq!(data.languages, Some(&b"deen"[..]));
    assert_eq!(data.sex, Some(Sex::NotApplicable));
    assert_eq!(format!("{data:?}"), "CardholderData { .. }");

    let counter = object(0x93, &[0x01, 0x02, 0x03]);
    for answer in [counter.clone(), object(0x7A, &counter)] {
        let support = SecuritySupport::parse(&answer).unwrap();
        assert_eq!(support.signature_count, 0x0001_0203);
    }
    assert_eq!(SecuritySupport::parse(&[]), Err(ParseError::Missing(0x93)));
    let flag = UserInteraction::parse(KeyRef::Decryption, &[1, 0x20]).unwrap();
    assert_eq!(flag.policy, TouchPolicy::Enabled);
}

#[test]
fn algorithm_information_lists_the_entries_of_the_three_keys() {
    let list = [
        object(0xC1, &RSA_2048),
        object(0xC1, &[0x13, 0x2A]),
        object(0xC2, &ECDH),
        object(0xDA, &RSA_2048),
        object(0xC3, &RSA_2048),
    ]
    .concat();
    let answer = object(0xFA, &list);
    let information = AlgorithmInformation::parse(&answer).unwrap();
    let keys: Vec<KeyRef> = information.entries.iter().map(|(key, _)| *key).collect();
    assert_eq!(
        keys,
        [
            KeyRef::Signature,
            KeyRef::Signature,
            KeyRef::Decryption,
            KeyRef::Authentication
        ]
    );
    assert_eq!(
        information.entries[1].1,
        AlgorithmAttributes::Ec {
            usage: EcUse::Ecdsa,
            oid: &[0x2A],
            import_with_public_key: false,
        }
    );
    assert_eq!(AlgorithmInformation::parse(&list), Ok(information));
}

#[test]
fn the_key_derivation_object_is_read_and_not_shown() {
    let fields = [
        object(0x81, &[0x03]),
        object(0x82, &[0x0A]),
        object(0x83, &[0x00, 0x01, 0x86, 0xA0]),
        object(0x84, b"usersalt"),
        object(0x86, b"adminsal"),
        object(0x87, &[0x5A; 64]),
    ]
    .concat();
    let answer = object(0xF9, &fields);
    let kdf = Kdf::parse(&answer).unwrap();
    assert_eq!(kdf.algorithm, KdfAlgorithm::IteratedSaltedS2k);
    assert_eq!(kdf.hash, Some(KdfHash::Sha512));
    assert_eq!(kdf.iterations, Some(100_000));
    assert_eq!(kdf.user_salt, Some(&b"usersalt"[..]));
    assert_eq!(kdf.resetting_code_salt, None);
    assert_eq!(kdf.admin_salt, Some(&b"adminsal"[..]));
    assert_eq!(kdf.initial_user_hash, Some(&[0x5A; 64][..]));
    assert_eq!(kdf.initial_admin_hash, None);
    assert_eq!(
        format!("{kdf:?}"),
        "Kdf { algorithm: IteratedSaltedS2k, hash: Some(Sha512), iterations: Some(100000), .. }"
    );
    assert_eq!(Kdf::parse(&[]).unwrap().algorithm, KdfAlgorithm::None);
    assert_eq!(
        Kdf::parse(&object(0x84, b"salt")),
        Err(ParseError::Missing(0x81))
    );
    assert_eq!(
        Kdf::parse(&object(0x83, &[1])),
        Err(ParseError::Missing(0x81))
    );
}

#[test]
fn the_key_derivation_object_is_validated() {
    // Hash SHA-256 with everything the function needs, then one field changed at a time.
    let fields: [(u16, Vec<u8>); 8] = [
        (0x81, vec![0x03]),
        (0x82, vec![0x08]),
        (0x83, vec![0x00, 0x01, 0x86, 0xA0]),
        (0x84, vec![0x31; 8]),
        (0x85, vec![0x32; 8]),
        (0x86, vec![0x33; 8]),
        (0x87, vec![0x5A; 32]),
        (0x88, vec![0x5B; 32]),
    ];
    let build = |changed: u16, value: Option<&[u8]>| {
        fields
            .iter()
            .filter_map(|(tag, right)| {
                if *tag == changed {
                    value.map(|value| object(*tag, value))
                } else {
                    Some(object(*tag, right))
                }
            })
            .collect::<Vec<_>>()
            .concat()
    };
    let error = |changed, value: Option<&[u8]>| Kdf::parse(&build(changed, value)).err();
    assert_eq!(error(0, None), None);
    for optional in [0x85, 0x87, 0x88] {
        assert_eq!(error(optional, None), None);
    }
    for required in [0x81, 0x82, 0x83, 0x84, 0x86] {
        assert_eq!(error(required, None), Some(ParseError::Missing(required)));
    }
    assert_eq!(error(0x81, Some(&[0x01])), Some(ParseError::Value(0x81)));
    assert_eq!(error(0x82, Some(&[0x09])), Some(ParseError::Value(0x82)));
    assert_eq!(error(0x83, Some(&[1])), Some(ParseError::Length(0x83)));
    for (tag, length) in [(0x84, 8), (0x85, 8), (0x86, 8), (0x87, 32), (0x88, 32)] {
        for wrong in [length - 1, length + 1] {
            assert_eq!(
                error(tag, Some(&vec![0; wrong])),
                Some(ParseError::Length(tag))
            );
        }
    }
    // The hash fixes the length of the initial values.
    assert_eq!(error(0x82, Some(&[0x0A])), Some(ParseError::Length(0x87)));
    let twice = [build(0, None), object(0x84, &[0; 8])].concat();
    assert_eq!(Kdf::parse(&twice), Err(ParseError::Duplicate(0x84)));
    // Without derivation, what else is there has no length to keep.
    let plain = [
        object(0x81, &[0x00]),
        object(0x84, b"salt"),
        object(0x87, b"123456"),
    ]
    .concat();
    let kdf = Kdf::parse(&plain).unwrap();
    assert_eq!(kdf.initial_user_hash, Some(&b"123456"[..]));
}

#[test]
fn public_keys_and_cryptograms_are_read() {
    let parts = [object(0x81, &[0xC3; 256]), object(0x82, &[1, 0, 1])].concat();
    let answer = object(0x7F49, &parts);
    // The head of the example in section 7.2.14.
    assert_eq!(answer[..7], [0x7F, 0x49, 0x82, 0x01, 0x09, 0x81, 0x82]);
    assert_eq!(
        PublicKey::parse(&answer),
        Ok(PublicKey::Rsa {
            modulus: &[0xC3; 256],
            exponent: &[1, 0, 1]
        })
    );
    let point = object(0x7F49, &object(0x86, &[4, 1, 2]));
    assert_eq!(
        PublicKey::parse(&point),
        Ok(PublicKey::Ec { point: &[4, 1, 2] })
    );
    for (bytes, error) in [
        (object(0x86, &[4]), ParseError::Value(0x7F49)),
        (object(0x7F49, &[]), ParseError::Value(0x7F49)),
        (
            object(0x7F49, &object(0x81, &[1])),
            ParseError::Missing(0x82),
        ),
        (
            object(0x7F49, &object(0x82, &[1])),
            ParseError::Missing(0x81),
        ),
        (object(0x7F49, &object(0x86, &[])), ParseError::Length(0x86)),
        (
            object(0x7F49, &[parts, object(0x86, &[4])].concat()),
            ParseError::Value(0x7F49),
        ),
        ([point, vec![0]].concat(), ParseError::Trailing),
    ] {
        assert_eq!(PublicKey::parse(&bytes), Err(error), "{bytes:02X?}");
    }

    let cryptogram = [&[0x02][..], &[7; 32]].concat();
    assert_eq!(aes_cryptogram(&cryptogram), Ok(&[7; 32][..]));
    for wrong in [&cryptogram[..1], &cryptogram[..32], &cryptogram[1..], &[]] {
        assert_eq!(aes_cryptogram(wrong), Err(ParseError::Cryptogram));
    }
}

/// Every parser over the same bytes; only a panic can fail here.
fn read_all(bytes: &[u8]) {
    if let Ok(data) = ApplicationRelatedData::parse(bytes) {
        let _ = data.historical();
    }
    let _ = CardholderData::parse(bytes);
    let _ = SecuritySupport::parse(bytes);
    let _ = PasswordStatus::parse(bytes);
    let _ = KeyInformation::parse(bytes);
    let _ = AlgorithmInformation::parse(bytes);
    let _ = AlgorithmAttributes::parse(KeyRef::Signature, bytes);
    let _ = HistoricalBytes::parse(bytes);
    let _ = Kdf::parse(bytes);
    let _ = PublicKey::parse(bytes);
    let _ = gpgkit::ExtendedLength::parse(bytes);
    let _ = GeneralFeatures::parse(bytes);
    let _ = UserInteraction::parse(KeyRef::Signature, bytes);
    let _ = aes_cryptogram(bytes);
}

#[test]
fn hostile_bytes_do_not_panic() {
    let whole = object(0x6E, &application_data());
    for end in 0..=whole.len() {
        read_all(&whole[..end]);
        read_all(&whole[end..]);
    }
    for index in 0..whole.len() {
        for byte in [0x00, 0x01, 0x0F, 0x1F, 0x7F, 0x80, 0x81, 0x82, 0xFF] {
            let mut damaged = whole.clone();
            damaged[index] = byte;
            read_all(&damaged);
        }
    }
    // A fixed pseudo-random sequence, so that a failure repeats.
    let mut state = 0x2545_F491_u32;
    for length in 0..2000 {
        let bytes: Vec<u8> = (0..length % 70)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state.to_le_bytes()[0]
            })
            .collect();
        read_all(&bytes);
    }
}

/// The fixtures above leave these bits clear or never use these values, so a wrong one would not show.
#[test]
fn each_remaining_bit_and_value_has_its_own_meaning() {
    for (byte, extended, in_atr) in [(0x40, true, false), (0x20, false, true)] {
        let bytes = [0x00, 0x73, 0x00, 0x00, byte, 0x03, 0x90, 0x00];
        let historical = HistoricalBytes::parse(&bytes).unwrap();
        let tables = historical.capabilities.unwrap();
        assert_eq!(
            (
                tables.extended_length(),
                tables.extended_length_in_atr_info()
            ),
            (extended, in_atr)
        );
        assert!(!tables.command_chaining());
        assert_eq!(historical.life_cycle, LifeCycle::Initialisation);
    }

    for (flags, secure_messaging, aes) in [(0x80, true, false), (0x02, false, true)] {
        for (number, algorithm) in [
            (1, SecureMessagingAlgorithm::Aes128),
            (2, SecureMessagingAlgorithm::Aes256),
            (3, SecureMessagingAlgorithm::Scp11b),
        ] {
            let mut value = CAPABILITIES;
            value[..2].copy_from_slice(&[flags, number]);
            let answer = object(0xC0, &value);
            let data = ApplicationRelatedData::parse(&answer).unwrap();
            let capabilities = data.capabilities.unwrap();
            assert_eq!(
                (capabilities.secure_messaging(), capabilities.aes()),
                (secure_messaging, aes)
            );
            assert_eq!(capabilities.secure_messaging_algorithm, algorithm);
        }
    }

    let passwords = PasswordStatus::parse(&[0x00, 0x88, 0x08, 0x20, 3, 3, 3]).unwrap();
    assert!(!passwords.signing_password_stays_verified);
    assert_eq!(
        (passwords.user_format, passwords.user_max_length),
        (PasswordFormat::PinBlock2, 8)
    );
    assert_eq!(
        (passwords.admin_format, passwords.admin_max_length),
        (PasswordFormat::Utf8OrDerived, 32)
    );

    for (byte, sex) in [(b"1", Sex::Male), (b"2", Sex::Female)] {
        let answer = object(0x5F35, byte);
        assert_eq!(CardholderData::parse(&answer).unwrap().sex, Some(sex));
    }

    let fields = [
        object(0x81, &[0x03]),
        object(0x82, &[0x08]),
        object(0x83, &[0x00, 0x00, 0x00, 0x01]),
        object(0x84, b"usersalt"),
        object(0x85, b"codesalt"),
        object(0x86, b"adminsal"),
        object(0x88, &[0x5B; 32]),
    ]
    .concat();
    let kdf = Kdf::parse(&fields).unwrap();
    assert_eq!(kdf.hash, Some(KdfHash::Sha256));
    assert_eq!(kdf.resetting_code_salt, Some(&b"codesalt"[..]));
    assert_eq!(kdf.initial_admin_hash, Some(&[0x5B; 32][..]));

    for (number, format) in [
        (1, RsaImportFormat::StandardWithModulus),
        (2, RsaImportFormat::Crt),
        (3, RsaImportFormat::CrtWithModulus),
    ] {
        let mut value = RSA_2048;
        value[5] = number;
        assert!(matches!(
            AlgorithmAttributes::parse(KeyRef::Signature, &value),
            Ok(AlgorithmAttributes::Rsa { import, .. }) if import == format
        ));
    }
}

/// Every way `Debug` formats a value: plain, indented and with hexadecimal integers.
fn debugged<T: std::fmt::Debug>(value: &T) -> [String; 4] {
    [
        format!("{value:?}"),
        format!("{value:#?}"),
        format!("{value:x?}"),
        format!("{value:#X?}"),
    ]
}

#[test]
fn debug_output_does_not_show_the_serial_number() {
    let mut other = AID;
    other[10..14].copy_from_slice(&[0x5E, 0x6F, 0x70, 0x81]);
    let first = ApplicationId::parse(&AID).unwrap();
    let second = ApplicationId::parse(&other).unwrap();
    assert_ne!(first.serial, second.serial);
    assert_eq!(debugged(&first), debugged(&second));
    assert_eq!(
        format!("{first:?}"),
        "ApplicationId { version: [3, 4], manufacturer: 0, .. }"
    );
}

#[test]
fn debug_output_does_not_show_what_identifies_a_card() {
    // Made up: the two differ in the serial number, the fingerprints and the historical bytes only.
    let answer = |serial: u8, fingerprint: u8, historical: u8| {
        let mut aid = AID;
        aid[10..14].fill(serial);
        // A compact object the parser skips; it can hold anything.
        let history = [0x00, 0x62, historical, historical, 0x05, 0x90, 0x00];
        let discretionary = [
            object(0xC5, &[fingerprint; 60]),
            object(0xC6, &[fingerprint.wrapping_add(1); 60]),
        ]
        .concat();
        [
            object(0x4F, &aid),
            object(0x5F52, &history),
            object(0x73, &discretionary),
        ]
        .concat()
    };
    let first = answer(0x11, 0x22, 0x33);
    let second = answer(0x44, 0x55, 0x66);
    let first = ApplicationRelatedData::parse(&first).unwrap();
    let second = ApplicationRelatedData::parse(&second).unwrap();
    assert_ne!(first.application_id, second.application_id);
    assert_ne!(first.historical_bytes, second.historical_bytes);
    assert_ne!(first.fingerprints, second.fingerprints);
    assert_ne!(first.ca_fingerprints, second.ca_fingerprints);
    assert_eq!(debugged(&first), debugged(&second));

    // Whether the card sent the objects still shows.
    let empty = ApplicationRelatedData::parse(&[]).unwrap();
    assert_ne!(format!("{first:?}"), format!("{empty:?}"));
}

#[test]
fn debug_output_does_not_show_a_public_key() {
    // Made up: each pair differs only in the bytes of the key, at the same lengths.
    let (exponent, low, high) = ([1, 0, 1], [0x5A; 16], [0xC3; 16]);
    let rsa = [&low, &high].map(|modulus| PublicKey::Rsa {
        modulus,
        exponent: &exponent,
    });
    assert_eq!(debugged(&rsa[0]), debugged(&rsa[1]));
    assert_eq!(format!("{:?}", rsa[0]), "Rsa { .. }");

    let (first, second) = ([0x5A; 32], [0xC3; 32]);
    let first = PublicKey::Ec { point: &first };
    let second = PublicKey::Ec { point: &second };
    assert_eq!(debugged(&first), debugged(&second));
    assert_eq!(format!("{first:?}"), "Ec { .. }");
}

/// The curves of the annex (chapter 10): identifier and field size.
const ANNEX: [(Curve, &[u8], usize); 6] = [
    (
        Curve::AnsiX9P256r1,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
        32,
    ),
    (Curve::AnsiX9P384r1, &[0x2B, 0x81, 0x04, 0x00, 0x22], 48),
    (Curve::AnsiX9P521r1, &[0x2B, 0x81, 0x04, 0x00, 0x23], 66),
    (
        Curve::BrainpoolP256r1,
        &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
        32,
    ),
    (
        Curve::BrainpoolP384r1,
        &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B],
        48,
    ),
    (
        Curve::BrainpoolP512r1,
        &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D],
        64,
    ),
];

fn ec(oid: &[u8]) -> AlgorithmAttributes<'_> {
    AlgorithmAttributes::Ec {
        usage: EcUse::Ecdsa,
        oid,
        import_with_public_key: false,
    }
}

const RSA_ATTRIBUTES: AlgorithmAttributes<'static> = AlgorithmAttributes::Rsa {
    modulus_bits: 2048,
    exponent_bits: 32,
    import: RsaImportFormat::Standard,
};

#[test]
fn curve_identifiers_are_matched_against_the_annex() {
    assert_eq!(Curve::ALL.len(), ANNEX.len());
    for ((curve, oid, size), listed) in ANNEX.into_iter().zip(Curve::ALL) {
        assert_eq!(listed, curve);
        assert_eq!(Curve::from_oid(oid), Some(curve));
        assert_eq!(curve.oid(), oid);
        assert_eq!(curve.field_size(), size);
        assert_eq!(ec(oid).curve(), Some(curve));
        // A shorter or longer identifier names another curve or none.
        assert_eq!(Curve::from_oid(&oid[..oid.len() - 1]), None);
        assert_eq!(Curve::from_oid(&[oid, &[0x00]].concat()), None);
    }
    assert_eq!(ec(&[0x2A]).curve(), None);
    assert_eq!(RSA_ATTRIBUTES.curve(), None);
}

#[test]
fn public_key_lengths_are_checked_against_the_attributes() {
    let bytes = [0x04; 300];
    let rsa = |modulus, exponent| {
        PublicKey::Rsa {
            modulus: &bytes[..modulus],
            exponent: &bytes[..exponent],
        }
        .check(&RSA_ATTRIBUTES)
    };
    assert_eq!(rsa(256, 4), Ok(()));
    assert_eq!(rsa(256, 3), Ok(()));
    assert_eq!(rsa(255, 4), Err(ParseError::Length(0x81)));
    assert_eq!(rsa(257, 4), Err(ParseError::Length(0x81)));
    assert_eq!(rsa(256, 0), Err(ParseError::Length(0x82)));
    assert_eq!(rsa(256, 5), Err(ParseError::Length(0x82)));

    let point = |length| PublicKey::Ec {
        point: &bytes[..length],
    };
    for (_, oid, z) in ANNEX {
        for length in 0..=2 * z + 2 {
            let expected = if [z + 1, 2 * z, 2 * z + 1].contains(&length) {
                Ok(())
            } else {
                Err(ParseError::Length(0x86))
            };
            assert_eq!(
                point(length).check(&ec(oid)),
                expected,
                "{oid:02X?} {length}"
            );
        }
    }

    // Nothing is known of another curve or algorithm.
    assert_eq!(point(1).check(&ec(&[0x2A])), Ok(()));
    let other = AlgorithmAttributes::Other {
        id: 0x16,
        rest: &[],
    };
    assert_eq!(point(1).check(&other), Ok(()));

    let kind = Err(ParseError::Value(0x7F49));
    assert_eq!(point(65).check(&RSA_ATTRIBUTES), kind);
    let modulus_and_exponent = PublicKey::Rsa {
        modulus: &bytes[..256],
        exponent: &bytes[..3],
    };
    assert_eq!(modulus_and_exponent.check(&ec(ANNEX[0].1)), kind);
}

/// The structure of the answer a `YubiKey` 5C NFC FIPS (firmware 5.4.3) sent, 2026-12-30: `C5` and `C6` of 80 bytes and
/// `CD` of 16, one entry more than the specification's three, and `DA` and `D9` for the attestation key, with no `DB`,
/// `DC` or `DD`. Only the tags and lengths come from the card; every value is made up.
fn four_slot_answer(entries: usize) -> Vec<u8> {
    let mut fingerprints = vec![0; 20 * entries];
    for (index, chunk) in fingerprints.chunks_exact_mut(20).enumerate() {
        chunk.fill(0x10 + u8::try_from(index).unwrap());
    }
    let mut times = Vec::new();
    for index in 0..entries {
        times.extend((0x6500_0000_u32 + u32::try_from(index).unwrap() + 1).to_be_bytes());
    }
    let discretionary = [
        object(0xC4, &PASSWORDS),
        object(0xC5, &fingerprints),
        object(0xC6, &vec![0; 20 * entries]),
        object(0xCD, &times),
        object(0xDA, &[0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D]),
        object(0xD9, &[0x00, 0x20]),
    ]
    .concat();
    object(
        0x6E,
        &[object(0x4F, &AID), object(0x73, &discretionary)].concat(),
    )
}

#[test]
fn a_fourth_entry_in_the_fingerprints_and_times_is_read_and_kept_apart() {
    let answer = four_slot_answer(4);
    let data = ApplicationRelatedData::parse(&answer).unwrap();

    // The three keys of the specification are what they always were.
    let prints = data.fingerprints.unwrap();
    assert_eq!(prints.signature, Some([0x10; 20]));
    assert_eq!(prints.decryption, Some([0x11; 20]));
    assert_eq!(prints.authentication, Some([0x12; 20]));
    assert_eq!(data.ca_fingerprints, Some([None, None, None]));
    let times = data.generation_times.unwrap();
    assert_eq!(times.signature, Some(0x6500_0001));
    assert_eq!(times.authentication, Some(0x6500_0003));

    // The fourth is in a field of its own, so no caller mistakes it for one of the three.
    let fourth = data.extra_entry.unwrap();
    assert_eq!(fourth.fingerprint, Some([0x13; 20]));
    assert_eq!(fourth.ca_fingerprint, None);
    assert_eq!(fourth.generation_time, Some(0x6500_0004));
}

#[test]
fn a_card_that_sends_three_has_no_extra_entry() {
    let answer = four_slot_answer(3);
    let data = ApplicationRelatedData::parse(&answer).unwrap();
    assert_eq!(data.extra_entry, None);
    assert_eq!(data.fingerprints.unwrap().authentication, Some([0x12; 20]));
}

#[test]
fn only_three_or_four_entries_are_accepted() {
    for entries in [0_usize, 1, 2, 5, 6] {
        let error = ApplicationRelatedData::parse(&four_slot_answer(entries)).unwrap_err();
        assert!(
            matches!(error, ParseError::Length(0xC5)),
            "{entries} entries gave {error:?}"
        );
    }
}

/// The answer with one of `C5`, `C6` and `CD` given exactly `length` bytes; the other two are the real card's.
fn answer_with(tag: u16, length: usize) -> Vec<u8> {
    let of = |wanted: u16, normal: usize| {
        let size = if wanted == tag { length } else { normal };
        object(wanted, &vec![0x01; size])
    };
    let discretionary = [
        object(0xC4, &PASSWORDS),
        of(0xC5, 80),
        of(0xC6, 80),
        of(0xCD, 16),
    ]
    .concat();
    object(
        0x6E,
        &[object(0x4F, &AID), object(0x73, &discretionary)].concat(),
    )
}

#[test]
fn a_length_that_is_not_whole_entries_is_refused() {
    // The real card's lengths are accepted ...
    for tag in [0xC5_u16, 0xC6, 0xCD] {
        let normal = if tag == 0xCD { 16 } else { 80 };
        ApplicationRelatedData::parse(&answer_with(tag, normal)).unwrap();
    }
    // ... and a length of a part of an entry, or of five, is not.
    for (tag, wrong) in [
        (0xC5_u16, 79_usize),
        (0xC5, 81),
        (0xC5, 100),
        (0xC6, 61),
        (0xC6, 79),
        (0xCD, 13),
        (0xCD, 15),
        (0xCD, 17),
        (0xCD, 20),
    ] {
        let error = ApplicationRelatedData::parse(&answer_with(tag, wrong)).unwrap_err();
        assert!(
            matches!(error, ParseError::Length(t) if t == tag),
            "{tag:#X} of {wrong} bytes gave {error:?}"
        );
    }
}
#[test]
fn the_debug_output_does_not_show_the_extra_entry() {
    let answer = four_slot_answer(4);
    let data = ApplicationRelatedData::parse(&answer).unwrap();
    let shown = format!("{data:?}");
    assert!(shown.contains("extra_entry"));
    for secret in ["0x13", "19, 19", "1694498820", "65000004"] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}
