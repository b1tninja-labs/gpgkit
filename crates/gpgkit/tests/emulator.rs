//! The emulated card, driven by the commands of this crate and read with its parsers.
//!
//! The passwords are the published defaults of the specification and made-up ones; the keys are filler bytes.

use std::num::NonZeroU16;

use gpgkit::{
    AlgorithmAttributes, AlgorithmInformation, ApplicationId, ApplicationRelatedData,
    AssignableOperation, CardholderData, ChangeablePassword, Command, Crt, Curve, DataObject,
    EcUse, ElementaryFile, EmulatedCard, Encoding, ExtendedLength, FrameError, GeneralFeatures,
    HistoricalBytes, Kdf, KdfAlgorithm, KeyInformation, KeyRef, KeyStatus, LifeCycle,
    NeedsCryptography, Occurrence, Password, PasswordFormat, PasswordStatus, PrivateKey, PublicKey,
    Response, RsaImportFormat, SecuritySupport, Status, TouchPolicy, TransferLimits,
    UserInteraction,
};

const OK: Status = Status::Success;
const DENIED: Status = Status::SecurityStatusNotSatisfied;
const BLOCKED: Status = Status::AuthenticationBlocked;
const BAD_DATA: Status = Status::IncorrectData;
const NOT_FOUND: Status = Status::ReferencedDataNotFound;

/// The first prime, second prime and modulus of a made-up key of 2048 bits.
const P: [u8; 128] = [0xA1; 128];
const Q: [u8; 128] = [0xB2; 128];
const N: [u8; 256] = [0xC3; 256];
const E: [u8; 3] = [0x01, 0x00, 0x01];
const P256: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// Sends raw bytes and gives the data and the status of the one answer.
fn raw(card: &mut EmulatedCard, bytes: &[u8]) -> (Vec<u8>, Status) {
    let answer = card.transmit(bytes).expect("no cryptography needed");
    let response = Response::parse(&answer).unwrap();
    (response.data.to_vec(), response.status)
}

/// Sends a command and collects its whole answer.
fn exchange(card: &mut EmulatedCard, command: &Command) -> (Vec<u8>, Status) {
    let mut data = Vec::new();
    let mut bytes = command
        .encode(Encoding::Short)
        .unwrap_or_else(|_| command.encode(Encoding::Extended).unwrap());
    loop {
        let answer = card.transmit(&bytes).expect("no cryptography needed");
        let response = Response::parse(&answer).unwrap();
        data.extend_from_slice(response.data);
        match response.follow_up() {
            Some(next) => bytes = next.encode(Encoding::Short).unwrap(),
            None => return (data, response.status),
        }
    }
}

fn status(card: &mut EmulatedCard, command: &Command) -> Status {
    exchange(card, command).1
}

fn refusal(card: &mut EmulatedCard, command: &Command) -> NeedsCryptography {
    card.transmit(&command.encode(Encoding::Extended).unwrap())
        .expect_err("needs cryptography")
}

fn get(card: &mut EmulatedCard, object: DataObject) -> Vec<u8> {
    let (data, status) = exchange(card, &Command::get_data(object).unwrap());
    assert_eq!(status, OK, "{object:?}");
    data
}

fn put(card: &mut EmulatedCard, object: DataObject, value: &[u8]) -> Status {
    status(card, &Command::put_data(object, value).unwrap())
}

/// A value the client refuses to build a command for, sent to the card all the same: both must refuse it.
fn put_refused(card: &mut EmulatedCard, object: DataObject, value: &[u8]) -> Status {
    assert_eq!(
        Command::put_data(object, value).unwrap_err(),
        FrameError::ValueLength(object)
    );
    let [p1, p2] = object.tag().to_be_bytes();
    let length = u8::try_from(value.len()).unwrap();
    raw(card, &[&[0x00, 0xDA, p1, p2, length], value].concat()).1
}

fn verify(card: &mut EmulatedCard, password: Password, value: &[u8]) -> Status {
    status(card, &Command::verify(password, value).unwrap())
}

fn selected() -> EmulatedCard {
    let mut card = EmulatedCard::new();
    assert_eq!(status(&mut card, &Command::select()), OK);
    card
}

fn admin() -> EmulatedCard {
    let mut card = selected();
    assert_eq!(verify(&mut card, Password::Admin, b"12345678"), OK);
    card
}

fn password_status(card: &mut EmulatedCard) -> PasswordStatus {
    PasswordStatus::parse(&get(card, DataObject::PasswordStatus)).unwrap()
}

fn key_status(card: &mut EmulatedCard, key: KeyRef) -> KeyStatus {
    let data = get(card, DataObject::KeyInformation);
    KeyInformation::parse(&data).unwrap().status(key).unwrap()
}

fn rsa_key(modulus: Option<&[u8]>) -> PrivateKey<'_> {
    PrivateKey::Rsa {
        e: &E,
        p: &P,
        q: &Q,
        crt: None,
        modulus,
    }
}

/// Imports without the client's own checks, so that it is the card that judges the parts.
fn import(card: &mut EmulatedCard, key: KeyRef, private: &PrivateKey<'_>) -> Status {
    let unchecked = AlgorithmAttributes::Other { id: 0, rest: &[] };
    status(
        card,
        &Command::import_key(key, private, &unchecked).unwrap(),
    )
}

#[test]
fn the_card_says_it_is_emulated() {
    let mut card = selected();
    let aid = get(&mut card, DataObject::ApplicationIdentifier);
    let aid = ApplicationId::parse(&aid).unwrap();
    assert_eq!(aid.version, [0x03, 0x04]);
    assert_eq!(aid.manufacturer, 0xFFFF);
    assert_eq!(aid.serial.to_be_bytes(), *b"EMUL");
    // Nothing the card holds is shown.
    assert_eq!(
        format!("{card:?}"),
        "EmulatedCard { selected: true, terminated: false, .. }"
    );
}

#[test]
fn nothing_answers_before_selection() {
    let mut card = EmulatedCard::new();
    let read = Command::get_data(DataObject::ApplicationIdentifier).unwrap();
    assert_eq!(status(&mut card, &read), Status::ConditionsNotSatisfied);
    assert_eq!(
        raw(&mut card, &[0x00, 0xA4, 0x04, 0x00, 0x06, 1, 2, 3, 4, 5, 6]).1,
        Status::FileNotFound
    );
    assert_eq!(status(&mut card, &Command::select()), OK);
    assert_eq!(status(&mut card, &read), OK);
    card.reset();
    assert_eq!(status(&mut card, &read), Status::ConditionsNotSatisfied);
}

#[test]
fn commands_it_cannot_take_apart_are_refused() {
    let mut card = selected();
    for (bytes, expected) in [
        (&[0x00, 0xCA][..], Status::WrongLength),
        (&[0x00, 0xDA, 0x00, 0x5B, 0x05, 0x41], Status::WrongLength),
        (
            &[0x0C, 0xCA, 0x00, 0x4F, 0x00],
            Status::SecureMessagingNotSupported,
        ),
        (&[0x80, 0xCA, 0x00, 0x4F, 0x00], Status::ClassNotSupported),
        (&[0x00, 0xFF, 0x00, 0x00], Status::InstructionNotSupported),
        (&[0x00; 2049], Status::WrongLength),
    ] {
        assert_eq!(raw(&mut card, bytes).1, expected, "{:02X?}", &bytes[..2]);
    }
}

#[test]
fn application_related_data_round_trips() {
    let mut card = selected();
    let data = get(&mut card, DataObject::ApplicationRelatedData);
    let related = ApplicationRelatedData::parse(&data).unwrap();
    assert_eq!(related.application_id.unwrap().manufacturer, 0xFFFF);
    assert_eq!(
        related.extended_length,
        Some(ExtendedLength {
            max_command: 2048,
            max_response: 2048
        })
    );
    assert!(related.general_features.unwrap().button());
    let capabilities = related.capabilities.unwrap();
    assert!(capabilities.key_import() && capabilities.aes() && capabilities.kdf());
    assert!(capabilities.algorithm_attributes_changeable());
    assert!(!capabilities.secure_messaging() && !capabilities.get_challenge());
    assert!(capabilities.manage_security_environment && capabilities.pin_block_2);
    for key in [
        KeyRef::Signature,
        KeyRef::Decryption,
        KeyRef::Authentication,
    ] {
        assert_eq!(
            *related.algorithms.get(key),
            Some(AlgorithmAttributes::Rsa {
                modulus_bits: 2048,
                exponent_bits: 32,
                import: RsaImportFormat::StandardWithModulus,
            })
        );
        assert_eq!(
            related.user_interaction.get(key).unwrap().policy,
            TouchPolicy::Disabled
        );
    }
    let passwords = related.password_status.unwrap();
    assert_eq!(passwords.user_tries, 3);
    assert_eq!(passwords.resetting_code_tries, 0);
    assert_eq!(passwords.admin_tries, 3);
    assert_eq!(related.fingerprints.unwrap().signature, None);
    assert_eq!(related.ca_fingerprints, Some([None; 3]));
    assert_eq!(related.generation_times.unwrap().decryption, None);
    let keys = related.key_information.unwrap();
    assert_eq!(keys.status(KeyRef::Signature), Some(KeyStatus::NotPresent));
    let historical = HistoricalBytes::parse(related.historical_bytes.unwrap()).unwrap();
    assert_eq!(historical.life_cycle, LifeCycle::Operational);
    assert!(historical.capabilities.unwrap().extended_length());
    assert!(historical.capabilities.unwrap().command_chaining());
    assert!(
        historical
            .capabilities
            .unwrap()
            .extended_length_in_atr_info()
    );
    // Selection by full and partial name, data objects in EF.ATR/INFO.
    assert_eq!(historical.service_data.unwrap().0, 0xD4);
}

#[test]
fn single_objects_round_trip() {
    let mut card = selected();
    let data = get(&mut card, DataObject::ExtendedLengthInformation);
    assert_eq!(ExtendedLength::parse(&data).unwrap().max_command, 2048);
    let data = get(&mut card, DataObject::GeneralFeatureManagement);
    assert!(GeneralFeatures::parse(&data).unwrap().button());
    let data = get(&mut card, DataObject::SecuritySupportTemplate);
    assert_eq!(SecuritySupport::parse(&data).unwrap().signature_count, 0);
    let data = get(&mut card, DataObject::UserInteractionDecryption);
    let flag = UserInteraction::parse(KeyRef::Decryption, &data).unwrap();
    assert_eq!(flag.policy, TouchPolicy::Disabled);
    let data = get(&mut card, DataObject::Kdf);
    assert_eq!(Kdf::parse(&data).unwrap().algorithm, KdfAlgorithm::None);
    for object in [
        DataObject::SecureMessagingCertificate,
        DataObject::Fingerprints,
    ] {
        // The second is only ever part of another object.
        let [p1, p2] = object.tag().to_be_bytes();
        assert_eq!(raw(&mut card, &[0, 0xCA, p1, p2, 0]).1, NOT_FOUND);
    }
}

#[test]
fn a_long_answer_comes_in_parts() {
    let mut card = selected();
    let read = Command::get_data(DataObject::AlgorithmInformation).unwrap();
    let short = read.encode(Encoding::Short).unwrap();
    let (first, more) = raw(&mut card, &short);
    assert_eq!(first.len(), 256);
    assert!(matches!(more, Status::MoreData(_)), "{more:?}");
    let (whole, done) = exchange(&mut card, &read);
    assert_eq!(done, OK);
    assert_eq!(whole[..256], first[..]);
    let (extended, done) = raw(&mut card, &read.encode(Encoding::Extended).unwrap());
    assert_eq!((extended.as_slice(), done), (whole.as_slice(), OK));
    let information = AlgorithmInformation::parse(&whole).unwrap();
    assert!(information.entries.contains(&(
        KeyRef::Decryption,
        AlgorithmAttributes::Ec {
            usage: EcUse::Ecdh,
            oid: &P256,
            import_with_public_key: true,
        }
    )));
    // Another command drops what was left.
    raw(&mut card, &short);
    get(&mut card, DataObject::PasswordStatus);
    let next = Command::get_response(0).encode(Encoding::Short).unwrap();
    assert_eq!(raw(&mut card, &next).1, Status::ConditionsNotSatisfied);
}

#[test]
fn wrong_passwords_count_down_and_block() {
    let mut card = selected();
    let ask = Command::password_status(Password::User);
    assert_eq!(status(&mut card, &ask), Status::NotVerified { retries: 3 });
    assert_eq!(verify(&mut card, Password::User, b"000000"), DENIED);
    assert_eq!(status(&mut card, &ask), Status::NotVerified { retries: 2 });
    assert_eq!(verify(&mut card, Password::User, b"123456"), OK);
    assert_eq!(status(&mut card, &ask), OK);
    assert_eq!(password_status(&mut card).user_tries, 3);
    // The other use of the same password is not verified by it.
    let signing = Command::password_status(Password::UserSigning);
    assert_eq!(
        status(&mut card, &signing),
        Status::NotVerified { retries: 3 }
    );
    for left in [2, 1, 0] {
        assert_eq!(verify(&mut card, Password::UserSigning, b"000000"), DENIED);
        assert_eq!(password_status(&mut card).user_tries, left);
    }
    // Blocked: the verified state is gone and the right password is refused.
    assert_eq!(status(&mut card, &ask), Status::NotVerified { retries: 0 });
    assert_eq!(verify(&mut card, Password::User, b"123456"), BLOCKED);
    assert_eq!(password_status(&mut card).admin_tries, 3);
}

#[test]
fn verification_ends_on_request_selection_and_reset() {
    let mut card = admin();
    let ask = Command::password_status(Password::Admin);
    let unverified = Status::NotVerified { retries: 3 };
    assert_eq!(status(&mut card, &ask), OK);
    let forget = Command::reset_verification(Password::Admin);
    assert_eq!(status(&mut card, &forget), OK);
    assert_eq!(status(&mut card, &ask), unverified);
    verify(&mut card, Password::Admin, b"12345678");
    status(&mut card, &Command::select());
    assert_eq!(status(&mut card, &ask), unverified);
    verify(&mut card, Password::Admin, b"12345678");
    card.reset();
    status(&mut card, &Command::select());
    assert_eq!(status(&mut card, &ask), unverified);
}

#[test]
fn passwords_are_changed_and_unblocked() {
    let mut card = selected();
    let change = |old: &[u8], new: &[u8]| {
        Command::change_password(ChangeablePassword::User, old, new).unwrap()
    };
    assert_eq!(status(&mut card, &change(b"999999", b"fake-pw-1")), DENIED);
    assert_eq!(password_status(&mut card).user_tries, 2);
    assert_eq!(status(&mut card, &change(b"123456", b"short")), BAD_DATA);
    assert_eq!(status(&mut card, &change(b"123456", b"fake-pw-1")), OK);
    assert_eq!(verify(&mut card, Password::User, b"123456"), DENIED);
    assert_eq!(verify(&mut card, Password::User, b"fake-pw-1"), OK);

    // Without a resetting code there is nothing to present.
    let reset =
        |code: &[u8], new: &[u8]| Command::reset_retry_counter_with_code(code, new).unwrap();
    assert_eq!(
        status(&mut card, &reset(b"fake-code", b"fake-pw-2")),
        BLOCKED
    );
    let by_admin = Command::reset_retry_counter_as_admin(b"fake-pw-2").unwrap();
    assert_eq!(status(&mut card, &by_admin), DENIED);
    assert_eq!(
        put(&mut card, DataObject::ResettingCode, b"fake-code"),
        DENIED
    );
    verify(&mut card, Password::Admin, b"12345678");
    assert_eq!(
        put_refused(&mut card, DataObject::ResettingCode, b"short"),
        BAD_DATA
    );
    assert_eq!(put(&mut card, DataObject::ResettingCode, b"fake-code"), OK);
    assert_eq!(password_status(&mut card).resetting_code_tries, 3);

    for _ in 0..3 {
        verify(&mut card, Password::User, b"000000");
    }
    assert_eq!(
        status(&mut card, &reset(b"wrongcode", b"fake-pw-2")),
        DENIED
    );
    assert_eq!(password_status(&mut card).resetting_code_tries, 2);
    assert_eq!(status(&mut card, &reset(b"fake-code", b"fake-pw-2")), OK);
    assert_eq!(password_status(&mut card).user_tries, 3);
    assert_eq!(password_status(&mut card).resetting_code_tries, 3);
    assert_eq!(verify(&mut card, Password::User, b"fake-pw-2"), OK);
    assert_eq!(status(&mut card, &by_admin), OK);
}

#[test]
fn writing_needs_the_password_of_the_object() {
    let mut card = selected();
    assert_eq!(put(&mut card, DataObject::Name, b"Doe<<Jane"), DENIED);
    assert_eq!(put(&mut card, DataObject::PrivateUse1, b"one"), DENIED);
    verify(&mut card, Password::User, b"123456");
    assert_eq!(put(&mut card, DataObject::PrivateUse1, b"one"), OK);
    assert_eq!(put(&mut card, DataObject::PrivateUse3, b"three"), OK);
    assert_eq!(put(&mut card, DataObject::PrivateUse2, b"two"), DENIED);
    assert_eq!(put(&mut card, DataObject::PrivateUse4, b"four"), DENIED);
    let fourth = Command::get_data(DataObject::PrivateUse4).unwrap();
    assert_eq!(status(&mut card, &fourth), DENIED);
    assert_eq!(get(&mut card, DataObject::PrivateUse1), b"one");
    assert_eq!(get(&mut card, DataObject::PrivateUse3), b"three");
    card.reset();
    status(&mut card, &Command::select());
    let third = Command::get_data(DataObject::PrivateUse3).unwrap();
    assert_eq!(status(&mut card, &third), DENIED);
}

#[test]
fn cardholder_data_round_trips() {
    let mut card = admin();
    assert_eq!(put(&mut card, DataObject::Name, b"Doe<<Jane"), OK);
    assert_eq!(put(&mut card, DataObject::LanguagePreferences, b"ende"), OK);
    assert_eq!(put(&mut card, DataObject::Sex, &[0x32]), OK);
    assert_eq!(put(&mut card, DataObject::Sex, &[0x33]), BAD_DATA);
    assert_eq!(
        put_refused(&mut card, DataObject::Name, &[b'a'; 40]),
        BAD_DATA
    );
    assert_eq!(
        put_refused(&mut card, DataObject::LanguagePreferences, b"end"),
        BAD_DATA
    );
    let data = get(&mut card, DataObject::CardholderRelatedData);
    let holder = CardholderData::parse(&data).unwrap();
    assert_eq!(holder.name, Some(&b"Doe<<Jane"[..]));
    assert_eq!(holder.languages, Some(&b"ende"[..]));
    assert_eq!(holder.sex, Some(gpgkit::Sex::Female));
    assert_eq!(
        put(&mut card, DataObject::Url, b"https://example.invalid/key"),
        OK
    );
    assert_eq!(
        get(&mut card, DataObject::Url),
        b"https://example.invalid/key"
    );
    assert_eq!(put(&mut card, DataObject::Url, b""), OK);
    assert_eq!(get(&mut card, DataObject::Url), b"");
}

#[test]
fn fingerprints_times_and_status_bytes_are_kept() {
    let mut card = admin();
    assert_eq!(
        put(&mut card, DataObject::FingerprintDecryption, &[7; 20]),
        OK
    );
    assert_eq!(put(&mut card, DataObject::CaFingerprint3, &[9; 20]), OK);
    assert_eq!(
        put(
            &mut card,
            DataObject::GenerationTimeDecryption,
            &[0, 0, 1, 0]
        ),
        OK
    );
    assert_eq!(
        put_refused(&mut card, DataObject::FingerprintSignature, &[1; 19]),
        BAD_DATA
    );
    assert_eq!(put(&mut card, DataObject::PasswordStatus, &[0x01]), OK);
    assert_eq!(
        put(&mut card, DataObject::PasswordStatus, &[0x00, 8, 127, 127]),
        BAD_DATA
    );
    let data = get(&mut card, DataObject::ApplicationRelatedData);
    let related = ApplicationRelatedData::parse(&data).unwrap();
    let fingerprints = related.fingerprints.unwrap();
    assert_eq!(fingerprints.decryption, Some([7; 20]));
    assert_eq!(fingerprints.signature, None);
    assert_eq!(related.ca_fingerprints.unwrap()[2], Some([9; 20]));
    assert_eq!(related.generation_times.unwrap().decryption, Some(256));
    assert!(
        related
            .password_status
            .unwrap()
            .signing_password_stays_verified
    );
}

#[test]
fn certificates_are_three_instances() {
    let mut card = admin();
    let object = DataObject::CardholderCertificate;
    let choose = |occurrence| Command::select_data(object, occurrence).unwrap();
    for (occurrence, value) in [
        (Occurrence::First, &b"aut"[..]),
        (Occurrence::Second, b"dec"),
        (Occurrence::Third, b"sig"),
    ] {
        assert_eq!(status(&mut card, &choose(occurrence)), OK);
        assert_eq!(put(&mut card, object, value), OK);
    }
    status(&mut card, &Command::select());
    let next = Command::get_next_certificate();
    assert_eq!(status(&mut card, &next), Status::ConditionsNotSatisfied);
    assert_eq!(get(&mut card, object), b"aut");
    assert_eq!(exchange(&mut card, &next), (b"dec".to_vec(), OK));
    assert_eq!(exchange(&mut card, &next), (b"sig".to_vec(), OK));
    assert_eq!(status(&mut card, &next), NOT_FOUND);
    status(&mut card, &choose(Occurrence::Third));
    assert_eq!(get(&mut card, object), b"sig");

    // The longest certificate the card announces goes in and comes back; one byte more does not.
    verify(&mut card, Password::Admin, b"12345678");
    let long = [0x5A; 2000];
    assert_eq!(put(&mut card, object, &long), OK);
    assert_eq!(get(&mut card, object), long);
    assert_eq!(put(&mut card, object, &[0x5A; 2001]), BAD_DATA);
}

#[test]
fn generation_is_refused_unless_a_public_key_is_staged() {
    let mut card = selected();
    let generate = Command::generate_key(KeyRef::Signature);
    let read = Command::read_public_key(KeyRef::Signature);
    assert_eq!(status(&mut card, &read), NOT_FOUND);
    assert_eq!(status(&mut card, &generate), DENIED);
    verify(&mut card, Password::Admin, b"12345678");
    assert_eq!(
        refusal(&mut card, &generate),
        NeedsCryptography::KeyGeneration
    );
    assert_eq!(
        key_status(&mut card, KeyRef::Signature),
        KeyStatus::NotPresent
    );

    let public = PublicKey::Rsa {
        modulus: &N,
        exponent: &E,
    };
    assert!(
        card.stage_generated_key(KeyRef::Signature, PublicKey::Ec { point: &N })
            .is_err()
    );
    card.stage_generated_key(KeyRef::Signature, public).unwrap();
    let (data, done) = exchange(&mut card, &generate);
    assert_eq!(done, OK);
    assert_eq!(PublicKey::parse(&data).unwrap(), public);
    assert_eq!(
        key_status(&mut card, KeyRef::Signature),
        KeyStatus::Generated
    );
    assert_eq!(
        key_status(&mut card, KeyRef::Decryption),
        KeyStatus::NotPresent
    );
    assert_eq!(exchange(&mut card, &read), (data, OK));
    // The staged key served once.
    assert_eq!(
        refusal(&mut card, &generate),
        NeedsCryptography::KeyGeneration
    );
}

#[test]
fn an_imported_key_reads_back_only_with_its_public_part() {
    let mut card = selected();
    let key = KeyRef::Decryption;
    let read = Command::read_public_key(key);
    assert_eq!(import(&mut card, key, &rsa_key(Some(&N))), DENIED);
    verify(&mut card, Password::Admin, b"12345678");
    // The default attributes want the modulus, and no other parts.
    assert_eq!(import(&mut card, key, &rsa_key(None)), BAD_DATA);
    assert_eq!(import(&mut card, key, &rsa_key(Some(&P))), BAD_DATA);
    let crt = PrivateKey::Rsa {
        e: &E,
        p: &P,
        q: &Q,
        crt: Some(Crt {
            pq: &P,
            dp1: &P,
            dq1: &Q,
        }),
        modulus: Some(&N),
    };
    assert_eq!(import(&mut card, key, &crt), BAD_DATA);
    assert_eq!(key_status(&mut card, key), KeyStatus::NotPresent);
    assert_eq!(import(&mut card, key, &rsa_key(Some(&N))), OK);
    assert_eq!(key_status(&mut card, key), KeyStatus::Imported);
    let (data, done) = exchange(&mut card, &read);
    assert_eq!(done, OK);
    let public = PublicKey::Rsa {
        modulus: &N,
        exponent: &E,
    };
    assert_eq!(PublicKey::parse(&data).unwrap(), public);

    // Other attributes remove the key; the standard form brings no public part.
    let standard = [0x01, 0x08, 0x00, 0x00, 0x20, 0x00];
    let attributes = DataObject::AlgorithmAttributesDecryption;
    assert_eq!(
        put(&mut card, attributes, &[0x01, 0x04, 0x00, 0x00, 0x20, 0x00]),
        BAD_DATA
    );
    assert_eq!(put(&mut card, attributes, &standard), OK);
    assert_eq!(key_status(&mut card, key), KeyStatus::NotPresent);
    assert_eq!(import(&mut card, key, &rsa_key(None)), OK);
    assert_eq!(
        refusal(&mut card, &read),
        NeedsCryptography::PublicKeyDerivation
    );
}

#[test]
fn elliptic_curve_keys_round_trip() {
    let mut card = admin();
    let key = KeyRef::Authentication;
    let attributes = [&[0x13][..], &P256, &[0xFF]].concat();
    assert_eq!(
        put(
            &mut card,
            DataObject::AlgorithmAttributesAuthentication,
            &attributes
        ),
        OK
    );
    let mut point = [0x11; 65];
    point[0] = 0x04;
    let without = PrivateKey::Ec {
        private: &[0x22; 32],
        public: None,
    };
    assert_eq!(import(&mut card, key, &without), BAD_DATA);
    let with = PrivateKey::Ec {
        private: &[0x22; 32],
        public: Some(&point),
    };
    assert_eq!(import(&mut card, key, &with), OK);
    let (data, _) = exchange(&mut card, &Command::read_public_key(key));
    assert_eq!(
        PublicKey::parse(&data).unwrap(),
        PublicKey::Ec { point: &point }
    );
}

#[test]
fn every_curve_of_the_annex_is_taken_with_its_field_size() {
    let mut card = admin();
    let key = KeyRef::Authentication;
    for curve in Curve::ALL {
        let attributes = [&[0x13][..], curve.oid()].concat();
        let object = DataObject::AlgorithmAttributesAuthentication;
        assert_eq!(put(&mut card, object, &attributes), OK, "{curve:?}");
        let short = vec![0x22; curve.field_size() - 1];
        let private = PrivateKey::Ec {
            private: &short,
            public: None,
        };
        assert_eq!(import(&mut card, key, &private), BAD_DATA, "{curve:?}");
        let whole = vec![0x22; curve.field_size()];
        let private = PrivateKey::Ec {
            private: &whole,
            public: None,
        };
        assert_eq!(import(&mut card, key, &private), OK, "{curve:?}");
    }
}

#[test]
fn signing_checks_everything_and_then_refuses() {
    let mut card = admin();
    let sign = Command::sign(&[0x33; 51]).unwrap();
    assert_eq!(status(&mut card, &sign), DENIED);
    verify(&mut card, Password::User, b"123456");
    // PW1 for other operations does not serve.
    assert_eq!(status(&mut card, &sign), DENIED);
    verify(&mut card, Password::UserSigning, b"123456");
    assert_eq!(status(&mut card, &sign), NOT_FOUND);
    import(&mut card, KeyRef::Signature, &rsa_key(Some(&N)));
    verify(&mut card, Password::UserSigning, b"123456");
    assert_eq!(refusal(&mut card, &sign), NeedsCryptography::Signature);
    // One verification, one signature.
    assert_eq!(status(&mut card, &sign), DENIED);
    assert_eq!(put(&mut card, DataObject::PasswordStatus, &[0x01]), OK);
    verify(&mut card, Password::UserSigning, b"123456");
    assert_eq!(refusal(&mut card, &sign), NeedsCryptography::Signature);
    assert_eq!(refusal(&mut card, &sign), NeedsCryptography::Signature);
    // 40 % of 256 bytes is 102.
    let long = Command::sign(&[0x33; 103]).unwrap();
    assert_eq!(status(&mut card, &long), BAD_DATA);
    let flag = DataObject::UserInteractionSignature;
    assert_eq!(put(&mut card, flag, &[0x01, 0x20]), OK);
    assert_eq!(status(&mut card, &sign), Status::SecurityRelatedIssue);
    assert_eq!(put(&mut card, flag, &[0x02, 0x20]), OK);
    assert_eq!(
        put(&mut card, flag, &[0x00, 0x20]),
        Status::ConditionsNotSatisfied
    );
}

fn signature_count(card: &mut EmulatedCard) -> u32 {
    let data = get(card, DataObject::SecuritySupportTemplate);
    SecuritySupport::parse(&data).unwrap().signature_count
}

#[test]
fn a_staged_signature_is_given_once_and_only_past_every_check() {
    let mut card = admin();
    let sign = Command::sign(&[0x33; 51]).unwrap();
    let signature = [0x5A; 256];
    card.stage_signature(&signature);
    // Every refusal is a status word with no data, and leaves the answer staged.
    let refused = |card: &mut EmulatedCard, command: &Command, expected| {
        assert_eq!(exchange(card, command), (Vec::new(), expected));
    };
    refused(&mut card, &sign, DENIED);
    verify(&mut card, Password::User, b"123456");
    refused(&mut card, &sign, DENIED);
    verify(&mut card, Password::UserSigning, b"123456");
    refused(&mut card, &sign, NOT_FOUND);
    import(&mut card, KeyRef::Signature, &rsa_key(Some(&N)));
    verify(&mut card, Password::UserSigning, b"123456");
    let long = Command::sign(&[0x33; 103]).unwrap();
    refused(&mut card, &long, BAD_DATA);
    let flag = DataObject::UserInteractionSignature;
    assert_eq!(put(&mut card, flag, &[0x01, 0x20]), OK);
    verify(&mut card, Password::UserSigning, b"123456");
    refused(&mut card, &sign, Status::SecurityRelatedIssue);
    assert_eq!(put(&mut card, flag, &[0x00, 0x20]), OK);
    assert_eq!(signature_count(&mut card), 0);

    verify(&mut card, Password::UserSigning, b"123456");
    assert_eq!(exchange(&mut card, &sign), (signature.to_vec(), OK));
    assert_eq!(signature_count(&mut card), 1);
    // One verification, one signature, also with an answer waiting.
    card.stage_signature(&[0x5B; 64]);
    refused(&mut card, &sign, DENIED);
    verify(&mut card, Password::UserSigning, b"123456");
    assert_eq!(exchange(&mut card, &sign), (vec![0x5B; 64], OK));
    // The staged answer served once.
    verify(&mut card, Password::UserSigning, b"123456");
    assert_eq!(refusal(&mut card, &sign), NeedsCryptography::Signature);
    assert_eq!(signature_count(&mut card), 2);
}

#[test]
fn the_pw_status_byte_lets_pw1_serve_for_several_signatures() {
    let mut card = admin();
    let sign = Command::sign(&[0x33; 32]).unwrap();
    import(&mut card, KeyRef::Signature, &rsa_key(Some(&N)));
    assert_eq!(put(&mut card, DataObject::PasswordStatus, &[0x01]), OK);
    verify(&mut card, Password::UserSigning, b"123456");
    for count in 1..=2 {
        card.stage_signature(&[count; 64]);
        assert_eq!(exchange(&mut card, &sign), (vec![count; 64], OK));
        assert_eq!(signature_count(&mut card), u32::from(count));
    }
    // A reset ends the verification all the same, and the staged answer waits.
    card.stage_signature(&[3; 64]);
    card.reset();
    assert_eq!(status(&mut card, &Command::select()), OK);
    assert_eq!(exchange(&mut card, &sign), (Vec::new(), DENIED));
    verify(&mut card, Password::UserSigning, b"123456");
    assert_eq!(exchange(&mut card, &sign), (vec![3; 64], OK));
    assert_eq!(signature_count(&mut card), 3);
}

#[test]
fn a_new_signature_key_starts_the_signature_counter_again() {
    let mut card = admin();
    let sign = Command::sign(&[0x33; 32]).unwrap();
    let sign_once = |card: &mut EmulatedCard| {
        card.stage_signature(&[0x5A; 64]);
        verify(card, Password::UserSigning, b"123456");
        assert_eq!(status(card, &sign), OK);
    };
    import(&mut card, KeyRef::Signature, &rsa_key(Some(&N)));
    sign_once(&mut card);
    // Other keys leave it, and so does a signature key that is not made.
    import(&mut card, KeyRef::Decryption, &rsa_key(Some(&N)));
    let generate = Command::generate_key(KeyRef::Signature);
    assert_eq!(
        refusal(&mut card, &generate),
        NeedsCryptography::KeyGeneration
    );
    assert_eq!(signature_count(&mut card), 1);
    assert_eq!(import(&mut card, KeyRef::Signature, &rsa_key(Some(&N))), OK);
    assert_eq!(signature_count(&mut card), 0);

    sign_once(&mut card);
    let public = PublicKey::Rsa {
        modulus: &N,
        exponent: &E,
    };
    card.stage_generated_key(KeyRef::Signature, public).unwrap();
    assert_eq!(status(&mut card, &generate), OK);
    assert_eq!(signature_count(&mut card), 0);
}

#[test]
fn a_staged_authentication_is_given_once_and_only_past_every_check() {
    let mut card = admin();
    let authenticate = Command::internal_authenticate(b"challenge").unwrap();
    let answer = [0x6C; 256];
    card.stage_authentication(&answer);
    let refused = |card: &mut EmulatedCard, expected| {
        assert_eq!(exchange(card, &authenticate), (Vec::new(), expected));
    };
    // PW1 for signing does not serve.
    verify(&mut card, Password::UserSigning, b"123456");
    refused(&mut card, DENIED);
    verify(&mut card, Password::User, b"123456");
    refused(&mut card, NOT_FOUND);
    // A decryption key for ECDH cannot authenticate.
    let ecdh = [&[0x12][..], &P256].concat();
    let object = DataObject::AlgorithmAttributesDecryption;
    assert_eq!(put(&mut card, object, &ecdh), OK);
    let private = PrivateKey::Ec {
        private: &[0x11; 32],
        public: None,
    };
    assert_eq!(import(&mut card, KeyRef::Decryption, &private), OK);
    let assign = Command::assign_key(
        AssignableOperation::InternalAuthenticate,
        KeyRef::Decryption,
    );
    assert_eq!(status(&mut card, &assign.unwrap()), OK);
    refused(&mut card, Status::ConditionsNotSatisfied);
    let assign = Command::assign_key(
        AssignableOperation::InternalAuthenticate,
        KeyRef::Authentication,
    );
    assert_eq!(status(&mut card, &assign.unwrap()), OK);
    import(&mut card, KeyRef::Authentication, &rsa_key(Some(&N)));
    let flag = DataObject::UserInteractionAuthentication;
    assert_eq!(put(&mut card, flag, &[0x01, 0x20]), OK);
    refused(&mut card, Status::SecurityRelatedIssue);
    assert_eq!(put(&mut card, flag, &[0x00, 0x20]), OK);

    // An answer for signing is another one.
    card.stage_signature(&[0x5A; 64]);
    assert_eq!(exchange(&mut card, &authenticate), (answer.to_vec(), OK));
    assert_eq!(
        refusal(&mut card, &authenticate),
        NeedsCryptography::Authentication
    );
    // PW1 stays for the next one, and authentication is no signature to count.
    card.stage_authentication(&[0x6D; 64]);
    assert_eq!(exchange(&mut card, &authenticate), (vec![0x6D; 64], OK));
    assert_eq!(signature_count(&mut card), 0);
}

#[test]
fn a_terminated_card_gives_no_staged_answer_and_activation_drops_it() {
    let mut card = admin();
    let sign = Command::sign(&[0x33; 32]).unwrap();
    let authenticate = Command::internal_authenticate(b"challenge").unwrap();
    let ready = |card: &mut EmulatedCard| {
        verify(card, Password::Admin, b"12345678");
        import(card, KeyRef::Signature, &rsa_key(Some(&N)));
        import(card, KeyRef::Authentication, &rsa_key(Some(&N)));
        verify(card, Password::UserSigning, b"123456");
        verify(card, Password::User, b"123456");
    };
    ready(&mut card);
    card.stage_signature(&[0x5A; 64]);
    assert_eq!(status(&mut card, &sign), OK);
    card.stage_signature(&[0x5A; 64]);
    card.stage_authentication(&[0x6C; 64]);
    verify(&mut card, Password::UserSigning, b"123456");
    assert_eq!(status(&mut card, &Command::terminate()), OK);
    for command in [&sign, &authenticate] {
        assert_eq!(
            exchange(&mut card, command),
            (Vec::new(), Status::ConditionsNotSatisfied)
        );
    }
    assert_eq!(status(&mut card, &Command::activate()), OK);
    assert_eq!(status(&mut card, &Command::select()), OK);
    assert_eq!(signature_count(&mut card), 0);
    ready(&mut card);
    assert_eq!(refusal(&mut card, &sign), NeedsCryptography::Signature);
    assert_eq!(
        refusal(&mut card, &authenticate),
        NeedsCryptography::Authentication
    );
}

#[test]
fn deciphering_and_authentication_follow_the_assigned_key() {
    let mut card = admin();
    let decipher = Command::decipher_rsa(&[0x44; 256]).unwrap();
    let authenticate = Command::internal_authenticate(b"challenge").unwrap();
    assert_eq!(status(&mut card, &decipher), DENIED);
    assert_eq!(status(&mut card, &authenticate), DENIED);
    import(&mut card, KeyRef::Decryption, &rsa_key(Some(&N)));
    verify(&mut card, Password::User, b"123456");
    assert_eq!(
        refusal(&mut card, &decipher),
        NeedsCryptography::Decipherment
    );
    assert_eq!(status(&mut card, &authenticate), NOT_FOUND);
    let assign = Command::assign_key(
        AssignableOperation::InternalAuthenticate,
        KeyRef::Decryption,
    );
    assert_eq!(status(&mut card, &assign.unwrap()), OK);
    assert_eq!(
        refusal(&mut card, &authenticate),
        NeedsCryptography::Authentication
    );
    let assign = Command::assign_key(AssignableOperation::Decipher, KeyRef::Authentication);
    assert_eq!(status(&mut card, &assign.unwrap()), OK);
    assert_eq!(status(&mut card, &decipher), NOT_FOUND);
    // A SELECT puts the keys back.
    status(&mut card, &Command::select());
    verify(&mut card, Password::User, b"123456");
    assert_eq!(
        refusal(&mut card, &decipher),
        NeedsCryptography::Decipherment
    );
    assert_eq!(status(&mut card, &authenticate), NOT_FOUND);
}

#[test]
fn aes_needs_a_key_and_whole_blocks() {
    let mut card = admin();
    let encipher = Command::encipher_aes(&[0x55; 16]).unwrap();
    let decipher = Command::decipher_aes(&[0x55; 32]).unwrap();
    verify(&mut card, Password::User, b"123456");
    assert_eq!(status(&mut card, &encipher), NOT_FOUND);
    assert_eq!(
        put_refused(&mut card, DataObject::AesKey, &[0x66; 15]),
        BAD_DATA
    );
    assert_eq!(put(&mut card, DataObject::AesKey, &[0x66; 16]), OK);
    assert_eq!(
        refusal(&mut card, &encipher),
        NeedsCryptography::Encipherment
    );
    assert_eq!(
        refusal(&mut card, &decipher),
        NeedsCryptography::Decipherment
    );
}

#[test]
fn get_challenge_is_not_an_instruction_of_this_card() {
    const UNKNOWN: Status = Status::InstructionNotSupported;
    let challenge = Command::get_challenge(NonZeroU16::new(8).unwrap());
    // Like any instruction the card does not have, before and after selection and as a link of a chain.
    let mut card = EmulatedCard::new();
    assert_eq!(status(&mut card, &challenge), UNKNOWN);
    let mut card = selected();
    assert_eq!(status(&mut card, &challenge), UNKNOWN);
    assert_eq!(raw(&mut card, &[0x10, 0x84, 0x00, 0x00]).1, UNKNOWN);
    // The refused link left no chain behind.
    assert_eq!(status(&mut card, &Command::select()), OK);
    // The card says so beforehand.
    let data = get(&mut card, DataObject::ApplicationRelatedData);
    let data = ApplicationRelatedData::parse(&data).unwrap();
    assert!(!data.capabilities.unwrap().get_challenge());
}

#[test]
fn termination_and_activation_reset_the_card() {
    let mut card = selected();
    assert_eq!(status(&mut card, &Command::terminate()), DENIED);
    // In the operational state ACTIVATE FILE changes nothing.
    verify(&mut card, Password::Admin, b"12345678");
    put(&mut card, DataObject::Name, b"Doe<<Jane");
    assert_eq!(status(&mut card, &Command::activate()), OK);
    assert_eq!(
        get(&mut card, DataObject::CardholderRelatedData)[..2],
        [0x5B, 0x09]
    );

    assert_eq!(status(&mut card, &Command::terminate()), OK);
    let read = Command::get_data(DataObject::ApplicationIdentifier).unwrap();
    assert_eq!(status(&mut card, &read), Status::ConditionsNotSatisfied);
    card.reset();
    assert_eq!(status(&mut card, &Command::select()), Status::Terminated);
    assert_eq!(status(&mut card, &Command::activate()), OK);
    assert_eq!(
        get(&mut card, DataObject::CardholderRelatedData)[..2],
        [0x5B, 0x00]
    );
}

#[test]
fn a_blocked_admin_password_leaves_termination_open() {
    let mut card = selected();
    for _ in 0..3 {
        verify(&mut card, Password::Admin, b"00000000");
    }
    assert_eq!(verify(&mut card, Password::Admin, b"12345678"), BLOCKED);
    assert_eq!(status(&mut card, &Command::terminate()), OK);
    assert_eq!(status(&mut card, &Command::activate()), OK);
    assert_eq!(verify(&mut card, Password::Admin, b"12345678"), OK);
}

#[test]
fn the_client_and_the_card_agree_on_the_announced_lengths() {
    let mut card = admin();
    let data = get(&mut card, DataObject::ApplicationRelatedData);
    let related = ApplicationRelatedData::parse(&data).unwrap();
    let limits = TransferLimits::from_card(&related).unwrap();
    for (object, max) in [
        (DataObject::Url, 255),
        (DataObject::LoginData, 255),
        (DataObject::CardholderCertificate, 2000),
        (DataObject::ResettingCode, 127),
    ] {
        for length in [max, max + 1] {
            let command = Command::put_data(object, &vec![b'x'; length]).unwrap();
            // The card takes the command as one, with extended length fields if it must.
            let bytes = command
                .encode(Encoding::Short)
                .unwrap_or_else(|_| command.encode(Encoding::Extended).unwrap());
            let (_, status) = raw(&mut card, &bytes);
            assert_eq!(command.frame(&limits).is_ok(), length == max, "{object:?}");
            assert_eq!(status == OK, length == max, "{object:?}");
        }
    }
    let challenge = Command::get_challenge(NonZeroU16::MIN);
    assert_eq!(
        challenge.frame(&limits),
        Err(FrameError::ChallengeTooLong { max: 0 })
    );
}

/// One link of a chain, or its last command, with a short data field.
fn link(class: u8, instruction: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let length = u8::try_from(data.len()).unwrap();
    [&[class, instruction, p1, p2, length], data].concat()
}

#[test]
fn a_chain_runs_at_its_last_command() {
    let mut card = admin();
    let data = get(&mut card, DataObject::ApplicationRelatedData);
    let related = ApplicationRelatedData::parse(&data).unwrap();
    let capabilities = related.historical().unwrap().unwrap().capabilities;
    // A terminal without extended length fields has to chain.
    let short = TransferLimits::new(capabilities, None);
    let certificate: Vec<u8> = (0..600u32).map(|i| i.to_le_bytes()[0]).collect();
    let write = Command::put_data(DataObject::CardholderCertificate, &certificate).unwrap();
    let chain = write.frame(&short).unwrap();
    assert_eq!(chain.len(), 3);
    let (last, links) = chain.split_last().unwrap();
    for bytes in links {
        assert_eq!(raw(&mut card, bytes), (Vec::new(), OK));
    }
    assert_eq!(raw(&mut card, last), (Vec::new(), OK));
    assert_eq!(
        get(&mut card, DataObject::CardholderCertificate),
        certificate
    );

    // A password split over two commands is one password.
    assert_eq!(raw(&mut card, &link(0x10, 0x20, 0x00, 0x82, b"123")).1, OK);
    assert_eq!(raw(&mut card, &link(0x00, 0x20, 0x00, 0x82, b"456")).1, OK);
    assert_eq!(password_status(&mut card).user_tries, 3);
}

#[test]
fn another_command_ends_a_chain_unfinished() {
    let mut card = admin();
    let start = link(0x10, 0xDA, 0x00, 0x5B, b"Doe<<");
    let end = link(0x00, 0xDA, 0x00, 0x5B, b"Jane");
    let name = |card: &mut EmulatedCard| get(card, DataObject::CardholderRelatedData);
    let empty = name(&mut card);
    for other in [
        // Another object, another instruction, and a further link of another object.
        link(0x00, 0xDA, 0x5F, 0x50, b"Jane"),
        link(0x00, 0xDB, 0x00, 0x5B, b"Jane"),
        link(0x10, 0xDA, 0x5F, 0x50, b"Jane"),
    ] {
        assert_eq!(raw(&mut card, &start).1, OK);
        assert_eq!(raw(&mut card, &other).1, Status::LastCommandOfChainExpected);
        assert_eq!(name(&mut card), empty);
        assert_eq!(get(&mut card, DataObject::Url), b"");
    }
    // What was dropped does not come back.
    assert_eq!(raw(&mut card, &end).1, OK);
    assert!(name(&mut card).windows(6).any(|w| w == b"\x5B\x04Jane"));

    // A command that cannot be taken apart, and a reset, drop the chain too.
    assert_eq!(raw(&mut card, &start).1, OK);
    assert_eq!(raw(&mut card, &[0x00, 0xDA]).1, Status::WrongLength);
    assert_eq!(raw(&mut card, &end).1, OK);
    assert!(name(&mut card).windows(6).any(|w| w == b"\x5B\x04Jane"));
    assert_eq!(raw(&mut card, &start).1, OK);
    card.reset();
    status(&mut card, &Command::select());
    verify(&mut card, Password::Admin, b"12345678");
    assert_eq!(raw(&mut card, &end).1, OK);
    assert!(name(&mut card).windows(6).any(|w| w == b"\x5B\x04Jane"));
}

#[test]
fn a_link_is_refused_where_the_command_would_be() {
    let mut card = EmulatedCard::new();
    let start = link(0x10, 0xDA, 0x00, 0x5B, b"Doe<<");
    assert_eq!(raw(&mut card, &start).1, Status::ConditionsNotSatisfied);
    status(&mut card, &Command::select());
    let unknown = link(0x10, 0xFF, 0x00, 0x00, b"x");
    assert_eq!(raw(&mut card, &unknown).1, Status::InstructionNotSupported);
    for class in [0x0C, 0x1C] {
        let secured = link(class, 0xDA, 0x00, 0x5B, b"x");
        assert_eq!(
            raw(&mut card, &secured).1,
            Status::SecureMessagingNotSupported
        );
    }

    // The joined data is no longer than an extended length field can say.
    let mut part = vec![0x10, 0xDA, 0x00, 0x5B, 0x00, 0x07, 0xD0];
    part.resize(part.len() + 2000, 0);
    for _ in 0..32 {
        assert_eq!(raw(&mut card, &part).1, OK);
    }
    assert_eq!(raw(&mut card, &part).1, Status::WrongLength);
}

/// A PIN block of format 2 for a made-up PIN.
fn block(digits: &str) -> [u8; 8] {
    let mut nibbles = vec![0x2, u8::try_from(digits.len()).unwrap()];
    nibbles.extend(digits.bytes().map(|digit| digit - b'0'));
    nibbles.resize(16, 0xF);
    std::array::from_fn(|i| nibbles[2 * i] << 4 | nibbles[2 * i + 1])
}

/// The value of `C4` that only changes the format bits.
const BLOCKS: [u8; 4] = [0x00, 0xFF, 0x7F, 0xFF];

#[test]
fn pin_blocks_of_format_2_are_checked_and_compared_by_their_digits() {
    let mut card = admin();
    assert_eq!(put(&mut card, DataObject::PasswordStatus, &BLOCKS), OK);
    let status_bytes = password_status(&mut card);
    assert_eq!(status_bytes.user_format, PasswordFormat::PinBlock2);
    assert_eq!(status_bytes.admin_format, PasswordFormat::PinBlock2);
    assert_eq!(status_bytes.user_max_length, 127);
    assert_eq!(status_bytes.resetting_code_max_length, 127);

    // The default passwords are digits, so their blocks verify.
    assert_eq!(
        block("123456"),
        [0x26, 0x12, 0x34, 0x56, 0xFF, 0xFF, 0xFF, 0xFF]
    );
    assert_eq!(verify(&mut card, Password::User, &block("123456")), OK);
    assert_eq!(verify(&mut card, Password::Admin, &block("12345678")), OK);

    // What is not a block costs no try; other digits do.
    let good = block("123456");
    let with = |at: usize, byte: u8| {
        let mut bad = good;
        bad[at] = byte;
        bad.to_vec()
    };
    for bad in [
        b"123456".to_vec(),
        b"12345678".to_vec(),
        with(0, 0x16),
        with(0, 0x23),
        with(0, 0x2D),
        with(1, 0x1A),
        with(4, 0x0F),
        with(7, 0xFE),
        // Well formed but for a number of digits outside 4 to 12.
        block("123").to_vec(),
        block("1234567890123").to_vec(),
        [&good[..], &[0xFF]].concat(),
    ] {
        assert_eq!(
            verify(&mut card, Password::User, &bad),
            BAD_DATA,
            "{bad:02X?}"
        );
        let asked = Command::password_status(Password::User);
        assert_eq!(
            status(&mut card, &asked),
            Status::NotVerified { retries: 3 }
        );
    }
    assert_eq!(verify(&mut card, Password::User, &block("654321")), DENIED);
    assert_eq!(password_status(&mut card).user_tries, 2);
    // Too few digits for this password, but a block: a wrong password like any other.
    assert_eq!(verify(&mut card, Password::User, &block("1234")), DENIED);
    assert_eq!(password_status(&mut card).user_tries, 1);
    assert_eq!(verify(&mut card, Password::User, &good), OK);
}

#[test]
fn passwords_change_and_unblock_in_pin_blocks() {
    let mut card = admin();
    assert_eq!(put(&mut card, DataObject::PasswordStatus, &BLOCKS), OK);
    let change = |which, old: &str, new: &str| {
        Command::change_password(which, &block(old), &block(new)).unwrap()
    };
    let user = ChangeablePassword::User;
    assert_eq!(
        status(&mut card, &change(user, "123456", "24680")),
        BAD_DATA
    );
    assert_eq!(status(&mut card, &change(user, "999999", "246802")), DENIED);
    assert_eq!(password_status(&mut card).user_tries, 2);
    assert_eq!(status(&mut card, &change(user, "123456", "246802")), OK);
    assert_eq!(verify(&mut card, Password::User, &block("246802")), OK);
    let admin_password = ChangeablePassword::Admin;
    let short = change(admin_password, "12345678", "1357913");
    assert_eq!(status(&mut card, &short), BAD_DATA);
    let longest = change(admin_password, "12345678", "135791357913");
    assert_eq!(status(&mut card, &longest), OK);
    assert_eq!(
        verify(&mut card, Password::Admin, &block("135791357913")),
        OK
    );

    // The resetting code is written as a block and has at least 8 digits.
    let code = DataObject::ResettingCode;
    assert_eq!(put(&mut card, code, &block("7777777")), BAD_DATA);
    assert_eq!(put(&mut card, code, b"77777777"), BAD_DATA);
    assert_eq!(put(&mut card, code, &block("77777777")), OK);
    let reset = |code: &str, new: &str| {
        Command::reset_retry_counter_with_code(&block(code), &block(new)).unwrap()
    };
    assert_eq!(status(&mut card, &reset("88888888", "112233")), DENIED);
    assert_eq!(password_status(&mut card).resetting_code_tries, 2);
    assert_eq!(status(&mut card, &reset("77777777", "11223")), BAD_DATA);
    assert_eq!(status(&mut card, &reset("77777777", "112233")), OK);
    assert_eq!(verify(&mut card, Password::User, &block("112233")), OK);
    let by_admin = Command::reset_retry_counter_as_admin(&block("445566")).unwrap();
    assert_eq!(status(&mut card, &by_admin), OK);
    assert_eq!(verify(&mut card, Password::User, &block("445566")), OK);
    assert_eq!(put(&mut card, code, b""), OK);
    assert_eq!(password_status(&mut card).resetting_code_tries, 0);
}

#[test]
fn the_pin_format_is_one_for_all_passwords() {
    let mut card = admin();
    let object = DataObject::PasswordStatus;
    for refused in [
        // One password in blocks and the other not, and a changed maximum length.
        [0x00, 0xFF, 0x7F, 0x7F],
        [0x00, 0x7F, 0x7F, 0xFF],
        [0x00, 0x88, 0x7F, 0xFF],
        [0x00, 0xFF, 0x7F, 0x88],
        [0x00, 0xFF, 0xFF, 0xFF],
    ] {
        assert_eq!(put(&mut card, object, &refused), BAD_DATA, "{refused:02X?}");
    }
    assert_eq!(put(&mut card, object, &BLOCKS), OK);
    // The one-byte form leaves the format alone.
    assert_eq!(put(&mut card, object, &[0x01]), OK);
    let written = password_status(&mut card);
    assert_eq!(written.user_format, PasswordFormat::PinBlock2);
    assert!(written.signing_password_stays_verified);

    // The client, told the format, will not send characters.
    let data = get(&mut card, DataObject::ApplicationRelatedData);
    let related = ApplicationRelatedData::parse(&data).unwrap();
    let limits = TransferLimits::from_card(&related).unwrap();
    let characters = Command::verify(Password::User, b"123456").unwrap();
    assert!(matches!(
        characters.frame(&limits),
        Err(FrameError::PinBlockLength(_))
    ));

    // Back to characters, the same digits verify.
    assert_eq!(put(&mut card, object, &[0x00, 0x7F, 0x7F, 0x7F]), OK);
    assert_eq!(verify(&mut card, Password::User, b"123456"), OK);

    // Termination and activation bring back the format of a new card.
    assert_eq!(put(&mut card, object, &BLOCKS), OK);
    assert_eq!(status(&mut card, &Command::terminate()), OK);
    assert_eq!(status(&mut card, &Command::activate()), OK);
    assert_eq!(
        password_status(&mut card).user_format,
        PasswordFormat::Utf8OrDerived
    );
}

#[test]
fn ef_atr_info_is_read_without_selection() {
    let mut card = EmulatedCard::new();
    let expected = [
        0x7F, 0x66, 0x08, 0x02, 0x02, 0x08, 0x00, 0x02, 0x02, 0x08, 0x00, // 7F66
        0x7F, 0x74, 0x03, 0x81, 0x01, 0x20, // 7F74
    ];
    let information = Command::get_file_data(ElementaryFile::AtrInfo);
    assert_eq!(exchange(&mut card, &information), (expected.to_vec(), OK));
    // Reading it selects nothing.
    let read = Command::get_data(DataObject::ApplicationIdentifier).unwrap();
    assert_eq!(status(&mut card, &read), Status::ConditionsNotSatisfied);
    status(&mut card, &Command::select());
    assert_eq!(exchange(&mut card, &information), (expected.to_vec(), OK));

    // EF.DIR, which the card does not have.
    let directory = Command::get_file_data(ElementaryFile::Directory);
    assert_eq!(status(&mut card, &directory), Status::FileNotFound);

    for (bytes, refused) in [
        // An application data object, then other data than the empty tag list.
        (
            &[0x00, 0xCB, 0x00, 0x4F, 0x02, 0x5C, 0x00, 0x00][..],
            Status::FileNotFound,
        ),
        (&[0x00, 0xCB, 0x2F, 0x01, 0x00], BAD_DATA),
        (
            &[0x00, 0xCB, 0x2F, 0x01, 0x03, 0x5C, 0x01, 0x4F, 0x00],
            BAD_DATA,
        ),
    ] {
        assert_eq!(raw(&mut card, bytes).1, refused, "{bytes:02X?}");
    }

    verify(&mut card, Password::Admin, b"12345678");
    status(&mut card, &Command::terminate());
    assert_eq!(
        status(&mut card, &information),
        Status::ConditionsNotSatisfied
    );
}
