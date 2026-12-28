//! Command and answer framing against the layouts read from the card specification 3.4.1 (`docs/sources.md`). All
//! passwords, keys and inputs here are made up.

use std::num::NonZeroU16;

use gpgkit::{
    AlgorithmAttributes, ApplicationRelatedData, AssignableOperation, CardCapabilities,
    ChangeablePassword, Command, Crt, DataObject, EcUse, ElementaryFile, Encoding,
    ExtendedCapabilities, ExtendedLength, FrameError, KeyRef, Occurrence, ParseError, Password,
    PasswordFormat, PasswordKind, PasswordStatus, PrivateKey, Response, RsaImportFormat,
    SecureMessagingAlgorithm, Status, TransferLimits,
};

/// Attributes of an algorithm the specification does not describe: no part of a key is checked against them.
const UNCHECKED: AlgorithmAttributes<'static> = AlgorithmAttributes::Other {
    id: 0x16,
    rest: &[],
};

/// A value of a length PUT DATA takes for this object.
fn value_for(object: DataObject) -> Vec<u8> {
    use DataObject as D;
    let length = match object {
        D::LanguagePreferences
        | D::UserInteractionSignature
        | D::UserInteractionDecryption
        | D::UserInteractionAuthentication => 2,
        D::FingerprintSignature
        | D::FingerprintDecryption
        | D::FingerprintAuthentication
        | D::CaFingerprint1
        | D::CaFingerprint2
        | D::CaFingerprint3 => 20,
        D::GenerationTimeSignature
        | D::GenerationTimeDecryption
        | D::GenerationTimeAuthentication => 4,
        D::SecureMessagingEncryptionKey | D::SecureMessagingMacKey | D::AesKey => 16,
        D::ResettingCode => 8,
        _ => 1,
    };
    match object {
        D::Kdf => vec![0x81, 0x01, 0x00],
        D::SecureMessagingKeys => vec![0xD1, 0x00, 0xD2, 0x00],
        _ => vec![0x31; length],
    }
}

fn short(command: &Command) -> Vec<u8> {
    command
        .encode(Encoding::Short)
        .expect("fits the short form")
}

fn framed(header: [u8; 4], tail: &[u8]) -> Vec<u8> {
    [header.as_slice(), tail].concat()
}

#[test]
fn selection_and_data_objects_are_framed() {
    assert_eq!(
        short(&Command::select()),
        [
            0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x00
        ]
    );
    let third = Command::select_data(DataObject::CardholderCertificate, Occurrence::Third);
    assert_eq!(
        short(&third.unwrap()),
        [
            0x00, 0xA5, 0x02, 0x04, 0x06, 0x60, 0x04, 0x5C, 0x02, 0x7F, 0x21, 0x00
        ]
    );
    let one_byte_tag = Command::select_data(DataObject::LoginData, Occurrence::First).unwrap();
    assert_eq!(
        short(&one_byte_tag),
        [
            0x00, 0xA5, 0x00, 0x04, 0x05, 0x60, 0x03, 0x5C, 0x01, 0x5E, 0x00
        ]
    );
    assert_eq!(
        Command::select_data(DataObject::LoginData, Occurrence::Second),
        Err(FrameError::Occurrence)
    );
    assert_eq!(
        short(&Command::get_data(DataObject::Url).unwrap()),
        [0x00, 0xCA, 0x5F, 0x50, 0x00]
    );
    assert_eq!(
        short(&Command::get_data(DataObject::ApplicationRelatedData).unwrap()),
        [0x00, 0xCA, 0x00, 0x6E, 0x00]
    );
    for (file, low) in [
        (ElementaryFile::Directory, 0x00),
        (ElementaryFile::AtrInfo, 0x01),
    ] {
        let read = Command::get_file_data(file);
        assert_eq!(
            short(&read),
            [0x00, 0xCB, 0x2F, low, 0x02, 0x5C, 0x00, 0x00]
        );
        assert!(!read.consumes_retry() && !read.destroys_key());
    }
    assert_eq!(
        short(&Command::get_next_certificate()),
        [0x00, 0xCC, 0x7F, 0x21, 0x00]
    );
    assert_eq!(
        short(&Command::put_data(DataObject::Name, b"A<<B").unwrap()),
        framed([0x00, 0xDA, 0x00, 0x5B], b"\x04A<<B")
    );
    assert_eq!(
        short(&Command::put_data(DataObject::Url, &[]).unwrap()),
        [0x00, 0xDA, 0x5F, 0x50]
    );
}

#[test]
fn get_and_put_reach_exactly_the_listed_objects() {
    let read: [u16; 22] = [
        0x004F, 0x005E, 0x0065, 0x006E, 0x007A, 0x00C4, 0x00D6, 0x00D7, 0x00D8, 0x00DE, 0x00F9,
        0x00FA, 0x00FB, 0x0101, 0x0102, 0x0103, 0x0104, 0x5F50, 0x5F52, 0x7F21, 0x7F66, 0x7F74,
    ];
    let written: [u16; 33] = [
        0x005B, 0x005E, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB,
        0x00CC, 0x00CE, 0x00CF, 0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D5, 0x00D6, 0x00D7, 0x00D8,
        0x00F4, 0x00F9, 0x00FB, 0x0101, 0x0102, 0x0103, 0x0104, 0x5F2D, 0x5F35, 0x5F50, 0x7F21,
    ];
    let objects: Vec<DataObject> = (0..=u16::MAX).filter_map(DataObject::from_tag).collect();
    let gets: Vec<u16> = objects
        .iter()
        .filter(|&&object| Command::get_data(object).is_ok())
        .map(|object| object.tag())
        .collect();
    assert_eq!(gets, read);
    let puts: Vec<u16> = objects
        .iter()
        .filter(|&&object| Command::put_data(object, &value_for(object)).is_ok())
        .map(|object| object.tag())
        .collect();
    assert_eq!(puts, written);
    assert_eq!(
        Command::get_data(DataObject::Name),
        Err(FrameError::NotReadable(DataObject::Name))
    );
    assert_eq!(
        Command::put_data(DataObject::ExtendedHeaderList, &[1]),
        Err(FrameError::NotWritable(DataObject::ExtendedHeaderList))
    );
}

#[test]
fn password_commands_are_framed() {
    let verify = Command::verify(Password::User, b"123456").unwrap();
    assert_eq!(
        short(&verify),
        framed([0x00, 0x20, 0x00, 0x82], b"\x06123456")
    );
    assert_eq!(
        short(&Command::password_status(Password::UserSigning)),
        [0x00, 0x20, 0x00, 0x81]
    );
    assert_eq!(
        short(&Command::reset_verification(Password::Admin)),
        [0x00, 0x20, 0xFF, 0x83]
    );
    let change = Command::change_password(ChangeablePassword::Admin, b"ab", b"cd").unwrap();
    assert_eq!(
        short(&change),
        framed([0x00, 0x24, 0x00, 0x83], b"\x04abcd")
    );
    let change = Command::change_password(ChangeablePassword::User, b"ab", b"cd").unwrap();
    assert_eq!(
        short(&change),
        framed([0x00, 0x24, 0x00, 0x81], b"\x04abcd")
    );
    let with_code = Command::reset_retry_counter_with_code(b"code", b"new").unwrap();
    assert_eq!(
        short(&with_code),
        framed([0x00, 0x2C, 0x00, 0x81], b"\x07codenew")
    );
    let as_admin = Command::reset_retry_counter_as_admin(b"new").unwrap();
    assert_eq!(
        short(&as_admin),
        framed([0x00, 0x2C, 0x02, 0x81], b"\x03new")
    );

    let empty = Err(FrameError::Empty);
    assert_eq!(Command::verify(Password::Admin, b""), empty);
    assert_eq!(
        Command::change_password(ChangeablePassword::User, b"", b"new"),
        empty
    );
    assert_eq!(
        Command::change_password(ChangeablePassword::User, b"old", b""),
        empty
    );
    assert_eq!(Command::reset_retry_counter_with_code(b"", b"new"), empty);
    assert_eq!(Command::reset_retry_counter_as_admin(b""), empty);
}

#[test]
fn key_operations_are_framed() {
    assert_eq!(
        short(&Command::generate_key(KeyRef::Signature)),
        [0x00, 0x47, 0x80, 0x00, 0x02, 0xB6, 0x00, 0x00]
    );
    assert_eq!(
        short(&Command::read_public_key(KeyRef::Decryption)),
        [0x00, 0x47, 0x81, 0x00, 0x02, 0xB8, 0x00, 0x00]
    );
    assert_eq!(
        short(&Command::sign(&[0xAA, 0xBB]).unwrap()),
        [0x00, 0x2A, 0x9E, 0x9A, 0x02, 0xAA, 0xBB, 0x00]
    );
    assert_eq!(
        short(&Command::decipher_rsa(&[0xAA]).unwrap()),
        [0x00, 0x2A, 0x80, 0x86, 0x02, 0x00, 0xAA, 0x00]
    );
    let block = [0x11; 16];
    assert_eq!(
        short(&Command::decipher_aes(&block).unwrap()),
        [&[0x00, 0x2A, 0x80, 0x86, 0x11, 0x02], &block[..], &[0x00]].concat()
    );
    assert_eq!(
        short(&Command::encipher_aes(&block).unwrap()),
        [&[0x00, 0x2A, 0x86, 0x80, 0x10], &block[..], &[0x00]].concat()
    );
    assert_eq!(
        short(&Command::ecdh(&[0x04, 0x01, 0x02]).unwrap()),
        [
            0x00, 0x2A, 0x80, 0x86, 0x0A, 0xA6, 0x08, 0x7F, 0x49, 0x05, 0x86, 0x03, 0x04, 0x01,
            0x02, 0x00
        ]
    );
    assert_eq!(
        short(&Command::internal_authenticate(&[0xAA]).unwrap()),
        [0x00, 0x88, 0x00, 0x00, 0x01, 0xAA, 0x00]
    );
    let assign = Command::assign_key(
        AssignableOperation::InternalAuthenticate,
        KeyRef::Decryption,
    );
    assert_eq!(
        short(&assign.unwrap()),
        [0x00, 0x22, 0x41, 0xA4, 0x03, 0x83, 0x01, 0x02]
    );
    let assign = Command::assign_key(AssignableOperation::Decipher, KeyRef::Authentication);
    assert_eq!(
        short(&assign.unwrap()),
        [0x00, 0x22, 0x41, 0xB8, 0x03, 0x83, 0x01, 0x03]
    );
    assert_eq!(
        Command::assign_key(AssignableOperation::Decipher, KeyRef::Signature),
        Err(FrameError::NotAssignable)
    );
    assert_eq!(short(&Command::get_response(0x10)), [0, 0xC0, 0, 0, 0x10]);
    assert_eq!(short(&Command::get_response(0)), [0, 0xC0, 0, 0, 0]);
    let eight = NonZeroU16::new(8).unwrap();
    assert_eq!(short(&Command::get_challenge(eight)), [0, 0x84, 0, 0, 8]);
    assert_eq!(short(&Command::terminate()), [0, 0xE6, 0, 0]);
    assert_eq!(short(&Command::activate()), [0, 0x44, 0, 0]);

    assert_eq!(Command::sign(&[]), Err(FrameError::Empty));
    assert_eq!(Command::decipher_rsa(&[]), Err(FrameError::Empty));
    assert_eq!(Command::ecdh(&[]), Err(FrameError::Empty));
    assert_eq!(Command::internal_authenticate(&[]), Err(FrameError::Empty));
    assert_eq!(Command::encipher_aes(&[]), Err(FrameError::Empty));
    assert_eq!(
        Command::encipher_aes(&[0; 15]),
        Err(FrameError::BlockLength)
    );
    assert_eq!(
        Command::decipher_aes(&[0; 17]),
        Err(FrameError::BlockLength)
    );
}

#[test]
fn a_private_key_goes_in_an_extended_header_list() {
    let rsa = PrivateKey::Rsa {
        e: &[0x01, 0x00, 0x01],
        p: &[0x02],
        q: &[0x03],
        crt: Some(Crt {
            pq: &[0x04],
            dp1: &[0x05],
            dq1: &[0x06],
        }),
        modulus: Some(&[0x07]),
    };
    let expected = [
        0x00, 0xDB, 0x3F, 0xFF, 0x21, // header and Lc
        0x4D, 0x1F, 0xB6, 0x00, // list and key template
        0x7F, 0x48, 0x0E, 0x91, 0x03, 0x92, 0x01, 0x93, 0x01, 0x94, 0x01, 0x95, 0x01, 0x96, 0x01,
        0x97, 0x01, // tags and lengths
        0x5F, 0x48, 0x09, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // values
    ];
    let command = Command::import_key(KeyRef::Signature, &rsa, &UNCHECKED).unwrap();
    assert_eq!(short(&command), expected);

    let ec = PrivateKey::Ec {
        private: &[0x0A, 0x0B],
        public: Some(&[0x04]),
    };
    let command = Command::import_key(KeyRef::Authentication, &ec, &UNCHECKED).unwrap();
    assert_eq!(
        short(&command),
        [
            0x00, 0xDB, 0x3F, 0xFF, 0x11, 0x4D, 0x0F, 0xA4, 0x00, 0x7F, 0x48, 0x04, 0x92, 0x02,
            0x99, 0x01, 0x5F, 0x48, 0x03, 0x0A, 0x0B, 0x04
        ]
    );
    let empty = PrivateKey::Ec {
        private: &[],
        public: None,
    };
    assert_eq!(
        Command::import_key(KeyRef::Decryption, &empty, &UNCHECKED),
        Err(FrameError::Empty)
    );
}

#[test]
fn object_lengths_grow_with_the_value() {
    // The private key template of an elliptic curve key: its own length field and those of the enclosing objects.
    for (length, field) in [
        (0x7F, vec![0x7F]),
        (0x80, vec![0x81, 0x80]),
        (0xFF, vec![0x81, 0xFF]),
        (0x100, vec![0x82, 0x01, 0x00]),
    ] {
        let private = vec![0x5A; length];
        let key = PrivateKey::Ec {
            private: &private,
            public: None,
        };
        let bytes = Command::import_key(KeyRef::Signature, &key, &UNCHECKED)
            .unwrap()
            .encode(Encoding::Extended)
            .unwrap();
        let values = [&[0x5F, 0x48], field.as_slice(), &private].concat();
        assert!(bytes.ends_with(&values), "{length}");
    }
}

#[test]
fn short_and_extended_lengths() {
    let fits = Command::put_data(DataObject::LoginData, &[7; 255]).unwrap();
    assert_eq!(short(&fits)[4], 0xFF);
    let long = Command::put_data(DataObject::LoginData, &[7; 256]).unwrap();
    assert_eq!(long.encode(Encoding::Short), Err(FrameError::TooLong));
    let bytes = long.encode(Encoding::Extended).unwrap();
    assert_eq!(bytes[..7], [0x00, 0xDA, 0x00, 0x5E, 0x00, 0x01, 0x00]);
    assert_eq!(bytes.len(), 7 + 256);

    let huge = Command::put_data(DataObject::LoginData, &vec![7; 0x1_0000]).unwrap();
    assert_eq!(huge.encode(Encoding::Extended), Err(FrameError::TooLong));

    let read = Command::get_data(DataObject::CardholderCertificate).unwrap();
    assert_eq!(
        read.encode(Encoding::Extended).unwrap(),
        [0x00, 0xCA, 0x7F, 0x21, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        Command::generate_key(KeyRef::Signature)
            .encode(Encoding::Extended)
            .unwrap(),
        [
            0x00, 0x47, 0x80, 0x00, 0x00, 0x00, 0x02, 0xB6, 0x00, 0x00, 0x00
        ]
    );
    let many = Command::get_challenge(NonZeroU16::new(0x0100).unwrap());
    assert_eq!(many.encode(Encoding::Short), Err(FrameError::TooLong));
    assert_eq!(
        many.encode(Encoding::Extended).unwrap(),
        [0x00, 0x84, 0x00, 0x00, 0x00, 0x01, 0x00]
    );
    assert_eq!(
        Command::terminate().encode(Encoding::Extended).unwrap(),
        [0x00, 0xE6, 0x00, 0x00]
    );
}

#[test]
fn commands_that_consume_a_retry_or_destroy_a_key_are_marked() {
    let key = PrivateKey::Ec {
        private: &[1],
        public: None,
    };
    let mut retry = vec![
        Command::change_password(ChangeablePassword::User, b"a", b"b").unwrap(),
        Command::reset_retry_counter_with_code(b"a", b"b").unwrap(),
    ];
    for password in [Password::UserSigning, Password::User, Password::Admin] {
        retry.push(Command::verify(password, b"a").unwrap());
    }
    for command in &retry {
        assert!(command.consumes_retry(), "{command:?}");
        assert!(!command.destroys_key(), "{command:?}");
    }

    let mut destroying = vec![
        Command::generate_key(KeyRef::Signature),
        Command::import_key(KeyRef::Signature, &key, &UNCHECKED).unwrap(),
        Command::terminate(),
        Command::activate(),
    ];
    let key_objects = [
        DataObject::AlgorithmAttributesSignature,
        DataObject::AlgorithmAttributesDecryption,
        DataObject::AlgorithmAttributesAuthentication,
        DataObject::SecureMessagingEncryptionKey,
        DataObject::SecureMessagingMacKey,
        DataObject::SecureMessagingKeys,
        DataObject::AesKey,
    ];
    for object in key_objects {
        destroying.push(Command::put_data(object, &[]).unwrap());
    }
    for command in &destroying {
        assert!(command.destroys_key(), "{command:?}");
        assert!(!command.consumes_retry(), "{command:?}");
    }

    let mut harmless = vec![
        Command::select(),
        Command::select_data(DataObject::Url, Occurrence::First).unwrap(),
        Command::get_data(DataObject::Url).unwrap(),
        Command::get_next_certificate(),
        Command::password_status(Password::User),
        Command::reset_verification(Password::User),
        Command::reset_retry_counter_as_admin(b"a").unwrap(),
        Command::read_public_key(KeyRef::Signature),
        Command::sign(&[1]).unwrap(),
        Command::decipher_rsa(&[1]).unwrap(),
        Command::decipher_aes(&[1; 16]).unwrap(),
        Command::ecdh(&[1]).unwrap(),
        Command::encipher_aes(&[1; 16]).unwrap(),
        Command::internal_authenticate(&[1]).unwrap(),
        Command::assign_key(AssignableOperation::Decipher, KeyRef::Decryption).unwrap(),
        Command::get_response(0),
        Command::get_challenge(NonZeroU16::MIN),
    ];
    for object in (0..=u16::MAX).filter_map(DataObject::from_tag) {
        if !key_objects.contains(&object) {
            harmless.extend(Command::put_data(object, &value_for(object)).ok());
        }
    }
    for command in &harmless {
        assert!(!command.consumes_retry(), "{command:?}");
        assert!(!command.destroys_key(), "{command:?}");
    }
}

#[test]
fn debug_output_shows_no_data() {
    // 0xEE is 238, which no header field below is.
    let secret = [0xEE; 16];
    let key = PrivateKey::Rsa {
        e: &secret,
        p: &secret,
        q: &secret,
        crt: Some(Crt {
            pq: &secret,
            dp1: &secret,
            dq1: &secret,
        }),
        modulus: None,
    };
    let answer = [&secret[..], &[0x90, 0x00]].concat();
    let shown = [
        format!("{:?}", Command::verify(Password::Admin, &secret).unwrap()),
        format!(
            "{:#?}",
            Command::import_key(KeyRef::Signature, &key, &UNCHECKED).unwrap()
        ),
        format!("{key:?}"),
        format!("{:?}", Response::parse(&answer).unwrap()),
    ];
    // Exact text, since a leaked length is a number no list of banned words would catch.
    assert_eq!(
        shown[0],
        "Command { instruction: Verify, p1: 00, p2: 83, .. }"
    );
    assert_eq!(shown[3], "Response { status: Success, .. }");
    for text in shown {
        for leak in ["238", "0xEE", "0xee", "EE,", "data", "len"] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
    }
}

#[test]
fn answers_split_into_data_and_status() {
    let answer = Response::parse(&[1, 2, 0x90, 0x00]).unwrap();
    assert_eq!(answer.data, [1, 2]);
    assert_eq!(answer.status, Status::Success);
    assert_eq!(answer.follow_up(), None);

    let partial = Response::parse(&[1, 0x61, 0x20]).unwrap();
    assert_eq!(partial.status, Status::MoreData(0x20));
    assert_eq!(partial.follow_up(), Some(Command::get_response(0x20)));

    let bare = Response::parse(&[0x63, 0xC2]).unwrap();
    assert_eq!(bare.data, []);
    assert_eq!(bare.status, Status::NotVerified { retries: 2 });

    assert_eq!(Response::parse(&[0x90]), Err(FrameError::ShortResponse));
    assert_eq!(Response::parse(&[]), Err(FrameError::ShortResponse));
}

/// Card capabilities with the chaining bit, the extended length bit, both or neither.
fn limits(chaining: bool, extended: bool, max_command: Option<u16>) -> TransferLimits {
    let third = (u8::from(chaining) << 7) | (u8::from(extended) << 6);
    TransferLimits::new(
        Some(CardCapabilities([0, 0, third])),
        max_command.map(|max_command| ExtendedLength {
            max_command,
            max_response: 0x0800,
        }),
    )
}

fn counting(length: usize) -> Vec<u8> {
    (0..=250).cycle().take(length).collect()
}

#[test]
fn long_data_is_chained() {
    let cryptogram = counting(256);
    let command = Command::decipher_rsa(&cryptogram).unwrap();
    let whole = [&[0x00], &cryptogram[..]].concat();
    let chain = command.frame(&limits(true, false, None)).unwrap();
    assert_eq!(
        chain,
        [
            [&[0x10, 0x2A, 0x80, 0x86, 0xFF], &whole[..255]].concat(),
            [&[0x00, 0x2A, 0x80, 0x86, 0x02], &whole[255..], &[0x00]].concat(),
        ]
    );

    // A card's maximum counts the whole command, and only the last one asks for an answer.
    let command = Command::internal_authenticate(&counting(10)).unwrap();
    assert_eq!(
        command.frame(&limits(true, false, Some(9))).unwrap(),
        [
            vec![0x10, 0x88, 0, 0, 4, 0, 1, 2, 3],
            vec![0x10, 0x88, 0, 0, 4, 4, 5, 6, 7],
            vec![0x00, 0x88, 0, 0, 2, 8, 9, 0x00],
        ]
    );
    // Data that would fill the last command without its expected length keeps a byte for one more.
    let command = Command::internal_authenticate(&counting(8)).unwrap();
    assert_eq!(
        command.frame(&limits(true, false, Some(9))).unwrap(),
        [
            vec![0x10, 0x88, 0, 0, 4, 0, 1, 2, 3],
            vec![0x10, 0x88, 0, 0, 3, 4, 5, 6],
            vec![0x00, 0x88, 0, 0, 1, 7, 0x00],
        ]
    );
    // Without an expected length the last command is as long as the others.
    let command = Command::put_data(DataObject::LoginData, &counting(8)).unwrap();
    assert_eq!(
        command.frame(&limits(true, false, Some(9))).unwrap(),
        [
            vec![0x10, 0xDA, 0x00, 0x5E, 4, 0, 1, 2, 3],
            vec![0x00, 0xDA, 0x00, 0x5E, 4, 4, 5, 6, 7],
        ]
    );

    assert_eq!(
        command.frame(&limits(true, false, Some(5))),
        Err(FrameError::TooLong)
    );
}

#[test]
fn extended_length_is_used_only_as_the_card_reports_it() {
    let long = Command::put_data(DataObject::LoginData, &counting(600)).unwrap();
    let extended = long.encode(Encoding::Extended).unwrap();
    assert_eq!(
        long.frame(&limits(true, true, Some(607))),
        Ok(vec![extended])
    );

    let chain = long.frame(&limits(true, true, Some(400))).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0][..7], [0x10, 0xDA, 0x00, 0x5E, 0x00, 0x01, 0x89]);
    assert_eq!(chain[0].len(), 400);
    assert_eq!(chain[1][..7], [0x00, 0xDA, 0x00, 0x5E, 0x00, 0x00, 0xCF]);
    assert_eq!(chain[1].len(), 7 + 207);
    assert_eq!(
        long.frame(&limits(false, true, Some(606))),
        Err(FrameError::TooLong)
    );

    // Neither the capability bit without the information, nor the information without the bit.
    for card in [limits(true, true, None), limits(true, false, Some(2048))] {
        let chain = long.frame(&card).unwrap();
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0][..5], [0x10, 0xDA, 0x00, 0x5E, 0xFF]);
        assert_eq!(chain[2].len(), 5 + 90);
    }
    assert_eq!(
        long.frame(&TransferLimits::default()),
        Err(FrameError::TooLong)
    );

    let short = Command::sign(&[1]).unwrap();
    for card in [TransferLimits::default(), limits(true, true, Some(2048))] {
        assert_eq!(
            short.frame(&card),
            Ok(vec![short.encode(Encoding::Short).unwrap()])
        );
    }
    let many = Command::get_challenge(NonZeroU16::new(0x0100).unwrap());
    assert_eq!(
        many.frame(&limits(true, true, Some(2048))),
        Ok(vec![vec![0x00, 0x84, 0x00, 0x00, 0x00, 0x01, 0x00]])
    );
    assert_eq!(
        many.frame(&limits(true, false, Some(2048))),
        Err(FrameError::TooLong)
    );
}

#[test]
fn limits_come_from_the_card_data() {
    // Historical bytes with card capabilities C0 (chaining, extended length), then 7F66 with 2048 and 1024.
    let data = [
        0x5F, 0x52, 0x08, 0x00, 0x73, 0x00, 0x00, 0xC0, 0x05, 0x90, 0x00, 0x7F, 0x66, 0x08, 0x02,
        0x02, 0x08, 0x00, 0x02, 0x02, 0x04, 0x00,
    ];
    let related = ApplicationRelatedData::parse(&data).unwrap();
    assert_eq!(
        TransferLimits::from_card(&related),
        Ok(limits(true, true, Some(2048)))
    );
    let nothing = ApplicationRelatedData::parse(&[]).unwrap();
    assert_eq!(
        TransferLimits::from_card(&nothing),
        Ok(TransferLimits::default())
    );
}

#[test]
fn put_data_checks_the_lengths_the_specification_fixes() {
    use DataObject as D;
    let takes = |object, length| match Command::put_data(object, &vec![0x31; length]) {
        Ok(_) => true,
        Err(error) => {
            assert_eq!(error, FrameError::ValueLength(object));
            false
        }
    };
    // Each object with the lengths it takes among 0 to 45.
    let cases: [(D, &[usize]); 10] = [
        (D::LanguagePreferences, &[0, 2, 4, 6, 8]),
        (D::Sex, &[1]),
        (D::PasswordStatus, &[1, 4]),
        (D::FingerprintSignature, &[20]),
        (D::CaFingerprint3, &[20]),
        (D::GenerationTimeAuthentication, &[4]),
        (D::SecureMessagingEncryptionKey, &[0, 16, 32]),
        (D::SecureMessagingMacKey, &[0, 16, 32]),
        (D::AesKey, &[0, 16, 32]),
        (D::UserInteractionDecryption, &[2]),
    ];
    for (object, lengths) in cases {
        let accepted: Vec<usize> = (0..=45).filter(|&length| takes(object, length)).collect();
        assert_eq!(accepted, lengths, "{object:?}");
    }
    assert!(takes(D::Name, 0) && takes(D::Name, 39) && !takes(D::Name, 40));
    assert!(takes(D::ResettingCode, 0) && takes(D::ResettingCode, 8));
    assert!(!takes(D::ResettingCode, 1) && !takes(D::ResettingCode, 7));

    let rsa = [0x01, 0x08, 0x00, 0x00, 0x20, 0x00];
    let attributes = D::AlgorithmAttributesSignature;
    assert!(Command::put_data(attributes, &rsa).is_ok());
    assert_eq!(
        Command::put_data(attributes, &rsa[..5]),
        Err(FrameError::ValueLength(attributes))
    );
}

#[test]
fn rsa_key_parts_match_the_attributes() {
    // A 32 bit modulus: primes of 2 bytes, a modulus of 4, an exponent of up to 3.
    let import = |lengths: [usize; 7], import| {
        let bytes = [1; 8];
        let [e, p, q, pq, dp1, dq1, n] = lengths.map(|length| &bytes[..length]);
        let key = PrivateKey::Rsa {
            e,
            p,
            q,
            crt: Some(Crt { pq, dp1, dq1 }),
            modulus: Some(n),
        };
        let attributes = AlgorithmAttributes::Rsa {
            modulus_bits: 32,
            exponent_bits: 17,
            import,
        };
        Command::import_key(KeyRef::Signature, &key, &attributes).map(|_| ())
    };
    let right = [3, 2, 2, 2, 2, 2, 4];
    let full = RsaImportFormat::CrtWithModulus;
    assert_eq!(import(right, full), Ok(()));
    assert_eq!(import([1, 2, 2, 1, 1, 1, 4], full), Ok(()));
    for (index, wrong, tag) in [
        (0, 4, 0x91),
        (1, 1, 0x92),
        (1, 3, 0x92),
        (2, 3, 0x93),
        (3, 3, 0x94),
        (4, 3, 0x95),
        (5, 3, 0x96),
        (6, 3, 0x97),
        (6, 5, 0x97),
    ] {
        let mut lengths = right;
        lengths[index] = wrong;
        assert_eq!(import(lengths, full), Err(FrameError::PartLength(tag)));
    }
    for other in [
        RsaImportFormat::Standard,
        RsaImportFormat::StandardWithModulus,
        RsaImportFormat::Crt,
    ] {
        assert_eq!(import(right, other), Err(FrameError::KeyForm));
    }
}

#[test]
fn elliptic_curve_key_parts_match_the_curve() {
    let curves: [(&[u8], usize); 6] = [
        (&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07], 32),
        (&[0x2B, 0x81, 0x04, 0x00, 0x22], 48),
        (&[0x2B, 0x81, 0x04, 0x00, 0x23], 66),
        (&[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07], 32),
        (&[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B], 48),
        (&[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D], 64),
    ];
    let import = |oid, import_with_public_key, private: usize, public: Option<usize>| {
        let bytes = [1; 140];
        let attributes = AlgorithmAttributes::Ec {
            usage: EcUse::Ecdsa,
            oid,
            import_with_public_key,
        };
        let key = PrivateKey::Ec {
            private: &bytes[..private],
            public: public.map(|length| &bytes[..length]),
        };
        Command::import_key(KeyRef::Signature, &key, &attributes).map(|_| ())
    };
    for (oid, size) in curves {
        assert_eq!(import(oid, false, size, None), Ok(()), "{oid:02X?}");
        for wrong in [size - 1, size + 1] {
            assert_eq!(
                import(oid, false, wrong, None),
                Err(FrameError::PartLength(0x92))
            );
        }
        for point in [size + 1, 2 * size, 2 * size + 1] {
            assert_eq!(import(oid, true, size, Some(point)), Ok(()));
        }
        for point in [size, 2 * size + 2] {
            assert_eq!(
                import(oid, true, size, Some(point)),
                Err(FrameError::PartLength(0x99))
            );
        }
        assert_eq!(import(oid, true, size, None), Err(FrameError::KeyForm));
        assert_eq!(
            import(oid, false, size, Some(2 * size)),
            Err(FrameError::KeyForm)
        );
    }
    // A curve the annex does not list has no length to check.
    assert_eq!(import(&[0x2B, 0x06], false, 5, None), Ok(()));

    let rsa = AlgorithmAttributes::Rsa {
        modulus_bits: 2048,
        exponent_bits: 32,
        import: RsaImportFormat::Standard,
    };
    let key = PrivateKey::Ec {
        private: &[1; 32],
        public: None,
    };
    assert_eq!(
        Command::import_key(KeyRef::Signature, &key, &rsa),
        Err(FrameError::KeyForm)
    );
}

/// A card that announces these maxima: challenge, certificate and special object.
fn capabilities(maxima: [u16; 3], algorithm: SecureMessagingAlgorithm) -> TransferLimits {
    let [max_challenge, max_certificate, max_special_object] = maxima;
    limits(true, true, Some(2048)).with_capabilities(ExtendedCapabilities {
        flags: 0xFF,
        secure_messaging_algorithm: algorithm,
        max_challenge,
        max_certificate,
        max_special_object,
        pin_block_2: false,
        manage_security_environment: false,
    })
}

/// A card with these maxima for the user password, the resetting code and the admin password.
fn password_limits(format: PasswordFormat, maxima: [u8; 3]) -> TransferLimits {
    let [user_max_length, resetting_code_max_length, admin_max_length] = maxima;
    limits(true, true, Some(2048)).with_password_status(PasswordStatus {
        signing_password_stays_verified: false,
        user_format: format,
        user_max_length,
        resetting_code_max_length,
        admin_format: PasswordFormat::Utf8OrDerived,
        admin_max_length,
        user_tries: 3,
        resetting_code_tries: 3,
        admin_tries: 3,
    })
}

#[test]
fn frame_checks_the_object_lengths_the_card_announces() {
    use DataObject as D;
    let card = capabilities([0, 40, 20], SecureMessagingAlgorithm::NoneOrProprietary);
    let framed = |object, value: &[u8]| {
        Command::put_data(object, value)
            .unwrap()
            .frame(&card)
            .map(drop)
    };
    for (object, max) in [
        (D::CardholderCertificate, 40),
        (D::PrivateUse1, 20),
        (D::PrivateUse2, 20),
        (D::PrivateUse3, 20),
        (D::PrivateUse4, 20),
        (D::LoginData, 20),
        (D::Url, 20),
    ] {
        assert_eq!(framed(object, &vec![0; usize::from(max)]), Ok(()));
        assert_eq!(
            framed(object, &vec![0; usize::from(max) + 1]),
            Err(FrameError::ObjectTooLong { object, max })
        );
    }
    // The key derivation object and the algorithm attributes are special objects too.
    let small = capabilities([0, 40, 2], SecureMessagingAlgorithm::NoneOrProprietary);
    for (object, value) in [
        (D::Kdf, &[0x81, 0x01, 0x00][..]),
        (D::AlgorithmAttributesSignature, &[0x13, 0x2B, 0x06]),
        (D::AlgorithmAttributesDecryption, &[0x12, 0x2B, 0x06]),
        (D::AlgorithmAttributesAuthentication, &[0x13, 0x2B, 0x06]),
    ] {
        assert_eq!(
            Command::put_data(object, value).unwrap().frame(&small),
            Err(FrameError::ObjectTooLong { object, max: 2 })
        );
    }
    // An object with a length of its own is not one of them, and limits without capabilities check nothing.
    assert_eq!(framed(D::Name, &[b'A'; 39]), Ok(()));
    let long = Command::put_data(D::LoginData, &[0; 21]).unwrap();
    assert!(long.frame(&limits(true, true, Some(2048))).is_ok());
    assert!(long.encode(Encoding::Short).is_ok());
}

#[test]
fn frame_checks_the_challenge_length_the_card_announces() {
    let challenge = |length| Command::get_challenge(NonZeroU16::new(length).unwrap());
    let card = capabilities([16, 0, 0], SecureMessagingAlgorithm::NoneOrProprietary);
    assert!(challenge(16).frame(&card).is_ok());
    assert_eq!(
        challenge(17).frame(&card),
        Err(FrameError::ChallengeTooLong { max: 16 })
    );
    let none = capabilities([0, 0, 0], SecureMessagingAlgorithm::NoneOrProprietary);
    assert_eq!(
        challenge(1).frame(&none),
        Err(FrameError::ChallengeTooLong { max: 0 })
    );
    // GET RESPONSE names a length too, which the challenge maximum does not bound.
    assert!(Command::get_response(17).frame(&card).is_ok());
}

#[test]
fn frame_holds_secure_messaging_keys_to_the_announced_algorithm() {
    use DataObject as D;
    let container = |first: usize, second: usize| {
        let mut out = vec![0xD1, u8::try_from(first).unwrap()];
        out.extend(vec![0x11; first]);
        out.extend([0xD2, u8::try_from(second).unwrap()]);
        out.extend(vec![0x22; second]);
        out
    };
    for (algorithm, right, wrong) in [
        (SecureMessagingAlgorithm::Aes128, 16, 32),
        (SecureMessagingAlgorithm::Aes256, 32, 16),
    ] {
        let card = capabilities([0, 0, 0], algorithm);
        let framed = |object, value: &[u8]| {
            Command::put_data(object, value)
                .unwrap()
                .frame(&card)
                .map(drop)
        };
        for object in [D::SecureMessagingEncryptionKey, D::SecureMessagingMacKey] {
            assert_eq!(framed(object, &vec![0x11; right]), Ok(()));
            assert_eq!(framed(object, &[]), Ok(()));
            assert_eq!(
                framed(object, &vec![0x11; wrong]),
                Err(FrameError::ValueLength(object))
            );
        }
        let keys = D::SecureMessagingKeys;
        assert_eq!(framed(keys, &container(right, right)), Ok(()));
        assert_eq!(framed(keys, &container(0, 0)), Ok(()));
        assert_eq!(framed(keys, &[]), Ok(()));
        for value in [container(wrong, right), container(right, wrong)] {
            assert_eq!(framed(keys, &value), Err(FrameError::ValueLength(keys)));
        }
    }
    let card = capabilities([0, 0, 0], SecureMessagingAlgorithm::Scp11b);
    let key = Command::put_data(D::SecureMessagingMacKey, &[0x11; 32]).unwrap();
    assert!(key.frame(&card).is_ok());
}

#[test]
fn frame_checks_the_password_lengths_the_card_announces() {
    let card = password_limits(PasswordFormat::Utf8OrDerived, [10, 12, 14]);
    let too_long = |kind, max| Err(FrameError::PasswordTooLong { kind, max });
    let framed = |command: Result<Command, FrameError>| command.unwrap().frame(&card).map(drop);
    let text = |length| vec![b'x'; length];
    let user = || too_long(PasswordKind::User, 10);
    let code = || too_long(PasswordKind::ResettingCode, 12);
    let admin = || too_long(PasswordKind::Admin, 14);

    for password in [Password::UserSigning, Password::User] {
        assert_eq!(framed(Command::verify(password, &text(10))), Ok(()));
        assert_eq!(framed(Command::verify(password, &text(11))), user());
    }
    assert_eq!(framed(Command::verify(Password::Admin, &text(14))), Ok(()));
    assert_eq!(framed(Command::verify(Password::Admin, &text(15))), admin());

    let change = |which, old, new| framed(Command::change_password(which, &text(old), &text(new)));
    assert_eq!(change(ChangeablePassword::User, 10, 10), Ok(()));
    assert_eq!(change(ChangeablePassword::User, 11, 6), user());
    assert_eq!(change(ChangeablePassword::User, 6, 11), user());
    assert_eq!(change(ChangeablePassword::Admin, 14, 14), Ok(()));
    assert_eq!(change(ChangeablePassword::Admin, 15, 8), admin());
    assert_eq!(change(ChangeablePassword::Admin, 8, 15), admin());

    let reset = |old, new| {
        framed(Command::reset_retry_counter_with_code(
            &text(old),
            &text(new),
        ))
    };
    assert_eq!(reset(12, 10), Ok(()));
    assert_eq!(reset(13, 6), code());
    assert_eq!(reset(8, 11), user());
    let as_admin = |new| framed(Command::reset_retry_counter_as_admin(&text(new)));
    assert_eq!(as_admin(10), Ok(()));
    assert_eq!(as_admin(11), user());

    let put = |length| framed(Command::put_data(DataObject::ResettingCode, &text(length)));
    assert_eq!(put(0), Ok(()));
    assert_eq!(put(12), Ok(()));
    assert_eq!(put(13), code());

    let status = Command::password_status(Password::User);
    assert!(status.frame(&card).is_ok());
}

#[test]
fn a_pin_block_has_eight_bytes() {
    let card = password_limits(PasswordFormat::PinBlock2, [6, 8, 14]);
    let framed = |command: Result<Command, FrameError>| command.unwrap().frame(&card).map(drop);
    let block = [0x26; 8];
    assert_eq!(framed(Command::verify(Password::User, &block)), Ok(()));
    for wrong in [&[0x26; 7][..], &[0x26; 9]] {
        assert_eq!(
            framed(Command::verify(Password::User, wrong)),
            Err(FrameError::PinBlockLength(PasswordKind::User))
        );
    }
    // The resetting code has the user password's format; the admin password has its own.
    assert_eq!(
        framed(Command::put_data(DataObject::ResettingCode, &[0x26; 9])),
        Err(FrameError::PinBlockLength(PasswordKind::ResettingCode))
    );
    assert_eq!(
        framed(Command::verify(Password::Admin, &[b'x'; 14])),
        Ok(())
    );
}

#[test]
fn put_data_checks_the_key_derivation_object_and_the_key_container() {
    use DataObject as D;
    let refused = |object, value: &[u8]| Command::put_data(object, value).map(drop);
    let content = |object, error| Err(FrameError::Content(object, error));
    for value in [
        &[][..],
        &[0x81, 0x01, 0x00],
        &[0xF9, 0x03, 0x81, 0x01, 0x00],
    ] {
        assert_eq!(refused(D::Kdf, value), Ok(()));
    }
    assert_eq!(
        refused(D::Kdf, &[0x81, 0x01, 0x02]),
        content(D::Kdf, ParseError::Value(0x81))
    );
    assert_eq!(
        refused(D::Kdf, &[0x81, 0x01, 0x03]),
        content(D::Kdf, ParseError::Missing(0x82))
    );

    let keys = D::SecureMessagingKeys;
    let both = [&[0xD1, 0x10][..], &[1; 16], &[0xD2, 0x00]].concat();
    assert_eq!(refused(keys, &both), Ok(()));
    assert_eq!(refused(keys, &[&[0xF4, 0x14][..], &both].concat()), Ok(()));
    assert_eq!(refused(keys, &[]), Ok(()));
    for (value, error) in [
        (&[0xD2, 0x00][..], ParseError::Missing(0x00D1)),
        (&[0xD1, 0x00], ParseError::Missing(0x00D2)),
        (&[0xD1, 0x01, 9, 0xD2, 0x00], ParseError::Length(0x00D1)),
        (&[0xD1, 0x00, 0xD2, 0x01, 9], ParseError::Length(0x00D2)),
        (
            &[0xD1, 0x00, 0xD2, 0x00, 0xD2, 0x00],
            ParseError::Duplicate(0x00D2),
        ),
        (
            &[0xD1, 0x00, 0xD2, 0x00, 0xD5, 0x00],
            ParseError::Value(0x00F4),
        ),
        (&[0xD1, 0x10, 0xD2], ParseError::Truncated),
    ] {
        assert_eq!(refused(keys, value), content(keys, error), "{value:02X?}");
    }
}

#[test]
fn a_new_password_has_the_minimum_length() {
    let limits = TransferLimits::default();
    let framed = |command: Result<Command, FrameError>| command.unwrap().frame(&limits).map(drop);
    let text = |length| vec![b'x'; length];
    let short = |kind, min| Err(FrameError::PasswordTooShort { kind, min });
    let user = || short(PasswordKind::User, 6);

    // The old password is compared, not measured.
    let change = |which, new| framed(Command::change_password(which, b"x", &text(new)));
    assert_eq!(change(ChangeablePassword::User, 5), user());
    assert_eq!(change(ChangeablePassword::User, 6), Ok(()));
    assert_eq!(
        change(ChangeablePassword::Admin, 7),
        short(PasswordKind::Admin, 8)
    );
    assert_eq!(change(ChangeablePassword::Admin, 8), Ok(()));

    let with_code = |new| framed(Command::reset_retry_counter_with_code(b"x", &text(new)));
    assert_eq!(with_code(5), user());
    assert_eq!(with_code(6), Ok(()));
    let as_admin = |new| framed(Command::reset_retry_counter_as_admin(&text(new)));
    assert_eq!(as_admin(5), user());
    assert_eq!(as_admin(6), Ok(()));

    // A password that is only presented has no minimum here, and `encode` checks none.
    assert_eq!(framed(Command::verify(Password::Admin, b"x")), Ok(()));
    let unchecked = Command::reset_retry_counter_as_admin(b"x").unwrap();
    assert!(unchecked.encode(Encoding::Short).is_ok());
    assert_eq!(
        FrameError::PasswordTooShort {
            kind: PasswordKind::Admin,
            min: 8
        }
        .to_string(),
        "a new admin password has at least 8 bytes"
    );
}
