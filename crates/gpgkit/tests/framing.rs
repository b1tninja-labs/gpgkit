//! Command and answer framing against the layouts read from the card specification 3.4.1 (`docs/sources.md`). All
//! passwords, keys and inputs here are made up.

use std::num::NonZeroU16;

use gpgkit::{
    AssignableOperation, ChangeablePassword, Command, Crt, DataObject, Encoding, FrameError,
    KeyRef, Occurrence, Password, PrivateKey, Response, Status,
};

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
        .filter(|&&object| Command::put_data(object, &[1]).is_ok())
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
    let command = Command::import_key(KeyRef::Signature, &rsa).unwrap();
    assert_eq!(short(&command), expected);

    let ec = PrivateKey::Ec {
        private: &[0x0A, 0x0B],
        public: Some(&[0x04]),
    };
    let command = Command::import_key(KeyRef::Authentication, &ec).unwrap();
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
        Command::import_key(KeyRef::Decryption, &empty),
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
        let bytes = Command::import_key(KeyRef::Signature, &key)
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
        Command::import_key(KeyRef::Signature, &key).unwrap(),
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
            harmless.extend(Command::put_data(object, &[1]).ok());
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
            Command::import_key(KeyRef::Signature, &key).unwrap()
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
