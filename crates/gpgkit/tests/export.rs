//! Key generation on an emulated card up to a public key `gpg` can import.

use gpgkit::{
    AlgorithmAttributes, AlgorithmInformation, ApplicationRelatedData, Command, Curve, DataObject,
    EcUse, EcdhKdf, EmulatedCard, Encoding, FrameError, KeyError, KeyFingerprint, KeyFlags,
    KeyMaterial, KeyRef, KeyStatus, KeyVersion, OpenPgpCurve, Password, PublicKey, PublicKeyPacket,
    Response, RsaImportFormat, SignatureDraft, Status, armor_public_key, public_key_block,
};

const USER_ID: &str = "gpgkit test <test@example.invalid>";
/// The creation time of every key and signature of the fixtures.
const CREATED: u32 = 1_700_000_000;
const FIXTURES: &str = include_str!("data/card_exports.txt");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// One row of `data/card_exports.txt`.
struct Fixture {
    primary: PublicKeyPacket,
    inputs: [Vec<u8>; 2],
    signatures: [Vec<u8>; 2],
    block: Vec<u8>,
    fingerprint: String,
}

fn packet(material: KeyMaterial) -> PublicKeyPacket {
    PublicKeyPacket {
        version: KeyVersion::V4,
        created: CREATED,
        material,
    }
}

/// The encryption subkey of the fixtures.
fn subkey() -> PublicKeyPacket {
    let curve = OpenPgpCurve::Curve25519Legacy;
    packet(KeyMaterial::Ecdh {
        curve,
        point: hex("40ce97955db4e5c16e4ce65bb0a385a87cf5457bb9e9927b76b1610364c6ac3c0e"),
        kdf: EcdhKdf::for_curve(curve).unwrap(),
    })
}

fn fixtures() -> Vec<Fixture> {
    FIXTURES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split(' ').collect();
            let material = match f[0] {
                "rsa" => KeyMaterial::Rsa {
                    n: hex(f[1]),
                    e: vec![1, 0, 1],
                },
                "p256" => KeyMaterial::Ecdsa {
                    curve: OpenPgpCurve::NistP256,
                    point: hex(f[1]),
                },
                "p384" => KeyMaterial::Ecdsa {
                    curve: OpenPgpCurve::NistP384,
                    point: hex(f[1]),
                },
                "ed" => KeyMaterial::EddsaLegacy {
                    point: [vec![0x40], hex(f[1])].concat(),
                },
                other => panic!("{other}"),
            };
            Fixture {
                primary: packet(material),
                inputs: [hex(f[2]), hex(f[3])],
                signatures: [hex(f[4]), hex(f[5])],
                block: hex(f[6]),
                fingerprint: f[7].to_owned(),
            }
        })
        .collect()
}

fn drafts(primary: &PublicKeyPacket) -> [SignatureDraft; 2] {
    [
        SignatureDraft::certification(
            primary,
            USER_ID,
            KeyFlags::CERTIFY | KeyFlags::SIGN,
            CREATED,
        )
        .unwrap(),
        SignatureDraft::subkey_binding(
            primary,
            &subkey(),
            KeyFlags::ENCRYPT_COMMUNICATIONS | KeyFlags::ENCRYPT_STORAGE,
            CREATED,
        )
        .unwrap(),
    ]
}

#[test]
fn exports_are_the_ones_gnupg_accepted() {
    let all = fixtures();
    assert_eq!(all.len(), 4);
    for fixture in all {
        let name = &fixture.fingerprint;
        assert_eq!(fixture.primary.fingerprint().unwrap().to_string(), *name);
        let drafts = drafts(&fixture.primary);
        let mut packets = Vec::new();
        for ((draft, input), signature) in
            drafts.iter().zip(&fixture.inputs).zip(&fixture.signatures)
        {
            assert_eq!(draft.card_input(), *input, "{name}");
            assert!(input.ends_with(draft.digest()), "{name}");
            packets.push(draft.finish(signature).unwrap());
        }
        let block = public_key_block(
            &fixture.primary,
            USER_ID,
            &packets[0],
            &[(&subkey(), &packets[1])],
        )
        .unwrap();
        assert_eq!(block, fixture.block, "{name}");
    }
}

#[test]
fn the_armor_is_the_one_gnupg_accepted() {
    let ed25519 = fixtures().pop().unwrap();
    // The length that made `GnuPG` report an error without the checksum.
    assert_eq!(ed25519.block.len() % 3, 0);
    assert_eq!(
        armor_public_key(&ed25519.block),
        include_str!("data/card_export_ed25519.asc").replace('\r', "")
    );
}

#[test]
fn armor_pads_and_checks() {
    // Base64 of "f", "fo" and "foo" are those of `RFC 4648` section 10.
    for (data, encoded) in [("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v")] {
        let armor = armor_public_key(data.as_bytes());
        let lines: Vec<&str> = armor.lines().collect();
        assert_eq!(lines[2], encoded);
        assert_eq!(lines.len(), 5);
        assert!(lines[3].starts_with('=') && lines[3].len() == 5);
    }
    // The initial value of the checksum, of no data.
    assert!(armor_public_key(&[]).contains("\n=twTO\n"));
}

#[test]
fn signatures_that_cannot_be_made_are_refused() {
    let fixture = fixtures().remove(1);
    let primary = fixture.primary;
    let [certification, _] = drafts(&primary);
    for wrong in [&[][..], &[1; 63], &[1; 65]] {
        assert_eq!(certification.finish(wrong), Err(KeyError::Signature));
    }
    let rsa = fixtures().remove(0).primary;
    let [rsa_certification, _] = drafts(&rsa);
    assert_eq!(
        rsa_certification.finish(&[1; 257]),
        Err(KeyError::Signature)
    );

    for flags in [KeyFlags::SIGN, KeyFlags::CERTIFY] {
        assert_eq!(
            SignatureDraft::subkey_binding(&primary, &subkey(), flags, 0),
            Err(KeyError::BackSignature)
        );
    }
    assert_eq!(
        SignatureDraft::certification(&subkey(), USER_ID, KeyFlags::SIGN, 0),
        Err(KeyError::CannotSign)
    );
    let mut version6 = primary.clone();
    version6.version = KeyVersion::V6;
    assert_eq!(
        SignatureDraft::certification(&version6, USER_ID, KeyFlags::SIGN, 0),
        Err(KeyError::Version)
    );
    assert_eq!(
        public_key_block(&version6, USER_ID, &[], &[]),
        Err(KeyError::Version)
    );
    let text = format!("{certification:?}");
    assert!(
        !text.contains("digest") && !text.contains("hashed:"),
        "{text}"
    );
}

#[test]
fn algorithm_attributes_encode_as_they_parse() {
    let p256 = Curve::AnsiX9P256r1.oid();
    let all = [
        AlgorithmAttributes::Rsa {
            modulus_bits: 3072,
            exponent_bits: 17,
            import: RsaImportFormat::Standard,
        },
        AlgorithmAttributes::Rsa {
            modulus_bits: 2048,
            exponent_bits: 32,
            import: RsaImportFormat::CrtWithModulus,
        },
        AlgorithmAttributes::Ec {
            usage: EcUse::Ecdsa,
            oid: p256,
            import_with_public_key: false,
        },
        AlgorithmAttributes::Ec {
            usage: EcUse::Ecdh,
            oid: p256,
            import_with_public_key: true,
        },
        AlgorithmAttributes::Other {
            id: 22,
            rest: &[1, 2, 3],
        },
    ];
    for attributes in all {
        let bytes = attributes.encode();
        assert_eq!(
            AlgorithmAttributes::parse(KeyRef::Signature, &bytes),
            Ok(attributes)
        );
    }
    assert_eq!(all[0].encode(), [1, 0x0C, 0, 0, 17, 0]);
}

fn exchange(card: &mut EmulatedCard, command: &Command) -> Vec<u8> {
    let mut bytes = command.encode(Encoding::Extended).unwrap();
    let mut data = Vec::new();
    loop {
        let answer = card.transmit(&bytes).unwrap();
        let response = Response::parse(&answer).unwrap();
        data.extend_from_slice(response.data);
        let Some(next) = response.follow_up() else {
            assert_eq!(response.status, Status::Success, "{command:?}");
            return data;
        };
        bytes = next.encode(Encoding::Short).unwrap();
    }
}

#[test]
fn generating_a_key_on_the_emulated_card_up_to_its_fingerprint() {
    let mut card = EmulatedCard::new();
    exchange(&mut card, &Command::select());
    exchange(
        &mut card,
        &Command::verify(Password::Admin, b"12345678").unwrap(),
    );

    // Ask what the card takes, choose ECDSA on P-256 and write it.
    let information = exchange(
        &mut card,
        &Command::get_data(DataObject::AlgorithmInformation).unwrap(),
    );
    let wanted = AlgorithmAttributes::Ec {
        usage: EcUse::Ecdsa,
        oid: Curve::AnsiX9P256r1.oid(),
        import_with_public_key: false,
    };
    let offered = AlgorithmInformation::parse(&information).unwrap();
    assert!(offered.entries.contains(&(KeyRef::Signature, wanted)));
    let bytes = wanted.encode();
    exchange(
        &mut card,
        &Command::put_data(DataObject::AlgorithmAttributesSignature, &bytes).unwrap(),
    );

    // The emulated card cannot make keys; the key it "generates" is that of the fixture.
    let fixture = fixtures().remove(1);
    let KeyMaterial::Ecdsa { point, .. } = &fixture.primary.material else {
        unreachable!()
    };
    card.stage_generated_key(KeyRef::Signature, PublicKey::Ec { point })
        .unwrap();
    let answer = exchange(&mut card, &Command::generate_key(KeyRef::Signature));

    let public = PublicKey::parse(&answer).unwrap();
    public.check(&wanted).unwrap();
    let key = packet(KeyMaterial::from_card(&public, &wanted, None).unwrap());
    let fingerprint = key.fingerprint().unwrap();
    exchange(
        &mut card,
        &Command::put_fingerprint(KeyRef::Signature, &fingerprint).unwrap(),
    );
    exchange(
        &mut card,
        &Command::put_generation_time(KeyRef::Signature, key.created),
    );

    let data = exchange(
        &mut card,
        &Command::get_data(DataObject::ApplicationRelatedData).unwrap(),
    );
    let related = ApplicationRelatedData::parse(&data).unwrap();
    assert_eq!(
        related.fingerprints.unwrap().signature,
        fingerprint.for_card()
    );
    assert_eq!(related.generation_times.unwrap().signature, Some(CREATED));
    assert_eq!(
        related.key_information.unwrap().status(KeyRef::Signature),
        Some(KeyStatus::Generated)
    );
    assert_eq!(fingerprint.to_string(), fixture.fingerprint);
}

#[test]
fn each_key_has_its_own_objects_and_a_card_holds_no_version_6() {
    let fingerprint = KeyFingerprint::V4([7; 20]);
    let expected = [
        (KeyRef::Signature, 0xC7, 0xCE),
        (KeyRef::Decryption, 0xC8, 0xCF),
        (KeyRef::Authentication, 0xC9, 0xD0),
    ];
    for (key, object, time) in expected {
        let command = Command::put_fingerprint(key, &fingerprint).unwrap();
        let bytes = command.encode(Encoding::Short).unwrap();
        assert_eq!(bytes[..5], [0x00, 0xDA, 0x00, object, 20]);
        let command = Command::put_generation_time(key, 0x0102_0304);
        let bytes = command.encode(Encoding::Short).unwrap();
        assert_eq!(bytes, [0x00, 0xDA, 0x00, time, 4, 1, 2, 3, 4]);
    }
    assert_eq!(
        Command::put_fingerprint(KeyRef::Signature, &KeyFingerprint::V6([0; 32])),
        Err(FrameError::ValueLength(DataObject::FingerprintSignature))
    );
}

#[test]
fn the_three_keys_of_a_card_export_together() {
    let row = include_str!("data/card_export_three_keys.txt")
        .lines()
        .find(|line| !line.starts_with('#'))
        .unwrap();
    let f: Vec<&str> = row.split(' ').collect();
    let primary = packet(KeyMaterial::Ecdsa {
        curve: OpenPgpCurve::NistP256,
        point: hex(f[0]),
    });
    let authentication = packet(KeyMaterial::EddsaLegacy {
        point: [vec![0x40], hex(f[1])].concat(),
    });
    let [certification, encryption] = drafts(&primary);
    let third =
        SignatureDraft::subkey_binding(&primary, &authentication, KeyFlags::AUTHENTICATE, CREATED)
            .unwrap();
    let packets: Vec<Vec<u8>> = [certification, encryption, third]
        .iter()
        .zip(&f[2..5])
        .map(|(draft, signature)| draft.finish(&hex(signature)).unwrap())
        .collect();
    let block = public_key_block(
        &primary,
        USER_ID,
        &packets[0],
        &[(&subkey(), &packets[1]), (&authentication, &packets[2])],
    )
    .unwrap();
    assert_eq!(block, hex(f[5]));
    assert_eq!(primary.fingerprint().unwrap().to_string(), f[6]);
}
