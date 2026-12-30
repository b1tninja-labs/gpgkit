//! The `OpenPGP` registry, fingerprints and certificates against `RFC 9580`, `RFC 9980` and `GnuPG`.

use gpgkit::{
    AlgorithmAttributes, Certificate, ComponentKey, EcdhKdf, HashAlgorithm, KeyError,
    KeyFingerprint, KeyFlags, KeyMaterial, KeyRef, KeyVersion, OpenPgpCurve, PerKey, PublicKey,
    PublicKeyAlgorithm, PublicKeyPacket, SymmetricAlgorithm,
};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}

fn packet(version: KeyVersion, created: u32, material: KeyMaterial) -> PublicKeyPacket {
    PublicKeyPacket {
        version,
        created,
        material,
    }
}

/// The key of `RFC 9580` appendix A.1.
fn a1() -> PublicKeyPacket {
    packet(
        KeyVersion::V4,
        0x53F3_5F0B,
        KeyMaterial::EddsaLegacy {
            point: hex("403f098994bdd916ed4053197934e4a87c80733a1280d62f8010992e43ee3b2406"),
        },
    )
}

/// The primary key of appendix A.3, `2022-11-30T16:08:03Z`.
fn a3_primary() -> PublicKeyPacket {
    packet(
        KeyVersion::V6,
        0x6387_7FE3,
        KeyMaterial::Ed25519(array(
            "f94da7bb48d60a61e567706a6587d0331999bb9d891a08242ead84543df895a3",
        )),
    )
}

/// The subkey of appendix A.3.
fn a3_subkey() -> PublicKeyPacket {
    packet(
        KeyVersion::V6,
        0x6387_7FE3,
        KeyMaterial::X25519(array(
            "8693248367f9e5015db922f8f48095dda784987f2d5985b12fbad16caf5e4435",
        )),
    )
}

#[test]
fn the_version_4_sample_key_of_the_rfc() {
    // The whole packet of A.1 is `98 33` and this body.
    let body = a1().body().unwrap();
    assert_eq!(
        body,
        hex("0453f35f0b1609 2b06010401da470f01 0107 40
             3f098994bdd916ed4053197934e4a87c80733a1280d62f8010992e43ee3b2406")
    );
    let fingerprint = a1().fingerprint().unwrap();
    assert_eq!(
        fingerprint.to_string(),
        "C959BDBAFA32A2F89A153B678CFDE12197965A9A"
    );
    assert_eq!(fingerprint.key_id().to_string(), "8CFDE12197965A9A");
    assert_eq!(fingerprint.for_card().unwrap()[..2], [0xC9, 0x59]);
}

#[test]
fn the_version_6_sample_certificate_of_the_rfc() {
    let primary = a3_primary().fingerprint().unwrap();
    assert_eq!(
        primary.to_string(),
        "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9"
    );
    assert_eq!(primary.key_id().to_string(), "CB186C4F0609A697");
    assert_eq!(primary.for_card(), None);
    assert_eq!(
        a3_subkey().fingerprint().unwrap().to_string(),
        "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885"
    );
}

/// A row of `data/gnupg_keys.txt`.
fn row(line: &str) -> (String, PublicKeyPacket, String) {
    let fields: Vec<&str> = line.split(' ').collect();
    let algorithm: u8 = fields[1].parse().unwrap();
    let curve = || OpenPgpCurve::from_oid(&hex(fields[4])).unwrap();
    let material = match algorithm {
        1 => KeyMaterial::Rsa {
            n: hex(fields[4]),
            e: hex(fields[5]),
        },
        18 => {
            let kdf = hex(fields[6]);
            assert_eq!(kdf[..2], [3, 1]);
            KeyMaterial::Ecdh {
                curve: curve(),
                point: hex(fields[5]),
                kdf: EcdhKdf {
                    hash: HashAlgorithm::from_id(kdf[2]).unwrap(),
                    cipher: SymmetricAlgorithm::from_id(kdf[3]).unwrap(),
                },
            }
        }
        19 => KeyMaterial::Ecdsa {
            curve: curve(),
            point: hex(fields[5]),
        },
        22 => KeyMaterial::EddsaLegacy {
            point: hex(fields[5]),
        },
        other => panic!("algorithm {other}"),
    };
    let created = fields[2].parse().unwrap();
    (
        format!("{} {algorithm}", fields[0]),
        packet(KeyVersion::V4, created, material),
        fields[3].to_owned(),
    )
}

#[test]
fn fingerprints_match_gnupg() {
    let rows: Vec<_> = include_str!("data/gnupg_keys.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(row)
        .collect();
    assert_eq!(rows.len(), 13);
    for (name, key, expected) in rows {
        assert_eq!(key.fingerprint().unwrap().to_string(), expected, "{name}");
    }
}

#[test]
fn numbers_are_written_as_multiprecision_integers() {
    // The example of section 3.2: 511 is `00 09 01 FF`. Leading zero bytes are not part of the number.
    let body = |n: &[u8]| {
        packet(
            KeyVersion::V4,
            0,
            KeyMaterial::Rsa {
                n: n.to_vec(),
                e: vec![1],
            },
        )
        .body()
    };
    assert_eq!(
        body(&[0, 0, 1, 0xFF]).unwrap(),
        hex("04 00000000 01 000901ff 000101")
    );
    assert_eq!(body(&[0, 0]), Err(KeyError::Zero));
    assert_eq!(body(&[]), Err(KeyError::Zero));
    assert_eq!(body(&[0xFF; 9000]), Err(KeyError::TooLong));
    // Each part fits its own count, and the whole body does not fit two bytes.
    let big = KeyMaterial::Other {
        algorithm: 100,
        encoded: vec![0; 65_530],
    };
    assert_eq!(
        packet(KeyVersion::V4, 0, big.clone()).body(),
        Err(KeyError::TooLong)
    );
    assert!(packet(KeyVersion::V6, 0, big).body().is_ok());
}

#[test]
fn a_version_6_body_counts_its_material() {
    assert_eq!(
        a3_primary().body().unwrap()[..10],
        hex("06 63877fe3 1b 00000020")[..]
    );
}

#[test]
fn points_must_have_the_format_of_their_curve() {
    let ecdsa = |curve, point: Vec<u8>| {
        packet(KeyVersion::V4, 0, KeyMaterial::Ecdsa { curve, point }).body()
    };
    let mut point = vec![0x04; 65];
    assert!(ecdsa(OpenPgpCurve::NistP256, point.clone()).is_ok());
    point[0] = 0x02;
    assert_eq!(ecdsa(OpenPgpCurve::NistP256, point), Err(KeyError::Point));
    assert_eq!(
        ecdsa(OpenPgpCurve::NistP256, vec![0x04; 64]),
        Err(KeyError::Point)
    );
    assert_eq!(
        ecdsa(OpenPgpCurve::Ed25519Legacy, vec![0x40; 33]),
        Err(KeyError::Algorithm)
    );
}

#[test]
fn legacy_curves_stay_out_of_version_6() {
    let mut key = a1();
    key.version = KeyVersion::V6;
    assert_eq!(key.body(), Err(KeyError::LegacyInVersion6));
    assert_eq!(key.fingerprint(), Err(KeyError::LegacyInVersion6));
}

#[test]
fn the_registry_has_the_identifiers_of_the_rfcs() {
    let ids: Vec<u8> = PublicKeyAlgorithm::ALL.iter().map(|a| a.id()).collect();
    assert_eq!(
        ids,
        [
            1, 2, 3, 16, 17, 18, 19, 22, 25, 26, 27, 28, 30, 31, 32, 33, 34, 35, 36
        ]
    );
    for algorithm in PublicKeyAlgorithm::ALL {
        assert_eq!(PublicKeyAlgorithm::from_id(algorithm.id()), Some(algorithm));
    }
    // Reserved identifiers of table 18.
    for id in [0, 20, 21, 23, 24, 29, 100] {
        assert_eq!(PublicKeyAlgorithm::from_id(id), None, "{id}");
    }
    let signing: Vec<u8> = ids
        .iter()
        .copied()
        .filter(|&id| PublicKeyAlgorithm::from_id(id).unwrap().can_sign())
        .collect();
    assert_eq!(signing, [1, 3, 17, 19, 22, 27, 28, 30, 31, 32, 33, 34]);
    let encrypting: Vec<u8> = ids
        .iter()
        .copied()
        .filter(|&id| PublicKeyAlgorithm::from_id(id).unwrap().can_encrypt())
        .collect();
    assert_eq!(encrypting, [1, 2, 16, 18, 25, 26, 35, 36]);
    let deprecated: Vec<u8> = ids
        .iter()
        .copied()
        .filter(|&id| PublicKeyAlgorithm::from_id(id).unwrap().deprecated())
        .collect();
    assert_eq!(deprecated, [1, 2, 3, 16, 17, 22]);
    let hashes: Vec<u8> = HashAlgorithm::ALL.iter().map(|a| a.id()).collect();
    assert_eq!(hashes, [1, 2, 3, 8, 9, 10, 11, 12, 14]);
    let ciphers: Vec<u8> = SymmetricAlgorithm::ALL.iter().map(|a| a.id()).collect();
    assert_eq!(ciphers, [1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 13]);
}

#[test]
fn the_curves_of_table_19_and_their_parameters() {
    // OID, field size, and the hash and cipher identifiers of table 30.
    type Row = (&'static str, usize, Option<(u8, u8)>);
    let expected: [Row; 8] = [
        ("2A8648CE3D030107", 32, Some((8, 7))),
        ("2B81040022", 48, Some((9, 8))),
        ("2B81040023", 66, Some((10, 9))),
        ("2B2403030208010107", 32, Some((8, 7))),
        ("2B240303020801010B", 48, Some((9, 8))),
        ("2B240303020801010D", 64, Some((10, 9))),
        ("2B06010401DA470F01", 32, None),
        ("2B060104019755010501", 32, Some((8, 7))),
    ];
    for (curve, (oid, size, kdf)) in OpenPgpCurve::ALL.into_iter().zip(expected) {
        assert_eq!(curve.oid(), hex(oid), "{curve:?}");
        assert_eq!(curve.field_size(), size, "{curve:?}");
        assert_eq!(
            EcdhKdf::for_curve(curve).map(|k| (k.hash.id(), k.cipher.id())),
            kdf,
            "{curve:?}"
        );
    }
}

fn attributes(value: &[u8]) -> AlgorithmAttributes<'_> {
    AlgorithmAttributes::parse(KeyRef::Signature, value).unwrap()
}

#[test]
fn a_card_key_becomes_key_material() {
    let rsa = attributes(&[0x01, 0x08, 0x00, 0x00, 0x20, 0x00]);
    let key = PublicKey::Rsa {
        modulus: &[0, 0x80, 1],
        exponent: &[1, 0, 1],
    };
    assert_eq!(
        KeyMaterial::from_card(&key, &rsa, None).unwrap(),
        KeyMaterial::Rsa {
            n: vec![0, 0x80, 1],
            e: vec![1, 0, 1]
        }
    );

    // ECDH on NIST P-256 with the point as `x || y`: the `04` is added.
    let ecdh = hex("12 2a8648ce3d030107");
    let kdf = EcdhKdf::for_curve(OpenPgpCurve::NistP256).unwrap();
    let mut full = vec![0x04];
    full.extend([7; 64]);
    for point in [&full[1..], &full[..]] {
        let material =
            KeyMaterial::from_card(&PublicKey::Ec { point }, &attributes(&ecdh), Some(kdf))
                .unwrap();
        assert_eq!(
            material,
            KeyMaterial::Ecdh {
                curve: OpenPgpCurve::NistP256,
                point: full.clone(),
                kdf
            }
        );
    }
    let point = PublicKey::Ec { point: &full };
    assert_eq!(
        KeyMaterial::from_card(&point, &attributes(&ecdh), None),
        Err(KeyError::NoKdf)
    );
    assert_eq!(
        KeyMaterial::from_card(&point, &rsa, None),
        Err(KeyError::Algorithm)
    );
    let ecdsa = hex("13 2a8648ce3d030107");
    assert_eq!(
        KeyMaterial::from_card(&point, &attributes(&ecdsa), None)
            .unwrap()
            .algorithm_id(),
        19
    );
    let compressed = [2; 33];
    assert_eq!(
        KeyMaterial::from_card(
            &PublicKey::Ec { point: &compressed },
            &attributes(&ecdsa),
            None
        ),
        Err(KeyError::Point)
    );
    assert_eq!(
        KeyMaterial::from_card(&point, &attributes(&hex("13 2a03")), None),
        Err(KeyError::UnknownCurve)
    );
}

#[test]
fn a_card_key_without_its_prefix_has_the_fingerprint_gnupg_prints() {
    let (_, expected_key, expected) = include_str!("data/gnupg_keys.txt")
        .lines()
        .find(|line| line.starts_with("nistp256 19 "))
        .map(row)
        .unwrap();
    let KeyMaterial::Ecdsa { point, .. } = &expected_key.material else {
        unreachable!()
    };
    let material = KeyMaterial::from_card(
        &PublicKey::Ec { point: &point[1..] },
        &attributes(&hex("13 2a8648ce3d030107")),
        None,
    )
    .unwrap();
    let key = packet(KeyVersion::V4, expected_key.created, material);
    assert_eq!(key.fingerprint().unwrap().to_string(), expected);
}

#[test]
fn a_card_key_on_a_legacy_curve_gets_its_prefix() {
    let KeyMaterial::EddsaLegacy { point } = a1().material else {
        unreachable!()
    };
    // Identifier 22 and the OID, with and without the import format byte.
    for value in ["16 2b06010401da470f01", "16 2b06010401da470f01 ff"] {
        let value = hex(value);
        for given in [&point[1..], &point[..]] {
            let material =
                KeyMaterial::from_card(&PublicKey::Ec { point: given }, &attributes(&value), None)
                    .unwrap();
            let key = packet(KeyVersion::V4, a1().created, material);
            assert_eq!(key.fingerprint(), a1().fingerprint());
        }
    }
    // Ed25519Legacy does not decipher.
    assert_eq!(
        KeyMaterial::from_card(
            &PublicKey::Ec { point: &point },
            &attributes(&hex("12 2b06010401da470f01")),
            None
        ),
        Err(KeyError::Algorithm)
    );
}

fn component(packet: PublicKeyPacket, flags: KeyFlags) -> ComponentKey {
    ComponentKey { packet, flags }
}

/// The three keys `GnuPG` made for the `ed25519` fixture: certify and sign, encrypt, sign.
fn certificate() -> Certificate {
    let rows: Vec<PublicKeyPacket> = include_str!("data/gnupg_keys.txt")
        .lines()
        .filter(|line| line.starts_with("ed25519 "))
        .map(|line| row(line).1)
        .collect();
    let [primary, encrypt, sign] = rows.try_into().unwrap();
    Certificate {
        primary: component(primary, KeyFlags::CERTIFY | KeyFlags::SIGN),
        subkeys: vec![
            component(
                encrypt,
                KeyFlags::ENCRYPT_COMMUNICATIONS | KeyFlags::ENCRYPT_STORAGE,
            ),
            component(sign, KeyFlags::SIGN),
        ],
    }
}

#[test]
fn key_flags_choose_the_card_key() {
    let certificate = certificate();
    let algorithms = |key| -> Vec<u8> {
        certificate
            .candidates(key)
            .map(|c| c.packet.material.algorithm_id())
            .collect()
    };
    assert_eq!(algorithms(KeyRef::Signature), [22, 22]);
    assert_eq!(algorithms(KeyRef::Decryption), [18]);
    assert_eq!(algorithms(KeyRef::Authentication), Vec::<u8>::new());

    // A flag does not make an algorithm able: ECDH cannot sign or authenticate, EdDSA cannot decipher.
    let all = KeyFlags(0xFF);
    let ecdh = component(certificate.subkeys[0].packet.clone(), all);
    assert!(ecdh.fits(KeyRef::Decryption));
    assert!(!ecdh.fits(KeyRef::Signature) && !ecdh.fits(KeyRef::Authentication));
    let eddsa = component(certificate.primary.packet.clone(), all);
    assert!(!eddsa.fits(KeyRef::Decryption));
    assert!(eddsa.fits(KeyRef::Signature) && eddsa.fits(KeyRef::Authentication));

    assert!(KeyRef::Signature.serves(KeyFlags::CERTIFY));
    assert!(KeyRef::Decryption.serves(KeyFlags::ENCRYPT_STORAGE));
    assert!(KeyRef::Authentication.serves(KeyFlags::AUTHENTICATE));
    assert!(!KeyRef::Authentication.serves(KeyFlags::SIGN));
}

#[test]
fn key_flags_read_the_first_octet() {
    assert_eq!(KeyFlags::from_octets(&[]), KeyFlags::default());
    let flags = KeyFlags::from_octets(&[0x0C, 0x04]);
    assert!(flags.can_encrypt_communications() && flags.can_encrypt_storage());
    assert!(!flags.can_certify() && !flags.can_sign() && !flags.can_authenticate());
    let bits = [
        KeyFlags::CERTIFY,
        KeyFlags::SIGN,
        KeyFlags::ENCRYPT_COMMUNICATIONS,
        KeyFlags::ENCRYPT_STORAGE,
        KeyFlags::SPLIT,
        KeyFlags::AUTHENTICATE,
        KeyFlags::GROUP,
    ]
    .map(|flag| flag.0);
    assert_eq!(bits, [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x80]);
}

#[test]
fn the_card_fingerprints_name_the_keys() {
    let certificate = certificate();
    let own = |component: &ComponentKey| component.packet.fingerprint().unwrap().for_card();
    let found = certificate
        .on_card(&PerKey {
            signature: own(&certificate.subkeys[1]),
            decryption: own(&certificate.subkeys[0]),
            authentication: None,
        })
        .unwrap();
    assert_eq!(found.signature, Some(&certificate.subkeys[1]));
    assert_eq!(found.decryption, Some(&certificate.subkeys[0]));
    assert_eq!(found.authentication, None);

    let elsewhere = certificate
        .on_card(&PerKey {
            signature: Some([1; 20]),
            decryption: None,
            authentication: own(&certificate.primary),
        })
        .unwrap();
    assert_eq!(elsewhere.signature, None);
    assert_eq!(elsewhere.decryption, None);
    assert_eq!(elsewhere.authentication, Some(&certificate.primary));
}

#[test]
fn debug_output_shows_no_key_bytes_or_identifiers() {
    let certificate = certificate();
    let fingerprint = a1().fingerprint().unwrap();
    let text = format!("{certificate:?} {fingerprint:?} {:?}", fingerprint.key_id());
    assert!(text.contains("EddsaLegacy { .. }"), "{text}");
    assert!(text.contains("V4(..) KeyId(..)"), "{text}");
    assert!(!text.contains("point"), "{text}");
    assert!(matches!(fingerprint, KeyFingerprint::V4(_)));
}
