//! SELECT DATA, GET DATA, GET NEXT DATA and PUT DATA (specification sections 4.4, 5 and 7.2.5 to 7.2.8), and
//! `EF.ATR/INFO` (section 4.1.3).

use super::apdu::Apdu;
use super::keys::Keys;
use super::password::{ADMIN, USER};
use super::{EmulatedCard, MAX_APDU, Outcome};
use crate::command::{readable, writable};
use crate::tlv;
use crate::{APPLICATION_AID, DataObject, KeyRef, Status};

/// The longest cardholder certificate.
const MAX_CERTIFICATE: u16 = 2000;
/// The longest login data, URL, private use object and key derivation object.
const MAX_SPECIAL: u16 = 255;
/// The feature byte of general feature management: a button.
const BUTTON: u8 = 0x20;
/// The file identifier of `EF.ATR/INFO` (section 4.1.3).
const ATR_INFO: [u8; 2] = [0x2F, 0x01];
/// Key import, password status changeable, private use objects, changeable algorithm attributes, AES and the key
/// derivation function; no secure messaging and no GET CHALLENGE.
const FLAGS: u8 = 0x3F;

/// Selection by full and partial name, data objects in `EF.ATR/INFO`, command chaining, extended length, and the
/// operational state of a card with life cycle management. A terminated application gives nothing to read, so no other
/// state is ever read.
const HISTORICAL_BYTES: [u8; 10] = [
    0x00, // category indicator
    0x31, 0xD4, // card service data
    0x73, 0x00, 0x00, 0xE0, // card capabilities
    0x05, // life cycle status
    0x90, 0x00, // processing status
];

/// The application identifier: version 3.4, the test manufacturer and the serial number.
pub(super) fn application_identifier() -> [u8; 16] {
    let mut aid = [0; 16];
    aid[..6].copy_from_slice(&APPLICATION_AID);
    aid[6..8].copy_from_slice(&[0x03, 0x04]);
    aid[8..10].copy_from_slice(&EmulatedCard::MANUFACTURER.to_be_bytes());
    aid[10..14].copy_from_slice(&EmulatedCard::SERIAL.to_be_bytes());
    aid
}

/// The data objects that are only stored and given back.
pub(super) struct Objects {
    private_use: [Vec<u8>; 4],
    name: Vec<u8>,
    login: Vec<u8>,
    languages: Vec<u8>,
    sex: u8,
    url: Vec<u8>,
    /// In the order of the card: authentication, decryption, signature.
    certificates: [Vec<u8>; 3],
    kdf: Vec<u8>,
    ca_fingerprints: [[u8; 20]; 3],
    /// The first byte of the user interaction flags of signing, deciphering and authentication.
    pub(super) touch: [u8; 3],
}

impl Default for Objects {
    fn default() -> Self {
        Self {
            private_use: Default::default(),
            name: Vec::new(),
            login: Vec::new(),
            languages: Vec::new(),
            // Not known.
            sex: 0x30,
            url: Vec::new(),
            certificates: Default::default(),
            // The function "none".
            kdf: vec![0x81, 0x01, 0x00],
            ca_fingerprints: [[0; 20]; 3],
            touch: [0; 3],
        }
    }
}

/// A data object built by the card. Every value here is far shorter than a length field holds.
fn object(tag: u16, value: &[u8]) -> Vec<u8> {
    tlv::encode(tag, value).expect("the card's own objects fit a length field")
}

fn extended_length() -> Vec<u8> {
    let maximum = object(0x02, &MAX_APDU.to_be_bytes());
    [maximum.clone(), maximum].concat()
}

fn general_features() -> Vec<u8> {
    object(0x81, &[BUTTON])
}

fn extended_capabilities() -> Vec<u8> {
    let [certificate_high, certificate_low] = MAX_CERTIFICATE.to_be_bytes();
    let [special_high, special_low] = MAX_SPECIAL.to_be_bytes();
    vec![
        FLAGS,
        0x00,
        0x00,
        0x00,
        certificate_high,
        certificate_low,
        special_high,
        special_low,
        // PIN block format 2; MANAGE SECURITY ENVIRONMENT.
        0x01,
        0x01,
    ]
}

/// GET DATA with the odd instruction byte: every data object of `EF.ATR/INFO` at once, each with its tag and length.
pub(super) fn information_file(apdu: &Apdu<'_>) -> Outcome {
    if [apdu.p1, apdu.p2] != ATR_INFO {
        return Err(Status::FileNotFound.into());
    }
    // A tag list (5C) of no tags.
    if apdu.data != [0x5C, 0x00] {
        return Err(Status::IncorrectData.into());
    }
    Ok([
        object(0x7F66, &extended_length()),
        object(0x7F74, &general_features()),
    ]
    .concat())
}

/// The index of the user interaction flag or certificate that a tag or occurrence stands for.
fn touch_index(data_object: DataObject) -> Option<usize> {
    match data_object {
        DataObject::UserInteractionSignature => Some(0),
        DataObject::UserInteractionDecryption => Some(1),
        DataObject::UserInteractionAuthentication => Some(2),
        _ => None,
    }
}

fn private_use_index(data_object: DataObject) -> Option<usize> {
    match data_object {
        DataObject::PrivateUse1 => Some(0),
        DataObject::PrivateUse2 => Some(1),
        DataObject::PrivateUse3 => Some(2),
        DataObject::PrivateUse4 => Some(3),
        _ => None,
    }
}

/// A value the writer may not make longer than this.
fn replace(slot: &mut Vec<u8>, value: &[u8], maximum: usize) -> Result<(), Status> {
    if value.len() > maximum {
        return Err(Status::IncorrectData);
    }
    *slot = value.to_vec();
    Ok(())
}

/// A value of exactly this length.
fn fixed<const N: usize>(value: &[u8]) -> Result<[u8; N], Status> {
    value.try_into().map_err(|_| Status::IncorrectData)
}

/// The data object a tag in the parameter bytes names.
fn addressed(apdu: &Apdu<'_>) -> Result<DataObject, Status> {
    DataObject::from_tag(u16::from_be_bytes([apdu.p1, apdu.p2]))
        .ok_or(Status::ReferencedDataNotFound)
}

impl EmulatedCard {
    /// The value of a readable object, without the tag and length of the object itself.
    fn value(&self, data_object: DataObject, instance: usize) -> Result<Vec<u8>, Status> {
        use DataObject as D;
        let objects = &self.contents.objects;
        if let Some(index) = private_use_index(data_object) {
            match index {
                2 => self.require(USER)?,
                3 => self.require(ADMIN)?,
                _ => {}
            }
            return Ok(objects.private_use[index].clone());
        }
        if let Some(index) = touch_index(data_object) {
            return Ok(vec![objects.touch[index], BUTTON]);
        }
        Ok(match data_object {
            D::ApplicationIdentifier => application_identifier().to_vec(),
            D::LoginData => objects.login.clone(),
            D::Url => objects.url.clone(),
            D::HistoricalBytes => HISTORICAL_BYTES.to_vec(),
            D::CardholderRelatedData => [
                object(0x005B, &objects.name),
                object(0x5F2D, &objects.languages),
                object(0x5F35, &[objects.sex]),
            ]
            .concat(),
            D::ApplicationRelatedData => self.application_related_data(),
            D::ExtendedLengthInformation => extended_length(),
            D::GeneralFeatureManagement => general_features(),
            D::PasswordStatus => self.contents.passwords.status_bytes().to_vec(),
            D::KeyInformation => self.contents.keys.information(),
            // The counter stays at zero: the card signs nothing.
            D::SecuritySupportTemplate => object(0x0093, &[0, 0, 0]),
            D::CardholderCertificate => objects.certificates[instance].clone(),
            D::Kdf => objects.kdf.clone(),
            D::AlgorithmInformation => Keys::supported_algorithms(),
            _ => return Err(Status::ReferencedDataNotFound),
        })
    }

    fn application_related_data(&self) -> Vec<u8> {
        let keys = &self.contents.keys;
        let discretionary = [
            object(0x00C0, &extended_capabilities()),
            object(0x00C1, keys.attributes(KeyRef::Signature)),
            object(0x00C2, keys.attributes(KeyRef::Decryption)),
            object(0x00C3, keys.attributes(KeyRef::Authentication)),
            object(0x00C4, &self.contents.passwords.status_bytes()),
            object(0x00C5, &keys.fingerprints()),
            object(0x00C6, &self.contents.objects.ca_fingerprints.concat()),
            object(0x00CD, &keys.generation_times()),
            object(0x00DE, &keys.information()),
            object(0x00D6, &[self.contents.objects.touch[0], BUTTON]),
            object(0x00D7, &[self.contents.objects.touch[1], BUTTON]),
            object(0x00D8, &[self.contents.objects.touch[2], BUTTON]),
        ]
        .concat();
        [
            object(0x004F, &application_identifier()),
            object(0x5F52, &HISTORICAL_BYTES),
            object(0x7F66, &extended_length()),
            object(0x7F74, &general_features()),
            object(0x0073, &discretionary),
        ]
        .concat()
    }

    /// The instance of an object that a command reaches: the selected one, or else the first.
    fn instance(&self, data_object: DataObject) -> usize {
        match self.session.current {
            Some((current, instance)) if current == data_object => instance,
            _ => 0,
        }
    }

    pub(super) fn select_data(&mut self, apdu: &Apdu<'_>) -> Outcome {
        if apdu.p2 != 0x04 || apdu.p1 > 0x02 {
            return Err(Status::WrongParameters.into());
        }
        // A general reference (60) holding a tag list (5C) of one tag.
        let tag = match *apdu.data {
            [0x60, 0x03, 0x5C, 0x01, low] => u16::from(low),
            [0x60, 0x04, 0x5C, 0x02, high, low] => u16::from_be_bytes([high, low]),
            _ => return Err(Status::IncorrectData.into()),
        };
        let data_object = DataObject::from_tag(tag)
            .filter(|&data_object| readable(data_object))
            .ok_or(Status::ReferencedDataNotFound)?;
        if apdu.p1 != 0 && data_object != DataObject::CardholderCertificate {
            return Err(Status::ReferencedDataNotFound.into());
        }
        self.session.current = Some((data_object, usize::from(apdu.p1)));
        Ok(Vec::new())
    }

    pub(super) fn get_data(&mut self, apdu: &Apdu<'_>) -> Outcome {
        apdu.no_data()?;
        let data_object = addressed(apdu)?;
        if !readable(data_object) {
            return Err(Status::ReferencedDataNotFound.into());
        }
        let instance = self.instance(data_object);
        let value = self.value(data_object, instance)?;
        self.session.current = Some((data_object, instance));
        Ok(value)
    }

    pub(super) fn get_next_data(&mut self, apdu: &Apdu<'_>) -> Outcome {
        apdu.no_data()?;
        if addressed(apdu)? != DataObject::CardholderCertificate {
            return Err(Status::ReferencedDataNotFound.into());
        }
        let Some((DataObject::CardholderCertificate, instance)) = self.session.current else {
            return Err(Status::ConditionsNotSatisfied.into());
        };
        let next = instance + 1;
        let value = self
            .contents
            .objects
            .certificates
            .get(next)
            .ok_or(Status::ReferencedDataNotFound)?
            .clone();
        self.session.current = Some((DataObject::CardholderCertificate, next));
        Ok(value)
    }

    pub(super) fn put_data(&mut self, apdu: &Apdu<'_>) -> Outcome {
        use DataObject as D;
        let data_object = addressed(apdu)?;
        let secure_messaging = matches!(
            data_object,
            D::SecureMessagingEncryptionKey
                | D::SecureMessagingMacKey
                | D::SecureMessagingKeys
                | D::SecureMessagingCertificate
        );
        if !writable(data_object) || secure_messaging {
            return Err(Status::ReferencedDataNotFound.into());
        }
        match data_object {
            D::PrivateUse1 | D::PrivateUse3 => self.require(USER)?,
            _ => self.require(ADMIN)?,
        }
        let instance = self.instance(data_object);
        self.write(data_object, instance, apdu.data)?;
        self.session.current = Some((data_object, instance));
        Ok(Vec::new())
    }

    fn write(
        &mut self,
        data_object: DataObject,
        instance: usize,
        value: &[u8],
    ) -> Result<(), Status> {
        use DataObject as D;
        let special = usize::from(MAX_SPECIAL);
        let keys = &mut self.contents.keys;
        let passwords = &mut self.contents.passwords;
        let objects = &mut self.contents.objects;
        if let Some(index) = private_use_index(data_object) {
            return replace(&mut objects.private_use[index], value, special);
        }
        if let Some(index) = touch_index(data_object) {
            let [touch, features] = fixed(value)?;
            if touch > 0x02 || features != BUTTON {
                return Err(Status::IncorrectData);
            }
            // Permanently enabled stays.
            if objects.touch[index] == 0x02 {
                return Err(Status::ConditionsNotSatisfied);
            }
            objects.touch[index] = touch;
            return Ok(());
        }
        match data_object {
            D::Name => replace(&mut objects.name, value, 39)?,
            D::LoginData => replace(&mut objects.login, value, special)?,
            D::LanguagePreferences => {
                if value.len() % 2 != 0 {
                    return Err(Status::IncorrectData);
                }
                replace(&mut objects.languages, value, 8)?;
            }
            D::Sex => {
                let [sex] = fixed(value)?;
                if !matches!(sex, 0x30 | 0x31 | 0x32 | 0x39) {
                    return Err(Status::IncorrectData);
                }
                objects.sex = sex;
            }
            D::Url => replace(&mut objects.url, value, special)?,
            D::CardholderCertificate => replace(
                &mut objects.certificates[instance],
                value,
                usize::from(MAX_CERTIFICATE),
            )?,
            D::Kdf => replace(&mut objects.kdf, value, special)?,
            D::AlgorithmAttributesSignature => keys.set_attributes(KeyRef::Signature, value)?,
            D::AlgorithmAttributesDecryption => keys.set_attributes(KeyRef::Decryption, value)?,
            D::AlgorithmAttributesAuthentication => {
                keys.set_attributes(KeyRef::Authentication, value)?;
            }
            D::PasswordStatus => passwords.put_status(value)?,
            D::FingerprintSignature => keys.slot(KeyRef::Signature).fingerprint = fixed(value)?,
            D::FingerprintDecryption => keys.slot(KeyRef::Decryption).fingerprint = fixed(value)?,
            D::FingerprintAuthentication => {
                keys.slot(KeyRef::Authentication).fingerprint = fixed(value)?;
            }
            D::CaFingerprint1 => objects.ca_fingerprints[0] = fixed(value)?,
            D::CaFingerprint2 => objects.ca_fingerprints[1] = fixed(value)?,
            D::CaFingerprint3 => objects.ca_fingerprints[2] = fixed(value)?,
            D::GenerationTimeSignature => keys.slot(KeyRef::Signature).time = fixed(value)?,
            D::GenerationTimeDecryption => keys.slot(KeyRef::Decryption).time = fixed(value)?,
            D::GenerationTimeAuthentication => {
                keys.slot(KeyRef::Authentication).time = fixed(value)?;
            }
            D::ResettingCode => passwords.put_resetting_code(value)?,
            // Only that there is an AES key is kept, never the key.
            D::AesKey => {
                if !matches!(value.len(), 0 | 16 | 32) {
                    return Err(Status::IncorrectData);
                }
                keys.aes = !value.is_empty();
            }
            _ => return Err(Status::ReferencedDataNotFound),
        }
        Ok(())
    }
}
