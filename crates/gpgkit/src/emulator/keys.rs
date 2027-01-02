//! Key import, GENERATE ASYMMETRIC KEY PAIR, the security operations and MANAGE SECURITY ENVIRONMENT (specification
//! sections 4.4.3.8 to 4.4.3.12, 7.2.10 to 7.2.14, 7.2.18 and chapter 10).

use super::apdu::Apdu;
use super::password::{ADMIN, SIGNING, USER};
use super::{EmulatedCard, KeyDoesNotFit, NeedsCryptography, Outcome, Stop};
use crate::tlv;
use crate::{AlgorithmAttributes, Curve, EcUse, KeyRef, PublicKey, RsaImportFormat, Status};

/// RSA with a modulus of 2048 bits and an exponent of 32, in this import format.
const fn rsa(format: u8) -> [u8; 6] {
    [0x01, 0x08, 0x00, 0x00, 0x20, format]
}

/// Every set of algorithm attributes this card takes for this key.
fn supported(key: KeyRef) -> Vec<Vec<u8>> {
    let id = if key == KeyRef::Decryption {
        0x12
    } else {
        0x13
    };
    let mut out: Vec<Vec<u8>> = [0x01, 0x00, 0x03].map(|format| rsa(format).to_vec()).into();
    for curve in Curve::ALL {
        let plain = [&[id][..], curve.oid()].concat();
        out.push([&plain[..], &[0xFF]].concat());
        out.push(plain);
    }
    out
}

/// A public key the card holds.
#[derive(Clone)]
enum Public {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Ec { point: Vec<u8> },
}

impl Public {
    /// The answer of GENERATE ASYMMETRIC KEY PAIR.
    fn encode(&self) -> Vec<u8> {
        let object = |tag, value: &[u8]| {
            tlv::encode(tag, value).expect("a public key that fits its attributes is short")
        };
        let parts = match self {
            Self::Rsa { modulus, exponent } => {
                [object(0x81, modulus), object(0x82, exponent)].concat()
            }
            Self::Ec { point } => object(0x86, point),
        };
        object(0x7F49, &parts)
    }

    /// Whether this is a key of the kind and lengths the attributes name.
    fn fits(&self, attributes: AlgorithmAttributes<'_>) -> bool {
        match (self, attributes) {
            (
                Self::Rsa { modulus, exponent },
                AlgorithmAttributes::Rsa {
                    modulus_bits,
                    exponent_bits,
                    ..
                },
            ) => {
                modulus.len() == usize::from(modulus_bits / 8)
                    && !exponent.is_empty()
                    && exponent.len() <= usize::from(exponent_bits.div_ceil(8))
            }
            // An uncompressed point: 04, x, y.
            (Self::Ec { point }, AlgorithmAttributes::Ec { oid, .. }) => Curve::from_oid(oid)
                .is_some_and(|curve| {
                    point.len() == 1 + 2 * curve.field_size() && point.first() == Some(&0x04)
                }),
            _ => false,
        }
    }
}

/// Where the key of a slot came from, as the key information codes it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    NotPresent = 0,
    Generated = 1,
    Imported = 2,
}

/// One of the three keys. No private part is ever kept.
pub(super) struct Slot {
    attributes: Vec<u8>,
    origin: Origin,
    public: Option<Public>,
    staged: Option<Public>,
    pub(super) fingerprint: [u8; 20],
    pub(super) time: [u8; 4],
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            // RSA 2048, imported with its modulus.
            attributes: rsa(0x01).to_vec(),
            origin: Origin::NotPresent,
            public: None,
            staged: None,
            fingerprint: [0; 20],
            time: [0; 4],
        }
    }
}

/// The most the signature counter can hold in its three bytes.
const MAX_SIGNATURES: u32 = 0x00FF_FFFF;

/// The three keys, whether there is an AES key, the signature counter and the staged answers.
#[derive(Default)]
pub(super) struct Keys {
    slots: [Slot; 3],
    pub(super) aes: bool,
    signatures: u32,
    pub(super) staged_signature: Option<Vec<u8>>,
    pub(super) staged_authentication: Option<Vec<u8>>,
}

const ALL: [KeyRef; 3] = [
    KeyRef::Signature,
    KeyRef::Decryption,
    KeyRef::Authentication,
];

const fn index(key: KeyRef) -> usize {
    match key {
        KeyRef::Signature => 0,
        KeyRef::Decryption => 1,
        KeyRef::Authentication => 2,
    }
}

impl Keys {
    pub(super) fn slot(&mut self, key: KeyRef) -> &mut Slot {
        &mut self.slots[index(key)]
    }

    pub(super) fn attributes(&self, key: KeyRef) -> &[u8] {
        &self.slots[index(key)].attributes
    }

    fn algorithm(&self, key: KeyRef) -> AlgorithmAttributes<'_> {
        AlgorithmAttributes::parse(key, self.attributes(key))
            .expect("only supported attributes are stored")
    }

    /// Other attributes than before remove the key.
    pub(super) fn set_attributes(&mut self, key: KeyRef, value: &[u8]) -> Result<(), Status> {
        if !supported(key).iter().any(|known| known == value) {
            return Err(Status::IncorrectData);
        }
        let slot = self.slot(key);
        if slot.attributes != value {
            slot.attributes = value.to_vec();
            slot.origin = Origin::NotPresent;
            slot.public = None;
            slot.staged = None;
        }
        Ok(())
    }

    pub(super) fn stage(
        &mut self,
        key: KeyRef,
        public: PublicKey<'_>,
    ) -> Result<(), KeyDoesNotFit> {
        let public = match public {
            PublicKey::Rsa { modulus, exponent } => Public::Rsa {
                modulus: modulus.to_vec(),
                exponent: exponent.to_vec(),
            },
            PublicKey::Ec { point } => Public::Ec {
                point: point.to_vec(),
            },
        };
        if !public.fits(self.algorithm(key)) {
            return Err(KeyDoesNotFit);
        }
        self.slot(key).staged = Some(public);
        Ok(())
    }

    /// A new signature key, made or imported, starts the count again.
    fn replaced(&mut self, key: KeyRef) {
        if key == KeyRef::Signature {
            self.signatures = 0;
        }
    }

    fn count_signature(&mut self) {
        self.signatures = (self.signatures + 1).min(MAX_SIGNATURES);
    }

    /// The signature counter as its data object codes it.
    pub(super) fn signature_count(&self) -> [u8; 3] {
        let [_, high, middle, low] = self.signatures.to_be_bytes();
        [high, middle, low]
    }

    pub(super) fn information(&self) -> Vec<u8> {
        ALL.iter()
            .flat_map(|&key| [key.number(), self.slots[index(key)].origin as u8])
            .collect()
    }

    pub(super) fn fingerprints(&self) -> Vec<u8> {
        self.slots
            .iter()
            .flat_map(|slot| slot.fingerprint)
            .collect()
    }

    pub(super) fn generation_times(&self) -> Vec<u8> {
        self.slots.iter().flat_map(|slot| slot.time).collect()
    }

    pub(super) fn supported_algorithms() -> Vec<u8> {
        let mut out = Vec::new();
        for (key, tag) in ALL.into_iter().zip([0x00C1, 0x00C2, 0x00C3]) {
            for attributes in supported(key) {
                out.extend(tlv::encode(tag, &attributes).expect("attributes are short"));
            }
        }
        out
    }

    fn present(&self, key: KeyRef) -> Result<(), Status> {
        if self.slots[index(key)].origin == Origin::NotPresent {
            return Err(Status::ReferencedDataNotFound);
        }
        Ok(())
    }

    /// The public part of an imported key, if the import brought one.
    fn imported_public(
        &self,
        key: KeyRef,
        parts: &[(u16, &[u8])],
    ) -> Result<Option<Public>, Status> {
        let public = match self.algorithm(key) {
            AlgorithmAttributes::Rsa {
                modulus_bits,
                exponent_bits,
                import,
            } => {
                use RsaImportFormat as F;
                let (crt, with_modulus) = match import {
                    F::Standard => (false, false),
                    F::StandardWithModulus => (false, true),
                    F::Crt => (true, false),
                    F::CrtWithModulus => (true, true),
                };
                let modulus = usize::from(modulus_bits / 8);
                let prime = modulus / 2;
                let mut wanted = vec![0x91, 0x92, 0x93];
                if crt {
                    wanted.extend([0x94, 0x95, 0x96]);
                }
                if with_modulus {
                    wanted.push(0x97);
                }
                if !parts.iter().map(|&(tag, _)| tag).eq(wanted) {
                    return Err(Status::IncorrectData);
                }
                for &(tag, value) in parts {
                    let fits = match tag {
                        0x91 => {
                            !value.is_empty()
                                && value.len() <= usize::from(exponent_bits.div_ceil(8))
                        }
                        0x97 => value.len() == modulus,
                        _ => value.len() == prime,
                    };
                    if !fits {
                        return Err(Status::IncorrectData);
                    }
                }
                match (parts.first(), parts.last()) {
                    (Some(&(_, exponent)), Some(&(0x97, modulus))) => Some(Public::Rsa {
                        modulus: modulus.to_vec(),
                        exponent: exponent.to_vec(),
                    }),
                    _ => None,
                }
            }
            attributes @ AlgorithmAttributes::Ec {
                oid,
                import_with_public_key,
                ..
            } => {
                let size = Curve::from_oid(oid)
                    .ok_or(Status::IncorrectData)?
                    .field_size();
                match *parts {
                    [(0x92, private)] if !import_with_public_key && private.len() == size => None,
                    [(0x92, private), (0x99, point)]
                        if import_with_public_key && private.len() == size =>
                    {
                        let public = Public::Ec {
                            point: point.to_vec(),
                        };
                        if !public.fits(attributes) {
                            return Err(Status::IncorrectData);
                        }
                        Some(public)
                    }
                    _ => return Err(Status::IncorrectData),
                }
            }
            AlgorithmAttributes::Other { .. } => return Err(Status::IncorrectData),
        };
        Ok(public)
    }
}

/// The key a control reference template names, in its short or extended form, and what follows the template.
fn control_reference(data: &[u8]) -> Result<(KeyRef, &[u8]), Status> {
    let (tag, value, rest) = tlv::split(data).map_err(|_| Status::IncorrectData)?;
    let key = match tag {
        0xB6 => KeyRef::Signature,
        0xB8 => KeyRef::Decryption,
        0xA4 => KeyRef::Authentication,
        _ => return Err(Status::IncorrectData),
    };
    match *value {
        [] => Ok((key, rest)),
        [0x84, 0x01, number] if number == key.number() => Ok((key, rest)),
        _ => Err(Status::IncorrectData),
    }
}

/// A data object with this tag, and what follows it.
fn expect_object(tag: u16, data: &[u8]) -> Result<(&[u8], &[u8]), Status> {
    match tlv::split(data) {
        Ok((found, value, rest)) if found == tag => Ok((value, rest)),
        _ => Err(Status::IncorrectData),
    }
}

/// The parts of a private key: each tag with its value.
type Parts<'a> = Vec<(u16, &'a [u8])>;

/// The key and the parts of an extended header list.
fn header_list(data: &[u8]) -> Result<(KeyRef, Parts<'_>), Status> {
    let (list, after) = expect_object(0x4D, data)?;
    let (key, rest) = control_reference(list)?;
    let (mut template, rest) = expect_object(0x7F48, rest)?;
    let (mut values, rest) = expect_object(0x5F48, rest)?;
    if !after.is_empty() || !rest.is_empty() {
        return Err(Status::IncorrectData);
    }
    let mut parts = Vec::new();
    while !template.is_empty() {
        let (tag, length, next) = tlv::split_header(template).map_err(|_| Status::IncorrectData)?;
        if length > values.len() {
            return Err(Status::IncorrectData);
        }
        let (value, left) = values.split_at(length);
        parts.push((tag, value));
        template = next;
        values = left;
    }
    if !values.is_empty() {
        return Err(Status::IncorrectData);
    }
    Ok((key, parts))
}

impl EmulatedCard {
    /// Checks the parts against the attributes, then forgets all of them but the public ones.
    pub(super) fn import_key(&mut self, apdu: &Apdu<'_>) -> Outcome {
        apdu.parameters(0x3F, 0xFF)?;
        self.require(ADMIN)?;
        let (key, parts) = header_list(apdu.data)?;
        let public = self.contents.keys.imported_public(key, &parts)?;
        let slot = self.contents.keys.slot(key);
        slot.origin = Origin::Imported;
        slot.public = public;
        self.contents.keys.replaced(key);
        Ok(Vec::new())
    }

    pub(super) fn generate(&mut self, apdu: &Apdu<'_>) -> Outcome {
        if apdu.p2 != 0x00 || !matches!(apdu.p1, 0x80 | 0x81) {
            return Err(Status::WrongParameters.into());
        }
        let (key, rest) = control_reference(apdu.data)?;
        if !rest.is_empty() {
            return Err(Status::IncorrectData.into());
        }
        if apdu.p1 == 0x80 {
            self.require(ADMIN)?;
            let slot = self.contents.keys.slot(key);
            let public = slot.staged.take().ok_or(NeedsCryptography::KeyGeneration)?;
            let answer = public.encode();
            slot.origin = Origin::Generated;
            slot.public = Some(public);
            self.contents.keys.replaced(key);
            return Ok(answer);
        }
        self.contents.keys.present(key)?;
        match &self.contents.keys.slot(key).public {
            Some(public) => Ok(public.encode()),
            None => Err(NeedsCryptography::PublicKeyDerivation.into()),
        }
    }

    /// A card with a button waits for it when the flag says so. No one presses the button of this card.
    fn untouched(&self, operation: usize) -> Result<(), Status> {
        if self.contents.objects.touch[operation] == 0x00 {
            Ok(())
        } else {
            Err(Status::SecurityRelatedIssue)
        }
    }

    /// For RSA, the input may take at most 40 % of the modulus.
    fn check_input(&self, key: KeyRef, input: &[u8]) -> Result<(), Status> {
        let too_long = match self.contents.keys.algorithm(key) {
            AlgorithmAttributes::Rsa { modulus_bits, .. } => {
                input.len() * 10 > usize::from(modulus_bits / 8) * 4
            }
            _ => false,
        };
        if input.is_empty() || too_long {
            return Err(Status::IncorrectData);
        }
        Ok(())
    }

    pub(super) fn security_operation(&mut self, apdu: &Apdu<'_>) -> Outcome {
        match (apdu.p1, apdu.p2) {
            (0x9E, 0x9A) => self.sign(apdu.data),
            (0x80, 0x86) => self.decipher(apdu.data),
            (0x86, 0x80) => self.encipher(apdu.data),
            _ => Err(Status::WrongParameters.into()),
        }
    }

    fn sign(&mut self, input: &[u8]) -> Outcome {
        self.require(SIGNING)?;
        // Whatever follows, a password good for one signature is used up.
        if self.contents.passwords.signing_stays_verified == 0x00 {
            self.session.verified[SIGNING] = false;
        }
        self.contents.keys.present(KeyRef::Signature)?;
        self.check_input(KeyRef::Signature, input)?;
        self.untouched(0)?;
        let keys = &mut self.contents.keys;
        let signature = keys
            .staged_signature
            .take()
            .ok_or(NeedsCryptography::Signature)?;
        keys.count_signature();
        Ok(signature)
    }

    fn decipher(&mut self, data: &[u8]) -> Outcome {
        self.require(USER)?;
        let key = self.session.decipher_key.unwrap_or(KeyRef::Decryption);
        if let [0x02, cryptogram @ ..] = data {
            self.aes_blocks(cryptogram)?;
        } else {
            self.contents.keys.present(key)?;
            let fits = match (self.contents.keys.algorithm(key), data) {
                (AlgorithmAttributes::Rsa { modulus_bits, .. }, [0x00, cryptogram @ ..]) => {
                    cryptogram.len() == usize::from(modulus_bits / 8)
                }
                (AlgorithmAttributes::Ec { oid, .. }, [0xA6, ..]) => external_point(data)
                    .zip(Curve::from_oid(oid))
                    .is_some_and(|(point, curve)| {
                        point.len() == 1 + 2 * curve.field_size() && point[0] == 0x04
                    }),
                _ => false,
            };
            if !fits {
                return Err(Status::IncorrectData.into());
            }
        }
        self.untouched(1)?;
        Err(NeedsCryptography::Decipherment.into())
    }

    fn aes_blocks(&self, data: &[u8]) -> Result<(), Status> {
        if !self.contents.keys.aes {
            return Err(Status::ReferencedDataNotFound);
        }
        if data.is_empty() || data.len() % 16 != 0 {
            return Err(Status::IncorrectData);
        }
        Ok(())
    }

    fn encipher(&mut self, plain: &[u8]) -> Outcome {
        self.require(USER)?;
        self.aes_blocks(plain)?;
        Err(Stop::Crypto(NeedsCryptography::Encipherment))
    }

    pub(super) fn internal_authenticate(&mut self, apdu: &Apdu<'_>) -> Outcome {
        apdu.parameters(0x00, 0x00)?;
        self.require(USER)?;
        let key = self
            .session
            .authenticate_key
            .unwrap_or(KeyRef::Authentication);
        self.contents.keys.present(key)?;
        // The keys of this operation are for ECDSA or RSA; the decryption key may be for ECDH only.
        if matches!(
            self.contents.keys.algorithm(key),
            AlgorithmAttributes::Ec {
                usage: EcUse::Ecdh,
                ..
            }
        ) {
            return Err(Status::ConditionsNotSatisfied.into());
        }
        self.check_input(key, apdu.data)?;
        self.untouched(2)?;
        let staged = self.contents.keys.staged_authentication.take();
        staged.ok_or(NeedsCryptography::Authentication.into())
    }

    pub(super) fn manage_security_environment(&mut self, apdu: &Apdu<'_>) -> Outcome {
        if apdu.p1 != 0x41 || !matches!(apdu.p2, 0xA4 | 0xB8) {
            return Err(Status::WrongParameters.into());
        }
        let key = match *apdu.data {
            [0x83, 0x01, 0x02] => KeyRef::Decryption,
            [0x83, 0x01, 0x03] => KeyRef::Authentication,
            _ => return Err(Status::IncorrectData.into()),
        };
        if apdu.p2 == 0xA4 {
            self.session.authenticate_key = Some(key);
        } else {
            self.session.decipher_key = Some(key);
        }
        Ok(Vec::new())
    }
}

/// The point in the cipher data object of ECDH: `A6` holding `7F49` holding `86`.
fn external_point(data: &[u8]) -> Option<&[u8]> {
    let mut value = data;
    for tag in [0xA6, 0x7F49, 0x86] {
        let (inner, rest) = expect_object(tag, value).ok()?;
        if !rest.is_empty() {
            return None;
        }
        value = inner;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::Keys;

    #[test]
    fn the_signature_counter_stops_at_its_largest_value() {
        let mut keys = Keys {
            signatures: 0x00FF_FFFE,
            ..Keys::default()
        };
        keys.count_signature();
        assert_eq!(keys.signature_count(), [0xFF; 3]);
        keys.count_signature();
        assert_eq!(keys.signature_count(), [0xFF; 3]);
    }
}
