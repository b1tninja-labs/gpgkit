//! VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER, the retry counters and the two password formats (specification
//! sections 4.3 and 7.2.2 to 7.2.4).

use super::apdu::Apdu;
use super::{EmulatedCard, Outcome};
use crate::Status;

/// The tries after a correct password.
const TRIES: u8 = 3;
/// The longest password and resetting code.
const MAX_LENGTH: u8 = 127;
/// Bit 8 of a password status byte: the password comes as a PIN block of format 2.
const PIN_BLOCK_BIT: u8 = 0x80;
/// The length of a PIN block of format 2.
const PIN_BLOCK: usize = 8;

/// The digits in a PIN block of format 2 (section 7.2.2), as the characters that stand for them.
///
/// The block is sixteen half bytes: 2, the number of digits from 4 to 12, the digits, and `F` to the end.
fn pin_block_digits(block: &[u8]) -> Option<Vec<u8>> {
    let block: &[u8; PIN_BLOCK] = block.try_into().ok()?;
    let mut nibbles = block.iter().flat_map(|byte| [byte >> 4, byte & 0x0F]);
    let (control, count) = (nibbles.next()?, nibbles.next()?);
    if control != 0x2 || !(4..=12).contains(&count) {
        return None;
    }
    let digits: Vec<u8> = nibbles.by_ref().take(usize::from(count)).collect();
    if digits.iter().any(|&digit| digit > 9) || nibbles.any(|fill| fill != 0xF) {
        return None;
    }
    Some(digits.into_iter().map(|digit| b'0' + digit).collect())
}

/// The password that a data field, all of it, stands for.
fn decode(data: &[u8], pin_block: bool) -> Result<Vec<u8>, Status> {
    if pin_block {
        pin_block_digits(data).ok_or(Status::IncorrectData)
    } else {
        Ok(data.to_vec())
    }
}

/// A password with its retry counter.
pub(super) struct Secret {
    value: Vec<u8>,
    pub(super) tries: u8,
    minimum: usize,
}

impl Secret {
    fn new(value: &[u8], tries: u8, minimum: usize) -> Self {
        Self {
            value: value.to_vec(),
            tries,
            minimum,
        }
    }

    fn unblocked(&self) -> Result<(), Status> {
        if self.tries == 0 {
            Err(Status::AuthenticationBlocked)
        } else {
            Ok(())
        }
    }

    /// Compares and counts.
    fn check(&mut self, offered: &[u8]) -> Result<(), Status> {
        self.unblocked()?;
        if offered == self.value {
            self.tries = TRIES;
            Ok(())
        } else {
            self.tries -= 1;
            Err(Status::SecurityStatusNotSatisfied)
        }
    }

    /// Compares what a data field stands for. A field that is no PIN block, where one is due, costs no try.
    fn offer(&mut self, data: &[u8], pin_block: bool) -> Result<(), Status> {
        self.unblocked()?;
        let offered = decode(data, pin_block)?;
        self.check(&offered)
    }

    /// Checks the old value at the front of the data and gives what follows it.
    fn check_prefix<'a>(&mut self, data: &'a [u8], pin_block: bool) -> Result<&'a [u8], Status> {
        self.unblocked()?;
        let length = if pin_block {
            PIN_BLOCK
        } else {
            self.value.len()
        };
        let (offered, rest) = data.split_at(length.min(data.len()));
        self.offer(offered, pin_block)?;
        Ok(rest)
    }

    fn accepts(&self, new: &[u8]) -> Result<(), Status> {
        if new.len() < self.minimum || new.len() > usize::from(MAX_LENGTH) {
            return Err(Status::IncorrectData);
        }
        Ok(())
    }

    fn set(&mut self, new: &[u8]) {
        self.value = new.to_vec();
        self.tries = TRIES;
    }
}

/// PW1, PW3 and the resetting code.
pub(super) struct Passwords {
    pub(super) user: Secret,
    pub(super) admin: Secret,
    pub(super) resetting_code: Secret,
    /// The first password status byte: whether PW1 (`81`) serves for several signatures.
    pub(super) signing_stays_verified: u8,
    /// Whether every password and the resetting code come as PIN blocks of format 2. What is kept is the password
    /// itself, whichever way it comes.
    pin_block: bool,
}

impl Default for Passwords {
    /// The default passwords of section 4.3.1; no resetting code.
    fn default() -> Self {
        Self {
            user: Secret::new(b"123456", TRIES, 6),
            admin: Secret::new(b"12345678", TRIES, 8),
            resetting_code: Secret::new(b"", 0, 8),
            signing_stays_verified: 0x00,
            pin_block: false,
        }
    }
}

impl Passwords {
    /// Sets or, for no bytes, removes the resetting code.
    pub(super) fn put_resetting_code(&mut self, value: &[u8]) -> Result<(), Status> {
        if value.is_empty() {
            self.resetting_code.value.clear();
            self.resetting_code.tries = 0;
        } else {
            let code = decode(value, self.pin_block)?;
            self.resetting_code.accepts(&code)?;
            self.resetting_code.set(&code);
        }
        Ok(())
    }

    /// PUT DATA of the password status bytes: the first alone, or the first four, of which only the first byte and
    /// the format, the same for both passwords, may change.
    pub(super) fn put_status(&mut self, value: &[u8]) -> Result<(), Status> {
        let (validity, pin_block) = match *value {
            [validity] => (validity, self.pin_block),
            [validity, user, MAX_LENGTH, admin]
                if user & !PIN_BLOCK_BIT == MAX_LENGTH && user == admin =>
            {
                (validity, user & PIN_BLOCK_BIT != 0)
            }
            _ => return Err(Status::IncorrectData),
        };
        if validity > 0x01 {
            return Err(Status::IncorrectData);
        }
        self.signing_stays_verified = validity;
        self.pin_block = pin_block;
        Ok(())
    }

    pub(super) fn admin_blocked(&self) -> bool {
        self.admin.tries == 0
    }

    /// The seven password status bytes.
    pub(super) fn status_bytes(&self) -> [u8; 7] {
        let format = if self.pin_block { PIN_BLOCK_BIT } else { 0 };
        [
            self.signing_stays_verified,
            MAX_LENGTH | format,
            MAX_LENGTH,
            MAX_LENGTH | format,
            self.user.tries,
            self.resetting_code.tries,
            self.admin.tries,
        ]
    }
}

/// The index into the verification flags for `P2`.
pub(super) const SIGNING: usize = 0;
pub(super) const USER: usize = 1;
pub(super) const ADMIN: usize = 2;

impl EmulatedCard {
    pub(super) fn require(&self, password: usize) -> Result<(), Status> {
        if self.session.verified[password] {
            Ok(())
        } else {
            Err(Status::SecurityStatusNotSatisfied)
        }
    }

    pub(super) fn require_admin(&self) -> Result<(), Status> {
        self.require(ADMIN)
    }

    pub(super) fn verify(&mut self, apdu: &Apdu<'_>) -> Outcome {
        let which = match apdu.p2 {
            0x81 => SIGNING,
            0x82 => USER,
            0x83 => ADMIN,
            _ => return Err(Status::WrongParameters.into()),
        };
        let passwords = &mut self.contents.passwords;
        let secret = if which == ADMIN {
            &mut passwords.admin
        } else {
            &mut passwords.user
        };
        match apdu.p1 {
            0x00 if apdu.data.is_empty() => {
                if !self.session.verified[which] {
                    return Err(Status::NotVerified {
                        retries: secret.tries,
                    }
                    .into());
                }
            }
            0x00 => {
                let result = secret.offer(apdu.data, passwords.pin_block);
                self.session.verified[which] = result.is_ok();
                // Both uses of PW1 are lost when it blocks.
                if secret.tries == 0 && which != ADMIN {
                    self.session.verified[SIGNING] = false;
                    self.session.verified[USER] = false;
                }
                result?;
            }
            0xFF => {
                apdu.no_data()?;
                self.session.verified[which] = false;
            }
            _ => return Err(Status::WrongParameters.into()),
        }
        Ok(Vec::new())
    }

    pub(super) fn change_reference_data(&mut self, apdu: &Apdu<'_>) -> Outcome {
        let pin_block = self.contents.passwords.pin_block;
        let (secret, flags): (_, &[usize]) = match (apdu.p1, apdu.p2) {
            (0x00, 0x81) => (&mut self.contents.passwords.user, &[SIGNING, USER]),
            (0x00, 0x83) => (&mut self.contents.passwords.admin, &[ADMIN]),
            _ => return Err(Status::WrongParameters.into()),
        };
        // Right or wrong, the password has to be verified again.
        for &flag in flags {
            self.session.verified[flag] = false;
        }
        let rest = secret.check_prefix(apdu.data, pin_block)?;
        let new = decode(rest, pin_block)?;
        secret.accepts(&new)?;
        secret.set(&new);
        Ok(Vec::new())
    }

    pub(super) fn reset_retry_counter(&mut self, apdu: &Apdu<'_>) -> Outcome {
        if apdu.p2 != 0x81 {
            return Err(Status::WrongParameters.into());
        }
        let pin_block = self.contents.passwords.pin_block;
        let rest = match apdu.p1 {
            0x00 => self
                .contents
                .passwords
                .resetting_code
                .check_prefix(apdu.data, pin_block)?,
            0x02 => {
                self.require_admin()?;
                apdu.data
            }
            _ => return Err(Status::WrongParameters.into()),
        };
        let new = decode(rest, pin_block)?;
        self.contents.passwords.user.accepts(&new)?;
        self.contents.passwords.user.set(&new);
        self.session.verified[SIGNING] = false;
        self.session.verified[USER] = false;
        Ok(Vec::new())
    }
}
