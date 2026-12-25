//! VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER and the retry counters (specification sections 4.3 and 7.2.2 to
//! 7.2.4).

use super::apdu::Apdu;
use super::{EmulatedCard, Outcome};
use crate::Status;

/// The tries after a correct password.
const TRIES: u8 = 3;
/// The longest password and resetting code.
pub(super) const MAX_LENGTH: u8 = 127;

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

    /// Compares and counts.
    fn check(&mut self, offered: &[u8]) -> Result<(), Status> {
        if self.tries == 0 {
            return Err(Status::AuthenticationBlocked);
        }
        if offered == self.value {
            self.tries = TRIES;
            Ok(())
        } else {
            self.tries -= 1;
            Err(Status::SecurityStatusNotSatisfied)
        }
    }

    /// Checks the old value at the front of the data and gives what follows it.
    fn check_prefix<'a>(&mut self, data: &'a [u8]) -> Result<&'a [u8], Status> {
        let at = self.value.len().min(data.len());
        let (offered, rest) = data.split_at(at);
        self.check(offered)?;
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
}

impl Default for Passwords {
    /// The default passwords of section 4.3.1; no resetting code.
    fn default() -> Self {
        Self {
            user: Secret::new(b"123456", TRIES, 6),
            admin: Secret::new(b"12345678", TRIES, 8),
            resetting_code: Secret::new(b"", 0, 8),
            signing_stays_verified: 0x00,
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
            self.resetting_code.accepts(value)?;
            self.resetting_code.set(value);
        }
        Ok(())
    }

    pub(super) fn admin_blocked(&self) -> bool {
        self.admin.tries == 0
    }

    /// The seven password status bytes.
    pub(super) fn status_bytes(&self) -> [u8; 7] {
        [
            self.signing_stays_verified,
            MAX_LENGTH,
            MAX_LENGTH,
            MAX_LENGTH,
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
                let result = secret.check(apdu.data);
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
        let (secret, flags): (_, &[usize]) = match (apdu.p1, apdu.p2) {
            (0x00, 0x81) => (&mut self.contents.passwords.user, &[SIGNING, USER]),
            (0x00, 0x83) => (&mut self.contents.passwords.admin, &[ADMIN]),
            _ => return Err(Status::WrongParameters.into()),
        };
        // Right or wrong, the password has to be verified again.
        for &flag in flags {
            self.session.verified[flag] = false;
        }
        let new = secret.check_prefix(apdu.data)?;
        secret.accepts(new)?;
        secret.set(new);
        Ok(Vec::new())
    }

    pub(super) fn reset_retry_counter(&mut self, apdu: &Apdu<'_>) -> Outcome {
        if apdu.p2 != 0x81 {
            return Err(Status::WrongParameters.into());
        }
        let new = match apdu.p1 {
            0x00 => self
                .contents
                .passwords
                .resetting_code
                .check_prefix(apdu.data)?,
            0x02 => {
                self.require_admin()?;
                apdu.data
            }
            _ => return Err(Status::WrongParameters.into()),
        };
        self.contents.passwords.user.accepts(new)?;
        self.contents.passwords.user.set(new);
        self.session.verified[SIGNING] = false;
        self.session.verified[USER] = false;
        Ok(Vec::new())
    }
}
