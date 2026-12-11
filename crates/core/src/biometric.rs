//! Unlocking with Touch ID, Face ID or Windows Hello.
//!
//! When it is turned on, the account key is encrypted with a random 256-bit
//! *device key*, and the device key is handed to the operating system, which
//! releases it only after a successful biometric check (the keychain on Apple
//! platforms; on Windows the device key is derived from a Windows Hello
//! signature and never stored). This module holds the platform-independent
//! part: the encrypted account key and the rule that the master password is
//! needed again after [`BiometricUnlock::MAX_DAYS`] days.
//!
//! On Windows the master password can also be asked for after every restart
//! of the app or the device ([`BiometricUnlock::needs_password_after_restart`]).
//! Then the encrypted account key is not stored at all: nothing on the disk
//! opens the vault, not even with the device key. While the app is locked it
//! keeps the account key in its own memory, and the device key only proves
//! that Windows Hello said yes ([`BiometricUnlock::check_device_key`]).

use serde::{Deserialize, Serialize};

use crate::crypto::{decrypt, encrypt, EncString, SymmetricKey};
use crate::util::now;
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiometricUnlock {
    pub account_id: String,
    /// The account key, encrypted with the device key. None when the master
    /// password is needed after a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_account_key: Option<EncString>,
    /// Nothing, encrypted with the device key: tells whether a device key is
    /// this one without the account key. Missing in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key_check: Option<EncString>,
    /// When the master password was last entered on this device.
    pub password_entered_at: i64,
}

fn aad(account_id: &str) -> Vec<u8> {
    format!("2secret/v1/biometric/{account_id}").into_bytes()
}

fn check_aad(account_id: &str) -> Vec<u8> {
    format!("2secret/v1/biometric-check/{account_id}").into_bytes()
}

fn password_needed() -> Error {
    Error::invalid("enter your master password")
}

impl BiometricUnlock {
    /// Biometric unlock stops working when the master password has not been
    /// entered for this long, so it is not forgotten.
    pub const MAX_DAYS: i64 = 14;

    pub fn new(account_id: &str, account_key: &SymmetricKey, device_key: &SymmetricKey) -> Self {
        Self {
            account_id: account_id.to_string(),
            wrapped_account_key: Some(encrypt(device_key, account_key.as_bytes(), &aad(account_id))),
            device_key_check: Some(encrypt(device_key, &[], &check_aad(account_id))),
            password_entered_at: now(),
        }
    }

    /// The account key, if `device_key` is the one released by the
    /// operating system and the master password was entered recently enough.
    /// When the master password is needed after a restart, it is `held`: the
    /// account key that the app kept in its memory while locked (None after
    /// a restart).
    pub fn account_key(&self, device_key: &SymmetricKey, held: Option<SymmetricKey>) -> Result<SymmetricKey> {
        if self.password_required() {
            return Err(password_needed());
        }
        match &self.wrapped_account_key {
            Some(wrapped) => {
                let bytes = decrypt(device_key, wrapped, &aad(&self.account_id))?;
                SymmetricKey::from_slice(&bytes)
            }
            None => {
                self.check_device_key(device_key)?;
                held.ok_or_else(password_needed)
            }
        }
    }

    /// Whether `device_key` is this record's (regardless of the 14 days).
    pub fn check_device_key(&self, device_key: &SymmetricKey) -> Result<()> {
        match (&self.device_key_check, &self.wrapped_account_key) {
            (Some(check), _) => decrypt(device_key, check, &check_aad(&self.account_id)).map(drop),
            (None, Some(wrapped)) => decrypt(device_key, wrapped, &aad(&self.account_id)).map(drop),
            (None, None) => Err(Error::Decryption),
        }
    }

    /// True when the master password is needed after every restart of the
    /// app or the device: no encrypted account key is stored.
    pub fn needs_password_after_restart(&self) -> bool {
        self.wrapped_account_key.is_none()
    }

    /// Ask for the master password after a restart (`on`), or not. Takes the
    /// device key, which Windows Hello only releases after asking, and, to
    /// store it again, the account key.
    pub fn set_password_after_restart(
        &mut self,
        on: bool,
        account_key: &SymmetricKey,
        device_key: &SymmetricKey,
    ) -> Result<()> {
        self.check_device_key(device_key)?;
        self.device_key_check = Some(encrypt(device_key, &[], &check_aad(&self.account_id)));
        self.wrapped_account_key = (!on).then(|| encrypt(device_key, account_key.as_bytes(), &aad(&self.account_id)));
        Ok(())
    }

    /// True when the master password has to be entered first.
    pub fn password_required(&self) -> bool {
        let age = now() - self.password_entered_at;
        !(0..Self::MAX_DAYS * 86_400).contains(&age)
    }

    /// The master password was just entered.
    pub fn password_entered(&mut self) {
        self.password_entered_at = now();
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("serialization cannot fail")
    }

    pub fn from_json(s: &str) -> Result<Self> {
        Ok(serde_json::from_str(s)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_key_releases_the_account_key() {
        let (account_key, device_key) = (SymmetricKey::generate(), SymmetricKey::generate());
        let unlock = BiometricUnlock::new("acc", &account_key, &device_key);
        assert_eq!(unlock.account_key(&device_key, None).unwrap(), account_key);
        assert!(unlock.account_key(&SymmetricKey::generate(), None).is_err());
        assert!(unlock.check_device_key(&device_key).is_ok());
        assert!(unlock.check_device_key(&SymmetricKey::generate()).is_err());

        // Bound to the account it was made for.
        let mut other = unlock.clone();
        other.account_id = "other".into();
        assert!(other.account_key(&device_key, None).is_err());
        assert!(other.check_device_key(&device_key).is_err());

        let restored = BiometricUnlock::from_json(&unlock.to_json()).unwrap();
        assert_eq!(restored, unlock);
    }

    #[test]
    fn master_password_is_needed_every_two_weeks() {
        let device_key = SymmetricKey::generate();
        let mut unlock = BiometricUnlock::new("acc", &SymmetricKey::generate(), &device_key);
        assert!(!unlock.password_required());
        unlock.password_entered_at -= BiometricUnlock::MAX_DAYS * 86_400 + 1;
        assert!(unlock.password_required());
        assert!(unlock.account_key(&device_key, None).is_err());
        unlock.password_entered();
        assert!(unlock.account_key(&device_key, None).is_ok());
        // A clock set back far is not a way around it either.
        unlock.password_entered_at = now() + 86_400;
        assert!(unlock.password_required());
    }

    #[test]
    fn password_after_restart_keeps_the_account_key_off_the_disk() {
        let (account_key, device_key) = (SymmetricKey::generate(), SymmetricKey::generate());
        let mut unlock = BiometricUnlock::new("acc", &account_key, &device_key);
        assert!(!unlock.needs_password_after_restart());

        // Only with this account's device key.
        let mut wrong = unlock.clone();
        assert!(wrong.set_password_after_restart(true, &account_key, &SymmetricKey::generate()).is_err());
        assert_eq!(wrong, unlock);

        unlock.set_password_after_restart(true, &account_key, &device_key).unwrap();
        assert!(unlock.needs_password_after_restart());
        let json = unlock.to_json();
        assert!(!json.contains("wrapped_account_key"));
        let unlock = BiometricUnlock::from_json(&json).unwrap();

        // Nothing stored opens the vault: after a restart nothing is held.
        assert!(unlock.account_key(&device_key, None).is_err());
        // While the app runs it holds the key; the device key must be right.
        assert_eq!(unlock.account_key(&device_key, Some(account_key.clone())).unwrap(), account_key);
        assert!(unlock.account_key(&SymmetricKey::generate(), Some(account_key.clone())).is_err());
        // The 14 days still count.
        let mut old = unlock.clone();
        old.password_entered_at -= BiometricUnlock::MAX_DAYS * 86_400 + 1;
        assert!(old.account_key(&device_key, Some(account_key.clone())).is_err());

        // Turned off again: stored again.
        let mut unlock = unlock;
        unlock.set_password_after_restart(false, &account_key, &device_key).unwrap();
        assert!(!unlock.needs_password_after_restart());
        assert_eq!(unlock.account_key(&device_key, None).unwrap(), account_key);
    }

    #[test]
    fn records_from_before_the_check_still_work() {
        let (account_key, device_key) = (SymmetricKey::generate(), SymmetricKey::generate());
        let new = BiometricUnlock::new("acc", &account_key, &device_key);
        // As 2Secret 1.18 wrote it.
        let wrapped = serde_json::to_string(new.wrapped_account_key.as_ref().unwrap()).unwrap();
        let json = format!(
            r#"{{"account_id":"acc","wrapped_account_key":{wrapped},"password_entered_at":{}}}"#,
            new.password_entered_at
        );
        let mut old = BiometricUnlock::from_json(&json).unwrap();
        assert_eq!(old.device_key_check, None);
        assert_eq!(old.account_key(&device_key, None).unwrap(), account_key);
        assert!(old.check_device_key(&device_key).is_ok());
        assert!(old.check_device_key(&SymmetricKey::generate()).is_err());
        old.set_password_after_restart(true, &account_key, &device_key).unwrap();
        assert!(old.device_key_check.is_some());
        assert!(old.check_device_key(&device_key).is_ok());
    }
}
