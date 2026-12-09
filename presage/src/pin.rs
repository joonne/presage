//! A Signal PIN, and what Secure Value Recovery (SVR2) keeps of the
//! account key under it.

use libsignal_service::libsignal_account_keys::{AccountEntropyPool, PinHash};

/// A PIN of at least four digits, as typed with surrounding spaces removed.
#[derive(Clone, PartialEq, Eq)]
pub struct Pin(String);

/// Keeps the PIN out of logs.
impl std::fmt::Debug for Pin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Pin(..)")
    }
}

/// What SVR2 stores for the account: the account's SVR key encrypted with
/// the PIN, reachable only with the PIN's access key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Svr2Backup {
    pub access_key: [u8; 32],
    pub data: [u8; 48],
}

impl Pin {
    pub fn parse(typed: &str) -> Option<Self> {
        let pin = typed.trim();
        (pin.len() >= 4 && pin.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| Self(pin.to_owned()))
    }
}

/// The backup of `account_key` under `pin`, for the SVR2 user `username`
/// in the enclave group `group_id`.
pub fn backup(
    pin: &Pin,
    username: &str,
    group_id: u64,
    account_key: &AccountEntropyPool,
) -> Svr2Backup {
    let hash = PinHash::create(pin.0.as_bytes(), &PinHash::make_salt(username, group_id))
        .expect("Argon2 takes a PIN of any length");
    Svr2Backup {
        access_key: hash.access_key,
        data: hash.encode_master_key(&account_key.derive_svr_key()),
    }
}

#[cfg(test)]
mod tests {
    use libsignal_service::libsignal_account_keys::{AccountEntropyPool, PinHash};

    use super::{backup, Pin};

    const USERNAME: &str = "a1b2c3";
    const GROUP_ID: u64 = 0x0123_4567_89ab_cdef;

    #[test]
    fn four_digits_are_a_pin() {
        assert!(Pin::parse("1234").is_some());
    }

    #[test]
    fn a_pin_does_not_show_in_debug_output() {
        let pin = Pin::parse("2580").unwrap();

        assert!(!format!("{pin:?}").contains("2580"));
    }

    #[test]
    fn fewer_than_four_digits_are_not_a_pin() {
        assert_eq!(Pin::parse("123"), None);
    }

    #[test]
    fn only_digits_make_a_pin() {
        assert_eq!(Pin::parse("12a4"), None);
    }

    #[test]
    fn spaces_around_a_pin_are_not_part_of_it() {
        assert_eq!(Pin::parse(" 1234 "), Pin::parse("1234"));
    }

    #[test]
    fn the_backup_opens_with_its_pin_to_the_svr_key() {
        let key = AccountEntropyPool::generate(&mut rand::rng());
        let pin = Pin::parse("1234").unwrap();

        let stored = backup(&pin, USERNAME, GROUP_ID, &key);

        let hash = PinHash::create(b"1234", &PinHash::make_salt(USERNAME, GROUP_ID)).unwrap();
        assert_eq!(stored.access_key, hash.access_key);
        assert_eq!(
            hash.decode_master_key(&stored.data),
            Some(key.derive_svr_key())
        );
    }

    #[test]
    fn the_backup_does_not_open_with_another_pin() {
        let key = AccountEntropyPool::generate(&mut rand::rng());
        let pin = Pin::parse("1234").unwrap();

        let stored = backup(&pin, USERNAME, GROUP_ID, &key);

        let other = PinHash::create(b"4321", &PinHash::make_salt(USERNAME, GROUP_ID)).unwrap();
        assert_eq!(other.decode_master_key(&stored.data), None);
    }
}
