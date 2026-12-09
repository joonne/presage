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

/// What a PIN derives for the SVR2 user `username` in the enclave group
/// `group_id`: the access key the backup is kept under, and the key that
/// opens it.
pub struct PinKeys(PinHash);

impl PinKeys {
    pub fn new(pin: &Pin, username: &str, group_id: u64) -> Self {
        Self(
            PinHash::create(pin.0.as_bytes(), &PinHash::make_salt(username, group_id))
                .expect("Argon2 takes a PIN of any length"),
        )
    }

    pub fn access_key(&self) -> [u8; 32] {
        self.0.access_key
    }

    /// The SVR key in restored backup `data`, if it opens with this PIN.
    pub fn open(&self, data: &[u8]) -> Option<[u8; 32]> {
        self.0.decode_master_key(data.try_into().ok()?)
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
    let PinKeys(hash) = PinKeys::new(pin, username, group_id);
    Svr2Backup {
        access_key: hash.access_key,
        data: hash.encode_master_key(&account_key.derive_svr_key()),
    }
}

#[cfg(test)]
mod tests {
    use libsignal_service::libsignal_account_keys::AccountEntropyPool;

    use super::{backup, Pin, PinKeys};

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
    fn a_restore_asks_with_the_access_key_the_backup_was_stored_under() {
        let key = AccountEntropyPool::generate(&mut rand::rng());
        let pin = Pin::parse("1234").unwrap();

        let stored = backup(&pin, USERNAME, GROUP_ID, &key);

        assert_eq!(
            PinKeys::new(&pin, USERNAME, GROUP_ID).access_key(),
            stored.access_key
        );
    }

    #[test]
    fn a_restored_backup_opens_with_its_pin_to_the_svr_key() {
        let key = AccountEntropyPool::generate(&mut rand::rng());
        let pin = Pin::parse("1234").unwrap();
        let stored = backup(&pin, USERNAME, GROUP_ID, &key);

        let opened = PinKeys::new(&pin, USERNAME, GROUP_ID).open(&stored.data);

        assert_eq!(opened, Some(key.derive_svr_key()));
    }

    #[test]
    fn a_restored_backup_does_not_open_with_another_pin() {
        let key = AccountEntropyPool::generate(&mut rand::rng());
        let stored = backup(&Pin::parse("1234").unwrap(), USERNAME, GROUP_ID, &key);

        let other = PinKeys::new(&Pin::parse("4321").unwrap(), USERNAME, GROUP_ID);

        assert_eq!(other.open(&stored.data), None);
    }

    #[test]
    fn restored_data_of_another_size_does_not_open() {
        let pin = Pin::parse("1234").unwrap();

        assert_eq!(PinKeys::new(&pin, USERNAME, GROUP_ID).open(&[0; 32]), None);
    }
}
