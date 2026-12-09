use libsignal_service::configuration::SignalServers;
use libsignal_service::libsignal_account_keys::SvrKey;
use libsignal_service::prelude::phonenumber::PhoneNumber;
use libsignal_service::protocol::IdentityKeyPair;
use libsignal_service::provisioning::generate_registration_id;
use libsignal_service::push_service::ServiceIds;
use libsignal_service::websocket::account::AccountAttributes;
use libsignal_service::websocket::registration::{RegistrationMethod, VerifyAccountResponse};
use libsignal_service::websocket::{SignalWebSocket, Unidentified};
use libsignal_service::zkgroup::profiles::ProfileKey;
use rand::RngCore;
use tracing::trace;

use crate::manager::registered::{account_attributes, RegistrationData};
use crate::store::Store;
use crate::{Error, Manager};

use super::Registered;

/// Manager state after a successful registration of new main device
///
/// In this state, the user has to confirm the new registration via a validation code.
#[derive(Clone)]
pub struct Confirmation {
    pub(crate) signal_servers: SignalServers,
    pub(crate) phone_number: PhoneNumber,
    pub(crate) password: String,
    pub(crate) session_id: String,
    pub(crate) unidentified_websocket: SignalWebSocket<Unidentified>,
}

impl<S: Store> Manager<S, Confirmation> {
    /// Confirm a newly registered account using the code you
    /// received by SMS or phone call.
    ///
    /// Returns a [registered manager](Manager::load_registered) that you can use
    /// to send and receive messages.
    pub async fn confirm_verification_code(
        self,
        confirmation_code: impl AsRef<str>,
    ) -> Result<Manager<S, Registered>, Error<S::Error>> {
        self.verify_code(confirmation_code)
            .await?
            .register_account(None)
            .await
    }

    /// Submits the code received by SMS or phone call, leaving the account
    /// to be registered.
    pub async fn verify_code(
        self,
        confirmation_code: impl AsRef<str>,
    ) -> Result<Manager<S, Verified>, Error<S::Error>> {
        trace!("confirming verification code");

        let Confirmation {
            signal_servers,
            phone_number,
            password,
            session_id,
            mut unidentified_websocket,
        } = self.state;

        let session = unidentified_websocket
            .submit_verification_code(&session_id, confirmation_code.as_ref())
            .await?;

        trace!("verification code submitted");

        if !session.verified {
            return Err(Error::UnverifiedRegistrationSession);
        }

        Ok(Manager {
            store: self.store,
            state: Verified {
                signal_servers,
                phone_number,
                password,
                session_id: session.id,
                unidentified_websocket,
            },
        })
    }
}

/// Manager state once the code is verified and the account can be registered.
#[derive(Clone)]
pub struct Verified {
    signal_servers: SignalServers,
    phone_number: PhoneNumber,
    password: String,
    session_id: String,
    unidentified_websocket: SignalWebSocket<Unidentified>,
}

impl<S: Store> Manager<S, Verified> {
    /// Registers the account. A number with registration lock is refused
    /// with [`ServiceError::Locked`](libsignal_service::push_service::ServiceError::Locked),
    /// which carries the SVR2 login to restore the SVR key with; try again
    /// with that key. The registration is saved only once Signal accepts it.
    pub async fn register_account(
        &self,
        svr_key: Option<&[u8; 32]>,
    ) -> Result<Manager<S, Registered>, Error<S::Error>> {
        let mut rng = rand::rng();

        let registration_id = generate_registration_id(&mut rng);
        let pni_registration_id = generate_registration_id(&mut rng);

        let Verified {
            signal_servers,
            phone_number,
            password,
            session_id,
            mut unidentified_websocket,
        } = self.state.clone();

        // generate a 32 bytes profile key
        let mut profile_key = [0u8; 32];
        rng.fill_bytes(&mut profile_key);
        let profile_key = ProfileKey::generate(profile_key);

        // generate new identity keys used in `register_account` and below
        self.store
            .set_aci_identity_key_pair(IdentityKeyPair::generate(&mut rng))
            .await?;
        self.store
            .set_pni_identity_key_pair(IdentityKeyPair::generate(&mut rng))
            .await?;

        let skip_device_transfer = true;

        let VerifyAccountResponse {
            aci,
            pni,
            storage_capable: _,
            number: _,
        } = unidentified_websocket
            .register_account(
                &mut rng,
                RegistrationMethod::SessionId(&session_id),
                None, // No GCM token
                registration_attributes(
                    registration_id,
                    pni_registration_id,
                    &profile_key,
                    svr_key,
                ),
                &mut self.store.aci_protocol_store(),
                &mut self.store.pni_protocol_store(),
                skip_device_transfer,
                phone_number.clone(),
                &password,
            )
            .await?;

        let mut manager = Manager {
            store: self.store.clone(),
            state: Registered::with_data(RegistrationData {
                signal_servers,
                device_name: None,
                phone_number,
                service_ids: ServiceIds { aci, pni },
                password,
                device_id: None,
                registration_id,
                pni_registration_id: Some(pni_registration_id),
                profile_key,
                ephemeral_backup_key: None,
            }),
        };

        manager
            .store
            .save_registration_data(&manager.state.data)
            .await?;

        trace!("confirmed! (and registered)");

        Ok(manager)
    }
}

/// The attributes a new primary device registers with. With the SVR key
/// restored under the account's PIN they carry its registration lock.
fn registration_attributes(
    registration_id: u32,
    pni_registration_id: u32,
    profile_key: &ProfileKey,
    svr_key: Option<&[u8; 32]>,
) -> AccountAttributes {
    AccountAttributes {
        registration_lock: svr_key
            .map(|key| hex::encode(SvrKey::new(*key).derive_registration_lock())),
        ..account_attributes(
            registration_id,
            pni_registration_id,
            profile_key,
            None,
            None,
            false,
        )
    }
}

#[cfg(test)]
mod tests {
    use libsignal_service::libsignal_account_keys::AccountEntropyPool;
    use libsignal_service::zkgroup::profiles::ProfileKey;

    use super::registration_attributes;
    use crate::manager::registered::account_attributes;

    #[test]
    fn a_registration_without_a_restored_key_sends_no_registration_lock() {
        let attributes = registration_attributes(1, 2, &ProfileKey::create([3; 32]), None);

        assert_eq!(attributes.registration_lock, None);
    }

    /// The lock a PIN set on the account is the one a re-registration
    /// with the key restored under that PIN sends.
    #[test]
    fn a_registration_with_a_restored_key_sends_the_lock_its_pin_set() {
        let key = AccountEntropyPool::generate(&mut rand::rng());
        let profile_key = ProfileKey::create([3; 32]);
        let set = account_attributes(1, 2, &profile_key, None, Some(&key), true);

        let attributes = registration_attributes(1, 2, &profile_key, Some(&key.derive_svr_key()));

        assert!(attributes.registration_lock.is_some());
        assert_eq!(attributes.registration_lock, set.registration_lock);
    }
}
