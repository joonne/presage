//! Backing the account key up to Secure Value Recovery (SVR2) under a PIN.

use libsignal_net::auth::Auth;
use libsignal_net::connect_state::{ConnectState, ConnectionResources, SUGGESTED_CONNECT_CONFIG};
use libsignal_net::enclave::{AnyEnclaveEndpoint, IntoAttestedConnection};
use libsignal_net::env::{Env, StaticIpOrder};
use libsignal_net::infra::dns::DnsResolver;
use libsignal_net::infra::route::DirectOrProxyProvider;
use libsignal_net::infra::utils::no_network_change_events;
use libsignal_net::infra::ws::attested::AttestedConnection;
use libsignal_net::infra::EnableDomainFronting;
use libsignal_net::svr::SvrConnection;
use libsignal_net::svr2::ops::{do_delete, do_restore};
use libsignal_net::svr2::{BackupSession, Error as Svr2Error};
use libsignal_service::configuration::{Endpoint, SignalServers};
use libsignal_service::prelude::ServiceError;
use libsignal_service::push_service::HttpAuthOverride;
use libsignal_service::websocket::registration::AuthCredentials;
use reqwest::Method;
use serde::Deserialize;

use super::{Manager, Registered};
use crate::pin::{backup, Pin, PinKeys};
use crate::store::Store;
use crate::Error;

/// Guesses of the PIN SVR2 allows before it deletes the backup, as
/// Signal's apps set it.
const MAX_TRIES: u32 = 10;

/// The login for SVR2 the chat server hands out.
#[derive(Deserialize)]
struct Svr2Auth {
    username: String,
    password: String,
}

impl<S: Store> Manager<S, Registered> {
    /// Backs the account key up to SVR2 under `pin`, so registering with
    /// the PIN, here or in Signal's apps, can restore it.
    pub async fn back_up_account_key(&mut self, pin: &Pin) -> Result<(), Error<S::Error>> {
        let account_key = self
            .store
            .fetch_account_entropy_pool()
            .await?
            .ok_or(Error::NoAccountKey)?;
        let auth = self.svr2_auth().await?;
        let env: Env<'static> = self.state.data.signal_servers.into();
        let group_id = group_id(&env).ok_or(Error::Svr2("unknown enclave".into()))?;
        let stored = backup(pin, &auth.username, group_id, &account_key);
        let data = stored.data.to_vec().try_into().map_err(svr2_error)?;
        let max_tries = MAX_TRIES.try_into().map_err(svr2_error)?;

        let mut connection = connect(&env, &auth).await.map_err(svr2_error)?;
        let mut session = BackupSession::start(&mut connection, stored.access_key, data, max_tries)
            .await
            .map_err(svr2_error)?;
        // A backup that went through without its exposure is finished on a
        // new connection; the backup itself must not be repeated.
        session
            .finish(Box::pin(connect(&env, &auth)))
            .await
            .map_err(svr2_error)
    }

    /// Deletes the backup of the account key at SVR2, whatever its PIN.
    pub async fn delete_pin_backup(&self) -> Result<(), Error<S::Error>> {
        let auth = self.svr2_auth().await?;
        let env: Env<'static> = self.state.data.signal_servers.into();
        let mut connection = connect(&env, &auth).await.map_err(svr2_error)?;
        do_delete(&mut connection).await.map_err(svr2_error)
    }

    async fn svr2_auth(&self) -> Result<Auth, Error<S::Error>> {
        let Svr2Auth { username, password } = self
            .state
            .identified_push_service()
            .request(
                Method::GET,
                Endpoint::service("/v2/backup/auth"),
                HttpAuthOverride::NoOverride,
            )?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(ServiceError::from)?
            .json()
            .await
            .map_err(ServiceError::from)?;
        Ok(Auth { username, password })
    }
}

/// Why the account's SVR key could not be restored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// SVR2 deletes the backup once no tries are left.
    #[error("wrong PIN, {tries_left} tries left")]
    WrongPin { tries_left: u32 },
    #[error("no backup of the account key")]
    NoBackup,
    #[error("restoring the account key failed: {0}")]
    Other(String),
}

/// Restores the SVR key backed up under `pin`, with the SVR2 login a
/// registration refused as locked gives. Its registration lock token lets
/// the registration through.
pub async fn restore_svr_key(
    servers: SignalServers,
    login: &AuthCredentials,
    pin: &Pin,
) -> Result<[u8; 32], RestoreError> {
    let env: Env<'static> = servers.into();
    let group_id = group_id(&env).ok_or(RestoreError::Other("unknown enclave".into()))?;
    let auth = Auth {
        username: login.username.clone(),
        password: login.password.clone(),
    };
    let keys = PinKeys::new(pin, &auth.username, group_id);
    let mut connection = connect(&env, &auth).await.map_err(restore_error)?;
    let restored = do_restore(&mut connection, &keys.access_key())
        .await
        .map_err(restore_error)?;
    keys.open(&restored.data)
        .ok_or(RestoreError::Other("the backup does not open".into()))
}

fn restore_error(error: Svr2Error) -> RestoreError {
    match error {
        Svr2Error::RestoreFailed { tries_left } => RestoreError::WrongPin { tries_left },
        Svr2Error::DataMissing => RestoreError::NoBackup,
        error => RestoreError::Other(error.to_string()),
    }
}

/// The group of the current SVR2 enclave, which salts the PIN.
fn group_id(env: &Env<'static>) -> Option<u64> {
    attest::svr2::lookup_groupid(env.svr2.current.params.mr_enclave.as_ref())
}

/// An attested connection to the current SVR2 enclave.
async fn connect(env: &Env<'static>, auth: &Auth) -> Result<AttestedConnection, Svr2Error> {
    let endpoint = &env.svr2.current;
    let connect_state = ConnectState::new(SUGGESTED_CONNECT_CONFIG);
    let network_change_event = no_network_change_events();
    let static_map = std::collections::HashMap::from([endpoint
        .domain_config
        .static_fallback(StaticIpOrder::HARDCODED)]);
    let dns_resolver = DnsResolver::new_with_static_fallback(static_map, &network_change_event);
    let connection_resources = ConnectionResources {
        connect_state: &connect_state,
        dns_resolver: &dns_resolver,
        network_change_event: &network_change_event,
        confirmation_header_name: None,
    };
    let connection = SvrConnection::connect(
        connection_resources,
        endpoint.domain_config.connect.service,
        DirectOrProxyProvider::direct(
            endpoint.enclave_websocket_provider(EnableDomainFronting::No),
        ),
        endpoint.ws_config,
        &endpoint.params,
        auth,
    )
    .await
    .map_err(Svr2Error::from_enclave_error)?;
    Ok(connection.into_labeled_connection().0)
}

fn svr2_error<E: std::error::Error>(error: impl std::fmt::Display) -> Error<E> {
    Error::Svr2(error.to_string())
}

#[cfg(test)]
mod tests {
    use libsignal_net::svr2::Error as Svr2Error;

    use super::{restore_error, RestoreError};

    #[test]
    fn a_refused_restore_is_a_wrong_pin_with_the_tries_left() {
        assert_eq!(
            restore_error(Svr2Error::RestoreFailed { tries_left: 3 }),
            RestoreError::WrongPin { tries_left: 3 }
        );
    }

    #[test]
    fn missing_data_is_no_backup() {
        assert_eq!(
            restore_error(Svr2Error::DataMissing),
            RestoreError::NoBackup
        );
    }

    #[test]
    fn other_enclave_errors_fail_otherwise() {
        assert!(matches!(
            restore_error(Svr2Error::Protocol("unexpected".into())),
            RestoreError::Other(_)
        ));
    }
}
