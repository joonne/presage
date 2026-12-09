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
use libsignal_net::svr2::{BackupSession, Error as Svr2Error};
use libsignal_service::configuration::Endpoint;
use libsignal_service::prelude::ServiceError;
use libsignal_service::push_service::HttpAuthOverride;
use reqwest::Method;
use serde::Deserialize;

use super::{Manager, Registered};
use crate::pin::{backup, Pin};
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
        let endpoint = &env.svr2.current;
        let group_id = attest::svr2::lookup_groupid(endpoint.params.mr_enclave.as_ref())
            .ok_or(Error::Svr2("unknown enclave".into()))?;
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
