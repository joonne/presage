//! Turning on registration lock for a primary device's account.

use libsignal_service::configuration::Endpoint;
use libsignal_service::prelude::ServiceError;
use libsignal_service::push_service::HttpAuthOverride;
use reqwest::Method;

use super::registered::current_account_attributes;
use super::{Manager, Registered};
use crate::store::Store;
use crate::Error;

impl<S: Store> Manager<S, Registered> {
    /// Turns registration lock on, with the lock the account key derives,
    /// and keeps it on with each connection from now on. Back the account
    /// key up under a PIN first, or the number cannot be registered again.
    ///
    /// Sent over HTTPS rather than the authenticated websocket: another
    /// process may hold that one, and a second would push it off.
    pub async fn turn_on_registration_lock(&mut self) -> Result<(), Error<S::Error>> {
        self.store.store_registration_lock(true).await?;
        let sent = self.send_account_attributes().await;
        if sent.is_err() {
            self.store.store_registration_lock(false).await?;
        }
        sent
    }

    async fn send_account_attributes(&self) -> Result<(), Error<S::Error>> {
        let attributes = current_account_attributes(&self.store, self.registration_data()).await?;
        self.state
            .identified_push_service()
            .request(
                Method::PUT,
                Endpoint::service("/v1/accounts/attributes"),
                HttpAuthOverride::NoOverride,
            )?
            .json(&attributes)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(ServiceError::from)?;
        Ok(())
    }
}
