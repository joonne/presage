//! Turning registration lock on and off for a primary device's account.

use std::future::Future;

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
        self.set_registration_lock(true).await
    }

    /// Turns registration lock off, and keeps it off with each connection.
    pub async fn turn_off_registration_lock(&mut self) -> Result<(), Error<S::Error>> {
        self.set_registration_lock(false).await
    }

    #[cfg(feature = "cdsi")]
    /// Removes the PIN: registration lock off, then the backup of the
    /// account key under it deleted. Done again after a failed delete, it
    /// finishes the job.
    pub async fn remove_pin(&mut self) -> Result<(), PinRemovalError<Error<S::Error>>> {
        let lock_off = self.turn_off_registration_lock().await;
        removing_pin(async { lock_off }, || self.delete_pin_backup()).await
    }

    /// Stores whether the lock is `on`, and tells Signal; if Signal does not
    /// hear it, the stored value goes back.
    async fn set_registration_lock(&mut self, on: bool) -> Result<(), Error<S::Error>> {
        self.store.store_registration_lock(on).await?;
        let sent = self.send_account_attributes().await;
        if sent.is_err() {
            self.store.store_registration_lock(!on).await?;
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

/// Which step of removing the PIN failed.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PinRemovalError<E> {
    /// Nothing changed: the lock and the backup are as they were.
    #[error("registration lock could not be turned off: {0}")]
    LockStillOn(E),
    /// The lock is off, but the backup under the PIN is still there.
    #[error("the PIN backup could not be deleted: {0}")]
    BackupKept(E),
}

/// Turns the lock off with `lock_off`, and only then deletes the backup with
/// `delete`: locked without a backup, the number could not be registered
/// again until the lock runs out.
pub async fn removing_pin<E, F>(
    lock_off: impl Future<Output = Result<(), E>>,
    delete: impl FnOnce() -> F,
) -> Result<(), PinRemovalError<E>>
where
    F: Future<Output = Result<(), E>>,
{
    lock_off.await.map_err(PinRemovalError::LockStillOn)?;
    delete().await.map_err(PinRemovalError::BackupKept)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::{removing_pin, PinRemovalError};

    async fn step(
        done: &RefCell<Vec<&'static str>>,
        name: &'static str,
        ok: bool,
    ) -> Result<(), &'static str> {
        done.borrow_mut().push(name);
        if ok {
            Ok(())
        } else {
            Err(name)
        }
    }

    #[tokio::test]
    async fn the_backup_is_deleted_once_the_lock_is_off() {
        let done = RefCell::new(vec![]);

        let removed = removing_pin(step(&done, "lock off", true), || {
            step(&done, "delete", true)
        })
        .await;

        assert_eq!(removed, Ok(()));
        assert_eq!(*done.borrow(), vec!["lock off", "delete"]);
    }

    // Locked with no backup, the number could not be registered for a week.
    #[tokio::test]
    async fn with_the_lock_still_on_the_backup_is_kept() {
        let done = RefCell::new(vec![]);

        let removed = removing_pin(step(&done, "lock off", false), || {
            step(&done, "delete", true)
        })
        .await;

        assert_eq!(removed, Err(PinRemovalError::LockStillOn("lock off")));
        assert_eq!(*done.borrow(), vec!["lock off"]);
    }

    #[tokio::test]
    async fn a_failed_delete_says_the_lock_is_off_but_the_backup_kept() {
        let done = RefCell::new(vec![]);

        let removed = removing_pin(step(&done, "lock off", true), || {
            step(&done, "delete", false)
        })
        .await;

        assert_eq!(removed, Err(PinRemovalError::BackupKept("delete")));
    }
}
