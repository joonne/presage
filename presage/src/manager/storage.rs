//! The Storage Service: the account's groups, contacts and settings, kept
//! encrypted on Signal's servers under a key only the account's devices have.

use libsignal_service::configuration::Endpoint;
use libsignal_service::libsignal_account_keys::AccountEntropyPool;
use libsignal_service::master_key::{MasterKey, StorageServiceKey};
use libsignal_service::prelude::ProtobufMessage;
use libsignal_service::proto::{
    ManifestRecord, ReadOperation, StorageItems, StorageManifest, StorageRecord,
};
use libsignal_service::push_service::{HttpAuth, HttpAuthOverride, PushService, ServiceError};
use libsignal_service::{StorageService, StorageServiceError};
use reqwest::{Method, StatusCode};
use serde::Deserialize;

use super::{Manager, Registered};
use crate::store::Store;
use crate::Error;

/// Items read in one request, as Signal's apps read them.
const READ_CHUNK: usize = 100;

/// The Storage Service's contents: the manifest listing every record, and
/// the records, each under its id.
#[derive(Debug, Clone, PartialEq)]
pub struct StorageContents {
    pub manifest: ManifestRecord,
    pub records: Vec<(Vec<u8>, StorageRecord)>,
}

impl<S: Store> Manager<S, Registered> {
    /// Reads the account's Storage Service; `None` while nothing was ever
    /// written to it.
    pub async fn read_storage(&self) -> Result<Option<StorageContents>, Error<S::Error>> {
        let key = account_storage_key(&self.store).await?;
        let client = StorageClient::new(self.state.identified_push_service(), key).await?;
        let Some(manifest) = client.manifest().await? else {
            return Ok(None);
        };
        let ids: Vec<Vec<u8>> = manifest
            .identifiers
            .iter()
            .map(|id| id.raw.clone())
            .collect();
        let mut records = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(READ_CHUNK) {
            records.extend(client.read(chunk, &manifest.record_ikm).await?);
        }
        Ok(Some(StorageContents { manifest, records }))
    }
}

/// The Storage Service key: derived from the account key on a primary
/// device, from the master key a linked device was given otherwise.
pub fn storage_key(
    account_key: Option<&AccountEntropyPool>,
    master_key: Option<&MasterKey>,
) -> Option<StorageServiceKey> {
    Some(match account_key {
        Some(account_key) => StorageServiceKey::from_master_key(&MasterKey {
            inner: account_key.derive_svr_key(),
        }),
        None => StorageServiceKey::from_master_key(master_key?),
    })
}

/// The account's Storage Service key, from the keys the store keeps.
pub(super) async fn account_storage_key<S: Store>(
    store: &S,
) -> Result<StorageServiceKey, Error<S::Error>> {
    let account_key = store.fetch_account_entropy_pool().await?;
    let master_key = store.fetch_master_key().await?;
    storage_key(account_key.as_ref(), master_key.as_ref())
        .ok_or(Error::MissingKeyError("storage service key".into()))
}

/// Opens items read from the Storage Service, keeping each one's id.
pub fn open_items(
    key: &StorageServiceKey,
    items: &StorageItems,
    record_ikm: Option<&[u8]>,
) -> Result<Vec<(Vec<u8>, StorageRecord)>, StorageServiceError> {
    items
        .items
        .iter()
        .map(|item| {
            StorageService::decrypt_item(key, item, record_ikm)
                .map(|record| (item.key.clone(), record))
        })
        .collect()
}

/// The Storage Service login the chat server hands out.
#[derive(Deserialize)]
struct StorageAuth {
    username: String,
    password: String,
}

/// Requests to the Storage Service under its own login.
struct StorageClient {
    service: PushService,
    auth: HttpAuth,
    key: StorageServiceKey,
}

impl StorageClient {
    async fn new(service: PushService, key: StorageServiceKey) -> Result<Self, ServiceError> {
        let StorageAuth { username, password } = service
            .request(
                Method::GET,
                Endpoint::service("/v1/storage/auth"),
                HttpAuthOverride::NoOverride,
            )?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)?
            .json()
            .await?;
        Ok(Self {
            service,
            auth: HttpAuth { username, password },
            key,
        })
    }

    /// The manifest, or `None` while there is none.
    async fn manifest(&self) -> Result<Option<ManifestRecord>, StorageServiceError> {
        let response = self
            .service
            .request(
                Method::GET,
                Endpoint::storage("/v1/storage/manifest"),
                HttpAuthOverride::Identified(self.auth.clone()),
            )?
            .send()
            .await
            .map_err(ServiceError::from)?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body = response
            .error_for_status()
            .map_err(ServiceError::from)?
            .bytes()
            .await
            .map_err(ServiceError::from)?;
        let manifest = StorageManifest::decode(body)?;
        StorageService::decrypt_manifest(&self.key, &manifest).map(Some)
    }

    async fn read(
        &self,
        ids: &[Vec<u8>],
        record_ikm: &[u8],
    ) -> Result<Vec<(Vec<u8>, StorageRecord)>, StorageServiceError> {
        let body = ReadOperation {
            read_key: ids.to_vec(),
        }
        .encode_to_vec();
        let response = self
            .service
            .request(
                Method::PUT,
                Endpoint::storage("/v1/storage/read"),
                HttpAuthOverride::Identified(self.auth.clone()),
            )?
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .body(body)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(ServiceError::from)?
            .bytes()
            .await
            .map_err(ServiceError::from)?;
        open_items(
            &self.key,
            &StorageItems::decode(response)?,
            Some(record_ikm),
        )
    }
}

#[cfg(test)]
mod tests {
    use libsignal_service::libsignal_account_keys::AccountEntropyPool;
    use libsignal_service::master_key::{MasterKey, StorageServiceKey};
    use libsignal_service::proto::{storage_record, GroupV2Record, StorageItems, StorageRecord};
    use libsignal_service::StorageService;

    use super::{open_items, storage_key};

    fn master_key(byte: u8) -> MasterKey {
        MasterKey { inner: [byte; 32] }
    }

    #[test]
    fn a_primary_device_derives_the_key_from_its_account_key() {
        let account_key = AccountEntropyPool::generate(&mut rand::rng());
        let master = MasterKey {
            inner: account_key.derive_svr_key(),
        };

        let key = storage_key(Some(&account_key), None).unwrap();

        assert_eq!(key.inner, StorageServiceKey::from_master_key(&master).inner);
    }

    #[test]
    fn a_linked_device_uses_the_master_key_it_was_given() {
        let key = storage_key(None, Some(&master_key(7))).unwrap();

        assert_eq!(
            key.inner,
            StorageServiceKey::from_master_key(&master_key(7)).inner
        );
    }

    #[test]
    fn the_account_key_comes_before_a_master_key() {
        let account_key = AccountEntropyPool::generate(&mut rand::rng());

        let key = storage_key(Some(&account_key), Some(&master_key(7))).unwrap();

        assert_eq!(
            key.inner,
            storage_key(Some(&account_key), None).unwrap().inner
        );
    }

    #[test]
    fn without_either_key_there_is_no_storage_key() {
        assert!(storage_key(None, None).is_none());
    }

    fn group(byte: u8) -> StorageRecord {
        StorageRecord {
            record: Some(storage_record::Record::GroupV2(GroupV2Record {
                master_key: vec![byte; 32],
                ..Default::default()
            })),
        }
    }

    #[test]
    fn read_items_open_to_their_records_under_their_ids() {
        let key = StorageServiceKey::from_master_key(&master_key(1));
        let ikm = [9; 32];
        let items = StorageItems {
            items: vec![
                StorageService::encrypt_item(&key, vec![1; 16], &group(1), Some(&ikm)),
                StorageService::encrypt_item(&key, vec![2; 16], &group(2), Some(&ikm)),
            ],
        };

        let opened = open_items(&key, &items, Some(&ikm)).unwrap();

        assert_eq!(
            opened,
            vec![(vec![1; 16], group(1)), (vec![2; 16], group(2))]
        );
    }

    #[test]
    fn items_under_another_key_do_not_open() {
        let key = StorageServiceKey::from_master_key(&master_key(1));
        let other = StorageServiceKey::from_master_key(&master_key(2));
        let items = StorageItems {
            items: vec![StorageService::encrypt_item(
                &other,
                vec![1; 16],
                &group(1),
                None,
            )],
        };

        assert!(open_items(&key, &items, None).is_err());
    }
}
