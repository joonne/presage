//! The Storage Service: the account's groups, contacts and settings, kept
//! encrypted on Signal's servers under a key only the account's devices have.

use libsignal_service::configuration::Endpoint;
use libsignal_service::libsignal_account_keys::AccountEntropyPool;
use libsignal_service::master_key::{MasterKey, StorageServiceKey};
use libsignal_service::prelude::ProtobufMessage;
use libsignal_service::proto::manifest_record::{identifier::Type, Identifier};
use libsignal_service::proto::{
    storage_record, ManifestRecord, ReadOperation, StorageItems, StorageManifest, StorageRecord,
    WriteOperation,
};
use libsignal_service::push_service::{HttpAuth, HttpAuthOverride, PushService, ServiceError};
use libsignal_service::{StorageService, StorageServiceError};
use rand::{CryptoRng, Rng};
use reqwest::{Method, StatusCode};
use serde::Deserialize;

use super::{Manager, Registered};
use crate::store::Store;
use crate::Error;

/// Items read in one request, as Signal's apps read them.
const READ_CHUNK: usize = 100;
/// Writes tried before giving up on others writing in between.
const WRITE_ATTEMPTS: usize = 3;

/// The Storage Service's contents: the manifest listing every record, and
/// the records, each under its id.
#[derive(Debug, Clone, PartialEq)]
pub struct StorageContents {
    pub manifest: ManifestRecord,
    pub records: Vec<(Vec<u8>, StorageRecord)>,
}

/// A change to the Storage Service: records to add, and the ids of records
/// to remove. A changed record is removed and added again under a new id.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StorageUpdate {
    pub insert: Vec<StorageRecord>,
    pub delete: Vec<Vec<u8>>,
}

impl StorageUpdate {
    pub fn is_empty(&self) -> bool {
        self.insert.is_empty() && self.delete.is_empty()
    }
}

impl<S: Store> Manager<S, Registered> {
    /// Reads the account's Storage Service; `None` while nothing was ever
    /// written to it.
    pub async fn read_storage(&self) -> Result<Option<StorageContents>, Error<S::Error>> {
        let client = self.storage_client().await?;
        Ok(client.contents().await?)
    }

    /// Reads the Storage Service under `key` rather than the account's own.
    pub(super) async fn read_storage_under(
        &self,
        key: StorageServiceKey,
    ) -> Result<Option<StorageContents>, Error<S::Error>> {
        let client = StorageClient::new(self.state.identified_push_service(), key).await?;
        Ok(client.contents().await?)
    }

    /// Replaces everything in the Storage Service with `records`, written
    /// under the account's key after the `version` there now. Fails with
    /// [Error::StorageConflict] if another device wrote in between.
    pub(super) async fn replace_storage(
        &self,
        version: u64,
        records: &[StorageRecord],
    ) -> Result<(), Error<S::Error>> {
        let client = self.storage_client().await?;
        let write = replacing_write(&mut rand::rng(), &client.key, version, records);
        if client.write(write).await? {
            Ok(())
        } else {
            Err(Error::StorageConflict)
        }
    }

    /// Writes the change `change` makes to the current contents, if any. If
    /// another device writes in between, reads again and asks `change` anew.
    /// Returns whether anything was written.
    pub async fn update_storage(
        &self,
        change: impl Fn(Option<&StorageContents>) -> StorageUpdate,
    ) -> Result<bool, Error<S::Error>> {
        let client = self.storage_client().await?;
        for _ in 0..WRITE_ATTEMPTS {
            let current = client.contents().await?;
            let update = change(current.as_ref());
            if update.is_empty() {
                return Ok(false);
            }
            let write = next_write(
                &mut rand::rng(),
                &client.key,
                current.as_ref().map(|contents| &contents.manifest),
                &update,
            );
            if client.write(write).await? {
                return Ok(true);
            }
        }
        Err(Error::StorageConflict)
    }

    async fn storage_client(&self) -> Result<StorageClient, Error<S::Error>> {
        let key = account_storage_key(&self.store).await?;
        Ok(StorageClient::new(self.state.identified_push_service(), key).await?)
    }
}

/// The write that applies `update` to the `current` manifest: the next
/// version, listing the records kept and added. The first write starts at
/// version 1 with a new key for its records.
pub fn next_write<R: Rng + CryptoRng>(
    rng: &mut R,
    key: &StorageServiceKey,
    current: Option<&ManifestRecord>,
    update: &StorageUpdate,
) -> WriteOperation {
    let record_ikm = match current {
        Some(manifest) => manifest.record_ikm.clone(),
        None => rng.random::<[u8; 32]>().to_vec(),
    };
    let added: Vec<(Vec<u8>, &StorageRecord)> = update
        .insert
        .iter()
        .map(|record| (rng.random::<[u8; 16]>().to_vec(), record))
        .collect();
    let identifiers = current
        .into_iter()
        .flat_map(|manifest| manifest.identifiers.iter().cloned())
        .filter(|id| !update.delete.contains(&id.raw))
        .chain(added.iter().map(|(raw, record)| Identifier {
            raw: raw.clone(),
            r#type: record_type(record).into(),
        }))
        .collect();
    let manifest = ManifestRecord {
        version: current.map_or(0, |manifest| manifest.version) + 1,
        source_device: current.map_or(0, |manifest| manifest.source_device),
        identifiers,
        record_ikm,
    };
    WriteOperation {
        manifest: Some(StorageService::encrypt_manifest(key, &manifest)),
        insert_item: added
            .into_iter()
            .map(|(raw, record)| {
                StorageService::encrypt_item(key, raw, record, Some(&manifest.record_ikm))
            })
            .collect(),
        delete_key: update.delete.clone(),
        clear_all: false,
    }
}

/// The write that replaces everything stored with `records`, after the
/// `version` there now: under a new key, nothing there could be kept.
pub fn replacing_write<R: Rng + CryptoRng>(
    rng: &mut R,
    key: &StorageServiceKey,
    version: u64,
    records: &[StorageRecord],
) -> WriteOperation {
    let start = ManifestRecord {
        version,
        source_device: 0,
        identifiers: vec![],
        record_ikm: rng.random::<[u8; 32]>().to_vec(),
    };
    let update = StorageUpdate {
        insert: records.to_vec(),
        delete: vec![],
    };
    WriteOperation {
        clear_all: true,
        ..next_write(rng, key, Some(&start), &update)
    }
}

/// The manifest's type for a record.
fn record_type(record: &StorageRecord) -> Type {
    match record.record {
        Some(storage_record::Record::Contact(_)) => Type::Contact,
        Some(storage_record::Record::GroupV1(_)) => Type::Groupv1,
        Some(storage_record::Record::GroupV2(_)) => Type::Groupv2,
        Some(storage_record::Record::Account(_)) => Type::Account,
        Some(storage_record::Record::StoryDistributionList(_)) => Type::StoryDistributionList,
        Some(storage_record::Record::CallLink(_)) => Type::CallLink,
        Some(storage_record::Record::ChatFolder(_)) => Type::ChatFolder,
        Some(storage_record::Record::NotificationProfile(_)) => Type::NotificationProfile,
        None => Type::Unknown,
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

    /// The manifest and every record, or `None` while there is no manifest.
    async fn contents(&self) -> Result<Option<StorageContents>, StorageServiceError> {
        let Some(manifest) = self.manifest().await? else {
            return Ok(None);
        };
        let ids: Vec<Vec<u8>> = manifest
            .identifiers
            .iter()
            .map(|id| id.raw.clone())
            .collect();
        let mut records = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(READ_CHUNK) {
            records.extend(self.read(chunk, &manifest.record_ikm).await?);
        }
        Ok(Some(StorageContents { manifest, records }))
    }

    /// Sends `write`; `false` if another device wrote a newer version first.
    async fn write(&self, write: WriteOperation) -> Result<bool, StorageServiceError> {
        let response = self
            .service
            .request(
                Method::PUT,
                Endpoint::storage("/v1/storage"),
                HttpAuthOverride::Identified(self.auth.clone()),
            )?
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .body(write.encode_to_vec())
            .send()
            .await
            .map_err(ServiceError::from)?;
        if response.status() == StatusCode::CONFLICT {
            return Ok(false);
        }
        response.error_for_status().map_err(ServiceError::from)?;
        Ok(true)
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

    use libsignal_service::proto::manifest_record::{identifier::Type, Identifier};
    use libsignal_service::proto::{ContactRecord, ManifestRecord};

    use super::{next_write, open_items, replacing_write, storage_key, StorageUpdate};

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

    fn contact() -> StorageRecord {
        StorageRecord {
            record: Some(storage_record::Record::Contact(ContactRecord::default())),
        }
    }

    fn identifier(raw: u8, kind: Type) -> Identifier {
        Identifier {
            raw: vec![raw; 16],
            r#type: kind.into(),
        }
    }

    #[test]
    fn a_first_write_starts_at_version_one_with_its_records() {
        let key = StorageServiceKey::from_master_key(&master_key(1));
        let update = StorageUpdate {
            insert: vec![group(1)],
            delete: vec![],
        };

        let write = next_write(&mut rand::rng(), &key, None, &update);

        let manifest =
            StorageService::decrypt_manifest(&key, write.manifest.as_ref().unwrap()).unwrap();
        assert_eq!(manifest.version, 1);
        assert_eq!(manifest.record_ikm.len(), 32);
        assert_eq!(manifest.identifiers.len(), 1);
        assert_eq!(manifest.identifiers[0].r#type(), Type::Groupv2);
        assert_eq!(write.insert_item[0].key, manifest.identifiers[0].raw);
        let items = StorageItems {
            items: write.insert_item,
        };
        assert_eq!(
            open_items(&key, &items, Some(&manifest.record_ikm)).unwrap(),
            vec![(manifest.identifiers[0].raw.clone(), group(1))]
        );
        assert!(write.delete_key.is_empty());
    }

    #[test]
    fn a_write_follows_the_current_version_and_keeps_the_other_records() {
        let key = StorageServiceKey::from_master_key(&master_key(1));
        let current = ManifestRecord {
            version: 5,
            source_device: 1,
            identifiers: vec![identifier(1, Type::Contact), identifier(2, Type::Groupv2)],
            record_ikm: vec![9; 32],
        };
        let update = StorageUpdate {
            insert: vec![contact()],
            delete: vec![vec![2; 16]],
        };

        let write = next_write(&mut rand::rng(), &key, Some(&current), &update);

        let manifest =
            StorageService::decrypt_manifest(&key, write.manifest.as_ref().unwrap()).unwrap();
        assert_eq!(manifest.version, 6);
        assert_eq!(manifest.record_ikm, vec![9; 32]);
        assert_eq!(manifest.identifiers[0], identifier(1, Type::Contact));
        assert_eq!(manifest.identifiers.len(), 2);
        assert_eq!(manifest.identifiers[1].r#type(), Type::Contact);
        assert_eq!(write.delete_key, vec![vec![2; 16]]);
    }

    #[test]
    fn new_records_get_fresh_ids() {
        let key = StorageServiceKey::from_master_key(&master_key(1));
        let update = StorageUpdate {
            insert: vec![group(1), group(2)],
            delete: vec![],
        };

        let write = next_write(&mut rand::rng(), &key, None, &update);

        assert_eq!(write.insert_item[0].key.len(), 16);
        assert_ne!(write.insert_item[0].key, write.insert_item[1].key);
    }

    #[test]
    fn an_update_without_changes_is_empty() {
        assert!(StorageUpdate::default().is_empty());
        assert!(!StorageUpdate {
            insert: vec![group(1)],
            delete: vec![]
        }
        .is_empty());
    }

    // A new key cannot open the records under the old one: all are written anew.
    #[test]
    fn a_replacing_write_clears_all_and_follows_the_version() {
        let key = StorageServiceKey::from_master_key(&master_key(2));

        let write = replacing_write(&mut rand::rng(), &key, 7, &[group(1), group(2)]);

        assert!(write.clear_all);
        assert!(write.delete_key.is_empty());
        let manifest =
            StorageService::decrypt_manifest(&key, write.manifest.as_ref().unwrap()).unwrap();
        assert_eq!(manifest.version, 8);
        assert_eq!(manifest.identifiers.len(), 2);
        let items = StorageItems {
            items: write.insert_item,
        };
        let opened: Vec<StorageRecord> = open_items(&key, &items, Some(&manifest.record_ikm))
            .unwrap()
            .into_iter()
            .map(|(_, record)| record)
            .collect();
        assert_eq!(opened, vec![group(1), group(2)]);
    }
}
