//! What this device keeps in the Storage Service: a record per group and
//! Signal contact, and the account's, merged into what is already there.

use libsignal_service::master_key::{MasterKey, StorageServiceKey};
use libsignal_service::prelude::phonenumber::{self, Mode};
use libsignal_service::prelude::{ProfileKey, Uuid};
use libsignal_service::profile_name::ProfileName;
use libsignal_service::proto::storage_record::Record;
use libsignal_service::proto::{AccountRecord, ContactRecord, GroupV2Record, StorageRecord};
use libsignal_service::protocol::ServiceId;
use libsignal_service::zkgroup::GroupMasterKeyBytes;
use tracing::warn;

use super::registered::save_unknown_group;
use super::storage::{StorageContents, StorageUpdate};
use super::{Manager, Registered};
use crate::model::contacts::Contact;
use crate::store::Store;
use crate::Error;

impl<S: Store> Manager<S, Registered> {
    /// Brings the Storage Service up to date with the groups and Signal
    /// contacts this device knows and the account's profile key and name,
    /// keeping whatever else is there. Returns whether anything was written.
    pub async fn sync_storage(&self) -> Result<bool, Error<S::Error>> {
        let wanted = self.storage_records().await?;
        self.update_storage(|current| storage_update(current, &wanted))
            .await
    }

    /// After a re-registration with the PIN, brings back the groups and
    /// contacts the Storage Service holds under the `master_key` the PIN
    /// restored. A group that cannot be fetched is skipped; a stored contact
    /// is kept as it is. Returns what was read, to write again under a new key.
    pub async fn restore_from_storage(
        &mut self,
        master_key: &[u8; 32],
    ) -> Result<Option<StorageContents>, Error<S::Error>> {
        let key = StorageServiceKey::from_master_key(&MasterKey { inner: *master_key });
        let Some(contents) = self.read_storage_under(key).await? else {
            return Ok(None);
        };
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        for master_key in restored_groups(&contents.records) {
            if let Err(error) =
                save_unknown_group(&self.store, &mut groups_manager, &master_key).await
            {
                warn!(%error, "failed to fetch a group restored from the storage service");
            }
        }
        self.save_restored_contacts(&contents.records).await?;
        Ok(Some(contents))
    }

    /// Brings in the contacts the account's Storage Service holds, with
    /// their profile keys: a linked device learns the keys there, not from
    /// the contacts the main phone sends. Returns how many keys were new.
    pub async fn contacts_from_storage(&mut self) -> Result<usize, Error<S::Error>> {
        match self.read_storage().await? {
            Some(contents) => self.save_restored_contacts(&contents.records).await,
            None => Ok(0),
        }
    }

    /// Saves the contacts in `records` that the store lacks, and the profile
    /// keys it lacks or holds otherwise; a stored contact is kept as it is.
    /// Returns how many keys were new.
    async fn save_restored_contacts(
        &mut self,
        records: &[(Vec<u8>, StorageRecord)],
    ) -> Result<usize, Error<S::Error>> {
        let ours = self.registration_data().service_ids.aci;
        for contact in restored_contacts(records, ours) {
            let id = ServiceId::Aci(contact.uuid.into());
            if self.store.contact_by_id(&id).await?.is_none() {
                self.store.save_contact(&contact).await?;
            }
        }
        let mut new = 0;
        for (uuid, key) in restored_profile_keys(records, ours) {
            let id = ServiceId::Aci(uuid.into());
            if self.store.profile_key(&id).await?.map(|k| k.get_bytes()) != Some(key.get_bytes()) {
                self.store.upsert_profile_key(&uuid, key).await?;
                new += 1;
            }
        }
        Ok(new)
    }

    /// After a re-registration gave the account a new key, writes the
    /// `previous` contents restore_from_storage read, merged with what this
    /// device knows, again under the new key.
    pub async fn rewrite_storage(
        &self,
        previous: Option<&StorageContents>,
    ) -> Result<(), Error<S::Error>> {
        let wanted = self.storage_records().await?;
        match previous {
            Some(previous) => {
                self.replace_storage(previous.manifest.version, &rewritten(previous, &wanted))
                    .await
            }
            None => self.sync_storage().await.map(|_| ()),
        }
    }

    /// The records this device keeps in the Storage Service.
    async fn storage_records(&self) -> Result<Vec<StorageRecord>, Error<S::Error>> {
        let data = self.registration_data();
        let aci = data.service_ids.aci;
        let mut records = Vec::new();
        for group in self.store.groups().await? {
            let (master_key, _) = group?;
            if !self.store.is_group_left(master_key).await? {
                records.push(group_record(&master_key));
            }
        }
        for contact in self.store.contacts().await? {
            let contact = contact?;
            if contact.uuid != aci {
                records.push(contact_record(&contact));
            }
        }
        let profile = self.store.profile(aci, data.profile_key).await?;
        records.push(account_record(
            &data.profile_key.get_bytes(),
            profile.as_ref().and_then(|profile| profile.name.as_ref()),
        ));
        Ok(records)
    }
}

pub fn group_record(master_key: &[u8]) -> StorageRecord {
    storage_record(Record::GroupV2(GroupV2Record {
        master_key: master_key.to_vec(),
        ..Default::default()
    }))
}

/// A Signal contact's identity: account ID, number and profile key. Names
/// come from the phone's address book, so none are written.
pub fn contact_record(contact: &Contact) -> StorageRecord {
    storage_record(Record::Contact(ContactRecord {
        aci: contact.uuid.to_string(),
        aci_binary: contact.uuid.as_bytes().to_vec(),
        e164: contact
            .phone_number
            .as_ref()
            .map(|number| number.format().mode(Mode::E164).to_string())
            .unwrap_or_default(),
        profile_key: contact.profile_key.clone(),
        ..Default::default()
    }))
}

pub fn account_record(profile_key: &[u8; 32], name: Option<&ProfileName<String>>) -> StorageRecord {
    storage_record(Record::Account(AccountRecord {
        profile_key: profile_key.to_vec(),
        given_name: name.map(|name| name.given_name.clone()).unwrap_or_default(),
        family_name: name
            .and_then(|name| name.family_name.clone())
            .unwrap_or_default(),
        ..Default::default()
    }))
}

/// The change that brings the `wanted` records into the `current` contents:
/// each one missing is added, each one there with something else in what we
/// keep is replaced, merged. Everything else stays, including records of
/// ours no longer wanted.
pub fn storage_update(
    current: Option<&StorageContents>,
    wanted: &[StorageRecord],
) -> StorageUpdate {
    let records = current.map_or(&[][..], |contents| &contents.records[..]);
    let mut update = StorageUpdate::default();
    for record in wanted {
        let about = identity(record);
        match records
            .iter()
            .find(|(_, existing)| about.is_some() && identity(existing) == about)
        {
            Some((id, existing)) => {
                let merged = merged(existing, record);
                if &merged != existing {
                    update.delete.push(id.clone());
                    update.insert.push(merged);
                }
            }
            None => update.insert.push(record.clone()),
        }
    }
    update
}

/// The contacts that `records` hold for accounts other than `ours`, as
/// Presage keeps them: account ID, number and profile key.
pub fn restored_contacts(records: &[(Vec<u8>, StorageRecord)], ours: Uuid) -> Vec<Contact> {
    records
        .iter()
        .filter_map(|(_, record)| match &record.record {
            Some(Record::Contact(contact)) => Some(contact),
            _ => None,
        })
        .filter_map(|contact| {
            let uuid = contact_aci(contact).filter(|uuid| *uuid != ours)?;
            Some(Contact {
                uuid,
                phone_number: Some(&contact.e164)
                    .filter(|e164| !e164.is_empty())
                    .and_then(|e164| phonenumber::parse(None, e164).ok()),
                name: String::new(),
                verified: Default::default(),
                profile_key: contact.profile_key.clone(),
                expire_timer: 0,
                expire_timer_version: 2,
                inbox_position: 0,
                avatar: None,
            })
        })
        .collect()
}

/// The profile keys `records` hold for accounts other than `ours`.
pub fn restored_profile_keys(
    records: &[(Vec<u8>, StorageRecord)],
    ours: Uuid,
) -> Vec<(Uuid, ProfileKey)> {
    restored_contacts(records, ours)
        .into_iter()
        .filter_map(|contact| {
            let key: [u8; 32] = contact.profile_key.as_slice().try_into().ok()?;
            Some((contact.uuid, ProfileKey::create(key)))
        })
        .collect()
}

/// The master keys of the groups in `records`.
pub fn restored_groups(records: &[(Vec<u8>, StorageRecord)]) -> Vec<GroupMasterKeyBytes> {
    records
        .iter()
        .filter_map(|(_, record)| match &record.record {
            Some(Record::GroupV2(group)) => group.master_key.as_slice().try_into().ok(),
            _ => None,
        })
        .collect()
}

/// A contact record's account ID, from its binary form or its text.
fn contact_aci(contact: &ContactRecord) -> Option<Uuid> {
    Uuid::from_slice(&contact.aci_binary)
        .ok()
        .or_else(|| Uuid::parse_str(&contact.aci).ok())
}

/// Every `previous` record, those `wanted` merged in, and the `wanted` ones
/// new to it.
pub fn rewritten(previous: &StorageContents, wanted: &[StorageRecord]) -> Vec<StorageRecord> {
    let update = storage_update(Some(previous), wanted);
    previous
        .records
        .iter()
        .filter(|(id, _)| !update.delete.contains(id))
        .map(|(_, record)| record.clone())
        .chain(update.insert)
        .collect()
}

/// What a record is about, to find it among those already there.
#[derive(PartialEq)]
enum Identity {
    Group(Vec<u8>),
    Contact(Uuid),
    Account,
}

fn identity(record: &StorageRecord) -> Option<Identity> {
    match &record.record {
        Some(Record::GroupV2(group)) => Some(Identity::Group(group.master_key.clone())),
        Some(Record::Contact(contact)) => contact_aci(contact).map(Identity::Contact),
        Some(Record::Account(_)) => Some(Identity::Account),
        _ => None,
    }
}

/// `existing` with what `wanted` knows written over it.
fn merged(existing: &StorageRecord, wanted: &StorageRecord) -> StorageRecord {
    match (&existing.record, &wanted.record) {
        (Some(Record::Contact(existing)), Some(Record::Contact(wanted))) => {
            let mut contact = existing.clone();
            set(&mut contact.aci, &wanted.aci);
            set(&mut contact.aci_binary, &wanted.aci_binary);
            set(&mut contact.e164, &wanted.e164);
            set(&mut contact.profile_key, &wanted.profile_key);
            storage_record(Record::Contact(contact))
        }
        (Some(Record::Account(existing)), Some(Record::Account(wanted))) => {
            let mut account = existing.clone();
            set(&mut account.profile_key, &wanted.profile_key);
            if !wanted.given_name.is_empty() {
                account.given_name = wanted.given_name.clone();
                account.family_name = wanted.family_name.clone();
            }
            storage_record(Record::Account(account))
        }
        _ => existing.clone(),
    }
}

/// Sets `field` to `value` unless there is no value.
fn set<T: Clone + IsEmpty>(field: &mut T, value: &T) {
    if !value.is_empty() {
        *field = value.clone();
    }
}

trait IsEmpty {
    fn is_empty(&self) -> bool;
}

impl IsEmpty for String {
    fn is_empty(&self) -> bool {
        String::is_empty(self)
    }
}

impl IsEmpty for Vec<u8> {
    fn is_empty(&self) -> bool {
        <[u8]>::is_empty(self)
    }
}

fn storage_record(record: Record) -> StorageRecord {
    StorageRecord {
        record: Some(record),
    }
}

#[cfg(test)]
mod tests {
    use libsignal_service::prelude::phonenumber;
    use libsignal_service::prelude::Uuid;
    use libsignal_service::profile_name::ProfileName;
    use libsignal_service::proto::manifest_record::{identifier::Type, Identifier};
    use libsignal_service::proto::{
        storage_record::Record, AccountRecord, ContactRecord, GroupV2Record, ManifestRecord,
        StorageRecord, StoryDistributionListRecord,
    };

    use super::{
        account_record, contact_record, group_record, restored_contacts, restored_groups,
        restored_profile_keys, rewritten, storage_update,
    };
    use crate::manager::{StorageContents, StorageUpdate};
    use crate::model::contacts::Contact;

    const ACI: Uuid = Uuid::from_u128(0x0123_4567_89ab_4def_8123_4567_89ab_cdef);

    fn contact(profile_key: Vec<u8>) -> Contact {
        Contact {
            uuid: ACI,
            phone_number: Some(phonenumber::parse(None, "+447700900123").unwrap()),
            name: String::new(),
            verified: Default::default(),
            profile_key,
            expire_timer: 0,
            expire_timer_version: 2,
            inbox_position: 0,
            avatar: None,
        }
    }

    fn record(record: Record) -> StorageRecord {
        StorageRecord {
            record: Some(record),
        }
    }

    fn contents(records: Vec<(u8, StorageRecord)>) -> StorageContents {
        StorageContents {
            manifest: ManifestRecord {
                version: 3,
                source_device: 1,
                identifiers: records
                    .iter()
                    .map(|(id, _)| Identifier {
                        raw: vec![*id; 16],
                        r#type: Type::Unknown.into(),
                    })
                    .collect(),
                record_ikm: vec![9; 32],
            },
            records: records
                .into_iter()
                .map(|(id, record)| (vec![id; 16], record))
                .collect(),
        }
    }

    #[test]
    fn a_group_record_holds_the_groups_key() {
        assert_eq!(
            group_record(&[7; 32]),
            record(Record::GroupV2(GroupV2Record {
                master_key: vec![7; 32],
                ..Default::default()
            }))
        );
    }

    #[test]
    fn a_contact_record_holds_the_signal_identity() {
        let Some(Record::Contact(written)) = contact_record(&contact(vec![5; 32])).record else {
            panic!("not a contact record");
        };

        assert_eq!(written.aci, ACI.to_string());
        assert_eq!(written.aci_binary, ACI.as_bytes().to_vec());
        assert_eq!(written.e164, "+447700900123");
        assert_eq!(written.profile_key, vec![5; 32]);
        assert_eq!(written.given_name, "");
    }

    #[test]
    fn an_account_record_holds_the_profile_key_and_name() {
        let name = ProfileName {
            given_name: "Given".to_owned(),
            family_name: Some("Family".to_owned()),
        };

        let Some(Record::Account(written)) = account_record(&[4; 32], Some(&name)).record else {
            panic!("not an account record");
        };

        assert_eq!(written.profile_key, vec![4; 32]);
        assert_eq!(written.given_name, "Given");
        assert_eq!(written.family_name, "Family");
    }

    #[test]
    fn into_an_empty_storage_everything_is_added() {
        let wanted = vec![
            group_record(&[7; 32]),
            contact_record(&contact(vec![5; 32])),
        ];

        assert_eq!(
            storage_update(None, &wanted),
            StorageUpdate {
                insert: wanted.clone(),
                delete: vec![],
            }
        );
    }

    #[test]
    fn records_already_there_are_left_alone() {
        let current = contents(vec![
            (1, group_record(&[7; 32])),
            (2, contact_record(&contact(vec![5; 32]))),
        ]);
        let wanted = vec![
            group_record(&[7; 32]),
            contact_record(&contact(vec![5; 32])),
        ];

        assert!(storage_update(Some(&current), &wanted).is_empty());
    }

    #[test]
    fn records_we_do_not_keep_are_kept() {
        let current = contents(vec![
            (
                1,
                record(Record::StoryDistributionList(
                    StoryDistributionListRecord::default(),
                )),
            ),
            (2, group_record(&[8; 32])),
        ]);

        let update = storage_update(Some(&current), &[group_record(&[7; 32])]);

        assert_eq!(update.delete, Vec::<Vec<u8>>::new());
        assert_eq!(update.insert, vec![group_record(&[7; 32])]);
    }

    // What other apps set on a contact stays; only its Signal identity changes.
    #[test]
    fn a_changed_contact_replaces_its_record_keeping_what_others_set() {
        let mut set_elsewhere = ContactRecord {
            aci: ACI.to_string(),
            profile_key: vec![5; 32],
            blocked: true,
            system_given_name: "Friend".into(),
            ..Default::default()
        };
        let current = contents(vec![(1, record(Record::Contact(set_elsewhere.clone())))]);

        let update = storage_update(Some(&current), &[contact_record(&contact(vec![6; 32]))]);

        set_elsewhere.profile_key = vec![6; 32];
        set_elsewhere.aci_binary = ACI.as_bytes().to_vec();
        set_elsewhere.e164 = "+447700900123".into();
        assert_eq!(
            update,
            StorageUpdate {
                insert: vec![record(Record::Contact(set_elsewhere))],
                delete: vec![vec![1; 16]],
            }
        );
    }

    #[test]
    fn the_account_record_keeps_its_settings() {
        let current = contents(vec![(
            1,
            record(Record::Account(AccountRecord {
                profile_key: vec![4; 32],
                read_receipts: true,
                ..Default::default()
            })),
        )]);

        let update = storage_update(Some(&current), &[account_record(&[3; 32], None)]);

        assert_eq!(
            update.insert,
            vec![record(Record::Account(AccountRecord {
                profile_key: vec![3; 32],
                read_receipts: true,
                ..Default::default()
            }))]
        );
        assert_eq!(update.delete, vec![vec![1; 16]]);
    }

    // A missing value here does not clear one set elsewhere.
    #[test]
    fn what_we_do_not_know_does_not_clear_what_is_there() {
        let current = contents(vec![(1, contact_record(&contact(vec![5; 32])))]);

        assert!(storage_update(Some(&current), &[contact_record(&contact(vec![]))]).is_empty());
    }

    const OURS: Uuid = Uuid::from_u128(0x0fed_cba9_8765_4321_8fed_cba9_8765_4321);

    fn records(records: Vec<StorageRecord>) -> Vec<(Vec<u8>, StorageRecord)> {
        records
            .into_iter()
            .enumerate()
            .map(|(id, record)| (vec![id as u8; 16], record))
            .collect()
    }

    #[test]
    fn a_contact_record_restores_the_contact() {
        let restored =
            restored_contacts(&records(vec![contact_record(&contact(vec![5; 32]))]), OURS);

        assert_eq!(
            restored.iter().map(contact_record).collect::<Vec<_>>(),
            vec![contact_record(&contact(vec![5; 32]))]
        );
    }

    // Newer apps may write only the binary form of the account ID.
    #[test]
    fn a_contact_with_only_a_binary_id_is_restored() {
        let restored = restored_contacts(
            &records(vec![record(Record::Contact(ContactRecord {
                aci_binary: ACI.as_bytes().to_vec(),
                ..Default::default()
            }))]),
            OURS,
        );

        assert_eq!(
            restored.iter().map(|c| c.uuid).collect::<Vec<_>>(),
            vec![ACI]
        );
        assert_eq!(restored[0].phone_number, None);
    }

    // Signal keeps profile keys here, not in the contacts a main phone
    // sends: a linked device looks its contacts' numbers up with them.
    #[test]
    fn contact_records_give_their_profile_keys() {
        let without = Contact {
            uuid: OURS,
            ..contact(vec![])
        };
        let keys = restored_profile_keys(
            &records(vec![
                contact_record(&contact(vec![5; 32])),
                contact_record(&without),
                contact_record(&Contact {
                    uuid: Uuid::from_u128(7),
                    ..contact(vec![5; 3])
                }),
            ]),
            Uuid::from_u128(1),
        );

        assert_eq!(
            keys.iter()
                .map(|(uuid, key)| (*uuid, key.get_bytes()))
                .collect::<Vec<_>>(),
            vec![(ACI, [5; 32])]
        );
    }

    #[test]
    fn records_that_are_not_someone_elses_account_restore_no_contact() {
        let ours = Contact {
            uuid: OURS,
            ..contact(vec![])
        };
        let restored = restored_contacts(
            &records(vec![
                contact_record(&ours),
                record(Record::Contact(ContactRecord {
                    aci: "not an id".into(),
                    ..Default::default()
                })),
                group_record(&[7; 32]),
            ]),
            OURS,
        );

        assert!(restored.is_empty());
    }

    #[test]
    fn group_records_restore_their_keys() {
        let restored = restored_groups(&records(vec![
            group_record(&[7; 32]),
            group_record(&[1; 5]),
            contact_record(&contact(vec![])),
        ]));

        assert_eq!(restored, vec![[7; 32]]);
    }

    #[test]
    fn a_contact_with_only_a_binary_id_is_merged_not_doubled() {
        let current = contents(vec![(
            1,
            record(Record::Contact(ContactRecord {
                aci_binary: ACI.as_bytes().to_vec(),
                profile_key: vec![5; 32],
                e164: "+447700900123".into(),
                ..Default::default()
            })),
        )]);

        let update = storage_update(Some(&current), &[contact_record(&contact(vec![5; 32]))]);

        assert_eq!(update.delete, vec![vec![1; 16]]);
        assert_eq!(update.insert, vec![contact_record(&contact(vec![5; 32]))]);
    }

    #[test]
    fn a_rewrite_keeps_every_record_merged_with_ours_and_adds_new_ones() {
        let story = record(Record::StoryDistributionList(
            StoryDistributionListRecord::default(),
        ));
        let previous = contents(vec![
            (1, story.clone()),
            (2, contact_record(&contact(vec![5; 32]))),
        ]);

        let records = rewritten(
            &previous,
            &[
                contact_record(&contact(vec![6; 32])),
                group_record(&[7; 32]),
            ],
        );

        assert_eq!(
            records,
            vec![
                story,
                contact_record(&contact(vec![6; 32])),
                group_record(&[7; 32]),
            ]
        );
    }
}
