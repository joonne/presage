//! What this device keeps in the Storage Service: a record per group and
//! Signal contact, and the account's, merged into what is already there.

use libsignal_service::prelude::phonenumber::Mode;
use libsignal_service::profile_name::ProfileName;
use libsignal_service::proto::storage_record::Record;
use libsignal_service::proto::{AccountRecord, ContactRecord, GroupV2Record, StorageRecord};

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

/// What a record is about, to find it among those already there.
#[derive(PartialEq)]
enum Identity {
    Group(Vec<u8>),
    Contact(String),
    Account,
}

fn identity(record: &StorageRecord) -> Option<Identity> {
    match &record.record {
        Some(Record::GroupV2(group)) => Some(Identity::Group(group.master_key.clone())),
        Some(Record::Contact(contact)) if !contact.aci.is_empty() => {
            Some(Identity::Contact(contact.aci.to_lowercase()))
        }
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

    use super::{account_record, contact_record, group_record, storage_update};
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
            expire_timer_version: 1,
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
}
