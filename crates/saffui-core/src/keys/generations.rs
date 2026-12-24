//! Under which generation of its data key a sealed value opens: the one its
//! header names, which reads without a key.

use crate::app::App;
use crate::ports::crypto::WrappedDataKey;
use crate::ports::storage::{StorageError, UnitOfWork};

/// The last generation a data key may reach, as its table bounds it.
const LAST_DATA_KEY_GENERATION: u32 = 1_000;

/// The generation the header of `sealed` names, when a realm may hold it.
/// None for a header that does not read, or a generation past the bounds:
/// no key is looked up for either.
pub(crate) fn read_sealed_generation(app: &App, sealed: &[u8]) -> Option<u32> {
    app.sealer
        .read_generation(sealed)
        .filter(|generation| (1..=LAST_DATA_KEY_GENERATION).contains(generation))
}

/// The data key `sealed` was sealed under, for a path that opens it alone:
/// one statement. None when the realm does not hold the generation its header
/// names.
pub(crate) async fn read_sealing_key(
    app: &App,
    work: &mut dyn UnitOfWork,
    sealed: &[u8],
) -> Result<Option<WrappedDataKey>, StorageError> {
    let Some(generation) = read_sealed_generation(app, sealed) else {
        return Ok(None);
    };
    Ok(work.read_data_keys(&[generation]).await?.pop())
}

/// The data keys a path opens its values with: the latest, and the older
/// generations those values name.
pub(crate) struct DataKeyRing(Vec<WrappedDataKey>);

impl DataKeyRing {
    /// The key the header of `sealed` names, when the realm holds it.
    pub(crate) fn find_sealing_key(&self, app: &App, sealed: &[u8]) -> Option<&WrappedDataKey> {
        let generation = read_sealed_generation(app, sealed)?;
        self.0.iter().find(|key| key.generation == generation)
    }
}

/// Completes `latest` with every other generation the values of `sealed`
/// name, in one statement, made only when one does. A realm without a data key
/// holds no older one.
pub(crate) async fn read_data_key_ring(
    app: &App,
    work: &mut dyn UnitOfWork,
    latest: Option<WrappedDataKey>,
    sealed: &[&[u8]],
) -> Result<DataKeyRing, StorageError> {
    let Some(latest) = latest else {
        return Ok(DataKeyRing(Vec::new()));
    };
    let mut named: Vec<u32> = sealed
        .iter()
        .filter_map(|sealed| read_sealed_generation(app, sealed))
        .filter(|generation| *generation != latest.generation)
        .collect();
    named.sort_unstable();
    named.dedup();
    let mut keys = if named.is_empty() {
        Vec::new()
    } else {
        work.read_data_keys(&named).await?
    };
    keys.push(latest);
    Ok(DataKeyRing(keys))
}

#[cfg(test)]
mod tests {
    use super::{read_data_key_ring, read_sealed_generation, read_sealing_key};
    use crate::keys::jwks::{DataKeyRead, open_signing_keys, open_signing_keys_apart};
    use crate::keys::rotate::rotate_signing_key_as_operator;
    use crate::keys::subjects::{keep_subject_secret, read_subject_secret};
    use crate::oidc::scenario::{CALLBACK, PASSWORD, Scenario};
    use crate::ports::crypto::{SealPlace, SignatureAlgorithm};
    use crate::secret::Secret;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{
        CodeFlow, create_realm, forge_generation, hold_data_key, run_code_flow,
    };
    use crate::testkit::memory::MemoryStorage;

    #[test]
    fn older_generations_are_read_in_one_statement_and_only_when_a_value_names_one() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
        let place = SealPlace {
            tenant,
            realm,
            purpose: "a purpose",
            row: realm,
        };
        let seal_under = |generation| {
            let data_key = app.sealer.make_data_key(tenant, realm, generation);
            let plaintext = Secret::new(b"a secret".to_vec());
            let sealed = app
                .sealer
                .seal(&data_key.expect("a key"), &place, &plaintext);
            sealed.expect("a sealed value")
        };
        for generation in [2, 3] {
            complete(hold_data_key(&app, scope, generation));
        }
        let sealed = [1, 2, 3, 7].map(seal_under);
        let read = |named| read_sealed_generation(&app, &forge_generation(&sealed[0], named));
        assert_eq!([1, 1_000, 1_001].map(read), [Some(1), Some(1_000), None]);
        let forged = [0, 1_001, 4_000_000_000].map(|named| forge_generation(&sealed[0], named));
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let latest = complete(work.read_data_key()).expect("a read");
        let reads = storage.count_data_key_reads();

        // A header that names no generation a realm may hold reads no key.
        let mut named: Vec<&[u8]> = forged.iter().map(Vec::as_slice).collect();
        named.extend([&sealed[2][..], b"not sealed"]);
        let ring = read_data_key_ring(&app, work.as_mut(), latest.clone(), &named);
        let ring = complete(ring).expect("the keys");
        for unread in &named[..3] {
            assert!(ring.find_sealing_key(&app, unread).is_none());
            let read = complete(read_sealing_key(&app, work.as_mut(), unread));
            assert_eq!(read, Ok(None));
        }
        assert_eq!(
            storage.count_data_key_reads(),
            reads,
            "all under the latest"
        );

        // The others, whatever their number, in one statement.
        let named: Vec<&[u8]> = sealed.iter().map(Vec::as_slice).collect();
        let ring = complete(read_data_key_ring(&app, work.as_mut(), latest, &named));
        let ring = ring.expect("the keys");
        let found = sealed.each_ref().map(|sealed| {
            let found = ring.find_sealing_key(&app, sealed);
            found.map(|data_key| data_key.generation)
        });
        assert_eq!(found, [Some(1), Some(2), Some(3), None]);
        assert_eq!(storage.count_data_key_reads(), reads + 1);
        let none = complete(read_data_key_ring(&app, work.as_mut(), None, &named));
        assert!(
            none.expect("no keys")
                .find_sealing_key(&app, &sealed[2])
                .is_none()
        );
        assert_eq!(
            storage.count_data_key_reads(),
            reads + 1,
            "a realm without a key"
        );

        // A value opened alone reads its own generation, and that alone.
        for (sealed, found) in [(&sealed[1], Some(2)), (&sealed[3], None)] {
            let read = complete(read_sealing_key(&app, work.as_mut(), sealed));
            assert_eq!(read.map(|key| key.map(|key| key.generation)), Ok(found));
        }
        assert_eq!(storage.count_data_key_reads(), reads + 3);
    }

    /// Both paths of the keys and both reads of the secret open what was
    /// sealed before the latest, and what the realm no longer holds is none.
    #[test]
    fn the_keys_and_the_secret_open_under_their_own_generation() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let (es256, rs256) = (SignatureAlgorithm::Es256, SignatureAlgorithm::Rs256);
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        complete(keep_subject_secret(&app, work.as_mut())).expect("a secret");
        complete(work.commit()).expect("a commit");
        complete(hold_data_key(&app, scope, 2));
        complete(rotate_signing_key_as_operator(&app, "acme", es256)).expect("a rotation");
        let open = || {
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            let opened = complete(open_signing_keys(&app, work.as_mut(), &[es256, rs256]));
            let read = DataKeyRead::WithSubjectSecret;
            let apart = complete(open_signing_keys_apart(
                &app,
                work.as_mut(),
                &[es256, rs256],
                read,
            ));
            let apart = apart.expect("the keys");
            let secret = complete(read_subject_secret(&app, work.as_mut()));
            (
                opened
                    .map(|opened| opened.len())
                    .map_err(|failure| failure.code),
                apart
                    .keys
                    .iter()
                    .map(|(_, key)| key.is_some())
                    .collect::<Vec<_>>(),
                apart.subject_secret.is_some(),
                apart.data_key.map(|key| key.generation),
                secret.expect("a read").is_some(),
            )
        };

        assert_eq!(open(), (Ok(2), vec![true, true], true, Some(2), true));
        complete(rotate_signing_key_as_operator(&app, "acme", rs256)).expect("a rotation");
        // The secret alone names the one before.
        assert_eq!(open(), (Ok(2), vec![true, true], true, Some(2), true));
        storage.remove_data_key(scope.realm().as_uuid(), 1);
        assert_eq!(open(), (Ok(2), vec![true, true], false, Some(2), false));
    }

    #[test]
    fn a_token_reads_one_statement_more_while_its_key_is_older_than_the_data_key() {
        let scenario = Scenario::start();
        let count_reads = || {
            let flow = CodeFlow {
                realm: "acme",
                client_id: "webapp",
                client_secret: None,
                redirect_uri: CALLBACK,
                scope: "openid",
                username: "ada",
                password: PASSWORD,
            };
            let before = scenario.storage.count_data_key_reads();
            complete(run_code_flow(&scenario.app, flow));
            scenario.storage.count_data_key_reads() - before
        };

        assert_eq!(count_reads(), 1, "all under the latest");
        complete(hold_data_key(&scenario.app, scenario.scope, 2));
        assert_eq!(count_reads(), 2, "its key under the one before");
        let es256 = SignatureAlgorithm::Es256;
        let rotated = rotate_signing_key_as_operator(&scenario.app, "acme", es256);
        complete(rotated).expect("a rotation");
        assert_eq!(count_reads(), 1, "its key under the latest again");
    }
}
