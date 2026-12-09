//! The pairwise subjects as the product names them, with the provider it
//! digests with: the subject of a person never changes from one version to
//! the next while the secret of its realm stands.

use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use saffui_core::clients::subject::{Sector, name_pairwise_subject};
use saffui_core::secret::Secret;
use saffui_core::testkit::fixtures::create_realm;
use saffui_core::testkit::memory::MemoryStorage;
use uuid::Uuid;

/// Computed apart from the product: the first 16 bytes of HMAC-SHA-256
/// under the secret 0, 1, ..., 31, of the byte 1, the tenant, the realm, the
/// length of the sector, the sector and the person, as version 8.
#[tokio::test]
async fn a_pairwise_subject_is_the_one_frozen_here() {
    let (app, _storage) = MemoryStorage::wire();
    let scope = create_realm(&app, "acme").await;
    // The double draws the same identifiers for its first realm on every run.
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let secret = Secret::new((0..32).collect());
    let sector = Sector::read_host("app.example.org").expect("a sector");
    let person = Uuid::from_u128(7);
    let subject = name_pairwise_subject(&digester, &secret, scope, &sector, person);
    assert_eq!(
        subject.expect("a subject").to_string(),
        "a55eb5bb-8d2a-8f6b-ab6c-91657ef61759"
    );
}
