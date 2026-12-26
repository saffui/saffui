use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::OffsetDateTime;

use crate::authz::admin_brake::AdminBrake;
use crate::authz::shares::DecisionShares;
use crate::clients::Client;
use crate::clients::published::PublishedKeys;
use crate::error::{ErrorCode, Failure};
use crate::keys::shares::KeyMakingShares;
use crate::login::fairness::HashingShares;
use crate::oidc::push_pace::PushPace;
use crate::ports::clock::Clock;
use crate::ports::crypto::{Digester, OneTimeCodes, PasswordHasher, Sealer, SecurityKeys, Signer};
use crate::ports::documents::{ClientDocuments, RegistrationDocuments, SelfRegisteredDocuments};
use crate::ports::random::Random;
use crate::ports::storage::Storage;
use crate::secret::Secret;
use crate::settings::Settings;
use crate::tenancy::RealmId;

/// Everything a use case can reach. The binary fills it once.
#[derive(Clone)]
pub struct App {
    pub features: crate::features::Features,
    pub settings: Settings,
    pub storage: Arc<dyn Storage>,
    pub clock: Arc<dyn Clock>,
    pub random: Arc<dyn Random>,
    pub digester: Arc<dyn Digester>,
    pub sealer: Arc<dyn Sealer>,
    pub signer: Arc<dyn Signer>,
    pub hasher: Arc<dyn PasswordHasher>,
    pub one_time_codes: Arc<dyn OneTimeCodes>,
    pub security_keys: Arc<dyn SecurityKeys>,
    /// Who reads what a client publishes at an address it registered.
    pub documents: Arc<dyn ClientDocuments>,
    /// What reads the documents a registration names, apart from what
    /// reads those of tokens: a registration never holds their places.
    pub registration_documents: Arc<RegistrationDocuments>,
    /// What reads the documents of clients that registered themselves,
    /// apart from both: they never hold a name or a place of another.
    pub self_registered_documents: Arc<SelfRegisteredDocuments>,
    /// The keys clients publish, as this node read them.
    pub published_keys: Arc<PublishedKeys>,
    /// What each realm may take of the hashers at once.
    pub hashing_shares: Arc<HashingShares>,
    /// What each tenant, and the node, may have answered by the point of
    /// decision at once.
    pub decision_shares: Arc<DecisionShares>,
    /// The key each tenant is making: one at a time.
    pub key_shares: Arc<KeyMakingShares>,
    /// The keys each realm checks for a client that registers itself: one
    /// set at a time, apart from the share of its tenant.
    pub registration_key_shares: Arc<KeyMakingShares<RealmId>>,
    /// The keys each tenant checks that a client published: one set at a
    /// time, apart from the keys it makes.
    pub published_key_shares: Arc<KeyMakingShares>,
    /// The keys each realm checks that a client that registered itself
    /// published: one set at a time, never on the share of its tenant.
    pub self_registered_key_shares: Arc<KeyMakingShares<RealmId>>,
    /// What the administration plane lets through, made once per node and
    /// shared by every worker.
    pub admin_brake: Arc<AdminBrake>,
    /// The pace pushed requests pass at on this node.
    pub push_pace: Arc<PushPace>,
    /// A hash nobody's password matches, made once per process. Start it empty.
    pub decoy_hash: Arc<OnceLock<String>>,
}

impl App {
    /// The time, at the precision the storage keeps: an instant read back is
    /// equal to the one that was written.
    #[must_use]
    pub fn now(&self) -> OffsetDateTime {
        let now = self.clock.now();
        now.replace_nanosecond(now.nanosecond() / 1_000 * 1_000)
            .unwrap_or(now)
    }

    /// The reader of what `client` publishes, chosen by who made it.
    #[must_use]
    pub fn choose_client_documents(&self, client: &Client) -> Arc<dyn ClientDocuments> {
        if client.self_registered {
            Arc::clone(&self.self_registered_documents) as Arc<dyn ClientDocuments>
        } else {
            Arc::clone(&self.documents)
        }
    }

    /// The hash an unknown name is verified against, so that it costs what a
    /// known name costs. It is the hash of bytes nobody was told.
    ///
    /// # Errors
    ///
    /// Returns the failure of the random source or of the hasher.
    pub async fn read_decoy_hash(&self) -> Result<String, Failure> {
        if let Some(hash) = self.decoy_hash.get() {
            return Ok(hash.clone());
        }
        let mut unknown = vec![0_u8; 32];
        self.random
            .fill(&mut unknown)
            .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
        // Written as text: a password is text, and a hasher may refuse anything else.
        let unknown = Secret::new(URL_SAFE_NO_PAD.encode(&unknown).into_bytes());
        // Made before the node serves (the binary prepares it at start): no caller
        // holds a share for it.
        let hash = self
            .hasher
            .hash_password(unknown, Box::new(()))
            .await
            .map_err(crate::directory::create::translate_hashing_failure)?;
        // Two requests may both compute it: either result serves.
        Ok(self.decoy_hash.get_or_init(|| hash).clone())
    }
}
