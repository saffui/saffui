//! The composition root: the one file that knows every crate. It fills the
//! application once, by hand.

use std::num::NonZero;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::otp::ProviderOneTimeCodes;
use crypto::adapters::password::BoundedPasswordHasher;
use crypto::adapters::random::ProviderRandom;
use crypto::adapters::seal::EnvelopeSealer;
use crypto::adapters::sealing_refused::RefusingSealer;
use crypto::adapters::sign::JoseSigner;
use crypto::adapters::tls::OpensslTransport;
use crypto::adapters::webauthn::{KeyService, WebauthnSecurityKeys};
use crypto::adapters::{LibraryRefusal, ProviderKind, SharedProvider, open_provider_of};
use deadpool_postgres::Pool;
use outbound::document::{DocumentReaders, RefusingDocuments, wire_document_readers};
use outbound::egress::{Egress, EgressTransports};
use outbound::logout::HttpsLogoutCaller;
use outbound::mail::SmtpMailer;
use outbound::webhook::HttpsCaller;
use pgcore::connect::ConnectionPlan;
use pgcore::creators::{Standpoint, UntrustedCreator, find_untrusted_creator};
use pgcore::migrate::EMBEDDED;
use pgcore::migrate::window::SchemaWindow;
use pgcore::pool::{BuildPoolError, PoolSettings, build_pool};
use pgcore::probe::{ServerTooOld, describe_driver_error, read_server_version, refuse_old_server};
use pgcore::role::{PrivilegedRole, read_role_facts, refuse_privileged_role};
use saffui_core::app::App;
use saffui_core::authz::admin_brake::AdminBrake;
use saffui_core::authz::shares::DecisionShares;
use saffui_core::events::backchannel::send::{CLAIM_MARGIN, START_GRACE};
use saffui_core::events::backchannel::{NODE_SENDERS, NoticeLane};
use saffui_core::events::webhooks::turns::Lane;
use saffui_core::features::{Feature, Features};
use saffui_core::login::fairness::HashingShares;
use saffui_core::ports::clock::Clock;
use saffui_core::ports::crypto::{Sealer, cut_signing_places};
use saffui_core::ports::delivery::{LogoutCaller, Mailer, WebhookCaller};
use saffui_core::ports::documents::{RegistrationDocuments, SelfRegisteredDocuments};
use saffui_core::ports::storage::StorageUnavailable;
use saffui_core::ports::transport::SecureTransport;
use saffui_core::secret::Secret;
use saffui_core::settings::Settings;
use store::PgStorage;
use store::notice_relay::PgNoticeRelay;
use store::relay::PgRelay;
use store::webhook_relay::PgWebhookRelay;
use time::OffsetDateTime;

use crate::config::database::RelayPlan;
use crate::config::mail::{MailRoute, MailSettings};
use crate::config::trust::TrustRoots;

/// The clock of the machine, and how long the node has run.
pub(crate) struct SystemClock(pub(crate) Instant);

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn read_monotonic(&self) -> Duration {
        self.0.elapsed()
    }
}

/// What seals the secrets of the deployment.
#[derive(Clone, Copy)]
pub(crate) enum Sealing<'a> {
    UnderRootKey(&'a Secret),
    /// For a command that seals and opens nothing, run without the root key.
    Refused,
}

/// What reads the documents clients publish.
#[derive(Clone, Copy)]
pub(crate) enum Reading<'a> {
    /// Out of the deployment as its egress judges, the authorities of the
    /// system and these vouching.
    Egress(&'a TrustRoots),
    /// For a command that serves no request.
    Refused,
}

/// The library that seals, signs and draws, and how many passwords it hashes
/// at once.
#[derive(Clone, Copy)]
pub(crate) struct Cryptography {
    pub(crate) provider: ProviderKind,
    pub(crate) password_hashers: usize,
}

pub(crate) struct Wired {
    pub(crate) app: App,
    /// The cryptographic library that serves, for the journal to name.
    pub(crate) library: SharedProvider,
    /// Why no security key is served, and who cannot sign in for it, when
    /// none is: what the journal says once the node listens.
    pub(crate) security_keys_refused: Option<&'static str>,
    /// Whether the links this node opens offer a hybrid key exchange.
    pub(crate) offers_hybrid: bool,
    pool: Pool,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum WiringError {
    #[error("cannot reach the database: {0}")]
    Pool(#[from] BuildPoolError),
    #[error(transparent)]
    Library(#[from] LibraryRefusal),
    #[error("the root key cannot be used")]
    RootKey,
    #[error("the password hasher cannot be set up")]
    Hasher,
    #[error("the TLS of the links this node opens to send cannot be set up")]
    Transport,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum StartupRefusal {
    #[error("the database cannot serve: {0}")]
    Storage(#[from] StorageUnavailable),
    #[error("the role of the database link cannot be read")]
    RoleUnreadable,
    #[error(transparent)]
    Server(#[from] ServerTooOld),
    #[error(transparent)]
    Role(#[from] PrivilegedRole),
    #[error(transparent)]
    Creator(#[from] UntrustedCreator),
    #[error("the password hasher cannot answer")]
    Hasher,
    #[error(
        "the retention link cannot purge: it must reach the database under the retention role, which bypasses row security, is no superuser, and may only read and remove what expired"
    )]
    RetentionRole,
    #[error(
        "the relay link cannot relay: it must reach the database under the relay role, which bypasses row security, is no superuser, and may only send what waits in the outbox and what webhooks ask for"
    )]
    RelayRole,
}

/// What verifies a copy of an audit chain: the library alone, with no
/// database, no setting and no secret.
pub(crate) fn wire_verification() -> Result<(ProviderDigester, JoseSigner), WiringError> {
    let provider = open_provider_of(ProviderKind::OpenSsl)?;
    Ok((
        ProviderDigester::new(Arc::clone(&provider)),
        JoseSigner::new(provider),
    ))
}

/// Wires the product on its database, its secrets sealed as `sealing` says
/// and what clients publish read as `reading` says, whether the node relays
/// or not, serving `features`. No connection is opened yet.
pub(crate) fn wire_product(
    settings: Settings,
    features: Features,
    database: &ConnectionPlan,
    pool: PoolSettings,
    sealing: Sealing<'_>,
    reading: Reading<'_>,
    cryptography: Cryptography,
) -> Result<Wired, WiringError> {
    // Before anything draws: a library that fails its self-test draws nothing.
    let provider = open_provider_of(cryptography.provider)?;
    let sealer: Arc<dyn Sealer> = match sealing {
        Sealing::UnderRootKey(root_key) => Arc::new(
            EnvelopeSealer::new(Arc::clone(&provider), root_key)
                .map_err(|_| WiringError::RootKey)?,
        ),
        Sealing::Refused => Arc::new(RefusingSealer),
    };
    let hashers = cryptography.password_hashers;
    let hasher = BoundedPasswordHasher::new(Arc::clone(&provider), hashers)
        .map_err(|_| WiringError::Hasher)?;
    // Cut from the hasher itself: the shares never count other workers than it has.
    let hashing_shares = HashingShares::new(hasher.count_workers());
    let connections = pool.max_size;
    // The cores the process may use, its quota included, read once.
    let cores = std::thread::available_parallelism().map_or(1, NonZero::get);
    let places = cut_signing_places(cores, connections);
    let signer = JoseSigner::signing_on(Arc::clone(&provider), places);
    let pool = build_pool(database, pool)?;
    let storage = PgStorage::new(pool.clone(), SchemaWindow::of_exactly(EMBEDDED));
    let security_keys = WebauthnSecurityKeys::for_origin(settings.public_origin.as_str());
    let security_keys_refused = describe_unserved_keys(security_keys.describe_service());
    let (readers, offers_hybrid) = match reading {
        Reading::Egress(roots) => {
            let (transports, offers_hybrid) = wire_transports(roots, features)?;
            let make_egress = || Ok::<_, WiringError>(wire_egress(&settings, transports.clone()));
            (wire_document_readers(make_egress)?, offers_hybrid)
        }
        Reading::Refused => {
            let refusing = DocumentReaders {
                tokens: Arc::new(RefusingDocuments),
                registrations: RegistrationDocuments::new(RefusingDocuments),
                self_registered: SelfRegisteredDocuments::new(RefusingDocuments),
            };
            (refusing, false)
        }
    };
    let admin_brake = Arc::new(AdminBrake::new(settings.admin_bounds));
    Ok(Wired {
        library: Arc::clone(&provider),
        security_keys_refused,
        offers_hybrid,
        app: App {
            features,
            settings,
            storage: Arc::new(storage),
            clock: Arc::new(SystemClock(Instant::now())),
            random: Arc::new(ProviderRandom::new(Arc::clone(&provider))),
            digester: Arc::new(ProviderDigester::new(Arc::clone(&provider))),
            sealer,
            hasher: Arc::new(hasher),
            one_time_codes: Arc::new(ProviderOneTimeCodes::new(Arc::clone(&provider))),
            security_keys: Arc::new(security_keys),
            documents: readers.tokens,
            registration_documents: Arc::new(readers.registrations),
            self_registered_documents: Arc::new(readers.self_registered),
            published_keys: Arc::default(),
            hashing_shares: Arc::new(hashing_shares),
            decision_shares: Arc::new(DecisionShares::for_pool(connections)),
            admin_brake,
            push_pace: Arc::default(),
            key_shares: Arc::default(),
            registration_key_shares: Arc::default(),
            published_key_shares: Arc::default(),
            self_registered_key_shares: Arc::default(),
            decoy_hash: Arc::new(OnceLock::new()),
            signer: Arc::new(signer),
        },
        pool,
    })
}

/// What a node relays with: the outbox, and who its messages are handed to,
/// when the deployment sends mail; the webhooks, and who posts to them; the
/// logout tokens of the outbox, and who posts them.
pub(crate) struct WiredRelay {
    pub(crate) outbox: Arc<PgRelay>,
    pub(crate) mailer: Option<Arc<dyn Mailer>>,
    pub(crate) webhooks: Arc<PgWebhookRelay>,
    pub(crate) caller: Arc<dyn WebhookCaller>,
    pub(crate) notices: Arc<PgNoticeRelay>,
    pub(crate) logout_caller: Arc<dyn LogoutCaller>,
}

/// How long the relay waits for its link to the database, each time: longer
/// than the ten seconds the server gives a statement. Once claimed, a message
/// waits for it four times at worst, to open the link, read a key, open it
/// again and settle: the whole of the minute a claim is held beyond it. A
/// webhook may wait more often: a claim that runs out costs a duplicate. A
/// logout token is held twenty seconds beyond its call: the grace its claim
/// has to come back, and a settlement that waits for the link no longer than
/// this, everything included.
const RELAY_LINK_PATIENCE: Duration = Duration::from_secs(15);
const _: () =
    assert!(RELAY_LINK_PATIENCE.as_secs() > 10 && 4 * RELAY_LINK_PATIENCE.as_secs() <= 60);
const _: () =
    assert!(START_GRACE.as_secs() + RELAY_LINK_PATIENCE.as_secs() <= CLAIM_MARGIN.as_secs());

/// Wires the relay of a node that has one, over three links to the database:
/// a mail relay that is slow keeps no webhook nor logout token waiting. The
/// webhooks and the logout tokens go out as one egress judges, and each asks
/// names on places of its own: a name that is never answered keeps no place
/// of the other. No connection is opened yet: a mail relay that is down keeps
/// no node from serving.
pub(crate) fn wire_relay(
    plan: RelayPlan,
    mail: Option<MailSettings>,
    roots: &TrustRoots,
    app: &App,
) -> Result<Option<WiredRelay>, WiringError> {
    let link = match plan {
        RelayPlan::Relay(link) => *link,
        RelayPlan::Off => return Ok(None),
    };
    // The authorities of the deployment vouch for its mail relay, and for what
    // it opened to webhooks: for nobody of the public network.
    let (transports, _) = wire_transports(roots, app.features)?;
    let opened = Arc::clone(&transports.opened);
    let egress = wire_egress(&app.settings, transports);
    let logout_caller = HttpsLogoutCaller::for_lanes(&egress, &list_notice_lanes());
    Ok(Some(WiredRelay {
        outbox: Arc::new(PgRelay::new(link.clone(), RELAY_LINK_PATIENCE)),
        mailer: mail.map(|mail| wire_mailer(mail, opened)),
        webhooks: Arc::new(PgWebhookRelay::new(link.clone(), RELAY_LINK_PATIENCE)),
        caller: Arc::new(HttpsCaller::new(Arc::new(egress))),
        notices: Arc::new(PgNoticeRelay::new(link, RELAY_LINK_PATIENCE)),
        logout_caller: Arc::new(logout_caller),
    }))
}

/// The places each sender of the notices asks its names on, in their order:
/// each lane has places of its own, apart from the other lane and from the
/// webhooks.
fn list_notice_lanes() -> [Lane; 4] {
    NODE_SENDERS.map(NoticeLane::places)
}

/// An egress as the deployment says where it calls.
fn wire_egress(settings: &Settings, transports: EgressTransports) -> Egress {
    let origin = settings.public_origin.clone();
    Egress::new(settings.egress.clone(), origin, transports)
}

/// The TLS of every link this node opens, `roots` vouching for what the
/// deployment opened and the authorities of the system for the rest, and
/// whether it offers a hybrid key exchange.
fn wire_transports(
    roots: &TrustRoots,
    features: Features,
) -> Result<(EgressTransports, bool), WiringError> {
    let hybrid = features.enabled(Feature::HybridLinks);
    let trust = |authorities: &[Vec<u8>]| {
        OpensslTransport::trusting(authorities, hybrid).map_err(|_| WiringError::Transport)
    };
    let (public, opened) = (trust(&[])?, trust(&roots.0)?);
    let offers_hybrid = opened.offers_hybrid();
    let transports = EgressTransports {
        public: Arc::new(public),
        opened: Arc::new(opened),
    };
    Ok((transports, offers_hybrid))
}

fn wire_mailer(mail: MailSettings, transport: Arc<dyn SecureTransport>) -> Arc<dyn Mailer> {
    let (from, patience) = (mail.from, mail.patience);
    Arc::new(match mail.route {
        MailRoute::Loopback(relay) => SmtpMailer::over_loopback(relay, from, patience),
        MailRoute::Secured { relay, credentials } => {
            SmtpMailer::over_tls(relay, transport, credentials, from, patience)
        }
    })
}

/// What an operator is told when no security key is served.
fn describe_unserved_keys(service: KeyService) -> Option<&'static str> {
    match service {
        KeyService::Served => None,
        KeyService::FipsStrictBuild => Some(
            "this build is fips-strict and the challenges of a security key come from the rand crate: no security key is served, and a person who holds only a key cannot sign in",
        ),
        KeyService::OriginIsAnAddress => Some(
            "the public origin is named by an address: no security key is served, and a person who holds only a key cannot sign in",
        ),
    }
}

impl Wired {
    /// Refuses to serve from a database this binary cannot read or on a server
    /// older than it starts on, under a role that row security does not bind,
    /// or where a role that is not trusted may create objects.
    pub(crate) async fn refuse_unfit_database(&self) -> Result<(), StartupRefusal> {
        self.app.storage.probe().await?;
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| StorageUnavailable::Unreachable)?;
        let version = read_server_version(&client)
            .await
            .map_err(|_| StorageUnavailable::Unreachable)?;
        refuse_old_server(version)?;
        let unreadable = |error| {
            tracing::error!(
                cause = %describe_driver_error(&error),
                "the role of the database link cannot be read"
            );
            StartupRefusal::RoleUnreadable
        };
        let facts = read_role_facts(&client).await.map_err(unreadable)?;
        refuse_privileged_role(&facts)?;
        let found = find_untrusted_creator(&client, Standpoint::Node).await;
        found
            .map_err(unreadable)?
            .map_or(Ok(()), |creator| Err(creator.into()))
    }

    /// Makes the hash an unknown name is verified against. Made here and not
    /// at the first unknown name: that request would take twice the time of
    /// the others, and tell that its name is unknown.
    pub(crate) async fn prepare_decoy_hash(&self) -> Result<(), StartupRefusal> {
        self.app
            .read_decoy_hash()
            .await
            .map(|_| ())
            .map_err(|_| StartupRefusal::Hasher)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind, Read, Write};
    use std::net::{IpAddr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Instant;

    use crypto::adapters::webauthn::{KeyService, WebauthnSecurityKeys};
    use outbound::webhook::HttpsCaller;
    use pgcore::connect::plan_connection;
    use pgcore::pool::PoolSettings;
    use saffui_core::clients::register::ClientChecker;
    use saffui_core::egress::{EgressRanges, Nat64Prefix, Reach, judge_address};
    use saffui_core::ids::mint_id;
    use saffui_core::ports::delivery::{CallFailure, WebhookCaller, WebhookRequest};
    use saffui_core::ports::documents::{DocumentFailure, DocumentKind, DocumentRequest};
    use saffui_core::ports::transport::{Connection, HandshakeFailure, ServerName};
    use saffui_core::secret::Secret;
    use saffui_core::settings::{AddressRange, PublicOrigin, Settings};
    use saffui_core::tenancy::{RealmId, TenantId};
    use saffui_core::testkit::fixtures::create_realm;
    use saffui_core::testkit::memory::MemoryStorage;
    use uuid::Uuid;

    use saffui_core::events::webhooks::turns::Lane;

    use super::{
        Cryptography, Features, OpensslTransport, ProviderKind, Reading, RelayPlan, Sealing,
        TrustRoots, describe_unserved_keys, list_notice_lanes, wire_egress, wire_product,
        wire_relay, wire_transports,
    };

    const WHO_CANNOT: &str = "a person who holds only a key cannot sign in";
    const ONE_HASHER: Cryptography = Cryptography {
        provider: ProviderKind::OpenSsl,
        password_hashers: 1,
    };

    /// Three senders of any client share their places, and the quick one
    /// has one of its own.
    #[test]
    fn the_quick_sender_of_the_notices_asks_its_names_on_a_place_of_its_own() {
        let lanes = list_notice_lanes();

        let count = |wanted: Lane| lanes.iter().filter(|lane| **lane == wanted).count();
        assert_eq!((count(Lane::Any), count(Lane::Quick)), (3, 1));
    }

    fn ask(url: &str) -> WebhookRequest {
        WebhookRequest {
            url: Secret::new(url.as_bytes().to_vec()),
            headers: Vec::new(),
            body: Vec::new(),
            tenant: TenantId::from_uuid(Uuid::from_u128(1)),
            realm: RealmId::from_uuid(Uuid::from_u128(2)),
        }
    }

    /// The other end hangs up once it was told a first message.
    struct HungUp;

    impl Read for HungUp {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for HungUp {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Connection for HungUp {
        fn bound_waits(&mut self, _deadline: Instant) {}
    }

    /// Whoever cuts a link to have it tried again without the hybrid exchange
    /// is met once.
    #[tokio::test]
    #[cfg_attr(feature = "fips-strict", ignore = "this process takes no module")]
    async fn a_document_and_a_webhook_are_asked_for_as_the_capability_says_and_once_when_cut() {
        let known = OpensslTransport::trusting(&[], true).expect("a transport");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let url = format!("https://{address}/");
        let met = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&met);
        thread::spawn(move || {
            for stream in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                // Read whole, so that it is hung up on and not reset.
                let _ = stream.expect("a connection").read(&mut [0; 4096]);
            }
        });
        let origin = PublicOrigin::parse("https://id.example.test").expect("an origin");
        let mut settings = Settings::reached_directly(origin.clone());
        settings.egress.permit = vec![AddressRange::parse("127.0.0.1/32").expect("a range")];
        let plan = plan_connection("host=127.0.0.1 user=saffui dbname=saffui", None, None)
            .expect("a loopback plan");
        let (memory, _) = MemoryStorage::wire();
        let scope = create_realm(&memory, "acme").await;
        let roots = TrustRoots::default();
        let cut = ErrorKind::UnexpectedEof;

        for (written, offered) in [("", known.offers_hybrid()), ("-hybrid-links", false)] {
            let features = Features::read(written, &origin).expect("a list");
            let (shaken, ended) = if offered {
                let ended = CallFailure::HybridLink(cut);
                (HandshakeFailure::HybridLink(cut), ended)
            } else {
                (HandshakeFailure::Link(cut), CallFailure::Link(cut))
            };
            let wired = wire_transports(&roots, features);
            let (transports, offers_hybrid) = wired.expect("the transports");
            assert_eq!(offers_hybrid, offered, "{written:?}");
            for transport in [transports.public, transports.opened] {
                let name = ServerName::Address(address.ip());
                let failure = transport.shake_hands(Box::new(HungUp), &name).err();
                assert_eq!(failure, Some(shaken), "{written:?}");
            }

            let reading = Reading::Egress(&roots);
            let pool = PoolSettings::default();
            let sealing = Sealing::Refused;
            let settings = settings.clone();
            let wired = wire_product(
                settings, features, &plan, pool, sealing, reading, ONE_HASHER,
            );
            let wired = wired.expect("a product");
            assert_eq!(wired.offers_hybrid, offered, "{written:?}");
            let checker = ClientChecker::Administrator(scope.tenant());
            let kind = DocumentKind::KeySet;
            let document = DocumentRequest::for_new_client(checker, scope, &url, kind);
            let read = wired.app.documents.read_document(document).await;
            assert_eq!(
                read.err(),
                Some(DocumentFailure::Call(ended)),
                "{written:?}"
            );

            let relaying = RelayPlan::Relay(Box::new(plan.clone()));
            let relay = wire_relay(relaying, None, &roots, &wired.app).expect("a relay");
            let caller = relay.expect("a node that relays").caller;
            let posted = caller.post_webhook(ask(&url)).await;
            assert_eq!(posted, Err(ended), "{written:?}");
            assert_eq!(met.swap(0, Ordering::SeqCst), 2, "each met once");
        }
    }

    /// Refused before anything is asked for or connected to.
    #[tokio::test]
    async fn a_webhook_under_a_gateway_the_node_declares_is_refused_by_what_it_carries() {
        let origin = PublicOrigin::parse("https://id.example.test").expect("an origin");
        let mut settings = Settings::reached_directly(origin);
        let prefix = Nat64Prefix::parse("3ffe:1450:122::/48").expect("a prefix");
        settings.egress.nat64 = vec![prefix];
        let wired = wire_transports(&TrustRoots::default(), Features::default());
        let (transports, _) = wired.expect("the transports");
        let caller = HttpsCaller::new(Arc::new(wire_egress(&settings, transports)));
        // 10.1.2.3 under the gateway, in a block no registry is given.
        let address: IpAddr = "3ffe:1450:122:a01:2:300::".parse().expect("an address");
        let undeclared = judge_address(address, &EgressRanges::default());
        assert_eq!(undeclared, Some(Reach::Public), "{address} undeclared");
        let url = format!("https://[{address}]/");

        let posted = caller.post_webhook(ask(&url)).await;

        assert_eq!(posted, Err(CallFailure::AddressRefused), "{url}");
    }

    #[test]
    fn a_node_whose_origin_is_an_address_says_so_and_who_cannot_sign_in() {
        let keys = WebauthnSecurityKeys::for_origin("http://127.0.0.1:8080");

        let told = describe_unserved_keys(keys.describe_service()).expect("a warning");

        assert!(told.contains(WHO_CANNOT), "{told}");
    }

    #[test]
    fn each_reason_no_key_is_served_is_named_and_a_fips_strict_build_claims_no_more() {
        let address = describe_unserved_keys(KeyService::OriginIsAnAddress).expect("a warning");
        assert!(address.contains("named by an address"), "{address}");

        let fips = describe_unserved_keys(KeyService::FipsStrictBuild).expect("a warning");
        assert!(
            fips.contains("fips-strict") && fips.contains("rand crate"),
            "{fips}"
        );
        assert!(fips.contains(WHO_CANNOT), "{fips}");
        assert!(!fips.contains("validated module"), "{fips}");

        assert_eq!(describe_unserved_keys(KeyService::Served), None);
    }

    #[test]
    #[cfg_attr(feature = "fips-strict", ignore = "this process takes no module")]
    fn a_node_wired_with_one_hasher_refuses_a_second_share_to_another_realm() {
        let plan = plan_connection("host=127.0.0.1 user=saffui dbname=saffui", None, None)
            .expect("a loopback plan");
        // No connection is opened: the pool dials on its first borrow.
        let wired = wire_product(
            Settings::reached_directly(
                PublicOrigin::parse("https://id.example.test").expect("an origin"),
            ),
            saffui_core::features::Features::default(),
            &plan,
            PoolSettings::default(),
            Sealing::Refused,
            Reading::Refused,
            ONE_HASHER,
        )
        .expect("a product");
        let app = &wired.app;
        let realm = || RealmId::from_uuid(mint_id(app).expect("an identifier"));

        let held = app.hashing_shares.take(realm(), None).expect("a share");
        assert!(
            app.hashing_shares.take(realm(), None).is_none(),
            "one hasher, one share for the node, whatever realm asks"
        );
        drop(held);
    }
}
