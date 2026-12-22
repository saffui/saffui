//! The documents a client publishes at an address it registered: a request
//! object (RFC 9101, section 5.2) or its public keys (RFC 7591, `jwks_uri`),
//! named by an administrator; and the list of its redirect URIs that makes
//! its sector (OpenID Connect Core 1.0, section 8.1), named by whoever makes
//! the client, read once when it is made. Adapters read them behind the
//! guard of the egress, never while a unit of work holds a connection: one
//! for what tokens need, another for what registrations name, and a third
//! for what tokens of a client that registered itself need.

use std::future::Future;
use std::pin::Pin;

use async_trait::async_trait;

use super::delivery::CallFailure;
use crate::clients::Client;
use crate::clients::register::ClientChecker;
use crate::secret::Secret;
use crate::tenancy::{RealmId, RealmScope, TenantId};

/// What a document is read as, and so how much of it, and of which type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentKind {
    RequestObject,
    KeySet,
    /// The redirect URIs of a sector, as a JSON array of strings.
    SectorRedirects,
}

impl DocumentKind {
    /// The most bytes of a body that are read: one longer is believed in nothing.
    #[must_use]
    pub fn most_bytes(self) -> u64 {
        match self {
            Self::RequestObject => 16 * 1024,
            Self::KeySet | Self::SectorRedirects => 32 * 1024,
        }
    }

    /// Whether an answer of the media type `named`, its parameters aside, is
    /// a document of this kind (RFC 9101, section 10.4.1; RFC 7517, section 8.5).
    #[must_use]
    pub fn admits_media_type(self, named: &str) -> bool {
        let essence = named.split(';').next().unwrap_or_default().trim();
        let admitted: &[&str] = match self {
            Self::RequestObject => &["application/oauth-authz-req+jwt", "application/jwt"],
            Self::KeySet => &["application/json", "application/jwk-set+json"],
            Self::SectorRedirects => &["application/json"],
        };
        admitted
            .iter()
            .any(|admitted| admitted.eq_ignore_ascii_case(essence))
    }
}

/// A document to read for a client. Who it is read for, and on which
/// network, come from the client and are never written by hand.
// No `Debug`: the address may carry a token of the client.
pub struct DocumentRequest {
    url: Secret,
    kind: DocumentKind,
    tenant: TenantId,
    realm: RealmId,
    public_only: bool,
}

impl DocumentRequest {
    /// The document at `url` of `client`, of the realm of `scope`. One of a
    /// client that registered itself is read on the public network alone.
    #[must_use]
    pub fn for_client(client: &Client, scope: RealmScope, url: &str, kind: DocumentKind) -> Self {
        Self {
            url: Secret::new(url.as_bytes().to_vec()),
            kind,
            tenant: scope.tenant(),
            realm: scope.realm(),
            public_only: client.self_registered,
        }
    }

    /// The document at `url` of a client `checker` makes, in the realm of
    /// `scope`: read on the public network alone when the client registers
    /// itself.
    #[must_use]
    pub fn for_new_client(
        checker: ClientChecker,
        scope: RealmScope,
        url: &str,
        kind: DocumentKind,
    ) -> Self {
        Self {
            url: Secret::new(url.as_bytes().to_vec()),
            kind,
            tenant: scope.tenant(),
            realm: scope.realm(),
            public_only: matches!(checker, ClientChecker::Registration(_)),
        }
    }

    #[must_use]
    pub fn url(&self) -> &Secret {
        &self.url
    }

    #[must_use]
    pub fn kind(&self) -> DocumentKind {
        self.kind
    }

    #[must_use]
    pub fn tenant(&self) -> TenantId {
        self.tenant
    }

    #[must_use]
    pub fn realm(&self) -> RealmId {
        self.realm
    }

    #[must_use]
    pub fn is_public_only(&self) -> bool {
        self.public_only
    }
}

/// Why a document was not read. It is written in the journal beside the
/// host alone, and nothing of it names the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DocumentFailure {
    /// The node, or the share of its tenant, reads as many as it may.
    #[error("this node reads as many documents as it may")]
    Busy,
    #[error("the call failed: {0}")]
    Call(CallFailure),
    #[error("it answered {0}")]
    Status(u16),
    #[error("it answered no document of the type asked")]
    MediaType,
    #[error("its document is longer than is read")]
    TooLong,
}

impl From<CallFailure> for DocumentFailure {
    fn from(failure: CallFailure) -> Self {
        Self::Call(failure)
    }
}

impl DocumentFailure {
    /// Whether the node turned the read away for its own load: it tells
    /// nothing of the client.
    #[must_use]
    pub fn is_busy(self) -> bool {
        matches!(
            self,
            Self::Busy | Self::Call(CallFailure::Busy | CallFailure::Crowded(_))
        )
    }
}

/// Work that runs to its end whoever waits for it.
pub type ApartWork = Pin<Box<dyn Future<Output = ()> + Send>>;

#[async_trait]
pub trait ClientDocuments: Send + Sync {
    /// Reads a document: one GET, answered 200 with a body of the type and
    /// within the length of its kind, in five seconds from the name to the
    /// last byte.
    ///
    /// # Errors
    ///
    /// Returns why it was not read.
    async fn read_document(&self, request: DocumentRequest) -> Result<Vec<u8>, DocumentFailure>;

    /// Runs `work` to its end in a task of its own, whatever becomes of the
    /// caller, and resolves once it ended: keys read for a request serve the
    /// next one, though the first gave up.
    async fn run_apart(&self, work: ApartWork);
}

/// The reader of the documents a registration names, which an unknown
/// caller may set off: a reader moved in here, never one shared with what
/// reads the documents tokens need, whose places and names it would take.
pub struct RegistrationDocuments(Box<dyn ClientDocuments>);

impl RegistrationDocuments {
    #[must_use]
    pub fn new(reader: impl ClientDocuments + 'static) -> Self {
        Self(Box::new(reader))
    }

    /// As [`ClientDocuments::read_document`].
    ///
    /// # Errors
    ///
    /// Returns why it was not read.
    pub async fn read_document(
        &self,
        request: DocumentRequest,
    ) -> Result<Vec<u8>, DocumentFailure> {
        self.0.read_document(request).await
    }
}

/// The reader of the documents of clients that registered themselves, which
/// an unknown caller names and sets off: a reader moved in here, with names
/// and places of its own, never those a client an administrator made needs.
pub struct SelfRegisteredDocuments(Box<dyn ClientDocuments>);

impl SelfRegisteredDocuments {
    #[must_use]
    pub fn new(reader: impl ClientDocuments + 'static) -> Self {
        Self(Box::new(reader))
    }
}

#[async_trait]
impl ClientDocuments for SelfRegisteredDocuments {
    async fn read_document(&self, request: DocumentRequest) -> Result<Vec<u8>, DocumentFailure> {
        self.0.read_document(request).await
    }

    async fn run_apart(&self, work: ApartWork) {
        self.0.run_apart(work).await;
    }
}
