//! The dialect of the protocol plane. A refusal there is told in the words
//! of RFC 6749, whatever the catalog calls it.

use crate::error::{ErrorCode, ErrorKind, Failure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthError {
    InvalidRequest,
    InvalidClient,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidGrant,
    InvalidScope,
    UnsupportedResponseType,
    UnsupportedResponseMode,
    InvalidRequestObject,
    InvalidRequestUri,
    LoginRequired,
    ConsentRequired,
    /// Registered by OpenID Connect Unmet Authentication Requirements 1.0.
    UnmetAuthenticationRequirements,
    AccessDenied,
    UnsupportedTokenType,
    ServerError,
    TemporarilyUnavailable,
}

impl OAuthError {
    pub const ALL: [Self; 17] = [
        Self::InvalidRequest,
        Self::InvalidClient,
        Self::UnauthorizedClient,
        Self::UnsupportedGrantType,
        Self::InvalidGrant,
        Self::InvalidScope,
        Self::UnsupportedResponseType,
        Self::UnsupportedResponseMode,
        Self::InvalidRequestObject,
        Self::InvalidRequestUri,
        Self::LoginRequired,
        Self::ConsentRequired,
        Self::UnmetAuthenticationRequirements,
        Self::AccessDenied,
        Self::UnsupportedTokenType,
        Self::ServerError,
        Self::TemporarilyUnavailable,
    ];

    /// The error of this name, as [`Self::name`] writes it.
    #[must_use]
    pub fn read(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|error| error.name() == name)
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::UnsupportedResponseMode => "unsupported_response_mode",
            Self::InvalidRequestObject => "invalid_request_object",
            Self::InvalidRequestUri => "invalid_request_uri",
            Self::LoginRequired => "login_required",
            Self::ConsentRequired => "consent_required",
            Self::UnmetAuthenticationRequirements => "unmet_authentication_requirements",
            Self::AccessDenied => "access_denied",
            Self::UnsupportedTokenType => "unsupported_token_type",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }
}

impl OAuthError {
    /// What a client is told beside the name of the error. One sentence per
    /// error, whatever caused it: the cause stays in the journal, so that an
    /// answer never tells an unknown realm from an unknown client.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::InvalidRequest => "The request is missing a parameter or carries one twice.",
            Self::InvalidClient => "Client authentication failed.",
            Self::UnauthorizedClient => "The client is not allowed this grant.",
            Self::UnsupportedGrantType => "This grant type is not served.",
            Self::InvalidGrant => "The grant is invalid, expired, or was already used.",
            Self::InvalidScope => "A scope that was asked for is unknown or not allowed.",
            Self::UnsupportedResponseType => "This response type is not served.",
            Self::UnsupportedResponseMode => "This response mode is not served for this request.",
            Self::InvalidRequestObject => {
                "The request object cannot be read, or was not made for this request."
            }
            Self::InvalidRequestUri => {
                "The address of the request is not one the client registered, or was not read."
            }
            Self::LoginRequired => "The person must sign in.",
            Self::ConsentRequired => "The person must allow the client first.",
            Self::UnmetAuthenticationRequirements => {
                "The sign-in cannot reach the level the client requires."
            }
            Self::AccessDenied => "The person did not allow the client.",
            Self::UnsupportedTokenType => "A token of this type cannot be revoked.",
            Self::ServerError => "The request could not be completed.",
            Self::TemporarilyUnavailable => "The service is busy. Try again in a moment.",
        }
    }
}

/// A refusal of the protocol plane, and the refusal of the catalog behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthFailure {
    pub error: OAuthError,
    pub cause: Failure,
}

impl From<Failure> for OAuthFailure {
    fn from(cause: Failure) -> Self {
        let error = match cause.code {
            // An unknown realm answers as an unknown client: the token
            // endpoint does not tell which realms exist.
            ErrorCode::ClientAuthenticationFailed | ErrorCode::RealmNotFound => {
                OAuthError::InvalidClient
            }
            ErrorCode::ScopeInvalid | ErrorCode::ScopeNotAllowed => OAuthError::InvalidScope,
            ErrorCode::GrantNotAllowed => OAuthError::UnauthorizedClient,
            ErrorCode::GrantInvalid => OAuthError::InvalidGrant,
            ErrorCode::GrantTypeUnsupported => OAuthError::UnsupportedGrantType,
            ErrorCode::TokenTypeUnsupported => OAuthError::UnsupportedTokenType,
            other => match other.kind() {
                ErrorKind::Unavailable => OAuthError::TemporarilyUnavailable,
                ErrorKind::Internal => OAuthError::ServerError,
                _ => OAuthError::InvalidRequest,
            },
        };
        Self { error, cause }
    }
}

impl OAuthFailure {
    /// What the client is told beside the name of the error: the sentence of
    /// the error, or of the catalog when its own mappers are the cause.
    #[must_use]
    pub fn describe(&self) -> &'static str {
        match self.cause.code {
            ErrorCode::ClaimsTooLarge => self.cause.code.message(),
            _ => self.error.describe(),
        }
    }
}

impl From<ErrorCode> for OAuthFailure {
    fn from(code: ErrorCode) -> Self {
        Failure::new(code).into()
    }
}

#[cfg(test)]
mod tests {
    use super::OAuthError;

    #[test]
    fn each_error_is_read_back_from_its_name_and_no_other_name_reads() {
        for error in OAuthError::ALL {
            assert_eq!(OAuthError::read(error.name()), Some(error), "{error:?}");
        }
        assert_eq!(OAuthError::read("invalid_request "), None);
    }
}
