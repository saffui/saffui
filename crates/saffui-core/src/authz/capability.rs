//! The capabilities of the administration plane: a closed vocabulary. A name
//! that is not written here grants nothing, and there is no wildcard.

use crate::error::{ErrorCode, Failure};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Capability {
    RealmRead,
    ClientRead,
    ClientWrite,
    AuditRead,
    UserRead,
    UserWrite,
    RoleRead,
    RoleWrite,
    PolicyRead,
    PolicyWrite,
    KeyRead,
    KeyWrite,
    RealmWrite,
    /// Opens or closes a channel that sends what a realm knows out of the
    /// deployment, to whoever an administrator names.
    EgressWrite,
    /// Gives a person another password as their account reopens.
    PasswordWrite,
}

impl Capability {
    pub const ALL: [Self; 15] = [
        Self::RealmRead,
        Self::ClientRead,
        Self::ClientWrite,
        Self::AuditRead,
        Self::UserRead,
        Self::UserWrite,
        Self::RoleRead,
        Self::RoleWrite,
        Self::PolicyRead,
        Self::PolicyWrite,
        Self::KeyRead,
        Self::KeyWrite,
        Self::RealmWrite,
        Self::EgressWrite,
        Self::PasswordWrite,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::RealmRead => "realm:read",
            Self::ClientRead => "client:read",
            Self::ClientWrite => "client:write",
            Self::AuditRead => "audit:read",
            Self::UserRead => "user:read",
            Self::UserWrite => "user:write",
            Self::RoleRead => "role:read",
            Self::RoleWrite => "role:write",
            Self::PolicyRead => "policy:read",
            Self::PolicyWrite => "policy:write",
            Self::KeyRead => "key:read",
            Self::KeyWrite => "key:write",
            Self::RealmWrite => "realm:write",
            Self::EgressWrite => "egress:write",
            Self::PasswordWrite => "password:write",
        }
    }

    /// Whether a client gets it from a command of the operator and no other
    /// way: neither as it is created, whoever asks, nor from an administrator.
    #[must_use]
    pub fn is_given_by_operator_alone(self) -> bool {
        self == Self::PasswordWrite
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|capability| capability.name() == name)
    }
}

/// Checks that a caller holds every capability an action asks: nobody hands
/// out more than they have.
///
/// # Errors
///
/// Returns [`ErrorCode::CapabilityMissing`].
pub fn check_capabilities_held(held: &[Capability], asked: &[Capability]) -> Result<(), Failure> {
    if asked.iter().all(|capability| held.contains(capability)) {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::CapabilityMissing))
    }
}

#[cfg(test)]
mod tests {
    use super::Capability;

    #[test]
    fn a_name_is_read_back_to_its_capability_and_nothing_else_is() {
        for capability in Capability::ALL {
            assert_eq!(Capability::parse(capability.name()), Some(capability));
        }
        for name in ["*", "client:*", "client", "CLIENT:READ", ""] {
            assert_eq!(Capability::parse(name), None, "{name:?}");
        }
    }
}
