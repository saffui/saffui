//! Experimental capabilities of one serving process: each is declared here
//! with its stage, its default and its scope, and only `SAFFUI_FEATURES`
//! turns one on, read once when the process starts.

use crate::settings::PublicOrigin;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feature {
    /// OpenID Connect Session Management 1.0: the frame that tells a page
    /// whether the session of its browser changed.
    SessionManagement,
    /// Sign-in by a link mailed to a verified address, for people without a
    /// second factor: whoever reads that mail and asks for a link signs in.
    EmailSignIn,
}

/// How far a capability is from being kept as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// It may change or go between two releases.
    Experimental,
}

/// Where a capability is turned on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// For the whole process, by its settings: every realm it serves.
    Process,
}

impl Feature {
    /// Every capability, in the order the settings view lists them.
    pub const ALL: [Self; 2] = [Self::SessionManagement, Self::EmailSignIn];

    /// The name `SAFFUI_FEATURES` writes it under.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::SessionManagement => "session-management",
            Self::EmailSignIn => "email-sign-in",
        }
    }

    #[must_use]
    pub const fn stage(self) -> Stage {
        match self {
            Self::SessionManagement | Self::EmailSignIn => Stage::Experimental,
        }
    }

    /// Whether a process that names nothing serves it.
    #[must_use]
    pub const fn default_on(self) -> bool {
        match self {
            Self::SessionManagement | Self::EmailSignIn => false,
        }
    }

    #[must_use]
    pub const fn scope(self) -> Scope {
        match self {
            Self::SessionManagement | Self::EmailSignIn => Scope::Process,
        }
    }
}

/// The capabilities one process serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features {
    session_management: bool,
    email_sign_in: bool,
}

impl Default for Features {
    fn default() -> Self {
        Self {
            session_management: Feature::SessionManagement.default_on(),
            email_sign_in: Feature::EmailSignIn.default_on(),
        }
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("SAFFUI_FEATURES must list distinct +feature slugs, enabled on an HTTPS origin")]
pub struct InvalidFeatures;

impl Features {
    /// Reads `SAFFUI_FEATURES`: empty for none, or `+slug` items between
    /// commas, each named once. A capability is only turned on for a public
    /// origin served over TLS: its cookie is `Secure`.
    ///
    /// # Errors
    ///
    /// Refuses an empty item, a space, a sign other than `+`, a slug this
    /// version does not know, one named twice, and any for an origin over
    /// http.
    pub fn read(written: &str, origin: &PublicOrigin) -> Result<Self, InvalidFeatures> {
        let mut features = Self::default();
        if written.is_empty() {
            return Ok(features);
        }
        if !origin.as_str().starts_with("https://") {
            return Err(InvalidFeatures);
        }
        let mut named = Vec::new();
        for item in written.split(',') {
            let slug = item.strip_prefix('+').ok_or(InvalidFeatures)?;
            let feature = Feature::ALL
                .into_iter()
                .find(|feature| feature.slug() == slug)
                .ok_or(InvalidFeatures)?;
            if named.contains(&feature) {
                return Err(InvalidFeatures);
            }
            named.push(feature);
            match feature {
                Feature::SessionManagement => features.session_management = true,
                Feature::EmailSignIn => features.email_sign_in = true,
            }
        }
        Ok(features)
    }

    #[must_use]
    pub const fn enabled(self, feature: Feature) -> bool {
        match feature {
            Feature::SessionManagement => self.session_management,
            Feature::EmailSignIn => self.email_sign_in,
        }
    }

    /// The slugs of what this process serves, in the order of [`Feature::ALL`].
    pub fn list_active(self) -> impl Iterator<Item = &'static str> {
        Feature::ALL
            .into_iter()
            .filter(move |feature| self.enabled(*feature))
            .map(Feature::slug)
    }
}

#[cfg(test)]
mod tests {
    use super::{Feature, Features, Scope, Stage};
    use crate::settings::PublicOrigin;

    #[test]
    fn every_experimental_capability_is_off_by_default_and_turned_on_for_the_process() {
        for feature in Feature::ALL {
            if feature.stage() == Stage::Experimental {
                assert!(!feature.default_on(), "{feature:?} is off by default");
            }
            assert_eq!(feature.scope(), Scope::Process, "{feature:?}");
            assert_eq!(
                Features::default().enabled(feature),
                feature.default_on(),
                "{feature:?}: the default process serves what its default says"
            );
        }
        assert_eq!(Features::default().list_active().count(), 0);
    }

    #[test]
    fn only_an_exact_list_of_known_slugs_on_an_https_origin_turns_a_capability_on() {
        let secure = PublicOrigin::parse("https://id.example.test").expect("an HTTPS origin");
        let local = PublicOrigin::parse("http://localhost:8080").expect("a local origin");
        assert_eq!(Features::read("", &local).ok(), Some(Features::default()));
        let enabled = Features::read("+session-management", &secure).expect("enabled");
        assert!(enabled.enabled(Feature::SessionManagement));
        assert_eq!(
            enabled.list_active().collect::<Vec<_>>(),
            ["session-management"]
        );
        let links = Features::read("+email-sign-in", &secure).expect("enabled");
        assert!(links.enabled(Feature::EmailSignIn));
        assert!(!links.enabled(Feature::SessionManagement));
        for written in [
            "+session-management,",
            " +session-management",
            "+session-management ",
            "-session-management",
            "session-management",
            "+foo",
            "+session-management,+session-management",
            ",",
        ] {
            assert!(Features::read(written, &secure).is_err(), "{written:?}");
        }
        for written in ["+session-management", "+email-sign-in"] {
            assert!(
                Features::read(written, &local).is_err(),
                "an origin over http turns nothing on: {written}"
            );
        }
    }
}
