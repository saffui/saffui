//! The capabilities of one serving process. Each is declared here, once,
//! with its stage, its default, whether turning it on asks for TLS and what
//! this node no longer does without it; `SAFFUI_FEATURES` names those it
//! turns on or off, read once when the process starts.

use crate::error::{ErrorCode, Failure};
use crate::settings::PublicOrigin;

/// How far a capability is from being kept as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// It stays.
    Stable,
    /// It is whole, and its shape may still change.
    Preview,
    /// It may change or go between two releases.
    Experimental,
    /// It still serves, and will go.
    Deprecated,
}

impl Stage {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Preview => "preview",
            Self::Experimental => "experimental",
            Self::Deprecated => "deprecated",
        }
    }
}

/// Where a capability is turned on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// For the whole process, by its settings: every realm it serves.
    Process,
}

/// What the registry says of one capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Description {
    /// The name `SAFFUI_FEATURES` writes it under.
    pub name: &'static str,
    pub stage: Stage,
    /// Whether a node that names nothing serves it.
    pub on_by_default: bool,
    /// Whether turning it on asks for a public origin over TLS.
    pub needs_https: bool,
    /// What this node no longer does without it, in one sentence.
    pub lost_when_off: &'static str,
}

/// Writes `Feature`, `ALL`, the place each capability has in it and the
/// description of each, from one list: a capability the list lacks does not
/// compile, and neither does one that lacks a field.
macro_rules! list_features {
    ($($place:literal => $feature:ident {
        name: $name:literal,
        stage: $stage:ident,
        on_by_default: $on:literal,
        needs_https: $https:literal,
        lost_when_off: $lost:literal,
    },)*) => {
        /// A capability this release serves, or is told not to.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Feature {
            $($feature,)*
        }

        impl Feature {
            /// Every capability, in the order the registry lists them.
            pub const ALL: [Self; [$($place),*].len()] = [$(Self::$feature),*];

            #[must_use]
            pub const fn describe(self) -> Description {
                match self {
                    $(Self::$feature => Description {
                        name: $name,
                        stage: Stage::$stage,
                        on_by_default: $on,
                        needs_https: $https,
                        lost_when_off: $lost,
                    },)*
                }
            }

            /// Where it stands in [`Feature::ALL`], which is where its
            /// state stands in [`Features`].
            const fn place(self) -> usize {
                match self {
                    $(Self::$feature => $place,)*
                }
            }
        }
    };
}

list_features! {
    0 => Authorization {
        name: "authorization",
        stage: Stable,
        on_by_default: true,
        needs_https: false,
        lost_when_off: "This node denies every question asked of `/authz/decide`, whatever the rules of a realm allow.",
    },
    1 => Par {
        name: "par",
        stage: Stable,
        on_by_default: true,
        needs_https: false,
        lost_when_off: "This node takes no pushed request: a client bound to push signs in only with one another node took.",
    },
    2 => Webhooks {
        name: "webhooks",
        stage: Stable,
        on_by_default: true,
        needs_https: false,
        lost_when_off: "This node opens no webhook and sends nothing to them, signal streams apart: what happens waits for a node that sends.",
    },
    3 => HybridLinks {
        name: "hybrid-links",
        stage: Stable,
        on_by_default: true,
        needs_https: false,
        lost_when_off: "This node offers no hybrid key exchange on its links to webhooks, signal streams, clients and the mail relay: an elliptic curve alone agrees their keys.",
    },
    4 => SessionManagement {
        name: "session-management",
        stage: Experimental,
        on_by_default: false,
        needs_https: true,
        lost_when_off: "This node does not tell the page of a client that the session of its browser changed.",
    },
    5 => EmailSignIn {
        name: "email-sign-in",
        stage: Experimental,
        on_by_default: false,
        needs_https: false,
        lost_when_off: "This node signs nobody in by a mailed link, and a session a link alone opened does not answer on it.",
    },
    6 => DoubleSignedHeads {
        name: "double-signed-heads",
        stage: Preview,
        on_by_default: false,
        needs_https: false,
        lost_when_off: "This node signs the head of an audit chain once, in ES256, and makes no key for a second signature.",
    },
}

/// Each capability is where the list says, and none is both on by default
/// and bound to TLS: the default is taken without reading the origin, so
/// only the registry can hold that promise.
const _: () = {
    let mut at = 0;
    while at < Feature::ALL.len() {
        let feature = Feature::ALL[at];
        assert!(feature.place() == at, "a capability is out of its place");
        let told = feature.describe();
        assert!(
            !(told.needs_https && told.on_by_default),
            "a capability that asks for an https origin cannot be on by default"
        );
        at += 1;
    }
};

impl Feature {
    /// The name `SAFFUI_FEATURES` writes it under.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        self.describe().name
    }

    #[must_use]
    pub const fn stage(self) -> Stage {
        self.describe().stage
    }

    /// Whether a process that names nothing serves it.
    #[must_use]
    pub const fn default_on(self) -> bool {
        self.describe().on_by_default
    }

    #[must_use]
    pub const fn scope(self) -> Scope {
        match self {
            Self::Authorization
            | Self::Par
            | Self::Webhooks
            | Self::HybridLinks
            | Self::SessionManagement
            | Self::EmailSignIn
            | Self::DoubleSignedHeads => Scope::Process,
        }
    }
}

/// The capabilities one process serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features {
    served: [bool; Feature::ALL.len()],
}

impl Default for Features {
    fn default() -> Self {
        Self {
            served: Feature::ALL.map(Feature::default_on),
        }
    }
}

/// Why `SAFFUI_FEATURES` cannot be used. Each names the place of the item
/// at fault, counted from one, and never what was written: the value is the
/// operator's, and a journal is read by more people than wrote it.
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum InvalidFeatures {
    #[error("SAFFUI_FEATURES item {at} is neither +name nor -name")]
    Unreadable { at: usize },
    #[error("SAFFUI_FEATURES item {at} names no capability of this release")]
    Unknown { at: usize },
    #[error("SAFFUI_FEATURES item {at} names a capability the list already names")]
    NamedTwice { at: usize },
    #[error("SAFFUI_FEATURES item {at} turns on a capability that asks for an https public origin")]
    NeedsHttps { at: usize },
}

impl Features {
    /// Reads `SAFFUI_FEATURES`: empty leaves every capability at its
    /// default, or `+name` and `-name` items between commas, each naming a
    /// capability once. Naming one in the state it already has is read, so
    /// that a list holds a node to it across a release that would change
    /// the default.
    ///
    /// # Errors
    ///
    /// Refuses an item that is neither `+name` nor `-name`, an empty item,
    /// a space, a name this release does not know, a name given twice,
    /// `+name,-name` included, and turning on a capability that asks for
    /// TLS on an origin over http. Turning one off never asks for TLS.
    pub fn read(written: &str, origin: &PublicOrigin) -> Result<Self, InvalidFeatures> {
        let mut features = Self::default();
        if written.is_empty() {
            return Ok(features);
        }
        let secure = origin.as_str().starts_with("https://");
        let mut named = Vec::new();
        for (place, item) in written.split(',').enumerate() {
            let at = place + 1;
            let unreadable = || InvalidFeatures::Unreadable { at };
            let (on, name) = match item.strip_prefix('+') {
                Some(name) => (true, name),
                None => (false, item.strip_prefix('-').ok_or_else(unreadable)?),
            };
            if name.is_empty() || name.starts_with(['+', '-']) || name.contains(char::is_whitespace)
            {
                return Err(unreadable());
            }
            let feature = Feature::ALL
                .into_iter()
                .find(|feature| feature.slug() == name)
                .ok_or(InvalidFeatures::Unknown { at })?;
            if named.contains(&feature) {
                return Err(InvalidFeatures::NamedTwice { at });
            }
            if on && feature.describe().needs_https && !secure {
                return Err(InvalidFeatures::NeedsHttps { at });
            }
            named.push(feature);
            features.served[feature.place()] = on;
        }
        Ok(features)
    }

    #[must_use]
    pub const fn enabled(self, feature: Feature) -> bool {
        self.served[feature.place()]
    }

    /// Refuses what this node does not serve.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::FeatureOff`].
    pub fn require(self, feature: Feature) -> Result<(), Failure> {
        if self.enabled(feature) {
            return Ok(());
        }
        Err(Failure::with_detail(ErrorCode::FeatureOff, feature.slug()))
    }

    /// The slugs of what this process serves, in the order of [`Feature::ALL`].
    pub fn list_active(self) -> impl Iterator<Item = &'static str> {
        Feature::ALL
            .into_iter()
            .filter(move |feature| self.enabled(*feature))
            .map(Feature::slug)
    }

    /// What this node serves and what it does not, each as one list of
    /// names: the whole registry, for the line a node writes as it starts.
    #[must_use]
    pub fn name_both_lists(self) -> (String, String) {
        let join = |served: bool| {
            Feature::ALL
                .into_iter()
                .filter(|feature| self.enabled(*feature) == served)
                .map(Feature::slug)
                .collect::<Vec<_>>()
                .join(",")
        };
        (join(true), join(false))
    }

    /// What this node warns of as it starts, in the order of the registry.
    pub fn warn_of_what_was_chosen(self) -> impl Iterator<Item = String> {
        Feature::ALL
            .into_iter()
            .filter_map(move |feature| warn_of_feature(&feature.describe(), self.enabled(feature)))
    }
}

/// What a node says of one capability as it starts, or nothing. Two choices
/// are worth a line of their own: a capability that stays and is off, which
/// costs what its sentence says, and a capability on its way out and still
/// served, which will go. Takes a description, so that a stage no capability
/// bears yet is played.
#[must_use]
fn warn_of_feature(description: &Description, served: bool) -> Option<String> {
    let Description {
        name,
        stage,
        lost_when_off,
        ..
    } = description;
    match (stage, served) {
        (Stage::Stable, false) => Some(format!("{name} is off: {lost_when_off}")),
        (Stage::Deprecated, true) => Some(format!(
            "{name} is on: this node still serves it, and a release to come will not"
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Description, Feature, Features, InvalidFeatures, Scope, Stage, warn_of_feature};
    use crate::error::ErrorCode;
    use crate::settings::PublicOrigin;

    fn secure() -> PublicOrigin {
        PublicOrigin::parse("https://id.example.test").expect("an HTTPS origin")
    }

    fn local() -> PublicOrigin {
        PublicOrigin::parse("http://localhost:8080").expect("a local origin")
    }

    /// A description of a stage no capability bears yet.
    const fn described(stage: Stage) -> Description {
        Description {
            name: "a-capability",
            stage,
            on_by_default: false,
            needs_https: false,
            lost_when_off: "This node does none of it.",
        }
    }

    #[test]
    fn each_feature_has_a_name_of_its_own_and_says_in_one_sentence_what_this_node_loses_without_it()
    {
        let mut names: Vec<&str> = Feature::ALL.iter().map(|feature| feature.slug()).collect();
        let listed = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), listed, "two capabilities share a name");

        for feature in Feature::ALL {
            let told = feature.describe().lost_when_off;
            assert!(
                told.starts_with("This node "),
                "{feature:?} does not say what THIS node loses: {told:?}"
            );
            assert!(
                (20..=160).contains(&told.chars().count()),
                "{feature:?}: {} characters, {told:?}",
                told.chars().count()
            );
            assert!(told.ends_with('.'), "{feature:?}: {told:?}");
            assert!(!feature.slug().is_empty(), "{feature:?} has no name");
        }
    }

    #[test]
    fn what_may_still_change_is_off_until_it_is_named() {
        for feature in Feature::ALL {
            let described = feature.describe();
            if matches!(described.stage, Stage::Preview | Stage::Experimental) {
                assert!(
                    !described.on_by_default,
                    "{feature:?} is {} and on by default",
                    described.stage.name()
                );
            }
            assert_eq!(feature.scope(), Scope::Process, "{feature:?}");
            assert_eq!(
                Features::default().enabled(feature),
                described.on_by_default,
                "{feature:?}: a node that names nothing serves what its default says"
            );
        }
    }

    #[test]
    fn a_list_changes_what_it_names_and_leaves_the_rest_at_its_default() {
        let secure = secure();
        let defaults = Features::default();
        assert!(defaults.enabled(Feature::Authorization));
        assert!(defaults.enabled(Feature::Par));
        assert_eq!(Features::read("", &local()).ok(), Some(defaults));

        let less = Features::read("-par", &secure).expect("a list that names one");
        assert!(!less.enabled(Feature::Par), "-par turns par off");
        assert!(
            less.enabled(Feature::Authorization),
            "what the list leaves out keeps its default"
        );
        assert!(!less.enabled(Feature::SessionManagement));

        let more = Features::read("+session-management,-authorization", &secure)
            .expect("a list that names two");
        assert!(more.enabled(Feature::SessionManagement));
        assert!(!more.enabled(Feature::Authorization));
        assert!(more.enabled(Feature::Par), "par keeps its default");
        assert_eq!(
            more.list_active().collect::<Vec<_>>(),
            ["par", "webhooks", "hybrid-links", "session-management"]
        );
        assert_eq!(
            more.name_both_lists(),
            (
                "par,webhooks,hybrid-links,session-management".to_owned(),
                "authorization,email-sign-in,double-signed-heads".to_owned()
            )
        );

        // A list may hold a node to the state a capability already has.
        assert_eq!(Features::read("+par", &secure).ok(), Some(defaults));
        assert_eq!(
            Features::read("-session-management", &secure).ok(),
            Some(defaults)
        );
    }

    #[test]
    fn a_list_with_an_unknown_name_or_one_named_twice_is_refused_by_its_place() {
        let secure = secure();
        for (written, place) in [
            ("par", 1),
            ("--par", 1),
            ("+ par", 1),
            (",", 1),
            // A sign and nothing else names nothing: it is not read as a
            // name this release does not know.
            ("+", 1),
            ("-", 1),
            ("+par,", 2),
            ("-par, -authorization", 2),
        ] {
            let refused = Features::read(written, &secure).expect_err(written);
            assert!(
                matches!(refused, InvalidFeatures::Unreadable { at } if at == place),
                "{written:?}: {refused:?}"
            );
        }
        for (written, place) in [("+foo", 1), ("-par,-foo", 2)] {
            let refused = Features::read(written, &secure).expect_err(written);
            assert!(
                matches!(refused, InvalidFeatures::Unknown { at } if at == place),
                "{written:?}: {refused:?}"
            );
        }
        for written in ["+par,+par", "+par,-par", "-par,+par"] {
            let refused = Features::read(written, &secure).expect_err(written);
            assert!(
                matches!(refused, InvalidFeatures::NamedTwice { at: 2 }),
                "{written:?}: {refused:?}"
            );
        }
    }

    #[test]
    fn only_the_session_frame_asks_for_an_https_origin_and_only_to_be_on() {
        let local = local();
        for feature in Feature::ALL {
            let turned_on = format!("+{}", feature.slug());
            let read = Features::read(&turned_on, &local);
            assert_eq!(
                read.is_err(),
                feature == Feature::SessionManagement,
                "{turned_on} on an origin over http: {read:?}"
            );
            assert!(
                Features::read(&format!("-{}", feature.slug()), &local).is_ok(),
                "turning {} off never asks for TLS",
                feature.slug()
            );
        }
        assert!(
            matches!(
                Features::read("-par,+session-management", &local),
                Err(InvalidFeatures::NeedsHttps { at: 2 })
            ),
            "the place of the item is the one that asks for TLS"
        );
        assert!(Features::read("+session-management", &secure()).is_ok());
    }

    #[test]
    fn a_node_warns_of_a_stable_feature_off_and_of_a_deprecated_one_on_and_of_no_other() {
        for stage in [Stage::Preview, Stage::Experimental] {
            for served in [true, false] {
                assert_eq!(
                    warn_of_feature(&described(stage), served),
                    None,
                    "{} served={served}",
                    stage.name()
                );
            }
        }
        assert_eq!(warn_of_feature(&described(Stage::Stable), true), None);
        assert_eq!(warn_of_feature(&described(Stage::Deprecated), false), None);
        assert_eq!(
            warn_of_feature(&described(Stage::Stable), false),
            Some("a-capability is off: This node does none of it.".to_owned())
        );
        assert!(
            warn_of_feature(&described(Stage::Deprecated), true)
                .is_some_and(|said| said.starts_with("a-capability is on: ")),
            "a deprecated capability still served is said"
        );

        let node = Features::read("-authorization", &secure()).expect("a node that serves less");
        assert_eq!(
            node.warn_of_what_was_chosen().collect::<Vec<_>>(),
            [format!(
                "authorization is off: {}",
                Feature::Authorization.describe().lost_when_off
            )],
            "a node says the stable capability it was told to drop, and no other"
        );
        assert_eq!(
            Features::default().warn_of_what_was_chosen().count(),
            0,
            "a node that names nothing says nothing of its capabilities"
        );
    }

    #[test]
    fn what_a_node_does_not_serve_is_refused_by_a_code_of_its_own() {
        let node = Features::read("-par", &secure()).expect("a node that serves less");

        assert_eq!(node.require(Feature::Authorization), Ok(()));
        let refused = node.require(Feature::Par).expect_err("not served here");
        assert_eq!(refused.code, ErrorCode::FeatureOff);
    }
}
