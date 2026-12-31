//! A kind of event, known by the name it is written under in a chain.

use crate::audit::EventKind;

/// Writes `KINDS`, and the place each kind has in it, from one list: a kind
/// the list lacks does not compile.
macro_rules! list_kinds {
    ($($place:literal => $kind:ident,)*) => {
        /// Every kind of event a realm writes.
        pub const KINDS: [EventKind; [$($place),*].len()] = [$(EventKind::$kind),*];

        const fn find_place(kind: EventKind) -> usize {
            match kind {
                $(EventKind::$kind => $place,)*
            }
        }
    };
}

list_kinds! {
    0 => RealmCreated,
    1 => SigningKeyCreated,
    2 => ClientCreated,
    3 => TokenIssued,
    4 => PersonCreated,
    5 => PersonUnlocked,
    6 => SessionOpened,
    7 => SessionEnded,
    8 => TokenRevoked,
    9 => AuthenticatorEnrolled,
    10 => AuthenticatorRemoved,
    11 => CodesSuspended,
    12 => CodesResumed,
    13 => KeyCopySuspected,
    14 => RoleCreated,
    15 => RoleDeleted,
    16 => GroupCreated,
    17 => GroupDeleted,
    18 => RoleGranted,
    19 => RoleRevoked,
    20 => MemberAdded,
    21 => MemberRemoved,
    22 => RelationSchemaWritten,
    23 => RelationWritten,
    24 => RelationDeleted,
    25 => RelationGuardWritten,
    26 => RelationGuardDeleted,
    27 => PolicyCreated,
    28 => PolicyDeleted,
    29 => ConsentGranted,
    30 => ConsentWithdrawn,
    31 => MapperCreated,
    32 => MapperDeleted,
    33 => PersonAttributesWritten,
    34 => SigningKeyRetired,
    35 => SigningKeyDeleted,
    36 => ClientCapabilitiesGranted,
    37 => ClientSecretRotated,
    38 => ClientAuthMethodChanged,
    39 => RealmSettingsChanged,
    40 => InitialTokenCreated,
    41 => InitialTokenDeleted,
    42 => ClientRegistered,
    43 => ClientRegistrationUpdated,
    44 => ClientRegistrationDeleted,
    45 => PersonEmailVerified,
    46 => PersonEmailCodeExhausted,
    47 => WebhookCreated,
    48 => WebhookDeleted,
    49 => WebhookEnabled,
    50 => WebhookReplayed,
    51 => WebhookPassed,
    52 => PersonPasswordReset,
    53 => ClientDisabled,
    54 => ClientCapabilitiesRevoked,
    55 => ClientEnabled,
    56 => PersonDisabled,
    57 => PersonEnabled,
}

/// Each kind is where the list says.
const _: () = {
    let mut at = 0;
    while at < KINDS.len() {
        assert!(find_place(KINDS[at]) == at, "a kind is out of its place");
        at += 1;
    }
};

/// The names of the kinds asked for, sorted: at least one, each the name of
/// a kind, none twice.
#[must_use]
pub fn read_kinds(asked: &[String]) -> Option<Vec<&'static str>> {
    let mut names = asked
        .iter()
        .map(|asked| {
            KINDS
                .iter()
                .map(|kind| kind.name())
                .find(|name| name == asked)
        })
        .collect::<Option<Vec<&'static str>>>()?;
    names.sort_unstable();
    let distinct = names.windows(2).all(|pair| pair[0] != pair[1]);
    (distinct && !names.is_empty()).then_some(names)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{KINDS, find_place, read_kinds};

    fn read(asked: &[&str]) -> Option<Vec<&'static str>> {
        let asked: Vec<String> = asked.iter().map(|&name| name.to_owned()).collect();
        read_kinds(&asked)
    }

    #[test]
    fn each_kind_is_listed_once_where_its_place_says_under_a_name_of_its_own() {
        for (at, kind) in KINDS.into_iter().enumerate() {
            assert_eq!(find_place(kind), at, "{kind:?}");
        }
        let names: HashSet<&str> = KINDS.iter().map(|kind| kind.name()).collect();
        assert_eq!(names.len(), KINDS.len());
        // A row holds 128 kinds and 8 192 bytes of their names: all of them fit
        // in half of the one and a quarter of the other.
        assert!(KINDS.len() <= 64, "{}", KINDS.len());
        let bytes: usize = names.iter().map(|name| name.len()).sum();
        assert!(bytes <= 2_048, "{bytes}");
        assert!(!names.contains(""));
    }

    #[test]
    fn kinds_are_read_by_their_exact_names_and_sorted() {
        assert_eq!(
            read(&["webhook.deleted", "person.created", "realm.created"]),
            Some(vec!["person.created", "realm.created", "webhook.deleted"])
        );
        let mut every: Vec<&str> = KINDS.iter().map(|kind| kind.name()).collect();
        let listed = read(&every).expect("every kind, named once each");
        every.sort_unstable();
        assert_eq!(listed, every);
    }

    #[test]
    fn no_kind_an_unknown_one_or_one_named_twice_is_refused_whole() {
        for asked in [
            &[][..],
            &[""],
            &["*"],
            &["person"],
            &["person."],
            &["person.*"],
            &["person.created."],
            &["person.Created"],
            &[" person.created"],
            &["person.created", "person.creat"],
            &["person.created", "person.created"],
            &["person.created", "realm.created", "person.created"],
        ] {
            assert_eq!(read(asked), None, "{asked:?}");
        }
    }
}
