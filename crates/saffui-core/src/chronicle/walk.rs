//! Walking a copy of a chain from its first event to its end, with nothing
//! but the copy and the names of the keys that may have signed it. A copy
//! holds up to its last signed head: what follows it is not covered yet.

use std::io::BufRead;
use std::slice;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::head::{AUDIT_HEAD_TYPE, HeadClaims};
use super::record::{
    CopiedEvent, CopiedHead, CopyFailure, CopyHeader, CopyReader, MOST_LINE_BYTES, Record,
    read_object,
};
use crate::audit::canonical::canonicalize;
use crate::audit::store::ChainedEvent;
use crate::audit::verify::{ChainBreak, check_link};
use crate::audit::{EventKind, GENESIS_HASH};
use crate::keys::{KeyStatus, SigningKey};
use crate::ports::crypto::{Digester, SignatureAlgorithm, Signer};
use crate::tokens::jws::verify_compact;

/// Why a copy does not hold, or why a node does not continue it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BreakReason {
    #[error("an event is missing, moved or repeated")]
    Gap,
    #[error("the event is not the one that was hashed, or follows another")]
    Altered,
    #[error("it names another realm than the first line of the file")]
    Foreign,
    #[error("the chain does not begin with the creation of its realm")]
    NotFromBirth,
    #[error("the signed head is that of another rank or of another event")]
    HeadMismatch,
    #[error("the signed head is not one its own key signed")]
    Signature,
    #[error("the last signed head is under a key that was not named")]
    KeyNotNamed { key_id: String },
    #[error("the line is not one this version reads")]
    Unreadable,
    #[error("the line is longer than {MOST_LINE_BYTES} bytes, the most this version reads")]
    TooLong,
    #[error("the file does not hold the event the kept file holds there")]
    NotContinued,
    #[error("the chain of the node ends before the last signed head of the file")]
    Shrunk,
    #[error("the chain of the node no longer holds the last event of the file")]
    Rewritten,
}

impl BreakReason {
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Gap => "gap",
            Self::Altered => "altered",
            Self::Foreign => "foreign",
            Self::NotFromBirth => "not_from_birth",
            Self::HeadMismatch => "head_mismatch",
            Self::Signature => "signature",
            Self::KeyNotNamed { .. } => "key_not_named",
            Self::Unreadable | Self::TooLong => "unreadable",
            Self::NotContinued => "not_continued",
            Self::Shrunk => "shrunk",
            Self::Rewritten => "rewritten",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChronicleBreak {
    pub reason: BreakReason,
    /// The rank of the event that breaks, or of the last one before a head
    /// that does.
    pub at_seq: i64,
    /// The rank of the last head of a named key before it, 0 without one.
    pub signed_to: i64,
}

/// A head that holds, signed by a key that was named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedHead {
    pub seq: i64,
    pub key_id: String,
    pub signed_at: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChronicleVerdict {
    /// The file ends at this head, which covers all of it.
    Holds(NamedHead),
    /// No head covers the end of the file, or there is none at all.
    Unfinished {
        events: i64,
        signed: Option<NamedHead>,
    },
    Broken(ChronicleBreak),
}

/// What the file ends at, as far as it was read.
enum End {
    /// An event, or nothing yet.
    Open,
    Named(NamedHead),
    /// A head that holds, under the key of this `kid`.
    Unnamed(String),
}

/// Follows the lines of a copy one by one, and keeps its position alone.
pub struct Walker<'a> {
    digester: &'a dyn Digester,
    signer: &'a dyn Signer,
    /// The `kid` of each key that may sign the last head.
    named: &'a [String],
    /// None for a copy yet to be made.
    header: Option<CopyHeader>,
    seq: i64,
    hash: Vec<u8>,
    signed: Option<NamedHead>,
    end: End,
}

/// All that is read of an envelope: its payload is passed over, whatever it
/// holds.
#[derive(Deserialize)]
struct ReadEnvelope {
    tenant_id: String,
    realm_id: String,
    kind: String,
}

impl<'a> Walker<'a> {
    /// A walk from before the first event.
    #[must_use]
    pub fn start(
        header: Option<CopyHeader>,
        named: &'a [String],
        digester: &'a dyn Digester,
        signer: &'a dyn Signer,
    ) -> Self {
        Self {
            digester,
            signer,
            named,
            header,
            seq: 0,
            hash: GENESIS_HASH.to_vec(),
            signed: None,
            end: End::Open,
        }
    }

    /// The rank of the last event followed, 0 at first, and its base64url hash.
    #[must_use]
    pub fn position(&self) -> (i64, String) {
        (self.seq, URL_SAFE_NO_PAD.encode(&self.hash))
    }

    /// Goes to a head of the copy and follows nothing before it.
    ///
    /// # Errors
    ///
    /// Returns why it does not hold by itself, under a key that was named.
    pub fn go_to(&mut self, head: &CopiedHead) -> Result<(), ChronicleBreak> {
        let (_, target, hash) = self.read_target(head)?;
        self.seq = target.seq;
        self.hash = URL_SAFE_NO_PAD.decode(hash).unwrap_or_default();
        self.follow_head(head)
    }

    /// Whose chain a head is of, and the event it covers, by its rank and its
    /// hash. The realm is judged before the key: another one has others.
    ///
    /// # Errors
    ///
    /// Returns why it does not hold by itself, under a key that was named.
    pub fn read_target(
        &mut self,
        head: &CopiedHead,
    ) -> Result<(CopyHeader, NamedHead, String), ChronicleBreak> {
        let (header, target, hash) = self.read_head(head)?;
        if self.header.as_ref().is_some_and(|held| *held != header) {
            return Err(self.break_at(self.seq, BreakReason::Foreign));
        }
        if !self.named.contains(&target.key_id) {
            let key_id = target.key_id;
            return Err(self.break_at(self.seq, BreakReason::KeyNotNamed { key_id }));
        }
        self.header.get_or_insert_with(|| header.clone());
        Ok((header, target, hash))
    }

    /// Follows the next line, or returns the break: nothing more is to be
    /// read after one.
    ///
    /// # Errors
    ///
    /// Returns the break.
    pub fn follow_record(&mut self, record: &Record) -> Result<(), ChronicleBreak> {
        // Whatever the line is, only a head that holds covers the end.
        self.end = End::Open;
        match record {
            Record::Event(event) => self.follow_event(event),
            Record::Head(head) => self.follow_head(head),
            Record::TooLong => Err(self.break_at(self.seq + 1, BreakReason::TooLong)),
            Record::Unreadable => Err(self.break_at(self.seq + 1, BreakReason::Unreadable)),
            Record::Cut(_) => Ok(()),
        }
    }

    /// Judges the end of the file, once every line held.
    fn finish(&self) -> ChronicleVerdict {
        match &self.end {
            End::Named(head) => ChronicleVerdict::Holds(head.clone()),
            End::Unnamed(key_id) => {
                let key_id = key_id.clone();
                let reason = BreakReason::KeyNotNamed { key_id };
                ChronicleVerdict::Broken(self.break_at(self.seq, reason))
            }
            End::Open => ChronicleVerdict::Unfinished {
                events: self.seq,
                signed: self.signed.clone(),
            },
        }
    }

    fn follow_event(&mut self, event: &CopiedEvent) -> Result<(), ChronicleBreak> {
        let hash = URL_SAFE_NO_PAD
            .decode(&event.hash)
            .map_err(|_| self.break_at(self.seq + 1, BreakReason::Unreadable))?;
        // A copy says no previous hash: an event follows the one before it here.
        let link = ChainedEvent {
            seq: event.seq,
            previous_hash: self.hash.clone(),
            hash,
            envelope: event.envelope.as_bytes().to_vec(),
        };
        match check_link(self.digester, self.seq, &self.hash, &link) {
            None => {}
            Some(ChainBreak::Gap) => return Err(self.break_at(event.seq, BreakReason::Gap)),
            Some(ChainBreak::Altered | ChainBreak::Unlinked | ChainBreak::HeadMismatch) => {
                return Err(self.break_at(event.seq, BreakReason::Altered));
            }
        }
        let said: ReadEnvelope = read_object(&link.envelope)
            .ok_or_else(|| self.break_at(event.seq, BreakReason::Unreadable))?;
        if self.header != Some(CopyHeader::name_realm(said.tenant_id, said.realm_id)) {
            return Err(self.break_at(event.seq, BreakReason::Foreign));
        }
        if self.seq == 0 && said.kind != EventKind::RealmCreated.name() {
            return Err(self.break_at(event.seq, BreakReason::NotFromBirth));
        }
        (self.seq, self.hash) = (link.seq, link.hash);
        Ok(())
    }

    /// What a head says, when the key it came with signed it.
    fn read_head(
        &self,
        head: &CopiedHead,
    ) -> Result<(CopyHeader, NamedHead, String), ChronicleBreak> {
        let refuse = |reason| self.break_at(self.seq, reason);
        let key = read_head_key(self.digester, &head.key)
            .ok_or_else(|| refuse(BreakReason::Signature))?;
        let keys = slice::from_ref(&key);
        let claims = verify_compact(self.signer, &head.head, keys, AUDIT_HEAD_TYPE)
            .ok_or_else(|| refuse(BreakReason::Signature))?;
        let claims: HeadClaims =
            serde_json::from_value(claims).map_err(|_| refuse(BreakReason::Unreadable))?;
        let signed_at = OffsetDateTime::from_unix_timestamp(claims.iat)
            .map_err(|_| refuse(BreakReason::Unreadable))?;
        let head = NamedHead {
            seq: claims.seq,
            key_id: key.key_id,
            signed_at,
        };
        let header = CopyHeader::name_realm(claims.tenant_id, claims.realm_id);
        Ok((header, head, claims.hash))
    }

    fn follow_head(&mut self, head: &CopiedHead) -> Result<(), ChronicleBreak> {
        let (header, head, hash) = self.read_head(head)?;
        let refuse = |reason| self.break_at(self.seq, reason);
        if self.header != Some(header) {
            return Err(refuse(BreakReason::Foreign));
        }
        if head.seq != self.seq || hash != URL_SAFE_NO_PAD.encode(&self.hash) {
            return Err(refuse(BreakReason::HeadMismatch));
        }
        // A realm has events from its birth: no head covers none.
        if self.seq == 0 {
            return Err(refuse(BreakReason::NotFromBirth));
        }
        self.end = if self.named.contains(&head.key_id) {
            self.signed = Some(head.clone());
            End::Named(head)
        } else {
            End::Unnamed(head.key_id)
        };
        Ok(())
    }

    #[must_use]
    pub fn break_at(&self, at_seq: i64, reason: BreakReason) -> ChronicleBreak {
        ChronicleBreak {
            reason,
            at_seq,
            signed_to: self.signed.as_ref().map_or(0, |head| head.seq),
        }
    }
}

/// The key a head came with, under its RFC 7638 thumbprint and in ES256
/// alone: only the four members the thumbprint covers are read, and a `kid`
/// or an algorithm written beside them says nothing.
#[must_use]
pub fn read_head_key(digester: &dyn Digester, key: &Value) -> Option<SigningKey> {
    let member = |name: &str| key.get(name).and_then(Value::as_str);
    if member("kty") != Some("EC") || member("crv") != Some("P-256") {
        return None;
    }
    let public_jwk = json!({ "crv": "P-256", "kty": "EC", "x": member("x")?, "y": member("y")? });
    let thumbprint = digester.sha256(&canonicalize(&public_jwk).ok()?);
    Some(SigningKey {
        id: Uuid::nil(),
        key_id: URL_SAFE_NO_PAD.encode(thumbprint),
        algorithm: SignatureAlgorithm::Es256,
        status: KeyStatus::Active,
        public_jwk,
        created_at: OffsetDateTime::UNIX_EPOCH,
    })
}

/// Walks `copy` to its end, under the keys `named` by their `kid`. With
/// `kept`, also checks that it holds each event of that other copy, at the
/// same rank and with the same hash: `kept` is only compared with, and its
/// heads are passed over. The verdict comes with how many events of `kept`
/// were found in `copy`.
///
/// # Errors
///
/// Returns the failure to read either, [`CopyFailure::AnotherRealm`] when
/// they are not of one realm, or [`CopyFailure::KeptUnreadable`].
pub fn verify_copy<R: BufRead>(
    copy: &mut CopyReader<R>,
    mut kept: Option<&mut CopyReader<R>>,
    named: &[String],
    digester: &dyn Digester,
    signer: &dyn Signer,
) -> Result<(ChronicleVerdict, i64), CopyFailure> {
    let header = copy.header();
    if kept.as_ref().is_some_and(|kept| kept.header() != header) {
        return Err(CopyFailure::AnotherRealm);
    }
    let mut walker = Walker::start(Some(header.clone()), named, digester, signer);
    let mut compared = 0;
    while let Some(record) = copy.read_record()? {
        if let Err(found) = walker.follow_record(&record) {
            return Ok((ChronicleVerdict::Broken(found), compared));
        }
        if let (Record::Event(event), Some(kept)) = (&record, kept.as_deref_mut())
            && let Some(held) = read_kept_event(kept)?
        {
            if (held.seq, &held.hash) != (event.seq, &event.hash) {
                let found = walker.break_at(event.seq, BreakReason::NotContinued);
                return Ok((ChronicleVerdict::Broken(found), compared));
            }
            compared += 1;
        }
    }
    let verdict = walker.finish();
    if matches!(verdict, ChronicleVerdict::Holds(_))
        && let Some(kept) = kept
        && read_kept_event(kept)?.is_some()
    {
        let found = walker.break_at(walker.seq + 1, BreakReason::NotContinued);
        return Ok((ChronicleVerdict::Broken(found), compared));
    }
    Ok((verdict, compared))
}

/// The next event of a kept copy. Its last line may have lost its end alone:
/// it is an event all the same, and may be the only one that differs.
fn read_kept_event<R: BufRead>(
    kept: &mut CopyReader<R>,
) -> Result<Option<CopiedEvent>, CopyFailure> {
    loop {
        match kept.read_record()? {
            Some(Record::Event(event)) => return Ok(Some(event)),
            Some(Record::Head(_)) => {}
            Some(Record::Cut(event)) => return Ok(event),
            None => return Ok(None),
            Some(Record::TooLong | Record::Unreadable) => return Err(CopyFailure::KeptUnreadable),
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};
    use time::OffsetDateTime;

    use super::BreakReason::{
        Altered, Foreign, Gap, HeadMismatch, KeyNotNamed, NotContinued, NotFromBirth, Signature,
        TooLong, Unreadable,
    };
    use super::ChronicleVerdict::{Broken, Holds, Unfinished};
    use super::{BreakReason, ChronicleBreak, ChronicleVerdict, NamedHead};
    use super::{read_head_key, verify_copy};
    use crate::audit::append::record_event;
    use crate::audit::store::ChainedEvent;
    use crate::audit::verify::{ChainVerdict, verify_chain};
    use crate::audit::{EventKind, GENESIS_HASH, hash_link};
    use crate::chronicle::head::AUDIT_HEAD_TYPE;
    use crate::chronicle::record::{CopyFailure, CopyReader, MOST_LINE_BYTES};
    use crate::keys::SigningKey;
    use crate::ports::crypto::{SignatureAlgorithm, Signer};
    use crate::secret::Secret;
    use crate::testkit::crypto::WeakSigner;
    use crate::testkit::digest::WeakDigester;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_realm;
    use crate::testkit::memory::MemoryStorage;
    use crate::tokens::ACCESS_TOKEN_TYPE;
    use crate::tokens::jws::sign_compact;

    const HEADER: &str = r#"{"saffui_chronicle":1,"tenant_id":"t","realm_id":"r"}"#;

    /// A key that signs heads.
    struct HeadKey(SigningKey, Secret);

    /// As many keys as are named, each another.
    fn make_keys<const N: usize>() -> [HeadKey; N] {
        let signer = WeakSigner::default();
        std::array::from_fn(|_| {
            let made = signer.generate_key(SignatureAlgorithm::Es256, Box::new(()));
            let made = complete(made).expect("a key");
            let jwk = json!({ "crv": "P-256", "kty": "EC", "x": made.public_jwk["x"], "y": "y" });
            let key = read_head_key(&WeakDigester, &jwk).expect("a key of heads");
            HeadKey(key, made.private_key)
        })
    }

    impl HeadKey {
        fn sign(&self, token_type: &str, claims: &Value) -> String {
            let token = sign_compact(&WeakSigner::default(), &self.0, &self.1, token_type, claims);
            json!({ "head": token.expect("a token"), "key": self.0.public_jwk }).to_string()
        }

        /// The line of a head over the event of this line.
        fn sign_over(&self, event: &str) -> String {
            self.sign(AUDIT_HEAD_TYPE, &claim_over(event))
        }

        fn name_head(&self, seq: i64) -> NamedHead {
            NamedHead {
                seq,
                key_id: self.0.key_id.clone(),
                signed_at: OffsetDateTime::UNIX_EPOCH,
            }
        }
    }

    fn claim_over(event: &str) -> Value {
        let event: Value = serde_json::from_str(event).expect("an event");
        let (seq, hash) = (&event["seq"], &event["hash"]);
        json!({ "iat": 0, "tenant_id": "t", "realm_id": "r", "seq": seq, "hash": hash })
    }

    fn write_envelope(kind: &str, payload: &str) -> String {
        format!(r#"{{"kind":"{kind}","payload":{payload},"realm_id":"r","tenant_id":"t"}}"#)
    }

    fn write_event(seq: i64, hash: &[u8], envelope: &str) -> String {
        let hash = URL_SAFE_NO_PAD.encode(hash);
        json!({ "seq": seq, "hash": hash, "envelope": envelope }).to_string()
    }

    /// The envelopes of five events, the first the birth of a realm.
    fn write_envelopes() -> Vec<String> {
        let mut envelopes = vec![write_envelope("role.created", "{}"); 5];
        envelopes[0] = write_envelope("realm.created", "{}");
        envelopes
    }

    /// The header and these events, linked.
    fn link_events(envelopes: &[String]) -> Vec<String> {
        let mut hash = GENESIS_HASH;
        let events = envelopes.iter().zip(1..).map(|(envelope, seq)| {
            hash = hash_link(&WeakDigester, &hash, seq, envelope.as_bytes());
            write_event(seq, &hash, envelope)
        });
        std::iter::once(HEADER.to_owned()).chain(events).collect()
    }

    /// The same with a head after the third event, and another after the last.
    fn write_copy(envelopes: &[String], first: &HeadKey, last: &HeadKey) -> Vec<String> {
        let mut lines = link_events(envelopes);
        lines.push(last.sign_over(&lines[lines.len() - 1]));
        lines.insert(4, first.sign_over(&lines[3]));
        lines
    }

    fn join(lines: &[String]) -> Vec<u8> {
        (lines.join("\n") + "\n").into_bytes()
    }

    fn read_copy(
        file: &[u8],
        kept: Option<&[u8]>,
        named: &[&HeadKey],
    ) -> Result<(ChronicleVerdict, i64), CopyFailure> {
        let named: Vec<String> = named.iter().map(|key| key.0.key_id.clone()).collect();
        let mut copy = CopyReader::open(file)?;
        let mut kept = kept.map(CopyReader::open).transpose()?;
        let signer = WeakSigner::default();
        verify_copy(&mut copy, kept.as_mut(), &named, &WeakDigester, &signer)
    }

    fn verify(lines: &[String], named: &[&HeadKey]) -> ChronicleVerdict {
        let read = read_copy(&join(lines), None, named);
        read.expect("a copy that reads").0
    }

    fn break_at(reason: BreakReason, at_seq: i64, signed_to: i64) -> ChronicleVerdict {
        Broken(ChronicleBreak {
            reason,
            at_seq,
            signed_to,
        })
    }

    fn leave_open(events: i64, signed: Option<NamedHead>) -> ChronicleVerdict {
        Unfinished { events, signed }
    }

    #[test]
    fn a_rule_of_the_events_that_does_not_hold_is_told_with_its_rank() {
        let [key] = make_keys();
        let whole = write_copy(&write_envelopes(), &key, &key);
        assert_eq!(verify(&whole, &[&key]), Holds(key.name_head(5)));

        // The lines 1 to 3 are the first events, 4 their head, 5 and 6 the
        // two others, and 7 the last head.
        let check = |what: &str, change: &dyn Fn(&mut Vec<String>), reason, at_seq, signed_to| {
            let mut lines = whole.clone();
            change(&mut lines);
            let expected = break_at(reason, at_seq, signed_to);
            assert_eq!(verify(&lines, &[&key]), expected, "{what}");
        };
        check("one removed", &|lines| drop(lines.remove(5)), Gap, 5, 3);
        check("one twice", &|lines| lines[3] = lines[2].clone(), Gap, 2, 0);
        check("two swapped", &|lines| lines.swap(5, 6), Gap, 5, 3);
        let change = |line: usize, from: &'static str, to: &'static str| {
            move |lines: &mut Vec<String>| lines[line] = lines[line].replace(from, to)
        };
        let kind = change(2, "role.", "rule.");
        check("an envelope", &kind, Altered, 2, 0);
        let hash = |lines: &mut Vec<String>| lines[5] = write_event(4, &[7; 32], "{}");
        check("a hash", &hash, Altered, 4, 3);
        let encoding = change(5, r#""hash":""#, r#""hash":"!"#);
        check("no hash", &encoding, Unreadable, 4, 3);
        let realm = change(0, r#":"r""#, r#":"s""#);
        check("the realm of the file", &realm, Foreign, 1, 0);
        let tenant = change(0, r#":"t""#, r#":"s""#);
        check("the tenant of the file", &tenant, Foreign, 1, 0);
        let empty = |lines: &mut Vec<String>| lines.insert(6, String::new());
        check("an empty line", &empty, Unreadable, 5, 3);
        let long = |lines: &mut Vec<String>| lines.insert(6, " ".repeat(MOST_LINE_BYTES + 1));
        check("a line too long", &long, TooLong, 5, 3);
        assert_ne!(TooLong.to_string(), Unreadable.to_string());

        // Hashed and signed as the others: only what the envelope says is off.
        let event = write_envelope("role.created", "{}");
        for (rank, envelope, reason, signed_to) in [
            (1_u8, event.clone(), NotFromBirth, 0),
            (4, event.replace(r#":"r""#, r#":"s""#), Foreign, 3),
            (4, event.replace(r#":"t""#, r#":"s""#), Foreign, 3),
            (4, event.replace("kind", "sort"), Unreadable, 3),
            (
                4,
                event.replacen('{', r#"{"realm_id":"s","#, 1),
                Unreadable,
                3,
            ),
            (4, r#"["t","r","k"]"#.to_owned(), Unreadable, 3),
        ] {
            let mut envelopes = write_envelopes();
            envelopes[usize::from(rank) - 1].clone_from(&envelope);
            let lines = write_copy(&envelopes, &key, &key);
            let expected = break_at(reason, i64::from(rank), signed_to);
            assert_eq!(verify(&lines, &[&key]), expected, "{envelope}");
        }
    }

    #[test]
    fn a_head_that_does_not_say_where_the_copy_stands_is_refused() {
        let [key] = make_keys();
        let whole = write_copy(&write_envelopes(), &key, &key);
        let other_hash = URL_SAFE_NO_PAD.encode([7; 32]);
        // Each is over the event on this line of the copy, the sixth where it
        // stands: another realm is told before another rank.
        for (claim, value, reason, over) in [
            ("seq", json!(4), HeadMismatch, 6),
            ("hash", json!(other_hash), HeadMismatch, 6),
            ("realm_id", json!("s"), Foreign, 5),
            ("tenant_id", json!("s"), Foreign, 5),
            ("iat", Value::Null, Unreadable, 6),
            ("iat", json!(i64::MAX), Unreadable, 6),
        ] {
            let mut claims = claim_over(&whole[over]);
            claims[claim] = value;
            let mut lines = whole.clone();
            lines[7] = key.sign(AUDIT_HEAD_TYPE, &claims);
            assert_eq!(verify(&lines, &[&key]), break_at(reason, 5, 3), "{claim}");
        }

        // One claim more, as a head signed twice makes, is passed over.
        let mut claims = claim_over(&whole[6]);
        claims["pq_kid"] = json!("the second key");
        let mut lines = whole.clone();
        lines[7] = key.sign(AUDIT_HEAD_TYPE, &claims);
        assert_eq!(verify(&lines, &[&key]), Holds(key.name_head(5)));

        // A head over no event.
        let first = key.sign_over(&write_event(0, &GENESIS_HASH, ""));
        let verdict = verify(&[HEADER.to_owned(), first], &[&key]);
        assert_eq!(verdict, break_at(NotFromBirth, 0, 0));
    }

    #[test]
    fn a_head_counts_only_under_the_thumbprint_of_its_key_and_the_type_of_a_head() {
        let [key, other, mut borrowed, mut in_another] = make_keys();
        let whole = write_copy(&write_envelopes(), &key, &key);
        let end_by = |line: &str| {
            let mut lines = whole.clone();
            lines[7] = line.to_owned();
            verify(&lines, &[&key])
        };
        let refused = break_at(Signature, 5, 3);

        // The name of a trusted key, in the header and beside the key.
        borrowed.0.key_id.clone_from(&key.0.key_id);
        borrowed.0.public_jwk["kid"] = json!(key.0.key_id);
        assert_eq!(end_by(&borrowed.sign_over(&whole[6])), refused);
        in_another.0.algorithm = SignatureAlgorithm::Rs256;
        assert_eq!(end_by(&in_another.sign_over(&whole[6])), refused);
        for token_type in [ACCESS_TOKEN_TYPE, "AUDIT-HEAD+JWT", ""] {
            let token = key.sign(token_type, &claim_over(&whole[6]));
            assert_eq!(end_by(&token), refused, "{token_type}");
        }
        for (member, value) in [("kty", "OKP"), ("crv", "P-384"), ("y", "z")] {
            let mut head: Value = serde_json::from_str(&whole[7]).expect("a line");
            head["key"][member] = json!(value);
            assert_eq!(end_by(&head.to_string()), refused, "{member}");
        }

        // A key that holds, and that nobody named: its name is told.
        let key_id = other.0.key_id.clone();
        let unnamed = break_at(KeyNotNamed { key_id }, 5, 3);
        assert_eq!(end_by(&other.sign_over(&whole[6])), unnamed);
        let key_id = key.0.key_id.clone();
        assert_eq!(verify(&whole, &[]), break_at(KeyNotNamed { key_id }, 5, 0));
    }

    #[test]
    fn an_older_head_of_an_unnamed_key_is_judged_and_not_counted() {
        let [old, new] = make_keys();
        let mut lines = write_copy(&write_envelopes(), &old, &new);

        assert_eq!(verify(&lines, &[&new]), Holds(new.name_head(5)));
        assert_eq!(verify(&lines[..7], &[&new]), leave_open(5, None));
        lines[4] = old.sign_over(&lines[2]);
        assert_eq!(verify(&lines, &[&new]), break_at(HeadMismatch, 3, 0));
    }

    #[test]
    fn an_honest_copy_cut_at_any_byte_is_never_told_broken_and_holds_after_a_head_alone() {
        let [old, new] = make_keys();
        let lines = write_copy(&write_envelopes(), &old, &new);
        let whole = join(&lines);

        for end in 0..=whole.len() {
            let ended = whole[..end].split(|byte| *byte == b'\n').count() - 1;
            let on_an_end = whole[..end].ends_with(b"\n");
            let events = [0, 0, 1, 2, 3, 3, 4, 5, 5][ended];
            let covered = (ended >= 5).then(|| old.name_head(3));
            let expected = match (ended, on_an_end) {
                (0, _) => None,
                (5, true) => Some(Holds(old.name_head(3))),
                (8, _) => Some(Holds(new.name_head(5))),
                _ => Some(leave_open(events, covered)),
            };
            match read_copy(&whole[..end], None, &[&old, &new]) {
                Err(CopyFailure::NotACopy) => assert_eq!(expected, None, "at {end}"),
                read => assert_eq!(read.ok().map(|read| read.0), expected, "at {end}"),
            }
        }
    }

    /// Every file made of some of the lines of a copy, in their order, then
    /// every file a bit away from it.
    #[test]
    fn no_file_near_a_copy_holds_unless_it_ends_at_a_head_of_a_named_key() {
        let [key, other] = make_keys();
        let mut lines = write_copy(&write_envelopes(), &key, &key);
        lines.push(other.sign_over(&lines[6]));
        for picked in 0..1_usize << 8 {
            let picked: Vec<usize> = (1..=8)
                .filter(|line| picked >> (line - 1) & 1 == 1)
                .collect();
            let mut file = vec![HEADER.to_owned()];
            file.extend(picked.iter().map(|line| lines[*line].clone()));
            let holds = matches!(
                picked[..],
                [1, 2, 3, 4] | [1, 2, 3, 4, 5, 6, 7] | [1, 2, 3, 5, 6, 7]
            );
            let verdict = verify(&file, &[&key]);
            assert_eq!(matches!(verdict, Holds(_)), holds, "{picked:?}");
        }

        let mut file = join(&lines[..8]);
        for at in 0..file.len() {
            file[at] ^= 1;
            let read = read_copy(&file, None, &[&key]);
            assert!(!matches!(read, Ok((Holds(_), _))), "a bit at {at}");
            file[at] ^= 1;
        }
    }

    #[test]
    fn a_payload_is_not_read_whatever_it_holds() {
        let [key] = make_keys();
        for payload in [
            format!("{}{}", "[".repeat(200), "]".repeat(200)),
            format!("{}1{}", r#"{"kind":"#.repeat(200), "}".repeat(200)),
            r#"{"tenant_id":"s","realm_id":"s"}"#.to_owned(),
            "1e999".to_owned(),
        ] {
            let mut envelopes = write_envelopes();
            envelopes[3] = write_envelope("policy.created", &payload);
            let lines = write_copy(&envelopes, &key, &key);
            assert_eq!(verify(&lines, &[&key]), Holds(key.name_head(5)));
        }
    }

    #[test]
    fn a_copy_that_continues_another_holds_each_of_its_events() {
        let [key, other] = make_keys();
        let compare = |lines: &[String], kept: &[u8]| {
            read_copy(&join(lines), Some(kept), &[&key]).map_err(|failure| failure.to_string())
        };
        let whole = write_copy(&write_envelopes(), &key, &key);
        let mut six = write_envelopes();
        six.push(write_envelope("role.deleted", "{}"));
        // Its heads are others, under another key, at other ranks.
        let longer = write_copy(&six, &other, &key);
        let elsewhere = write_copy(&write_envelopes()[..4], &other, &other);

        for (lines, kept, seq, compared) in [
            (&whole, &whole[..], 5, 5),
            (&longer, &whole[..], 6, 5),
            (&whole, &elsewhere[..], 5, 4),
            (&whole, &whole[..1], 5, 0),
        ] {
            let holds = Holds(key.name_head(seq));
            assert_eq!(compare(lines, &join(kept)), Ok((holds, compared)));
        }
        let shorter = compare(&whole, &join(&longer));
        assert_eq!(shorter, Ok((break_at(NotContinued, 6, 5), 5)));
        // What was cut at the end of the kept one is no event of it.
        let torn = [&join(&whole)[..], br#"{"seq":6,"#].concat();
        assert_eq!(compare(&whole, &torn), Ok((Holds(key.name_head(5)), 5)));

        // Hashed again from the fourth on, and signed: it holds alone.
        let mut envelopes = write_envelopes();
        envelopes[3] = write_envelope("role.deleted", "{}");
        let rewritten = write_copy(&envelopes, &key, &key);
        assert_eq!(verify(&rewritten, &[&key]), Holds(key.name_head(5)));
        let differs = compare(&rewritten, &join(&whole));
        assert_eq!(differs, Ok((break_at(NotContinued, 4, 3), 3)));
        // Kept without the end of its last line, an event is an event still.
        for (lines, kept, at_seq) in [(&rewritten, &whole[..6], 4), (&whole, &longer[..8], 6)] {
            let expected = (break_at(NotContinued, at_seq, at_seq - 1), at_seq - 1);
            let unended = kept.join("\n");
            assert_eq!(compare(lines, unended.as_bytes()), Ok(expected));
        }

        // Not signed to its end, it is not finished before it is too short.
        let unsigned = compare(&whole[..7], &join(&longer));
        assert_eq!(unsigned, Ok((leave_open(5, Some(key.name_head(3))), 5)));
        let foreign = HEADER.replace(r#":"r""#, r#":"s""#);
        let unreadable = format!("{HEADER}\n{{}}");
        for (kept, failure) in [
            (foreign, CopyFailure::AnotherRealm),
            (unreadable, CopyFailure::KeptUnreadable),
        ] {
            assert_eq!(compare(&whole, &join(&[kept])), Err(failure.to_string()));
        }
    }

    fn hash_again(chain: &mut [ChainedEvent], from: usize) {
        for at in from..chain.len() {
            let previous = chain[at - 1].hash.clone();
            let event = &mut chain[at];
            let hash = hash_link(&WeakDigester, &previous, event.seq, &event.envelope);
            (event.previous_hash, event.hash) = (previous, hash.to_vec());
        }
    }

    /// The rank at which the verification of a chain of five events breaks
    /// once it was tampered with, and what the walk says of its copy.
    fn verify_both(tamper: fn(&mut Vec<ChainedEvent>)) -> (Option<i64>, ChronicleVerdict) {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        for _ in 0..2 {
            let event = record_event(&app, work.as_mut(), EventKind::RoleCreated, json!({}));
            complete(event).expect("an event");
        }
        complete(work.commit()).expect("a commit");
        storage.tamper_with_audit_chain(scope.realm(), tamper);

        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let chain = complete(work.read_audit_events(0, 500)).expect("the chain");
        let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
        let header = json!({ "saffui_chronicle": 1, "tenant_id": tenant, "realm_id": realm });
        let mut lines = vec![header.to_string()];
        lines.extend(chain.iter().map(|event| {
            let envelope = str::from_utf8(&event.envelope).expect("a text");
            write_event(event.seq, &event.hash, envelope)
        }));
        let broken_at = match complete(verify_chain(&app, scope)).expect("a verdict") {
            ChainVerdict::Intact { .. } => None,
            ChainVerdict::Broken { at_seq, .. } => Some(at_seq),
        };
        (broken_at, verify(&lines, &[]))
    }

    #[test]
    fn a_copy_is_told_broken_where_its_chain_is_but_for_the_link_it_does_not_carry() {
        let hashed_alone = verify_both(|chain| {
            chain[2].envelope.push(b' ');
            hash_again(&mut chain[..3], 2);
        });
        assert_eq!(hashed_alone, (Some(4), break_at(Altered, 4, 0)));
        let hashed_to_the_end = verify_both(|chain| {
            chain[2].envelope.push(b' ');
            hash_again(chain, 2);
        });
        assert_eq!(hashed_to_the_end, (None, leave_open(5, None)));
        let unlinked = verify_both(|chain| chain[2].previous_hash[0] ^= 1);
        assert_eq!(unlinked, (Some(3), leave_open(5, None)));
    }
}
