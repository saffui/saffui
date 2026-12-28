//! The file a copy of an audit chain is kept in, and how it grows. What a
//! signed head covers never changes. What follows the last one may be what a
//! node said while its chain was wrong: it is read again before another head
//! covers it, and moved beside, never erased, once the chain contradicts it.

use std::fs::{self, File, TryLockError};
use std::io::{self, BufReader, Chain, Read, Seek, SeekFrom, Take, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use saffui_core::chronicle::record::{
    CopiedEvent, CopiedHead, CopyHeader, CopyReader, MOST_HEAD_BYTES, MOST_LINE_BYTES, Record,
};
use saffui_core::chronicle::walk::{BreakReason, ChronicleBreak, NamedHead, NamedKeys, Walker};
use saffui_core::ports::clock::Clock;
use saffui_core::ports::crypto::{Digester, Signer};
use time::Duration;

use crate::cli::api_client::CallFailure;
use crate::config::files::{FileRefusal, open_kept};

/// How every copy begins, one that was cut in its first line too: one that
/// keeps a signature of each head, then one that may keep two.
const BEGINNINGS: [&[u8]; 2] = [
    br#"{"saffui_chronicle":1,"tenant_id":""#,
    br#"{"saffui_chronicle":2,"tenant_id":""#,
];
/// How much is read at once on the way back to the start of a line.
const BLOCK_BYTES: u64 = 4096;
/// How far from the time here a head just signed may be dated.
const MOST_SKEW: Duration = Duration::minutes(10);

/// Where the chain of a realm is read from. Nothing it says is believed.
pub(crate) trait EventSource {
    /// The head of the chain, signed as it is asked: `twice` where the node
    /// can, with the second key beside, or once.
    fn ask_head(&mut self, twice: bool) -> Result<CopiedHead, CallFailure>;

    /// Some of the events after this rank.
    fn read_events(&mut self, after: i64) -> Result<Vec<CopiedEvent>, CallFailure>;
}

/// A copy that ends at a head signed now.
#[derive(Debug)]
pub(crate) struct ExtendedCopy {
    pub(crate) header: CopyHeader,
    pub(crate) head: NamedHead,
    /// How many events were not in it.
    pub(crate) added: i64,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum CopyError {
    #[error("--to: {0}")]
    File(FileRefusal),
    #[error("--to: another command holds this file")]
    Held,
    #[error("--to: this file is not an export of an audit chain that this version goes on with")]
    NotAnExport,
    #[error("--to: this file is the copy of another realm")]
    AnotherRealm,
    #[error("--pq-key: this file keeps one signature of each head: export to a new one")]
    KeepsOne,
    #[error("the cryptographic library here checks no second signature: nothing was written")]
    Unchecked,
    /// The node does not continue the copy, or a head does not hold.
    #[error("at rank {}: {}", .found.at_seq, .found.reason)]
    Diverged {
        found: ChronicleBreak,
        set_aside: Option<io::Result<PathBuf>>,
    },
    #[error("in the file, at rank {}: {}. The file from there on is now in {set_aside:?}: export again", .found.at_seq, .found.reason)]
    Damaged {
        found: ChronicleBreak,
        set_aside: PathBuf,
    },
    #[error("the node signed its head more than ten minutes away from the time here")]
    StaleHead,
    #[error("the file cannot be read or written: {0}")]
    Storage(#[from] io::Error),
    #[error(transparent)]
    Source(#[from] CallFailure),
}

impl CopyError {
    /// The exit code: 1 is for what may do another time.
    pub(crate) fn exit_status(&self) -> u8 {
        match self {
            Self::File(_)
            | Self::Held
            | Self::NotAnExport
            | Self::AnotherRealm
            | Self::KeepsOne => 2,
            Self::Diverged { .. } => 4,
            Self::Unchecked => 6,
            Self::Damaged { .. } | Self::StaleHead | Self::Storage(_) => 1,
            Self::Source(failure) => failure.exit_status(),
        }
    }
}

impl From<ChronicleBreak> for CopyError {
    fn from(found: ChronicleBreak) -> Self {
        if found.reason == BreakReason::PqUnchecked {
            return Self::Unchecked;
        }
        let set_aside = None;
        Self::Diverged { found, set_aside }
    }
}

/// The last signed head of a copy.
struct LastHead {
    head: CopiedHead,
    said: NamedHead,
    /// Where its line starts.
    start: u64,
}

/// A copy, held under the lock of its file from the time there is one.
pub(crate) struct KeptCopy<'a> {
    path: &'a Path,
    file: Option<File>,
    clock: &'a dyn Clock,
    walker: Walker<'a>,
    /// Its first line, once it is whole.
    top: Vec<u8>,
    /// Whether it may keep both signatures of a head, once that line says so.
    keeps_both: Option<bool>,
    last: Option<LastHead>,
    size: u64,
    /// Where its last whole line ends: what follows is the start of one.
    whole: u64,
    /// What breaks the line that starts there, when it is whole and damaged.
    damaged: Option<ChronicleBreak>,
    /// Where its last signed head ends, or its first line.
    covered: u64,
    /// What is written once all of it is verified.
    lines: Vec<u8>,
}

impl<'a> KeptCopy<'a> {
    /// Opens the copy at `path`, or one yet to be made, and goes to its last
    /// event: straight to its last signed head, then through what follows it,
    /// where a line the disk damaged must not come under a new head.
    pub(crate) fn open(
        path: &'a Path,
        named: NamedKeys<'a>,
        clock: &'a dyn Clock,
        digester: &'a dyn Digester,
        signer: &'a dyn Signer,
    ) -> Result<Self, CopyError> {
        let mut copy = Self {
            path,
            file: None,
            clock,
            walker: Walker::start(None, named, digester, signer),
            top: Vec::new(),
            keeps_both: None,
            last: None,
            size: 0,
            whole: 0,
            damaged: None,
            covered: 0,
            lines: Vec::new(),
        };
        let Some(file) = open_kept(path).map_err(CopyError::File)? else {
            return Ok(copy);
        };
        file.try_lock().map_err(|refused| match refused {
            TryLockError::WouldBlock => CopyError::Held,
            // Two exports that write at once would spoil the copy.
            TryLockError::Error(error) => error.into(),
        })?;
        let file = &*copy.file.insert(file);
        let accept = |keeps_both| match keeps_both {
            Some(false) if !named.second.is_empty() => Err(CopyError::KeepsOne),
            _ => Ok(keeps_both),
        };
        copy.size = file.metadata()?.len();
        let mut first = read_between(file, 0, copy.size.min(MOST_HEAD_BYTES[0] as u64))?;
        let Some(end) = first.iter().position(|byte| *byte == b'\n') else {
            let begins =
                |beginning: &[u8]| beginning.starts_with(&first) || first.starts_with(beginning);
            copy.keeps_both = accept(match BEGINNINGS.map(begins) {
                [true, true] => None,
                [true, false] => Some(false),
                [false, true] => Some(true),
                [false, false] => return Err(CopyError::NotAnExport),
            })?;
            copy.lines = first;
            return Ok(copy);
        };
        first.truncate(end + 1);
        let read = CopyReader::open(&*first).map_err(|_| CopyError::NotAnExport)?;
        let header = read.header().clone();
        copy.keeps_both = accept(Some(header.keeps_both()))?;
        copy.walker = Walker::start(Some(header), named, digester, signer);
        copy.covered = first.len() as u64;
        copy.top = first;
        copy.whole = find_line_start(file, copy.covered, copy.size)?;

        // Backwards: the file may hold years before its last head.
        if let Some((head, start, end)) = find_head(file, &copy.top, copy.whole, |_| true)? {
            let said = copy.walker.go_to(&head)?;
            copy.covered = end;
            copy.last = Some(LastHead { head, said, start });
        }
        let mut rest = read_lines(file, &copy.top, copy.covered, copy.whole)?;
        let mut held = copy.covered;
        while let Some(record) = rest.read_record()? {
            if let Err(found) = copy.walker.follow_record(&record) {
                copy.damaged = Some(found);
                copy.whole = held;
                break;
            }
            held += rest.last_line_bytes();
        }
        Ok(copy)
    }

    /// Extends the copy up to the head the node signs now. Nothing is written
    /// that was not verified against what the copy holds.
    pub(crate) fn extend(mut self, node: &mut dyn EventSource) -> Result<ExtendedCopy, CopyError> {
        let (last, _) = self.walker.position();
        let head = node.ask_head(self.keeps_both != Some(false))?;
        let (mut header, target, _) = match self.walker.read_target(&head) {
            Err(found) if found.reason == BreakReason::Foreign => Err(CopyError::AnotherRealm),
            read => read.map_err(CopyError::from),
        }?;
        if (self.clock.now() - target.signed_at).abs() > MOST_SKEW {
            return Err(CopyError::StaleHead);
        }
        let next = target.seq.saturating_add(1);
        let shrunk = self.walker.break_at(next, BreakReason::Shrunk);
        if target.seq < shrunk.signed_to {
            return Err(shrunk.into());
        }
        let last_line = self.write_last_line(head.clone(), &target)?;
        if let Some(found) = self.damaged.take() {
            // The events before it stay, for the node to be compared with.
            let set_aside = self.set_aside(self.whole)?;
            return Err(CopyError::Damaged { found, set_aside });
        }
        if self.covered == 0 {
            // The file holds nothing yet, or the start of this very line.
            if head.pq_head.is_some() || self.keeps_both == Some(true) {
                header = header.keeping_both();
            }
            let first = end_line(serde_json::to_vec(&header), MOST_HEAD_BYTES[0]);
            let begun = first.filter(|first| first.starts_with(&self.lines));
            self.lines = begun.ok_or(CopyError::NotAnExport)?;
            self.covered = self.lines.len() as u64;
        }

        let followed = self.follow_chain(node, head, target.seq);
        if let Err(CopyError::Source(CallFailure::TooLarge(_))) = followed {
            // A node bounds its pages, but for an event alone in one.
            self.walker.follow_record(&Record::TooLong)?;
        }
        followed?;
        // On the disk before their head: no export reads again what one covers.
        self.write_lines()?;
        self.lines.extend(last_line);
        self.write_lines()?;
        Ok(ExtendedCopy {
            header,
            added: target.seq - last,
            head: target,
        })
    }

    /// The line of the new `head`, that says `said`: without its second key where
    /// that is the key of the last head, whose second signature is judged first.
    fn write_last_line(
        &mut self,
        mut head: CopiedHead,
        said: &NamedHead,
    ) -> Result<Vec<u8>, CopyError> {
        if let (Some(last), Some(file)) = (&mut self.last, &self.file) {
            let same = said.second_key == last.said.second_key;
            // Another key than the one the node just gave may stand years above.
            if !same && last.head.pq_head.is_some() && last.head.pq_key.is_none() {
                let writes_key = |head: &CopiedHead| head.pq_key.is_some();
                let above = find_head(file, &self.top, last.start, writes_key)?;
                last.head.pq_key = above.and_then(|(head, ..)| head.pq_key);
            }
            self.walker.check_second(&last.head)?;
            head.pq_key = head.pq_key.filter(|_| !same);
        }
        let most = MOST_HEAD_BYTES[usize::from(head.pq_head.is_some())];
        let (last, _) = self.walker.position();
        let long = || self.walker.break_at(last, BreakReason::Unreadable);
        Ok(end_line(serde_json::to_vec(&head), most).ok_or_else(long)?)
    }

    /// Adds the events up to the rank `target` of `head`, each page verified
    /// whole before it is written. The last one waits for `head` to be
    /// verified against it.
    fn follow_chain(
        &mut self,
        node: &mut dyn EventSource,
        head: CopiedHead,
        target: i64,
    ) -> Result<(), CopyError> {
        let (mut last, hash) = self.walker.position();
        // The last event held is asked for again: it must be there as it was.
        let mut page = node.read_events((last - 1).max(0))?;
        let same = |event: &CopiedEvent| (event.seq, &event.hash) == (last, &hash);
        if target < last || last > 0 && !page.first().is_some_and(same) {
            let found = self.walker.break_at(last, BreakReason::Rewritten);
            let set_aside = (self.whole > self.covered).then(|| self.set_aside(self.covered));
            return Err(CopyError::Diverged { found, set_aside });
        }
        if last > 0 {
            page.remove(0);
            if page.is_empty() && last < target {
                page = node.read_events(last)?;
            }
        }
        loop {
            let before = last;
            for event in page {
                // What follows the head was written since it was signed.
                if last == target {
                    break;
                }
                // An answer may hold it in fewer bytes than its line takes.
                let line = end_line(serde_json::to_vec(&event), MOST_LINE_BYTES);
                last = event.seq;
                self.walker.follow_record(&Record::Event(event))?;
                let long = self.walker.break_at(last, BreakReason::TooLong);
                self.lines.extend(line.ok_or(long)?);
            }
            if last == target {
                return Ok(self.walker.follow_record(&Record::Head(head))?);
            }
            if last == before {
                return Err(self.walker.break_at(last + 1, BreakReason::Gap).into());
            }
            self.write_lines()?;
            page = node.read_events(last)?;
        }
    }

    /// Writes what was verified where the last whole line ends, and returns
    /// once the disk has it.
    fn write_lines(&mut self) -> io::Result<()> {
        if self.file.is_none() {
            self.file = Some(make_private(self.path)?);
        }
        let mut file = self.file.as_ref().ok_or(io::ErrorKind::NotFound)?;
        if file.metadata()?.len() != self.size {
            return Err(io::Error::other("another program writes to it"));
        }
        file.set_len(self.whole)?;
        file.write_all(&self.lines)?;
        file.sync_all()?;
        self.whole += self.lines.len() as u64;
        self.size = self.whole;
        self.lines.clear();
        Ok(())
    }

    /// Moves the end of the copy beside it: it is cut only once the disk has it
    /// there.
    fn set_aside(&self, from: u64) -> io::Result<PathBuf> {
        let mut file = self.file.as_ref().ok_or(io::ErrorKind::NotFound)?;
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".set-aside-{}", self.clock.now().unix_timestamp()));
        let path = PathBuf::from(name);
        let mut beside = make_private(&path)?;
        file.seek(SeekFrom::Start(from))?;
        let copied = io::copy(&mut file, &mut beside).and_then(|_| beside.sync_all());
        if let Err(failure) = copied {
            // A part would pass for the whole.
            let _ = fs::remove_file(&path);
            return Err(failure);
        }
        file.set_len(from)?;
        Ok(path)
    }
}

/// Reads all the file holds between two places, or fails if it is shorter.
fn read_between(file: &File, from: u64, to: u64) -> io::Result<Vec<u8>> {
    let mut read = vec![0; usize::try_from(to - from).map_err(io::Error::other)?];
    file.read_exact_at(&mut read, from)?;
    Ok(read)
}

/// Where the line that goes on up to `before` starts, `birth` at the least.
fn find_line_start(file: &File, birth: u64, mut before: u64) -> io::Result<u64> {
    while before > birth {
        let from = before.saturating_sub(BLOCK_BYTES).max(birth);
        let block = read_between(file, from, before)?;
        if let Some(found) = block.iter().rposition(|byte| *byte == b'\n') {
            return Ok(from + found as u64 + 1);
        }
        before = from;
    }
    Ok(birth)
}

/// The last signed head before `end` that is `wanted`, and where its line
/// starts and ends, in a copy whose first line is `top`.
fn find_head(
    file: &File,
    top: &[u8],
    mut end: u64,
    wanted: impl Fn(&CopiedHead) -> bool,
) -> io::Result<Option<(CopiedHead, u64, u64)>> {
    let birth = top.len() as u64;
    while end > birth {
        let start = find_line_start(file, birth, end - 1)?;
        match read_lines(file, top, start, end)?.read_record()? {
            Some(Record::Head(head)) if wanted(&head) => return Ok(Some((head, start, end))),
            _ => end = start,
        }
    }
    Ok(None)
}

type Lines<'f> = CopyReader<Chain<&'f [u8], BufReader<Take<&'f File>>>>;

/// The lines between two places of a copy whose first one is `top`.
fn read_lines<'f>(mut file: &'f File, top: &'f [u8], from: u64, to: u64) -> io::Result<Lines<'f>> {
    file.seek(SeekFrom::Start(from))?;
    let lines = top.chain(BufReader::new(file.take(to - from)));
    CopyReader::open(lines).map_err(io::Error::other)
}

/// Ends a line of a copy, or gives nothing for one no reader would take.
fn end_line(written: serde_json::Result<Vec<u8>>, most: usize) -> Option<Vec<u8>> {
    let mut line = written.ok().filter(|line| line.len() <= most)?;
    line.push(b'\n');
    Some(line)
}

/// Makes a file that its owner alone reads, held under its lock, where there
/// is none, and returns once the disk has its name.
fn make_private(path: &Path) -> io::Result<File> {
    let folder = File::open(Path::new(".").join(path.parent().unwrap_or(path)))?;
    let mut options = File::options();
    options.read(true).append(true).create_new(true).mode(0o600);
    let made = options.open(path)?;
    made.try_lock()?;
    folder.sync_all()?;
    Ok(made)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::path::PathBuf;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use saffui_core::audit::{GENESIS_HASH, hash_link};
    use saffui_core::chronicle::head::AUDIT_HEAD_TYPE;
    use saffui_core::chronicle::record::{CopiedEvent, CopiedHead, CopyReader};
    use saffui_core::chronicle::walk::{
        ChronicleVerdict, NamedKeys, read_head_key, read_second_head_key, verify_copy,
    };
    use saffui_core::ports::crypto::{HeadAlgorithm, SignatureAlgorithm, Signer};
    use saffui_core::testkit::clock::FixedClock;
    use saffui_core::testkit::crypto::WeakSigner;
    use saffui_core::testkit::digest::WeakDigester;
    use saffui_core::testkit::drive::complete;
    use saffui_core::tokens::jws::sign_compact;
    use serde_json::{Value, json};

    use super::{CopyError, EventSource, KeptCopy, MOST_LINE_BYTES};
    use crate::cli::api_client::CallFailure;
    use crate::config::files::tests::Scratch;

    const TRUTH: [&str; 5] = ["realm.created", "b", "c", "d", "e"];
    /// The second the clock of these tests stands at.
    const NOW: i64 = 1_767_268_800;
    /// The name of the first key a `WeakSigner` makes, as a key of heads.
    const KID: &str = "wHlEHRnqW4MPIw3jpIC9V7Lz9nJqZNjO0LzR0akngnU";

    /// The events of a chain, of these kinds.
    fn link(kinds: &[&str]) -> Vec<CopiedEvent> {
        let mut hash = GENESIS_HASH.to_vec();
        let events = (1..).zip(kinds).map(|(seq, kind)| {
            let envelope = json!({ "tenant_id": "t", "realm_id": "r", "kind": kind }).to_string();
            hash = hash_link(&WeakDigester, &hash, seq, envelope.as_bytes()).to_vec();
            let hash = URL_SAFE_NO_PAD.encode(&hash);
            let event = json!({ "seq": seq, "hash": hash, "envelope": envelope });
            serde_json::from_value(event).expect("an event")
        });
        events.collect()
    }

    /// The lines a copy has for these events.
    fn write(events: &[CopiedEvent]) -> String {
        let write = |event| serde_json::to_string(event).expect("a line") + "\n";
        events.iter().map(write).collect()
    }

    /// A node of `most` events a page, that answers too much after `calls`.
    #[derive(Clone)]
    struct Node {
        head: CopiedHead,
        /// What it answers when it is asked for a head signed twice.
        twice: Option<CopiedHead>,
        events: Vec<CopiedEvent>,
        most: usize,
        calls: usize,
        /// The copy, that no other command may take once it has events.
        file: PathBuf,
    }

    impl Node {
        /// A node of this chain, whose head says `value` for the claim `name`,
        /// under a key that is not named but for another date or rank.
        fn claim(events: &[CopiedEvent], name: &str, value: Value) -> Self {
            let mut claims = json!({ "iat": NOW, "tenant_id": "t", "realm_id": "r" });
            claims["seq"] = events.len().into();
            claims["hash"] = events[events.len() - 1].hash.as_str().into();
            claims[name] = value;
            let signer = WeakSigner::default();
            let ask = || signer.generate_key(SignatureAlgorithm::Es256, Box::new(()));
            let [first, other] = [ask(), ask()].map(|made| complete(made).expect("a key"));
            let named = ["iat", "seq", "pq_kid"].contains(&name);
            let made = if named { first } else { other };
            let jwk = json!({ "kty": "EC", "crv": "P-256", "x": made.public_jwk["x"], "y": "y" });
            let key = read_head_key(&WeakDigester, &jwk).expect("a key of heads");
            let head = sign_compact(&signer, &key, &made.private_key, AUDIT_HEAD_TYPE, &claims);
            let head = json!({ "head": head.expect("a head"), "key": jwk });
            Self {
                head: serde_json::from_value(head).expect("a head"),
                twice: None,
                events: events.to_vec(),
                most: 100,
                calls: usize::MAX,
                file: PathBuf::new(),
            }
        }

        fn hold(events: &[CopiedEvent]) -> Self {
            Self::claim(events, "iat", NOW.into())
        }

        /// The same, that signs twice, under the second key of this rank.
        fn hold_twice(events: &[CopiedEvent], rank: usize) -> Self {
            let signer = WeakSigner::default();
            let heads = signer.heads().expect("heads signed twice");
            let draw = |_| complete(heads.generate_key(HeadAlgorithm::MlDsa87, Box::new(())));
            let made = (0..=rank).map(draw).last().expect("a key").expect("a key");
            let key = read_second_head_key(&WeakDigester, &made.public_jwk).expect("a second key");
            let mut twice = Self::claim(events, "pq_kid", key.key_id.clone().into()).head;
            let claims = twice.head.split('.').nth(1).expect("claims");
            let claims = URL_SAFE_NO_PAD.decode(claims).expect("base64url");
            let claims: Value = serde_json::from_slice(&claims).expect("claims");
            let again = sign_compact(&signer, &key, &made.private_key, AUDIT_HEAD_TYPE, &claims);
            (twice.pq_head, twice.pq_key) = (again.ok(), Some(key.public_jwk));
            let mut node = Self::hold(events);
            node.twice = Some(twice);
            node
        }

        /// The name of the key it signs a second time with.
        fn name_second_key(&self) -> String {
            let key = self.twice.as_ref().and_then(|head| head.pq_key.as_ref());
            let key = read_second_head_key(&WeakDigester, key.expect("a key"));
            key.expect("a second key").key_id
        }

        fn count_call(&mut self) -> Result<(), CallFailure> {
            let left = self.calls.checked_sub(1).map(|left| self.calls = left);
            left.ok_or(CallFailure::TooLarge(9))
        }
    }

    impl EventSource for Node {
        fn ask_head(&mut self, twice: bool) -> Result<CopiedHead, CallFailure> {
            self.count_call()?;
            let head = self.twice.as_ref().filter(|_| twice);
            Ok(head.unwrap_or(&self.head).clone())
        }

        fn read_events(&mut self, after: i64) -> Result<Vec<CopiedEvent>, CallFailure> {
            self.count_call()?;
            if after > 0 {
                let other = File::open(&self.file).expect("a copy");
                assert!(other.try_lock().is_err(), "nobody holds the copy");
            }
            let after = usize::try_from(after).expect("no rank under 0");
            let page = self.events.iter().skip(after).take(self.most);
            Ok(page.cloned().collect())
        }
    }

    /// A folder with one copy.
    struct Kept(Scratch);

    impl Kept {
        /// Exports to a file that holds `before`, or to none, and tells how
        /// that ended.
        fn export(&self, before: &str, node: &Node) -> String {
            self.export_amid(before, node, |_| ())
        }

        /// The same, with something done once the file is opened.
        fn export_amid(&self, before: &str, node: &Node, act: fn(&mut KeptCopy)) -> String {
            self.export_under(before, node, &[], &WeakSigner::default(), act)
        }

        /// The same, under these second keys and by this library.
        fn export_under(
            &self,
            before: &str,
            node: &Node,
            second: &[String],
            signer: &WeakSigner,
            act: fn(&mut KeptCopy),
        ) -> String {
            let path = self.0.write("copy", before.as_bytes(), 0o600);
            if before.is_empty() {
                fs::remove_file(&path).expect("no file");
            }
            let (first, clock) = (&[KID.to_owned()], FixedClock::default());
            let named = NamedKeys { first, second };
            let mut node = node.clone();
            node.file = path.clone();
            let copy = KeptCopy::open(&path, named, &clock, &WeakDigester, signer);
            let extended = copy.and_then(|mut copy| {
                act(&mut copy);
                copy.extend(&mut node)
            });
            match extended {
                Ok(copy) => format!("{} events, {} added", copy.head.seq, copy.added),
                Err(CopyError::Diverged { found, set_aside }) => {
                    let kept = set_aside.map_or("", |kept| kept.map_or(", not kept", |_| ", kept"));
                    let (reason, at_seq) = (found.reason.name(), found.at_seq);
                    format!("{reason} at {at_seq} after {}{kept}", found.signed_to)
                }
                Err(refused) => refused.to_string(),
            }
        }

        /// The copy, and what was set aside from it, which is taken away.
        fn read(&self) -> (String, String) {
            let copy = fs::read_to_string(self.0.0.join("copy")).unwrap_or_default();
            let path = self.0.0.join(format!("copy.set-aside-{NOW}"));
            let beside = fs::read_to_string(&path).unwrap_or_default();
            let _ = fs::remove_file(path);
            (copy, beside)
        }

        /// The copy these nodes make, one after the other.
        fn export_all(&self, nodes: &[Node]) -> String {
            nodes.iter().fold(String::new(), |before, node| {
                let told = self.export(&before, node);
                assert!(told.ends_with(" added"), "{told}");
                self.read().0
            })
        }

        /// The copy of the first `events` of the chain, made in two exports.
        fn sign(&self, events: usize) -> String {
            [1, events].iter().fold(String::new(), |before, events| {
                self.export(&before, &Node::hold(&link(&TRUTH[..*events])));
                self.read().0
            })
        }
    }

    #[test]
    fn an_export_stopped_at_any_byte_or_call_goes_on_to_the_copy_of_one_that_was_not() {
        let kept = Kept(Scratch::make());
        let node = Node::hold(&link(&TRUTH));
        for start in [String::new(), kept.sign(3)] {
            kept.export(&start, &node);
            let (whole, _) = kept.read();
            assert!(whole.starts_with(&start) && whole.contains(&write(&node.events[3..])));
            for cut in start.len()..whole.len() {
                let told = kept.export(&whole[..cut], &node);
                let read = kept.read();
                assert!(read == (whole.clone(), String::new()), "{cut}: {told}");
            }
            // Whatever a stopped export leaves is one of these beginnings.
            let mut stopping = node.clone();
            (stopping.most, stopping.calls) = (2, 0);
            while !kept.export(&start, &stopping).ends_with(" added") {
                assert!(whole.starts_with(&kept.read().0), "{}", stopping.calls);
                stopping.calls += 1;
            }
            assert!(stopping.calls >= 3 && kept.read().0 == whole);
        }
    }

    #[test]
    fn what_no_head_covered_is_kept_beside_once_the_chain_contradicts_it() {
        let kept = Kept(Scratch::make());
        let (truth, signed) = (link(&TRUTH), kept.sign(3));
        let aside = format!("copy.set-aside-{NOW}");
        let rewritten = link(&["realm.created", "b", "c", "lie", "e"]);
        let mut lie = truth.clone();
        lie[3] = rewritten[3].clone();
        // The event that does not follow the lie says nothing of the lie.
        let mut lying = Node::hold(&lie);
        lying.most = 1;
        assert_eq!(kept.export(&signed, &lying), "altered at 5 after 3");
        let lied = signed.clone() + &write(&lie[3..4]);
        assert_eq!(kept.read(), (lied, String::new()));
        for (first, then) in [(&lie, &truth), (&truth, &rewritten)] {
            let (provisional, then) = (write(&first[3..4]) + "{\"seq\":5,", Node::hold(then));
            let before = signed.clone() + &provisional;
            // Nothing is cut that could not be kept.
            kept.0.write(&aside, b"another", 0o600);
            let told = kept.export(&before, &then);
            assert_eq!(told, "rewritten at 4 after 3, not kept");
            assert_eq!(kept.read(), (before.clone(), "another".to_owned()));
            // Nor kept in part: a file that cannot be read fails the copy.
            let told = kept.export_amid(&before, &then, |copy| {
                copy.file = File::options().append(true).open(copy.path).ok();
                let _ = copy.file.as_ref().map(File::lock);
            });
            assert_eq!(told, "rewritten at 4 after 3, not kept");
            assert!(!kept.0.0.join(&aside).exists() && kept.read().0 == before);
            assert_eq!(kept.export(&before, &then), told.replace("not ", ""));
            assert_eq!(kept.read(), (signed.clone(), provisional));
        }
    }

    #[test]
    fn a_head_that_is_refused_leaves_the_copy_as_it_was() {
        let kept = Kept(Scratch::make());
        let (truth, signed) = (link(&TRUTH), kept.sign(3));
        let held = signed.clone() + &write(&truth[3..4]);
        let refuse = |before: &str, node: &Node, expected: &str| {
            assert_eq!(kept.export(before, node), expected);
            assert_eq!(kept.read(), (before.to_owned(), String::new()));
        };
        let short = Node::hold(&truth[..2]);
        refuse(&signed, &short, "shrunk at 3 after 3");
        refuse(&held, &short, "shrunk at 3 after 3");
        let rewritten = Node::hold(&link(&["realm.created", "lie", "c", "d"]));
        refuse(&signed, &rewritten, "rewritten at 3 after 3");
        let mut node = Node::hold(&truth);
        node.head.key["d"] = "a".repeat(8 * 1024).into();
        refuse(&held, &node, "unreadable at 4 after 3");
        node.head.key = json!({ "kty": "EC", "crv": "P-256", "x": "of", "y": "another" });
        refuse(&held, &node, "signature at 4 after 3");
        let turned = Node::claim(&truth, "other", "".into());
        refuse(&held, &turned, "key_not_named at 4 after 3");
        for (events, claim) in [(&truth[..], "realm_id"), (&truth[..2], "tenant_id")] {
            let other = Node::claim(events, claim, "s".into());
            let another = "--to: this file is the copy of another realm";
            refuse(&held, &other, another);
        }
        let stale = "the node signed its head more than ten minutes away from the time here";
        for iat in [NOW - 600, NOW + 601] {
            refuse(&held, &Node::claim(&truth, "iat", iat.into()), stale);
        }
        // Events that follow the head are left for the next export.
        let mut early = Node::claim(&truth[..4], "iat", (NOW - 599).into());
        early.events.push(truth[4].clone());
        assert_eq!(kept.export(&signed, &early), "4 events, 1 added");
        assert!(kept.read().0.starts_with(&held));
        early.head = Node::hold(&truth[..3]).head;
        assert_eq!(kept.export(&held, &early), "rewritten at 4 after 3, kept");
    }

    #[test]
    fn a_page_that_does_not_lead_to_the_head_is_refused_and_not_written() {
        let kept = Kept(Scratch::make());
        let (truth, signed) = (link(&TRUTH), kept.sign(1));
        let mut twice = truth.clone();
        twice[2] = truth[1].clone();
        let other = link(&["realm.created", "b", "c", "d", "lie"]);
        for (events, head, expected, written) in [
            (&twice[..], &truth, "gap at 2 after 1", 1..2),
            (&truth[..4], &truth, "gap at 5 after 1", 1..4),
            (&truth, &other, "head_mismatch at 5 after 1", 1..4),
        ] {
            let mut node = Node::hold(head);
            (node.most, node.events) = (2, events.to_vec());
            assert_eq!(kept.export(&signed, &node), expected);
            assert_eq!(kept.read().0, signed.clone() + &write(&truth[written]));
        }
        let mut endless = Node::claim(&truth, "seq", i64::MAX.into());
        assert_eq!(kept.export(&signed, &endless), "gap at 6 after 1");
        endless.calls = 1;
        assert_eq!(kept.export(&signed, &endless), "unreadable at 2 after 1");
        assert_eq!(kept.read().0, signed);
        let edge = MOST_LINE_BYTES + 1 - write(&link(&["realm.created", ""])[1..]).len();
        for (more, told) in [(0, "2 events, 1 added"), (1, "unreadable at 2 after 1")] {
            let long = Node::hold(&link(&["realm.created", &"a".repeat(edge + more)]));
            assert_eq!(kept.export(&signed, &long), told);
        }
        let reborn = Node::hold(&link(&["b"]));
        assert_eq!(kept.export("", &reborn), "not_from_birth at 1 after 0");
        assert_eq!(kept.read().0, "");
    }

    /// The format of a copy, then its heads: `1` or `2` for how many times each
    /// was signed, and `k` for one signed twice whose second key is written.
    fn list_heads(copy: &str) -> String {
        let heads = copy.lines().filter(|line| line.starts_with("{\"head"));
        let list = |line: &str| match ["\"pq_head\"", "\"pq_key\""].map(|name| line.contains(name))
        {
            [true, true] => 'k',
            [true, false] => '2',
            [false, _] => '1',
        };
        format!("{}: {}", &copy[20..21], heads.map(list).collect::<String>())
    }

    #[test]
    fn a_copy_keeps_both_signatures_from_its_first_head_on_and_a_key_when_it_changes() {
        let kept = Kept(Scratch::make());
        let truth = link(&TRUTH);
        let twice = |events: usize, rank: usize| Node::hold_twice(&truth[..events], rank);
        let once = |events: usize| Node::hold(&truth[..events]);
        // One node of two does not sign twice, then the key is turned over.
        let nodes = [
            twice(1, 0),
            twice(2, 0),
            once(3),
            twice(4, 0),
            twice(5, 0),
            twice(5, 1),
        ];
        let copy = kept.export_all(&nodes);
        assert_eq!(list_heads(&copy), "2: k21k2k");
        let mut read = CopyReader::open(copy.as_bytes()).expect("a copy");
        let (first, second) = (&[KID.to_owned()], &[nodes[5].name_second_key()]);
        let named = NamedKeys { first, second };
        let signer = WeakSigner::default();
        let read = verify_copy(&mut read, None, named, &WeakDigester, &signer);
        assert!(
            matches!(read, Ok((ChronicleVerdict::Holds(_), 0))),
            "{read:?}"
        );

        // Stopped anywhere, it goes on to the same copy.
        let start = kept.export_all(&nodes[..2]);
        kept.export(&start, &nodes[4]);
        let (whole, _) = kept.read();
        for cut in (start.len()..whole.len()).step_by(97) {
            let told = kept.export(&whole[..cut], &nodes[4]);
            assert!(
                kept.read() == (whole.clone(), String::new()),
                "{cut}: {told}"
            );
        }
        // The first head decides, unless the first line says one or the other.
        let single = kept.export_all(&[once(1), twice(5, 0)]);
        assert_eq!(list_heads(&single), "1: 11");
        for (begun, node, expected) in [
            (&copy[..20], once(1), "1: 1"),
            (&copy[..21], once(1), "2: 1"),
            (&single[..21], twice(1, 0), "1: 1"),
        ] {
            kept.export(begun, &node);
            assert_eq!(list_heads(&kept.read().0), expected);
        }
    }

    #[test]
    fn a_second_signature_that_was_asked_for_or_does_not_hold_stops_an_export() {
        let kept = Kept(Scratch::make());
        let truth = link(&TRUTH);
        let [twice, other] = [0, 1].map(|rank| Node::hold_twice(&truth, rank));
        let start = kept.export_all(&[1, 3].map(|end| Node::hold_twice(&truth[..end], 0)));
        let named = [twice.name_second_key()];
        let export = |before: &str, node: &Node, second: &[String], signer: &WeakSigner| {
            let told = kept.export_under(before, node, second, signer, |_| ());
            let left = kept.read() == (before.to_owned(), String::new());
            assert_eq!(left, !told.ends_with(" added"), "{told}");
            told
        };
        let checking = WeakSigner::default();
        let ask = |before: &str, node: &Node| export(before, node, &named, &checking);
        let once = Node::hold(&truth);
        assert_eq!(ask(&start, &twice), "5 events, 2 added");
        assert_eq!(ask(&start, &once), "pq_signature_missing at 3 after 3");
        assert_eq!(ask(&start, &other), "pq_key_not_named at 3 after 3");
        // Refused as the file is opened: no secret was sent.
        let single = kept.sign(3);
        for before in [&single[..], &single[..21]] {
            let told = kept.export_under(before, &twice, &named, &checking, |_| panic!("opened"));
            assert_eq!(told, CopyError::KeepsOne.to_string());
        }

        // Asked for or not, one that is there holds: that of the node, and that
        // of the last head, under the key above it or the one of the node.
        let tell = |before: &str, node: &Node| export(before, node, &[], &checking);
        let at = start.rfind(",\"pq_head\"").expect("a second signature");
        let removed = start[..at].to_owned() + "}\n";
        let damaged = start[..at + 21].to_owned() + "A" + &start[at + 22..];
        for node in [&twice, &other, &once] {
            assert_eq!(tell(&start, node), "5 events, 2 added");
            assert_eq!(tell(&removed, node), "pq_signature_missing at 3 after 3");
            assert_eq!(tell(&damaged, node), "pq_signature at 3 after 3");
        }
        let mut changed = other.clone();
        let head = changed.twice.as_mut().expect("a head");
        head.pq_key.as_mut().expect("a key")["more"] = "a".repeat(16 * 1024).into();
        assert_eq!(tell(&start, &changed), "unreadable at 3 after 3");
        changed.twice.as_mut().expect("a head").pq_key =
            twice.twice.clone().and_then(|head| head.pq_key);
        assert_eq!(tell(&start, &changed), "pq_signature at 3 after 3");

        let lacking = WeakSigner::without_heads();
        let unchecked = CopyError::Unchecked;
        for (before, node) in [("", &twice), (&start, &twice), (&start, &once)] {
            assert_eq!(export(before, node, &[], &lacking), unchecked.to_string());
        }
        assert_eq!(export(&single, &twice, &[], &lacking), "5 events, 2 added");
        assert_eq!(unchecked.exit_status(), 6);
    }

    #[test]
    fn a_file_that_is_no_export_is_not_touched() {
        let kept = Kept(Scratch::make());
        let copy = kept.sign(5);
        let header = copy.lines().next().expect("a first line");
        for stranger in [
            "c2VjcmV0",
            "notes\nmore",
            "\n",
            &header.replace(":1,", ":3,"),
            &(header.replace(":1,", ":3,") + "\n"),
            &header.replace("\"r\"", "\"s\""),
            &format!("{header}{header}"),
            &format!("{header}{}", " ".repeat(8 * 1024)),
        ] {
            let told = kept.export(stranger, &Node::hold(&link(&TRUTH)));
            assert!(told.contains("is not an export"), "{stranger}: {told}");
            assert_eq!(kept.read().0, stranger);
        }
        // Nor is one that another program changed since it was opened.
        let told = kept.export_amid(&copy, &Node::hold(&link(&TRUTH)), |copy| {
            fs::write(copy.path, "notes").expect("a file");
        });
        assert!(told.ends_with("another program writes to it"), "{told}");
        assert_eq!(kept.read().0, "notes");
    }

    #[test]
    fn what_a_copy_holds_after_its_last_head_is_read_again_and_cut_at_a_damaged_line() {
        let kept = Kept(Scratch::make());
        // Longer than what is read at once, and than a head.
        let truth = link(&["realm.created", "b", &"c".repeat(9000), "d", "e"]);
        let (node, signed) = (Node::hold(&truth), kept.sign(1));
        let more = write(&truth[1..4]);
        let whole = signed.clone() + &more;
        for cut in [signed.len() + 9000, whole.len()] {
            let told = kept.export(&whole[..cut], &node);
            assert!(kept.read().0.starts_with(&whole), "{told}");
        }
        let damaged = whole.replacen("ccc", "ccd", 1);
        let told = kept.export(&damaged, &Node::claim(&truth, "realm_id", "s".into()));
        assert_eq!(told, "--to: this file is the copy of another realm");
        assert_eq!(kept.read(), (damaged.clone(), String::new()));
        // The events before the damaged line stay, those that a damaged head
        // covered too: they are what the chain is compared with.
        let sound = signed.len() + write(&truth[1..2]).len();
        let twice = kept.sign(3);
        let at = twice.rfind("{\"head\"").expect("a head");
        let unread = twice[..at].to_owned() + "~" + &twice[at + 1..];
        let lie = Node::hold(&link(&["realm.created", "b", "lie", "d"]));
        for (file, node, at, rank) in [(&damaged, &node, sound, 3), (&unread, &lie, at, 4)] {
            let told = kept.export(file, node);
            assert!(told.contains(&format!("file, at rank {rank}: ")), "{told}");
            let (left, beside) = kept.read();
            assert_eq!((&*left, &*beside), file.split_at(at));
        }
        let told = kept.export(&unread[..at], &lie);
        assert_eq!(told, "rewritten at 3 after 1, kept");
        // The head it starts from is judged by itself.
        let borrowed = signed.replace("\"y\":\"", "\"y\":\"of another key");
        assert_eq!(kept.export(&borrowed, &node), "signature at 0 after 0");
        assert_eq!(kept.read().0, borrowed);
    }
}
