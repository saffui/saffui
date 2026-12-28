//! A copy of an audit chain as it is kept: one JSON object a line. The first
//! says whose chain it is, the others are events and signed heads, as the
//! administration API answers them.

use std::io::{self, BufRead, Read as _};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// The most bytes a line holds, its end left out: far more than the largest
/// event saffui writes.
pub const MOST_LINE_BYTES: usize = 4 * 1024 * 1024;

/// The most bytes the line of a head holds, then that of one signed twice: a
/// key is any JSON, which takes far more memory than its text.
pub const MOST_HEAD_BYTES: [usize; 2] = [8 * 1024, 16 * 1024];

/// The format whose heads hold one signature, and the one whose may hold two.
const FORMAT_VERSIONS: [u64; 2] = [1, 2];

/// Whose chain a copy says it holds. Nothing signs it: each event and each
/// head names the same two, and they are compared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyHeader {
    #[serde(rename = "saffui_chronicle")]
    version: u64,
    pub tenant_id: String,
    pub realm_id: String,
}

impl CopyHeader {
    pub(super) fn name_realm(tenant_id: String, realm_id: String) -> Self {
        Self {
            version: FORMAT_VERSIONS[0],
            tenant_id,
            realm_id,
        }
    }

    /// The same, for a copy that may keep both signatures of a head.
    #[must_use]
    pub fn keeping_both(self) -> Self {
        let version = FORMAT_VERSIONS[1];
        Self { version, ..self }
    }

    #[must_use]
    pub fn keeps_both(&self) -> bool {
        self.version == FORMAT_VERSIONS[1]
    }

    /// Whether both are of one realm, whatever their formats.
    pub(super) fn is_of_realm(&self, other: &Self) -> bool {
        (&self.tenant_id, &self.realm_id) == (&other.tenant_id, &other.realm_id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopiedEvent {
    pub seq: i64,
    /// In base64url.
    pub hash: String,
    /// The very text that was hashed.
    pub envelope: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopiedHead {
    /// The compact JWS.
    pub head: String,
    /// The public key it says it was signed with: a word of the file.
    pub key: Value,
    /// The same claims, signed a second time.
    #[serde(default, deserialize_with = "read_some")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_head: Option<String>,
    /// The key of `pq_head`, or none where it is the last one written before.
    #[serde(default, deserialize_with = "read_some")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_key: Option<Value>,
}

/// Reads a member that is there: `null` is no way to leave it out.
fn read_some<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    member: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(member).map(Some)
}

/// What a line of a copy is, after the first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Event(CopiedEvent),
    Head(CopiedHead),
    /// Longer than [`MOST_LINE_BYTES`].
    TooLong,
    /// Neither an event nor a head this version reads.
    Unreadable,
    /// The last of the file, without its end: its writing was stopped, maybe
    /// after a whole event.
    Cut(Option<CopiedEvent>),
}

#[derive(Debug, thiserror::Error)]
pub enum CopyFailure {
    #[error("the file cannot be read: {0}")]
    Read(#[from] io::Error),
    #[error("the file is not a copy of an audit chain that this version reads")]
    NotACopy,
    #[error("the kept file is a copy of the chain of another realm")]
    AnotherRealm,
    #[error("the kept file holds a line that is neither an event nor a signed head")]
    KeptUnreadable,
    #[error("the cryptographic library here checks no second signature: this is no verdict")]
    Unchecked,
}

/// Reads a copy one line at a time, whatever its size.
pub struct CopyReader<R> {
    source: R,
    /// The one line held, and the place of every other.
    line: Vec<u8>,
    header: CopyHeader,
    /// Whether the end of the file was read: it stays there, even if it grows.
    ended: bool,
}

impl<R: BufRead> CopyReader<R> {
    /// Reads the first line of a copy.
    ///
    /// # Errors
    ///
    /// Returns [`CopyFailure::NotACopy`] when it is not whole, or not the
    /// header this version reads, or the failure to read.
    pub fn open(mut source: R) -> Result<Self, CopyFailure> {
        let mut line = Vec::new();
        let header = match read_line(&mut source, &mut line)? {
            Line::Whole(text) => read_object::<CopyHeader>(text),
            Line::TooLong | Line::Cut(_) | Line::End => None,
        }
        .filter(|header| FORMAT_VERSIONS.contains(&header.version))
        .ok_or(CopyFailure::NotACopy)?;
        Ok(Self {
            source,
            line,
            header,
            ended: false,
        })
    }

    #[must_use]
    pub fn header(&self) -> &CopyHeader {
        &self.header
    }

    /// How many bytes the last line that was read takes, its end included.
    #[must_use]
    pub fn last_line_bytes(&self) -> u64 {
        self.line.len() as u64
    }

    /// Reads the next line, or nothing at the end of the file.
    ///
    /// # Errors
    ///
    /// Returns the failure to read.
    pub fn read_record(&mut self) -> io::Result<Option<Record>> {
        if self.ended {
            return Ok(None);
        }
        let line = read_line(&mut self.source, &mut self.line)?;
        self.ended = matches!(line, Line::Cut(_) | Line::End);
        Ok(match line {
            Line::Whole(text) => Some(read_whole(text, self.header.keeps_both())),
            Line::TooLong => Some(Record::TooLong),
            Line::Cut(text) => Some(Record::Cut(read_object(text))),
            Line::End => None,
        })
    }
}

enum Line<'a> {
    Whole(&'a [u8]),
    TooLong,
    Cut(&'a [u8]),
    End,
}

fn read_line<'a>(source: &mut impl BufRead, line: &'a mut Vec<u8>) -> io::Result<Line<'a>> {
    line.clear();
    // One byte more than a line holds, for its end.
    source
        .take(MOST_LINE_BYTES as u64 + 1)
        .read_until(b'\n', line)?;
    Ok(match line.strip_suffix(b"\n") {
        Some(text) => Line::Whole(text),
        None if line.is_empty() => Line::End,
        None if line.len() > MOST_LINE_BYTES => Line::TooLong,
        None => Line::Cut(line),
    })
}

fn read_whole(text: &[u8], keeps_both: bool) -> Record {
    let is_kept = |head: &CopiedHead| match (&head.pq_head, &head.pq_key) {
        (None, None) => true,
        (Some(_), _) => keeps_both,
        (None, Some(_)) => false,
    };
    if let Some(event) = read_object(text) {
        Record::Event(event)
    } else if text.len() <= MOST_HEAD_BYTES[usize::from(keeps_both)]
        && let Some(head) = read_object(text).filter(is_kept)
    {
        Record::Head(head)
    } else {
        Record::Unreadable
    }
}

/// Reads an object that holds the members of `T`. A list that holds them in
/// order would do for `serde`: it is refused.
pub(super) fn read_object<T: DeserializeOwned>(text: &[u8]) -> Option<T> {
    text.starts_with(b"{")
        .then(|| serde_json::from_slice(text).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{CopyFailure, CopyReader, MOST_LINE_BYTES, Record};

    const HEADER: &str = r#"{"saffui_chronicle":1,"tenant_id":"t","realm_id":"r"}"#;

    /// The one line after the header, and whatever follows it.
    fn read_line_after_header(line: &[u8]) -> Option<Record> {
        read_line_after(HEADER, line)
    }

    fn read_line_after(header: &str, line: &[u8]) -> Option<Record> {
        let file = [header.as_bytes(), b"\n", line].concat();
        let mut copy = CopyReader::open(file.as_slice()).expect("a copy");
        let read = copy.read_record().expect("memory reads");
        let after = copy.read_record().expect("memory reads");
        assert_eq!(after, None, "one line was given");
        read
    }

    #[test]
    fn a_file_that_does_not_begin_as_a_copy_is_not_one() {
        let others = [
            String::new(),
            "\n".to_owned(),
            HEADER.to_owned(),
            format!("{HEADER}{HEADER}\n"),
            format!("\n{HEADER}\n"),
            HEADER.replace(":1,", ":0,") + "\n",
            HEADER.replace(":1,", ":3,") + "\n",
            HEADER.replace(":1,", ":\"1\",") + "\n",
            HEADER.replace(r#","realm_id":"r""#, "") + "\n",
            HEADER.replace('}', r#","name":"acme"}"#) + "\n",
            HEADER.replace('}', r#","realm_id":"r"}"#) + "\n",
            "[1,\"t\",\"r\"]\n".to_owned(),
            "secret".to_owned(),
            " ".repeat(MOST_LINE_BYTES + 1) + HEADER + "\n",
        ];
        for other in others {
            let refused = CopyReader::open(other.as_bytes()).err();
            assert!(
                matches!(refused, Some(CopyFailure::NotACopy)),
                "{:?}",
                &other[..other.len().min(80)]
            );
        }
        let whole = format!("{HEADER}\n");
        let copy = CopyReader::open(whole.as_bytes()).expect("a copy");
        assert_eq!(copy.header().tenant_id, "t");
        assert_eq!(copy.header().realm_id, "r");
    }

    #[test]
    fn a_line_is_an_event_or_a_head_and_nothing_else_is_passed_over() {
        let event = r#"{"seq":1,"hash":"aa","envelope":"{}"}"#;
        let head = r#"{"head":"a.b.c","key":{"kty":"EC"}}"#;
        let read = |line: &str| read_line_after_header(format!("{line}\n").as_bytes());
        assert!(matches!(read(event), Some(Record::Event(_))));
        assert!(matches!(read(head), Some(Record::Head(_))));

        for line in [
            "",
            " ",
            "{}",
            "null",
            HEADER,
            r#"[1,"aa","{}"]"#,
            r#"["a.b.c",{}]"#,
            r#"{"seq":1,"hash":"aa","envelope":{}}"#,
            r#"{"seq":1.0,"hash":"aa","envelope":"{}"}"#,
            r#"{"seq":1,"seq":1,"hash":"aa","envelope":"{}"}"#,
            &event.replace(r#""seq""#, r#""ts":1,"seq""#),
            &head.replace("}}", r#"},"iat":1}"#),
            &format!("{event}{event}"),
            &format!("{event}{head}"),
        ] {
            assert_eq!(read(line), Some(Record::Unreadable), "{line}");
        }
        assert_eq!(
            read_line_after_header(b"{\"seq\":1,\"hash\":\"aa\",\"envelope\":\"\xff\"}\n"),
            Some(Record::Unreadable),
        );
        // Without its end, an event is told all the same.
        let cut = read_line_after_header(event.as_bytes());
        assert!(matches!(cut, Some(Record::Cut(Some(_)))), "{cut:?}");
        assert_eq!(read_line_after_header(b""), None);
    }

    #[test]
    fn a_second_signature_is_read_in_format_2_alone_and_with_or_without_its_key() {
        let format_2 = HEADER.replace(":1,", ":2,");
        let read = |header: &str, more: &str| {
            let line = format!(r#"{{"head":"a.b.c","key":{{}}{more}}}"#) + "\n";
            read_line_after(header, line.as_bytes())
        };
        for (more, kept) in [
            ("", true),
            (r#","pq_head":"d.e.f","pq_key":{}"#, true),
            (r#","pq_head":"d.e.f""#, true),
            (r#","pq_key":{}"#, false),
            (r#","pq_head":null"#, false),
            (r#","pq_head":"d.e.f","pq_kid":"k""#, false),
        ] {
            let told = read(&format_2, more);
            assert_eq!(matches!(told, Some(Record::Head(_))), kept, "{more}");
            let told = read(HEADER, more);
            assert_eq!(matches!(told, Some(Record::Head(_))), more.is_empty());
        }
    }

    #[test]
    fn a_line_past_the_bound_is_told_apart_and_one_at_the_bound_is_read() {
        let mut line = vec![b' '; MOST_LINE_BYTES];
        assert_eq!(read_line_after_header(&line), Some(Record::Cut(None)));
        line.push(b'\n');
        assert_eq!(read_line_after_header(&line), Some(Record::Unreadable));
        *line.last_mut().expect("its end") = b' ';
        assert_eq!(read_line_after_header(&line), Some(Record::TooLong));

        // A head has a bound of its own, and an event does not share it.
        let read = |line: &str, bytes: usize| {
            read_line_after_header(format!("{line:bytes$}\n").as_bytes())
        };
        let head = r#"{"head":"a.b.c","key":{}}"#;
        assert!(matches!(read(head, 8 * 1024), Some(Record::Head(_))));
        assert_eq!(read(head, 8 * 1024 + 1), Some(Record::Unreadable));
        let read_twice = |bytes: usize| {
            let line = r#"{"head":"a.b.c","key":{},"pq_head":"d.e.f","pq_key":{}}"#;
            let line = format!("{line:bytes$}\n");
            read_line_after(&HEADER.replace(":1,", ":2,"), line.as_bytes())
        };
        assert!(matches!(read_twice(16_384), Some(Record::Head(_))));
        assert_eq!(read_twice(16_385), Some(Record::Unreadable));
        let event = r#"{"seq":1,"hash":"aa","envelope":"{}"}"#;
        let read = read(event, 8 * 1024 + 1);
        assert!(matches!(read, Some(Record::Event(_))));
    }

    /// A file that grows each time its end is read.
    struct Growing(Vec<&'static [u8]>);

    impl io::Read for Growing {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let Some(text) = self.0.pop() else {
                return Ok(0);
            };
            buffer[..text.len()].copy_from_slice(text);
            Ok(text.len())
        }
    }

    #[test]
    fn nothing_is_read_past_the_end_even_if_more_is_written_meanwhile() {
        let header: &[u8] = b"{\"saffui_chronicle\":1,\"tenant_id\":\"t\",\"realm_id\":\"r\"}\n";
        let more: &[u8] = b"\"hash\":\"aa\",\"envelope\":\"{}\"}\n";
        let cut = Some(Record::Cut(None));
        for (parts, last) in [
            (vec![more, b"", br#"{"seq":1,"#, header], cut),
            (vec![more, b"", header], None),
        ] {
            let file = io::BufReader::new(Growing(parts));
            let mut copy = CopyReader::open(file).expect("a copy");
            assert_eq!(copy.read_record().expect("a read"), last);
            assert_eq!(copy.read_record().expect("a read"), None);
        }
    }
}
