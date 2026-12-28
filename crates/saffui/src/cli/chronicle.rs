//! `saffui chronicle verify`: check a copy of the audit chain of a realm,
//! with no database, no network and no setting of saffui.

use std::fmt::Write as _;
use std::fs::{File, TryLockError};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Args, Subcommand};
use saffui_core::chronicle::record::{CopyFailure, CopyHeader, CopyReader};
use saffui_core::chronicle::walk::{ChronicleVerdict, NamedHead, NamedKeys, verify_copy};
use saffui_core::instant::write_instant;

use crate::cli::export::{self, ExportOptions};
use crate::cli::output::neutralize;
use crate::wiring::{WiringError, wire_verification};

#[derive(Args)]
pub(crate) struct ChronicleCommand {
    #[command(subcommand)]
    action: ChronicleAction,
}

#[derive(Subcommand)]
enum ChronicleAction {
    /// Copy the audit chain of a realm to a file that grows.
    Export(ExportOptions),
    /// Verify a copy of an audit chain, offline.
    Verify(VerifyOptions),
}

#[derive(Args)]
#[command(
    after_help = "holds: a node signed this history. It does not say that it signed no other.\n\
    unfinished: what follows the last signed head is not covered by one.\n\
    broken: the file is not what a node signed, is not under a key you named, or lacks an event of KEPT.\n\
    compared: how many events of KEPT are in the file. Under holds, 0 proves nothing.\n\
    pq_key_not_named: the last head is signed twice, and you named no second key.\n\
    Exit codes: 0 holds, 1 unfinished, not read to its end, or a cryptographic library that does not serve, 2 an option written wrong, or a file that is absent, held by another command or not a copy of the chain, 4 broken, 6 a second signature that the library here does not check."
)]
struct VerifyOptions {
    /// The copy to verify.
    file: PathBuf,
    /// The kid of a key that may have signed the end of the file, noted
    /// elsewhere than in it. Repeat it for each one.
    #[arg(long = "key", value_name = "KID", required = true)]
    #[arg(allow_hyphen_values = true, value_parser = read_key_id)]
    keys: Vec<String>,
    /// The same for a key of the second signature of the end of the file, which
    /// then has to have one. The answer that made that key says its kid.
    #[arg(long = "pq-key", value_name = "KID")]
    #[arg(allow_hyphen_values = true, value_parser = read_key_id)]
    pq_keys: Vec<String>,
    /// An older copy: also check that the file holds each of its events.
    #[arg(long, value_name = "KEPT")]
    continues: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
enum VerifyError {
    #[error("{}: {}", neutralize(&.0.to_string_lossy()), .1)]
    Unopened(PathBuf, io::Error),
    #[error("{}: another command holds this file", neutralize(&.0.to_string_lossy()))]
    Held(PathBuf),
    #[error("{}: {}", neutralize(&.0.to_string_lossy()), .1)]
    Unreadable(PathBuf, CopyFailure),
    #[error(transparent)]
    Copy(#[from] CopyFailure),
    #[error(transparent)]
    Wiring(#[from] WiringError),
}

impl VerifyError {
    /// The exit code: 1 for what may read another time, 2 for what was not
    /// a copy to verify, 6 for one another library may.
    fn exit_status(&self) -> u8 {
        match self {
            Self::Wiring(_)
            | Self::Unreadable(_, CopyFailure::Read(_))
            | Self::Copy(CopyFailure::Read(_)) => 1,
            Self::Copy(CopyFailure::Unchecked) => 6,
            Self::Unopened(..) | Self::Held(_) | Self::Unreadable(..) | Self::Copy(_) => 2,
        }
    }
}

/// Runs `chronicle` to its end and returns the exit code of the process.
pub(crate) fn run_command(command: &ChronicleCommand) -> ExitCode {
    let options = match &command.action {
        ChronicleAction::Export(options) => return export::run_command(options),
        ChronicleAction::Verify(options) => options,
    };
    let (header, verdict, compared) = match verify_file(options) {
        Ok(read) => read,
        Err(error) => {
            let _ = writeln!(io::stderr(), "error: {error}");
            return ExitCode::from(error.exit_status());
        }
    };
    let told = io::stdout().write_all(tell_verdict(&header, &verdict, compared).as_bytes());
    match verdict {
        ChronicleVerdict::Holds(_) if told.is_ok() => ExitCode::SUCCESS,
        ChronicleVerdict::Holds(_) | ChronicleVerdict::Unfinished { .. } => ExitCode::FAILURE,
        ChronicleVerdict::Broken(found) => {
            let (rank, reason) = (found.at_seq, found.reason);
            let _ = writeln!(io::stderr(), "error: at rank {rank}: {reason}");
            ExitCode::from(4)
        }
    }
}

/// The verdict, and with a kept copy how many of its events the file holds.
fn verify_file(
    options: &VerifyOptions,
) -> Result<(CopyHeader, ChronicleVerdict, Option<i64>), VerifyError> {
    let mut copy = open_copy(&options.file)?;
    let mut kept = options.continues.as_deref().map(open_copy).transpose()?;
    let (digester, signer) = wire_verification()?;
    let named = NamedKeys {
        first: &options.keys,
        second: &options.pq_keys,
    };
    let (verdict, compared) = verify_copy(&mut copy, kept.as_mut(), named, &digester, &signer)?;
    Ok((copy.header().clone(), verdict, kept.map(|_| compared)))
}

/// Opens a copy under a shared lock, kept as long as it is read.
fn open_copy(path: &Path) -> Result<CopyReader<BufReader<File>>, VerifyError> {
    let file = File::open(path).map_err(|error| VerifyError::Unopened(path.to_owned(), error))?;
    match file.try_lock_shared() {
        Err(TryLockError::WouldBlock) => return Err(VerifyError::Held(path.to_owned())),
        // A file system that has no locks is read all the same.
        Ok(()) | Err(TryLockError::Error(_)) => {}
    }
    CopyReader::open(BufReader::new(file))
        .map_err(|failure| VerifyError::Unreadable(path.to_owned(), failure))
}

/// A `kid` as saffui makes them: 32 bytes in base64url.
pub(crate) fn read_key_id(text: &str) -> Result<String, &'static str> {
    match URL_SAFE_NO_PAD.decode(text) {
        Ok(thumbprint) if thumbprint.len() == 32 => Ok(text.to_owned()),
        Ok(_) | Err(_) => Err("not the kid of a key of saffui"),
    }
}

/// The pair that tells the second key of a head, which says whether it was named.
pub(crate) fn list_second_key(head: &NamedHead) -> Option<(&'static str, &str)> {
    let key = head.second_key.as_ref()?;
    let name = if key.named {
        "pq_kid"
    } else {
        "pq_key_not_named"
    };
    Some((name, &key.key_id))
}

/// One pair a line. What comes from the file is escaped: it adds no line.
fn tell_verdict(header: &CopyHeader, verdict: &ChronicleVerdict, compared: Option<i64>) -> String {
    let mut told = String::new();
    let mut tell = |name: &str, value: &str| {
        let _ = writeln!(told, "{name} {}", neutralize(value));
    };
    let mut tell_walked = |verdict: &str, events: i64, signed: Option<&NamedHead>| {
        tell("verdict", verdict);
        tell("tenant_id", &header.tenant_id);
        tell("realm_id", &header.realm_id);
        tell("events", &events.to_string());
        let signed_to = signed.map_or(0, |head| head.seq);
        tell("signed_to", &signed_to.to_string());
        if let Some(head) = signed {
            tell("kid", &head.key_id);
            tell("signed_at", &write_instant(head.signed_at));
            if let Some((name, key_id)) = list_second_key(head) {
                tell(name, key_id);
            }
        }
    };
    match verdict {
        ChronicleVerdict::Holds(head) => tell_walked("holds", head.seq, Some(head)),
        ChronicleVerdict::Unfinished { events, signed } => {
            tell_walked("unfinished", *events, signed.as_ref());
        }
        ChronicleVerdict::Broken(found) => {
            tell("verdict", "broken");
            tell("reason", found.reason.name());
            tell("at_seq", &found.at_seq.to_string());
            tell("signed_to", &found.signed_to.to_string());
            if let Some((name, key_id)) = found.reason.unnamed_key() {
                tell(name, key_id);
            }
        }
    }
    if let Some(compared) = compared {
        tell("compared", &compared.to_string());
    }
    told
}

#[cfg(test)]
mod tests {
    use super::{CopyFailure, VerifyError};

    #[test]
    fn a_copy_that_the_library_cannot_check_ends_as_no_verdict_does() {
        let unchecked = VerifyError::Copy(CopyFailure::Unchecked);
        assert_eq!(unchecked.exit_status(), 6);
    }
}
