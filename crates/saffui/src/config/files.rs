//! A file a setting names is judged on what is open, never on its name: the
//! name is resolved once, the path it leads to opened without following a
//! link, waiting on a pipe or taking a terminal, and what is read comes from
//! the descriptor that was judged. A refusal names a path only once that
//! descriptor exists, with its controls escaped.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Read;
use std::mem;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use pgcore::connect::Authorities;
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use rustix::process::geteuid;
use zeroize::Zeroizing;

use crate::cli::output::neutralize;

pub(crate) const KEY_LOG: &str = "SSLKEYLOGFILE";
pub(crate) const CERTIFICATE_FILE: &str = "SSL_CERT_FILE";
pub(crate) const CERTIFICATE_FOLDERS: &str = "SSL_CERT_DIR";

/// What a file is, as its descriptor tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Folder,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    Root,
    /// The effective user of this process.
    User,
    Stranger,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FileFacts {
    pub(crate) kind: Kind,
    pub(crate) owner: Owner,
    pub(crate) mode: Mode,
    pub(crate) size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    File,
    Folder,
    FileOrFolder,
}

/// What a file must be to be read, or a folder to be read from.
#[derive(Debug)]
pub(crate) struct FileRule {
    expected: Expected,
    /// The bits of the mode that refuse it.
    forbidden: Mode,
    most_bytes: u64,
}

/// A secret: its owner alone reads it.
pub(crate) const SECRET: FileRule = FileRule {
    expected: Expected::File,
    forbidden: Mode::from_bits_retain(0o077),
    most_bytes: 64 * 1024,
};
/// What is kept and grows without a bound: its owner alone reads it.
const KEPT: FileRule = FileRule {
    most_bytes: u64::MAX,
    ..SECRET
};
/// Authorities: whoever may write one vouches for any server.
pub(crate) const CERTIFICATES: FileRule = FileRule {
    expected: Expected::File,
    forbidden: Mode::from_bits_retain(0o022),
    most_bytes: 1024 * 1024,
};
/// The public keys of a client: whoever may write them proves it.
pub(crate) const PUBLIC_KEYS: FileRule = FileRule {
    expected: Expected::File,
    forbidden: Mode::from_bits_retain(0o022),
    most_bytes: 64 * 1024,
};
/// What configures the cryptographic library.
pub(crate) const LIBRARY_SETTINGS: FileRule = FileRule {
    expected: Expected::File,
    forbidden: Mode::from_bits_retain(0o022),
    most_bytes: 256 * 1024,
};
const FOLDER: FileRule = FileRule {
    expected: Expected::Folder,
    forbidden: Mode::from_bits_retain(0o022),
    most_bytes: u64::MAX,
};
const ENTRY: FileRule = FileRule {
    expected: Expected::FileOrFolder,
    forbidden: Mode::from_bits_retain(0o022),
    most_bytes: u64::MAX,
};

/// What is wrong with a file that is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Flaw {
    #[error("is no ordinary file")]
    NotAFile,
    #[error("is no folder")]
    NotAFolder,
    #[error("is neither an ordinary file nor a folder")]
    NeitherFileNorFolder,
    #[error("belongs to neither root nor the user this process runs as")]
    Stranger,
    #[error("may be written by others than its owner")]
    Writable,
    #[error("is readable by others than its owner")]
    Readable,
    #[error("is larger than {0} bytes")]
    TooLarge(u64),
    #[error("cannot be read")]
    Unread,
    #[error("is not text")]
    NotText,
    #[error("holds an entry that cannot be read")]
    EntryUnread,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FileRefusal {
    /// Nothing is open: what was written is not repeated, since `file://$KEY`
    /// names no file and a key in base64 may start with `/`.
    #[error("the {0} it names cannot be read")]
    Unreadable(&'static str),
    #[error("{told} {flaw}")]
    Judged { told: String, flaw: Flaw },
}

/// Judges a file on what its descriptor tells.
///
/// # Errors
///
/// Returns the first flaw the rule finds.
pub(crate) fn judge_file(facts: &FileFacts, rule: &FileRule) -> Result<(), Flaw> {
    let (fits, flaw) = match rule.expected {
        Expected::File => (facts.kind == Kind::File, Flaw::NotAFile),
        Expected::Folder => (facts.kind == Kind::Folder, Flaw::NotAFolder),
        Expected::FileOrFolder => (facts.kind != Kind::Other, Flaw::NeitherFileNorFolder),
    };
    if !fits {
        return Err(flaw);
    }
    if facts.owner == Owner::Stranger {
        return Err(Flaw::Stranger);
    }
    if facts
        .mode
        .intersects(rule.forbidden & (Mode::WGRP | Mode::WOTH))
    {
        return Err(Flaw::Writable);
    }
    if facts.mode.intersects(rule.forbidden) {
        return Err(Flaw::Readable);
    }
    if facts.size > rule.most_bytes {
        return Err(Flaw::TooLarge(rule.most_bytes));
    }
    Ok(())
}

fn read_facts(stat: &Stat) -> FileFacts {
    let kind = match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => Kind::File,
        FileType::Directory => Kind::Folder,
        _ => Kind::Other,
    };
    FileFacts {
        kind,
        owner: read_owner(stat.st_uid, geteuid().as_raw()),
        mode: Mode::from_raw_mode(stat.st_mode),
        size: u64::try_from(stat.st_size).unwrap_or(u64::MAX),
    }
}

fn read_owner(uid: u32, effective: u32) -> Owner {
    if uid == 0 {
        Owner::Root
    } else if uid == effective {
        Owner::User
    } else {
        Owner::Stranger
    }
}

fn open_judged(path: &Path, rule: &FileRule) -> Result<(OwnedFd, String), FileRefusal> {
    let unreadable = || {
        FileRefusal::Unreadable(match rule.expected {
            Expected::File => "file",
            Expected::Folder => "folder",
            Expected::FileOrFolder => "entry",
        })
    };
    let resolved = fs::canonicalize(path).map_err(|_| unreadable())?;
    // From here no link is followed: what is judged is what is read.
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let opened = rustix::fs::open(&resolved, flags, Mode::empty()).map_err(|_| unreadable())?;
    let stat = rustix::fs::fstat(&opened).map_err(|_| unreadable())?;
    let told = neutralize(&path.display().to_string());
    match judge_file(&read_facts(&stat), rule) {
        Ok(()) => Ok((opened, told)),
        Err(flaw) => Err(FileRefusal::Judged { told, flaw }),
    }
}

/// Opens a file that grows, to read it and to write at its end, or tells that
/// there is none. No link is followed: what is written goes to that very name.
pub(crate) fn open_kept(path: &Path) -> Result<Option<File>, FileRefusal> {
    let unreadable = |_| FileRefusal::Unreadable("file");
    let flags = OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let flags = flags | OFlags::NOCTTY | OFlags::CLOEXEC;
    let opened = match rustix::fs::open(path, flags, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(None),
        opened => opened.map_err(unreadable)?,
    };
    let stat = rustix::fs::fstat(&opened).map_err(unreadable)?;
    let told = neutralize(&path.display().to_string());
    judge_file(&read_facts(&stat), &KEPT).map_err(|flaw| FileRefusal::Judged { told, flaw })?;
    Ok(Some(File::from(opened)))
}

/// A file judged on its descriptor, and read from it alone.
pub(crate) struct CheckedFile {
    file: File,
    told: String,
    most_bytes: u64,
}

/// Opens a file and judges it by `rule`, which is one of the rules of files.
///
/// # Errors
///
/// Returns why it cannot be read, a path told only once it is open.
pub(crate) fn open_checked(path: &Path, rule: &FileRule) -> Result<CheckedFile, FileRefusal> {
    let (opened, told) = open_judged(path, rule)?;
    Ok(CheckedFile {
        file: File::from(opened),
        told,
        most_bytes: rule.most_bytes,
    })
}

impl CheckedFile {
    /// Reads it whole, within the bound of its rule: it may have grown since.
    /// What was read is wiped when it goes.
    pub(crate) fn read_bounded(self) -> Result<Zeroizing<Vec<u8>>, FileRefusal> {
        let most = self.most_bytes;
        let refuse = |flaw| FileRefusal::Judged {
            told: self.told.clone(),
            flaw,
        };
        // Room for the whole of it at once: no copy is left behind by a move.
        let room = usize::try_from(most.saturating_add(1)).unwrap_or(usize::MAX);
        let mut read = Zeroizing::new(Vec::with_capacity(room));
        let mut file = self.file.take(most.saturating_add(1));
        file.read_to_end(&mut read)
            .map_err(|_| refuse(Flaw::Unread))?;
        if u64::try_from(read.len()).is_ok_and(|length| length > most) {
            return Err(refuse(Flaw::TooLarge(most)));
        }
        Ok(read)
    }

    /// Reads it whole as text.
    pub(crate) fn read_text(self) -> Result<Zeroizing<String>, FileRefusal> {
        let told = self.told.clone();
        let mut read = self.read_bounded()?;
        String::from_utf8(mem::take(&mut *read))
            .map(Zeroizing::new)
            .map_err(|refused| {
                drop(Zeroizing::new(refused.into_bytes()));
                FileRefusal::Judged {
                    told,
                    flaw: Flaw::NotText,
                }
            })
    }
}

/// Judges a folder and each of its entries, a link by what it leads to.
/// Whoever reads the folder reads its entries later, by their names.
fn check_folder(path: &Path) -> Result<(), FileRefusal> {
    let (opened, told) = open_judged(path, &FOLDER)?;
    let unread = || FileRefusal::Judged {
        told: told.clone(),
        flaw: Flaw::EntryUnread,
    };
    for entry in Dir::read_from(&opened).map_err(|_| unread())? {
        let entry = entry.map_err(|_| unread())?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let stat = rustix::fs::statat(&opened, name, AtFlags::empty()).map_err(|_| unread())?;
        judge_file(&read_facts(&stat), &ENTRY).map_err(|flaw| {
            let entry = path.join(OsStr::from_bytes(name.to_bytes()));
            let told = neutralize(&entry.display().to_string());
            FileRefusal::Judged { told, flaw }
        })?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Named {
    File(&'static FileRule),
    Folder,
    /// Folders, separated by `:`.
    Folders,
}

/// What each variable of the cryptographic library that names a file must name.
const LIBRARY_FILES: [(&str, Named); 7] = [
    (CERTIFICATE_FILE, Named::File(&CERTIFICATES)),
    (CERTIFICATE_FOLDERS, Named::Folders),
    ("OPENSSL_CONF", Named::File(&LIBRARY_SETTINGS)),
    ("OPENSSL_CONF_INCLUDE", Named::Folder),
    ("OPENSSL_MODULES", Named::Folder),
    ("OPENSSL_ENGINES", Named::Folder),
    ("CTLOG_FILE", Named::File(&LIBRARY_SETTINGS)),
];

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LibraryRefusal {
    #[error(
        "{KEY_LOG} is set: a library built to honor it writes down the secret of every TLS link. Unset it"
    )]
    KeyLog,
    #[error("{variable}: {refusal}")]
    File {
        variable: &'static str,
        refusal: FileRefusal,
    },
    #[error("{variable}: one of the folders it lists has an empty name")]
    UnnamedFolder { variable: &'static str },
}

/// Judges what each variable of the library names. It is called before any
/// setting is read: the library reads them by name, when it needs them.
///
/// # Errors
///
/// Returns the first variable that names what cannot be trusted.
pub(crate) fn check_library_variables(
    read: impl Fn(&str) -> Option<OsString>,
) -> Result<(), LibraryRefusal> {
    if read(KEY_LOG).is_some() {
        return Err(LibraryRefusal::KeyLog);
    }
    for (variable, named) in LIBRARY_FILES {
        let Some(value) = read(variable) else {
            continue;
        };
        let refuse = |refusal| LibraryRefusal::File { variable, refusal };
        match named {
            Named::File(rule) => {
                open_checked(Path::new(&value), rule).map_err(refuse)?;
            }
            Named::Folder => check_folder(Path::new(&value)).map_err(refuse)?,
            Named::Folders => {
                for folder in std::env::split_paths(&value) {
                    if folder.as_os_str().is_empty() {
                        return Err(LibraryRefusal::UnnamedFolder { variable });
                    }
                    check_folder(&folder).map_err(refuse)?;
                }
            }
        }
    }
    Ok(())
}

/// What the operator is told of the authorities a variable of the library
/// names, once it passed: outgoing calls trust them, and so does a verified
/// link to the database that names no CA file.
pub(crate) fn describe_library_roots(
    read: impl Fn(&str) -> Option<OsString>,
    database_authorities: Option<&Authorities>,
) -> Vec<String> {
    let database = match database_authorities {
        Some(_) => "",
        None => ", and so does a verified link to the database, which names no CA file",
    };
    [CERTIFICATE_FILE, CERTIFICATE_FOLDERS]
        .into_iter()
        .filter_map(|variable| {
            let named = neutralize(&read(variable)?.to_string_lossy());
            Some(format!(
                "{variable} is {named}: outgoing calls trust the authorities it names{database}"
            ))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use pgcore::connect::Authorities;
    use rustix::fs::Mode;

    use super::{
        CERTIFICATES, CheckedFile, ENTRY, FOLDER, FileFacts, FileRefusal, Flaw, Kind,
        LIBRARY_SETTINGS, LibraryRefusal, Owner, SECRET, check_library_variables,
        describe_library_roots, judge_file, open_checked, read_owner,
    };
    use crate::cli::output::neutralize;

    /// A folder of a test, removed with it.
    pub(crate) struct Scratch(pub(crate) PathBuf);

    impl Scratch {
        pub(crate) fn make() -> Self {
            static MADE: AtomicU32 = AtomicU32::new(0);
            let number = MADE.fetch_add(1, Ordering::Relaxed);
            let name = format!("saffui-files-{}-{number}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::create_dir(&path).expect("a folder");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("a mode");
            Self(path)
        }

        pub(crate) fn write(&self, name: &str, content: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            let _ = fs::remove_file(&path);
            fs::write(&path, content).expect("a file");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("a mode");
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn judged(path: &Path, flaw: Flaw) -> FileRefusal {
        let told = path.display().to_string();
        FileRefusal::Judged { told, flaw }
    }

    fn only(pairs: Vec<(&'static str, OsString)>) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            let found = pairs.iter().find(|(known, _)| *known == name);
            found.map(|(_, value)| value.clone())
        }
    }

    #[test]
    fn each_fact_a_rule_refuses_is_named_and_a_file_that_passes_is_admitted() {
        let fine = FileFacts {
            kind: Kind::File,
            owner: Owner::User,
            mode: Mode::from_bits_retain(0o600),
            size: 64 * 1024,
        };
        let with_mode = |mode| FileFacts {
            mode: Mode::from_bits_retain(mode),
            ..fine
        };
        let with_size = |size| FileFacts { size, ..fine };
        let folder = FileFacts {
            kind: Kind::Folder,
            ..with_mode(0o755)
        };
        for (facts, rule) in [
            (fine, &SECRET),
            (
                FileFacts {
                    owner: Owner::Root,
                    ..fine
                },
                &SECRET,
            ),
            (with_mode(0o644), &CERTIFICATES),
            (with_mode(0o444), &LIBRARY_SETTINGS),
            (with_size(1024 * 1024), &CERTIFICATES),
            (folder, &FOLDER),
            (folder, &ENTRY),
            (fine, &ENTRY),
        ] {
            assert_eq!(judge_file(&facts, rule), Ok(()), "{facts:?} {rule:?}");
        }
        let other = FileFacts {
            kind: Kind::Other,
            ..fine
        };
        for (facts, rule, flaw) in [
            (folder, &SECRET, Flaw::NotAFile),
            (other, &CERTIFICATES, Flaw::NotAFile),
            (fine, &FOLDER, Flaw::NotAFolder),
            (other, &ENTRY, Flaw::NeitherFileNorFolder),
            (
                FileFacts {
                    owner: Owner::Stranger,
                    ..fine
                },
                &CERTIFICATES,
                Flaw::Stranger,
            ),
            (with_mode(0o620), &CERTIFICATES, Flaw::Writable),
            (with_mode(0o602), &LIBRARY_SETTINGS, Flaw::Writable),
            (with_mode(0o622), &SECRET, Flaw::Writable),
            (with_mode(0o640), &SECRET, Flaw::Readable),
            (with_mode(0o604), &SECRET, Flaw::Readable),
            (with_mode(0o601), &SECRET, Flaw::Readable),
            (with_size(64 * 1024 + 1), &SECRET, Flaw::TooLarge(64 * 1024)),
            (
                with_size(256 * 1024 + 1),
                &LIBRARY_SETTINGS,
                Flaw::TooLarge(256 * 1024),
            ),
            (
                with_size(1024 * 1024 + 1),
                &CERTIFICATES,
                Flaw::TooLarge(1024 * 1024),
            ),
        ] {
            assert_eq!(judge_file(&facts, rule), Err(flaw), "{facts:?} {rule:?}");
        }
    }

    #[test]
    fn a_file_belongs_to_root_to_the_effective_user_or_else_to_a_stranger() {
        for (uid, effective, owner) in [
            (0, 1000, Owner::Root),
            (0, 0, Owner::Root),
            (1000, 1000, Owner::User),
            (1001, 1000, Owner::Stranger),
            (1000, 0, Owner::Stranger),
        ] {
            assert_eq!(read_owner(uid, effective), owner, "{uid} {effective}");
        }
    }

    #[test]
    fn what_is_read_is_the_file_that_was_judged_whatever_its_name_leads_to_after() {
        let scratch = Scratch::make();
        let path = scratch.write("roots.pem", b"judged", 0o644);
        let checked = open_checked(&path, &CERTIFICATES).expect("a file that passes");

        scratch.write("roots.pem", b"written after", 0o666);

        let read = checked.read_bounded().expect("what is open");
        assert_eq!(read.as_slice(), b"judged");
    }

    #[test]
    fn a_link_is_judged_by_the_file_it_leads_to_and_told_as_written() {
        let scratch = Scratch::make();
        let sound = scratch.write("sound", b"secret\n", 0o600);
        let exposed = scratch.write("exposed", b"secret\n", 0o640);
        let [to_sound, to_exposed] = ["to-sound", "to-exposed"].map(|name| scratch.0.join(name));
        symlink(&sound, &to_sound).expect("a link");
        symlink(&exposed, &to_exposed).expect("a link");

        let read = open_checked(&to_sound, &SECRET).and_then(CheckedFile::read_text);
        assert_eq!(read.as_deref().map(String::as_str), Ok("secret\n"));
        let refused = open_checked(&to_exposed, &SECRET).map(|_| ());
        assert_eq!(refused, Err(judged(&to_exposed, Flaw::Readable)));
    }

    /// Opened to be read, a pipe nobody writes to would hold the process up.
    #[test]
    fn what_is_no_ordinary_file_is_refused_and_not_waited_for() {
        let scratch = Scratch::make();
        let pipe = scratch.0.join("pipe");
        let made = Command::new("mkfifo").arg(&pipe).status();
        assert!(made.is_ok_and(|made| made.success()), "a pipe");
        for path in [pipe, scratch.0.clone(), PathBuf::from("/dev/null")] {
            let (tell, told) = mpsc::channel();
            let opened = path.clone();
            thread::spawn(move || tell.send(open_checked(&opened, &LIBRARY_SETTINGS).map(|_| ())));

            let refused = told.recv_timeout(Duration::from_secs(10));

            assert_eq!(refused, Ok(Err(judged(&path, Flaw::NotAFile))));
        }
    }

    #[test]
    fn a_path_that_leads_nowhere_is_not_repeated() {
        let written = Path::new("/c2FmZnVpLWZpbGVzLWtleS0zMmJ5dGVzLWxvbmc=");

        let refused = open_checked(written, &SECRET).map(|_| ());

        assert_eq!(refused, Err(FileRefusal::Unreadable("file")));
        let told = refused.expect_err("refused").to_string();
        assert_eq!(told, "the file it names cannot be read");
    }

    #[test]
    fn a_file_larger_than_its_bound_once_open_is_refused() {
        let scratch = Scratch::make();
        let path = scratch.write("settings.cnf", b"small", 0o600);
        let checked = open_checked(&path, &LIBRARY_SETTINGS).expect("a file that passes");

        fs::write(&path, vec![b'#'; 256 * 1024 + 1]).expect("it grows");

        let refused = checked.read_bounded().map(|_| ());
        assert_eq!(refused, Err(judged(&path, Flaw::TooLarge(256 * 1024))));
    }

    #[test]
    fn every_folder_of_a_list_is_named_and_judged_with_each_of_its_entries() {
        let [first, second, elsewhere] = [Scratch::make(), Scratch::make(), Scratch::make()];
        let held = first.write("a1b2c3d4.0", b"an authority", 0o644);
        let target = elsewhere.write("ca.pem", b"an authority", 0o644);
        symlink(&target, second.0.join("e5f6a7b8.0")).expect("a link");
        let list = std::env::join_paths([&first.0, &second.0]).expect("a list");
        let read = only(vec![("SSL_CERT_DIR", list)]);
        assert_eq!(check_library_variables(&read), Ok(()));

        let variable = "SSL_CERT_DIR";
        first.write("a1b2c3d4.0", b"anyone's", 0o666);
        let refusal = judged(&held, Flaw::Writable);
        assert_eq!(
            check_library_variables(&read),
            Err(LibraryRefusal::File { variable, refusal })
        );
        first.write("a1b2c3d4.0", b"an authority", 0o644);

        let writable = elsewhere.write("ca.pem", b"anyone's", 0o666);
        let refusal = judged(&second.0.join("e5f6a7b8.0"), Flaw::Writable);
        assert_eq!(
            check_library_variables(&read),
            Err(LibraryRefusal::File { variable, refusal })
        );

        fs::remove_file(&writable).expect("a link that leads nowhere");
        let refusal = judged(&second.0, Flaw::EntryUnread);
        assert_eq!(
            check_library_variables(&read),
            Err(LibraryRefusal::File { variable, refusal })
        );

        let named = first.0.display();
        for list in [
            String::new(),
            format!(":{named}"),
            format!("{named}:"),
            format!("{named}::{named}"),
        ] {
            let read = only(vec![(variable, OsString::from(&list))]);
            assert_eq!(
                check_library_variables(read),
                Err(LibraryRefusal::UnnamedFolder { variable }),
                "{list:?}"
            );
        }
    }

    /// A name may carry what a terminal takes for a command.
    #[test]
    fn a_path_a_refusal_names_is_told_with_its_controls_escaped() {
        let [scratch, folder] = [Scratch::make(), Scratch::make()];
        let file = scratch.write("ca\u{1b}]0;x\u{7}.pem", b"", 0o666);
        let entry = folder.write("e5f6\na7b8.0", b"", 0o666);
        let escaped = |path: &Path| neutralize(&path.display().to_string());

        let refused = open_checked(&file, &CERTIFICATES).map(|_| ());
        let read = only(vec![("SSL_CERT_DIR", folder.0.clone().into_os_string())]);
        let listed = check_library_variables(read);

        let flaw = Flaw::Writable;
        let told = escaped(&file);
        assert_eq!(refused, Err(FileRefusal::Judged { told, flaw }));
        let told = escaped(&entry);
        let refusal = FileRefusal::Judged { told, flaw };
        let variable = "SSL_CERT_DIR";
        assert_eq!(listed, Err(LibraryRefusal::File { variable, refusal }));
        let said = [
            refused.map_err(|refusal| refusal.to_string()),
            listed.map_err(|refusal| refusal.to_string()),
        ];
        for said in said {
            let said = said.expect_err("refused");
            assert!(!said.chars().any(char::is_control), "{said:?}");
        }
    }

    #[test]
    fn a_key_log_is_refused_and_so_is_a_variable_of_the_library_naming_the_wrong_kind() {
        let scratch = Scratch::make();
        let settings = scratch.write("openssl.cnf", b"", 0o644);
        let writable = scratch.write("ct.logs", b"", 0o666);
        let folder = scratch.0.clone();
        let key_log = only(vec![("SSLKEYLOGFILE", OsString::new())]);
        assert_eq!(
            check_library_variables(key_log),
            Err(LibraryRefusal::KeyLog)
        );
        for (variable, named, flaw) in [
            ("SSL_CERT_FILE", &folder, Flaw::NotAFile),
            ("OPENSSL_CONF", &folder, Flaw::NotAFile),
            ("OPENSSL_CONF_INCLUDE", &settings, Flaw::NotAFolder),
            ("OPENSSL_MODULES", &settings, Flaw::NotAFolder),
            ("OPENSSL_ENGINES", &settings, Flaw::NotAFolder),
            ("CTLOG_FILE", &writable, Flaw::Writable),
        ] {
            let read = only(vec![(variable, named.clone().into_os_string())]);
            let refusal = judged(named, flaw);
            let refused = check_library_variables(read);
            assert_eq!(refused, Err(LibraryRefusal::File { variable, refusal }));
        }
        fs::remove_file(&writable).expect("an entry of the folder");
        let passing = [
            ("SSL_CERT_FILE", &settings),
            ("OPENSSL_CONF", &settings),
            ("OPENSSL_MODULES", &folder),
        ];
        let passing = passing.map(|(variable, named)| (variable, named.clone().into_os_string()));
        assert_eq!(check_library_variables(only(passing.to_vec())), Ok(()));
    }

    #[test]
    fn the_authorities_a_variable_of_the_library_names_are_told_with_the_links_they_reach() {
        let named = Authorities::new(vec![Vec::new()]);
        assert!(describe_library_roots(|_| None, None).is_empty());
        let links = "outgoing calls trust the authorities it names";
        let database = ", and so does a verified link to the database, which names no CA file";
        for (variable, value) in [
            ("SSL_CERT_FILE", "/etc/roots.pem"),
            ("SSL_CERT_DIR", "/etc/certs"),
        ] {
            let read = only(vec![(variable, OsString::from(value))]);
            let calls = format!("{variable} is {value}: {links}");
            let both = format!("{calls}{database}");
            assert_eq!(describe_library_roots(&read, Some(&named)), [calls]);
            assert_eq!(describe_library_roots(&read, None), [both]);
        }
    }

    /// A name may end a line of the journal and forge the next one.
    #[test]
    fn the_path_a_variable_of_the_library_names_is_told_with_its_controls_escaped() {
        let named = Authorities::new(vec![Vec::new()]);
        let read = only(vec![("SSL_CERT_FILE", OsString::from("/etc/roots\n.pem"))]);

        let said = describe_library_roots(&read, Some(&named));

        let calls = "outgoing calls trust the authorities it names";
        assert_eq!(
            said,
            [format!("SSL_CERT_FILE is /etc/roots\\u{{a}}.pem: {calls}")]
        );
    }
}
