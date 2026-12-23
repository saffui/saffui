//! The authorities a deployment trusts beside those of its system, for what
//! it reaches over TLS. They are no secret, but whoever may write one vouches
//! for any server: the file is written by its owner alone.

use std::path::Path;

use crypto::x509::{is_authority, is_self_signed, read_pem_certificates};

use super::files::{CERTIFICATES, CheckedFile, FileRefusal, open_checked};

pub(crate) const TRUST_ROOTS: &str = "SAFFUI_TRUST_ROOTS";

pub(crate) const MOST_CERTIFICATES: usize = 100;

/// Why the authorities cannot be taken. What names them is told only once it
/// is open.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum TrustRootsError {
    #[error("{TRUST_ROOTS}: the reference must start with file://")]
    UnknownScheme,
    #[error("{TRUST_ROOTS}: {0}")]
    File(FileRefusal),
    #[error("{TRUST_ROOTS}: the file it names holds no certificate, or one that cannot be read")]
    NoCertificate,
    #[error("{TRUST_ROOTS}: the file it names holds something else than certificates")]
    NotCertificatesAlone,
    #[error("{TRUST_ROOTS}: the file it names holds more than {MOST_CERTIFICATES} certificates")]
    TooMany,
    #[error("{TRUST_ROOTS}: the file it names holds a certificate that is not an authority's")]
    NotAnAuthority,
    #[error(
        "{TRUST_ROOTS}: the file it names holds an authority its own key did not sign: only a root is trusted"
    )]
    NotARoot,
}

/// The authorities trusted beside those of the system, each in DER.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TrustRoots(pub(crate) Vec<Vec<u8>>);

/// Reads the authorities once, for as long as the process runs.
pub(crate) fn resolve_trust_roots(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<TrustRoots, TrustRootsError> {
    let Some(reference) = read_variable(TRUST_ROOTS) else {
        return Ok(TrustRoots::default());
    };
    let path = reference
        .strip_prefix("file://")
        .ok_or(TrustRootsError::UnknownScheme)?;
    let pem = open_checked(Path::new(path), &CERTIFICATES)
        .and_then(CheckedFile::read_bounded)
        .map_err(TrustRootsError::File)?;
    read_authorities(&pem).map(TrustRoots)
}

/// Whether every block of `pem` is one of the `certificates` read from it:
/// the library passes over what is none, a private key left there, say, and
/// over what does not start its line.
pub(crate) fn holds_certificates_alone(pem: &[u8], certificates: &[Vec<u8>]) -> bool {
    let start = b"-----BEGIN ";
    let blocks = pem.windows(start.len()).filter(|part| part == start);
    blocks.count() == certificates.len()
}

fn read_authorities(pem: &[u8]) -> Result<Vec<Vec<u8>>, TrustRootsError> {
    let certificates = read_pem_certificates(pem).ok_or(TrustRootsError::NoCertificate)?;
    if !holds_certificates_alone(pem, &certificates) {
        return Err(TrustRootsError::NotCertificatesAlone);
    }
    if certificates.len() > MOST_CERTIFICATES {
        return Err(TrustRootsError::TooMany);
    }
    if !certificates.iter().all(|der| is_authority(der)) {
        return Err(TrustRootsError::NotAnAuthority);
    }
    if !certificates.iter().all(|der| is_self_signed(der)) {
        return Err(TrustRootsError::NotARoot);
    }
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use crypto::adapters::soft_server::{Certified, Intermediate, SoftAuthority, Speech};

    use super::{TRUST_ROOTS, TrustRoots, TrustRootsError, resolve_trust_roots};
    use crate::config::files::{FileRefusal, Flaw};

    /// A file of a test, removed with it.
    struct Written(PathBuf);

    impl Written {
        fn write(content: &[u8], mode: u32) -> Self {
            static WRITTEN: AtomicU32 = AtomicU32::new(0);
            let number = WRITTEN.fetch_add(1, Ordering::Relaxed);
            let name = format!("saffui-trust-{}-{number}.pem", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::write(&path, content).expect("a file");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("a mode");
            Self(path)
        }

        fn resolve(&self) -> Result<TrustRoots, TrustRootsError> {
            read(&format!("file://{}", self.0.display()))
        }

        fn refused(&self, flaw: Flaw) -> Result<TrustRoots, TrustRootsError> {
            let told = self.0.display().to_string();
            Err(TrustRootsError::File(FileRefusal::Judged { told, flaw }))
        }
    }

    impl Drop for Written {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn read(reference: &str) -> Result<TrustRoots, TrustRootsError> {
        resolve_trust_roots(|name| (name == TRUST_ROOTS).then(|| reference.to_owned()))
    }

    #[test]
    fn the_authorities_of_a_file_are_read_in_order_and_none_is_when_it_is_unset() {
        let none = resolve_trust_roots(|_| None);
        assert_eq!(none, Ok(TrustRoots::default()));
        let authorities = ["one", "two"].map(SoftAuthority::make);
        let pem: Vec<u8> = authorities
            .iter()
            .flat_map(SoftAuthority::write_pem)
            .collect();
        let der: Vec<_> = authorities.iter().map(SoftAuthority::write_der).collect();

        // What is written between them says whose they are.
        let [one, two] = authorities.each_ref().map(SoftAuthority::write_pem);
        let commented = [b"# one\n", &one[..], b"\n# two\n=====\n", &two[..]].concat();
        // An editor may end each line its way, and mark the first.
        let written = String::from_utf8(pem.clone()).expect("text");
        let ended = written.replace('\n', "\r\n").into_bytes();
        let marked = [b"\xef\xbb\xbf", &pem[..]].concat();
        let both = [b"\xef\xbb\xbf", &ended[..]].concat();
        for content in [commented, ended, marked, both] {
            let resolved = Written::write(&content, 0o600).resolve();
            assert_eq!(resolved, Ok(TrustRoots(der.clone())));
        }

        // They are no secret: whoever likes reads them.
        for mode in [0o400, 0o600, 0o644, 0o444] {
            let resolved = Written::write(&pem, mode).resolve();
            assert_eq!(resolved, Ok(TrustRoots(der.clone())), "{mode:o}");
        }
    }

    #[test]
    fn a_file_others_than_its_owner_may_write_vouches_for_nobody() {
        let pem = SoftAuthority::make("an authority").write_pem();
        for mode in [0o620, 0o602, 0o660, 0o666, 0o664, 0o646] {
            let written = Written::write(&pem, mode);
            assert_eq!(
                written.resolve(),
                written.refused(Flaw::Writable),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn what_holds_anything_but_authorities_is_refused_whole() {
        let authority = SoftAuthority::make("an authority");
        let pem = authority.write_pem();
        // Under a root of the same name, its issuer is named as its subject is.
        let [under, homonym] = ["another", "an authority"]
            .map(|name| authority.certify_authority(name, Intermediate::Sound))
            .map(|under| under.write_pem());
        let leaf = authority
            .certify(&Certified::by_names(&["mail.example.test"]), Speech::Tls13)
            .write_pem();
        let join = |parts: &[&[u8]]| parts.concat();
        let key = authority.write_key_pem();
        let indent = |written: &[u8]| {
            let written = String::from_utf8(written.to_vec()).expect("text");
            let lines = written.lines().map(|line| format!("  {line}\n"));
            lines.collect::<String>().into_bytes()
        };
        let (indented, indented_key) = (indent(&pem), indent(&key));
        // A form the library keeps for itself, with what it is trusted for.
        let trusted = String::from_utf8(pem.clone()).expect("text");
        let trusted = trusted.replace(" CERTIFICATE", " TRUSTED CERTIFICATE");
        let trusted = trusted.into_bytes();
        let broken = join(&[
            &pem,
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ]);
        for (content, refusal) in [
            (Vec::new(), TrustRootsError::NoCertificate),
            (b"no certificate".to_vec(), TrustRootsError::NoCertificate),
            (broken, TrustRootsError::NoCertificate),
            (join(&[&pem, &key]), TrustRootsError::NotCertificatesAlone),
            (join(&[&key, &pem]), TrustRootsError::NotCertificatesAlone),
            (trusted.clone(), TrustRootsError::NoCertificate),
            (
                join(&[&pem, &trusted]),
                TrustRootsError::NotCertificatesAlone,
            ),
            (
                join(&[b"\xef\xbb\xbf", &pem, &trusted]),
                TrustRootsError::NotCertificatesAlone,
            ),
            (
                join(&[&pem, b"-----BEGIN as any text may\n"]),
                TrustRootsError::NotCertificatesAlone,
            ),
            (
                join(&[&pem, &indented]),
                TrustRootsError::NotCertificatesAlone,
            ),
            (
                join(&[&indented_key, &pem]),
                TrustRootsError::NotCertificatesAlone,
            ),
            (
                join(&[&pem, b"its key: ", &key]),
                TrustRootsError::NotCertificatesAlone,
            ),
            (under.clone(), TrustRootsError::NotARoot),
            (homonym, TrustRootsError::NotARoot),
            (join(&[&pem, &under]), TrustRootsError::NotARoot),
            (leaf.clone(), TrustRootsError::NotAnAuthority),
            (join(&[&pem, &leaf]), TrustRootsError::NotAnAuthority),
            (pem.repeat(101), TrustRootsError::TooMany),
        ] {
            assert_eq!(Written::write(&content, 0o600).resolve(), Err(refusal));
        }
        let large = Written::write(&join(&[&pem, &vec![b'\n'; 1024 * 1024]]), 0o600);
        assert_eq!(large.resolve(), large.refused(Flaw::TooLarge(1024 * 1024)));
        let most = Written::write(&pem.repeat(100), 0o600).resolve();
        assert_eq!(most.map(|roots| roots.0.len()), Ok(100));
        let padding = vec![b'\n'; 1024 * 1024 - pem.len()];
        let largest = Written::write(&join(&[&pem, &padding]), 0o600).resolve();
        assert_eq!(largest.map(|roots| roots.0.len()), Ok(1));
    }

    /// Opened, a pipe nobody writes to would hold the node up for ever.
    #[test]
    fn what_is_no_ordinary_file_is_refused_and_not_waited_for() {
        let pipe = Written::write(b"", 0o600);
        fs::remove_file(&pipe.0).expect("its place");
        let made = Command::new("mkfifo").arg(&pipe.0).status();
        assert!(made.is_ok_and(|made| made.success()), "a pipe");
        let folder = std::env::temp_dir();
        for path in [pipe.0.as_path(), folder.as_path(), Path::new("/dev/null")] {
            let reference = format!("file://{}", path.display());
            let (tell, told) = mpsc::channel();
            thread::spawn(move || tell.send(read(&reference)));

            let resolved = told.recv_timeout(Duration::from_secs(10));

            let told = path.display().to_string();
            let flaw = Flaw::NotAFile;
            let refused = Ok(Err(TrustRootsError::File(FileRefusal::Judged {
                told,
                flaw,
            })));
            assert_eq!(resolved, refused, "{}", path.display());
        }
    }

    #[test]
    fn a_reference_that_leads_nowhere_is_fatal_and_not_repeated() {
        for (reference, refusal) in [
            ("", TrustRootsError::UnknownScheme),
            ("/etc/hunter2.pem", TrustRootsError::UnknownScheme),
            ("env://HUNTER2", TrustRootsError::UnknownScheme),
            (
                "file://",
                TrustRootsError::File(FileRefusal::Unreadable("file")),
            ),
            (
                "file:///no/such/hunter2.pem",
                TrustRootsError::File(FileRefusal::Unreadable("file")),
            ),
        ] {
            let refused = read(reference).expect_err("nothing there");
            assert_eq!(refused, refusal, "{reference}");
            let told = refused.to_string();
            assert!(told.starts_with("SAFFUI_TRUST_ROOTS: "), "{told}");
            assert!(!told.to_ascii_lowercase().contains("hunter2"), "{told}");
        }
    }
}
