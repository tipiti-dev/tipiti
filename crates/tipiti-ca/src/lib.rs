//! The certificate authority of one installation.
//!
//! The root signs only the intermediate, and the intermediate signs leaves. So
//! the root key can move offline while inspection keeps working. Only the
//! proxy process opens these files.

use aws_lc_rs::digest;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::{
    crypto::aws_lc_rs::sign::any_ecdsa_type,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    sign::{CertifiedKey, SigningKey},
};
use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use time::OffsetDateTime;
use tipiti_platform::files::{create_private_directory, write_private};

const DAY: Duration = Duration::from_secs(86_400);
const ROOT_LIFETIME: Duration = Duration::from_secs(10 * 365 * 86_400);
const INTERMEDIATE_LIFETIME: Duration = Duration::from_secs(365 * 86_400);
const RENEW_BEFORE: Duration = Duration::from_secs(45 * 86_400);
const LEAF_LIFETIME: Duration = Duration::from_secs(14 * 86_400);
/// Leaves kept in memory; each needs about 2 KB.
const MAX_LEAVES: usize = 512;

const ROOT_CERT: &str = "root-cert.pem";
const ROOT_KEY: &str = "root-key.pem";
const INTERMEDIATE_CERT: &str = "intermediate-cert.pem";
const INTERMEDIATE_KEY: &str = "intermediate-key.pem";
/// Holds a new authority until all its files are written. Never used if left over.
const DRAFT: &str = "next.tmp";
/// A complete new authority whose files are replacing the old ones.
const NEXT: &str = "next";

pub type CaError = String;

struct Leaf {
    certified: Arc<CertifiedKey>,
    expires: OffsetDateTime,
}

pub struct Authority {
    directory: PathBuf,
    root: CertificateDer<'static>,
    /// Kept in memory, so that what devices and the core see changes only
    /// when a new authority is in use.
    root_pem: String,
    fingerprint: String,
    root_expires: OffsetDateTime,
    intermediate: CertificateDer<'static>,
    intermediate_expires: OffsetDateTime,
    issuer: Issuer<'static, KeyPair>,
    /// One key for all leaves: creating keys is slow, and separate ones would
    /// protect nothing, since this process holds them all. It signs every
    /// handshake, so it is on P-256. P-384, which root and intermediate use,
    /// needs several times the work.
    leaf_key: KeyPair,
    /// The same key as handshakes use it.
    leaf_signer: Arc<dyn SigningKey>,
    leaves: Mutex<HashMap<String, Leaf>>,
}

fn failed(what: &str) -> impl Fn(rcgen::Error) -> CaError + '_ {
    move |error| format!("cannot create {what}: {error}")
}

fn read_certificate(path: &Path) -> Result<(CertificateDer<'static>, OffsetDateTime), CaError> {
    let invalid = |e: String| format!("cannot read {}: {e}", path.display());
    let der = CertificateDer::from_pem_file(path).map_err(|e| invalid(e.to_string()))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&der).map_err(|e| invalid(e.to_string()))?;
    let expires = parsed.validity().not_after.to_datetime();
    Ok((der, expires))
}

/// SHA-256 as devices show it: `AB:CD:...`.
fn fingerprint(certificate: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, certificate);
    hash.as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn ca_params(name: String, path_length: u8, lifetime: Duration) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.distinguished_name.push(DnType::OrganizationName, "Tipiti");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_length));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    // Tolerates devices whose clock is a little behind.
    params.not_before = OffsetDateTime::now_utc() - DAY;
    params.not_after = OffsetDateTime::now_utc() + lifetime;
    params
}

impl Authority {
    /// Opens the authority in `directory`, creating a unique one on first use.
    /// `name` ends up in the certificate, so that people recognize it.
    pub fn open(directory: &Path, name: &str) -> Result<Self, CaError> {
        create_private_directory(directory)
            .map_err(|e| format!("cannot create {}: {e}", directory.display()))?;
        Self::finish_rotation(directory)?;
        if !directory.join(ROOT_CERT).is_file() {
            Self::create_root(directory, name)?;
        }
        let (root, root_expires) = read_certificate(&directory.join(ROOT_CERT))?;
        let root_pem = fs::read_to_string(directory.join(ROOT_CERT))
            .map_err(|e| format!("cannot read {ROOT_CERT}: {e}"))?;
        let intermediate = read_certificate(&directory.join(INTERMEDIATE_CERT)).ok();
        let has_root_key = directory.join(ROOT_KEY).is_file();
        let is_current =
            |(_, expires): &(_, OffsetDateTime)| *expires - OffsetDateTime::now_utc() > RENEW_BEFORE;
        if !intermediate.as_ref().is_some_and(is_current) && has_root_key {
            Self::create_intermediate(directory, &root, name)?;
        }
        let (intermediate, intermediate_expires) = read_certificate(&directory.join(INTERMEDIATE_CERT))
            .map_err(|e| format!("{e}. Put {ROOT_KEY} back to create a new intermediate certificate"))?;
        let key = fs::read_to_string(directory.join(INTERMEDIATE_KEY))
            .map_err(|e| format!("cannot read {INTERMEDIATE_KEY}: {e}"))?;
        let key = KeyPair::from_pem(&key).map_err(failed("the issuer"))?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(failed("a key"))?;
        let leaf_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let leaf_signer = any_ecdsa_type(&leaf_der).map_err(|e| format!("cannot use the leaf key: {e}"))?;
        Ok(Self {
            directory: directory.to_owned(),
            fingerprint: fingerprint(&root),
            root,
            root_pem,
            root_expires,
            issuer: Issuer::from_ca_cert_der(&intermediate, key).map_err(failed("the issuer"))?,
            intermediate,
            intermediate_expires,
            leaf_key,
            leaf_signer,
            leaves: Mutex::default(),
        })
    }

    fn create_root(directory: &Path, name: &str) -> Result<(), CaError> {
        let key = KeyPair::generate().map_err(failed("a key"))?;
        // A date tells apart the certificates of a rotated authority.
        let date = OffsetDateTime::now_utc().date();
        let params = ca_params(format!("{name} CA {date}"), 1, ROOT_LIFETIME);
        let certificate = params.self_signed(&key).map_err(failed("the root certificate"))?;
        let write = |file: &str, text: String| {
            write_private(&directory.join(file), text.as_bytes())
                .map_err(|e| format!("cannot write {file}: {e}"))
        };
        write(ROOT_KEY, key.serialize_pem())?;
        write(ROOT_CERT, certificate.pem())
    }

    fn create_intermediate(directory: &Path, root: &CertificateDer<'_>, name: &str) -> Result<(), CaError> {
        let root_key = fs::read_to_string(directory.join(ROOT_KEY))
            .map_err(|e| format!("cannot read {ROOT_KEY}: {e}"))?;
        let root_key = KeyPair::from_pem(&root_key).map_err(failed("the issuer"))?;
        let issuer = Issuer::from_ca_cert_der(root, root_key).map_err(failed("the issuer"))?;
        let key = KeyPair::generate().map_err(failed("a key"))?;
        let mut params = ca_params(format!("{name} intermediate CA"), 0, INTERMEDIATE_LIFETIME);
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&key, &issuer).map_err(failed("the intermediate certificate"))?;
        let write = |file: &str, text: String| {
            write_private(&directory.join(file), text.as_bytes())
                .map_err(|e| format!("cannot write {file}: {e}"))
        };
        write(INTERMEDIATE_KEY, key.serialize_pem())?;
        write(INTERMEDIATE_CERT, certificate.pem())
    }

    /// Replaces root, intermediate and keys. Enrolled devices stop trusting
    /// this server until they install the new root. The old authority stays
    /// until the new one is completely on disk.
    pub fn rotate(directory: &Path, name: &str) -> Result<Self, CaError> {
        Self::finish_rotation(directory)?;
        let draft = directory.join(DRAFT);
        let written = Self::open(&draft, name).and_then(|_| {
            // From here on the new authority counts, even after a power loss.
            fs::rename(&draft, directory.join(NEXT)).map_err(|e| format!("cannot rename {DRAFT}: {e}"))
        });
        if let Err(error) = written {
            let _ = fs::remove_dir_all(&draft);
            return Err(error);
        }
        Self::open(directory, name)
    }

    /// Completes a rotation that was interrupted after its files were written,
    /// and discards one that was interrupted before.
    fn finish_rotation(directory: &Path) -> Result<(), CaError> {
        // A draft that cannot be deleted makes only the next rotation fail.
        let _ = fs::remove_dir_all(directory.join(DRAFT));
        let next = directory.join(NEXT);
        if !next.is_dir() {
            return Ok(());
        }
        for file in [ROOT_KEY, ROOT_CERT, INTERMEDIATE_KEY, INTERMEDIATE_CERT] {
            match fs::rename(next.join(file), directory.join(file)) {
                // It was moved before the interruption.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                other => other.map_err(|e| {
                    format!("cannot replace {file}: {e}. The next start completes the new CA")
                })?,
            }
        }
        fs::remove_dir(&next).map_err(|e| format!("cannot delete {}: {e}", next.display()))
    }

    pub fn root_der(&self) -> &[u8] {
        &self.root
    }

    pub fn root_pem(&self) -> String {
        self.root_pem.clone()
    }

    /// Fingerprint of the root.
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    pub fn root_expires(&self) -> i64 {
        self.root_expires.unix_timestamp()
    }

    pub fn intermediate_expires(&self) -> i64 {
        self.intermediate_expires.unix_timestamp()
    }

    /// Whether reopening would create a new intermediate certificate.
    pub fn needs_renewal(&self) -> bool {
        self.intermediate_expires - OffsetDateTime::now_utc() <= RENEW_BEFORE && !self.root_is_offline()
    }

    /// Whether the user moved the root key away from this machine.
    pub fn root_is_offline(&self) -> bool {
        !self.directory.join(ROOT_KEY).is_file()
    }

    /// A certificate for one host name or IP address.
    pub fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, CaError> {
        let now = OffsetDateTime::now_utc();
        let mut leaves = self.leaves.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(leaf) = leaves.get(host).filter(|l| l.expires - now > DAY) {
            return Ok(leaf.certified.clone());
        }
        let leaf = self.issue(host, now)?;
        if leaves.len() >= MAX_LEAVES {
            leaves.clear();
        }
        let certified = leaf.certified.clone();
        leaves.insert(host.to_owned(), leaf);
        Ok(certified)
    }

    fn issue(&self, host: &str, now: OffsetDateTime) -> Result<Leaf, CaError> {
        // rcgen recognizes IP addresses by itself; names are checked here
        // because they come from the network.
        if host.parse::<IpAddr>().is_err() && !is_host(host) {
            return Err(format!("invalid host: {host:?} | expected: a name or an IP address"));
        }
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(failed("a certificate"))?;
        if host.len() <= 64 {
            params.distinguished_name.push(DnType::CommonName, host);
        }
        let expires = (now + LEAF_LIFETIME).min(self.intermediate_expires);
        (params.not_before, params.not_after) = (now - DAY, expires);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&self.leaf_key, &self.issuer).map_err(failed("a certificate"))?;
        let chain = vec![certificate.der().clone(), self.intermediate.clone()];
        Ok(Leaf { certified: Arc::new(CertifiedKey::new(chain, self.leaf_signer.clone())), expires })
    }
}

fn is_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::PKCS_ECDSA_P384_SHA384;
    use rustls::{
        RootCertStore, SignatureScheme,
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        pki_types::{ServerName, UnixTime},
    };

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!("tipiti-ca-{name}-{}", std::process::id())))
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn verify(root: &[u8], leaf: &CertifiedKey, host: &str) -> Result<(), rustls::Error> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(root.to_vec())).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(roots.into(), provider).build().unwrap();
        let name = ServerName::try_from(host.to_owned()).unwrap();
        verifier.verify_server_cert(&leaf.cert[0], &leaf.cert[1..], &name, &[], UnixTime::now()).map(drop)
    }

    #[test]
    fn leaves_chain_to_the_root_for_names_and_addresses() {
        let directory = TestDirectory::new("chain");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        for host in ["example.com", "a_b.example.com", "192.168.1.2", "fd00::1"] {
            let leaf = authority.leaf(host).unwrap();
            verify(authority.root_der(), &leaf, host).unwrap_or_else(|e| panic!("{host}: {e}"));
            assert!(Arc::ptr_eq(&leaf, &authority.leaf(host).unwrap()), "{host} is cached");
            assert!(Arc::ptr_eq(&leaf.key, &authority.leaf_signer), "{host} has its own copy of the key");
        }
        assert!(
            verify(authority.root_der(), &authority.leaf("example.com").unwrap(), "example.net").is_err()
        );
        assert_eq!(authority.fingerprint().len(), 95);
        for bad in ["", "a..b", "a/b", "x\ny"] {
            assert!(authority.leaf(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn leaves_are_on_p256_below_an_authority_on_p384() {
        let directory = TestDirectory::new("curves");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        let schemes = [SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::ECDSA_NISTP256_SHA256];
        let leaf = authority.leaf("example.com").unwrap();
        let scheme = leaf.key.choose_scheme(&schemes).map(|signer| signer.scheme());
        assert_eq!(scheme, Some(SignatureScheme::ECDSA_NISTP256_SHA256), "signatures of handshakes");
        for file in [ROOT_KEY, INTERMEDIATE_KEY] {
            let key = KeyPair::from_pem(&fs::read_to_string(directory.0.join(file)).unwrap()).unwrap();
            assert!(key.is_compatible(&PKCS_ECDSA_P384_SHA384), "{file} is not on P-384");
        }
        // Nothing is kept on disk, so every start has a new key.
        let reopened = Authority::open(&directory.0, "Home").unwrap();
        assert_ne!(authority.leaf_key.public_key_raw(), reopened.leaf_key.public_key_raw());
    }

    #[test]
    fn every_installation_is_unique_and_reopening_keeps_it() {
        let (one, two) = (TestDirectory::new("one"), TestDirectory::new("two"));
        let first = Authority::open(&one.0, "Home").unwrap().fingerprint();
        assert_eq!(Authority::open(&one.0, "Home").unwrap().fingerprint(), first);
        assert_ne!(Authority::open(&two.0, "Home").unwrap().fingerprint(), first);
    }

    #[test]
    fn root_key_can_go_offline() {
        let directory = TestDirectory::new("offline");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        assert!(!authority.root_is_offline() && !authority.needs_renewal());
        fs::remove_file(directory.0.join(ROOT_KEY)).unwrap();
        let reopened = Authority::open(&directory.0, "Home").unwrap();
        assert!(reopened.root_is_offline());
        verify(authority.root_der(), &reopened.leaf("example.com").unwrap(), "example.com").unwrap();
        fs::remove_file(directory.0.join(INTERMEDIATE_CERT)).unwrap();
        let error = Authority::open(&directory.0, "Home").err().unwrap();
        assert!(error.contains(ROOT_KEY), "{error}");
    }

    #[test]
    fn an_ending_intermediate_is_renewed_under_the_same_root() {
        let directory = TestDirectory::new("renewal");
        let mut authority = Authority::open(&directory.0, "Home").unwrap();
        authority.intermediate_expires = OffsetDateTime::now_utc() + RENEW_BEFORE;
        assert!(authority.needs_renewal());
        // Reopening decides by the file, so an old one has to be there.
        let key = KeyPair::from_pem(&fs::read_to_string(directory.0.join(ROOT_KEY)).unwrap()).unwrap();
        let issuer = Issuer::from_ca_cert_der(&authority.root, key).unwrap();
        let old = KeyPair::generate().unwrap();
        let ending = ca_params("old".into(), 0, RENEW_BEFORE - DAY).signed_by(&old, &issuer).unwrap();
        fs::write(directory.0.join(INTERMEDIATE_CERT), ending.pem()).unwrap();
        fs::write(directory.0.join(INTERMEDIATE_KEY), old.serialize_pem()).unwrap();
        let renewed = Authority::open(&directory.0, "Home").unwrap();
        assert!(!renewed.needs_renewal());
        verify(authority.root_der(), &renewed.leaf("example.com").unwrap(), "example.com").unwrap();
    }

    #[test]
    fn rotation_replaces_everything() {
        let directory = TestDirectory::new("rotate");
        let old = Authority::open(&directory.0, "Home").unwrap();
        let new = Authority::rotate(&directory.0, "Home").unwrap();
        assert_ne!(old.fingerprint(), new.fingerprint());
        assert!(verify(old.root_der(), &new.leaf("example.com").unwrap(), "example.com").is_err());
    }

    #[test]
    fn the_reported_root_changes_only_with_the_authority() {
        let directory = TestDirectory::new("reported");
        let old = Authority::open(&directory.0, "Home").unwrap();
        let reported = old.root_pem();
        let new = Authority::rotate(&directory.0, "Home").unwrap();
        assert_eq!(old.root_pem(), reported, "the old authority reports the new root");
        assert_ne!(new.root_pem(), reported);
    }

    #[test]
    fn a_failed_rotation_keeps_the_authority() {
        let directory = TestDirectory::new("failed");
        let old = Authority::open(&directory.0, "Home").unwrap().fingerprint();
        // A file where the new authority would be written makes that fail.
        fs::write(directory.0.join(DRAFT), "in the way").unwrap();
        assert!(Authority::rotate(&directory.0, "Home").is_err());
        assert_eq!(Authority::open(&directory.0, "Home").unwrap().fingerprint(), old);
    }

    #[test]
    fn an_interrupted_rotation_ends_with_one_whole_authority() {
        let files = [ROOT_KEY, ROOT_CERT, INTERMEDIATE_KEY, INTERMEDIATE_CERT];
        // Interrupted while the new files were being written: the old one stays.
        let directory = TestDirectory::new("draft");
        let old = Authority::open(&directory.0, "Home").unwrap().fingerprint();
        let draft = directory.0.join(DRAFT);
        Authority::open(&draft, "Home").unwrap();
        fs::remove_file(draft.join(INTERMEDIATE_CERT)).unwrap();
        assert_eq!(Authority::open(&directory.0, "Home").unwrap().fingerprint(), old);
        assert!(!draft.exists(), "the draft holds a key that nobody needs");
        // Interrupted after any number of files was replaced: the new one counts.
        for moved in 0..=files.len() {
            let directory = TestDirectory::new(&format!("moved-{moved}"));
            Authority::open(&directory.0, "Home").unwrap();
            let next = directory.0.join(NEXT);
            let new = Authority::open(&next, "Home").unwrap().fingerprint();
            for file in &files[..moved] {
                fs::rename(next.join(file), directory.0.join(file)).unwrap();
            }
            let opened = Authority::open(&directory.0, "Home").unwrap();
            assert_eq!(opened.fingerprint(), new, "{moved} files were replaced");
            verify(opened.root_der(), &opened.leaf("example.com").unwrap(), "example.com")
                .unwrap_or_else(|e| panic!("{moved} files were replaced: {e}"));
            assert!(!next.exists());
        }
    }

    #[test]
    fn leaf_cache_is_bounded() {
        let directory = TestDirectory::new("bounded");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        for n in 0..MAX_LEAVES + 10 {
            authority.leaf(&format!("host{n}.example")).unwrap();
        }
        assert!(authority.leaves.lock().unwrap().len() <= MAX_LEAVES);
    }
}
