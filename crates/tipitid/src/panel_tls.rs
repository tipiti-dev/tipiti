//! Certificate of the control panel: the user's own, or a self-signed one.

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};
use time::OffsetDateTime;
use tipiti_protocol::config::PanelConfig;
use tokio_rustls::TlsAcceptor;

/// Apple systems reject certificates valid for longer than 825 days.
const LIFETIME: Duration = Duration::from_secs(820 * 86_400);
const RENEW_BEFORE: Duration = Duration::from_secs(30 * 86_400);

pub fn acceptor(config: &PanelConfig, data: &Path, name: &str) -> Result<TlsAcceptor, String> {
    let (cert, key) = if config.cert.is_empty() {
        self_signed(data, config, name)?
    } else {
        let read = |path: &str| fs::read(path).map_err(|e| format!("cannot read {path}: {e}"));
        (read(&config.cert)?, read(&config.key)?)
    };
    let chain: Vec<_> = CertificateDer::pem_slice_iter(&cert)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("invalid panel certificate: {e} | expected: PEM"))?;
    let key =
        PrivateKeyDer::from_pem_slice(&key).map_err(|e| format!("invalid panel key: {e} | expected: PEM"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("invalid panel certificate: {e}"))?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    server.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
    Ok(TlsAcceptor::from(Arc::new(server)))
}

/// Loads the generated certificate, or makes a new one when it is missing,
/// close to its end, or lacks a configured host name.
fn self_signed(data: &Path, config: &PanelConfig, name: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (cert_path, key_path, names_path) =
        (data.join("panel-cert.pem"), data.join("panel-key.pem"), data.join("panel-names.txt"));
    let mut names = vec!["localhost".to_owned()];
    names.extend(config.hosts.iter().map(|h| h.to_ascii_lowercase()));
    let wanted = names.join("\n");
    let fresh = fs::metadata(&cert_path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|written| SystemTime::now().duration_since(written).ok())
        .is_some_and(|age| age < LIFETIME - RENEW_BEFORE);
    if fresh
        && fs::read_to_string(&names_path).is_ok_and(|text| text == wanted)
        && let (Ok(cert), Ok(key)) = (fs::read(&cert_path), fs::read(&key_path))
    {
        return Ok((cert, key));
    }
    let failed = |e: rcgen::Error| format!("cannot create the panel certificate: {e}");
    let key = rcgen::KeyPair::generate().map_err(failed)?;
    let mut params = rcgen::CertificateParams::new(names).map_err(failed)?;
    params.distinguished_name.push(rcgen::DnType::CommonName, format!("{name} panel"));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::from_secs(86_400);
    params.not_after = now + LIFETIME;
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).map_err(failed)?.pem().into_bytes();
    let key = key.serialize_pem().into_bytes();
    let write = |path: &Path, bytes: &[u8]| {
        tipiti_platform::files::write_private(path, bytes)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    };
    write(&key_path, &key)?;
    write(&cert_path, &cert)?;
    write(&names_path, wanted.as_bytes())?;
    Ok((cert, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_is_reused_until_the_names_change() {
        let data = std::env::temp_dir().join(format!("tipiti-panel-tls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        fs::create_dir_all(&data).unwrap();
        let mut config = PanelConfig::default();
        acceptor(&config, &data, "Tipiti").unwrap();
        let first = fs::read(data.join("panel-cert.pem")).unwrap();
        acceptor(&config, &data, "Tipiti").unwrap();
        assert_eq!(fs::read(data.join("panel-cert.pem")).unwrap(), first);
        config.hosts.push("dns.home.example".into());
        acceptor(&config, &data, "Tipiti").unwrap();
        assert_ne!(fs::read(data.join("panel-cert.pem")).unwrap(), first);
        config.cert = data.join("missing.pem").display().to_string();
        assert!(acceptor(&config, &data, "Tipiti").err().unwrap().contains("missing.pem"));
        fs::remove_dir_all(data).unwrap();
    }
}
