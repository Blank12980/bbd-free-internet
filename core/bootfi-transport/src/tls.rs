use crate::error::TransportError;
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Configuration for building verified TLS clients (with Conscrypt APEX root support on Android).
#[derive(Debug, Clone, Default)]
pub struct TlsClientProfile {
    pub classical_curves_only: bool,
    pub extra_roots_pem: Vec<Vec<u8>>,
    pub alpn_http11: bool,
    pub alpn_h2: bool,
}

static BASE_ROOT_STORE: OnceLock<RootCertStore> = OnceLock::new();

pub fn load_pem_certs_into(store: &mut RootCertStore, pem_bytes: &[u8]) {
    for cert in CertificateDer::pem_slice_iter(pem_bytes).flatten() {
        let _ = store.add(cert);
    }
}

fn contains_pem_marker(bytes: &[u8]) -> bool {
    bytes.windows(11).any(|w| w == b"-----BEGIN ")
}

fn load_android_system_certs(store: &mut RootCertStore) {
    let dirs = [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    ];
    for dir_path in dirs {
        let Ok(entries) = std::fs::read_dir(dir_path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            // Android Conscrypt APEX files often begin with OpenSSL text headers before -----BEGIN CERTIFICATE-----.
            if contains_pem_marker(&bytes) {
                load_pem_certs_into(store, &bytes);
            } else {
                let _ = store.add(CertificateDer::from(bytes));
            }
        }
    }
}

pub(crate) fn base_root_store() -> &'static RootCertStore {
    BASE_ROOT_STORE.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        if cfg!(target_os = "android") {
            load_android_system_certs(&mut roots);
        }
        if roots.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        roots
    })
}

/// Builds a strictly verified `rustls::ClientConfig` (never disabling cert/hostname checks).
pub fn build_tls_client_config(
    profile: &TlsClientProfile,
) -> Result<Arc<ClientConfig>, TransportError> {
    let mut roots = base_root_store().clone();
    for pem in &profile.extra_roots_pem {
        load_pem_certs_into(&mut roots, pem);
    }

    let mut provider = ring::default_provider();
    if profile.classical_curves_only {
        provider.kx_groups = vec![
            ring::kx_group::X25519,
            ring::kx_group::SECP256R1,
            ring::kx_group::SECP384R1,
        ];
    }

    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::InvalidConfig(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if profile.alpn_h2 {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    } else if profile.alpn_http11 {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
    }

    Ok(Arc::new(config))
}

/// Performs a bounded TLS handshake and classifies cert errors separately from network failures.
pub async fn connect_tls_stream<S>(
    stream: S,
    server_name_str: &str,
    profile: &TlsClientProfile,
    timeout: Duration,
) -> Result<TlsStream<S>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let config = build_tls_client_config(profile)?;
    let server_name = ServerName::try_from(server_name_str.to_string()).map_err(|_| {
        TransportError::InvalidConfig(format!("invalid TLS SNI '{server_name_str}'"))
    })?;

    let connector = TlsConnector::from(config);
    let handshake = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| TransportError::Timeout("TLS handshake timed out".to_string()))?;

    match handshake {
        Ok(tls_stream) => Ok(tls_stream),
        Err(err) => {
            let msg = err.to_string();
            let is_cert_err = msg.contains("certificate")
                || msg.contains("UnknownIssuer")
                || msg.contains("NotValidForName")
                || msg.contains("Expired")
                || msg.contains("InvalidCertificate");
            if is_cert_err {
                Err(TransportError::TlsCert(msg))
            } else {
                Err(TransportError::Io(err))
            }
        }
    }
}

/// Returns true if Android's Conscrypt APEX trust store directory exists on the current host.
pub fn has_android_conscrypt_store() -> bool {
    Path::new("/apex/com.android.conscrypt/cacerts").is_dir()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn tls_profile_variants_and_loopback_trust_verification() {
        assert!(contains_pem_marker(b"hdr\n-----BEGIN CERTIFICATE-----\n"));
        assert!(!contains_pem_marker(b"plain der bytes"));
        let _ = has_android_conscrypt_store();

        let Ok((cert_pem, server_config)) =
            crate::hysteria2::tests::build_loopback_tls_fixture(false)
        else {
            panic!("build_loopback_tls_fixture failed");
        };
        let mut store = RootCertStore::empty();
        load_pem_certs_into(&mut store, &cert_pem);
        assert!(!store.is_empty());

        for prof in [
            TlsClientProfile {
                classical_curves_only: true,
                extra_roots_pem: vec![cert_pem.clone()],
                alpn_http11: false,
                alpn_h2: true,
            },
            TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: Vec::new(),
                alpn_http11: true,
                alpn_h2: false,
            },
        ] {
            assert!(build_tls_client_config(&prof).is_ok());
        }

        // Invalid SNI rejected cleanly
        let (c, _s) = tokio::io::duplex(64);
        assert!(matches!(
            connect_tls_stream(
                c,
                "bad\nsni",
                &TlsClientProfile::default(),
                Duration::from_secs(1)
            )
            .await,
            Err(TransportError::InvalidConfig(_))
        ));

        // Loopback TLS server: trusted succeeds, untrusted classifies as TransportError::TlsCert
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr");
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((sock, _)) = listener.accept().await {
                    let _ = acceptor.accept(sock).await;
                }
            }
        });

        let Ok(s1) = TcpStream::connect(addr).await else {
            panic!("connect 1");
        };
        let trusted = TlsClientProfile {
            extra_roots_pem: vec![cert_pem],
            ..Default::default()
        };
        assert!(
            connect_tls_stream(s1, "localhost", &trusted, Duration::from_secs(2))
                .await
                .is_ok()
        );

        let Ok(s2) = TcpStream::connect(addr).await else {
            panic!("connect 2");
        };
        let err = connect_tls_stream(
            s2,
            "localhost",
            &TlsClientProfile::default(),
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(err, Err(TransportError::TlsCert(_))));
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }
}
