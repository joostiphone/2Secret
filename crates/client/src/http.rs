//! HTTPS for every request the apps, the command line and the agent make:
//! rustls with aws-lc-rs as its cryptography, so that the key exchange is
//! post-quantum where the server supports it.
//!
//! TLS 1.3 agrees on its keys with an ephemeral key exchange. X25519 alone
//! falls to a large quantum computer, so whoever records the traffic today
//! could decrypt it later ("harvest now, decrypt later"). X25519MLKEM768 adds
//! ML-KEM-768 (FIPS 203), as Chrome, Firefox, Safari and Cloudflare do:
//! offered first, with X25519, P-256 and P-384 for servers that don't know it.
//! The certificates are checked against the Mozilla root store (webpki-roots),
//! as before.

use std::sync::{Arc, OnceLock};

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::{ClientConfig, RootCertStore};

/// The crypto that every TLS connection uses.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let provider = Arc::new(aws_lc_rs::default_provider());
            // For any other rustls client in the process (reqwest without
            // our config, for one): the same crypto, never ring's.
            let _ = aws_lc_rs::default_provider().install_default();
            provider
        })
        .clone()
}

/// The TLS settings for [`builder`].
pub fn tls_config() -> ClientConfig {
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    // reqwest is built without HTTP/2.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// A reqwest client builder with [`tls_config`]. Every client is built from
/// this one.
pub fn builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(tls_config())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn the_key_exchange_is_post_quantum_first() {
        let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768), "{groups:?}");
        // Servers without ML-KEM still get a classic key exchange.
        assert!(groups.contains(&NamedGroup::X25519));
        let config = tls_config();
        assert_eq!(config.crypto_provider().kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn clients_build() {
        assert!(builder().build().is_ok());
    }

    /// A TLS 1.3 handshake in memory with a server that offers `groups`;
    /// returns the key exchange it agreed on.
    fn handshake(groups: &[NamedGroup]) -> NamedGroup {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::{ClientConnection, ServerConfig, ServerConnection};

        let cert = rcgen::generate_simple_self_signed(vec!["sync.example".to_string()]).unwrap();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

        let mut server_provider = aws_lc_rs::default_provider();
        server_provider.kx_groups.retain(|g| groups.contains(&g.name()));
        let server = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();

        // The apps' settings, with this test certificate as the only root.
        let mut roots = RootCertStore::empty();
        roots.add(der).unwrap();
        let client = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut client =
            ClientConnection::new(Arc::new(client), ServerName::try_from("sync.example").unwrap()).unwrap();
        let mut server = ServerConnection::new(Arc::new(server)).unwrap();
        for _ in 0..10 {
            let mut buf = Vec::new();
            client.write_tls(&mut buf).unwrap();
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets().unwrap();
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "the handshake did not finish");
        client.negotiated_key_exchange_group().unwrap().name()
    }

    #[test]
    fn agrees_on_x25519mlkem768_with_a_server_that_knows_it() {
        assert_eq!(handshake(&[NamedGroup::X25519MLKEM768, NamedGroup::X25519]), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn still_connects_to_a_server_without_ml_kem() {
        assert_eq!(handshake(&[NamedGroup::X25519]), NamedGroup::X25519);
        assert_eq!(handshake(&[NamedGroup::secp256r1]), NamedGroup::secp256r1);
    }
}
