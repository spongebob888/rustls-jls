use core::time;
use std::fmt::format;
use std::i32::MAX;
use std::io::{Error, ErrorKind, Read, Write, stdout};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread::{self, sleep};

use rcgen::Issuer;
use rustls::jls::JlsState;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::Acceptor;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, jls::JlsClientConfig, jls::JlsServerConfig,
};

fn client_one_rtt(mut config: ClientConfig, port: u16) {
    // Allow using SSLKEYLOGFILE.
    config.key_log = Arc::new(rustls::KeyLogFile::new());
    config.jls_config = JlsClientConfig::new("123", "123");

    let server_name = "localhost".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut sock = TcpStream::connect(format!("localhost:{}", port)).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    let test_vector = b"test";
    tls.write_all(test_vector).unwrap();
    assert!(matches!(
        tls.conn.jls_state(),
        rustls::jls::JlsState::AuthSuccess(_)
    ));
    assert!(tls.conn.is_early_data_accepted() == false);
    let ciphersuite = tls
        .conn
        .negotiated_cipher_suite()
        .unwrap();
    writeln!(
        &mut std::io::stderr(),
        "Current ciphersuite: {:?}",
        ciphersuite.suite()
    )
    .unwrap();
    let mut plaintext = [0; 100];
    let len = tls.read(&mut plaintext).unwrap();
    assert!(plaintext[..len] == *test_vector);
    log::info!("client read:{:?}", plaintext);
    stdout().write_all(&plaintext).unwrap();

    tls.flush().unwrap();
}

fn client_zero_rtt(mut config: ClientConfig, port: u16) {
    // Allow using SSLKEYLOGFILE.
    config.key_log = Arc::new(rustls::KeyLogFile::new());
    config.jls_config = JlsClientConfig::new("123", "123");

    let server_name = "localhost".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut sock = TcpStream::connect(format!("localhost:{}", port)).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    let test_vector = b"test";
    tls.write_all(test_vector).unwrap();
    assert!(matches!(tls.conn.jls_state(), JlsState::AuthSuccess(_)));
    assert!(tls.conn.is_early_data_accepted() == true);
    let ciphersuite = tls
        .conn
        .negotiated_cipher_suite()
        .unwrap();

    let mut plaintext = [0; 100];
    let len = tls.read(&mut plaintext).unwrap();
    assert!(plaintext[..len] == *test_vector);
    log::info!("client read:{:?}", plaintext);
    stdout().write_all(&plaintext).unwrap();

    tls.flush().unwrap();
}

fn client_wrong_passwd(mut config: ClientConfig, port: u16) {
    // Allow using SSLKEYLOGFILE.
    config.key_log = Arc::new(rustls::KeyLogFile::new());
    config.jls_config = JlsClientConfig::new("1238", "123");

    let server_name = "localhost".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut sock = TcpStream::connect(format!("localhost:{}", port)).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    let test_vector = b"test";
    tls.write_all(test_vector).unwrap();
    assert!(matches!(tls.conn.jls_state(), JlsState::AuthFailed(_)));
    assert!(tls.conn.is_early_data_accepted() == false);

    // let mut plaintext = [0; 100];
    // let len = tls.read(&mut plaintext).unwrap();

    // log::info!("client read:{:?}", plaintext);
    return;
}
use std::env;
use std::error::Error as StdError;

use std::net::TcpListener;

use rustls::pki_types::pem::PemObject;

fn server_upstream(mut config: ServerConfig, port: u16, iter: u32, jls: bool) {
    //config.jls_config = JlsServerConfig::new("123", "123", "localhost::5443");

    let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
    config.jls_config =
        JlsServerConfig::new("123".into(), "1".into(), Some("localhost:443".into()), None)
            .add_user("123".into(), "123".into())
            .into();
    let mut cfg = Arc::new(config);

    for n in 0..iter {
        let (mut stream, _) = listener.accept().unwrap();
        let cfg = cfg.clone();
        thread::spawn(move || {
            let mut conn = rustls::ServerConnection::new(cfg).unwrap();

            let mut buf = [0; 64];
            let mut len = 0;
            loop {
                thread::sleep(time::Duration::from_millis(100));
                conn.complete_io(&mut stream).unwrap();
                match conn.reader().read(&mut buf) {
                    Err(e) => {
                        if e.kind() != ErrorKind::WouldBlock {
                            panic!("{}", e);
                        }
                    }
                    Ok(l) => {
                        len = l;
                        break;
                    }
                }
                assert!((matches!(conn.jls_state(), JlsState::AuthSuccess(_))));
                assert!(conn.jls_chosen_user().unwrap().user_iv == "123");
            }
            log::info!(
                "Received message `from client: {:?}",
                String::from_utf8(buf[..len].to_vec())
            );

            conn.writer()
                .write_all(&buf[..len])
                .unwrap();

            conn.complete_io(&mut stream).unwrap();
        });
    }

    ()
}

struct TestPki {
    server_cert_der: CertificateDer<'static>,
    server_key_der: PrivateKeyDer<'static>,
    ca_cert: CertificateDer<'static>,
}
impl TestPki {
    fn new() -> Self {
        let alg = &rcgen::PKCS_ECDSA_P256_SHA256;
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Provider Server Example");
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Example CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_key = rcgen::KeyPair::generate_for(alg).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        // Create a server end entity cert issued by the CA.
        let mut server_ee_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        server_ee_params.is_ca = rcgen::IsCa::NoCa;
        server_ee_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = rcgen::KeyPair::generate_for(alg).unwrap();
        let server_cert = server_ee_params
            .signed_by(&server_key, &issuer)
            .unwrap();
        Self {
            server_cert_der: server_cert.into(),
            // TODO(XXX): update below once https://github.com/rustls/rcgen/issues/260 is resolved.
            server_key_der: PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            ca_cert: ca_cert.into(),
        }
    }
    fn server_config(self) -> ServerConfig {
        let mut server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![self.server_cert_der.clone()], self.server_key_der)
            .unwrap();
        server_config.max_early_data_size = std::u32::MAX;

        server_config.key_log = Arc::new(rustls::KeyLogFile::new());

        server_config
    }
    fn client_config(&self) -> ClientConfig {
        let mut rt = RootCertStore::empty();
        //rt.add_parsable_certificates(vec![self.ca_cert.clone()]);
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(rt)
            .with_no_client_auth();
        cfg.enable_early_data = true;
        cfg
    }
}

#[test]
fn test_true_jls_server() {
    let _ = env_logger::try_init();
    let pki = TestPki::new();
    let client_config = pki.client_config();
    let server_up = thread::spawn(|| server_upstream(pki.server_config(), 4443, 3, true));

    thread::sleep(time::Duration::from_millis(100));
    client_one_rtt(client_config.clone(), 4443);
    let cfg = client_config.clone();
    let client_jls = thread::spawn(move || {
        client_zero_rtt(cfg, 4443);
        log::info!("zero-rtt check passed");
    });
    client_zero_rtt(client_config, 4443);

    server_up.join().unwrap();
    client_jls.join().unwrap();
}

#[test]
fn test_extract_jls_user_from_resumed_session() {
    const EARLY_DATA: &[u8] = b"early data";
    let username = "test-jls-user";
    let previous_password = "previous-test-password";
    let current_password = "current-test-password";
    let pki = TestPki::new();
    let mut client_config = pki.client_config();
    client_config.jls_config = JlsClientConfig::new(previous_password, username);
    let client_config = Arc::new(client_config);

    let mut server_config = pki.server_config();
    server_config.jls_config =
        JlsServerConfig::new(previous_password.into(), username.into(), None, None).into();
    let server_name: rustls::pki_types::ServerName<'static> = "localhost".try_into().unwrap();
    let mut client =
        rustls::ClientConnection::new(client_config.clone(), server_name.clone()).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server_config.clone())).unwrap();

    transfer_tls(&mut client, &mut server);
    transfer_tls(&mut server, &mut client);
    transfer_tls(&mut client, &mut server);
    transfer_tls(&mut server, &mut client);
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(server.handshake_kind(), Some(rustls::HandshakeKind::Full));
    assert_eq!(
        server.jls_chosen_user(),
        Some(&client_config.jls_config.user)
    );

    // Keep the previous credential valid for ClientHello authentication while
    // making the current credential the first match for the stored username.
    server_config.jls_config =
        JlsServerConfig::new(current_password.into(), username.into(), None, None)
            .add_user(previous_password.into(), username.into())
            .into();
    let current_user = server_config.jls_config.users[0].clone();
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
    let mut client = rustls::ClientConnection::new(client_config, server_name).unwrap();
    client
        .early_data()
        .unwrap()
        .write_all(EARLY_DATA)
        .unwrap();

    transfer_tls(&mut client, &mut server);

    assert_eq!(
        server.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    assert_eq!(server.jls_chosen_user(), Some(&current_user));
    let mut received = [0; EARLY_DATA.len()];
    server
        .early_data()
        .unwrap()
        .read_exact(&mut received)
        .unwrap();
    assert_eq!(&received, EARLY_DATA);
}

fn transfer_tls(
    sender: &mut rustls::ConnectionCommon<impl rustls::SideData>,
    receiver: &mut rustls::ConnectionCommon<impl rustls::SideData>,
) {
    let mut messages = Vec::new();
    sender.write_tls(&mut messages).unwrap();
    let mut messages = messages.as_slice();
    while !messages.is_empty() {
        let read = receiver
            .read_tls(&mut messages)
            .unwrap();
        assert!(read > 0);
        receiver.process_new_packets().unwrap();
    }
}

#[test]
fn test_false_jls_server() {
    let _ = env_logger::try_init();
    let pki = TestPki::new();
    let mut client_config = pki.client_config();
    //client_config.jls_config.user_pwd = "123".into();
    let server_up = thread::spawn(|| server_upstream(pki.server_config(), 4445, 1, false));

    thread::sleep(time::Duration::from_millis(100));
    let client_jls = thread::spawn(move || {
        client_wrong_passwd(client_config.clone(), 4445);
    });

    let _ = server_up.join();

    thread::sleep(time::Duration::from_millis(2000));
}

#[test]
fn test_hello_retry_request_with_jls_enabled_falls_back_to_forwarding() {
    let _ = env_logger::try_init();
    use rustls::crypto::aws_lc_rs::kx_group::{SECP384R1, X25519};

    let password = "test-jls-password";
    let iv = "test-jls-iv";
    let upstream = "127.0.0.1:443";
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let pki = TestPki::new();

    // The client only sends a key share for its first group, while the server
    // selects X25519. Ordinarily this would cause a HelloRetryRequest.
    let mut client_config = ClientConfig::builder_with_provider(
        rustls::crypto::CryptoProvider {
            kx_groups: vec![SECP384R1, X25519],
            ..provider.clone()
        }
        .into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth();
    client_config.jls_config = JlsClientConfig::new(password, iv);

    let mut server_config = ServerConfig::builder_with_provider(
        rustls::crypto::CryptoProvider {
            kx_groups: vec![X25519],
            ..provider
        }
        .into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![pki.server_cert_der], pki.server_key_der)
    .unwrap();
    server_config.jls_config = Arc::new(JlsServerConfig::new(
        password.into(),
        iv.into(),
        Some(upstream.into()),
        None,
    ));

    let server_name = "localhost".try_into().unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(client_config), server_name).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();

    let mut client_hello = Vec::new();
    assert!(
        client
            .write_tls(&mut client_hello)
            .unwrap()
            > 200
    );
    server
        .read_tls(&mut client_hello.as_slice())
        .unwrap();
    server.process_new_packets().unwrap();

    assert!(matches!(
        server.jls_state(),
        JlsState::AuthFailed(Some(addr)) if addr == upstream
    ));
    assert_eq!(server.handshake_kind(), None);
    assert!(!server.wants_write(), "server unexpectedly emitted an HRR");
}

#[test]
fn test_jls_client_marks_auth_failed_on_hello_retry_request_from_tls_server() {
    let _ = env_logger::try_init();
    use rustls::HandshakeKind;
    use rustls::crypto::aws_lc_rs::kx_group::{SECP384R1, X25519};

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let pki = TestPki::new();
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca_cert.clone()).unwrap();

    // A JLS client sends a SECP384R1 key share first, while this ordinary TLS
    // server selects X25519 and therefore responds with HelloRetryRequest.
    let mut client_config = ClientConfig::builder_with_provider(
        rustls::crypto::CryptoProvider {
            kx_groups: vec![SECP384R1, X25519],
            ..provider.clone()
        }
        .into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_config.jls_config = JlsClientConfig::new("test-jls-password", "test-jls-iv");

    let mut server_config = ServerConfig::builder_with_provider(
        rustls::crypto::CryptoProvider {
            kx_groups: vec![X25519],
            ..provider
        }
        .into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![pki.server_cert_der], pki.server_key_der)
    .unwrap();
    server_config.jls_config = Arc::new(JlsServerConfig::default().enable(false));

    let server_name = "localhost".try_into().unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(client_config), server_name).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();

    let mut client_hello = Vec::new();
    client
        .write_tls(&mut client_hello)
        .unwrap();
    server
        .read_tls(&mut client_hello.as_slice())
        .unwrap();
    server.process_new_packets().unwrap();

    assert!(matches!(server.jls_state(), JlsState::Disabled));
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );

    let mut hello_retry_request = Vec::new();
    server
        .write_tls(&mut hello_retry_request)
        .unwrap();
    assert!(!hello_retry_request.is_empty());
    client
        .read_tls(&mut hello_retry_request.as_slice())
        .unwrap();
    client.process_new_packets().unwrap();

    assert!(matches!(client.jls_state(), JlsState::AuthFailed(None)));
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert!(
        client.wants_write(),
        "client did not produce the retry ClientHello"
    );

    for _ in 0..10 {
        if client.wants_write() {
            let mut client_messages = Vec::new();
            client
                .write_tls(&mut client_messages)
                .unwrap();
            server
                .read_tls(&mut client_messages.as_slice())
                .unwrap();
            server.process_new_packets().unwrap();
        }

        if server.wants_write() {
            let mut server_messages = Vec::new();
            server
                .write_tls(&mut server_messages)
                .unwrap();
            client
                .read_tls(&mut server_messages.as_slice())
                .unwrap();
            client.process_new_packets().unwrap();
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }

    assert!(!client.is_handshaking(), "client handshake did not finish");
    assert!(!server.is_handshaking(), "server handshake did not finish");
    assert!(matches!(client.jls_state(), JlsState::AuthFailed(None)));
    assert!(matches!(server.jls_state(), JlsState::Disabled));
}
