// SPDX-License-Identifier: MPL-2.0
// SPDX-FileCopyrightText: 2025-2026 Yurii Arkhanhelskyi
//! The SOCKS5 entry prototype (`stream-preview`): who may use it, where it
//! leads, and that a path which swallows the ClientHello is passed over.
//!
//! ```text
//! cargo test --features lab-roots,stream-preview --test stream
//! ```

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use seylock::endpoints::{EndpointList, PathSpec};
use seylock::proxy::Policy;
use seylock::stream::{self, StreamHandle, USER};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const NAME: &str = "mail.lab.test";

/// A TLS server that greets first, as IMAP does, and then echoes. Returns its
/// port and a client that trusts it.
async fn mail_server() -> (u16, TlsConnector) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![NAME.to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let provider = Arc::new(rustls_ring());
    let config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut tls = acceptor.accept(tcp).await.ok()?;
                tls.write_all(b"* OK ready\r\n").await.ok()?;
                let mut buf = [0u8; 1024];
                loop {
                    let n = tls.read(&mut buf).await.ok()?;
                    if n == 0 {
                        return Some(());
                    }
                    tls.write_all(&buf[..n]).await.ok()?;
                }
            });
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (port, TlsConnector::from(Arc::new(client)))
}

fn rustls_ring() -> tokio_rustls::rustls::crypto::CryptoProvider {
    tokio_rustls::rustls::crypto::ring::default_provider()
}

/// Accepts connections, reads, and never answers.
async fn black_hole() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            held.push(tcp);
        }
    });
    (port, count)
}

fn mirror(port: u16) -> PathSpec {
    PathSpec::Mirror {
        keys: None,
        relay: None,
        targets: [("mail".to_string(), format!("tcp://127.0.0.1:{port}"))].into(),
        ip: None,
    }
}

async fn entry(paths: Vec<PathSpec>) -> StreamHandle {
    let list = EndpointList::v2(
        1,
        i64::MAX / 2,
        [("mail".to_string(), format!("tcp://{NAME}:993"))].into(),
        paths,
    );
    let mut policy = Policy::new(list);
    policy.network_id = "test".into();
    stream::start(policy).await.unwrap()
}

/// SOCKS5 as an application speaks it. Returns the stream and the reply code,
/// or `None` if the password was refused.
async fn socks(port: u16, password: &str, host: &str, to: u16) -> Option<(TcpStream, u8)> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    s.write_all(&[5, 1, 2]).await.unwrap();
    let mut two = [0u8; 2];
    s.read_exact(&mut two).await.unwrap();
    assert_eq!(two, [5, 2]);
    let mut auth = vec![1, USER.len() as u8];
    auth.extend_from_slice(USER.as_bytes());
    auth.push(password.len() as u8);
    auth.extend_from_slice(password.as_bytes());
    s.write_all(&auth).await.unwrap();
    s.read_exact(&mut two).await.unwrap();
    if two != [1, 0] {
        return None;
    }
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&to.to_be_bytes());
    s.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    Some((s, reply[1]))
}

/// One whole session: greeting, then an echo.
async fn session(h: &StreamHandle, tls: &TlsConnector) -> std::io::Result<()> {
    let (tcp, code) = socks(h.port, &h.password, NAME, 993).await.unwrap();
    assert_eq!(code, 0);
    let mut s = tls
        .connect(ServerName::try_from(NAME).unwrap(), tcp)
        .await?;
    let mut greeting = [0u8; 12];
    s.read_exact(&mut greeting).await?;
    s.write_all(b"ping").await?;
    let mut echo = [0u8; 4];
    s.read_exact(&mut echo).await?;
    assert_eq!(&echo, b"ping");
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_is_refused() {
    let h = entry(vec![PathSpec::Direct]).await;
    assert!(socks(h.port, "wrong", NAME, 993).await.is_none());
}

#[tokio::test]
async fn an_entry_without_a_password_is_not_offered() {
    let h = entry(vec![PathSpec::Direct]).await;
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, h.port))
        .await
        .unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut two = [0u8; 2];
    s.read_exact(&mut two).await.unwrap();
    assert_eq!(two, [5, 0xff]);
}

#[tokio::test]
async fn only_services_in_the_list_are_reached() {
    let h = entry(vec![PathSpec::Direct]).await;
    for (host, port) in [("other.lab.test", 993), (NAME, 25), ("127.0.0.1", 993)] {
        let (_, code) = socks(h.port, &h.password, host, port).await.unwrap();
        assert_eq!(code, 2, "{host}:{port}");
    }
}

#[tokio::test]
async fn a_path_that_swallows_the_hello_is_passed_over() {
    let (server, tls) = mail_server().await;
    let (hole, attempts) = black_hole().await;
    let h = entry(vec![mirror(hole), mirror(server)]).await;
    let started = Instant::now();
    session(&h, &tls).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(h.policy().await.current, Some(1));
    // The next connection goes straight to the path that worked.
    session(&h, &tls).await.unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn handshakes_with_one_name_are_kept_apart() {
    let (server, tls) = mail_server().await;
    let h = entry(vec![mirror(server)]).await;
    let started = Instant::now();
    let (a, b, c, d) = tokio::join!(
        session(&h, &tls),
        session(&h, &tls),
        session(&h, &tls),
        session(&h, &tls)
    );
    for r in [a, b, c, d] {
        r.unwrap();
    }
    // Four handshakes, three gaps.
    assert!(started.elapsed() >= stream::SAME_NAME_GAP * 3);
}

#[tokio::test]
async fn a_server_with_a_foreign_certificate_is_refused_by_the_application() {
    let (impostor, _) = mail_server().await;
    let (_, tls) = mail_server().await;
    let h = entry(vec![mirror(impostor)]).await;
    assert!(session(&h, &tls).await.is_err());
    assert_eq!(h.policy().await.current, None);
}

#[tokio::test]
async fn bytes_that_are_not_tls_go_nowhere() {
    let (hole, attempts) = black_hole().await;
    let h = entry(vec![mirror(hole)]).await;
    let (mut s, code) = socks(h.port, &h.password, NAME, 993).await.unwrap();
    assert_eq!(code, 0);
    s.write_all(b"EHLO example\r\n").await.unwrap();
    assert_eq!(s.read(&mut [0u8; 16]).await.unwrap_or(0), 0);
    assert_eq!(attempts.load(Ordering::SeqCst), 0);
}
