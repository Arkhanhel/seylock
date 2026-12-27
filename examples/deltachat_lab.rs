// SPDX-License-Identifier: MPL-2.0
// SPDX-FileCopyrightText: 2025-2026 Yurii Arkhanhelskyi
//! The network side of the Delta Chat lab; `tools/deltachat_lab.py` drives it
//! and runs the real Delta Chat core. See DELTACHAT_LAB.md.
//!
//! It runs, all on loopback:
//! - a gateway that stands in for a filtered network. Everything the client
//!   side sends goes through it, with SeyLock and without;
//! - a volunteer proxy outside the filter, which forwards only to the one
//!   server it is set up for;
//! - the SOCKS5 entry of SeyLock with a signed list of three ways:
//!   `direct`, `ip` and `proxy`.
//!
//! Commands, one per line on stdin, one JSON line in answer to each:
//! `filter open|name|address|june`, `fresh` (a new SeyLock entry), `none` (no
//! entry), `stats`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use seylock::endpoints::{self, EndpointList, PathSpec, signing_message_v2};
use seylock::proxy::Policy;
use seylock::stream::{self, StreamHandle};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

const VOLUNTEER: &str = "volunteer.lab.test";

/// The filter described on 6 June 2026 (habr.com/ru/articles/1044396): more
/// than 3 handshakes to one server name, less than 350 to 400 ms apart,
/// within 60 s, freeze that name for 120 s. The other two conditions, a
/// suspicious address and a suspicious fingerprint, are taken as met.
const JUNE_GAP: Duration = Duration::from_millis(400);
const JUNE_WINDOW: Duration = Duration::from_secs(60);
const JUNE_MAX: usize = 3;
const JUNE_FREEZE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Filter {
    /// Nothing is blocked.
    Open,
    /// A ClientHello with the server's name is dropped without a word.
    Name,
    /// Packets to the server's addresses are dropped.
    Address,
    June,
}

#[derive(Default)]
struct Seen {
    starts: Vec<Instant>,
    frozen_until: Option<Instant>,
}

struct Net {
    filter: Filter,
    /// Bumped by `filter`: connections made under the old rule are cut, as a
    /// change of network would.
    epoch: tokio::sync::watch::Sender<u64>,
    names: HashMap<String, Seen>,
    dropped: usize,
    frozen: usize,
}

struct Lab {
    server: String,
    server_ips: Vec<IpAddr>,
    volunteer: SocketAddr,
    net: Mutex<Net>,
}

impl Lab {
    /// Applies the filter to one ClientHello; false means the connection hangs.
    fn passes(&self, name: &str) -> bool {
        let mut net = self.net.lock().unwrap();
        let now = Instant::now();
        let filter = net.filter;
        let seen = net.names.entry(name.to_string()).or_default();
        seen.starts.push(now);
        match filter {
            Filter::Open | Filter::Address => true,
            Filter::Name => {
                let ok = name != self.server;
                net.dropped += usize::from(!ok);
                ok
            }
            Filter::June => {
                let recent: Vec<Instant> = seen
                    .starts
                    .iter()
                    .copied()
                    .filter(|t| now - *t < JUNE_WINDOW)
                    .collect();
                // The longest run of handshakes that follow each other closely.
                let mut run = 1;
                let mut longest = 1;
                for pair in recent.windows(2) {
                    run = if pair[1] - pair[0] < JUNE_GAP {
                        run + 1
                    } else {
                        1
                    };
                    longest = longest.max(run);
                }
                if longest > JUNE_MAX && seen.frozen_until.is_none_or(|t| t < now) {
                    seen.frozen_until = Some(now + JUNE_FREEZE);
                }
                let ok = seen.frozen_until.is_none_or(|t| t < now);
                net.frozen += usize::from(!ok);
                ok
            }
        }
    }

    fn is_frozen(&self, name: &str) -> bool {
        let net = self.net.lock().unwrap();
        net.names
            .get(name)
            .and_then(|s| s.frozen_until)
            .is_some_and(|t| t > Instant::now())
    }
}

/// The "network": SOCKS5 without a password, so that the Delta Chat core and
/// SeyLock enter it the same way.
async fn gateway(lab: Arc<Lab>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let lab = lab.clone();
            tokio::spawn(async move {
                let mut epoch = lab.net.lock().unwrap().epoch.subscribe();
                tokio::select! {
                    _ = through_gateway(lab, client) => {}
                    _ = epoch.changed() => {}
                }
            });
        }
    });
    addr
}

async fn through_gateway(lab: Arc<Lab>, mut client: TcpStream) -> std::io::Result<()> {
    client.set_nodelay(true)?;
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    client.write_all(&[5, 0]).await?;
    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    let host = match request[3] {
        1 => {
            let mut a = [0u8; 4];
            client.read_exact(&mut a).await?;
            Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            client.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            let mut name = vec![0u8; client.read_u8().await? as usize];
            client.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).to_string()
        }
    };
    let port = client.read_u16().await?;

    let addresses: Vec<SocketAddr> = if host == VOLUNTEER {
        vec![lab.volunteer]
    } else {
        tokio::net::lookup_host((host.as_str(), port))
            .await?
            .collect()
    };
    let filter = lab.net.lock().unwrap().filter;
    if filter == Filter::Address && addresses.iter().any(|a| lab.server_ips.contains(&a.ip())) {
        lab.net.lock().unwrap().dropped += 1;
        // The SYN gets no answer.
        std::future::pending::<()>().await;
    }
    let mut server = TcpStream::connect(addresses.as_slice()).await?;
    server.set_nodelay(true)?;
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;

    // TCP is up; the filter now looks at the first bytes.
    let mut first = vec![0u8; 16 * 1024];
    let n = client.read(&mut first).await?;
    first.truncate(n);
    if let Some(name) = server_name(&first) {
        if !lab.passes(&name) {
            std::future::pending::<()>().await;
        }
        server.write_all(&first).await?;
        let frozen = async {
            // The attempts that set the filter off are frozen too.
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if lab.is_frozen(&name) {
                    return;
                }
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            r = tokio::io::copy_bidirectional(&mut client, &mut server) => { r?; }
            _ = frozen => std::future::pending::<()>().await,
        }
        return Ok(());
    }
    server.write_all(&first).await?;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

/// Server name in a ClientHello.
fn server_name(b: &[u8]) -> Option<String> {
    let u16_at = |i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize);
    if *b.first()? != 22 || *b.get(5)? != 1 {
        return None;
    }
    let mut at = 5 + 4 + 34;
    at += 1 + *b.get(at)? as usize;
    at += 2 + u16_at(at)?;
    at += 1 + *b.get(at)? as usize;
    let end = at + 2 + u16_at(at)?;
    at += 2;
    while at + 4 <= end {
        let (kind, len) = (u16_at(at)?, u16_at(at + 2)?);
        if kind == 0 {
            let name = b.get(at + 9..at + 9 + u16_at(at + 7)?)?;
            return Some(String::from_utf8_lossy(name).to_ascii_lowercase());
        }
        at += 4 + len;
    }
    None
}

/// A volunteer proxy in the Signal format that serves one server only.
async fn volunteer(tls: TlsAcceptor, server: String) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (tls, server) = (tls.clone(), server.clone());
            tokio::spawn(async move {
                let mut outer = tls.accept(tcp).await.ok()?;
                let mut first = vec![0u8; 16 * 1024];
                let n = outer.read(&mut first).await.ok()?;
                if server_name(&first[..n])? != server {
                    return None;
                }
                let mut inner = TcpStream::connect((server.as_str(), 443)).await.ok()?;
                inner.set_nodelay(true).ok();
                inner.write_all(&first[..n]).await.ok()?;
                tokio::io::copy_bidirectional(&mut outer, &mut inner)
                    .await
                    .ok()
            });
        }
    });
    addr
}

/// A certificate for the volunteer, from an authority SeyLock is told to
/// trust for the lab only.
fn volunteer_tls() -> TlsAcceptor {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    seylock::lab::add_root(ca.der().to_vec());
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![VOLUNTEER.to_string()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

/// Signs a list the way a server's operator would, and verifies it the way
/// an application does.
fn signed_list(server: &str, ip: IpAddr, volunteer_port: u16) -> EndpointList {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let list = EndpointList::v2(
        now,
        now + 24 * 3600 * 1000,
        [("chatmail".to_string(), format!("tcp://{server}:443"))].into(),
        vec![
            PathSpec::Direct,
            PathSpec::Ip { ip: ip.to_string() },
            PathSpec::Proxy {
                host: VOLUNTEER.into(),
                port: volunteer_port,
            },
        ],
    );
    let key = SigningKey::from_bytes(&rand::random());
    let doc = serde_json::to_string(&list).unwrap();
    let signature = key.sign(&signing_message_v2(doc.as_bytes()));
    let envelope = json!({ "doc": doc, "sig_b64": B64.encode(signature.to_bytes()) });
    endpoints::verify_and_parse(
        &envelope.to_string(),
        &B64.encode(key.verifying_key().to_bytes()),
        now,
        0,
    )
    .expect("the list verifies")
}

#[tokio::main]
async fn main() {
    let server = std::env::args()
        .nth(1)
        .expect("usage: deltachat_lab <server>");
    let server_ips: Vec<IpAddr> = tokio::net::lookup_host((server.as_str(), 443))
        .await
        .expect("the server's name resolves")
        .map(|a| a.ip())
        .collect();
    let ip = *server_ips
        .iter()
        .find(|a| a.is_ipv4())
        .unwrap_or(&server_ips[0]);
    let volunteer = volunteer(volunteer_tls(), server.clone()).await;
    let lab = Arc::new(Lab {
        server: server.clone(),
        server_ips,
        volunteer,
        net: Mutex::new(Net {
            filter: Filter::Open,
            epoch: tokio::sync::watch::channel(0).0,
            names: HashMap::new(),
            dropped: 0,
            frozen: 0,
        }),
    });
    let gateway = gateway(lab.clone()).await;
    seylock::lab::set_gateway(Some(gateway));
    println!("{}", json!({ "network": format!("socks5://{gateway}") }));

    let mut entry: Option<StreamHandle> = None;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let answer = match line.trim() {
            // A SeyLock that remembers nothing.
            "fresh" => {
                let mut policy = Policy::new(signed_list(&server, ip, volunteer.port()));
                policy.network_id = "lab".into();
                let handle = stream::start(policy).await.unwrap();
                let url = handle.url();
                entry = Some(handle);
                json!({ "seylock": url })
            }
            "none" => {
                entry = None;
                json!({ "seylock": null })
            }
            "stats" => {
                let current = match &entry {
                    Some(h) => {
                        let p = h.policy().await;
                        p.current.map(|i| p.list.paths[i].kind().as_str())
                    }
                    None => None,
                };
                let net = lab.net.lock().unwrap();
                let names: HashMap<&String, _> = net
                    .names
                    .iter()
                    .map(|(name, s)| {
                        let gap = s.starts.windows(2).map(|p| (p[1] - p[0]).as_millis()).min();
                        (name, json!({ "handshakes": s.starts.len(), "min_gap_ms": gap.map(|g| g as u64) }))
                    })
                    .collect();
                json!({ "path": current, "names": names, "dropped": net.dropped, "frozen": net.frozen })
            }
            other => {
                let filter = match other.strip_prefix("filter ") {
                    Some("open") => Some(Filter::Open),
                    Some("name") => Some(Filter::Name),
                    Some("address") => Some(Filter::Address),
                    Some("june") => Some(Filter::June),
                    _ => None,
                };
                match filter {
                    Some(filter) => {
                        let mut net = lab.net.lock().unwrap();
                        net.filter = filter;
                        net.names.clear();
                        net.dropped = 0;
                        net.frozen = 0;
                        net.epoch.send_modify(|e| *e += 1);
                        json!({ "filter": format!("{filter:?}").to_lowercase() })
                    }
                    None => json!({ "error": "unknown command" }),
                }
            }
        };
        println!("{answer}");
    }
}
