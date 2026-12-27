// SPDX-License-Identifier: MPL-2.0
// SPDX-FileCopyrightText: 2025-2026 Yurii Arkhanhelskyi
//! An early prototype of a local SOCKS5 entry for protocols that are not HTTP.
//!
//! An application that already has a proxy setting (Delta Chat, SimpleX)
//! points it here and is not changed. The application does its own TLS and
//! checks the server's certificate itself; this module sees only the
//! ClientHello and the encrypted bytes after it.
//!
//! The entry is not a general proxy:
//! - it needs the user name and the random password returned at start;
//! - it connects only to the `tcp://host:port` services named in the signed
//!   list, and refuses everything else;
//! - it carries only TLS that starts at once. STARTTLS is refused.
//!
//! A filter usually lets TCP connect and then drops the ClientHello, so a TCP
//! connection proves nothing. Paths therefore race with the application's
//! ClientHello: each path in turn gets a copy, and the first one to bring back
//! an answer from the server carries the connection. A copy is harmless: only
//! the winner's handshake can be completed. A ClientHello that carries early
//! data is the exception, because early data may be acted upon twice; it goes
//! over one path only.
//!
//! Handshakes that show the same server name to the network are kept at least
//! [`SAME_NAME_GAP`] apart, for filters that count quick handshakes to one
//! name.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::endpoints::{EndpointList, PathKind, PathSpec};
use crate::proxy::{Policy, dial, now_ms_system, stopped, tls_connector, token_eq};

/// Least time between two handshakes that show the same server name. The
/// filter described in June 2026 counts handshakes less than about 400 ms
/// apart.
pub const SAME_NAME_GAP: Duration = Duration::from_millis(500);

/// User name the application must present, together with the password.
pub const USER: &str = "seylock";

const LOCAL_TIMEOUT: Duration = Duration::from_secs(15);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
const ANSWER_TIMEOUT_EXPENSIVE: Duration = Duration::from_secs(12);
/// Some filters let the ServerHello through and freeze what follows.
const STALL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HELLO: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 64;

const REPLY_OK: u8 = 0;
const REPLY_NOT_ALLOWED: u8 = 2;

/// Handle to a running entry. Dropping it closes the listener and every open
/// connection.
pub struct StreamHandle {
    /// TCP port on `127.0.0.1`.
    pub port: u16,
    /// Random password that goes with [`USER`].
    pub password: String,
    policy: Arc<Mutex<Policy>>,
    generation: Arc<AtomicU64>,
    _shutdown: watch::Sender<()>,
}

impl StreamHandle {
    /// The address to put into the application's proxy setting.
    pub fn url(&self) -> String {
        format!("socks5://{USER}:{}@127.0.0.1:{}", self.password, self.port)
    }

    /// Returns a snapshot of the current policy.
    pub async fn policy(&self) -> Policy {
        self.policy.lock().await.clone()
    }

    /// Modifies the policy in place, for connections that start afterwards.
    pub async fn update_policy(&self, f: impl FnOnce(&mut Policy)) {
        let mut policy = self.policy.lock().await;
        f(&mut policy);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
struct Shared {
    password: String,
    policy: Arc<Mutex<Policy>>,
    generation: Arc<AtomicU64>,
    tls: TlsConnector,
    /// When the next handshake showing a given name may start.
    names: Arc<Mutex<HashMap<String, Instant>>>,
}

impl Shared {
    async fn note(&self, generation: u64, idx: usize, ok: bool) {
        let mut policy = self.policy.lock().await;
        if self.generation.load(Ordering::SeqCst) == generation {
            policy.note(idx, ok, now_ms_system());
        }
    }

    /// Waits for this name's turn.
    async fn turn(&self, name: &str) {
        let at = {
            let mut names = self.names.lock().await;
            let now = Instant::now();
            names.retain(|_, next| *next > now);
            let at = names.get(name).copied().unwrap_or(now);
            names.insert(name.to_string(), at + SAME_NAME_GAP);
            at
        };
        tokio::time::sleep_until(at).await;
    }
}

/// Starts the entry on loopback with a random port and password.
pub async fn start(policy: Policy) -> std::io::Result<StreamHandle> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let password = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 24]>());
    let policy = Arc::new(Mutex::new(policy));
    let generation = Arc::new(AtomicU64::new(0));
    let (tx, rx) = watch::channel(());
    let shared = Shared {
        password: password.clone(),
        policy: policy.clone(),
        generation: generation.clone(),
        tls: tls_connector(),
        names: Arc::default(),
    };
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tokio::spawn(async move {
        let stop = stopped(rx.clone());
        tokio::pin!(stop);
        loop {
            let slot = slots.clone().acquire_owned().await;
            tokio::select! {
                _ = &mut stop => break,
                accepted = listener.accept() => {
                    let Ok((client, _)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    };
                    let shared = shared.clone();
                    let rx = rx.clone();
                    tokio::spawn(async move {
                        let _slot = slot;
                        tokio::select! {
                            _ = stopped(rx) => {}
                            result = serve(shared, client) => if let Err(e) = result {
                                tracing::debug!(target: "seylock", "stream: {e}");
                            }
                        }
                    });
                }
            }
        }
    });
    Ok(StreamHandle {
        port,
        password,
        policy,
        generation,
        _shutdown: tx,
    })
}

/// Whether the signed list names `tcp://host:port` as a service; returns the
/// service's name.
fn service_for(list: &EndpointList, host: &str, port: u16) -> Option<String> {
    list.services.iter().find_map(|(name, base)| {
        let (h, p) = parse_tcp(base)?;
        (h.eq_ignore_ascii_case(host) && p == port).then(|| name.clone())
    })
}

fn parse_tcp(base: &str) -> Option<(&str, u16)> {
    let (host, port) = base.strip_prefix("tcp://")?.rsplit_once(':')?;
    let port = port.parse().ok()?;
    (!host.is_empty()).then_some((host, port))
}

/// One way to carry this connection.
struct Candidate {
    idx: usize,
    route: Route,
    /// Server name the network sees.
    shown: String,
}

enum Route {
    /// TCP to an address; the application's TLS runs directly over it.
    Tcp { host: String, port: u16 },
    /// Outer TLS to a volunteer, the application's TLS inside.
    Volunteer { host: String, port: u16 },
    /// Another SOCKS5 proxy.
    Socks {
        addr: std::net::SocketAddr,
        host: String,
        port: u16,
    },
}

impl Candidate {
    /// `None` when the path cannot carry a raw stream for `service`.
    fn new(idx: usize, spec: &PathSpec, service: &str, host: &str, port: u16) -> Option<Candidate> {
        let mut shown = host.to_ascii_lowercase();
        let route = match spec {
            PathSpec::Direct => Route::Tcp {
                host: host.into(),
                port,
            },
            PathSpec::Ip { ip } => Route::Tcp {
                host: ip.clone(),
                port,
            },
            PathSpec::Mirror { ip, .. } => {
                let (h, p) = parse_tcp(spec.target_base(service)?)?;
                Route::Tcp {
                    host: ip.clone().unwrap_or_else(|| h.into()),
                    port: p,
                }
            }
            PathSpec::Proxy { host: h, port: p } => {
                shown = h.to_ascii_lowercase();
                Route::Volunteer {
                    host: h.clone(),
                    port: *p,
                }
            }
            PathSpec::Socks { addr } => {
                shown = addr.clone();
                Route::Socks {
                    addr: addr.parse().ok()?,
                    host: host.into(),
                    port,
                }
            }
            // A CDN ends TLS itself, so it cannot carry the application's.
            // Tor is left out of the prototype.
            PathSpec::Cdn { .. } | PathSpec::Tor => return None,
        };
        Some(Candidate { idx, route, shown })
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type BoxStream = Box<dyn Stream>;

async fn serve(shared: Shared, mut client: TcpStream) -> Result<(), String> {
    client.set_nodelay(true).ok();
    let (host, port) = tokio::time::timeout(
        LOCAL_TIMEOUT,
        greet(&mut client, shared.password.as_bytes()),
    )
    .await
    .map_err(|_| "local timeout".to_string())??;
    let (policy, generation) = {
        let policy = shared.policy.lock().await;
        (policy.clone(), shared.generation.load(Ordering::SeqCst))
    };
    let Some(service) = service_for(&policy.list, &host, port) else {
        reply(&mut client, REPLY_NOT_ALLOWED).await?;
        return Err(format!("{host}:{port} is not in the list"));
    };
    // The answer has to come before the ClientHello can be read.
    reply(&mut client, REPLY_OK).await?;
    let hello = tokio::time::timeout(LOCAL_TIMEOUT, read_hello(&mut client))
        .await
        .map_err(|_| "no ClientHello".to_string())??;

    let mut queue: VecDeque<Candidate> = policy
        .order(now_ms_system())
        .into_iter()
        .filter_map(|idx| Candidate::new(idx, &policy.list.paths[idx], &service, &host, port))
        .collect();
    if hello.early_data {
        queue.truncate(1);
    }
    let (idx, upstream, answer) = race(&shared, queue, &policy, generation, &hello.bytes).await?;
    tracing::debug!(target: "seylock", "stream {service}: {}", policy.list.paths[idx].kind().as_str());
    client.write_all(&answer).await.map_err(text)?;
    relay(&shared, generation, idx, client, upstream).await;
    Ok(())
}

fn text(e: std::io::Error) -> String {
    e.to_string()
}

/// SOCKS5 with a user name and password (RFC 1928, RFC 1929), CONNECT only.
async fn greet(client: &mut TcpStream, password: &[u8]) -> Result<(String, u16), String> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await.map_err(text)?;
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await.map_err(text)?;
    if head[0] != 5 || !methods.contains(&2) {
        client.write_all(&[5, 0xff]).await.map_err(text)?;
        return Err("a password is required".into());
    }
    client.write_all(&[5, 2]).await.map_err(text)?;

    client.read_exact(&mut head).await.map_err(text)?;
    let mut user = vec![0u8; head[1] as usize];
    client.read_exact(&mut user).await.map_err(text)?;
    let mut given = vec![0u8; client.read_u8().await.map_err(text)? as usize];
    client.read_exact(&mut given).await.map_err(text)?;
    let ok = token_eq(&user, USER.as_bytes()) & token_eq(&given, password);
    client.write_all(&[1, u8::from(!ok)]).await.map_err(text)?;
    if !ok {
        return Err("wrong password".into());
    }

    let mut request = [0u8; 4];
    client.read_exact(&mut request).await.map_err(text)?;
    let host = match request[3] {
        1 => {
            let mut a = [0u8; 4];
            client.read_exact(&mut a).await.map_err(text)?;
            Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut name = vec![0u8; client.read_u8().await.map_err(text)? as usize];
            client.read_exact(&mut name).await.map_err(text)?;
            String::from_utf8(name).map_err(|_| "host name".to_string())?
        }
        4 => {
            let mut a = [0u8; 16];
            client.read_exact(&mut a).await.map_err(text)?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return Err("address type".into()),
    };
    let port = client.read_u16().await.map_err(text)?;
    if request[0] != 5 || request[1] != 1 {
        reply(client, 7).await?;
        return Err("only CONNECT is supported".into());
    }
    Ok((host, port))
}

async fn reply(client: &mut TcpStream, code: u8) -> Result<(), String> {
    client
        .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(text)
}

struct Hello {
    bytes: Vec<u8>,
    early_data: bool,
}

/// Reads whole TLS records until they hold a complete ClientHello.
async fn read_hello(client: &mut TcpStream) -> Result<Hello, String> {
    let mut bytes = Vec::new();
    let mut message = Vec::new();
    loop {
        let mut head = [0u8; 5];
        client.read_exact(&mut head).await.map_err(text)?;
        let len = u16::from_be_bytes([head[3], head[4]]) as usize;
        if head[0] != 22 || head[1] != 3 || len == 0 || bytes.len() + len > MAX_HELLO {
            return Err("not a TLS ClientHello".into());
        }
        let mut record = vec![0u8; len];
        client.read_exact(&mut record).await.map_err(text)?;
        bytes.extend_from_slice(&head);
        bytes.extend_from_slice(&record);
        message.extend_from_slice(&record);
        if message.first() != Some(&1) {
            return Err("not a TLS ClientHello".into());
        }
        if message.len() < 4 {
            continue;
        }
        let need = 4 + u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
        if message.len() >= need {
            let early_data = has_extension(&message[4..need], 42).ok_or("malformed ClientHello")?;
            return Ok(Hello { bytes, early_data });
        }
    }
}

/// Whether a ClientHello body has extension `wanted`; `None` if malformed.
fn has_extension(body: &[u8], wanted: u16) -> Option<bool> {
    let u16_at = |i: usize| Some(u16::from_be_bytes([*body.get(i)?, *body.get(i + 1)?]));
    let mut at = 34; // version and random
    at += 1 + *body.get(at)? as usize; // session id
    at += 2 + u16_at(at)? as usize; // cipher suites
    at += 1 + *body.get(at)? as usize; // compression methods
    if at == body.len() {
        return Some(false);
    }
    let end = at + 2 + u16_at(at)? as usize;
    at += 2;
    if end > body.len() {
        return None;
    }
    while at + 4 <= end {
        if u16_at(at)? == wanted {
            return Some(true);
        }
        at += 4 + u16_at(at + 2)? as usize;
    }
    (at == end).then_some(false)
}

/// Sends the ClientHello over the paths in turn; the first to answer wins.
async fn race(
    shared: &Shared,
    mut queue: VecDeque<Candidate>,
    policy: &Policy,
    generation: u64,
    hello: &[u8],
) -> Result<(usize, BoxStream, Vec<u8>), String> {
    let hello: Arc<[u8]> = hello.into();
    let mut attempts = JoinSet::new();
    let mut last_err = String::from("no path leads to this service");
    let mut next_start = Instant::now();
    loop {
        let room = !queue.is_empty() && attempts.len() < policy.race.parallel();
        if room && (attempts.is_empty() || Instant::now() >= next_start) {
            let candidate = queue.pop_front().expect("queue is not empty");
            let (shared, hello) = (shared.clone(), hello.clone());
            let cheap = matches!(
                policy.list.paths[candidate.idx].kind(),
                PathKind::Direct | PathKind::Ip
            );
            attempts.spawn(async move {
                shared.turn(&candidate.shown).await;
                let limit = if cheap {
                    ANSWER_TIMEOUT
                } else {
                    ANSWER_TIMEOUT_EXPENSIVE
                };
                let result =
                    tokio::time::timeout(limit, attempt(&shared, &candidate.route, &hello))
                        .await
                        .unwrap_or_else(|_| Err("no answer".into()));
                (candidate.idx, result)
            });
            next_start = Instant::now() + policy.race.delay();
            continue;
        }
        if attempts.is_empty() {
            return Err(last_err);
        }
        tokio::select! {
            joined = attempts.join_next() => match joined {
                Some(Ok((idx, Ok((stream, answer))))) => return Ok((idx, stream, answer)),
                Some(Ok((idx, Err(e)))) => {
                    last_err = format!("{}: {e}", policy.list.paths[idx].kind().as_str());
                    shared.note(generation, idx, false).await;
                    next_start = Instant::now();
                }
                Some(Err(e)) => last_err = e.to_string(),
                None => {}
            },
            _ = tokio::time::sleep_until(next_start), if room => {}
        }
    }
}

async fn attempt(
    shared: &Shared,
    route: &Route,
    hello: &[u8],
) -> Result<(BoxStream, Vec<u8>), String> {
    let mut stream: BoxStream = match route {
        Route::Tcp { host, port } => {
            let tcp = dial(host, *port).await.map_err(text)?;
            tcp.set_nodelay(true).ok();
            Box::new(tcp)
        }
        Route::Volunteer { host, port } => {
            let tcp = dial(host, *port).await.map_err(text)?;
            tcp.set_nodelay(true).ok();
            let name = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
            Box::new(shared.tls.connect(name, tcp).await.map_err(text)?)
        }
        Route::Socks { addr, host, port } => Box::new(
            tokio_socks::tcp::Socks5Stream::connect(*addr, (host.as_str(), *port))
                .await
                .map_err(|e| e.to_string())?,
        ),
    };
    stream.write_all(hello).await.map_err(text)?;
    stream.flush().await.map_err(text)?;
    let mut answer = vec![0u8; 16 * 1024];
    let n = stream.read(&mut answer).await.map_err(text)?;
    // Anything but a handshake record (a reset, an alert, a page from the
    // provider) means this path does not lead to the server.
    if n == 0 || answer[0] != 22 {
        return Err("no ServerHello".into());
    }
    answer.truncate(n);
    Ok((stream, answer))
}

/// Copies bytes both ways. The path is remembered as working only once the
/// server has answered something after the application's second flight.
async fn relay(
    shared: &Shared,
    generation: u64,
    idx: usize,
    client: TcpStream,
    upstream: BoxStream,
) {
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut up_r, mut up_w) = tokio::io::split(upstream);
    let second_flight = AtomicBool::new(false);
    let sent = tokio::sync::Notify::new();
    let proven = AtomicBool::new(false);

    let up = async {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n) = client_r.read(&mut buf).await {
            if n == 0 || up_w.write_all(&buf[..n]).await.is_err() || up_w.flush().await.is_err() {
                break;
            }
            if !second_flight.swap(true, Ordering::SeqCst) {
                sent.notify_one();
            }
        }
        up_w.shutdown().await.ok();
    };
    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n) = up_r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if second_flight.load(Ordering::SeqCst) && !proven.swap(true, Ordering::SeqCst) {
                shared.note(generation, idx, true).await;
            }
            if client_w.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        client_w.shutdown().await.ok();
    };
    let stalled = async {
        sent.notified().await;
        tokio::time::sleep(STALL_TIMEOUT).await;
        if proven.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = async { tokio::join!(up, down) } => {}
        _ = stalled => shared.note(generation, idx, false).await,
    }
}
