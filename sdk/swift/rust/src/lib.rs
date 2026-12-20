//! The interface between the Swift package and the Rust SDKs, pfrelay
//! (WebSocket, protocols 0 to 2) and pfrelay-quic (QUIC, protocol 3).
//!
//! Nothing of the tunnel protocol lives here. Everything is a thin wrapper
//! over the SDKs' public API, shaped for UniFFI; the Swift sources under
//! `../Sources/PFRelay` give it its public face.
//!
//! - The SDKs need tokio, and Swift polls the futures on its own threads,
//!   so every future and every drop runs inside this library's runtime
//!   ([`on_rt`], [`enter`]).
//! - Swift cannot drop a Rust future, so whatever may wait takes a
//!   [`Cancel`], which the Swift side fires when its task is cancelled.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::UNIX_EPOCH;

use pfrelay::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

uniffi::setup_scaffolding!();

/// The most one `read` returns, whatever was asked for.
const MAX_READ: u32 = 1 << 20;

fn rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("pfrelay")
            .enable_all()
            .build()
            .expect("the pfrelay runtime cannot start")
    })
}

fn enter() -> tokio::runtime::EnterGuard<'static> {
    rt().enter()
}

/// A future that is polled, and dropped, inside the runtime.
struct OnRt<T>(Option<Pin<Box<dyn Future<Output = T> + Send>>>);

impl<T> Future for OnRt<T> {
    type Output = T;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let _in = enter();
        self.0.as_mut().expect("polled after its end").as_mut().poll(cx)
    }
}

impl<T> Drop for OnRt<T> {
    fn drop(&mut self) {
        let _in = enter();
        self.0 = None;
    }
}

fn on_rt<T>(f: impl Future<Output = T> + Send + 'static) -> OnRt<T> {
    OnRt(Some(Box::pin(f)))
}

/// What can go wrong, as [`pfrelay::Error`] says it.
#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("{reason}")]
    Config { reason: String },
    #[error("{reason}")]
    AccessDenied { reason: String },
    #[error("{reason}")]
    Status { code: u16, reason: String },
    #[error("{reason}")]
    NoRelay { reason: String },
    #[error("{reason}")]
    HubTooOld { reason: String },
    #[error("{reason}")]
    Remote { reason: String },
    #[error("{reason}")]
    Dropped { reason: String },
    #[error("{reason}")]
    Link { reason: String },
    #[error("{reason}")]
    Protocol { reason: String },
    #[error("{reason}")]
    Tls { reason: String },
    #[error("{reason}")]
    Closed { reason: String },
    #[error("{reason}")]
    Io { reason: String },
    #[error("cancelled")]
    Cancelled,
}

impl From<&Error> for FfiError {
    fn from(e: &Error) -> FfiError {
        // What a Conn's read or write failed with travels inside an io::Error.
        if let Error::Io(io) = e {
            if let Some(inner) = Error::from_io(io) {
                return inner.into();
            }
        }
        let reason = e.to_string();
        match e {
            Error::Config(_) => FfiError::Config { reason },
            Error::AccessDenied => FfiError::AccessDenied { reason },
            Error::Status { code, .. } => FfiError::Status { code: *code, reason },
            Error::NoRelay => FfiError::NoRelay { reason },
            Error::NoProbe | Error::Proto(_) => FfiError::HubTooOld { reason },
            // The far end's own words, with nothing added.
            Error::Remote(r) => FfiError::Remote { reason: r.reason.clone() },
            Error::Dropped { reason } => FfiError::Dropped { reason: reason.clone() },
            Error::Link(_) => FfiError::Link { reason },
            Error::Protocol(_) => FfiError::Protocol { reason },
            Error::Tls(_) => FfiError::Tls { reason },
            Error::Closed => FfiError::Closed { reason },
            Error::Io(_) => FfiError::Io { reason },
        }
    }
}

impl From<Error> for FfiError {
    fn from(e: Error) -> FfiError {
        (&e).into()
    }
}

impl From<std::io::Error> for FfiError {
    fn from(e: std::io::Error) -> FfiError {
        Error::Io(e).into()
    }
}

type Result<T, E = FfiError> = std::result::Result<T, E>;

/// Ends the wait it was given to, with [`FfiError::Cancelled`].
#[derive(Default, uniffi::Object)]
pub struct Cancel(CancellationToken);

#[uniffi::export]
impl Cancel {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    pub fn cancel(&self) {
        let _in = enter();
        self.0.cancel();
    }
}

/// `f`, unless `cancel` fires first. A result that is there counts, so
/// nothing that arrived is lost to a cancellation.
async fn unless<T, E: Into<FfiError>>(
    cancel: Arc<Cancel>,
    f: impl Future<Output = Result<T, E>> + Send + 'static,
) -> Result<T>
where
    T: Send + 'static,
    E: Send + 'static,
{
    on_rt(async move {
        tokio::select! {
            biased;
            r = f => r.map_err(Into::into),
            _ = cancel.0.cancelled() => Err(FfiError::Cancelled),
        }
    })
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiTransport {
    Quic,
    WebSocket,
}

#[derive(uniffi::Record)]
pub struct FfiConfig {
    pub server: String,
    pub word: String,
    pub transport: FfiTransport,
    pub serve_token: Option<String>,
    pub client_token: Option<String>,
    pub name: Option<String>,
    pub target: Option<String>,
    pub agent: String,
    /// Certificates to trust for the hub's HTTPS endpoint in place of the
    /// system's.
    pub ca_pem: Option<Vec<u8>>,
    /// The newest WebSocket protocol to offer, or 0 to announce none. Not
    /// for QUIC, which has only protocol 3.
    pub max_proto: Option<u32>,
}

#[derive(uniffi::Enum)]
pub enum FfiSide {
    Connect,
    Serve,
}

#[derive(uniffi::Record)]
pub struct FfiConnInfo {
    pub id: String,
    pub side: FfiSide,
    /// Seconds since 1970.
    pub opened: f64,
    pub sent: i64,
    pub received: i64,
    pub wrote_eof: bool,
    pub read_eof: bool,
}

impl From<&pfrelay::ConnInfo> for FfiConnInfo {
    fn from(c: &pfrelay::ConnInfo) -> Self {
        FfiConnInfo {
            id: c.id.to_string(),
            side: match c.side {
                pfrelay::Side::Connect => FfiSide::Connect,
                pfrelay::Side::Serve => FfiSide::Serve,
            },
            opened: c.opened.duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64()),
            sent: c.sent,
            received: c.received,
            wrote_eof: c.wrote_eof,
            read_eof: c.read_eof,
        }
    }
}

#[derive(uniffi::Record)]
pub struct FfiStats {
    pub opened: u64,
    pub active: u64,
    pub failed: u64,
    pub sent: i64,
    pub received: i64,
}

#[derive(uniffi::Record)]
pub struct FfiServerInfo {
    pub version: String,
    pub proto_min: u32,
    pub proto_max: u32,
    pub token: String,
}

/// What the Swift side hears. Called synchronously, on the runtime's
/// threads: it must return quickly.
#[uniffi::export(with_foreign)]
pub trait FfiEvents: Send + Sync {
    fn serving(&self, up: bool);
    fn tunnel(&self, up: bool, error: Option<FfiError>);
    fn opened(&self, connection: FfiConnInfo);
    fn closed(&self, connection: FfiConnInfo, error: Option<FfiError>);
    fn refused(&self, id: String, reason: String);
    fn log(&self, message: String);
}

fn events(to: &Arc<dyn FfiEvents>) -> pfrelay::Events {
    let (a, b, c, d, e) = (to.clone(), to.clone(), to.clone(), to.clone(), to.clone());
    pfrelay::Events::new()
        .on_serving(move |up| a.serving(up))
        .on_tunnel(move |up, err| b.tunnel(up, err.map(Into::into)))
        .on_open(move |ci| c.opened(ci.into()))
        .on_close(move |ci, err| d.closed(ci.into(), err.map(Into::into)))
        .on_refuse(move |id, reason| e.refused(id.to_string(), reason.to_string()))
}

/// The system's own verification of the hub's HTTPS certificate: on Apple's
/// systems there is no file of root certificates to load.
fn system_tls() -> Result<Arc<pfrelay::rustls::ClientConfig>> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let tls = |e: pfrelay::rustls::Error| FfiError::Tls { reason: e.to_string() };
    let provider = Arc::new(pfrelay::rustls::crypto::ring::default_provider());
    let config = pfrelay::rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(tls)?
        .with_platform_verifier()
        .map_err(tls)?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Sets what both builders have in common.
macro_rules! common {
    ($b:expr, $cfg:expr, $events:expr) => {{
        let log = $events.clone();
        let mut b = $b.agent($cfg.agent).events(events(&$events)).logger(move |m: &str| log.log(m.to_string()));
        if let Some(t) = $cfg.serve_token {
            b = b.serve_token(t);
        }
        if let Some(t) = $cfg.client_token {
            b = b.client_token(t);
        }
        if let Some(n) = $cfg.name {
            b = b.name(n);
        }
        if let Some(t) = $cfg.target {
            b = b.target(t);
        }
        match $cfg.ca_pem {
            Some(pem) => b.ca_pem(pem),
            None => b.tls_config(system_tls()?),
        }
    }};
}

#[derive(uniffi::Object)]
pub struct FfiClient {
    client: pfrelay::Client,
    /// The same client, when it is on QUIC.
    quic: Option<pfrelay_quic::Client>,
}

#[uniffi::export]
impl FfiClient {
    #[uniffi::constructor]
    pub fn new(config: FfiConfig, events: Arc<dyn FfiEvents>) -> Result<Arc<Self>> {
        let _in = enter();
        Ok(Arc::new(match config.transport {
            FfiTransport::Quic => {
                if config.max_proto.is_some() {
                    let reason = "the newest protocol can be chosen only for WebSocket".into();
                    return Err(FfiError::Config { reason });
                }
                let c = common!(pfrelay_quic::Client::builder(config.server, config.word), config, events).build()?;
                FfiClient { client: c.client().clone(), quic: Some(c) }
            }
            FfiTransport::WebSocket => {
                let mut b = common!(pfrelay::Client::builder(config.server, config.word), config, events);
                if let Some(n) = config.max_proto {
                    b = b.max_proto(match n {
                        0 => pfrelay::ProtoLimit::Unannounced,
                        n => pfrelay::ProtoLimit::UpTo(n),
                    });
                }
                FfiClient { client: b.build()?, quic: None }
            }
        }))
    }

    /// The tunnel's word, as it is sent.
    pub fn word(&self) -> String {
        self.client.word().to_string()
    }

    pub async fn dial(&self, cancel: Arc<Cancel>) -> Result<Arc<FfiConn>> {
        let c = self.client.clone();
        unless(cancel, async move { c.dial().await }).await.map(FfiConn::new)
    }

    pub async fn listen(&self, cancel: Arc<Cancel>) -> Result<Arc<FfiListener>> {
        let c = self.client.clone();
        let l = unless(cancel, async move { c.listen().await }).await?;
        Ok(Arc::new(FfiListener { listener: Arc::new(l) }))
    }

    pub async fn check(&self, cancel: Arc<Cancel>) -> Result<()> {
        let c = self.client.clone();
        unless(cancel, async move { c.check().await }).await
    }

    pub async fn probe(&self, cancel: Arc<Cancel>) -> Result<FfiServerInfo> {
        let c = self.client.clone();
        let i = unless(cancel, async move { c.probe().await }).await?;
        Ok(FfiServerInfo { version: i.version, proto_min: i.proto_min, proto_max: i.proto_max, token: i.token })
    }

    /// Serves the tunnel to a TCP target, until cancelled or refused.
    pub async fn serve_tcp(&self, target: String, cancel: Arc<Cancel>) -> Result<()> {
        let c = self.client.clone();
        unless(cancel, async move { c.serve_tcp(target).await }).await
    }

    /// Opens a local TCP port whose connections go through the tunnel.
    pub async fn bind_tcp(&self, host: String, port: u16) -> Result<Arc<FfiForwarder>> {
        let client = self.client.clone();
        on_rt(async move {
            let listener = tokio::net::TcpListener::bind((host.as_str(), port)).await?;
            let addr = listener.local_addr()?;
            Ok(Arc::new(FfiForwarder { client, addr, listener: Mutex::new(Some(listener)) }))
        })
        .await
    }

    /// Reports whether the tunnel is up, through `tunnel`, until cancelled.
    pub async fn watch(&self, cancel: Arc<Cancel>) -> Result<()> {
        let c = self.client.clone();
        unless(cancel, async move {
            c.watch().await;
            Ok::<(), Error>(())
        })
        .await
    }

    pub fn stats(&self) -> FfiStats {
        let s = self.client.stats();
        FfiStats { opened: s.opened, active: s.active, failed: s.failed, sent: s.sent, received: s.received }
    }

    pub fn connections(&self) -> Vec<FfiConnInfo> {
        self.client.conns().iter().map(Into::into).collect()
    }

    pub fn drop_connection(&self, id: String, reason: String) -> bool {
        let _in = enter();
        let found = self.client.conns().into_iter().map(|c| c.id).find(|i| i.to_string() == id);
        found.is_some_and(|i| self.client.drop_conn(&i, &reason))
    }

    /// Closes the QUIC connection to the hub, if there is one. The next
    /// request opens a new one.
    pub fn disconnect(&self) {
        let _in = enter();
        if let Some(q) = &self.quic {
            q.close();
        }
    }
}

#[derive(uniffi::Object)]
pub struct FfiListener {
    listener: Arc<pfrelay::Listener>,
}

#[uniffi::export]
impl FfiListener {
    pub async fn accept(&self, cancel: Arc<Cancel>) -> Result<Arc<FfiConn>> {
        let l = self.listener.clone();
        unless(cancel, async move { l.accept().await }).await.map(FfiConn::new)
    }

    pub fn is_up(&self) -> bool {
        self.listener.is_up()
    }

    pub fn close(&self) {
        let _in = enter();
        self.listener.close();
    }
}

impl Drop for FfiListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// A bound local port; `run` carries its connections.
#[derive(uniffi::Object)]
pub struct FfiForwarder {
    client: pfrelay::Client,
    addr: SocketAddr,
    listener: Mutex<Option<tokio::net::TcpListener>>,
}

#[uniffi::export]
impl FfiForwarder {
    pub fn host(&self) -> String {
        self.addr.ip().to_string()
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Runs until cancelled, once: the port is closed when it returns.
    pub async fn run(&self, cancel: Arc<Cancel>) -> Result<()> {
        let Some(ln) = self.listener.lock().unwrap().take() else {
            return Err(Error::Closed.into());
        };
        let c = self.client.clone();
        unless(cancel, async move { c.connect_tcp(ln).await }).await
    }
}

impl Drop for FfiForwarder {
    fn drop(&mut self) {
        let _in = enter();
        *self.listener.lock().unwrap() = None;
    }
}

#[derive(uniffi::Object)]
pub struct FfiConn {
    // Always there until the drop, which needs the runtime.
    conn: Option<Arc<pfrelay::Conn>>,
}

impl FfiConn {
    fn new(conn: pfrelay::Conn) -> Arc<Self> {
        Arc::new(FfiConn { conn: Some(Arc::new(conn)) })
    }

    fn conn(&self) -> &Arc<pfrelay::Conn> {
        self.conn.as_ref().expect("there until the drop")
    }
}

impl Drop for FfiConn {
    fn drop(&mut self) {
        let _in = enter();
        self.conn = None;
    }
}

#[uniffi::export]
impl FfiConn {
    pub fn info(&self) -> FfiConnInfo {
        (&self.conn().info()).into()
    }

    /// Up to `max` bytes, or none at the far end's half-close.
    pub async fn read(&self, max: u32, cancel: Arc<Cancel>) -> Result<Vec<u8>> {
        let c = self.conn().clone();
        unless(cancel, async move {
            let mut buf = Vec::with_capacity(max.clamp(1, MAX_READ) as usize);
            let mut r = &*c;
            // read_buf may grow a full buffer, but this one starts empty.
            r.read_buf(&mut buf).await?;
            Ok::<_, std::io::Error>(buf)
        })
        .await
    }

    /// All of `data`. When cancelled, some of it may have been sent.
    pub async fn write(&self, data: Vec<u8>, cancel: Arc<Cancel>) -> Result<()> {
        let c = self.conn().clone();
        unless(cancel, async move {
            let mut w = &*c;
            w.write_all(&data).await
        })
        .await
    }

    pub async fn finish_writing(&self, cancel: Arc<Cancel>) -> Result<()> {
        let c = self.conn().clone();
        unless(cancel, async move {
            let mut w = &*c;
            w.shutdown().await
        })
        .await
    }

    pub async fn close(&self) -> Result<()> {
        let c = self.conn().clone();
        on_rt(async move { c.close().await }).await.map_err(Into::into)
    }

    pub async fn fail(&self, reason: String) {
        let c = self.conn().clone();
        on_rt(async move { c.fail(&reason).await }).await
    }

    pub fn failure(&self) -> Option<FfiError> {
        self.conn().err().map(Into::into)
    }
}

#[uniffi::export]
pub fn new_word() -> String {
    pfrelay::new_word()
}

#[uniffi::export]
pub fn normalize_word(word: String) -> Result<String> {
    pfrelay::normalize_word(&word).map_err(Into::into)
}

/// The range of protocols a transport speaks, such as `0-2`.
#[uniffi::export]
pub fn protocols(transport: FfiTransport) -> String {
    match transport {
        FfiTransport::Quic => pfrelay::proto_range(pfrelay_quic::PROTO, pfrelay_quic::PROTO),
        FfiTransport::WebSocket => pfrelay::proto_range(pfrelay::PROTO_MIN, pfrelay::PROTO_MAX),
    }
}
