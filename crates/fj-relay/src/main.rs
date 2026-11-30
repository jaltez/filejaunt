//! filejaunt signaling relay.
//!
//! Room-based WebSocket relay for pairing blobs. Clients join a room by id
//! (derived client-side from the passphrase hash — the relay cannot invert
//! it); the relay forwards opaque text messages between the two peers of a
//! room and sees only the room id, the pairing blobs, their sizes and timing.
//! In the default 2-paste mode blob-1 carries the offer SDP in clear, so the
//! relay can read the initiator's ICE candidates; private (p3) pairing sends
//! every SDP encrypted. It also sees no file names, sizes or transfer bytes
//! (those never touch the relay).
//!
//! Protocol (JSON text frames):
//!   client → server: {"t":"join","room":"<hex>"} | {"t":"msg","data":"<text>"}
//!   server → client: {"t":"joined","slot":N} | {"t":"peer-joined"}
//!                    | {"t":"peer-left"} | {"t":"msg","data":"<text>"}
//!                    | {"t":"error","msg":"..."}
//!
//! Limits: room id ≤ 64 hex chars, message ≤ 256 KiB, max 2 peers/room,
//! rooms (with no connected peers) reaped after 10 minutes idle, per-peer
//! outbound queue bounded (32 msgs / 256 KiB — slow peers are dropped, never
//! buffered), join timeout 30 s, 20 joins/min/IP. Run behind a
//! TLS-terminating reverse proxy in production (clients use wss://) and set
//! `FJ_TRUSTED_PROXIES` to its hop count: by default (unset/0) the relay
//! ignores `X-Forwarded-For`, so a directly exposed relay cannot be handed a
//! fresh per-IP bucket by a forged header.

use std::collections::HashMap;
use std::env::VarError;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;

const MAX_ROOM_ID: usize = 64;
const MAX_MSG: usize = 256 * 1024;
const MAX_PEERS: usize = 2;
const MAX_ROOMS: usize = 10_000;
/// Per-IP concurrent sockets: one pairing needs 2 (rarely 4 across resume
/// generations). Without a cap a single client can exhaust MAX_ROOMS by
/// opening rooms it never fills.
const MAX_PEERS_PER_IP: usize = 8;
const MAX_TOTAL_PEERS: usize = MAX_ROOMS * MAX_PEERS;
const IDLE: Duration = Duration::from_secs(10 * 60);
/// F2: per-peer outbound queue caps. A slow peer is dropped (its pump sees
/// the closed channel) instead of growing server memory without bound.
const PEER_QUEUE_MSGS: usize = 32;
const PEER_QUEUE_BYTES: usize = MAX_MSG;
/// F10: a socket must join a room within this window or get dropped
/// (anti room-squatting: connect-and-never-join holds a slot forever).
const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
/// A joined socket must send something (the answer to our 30 s ping) within
/// this window; a client that stopped reading pings is dead.
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// App-message budget per socket: a pairing needs ~5 messages of ≤ ~90 KiB.
const MAX_APP_MSGS_PER_SOCKET: u32 = 64;
const MAX_APP_BYTES_PER_SOCKET: usize = 512 * 1024;
/// F10: join rate per client IP.
const JOIN_WINDOW: Duration = Duration::from_secs(60);
const MAX_JOINS_PER_MIN: u32 = 20;

struct Peer {
    tx: mpsc::Sender<String>,
    /// Bytes queued and not yet written to the socket (pump decrements).
    bytes: Arc<AtomicUsize>,
    /// Set when the relay drops this peer: its own read loop notices and
    /// closes the socket instead of lingering as a zombie.
    killed: Arc<AtomicBool>,
    /// Connection id: cleanup clears a slot only while it still holds this
    /// peer, never a later occupant's.
    id: u64,
}

/// Source of connection ids for slot-ownership checks.
static NEXT_PEER_ID: AtomicU64 = AtomicU64::new(1);

/// Deliver to a peer without ever blocking or growing past caps (F2).
/// Returns false when the peer is over cap/closed and must be dropped.
fn try_deliver(p: &Peer, line: &str) -> bool {
    if p.bytes.load(Ordering::Relaxed) + line.len() > PEER_QUEUE_BYTES {
        return false;
    }
    match p.tx.try_send(line.to_string()) {
        Ok(()) => {
            p.bytes.fetch_add(line.len(), Ordering::Relaxed);
            true
        }
        Err(_) => false,
    }
}

impl Registry {
    /// Reserve a connection slot for `ip` (a `bucket_ip` key). Nothing is
    /// recorded on refusal: a zero-count entry per refused address would let
    /// an attacker rotating source addresses grow `peers_by_ip` without bound.
    fn admit(&mut self, ip: IpAddr) -> bool {
        let per_ip = self.peers_by_ip.get(&ip).copied().unwrap_or(0);
        if per_ip >= MAX_PEERS_PER_IP || self.total_peers >= MAX_TOTAL_PEERS {
            eprintln!(
                "refusing socket from {ip}: per-ip {per_ip}, total {}",
                self.total_peers
            );
            return false;
        }
        *self.peers_by_ip.entry(ip).or_insert(0) += 1;
        self.total_peers += 1;
        true
    }

    /// Give the slot back — on every path (socket closed, upgrade failed).
    fn release(&mut self, ip: IpAddr) {
        self.total_peers = self.total_peers.saturating_sub(1);
        if let Some(n) = self.peers_by_ip.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.peers_by_ip.remove(&ip);
            }
        }
    }
}

#[derive(Default)]
struct Registry {
    rooms: HashMap<String, Room>,
    /// Concurrent sockets per client IP (abuse cap; see MAX_PEERS_PER_IP).
    peers_by_ip: HashMap<IpAddr, usize>,
    total_peers: usize,
    /// F10: join attempts per client IP inside the sliding window.
    joins_by_ip: HashMap<IpAddr, (Instant, u32)>,
}

struct Room {
    /// Peer slots in join order; `None` = disconnected slot (kept so peer
    /// indexes remain stable).
    peers: Vec<Option<Peer>>,
    last: Instant,
}

impl Room {
    fn new() -> Room {
        Room {
            peers: Vec::new(),
            last: Instant::now(),
        }
    }

    fn full(&self) -> bool {
        self.peers.iter().flatten().count() >= MAX_PEERS
    }

    /// Deliver `line` to every connected peer; peers over cap are dropped
    /// (slot cleared — releasing their last Sender breaks their pump) and
    /// the survivors are told they left (F2).
    fn broadcast(&mut self, line: &str) {
        let mut over_cap = false;
        for slot in self.peers.iter_mut() {
            if let Some(p) = slot
                && !try_deliver(p, line)
            {
                *slot = None;
                over_cap = true;
            }
        }
        if over_cap {
            let left = now_line("peer-left", "");
            for p in self.peers.iter_mut().flatten() {
                let _ = try_deliver(p, &left);
            }
        }
    }
}

#[derive(Clone, Default)]
struct AppState {
    registry: Arc<Mutex<Registry>>,
    /// F3: how many reverse proxy hops in front of this relay are trusted
    /// to have appended honest X-Forwarded-For entries (0, the default:
    /// the header is ignored).
    trusted_proxies: usize,
}

fn valid_room(room: &str) -> bool {
    !room.is_empty()
        && room.len() <= MAX_ROOM_ID
        && room
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

fn now_line(kind: &str, extra: &str) -> String {
    if extra.is_empty() {
        serde_json::json!({ "t": kind }).to_string()
    } else {
        // serde_json escapes client-supplied data: a hostile peer cannot
        // forge fields or emit invalid JSON downstream.
        serde_json::json!({ "t": kind, "data": extra }).to_string()
    }
}

async fn reap(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        let mut count = 0usize;
        {
            let mut reg = state.registry.lock().unwrap();
            let ids: Vec<String> = reg
                .rooms
                .iter()
                .filter(|(_, r)| r.last.elapsed() > IDLE && r.peers.iter().flatten().count() == 0)
                .map(|(id, _)| id.clone())
                .collect();
            for id in &ids {
                // Filter guarantees no connected peers remain.
                if reg.rooms.remove(id).is_some() {
                    count += 1;
                }
            }
            reg.joins_by_ip
                .retain(|_, (t, _)| t.elapsed() <= JOIN_WINDOW);
        }
        if count > 0 {
            eprintln!("reaped {count} idle room(s)");
        }
    }
}

/// F3: why `X-Forwarded-For` was not used for attribution.
#[derive(Debug, PartialEq)]
enum Attribution {
    /// `trusted == 0`: the header is ignored by configuration.
    Ignored,
    /// `trusted > 0` but the header cannot be trusted (the reason is logged,
    /// rate limited): the socket address stands in for the client.
    Fallback(&'static str),
}

/// Every `X-Forwarded-For` entry: all header lines joined in order, trimmed.
fn xff_entries(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|line| line.as_bytes().split(|&b| b == b','))
        .map(|entry| entry.trim_ascii())
}

/// Client IP behind `trusted` reverse proxies (F3). The header lists hops in
/// order, each proxy appending the address it saw; with `trusted` trusted
/// proxies, the entry `trusted` positions from the END was appended by the
/// outermost trusted proxy and names the hop it received the request from —
/// a client cannot move itself anywhere but the FRONT of the list.
/// `trusted == 0` ignores the header entirely (direct deployment).
fn attribute(headers: &HeaderMap, trusted: usize) -> Result<IpAddr, Attribution> {
    if trusted == 0 {
        return Err(Attribution::Ignored);
    }
    // All header lines form ONE list (RFC 9110 §5.3: a repeated field equals
    // a comma-joined one). A proxy that appends a second line instead of
    // extending the first must still be the last hop — reading a single
    // line would let the client pick its own bucket. Bytes, not `to_str()`:
    // a non-UTF-8 entry spoils only itself, never the honest tail.
    let Some(entry) = xff_entries(headers)
        .count()
        .checked_sub(trusted)
        .and_then(|i| xff_entries(headers).nth(i))
    else {
        return Err(Attribution::Fallback("fewer entries than trusted hops"));
    };
    match std::str::from_utf8(entry)
        .ok()
        .and_then(|entry| entry.parse().ok())
    {
        Some(ip) => Ok(ip),
        None => Err(Attribution::Fallback(
            "the trusted entry is not an IP address",
        )),
    }
}

/// At-most-once-per-interval gate for a log line; `0` = not logged yet.
struct LogGate(AtomicU64);

impl LogGate {
    const fn new() -> Self {
        LogGate(AtomicU64::new(0))
    }

    /// `true` when the caller should log now: the first time, then at most
    /// once per `every_ms`. A flood of forged headers must not become a
    /// flood of log lines.
    fn due(&self, now_ms: u64, every_ms: u64) -> bool {
        let last = self.0.load(Ordering::Relaxed);
        if last != 0 && now_ms.saturating_sub(last) < every_ms {
            return false;
        }
        self.0
            .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

static XFF_FALLBACK_LOG: LogGate = LogGate::new();
const XFF_FALLBACK_EVERY_MS: u64 = 60_000;

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Client bucket behind `trusted` reverse proxies: the trusted
/// `X-Forwarded-For` entry, else the socket address — normalised by
/// `bucket_ip`. Falling back despite a configured proxy (which lumps every
/// client into the proxy's bucket) is logged, rate limited.
fn client_ip(headers: &HeaderMap, sock: SocketAddr, trusted: usize) -> IpAddr {
    match attribute(headers, trusted) {
        Ok(ip) => bucket_ip(ip),
        Err(Attribution::Ignored) => bucket_ip(sock.ip()),
        Err(Attribution::Fallback(why)) => {
            if XFF_FALLBACK_LOG.due(unix_ms(), XFF_FALLBACK_EVERY_MS) {
                eprintln!(
                    "x-forwarded-for: {why}; using the socket address — check the proxy \
                     configuration and FJ_TRUSTED_PROXIES ({trusted})"
                );
            }
            bucket_ip(sock.ip())
        }
    }
}

/// The per-IP caps key on this, not the literal address: an IPv4-mapped IPv6
/// address (`::ffff:1.2.3.4`, what a dual-stack listener or a proxy reports
/// for an IPv4 client) IS the IPv4 address, and an IPv6 client is its /64 —
/// one subscriber normally holds a whole /64, so per-address buckets would
/// hand it 2^64 of them.
fn bucket_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// F3: `FJ_TRUSTED_PROXIES` — unset means 0: direct exposure, the header is
/// ignored and a forged `X-Forwarded-For` buys nothing. Anything but a plain
/// non-negative integer aborts startup: guessing a trust depth for a typo
/// would either ignore the proxy (everyone shares one bucket) or trust
/// client-supplied header entries (a fresh bucket per forged request).
fn parse_trusted_proxies(raw: Result<String, VarError>) -> Result<usize, String> {
    match raw {
        Err(VarError::NotPresent) => Ok(0),
        Err(e) => Err(format!("FJ_TRUSTED_PROXIES: {e}")),
        Ok(v) => v.parse::<usize>().map_err(|e| {
            format!(
                "FJ_TRUSTED_PROXIES={v:?}: {e} (expected a non-negative integer: \
                 0 = direct exposure, X-Forwarded-For ignored; N = N trusted proxy hops)"
            )
        }),
    }
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(sock): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> axum::response::Response {
    let ip = client_ip(&headers, sock, state.trusted_proxies);
    let admitted = state.registry.lock().unwrap().admit(ip);
    if !admitted {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let failed_state = state.clone();
    ws
        // F7: enforce the protocol's message cap at the websocket layer too
        // (frame + reassembled message), before any allocation-heavy work.
        .max_message_size(MAX_MSG + 1024)
        .max_frame_size(MAX_MSG + 1024)
        .on_failed_upgrade(move |_| {
            // upgrade never ran peer_socket: give the slot back
            failed_state.registry.lock().unwrap().release(ip);
        })
        .on_upgrade(move |socket| peer_socket(socket, state, ip))
}

async fn peer_socket(socket: WebSocket, state: AppState, ip: IpAddr) {
    let (mut tx, mut rx) = socket.split();
    let my_id = NEXT_PEER_ID.fetch_add(1, Ordering::Relaxed);
    let killed = Arc::new(AtomicBool::new(false));
    let (out_tx, mut out_rx) = mpsc::channel::<String>(PEER_QUEUE_MSGS);
    let out_bytes = Arc::new(AtomicUsize::new(0));
    let pump_bytes = out_bytes.clone();

    let pump = tokio::spawn(async move {
        // Cloudflare's proxy drops idle WebSocket connections after ~100 s.
        // A protocol-level ping every 30 s keeps the hop alive (browsers and
        // tokio-tungstenite answer pings automatically); peers waiting
        // minutes to pair would otherwise be cut mid-handshake.
        let mut ping = tokio::time::interval(Duration::from_secs(30));
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ping.tick() => {
                    if tx.send(Message::Ping(vec![])).await.is_err() {
                        break;
                    }
                }
                line = out_rx.recv() => {
                    let Some(line) = line else { break };
                    let len = line.len();
                    if tx.send(Message::Text(line)).await.is_err() {
                        break;
                    }
                    pump_bytes.fetch_sub(len, Ordering::Relaxed);
                }
            }
        }
    });

    let my: Arc<Mutex<Option<(String, usize)>>> = Arc::new(Mutex::new(None));
    let my_cl = my.clone();

    let read = async {
        // F2: even self-addressed errors go through the bounded queue; if
        // the peer's own queue is full it is stalled and gets dropped.
        let deliver_own = |line: &str| -> bool {
            try_deliver(
                &Peer {
                    tx: out_tx.clone(),
                    bytes: out_bytes.clone(),
                    killed: killed.clone(),
                    id: my_id,
                },
                line,
            )
        };
        let join_deadline = tokio::time::Instant::now() + JOIN_TIMEOUT;
        let mut last_seen = tokio::time::Instant::now();
        let mut app_msgs: u32 = 0;
        let mut app_bytes: usize = 0;
        loop {
            // F10: a socket that never joins a room is squatting — drop it
            // (absolute deadline: dribbling frames does not extend it). After
            // joining, silence longer than IDLE_TIMEOUT means the peer is
            // gone (it no longer answers our pings).
            let msg = if my_cl.lock().unwrap().is_none() {
                match tokio::time::timeout_at(join_deadline, rx.next()).await {
                    Ok(m) => m,
                    Err(_) => break,
                }
            } else {
                let idle_deadline = last_seen + IDLE_TIMEOUT;
                tokio::select! {
                    m = tokio::time::timeout_at(idle_deadline, rx.next()) => match m {
                        Ok(m) => m,
                        Err(_) => break,
                    },
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {
                        if killed.load(Ordering::SeqCst) {
                            break;
                        }
                        continue;
                    }
                }
            };
            if killed.load(Ordering::SeqCst) {
                break;
            }
            last_seen = tokio::time::Instant::now();
            let Some(Ok(msg)) = msg else { break };
            let line = match msg {
                Message::Text(t) => t,
                Message::Close(_) => break,
                // pongs (and pings) already refreshed the idle clock
                _ => continue,
            };
            app_msgs = app_msgs.saturating_add(1);
            app_bytes = app_bytes.saturating_add(line.len());
            if app_msgs > MAX_APP_MSGS_PER_SOCKET || app_bytes > MAX_APP_BYTES_PER_SOCKET {
                let _ = deliver_own(&now_line("error", "message budget exhausted"));
                break;
            }
            if line.len() > MAX_MSG {
                if !deliver_own(&now_line("error", "message too large")) {
                    break;
                }
                break;
            }
            let v: serde_json::Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(_) => {
                    if !deliver_own(&now_line("error", "bad json")) {
                        break;
                    }
                    continue;
                }
            };
            match v.get("t").and_then(|t| t.as_str()) {
                Some("join") => {
                    let room = v.get("room").and_then(|r| r.as_str()).unwrap_or("");
                    if !valid_room(room) {
                        if !deliver_own(&now_line(
                            "error",
                            "room id must be 1..64 lowercase hex chars",
                        )) {
                            break;
                        }
                        continue;
                    }
                    let mut me = my_cl.lock().unwrap();
                    if me.is_some() {
                        if !deliver_own(&now_line("error", "already joined")) {
                            break;
                        }
                        continue;
                    }
                    let mut reg = state.registry.lock().unwrap();
                    // F10: sliding-window join rate per IP.
                    let now = Instant::now();
                    let entry = reg.joins_by_ip.entry(ip).or_insert((now, 0));
                    if now.duration_since(entry.0) > JOIN_WINDOW {
                        *entry = (now, 0);
                    }
                    entry.1 += 1;
                    if entry.1 > MAX_JOINS_PER_MIN {
                        drop(reg);
                        drop(me);
                        let _ = deliver_own(&now_line("error", "too many joins"));
                        break;
                    }
                    if reg.rooms.len() >= MAX_ROOMS {
                        if !deliver_own(&now_line("error", "relay full")) {
                            break;
                        }
                        continue;
                    }
                    let r = reg.rooms.entry(room.to_string()).or_insert_with(|| {
                        // the room id is a passphrase-derived pseudonym: never
                        // log it
                        eprintln!("room open");
                        Room::new()
                    });
                    if r.full() {
                        if !deliver_own(&now_line("error", "room full")) {
                            break;
                        }
                        continue;
                    }
                    let mut slot = r.peers.len();
                    let waiting = r.peers.iter().flatten().count();
                    for (i, p) in r.peers.iter().enumerate() {
                        if p.is_none() {
                            slot = i;
                            break;
                        }
                    }
                    if slot >= r.peers.len() {
                        r.peers.push(None);
                    }
                    r.peers[slot] = Some(Peer {
                        tx: out_tx.clone(),
                        bytes: out_bytes.clone(),
                        killed: killed.clone(),
                        id: my_id,
                    });
                    r.last = Instant::now();
                    *me = Some((room.to_string(), slot));
                    drop(reg);
                    if !deliver_own(&format!("{{\"t\":\"joined\",\"slot\":{slot}}}")) {
                        break;
                    }
                    if waiting > 0 {
                        let mut reg = state.registry.lock().unwrap();
                        if let Some(r) = reg.rooms.get_mut(room) {
                            r.broadcast(&now_line("peer-joined", ""));
                        }
                    }
                }
                Some("msg") => {
                    let data = v.get("data").and_then(|d| d.as_str()).unwrap_or("");
                    if data.len() > MAX_MSG {
                        if !deliver_own(&now_line("error", "message too large")) {
                            break;
                        }
                        continue;
                    }
                    let guard = my.lock().unwrap();
                    let Some((room, slot)) = guard.as_ref().map(|(r, s)| (r.clone(), *s)) else {
                        if !deliver_own(&now_line("error", "not in a room")) {
                            break;
                        }
                        continue;
                    };
                    drop(guard);
                    let line = now_line("msg", data);
                    let mut reg = state.registry.lock().unwrap();
                    let Some(r) = reg.rooms.get_mut(&room) else {
                        if !deliver_own(&now_line("error", "room gone")) {
                            break;
                        }
                        continue;
                    };
                    r.last = Instant::now();
                    // F2: a slow peer over cap is dropped from the room and
                    // the survivor hears peer-left.
                    let mut over_cap = Vec::new();
                    for (i, p) in r.peers.iter().enumerate() {
                        if i == slot {
                            continue;
                        }
                        if let Some(p) = p
                            && !try_deliver(p, &line)
                        {
                            over_cap.push(i);
                        }
                    }
                    for i in over_cap {
                        if let Some(p) = r.peers[i].take() {
                            // mark first so the victim's own read loop exits
                            // and closes its socket instead of lingering
                            p.killed.store(true, Ordering::SeqCst);
                        }
                        r.broadcast(&now_line("peer-left", ""));
                    }
                }
                _ => {
                    if !deliver_own(&now_line("error", "unknown type")) {
                        break;
                    }
                }
            }
        }
    };

    let mut pump_handle = pump;
    tokio::select! {
        _ = read => {},
        _ = &mut pump_handle => {},
    }

    // leave room: clear my slot, notify the peer, reap if empty; give the
    // per-ip/total connection slot back
    let (room, slot) = my.lock().unwrap().take().unwrap_or_default();
    let mut reg = state.registry.lock().unwrap();
    reg.release(ip);
    // F10: forget the join-rate window once it has gone stale
    if matches!(reg.joins_by_ip.get(&ip), Some((t, _)) if t.elapsed() > JOIN_WINDOW) {
        reg.joins_by_ip.remove(&ip);
    }
    if let Some(r) = reg.rooms.get_mut(&room) {
        let ours = r
            .peers
            .get(slot)
            .and_then(|p| p.as_ref())
            .is_some_and(|p| p.id == my_id);
        if ours && slot < r.peers.len() {
            r.peers[slot] = None;
            r.broadcast(&now_line("peer-left", ""));
        }
        if r.peers.iter().flatten().count() == 0 {
            reg.rooms.remove(&room);
        }
    }
    pump_handle.abort();
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(8088);
    let trusted_proxies = parse_trusted_proxies(std::env::var("FJ_TRUSTED_PROXIES"))
        .unwrap_or_else(|msg| {
            eprintln!("fj-relay: refusing to start: {msg}");
            std::process::exit(2);
        });
    let state = AppState {
        trusted_proxies,
        ..Default::default()
    };
    tokio::spawn(reap(state.clone()));
    let app = Router::new()
        .route("/ws", get(ws_handler))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .expect("bind");
    eprintln!(
        "fj-relay listening on 0.0.0.0:{port} (ws://host:{port}/ws, caps: {MAX_PEERS_PER_IP}/ip, {MAX_TOTAL_PEERS} total, FJ_TRUSTED_PROXIES={trusted_proxies}{})",
        if trusted_proxies == 0 {
            " (X-Forwarded-For ignored)"
        } else {
            ""
        }
    );
    // Docker stops containers with SIGTERM: finish in-flight upgrades instead
    // of dropping every pairing on the floor.
    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate()).expect("sigterm handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = term.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        eprintln!("shutting down");
    };
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Several `x-forwarded-for` header lines (what a proxy produces when it
    /// appends its own line instead of extending the client's).
    fn headers_multi(lines: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for line in lines {
            h.append(
                "x-forwarded-for",
                axum::http::HeaderValue::from_str(line).unwrap(),
            );
        }
        h
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn headers(v: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = v {
            h.insert(
                "x-forwarded-for",
                axum::http::HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn sock() -> SocketAddr {
        "9.9.9.9:4242".parse().unwrap()
    }

    #[test]
    fn client_ip_single_trusted_proxy_takes_last_hop() {
        // the proxy appends the real client at the END; a spoofed prefix
        // cannot move itself behind it
        assert_eq!(
            client_ip(&headers(Some("1.1.1.1, 2.2.2.2")), sock(), 1),
            "2.2.2.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(&headers(Some("3.3.3.3")), sock(), 1),
            "3.3.3.3".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn client_ip_zero_trusted_ignores_header() {
        let me: IpAddr = "9.9.9.9".parse().unwrap();
        assert_eq!(client_ip(&headers(Some("1.1.1.1, 2.2.2.2")), sock(), 0), me);
        assert_eq!(client_ip(&headers(None), sock(), 0), me);
    }

    #[test]
    fn client_ip_two_trusted_proxies() {
        // chain: client -> proxyA (appends client) -> proxyB (appends proxyA)
        // header at relay: "client, proxyA"; the client hop is 2 from the end
        assert_eq!(
            client_ip(&headers(Some("1.1.1.1, 2.2.2.2")), sock(), 2),
            "1.1.1.1".parse::<IpAddr>().unwrap()
        );
        // shorter list than the trust depth: fall back to the socket
        let me: IpAddr = "9.9.9.9".parse().unwrap();
        assert_eq!(client_ip(&headers(Some("3.3.3.3")), sock(), 2), me);
    }

    #[test]
    fn client_ip_falls_back_to_socket() {
        let me: IpAddr = "9.9.9.9".parse().unwrap();
        assert_eq!(client_ip(&headers(None), sock(), 1), me);
        assert_eq!(client_ip(&headers(Some("not-an-ip, ")), sock(), 1), me);
    }

    #[test]
    fn trusted_proxies_default_is_zero_and_ignores_xff() {
        let default = parse_trusted_proxies(Err(VarError::NotPresent)).unwrap();
        assert_eq!(default, 0);
        // unset variable + forged header = the socket address
        assert_eq!(
            client_ip(&headers(Some("1.1.1.1")), sock(), default),
            ip("9.9.9.9")
        );
    }

    #[test]
    fn trusted_proxies_invalid_values_are_errors() {
        for bad in [
            "",
            " ",
            "-1",
            "1.0",
            "abc",
            "0x1",
            " 1",
            "1 ",
            "+",
            "99999999999999999999",
        ] {
            let err = parse_trusted_proxies(Ok(bad.to_string())).expect_err("must be rejected");
            assert!(
                err.contains("FJ_TRUSTED_PROXIES") && err.contains(bad),
                "{bad:?}: {err}"
            );
        }
        assert_eq!(parse_trusted_proxies(Ok("0".into())), Ok(0));
        assert_eq!(parse_trusted_proxies(Ok("2".into())), Ok(2));
        let err = parse_trusted_proxies(Err(VarError::NotUnicode("x".into()))).unwrap_err();
        assert!(err.contains("FJ_TRUSTED_PROXIES"), "{err}");
    }

    #[test]
    fn client_ip_joins_all_header_lines() {
        // the client sent line 1 itself; the proxy APPENDED line 2 with the
        // address it saw. Only the joined list has the honest hop at the end.
        let h = headers_multi(&["1.1.1.1", "2.2.2.2"]);
        assert_eq!(client_ip(&h, sock(), 1), ip("2.2.2.2"));
        assert_eq!(client_ip(&h, sock(), 2), ip("1.1.1.1"));
        // entries and lines mix freely
        let h = headers_multi(&["1.1.1.1, 2.2.2.2", "3.3.3.3"]);
        assert_eq!(client_ip(&h, sock(), 1), ip("3.3.3.3"));
        assert_eq!(client_ip(&h, sock(), 2), ip("2.2.2.2"));
        assert_eq!(client_ip(&h, sock(), 3), ip("1.1.1.1"));
        // fewer entries than trusted hops: socket address
        assert_eq!(client_ip(&h, sock(), 4), ip("9.9.9.9"));
    }

    #[test]
    fn attribute_ignores_the_header_only_when_untrusted() {
        assert!(matches!(
            attribute(&headers(Some("1.1.1.1")), 0),
            Err(Attribution::Ignored)
        ));
        assert!(matches!(
            attribute(&headers(None), 1),
            Err(Attribution::Fallback(_))
        ));
        assert!(matches!(
            attribute(&headers(Some("3.3.3.3")), 2),
            Err(Attribution::Fallback(_))
        ));
        assert!(matches!(
            attribute(&headers(Some("not-an-ip, ")), 1),
            Err(Attribution::Fallback(_))
        ));
        assert_eq!(attribute(&headers(Some("3.3.3.3")), 1), Ok(ip("3.3.3.3")));
        // a non-UTF-8 entry spoils only itself; the honest tail still parses
        let mut h = HeaderMap::new();
        h.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
        );
        h.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_static("3.3.3.3"),
        );
        assert_eq!(attribute(&h, 1), Ok(ip("3.3.3.3")));
        assert_eq!(
            attribute(&h, 2),
            Err(Attribution::Fallback(
                "the trusted entry is not an IP address"
            ))
        );
    }

    #[test]
    fn fallback_log_is_rate_limited() {
        let gate = LogGate::new();
        assert!(gate.due(1_000, 60_000), "first fallback is logged");
        assert!(!gate.due(30_000, 60_000), "inside the window: silent");
        assert!(!gate.due(60_999, 60_000));
        assert!(gate.due(61_000, 60_000), "window elapsed: logged again");
        assert!(!gate.due(61_001, 60_000));
    }

    #[test]
    fn bucket_ip_collapses_mapped_v4_and_groups_v6_by_64() {
        assert_eq!(bucket_ip(ip("::ffff:1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(bucket_ip(ip("1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(bucket_ip(ip("2001:db8:1:2:3:4:5:6")), ip("2001:db8:1:2::"));
        assert_ne!(
            bucket_ip(ip("2001:db8:1:2::")),
            bucket_ip(ip("2001:db8:1:3::"))
        );
        // deprecated IPv4-compatible ::a.b.c.d is not an IPv4 client
        assert_eq!(bucket_ip(ip("::1.2.3.4")), ip("::"));
        // a proxy reporting the mapped form of a client, or a second
        // address of the same /64, lands in the client's bucket
        let v4 = client_ip(&headers(Some("5.6.7.8")), sock(), 1);
        assert_eq!(client_ip(&headers(Some("::ffff:5.6.7.8")), sock(), 1), v4);
        assert_eq!(
            client_ip(&headers(Some("2001:db8::2")), sock(), 1),
            ip("2001:db8::")
        );
        assert_eq!(
            client_ip(&headers(Some("2001:db8::1")), sock(), 1),
            ip("2001:db8::")
        );
    }

    #[test]
    fn registry_admit_records_only_admitted_sockets() {
        let mut reg = Registry::default();
        let a = ip("10.0.0.1");
        for _ in 0..MAX_PEERS_PER_IP {
            assert!(reg.admit(a));
        }
        assert!(!reg.admit(a), "ninth socket from one bucket is refused");
        assert_eq!(reg.peers_by_ip.get(&a), Some(&MAX_PEERS_PER_IP));
        // refused by the total cap: no entry is left behind (the leak)
        let stranger = ip("10.0.0.2");
        reg.total_peers = MAX_TOTAL_PEERS;
        assert!(!reg.admit(stranger));
        assert!(!reg.peers_by_ip.contains_key(&stranger));
        assert_eq!(reg.peers_by_ip.len(), 1);
        assert_eq!(reg.total_peers, MAX_TOTAL_PEERS);
        // release is exact and never underflows
        reg.total_peers = MAX_PEERS_PER_IP;
        for _ in 0..MAX_PEERS_PER_IP {
            reg.release(a);
        }
        assert!(reg.peers_by_ip.is_empty());
        assert_eq!(reg.total_peers, 0);
        reg.release(a);
        reg.release(stranger);
        assert_eq!(reg.total_peers, 0);
        assert!(reg.peers_by_ip.is_empty());
    }

    fn peer_with_cap(cap_msgs: usize, queued_bytes: usize) -> (Peer, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel::<String>(cap_msgs);
        (
            Peer {
                tx,
                bytes: Arc::new(AtomicUsize::new(queued_bytes)),
                killed: Arc::new(AtomicBool::new(false)),
                id: 1,
            },
            rx,
        )
    }

    #[tokio::test]
    async fn try_deliver_fails_when_channel_full() {
        let (p, mut rx) = peer_with_cap(1, 0);
        assert!(try_deliver(&p, "one"));
        assert!(
            !try_deliver(&p, "two"),
            "bounded channel: second delivery while the first is queued must fail"
        );
        assert_eq!(rx.recv().await.unwrap(), "one");
    }

    #[tokio::test]
    async fn try_deliver_fails_over_byte_cap() {
        let (p, _rx) = peer_with_cap(32, PEER_QUEUE_BYTES);
        assert!(!try_deliver(&p, "x"), "already at the byte cap");
        let (p, _rx) = peer_with_cap(32, PEER_QUEUE_BYTES - 1);
        assert!(try_deliver(&p, "x"), "exactly at the cap still delivers");
        assert_eq!(p.bytes.load(Ordering::Relaxed), PEER_QUEUE_BYTES);
    }
}
