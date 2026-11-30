//! webrtc-rs wrapper: one `PeerHandle` per RTCPeerConnection.
//!
//! - Offer/answer with ICE-gathering wait (`GATHER_TIMEOUT_MS`; continues
//!   with whatever was gathered on timeout).
//! - N ordered+reliable DataChannels labeled `fj-0..n-1` (offer side creates
//!   them; answer side receives them via `on_data_channel`). The answer side
//!   only binds channels whose label is a canonical `fj-<n>` below the
//!   negotiated count and not yet bound; anything else is closed and ignored,
//!   so a hostile peer (or a p2 signaling MITM) cannot make the registry grow.
//! - Frame callbacks per channel, backpressure via `buffered_amount()` (the
//!   send loop waits until the queue drains; webrtc-rs 0.14 exposes the
//!   async `buffered_amount()` so a timed poll of 10 ms is used around it).
//!   Inbound frames go through the async callback awaited by the channel's
//!   read loop: a callback that awaits on a bounded queue applies real
//!   backpressure to the peer instead of buffering without limit.
//!   Each channel delivers through one queue with at most one drain at a
//!   time (its read loop or the `on_frame` installer), so frames never
//!   arrive out of order nor two callbacks at once.
//! - Selected candidate type + basic stats for the UI badge.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, Notify};

use webrtc::api::APIBuilder;
use webrtc::api::media_engine::MediaEngine;
use webrtc::data_channel::RTCDataChannel;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::data_channel::data_channel_message::DataChannelMessage;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::stats::{StatsReport, StatsReportType};

use fj_protocol::{BACKPRESSURE_HIGH_BYTES, GATHER_TIMEOUT_MS};

/// Upper bound on the bytes of frames queued for their callback: arrived
/// before it was installed, or while another task was mid-delivery. A peer
/// that overshoots it is treated as dead.
pub const EARLY_MAX_BYTES: usize = 4 << 20;

/// How long a `Disconnected` peer connection has to come back before it is
/// treated as dead (`Failed`/`Closed` are immediate).
pub const DISCONNECT_GRACE: Duration = Duration::from_secs(10);

/// STUN/TURN configuration.
#[derive(Clone, Default)]
pub struct IceConfig {
    /// `stun:host:port` URLs.
    pub stun: Vec<String>,
    /// (url, username, credential).
    pub turn: Option<(String, String, String)>,
}

/// The TURN credential is a shared secret: it never reaches a log or a
/// panic message through `Debug`.
impl std::fmt::Debug for IceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IceConfig")
            .field("stun", &self.stun)
            .field(
                "turn",
                &self.turn.as_ref().map(|(url, user, _)| (url, user, "***")),
            )
            .finish()
    }
}

impl IceConfig {
    fn to_rtc(&self) -> RTCConfiguration {
        let mut servers = Vec::new();
        for s in &self.stun {
            servers.push(RTCIceServer {
                urls: vec![s.clone()],
                ..Default::default()
            });
        }
        if let Some((url, user, pass)) = &self.turn {
            servers.push(RTCIceServer {
                urls: vec![url.clone()],
                username: user.clone(),
                credential: pass.clone(),
            });
        }
        RTCConfiguration {
            ice_servers: servers,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub rtt_ms: Option<f64>,
    /// Outgoing bitrate estimate in Mbit/s.
    pub mbps: Option<f64>,
    /// "host" | "srflx" | "relay" of the selected pair.
    pub candidate: Option<String>,
}

/// Per-frame callback: webrtc-rs awaits it in the channel's read loop.
pub type FrameCb = Arc<dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Per-channel frame delivery. Every frame of a channel goes through ONE
/// queue drained by at most one task at a time — the channel's read loop or
/// the task installing a callback in [`PeerHandle::on_frame`] — so a frame
/// that arrives while earlier ones are being delivered waits its turn
/// instead of running a second callback beside them.
///
/// The three per-channel vectors always have the same length: every index
/// is made through `grow`, and `reset` sizes them together.
#[derive(Default)]
struct Ingress {
    /// Installed callback per channel.
    cbs: Vec<Option<FrameCb>>,
    /// Frames waiting to be delivered: they arrived before the callback
    /// was installed, or while another task was mid-delivery.
    queues: Vec<VecDeque<Vec<u8>>>,
    /// Per channel: a task holds the drain; every other pusher only queues.
    draining: Vec<bool>,
    /// Bytes queued across every channel.
    bytes: usize,
}

impl Ingress {
    /// Make index `idx` exist.
    fn grow(&mut self, idx: usize) {
        if self.cbs.len() <= idx {
            self.cbs.resize(idx + 1, None);
            self.queues.resize(idx + 1, VecDeque::new());
            self.draining.resize(idx + 1, false);
        }
    }

    /// Queue a frame; `None` once the backlog is over `EARLY_MAX_BYTES` (the
    /// caller treats the peer as dead).
    fn push(&mut self, idx: usize, bytes: Vec<u8>) -> Option<()> {
        if self.bytes + bytes.len() > EARLY_MAX_BYTES {
            return None;
        }
        self.grow(idx);
        self.bytes += bytes.len();
        self.queues[idx].push_back(bytes);
        Some(())
    }

    /// Install the callback for channel `idx`.
    fn install(&mut self, idx: usize, cb: FrameCb) {
        self.grow(idx);
        self.cbs[idx] = Some(cb);
    }

    /// Offer side: a fresh channel set — no callbacks installed, nothing
    /// queued (no channel existed before the offer).
    fn reset(&mut self, channels: usize) {
        self.cbs = vec![None; channels];
        self.queues = vec![VecDeque::new(); channels];
        self.draining = vec![false; channels];
        self.bytes = 0;
    }

    /// Take the drain of channel `idx`: its callback and the first queued
    /// frame, when a callback is installed, nobody is draining and something
    /// is queued.
    fn claim(&mut self, idx: usize) -> Option<(FrameCb, Vec<u8>)> {
        if self.draining.get(idx).copied().unwrap_or(false) {
            return None;
        }
        let cb = self.cbs.get(idx)?.clone()?;
        let bytes = self.queues.get_mut(idx)?.pop_front()?;
        self.bytes -= bytes.len();
        self.draining[idx] = true;
        Some((cb, bytes))
    }

    /// Next frame of a drain; `None` hands the drain back (queue empty).
    fn next(&mut self, idx: usize) -> Option<Vec<u8>> {
        let bytes = self.queues[idx].pop_front();
        match &bytes {
            Some(b) => self.bytes -= b.len(),
            None => self.draining[idx] = false,
        }
        bytes
    }
}

/// State shared with channel callbacks (no Arc cycles with PeerHandle).
struct PeerState {
    channels: Mutex<Vec<Option<Arc<RTCDataChannel>>>>,
    /// Callbacks and frames in flight under one lock: installing a callback
    /// and taking the drain are a single step.
    ingress: std::sync::Mutex<Ingress>,
    expected: AtomicUsize,
    opened: AtomicUsize,
    connected: AtomicBool,
    /// the connection lost its pairs; `dead` follows after the grace period
    disconnected: AtomicBool,
    /// set when the connection dies (failed/closed, or disconnected for
    /// longer than `DISCONNECT_GRACE`): sends and waits fail fast instead of
    /// polling forever
    dead: AtomicBool,
    notify: Notify,
}

impl PeerState {
    fn new() -> Self {
        PeerState {
            channels: Mutex::new(vec![]),
            ingress: std::sync::Mutex::new(Ingress::default()),
            expected: AtomicUsize::new(0),
            opened: AtomicUsize::new(0),
            connected: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
            dead: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    /// Route one frame of channel `idx` to its callback (what the channel's
    /// read loop calls per message). The frame queues when the callback is
    /// not installed yet or another task is mid-delivery; otherwise this
    /// caller runs the drain, awaiting the callback here — that wait is the
    /// backpressure on the peer. A backlog over `EARLY_MAX_BYTES` marks the
    /// peer dead.
    async fn deliver(self: &Arc<Self>, idx: usize, bytes: Vec<u8>) {
        let claim = {
            let mut ing = self.ingress.lock().unwrap();
            if ing.push(idx, bytes).is_none() {
                drop(ing);
                self.mark_dead();
                return;
            }
            ing.claim(idx)
        };
        if let Some((cb, first)) = claim {
            self.drain(idx, cb, first).await;
        }
    }

    /// Deliver `first` and everything queued behind it, in order, holding
    /// the drain of channel `idx` until the queue is empty. Pushers that
    /// come meanwhile only queue.
    async fn drain(&self, idx: usize, cb: FrameCb, first: Vec<u8>) {
        let mut bytes = first;
        loop {
            cb(bytes).await;
            let next = self.ingress.lock().unwrap().next(idx);
            let Some(next) = next else { return };
            bytes = next;
        }
    }

    /// Bind a channel the peer announced: the label must be a canonical
    /// `fj-<n>` with `n` below the expected count and that index must still
    /// be free. Returns the index, leaving the channel in the registry.
    async fn admit_channel(&self, dc: Arc<RTCDataChannel>) -> Option<usize> {
        let idx = channel_index(dc.label(), self.expected.load(Ordering::SeqCst))?;
        let mut channels = self.channels.lock().await;
        if idx >= channels.len() {
            channels.resize(idx + 1, None);
        }
        if channels[idx].is_some() {
            return None;
        }
        channels[idx] = Some(dc);
        Some(idx)
    }

    fn mark_dead(&self) {
        self.dead.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// `RTCPeerConnectionState` changes: Failed/Closed are final at once;
    /// Disconnected only after `DISCONNECT_GRACE` without a reconnect.
    fn on_state(self: &Arc<Self>, st: RTCPeerConnectionState) {
        match st {
            RTCPeerConnectionState::Disconnected => {
                self.disconnected.store(true, Ordering::SeqCst);
                let state = Arc::clone(self);
                tokio::spawn(async move {
                    tokio::time::sleep(DISCONNECT_GRACE).await;
                    if state.disconnected.load(Ordering::SeqCst) {
                        state.mark_dead();
                    }
                });
            }
            RTCPeerConnectionState::Connected => {
                self.connected.store(true, Ordering::SeqCst);
                self.disconnected.store(false, Ordering::SeqCst);
            }
            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                self.disconnected.store(false, Ordering::SeqCst);
                self.mark_dead();
            }
            _ => {}
        }
    }
}

pub struct PeerHandle {
    pc: Arc<RTCPeerConnection>,
    state: Arc<PeerState>,
}

#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    #[error("data channel(s) did not open")]
    ChannelOpen,
    #[error("peer connection failed")]
    Failed,
    #[error("channel index out of range")]
    NoChannel,
    #[error("{0}")]
    Webrtc(#[from] webrtc::Error),
}

pub type PResult<T> = std::result::Result<T, PeerError>;

/// Parse a data channel label from the peer. Only exactly `fj-<n>` with a
/// canonical decimal `n` (`0`..`expected - 1`: no sign, no leading zero, no
/// whitespace) is accepted.
fn channel_index(label: &str, expected: usize) -> Option<usize> {
    let digits = label.strip_prefix("fj-")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    let n: usize = digits.parse().ok()?;
    (n < expected).then_some(n)
}

impl PeerHandle {
    pub async fn new(ice: &IceConfig) -> PResult<Arc<PeerHandle>> {
        let mut me = MediaEngine::default();
        me.register_default_codecs()?;
        let mut se = webrtc::api::setting_engine::SettingEngine::default();
        // CLI-to-CLI on one host: skip mDNS (.local names do not resolve
        // across processes here) and include loopback candidates so pure
        // `--stun none` sessions connect on localhost.
        se.set_ice_multicast_dns_mode(webrtc::ice::mdns::MulticastDnsMode::Disabled);
        se.set_include_loopback_candidate(true);
        let api = APIBuilder::new()
            .with_media_engine(me)
            .with_setting_engine(se)
            .build();
        let pc = api.new_peer_connection(ice.to_rtc()).await?;
        let state = Arc::new(PeerState::new());

        // connection liveness: mark the peer dead so the transfer loop stops
        {
            let state = state.clone();
            pc.on_peer_connection_state_change(Box::new(move |st| {
                let state = state.clone();
                Box::pin(async move {
                    state.on_state(st);
                    if std::env::var("FJ_DEBUG").is_ok() {
                        eprintln!("[fj-debug pid={}] pc state: {st:?}", std::process::id());
                    }
                })
            }));
        }

        if std::env::var("FJ_DEBUG").is_ok() {
            pc.on_ice_connection_state_change(Box::new(|st| {
                Box::pin(async move {
                    eprintln!("[fj-debug pid={}] ice state: {st:?}", std::process::id());
                })
            }));
        }

        // answer side: channels arrive via on_data_channel
        {
            let state = state.clone();
            pc.on_data_channel(Box::new(move |dc| {
                let state = state.clone();
                Box::pin(async move {
                    if std::env::var("FJ_DEBUG").is_ok() {
                        eprintln!(
                            "[fj-debug pid={}] on_data_channel label={:?}",
                            std::process::id(),
                            dc.label()
                        );
                    }
                    match state.admit_channel(Arc::clone(&dc)).await {
                        Some(idx) => wire_channel(&dc, idx, &state),
                        None => reject_channel(dc),
                    }
                })
            }));
        }

        Ok(Arc::new(PeerHandle {
            pc: pc.into(),
            state,
        }))
    }

    /// Offer side: create N channels, produce the offer SDP (waits for ICE
    /// gathering up to GATHER_TIMEOUT_MS, then continues with the candidates
    /// gathered so far).
    pub async fn create_offer(&self, channels: usize) -> PResult<String> {
        self.state.expected.store(channels, Ordering::SeqCst);
        {
            let mut ch = self.state.channels.lock().await;
            ch.clear();
            ch.resize(channels, None);
            self.state.ingress.lock().unwrap().reset(channels);
        }
        self.state.opened.store(0, Ordering::SeqCst);
        for i in 0..channels {
            let init = RTCDataChannelInit {
                ordered: Some(true),
                ..Default::default()
            };
            let dc = self
                .pc
                .create_data_channel(&format!("fj-{i}"), Some(init))
                .await?;
            wire_channel(&dc, i, &self.state);
            let mut ch = self.state.channels.lock().await;
            ch[i] = Some(dc);
        }
        let offer = self.pc.create_offer(None).await?;
        self.pc.set_local_description(offer).await?;
        self.wait_gathering().await;
        let desc = self.pc.local_description().await.ok_or(PeerError::Failed)?;
        Ok(desc.sdp)
    }

    /// Answer side: apply the offer, answer, wait for gathering.
    pub async fn accept_offer(&self, offer_sdp: &str, channels: usize) -> PResult<String> {
        self.state.expected.store(channels, Ordering::SeqCst);
        {
            // keep any callbacks already installed (glue registers them
            // before applying the offer); just size the registry
            let mut ing = self.state.ingress.lock().unwrap();
            if ing.cbs.len() < channels {
                ing.grow(channels - 1);
            }
        }
        self.pc
            .set_remote_description(RTCSessionDescription::offer(offer_sdp.to_string())?)
            .await?;
        let answer = self.pc.create_answer(None).await?;
        self.pc.set_local_description(answer).await?;
        self.wait_gathering().await;
        let desc = self.pc.local_description().await.ok_or(PeerError::Failed)?;
        Ok(desc.sdp)
    }

    /// Offer side: apply the remote answer.
    pub async fn set_answer(&self, answer_sdp: &str) -> PResult<()> {
        if std::env::var("FJ_DEBUG").is_ok() {
            let d = self.pc.local_description().await;
            let cands = d.map(|d| d.sdp.matches("candidate").count()).unwrap_or(0);
            eprintln!(
                "[fj-debug pid={}] set_answer: answer has {} candidate lines; local offer had {cands}",
                std::process::id(),
                answer_sdp.matches("candidate").count()
            );
        }
        self.pc
            .set_remote_description(RTCSessionDescription::answer(answer_sdp.to_string())?)
            .await?;
        Ok(())
    }

    async fn wait_gathering(&self) {
        let mut done = self.pc.gathering_complete_promise().await;
        let _ = tokio::time::timeout(Duration::from_millis(GATHER_TIMEOUT_MS), async move {
            let _ = done.recv().await;
        })
        .await;
        // on timeout: continue with the candidates gathered so far
    }

    /// Wait until all expected channels are open.
    pub async fn wait_channels_open(&self, timeout: Duration) -> PResult<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let expected = self.state.expected.load(Ordering::SeqCst);
            if expected > 0
                && self.state.opened.load(Ordering::SeqCst) >= expected
                && self.state.connected.load(Ordering::SeqCst)
            {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(PeerError::ChannelOpen);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Install a frame callback for channel `ch` (binary messages only) and
    /// deliver what is queued for it, in arrival order: the frames that
    /// came before installation and whatever the read loop queues while
    /// this runs (it only queues, so nothing overtakes them and no second
    /// callback runs beside this one). Should the read loop already hold the
    /// drain, that drain delivers the queue and this returns at once. The
    /// callback is awaited in the draining task, so an awaiting callback
    /// pauses the channel until it returns; a later install applies from
    /// the next drain.
    pub async fn on_frame<F, Fut>(&self, ch: usize, cb: F)
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let cb: FrameCb = Arc::new(move |bytes| Box::pin(cb(bytes)));
        let claim = {
            let mut ing = self.state.ingress.lock().unwrap();
            ing.install(ch, cb);
            ing.claim(ch)
        };
        if let Some((cb, first)) = claim {
            self.state.drain(ch, cb, first).await;
        }
    }

    /// Send bytes on channel `ch`, honoring the backpressure watermark.
    /// Fails fast once the connection is dead, or when the queue stays above
    /// the watermark for 15 s (dead peers can buffer silently forever).
    pub async fn send_backpressured(&self, ch: usize, bytes: Vec<u8>) -> PResult<usize> {
        let stalled_for = std::time::Instant::now();
        loop {
            if self.state.dead.load(Ordering::SeqCst) {
                return Err(PeerError::Failed);
            }
            let dc = self
                .state
                .channels
                .lock()
                .await
                .get(ch)
                .cloned()
                .flatten()
                .ok_or(PeerError::NoChannel)?;
            if (dc.buffered_amount().await as u64) < BACKPRESSURE_HIGH_BYTES {
                return Ok(dc.send(&bytes.into()).await?);
            }
            if stalled_for.elapsed() > Duration::from_secs(15) {
                return Err(PeerError::Failed);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// True once the connection failed, closed, or stayed disconnected for
    /// longer than `DISCONNECT_GRACE`.
    pub fn is_dead(&self) -> bool {
        self.state.dead.load(Ordering::SeqCst)
    }

    pub async fn buffered_amount(&self, ch: usize) -> PResult<usize> {
        let dc = self
            .state
            .channels
            .lock()
            .await
            .get(ch)
            .cloned()
            .flatten()
            .ok_or(PeerError::NoChannel)?;
        Ok(dc.buffered_amount().await)
    }

    /// Selected pair's local candidate type: "host" | "srflx" | "relay".
    pub async fn selected_candidate_type(&self) -> Option<String> {
        let report = self.pc.get_stats().await;
        selected_candidate_type(&report)
    }

    /// Transport stats for the UI.
    pub async fn stats(&self) -> Stats {
        let report = self.pc.get_stats().await;
        let mut out = Stats::default();
        for s in report.reports.values() {
            if let StatsReportType::CandidatePair(cp) = s {
                if let Some(rtt) =
                    (cp.current_round_trip_time > 0.0).then_some(cp.current_round_trip_time)
                {
                    out.rtt_ms = Some(rtt * 1000.0);
                }
                if cp.available_outgoing_bitrate > 0.0 {
                    out.mbps = Some(cp.available_outgoing_bitrate / 1_000_000.0);
                }
            }
        }
        out.candidate = selected_candidate_type(&report);
        out
    }

    pub async fn close(&self) -> PResult<()> {
        self.pc.close().await?;
        Ok(())
    }
}

/// Close a channel the peer announced with an unexpected label (or a
/// duplicate index). It is closed again once open, because a channel that has
/// not opened yet has no stream to reset.
fn reject_channel(dc: Arc<RTCDataChannel>) {
    let opener = Arc::clone(&dc);
    dc.on_open(Box::new(move || {
        let dc = Arc::clone(&opener);
        Box::pin(async move {
            let _ = dc.close().await;
        })
    }));
    tokio::spawn(async move {
        let _ = dc.close().await;
    });
}

/// Wire open/message handlers of a data channel into shared state.
fn wire_channel(dc: &Arc<RTCDataChannel>, idx: usize, state: &Arc<PeerState>) {
    {
        let state = state.clone();
        dc.on_open(Box::new(move || {
            let state = state.clone();
            Box::pin(async move {
                state.opened.fetch_add(1, Ordering::SeqCst);
                state.connected.store(true, Ordering::SeqCst);
                state.notify.notify_waiters();
            })
        }));
    }
    {
        let state = state.clone();
        dc.on_message(Box::new(move |msg: DataChannelMessage| {
            let state = state.clone();
            Box::pin(async move {
                if msg.is_string {
                    return;
                }
                state.deliver(idx, msg.data.to_vec()).await;
            })
        }));
    }
}

fn selected_candidate_type(report: &StatsReport) -> Option<String> {
    let mut local_id = None;
    for s in report.reports.values() {
        if let StatsReportType::CandidatePair(cp) = s
            && cp.nominated
            && format!("{:?}", cp.state).eq_ignore_ascii_case("succeeded")
        {
            local_id = Some(cp.local_candidate_id.clone());
        }
    }
    let local_id = local_id?;
    for s in report.reports.values() {
        if let StatsReportType::LocalCandidate(c) = s
            && c.id == local_id
        {
            return Some(format!("{:?}", c.candidate_type).to_lowercase());
        }
    }
    None
}

/// Loopback smoke: two peers in one process over host candidates.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_labels_are_canonical_and_bounded() {
        let expected = 4;
        // every negotiated channel is accepted
        for n in 0..expected {
            assert_eq!(channel_index(&format!("fj-{n}"), expected), Some(n));
        }
        // out of range / huge (would resize the registry to n+1 before)
        assert_eq!(channel_index("fj-4", expected), None);
        assert_eq!(channel_index("fj-4294967296", expected), None);
        assert_eq!(
            channel_index("fj-1073741824", expected),
            None,
            "the reported 8 GiB label"
        );
        assert_eq!(channel_index("fj-18446744073709551616", expected), None);
        // not canonical decimal
        for bad in [
            "fj-+1", "fj--1", "fj-01", "fj- 1", "fj-1 ", "fj-1x", "fj-", "fj-0x1",
        ] {
            assert_eq!(channel_index(bad, expected), None, "{bad:?}");
        }
        // not our naming at all
        for bad in ["0", "fj0-1", "FJ-1", "fj_1", "", "fj-١"] {
            assert_eq!(channel_index(bad, expected), None, "{bad:?}");
        }
        // nothing is negotiated yet
        assert_eq!(channel_index("fj-0", 0), None);
    }

    #[tokio::test]
    async fn duplicate_channel_index_is_rejected() {
        let a = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let _offer = a.create_offer(2).await.unwrap();
        let dcs: Vec<Arc<RTCDataChannel>> = a
            .state
            .channels
            .lock()
            .await
            .iter()
            .map(|c| c.clone().expect("created"))
            .collect();
        a.state.channels.lock().await.clear();
        a.state.expected.store(2, Ordering::SeqCst);
        assert_eq!(a.state.admit_channel(Arc::clone(&dcs[0])).await, Some(0));
        assert_eq!(
            a.state.admit_channel(Arc::clone(&dcs[0])).await,
            None,
            "the same index twice is refused"
        );
        assert_eq!(a.state.admit_channel(Arc::clone(&dcs[1])).await, Some(1));
        assert_eq!(
            a.state.channels.lock().await.len(),
            2,
            "registry never exceeds the expected count"
        );
        a.close().await.unwrap();
    }

    #[tokio::test]
    async fn early_buffer_is_bounded() {
        let state = Arc::new(PeerState::new());
        let half = vec![0u8; EARLY_MAX_BYTES / 2];
        // no callback yet: the frames wait in the queue
        state.deliver(0, half.clone()).await;
        state.deliver(0, half.clone()).await;
        assert!(!state.dead.load(Ordering::SeqCst));
        // one byte over the cap: dropped and the peer is dead
        state.deliver(0, vec![0u8; EARLY_MAX_BYTES / 2 + 1]).await;
        assert!(state.dead.load(Ordering::SeqCst));
        {
            let ing = state.ingress.lock().unwrap();
            assert_eq!(ing.queues[0].len(), 2);
            assert_eq!(ing.bytes, EARLY_MAX_BYTES);
        }
        // draining releases the whole budget
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let claim = {
            let mut ing = state.ingress.lock().unwrap();
            ing.install(
                0,
                Arc::new(move |bytes| {
                    let tx = tx.clone();
                    Box::pin(async move {
                        let _ = tx.send(bytes.len());
                    })
                }),
            );
            ing.claim(0)
        };
        let (cb, first) = claim.expect("the queue is drained");
        state.drain(0, cb, first).await;
        assert_eq!(rx.try_recv(), Ok(EARLY_MAX_BYTES / 2));
        assert_eq!(rx.try_recv(), Ok(EARLY_MAX_BYTES / 2));
        let mut ing = state.ingress.lock().unwrap();
        assert_eq!(ing.bytes, 0);
        assert!(!ing.draining[0]);
        assert!(ing.claim(0).is_none(), "nothing left to drain");
        // a channel that never saw a frame has nothing either
        assert!(ing.claim(7).is_none());
    }

    #[tokio::test]
    async fn early_frames_flush_once_and_are_cleared() {
        let a = PeerHandle::new(&IceConfig::default()).await.unwrap();
        // callback installed after frames were already buffered
        a.state.deliver(0, b"first".to_vec()).await;
        a.state.deliver(0, b"second".to_vec()).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        a.on_frame(0, move |bytes| {
            let tx = tx.clone();
            async move {
                tx.send(bytes).await.unwrap();
            }
        })
        .await;
        assert_eq!(rx.try_recv().unwrap(), b"first");
        assert_eq!(rx.try_recv().unwrap(), b"second");
        assert!(a.state.ingress.lock().unwrap().bytes == 0);
        // a second install must not replay them
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        a.on_frame(0, move |bytes| {
            let tx = tx2.clone();
            async move {
                tx.send(bytes).await.unwrap();
            }
        })
        .await;
        assert!(rx2.try_recv().is_err(), "early queue was drained");
        a.close().await.unwrap();
    }

    #[tokio::test]
    async fn a_live_frame_waits_behind_the_early_ones() {
        // E1 and E2 arrived before the callback. While the installer
        // delivers E1, the read loop routes L1: it must neither run a second
        // callback beside E1 nor overtake E2.
        let state = Arc::new(PeerState::new());
        state.deliver(0, b"E1".to_vec()).await;
        state.deliver(0, b"E2".to_vec()).await;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let installer = {
            let state = state.clone();
            let gate = gate.clone();
            tokio::spawn(async move {
                let cb: FrameCb = Arc::new(move |bytes| {
                    let tx = tx.clone();
                    let gate = gate.clone();
                    Box::pin(async move {
                        let park = bytes == b"E1";
                        tx.send(bytes).unwrap();
                        if park {
                            let _permit = gate.acquire().await;
                        }
                    })
                });
                let claim = {
                    let mut ing = state.ingress.lock().unwrap();
                    ing.install(0, cb);
                    ing.claim(0)
                };
                let (cb, first) = claim.expect("the installer takes the drain");
                state.drain(0, cb, first).await;
            })
        };
        // the installer is parked inside E1's callback
        assert_eq!(rx.recv().await, Some(b"E1".to_vec()));
        state.deliver(0, b"L1".to_vec()).await;
        assert!(
            rx.try_recv().is_err(),
            "no second callback while the installer is mid-delivery"
        );
        gate.add_permits(1);
        installer.await.unwrap();
        assert_eq!(rx.recv().await, Some(b"E2".to_vec()));
        assert_eq!(rx.recv().await, Some(b"L1".to_vec()));
        assert!(rx.try_recv().is_err(), "each frame exactly once");
        assert!(!state.ingress.lock().unwrap().draining[0]);
    }

    #[test]
    fn ice_config_debug_redacts_the_turn_credential() {
        let ice = IceConfig {
            stun: vec!["stun:stun.example.com:3478".into()],
            turn: Some((
                "turn:turn.example.com:3478".into(),
                "user".into(),
                "s3cret-pass".into(),
            )),
        };
        let shown = format!("{ice:?}");
        assert!(!shown.contains("s3cret-pass"), "{shown}");
        assert!(shown.contains("stun.example.com") && shown.contains("turn.example.com"));
        assert!(shown.contains("***"));
    }

    #[tokio::test]
    async fn callbacks_installed_after_the_offer_still_deliver() {
        // the engine's order: create_offer, then wire_frames on both sides
        let a = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let b = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let offer = a.create_offer(1).await.unwrap();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        a.on_frame(0, move |bytes| {
            let tx = tx_a.clone();
            async move {
                let _ = tx.send(bytes).await;
            }
        })
        .await;
        let answer = b.accept_offer(&offer, 1).await.unwrap();
        let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        b.on_frame(0, move |bytes| {
            let tx = tx_b.clone();
            async move {
                let _ = tx.send(bytes).await;
            }
        })
        .await;
        a.set_answer(&answer).await.unwrap();
        a.wait_channels_open(Duration::from_secs(10)).await.unwrap();
        b.wait_channels_open(Duration::from_secs(10)).await.unwrap();
        a.send_backpressured(0, b"to-b".to_vec()).await.unwrap();
        b.send_backpressured(0, b"to-a".to_vec()).await.unwrap();
        for rx in [&mut rx_b, &mut rx_a] {
            let got = tokio::time::timeout(Duration::from_secs(15), rx.recv())
                .await
                .expect("frame arrives")
                .expect("channel open");
            assert!(got == b"to-b" || got == b"to-a", "{got:?}");
        }
        a.close().await.unwrap();
        b.close().await.unwrap();
    }

    #[tokio::test]
    async fn loopback_4_channels() {
        let a = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let b = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        // CLI ordering: callbacks registered AFTER pairing (like the engine)
        let offer = a.create_offer(4).await.unwrap();
        let answer = b.accept_offer(&offer, 4).await.unwrap();
        for ch in 0..4 {
            let tx = tx.clone();
            b.on_frame(ch, move |bytes| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(bytes).await;
                }
            })
            .await;
        }
        a.set_answer(&answer).await.unwrap();
        a.wait_channels_open(Duration::from_secs(10)).await.unwrap();
        b.wait_channels_open(Duration::from_secs(10)).await.unwrap();
        for i in 0..40u32 {
            let ch = (i as usize) % 4;
            let msg = format!("{ch}:{i}").into_bytes();
            a.send_backpressured(ch, msg).await.unwrap();
        }
        let mut seen = std::collections::HashSet::new();
        for _ in 0..40 {
            let m = tokio::time::timeout(Duration::from_secs(15), rx.recv())
                .await
                .expect("frame arrives")
                .expect("channel open");
            seen.insert(m[0] as char);
        }
        assert_eq!(seen.len(), 4, "all 4 channels delivered: {seen:?}");
        a.close().await.unwrap();
        b.close().await.unwrap();
    }

    #[tokio::test]
    async fn loopback_host_candidates() {
        let a = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let b = PeerHandle::new(&IceConfig::default()).await.unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        b.on_frame(0, move |bytes| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(bytes).await;
            }
        })
        .await;

        let offer = a.create_offer(1).await.unwrap();
        assert!(offer.contains("m=application"), "SCTP data channel in SDP");
        let answer = b.accept_offer(&offer, 1).await.unwrap();
        a.set_answer(&answer).await.unwrap();

        a.wait_channels_open(Duration::from_secs(10)).await.unwrap();
        b.wait_channels_open(Duration::from_secs(10)).await.unwrap();

        a.send_backpressured(0, b"hello filejaunt".to_vec())
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("frame arrives")
            .expect("channel open");
        assert_eq!(got, b"hello filejaunt");

        let cand = a.selected_candidate_type().await;
        assert!(
            cand.as_deref().is_none_or(|c| c == "host"),
            "host candidates only (no STUN), got {cand:?}"
        );
        a.close().await.unwrap();
        b.close().await.unwrap();
    }

    #[tokio::test]
    async fn unexpected_channel_labels_are_ignored_and_connection_still_works() {
        // b declares two channels; a offers those two plus hostile extras
        // (huge index, non-canonical, duplicate) which b must refuse
        let a = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let b = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let _first = a.create_offer(2).await.unwrap();
        for label in ["fj-1073741824", "fj-+1", "fj-01", "fj-1 "] {
            let init = RTCDataChannelInit {
                ordered: Some(true),
                ..Default::default()
            };
            let _extra = a.pc.create_data_channel(label, Some(init)).await.unwrap();
        }
        // renegotiate: the extra channels ride a second offer
        let offer = {
            let o = a.pc.create_offer(None).await.unwrap();
            a.pc.set_local_description(o).await.unwrap();
            a.wait_gathering().await;
            a.pc.local_description().await.unwrap().sdp
        };
        let answer = b.accept_offer(&offer, 2).await.unwrap();
        for ch in 0..2 {
            let tx = tx.clone();
            b.on_frame(ch, move |bytes| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(bytes).await;
                }
            })
            .await;
        }
        a.set_answer(&answer).await.unwrap();
        a.wait_channels_open(Duration::from_secs(10)).await.unwrap();
        b.wait_channels_open(Duration::from_secs(10)).await.unwrap();
        for i in 0..6u32 {
            let ch = (i as usize) % 2;
            a.send_backpressured(ch, format!("{ch}:{i}").into_bytes())
                .await
                .unwrap();
        }
        let mut seen = std::collections::HashSet::new();
        for _ in 0..6 {
            let m = tokio::time::timeout(Duration::from_secs(15), rx.recv())
                .await
                .expect("frame arrives")
                .expect("channel open");
            seen.insert(m[0] as char);
        }
        assert_eq!(seen.len(), 2, "both negotiated channels deliver: {seen:?}");
        // b bound exactly the negotiated channels, whatever arrived besides
        let bound = b.state.channels.lock().await.len();
        assert_eq!(bound, 2, "registry stays at the negotiated size");
        assert_eq!(b.state.opened.load(Ordering::SeqCst), 2);
        a.close().await.unwrap();
        b.close().await.unwrap();
    }

    #[tokio::test]
    async fn stalled_callback_backpressures_the_sender() {
        // the consumer stops reading after one frame: the awaited callback
        // parks the read loop, so the sender's queue must back up instead
        // of the receiver buffering everything
        let a = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let b = PeerHandle::new(&IceConfig::default()).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let offer = a.create_offer(1).await.unwrap();
        let answer = b.accept_offer(&offer, 1).await.unwrap();
        b.on_frame(0, move |bytes| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(bytes).await;
            }
        })
        .await;
        a.set_answer(&answer).await.unwrap();
        a.wait_channels_open(Duration::from_secs(10)).await.unwrap();
        b.wait_channels_open(Duration::from_secs(10)).await.unwrap();

        let frame = vec![7u8; 16 * 1024];
        let mut send = Box::pin(a.send_backpressured(0, frame.clone()));
        let mut sent = 0usize;
        let stalled = loop {
            tokio::select! {
                r = &mut send => {
                    r.unwrap();
                    sent += 1;
                    if sent > 4096 {
                        break false;
                    }
                    send = Box::pin(a.send_backpressured(0, frame.clone()));
                }
                // one send not completing for 5 s: the receiver stopped
                // reading and the transport is full
                _ = tokio::time::sleep(Duration::from_secs(5)) => break true,
            }
        };
        assert!(
            stalled && sent < 4096,
            "the parked read loop must stall the sender after a bounded number of frames (sent {sent})"
        );

        // draining the consumer releases the pending send and every frame
        // arrives exactly once
        let got = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&got);
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                assert_eq!(m.len(), 16 * 1024);
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        tokio::time::timeout(Duration::from_secs(15), &mut send)
            .await
            .expect("the pending send completes once the consumer reads")
            .unwrap();
        sent += 1;
        tokio::time::timeout(Duration::from_secs(15), async {
            while got.load(Ordering::SeqCst) < sent {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("every sent frame is delivered");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            got.load(Ordering::SeqCst),
            sent,
            "nothing lost, nothing duplicated"
        );
        a.close().await.unwrap();
        b.close().await.unwrap();
    }
}
