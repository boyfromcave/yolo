// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The stratum server: one task per miner, messages byte for byte as the Perl writes them
//! (`ref/yolo/stratumsolo`, `stratumpool`; plan §3.2.2). Nothing here knows about Yellowback
//! beyond logging the tag of the job it hands out.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::Duration;

use serde_json::Value;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::codec::dsha256;
use crate::pairs::{classify_address, split_username, PayoutKind};
use crate::poller::job_time;
use crate::rpc::SchemeVerdict;
use crate::state::{MinerInfo, State};
use crate::work::{assemble_block, assemble_header, build_paired_work, build_work, meets_target, share_target, BuildParams, Submit, Work};

/// Bytes of nonce the pool fixes per client: the Perl's `nonce1_size` is 16 but
/// `sprintf("%04x", id) . newkey(16 - 4)` yields 4 + 24 = 28 hex chars, i.e. 14 bytes
/// (`ref/yolo/stratumsolo:77`, `newkey` at :303 doubles its argument), leaving 18 bytes of
/// nonce2 for the miner. Reproduced exactly: the recorded Perl exchanges show 28-char nonce1
/// and 36-char nonce2 (Y-F candidate: the Perl comment says "leaves 8 bytes").
pub const NONCE1_SIZE: usize = 14;
pub const NONCE1_HEX_LEN: usize = NONCE1_SIZE * 2;
pub const MINER_TIMEOUT: Duration = Duration::from_secs(60);
const JOBS_KEPT: usize = 8;
/// Headers remembered per job for the duplicate check (`--share-ratio`). A job's set holds at
/// most this many 32-byte header hashes and dies with the job, so one connection holds at most
/// `JOBS_KEPT × SHARES_PER_JOB × 32` = 32 KiB of them (about 64 KiB with the set's overhead),
/// and the pool at the default 1,024 connections at most 32 MiB (about 64 MiB). The share that
/// fills the set is accepted and the miner is moved to a fresh job (`clean_jobs`); a later share
/// on the full job is refused `job-full`, without counting as a bad submit nor handing out
/// another job, since an honest miner may still have shares for it in flight. At a share every few seconds a job would need
/// several minutes to fill, longer than a 75-second block interval.
const SHARES_PER_JOB: usize = 128;
/// Accepted shares that forgive one refused submit (`bad_submits` − 1). An honest card whose
/// refused submits stay under one in this many shares (about 3 %, far above a healthy GPU's
/// invalid-solution rate) never accumulates to a disconnect. A peer must send this many shares
/// for each refused submit it wants forgiven: at the all-ones share target those shares are
/// free, so it can keep at most one refused submit (one Equihash check, ~14 µs at 192,7) per
/// thirty-three lines, and a flood with fewer shares between refusals still reaches the limit.
pub const SHARES_PER_FORGIVEN: u32 = 32;
/// The node's `submitblock` verdicts for a block that lost a race (another block at the height,
/// or a tip that moved on): not the miner's fault, never counted as bad submits.
pub const RACE_VERDICTS: [&str; 4] = ["inconclusive", "duplicate", "duplicate-inconclusive", "bad-prevblk"];

/// A job handed out and the shares already counted on it.
struct Job {
    work: Work,
    /// SHA256d of each counted share's header (nonce2 and solution included).
    shares: HashSet<[u8; 32]>,
    /// When the pool read this job's header time from the node (the fetch of the template it was
    /// built from, for a paired job too). Block pacing counts from here.
    issued: std::time::Instant,
}

/// PQREADY step 2 (`only`): the refusal for a payout address that is not post-quantum, naming
/// the fix; None for a PQ address, and before step 2.
pub fn pq_refusal(only: bool, rule: Option<crate::pq::PqCoinbase>, kind: &PayoutKind) -> Option<String> {
    if !only || matches!(kind, PayoutKind::Pq(_)) {
        return None;
    }
    let when = rule.map(|r| r.step2_text()).unwrap_or_else(|| "this block".into());
    Some(format!("Invalid address: from {} (PQREADY step 2) this pool pays post-quantum addresses only, not {}; {}", when, kind.name(), crate::pq::PQ_FIX))
}

/// The grace-period warning for a miner that mines to an address that is not post-quantum: in the
/// pool's log, once per connection (at `mining.authorize`, or when step 1 begins while it is
/// connected). Stratum has no warning a miner sees (and `client.show_message` is unknown to some
/// miners).
fn grace_warning(index: u64, address: &str, kind: &PayoutKind, rule: crate::pq::PqCoinbase) {
    warn!(
        "miner {}: {} is a {} address: accepted during the PQREADY grace period, refused from {} (step 2); the miner should {}",
        index,
        shown(address),
        kind.name(),
        rule.step2_text(),
        crate::pq::PQ_FIX
    );
}

/// An FN-DSA-512 username on a node not yet seen to admit that scheme at the current height: asks
/// `getcoinbasetemplatefor` for it (no transactions named) and returns the refusal when the node
/// answers that the scheme is not active. Any other answer, or no template or paired source yet,
/// accepts as before: yolo does not guess. The second value is whether the node was asked: such an
/// attempt is never refunded to the IP's budget (review M-1).
///
/// The call is made only when the template carries `pqcoinbase` (the network has a step 1
/// height): yolo cannot see whether PQREADY itself is active at the next height, but it can see
/// that rule, and without it consensus never refuses a coinbase over its scheme
/// (`bad-cb-pq-scheme-inactive` applies from step 1). A settled answer, the refusal and the
/// pre-PQREADY one included, is remembered per (parent, address) for `Limits::scheme_recheck`
/// ([`Shared::scheme_answer`]), so repeated authorizes of one address cost one call per parent.
async fn scheme_refusal(state: &State, address: &str, kind: &PayoutKind) -> (Option<String>, bool) {
    let PayoutKind::Pq(spk) = kind else { return (None, false) };
    if crate::pq::is_bonsai_script(spk) {
        return bonsai_refusal(state).await;
    }
    if !crate::pq::is_fn_dsa_script(spk) {
        return (None, false);
    }
    let Some(source) = state.coinbase.clone() else { return (None, false) };
    let (height, prev) = {
        let g = state.lock();
        if g.template_stale() {
            return (None, false);
        }
        let Some(t) = g.template.as_ref().filter(|t| t.pqcoinbase.is_some()) else { return (None, false) };
        (t.height, t.previousblockhash.to_ascii_lowercase())
    };
    if state.falcon_known_active(height) {
        return (None, false);
    }
    let verdict = match state.scheme_answer(&prev, address) {
        Some(v) => return (refusal_for(v, height), false),
        None => {
            let (a, p) = (address.to_string(), prev.clone());
            match tokio::task::spawn_blocking(move || source.coinbase_for(&a, &p, &[])).await {
                Ok(Ok(_)) => {
                    state.saw_falcon(height);
                    Some(SchemeVerdict::Active)
                }
                Ok(Err(e)) => {
                    let v = e.scheme_verdict();
                    if v != Some(SchemeVerdict::Inactive) {
                        debug!("scheme check for {}: {} (accepted)", shown(address), e);
                    }
                    v
                }
                Err(_) => None,
            }
        }
    };
    // a transient answer (None) settles nothing: accepted, and asked again next time
    let Some(v) = verdict else { return (None, true) };
    state.remember_scheme_answer(&prev, address, v);
    (refusal_for(v, height), true)
}

/// A Bonsai username: refused unless the node says it may be paid in the block after the template's
/// parent ([`crate::pq::bonsai_usable`]), and, unlike an FN-DSA-512 one, also when the node gives no
/// answer. The answer is the same for every address: remembered per parent. The second value is
/// whether the node was asked.
async fn bonsai_refusal(state: &State) -> (Option<String>, bool) {
    const KEY: &str = "bonsai";
    let refusal = |v: SchemeVerdict| (v != SchemeVerdict::Active).then(crate::pq::bonsai_refusal);
    let no_answer = || Some("Invalid address: the pool's node did not say whether a Bonsai address can be paid; try again".to_string());
    let parent = {
        let g = state.lock();
        g.template.as_ref().filter(|_| !g.template_stale()).map(|t| t.previousblockhash.to_ascii_lowercase())
    };
    let Some(parent) = parent else { return (no_answer(), false) };
    if let Some(v) = state.scheme_answer(&parent, KEY) {
        return (refusal(v), false);
    }
    let rpc = state.rpc.clone();
    let answer = tokio::task::spawn_blocking(move || rpc.getblockchaininfo()).await;
    let Some(usable) = answer.as_ref().ok().and_then(|r| r.as_ref().ok()).and_then(|info| crate::pq::bonsai_usable(info, &parent)) else {
        debug!("Bonsai check: no answer for parent {}: {:?}", parent, answer.map(|r| r.map(|_| ())));
        return (no_answer(), true);
    };
    let verdict = if usable { SchemeVerdict::Active } else { SchemeVerdict::Inactive };
    state.remember_scheme_answer(&parent, KEY, verdict);
    (refusal(verdict), true)
}

fn refusal_for(v: SchemeVerdict, height: u32) -> Option<String> {
    (v == SchemeVerdict::Inactive).then(|| crate::pq::scheme_inactive_refusal(height))
}

pub fn make_nonce1(client_index: u64) -> String {
    let mut random = [0u8; NONCE1_SIZE - 2];
    if getrandom::fill(&mut random).is_err() {
        // Fallback: never happens on a supported platform, but a stratum server must not die.
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        random[..8].copy_from_slice(&(t as u64).to_le_bytes());
    }
    format!("{:04x}{}", client_index & 0xffff, hex::encode(random))
}

/// The JSON id as the Perl interpolates it (`$req->{'id'}`): numbers bare, strings quoted.
fn id_text(id: &Value) -> String {
    match id {
        Value::Null => "null".into(),
        other => other.to_string(),
    }
}

pub fn msg_subscribe(id: &Value, nonce1: &str) -> String {
    format!("{{\"id\":{},\"result\":[null,\"{}\"],\"error\":null}}\n", id_text(id), nonce1)
}
pub fn msg_authorized(id: &Value) -> String {
    format!("{{\"id\":{},\"result\": true,\"error\": null}}\n", id_text(id))
}
pub fn msg_auth_failed(id: &Value, why: &str) -> String {
    format!("{{\"id\":{},\"result\": false,\"error\": \"{}\"}}\n", id_text(id), why)
}
pub fn msg_extranonce(id: &Value) -> String {
    format!("{{\"id\":{},\"result\": true,\"error\": null}}\n", id_text(id))
}
pub fn msg_set_target(target: &str) -> String {
    format!("{{\"id\":null,\"method\":\"mining.set_target\",\"params\":[\"{}\"]}}\n", target)
}
pub fn msg_notify(w: &Work, clean: bool) -> String {
    format!(
        "{{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",{},\"ZcashPoW\"]}}\n",
        w.job_id, w.version, w.previousblockhash, w.merkleroot, w.light_client_root, w.time, w.bits, clean
    )
}
pub fn msg_submit_result(id: &Value, ok: bool) -> String {
    format!("{{\"id\":{},\"result\": {}}}\n", id_text(id), ok)
}
/// A refused request, with the stratum error triple `[code, message, null]` the miners read
/// (slush's stratum codes, as NOMP-family Equihash pools send them: 20 other, 21 job not found /
/// stale, 22 duplicate, 23 low difficulty, 24 unauthorized worker). The Perl
/// answered a refused submit `{"result": false}` alone, which miniZ logs as "Bad share: unknown"
/// and cannot tell from a stale one.
pub fn msg_refused(id: &Value, code: u32, message: &str) -> String {
    format!("{{\"id\":{},\"result\": false,\"error\": {}}}\n", id_text(id), serde_json::json!([code, message, null]))
}

/// Stratum error codes (see `msg_refused`).
pub const ERR_OTHER: u32 = 20;
pub const ERR_STALE: u32 = 21;
pub const ERR_DUPLICATE: u32 = 22;
pub const ERR_LOW_DIFFICULTY: u32 = 23;
pub const ERR_UNAUTHORIZED: u32 = 24;

/// Audit H-1: the longest line a miner may send. A `mining.submit` at 192,7 is about 1 KB
/// (806 hex chars of solution); anything near this is not a stratum message.
pub const MAX_LINE: usize = 8192;
/// Audit H-8: miner-controlled strings are logged `{:?}` and no longer than this.
const MAX_LOGGED: usize = 128;

/// A miner-controlled string as it may appear in the log: `{:?}` (control characters and
/// escapes shown escaped), cut to `MAX_LOGGED` bytes on a character boundary.
pub fn shown(s: &str) -> String {
    let mut end = s.len().min(MAX_LOGGED);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    if end < s.len() {
        format!("{:?}…", &s[..end])
    } else {
        format!("{:?}", s)
    }
}

/// `read_line` with a bound: `Ok(Some(line))` without its terminator, `Ok(None)` at EOF, and
/// an `InvalidData` error once `MAX_LINE` bytes arrive without a newline (the caller
/// disconnects; nothing more is buffered).
pub async fn read_line_capped<R: AsyncBufRead + Unpin>(reader: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Option<String>> {
    buf.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() { Ok(None) } else { Ok(Some(String::from_utf8_lossy(buf).into_owned())) };
        }
        let (take, done) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        if buf.len() + take > MAX_LINE {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("line longer than {} bytes", MAX_LINE)));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if done {
            buf.pop();
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(String::from_utf8_lossy(buf).into_owned()));
        }
    }
}

pub async fn serve(state: State, listener: TcpListener, generation_rx: watch::Receiver<u64>) {
    loop {
        match listener.accept().await {
            Ok((socket, peer)) => {
                // Audit H-2: a global cap and a per-IP cap on open sockets; a refused socket
                // is closed at once and never costs a task.
                let Ok(permit) = state.connection_permits.clone().try_acquire_owned() else {
                    warn!("miner from {} refused: {} connections open (--max-connections)", peer, state.limits.max_connections);
                    continue;
                };
                if !state.ip_connect(peer.ip()) {
                    warn!("miner from {} refused: {} connections from that address (--max-per-ip)", peer, state.limits.max_per_ip);
                    continue;
                }
                let index = {
                    let mut g = state.lock();
                    let i = g.clients_seen;
                    g.clients_seen += 1;
                    g.connections += 1;
                    i
                };
                info!("miner {} connected from {}", index, peer);
                let st = state.clone();
                let rx = generation_rx.clone();
                let pairs_rx = state.pairs.subscribe_versions();
                tokio::spawn(async move {
                    let client = Client::new(index, peer, rx, pairs_rx);
                    let authorized = client.run(socket, st.clone()).await;
                    {
                        let mut g = st.lock();
                        g.connections -= 1;
                        if authorized {
                            g.miners -= 1;
                        }
                    }
                    st.ip_disconnect(peer.ip());
                    drop(permit);
                    info!("miner {} disconnected", index);
                });
            }
            Err(e) => {
                warn!("accept: {}", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

struct Client {
    index: u64,
    peer: SocketAddr,
    nonce1: String,
    generation_rx: watch::Receiver<u64>,
    /// Ticks whenever a pair is replaced (paired miners only listen).
    pairs_rx: watch::Receiver<u64>,
    auth: bool,
    ready: bool,
    mining: bool,
    software: String,
    worker: String,
    /// The username's payout address (the part before the first `.`) and its kind, without
    /// `--payout`.
    address: String,
    payout: Option<PayoutKind>,
    /// Whether the grace-period warning was logged for this connection ([`grace_warning`]).
    grace_warned: bool,
    /// The pair version this miner's current job was built from (paired miners).
    pair_sent: u64,
    /// The last target sent to a paired miner (its jobs carry their own template's target).
    sent_target: Option<String>,
    /// The parent (`previousblockhash`, lower case) of the pair this paired miner's job was built
    /// from: a keepalive never re-sends a job whose parent is no longer the tip.
    pair_parent: Option<String>,
    work_number: u64,
    jobs: VecDeque<Job>,
    last_write: Instant,
    /// When the socket was accepted (the `mining.authorize` deadline counts from here).
    connected_at: Instant,
    /// When the miner last sent a line (the idle deadline counts from here).
    last_read: Instant,
    /// Submits refused (by the pool's own checks or by the node, race verdicts aside) less those
    /// forgiven by shares (`SHARES_PER_FORGIVEN`); cleared by a block the node accepts (audit
    /// H-3). A share never clears it: at the all-ones share target any well-formed submit is a
    /// share, and a share's solution is not checked.
    bad_submits: u32,
    /// Shares since a refused submit was last forgiven.
    share_credit: u32,
}

enum Action {
    Continue,
    Disconnect,
}

/// What a `mining.submit` came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Submitted {
    /// The node accepted the block.
    Block,
    /// Met the share target only (`--share-ratio`).
    Share,
    /// For a job the chain has moved past, or one this connection never had (`ERR_STALE`): the
    /// miner keeps the job it holds, nothing is counted against it, nothing reaches the node.
    Stale(&'static str),
    /// Refused by the pool's own checks or by the node: the stratum code and the verdict.
    Refused(u32, String),
}

impl Submitted {
    /// Whether the miner starts over on fresh work (`set_target` and a clean `mining.notify`): after
    /// a block, accepted or not, and after a malformed or invalid submit (the Perl's behaviour). A
    /// share leaves it on its job, and so does a stale submit (the miner already holds, or is about
    /// to get, the job on the new tip). So do the share-level refusals: a hash above the share
    /// target (`high-hash`), a repeat (`duplicate`) and a share on a full job (`job-full`, whose
    /// filling share already moved the miner). Each is a well-formed solution for a job that still
    /// extends the tip, and a fresh job for each one evicts the kept jobs that a GPU miner is still
    /// solving, so its next solutions come back `Job not found` (testnet-yb-fast, 2026-11-13: miniZ
    /// sent about one `high-hash` per five shares, and each one cost a clean job).
    fn restarts_miner(&self) -> bool {
        match self {
            Submitted::Block => true,
            Submitted::Share | Submitted::Stale(_) => false,
            Submitted::Refused(code, verdict) => !(*code == ERR_LOW_DIFFICULTY || *code == ERR_DUPLICATE || verdict == "job-full"),
        }
    }
}

impl Client {
    fn new(index: u64, peer: SocketAddr, generation_rx: watch::Receiver<u64>, pairs_rx: watch::Receiver<u64>) -> Client {
        let now = Instant::now();
        Client {
            index,
            peer,
            nonce1: make_nonce1(index),
            generation_rx,
            pairs_rx,
            auth: false,
            ready: false,
            mining: false,
            software: String::new(),
            worker: String::new(),
            address: String::new(),
            payout: None,
            grace_warned: false,
            pair_sent: 0,
            sent_target: None,
            pair_parent: None,
            work_number: 0,
            jobs: VecDeque::new(),
            last_write: now,
            connected_at: now,
            last_read: now,
            bad_submits: 0,
            share_credit: 0,
        }
    }

    /// A Sapling or post-quantum miner: its jobs are pairs (`crate::pairs`).
    fn is_paired(&self) -> bool {
        self.payout.as_ref().is_some_and(PayoutKind::is_paired)
    }

    /// The moment this socket is closed for silence: an unauthorized one must authorize
    /// within `auth_timeout`; an authorized one must say something within
    /// `idle_keepalives` keepalive periods (audit H-2).
    fn silence_deadline(&self, state: &State) -> Instant {
        if self.auth {
            self.last_read + state.limits.keepalive * state.limits.idle_keepalives
        } else {
            self.connected_at + state.limits.auth_timeout
        }
    }

    /// Serves the socket until it closes; returns whether the miner had authorized.
    async fn run(mut self, socket: TcpStream, state: State) -> bool {
        let (rd, mut wr) = socket.into_split();
        let mut reader = BufReader::new(rd);
        let mut line_buf = Vec::with_capacity(1024);
        let mut out = String::new();
        loop {
            let keepalive = tokio::time::sleep_until(self.last_write + state.limits.keepalive);
            let silence = tokio::time::sleep_until(self.silence_deadline(&state));
            let paired = self.is_paired();
            let action = tokio::select! {
                line = read_line_capped(&mut reader, &mut line_buf) => match line {
                    Ok(Some(line)) => {
                        self.last_read = Instant::now();
                        self.handle_line(&line, &state, &mut out).await
                    }
                    Ok(None) => Action::Disconnect,
                    Err(e) => { warn!("miner {}: read: {}, disconnecting", self.index, e); Action::Disconnect }
                },
                changed = self.generation_rx.changed() => {
                    if changed.is_err() { Action::Disconnect } else {
                        // New block, target, root or flags: every swap-path miner starts over
                        // (`flag_newblock`). A paired miner keeps its job until its next pair
                        // arrives (on a new block that job is void, and it is told nothing until then).
                        if !paired {
                            self.mining = false;
                            self.ready = false;
                        }
                        Action::Continue
                    }
                }
                changed = self.pairs_rx.changed(), if paired => {
                    if changed.is_err() {
                        Action::Disconnect
                    } else if !state.pairs.available() {
                        // The node has stopped serving getcoinbasetemplatefor: this miner would
                        // get no work; it is told so when it authorizes again.
                        warn!("miner {}: the node does not serve getcoinbasetemplatefor; disconnecting a {} miner", self.index, self.payout.as_ref().map_or("paired", PayoutKind::name));
                        Action::Disconnect
                    } else {
                        Action::Continue
                    }
                }
                _ = keepalive => {
                    // Never re-notify a job the node has already built past, nor a paired job
                    // whose parent is no longer the tip (it is void until its next pair).
                    let live = {
                        let g = state.lock();
                        !g.template_stale() && (!paired || g.template.as_ref().is_some_and(|t| self.pair_parent.as_deref() == Some(t.previousblockhash.to_ascii_lowercase().as_str())))
                    };
                    if self.mining && live {
                        if let Some(Job { work: w, .. }) = self.jobs.back() {
                            out.push_str(&msg_notify(w, false));
                            debug!("miner {}: keepalive re-notify job {}", self.index, w.job_id);
                        }
                    }
                    self.last_write = Instant::now();
                    Action::Continue
                }
                _ = silence => {
                    if self.auth {
                        warn!("miner {}: silent for {} keepalive periods, disconnecting", self.index, state.limits.idle_keepalives);
                    } else {
                        warn!("miner {}: no mining.authorize within {:?}, disconnecting", self.index, state.limits.auth_timeout);
                    }
                    Action::Disconnect
                }
            };
            let action = match action {
                Action::Continue => self.pump(&state, &mut out),
                a => a,
            };
            if !out.is_empty() {
                if wr.write_all(out.as_bytes()).await.is_err() {
                    break;
                }
                self.last_write = Instant::now();
                out.clear();
            }
            if let Action::Disconnect = action {
                let _ = wr.shutdown().await;
                break;
            }
        }
        if self.is_paired() {
            state.pairs.unsubscribe(&self.address, self.peer.ip());
        }
        state.miner_gone(self.index);
        self.auth
    }

    /// The Perl main loop's per-client branch: set the target for a miner that needs one, then
    /// hand out work to a miner that is authorized, targeted and idle.
    fn pump(&mut self, state: &State, out: &mut String) -> Action {
        if !self.auth {
            return Action::Continue;
        }
        if let Some(kind) = self.payout.as_ref() {
            // PQREADY step 2 reached while this miner mines to an address that is not
            // post-quantum: it gets no more work, and is told why if it authorizes again.
            let (why, grace) = state.lock().template.as_ref().map(|t| (pq_refusal(t.pq_only(), t.pqcoinbase, kind), t.pqcoinbase.filter(|_| t.pq_grace()))).unwrap_or((None, None));
            if let Some(why) = why {
                warn!("miner {}: {} disconnected: {}", self.index, shown(&self.address), why);
                return Action::Disconnect;
            }
            // Step 1 began while this miner was connected: the warning a new one gets, once.
            if let Some(r) = grace.filter(|_| !self.grace_warned && !matches!(kind, PayoutKind::Pq(_))) {
                grace_warning(self.index, &self.address, kind, r);
                self.grace_warned = true;
            }
        }
        if self.is_paired() {
            self.pump_paired(state, out);
            return Action::Continue;
        }
        self.pump_swap(state, out);
        Action::Continue
    }

    fn pump_swap(&mut self, state: &State, out: &mut String) {
        let g = state.lock();
        let Some(template) = g.template.as_ref() else { return };
        if g.template_stale() {
            // The node accepted a block at this height; wait for the poller's next template
            // (it has been woken) rather than hand out work that can only come back
            // `inconclusive`.
            return;
        }
        if !self.ready {
            // --share-ratio: an easier target than the block's keeps a miner talking between blocks
            let target = share_target(&template.target, state.limits.share_ratio).unwrap_or_else(|_| template.target.clone());
            out.push_str(&msg_set_target(&target));
            self.ready = true;
        }
        if !self.mining {
            // One job per client, numbered by a per-client counter (`stratumpool`'s
            // `$client->{'worknumber'}`; the `stratumsolo` global job is gone with the modes, Y7).
            self.work_number += 1;
            let params = BuildParams { job_id: self.work_number.to_string(), miner_script_pubkey: self.payout.as_ref().and_then(PayoutKind::swap_script), now: job_time(template) };
            let issued = g.template_at.unwrap_or_else(std::time::Instant::now);
            let work = match build_work(template, &state.policy, state.equihash, &params) {
                Ok(w) => Some(w),
                Err(e) => {
                    // every pump of every miner meets the same reason: logged once a minute
                    let why = e.to_string();
                    if state.log_build_failure(&why) {
                        warn!("miner {}: cannot build work: {} (said once a minute)", self.index, why);
                    } else {
                        debug!("miner {}: cannot build work: {}", self.index, why);
                    }
                    None
                }
            };
            drop(g);
            if let Some(w) = work {
                out.push_str(&msg_notify(&w, true));
                debug!("miner {}: job {} height {} tag {}", self.index, w.job_id, w.height, w.tag_kind());
                self.jobs.push_back(Job { work: w, shares: HashSet::new(), issued });
                while self.jobs.len() > JOBS_KEPT {
                    self.jobs.pop_front();
                }
                self.mining = true;
            }
        }
    }

    /// A paired miner's job: the current pair for its address, once the pair is for the tip and
    /// differs from the one its job was built from (or it needs a fresh job). Header fields,
    /// transactions and target all come from the pair's own template (note §8.2 step 4).
    fn pump_paired(&mut self, state: &State, out: &mut String) {
        let current = {
            let g = state.lock();
            let Some(template) = g.template.as_ref() else { return };
            if g.template_stale() {
                return;
            }
            let tip = template.previousblockhash.to_ascii_lowercase();
            state.pairs.current(&self.address).filter(|(_, p)| p.reference.previousblockhash == tip)
        };
        let Some((version, pair)) = current else { return };
        if self.mining && version == self.pair_sent {
            return;
        }
        self.work_number += 1;
        let params = BuildParams { job_id: self.work_number.to_string(), miner_script_pubkey: None, now: job_time(&pair.template) };
        self.pair_sent = version;
        self.pair_parent = Some(pair.reference.previousblockhash.clone());
        match build_paired_work(&pair.template, &pair.coinbase, &pair.flags, &state.policy, state.equihash, &params) {
            Ok(w) => {
                let target = share_target(&pair.template.target, state.limits.share_ratio).unwrap_or_else(|_| pair.template.target.clone());
                if self.sent_target.as_deref() != Some(target.as_str()) {
                    out.push_str(&msg_set_target(&target));
                    self.sent_target = Some(target);
                }
                out.push_str(&msg_notify(&w, true));
                debug!("miner {}: paired job {} height {} ({} txs, {} zat) tag {}", self.index, w.job_id, w.height, w.transaction_count, pair.amount, w.tag_kind());
                self.jobs.push_back(Job { work: w, shares: HashSet::new(), issued: pair.read_at });
                while self.jobs.len() > JOBS_KEPT {
                    self.jobs.pop_front();
                }
                self.mining = true;
            }
            Err(e) => warn!("miner {}: cannot build a paired job: {}", self.index, e),
        }
    }

    /// Marks the miner authorized (once; the gauge counts authorized miners only) and lists it.
    fn authorized(&mut self, state: &State, info: MinerInfo) {
        if !self.auth {
            self.auth = true;
            state.lock().miners += 1;
            state.miner_authorized(self.index, info);
        }
    }

    async fn handle_line(&mut self, line: &str, state: &State, out: &mut String) -> Action {
        let line = line.trim();
        if line.is_empty() {
            return Action::Continue;
        }
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                warn!("miner {}: garbage from {}, disconnecting", self.index, self.peer);
                return Action::Disconnect;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let params = req.get("params").and_then(Value::as_array).cloned().unwrap_or_default();
        let param = |i: usize| params.get(i).and_then(Value::as_str).unwrap_or("").to_string();
        match req.get("method").and_then(Value::as_str).unwrap_or("") {
            "mining.subscribe" => {
                self.software = param(0);
                out.push_str(&msg_subscribe(&id, &self.nonce1));
                info!("miner {}: subscribed ({}), nonce1 {}", self.index, shown(&self.software), self.nonce1);
                Action::Continue
            }
            "mining.authorize" => {
                // Audit H-4: one worker per connection, a per-IP budget, cached answers.
                let password_ok = |password: &str| state.password.as_ref().is_none_or(|expected| bool::from(password.as_bytes().ct_eq(expected.as_bytes())));
                if self.auth {
                    // The same worker again is answered from what the connection already holds (no
                    // node call); another worker is refused, and the socket closed.
                    if param(0) == self.worker && password_ok(&param(1)) {
                        out.push_str(&msg_authorized(&id));
                        debug!("miner {}: repeated mining.authorize for {}", self.index, shown(&self.worker));
                        return Action::Continue;
                    }
                    out.push_str(&msg_auth_failed(&id, "Auth Failed"));
                    warn!("miner {}: second mining.authorize for another worker, disconnecting", self.index);
                    return Action::Disconnect;
                }
                if !state.authorize_allowed(self.peer.ip()) {
                    out.push_str(&msg_auth_failed(&id, "Auth Failed"));
                    warn!("miner {}: too many mining.authorize from {}, disconnecting", self.index, self.peer.ip());
                    return Action::Disconnect;
                }
                self.worker = param(0);
                // Audit H-5: constant-time compare.
                if !password_ok(&param(1)) {
                    out.push_str(&msg_auth_failed(&id, "Auth Failed"));
                    warn!("miner {}: wrong password for {}", self.index, shown(&self.worker));
                    return Action::Disconnect;
                }
                if let Some(fixed) = &state.policy.payout {
                    // --payout: every block pays the fixed address; the username is a worker name.
                    // No node call: the attempt is given back to the IP's budget.
                    state.authorize_refund(self.peer.ip());
                    let mut end = self.worker.len().min(crate::pairs::MAX_LABEL);
                    while !self.worker.is_char_boundary(end) {
                        end -= 1;
                    }
                    let info = MinerInfo { address: fixed.address.clone(), label: Some(self.worker[..end].to_string()), kind: "fixed" };
                    self.authorized(state, info);
                    out.push_str(&msg_authorized(&id));
                    info!("miner {}: authorized as {}, paying {}", self.index, shown(&self.worker), fixed.address);
                    return Action::Continue;
                }
                // no --payout: the username is the payout address, optionally `<address>.<label>`
                let (address, label) = match split_username(&self.worker) {
                    Ok((a, l)) => (a.to_string(), l.map(String::from)),
                    Err(why) => {
                        out.push_str(&msg_auth_failed(&id, "Invalid address"));
                        warn!("miner {}: {}: {}", self.index, shown(&self.worker), why);
                        return Action::Disconnect;
                    }
                };
                if let Some(why) = crate::pairs::yugen_refusal(&address).or_else(|| crate::pairs::multisig_refusal(&address)) {
                    out.push_str(&msg_auth_failed(&id, &why));
                    warn!("miner {}: {} refused: {}", self.index, shown(&address), why);
                    return Action::Disconnect;
                }
                let cached = state.cached_address(&address);
                let was_cached = cached.is_some();
                let answer = match cached {
                    Some(kind) => Ok(kind),
                    None => {
                        let rpc = state.rpc.clone();
                        let a = address.clone();
                        match tokio::task::spawn_blocking(move || classify_address(&rpc, &a)).await {
                            Ok(Ok(kind)) => Ok(kind),
                            Ok(Err(e)) => Err(format!("validateaddress failed: {}", e)),
                            Err(e) => Err(format!("validateaddress task: {}", e)),
                        }
                    }
                };
                match answer {
                    Ok(Some(kind)) => {
                        if !was_cached {
                            state.cache_address(&address, Some(kind.clone()));
                        }
                        let rule = state.lock().template.as_ref().map(|t| (t.pq_only(), t.pq_grace(), t.pqcoinbase));
                        if let Some(why) = rule.and_then(|(only, _, r)| pq_refusal(only, r, &kind)) {
                            out.push_str(&msg_auth_failed(&id, &why));
                            warn!("miner {}: {} refused: {}", self.index, shown(&address), why);
                            return Action::Disconnect;
                        }
                        if let Some((_, true, Some(r))) = rule {
                            if !matches!(kind, PayoutKind::Pq(_)) {
                                grace_warning(self.index, &address, &kind, r);
                                self.grace_warned = true;
                            }
                        }
                        let (refused, asked) = scheme_refusal(state, &address, &kind).await;
                        if was_cached && !asked && refused.is_none() {
                            // answered without the node: the attempt is given back
                            state.authorize_refund(self.peer.ip());
                        }
                        if let Some(why) = refused {
                            out.push_str(&msg_auth_failed(&id, &why));
                            warn!("miner {}: {} refused: {}", self.index, shown(&address), why);
                            return Action::Disconnect;
                        }
                        if kind.is_paired() && (state.coinbase.is_none() || !state.pairs.available()) {
                            let why = format!("Invalid address: this pool cannot pay {} addresses now (its node does not serve getcoinbasetemplatefor)", kind.name());
                            out.push_str(&msg_auth_failed(&id, &why));
                            warn!("miner {}: {} is a {} address, and the node does not serve getcoinbasetemplatefor", self.index, shown(&address), kind.name());
                            return Action::Disconnect;
                        }
                        if kind.is_paired() {
                            if let Err(why) = state.pairs.subscribe(&address, kind.clone(), self.peer.ip()) {
                                out.push_str(&msg_auth_failed(&id, &why));
                                warn!("miner {}: {} refused: {}", self.index, shown(&address), why);
                                return Action::Disconnect;
                            }
                        }
                        let info = MinerInfo { address: address.clone(), label: label.clone(), kind: kind.name() };
                        info!("miner {}: authorized, paying {} ({}{})", self.index, shown(&address), kind.name(), label.as_deref().map(|l| format!(", worker {}", l)).unwrap_or_default());
                        self.address = address;
                        self.payout = Some(kind);
                        self.authorized(state, info);
                        out.push_str(&msg_authorized(&id));
                        Action::Continue
                    }
                    Ok(None) => {
                        if !was_cached {
                            state.cache_address(&address, None);
                        }
                        warn!("miner {}: {} is not a payout address this pool can pay", self.index, shown(&address));
                        out.push_str(&msg_auth_failed(&id, "Invalid address"));
                        Action::Disconnect
                    }
                    Err(e) => {
                        out.push_str(&msg_auth_failed(&id, "Invalid address"));
                        warn!("miner {}: {}", self.index, e);
                        Action::Disconnect
                    }
                }
            }
            "mining.extranonce.subscribe" => {
                // Acknowledged only, as `stratumpool` and `cenote` do. (`stratumsolo:101-105`
                // re-issued the target and the same job here; dropped with the modes, Y7.)
                out.push_str(&msg_extranonce(&id));
                Action::Continue
            }
            "mining.submit" => {
                if !self.auth {
                    out.push_str(&msg_refused(&id, ERR_UNAUTHORIZED, "Unauthorized worker"));
                    warn!("miner {}: submit before authorize, disconnecting", self.index);
                    return Action::Disconnect;
                }
                // Every submit is answered here, at once for a stale one: nothing between the
                // request and its answer waits on the node unless the submit is a block on the tip.
                let verdict = self.submit(&id, &params, state).await;
                if verdict.restarts_miner() {
                    self.mining = false;
                    self.ready = false;
                }
                out.push_str(&match &verdict {
                    Submitted::Block | Submitted::Share => msg_submit_result(&id, true),
                    Submitted::Stale(message) => msg_refused(&id, ERR_STALE, message),
                    Submitted::Refused(code, verdict) => msg_refused(&id, *code, verdict),
                });
                if self.bad_submits >= state.limits.max_bad_submits {
                    warn!("miner {}: {} bad submits, disconnecting", self.index, self.bad_submits);
                    return Action::Disconnect;
                }
                Action::Continue
            }
            other => {
                out.push_str(&msg_refused(&id, ERR_OTHER, "Unknown method"));
                warn!("miner {}: unknown method {}, disconnecting", self.index, shown(other));
                Action::Disconnect
            }
        }
    }

    /// `mining.submit` [worker, job id, ntime, nonce2, solution] → a block the node accepted
    /// (`submitblock` returned null), a share (`--share-ratio`: the hash meets the share target
    /// but not the block's; counted, never forwarded, its Equihash solution unchecked: shares
    /// only show that a miner is alive and how fast it is), stale, or refused; a refusal's verdict
    /// string is logged and kept for `/status`. A submit that fails the pool's own checks
    /// (shape, an `ntime` other than the job's, a repeat, hash above the share target, an Equihash
    /// solution that does not verify) never reaches the node (audit H-3, H-17), and neither does
    /// a stale one.
    ///
    /// Stale: a job id this connection does not hold, or a job on a parent that is no longer the
    /// tip (the current template is on another parent, or it is on the parent of a block this pool
    /// just had accepted: `template_stale`). A block on such a job could only be a fork block at a
    /// height the chain already has (`inconclusive` at best), so it is answered `ERR_STALE` at once
    /// and never forwarded. The grace is exactly the kept jobs that still extend the tip: a job
    /// replaced because the template changed at the same height (new transactions, a new
    /// `curtime`) builds a valid block on the tip and is still taken. A miner that still submits
    /// solutions for an old job after a clean `mining.notify` (miniZ did, on testnet-yb-fast) only
    /// gets stale answers, counted in `stale`, never against it.
    async fn submit(&mut self, _id: &Value, params: &[Value], state: &State) -> Submitted {
        let p = |i: usize| params.get(i).and_then(Value::as_str).unwrap_or("");
        let job_id = p(1);
        let Some(slot) = self.jobs.iter().rposition(|j| j.work.job_id == job_id) else {
            debug!("miner {}: stale submit for unknown job {}", self.index, shown(job_id));
            self.record_stale(state);
            return Submitted::Stale("Job not found");
        };
        let work = self.jobs[slot].work.clone();
        let on_tip = {
            let g = state.lock();
            g.template.as_ref().is_some_and(|t| crate::codec::reverse_hex(&t.previousblockhash) == work.previousblockhash) && !g.template_stale()
        };
        if !on_tip {
            debug!("miner {}: stale submit for job {} (height {}): the chain has moved past its parent", self.index, job_id, work.height);
            self.record_stale(state);
            return Submitted::Stale("Stale share");
        }
        let submit = match Submit::check(p(2), p(3), p(4), self.nonce1.len(), state.equihash) {
            Ok(s) => s,
            Err(e) => {
                warn!("miner {}: bad submit for job {}: {}", self.index, job_id, e);
                self.bad_submits += 1;
                return self.refuse(state, ERR_OTHER, "bad-submit");
            }
        };
        // The pool offers no ntime rolling: the header time is the job's, which is the node's
        // `curtime` (Y-F10). ZIP 301 lets a server enforce TIME unchanged, and the Equihash
        // miners (lolMiner, GMiner, miniZ, nheqminer, the devnet `stratum-miner`) echo the
        // job's nTime in `mining.submit`.
        if submit.ntime != work.time {
            warn!("miner {}: submit for job {} has ntime {} instead of the job's {}", self.index, job_id, shown(&submit.ntime), work.time);
            self.bad_submits += 1;
            return self.refuse(state, ERR_OTHER, "bad-ntime");
        }
        let header = assemble_header(&work, &self.nonce1, &submit);
        // The header hash identifies the submit; it is also checked against every kept job,
        // since jobs re-issued from an unchanged template have the same header fields.
        let key = match hex::decode(&header) {
            Ok(bytes) => dsha256(&bytes),
            Err(e) => {
                warn!("miner {}: cannot hash submit for job {}: {}", self.index, job_id, e);
                self.bad_submits += 1;
                return self.refuse(state, ERR_OTHER, "bad-submit");
            }
        };
        if self.jobs.iter().any(|j| j.shares.contains(&key)) {
            warn!("miner {}: duplicate submit for job {}", self.index, job_id);
            self.bad_submits += 1;
            return self.refuse(state, ERR_DUPLICATE, "duplicate");
        }
        match if state.limits.check_pow { meets_target(&header, &work.target) } else { Ok(true) } {
            Ok(true) => {}
            Ok(false) if state.limits.share_ratio > 1 && share_target(&work.target, state.limits.share_ratio).and_then(|t| meets_target(&header, &t)).unwrap_or(false) => {
                // A share neither counts as a bad submit nor clears the count (see `bad_submits`).
                let shares = &mut self.jobs[slot].shares;
                if shares.len() >= SHARES_PER_JOB {
                    debug!("miner {}: share for full job {} refused", self.index, job_id);
                    return self.refuse(state, ERR_STALE, "job-full");
                }
                shares.insert(key);
                if shares.len() >= SHARES_PER_JOB {
                    // the set is full: move the miner to a fresh job (`clean_jobs`)
                    self.mining = false;
                }
                self.share_credit += 1;
                if self.share_credit >= SHARES_PER_FORGIVEN {
                    self.share_credit = 0;
                    self.bad_submits = self.bad_submits.saturating_sub(1);
                }
                state.lock().shares += 1;
                debug!("miner {}: share for job {}", self.index, job_id);
                return Submitted::Share;
            }
            Ok(false) => {
                // Not counted against the miner nor in `rejected` (see `Inner::high_hash`): an
                // honest GPU miner sends these, and in a long block gap they would add up to a
                // disconnect. A flood of them costs a SHA256d each, like shares, and stays
                // bounded by the connection caps and the line limit; logged at debug, like shares
                // and stale submits, so a flood cannot fill the log (`/status` counts them).
                debug!("miner {}: submit for job {} is above the target, not forwarded", self.index, job_id);
                let mut g = state.lock();
                g.high_hash += 1;
                g.last_verdict = "high-hash".into();
                return Submitted::Refused(ERR_LOW_DIFFICULTY, "high-hash".into());
            }
            Err(e) => {
                warn!("miner {}: cannot hash submit for job {}: {}", self.index, job_id, e);
                self.bad_submits += 1;
                return self.refuse(state, ERR_OTHER, "bad-submit");
            }
        }
        let block = assemble_block(&work, &self.nonce1, &submit);
        let rpc = state.rpc.clone();
        // Audit H-3: at most `submits_in_flight` verifications and submitblock calls at once,
        // pool-wide.
        let _permit = state.submit_permits.acquire().await;
        if state.limits.check_pow {
            // The Equihash solution is checked here, off the reactor, and only for a header that
            // already meets the block target (the SHA256d check above is the cheap filter): a
            // peer can grind a garbage solution to the target with SHA256d alone, and the node
            // must not be made to verify it.
            let equihash = state.equihash;
            let header_hex = header.clone();
            let checked = tokio::task::spawn_blocking(move || hex::decode(&header_hex).map_err(|e| e.to_string()).and_then(|h| equihash.verify_header(&h))).await;
            match checked {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!("miner {}: submit for job {} meets the target with an invalid Equihash solution ({}), not forwarded", self.index, job_id, e);
                    self.remember(slot, key);
                    self.bad_submits += 1;
                    return self.refuse(state, ERR_OTHER, "bad-solution");
                }
                Err(e) => {
                    warn!("miner {}: Equihash task: {}", self.index, e);
                    return self.refuse(state, ERR_OTHER, "task-error");
                }
            }
        }
        if !state.limits.min_block_interval.is_zero() {
            // Block pacing (`crate::pace`): a block whose job is younger than the interval is not
            // sent to the node now. It is held, or it competes with the held one, or it is passed
            // over; in each case the miner is answered `true` at once and credited a share, and
            // stays on its job. A solution that is not the held block is never answered stale or
            // invalid: it was a good block, and a refusal would make a miner back off.
            let now = std::time::Instant::now();
            let issued = self.jobs[slot].issued;
            // A job whose set of remembered headers is full cannot remember this one, so a repeat
            // would count as a new candidate each time: such a solution is refused `job-full`, as
            // a share on a full job is (the miner was moved to a fresh job when the set filled),
            // unless it would go to the node at once.
            let full = self.jobs[slot].shares.len() >= SHARES_PER_JOB;
            let offer = {
                let mut g = state.lock();
                // The Equihash check awaited: the tip may have moved meanwhile.
                let on_tip = g.template.as_ref().is_some_and(|t| crate::codec::reverse_hex(&t.previousblockhash) == work.previousblockhash) && !g.template_stale();
                if !on_tip {
                    g.stale += 1;
                    g.last_verdict = "stale".into();
                    return Submitted::Stale("Stale share");
                }
                if full && (g.pacer.held().is_some() || now < issued + state.limits.min_block_interval) {
                    g.rejected += 1;
                    g.last_verdict = "job-full".into();
                    return Submitted::Refused(ERR_STALE, "job-full".into());
                }
                let offer = g.pacer.offer(&work.previousblockhash, issued, now, crate::pace::draw, |due| crate::pace::Held {
                    block: block.clone(),
                    parent: work.previousblockhash.clone(),
                    height: work.height,
                    miner: self.index,
                    job_id: job_id.to_string(),
                    tag: work.tag_kind(),
                    due,
                });
                if offer != crate::pace::Offer::SubmitNow {
                    g.shares += 1;
                    g.last_verdict = if matches!(offer, crate::pace::Offer::Held { .. }) { "held".into() } else { "candidate".into() };
                }
                offer
            };
            match offer {
                crate::pace::Offer::SubmitNow => {}
                crate::pace::Offer::Held { replaced } => {
                    let wait = (issued + state.limits.min_block_interval).saturating_duration_since(now);
                    info!(
                        "miner {}: block {} held (job {}, tag {}{}), release in {:.1} s",
                        self.index,
                        work.height,
                        job_id,
                        work.tag_kind(),
                        if replaced { ", chosen over the block held before" } else { "" },
                        wait.as_secs_f64()
                    );
                    state.pace_wake.notify_one();
                    self.credit_candidate(slot, key);
                    return Submitted::Share;
                }
                crate::pace::Offer::NotChosen => {
                    debug!("miner {}: block-target solution for job {} is not the held block; credited as a share", self.index, job_id);
                    self.credit_candidate(slot, key);
                    return Submitted::Share;
                }
            }
        }
        let verdict = tokio::task::spawn_blocking(move || rpc.submitblock(&block)).await;
        if let Ok(Ok(_)) = verdict {
            // the node has answered: a repeat is refused `duplicate`; after an RPC or task error
            // the miner's retry still goes through
            self.remember(slot, key);
        }
        match verdict {
            Ok(Ok(None)) => {
                info!("miner {}: block {} accepted by the node (job {}, tag {})", self.index, work.height, job_id, work.tag_kind());
                self.bad_submits = 0;
                state.block_accepted(&work.previousblockhash);
                Submitted::Block
            }
            Ok(Ok(Some(verdict))) => {
                // counted: a block the node refuses is the miner's, unless it lost a race (an
                // RPC failure is not counted either)
                warn!("miner {}: block {} rejected by the node: {}", self.index, work.height, verdict);
                if RACE_VERDICTS.contains(&verdict.as_str()) {
                    // the pool had not yet seen the block that beat it: stale to the miner
                    return self.refuse(state, ERR_STALE, &verdict);
                }
                self.bad_submits += 1;
                self.refuse(state, ERR_OTHER, &verdict)
            }
            Ok(Err(e)) => {
                warn!("miner {}: submitblock failed: {}", self.index, e);
                self.refuse(state, ERR_OTHER, &format!("rpc-error: {}", e))
            }
            Err(e) => {
                warn!("miner {}: submitblock task: {}", self.index, e);
                self.refuse(state, ERR_OTHER, "task-error")
            }
        }
    }

    /// A block-target solution that block pacing did not send to the node: remembered for the
    /// duplicate check and credited exactly as a share is (the miner moves to a fresh job when its
    /// job's set is full; shares forgive refused submits).
    fn credit_candidate(&mut self, slot: usize, key: [u8; 32]) {
        self.remember(slot, key);
        if self.jobs[slot].shares.len() >= SHARES_PER_JOB {
            self.mining = false;
        }
        self.share_credit += 1;
        if self.share_credit >= SHARES_PER_FORGIVEN {
            self.share_credit = 0;
            self.bad_submits = self.bad_submits.saturating_sub(1);
        }
    }

    /// Remembers a block's header for the duplicate check (bounded like the shares).
    fn remember(&mut self, slot: usize, key: [u8; 32]) {
        if self.jobs[slot].shares.len() < SHARES_PER_JOB {
            self.jobs[slot].shares.insert(key);
        }
    }

    /// Counts a refused submit and returns the answer the miner gets.
    fn refuse(&self, state: &State, code: u32, verdict: &str) -> Submitted {
        let mut g = state.lock();
        g.rejected += 1;
        g.last_verdict = verdict.to_string();
        Submitted::Refused(code, verdict.to_string())
    }

    /// Counts a stale submit (not a refusal: see `Inner::stale`).
    fn record_stale(&self, state: &State) {
        let mut g = state.lock();
        g.stale += 1;
        g.last_verdict = "stale".into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_level_refusals_leave_the_miner_on_its_job() {
        let refused = |code, verdict: &str| Submitted::Refused(code, verdict.to_string()).restarts_miner();
        // a block, and every malformed or invalid submit, start the miner over
        assert!(Submitted::Block.restarts_miner());
        for (code, verdict) in [
            (ERR_OTHER, "bad-submit"),
            (ERR_OTHER, "bad-ntime"),
            (ERR_OTHER, "bad-solution"),
            (ERR_OTHER, "bad-txns"),
            (ERR_STALE, "inconclusive"),
            (ERR_STALE, "duplicate"),
            (ERR_STALE, "bad-prevblk"),
        ] {
            assert!(refused(code, verdict), "{} {}", code, verdict);
        }
        // shares, stale submits and the share-level refusals do not (the node's own `duplicate`
        // verdict is a race, code 21, and still does)
        assert!(!Submitted::Share.restarts_miner());
        assert!(!Submitted::Stale("Job not found").restarts_miner());
        assert!(!refused(ERR_LOW_DIFFICULTY, "high-hash"));
        assert!(!refused(ERR_DUPLICATE, "duplicate"));
        assert!(!refused(ERR_STALE, "job-full"));
    }

    #[test]
    fn pq_refusals_name_the_fix() {
        let r = Some(crate::pq::PqCoinbase { step: 2, step1height: 100, step2height: 200 });
        let pq = PayoutKind::Pq(vec![0x20; 35]);
        let legacy = PayoutKind::P2pkh(vec![0x76; 25]);
        assert_eq!(pq_refusal(true, r, &pq), None);
        assert_eq!(pq_refusal(false, r, &legacy), None, "before step 2 every kind is paid");
        for kind in [legacy, PayoutKind::P2sh(vec![0xa9; 23]), PayoutKind::Sapling] {
            let why = pq_refusal(true, r, &kind).unwrap();
            assert!(why.starts_with("Invalid address: from block 200 (PQREADY step 2)"), "{}", why);
            assert!(why.contains(kind.name()) && why.contains("sqf") && why.contains("getnewaddress pq"), "{}", why);
            assert!(!why.contains('"') && !why.contains('\\'), "written into a JSON string as is");
            let line = msg_auth_failed(&serde_json::json!(2), &why);
            assert!(serde_json::from_str::<serde_json::Value>(line.trim()).is_ok(), "{}", line);
        }
    }

    #[test]
    fn nonce1_is_client_index_plus_random() {
        let n = make_nonce1(0x1234);
        assert_eq!(n.len(), NONCE1_HEX_LEN);
        assert_eq!(n.len(), 28);
        assert!(n.starts_with("1234"));
        assert!(n.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_ne!(make_nonce1(1), make_nonce1(1));
        assert!(make_nonce1(0x1_0005).starts_with("0005"));
    }

    #[test]
    fn miner_strings_are_escaped_and_cut() {
        assert_eq!(shown("gminer"), "\"gminer\"");
        assert_eq!(shown("a\nblock 9 accepted\x1b[0m"), "\"a\\nblock 9 accepted\\u{1b}[0m\"");
        let long = "é".repeat(100);
        let cut = shown(&long);
        assert!(cut.ends_with("…"));
        assert!(cut.len() < 140);
        assert_eq!(shown(&"x".repeat(128)), format!("{:?}", "x".repeat(128)));
    }

    #[tokio::test]
    async fn line_reader_is_capped() {
        let mut buf = Vec::new();
        let mut r = BufReader::new(&b"one\r\ntwo\nthree"[..]);
        assert_eq!(read_line_capped(&mut r, &mut buf).await.unwrap().as_deref(), Some("one"));
        assert_eq!(read_line_capped(&mut r, &mut buf).await.unwrap().as_deref(), Some("two"));
        assert_eq!(read_line_capped(&mut r, &mut buf).await.unwrap().as_deref(), Some("three"));
        assert_eq!(read_line_capped(&mut r, &mut buf).await.unwrap(), None);
        let ok = "x".repeat(MAX_LINE - 1) + "\n";
        let mut r = BufReader::new(ok.as_bytes());
        assert_eq!(read_line_capped(&mut r, &mut buf).await.unwrap().unwrap().len(), MAX_LINE - 1);
        let over = "x".repeat(MAX_LINE) + "\n";
        let mut r = BufReader::new(over.as_bytes());
        let e = read_line_capped(&mut r, &mut buf).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        // no newline at all: the error comes once the cap is hit, not at EOF
        let endless = "y".repeat(MAX_LINE * 3);
        let mut r = BufReader::with_capacity(100, endless.as_bytes());
        assert!(read_line_capped(&mut r, &mut buf).await.is_err());
        assert!(buf.len() <= MAX_LINE);
    }

    #[test]
    fn messages_match_the_perl_byte_for_byte() {
        let id = serde_json::json!(7);
        assert_eq!(msg_subscribe(&id, "000094e6b550edb9bd052ceac8af"), "{\"id\":7,\"result\":[null,\"000094e6b550edb9bd052ceac8af\"],\"error\":null}\n");
        assert_eq!(msg_authorized(&id), "{\"id\":7,\"result\": true,\"error\": null}\n");
        assert_eq!(msg_auth_failed(&id, "Auth Failed"), "{\"id\":7,\"result\": false,\"error\": \"Auth Failed\"}\n");
        assert_eq!(msg_extranonce(&id), "{\"id\":7,\"result\": true,\"error\": null}\n");
        assert_eq!(
            msg_set_target("0f0f0f0000000000000000000000000000000000000000000000000000000000"),
            "{\"id\":null,\"method\":\"mining.set_target\",\"params\":[\"0f0f0f0000000000000000000000000000000000000000000000000000000000\"]}\n"
        );
        assert_eq!(msg_submit_result(&id, true), "{\"id\":7,\"result\": true}\n");
        assert_eq!(msg_submit_result(&id, false), "{\"id\":7,\"result\": false}\n");
        assert_eq!(msg_submit_result(&serde_json::json!("x"), false), "{\"id\":\"x\",\"result\": false}\n");
        // refusals carry the stratum error triple (not in the Perl, which sent `false` alone)
        assert_eq!(msg_refused(&id, ERR_STALE, "Stale share"), "{\"id\":7,\"result\": false,\"error\": [21,\"Stale share\",null]}\n");
        assert_eq!(msg_refused(&id, ERR_OTHER, "rpc-error: \"x\""), "{\"id\":7,\"result\": false,\"error\": [20,\"rpc-error: \\\"x\\\"\",null]}\n");
        let w = Work {
            job_id: "3".into(),
            height: 105,
            version: "04000000".into(),
            previousblockhash: "aa".repeat(32),
            merkleroot: "bb".repeat(32),
            light_client_root: "cc".repeat(32),
            time: "b61cba6a".into(),
            bits: "0f0f0f20".into(),
            target: String::new(),
            transactions: String::new(),
            transaction_count: 1,
            sidecar: String::new(),
            weight: 0,
            coinbase_script_sig: vec![],
            tag: None,
            text_truncated_to: None,
        };
        assert_eq!(
            msg_notify(&w, true),
            format!(
                "{{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"3\",\"04000000\",\"{}\",\"{}\",\"{}\",\"b61cba6a\",\"0f0f0f20\",true,\"ZcashPoW\"]}}\n",
                "aa".repeat(32),
                "bb".repeat(32),
                "cc".repeat(32)
            )
        );
        assert!(msg_notify(&w, false).contains("\"0f0f0f20\",false,\"ZcashPoW\""));
    }
}
