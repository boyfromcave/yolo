// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The template poller: `getblocktemplate` every second (`stratumsolo:178`), new work when
//! the change key moves (height, target, light-client root, `coinbaseaux.flags`: Y-F2), a
//! 5 s back-off while the node is down, a forced refresh when it comes back
//! (`restart_miners`), and an immediate fetch after an accepted `submitblock` (`State::refresh`)
//! so miners are not handed the template the node has just built past.

use std::time::{Duration, Instant};

use tracing::{debug, error, info, warn};

use crate::rpc::{RpcClient, RpcError, SchemeVerdict};
use crate::state::State;
use crate::template::BlockTemplate;
use crate::work::{build_work, BuildParams};

pub fn now_unix() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0)
}

/// The job's nTime: the template's `curtime`, which the node already keeps inside both header
/// time rules (ycash6 `src/miner.cpp` `UpdateTime`, ycash-dd the same): at least
/// median-time-past + 1, so a burst-generated regtest chain whose median-time-past runs ahead of
/// the clock is not `time-too-old` (Y-F5), and at most median-time-past + 3 hours
/// (`MAX_FUTURE_BLOCK_TIME_MTP`), so a chain that has been idle for longer than that is not
/// `time-too-far-ahead-of-mtp` (Y-F10). The Perl sent wall-clock `time` (`stratumsolo:434`)
/// and the earlier `max(curtime, now)` broke the second rule. The bits the node serves are the
/// ones for `curtime` (on a testnet, the minimum-difficulty rule depends on it), so the header
/// time must be that one. Wall-clock time only when the node sends no `curtime`.
pub fn job_time(t: &BlockTemplate) -> u32 {
    t.curtime.and_then(|c| u32::try_from(c).ok()).unwrap_or_else(now_unix)
}

/// Block pacing (`--min-block-interval`; nothing without it): tells the pacer which parent the
/// template is on. A block held on another parent is dropped here, never submitted: the chain has
/// moved, somebody else's block arrived first.
fn see_tip(g: &mut crate::state::Inner) {
    if !g.pacer.enabled() {
        return;
    }
    let Some(parent) = g.template.as_ref().map(|t| crate::codec::reverse_hex(&t.previousblockhash)) else { return };
    if let Some(h) = g.pacer.see_tip(&parent, Instant::now()) {
        warn!("held block {} (miner {}, job {}) dropped: the chain moved to another block before its release", h.height, h.miner, h.job_id);
    }
}

/// Logs the PQREADY coinbase step when it changes (and on the first template): the step, the two
/// heights, and what a fixed `--payout` that is not post-quantum means for the operator.
fn log_pq_step(state: &State, previous: Option<&BlockTemplate>, t: &BlockTemplate) {
    let step = |t: &BlockTemplate| {
        t.pqcoinbase.map(|_| {
            if t.pq_only() {
                2
            } else if t.pq_grace() {
                1
            } else {
                0
            }
        })
    };
    let now = step(t);
    if previous.map(step) == Some(now) {
        return;
    }
    let Some(r) = t.pqcoinbase else { return };
    let fixed_legacy = state.policy.payout.as_ref().filter(|p| !crate::pq::is_pq_script(&p.script_pubkey));
    match now {
        Some(2) => {
            info!("PQREADY step 2 at height {}: every coinbase output must pay a post-quantum address; miners with other payout addresses are refused", t.height);
            if let Some(p) = fixed_legacy {
                error!("--payout {} is not a post-quantum address: no job is built from step 2; {}", p.address, crate::pq::PQ_PAYOUT_FIX);
            }
        }
        Some(1) => {
            info!("PQREADY step 1 (grace period) at height {}: post-quantum and legacy payout addresses are accepted until {} (step 2)", t.height, r.step2_text());
            if let Some(p) = fixed_legacy {
                warn!("--payout {} is not a post-quantum address: it stops working at {} (step 2); {}", p.address, r.step2_text(), crate::pq::PQ_PAYOUT_FIX);
            }
        }
        _ => info!("PQREADY coinbase rule: step 0 at height {} (step 1 from {}, step 2 from {})", t.height, r.step1height, r.step2height),
    }
}

/// The poller's last settled answer on a fixed FN-DSA-512 or Bonsai `--payout`'s scheme.
struct PayoutScheme {
    parent: String,
    inactive: bool,
    at: Instant,
}

/// A fixed `--payout` that is an FN-DSA-512 address, on a node not yet seen to admit that scheme
/// at this height: asks `getcoinbasetemplatefor` for it once per parent (and again after
/// `Limits::scheme_recheck` on the same parent: a node restarted with a Falcon height is noticed
/// without a new block) and marks the template so no swap job pays it when the node refuses the
/// scheme ([`RpcError::is_scheme_inactive`]). Asked only when the template carries `pqcoinbase`:
/// without a step 1 height consensus never refuses a coinbase over its scheme. Another settled
/// answer (PQREADY not active, no such call) leaves the template as it is: yolo does not guess. A
/// transient one (a timeout, downloading blocks, `yellowback-unhealthy`, `template-stale`) settles
/// nothing: the previous parent's verdict stands (the Falcon height is fixed per network) and the
/// node is asked again at the next poll (review L-1). The call runs on a thread of its own, as
/// `getblocktemplate` does (audit H-3, review L-4).
///
/// A Bonsai `--payout` goes to [`check_bonsai_payout`].
async fn check_payout_scheme(state: &State, last: &mut Option<PayoutScheme>, t: &mut BlockTemplate) {
    if let Some(payout) = state.policy.payout.as_ref().filter(|p| crate::pq::is_bonsai_script(&p.script_pubkey)) {
        return check_bonsai_payout(state, &payout.address, last, t).await;
    }
    let Some(payout) = state.policy.payout.as_ref().filter(|p| crate::pq::is_fn_dsa_script(&p.script_pubkey)) else { return };
    if t.pqcoinbase.is_none() || state.falcon_known_active(t.height) {
        return;
    }
    let parent = t.previousblockhash.to_ascii_lowercase();
    if let Some(l) = last.as_ref().filter(|l| l.parent == parent && l.at.elapsed() < state.limits.scheme_recheck) {
        t.payout_scheme_inactive = l.inactive;
        return;
    }
    let was_inactive = last.as_ref().is_some_and(|l| l.inactive);
    let (rpc, address, prev) = (state.rpc.clone(), payout.address.clone(), parent.clone());
    let answer = on_own_thread("yolo-scheme", move || crate::rpc::CoinbaseSource::coinbase_for(&rpc, &address, &prev, &[])).await;
    let inactive = match answer {
        Ok(Ok(_)) => {
            state.saw_falcon(t.height);
            if was_inactive {
                info!("--payout {}: the node admits FN-DSA-512 at height {}; jobs are built again", payout.address, t.height);
            }
            false
        }
        Ok(Err(e)) => match e.scheme_verdict() {
            Some(SchemeVerdict::Inactive) => {
                if !was_inactive {
                    error!(
                        "--payout {} is an FN-DSA-512 address and the node does not admit that scheme at height {} ({}): no job is built; {}",
                        payout.address,
                        t.height,
                        e,
                        crate::pq::SCHEME_PAYOUT_FIX
                    );
                }
                true
            }
            Some(_) => {
                debug!("--payout scheme check: {} (jobs are built as before)", e);
                false
            }
            None => {
                debug!("--payout scheme check: {} (the last verdict stands; asked again at the next poll)", e);
                t.payout_scheme_inactive = was_inactive;
                return;
            }
        },
        Err(e) => {
            debug!("--payout scheme check: {} (the last verdict stands)", e);
            t.payout_scheme_inactive = was_inactive;
            return;
        }
    };
    t.payout_scheme_inactive = inactive;
    *last = Some(PayoutScheme { parent, inactive, at: Instant::now() });
}

/// A fixed Bonsai `--payout` (beta7): no job pays it unless the node says a Bonsai address may be paid
/// in the next block (`getblockchaininfo.pqfeatures.bonsai.nextblock`), asked once per parent and
/// again after `Limits::scheme_recheck`. With no answer the last one stands for the same parent only:
/// on a new parent, which after a reorganisation can be below the first use, no job is built until
/// the node answers. A block that pays the address too early is refused.
async fn check_bonsai_payout(state: &State, address: &str, last: &mut Option<PayoutScheme>, t: &mut BlockTemplate) {
    let parent = t.previousblockhash.to_ascii_lowercase();
    if let Some(l) = last.as_ref().filter(|l| l.parent == parent && l.at.elapsed() < state.limits.scheme_recheck) {
        t.payout_scheme_inactive = l.inactive;
        return;
    }
    let was = last.as_ref().map(|l| l.inactive);
    let rpc = state.rpc.clone();
    let inactive = match on_own_thread("yolo-scheme", move || rpc.getblockchaininfo()).await {
        Ok(Ok(info)) => !crate::pq::bonsai_usable(&info),
        answer => {
            debug!("--payout Bonsai check: {:?} (no new verdict on this parent; asked again at the next poll)", answer.map(|r| r.map(|_| ())));
            t.payout_scheme_inactive = last.as_ref().is_none_or(|l| l.parent != parent || l.inactive);
            return;
        }
    };
    if inactive && was != Some(true) {
        error!("--payout {} is a Bonsai address and it cannot be paid at height {} on this network: no job is built; {}", address, t.height, crate::pq::BONSAI_PAYOUT_FIX);
    } else if !inactive && was == Some(true) {
        info!("--payout {}: Bonsai addresses can be paid at height {}; jobs are built again", address, t.height);
    }
    t.payout_scheme_inactive = inactive;
    *last = Some(PayoutScheme { parent, inactive, at: Instant::now() });
}

/// Applies a freshly fetched template; returns true when miners need new work.
pub fn apply_template(state: &State, mut template: BlockTemplate) -> bool {
    let key = template.change_key();
    let mut g = state.lock();
    // A transaction the previous poll already carried, unchanged, is kept as that one
    // allocation: pairs pin their templates, and without this every 1-second poll of a full
    // block would pin a fresh copy of megabytes per paired address.
    if let Some(previous) = g.template.as_ref() {
        template.share_transactions(previous);
    }
    let was_down = !g.node_up;
    g.node_up = true;
    if was_down {
        // it may be back with another Falcon height, or on another network (review L-2, L-3)
        state.forget_scheme_answers();
    }
    // the fixed --payout's scheme verdict changed on the same tip: new work either way
    let scheme_flip = g.template.as_ref().is_some_and(|p| p.payout_scheme_inactive != template.payout_scheme_inactive);
    log_pq_step(state, g.template.as_deref(), &template);
    // Only the transaction set changed, and recently new work went out: keep the jobs for now
    // (the key keeps its old txset, so a later poll sends the work).
    let txset_only = g.key.height == key.height && g.key.flags == key.flags && g.key.target == key.target && g.key.light_client_root == key.light_client_root;
    let recent = g.key_at.is_some_and(|at| at.elapsed() < crate::template::TXSET_REFRESH);
    if g.template.is_some() && !was_down && !scheme_flip && (g.key == key || (txset_only && recent)) {
        g.template = Some(std::sync::Arc::new(template));
        g.template_at = Some(Instant::now());
        g.forget_passed_parent();
        see_tip(&mut g);
        return false;
    }
    let reason = if was_down {
        "node back"
    } else if scheme_flip {
        "--payout scheme verdict changed"
    } else if g.key.height != key.height {
        "new height"
    } else if g.key.flags != key.flags {
        "coinbaseaux.flags changed"
    } else if g.key.target != key.target {
        "target changed"
    } else if g.key.light_client_root != key.light_client_root {
        "light-client root changed"
    } else {
        "transactions changed"
    };
    g.key = key;
    g.key_at = Some(Instant::now());
    g.template = Some(std::sync::Arc::new(template));
    g.template_at = Some(Instant::now());
    g.forget_passed_parent();
    see_tip(&mut g);
    g.generation += 1;
    let generation = g.generation;
    // Log the tag on every template change by building a probe job under the policy (a
    // placeholder payout script stands in for the username when there is no `--payout`).
    let t = g.template.clone().unwrap();
    // From PQREADY step 2 the placeholder is a post-quantum script, as every username then is.
    const P2PKH_PLACEHOLDER: [u8; 25] = [0x76, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0xac];
    let mut pq_placeholder = [0u8; crate::pq::PQ_SCRIPT_LEN];
    pq_placeholder[0] = 0x20;
    pq_placeholder[33] = 0x52;
    pq_placeholder[34] = crate::pq::OP_CHECKPQSIG;
    let placeholder: &[u8] = if t.pq_only() { &pq_placeholder } else { &P2PKH_PLACEHOLDER };
    let probe = BuildParams { job_id: "probe".into(), miner_script_pubkey: Some(placeholder), now: job_time(&t) };
    match build_work(&t, &state.policy, state.equihash, &probe) {
        Ok(w) => {
            g.last_tag_kind = w.tag_kind();
            g.last_tag = w.tag.as_ref().map(|t| (t.version, t.payout_scheme_name()));
            match &w.tag {
                Some(tag) => info!(
                    "work {} (gen {}, {}): {} txs, tag: v{} {} price={} µUSD mask={:#x} signal={} payout={}:{} scriptSig={}B",
                    t.height,
                    generation,
                    reason,
                    w.transaction_count,
                    tag.version,
                    tag.kind(),
                    tag.price_micro_usd,
                    tag.source_mask,
                    tag.signal,
                    tag.payout_scheme_name(),
                    hex::encode(&tag.payout_hash),
                    w.coinbase_script_sig.len()
                ),
                None => info!("work {} (gen {}, {}): {} txs, tag: none scriptSig={}B", t.height, generation, reason, w.transaction_count, w.coinbase_script_sig.len()),
            }
            if let Some(used) = w.text_truncated_to {
                warn!("coinbase text truncated to {} bytes to keep the scriptSig within 100 bytes", used);
            }
        }
        Err(e) => error!("template {}: {}", t.height, e),
    }
    drop(g);
    let _ = state.generation_tx.send(generation);
    true
}

/// `getblocktemplate` on a thread of its own, not tokio's shared blocking pool: a flood of
/// `submitblock` / `validateaddress` calls queued there must never delay the template
/// refresh every other miner waits on (audit H-3). One short-lived thread per poll is cheap
/// next to the RPC round trip.
async fn fetch_template(rpc: RpcClient) -> Result<Result<serde_json::Value, RpcError>, String> {
    on_own_thread("yolo-gbt", move || rpc.getblocktemplate()).await
}

/// Runs `f` on a short-lived thread named `name` and awaits its result.
async fn on_own_thread<T: Send + 'static>(name: &str, f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|e| format!("cannot spawn the {} thread: {}", name, e))?;
    rx.await.map_err(|_| format!("{} thread died", name))
}

pub async fn run(state: State) {
    let mut down_logged = false;
    let mut payout_scheme: Option<PayoutScheme> = None;
    loop {
        let fetched = fetch_template(state.rpc.clone()).await;
        match fetched {
            Ok(Ok(v)) => match serde_json::from_value::<BlockTemplate>(v) {
                Ok(mut t) => {
                    check_payout_scheme(&state, &mut payout_scheme, &mut t).await;
                    // Block pacing: a node that was away may have come back on another chain
                    // (restarted onto mainnet behind the same URL). Ask before any work is built
                    // from its template; on a chain pacing is refused on, the pool stops.
                    if !state.limits.min_block_interval.is_zero() && !state.lock().node_up {
                        let r = state.rpc.clone();
                        let chain = match tokio::task::spawn_blocking(move || r.getblockchaininfo()).await {
                            Ok(Ok(info)) => info.get("chain").and_then(|c| c.as_str()).unwrap_or("main").to_string(),
                            Ok(Err(e)) => {
                                warn!("getblockchaininfo: {} (the node's chain must be known before pacing; retrying in 5 s)", e);
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                continue;
                            }
                            Err(e) => {
                                error!("getblockchaininfo task: {}", e);
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                continue;
                            }
                        };
                        if let Err(why) = crate::pace::check_chain(&chain, state.limits.min_block_interval) {
                            error!("the node is back on chain {:?}: {}; stopping", chain, why);
                            state.fail(format!("the node is now on chain {:?}: {}", chain, why));
                            return;
                        }
                    }
                    down_logged = false;
                    if !apply_template(&state, t) {
                        debug!("template unchanged");
                    }
                    // Paired miners follow the transaction set too, not only the change key.
                    state.pairs.wake.notify_one();
                    // A template at the height the node has just accepted is stale: the node
                    // has not rolled its template yet, so ask again soon instead of in 1 s.
                    let wait = if state.lock().template_stale() { Duration::from_millis(100) } else { Duration::from_secs(1) };
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = state.refresh.notified() => debug!("template refresh requested"),
                    }
                }
                Err(e) => {
                    error!("getblocktemplate: cannot read template: {}", e);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            },
            Ok(Err(e)) => {
                state.lock().node_up = false;
                // asked again once it is back (review L-2)
                payout_scheme = None;
                if !down_logged {
                    warn!("node is down ({}), retrying every 5 seconds", e);
                    down_logged = true;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => {
                error!("poller task failed: {}", e);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(curtime: Option<i64>) -> BlockTemplate {
        let mut t: BlockTemplate = serde_json::from_str(include_str!("../tests/vectors/regtest-template-105.json")).unwrap();
        t.curtime = curtime;
        t
    }

    /// testnet-yb-fast block 510,432 (2026-11-13): the chain had been idle for two days, so the
    /// node served `curtime` = median-time-past + 3 h, well before the wall clock. The header must
    /// carry that time; the wall clock is `time-too-far-ahead-of-mtp` (Y-F10).
    #[test]
    fn job_time_is_the_node_curtime_even_far_behind_the_clock() {
        let curtime = 1_794_402_051;
        assert!(now_unix() > curtime + 3 * 3600);
        assert_eq!(job_time(&template(Some(curtime as i64))), curtime);
    }

    /// Y-F5: a regtest chain whose median-time-past runs ahead of the clock: `curtime` is ahead too.
    #[test]
    fn job_time_ahead_of_the_clock_is_kept() {
        let ahead = now_unix() + 3600;
        assert_eq!(job_time(&template(Some(ahead as i64))), ahead);
    }

    #[test]
    fn job_time_without_curtime_is_the_clock() {
        let before = now_unix();
        let t = job_time(&template(None));
        assert!(t >= before && t <= now_unix());
    }
}
