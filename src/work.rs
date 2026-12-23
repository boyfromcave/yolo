// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! From a template to a `mining.notify` and back to a `submitblock` (`new_work` and the
//! `mining.submit` branch of `ref/yolo/stratumsolo`), with the coinbase policy of the
//! payout × text flag pair (plan §3.2.4 as revised by Y7).

use crate::codec::{compact_size, dsha256, hash_from_display, merkle_root, reverse_hex, u32_le_hex};
use crate::equihash::Equihash;
use crate::tag::{decode_coinbase_tag, height_push_len, Tag};
use crate::template::{BlockTemplate, TemplateTx};
use crate::tx::{rebuild_script_sig, Coinbase, MAX_COINBASE_SCRIPTSIG};

/// The coinbase policy: the two flags of plan Y7 (owner decision P-6). Every combination
/// carries the Yellowback tag; there are no modes.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// `--payout`: every block pays this scriptPubKey (validated once at startup). Unset: the
    /// miner's stratum username is the payout address (`BuildParams::miner_script_pubkey`).
    pub payout: Option<Payout>,
    /// `--text`: the scriptSig is rebuilt as height push ‖ `coinbaseaux.flags` ‖ push(text).
    /// Unset: the node's scriptSig is used untouched.
    pub text: Option<Vec<u8>>,
    /// Test-only (Y5's negative case): `--text` without the flags append, reproducing the
    /// Perl `cenote` and dropping the tag (Y-F1).
    pub no_flags: bool,
}

/// A fixed payout address and the scriptPubKey `validateaddress` gave for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payout {
    pub address: String,
    pub script_pubkey: Vec<u8>,
}

impl Policy {
    /// What `/status` reports as `payout`: the fixed address, or `"username"`.
    pub fn payout_label(&self) -> String {
        self.payout.as_ref().map(|p| p.address.clone()).unwrap_or_else(|| "username".into())
    }
}

/// One job, as sent to a miner. Hex fields are exactly the `mining.notify` params.
#[derive(Debug, Clone)]
pub struct Work {
    pub job_id: String,
    pub height: u32,
    pub version: String,
    pub previousblockhash: String,
    pub merkleroot: String,
    pub light_client_root: String,
    pub time: String,
    pub bits: String,
    pub target: String,
    /// compact tx count ‖ coinbase ‖ selected transactions, hex.
    pub transactions: String,
    pub transaction_count: usize,
    /// The Yugen proof section after the transactions (empty when no selected transaction
    /// commits to a proof), hex: see [`proof_section`].
    pub sidecar: String,
    /// The block's weight (bytes plus proof bytes) as built, without the header's solution
    /// variance; equals its size when there are no proofs.
    pub weight: usize,
    pub coinbase_script_sig: Vec<u8>,
    pub tag: Option<Tag>,
    pub text_truncated_to: Option<usize>,
}

impl Work {
    pub fn tag_kind(&self) -> &'static str {
        self.tag.as_ref().map(|t| t.kind()).unwrap_or("none")
    }
}

/// Inputs that vary per client / per build.
#[derive(Debug, Clone, Default)]
pub struct BuildParams<'a> {
    pub job_id: String,
    /// The miner's `validateaddress.scriptPubKey` from `mining.authorize`; used when the
    /// policy has no fixed `--payout`.
    pub miner_script_pubkey: Option<&'a [u8]>,
    /// Unix time the job was created (Perl: `time` at `new_work`).
    pub now: u32,
}

const HEADER_SIZE: usize = 4 + 32 + 32 + 32 + 4 + 4 + 32;
const DEFAULT_SIZE_LIMIT: usize = 2_000_000;

/// The coinbase bytes under the policy, and the scriptSig they carry.
pub struct BuiltCoinbase {
    pub data: Vec<u8>,
    pub script_sig: Vec<u8>,
    /// Set when the `--text` had to be truncated (to this many bytes).
    pub text_truncated_to: Option<usize>,
}

pub fn build_coinbase(t: &BlockTemplate, policy: &Policy, p: &BuildParams) -> Result<BuiltCoinbase, String> {
    let data = hex::decode(&t.coinbasetxn.data).map_err(|e| format!("coinbasetxn.data is not hex: {}", e))?;
    let mut cb = Coinbase::parse(&data).map_err(|e| format!("coinbasetxn.data: {}", e))?;
    if cb.sapling_outputs > 0 {
        // The node mines to a Sapling -mineraddress: its coinbase is signed over the outputs, and
        // with the fund share vout[0] is the fund, not the miner. The swap path needs a node whose
        // own coinbase pays a transparent address.
        return Err("the node's coinbase pays a Sapling address (-mineraddress): the swap path needs a transparent -mineraddress".into());
    }
    if cb.vout.is_empty() {
        return Err("coinbase has no outputs".into());
    }
    let mut truncated = None;
    if let Some(text) = &policy.text {
        let hp_len = height_push_len(&cb.script_sig).ok_or("coinbase scriptSig does not start with a height push")?;
        let height_push = cb.script_sig[..hp_len].to_vec();
        let flags = if policy.no_flags { Vec::new() } else { t.flags_bytes()? };
        let rebuilt = rebuild_script_sig(&height_push, &flags, text)?;
        if rebuilt.text_used < text.len() {
            truncated = Some(rebuilt.text_used);
        }
        cb.script_sig = rebuilt.script_sig;
    }
    debug_assert!(cb.script_sig.len() <= MAX_COINBASE_SCRIPTSIG);
    // The miner's reward is vout[0] (`CreateCoinbaseTransaction`, `ycash-dd/src/miner.cpp:304`),
    // which is the only output when the node adds no development-fund share (the default
    // `-ydf=0` past the fund's mandate). A further output is that share (required by consensus
    // below the mandate's end height, optional above it at the node's `-ydf`) and stays as the
    // node built it: the swap never moves value between outputs. The output is rewritten
    // structurally in both payout cases: `--payout <the node's own address>` is what the Perl
    // `stratumsolo` was.
    let spk = match &policy.payout {
        Some(fixed) => fixed.script_pubkey.as_slice(),
        None => p.miner_script_pubkey.ok_or("no --payout: the miner's scriptPubKey is needed (authorize first)")?,
    };
    // Yugen (K-1, rule CB-3): the miner's Yugen fee income is its own output of exactly that
    // value just before the record run, paid by the node to the same script as vout[0] (its
    // `-mineraddress`); it is the miner's too, so it gets the same script. It is the first output
    // after vout[0] with that script: the fund outputs pay the fund's script, and the run follows
    // the income. The value is never touched. (Were the pool's `-mineraddress` also the pay
    // script of a prover in the run, a block with no income would have that run output taken for
    // it: the node's `-mineraddress` must be an address of its own.)
    let node_script = std::mem::replace(&mut cb.vout[0].script_pubkey, spk.to_vec());
    if let Some(income) = cb.vout.iter_mut().skip(1).find(|o| o.script_pubkey == node_script) {
        income.script_pubkey = spk.to_vec();
    }
    if let Some(fixed) = policy.payout.as_ref().filter(|_| t.payout_scheme_inactive) {
        // The node refused this --payout's signature scheme at this height (an FN-DSA-512
        // address on a network with no Falcon height yet): from PQREADY step 1 the block would be
        // refused (bad-cb-pq-scheme-inactive), and before it the reward could not be spent.
        if crate::pq::is_bonsai_script(&fixed.script_pubkey) {
            return Err(format!("--payout {} is a Bonsai address and the node does not say it may be paid at height {}; no job is built: {}", fixed.address, t.height, crate::pq::BONSAI_PAYOUT_FIX));
        }
        return Err(format!("--payout {} is an FN-DSA-512 address and the node does not admit that scheme at height {}; no job is built: {}", fixed.address, t.height, crate::pq::SCHEME_PAYOUT_FIX));
    }
    if t.pq_only() {
        // PQREADY step 2: never a job whose coinbase the node would refuse. A fixed --payout
        // that is not post-quantum is the operator's to fix; a username was refused at
        // mining.authorize already, so this is the last guard (and catches a fund output).
        if let Some(fixed) = policy.payout.as_ref().filter(|f| !crate::pq::is_pq_script(&f.script_pubkey)) {
            let when = t.pqcoinbase.map(|r| r.step2_text()).unwrap_or_default();
            return Err(format!(
                "--payout {} is not a post-quantum address and from {} (PQREADY step 2) every coinbase output must pay one; no job is built: {}",
                fixed.address,
                when,
                crate::pq::PQ_PAYOUT_FIX
            ));
        }
        crate::pq::check_coinbase_pq_only(&cb).map_err(|e| format!("no job: {}", e))?;
    }
    let script_sig = cb.script_sig.clone();
    Ok(BuiltCoinbase { data: cb.serialize(), script_sig, text_truncated_to: truncated })
}

/// `new_work`: coinbase per policy, transactions under the size limit, merkle root, header
/// fields byte-reversed as hex the way the Perl sends them.
pub fn build_work(t: &BlockTemplate, policy: &Policy, equihash: Equihash, p: &BuildParams) -> Result<Work, String> {
    let BuiltCoinbase { data: coinbase, script_sig, text_truncated_to: truncated } = build_coinbase(t, policy, p)?;
    assemble_work(t, &coinbase, script_sig, truncated, equihash, p, Selection::UpToSizeLimit)
}

/// Which of the template's transactions a job carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selection {
    /// The swap path: in order, while the block stays under the size limit (the stock coinbase
    /// claims the fees of every transaction, so this only ever forgoes fees).
    UpToSizeLimit,
    /// A paired job: all of them, or no job. Its coinbase claims exactly their fees, so a dropped
    /// transaction would leave it over the limit (`bad-cb-amount`; note D-3).
    All,
}

fn assemble_work(t: &BlockTemplate, coinbase: &[u8], script_sig: Vec<u8>, truncated: Option<usize>, equihash: Equihash, p: &BuildParams, selection: Selection) -> Result<Work, String> {
    let limit = t.sizelimit.unwrap_or(DEFAULT_SIZE_LIMIT);
    let mut txids: Vec<[u8; 32]> = vec![dsha256(coinbase)];
    let mut txs_hex = hex::encode(coinbase);
    let mut size = HEADER_SIZE + equihash.solution_wire_len() + 9 + coinbase.len();
    // Yugen: proof bytes count toward the weight only (W3), never toward `sizelimit` (W2).
    let mut proof_bytes = 0usize;
    let mut selected: Vec<&TemplateTx> = Vec::new();
    for tx in &t.transactions {
        let tx_size = tx.size();
        if size + tx_size >= limit {
            if selection == Selection::All {
                return Err(format!("coinbase-does-not-fit: the paired block would reach {} bytes, the limit is {}", size + tx_size, limit));
            }
            break;
        }
        if let Some(wl) = t.weightlimit {
            let w = size + proof_bytes + tx.weight();
            if w > wl {
                if selection == Selection::All {
                    return Err(format!("coinbase-does-not-fit: the paired block would weigh {}, the limit is {}", w, wl));
                }
                break;
            }
        }
        txids.push(hash_from_display(&tx.hash)?);
        txs_hex.push_str(&tx.data);
        size += tx_size;
        proof_bytes += tx.proof_bytes();
        selected.push(tx);
    }
    let count = txids.len();
    let root = merkle_root(&txids);
    let version = u32::try_from(t.version).map_err(|_| format!("template version {} out of range", t.version))?;
    Ok(Work {
        job_id: p.job_id.clone(),
        height: t.height,
        version: u32_le_hex(version),
        previousblockhash: reverse_hex(&t.previousblockhash),
        merkleroot: hex::encode(root),
        light_client_root: reverse_hex(t.header_root()?),
        time: u32_le_hex(p.now),
        bits: reverse_hex(&t.bits),
        target: t.target.clone(),
        transactions: format!("{}{}", hex::encode(compact_size(count as u64)), txs_hex),
        transaction_count: count,
        sidecar: proof_section(&selected)?,
        weight: size + proof_bytes,
        tag: decode_coinbase_tag(&script_sig),
        coinbase_script_sig: script_sig,
        text_truncated_to: truncated,
    })
}

/// A paired job (note §8.2 step 4): the header fields and every transaction of the template the
/// coinbase was built for, and that coinbase. Its outputs, `valueBalance` and shielded part are
/// never touched and the `vout[0]` swap is never run on it; `--text` rewrites the scriptSig after
/// the height push as on the swap path, with the answer's `flags` in place of
/// `coinbaseaux.flags` (§5.4, §5.5). `t` must be the template the coinbase was requested for.
pub fn build_paired_work(t: &BlockTemplate, coinbase: &[u8], flags: &[u8], policy: &Policy, equihash: Equihash, p: &BuildParams) -> Result<Work, String> {
    let mut cb = Coinbase::parse(coinbase).map_err(|e| format!("paired coinbase: {}", e))?;
    let mut truncated = None;
    if let Some(text) = &policy.text {
        let hp_len = height_push_len(&cb.script_sig).ok_or("paired coinbase scriptSig does not start with a height push")?;
        let height_push = cb.script_sig[..hp_len].to_vec();
        let flags = if policy.no_flags { &[][..] } else { flags };
        let rebuilt = rebuild_script_sig(&height_push, flags, text)?;
        if rebuilt.text_used < text.len() {
            truncated = Some(rebuilt.text_used);
        }
        cb.script_sig = rebuilt.script_sig;
    }
    if t.pq_only() {
        crate::pq::check_coinbase_pq_only(&cb).map_err(|e| format!("no paired job: {}", e))?;
    }
    let script_sig = cb.script_sig.clone();
    let data = if policy.text.is_some() { cb.serialize() } else { coinbase.to_vec() };
    assemble_work(t, &data, script_sig, truncated, equihash, p, Selection::All)
}

/// Checked `mining.submit` params: ntime, nonce2 and solution as hex.
#[derive(Debug, Clone)]
pub struct Submit {
    pub ntime: String,
    pub nonce2: String,
    pub solution: String,
}

impl Submit {
    pub fn check(ntime: &str, nonce2: &str, solution: &str, nonce1_hex_len: usize, equihash: Equihash) -> Result<Submit, String> {
        let is_hex = |s: &str| !s.is_empty() && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit());
        if ntime.len() != 8 || !is_hex(ntime) {
            return Err(format!("ntime {:?} is not 4 bytes of hex", ntime));
        }
        if nonce2.len() != 64 - nonce1_hex_len || !is_hex(nonce2) {
            return Err(format!("nonce2 {:?} is not {} hex chars", nonce2, 64 - nonce1_hex_len));
        }
        equihash.check_solution_hex(solution)?;
        Ok(Submit { ntime: ntime.to_ascii_lowercase(), nonce2: nonce2.to_ascii_lowercase(), solution: solution.to_ascii_lowercase() })
    }
}

/// The block header for a submit, hex: header fields from the job, `nTime` as the miner
/// echoed it, nonce = nonce1 ‖ nonce2, the solution as sent (compact size included).
pub fn assemble_header(work: &Work, nonce1: &str, s: &Submit) -> String {
    let mut header = String::with_capacity(2 * HEADER_SIZE + 400);
    header.push_str(&work.version);
    header.push_str(&work.previousblockhash);
    header.push_str(&work.merkleroot);
    header.push_str(&work.light_client_root);
    header.push_str(&s.ntime);
    header.push_str(&work.bits);
    header.push_str(nonce1);
    header.push_str(&s.nonce2);
    header.push_str(&s.solution);
    header
}

/// The raw block for `submitblock`, byte for byte as the Perl concatenates it: the header
/// (`assemble_header`), then the transactions.
pub fn assemble_block(work: &Work, nonce1: &str, s: &Submit) -> String {
    let mut block = assemble_header(work, nonce1, s);
    block.push_str(&work.transactions);
    block.push_str(&work.sidecar);
    block
}

/// The Yugen proof section of a block, hex: empty when no transaction commits to a proof (every
/// block before Yugen, and every Yugen block without Yugen transactions, is unchanged), else
/// `compactsize(n) ‖ entry_1 ‖ … ‖ entry_n` over the selected transactions that carry proofs, in
/// block order, with `entry = txid(32, internal order) ‖ compactsize(k) ‖ (compactsize(len) ‖
/// proof)^k`. This is the pool's proposal for the sidecar wire form (clones/INTERFACES.md,
/// "yolo"); the node line defines the final one, and yolo follows it here only.
pub fn proof_section(selected: &[&TemplateTx]) -> Result<String, String> {
    let with: Vec<&&TemplateTx> = selected.iter().filter(|t| !t.proofs.is_empty()).collect();
    if with.is_empty() {
        return Ok(String::new());
    }
    let mut out = hex::encode(compact_size(with.len() as u64));
    for tx in with {
        out.push_str(&hex::encode(hash_from_display(&tx.hash)?));
        out.push_str(&hex::encode(compact_size(tx.proofs.len() as u64)));
        for proof in &tx.proofs {
            if proof.len() % 2 != 0 || !proof.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("transaction {} carries a proof that is not hex", tx.hash));
            }
            out.push_str(&hex::encode(compact_size((proof.len() / 2) as u64)));
            out.push_str(&proof.to_ascii_lowercase());
        }
    }
    Ok(out)
}

/// The block hash (SHA256d of the serialized header, solution included) as the node
/// displays it: big-endian hex.
pub fn header_hash_display(header_hex: &str) -> Result<String, String> {
    let bytes = hex::decode(header_hex).map_err(|e| format!("header is not hex: {}", e))?;
    let mut h = dsha256(&bytes);
    h.reverse();
    Ok(hex::encode(h))
}

/// The share target for `--share-ratio`: the block target (64 hex, big-endian) times `ratio`,
/// capped at the all-ones target. Ratio 1 is the block target itself.
pub fn share_target(block_target_hex: &str, ratio: u32) -> Result<String, String> {
    let t = hex::decode(block_target_hex).map_err(|e| format!("target is not hex: {}", e))?;
    if t.len() != 32 {
        return Err(format!("target is {} bytes, not 32", t.len()));
    }
    let mut out = [0u8; 32];
    let mut carry: u64 = 0;
    for i in (0..32).rev() {
        let v = t[i] as u64 * ratio as u64 + carry;
        out[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    if carry != 0 {
        out = [0xff; 32];
    }
    Ok(hex::encode(out))
}

/// Audit H-3: the pool's own proof-of-work check before `submitblock`. True when the block
/// hash is at or below the template's `target` (both big-endian), the same comparison
/// `CheckProofOfWork` makes; the Equihash solution itself is left to the node.
pub fn meets_target(header_hex: &str, target_hex: &str) -> Result<bool, String> {
    let hash = header_hash_display(header_hex)?;
    let target = hex::decode(target_hex).map_err(|e| format!("target is not hex: {}", e))?;
    if target.len() != 32 {
        return Err(format!("target is {} bytes, not 32", target.len()));
    }
    let hash = hex::decode(hash).map_err(|e| e.to_string())?;
    Ok(hash.as_slice() <= target.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tag::tag_kind;
    use std::sync::Arc;

    fn template() -> BlockTemplate {
        serde_json::from_str(include_str!("../tests/vectors/regtest-template-105.json")).unwrap()
    }

    const MINER_SPK: &str = "76a914000102030405060708090a0b0c0d0e0f1011121388ac";
    /// The template's own payout script (node A's `mineraddress`): `--payout <the node's
    /// address>` reproduces the Perl `stratumsolo` coinbase byte for byte.
    const NODE_SPK: &str = "76a914b5521b95530df65bec840c03c0e90a126c67625888ac";
    const TEXT: &[u8] = b"www.FreeSoloMining.com";

    fn fixed(spk_hex: &str) -> Option<Payout> {
        Some(Payout { address: "fixed".into(), script_pubkey: hex::decode(spk_hex).unwrap() })
    }

    /// One cell of the payout × text grid.
    fn policy(payout: Option<Payout>, text: Option<&[u8]>) -> Policy {
        Policy { payout, text: text.map(|t| t.to_vec()), no_flags: false }
    }

    fn params<'a>(spk: Option<&'a [u8]>) -> BuildParams<'a> {
        BuildParams { job_id: "1".into(), miner_script_pubkey: spk, now: 1_790_581_942 }
    }

    /// The coinbase `build_work` embedded, parsed back (its hex is `transactions[2..]`'s prefix).
    fn coinbase_of(w: &Work, t: &BlockTemplate, pol: &Policy, p: &BuildParams) -> Coinbase {
        let built = build_coinbase(t, pol, p).unwrap();
        assert!(w.transactions[2..].starts_with(&hex::encode(&built.data)));
        Coinbase::parse(&built.data).unwrap()
    }

    /// A post-quantum (FN-DSA-512) key-hash script.
    fn pq_spk() -> Vec<u8> {
        let mut s = vec![0x20];
        s.extend([9u8; 32]);
        s.extend([0x52, 0xc2]);
        s
    }

    /// The no-fund template (the node drops the fund output from step 2) under a PQREADY rule.
    fn with_rule(step: i64, s1: i64, s2: i64) -> BlockTemplate {
        let mut t: BlockTemplate = serde_json::from_str(include_str!("../tests/vectors/regtest-template-111-nofund.json")).unwrap();
        t.pqcoinbase = Some(crate::pq::PqCoinbase { step, step1height: s1, step2height: s2 });
        t
    }

    /// PQREADY: before step 2 every payout builds as before; from step 2 a coinbase pays
    /// post-quantum outputs only, or no job is built, and a fixed --payout that is not PQ is
    /// refused with the operator's fix.
    #[test]
    fn pqready_coinbase_steps() {
        let legacy = hex::decode(MINER_SPK).unwrap();
        let pq = pq_spk();
        for (step, s1, s2) in [(0, 200, 300), (1, 100, 300), (1, 100, -1)] {
            let t = with_rule(step, s1, s2);
            assert!(!t.pq_only());
            assert!(build_work(&t, &policy(None, None), Equihash::REGTEST, &params(Some(&legacy))).is_ok(), "step {}: a legacy username", step);
            assert!(build_work(&t, &policy(fixed(NODE_SPK), None), Equihash::REGTEST, &params(None)).is_ok(), "step {}: a legacy --payout", step);
        }
        assert!(with_rule(1, 100, 300).pq_grace());
        for t in [with_rule(2, 100, 111), with_rule(1, 100, 111)] {
            assert!(t.pq_only(), "step 2 stated, or height 111 >= step2height 111");
            let w = build_work(&t, &policy(None, None), Equihash::REGTEST, &params(Some(&pq))).unwrap();
            let cb = coinbase_of(&w, &t, &policy(None, None), &params(Some(&pq)));
            assert!(cb.vout.iter().all(|o| o.value == 0 || crate::pq::is_pq_script(&o.script_pubkey)));
            let e = build_work(&t, &policy(None, None), Equihash::REGTEST, &params(Some(&legacy))).unwrap_err();
            assert!(e.contains("bad-cb-pq-only-output-not-pq"), "{}", e);
            let e = build_work(&t, &policy(fixed(NODE_SPK), None), Equihash::REGTEST, &params(None)).unwrap_err();
            assert!(e.contains("--payout fixed is not a post-quantum address") && e.contains("block 111") && e.contains("getnewaddress pq"), "{}", e);
            let pq_payout = Some(Payout { address: "rqf...".into(), script_pubkey: pq.clone() });
            assert!(build_work(&t, &policy(pq_payout, Some(TEXT)), Equihash::REGTEST, &params(None)).is_ok(), "a PQ --payout, --text too");
        }
        // a fund output (here the 105 template's) left in the node's coinbase at step 2 is
        // refused, not mined
        let mut t = template();
        t.pqcoinbase = Some(crate::pq::PqCoinbase { step: 2, step1height: 100, step2height: 105 });
        let e = build_work(&t, &policy(None, None), Equihash::REGTEST, &params(Some(&pq))).unwrap_err();
        assert!(e.contains("output 1") && e.contains("bad-cb-pq-only-output-not-pq"), "{}", e);
    }

    /// A paired job at step 2: a coinbase with a Sapling output or a legacy output is refused.
    #[test]
    fn pqready_paired_coinbase_step_2() {
        let t = with_rule(2, 100, 111);
        let stock = hex::decode(&t.coinbasetxn.data).unwrap();
        let e = build_paired_work(&t, &stock, &[], &policy(None, None), Equihash::REGTEST, &params(None)).unwrap_err();
        assert!(e.contains("no paired job") && e.contains("not post-quantum"), "{}", e);
        let mut cb = Coinbase::parse(&stock).unwrap();
        cb.vout[0].script_pubkey = pq_spk();
        assert!(build_paired_work(&t, &cb.serialize(), &[], &policy(None, None), Equihash::REGTEST, &params(None)).is_ok());
        let before = with_rule(1, 100, 300);
        assert!(build_paired_work(&before, &stock, &[], &policy(None, None), Equihash::REGTEST, &params(None)).is_ok(), "grace: a legacy paired coinbase is still mined");
    }

    #[test]
    fn header_fields_are_reversed_like_the_perl() {
        let t = template();
        let w = build_work(&t, &policy(fixed(NODE_SPK), None), Equihash::REGTEST, &params(None)).unwrap();
        assert_eq!(w.version, "04000000");
        assert_eq!(w.previousblockhash, "f9e5cdb460c2f54266fe370a80c9accf0984bf5f0c9f7f6c0d4986db8cb4f904");
        assert_eq!(w.light_client_root, "5347459ce3ba2a20a698da41174e76c9d15e88b9ee2f25507915a934961b5ab9");
        assert_eq!(w.bits, "0f0f0f20");
        assert_eq!(w.time, "b61cba6a");
        assert_eq!(w.target, t.target);
        assert_eq!(w.transaction_count, 3);
        assert!(w.transactions.starts_with("03"));
        assert!(w.transactions[2..].starts_with(&t.coinbasetxn.data));
        assert!(w.transactions.ends_with(&t.transactions[1].data));
        assert_eq!(w.tag_kind(), "quote");
        // --payout <the node's own address>, no --text: the coinbase is byte for byte the node's
        assert_eq!(&w.transactions[2..2 + t.coinbasetxn.data.len()], t.coinbasetxn.data);
        // the header prefix matches the mined block 105 up to the merkle root (different coinbase)
        let raw = include_str!("../tests/vectors/regtest-block-105.hex").trim();
        assert_eq!(&raw[..72], format!("{}{}", w.version, w.previousblockhash));
        assert_eq!(&raw[136..200], w.light_client_root);
        assert_eq!(&raw[208..216], w.bits);
    }

    #[test]
    fn assembled_block_reproduces_block_105_layout() {
        // Block 105's own transactions with its own coinbase: the assembled bytes equal the
        // node's raw block exactly (nonce1 = first 16 bytes of the raw nonce field).
        let raw = include_str!("../tests/vectors/regtest-block-105.hex").trim();
        let t = template();
        let mut t2 = t.clone();
        // the coinbase the internal miner produced for block 105 is after the header
        let cb_start = 2 * (HEADER_SIZE + 37 + 1);
        let cb_end = raw.find(include_str!("../tests/vectors/regtest-tx-a805.hex").trim()).unwrap();
        t2.coinbasetxn.data = raw[cb_start..cb_end].to_string();
        // the internal miner's coinbase carries an extranonce push instead of OP_0
        let mined = Coinbase::parse(&hex::decode(&t2.coinbasetxn.data).unwrap()).unwrap();
        assert_eq!(mined.script_sig[..4], [0x01, 0x69, 0x01, 0x01]);
        // --payout <the address block 105 paid>: the structural rewrite is a no-op
        let payout = Some(Payout { address: "block-105".into(), script_pubkey: mined.vout[0].script_pubkey.clone() });
        let w = build_work(&t2, &policy(payout, None), Equihash::REGTEST, &params(None)).unwrap();
        assert_eq!(w.merkleroot, &raw[72..136]);
        let nonce_hex = &raw[216..280];
        let s = Submit::check(&raw[200..208], &nonce_hex[28..], &raw[280..354], 28, Equihash::REGTEST).unwrap();
        assert_eq!(assemble_block(&w, &nonce_hex[..28], &s), raw);
    }

    #[test]
    fn local_pow_check_against_block_105() {
        // Block 105 as mined: its hash is the node's, and it meets the regtest target.
        let raw = include_str!("../tests/vectors/regtest-block-105.hex").trim();
        let t = template();
        let header = &raw[..2 * (HEADER_SIZE + 37)];
        assert_eq!(header_hash_display(header).unwrap(), "0d5648cf5ce951d41676fd37a9d4666ccbc75eeb8562c3d8d81e3bb607eb59f8");
        assert!(meets_target(header, &t.target).unwrap());
        // the same header with one nonce byte flipped is no longer below the target
        let mut flipped = header.to_string();
        flipped.replace_range(216..218, "ff");
        assert!(!meets_target(&flipped, &t.target).unwrap());
        // a zero target admits nothing but the zero hash; an all-ff target admits everything
        assert!(!meets_target(header, &"0".repeat(64)).unwrap());
        assert!(meets_target(header, &"f".repeat(64)).unwrap());
        assert!(meets_target(header, "0f").is_err());
        assert!(meets_target("zz", &t.target).is_err());
    }

    #[test]
    fn payout_unset_pays_the_username_and_keeps_the_tag() {
        let t = template();
        let spk = hex::decode(MINER_SPK).unwrap();
        let pol = policy(None, None);
        let w = build_work(&t, &pol, Equihash::REGTEST, &params(Some(&spk))).unwrap();
        let cb = coinbase_of(&w, &t, &pol, &params(Some(&spk)));
        assert_eq!(cb.vout[0].script_pubkey, spk);
        assert_eq!(cb.vout[0].value, 593_750_490);
        assert_eq!(cb.vout.len(), 2);
        assert_eq!(cb.script_sig, Coinbase::parse(&hex::decode(&t.coinbasetxn.data).unwrap()).unwrap().script_sig, "no --text: scriptSig untouched");
        assert_eq!(w.tag_kind(), "quote");
        assert_ne!(w.merkleroot, build_work(&t, &policy(fixed(NODE_SPK), None), Equihash::REGTEST, &params(None)).unwrap().merkleroot);
        // no --payout and no authorized address: no work
        assert!(build_work(&t, &policy(None, None), Equihash::REGTEST, &params(None)).is_err());
    }

    #[test]
    fn payout_set_ignores_the_username() {
        let t = template();
        let miner = hex::decode(MINER_SPK).unwrap();
        for text in [None, Some(TEXT)] {
            let pol = policy(fixed(MINER_SPK), text);
            let w = build_work(&t, &pol, Equihash::REGTEST, &params(None)).unwrap();
            let cb = coinbase_of(&w, &t, &pol, &params(None));
            assert_eq!(cb.vout[0].script_pubkey, miner);
            assert_eq!(cb.vout[0].value, 593_750_490);
            assert_eq!(w.tag_kind(), "quote");
            // the miner's own address does not change the block
            let w2 = build_work(&t, &policy(fixed(MINER_SPK), text), Equihash::REGTEST, &params(Some(&hex::decode(NODE_SPK).unwrap()))).unwrap();
            assert_eq!(w2.merkleroot, w.merkleroot);
        }
    }

    #[test]
    fn text_set_carries_flags_and_text() {
        let t = template();
        let spk = hex::decode(MINER_SPK).unwrap();
        for payout in [None, fixed(NODE_SPK)] {
            let pol = policy(payout.clone(), Some(TEXT));
            let w = build_work(&t, &pol, Equihash::REGTEST, &params(Some(&spk))).unwrap();
            assert_eq!(w.tag_kind(), "quote");
            assert_eq!(w.text_truncated_to, None);
            // the rebuilt scriptSig is 2 + 37 + 1 + 22 bytes against the template's 2 + 1 + 37
            let sig = &w.coinbase_script_sig;
            assert_eq!(sig.len(), 2 + 37 + 1 + 22);
            assert_eq!(&sig[..2], [0x01, 0x69]);
            assert_eq!(&sig[2..39], &t.flags_bytes().unwrap()[..]);
            assert_eq!(&sig[40..], TEXT);
            let cb = coinbase_of(&w, &t, &pol, &params(Some(&spk)));
            assert_eq!(cb.script_sig, *sig);
            assert_eq!(cb.vout[0].value, 593_750_490);
            let want = if payout.is_some() { hex::decode(NODE_SPK).unwrap() } else { spk.clone() };
            assert_eq!(cb.vout[0].script_pubkey, want);
            assert_eq!(tag_kind(&cb.script_sig), "quote");
        }
        // the Perl's behaviour (no flags) drops the tag: Y-F1
        let mut pol = policy(None, Some(TEXT));
        pol.no_flags = true;
        let w = build_work(&t, &pol, Equihash::REGTEST, &params(Some(&spk))).unwrap();
        assert_eq!(w.tag_kind(), "none");
        assert_eq!(&w.coinbase_script_sig[..2], [0x01, 0x69]);
        assert_eq!(&w.coinbase_script_sig[3..], TEXT);
        // long text is truncated and reported
        let long = vec![b'y'; 120];
        let w = build_work(&t, &policy(None, Some(&long)), Equihash::REGTEST, &params(Some(&spk))).unwrap();
        assert_eq!(w.coinbase_script_sig.len(), MAX_COINBASE_SCRIPTSIG);
        assert_eq!(w.text_truncated_to, Some(100 - 2 - 37 - 1));
        assert_eq!(w.tag_kind(), "quote");
        // empty text: height push ‖ flags, nothing pushed
        let w = build_work(&t, &policy(None, Some(b"")), Equihash::REGTEST, &params(Some(&spk))).unwrap();
        assert_eq!(w.coinbase_script_sig.len(), 2 + 37);
        assert_eq!(w.tag_kind(), "quote");
    }

    #[test]
    fn plain_node_without_flags_behaves_like_the_perl() {
        let t: BlockTemplate = serde_json::from_str(include_str!("../tests/vectors/regtest-template-4-noflags.json")).unwrap();
        let spk = hex::decode(MINER_SPK).unwrap();
        for payout in [None, fixed(NODE_SPK)] {
            for text in [None, Some(TEXT)] {
                let w = build_work(&t, &policy(payout.clone(), text), Equihash::REGTEST, &params(Some(&spk))).unwrap();
                assert_eq!(w.tag_kind(), "none");
                assert_eq!(w.transaction_count, 1);
            }
        }
        let w = build_work(&t, &policy(None, Some(TEXT)), Equihash::REGTEST, &params(Some(&spk))).unwrap();
        assert_eq!(w.coinbase_script_sig[0], 0x54);
        assert_eq!(&w.coinbase_script_sig[2..], TEXT);
    }

    #[test]
    fn size_limit_stops_selection() {
        let mut t = template();
        t.sizelimit = Some(HEADER_SIZE + 37 + 9 + t.coinbasetxn.data.len() / 2 + 245 + 10);
        let w = build_work(&t, &policy(fixed(NODE_SPK), None), Equihash::REGTEST, &params(None)).unwrap();
        assert_eq!(w.transaction_count, 2);
    }

    #[test]
    fn payout_label_for_status() {
        assert_eq!(policy(None, None).payout_label(), "username");
        assert_eq!(policy(fixed(NODE_SPK), None).payout_label(), "fixed");
    }

    /// A real fast-testnet header (block 510,700, mined through the pool by miniZ on 2026-11-13,
    /// `getblockheader <hash> false`) against targets near its hash: the hash is compared big-endian
    /// as the node displays it (0046e4b6…), the same number `mining.set_target` sends (the target
    /// as 64 hex digits, leading zeros included, as the node's `getblocktemplate` gives it and as
    /// the Perl sent it). A byte-reversed comparison (d54da6c5…) would refuse it at every target here.
    #[test]
    fn real_fast_testnet_header_against_known_targets() {
        let header = include_str!("../tests/vectors/fast-testnet-header-510700.hex").trim();
        assert_eq!(header.len(), 543 * 2, "140 bytes, the compact size fd9001, a 400-byte 192,7 solution");
        assert_eq!(header_hash_display(header).unwrap(), "0046e4b6a90d196f32d29d71df7ab3347ca2450ef991a7e0ece486a4c5a64dd5");
        // nBits 2000caf2: the block target, and the share target at ratio 32 (block × 32)
        let block = format!("00caf2{}", "0".repeat(58));
        assert!(meets_target(header, &block).unwrap());
        assert_eq!(share_target(&block, 32).unwrap(), format!("195e40{}", "0".repeat(58)));
        assert!(meets_target(header, &share_target(&block, 32).unwrap()).unwrap());
        // the hash itself is the tightest target it meets
        assert!(meets_target(header, "0046e4b6a90d196f32d29d71df7ab3347ca2450ef991a7e0ece486a4c5a64dd5").unwrap());
        assert!(!meets_target(header, "0046e4b6a90d196f32d29d71df7ab3347ca2450ef991a7e0ece486a4c5a64dd4").unwrap());
        // a quarter of the block target (0032bc80…) is below the hash
        assert!(!meets_target(header, &format!("0032bc80{}", "0".repeat(56))).unwrap());
    }

    #[test]
    fn share_target_scales_and_caps() {
        let block = "0007ffff00000000000000000000000000000000000000000000000000000000";
        assert_eq!(share_target(block, 1).unwrap(), block);
        assert_eq!(share_target(block, 2).unwrap(), "000ffffe00000000000000000000000000000000000000000000000000000000");
        assert_eq!(share_target(block, 32).unwrap(), "00ffffe000000000000000000000000000000000000000000000000000000000");
        // at testnet's PoW limit, ratio 32 admits almost every solution and 64 overflows to all of them
        let limit = "07ffff0000000000000000000000000000000000000000000000000000000000";
        assert_eq!(share_target(limit, 32).unwrap(), format!("ffffe0{}", "0".repeat(58)));
        assert_eq!(share_target(limit, 64).unwrap(), "f".repeat(64));
        assert!(share_target("07ff", 2).is_err());
        // a header that misses the block target but meets the share target
        let t: BlockTemplate = serde_json::from_str(include_str!("../tests/vectors/regtest-template-105.json")).unwrap();
        let raw = include_str!("../tests/vectors/regtest-block-105.hex").trim();
        let header = &raw[..280 + 74];
        assert!(meets_target(header, &t.target).unwrap());
        let hash = header_hash_display(header).unwrap();
        let just_below = format!("{:0>64}", "0"); // nothing meets the zero target
        assert!(!meets_target(header, &just_below).unwrap());
        let mut hard = hex::decode(&hash).unwrap();
        // a block target one below the hash: missed; the share target at ratio 2 admits it
        let mut i = 31;
        while hard[i] == 0 {
            hard[i] = 0xff;
            i -= 1;
        }
        hard[i] -= 1;
        let hard = hex::encode(hard);
        assert!(!meets_target(header, &hard).unwrap());
        assert!(meets_target(header, &share_target(&hard, 2).unwrap()).unwrap());
    }

    #[test]
    fn submit_checks() {
        let sol = format!("24{}", "ab".repeat(36));
        // the Perl's 28-char nonce1 leaves 36 hex chars of nonce2
        assert!(Submit::check("b61cba6a", &"0".repeat(36), &sol, 28, Equihash::REGTEST).is_ok());
        assert!(Submit::check("b61cba6", &"0".repeat(36), &sol, 28, Equihash::REGTEST).is_err());
        assert!(Submit::check("b61cba6a", &"0".repeat(32), &sol, 28, Equihash::REGTEST).is_err());
        assert!(Submit::check("b61cba6a", &"0".repeat(36), &sol, 28, Equihash::MAINNET).is_err());
        assert!(Submit::check("b61cba6a", &"g".repeat(36), &sol, 28, Equihash::REGTEST).is_err());
    }

    /// A template as a Yugen node serves it: one leaf transfer with two proofs (systems A and B)
    /// beside an ordinary transaction, and `weightlimit`.
    fn yugen_template(weightlimit: usize) -> BlockTemplate {
        let mut t = template();
        let mut leaf = (*t.transactions[0]).clone();
        leaf.proofs = vec!["aa".repeat(1000), "bb".repeat(700)];
        t.transactions.insert(0, Arc::new(leaf));
        t.weightlimit = Some(weightlimit);
        t
    }

    #[test]
    fn yugen_proofs_go_to_the_sidecar_and_count_toward_weight_only() {
        let t = yugen_template(4_000_000);
        let pol = policy(fixed(NODE_SPK), None);
        let w = build_work(&t, &pol, Equihash::REGTEST, &params(None)).unwrap();
        assert_eq!(w.transaction_count, t.transactions.len() + 1);
        // the transactions section is unchanged by the proofs: tx data only
        assert!(!w.transactions.contains(&"aa".repeat(1000)));
        let leaf = &t.transactions[0];
        let mut expect = String::from("01");
        expect.push_str(&hex::encode(hash_from_display(&leaf.hash).unwrap()));
        expect.push_str("02");
        expect.push_str("fde803");
        expect.push_str(&"aa".repeat(1000));
        expect.push_str("fdbc02");
        expect.push_str(&"bb".repeat(700));
        assert_eq!(w.sidecar, expect);
        let plain = build_work(&template(), &pol, Equihash::REGTEST, &params(None)).unwrap();
        assert_eq!(plain.sidecar, "", "no proofs, no section: pre-Yugen blocks are unchanged");
        assert_eq!(w.weight, plain.weight + leaf.size() + 1700);
        let s = Submit { ntime: "b61cba6a".into(), nonce2: "00".into(), solution: "11".into() };
        assert!(assemble_block(&w, "", &s).ends_with(&expect));
    }

    #[test]
    fn yugen_weight_limit_drops_the_tail_or_refuses_a_paired_job() {
        let base = build_work(&template(), &policy(fixed(NODE_SPK), None), Equihash::REGTEST, &params(None)).unwrap();
        // room for everything but the leaf's proofs: the swap path stops before the leaf
        let t = yugen_template(base.weight + 1000);
        let w = build_work(&t, &policy(fixed(NODE_SPK), None), Equihash::REGTEST, &params(None)).unwrap();
        assert_eq!(w.transaction_count, 1, "the leaf is first, so nothing after it is taken");
        assert_eq!(w.sidecar, "");
        let cb = hex::decode(&t.coinbasetxn.data).unwrap();
        let err = build_paired_work(&t, &cb, &[], &policy(None, None), Equihash::REGTEST, &params(None)).unwrap_err();
        assert!(err.starts_with("coinbase-does-not-fit: the paired block would weigh"), "{}", err);
    }

    #[test]
    fn template_reads_proofs_and_weightlimit() {
        let mut v: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/regtest-template-105.json")).unwrap();
        v["weightlimit"] = 4_000_000.into();
        v["transactions"][0]["proofs"] = serde_json::json!(["00ff", "11"]);
        let t: BlockTemplate = serde_json::from_value(v).unwrap();
        assert_eq!(t.weightlimit, Some(4_000_000));
        assert_eq!(t.transactions[0].proof_bytes(), 3);
        assert_eq!(t.transactions[0].weight(), t.transactions[0].size() + 3);
        assert!(proof_section(&[&TemplateTx { proofs: vec!["0g".into()], ..(*t.transactions[0]).clone() }]).is_err());
    }

    /// K-1 (rule CB-3): the node's coinbase for a template with Yugen transactions, as ycash6
    /// builds it: vout[0] to its `-mineraddress`, the fund share, the miner's Yugen fee income
    /// to the same script, then the record run.
    fn k1_template(income: u64, run: &[(u64, &str)]) -> BlockTemplate {
        let mut t = template();
        let mut cb = Coinbase::parse(&hex::decode(&t.coinbasetxn.data).unwrap()).unwrap();
        let node = cb.vout[0].script_pubkey.clone();
        if income > 0 {
            cb.vout.push(crate::tx::TxOut { value: income, script_pubkey: node });
        }
        for (v, spk) in run {
            cb.vout.push(crate::tx::TxOut { value: *v, script_pubkey: hex::decode(spk).unwrap() });
        }
        t.coinbasetxn.data = hex::encode(cb.serialize());
        t
    }

    const PROVER_SPK: &str = "76a914aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa88ac";

    #[test]
    fn swap_path_pays_the_yugen_income_to_the_miner() {
        let spk = hex::decode(MINER_SPK).unwrap();
        let t = k1_template(300, &[(200, PROVER_SPK), (100, NODE_SPK)]);
        let stock = Coinbase::parse(&hex::decode(&t.coinbasetxn.data).unwrap()).unwrap();
        for pol in [policy(None, None), policy(fixed(MINER_SPK), Some(TEXT))] {
            let cb = Coinbase::parse(&build_coinbase(&t, &pol, &params(Some(&spk))).unwrap().data).unwrap();
            assert_eq!(cb.vout.len(), 5);
            assert_eq!(cb.vout[0].script_pubkey, spk);
            assert_eq!(cb.vout[1], stock.vout[1], "the fund share is untouched");
            assert_eq!((cb.vout[2].value, &cb.vout[2].script_pubkey), (300, &spk), "the income is the miner's");
            // the run is untouched, a prover paid at the node's own script included
            assert_eq!(cb.vout[3..], stock.vout[3..]);
            assert_eq!(cb.claimed_total(), stock.claimed_total());
        }
        // no income (m = 0): only vout[0] moves; the run stays
        let t = k1_template(0, &[(200, PROVER_SPK)]);
        let stock = Coinbase::parse(&hex::decode(&t.coinbasetxn.data).unwrap()).unwrap();
        let cb = Coinbase::parse(&build_coinbase(&t, &policy(None, None), &params(Some(&spk))).unwrap().data).unwrap();
        assert_eq!(cb.vout[0].script_pubkey, spk);
        assert_eq!(cb.vout[1..], stock.vout[1..]);
        // --payout <the node's own address>: byte for byte the node's coinbase
        let t = k1_template(300, &[(200, PROVER_SPK)]);
        assert_eq!(hex::encode(build_coinbase(&t, &policy(fixed(NODE_SPK), None), &params(None)).unwrap().data), t.coinbasetxn.data);
    }
}
