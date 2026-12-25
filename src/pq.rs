// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The PQREADY coinbase rule as a pool follows it (ycashd 6.25.0, `doc/pool-operators-pq-payouts.md`
//! in the node repository).
//!
//! Step 1 (the grace period) lets a mature coinbase output paid to a post-quantum (PQ) address be
//! spent without shielding; legacy coinbases stay valid. From step 2 every coinbase output that
//! carries value must pay a PQ key-hash script, a Sapling output in the coinbase is refused and
//! the development-fund output is dropped. The node states the rule in `getblocktemplate` and
//! `getcoinbasetemplatefor` as `"pqcoinbase": {"step", "step1height", "step2height"}` (absent on
//! a network with no step 1 height; a height that is not set reads -1).
//!
//! yolo reads that object only. From step 2 it refuses every miner whose payout address is not
//! PQ at `mining.authorize`, disconnects one that authorized before, refuses to build a job whose
//! coinbase pays anything but PQ scripts (a fixed `--payout` that is not PQ included) and asks
//! `getcoinbasetemplatefor` for PQ addresses only. During step 1 it accepts both kinds and logs a
//! warning for each legacy payout address.

use serde::Deserialize;

use crate::codec::dsha256;
use crate::tx::Coinbase;

/// `OP_CHECKPQSIG`.
pub const OP_CHECKPQSIG: u8 = 0xc2;
/// The length of a PQ key-hash script: `0x20 <key hash: 32> OP_1|OP_2|OP_3 OP_CHECKPQSIG`.
pub const PQ_SCRIPT_LEN: usize = 35;
/// How a miner fixes a refused payout address (said at `mining.authorize` and in the log). No
/// quotes or backslashes: it is written into a JSON string as is.
pub const PQ_FIX: &str = "mine to a post-quantum address (sqf... or sqs...; tqf/tqs on testnet, rqf/rqs on regtest) made with getnewaddress pq";
/// How an operator fixes a `--payout` that is not PQ.
pub const PQ_PAYOUT_FIX: &str = "restart yolo with --payout set to a post-quantum address of the pool (sqf... or sqs...): an address from a Ycash wallet (ycashd getnewaddress pq), or the one a koganyd node mines to (mining.miner_address)";
/// How an operator fixes an FN-DSA-512 `--payout` the node does not admit (regtest with no Falcon
/// height).
pub const SCHEME_PAYOUT_FIX: &str = "restart yolo with --payout set to an SLH-DSA-SHA2-128s address (sqs..., tqs..., rqs...), or give the node a Falcon height (ycashd -pqfalcon=1 or -pqfalconheight=<h>, koganyd activation_heights.pq_falcon_height)";

/// How an operator fixes a Bonsai `--payout` the node does not admit yet.
pub const BONSAI_PAYOUT_FIX: &str =
    "restart yolo with --payout set to an sqf... or sqs... address (tqf/tqs on testnet, rqf/rqs on regtest), or wait until the node says pqfeatures.bonsai.nextblock true";

/// `getblocktemplate.pqcoinbase` / `getcoinbasetemplatefor.pqcoinbase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct PqCoinbase {
    /// The step in force at the template's height: 0, 1 or 2.
    pub step: i64,
    /// The height step 1 applies from; -1 when this network has none.
    pub step1height: i64,
    /// The height step 2 applies from; -1 when this network has none.
    pub step2height: i64,
}

impl PqCoinbase {
    /// Whether a coinbase at `height` must pay PQ outputs only: `step == 2`, or
    /// `height >= step2height >= 0` (the guide's reading, which holds even if `step` lags).
    pub fn pq_only(&self, height: u32) -> bool {
        self.step >= 2 || (self.step2height >= 0 && i64::from(height) >= self.step2height)
    }

    /// Whether `height` is in the grace period: step 1 in force, step 2 not yet.
    pub fn grace(&self, height: u32) -> bool {
        !self.pq_only(height) && (self.step >= 1 || (self.step1height >= 0 && i64::from(height) >= self.step1height))
    }

    /// When step 2 starts, for messages.
    pub fn step2_text(&self) -> String {
        if self.step2height >= 0 {
            format!("block {}", self.step2height)
        } else {
            "a height not yet set".into()
        }
    }
}

/// Whether `spk` is a PQ key-hash script: `0x20 <32 bytes> OP_1|OP_2|OP_3 OP_CHECKPQSIG`. The shape
/// only: whether the network admits the scheme is asked separately.
pub fn is_pq_script(spk: &[u8]) -> bool {
    spk.len() == PQ_SCRIPT_LEN && spk[0] == 0x20 && matches!(spk[33], 0x51..=0x53) && spk[34] == OP_CHECKPQSIG
}

/// Whether `spk` is an FN-DSA-512 (scheme 2, `OP_2`) PQ key-hash script: the one scheme with an
/// activation height of its own (the node's Falcon height: 0 on mainnet and testnet, none on
/// regtest unless ycashd runs `-pqfalcon=1`/`-pqfalconheight` or koganyd sets
/// `activation_heights.pq_falcon_height`). SLH-DSA (scheme 1) is admitted wherever PQREADY is.
pub fn is_fn_dsa_script(spk: &[u8]) -> bool {
    is_pq_script(spk) && spk[33] == 0x52
}

/// Whether `spk` is a Bonsai (scheme 3, `OP_3`) PQ key-hash script (beta7, quantum spec §2.1a). Only
/// some networks have a Bonsai height, and its use starts later than consensus admits it, so it is
/// paid only while the node says so ([`bonsai_usable`]).
pub fn is_bonsai_script(spk: &[u8]) -> bool {
    is_pq_script(spk) && spk[33] == 0x53
}

/// Whether a Bonsai address may be paid in the block after `parent`
/// (`getblockchaininfo.pqfeatures.bonsai.nextblock`; absent means no). None: the answer is about
/// another tip (`bestblockhash`), so it says nothing about that block.
pub fn bonsai_usable(blockchaininfo: &serde_json::Value, parent: &str) -> Option<bool> {
    let tip = blockchaininfo["bestblockhash"].as_str()?;
    tip.eq_ignore_ascii_case(parent).then(|| blockchaininfo["pqfeatures"]["bonsai"]["nextblock"] == serde_json::Value::Bool(true))
}

/// The refusal for a Bonsai payout address before it may be paid. No quotes or backslashes: it is
/// written into a JSON string as is.
pub fn bonsai_refusal() -> String {
    "Invalid address: a Bonsai address (sqb, tqb, rqb) cannot be paid in the next block on this network; mine to an sqf... or sqs... address (tqf/tqs on testnet, rqf/rqs on regtest)".into()
}

/// The refusal for an FN-DSA-512 payout address the node does not admit at `height`. No quotes
/// or backslashes: it is written into a JSON string as is.
pub fn scheme_inactive_refusal(height: u32) -> String {
    format!("Invalid address: the network does not admit FN-DSA-512 addresses (sqf, tqf, rqf) at block {}; mine to an SLH-DSA-SHA2-128s address (sqs...; tqs on testnet, rqs on regtest)", height)
}

/// From step 2: every output with value pays a PQ script and there is no Sapling output (the
/// node's refusals `bad-cb-pq-only-shielded-output` and `bad-cb-pq-only-output-not-pq`). A
/// zero-value output is not checked, as the node does not check it.
pub fn check_coinbase_pq_only(cb: &Coinbase) -> Result<(), String> {
    if cb.sapling_outputs > 0 {
        return Err("the coinbase has a Sapling output, refused from PQREADY step 2 (bad-cb-pq-only-shielded-output)".into());
    }
    if let Some((n, o)) = cb.vout.iter().enumerate().find(|(_, o)| o.value > 0 && !is_pq_script(&o.script_pubkey)) {
        return Err(format!("coinbase output {} ({} zat to {}) is not post-quantum, refused from PQREADY step 2 (bad-cb-pq-only-output-not-pq)", n, o.value, hex::encode(&o.script_pubkey)));
    }
    Ok(())
}

/// The network a PQ address is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Main,
    Test,
    Regtest,
}

/// A decoded plain-YEC PQ address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqAddress {
    pub network: Network,
    /// 1 = SLH-DSA-SHA2-128s, 2 = FN-DSA-512, 3 = Bonsai.
    pub scheme: u8,
    pub key_hash: [u8; 32],
}

impl PqAddress {
    /// Its output script.
    pub fn script(&self) -> Vec<u8> {
        let mut s = Vec::with_capacity(PQ_SCRIPT_LEN);
        s.push(0x20);
        s.extend_from_slice(&self.key_hash);
        s.push(0x50 + self.scheme);
        s.push(OP_CHECKPQSIG);
        s
    }
}

/// The 3-byte versions of plain-YEC PQ addresses (D-9: the scheme shows in the third character).
const VERSIONS: [([u8; 3], Network, u8); 9] = [
    ([0x4d, 0xdd, 0x04], Network::Main, 2),
    ([0x4d, 0xde, 0x6a], Network::Main, 1),
    ([0x4f, 0x65, 0x19], Network::Test, 2),
    ([0x4f, 0x66, 0x7f], Network::Test, 1),
    ([0x4c, 0x54, 0xef], Network::Regtest, 2),
    ([0x4c, 0x56, 0x55], Network::Regtest, 1),
    ([0x4d, 0xdc, 0x8c], Network::Main, 3),
    ([0x4f, 0x64, 0xa1], Network::Test, 3),
    ([0x4c, 0x54, 0x77], Network::Regtest, 3),
];

/// Decodes a plain-YEC PQ address (`sqf`/`sqs`/`sqb`, `tqf`/`tqs`/`tqb`, `rqf`/`rqs`/`rqb`; Base58Check of a
/// 3-byte version and a 32-byte key hash, 53 characters). None for anything else, the older form
/// without a scheme letter, multisig (`sqk…`) and Yellowback (`yb…`) addresses included. A Bonsai
/// address is valid only on a network with a Bonsai height, which the node knows. yolo validates payout
/// addresses with the node (`validateaddress`, which states `pqscheme` and the script); this
/// decoder is the reference the tests check those answers and the node's vectors against.
pub fn decode_address(address: &str) -> Option<PqAddress> {
    if address.len() != 53 {
        return None;
    }
    let raw = base58_decode(address)?;
    if raw.len() != 3 + 32 + 4 {
        return None;
    }
    let (payload, check) = raw.split_at(35);
    if dsha256(payload)[..4] != *check {
        return None;
    }
    let (version, network, scheme) = VERSIONS.iter().find(|(v, _, _)| payload[..3] == v[..])?;
    debug_assert_eq!(version[..], payload[..3]);
    let mut key_hash = [0u8; 32];
    key_hash.copy_from_slice(&payload[3..]);
    Some(PqAddress { network: *network, scheme: *scheme, key_hash })
}

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == c)? as u32;
        for b in out.iter_mut().rev() {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut v = vec![0u8; zeros];
    v.extend(out);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::TxOut;

    /// The guide's example (`doc/pool-operators-pq-payouts.md`, "Address formats").
    #[test]
    fn guide_example() {
        let a = decode_address("sqs2P8rNuNEFmknw4pjAvESK43xu98ugkHSg2fsVziEHPtvnuUCai").unwrap();
        assert_eq!(a.network, Network::Main);
        assert_eq!(a.scheme, 1);
        assert_eq!(hex::encode(a.key_hash), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        assert_eq!(hex::encode(a.script()), "20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f51c2");
        assert!(is_pq_script(&a.script()));
    }

    /// Every vector of the node's `src/test/data/pq_address_vectors.json`: each valid plain-YEC
    /// address decodes to its network, scheme and key hash; a YED one, and every invalid one (the
    /// old form without a scheme letter, truncated, bad checksum, …), does not decode.
    #[test]
    fn node_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/pq_address_vectors.json")).unwrap();
        let mut yec = 0;
        for x in v["valid"].as_array().unwrap() {
            let address = x["address"].as_str().unwrap();
            let got = decode_address(address);
            if x["coin"] != "yec" {
                assert_eq!(got, None, "{} is a Yellowback address", address);
                continue;
            }
            yec += 1;
            let a = got.unwrap_or_else(|| panic!("{} does not decode", address));
            let network = match x["network"].as_str().unwrap() {
                "main" => Network::Main,
                "test" => Network::Test,
                "regtest" => Network::Regtest,
                n => panic!("network {}", n),
            };
            assert_eq!(a.network, network, "{}", address);
            assert_eq!(u64::from(a.scheme), x["scheme"].as_u64().unwrap(), "{}", address);
            assert_eq!(hex::encode(a.key_hash), x["keyhash"].as_str().unwrap(), "{}", address);
            let prefix = match (a.network, a.scheme) {
                (Network::Main, 1) => "sqs",
                (Network::Main, 2) => "sqf",
                (Network::Main, 3) => "sqb",
                (Network::Test, 1) => "tqs",
                (Network::Test, 2) => "tqf",
                (Network::Test, 3) => "tqb",
                (Network::Regtest, 1) => "rqs",
                (Network::Regtest, 2) => "rqf",
                (Network::Regtest, 3) => "rqb",
                _ => panic!("{} has scheme {}", address, a.scheme),
            };
            assert!(address.starts_with(prefix), "{} has the prefix {}", address, prefix);
            assert!(is_pq_script(&a.script()));
        }
        assert!(yec >= 12, "the vector file has plain-YEC addresses of each network and scheme");
        for x in v["invalid"].as_array().unwrap() {
            let address = x["address"].as_str().unwrap();
            assert_eq!(decode_address(address), None, "{} ({}) is invalid", address, x["reason"]);
        }
        // a transparent and a Sapling address are not PQ
        assert_eq!(decode_address("tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"), None);
        assert_eq!(decode_address("zregtestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"), None);
    }

    /// A Falcon multisig output: `0x20 <policy hash: 32> OP_2 OP_CHECKPQMULTISIG`.
    fn is_multisig_script(spk: &[u8]) -> bool {
        spk.len() == PQ_SCRIPT_LEN && spk[0] == 0x20 && spk[33..] == [0x52, 0xc3]
    }

    fn sha256_hex(b: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(b))
    }

    /// Beta7. `pq_bonsai_vectors.json` and `pq_multisig_static.json` are byte-identical copies of
    /// ycash6 `src/test/data/` at `55f5f42b8`.
    #[test]
    fn beta7_vectors() {
        let file = include_str!("../tests/vectors/pq_bonsai_vectors.json");
        assert_eq!(sha256_hex(file.as_bytes()), "3559a45209da5d471b9454fb88238586d35e7a2e8bfe4319ac4b301377b71a75");
        let v: serde_json::Value = serde_json::from_str(file).unwrap();
        assert_eq!(v["scheme"].as_u64(), Some(3));
        assert_eq!(v["spends"].as_array().unwrap().len(), 46);
        for name in ["root-first-byte", "root-last-byte", "second-counter-layer-1", "second-counter-layer-2", "digit-sum-233-layer-2"] {
            assert!(v["spends"].as_array().unwrap().iter().any(|s| s["name"] == name), "missing spend {}", name);
        }
        for k in v["keys"].as_array().unwrap() {
            for (name, network, prefix) in [("main", Network::Main, "sqb"), ("test", Network::Test, "tqb"), ("regtest", Network::Regtest, "rqb")] {
                let address = k["addresses"][name].as_str().unwrap();
                assert!(address.starts_with(prefix), "{} has the prefix {}", address, prefix);
                let a = decode_address(address).unwrap();
                assert_eq!((a.network, a.scheme, hex::encode(a.key_hash)), (network, 3, k["keyhash"].as_str().unwrap().to_string()));
                assert_eq!(hex::encode(a.script()), k["script"].as_str().unwrap());
                assert!(is_bonsai_script(&a.script()));
                assert_eq!(a.script()[33], 0x53);
                assert_eq!(a.script()[34], OP_CHECKPQSIG);
            }
        }
        for x in v["invalid_addresses"].as_array().unwrap() {
            let reason = x["reason"].as_str().unwrap();
            // another network's address, or a network without a Bonsai height: the node's answer decides
            if reason != "no-bonsai-height" && !reason.starts_with("network-") {
                assert_eq!(decode_address(x["address"].as_str().unwrap()), None, "{}", reason);
            }
        }
        let file = include_str!("../tests/vectors/pq_multisig_static.json");
        assert_eq!(sha256_hex(file.as_bytes()), "d027bf3c0f30b51b6911ba32a015c3419e153c2e0157e626e580c9cb59b211d7");
        let v: serde_json::Value = serde_json::from_str(file).unwrap();
        for p in v["policies"].as_array().unwrap() {
            assert!(is_multisig_script(&hex::decode(p["script"].as_str().unwrap()).unwrap()));
            for a in p["addresses"].as_object().unwrap().values() {
                assert_eq!(decode_address(a.as_str().unwrap()), None);
                assert!(crate::pairs::multisig_refusal(a.as_str().unwrap()).is_some());
            }
        }
    }

    #[test]
    fn bonsai_needs_the_nodes_word() {
        let info = |v: &str| serde_json::from_str::<serde_json::Value>(v).unwrap();
        let yes = r#"{"bestblockhash":"ab","pqfeatures":{"bonsai":{"height":1,"useheight":9,"nextblock":true}}}"#;
        assert_eq!(bonsai_usable(&info(yes), "AB"), Some(true));
        assert_eq!(bonsai_usable(&info(yes), "cd"), None, "about another tip");
        assert_eq!(bonsai_usable(&info(&yes.replace("bestblockhash", "x")), "ab"), None, "about no known tip");
        for no in [
            r#"{"bestblockhash":"ab","chain":"test"}"#,
            r#"{"bestblockhash":"ab","pqfeatures":{"peerminimum":0,"multisig":{"nextblock":true}}}"#,
            r#"{"bestblockhash":"ab","pqfeatures":{"bonsai":{"height":1,"useheight":9,"nextblock":false}}}"#,
            r#"{"bestblockhash":"ab","pqfeatures":{"bonsai":{"height":1,"useheight":9,"nextblock":"true"}}}"#,
        ] {
            assert_eq!(bonsai_usable(&info(no), "ab"), Some(false), "{}", no);
        }
        let why = bonsai_refusal();
        assert!(!why.contains('"') && !why.contains('\\') && !BONSAI_PAYOUT_FIX.contains('"'), "written into a JSON string as is");
    }

    #[test]
    fn fn_dsa_scripts_and_the_scheme_refusal() {
        let mut s = vec![0x20];
        s.extend_from_slice(&[7; 32]);
        s.extend_from_slice(&[0x52, OP_CHECKPQSIG]);
        assert!(is_fn_dsa_script(&s));
        s[33] = 0x51;
        assert!(is_pq_script(&s) && !is_fn_dsa_script(&s), "SLH-DSA has no height of its own");
        assert!(!is_fn_dsa_script(&s[..34]));
        let why = scheme_inactive_refusal(42);
        assert!(why.starts_with("Invalid address: ") && why.contains("block 42") && why.contains("sqs"), "{}", why);
        assert!(!why.contains('"') && !why.contains('\\'), "written into a JSON string as is");
        assert!(!PQ_PAYOUT_FIX.contains('"') && PQ_PAYOUT_FIX.contains("mining.miner_address"));
    }

    #[test]
    fn script_shapes() {
        let mut s = vec![0x20];
        s.extend([7u8; 32]);
        s.extend([0x52, 0xc2]);
        assert!(is_pq_script(&s));
        let mut bad = s.clone();
        bad[33] = 0x53;
        assert!(is_pq_script(&bad) && is_bonsai_script(&bad) && !is_fn_dsa_script(&bad));
        bad[33] = 0x54;
        assert!(!is_pq_script(&bad), "scheme 4 is not a PQ script");
        bad[33] = 0x52;
        bad[34] = 0xc3;
        assert!(!is_pq_script(&bad) && is_multisig_script(&bad), "a multisig output is not a payout");
        let mut bad = s.clone();
        bad[34] = 0xac;
        assert!(!is_pq_script(&bad));
        assert!(!is_pq_script(&s[..34]));
        let p2pkh = hex::decode("76a914000000000000000000000000000000000000000088ac").unwrap();
        assert!(!is_pq_script(&p2pkh));
    }

    #[test]
    fn steps() {
        let r = |step, s1, s2| PqCoinbase { step, step1height: s1, step2height: s2 };
        // unset step 2: never PQ only
        assert!(!r(1, 100, -1).pq_only(1_000_000));
        assert!(r(1, 100, -1).grace(100));
        assert!(!r(0, 100, -1).grace(99));
        // the step the node states, and the heights, both count
        assert!(r(2, 100, 200).pq_only(150));
        assert!(r(1, 100, 200).pq_only(200), "height >= step2height >= 0");
        assert!(!r(1, 100, 200).pq_only(199));
        assert!(r(1, 100, 200).grace(199));
        assert!(!r(2, 100, 200).grace(200));
        assert_eq!(r(1, 100, 200).step2_text(), "block 200");
        assert_eq!(r(1, 100, -1).step2_text(), "a height not yet set");
    }

    #[test]
    fn coinbase_pq_only() {
        let pq = decode_address("sqs2P8rNuNEFmknw4pjAvESK43xu98ugkHSg2fsVziEHPtvnuUCai").unwrap().script();
        let p2pkh = hex::decode("76a914000000000000000000000000000000000000000088ac").unwrap();
        let t: crate::template::BlockTemplate = serde_json::from_str(include_str!("../tests/vectors/regtest-template-105.json")).unwrap();
        let mut cb = Coinbase::parse(&hex::decode(&t.coinbasetxn.data).unwrap()).unwrap();
        cb.sapling_outputs = 0;
        cb.vout = vec![TxOut { value: 5, script_pubkey: pq.clone() }];
        assert!(check_coinbase_pq_only(&cb).is_ok());
        let bonsai: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/pq_bonsai_vectors.json")).unwrap();
        cb.vout[0].script_pubkey = hex::decode(bonsai["keys"][0]["script"].as_str().unwrap()).unwrap();
        assert!(check_coinbase_pq_only(&cb).is_ok(), "a Bonsai key-hash script is a PQ coinbase output");
        cb.vout.push(TxOut { value: 0, script_pubkey: vec![0x6a, 0x01, 0x00] });
        assert!(check_coinbase_pq_only(&cb).is_ok(), "a zero-value data output is not checked");
        cb.vout.push(TxOut { value: 1, script_pubkey: p2pkh });
        let e = check_coinbase_pq_only(&cb).unwrap_err();
        assert!(e.contains("bad-cb-pq-only-output-not-pq") && e.contains("output 2"), "{}", e);
        cb.vout.truncate(1);
        cb.sapling_outputs = 1;
        assert!(check_coinbase_pq_only(&cb).unwrap_err().contains("bad-cb-pq-only-shielded-output"));
    }
}
