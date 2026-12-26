// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Each Bonsai spend's expected `result` against what yolo can decide: payout address and
//! script form, and whether a coinbase may pay that script. yolo verifies no Bonsai signature.

use serde_json::Value;
use yolo::pq::{check_coinbase_pq_only, decode_address, is_bonsai_script, is_fn_dsa_script, is_pq_script, Network};
use yolo::tx::{Coinbase, TxOut};

const VECTORS: &str = include_str!("vectors/pq_bonsai_vectors.json");

/// A one-output coinbase paying `spk`, for [`check_coinbase_pq_only`].
fn coinbase_paying(spk: &[u8]) -> Coinbase {
    Coinbase {
        header: 4,
        version_group_id: 0,
        script_sig: vec![0x00, 0x00],
        sequence: 0xffff_ffff,
        vout: vec![TxOut { value: 1, script_pubkey: spk.to_vec() }],
        lock_time: 0,
        expiry_height: 0,
        value_balance: 0,
        shielded: vec![0, 0, 0],
        sapling_outputs: 0,
    }
}

fn spent_script(spend: &Value) -> Vec<u8> {
    let n_in = spend["nIn"].as_u64().unwrap() as usize;
    hex::decode(spend["spent"][n_in]["script"].as_str().unwrap()).unwrap()
}

/// The node's Bonsai spends: every `result` is read and compared with yolo's payout checks
/// where those checks can speak, and marked unjudgeable where they cannot.
#[test]
fn bonsai_spend_results() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let spends = v["spends"].as_array().unwrap();
    assert_eq!(spends.len(), 46);

    let keys = v["keys"].as_array().unwrap();
    let mut judged = 0usize;
    let mut unjudged = 0usize;
    let mut successes = 0usize;

    for s in spends {
        let name = s["name"].as_str().unwrap();
        let result = s["result"].as_str().unwrap_or_else(|| panic!("{name} has no result"));
        let ok = result.is_empty();
        if ok {
            successes += 1;
        }
        let spent = spent_script(s);
        let bonsai_payout = is_bonsai_script(&spent);
        let pq_payout = is_pq_script(&spent);
        let cb = check_coinbase_pq_only(&coinbase_paying(&spent));

        if let Some(k) = keys.iter().find(|k| k["script"].as_str() == Some(&hex::encode(&spent))) {
            for (net_name, network, prefix) in [("main", Network::Main, "sqb"), ("test", Network::Test, "tqb"), ("regtest", Network::Regtest, "rqb")] {
                let address = k["addresses"][net_name].as_str().unwrap();
                assert!(address.starts_with(prefix), "{name}: {address}");
                let a = decode_address(address).unwrap_or_else(|| panic!("{name}: {address} does not decode"));
                assert_eq!((a.network, a.scheme, a.script()), (network, 3, spent.clone()), "{name}: {address}");
            }
        }

        match name {
            // Spent script is not a Bonsai payout form, and the node refused the spend.
            "scheme-4" => {
                assert!(!ok, "{name}: node result {result:?}");
                assert_eq!(result, "OP_CHECKPQSIG scheme unknown or not active");
                assert!(!pq_payout && !bonsai_payout, "{name}: scheme 4 is not a PQ payout script");
                assert!(cb.is_err(), "{name}: coinbase PQ-only refuses scheme 4");
                judged += 1;
            }
            "scheme-1-output" => {
                assert!(!ok, "{name}: node result {result:?}");
                assert_eq!(result, "OP_CHECKPQSIG key, key hash or signature of the wrong size");
                assert!(pq_payout && !bonsai_payout, "{name}: SLH-DSA output is PQ, not Bonsai");
                assert!(cb.is_ok(), "{name}: an SLH-DSA script is a PQ coinbase output");
                judged += 1;
            }
            "scheme-2-output" => {
                assert!(!ok, "{name}: node result {result:?}");
                assert_eq!(result, "OP_CHECKPQSIG key or signature chunking not canonical");
                assert!(is_fn_dsa_script(&spent) && !bonsai_payout, "{name}: FN-DSA-512 output is not Bonsai");
                judged += 1;
            }
            "two-checks" => {
                assert!(!ok, "{name}: node result {result:?}");
                assert_eq!(result, "More than one OP_CHECKPQSIG in a script evaluation");
                assert!(!pq_payout && !bonsai_payout, "{name}: two CHECKPQSIG ops are not a payout script");
                assert!(cb.is_err(), "{name}: coinbase PQ-only refuses a non-PQ script");
                judged += 1;
            }
            "scheme-not-minimal-minimaldata" => {
                assert!(!ok, "{name}: node result {result:?}");
                assert_eq!(result, "Data push larger than necessary");
                assert!(!pq_payout && !bonsai_payout, "{name}: yolo pays only the 35-byte PQ form");
                assert!(cb.is_err(), "{name}: coinbase PQ-only refuses a 36-byte script");
                judged += 1;
            }
            // Node succeeded; yolo still refuses the spent script as a Bonsai payout.
            "scheme-not-minimal" => {
                assert!(ok, "{name}: node result {result:?}");
                assert!(!pq_payout && !bonsai_payout, "{name}: yolo pays only the 35-byte PQ form");
                // yolo verifies no Bonsai signature and does not apply MINIMALDATA: this spend's result is the node's alone.
                unjudged += 1;
            }
            "not-executed" => {
                assert!(ok, "{name}: node result {result:?}");
                assert!(s["scriptSig"].as_str().unwrap().is_empty(), "{name}: empty scriptSig");
                assert!(!pq_payout && !bonsai_payout, "{name}: the IF script is not a Bonsai payout");
                // yolo verifies no Bonsai signature and does not evaluate script branches: this spend's result is the node's alone.
                unjudged += 1;
            }
            // Canonical Bonsai payout form: yolo can accept the output and cannot decide the spend.
            _ => {
                assert!(bonsai_payout && pq_payout, "{name}: spent script is a Bonsai payout form");
                assert!(cb.is_ok(), "{name}: a Bonsai key-hash script is a PQ coinbase output");
                assert_eq!(spent[33], 0x53);
                if ok {
                    // Payout form matches a successful Bonsai spend; yolo still does not verify the signature.
                } else {
                    assert!(!result.is_empty(), "{name}");
                }
                // yolo verifies no Bonsai signature: this spend's result is the node's alone.
                unjudged += 1;
            }
        }
    }

    assert_eq!(successes, 16, "sixteen spends succeed on the node");
    assert_eq!(judged, 5, "five spends yolo can refuse from the spent-script form");
    assert_eq!(unjudged, 41, "forty-one spends yolo cannot decide without a Bonsai verifier");
    assert_eq!(judged + unjudged, 46);
}
