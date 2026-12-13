// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! PQREADY's two-step coinbase rule against a real node (ycashd 6.25.0, `doc/pool-operators-pq-payouts.md`
//! in the node repository): `cargo test --features regtest --test regtest_pq` with `YCASHD` set to
//! a ycashd that has PQREADY (`-pqcoinbaseheight`, `-pqcoinbaseonlyheight`). Unset: skipped.
//!
//! One node, PQREADY (`50515231`) and FN-DSA-512 active from height 1, step 1 at
//! [`STEP1`] and step 2 at [`STEP2`]. yolo runs in-process on the production path (the node's own
//! `getcoinbasetemplatefor`) and the Python (48,5) stratum miner mines one block at a time:
//!
//! 1. Heights 102 to [`STEP2`] + 1: a post-quantum (FN-DSA) miner mines across step 1 and step 2,
//!    and a transparent miner mines one block before step 1 and one in the grace period. Every
//!    block is accepted; each pays its miner, and from step 2 every output with value of its
//!    coinbase is a post-quantum script (no Sapling output, no fund output).
//! 2. At step 2: a transparent and a Sapling username are refused at `mining.authorize`, with the
//!    fix in the message, and the miner exits; an SLH-DSA miner mines a block.
//! 3. At step 2, `--payout`: a pool whose fixed payout is transparent hands out no job; one whose
//!    fixed payout is post-quantum mines a block paying it.
//!
//! Environment: `YCASHD`, `STRATUM_MINER`, `PYTHON` and `YOLO_REGTEST_SCRATCH` as in
//! `tests/regtest.rs`; ports from `YOLO_REGTEST_PQ_RPC_BASE` / `YOLO_REGTEST_PQ_P2P_BASE` (default
//! 26381 / 27381).
#![cfg(feature = "regtest")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use yolo::equihash::{Equihash, EquihashArg};
use yolo::rpc::{RpcAuth, RpcClient};
use yolo::Config;

const STEP1: u64 = 105;
const STEP2: u64 = 108;

fn node_args() -> Vec<String> {
    [
        "-nuparams=5ba81b19:1", // Overwinter
        "-nuparams=76b809bb:1", // Sapling
        "-nuparams=374d694f:1", // Ycash
        "-nuparams=8e471bd6:1", // Blossom
        "-nuparams=66314da3:1", // Heartwood
        "-nuparams=19bd2d2f:1", // Canopy
        "-nuparams=50515231:1", // PQREADY
        "-pqfalcon=1",
        "-regtestshieldcoinbase",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([format!("-pqcoinbaseheight={}", STEP1), format!("-pqcoinbaseonlyheight={}", STEP2)])
    .collect()
}

fn log(msg: &str) {
    eprintln!("[regtest-pq] {}", msg);
}

struct Node {
    datadir: PathBuf,
    rpc: RpcClient,
    child: Option<Child>,
}

impl Node {
    fn start(ycashd: &Path, scratch: &Path, rpc_port: u16, p2p_port: u16) -> Node {
        let datadir = scratch.join("pq");
        let _ = std::fs::remove_dir_all(&datadir);
        std::fs::create_dir_all(datadir.join("regtest")).unwrap();
        let conf = format!("regtest=1\nserver=1\nrpcuser=u\nrpcpassword=p\nrpcport={}\nport={}\nlisten=0\ndiscover=0\nrpcallowip=127.0.0.1\nrpcthreads=8\n", rpc_port, p2p_port);
        std::fs::write(datadir.join("ycash.conf"), conf).unwrap();
        let rpc = RpcClient::new(&format!("http://127.0.0.1:{}", rpc_port), &RpcAuth { user: "u".into(), password: "p".into() });
        let stderr = std::fs::File::create(datadir.join("stderr.log")).unwrap();
        let child = Command::new(ycashd)
            .arg(format!("-datadir={}", datadir.display()))
            .args(node_args())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {}: {}", ycashd.display(), e));
        let mut node = Node { datadir, rpc, child: Some(child) };
        let deadline = Instant::now() + Duration::from_secs(150);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(250));
            if let Some(status) = node.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("the node exited at start ({}); see {}/stderr.log", status, node.datadir.display());
            }
            if node.rpc.call("getblockcount", json!([])).is_ok() {
                return node;
            }
        }
        panic!("the node never answered RPC");
    }

    fn call(&self, method: &str, params: Value) -> Value {
        self.rpc.call(method, params).unwrap_or_else(|e| panic!("{}: {}", method, e))
    }

    fn height(&self) -> u64 {
        self.call("getblockcount", json!([])).as_u64().unwrap()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = self.rpc.call("stop", json!([]));
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline && child.try_wait().ok().flatten().is_none() {
                std::thread::sleep(Duration::from_millis(200));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Pool {
    addr: std::net::SocketAddr,
    server: tokio::task::JoinHandle<()>,
    state: yolo::state::State,
}

async fn serve(node: &Node, payout: Option<String>) -> Pool {
    let config = Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        status_bind: None,
        payout,
        text: None,
        no_flags: false,
        password: None,
        equihash: EquihashArg::Fixed(Equihash::REGTEST),
        limits: yolo::Limits::default(),
        test_coinbase_source: None,
    };
    let bound = yolo::bind(node.rpc.clone(), config).await.unwrap();
    let (addr, state) = (bound.addr, bound.state());
    let server = tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while state.lock().template.is_none() {
        assert!(Instant::now() < deadline, "the poller never fetched a template");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Pool { addr, server, state }
}

/// Runs the Python miner for one block; its exit status and output.
async fn mine(python: &Path, miner: &Path, pool: std::net::SocketAddr, user: &str) -> (bool, String) {
    let child =
        Command::new(python).arg(miner).args(["--pool", &pool.to_string(), "--user", user, "--blocks", "1", "--equihash", "48,5"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let out = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap()).await.unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.success() && text.contains("accepted job"), text)
}

/// Waits until the pool's template is for `height`.
async fn wait_template(pool: &Pool, height: u64) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while pool.state.lock().template.as_ref().map(|t| u64::from(t.height)) != Some(height) {
        assert!(Instant::now() < deadline, "the pool never had a template for {}", height);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The block at `height`: its coinbase outputs (value, script hex).
fn coinbase_outputs(node: &Node, height: u64) -> (Vec<(u64, String)>, usize) {
    let block = node.call("getblock", json!([height.to_string(), 2]));
    let cb = &block["tx"][0];
    let outs = cb["vout"].as_array().unwrap().iter().map(|o| (o["valueZat"].as_u64().unwrap(), o["scriptPubKey"]["hex"].as_str().unwrap().to_string())).collect();
    (outs, cb["vShieldedOutput"].as_array().map_or(0, Vec::len))
}

/// A raw stratum client: subscribe and authorize; the authorize answer, and whether a
/// `mining.notify` arrives within `wait`.
async fn raw_authorize(pool: std::net::SocketAddr, user: &str, wait: Duration) -> (Value, bool) {
    let (rd, mut wr) = tokio::net::TcpStream::connect(pool).await.unwrap().into_split();
    let mut lines = BufReader::new(rd).lines();
    wr.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"t\",null,\"h\",\"p\"]}\n").await.unwrap();
    wr.write_all(format!("{{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"{}\",\"x\"]}}\n", user).as_bytes()).await.unwrap();
    let mut answer = Value::Null;
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, lines.next_line()).await {
            Ok(Ok(Some(l))) => {
                let v: Value = serde_json::from_str(&l).unwrap();
                if v["id"] == json!(2) {
                    answer = v;
                } else if v["method"] == "mining.notify" {
                    return (answer, true);
                }
            }
            _ => return (answer, false),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pqready_two_steps_against_a_regtest_node() {
    let Some(ycashd) = std::env::var_os("YCASHD").map(PathBuf::from) else {
        eprintln!("YCASHD unset: skipping the PQREADY regtest");
        return;
    };
    let ws = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let python = std::env::var_os("PYTHON").map(PathBuf::from).unwrap_or_else(|| ws.join(".venv/bin/python"));
    let miner = std::env::var_os("STRATUM_MINER").map(PathBuf::from).unwrap_or_else(|| ws.join("ycash-dd/contrib/yellowback/devnet/stratum-miner"));
    let scratch = std::env::var_os("YOLO_REGTEST_SCRATCH").map(PathBuf::from).unwrap_or_else(|| std::env::temp_dir().join("yolo-regtest"));
    let rpc_port: u16 = std::env::var("YOLO_REGTEST_PQ_RPC_BASE").ok().and_then(|v| v.parse().ok()).unwrap_or(26381);
    let p2p_port: u16 = std::env::var("YOLO_REGTEST_PQ_P2P_BASE").ok().and_then(|v| v.parse().ok()).unwrap_or(27381);
    for (what, p) in [("YCASHD", &ycashd), ("PYTHON", &python), ("STRATUM_MINER", &miner)] {
        assert!(p.exists(), "{} = {} does not exist", what, p.display());
    }

    let node = Node::start(&ycashd, &scratch, rpc_port, p2p_port);
    node.call("generate", json!([101]));
    let falcon = node.call("getnewaddress", json!(["pq"])).as_str().unwrap().to_string();
    let slh = node.call("getnewaddress", json!(["pqslh"])).as_str().unwrap().to_string();
    let legacy = node.call("getnewaddress", json!([])).as_str().unwrap().to_string();
    let sapling = node.call("z_getnewaddress", json!(["sapling"])).as_str().unwrap().to_string();
    assert!(falcon.starts_with("rqf") && slh.starts_with("rqs"), "{} {}", falcon, slh);
    let script = |a: &str| node.call("validateaddress", json!([a]))["scriptPubKey"].as_str().unwrap().to_string();
    let (falcon_spk, slh_spk, legacy_spk) = (script(&falcon), script(&slh), script(&legacy));
    assert_eq!(hex::encode(yolo::pq::decode_address(&falcon).unwrap().script()), falcon_spk, "the local decoder agrees with validateaddress");
    let t = node.call("getblocktemplate", json!([]));
    assert_eq!(t["pqcoinbase"], json!({ "step": 0, "step1height": STEP1, "step2height": STEP2 }));

    // 1. across step 1 and step 2, one block at a time
    let pool = serve(&node, None).await;
    let pq_only = |h: u64| h >= STEP2;
    for height in 102..=STEP2 + 1 {
        wait_template(&pool, height).await;
        let t = pool.state.lock().template.clone().unwrap();
        assert_eq!(t.pq_only(), pq_only(height), "height {}", height);
        assert_eq!(t.pq_grace(), (STEP1..STEP2).contains(&height), "height {}", height);
        let (user, spk) = if height == 104 || height == STEP1 + 1 { (&legacy, &legacy_spk) } else { (&falcon, &falcon_spk) };
        let (ok, out) = mine(&python, &miner, pool.addr, user).await;
        assert!(ok, "block {} for {}: the miner failed:\n{}", height, user, out);
        let deadline = Instant::now() + Duration::from_secs(30);
        while node.height() < height {
            assert!(Instant::now() < deadline, "block {} never reached the node", height);
            std::thread::sleep(Duration::from_millis(100));
        }
        let (outs, shielded) = coinbase_outputs(&node, height);
        assert_eq!(outs.first().map(|o| &o.1), Some(spk), "block {} pays {} at vout[0]", height, user);
        if pq_only(height) {
            assert_eq!(shielded, 0);
            assert!(outs.iter().all(|(v, s)| *v == 0 || yolo::pq::is_pq_script(&hex::decode(s).unwrap())), "block {}: every output with value is post-quantum: {:?}", height, outs);
        }
        log(&format!("block {} (step {}) mined to {} ({} outputs)", height, t.pqcoinbase.map(|r| r.step).unwrap_or(-1), user, outs.len()));
    }

    // 2. step 2: legacy and Sapling usernames refused with the fix; SLH-DSA mines
    let height = STEP2 + 2;
    wait_template(&pool, height).await;
    for user in [legacy.clone(), format!("{}.rig-1", sapling)] {
        let (ok, out) = mine(&python, &miner, pool.addr, &user).await;
        assert!(!ok && out.contains("authorize refused") && out.contains("PQREADY step 2") && out.contains("getnewaddress pq"), "{}: refused at authorize:\n{}", user, out);
        log(&format!("{} refused at step 2", &user[..12]));
    }
    let (ok, out) = mine(&python, &miner, pool.addr, &slh).await;
    assert!(ok, "the SLH-DSA miner at step 2:\n{}", out);
    let deadline = Instant::now() + Duration::from_secs(30);
    while node.height() < height {
        assert!(Instant::now() < deadline, "block {} never reached the node", height);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(coinbase_outputs(&node, height).0[0].1, slh_spk);
    pool.server.abort();

    // 3. --payout at step 2: transparent hands out no job; post-quantum mines
    let fixed_legacy = serve(&node, Some(legacy.clone())).await;
    let (answer, notified) = raw_authorize(fixed_legacy.addr, "worker1", Duration::from_secs(5)).await;
    assert_eq!(answer["result"], json!(true), "the username is a worker name under --payout");
    assert!(!notified, "no job pays a transparent --payout at step 2");
    fixed_legacy.server.abort();
    let fixed_pq = serve(&node, Some(falcon.clone())).await;
    let (ok, out) = mine(&python, &miner, fixed_pq.addr, "worker2").await;
    assert!(ok, "a post-quantum --payout at step 2:\n{}", out);
    let deadline = Instant::now() + Duration::from_secs(30);
    while node.height() < height + 1 {
        assert!(Instant::now() < deadline, "block {} never reached the node", height + 1);
        std::thread::sleep(Duration::from_millis(100));
    }
    let (outs, _) = coinbase_outputs(&node, height + 1);
    assert_eq!(outs[0].1, falcon_spk);
    assert!(outs.iter().all(|(v, s)| *v == 0 || yolo::pq::is_pq_script(&hex::decode(s).unwrap())));
    fixed_pq.server.abort();
    log(&format!("done at height {}", node.height()));
}
