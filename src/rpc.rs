// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! JSON-RPC 1.0 over HTTP to `ycashd`. The Perl shells out to `ycash-cli` (`stratumsolo:294`);
//! this talks to the node directly. The methods used: `getblockchaininfo`, `getblocktemplate`,
//! `submitblock`, `validateaddress`, `z_validateaddress` (a Sapling username) and
//! `getcoinbasetemplatefor` (the coinbase of a paired job, `docs/plans/beta3/getcoinbasetemplatefor.md`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct RpcAuth {
    pub user: String,
    pub password: String,
}

#[derive(Debug, Clone, Default)]
pub struct ConfFile {
    pub rpcuser: Option<String>,
    pub rpcpassword: Option<String>,
    pub rpcport: Option<u16>,
    /// `rpcconnect=`: where a client connects. `rpcbind=` is a listen address (often
    /// `0.0.0.0`) and is deliberately not read (audit H-9).
    pub rpcconnect: Option<String>,
    pub regtest: bool,
    pub testnet: bool,
    /// `testnetprofile=`: which of the three testnets (fast, slow, legacy) a `testnet=1` node runs.
    pub testnetprofile: Option<String>,
    pub datadir: Option<PathBuf>,
}

impl ConfFile {
    /// `key=value` lines; `#` comments; `[section]` headers are ignored (there are none in a
    /// Ycash conf, but a stray one must not be read as a key).
    pub fn parse(text: &str) -> ConfFile {
        let mut c = ConfFile::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "rpcuser" => c.rpcuser = Some(v.to_string()),
                "rpcpassword" => c.rpcpassword = Some(v.to_string()),
                "rpcport" => c.rpcport = v.parse().ok(),
                "rpcconnect" => c.rpcconnect = Some(v.to_string()),
                "regtest" => c.regtest = v == "1",
                "testnet" => c.testnet = v == "1",
                "testnetprofile" => c.testnetprofile = Some(v.to_string()),
                "datadir" => c.datadir = Some(PathBuf::from(v)),
                _ => {}
            }
        }
        c
    }

    pub fn load(path: &Path) -> Result<ConfFile, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        Ok(ConfFile::parse(&text))
    }

    /// Default RPC port for the network the conf selects, ycashd's (chainparamsbase.cpp): mainnet
    /// 8832, regtest 18832 (shared with the fast testnet; 18232 is Zcash's), the testnets fast 18832,
    /// slow 18932, legacy 19032.
    pub fn default_rpc_port(&self) -> u16 {
        if self.regtest {
            18832
        } else if self.testnet {
            match self.testnetprofile.as_deref() {
                Some("slow") => 18932,
                Some("legacy") => 19032,
                _ => 18832,
            }
        } else {
            8832
        }
    }

    /// The node's per-network subdirectory of `datadir` (none on mainnet). A testnet node needs
    /// `testnetprofile=` (the node itself refuses to start without one).
    pub fn network_subdir(&self) -> Result<Option<&'static str>, String> {
        if self.regtest {
            return Ok(Some("regtest"));
        }
        if !self.testnet {
            return Ok(None);
        }
        match self.testnetprofile.as_deref() {
            Some("fast") => Ok(Some("testnet-yb-fast")),
            Some("slow") => Ok(Some("testnet-yb-slow")),
            Some("legacy") => Ok(Some("testnet-legacy")),
            Some(p) => Err(format!("unknown testnetprofile={} (fast, slow or legacy)", p)),
            None => Err("testnet=1 without testnetprofile= (fast, slow or legacy)".to_string()),
        }
    }

    pub fn url(&self) -> String {
        let host = self.rpcconnect.clone().unwrap_or_else(|| "127.0.0.1".into());
        format!("http://{}:{}", host, self.rpcport.unwrap_or_else(|| self.default_rpc_port()))
    }
}

/// `.cookie` file: `__cookie__:<token>`.
pub fn read_cookie(path: &Path) -> Result<RpcAuth, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let text = text.trim();
    let (user, password) = text.split_once(':').ok_or_else(|| format!("{}: not a user:password cookie", path.display()))?;
    Ok(RpcAuth { user: user.to_string(), password: password.to_string() })
}

#[derive(Debug)]
pub enum RpcError {
    /// Transport or HTTP failure: the node is down or unreachable.
    Transport(String),
    /// The node answered with a JSON-RPC error object.
    Node { code: i64, message: String },
    /// The body was not what a JSON-RPC response looks like.
    Protocol(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Transport(s) => write!(f, "rpc transport: {}", s),
            RpcError::Node { code, message } => write!(f, "rpc error {}: {}", code, message),
            RpcError::Protocol(s) => write!(f, "rpc protocol: {}", s),
        }
    }
}

impl std::error::Error for RpcError {}

#[derive(Clone)]
pub struct RpcClient {
    url: String,
    authorization: String,
    agent: ureq::Agent,
}

impl std::fmt::Debug for RpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcClient").field("url", &self.url).finish()
    }
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

impl RpcClient {
    pub fn new(url: &str, auth: &RpcAuth) -> RpcClient {
        let config = ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(Duration::from_secs(30))).build();
        RpcClient { url: url.trim_end_matches('/').to_string(), authorization: format!("Basic {}", base64(format!("{}:{}", auth.user, auth.password).as_bytes())), agent: config.new_agent() }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body = json!({ "jsonrpc": "1.0", "id": "yolo", "method": method, "params": params });
        let response =
            self.agent.post(&self.url).header("Authorization", &self.authorization).header("Content-Type", "application/json").send_json(&body).map_err(|e| RpcError::Transport(e.to_string()))?;
        let status = response.status().as_u16();
        let text = response.into_body().read_to_string().map_err(|e| RpcError::Transport(e.to_string()))?;
        parse_response(status, &text)
    }

    pub fn getblockchaininfo(&self) -> Result<Value, RpcError> {
        self.call("getblockchaininfo", json!([]))
    }

    pub fn getblocktemplate(&self) -> Result<Value, RpcError> {
        self.call("getblocktemplate", json!([]))
    }

    /// `submitblock`: `Ok(None)` when the node accepted (JSON `null`), `Ok(Some(verdict))` for a
    /// rejection string such as `inconclusive`, `invalid-solution`, `high-hash`, `duplicate`.
    pub fn submitblock(&self, block_hex: &str) -> Result<Option<String>, RpcError> {
        match self.call("submitblock", json!([block_hex]))? {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s)),
            other => Ok(Some(other.to_string())),
        }
    }

    pub fn validateaddress(&self, address: &str) -> Result<ValidateAddress, RpcError> {
        let v = self.call("validateaddress", json!([address]))?;
        serde_json::from_value(v).map_err(|e| RpcError::Protocol(e.to_string()))
    }

    pub fn z_validateaddress(&self, address: &str) -> Result<ZValidateAddress, RpcError> {
        let v = self.call("z_validateaddress", json!([address]))?;
        serde_json::from_value(v).map_err(|e| RpcError::Protocol(e.to_string()))
    }

    /// Whether the node serves `getcoinbasetemplatefor`: called without arguments, a node that
    /// has it answers with its usage error, one that has not with "Method not found".
    pub fn has_coinbase_call(&self) -> Result<bool, RpcError> {
        match self.call("getcoinbasetemplatefor", json!([])) {
            Err(RpcError::Node { code: RPC_METHOD_NOT_FOUND, .. }) => Ok(false),
            Err(RpcError::Node { .. }) | Ok(_) => Ok(true),
            Err(e) => Err(e),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidateAddress {
    pub isvalid: bool,
    #[serde(rename = "scriptPubKey")]
    pub script_pubkey: Option<String>,
    pub ismine: Option<bool>,
    /// Present for a post-quantum address only (1 = SLH-DSA-SHA2-128s, 2 = FN-DSA-512,
    /// 3 = Bonsai).
    pub pqscheme: Option<i64>,
}

/// `z_validateaddress`, as far as yolo reads it: whether the address is valid and its kind.
/// ycash6 names the kind `address_type` (and `type` while that deprecation is allowed); ycash-dd
/// names it `type`.
#[derive(Debug, Clone, Deserialize)]
pub struct ZValidateAddress {
    pub isvalid: bool,
    pub address_type: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
}

impl ZValidateAddress {
    pub fn address_type(&self) -> Option<&str> {
        self.address_type.as_deref().or(self.kind.as_deref())
    }
}

/// One answer of `getcoinbasetemplatefor` (design note §3.2, frozen interface §8.4). Amounts in
/// zatoshi. Unknown keys are ignored (`defaultroots` may appear later).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CoinbaseFor {
    pub data: String,
    pub hash: String,
    pub height: u32,
    pub previousblockhash: String,
    pub addresstype: String,
    pub subsidy: u64,
    pub fund: u64,
    /// Why the fund output is there: `mandated`, `optional` (the node's `-ydf` past the mandate)
    /// or `none` (no fund output, `fund` is 0).
    pub fundrule: String,
    pub fees: u64,
    pub amount: u64,
    /// Yugen (K-1, spec rule CB-3): of `amount`, the miner's Yugen fee income, its own output to
    /// the miner's script just before the record run (0: no such output). Absent before K-1.
    #[serde(default)]
    pub yugenincome: u64,
    /// The total of the record run, the coinbase's last outputs (the provers' pay).
    #[serde(default)]
    pub yugenrun: u64,
    /// The Yugen fees no coinbase output may claim (the canary reserve's, §13.3.5).
    #[serde(default)]
    pub yugenwithheld: u64,
    pub txcount: usize,
    pub flags: String,
    pub sigops: u32,
}

/// Where paired coinbases come from: the node (`RpcClient`) in production, a stub in tests.
pub trait CoinbaseSource: Send + Sync {
    fn coinbase_for(&self, address: &str, previousblockhash: &str, txids: &[String]) -> Result<CoinbaseFor, RpcError>;

    /// Whether the call exists, asked again while a "Method not found" answer has switched paired
    /// jobs off. A source that always serves it (a test fixture) need not say.
    fn has_call(&self) -> Result<bool, RpcError> {
        Ok(true)
    }
}

impl std::fmt::Debug for dyn CoinbaseSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CoinbaseSource")
    }
}

/// JSON-RPC "Method not found".
pub const RPC_METHOD_NOT_FOUND: i64 = -32601;

impl CoinbaseSource for RpcClient {
    fn coinbase_for(&self, address: &str, previousblockhash: &str, txids: &[String]) -> Result<CoinbaseFor, RpcError> {
        let v = self.call("getcoinbasetemplatefor", json!([address, {"previousblockhash": previousblockhash, "txids": txids}]))?;
        serde_json::from_value(v).map_err(|e| RpcError::Protocol(format!("getcoinbasetemplatefor: {}", e)))
    }

    fn has_call(&self) -> Result<bool, RpcError> {
        self.has_coinbase_call()
    }
}

impl RpcError {
    /// The node's error code, for a JSON-RPC error object.
    pub fn code(&self) -> Option<i64> {
        match self {
            RpcError::Node { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// A `template-stale` refusal of `getcoinbasetemplatefor` (note §7 rows 10, 11): the caller's
    /// template is void and a fresh one is needed.
    pub fn is_template_stale(&self) -> bool {
        matches!(self, RpcError::Node { code: -1, message } if message.starts_with("template-stale"))
    }

    /// `getcoinbasetemplatefor`'s refusal of a post-quantum address whose signature scheme the
    /// network does not admit at the height (ycashd and koganyd alike: "Address type cannot
    /// receive a coinbase at height N: pq (the address's signature scheme is not active at that
    /// height)"). From PQREADY step 1 consensus refuses such a coinbase output
    /// (`bad-cb-pq-scheme-inactive`).
    pub fn is_scheme_inactive(&self) -> bool {
        matches!(self, RpcError::Node { message, .. } if message.contains("signature scheme is not active"))
    }

    /// What this refusal of `getcoinbasetemplatefor` for an FN-DSA-512 address settles: the
    /// scheme refusal, or another settled answer (the node refuses every post-quantum address at
    /// the height, PQREADY not active yet: "Address type cannot receive a coinbase at height N:
    /// pq", the same text on ycashd and koganyd; or the node does not serve the call). None for a
    /// transient one (a timeout, "Ycash is downloading blocks", `yellowback-unhealthy`,
    /// `template-stale`, a reset connection): it settles nothing and is never remembered.
    pub fn scheme_verdict(&self) -> Option<SchemeVerdict> {
        if self.is_scheme_inactive() {
            return Some(SchemeVerdict::Inactive);
        }
        let settled = self.code() == Some(RPC_METHOD_NOT_FOUND) || matches!(self, RpcError::Node { message, .. } if message.starts_with("Address type cannot receive a coinbase"));
        settled.then_some(SchemeVerdict::Other)
    }
}

/// What a `getcoinbasetemplatefor` answer for an FN-DSA-512 payout address says about its
/// signature scheme at the height asked ([`RpcError::scheme_verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeVerdict {
    /// The node built a coinbase paying it: the scheme is admitted.
    Active,
    /// The node refused the scheme ([`RpcError::is_scheme_inactive`]).
    Inactive,
    /// A settled answer that says nothing about the scheme (PQREADY not active, or no such
    /// call): yolo does not guess and goes on as before.
    Other,
}

fn parse_response(status: u16, text: &str) -> Result<Value, RpcError> {
    let v: Value = serde_json::from_str(text).map_err(|e| {
        if status == 401 {
            RpcError::Transport("401 unauthorized: check rpcuser/rpcpassword or the cookie".into())
        } else {
            RpcError::Protocol(format!("HTTP {}: not JSON ({}): {}", status, e, text.chars().take(120).collect::<String>()))
        }
    })?;
    if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
        return Err(RpcError::Node { code: err.get("code").and_then(Value::as_i64).unwrap_or(0), message: err.get("message").and_then(Value::as_str).unwrap_or("").to_string() });
    }
    v.get("result").cloned().ok_or_else(|| RpcError::Protocol(format!("HTTP {}: no result field", status)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conf_parsing() {
        let c = ConfFile::parse("# comment\nregtest=1\nrpcuser=u # trailing\nrpcpassword=p=q\nrpcport=18700\n[x]\nfoo=bar\n");
        assert_eq!(c.rpcuser.as_deref(), Some("u"));
        assert_eq!(c.rpcpassword.as_deref(), Some("p=q"));
        assert_eq!(c.rpcport, Some(18700));
        assert!(c.regtest);
        assert_eq!(c.url(), "http://127.0.0.1:18700");
        let c = ConfFile::parse("testnet=1\n");
        assert_eq!(c.url(), "http://127.0.0.1:18832");
        assert_eq!(ConfFile::parse("").url(), "http://127.0.0.1:8832");
        assert_eq!(ConfFile::parse("regtest=1").url(), "http://127.0.0.1:18832");
        assert_eq!(ConfFile::parse("testnet=1\ntestnetprofile=slow\n").url(), "http://127.0.0.1:18932");
        assert_eq!(ConfFile::parse("testnet=1\ntestnetprofile=legacy\n").url(), "http://127.0.0.1:19032");
        assert_eq!(ConfFile::parse("testnet=1\ntestnetprofile=fast\n").network_subdir(), Ok(Some("testnet-yb-fast")));
        assert_eq!(ConfFile::parse("testnet=1\ntestnetprofile=legacy\n").network_subdir(), Ok(Some("testnet-legacy")));
        assert!(ConfFile::parse("testnet=1\n").network_subdir().is_err());
        assert!(ConfFile::parse("testnet=1\ntestnetprofile=x\n").network_subdir().is_err());
        assert_eq!(ConfFile::parse("").network_subdir(), Ok(None));
        // rpcbind is a listen address, never a connect host; rpcconnect is
        assert_eq!(ConfFile::parse("rpcbind=0.0.0.0\n").url(), "http://127.0.0.1:8832");
        assert_eq!(ConfFile::parse("rpcbind=0.0.0.0\nrpcconnect=10.0.0.5\n").url(), "http://10.0.0.5:8832");
    }

    #[test]
    fn regtest_default_port_is_ycashd() {
        // ycashd's regtest RPC port is 18832 (CBaseRegTestParams), as on the fast testnet; 18232 is
        // zcashd's, and a yolo with no rpcport= on Ycash regtest reached nothing there.
        let c = ConfFile::parse("regtest=1\n");
        assert_eq!(c.default_rpc_port(), 18832);
        assert_eq!(c.default_rpc_port(), ConfFile::parse("testnet=1\ntestnetprofile=fast\n").default_rpc_port());
        assert_eq!(ConfFile::parse("regtest=1\nrpcport=18700\n").url(), "http://127.0.0.1:18700");
    }

    #[test]
    fn base64_basic_auth() {
        assert_eq!(base64(b"u:p"), "dTpw");
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"abc"), "YWJj");
    }

    #[test]
    fn response_parsing() {
        assert_eq!(parse_response(200, r#"{"result":null,"error":null,"id":"yolo"}"#).unwrap(), Value::Null);
        assert_eq!(parse_response(200, r#"{"result":"inconclusive","error":null}"#).unwrap(), json!("inconclusive"));
        match parse_response(500, r#"{"result":null,"error":{"code":-22,"message":"Block decode failed"}}"#) {
            Err(RpcError::Node { code, message }) => {
                assert_eq!(code, -22);
                assert_eq!(message, "Block decode failed");
            }
            other => panic!("{:?}", other),
        }
        assert!(matches!(parse_response(401, ""), Err(RpcError::Transport(_))));
        let stale = parse_response(500, r#"{"result":null,"error":{"code":-1,"message":"template-stale: previousblockhash is not the tip"}}"#).unwrap_err();
        assert!(stale.is_template_stale());
        let other = parse_response(500, r#"{"result":null,"error":{"code":-1,"message":"coinbase-does-not-fit: block size 2000100 exceeds 2000000"}}"#).unwrap_err();
        assert!(!other.is_template_stale());
        assert_eq!(other.code(), Some(-1));
        // PQREADY: the scheme refusal, not the refusal of every PQ address before PQREADY
        let scheme = parse_response(
            500,
            r#"{"result":null,"error":{"code":-5,"message":"Address type cannot receive a coinbase at height 7: pq (the address's signature scheme is not active at that height)"}}"#,
        )
        .unwrap_err();
        assert!(scheme.is_scheme_inactive() && !scheme.is_template_stale());
        let before = parse_response(500, r#"{"result":null,"error":{"code":-5,"message":"Address type cannot receive a coinbase at height 7: pq"}}"#).unwrap_err();
        assert!(!before.is_scheme_inactive() && !other.is_scheme_inactive());
        assert_eq!(scheme.scheme_verdict(), Some(SchemeVerdict::Inactive));
        assert_eq!(before.scheme_verdict(), Some(SchemeVerdict::Other), "the pre-PQREADY answer is settled");
        let no_call = parse_response(500, r#"{"result":null,"error":{"code":-32601,"message":"Method not found"}}"#).unwrap_err();
        assert_eq!(no_call.scheme_verdict(), Some(SchemeVerdict::Other));
        for transient in [
            r#"{"result":null,"error":{"code":-10,"message":"Ycash is downloading blocks..."}}"#,
            r#"{"result":null,"error":{"code":-26,"message":"yellowback-unhealthy: x; restart with -reindex-yellowback"}}"#,
            r#"{"result":null,"error":{"code":-1,"message":"template-stale: previousblockhash is not the tip"}}"#,
        ] {
            assert_eq!(parse_response(500, transient).unwrap_err().scheme_verdict(), None, "{}", transient);
        }
        assert_eq!(RpcError::Transport("timed out".into()).scheme_verdict(), None);
        assert!(matches!(parse_response(200, "<html>"), Err(RpcError::Protocol(_))));
    }
}
