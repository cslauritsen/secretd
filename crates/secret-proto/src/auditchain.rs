//! Audit hash chain: hashing, HMAC signing of remote deliveries and acks,
//! chain verification and comparison against a receiver's copy.
//!
//! Every line `secretd` writes to its audit log carries `seq` (a monotonic
//! counter) and `prev` (the hex SHA-256 of the previous line's exact bytes,
//! without the trailing newline). The first line of a fresh chain has
//! `prev` = [`GENESIS`]. Editing, removing or reordering a line breaks the
//! link to its successor. The *last* line of a file has no successor, so it
//! can only be checked against an off-box copy (the receiver's log).
//!
//! Shared by the daemon, the reference receiver and `secretctl audit-verify`.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// `prev` of the first line of a new chain.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Header carrying the HMAC of a delivery body or an ack body.
pub const SIGNATURE_HEADER: &str = "X-Secretd-Signature";

/// Domain separation for ack signatures, so a signed request body can never
/// be reflected back as a valid ack (and vice versa).
const ACK_DOMAIN: &[u8] = b"secretd-audit-ack\n";

/// Lower-case hex encoding.
pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

/// Hex SHA-256 of one log line. A trailing `\n` (and `\r`) is ignored, so the
/// hash is the same whether or not the caller kept the line terminator.
pub fn hash_line(line: &[u8]) -> String {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    hex(&Sha256::digest(line))
}

/// Position of a chain: the last line's `seq` and hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub seq: u64,
    pub hash: String,
}

impl Head {
    /// The head before the first line of a new chain.
    pub fn genesis() -> Head {
        Head {
            seq: 0,
            hash: GENESIS.to_string(),
        }
    }

    /// The head after `line`: its `seq` (0 for a legacy line without one)
    /// and its hash.
    pub fn after(line: &[u8]) -> Head {
        Head {
            seq: chain_fields(line).map(|(s, _)| s).unwrap_or(0),
            hash: hash_line(line),
        }
    }
}

/// `(seq, prev)` of a line, if it is JSON and has both fields.
pub fn chain_fields(line: &[u8]) -> Option<(u64, String)> {
    #[derive(Deserialize)]
    struct F {
        seq: Option<u64>,
        prev: Option<String>,
    }
    let f: F = serde_json::from_slice(line).ok()?;
    Some((f.seq?, f.prev?))
}

fn mac(key: &[u8]) -> Hmac<Sha256> {
    // HMAC accepts keys of any length.
    Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length")
}

/// `sha256=<hex HMAC-SHA256(key, body)>`, the value of [`SIGNATURE_HEADER`].
pub fn sign(key: &[u8], body: &[u8]) -> String {
    let mut m = mac(key);
    m.update(body);
    format!("sha256={}", hex(&m.finalize().into_bytes()))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Constant-time check of a [`sign`] header value.
pub fn verify(key: &[u8], body: &[u8], header: &str) -> bool {
    let Some(sig) = header.trim().strip_prefix("sha256=").and_then(unhex) else {
        return false;
    };
    let mut m = mac(key);
    m.update(body);
    m.verify_slice(&sig).is_ok()
}

/// Signature of an ack body (domain-separated from request signatures).
pub fn sign_ack(key: &[u8], body: &[u8]) -> String {
    let mut m = mac(key);
    m.update(ACK_DOMAIN);
    m.update(body);
    format!("sha256={}", hex(&m.finalize().into_bytes()))
}

/// Constant-time check of a [`sign_ack`] header value.
pub fn verify_ack(key: &[u8], body: &[u8], header: &str) -> bool {
    let Some(sig) = header.trim().strip_prefix("sha256=").and_then(unhex) else {
        return false;
    };
    let mut m = mac(key);
    m.update(ACK_DOMAIN);
    m.update(body);
    m.verify_slice(&sig).is_ok()
}

// ------------------------------------------------------------ wire format

/// One audit line as delivered to a remote sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireRecord {
    pub seq: u64,
    pub prev: String,
    /// [`hash_line`] of `line`.
    pub hash: String,
    /// The exact line as written locally (without newline).
    pub line: String,
}

/// Body of one POST to a remote sink. Records are consecutive in the order
/// they were chained; `declared_gaps` lists seq ranges (inclusive) that the
/// sender knows it skipped (queue overflow, delivery given up), so the
/// receiver can tell them apart from silent gaps. Both are flagged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Delivery {
    pub records: Vec<WireRecord>,
    /// The sender's local chain head when the batch was sent (may be ahead of
    /// the last record).
    pub head: Head,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_gaps: Vec<(u64, u64)>,
}

/// The receiver's signed answer: the last record it stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub seq: u64,
    pub hash: String,
}

/// One line of the receiver's own log: either a stored record or an anomaly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiverEntry {
    pub received_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    /// Set on anomaly entries (`gap`, `declared_gap`, `chain_mismatch`,
    /// `rewind`, `head_behind`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anomaly: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

// ------------------------------------------------------------ verification

/// A problem found while verifying a local log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// Line `line_no` (1-based, counted across all files) is not JSON.
    Unparseable { line_no: usize },
    /// A line without `seq`/`prev` after the chain started (inserted line).
    Unchained { line_no: usize },
    /// `seq` jumped forward: lines `expected..got` are missing.
    Gap {
        line_no: usize,
        expected: u64,
        got: u64,
    },
    /// `seq` did not increase (reordered, duplicated or restarted chain).
    Rewind {
        line_no: usize,
        previous: u64,
        got: u64,
    },
    /// `prev` does not match the hash of the line before it: that line (or
    /// this one) was altered, or a line in between removed.
    PrevMismatch { line_no: usize, seq: u64 },
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Finding::Unparseable { line_no } => write!(f, "line {line_no}: not valid JSON"),
            Finding::Unchained { line_no } => {
                write!(f, "line {line_no}: no seq/prev inside the chain (inserted line?)")
            }
            Finding::Gap {
                line_no,
                expected,
                got,
            } => write!(
                f,
                "line {line_no}: seq gap, expected {expected} got {got} ({} line(s) missing)",
                got - expected
            ),
            Finding::Rewind {
                line_no,
                previous,
                got,
            } => write!(
                f,
                "line {line_no}: seq went from {previous} to {got} (reordered, duplicated or restarted chain)"
            ),
            Finding::PrevMismatch { line_no, seq } => write!(
                f,
                "line {line_no} (seq {seq}): prev does not match the previous line's hash \
                 (previous line altered or removed)"
            ),
        }
    }
}

/// One chained line found by [`verify_log`].
#[derive(Debug, Clone)]
pub struct Chained {
    pub line_no: usize,
    pub seq: u64,
    pub hash: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub entries: Vec<Chained>,
    pub findings: Vec<Finding>,
    /// Lines before the chain started (written by an older secretd).
    pub legacy_prefix: usize,
    /// `prev` of the first chained line (GENESIS, or the hash of the last
    /// line of an earlier file that was not given).
    pub first_prev: Option<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.findings.is_empty()
    }
    pub fn head(&self) -> Option<Head> {
        self.entries.last().map(|e| Head {
            seq: e.seq,
            hash: e.hash.clone(),
        })
    }
}

/// Verify the chain over `lines` (one or more files concatenated, oldest
/// first). Empty lines are ignored.
pub fn verify_log<'a>(lines: impl IntoIterator<Item = &'a str>) -> Report {
    let mut r = Report::default();
    // Hash of the previous non-empty line, whatever it was.
    let mut prev_hash: Option<String> = None;
    let mut last_seq: Option<u64> = None;
    for (i, line) in lines.into_iter().enumerate() {
        let line_no = i + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        let hash = hash_line(line.as_bytes());
        if serde_json::from_str::<serde_json::Value>(line).is_err() {
            r.findings.push(Finding::Unparseable { line_no });
            prev_hash = Some(hash);
            continue;
        }
        match chain_fields(line.as_bytes()) {
            None => {
                if last_seq.is_none() {
                    r.legacy_prefix += 1;
                } else {
                    r.findings.push(Finding::Unchained { line_no });
                }
            }
            Some((seq, prev)) => {
                match last_seq {
                    None => {
                        r.first_prev = Some(prev.clone());
                        // With a legacy prefix the link to it is checkable.
                        if let Some(ph) = &prev_hash {
                            if *ph != prev {
                                r.findings.push(Finding::PrevMismatch { line_no, seq });
                            }
                        }
                    }
                    Some(ls) => {
                        if seq <= ls {
                            r.findings.push(Finding::Rewind {
                                line_no,
                                previous: ls,
                                got: seq,
                            });
                        } else if seq != ls + 1 {
                            r.findings.push(Finding::Gap {
                                line_no,
                                expected: ls + 1,
                                got: seq,
                            });
                        }
                        // Reported in addition to a gap: a missing line also
                        // breaks the link (prev names the missing line).
                        if prev_hash.as_deref() != Some(prev.as_str()) {
                            r.findings.push(Finding::PrevMismatch { line_no, seq });
                        }
                    }
                }
                last_seq = Some(seq);
                r.entries.push(Chained {
                    line_no,
                    seq,
                    hash: hash.clone(),
                });
            }
        }
        prev_hash = Some(hash);
    }
    r
}

/// Difference between a local log and a receiver's copy.
#[derive(Debug, Default)]
pub struct Comparison {
    /// In the receiver, absent locally, inside the local seq range: removed
    /// locally (or the local write failed).
    pub missing_locally: Vec<u64>,
    /// In the receiver but older than the first local line (rotated away).
    pub before_local_range: usize,
    /// Present locally but never reached the receiver (declared delivery gap,
    /// receiver outage, or a line forged locally).
    pub not_in_receiver: Vec<u64>,
    /// Same seq, different content.
    pub altered: Vec<u64>,
    /// Anomaly entries recorded by the receiver.
    pub receiver_anomalies: Vec<String>,
}

impl Comparison {
    pub fn ok(&self) -> bool {
        self.missing_locally.is_empty()
            && self.not_in_receiver.is_empty()
            && self.altered.is_empty()
            && self.receiver_anomalies.is_empty()
    }
}

/// Compare chained local lines with a receiver log (its JSONL text). Lines
/// of the receiver log that do not parse count as anomalies.
pub fn compare<'a>(
    local: &Report,
    receiver_lines: impl IntoIterator<Item = &'a str>,
) -> Comparison {
    use std::collections::BTreeMap;
    let mut c = Comparison::default();
    let mut remote: BTreeMap<u64, String> = BTreeMap::new();
    for (i, l) in receiver_lines.into_iter().enumerate() {
        if l.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<ReceiverEntry>(l) {
            Ok(e) => {
                if let Some(a) = e.anomaly {
                    c.receiver_anomalies.push(format!(
                        "receiver line {}: {a}{}",
                        i + 1,
                        e.detail.map(|d| format!(" ({d})")).unwrap_or_default()
                    ));
                } else if let (Some(seq), Some(line)) = (e.seq, e.line) {
                    // Hash recomputed from the stored line, not trusted from the entry.
                    remote.insert(seq, hash_line(line.as_bytes()));
                }
            }
            Err(_) => c
                .receiver_anomalies
                .push(format!("receiver line {}: not a receiver entry", i + 1)),
        }
    }
    let local_map: BTreeMap<u64, &str> = local
        .entries
        .iter()
        .map(|e| (e.seq, e.hash.as_str()))
        .collect();
    let first_local = local_map.keys().next().copied();
    for (seq, h) in &remote {
        match local_map.get(seq) {
            Some(lh) if *lh == h => {}
            Some(_) => c.altered.push(*seq),
            None => match first_local {
                Some(f) if *seq < f => c.before_local_range += 1,
                _ => c.missing_locally.push(*seq),
            },
        }
    }
    for seq in local_map.keys() {
        if !remote.contains_key(seq) {
            c.not_in_receiver.push(*seq);
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(n: u64) -> Vec<String> {
        let mut prev = GENESIS.to_string();
        let mut out = Vec::new();
        for seq in 1..=n {
            let l = format!(r#"{{"event":"e{seq}","seq":{seq},"prev":"{prev}"}}"#);
            prev = hash_line(l.as_bytes());
            out.push(l);
        }
        out
    }

    #[test]
    fn hashes_ignore_newline() {
        assert_eq!(hash_line(b"abc\n"), hash_line(b"abc"));
        assert_eq!(
            hash_line(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn intact_chain_verifies() {
        let c = chain(5);
        let r = verify_log(c.iter().map(String::as_str));
        assert!(r.ok(), "{:?}", r.findings);
        assert_eq!(r.head().unwrap().seq, 5);
        assert_eq!(r.first_prev.as_deref(), Some(GENESIS));
    }

    #[test]
    fn tampering_is_detected() {
        // Modified line: its successor's prev no longer matches.
        let mut c = chain(5);
        c[1] = c[1].replace("\"e2\"", "\"eX\"");
        let r = verify_log(c.iter().map(String::as_str));
        assert_eq!(
            r.findings,
            vec![Finding::PrevMismatch { line_no: 3, seq: 3 }]
        );

        // Removed line.
        let mut c = chain(5);
        c.remove(2);
        let r = verify_log(c.iter().map(String::as_str));
        assert!(r.findings.contains(&Finding::Gap {
            line_no: 3,
            expected: 3,
            got: 4
        }));
        assert!(r
            .findings
            .iter()
            .any(|f| matches!(f, Finding::PrevMismatch { seq: 4, .. })));

        // Reordered lines.
        let mut c = chain(5);
        c.swap(1, 2);
        let r = verify_log(c.iter().map(String::as_str));
        assert!(r
            .findings
            .iter()
            .any(|f| matches!(f, Finding::Rewind { .. })));

        // Inserted unchained line.
        let mut c = chain(3);
        c.insert(1, r#"{"event":"forged"}"#.into());
        let r = verify_log(c.iter().map(String::as_str));
        assert!(r.findings.contains(&Finding::Unchained { line_no: 2 }));
    }

    #[test]
    fn legacy_prefix_is_accepted_and_linked() {
        let legacy = r#"{"event":"old"}"#;
        let l1 = format!(
            r#"{{"event":"new","seq":1,"prev":"{}"}}"#,
            hash_line(legacy.as_bytes())
        );
        let r = verify_log([legacy, l1.as_str()]);
        assert!(r.ok(), "{:?}", r.findings);
        assert_eq!(r.legacy_prefix, 1);
    }

    #[test]
    fn signatures() {
        let k = b"key";
        let s = sign(k, b"body");
        assert!(verify(k, b"body", &s));
        assert!(!verify(k, b"body2", &s));
        assert!(!verify(b"other", b"body", &s));
        assert!(!verify(k, b"body", "sha256=zz"));
        // A request signature is not a valid ack signature, and vice versa.
        assert!(!verify_ack(k, b"body", &s));
        assert!(!verify(k, b"body", &sign_ack(k, b"body")));
        assert!(verify_ack(k, b"body", &sign_ack(k, b"body")));
    }

    fn receiver_log(lines: &[String]) -> Vec<String> {
        lines
            .iter()
            .map(|l| {
                let (seq, _) = chain_fields(l.as_bytes()).unwrap();
                serde_json::to_string(&ReceiverEntry {
                    received_at: "t".into(),
                    seq: Some(seq),
                    hash: Some(hash_line(l.as_bytes())),
                    line: Some(l.clone()),
                    anomaly: None,
                    detail: None,
                })
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn comparison() {
        let c = chain(5);
        let rl = receiver_log(&c);
        let r = verify_log(c.iter().map(String::as_str));
        assert!(compare(&r, rl.iter().map(String::as_str)).ok());

        // Last line altered locally: invisible to the chain, visible to the receiver.
        let mut t = c.clone();
        t[4] = t[4].replace("\"e5\"", "\"eX\"");
        let r = verify_log(t.iter().map(String::as_str));
        assert!(r.ok());
        let cmp = compare(&r, rl.iter().map(String::as_str));
        assert_eq!(cmp.altered, vec![5]);

        // Truncated locally.
        let r = verify_log(c[..3].iter().map(String::as_str));
        let cmp = compare(&r, rl.iter().map(String::as_str));
        assert_eq!(cmp.missing_locally, vec![4, 5]);

        // Local lines the receiver never saw.
        let r = verify_log(c.iter().map(String::as_str));
        let cmp = compare(&r, rl[..4].iter().map(String::as_str));
        assert_eq!(cmp.not_in_receiver, vec![5]);

        // Rotated: receiver has older lines than the local file.
        let r = verify_log(c[2..].iter().map(String::as_str));
        let cmp = compare(&r, rl.iter().map(String::as_str));
        assert!(cmp.ok());
        assert_eq!(cmp.before_local_range, 2);
    }
}
