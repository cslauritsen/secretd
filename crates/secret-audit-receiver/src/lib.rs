//! Reference receiver for secretd's remote audit sink.
//!
//! It verifies the HMAC of each delivery, checks every record's hash and its
//! link to the previous record (`seq` continuity and `prev`), appends what it
//! received to its own append-only JSONL file (fsynced before the ack), and
//! answers with a signed ack naming the last stored `seq` and hash.
//!
//! Anomalies (a seq gap, a declared gap, a chain mismatch, a rewind, a head
//! that is behind what was delivered) never stop a record from being stored:
//! they are written to the log as separate entries and returned to the caller
//! (the binary logs them, runs an alert hook and optionally exits).
//!
//! The HMAC key also lives on the secretd host, so an attacker with root
//! there can forge deliveries and verify acks. What they cannot do is make
//! *this* log agree with an edited local log after the fact: lines already
//! stored here stay here, and anything sent later has to continue from the
//! seq and hash this receiver already holds, or show up as a gap or chain
//! break. That is what makes tampering detectable.

use secret_proto::auditchain::{
    self, chain_fields, hash_line, Ack, Delivery, Head, ReceiverEntry, GENESIS,
};
use std::io::{BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

/// Largest delivery body accepted.
pub const MAX_BODY: usize = 8 * 1024 * 1024;

/// A finding the operator must look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anomaly {
    /// `gap`, `declared_gap`, `chain_mismatch`, `rewind`, `head_behind`.
    pub kind: &'static str,
    pub detail: String,
}

/// Why a delivery was rejected (nothing stored, no ack).
#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    /// Missing or wrong signature (HTTP 401).
    BadSignature,
    /// Not a valid delivery, or a record whose hash/fields do not match its
    /// line (HTTP 400).
    Malformed(String),
    /// The log could not be written (HTTP 500).
    Storage(String),
}

pub struct Receiver {
    key: Zeroizing<String>,
    state: Mutex<State>,
}

struct State {
    file: std::fs::File,
    last: Option<Head>,
}

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "unknown".into())
}

fn anomaly_entry(a: &Anomaly) -> ReceiverEntry {
    ReceiverEntry {
        received_at: now(),
        seq: None,
        hash: None,
        line: None,
        anomaly: Some(a.kind.to_string()),
        detail: Some(a.detail.clone()),
    }
}

impl Receiver {
    /// Open (creating, mode 0640) the receiver log and recover the last
    /// stored record.
    pub fn open(log: &Path, key: Zeroizing<String>) -> std::io::Result<Receiver> {
        let mut last = None;
        if let Ok(f) = std::fs::File::open(log) {
            for l in std::io::BufReader::new(f).lines() {
                let l = l?;
                if let Ok(e) = serde_json::from_str::<ReceiverEntry>(&l) {
                    if let (Some(seq), Some(line)) = (e.seq, e.line) {
                        last = Some(Head {
                            seq,
                            hash: hash_line(line.as_bytes()),
                        });
                    }
                }
            }
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .custom_flags(libc::O_NOFOLLOW)
            .open(log)?;
        Ok(Receiver {
            key,
            state: Mutex::new(State { file, last }),
        })
    }

    /// The last stored record.
    pub fn last(&self) -> Option<Head> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last
            .clone()
    }

    /// Verify, store and acknowledge one delivery. Returns the ack body, its
    /// signature header value, and any anomalies found.
    pub fn ingest(
        &self,
        body: &[u8],
        signature: Option<&str>,
    ) -> Result<(Vec<u8>, String, Vec<Anomaly>), Reject> {
        let sig = signature.ok_or(Reject::BadSignature)?;
        if !auditchain::verify(self.key.as_bytes(), body, sig) {
            return Err(Reject::BadSignature);
        }
        let d: Delivery = serde_json::from_slice(body)
            .map_err(|e| Reject::Malformed(format!("not a delivery: {e}")))?;
        if d.records.is_empty() {
            return Err(Reject::Malformed("empty delivery".into()));
        }
        for r in &d.records {
            if hash_line(r.line.as_bytes()) != r.hash {
                return Err(Reject::Malformed(format!(
                    "seq {}: hash does not match line",
                    r.seq
                )));
            }
            match chain_fields(r.line.as_bytes()) {
                Some((s, p)) if s == r.seq && p == r.prev => {}
                _ => {
                    return Err(Reject::Malformed(format!(
                        "seq {}: seq/prev do not match the line",
                        r.seq
                    )))
                }
            }
        }

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut anomalies = Vec::new();
        let mut out = Vec::new();
        let declared = |a: u64, b: u64| d.declared_gaps.iter().any(|(x, y)| *x <= a && b <= *y);
        // Gaps the sender declares are reported up front, even before this
        // receiver stored anything; parts already stored are ignored.
        let stored_up_to = st.last.as_ref().map_or(0, |h| h.seq);
        for &(a, b) in &d.declared_gaps {
            if b > stored_up_to && a <= b {
                let a = a.max(stored_up_to + 1);
                let an = Anomaly {
                    kind: "declared_gap",
                    detail: format!("seq {a}..={b} skipped by the sender"),
                };
                out.push(anomaly_entry(&an));
                anomalies.push(an);
            }
        }
        for r in &d.records {
            let before = anomalies.len();
            match &st.last {
                None => {
                    if r.prev != GENESIS {
                        // First record this receiver ever stores, mid-chain:
                        // normal when a receiver is added to a running host.
                        eprintln!(
                            "secret-audit-receiver: first record is seq {} (chain started earlier)",
                            r.seq
                        );
                    }
                }
                Some(last) if r.seq == last.seq + 1 => {
                    if r.prev != last.hash {
                        anomalies.push(Anomaly {
                            kind: "chain_mismatch",
                            detail: format!(
                                "seq {}: prev does not match the hash of stored seq {}",
                                r.seq, last.seq
                            ),
                        });
                    }
                }
                Some(last) if r.seq > last.seq + 1 => {
                    let (a, b) = (last.seq + 1, r.seq - 1);
                    if !declared(a, b) {
                        anomalies.push(Anomaly {
                            kind: "gap",
                            detail: format!("seq {a}..={b} never received"),
                        });
                    }
                }
                Some(last) => anomalies.push(Anomaly {
                    kind: "rewind",
                    detail: format!(
                        "seq {} after stored seq {} (restarted chain, replay or truncated local log)",
                        r.seq, last.seq
                    ),
                }),
            }
            // Anomaly entries precede the record they concern.
            out.extend(anomalies[before..].iter().map(anomaly_entry));
            out.push(ReceiverEntry {
                received_at: now(),
                seq: Some(r.seq),
                hash: Some(r.hash.clone()),
                line: Some(r.line.clone()),
                anomaly: None,
                detail: None,
            });
            st.last = Some(Head {
                seq: r.seq,
                hash: r.hash.clone(),
            });
        }
        let last = st.last.clone().expect("at least one record");
        if d.head.seq < last.seq {
            let a = Anomaly {
                kind: "head_behind",
                detail: format!(
                    "sender head is seq {} but it delivered seq {}",
                    d.head.seq, last.seq
                ),
            };
            out.push(anomaly_entry(&a));
            anomalies.push(a);
        }

        let mut buf = Vec::new();
        for e in &out {
            serde_json::to_writer(&mut buf, e).map_err(|e| Reject::Storage(e.to_string()))?;
            buf.push(b'\n');
        }
        st.file
            .write_all(&buf)
            .and_then(|_| st.file.sync_data())
            .map_err(|e| Reject::Storage(e.to_string()))?;
        drop(st);

        let ack = serde_json::to_vec(&Ack {
            seq: last.seq,
            hash: last.hash,
        })
        .map_err(|e| Reject::Storage(e.to_string()))?;
        let ack_sig = auditchain::sign_ack(self.key.as_bytes(), &ack);
        Ok((ack, ack_sig, anomalies))
    }
}
