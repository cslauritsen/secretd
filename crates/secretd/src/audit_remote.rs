//! Off-box audit sinks: an acknowledged HTTPS sink (the trust anchor for
//! tamper evidence) and a fire-and-forget alert webhook. Both are modelled on
//! `notify_http::HttpNotifier`: HMAC-SHA256 signed JSON (`X-Secretd-Signature:
//! sha256=<hex>`), bounded per-attempt timeout, retries with exponential
//! backoff, redirects disabled.
//!
//! Each sink owns one background task and a bounded queue. `submit` (called
//! under the audit chain lock) only does a non-blocking `try_send`, so a slow
//! or dead receiver can never stall the daemon: at most one request per sink
//! is in flight and at most `queue_size` lines wait behind it. What does not
//! fit is dropped and declared as a gap in the next delivery (best-effort
//! lines), or fails immediately (lines whose caller requires an ack).

use crate::audit::{AuditEvent, AuditSink, Class, Record, Submitted};
use secret_proto::auditchain::{self, Ack, Delivery, Head, WireRecord, SIGNATURE_HEADER};
use secret_proto::config::{read_secret_file, AuditAlertCfg, AuditCfg, AuditRemoteCfg};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

/// Largest ack body accepted from a receiver.
const MAX_ACK_BYTES: usize = 64 * 1024;

fn http_client(timeout_secs: u64) -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

fn backoff(base_ms: u64, attempt: u32) -> Duration {
    Duration::from_millis(base_ms.saturating_mul(1 << (attempt - 1).min(6)))
}

/// Build the configured remote and alert sinks. Must run inside a tokio
/// runtime (each sink spawns its sender task).
pub fn build_sinks(cfg: &AuditCfg) -> anyhow::Result<Vec<Arc<dyn AuditSink>>> {
    let mut v: Vec<Arc<dyn AuditSink>> = Vec::new();
    for r in &cfg.remote {
        v.push(RemoteSink::spawn(r)?);
    }
    for a in &cfg.alert {
        v.push(AlertSink::spawn(a)?);
    }
    Ok(v)
}

// ---------------------------------------------------------------- remote

struct Item {
    rec: Record,
    waiter: Option<oneshot::Sender<Result<(), String>>>,
}

/// Acknowledged remote sink.
pub struct RemoteSink {
    name: String,
    required: bool,
    ack_timeout: Duration,
    tx: mpsc::Sender<Item>,
    /// Local chain head as of the last line offered to this sink (sent with
    /// every delivery so the receiver sees how far the local log has got).
    latest: Arc<Mutex<Head>>,
}

struct Sender {
    name: String,
    url: String,
    key: Zeroizing<String>,
    client: reqwest::Client,
    attempts: u32,
    backoff_ms: u64,
    max_batch: usize,
    latest: Arc<Mutex<Head>>,
}

impl RemoteSink {
    pub fn spawn(cfg: &AuditRemoteCfg) -> anyhow::Result<Arc<RemoteSink>> {
        let key = read_secret_file(&cfg.hmac_secret_file).map_err(|e| anyhow::anyhow!("{e}"))?;
        let (tx, rx) = mpsc::channel(cfg.queue_size.max(1));
        let latest = Arc::new(Mutex::new(Head::genesis()));
        let sender = Sender {
            name: cfg.name.clone(),
            url: cfg.url.clone(),
            key,
            client: http_client(cfg.timeout_secs)?,
            attempts: cfg.attempts.max(1),
            backoff_ms: cfg.backoff_ms,
            max_batch: cfg.max_batch.clamp(1, 1024),
            latest: latest.clone(),
        };
        tokio::spawn(sender.run(rx));
        Ok(Arc::new(RemoteSink {
            name: cfg.name.clone(),
            required: cfg.required,
            ack_timeout: Duration::from_secs(cfg.ack_timeout_secs.max(1)),
            tx,
            latest,
        }))
    }
}

impl AuditSink for RemoteSink {
    fn name(&self) -> &str {
        &self.name
    }
    fn required(&self) -> bool {
        self.required
    }
    fn submit(&self, rec: &Record, _ev: &AuditEvent, class: Class) -> Submitted {
        *self.latest.lock().unwrap_or_else(|e| e.into_inner()) = Head {
            seq: rec.seq,
            hash: rec.hash.clone(),
        };
        // Only an acked line on a required sink carries a waiter; coalesced
        // rejections never do (they are best effort by policy).
        let (waiter, rx) = if self.required && class == Class::Acked {
            let (t, r) = oneshot::channel();
            (Some(t), Some(r))
        } else {
            (None, None)
        };
        match self.tx.try_send(Item {
            rec: rec.clone(),
            waiter,
        }) {
            Ok(()) => match rx {
                Some(rx) => Submitted::Pending {
                    rx,
                    deadline: tokio::time::Instant::now() + self.ack_timeout,
                },
                None => Submitted::Queued,
            },
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(
                    "audit sink {}: queue full, line seq {} not delivered",
                    self.name,
                    rec.seq
                );
                Submitted::Dropped("delivery queue full".into())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Submitted::Dropped("sender stopped".into())
            }
        }
    }
}

impl Sender {
    async fn run(self, mut rx: mpsc::Receiver<Item>) {
        // Next seq the receiver should get from us, once known. A delivery
        // that starts above it declares the skipped range.
        let mut expected: Option<u64> = None;
        while let Some(first) = rx.recv().await {
            let mut batch = vec![first];
            while batch.len() < self.max_batch {
                match rx.try_recv() {
                    Ok(i) => batch.push(i),
                    Err(_) => break,
                }
            }
            let mut gaps = Vec::new();
            let mut exp = expected;
            for it in &batch {
                if let Some(e) = exp {
                    if it.rec.seq > e {
                        gaps.push((e, it.rec.seq - 1));
                    }
                }
                exp = Some(it.rec.seq + 1);
            }
            let last = batch
                .last()
                .map(|i| i.rec.clone())
                .expect("non-empty batch");
            let delivery = Delivery {
                records: batch
                    .iter()
                    .map(|i| WireRecord {
                        seq: i.rec.seq,
                        prev: i.rec.prev.clone(),
                        hash: i.rec.hash.clone(),
                        line: i.rec.line.to_string(),
                    })
                    .collect(),
                head: self
                    .latest
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
                declared_gaps: gaps,
            };
            let res = match serde_json::to_vec(&delivery) {
                Ok(body) => self.deliver(body, &last).await,
                Err(e) => Err(e.to_string()),
            };
            match &res {
                Ok(()) => expected = Some(last.seq + 1),
                Err(e) => {
                    tracing::error!(
                        "audit sink {}: lines {}..={} not acknowledged, giving up on them: {e}",
                        self.name,
                        batch[0].rec.seq,
                        last.seq
                    );
                    // The next delivery declares this batch as a gap.
                    if expected.is_none() {
                        expected = Some(batch[0].rec.seq);
                    }
                }
            }
            for it in batch {
                if let Some(w) = it.waiter {
                    let _ = w.send(res.clone());
                }
            }
        }
    }

    async fn deliver(&self, body: Vec<u8>, last: &Record) -> Result<(), String> {
        let sig = auditchain::sign(self.key.as_bytes(), &body);
        let mut err = String::new();
        for attempt in 0..self.attempts {
            if attempt > 0 {
                tokio::time::sleep(backoff(self.backoff_ms, attempt)).await;
            }
            match self.send_once(&body, &sig, last).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    tracing::warn!(
                        "audit sink {}: attempt {} failed: {e}",
                        self.name,
                        attempt + 1
                    );
                    err = e;
                }
            }
        }
        Err(format!("gave up after {} attempts: {err}", self.attempts))
    }

    async fn send_once(&self, body: &[u8], sig: &str, last: &Record) -> Result<(), String> {
        let mut resp = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header(SIGNATURE_HEADER, sig)
            .body(body.to_vec())
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        let ack_sig = resp
            .headers()
            .get(SIGNATURE_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or("ack without signature")?;
        let mut ack_body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| e.without_url().to_string())?
        {
            if ack_body.len() + chunk.len() > MAX_ACK_BYTES {
                return Err("ack too large".into());
            }
            ack_body.extend_from_slice(&chunk);
        }
        if !auditchain::verify_ack(self.key.as_bytes(), &ack_body, &ack_sig) {
            return Err("ack signature invalid".into());
        }
        let ack: Ack = serde_json::from_slice(&ack_body).map_err(|_| "malformed ack")?;
        if ack.seq != last.seq || ack.hash != last.hash {
            return Err(format!(
                "ack names seq {} but the batch ended at seq {}",
                ack.seq, last.seq
            ));
        }
        Ok(())
    }
}

// ----------------------------------------------------------------- alert

/// Fire-and-forget alert webhook (Home Assistant and similar). Never
/// required; no ack.
pub struct AlertSink {
    name: String,
    events: Vec<String>,
    tx: mpsc::Sender<Vec<u8>>,
}

impl AlertSink {
    pub fn spawn(cfg: &AuditAlertCfg) -> anyhow::Result<Arc<AlertSink>> {
        let key = read_secret_file(&cfg.hmac_secret_file).map_err(|e| anyhow::anyhow!("{e}"))?;
        let client = http_client(cfg.timeout_secs)?;
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(cfg.queue_size.max(1));
        let (name, url, attempts, backoff_ms) = (
            cfg.name.clone(),
            cfg.url.clone(),
            cfg.attempts.max(1),
            cfg.backoff_ms,
        );
        tokio::spawn(async move {
            while let Some(body) = rx.recv().await {
                let sig = auditchain::sign(key.as_bytes(), &body);
                let mut ok = false;
                for attempt in 0..attempts {
                    if attempt > 0 {
                        tokio::time::sleep(backoff(backoff_ms, attempt)).await;
                    }
                    match client
                        .post(&url)
                        .header("Content-Type", "application/json")
                        .header(SIGNATURE_HEADER, &sig)
                        .body(body.clone())
                        .send()
                        .await
                    {
                        Ok(r) if r.status().is_success() => {
                            ok = true;
                            break;
                        }
                        Ok(r) => tracing::warn!(
                            "alert sink {name}: attempt {} failed: HTTP {}",
                            attempt + 1,
                            r.status().as_u16()
                        ),
                        Err(e) => tracing::warn!(
                            "alert sink {name}: attempt {} failed: {}",
                            attempt + 1,
                            e.without_url()
                        ),
                    }
                }
                if !ok {
                    tracing::error!("alert sink {name}: alert dropped after {attempts} attempts");
                }
            }
        });
        Ok(Arc::new(AlertSink {
            name: cfg.name.clone(),
            events: cfg.events.clone(),
            tx,
        }))
    }

    /// One-line human summary for a phone notification. Built only from
    /// audit fields, which never hold values, passphrases or reasons.
    fn title(ev: &AuditEvent) -> String {
        let mut t = format!("secretd: {}", ev.event);
        if let Some(n) = &ev.secret_name {
            t.push_str(&format!(" {n}"));
        }
        if let Some(o) = &ev.outcome {
            t.push_str(&format!(" ({o})"));
        }
        if let Some(u) = ev.uid {
            t.push_str(&format!(" uid {u}"));
        }
        if let Some(x) = &ev.exe {
            t.push_str(&format!(" {}", secret_proto::sanitize::clean(x, 120)));
        }
        t
    }
}

impl AuditSink for AlertSink {
    fn name(&self) -> &str {
        &self.name
    }
    fn required(&self) -> bool {
        false
    }
    fn submit(&self, rec: &Record, ev: &AuditEvent, _class: Class) -> Submitted {
        if !self.events.iter().any(|e| e == ev.event) {
            return Submitted::Skipped;
        }
        let record: serde_json::Value =
            serde_json::from_str(&rec.line).unwrap_or(serde_json::Value::Null);
        let body = serde_json::json!({
            "kind": "secretd_audit_alert",
            "title": Self::title(ev),
            "event": ev.event,
            "seq": rec.seq,
            "record": record,
        });
        match serde_json::to_vec(&body) {
            Ok(b) => match self.tx.try_send(b) {
                Ok(()) => Submitted::Queued,
                Err(_) => Submitted::Dropped("alert queue full".into()),
            },
            Err(e) => Submitted::Dropped(e.to_string()),
        }
    }
}
