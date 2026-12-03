//! Append-only, hash-chained JSON Lines audit log with pluggable sinks.
//! Never records secret values, passphrases, tokens, HMAC keys or
//! client-supplied reasons.
//!
//! Every line carries `seq` and `prev` (see `secret_proto::auditchain`). The
//! chain is assigned under one lock, in the order lines are produced, and
//! every sink sees the lines in that order:
//!
//! * the local file ([`FileSink`]) is written synchronously;
//! * remote sinks (`audit_remote`) only *enqueue* under the lock; a
//!   background task delivers them in order and reports acks back through a
//!   [`Ticket`] the caller may await **after** the lock is released.
//!
//! See "Audit sinks and the sync/async split" in `docs/DECISIONS.md`.

use secret_proto::auditchain::{self, Head};
use serde::Serialize;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use time::format_description::well_known::Rfc3339;
use tokio::sync::oneshot;
use tokio::time::Instant;

#[derive(Debug, Default, Serialize, Clone)]
pub struct AuditEvent {
    pub event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    /// Extra non-sensitive detail (for example the OIDC `amr` claim).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Every event carries an `outcome` (spec section 9). This is the default for
/// each event type; call sites override it with something more specific.
pub fn default_outcome(event: &str) -> &'static str {
    match event {
        "request_received" => "received",
        "acl_denied" => "denied",
        "rate_limited" => "limited",
        "notified" => "sent",
        "notify_failed" => "failed",
        "approve_attempt" => "attempt",
        "approved" => "approved",
        "denied" => "denied",
        "timeout" => "timeout",
        "client_disconnected" => "cancelled",
        "decrypt_failed" => "failed",
        "released" => "released",
        "caller_changed" => "denied",
        "aborted" => "aborted",
        "admin_action" => "ok",
        _ => "ok",
    }
}

impl AuditEvent {
    pub fn new(event: &'static str) -> Self {
        AuditEvent {
            event,
            outcome: Some(default_outcome(event).to_string()),
            ..Default::default()
        }
    }
    pub fn outcome(mut self, o: &str) -> Self {
        self.outcome = Some(o.to_string());
        self
    }
    pub fn request(mut self, id: &str) -> Self {
        self.request_id = Some(id.to_string());
        self
    }
    pub fn secret(mut self, n: &str) -> Self {
        self.secret_name = Some(n.to_string());
        self
    }
    pub fn source(mut self, ip: Option<std::net::IpAddr>) -> Self {
        self.source_ip = ip.map(|i| i.to_string());
        self
    }
    pub fn detail(mut self, d: &str) -> Self {
        self.detail = Some(d.to_string());
        self
    }
}

/// The serialised line: the event, then the chain fields last, so a line is
/// today's line plus `"seq":N,"prev":"..."`.
#[derive(Serialize)]
struct Line<'a> {
    ts: String,
    #[serde(flatten)]
    ev: &'a AuditEvent,
    seq: u64,
    prev: &'a str,
}

/// One chained line, as handed to every sink.
#[derive(Debug, Clone)]
pub struct Record {
    pub seq: u64,
    pub prev: String,
    pub hash: String,
    /// The exact bytes written locally, without the newline.
    pub line: Arc<str>,
}

/// How much a caller needs to know about delivery of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Required sinks must confirm (file written, remote acked). The caller
    /// awaits the returned [`Ticket`].
    Acked,
    /// Written and enqueued; the caller does not wait for remote acks. The
    /// immediate result still reports a dead file or a full required queue.
    NoWait,
    /// Coalesced rejections and their summaries: best effort everywhere
    /// except the local file (whose result is returned, as before).
    BestEffort,
}

/// What a sink did with a line.
pub enum Submitted {
    /// Finished synchronously (file write).
    Done(std::io::Result<()>),
    /// Queued; the receiver yields the delivery result. `deadline` bounds
    /// how long a caller waits for it.
    Pending { rx: AckReceiver, deadline: Instant },
    /// Queued without a waiter.
    Queued,
    /// Not accepted (queue full, sender gone, filtered out).
    Dropped(String),
    /// The sink is not interested in this line (alert filter).
    Skipped,
}

/// A destination for audit lines.
///
/// `submit` is called with the chain lock held and in `seq` order. It must
/// not block on the network or await anything: local writes only, or a
/// non-blocking enqueue to a background task.
pub trait AuditSink: Send + Sync {
    fn name(&self) -> &str;
    /// Whether a failure of this sink fails the actions that fail closed.
    fn required(&self) -> bool;
    fn submit(&self, rec: &Record, ev: &AuditEvent, class: Class) -> Submitted;
    /// Reopen after log rotation (SIGHUP). No-op by default.
    fn reopen(&self) -> std::io::Result<()> {
        Ok(())
    }
}

// ------------------------------------------------------------------ file

/// Open the log for appending with mode 0640 regardless of the process umask
/// (the unit sets `UMask=0077`, which would otherwise yield 0600), also
/// correcting the mode of a file that already exists.
fn open_log(path: &Path) -> std::io::Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o640))?;
    Ok(f)
}

/// Largest last line we look for when recovering the chain head.
const MAX_TAIL: u64 = 1 << 20;

/// The tail of `path` (up to [`MAX_TAIL`] bytes, trailing newlines
/// stripped, starting at a line boundary) and whether the file ends in a
/// newline. `Ok(None)` for a missing or empty file.
fn tail(path: &Path) -> std::io::Result<Option<(Vec<u8>, bool)>> {
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }
    let start = len.saturating_sub(MAX_TAIL);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut buf)?;
    let terminated = buf.last() == Some(&b'\n');
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    if start > 0 {
        // Drop the partial first line.
        match buf.iter().position(|b| *b == b'\n') {
            Some(i) => {
                buf.drain(..=i);
            }
            None => {
                return Err(std::io::Error::other(format!(
                    "{}: last line longer than {MAX_TAIL} bytes",
                    path.display()
                )))
            }
        }
    }
    if buf.is_empty() {
        return Ok(None);
    }
    Ok(Some((buf, terminated)))
}

/// Chain head after the tail: the hash of the last line, and the `seq` of
/// the last line that has one (so a torn or foreign last line does not
/// restart the numbering; the verifier reports such a line separately).
fn head_of_tail(buf: &[u8]) -> Head {
    let mut lines = buf.split(|b| *b == b'\n').filter(|l| !l.is_empty()).rev();
    let Some(last) = lines.next() else {
        return Head::genesis();
    };
    let mut h = Head::after(last);
    if auditchain::chain_fields(last).is_none() {
        h.seq = lines
            .find_map(|l| auditchain::chain_fields(l).map(|(s, _)| s))
            .unwrap_or(0);
    }
    h
}

/// The file sink: the local audit log, written with one `write` per line.
pub struct FileSink {
    w: Mutex<FileState>,
    path: Option<PathBuf>,
    required: bool,
}

struct FileState {
    w: Box<dyn Write + Send>,
    /// The file did not end in a newline (torn last write): start the next
    /// line on a fresh line.
    needs_newline: bool,
}

impl FileSink {
    pub fn open(path: &Path, required: bool) -> std::io::Result<FileSink> {
        let needs_newline = matches!(tail(path)?, Some((_, false)));
        Ok(FileSink {
            w: Mutex::new(FileState {
                w: Box::new(open_log(path)?),
                needs_newline,
            }),
            path: Some(path.to_path_buf()),
            required,
        })
    }

    pub fn from_writer(w: Box<dyn Write + Send>, required: bool) -> FileSink {
        FileSink {
            w: Mutex::new(FileState {
                w,
                needs_newline: false,
            }),
            path: None,
            required,
        }
    }

    fn write_line(&self, line: &str) -> std::io::Result<()> {
        let mut st = self.w.lock().unwrap_or_else(|e| e.into_inner());
        let mut buf = Vec::with_capacity(line.len() + 2);
        if st.needs_newline {
            buf.push(b'\n');
        }
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        st.w.write_all(&buf)?;
        st.needs_newline = false;
        st.w.flush()
    }
}

impl AuditSink for FileSink {
    fn name(&self) -> &str {
        "file"
    }
    fn required(&self) -> bool {
        self.required
    }
    fn submit(&self, rec: &Record, _ev: &AuditEvent, _class: Class) -> Submitted {
        Submitted::Done(self.write_line(&rec.line))
    }
    fn reopen(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let needs_newline = matches!(tail(path)?, Some((_, false)));
        let f = open_log(path)?;
        let mut st = self.w.lock().unwrap_or_else(|e| e.into_inner());
        st.w = Box::new(f);
        st.needs_newline = needs_newline;
        Ok(())
    }
}

/// Recover the chain head from the end of `path`. A missing or empty file
/// (just rotated, then restarted) falls back to the conventional rotated
/// name `<path>.1`; with neither, a new chain starts at genesis (which a
/// receiver reports as a restarted chain).
pub fn recover_head(path: &Path) -> std::io::Result<Head> {
    if let Some((t, _)) = tail(path)? {
        return Ok(head_of_tail(&t));
    }
    let mut rotated = path.as_os_str().to_owned();
    rotated.push(".1");
    if let Some((t, _)) = tail(Path::new(&rotated))? {
        return Ok(head_of_tail(&t));
    }
    Ok(Head::genesis())
}

// ---------------------------------------------------------------- ticket

/// The delivery result a remote sink reports back for one line.
pub type AckReceiver = oneshot::Receiver<Result<(), String>>;

/// The outcome of writing one line: an immediate part (synchronous sinks,
/// enqueue failures) and acks still to come from required remote sinks.
#[must_use = "a ticket carries the audit result"]
pub struct Ticket {
    immediate: std::io::Result<()>,
    pending: Vec<(String, AckReceiver, Instant)>,
}

impl Ticket {
    /// The synchronous part only (does not wait for remote acks).
    pub fn immediate(self) -> std::io::Result<()> {
        self.immediate
    }

    /// Wait for every required sink (bounded by each sink's deadline). Never
    /// call this while holding a `std::sync::Mutex` guard.
    pub async fn wait(self) -> std::io::Result<()> {
        self.immediate?;
        for (name, rx, deadline) in self.pending {
            match tokio::time::timeout_at(deadline, rx).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => {
                    return Err(std::io::Error::other(format!(
                        "audit sink {name}: not acknowledged: {e}"
                    )))
                }
                Ok(Err(_)) => {
                    return Err(std::io::Error::other(format!(
                        "audit sink {name}: sender stopped"
                    )))
                }
                Err(_) => {
                    return Err(std::io::Error::other(format!(
                        "audit sink {name}: no acknowledgement before the deadline"
                    )))
                }
            }
        }
        Ok(())
    }
}

// ----------------------------------------------------------------- audit

pub struct Audit {
    /// Chain head; held while a line is serialised and handed to every sink,
    /// so `seq` order equals the order every sink sees.
    head: Mutex<Head>,
    file: Arc<FileSink>,
    remotes: Vec<Arc<dyn AuditSink>>,
}

impl Audit {
    /// Open (creating, mode 0640) the audit file for appending, recovering
    /// the chain head from its last line. The file sink is required.
    pub fn open(path: &Path) -> std::io::Result<Audit> {
        Self::open_with(path, true, Vec::new())
    }

    /// Like [`Audit::open`], with extra (remote/alert) sinks.
    pub fn open_with(
        path: &Path,
        file_required: bool,
        remotes: Vec<Arc<dyn AuditSink>>,
    ) -> std::io::Result<Audit> {
        let head = recover_head(path)?;
        Ok(Audit {
            head: Mutex::new(head),
            file: Arc::new(FileSink::open(path, file_required)?),
            remotes,
        })
    }

    /// A writer-backed log (tests); the chain starts at genesis.
    pub fn from_writer(w: Box<dyn Write + Send>) -> Audit {
        Self::from_writer_with(w, true, Vec::new())
    }

    pub fn from_writer_with(
        w: Box<dyn Write + Send>,
        file_required: bool,
        remotes: Vec<Arc<dyn AuditSink>>,
    ) -> Audit {
        Audit {
            head: Mutex::new(Head::genesis()),
            file: Arc::new(FileSink::from_writer(w, file_required)),
            remotes,
        }
    }

    /// The current chain head.
    pub fn head(&self) -> Head {
        self.head.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reopen the log file (after rotation). On failure the old handle stays
    /// in use. The chain continues: the first line of the new file carries
    /// the hash of the last line of the rotated one as `prev`. A no-op for
    /// writer-backed logs.
    pub fn reopen(&self) -> std::io::Result<()> {
        // Taking the chain lock keeps a line from straddling the swap.
        let _g = self.head.lock().unwrap_or_else(|e| e.into_inner());
        self.file.reopen()?;
        for r in &self.remotes {
            r.reopen()?;
        }
        Ok(())
    }

    /// Chain `ev` and hand it to every sink. Synchronous; the returned ticket
    /// can be awaited for remote acks once no lock is held.
    pub fn submit(&self, ev: &AuditEvent, class: Class) -> Ticket {
        let ts = match time::OffsetDateTime::now_utc().format(&Rfc3339) {
            Ok(t) => t,
            Err(e) => {
                return Ticket {
                    immediate: Err(std::io::Error::other(e)),
                    pending: Vec::new(),
                }
            }
        };
        let mut head = self.head.lock().unwrap_or_else(|e| e.into_inner());
        let seq = head.seq + 1;
        let line = match serde_json::to_string(&Line {
            ts,
            ev,
            seq,
            prev: &head.hash,
        }) {
            Ok(l) => l,
            Err(e) => {
                return Ticket {
                    immediate: Err(std::io::Error::other(e)),
                    pending: Vec::new(),
                }
            }
        };
        let rec = Record {
            seq,
            prev: head.hash.clone(),
            hash: auditchain::hash_line(line.as_bytes()),
            line: line.into(),
        };
        // The sequence number is consumed even if the file write fails: the
        // line may still reach a remote sink, and a missing local line then
        // shows as a gap rather than silently vanishing.
        *head = Head {
            seq,
            hash: rec.hash.clone(),
        };
        let mut immediate = Ok(());
        let mut pending = Vec::new();
        let file_res = match self.file.submit(&rec, ev, class) {
            Submitted::Done(r) => r,
            _ => Ok(()),
        };
        if let Err(e) = file_res {
            if self.file.required() {
                immediate = Err(e);
            } else {
                tracing::error!("audit file write failed (sink not required): {e}");
            }
        }
        for s in &self.remotes {
            match s.submit(&rec, ev, class) {
                Submitted::Pending { rx, deadline } => {
                    pending.push((s.name().to_string(), rx, deadline))
                }
                Submitted::Dropped(why) => {
                    if s.required() && class != Class::BestEffort && immediate.is_ok() {
                        immediate = Err(std::io::Error::other(format!(
                            "audit sink {}: {why}",
                            s.name()
                        )));
                    }
                }
                Submitted::Done(Err(e))
                    if s.required() && class != Class::BestEffort && immediate.is_ok() =>
                {
                    immediate = Err(e);
                }
                _ => {}
            }
        }
        drop(head);
        Ticket { immediate, pending }
    }

    /// Write one event without waiting for remote acks. An error means a
    /// required sink already failed (dead file, full required queue).
    pub fn log(&self, ev: &AuditEvent) -> std::io::Result<()> {
        self.submit(ev, Class::NoWait).immediate()
    }

    /// Write one event and wait for every required sink to confirm it. An
    /// error means the caller must fail closed.
    pub async fn log_acked(&self, ev: &AuditEvent) -> std::io::Result<()> {
        let t = self.submit(ev, Class::Acked);
        t.wait().await
    }

    /// Coalesced rejections and summaries: the local file result only;
    /// remote sinks get the line best effort.
    pub fn log_best_effort(&self, ev: &AuditEvent) -> std::io::Result<()> {
        self.submit(ev, Class::BestEffort).immediate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_event_has_an_outcome() {
        for ev in [
            "request_received",
            "acl_denied",
            "rate_limited",
            "notified",
            "notify_failed",
            "approve_attempt",
            "approved",
            "denied",
            "timeout",
            "client_disconnected",
            "decrypt_failed",
            "released",
            "caller_changed",
            "aborted",
            "admin_action",
        ] {
            let e = AuditEvent::new(ev);
            assert!(
                e.outcome.as_deref().is_some_and(|o| !o.is_empty()),
                "{ev} has no default outcome"
            );
            if ev != "admin_action" {
                assert_ne!(
                    default_outcome(ev),
                    "ok",
                    "{ev} fell through to the catch-all"
                );
            }
        }
    }

    #[test]
    fn lines_are_chained_and_keep_the_old_fields_first() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.jsonl");
        let a = Audit::open(&p).unwrap();
        a.log(&AuditEvent::new("request_received").secret("x"))
            .unwrap();
        a.log(&AuditEvent::new("timeout")).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with(r#"{"ts":""#));
        assert!(lines[0].contains(
            r#""event":"request_received","secret_name":"x","outcome":"received","seq":1,"prev":"0000"#
        ));
        let r = auditchain::verify_log(lines.iter().copied());
        assert!(r.ok(), "{:?}", r.findings);
        assert_eq!(a.head(), r.head().unwrap());
    }

    #[test]
    fn torn_last_line_is_terminated_before_the_next_line() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.jsonl");
        std::fs::write(&p, b"{\"event\":\"x\",\"seq\":1,\"prev\":\"0\"}\n{\"tor").unwrap();
        let a = Audit::open(&p).unwrap();
        assert_eq!(a.head().hash, auditchain::hash_line(b"{\"tor"));
        assert_eq!(a.head().seq, 1, "numbering continues past a torn line");
        a.log(&AuditEvent::new("timeout")).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        let last = text.lines().last().unwrap();
        assert!(last.contains("\"timeout\""));
        assert_eq!(
            auditchain::chain_fields(last.as_bytes()).unwrap().1,
            auditchain::hash_line(b"{\"tor")
        );
    }
}
