//! `secret-audit-receiver`: run the reference receiver over plain HTTP on a
//! local address. Terminate TLS in front of it (as for the approval
//! endpoint) and run it on a different host from secretd.

use anyhow::{anyhow, Context, Result};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use clap::Parser;
use secret_audit_receiver::{Anomaly, Receiver, Reject, MAX_BODY};
use secret_proto::auditchain::SIGNATURE_HEADER;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "secret-audit-receiver",
    version,
    about = "Off-box receiver for secretd's audit log"
)]
struct Args {
    /// Address to listen on (plain HTTP; put a TLS proxy in front).
    #[arg(long, default_value = "127.0.0.1:9440")]
    listen: SocketAddr,
    /// File holding the shared HMAC key (same key as secretd's
    /// `audit.remote.hmac_secret_file`).
    #[arg(long)]
    key_file: PathBuf,
    /// Append-only JSONL log of everything received.
    #[arg(long)]
    log: PathBuf,
    /// Command run (via `sh -c`) for every anomaly, with SECRETD_ANOMALY
    /// and SECRETD_ANOMALY_DETAIL in its environment.
    #[arg(long)]
    alert_cmd: Option<String>,
    /// Exit with status 2 on the first anomaly (after storing it, before
    /// acknowledging). A required sink then fails closed on secretd.
    #[arg(long)]
    exit_on_anomaly: bool,
}

struct App {
    rx: Receiver,
    alert_cmd: Option<String>,
    exit_on_anomaly: bool,
}

fn report(app: &App, anomalies: &[Anomaly]) {
    for a in anomalies {
        eprintln!("secret-audit-receiver: ANOMALY {}: {}", a.kind, a.detail);
        if let Some(cmd) = &app.alert_cmd {
            let r = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(cmd)
                .env("SECRETD_ANOMALY", a.kind)
                .env("SECRETD_ANOMALY_DETAIL", &a.detail)
                .status();
            if let Err(e) = r {
                eprintln!("secret-audit-receiver: alert command failed: {e}");
            }
        }
    }
    if app.exit_on_anomaly && !anomalies.is_empty() {
        std::process::exit(2);
    }
}

async fn ingest(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    let sig = headers.get(SIGNATURE_HEADER).and_then(|v| v.to_str().ok());
    match app.rx.ingest(&body, sig) {
        Ok((ack, ack_sig, anomalies)) => {
            report(&app, &anomalies);
            let mut r = (StatusCode::OK, ack).into_response();
            r.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            if let Ok(v) = HeaderValue::from_str(&ack_sig) {
                r.headers_mut().insert(SIGNATURE_HEADER, v);
            }
            r
        }
        Err(Reject::BadSignature) => {
            eprintln!("secret-audit-receiver: rejected a delivery with a bad signature");
            StatusCode::UNAUTHORIZED.into_response()
        }
        Err(Reject::Malformed(m)) => {
            eprintln!("secret-audit-receiver: rejected a malformed delivery: {m}");
            StatusCode::BAD_REQUEST.into_response()
        }
        Err(Reject::Storage(m)) => {
            eprintln!("secret-audit-receiver: cannot store: {m}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let a = Args::parse();
    let key = secret_proto_key(&a.key_file)?;
    let rx = Receiver::open(&a.log, key).with_context(|| format!("opening {}", a.log.display()))?;
    if let Some(h) = rx.last() {
        eprintln!("secret-audit-receiver: resuming after seq {}", h.seq);
    }
    let app = Arc::new(App {
        rx,
        alert_cmd: a.alert_cmd,
        exit_on_anomaly: a.exit_on_anomaly,
    });
    let router = Router::new()
        .route("/", post(ingest))
        .route("/ingest", post(ingest))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app);
    let l = tokio::net::TcpListener::bind(a.listen)
        .await
        .with_context(|| format!("binding {}", a.listen))?;
    eprintln!("secret-audit-receiver: listening on {}", a.listen);
    axum::serve(l, router).await?;
    Ok(())
}

/// Read the shared key: one line, whitespace trimmed (as secretd does).
fn secret_proto_key(p: &std::path::Path) -> Result<zeroize::Zeroizing<String>> {
    let s = zeroize::Zeroizing::new(
        std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
    );
    let t = zeroize::Zeroizing::new(s.trim().to_string());
    if t.is_empty() {
        return Err(anyhow!("{} is empty", p.display()));
    }
    Ok(t)
}
