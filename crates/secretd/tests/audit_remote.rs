//! Remote audit sink: tamper-evident delivery, fail-closed integration with
//! the per-action audit policy, best-effort paths, alert webhook.
mod common;
use common::mock::{MockAuditReceiver, MockNtfy, RecvMode, AUDIT_KEY};
use common::*;
use secret_proto::auditchain::{self, Delivery};
use secret_proto::GetResult;
use secretd::core::{ApproveOutcome, DenyOutcome, Source};
use serde_json::json;
use std::time::{Duration, Instant};

fn admin() -> Source {
    Source::Admin
}

async fn harness_with(rx: &MockAuditReceiver, required: bool, extra: &str) -> Harness {
    Harness::start(Opts {
        extra: rx.config(required, extra),
        ..Opts::default()
    })
    .await
}

/// Wait until the receiver has stored `seq` (best-effort lines are not
/// awaited by the daemon).
async fn wait_stored(rx: &MockAuditReceiver, seq: u64) {
    for _ in 0..300 {
        if rx.stored_seqs().contains(&seq) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("receiver never stored seq {seq}: {:?}", rx.stored_seqs());
}

#[tokio::test]
async fn approved_release_is_mirrored_off_box_and_matches_the_local_chain() {
    let rx = MockAuditReceiver::start(RecvMode::Ok).await;
    let h = harness_with(&rx, true, "").await;
    let mut c = h.connect().await;
    c.send(
        "secret.get",
        json!({"name": "db-password", "reason": "SECRET-REASON-TEXT"}),
    )
    .await;
    let n = h.notifier.wait_for(1).await;
    assert!(matches!(
        h.core
            .approve(&n[0].request_id, pw("bad-pass-xyz"), admin())
            .await,
        ApproveOutcome::WrongPassphrase { .. }
    ));
    assert_eq!(
        h.core.approve(&n[0].request_id, pw(PASS), admin()).await,
        ApproveOutcome::Released
    );
    let g: GetResult = serde_json::from_value(c.recv().await.unwrap().result.unwrap()).unwrap();
    assert_eq!(g.value, "hunter2-secret-value");

    // Every acked line is on the receiver by the time the action finished.
    let local = h.audit_raw();
    let report = auditchain::verify_log(local.lines());
    assert!(report.ok(), "{:?}", report.findings);
    let cmp = auditchain::compare(&report, rx.log_text().lines());
    assert!(cmp.ok(), "{cmp:?}");
    assert_eq!(rx.stored_seqs(), vec![1, 2, 3, 4, 5, 6, 7]);

    // Deliveries are signed and carry seq, prev and the local head, but no
    // value, passphrase, approval token, client reason or HMAC key.
    let got = rx.received();
    for r in &got {
        let sig = r.header("x-secretd-signature").unwrap();
        assert!(auditchain::verify(AUDIT_KEY.as_bytes(), &r.body, sig));
        let d: Delivery = serde_json::from_slice(&r.body).unwrap();
        assert!(d.head.seq >= d.records.last().unwrap().seq);
        let text = r.text();
        for bad in [
            "hunter2",
            "bad-pass-xyz",
            PASS,
            "SECRET-REASON-TEXT",
            AUDIT_KEY,
            "ntfy-token-value",
            token_of(&n[0].approval_url).as_str(),
        ] {
            assert!(!text.contains(bad), "remote payload leaked {bad}");
        }
    }
}

fn token_of(url: &str) -> String {
    url.split("t=").nth(1).unwrap().to_string()
}

/// Which approval-advancing event the remote fails on.
#[derive(Clone, Copy, Debug)]
enum At {
    RequestReceived,
    Approved,
    Released,
}

/// Mirrors the file-write failure tests in `limits.rs`: a required remote
/// sink that cannot confirm the line fails the request in the same way.
async fn fail_closed_case(mode: RecvMode, at: At, extra: &str) {
    let rx = MockAuditReceiver::start(RecvMode::Ok).await;
    // Seqs: 1 request_received, 2 notified, 3 approve_attempt, 4 approved, 5 released.
    let seq = match at {
        At::RequestReceived => 1,
        At::Approved => 4,
        At::Released => 5,
    };
    rx.fail_from(seq, mode);
    let h = harness_with(&rx, true, extra).await;
    let mut c = h.connect().await;
    match at {
        At::RequestReceived => {
            assert_eq!(
                err_kind(&c.get("db-password").await),
                "INTERNAL",
                "{mode:?}"
            );
            assert_eq!(h.notifier.count(), 0);
            assert_eq!(h.core.pending_count(), 0);
        }
        At::Approved | At::Released => {
            c.send("secret.get", json!({"name": "db-password"})).await;
            let n = h.notifier.wait_for(1).await;
            let out = h.core.approve(&n[0].request_id, pw(PASS), admin()).await;
            assert_eq!(out, ApproveOutcome::Internal, "{mode:?} at {at:?}");
            let r = c.recv().await.unwrap();
            assert_eq!(err_kind(&r), "INTERNAL");
            assert!(!serde_json::to_string(&r).unwrap().contains("hunter2"));
            assert_eq!(h.core.pending_count(), 0);
        }
    }
    // The local line exists either way; only the off-box confirmation failed.
    let ev = h.audit_events();
    let want = match at {
        At::RequestReceived => "request_received",
        At::Approved => "approved",
        At::Released => "released",
    };
    assert_eq!(ev.last().map(String::as_str), Some(want), "{ev:?}");
}

async fn all_events(mode: RecvMode, extra: &str) {
    for at in [At::RequestReceived, At::Approved, At::Released] {
        fail_closed_case(mode, at, extra).await;
    }
}

#[tokio::test]
async fn required_sink_down_fails_closed() {
    all_events(RecvMode::Down, "").await;
}

#[tokio::test]
async fn required_sink_slow_fails_closed_at_the_ack_deadline() {
    // Per-attempt timeout longer than the ack deadline: the deadline decides.
    let t = Instant::now();
    all_events(
        RecvMode::Slow(3000),
        "timeout_secs = 10\nack_timeout_secs = 1",
    )
    .await;
    assert!(t.elapsed() < Duration::from_secs(9), "{:?}", t.elapsed());
}

#[tokio::test]
async fn required_sink_bad_ack_signature_fails_closed() {
    all_events(RecvMode::BadSig, "").await;
}

#[tokio::test]
async fn required_sink_ack_for_wrong_seq_fails_closed() {
    all_events(RecvMode::WrongSeq, "").await;
}

#[tokio::test]
async fn deny_proceeds_and_reports_the_gap_when_the_required_sink_fails() {
    let rx = MockAuditReceiver::start(RecvMode::Ok).await;
    let h = harness_with(&rx, true, "").await;
    let mut c = h.connect().await;
    c.send("secret.get", json!({"name": "db-password"})).await;
    let n = h.notifier.wait_for(1).await;
    rx.fail_from(3, RecvMode::Down);
    let out = h.core.deny(&n[0].request_id, admin()).await;
    assert_eq!(out, DenyOutcome::DeniedUnaudited);
    assert_eq!(err_kind(&c.recv().await.unwrap()), "DENIED");
    assert_eq!(h.core.pending_count(), 0);
}

#[tokio::test]
async fn timeout_proceeds_when_the_required_sink_fails() {
    let rx = MockAuditReceiver::start(RecvMode::Ok).await;
    let h = harness_with(&rx, true, "").await;
    let mut c = h.connect().await;
    c.send(
        "secret.get",
        json!({"name": "db-password", "timeout_secs": 1}),
    )
    .await;
    h.notifier.wait_for(1).await;
    rx.fail_from(3, RecvMode::Down);
    // The request ends either way; as with a dead local file, the unconfirmed
    // `timeout` line turns TIMEOUT into INTERNAL.
    assert_eq!(err_kind(&c.recv().await.unwrap()), "INTERNAL");
    assert_eq!(h.core.pending_count(), 0);
    assert_eq!(h.audit_events().last().unwrap(), "timeout");
}

#[tokio::test]
async fn non_required_sink_down_does_not_affect_requests() {
    let rx = MockAuditReceiver::start(RecvMode::Down).await;
    let h = harness_with(&rx, false, "").await;
    let mut c = h.connect().await;
    c.send("secret.get", json!({"name": "db-password"})).await;
    let n = h.notifier.wait_for(1).await;
    assert_eq!(
        h.core.approve(&n[0].request_id, pw(PASS), admin()).await,
        ApproveOutcome::Released
    );
    let g: GetResult = serde_json::from_value(c.recv().await.unwrap().result.unwrap()).unwrap();
    assert_eq!(g.value, "hunter2-secret-value");
    let deny_req = {
        c.send("secret.get", json!({"name": "second"})).await;
        h.notifier.wait_for(2).await[1].request_id.clone()
    };
    assert_eq!(h.core.deny(&deny_req, admin()).await, DenyOutcome::Denied);
}

#[tokio::test]
async fn non_required_sink_recovers_and_declares_the_gap() {
    let rx = MockAuditReceiver::start(RecvMode::Ok).await;
    rx.fail_from(1, RecvMode::Down);
    let h = harness_with(&rx, false, "").await;
    let mut c = h.connect().await;
    c.send(
        "secret.get",
        json!({"name": "db-password", "timeout_secs": 1}),
    )
    .await;
    assert_eq!(err_kind(&c.recv().await.unwrap()), "TIMEOUT");
    // Receiver comes back; the next line arrives with the skipped range declared.
    tokio::time::sleep(Duration::from_millis(300)).await;
    rx.fail_from(u64::MAX, RecvMode::Ok);
    c.send("secret.get", json!({"name": "second", "timeout_secs": 1}))
        .await;
    assert_eq!(err_kind(&c.recv().await.unwrap()), "TIMEOUT");
    wait_stored(&rx, 6).await;
    let log = rx.log_text();
    assert!(log.contains(r#""anomaly":"declared_gap""#), "{log}");
    // audit-verify's comparison reports what never reached the receiver.
    let report = auditchain::verify_log(h.audit_raw().lines());
    assert!(report.ok());
    let cmp = auditchain::compare(&report, log.lines());
    assert_eq!(cmp.not_in_receiver, vec![1, 2, 3]);
}

#[tokio::test]
async fn rejection_flood_stays_coalesced_and_fast_with_a_dead_required_sink() {
    let rx = MockAuditReceiver::start(RecvMode::Ok).await;
    let h = Harness::start(Opts {
        limits: "max_gets_per_uid_per_min = 2\nmax_rejections_per_conn = 100000".into(),
        extra: rx.config(true, "queue_size = 4"),
        ..Opts::default()
    })
    .await;
    // The receiver hangs on everything: a remote outage while a local user floods.
    rx.fail_from(0, RecvMode::Slow(5000));
    let mut c = h.connect().await;
    let t = Instant::now();
    for _ in 0..2 {
        assert_eq!(err_kind(&c.get("no-such").await), "NOT_FOUND");
    }
    for _ in 0..300 {
        assert_eq!(err_kind(&c.get("no-such").await), "RATE_LIMITED");
    }
    // Coalesced lines never wait for the remote sink, and a full queue only
    // drops best-effort copies.
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    let ev = h.audit_events();
    assert_eq!(
        ev.len(),
        2,
        "one full line per (event, outcome, uid): {ev:?}"
    );
    // At most one delivery in flight; nothing queued beyond queue_size.
    assert!(rx.received().len() <= 1, "{}", rx.received().len());
}

#[tokio::test]
async fn flood_volume_reaching_the_receiver_is_bounded_by_coalescing() {
    let rx = MockAuditReceiver::start(RecvMode::Ok).await;
    let h = Harness::start(Opts {
        limits: "max_gets_per_uid_per_min = 2\nmax_rejections_per_conn = 100000".into(),
        extra: rx.config(false, ""),
        ..Opts::default()
    })
    .await;
    h.core.set_coalesce_window(Duration::from_millis(500));
    let mut c = h.connect().await;
    for _ in 0..302 {
        c.get("no-such").await;
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    h.core.flush_audit_summaries(false);
    let n = h.audit_events().len() as u64;
    assert!(n <= 4, "{:?}", h.audit_events());
    wait_stored(&rx, n).await;
    assert_eq!(rx.stored_seqs().len() as u64, n);
    let report = auditchain::verify_log(h.audit_raw().lines());
    assert!(auditchain::compare(&report, rx.log_text().lines()).ok());
}

#[tokio::test]
async fn alert_webhook_fires_on_release_and_failed_attempts() {
    let hook = MockNtfy::start(0).await;
    let h = Harness::start(Opts {
        extra: format!(
            "\n[[audit.alert]]\nname = \"phone\"\nurl = \"{}\"\nhmac_secret_file = \"{{dir}}/hmac.key\"\nbackoff_ms = 10\n",
            hook.url
        ),
        ..Opts::default()
    })
    .await;
    let mut c = h.connect().await;
    c.send(
        "secret.get",
        json!({"name": "db-password", "reason": "SECRET-REASON-TEXT"}),
    )
    .await;
    let n = h.notifier.wait_for(1).await;
    h.core
        .approve(&n[0].request_id, pw("bad-pass-xyz"), admin())
        .await;
    h.core.approve(&n[0].request_id, pw(PASS), admin()).await;
    c.recv().await.unwrap();
    for _ in 0..300 {
        if hook.received().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let got = hook.received();
    let events: Vec<String> = got
        .iter()
        .map(|r| {
            serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["event"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(events, vec!["decrypt_failed", "released"]);
    for r in &got {
        let sig = r.header("x-secretd-signature").unwrap();
        assert!(auditchain::verify(AUDIT_KEY.as_bytes(), &r.body, sig));
        let text = r.text();
        assert!(text.contains("secretd: "));
        for bad in [
            "hunter2",
            "bad-pass-xyz",
            PASS,
            "SECRET-REASON-TEXT",
            AUDIT_KEY,
        ] {
            assert!(!text.contains(bad), "alert leaked {bad}");
        }
    }
}

#[tokio::test]
async fn alert_sink_down_does_not_affect_requests() {
    let hook = MockNtfy::start(u32::MAX).await;
    let h = Harness::start(Opts {
        extra: format!(
            "\n[[audit.alert]]\nurl = \"{}\"\nhmac_secret_file = \"{{dir}}/hmac.key\"\n",
            hook.url
        ),
        ..Opts::default()
    })
    .await;
    let mut c = h.connect().await;
    c.send("secret.get", json!({"name": "db-password"})).await;
    let n = h.notifier.wait_for(1).await;
    assert_eq!(
        h.core.approve(&n[0].request_id, pw(PASS), admin()).await,
        ApproveOutcome::Released
    );
    assert!(c.recv().await.unwrap().result.is_some());
}
