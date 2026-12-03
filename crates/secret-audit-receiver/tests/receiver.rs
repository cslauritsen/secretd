use secret_audit_receiver::{Receiver, Reject};
use secret_proto::auditchain::{
    self, hash_line, Ack, Delivery, Head, ReceiverEntry, WireRecord, GENESIS,
};
use zeroize::Zeroizing;

const KEY: &str = "receiver-test-key";

fn key() -> Zeroizing<String> {
    Zeroizing::new(KEY.into())
}

/// A chain of `n` lines as secretd would write them.
fn chain(n: u64) -> Vec<WireRecord> {
    let mut prev = GENESIS.to_string();
    (1..=n)
        .map(|seq| {
            let line =
                format!(r#"{{"ts":"t","event":"e","outcome":"ok","seq":{seq},"prev":"{prev}"}}"#);
            let hash = hash_line(line.as_bytes());
            let r = WireRecord {
                seq,
                prev: prev.clone(),
                hash: hash.clone(),
                line,
            };
            prev = hash;
            r
        })
        .collect()
}

fn delivery(recs: &[WireRecord], gaps: Vec<(u64, u64)>) -> Vec<u8> {
    let last = recs.last().unwrap();
    serde_json::to_vec(&Delivery {
        records: recs.to_vec(),
        head: Head {
            seq: last.seq,
            hash: last.hash.clone(),
        },
        declared_gaps: gaps,
    })
    .unwrap()
}

fn send(rx: &Receiver, body: &[u8]) -> Result<(Ack, Vec<&'static str>), Reject> {
    let (ack, sig, anomalies) = rx.ingest(body, Some(&auditchain::sign(KEY.as_bytes(), body)))?;
    assert!(auditchain::verify_ack(KEY.as_bytes(), &ack, &sig));
    Ok((
        serde_json::from_slice(&ack).unwrap(),
        anomalies.iter().map(|a| a.kind).collect(),
    ))
}

#[test]
fn stores_acks_and_survives_restart() {
    let d = tempfile::tempdir().unwrap();
    let log = d.path().join("recv.jsonl");
    let c = chain(5);
    {
        let rx = Receiver::open(&log, key()).unwrap();
        let (ack, an) = send(&rx, &delivery(&c[..3], vec![])).unwrap();
        assert_eq!((ack.seq, ack.hash.as_str()), (3, c[2].hash.as_str()));
        assert!(an.is_empty());
    }
    let rx = Receiver::open(&log, key()).unwrap();
    assert_eq!(rx.last().unwrap().seq, 3);
    let (ack, an) = send(&rx, &delivery(&c[3..], vec![])).unwrap();
    assert_eq!(ack.seq, 5);
    assert!(an.is_empty(), "{an:?}");
    // The receiver's log verifies as a chain on its own.
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<String> = text
        .lines()
        .map(|l| {
            serde_json::from_str::<ReceiverEntry>(l)
                .unwrap()
                .line
                .unwrap()
        })
        .collect();
    assert!(auditchain::verify_log(lines.iter().map(String::as_str)).ok());
}

#[test]
fn detects_seq_gap_and_declared_gap() {
    let d = tempfile::tempdir().unwrap();
    let rx = Receiver::open(&d.path().join("r.jsonl"), key()).unwrap();
    let c = chain(8);
    send(&rx, &delivery(&c[..2], vec![])).unwrap();
    // seq 3 and 4 never arrive.
    let (_, an) = send(&rx, &delivery(&c[4..5], vec![])).unwrap();
    assert_eq!(an, vec!["gap"]);
    // A gap the sender declares is still flagged, but as declared.
    let (_, an) = send(&rx, &delivery(&c[6..7], vec![(6, 6)])).unwrap();
    assert_eq!(an, vec!["declared_gap"]);
    let text = std::fs::read_to_string(d.path().join("r.jsonl")).unwrap();
    assert!(text.contains(r#""anomaly":"gap""#));
    assert!(text.contains("seq 3..=4 never received"));
}

#[test]
fn detects_chain_mismatch_and_rewind() {
    let d = tempfile::tempdir().unwrap();
    let rx = Receiver::open(&d.path().join("r.jsonl"), key()).unwrap();
    let c = chain(4);
    send(&rx, &delivery(&c[..2], vec![])).unwrap();
    // A forged seq 3 that does not link to the stored seq 2 (the local log
    // was rewritten and the chain recomputed from a different line 2).
    let other = chain(4);
    let mut forged = other[2].clone();
    forged.line = forged.line.replace(r#""event":"e""#, r#""event":"x""#);
    let fake_prev = hash_line(b"something else");
    forged.line = forged.line.replace(&forged.prev, &fake_prev);
    forged.prev = fake_prev;
    forged.hash = hash_line(forged.line.as_bytes());
    let (_, an) = send(&rx, &delivery(&[forged], vec![])).unwrap();
    assert_eq!(an, vec!["chain_mismatch"]);
    // A restarted chain (or a replay) goes backwards.
    let (_, an) = send(&rx, &delivery(&c[..1], vec![])).unwrap();
    assert_eq!(an, vec!["rewind"]);
}

#[test]
fn rejects_bad_signatures_and_inconsistent_records() {
    let d = tempfile::tempdir().unwrap();
    let log = d.path().join("r.jsonl");
    let rx = Receiver::open(&log, key()).unwrap();
    let c = chain(2);
    let body = delivery(&c, vec![]);
    assert_eq!(rx.ingest(&body, None).unwrap_err(), Reject::BadSignature);
    assert_eq!(
        rx.ingest(&body, Some(&auditchain::sign(b"wrong", &body)))
            .unwrap_err(),
        Reject::BadSignature
    );
    // A hash that does not match its line.
    let mut bad = c.clone();
    bad[1].hash = hash_line(b"nope");
    assert!(matches!(
        send(&rx, &delivery(&bad, vec![])),
        Err(Reject::Malformed(_))
    ));
    // seq field disagreeing with the line.
    let mut bad = c.clone();
    bad[1].seq = 7;
    assert!(matches!(
        send(&rx, &delivery(&bad, vec![])),
        Err(Reject::Malformed(_))
    ));
    // Nothing was stored for rejected deliveries.
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "");
    assert!(rx.last().is_none());
}

#[test]
fn head_behind_delivered_records_is_flagged() {
    let d = tempfile::tempdir().unwrap();
    let rx = Receiver::open(&d.path().join("r.jsonl"), key()).unwrap();
    let c = chain(2);
    let body = serde_json::to_vec(&Delivery {
        records: c.clone(),
        head: Head {
            seq: 1,
            hash: c[0].hash.clone(),
        },
        declared_gaps: vec![],
    })
    .unwrap();
    let (_, an) = send(&rx, &body).unwrap();
    assert_eq!(an, vec!["head_behind"]);
}
