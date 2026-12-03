//! `secretctl audit-verify`: check the local audit hash chain and, given a
//! receiver log, that the off-box copy agrees with it.

use anyhow::{bail, Context, Result};
use secret_proto::auditchain::{self, GENESIS};
use std::path::{Path, PathBuf};

fn read(p: &Path) -> Result<String> {
    std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))
}

fn list(v: &[u64]) -> String {
    const MAX: usize = 20;
    let mut s: Vec<String> = v.iter().take(MAX).map(u64::to_string).collect();
    if v.len() > MAX {
        s.push(format!("... ({} total)", v.len()));
    }
    s.join(", ")
}

/// `files`: one or more local log files, oldest first (e.g. `audit.jsonl.1
/// audit.jsonl`). Returns an error (non-zero exit) on any finding.
pub fn run(files: &[PathBuf], receiver_log: Option<&Path>) -> Result<()> {
    let mut text = String::new();
    for f in files {
        let t = read(f)?;
        text.push_str(&t);
        if !t.is_empty() && !t.ends_with('\n') {
            text.push('\n');
        }
    }
    let report = auditchain::verify_log(text.lines());
    let mut problems = 0usize;

    if report.legacy_prefix > 0 {
        println!(
            "note: {} line(s) before the chain starts (written before hash chaining)",
            report.legacy_prefix
        );
    }
    match (report.entries.first(), report.head()) {
        (Some(first), Some(head)) => {
            println!(
                "local: {} chained line(s), seq {}..={}, head {}",
                report.entries.len(),
                first.seq,
                head.seq,
                head.hash
            );
            if report.first_prev.as_deref() != Some(GENESIS) && report.legacy_prefix == 0 {
                println!(
                    "note: the chain starts at seq {} (earlier lines are in a file not given, \
                     e.g. a rotated log); its link to them is not checked",
                    first.seq
                );
            }
        }
        _ => println!("local: no chained lines"),
    }
    for f in &report.findings {
        println!("TAMPER? {f}");
        problems += 1;
    }
    if report.ok() {
        println!("local chain: intact");
        println!(
            "note: the last line has no successor; only a receiver copy can show whether it was altered"
        );
    }

    if let Some(r) = receiver_log {
        let rtext = read(r)?;
        let c = auditchain::compare(&report, rtext.lines());
        if c.before_local_range > 0 {
            println!(
                "receiver: {} entr(ies) older than the first local line (rotated away locally)",
                c.before_local_range
            );
        }
        for a in &c.receiver_anomalies {
            println!("RECEIVER ANOMALY: {a}");
            problems += 1;
        }
        if !c.altered.is_empty() {
            println!(
                "ALTERED locally (content differs from the receiver): seq {}",
                list(&c.altered)
            );
            problems += c.altered.len();
        }
        if !c.missing_locally.is_empty() {
            println!(
                "MISSING locally (held by the receiver): seq {}",
                list(&c.missing_locally)
            );
            problems += c.missing_locally.len();
        }
        if !c.not_in_receiver.is_empty() {
            println!(
                "EXTRA locally (never reached the receiver: delivery gap, outage, or forged): seq {}",
                list(&c.not_in_receiver)
            );
            problems += c.not_in_receiver.len();
        }
        if c.ok() {
            println!("receiver: agrees with the local log");
        }
    }

    if problems > 0 {
        bail!("{problems} problem(s) found");
    }
    Ok(())
}
