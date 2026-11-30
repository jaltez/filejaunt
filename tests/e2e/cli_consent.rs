//! e2e: the receiver accepts the file list before anything is written.
//!
//! - without `--yes` and without a terminal the receive must refuse and
//!   leave the output directory untouched (C4)
//! - on a terminal the prompt lists hidden entries and existing targets,
//!   `y` accepts and the files land under their final names (no `.fjpart`
//!   left behind), anything else refuses without writing

use fj_e2e::cli::{Consent, PairOpts, run_transfer, sha256_file};

fn fresh_out(name: &str) -> String {
    let out = format!("/tmp/fj-e2e-{name}");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    out
}

fn dir_entries(dir: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    v.sort();
    v
}

#[test]
#[ignore] // e2e: run with `cargo test --test cli_consent -- --ignored --test-threads=1`
fn cli_receive_without_yes_refuses_non_tty() {
    let out = fresh_out("consent-refuse");
    let outcome = run_transfer(
        &["../fixtures/random.bin"],
        &out,
        PairOpts {
            // no --yes; stdin is a pipe, so nobody can answer the prompt
            receiver_consent: Some(Consent::Refuse),
            ..Default::default()
        },
    );
    assert_ne!(outcome.receiver.exit_code(), 0, "receiver must refuse");
    let stderr = &outcome.receiver.stderr;
    assert!(
        stderr.contains("not a terminal") || stderr.contains("--yes"),
        "stderr must explain how to accept non-interactively: {stderr}"
    );
    assert_ne!(outcome.sender.exit_code(), 0, "sender sees the refusal");
    assert!(
        dir_entries(&out).is_empty(),
        "nothing may be written without consent: {:?}",
        dir_entries(&out)
    );
}

#[test]
#[ignore] // e2e: run with `cargo test --test cli_consent -- --ignored --test-threads=1`
fn cli_interactive_prompt_lists_hidden_and_existing_then_accepts() {
    let src = "/tmp/fj-e2e-consent-src";
    let _ = std::fs::remove_dir_all(src);
    std::fs::create_dir_all(src).unwrap();
    let big = vec![0x5Au8; 512 * 1024];
    let small = b"hidden payload".to_vec();
    std::fs::write(format!("{src}/plain.bin"), &big).unwrap();
    std::fs::write(format!("{src}/.hidden.bin"), &small).unwrap();

    let out = fresh_out("consent-accept");
    // an existing target must be flagged and then replaced on consent
    std::fs::write(format!("{out}/plain.bin"), b"older local copy").unwrap();

    let outcome = run_transfer(
        &[
            "/tmp/fj-e2e-consent-src/plain.bin",
            "/tmp/fj-e2e-consent-src/.hidden.bin",
        ],
        &out,
        PairOpts {
            receiver_consent: Some(Consent::Answer("y".into())),
            ..Default::default()
        },
    );
    assert_eq!(
        outcome.receiver.exit_code(),
        0,
        "receiver: {}",
        outcome.receiver.stderr
    );
    assert_eq!(
        outcome.sender.exit_code(),
        0,
        "sender: {}",
        outcome.sender.stderr
    );
    let stderr = &outcome.receiver.stderr;
    assert!(
        stderr.contains("hidden"),
        "prompt flags hidden entries: {stderr}"
    );
    assert!(
        stderr.contains("exists: replaced"),
        "prompt flags existing targets: {stderr}"
    );
    assert_eq!(
        sha256_file(&format!("{out}/plain.bin")),
        sha256_file(&format!("{src}/plain.bin")),
        "the existing target was replaced by the sent bytes"
    );
    assert_eq!(
        std::fs::read(format!("{out}/.hidden.bin")).unwrap(),
        small,
        "the hidden entry was written after consent"
    );
    let leftovers: Vec<String> = dir_entries(&out)
        .into_iter()
        .filter(|n| n.ends_with(".fjpart"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "no partial left after rename: {leftovers:?}"
    );
    // the receipt event is only emitted after the rename landed
    assert_eq!(outcome.receiver.json_events("fileDone").len(), 2);
}

#[test]
#[ignore] // e2e: run with `cargo test --test cli_consent -- --ignored --test-threads=1`
fn cli_interactive_refusal_writes_nothing() {
    let src = "/tmp/fj-e2e-consent-src-refuse";
    let _ = std::fs::remove_dir_all(src);
    std::fs::create_dir_all(src).unwrap();
    std::fs::write(format!("{src}/doc.bin"), vec![1u8; 256 * 1024]).unwrap();
    let out = fresh_out("consent-decline");

    let outcome = run_transfer(
        &["/tmp/fj-e2e-consent-src-refuse/doc.bin"],
        &out,
        PairOpts {
            receiver_consent: Some(Consent::Answer("n".into())),
            ..Default::default()
        },
    );
    assert_ne!(outcome.receiver.exit_code(), 0, "refusal is an error");
    let stderr = &outcome.receiver.stderr;
    assert!(
        stderr.contains("declined") || stderr.contains("nothing was written"),
        "stderr explains the refusal: {stderr}"
    );
    assert!(
        dir_entries(&out).is_empty(),
        "a refused transfer writes nothing: {:?}",
        dir_entries(&out)
    );
    // no snapshot either: there is nothing to resume
    let sid = outcome.sid.clone();
    if !sid.is_empty() {
        let path = format!(
            "{}/.local/share/filejaunt/sessions/{sid}.recv.json",
            std::env::var("HOME").unwrap_or_default()
        );
        assert!(
            !std::path::Path::new(&path).exists(),
            "no snapshot for a refusal: {path}"
        );
    }
}
