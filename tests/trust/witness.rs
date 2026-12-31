//! A witness is the only thing here that a dishonest operator cannot satisfy.
//!
//! Every other mechanism verifies the record against itself, and whoever
//! controls the store controls every input to that check. A witness remembers
//! independently, so "show a different history to each auditor" stops being
//! invisible.

#![cfg(all(feature = "redb", feature = "testkit"))]

use std::sync::Arc;

use agentplane::core::{Digest, merkle};
use agentplane::journal::{Checkpoint, MemoryWitness, Witness, WitnessError};
use agentplane::testkit::StubSigner;

/// The instant every stand-in witness in this file claims to have observed at.
///
/// Fixed and non-zero: fixed so a cosignature's bytes are the same on every
/// run, and non-zero because `tlog-witness` forbids a zero timestamp and this
/// crate's own client now refuses one.
fn observed() -> agentplane::core::Timestamp {
    agentplane::core::Timestamp::from_unix_timestamp(1_700_000_000).expect("a valid instant")
}

fn witness() -> MemoryWitness {
    MemoryWitness::new(Arc::new(StubSigner::default()), observed()).expect("a non-zero instant")
}

/// A witness signing under its own key, so a quorum can count it apart.
fn witness_as(key: &str) -> MemoryWitness {
    MemoryWitness::new(Arc::new(StubSigner::new(key)), observed()).expect("a non-zero instant")
}

/// Leaves for a log of `n` runs, and the checkpoint over them.
fn log(n: usize) -> (Vec<merkle::LeafHash>, Checkpoint) {
    let leaves: Vec<merkle::LeafHash> = (0..n)
        .map(|i| merkle::leaf_hash(&Digest::of(format!("run-{i}").as_bytes())))
        .collect();
    let cp = Checkpoint {
        origin: "plane-a".into(),
        size: n as u64,
        root: merkle::root(&leaves),
    };
    (leaves, cp)
}

/// A log that only grows is cosigned every time.
#[tokio::test]
async fn a_growing_log_is_cosigned() {
    let w = witness();
    let (_, first) = log(3);
    w.cosign(&first, 0, &[]).await.expect("first checkpoint");

    let (leaves, second) = log(5);
    let proof = merkle::consistency_proof(&leaves, 3);
    w.cosign(&second, first.size, &proof)
        .await
        .expect("an extension");

    assert_eq!(w.last_seen("plane-a").map(|(n, _)| n), Some(5));
}

/// **A log that shrank is refused.**
///
/// Runs were removed. This is the case an operator auditing its own store
/// structurally cannot catch: the smaller log is internally perfect, and
/// nothing inside it remembers the runs that are gone.
#[tokio::test]
async fn a_shrunken_log_is_refused() {
    let w = witness();
    let (_, big) = log(5);
    w.cosign(&big, 0, &[]).await.expect("first checkpoint");

    let (_, small) = log(3);
    match w.cosign(&small, big.size, &[]).await {
        Err(WitnessError::Shrank { seen, offered, .. }) => {
            assert_eq!((seen, offered), (5, 3), "the refusal must name both sizes");
        }
        Err(other) => panic!("wrong refusal: {other}"),
        Ok(_) => panic!("a witness cosigned a log that lost two runs"),
    }
}

/// **The split view: two histories of one log cannot both be cosigned.**
///
/// The forked checkpoint is the *same size* as the one already cosigned, so
/// nothing about its shape is suspicious — only the witness's memory of a
/// different root exposes it. Without that memory an operator can hand one
/// history to an auditor and another to a regulator, and both verify.
#[tokio::test]
async fn a_forked_history_is_refused() {
    let w = witness();
    let (_, real) = log(4);
    w.cosign(&real, 0, &[]).await.expect("the real history");

    let forged = Checkpoint {
        origin: "plane-a".into(),
        size: 4,
        root: Digest::of(b"a different history of the same four runs"),
    };
    match w.cosign(&forged, 4, &[]).await {
        Err(WitnessError::Forked { seen, offered, .. }) => {
            assert_eq!((seen, offered), (4, 4), "a fork can be the same size");
        }
        Err(other) => panic!("wrong refusal: {other}"),
        Ok(_) => panic!("a witness cosigned a second, contradictory history"),
    }
}

/// An extension without a valid proof is refused, not trusted.
///
/// The operator supplies the proof because only the operator has the log. That
/// is safe *because* an absent or forged one fails here — otherwise "extends"
/// would mean "claims to extend".
#[tokio::test]
async fn an_extension_without_a_proof_is_refused() {
    let w = witness();
    let (_, first) = log(3);
    w.cosign(&first, 0, &[]).await.expect("first checkpoint");

    let (_, second) = log(6);
    match w.cosign(&second, 3, &[]).await {
        Err(WitnessError::ProofMissing { seen, .. }) => assert_eq!(seen, 3),
        Err(other) => panic!(
            "a missing proof must be reported as such, not as {other} — a caller \
             that forgot the proof and a history that does not extend are \
             different problems"
        ),
        Ok(_) => panic!("a growth claim with no proof was taken on trust"),
    }
}

/// A proof that is present but wrong is a fork, not a missing proof.
///
/// The pair with the check above: if either collapsed into the other, one of
/// the two diagnoses would be permanently wrong.
#[tokio::test]
async fn a_forged_proof_is_reported_as_a_fork() {
    let w = witness();
    let (_, first) = log(3);
    w.cosign(&first, 0, &[]).await.expect("first checkpoint");

    let (_, second) = log(6);
    let nonsense = vec![Digest::of(b"not a real audit path")];
    match w.cosign(&second, 3, &nonsense).await {
        Err(WitnessError::Forked { .. }) => {}
        Err(other) => panic!("a forged proof was reported as {other}"),
        Ok(_) => panic!("a forged proof was accepted"),
    }
}

/// Re-submitting the same checkpoint is not a fork.
///
/// An operator polling a witness, or retrying after a timeout, sends the same
/// checkpoint twice. Treating that as a contradiction would make the mechanism
/// unusable and train people to ignore its refusals.
#[tokio::test]
async fn resubmitting_the_same_checkpoint_is_allowed() {
    let w = witness();
    let (_, cp) = log(4);
    w.cosign(&cp, 0, &[]).await.expect("first");
    w.cosign(&cp, 4, &[])
        .await
        .expect("the very same checkpoint again");
}

/// A witness that cannot sign says so, and does not return a cosignature.
///
/// Once the signing key may live in a KMS, signing acquires a failure mode it
/// never had with a local key: throttled, unreachable, revoked. The dangerous
/// handling is the quiet one — a `cosign` that returned successfully having
/// signed nothing, or that fabricated bytes, would be indistinguishable to an
/// auditor from a witness that was never asked. That is precisely the state
/// witnessing exists to rule out.
#[tokio::test]
async fn a_witness_that_cannot_sign_reports_it() {
    use agentplane::core::{CheckpointSigner, KeyId, SignError};

    /// A KMS having a bad day.
    #[derive(Debug)]
    struct Unreachable;

    #[async_trait::async_trait]
    impl CheckpointSigner for Unreachable {
        fn key_id(&self) -> KeyId {
            "kms-key".into()
        }
        async fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
            Err(SignError::Unavailable("connection reset".into()))
        }
    }

    let w = MemoryWitness::new(Arc::new(Unreachable), observed()).expect("a non-zero instant");
    let (_, cp) = log(1);

    match w.cosign(&cp, 0, &[]).await {
        Err(WitnessError::Unavailable(detail)) => {
            assert!(
                detail.contains("connection reset"),
                "the operator needs to know why: {detail}"
            );
        }
        Err(e) => panic!("wrong error: {e}"),
        Ok(_) => panic!(
            "a cosignature came back from a signer that produced nothing — an \
             auditor would read that as a witness having vouched"
        ),
    }
}

/// A refused key is reported as refused, naming the key.
#[tokio::test]
async fn a_revoked_signing_key_names_itself() {
    use agentplane::core::{CheckpointSigner, KeyId, SignError};

    #[derive(Debug)]
    struct Revoked;

    #[async_trait::async_trait]
    impl CheckpointSigner for Revoked {
        fn key_id(&self) -> KeyId {
            "retired-key".into()
        }
        async fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
            Err(SignError::Refused {
                key_id: "retired-key".into(),
                detail: "key is scheduled for deletion".into(),
            })
        }
    }

    let w = MemoryWitness::new(Arc::new(Revoked), observed()).expect("a non-zero instant");
    let err = w
        .cosign(&log(1).1, 0, &[])
        .await
        .expect_err("a revoked key must not yield a cosignature");
    let text = err.to_string();
    assert!(
        text.contains("retired-key") && text.contains("scheduled for deletion"),
        "a refusal must name the key and the reason, or rotation is guesswork: {text}"
    );
}

// ── The signed note: the artifact that leaves the operator's control ────────

/// A checkpoint round-trips through the interoperable envelope.
#[test]
fn a_signed_note_round_trips() {
    use agentplane::journal::{NoteSignature, SignedNote};

    let (_, cp) = log(3);
    let note = SignedNote::new(cp.to_note())
        .expect("a checkpoint body is a valid note body")
        .with_signature(NoteSignature {
            name: "plane-a".into(),
            key_id: [0xDE, 0xAD, 0xBE, 0xEF],
            signature: vec![1, 2, 3, 4, 5],
        })
        .expect("a well-formed key name")
        .with_signature(NoteSignature {
            name: "witness-1".into(),
            key_id: [0x01, 0x02, 0x03, 0x04],
            signature: vec![9, 9],
        })
        .expect("a well-formed key name");

    let back = SignedNote::parse(&note.to_wire()).expect("parse");
    assert_eq!(back, note, "the envelope did not survive a round trip");

    // Cosignatures accumulate rather than replace: the whole value of
    // witnessing is several independent parties signing *the same bytes*.
    assert_eq!(back.signatures.len(), 2);
    assert_eq!(back.text, cp.to_note());
}

/// A hyphen is not an em dash.
///
/// The two are indistinguishable in most terminals, diffs and code review, so
/// this is the interop bug that survives every human check and fails at the
/// witness. Accepting it here would produce notes that half the ecosystem
/// rejects.
#[test]
fn a_hyphen_is_not_a_signature_line() {
    use agentplane::journal::SignedNote;

    let (_, cp) = log(1);
    let wire = format!("{}\n- plane-a 3q2+7wECAwQF\n", cp.to_note());
    let err = SignedNote::parse(&wire)
        .expect_err("a hyphen must not be accepted where the format specifies U+2014");
    assert!(
        err.to_string().contains("em dash"),
        "the error must name the character, since the two look identical: {err}"
    );
}

/// The body's trailing newline is part of what gets signed.
#[test]
fn a_body_without_its_trailing_newline_is_refused() {
    use agentplane::journal::SignedNote;

    let err = SignedNote::new("example.com/plane-a\n3\nabc")
        .expect_err("a body with no trailing newline signs different bytes than a verifier hashes");
    assert!(err.to_string().contains("newline"), "got: {err}");

    // And the separator is not part of the body: a parsed note's text carries
    // its own newline and no more.
    let (_, cp) = log(1);
    let note = SignedNote::new(cp.to_note()).expect("valid");
    let back = SignedNote::parse(&note.to_wire()).expect("parse");
    assert!(back.text.ends_with('\n'));
    assert!(
        !back.text.ends_with("\n\n"),
        "the separating blank line was absorbed into the signed body, so every \
         signature would cover bytes the verifier does not hash"
    );
}

/// The key id is derived the way the specification says.
#[test]
fn the_key_id_follows_the_specification() {
    use agentplane::journal::key_id;
    use sha2::{Digest as _, Sha256};

    let (name, alg, public) = ("plane-a", 0x01u8, b"public-key-bytes".as_slice());

    // SHA-256(name ‖ 0x0A ‖ signature type ‖ public key)[..4]
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([0x0A]);
    h.update([alg]);
    h.update(public);
    let expected = &h.finalize()[..4];

    assert_eq!(
        key_id(name, alg, public).as_slice(),
        expected,
        "a key id computed differently addresses a different key, so every \
         signature would be attributed to nobody"
    );
}

/// The base64 is RFC 4648, checked against the RFC's own vectors.
///
/// A round trip proves the encoder and decoder agree with *each other*, which a
/// pair of matching mistakes satisfies perfectly. The note format's whole
/// purpose is that other implementations read it, so the only test that means
/// anything compares against values this project did not compute.
#[test]
fn the_note_payload_is_rfc4648_base64() {
    use agentplane::journal::{NoteSignature, SignedNote};

    // RFC 4648 §10: "foobar" encodes to "Zm9vYmFy", and the padded cases are
    // where hand-rolled encoders go wrong.
    for (payload, expected) in [
        (b"foobar".as_slice(), "Zm9vYmFy"),
        (b"fooba".as_slice(), "Zm9vYmE="),
        (b"foob".as_slice(), "Zm9vYg=="),
        // Indices 62 and 63 — the *only* two positions where the standard
        // alphabet differs from the URL-safe one. Without a vector that reaches
        // them, this test passes just as happily against base64url, which no
        // witness would accept. The first version of it did exactly that.
        ([0xFB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF].as_slice(), "+///////"),
        ([0xFF; 6].as_slice(), "////////"),
    ] {
        let note = SignedNote::new("log\n1\nx\n")
            .expect("valid")
            .with_signature(NoteSignature {
                name: "k".into(),
                key_id: [payload[0], payload[1], payload[2], payload[3]],
                signature: payload[4..].to_vec(),
            })
            .expect("a well-formed key name");
        let wire = note.to_wire();
        assert!(
            wire.contains(expected),
            "payload {payload:?} must encode to {expected}, but the wire form was:\n{wire}"
        );
        // Round-tripped only where the payload is a *valid* one. Four bytes is
        // a key id with no signature, which the parser rightly refuses — so
        // that case checks the encoder alone.
        if payload.len() > 4 {
            let back = SignedNote::parse(&wire).expect("parse");
            let s = &back.signatures[0];
            let mut round = s.key_id.to_vec();
            round.extend_from_slice(&s.signature);
            assert_eq!(round, payload, "decode disagreed with encode");
        }
    }
}

/// A note body containing a blank line is refused at construction.
///
/// `parse` splits at the first blank line, so such a body cannot be read back
/// as itself — and every signature over it would cover more bytes than a
/// verifier hashes. The note looks perfectly well-formed until somebody checks
/// a signature, which is why it is caught when it is built.
#[test]
fn a_body_with_a_blank_line_cannot_round_trip_and_is_refused() {
    use agentplane::journal::SignedNote;

    let err = SignedNote::new("example.com/log\n\n42\n")
        .expect_err("a body containing the separator cannot round-trip");
    assert!(
        err.to_string().contains("blank line"),
        "the refusal must name what is wrong: {err}"
    );

    // The ordinary shape is unaffected: a checkpoint body is three lines.
    SignedNote::new(log(1).1.to_note()).expect("a checkpoint body is valid");
}

/// An unseen origin is at size zero, not "whatever you say".
///
/// The in-process witness stands in for the remote one, so it has to refuse the
/// same submissions. Treating an unknown origin as accepting any `old_size`
/// made it *more permissive* than the thing it models — a submission would pass
/// here and come back 409 in production.
#[tokio::test]
async fn an_unseen_origin_starts_at_zero() {
    let w = witness();
    let (_, cp) = log(4);

    match w.cosign(&cp, 3, &[]).await {
        Err(WitnessError::Stale { witness_size, .. }) => {
            assert_eq!(witness_size, 0, "an unseen log has no entries");
        }
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(_) => panic!(
            "a first submission claiming to extend from size 3 was accepted — the \
             remote witness would answer 409"
        ),
    }

    // Claiming zero is the honest first submission, and must work.
    w.cosign(&cp, 0, &[])
        .await
        .expect("a first checkpoint extends from nothing");
}

// ── Quorum: the policy half ─────────────────────────────────────────────────
//
// The number of cosignatures that suffice is a trust decision only a
// deployment can make. What the runtime owns is making the declared number
// enforceable and its shortfall loud — and never letting a met quorum silence
// a witness that remembers a different history.

/// A witness that is down. Routine, not an integrity event.
#[derive(Debug)]
struct Down;

#[async_trait::async_trait]
impl Witness for Down {
    async fn cosign(
        &self,
        _checkpoint: &Checkpoint,
        _old_size: u64,
        _proof: &[Digest],
    ) -> Result<agentplane::journal::Cosignature, WitnessError> {
        Err(WitnessError::Unavailable("connection refused".into()))
    }
}

/// Seal `n` runs so the store has a real log to prove consistency over.
async fn sealed_store(n: usize) -> Arc<agentplane::store::RedbStore> {
    let store = Arc::new(agentplane::store::RedbStore::open_in_memory().expect("store"));
    seal_more(&store, n).await;
    store
}

/// Seal `n` more runs into `store`.
async fn seal_more(store: &agentplane::store::RedbStore, n: usize) {
    use agentplane::journal::{Append, JournalStore, RecordKind};
    for _ in 0..n {
        let run = agentplane::RunId::generate();
        let lease = store
            .acquire(run, "w", std::time::Duration::from_mins(1))
            .await
            .expect("lease");
        store
            .append(
                lease.epoch,
                vec![Append::new(
                    run,
                    RecordKind::RunAdmitted {
                        capability: "witnessed".into(),
                        governed_by: None,
                        input_label: agentplane::core::Label::trusted(),
                        input_field_labels: std::collections::BTreeMap::new(),
                        input: serde_json::Value::Null,
                        policy_bundle: None,
                        canon: agentplane::core::canon::VERSION,
                        idempotency_key: None,
                        admitted_by: None,
                        served_unchained: false,
                        plane_chain: false,
                        conversation: None,
                    },
                )],
            )
            .await
            .expect("append");
        let head = store.head(run).await.expect("head");
        let concluded = RecordKind::RunConcluded {
            output: None,
            outcome: "succeeded".into(),
            reason: None,
            exhaustion: None,
            live_spend: agentplane::core::Spend::default(),
            chain_head: head.hash,
        };
        store
            .append(lease.epoch, vec![Append::new(run, concluded)])
            .await
            .expect("conclude");
        store
            .seal(run, lease.epoch, "succeeded")
            .await
            .expect("seal");
    }
}

/// Enough fresh witnesses cosign, and the report says nothing needs a person.
#[tokio::test]
async fn a_met_quorum_with_no_refusals_needs_nobody() {
    use agentplane::journal::{JournalStore, WitnessQuorum, cosign_quorum};

    let store = sealed_store(3).await;
    let cp = store.checkpoint().await.expect("checkpoint");
    let witnesses: Vec<Arc<dyn Witness>> =
        vec![Arc::new(witness_as("w-1")), Arc::new(witness_as("w-2"))];

    let outcome = cosign_quorum(
        store.as_ref(),
        &cp,
        &witnesses,
        WitnessQuorum::of(2).expect("two"),
    )
    .await
    .expect("submission");

    assert!(outcome.met(), "two fresh witnesses did not cosign");
    assert_eq!(outcome.shortfall(), 0);
    assert!(!outcome.needs_attention());
    assert_eq!(outcome.cosignatures.len(), 2);
}

/// A shortfall is a finding, not a log line: the declared bar was not reached.
#[tokio::test]
async fn a_shortfall_demands_attention_and_says_how_much() {
    use agentplane::journal::{JournalStore, WitnessQuorum, cosign_quorum};

    let store = sealed_store(2).await;
    let cp = store.checkpoint().await.expect("checkpoint");
    let witnesses: Vec<Arc<dyn Witness>> = vec![Arc::new(witness()), Arc::new(Down)];

    let outcome = cosign_quorum(
        store.as_ref(),
        &cp,
        &witnesses,
        WitnessQuorum::of(2).expect("two"),
    )
    .await
    .expect("submission");

    assert!(!outcome.met());
    assert_eq!(outcome.shortfall(), 1);
    assert!(outcome.needs_attention());
    assert_eq!(
        outcome.routine.len(),
        1,
        "the outage is routine, on the record"
    );
    assert!(outcome.integrity.is_empty(), "an outage is not a fork");
}

/// **A met quorum does not silence a fork.** One witness among three remembers
/// a different history at this size; two honest cosigners are not a reason to
/// look away from the third — they may simply never have seen what it saw.
#[tokio::test]
async fn a_fork_report_survives_a_met_quorum() {
    use agentplane::journal::{JournalStore, WitnessQuorum, cosign_quorum};

    let store = sealed_store(3).await;
    let cp = store.checkpoint().await.expect("checkpoint");

    // This witness cosigned a *different* history of the same origin and size.
    let poisoned = witness();
    let forged = Checkpoint {
        origin: cp.origin.clone(),
        size: cp.size,
        root: Digest::of(b"a history that never happened"),
    };
    poisoned
        .cosign(&forged, 0, &[])
        .await
        .expect("the forged history is internally consistent");

    let witnesses: Vec<Arc<dyn Witness>> = vec![
        Arc::new(witness_as("w-1")),
        Arc::new(witness_as("w-2")),
        Arc::new(poisoned),
    ];
    let outcome = cosign_quorum(
        store.as_ref(),
        &cp,
        &witnesses,
        WitnessQuorum::of(2).expect("two"),
    )
    .await
    .expect("submission");

    assert!(outcome.met(), "the two honest witnesses cosigned");
    assert_eq!(outcome.integrity.len(), 1, "the fork is on the record");
    assert!(
        matches!(outcome.integrity[0].1, WitnessError::Forked { .. }),
        "wrong classification: {:?}",
        outcome.integrity[0].1
    );
    assert!(
        outcome.needs_attention(),
        "a met quorum silenced a fork report — the alarm witnessing exists for"
    );
}

/// The stale answer heals itself: the witness names its cursor, the caller
/// builds the proof from there, and the retry cosigns. The C2SP 409 dance.
#[tokio::test]
async fn a_stale_witness_is_healed_with_a_proof_from_its_cursor() {
    use agentplane::journal::{Append, JournalStore, RecordKind, WitnessQuorum, cosign_quorum};

    let store = sealed_store(1).await;
    let early = store.checkpoint().await.expect("first checkpoint");
    let w = Arc::new(witness());
    w.cosign(&early, 0, &[]).await.expect("first sight");

    // The log grows while the witness is not looking.
    for _ in 0..2 {
        let run = agentplane::RunId::generate();
        let lease = store
            .acquire(run, "w", std::time::Duration::from_mins(1))
            .await
            .expect("lease");
        store
            .append(
                lease.epoch,
                vec![Append::new(
                    run,
                    RecordKind::RunAdmitted {
                        capability: "witnessed".into(),
                        governed_by: None,
                        input_label: agentplane::core::Label::trusted(),
                        input_field_labels: std::collections::BTreeMap::new(),
                        input: serde_json::Value::Null,
                        policy_bundle: None,
                        canon: agentplane::core::canon::VERSION,
                        idempotency_key: None,
                        admitted_by: None,
                        served_unchained: false,
                        plane_chain: false,
                        conversation: None,
                    },
                )],
            )
            .await
            .expect("append");
        let head = store.head(run).await.expect("head");
        let concluded = RecordKind::RunConcluded {
            output: None,
            outcome: "succeeded".into(),
            reason: None,
            exhaustion: None,
            live_spend: agentplane::core::Spend::default(),
            chain_head: head.hash,
        };
        store
            .append(lease.epoch, vec![Append::new(run, concluded)])
            .await
            .expect("conclude");
        store
            .seal(run, lease.epoch, "succeeded")
            .await
            .expect("seal");
    }
    let late = store.checkpoint().await.expect("grown checkpoint");

    let witnesses: Vec<Arc<dyn Witness>> = vec![w];
    let outcome = cosign_quorum(
        store.as_ref(),
        &late,
        &witnesses,
        WitnessQuorum::of(1).expect("one"),
    )
    .await
    .expect("submission");

    assert!(
        outcome.met(),
        "the stale cursor was not healed: routine {:?}, integrity {:?}",
        outcome.routine,
        outcome.integrity
    );
    assert!(!outcome.needs_attention());
}

/// **A cosignature is the timestamped `cosignature/v1` statement, and a real
/// verifier can check it.**
///
/// The one property most tests in this file cannot touch: *which bytes* the
/// signature is over. A test that asks whether a cosignature came back is
/// answered just as readily by a signature over the wrong message —
/// sixty-four bytes, the right algorithm, the right key, verifying nowhere.
/// C2SP `tlog-cosignature` names the message: `cosignature/v1`, a `time`
/// line, then the note body — never the bare note text, which is what a
/// *log's own* signature covers. The domain separation is the whole
/// difference between "this log claims this history" and "somebody else
/// watched it grow", and a witness whose signature drops it has made the
/// first claim while being recorded as the second.
///
/// So this checks against `ed25519_dalek` directly rather than against
/// anything in this crate: a verifier written here would inherit whatever
/// mistake the signer makes, and only an outside authority breaks that tie.
#[tokio::test]
#[cfg(feature = "signing")]
async fn a_cosignature_verifies_as_cosignature_v1_over_the_note_text() {
    use agentplane::policy::Ed25519Signer;
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

    let signer = Arc::new(Ed25519Signer::new("witness-1", &[3u8; 32]));
    let public = VerifyingKey::from_bytes(&signer.verifying_key()).expect("a valid key");
    let w = MemoryWitness::new(signer, observed()).expect("a non-zero instant");

    let (_, cp) = log(4);
    let co = w.cosign(&cp, 0, &[]).await.expect("a first checkpoint");

    // The payload is the timestamp, then the signature — and the timestamp is
    // the instant the caller supplied, never zero. `tlog-witness`: *the
    // cosignature MUST NOT omit the timestamp, i.e. the timestamp MUST NOT be
    // zero*, so a witness that sends one produces bytes a conformant verifier
    // discards — including this crate's own client.
    assert_eq!(co.signature.len(), 8 + 64, "timestamp, then signature");
    let (stamp, sig) = co.signature.split_at(8);
    let timestamp = u64::from_be_bytes(stamp.try_into().expect("eight bytes"));
    assert_eq!(
        timestamp,
        u64::try_from(observed().unix_timestamp()).expect("a positive instant"),
        "the cosignature claims a different observation time than the caller gave"
    );
    assert_ne!(timestamp, 0, "the one value the specification forbids");
    let signature = Signature::from_slice(sig).expect("a sixty-four byte signature");

    let note = cp.to_note();
    let message = format!("cosignature/v1\ntime {timestamp}\n{note}");
    public
        .verify(message.as_bytes(), &signature)
        .expect("the cosignature must verify over the cosignature/v1 message");

    // The negative half names the near-miss: a signature over the bare note
    // text is a *log* signature's shape, and counting one as a cosignature
    // would let the log vouch for itself.
    assert!(
        public.verify(note.as_bytes(), &signature).is_err(),
        "the signature covers the bare note text — the log's own claim, not a \
         witness's observation of it"
    );

    // And it is a statement about *this* checkpoint, not about checkpoints.
    let (_, other) = log(5);
    assert!(
        public
            .verify(
                format!("cosignature/v1\ntime {timestamp}\n{}", other.to_note()).as_bytes(),
                &signature
            )
            .is_err(),
        "a cosignature that verifies over a different checkpoint is not evidence of \
         anything"
    );
}

/// **One base64 spelling per value, because the signature covers the text.**
///
/// A lax decoder is normally a shrug. Here it is not: a signed note's
/// signature is over its *bytes*, so if several texts decode to one checkpoint
/// then an operator holds several artifacts that all verify and all name the
/// same history — a split view assembled out of encoding slack, with no
/// rewritten log anywhere to find. There were two decoders in this crate,
/// hand-rolled and disagreeing: one stopped at the first `=` wherever it fell,
/// the other deleted every `=` first, so `AB=CD` meant `AB` in one file and
/// `ABCD` in the other.
#[test]
fn a_checkpoint_has_exactly_one_spelling() {
    let root = merkle::root(&[merkle::leaf_hash(&Digest::of(b"run-0"))]);
    let canonical = Checkpoint {
        origin: "example.com/plane-a".into(),
        size: 1,
        root,
    }
    .to_note();

    // The positive half, so what follows is a canonicity rule rather than a
    // parser that has stopped working.
    let back = Checkpoint::from_note(&canonical).expect("its own note must parse");
    assert_eq!(
        back.to_note(),
        canonical,
        "the note must round-trip byte for byte"
    );

    let b64_root = canonical.lines().nth(2).expect("three lines").to_owned();
    for (label, note) in [
        (
            "no trailing newline — the newline is part of what gets signed",
            canonical.trim_end_matches('\n').to_owned(),
        ),
        (
            "carriage returns, which `lines()` silently eats",
            canonical.replace('\n', "\r\n"),
        ),
        (
            "a fourth line, which a parser reading only three would ignore",
            format!("{canonical}extra\n"),
        ),
        (
            "a leading zero on the size",
            format!("example.com/plane-a\n01\n{b64_root}\n"),
        ),
        (
            "a signed size",
            format!("example.com/plane-a\n+1\n{b64_root}\n"),
        ),
        (
            "a padded size",
            format!("example.com/plane-a\n 1\n{b64_root}\n"),
        ),
        (
            "an empty origin, which names no log",
            format!("\n1\n{b64_root}\n"),
        ),
        (
            "an unpadded root",
            format!(
                "example.com/plane-a\n1\n{}\n",
                b64_root.trim_end_matches('=')
            ),
        ),
        (
            "padding in the middle of the root",
            format!(
                "example.com/plane-a\n1\n{}={}\n",
                &b64_root[..4],
                &b64_root[5..]
            ),
        ),
        (
            "a stray character past the last whole quad",
            format!("example.com/plane-a\n1\n{b64_root}A\n"),
        ),
    ] {
        let parsed = Checkpoint::from_note(&note);
        assert!(
            parsed.is_err(),
            "a note with {label} parsed to a checkpoint, so two texts name one \
             history and both of them verify:\n{note:?}"
        );
    }

    // The trailing-bit rule, which is the subtle one. The root's last base64
    // character carries four bits of padding; a decoder that ignores them
    // accepts sixteen spellings of every 32-byte root.
    let mut chars: Vec<char> = b64_root.chars().collect();
    let last = chars.len() - 2;
    let alphabet: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .chars()
        .collect();
    let index = alphabet
        .iter()
        .position(|c| *c == chars[last])
        .expect("in the alphabet");
    // Flip a padding bit: same 32 bytes, different text.
    chars[last] = alphabet[index ^ 1];
    let twin: String = chars.into_iter().collect();
    assert_ne!(twin, b64_root, "the twin must be a different string");
    let note = format!("example.com/plane-a\n1\n{twin}\n");
    assert!(
        Checkpoint::from_note(&note).is_err(),
        "a root whose unused trailing bits are not zero decoded to the same 32 bytes \
         as the canonical spelling, so one checkpoint has sixteen signed texts"
    );
}

/// **A key name is structure, not a label.**
///
/// The signature line is `— <name> <base64>`: space-delimited, newline
/// terminated, em-dash introduced. A name carrying any of those three
/// serialises without complaint and reads back as something else — a
/// different name, a truncated payload, or an extra signature line nobody
/// wrote. The rule was written on the field's doc comment and enforced
/// nowhere, so the only thing standing between an operator and a checkpoint
/// no auditor can parse was that nobody had typed a space yet.
#[test]
fn a_key_name_that_would_break_the_line_is_refused() {
    use agentplane::journal::{NoteSignature, SignedNote};

    let sig = |name: &str| NoteSignature {
        name: name.into(),
        key_id: [1, 2, 3, 4],
        signature: vec![7; 64],
    };

    // The positive half, so this is a rule about names rather than a writer
    // that has stopped accepting them.
    SignedNote::new("log\n1\nx\n")
        .expect("valid")
        .with_signature(sig("example.com/witness-1"))
        .expect("an ordinary name must still be accepted");

    for name in [
        "",
        "two words",
        "trailing ",
        "with\nnewline",
        "with\ttab",
        "\u{2014}dash",
        "with\u{0}nul",
        // `signed-note` forbids a `+` in a key name.
        "with+plus",
    ] {
        let note = SignedNote::new("log\n1\nx\n")
            .expect("valid")
            .with_signature(sig(name));
        assert!(
            note.is_err(),
            "the name {name:?} was accepted; written out it produces a line that reads \
             back as something other than what was signed"
        );
    }

    // And the reader holds the same rule, or a note that parses can be written
    // back out as one that does not.
    for wire in [
        "log\n1\nx\n\n\u{2014}  AQIDBAUGBwg=\n",
        "log\n1\nx\n\n\u{2014} \u{2014}name AQIDBAUGBwg=\n",
    ] {
        assert!(
            SignedNote::parse(wire).is_err(),
            "a wire note with an unwritable key name parsed: {wire:?}"
        );
    }
}

/// **One malformed first submission must not page an operator forever.**
///
/// A witness has nothing to check a *first* checkpoint against — that is the
/// whole shape of the problem it solves — so it records what it is given and
/// holds everything afterwards to it. A size-0 checkpoint carrying a root the
/// empty tree does not have names a log that cannot exist, and once it is
/// remembered no honest checkpoint can ever extend it. Every later submission
/// then fails consistency and is reported as `Forked`: the integrity bucket,
/// permanently, for this origin, bought with one malformed request and
/// indistinguishable from the split view witnessing exists to catch.
///
/// The refusal is at the door rather than at the second submission, because by
/// the second submission the damage is the memory, not the request.
#[tokio::test]
async fn an_incoherent_checkpoint_is_refused_before_it_is_remembered() {
    let w = witness();
    let poison = Checkpoint {
        origin: "plane-a".into(),
        size: 0,
        root: Digest::of(b"a root no empty log ever had"),
    };

    let err = w
        .cosign(&poison, 0, &[])
        .await
        .expect_err("a size-0 checkpoint with a non-empty root must not be cosigned");
    assert!(
        !matches!(err, WitnessError::Forked { .. }),
        "an incoherent request is a bad request, not a forked history"
    );

    // The point of refusing early: the origin is still usable. Left
    // remembered, the honest log below could never be cosigned again.
    let (_, cp) = log(3);
    w.cosign(&cp, 0, &[])
        .await
        .expect("the origin must still be usable after refusing a malformed submission");
    assert_eq!(
        w.last_seen("plane-a").map(|(size, _)| size),
        Some(3),
        "the witness remembered the malformed checkpoint instead of the real one"
    );

    // The positive half: an *honest* empty checkpoint is fine, and is what a
    // fresh log actually submits.
    let fresh = witness();
    let empty = Checkpoint {
        origin: "plane-b".into(),
        size: 0,
        root: merkle::empty_root(),
    };
    fresh
        .cosign(&empty, 0, &[])
        .await
        .expect("a genuinely empty log's checkpoint is coherent and must be cosigned");
}

// ── The door ────────────────────────────────────────────────────────────────
//
// Every mechanism above was reachable only by writing Rust: `cosign_quorum`,
// `WitnessQuorum::met`, `QuorumOutcome::needs_attention` and the whole HTTP
// client had no caller in the crate outside these tests, while the CLI's own
// `--checkpoint` help told an operator to supply "one a witness cosigned".
// A control whose only caller is a test is a requirement that reads as met.

/// A plane built with witnesses cosigns its own checkpoint on the sweep.
#[tokio::test]
async fn a_plane_with_witnesses_anchors_its_history_on_the_sweep() {
    use agentplane::journal::{JournalStore, WitnessQuorum};

    let store = sealed_store(2).await;
    let w = Arc::new(witness());
    let witnesses: Vec<Arc<dyn Witness>> = vec![Arc::clone(&w) as Arc<dyn Witness>];
    let rt = agentplane::Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .witnesses(witnesses, WitnessQuorum::of(1).expect("one"))
        .build();

    let cp = store.checkpoint().await.expect("checkpoint");
    let report = rt
        .sweep(observed(), std::time::Duration::from_secs(60))
        .await
        .expect("a sweep");
    assert_eq!(
        report.cosignatures, 1,
        "the sweep did not submit: {report:?}"
    );
    assert_eq!(report.witness_shortfall, 0, "{report:?}");
    assert_eq!(
        w.last_seen(&cp.origin),
        Some((cp.size, cp.root)),
        "the witness holds nothing for this log, so nothing outside the plane \
         knows what its history looked like"
    );

    // A second sweep over an unchanged log submits nothing. Resubmitting a
    // checkpoint no witness's answer could differ on is chatter, and it would
    // make every tick non-quiet.
    let again = rt
        .sweep(observed(), std::time::Duration::from_secs(60))
        .await
        .expect("a second sweep");
    assert_eq!(
        again.cosignatures, 0,
        "an unchanged log was submitted again: {again:?}"
    );
    assert!(
        again.is_quiet(),
        "a tick that did nothing is not quiet: {again:?}"
    );
}

/// A shortfall is a report an operator must clear, never a silent tick.
#[tokio::test]
async fn a_witness_that_cannot_be_reached_is_a_shortfall_on_the_report() {
    use agentplane::journal::{JournalStore, WitnessQuorum};

    let store = sealed_store(2).await;
    let witnesses: Vec<Arc<dyn Witness>> = vec![Arc::new(Down)];
    let rt = agentplane::Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .witnesses(witnesses, WitnessQuorum::of(1).expect("one"))
        .build();

    let report = rt
        .sweep(observed(), std::time::Duration::from_secs(60))
        .await
        .expect("a sweep");
    assert_eq!(report.cosignatures, 0, "{report:?}");
    assert_eq!(report.witness_shortfall, 1, "{report:?}");
    assert!(
        report.needs_attention(),
        "a plane running with less evidence than it declared it required read as \
         a quiet tick: {report:?}"
    );

    // And the shortfall does not latch: the next sweep asks again, because the
    // log still has not been anchored.
    let again = rt
        .sweep(observed(), std::time::Duration::from_secs(60))
        .await
        .expect("a second sweep");
    assert_eq!(
        again.witness_shortfall, 1,
        "a round that fell short was recorded as submitted, so the plane stopped \
         asking: {again:?}"
    );
}

/// A quorum nothing can reach is refused at build.
#[test]
fn a_quorum_no_round_can_meet_is_refused_before_the_plane_runs() {
    use agentplane::journal::WitnessQuorum;

    let store = Arc::new(agentplane::store::RedbStore::open_in_memory().expect("store"));
    let witnesses: Vec<Arc<dyn Witness>> = vec![Arc::new(witness())];
    let refused = agentplane::Runtime::builder(
        Arc::clone(&store) as Arc<dyn agentplane::journal::JournalStore>
    )
    .witnesses(witnesses, WitnessQuorum::of(2).expect("two"))
    .try_build()
    .expect_err("two cosignatures from one witness is a bar no round can clear");
    assert!(
        matches!(
            refused,
            agentplane::runtime::BuildError::WitnessQuorumUnreachable {
                declared: 2,
                configured: 1
            }
        ),
        "wrong refusal: {refused}"
    );
}

/// Two witnesses at one size with two different roots is the finding; every
/// other disagreement is not.
///
/// The negative halves carry the weight. Witnesses observing at *different*
/// sizes must not be reported here — they may have looked at different times,
/// and paging an operator for the system working is the failure this crate's
/// witness handling is arranged around. What that silence is **not** is a
/// verdict of agreement: two observers at different sizes may equally be on
/// two forks, and telling those apart needs a consistency proof the log has to
/// supply. That is the append-only check's job, held against every anchor —
/// see `a_fork_is_caught_by_the_shorter_anchor_the_highest_would_have_hidden`.
/// Equal size with equal roots is agreement.
#[test]
fn a_split_view_is_equal_sizes_with_unequal_roots_and_nothing_else() {
    use agentplane::core::Digest;
    use agentplane::journal::{Checkpoint, split_views};

    let cp = |size: u64, root: u8| Checkpoint {
        origin: "example.com/plane-a".into(),
        size,
        root: Digest::from_bytes([root; 32]),
    };

    // Agreement.
    assert!(
        split_views(&[("w1".to_owned(), cp(4, 1)), ("w2".to_owned(), cp(4, 1))]).is_empty(),
        "two witnesses holding the same checkpoint disagree about nothing"
    );

    // Different sizes: ordinary, and the one a false positive would ruin.
    assert!(
        split_views(&[("w1".to_owned(), cp(4, 1)), ("w2".to_owned(), cp(9, 2))]).is_empty(),
        "witnesses observing at different times were reported as a split view — \
         the alert that matters stops being believed after one of those"
    );

    // One witness cannot disagree with itself.
    assert!(
        split_views(&[("w1".to_owned(), cp(4, 1))]).is_empty(),
        "a single answer is not a disagreement"
    );

    // The real thing.
    let found = split_views(&[("w1".to_owned(), cp(4, 1)), ("w2".to_owned(), cp(4, 2))]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].size, 4);
    assert_eq!(found[0].between, ("w1".to_owned(), "w2".to_owned()));
    assert!(
        found[0].to_string().contains("two histories of one log"),
        "the message does not say what was found: {}",
        found[0]
    );

    // Pairwise, because an operator has to know which witnesses to ask.
    let three = split_views(&[
        ("w1".to_owned(), cp(4, 1)),
        ("w2".to_owned(), cp(4, 2)),
        ("w3".to_owned(), cp(4, 3)),
    ]);
    assert_eq!(
        three.len(),
        3,
        "three mutually disagreeing witnesses: {three:?}"
    );
}

// ── Freshness: a declared checkpoint interval, judged by the auditor ───────

/// The seconds `observed()` stands for, as a witness signs them.
#[cfg(feature = "signing")]
fn observed_secs() -> u64 {
    u64::try_from(observed().unix_timestamp()).expect("a positive instant")
}

/// The getter reads the instant the signature covers, and nothing else.
#[tokio::test]
#[cfg(feature = "signing")]
async fn a_cosignature_carries_the_time_its_signature_covers() {
    let (_, cp) = log(3);
    let signer = Arc::new(agentplane::policy::Ed25519Signer::new("w", &[5u8; 32]));
    let w = MemoryWitness::new(signer, observed()).expect("a witness");
    let co = w.cosign(&cp, 0, &[]).await.expect("cosigned");
    assert_eq!(
        co.timestamp(),
        Some(observed_secs()),
        "the cosignature reports a time other than the one its witness signed"
    );

    let mut zero = co.clone();
    zero.signature[..8].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(zero.timestamp(), None, "a zero time is no observation");
    let mut unbounded = co;
    unbounded.signature[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        unbounded.timestamp(),
        None,
        "past 2^63 - 1 is not a cosignature"
    );
}

/// A plane with a declared interval re-submits an unchanged log once the
/// interval passes, and not before.
#[tokio::test]
async fn an_unchanged_log_is_resubmitted_once_the_interval_passes() {
    use agentplane::journal::{JournalStore, WitnessQuorum};

    let store = sealed_store(2).await;
    let witnesses: Vec<Arc<dyn Witness>> = vec![Arc::new(witness())];
    let rt = agentplane::Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .witnesses(witnesses, WitnessQuorum::of(1).expect("one"))
        .witness_interval(std::time::Duration::from_secs(3600))
        .build();
    let tick = std::time::Duration::from_secs(60);

    let first = rt.sweep(observed(), tick).await.expect("a sweep");
    assert_eq!(first.cosignatures, 1, "{first:?}");

    let within = rt
        .sweep(observed() + time::Duration::minutes(30), tick)
        .await
        .expect("a sweep within the interval");
    assert_eq!(
        within.cosignatures, 0,
        "an unchanged log was re-submitted before its interval passed: {within:?}"
    );

    let past = rt
        .sweep(observed() + time::Duration::minutes(61), tick)
        .await
        .expect("a sweep past the interval");
    assert_eq!(
        past.cosignatures, 1,
        "an idle plane past its declared interval was not re-submitted, so its \
         witnesses' latest time goes stale while it is healthy: {past:?}"
    );
}

/// An interval with nobody to submit to is refused at build.
#[test]
fn an_interval_without_witnesses_is_refused_at_build() {
    let store = Arc::new(agentplane::store::RedbStore::open_in_memory().expect("store"));
    let refused = agentplane::Runtime::builder(
        Arc::clone(&store) as Arc<dyn agentplane::journal::JournalStore>
    )
    .witness_interval(std::time::Duration::from_secs(60))
    .try_build()
    .expect_err("an interval no witness receives is a promise nothing keeps");
    assert!(
        matches!(
            refused,
            agentplane::runtime::BuildError::IntervalWithoutWitnesses
        ),
        "wrong refusal: {refused}"
    );
}

/// Anchors from two witness keys over the store's current checkpoint, one
/// signing at `observed()` and one an hour later.
#[cfg(feature = "signing")]
async fn timed_anchors(
    store: &Arc<agentplane::store::RedbStore>,
) -> Vec<agentplane::journal::Anchor> {
    use agentplane::journal::{CosignedCheckpoint, JournalStore};

    let cp = store.checkpoint().await.expect("checkpoint");
    let mut anchors = Vec::new();
    for (name, seed, at) in [
        ("old-key", 1u8, observed()),
        ("new-key", 2u8, observed() + time::Duration::hours(1)),
    ] {
        let signer = agentplane::policy::Ed25519Signer::new(name, &[seed; 32]);
        let w = MemoryWitness::new(Arc::new(signer), at).expect("a witness");
        let co = w.cosign(&cp, 0, &[]).await.expect("cosigned");
        let answer = CosignedCheckpoint {
            checkpoint: cp.clone(),
            cosignatures: vec![co],
        };
        anchors.push(agentplane::journal::Anchor::from_cosigned(
            &answer,
            format!("witness {name}"),
        ));
    }
    anchors
}

#[cfg(feature = "signing")]
fn freshness(now: agentplane::core::Timestamp, max_age_secs: u64) -> agentplane::audit::Freshness {
    agentplane::audit::Freshness {
        now,
        max_age: std::time::Duration::from_secs(max_age_secs),
    }
}

/// Each key is judged on its own against the auditor's clock: the fresh one
/// does not excuse the stale one, and the window is stated for both.
#[tokio::test]
#[cfg(feature = "signing")]
async fn a_stale_witness_is_a_finding_and_a_fresh_one_is_not() {
    use agentplane::audit::Finding;
    use agentplane::journal::JournalStore;

    let store = sealed_store(1).await;
    let anchors = timed_anchors(&store).await;
    assert_eq!(
        anchors[0].witnessed.len(),
        1,
        "an anchor from a witness answer dropped its cosignature's time"
    );
    let journal = Arc::clone(&store) as Arc<dyn JournalStore>;
    // Ninety minutes after the first key signed: it is 90 minutes old, the
    // second 30 minutes, and the auditor allows 45.
    let now = observed() + time::Duration::minutes(90);
    let report = agentplane::audit::audit(
        &journal,
        &[],
        &agentplane::audit::Evidence {
            anchors: &anchors,
            freshness: Some(freshness(now, 45 * 60)),
            ..Default::default()
        },
    )
    .await
    .expect("an audit");

    let stale: Vec<_> = report
        .findings
        .iter()
        .filter_map(|f| match f {
            Finding::StaleWitness {
                key_id, age_secs, ..
            } => Some((key_id.as_str(), *age_secs)),
            _ => None,
        })
        .collect();
    assert_eq!(
        stale,
        vec![("old-key", 90 * 60)],
        "exactly the key older than the maximum age is a finding: {:?}",
        report.findings
    );
    assert_eq!(report.unwitnessed.len(), 2, "{:?}", report.unwitnessed);
    assert!(
        report.not_checked.iter().any(|n| n.contains("not whether")),
        "the window was not said to bound when, not whether: {:?}",
        report.not_checked
    );

    // The same anchors judged within the maximum age are fresh.
    let fresh = agentplane::audit::audit(
        &journal,
        &[],
        &agentplane::audit::Evidence {
            anchors: &anchors,
            freshness: Some(freshness(observed() + time::Duration::minutes(30), 45 * 60)),
            ..Default::default()
        },
    )
    .await
    .expect("an audit");
    assert!(
        !fresh
            .findings
            .iter()
            .any(|f| matches!(f, Finding::StaleWitness { .. })),
        "{:?}",
        fresh.findings
    );
}

/// A time ahead of the auditor's clock by more than the maximum age is a
/// finding, never fresh.
#[tokio::test]
#[cfg(feature = "signing")]
async fn a_time_in_the_auditor_s_future_is_reported() {
    use agentplane::journal::JournalStore;

    let store = sealed_store(1).await;
    let anchors = timed_anchors(&store).await;
    let report = agentplane::audit::audit(
        &(Arc::clone(&store) as Arc<dyn JournalStore>),
        &[],
        &agentplane::audit::Evidence {
            anchors: &anchors,
            freshness: Some(freshness(observed() - time::Duration::hours(2), 60)),
            ..Default::default()
        },
    )
    .await
    .expect("an audit");
    let ahead = report
        .findings
        .iter()
        .filter(|f| matches!(f, agentplane::audit::Finding::WitnessTimeAhead { .. }))
        .count();
    assert_eq!(ahead, 2, "{:?}", report.findings);
}

/// Witness times with no maximum age are not checked, never passed; and
/// `export::verify` lists them unchecked too.
#[tokio::test]
#[cfg(feature = "signing")]
async fn freshness_without_a_max_age_is_not_checked() {
    use agentplane::journal::JournalStore;

    let store = sealed_store(1).await;
    let anchors = timed_anchors(&store).await;
    let journal = Arc::clone(&store) as Arc<dyn JournalStore>;
    let report = agentplane::audit::audit(
        &journal,
        &[],
        &agentplane::audit::Evidence {
            anchors: &anchors,
            ..Default::default()
        },
    )
    .await
    .expect("an audit");
    assert!(
        report
            .not_checked
            .iter()
            .any(|n| n.starts_with("freshness")),
        "{:?}",
        report.not_checked
    );
    assert_eq!(report.unwitnessed, []);

    let mut file = Vec::new();
    agentplane::export::to_jsonl(&journal, &crate::no_cases(), &[], &mut file)
        .await
        .expect("an export");
    let verified = agentplane::export::verify(file.as_slice(), None, &anchors).expect("verify");
    assert!(
        verified
            .not_checked
            .iter()
            .any(|n| n.starts_with("freshness")),
        "verify passed freshness silently: {:?}",
        verified.not_checked
    );
}

/// **A quorum counts witness keys, not answers.** One witness configured twice
/// — two URLs for one service, one key behind two entries — answers twice and
/// is one party; a quorum of two met by it is a quorum of one.
#[tokio::test]
async fn a_quorum_counts_each_witness_key_once() {
    use agentplane::journal::{JournalStore, WitnessQuorum, cosign_quorum};

    let store = sealed_store(2).await;
    let cp = store.checkpoint().await.expect("checkpoint");

    let twice: Vec<Arc<dyn Witness>> =
        vec![Arc::new(witness_as("w-1")), Arc::new(witness_as("w-1"))];
    let outcome = cosign_quorum(
        store.as_ref(),
        &cp,
        &twice,
        WitnessQuorum::of(2).expect("two"),
    )
    .await
    .expect("submission");
    assert_eq!(outcome.cosignatures.len(), 2, "both entries answered");
    assert!(
        !outcome.met(),
        "one key answering twice met a quorum of two"
    );
    assert_eq!(outcome.shortfall(), 1);
    assert!(outcome.needs_attention());

    let distinct: Vec<Arc<dyn Witness>> =
        vec![Arc::new(witness_as("w-1")), Arc::new(witness_as("w-2"))];
    let outcome = cosign_quorum(
        store.as_ref(),
        &cp,
        &distinct,
        WitnessQuorum::of(2).expect("two"),
    )
    .await
    .expect("submission");
    assert!(outcome.met(), "two keys did not meet a quorum of two");
}

/// **A checkpoint taken before a seal is proved at its own size.** The sweep
/// takes a checkpoint, then submits it; a run sealing in between grows the log.
/// A consistency proof against the live log is a proof to a tree one leaf
/// larger than the checkpoint the witness is handed, which the witness reads
/// as a history that does not extend — a fork report over nothing but time.
#[tokio::test]
async fn a_checkpoint_taken_before_a_seal_is_proved_at_its_own_size() {
    use agentplane::journal::{JournalStore, WitnessQuorum, cosign_quorum};

    let store = sealed_store(1).await;
    let early = store.checkpoint().await.expect("first checkpoint");
    let w = Arc::new(witness_as("w-1"));
    w.cosign(&early, 0, &[]).await.expect("first sight");

    seal_more(&store, 2).await;
    let taken = store
        .checkpoint()
        .await
        .expect("the checkpoint the sweep takes");
    // The race: a run seals after the checkpoint and before the submission.
    seal_more(&store, 1).await;
    assert!(store.checkpoint().await.expect("live").size > taken.size);

    let witnesses: Vec<Arc<dyn Witness>> = vec![w];
    let outcome = cosign_quorum(
        store.as_ref(),
        &taken,
        &witnesses,
        WitnessQuorum::of(1).expect("one"),
    )
    .await
    .expect("submission");
    assert!(
        outcome.met() && outcome.integrity.is_empty(),
        "a seal landing mid-submission was reported as a fork: routine {:?}, integrity {:?}",
        outcome.routine,
        outcome.integrity
    );
}

/// One origin of each class C2SP `tlog-cosignature` forbids, and the word the
/// refusal must carry.
fn bad_origins() -> Vec<(&'static str, String, &'static str)> {
    vec![
        ("empty", String::new(), "is empty"),
        ("256 bytes", "a".repeat(256), "256 bytes"),
        ("an ASCII space", "agentplane/acme corp".into(), "' '"),
        ("U+00A0", "agentplane/acme\u{a0}corp".into(), "'\\u{a0}'"),
        (
            "U+3000",
            "agentplane/acme\u{3000}corp".into(),
            "'\\u{3000}'",
        ),
        ("a plus", "agentplane/a+b".into(), "'+'"),
        ("a newline", "agentplane\nforged".into(), "'\\n'"),
        ("a tab", "agentplane\tlog".into(), "'\\t'"),
        ("a control character", "agentplane\u{1}".into(), "'\\u{1}'"),
    ]
}

/// **Every bad origin is refused where it is made and where it is read.**
///
/// The origin is what a witness indexes its memory by and what a monitor
/// hashes into a URL, so one a conforming witness refuses is a log nobody can
/// cosign — reported, until now, as an outage. Each class is run through the
/// builder, the rule itself, the note parser, the JSON form an export header
/// and a checkpoint file share, and the witness reader; the tenant classes
/// through `TenantId`, which the origin is composed from; and a base that
/// passes alone through the composition that pushes it past the bound.
#[tokio::test]
async fn each_bad_origin_is_refused_at_the_builder_and_on_parse() {
    use agentplane::journal::JournalStore;

    let root = merkle::root(&[]);
    for (class, origin, named) in bad_origins() {
        let builder = agentplane::store::RedbStore::open_in_memory()
            .expect("store")
            .origin(origin.clone());
        let Err(refused) = builder else {
            panic!("the builder took an origin with {class}");
        };
        assert!(
            refused.to_string().contains(named),
            "{class}: the refusal does not name it: {refused}"
        );
        assert!(Checkpoint::validate_origin(&origin).is_err(), "{class}");

        let note = Checkpoint {
            origin: origin.clone(),
            size: 0,
            root,
        }
        .to_note();
        assert!(
            Checkpoint::from_note(&note).is_err(),
            "{class}: the note parser read the origin"
        );

        let json = serde_json::json!({ "origin": origin, "size": 0, "root": root });
        let parsed = serde_json::from_value::<Checkpoint>(json);
        let Err(e) = parsed else {
            panic!("{class}: a checkpoint deserialised with it");
        };
        assert!(e.to_string().contains(named), "{class}: {e}");

        #[cfg(feature = "witness-http")]
        {
            let reader = agentplane::journal::WitnessReader::new(
                "http://127.0.0.1:9",
                vec![agentplane::journal::TrustedWitness::ed25519("w", [7; 32])],
            )
            .expect("a reader");
            assert!(
                matches!(
                    reader.latest(&origin).await,
                    Err(WitnessError::BadOrigin(_))
                ),
                "{class}: the witness reader asked about it"
            );
        }
    }

    // A tenant becomes part of the origin, so the tenant classes are refused
    // there, once, before any checkpoint carries them.
    for tenant in ["acme corp", "acme\u{a0}corp", "acme\u{3000}corp", "a+b"] {
        assert!(
            matches!(
                agentplane::core::TenantId::new(tenant),
                Err(agentplane::core::TenantError::Unloggable(_))
            ),
            "the tenant {tenant:?} was accepted and would name an uncosignable log"
        );
    }

    // A base that conforms alone, and a tenant that pushes the composition
    // past the bound: refused when a checkpoint would carry it.
    let long = agentplane::store::RedbStore::open_in_memory()
        .expect("store")
        .origin("a".repeat(250))
        .expect("250 bytes conform")
        .for_tenant(agentplane::core::TenantId::new("acme-corp").expect("tenant"));
    let refused = long
        .checkpoint()
        .await
        .expect_err("a 260-byte composed origin");
    assert!(refused.to_string().contains("260 bytes"), "{refused}");
}

/// **A conforming origin round-trips.** At the bound and with multi-byte
/// characters — the bound is in bytes, not characters — through the note, the
/// JSON form, and a store's own checkpoint under a tenant.
#[tokio::test]
async fn a_conforming_origin_round_trips() {
    use agentplane::journal::JournalStore;

    let at_bound = format!("{}a", "é".repeat(127));
    assert_eq!(at_bound.len(), 255);
    for origin in [at_bound.as_str(), "example.com/log42", "agentplane/acme"] {
        let (_, mut cp) = log(3);
        cp.origin = origin.to_owned();
        assert_eq!(
            Checkpoint::from_note(&cp.to_note()).expect("its own note"),
            cp,
            "{origin}"
        );
        let json = serde_json::to_value(&cp).expect("serialises");
        assert_eq!(
            serde_json::from_value::<Checkpoint>(json).expect("its own JSON"),
            cp
        );
    }

    let store = agentplane::store::RedbStore::open_in_memory()
        .expect("store")
        .origin("a".repeat(250))
        .expect("conforms")
        .for_tenant(agentplane::core::TenantId::new("acme").expect("tenant"));
    let cp = store
        .checkpoint()
        .await
        .expect("a 255-byte composed origin");
    assert_eq!(cp.origin.len(), 255);
    assert_eq!(Checkpoint::from_note(&cp.to_note()).expect("note"), cp);
}
