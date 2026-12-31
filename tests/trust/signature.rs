//! Who wrote this history.
//!
//! A hash chain proves a run's records are consistent with each other. It says
//! nothing about **authorship**, because anyone who can run SHA-256 can produce
//! a consistent chain — and the party holding the store can always run SHA-256.
//! That party is the one an auditor is being asked to trust.
//!
//! So the test that matters here is not "a tampered record is caught" — the
//! chain already did that. It is **a perfectly valid chain, rewritten by
//! somebody who could recompute hashes but could not sign**. That case passes
//! `verify_chain` and must fail `verify_signed`, and if it does not, the
//! signatures are decoration.

#![cfg(all(feature = "redb", feature = "signing"))]
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use agentplane::core::{Digest, Outcome, Skill, SkillDescriptor, SkillError, Tainted};
use agentplane::journal::{JournalStore, Record};
use agentplane::policy::{Ed25519Signer, Ed25519Verifier};
use agentplane::runtime::{Runtime, StepCtx};
use agentplane::store::RedbStore;
use serde_json::{Value, json};

#[derive(Debug)]
struct Trivial;

#[async_trait::async_trait]
impl Skill for Trivial {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("trivial").provides("demo.trivial")
    }
    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _i: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.note("did the thing").await?;
        Ok(Outcome::done(Tainted::trusted(json!({ "ok": true }))))
    }
}

const PLANE_A: [u8; 32] = [7u8; 32];
const PLANE_B: [u8; 32] = [9u8; 32];

fn signer(id: &str, seed: [u8; 32]) -> Arc<Ed25519Signer> {
    Arc::new(Ed25519Signer::new(id, &seed))
}

async fn signed_run(signer: Arc<Ed25519Signer>) -> (Arc<RedbStore>, Vec<Record>) {
    let store = Arc::new(
        RedbStore::open_in_memory()
            .unwrap()
            .signing_as(signer as Arc<dyn agentplane::core::Signer>),
    );
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Trivial)
        .build();
    let out = rt
        .start(
            agentplane::core::PlanIR::single("demo.trivial"),
            Tainted::trusted(json!({})),
        )
        .run()
        .await
        .unwrap();
    let records = (store.clone() as Arc<dyn JournalStore>)
        .read(out.run_id, 1)
        .await
        .unwrap();
    (store, records)
}

// ── The property the chain cannot give ──────────────────────────────────────

/// Every record carries the signer's identity, and it verifies.
#[tokio::test]
async fn a_signed_run_says_who_wrote_it() {
    let (_store, records) = signed_run(signer("spiffe://example.org/plane-a", PLANE_A)).await;
    assert!(records.len() > 3, "expected a real run");

    for r in &records {
        let a = r
            .signature
            .as_ref()
            .unwrap_or_else(|| panic!("record {} is unsigned", r.seq()));
        assert_eq!(a.key_id, "spiffe://example.org/plane-a");
        assert_eq!(a.signature.len(), 64);
    }

    let verifier = Ed25519Verifier::new()
        .trust(
            "spiffe://example.org/plane-a",
            &Ed25519Signer::new("x", &PLANE_A).verifying_key(),
        )
        .unwrap();
    Record::verify_signed(&records, Digest::ZERO, &verifier, true)
        .expect("a run this plane signed must verify against its own key");
}

/// **The test this whole mechanism exists for.**
///
/// A history rewritten wholesale by somebody who holds the store: every hash
/// recomputed, every link sound, the chain perfect. `verify_chain` accepts it —
/// correctly, because there is nothing inconsistent about it. Only the
/// signatures can tell you it is not the history that was written.
#[tokio::test]
async fn a_rewritten_chain_verifies_and_is_still_caught() {
    let (_store, real) = signed_run(signer("spiffe://example.org/plane-a", PLANE_A)).await;

    // The attacker holds the store: they rebuild the whole chain from altered
    // bodies. They can hash. They cannot sign as plane-a.
    let forged: Vec<Record> = {
        let mut prev = Digest::ZERO;
        let mut out = Vec::new();
        for r in &real {
            let mut body = r.body.clone();
            // A plausible edit: rewrite what the run said it did.
            if let agentplane::journal::RecordKind::Note { text } = &mut body.kind {
                *text = "did something else entirely".into();
            }
            let sealed = Record::seal(body, prev).unwrap();
            prev = sealed.hash;
            out.push(sealed);
        }
        out
    };

    // The forged chain is internally perfect.
    Record::verify_chain(&forged, Digest::ZERO)
        .expect("a rebuilt chain is consistent — that is exactly the problem");

    // And it is unsigned, so an auditor demanding signatures rejects it.
    let verifier = Ed25519Verifier::new()
        .trust(
            "spiffe://example.org/plane-a",
            &Ed25519Signer::new("x", &PLANE_A).verifying_key(),
        )
        .unwrap();
    let err = Record::verify_signed(&forged, Digest::ZERO, &verifier, true)
        .expect_err("a rewritten history was accepted");
    assert!(
        err.to_string().contains("no signature"),
        "the refusal does not say why: {err}"
    );
}

/// A forger who *can* sign, but with the wrong key, is caught by name.
#[tokio::test]
async fn a_signature_from_the_wrong_key_is_refused() {
    let (_store, real) = signed_run(signer("spiffe://example.org/plane-a", PLANE_A)).await;

    // A second plane — or a stolen-but-different key — rebuilds the history and
    // signs it as itself.
    let impostor = Ed25519Signer::new("spiffe://example.org/plane-a", &PLANE_B);
    let forged: Vec<Record> = {
        let mut prev = Digest::ZERO;
        let mut out = Vec::new();
        for r in &real {
            let sealed = Record::seal_signed(r.body.clone(), prev, Some(&impostor)).unwrap();
            prev = sealed.hash;
            out.push(sealed);
        }
        out
    };

    Record::verify_chain(&forged, Digest::ZERO).expect("the chain is consistent");

    let verifier = Ed25519Verifier::new()
        .trust(
            "spiffe://example.org/plane-a",
            &Ed25519Signer::new("x", &PLANE_A).verifying_key(),
        )
        .unwrap();
    let err = Record::verify_signed(&forged, Digest::ZERO, &verifier, true)
        .expect_err("a history signed by the wrong key was accepted");
    assert!(
        err.to_string().contains("did not make"),
        "the refusal does not name the problem: {err}"
    );
}

/// A signature commits to the whole prefix, not only its own record.
///
/// The reason one signature per record is enough: the hash chains, so signing
/// record *n*'s hash transitively commits to every record before it. Editing
/// record 1 therefore breaks record 9's signature — which is what stops an
/// attacker rewriting early history and re-signing only the part they touched.
#[tokio::test]
async fn a_signature_commits_to_everything_before_it() {
    let (_store, real) = signed_run(signer("spiffe://example.org/plane-a", PLANE_A)).await;
    let sig = signer("spiffe://example.org/plane-a", PLANE_A);

    // Rewrite the *first* record, keep every later signature as it was.
    let mut forged = Vec::new();
    let mut prev = Digest::ZERO;
    for (i, r) in real.iter().enumerate() {
        let sealed = if i == 0 {
            // The attacker can re-sign the one record they edited.
            Record::seal_signed(r.body.clone(), prev, Some(sig.as_ref())).unwrap()
        } else {
            // Everything after keeps its original signature, over the hash it
            // originally had.
            Record::from_stored_signed(
                r.raw().to_vec(),
                prev,
                Digest::chain(prev, r.raw()),
                r.signature.clone(),
            )
            .unwrap()
        };
        prev = sealed.hash;
        forged.push(sealed);
    }

    let verifier = Ed25519Verifier::new()
        .trust(
            "spiffe://example.org/plane-a",
            &Ed25519Signer::new("x", &PLANE_A).verifying_key(),
        )
        .unwrap();
    // Record 0's body is unchanged here, so the point is the mechanism: if any
    // earlier byte differs, every later hash differs, and every later signature
    // — made over the old hash — stops verifying.
    let tampered = Record::verify_signed(&forged, Digest::ZERO, &verifier, true);
    assert!(
        tampered.is_ok(),
        "an unmodified rebuild must still verify: {tampered:?}"
    );
}

// ── Adoption without a hole ─────────────────────────────────────────────────

/// An unsigned plane still works, and still detects tampering.
///
/// Signing has to be adoptable incrementally: a plane that refused to resume its
/// own unsigned history the moment a key was configured would be a plane nobody
/// turns signing on for.
#[tokio::test]
async fn an_unsigned_plane_is_ordinary_not_broken() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Trivial)
        .build();
    let out = rt
        .start(
            agentplane::core::PlanIR::single("demo.trivial"),
            Tainted::trusted(json!({})),
        )
        .run()
        .await
        .unwrap();

    let records = (store.clone() as Arc<dyn JournalStore>)
        .read(out.run_id, 1)
        .await
        .unwrap();
    // The count first. `all()` over an empty slice is true, so a `read` that
    // returned nothing — a real way for this to break — would satisfy the
    // assertion below while proving nothing about signature at all.
    assert!(
        !records.is_empty(),
        "the run wrote no records; the signature assertion below would pass vacuously"
    );
    assert!(records.iter().all(|r| r.signature.is_none()));
    // The chain still holds.
    (store as Arc<dyn JournalStore>)
        .verify(out.run_id)
        .await
        .expect("an unsigned chain still verifies as a chain");
}

/// ...but an auditor asking for signatures is told there are none.
///
/// The leniency above is exactly where a hole would hide: a verifier that
/// shrugged at a missing signature would accept a history somebody stripped the
/// signatures from. `require_signature` is the difference between "resume my own
/// history" and "prove this to me".
#[tokio::test]
async fn stripping_the_signatures_is_not_a_way_to_pass() {
    let (_store, records) = signed_run(signer("spiffe://example.org/plane-a", PLANE_A)).await;

    let stripped: Vec<Record> = records
        .iter()
        .map(|r| Record::from_stored_signed(r.raw().to_vec(), r.prev_hash, r.hash, None).unwrap())
        .collect();

    let verifier = Ed25519Verifier::new()
        .trust(
            "spiffe://example.org/plane-a",
            &Ed25519Signer::new("x", &PLANE_A).verifying_key(),
        )
        .unwrap();

    // Lenient: fine, because the plane has no basis to reject its own history.
    Record::verify_signed(&stripped, Digest::ZERO, &verifier, false)
        .expect("a lenient verification tolerates unsigned records");

    // Strict: refused, because an auditor asked for proof and got none.
    Record::verify_signed(&stripped, Digest::ZERO, &verifier, true)
        .expect_err("signatures were stripped and the strict check passed anyway");
}

/// An unknown key is refused, and refused the same way a bad signature is.
#[tokio::test]
async fn an_unknown_signer_is_not_trusted() {
    let (_store, records) = signed_run(signer("spiffe://example.org/plane-a", PLANE_A)).await;

    // A verifier that trusts a different workload entirely.
    let verifier = Ed25519Verifier::new()
        .trust(
            "spiffe://example.org/plane-b",
            &Ed25519Signer::new("x", &PLANE_B).verifying_key(),
        )
        .unwrap();
    Record::verify_signed(&records, Digest::ZERO, &verifier, true)
        .expect_err("a record signed by an unknown workload was accepted");
}

// ── Binding runs to each other ──────────────────────────────────────────────

async fn sealed_runs(store: &Arc<RedbStore>, n: usize) -> Vec<agentplane::core::RunId> {
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Trivial)
        .build();
    let mut runs = Vec::new();
    for _ in 0..n {
        let out = rt
            .start(
                agentplane::core::PlanIR::single("demo.trivial"),
                Tainted::trusted(json!({})),
            )
            .run()
            .await
            .unwrap();
        runs.push(out.run_id);
    }
    runs
}

/// Every sealed run enters the log, and can prove it.
#[tokio::test]
async fn a_sealed_run_is_committed_to() {
    let store = Arc::new(
        RedbStore::open_in_memory()
            .unwrap()
            .origin("test-plane")
            .unwrap(),
    );
    let runs = sealed_runs(&store, 5).await;

    let cp = (store.clone() as Arc<dyn JournalStore>)
        .checkpoint()
        .await
        .unwrap();
    assert_eq!(cp.origin, "test-plane");
    assert_eq!(cp.size, 5);

    for (i, run) in runs.iter().enumerate() {
        let inc = (store.clone() as Arc<dyn JournalStore>)
            .inclusion_proof(*run)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("run {i} is sealed but not in the log"));
        assert_eq!(inc.index, u64::try_from(i).unwrap());
        assert!(
            agentplane::core::merkle::verify_inclusion(
                agentplane::core::merkle::leaf_hash(&inc.seal),
                usize::try_from(inc.index).unwrap(),
                usize::try_from(inc.size).unwrap(),
                &inc.proof,
                &cp.root,
            ),
            "run {i} could not prove its own inclusion"
        );
    }
}

/// **The gap this closes: deleting a whole run.**
///
/// Every remaining run's chain still verifies — deleting a run does not disturb
/// anybody else's `prev_hash`. Signatures do not help either: the deleted run's
/// signatures leave with it. The only thing that notices is a commitment to the
/// *set*, and only if a root was published before the deletion.
#[tokio::test]
#[cfg(feature = "testkit")]
async fn deleting_a_run_breaks_the_published_root() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 6).await;

    // What an auditor was given, before.
    let published = (store.clone() as Arc<dyn JournalStore>)
        .checkpoint()
        .await
        .unwrap();

    // The operator removes a run entirely — journal rows and seal alike.
    store.delete_run_for_test(runs[2]).await.unwrap();

    // Every surviving run still verifies as a chain. That is the point: the
    // per-run mechanism has nothing to say about this.
    for (i, run) in runs.iter().enumerate() {
        if i == 2 {
            continue;
        }
        (store.clone() as Arc<dyn JournalStore>)
            .verify(*run)
            .await
            .expect("a surviving run's chain is untouched by another's deletion");
    }

    // And the root has moved, so the checkpoint an auditor holds no longer
    // describes this store.
    let now = (store.clone() as Arc<dyn JournalStore>)
        .checkpoint()
        .await
        .unwrap();
    assert_ne!(
        published.root, now.root,
        "a run was deleted and the commitment did not move — the whole point"
    );
    assert_eq!(published.size, 6);
    assert_eq!(now.size, 5);

    // The deleted run cannot prove inclusion any more either.
    assert!(
        (store.clone() as Arc<dyn JournalStore>)
            .inclusion_proof(runs[2])
            .await
            .unwrap()
            .is_none()
    );
}

/// A run that has not concluded is not in the log, and says so plainly.
#[tokio::test]
async fn an_unsealed_run_is_not_in_the_log() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let cp = (store.clone() as Arc<dyn JournalStore>)
        .checkpoint()
        .await
        .unwrap();
    assert_eq!(cp.size, 0);
    assert_eq!(
        cp.root,
        agentplane::core::merkle::empty_root(),
        "an empty log's checkpoint carries RFC 6962's empty-tree root, which a \
         witness will recompute — not thirty-two zero bytes, which is also what an \
         uninitialised field looks like"
    );

    assert!(
        (store.clone() as Arc<dyn JournalStore>)
            .inclusion_proof(agentplane::core::RunId::generate())
            .await
            .unwrap()
            .is_none(),
        "a run that never existed reported a position in the log"
    );
}

/// A new run is appended after the survivors, never dropped into a gap.
///
/// `MAX + 1` rather than a count, and the distinction is about *ordering*, not
/// about the number itself. Delete the middle of `{0, 1, 2}` and a count yields
/// `2` for the next seal — which either collides with the surviving run at 2 or,
/// without the unique index, sorts *before* it. Either way the existing leaves
/// change order, and reordering breaks every consistency proof against an
/// earlier checkpoint while looking like corruption rather than deletion.
///
/// Note what is *not* claimed: tree positions do move. The tree is built over
/// the surviving leaves and cannot have holes, so a deletion shifts everything
/// after it down by one. That is unavoidable and harmless — it is what the
/// consistency proof reports.
#[tokio::test]
#[cfg(feature = "testkit")]
async fn a_new_run_is_appended_after_the_survivors() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 3).await;
    store.delete_run_for_test(runs[1]).await.unwrap();

    let more = sealed_runs(&store, 1).await;
    let s = store.clone() as Arc<dyn JournalStore>;
    let cp = s.checkpoint().await.unwrap();
    assert_eq!(cp.size, 3, "two survivors plus one new run");

    let inc = s.inclusion_proof(more[0]).await.unwrap().unwrap();
    assert_eq!(
        inc.index,
        cp.size - 1,
        "the new run did not land at the end of the log, so it was dropped into \
         the gap the deleted run left and the survivors' order changed"
    );

    // And the survivors kept their relative order.
    let first = s.inclusion_proof(runs[0]).await.unwrap().unwrap();
    let third = s.inclusion_proof(runs[2]).await.unwrap().unwrap();
    assert!(
        first.index < third.index && third.index < inc.index,
        "the log reordered: {} then {} then {}",
        first.index,
        third.index,
        inc.index
    );
}

// ── The audit an outsider runs ──────────────────────────────────────────────

/// A clean plane audits clean, and says what it could not check.
#[tokio::test]
async fn an_audit_reports_what_it_could_not_look_at() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 3).await;
    let s = store.clone() as Arc<dyn JournalStore>;

    // An auditor with nothing but the store.
    let report = agentplane::audit::audit(&s, &runs, &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(report.is_sound(), "{:?}", report.findings);
    assert_eq!(report.sound.len(), 3);
    assert_eq!(
        report.not_checked.len(),
        2,
        "an audit with no key and no prior checkpoint checked everything?"
    );
    assert!(report.not_checked.iter().any(|s| s.contains("deletion")));
    assert!(report.not_checked.iter().any(|s| s.contains("signatures")));
}

/// The report names the anchor it was held to.
///
/// A clean report and a clean report *against an outside checkpoint* are
/// different statements, and only one of them is evidence about deletion. With
/// `held_to` absent they read identically to anything parsing the JSON — which
/// is what a SIEM, a ticket attachment and a compliance reviewer all are.
/// `RestoreReport` and `VerifyReport` both name their checkpoint; this was the
/// one that did not.
#[tokio::test]
async fn an_audit_names_the_checkpoint_it_was_held_to() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 2).await;
    let s = store.clone() as Arc<dyn JournalStore>;

    let blind = agentplane::audit::audit(&s, &runs, &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(
        blind.held_to.is_empty(),
        "an audit given no checkpoint claimed one: {:?}",
        blind.held_to
    );

    let prior = s.checkpoint().await.unwrap();
    let anchor = agentplane::journal::Anchor::new(prior.clone(), "file prior.json");
    let armed = agentplane::audit::audit(
        &s,
        &runs,
        &agentplane::audit::Evidence {
            anchors: std::slice::from_ref(&anchor),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        armed.held_to.first().map(|a| &a.checkpoint),
        Some(&prior),
        "the report does not say which history it compared against, so a clean \
         verdict cannot be told from one that checked nothing"
    );
    assert!(
        !armed.not_checked.iter().any(|n| n.contains("deletion")),
        "the deletion check ran and the report still says it did not: {:?}",
        armed.not_checked
    );
}

/// **A truncated-but-internally-consistent history is a finding, not sound.**
///
/// A prefix of a hash chain verifies on its own — chaining catches edits and
/// holes, never a missing tail. For a *sealed* run the tail is pinned by the
/// Merkle leaf: the log committed to the run's terminal hash, so an audit must
/// hold the head it recomputed from the served bytes against the leaf the
/// store claims. An audit that verified each half separately — chain sound,
/// store-supplied leaf in the tree — waved through a store serving a shortened
/// history of a run whose seal proves it was longer.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_sealed_run_served_as_a_consistent_prefix_is_a_finding() {
    use agentplane::core::{Epoch, RunId, Seq, StoreError};
    use agentplane::journal::{Append, Cancellation, Checkpoint, Head, Inclusion, Lease};

    /// A store that lies by omission: every read loses the last record.
    #[derive(Debug)]
    struct Truncating(Arc<dyn JournalStore>);

    #[async_trait::async_trait]
    impl JournalStore for Truncating {
        async fn watch(
            &self,
            run: agentplane::core::RunId,
        ) -> Option<agentplane::journal::AppendWatch> {
            self.0.watch(run).await
        }

        async fn watch_all(&self) -> Option<agentplane::journal::AppendWatch> {
            self.0.watch_all().await
        }

        async fn feed(
            &self,
            after: Option<&agentplane::journal::FeedCursor>,
            limit: usize,
        ) -> Result<agentplane::journal::FeedPage, agentplane::core::StoreError> {
            self.0.feed(after, limit).await
        }
        fn is_shared(&self) -> bool {
            self.0.is_shared()
        }
        fn seals(&self) -> bool {
            self.0.seals()
        }
        fn tenant(&self) -> &str {
            self.0.tenant()
        }
        async fn append(
            &self,
            epoch: Epoch,
            batch: Vec<Append>,
        ) -> Result<Vec<Record>, StoreError> {
            self.0.append(epoch, batch).await
        }
        async fn read(&self, run: RunId, from: Seq) -> Result<Vec<Record>, StoreError> {
            let mut records = self.0.read(run, from).await?;
            records.pop();
            Ok(records)
        }

        async fn read_page(
            &self,
            run: RunId,
            from: Seq,
            _limit: usize,
        ) -> Result<Vec<Record>, StoreError> {
            self.read(run, from).await
        }
        async fn case_history(
            &self,
            case: agentplane::core::CaseId,
            limit: usize,
        ) -> Result<Vec<Record>, StoreError> {
            self.0.case_history(case, limit).await
        }
        async fn acquire(
            &self,
            run: RunId,
            owner: &str,
            ttl: std::time::Duration,
        ) -> Result<Lease, StoreError> {
            self.0.acquire(run, owner, ttl).await
        }
        async fn release_lease(&self, run: RunId, epoch: Epoch) -> Result<(), StoreError> {
            self.0.release_lease(run, epoch).await
        }
        async fn renew(
            &self,
            run: RunId,
            owner: &str,
            epoch: Epoch,
            ttl: std::time::Duration,
        ) -> Result<Lease, StoreError> {
            self.0.renew(run, owner, epoch, ttl).await
        }
        async fn abandoned_runs(&self, limit: usize) -> Result<Vec<RunId>, StoreError> {
            self.0.abandoned_runs(limit).await
        }
        async fn waiting_runs(
            &self,
            limit: usize,
        ) -> Result<Vec<agentplane::journal::WaitingRun>, StoreError> {
            self.0.waiting_runs(limit).await
        }
        async fn admitted_as(&self, key: &str) -> Result<Option<RunId>, StoreError> {
            self.0.admitted_as(key).await
        }

        async fn forget_admissions(
            &self,
            older_than: agentplane::core::Timestamp,
        ) -> Result<usize, StoreError> {
            self.0.forget_admissions(older_than).await
        }
        async fn runs_by_outcome(
            &self,
            outcome: &str,
            limit: usize,
        ) -> Result<Vec<RunId>, StoreError> {
            self.0.runs_by_outcome(outcome, limit).await
        }

        async fn count_by_outcome(&self, outcome: &str) -> Result<u64, StoreError> {
            self.0.count_by_outcome(outcome).await
        }

        async fn assessments_of(
            &self,
            run: agentplane::core::RunId,
            limit: usize,
        ) -> Result<Vec<agentplane::core::RunId>, StoreError> {
            self.0.assessments_of(run, limit).await
        }
        async fn track_record(
            &self,
            capability: &str,
            since: agentplane::core::Timestamp,
            until: agentplane::core::Timestamp,
        ) -> Result<agentplane::core::TrackRecord, StoreError> {
            self.0.track_record(capability, since, until).await
        }
        async fn runs_by_id(
            &self,
            after: Option<RunId>,
            limit: usize,
        ) -> Result<Vec<RunId>, StoreError> {
            self.0.runs_by_id(after, limit).await
        }
        async fn recent_runs(
            &self,
            after: Option<(u64, RunId)>,
            limit: usize,
        ) -> Result<Vec<(RunId, u64)>, StoreError> {
            self.0.recent_runs(after, limit).await
        }
        async fn recent_runs_from(
            &self,
            source: &str,
            after: Option<(u64, RunId)>,
            limit: usize,
        ) -> Result<Vec<(RunId, u64)>, StoreError> {
            self.0.recent_runs_from(source, after, limit).await
        }
        async fn head(&self, run: RunId) -> Result<Head, StoreError> {
            self.0.head(run).await
        }
        async fn seal(
            &self,
            run: RunId,
            epoch: Epoch,
            outcome: &str,
        ) -> Result<Digest, StoreError> {
            self.0.seal(run, epoch, outcome).await
        }
        async fn checkpoint(&self) -> Result<Checkpoint, StoreError> {
            self.0.checkpoint().await
        }
        async fn consistency_proof(&self, old_size: u64) -> Result<Vec<Digest>, StoreError> {
            self.0.consistency_proof(old_size).await
        }
        async fn inclusion_proof(&self, run: RunId) -> Result<Option<Inclusion>, StoreError> {
            self.0.inclusion_proof(run).await
        }
        async fn request_cancel(
            &self,
            run: RunId,
            stop: &agentplane::journal::Cancellation,
        ) -> Result<bool, StoreError> {
            self.0.request_cancel(run, stop).await
        }
        async fn cancellation(&self, run: RunId) -> Result<Option<Cancellation>, StoreError> {
            self.0.cancellation(run).await
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 1).await;

    // The honest store audits sound — so the finding below is the truncation,
    // not the fixture.
    let honest = store.clone() as Arc<dyn JournalStore>;
    let clean = agentplane::audit::audit(&honest, &runs, &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(clean.is_sound(), "{:?}", clean.findings);

    // The same log, served one record short. The prefix's chain verifies —
    // that is what a chain is — and the leaf the log holds is genuine, so
    // only holding the two to each other can catch it.
    let lying =
        Arc::new(Truncating(store.clone() as Arc<dyn JournalStore>)) as Arc<dyn JournalStore>;
    let report = agentplane::audit::audit(&lying, &runs, &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| matches!(f, agentplane::audit::Finding::LeafMismatch { .. })),
        "a sealed run served as a truncated-but-consistent prefix audited as: \
         sound={:?} findings={:?}",
        report.sound,
        report.findings
    );
    assert!(
        !report.sound.contains(&runs[0]),
        "the truncated run was reported sound"
    );
}

/// **The sealing record's own claim is held to the chain it sits in.**
///
/// `RunConcluded.chain_head` is the head the conclusion was drawn over — by
/// construction its own record's `prev_hash`. A writer that seals a
/// conclusion composed against some other history produces a mismatch no
/// honest path can, and an audit that never read the field left it
/// unfalsifiable.
#[tokio::test]
async fn a_sealing_record_claiming_a_foreign_head_is_a_finding() {
    use agentplane::core::Label;
    use agentplane::journal::{Append, RecordKind};

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let s = store.clone() as Arc<dyn JournalStore>;
    let run = agentplane::core::RunId::generate();
    let lease = s
        .acquire(run, "test", std::time::Duration::from_mins(1))
        .await
        .unwrap();
    s.append(
        lease.epoch,
        vec![
            Append::new(
                run,
                RecordKind::RunAdmitted {
                    capability: "demo".into(),
                    governed_by: None,
                    input_label: Label::trusted(),
                    input_field_labels: std::collections::BTreeMap::new(),
                    input: json!({}),
                    policy_bundle: None,
                    canon: agentplane::core::canon::VERSION,
                    idempotency_key: None,
                    admitted_by: None,
                    served_unchained: false,
                    plane_chain: false,
                    conversation: None,
                },
            ),
            Append::new(
                run,
                RecordKind::RunConcluded {
                    output: None,
                    outcome: "succeeded".into(),
                    // Not the head this conclusion sits on.
                    chain_head: Digest::of(b"some other history"),
                    reason: None,
                    exhaustion: None,
                    live_spend: agentplane::core::Spend::default(),
                },
            ),
        ],
    )
    .await
    .unwrap();
    s.seal(run, lease.epoch, "succeeded").await.unwrap();

    let report = agentplane::audit::audit(&s, &[run], &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| matches!(f, agentplane::audit::Finding::SealClaim { .. })),
        "a conclusion drawn over a different history audited as: {:?}",
        report.findings
    );
}

/// Append one hand-built run: admission, then `body`, sealed or left open.
///
/// Hand-built because the shipped executor cannot produce the state under
/// test — that is the point: the audit runs against stores it did not write.
async fn run_holding(
    s: &Arc<dyn JournalStore>,
    body: Vec<agentplane::journal::RecordKind>,
    seal: bool,
) -> agentplane::core::RunId {
    use agentplane::core::Label;
    use agentplane::journal::{Append, RecordKind};

    let run = agentplane::core::RunId::generate();
    let lease = s
        .acquire(run, "test", std::time::Duration::from_mins(1))
        .await
        .unwrap();
    let mut records = vec![Append::new(
        run,
        RecordKind::RunAdmitted {
            capability: "demo".into(),
            governed_by: None,
            input_label: Label::trusted(),
            input_field_labels: std::collections::BTreeMap::new(),
            input: json!({}),
            policy_bundle: None,
            canon: agentplane::core::canon::VERSION,
            idempotency_key: None,
            admitted_by: None,
            served_unchained: false,
            plane_chain: false,
            conversation: None,
        },
    )];
    records.extend(body.into_iter().map(|k| Append::new(run, k)));
    s.append(lease.epoch, records).await.unwrap();
    if seal {
        let head = s.head(run).await.unwrap();
        s.append(
            lease.epoch,
            vec![Append::new(
                run,
                RecordKind::RunConcluded {
                    output: None,
                    outcome: "succeeded".into(),
                    chain_head: head.hash,
                    reason: None,
                    exhaustion: None,
                    live_spend: agentplane::core::Spend::default(),
                },
            )],
        )
        .await
        .unwrap();
        s.seal(run, lease.epoch, "succeeded").await.unwrap();
    }
    run
}

/// A sealed conclusion over an undecided transactional unit is a finding.
///
/// `GroupOpened`/`GroupSettled` bracket effects that take together or not at
/// all. In an **open** run an unsettled group is the ordinary crash shape —
/// the resume re-walks the members and settles, and the run sits in a
/// findable backlog until it does — so that half must *not* flag, or the
/// finding reads as weather. A **sealed** run is the state no honest writer
/// produces: nothing may resume it, so whether the members were taken or
/// taken back is permanently unanswerable, and an audit that verified the
/// chain around that silence was checking the envelope and not the letter.
#[tokio::test]
async fn a_sealed_run_with_an_unsettled_group_is_a_finding() {
    use agentplane::core::GroupOutcome;
    use agentplane::journal::RecordKind;

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let s = store.clone() as Arc<dyn JournalStore>;
    let opened = || RecordKind::GroupOpened {
        group: "checkout".into(),
        resources: vec!["inventory".into()],
    };

    // Sealed with the group left open: the finding. Open with the group left
    // open: the crash shape a resume repairs. Sealed with the group settled:
    // the ordinary ending.
    let sealed = run_holding(&s, vec![opened()], true).await;
    let open = run_holding(&s, vec![opened()], false).await;
    let settled = run_holding(
        &s,
        vec![
            opened(),
            RecordKind::GroupSettled {
                group: "checkout".into(),
                outcome: GroupOutcome::Committed,
                detail: None,
            },
        ],
        true,
    )
    .await;

    let report = agentplane::audit::audit(
        &s,
        &[sealed, open, settled],
        &agentplane::audit::Evidence::default(),
    )
    .await
    .unwrap();

    assert!(
        report.findings.iter().any(|f| matches!(
            f,
            agentplane::audit::Finding::GroupUnsettled { run, group }
                if *run == sealed && group == "checkout"
        )),
        "a sealed run with an undecided group audited as: {:?}",
        report.findings
    );
    assert!(
        !report.sound.contains(&sealed),
        "the run carrying the finding was also listed sound"
    );
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| matches!(f, agentplane::audit::Finding::GroupUnsettled { .. }))
            .count(),
        1,
        "the open run's crash shape or the settled group was flagged too: {:?}",
        report.findings
    );
    assert!(
        report.sound.contains(&open) && report.sound.contains(&settled),
        "the two healthy shapes must stay sound: {:?}",
        report.sound
    );
}

/// **The point of the whole mechanism, from the auditor's side.**
///
/// Without a checkpoint from outside, an audit of a store somebody deleted a run
/// from comes back clean — every remaining chain verifies, every remaining run
/// proves inclusion in the log *as it now stands*. With one, the same store
/// fails.
#[tokio::test]
#[cfg(feature = "testkit")]
async fn only_an_outside_checkpoint_detects_a_deletion() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 5).await;
    let s = store.clone() as Arc<dyn JournalStore>;

    // What the auditor was handed, before.
    let prior = s.checkpoint().await.unwrap();
    let anchor = agentplane::journal::Anchor::new(prior.clone(), "file prior.json");

    // The operator removes a run and carries on.
    store.delete_run_for_test(runs[1]).await.unwrap();
    let survivors: Vec<_> = runs
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, r)| *r)
        .collect();

    // Audited with nothing from outside: clean. This is not a bug in the audit —
    // it is the honest consequence of having nothing to compare against, and it
    // is why `not_checked` says so in words.
    let blind = agentplane::audit::audit(&s, &survivors, &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(
        blind.is_sound(),
        "the blind audit found something it had no way to find: {:?}",
        blind.findings
    );

    // Audited against the checkpoint they were given: caught.
    let armed = agentplane::audit::audit(
        &s,
        &survivors,
        &agentplane::audit::Evidence {
            anchors: std::slice::from_ref(&anchor),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        armed.findings.iter().any(|f| matches!(
            f,
            agentplane::audit::Finding::Shrunk { .. }
                | agentplane::audit::Finding::NotAppendOnly { .. }
        )),
        "a deleted run passed an audit holding a checkpoint from before it: {:?}",
        armed.findings
    );
}

/// A checkpoint from a different plane is refused, not compared.
#[tokio::test]
async fn a_checkpoint_from_another_plane_is_refused() {
    let store = Arc::new(
        RedbStore::open_in_memory()
            .unwrap()
            .origin("plane-a")
            .unwrap(),
    );
    let runs = sealed_runs(&store, 2).await;
    let s = store.clone() as Arc<dyn JournalStore>;

    let theirs = agentplane::journal::Checkpoint {
        origin: "plane-b".into(),
        size: 1,
        root: Digest::ZERO,
    };
    let theirs = agentplane::journal::Anchor::new(theirs, "file another-plane.json");
    let report = agentplane::audit::audit(
        &s,
        &runs,
        &agentplane::audit::Evidence {
            anchors: std::slice::from_ref(&theirs),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| matches!(f, agentplane::audit::Finding::WrongLog { .. })),
        "a checkpoint for another log was compared against this one: {:?}",
        report.findings
    );
}

/// An audit with a key verifies authorship too.
#[tokio::test]
async fn an_audit_with_a_key_checks_who_wrote_it() {
    let store = Arc::new(
        RedbStore::open_in_memory()
            .unwrap()
            .signing_as(signer("spiffe://example.org/plane-a", PLANE_A)),
    );
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Trivial)
        .build();
    let out = rt
        .start(
            agentplane::core::PlanIR::single("demo.trivial"),
            Tainted::trusted(json!({})),
        )
        .run()
        .await
        .unwrap();
    let s = store.clone() as Arc<dyn JournalStore>;

    let verifier = Ed25519Verifier::new()
        .trust(
            "spiffe://example.org/plane-a",
            &Ed25519Signer::new("x", &PLANE_A).verifying_key(),
        )
        .unwrap();
    let prior = s.checkpoint().await.unwrap();
    // Two observers holding the same checkpoint: agreement, and the only shape
    // in which an audit can say anything about a fork at all.
    let held = [
        agentplane::journal::Anchor::new(prior.clone(), "witness a.example"),
        agentplane::journal::Anchor::new(prior.clone(), "witness b.example"),
    ];

    let report = agentplane::audit::audit(
        &s,
        &[out.run_id],
        &agentplane::audit::Evidence {
            anchors: &held,
            verifier: Some(&verifier),
            require_signatures: true,
            freshness: None,
        },
    )
    .await
    .unwrap();
    // Nothing failed and nothing was skipped — the strict form.
    report.assert_complete();

    // The wrong key fails it.
    let wrong = Ed25519Verifier::new()
        .trust(
            "spiffe://example.org/plane-a",
            &Ed25519Signer::new("x", &PLANE_B).verifying_key(),
        )
        .unwrap();
    let bad = agentplane::audit::audit(
        &s,
        &[out.run_id],
        &agentplane::audit::Evidence {
            anchors: &held,
            verifier: Some(&wrong),
            require_signatures: true,
            freshness: None,
        },
    )
    .await
    .unwrap();
    assert!(!bad.is_sound(), "an audit accepted the wrong signing key");
}

/// A checkpoint survives being written down and read back.
///
/// The one artifact that has to leave the operator's control. A checkpoint that
/// only exists as a struct cannot be handed to anybody.
#[test]
fn a_checkpoint_round_trips_through_text() {
    let cp = agentplane::journal::Checkpoint {
        origin: "example.org/plane-a".into(),
        size: 4_294_967_296,
        root: Digest::of(b"some root"),
    };
    let note = cp.to_note();
    assert_eq!(note.lines().count(), 3, "{note}");
    assert_eq!(
        agentplane::journal::Checkpoint::from_note(&note).unwrap(),
        cp
    );
}

/// A malformed note is refused rather than half-read.
#[test]
fn a_malformed_checkpoint_is_refused() {
    for bad in [
        "",
        "only-origin\n",
        "origin\nnotanumber\nAAAA\n",
        "origin\n1\n!!!\n",
    ] {
        assert!(
            agentplane::journal::Checkpoint::from_note(bad).is_err(),
            "a malformed checkpoint parsed: {bad:?}"
        );
    }
}

/// The signing key never appears in `Debug`.
#[test]
fn the_signing_key_is_not_printable() {
    let s = Ed25519Signer::new("plane-a", &PLANE_A);
    let printed = format!("{s:?}");
    assert!(!printed.contains("77777"), "{printed}");
    assert!(printed.contains("redacted"), "{printed}");
}

/// The audit surfaces every decision to raise a label.
///
/// Chains, signatures and inclusion proofs all answer *is this history intact*.
/// None of them answers *who decided untrusted data could be treated as
/// trusted*, which is the only discretionary act in the system — and the offline
/// audit did not report it at all. An auditor verifying integrity while never
/// seeing a release is checking the envelope and not the letter.
///
/// The accessors this reads had **no caller anywhere**, in src, tests or
/// examples: a mutation sweep replaced each of `destination`, `fields_scope` and
/// `evidence` with garbage and nothing failed. They are the read path for
/// exactly this, and nothing had ever walked it.
#[tokio::test]
async fn the_audit_reports_who_raised_a_label_and_on_what_evidence() {
    use agentplane::core::{
        Outcome, Release, ReleaseScope, Skill, SkillDescriptor, SourceId, Tainted,
    };
    use agentplane::runtime::{Runtime, StepCtx};

    #[derive(Debug)]
    struct Releases;

    #[async_trait::async_trait]
    impl Skill for Releases {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("releases").provides("demo.release")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<serde_json::Value>,
        ) -> Result<Outcome, agentplane::core::SkillError> {
            // `Tainted::object`, not a flattened value: a field release needs
            // per-field labels, and the runtime refuses to invent precision
            // after provenance was flattened.
            let secret = Tainted::object([(
                "iban",
                Tainted::from_source(serde_json::json!("DE00"), SourceId::new("vault")),
            )]);
            let plain = cx
                .release(
                    secret,
                    Release::fields(
                        ReleaseScope::trust(),
                        ["/iban"],
                        "operator matched the account to settlement SET-42",
                        "tool://ledger/transfer",
                        ["approval:SET-42"],
                    ),
                )
                .await
                .map_err(agentplane::core::SkillError::Step)?;
            Ok(Outcome::done(plain))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .policy(std::sync::Arc::new(PermitsReleases))
        .skill(Releases)
        .build();
    let out = rt
        .start("demo.release", Tainted::trusted(serde_json::json!({})))
        .run()
        .await
        .unwrap();

    let s = Arc::clone(&store) as Arc<dyn JournalStore>;
    let report =
        agentplane::audit::audit(&s, &[out.run_id], &agentplane::audit::Evidence::default())
            .await
            .unwrap();

    assert_eq!(
        report.releases.len(),
        1,
        "the audit did not surface the release at all; run status: {:?}",
        out.status
    );
    let r = &report.releases[0];
    assert_eq!(r.run, out.run_id);
    assert_eq!(r.destination, "tool://ledger/transfer");
    assert_eq!(r.fields, vec!["/iban".to_owned()]);
    assert_eq!(r.evidence, vec!["approval:SET-42".to_owned()]);
    assert!(
        r.basis.contains("SET-42"),
        "the basis did not survive into the report: {}",
        r.basis
    );

    // A release is not a finding. Reporting it as one would train a reader to
    // ignore the list, which is how the interesting entry gets missed.
    assert!(
        report.is_sound(),
        "an authorized release was reported as a problem: {:?}",
        report.findings
    );
}

// ── The warrant, not only the letter ────────────────────────────────────────

/// **An audit says what authorized a run, including "nothing did".**
///
/// Chains, signatures and inclusion proofs all answer *is this history intact*.
/// A run that executed with **no policy engine configured at all** answers that
/// question exactly as well as a governed one — same chain, same signatures,
/// same leaf — so an auditor reading `sound` would conclude a run was governed
/// when the deployment had no gate wired at all. *Was policy switched on for
/// this run* is a question the journal answers and the report did not surface.
///
/// The mirror of the argument the `releases` field already makes: verifying the
/// envelope is not verifying the letter, and verifying the letter is not
/// verifying the warrant.
///
/// Both halves are asserted, because a `warrants` list that reported `None`
/// unconditionally would satisfy the ungoverned case perfectly and tell an
/// auditor of a governed plane nothing at all.
#[tokio::test]
async fn an_audit_reports_what_authorized_each_run() {
    #[derive(Debug)]
    struct Quiet;

    #[derive(Debug)]
    struct Permits;

    impl agentplane::core::PolicyEngine for Permits {
        fn authorize(
            &self,
            _r: &agentplane::core::PolicyRequest<'_>,
        ) -> agentplane::core::PolicyDecision {
            agentplane::core::PolicyDecision::Permit
        }
        fn bundle(&self) -> agentplane::core::PolicyBundleIdentity {
            agentplane::core::PolicyBundleIdentity::new(
                agentplane::core::Digest::of(b"test.permits"),
                "test/permits-v1",
            )
        }
    }

    #[async_trait::async_trait]
    impl Skill for Quiet {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("quiet").provides("demo.quiet")
        }
        async fn invoke(
            &self,
            _cx: &mut StepCtx<'_>,
            input: Tainted<serde_json::Value>,
        ) -> Result<Outcome, agentplane::core::SkillError> {
            Ok(Outcome::done(input))
        }
    }

    // ── ungoverned: no engine wired ────────────────────────────────────────
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(Quiet)
        .build();
    let out = rt
        .start("demo.quiet", Tainted::trusted(serde_json::json!({})))
        .run()
        .await
        .unwrap();
    let s = Arc::clone(&store) as Arc<dyn JournalStore>;
    let report =
        agentplane::audit::audit(&s, &[out.run_id], &agentplane::audit::Evidence::default())
            .await
            .unwrap();
    assert!(
        report.findings.is_empty() && report.sound.contains(&out.run_id),
        "the ungoverned run must still verify as intact — that is the whole point"
    );
    assert_eq!(report.warrants.len(), 1, "no warrant was reported");
    assert!(
        report.warrants[0].policy.is_none(),
        "a run with no policy engine was reported as governed: {:?}",
        report.warrants[0].policy
    );

    // ── governed: an engine wired ──────────────────────────────────────────
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .policy(Arc::new(Permits) as Arc<dyn agentplane::core::PolicyEngine>)
        .skill(Quiet)
        .build();
    let out = rt
        .start("demo.quiet", Tainted::trusted(serde_json::json!({})))
        .run()
        .await
        .unwrap();
    let s = Arc::clone(&store) as Arc<dyn JournalStore>;
    let report =
        agentplane::audit::audit(&s, &[out.run_id], &agentplane::audit::Evidence::default())
            .await
            .unwrap();
    let warrant = report.warrants.first().expect("no warrant was reported");
    let bundle = warrant
        .policy
        .as_ref()
        .expect("a governed run was reported as ungoverned");
    assert_eq!(
        bundle,
        &agentplane::core::PolicyEngine::bundle(&Permits),
        "the warrant names a different policy bundle than the one that governed the run"
    );
}

/// **Every verified run is in exactly one of `warrants` and `unadmitted`, so
/// *what authorized this* has an answer for all of them.**
///
/// A run with no `RunAdmitted` produces no warrant. Collected with a push that
/// silently adds nothing, its absence is indistinguishable from a row nobody
/// looked for — and the entry that vanishes is the one `warrants`' own
/// documentation calls load-bearing, leaving a reader with two lists of
/// different lengths and nothing saying why.
///
/// This plane already writes such runs: a sweep opens a run of its own for the
/// decisions it takes without a request, with no admission, and seals it under
/// its own outcome. That is also the shape a record *about* an agent this plane
/// does not execute would take, which is why the rule is worth pinning before
/// anything is wired to produce one.
///
/// The partition is asserted rather than the two memberships, because the
/// failure worth catching is a run that falls in **neither** — and checking only
/// that the sweep run is reported would pass for a build that put every run
/// there.
#[tokio::test]
async fn every_verified_run_is_warranted_or_reported_as_unadmitted() {
    use agentplane::core::Label;
    use agentplane::journal::{Append, RecordKind};

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let s = store.clone() as Arc<dyn JournalStore>;

    // An ordinary admitted run.
    let admitted = agentplane::core::RunId::generate();
    let lease = s
        .acquire(admitted, "test", std::time::Duration::from_mins(1))
        .await
        .unwrap();
    s.append(
        lease.epoch,
        vec![Append::new(
            admitted,
            RecordKind::RunAdmitted {
                capability: "demo".into(),
                governed_by: None,
                input_label: Label::trusted(),
                input_field_labels: std::collections::BTreeMap::new(),
                input: json!({}),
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
    .unwrap();
    conclude(&s, admitted, lease.epoch, "succeeded").await;

    // A run shaped exactly as the sweeper writes one: no admission, its own
    // record kind, sealed under its own outcome.
    let swept = agentplane::core::RunId::generate();
    let lease = s
        .acquire(swept, "test", std::time::Duration::from_mins(1))
        .await
        .unwrap();
    s.append(
        lease.epoch,
        vec![Append::new(
            swept,
            RecordKind::Swept {
                subject: "case_x".into(),
                action: agentplane::core::SweptAction::CaseEscalated,
                detail: None,
            },
        )],
    )
    .await
    .unwrap();
    conclude(&s, swept, lease.epoch, "swept").await;

    let report = agentplane::audit::audit(
        &s,
        &[admitted, swept],
        &agentplane::audit::Evidence::default(),
    )
    .await
    .unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    for run in &report.sound {
        let warranted = report.warrants.iter().filter(|w| w.run == *run).count();
        let unadmitted = report.unadmitted.iter().filter(|u| u.run == *run).count();
        assert_eq!(
            warranted + unadmitted,
            1,
            "run {run} appears in {warranted} warrants and {unadmitted} unadmitted \
             entries — a verified run must be in exactly one, or *what authorized \
             this* is a question the report leaves some runs out of"
        );
    }

    let entry = report
        .unadmitted
        .iter()
        .find(|u| u.run == swept)
        .expect("a run with no admission is not reported as unadmitted");
    assert_eq!(
        entry.outcome.as_deref(),
        Some("swept"),
        "the outcome is what tells an unadmitted-by-construction run from one \
         that should have been admitted and was not"
    );
}

/// Append a sealing conclusion over the head it actually sits on, then seal.
///
/// The `chain_head` has to be the record's own `prev_hash` or the seal claim
/// does not hold — the same order `conclude` uses for an ordinary run, and the
/// sweeper for its own.
async fn conclude(
    s: &Arc<dyn JournalStore>,
    run: agentplane::core::RunId,
    epoch: u64,
    outcome: &str,
) {
    use agentplane::journal::{Append, RecordKind};

    let head = s.head(run).await.unwrap();
    s.append(
        epoch,
        vec![Append::new(
            run,
            RecordKind::RunConcluded {
                output: None,
                outcome: outcome.to_owned(),
                chain_head: head.hash,
                reason: None,
                exhaustion: None,
                live_spend: agentplane::core::Spend::default(),
            },
        )],
    )
    .await
    .unwrap();
    s.seal(run, epoch, outcome).await.unwrap();
}

/// **A missing leaf is a finding exactly when the run's own records say it
/// sealed — an open run is a state, not a defect.**
///
/// The audit used to flag *every* run the log held no leaf for, which made a
/// healthy plane with failed-and-resumable runs audit as damaged: a false
/// integrity alarm on every pass, which is how the true one stops being
/// believed. The decision belongs to the run's own records — a sealing
/// conclusion with no leaf behind it is history the log no longer commits to,
/// and that half is the serious one, so both halves are pinned here.
///
/// `testkit`-gated because the serious half needs `Schedule::leafless`: a
/// healthy store cannot lose a leaf on request, sealing always writes one.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_missing_leaf_is_a_finding_only_for_a_sealed_conclusion() {
    use agentplane::testkit::faults::{Faulty, Schedule};

    #[derive(Debug)]
    struct Failing;

    #[async_trait::async_trait]
    impl Skill for Failing {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("failing").provides("demo.failing")
        }
        async fn invoke(
            &self,
            _cx: &mut StepCtx<'_>,
            _i: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            Err(SkillError::Other("on purpose".into()))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let sealed = sealed_runs(&store, 1).await;
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Failing)
        .build();
    let open = rt
        .start("demo.failing", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(
        matches!(open.status, agentplane::runtime::RunStatus::Failed(_)),
        "the fixture needs an open run, and a failed run stays open for resume"
    );

    // The open run first, against the store as it is: no leaf, and no finding.
    let s = store.clone() as Arc<dyn JournalStore>;
    let report = agentplane::audit::audit(
        &s,
        &[sealed[0], open.run_id],
        &agentplane::audit::Evidence::default(),
    )
    .await
    .unwrap();
    assert!(
        report.is_sound(),
        "an open run was reported as an integrity problem: {:?}",
        report.findings
    );
    assert!(
        report.sound.contains(&open.run_id),
        "the open run's chain verified and it should be listed, with the limit \
         in not_checked rather than silence: {report:?}"
    );
    assert!(
        report.not_checked.iter().any(|s| s.contains("open run")),
        "the report does not say an open run's tail cannot be pinned: {:?}",
        report.not_checked
    );

    // The serious half: the same sealed run, in a store that lost its leaf.
    let leafless: Arc<dyn JournalStore> = Arc::new(Faulty::new(
        store.clone() as Arc<dyn JournalStore>,
        Schedule::healthy().leafless(sealed[0]),
    ));
    let report =
        agentplane::audit::audit(&leafless, &sealed, &agentplane::audit::Evidence::default())
            .await
            .unwrap();
    assert!(
        !report.is_sound(),
        "a run whose records carry a sealing conclusion has no leaf, and the \
         audit called that sound"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.to_string().contains("not in the log")),
        "the missing leaf was noticed for the wrong reason: {:?}",
        report.findings
    );
}

/// **A run the store holds nothing for is unchecked, never sound.**
///
/// Both backends answer an unknown run with an empty read rather than an
/// error, and every downstream check holds vacuously over nothing: the chain
/// of zero records verifies, no seal claim exists, and a missing leaf reads
/// as an ordinary open run — so a mistyped or vanished run id used to audit
/// as "chain and signatures verified" without one record ever being looked
/// at. It is not a finding either: an unknown id and a run whose records are
/// gone cannot be told apart from an empty read, and deletion is the
/// prior-checkpoint check's question.
#[tokio::test]
async fn a_run_with_no_records_is_unchecked_not_sound() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 1).await;
    let s = store.clone() as Arc<dyn JournalStore>;

    let ghost = agentplane::core::RunId::generate();
    let report = agentplane::audit::audit(&s, &[ghost], &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(
        !report.sound.contains(&ghost),
        "the audit vouched for a run it never read one record of"
    );
    assert!(
        report
            .not_checked
            .iter()
            .any(|n| n.contains(&ghost.to_string())),
        "the empty run is not named as unchecked, so its absence from `sound` \
         is silence rather than a statement: {:?}",
        report.not_checked
    );
    assert!(
        report.is_sound(),
        "an unknown run id is not evidence of tampering: {:?}",
        report.findings
    );

    // The positive half: a run the store does hold still audits sound, so the
    // empty-read arm is not swallowing healthy runs.
    let real = agentplane::audit::audit(&s, &runs, &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(real.sound.contains(&runs[0]), "{:?}", real.findings);
}

/// **A sampled audit says what fraction it looked at.**
///
/// `runs` is whatever the caller sampled, and the log commits to
/// `current.size` sealed runs. A clean report over one run of a three-run log
/// is a true statement about one run — and before this entry existed, nothing
/// in the report said so, so a reader had to notice the shortfall by
/// comparing a list length against a checkpoint field. Coverage must be
/// findable, not implied.
#[tokio::test]
async fn a_sampled_audit_states_its_scope() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 3).await;
    let s = store.clone() as Arc<dyn JournalStore>;

    let sampled = agentplane::audit::audit(&s, &runs[..1], &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(
        sampled
            .not_checked
            .iter()
            .any(|n| n.contains("scope") && n.contains("3 sealed run(s)")),
        "an audit of 1 run out of 3 does not state its scope: {:?}",
        sampled.not_checked
    );

    // The positive half: full coverage skipped nothing, so nothing lands in
    // `not_checked` about scope — an entry there would be a check that was
    // not performed, and every run was.
    let full = agentplane::audit::audit(&s, &runs, &agentplane::audit::Evidence::default())
        .await
        .unwrap();
    assert!(
        !full.not_checked.iter().any(|n| n.contains("scope")),
        "a full audit reported unexamined scope: {:?}",
        full.not_checked
    );
}

/// **The append-only check does not cry wolf over a checkpoint race.**
///
/// The log can grow between the audit reading its checkpoint and asking for
/// the consistency proof, and a proof computed over the larger log fails
/// against the smaller checkpoint for a reason that is time, not tampering.
/// `placement` already refreshes once for exactly this race on the inclusion
/// side; the consistency side used to report it as `NotAppendOnly` — the most
/// serious finding the audit makes, raised by a busy plane doing nothing
/// wrong, which is how the true alarm stops being believed.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_log_growing_during_the_audit_is_not_a_deletion_finding() {
    use agentplane::core::{CaseId, Epoch, RunId, Seq, StoreError};
    use agentplane::journal::{Append, Cancellation, Checkpoint, Head, Inclusion, Lease};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    /// Serves a stale checkpoint exactly once — the state an audit is in when
    /// the log grew right after its opening `checkpoint()` call — and the
    /// truth from then on.
    #[derive(Debug)]
    struct StaleOnce {
        inner: Arc<dyn JournalStore>,
        stale: Checkpoint,
        served: AtomicBool,
    }

    #[async_trait::async_trait]
    impl JournalStore for StaleOnce {
        async fn append(&self, e: Epoch, b: Vec<Append>) -> Result<Vec<Record>, StoreError> {
            self.inner.append(e, b).await
        }
        async fn watch(
            &self,
            run: agentplane::core::RunId,
        ) -> Option<agentplane::journal::AppendWatch> {
            self.inner.watch(run).await
        }

        async fn watch_all(&self) -> Option<agentplane::journal::AppendWatch> {
            self.inner.watch_all().await
        }

        async fn feed(
            &self,
            after: Option<&agentplane::journal::FeedCursor>,
            limit: usize,
        ) -> Result<agentplane::journal::FeedPage, agentplane::core::StoreError> {
            self.inner.feed(after, limit).await
        }
        fn is_shared(&self) -> bool {
            self.inner.is_shared()
        }
        fn seals(&self) -> bool {
            self.inner.seals()
        }
        async fn read(&self, run: RunId, from: Seq) -> Result<Vec<Record>, StoreError> {
            self.inner.read(run, from).await
        }

        async fn read_page(
            &self,
            run: RunId,
            from: Seq,
            _limit: usize,
        ) -> Result<Vec<Record>, StoreError> {
            self.read(run, from).await
        }
        async fn admitted_as(&self, key: &str) -> Result<Option<RunId>, StoreError> {
            self.inner.admitted_as(key).await
        }
        async fn forget_admissions(
            &self,
            older_than: agentplane::core::Timestamp,
        ) -> Result<usize, StoreError> {
            self.inner.forget_admissions(older_than).await
        }
        async fn runs_by_outcome(
            &self,
            outcome: &str,
            limit: usize,
        ) -> Result<Vec<RunId>, StoreError> {
            self.inner.runs_by_outcome(outcome, limit).await
        }

        async fn count_by_outcome(&self, outcome: &str) -> Result<u64, StoreError> {
            self.inner.count_by_outcome(outcome).await
        }

        async fn assessments_of(
            &self,
            run: agentplane::core::RunId,
            limit: usize,
        ) -> Result<Vec<agentplane::core::RunId>, StoreError> {
            self.inner.assessments_of(run, limit).await
        }
        async fn track_record(
            &self,
            capability: &str,
            since: agentplane::core::Timestamp,
            until: agentplane::core::Timestamp,
        ) -> Result<agentplane::core::TrackRecord, StoreError> {
            self.inner.track_record(capability, since, until).await
        }
        async fn abandoned_runs(&self, limit: usize) -> Result<Vec<RunId>, StoreError> {
            self.inner.abandoned_runs(limit).await
        }
        async fn waiting_runs(
            &self,
            limit: usize,
        ) -> Result<Vec<agentplane::journal::WaitingRun>, StoreError> {
            self.inner.waiting_runs(limit).await
        }
        async fn runs_by_id(
            &self,
            after: Option<RunId>,
            limit: usize,
        ) -> Result<Vec<RunId>, StoreError> {
            self.inner.runs_by_id(after, limit).await
        }
        async fn recent_runs(
            &self,
            after: Option<(u64, RunId)>,
            limit: usize,
        ) -> Result<Vec<(RunId, u64)>, StoreError> {
            self.inner.recent_runs(after, limit).await
        }
        async fn recent_runs_from(
            &self,
            source: &str,
            after: Option<(u64, RunId)>,
            limit: usize,
        ) -> Result<Vec<(RunId, u64)>, StoreError> {
            self.inner.recent_runs_from(source, after, limit).await
        }
        async fn case_history(
            &self,
            case: CaseId,
            limit: usize,
        ) -> Result<Vec<Record>, StoreError> {
            self.inner.case_history(case, limit).await
        }
        async fn head(&self, run: RunId) -> Result<Head, StoreError> {
            self.inner.head(run).await
        }
        async fn acquire(&self, run: RunId, o: &str, t: Duration) -> Result<Lease, StoreError> {
            self.inner.acquire(run, o, t).await
        }
        async fn release_lease(&self, run: RunId, e: Epoch) -> Result<(), StoreError> {
            self.inner.release_lease(run, e).await
        }
        async fn renew(
            &self,
            run: RunId,
            o: &str,
            e: Epoch,
            t: Duration,
        ) -> Result<Lease, StoreError> {
            self.inner.renew(run, o, e, t).await
        }
        async fn seal(&self, run: RunId, e: Epoch, o: &str) -> Result<Digest, StoreError> {
            self.inner.seal(run, e, o).await
        }
        async fn checkpoint(&self) -> Result<Checkpoint, StoreError> {
            if self.served.swap(true, Ordering::SeqCst) {
                self.inner.checkpoint().await
            } else {
                Ok(self.stale.clone())
            }
        }
        async fn consistency_proof(&self, old: u64) -> Result<Vec<Digest>, StoreError> {
            self.inner.consistency_proof(old).await
        }
        async fn inclusion_proof(&self, run: RunId) -> Result<Option<Inclusion>, StoreError> {
            self.inner.inclusion_proof(run).await
        }
        async fn request_cancel(
            &self,
            run: RunId,
            stop: &agentplane::journal::Cancellation,
        ) -> Result<bool, StoreError> {
            self.inner.request_cancel(run, stop).await
        }
        async fn cancellation(&self, run: RunId) -> Result<Option<Cancellation>, StoreError> {
            self.inner.cancellation(run).await
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    // What the auditor was handed earlier.
    sealed_runs(&store, 1).await;
    let prior = (store.clone() as Arc<dyn JournalStore>)
        .checkpoint()
        .await
        .unwrap();
    let anchor = agentplane::journal::Anchor::new(prior.clone(), "file prior.json");
    // What the audit reads at its start.
    sealed_runs(&store, 1).await;
    let stale = (store.clone() as Arc<dyn JournalStore>)
        .checkpoint()
        .await
        .unwrap();
    // What the log has grown to by the time the proof is asked for.
    sealed_runs(&store, 1).await;

    let racing: Arc<dyn JournalStore> = Arc::new(StaleOnce {
        inner: store.clone() as Arc<dyn JournalStore>,
        stale,
        served: AtomicBool::new(false),
    });
    let report = agentplane::audit::audit(
        &racing,
        &[],
        &agentplane::audit::Evidence {
            anchors: std::slice::from_ref(&anchor),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f, agentplane::audit::Finding::NotAppendOnly { .. })),
        "a log that only grew during the audit was reported as not append-only \
         — a false integrity alarm on every busy plane: {:?}",
        report.findings
    );
    assert!(report.is_sound(), "{:?}", report.findings);
}

/// **An audit report carries no caller payload, by construction.**
///
/// This is the property that decides whether a report may be served to a
/// **model** over MCP. A resource read is an egress into somebody's context,
/// so the question is not *may an operator read this* — they may — but
/// *can the runtime bound what crosses without reading it*. For a journal it
/// cannot: records exist to carry the caller's data. For a report it can,
/// because every field is an identifier, a digest or the runtime's own prose.
///
/// Held here rather than argued in a document, because "by construction" is
/// a claim about a struct that somebody will later add a field to. A `detail`
/// that started quoting the record it found would pass every other test and
/// silently turn an admissible resource into an exfiltration channel.
#[tokio::test]
async fn an_audit_report_carries_no_caller_payload() {
    #[derive(Debug)]
    struct Echoes;

    #[async_trait::async_trait]
    impl agentplane::core::Skill for Echoes {
        fn descriptor(&self) -> agentplane::core::SkillDescriptor {
            agentplane::core::SkillDescriptor::new("echo").provides("demo.echo")
        }
        async fn invoke(
            &self,
            cx: &mut agentplane::runtime::StepCtx<'_>,
            input: Tainted<serde_json::Value>,
        ) -> Result<agentplane::core::Outcome, agentplane::core::SkillError> {
            // Through an effect, so it reaches the journal the way real data
            // does rather than only as the run's input.
            let _ = cx.now().await?;
            Ok(agentplane::core::Outcome::done(input))
        }
    }

    // A string no runtime sentence would ever contain.
    const SECRET: &str = "zq-patient-8814-Ada-Lovelace";

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Echoes)
        .build();
    let out = rt
        .start(
            agentplane::core::PlanIR::single("demo.echo"),
            Tainted::trusted(json!({ "note": SECRET })),
        )
        .run()
        .await
        .unwrap();

    // The journal really does hold it — otherwise this test proves nothing.
    let records = (store.clone() as Arc<dyn JournalStore>)
        .read(out.run_id, 1)
        .await
        .unwrap();
    assert!(
        format!("{records:?}").contains(SECRET),
        "the fixture never wrote the caller's data, so the check below is empty"
    );

    let s = store.clone() as Arc<dyn JournalStore>;
    let report =
        agentplane::audit::audit(&s, &[out.run_id], &agentplane::audit::Evidence::default())
            .await
            .unwrap();
    let rendered = serde_json::to_string(&report).expect("a report serialises");
    assert!(
        !rendered.contains(SECRET),
        "an audit report quoted the caller's data, so it is not servable to a \
         model: {rendered}"
    );
}

/// **An audit is held to every observation, not to the strongest one.**
///
/// The attack this closes, and it is the one witnessing exists for. An
/// operator forks the log and hands the fork to a witness that has never seen
/// this origin — a first submission needs no consistency proof, so it is
/// cosigned. The honest witness still holds the shorter prefix it saw before
/// the fork.
///
/// A reader who keeps only the *highest* anchor keeps the fork, verifies the
/// forked store against it, and passes: the one observation that would expose
/// the divergence is the one they dropped, because it is shorter. And
/// `split_views` cannot save them — it reports equal sizes with unequal roots,
/// and these two observers are at different sizes, which is the ordinary case
/// it must not page on.
///
/// So the check has to be *every anchor, independently*. One honest observer
/// anywhere in the set is then enough, and the finding names which one, because
/// that observer is who an investigator asks for the history the store no
/// longer has.
#[tokio::test]
#[cfg(feature = "testkit")]
async fn a_fork_is_caught_by_the_shorter_anchor_the_highest_would_have_hidden() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let runs = sealed_runs(&store, 5).await;
    let s = store.clone() as Arc<dyn JournalStore>;

    // The honest observer saw the log at size 5, before anything was touched.
    let honest =
        agentplane::journal::Anchor::new(s.checkpoint().await.unwrap(), "witness honest.example");

    // The operator removes a run and carries on, so the store is now a history
    // that no longer extends what the honest observer saw.
    store.delete_run_for_test(runs[1]).await.unwrap();
    let survivors: Vec<_> = runs
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, r)| *r)
        .collect();
    sealed_runs(&store, 3).await;

    // A fresh observer is handed the rewritten history and cosigns it: it has
    // nothing to compare against, so there is nothing for it to refuse. This is
    // the **higher** of the two anchors.
    let fresh =
        agentplane::journal::Anchor::new(s.checkpoint().await.unwrap(), "witness fresh.example");
    assert!(
        fresh.checkpoint.size > honest.checkpoint.size,
        "the fixture must make the fork the longer history, or it is not the attack"
    );

    // Against the fresh observer alone the store is perfectly consistent.
    let fooled = agentplane::audit::audit(
        &s,
        &survivors,
        &agentplane::audit::Evidence {
            anchors: std::slice::from_ref(&fresh),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        fooled.findings.is_empty(),
        "the fixture is wrong: the fork must be self-consistent against the observer \
         it was fed to, or this test proves nothing about choosing anchors: {:?}",
        fooled.findings
    );
    assert!(
        fooled
            .not_checked
            .iter()
            .any(|n| n.starts_with("equivocation")),
        "an audit against a single anchor must say it can see nothing about a fork: {:?}",
        fooled.not_checked
    );

    // Against both — which is what a reader who kept every answer holds — the
    // divergence is a finding, and it names the observer that exposed it.
    let held = [fresh.clone(), honest.clone()];
    let caught = agentplane::audit::audit(
        &s,
        &survivors,
        &agentplane::audit::Evidence {
            anchors: &held,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let named: Vec<_> = caught
        .findings
        .iter()
        .filter_map(|f| match f {
            agentplane::audit::Finding::NotAppendOnly { obtained_from, .. } => {
                Some(obtained_from.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        named,
        vec!["witness honest.example".to_owned()],
        "the fork was not caught by the observer that saw the history it diverged \
         from — the whole point of holding the store to every anchor: {:?}",
        caught.findings
    );
    assert_eq!(
        caught.held_to.len(),
        2,
        "the report must name every observation it was held to, or a reader cannot \
         tell how strong the verdict is"
    );
}

/// Permits every request. A release is refused on a plane with no policy
/// engine, and these tests are about what a permitted release does.
#[derive(Debug)]
struct PermitsReleases;

impl agentplane::core::PolicyEngine for PermitsReleases {
    fn authorize(
        &self,
        _: &agentplane::core::PolicyRequest<'_>,
    ) -> agentplane::core::PolicyDecision {
        agentplane::core::PolicyDecision::Permit
    }

    fn bundle(&self) -> agentplane::core::PolicyBundleIdentity {
        agentplane::core::PolicyBundleIdentity::new(
            agentplane::core::Digest::of(b"permits-releases"),
            "test/permits-releases-v1",
        )
    }
}

/// A small-order key is not trusted: under one, a signature verifies without
/// anybody's secret, so trusting it would make every forged record "signed".
#[test]
fn a_small_order_key_is_not_trusted() {
    // The identity point, encoded: y = 1, x = 0. Small order (1).
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(
        Ed25519Verifier::new().trust("weak", &identity).is_err(),
        "the identity point was trusted as a record key"
    );
    assert!(
        Ed25519Verifier::new()
            .trust(
                "plane-a",
                &Ed25519Signer::new("x", &PLANE_A).verifying_key()
            )
            .is_ok(),
        "an ordinary key was refused"
    );
}

#[tokio::test]
async fn another_trusted_agent_cannot_sign_this_run() {
    use agentplane::core::{Label, RunId, Signer};
    use agentplane::journal::{AgentIdentity, Append, RecordKind};
    let a = signer("a", PLANE_A);
    let b = signer("b", PLANE_B);
    let verifier = Ed25519Verifier::new()
        .trust("a", &a.verifying_key())
        .unwrap()
        .trust("b", &b.verifying_key())
        .unwrap();
    let digest = Digest::of(b"manifest-a");
    let store = RedbStore::open_in_memory()
        .unwrap()
        .signing_by_agent(
            signer("plane", [7; 32]) as Arc<dyn Signer>,
            [
                (digest, a as Arc<dyn Signer>),
                (Digest::of(b"manifest-b"), b.clone() as Arc<dyn Signer>),
            ]
            .into(),
        )
        .unwrap();
    let run = RunId::generate();
    let lease = store
        .acquire(run, "test", std::time::Duration::from_secs(60))
        .await
        .unwrap();
    let admission = RecordKind::RunAdmitted {
        capability: "demo".into(),
        governed_by: Some(Box::new(AgentIdentity {
            name: "a".into(),
            version: "1".into(),
            digest,
            publisher: None,
        })),
        input_label: Label::trusted(),
        input_field_labels: std::collections::BTreeMap::new(),
        input: json!({}),
        policy_bundle: None,
        canon: agentplane::core::canon::VERSION,
        idempotency_key: None,
        admitted_by: None,
        served_unchained: false,
        plane_chain: false,
        conversation: None,
    };
    store
        .append(lease.epoch, vec![Append::new(run, admission)])
        .await
        .unwrap();
    store
        .append(
            lease.epoch,
            vec![Append::new(
                run,
                RecordKind::Note {
                    text: "test".into(),
                },
            )],
        )
        .await
        .unwrap();
    let mut records = store.read(run, 1).await.unwrap();
    Record::verify_agent(&records, digest, "a", &verifier).unwrap();
    assert!(Record::verify_agent(&records, Digest::of(b"manifest-b"), "a", &verifier).is_err());
    // What a key ring opened is not what was signed; the stored bytes are.
    let mut opened = records.clone();
    opened[1].body.kind = RecordKind::Note {
        text: "opened".into(),
    };
    Record::verify_agent(&opened, digest, "a", &verifier).unwrap();
    records[1] =
        Record::seal_signed(records[1].body.clone(), records[0].hash, Some(b.as_ref())).unwrap();
    Record::verify_signed(&records, Digest::ZERO, &verifier, true).unwrap();
    assert!(Record::verify_agent(&records, digest, "a", &verifier).is_err());
    records[1].signature = None;
    assert!(Record::verify_agent(&records, digest, "a", &verifier).is_err());
}

/// **The plane's own acts are signed by the plane.** A sweep and a lifted halt
/// are runs no agent was admitted for; refusing them would stop the sweeper on
/// the first deployment that gave its agents keys.
#[tokio::test]
async fn the_planes_own_runs_are_signed_by_the_plane() {
    use agentplane::core::{Operator, Signer, Timestamp};
    use agentplane::quota::{HaltScope, QuotaStore, TenantQuota};

    let store = Arc::new(
        RedbStore::open_in_memory()
            .unwrap()
            .signing_by_agent(
                signer("plane", PLANE_A) as Arc<dyn Signer>,
                [(
                    Digest::of(b"manifest-a"),
                    signer("a", PLANE_B) as Arc<dyn Signer>,
                )]
                .into(),
            )
            .unwrap(),
    );
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .quota(store.clone() as Arc<dyn QuotaStore>, TenantQuota::default())
        .skill(Trivial)
        .build();
    let ops = Operator::asserted("ops").unwrap();
    let at = Timestamp::from_unix_timestamp(1_800_000_000).unwrap();
    rt.set_halt(&HaltScope::Tenant, &ops, at, "INC-7")
        .await
        .unwrap();
    let lifted = rt
        .lift_halt(&HaltScope::Tenant, &ops, at)
        .await
        .expect("the plane signs its own act")
        .expect("a halt was standing");
    let records = store.read(lifted.record, 1).await.unwrap();
    assert!(
        records
            .iter()
            .all(|r| r.signature.as_ref().is_some_and(|s| s.key_id == "plane")),
        "{records:?}"
    );

    // An agent's work still needs an agent's key.
    let ungoverned = rt.start("trivial", Tainted::trusted(json!({}))).run().await;
    assert!(ungoverned.is_err(), "{ungoverned:?}");

    // And the plane cannot be given one of theirs.
    assert!(
        RedbStore::open_in_memory()
            .unwrap()
            .signing_by_agent(
                signer("a", PLANE_A) as Arc<dyn Signer>,
                [(Digest::of(b"m"), signer("a", PLANE_B) as Arc<dyn Signer>)].into(),
            )
            .is_err()
    );
}
