//! Content-addressed storage, and the property that makes it safe to keep bytes
//! outside the hash chain.
//!
//! The journal refuses an oversized record; blobs are where those bytes go. That
//! only preserves tamper-evidence if a swapped blob is *detected*, so that is
//! what these check — against every backend, because a verification implemented
//! in one and forgotten in another is the failure the seam exists to prevent.

#![cfg(feature = "redb")]

use std::sync::Arc;

use agentplane::blob::{BlobError, BlobStore, MemoryBlobs};
use agentplane::core::{Digest, Timestamp};

/// An operator for a fixture, on the weakest basis a real caller could present.
///
/// `Asserted`: a suite that only built the authenticated form would leave the
/// basis a store persists untested on the path an incident actually takes.
fn operator(actor: &str) -> agentplane::core::Operator {
    agentplane::core::Operator::asserted(actor).expect("a fixture names its operator")
}

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_unix_timestamp(secs).expect("representable")
}

fn stores() -> Vec<(&'static str, Arc<dyn BlobStore>)> {
    // `mut` only when a second backend exists to push. Without the annotation
    // this is an unused-mut error in every build that does not enable
    // `opendal` — which `--all-features` can never show you.
    #[cfg_attr(not(feature = "opendal"), allow(unused_mut))]
    let mut out: Vec<(&'static str, Arc<dyn BlobStore>)> =
        vec![("memory", Arc::new(MemoryBlobs::new()))];

    #[cfg(feature = "opendal")]
    {
        use agentplane::blob::OpenDalBlobs;
        let dir = std::env::temp_dir().join(format!("agentplane-blobs-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let op =
            opendal::Operator::new(opendal::services::Fs::default().root(&dir.to_string_lossy()))
                .expect("fs operator");
        out.push(("opendal-fs", Arc::new(OpenDalBlobs::new(op, "blobs"))));
    }
    out
}

/// **Every shipped blob store against one contract, including the composed
/// handles a real deployment reads and writes through.**
///
/// The bare backends are the obvious half. The other three are the ones a
/// plane actually holds: `ScopedBlobs` is what makes one case's erasure reach
/// exactly its own copies, `EncryptedBlobs` is what a sealed deployment writes
/// through, and the two together are the shape `Runtime::drill` derives per
/// case. A decorator that dropped a refusal on the way through would leave the
/// guarantee true of the backend and false of the deployment.
// The battery and the in-process key ring both live behind `testkit`, which a
// default build does not enable — and `just lint` compiles this target without
// it, which is the configuration `--all-features` can never show you.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn every_blob_store_satisfies_the_contract() {
    use agentplane::testkit::conformance::Report;
    use agentplane::testkit::conformance_blob;

    let mut report = Report::default();
    for (name, store) in stores() {
        conformance_blob::check(&store, name, &mut report).await;
        conformance_blob::check_backing(&store, name, &mut report).await;

        let scope = format!("conformance/{name}");
        let scoped: Arc<dyn BlobStore> = Arc::new(agentplane::blob::ScopedBlobs::new(
            Arc::clone(&store),
            scope.clone(),
        ));
        conformance_blob::check(&scoped, &format!("{name}-scoped"), &mut report).await;
        // Also a backing store: `EncryptedBlobs` composes on top of it, so its
        // envelope pair has to work or a scoped *and* sealed deployment has no
        // write path at all.
        conformance_blob::check_backing(&scoped, &format!("{name}-scoped"), &mut report).await;

        #[cfg(feature = "keyring")]
        {
            let keys: Arc<dyn agentplane::keyring::KeyRing> =
                Arc::new(agentplane::testkit::MemoryKeyRing::new());
            let sealed: Arc<dyn BlobStore> = Arc::new(agentplane::keyring::EncryptedBlobs::new(
                Arc::clone(&store),
                Arc::clone(&keys),
                format!("{scope}/sealed"),
            ));
            conformance_blob::check(&sealed, &format!("{name}-sealed"), &mut report).await;

            let both: Arc<dyn BlobStore> = Arc::new(agentplane::keyring::EncryptedBlobs::new(
                Arc::clone(&scoped),
                keys,
                format!("{scope}/both"),
            ));
            conformance_blob::check(&both, &format!("{name}-scoped-sealed"), &mut report).await;
        }
    }
    report.assert_conforms("the shipped blob stores");
}

#[tokio::test]
async fn bytes_come_back_from_the_address_they_went_to() {
    for (name, store) in stores() {
        let digest = store.put(b"printer on fire").await.expect("put");
        let back = store.get(digest).await.expect("get");
        assert_eq!(back, b"printer on fire", "{name} returned other bytes");
        assert!(
            store.has(digest).await.expect("has"),
            "{name} lost the blob"
        );
    }
}

/// The address is the content, so writing twice is writing once.
///
/// This is what makes a blob write safe to retry after an unknown outcome — the
/// disposition every effect in this crate has to reason about. A store that
/// allocated a fresh location per write would turn a retry into a leak.
#[tokio::test]
async fn the_same_bytes_land_at_the_same_address() {
    for (name, store) in stores() {
        let a = store.put(b"same").await.expect("put");
        let b = store.put(b"same").await.expect("put again");
        assert_eq!(a, b, "{name} gave one payload two addresses");
    }
    let mem = MemoryBlobs::new();
    mem.put(b"same").await.expect("put");
    mem.put(b"same").await.expect("put again");
    assert_eq!(
        mem.len(),
        1,
        "a second identical write stored a second copy"
    );
}

/// A blob the caller never wrote is absent, not empty.
#[tokio::test]
async fn a_missing_blob_is_not_silently_empty() {
    for (name, store) in stores() {
        match store.get(Digest::of(b"never written")).await {
            Err(BlobError::NotFound(_)) => {}
            Err(other) => panic!("{name} reported the wrong error: {other}"),
            Ok(bytes) => panic!("{name} invented {} bytes", bytes.len()),
        }
    }
}

/// Altered bytes are refused, not returned.
///
/// The point of keeping the digest in the chain rather than the payload: the
/// journal still commits to exactly these bytes, so storage is the least
/// trusted component and is treated that way. If this check were missing, a
/// blob could be edited by anyone with filesystem access and every later read
/// would hand the altered content to a caller that believed the chain vouched
/// for it.
#[tokio::test]
async fn altered_bytes_are_detected_rather_than_served() {
    let store = MemoryBlobs::new();
    let digest = store.put("€4,200 refund".as_bytes()).await.expect("put");

    store.tamper_for_test(digest, b"$42,000 refund".to_vec());

    match store.get(digest).await {
        Err(BlobError::Corrupt { expected, actual }) => {
            assert_eq!(expected, digest.to_hex());
            assert_ne!(actual, expected, "a corrupt read must name what it found");
        }
        Err(other) => panic!("tampering was reported as something else: {other}"),
        Ok(bytes) => panic!(
            "altered bytes were served as authentic: {}",
            String::from_utf8_lossy(&bytes)
        ),
    }
}

/// **Erasure and loss are different answers, and the store must tell them apart.**
///
/// This is what makes retention possible at all. An Article 17 request removes
/// the bytes; an Article 12 obligation still requires proof of what happened.
/// Both hold *because* the chain committed to a digest rather than to content —
/// but only if a reader arriving afterwards can distinguish "deliberately
/// expired on this date, for this reason" from "gone, cause unknown". Collapse
/// the two and every erasure looks like data loss six months later.
#[tokio::test]
async fn an_expired_blob_is_not_reported_as_missing() {
    for (name, store) in stores() {
        let digest = store.put(b"personal data").await.expect("put");
        store
            .expire(digest, ts(1_700_000_000), "art-17 erasure request")
            .await
            .expect("expire");

        match store.get(digest).await {
            Err(BlobError::Expired { at, reason, .. }) => {
                assert_eq!(at, 1_700_000_000, "{name} lost when the data went");
                assert!(
                    reason.contains("art-17"),
                    "{name} lost why the data went: {reason}"
                );
            }
            Err(BlobError::NotFound(_)) => panic!(
                "{name} reports a deliberate erasure as a missing blob — an \
                 operator cannot tell retention from data loss"
            ),
            Err(other) => panic!("{name}: wrong error: {other}"),
            Ok(b) => panic!("{name} served {} bytes that were erased", b.len()),
        }
    }
}

/// A blob nobody ever wrote is still simply absent.
///
/// Stated separately because the fix for the check above — returning `Expired`
/// for anything unreadable — would pass it while making the distinction
/// meaningless in the other direction.
#[tokio::test]
async fn a_blob_that_never_existed_is_still_not_found() {
    for (name, store) in stores() {
        match store.get(Digest::of(b"never written at all")).await {
            Err(BlobError::NotFound(_)) => {}
            Err(other) => panic!("{name}: wrong error for an absent blob: {other}"),
            Ok(_) => panic!("{name} invented a blob"),
        }
    }
}

/// Expiring twice does not rewrite when the data went.
///
/// The same rule as a repeated stop request: the first record of an
/// intervention is the one on the record, or "when was this erased?" has a
/// wrong answer that looks authoritative.
#[tokio::test]
async fn a_repeated_expiry_keeps_the_first_tombstone() {
    for (name, store) in stores() {
        let digest = store.put(b"twice").await.expect("put");
        store
            .expire(digest, ts(1_000), "first")
            .await
            .expect("expire");
        store
            .expire(digest, ts(9_999), "second")
            .await
            .expect("again");

        match store.get(digest).await {
            Err(BlobError::Expired { at, reason, .. }) => {
                assert_eq!(at, 1_000, "{name} let a retry rewrite the erasure date");
                assert_eq!(reason, "first", "{name} let a retry rewrite the reason");
            }
            other => panic!("{name}: expected an expired blob, got {other:?}"),
        }
    }
}

/// **Erasure is scoped to the case, which is the only unit anyone asks about.**
///
/// Nobody requests that a digest be forgotten; they name a person, and that
/// **A tombstone is read or refused, never guessed.**
///
/// It is the only evidence an erasure happened that outlives the bytes it
/// describes, so a reader that fills in a default answers *expired at the
/// epoch, reason "expired"* — a completed erasure it invented — and
/// `Runtime::drill` counts it under `blobs_erased`, which is the verdict that
/// pages nobody.
///
/// Three damaged shapes, because they fail in different places: bytes that are
/// not the format at all, a well-formed record from a version this build does
/// not read, and an empty object — which is what a partial write leaves.
#[cfg(feature = "opendal")]
#[tokio::test]
async fn a_tombstone_that_does_not_read_is_a_finding_not_an_erasure() {
    use agentplane::blob::OpenDalBlobs;

    let dir = std::env::temp_dir().join(format!("agentplane-tombs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let op = opendal::Operator::new(opendal::services::Fs::default().root(&dir.to_string_lossy()))
        .expect("fs operator");
    let store = OpenDalBlobs::new(op.clone(), "blobs");

    for (what, damage) in [
        (
            "not the format at all",
            "1760000000 art-17 request".to_owned(),
        ),
        (
            "a version this build does not read",
            r#"{"at":1760000000,"reason":"art-17 request","v":99}"#.to_owned(),
        ),
        ("an empty object", String::new()),
    ] {
        let payload = format!("filing for {what}").into_bytes();
        let digest = store.put(&payload).await.expect("put");
        store
            .expire(digest, ts(1_760_000_000), "art-17 request")
            .await
            .expect("expire");

        // A healthy tombstone first, so the damage below is the only difference.
        assert!(
            matches!(store.get(digest).await, Err(BlobError::Expired { .. })),
            "{what}: the fixture did not produce a readable tombstone"
        );

        let hex = digest.to_hex();
        let tomb = format!("blobs/default/{}/{}/{hex}.tomb", &hex[0..2], &hex[2..4]);
        op.write(&tomb, damage.into_bytes())
            .await
            .expect("damage the tombstone");

        match store.get(digest).await {
            Err(BlobError::UnreadableTombstone { .. }) => {}
            other => panic!(
                "{what}: the bytes are gone and the record of why does not read, and this \
                 answered {other:?} — a drill would count an erasure nobody can vouch for"
            ),
        }
        // The raw read is the same reader, so the two cannot disagree about
        // what a tombstone means.
        assert!(
            matches!(
                store.get_raw(digest).await,
                Err(BlobError::UnreadableTombstone { .. })
            ),
            "{what}: the raw read reached a different verdict than get"
        );
        // And a write is still refused: the bytes were removed, whatever the
        // record of it now says.
        assert!(
            matches!(
                store.put(&payload).await,
                Err(BlobError::UnreadableTombstone { .. })
            ),
            "{what}: an unreadable tombstone licensed the write it was standing over"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// **Ordinary work does not undo an erasure, and the refusal says so.**
///
/// Content addressing makes the address the content, so a write of the same
/// bytes at the erased matter's address lands on the erased object. Two doors
/// lead there and both are shut: the erased case refuses to be reopened, so a
/// second run of the same matter opens a new case under a new scope, and the
/// address itself refuses the write.
///
/// The plane here is deliberately **unsealed**: on a sealed deployment the
/// destroyed wrapping key refuses the write first, so the hazard would be
/// invisible in exactly the configuration a reviewer would reach for.
/// How the refusal is classified for a step is `blob::refusal`'s unit test.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_run_cannot_put_back_what_an_erasure_removed() {
    use agentplane::blob::erase_case;
    use agentplane::case::CaseStore;
    use agentplane::core::{
        CorrelationKey, Outcome, Skill, SkillDescriptor, SkillError, Tainted, TenantId,
    };
    use agentplane::runtime::{RunStatus, Runtime, StepCtx};
    use agentplane::store::RedbStore;
    use serde_json::{Value, json};

    const FILING: &[u8] = b"the signed filing";

    #[derive(Debug)]
    struct Files;

    #[async_trait::async_trait]
    impl Skill for Files {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("files").provides("records.file")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let digest = cx.store_blob(FILING).await?;
            Ok(Outcome::done(Tainted::trusted(json!(digest.to_hex()))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let blobs: Arc<dyn BlobStore> = Arc::new(MemoryBlobs::new());
    let keys = [CorrelationKey::new("claim", "CLM-9")];
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn agentplane::journal::JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .blobs(Arc::clone(&blobs))
        .skill(Files)
        .build();

    let first = rt
        .start("records.file", Tainted::trusted(json!({})))
        .terms(agentplane::runtime::RunTerms::default().correlated("claim", &keys))
        .run()
        .await
        .expect("the first run");
    assert!(
        matches!(first.status, RunStatus::Succeeded),
        "{:?}",
        first.status
    );

    let cases: Arc<dyn CaseStore> = Arc::clone(&store) as Arc<dyn CaseStore>;
    let case = cases
        .correlate(&keys)
        .await
        .expect("correlate")
        .expect("a case");
    let tenant = TenantId::default();
    // Closed first: erasing under a live run is refused, because destroying the
    // key freezes every run the case covers.
    cases.close(case).await.expect("close");
    let erased = erase_case(
        Some(blobs.as_ref()),
        store.as_ref(),
        Some(store.as_ref() as &dyn agentplane::journal::JournalStore),
        #[cfg(feature = "keyring")]
        None,
        None,
        &tenant,
        case,
        ts(9_000),
        "art-17 request",
    )
    .await
    .expect("erase");
    assert_eq!(
        erased.blobs, 1,
        "the run's blob was not linked, so nothing was erased"
    );

    // **The same matter cannot be put back.** The erasure scope is the case's,
    // so reopening it would point ordinary work at the scope whose bytes are
    // gone; an erased case refuses the reopening, and a new correlation opens
    // a *new* case with a new scope, which is different work rather than a
    // resurrection.
    assert!(
        cases
            .set_status(case, agentplane::core::CaseStatus::Open)
            .await
            .is_err(),
        "an erased case was reopened, so its next run writes into the erased scope"
    );
    let again = rt
        .start("records.file", Tainted::trusted(json!({})))
        .terms(agentplane::runtime::RunTerms::default().correlated("claim", &keys))
        .run()
        .await
        .expect("the second run is admitted");
    let reopened = cases
        .correlate(&keys)
        .await
        .expect("correlate")
        .expect("a case");
    assert_ne!(reopened, case, "the second run joined the erased case");
    assert!(
        matches!(again.status, RunStatus::Succeeded),
        "{:?}",
        again.status
    );

    // And what reached the store is still a tombstone rather than the filing.
    let scope = agentplane::core::erasure_scope(&tenant, &case.to_string());
    let address = agentplane::blob::unit_address(&scope, Digest::of(FILING));
    match blobs.get(address).await {
        Err(BlobError::Expired { reason, .. }) => {
            assert_eq!(reason, "art-17 request", "the tombstone was rewritten");
        }
        other => panic!("the bytes are back: {other:?}"),
    }

    // A write at the erased address is refused rather than putting the bytes
    // back under the tombstone.
    let refused = agentplane::blob::ScopedBlobs::new(Arc::clone(&blobs), scope)
        .put(FILING)
        .await
        .expect_err("the write is refused");
    assert!(
        matches!(refused, BlobError::Expired { .. }),
        "an erased address took a write: {refused:?}"
    );
}

/// resolves to a matter. So the link from case to bytes has to be recorded when
/// the bytes are written — a digest cannot be reversed to find its case, and
/// nothing can reconstruct it afterwards.
///
/// The second case is the point of the test, and the **shared bytes** are the
/// point of the second case. Content addressing gives identical bytes one
/// digest, so with the bare digest as the storage key two matters holding the
/// same document hold one object — and erasing either destroys the other's
/// copy while the drill reads the loss as *erased by design*, the one verdict
/// that pages nobody. The erasure unit therefore leads the storage address:
/// same bytes in two matters are two objects, and one matter's tombstones
/// cannot reach the other's. A fixture whose cases share no bytes cannot see
/// any of that.
#[cfg(feature = "redb")]
#[tokio::test]
async fn erasing_a_case_leaves_other_cases_alone() {
    use agentplane::blob::{ScopedBlobs, erase_case};
    use agentplane::case::CaseStore;
    use agentplane::core::{CorrelationKey, erasure_scope};
    use agentplane::store::RedbStore;

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let cases: Arc<dyn CaseStore> = Arc::clone(&store) as Arc<dyn CaseStore>;
    let blobs: Arc<dyn BlobStore> = Arc::new(MemoryBlobs::new());
    let tenant = agentplane::core::TenantId::default();

    let mine = cases
        .correlate_or_open("matter", &[CorrelationKey::new("ns", "SUBJECT-1")], ts(10))
        .await
        .expect("open")
        .case_id();
    let theirs = cases
        .correlate_or_open("matter", &[CorrelationKey::new("ns", "SUBJECT-2")], ts(10))
        .await
        .expect("open")
        .case_id();

    // Each case writes through its own unit-scoped handle, exactly as
    // `StepCtx::store_blob` does.
    let mine_blobs = ScopedBlobs::new(
        Arc::clone(&blobs),
        erasure_scope(&tenant, &mine.to_string()),
    );
    let their_blobs = ScopedBlobs::new(
        Arc::clone(&blobs),
        erasure_scope(&tenant, &theirs.to_string()),
    );

    let shared = "the same PDF, fetched in both matters".as_bytes();
    let a = mine_blobs.put(shared).await.expect("put");
    let b = mine_blobs
        .put(b"subject one, document b")
        .await
        .expect("put");
    // The other matter holds the identical bytes: one digest, two objects.
    let other = their_blobs.put(shared).await.expect("put");
    assert_eq!(a, other, "identical bytes carry one content digest");
    // And bytes of its own. Both halves are needed: the shared digest is what
    // a scoped *address* protects, and this distinct one is what a scoped
    // `blobs_of` protects — a list that answered with every case's artifacts
    // would be invisible against the shared digest alone, because the extra
    // entry is one the erasing case already holds.
    let only_theirs = their_blobs
        .put(b"subject two, their own document")
        .await
        .expect("put");
    cases.link_blob(mine, a, ts(11)).await.expect("link");
    cases.link_blob(mine, b, ts(12)).await.expect("link");
    cases.link_blob(theirs, other, ts(11)).await.expect("link");
    cases
        .link_blob(theirs, only_theirs, ts(12))
        .await
        .expect("link");

    cases.close(mine).await.expect("close");
    let n = erase_case(
        Some(blobs.as_ref()),
        cases.as_ref(),
        None,
        #[cfg(feature = "keyring")]
        None,
        None,
        &tenant,
        mine,
        ts(500),
        "art-17 request",
    )
    .await
    .expect("erase");
    assert_eq!(
        n.blobs, 2,
        "the erasure walked a list that is not this case's own — it expired \
         {} artifacts where the matter holds two",
        n.blobs
    );

    for (label, digest) in [("a", a), ("b", b)] {
        match mine_blobs.get(digest).await {
            Err(BlobError::Expired { reason, at, digest }) => {
                assert_eq!(at, 500);
                assert!(reason.contains("art-17"), "blob {label} lost its reason");
                assert!(
                    digest.contains(&a.to_hex()) || digest.contains(&b.to_hex()),
                    "the tombstone names a derived address, not the content \
                     digest a reader can find in a journal: {digest}"
                );
            }
            other => panic!("blob {label} was not expired: {other:?}"),
        }
    }

    // Both of the other matter's artifacts survive: its copy of the shared
    // bytes, and its own.
    assert_eq!(
        their_blobs
            .get(other)
            .await
            .expect("the other case's identical bytes are untouched"),
        shared,
        "erasing one case destroyed another case's copy of the same bytes"
    );
    assert!(
        their_blobs.get(only_theirs).await.is_ok(),
        "erasing one case reached an artifact only the other matter holds"
    );
}

/// Re-linking the same bytes is one artifact, not two.
///
/// Two runs on one case storing identical content land on one digest by
/// construction. Counting it twice would report an erasure that did not happen.
#[cfg(feature = "redb")]
#[tokio::test]
async fn one_case_storing_the_same_bytes_twice_has_one_blob() {
    use agentplane::case::CaseStore;
    use agentplane::core::CorrelationKey;
    use agentplane::store::RedbStore;

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let cases: Arc<dyn CaseStore> = Arc::clone(&store) as Arc<dyn CaseStore>;
    let case = cases
        .correlate_or_open("matter", &[CorrelationKey::new("ns", "DUP")], ts(10))
        .await
        .expect("open")
        .case_id();

    let d = Digest::of(b"the same bytes");
    cases.link_blob(case, d, ts(11)).await.expect("link");
    cases.link_blob(case, d, ts(99)).await.expect("link again");

    assert_eq!(
        cases.blobs_of(case).await.expect("read").len(),
        1,
        "the same content linked twice was counted as two artifacts"
    );
}

// ── Tenancy ─────────────────────────────────────────────────────────────────
//
// Every test below hands the attacker a **valid** identifier belonging to the
// other tenant, because that is the realistic leak: not a guessed id, but a real
// one arriving through a path that never checked whose it was. Each also carries
// a positive half — the owning tenant must still reach its own — since a lookup
// broken for everybody passes every negative assertion here.

/// Two producers using the same id are two events, not one.
///
/// `CloudEvents` defines uniqueness as `(source, id)`, and the reason is exactly
/// this: an id is unique *within* a producer, so deduplicating on it alone makes
/// two producers swallow each other's messages. The collision is silent, because
/// the second message looks precisely like a retry of the first — the failure
/// mode is a message that was never processed and never reported missing.
#[cfg(feature = "redb")]
#[tokio::test]
async fn two_producers_sharing_an_id_are_not_one_event() {
    use agentplane::case::EventStore;
    use agentplane::core::{CorrelationKey, InboundEvent};
    use agentplane::store::RedbStore;

    let store = RedbStore::open_in_memory().expect("store");
    let from = |source: &str| InboundEvent {
        source: source.to_owned(),
        // The same id from both — ordinary, since each producer numbers its own.
        id: "42".to_owned(),
        kind: "ack.received".to_owned(),
        correlation: vec![CorrelationKey::new("document", "DOC-1")],
        payload: serde_json::json!({"from": source}),
        by: None,
    };

    assert!(
        store.buffer(&from("erp"), ts(1)).await.expect("first"),
        "the first event was not buffered"
    );
    assert!(
        store.buffer(&from("crm"), ts(2)).await.expect("second"),
        "a second producer's message with the same id was swallowed as a \
         duplicate — it will never be processed and nothing will report it"
    );

    // And a genuine retry *is* still deduplicated, so this did not simply
    // disable the dedup it is checking.
    assert!(
        !store.buffer(&from("erp"), ts(3)).await.expect("retry"),
        "the same producer's retry was accepted twice, so deduplication is off \
         rather than correctly scoped"
    );
}

/// A store handle for one tenant cannot read another's journal.
///
/// The base case the rest of tenancy rests on. The attacker holds a **valid**
/// run id belonging to the other tenant — which is the realistic leak, since ids
/// travel in URLs, logs and error messages — and the read must find nothing
/// rather than find it filtered.
#[cfg(feature = "redb")]
#[tokio::test]
async fn a_tenant_cannot_read_another_tenants_run_even_holding_its_id() {
    use agentplane::core::{Label, RunId, TenantId};
    use agentplane::journal::{Append, JournalStore, RecordKind};
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));

    let run = RunId::generate();
    let lease = acme
        .acquire(run, "acme-worker", std::time::Duration::from_mins(1))
        .await
        .expect("acme leases");
    acme.append(
        lease.epoch,
        vec![Append::new(
            run,
            RecordKind::RunAdmitted {
                capability: "settlement.check".into(),
                governed_by: None,
                input_label: Label::trusted(),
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
    .expect("acme appends");

    assert!(
        globex.read(run, 0).await.expect("globex reads").is_empty(),
        "a store handle for one tenant read another tenant's journal while \
         holding nothing but a valid run id"
    );
    assert_eq!(
        globex.head(run).await.expect("globex head").seq,
        0,
        "another tenant's chain head leaked, which tells them a run exists"
    );

    // The owning tenant still reads its own, so this isolated rather than
    // broke reads.
    assert_eq!(
        acme.read(run, 0).await.expect("acme reads").len(),
        1,
        "the owning tenant lost its own record"
    );
}

/// A sweeper does not claim another tenant's timers.
///
/// Timers are swept by due time, which is a global ordering: without the tenant
/// leading the index, the soonest timer anywhere is the next one this plane
/// fires. It would then wake another tenant's run under this plane's identity.
#[cfg(feature = "redb")]
#[tokio::test]
async fn a_sweep_does_not_claim_another_tenants_timers() {
    use agentplane::case::TimerStore;
    use agentplane::core::{EffectKey, Phase, RunId, StepId, TenantId, Timer};
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));

    let timer = |run| Timer {
        run,
        effect: EffectKey::from_hex(&"aa".repeat(32)).expect("a key"),
        case: None,
        step: StepId(0),
        phase: Phase::Forward,
        fire_at: ts(10),
    };

    let acme_run = RunId::generate();
    acme.arm(&timer(acme_run)).await.expect("acme arms");

    let mine = globex.claim_due(ts(100), 10).await.expect("globex sweeps");
    assert!(
        mine.is_empty(),
        "a sweeper claimed another tenant's timer, which wakes that tenant's \
         run under this plane's identity: {mine:?}"
    );

    let ours = acme.claim_due(ts(100), 10).await.expect("acme sweeps");
    assert_eq!(
        ours.len(),
        1,
        "the owning tenant must still find its own timer, or the scoping \
         removed the feature rather than isolating it"
    );
    assert_eq!(ours[0].run, acme_run);
}

/// One tenant's event never resumes another tenant's waiting run.
///
/// The worst thing an event store can do. Subscriptions are matched by kind and
/// correlation — both business-shaped values that two tenants will legitimately
/// share, since `document`/`DOC-1` means something different to each. Without
/// the tenant leading the match index, a delivery would find the other tenant's
/// waiter and resume *their* run with *this* payload.
#[cfg(feature = "redb")]
#[tokio::test]
async fn one_tenants_event_does_not_resume_another_tenants_run() {
    use agentplane::case::EventStore;
    use agentplane::core::{
        CorrelationKey, EffectKey, InboundEvent, Phase, RunId, StepId, Subscription, TenantId,
    };
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));

    // Globex is waiting on a correlation key acme also uses — the realistic
    // case, since business keys are not globally unique.
    let waiting = RunId::generate();
    let sub = Subscription {
        run: waiting,
        effect: EffectKey::from_hex(&"bb".repeat(32)).expect("a key"),
        case: None,
        step: StepId(0),
        phase: Phase::Forward,
        kind: "ack.received".to_owned(),
        correlation: vec![CorrelationKey::new("document", "DOC-1")],
        from: None,
    };
    globex.subscribe(&sub, ts(1)).await.expect("globex waits");

    let event = InboundEvent {
        source: "erp".to_owned(),
        id: "evt-1".to_owned(),
        kind: "ack.received".to_owned(),
        correlation: vec![CorrelationKey::new("document", "DOC-1")],
        payload: serde_json::json!({"ok": true}),
        by: None,
    };

    // Buffered *in acme*, which is what makes this a tenancy question rather
    // than a "no such event" one: the row exists, under the wrong tenant.
    assert!(acme.buffer(&event, ts(2)).await.expect("acme buffers"));
    assert!(
        acme.match_waiter(&event, ts(3))
            .await
            .expect("acme matches")
            .is_none(),
        "one tenant's message resumed another tenant's waiting run, handing it \
         a payload nobody sent it"
    );

    // The same message inside globex does resume it, so the match path works
    // and the assertion above failed for the reason it claims.
    assert!(globex.buffer(&event, ts(4)).await.expect("globex buffers"));
    let matched = globex
        .match_waiter(&event, ts(5))
        .await
        .expect("globex matches")
        .expect("globex's own event must resume its own waiter");
    assert_eq!(matched.run, waiting);
}

/// One tenant's run never joins another tenant's case.
///
/// Correlation keys are business values — `document`/`DOC-1` means something
/// different to every tenant, and two of them using the same one is ordinary,
/// not a collision. Without the tenant leading the correlation index, the second
/// tenant's run would be attached to the first's case: they would share a
/// history, a deadline set, and an erasure unit.
#[cfg(feature = "redb")]
#[tokio::test]
async fn one_tenants_run_does_not_join_another_tenants_case() {
    use agentplane::case::CaseStore;
    use agentplane::core::{CorrelationKey, TenantId};
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));
    let key = [CorrelationKey::new("document", "DOC-1")];

    let theirs = acme
        .correlate_or_open("clearing", &key, ts(1))
        .await
        .expect("acme opens");
    let mine = globex
        .correlate_or_open("clearing", &key, ts(2))
        .await
        .expect("globex opens");

    assert_ne!(
        theirs.case_id(),
        mine.case_id(),
        "globex joined acme's case on a shared business key — the two would \
         share a history, a deadline set and an erasure unit"
    );

    // And each still finds its own, so this isolated rather than broke it.
    assert_eq!(
        acme.correlate(&key).await.expect("acme correlates"),
        Some(theirs.case_id()),
        "acme cannot find the case it just opened"
    );
    assert_eq!(
        globex.correlate(&key).await.expect("globex correlates"),
        Some(mine.case_id()),
        "globex cannot find the case it just opened"
    );
}

/// One tenant's worklist is not another tenant's, even holding a valid id.
///
/// A task id is derived, travels in URLs and webhook payloads, and is not a
/// secret — so the attacker here holds a **valid** id belonging to the other
/// tenant, because a guessed one proves nothing. Reading it must be a miss;
/// claiming or deciding it must fail as *not found*, not as *held*; and the
/// other tenant's queue must not list it. Each half is paired with the owner
/// still finding its own row, since a query broken for everybody passes every
/// negative assertion.
#[cfg(feature = "redb")]
#[tokio::test]
async fn one_tenants_tasks_are_not_another_tenants_to_decide() {
    use agentplane::case::{ClaimError, TaskStore};
    use agentplane::core::{
        EffectKey, Justification, OnExpiry, Priority, RunId, Task, TaskId, TaskState, TenantId,
    };
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));

    let run = RunId::generate();
    let task = Task {
        id: TaskId::derive(run, EffectKey::from_hex(&"cc".repeat(32)).expect("a key")),
        run,
        case: None,
        kind: "approval".into(),
        justification: Justification::new(
            agentplane::core::Tainted::trusted("needs a person".to_owned()),
            serde_json::json!({}),
        ),
        candidate_roles: vec!["ops".into()],
        escalate_to: Vec::new(),
        excluded_actors: Vec::new(),
        assignee: None,
        priority: Priority::Normal,
        state: TaskState::Open,
        on_expiry: OnExpiry::Deny,
        created_at: ts(1_000),
        due_at: None,
        escalated: false,
        withheld: None,
    };
    acme.open(&task).await.expect("acme opens");

    // The valid id, presented across the boundary: a miss, never a row.
    assert!(
        globex.task(task.id).await.expect("globex reads").is_none(),
        "a tenant read another tenant's task while holding nothing but its id"
    );
    assert!(
        matches!(
            globex
                .claim(
                    task.id,
                    "carol",
                    &["ops".to_owned()],
                    agentplane::core::Timestamp::UNIX_EPOCH
                )
                .await,
            Err(ClaimError::NotFound(_))
        ),
        "a claim across the tenant boundary was answered with something other \
         than not-found — even 'held by alice' leaks who is reviewing what"
    );
    assert!(
        globex
            .queue(&["ops".to_owned()], 10)
            .await
            .expect("globex queue")
            .is_empty(),
        "another tenant's task appeared in this tenant's queue"
    );
    assert_eq!(globex.open_count().await.expect("globex count"), 0);

    // The positive halves: the owner still sees and claims its own work.
    assert_eq!(
        acme.queue(&["ops".to_owned()], 10)
            .await
            .expect("acme queue")
            .len(),
        1,
        "the owning tenant lost its own queue"
    );
    assert_eq!(acme.open_count().await.expect("acme count"), 1);
    assert!(
        acme.claim(
            task.id,
            "alice",
            &["ops".to_owned()],
            agentplane::core::Timestamp::UNIX_EPOCH
        )
        .await
        .is_ok(),
        "the owning tenant could not claim its own task"
    );
}

/// One tenant's batch reservations are not another tenant's.
///
/// A batch id and an item key are both caller-chosen strings, so two tenants
/// using `batch-1`/`item-001` is ordinary. A reservation that crossed the
/// boundary would hand one tenant the other's run id — the exactly-once
/// arbiter for work that is not theirs.
#[cfg(feature = "redb")]
#[tokio::test]
async fn one_tenants_batch_reservations_are_not_another_tenants() {
    use agentplane::batch::BatchStore;
    use agentplane::core::{BatchId, RunId, TenantId};
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));

    let batch = BatchId::generate();
    let theirs = RunId::generate();
    acme.open(batch, "digest").await.expect("acme opens");
    acme.reserve(batch, "item-001", theirs)
        .await
        .expect("acme reserves");
    acme.mark_exhausted(batch).await.expect("acme exhausts");

    // The same batch id, the same item key, across the boundary: globex must
    // get its *own* reservation, not acme's run id.
    let mine = RunId::generate();
    globex.open(batch, "digest").await.expect("globex opens");
    let reserved = globex
        .reserve(batch, "item-001", mine)
        .await
        .expect("globex reserves");
    assert_eq!(
        reserved.run, mine,
        "a reservation crossed the tenant boundary and handed this tenant \
         another tenant's run id"
    );
    assert!(
        !globex.is_exhausted(batch).await.expect("globex reads"),
        "another tenant's exhaustion closed this tenant's batch"
    );
    // The positive half: acme's original reservation still stands.
    let original = acme
        .reserve(batch, "item-001", RunId::generate())
        .await
        .expect("acme re-reserves");
    assert_eq!(
        original.run, theirs,
        "the owning tenant's reservation lost its original run id"
    );
    assert!(acme.is_exhausted(batch).await.expect("acme reads"));
}

/// One tenant's dead letters are not another tenant's to read.
///
/// The dead-letter view is read by an operator deciding what went wrong, and
/// event payloads are the caller's data — a listing that walked every tenant's
/// retired events would show one tenant the traffic of all of them.
#[cfg(feature = "redb")]
#[tokio::test]
async fn one_tenants_dead_letters_are_not_another_tenants() {
    use agentplane::case::EventStore;
    use agentplane::core::{CorrelationKey, InboundEvent, TenantId};
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));

    let event = InboundEvent {
        source: "erp".to_owned(),
        id: "evt-dead-1".to_owned(),
        kind: "ack.received".to_owned(),
        correlation: vec![CorrelationKey::new("document", "DOC-9")],
        payload: serde_json::json!({"payer": "Ada Lovelace"}),
        by: None,
    };
    assert!(acme.buffer(&event, ts(1)).await.expect("acme buffers"));
    assert_eq!(
        acme.sweep_unclaimed(ts(100), "nobody was waiting")
            .await
            .expect("acme sweeps"),
        1
    );

    assert!(
        globex
            .dead_letters(10)
            .await
            .expect("globex reads")
            .is_empty(),
        "another tenant's dead letters appeared in this tenant's listing"
    );
    // The positive half: the owner still reads its own.
    let letters = acme.dead_letters(10).await.expect("acme reads");
    assert_eq!(
        letters.len(),
        1,
        "the owning tenant lost its own dead letter"
    );
    assert_eq!(letters[0].event.id, "evt-dead-1");
}

/// A plane and a store scoped to different tenants is refused at build.
///
/// The two are set separately — the plane's tenant scopes data keys and the
/// policy request, the store's scopes its keys — and nothing about the mismatch
/// is visible afterwards. It works: runs are admitted, effects are authorized
/// under the right tenant, blobs are sealed under the right key, and every row
/// lands in a keyspace belonging to somebody else.
#[cfg(feature = "redb")]
#[test]
fn a_plane_will_not_start_over_another_tenants_store() {
    use agentplane::core::TenantId;
    use agentplane::runtime::Runtime;
    use agentplane::store::RedbStore;

    let store = std::sync::Arc::new(
        RedbStore::open_in_memory()
            .expect("store")
            .for_tenant(TenantId::new("globex").expect("valid")),
    );
    let acme = TenantId::new("acme").expect("valid");

    let mismatched = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        drop(Runtime::builder(store).tenant(acme).build());
    }));
    assert!(
        mismatched.is_err(),
        "a plane started as 'acme' over a store serving 'globex' — its runs go \
         into globex's keyspace and nothing about that is visible at runtime"
    );

    // Matched, it starts — so the check is a check and not a refusal to run.
    let store = std::sync::Arc::new(
        RedbStore::open_in_memory()
            .expect("store")
            .for_tenant(TenantId::new("acme").expect("valid")),
    );
    let _ = Runtime::builder(store)
        .tenant(TenantId::new("acme").expect("valid"))
        .build();
}

/// Every independently wired operational store must serve the plane's tenant.
#[cfg(feature = "redb")]
#[test]
fn a_plane_refuses_mismatched_timer_batch_and_authority_stores() {
    use agentplane::authority::AuthorityStore;
    use agentplane::batch::BatchStore;
    use agentplane::case::TimerStore;
    use agentplane::core::TenantId;
    use agentplane::journal::JournalStore;
    use agentplane::runtime::{BuildError, Runtime};
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = || TenantId::new("acme").expect("tenant");
    let journal = || Arc::new(base.clone().for_tenant(acme()));
    let globex = || {
        Arc::new(
            base.clone()
                .for_tenant(TenantId::new("globex").expect("tenant")),
        )
    };
    let assert_store = |result: Result<Arc<Runtime>, BuildError>, expected| {
        assert!(matches!(
            result,
            Err(BuildError::StateStoreTenant {
                store,
                plane,
                tenant,
            }) if store == expected && plane == "acme" && tenant == "globex"
        ));
    };

    assert_store(
        Runtime::builder(journal() as Arc<dyn JournalStore>)
            .tenant(acme())
            .timers(globex() as Arc<dyn TimerStore>)
            .try_build(),
        "timer",
    );
    assert_store(
        Runtime::builder(journal() as Arc<dyn JournalStore>)
            .tenant(acme())
            .batches(globex() as Arc<dyn BatchStore>)
            .try_build(),
        "batch",
    );
    assert_store(
        Runtime::builder(journal() as Arc<dyn JournalStore>)
            .tenant(acme())
            .authorities(globex() as Arc<dyn AuthorityStore>)
            .try_build(),
        "authority",
    );
}

/// A plane will not start over another tenant's blob store.
///
/// The same mismatch as the journal one and a separate wire: a plane can be
/// given a correctly-scoped journal and a blob store still on `default`, and
/// nothing about that is visible at runtime. Its artifacts would land in another
/// tenant's erasure unit — so an erasure request for *that* tenant destroys
/// this one's data, and this tenant's own erasure reaches nothing.
#[cfg(feature = "redb")]
#[test]
fn a_plane_will_not_start_over_another_tenants_blobs() {
    use agentplane::blob::{BlobStore, MemoryBlobs};
    use agentplane::core::TenantId;
    use agentplane::runtime::Runtime;
    use agentplane::store::RedbStore;

    let acme = || TenantId::new("acme").expect("valid");
    let store = || {
        std::sync::Arc::new(
            RedbStore::open_in_memory()
                .expect("store")
                .for_tenant(acme()),
        )
    };

    let mismatched = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(
            Runtime::builder(store())
                .tenant(acme())
                // Correct journal, blob store left on the default tenant.
                .blobs(std::sync::Arc::new(MemoryBlobs::new()) as std::sync::Arc<dyn BlobStore>)
                .build(),
        );
    }));
    assert!(
        mismatched.is_err(),
        "a plane on 'acme' started over a blob store serving another tenant — \
         its artifacts land in that tenant's erasure unit, so their erasure \
         destroys this tenant's data and this tenant's erasure reaches nothing"
    );

    // Matched, it starts, so this is a check rather than a refusal to run.
    let _ = Runtime::builder(store())
        .tenant(acme())
        .blobs(std::sync::Arc::new(MemoryBlobs::new().for_tenant(acme()))
            as std::sync::Arc<dyn BlobStore>)
        .build();
}

/// Erasing one tenant's blob does not destroy another tenant's.
///
/// The severe half of blob tenancy, and the one encryption does not fix. Blobs
/// are content-addressed, so two tenants writing identical bytes — a standard
/// form, an empty document, a common attachment — land on one object when the
/// path has no tenant in it. Expiring it to discharge one tenant's erasure
/// request then destroys the other tenant's data *and reports both requests
/// satisfied*: the request nobody made is marked done, and the data that should
/// have survived is gone.
#[cfg(feature = "opendal")]
#[tokio::test]
async fn erasing_one_tenants_blob_leaves_another_tenants_alone() {
    use agentplane::blob::OpenDalBlobs;
    use agentplane::core::TenantId;

    let dir = std::env::temp_dir().join(format!("agentplane-tenant-blobs-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let op = opendal::Operator::new(opendal::services::Fs::default().root(&dir.to_string_lossy()))
        .expect("fs operator");

    let base = OpenDalBlobs::new(op, "blobs");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));

    // The realistic collision: the same bytes, written independently.
    let shared = b"the standard terms, filed by everyone";
    let mine = acme.put(shared).await.expect("acme put");
    let theirs = globex.put(shared).await.expect("globex put");
    assert_eq!(
        mine, theirs,
        "content addressing must still give one digest — this test is about \
         the storage path, not the address"
    );

    acme.expire(mine, ts(1), "an article 17 request")
        .await
        .expect("acme erases");

    assert!(
        globex.get(theirs).await.is_ok(),
        "erasing one tenant's blob destroyed another tenant's identical bytes, \
         and reported an erasure nobody asked for as discharged"
    );
    // And the erasure did reach acme's own copy, so it isolated rather than
    // simply failing to erase.
    assert!(
        acme.get(mine).await.is_err(),
        "the erasure reached nothing at all"
    );
}

/// One tenant's dead runs are not another tenant's to recover.
///
/// `abandoned_runs` feeds the recovery sweep, which **resumes** everything it
/// returns — so a cross-tenant row here is not a leaked identifier but another
/// tenant's run executed under this plane's identity, policy engine and
/// budget. The attacker half holds a *valid* dead lease from the other tenant,
/// because a guessed id proves nothing; the positive half proves the scoping
/// isolated the feature rather than removing it.
#[cfg(feature = "redb")]
#[tokio::test]
async fn one_tenants_dead_runs_are_not_another_tenants_to_recover() {
    use agentplane::core::{RunId, TenantId};
    use agentplane::journal::JournalStore;
    use agentplane::store::RedbStore;

    let base = RedbStore::open_in_memory().expect("store");
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));

    // A real acme instance dies holding a real acme run.
    let dead = RunId::generate();
    acme.acquire(dead, "acme-worker", std::time::Duration::from_secs(1))
        .await
        .expect("acme leases");
    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;

    let theirs = globex.abandoned_runs(10).await.expect("globex sweeps");
    assert!(
        theirs.is_empty(),
        "another tenant's dead run was offered for recovery — it would be \
         resumed under this plane's identity and policy: {theirs:?}"
    );

    let ours = acme.abandoned_runs(10).await.expect("acme sweeps");
    assert_eq!(
        ours,
        vec![dead],
        "the owning tenant must still find its own dead run, or the scoping \
         removed the feature rather than isolating it"
    );
}

/// Two closed matters past any window, each with bytes of its own.
///
/// Separate from the test because what it sets up is not what the test claims:
/// the claims are about what a sweep does, and burying them under a fixture is
/// how a test stops reading as a statement about behaviour.
#[cfg(feature = "redb")]
#[allow(clippy::type_complexity)]
async fn two_closed_matters_one_of_them_held() -> (
    Arc<dyn agentplane::case::CaseStore>,
    Arc<dyn BlobStore>,
    agentplane::core::TenantId,
    agentplane::core::CaseId,
    agentplane::core::CaseId,
    agentplane::blob::ScopedBlobs,
    agentplane::core::Digest,
    agentplane::blob::ScopedBlobs,
    agentplane::core::Digest,
) {
    use agentplane::blob::ScopedBlobs;
    use agentplane::case::CaseStore;
    use agentplane::core::{CorrelationKey, erasure_scope};
    use agentplane::store::RedbStore;

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let cases: Arc<dyn CaseStore> = Arc::clone(&store) as Arc<dyn CaseStore>;
    let blobs: Arc<dyn BlobStore> = Arc::new(MemoryBlobs::new());
    let tenant = agentplane::core::TenantId::default();

    let held = cases
        .correlate_or_open(
            "matter",
            &[CorrelationKey::new("ns", "UNDER-ORDER")],
            ts(10),
        )
        .await
        .expect("open")
        .case_id();
    let ordinary = cases
        .correlate_or_open("matter", &[CorrelationKey::new("ns", "ROUTINE")], ts(10))
        .await
        .expect("open")
        .case_id();

    let held_blobs = ScopedBlobs::new(
        Arc::clone(&blobs),
        erasure_scope(&tenant, &held.to_string()),
    );
    let ordinary_blobs = ScopedBlobs::new(
        Arc::clone(&blobs),
        erasure_scope(&tenant, &ordinary.to_string()),
    );
    let kept = held_blobs
        .put(b"evidence in a live dispute")
        .await
        .expect("put");
    let doomed = ordinary_blobs
        .put(b"a routine attachment")
        .await
        .expect("put");
    cases.link_blob(held, kept, ts(11)).await.expect("link");
    cases
        .link_blob(ordinary, doomed, ts(11))
        .await
        .expect("link");
    cases.close(held).await.expect("close");
    cases.close(ordinary).await.expect("close");
    (
        cases,
        blobs,
        tenant,
        held,
        ordinary,
        held_blobs,
        kept,
        ordinary_blobs,
        doomed,
    )
}

/// **A held matter survives the sweep that would otherwise have erased it.**
///
/// The one control in this crate that makes an erasure *fail*, checked where it
/// has to hold: the automatic pass. A retention sweep runs on a window nobody
/// re-reads, and the matter somebody has been ordered to preserve looks exactly
/// like every other closed case old enough to go.
///
/// Four claims, and the last two are the ones a store could pass the first two
/// without honouring. The bytes are still readable afterwards. The pass reports
/// the matter as *held* rather than as *failed* — the two mean opposite things
/// and an operator acts on them differently. Nothing was half-done: the hold is
/// checked before the first tombstone, so a held case has no expired blobs. And
/// once the hold is lifted the same sweep erases it, which is what makes the
/// hold a pause rather than an exemption.
#[cfg(feature = "redb")]
#[tokio::test]
async fn a_legal_hold_stops_the_retention_sweep_and_lifting_it_lets_the_sweep_through() {
    use agentplane::core::LegalHold;

    let (cases, blobs, tenant, held, ordinary, held_blobs, kept, ordinary_blobs, doomed) =
        two_closed_matters_one_of_them_held().await;

    cases
        .place_hold(
            held,
            &LegalHold {
                placed_at: ts(12),
                reason: "preservation order 2026-114".to_owned(),
                by: operator("compliance"),
            },
        )
        .await
        .expect("place hold");

    // Both matters are closed and past the window; only one may go.
    let plan = agentplane::retention::plan(cases.as_ref(), ts(1_000))
        .await
        .expect("plan");
    assert_eq!(
        plan.due,
        vec![ordinary],
        "the dry run would erase a held matter"
    );
    assert_eq!(
        plan.held,
        vec![held],
        "the dry run does not say why it is staying"
    );

    let stores = agentplane::retention::Stores {
        cases: &cases,
        blobs: Some(&blobs),
        #[cfg(feature = "keyring")]
        keys: None,
        tenant: &tenant,
        disclosures: None,
    };
    let report = agentplane::retention::retain(
        &stores,
        &agentplane::store::RedbStore::open_in_memory().expect("journal"),
        ts(1_000),
        ts(20),
        "retention",
    )
    .await
    .expect("retain");

    assert_eq!(
        report.erased, 1,
        "the sweep did not erase the unheld matter"
    );
    assert!(
        report.failures.is_empty(),
        "a hold was reported as a failure, which pages somebody about a \
         control doing its job: {:?}",
        report.failures
    );
    assert!(
        report
            .held
            .iter()
            .any(|h| h.contains("preservation order 2026-114")),
        "the report does not say on whose instruction the matter is still \
         there: {:?}",
        report.held
    );

    // Nothing was half-done, and the bytes are still there.
    assert!(
        held_blobs.get(kept).await.is_ok(),
        "a held matter's bytes were expired anyway"
    );
    assert!(
        matches!(
            ordinary_blobs.get(doomed).await,
            Err(agentplane::blob::BlobError::Expired { .. })
        ),
        "the unheld matter was not erased"
    );

    // A pause, not an exemption.
    assert!(
        cases.release_hold(held).await.expect("release"),
        "the hold was not there to lift"
    );
    let after = agentplane::retention::retain(
        &stores,
        &agentplane::store::RedbStore::open_in_memory().expect("journal"),
        ts(1_000),
        ts(30),
        "retention",
    )
    .await
    .expect("retain");
    assert!(
        after.held.is_empty(),
        "a released matter is still reported as preserved: {:?}",
        after.held
    );
    // Only the released one: the matter the first pass erased carries a
    // completed erasure record, and a pass that erased it again would report
    // the same matter erased on every date it ran.
    assert_eq!(after.erased, 1, "a released matter was not erased");
    assert!(
        matches!(
            held_blobs.get(kept).await,
            Err(agentplane::blob::BlobError::Expired { .. })
        ),
        "lifting the hold did not let the sweep through"
    );
}

/// **The refusal sits against the destruction, not only in the plan.**
///
/// `retention::plan` filters held matters out before the sweep reaches them, so
/// the sweep alone never exercises the check inside `erase_case` — and that
/// check is the one that matters. It covers the operator calling the verb
/// directly, and it covers the hold placed *between* a plan and the pass that
/// acts on it, which is the only window in which a held case arrives at the
/// erasure at all. A guard that only the happy path exercises is a guard that
/// looks present and is not.
#[cfg(feature = "redb")]
#[tokio::test]
async fn erasing_a_held_case_directly_is_refused_before_anything_is_destroyed() {
    use agentplane::blob::{EraseError, erase_case};
    use agentplane::core::LegalHold;

    let (cases, blobs, tenant, held, _ordinary, held_blobs, kept, _ob, _d) =
        two_closed_matters_one_of_them_held().await;

    cases
        .place_hold(
            held,
            &LegalHold {
                placed_at: ts(12),
                reason: "preservation order 2026-114".to_owned(),
                by: operator("compliance"),
            },
        )
        .await
        .expect("place hold");
    // A run nobody has shown concluded, too: the hold is the answer, because
    // it is the one that says on whose instruction the matter stays.
    attach_before_closure(cases.as_ref(), held, agentplane::core::RunId::generate()).await;

    match erase_case(
        Some(blobs.as_ref()),
        cases.as_ref(),
        None,
        #[cfg(feature = "keyring")]
        None,
        None,
        &tenant,
        held,
        ts(20),
        "retention",
    )
    .await
    {
        Err(EraseError::UnderLegalHold { case, reason, .. }) => {
            assert_eq!(case, held.to_string());
            assert!(
                reason.contains("preservation order 2026-114"),
                "the refusal does not carry the instruction it obeyed: {reason}"
            );
        }
        other => panic!("a held matter was erased on a direct call: {other:?}"),
    }

    // Nothing was half-done: the check runs before the first tombstone.
    assert!(
        held_blobs.get(kept).await.is_ok(),
        "a refused erasure still expired the matter's bytes"
    );
}

/// **Erasing under a live matter is refused at the operation, not by whoever
/// calls it.**
///
/// A retention pass selects closed cases only, and says why: erasing the data
/// under a live run turns a pass into an outage. Stated only there, the rule
/// held for exactly as long as nothing else called `erase_case` — and the
/// Article 17 path does, naming a matter rather than a window. Destroying the
/// key freezes every run the case covers: their plans stop opening, so none of
/// them can be replayed or unwound again and the only ending left is one an
/// operator has to reach for by hand.
///
/// The precondition-versus-invariant distinction, on the verb where getting it
/// wrong is unrecoverable: nothing here puts bytes back.
#[tokio::test]
async fn erasing_a_case_that_is_still_open_is_refused() {
    use agentplane::blob::{EraseError, erase_case};
    use agentplane::case::CaseStore;
    use agentplane::core::{CaseStatus, CorrelationKey, TenantId};
    use agentplane::store::RedbStore;

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let cases: Arc<dyn CaseStore> = Arc::clone(&store) as Arc<dyn CaseStore>;
    let blobs: Arc<dyn BlobStore> = Arc::new(MemoryBlobs::new());
    let tenant = TenantId::default();

    let case = cases
        .correlate_or_open("claim", &[CorrelationKey::new("claim", "CLM-1")], ts(1))
        .await
        .expect("open")
        .case_id();
    // Its run has not concluded either; that the matter is open is the answer,
    // because closing it is the operator's next step.
    let run = agentplane::core::RunId::generate();
    cases.attach_run(case, run).await.expect("attach");
    journaled(store.as_ref(), run, Some(case), vec![admitted()]).await;

    match erase_case(
        Some(blobs.as_ref()),
        cases.as_ref(),
        Some(store.as_ref() as &dyn agentplane::journal::JournalStore),
        #[cfg(feature = "keyring")]
        None,
        None,
        &tenant,
        case,
        ts(500),
        "art-17 request",
    )
    .await
    {
        Err(EraseError::CaseStillOpen { case: named, .. }) => {
            assert_eq!(named, case.to_string());
        }
        other => panic!("an open matter was erased under its own live work: {other:?}"),
    }

    // Concluded and closed, and the same call goes through — the refusal is
    // about the state of the matter, not a verb that stopped working.
    let done = concluded(store.as_ref(), run, "succeeded").await;
    journaled(store.as_ref(), run, Some(case), vec![done]).await;
    cases.close(case).await.expect("close");
    erase_case(
        Some(blobs.as_ref()),
        cases.as_ref(),
        Some(store.as_ref() as &dyn agentplane::journal::JournalStore),
        #[cfg(feature = "keyring")]
        None,
        None,
        &tenant,
        case,
        ts(500),
        "art-17 request",
    )
    .await
    .expect("a closed matter erases");

    assert_eq!(
        cases.case(case).await.expect("read").expect("case").status,
        CaseStatus::Closed
    );
}

/// **Erasing a matter the plane does not hold is refused, not reported done.**
///
/// A mistyped case id in an erasure request destroys nothing — and an `Ok(0)`
/// answer reads exactly like a matter that stored no blobs and was erased, so
/// the request is closed while the real matter is untouched.
#[tokio::test]
async fn erasing_an_unknown_case_is_not_found() {
    use agentplane::blob::{EraseError, erase_case};
    use agentplane::core::StoreError;

    let store = Arc::new(agentplane::store::RedbStore::open_in_memory().expect("store"));
    let tenant = agentplane::core::TenantId::new("acme").expect("tenant");
    let blobs: Arc<dyn BlobStore> = Arc::new(MemoryBlobs::new());
    let unknown = agentplane::core::CaseId::generate();
    let outcome = erase_case(
        Some(blobs.as_ref()),
        store.as_ref(),
        Some(store.as_ref() as &dyn agentplane::journal::JournalStore),
        #[cfg(feature = "keyring")]
        None,
        None,
        &tenant,
        unknown,
        ts(9_000),
        "art-17 request",
    )
    .await;
    assert!(
        matches!(outcome, Err(EraseError::Store(StoreError::NotFound(ref id))) if id == &unknown.to_string()),
        "an erasure of a case this plane never held reported {outcome:?}"
    );
}

/// **A hold's release survives the erasure it permitted.**
///
/// Releasing a hold is the instruction that lets an erasure reach the matter,
/// so the record of it is the erasure's authorization and has to outlive the
/// matter: it is stamped with the case, carries names and instants only, and
/// is still in the matter's history — naming the releaser — after the case's
/// key is destroyed.
#[cfg(all(feature = "redb", feature = "keyring"))]
#[tokio::test]
async fn a_release_record_survives_the_erasure_it_authorized() {
    use agentplane::case::CaseStore;
    use agentplane::core::{CorrelationKey, LegalHold, TenantId};
    use agentplane::journal::{JournalStore, RecordKind};
    use agentplane::keyring::KeyRing;

    let store = Arc::new(agentplane::store::RedbStore::open_in_memory().expect("store"));
    let ring = Arc::new(agentplane::testkit::MemoryKeyRing::new());
    let blobs: Arc<dyn BlobStore> = Arc::new(MemoryBlobs::new());
    let rt = agentplane::runtime::Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .blobs(Arc::clone(&blobs))
        .keyring(Arc::clone(&ring) as Arc<dyn KeyRing>)
        .build();
    let case = store
        .correlate_or_open("claim", &[CorrelationKey::new("claim", "CLM-R")], ts(1))
        .await
        .expect("open")
        .case_id();
    store
        .place_hold(
            case,
            &LegalHold {
                placed_at: ts(2),
                reason: "preservation order 2026-115".to_owned(),
                by: operator("bob"),
            },
        )
        .await
        .expect("place hold");
    let run = rt
        .release_hold(
            case,
            &agentplane::core::Operator::authenticated("carol").expect("an operator"),
            ts(3),
        )
        .await
        .expect("the release is recorded")
        .expect("a hold was standing")
        .record;

    store.close(case).await.expect("close");
    agentplane::blob::erase_case(
        Some(blobs.as_ref()),
        store.as_ref(),
        Some(store.as_ref() as &dyn agentplane::journal::JournalStore),
        Some(ring.as_ref() as &dyn KeyRing),
        None,
        &TenantId::default(),
        case,
        ts(500),
        "art-17 request",
    )
    .await
    .expect("erase");

    let history = rt.journal().case_history(case, 100).await.expect("history");
    let release = history
        .iter()
        .find(|r| r.body.run == run)
        .expect("the release is in the erased matter's history");
    match release.kind() {
        RecordKind::HoldReleased { by, placed_by, .. } => {
            assert_eq!(by.actor(), "carol");
            assert_eq!(placed_by.actor(), "bob");
        }
        other => panic!("a release run holds a release record, not {other:?}"),
    }
    assert!(
        !serde_json::to_string(release.kind())
            .expect("serializes")
            .contains("preservation order"),
        "the hold's reason travelled into a record that outlives the matter"
    );
}

// ── Erasure decides once, against the hold, the status and the runs ─────────

/// One closed matter holding one linked blob, on a store that is both the case
/// layer and the journal.
async fn closed_matter(
    key: &str,
) -> (
    Arc<agentplane::store::RedbStore>,
    Arc<dyn BlobStore>,
    agentplane::core::CaseId,
    Digest,
) {
    use agentplane::case::CaseStore;
    use agentplane::core::{CorrelationKey, TenantId};

    let store = Arc::new(agentplane::store::RedbStore::open_in_memory().expect("store"));
    let blobs: Arc<dyn BlobStore> = Arc::new(MemoryBlobs::new());
    let case = store
        .correlate_or_open("claim", &[CorrelationKey::new("claim", key)], ts(1))
        .await
        .expect("open")
        .case_id();
    let scope = agentplane::core::erasure_scope(&TenantId::default(), &case.to_string());
    let digest = agentplane::blob::ScopedBlobs::new(Arc::clone(&blobs), scope)
        .put(b"personal data")
        .await
        .expect("put");
    store.link_blob(case, digest, ts(2)).await.expect("link");
    store.close(case).await.expect("close");
    (store, blobs, case, digest)
}

/// Erase `case` on `store`, with the store's own journal.
async fn erase(
    store: &agentplane::store::RedbStore,
    blobs: &dyn BlobStore,
    disclosures: Option<&dyn agentplane::disclosure::DisclosureRegister>,
    case: agentplane::core::CaseId,
) -> Result<agentplane::blob::Erased, agentplane::blob::EraseError> {
    agentplane::blob::erase_case(
        Some(blobs),
        store,
        Some(store as &dyn agentplane::journal::JournalStore),
        #[cfg(feature = "keyring")]
        None,
        disclosures,
        &agentplane::core::TenantId::default(),
        case,
        ts(9_000),
        "art-17 request",
    )
    .await
}

fn bytes_of(blobs: &Arc<dyn BlobStore>, case: agentplane::core::CaseId) -> Arc<dyn BlobStore> {
    let scope =
        agentplane::core::erasure_scope(&agentplane::core::TenantId::default(), &case.to_string());
    Arc::new(agentplane::blob::ScopedBlobs::new(Arc::clone(blobs), scope))
}

fn preservation_order() -> agentplane::core::LegalHold {
    agentplane::core::LegalHold {
        placed_at: ts(5),
        reason: "preservation order 2026-201".to_owned(),
        by: operator("compliance"),
    }
}

/// Places a hold on its case while the erasure reads the disclosure register —
/// after the erasure's own hold read, before anything is destroyed.
#[derive(Debug)]
struct HoldsWhileRead {
    cases: Arc<agentplane::store::RedbStore>,
    case: agentplane::core::CaseId,
}

#[async_trait::async_trait]
impl agentplane::disclosure::DisclosureRegister for HoldsWhileRead {
    async fn record(
        &self,
        _act: &agentplane::disclosure::Disclosure,
    ) -> Result<(), agentplane::core::StoreError> {
        Ok(())
    }
    async fn disclosures(
        &self,
        _cases: &[agentplane::core::CaseId],
        _runs: &[agentplane::core::RunId],
    ) -> Result<Vec<agentplane::disclosure::Disclosure>, agentplane::core::StoreError> {
        use agentplane::case::CaseStore;
        self.cases
            .place_hold(self.case, &preservation_order())
            .await
            .expect("the hold lands before the erasure decides");
        Ok(Vec::new())
    }
}

/// Places a hold on its case while the erasure is tombstoning it, and keeps
/// the store's answer.
#[derive(Debug)]
struct HoldsWhileExpiring {
    inner: Arc<dyn BlobStore>,
    cases: Arc<agentplane::store::RedbStore>,
    case: agentplane::core::CaseId,
    answer: std::sync::Mutex<Option<Result<bool, String>>>,
}

#[async_trait::async_trait]
impl BlobStore for HoldsWhileExpiring {
    async fn put(&self, bytes: &[u8]) -> Result<Digest, BlobError> {
        self.inner.put(bytes).await
    }
    async fn put_at(&self, digest: Digest, bytes: &[u8]) -> Result<(), BlobError> {
        self.inner.put_at(digest, bytes).await
    }
    async fn get_raw(&self, digest: Digest) -> Result<Vec<u8>, BlobError> {
        self.inner.get_raw(digest).await
    }
    async fn get(&self, digest: Digest) -> Result<Vec<u8>, BlobError> {
        self.inner.get(digest).await
    }
    async fn expire(&self, digest: Digest, at: Timestamp, reason: &str) -> Result<(), BlobError> {
        use agentplane::case::CaseStore;
        let answer = self
            .cases
            .place_hold(self.case, &preservation_order())
            .await
            .map_err(|e| e.to_string());
        *self.answer.lock().expect("lock") = Some(answer);
        self.inner.expire(digest, at, reason).await
    }
    async fn has(&self, digest: Digest) -> Result<bool, BlobError> {
        self.inner.has(digest).await
    }
}

/// **A hold placed mid-erasure either stops it or is refused — never both
/// accepted and walked past.**
///
/// The erasure's hold read is a read; a hold placed after it was accepted and
/// the key destroyed anyway, so the register said *preserved* about a matter
/// that was gone. The erasure record is written in the transaction that checks
/// the hold, and a hold is refused on a case carrying it, so whichever lands
/// first decides and the other is told.
#[tokio::test]
async fn a_hold_placed_mid_erasure_either_stops_it_or_is_refused() {
    use agentplane::blob::EraseError;
    use agentplane::case::CaseStore;

    // The hold lands between the erasure's read and its decision: it stops it.
    let (store, blobs, case, digest) = closed_matter("CLM-H1").await;
    let register = HoldsWhileRead {
        cases: Arc::clone(&store),
        case,
    };
    let outcome = erase(&store, blobs.as_ref(), Some(&register), case).await;
    assert!(
        matches!(outcome, Err(EraseError::UnderLegalHold { .. })),
        "a hold placed after the erasure's read was walked past: {outcome:?}"
    );
    assert!(
        bytes_of(&blobs, case).get(digest).await.is_ok(),
        "a held matter's bytes were expired"
    );
    assert_eq!(store.erasure(case).await.expect("erasure"), None);

    // The erasure has decided: the hold is refused, and the register does not
    // claim a preservation the erasure already overtook.
    let (store, blobs, case, digest) = closed_matter("CLM-H2").await;
    let racing = HoldsWhileExpiring {
        inner: Arc::clone(&blobs),
        cases: Arc::clone(&store),
        case,
        answer: std::sync::Mutex::default(),
    };
    erase(&store, &racing, None, case)
        .await
        .expect("the erasure decided first");
    let answer = racing.answer.lock().expect("lock").clone();
    assert!(
        matches!(answer, Some(Err(_))),
        "a hold was accepted on a matter whose erasure had begun: {answer:?}"
    );
    assert_eq!(store.hold(case).await.expect("hold"), None);
    assert!(matches!(
        bytes_of(&blobs, case).get(digest).await,
        Err(BlobError::Expired { .. })
    ));
    assert!(
        store
            .erasure(case)
            .await
            .expect("erasure")
            .is_some_and(|e| e.complete && e.reason == "art-17 request"),
        "the erasure left no complete record of itself"
    );
}

/// Append `kinds` to `run` on `journal`, bound to `case` when one is given.
async fn journaled(
    journal: &dyn agentplane::journal::JournalStore,
    run: agentplane::core::RunId,
    case: Option<agentplane::core::CaseId>,
    kinds: Vec<agentplane::journal::RecordKind>,
) {
    use agentplane::journal::Append;
    let lease = journal
        .acquire(run, "erasure-test", std::time::Duration::from_mins(1))
        .await
        .expect("lease");
    let batch = kinds
        .into_iter()
        .map(|kind| {
            let append = Append::new(run, kind);
            match case {
                Some(case) => append.case(case),
                None => append,
            }
        })
        .collect();
    journal.append(lease.epoch, batch).await.expect("append");
    journal
        .release_lease(run, lease.epoch)
        .await
        .expect("release");
}

fn admitted() -> agentplane::journal::RecordKind {
    agentplane::journal::RecordKind::RunAdmitted {
        capability: "claims.assess".into(),
        governed_by: None,
        input_label: agentplane::core::Label::trusted(),
        input_field_labels: std::collections::BTreeMap::new(),
        input: serde_json::json!({ "claimant": "Ada Lovelace" }),
        policy_bundle: None,
        canon: agentplane::core::canon::VERSION,
        idempotency_key: None,
        admitted_by: None,
        served_unchained: false,
        plane_chain: false,
        conversation: None,
    }
}

async fn concluded(
    journal: &dyn agentplane::journal::JournalStore,
    run: agentplane::core::RunId,
    outcome: &str,
) -> agentplane::journal::RecordKind {
    agentplane::journal::RecordKind::RunConcluded {
        output: None,
        outcome: outcome.to_owned(),
        chain_head: journal.head(run).await.expect("head").hash,
        reason: None,
        exhaustion: None,
        live_spend: agentplane::core::Spend::default(),
    }
}

/// Make `run` one the closed `case` took while it was open.
async fn attach_before_closure(
    cases: &dyn agentplane::case::CaseStore,
    case: agentplane::core::CaseId,
    run: agentplane::core::RunId,
) {
    cases
        .set_status(case, agentplane::core::CaseStatus::Open)
        .await
        .expect("reopen");
    cases.attach_run(case, run).await.expect("attach");
    cases.close(case).await.expect("close");
}

/// **A closed case is not a case with no live work.**
///
/// A run suspended on a wait is still a run the plane may resume, and closing
/// its case does not change that. Erasing under it destroys the key the run
/// resumes against, so the erasure is refused — before anything is destroyed
/// — until every run of the case has concluded under an outcome nothing
/// resumes from.
#[tokio::test]
async fn erasing_a_closed_case_with_a_suspended_run_is_refused() {
    use agentplane::blob::EraseError;
    use agentplane::case::CaseStore;
    use agentplane::core::{CorrelationKey, RunId, SuspendReason};
    use agentplane::journal::RecordKind;

    let (store, blobs, case, digest) = closed_matter("CLM-S").await;
    let run = RunId::generate();
    attach_before_closure(store.as_ref(), case, run).await;
    journaled(
        store.as_ref(),
        run,
        Some(case),
        vec![
            admitted(),
            RecordKind::RunSuspended {
                reason: SuspendReason::AwaitingEvent {
                    kind: "reply".to_owned(),
                    correlation: vec![CorrelationKey::new("claim", "CLM-S")],
                    until: ts(100_000),
                },
            },
        ],
    )
    .await;

    let outcome = erase(&store, blobs.as_ref(), None, case).await;
    assert!(
        matches!(outcome, Err(EraseError::RunNotConcluded { run: ref r, .. }) if *r == run.to_string()),
        "a closed case with a suspended run was erased: {outcome:?}"
    );
    assert!(
        bytes_of(&blobs, case).get(digest).await.is_ok(),
        "the refused erasure destroyed bytes"
    );
    assert_eq!(store.erasure(case).await.expect("erasure"), None);

    // Concluded, the same matter erases.
    let done = concluded(store.as_ref(), run, "succeeded").await;
    journaled(store.as_ref(), run, Some(case), vec![done]).await;
    erase(&store, blobs.as_ref(), None, case)
        .await
        .expect("a concluded case erases");
}

/// **An erased case cannot be reopened, written or held.**
///
/// Reopening re-claimed its correlation keys, so the next message about the
/// matter attached to a case whose key is gone; a state write landed under
/// that scope; a hold on it preserved nothing and read as effective.
#[tokio::test]
async fn an_erased_case_cannot_be_reopened() {
    use agentplane::case::CaseStore;
    use agentplane::core::{CaseStatus, CaseVersion, CorrelationKey};

    let (store, blobs, case, _) = closed_matter("CLM-E").await;
    erase(&store, blobs.as_ref(), None, case)
        .await
        .expect("erase");

    for status in [CaseStatus::Open, CaseStatus::Escalated] {
        assert!(
            store.set_status(case, status).await.is_err(),
            "an erased case was moved to {status:?}"
        );
    }
    let version = store.case(case).await.expect("read").expect("case").version;
    assert!(
        store
            .put_state(case, version, serde_json::json!({"claimant": "again"}))
            .await
            .is_err(),
        "state was written into an erased case"
    );
    assert_ne!(version, CaseVersion(u64::MAX));
    assert!(
        store.place_hold(case, &preservation_order()).await.is_err(),
        "a hold was accepted on an erased case"
    );
    assert_eq!(
        store.case(case).await.expect("read").expect("case").status,
        CaseStatus::Closed
    );
    assert_eq!(
        store
            .correlate(&[CorrelationKey::new("claim", "CLM-E")])
            .await
            .expect("correlate"),
        None,
        "the erased case's keys were claimed again"
    );
}

/// **`erase_run` reaches only the run that belongs to no case, and only once
/// it has concluded.**
///
/// A case-bound run's payloads are sealed under the case, so destroying the
/// run's own scope erased nothing and answered as if it had; and a run that
/// may resume would be left unable to.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn erase_run_refuses_a_case_bound_run() {
    use agentplane::blob::{EraseError, erase_run};
    use agentplane::core::{RunId, TenantId};
    use agentplane::keyring::{KeyRing, SealedJournal};

    let tenant = TenantId::default();
    let ring = Arc::new(agentplane::testkit::MemoryKeyRing::new());
    let store = Arc::new(agentplane::store::RedbStore::open_in_memory().expect("store"));
    let journal = SealedJournal::wrap(
        Arc::clone(&store) as Arc<dyn agentplane::journal::JournalStore>,
        Arc::clone(&ring) as Arc<dyn KeyRing>,
        tenant.clone(),
    );
    let alive = |run: RunId| {
        let ring = Arc::clone(&ring);
        let scope = agentplane::keyring::scope(&tenant, &run.to_string());
        async move { ring.data_key(&scope).await.is_ok() }
    };

    let (_, _, case, _) = closed_matter("CLM-R").await;
    let bound = RunId::generate();
    journaled(journal.as_ref(), bound, Some(case), vec![admitted()]).await;
    let done = concluded(journal.as_ref(), bound, "succeeded").await;
    journaled(journal.as_ref(), bound, Some(case), vec![done]).await;
    let outcome = erase_run(
        ring.as_ref(),
        journal.as_ref(),
        None,
        &tenant,
        bound,
        ts(9_000),
        "art-17 request",
    )
    .await;
    assert!(
        matches!(outcome, Err(EraseError::RunBelongsToCase { case: ref c, .. }) if *c == case.to_string()),
        "a case-bound run was 'erased' by its own scope: {outcome:?}"
    );
    assert!(alive(bound).await, "the refused erasure destroyed a key");

    let live = RunId::generate();
    journaled(journal.as_ref(), live, None, vec![admitted()]).await;
    let outcome = erase_run(
        ring.as_ref(),
        journal.as_ref(),
        None,
        &tenant,
        live,
        ts(9_000),
        "art-17 request",
    )
    .await;
    assert!(
        matches!(outcome, Err(EraseError::RunNotConcluded { .. })),
        "a run that may still resume was erased: {outcome:?}"
    );
    assert!(alive(live).await, "the refused erasure destroyed a key");
}

/// Reads one blob through `cx.blobs()`, and either propagates a failure or
/// swallows it and succeeds.
#[derive(Debug)]
struct ReadsBlob {
    digest: Digest,
    swallow: bool,
}

#[async_trait::async_trait]
impl agentplane::core::Skill for ReadsBlob {
    fn descriptor(&self) -> agentplane::core::SkillDescriptor {
        agentplane::core::SkillDescriptor::new("reads-blob").provides("blob.read")
    }
    async fn invoke(
        &self,
        cx: &mut agentplane::runtime::StepCtx<'_>,
        _input: agentplane::core::Tainted<serde_json::Value>,
    ) -> Result<agentplane::core::Outcome, agentplane::core::SkillError> {
        let read = cx.blobs()?.get(self.digest).await;
        if let Err(e) = read
            && !self.swallow
        {
            return Err(agentplane::core::SkillError::Other(e.to_string()));
        }
        Ok(agentplane::core::Outcome::done(
            agentplane::core::Tainted::trusted(serde_json::json!("read")),
        ))
    }
}

async fn read_blob(
    blobs: &Arc<MemoryBlobs>,
    digest: Digest,
    swallow: bool,
) -> (
    Arc<agentplane::runtime::Runtime>,
    agentplane::runtime::RunOutcome,
) {
    let store = Arc::new(agentplane::store::RedbStore::open_in_memory().expect("store"));
    let rt = agentplane::runtime::Runtime::builder(store)
        .blobs(Arc::clone(blobs) as Arc<dyn BlobStore>)
        .skill(ReadsBlob { digest, swallow })
        .build();
    let out = rt
        .start(
            "blob.read",
            agentplane::core::Tainted::trusted(serde_json::Value::Null),
        )
        .run()
        .await
        .expect("admitted");
    (rt, out)
}

/// **I1: a blob rewritten under its address quarantines the run that reads
/// it**, whatever the skill does with the error, and a strict replay reaches
/// the same quarantine because it repeats the read.
#[tokio::test]
async fn a_blob_rewritten_under_a_run_quarantines_it() {
    use agentplane::runtime::{Mode, RunStatus};
    for swallow in [false, true] {
        let blobs = Arc::new(MemoryBlobs::new());
        let digest = blobs.put(b"the contract as signed").await.expect("put");
        blobs.tamper_for_test(digest, b"the contract as altered".to_vec());

        let (rt, out) = read_blob(&blobs, digest, swallow).await;
        let RunStatus::Quarantined(reason) = &out.status else {
            panic!("swallow={swallow}: a rewritten blob was {:?}", out.status);
        };
        assert!(reason.contains(&digest.to_string()), "{reason}");

        let replayed = rt.replay(out.run_id, Mode::Strict).await.expect("replay");
        assert!(
            matches!(replayed.status, RunStatus::Quarantined(_)),
            "swallow={swallow}: strict replay did not reach the quarantine: {:?}",
            replayed.status
        );
    }
}

/// **An absent blob fails the run and never quarantines it.** Erasure is the
/// lawful case of absence; a quarantine backlog full of erased evidence would
/// hide the runs whose history actually moved.
#[tokio::test]
async fn an_erased_blob_fails_rather_than_quarantining() {
    use agentplane::runtime::RunStatus;
    let blobs = Arc::new(MemoryBlobs::new());
    let erased = blobs.put(b"personal data").await.expect("put");
    blobs
        .expire(erased, ts(1), "erasure request")
        .await
        .expect("expire");
    let never = Digest::of(b"never stored");
    for digest in [erased, never] {
        let (_, out) = read_blob(&blobs, digest, false).await;
        assert!(
            matches!(out.status, RunStatus::Failed(_)),
            "an absent blob was {:?}",
            out.status
        );
    }
}
