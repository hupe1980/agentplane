//! PostgreSQL store conformance and isolation against a real server.

#![cfg(all(feature = "postgres", feature = "testkit"))]

use std::sync::Arc;

use crate::postgres_fixture::start_postgres;
use agentplane::journal::JournalStore;
use agentplane::store::PostgresStore;
use agentplane::testkit::conformance;

/// Retry host connections while the newly mapped port becomes reachable.
async fn connect_retrying(url: &str) -> PostgresStore {
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    // A published Docker port can accept TCP before forwarding a single
    // PostgreSQL message. Bound the handshake too so a retry can actually run.
    let mut attempt = 1;
    loop {
        match timeout(Duration::from_secs(10), PostgresStore::connect(url)).await {
            Ok(Ok(store)) => return store,
            Ok(Err(error)) if attempt == 10 => panic!("connect: {error}"),
            Err(error) if attempt == 10 => {
                panic!("PostgreSQL connection timed out after ten attempts: {error}")
            }
            _ => sleep(Duration::from_millis(250 * attempt)).await,
        }
        attempt += 1;
    }
}

#[tokio::test]
async fn postgres_satisfies_the_journal_store_contract() {
    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");

    // A **distinct tenant per handle**, because the battery's `fresh()` means
    // "a store with no history" and one database does not provide that by
    // reconnecting to it. redb's in-memory handle is genuinely fresh; Postgres
    // reconnects to the same rows, so checks that count what the store holds —
    // the Merkle log's size against the number of sealed runs — saw every
    // earlier check's runs and passed only by accident of ordering.
    //
    // Isolating by tenant rather than by database is deliberate: the schema is
    // tenant-first precisely so one tenant cannot see another's rows, so this
    // exercises the isolation the store claims instead of working around it.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let report = conformance::check(&|| {
        let url = url.clone();
        let n = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            Arc::new(
                PostgresStore::connect(&url)
                    .await
                    .expect("connect to the test container")
                    .for_tenant(
                        agentplane::core::TenantId::new(format!("conformance-{n}"))
                            .expect("a legal tenant id"),
                    ),
            ) as Arc<dyn JournalStore>
        })
    })
    .await;

    report.assert_conforms("PostgresStore");

    let older = conformance::check_upcasting(
        &|upcaster| {
            let url = url.clone();
            let n = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                Arc::new(
                    PostgresStore::connect(&url)
                        .await
                        .expect("connect to the test container")
                        .for_tenant(
                            agentplane::core::TenantId::new(format!("conformance-{n}"))
                                .expect("a legal tenant id"),
                        )
                        .upcasting_with(upcaster),
                ) as Arc<dyn JournalStore>
            })
        },
        &agentplane::testkit::older_shape::older_shape(
            &std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/export.jsonl"),
            )
            .expect("tests/golden/export.jsonl"),
        ),
    )
    .await;
    older.assert_conforms("PostgresStore under an upcaster");
}

/// An append one instance makes wakes a follower on another.
///
/// Two connections are two plane instances as far as the database knows. The
/// notification is sent inside the append's transaction, so it reaches every
/// listener once the append commits, and the follower reads what woke it.
#[tokio::test]
async fn an_append_on_one_instance_wakes_a_follower_on_another() {
    use agentplane::core::RunId;
    use agentplane::journal::{Append, RecordKind};
    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let follower_side = connect_retrying(&url).await;
    let writer_side = connect_retrying(&url).await;

    let run = RunId::generate();
    let mut follower = follower_side
        .watch(run)
        .await
        .expect("postgres follows runs");
    let lease = writer_side
        .acquire(run, "writer", std::time::Duration::from_secs(60))
        .await
        .expect("lease");
    let admitted = Append::new(
        run,
        RecordKind::RunAdmitted {
            capability: "follow".into(),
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
    );
    writer_side
        .append(lease.epoch, vec![admitted])
        .await
        .expect("append on the other instance");

    let head = tokio::time::timeout(std::time::Duration::from_secs(10), follower.changed())
        .await
        .expect("a follower on another instance was never woken");
    assert_eq!(head, Some(1));
    let seen = follower_side.read(run, 1).await.expect("read");
    assert_eq!(seen.len(), 1, "woken before the append was readable here");
}

/// Standing authority has the same semantics on the active-active backend.
///
/// This is the backend the guarantee is about. On redb a single writer
/// serialises every draw for free; here two instances can draw on one authority
/// at the same instant, and only the row lock the draw takes keeps them from
/// both passing a check the other has already invalidated.
#[tokio::test]
async fn postgres_satisfies_the_authority_store_contract() {
    use agentplane::authority::AuthorityStore;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let base = connect_retrying(&url).await;
    let tenant = agentplane::core::TenantId::new("authority-conformance").expect("tenant");
    let store = Arc::new(base.for_tenant(tenant)) as Arc<dyn AuthorityStore>;

    conformance::authority(store).await;
}

/// Governed memory has the same semantics on the active-active backend.
#[tokio::test]
async fn postgres_satisfies_the_memory_store_contract() {
    use agentplane::memory::MemoryStore;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let base = connect_retrying(&url).await;
    let tenant = agentplane::core::TenantId::new("memory-conformance").expect("tenant");
    let store = Arc::new(base.clone().for_tenant(tenant.clone())) as Arc<dyn MemoryStore>;

    conformance::memory(store).await;

    memory_revisions_are_shared_and_serialized(
        Arc::new(base.clone().for_tenant(tenant.clone())),
        Arc::new(base.clone().for_tenant(tenant.clone())),
    )
    .await;
    memory_erasure_serializes_with_derivative_creation(
        Arc::new(base.clone().for_tenant(tenant.clone())),
        Arc::new(base.for_tenant(tenant)),
    )
    .await;
}

/// **Recall breaks ties by byte under a locale collation too.**
///
/// The certified image collates its default database bytewise, so the
/// battery's tie row cannot see a store that left the tie-break to the
/// database. Run it again on a database whose default collation is a real
/// locale — ICU's English, where `B` sorts after `a` — which is what a
/// deployment on a glibc or ICU-configured server gets.
#[tokio::test]
async fn postgres_recall_breaks_ties_by_byte_under_a_locale_collation() {
    use agentplane::memory::MemoryStore;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let admin = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    // The base store's open is the readiness wait; the database is created
    // once the server answers.
    drop(connect_retrying(&admin).await);
    let (client, connection) = tokio_postgres::connect(&admin, tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(connection);
    client
        .batch_execute(
            "CREATE DATABASE locale_memory TEMPLATE template0 \
             LOCALE_PROVIDER icu ICU_LOCALE 'en-US' LOCALE 'C'",
        )
        .await
        .expect("an ICU database");
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/locale_memory");
    let tenant = agentplane::core::TenantId::new("memory-locale").expect("tenant");
    let store = Arc::new(connect_retrying(&url).await.for_tenant(tenant)) as Arc<dyn MemoryStore>;
    conformance::memory(store).await;
}

#[cfg(feature = "push")]
#[tokio::test]
async fn postgres_persists_push_delivery_cursors() {
    use agentplane::core::{RunId, Secret};
    use agentplane::push::{PushAuthentication, PushConfig, PushStore};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url)
        .await
        .for_tenant(agentplane::core::TenantId::new("push-postgres").unwrap());
    let task = RunId::generate();
    let config = PushConfig {
        id: "cfg".to_owned(),
        task,
        url: "https://client.example/hook".to_owned(),
        token: Some(Secret::new("opaque")),
        authentication: Some(PushAuthentication {
            scheme: "Bearer".to_owned(),
            credentials: Secret::new("credential"),
        }),
    };
    store.put(&config, 3).await.expect("put");
    let due = store.due(0, 10).await.expect("due");
    assert_eq!(due[0].next_seq, 3);
    assert_eq!(
        due[0]
            .config
            .authentication
            .as_ref()
            .map(|auth| auth.credentials.expose()),
        Some("credential")
    );
    store.retry(task, "cfg", 20, "offline").await.unwrap();
    assert!(store.due(19, 10).await.unwrap().is_empty());
    store.advance(task, "cfg", 7).await.unwrap();
    assert_eq!(store.due(0, 10).await.unwrap()[0].next_seq, 7);
    let mut replacement = config.clone();
    replacement.url = "https://client.example/new-hook".to_owned();
    store.put(&replacement, 99).await.expect("replace");
    let replaced = store.due(0, 10).await.unwrap();
    assert_eq!(replaced[0].config.url, replacement.url);
    assert_eq!(
        replaced[0].next_seq, 7,
        "replacement acknowledged pending events"
    );
}

/// The active-active backend's native `due_in` answers exactly as the trait's
/// paging default would.
///
/// This is the backend whose override matters most — the `LIKE`-shaped filter
/// and the separate count query are the two places a Postgres spelling could
/// quietly diverge from `owns_id` — and the battery is the same one redb runs,
/// so both overrides are held to one semantics.
#[cfg(feature = "push")]
#[tokio::test]
async fn postgres_due_in_matches_the_paging_default() {
    use agentplane::push::PushStore;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url)
        .await
        .for_tenant(agentplane::core::TenantId::new("push-due-in").unwrap());
    agentplane::testkit::conformance_push::pin_due_in_against_the_default(
        Arc::new(store) as Arc<dyn PushStore>
    )
    .await;
}

async fn memory_revisions_are_shared_and_serialized(
    first: Arc<PostgresStore>,
    second: Arc<PostgresStore>,
) {
    use agentplane::core::{Sensitivity, SourceId, Timestamp, Trust};
    use agentplane::memory::{MemoryItem, MemoryStore, Recall};
    use serde_json::json;

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let write = |store: Arc<PostgresStore>, barrier: Arc<tokio::sync::Barrier>, value: u64| {
        tokio::spawn(async move {
            let item = MemoryItem {
                id: "shared-memory".to_owned(),
                subject: "team/research".to_owned(),
                purpose: "findings".to_owned(),
                content: json!({"writer": value}),
                provenance: vec![SourceId::new(format!("agent:{value}"))],
                sensitivity: Sensitivity::Internal,
                trust: Trust::Untrusted,
                written_by: format!("run-{value}"),
                version: 0,
                created_at: Timestamp::from_unix_timestamp(
                    1_760_000_100 + i64::try_from(value).expect("small writer id"),
                )
                .expect("time"),
                expires_at: None,
                access_retention_seconds: None,
                superseded_at: None,
                derived_from: Vec::new(),
            };
            barrier.wait().await;
            store.remember(&item).await.expect("concurrent revision")
        })
    };

    let a = write(Arc::clone(&first), Arc::clone(&barrier), 1);
    let b = write(Arc::clone(&second), barrier, 2);
    let mut versions = vec![a.await.expect("writer a"), b.await.expect("writer b")];
    versions.sort_unstable();
    assert_eq!(
        versions,
        vec![1, 2],
        "concurrent writes allocated one version twice"
    );

    let current = second
        .recall(&Recall::about("team/research").for_purpose("findings"))
        .await
        .expect("shared recall");
    assert_eq!(
        current.len(),
        1,
        "two current revisions survived concurrently"
    );
    assert_eq!(current[0].version, 2);
    assert!(
        first
            .version("shared-memory", 1)
            .await
            .expect("v1")
            .is_some()
    );
    assert!(
        second
            .version("shared-memory", 2)
            .await
            .expect("v2")
            .is_some()
    );
}

async fn memory_erasure_serializes_with_derivative_creation(
    first: Arc<PostgresStore>,
    second: Arc<PostgresStore>,
) {
    use agentplane::core::{Sensitivity, SourceId, Timestamp, Trust};
    use agentplane::memory::{MemoryItem, MemoryStore, Selected};
    use serde_json::json;

    let source = MemoryItem {
        id: "erase-race-source".to_owned(),
        subject: "team/erase-race".to_owned(),
        purpose: "facts".to_owned(),
        content: json!({"fact": "personal"}),
        provenance: vec![SourceId::new("test")],
        sensitivity: Sensitivity::Internal,
        trust: Trust::Untrusted,
        written_by: "test".to_owned(),
        version: 1,
        created_at: Timestamp::from_unix_timestamp(1_760_000_200).expect("time"),
        expires_at: None,
        access_retention_seconds: None,
        superseded_at: None,
        derived_from: Vec::new(),
    };
    first.remember(&source).await.expect("source");

    let mut derivative = source.clone();
    "erase-race-derivative".clone_into(&mut derivative.id);
    derivative.content = json!({"summary": "personal"});
    derivative.version = 0;
    derivative.derived_from = vec![Selected {
        id: source.id.clone(),
        version: 1,
        digest: source.selection_digest(),
    }];

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let observer = Arc::clone(&first);
    let writer = {
        let barrier = Arc::clone(&barrier);
        tokio::spawn(async move {
            barrier.wait().await;
            second.remember(&derivative).await
        })
    };
    let eraser = tokio::spawn(async move {
        barrier.wait().await;
        first.forget_cascading("erase-race-source").await
    });

    let _ = writer.await.expect("writer joined");
    eraser
        .await
        .expect("eraser joined")
        .expect("cascading erasure");
    assert!(
        observer
            .version("erase-race-source", 1)
            .await
            .expect("source lookup")
            .is_none()
    );
    assert!(
        observer
            .version("erase-race-derivative", 1)
            .await
            .expect("derivative lookup")
            .is_none(),
        "a derivative committed during cascading erasure survived"
    );
}

/// Cryptographic subject erasure completes on the active-active backend.
///
/// The negative half of this test is history: the erasure enumerated the
/// subject through `recall(limit = usize::MAX)`, and this backend refuses
/// recall limits beyond BIGINT — so **every** cryptographic subject erasure on
/// Postgres failed, unconditionally. The enumeration now goes through
/// `subject_ids`, which has no limit to refuse.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn postgres_cryptographic_subject_erasure_completes() {
    use agentplane::keyring::EncryptedMemoryStore;
    use agentplane::memory::{MemoryStore, Recall};
    use agentplane::testkit::MemoryKeyRing;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let base = connect_retrying(&url).await;
    let tenant = agentplane::core::TenantId::new("crypto-erase").expect("tenant");
    let inner = Arc::new(base.for_tenant(tenant.clone())) as Arc<dyn MemoryStore>;
    let encrypted = EncryptedMemoryStore::new(inner, Arc::new(MemoryKeyRing::new()), tenant);

    for i in 0..3 {
        encrypted
            .remember(&mem_item(&format!("erase-{i}"), "person-7"))
            .await
            .expect("write");
    }
    assert_eq!(
        encrypted
            .erase_subject(
                "person-7",
                agentplane::core::Timestamp::from_unix_timestamp(1_760_000_500).expect("time"),
                "erasure request",
            )
            .await
            .expect(
                "subject erasure failed on Postgres — the enumeration must not \
                 ride a bounded recall this backend refuses"
            )
            .reached,
        3
    );
    assert_eq!(
        encrypted
            .recall(&Recall::about("person-7"))
            .await
            .expect("recall after erasure"),
        []
    );
}

/// Every Postgres erasure path removes the sliding-retention row.
///
/// White-box through SQL on purpose: the residue is invisible through the
/// trait — an erased id is tombstoned and nothing reads its access row again —
/// which is exactly what let three of the four erasure paths leave it behind.
/// A row about an erased id is retained data about a subject the store just
/// reported erased, so the check asks the table.
#[tokio::test]
async fn postgres_erasure_leaves_no_access_expiry_residue() {
    use agentplane::memory::MemoryStore;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url)
        .await
        .for_tenant(agentplane::core::TenantId::new("residue").expect("tenant"));

    let with_window = |id: &str, subject: &str, window: u64| {
        let mut item = mem_item(id, subject);
        item.access_retention_seconds = Some(window);
        item
    };
    for (id, subject) in [
        ("res-forget", "subj-forget"),
        ("res-cascade", "subj-cascade"),
        ("res-subject", "subj-subject"),
    ] {
        store
            .remember(&with_window(id, subject, 60))
            .await
            .expect("remember");
    }
    // The control: its row must remain, so the positive half shows the rows
    // exist at all while an id lives.
    store
        .remember(&with_window("res-live", "subj-live", 1_000_000))
        .await
        .expect("remember control");

    store.forget("res-forget").await.expect("forget");
    assert_eq!(
        store
            .forget_cascading("res-cascade")
            .await
            .expect("cascade")
            .len(),
        1
    );
    assert_eq!(
        store
            .forget_subject("subj-subject")
            .await
            .expect("forget subject"),
        1
    );

    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("raw connection");
    tokio::spawn(connection);
    let rows = client
        .query(
            "SELECT id FROM memory_access_expiry WHERE tenant = 'residue' ORDER BY id",
            &[],
        )
        .await
        .expect("query residue");
    let remaining: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
    assert_eq!(
        remaining,
        vec!["res-live".to_owned()],
        "an erasure path left its sliding-retention row behind — residue \
         about an id the store reported erased"
    );
}

/// The event buffer's erasure contract, on the active-active backend — the
/// same battery redb runs.
#[tokio::test]
async fn postgres_event_buffer_erases_payloads() {
    use agentplane::case::EventStore;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url)
        .await
        .for_tenant(agentplane::core::TenantId::new("event-erasure").expect("tenant"));
    conformance::event_erasure(Arc::new(store) as Arc<dyn EventStore>).await;
}

/// Issuing an authority is one transaction, and even legacy half-state heals.
///
/// The terms row and the balance row exist as a pair: `draw` treats a missing
/// balance as the store being unavailable. Three autocommit statements could
/// crash between the two inserts and leave an authority that could never be
/// drawn on; under the transaction that state is unreachable, and — the part
/// this test can observe without fault injection — a re-issue over such
/// half-state repairs it rather than reading the terms match as done.
#[tokio::test]
async fn postgres_issue_repairs_a_half_issued_authority() {
    use agentplane::authority::{AuthorityId, AuthorityStore, StandingAuthority};
    use agentplane::core::{EffectKey, Spend, Timestamp};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url)
        .await
        .for_tenant(agentplane::core::TenantId::new("authority-atomic").expect("tenant"));

    let authority = StandingAuthority::new(
        "mandate-1",
        agentplane::authority::Holder::Tenant,
        "ticket-4711",
        Spend::money(1_000),
    );
    store.issue(&authority).await.expect("issue");

    // Manufacture the legacy crash artifact: terms without balance.
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("raw connection");
    tokio::spawn(connection);
    client
        .execute(
            "DELETE FROM authority_balance
             WHERE tenant = 'authority-atomic' AND authority = 'mandate-1'",
            &[],
        )
        .await
        .expect("simulate the crash window");

    let id = AuthorityId::new("mandate-1");
    let key = EffectKey::from_hex(&format!("{:064x}", 41)).expect("key");
    assert!(
        store
            .draw(&id, key, Spend::money(100), Timestamp::UNIX_EPOCH)
            .await
            .is_err(),
        "half-issued state must not be drawable"
    );

    // The identical re-issue repairs the pair instead of stopping at the
    // terms match.
    store.issue(&authority).await.expect("re-issue heals");
    let drawn = store
        .draw(&id, key, Spend::money(100), Timestamp::UNIX_EPOCH)
        .await
        .expect("drawable after the repair");
    assert_eq!(drawn.remaining, Spend::money(900));
}

/// A memory item for the erasure-focused Postgres tests.
fn mem_item(id: &str, subject: &str) -> agentplane::memory::MemoryItem {
    use agentplane::core::{Sensitivity, SourceId, Timestamp, Trust};
    agentplane::memory::MemoryItem {
        id: id.to_owned(),
        subject: subject.to_owned(),
        purpose: "support".to_owned(),
        content: serde_json::json!({"kept": true}),
        provenance: vec![SourceId::new("test")],
        sensitivity: Sensitivity::Internal,
        trust: Trust::Untrusted,
        written_by: "test".to_owned(),
        version: 0,
        created_at: Timestamp::from_unix_timestamp(1_760_000_000).expect("time"),
        expires_at: None,
        access_retention_seconds: None,
        superseded_at: None,
        derived_from: Vec::new(),
    }
}

/// The manifest registry, on the backend the immutability rule is about.
///
/// On one node almost anything holds a "may this replace what is there" rule
/// up. The moment two instances publish concurrently only the database can
/// arbitrate, and a backend that got the read-decide-write wrong would pass
/// every single-threaded test written for it.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn postgres_satisfies_the_registry_contract() {
    use agentplane::testkit::StubSigner;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url).await;

    let signer = StubSigner::new("release-bot");
    let other = StubSigner::new("compromised-bot");
    let mut report = agentplane::testkit::conformance::Report::default();
    agentplane::testkit::conformance_registry::check(&store, &signer, &other, &signer, &mut report)
        .await;
    report.assert_conforms("PostgresStore (registry)");
}

/// Two publishes of different content under one version: exactly one lands.
///
/// The race the single-threaded battery cannot see. Both writers find no row,
/// both decide to insert; without a lock taken *before* the read, the second
/// either fails on the primary key wearing a backend fault's type, or — under
/// an upsert — silently wins. The advisory lock serialises on the key whether
/// or not a row exists yet, so the loser reads the winner's row and is refused
/// as the immutability rule intends.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn postgres_refuses_the_loser_of_a_concurrent_publish() {
    use agentplane::manifest::{Manifest, Registry, RegistryError};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let one = connect_retrying(&url).await;
    let two = connect_retrying(&url).await;

    let manifest = |tokens: u64| {
        Manifest::parse(&format!(
            "
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: {{ name: raced, version: '1.0.0' }}
spec:
  capabilities: {{ provides: [work.do] }}
  budgets: {{ max_tokens: {tokens} }}
"
        ))
        .expect("manifest")
    };
    let (a, b) = (manifest(1000), manifest(2000));

    // Many rounds, because a race that is lost one time in fifty is still a
    // race; each round uses its own version so the rows do not accumulate
    // into a state where nothing races any more.
    for round in 0..20u32 {
        let mut a = a.clone();
        let mut b = b.clone();
        a.metadata.version = format!("1.0.{round}");
        b.metadata.version = format!("1.0.{round}");
        let (ra, rb) = tokio::join!(one.publish(&a), two.publish(&b));
        let outcomes = [ra, rb];
        let landed = outcomes.iter().filter(|r| r.is_ok()).count();
        let refused = outcomes
            .iter()
            .filter(|r| matches!(r, Err(RegistryError::Immutable { .. })))
            .count();
        assert_eq!(
            (landed, refused),
            (1, 1),
            "round {round}: exactly one publish must land and the other must be refused as \
             Immutable, got {outcomes:?}"
        );
        // And what resolves is the winner, byte for byte.
        let stored = one
            .resolve("raced", &a.metadata.version)
            .await
            .expect("resolve");
        let winner = if outcomes[0].is_ok() { &a } else { &b };
        assert_eq!(
            &stored, winner,
            "round {round}: the loser's content replaced the winner's"
        );
    }
}

/// **A wait an arriving event is taking is not given a buffered one.**
///
/// Another instance has elected this wait for one event and has not committed.
/// A claim that judged the wait from its own snapshot would find it empty,
/// take a second event for it, and the run would journal one and shed the
/// other. The claim waits, then finds the wait holding its message.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn postgres_a_claim_waits_for_an_event_being_matched_to_the_same_wait() {
    use agentplane::case::EventStore;
    use agentplane::core::{
        CorrelationKey, EffectKey, InboundEvent, Phase, RunId, StepId, Subscription, Timestamp,
    };

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = Arc::new(connect_retrying(&url).await);
    let at = |s| Timestamp::from_unix_timestamp(s).expect("instant");
    // Two keys, so the wait is two rows: locking either one alone is not
    // locking the wait.
    let keys = vec![
        CorrelationKey::new("doc", "A"),
        CorrelationKey::new("doc", "B"),
    ];
    let sub = Subscription {
        run: RunId::generate(),
        case: None,
        effect: EffectKey::from_hex(&"ab".repeat(32)).expect("effect"),
        step: StepId(0),
        phase: Phase::Forward,
        kind: "reply".into(),
        correlation: keys.clone(),
        from: None,
    };
    store.subscribe(&sub, at(1_000)).await.expect("subscribe");
    let buffered = InboundEvent::new("urn:t", "older", "reply", serde_json::json!(1))
        .correlate(keys[0].clone());
    let arriving = InboundEvent::new("urn:t", "newer", "reply", serde_json::json!(2))
        .correlate(keys[1].clone());
    assert!(store.buffer(&buffered, at(1_001)).await.expect("buffer"));
    assert!(store.buffer(&arriving, at(1_002)).await.expect("buffer"));

    let (mut raw, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("raw connection");
    tokio::spawn(connection);
    let (run, effect) = (sub.run.to_string(), sub.effect.to_hex());
    let other = raw.transaction().await.expect("begin");
    other
        .execute(
            "SELECT 1 FROM subscriptions WHERE run_id = $1 FOR UPDATE",
            &[&run],
        )
        .await
        .expect("elect the wait");
    other
        .execute(
            "UPDATE inbound_events SET claimed_by = $1, claimed_at = 1003, claimed_for = $2
              WHERE bare_id = 'newer'",
            &[&run, &effect],
        )
        .await
        .expect("claim the arriving event");
    other
        .execute(
            "UPDATE subscriptions SET parked_at = 1003 WHERE run_id = $1",
            &[&run],
        )
        .await
        .expect("park the wait");

    let claim = {
        let (store, sub) = (Arc::clone(&store), sub.clone());
        tokio::spawn(async move { store.claim_for(&sub, at(1_004)).await })
    };
    let (watch, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("raw connection");
    tokio::spawn(connection);
    let blocked = async {
        loop {
            let waiting: i64 = watch
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'",
                    &[],
                )
                .await
                .expect("activity")
                .get(0);
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), blocked)
        .await
        .expect("the claim never met the other instance's lock");
    other.commit().await.expect("commit");

    let got = claim
        .await
        .expect("join")
        .expect("claim")
        .expect("a message");
    assert_eq!(
        got.event.id, "newer",
        "the wait was given a second message beside the one it holds"
    );
    let claimed: i64 = watch
        .query_one(
            "SELECT count(*) FROM inbound_events WHERE claimed_by = $1",
            &[&run],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(claimed, 1, "two messages are claimed for one wait");
}

/// Run the same case conformance suite as the redb backend.
#[tokio::test]
async fn postgres_satisfies_the_case_layer_contracts() {
    use agentplane::batch::BatchStore;
    use agentplane::case::{CaseStore, EventStore, TaskStore, TimerStore};
    use agentplane::testkit::conformance_case as cc;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = Arc::new(connect_retrying(&url).await);

    let mut report = agentplane::testkit::conformance::Report::default();
    agentplane::testkit::conformance_quota::check(store.as_ref(), &mut report).await;
    cc::check_cases(&(Arc::clone(&store) as Arc<dyn CaseStore>), &mut report).await;
    cc::check_events(&(Arc::clone(&store) as Arc<dyn EventStore>), &mut report).await;
    cc::check_timers(&(Arc::clone(&store) as Arc<dyn TimerStore>), &mut report).await;
    cc::check_tasks(&(Arc::clone(&store) as Arc<dyn TaskStore>), &mut report).await;
    cc::check_batches(&(Arc::clone(&store) as Arc<dyn BatchStore>), &mut report).await;
    cc::check_sealed_runs_waits(
        &(Arc::clone(&store) as Arc<dyn agentplane::journal::JournalStore>),
        &(Arc::clone(&store) as Arc<dyn TimerStore>),
        &(Arc::clone(&store) as Arc<dyn EventStore>),
        &mut report,
    )
    .await;

    // Two tenant handles onto the *same* server, because the tenancy check is
    // about one backend keeping two tenants apart.
    let mine = Arc::new(
        store
            .as_ref()
            .clone()
            .for_tenant(agentplane::core::TenantId::new("acme").expect("valid")),
    ) as Arc<dyn EventStore>;
    let other = Arc::new(
        store
            .as_ref()
            .clone()
            .for_tenant(agentplane::core::TenantId::new("globex").expect("valid")),
    ) as Arc<dyn EventStore>;
    cc::check_waiting_tenancy(&mine, &other, &mut report).await;

    report.assert_conforms("PostgresStore (case layer)");
}

/// **A tasks table that spelled escalation as a state keeps its escalations.**
///
/// Opening it turns each into an open task marked escalated. Read as plain
/// open tasks they would be overdue, and the next sweep would escalate them
/// again.
#[tokio::test]
async fn postgres_an_older_tasks_table_keeps_its_escalations_at_open() {
    use agentplane::case::TaskStore;
    use agentplane::core::{
        EffectDescriptor, EffectKey, Justification, OnExpiry, Phase, Priority, RunId, StepId,
        Tainted, Task, TaskId, TaskState, Timestamp,
    };

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url).await;
    let at = |seconds| Timestamp::from_unix_timestamp(seconds).expect("instant");
    let run = RunId::generate();
    let nothing = serde_json::json!({});
    let asked = EffectDescriptor::new("approval", nothing.clone());
    let task = Task {
        id: TaskId::derive(
            run,
            EffectKey::for_effect(StepId(0), Phase::Forward, 0, 1, &asked),
        ),
        run,
        case: None,
        kind: "approval".into(),
        justification: Justification::new(Tainted::trusted("needs a person".to_owned()), nothing),
        candidate_roles: vec!["ops".into()],
        assignee: None,
        priority: Priority::Normal,
        state: TaskState::Open,
        on_expiry: OnExpiry::Escalate,
        escalate_to: vec!["lead".into()],
        excluded_actors: Vec::new(),
        created_at: at(500),
        due_at: Some(at(1_000)),
        escalated: false,
        withheld: None,
    };
    store.open(&task).await.expect("open");
    drop(store);

    let (raw, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("raw connection");
    tokio::spawn(connection);
    raw.batch_execute(
        "DROP INDEX tasks_awaiting_expiry;
         ALTER TABLE tasks DROP COLUMN escalated;
         CREATE INDEX tasks_due ON tasks (tenant, due_at) WHERE due_at IS NOT NULL;
         UPDATE tasks SET state = 'escalated';",
    )
    .await
    .expect("the older layout");

    for _ in 0..2 {
        let store = connect_retrying(&url).await;
        let read = store.task(task.id).await.expect("read").expect("the task");
        assert!(read.escalated, "the escalation was forgotten");
        assert_eq!(read.state, TaskState::Open);
        assert!(
            store
                .overdue(at(2_000), 10)
                .await
                .expect("overdue")
                .is_empty(),
            "an escalated task is overdue again"
        );
    }
}

/// **A subscriptions table an older build created gains the wait's sender at
/// open**, as every late column in this schema does, rather than failing at
/// the first wait that names one.
#[tokio::test]
async fn postgres_an_older_subscriptions_table_gains_the_sender_at_open() {
    use agentplane::case::EventStore;
    use agentplane::core::{
        CorrelationKey, EffectKey, InboundEvent, Phase, RunId, StepId, Subscription, Timestamp,
    };

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let mut raw = None;
    for attempt in 0..10u64 {
        if let Ok((client, connection)) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await
        {
            tokio::spawn(connection);
            raw = Some(client);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250 * (attempt + 1))).await;
    }
    raw.expect("raw connection")
        .batch_execute(
            "CREATE TABLE subscriptions (
                tenant TEXT NOT NULL, run_id TEXT NOT NULL, effect_key TEXT NOT NULL,
                case_id TEXT, step BIGINT NOT NULL, phase TEXT NOT NULL,
                event_kind TEXT NOT NULL, namespace TEXT NOT NULL, value TEXT NOT NULL,
                created_at BIGINT NOT NULL, parked_at BIGINT,
                PRIMARY KEY (tenant, run_id, effect_key, namespace, value))",
        )
        .await
        .expect("the older table");

    let store = connect_retrying(&url).await;
    let at = Timestamp::from_unix_timestamp(1_760_000_000).expect("instant");
    let wait = Subscription {
        run: RunId::generate(),
        case: None,
        effect: EffectKey::for_effect(
            StepId(0),
            Phase::Forward,
            0,
            1,
            &agentplane::core::EffectDescriptor::new("probe", serde_json::json!({})),
        ),
        step: StepId(0),
        phase: Phase::Forward,
        kind: "reply".into(),
        correlation: vec![CorrelationKey::new("doc", "D-1")],
        from: Some("peer:billing".to_owned()),
    };
    store
        .subscribe(&wait, at)
        .await
        .expect("a wait naming its sender");
    let event = InboundEvent {
        source: "peer:billing".to_owned(),
        id: "e-1".to_owned(),
        kind: "reply".into(),
        correlation: vec![CorrelationKey::new("doc", "D-1")],
        payload: serde_json::json!({}),
        by: None,
    };
    store.buffer(&event, at).await.expect("buffer");
    let matched = store.match_waiter(&event, at).await.expect("match");
    assert_eq!(
        matched.and_then(|sub| sub.from),
        Some("peer:billing".to_owned()),
        "the older table did not carry the wait's sender"
    );
}

/// The tenant is a key component here, checked against a real server.
///
/// Postgres is the backend that exists for several plane instances sharing one
/// store, which makes it the one where a missing predicate is *most* likely and
/// worst: a `WHERE` clause somebody forgot is invisible until two tenants are on
/// it. Each half below is paired with a positive assertion, because a query that
/// returns nothing for everybody would pass every negative test here.
#[tokio::test]
async fn postgres_keeps_tenants_apart() {
    use agentplane::core::{TenantId, Timestamp};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let base = connect_retrying(&url).await;
    let acme = base
        .clone()
        .for_tenant(TenantId::new("acme").expect("valid"));
    let globex = base.for_tenant(TenantId::new("globex").expect("valid"));
    let at = Timestamp::from_unix_timestamp(1_760_000_000).expect("an instant");

    journal_is_apart(&acme, &globex).await;
    memories_are_apart(&acme, &globex, at).await;
    cases_are_apart(&acme, &globex, at).await;
    events_are_apart(&acme, &globex, at).await;
}

async fn memories_are_apart(
    acme: &PostgresStore,
    globex: &PostgresStore,
    at: agentplane::core::Timestamp,
) {
    use agentplane::core::{Sensitivity, SourceId, Trust};
    use agentplane::memory::{MemoryItem, MemoryStore, Recall};
    use serde_json::json;

    acme.remember(&MemoryItem {
        id: "shared-business-id".to_owned(),
        subject: "account-7".to_owned(),
        purpose: "support".to_owned(),
        content: json!({"tenant": "acme"}),
        provenance: vec![SourceId::new("test")],
        sensitivity: Sensitivity::Internal,
        trust: Trust::Untrusted,
        written_by: "test".to_owned(),
        version: 0,
        created_at: at,
        expires_at: None,
        access_retention_seconds: None,
        superseded_at: None,
        derived_from: Vec::new(),
    })
    .await
    .expect("acme memory");

    assert!(
        globex
            .recall(&Recall::about("account-7"))
            .await
            .expect("globex recall")
            .is_empty(),
        "one tenant recalled another tenant's memory"
    );
    assert!(
        globex
            .version("shared-business-id", 1)
            .await
            .expect("globex by id")
            .is_none(),
        "one tenant read another tenant's memory by id"
    );
    assert_eq!(
        acme.recall(&Recall::about("account-7"))
            .await
            .expect("acme recall")
            .len(),
        1
    );
}

/// A valid run id from another tenant names nothing here.
async fn journal_is_apart(acme: &PostgresStore, globex: &PostgresStore) {
    use agentplane::core::RunId;
    use agentplane::journal::{Append, RecordKind};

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
                capability: "tenancy".into(),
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
    .expect("acme appends");

    assert!(
        globex.read(run, 0).await.expect("globex reads").is_empty(),
        "a store handle for one tenant read another tenant's journal while \
         holding nothing but a run id"
    );
    assert_eq!(
        acme.read(run, 0).await.expect("acme reads").len(),
        1,
        "the owning tenant lost its own record, so the scoping broke reads \
         rather than isolating them"
    );

    // Fencing is per tenant too: globex taking a lease on an id it cannot see
    // must not raise the epoch acme is writing under.
    let ours = acme.head(run).await.expect("acme head");
    assert_eq!(ours.seq, 1);
    assert_eq!(
        globex.head(run).await.expect("globex head").seq,
        0,
        "another tenant's chain head leaked, which tells them a run exists"
    );

    // A dead run is not another tenant's to recover. The recovery sweep
    // *resumes* everything `abandoned_runs` returns, so a cross-tenant row is
    // not a leaked identifier — it is another tenant's run executed under this
    // plane's identity, policy engine and budget.
    let dead = RunId::generate();
    acme.acquire(dead, "acme-doomed", std::time::Duration::from_secs(1))
        .await
        .expect("acme leases");
    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
    let theirs = globex.abandoned_runs(10).await.expect("globex sweeps");
    assert!(
        !theirs.contains(&dead),
        "another tenant's dead run was offered for recovery"
    );
    assert!(
        acme.abandoned_runs(10)
            .await
            .expect("acme sweeps")
            .contains(&dead),
        "the owning tenant must still find its own dead run, or the scoping \
         removed the feature rather than isolating it"
    );
}

/// A business key two tenants both use opens two cases, not one.
async fn cases_are_apart(
    acme: &PostgresStore,
    globex: &PostgresStore,
    at: agentplane::core::Timestamp,
) {
    use agentplane::case::CaseStore;
    use agentplane::core::CorrelationKey;

    let key = [CorrelationKey::new("document", "DOC-1")];
    let theirs = acme
        .correlate_or_open("clearing", &key, at)
        .await
        .expect("acme opens");
    let mine = globex
        .correlate_or_open("clearing", &key, at)
        .await
        .expect("globex opens");
    assert_ne!(
        theirs.case_id(),
        mine.case_id(),
        "the partial unique index on the correlation key is not scoped to the \
         tenant, so one tenant's run joined another's case and the two share a \
         history, a deadline set and an erasure unit"
    );
    assert_eq!(
        acme.correlate(&key).await.expect("acme correlates"),
        Some(theirs.case_id())
    );
    assert_eq!(
        globex.correlate(&key).await.expect("globex correlates"),
        Some(mine.case_id())
    );
}

/// One tenant's message does not resume another tenant's waiting run.
async fn events_are_apart(
    acme: &PostgresStore,
    globex: &PostgresStore,
    at: agentplane::core::Timestamp,
) {
    use agentplane::case::EventStore;
    use agentplane::core::{
        CorrelationKey, EffectKey, InboundEvent, Phase, RunId, StepId, Subscription,
    };

    let waiting = RunId::generate();
    let sub = Subscription {
        run: waiting,
        effect: EffectKey::from_hex(&"bb".repeat(32)).expect("a key"),
        case: None,
        step: StepId(0),
        phase: Phase::Forward,
        kind: "ack.received".to_owned(),
        correlation: vec![CorrelationKey::new("shipment", "SHP-9")],
        from: None,
    };
    globex.subscribe(&sub, at).await.expect("globex subscribes");

    let event = InboundEvent {
        source: "erp".to_owned(),
        id: "evt-1".to_owned(),
        kind: "ack.received".to_owned(),
        correlation: vec![CorrelationKey::new("shipment", "SHP-9")],
        payload: serde_json::json!({"ok": true}),
        by: None,
    };
    assert!(acme.buffer(&event, at).await.expect("acme buffers"));
    assert!(
        acme.match_waiter(&event, at)
            .await
            .expect("acme matches")
            .is_none(),
        "one tenant's message resumed another tenant's waiting run, handing it \
         a payload nobody sent it"
    );

    // The same message inside globex does resume it — so the match path works
    // and this test failed above for the reason it claims.
    assert!(globex.buffer(&event, at).await.expect("globex buffers"));
    let matched = globex
        .match_waiter(&event, at)
        .await
        .expect("globex matches")
        .expect("globex's own event must resume its own waiter");
    assert_eq!(matched.run, waiting);
}

/// A resource in the journal's own database commits with it, or not at all.
///
/// The property the [`StagedAtomic`](agentplane::testkit::StagedAtomic) fixture
/// deliberately cannot demonstrate: that fixture *models* the contract by
/// staging statements in memory, and a green test against it would be evidence
/// about the fixture. Here a `ROLLBACK` is a rollback.
///
/// Two directions, because either alone proves nothing:
///
/// * a unit of work that succeeds leaves **both** the resource row and the
///   journal records;
/// * a unit of work that refuses leaves **neither** — so nobody can find a
///   ledger posting with no record of it, or a record of a posting that never
///   happened.
mod atomic_fixtures {
    use super::{Arc, PostgresStore};
    use agentplane::core::{EffectDescriptor, EffectError, RunId};
    use agentplane::journal::{
        Append, AtomicResource, AtomicTx, AtomicWork, JournalStore, RecordKind, SqlValue,
    };
    use serde_json::{Value, json};
    use std::sync::{Arc as StdArc, Mutex};

    /// The deployment's own table, not one this crate defines. That is the whole
    /// premise: the resource is already there, beside the journal.
    pub struct CreateTable;

    #[async_trait::async_trait]
    impl AtomicWork for CreateTable {
        async fn run(&self, tx: &dyn AtomicTx) -> Result<Vec<Append>, EffectError> {
            let fail = |e: agentplane::core::StoreError| EffectError::Other(e.to_string());
            tx.execute(
                "CREATE TABLE IF NOT EXISTS ledger (account TEXT PRIMARY KEY, balance BIGINT)",
                &[],
            )
            .await
            .map_err(fail)?;
            tx.execute(
                "INSERT INTO ledger VALUES ('AC-1', 0) ON CONFLICT DO NOTHING",
                &[],
            )
            .await
            .map_err(fail)?;
            Ok(Vec::new())
        }
    }

    #[derive(Debug)]
    pub struct Ledger {
        pub refuses: bool,
    }

    #[async_trait::async_trait]
    impl AtomicResource for Ledger {
        fn descriptor(&self) -> EffectDescriptor {
            EffectDescriptor::new("ledger.post", json!({ "account": "AC-1" }))
        }

        async fn apply(&self, tx: &dyn AtomicTx) -> Result<Value, EffectError> {
            tx.execute(
                "UPDATE ledger SET balance = balance + $2 WHERE account = $1",
                &[SqlValue::from("AC-1"), SqlValue::from(129_i64)],
            )
            .await
            .map_err(|e| EffectError::Other(e.to_string()))?;
            if self.refuses {
                // *After* the write, which is the case that matters: the row was
                // changed inside the transaction and must not survive it.
                return Err(EffectError::Rejected("the account is closed".into()));
            }
            Ok(json!({ "posted": 129 }))
        }
    }

    /// Applies one resource and records that it happened.
    pub struct Post(pub StdArc<Ledger>, pub RunId);

    #[async_trait::async_trait]
    impl AtomicWork for Post {
        async fn run(&self, tx: &dyn AtomicTx) -> Result<Vec<Append>, EffectError> {
            let output = self.0.apply(tx).await?;
            Ok(vec![Append::new(
                self.1,
                RecordKind::EffectDone {
                    declared: agentplane::core::DeclaredOutput::untrusted(),
                    output,
                    source: None,
                    by: None,
                    spend: agentplane::core::Spend::default(),
                    content: None,
                    elapsed_ms: None,
                },
            )])
        }
    }

    struct Read(StdArc<Mutex<i64>>);

    #[async_trait::async_trait]
    impl AtomicWork for Read {
        async fn run(&self, tx: &dyn AtomicTx) -> Result<Vec<Append>, EffectError> {
            let rows = tx
                .query("SELECT balance FROM ledger WHERE account = 'AC-1'", &[])
                .await
                .map_err(|e| EffectError::Other(e.to_string()))?;
            // `as_i64`, not a null-tolerant read: a seam that answered `null`
            // for a bigint would make this assertion pass against nothing.
            *self.0.lock().expect("read") = rows[0]["balance"].as_i64().expect("a bigint column");
            Ok(Vec::new())
        }
    }

    pub async fn balance(store: &PostgresStore) -> i64 {
        let seen = StdArc::new(Mutex::new(-1));
        store
            .atomic()
            .expect("atomic")
            .append_atomic(RunId::generate(), 1, &Read(StdArc::clone(&seen)))
            .await
            .expect("read the balance");
        *seen.lock().expect("read")
    }

    /// Bring up a container and the resource table, or say why not.
    pub async fn ready(url: &str) -> Arc<PostgresStore> {
        let store = Arc::new(PostgresStore::connect(url).await.expect("connect"));
        store
            .atomic()
            .expect("postgres lends its transaction")
            .append_atomic(RunId::generate(), 1, &CreateTable)
            .await
            .expect("set up the resource table");
        store
    }
}

/// A committed unit of work leaves **both** the resource row and the records.
#[tokio::test]
async fn a_co_located_resource_commits_with_the_journal() {
    use agentplane::core::RunId;
    use atomic_fixtures::{Ledger, Post, balance, ready};
    use std::sync::Arc as StdArc;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = ready(&url).await;
    assert_eq!(
        balance(&store).await,
        0,
        "the fixture did not start at zero"
    );

    let ok_run = RunId::generate();
    store
        .atomic()
        .expect("atomic")
        .append_atomic(
            ok_run,
            1,
            &Post(StdArc::new(Ledger { refuses: false }), ok_run),
        )
        .await
        .expect("commit");
    assert_eq!(
        balance(&store).await,
        129,
        "the resource write did not commit"
    );
    assert_eq!(
        store.read(ok_run, 1).await.expect("read").len(),
        1,
        "the record did not commit beside the write"
    );
}

/// A sealed journal lends the transaction too, and seals what commits in it.
///
/// A decorator that answered no transaction refused every atomic group on a
/// sealed plane; one that forwarded the work's records would commit them in
/// the clear.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn a_sealed_journal_commits_a_co_located_resource_sealed() {
    use agentplane::core::{RunId, TenantId};
    use agentplane::journal::{JournalStore, RecordKind, payload};
    use agentplane::keyring::SealedJournal;
    use agentplane::testkit::MemoryKeyRing;
    use atomic_fixtures::{Ledger, Post, balance, ready};
    use std::sync::Arc as StdArc;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = ready(&url).await;
    let sealed = SealedJournal::wrap(
        StdArc::clone(&store) as StdArc<dyn JournalStore>,
        StdArc::new(MemoryKeyRing::new()),
        TenantId::default(),
    );

    let run = RunId::generate();
    let written = sealed
        .atomic()
        .expect("a sealed journal over postgres lends its transaction")
        .append_atomic(run, 1, &Post(StdArc::new(Ledger { refuses: false }), run))
        .await
        .expect("commit");
    assert_eq!(
        balance(&store).await,
        129,
        "the resource write did not commit"
    );
    let output = |kind: &RecordKind| match kind {
        RecordKind::EffectDone { output, .. } => output.clone(),
        other => panic!("unexpected record: {other:?}"),
    };
    assert_eq!(
        output(written[0].kind())["posted"],
        129,
        "handed back sealed"
    );
    let raw = store.read(run, 1).await.expect("read");
    assert!(
        payload::is_sealed(&output(raw[0].kind())),
        "the atomic group's output reached the store in the clear"
    );
    let opened = sealed.read(run, 1).await.expect("read");
    assert_eq!(output(opened[0].kind())["posted"], 129, "did not open");
}

/// A refused unit of work leaves **neither**.
///
/// The direction that matters most: nobody can find a ledger posting with no
/// record of it, or a record of a posting that never happened.
#[tokio::test]
async fn a_refused_co_located_resource_leaves_nothing_behind() {
    use agentplane::core::RunId;
    use atomic_fixtures::{Ledger, Post, balance, ready};
    use std::sync::Arc as StdArc;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = ready(&url).await;

    let bad_run = RunId::generate();
    let err = store
        .atomic()
        .expect("atomic")
        .append_atomic(
            bad_run,
            1,
            &Post(StdArc::new(Ledger { refuses: true }), bad_run),
        )
        .await
        .expect_err("a refusing resource committed");
    assert!(
        err.to_string().contains("closed"),
        "the refusal was reworded on the way out: {err}"
    );
    assert_eq!(
        balance(&store).await,
        0,
        "a resource write survived a unit of work that refused — the row moved \
         and nothing recorded that it had"
    );
    assert!(
        store.read(bad_run, 1).await.expect("read").is_empty(),
        "a record survived a unit of work that refused, so the journal claims a \
         posting the ledger never took"
    );
}

/// Every parameter type binds to the column it claims, and reads back.
///
/// The mapping between [`SqlValue`](agentplane::journal::SqlValue) and this
/// driver's types is the kind of code that is obviously right and wrong in
/// three places. Two directions per type, because binding a value correctly and
/// reading it back correctly are separate mistakes:
///
/// * `bind` must produce a parameter Postgres accepts *for that column type* — a
///   float bound as text fails at the statement, not silently;
/// * `column_json` must convert the column back. It converts per Postgres type
///   rather than asking for a `Value` and taking what comes, because only
///   `json`/`jsonb` answer that and every other column would read as **null** —
///   a wrong answer wearing the shape of a missing one. This test is what makes
///   that claim checkable.
#[tokio::test]
async fn every_parameter_type_binds_and_reads_back() {
    use agentplane::core::{EffectError, RunId};
    use agentplane::journal::{Append, AtomicTx, AtomicWork, SqlValue};
    use serde_json::json;
    use std::sync::{Arc as StdArc, Mutex};

    struct RoundTrip(StdArc<Mutex<serde_json::Value>>);

    #[async_trait::async_trait]
    impl AtomicWork for RoundTrip {
        async fn run(&self, tx: &dyn AtomicTx) -> Result<Vec<Append>, EffectError> {
            let fail = |e: agentplane::core::StoreError| EffectError::Other(e.to_string());
            tx.execute(
                "CREATE TABLE IF NOT EXISTS every_type (
                     b BOOLEAN, i BIGINT, f DOUBLE PRECISION,
                     t TEXT, y BYTEA, j JSONB, n BIGINT)",
                &[],
            )
            .await
            .map_err(fail)?;
            tx.execute("DELETE FROM every_type", &[])
                .await
                .map_err(fail)?;
            tx.execute(
                "INSERT INTO every_type VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    SqlValue::Bool(true),
                    SqlValue::Int(-42),
                    SqlValue::Float(1.5),
                    SqlValue::Text("hello".to_owned()),
                    SqlValue::Bytes(vec![0xde, 0xad]),
                    SqlValue::Json(json!({ "k": [1, 2] })),
                    SqlValue::Null,
                ],
            )
            .await
            .map_err(fail)?;
            let rows = tx
                .query("SELECT * FROM every_type", &[])
                .await
                .map_err(fail)?;
            *self.0.lock().expect("row") = rows.into_iter().next().expect("one row");
            Ok(Vec::new())
        }
    }

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = Arc::new(connect_retrying(&url).await);

    let seen = StdArc::new(Mutex::new(serde_json::Value::Null));
    store
        .atomic()
        .expect("atomic")
        .append_atomic(RunId::generate(), 1, &RoundTrip(StdArc::clone(&seen)))
        .await
        .expect("round trip");

    let row = seen.lock().expect("row").clone();
    assert_eq!(row["b"], json!(true), "bool");
    assert_eq!(row["i"], json!(-42), "bigint");
    assert_eq!(row["f"], json!(1.5), "double precision");
    assert_eq!(row["t"], json!("hello"), "text");
    assert_eq!(row["y"], json!("dead"), "bytea, hex-encoded");
    assert_eq!(row["j"], json!({ "k": [1, 2] }), "jsonb");
    assert_eq!(
        row["n"],
        serde_json::Value::Null,
        "a NULL column must read as null — and only a genuinely null column may"
    );
}

/// A column type the seam does not convert is an error, not a null.
///
/// The failure mode this exists to prevent: a resource selecting a `timestamptz`
/// gets `null`, treats it as absent, and writes a row for the epoch. Refusing
/// tells whoever wrote the query something they can act on.
#[tokio::test]
async fn an_unconvertible_column_is_refused_rather_than_nulled() {
    use agentplane::core::{EffectError, RunId};
    use agentplane::journal::{Append, AtomicTx, AtomicWork};

    struct SelectsATimestamp;

    #[async_trait::async_trait]
    impl AtomicWork for SelectsATimestamp {
        async fn run(&self, tx: &dyn AtomicTx) -> Result<Vec<Append>, EffectError> {
            tx.query("SELECT now() AS at", &[])
                .await
                .map_err(|e| EffectError::Other(e.to_string()))?;
            Ok(Vec::new())
        }
    }

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = Arc::new(connect_retrying(&url).await);

    let err = store
        .atomic()
        .expect("atomic")
        .append_atomic(RunId::generate(), 1, &SelectsATimestamp)
        .await
        .expect_err("an unconvertible column was silently nulled");
    let msg = err.to_string();
    assert!(
        msg.contains("at") && msg.contains("does not convert"),
        "the refusal did not say which column or why: {msg}"
    );
}

/// The erasure lock actually excludes a second instance.
///
/// Gated on `keyring` as well as `postgres`, because the coordinator is only
/// meaningful beside an `EncryptedMemoryStore` — and `just test-postgres` turns
/// both on so this runs where the backend it is about lives.
///
/// The property the whole coordinator seam exists for, and the one a
/// process-local mutex cannot have. `EncryptedMemoryStore` used to serialise
/// subject erasure against writes and legal-hold changes with a
/// `tokio::sync::Mutex` — correct on a single writer, and silently nothing on an
/// active-active plane, where a write on the second instance lands under a scope
/// the first is destroying and the erasure reports success over a row sealed to
/// a key that no longer exists.
///
/// Two coordinators here are two *instances*: separate objects, separate pooled
/// sessions, one database. The first holds the lock; the second must not get it
/// until the first releases. Both halves are asserted, because a coordinator
/// that never grants is as broken as one that always does — and the second half
/// is what a `try_lock`-shaped mistake would fail.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn the_erasure_lock_excludes_a_second_instance() {
    use agentplane::keyring::{ErasureCoordinator, UnderLock};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");

    let one = connect_retrying(&url).await;
    let two = connect_retrying(&url).await;
    let a = one.erasure_coordinator();
    let b = two.erasure_coordinator();
    assert!(
        a.is_distributed(),
        "a coordinator that answers `false` here would be refused beside a \
         shared store, which is the point of asking"
    );

    let scope = "acme/memory-lifecycle";
    let held = a
        .acquire(scope, UnderLock::for_test())
        .await
        .expect("first instance takes the lock");

    // Probed with `pg_try_advisory_lock` on a third session, so this test asks
    // *is the scope held* without taking it. Cancelling a real `acquire` is the
    // subject of its own test below.
    let probe = connect_retrying(&url).await;
    let held_by_someone: bool = probe
        .erasure_probe(scope)
        .await
        .expect("probe the lock without taking it");
    assert!(
        held_by_someone,
        "a second session could take a lock the first was holding — the erasure \
         window this seam exists to close is open"
    );

    // The negative half: an unheld scope probes as free, or the probe is a
    // constant and the assertion above proves nothing.
    assert!(
        !probe
            .erasure_probe("nobody/memory-lifecycle")
            .await
            .expect("probe"),
        "the probe reports every scope as locked, so it distinguishes nothing"
    );

    // And it is granted once the holder releases, or the lock is a deadlock.
    a.release(held).await.expect("release");
    let after = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        b.acquire(scope, UnderLock::for_test()),
    )
    .await
    .expect("the second instance never got the lock after it was released")
    .expect("acquire");
    b.release(after).await.expect("release");

    // A different scope is never contended, or one tenant's erasure would stop
    // every other tenant's writes.
    let x = a
        .acquire("acme/memory-lifecycle", UnderLock::for_test())
        .await
        .expect("a");
    let y = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        b.acquire("other/memory-lifecycle", UnderLock::for_test()),
    )
    .await
    .expect("a different scope must not be blocked by this one")
    .expect("acquire");
    a.release(x).await.expect("release");
    b.release(y).await.expect("release");
}

/// **The run ceiling holds under the concurrency it exists for.**
///
/// This is the backend the guarantee is about: a per-tenant ceiling is
/// accounted in the store precisely so it survives scaling out, redb gets
/// that free from a single writer, and the
/// `PostgreSQL` reserve once ran without any serialisation at all — its comment
/// claimed the decision happened "inside the row lock the write takes", and no
/// such lock exists for INSERTs of different rows. Under READ COMMITTED each
/// racing statement counted its own snapshot, so two admissions racing for one
/// remaining slot both passed `count < limit` and both landed: a ceiling of N
/// admitting N+k under exactly the load a ceiling is for.
///
/// Sixteen tasks race for four slots on one pool, which is the shape a
/// sequential battery structurally cannot produce — and why this file's own
/// header says a sequential test proves the result, not the reason.
#[tokio::test]
async fn postgres_run_ceiling_holds_under_concurrent_admission() {
    use agentplane::quota::{QuotaError, QuotaStore};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let base = connect_retrying(&url).await;
    let tenant = agentplane::core::TenantId::new("quota-race").expect("tenant");
    let store = Arc::new(base.for_tenant(tenant));
    let (limit, racers) = (4u32, 16usize);
    let at = agentplane::core::Timestamp::from_unix_timestamp(1_760_000_000).expect("time");

    let mut admissions = tokio::task::JoinSet::new();
    for _ in 0..racers {
        let store = Arc::clone(&store);
        admissions.spawn(async move {
            store
                .reserve(
                    agentplane::core::RunId::generate(),
                    &agentplane::quota::TenantQuota {
                        max_concurrent_runs: Some(limit),
                        ..agentplane::quota::TenantQuota::default()
                    },
                    None,
                    at,
                )
                .await
        });
    }
    let mut admitted = 0u32;
    let mut refused = 0u32;
    while let Some(outcome) = admissions.join_next().await {
        match outcome.expect("no task panicked") {
            Ok(()) => admitted += 1,
            Err(QuotaError::TooManyRuns { .. }) => refused += 1,
            Err(other) => panic!("an admission failed for a non-ceiling reason: {other}"),
        }
    }

    assert_eq!(
        admitted, limit,
        "{admitted} admissions landed through a ceiling of {limit} — the count \
         and the insert are not serialised, and the ceiling yields under \
         exactly the load it exists for ({refused} refused)"
    );
    let running = QuotaStore::running(store.as_ref()).await.expect("gauge");
    assert_eq!(
        running, limit,
        "the running set disagrees with the admissions that were granted"
    );
}

/// **A period's spend ceiling holds while two instances admit at its edge.**
///
/// Two connections, one tenant, twenty holds of 100 for a 1000-token period:
/// the ceiling check and the hold's insert are one decision under the tenant's
/// admission lock, or both instances read a period with room and both land.
#[tokio::test]
async fn postgres_spend_ceiling_holds_under_concurrent_admission() {
    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let tenant = agentplane::core::TenantId::new("spend-race").expect("tenant");
    let first = connect_retrying(&url).await.for_tenant(tenant.clone());
    let second = connect_retrying(&url).await.for_tenant(tenant);

    let mut report = agentplane::testkit::conformance::Report::default();
    agentplane::testkit::conformance_quota::check_race(&first, &second, &mut report).await;
    report.assert_conforms("PostgresStore (quota race)");
}

/// **A tool's rate ceiling holds while two instances dispatch at its edge.**
///
/// Forty reservations race for a ceiling of ten through two connections onto
/// one tenant. The count and the insert are one decision under the grant's
/// advisory lock, or both instances read a window with one place left and
/// both land. The same battery also holds one tenant's count apart from
/// another's.
#[tokio::test]
async fn postgres_rate_ceiling_holds_under_concurrent_dispatch() {
    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let tenant = agentplane::core::TenantId::new("rate-race").expect("tenant");
    let first = connect_retrying(&url).await.for_tenant(tenant.clone());
    let second = connect_retrying(&url).await.for_tenant(tenant);
    let other = connect_retrying(&url)
        .await
        .for_tenant(agentplane::core::TenantId::new("rate-other").expect("tenant"));

    let mut report = agentplane::testkit::conformance::Report::default();
    agentplane::testkit::conformance_quota::check_rate_race(&first, &second, &mut report).await;
    agentplane::testkit::conformance_quota::check_rate_tenants(&first, &other, &mut report).await;
    report.assert_conforms("PostgresStore (rate race)");
}

/// **Two planes on one store perform exactly the ceiling.**
///
/// The runtime-level half of the race above: two instances, one tenant, one
/// declaration of five refunds an hour, sixteen runs dispatched at once. Five
/// reach the payments server; the rest stop `exhausted` with the refusal on
/// their record.
#[cfg(feature = "manifest")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn two_planes_on_one_store_perform_exactly_the_ceiling() {
    use agentplane::core::{BudgetExceeded, Outcome, Skill, SkillDescriptor, SkillError, Tainted};
    use agentplane::quota::{QuotaStore, TenantQuota};
    use agentplane::runtime::{Agent, RunStatus, Runtime, StepCtx};
    use agentplane::tools::{ToolCatalog, ToolClient, ToolError, ToolId, ToolSafety};
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct Payments(AtomicUsize);
    #[async_trait::async_trait]
    impl ToolClient for Payments {
        async fn call(
            &self,
            _tool: &ToolId,
            _arguments: &Value,
            _provenance: Option<&agentplane::core::Provenance>,
        ) -> Result<Value, ToolError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "refunded": true }))
        }
        fn destination(&self, _tool: &ToolId) -> agentplane::tools::Destination {
            agentplane::tools::Destination::Local
        }
    }

    #[derive(Debug)]
    struct Refunds;
    #[async_trait::async_trait]
    impl Skill for Refunds {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("refunds").provides("refund")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            Ok(Outcome::done(
                cx.call_tool(ToolId::new("payments", "refund"), input)
                    .await?,
            ))
        }
    }

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let tenant = agentplane::core::TenantId::new("rate-planes").expect("tenant");
    let manifest = agentplane::manifest::Manifest::parse(
        "
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: refunder, version: '1.0.0' }
spec:
  capabilities: { provides: [refund] }
  tools:
    - ref: tool://payments/refund
      mutates: false
      rate_limit: { count: 5, window_seconds: 3600 }
  budgets: {}
",
    )
    .expect("a well-formed declaration");
    let payments = Arc::new(Payments::default());
    let mut planes = Vec::new();
    for owner in ["instance-a", "instance-b"] {
        let store = Arc::new(connect_retrying(&url).await.for_tenant(tenant.clone()));
        planes.push(
            Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
                .tenant(tenant.clone())
                .owner(owner)
                .quota(store as Arc<dyn QuotaStore>, TenantQuota::default())
                .tools(
                    Arc::new(
                        ToolCatalog::new()
                            .allow(ToolId::new("payments", "refund"), ToolSafety::read_only()),
                    ),
                    Arc::clone(&payments) as Arc<dyn ToolClient>,
                )
                .agent(Agent::new(&manifest).skill(Refunds))
                .build(),
        );
    }

    let mut runs = tokio::task::JoinSet::new();
    for n in 0..16 {
        let plane = Arc::clone(&planes[n % 2]);
        runs.spawn(async move {
            plane
                .start("refund", Tainted::trusted(json!({ "order": n })))
                .run()
                .await
                .expect("admitted")
                .status
        });
    }
    let (mut performed, mut refused) = (0, 0);
    while let Some(status) = runs.join_next().await {
        match status.expect("no run panicked") {
            RunStatus::Succeeded => performed += 1,
            RunStatus::Exhausted(BudgetExceeded::Rate { .. }) => refused += 1,
            other => panic!("a run ended for a reason other than the ceiling: {other:?}"),
        }
    }
    assert_eq!(
        (performed, refused),
        (5, 11),
        "two instances sharing one store performed {performed} refunds under five an hour"
    );
    assert_eq!(payments.0.load(Ordering::SeqCst), 5);
}

/// **The Merkle log only grows at its end, even while two instances seal.**
///
/// A checkpoint is a promise that every later checkpoint extends it. That
/// holds only if a leaf's position follows commit order: a seal that took its
/// position, then committed after a later position had already been
/// checkpointed, puts a leaf *before* the checkpoint's last one, and a witness
/// holding that checkpoint sees a fork where there was none.
///
/// A trigger holds one seal open after its row is written — position taken,
/// transaction uncommitted — while a second run seals. Whatever the second
/// seal did meanwhile, the checkpoint taken then must be a prefix of the log
/// once the first commits.
#[tokio::test]
async fn postgres_merkle_log_only_grows_at_its_end_under_concurrent_seals() {
    use agentplane::core::RunId;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = Arc::new(
        connect_retrying(&url)
            .await
            .for_tenant(agentplane::core::TenantId::new("seal-race").expect("tenant")),
    );
    // Each run carries a record, so every leaf is distinct: runs with empty
    // chains share one leaf, and any order of them is consistent.
    let admit = |store: Arc<PostgresStore>, run: RunId, owner: &'static str| async move {
        concluded_run(&store, run, owner).await
    };

    let (raw, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("raw connection");
    tokio::spawn(connection);

    let (held, other) = (RunId::generate(), RunId::generate());
    raw.batch_execute(&format!(
        "CREATE FUNCTION hold_seal() RETURNS trigger AS $$
         BEGIN
             IF NEW.run_id = '{held}' THEN PERFORM pg_advisory_xact_lock(4242); END IF;
             RETURN NEW;
         END $$ LANGUAGE plpgsql;
         CREATE TRIGGER hold_seal AFTER INSERT ON run_seal
             FOR EACH ROW EXECUTE FUNCTION hold_seal();
         SELECT pg_advisory_lock(4242);"
    ))
    .await
    .expect("install the pause");

    // One run already in the log, so the prefix is not trivially empty.
    let first = RunId::generate();
    let l = admit(Arc::clone(&store), first, "a").await;
    store.seal(first, l.epoch, "succeeded").await.expect("seal");

    let l_held = admit(Arc::clone(&store), held, "a").await;
    let l_other = admit(Arc::clone(&store), other, "b").await;
    let sealing_held = {
        let store = Arc::clone(&store);
        tokio::spawn(async move { store.seal(held, l_held.epoch, "succeeded").await })
    };
    // Wait until the held seal is parked in its trigger, its row written.
    loop {
        let waiting: i64 = raw
            .query_one(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted",
                &[],
            )
            .await
            .expect("pg_locks")
            .get(0);
        if waiting > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let sealing_other = {
        let store = Arc::clone(&store);
        tokio::spawn(async move { store.seal(other, l_other.epoch, "succeeded").await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let c1 = store
        .checkpoint()
        .await
        .expect("checkpoint while one seal is open");

    raw.batch_execute("SELECT pg_advisory_unlock(4242)")
        .await
        .expect("release the pause");
    sealing_held.await.expect("task").expect("held seal");
    sealing_other.await.expect("task").expect("other seal");
    let c2 = store.checkpoint().await.expect("checkpoint");
    assert_eq!(c2.size, 3, "all three runs are in the log");

    let proof = store
        .consistency_proof(c1.size)
        .await
        .expect("consistency proof");
    assert!(
        agentplane::core::merkle::verify_consistency(
            usize::try_from(c1.size).expect("a size fits"),
            &c1.root,
            usize::try_from(c2.size).expect("a size fits"),
            &c2.root,
            &proof,
        ),
        "a checkpoint of size {} taken while a seal was open is not a prefix \
         of the log after it committed — a leaf landed before the checkpoint's \
         end, and a witness holding it would report a fork",
        c1.size
    );
}

/// A run admitted and concluded, ready to seal.
async fn concluded_run(
    store: &PostgresStore,
    run: agentplane::core::RunId,
    owner: &str,
) -> agentplane::journal::Lease {
    let lease = admitted_run(store, run, owner).await;
    let concluded = agentplane::journal::RecordKind::RunConcluded {
        output: None,
        outcome: "succeeded".into(),
        reason: None,
        exhaustion: None,
        live_spend: agentplane::core::Spend::default(),
        chain_head: agentplane::core::Digest::ZERO,
    };
    store
        .append(
            lease.epoch,
            vec![agentplane::journal::Append::new(run, concluded)],
        )
        .await
        .expect("conclude");
    lease
}

/// Lease `run` and append its admission, handing back the lease.
async fn admitted_run(
    store: &PostgresStore,
    run: agentplane::core::RunId,
    owner: &str,
) -> agentplane::journal::Lease {
    admitted_as(store, run, owner, None).await
}

async fn admitted_as(
    store: &PostgresStore,
    run: agentplane::core::RunId,
    owner: &str,
    agent: Option<agentplane::journal::AgentIdentity>,
) -> agentplane::journal::Lease {
    use agentplane::journal::{Append, RecordKind};
    let lease = store
        .acquire(run, owner, std::time::Duration::from_mins(1))
        .await
        .expect("acquire");
    store
        .append(
            lease.epoch,
            vec![Append::new(
                run,
                RecordKind::RunAdmitted {
                    capability: "admitted".into(),
                    governed_by: agent.map(Box::new),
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
    lease
}

/// **Half a signature is a damaged row, not an unsigned record.**
///
/// A key id without its signature — or the reverse — read as *unsigned*
/// strips the record's authorship silently: it reads back as history written
/// before signing was configured. The schema refuses the half-written row,
/// and a row that reached the table anyway (a table created before the
/// constraint existed) reads as corrupt.
#[tokio::test]
async fn postgres_half_a_signature_is_refused_not_read_as_unsigned() {
    use agentplane::core::RunId;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url)
        .await
        .for_tenant(agentplane::core::TenantId::new("half-signed").expect("tenant"))
        .signing_as(Arc::new(agentplane::testkit::StubSigner::default()));
    let run = RunId::generate();
    admitted_run(&store, run, "w").await;
    assert!(
        store.read(run, 1).await.expect("read")[0]
            .signature
            .is_some(),
        "the fixture wrote no signature"
    );

    let (raw, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("raw connection");
    tokio::spawn(connection);
    let strip = "UPDATE journal SET signature = NULL WHERE tenant = 'half-signed'";
    assert!(
        raw.execute(strip, &[]).await.is_err(),
        "the schema accepted a key id without its signature"
    );

    raw.batch_execute("ALTER TABLE journal DROP CONSTRAINT journal_signature_whole")
        .await
        .expect("drop the constraint, as a table created before it would lack it");
    raw.execute(strip, &[]).await.expect("strip the signature");
    assert!(
        matches!(
            store.read(run, 1).await,
            Err(agentplane::core::StoreError::Corrupt { .. })
        ),
        "a row with half a signature read back as an unsigned record"
    );
}

/// **Concurrent draws serialise on the balance row's lock — corroborated as a
/// race, not assumed from the statement shape.**
///
/// The run-ceiling next door made the case for running these: its comment
/// claimed a serialisation its statement did not have, and every sequential
/// test agreed with the comment. The draw's `FOR UPDATE` is the real thing —
/// racing sixteen instances at a ceiling that affords exactly three of them
/// is what says so with evidence rather than by reading the SQL.
#[tokio::test]
async fn postgres_authority_draws_serialise_on_the_row_lock() {
    use agentplane::authority::{AuthorityError, AuthorityId, AuthorityStore, StandingAuthority};
    use agentplane::core::{Phase, Spend, StepId};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let base = connect_retrying(&url).await;
    let tenant = agentplane::core::TenantId::new("authority-race").expect("tenant");
    let store = Arc::new(base.for_tenant(tenant));

    store
        .issue(&StandingAuthority::new(
            "mandate-race",
            agentplane::authority::Holder::Tenant,
            "approval:RACE-1",
            Spend::money(100),
        ))
        .await
        .expect("issue");

    let at = agentplane::core::Timestamp::from_unix_timestamp(1_760_000_000).expect("time");
    let mut draws = tokio::task::JoinSet::new();
    for n in 0..16u32 {
        let store = Arc::clone(&store);
        draws.spawn(async move {
            // A distinct dispatch key per draw: sixteen *different* purchases,
            // not sixteen retries of one.
            let key = agentplane::core::EffectKey::for_effect(
                StepId(0),
                Phase::Forward,
                n,
                1,
                &agentplane::core::EffectDescriptor::new(
                    "authority.draw",
                    serde_json::json!({ "purchase": n }),
                ),
            );
            store
                .draw(&AuthorityId::new("mandate-race"), key, Spend::money(30), at)
                .await
        });
    }
    let (mut landed, mut refused) = (0u32, 0u32);
    while let Some(outcome) = draws.join_next().await {
        match outcome.expect("no task panicked") {
            Ok(_) => landed += 1,
            Err(AuthorityError::Exhausted { .. }) => refused += 1,
            Err(other) => panic!("a draw failed for a non-ceiling reason: {other}"),
        }
    }
    assert_eq!(
        (landed, refused),
        (3, 13),
        "a €100 mandate affords exactly three €30 draws, however they race"
    );
    let state = store
        .state(&AuthorityId::new("mandate-race"))
        .await
        .expect("state")
        .expect("issued");
    assert_eq!(
        state.drawn,
        Spend::money(90),
        "the ledger and the admissions disagree"
    );
    assert_eq!(state.draws, 3);
}

/// **Sixteen reviewers race one task; one holds it.** The claim is a single
/// guarded `UPDATE`, and this is the evidence rather than the SQL-reading.
#[tokio::test]
async fn postgres_task_claim_admits_exactly_one_reviewer() {
    use agentplane::case::{ClaimError, TaskStore};
    use agentplane::core::{
        Justification, OnExpiry, Phase, Priority, RunId, StepId, Task, TaskId, TaskState,
    };

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    // A pool deliberately smaller than the racers. The deadlock this test
    // exists to catch — a claim holding one connection while a nested read
    // waited for a second — reproduces only where the pool can be exhausted,
    // so with the default CPU-derived size a large machine passes over the
    // defect a CI runner hangs on. Four connections under sixteen claimers
    // makes the exhaustion condition a property of the test rather than of
    // whichever machine runs it.
    let base = PostgresStore::connect_sized(&url, Some(4))
        .await
        .expect("connect");
    let tenant = agentplane::core::TenantId::new("task-race").expect("tenant");
    let store = Arc::new(base.for_tenant(tenant));

    let run = RunId::generate();
    let effect = agentplane::core::EffectKey::for_effect(
        StepId(0),
        Phase::Forward,
        0,
        1,
        &agentplane::core::EffectDescriptor::new("approval", serde_json::json!({})),
    );
    let task = Task {
        id: TaskId::derive(run, effect),
        run,
        case: None,
        kind: "approval".into(),
        justification: Justification::new(
            agentplane::core::Tainted::trusted("needs a person".to_owned()),
            serde_json::json!({}),
        ),
        candidate_roles: vec!["ops".into()],
        assignee: None,
        priority: Priority::Normal,
        state: TaskState::Open,
        on_expiry: OnExpiry::Deny,
        escalate_to: Vec::new(),
        excluded_actors: Vec::new(),
        created_at: agentplane::core::Timestamp::from_unix_timestamp(1_760_000_000).expect("time"),
        due_at: None,
        escalated: false,
        withheld: None,
    };
    store.open(&task).await.expect("open");

    let roles = vec!["ops".to_owned()];
    let mut claims = tokio::task::JoinSet::new();
    for n in 0..16 {
        let store = Arc::clone(&store);
        let roles = roles.clone();
        let id = task.id;
        claims.spawn(async move {
            store
                .claim(
                    id,
                    &format!("reviewer-{n}"),
                    &roles,
                    agentplane::core::Timestamp::UNIX_EPOCH,
                )
                .await
        });
    }
    let (mut held, mut contended) = (0u32, 0u32);
    while let Some(outcome) = claims.join_next().await {
        match outcome.expect("no task panicked") {
            Ok(_) => held += 1,
            Err(ClaimError::AlreadyClaimed { .. }) => contended += 1,
            Err(other) => panic!("a claim failed for a non-contention reason: {other}"),
        }
    }
    assert_eq!(
        (held, contended),
        (1, 15),
        "two reviewers both believe they hold one task"
    );
}

/// **Two sweepers partition the due timers; no wake-up fires twice.** The
/// `SKIP LOCKED` claim, raced rather than read.
#[tokio::test]
async fn postgres_two_sweepers_partition_the_due_timers() {
    use agentplane::case::TimerStore;
    use agentplane::core::{Phase, RunId, StepId, Timer};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let base = connect_retrying(&url).await;
    let tenant = agentplane::core::TenantId::new("timer-race").expect("tenant");
    let store = Arc::new(base.for_tenant(tenant));

    let due = agentplane::core::Timestamp::from_unix_timestamp(1_760_000_000).expect("time");
    let mut armed = std::collections::BTreeSet::new();
    for n in 0..12u8 {
        let timer = Timer {
            run: RunId::generate(),
            case: None,
            effect: agentplane::core::EffectKey::for_effect(
                StepId(0),
                Phase::Forward,
                u32::from(n),
                1,
                &agentplane::core::EffectDescriptor::new("sleep", serde_json::json!({ "n": n })),
            ),
            step: StepId(0),
            phase: Phase::Forward,
            fire_at: due,
        };
        armed.insert(timer.run);
        store.arm(&timer).await.expect("arm");
    }

    let later = agentplane::core::Timestamp::from_unix_timestamp(1_760_000_100).expect("time");
    let (a, b) = tokio::join!(
        {
            let store = Arc::clone(&store);
            async move { store.claim_due(later, 12).await.expect("sweep a") }
        },
        {
            let store = Arc::clone(&store);
            async move { store.claim_due(later, 12).await.expect("sweep b") }
        }
    );
    let claimed_a: std::collections::BTreeSet<_> = a.iter().map(|t| t.run).collect();
    let claimed_b: std::collections::BTreeSet<_> = b.iter().map(|t| t.run).collect();
    assert!(
        claimed_a.is_disjoint(&claimed_b),
        "two sweepers claimed the same wake-up — the run it belongs to resumes twice"
    );
    let union: std::collections::BTreeSet<_> = claimed_a.union(&claimed_b).copied().collect();
    assert_eq!(
        union, armed,
        "the two sweeps together must fire every due timer exactly once"
    );
}

/// A URL demanding TLS is refused rather than silently downgraded.
///
/// The pool is built without a TLS connector, so honouring `sslmode=require`
/// is impossible — and connecting anyway would send the journal in plaintext
/// under a connection string whose author explicitly asked otherwise. Needs no
/// server: the refusal happens before any connection is attempted, which is
/// the point.
#[tokio::test]
async fn a_url_demanding_tls_is_refused_not_downgraded() {
    let err = PostgresStore::connect("postgresql://u:p@127.0.0.1:5432/db?sslmode=require")
        .await
        .expect_err("sslmode=require over a NoTls pool must refuse");
    assert!(
        err.to_string().contains("TLS"),
        "the refusal must name the gap: {err}"
    );

    // `prefer` promises nothing, and is served as written — the error, if any,
    // must be a connection failure rather than the TLS refusal. No server
    // listens in this test, and the pool connects lazily, so construction
    // succeeds.
    PostgresStore::connect("postgresql://u:p@127.0.0.1:5432/db?sslmode=prefer")
        .await
        .ok();
}

// ── The disaster-recovery drill ─────────────────────────────────────────────
//
// The restore path had every one of its properties asserted against the
// embedded store and none against the one a deployment restores into. That is
// the weaker half in both directions: `PostgreSQL` is where several instances
// share a history, where a lease is the only thing keeping two of them apart,
// and where the tenant column rather than a separate file is what keeps one
// customer's rows out of another's restore.

/// Fixtures for the drill: a completed run, and one that came back waiting.
mod recovery_fixtures {
    use agentplane::core::{
        AwaitSpec, CorrelationKey, DeadlineSpec, Outcome, Skill, SkillDescriptor, SkillError,
        Tainted,
    };
    use agentplane::runtime::StepCtx;
    use serde_json::Value;

    /// Does one thing and concludes. The run whose history must come back
    /// byte-identical.
    #[derive(Debug)]
    pub struct Files;

    #[async_trait::async_trait]
    impl Skill for Files {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("files").provides("demo.file")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let at = cx.now().await?;
            Ok(Outcome::done(Tainted::trusted(serde_json::json!({
                "filed": input.peek().clone(),
                "at": agentplane::core::format_timestamp(at),
            }))))
        }
    }

    /// What a disaster took, and the file that is all anybody has left of it.
    #[derive(Debug)]
    pub struct Taken {
        /// The run that concluded, and whose history must come back
        /// byte-identical.
        pub sealed: agentplane::core::RunId,
        /// The run that came back waiting, and that nothing will wake.
        pub waiting: agentplane::core::RunId,
        pub case: agentplane::core::CaseId,
        pub artifact: agentplane::core::Digest,
        /// The checkpoint the origin reported before the disaster — the anchor
        /// an auditor would be holding.
        pub checkpoint: agentplane::journal::Checkpoint,
        pub bytes: Vec<u8>,
    }

    impl Taken {
        /// The correlation the matter was opened under.
        pub fn keys() -> [CorrelationKey; 1] {
            [CorrelationKey::new("matter", "DR-1")]
        }
    }

    /// A plane with a concluded run, a matter carrying an obligation and an
    /// artifact, and a run suspended on a message that is not coming.
    ///
    /// The fixture builds the state; nothing here is the thing being asserted.
    pub async fn a_plane_with_work_in_flight(
        origin: &std::sync::Arc<agentplane::store::PostgresStore>,
    ) -> Taken {
        use agentplane::case::{CaseStore, EventStore};
        use agentplane::core::{Digest, TenantId, Timestamp};
        use agentplane::journal::JournalStore;
        use agentplane::runtime::Runtime;
        use serde_json::json;
        use std::sync::Arc;

        let keys = [CorrelationKey::new("matter", "DR-1")];
        let plane = Runtime::builder(Arc::clone(origin) as Arc<dyn JournalStore>)
            .owner("origin")
            .tenant(TenantId::new("dr-origin").expect("a legal tenant id"))
            .cases(Arc::clone(origin) as Arc<dyn CaseStore>)
            .events(Arc::clone(origin) as Arc<dyn EventStore>)
            .skill(Files)
            .skill(AwaitsApproval)
            .build();

        let sealed = plane
            .start("demo.file", Tainted::trusted(json!({ "doc": 7 })))
            .once("DR-IDEM")
            .run()
            .await
            .expect("a run concludes")
            .run_id();
        let waiting = plane
            .start("demo.await", Tainted::trusted(json!({})))
            .terms(agentplane::runtime::RunTerms::default().correlated("matter", &keys))
            .run()
            .await
            .expect("a run suspends");
        assert!(
            waiting.status.is_suspended(),
            "the fixture did not leave a run waiting: {:?}",
            waiting.status
        );
        let waiting = waiting.run_id;

        let cases: Arc<dyn CaseStore> = Arc::clone(origin) as Arc<dyn CaseStore>;
        let case = cases
            .correlate(&keys)
            .await
            .expect("correlate")
            .expect("the matter exists");
        let artifact = Digest::of(b"the signed filing");
        cases
            .link_blob(
                case,
                artifact,
                Timestamp::from_unix_timestamp(1_800_000_000).expect("instant"),
            )
            .await
            .expect("blob link");

        let journal: Arc<dyn JournalStore> = Arc::clone(origin) as Arc<dyn JournalStore>;
        let checkpoint = journal.checkpoint().await.expect("checkpoint");
        let mut bytes = Vec::new();
        let trailer =
            agentplane::export::to_jsonl(&journal, &cases, &[sealed, waiting], &mut bytes)
                .await
                .expect("export");
        assert_eq!(trailer.cases, 1, "the matter did not travel");

        Taken {
            sealed,
            waiting,
            case,
            artifact,
            checkpoint,
            bytes,
        }
    }

    /// A run belonging to somebody the restore has no business touching.
    pub async fn a_neighbours_run(
        bystander: &std::sync::Arc<agentplane::store::PostgresStore>,
    ) -> agentplane::core::RunId {
        use agentplane::core::TenantId;
        use agentplane::journal::JournalStore;
        use agentplane::runtime::Runtime;
        use serde_json::json;
        use std::sync::Arc;

        Runtime::builder(Arc::clone(bystander) as Arc<dyn JournalStore>)
            .owner("bystander")
            .tenant(TenantId::new("dr-bystander").expect("a legal tenant id"))
            .skill(Files)
            .build()
            .start("demo.file", Tainted::trusted(json!({ "doc": "theirs" })))
            .run()
            .await
            .expect("the bystander runs")
            .run_id
    }

    /// Registers an obligation and then waits for a message that is not coming
    /// before the export is taken. The run a restore has to name.
    #[derive(Debug)]
    pub struct AwaitsApproval;

    #[async_trait::async_trait]
    impl Skill for AwaitsApproval {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("awaits").provides("demo.await")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline("respond-by", &DeadlineSpec::days(1), None)
                .await?;
            let v = cx
                .await_event(
                    &AwaitSpec::new("go.ahead", "respond-by")
                        .correlate(CorrelationKey::new("matter", "DR-1")),
                )
                .await?;
            Ok(Outcome::done(v))
        }
    }
}

/// **The restore drill, on the topology a deployment actually restores into.**
///
/// The release blocker this discharges names eight things, and each is a
/// question the embedded backend answers for free and this one does not: one
/// file versus a tenant column, one writer versus a fence, a fresh database
/// versus rows that are already there. So the drill runs against a real server,
/// restores into a tenant of a database **another tenant is already using**,
/// and ends by asking the restored plane to take new work — because a store
/// that reads correctly and cannot be written to is a backup, not a recovery.
///
/// What this does NOT cover: RPO and RTO, which are properties of a
/// deployment's backup schedule rather than of this code, and are documented
/// with the runbook instead.
#[tokio::test]
async fn postgres_restores_a_plane_that_then_serves() {
    use agentplane::case::CaseStore;
    use agentplane::core::TenantId;
    use agentplane::journal::JournalStore;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let base = connect_retrying(&url).await;
    let tenant = |name: &str| {
        Arc::new(
            base.clone()
                .for_tenant(TenantId::new(name).expect("a legal tenant id")),
        )
    };
    let origin = tenant("dr-origin");
    let restored = tenant("dr-restored");
    let bystander = tenant("dr-bystander");

    let taken = recovery_fixtures::a_plane_with_work_in_flight(&origin).await;
    // Another tenant's run, in the same database, written before the restore
    // so that a restore reaching outside its own tenant has something to reach.
    let untouched = recovery_fixtures::a_neighbours_run(&bystander).await;

    // ── Putting it back, beside somebody else's rows ───────────────────────
    let fresh: Arc<dyn JournalStore> = Arc::clone(&restored) as Arc<dyn JournalStore>;
    let fresh_cases: Arc<dyn CaseStore> = Arc::clone(&restored) as Arc<dyn CaseStore>;
    let report = agentplane::export::from_jsonl(
        &fresh,
        Some(&fresh_cases),
        std::io::Cursor::new(&taken.bytes),
    )
    .await
    .expect("restore");

    assert!(
        report.is_faithful(),
        "the rebuilt history commits to a different root:\n  expected {:?}\n  rebuilt  {:?}",
        report.expected,
        report.rebuilt
    );
    assert_eq!(
        report.expected.size, taken.checkpoint.size,
        "the export drifted from the source"
    );
    assert_eq!(report.expected.root, taken.checkpoint.root);
    assert_eq!(report.runs, 2);
    assert_eq!(report.cases, 1);
    assert_eq!(
        report.awaiting,
        vec![taken.waiting],
        "the restore did not name the run an operator has to act on"
    );

    the_records_came_back(
        &(Arc::clone(&origin) as Arc<dyn JournalStore>),
        &fresh,
        &taken,
    )
    .await;
    the_matter_came_back(&fresh_cases, &taken).await;
    the_tenants_stayed_apart(&fresh, &fresh_cases, &bystander, &taken, untouched).await;
    the_fencing_token_did_not_go_backwards(&fresh, taken.sealed).await;
    the_drill_says_what_the_file_could_not_bring(&fresh_cases).await;
    the_restored_plane_serves(&restored, &fresh, &fresh_cases, &taken, &report).await;
}

/// Journal chains. The checkpoint covers terminal hashes, so every record
/// between them is proven only by comparison.
async fn the_records_came_back(
    origin: &Arc<dyn agentplane::journal::JournalStore>,
    fresh: &Arc<dyn agentplane::journal::JournalStore>,
    taken: &recovery_fixtures::Taken,
) {
    for run in [taken.sealed, taken.waiting] {
        let a = origin.read(run, 1).await.expect("origin");
        let b = fresh.read(run, 1).await.expect("restored");
        assert_eq!(a.len(), b.len(), "run {run} lost records");
        assert!(!a.is_empty(), "the fixture wrote no records for run {run}");
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.hash, y.hash, "run {run} record {} rehashed", x.seq());
            assert_eq!(x.body, y.body, "run {run} record {} differs", x.seq());
        }
    }
}

/// Case versions, obligations and blob digests — the layer beside the journal,
/// which no chain and no root would notice the loss of.
async fn the_matter_came_back(
    fresh_cases: &Arc<dyn agentplane::case::CaseStore>,
    taken: &recovery_fixtures::Taken,
) {
    use agentplane::core::CaseStatus;

    let matter = fresh_cases
        .case(taken.case)
        .await
        .expect("read")
        .expect("the matter is back");
    assert_eq!(matter.kind, "matter");
    assert_eq!(matter.status, CaseStatus::Open);
    assert!(matter.runs.contains(&taken.waiting));
    assert_eq!(
        fresh_cases
            .correlate(&recovery_fixtures::Taken::keys())
            .await
            .expect("correlate"),
        Some(taken.case),
        "the next message about this matter would open a duplicate"
    );
    let obligations = fresh_cases.deadlines(taken.case).await.expect("deadlines");
    assert_eq!(obligations.len(), 1);
    assert_eq!(obligations[0].name, "respond-by");
    assert!(
        fresh_cases
            .blobs_of(taken.case)
            .await
            .expect("blobs")
            .contains(&taken.artifact),
        "erasure can no longer reach the artifact from the matter that names it"
    );
}

/// Isolation in both directions, on the one topology where it is a column
/// rather than a separate file.
async fn the_tenants_stayed_apart(
    fresh: &Arc<dyn agentplane::journal::JournalStore>,
    fresh_cases: &Arc<dyn agentplane::case::CaseStore>,
    bystander: &Arc<PostgresStore>,
    taken: &recovery_fixtures::Taken,
    untouched: agentplane::core::RunId,
) {
    use agentplane::case::CaseStore;
    use agentplane::journal::JournalStore;

    let theirs: Arc<dyn JournalStore> = Arc::clone(bystander) as Arc<dyn JournalStore>;
    assert!(
        !theirs.read(untouched, 1).await.expect("read").is_empty(),
        "the fixture's neighbour has no history, so isolation is vacuous here"
    );
    assert!(
        fresh.read(untouched, 1).await.expect("read").is_empty(),
        "the restored tenant read the bystander's run"
    );
    assert!(
        theirs.read(taken.sealed, 1).await.expect("read").is_empty(),
        "the bystander read a restored run"
    );
    assert!(
        (Arc::clone(bystander) as Arc<dyn CaseStore>)
            .case(taken.case)
            .await
            .expect("read")
            .is_none(),
        "the bystander read the restored matter"
    );
    assert_ne!(
        fresh_cases
            .correlate(&recovery_fixtures::Taken::keys())
            .await
            .expect("correlate"),
        None,
        "the restored tenant lost the matter it was just given"
    );
    assert_ne!(
        fresh.checkpoint().await.expect("checkpoint").origin,
        theirs.checkpoint().await.expect("checkpoint").origin,
        "two tenants share one log identity, so one checkpoint speaks for both"
    );
}

/// **An export carries no lease table.**
///
/// A first lease issued at 1 over a history that already reached further hands
/// a run a second ownership period wearing the number of its first, and quota
/// settlement identifies a pass by that number.
async fn the_fencing_token_did_not_go_backwards(
    fresh: &Arc<dyn agentplane::journal::JournalStore>,
    sealed: agentplane::core::RunId,
) {
    let highest = fresh
        .read(sealed, 1)
        .await
        .expect("read")
        .iter()
        .map(|r| r.body.epoch)
        .max()
        .expect("a restored run has records");
    let lease = fresh
        .acquire(
            sealed,
            "restored-worker",
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("the restored store issues a lease");
    assert!(
        lease.epoch > highest,
        "a lease over restored history was issued at {} against a journal that \
         already records {highest} — a fencing token that goes backwards is not one",
        lease.epoch
    );
    fresh
        .release_lease(sealed, lease.epoch)
        .await
        .expect("release");
}

/// **An export carries digests, never bytes.**
///
/// A restored case still names its artifact — that link is what makes erasure
/// reachable — and the object behind it lives in a store the file did not
/// travel with. The drill is the verb that holds the references against the
/// live stores, and on a plane whose blobs have not been restored yet it must
/// report *unchecked* rather than sound: a recovery that read as complete while
/// every artifact was unreachable is the failure this whole report exists to
/// rule out.
async fn the_drill_says_what_the_file_could_not_bring(
    fresh_cases: &Arc<dyn agentplane::case::CaseStore>,
) {
    use agentplane::core::TenantId;

    let tenant = TenantId::new("dr-restored").expect("a legal tenant id");
    let report = agentplane::drill::drill(&agentplane::drill::Stores {
        cases: fresh_cases,
        blobs: None,
        // Gated exactly as the field is: a build without the ring has no key
        // half to report on, and naming it unconditionally is a test that only
        // compiles under the feature set somebody happened to run it with.
        #[cfg(feature = "keyring")]
        keys: None,
        tenant: &tenant,
    })
    .await
    .expect("the restored case layer enumerates");

    assert_eq!(
        report.cases, 1,
        "the drill walked the wrong number of matters"
    );
    assert!(
        report.is_sound(),
        "the drill reported the restored matter as damaged: {:#?}",
        report.findings
    );
    assert!(
        report
            .not_checked
            .iter()
            .any(|n| n.to_lowercase().contains("blob")),
        "a restore with no blob store read as fully checked, so an operator \
         would close the incident with every artifact unreachable: {report:#?}"
    );
}

/// **The rehearsal.** Reading correctly is a backup; taking work forward is a
/// recovery.
async fn the_restored_plane_serves(
    restored: &Arc<PostgresStore>,
    fresh: &Arc<dyn agentplane::journal::JournalStore>,
    fresh_cases: &Arc<dyn agentplane::case::CaseStore>,
    taken: &recovery_fixtures::Taken,
    report: &agentplane::export::RestoreReport,
) {
    use agentplane::case::EventStore;
    use agentplane::core::{CorrelationKey, Delivery, InboundEvent, Tainted, TenantId};
    use agentplane::runtime::{Mode, Runtime};
    use recovery_fixtures::{AwaitsApproval, Files};
    use serde_json::json;

    let serving = Runtime::builder(Arc::clone(fresh))
        .owner("restored")
        .tenant(TenantId::new("dr-restored").expect("a legal tenant id"))
        .cases(Arc::clone(fresh_cases))
        .events(Arc::clone(restored) as Arc<dyn EventStore>)
        .skill(Files)
        .skill(AwaitsApproval)
        .build();

    let replayed = serving
        .replay(taken.sealed, Mode::Strict)
        .await
        .expect("a restored run strict-replays");
    assert!(
        matches!(replayed.status, agentplane::runtime::RunStatus::Succeeded),
        "a run restored into PostgreSQL did not strict-replay: {:?}",
        replayed.status
    );

    // Nothing is subscribed until the resume repairs it, and a message
    // delivered before that buffers rather than waking anybody — which is the
    // loss a restored plane's waits would take silently.
    let early = serving
        .deliver(
            &InboundEvent::new("urn:test:approver", "EV-early", "go.ahead", json!({}))
                .correlate(CorrelationKey::new("matter", "DR-1")),
        )
        .await
        .expect("deliver");
    assert_eq!(
        early,
        Delivery::Buffered,
        "a restored plane claimed a waiter before anything re-subscribed"
    );
    let repaired = serving
        .replay(taken.waiting, Mode::Resume)
        .await
        .expect("resume the restored run");
    if repaired.status.is_suspended() {
        let delivery = serving
            .deliver(
                &InboundEvent::new("urn:test:approver", "EV-2", "go.ahead", json!({"ok": true}))
                    .correlate(CorrelationKey::new("matter", "DR-1")),
            )
            .await
            .expect("deliver");
        assert_eq!(
            delivery,
            Delivery::Resumed { run: taken.waiting },
            "the delivery found no waiter, so every message for this run buffers \
             until it dead-letters"
        );
    } else {
        assert!(
            matches!(repaired.status, agentplane::runtime::RunStatus::Succeeded),
            "the resumed run neither waited again nor finished: {:?}",
            repaired.status
        );
    }

    // New work, admitted after the restore and sealing into the rebuilt log.
    let after = serving
        .start("demo.file", Tainted::trusted(json!({ "doc": "after" })))
        .run()
        .await
        .expect("the restored plane admits new work")
        .run_id;
    assert_ne!(after, taken.sealed, "a new run reused an id");
    the_log_grew_from_the_one_restored(fresh, fresh_cases, taken, report, after).await;
}

/// The restored log is one history, extended — not a second one beside it.
async fn the_log_grew_from_the_one_restored(
    fresh: &Arc<dyn agentplane::journal::JournalStore>,
    fresh_cases: &Arc<dyn agentplane::case::CaseStore>,
    taken: &recovery_fixtures::Taken,
    report: &agentplane::export::RestoreReport,
    after: agentplane::core::RunId,
) {
    let grown = fresh.checkpoint().await.expect("checkpoint");
    assert!(
        grown.size > report.rebuilt.size,
        "the restored log did not grow: {} then {}",
        report.rebuilt.size,
        grown.size
    );
    let proof = fresh
        .consistency_proof(report.rebuilt.size)
        .await
        .expect("consistency proof");
    assert!(
        agentplane::core::merkle::verify_consistency(
            usize::try_from(report.rebuilt.size).expect("a size fits"),
            &report.rebuilt.root,
            usize::try_from(grown.size).expect("a size fits"),
            &grown.root,
            &proof,
        ),
        "the log the restored plane wrote into does not extend the one it restored"
    );

    // And the restored history verifies offline, on its own terms. Every
    // sealed run, not a sample: a file naming fewer runs than its own header
    // commits to is a finding, and rightly so.
    let mut again = Vec::new();
    agentplane::export::to_jsonl(
        fresh,
        fresh_cases,
        &[taken.sealed, taken.waiting, after],
        &mut again,
    )
    .await
    .expect("re-export");
    let verified =
        agentplane::export::verify(std::io::Cursor::new(&again), None, &[]).expect("verify");
    assert!(
        verified.is_sound(),
        "a restored store exported something that does not verify: {:#?}",
        verified.findings
    );
}

/// **A cancelled acquire leaves neither the lock nor the connection wedged.**
///
/// The hazard this rules out is specific and was real: a session advisory lock
/// belongs to its connection, so a *pooled* connection handed back with a
/// `pg_advisory_lock` still outstanding takes the lock's fate with it — and the
/// next borrower of that connection blocks on a query it never issued. An
/// ordinary `timeout` around anything that reaches this seam was enough to
/// cause it, which is the way an embedder is most likely to meet it.
///
/// The fix is that a lease owns its connection outright: the future's drop
/// drops the client, the client closes the session, and `PostgreSQL` frees a
/// dead session's locks. So the assertion is not "acquire is fast" — it is that
/// after a cancellation, the *same coordinator* can still acquire, which it
/// cannot do through a poisoned pool.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn a_cancelled_acquire_leaves_neither_the_lock_nor_the_pool_wedged() {
    use agentplane::keyring::{ErasureCoordinator, UnderLock};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");

    let one = connect_retrying(&url).await;
    // **A pool of one, deliberately.** With a larger pool the second acquire
    // gets a *different* connection and the test passes whether or not the lock
    // session was detached — which it did, on the first version of this test.
    // One connection is what forces the next borrower to be handed the exact
    // connection the cancelled attempt let go of.
    let two = PostgresStore::connect_sized(&url, Some(1))
        .await
        .expect("connect");
    let a = one.erasure_coordinator();
    let b = two.erasure_coordinator();
    let scope = "acme/cancelled-acquire";

    let held = a
        .acquire(scope, UnderLock::for_test())
        .await
        .expect("first instance takes the lock");

    // The second instance blocks, and its future is dropped mid-flight.
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(750),
        b.acquire(scope, UnderLock::for_test()),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the second instance was granted a lock the first was holding"
    );

    a.release(held).await.expect("the first instance releases");

    // Nothing holds the scope now. If the abandoned request were still queued
    // server-side it would have been granted the lock the moment `a` released —
    // to a session with no lease, which nothing can release.
    let probe = connect_retrying(&url).await;
    assert!(
        !probe.erasure_probe(scope).await.expect("probe"),
        "the scope is held after the only lease was released — the cancelled \
         attempt was granted the lock it had abandoned"
    );

    // The whole point: `b` acquires again. Under a pooled lock session the
    // cancelled attempt would have returned a connection with an outstanding
    // `pg_advisory_lock`, and this call would hang on it — or the abandoned
    // request would be granted the lock the moment `a` released, handing it to
    // a session nobody can release.
    let after = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        b.acquire(scope, UnderLock::for_test()),
    )
    .await
    .expect(
        "the coordinator whose acquire was cancelled can no longer take the lock — \
         the cancelled attempt either poisoned its pool or is still queued for a \
         lock it will never release",
    )
    .expect("acquire");
    b.release(after).await.expect("release");
}

/// **A lease that is dropped instead of released frees the scope.**
///
/// The other half of cancellation, and the one an embedder meets by putting a
/// `timeout` around an `EncryptedMemoryStore` write: the acquire *succeeded*,
/// and then the future carrying the lease went away before `release` could run.
/// If the lock lives in a side table keyed by the lease, nothing removes it and
/// the scope is held by a lease that no longer exists — every later erasure of
/// that subject blocks forever, with no error anywhere.
///
/// The lease carries its own guard, so dropping it closes the session and
/// `PostgreSQL` frees the session's locks. Releasing is the tidy path, not the
/// correct one.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn a_dropped_lease_frees_the_scope() {
    use agentplane::keyring::{ErasureCoordinator, UnderLock};

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");

    let one = connect_retrying(&url).await;
    let probe = connect_retrying(&url).await;
    let a = one.erasure_coordinator();
    let scope = "acme/dropped-lease";

    {
        let held = a
            .acquire(scope, UnderLock::for_test())
            .await
            .expect("the lock is taken");
        assert!(
            probe.erasure_probe(scope).await.expect("probe"),
            "the scope should be held while the lease is alive, or the probe \
             proves nothing below"
        );
        drop(held);
    }

    // The session closes asynchronously, so the scope frees within a moment
    // rather than instantly. Polled rather than slept on, so a fast machine and
    // a slow one agree.
    let mut freed = false;
    for _ in 0..100 {
        if !probe.erasure_probe(scope).await.expect("probe") {
            freed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        freed,
        "the scope is still held five seconds after its only lease was dropped — \
         a cancelled erasure has stranded the subject, and nothing holds a lease \
         that could release it"
    );

    // And it can be taken again, which is what "stranded" would prevent.
    let again = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        a.acquire(scope, UnderLock::for_test()),
    )
    .await
    .expect("the scope is takeable again")
    .expect("acquire");
    a.release(again).await.expect("release");
}

/// **The sweep and backlog reads are served by an index, not by a sort.**
///
/// Two of them were not, and both fail the same way: correct answers at a cost
/// proportional to the whole tenant, on paths whose population a plane is
/// *expected* to accumulate. The redelivery pass reads the oldest waits every
/// tick, and the embedded backend walks an ordered index for it while this one
/// sorted every subscription the tenant had — the two backends agreeing on the
/// answer and disagreeing on the cost, which no conformance battery can see.
///
/// `EXPLAIN` rather than a stopwatch: a timing assertion on an empty test
/// database passes whatever the plan is, which is exactly the check that cannot
/// fail.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn the_sweep_reads_are_planned_as_index_scans() {
    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = connect_retrying(&url).await;

    for (what, sql, index) in [
        (
            "the redelivery sweep's oldest waits",
            "EXPLAIN SELECT run_id, effect_key, case_id, step, phase, event_kind, \
             namespace, value FROM subscriptions WHERE tenant = 'acme' \
             ORDER BY created_at ASC LIMIT 50",
            "subscriptions_waiting",
        ),
        (
            "the parked-registration backlog",
            "EXPLAIN SELECT task_id, config_id FROM push_delivery \
             WHERE tenant = 'acme' AND parked ORDER BY task_id, config_id LIMIT 50",
            "push_delivery_parked",
        ),
    ] {
        let plan = store.explain(sql).await.expect("explain");
        assert!(
            plan.contains(index),
            "{what} is not planned through {index}:\n{plan}"
        );
        assert!(
            !plan.contains("Seq Scan"),
            "{what} is planned as a sequential scan, so its cost is the whole \
             tenant rather than the page asked for:\n{plan}"
        );
    }
}

/// **The feed never serves a position an older transaction could still
/// commit behind.** Positions are taken in one order and committed in
/// another; a reader that passed a later commit while an earlier transaction
/// was open would skip that transaction's records forever. So while any
/// transaction older than an append is running, the feed holds before it.
#[tokio::test]
async fn the_feed_holds_behind_a_transaction_still_running() {
    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let store = Arc::new(connect_retrying(&url).await);

    // An older transaction, holding an xid and not yet committed.
    let (mut raw, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("a raw connection");
    tokio::spawn(connection);
    let older = raw.transaction().await.expect("begin");
    older
        .query_one("SELECT pg_current_xact_id()::text", &[])
        .await
        .expect("an xid for the older transaction");

    // A later append commits while it is open.
    let run = agentplane::core::RunId::generate();
    let lease = store
        .acquire(run, "feed", std::time::Duration::from_secs(60))
        .await
        .expect("lease");
    store
        .append(
            lease.epoch,
            vec![agentplane::journal::Append::new(
                run,
                agentplane::journal::RecordKind::Note {
                    text: "later".into(),
                },
            )],
        )
        .await
        .expect("append");

    let held = store.feed(None, 10).await.expect("feed");
    assert!(
        held.records.is_empty(),
        "the feed served a position while an older transaction could still commit \
         behind it: {} record(s)",
        held.records.len()
    );

    older.rollback().await.expect("end the older transaction");
    let served = store.feed(None, 10).await.expect("feed");
    assert_eq!(
        served.records.len(),
        1,
        "the record behind the horizon never arrived"
    );
}

#[tokio::test]
async fn postgres_keeps_the_agent_key_across_append_transactions() {
    use agentplane::core::{Digest, RunId, Signer};
    use agentplane::journal::{AgentIdentity, Append, Record, RecordKind};
    use agentplane::testkit::StubSigner;
    let Some(database) = start_postgres().await else {
        return;
    };
    let url = format!(
        "postgresql://postgres:postgres@127.0.0.1:{}/postgres",
        database.port
    );
    let digest = Digest::of(b"reviewed");
    let key = Arc::new(StubSigner::new("agent-a"));
    let store = connect_retrying(&url)
        .await
        .signing_by_agent(
            Arc::new(StubSigner::new("plane")),
            [(digest, key.clone() as Arc<dyn Signer>)].into(),
        )
        .unwrap();
    let run = RunId::generate();
    let lease = admitted_as(
        &store,
        run,
        "owner",
        Some(AgentIdentity {
            name: "a".into(),
            version: "1".into(),
            digest,
            publisher: None,
        }),
    )
    .await;
    store
        .append(
            lease.epoch,
            vec![Append::new(
                run,
                RecordKind::Note {
                    text: "later".into(),
                },
            )],
        )
        .await
        .unwrap();
    let records = store.read(run, 1).await.unwrap();
    assert_eq!(records.len(), 2);
    Record::verify_agent(&records, digest, "agent-a", key.as_ref()).unwrap();
}

/// **A declared conversation runs on the shared store**: three turns, each on
/// a plane of its own, and an idle end by whichever instance sweeps.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn postgres_holds_a_declared_conversation() {
    use agentplane::case::{CaseStore, EventStore, TimerStore};
    use agentplane::core::{Message, Tainted, TenantId};
    use agentplane::journal::{Ending, Floor};
    use agentplane::runtime::{Agent, RunStatus, RunTerms, Runtime};
    use serde_json::json;

    let Some(database) = start_postgres().await else {
        return;
    };
    let port = database.port;
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    let manifest = agentplane::manifest::Manifest::parse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: helper, version: "1.0.0" }
spec:
  identity: { role: A helper. }
  capabilities: { provides: [help] }
  model: { provider: fake, model: m }
  execution: { kind: completion }
  conversation: { idle_seconds: 60, max_messages: 5 }
  security: { max_sensitivity_egress: internal }
  budgets: {}
"#,
    )
    .unwrap();
    let fake = agentplane::testkit::FakeProvider::new();
    fake.will_say("One.").will_say("Two.").will_say("Three.");
    let tenant = TenantId::new("talk").unwrap();
    let instance = |owner: &'static str| {
        let (url, tenant, manifest) = (url.clone(), tenant.clone(), manifest.clone());
        let fake = Arc::clone(&fake) as Arc<dyn agentplane::model::ModelProvider>;
        async move {
            let store = Arc::new(connect_retrying(&url).await.for_tenant(tenant.clone()));
            Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
                .tenant(tenant)
                .owner(owner)
                .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
                .events(Arc::clone(&store) as Arc<dyn EventStore>)
                .timers(store as Arc<dyn TimerStore>)
                .provider("fake", fake)
                .agent(Agent::new(&manifest))
                .build()
        }
    };

    let run = instance("a")
        .await
        .start("help", Tainted::trusted(json!({ "text": "hi" })))
        .terms(RunTerms::default().admitted_by("ada").conversing("m-0"))
        .run()
        .await
        .unwrap()
        .run_id;
    let second = Message::new("ada", "1", "and?");
    for (owner, message) in [
        ("b", &second),
        ("c", &Message::new("ada", "2", "and then?")),
        ("d", &second),
    ] {
        let talk = instance(owner).await.say(run, message).await.unwrap();
        assert!(matches!(talk.floor, Floor::Person { .. }), "{talk:?}");
    }
    assert_eq!(
        fake.calls(),
        3,
        "a restart or a resend asked the model again"
    );

    let sweeper = instance("e").await;
    #[allow(clippy::disallowed_methods)]
    let later = time::OffsetDateTime::now_utc() + time::Duration::seconds(120);
    assert_eq!(sweeper.fire_timers(later).await.unwrap().fired, 1);
    let ended = sweeper.recorded_outcome(run).await.unwrap().unwrap();
    assert_eq!(ended.status, RunStatus::Succeeded);
    let talk = sweeper.conversation(run).await.unwrap().unwrap();
    assert_eq!(talk.floor, Floor::Closed(Ending::Idle));
    assert_eq!(talk.answer().unwrap()["text"], "Three.");
}
