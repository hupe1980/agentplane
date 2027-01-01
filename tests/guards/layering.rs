//! Architectural guards.
//!
//! These check properties that no amount of code review reliably catches,
//! because they are about what is *absent*.

use agentplane::core::Tainted;
use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn core_sources() -> Vec<(String, String)> {
    // `walk` recurses, so a future `src/core/<subdir>` cannot smuggle in an I/O
    // dependency the flat `read_dir` this replaced would never have looked at.
    walk("src/core")
        .into_iter()
        .map(|path| {
            let content = read(&path);
            (path, content)
        })
        .collect()
}

/// The grader-verdict binder cannot grade: it reaches no model, runtime,
/// policy, tool, peer, plan or task type, so a verdict is bytes it binds and
/// never something it could compute.
#[test]
fn the_grader_verdict_binder_imports_nothing_that_could_grade() {
    const FORBIDDEN: &[&str] = &[
        "crate::model",
        "crate::runtime",
        "crate::policy",
        "crate::tools",
        "crate::peers",
        "crate::plan",
        "core::task",
    ];
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/grader_verdict.rs");
    let src = std::fs::read_to_string(&path).expect("the binder's module");
    assert!(
        src.contains("pub fn bind") && src.contains("pub fn check"),
        "the binder's module holds no binder, so this guard is reading the wrong file"
    );
    for needle in FORBIDDEN {
        assert!(
            !src.contains(needle),
            "the grader-verdict binder references `{needle}` — a binder that can reach \
             a grader is the refused evaluation framework under another name"
        );
    }
}

/// `core` must stay free of I/O.
///
/// Keeping the type layer dependency-free is what lets the whole runtime be
/// swapped under a simulator, keeps the surface reviewable, and makes an
/// eventual crate split mechanical rather than archaeological. Lose it once and
/// no later refactor gets it back cheaply.
#[test]
fn core_has_no_io_dependencies() {
    const FORBIDDEN: &[&str] = &[
        "redb",
        "tokio::",
        "reqwest",
        "std::fs",
        "std::net",
        "std::process",
    ];

    let sources = core_sources();
    // The same shape-3 trap as above: an empty `src/core` would satisfy every
    // prohibition below by having nothing to prohibit.
    assert!(
        sources.len() > 10,
        "only {} core sources were found, so this guard is reading the wrong \
         directory rather than passing",
        sources.len()
    );

    for (name, src) in sources {
        // Strip the doc/comment lines: prose may legitimately mention a backend.
        let code: String = src
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !t.starts_with("//") && !t.starts_with("/*") && !t.starts_with('*')
            })
            .collect::<Vec<_>>()
            .join("\n");

        for needle in FORBIDDEN {
            assert!(
                !code.contains(needle),
                "{name} references `{needle}` — core must have no I/O"
            );
        }
    }
}

/// The determinism gate must stay armed.
///
/// If these lints are ever removed, ambient clock and RNG reads silently become
/// legal again and replay breaks in a way that presents as a mysterious runtime
/// bug months later.
///
/// **This is a text check, and the second half is clippy's.** An entry naming a
/// path that no longer exists would deny nothing while still satisfying every
/// assertion below — the exact shape of a guard that reads the wrong thing. It
/// is not a gap, and the reason is worth writing down so nobody builds
/// machinery for it: clippy reports `does not refer to a reachable function`
/// for an unresolvable `disallowed-methods` entry, and every lint recipe runs
/// under `-D warnings`, so a dead entry fails the build rather than going
/// quiet. Verified by pointing an entry at a method that does not exist.
///
/// The two halves answer different questions — *is the rule still written down*
/// and *does it still resolve* — and neither implies the other.
#[test]
fn the_determinism_lints_are_configured() {
    let cfg = read("clippy.toml");
    for m in [
        "SystemTime::now",
        "Instant::now",
        "OffsetDateTime::now_utc",
        "rand::random",
        "ulid::Ulid::generate",
    ] {
        assert!(cfg.contains(m), "clippy.toml no longer denies `{m}`");
    }
}

/// Canonical JSON depends on `serde_json` sorting object keys, which stops being
/// true the moment anything enables `preserve_order`.
///
/// Every hash in the system — record hashes, effect keys, chain links — would
/// start depending on insertion order, and replay would fail across processes
/// for no visible reason.
#[test]
fn every_hash_goes_through_the_canonical_writer() {
    let manifest = read("Cargo.toml");
    let feature_line = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("serde_json"))
        .expect("serde_json is declared");
    assert!(
        !feature_line.contains("preserve_order"),
        "this crate must not ask for preserve_order itself"
    );

    // What this guard used to check — that `indexmap` is absent from the
    // lockfile, proving nothing enabled `preserve_order` transitively — stopped
    // being the right question when the `cedar` feature landed. `cedar-policy`
    // enables it, cargo unifies features across the whole graph, and there is no
    // way to refuse on a dependency's behalf.
    //
    // The invariant was therefore moved out of the dependency graph and into
    // `core::canon`, which now sorts object keys itself. What remains checkable
    // here is the thing that would quietly undo that: hashing bytes produced by
    // `serde_json` directly instead of by the canonical writer. With
    // `preserve_order` on — which it now is — such a call takes insertion order
    // into a hash, and two runs performing the same effect derive different
    // keys. Exactly-once fails, and it fails silently.
    let mut scanned = 0usize;
    for file in walk("src") {
        if file.ends_with("canon.rs") {
            continue; // the canonical writer is allowed to serialize
        }
        let src = code_only(&read(&file));
        scanned += 1;
        {
            let call = "serde_json::to_vec";
            assert!(
                !src.contains(call),
                "{file} calls `{call}`. Bytes for hashing must come from \
                 `core::canon`, which sorts object keys — `serde_json` does not, \
                 because `preserve_order` is enabled transitively by cedar."
            );
        }
        // `RequestBuilder::json` is `serde_json::to_vec` on the wire: one
        // request, two byte strings, depending on the build. A JSON body goes
        // through `netguard::json_body`. Matched by its argument, so a
        // tracing subscriber's `.json()` is not mistaken for a body.
        for call in [".json(&", ".json(body"] {
            assert!(
                !src.contains(call),
                "{file} sets a request body with `{call}..)`. Send JSON through \
                 `netguard::json_body`, which writes canonical bytes: \
                 `RequestBuilder::json` keeps insertion order whenever \
                 `preserve_order` is enabled anywhere in the build."
            );
        }
    }

    // Shape 3: a checker that read nothing passes for the wrong reason. This
    // one walks a tree, and a tree that comes back empty — a moved directory, a
    // renamed extension — turns a crate-wide prohibition into a no-op that
    // still reports success.
    assert!(
        scanned > 20,
        "only {scanned} sources were scanned for non-canonical hashing, so this \
         guard is reading the wrong tree rather than passing"
    );
}

/// `unsafe` is forbidden, not merely discouraged.
#[test]
fn unsafe_code_is_forbidden() {
    assert!(
        read("Cargo.toml").contains("unsafe_code = \"forbid\""),
        "the crate must forbid unsafe code"
    );
}

/// Which test checks each spec invariant against the implementation:
/// `(spec, invariant, test)`.
const CLAIMS: &[(&str, &str, &str)] = &[
    // The tenant ceilings. Admission counts every slot row, stopped runs'
    // included; a refusal is explained by the refused tenant's own state.
    (
        "Quota",
        "AdmissionsWithinCeiling",
        "a_tenant_at_its_ceiling_is_refused",
    ),
    (
        "Quota",
        "TenantsIndependent",
        "one_tenants_ceiling_does_not_throttle_another",
    ),
    // A recovered pass is settled once, into the period its marker recorded.
    (
        "Quota",
        "PassSettledOnce",
        "a_failed_quota_settlement_is_recovered_exactly_once",
    ),
    (
        "Quota",
        "SpendInAdmittedPeriod",
        "a_failed_quota_settlement_is_recovered_exactly_once",
    ),
    // The reservation is what bounds the period, under concurrent admission.
    (
        "Quota",
        "PeriodSpendWithinCeiling",
        "concurrent_admissions_at_the_spend_ceiling_admit_only_what_fits",
    ),
    (
        "Quota",
        "CarriedHoldFollowsTheResume",
        "a_resume_across_a_period_boundary_follows_the_stated_rule",
    ),
    // The sliding rate window, keyed by run and first attempt, never refunded.
    (
        "RateWindow",
        "RateWithinWindow",
        "the_call_past_the_ceiling_is_refused_and_journaled",
    ),
    (
        "RateWindow",
        "RetrySpendsOnce",
        "a_retried_dispatch_reserves_once",
    ),
    (
        "RateWindow",
        "EveryDispatchCounted",
        "two_runs_making_the_same_call_each_count",
    ),
    (
        "RateWindow",
        "RowsNeverRefunded",
        "redb_satisfies_the_quota_store_contract",
    ),
    // The sink gate: judged on every live dispatch, a resume's tail included;
    // a recorded verdict is read back, never re-judged or re-sent.
    (
        "SinkGate",
        "NoSinkWithoutCoveringRelease",
        "the_egress_ceiling_holds_on_the_live_tail_of_a_resume",
    ),
    (
        "SinkGate",
        "ReplayReproducesRefusal",
        "a_refused_sink_strict_replays_to_the_same_refusal",
    ),
    (
        "SinkGate",
        "SentOnce",
        "a_destination_scoped_release_replays_to_the_same_verdicts",
    ),
    // The key lifecycle: an outage is not an erasure, rotation keeps every
    // version the floor admits, the first destruction stands, and a destroyed
    // scope hands out no key.
    (
        "KeyLifecycle",
        "OutageIsNotErasure",
        "a_key_ring_outage_is_not_reported_as_an_erasure",
    ),
    (
        "KeyLifecycle",
        "NamedVersionAdmitted",
        "rotation_adds_a_version_without_disturbing_sealed_bytes",
    ),
    (
        "KeyLifecycle",
        "ErasureIdempotent",
        "the_memory_key_ring_satisfies_the_key_ring_contract",
    ),
    (
        "KeyLifecycle",
        "NoWriteIntoErasedScope",
        "the_memory_key_ring_satisfies_the_key_ring_contract",
    ),
    // Delivery: each message journaled once, by the one wait that took it;
    // a sender filter and an addressee hold on every door; nothing lands
    // after a durable conclusion; a wake is recorded once.
    (
        "Delivery",
        "ConsumedExactlyOnce",
        "redb_satisfies_the_case_layer_contracts",
    ),
    (
        "Delivery",
        "OneMessagePerWait",
        "redb_satisfies_the_case_layer_contracts",
    ),
    (
        "Delivery",
        "DurableBeforeMatch",
        "an_event_arriving_before_the_wait_is_not_lost",
    ),
    (
        "Delivery",
        "CollidingIdsAreDistinct",
        "two_producers_sharing_an_id_are_not_one_event",
    ),
    (
        "Delivery",
        "SenderFilterHolds",
        "redb_satisfies_the_case_layer_contracts",
    ),
    (
        "Delivery",
        "TargetedReachesOnlyItsRun",
        "redb_satisfies_the_case_layer_contracts",
    ),
    (
        "Delivery",
        "NoAnswerAfterConclusion",
        "a_message_for_a_concluded_run_goes_to_the_live_waiter_behind_it",
    ),
    (
        "Delivery",
        "NoWakeAfterConclusion",
        "a_timer_for_a_concluded_run_finishes_it_rather_than_waking_it",
    ),
    (
        "Delivery",
        "OneWakePerTimer",
        "a_refired_timer_does_not_duplicate_the_recorded_wake",
    ),
    // A task's answer: one decision, never after the conclusion, a withdrawn
    // task stays withdrawn, and a decider is told the truth.
    (
        "TaskDelivery",
        "OneDecisionPerTask",
        "a_resubmitted_decision_is_not_a_second_answer",
    ),
    (
        "TaskDelivery",
        "NoDecisionReachesAConcludedRun",
        "a_decision_that_lost_to_the_runs_conclusion_is_refused",
    ),
    (
        "TaskDelivery",
        "NoLateApproval",
        "a_late_approval_is_refused_before_a_sweep",
    ),
    (
        "TaskDelivery",
        "WithdrawnStaysWithdrawn",
        "a_cancelled_runs_open_task_is_withdrawn",
    ),
    (
        "TaskDelivery",
        "DeciderToldTheTruth",
        "a_decision_that_lost_to_the_runs_conclusion_is_refused",
    ),
    // The lazy marker: a pass that writes nothing leaves nothing to settle.
    (
        "Quota",
        "NoMarkerNoSettlement",
        "a_no_op_resume_under_a_quota_repeats_no_conclusion",
    ),
    // A witness settles what a single witness can settle, and the test is the
    // refusal itself: a history that does not extend what it recorded is not
    // cosigned, so nothing it vouched for contradicts anything else it
    // vouched for.
    (
        "Equivocation",
        "NoWitnessVouchesForTwoHistories",
        "a_forked_history_is_refused",
    ),
    // The reader's half, and the one the model exists for: a fork between two
    // witnesses is seen only by an audit held to each of their answers.
    (
        "Equivocation",
        "EveryForkIsSeen",
        "a_fork_is_caught_by_the_shorter_anchor_the_highest_would_have_hidden",
    ),
    // The other direction, which is what keeps the alarm worth believing: two
    // witnesses that merely observed at different times are not a finding.
    (
        "Equivocation",
        "NoFalseAlarm",
        "a_split_view_is_equal_sizes_with_unequal_roots_and_nothing_else",
    ),
    (
        "EffectGroup",
        "DeferredOnlyPastTheFrontier",
        "a_deferred_member_runs_last_and_only_on_commit",
    ),
    (
        "EffectGroup",
        "NoSilentCommit",
        "a_group_left_open_is_reversed_rather_than_committed",
    ),
    (
        "EffectGroup",
        "ReversalFollowsLanding",
        "a_deferred_member_runs_last_and_only_on_commit",
    ),
    (
        "EffectGroup",
        "ReversalIsBackwards",
        "reversals_run_in_the_opposite_order_to_the_members",
    ),
    (
        "EffectGroup",
        "ReversedAtMostOnce",
        "a_reversal_is_journaled_and_is_not_repeated_on_replay",
    ),
    (
        "EffectGroup",
        "NoUnwindUnderDoubt",
        "a_group_in_doubt_is_quarantined_rather_than_reversed",
    ),
    (
        "EffectGroup",
        "NoUnwindPastAnExternalisedDeferred",
        "a_gated_member_that_fails_after_another_landed_does_not_unwind",
    ),
    (
        "EffectGroup",
        "TransactionPrecedesTheGate",
        "an_atomic_member_commits_with_the_journal",
    ),
    (
        "EffectGroup",
        "AbortIsComplete",
        "an_aborted_group_never_runs_its_deferred_member",
    ),
    (
        "EffectGroup",
        "CommitIsComplete",
        "a_deferred_member_runs_last_and_only_on_commit",
    ),
    (
        "Delegation",
        "ScopeNeverWidens",
        "a_delegate_cannot_widen_its_delegator_s_authority",
    ),
    (
        "Delegation",
        "NoLinkExceedsTheOwner",
        "a_chain_narrows_at_every_hop",
    ),
    (
        "Delegation",
        "DepthIsBounded",
        "a_chain_may_not_run_deeper_than_the_cap",
    ),
    (
        "Delegation",
        "RehydratedChainsAreWellFormed",
        "a_rehydrated_chain_is_rechecked_for_widening",
    ),
    (
        "Authorization",
        "NothingForbiddenIsPerformed",
        "a_denied_effect_is_refused_before_it_is_performed",
    ),
    (
        "Authorization",
        "ReplayNeverConsultsPolicy",
        "strict_replay_never_asks_the_policy_engine",
    ),
    (
        "Authorization",
        "DenialIsDurable",
        "a_denial_is_journaled_like_a_budget_refusal",
    ),
    (
        "Authorization",
        "ReplayPerformsNothing",
        "a_recorded_denial_replays_even_if_the_policy_would_now_permit",
    ),
    (
        "Authorization",
        "NoRedundantPermitRecords",
        "a_permit_writes_no_record_of_its_own",
    ),
    (
        "EffectProtocol",
        "ExactlyOnce",
        "replay_does_not_re_perform_effects",
    ),
    (
        "EffectProtocol",
        "DurableIntentPrecedesAction",
        "an_orphaned_mutating_effect_is_quarantined_not_retried",
    ),
    (
        "EffectProtocol",
        "NoOutcomeWithoutAnnouncement",
        "the_store_refuses_a_duplicate_effect_start",
    ),
    (
        "EffectProtocol",
        "SuccessMeansComplete",
        "a_failing_skill_does_not_succeed",
    ),
    (
        "RetrySafety",
        "ExactlyOnce",
        "a_timeout_on_a_mutating_effect_is_never_retried",
    ),
    (
        "RetrySafety",
        "DurableIntentPrecedesAction",
        "every_attempt_is_journaled_with_its_number_and_disposition",
    ),
    (
        "RetrySafety",
        "SuccessMeansComplete",
        "attempts_are_exhausted_and_the_error_says_so",
    ),
    (
        "RetrySafety",
        "NoSuccessOnUnresolvedDoubt",
        "raising_max_attempts_does_not_make_an_in_doubt_call_retryable",
    ),
    (
        "RetrySafety",
        "NoQuarantineWithoutAsking",
        "a_probe_that_finds_it_never_landed_permits_a_retry",
    ),
    (
        "Saga",
        "CompensationFollowsCompletion",
        "a_failing_step_unwinds_the_completed_ones_in_reverse",
    ),
    (
        "Saga",
        "UnwindIsReverse",
        "a_failing_step_unwinds_the_completed_ones_in_reverse",
    ),
    (
        "Saga",
        "CompensatedAtMostOnce",
        "replay_reproduces_an_unwind_without_repeating_it",
    ),
    ("Saga", "PivotHolds", "a_pivot_stops_the_unwind"),
    (
        "Saga",
        "NoUnwindUnderDoubt",
        "a_quarantined_run_is_never_unwound",
    ),
    (
        "Saga",
        "UndeclaredIsNeverUndone",
        "an_undeclared_step_that_changed_something_escalates",
    ),
    (
        "Saga",
        "UnwindIsComplete",
        "a_succeeding_sibling_is_compensated_when_its_neighbour_fails",
    ),
    (
        "Fencing",
        "EpochsNeverRegress",
        "a_fenced_writer_cannot_append",
    ),
    (
        "Fencing",
        "SingleCurrentOwner",
        "a_live_lease_blocks_takeover_and_says_so_precisely",
    ),
    (
        "Fencing",
        "NoWriteAboveCurrentEpoch",
        "a_fenced_writer_cannot_append",
    ),
    (
        "Fencing",
        "RenewalPreservesOwnership",
        "a_live_lease_blocks_takeover_and_says_so_precisely",
    ),
];

/// `TypeOK` is a well-formedness check on the model itself, not a claim about
/// the runtime, so it is deliberately unmapped.
const NOT_A_BEHAVIOURAL_CLAIM: &[&str] = &["TypeOK"];

/// Every liveness property a spec checks has a mutant that makes TLC refute it.
///
/// A `<>` or `~>` property TLC never saw fail may hold for a reason nobody
/// stated: a model that can only reach the goal, or constants that make every
/// behaviour finite. A *property* row in `tla/mutations.py` takes the stated
/// fairness away and shows the claim needs it. This holds the rule both ways —
/// a liveness claim with no row, and a row naming no liveness claim — over
/// specs and rows discovered from the tree, so a new spec cannot skip it.
#[test]
fn every_liveness_property_owes_a_property_mutant() {
    let listed = std::process::Command::new("python3")
        .args(["tla/mutations.py", "--list"])
        .output()
        .expect("python3 runs tla/mutations.py");
    assert!(listed.status.success(), "tla/mutations.py --list failed");
    let rows: Vec<(String, String)> = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            (cols.get(4) == Some(&"property")).then(|| (cols[1].to_owned(), cols[2].to_owned()))
        })
        .collect();

    let mut liveness = Vec::new();
    let mut safety = 0;
    let mut faults = Vec::new();
    for cfg in walk_ext("tla", "cfg") {
        let spec = cfg
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .trim_end_matches(".cfg");
        let config = read(&cfg);
        let Some((_, after)) = config.split_once("PROPERT") else {
            continue;
        };
        // `PROPERTY Name` on one line, or a `PROPERTIES` block below it.
        let (head, block) = after.split_once('\n').unwrap_or((after, ""));
        let names: Vec<&str> = head
            .split_whitespace()
            .skip(1)
            .chain(
                block
                    .lines()
                    .map(str::trim)
                    .take_while(|l| !l.is_empty() && !l.chars().all(|c| c.is_ascii_uppercase()))
                    .filter(|l| !l.starts_with('\\')),
            )
            .collect();
        let source = read(&format!("tla/{spec}.tla"));
        for name in names {
            let Some((_, rest)) = source.split_once(&format!("\n{name} ==")) else {
                faults.push(format!(
                    "tla/{spec}.tla checks `{name}` and does not define it"
                ));
                continue;
            };
            let body = rest.split("\n\n").next().unwrap_or_default();
            if body.contains("<>") || body.contains("~>") {
                liveness.push((spec.to_owned(), name.to_owned()));
            } else if body.trim_start().starts_with("[][") {
                safety += 1;
            } else {
                faults.push(format!(
                    "tla/{spec}.tla: `{name}` is neither `<>`/`~>` nor `[][..]_vars` in its own \
                     definition — write the temporal operator there, so this guard can tell \
                     which rule it owes"
                ));
            }
        }
    }
    for (spec, name) in &liveness {
        if !rows.iter().any(|(s, p)| s == spec && p == name) {
            faults.push(format!(
                "tla/{spec}.tla claims `{name}` and no property mutant in tla/mutations.py \
                 takes its fairness away — TLC has never shown the claim needs it"
            ));
        }
    }
    for (spec, name) in &rows {
        if !liveness.iter().any(|(s, p)| s == spec && p == name) {
            faults.push(format!(
                "tla/mutations.py has a property mutant for `{spec}`/`{name}`, which that \
                 spec's .cfg does not check as a liveness property"
            ));
        }
    }
    assert!(
        !liveness.is_empty() && safety > 0 && !rows.is_empty(),
        "the guard found nothing to check — it is reading the wrong files"
    );
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}

/// Every behavioural invariant in the TLA+ specs must have a test checking the
/// same property against the code.
///
/// The specs check the design and the tests check the implementation, and
/// nothing otherwise notices when the two drift apart. The dangerous direction
/// is a spec gaining an invariant that the Rust side never checks: the model
/// then verifies a protocol the runtime does not implement, and the green TLA+
/// job reads as assurance about code it says nothing about.
///
/// Checked in both directions — a renamed invariant or a renamed test fails
/// here rather than silently unhooking a layer of the assurance ladder.
#[test]
fn every_spec_invariant_is_claimed_by_a_test() {
    // Every test file, not a hand-listed subset. A list has to be remembered,
    // and the moment it is not, a spec invariant can be "claimed" by a test in
    // a file the guard never reads — or a new harness drops out of scope
    // unnoticed. Same failure shape as the ambient-clock escape count.
    let tests: String = walk("tests").iter().map(|f| read(f)).collect();

    for (spec, invariant, test) in CLAIMS {
        let source = read(&format!("tla/{spec}.tla"));
        assert!(
            source.contains(&format!("\n{invariant} ==")),
            "tla/{spec}.tla no longer defines `{invariant}` — the spec was \
             renamed out from under this mapping, so the model and the code are \
             no longer known to be checking the same thing"
        );
        assert!(
            tests.contains(&format!("fn {test}(")),
            "`{test}` is gone, so nothing checks `{invariant}` against the code"
        );
    }

    // The direction that actually matters: a spec conjunct with no counterpart.
    // Discovered, not listed: a spec added without an entry here would verify
    // invariants that nothing checks against the code, which is exactly the
    // direction this guard exists to catch.
    let specs: Vec<String> = walk_ext("tla", "tla")
        .into_iter()
        .map(|f| {
            f.rsplit('/')
                .next()
                .unwrap_or_default()
                .trim_end_matches(".tla")
                .to_owned()
        })
        .collect();
    assert!(
        specs.len() >= 5,
        "only {} specs were discovered — this guard is reading the wrong path",
        specs.len()
    );
    for spec in &specs {
        let source = read(&format!("tla/{spec}.tla"));
        let safety = source
            .split_once("\nSafety ==")
            .expect("every spec states a top-level Safety conjunction")
            .1;
        for line in safety.lines().skip(1) {
            let Some(conjunct) = line.trim().strip_prefix("/\\ ") else {
                break; // end of the conjunction
            };
            let conjunct = conjunct.trim();
            if NOT_A_BEHAVIOURAL_CLAIM.contains(&conjunct) {
                continue;
            }
            assert!(
                CLAIMS.iter().any(|(s, i, _)| *s == spec && *i == conjunct),
                "tla/{spec}.tla verifies `{conjunct}`, but no test checks it \
                 against the implementation. Either map it to a test above, or \
                 the model is proving something the runtime does not do."
            );
        }
    }
}

/// Every name in the telemetry vocabulary is used by something.
///
/// The sibling below checks the **events**. This checks the rest, because the
/// same argument covers them and nothing did: a span attribute nobody records
/// is a column that is always blank, and an operator reads blank as *this run
/// had no model* rather than *nothing reports it*. Seven were in that state —
/// the whole `GenAI` request and usage set, plus the agent name — while the
/// module doc said "these constants are the contract".
///
/// One exemption, by name and with its reason: `LOUD_EVENTS` is a *list* of the
/// other names, published so a deployment can wire its alerts from it — so it
/// is read rather than emitted, by the operations page and by two guards. The
/// exemption asserts that reading still happens, so a stale entry cannot
/// license a dead constant.
#[test]
fn every_telemetry_name_is_used_by_something() {
    let vocab = read("src/runtime/telemetry.rs");
    let src: String = walk("src")
        .iter()
        .filter(|p| !p.ends_with("telemetry.rs"))
        .map(|p| read(p))
        .collect::<Vec<_>>()
        .join("\n");

    // `pub const fn` is a function, not a name in the vocabulary.
    let names: Vec<&str> = vocab
        .lines()
        .filter_map(|l| l.strip_prefix("pub const "))
        .filter(|l| !l.starts_with("fn "))
        .filter_map(|l| l.split(':').next())
        .collect();
    assert!(
        names.len() > 30,
        "only {} telemetry constants were found — the vocabulary moved and \
         this guard is now inert",
        names.len()
    );

    let dead: Vec<&&str> = names
        .iter()
        .filter(|n| **n != "LOUD_EVENTS")
        .filter(|n| !src.contains(&format!("telemetry::{n}")))
        .collect();
    assert!(
        dead.is_empty(),
        "these telemetry names are declared and nothing uses them, so the \
         panel they describe is permanently blank: {dead:?}"
    );

    assert!(
        read("site/content/docs/operations.md").contains("telemetry::LOUD_EVENTS"),
        "`LOUD_EVENTS` is exempt because it is published for a deployment to \
         wire alerts from, and the page that publishes it no longer names it — \
         the exemption is now licensing a dead constant"
    );
}

/// An erased effect answers every question a typed one does.
///
/// `Box<dyn AnyEffect>` implements `Effect`, and the module doc promises it
/// "travels the **same** dispatch path as any other effect". Nothing made that
/// true. Every `Effect` method has a default, so a method added to the trait and
/// not forwarded through the erasure compiles, runs, and silently answers the
/// *default* for every boxed effect — which for the `GenAI` seams meant a
/// completion dispatched as a group member would open a span naming no model, no
/// provider and no cost, while the identical typed call named all three.
///
/// The same hole left the two `AnyEffect` methods with no caller anywhere: the
/// forwarding that would have called them was the thing that was missing.
///
/// Three lists have to agree, and the guard reads all three out of the source:
/// the `Effect` trait's methods, the `AnyEffect` trait's, and the forwarding
/// impl's. A method may be renamed across the erasure — `spend` is
/// `spend_erased` there, because the output arrives as a `Value` — so the
/// pairing allows that one suffix and nothing else.
#[test]
fn an_erased_effect_forwards_every_seam() {
    let src = read("src/core/effect.rs");

    let block = |start: &str| -> String {
        let from = src
            .find(start)
            .unwrap_or_else(|| panic!("`{start}` not found — this guard reads the wrong shape"));
        let open = src[from..].find('{').expect("a block") + from;
        let mut depth = 0usize;
        for (i, c) in src[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return src[open..open + i].to_owned();
                    }
                }
                _ => {}
            }
        }
        panic!("`{start}` is not terminated");
    };
    let methods = |b: &str| -> Vec<String> {
        b.lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix("fn ")
                    .or_else(|| l.trim().strip_prefix("async fn "))
            })
            .filter_map(|l| l.split('(').next())
            .filter_map(|l| l.split('<').next())
            .map(str::to_owned)
            .collect()
    };

    let declared = methods(&block("pub trait Effect:"));
    let erased = methods(&block("pub trait AnyEffect:"));
    let forwarded = methods(&block("impl Effect for Box<dyn AnyEffect"));
    assert!(
        declared.len() >= 15,
        "only {} `Effect` methods were found, so this guard is reading the wrong \
         shape rather than passing",
        declared.len()
    );

    // `attach` is the one method the erasure renames for a reason other than the
    // output type: it takes `&mut self`, which a trait object cannot offer
    // through the blanket impl under the same name.
    let answers = |name: &str, list: &[String]| {
        list.iter()
            .any(|m| m == name || m == &format!("{name}_erased"))
    };
    let unerased: Vec<&String> = declared.iter().filter(|m| !answers(m, &erased)).collect();
    assert!(
        unerased.is_empty(),
        "`AnyEffect` cannot answer these `Effect` methods, so an erased effect \
         falls back to their defaults: {unerased:?}"
    );
    let undelivered: Vec<&String> = declared.iter().filter(|m| !forwarded.contains(m)).collect();
    assert!(
        undelivered.is_empty(),
        "`impl Effect for Box<dyn AnyEffect>` does not forward these, so a boxed \
         effect answers the trait's default instead of its own: {undelivered:?}"
    );
}

/// Every event constant is in the list a deployment wires its alerts from.
///
/// The sibling below checks that everything `LOUD_EVENTS` names is emitted. This
/// is the other direction, and it is the one that was open: `LOUD_EVENTS` is
/// hand-written, so an event added to the vocabulary and emitted by the runtime
/// simply is not in it, and nothing notices. `agentplane.run.failed` was in that
/// state — the event added *because* an operator had no way to learn why a run
/// failed, missing from the published list and from the operations page's table
/// headed *every*, so the delivery it exists for routed around it.
///
/// Read out of the section the events live in rather than by name, so a new one
/// is in scope the moment it is declared.
#[test]
fn every_event_in_the_vocabulary_is_published_for_alerting() {
    let vocab = read("src/runtime/telemetry.rs");
    let events = vocab
        .split("// ── Events")
        .nth(1)
        .expect("telemetry declares an events section");
    let declared: Vec<&str> = events
        .lines()
        .filter_map(|l| l.strip_prefix("pub const "))
        // `pub const fn` is a function, not a name in the vocabulary.
        .filter(|l| !l.starts_with("fn "))
        .filter_map(|l| l.split(':').next())
        .filter(|n| *n != "LOUD_EVENTS")
        .collect();
    assert!(
        declared.len() >= 15,
        "only {} events were found in the events section, so this guard is \
         reading the wrong shape rather than passing",
        declared.len()
    );

    let list = events
        .split("pub const LOUD_EVENTS")
        .nth(1)
        .expect("telemetry declares LOUD_EVENTS")
        .split("];")
        .next()
        .expect("LOUD_EVENTS is terminated");
    let missing: Vec<&&str> = declared
        .iter()
        .filter(|n| !list.contains(&format!("    {n},")))
        .collect();
    assert!(
        missing.is_empty(),
        "these events are declared and emitted and are not in `LOUD_EVENTS`, so \
         a deployment wiring its alerts from that list is not watching them: \
         {missing:?}"
    );
}

/// Every promised event is emitted as a `target`, not as a field.
///
/// The module doc states the rule — an event's semantic identity lives in its
/// `target`, which is the whole reason events are targeted rather than named —
/// and the operations page publishes the table as *every failure has its own
/// event target*. One did not: `agentplane.witness.integrity` was emitted as an
/// `event = ...` field, so a subscriber filtering by target, which is what the
/// page tells an operator to do, saw nothing.
///
/// It matters most for that one. A witness refusing this plane's checkpoint is
/// the single event whose audience is not the operator running the plane, and it
/// is the one they have an interest in nobody hearing.
#[test]
fn every_promised_event_is_emitted_on_its_own_target() {
    let src: String = walk("src").iter().map(|f| read(f)).collect();
    let vocab = read("src/runtime/telemetry.rs");
    for name in agentplane::runtime::telemetry::LOUD_EVENTS {
        let decl = vocab
            .lines()
            .find(|l| l.contains(&format!("= \"{name}\";")))
            .unwrap_or_else(|| panic!("`{name}` has no `pub const` in telemetry.rs"));
        let ident = decl
            .split_whitespace()
            .nth(2)
            .and_then(|t| t.strip_suffix(':'))
            .unwrap_or_else(|| panic!("cannot read the constant name from: {decl}"));
        assert!(
            src.contains(&format!("target: crate::runtime::telemetry::{ident}"))
                || src.contains(&format!("target: super::telemetry::{ident}"))
                || src.contains(&format!("target: telemetry::{ident}")),
            "`{name}` is promised for alerting and nothing emits it as a \
             `target:` — a subscriber filtering by target, which is what the \
             operations page tells an operator to do, does not receive it"
        );
    }
}

/// Every event P7 promises must actually be emitted by something.
///
/// A telemetry constant nobody emits is the dashboard equivalent of a dead API:
/// the panel exists and is always empty, and an operator reads that as "this
/// never happens" rather than "nothing reports it". The runtime's whole claim is
/// that silent failure is made loud, so an unemitted event is not a cosmetic
/// gap.
///
/// Checked against the source rather than by running: several of these fire only
/// on failures that are awkward to provoke together, and a guard that is easy to
/// keep passing is a guard that stays.
#[test]
fn every_promised_telemetry_event_is_emitted() {
    let src: String = ["ctx.rs", "executor.rs", "sweeper.rs"]
        .iter()
        .map(|f| read(&format!("src/runtime/{f}")))
        .collect();

    // Map each event's value back to the constant that declares it, rather than
    // guessing the identifier from the string — the two need not correspond, and
    // a guard that assumes they do fails for the wrong reason.
    let vocab = read("src/runtime/telemetry.rs");
    for name in agentplane::runtime::telemetry::LOUD_EVENTS {
        let decl = vocab
            .lines()
            .find(|l| l.contains(&format!("= \"{name}\";")))
            .unwrap_or_else(|| panic!("`{name}` has no `pub const` in telemetry.rs"));
        let ident = decl
            .split_whitespace()
            .nth(2)
            .and_then(|t| t.strip_suffix(':'))
            .unwrap_or_else(|| panic!("cannot read the constant name from: {decl}"));

        assert!(
            src.contains(&format!("telemetry::{ident}")),
            "`{name}` is promised in `telemetry::LOUD_EVENTS` but nothing emits \
             `telemetry::{ident}` — the panel would always be empty"
        );
    }
}

/// The determinism gate must not have been loosened for telemetry.
///
/// Instrumentation is observation, not state: a span may not read a clock, mint
/// an id, or otherwise reach for the ambient world the deterministic zone is
/// forbidden. If adding tracing had required an `#[allow]`, that would be the
/// signal that a span was doing more than observing.
#[test]
fn telemetry_did_not_loosen_the_determinism_gate() {
    // Three, and each is named here so a fourth has to argue for itself:
    //
    //   effects.rs  — the `Clock` effect, whose whole job is to read the clock
    //                 and journal the result.
    //   executor.rs — `now_for_admission`, for the case row's `opened_at` stamp
    //                 and a rate reservation's instant, neither of which
    //                 enters the journal.
    //   ctx.rs      — `subscription_clock`, store metadata like a lease.
    //   ctx.rs      — `stopwatch`, an effect's elapsed time, written on its
    //                 outcome record and read by nothing a run decides.
    //
    // Instrumentation must observe, not reach: a span may not read a clock or
    // mint an id. A span that needed an escape of its own would be doing more
    // than watching.
    const KNOWN_ESCAPES: usize = 4;

    // Every file in `runtime/`, not a hand-listed subset. A fixed list is a
    // guard that stops guarding the moment someone adds a module — which is
    // exactly when a new escape would arrive, since a new module is where new
    // work goes. `metrics.rs` was added under this rule and needed none.
    let runtime: String = walk("src/runtime").iter().map(|f| read(f)).collect();
    let allows = runtime.matches("allow(clippy::disallowed_methods)").count();
    assert_eq!(
        allows, KNOWN_ESCAPES,
        "the runtime has {allows} ambient-clock escapes, not {KNOWN_ESCAPES} — \
         each one needs naming above before it is allowed to exist"
    );
}

/// Spans must be attached to futures, never entered around them.
///
/// `Span::enter` returns a guard bound to the *thread*. Held across an `.await`
/// it stays entered while the future is suspended, so whatever the executor runs
/// next is attributed to it. With sequential dispatch that is invisible — only
/// one step is ever in flight. With concurrent siblings it silently reparents
/// their work, and it did: a step span came out nested under another step's.
///
/// `Instrument` binds the span to the future instead, which is the only form
/// that survives a suspension. This bans the guard outright in async code rather
/// than trusting review to spot the difference.
#[test]
fn spans_are_instrumented_onto_futures_not_entered() {
    // The whole of `src/runtime`, like the sibling clock guard — a fixed file
    // list is exactly the shape that lets a `.enter()` land in `declarative.rs`,
    // `group.rs` or `batch.rs` (all async runtime code) unnoticed.
    let files = walk("src/runtime");
    assert!(
        files.len() >= 8,
        "expected to scan the runtime module; found {} files",
        files.len()
    );
    for file in files {
        let src = read(&file);
        assert!(
            !src.contains(".enter()"),
            "{file} enters a span guard. In async code that guard outlives the \
             await and captures unrelated work — use `.instrument(span)` so the \
             span belongs to the future"
        );
    }
}

/// No public enum variant may exist that nothing constructs.
///
/// This runtime has produced the same bug five times: a variant, a recovery
/// mode, an error, a record kind declared and never built. Each read as a
/// capability the system had, and each was a promise to the caller that nothing
/// kept — `Recovery::Reconcile` escalated instead of probing,
/// `RuntimeError::CompensationFailed` was never constructed, `RecordKind::
/// RunConcluded` was never written. An API that reads as though a capability exists
/// is worse than one that admits it does not, because callers plan around it.
///
/// So the sweep runs on every build instead of when somebody remembers.
///
/// Two exemptions, both principled:
///
/// * `#[from]` variants are constructed implicitly by `?`.
/// * A variant meant for *library users* to construct counts if a **test**
///   constructs it. That is the point: user-facing API earns its place by being
///   exercised, not by being declared.
#[test]
fn no_public_enum_variant_is_dead() {
    let sources: Vec<(String, String)> = walk("src")
        .into_iter()
        .map(|p| (p.clone(), read(&p)))
        .collect();
    // Comments are stripped first, and that is not tidiness. This guard's own
    // doc comment names `RuntimeError::CompensationFailed` as an example of the
    // bug — which made the guard blind to exactly that variant when it was
    // reintroduced. Prose about a variant is not a use of it.
    let everything: String = sources
        .iter()
        .map(|(_, s)| s.clone())
        .chain(walk("tests").into_iter().map(|p| read(&p)))
        .map(|s| code_only(&s))
        .collect::<Vec<_>>()
        .join("\n");

    // Match arms are stripped too, and for the same reason comments are:
    // *destructuring* a variant is not *constructing* one. A variant that only
    // ever appears on the left of a `=>` is reachable from nowhere — the code
    // that mentions it is the code refusing it — which is precisely the dead
    // declaration this guard exists to find. It hid `Outcome::Delegate`, a
    // public variant whose only mention was the arm that turned it into a
    // failure, so no caller could ever use it successfully.
    let constructed = strip_match_patterns(&everything);

    let mut dead = Vec::new();
    for (path, text) in &sources {
        for (name, body) in enums(text) {
            for variant in variants(&body) {
                let v = &variant.name;
                let referenced = constructed.contains(&format!("{name}::{v}"))
                    || constructed.contains(&format!("Self::{v}"));
                if !variant.from && !referenced {
                    dead.push(format!("{path}: {name}::{v}"));
                }
            }
        }
    }

    assert!(
        dead.is_empty(),
        "these variants are declared and never constructed — delete them, or \
         exercise them from a test if they are for callers:\n  {}",
        dead.join("\n  ")
    );
}

/// **Every A2A extension this project publishes is one of a family.**
///
/// An extension URI is a *published identifier*: a peer negotiates on it, may
/// fetch it, and reads it before any prose this project writes. Four of the
/// five already shared a shape — `…/agentplane/a2a/ext/<name>/v1` — and the
/// fifth did not, which is how it also came to be named after the one member
/// the block deliberately does not carry. A name that is odd one out is a name
/// nobody compared against its siblings.
///
/// The shape is the check rather than a list of the URIs, because a list is a
/// second copy of the constants and the next one gets added to the constants
/// only.
#[test]
fn every_a2a_extension_uri_is_one_of_the_family() {
    const PREFIX: &str = "https://hupe1980.github.io/agentplane/a2a/";
    let src: String = walk("src").iter().map(|f| read(f)).collect();

    let mut checked = 0;
    for tail in src.split(PREFIX).skip(1) {
        let uri: String = tail.chars().take_while(|c| *c != '"').collect();
        checked += 1;
        let mut parts = uri.split('/');
        let (ext, name, version) = (parts.next(), parts.next(), parts.next());
        assert_eq!(
            ext,
            Some("ext"),
            "`{PREFIX}{uri}` is missing the `ext/` segment its four siblings carry"
        );
        let name = name.unwrap_or_default();
        assert!(
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "`{PREFIX}{uri}` does not name itself in kebab-case"
        );
        let version = version.unwrap_or_default();
        assert!(
            version
                .strip_prefix('v')
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())),
            "`{PREFIX}{uri}` does not end in a version a peer can negotiate on"
        );
        assert_eq!(parts.next(), None, "`{PREFIX}{uri}` has a segment too many");
    }
    assert!(
        checked >= 5,
        "only {checked} extension URIs were read — this guard has been blinded \
         by a spelling change and is now inert"
    );
}

/// **A public struct nobody names is a capability that does not exist.**
///
/// The sibling of [`no_public_enum_variant_is_dead`], and it was missing: the
/// variant sweep covers what a public enum promises and nothing covered what a
/// public *type* does. `core::AgentRef` sat in the crate's own prelude with a
/// doc saying *a run records the digest it executed under* — which is true, and
/// is `journal::AgentIdentity` doing it. Nothing constructed `AgentRef`, nothing
/// read it, and an embedder reaching for the obvious name in the prelude found
/// the one that leads nowhere.
///
/// The rule is the variant guard's: a type earns its place by being exercised,
/// not by being declared, and a **test** counts. Re-exports do not — naming a
/// type in a `pub use` is how it reaches a caller, not evidence that one came.
///
/// **`dead_code` cannot do this, and the re-export is why.** A type nobody
/// builds inside a private module is a compiler warning; the same type carried
/// out through a `pub use` becomes reachable public API, and the lint goes
/// quiet. So the export that makes a dead type *visible to everybody* is
/// exactly what stops the compiler mentioning it.
#[test]
fn no_public_struct_is_dead() {
    let sources: Vec<(String, String)> = walk("src")
        .into_iter()
        .map(|p| (p.clone(), read(&p)))
        .collect();
    let everything: String = sources
        .iter()
        .map(|(_, s)| s.clone())
        .chain(walk("tests").into_iter().map(|p| read(&p)))
        .chain(walk("examples").into_iter().map(|p| read(&p)))
        .map(|s| code_only(&s))
        .collect::<Vec<_>>()
        .join("\n");

    let mut dead = Vec::new();
    for (path, text) in &sources {
        for line in code_only(text).lines() {
            let Some(rest) = line.trim_start().strip_prefix("pub struct ") else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                continue;
            }
            // The declaration itself, and any `pub use` carrying it, are not
            // uses. Everything else is: a constructor, a field type, a
            // signature, a test.
            let mentions = everything.matches(&name).count();
            let reexports = everything
                .lines()
                .filter(|l| l.trim_start().starts_with("pub use") && l.contains(&name))
                .count();
            if mentions.saturating_sub(1 + reexports) == 0 {
                dead.push(format!("{path}: {name}"));
            }
        }
    }

    assert!(
        dead.is_empty(),
        "these public structs are declared and named nowhere else — delete them, \
         or exercise them from a test if they are for callers:\n  {}",
        dead.join("\n  ")
    );
}

/// Drop everything to the left of a `=>`, which is where patterns live.
///
/// Deliberately a heuristic rather than a parser: it can only ever make the
/// guard *stricter*, because it removes text rather than adding it. A variant
/// that survives this is one somebody actually builds.
fn strip_match_patterns(src: &str) -> String {
    // Two shapes, and the second one is why this guard once passed a variant
    // nobody constructed. A `match` arm is easy: everything left of `=>` is a
    // pattern. A `matches!(x, A | B | C)` is not — every name in it is a
    // pattern too, and none of them is a construction, but nothing about the
    // line says so.
    //
    // A `SweptAction` variant survived here for exactly that reason: it was
    // mentioned only inside a `matches!` in a predicate that nothing called,
    // and the guard read it as used. Dropping the whole macro call is coarse —
    // a construction genuinely inside one is now invisible — and that is the
    // safe direction: this guard's failure mode must be a false *alarm*, not a
    // false pass.
    let without_matches = strip_matches_macro(src);
    without_matches
        .lines()
        .map(|l| l.split_once("=>").map_or(l, |(_, rhs)| rhs))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Drop the **pattern** argument of every `matches!(expr, PATTERNS)`.
///
/// The first argument is an expression and may legitimately construct
/// something; everything after the first top-level comma is a pattern and
/// constructs nothing. Dropping the whole call was the first attempt and it was
/// too coarse — seven variants that *are* constructed became false alarms, and
/// a guard that cries wolf seven times is a guard people delete.
///
/// Parentheses are balanced rather than scanning to the next `)`, because
/// patterns routinely contain their own: `Some(x)`, `Fenced { .. }`.
fn strip_matches_macro(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(at) = rest.find("matches!(") {
        out.push_str(&rest[..at]);
        let after = &rest[at + "matches!(".len()..];

        let mut depth = 1usize;
        let mut first_comma = None;
        let mut end = after.len();
        for (i, c) in after.char_indices() {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                ',' if depth == 1 && first_comma.is_none() => first_comma = Some(i),
                _ => {}
            }
        }
        // Keep the scrutinee, drop the patterns.
        out.push_str(&after[..first_comma.unwrap_or(end)]);
        rest = after.get(end + 1..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Drop comment lines, so prose mentioning a name is not mistaken for using it.
fn code_only(src: &str) -> String {
    src.lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("//") && !t.starts_with("/*") && !t.starts_with('*')
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn walk(dir: &str) -> Vec<String> {
    walk_ext(dir, "rs")
}

/// Every file under `dir` with this extension, repo-relative.
fn walk_ext(dir: &str, ext: &str) -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.filter_map(Result::ok) {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == ext) {
                out.push(
                    p.strip_prefix(Path::new(env!("CARGO_MANIFEST_DIR")))
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    out
}

/// `(name, body)` for every `pub enum` in a source file.
fn enums(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("pub enum ") {
        let after = &rest[i + "pub enum ".len()..];
        let Some(brace) = after.find('{') else { break };
        let name: String = after[..brace]
            .trim()
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        // Enum bodies here are never nested, so the first `\n}` closes them.
        if let Some(end) = after[brace..].find("\n}") {
            out.push((name, after[brace..brace + end].to_owned()));
            rest = &after[brace + end..];
        } else {
            break;
        }
    }
    out
}

struct Variant {
    name: String,
    from: bool,
}

fn variants(body: &str) -> Vec<Variant> {
    let mut out = Vec::new();
    let mut pending_from = false;
    for line in body.lines() {
        let t = line.trim();
        if t.contains("#[from]") {
            pending_from = true;
        }
        // A variant starts at four-space indent with a capital letter.
        let is_variant = line.starts_with("    ")
            && !line.starts_with("     ")
            && t.chars().next().is_some_and(char::is_uppercase);
        if is_variant {
            let name: String = t.chars().take_while(|c| c.is_alphanumeric()).collect();
            if !name.is_empty() {
                out.push(Variant {
                    name,
                    from: pending_from,
                });
            }
            pending_from = false;
        }
    }
    out
}

/// Feature axes, and how a test betrays that it exercises one.
///
/// Keys are matched against a test's file prefix plus its own body, because
/// fixtures — the skills and effects that make a feature happen — live at file
/// scope and the test bodies below them are short.
const AXES: &[(&str, &[&str])] = &[
    ("retry", &["RetryPolicy", "Recovery::Retry"]),
    ("reconcile", &["Reconciliation", "fn reconcile"]),
    ("saga", &["Compensation::", "fn compensate"]),
    ("timers", &["cx.sleep", "fire_timers", "TimerStore"]),
    ("waits", &["await_event", "AwaitSpec"]),
    ("concurrency", &["multi_thread"]),
    ("replan", &["Outcome::Replan", "Replanner"]),
    ("budget", &["Budget::"]),
    ("group", &["cx.group", "EffectGroup"]),
];

/// Pairs that share no machinery, with the reason each is exempt.
///
/// An entry here is a claim that the two cannot interfere. It is not a to-do
/// list — if a pair turns out to share a mechanism, it belongs in a test, not
/// here.
const INDEPENDENT: &[(&str, &str, &str)] = &[
    (
        "budget",
        "reconcile",
        "a probe is a driver call the ledger never sees; billing happens on the \
         effect it resolves",
    ),
    ("budget", "waits", "as above: waiting spends no operations"),
    (
        "concurrency",
        "reconcile",
        "a probe is scoped to one effect in one step; siblings share no probe \
         state",
    ),
    (
        "reconcile",
        "replan",
        "a probe resolves one effect's outcome; it cannot change the plan",
    ),
    (
        "reconcile",
        "saga",
        "compensating effects reconcile through the same path forward ones do, \
         which `retry x reconcile` already covers",
    ),
    (
        "reconcile",
        "timers",
        "a timer performs nothing external, so there is no outcome to be in \
         doubt about",
    ),
    (
        "reconcile",
        "waits",
        "as above: a wait's result arrives by delivery, not by a call that can \
         time out",
    ),
    (
        "replan",
        "waits",
        "as above — a waiting step has not returned an outcome to act on",
    ),
    (
        "timers",
        "waits",
        "both suspend through one path, and `one_step_may_sleep_retry_and_sleep_again` \
         exercises repeated suspension within a step",
    ),
];

/// Every pair of features that can interact must be exercised together.
///
/// The bug this exists for: replanning shipped with its own gates tested and
/// broke the saga — a successor reusing a completed step's id made the unwind
/// compensate work that never ran, which is exactly what the `Saga` spec's
/// `CompensationFollowsCompletion` forbids. The spec was right and the code
/// stopped satisfying it, and nothing noticed, because the model↔code guard maps
/// each invariant to *one* test and no test combined a replan with an unwind.
///
/// A guard that an invariant is checked somewhere is not a guard that it is
/// checked everywhere it now applies. Adding a feature silently widens where it
/// applies, so the widening is what gets checked here.
#[test]
fn every_interacting_feature_pair_is_exercised() {
    let mut covered: Vec<(String, String)> = Vec::new();

    for path in walk("tests") {
        // This file is excluded, and that is not housekeeping. It contains every
        // detection key below as a string literal, so scanning it makes the
        // guard believe one test exercises every axis and every pair is
        // covered. The dead-variant check learned the same lesson from its own
        // doc comment: a guard that reads itself is reading its description as
        // evidence.
        if path.ends_with("layering.rs") {
            continue;
        }
        let src = code_only(&read(&path));
        let marks: Vec<usize> = src.match_indices("#[tokio::test").map(|(i, _)| i).collect();
        let prefix = marks.first().map_or(src.as_str(), |&i| &src[..i]);

        for (i, &start) in marks.iter().enumerate() {
            let end = marks.get(i + 1).copied().unwrap_or(src.len());
            let unit = format!("{prefix}{}", &src[start..end]);
            let present: Vec<&str> = AXES
                .iter()
                .filter(|(_, keys)| keys.iter().any(|k| unit.contains(k)))
                .map(|(name, _)| *name)
                .collect();
            for a in &present {
                for b in &present {
                    if a < b {
                        covered.push(((*a).to_owned(), (*b).to_owned()));
                    }
                }
            }
        }
    }

    let exempt = |a: &str, b: &str| {
        INDEPENDENT
            .iter()
            .any(|(x, y, _)| (*x == a && *y == b) || (*x == b && *y == a))
    };

    let mut missing = Vec::new();
    for (i, (a, _)) in AXES.iter().enumerate() {
        for (b, _) in &AXES[i + 1..] {
            let seen = covered
                .iter()
                .any(|(x, y)| (x == a && y == b) || (x == b && y == a));
            if !seen && !exempt(a, b) {
                missing.push(format!("{a} x {b}"));
            }
        }
    }

    assert!(
        missing.is_empty(),
        "these feature pairs can interact and nothing exercises them together. \
         Add a test to tests/interactions.rs, or add the pair to `INDEPENDENT` \
         with the reason it cannot interfere:\n  {}",
        missing.join("\n  ")
    );
}

/// Every feature a test file gates itself on must exist.
///
/// A `#![cfg(feature = "…")]` at the top of an integration test is a silent
/// switch: if the feature is misspelled, or renamed, or removed, the file
/// compiles to *zero tests* and the suite reports success with a whole harness
/// missing. Nothing warns — an unsatisfied `cfg` is not an error, and a test
/// binary with no tests is a passing test binary.
///
/// This matters more the more valuable the file is. `tests/simulation.rs` and
/// `tests/faults.rs` are the crash and fault layers; both are gated, and both
/// would vanish without trace from a typo.
#[test]
fn every_feature_a_test_gates_itself_on_exists() {
    let manifest = std::fs::read_to_string("Cargo.toml").expect("Cargo.toml");
    let declared: Vec<String> = manifest
        .lines()
        .skip_while(|l| l.trim() != "[features]")
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .filter_map(|l| l.split('=').next())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty() && !n.starts_with('#'))
        .collect();
    assert!(
        declared.contains(&"redb".to_string()),
        "the feature table was not parsed — this guard is inert: {declared:?}"
    );

    let mut gated = 0;
    // Recursive, because the suite is one cargo target with the files as
    // modules under `tests/suite/`. The non-recursive version found the
    // directory, skipped it, and read zero gated files — caught only by the
    // `gated >= 2` assertion below, which is shape 10 doing its job.
    for path in walk("tests") {
        let src = read(&path);
        // Only the crate-level gate: an inner `#[cfg]` disables one item, which
        // is visible in the test list. A crate-level one disables everything.
        let Some(line) = src.lines().find(|l| l.starts_with("#![cfg(")) else {
            continue;
        };
        gated += 1;

        for name in line.split("feature = \"").skip(1) {
            let name = name.split('"').next().unwrap_or_default();
            assert!(
                declared.contains(&name.to_string()),
                "{path}: gated on feature '{name}', which is not in [features]. \
                 The whole file compiles to zero tests and the suite still \
                 passes. Declared: {declared:?}"
            );
        }
    }
    assert!(
        gated >= 2,
        "no gated test files were found, so this guard read nothing — it has \
         been blinded by a path or parsing change"
    );
}

/// Every declared metric is emitted by something.
///
/// The metrics twin of `every_promised_telemetry_event_is_emitted`, and the
/// failure it prevents is worse. An event nobody emits leaves a dashboard panel
/// empty, which at least looks wrong. A *counter* nobody emits reads as a hard
/// zero — indistinguishable from "this genuinely never happens" — so an operator
/// concludes the system is healthy on the strength of a number that was never
/// wired up.
///
/// Gauges are exempt from the call-site search: they are emitted through
/// `Census::emit`, which iterates rather than naming each one, so the check for
/// those is `tests/metrics.rs::a_sweep_emits_every_gauge` asserting on what a
/// subscriber received.
#[test]
fn every_declared_metric_is_emitted() {
    let catalogue = read("src/runtime/metrics.rs");
    let emitters: String = walk("src/runtime")
        .iter()
        .filter(|f| !f.ends_with("metrics.rs"))
        .map(|f| code_only(&read(f)))
        .collect();

    // Constant names, taken from the `CATALOGUE` array so the guard cannot
    // drift from the list it is checking.
    let list = catalogue
        .split("pub const CATALOGUE")
        .nth(1)
        .expect("CATALOGUE not found — this guard is reading the wrong shape");
    // Anchored on `= &[` — the first `[` in the declaration belongs to the
    // slice type `&[Instrument]`, not to the array.
    let body = list
        .split_once("= &[")
        .and_then(|(_, r)| r.split_once(']'))
        .expect("CATALOGUE array")
        .0;

    let gauges: Vec<&str> = catalogue
        .split("pub const ")
        .skip(1)
        .filter(|blk| blk.contains("Kind::Gauge"))
        .filter_map(|blk| blk.split(':').next())
        .map(str::trim)
        .collect();

    let mut checked = 0;
    for name in body.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if gauges.contains(&name) {
            continue;
        }
        checked += 1;
        assert!(
            emitters.contains(&format!("metrics::{name}")),
            "metric {name} is declared but nothing emits it. A counter with no \
             emitter reports zero, which an operator reads as 'this never \
             happens' rather than 'nothing reports it'."
        );
    }
    assert!(
        checked >= 10,
        "only {checked} counters were checked — the guard is reading the \
         catalogue wrong and is now inert"
    );
}

/// Every metric carries a description an operator could act on.
///
/// A metric name is not self-explanatory to the person reading a dashboard at
/// 3am — `agentplane.effects` counts *attempts*, so a retry counts twice, and
/// nobody would guess that from the name. The catalogue is the only place that
/// can say so, and a field nothing checks is a field that quietly becomes empty.
///
/// This also keeps `Instrument::description` load-bearing rather than declared,
/// which is the same rule `no_public_enum_variant_is_dead` applies to variants.
#[test]
fn every_metric_explains_itself() {
    let src = read("src/runtime/metrics.rs");
    let mut checked = 0;
    for block in src.split("pub const ").skip(1) {
        // Only `NAME: Instrument = Instrument { .. }` declarations. Splitting on
        // the first colon also catches method bodies that happen to follow a
        // `pub const`, which is how this guard first read `as_str` as a metric.
        let Some((name, body)) = block.split_once(": Instrument = Instrument {") else {
            continue;
        };
        checked += 1;
        let desc = body
            .split("description:")
            .nth(1)
            .unwrap_or("")
            .split("};")
            .next()
            .unwrap_or("");
        let text: String = desc.chars().filter(|c| c.is_alphabetic()).collect();
        assert!(
            text.len() > 25,
            "metric {} has no usable description. A name alone does not tell an \
             operator what the number means — and the ones that need saying are \
             exactly the ones nobody would guess.",
            name.trim()
        );
    }
    assert!(
        checked >= 15,
        "only {checked} instruments were read — this guard has been blinded by a \
         formatting change and is now inert"
    );
}

/// Every effect that declares itself trusted is named here.
///
/// `Effect::trust` defaults to untrusted because an effect is how the
/// deterministic zone reaches the outside world, and what comes back is the
/// outside world's data. Declaring `Trusted` opts an effect out of the taint
/// gate, the egress ceiling, and the refusal to replan on untrusted data — all
/// at once, and silently.
///
/// So a trusted effect is an escape, in exactly the sense the ambient-clock
/// escapes are, and a fourth one has to argue for itself here before it can
/// exist. Getting this wrong is not a compile error and not a test failure; it
/// is a prompt injection reaching a mutating tool.
#[test]
fn every_trusted_effect_is_named() {
    // Nine, and each is the runtime's own machinery rather than the world's:
    //
    //   Clock           — the journaled instant, written by the runtime.
    //   Recorded        — a value the runtime recorded for itself; adds no trust.
    //   ResolveDeadline — a Calendar the operator configured, not a peer.
    //   ReadCaseState   — the plane's own storage. Note the distinction the
    //                     label is making: the *store* is not a trust boundary
    //                     the way a tool or a peer is, but the bytes in it may
    //                     well have arrived untrusted, and `case_state()` hands
    //                     them back labeled rather than passing this through.
    //   WriteCaseState  — same store, and its output is a version number the
    //                     runtime itself assigned.
    //   RecallMemory    — the same distinction as ReadCaseState, and the one
    //                     most worth stating: this effect's *output* is a
    //                     selection — ids, versions, digests the runtime
    //                     computed — and never the remembered content. The
    //                     content is labelled from each item's declared
    //                     provenance by `cx.recall`, which is the whole defence
    //                     against a poisoned memory promoting itself.
    //   SetCaseStatus   — the runtime writing a status it chose, to a store it
    //                     owns. Its output is `()`: there is no value to
    //                     mislabel, and the argument for trust is that there is
    //                     nothing to trust.
    //   TransitionDeadline — the same write, and its output *is* read back from
    //                     the store, which is the one that deserves a sentence.
    //                     Unlike case state, which is an opaque `Value` anybody
    //                     may have written, this is a four-variant enum the
    //                     runtime itself defines and only the runtime writes;
    //                     the worst a second writer can do is a wrong-but-valid
    //                     variant, and it reaches nothing but the `from` field
    //                     of a record.
    //   OpenTask        — the runtime opening a worklist row whose id it
    //                     derived from its own effect key, and that id is the
    //                     effect's whole output. The *justification* the row
    //                     carries is untrusted model content by construction and
    //                     is not what this labels — see `effects::OpenTask` on
    //                     why a worklist is deliberately not a sink.
    const KNOWN_TRUSTED: usize = 9;

    // Anchored on the *declaration*, not on the token. `Trust::Trusted` also
    // appears in the doc comment that explains the rule and in the match arm
    // that applies a label — counting those would make the guard fail for
    // explaining itself, which is the same trap `no_public_enum_variant_is_dead`
    // fell into.
    let src: String = walk("src").iter().map(|f| code_only(&read(f))).collect();
    let declared = src
        .split("fn trust(")
        .skip(1)
        .filter(|body| {
            body.split("}\n")
                .next()
                .unwrap_or_default()
                .contains("Trust::Trusted")
        })
        .count();
    assert_eq!(
        declared, KNOWN_TRUSTED,
        "the crate declares {declared} trusted effects, not {KNOWN_TRUSTED}. \
         Each one opts out of the taint gate, the egress ceiling, and the \
         replan refusal at once — name it above before it exists."
    );
}

/// Every test the mutation table names actually exists.
///
/// `tools/mutants.py` breaks a guarantee on purpose and requires the *named*
/// test to fail. A name that matches nothing degrades silently: the mutation is
/// caught by some other test, the row reports WEAK, and it looks like a missing
/// test rather than a typo — which is exactly what happened when this table was
/// written, five times in one sitting.
///
/// Checking it here costs milliseconds. Discovering it from the sweep costs a
/// full rebuild per row.
#[test]
fn every_test_the_mutation_table_names_exists() {
    let table = read("tools/mutants.py");
    // Both trees: a mutation may legitimately name a unit test living beside
    // the code it checks — `canon`'s ordering guard is one — and scanning only
    // `tests/` reported that as a missing test.
    let tests: String = walk("tests")
        .iter()
        .chain(walk("src").iter())
        .map(|f| read(f))
        .collect();

    // The second string literal in each tuple is the test name; take every
    // bare-word literal and keep those that look like test identifiers, then
    // require each to be a real function.
    let mut checked = 0;
    for line in table.lines().map(str::trim) {
        let Some(name) = line.strip_prefix('"').and_then(|r| r.strip_suffix("\",")) else {
            continue;
        };
        // A module path in the test position is a *malformed* test name, not
        // some other kind of literal, and skipping it is how one reaches a
        // sweep: the table takes a bare function name, `mutants.py` greps for
        // `fn <name>(`, and a qualified one resolves to nothing while looking
        // like a row that was checked. Code snippets carrying `::` are excluded
        // by the punctuation below rather than by `::` itself, which was
        // covering both cases with one skip.
        let qualified = name.contains("::")
            && !name.contains(' ')
            && !name.contains('(')
            && !name.contains('{')
            && !name.contains('<')
            && !name.contains('&');
        assert!(
            !qualified,
            "tools/mutants.py names `{name}` as the test that must fail, and \
             that is a module path. The field takes a bare function name — a \
             qualified one resolves to no test, so the row verifies nothing and \
             says so only once a sweep has built the crate."
        );
        // Test names here are snake_case identifiers and nothing else is.
        if name.contains(' ') || name.contains('/') || name.contains("::") || !name.contains('_') {
            continue;
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            continue;
        }
        checked += 1;
        assert!(
            tests.contains(&format!("fn {name}(")),
            "tools/mutants.py names `{name}` as the test that must fail, and no \
             such test exists. The mutation would be caught by something else \
             and reported as a weak guarantee rather than as this typo."
        );
    }
    assert!(
        checked >= 15,
        "only {checked} test names were read from the mutation table — this \
         guard has been blinded by a formatting change"
    );
}

/// Secrets cannot be written, printed, or journaled.
///
/// A bearer token in the journal is the worst kind of leak this crate can
/// produce: the log is append-only and hash-chained, so the secret cannot be
/// redacted later — the record's hash covers it and the chain would break. It
/// can only be discovered.
///
/// Three things stop it, and two of them are structural rather than a habit:
///
///   * no `Serialize`, so it cannot be written by accident;
///   * a hand-written `Debug` that redacts, so it cannot reach a log line or a
///     span attribute;
///   * `tests/peers.rs` scans a real run's journal for the secret.
///
/// This guard holds the first two. Deriving `Serialize` on a credential is a
/// one-word change that no compiler and no other test would object to.
#[test]
fn a_credential_cannot_be_serialized_or_printed() {
    let src = read("src/peers/mod.rs");
    let decl = src
        .split("pub struct PeerCredential")
        .next()
        .and_then(|before| before.rsplit("#[derive(").next())
        .unwrap_or_default();
    let derives = decl.split(')').next().unwrap_or_default();

    for forbidden in ["Serialize", "Deserialize"] {
        assert!(
            !derives.contains(forbidden),
            "PeerCredential derives {forbidden}. A credential that can be \
             serialized is one that reaches the journal, and a journal entry \
             cannot be redacted — the chain covers it."
        );
    }
    assert!(
        !derives.contains("Debug"),
        "PeerCredential derives Debug. The hand-written impl redacts the secret; \
         a derived one prints it into every log line and span that touches it."
    );
    assert!(
        code_only(&src).contains("impl Debug for PeerCredential"),
        "the redacting Debug impl is gone — without it the type either prints \
         its secret or stops satisfying the trait bounds the seam needs"
    );
}

/// Every future the runtime hands a caller must be `Send`.
///
/// A control plane runs runs on a multi-threaded executor: `tokio::spawn`,
/// `JoinSet`, a batch driver fanning out. All of them require `Send`, and none
/// of this crate's own tests need it — a single-threaded `#[tokio::test]` awaits
/// futures in place and never notices.
///
/// So the whole surface was non-`Send` and no test said so. One field did it:
/// `stamp: &dyn Fn(Append) -> Append` inside the executor. A bare `dyn Fn` trait
/// object is neither `Send` nor `Sync`, that infects every future holding it,
/// and the symptom surfaces at the *embedder's* spawn site as a page of trait
/// error naming a private type they cannot see. It was found by writing an HTTP
/// handler, which is to say: by accident.
///
/// This is a compile-time assertion. It is never called and does not need to be
/// — if a future stops being `Send`, this file stops compiling, which is exactly
/// where the report belongs.
#[allow(dead_code)]
fn every_runtime_future_survives_a_spawn(
    rt: &agentplane::Runtime,
    run: agentplane::RunId,
    event: &agentplane::core::InboundEvent,
    task: agentplane::core::TaskId,
    decision: &agentplane::core::Decision,
    now: agentplane::core::Timestamp,
) {
    fn spawnable<F: std::future::Future + Send>(_f: F) {}

    let input = || Tainted::trusted(serde_json::Value::Null);
    spawnable(rt.start("target", input()).run());
    spawnable(rt.start("target", input()).spawn());
    spawnable(rt.start("target", input()).once("k").run());
    spawnable(rt.start("target", input()).once("k").settle());
    spawnable(
        rt.start(agentplane::core::PlanIR::new(Vec::new()), input())
            .once("k")
            .spawn(),
    );
    spawnable(rt.replay(run, agentplane::runtime::Mode::Strict));
    spawnable(rt.deliver(event));
    spawnable(rt.decide_task(task, decision, &[]));
    spawnable(rt.sweep(now, std::time::Duration::from_secs(1)));
    spawnable(rt.fire_timers(now));
    spawnable(rt.census(now));
}

/// A closure held in the runtime must be `Send + Sync`, at the field.
///
/// The compile-time guard above catches the consequence; this catches the cause,
/// at the line that causes it. The two are worth having separately because the
/// consequence is reported a long way from the field — and because a future
/// author adding a second `dyn Fn` field will read this message rather than
/// re-derive the reasoning from a trait error.
#[test]
fn a_closure_the_runtime_holds_is_send_and_sync() {
    for file in walk("src/runtime") {
        let src = code_only(&read(&file));
        for (i, line) in src.lines().enumerate() {
            let Some(at) = line.find("dyn Fn") else {
                continue;
            };
            let tail = &line[at..];
            assert!(
                tail.contains("+ Send + Sync") || tail.contains("+ Sync + Send"),
                "{file}:{} holds a bare `dyn Fn`. A trait object is neither \
                 `Send` nor `Sync` unless it says so, and one such field makes \
                 every future that touches it unspawnable:\n  {}",
                i + 1,
                line.trim()
            );
        }
    }
}

/// A task id cannot be built from an effect key alone.
///
/// An [`EffectKey`] is unique *within a run* — the journal enforces
/// `(run, effect_key)` and needs nothing more. The worklist is a table shared by
/// every run, and two runs of one plan reach the same step, at the same ordinal,
/// with the same descriptor, and derive the same key. `TaskStore::open` is
/// idempotent by id, so the second run's task was silently not created: one
/// proposal appeared carrying the *first* run's amount, and the second run
/// waited for an answer nobody would ever be shown.
///
/// `tests/tasks.rs` catches the behaviour. This catches the shape, because the
/// fix is that the collision is now **unrepresentable**: the field is private,
/// so `TaskId::derive(run, key)` is the only way to build one, and a future
/// author cannot reintroduce the bug by writing the obvious thing.
#[test]
fn a_task_id_cannot_be_built_from_an_effect_key_alone() {
    let src = read("src/core/task.rs");
    assert!(
        !src.contains("pub struct TaskId(pub"),
        "TaskId's field is public again. An effect key is unique within a run; \
         a task id lives in a table shared by every run, and one built directly \
         from a key collides across runs of the same plan"
    );
    assert!(
        code_only(&src).contains("pub fn derive(run: RunId, effect: EffectKey)"),
        "TaskId::derive is gone — the run has to be in the hash, or two runs of \
         one plan share one decision"
    );
}

/// A secret is held in a type that wipes itself.
///
/// The redacting `Debug` and the absent `Serialize` on `PeerCredential` stop a
/// secret being *written* somewhere. Neither stops it *staying* in freed heap
/// after the value drops — where a core dump, a swap file, or a heap-reading
/// exploit finds it — and `String` makes that worse by leaving reallocated
/// copies the eventual drop can no longer reach.
///
/// So every long-lived secret in this crate is a `core::Secret`, and this checks
/// it structurally: `key: String` in a provider driver is a one-word change that
/// no compiler and no other test would object to.
#[test]
fn every_held_secret_is_wiped_when_it_drops() {
    let holders = [
        ("src/peers/mod.rs", "PeerCredential"),
        ("src/model/anthropic.rs", "Anthropic"),
        ("src/model/openai.rs", "OpenAi"),
    ];

    let mut checked = 0;
    for (file, ty) in holders {
        let src = code_only(&read(file));
        let decl = src
            .split(&format!("pub struct {ty} {{"))
            .nth(1)
            .unwrap_or_else(|| panic!("{file} no longer declares {ty}"));
        let body = decl.split('}').next().unwrap_or_default();
        checked += 1;

        for field in ["key", "secret", "token", "password"] {
            let bare = format!("{field}: String");
            assert!(
                !body.contains(&bare),
                "{ty} in {file} holds `{bare}`. A `String` secret is still in \
                 freed heap after it drops, and its reallocations leave copies \
                 nothing can reach — use `core::Secret`"
            );
        }
    }
    assert_eq!(checked, 3, "this guard read fewer types than it names");
}

/// `Secret` itself must not become serializable or printable.
#[test]
fn a_secret_cannot_be_serialized_or_printed() {
    let src = read("src/core/secret.rs");
    let derives = src
        .split("pub struct Secret")
        .next()
        .and_then(|before| before.rsplit("#[derive(").next())
        .unwrap_or_default()
        .split(')')
        .next()
        .unwrap_or_default();

    for forbidden in ["Serialize", "Deserialize", "Debug"] {
        assert!(
            !derives.contains(forbidden),
            "Secret derives {forbidden}. Deriving it puts the value into every \
             log line, span, and record that touches the type"
        );
    }
    assert!(
        code_only(&src).contains("impl fmt::Debug for Secret"),
        "the redacting Debug is gone — without it Secret either prints its \
         value or stops satisfying the bounds its holders need"
    );
}

/// Every constitutional invariant names evidence, and that evidence exists.
///
/// The invariants are what this runtime *has to* do; the mutation table is what
/// somebody has shown to be falsifiable. Nothing connected the two, so an
/// invariant could lose its last piece of evidence — to a rename, a deleted
/// row, a rewritten test — and read exactly as it did when it had some.
/// Auditing the suite against the invariants rather than against the code found
/// six such tests, for the announce-act-record protocol and the effect key it
/// turns on, that no mutation named at all.
///
/// A sample, not a census: this proves an invariant has evidence, never that
/// the evidence is complete. What it cannot be is silently empty.
#[test]
fn every_invariant_names_evidence_that_exists() {
    let table =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/mutants.py"))
            .expect("the mutation table is readable");

    let map = table
        .split_once("INVARIANTS: dict[str, tuple[str, list[str]]] = {")
        .expect("the invariant map is in the mutation table")
        .1;
    let map = map.split_once("\n}\n").expect("the map ends").0;

    let mut claimed: Vec<(String, Vec<String>)> = Vec::new();
    for entry in map.split("    \"I").skip(1) {
        let Some((number, tail)) = entry.split_once("\": (") else {
            continue;
        };
        // Every quoted word after the human-readable summary is a row name.
        let names: Vec<String> = tail
            .split('"')
            .skip(3)
            .step_by(2)
            .map(str::to_owned)
            .filter(|name| !name.trim().is_empty())
            .collect();
        claimed.push((format!("I{number}"), names));
    }

    assert_eq!(
        claimed.len(),
        14,
        "the map lists {} invariants, and there are fourteen — an entry was \
         lost, or the map moved and this guard is now inert",
        claimed.len()
    );

    let mut bad: Vec<String> = Vec::new();
    for (invariant, names) in &claimed {
        if names.is_empty() {
            bad.push(format!("{invariant} names no evidence"));
        }
        for name in names {
            if !table.contains(&format!("\"{name}\": (")) {
                bad.push(format!(
                    "{invariant} names `{name}`, which the mutation table does not define"
                ));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "an invariant's evidence has gone missing, so it reads as pinned and is \
         not:\n  {}",
        bad.join("\n  ")
    );
}

/// Every mutation still anchors in the code it claims to break.
///
/// `every_test_the_mutation_table_names_exists` checks the *test* half of each
/// row. This checks the other half, and the two fail in opposite ways: a missing
/// test is loud, whereas an anchor that has drifted is silent. The guarantee is
/// simply unverified from then on, which is indistinguishable from verified
/// until somebody runs the sweep.
///
/// Refactoring the code a mutation points at is routine — rewriting the two
/// model drivers to stream broke seven rows at once, and one more had been
/// pointing at a struct field that does not exist, so it had never compiled and
/// had therefore never tested anything. Text-only, so it costs milliseconds
/// here instead of a full rebuild per row.
#[test]
fn every_mutation_still_anchors_in_the_code() {
    let out = std::process::Command::new("python3")
        .args(["tools/mutants.py", "--check"])
        .output()
        .expect("run tools/mutants.py");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        report.contains("0 broken"),
        "a mutation no longer matches the code it names, so the guarantee it \
         pins is unverified and looks verified:\n{report}"
    );
}

/// Only the sealed accessor may read the raw blob store.
///
/// `StepCtx::blobs_scoped` decides whether payload bytes are encrypted. Any
/// other path reaching `self.blobs` directly writes them in the clear, so a
/// deployment with a key ring gets one route that seals and one that does not —
/// and erasing a case silently misses whatever took the second. The governed
/// media path did exactly that, and nothing failed: the bytes were written, the
/// run succeeded, and the erasure was quietly partial.
///
/// A count rather than a name, because the next bypass will not be called
/// `fetch_media`.
#[test]
fn only_the_sealed_accessor_reads_the_raw_blob_store() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/runtime/ctx.rs"),
    )
    .expect("the context module");
    assert!(
        src.contains("fn blobs_scoped"),
        "the sealed accessor is gone or renamed — this guard now proves nothing"
    );

    let direct = src.matches("self.blobs.clone()").count();
    assert_eq!(
        direct, 1,
        "the raw blob store is read {direct} times; exactly one — inside \
         `blobs_scoped` — may. Every other caller must go through it, or a \
         sealed deployment has a write path that stores payload bytes in the \
         clear and an erasure that cannot reach them"
    );
}

fn reviewed_mcp_transport(file: &str, src: &str) -> bool {
    let count = src.matches("StreamableHttpClientTransport::").count();
    if file != "src/tools/mcp.rs" {
        return count == 0;
    }
    count == 1
        && src.contains(
            "let client = crate::netguard::guarded_client(crate::netguard::Reach::Configured)",
        )
        && src.contains("StreamableHttpClientTransport::with_client(client, config)")
}

#[test]
fn the_mcp_guard_rejects_an_unreviewed_transport() {
    for constructor in [
        "from_uri(url)",
        "from_config(config)",
        "with_client(client, config)",
    ] {
        let src = format!("StreamableHttpClientTransport::{constructor}");
        for file in ["src/tools/mcp.rs", "src/other.rs"] {
            assert!(!reviewed_mcp_transport(file, &src));
        }
    }
}

/// Outbound clients share the DNS, proxy and redirect policy. Media handles
/// DNS itself so it can pin each connection to the addresses it checked.
#[test]
fn every_outbound_client_is_guarded() {
    /// The file that may build a client by hand, and why.
    const EXEMPT: &[(&str, &str)] = &[
        (
            "src/media/mod.rs",
            "pins each connection to addresses it resolved and judged itself, \
             which `reqwest` applies over a custom resolver rather than through it",
        ),
        (
            "src/netguard/resolver.rs",
            "is the constructor, and its own tests build unguarded clients to \
             prove what the guarded one refuses",
        ),
    ];

    let mut unguarded = Vec::new();
    for file in walk("src") {
        let src = code_only(&read(&file));
        if !reviewed_mcp_transport(&file, &src) {
            unguarded.push(format!("{file}: unreviewed HTTP MCP client"));
        }
        let hand_rolled = src.matches("reqwest::Client::builder()").count();
        if hand_rolled == 0 {
            continue;
        }
        if EXEMPT.iter().any(|(f, _)| *f == file) {
            continue;
        }
        unguarded.push(format!("{file} ({hand_rolled}×)"));
    }
    assert!(
        unguarded.is_empty(),
        "these files build a `reqwest` client by hand rather than through \
         `netguard::guarded_client`, so each one decides for itself whether to \
         follow a redirect and whether to honour an ambient proxy — and \
         `reqwest` defaults to following ten redirects while stripping only \
         `Authorization`, `Cookie` and `Proxy-Authorization` across origins, so \
         `x-api-key`, `x-goog-api-key` and `X-Vault-Token` travel to whatever \
         host the endpoint names: {}",
        unguarded.join(", ")
    );

    // The exemptions are exemptions from *this* rule, not from having one: a
    // file that stopped building a client by hand no longer needs to be listed,
    // and a stale entry would silently license the next hand-rolled client in
    // it.
    for (file, why) in EXEMPT {
        assert!(
            code_only(&read(file)).contains("reqwest::Client::builder()"),
            "{file} is exempt because it {why}, and it no longer builds a client \
             by hand — drop the exemption, or the next one written there is \
             licensed by a list nobody re-read"
        );
    }
}

/// The operator API's routes, as `(METHOD, path)`, read from the table the
/// router is built from: each entry's `method: Method::Get,` and the `path:`
/// that follows it.
fn operator_routes() -> Vec<(String, String)> {
    let table = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api/openapi.rs"),
    )
    .expect("the route table");
    let mut routes = Vec::new();
    let mut method = None;
    for line in table.lines().map(str::trim) {
        if let Some(m) = line.strip_prefix("method: Method::") {
            method = Some(m.trim_end_matches(',').to_ascii_uppercase());
        } else if let Some(path) = line.strip_prefix("path: \"")
            && let (Some(m), Some(path)) = (method.take(), path.split('"').next())
        {
            routes.push((m, path.to_owned()));
        }
    }
    routes
}

/// Every declared route appears in the unauthenticated-request test.
///
/// That test is the one saying "no credentials, no answer — on every route", and
/// it is a **hand-written list**: it enumerates requests rather than asking the
/// router what it serves. So a route added to the router and forgotten here is
/// silently unguarded, and the claim keeps reading as though it were checked.
///
/// This closes that by comparing the two: each route's literal path segments
/// must appear in the test's source. It is a coarse match on purpose — the test
/// substitutes real ids for `{run}` and builds some paths with `format!`, so
/// matching whole paths would fail for reasons that are not defects.
#[test]
fn every_api_route_is_covered_by_the_unauthenticated_test() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let guard = std::fs::read_to_string(root.join("tests/wire/api.rs")).expect("the api tests");

    let start = guard
        .find("async fn an_unauthenticated_request_is_refused_everywhere")
        .expect("the unauthenticated-request test is gone, so this guard is inert");
    let body = &guard[start..];

    let routes = operator_routes();
    let paths: Vec<&str> = routes.iter().map(|(_, path)| path.as_str()).collect();
    assert!(
        paths.len() > 5,
        "found only {} routes; the extraction broke and this guard now proves \
         nothing",
        paths.len()
    );

    // Matched on the route's **shape**, not on its segments appearing
    // somewhere. Segment matching passed `/runs` the moment `/runs/{run}`
    // existed, because "runs" was already in the file — so a genuinely new
    // route was silently unguarded and the guard said otherwise. That is the
    // failure this guard exists to prevent, committed by the guard.
    //
    // The shape replaces every `{param}` with a wildcard and requires a request
    // in the test whose path has the same literal segments in the same
    // positions. Still tolerant of real ids and `format!`, still intolerant of
    // a route nobody asked for.
    let requested: Vec<Vec<String>> = body
        .match_indices('"')
        .filter_map(|(i, _)| {
            let rest = &body[i + 1..];
            rest.find('"').map(|end| &rest[..end])
        })
        .filter(|s| s.starts_with('/'))
        .map(|s| {
            s.split('?')
                .next()
                .unwrap_or(s)
                .split('/')
                .filter(|seg| !seg.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .collect();

    let mut uncovered = Vec::new();
    for path in &paths {
        let want: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let covered = requested.iter().any(|got| {
            got.len() == want.len()
                && want.iter().zip(got).all(|(w, g)| {
                    // A `{param}` matches whatever the test substituted for it;
                    // a literal segment must be that literal.
                    w.starts_with('{') || w == g
                })
        });
        if !covered {
            uncovered.push(*path);
        }
    }
    assert!(
        uncovered.is_empty(),
        "these routes are served but absent from the unauthenticated-request \
         test, so nothing checks that they refuse a caller with no \
         credentials:\n  {}",
        uncovered.join("\n  ")
    );
}

/// Every `RunStatus` variant is in the list the agreement tests walk.
///
/// `runtime::every_status` is a hand-written enumeration of a data-carrying
/// enum, which Rust cannot derive. Three tests walk it to decide, per variant,
/// whether it seals, whether a resume may continue from it, and which A2A state
/// it surfaces as — and every one of them walks the *list*, so a variant added
/// to the enum and forgotten in the list is a variant those tests silently stop
/// asking about. Their own length assertions do not help: they fire when
/// somebody edits the list, which is the case that never needed a guard.
///
/// That is not hypothetical. The list carried a comment claiming "the count
/// assertion in each consumer fails the day a variant is added"; a variant was
/// added and all three passed unchanged.
///
/// Source-level, because there is nothing else to hold the two to each other:
/// the enum and the function live in one file, and the variant a `match` arm
/// names is the only machine-readable link between them.
#[test]
fn every_run_status_variant_is_listed() {
    let src = read("src/runtime/executor.rs");

    let start = src
        .find("pub enum RunStatus {")
        .expect("the RunStatus enum");
    let end = src[start..].find("\n}\n").expect("end of enum") + start;
    // A variant declaration is the only thing at four-space indent inside the
    // enum that begins with a capital: fields sit two levels in, and every
    // doc line and attribute is skipped by the first character test.
    let declared: Vec<String> = src[start..end]
        .lines()
        .filter_map(|line| {
            let code = line.strip_prefix("    ")?;
            let name: String = code
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty() && name.starts_with(char::is_uppercase)).then_some(name)
        })
        .collect();
    assert!(
        declared.len() > 3,
        "found {declared:?} — the guard is reading the wrong span rather than passing"
    );

    let listed = src
        .split("pub(crate) fn every_status()")
        .nth(1)
        .expect("the every_status list");
    let listed = &listed[..listed.find("\n}\n").expect("end of every_status")];

    for variant in &declared {
        assert!(
            listed.contains(&format!("RunStatus::{variant}")),
            "`RunStatus::{variant}` is not in `every_status`, so nothing decides \
             whether it seals, whether a resume may continue from it, or which \
             A2A state it surfaces as — three tests walk that list and would \
             pass without ever asking"
        );
    }
}

/// Every variant of a durably-spelled enum is in that enum's `ALL`.
///
/// `ALL` is what `parse` is written over, so a variant missing from it is a
/// value the crate writes and refuses to read back. Nothing else can catch it:
/// `as_str` gains its arm because the compiler insists, the array's length
/// assertion is written beside the array by the same hand, and a round-trip
/// test iterating `ALL` cannot miss what `ALL` omits. So the declaration is
/// read out of the source and compared against the list.
#[test]
fn every_durably_spelled_variant_is_in_its_all() {
    // (file, enum, how many variants a healthy read finds at least)
    let vocabularies = [
        ("src/core/case.rs", "CaseStatus"),
        ("src/core/case.rs", "DeadlineState"),
        ("src/core/task.rs", "TaskState"),
        ("src/core/task.rs", "Priority"),
        ("src/core/task.rs", "OnExpiry"),
        ("src/core/task.rs", "Withheld"),
        ("src/core/id.rs", "Phase"),
        ("src/batch/mod.rs", "ItemOutcome"),
        ("src/core/budget.rs", "Ceiling"),
    ];
    for (file, name) in vocabularies {
        let src = read(file);
        let start = src
            .find(&format!("pub enum {name} {{"))
            .unwrap_or_else(|| panic!("the {name} enum in {file}"));
        let end = src[start..].find("\n}\n").expect("end of enum") + start;
        // A variant declaration is the only thing at four-space indent inside
        // the enum that begins with a capital: fields sit two levels in, and
        // every doc line and attribute is skipped by the first character test.
        let declared: Vec<String> = src[start..end]
            .lines()
            .filter_map(|line| {
                let code = line.strip_prefix("    ")?;
                let ident: String = code
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                (!ident.is_empty() && ident.starts_with(char::is_uppercase)).then_some(ident)
            })
            .collect();
        assert!(
            declared.len() > 1,
            "found {declared:?} for {name} — the guard is reading the wrong span \
             rather than passing"
        );

        // Scoped to the type's own `impl`, because two vocabularies in one
        // file can have the same number of variants and a file-wide search
        // would check one of them twice.
        let block = src
            .find(&format!("impl {name} {{"))
            .unwrap_or_else(|| panic!("the {name} impl in {file}"));
        let block_end = src[block..].find("\n}\n").expect("end of impl") + block;
        // Matches `pub const ALL: [Self; N]` and the `pub fn all(..) -> [Self; N]`
        // a payload-carrying variant forces, since neither can be `const`
        // together with a `String`.
        let listed = src[block..block_end]
            .split(&format!("[Self; {}]", declared.len()))
            .nth(1)
            .unwrap_or_else(|| {
                panic!(
                    "{name} has no list of every variant, or its length is not \
                     {} — the array and the enum disagree about how many states \
                     there are",
                    declared.len()
                )
            });
        let listed = &listed[..=listed.find(']').expect("end of the list")];
        for variant in &declared {
            assert!(
                listed.contains(&format!("Self::{variant}")),
                "`{name}::{variant}` is missing from {name}'s list of every \
                 variant, so `{name}::parse` never yields it — the crate writes \
                 that spelling and reads it back as a corrupt row"
            );
        }
    }
}

/// Every stored spelling reads back as the value that wrote it.
///
/// The law the pair exists for, asserted over `ALL` so it covers what the
/// source guard above proves complete. Unknown text is `None`, never a
/// default: a reader that answers with a safe value cannot report that the
/// row was damaged, so the damage arrives as a decision.
#[test]
fn every_stored_spelling_round_trips_and_nothing_else_parses() {
    use agentplane::core::{CaseStatus, DeadlineState, OnExpiry, Phase, Priority, TaskState};

    macro_rules! law {
        ($ty:ty) => {{
            for value in <$ty>::ALL {
                assert_eq!(
                    <$ty>::parse(value.as_str()),
                    Some(value),
                    "{} does not read back the spelling it wrote",
                    stringify!($ty)
                );
            }
            for text in ["", " open", "OPEN", "unheard-of"] {
                assert!(
                    <$ty>::parse(text).is_none(),
                    "{} parsed {text:?}, so a damaged column reads as a decision",
                    stringify!($ty)
                );
            }
        }};
    }

    law!(CaseStatus);
    law!(DeadlineState);
    law!(TaskState);
    law!(Priority);
    law!(OnExpiry);
    law!(Phase);
}

/// Queue order is a total order over the priorities, most urgent first.
///
/// A rank is a *position*, so two priorities sharing one is not a tie — it is
/// the index the worklist reads losing the ability to tell them apart, in the
/// one structure whose whole job is order.
#[test]
fn every_priority_has_its_own_rank_and_urgent_leads() {
    use agentplane::core::Priority;

    let mut ranks: Vec<u8> = Priority::ALL.iter().map(|p| p.rank()).collect();
    ranks.sort_unstable();
    ranks.dedup();
    assert_eq!(
        ranks.len(),
        Priority::ALL.len(),
        "two priorities share a rank, so the queue cannot order them"
    );
    assert_eq!(
        Priority::Urgent.rank(),
        0,
        "the queue is served ascending by rank, so the most urgent must be lowest"
    );
    assert!(
        Priority::Urgent.rank() < Priority::High.rank()
            && Priority::High.rank() < Priority::Normal.rank()
            && Priority::Normal.rank() < Priority::Low.rank(),
        "rank must invert the declared urgency"
    );
}

/// Nothing but the vocabulary spells a stored state.
///
/// A `WHERE state IN ('open','claimed')` is the enum written again in a dialect
/// no compiler checks. Where SQL genuinely cannot take a parameter — a partial
/// index predicate must be immutable — the literal stays, and this holds it to
/// a spelling some `as_str` still produces.
#[test]
fn every_state_literal_in_sql_is_one_the_vocabulary_still_spells() {
    use agentplane::core::{CaseStatus, DeadlineState, OnExpiry, Priority, TaskState};

    let mut known: Vec<&'static str> = Vec::new();
    known.extend(CaseStatus::ALL.iter().map(|v| v.as_str()));
    known.extend(DeadlineState::ALL.iter().map(|v| v.as_str()));
    known.extend(TaskState::ALL.iter().map(|v| v.as_str()));
    known.extend(Priority::ALL.iter().map(|v| v.as_str()));
    known.extend(OnExpiry::ALL.iter().map(|v| v.as_str()));

    let src = read("src/store/postgres_cases.rs");
    // Only the columns whose values are a vocabulary. A literal elsewhere in
    // one of these statements — a table name, a JSON key — is not a state.
    let mut checked = 0usize;
    for (index, _) in src
        .match_indices("state = '")
        .chain(src.match_indices("status = '"))
    {
        let rest = &src[index..];
        let value = rest
            .split_once('\'')
            .and_then(|(_, tail)| tail.split_once('\''))
            .map(|(value, _)| value)
            .expect("a closed literal");
        assert!(
            known.contains(&value),
            "`{value}` is spelled in SQL and is not a state any `as_str` produces"
        );
        checked += 1;
    }
    assert!(
        checked > 0,
        "no state literal was found at all — the guard is reading nothing rather than passing"
    );
}

/// The obligation listing's membership rule is one rule, in three places.
///
/// [`DeadlineState::is_unaccounted`] carries it for the two Rust readers. The
/// third is `PostgreSQL`, which cannot call it — a partial index predicate has
/// to be immutable — so the rule is spelled there as two conjuncts, and losing
/// either one is invisible: drop the acknowledgement half and an accounted-for
/// breach comes back onto the page nobody can empty; drop the state half and
/// every pending obligation joins it.
///
/// What this does NOT check: that the two Rust readers agree with the
/// vocabulary — they call it, so the compiler does. This is only about the
/// copy the compiler cannot see.
#[test]
fn every_unaccounted_predicate_in_sql_states_both_of_its_halves() {
    use agentplane::core::DeadlineState;

    let breached = format!("state = '{}'", DeadlineState::Breached.as_str());
    let accounted = "acknowledged_at IS NULL";
    let src = read("src/store/postgres_cases.rs");

    // Per statement, not per literal: the schema is one long literal holding
    // every DDL statement, so a partial index missing a conjunct would be
    // excused by an unrelated statement three tables away.
    let mut checked = 0usize;
    for literal in string_literals(&src) {
        for statement in literal.split(';') {
            let names_state = statement.contains(&breached);
            let names_note = statement.contains(accounted);
            if !names_state && !names_note {
                continue;
            }
            assert!(
                names_state && names_note,
                "this statement names one half of the unaccounted-breach rule and \
                 not the other:\n{}",
                statement.trim()
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 3,
        "expected the index, the listing and the gauge; found {checked} statement(s)"
    );
}

/// Every double-quoted string literal in a Rust source file.
///
/// Enough for SQL held in this crate: the statements carry no escaped quote,
/// and their own literals are single-quoted.
fn string_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(open) = rest.find('"') {
        rest = &rest[open + 1..];
        let Some(close) = rest.find('"') else { break };
        out.push(rest[..close].to_owned());
        rest = &rest[close + 1..];
    }
    out
}

/// A journaled record names only `core` vocabulary.
///
/// The journal is the durable contract. Every type inside a `RecordKind` is a
/// word that history is written in, so it belongs in `core` beside
/// `Compensation`, `Disposition` and `Recovery` — the layer with no I/O and
/// nothing above it.
///
/// A field reaching *upward* into `runtime`, `store` or a transport is the
/// inversion this catches: it makes the durable format depend on an executor
/// that may be reorganised, and it hides a domain word in a module where
/// nobody looks for the journal's vocabulary. `GroupOutcome` was written in
/// `runtime` for exactly one release and read perfectly naturally there.
#[test]
fn every_journaled_record_field_names_core_vocabulary() {
    let src = std::fs::read_to_string("src/journal/record.rs").expect("record.rs");
    let start = src.find("pub enum RecordKind").expect("RecordKind");
    let end = src[start..].find("\nimpl RecordKind").expect("end of enum") + start;
    let body = &src[start..end];

    let mut checked = 0usize;
    for (n, line) in body.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") || code.starts_with("#[") {
            continue;
        }
        for hit in code.match_indices("crate::") {
            checked += 1;
            let rest = &code[hit.0 + "crate::".len()..];
            let module: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            assert_eq!(
                module,
                "core",
                "RecordKind names `crate::{module}` at record.rs line {} — a journaled \
                 field must come from `core`, or the durable format depends on a layer \
                 above it:\n  {code}",
                n + 1
            );
        }
    }

    assert!(
        checked > 3,
        "the guard found only {checked} qualified paths in RecordKind, so it is \
         probably reading the wrong span rather than passing"
    );
}

/// **Every sealing decorator is run through the contract it re-implements.**
///
/// A decorator in `keyring` is a store: once a key ring is wired, it is the
/// handle the runtime gets, and it re-implements the whole trait by forwarding.
/// Forwarding is where a contract goes wrong — a row dropped instead of opened,
/// a listing quietly shortened, a scope no erasure will name — and none of that
/// is visible from above, because the wrapper answers the same signatures.
///
/// The cover is a **named map** rather than a search for the decorator's name
/// in the test tree. The search version of this guard passes on an `use`
/// statement, so removing a battery run left it green — which is the shape this
/// file exists to catch, arriving in the guard written to catch it. A map fails
/// on both moves that matter: a decorator added without cover is not a key, and
/// a covering test renamed or deleted is a name that no longer resolves.
#[test]
fn every_sealing_store_decorator_is_put_through_a_battery() {
    const COVERED: [(&str, &str); 7] = [
        (
            "SealedCases",
            "every_sealing_decorator_satisfies_the_contract_it_wraps",
        ),
        (
            "SealedEvents",
            "every_sealing_decorator_satisfies_the_contract_it_wraps",
        ),
        (
            "SealedTasks",
            "every_sealing_decorator_satisfies_the_contract_it_wraps",
        ),
        (
            "SealedJournal",
            "the_sealed_journal_satisfies_the_journal_store_contract",
        ),
        (
            "EncryptedMemoryStore",
            "the_sealed_memory_store_satisfies_the_memory_store_contract",
        ),
        (
            "SealedPush",
            "the_sealed_push_store_due_in_matches_the_paging_default",
        ),
        ("EncryptedBlobs", "every_blob_store_satisfies_the_contract"),
    ];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    let mut decorators: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(root.join("src/keyring"))
        .expect("the keyring module is readable")
        .flatten()
    {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        for line in std::fs::read_to_string(&path).expect("readable").lines() {
            // `impl <Trait>Store for <Decorator> {` — the store traits are the
            // ones with batteries, so they are the ones this rule is about.
            if let Some(rest) = line.strip_prefix("impl ")
                && let Some((traitname, name)) = rest.split_once(" for ")
                && traitname.ends_with("Store")
                && let Some(name) = name.strip_suffix(" {")
            {
                decorators.push(name.to_owned());
            }
        }
    }
    decorators.sort();
    decorators.dedup();
    assert!(
        decorators.len() > 4,
        "the `impl …Store for …` scan found only {decorators:?} — the keyring \
         module moved and this guard is now inert"
    );

    let mut tests = String::new();
    let mut stack = vec![root.join("tests")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("readable").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                tests.push_str(&std::fs::read_to_string(&path).expect("readable"));
            }
        }
    }

    let uncovered: Vec<&String> = decorators
        .iter()
        .filter(|d| !COVERED.iter().any(|(name, _)| *name == d.as_str()))
        .collect();
    assert!(
        uncovered.is_empty(),
        "these sealing decorators implement a store trait and no battery run \
         names them: {uncovered:?} — each re-implements a contract a battery \
         already checks, and testing only the backend underneath is testing \
         the configuration that cannot break the guarantee"
    );

    let gone: Vec<&str> = COVERED
        .iter()
        .filter(|(_, test)| !tests.contains(&format!("fn {test}(")))
        .map(|(decorator, _)| *decorator)
        .collect();
    assert!(
        gone.is_empty(),
        "the battery run named for {gone:?} no longer exists — a decorator's \
         cover was renamed or deleted, and nothing else would have said so"
    );
}

/// **The lifecycle-lock escape hatch is never used by the crate itself.**
///
/// `UnderLock::for_test` exists so a distributed lock can be tested by being
/// held — one instance takes a scope, a second must block — which does not fit
/// inside `under_lock`'s closure. In `src/` it would be the bug the token
/// exists to prevent: an acquire whose release never runs strands the scope for
/// every other instance, and nothing observes that until the next erasure.
///
/// Written because the rule was otherwise a sentence in a doc comment, which is
/// the shape this round removed everywhere else.
#[test]
fn the_lifecycle_lock_escape_is_not_used_in_the_crate() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut callers: Vec<String> = Vec::new();
    let mut files = 0usize;
    let mut stack = vec![root.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("readable").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files += 1;
                let text = std::fs::read_to_string(&path).expect("readable");
                for (n, line) in text.lines().enumerate() {
                    // The definition itself, and the doc comment naming it, are
                    // not calls.
                    if line.contains("for_test()")
                        && !line.trim_start().starts_with("//")
                        && !line.contains("pub const fn for_test")
                    {
                        callers.push(format!(
                            "{}:{}",
                            path.strip_prefix(root).unwrap_or(&path).display(),
                            n + 1
                        ));
                    }
                }
            }
        }
    }
    assert!(
        files > 50,
        "only {files} source files were scanned — the tree moved and this guard is now inert"
    );
    assert!(
        callers.is_empty(),
        "the lifecycle-lock escape is called from the crate itself at {callers:?} — \
         it exists to test the lock by holding it, and in `src/` it is an acquire \
         that `under_lock` is not releasing"
    );
}

/// **Every durable format is at version 1, and the list of them is complete.**
///
/// Pre-freeze the rule is not "bump carefully", it is that a shape change is a
/// *hard cut*: the old journal is not migrated, it is recreated. So a version
/// above 1 before the freeze means somebody bumped a number instead of taking
/// the cut — and a bumped number advertises that artifacts at the lower version
/// are readable, which is exactly what a hard cut makes false. The shapes still
/// parse with moved and added fields taking their defaults, so reading one
/// answers an audit question wrongly rather than failing to answer it.
///
/// The second half is the one nothing could check before: the enumeration is
/// documented as **closed**, and one of its five members was declared inside a
/// private module, so no reader could name it and no test could compare against
/// it. A scan for the constants keeps the list honest — a sixth durable format
/// fails here rather than being discovered at the freeze.
#[test]
fn every_durable_format_is_at_version_one_and_the_list_is_closed() {
    // The closed enumeration, and the reachable path for each.
    assert_eq!(agentplane::core::canon::VERSION, 1, "canon::VERSION");
    assert_eq!(
        agentplane::export::FORMAT_VERSION,
        1,
        "export::FORMAT_VERSION"
    );
    assert_eq!(
        agentplane::grader_verdict::FORMAT_VERSION,
        1,
        "grader_verdict::FORMAT_VERSION"
    );
    #[cfg(feature = "keyring")]
    assert_eq!(
        agentplane::keyring::ENVELOPE_FORMAT_VERSION,
        1,
        "keyring::ENVELOPE_FORMAT_VERSION"
    );
    #[cfg(feature = "opendal")]
    assert_eq!(
        agentplane::blob::TOMBSTONE_FORMAT_VERSION,
        1,
        "blob::TOMBSTONE_FORMAT_VERSION"
    );

    // `RecordKind::version()` is a method rather than a constant, so it is read
    // from a record rather than from a path.
    let known: &[&str] = &[
        "core/canon",
        "export",
        "grader_verdict",
        "keyring/envelope",
        "keyring/mod",
        "blob/opendal_store",
        "journal/record",
    ];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found: Vec<String> = Vec::new();
    let mut files = 0usize;
    let mut stack = vec![root.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("readable").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files += 1;
                let text = std::fs::read_to_string(&path).expect("readable");
                let rel = path
                    .strip_prefix(root.join("src"))
                    .unwrap_or(&path)
                    .with_extension("")
                    .display()
                    .to_string();
                // A durable format announces itself: a constant whose name ends
                // in FORMAT_VERSION, or the canonicalization rule's own.
                for line in text.lines() {
                    let l = line.trim();
                    if (l.starts_with("pub const") || l.starts_with("pub(super) const"))
                        && (l.contains("FORMAT_VERSION") || l.contains("VERSION: u16"))
                        && !known.iter().any(|k| rel.starts_with(k) || rel == *k)
                    {
                        found.push(format!("{rel}: {l}"));
                    }
                }
            }
        }
    }
    assert!(
        files > 50,
        "only {files} source files were scanned — the tree moved and this guard is now inert"
    );
    assert!(
        found.is_empty(),
        "these look like durable formats outside the closed enumeration: {found:?} — \
         a durable format belongs in the list the moment it exists, because the list \
         is what says an artifact at any other version is refused rather than lifted"
    );
}

/// **A versioned cryptographic domain is enumerated too, and is also at 1.**
///
/// The guard above scans for a constant whose name ends in `FORMAT_VERSION`,
/// which is the spelling a format uses when a reader dispatches on its version.
/// A digest domain carries its version a second way — inside the domain string
/// itself — and that spelling is invisible to a name scan, so a version on a
/// durable artifact could sit outside a list documented as closed.
///
/// Both kinds bind a digest to what it is a digest *of*. The difference is who
/// reads the version: a format's is read back and dispatched on, a domain's is
/// read by nobody, which is precisely why nothing else would catch it moving.
/// `calendar_digest` on `DeadlineRegistered` and the policy bundle on
/// `RunAdmitted` are both on records, so a change to either domain silently
/// re-values a field an audit compares across builds.
#[test]
fn every_versioned_crypto_domain_is_enumerated_and_at_version_one() {
    // The closed enumeration, with what each one separates.
    let known: &[&str] = &[
        "agentplane.policy.bundle.v1",      // PolicyBundleIdentity::digest
        "agentplane.calendar.wallclock.v1", // WallClock::digest
        "agentplane.task.justification.v1", // Justification::digest
        "agentplane.effect.key.v1",         // EffectKey::derive
        "io.github.hupe1980.agentplane/manifest/v1", // signature::DOMAIN_MANIFEST
        "io.github.hupe1980.agentplane/record/v1", // signature::DOMAIN_RECORD
        "io.github.hupe1980.agentplane/provenance/v1", // signature::DOMAIN_PROVENANCE
        "io.github.hupe1980.agentplane/grader-verdict/v1", // signature::DOMAIN_GRADER_VERDICT
    ];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut files = 0usize;
    let mut stack = vec![root.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("readable").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files += 1;
                let text = std::fs::read_to_string(&path).expect("readable");
                for domain in versioned_domains(&text) {
                    if !seen.contains(&domain) {
                        seen.push(domain.clone());
                    }
                    if !known.contains(&domain.as_str()) {
                        found.push(domain);
                    }
                }
            }
        }
    }

    assert!(
        files > 50,
        "only {files} source files were scanned — the tree moved and this guard is now inert"
    );
    assert!(
        found.is_empty(),
        "these are versioned cryptographic domains outside the closed enumeration: \
         {found:?} — a domain's version is read by nobody, so a list is the only \
         thing that can notice it move"
    );
    for domain in known {
        assert!(
            domain.ends_with("v1"),
            "{domain} is past version 1 — pre-freeze a shape change is a hard cut, \
             and a bumped domain advertises that digests under the old one are \
             still derivable"
        );
        assert!(
            seen.contains(&(*domain).to_owned()),
            "{domain} is enumerated here and defined nowhere in src/ — an entry \
             naming a domain that no longer exists makes the list read as checked \
             while it is stale"
        );
    }
}

/// Every `agentplane`-owned domain string in one file that ends in a version.
///
/// A domain this crate defines is prefixed with a name it owns, and a versioned
/// one ends in `.vN` or `/vN`. Scanned rather than matched with a regex: this
/// tree carries no regex dependency, and adding one to read five string
/// literals would pay a supply-chain cost to avoid a loop.
fn versioned_domains(text: &str) -> Vec<String> {
    const PREFIXES: &[&str] = &["agentplane.", "io.github.hupe1980.agentplane/"];
    let mut out = Vec::new();
    for line in text.lines() {
        // Comments name domains in prose; only a literal defines one.
        if line.trim_start().starts_with("//") {
            continue;
        }
        for prefix in PREFIXES {
            let mut rest = line;
            while let Some(at) = rest.find(prefix) {
                let tail = &rest[at..];
                let end = tail
                    .find(|c: char| !(c.is_ascii_alphanumeric() || "._/-".contains(c)))
                    .unwrap_or(tail.len());
                let candidate = &tail[..end];
                if let Some(version) = candidate.rsplit(['.', '/']).next()
                    && version.starts_with('v')
                    && version.len() > 1
                    && version[1..].chars().all(|c| c.is_ascii_digit())
                {
                    out.push(candidate.to_owned());
                }
                rest = &tail[end.max(1)..];
            }
        }
    }
    out
}

/// Source with every comment line removed.
///
/// Stripping comments before counting a mention is the whole reason the sweep
/// below finds anything: a method referenced only from a sibling's
/// `[peer_task](Self::peer_task)` link reads as *mentioned* to a naive scan and
/// is exercised by nobody.
fn code_without_comments(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("readable").flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn joined_code(paths: &[std::path::PathBuf]) -> String {
    paths
        .iter()
        .map(|p| code_without_comments(&std::fs::read_to_string(p).expect("readable")))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whole-word occurrences, so `peer_task` does not match `peer_tasks`.
fn whole_word_mentions(name: &str, haystack: &str) -> usize {
    haystack
        .match_indices(name)
        .filter(|(i, _)| {
            let before = haystack[..*i].chars().next_back();
            let after = haystack[i + name.len()..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
        .count()
}

/// Every `pub fn` in `src`, mapped to where it is declared and how many times.
///
/// A name declared more than once is a trait method with implementations; what
/// exercises it is the trait's callers, so it is not this sweep's business.
fn public_functions(
    src: &[std::path::PathBuf],
) -> std::collections::BTreeMap<String, (String, usize)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut declared = std::collections::BTreeMap::new();
    for path in src {
        // `testkit` is the seam that exists *for* consumers, so its surface is
        // legitimately called only from outside this repository.
        if path.to_string_lossy().contains("testkit") {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("readable");
        let body = text.split("#[cfg(test)]").next().unwrap_or(&text);
        for (n, line) in body.lines().enumerate() {
            let Some(rest) = line.trim_start().strip_prefix("pub ") else {
                continue;
            };
            let rest = rest.strip_prefix("async ").unwrap_or(rest);
            let rest = rest.strip_prefix("const ").unwrap_or(rest);
            let Some(rest) = rest.strip_prefix("fn ") else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if name.is_empty() {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .display()
                .to_string();
            declared
                .entry(name)
                .and_modify(|e: &mut (String, usize)| e.1 = usize::MAX)
                .or_insert_with(|| (format!("{rel}:{}", n + 1), 1));
        }
    }
    declared
}

/// **Every public function is exercised somewhere.**
///
/// This project's own bar is that an item is built when a check fails on its
/// removal. A `pub fn` that nothing in `src` calls and no test or example names
/// does not meet it: it compiles, it is documented, and deleting it breaks
/// nothing — which is the same evidence a reader has that it works.
///
/// The allowlist is empty on purpose. An entry is a claim that a function is
/// worth shipping and not worth checking, which is a claim worth having to
/// write down.
#[test]
fn every_public_function_is_called_or_tested_somewhere() {
    const ALLOWED: &[&str] = &[];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let (mut src, mut elsewhere) = (Vec::new(), Vec::new());
    rust_files(&root.join("src"), &mut src);
    rust_files(&root.join("tests"), &mut elsewhere);
    rust_files(&root.join("examples"), &mut elsewhere);

    let src_code = joined_code(&src);
    let outside = joined_code(&elsewhere);
    let declared = public_functions(&src);
    assert!(
        declared.len() > 200,
        "only {} public functions were found — the scan stopped matching and this \
         guard is now inert",
        declared.len()
    );

    let unexercised: Vec<String> = declared
        .iter()
        .filter(|(name, (_, count))| *count == 1 && !ALLOWED.contains(&name.as_str()))
        .filter(|(name, _)| {
            whole_word_mentions(name, &src_code) <= 1 && whole_word_mentions(name, &outside) == 0
        })
        .map(|(name, (site, _))| format!("{name} ({site})"))
        .collect();
    assert!(
        unexercised.is_empty(),
        "these public functions are called by nothing and named by no test or \
         example: {unexercised:#?} — each one's removal breaks nothing, which is \
         all the evidence a reader has that it works. Test it, delete it, or add \
         it to ALLOWED with the reason"
    );
}

/// **Every verb a remedy names is one the surface printing it has.**
///
/// `agentplane attention` and `GET /attention` exist to answer *does anything
/// here need a person*, and each names a remedy per condition — so a remedy
/// naming a verb its surface does not have is a diagnosis whose prescription
/// the diagnosing surface cannot fill. That is [I13](https://docs.rs/agentplane)
/// applied to verbs: the finding is findable and the fix is not.
///
/// It bit twice. `reconcile`, `reopen`, `abandon`, `acknowledge` and re-arming
/// were all HTTP-only while the terminal was told to perform them; and the API
/// then served the terminal's remedies — `replay`, `halt --lift`, `drill` — to
/// a dashboard that has none of those verbs.
///
/// So each remedy has two spellings, and each is held to its own surface: a
/// backticked word in a `cli:` remedy is an `agentplane` verb; a backticked
/// `METHOD /path` in an `http:` remedy is a route in the operator API's table,
/// and a backticked `agentplane <verb>` there names the terminal verb where
/// the API has none. A remedy with nothing to run must say `no verb:` — prose
/// that names no verb and does not say so reads as a remedy nobody can find.
#[test]
#[allow(clippy::too_many_lines)]
fn every_verb_an_attention_remedy_names_is_one_the_cli_has() {
    let remedies = read("src/runtime/attention.rs");
    let cli = read("src/bin/agentplane.rs");

    // The string literal after each `cli:` / `http:` field, with `\`-newline
    // continuations folded the way the compiler folds them.
    let literals = |field: &str| -> Vec<String> {
        let marker = format!("{field}: \"");
        let mut out = Vec::new();
        let mut rest = remedies.as_str();
        while let Some(at) = rest.find(&marker) {
            let body = &rest[at + marker.len()..];
            let mut text = String::new();
            let mut chars = body.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => {
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                            while chars.peek().is_some_and(|c| c.is_whitespace()) {
                                chars.next();
                            }
                        } else if let Some(escaped) = chars.next() {
                            text.push(escaped);
                        }
                    }
                    other => text.push(other),
                }
            }
            out.push(text);
            rest = &body[1..];
        }
        out
    };
    let backticked = |text: &str| -> Vec<String> {
        text.split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    };

    // clap derives the verb from the variant name, so the command list is the
    // enum: `    Reconcile(ReconcileArgs),` → `reconcile`.
    let commands = cli
        .lines()
        .skip_while(|l| !l.contains("enum Verb {"))
        .take_while(|l| !l.starts_with('}'))
        .filter_map(|l| {
            let t = l.trim();
            let head = t.split(['(', ',']).next()?;
            (!head.is_empty()
                && head.chars().next()?.is_ascii_uppercase()
                && head.chars().all(char::is_alphanumeric))
            .then(|| {
                // `ForgetAdmissions` → `forget-admissions`, clap's default.
                let mut out = String::new();
                for (i, c) in head.chars().enumerate() {
                    if c.is_ascii_uppercase() && i > 0 {
                        out.push('-');
                    }
                    out.push(c.to_ascii_lowercase());
                }
                out
            })
        })
        .collect::<Vec<_>>();
    assert!(
        commands.len() > 10,
        "this guard read {commands:?} as the command list — it is scanning the \
         wrong thing"
    );

    let routes: Vec<String> = operator_routes()
        .into_iter()
        .map(|(method, path)| format!("{method} {path}"))
        .collect();
    assert!(
        routes.len() > 10,
        "this guard read {routes:?} as the route table — it is scanning the wrong thing"
    );

    let cli_remedies = literals("cli");
    let http_remedies = literals("http");
    assert!(
        cli_remedies.len() >= 8 && cli_remedies.len() == http_remedies.len(),
        "this guard read {} terminal and {} API remedies — every condition has \
         both, and fewer than eight means it is scanning the wrong thing",
        cli_remedies.len(),
        http_remedies.len()
    );

    let mut problems = Vec::new();
    for remedy in &cli_remedies {
        let named = backticked(remedy);
        if named.is_empty() && !remedy.starts_with("no verb:") {
            problems.push(format!(
                "terminal remedy names no verb and does not say so: {remedy}"
            ));
        }
        for word in named {
            // `halt --lift` names a verb plus a flag; the verb is the part a
            // command list can answer for.
            let verb = word.split_whitespace().next().unwrap_or("");
            if !commands.iter().any(|c| c == verb) {
                problems.push(format!(
                    "terminal remedy runs `{word}`, and the CLI has no `{verb}`"
                ));
            }
        }
    }
    for remedy in &http_remedies {
        let named = backticked(remedy);
        if named.is_empty() && !remedy.starts_with("no verb:") {
            problems.push(format!(
                "API remedy names no route and does not say so: {remedy}"
            ));
        }
        for word in named {
            if let Some(verb) = word.strip_prefix("agentplane ") {
                let verb = verb.split_whitespace().next().unwrap_or("");
                if !commands.iter().any(|c| c == verb) {
                    problems.push(format!(
                        "API remedy sends the reader to `{word}`, and the CLI has no `{verb}`"
                    ));
                }
            } else if !routes.contains(&word) {
                problems.push(format!(
                    "API remedy names `{word}`, which is neither a route in the operator \
                     API nor an `agentplane` verb"
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "a surface that reports what needs a person and cannot perform the remedy \
         it names is a control nobody can reach during an incident:\n{problems:#?}\n\
         commands: {commands:?}\nroutes: {routes:?}"
    );
}

/// The example policy bundle names every action the crate can ask about.
///
/// `examples/serve-policy.cedar` is the only bundle this project ships, the one
/// `getting-started` hands a newcomer and the one `docker-smoke` runs, and its
/// comment block claims to be the complete vocabulary. Cedar denies what no
/// rule permits, so an action absent from a deployment's bundle is refused at
/// the point of use with the caller told only that it was declined — and
/// `preflight` cannot help, because it reports rules that fail to *evaluate*
/// and a rule nobody wrote evaluates fine.
///
/// That makes the claim load-bearing for whoever copies the file, and a
/// hand-written list is worth what checks it. The verbs whose absence costs
/// most are the incident ones — `halt.place`, `run.abandon`,
/// `effect.reconcile` — because that absence is found during the incident.
///
/// Both directions, because they fail differently. An action in the crate and
/// not in the file is a verb somebody will find denied; a token in the file
/// naming no action is a rule that silently never matches.
#[test]
fn the_example_bundle_names_every_action_the_crate_asks_about() {
    // The canonical list is `ALL`, not every declared constant: a constant
    // outside it is not part of the vocabulary the API offers.
    fn canonical(src: &str, prefix: &str) -> Vec<String> {
        let all = src.split("pub const ALL:").nth(1).expect("an ALL list");
        let all = &all[..all.find("];").expect("the end of ALL")];
        src.lines()
            .filter_map(|line| {
                let rest = line.trim().strip_prefix("pub const ")?;
                let (name, tail) = rest.split_once(':')?;
                let open = tail.find(&format!("\"{prefix}"))? + 1;
                let close = open + tail[open..].find('"')?;
                all.contains(name.trim())
                    .then(|| tail[open..close].to_owned())
            })
            .collect()
    }

    let bundle = read("examples/serve-policy.cedar");
    // The block that claims to be the complete vocabulary: the comment lines
    // from its heading to the first line that is not a comment. A rule naming
    // an action elsewhere in the file does not make the claim true.
    let vocabulary: String = bundle
        .lines()
        .skip_while(|l| !l.starts_with("// The complete vocabulary"))
        .take_while(|l| l.starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_ne!(
        vocabulary, "",
        "examples/serve-policy.cedar has no `// The complete vocabulary` block"
    );
    let mut expected = canonical(&read("src/api/mod.rs"), "api:");
    assert!(
        expected.len() > 20,
        "found {expected:?} — the extraction broke and this guard now proves nothing"
    );
    expected.extend(canonical(&read("src/api/a2a.rs"), "a2a:"));
    expected.extend(canonical(&read("src/api/agui.rs"), "agui:"));
    expected.extend(canonical(&read("src/api/webhook.rs"), "webhook:"));
    expected.extend(canonical(&read("src/tools/serve.rs"), "mcp:"));
    assert!(
        ["mcp:", "agui:", "webhook:"]
            .iter()
            .all(|surface| expected.iter().any(|a| a.starts_with(surface))),
        "a surface's actions were not extracted — the guard now proves nothing about them"
    );
    // The runtime's own three, taken from the type rather than from source:
    // `core` is unconditional, so nothing here depends on a feature.
    expected.extend(agentplane::core::ACTIONS.iter().map(|a| (*a).to_owned()));

    for action in &expected {
        assert!(
            vocabulary.contains(action.as_str()),
            "`{action}` is asked by this crate and is missing from the complete \
             vocabulary in examples/serve-policy.cedar — a bundle written from \
             that list denies it at the point of use"
        );
    }

    for token in bundle.split(|c: char| !(c.is_alphanumeric() || c == ':' || c == '.' || c == '_'))
    {
        // A bare `api:`, `a2a:`, `agui:`, `webhook:` or `mcp:` is the prose wildcard `api:*` with
        // the star eaten by the tokenizer, not a malformed action.
        let named = token
            .strip_prefix("api:")
            .or_else(|| token.strip_prefix("a2a:"))
            .or_else(|| token.strip_prefix("agui:"))
            .or_else(|| token.strip_prefix("webhook:"))
            .or_else(|| token.strip_prefix("mcp:"));
        assert!(
            named.is_none_or(str::is_empty) || expected.iter().any(|a| a == token),
            "examples/serve-policy.cedar names `{token}`, which is not an action \
             this crate asks about — a rule written over it never matches, and a \
             reader copying the list is told a verb exists that does not"
        );
    }
}

/// **No record kind's field may collide with the body's.**
///
/// `RecordKind` is `#[serde(flatten)]`ed into [`RecordBody`], so a variant's
/// field and a body field of the same name are one key on the wire. The rule
/// was written down — on `CaseBound`, naming `kind` and `case` — and it was a
/// comment on one variant about two of the body's seven fields.
///
/// The failure it does not prevent is worse than a dangling comment, because
/// **everything upstream of the read passes**. A variant with a `step` field
/// seals, hashes, lands in the golden corpus, and is re-derived by the second
/// implementation of the published format — all of which read the bytes the
/// writer produced. The collision only surfaces when something deserialises a
/// record back into its own type, where `step` is a `StepId` and the variant's
/// value is a map: *invalid type: map, expected u32*, from a format whose whole
/// job is to be readable by strangers.
///
/// So the rule is checked rather than remembered, against **every** body field
/// and every variant.
#[test]
fn no_record_kind_field_collides_with_the_record_body() {
    let src = read("src/journal/record.rs");

    let body_start = src
        .find("pub struct RecordBody {")
        .expect("the RecordBody struct");
    let body_end = src[body_start..].find("\n}\n").expect("end of struct") + body_start;
    let body_fields: Vec<String> = src[body_start..body_end]
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("pub ")?
                .split(':')
                .next()
                .map(str::to_owned)
        })
        .filter(|f| !f.is_empty())
        .collect();
    assert!(
        body_fields.len() > 5,
        "found {body_fields:?} — the guard is reading the wrong span rather than passing"
    );

    let enum_start = src
        .find("pub enum RecordKind {")
        .expect("the RecordKind enum");
    let enum_end = src[enum_start..].find("\n}\n").expect("end of enum") + enum_start;
    let body = &src[enum_start..enum_end];

    // Variant fields sit at eight spaces; variant names at four. Doc lines and
    // attributes are skipped by the first-character test, as in the sibling
    // guard over `RunStatus`.
    let mut variant = String::new();
    let mut collisions: Vec<String> = Vec::new();
    for line in body.lines() {
        if let Some(code) = line.strip_prefix("    ")
            && !code.starts_with(' ')
            && code.starts_with(char::is_uppercase)
        {
            variant = code
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
        }
        let Some(code) = line.strip_prefix("        ") else {
            continue;
        };
        if code.starts_with(' ') || !code.starts_with(char::is_lowercase) {
            continue;
        }
        let field: String = code
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if body_fields.contains(&field) || field == "kind" {
            collisions.push(format!("RecordKind::{variant}.{field}"));
        }
    }

    assert!(
        collisions.is_empty(),
        "these fields are flattened onto a body field of the same name, so the two \
         are one key on the wire — the record seals, hashes and re-derives, and \
         fails only when something reads it back into its own type:\n  {}",
        collisions.join("\n  ")
    );
}

/// **The offline policy check reads a file, and nothing else.**
///
/// Its report is about history and must not become a way back into it: a
/// check that opened a store could write, take a lease or be pointed at a
/// live plane, and one that held a client could reach the network. The key
/// ring is the one seam it may hold, and only when its caller hands one over.
#[test]
fn the_policy_check_imports_no_store_or_client() {
    const FORBIDDEN: &[&str] = &[
        "JournalStore",
        "CaseStore",
        "EventStore",
        "TaskStore",
        "TimerStore",
        "BlobStore",
        "Lease",
        "ToolClient",
        "reqwest",
        "crate::store",
        "crate::api",
        "crate::runtime",
        "std::fs",
        "std::net",
        "tokio::",
    ];
    let code = code_only(&read("src/policy/check.rs"));
    // Shape 3: a guard over an empty or moved file prohibits nothing.
    assert!(
        code.contains("pub async fn run") && code.contains("fn read_export"),
        "this guard is not reading the policy check"
    );
    for needle in FORBIDDEN {
        assert!(
            !code.contains(needle),
            "src/policy/check.rs names `{needle}` — the offline check opens no store \
             and holds no client"
        );
    }
}

/// **The grant report reads an export and opens nothing else.**
///
/// It answers from a file a reviewer holds; one that opened a store or held a
/// client would be the plane query the export stands in for.
#[test]
fn the_grant_report_imports_no_store_or_client() {
    const FORBIDDEN: &[&str] = &[
        "JournalStore",
        "CaseStore",
        "EventStore",
        "TaskStore",
        "TimerStore",
        "BlobStore",
        "MemoryStore",
        "Lease",
        "ToolClient",
        "reqwest",
        "crate::store",
        "crate::api",
        "crate::runtime",
        "crate::manifest::registry",
        "std::fs",
        "std::net",
        "tokio::",
    ];
    let code = code_only(&read("src/grants.rs"));
    assert!(
        code.contains("pub async fn run"),
        "this guard is not reading the grant report"
    );
    for needle in FORBIDDEN {
        assert!(
            !code.contains(needle),
            "src/grants.rs names `{needle}` — the grant report opens no store and holds \
             no client"
        );
    }
}

/// **Nothing that executes a run can reach the offline check.**
///
/// Replay does not re-judge history under current policy, and the check is
/// exactly that judgement: reachable from the executor, a policy edit could
/// change what a resumed run does.
#[test]
fn the_policy_check_is_reachable_from_no_executor_path() {
    let sources = walk("src/runtime");
    assert!(
        sources.len() > 10,
        "only {} runtime sources were found, so this guard is reading the wrong \
         directory rather than passing",
        sources.len()
    );
    for path in sources {
        let code = code_only(&read(&path));
        assert!(
            !code.contains("policy::check"),
            "{path} names the offline policy check, which no executor path may reach"
        );
    }
}

/// **The dev page's script inserts text only.**
///
/// Every string on that page came from a journal, and a journal holds
/// whatever a model, a tool or a counterparty wrote. So the script reaches the
/// document through `textContent` and nothing else: no HTML-parsing sink, no
/// code from a string, no handler attribute, and no link or source taken from
/// data — the one link it makes is to a blob it built itself.
///
/// A vocabulary check, so it proves the script does not *name* a sink, not
/// that nothing reaches one; the headless browser smoke loads the page over
/// hostile records and is the check on the claim.
#[test]
fn the_dev_page_script_inserts_text_only() {
    let script = read("src/api/dev/app.js");
    assert!(
        script.contains("textContent"),
        "the dev page script is empty or moved — this guard read nothing"
    );
    for sink in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "Function(",
        "setAttribute(",
        "srcdoc",
        "javascript:",
        ".src =",
        "createContextualFragment",
        "DOMParser",
    ] {
        assert!(
            !script.contains(sink),
            "src/api/dev/app.js names `{sink}`; insert plane data with textContent only"
        );
    }
    for (at, _) in script.match_indices(".href =") {
        assert!(
            script[at..].starts_with(".href = URL.createObjectURL("),
            "src/api/dev/app.js sets a link from something other than a blob it built"
        );
    }
    let page = read("src/api/dev/index.html");
    let handler = page.match_indices(" on").any(|(at, _)| {
        let rest = &page[at + 3..];
        let name = rest.len()
            - rest
                .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                .len();
        name > 0 && rest[name..].starts_with('=')
    });
    assert!(
        !page.contains("<script>") && !page.contains("<style") && !handler,
        "the dev page shell carries inline script, style or a handler attribute"
    );
}

/// **Every model call the runtime builds is observed, or is not the agent
/// speaking.**
///
/// The observer is attached per call. A new site that forgets it leaves a
/// surface quiet for that path alone, and one attached to a plan or to memory
/// formation shows a person working data as the agent's answer.
#[test]
fn every_model_call_the_runtime_builds_is_observed() {
    /// Functions whose calls produce data the run works with.
    const NOT_THE_ANSWER: &[&str] = &["planned", "compact", "form_memories"];
    let mut observed = 0;
    let mut quiet = std::collections::BTreeSet::new();
    for file in walk("src/runtime") {
        let text = read(&file);
        let code: Vec<&str> = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        let code = code.join("\n");
        for (start, _) in code.match_indices("ModelCall::new(") {
            let function = code[..start]
                .rsplit_once(" fn ")
                .and_then(|(_, rest)| rest.split(['(', '<']).next())
                .unwrap_or_default();
            let window = &code[start..code.len().min(start + 400)];
            let attached = window.contains(".observed_by(");
            if NOT_THE_ANSWER.contains(&function) {
                assert!(
                    !attached,
                    "{file}: `{function}` forwards working data as the agent's words"
                );
                quiet.insert(function.to_owned());
            } else {
                assert!(
                    attached,
                    "{file}: the ModelCall built in `{function}` does not attach the \
                     plane's stream observer with `.observed_by(..)`"
                );
                observed += 1;
            }
        }
    }
    assert!(observed >= 3, "found {observed} observed model-call sites");
    assert_eq!(
        quiet.len(),
        NOT_THE_ANSWER.len(),
        "a function listed as not answering builds no model call any more: {quiet:?}"
    );
}

/// The embedded store runs on a redb feature set its authors support.
///
/// Experimental features carry no compatibility promise, and this one holds
/// the journal.
#[test]
fn the_embedded_store_uses_no_experimental_feature() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("Cargo.toml");
    let line = manifest
        .lines()
        .find(|l| l.starts_with("redb = "))
        .expect("the redb dependency");
    assert!(!line.contains("experimental"), "{line}");
}
