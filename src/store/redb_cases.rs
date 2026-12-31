//! Case storage on redb.
//!
//! Two constraints carry the correctness here, and on redb both are the *shape*
//! of a key rather than a declaration a migration could drop:
//!
//! * [`CORR_OPEN`] is keyed by `(namespace, value)` and holds only open cases.
//!   "One open case per business key" is therefore inexpressible to violate —
//!   which is what stops two concurrent inbound messages fragmenting a process
//!   across two cases, with its obligations tracked in neither.
//! * [`DEADLINES_DUE`] is keyed by the instant an obligation first needs
//!   attention, so the sweep is a range scan rather than a table scan that
//!   quietly stops finishing on time at a hundred thousand open obligations.
//!
//! Secondary indexes are written in the **same** transaction as the row they
//! describe. redb is atomic across tables, so an index cannot be left
//! describing a row that was never committed.

use async_trait::async_trait;
use redb::{ReadableTable, TableDefinition};
use serde_json::Value;

use crate::case::{
    CaseCensus, CaseStore, Correlation, HeldCase, canonical_keys, one_case, same_kind,
};
use crate::core::{
    BreachNote, Case, CaseId, CaseStatus, CaseVersion, CorrelationKey, Deadline, DeadlineState,
    Digest, LegalHold, RunId, StoreError, Timestamp,
};

use super::redb::{MAX_STR, RedbStore, be, begin_write, decoded};

/// A hold row, or corruption.
///
/// A hold this build cannot read is a preservation order it would otherwise
/// walk straight past, which from the outside is indistinguishable from one
/// that was released — so an unreadable row refuses rather than defaults.
fn decode_hold(row: &str) -> Result<super::HoldRow, StoreError> {
    serde_json::from_str(row).map_err(|e| StoreError::Corrupt {
        seq: 0,
        detail: format!(
            "case_legal_holds holds a row this build cannot read ({e}) — refusing rather \
             than letting a retention pass reach a matter somebody preserved"
        ),
    })
}

/// What a case row holds: `kind`, `status`, `state`, `version`, `opened_at`.
type CaseRow<'a> = (&'a str, &'a str, &'a str, u64, i64);

/// `(tenant, case_id) -> `[`CaseRow`].
const CASES: TableDefinition<(&str, &str), CaseRow<'static>> = TableDefinition::new("cases");

/// `tenant -> the last drill's verdict`, one row that the latest write
/// replaces. A history of rehearsals is a different artifact and a larger
/// promise than the question an audit asks.
const LAST_DRILL: TableDefinition<&str, &str> = TableDefinition::new("case_last_drill");

/// `(tenant, namespace, value) -> case_id`, open cases only. One open case per key.
/// The tenant leads: a correlation key is a *business* value, and two tenants
/// will legitimately use the same one. Without it, one tenant's run joins
/// another tenant's case.
const CORR_OPEN: TableDefinition<(&str, &str, &str), &str> = TableDefinition::new("case_corr_open");

/// `(case_id, namespace, value) -> ()`, every key a case ever claimed.
const CORR_ALL: TableDefinition<(&str, &str, &str, &str), ()> =
    TableDefinition::new("case_corr_all");

/// `(case_id, written_at, digest) -> ()`, the blobs a case produced.
///
/// Keyed by time so erasure walks a case's artifacts in the order they were
/// created, and so the key is unique even when one case stores identical bytes
/// at two different moments — the digest alone would collide, which is correct
/// for storage and wrong for an index that has to enumerate.
const CASE_BLOBS: TableDefinition<(&str, &str, i64, &[u8]), ()> =
    TableDefinition::new("case_blobs");

/// `(case_id, seq) -> run_id`, in attachment order.
const CASE_RUNS: TableDefinition<(&str, &str, u64), &str> = TableDefinition::new("case_runs");

/// `(case_id, run_id) -> seq`, so attaching twice is idempotent.
const CASE_RUN_SEEN: TableDefinition<(&str, &str, &str), u64> =
    TableDefinition::new("case_run_seen");

/// `(tenant, case_id, name)` -> the obligation, and whoever has accounted for it.
///
/// The account rides on the obligation's own row rather than a second table:
/// they are written in one transaction and read in one place, so there is no
/// pair to disagree about whether a breach is still on the listing.
type DeadlineRow<'a> = (i64, &'a [u8], i64, u8, &'a str, u8, i64, &'a str, &'a str);

const DEADLINES: TableDefinition<(&str, &str, &str), DeadlineRow<'static>> =
    TableDefinition::new("case_deadlines");

/// `(trigger_at, case_id, name) -> resolved_at`, pending and warned only.
///
/// Keyed by when the obligation next needs looking at — see [`trigger_at`]:
/// `min(resolved_at, warn_at)` while pending, `resolved_at` once warned.
/// Keying a pending obligation on `resolved_at` alone would hide a deadline
/// whose warning has passed but whose due date has not, which is exactly the
/// one a warning exists to surface early.
const DEADLINES_DUE: TableDefinition<(&str, i64, &str, &str), i64> =
    TableDefinition::new("case_deadlines_due");

/// `(resolved_at, case_id, name) -> ()`, breached and unaccounted for.
///
/// An index rather than a filter over the primary, on the same terms
/// [`DEADLINES_DUE`] earns its upkeep: the obligation gauge reads it every
/// sweep tick, and a gauge computed by scanning every obligation a deployment
/// has ever registered gets slower exactly as the deployment gets busier. It is
/// written in the transaction that writes the state it reflects, so the two
/// cannot disagree.
const DEADLINES_UNACCOUNTED: TableDefinition<(&str, i64, &str, &str), ()> =
    TableDefinition::new("case_deadlines_unaccounted");

/// `(tenant, case_id, name) -> ()`, breaches applied whose account the sweep
/// has not yet written. Set by `breach_deadline` in its transaction, cleared by
/// `mark_breach_noted`.
const DEADLINES_UNNOTED: TableDefinition<(&str, &str, &str), ()> =
    TableDefinition::new("case_deadlines_unnoted");

/// `(opened_at, case_id) -> ()`, cases that are not closed.
///
/// Carries the census: the count is the table's length and the oldest is its
/// first entry, so the two cannot disagree about which cases were open.
const CASES_OPEN: TableDefinition<(&str, i64, &str), ()> = TableDefinition::new("cases_open");

/// `(status, -opened_at, case_id) -> ()`. The negated stamp puts newest first
/// under redb's ascending iteration, which is the order the worklist wants.
const CASES_BY_STATUS: TableDefinition<(&str, &str, i64, &str), ()> =
    TableDefinition::new("cases_by_status");

/// `(tenant, case_id) -> (placed_at, reason)`. The hold itself.
const CASE_HOLDS: TableDefinition<(&str, &str), (i64, &str)> =
    TableDefinition::new("case_legal_holds");

/// `(tenant, placed_at, case_id) -> ()`. **Not** negated, unlike
/// [`CASES_BY_STATUS`]: this listing is ascending on purpose, because
/// `release_hold` empties it and the oldest unlifted hold is the one somebody
/// needs to ask about.
const CASE_HOLDS_BY_TIME: TableDefinition<(&str, i64, &str), ()> =
    TableDefinition::new("case_legal_holds_by_time");

/// `(tenant, case_id) -> (at, reason, complete)`. The erasure record, written
/// before anything is destroyed and never removed; every write that would put
/// data back into the case reads it inside its own transaction.
const CASE_ERASURES: TableDefinition<(&str, &str), (i64, &str, bool)> =
    TableDefinition::new("case_erasures");

/// The erasure record on `case`, read inside `w` so the decision built on it
/// commits with the transaction that read it.
fn erasure_in(
    w: &redb::WriteTransaction,
    tenant: &str,
    case: &str,
) -> Result<Option<crate::case::Erasure>, StoreError> {
    let t = w.open_table(CASE_ERASURES).map_err(|e| be(&e))?;
    let row = t.get((tenant, case)).map_err(|e| be(&e))?.map(|v| {
        let (at, reason, complete) = v.value();
        (at, reason.to_owned(), complete)
    });
    row.map(|(at, reason, complete)| {
        Ok(crate::case::Erasure {
            at: from_ts(at)?,
            reason,
            complete,
        })
    })
    .transpose()
}

/// Refuse a write that would put data back into an erased case.
fn refuse_erased(w: &redb::WriteTransaction, tenant: &str, case: &str) -> Result<(), StoreError> {
    match erasure_in(w, tenant, case)? {
        Some(erasure) => Err(crate::case::case_erased(case, &erasure)),
        None => Ok(()),
    }
}

/// The status of `case`, read inside `w`, or the refusal for one that is not
/// there. A child row under a missing case is reachable by nothing.
fn status_in(
    w: &redb::WriteTransaction,
    tenant: &str,
    case: &str,
) -> Result<CaseStatus, StoreError> {
    let status = w
        .open_table(CASES)
        .map_err(|e| be(&e))?
        .get((tenant, case))
        .map_err(|e| be(&e))?
        .map(|v| v.value().1.to_owned());
    status_from(&status.ok_or_else(|| StoreError::NotFound(case.to_owned()))?)
}

/// Every open case one of `keys` names, in key order.
fn open_matches(
    corr_open: &impl ReadableTable<(&'static str, &'static str, &'static str), &'static str>,
    tenant: &str,
    keys: &[CorrelationKey],
) -> Result<Vec<(CorrelationKey, CaseId)>, StoreError> {
    let mut out = Vec::new();
    for k in keys {
        if let Some(v) = corr_open
            .get((tenant, k.namespace.as_str(), k.value.as_str()))
            .map_err(|e| be(&e))?
        {
            out.push((k.clone(), parse_case_id(v.value())?));
        }
    }
    Ok(out)
}

/// Claim for `case` every one of `keys` no open case holds, inside `w`.
fn claim_keys(
    w: &redb::WriteTransaction,
    tenant: &str,
    case: &str,
    keys: &[CorrelationKey],
) -> Result<(), StoreError> {
    let mut corr_open = w.open_table(CORR_OPEN).map_err(|e| be(&e))?;
    let mut corr_all = w.open_table(CORR_ALL).map_err(|e| be(&e))?;
    for k in keys {
        let (ns, value) = (k.namespace.as_str(), k.value.as_str());
        if corr_open
            .get((tenant, ns, value))
            .map_err(|e| be(&e))?
            .is_some()
        {
            continue;
        }
        corr_open
            .insert((tenant, ns, value), case)
            .map_err(|e| be(&e))?;
        corr_all
            .insert((tenant, case, ns, value), ())
            .map_err(|e| be(&e))?;
    }
    Ok(())
}

fn ts(t: Timestamp) -> i64 {
    t.unix_timestamp()
}

fn from_ts(v: i64) -> Result<Timestamp, StoreError> {
    Timestamp::from_unix_timestamp(v).map_err(|e| StoreError::Corrupt {
        seq: 0,
        detail: format!("unrepresentable timestamp {v}: {e}"),
    })
}

fn status_from(s: &str) -> Result<CaseStatus, StoreError> {
    decoded("case status", s, CaseStatus::parse(s))
}

fn deadline_state_from(s: &str) -> Result<DeadlineState, StoreError> {
    decoded("deadline state", s, DeadlineState::parse(s))
}

/// Whether an obligation is still outstanding, and therefore indexed for the
/// sweep and blocking closure.
///
/// Takes the stored spelling because every caller holds a row, not a decoded
/// obligation; the rule itself is [`DeadlineState::is_open`], and an
/// unrecognised state is outstanding — an index that quietly dropped a row it
/// could not read would let a damaged obligation pass `close`.
fn is_outstanding(state: &str) -> bool {
    DeadlineState::parse(state).is_none_or(DeadlineState::is_open)
}

/// Whether a stored obligation is a breach nobody has accounted for.
///
/// Takes the stored spelling and the column for the same reason
/// [`is_outstanding`] does — every writer here holds a row rather than a
/// decoded obligation — and defers to [`DeadlineState::is_unaccounted`], which
/// is where the rule lives. A state this build cannot spell is not `Breached`
/// and so is not on the listing; the row is still outstanding by
/// [`is_outstanding`], which is the half that fails closed.
fn unaccounted(state: &str, has_ack: u8) -> bool {
    DeadlineState::parse(state).is_some_and(|s| s.is_unaccounted(has_ack != 0))
}

/// One obligation's row, owned: `(resolved, digest, warn, has_warn, state,
/// has_ack, ack_at, by, note)`.
type OwnedDeadline = (i64, Vec<u8>, i64, u8, String, u8, i64, String, String);

fn deadline_row(
    w: &redb::WriteTransaction,
    tenant: &str,
    key: &str,
    name: &str,
) -> Result<Option<OwnedDeadline>, StoreError> {
    let d = w.open_table(DEADLINES).map_err(|e| be(&e))?;
    let row = d.get((tenant, key, name)).map_err(|e| be(&e))?.map(|v| {
        let (res, dig, warn, has, st, has_ack, at, by, note) = v.value();
        (
            res,
            dig.to_vec(),
            warn,
            has,
            st.to_owned(),
            has_ack,
            at,
            by.to_owned(),
            note.to_owned(),
        )
    });
    Ok(row)
}

/// Move one obligation to `state` and keep both indexes in step, in the
/// caller's transaction.
fn move_deadline(
    w: &redb::WriteTransaction,
    tenant: &str,
    key: &str,
    name: &str,
    row: &OwnedDeadline,
    state: DeadlineState,
) -> Result<(), StoreError> {
    let (resolved, digest, warn, has_warn, was, has_ack, ack_at, by, note) = row;
    let to = state.as_str();

    // How an obligation ended is not editable. `cx.meet_deadline` reaches this
    // from a skill, so without the check a run that answered late would take
    // the miss off the operator's listing and out of the row at once.
    let from = deadline_state_from(was)?;
    if !from.may_become(state) {
        return Err(StoreError::DeadlineFinal {
            case: key.to_owned(),
            obligation: name.to_owned(),
            from: was.clone(),
            to: to.to_owned(),
        });
    }
    w.open_table(DEADLINES)
        .map_err(|e| be(&e))?
        .insert(
            (tenant, key, name),
            (
                *resolved,
                digest.as_slice(),
                *warn,
                *has_warn,
                to,
                *has_ack,
                *ack_at,
                by.as_str(),
                note.as_str(),
            ),
        )
        .map_err(|e| be(&e))?;

    // The sweep index tracks outstanding obligations only, keyed by when each
    // next needs attention, and it is updated in the same transaction as the
    // state it reflects.
    let warn_opt = (*has_warn == 1).then_some(*warn);
    let before = trigger_at(was, *resolved, warn_opt);
    let after = trigger_at(to, *resolved, warn_opt);
    let mut due = w.open_table(DEADLINES_DUE).map_err(|e| be(&e))?;
    let (listed, lists) = (is_outstanding(was), is_outstanding(to));
    if listed && (!lists || before != after) {
        due.remove((tenant, before, key, name))
            .map_err(|e| be(&e))?;
    }
    if lists && (!listed || before != after) {
        due.insert((tenant, after, key, name), *resolved)
            .map_err(|e| be(&e))?;
    }
    drop(due);
    reindex_unaccounted(
        w,
        tenant,
        key,
        name,
        *resolved,
        unaccounted(was, *has_ack),
        unaccounted(to, *has_ack),
    )
}

/// Keep [`DEADLINES_UNACCOUNTED`] in step with one obligation's row, inside the
/// transaction that writes it.
fn reindex_unaccounted(
    w: &redb::WriteTransaction,
    tenant: &str,
    case: &str,
    name: &str,
    resolved: i64,
    was: bool,
    now: bool,
) -> Result<(), StoreError> {
    if was == now {
        return Ok(());
    }
    let mut t = w.open_table(DEADLINES_UNACCOUNTED).map_err(|e| be(&e))?;
    if now {
        t.insert((tenant, resolved, case, name), ())
            .map_err(|e| be(&e))?;
    } else {
        t.remove((tenant, resolved, case, name))
            .map_err(|e| be(&e))?;
    }
    Ok(())
}

/// Re-claim a reopened case's correlation keys.
///
/// [`close`] releases them so a genuinely new matter about the same entity opens
/// a fresh case; a case that leaves `Closed` has to take back the ones still
/// free, or it comes back as a matter no inbound message can ever correlate to
/// — live-looking and unreachable, which is the drift `close` exists to
/// prevent, read backwards.
///
/// A key another case has since claimed is **left where it is**. The identifier
/// belongs to whichever matter is open for it now, and a reopening that took one
/// back would silently redirect that matter's traffic.
///
/// [`close`]: crate::case::CaseStore::close
fn reclaim_correlation(
    w: &redb::WriteTransaction,
    tenant: &str,
    case: &str,
) -> Result<(), StoreError> {
    let mut mine: Vec<(String, String)> = Vec::new();
    {
        let corr_all = w.open_table(CORR_ALL).map_err(|e| be(&e))?;
        for e in corr_all
            .range((tenant, case, "", "")..=(tenant, case, MAX_STR, MAX_STR))
            .map_err(|e| be(&e))?
        {
            let (k, _) = e.map_err(|e| be(&e))?;
            let (_, _, ns, v) = k.value();
            mine.push((ns.to_owned(), v.to_owned()));
        }
    }
    let mut corr_open = w.open_table(CORR_OPEN).map_err(|e| be(&e))?;
    for (ns, v) in mine {
        if corr_open
            .get((tenant, ns.as_str(), v.as_str()))
            .map_err(|e| be(&e))?
            .is_none()
        {
            corr_open
                .insert((tenant, ns.as_str(), v.as_str()), case)
                .map_err(|e| be(&e))?;
        }
    }
    Ok(())
}

/// The account's four columns, present or absent.
///
/// One encoder so the four writers of a deadline row cannot spell absence four
/// ways — `has_ack` is what says whether the rest mean anything, exactly as
/// `has_warn` does for `warn_at`.
/// The `by` column holds the whole operator — actor and basis — as JSON, so an
/// account of a breach carries what established the name as every other
/// operator act does.
fn ack_columns(note: Option<&BreachNote>) -> Result<(u8, i64, String, &str), StoreError> {
    note.map_or(Ok((0, 0, String::new(), "")), |n| {
        let by = serde_json::to_string(&n.by).map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok((1, ts(n.at), by, n.note.as_str()))
    })
}

/// When an obligation next needs attention: the earlier of its warning and its
/// due instant while pending, and its due instant once it has warned.
///
/// A warned obligation keyed at its warning instant stays at the head of the
/// sweep's ascending scan until it comes due, and a page of those hides a
/// pending obligation that is already overdue behind them.
fn trigger_at(state: &str, resolved_at: i64, warn_at: Option<i64>) -> i64 {
    if state == DeadlineState::Warned.as_str() {
        return resolved_at;
    }
    warn_at.map_or(resolved_at, |w| w.min(resolved_at))
}

fn parse_case_id(id: &str) -> Result<CaseId, StoreError> {
    CaseId::parse(id).map_err(|e| StoreError::Corrupt {
        seq: 0,
        detail: format!("bad case id '{id}': {e}"),
    })
}

fn build_deadline(case: &str, name: &str, row: DeadlineRow<'_>) -> Result<Deadline, StoreError> {
    let (resolved_at, digest, warn_at, has_warn, state, has_ack, ack_at, by, note) = row;
    let bytes: [u8; 32] = digest.try_into().map_err(|_| StoreError::Corrupt {
        seq: 0,
        detail: "stored calendar digest is not 32 bytes".into(),
    })?;
    Ok(Deadline {
        case: parse_case_id(case)?,
        name: name.to_owned(),
        resolved_at: from_ts(resolved_at)?,
        calendar_digest: Digest::from_bytes(bytes),
        warn_at: if has_warn == 1 {
            Some(from_ts(warn_at)?)
        } else {
            None
        },
        state: deadline_state_from(state)?,
        acknowledged: if has_ack == 1 {
            Some(BreachNote {
                by: serde_json::from_str(by).map_err(|e| StoreError::Corrupt {
                    seq: 0,
                    detail: format!("a breach account this build cannot attribute: {e}"),
                })?,
                note: note.to_owned(),
                at: from_ts(ack_at)?,
            })
        } else {
            None
        },
    })
}

/// Create every case table, so a read on a fresh database is a miss rather than
/// a missing-table error.
///
/// redb creates a table on first *write*, so `case()` reading `CASE_RUNS` for a
/// case with no runs yet would otherwise fail rather than return an empty list.
pub(super) fn create_tables(w: &redb::WriteTransaction) -> Result<(), StoreError> {
    w.open_table(CASES).map_err(super::redb::table_error)?;
    w.open_table(CORR_OPEN).map_err(super::redb::table_error)?;
    w.open_table(CORR_ALL).map_err(super::redb::table_error)?;
    w.open_table(DEADLINES_UNACCOUNTED)
        .map_err(super::redb::table_error)?;
    w.open_table(DEADLINES_UNNOTED)
        .map_err(super::redb::table_error)?;
    w.open_table(CASE_RUNS).map_err(super::redb::table_error)?;
    w.open_table(CASE_BLOBS).map_err(super::redb::table_error)?;
    w.open_table(CASE_RUN_SEEN)
        .map_err(super::redb::table_error)?;
    w.open_table(DEADLINES).map_err(super::redb::table_error)?;
    w.open_table(DEADLINES_DUE)
        .map_err(super::redb::table_error)?;
    w.open_table(CASES_OPEN).map_err(super::redb::table_error)?;
    w.open_table(CASES_BY_STATUS)
        .map_err(super::redb::table_error)?;
    w.open_table(CASE_HOLDS).map_err(super::redb::table_error)?;
    w.open_table(CASE_HOLDS_BY_TIME)
        .map_err(super::redb::table_error)?;
    w.open_table(CASE_ERASURES)
        .map_err(super::redb::table_error)?;
    Ok(())
}

impl RedbStore {
    /// Remove the hold on `case` in one write — any hold when `expected` is
    /// `None`, and only that hold when it is `Some`.
    async fn remove_hold(
        &self,
        case: CaseId,
        expected: Option<LegalHold>,
    ) -> Result<bool, StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let released = {
                let c = w.open_table(CASES).map_err(|e| be(&e))?;
                if c.get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .is_none()
                {
                    return Err(StoreError::NotFound(key));
                }
                let mut h = w.open_table(CASE_HOLDS).map_err(|e| be(&e))?;
                let current = h
                    .get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (at, row) = v.value();
                        (at, row.to_owned())
                    });
                let at = match (current, &expected) {
                    (Some((at, row)), Some(expected)) => {
                        let row = decode_hold(&row)?;
                        let same = at == ts(expected.placed_at)
                            && row.reason == expected.reason
                            && row.by == expected.by;
                        same.then_some(at)
                    }
                    (current, _) => current.map(|(at, _)| at),
                };
                match at {
                    Some(at) => {
                        h.remove((tenant.as_str(), key.as_str()))
                            .map_err(|e| be(&e))?;
                        let mut idx = w.open_table(CASE_HOLDS_BY_TIME).map_err(|e| be(&e))?;
                        idx.remove((tenant.as_str(), at, key.as_str()))
                            .map_err(|e| be(&e))?;
                        true
                    }
                    None => false,
                }
            };
            w.commit().map_err(|e| be(&e))?;
            Ok(released)
        })
        .await
    }
}

#[async_trait]
impl CaseStore for RedbStore {
    fn tenant(&self) -> &str {
        self.tenant_str()
    }

    async fn correlate(&self, keys: &[CorrelationKey]) -> Result<Option<CaseId>, StoreError> {
        let tenant = self.tenant_name();
        if keys.is_empty() {
            return Ok(None);
        }
        let keys = canonical_keys(keys);
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let t = r.open_table(CORR_OPEN).map_err(|e| be(&e))?;
            one_case(&open_matches(&t, &tenant, &keys)?)
        })
        .await
    }

    async fn correlate_or_open(
        &self,
        kind: &str,
        keys: &[CorrelationKey],
        at: Timestamp,
    ) -> Result<Correlation, StoreError> {
        let tenant = self.tenant_name();
        let kind = kind.to_owned();
        let keys = canonical_keys(keys);
        let id = CaseId::generate();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            // Computed inside a scope so every table borrow is released before
            // the commit below; redb takes the transaction by value.
            let outcome = {
                // Looked up inside the write transaction, so a concurrent
                // opener cannot slip between the check and the insert.
                let named = {
                    let corr_open = w.open_table(CORR_OPEN).map_err(|e| be(&e))?;
                    one_case(&open_matches(&corr_open, &tenant, &keys)?)?
                };

                if let Some(found) = named {
                    let case = found.to_string();
                    let has = w
                        .open_table(CASES)
                        .map_err(|e| be(&e))?
                        .get((tenant.as_str(), case.as_str()))
                        .map_err(|e| be(&e))?
                        .map(|v| v.value().0.to_owned())
                        .ok_or_else(|| StoreError::Corrupt {
                            seq: 0,
                            detail: format!(
                                "a correlation key names case {case}, which has no row"
                            ),
                        })?;
                    same_kind(found, &has, &kind)?;
                    claim_keys(&w, &tenant, &case, &keys)?;
                    Correlation::Attached(found)
                } else {
                    let case = id.to_string();
                    w.open_table(CASES)
                        .map_err(|e| be(&e))?
                        .insert(
                            (tenant.as_str(), case.as_str()),
                            (
                                kind.as_str(),
                                CaseStatus::Open.as_str(),
                                "null",
                                0u64,
                                ts(at),
                            ),
                        )
                        .map_err(|e| be(&e))?;
                    claim_keys(&w, &tenant, &case, &keys)?;

                    w.open_table(CASES_OPEN)
                        .map_err(|e| be(&e))?
                        .insert((tenant.as_str(), ts(at), case.as_str()), ())
                        .map_err(|e| be(&e))?;
                    w.open_table(CASES_BY_STATUS)
                        .map_err(|e| be(&e))?
                        .insert(
                            (
                                tenant.as_str(),
                                CaseStatus::Open.as_str(),
                                -ts(at),
                                case.as_str(),
                            ),
                            (),
                        )
                        .map_err(|e| be(&e))?;

                    Correlation::Opened(id)
                }
            };
            w.commit().map_err(|e| be(&e))?;
            Ok(outcome)
        })
        .await
    }

    async fn case(&self, id: CaseId) -> Result<Option<Case>, StoreError> {
        let tenant = self.tenant_name();
        let key = id.to_string();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let cases = r.open_table(CASES).map_err(|e| be(&e))?;
            let Some(row) = cases
                .get((tenant.as_str(), key.as_str()))
                .map_err(|e| be(&e))?
            else {
                return Ok(None);
            };
            let (kind, status, state, version, opened) = row.value();
            let (kind, status, state) = (kind.to_owned(), status.to_owned(), state.to_owned());
            drop(row);

            let corr = r.open_table(CORR_ALL).map_err(|e| be(&e))?;
            let mut correlation = Vec::new();
            for e in corr
                .range(
                    (tenant.as_str(), key.as_str(), "", "")
                        ..=(tenant.as_str(), key.as_str(), MAX_STR, MAX_STR),
                )
                .map_err(|e| be(&e))?
            {
                let (k, _) = e.map_err(|e| be(&e))?;
                let (_, _, ns, v) = k.value();
                correlation.push(CorrelationKey::new(ns.to_owned(), v.to_owned()));
            }

            let runs_t = r.open_table(CASE_RUNS).map_err(|e| be(&e))?;
            let mut runs = Vec::new();
            for e in runs_t
                .range(
                    (tenant.as_str(), key.as_str(), 0u64)
                        ..=(tenant.as_str(), key.as_str(), u64::MAX),
                )
                .map_err(|e| be(&e))?
            {
                let (_, v) = e.map_err(|e| be(&e))?;
                let s = v.value();
                runs.push(RunId::parse(s).map_err(|e| StoreError::Corrupt {
                    seq: 0,
                    detail: format!("bad run id '{s}': {e}"),
                })?);
            }

            Ok(Some(Case {
                id,
                kind,
                status: status_from(&status)?,
                correlation,
                state: serde_json::from_str(&state).map_err(|e| StoreError::Corrupt {
                    seq: 0,
                    detail: format!("case {id} holds a state that is not JSON: {e}"),
                })?,
                version: CaseVersion(version),
                opened_at: from_ts(opened)?,
                runs,
            }))
        })
        .await
    }

    async fn cases(&self, after: Option<CaseId>, limit: usize) -> Result<Vec<Case>, StoreError> {
        let tenant = self.tenant_name();
        let cursor = after.map(|c| c.to_string());
        // Ids first, rows second — through `case()`, so the assembly of a case
        // from its five tables exists exactly once. A second copy here would be
        // the one that drifts when a table is added, and the export is the
        // reader least able to notice a field quietly missing.
        let page: Vec<CaseId> = self
            .with_db(move |db| {
                let r = db.begin_read().map_err(|e| be(&e))?;
                let cases = r.open_table(CASES).map_err(|e| be(&e))?;
                let lower = cursor.as_deref().unwrap_or("");
                let mut out = Vec::new();
                for e in cases
                    .range((tenant.as_str(), lower)..=(tenant.as_str(), MAX_STR))
                    .map_err(|e| be(&e))?
                {
                    if out.len() >= limit {
                        break;
                    }
                    let (k, _) = e.map_err(|e| be(&e))?;
                    let (_, id) = k.value();
                    // The range's lower bound is inclusive; the cursor is the
                    // last id the caller saw, so it is skipped rather than
                    // served twice.
                    if Some(id) == cursor.as_deref() {
                        continue;
                    }
                    out.push(parse_case_id(id)?);
                }
                Ok(out)
            })
            .await?;
        let mut out = Vec::with_capacity(page.len());
        for id in page {
            if let Some(case) = self.case(id).await? {
                out.push(case);
            }
        }
        Ok(out)
    }

    // One transaction, deliberately: an import that committed the case row
    // and then failed on an index would leave exactly the partially-indexed
    // matter the read-path battery exists to catch. Length is the cost of
    // atomicity here, not of doing several jobs.
    #[allow(clippy::too_many_lines)]
    async fn import_case(
        &self,
        case: &Case,
        deadlines: &[Deadline],
        blobs: &[Digest],
        unnoted: &[String],
    ) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let case = case.clone();
        let unnoted = unnoted.to_vec();
        let deadlines = deadlines.to_vec();
        let blobs = blobs.to_vec();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            {
                let key = case.id.to_string();
                let state = serde_json::to_string(&case.state)
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                let opened = ts(case.opened_at);
                let mut cases = w.open_table(CASES).map_err(|e| be(&e))?;
                if cases
                    .get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .is_some()
                {
                    return Err(StoreError::Backend(format!(
                        "case {} already exists — a restore rebuilds a case layer, it does \
                         not merge one",
                        case.id
                    )));
                }
                cases
                    .insert(
                        (tenant.as_str(), key.as_str()),
                        (
                            case.kind.as_str(),
                            case.status.as_str(),
                            state.as_str(),
                            case.version.0,
                            opened,
                        ),
                    )
                    .map_err(|e| be(&e))?;

                // Correlation, both halves. The open half is the one with a
                // constraint to respect: one open case per business key, and a
                // restore that overwrote a claim would silently merge two
                // matters.
                let mut corr_all = w.open_table(CORR_ALL).map_err(|e| be(&e))?;
                let mut corr_open = w.open_table(CORR_OPEN).map_err(|e| be(&e))?;
                for k in &case.correlation {
                    corr_all
                        .insert(
                            (
                                tenant.as_str(),
                                key.as_str(),
                                k.namespace.as_str(),
                                k.value.as_str(),
                            ),
                            (),
                        )
                        .map_err(|e| be(&e))?;
                    if case.status != CaseStatus::Closed {
                        let prior = corr_open
                            .insert(
                                (tenant.as_str(), k.namespace.as_str(), k.value.as_str()),
                                key.as_str(),
                            )
                            .map_err(|e| be(&e))?;
                        if let Some(prior) = prior
                            && prior.value() != key
                        {
                            return Err(StoreError::Backend(format!(
                                "correlation key {k} is already claimed by another open case — \
                                 importing this one would merge two matters"
                            )));
                        }
                    }
                }

                // Runs, in the order the export recorded them attaching.
                let mut runs = w.open_table(CASE_RUNS).map_err(|e| be(&e))?;
                let mut seen = w.open_table(CASE_RUN_SEEN).map_err(|e| be(&e))?;
                for (at, run) in case.runs.iter().enumerate() {
                    let run = run.to_string();
                    let seq = at as u64;
                    runs.insert((tenant.as_str(), key.as_str(), seq), run.as_str())
                        .map_err(|e| be(&e))?;
                    seen.insert((tenant.as_str(), key.as_str(), run.as_str()), seq)
                        .map_err(|e| be(&e))?;
                }

                // The status indexes, exactly as the ordinary paths keep them:
                // every case in `by_status`, only unclosed ones in the census.
                w.open_table(CASES_BY_STATUS)
                    .map_err(|e| be(&e))?
                    .insert(
                        (tenant.as_str(), case.status.as_str(), -opened, key.as_str()),
                        (),
                    )
                    .map_err(|e| be(&e))?;
                if case.status != CaseStatus::Closed {
                    w.open_table(CASES_OPEN)
                        .map_err(|e| be(&e))?
                        .insert((tenant.as_str(), opened, key.as_str()), ())
                        .map_err(|e| be(&e))?;
                }

                let mut d = w.open_table(DEADLINES).map_err(|e| be(&e))?;
                let mut due = w.open_table(DEADLINES_DUE).map_err(|e| be(&e))?;
                for deadline in &deadlines {
                    let resolved = ts(deadline.resolved_at);
                    let warn = deadline.warn_at.map(ts);
                    let digest = deadline.calendar_digest.as_bytes().to_vec();
                    let state = deadline.state.as_str();
                    let (has_ack, ack_at, by, note) = ack_columns(deadline.acknowledged.as_ref())?;
                    d.insert(
                        (tenant.as_str(), key.as_str(), deadline.name.as_str()),
                        (
                            resolved,
                            digest.as_slice(),
                            warn.unwrap_or(0),
                            u8::from(warn.is_some()),
                            state,
                            has_ack,
                            ack_at,
                            by.as_str(),
                            note,
                        ),
                    )
                    .map_err(|e| be(&e))?;
                    if is_outstanding(state) {
                        due.insert(
                            (
                                tenant.as_str(),
                                trigger_at(state, resolved, warn),
                                key.as_str(),
                                deadline.name.as_str(),
                            ),
                            resolved,
                        )
                        .map_err(|e| be(&e))?;
                    }
                    reindex_unaccounted(
                        &w,
                        &tenant,
                        &key,
                        &deadline.name,
                        resolved,
                        false,
                        deadline.is_unaccounted(),
                    )?;
                }

                let mut owed = w.open_table(DEADLINES_UNNOTED).map_err(|e| be(&e))?;
                for name in &unnoted {
                    owed.insert((tenant.as_str(), key.as_str(), name.as_str()), ())
                        .map_err(|e| be(&e))?;
                }

                // Blob links. The export carries digests without their link
                // timestamps, so these are stamped from `opened_at` plus an
                // ordinal — the key needs uniqueness and erasure needs
                // reachability, and neither needs the original instant.
                let mut case_blobs = w.open_table(CASE_BLOBS).map_err(|e| be(&e))?;
                for (at, digest) in blobs.iter().enumerate() {
                    case_blobs
                        .insert(
                            (
                                tenant.as_str(),
                                key.as_str(),
                                opened + i64::try_from(at).unwrap_or(i64::MAX),
                                digest.as_bytes().as_slice(),
                            ),
                            (),
                        )
                        .map_err(|e| be(&e))?;
                }
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn attach_run(&self, case: CaseId, run: RunId) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let (c, r) = (case.to_string(), run.to_string());
        self.with_db(move |db| {
            let w = begin_write(db)?;
            {
                let status = status_in(&w, &tenant, &c)?;
                let mut seen = w.open_table(CASE_RUN_SEEN).map_err(|e| be(&e))?;
                if seen
                    .get((tenant.as_str(), c.as_str(), r.as_str()))
                    .map_err(|e| be(&e))?
                    .is_none()
                {
                    refuse_erased(&w, &tenant, &c)?;
                    if status.is_closed() {
                        return Err(StoreError::CaseClosed { case: c });
                    }
                    let mut runs = w.open_table(CASE_RUNS).map_err(|e| be(&e))?;
                    // Zero-based, matching `import_case`'s enumeration and the
                    // SQL backend — one rule for what position the first run
                    // holds, whichever door it came through.
                    let next = runs
                        .range(
                            (tenant.as_str(), c.as_str(), 0u64)
                                ..=(tenant.as_str(), c.as_str(), u64::MAX),
                        )
                        .map_err(|e| be(&e))?
                        .next_back()
                        .transpose()
                        .map_err(|e| be(&e))?
                        .map_or(0, |(k, _)| k.value().2 + 1);
                    runs.insert((tenant.as_str(), c.as_str(), next), r.as_str())
                        .map_err(|e| be(&e))?;
                    seen.insert((tenant.as_str(), c.as_str(), r.as_str()), next)
                        .map_err(|e| be(&e))?;
                }
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn link_blob(
        &self,
        case: CaseId,
        digest: Digest,
        at: Timestamp,
    ) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        let bytes = digest.as_bytes().to_vec();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            status_in(&w, &tenant, &key)?;
            refuse_erased(&w, &tenant, &key)?;
            {
                w.open_table(CASE_BLOBS)
                    .map_err(|e| be(&e))?
                    .insert(
                        (tenant.as_str(), key.as_str(), ts(at), bytes.as_slice()),
                        (),
                    )
                    .map_err(|e| be(&e))?;
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn blobs_of(&self, case: CaseId) -> Result<Vec<Digest>, StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let t = r.open_table(CASE_BLOBS).map_err(|e| be(&e))?;
            let mut out = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            for e in t
                .range(
                    (tenant.as_str(), key.as_str(), i64::MIN, [].as_slice())
                        ..=(
                            tenant.as_str(),
                            key.as_str(),
                            i64::MAX,
                            [0xffu8; 32].as_slice(),
                        ),
                )
                .map_err(|e| be(&e))?
            {
                let (k, _) = e.map_err(|e| be(&e))?;
                let raw: [u8; 32] = k.value().3.try_into().map_err(|_| StoreError::Corrupt {
                    seq: 0,
                    detail: "a linked blob digest is not 32 bytes".into(),
                })?;
                // The same bytes stored twice are one artifact; erasing it twice
                // would report a second expiry that never happened.
                if seen.insert(raw) {
                    out.push(Digest::from_bytes(raw));
                }
            }
            Ok(out)
        })
        .await
    }

    async fn put_state(
        &self,
        case: CaseId,
        expected: CaseVersion,
        state: Value,
    ) -> Result<CaseVersion, StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        let encoded = serde_json::to_string(&state)?;
        let next = expected
            .next()
            .ok_or_else(|| crate::case::version_exhausted(&key))?;
        self.with_db(move |db| {
            let w = begin_write(db)?;
            refuse_erased(&w, &tenant, &key)?;
            let result = {
                let mut cases = w.open_table(CASES).map_err(|e| be(&e))?;
                let current = cases
                    .get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (k, s, st, ver, at) = v.value();
                        (k.to_owned(), s.to_owned(), st.to_owned(), ver, at)
                    });
                match current {
                    // Read and write inside one transaction, so the check and
                    // the write cannot be separated by another writer — the
                    // predicate the SQL backend put on the UPDATE.
                    Some((kind, status, _, ver, at)) if ver == expected.0 => {
                        cases
                            .insert(
                                (tenant.as_str(), key.as_str()),
                                (kind.as_str(), status.as_str(), encoded.as_str(), next.0, at),
                            )
                            .map_err(|e| be(&e))?;
                        Ok(next)
                    }
                    // The caller needs to know which: a missing case reported as
                    // a conflict sends them into a re-read loop against nothing.
                    Some((_, _, _, current, _)) => Err(StoreError::CaseConflict {
                        case: key.clone(),
                        expected: expected.0,
                        current,
                    }),
                    None => Err(StoreError::NotFound(key.clone())),
                }
            };
            let out = result?;
            w.commit().map_err(|e| be(&e))?;
            Ok(out)
        })
        .await
    }

    async fn set_status(&self, case: CaseId, status: CaseStatus) -> Result<(), StoreError> {
        // Closing is not an ordinary status change: it must release the
        // correlation keys and refuse an open obligation. Routing it through
        // `close` is what keeps the two spellings of "closed" — the `status`
        // column and correlation-open membership — from drifting apart, which
        // they did while `set_status(Closed)` wrote only the column and left the
        // case correlatable (a new matter would attach to a closed case).
        if status == CaseStatus::Closed {
            return self.close(case).await;
        }
        let tenant = self.tenant_name();
        let key = case.to_string();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            refuse_erased(&w, &tenant, &key)?;
            {
                let mut cases = w.open_table(CASES).map_err(|e| be(&e))?;
                let Some(row) = cases
                    .get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (k, s, st, ver, at) = v.value();
                        (k.to_owned(), s.to_owned(), st.to_owned(), ver, at)
                    })
                else {
                    return Err(StoreError::NotFound(key));
                };
                let (kind, was, state, ver, at) = row;
                cases
                    .insert(
                        (tenant.as_str(), key.as_str()),
                        (kind.as_str(), status.as_str(), state.as_str(), ver, at),
                    )
                    .map_err(|e| be(&e))?;
                drop(cases);
                reindex_status(&w, &tenant, &key, &was, status.as_str(), at)?;
                if was == CaseStatus::Closed.as_str() {
                    reclaim_correlation(&w, &tenant, &key)?;
                }
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn close(&self, case: CaseId) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            {
                // A case with an unmet obligation may not be closed — the check
                // that stops a missed regulatory window disappearing behind a
                // tidy "closed" status.
                let outstanding = {
                    let d = w.open_table(DEADLINES).map_err(|e| be(&e))?;
                    let mut n = 0usize;
                    for e in d
                        .range(
                            (tenant.as_str(), key.as_str(), "")
                                ..=(tenant.as_str(), key.as_str(), MAX_STR),
                        )
                        .map_err(|e| be(&e))?
                    {
                        let (_, v) = e.map_err(|e| be(&e))?;
                        if is_outstanding(v.value().4) {
                            n += 1;
                        }
                    }
                    n
                };
                if outstanding > 0 {
                    return Err(StoreError::ObligationsOutstanding {
                        case: case.to_string(),
                        outstanding,
                    });
                }

                let mut cases = w.open_table(CASES).map_err(|e| be(&e))?;
                let Some(row) = cases
                    .get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (k, s, st, ver, at) = v.value();
                        (k.to_owned(), s.to_owned(), st.to_owned(), ver, at)
                    })
                else {
                    return Err(StoreError::NotFound(key));
                };
                let (kind, was, state, ver, at) = row;
                cases
                    .insert(
                        (tenant.as_str(), key.as_str()),
                        (
                            kind.as_str(),
                            CaseStatus::Closed.as_str(),
                            state.as_str(),
                            ver,
                            at,
                        ),
                    )
                    .map_err(|e| be(&e))?;
                reindex_status(&w, &tenant, &key, &was, CaseStatus::Closed.as_str(), at)?;

                // Release the correlation keys so a genuinely new matter about
                // the same entity opens a fresh case rather than reanimating
                // this one.
                let corr_all = w.open_table(CORR_ALL).map_err(|e| be(&e))?;
                let mut owned: Vec<(String, String)> = Vec::new();
                for e in corr_all
                    .range(
                        (tenant.as_str(), key.as_str(), "", "")
                            ..=(tenant.as_str(), key.as_str(), MAX_STR, MAX_STR),
                    )
                    .map_err(|e| be(&e))?
                {
                    let (k, _) = e.map_err(|e| be(&e))?;
                    let (_, _, ns, v) = k.value();
                    owned.push((ns.to_owned(), v.to_owned()));
                }
                drop(corr_all);
                let mut corr_open = w.open_table(CORR_OPEN).map_err(|e| be(&e))?;
                for (ns, v) in owned {
                    // Only if still ours: a key released and re-claimed by a new
                    // case must not be removed out from under that case.
                    let mine = corr_open
                        .get((tenant.as_str(), ns.as_str(), v.as_str()))
                        .map_err(|e| be(&e))?
                        .is_some_and(|got| got.value() == key);
                    if mine {
                        corr_open
                            .remove((tenant.as_str(), ns.as_str(), v.as_str()))
                            .map_err(|e| be(&e))?;
                    }
                }
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn register_deadline(&self, deadline: &Deadline) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let (case, name) = (deadline.case.to_string(), deadline.name.clone());
        let resolved = ts(deadline.resolved_at);
        let warn = deadline.warn_at.map(ts);
        let digest = deadline.calendar_digest.as_bytes().to_vec();
        let state = deadline.state.as_str();
        let ack = deadline.acknowledged.clone();
        let listed = deadline.is_unaccounted();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            {
                // Read inside the write transaction, which is what makes this
                // and `close` decide one at a time: redb admits one writer, so
                // the status this reads cannot change before the insert lands.
                if status_in(&w, &tenant, &case)?.is_closed() {
                    return Err(StoreError::CaseClosed { case });
                }
                let (has_ack, ack_at, by, note) = ack_columns(ack.as_ref())?;
                let mut d = w.open_table(DEADLINES).map_err(|e| be(&e))?;
                // A name is registered once. The same terms again are the same
                // registration; different terms are refused rather than
                // dropped, because the journal records the second one and a
                // store that kept the first would enforce terms nobody reads
                // as current.
                let existing = d
                    .get((tenant.as_str(), case.as_str(), name.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (r, dg, wa, has_warn, ..) = v.value();
                        (r, dg.to_vec(), (has_warn != 0).then_some(wa))
                    });
                if let Some((r, dg, wa)) = existing {
                    if r != resolved || dg != digest || wa != warn {
                        return Err(crate::case::deadline_exists(&case, &name));
                    }
                } else {
                    d.insert(
                        (tenant.as_str(), case.as_str(), name.as_str()),
                        (
                            resolved,
                            digest.as_slice(),
                            warn.unwrap_or(0),
                            u8::from(warn.is_some()),
                            state,
                            has_ack,
                            ack_at,
                            by.as_str(),
                            note,
                        ),
                    )
                    .map_err(|e| be(&e))?;
                    if is_outstanding(state) {
                        w.open_table(DEADLINES_DUE)
                            .map_err(|e| be(&e))?
                            .insert(
                                (
                                    tenant.as_str(),
                                    trigger_at(state, resolved, warn),
                                    case.as_str(),
                                    name.as_str(),
                                ),
                                resolved,
                            )
                            .map_err(|e| be(&e))?;
                    }
                    drop(d);
                    reindex_unaccounted(&w, &tenant, &case, &name, resolved, false, listed)?;
                }
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn deadlines(&self, case: CaseId) -> Result<Vec<Deadline>, StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let d = r.open_table(DEADLINES).map_err(|e| be(&e))?;
            let mut out = Vec::new();
            for e in d
                .range(
                    (tenant.as_str(), key.as_str(), "")..=(tenant.as_str(), key.as_str(), MAX_STR),
                )
                .map_err(|e| be(&e))?
            {
                let (k, v) = e.map_err(|e| be(&e))?;
                out.push(build_deadline(k.value().1, k.value().2, v.value())?);
            }
            out.sort_by_key(|d| d.resolved_at);
            Ok(out)
        })
        .await
    }

    async fn set_deadline_state(
        &self,
        case: CaseId,
        name: &str,
        state: DeadlineState,
    ) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let (key, name) = (case.to_string(), name.to_owned());
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let Some(row) = deadline_row(&w, &tenant, &key, &name)? else {
                return Err(StoreError::NotFound(format!("{key}/{name}")));
            };
            move_deadline(&w, &tenant, &key, &name, &row, state)?;
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn breach_deadline(
        &self,
        case: CaseId,
        name: &str,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let tenant = self.tenant_name();
        let (key, name) = (case.to_string(), name.to_owned());
        let now = ts(now);
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let Some(row) = deadline_row(&w, &tenant, &key, &name)? else {
                return Err(StoreError::NotFound(format!("{key}/{name}")));
            };
            // Decided against the row this transaction writes: a run that met
            // the obligation after the sweep read it has already won.
            if !is_outstanding(&row.4) || row.0 > now {
                return Ok(false);
            }
            move_deadline(&w, &tenant, &key, &name, &row, DeadlineState::Breached)?;
            // Owed its account until the sweep's notes land.
            w.open_table(DEADLINES_UNNOTED)
                .map_err(|e| be(&e))?
                .insert((tenant.as_str(), key.as_str(), name.as_str()), ())
                .map_err(|e| be(&e))?;
            let current = w
                .open_table(CASES)
                .map_err(|e| be(&e))?
                .get((tenant.as_str(), key.as_str()))
                .map_err(|e| be(&e))?
                .map(|v| {
                    let (k, s, st, ver, at) = v.value();
                    (k.to_owned(), s.to_owned(), st.to_owned(), ver, at)
                });
            let Some((kind, was, state, ver, at)) = current else {
                return Err(StoreError::NotFound(key));
            };
            let escalated = CaseStatus::Escalated.as_str();
            if was != CaseStatus::Closed.as_str() && was != escalated {
                w.open_table(CASES)
                    .map_err(|e| be(&e))?
                    .insert(
                        (tenant.as_str(), key.as_str()),
                        (kind.as_str(), escalated, state.as_str(), ver, at),
                    )
                    .map_err(|e| be(&e))?;
                reindex_status(&w, &tenant, &key, &was, escalated, at)?;
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(true)
        })
        .await
    }

    async fn breaches_to_note(&self, limit: usize) -> Result<Vec<Deadline>, StoreError> {
        let tenant = self.tenant_name();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let idx = r.open_table(DEADLINES_UNNOTED).map_err(|e| be(&e))?;
            let d = r.open_table(DEADLINES).map_err(|e| be(&e))?;
            let mut out = Vec::new();
            for e in idx
                .range((tenant.as_str(), "", "")..=(tenant.as_str(), MAX_STR, MAX_STR))
                .map_err(|e| be(&e))?
            {
                let (k, _) = e.map_err(|e| be(&e))?;
                let (_, case, name) = k.value();
                if let Some(row) = d.get((tenant.as_str(), case, name)).map_err(|e| be(&e))? {
                    out.push(build_deadline(case, name, row.value())?);
                }
            }
            out.sort_by_key(|d| d.resolved_at);
            out.truncate(limit);
            Ok(out)
        })
        .await
    }

    async fn mark_breach_noted(&self, case: CaseId, name: &str) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let (key, name) = (case.to_string(), name.to_owned());
        self.with_db(move |db| {
            let w = begin_write(db)?;
            if deadline_row(&w, &tenant, &key, &name)?.is_none() {
                return Err(StoreError::NotFound(format!("{key}/{name}")));
            }
            w.open_table(DEADLINES_UNNOTED)
                .map_err(|e| be(&e))?
                .remove((tenant.as_str(), key.as_str(), name.as_str()))
                .map_err(|e| be(&e))?;
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn record_drill(&self, record: &crate::case::DrillRecord) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let encoded = serde_json::to_string(record)?;
        self.with_db(move |db| {
            let w = begin_write(db)?;
            w.open_table(LAST_DRILL)
                .map_err(|e| be(&e))?
                .insert(tenant.as_str(), encoded.as_str())
                .map_err(|e| be(&e))?;
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn last_drill(&self) -> Result<Option<crate::case::DrillRecord>, StoreError> {
        let tenant = self.tenant_name();
        let row = self
            .with_db(move |db| {
                let r = db.begin_read().map_err(|e| be(&e))?;
                // Absent before the first rehearsal — which is the answer an
                // auditor most wants, and the one a missing log cannot give.
                let Ok(t) = r.open_table(LAST_DRILL) else {
                    return Ok(None);
                };
                Ok(t.get(tenant.as_str())
                    .map_err(|e| be(&e))?
                    .map(|v| v.value().to_owned()))
            })
            .await?;
        row.map(|raw| serde_json::from_str::<crate::case::DrillRecord>(&raw))
            .transpose()
            .map_err(StoreError::from)
    }

    async fn census(&self, now: Timestamp) -> Result<CaseCensus, StoreError> {
        let tenant = self.tenant_name();
        let now_i = ts(now);
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let open_t = r.open_table(CASES_OPEN).map_err(|e| be(&e))?;
            // Count and oldest come from one index, so they cannot disagree
            // about which cases were open.
            // Ranged, not `len()` and `first()`: those answer for the whole
            // table, so a census would report every tenant's open cases as this
            // one's and date them from another tenant's oldest.
            let mut open = 0u64;
            let mut oldest = None;
            for e in open_t
                .range((tenant.as_str(), i64::MIN, "")..=(tenant.as_str(), i64::MAX, MAX_STR))
                .map_err(|e| be(&e))?
            {
                let (k, _) = e.map_err(|e| be(&e))?;
                if oldest.is_none() {
                    oldest = Some(k.value().1);
                }
                open += 1;
            }

            let due_t = r.open_table(DEADLINES_DUE).map_err(|e| be(&e))?;
            let mut due = 0u64;
            for e in due_t
                .range(
                    (tenant.as_str(), i64::MIN, "", "")
                        ..=(tenant.as_str(), now_i, MAX_STR, MAX_STR),
                )
                .map_err(|e| be(&e))?
            {
                let (_, resolved) = e.map_err(|e| be(&e))?;
                // The census counts what is *due*, not what has merely warned.
                if resolved.value() <= now_i {
                    due += 1;
                }
            }

            let idx = r.open_table(DEADLINES_UNACCOUNTED).map_err(|e| be(&e))?;
            let mut breached = 0u64;
            for e in idx
                .range(
                    (tenant.as_str(), i64::MIN, "", "")
                        ..=(tenant.as_str(), i64::MAX, MAX_STR, MAX_STR),
                )
                .map_err(|e| be(&e))?
            {
                e.map_err(|e| be(&e))?;
                breached += 1;
            }

            Ok(CaseCensus {
                open,
                oldest_age_secs: oldest.map(|o| {
                    crate::runtime::metrics::age_secs(
                        Timestamp::from_unix_timestamp(o).unwrap_or(now),
                        now,
                    )
                }),
                due,
                breached,
            })
        })
        .await
    }

    async fn due(&self, now: Timestamp, limit: usize) -> Result<Vec<Deadline>, StoreError> {
        let tenant = self.tenant_name();
        let now_i = ts(now);
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let due_t = r.open_table(DEADLINES_DUE).map_err(|e| be(&e))?;
            let d = r.open_table(DEADLINES).map_err(|e| be(&e))?;
            let mut out = Vec::new();
            // Ascending by trigger instant, so the longest-waiting obligation is
            // taken first when the limit bites.
            for e in due_t
                .range(
                    (tenant.as_str(), i64::MIN, "", "")
                        ..=(tenant.as_str(), now_i, MAX_STR, MAX_STR),
                )
                .map_err(|e| be(&e))?
            {
                if out.len() >= limit {
                    break;
                }
                let (k, _) = e.map_err(|e| be(&e))?;
                let (_, _, case, name) = k.value();
                if let Some(row) = d.get((tenant.as_str(), case, name)).map_err(|e| be(&e))? {
                    out.push(build_deadline(case, name, row.value())?);
                }
            }
            out.sort_by_key(|d| d.resolved_at);
            Ok(out)
        })
        .await
    }

    async fn breached(&self, limit: usize) -> Result<Vec<Deadline>, StoreError> {
        let tenant = self.tenant_name();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let idx = r.open_table(DEADLINES_UNACCOUNTED).map_err(|e| be(&e))?;
            let d = r.open_table(DEADLINES).map_err(|e| be(&e))?;
            let mut out = Vec::new();
            // Ascending by the missed instant, so a truncated answer is the
            // longest-overdue obligations rather than whichever the key order
            // reached first — and the truncation is honest, because an
            // acknowledged breach is not in this index to occupy the page.
            for e in idx
                .range(
                    (tenant.as_str(), i64::MIN, "", "")
                        ..=(tenant.as_str(), i64::MAX, MAX_STR, MAX_STR),
                )
                .map_err(|e| be(&e))?
            {
                if out.len() >= limit {
                    break;
                }
                let (k, _) = e.map_err(|e| be(&e))?;
                let (_, _, case, name) = k.value();
                let Some(row) = d.get((tenant.as_str(), case, name)).map_err(|e| be(&e))? else {
                    continue;
                };
                out.push(build_deadline(case, name, row.value())?);
            }
            Ok(out)
        })
        .await
    }

    async fn acknowledge_breach(
        &self,
        case: CaseId,
        name: &str,
        note: &BreachNote,
    ) -> Result<bool, StoreError> {
        let tenant = self.tenant_name();
        let (key, name) = (case.to_string(), name.to_owned());
        let note = note.clone();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let recorded = {
                let mut d = w.open_table(DEADLINES).map_err(|e| be(&e))?;
                let Some(row) = d
                    .get((tenant.as_str(), key.as_str(), name.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (res, dig, warn, has, st, has_ack, at, by, n) = v.value();
                        (
                            res,
                            dig.to_vec(),
                            warn,
                            has,
                            st.to_owned(),
                            has_ack,
                            at,
                            by.to_owned(),
                            n.to_owned(),
                        )
                    })
                else {
                    return Err(StoreError::NotFound(format!("{key}/{name}")));
                };
                let (resolved, digest, warn, has_warn, state, has_ack, ack_at, by, prior) = row;
                if state != DeadlineState::Breached.as_str() {
                    return Err(StoreError::NotBreached {
                        case: key,
                        obligation: name,
                        state,
                    });
                }
                // The first account stands. A retry must not rewrite who looked
                // or when, for the reason an erasure's reason is not rewritable:
                // the record of who answered is the answer.
                if has_ack == 1 {
                    let _ = (ack_at, by, prior);
                    return Ok(false);
                }
                let (now_ack, ack_at, by, n) = ack_columns(Some(&note))?;
                d.insert(
                    (tenant.as_str(), key.as_str(), name.as_str()),
                    (
                        resolved,
                        digest.as_slice(),
                        warn,
                        has_warn,
                        state.as_str(),
                        now_ack,
                        ack_at,
                        by.as_str(),
                        n,
                    ),
                )
                .map_err(|e| be(&e))?;
                drop(d);
                // Both ends through the same predicate. Spelling them as `true,
                // false` here would be the membership rule written a second
                // time, and the copy that drifts is whichever the listing does
                // not read.
                reindex_unaccounted(
                    &w,
                    &tenant,
                    &key,
                    &name,
                    resolved,
                    unaccounted(&state, has_ack),
                    unaccounted(&state, now_ack),
                )?;
                true
            };
            w.commit().map_err(|e| be(&e))?;
            Ok(recorded)
        })
        .await
    }

    async fn place_hold(&self, case: CaseId, hold: &LegalHold) -> Result<bool, StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        let at = ts(hold.placed_at);
        // Encoded through the one row type both backends share, so a field
        // added to a hold cannot reach one store and miss the other.
        let row = serde_json::to_string(&super::hold_row(hold))
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let placed = {
                let c = w.open_table(CASES).map_err(|e| be(&e))?;
                if c.get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .is_none()
                {
                    return Err(StoreError::NotFound(key));
                }
                // Read in the transaction `begin_erasure` decides in: redb
                // admits one writer, so either the erasure's marker is here
                // and this refuses, or this hold lands first and the erasure
                // refuses.
                refuse_erased(&w, &tenant, &key)?;
                let mut h = w.open_table(CASE_HOLDS).map_err(|e| be(&e))?;
                // First placement wins. A retry must not move the instant or the
                // reason: those are the two facts the hold exists to record.
                if h.get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .is_some()
                {
                    false
                } else {
                    h.insert((tenant.as_str(), key.as_str()), (at, row.as_str()))
                        .map_err(|e| be(&e))?;
                    let mut idx = w.open_table(CASE_HOLDS_BY_TIME).map_err(|e| be(&e))?;
                    idx.insert((tenant.as_str(), at, key.as_str()), ())
                        .map_err(|e| be(&e))?;
                    true
                }
            };
            w.commit().map_err(|e| be(&e))?;
            Ok(placed)
        })
        .await
    }

    async fn release_hold(&self, case: CaseId) -> Result<bool, StoreError> {
        self.remove_hold(case, None).await
    }

    async fn release_hold_if(
        &self,
        case: CaseId,
        standing: &LegalHold,
    ) -> Result<bool, StoreError> {
        self.remove_hold(case, Some(standing.clone())).await
    }

    async fn hold(&self, case: CaseId) -> Result<Option<LegalHold>, StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        let row = self
            .with_db(move |db| {
                let r = db.begin_read().map_err(|e| be(&e))?;
                let t = r.open_table(CASE_HOLDS).map_err(|e| be(&e))?;
                Ok(t.get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (at, row) = v.value();
                        (at, row.to_owned())
                    }))
            })
            .await?;
        row.map(|(at, row)| Ok(super::hold_from_row(from_ts(at)?, decode_hold(&row)?)))
            .transpose()
    }

    async fn begin_erasure(
        &self,
        case: CaseId,
        at: Timestamp,
        reason: &str,
    ) -> Result<crate::case::ErasureStart, StoreError> {
        use crate::case::ErasureStart;
        let tenant = self.tenant_name();
        let key = case.to_string();
        let reason = reason.to_owned();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            // One transaction for the hold, the status and the marker: redb
            // admits one writer, so `place_hold` decides either wholly before
            // this or wholly after it, and after it the marker refuses it.
            let started = {
                let status = w
                    .open_table(CASES)
                    .map_err(|e| be(&e))?
                    .get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| v.value().1.to_owned());
                let Some(status) = status else {
                    return Err(StoreError::NotFound(key));
                };
                if let Some(standing) = erasure_in(&w, &tenant, &key)? {
                    ErasureStart::Marked(standing)
                } else if let Some((placed, row)) = w
                    .open_table(CASE_HOLDS)
                    .map_err(|e| be(&e))?
                    .get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (placed, row) = v.value();
                        (placed, row.to_owned())
                    })
                {
                    ErasureStart::Held(super::hold_from_row(from_ts(placed)?, decode_hold(&row)?))
                } else if status == CaseStatus::Closed.as_str() {
                    w.open_table(CASE_ERASURES)
                        .map_err(|e| be(&e))?
                        .insert(
                            (tenant.as_str(), key.as_str()),
                            (ts(at), reason.as_str(), false),
                        )
                        .map_err(|e| be(&e))?;
                    ErasureStart::Marked(crate::case::Erasure {
                        at,
                        reason,
                        complete: false,
                    })
                } else {
                    ErasureStart::NotClosed(status_from(&status)?)
                }
            };
            w.commit().map_err(|e| be(&e))?;
            Ok(started)
        })
        .await
    }

    async fn complete_erasure(&self, case: CaseId) -> Result<(), StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            {
                if w.open_table(CASES)
                    .map_err(|e| be(&e))?
                    .get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .is_none()
                {
                    return Err(StoreError::NotFound(key));
                }
                let Some(standing) = erasure_in(&w, &tenant, &key)? else {
                    return Err(StoreError::Backend(format!(
                        "no erasure was begun on case {key}, so none can be completed"
                    )));
                };
                w.open_table(CASE_ERASURES)
                    .map_err(|e| be(&e))?
                    .insert(
                        (tenant.as_str(), key.as_str()),
                        (ts(standing.at), standing.reason.as_str(), true),
                    )
                    .map_err(|e| be(&e))?;
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(())
        })
        .await
    }

    async fn erasure(&self, case: CaseId) -> Result<Option<crate::case::Erasure>, StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        let row = self
            .with_db(move |db| {
                let r = db.begin_read().map_err(|e| be(&e))?;
                let t = r.open_table(CASE_ERASURES).map_err(|e| be(&e))?;
                Ok(t.get((tenant.as_str(), key.as_str()))
                    .map_err(|e| be(&e))?
                    .map(|v| {
                        let (at, reason, complete) = v.value();
                        (at, reason.to_owned(), complete)
                    }))
            })
            .await?;
        row.map(|(at, reason, complete)| {
            Ok(crate::case::Erasure {
                at: from_ts(at)?,
                reason,
                complete,
            })
        })
        .transpose()
    }

    async fn holds(
        &self,
        after: Option<HeldCase>,
        limit: usize,
    ) -> Result<Vec<(HeldCase, LegalHold)>, StoreError> {
        let tenant = self.tenant_name();
        // The position travels in the cursor, so a hold released since the
        // caller read it still locates where to resume.
        let from = after.map(|c| (ts(c.placed_at), c.case.to_string()));
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let by_time = r.open_table(CASE_HOLDS_BY_TIME).map_err(|e| be(&e))?;
            let holds = r.open_table(CASE_HOLDS).map_err(|e| be(&e))?;
            let lo = match &from {
                Some((at, id)) => (tenant.as_str(), *at, id.as_str()),
                None => (tenant.as_str(), i64::MIN, ""),
            };
            let mut out = Vec::new();
            for e in by_time
                .range(lo..=(tenant.as_str(), i64::MAX, MAX_STR))
                .map_err(|e| be(&e))?
            {
                if out.len() >= limit {
                    break;
                }
                let (k, _) = e.map_err(|e| be(&e))?;
                let (_, at, id) = k.value();
                // The cursor row itself is the exclusive bound.
                if from
                    .as_ref()
                    .is_some_and(|(from_at, from_id)| *from_at == at && from_id == id)
                {
                    continue;
                }
                let row = holds
                    .get((tenant.as_str(), id))
                    .map_err(|e| be(&e))?
                    .ok_or_else(|| StoreError::Corrupt {
                        seq: 0,
                        detail: format!("the hold index names case {id}, which has no hold row"),
                    })?;
                let placed_at = from_ts(at)?;
                out.push((
                    HeldCase {
                        placed_at,
                        case: parse_case_id(id)?,
                    },
                    super::hold_from_row(placed_at, decode_hold(row.value().1)?),
                ));
            }
            Ok(out)
        })
        .await
    }

    async fn by_status(&self, status: CaseStatus, limit: usize) -> Result<Vec<Case>, StoreError> {
        let tenant = self.tenant_name();
        let s = status.as_str().to_owned();
        let ids = self
            .with_db(move |db| {
                let r = db.begin_read().map_err(|e| be(&e))?;
                let t = r.open_table(CASES_BY_STATUS).map_err(|e| be(&e))?;
                let mut out = Vec::new();
                for e in t
                    .range(
                        (tenant.as_str(), s.as_str(), i64::MIN, "")
                            ..=(tenant.as_str(), s.as_str(), i64::MAX, MAX_STR),
                    )
                    .map_err(|e| be(&e))?
                {
                    if out.len() >= limit {
                        break;
                    }
                    let (k, _) = e.map_err(|e| be(&e))?;
                    out.push(k.value().3.to_owned());
                }
                Ok(out)
            })
            .await?;

        let mut cases = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(c) = self.case(parse_case_id(&id)?).await? {
                cases.push(c);
            }
        }
        Ok(cases)
    }
}

/// Move a case between the status and open indexes.
///
/// Both are derived from the row being written, and both are updated in that
/// row's transaction — an index that disagreed with its row would make the
/// worklist show work that is not there.
fn reindex_status(
    w: &redb::WriteTransaction,
    tenant: &str,
    case: &str,
    was: &str,
    now: &str,
    opened_at: i64,
) -> Result<(), StoreError> {
    if was == now {
        return Ok(());
    }
    let mut by_status = w.open_table(CASES_BY_STATUS).map_err(|e| be(&e))?;
    by_status
        .remove((tenant, was, -opened_at, case))
        .map_err(|e| be(&e))?;
    by_status
        .insert((tenant, now, -opened_at, case), ())
        .map_err(|e| be(&e))?;

    let mut open = w.open_table(CASES_OPEN).map_err(|e| be(&e))?;
    let closed = CaseStatus::Closed.as_str();
    match (was == closed, now == closed) {
        (false, true) => {
            open.remove((tenant, opened_at, case)).map_err(|e| be(&e))?;
        }
        (true, false) => {
            open.insert((tenant, opened_at, case), ())
                .map_err(|e| be(&e))?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod codec_tests {
    use super::*;

    /// **A case whose stored state is not JSON is corrupt, not empty.** Read
    /// as `null`, the next run would write its answer over what is there.
    #[tokio::test]
    async fn an_unreadable_case_state_is_corrupt_rather_than_null() {
        let store = RedbStore::open_in_memory().expect("store");
        let at = from_ts(1_000).expect("instant");
        let case = store
            .correlate_or_open("matter", &[CorrelationKey::new("doc", "D-1")], at)
            .await
            .expect("open")
            .case_id();
        let (tenant, key) = (store.tenant_name(), case.to_string());
        store
            .with_db(move |db| {
                let w = begin_write(db)?;
                w.open_table(CASES)
                    .map_err(|e| be(&e))?
                    .insert(
                        (tenant.as_str(), key.as_str()),
                        ("matter", CaseStatus::Open.as_str(), "{half", 1u64, 1_000i64),
                    )
                    .map_err(|e| be(&e))?;
                w.commit().map_err(|e| be(&e))
            })
            .await
            .expect("write the damaged row");
        assert!(matches!(
            store.case(case).await,
            Err(StoreError::Corrupt { .. })
        ));
    }

    /// Every string this store writes is one it reads back as the same value.
    #[test]
    fn every_written_string_decodes_to_the_value_that_wrote_it() {
        for status in CaseStatus::ALL {
            assert_eq!(status_from(status.as_str()).expect("round trip"), status);
        }
        for state in DeadlineState::ALL {
            assert_eq!(
                deadline_state_from(state.as_str()).expect("round trip"),
                state
            );
        }
    }

    /// **A row this store cannot read is not a row with a default value.**
    #[test]
    fn an_unreadable_column_is_refused_rather_than_defaulted() {
        for (what, err) in [
            ("case status", status_from("Closed").err()),
            ("case status", status_from("").err()),
            ("deadline state", deadline_state_from("breach").err()),
        ] {
            assert!(
                matches!(err, Some(StoreError::Corrupt { .. })),
                "an unrecognised {what} decoded to a value instead of refusing"
            );
        }
    }

    /// An obligation whose state will not parse still blocks closure.
    ///
    /// `is_outstanding` reads the stored spelling, so it is the one predicate
    /// here that meets a damaged row before any decoder does. Fail-closed: a
    /// row that dropped out of the index because nobody could read it is an
    /// obligation this store forgot, and `close` would then admit a matter
    /// with an unmet duty — the one thing the whole case layer is built to
    /// refuse.
    #[test]
    fn an_unreadable_obligation_is_still_outstanding() {
        assert!(is_outstanding(DeadlineState::Pending.as_str()));
        assert!(is_outstanding(DeadlineState::Warned.as_str()));
        assert!(!is_outstanding(DeadlineState::Met.as_str()));
        assert!(!is_outstanding(DeadlineState::Breached.as_str()));
        assert!(!is_outstanding(DeadlineState::Cancelled.as_str()));
        assert!(
            is_outstanding("half a word"),
            "a state nobody can read must not silently leave the obligation index"
        );
    }
}
