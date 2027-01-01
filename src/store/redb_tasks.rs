//! The worklist on redb.
//!
//! Claiming happens inside one write transaction that checks eligibility and
//! writes the holder together. Two reviewers opening the same queue at the same
//! moment must not both believe they hold a task — and a check followed by a
//! separate write has exactly that window.

use async_trait::async_trait;
use redb::{ReadableTable, TableDefinition};

use crate::case::{ClaimError, TaskStore};
use crate::core::{CaseId, RunId, StoreError, Task, TaskId, TaskState, Timestamp};

use super::redb::{MAX_STR, RedbStore, be, begin_write};

/// `task_id -> the task as JSON`.
///
/// Stored whole rather than split into columns: `Task` already round-trips
/// through serde, and redb has no column concept to gain from splitting it.
/// Everything the indexes below need is derived from the parsed task, so the row
/// and its indexes cannot disagree about a field that exists in only one of them.
const TASKS: TableDefinition<(&str, &str), &str> = TableDefinition::new("tasks");

const QUEUE: TableDefinition<(&str, u8, i64, &str), ()> = TableDefinition::new("tasks_queue");

/// `(due_at, task_id) -> ()`, pending work with a window that can close.
const OVERDUE: TableDefinition<(&str, i64, &str), ()> = TableDefinition::new("tasks_overdue");

/// `(case_id, created_at, task_id) -> ()`.
const BY_CASE: TableDefinition<(&str, &str, i64, &str), ()> = TableDefinition::new("tasks_by_case");

/// `task_id -> ()`, every task still waiting on somebody.
///
/// Its length *is* the backlog. Counting by walking `TASKS` would parse a task
/// from JSON per row to read one field, which turns an operator's dashboard
/// refresh into a full deserialization of the worklist.
///
/// Wider than [`QUEUE`], deliberately: a claimed task has left the queue but is
/// still a decision the plane is waiting on, and a backlog that shrank the
/// moment a reviewer opened something would report progress that had not
/// happened.
const PENDING: TableDefinition<(&str, &str), ()> = TableDefinition::new("tasks_pending");

/// `(tenant, holder, priority rank, created_at, task_id) -> ()`, the tasks each
/// person has claimed, in queue order.
///
/// A claimed task has left [`QUEUE`], so without this its holder can only find
/// it again by remembering its id.
const HELD: TableDefinition<HeldKey<'static>, ()> = TableDefinition::new("tasks_held");
type HeldKey<'a> = (&'a str, &'a str, u8, i64, &'a str);

pub(super) fn open_tables(w: &impl super::redb::Tables) -> Result<(), StoreError> {
    w.open_table(TASKS).map_err(super::redb::table_error)?;
    w.open_table(QUEUE).map_err(super::redb::table_error)?;
    w.open_table(OVERDUE).map_err(super::redb::table_error)?;
    w.open_table(BY_CASE).map_err(super::redb::table_error)?;
    w.open_table(PENDING).map_err(super::redb::table_error)?;
    w.open_table(HELD).map_err(super::redb::table_error)?;
    Ok(())
}

fn ts(t: Timestamp) -> i64 {
    t.unix_timestamp()
}

/// Write a task and move it between the derived indexes, in one transaction.
///
/// The one place a row is written, so a row and the indexes that answer for it
/// cannot disagree. `was` is the row being replaced, when there is one; every
/// key is derived from a whole task, before and after.
fn put(
    w: &redb::WriteTransaction,
    tenant: &str,
    was: Option<&Task>,
    now: &Task,
) -> Result<(), StoreError> {
    fn ordered<'a>(tenant: &'a str, id: &'a str, t: &Task) -> (&'a str, u8, i64, &'a str) {
        (tenant, t.priority.rank(), ts(t.created_at), id)
    }
    fn held<'a>(tenant: &'a str, id: &'a str, t: &'a Task) -> Option<HeldKey<'a>> {
        let holder = t
            .assignee
            .as_deref()
            .filter(|_| t.state == TaskState::Claimed)?;
        Some((tenant, holder, t.priority.rank(), ts(t.created_at), id))
    }
    fn overdue<'a>(tenant: &'a str, id: &'a str, t: &Task) -> Option<(&'a str, i64, &'a str)> {
        Some((tenant, ts(t.due_at.filter(|_| t.awaits_expiry())?), id))
    }

    let id = now.id.to_hex();
    let id = id.as_str();
    w.open_table(TASKS)
        .map_err(|e| be(&e))?
        .insert((tenant, id), serde_json::to_string(now)?.as_str())
        .map_err(|e| be(&e))?;

    let queued = |t: &Task| t.state.is_queued().then(|| ordered(tenant, id, t));
    let pending = |t: &Task| t.state.is_pending().then_some((tenant, id));

    move_key(w, QUEUE, was.and_then(queued), queued(now))?;
    move_key(w, PENDING, was.and_then(pending), pending(now))?;
    move_key(
        w,
        HELD,
        was.and_then(|t| held(tenant, id, t)),
        held(tenant, id, now),
    )?;
    move_key(
        w,
        OVERDUE,
        was.and_then(|t| overdue(tenant, id, t)),
        overdue(tenant, id, now),
    )?;
    if was.is_none()
        && let Some(case) = now.case
    {
        let case = case.to_string();
        let key = (tenant, case.as_str(), ts(now.created_at), id);
        move_key(w, BY_CASE, None, Some(key))?;
    }
    Ok(())
}

/// Replace one index entry by another, touching the table only on a change.
fn move_key<'k, K>(
    w: &redb::WriteTransaction,
    index: TableDefinition<'_, K, ()>,
    was: Option<K::SelfType<'k>>,
    now: Option<K::SelfType<'k>>,
) -> Result<(), StoreError>
where
    K: redb::Key + 'static,
    K::SelfType<'k>: PartialEq,
{
    if was == now {
        return Ok(());
    }
    let mut index = w.open_table(index).map_err(|e| be(&e))?;
    if let Some(key) = was {
        index.remove(key).map_err(|e| be(&e))?;
    }
    if let Some(key) = now {
        index.insert(key, ()).map_err(|e| be(&e))?;
    }
    Ok(())
}

/// Move a pending task to `state`, in the caller's transaction, returning
/// whether it moved. A task that is no longer pending stays as it stands: the
/// settlement that won the race is the one the run consumed.
fn settle(
    w: &redb::WriteTransaction,
    tenant: &str,
    task: &Task,
    state: TaskState,
) -> Result<bool, StoreError> {
    if !task.state.is_pending() {
        return Ok(false);
    }
    let mut updated = task.clone();
    updated.state = state;
    put(w, tenant, Some(task), &updated)?;
    Ok(true)
}

/// Read a task inside a write transaction.
fn current(w: &redb::WriteTransaction, tenant: &str, id: &str) -> Result<Option<Task>, StoreError> {
    load(&w.open_table(TASKS).map_err(|e| be(&e))?, tenant, id)
}

/// Read a task back out of the store.
fn load(
    t: &impl ReadableTable<(&'static str, &'static str), &'static str>,
    tenant: &str,
    id: &str,
) -> Result<Option<Task>, StoreError> {
    match t.get((tenant, id)).map_err(|e| be(&e))? {
        None => Ok(None),
        Some(v) => Ok(Some(serde_json::from_str(v.value())?)),
    }
}

#[async_trait]
impl TaskStore for RedbStore {
    fn tenant(&self) -> &str {
        self.tenant_str()
    }

    async fn open(&self, task: &Task) -> Result<Task, StoreError> {
        let tenant = self.tenant_name();
        let task = task.clone();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            // First open wins, by id: reopening must not rewrite a task
            // somebody may already hold.
            let stands = if let Some(found) = current(&w, &tenant, &task.id.to_hex())? {
                found
            } else {
                put(&w, &tenant, None, &task)?;
                task
            };
            w.commit().map_err(|e| be(&e))?;
            Ok(stands)
        })
        .await
    }

    async fn task(&self, id: TaskId) -> Result<Option<Task>, StoreError> {
        let tenant = self.tenant_name();
        let key = id.to_hex();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let t = r.open_table(TASKS).map_err(|e| be(&e))?;
            load(&t, &tenant, &key)
        })
        .await
    }

    async fn claim(
        &self,
        id: TaskId,
        actor: &str,
        roles: &[String],
        now: Timestamp,
    ) -> Result<Task, ClaimError> {
        let tenant = self.tenant_name();
        let actor = actor.to_owned();
        let roles = roles.to_vec();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let Some(task) = current(&w, &tenant, &id.to_hex())? else {
                return Ok(Err(ClaimError::NotFound(id)));
            };
            if let Err(refused) = task.admits(&actor, &roles, now) {
                return Ok(Err(refused));
            }
            if let Some(holder) = task.assignee.as_ref().filter(|h| *h != &actor) {
                return Ok(Err(ClaimError::AlreadyClaimed {
                    task: id,
                    holder: holder.clone(),
                }));
            }
            let mut updated = task.clone();
            updated.assignee = Some(actor);
            updated.state = TaskState::Claimed;
            put(&w, &tenant, Some(&task), &updated)?;
            w.commit().map_err(|e| be(&e))?;
            Ok(Ok(updated))
        })
        .await?
    }

    async fn take_over(
        &self,
        id: TaskId,
        from: &str,
        actor: &str,
        roles: &[String],
        now: Timestamp,
    ) -> Result<Task, ClaimError> {
        let tenant = self.tenant_name();
        let from = from.to_owned();
        let actor = actor.to_owned();
        let roles = roles.to_vec();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let Some(task) = current(&w, &tenant, &id.to_hex())? else {
                return Ok(Err(ClaimError::NotFound(id)));
            };
            // A take-over is a claim: the ladder does not thin because the
            // previous reviewer left.
            if let Err(refused) = task.admits(&actor, &roles, now) {
                return Ok(Err(refused));
            }
            // The compare-and-swap guard. A take-over decided from a stale
            // view must not displace whoever holds the task *now* — and an
            // unheld task takes the ordinary claim verb, not this one.
            if task.assignee.as_deref() != Some(from.as_str()) {
                return Ok(Err(ClaimError::NotHeld {
                    task: id,
                    actor: from,
                }));
            }
            let mut updated = task.clone();
            updated.assignee = Some(actor);
            updated.state = TaskState::Claimed;
            put(&w, &tenant, Some(&task), &updated)?;
            w.commit().map_err(|e| be(&e))?;
            Ok(Ok(updated))
        })
        .await?
    }

    async fn release(&self, id: TaskId, actor: &str) -> Result<(), ClaimError> {
        let tenant = self.tenant_name();
        let actor = actor.to_owned();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            // Not "no such task": the row may exist and be held by somebody
            // else. Reporting success here would tell a caller they released
            // work they never held.
            let Some(task) = current(&w, &tenant, &id.to_hex())?.filter(|t| {
                t.state == TaskState::Claimed && t.assignee.as_deref() == Some(actor.as_str())
            }) else {
                return Ok(Err(ClaimError::NotHeld { task: id, actor }));
            };
            let mut updated = task.clone();
            updated.assignee = None;
            updated.state = TaskState::Open;
            put(&w, &tenant, Some(&task), &updated)?;
            w.commit().map_err(|e| be(&e))?;
            Ok(Ok(()))
        })
        .await?
    }

    async fn escalate(&self, id: TaskId) -> Result<Task, StoreError> {
        let tenant = self.tenant_name();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let Some(task) = current(&w, &tenant, &id.to_hex())? else {
                return Err(StoreError::NotFound(id.to_string()));
            };
            // A decided task stays decided, and one already escalated keeps
            // whoever has claimed it since.
            if !task.awaits_expiry() {
                return Ok(task);
            }
            let mut updated = task.clone();
            updated.escalate();
            put(&w, &tenant, Some(&task), &updated)?;
            w.commit().map_err(|e| be(&e))?;
            Ok(updated)
        })
        .await
    }

    async fn set_state(&self, id: TaskId, state: TaskState) -> Result<bool, StoreError> {
        let tenant = self.tenant_name();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let Some(task) = current(&w, &tenant, &id.to_hex())? else {
                return Err(StoreError::NotFound(id.to_string()));
            };
            let applied = settle(&w, &tenant, &task, state)?;
            w.commit().map_err(|e| be(&e))?;
            Ok(applied)
        })
        .await
    }

    async fn withdraw_run(&self, run: RunId, awaited: &[TaskId]) -> Result<usize, StoreError> {
        let tenant = self.tenant_name();
        let keys: Vec<String> = awaited.iter().map(|id| id.to_hex()).collect();
        self.with_db(move |db| {
            let w = begin_write(db)?;
            let mut n = 0;
            for key in keys {
                if let Some(task) = current(&w, &tenant, &key)?
                    && task.run == run
                    && settle(&w, &tenant, &task, TaskState::Withdrawn)?
                {
                    n += 1;
                }
            }
            w.commit().map_err(|e| be(&e))?;
            Ok(n)
        })
        .await
    }

    async fn queue(&self, roles: &[String], limit: usize) -> Result<Vec<Task>, StoreError> {
        let tenant = self.tenant_name();
        let roles = roles.to_vec();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let q = r.open_table(QUEUE).map_err(|e| be(&e))?;
            let tasks = r.open_table(TASKS).map_err(|e| be(&e))?;
            let mut out = Vec::new();
            // The index is keyed by priority rank then age, so redb's ascending
            // order is already the queue order — ranged to this tenant, like
            // every sibling read, so the walk's cost is this tenant's queue
            // rather than everybody's.
            for e in q
                .range(
                    (tenant.as_str(), 0u8, i64::MIN, "")
                        ..=(tenant.as_str(), u8::MAX, i64::MAX, MAX_STR),
                )
                .map_err(|e| be(&e))?
            {
                if out.len() >= limit {
                    break;
                }
                let (k, _) = e.map_err(|e| be(&e))?;
                if let Some(t) = load(&tasks, &tenant, k.value().3)? {
                    // Filtered here rather than in the index, so role semantics
                    // live in one place: the queue can never show work the claim
                    // path would refuse.
                    if t.candidate_roles.is_empty()
                        || t.candidate_roles.iter().any(|r| roles.contains(r))
                    {
                        out.push(t);
                    }
                }
            }
            Ok(out)
        })
        .await
    }

    async fn held(&self, actor: &str, limit: usize) -> Result<Vec<Task>, StoreError> {
        let tenant = self.tenant_name();
        let actor = actor.to_owned();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let held = r.open_table(HELD).map_err(|e| be(&e))?;
            let tasks = r.open_table(TASKS).map_err(|e| be(&e))?;
            let (tenant, actor) = (tenant.as_str(), actor.as_str());
            let mut out = Vec::new();
            for e in held
                .range(
                    (tenant, actor, 0u8, i64::MIN, "")
                        ..=(tenant, actor, u8::MAX, i64::MAX, MAX_STR),
                )
                .map_err(|e| be(&e))?
                .take(limit)
            {
                let (k, _) = e.map_err(|e| be(&e))?;
                out.extend(load(&tasks, tenant, k.value().4)?);
            }
            Ok(out)
        })
        .await
    }

    async fn for_case(&self, case: CaseId) -> Result<Vec<Task>, StoreError> {
        let tenant = self.tenant_name();
        let key = case.to_string();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let by_case = r.open_table(BY_CASE).map_err(|e| be(&e))?;
            let tasks = r.open_table(TASKS).map_err(|e| be(&e))?;
            let mut out = Vec::new();
            for e in by_case
                .range(
                    (tenant.as_str(), key.as_str(), i64::MIN, "")
                        ..=(tenant.as_str(), key.as_str(), i64::MAX, MAX_STR),
                )
                .map_err(|e| be(&e))?
            {
                let (k, _) = e.map_err(|e| be(&e))?;
                if let Some(t) = load(&tasks, &tenant, k.value().3)? {
                    out.push(t);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn open_count(&self) -> Result<u64, StoreError> {
        let tenant = self.tenant_name();
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            // Counted over this tenant's range rather than `len()` on the
            // table: a whole-table count reports every tenant's open tasks as
            // this one's, which is a metric that reads plausibly and is wrong.
            let pending = r.open_table(PENDING).map_err(|e| be(&e))?;
            let mut n = 0u64;
            for e in pending
                .range((tenant.as_str(), "")..=(tenant.as_str(), MAX_STR))
                .map_err(|e| be(&e))?
            {
                e.map_err(|e| be(&e))?;
                n += 1;
            }
            Ok(n)
        })
        .await
    }

    async fn overdue(&self, now: Timestamp, limit: usize) -> Result<Vec<Task>, StoreError> {
        let tenant = self.tenant_name();
        let cutoff = ts(now);
        self.with_db(move |db| {
            let r = db.begin_read().map_err(|e| be(&e))?;
            let od = r.open_table(OVERDUE).map_err(|e| be(&e))?;
            let tasks = r.open_table(TASKS).map_err(|e| be(&e))?;
            let mut out = Vec::new();
            for e in od
                .range((tenant.as_str(), i64::MIN, "")..=(tenant.as_str(), cutoff, MAX_STR))
                .map_err(|e| be(&e))?
            {
                if out.len() >= limit {
                    break;
                }
                let (k, _) = e.map_err(|e| be(&e))?;
                if let Some(t) = load(&tasks, &tenant, k.value().2)? {
                    out.push(t);
                }
            }
            Ok(out)
        })
        .await
    }
}
