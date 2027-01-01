//! An HTTP surface for the people who have to look after a plane.
//!
//! # The rule this module is shaped by
//!
//! **Who is acting comes from the request's identity, never from its body.**
//!
//! Four-eyes is enforced in [`TaskStore::claim`](crate::case::TaskStore::claim),
//! which takes an actor and a set of roles. Inside the process those come from
//! the embedder's own code. Over HTTP they would come from whoever is on the
//! socket — and a reviewer who can name themselves can name the person who
//! proposed the action, which is the exact control four-eyes exists to be.
//!
//! Discipline is not enough for that. So the wire types here **have no actor
//! field**: [`DecisionRequest`] carries a verdict, a reason, and an optional
//! amendment. A caller cannot spoof what they cannot express, and a later
//! handler cannot be talked into reading it, because there is nothing to read.
//!
//! Roles work the same way. They come from [`Caller::roles`], which the
//! [`Authenticator`] produced, so a caller cannot grant themselves eligibility
//! for a queue they are not on.
//!
//! # Two gates, both mandatory
//!
//! Authentication says *who*. It does not say *what they may do*, and an
//! operator surface that stops at authentication grants every authenticated
//! caller the whole plane. So every route also passes through the answering
//! plane's [`PolicyEngine`](crate::core::PolicyEngine) with an `api:` action,
//! and [`Api::new`] **refuses to build** if any plane has none — one ungoverned
//! tenant among governed ones is the one an attacker looks for.
//!
//! That refusal is the point. Inside the process an absent engine is a choice —
//! the caller is the embedder. On a socket it is a hole, and the failure mode of
//! a permissive default is that nobody finds out until the port is reachable.
//! [`DenyAll`](crate::core::DenyAll) exists for wiring the surface up before its
//! rules are written; starting closed and opening deliberately is the order that
//! fails safe.
//!
//! # One surface, many tenants
//!
//! [`Api::new`] takes [`Planes`] — a registry keyed by tenant — so one process
//! can serve several. A single-tenant deployment passes its runtime.
//!
//! Which plane answers comes from [`Caller::tenant`], which the
//! [`Authenticator`] derives from the credential like `actor` and `roles`. That
//! is the field selecting a *store*, so a body-supplied one would be a
//! cross-tenant read with an authentication step in front of it.
//!
//! The gate hands each route the resolved plane **with** the caller, and this
//! struct holds no runtime of its own. A handler therefore cannot read a store
//! without having established whose it is, and every lookup on the registry
//! names a *caller* rather than a tenant — so the tenant a route can reach is
//! the one its credential resolved to, and reaching another is
//! [`Planes::cross`], which records the crossing first. A caller whose tenant
//! has no plane is refused, never served by a default — a fallback would turn
//! an unregistered tenant into somebody else's data, and it would look like
//! working software.
//!
//! # The authenticator is the deployment's
//!
//! Same reasoning as the policy engine and the tracing exporter: the deployment
//! owns its identity system, and a bearer-token parser baked in here would be
//! wrong for the mutual-TLS deployment and load-bearing for the other. What this
//! crate owns is the shape — every route runs behind
//! [`Authenticator::authenticate`], and there is no route that does not. The
//! one implementation shipped, [`tokens`], exists for the binary, which cannot
//! ask its operator to write one.
//!
//! # What an operator actually needs
//!
//! The endpoints come from the questions a person asks at three in the morning,
//! not from the crate's type graph:
//!
//! * *What is this run doing, and why is it not finishing?* — a suspended run
//!   reports **what it is waiting for**, because "suspended" alone sends someone
//!   into the journal.
//! * *And what did it do?* — the journal itself, cursored, under its own verb.
//!   The status view answers from a few fields; this answers with the run's
//!   inputs, its model exchanges and every argument it sent, which is a
//!   different grant to make.
//! * *What is waiting for me?* — the worklist, filtered to the caller's roles,
//!   with each item saying whether **this** caller may decide it and who has
//!   already reserved it.
//! * *This one is mine; don't let a colleague duplicate the work.* — claim, and
//!   release again if it turns out not to be theirs after all.
//! * *Let me approve this.* — with four-eyes intact.
//! * *This message arrived; wake whoever wanted it.* — event delivery.
//! * *Stop it.* — the other half of oversight, and the one most surfaces omit.
//! * *What has happened on this matter?* — the case, its deadlines, its tasks.
//!
//! **Every cursored list reads one more row than the page.** That extra row is
//! the only thing that distinguishes a full page from an overflowing one:
//! inferring truncation from `len() == limit` calls a queue of exactly the
//! limit truncated, and a backlog of 140 shown as 100 reads as a backlog of
//! 100. It also bounds the read — a cursored endpoint that loaded the whole
//! remainder per page would do work proportional to the total for every page.
//!
//! There is no `/health` and no `/metrics`. The embedder owns the port and the
//! process; a liveness probe answered by this router would be one more route
//! that must not authenticate, and the one route that skips the gate is the one
//! that eventually grows a feature.
//!
//! # Wiring it up
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use agentplane::api::{Api, AuthError, Authenticator, Caller};
//! # use agentplane::runtime::Runtime;
//! # #[derive(Debug)]
//! # struct MyAuth;
//! # #[async_trait::async_trait]
//! # impl Authenticator for MyAuth {
//! #     async fn authenticate(&self, h: &axum::http::HeaderMap) -> Result<Caller, AuthError> {
//! #         let _ = h;
//! #         Err(AuthError::Missing)
//! #     }
//! # }
//! # async fn serve(runtime: Arc<Runtime>) -> Result<(), Box<dyn std::error::Error>> {
//! // `Api::new` fails here if the runtime has no policy engine.
//! let router = Api::new(runtime, Arc::new(MyAuth))?.router();
//!
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
//! axum::serve(listener, router).await?;
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;

use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::core::{
    Assertion, CaseId, CaseStatus, CloudEvent, Decision, Delivery, InboundEvent, PolicyDecision,
    PolicyRequest, QuarantineDecision, RunId, Task, TaskId, TenantId,
};
use crate::runtime::{RunStatus, Runtime, observed_status};

/// Who is on the other end of the request.
///
/// Produced by the [`Authenticator`]; never parsed from a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The identity a decision is recorded under. Permanent — an approval with
    /// no name attached is not an approval.
    pub actor: String,
    /// What this caller is eligible for. Not self-declared.
    pub roles: Vec<String>,
    /// Whose data this caller may reach.
    ///
    /// Derived by the [`Authenticator`] from the credential, exactly as `actor`
    /// and `roles` are, and for the same reason: a request that can name its own
    /// tenant is a request that can name somebody else's. It is the one field
    /// here that decides which *store* answers, so a body-supplied value would
    /// be a cross-tenant read with an authentication step in front of it.
    ///
    /// Defaults to [`TenantId::DEFAULT`] via [`Caller::new`], which is the whole
    /// of a single-tenant deployment: one real tenant rather than an absence, so
    /// the single-tenant path is the same code as the multi-tenant one.
    pub tenant: TenantId,
    /// On whose behalf this caller acts, when the credential says.
    ///
    /// Derived by the [`Authenticator`] like everything else here — a chain
    /// the body claimed would be a caller naming its own authority. Every run
    /// this caller starts is admitted under it: checked against the plan,
    /// held to its audience and validity, journaled as the run's
    /// `IdentityBound`. `None` means the credential carried no chain, and
    /// the run acts under **none**: the plane's own chain
    /// ([`RuntimeBuilder::acting_as`]) bounds what it may be admitted for and
    /// lends it none of its authority, which would otherwise be an ambient
    /// credential every peer holds.
    ///
    /// [`RuntimeBuilder::acting_as`]: crate::runtime::RuntimeBuilder::acting_as
    pub acting_as: Option<crate::core::Delegation>,
}

impl Caller {
    /// A caller in the default tenant.
    pub fn new(actor: impl Into<String>, roles: Vec<String>) -> Self {
        Self {
            actor: actor.into(),
            roles,
            tenant: TenantId::default(),
            acting_as: None,
        }
    }

    /// A caller in a named tenant.
    #[must_use]
    pub fn in_tenant(mut self, tenant: TenantId) -> Self {
        self.tenant = tenant;
        self
    }

    /// The policy context the operator API asks under: roles and tenant, and
    /// nothing else — no chain, no label, no depth.
    fn operator_context(&self) -> Value {
        json!({ "roles": self.roles, "tenant": self.tenant.as_str() })
    }

    /// A caller whose credential carried a delegation chain.
    #[must_use]
    pub fn acting_as(mut self, chain: crate::core::Delegation) -> Self {
        self.acting_as = Some(chain);
        self
    }
}

pub(crate) use crate::core::event::peer_source;

/// Establishes who is calling.
///
/// Given the whole header map rather than a parsed token on purpose: a
/// deployment may authenticate by bearer token, mutual TLS, or a signed header
/// from a gateway, and this crate should not have an opinion about which.
#[async_trait::async_trait]
pub trait Authenticator: Send + Sync + std::fmt::Debug {
    /// Identify the caller, or refuse.
    ///
    /// # Errors
    ///
    /// [`AuthError`] if the request carries no usable identity. Returning an
    /// anonymous caller instead would put an unnamed actor on an approval.
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError>;
}

/// Why a request has no usable identity.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// Nothing usable was presented: no header at all, or a scheme this
    /// server does not speak. A credential this server *did* look at and
    /// refuse is [`Rejected`](Self::Rejected) whatever was wrong with it —
    /// answering `Missing` for one tells whoever is probing that their token
    /// was at least the right shape.
    #[error("no credentials were presented")]
    Missing,
    /// Deliberately does not say *why* the credential was rejected: expired,
    /// unknown signer, and wrong audience are all the same sentence to whoever
    /// is probing.
    #[error("the credentials presented were not accepted")]
    Rejected,
}

/// Why the surface could not be built.
#[derive(Debug, thiserror::Error)]
pub enum ApiSetupError {
    /// The runtime has no [`PolicyEngine`](crate::core::PolicyEngine).
    ///
    /// Caught here rather than at the first request because a plane that boots
    /// and serves is a plane somebody believes is configured.
    #[error(
        "this runtime has no policy engine — an HTTP surface with no authorization \
         layer grants every authenticated caller the whole plane; wire one (start \
         with `DenyAll`) before opening a port"
    )]
    NoPolicy,

    /// No plane was registered, so the surface would answer for nobody.
    ///
    /// Serving zero tenants is not a configuration, it is a startup that looks
    /// successful and refuses every request — the failure an operator debugs
    /// from the wrong end.
    #[error(
        "no planes were registered — this surface would authenticate callers \
         and then refuse all of them; register at least one with `Planes::one`"
    )]
    NoPlanes,

    /// A tenant's policy set cannot evaluate a request this surface asks.
    ///
    /// The operator API asks under `{roles, tenant}` alone. A rule reading
    /// `context.delegation_depth` or `context.label` with no action scope and
    /// no `has` guard is evaluated here too, errors, and refuses every route —
    /// with a 500, during the incident somebody opened the API to handle.
    #[error(
        "tenant '{tenant}''s policy set cannot evaluate the operator API's requests: \
         {problems} — they carry only `roles` and `tenant`; scope the rule to the \
         actions it is about, or guard the read with `context has …`"
    )]
    PolicyUnevaluable { tenant: String, problems: String },
}

/// Whether `engine` can evaluate every request the operator API puts to it.
///
/// One probe per [`action::ALL`] verb, under the exact context a route sends.
/// Each returned string is a request shape the rules could not evaluate; an
/// empty answer says nothing about whether they are *right*. [`Api::new`]
/// refuses a plane whose engine reports anything.
#[must_use]
pub fn policy_problems(engine: &dyn crate::core::PolicyEngine) -> Vec<String> {
    let caller = Caller::new("preflight", vec!["preflight".to_owned()]);
    let context = caller.operator_context();
    let requests: Vec<PolicyRequest<'_>> = action::ALL
        .iter()
        .map(|action| PolicyRequest {
            principal: &caller.actor,
            principal_kind: crate::core::PrincipalKind::Subject,
            action,
            resource: "preflight.resource",
            context: &context,
        })
        .collect();
    engine.preflight(&requests)
}

/// What a stop request looks like on the wire.
///
/// No actor, for the same reason [`DecisionRequest`] has none: the person
/// stopping a run is recorded permanently, and an intervention somebody else can
/// sign is not an intervention. The reason is **required** — a stop with no
/// stated cause is indistinguishable from an outage to whoever finds the run
/// tomorrow.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    pub reason: String,
}

/// The next message of a conversation. Who says it is the authenticated
/// caller; there is no field for it.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageRequest {
    /// The caller's id for this message. Sending the same id again answers
    /// with the conversation and starts nothing.
    pub id: String,
    /// A string is read as text, and any other JSON as it is.
    #[schemars(extend("x-agentplane-holds" = "What to say: a string is read as text, and any other JSON as it is."))]
    pub content: serde_json::Value,
}

/// One line of a conversation.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct LineView {
    pub by: crate::journal::Speaker,
    /// The caller's id for a message it sent. Absent on an answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The journal record that holds the line.
    pub seq: u64,
    #[schemars(extend("x-agentplane-holds" = "The message as it was sent, or the answer as the agent gave it."))]
    pub content: serde_json::Value,
}

/// Whose turn it is in a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FloorView {
    /// The agent is working, or a person must approve its answer.
    Agent,
    /// The next message is awaited.
    Person,
    /// No further message is taken.
    Closed,
}

/// A run that is a conversation.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConversationView {
    pub run: String,
    pub lines: Vec<LineView>,
    pub floor: FloorView,
    /// When the conversation closes if nobody writes. Present while the next
    /// message is awaited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// Why no further message is taken. Present once it is closed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_because: Option<crate::journal::Ending>,
}

impl ConversationView {
    fn of(run: RunId, talk: crate::journal::Conversation) -> Self {
        use crate::journal::Floor;
        let (floor, until, closed_because) = match talk.floor {
            Floor::Agent => (FloorView::Agent, None, None),
            Floor::Person { until } => (
                FloorView::Person,
                Some(crate::core::format_timestamp(until)),
                None,
            ),
            Floor::Closed(why) => (FloorView::Closed, None, Some(why)),
        };
        Self {
            run: run.to_string(),
            lines: talk
                .lines
                .into_iter()
                .map(|line| LineView {
                    by: line.by,
                    id: line.id,
                    seq: line.seq,
                    content: line.content,
                })
                .collect(),
            floor,
            until,
            closed_because,
        }
    }
}

/// A verdict on what a run answered. Who judged is the authenticated caller;
/// there is no field for it.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssessRequest {
    /// What is judged — `helpful`, `action` — 1 to 64 of a-z, 0-9, `.`, `_`
    /// or `-`.
    pub name: String,
    /// A boolean, a finite number, or a label in the same grammar as `name`.
    pub value: crate::core::Score,
    /// Why, in the caller's words; sealed with the judged run's data.
    #[serde(default)]
    pub rationale: Option<String>,
}

/// Naming one webhook registration.
///
/// The pair is the registration's identity: `run` is the task it follows and
/// `id` is the config the receiver registered under it.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RearmRequest {
    pub run: String,
    pub id: String,
}

/// Answering a quarantine.
///
/// One field, and it is required for the same reason a cancellation's is —
/// harder here, because the reason *is* the evidence. A run reopened with no
/// stated finding is somebody clicking retry on a payment that may already have
/// gone out; the sentence is what makes it a judgement instead.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRequest {
    /// What was checked, in which system, and what it said.
    pub reason: String,
}

/// Asserting what happened to one effect the runtime could not decide.
///
/// The effect is named in the body rather than the path: a key is a 64-character
/// digest, and a path segment that long turns every operator's copy-paste into a
/// URL-encoding question for no gain.
///
/// `output` is present exactly for `landed` and refused otherwise, so a request
/// cannot quietly assert a landing and supply nothing for the run to read back —
/// nor supply a value under a verdict that says the call never took.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconcileRequest {
    /// The effect key, as `GET /runs/{run}` lists it under `undecided`.
    pub effect: String,
    /// `landed` or `did_not_happen`.
    #[schemars(extend("enum" = ["landed", "did_not_happen"]))]
    pub disposition: String,
    /// The result the run reads back. Required for `landed`, refused otherwise.
    #[serde(default)]
    #[schemars(extend("x-agentplane-holds" = "The effect's result, which the run reads back as its output. Required when `disposition` is `landed`, refused otherwise."))]
    pub output: Option<Value>,
    /// How this was established — which console, which reference, what it said.
    pub note: String,
}

/// An account of a missed obligation, on the wire.
///
/// Note what is absent, for the reason every other decision type here omits it:
/// **no actor**. Who looked comes from the [`Authenticator`], so an account
/// cannot name somebody the caller is not — and an account of a missed
/// obligation that named whoever the request said it was would be no account
/// at all.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeRequest {
    /// The matter the obligation belongs to.
    pub case: String,
    /// The obligation's name, unique within that case.
    pub obligation: String,
    /// What the reader has to say. May be empty: somebody who has looked and
    /// has nothing to add has still answered the question the listing asked.
    #[serde(default)]
    pub note: String,
}

/// Placing a legal hold on one matter.
#[derive(Debug, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaceHoldRequest {
    /// The matter to preserve.
    pub case: String,
    /// Why it may not be destroyed.
    ///
    /// **Not `#[serde(default)]`**, unlike an acknowledgement's note: a hold
    /// with no reason is a matter preserved indefinitely that nobody can
    /// account for, which reads exactly like a sweep that quietly stopped.
    pub reason: String,
}

/// Lifting one.
///
/// No actor field: the release is journaled under the authenticated caller
/// before the hold is removed, and the answer names the run holding that
/// record. No reason field either — the record outlives the matter, so it
/// carries names and instants only.
#[derive(Debug, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseHoldRequest {
    /// The matter to release.
    pub case: String,
}

/// Throwing the emergency stop.
///
/// The scope is the *durable key* — the forms
/// [`HaltScope::FORMS`](crate::quota::HaltScope::FORMS) lists — rather than a
/// tagged union, because that spelling is
/// the one an operator already types on the command line and the one the store
/// keeps. Two spellings of one scope is two ways for a lift to miss the halt it
/// meant to clear.
#[derive(Debug, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaceHaltRequest {
    /// What to stop.
    #[schemars(extend("x-agentplane-holds" = halt_scope_holds()))]
    pub scope: String,
    /// Why, for whoever looks next.
    ///
    /// Required, and required here for the reason it is required on the command
    /// line: the person who finds a plane stopped is usually not the person who
    /// stopped it.
    pub reason: String,
}

/// Lifting it.
///
/// No reason field, deliberately. A halt is the state somebody has to justify;
/// lifting one restores the default, and demanding a sentence for *returning to
/// normal* is how a control acquires the reputation that gets it routed around.
/// *Who* is not asked of the body: the lift is journaled under the
/// authenticated caller before the row goes, and the answer names the run
/// holding that record.
#[derive(Debug, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LiftHaltRequest {
    /// Which halt to clear.
    #[schemars(extend("x-agentplane-holds" = halt_scope_holds()))]
    pub scope: String,
}

/// What a decision looks like on the wire.
///
/// Note what is absent: **no actor, no roles**. Both come from the
/// [`Authenticator`], and leaving them out of the type means a request cannot
/// carry them even in principle.
///
/// `deny_unknown_fields` is the other half of that. Without it a body carrying
/// `"actor": "alice"` is accepted and silently ignored — the integrator who
/// wrote it believes they are deciding as Alice, the journal says otherwise, and
/// nobody finds out until an audit asks why the two disagree. Refusing the
/// request says so at the first call instead.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    /// Approve or reject a task asking for approval; `false` also declines a
    /// question. Exactly one of `approved` and `answer`.
    #[serde(default)]
    pub approved: Option<bool>,
    /// A question's answer: one of the offered choices, or free text where
    /// the question accepts it. Exactly one of `approved` and `answer`.
    #[serde(default)]
    pub answer: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    #[schemars(extend("x-agentplane-holds" = "Anything the decision adds. On an approved call task, the call's arguments in place of the model's, checked against the tool's schema; on a rejection, recorded advice. Absent or null for nothing."))]
    pub amendment: Value,
    /// The version of the task row this decision was made against — the
    /// [`TaskView::digest`] the caller read. A row that changed since is
    /// refused with 412 and nothing recorded. Absent, nothing is compared.
    #[serde(default)]
    pub digest: Option<crate::core::Digest>,
}

/// A person (or a channel) on a run's record, with what established the name.
///
/// Two fields rather than one string, because they are two facts and
/// [`I14`](crate::journal) forbids flattening control state into prose: an
/// operator reading `alice` needs to know whether an authenticator said so or
/// whether somebody holding the store typed it, and a rendered
/// `alice (asserted)` is a sentence a client would have to parse back.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct ActorView {
    pub actor: String,
    pub basis: String,
}

impl From<&crate::core::Operator> for ActorView {
    fn from(op: &crate::core::Operator) -> Self {
        Self {
            actor: op.actor().to_owned(),
            basis: op.basis().as_str().to_owned(),
        }
    }
}

/// A stop: who asked for it, why, and what becomes of the finished work.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct StopView {
    pub requested_by: ActorView,
    pub reason: String,
    pub mode: crate::core::StopMode,
}

impl From<&crate::journal::Cancellation> for StopView {
    fn from(stop: &crate::journal::Cancellation) -> Self {
        Self {
            requested_by: ActorView::from(&stop.actor),
            reason: stop.reason.clone(),
            mode: stop.mode,
        }
    }
}

/// A run, to somebody working out why it has stopped.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct RunView {
    pub run: String,
    /// `running`, `suspended`, or the sealed outcome.
    #[schemars(extend("x-agentplane-holds" = "`running`, `suspended`, or the status the run concluded with, as `GET /runs?outcome=` takes it."))]
    pub status: String,
    /// Why it is not finishing, in words.
    ///
    /// The field that earns this endpoint. "Suspended" tells an operator the run
    /// is stuck; it does not tell them whether to go and approve something, wait
    /// for a counterparty, or page somebody.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<String>,
    /// Why it ended the way it did, when the ending has a why.
    ///
    /// The sealed twin of `waiting_for`, absent for a success. Without it a
    /// failed run answers with the word "failed" and sends the reader into
    /// the journal for the one sentence the seal already records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Structured ceiling detail when `status == "exhausted"`.
    ///
    /// Kept beside the sentence because automation must not parse prose to
    /// decide which limit to raise or by how much.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exhaustion: Option<crate::core::BudgetExceeded>,
    pub sealed: bool,
    /// The stop standing against this run: who asked, why, and whether its
    /// finished work is undone or kept.
    ///
    /// Shown because a run that is still `running` with a stop standing against
    /// it is a *different* situation from one nobody has touched — it is about
    /// to unwind, and an operator who cannot see that will ask again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop: Option<StopView>,
    /// Whose decision this ending was, where a person made it.
    ///
    /// Distinct from `stop`, which answers *somebody has
    /// asked* about a run that may still be running. This answers *who ended
    /// it*, read back from the chain: the canceller, the operator who abandoned
    /// a quarantine, or the one who crossed into this tenant. Absent for every
    /// ending the runtime reached on its own.
    ///
    /// Beside `reason` rather than folded into it, because *who* and *why* are
    /// two questions — and an endpoint that answered the second and dropped the
    /// first left a break-glass crossing reporting its reason with nobody's
    /// name against it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<ActorView>,
    /// Journal length — the operator's handle on "is it doing anything".
    pub records: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case: Option<String>,
    /// Effects whose outcome this journal cannot establish.
    ///
    /// The field that makes a quarantine actionable. "Quarantined — an effect
    /// was announced and never terminated" names a situation; this names the
    /// call, the step and the key, which is what an operator needs to go and
    /// look it up and what they quote back to `POST /runs/{run}/reconcile`.
    ///
    /// Usually empty, and empty on a healthy run — so it costs nothing to carry
    /// on every read and there is no second endpoint to remember.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub undecided: Vec<crate::core::Undecided>,
    /// Changes this run made that landed and were not reversed: what a run
    /// stopped with its work kept, or one that failed, left in the world.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub standing: Vec<crate::core::Standing>,
}

/// A message that arrived and reached nobody.
///
/// **The payload is not here.** A dead letter is diagnosed from its identity
/// and its correlation keys — the question is always *which key does not match
/// what a run subscribed to* — and the body is a counterparty's content that
/// this route has no reason to hand out. On a sealed plane it is not even
/// readable without a key, and a listing that silently showed ciphertext to
/// some deployments and plaintext to others would be worse than one that shows
/// neither.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct DeadLetterView {
    /// Who sent it, and the id they gave it. Together these are the dedup
    /// identity, so they are what a counterparty is asked about.
    pub source: String,
    pub id: String,
    pub kind: String,
    /// The keys it was filed under — the answer, nine times in ten.
    pub correlation: Vec<crate::core::CorrelationKey>,
    pub received_at: String,
    /// Why it was retired, in the sweep's words.
    pub reason: String,
}

impl DeadLetterView {
    fn of(letter: &crate::core::DeadLetter) -> Self {
        Self {
            source: letter.event.source.clone(),
            id: letter.event.id.clone(),
            kind: letter.event.kind.clone(),
            correlation: letter.event.correlation.clone(),
            received_at: letter.received_at.to_string(),
            reason: letter.reason.clone(),
        }
    }
}

/// A webhook registration a delivery worker gave up on.
///
/// `config` is [redacted](crate::push::PushConfig::redacted): the bearer the
/// receiver registered is its own correlation secret, and a listing is not a
/// place to hand it back.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct ParkedPushView {
    #[schemars(extend("x-agentplane-holds" = "The registration as its receiver gave it, with its credentials redacted."))]
    pub config: Value,
    /// The first record this receiver has not acknowledged. Re-arming resumes
    /// here, which is the reason a parked row is kept rather than deleted.
    pub next_seq: u64,
    pub attempts: u32,
    /// What the receiver said last, which is what an operator fixes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// A task as an operator sees it.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct TaskView {
    pub id: String,
    pub run: String,
    pub kind: String,
    #[schemars(extend("x-agentplane-holds" = "The task's justification as the run wrote it: a summary, the proposed action, evidence, each with its provenance labels."))]
    pub justification: Value,
    pub priority: String,
    pub state: String,
    /// Whether the window closed unanswered and the task went to its wider
    /// audience. It then stays open until a person answers it.
    pub escalated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due_at: Option<String>,
    /// Who has reserved it, if anyone.
    ///
    /// Shown because the alternative is two reviewers reading the same case in
    /// parallel and one of them discovering, at the moment they submit, that the
    /// work was wasted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    /// Whether **this** caller may decide it.
    ///
    /// Computed per caller rather than left for the client to infer: whoever
    /// proposed the action can see the task, and has to be told here that it is
    /// not theirs to approve — rather than finding out from a refusal after
    /// they have read the case and made up their mind. Also false once the
    /// task is settled or its window has closed. Who holds it is `assignee`.
    pub decidable_by_you: bool,
    /// Whether any sentence in `justification` was written by something the
    /// run does not trust.
    ///
    /// The labels are in `justification` already, so this is derivable — and
    /// it is served anyway, for the reason `decidable_by_you` is: the failure
    /// mode is a client that renders the text and never walks the labels, and
    /// a reviewer who is not shown the distinction has not been given it. A
    /// flag a UI must actively ignore is harder to miss than a field it must
    /// actively read.
    pub has_untrusted_prose: bool,
    /// Why the proposal cannot be shown, when it cannot.
    ///
    /// Then `justification` carries no `proposed_action` and no evidence —
    /// never the envelope, which a client could display as if it were the
    /// arguments — and an approval is refused while a rejection records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withheld: Option<crate::core::Withheld>,
    /// The task as a person should read it: every hidden or
    /// direction-changing code point escaped in place, every word mixing
    /// scripts flagged beside it.
    ///
    /// `justification` is the structured value for a program; this is the
    /// text for a reviewer, and it is the same rendering the terminal prints.
    /// A client that shows `justification` to a person renders invisible
    /// characters as nothing, which is how an approval covers what the
    /// approver could not see.
    pub rendering: crate::core::Rendering,
    /// The version of the stored task row, which a decision may name back as
    /// a precondition. It is of the row the store holds, not of the served
    /// `justification`, which withholds what this plane cannot open.
    pub digest: crate::core::Digest,
}

impl TaskView {
    fn of(task: Task, caller: &Caller) -> Self {
        Self {
            // The same predicate the store enforces, not a re-implementation of
            // it. A second copy of an authorization rule drifts, and the copy
            // that drifts is the one people read.
            decidable_by_you: task
                .admits(&caller.actor, &caller.roles, now_for_account())
                .is_ok(),
            escalated: task.escalated,
            has_untrusted_prose: task.justification.has_untrusted_prose(),
            withheld: task.withheld,
            rendering: task.rendering(),
            digest: task.justification.digest(),
            justification: serde_json::to_value(task.shown_justification()).unwrap_or(Value::Null),
            assignee: task.assignee,
            id: task.id.to_hex(),
            run: task.run.to_string(),
            kind: task.kind,
            priority: task.priority.as_str().to_owned(),
            state: task.state.as_str().to_owned(),
            case: task.case.map(|c| c.to_string()),
            due_at: task.due_at.and_then(|d| {
                d.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            }),
        }
    }
}

/// One page of the worklist.
///
/// An object rather than a bare array, for one reason: it can say it was cut
/// off. A queue of 140 items paged at 100 returns 100, and a bare array reads
/// exactly like a queue of 100 — which is the silent truncation this crate
/// refuses everywhere else.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct Worklist {
    /// What this caller could take, highest priority and oldest first.
    pub tasks: Vec<TaskView>,
    /// What this caller has claimed and not decided, in the same order. A
    /// claimed task is on nobody's open list, so this is where its holder
    /// finds it again.
    pub held: Vec<TaskView>,
    /// Whether there is more than this page, of either.
    ///
    /// Determined by asking the store for one more than the page size and
    /// dropping it, so it is a fact about the queue rather than a guess from a
    /// full page.
    pub truncated: bool,
}

/// The one shape every refusal answers with.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct ErrorBody {
    error: String,
}

/// One page of runs that ended a given way.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct RunList {
    #[schemars(extend("x-agentplane-holds" = OUTCOME_HOLDS))]
    outcome: String,
    runs: Vec<String>,
    truncated: bool,
}

/// The runs holding an admission slot.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct LiveRuns {
    runs: Vec<LiveRunView>,
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct LiveRunView {
    run: String,
    agent: Option<AgentView>,
    subject: Option<String>,
    stranded: bool,
}

/// The declared agent and revision governing a run.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct AgentView {
    name: String,
    version: String,
    digest: String,
}

/// The runs that are waiting, soonest due first.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct WaitingRuns {
    runs: Vec<WaitingRunView>,
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct WaitingRunView {
    run: String,
    waiting_for: crate::core::SuspendReason,
    until: String,
}

/// What on this plane needs a person.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct AttentionView {
    needs_attention: bool,
    conditions: Vec<ConditionView>,
    not_checked: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct ConditionView {
    condition: String,
    found: usize,
    at_least: bool,
    subjects: Vec<String>,
    unlisted: usize,
    remedy: String,
}

/// The last recovery rehearsal, or that there was none: every member but
/// `drilled` is present exactly when it is true.
#[derive(Debug, Default, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct DrillView {
    drilled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sound: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cases: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_checked: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_size: Option<u64>,
}

/// One page of a run's journal.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct HistoryPage {
    run: String,
    from: crate::core::Seq,
    records: Vec<crate::journal::view::RecordView>,
    truncated: bool,
    next_from: Option<crate::core::Seq>,
}

/// What a run answered, with what it may be believed and how far it may go.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct RunOutput {
    run: String,
    #[schemars(extend("x-agentplane-holds" = "The value the run's last step produced, as the run's own output schema shapes it."))]
    output: Value,
    label: LabelView,
}

/// A value's label, as a reader outside the plane is shown it.
///
/// Served beside every value this surface hands out, because a caller acting
/// on an answer needs to know whether a model, a peer or a person wrote it.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct LabelView {
    /// `trusted` or `untrusted`.
    trust: crate::core::Trust,
    sensitivity: crate::core::Sensitivity,
    /// Every source that influenced the value.
    provenance: Vec<String>,
}

impl From<&crate::core::Label> for LabelView {
    fn from(label: &crate::core::Label) -> Self {
        Self {
            trust: label.trust,
            sensitivity: label.sensitivity,
            provenance: label.provenance.iter().map(ToString::to_string).collect(),
        }
    }
}

/// The run a verdict was recorded in.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct AssessAnswer {
    record: String,
}

/// One verdict, as a reader outside the plane is shown it.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct AssessmentView {
    name: String,
    value: crate::core::Score,
    by: ActorView,
    at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rationale: Option<String>,
}

impl From<&crate::core::Assessment> for AssessmentView {
    fn from(a: &crate::core::Assessment) -> Self {
        Self {
            name: a.name().to_owned(),
            value: a.value().clone(),
            by: ActorView::from(a.by()),
            at: a.at().to_string(),
            rationale: a.rationale().map(str::to_owned),
        }
    }
}

/// The verdicts on one run: those standing, and every one recorded.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct AssessmentsView {
    run: String,
    /// The last verdict by each person on each metric.
    current: Vec<AssessmentView>,
    /// Every verdict, in the order recorded — one a later verdict replaced
    /// included; the newest when there are more than one page holds.
    history: Vec<AssessmentView>,
    /// Whether older verdicts were left out of `history`. `current` is always
    /// over every one.
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct CancelAnswer {
    /// Whether this request recorded the stop. False when one already stood,
    /// and nothing about it changed.
    recorded: bool,
    /// The stop that stands: this one, or the one that came first.
    stop: StopView,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct QuarantineAnswer {
    decided_by: String,
    decision: String,
    status: String,
    reason: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct ReconcileAnswer {
    asserted_by: String,
    effect: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct DecideAnswer {
    decided_by: String,
    /// False when this caller had already answered the task: that answer
    /// stands, and `verdict` only repeats what this request asked for.
    recorded: bool,
    verdict: crate::core::TaskVerdict,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct CaseList {
    #[schemars(extend("enum" = case_statuses()))]
    status: String,
    cases: Vec<crate::core::Case>,
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct ObligationList {
    obligations: Vec<crate::core::Deadline>,
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct DeadLetters {
    dead_letters: Vec<DeadLetterView>,
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct AcknowledgeAnswer {
    acknowledged_by: crate::core::Operator,
    obligation: String,
    /// False when somebody had already accounted for it.
    recorded: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct CaseAnswer {
    case: crate::core::Case,
    deadlines: Vec<crate::core::Deadline>,
    history: Vec<crate::journal::view::RecordView>,
    history_truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct HoldList {
    /// The holds standing now, oldest first; empty under `?state=released`.
    holds: Vec<HoldView>,
    /// The recorded releases, newest first; empty unless `?state=released`.
    released: Vec<HoldReleaseView>,
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct HoldView {
    case: String,
    /// Unix seconds.
    placed_at: i64,
    reason: String,
    /// Who placed it, and what established the name.
    by: String,
    basis: String,
}

/// One recorded release: who released the hold, and the hold it ended. The
/// hold's reason is not part of the record, so it is not here.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct HoldReleaseView {
    case: String,
    by: String,
    basis: String,
    /// Unix seconds.
    released_at: i64,
    placed_by: String,
    placed_basis: String,
    /// Unix seconds.
    placed_at: i64,
    /// The run holding the release record.
    record: String,
}

/// Which side of a register to list: what stands now, or what was ended.
#[derive(serde::Deserialize, JsonSchema)]
struct HoldStateQuery {
    #[schemars(extend("enum" = hold_states()))]
    state: Option<String>,
}

/// Which side of a register to list: what stands now, or what was ended.
#[derive(serde::Deserialize, JsonSchema)]
struct HaltStateQuery {
    #[schemars(extend("enum" = halt_states()))]
    state: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct PlaceHoldAnswer {
    case: String,
    /// Whether this call placed the hold; false when one was already standing.
    placed: bool,
    in_force: Option<HoldInForce>,
}

/// The hold the store is acting on, whoever placed it.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct HoldInForce {
    placed_at: i64,
    reason: String,
    by: String,
    basis: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct ReleaseHoldAnswer {
    case: String,
    lifted: bool,
    /// Who released it: the authenticated caller.
    by: String,
    basis: String,
    /// The run holding the release record; absent when nothing was held, so
    /// nothing was written.
    record: Option<String>,
    /// Whether this call removed the hold's row. `false` with a `record` when
    /// another release removed it first; the matter is released either way.
    removed: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct HaltList {
    /// The halts standing now; empty under `?state=lifted`.
    halts: Vec<HaltView>,
    /// The recorded lifts, newest first; empty unless `?state=lifted`.
    lifted: Vec<HaltLiftView>,
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct HaltView {
    #[schemars(extend("x-agentplane-holds" = halt_scope_holds()))]
    scope: String,
    covers: String,
    reason: String,
    /// Who threw it, and what established the name.
    by: String,
    basis: String,
    /// Unix seconds.
    thrown_at: i64,
}

/// One recorded lift: who lifted the halt, and the halt it ended.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct HaltLiftView {
    #[schemars(extend("x-agentplane-holds" = halt_scope_holds()))]
    scope: String,
    by: String,
    basis: String,
    /// Unix seconds.
    lifted_at: i64,
    reason: String,
    thrown_by: String,
    thrown_basis: String,
    /// Unix seconds.
    thrown_at: i64,
    /// The run holding the lift record.
    record: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct PlaceHaltAnswer {
    #[schemars(extend("x-agentplane-holds" = halt_scope_holds()))]
    scope: String,
    halted: bool,
    reason: String,
    by: String,
    basis: String,
    /// What the halt reaches, which depends on the scope.
    reach: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct LiftHaltAnswer {
    #[schemars(extend("x-agentplane-holds" = halt_scope_holds()))]
    scope: String,
    halted: bool,
    was_standing: bool,
    /// Who lifted it: the authenticated caller.
    by: String,
    basis: String,
    /// The run holding the lift record; absent when nothing was standing, so
    /// nothing was written.
    record: Option<String>,
    /// Whether this call removed the halt's row. `false` with a `record` when
    /// another lift removed it first; the scope is clear either way.
    removed: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
#[cfg_attr(not(feature = "push"), allow(dead_code))]
struct ParkedPush {
    parked: Vec<ParkedPushView>,
    truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
#[cfg_attr(not(feature = "push"), allow(dead_code))]
struct RearmAnswer {
    rearmed: bool,
}

/// What became of a delivered event: `resumed` names the run it woke and
/// `started` the run it began, now or when it was first delivered.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct DeliveryAnswer {
    #[schemars(extend("enum" = ["resumed", "started", "buffered", "duplicate"]))]
    delivery: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    run: Option<String>,
}

/// An extractor whose refusal answers in the one error shape.
///
/// axum's extractors refuse in plain text. Wrapped in this, a malformed body,
/// a wrong content type, an unknown member or an undecodable path or query
/// answers with the extractor's own status and `{"error": "<sentence>"}`, the
/// shape every other refusal here takes — so a client parses one error body.
struct Uniform<E>(E);

impl<S, E> FromRequestParts<S> for Uniform<E>
where
    S: Send + Sync,
    E: FromRequestParts<S>,
    E::Rejection: IntoResponse,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let refused = match E::from_request_parts(parts, state).await {
            Ok(extracted) => return Ok(Self(extracted)),
            Err(rejection) => rejection.into_response(),
        };
        Err(ApiError::rejected(refused).await)
    }
}

impl<S, E> FromRequest<S> for Uniform<E>
where
    S: Send + Sync,
    E: FromRequest<S>,
    E::Rejection: IntoResponse,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        let refused = match E::from_request(req, state).await {
            Ok(extracted) => return Ok(Self(extracted)),
            Err(rejection) => rejection.into_response(),
        };
        Err(ApiError::rejected(refused).await)
    }
}

/// Finish `work` whether or not anybody is still waiting for it.
///
/// A server drops a request's future when its client disconnects. Work awaited
/// inside that future would be cut between an effect's announcement and its
/// result, leaving a call that did land for a person to settle.
async fn to_completion<T, F>(work: F) -> T
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    use tracing::Instrument as _;
    match tokio::spawn(work.in_current_span()).await {
        Ok(done) => done,
        Err(stopped) => match stopped.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // The process's own executor is shutting down, and this waiter
            // goes with it.
            Err(_) => std::future::pending().await,
        },
    }
}

#[cfg(feature = "a2a-server")]
pub mod a2a;
#[cfg(feature = "a2a-server")]
mod a2a_stream;
#[cfg(feature = "ag-ui")]
pub mod agui;
#[cfg(feature = "dev")]
pub mod dev;
pub mod openapi;
#[cfg(any(feature = "dev", feature = "mcp-server-http"))]
pub(crate) mod rebinding;
#[cfg(any(feature = "a2a-server", feature = "ag-ui"))]
mod streams;
pub mod tokens;
#[cfg(feature = "push")]
pub mod webhook;

/// The tenants this process serves, one plane each.
///
/// # Why a registry rather than a tenant parameter
///
/// The tenant is a key component of a store handle, not an argument to it — a
/// query that forgets a predicate returns another tenant's rows, and a query
/// that cannot name them returns nothing. Keeping that property while serving
/// several tenants means several handles, and therefore several planes: one per
/// tenant, sharing one database and one connection pool.
///
/// So this maps a caller's tenant to the plane that answers for it. A caller
/// whose tenant has no plane is **refused**, not served from a default — a
/// fallback here would turn an unregistered tenant into somebody else's data.
///
/// # Registration cannot put a plane under the wrong name
///
/// A plane is filed under the tenant it was built with, never under a name given
/// alongside it. Two arguments that must agree are two arguments that can
/// disagree, and the disagreement here is silent: the plane works, and it
/// answers for the wrong people.
#[derive(Debug, Clone, Default)]
pub struct Planes {
    by_tenant: std::collections::HashMap<TenantId, Arc<Runtime>>,
}

impl Planes {
    /// Serve one tenant — the single-tenant deployment, spelled out.
    #[must_use]
    pub fn one(plane: Arc<Runtime>) -> Self {
        Self::default().and(plane)
    }

    /// Also serve this plane's tenant.
    ///
    /// # Panics
    ///
    /// If a plane for that tenant is already registered. Two planes for one
    /// tenant is a wiring mistake with no correct resolution — whichever wins,
    /// half the configuration is silently inert.
    #[must_use]
    pub fn and(mut self, plane: Arc<Runtime>) -> Self {
        let tenant = plane.tenant().clone();
        assert!(
            self.by_tenant.insert(tenant.clone(), plane).is_none(),
            "two planes are registered for tenant '{tenant}'. Whichever won, \
             the other's skills, budgets and policy would be silently inert"
        );
        self
    }

    /// The plane answering for **this caller's own** tenant, if this process
    /// serves it.
    ///
    /// The tenant is read out of the caller rather than passed beside it, and
    /// that is the whole of the control. A signature taking a bare
    /// [`TenantId`] cannot tell *my tenant* from *somebody else's*, so it
    /// serves both and the difference lives in whether the handler remembered
    /// to pass the right one — which is a convention, and a control that must
    /// be invoked is not one. Here the only tenant a handler can name is the
    /// one its credential resolved to, and reaching any other is spelled
    /// [`Planes::cross`], which records the crossing first.
    ///
    /// What this does **not** claim is that a cross-tenant read is impossible:
    /// an embedder can build a [`Caller`] naming any tenant. That is the
    /// [`Authenticator`]'s job and a deliberate act, not a forgotten step, and
    /// it is the seam where a deployment decides what a credential means. The
    /// property held here is narrower and worth stating exactly: **no code path
    /// reaches another tenant's plane by accident**, because none can name one.
    #[must_use]
    pub fn get(&self, caller: &Caller) -> Option<&Arc<Runtime>> {
        self.by_tenant.get(&caller.tenant)
    }

    /// Reach a tenant that is **not** the caller's, recording the crossing first.
    ///
    /// The one sanctioned exception to isolation, and the only door through
    /// which it is spelled. [`Runtime::record_break_glass`] writes the record
    /// and returns an error if it cannot; this makes that record a
    /// **precondition of holding the plane** rather than a step an admin
    /// handler is asked to remember. A failure to record is therefore a failure
    /// to access, by construction — which is the sentence the operations guide
    /// has always used and, until this existed, described a convention.
    ///
    /// That is the same move as the rest of this registry. The tenant gate
    /// returns the plane *with* the caller so a handler cannot reach an
    /// unresolved store; a crossing returns the plane only *after* the crossed
    /// tenant's journal says who crossed it and why. A control that must be
    /// invoked is not one, and break-glass was the last one here that had to be.
    ///
    /// The whole [`Caller`] is taken rather than an actor, a role list and a
    /// tenant separately, because those three are one fact — who authenticated
    /// — and splitting them lets a handler record one operator's name against
    /// another's crossing. Four arguments that must agree are four arguments
    /// that can disagree, and the disagreement is silent: the record is
    /// written, it is signed, and it names the wrong person.
    ///
    /// The caller's own tenant as `target` is refused: reading your own data is
    /// not a crossing, and recording it as one would fill the break-glass
    /// backlog with non-events until nobody reads it.
    ///
    /// Who may pull it remains the deployment's policy decision. This decides
    /// only that pulling it is on the record.
    ///
    /// # Errors
    ///
    /// * [`RuntimeError::PlanContract`](crate::core::RuntimeError::PlanContract) if `target` is the caller's own
    ///   tenant, or if the reason is blank.
    /// * [`RuntimeError::UnknownTenant`](crate::core::RuntimeError::UnknownTenant) if this process serves no plane for
    ///   `target` — refused rather than defaulted, exactly as [`Planes::get`] is.
    /// * Whatever the store returned if the record could not be written. The
    ///   plane is not handed back in that case.
    pub async fn cross(
        &self,
        caller: &Caller,
        target: &TenantId,
        reason: &str,
    ) -> Result<&Arc<Runtime>, crate::core::RuntimeError> {
        if caller.tenant == *target {
            return Err(crate::core::RuntimeError::PlanContract(format!(
                "'{target}' is the caller's own tenant, so this is not a crossing — \
                 use `Planes::get`. Recording it as break-glass would bury the real \
                 crossings among routine reads"
            )));
        }
        let plane = self
            .by_tenant
            .get(target)
            .ok_or_else(|| crate::core::RuntimeError::UnknownTenant(target.to_string()))?;
        // The record first, and the plane only if it landed.
        plane
            .record_break_glass(
                &crate::core::Operator::authenticated(caller.actor.clone()).map_err(|e| {
                    crate::core::RuntimeError::Store(crate::core::StoreError::Backend(
                        e.to_string(),
                    ))
                })?,
                &caller.roles,
                reason,
            )
            .await?;
        Ok(plane)
    }

    /// Every tenant served, for an operator checking their wiring.
    pub fn tenants(&self) -> impl Iterator<Item = &TenantId> {
        self.by_tenant.keys()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_tenant.is_empty()
    }
}

impl From<Arc<Runtime>> for Planes {
    fn from(plane: Arc<Runtime>) -> Self {
        Self::one(plane)
    }
}

/// What one authenticated request may touch.
///
/// The plane travels with the caller, and there is deliberately no other way for
/// a route to reach one: `Api` holds a *registry*, not a runtime, so a handler
/// cannot read a store without first having resolved which tenant's store it is.
/// The registry's own lookups take the caller too, so a route cannot name a
/// tenant other than the one it authenticated — the accidental cross-tenant
/// read is not guarded against here, it is unspellable. The deliberate one is
/// [`Planes::cross`], and it is on the record.
struct Session {
    caller: Caller,
    plane: Arc<Runtime>,
}

/// Everything the routes need.
#[derive(Clone)]
pub struct Api {
    planes: Planes,
    auth: Arc<dyn Authenticator>,
    /// How many worklist items one request may return.
    limit: usize,
    /// How much history one view returns — a matter's, or a run's.
    history: usize,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("tenants", &self.planes.tenants().collect::<Vec<_>>())
            .field("limit", &self.limit)
            .field("history", &self.history)
            .finish_non_exhaustive()
    }
}

impl Api {
    /// Default worklist page size.
    pub const DEFAULT_LIMIT: usize = 100;

    /// Default bound on how much of a matter's history one case view returns.
    ///
    /// Bounded because a case can run for months and an operator page is not a
    /// bulk export. The response says when it truncated, because a shortened
    /// list is shaped exactly like a complete one and a reader who cannot tell
    /// will read absence as evidence.
    pub const DEFAULT_HISTORY_LIMIT: usize = 200;

    /// Build the surface over one plane, or several.
    ///
    /// Takes anything that becomes [`Planes`], so a single-tenant deployment
    /// still passes its runtime and reads the same as before.
    ///
    /// # Errors
    ///
    /// [`ApiSetupError::NoPolicy`] if **any** plane has no policy engine — one
    /// ungoverned tenant among governed ones is the one an attacker looks for.
    /// [`ApiSetupError::NoPlanes`] if none was registered, which would serve
    /// nobody while starting cleanly.
    pub fn new(
        planes: impl Into<Planes>,
        auth: Arc<dyn Authenticator>,
    ) -> Result<Self, ApiSetupError> {
        let planes = planes.into();
        if planes.is_empty() {
            return Err(ApiSetupError::NoPlanes);
        }
        for plane in planes.by_tenant.values() {
            let Some(policy) = plane.policy() else {
                return Err(ApiSetupError::NoPolicy);
            };
            let problems = policy_problems(policy.as_ref());
            if !problems.is_empty() {
                return Err(ApiSetupError::PolicyUnevaluable {
                    tenant: plane.tenant().to_string(),
                    problems: problems.join("; "),
                });
            }
        }
        Ok(Self {
            planes,
            auth,
            limit: Self::DEFAULT_LIMIT,
            history: Self::DEFAULT_HISTORY_LIMIT,
        })
    }

    /// How many entries one listing page returns.
    ///
    /// Every listing reads one past this and truncates, so *there is more* is a
    /// fact rather than an inference from a full page. The read is saturating:
    /// a ceiling set at the type's own maximum would otherwise wrap the
    /// request to zero, and a backlog that answers empty is the one failure a
    /// listing must not have.
    #[must_use]
    pub const fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    /// How much history one view returns — a matter's, or a run's.
    ///
    /// Its own knob rather than [`limit`](Self::limit), because the two bound
    /// different readings: a list page is scanned, a history is followed — and
    /// an operator who widens the worklist page should not silently deepen
    /// every case view with it.
    ///
    /// One knob for both histories rather than two, because they are the same
    /// reading: a page of records a caller continues from a cursor. A run's is
    /// the one that keeps going — `?from=<seq>` picks up where the last page
    /// stopped — while a matter's is bounded by the matter.
    #[must_use]
    pub const fn history_limit(mut self, limit: usize) -> Self {
        self.history = limit;
        self
    }

    /// The router.
    ///
    /// Every route authenticates and then authorizes. There is no
    /// unauthenticated one to forget about and no "internal" path that skips
    /// either gate — `tests/wire/api.rs` walks the route table and asserts it.
    ///
    /// The routes are [`openapi::ROUTES`], the table the published document is
    /// generated from, so a route is added in one place and is documented by
    /// being served.
    pub fn router(self) -> Router {
        let mut router = Router::new();
        for route in openapi::ROUTES {
            router = router.route(route.path, route.served());
        }
        // Several routes drive a run while the caller waits. The run is the
        // plane's: a client that hangs up stops listening and stops nothing.
        router
            .layer(axum::middleware::from_fn(
                |request: Request, next: axum::middleware::Next| to_completion(next.run(request)),
            ))
            .with_state(self)
    }

    /// Authenticate, resolve the tenant's plane, then authorize.
    ///
    /// One function so that a route cannot do part of it, and returning the
    /// plane so that a route cannot reach a different one. `action` is the
    /// `api:` verb the policy set keys on.
    ///
    /// The order is load-bearing. The plane is resolved **before** the policy
    /// question, because the policy that answers it belongs to that tenant: a
    /// shared engine would let one tenant's rules decide another's requests, and
    /// the tenant with the laxest rules would effectively set everybody's.
    async fn gate(
        &self,
        headers: &HeaderMap,
        action: &str,
        resource: &str,
    ) -> Result<Session, ApiError> {
        let caller = self.auth.authenticate(headers).await?;
        self.authorize(caller, action, resource)
    }

    /// [`gate`](Self::gate) for a caller already authenticated, so a route
    /// that needs the caller before it knows the resource authenticates once.
    fn authorize(&self, caller: Caller, action: &str, resource: &str) -> Result<Session, ApiError> {
        // Refused, never defaulted. Falling back to a default plane would turn
        // an unregistered tenant into somebody else's data, and it would look
        // like working software.
        let plane = self.planes.get(&caller).ok_or_else(|| {
            ApiError(
                StatusCode::FORBIDDEN,
                "this deployment serves no plane for your tenant".to_owned(),
            )
        })?;
        let policy = plane.policy().ok_or_else(|| {
            ApiError(StatusCode::FORBIDDEN, "this plane is ungoverned".to_owned())
        })?;

        // Roles and tenant go in the context so a policy set can key on them
        // without this crate deciding what either means.
        let context = caller.operator_context();
        let decision = policy.authorize(&PolicyRequest {
            principal: &caller.actor,
            principal_kind: crate::core::PrincipalKind::Subject,
            action,
            resource,
            context: &context,
        });
        match decision {
            PolicyDecision::Permit => Ok(Session {
                caller,
                plane: Arc::clone(plane),
            }),
            PolicyDecision::Deny { reason } => Err(ApiError(StatusCode::FORBIDDEN, reason)),
            // Refused, and it is the plane that is broken rather than the
            // request: 500 rather than 403, because 403 tells an operator to
            // fix their credentials and this one is fixed in the policy set.
            PolicyDecision::Malformed { reason } => {
                // The engine's reason names rules, attributes and entity
                // types; it is the operator's, and the caller gets a sentence.
                tracing::error!(target: "agentplane::api", policy_error = true, reason, "the policy set could not be evaluated");
                Err(ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    POLICY_UNEVALUABLE.to_owned(),
                ))
            }
        }
    }
}

/// Actions this surface asks the policy engine about.
///
/// Named constants rather than inline literals so a deployment writing rules and
/// this crate dispatching them cannot disagree about spelling — and so a route
/// added without an action fails to compile rather than falling through to
/// somebody else's verb.
pub mod action {
    pub const RUN_READ: &str = "api:run.read";
    /// Reading a run's journal, record by record.
    ///
    /// Its own verb rather than a widened `run.read`, for the reason
    /// `obligation.list` is not a widened `case.list`: the status view answers
    /// *what is this doing and why is it not finishing* from a few fields, and
    /// this answers it with the run's inputs, its model exchanges and every
    /// argument it sent. A deployment that grants an on-call rota the first has
    /// said nothing about the second.
    pub const RUN_HISTORY: &str = "api:run.history";
    /// Reading what a run answered.
    ///
    /// Its own verb for the reason [`RUN_HISTORY`] is: the status view says
    /// *how* a run ended, and this hands over *what it said* — the caller's
    /// data, labelled. A rota that may see a run failed has not been granted
    /// its answer.
    pub const RUN_OUTPUT: &str = "api:run.output";
    /// Recording a verdict on what a run answered.
    pub const RUN_ASSESS: &str = "api:run.assess";
    /// Reading the verdicts recorded on a run.
    ///
    /// Apart from [`RUN_ASSESS`] for the reason a hold's placement is apart
    /// from its listing: who may judge and who may read the judgements are two
    /// grants, and a quality review reads far more than it writes.
    pub const RUN_ASSESSMENTS: &str = "api:run.assessments";
    /// Reading what a capability's runs came to over a window: how they ended
    /// and what people said about them.
    ///
    /// Apart from [`RUN_ASSESSMENTS`] because it answers across every run of a
    /// capability, and apart from [`RUN_LIST`] because it carries verdicts;
    /// authorized against the capability, so a rule can scope a team to its
    /// own.
    pub const CAPABILITY_TRACK: &str = "api:capability.track";
    pub const RUN_LIST: &str = "api:run.list";
    /// Reading which runs are executing **right now**.
    ///
    /// Its own verb rather than a widened [`RUN_LIST`], and the reason is that
    /// the two answer from different places about different things.
    /// [`RUN_LIST`] reads the journal's outcome index, so it answers only for
    /// runs that have *concluded*; this reads the tenant's admission slots, so
    /// it answers only for runs that have not. A deployment that granted an
    /// on-call rota the ability to see finished work has said nothing about
    /// whether they may enumerate what is in flight, which on a busy plane is a
    /// far better map of what a tenant is doing.
    pub const RUN_LIVE: &str = "api:run.live";
    /// Enumerating the runs that are waiting.
    ///
    /// A third set, and its own verb for the reason [`RUN_LIVE`] is separate
    /// from [`RUN_LIST`]: a suspended run has concluded nothing, so no outcome
    /// listing holds it, and it gave its admission slot back, so the live
    /// listing does not either. Answering *what is this tenant waiting on* is
    /// also the most revealing of the three — every pending approval, every
    /// timer, every correlation key somebody is expecting — so a deployment
    /// that granted the on-call rota a view of finished work has said nothing
    /// about whether they may read it.
    pub const RUN_WAITING: &str = "api:run.waiting";
    /// Asking whether anything on this plane needs a person.
    ///
    /// The roll-up over the backlogs, so its own verb: it answers across every
    /// one of them at once, which is strictly more than any single listing's
    /// grant. A deployment that let an on-call rota see quarantines has not
    /// thereby said they may enumerate every overdue approval and every
    /// unaccounted obligation in one request.
    pub const ATTENTION: &str = "api:attention";
    /// Read the last recovery rehearsal's verdict.
    ///
    /// Its own capability rather than folded into `api:attention`: *has this
    /// plane ever rehearsed recovery, and did it pass* is an auditor's
    /// question, and a deployment that wants to hand an auditor a read-only
    /// credential should not have to hand them the operational roll-up too.
    pub const DRILL_READ: &str = "api:drill.read";
    /// Stopping a run and undoing its work.
    pub const RUN_CANCEL: &str = "api:run.cancel";
    /// Stopping a run and leaving its finished work standing.
    ///
    /// Its own verb: undoing puts the world back, keeping accepts what the run
    /// did to it, and a grant of the first says nothing about the second.
    pub const RUN_KEEP: &str = "api:run.keep";
    /// Sending a message to a conversation, or ending it.
    ///
    /// A grant opens the route. The plane then hears only the caller who
    /// started the run, whatever the rule says.
    pub const RUN_MESSAGE: &str = "api:run.message";
    /// Handing a quarantined run back to be judged again.
    ///
    /// Its own verb rather than a widened `run.cancel`: cancelling asks for
    /// work to be *undone* and this asks for it to be *continued* — opposite
    /// intents, and a deployment that grants one has said nothing about the
    /// other.
    pub const RUN_REOPEN: &str = "api:run.reopen";
    /// Closing a quarantined run whose outcome will never be established.
    ///
    /// The gravest verb on this surface and deliberately the narrowest: it
    /// ends a run without unwinding, so whatever it left in the world stays
    /// there, and the authority to write that off is not the authority to
    /// retry.
    pub const RUN_ABANDON: &str = "api:run.abandon";
    /// Asserting, out of band, what happened to one effect in doubt.
    ///
    /// Separate from both of the above because it is *evidence* rather than a
    /// decision — the person who can look a charge up in the provider's console
    /// is often not the person who decides what the run does next.
    pub const EFFECT_RECONCILE: &str = "api:effect.reconcile";
    pub const TASK_LIST: &str = "api:task.list";
    pub const TASK_READ: &str = "api:task.read";
    pub const TASK_CLAIM: &str = "api:task.claim";
    pub const TASK_RELEASE: &str = "api:task.release";
    /// Displacing a named absent holder. Its own verb rather than a widened
    /// `task.claim`, so a policy set can hand it to a queue lead without
    /// handing displacement to every reviewer.
    pub const TASK_TAKEOVER: &str = "api:task.takeover";
    pub const TASK_DECIDE: &str = "api:task.decide";
    pub const CASE_READ: &str = "api:case.read";
    pub const CASE_LIST: &str = "api:case.list";
    /// Listing obligations that were missed. Its own verb rather than a widened
    /// `case.list`, because the party who must answer for a breach is a
    /// compliance function that has no reason to read matter state.
    pub const OBLIGATION_LIST: &str = "api:obligation.list";
    /// Accounting for one.
    ///
    /// Separate from reading the list because it is what takes an entry off
    /// it, and the party allowed to see what a deployment missed is not
    /// automatically the party allowed to declare it answered.
    pub const OBLIGATION_ACKNOWLEDGE: &str = "api:obligation.acknowledge";
    /// Reading which matters are preserved against erasure, and why.
    ///
    /// Its own verb because the audience is whoever answers for retention: the
    /// listing says what a deployment is still keeping and on whose
    /// instruction, not what any matter contains.
    pub const HOLD_LIST: &str = "api:hold.list";
    /// Placing one.
    ///
    /// Separate from reading the list for the reason acknowledging a breach is
    /// separate from listing breaches: seeing what is preserved and deciding
    /// what must be are different authorities.
    pub const HOLD_PLACE: &str = "api:hold.place";
    /// Lifting one.
    ///
    /// **Never folded into placing.** A hold preserves data; lifting one is
    /// what lets the next retention pass destroy it, so "manage holds" as a
    /// single grant would hand the power to authorise destruction to everybody
    /// who can prevent it.
    pub const HOLD_RELEASE: &str = "api:hold.release";
    /// Reading what is stopped right now.
    ///
    /// The emergency stop reached this surface late and for a reason worth
    /// keeping: its verbs existed only against a *store*, and the embedded
    /// backend admits one writer process — so the switch was unreachable from
    /// any process while the plane it stops was running, which is the only
    /// state it exists for. Legal holds had taken routes on the argument that a
    /// control exercised the moment somebody asks belongs where the asking
    /// happens. The emergency stop makes that argument more strongly.
    pub const HALT_LIST: &str = "api:halt.list";
    /// Throwing it.
    pub const HALT_PLACE: &str = "api:halt.place";
    /// Lifting it.
    ///
    /// **Never folded into throwing**, for the reason
    /// [`HOLD_RELEASE`] is not folded into [`HOLD_PLACE`]: one of the pair
    /// stops work and the other lets it start again, and a deployment handing
    /// out *stop the plane* has said nothing about who may start it.
    pub const HALT_LIFT: &str = "api:halt.lift";
    pub const EVENT_DELIVER: &str = "api:event.deliver";
    /// Starting an agent with a delivered event, where its `spec.triggers`
    /// names it. The resource is the agent.
    ///
    /// Asked beside [`EVENT_DELIVER`], so a sender may be allowed to answer
    /// waiting runs and start nothing.
    pub const EVENT_START: &str = "api:event.start";
    /// Reading the messages that arrived and reached nobody.
    ///
    /// Its own verb because the audience is whoever owns the *integration* —
    /// a dead letter means a correlation key does not match what a run
    /// subscribed to, which is a question about the emitter, not about any
    /// matter's contents.
    pub const DEADLETTER_LIST: &str = "api:deadletter.list";
    /// Reading the webhook registrations a delivery worker gave up on.
    pub const PUSH_LIST: &str = "api:push.list";
    /// Re-arming one. Separate from reading it because it resumes outbound
    /// traffic to a third party's endpoint, which is a decision rather than a
    /// look.
    pub const PUSH_REARM: &str = "api:push.rearm";

    /// Every action this surface can ask about.
    ///
    /// Exists so a deployment can enumerate what it must write rules for, and so
    /// a test can assert the route table and this list agree.
    ///
    /// Completeness here is load-bearing, not documentation: a deployment
    /// writes its rules by enumerating this list against a deny-by-default
    /// engine, so a verb omitted from it is a route refused to everybody —
    /// and the routes behind these verbs are the backlogs somebody must be
    /// able to clear. The gate-denial walk in `tests/wire/api.rs` therefore
    /// covers **every** route, not a sample: a sampled walk compared against
    /// this list can omit the same verb from both sides and pass.
    pub const ALL: &[&str] = &[
        RUN_READ,
        RUN_HISTORY,
        RUN_OUTPUT,
        RUN_ASSESS,
        RUN_ASSESSMENTS,
        CAPABILITY_TRACK,
        RUN_LIST,
        RUN_LIVE,
        RUN_WAITING,
        ATTENTION,
        DRILL_READ,
        RUN_CANCEL,
        RUN_KEEP,
        RUN_MESSAGE,
        RUN_REOPEN,
        RUN_ABANDON,
        EFFECT_RECONCILE,
        TASK_TAKEOVER,
        TASK_LIST,
        TASK_READ,
        TASK_CLAIM,
        TASK_RELEASE,
        TASK_DECIDE,
        CASE_READ,
        CASE_LIST,
        OBLIGATION_LIST,
        OBLIGATION_ACKNOWLEDGE,
        HOLD_LIST,
        HOLD_PLACE,
        HOLD_RELEASE,
        HALT_LIST,
        HALT_PLACE,
        HALT_LIFT,
        EVENT_DELIVER,
        EVENT_START,
        DEADLETTER_LIST,
        PUSH_LIST,
        PUSH_REARM,
    ];
}

/// An error as it reaches the wire.
///
/// Deliberately terse. A stack of internal detail on a 500 is how a store's
/// schema, a peer's hostname, or a policy's shape leaks to whoever is probing.
/// Policy denials are the exception: their reason is written by the deployment
/// for the caller to act on, and withholding it is how an authorization layer
/// becomes something people route around.
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}

impl ApiError {
    /// An extractor's refusal, with its status and its sentence.
    async fn rejected(response: Response) -> Self {
        let status = response.status();
        let sentence = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned())
            .unwrap_or_default();
        if sentence.is_empty() {
            return Self(status, "the request could not be read".to_owned());
        }
        Self(status, sentence)
    }
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        Self(StatusCode::UNAUTHORIZED, e.to_string())
    }
}

/// An identifier in the path or body that does not parse as one.
fn bad(what: &str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, format!("not a {what} id"))
}

/// A request whose content is wrong, in a sentence that says how.
fn invalid(why: &str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, why.to_owned())
}

/// The authenticator handed back an actor no operator record can carry — an
/// empty or oversized name.
///
/// A 500, not a 400: nothing in the request can fix it. The deployment's
/// `Authenticator` produced a caller this plane cannot put a name to, and the
/// operator is the one who has to hear about it.
fn unusable_caller(error: &crate::core::OperatorError) -> ApiError {
    tracing::error!(
        target: "agentplane::api",
        %error,
        "the authenticator produced an actor no operator record can carry"
    );
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "the authenticated identity cannot be recorded".to_owned(),
    )
}

/// What a caller is told when the policy set could not evaluate its request.
const POLICY_UNEVALUABLE: &str = "the policy set could not evaluate this request";

/// The quota store, which holds halts and admission slots, or 501.
fn quota_wired(s: &Session) -> Result<(), ApiError> {
    s.plane
        .quota_store_if_wired()
        .map(|_| ())
        .ok_or_else(|| unavailable("quota"))
}

fn unavailable(what: &str) -> ApiError {
    ApiError(
        StatusCode::NOT_IMPLEMENTED,
        format!("this plane has no {what} store"),
    )
}

/// Reads are refused the same way whether the thing is missing or the store
/// broke, from the caller's side: both are 404 or 500 with no detail.
fn store_failed() -> ApiError {
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "the store is unavailable".into(),
    )
}

fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("no such {what}"))
}

/// One run's journal, from a sequence the caller names.
///
/// The gap this fills was an asymmetry with no reason behind it: `GET
/// /cases/{case}` serves the records of a matter, and the run view served a
/// *count* of them. So the one question a plane whose thesis is "the journal is
/// the plan of record" exists to answer — what did this run actually do — had no
/// in-band answer at all. The alternatives were `agentplane export`, which is an
/// offline artifact over the whole plane, and writing Rust against
/// `JournalStore::read`.
///
/// Cursored rather than paged by offset. A run's records are contiguous from
/// sequence one, so `from` is the next sequence a reader has not seen, which is
/// the same cursor the streaming surface and any resumable consumer already use
/// — and `next_from` is returned rather than left to be computed, because a
/// cursor a caller derives is a cursor two callers derive differently.
///
/// Bounded by the same page the case history uses, and `truncated` says so: a
/// history cut off at the limit is shaped exactly like a complete one, and a
/// reader who cannot tell reads absence as evidence.
async fn run_history(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
    Uniform(Query(page)): Uniform<Query<HistoryQuery>>,
) -> Result<Json<HistoryPage>, ApiError> {
    let s = api.gate(&headers, action::RUN_HISTORY, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;
    // Sequences start at one, so `0` and absence mean the same thing: from the
    // beginning. Taken as given otherwise — a cursor past the end is an empty
    // page, which is the truthful answer to "what have I not seen".
    let from = page.from.unwrap_or(1).max(1);

    // One more than the page — see the module doc on cursored lists.
    let mut records = s
        .plane
        .journal()
        .read_page(id, from, api.history.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    // An empty history at sequence one is a run nobody has heard of; an empty
    // one further along is a reader who has caught up. The two get different
    // answers because they are different facts.
    if records.is_empty() && from == 1 {
        return Err(not_found("run"));
    }

    let truncated = records.len() > api.history;
    records.truncate(api.history);
    let next_from = records.last().map(|r| r.body.seq + 1);

    Ok(Json(HistoryPage {
        run: id.to_string(),
        from,
        records: records
            .iter()
            .map(crate::journal::view::record_view)
            .collect(),
        truncated,
        // Only where there is more to ask for. A cursor handed back on a
        // complete page is one a caller loops on forever.
        next_from: truncated.then_some(next_from).flatten(),
    }))
}

/// What a run answered.
///
/// The labeled answer is re-derived and verified by strict replay, so this
/// is the costliest read on the run routes, and the reason it is a route of its
/// own rather than a field on the run view, which is read in a loop.
///
/// `404` for a run nobody has heard of; `409` for one that has not succeeded,
/// naming its status, for one whose data was erased, and for one whose
/// payloads are sealed to a key ring this plane does not hold.
async fn run_output(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
) -> Result<Json<RunOutput>, ApiError> {
    let s = api.gate(&headers, action::RUN_OUTPUT, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;
    let records = s
        .plane
        .journal()
        .read_page(id, 1, 1)
        .await
        .map_err(|_| store_failed())?;
    if records.is_empty() {
        return Err(not_found("run"));
    }
    let status = s
        .plane
        .recorded_outcome(id)
        .await
        .map_err(|_| store_failed())?
        .map_or_else(|| "running".to_owned(), |o| o.status.as_str().to_owned());
    let output = match s.plane.output(id).await {
        Ok(Some(output)) => output,
        Ok(None) => {
            return Err(ApiError(
                StatusCode::CONFLICT,
                format!("run {id} has not succeeded: it is {status}"),
            ));
        }
        Err(
            e @ (crate::core::RuntimeError::PayloadsErased { .. }
            | crate::core::RuntimeError::PayloadsSealed { .. }
            | crate::core::RuntimeError::ReplayOutputDiffers { .. }
            | crate::core::RuntimeError::ReplayOutputUnavailable { .. }),
        ) => {
            return Err(ApiError(StatusCode::CONFLICT, e.to_string()));
        }
        Err(e) => {
            tracing::error!(target: "agentplane::api", run = %id, error = %e, "re-deriving a run's answer failed");
            return Err(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the run's answer could not be re-derived".to_owned(),
            ));
        }
    };
    Ok(Json(RunOutput {
        run: id.to_string(),
        label: LabelView::from(output.label()),
        output: output.peek().clone(),
    }))
}

/// What was said in a conversation the caller started.
///
/// Anybody else's answers as an unknown run; an operator reads the run's
/// history. A held answer is not here until somebody approves it.
async fn run_messages(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
) -> Result<Json<ConversationView>, ApiError> {
    let s = api.gate(&headers, action::RUN_MESSAGE, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;
    s.plane
        .conversation_of(id, &s.caller.actor)
        .await
        .map(|talk| Json(ConversationView::of(id, talk)))
        .map_err(verdict_refused)
}

/// Send the next message, and answer once the agent did.
///
/// A client that gives up waiting loses nothing: the turn runs on, and the
/// same id sent again answers with it.
async fn say(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<MessageRequest>>,
) -> Result<Json<ConversationView>, ApiError> {
    let s = api.gate(&headers, action::RUN_MESSAGE, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;
    if body.id.trim().is_empty() {
        return Err(invalid("a non-empty 'id' is required"));
    }
    let message = crate::core::Message::new(&s.caller.actor, body.id, body.content);
    let plane = Arc::clone(&s.plane);
    to_completion(async move { plane.say(id, &message).await })
        .await
        .map(|talk| Json(ConversationView::of(id, talk)))
        .map_err(verdict_refused)
}

/// End a conversation.
async fn end_conversation(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
) -> Result<Json<ConversationView>, ApiError> {
    let s = api.gate(&headers, action::RUN_MESSAGE, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;
    let (plane, from) = (Arc::clone(&s.plane), s.caller.actor.clone());
    to_completion(async move { plane.end_conversation(id, &from).await })
        .await
        .map(|talk| Json(ConversationView::of(id, talk)))
        .map_err(verdict_refused)
}

/// Record a verdict on what a run answered.
///
/// `201` with the run the verdict was recorded in. The actor is the
/// authenticated caller, never a name in the body. `400` for a name, label or
/// number outside the grammar; `404` for a run nobody has heard of; `409` for
/// one with no answer to judge.
async fn assess_run(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<AssessRequest>>,
) -> Result<(StatusCode, Json<AssessAnswer>), ApiError> {
    let s = api.gate(&headers, action::RUN_ASSESS, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;
    let by = crate::core::Operator::authenticated(s.caller.actor.clone())
        .map_err(|e| unusable_caller(&e))?;
    let assessment = crate::core::Assessment::new(
        id,
        body.name,
        body.value,
        by,
        now_for_account(),
        body.rationale,
    )
    .map_err(|e| invalid(&e.to_string()))?;
    let record = s.plane.assess(assessment).await.map_err(|e| match e {
        crate::core::RuntimeError::Store(crate::core::StoreError::NotFound(_)) => not_found("run"),
        crate::core::RuntimeError::NotAssessable { .. } => {
            ApiError(StatusCode::CONFLICT, e.to_string())
        }
        _ => store_failed(),
    })?;
    tracing::info!(target: "agentplane::api", actor = %s.caller.actor, run = %id, record = %record, "run assessed");
    Ok((
        StatusCode::CREATED,
        Json(AssessAnswer {
            record: record.to_string(),
        }),
    ))
}

/// The verdicts recorded on a run, those standing and every one.
async fn run_assessments(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
) -> Result<Json<AssessmentsView>, ApiError> {
    let s = api.gate(&headers, action::RUN_ASSESSMENTS, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;
    // A mistyped id is not a run nobody judged.
    let known = s
        .plane
        .journal()
        .read_page(id, 1, 1)
        .await
        .map_err(|_| store_failed())?;
    if known.is_empty() {
        return Err(not_found("run"));
    }
    let read = s.plane.assessments(id).await.map_err(|_| store_failed())?;
    let current = read
        .current()
        .into_iter()
        .map(AssessmentView::from)
        .collect();
    let skip = read.history.len().saturating_sub(api.history);
    Ok(Json(AssessmentsView {
        run: id.to_string(),
        current,
        history: read.history[skip..]
            .iter()
            .map(AssessmentView::from)
            .collect(),
        truncated: skip > 0,
    }))
}

/// The window a track record covers: runs admitted from `since` until
/// `until`, both RFC 3339 instants.
#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TrackQuery {
    /// The first instant of the window; thirty days before `until` when absent.
    since: Option<String>,
    /// The first instant after it; now when absent.
    until: Option<String>,
}

/// The window a track record covers when the caller names no start.
const TRACK_WINDOW: std::time::Duration = std::time::Duration::from_hours(30 * 24);

/// What a capability's runs admitted in a window came to.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct TrackRecordView {
    capability: String,
    since: String,
    until: String,
    /// Every revision together.
    total: TrackView,
    /// Per declaration revision; `agent` absent for a skill with no manifest.
    revisions: Vec<RevisionView>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct RevisionView {
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<AgentRevisionView>,
    track: TrackView,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct AgentRevisionView {
    name: String,
    version: String,
    digest: String,
}

/// Runs and the standing verdicts on them.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct TrackView {
    admitted: u64,
    /// Admitted and not concluded.
    open: u64,
    /// Runs by how they stand concluded now: the last conclusion.
    outcomes: std::collections::BTreeMap<String, u64>,
    /// Each person's latest verdict per metric, by metric.
    metrics: std::collections::BTreeMap<String, MetricView>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct MetricView {
    /// Runs with at least one standing verdict on this metric.
    runs: u64,
    /// Standing verdicts, of every kind.
    verdicts: u64,
    passed: u64,
    failed: u64,
    labels: std::collections::BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    numbers: Option<NumberView>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
struct NumberView {
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
    mean: f64,
}

impl From<&crate::core::Track> for TrackView {
    fn from(t: &crate::core::Track) -> Self {
        Self {
            admitted: t.admitted,
            open: t.open(),
            outcomes: t.outcomes.clone(),
            metrics: t
                .metrics
                .iter()
                .map(|(metric, m)| {
                    let numbers = m.numbers.as_ref().map(|n| NumberView {
                        count: n.count,
                        sum: n.sum,
                        min: n.min,
                        max: n.max,
                        mean: n.mean().unwrap_or_default(),
                    });
                    let view = MetricView {
                        runs: m.runs,
                        verdicts: m.verdicts(),
                        passed: m.passed,
                        failed: m.failed,
                        labels: m.labels.clone(),
                        numbers,
                    };
                    (metric.clone(), view)
                })
                .collect(),
        }
    }
}

/// A capability's track record over a window.
async fn capability_track_record(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(capability)): Uniform<Path<String>>,
    Uniform(Query(q)): Uniform<Query<TrackQuery>>,
) -> Result<Json<TrackRecordView>, ApiError> {
    let s = api
        .gate(&headers, action::CAPABILITY_TRACK, &capability)
        .await?;
    // A `+` sent unencoded in an offset arrives as a space: read it back.
    let instant = |text: &str, what: &str| {
        crate::core::Timestamp::parse(
            &text.replace(' ', "+"),
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| invalid(&format!("`{what}` is not an RFC 3339 instant")))
    };
    let until = match &q.until {
        Some(text) => instant(text, "until")?,
        None => now_for_account(),
    };
    let since = match &q.since {
        Some(text) => instant(text, "since")?,
        None => until - TRACK_WINDOW,
    };
    let record = s
        .plane
        .track_record(&capability, since..until)
        .await
        .map_err(|e| match e {
            crate::core::RuntimeError::EmptyWindow { .. } => invalid(&e.to_string()),
            _ => store_failed(),
        })?;
    let rfc3339 = |t: crate::core::Timestamp| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| t.to_string())
    };
    Ok(Json(TrackRecordView {
        capability: record.capability.clone(),
        since: rfc3339(record.since),
        until: rfc3339(record.until),
        total: TrackView::from(&record.total()),
        revisions: record
            .revisions
            .iter()
            .map(|r| RevisionView {
                agent: r.agent.as_ref().map(|a| AgentRevisionView {
                    name: a.name.clone(),
                    version: a.version.clone(),
                    digest: a.digest.to_hex(),
                }),
                track: TrackView::from(&r.track),
            })
            .collect(),
    }))
}

/// Where in a run's journal to read from.
#[derive(serde::Deserialize, JsonSchema)]
struct HistoryQuery {
    from: Option<crate::core::Seq>,
}

async fn run_view(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
) -> Result<Json<RunView>, ApiError> {
    // Authorized against the run id, so a policy set can scope a caller to the
    // runs they are entitled to see rather than to the endpoint.
    let s = api.gate(&headers, action::RUN_READ, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;

    let records = s
        .plane
        .journal()
        .read(id, 1)
        .await
        .map_err(|_| store_failed())?;
    // An empty history is a run nobody has heard of. Distinguished here rather
    // than by the reader below, which answers `None` for *still running* too —
    // and those get different HTTP answers.
    if records.is_empty() {
        return Err(not_found("run"));
    }

    // Read through the runtime's own reader rather than matched again here.
    // This endpoint had its own copy of the match, and a copy is only as strong
    // as its laxest arm: it echoed an outcome string this build cannot
    // interpret straight into `status`, and reported a conclusion that says
    // `exhausted` and carries no typed ceiling as an ordinary exhaustion — the
    // one surface an operator uses to decide *which limit to raise*, answering
    // with nothing to raise. Both fail closed at the source.
    let observed = observed_status(&records);
    let status = observed
        .as_ref()
        .map_or_else(|| "running".to_owned(), |s| s.as_str().to_owned());
    // A suspension's sentence is *what it waits for*, which is a different
    // question from why it ended — so it fills `waiting_for` and leaves
    // `reason` empty, exactly as before.
    let waiting_for = match &observed {
        Some(RunStatus::Suspended(r)) => Some(r.to_string()),
        _ => None,
    };
    let reason = match &observed {
        Some(RunStatus::Suspended(_)) | None => None,
        Some(s) => s.reason().map(std::borrow::Cow::into_owned),
    };
    let exhaustion = match &observed {
        Some(RunStatus::Exhausted(limit)) => Some(limit.clone()),
        _ => None,
    };

    // A conclusion is not necessarily a closure. Failed and exhausted runs
    // carry `RunConcluded` records but deliberately remain open so an
    // operator can resume them. Merkle inclusion is the store's actual answer
    // to whether this run was sealed; the record variant's historical name is
    // not.
    let sealed = s
        .plane
        .journal()
        .inclusion_proof(id)
        .await
        .map_err(|_| store_failed())?
        .is_some();

    let case = records
        .iter()
        .find_map(|r| r.body.case.map(|c| c.to_string()));

    let stop = s
        .plane
        .cancellation(id)
        .await
        .map_err(|_| store_failed())?
        .map(|c| StopView::from(&c));

    let decided_by = observed
        .as_ref()
        .and_then(RunStatus::actor)
        .map(ActorView::from);

    Ok(Json(RunView {
        run: id.to_string(),
        status,
        waiting_for,
        reason,
        decided_by,
        exhaustion,
        sealed,
        stop,
        records: records.len() as u64,
        case,
        undecided: crate::journal::undecided_effects(&records),
        standing: crate::journal::standing_effects(&records),
    }))
}

/// Stop a run and undo what it did.
///
/// Returns `202`, not `200`: the request is durable when this returns, and the
/// run stops before its next effect. Reporting `200` would claim the run had
/// already stopped, which is true only when it was suspended — and an operator
/// who believes a running agent has halted when it has not is worse off than one
/// who knows they are waiting.
async fn cancel_run(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<CancelRequest>>,
) -> Result<(StatusCode, Json<CancelAnswer>), ApiError> {
    let s = api.gate(&headers, action::RUN_CANCEL, &run).await?;
    stop_run(&s, &run, &body, crate::core::StopMode::Undo).await
}

/// Stop a run and keep what it finished.
async fn keep_run(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<CancelRequest>>,
) -> Result<(StatusCode, Json<CancelAnswer>), ApiError> {
    let s = api.gate(&headers, action::RUN_KEEP, &run).await?;
    stop_run(&s, &run, &body, crate::core::StopMode::Keep).await
}

async fn stop_run(
    s: &Session,
    run: &str,
    body: &CancelRequest,
    mode: crate::core::StopMode,
) -> Result<(StatusCode, Json<CancelAnswer>), ApiError> {
    let id = RunId::parse(run).map_err(|_| bad("run"))?;
    // The one field of the record the operator writes, and the one a later
    // reader needs to understand why somebody stopped the work.
    if body.reason.trim().is_empty() {
        return Err(invalid("a non-empty 'reason' is required"));
    }

    // The actor is the authenticated caller; `CancelRequest` has no field for
    // one. Same rule as deciding a task.
    let actor = crate::core::Operator::authenticated(s.caller.actor.clone())
        .map_err(|e| unusable_caller(&e))?;
    let asked = match mode {
        crate::core::StopMode::Undo => s.plane.request_cancel(id, &actor, &body.reason).await,
        crate::core::StopMode::Keep => s.plane.request_keep(id, &actor, &body.reason).await,
    };
    let receipt = asked.map_err(verdict_refused)?;

    Ok((
        StatusCode::ACCEPTED,
        Json(CancelAnswer {
            // The stop that stands rather than the one asked for, so a second
            // operator does not believe they own the intervention.
            recorded: receipt.recorded,
            stop: StopView::from(&receipt.standing),
        }),
    ))
}

/// Hand a quarantined run back to the runtime to be judged again.
///
/// `200`, not `202`: this drives the pass itself and answers with what the run
/// reached. An operator who reopens a run wants to know whether it got any
/// further, and a `202` would send them back to poll the very endpoint that
/// told them nothing was wrong.
async fn reopen_run(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<QuarantineRequest>>,
) -> Result<(StatusCode, Json<QuarantineAnswer>), ApiError> {
    let s = api.gate(&headers, action::RUN_REOPEN, &run).await?;
    decide_quarantine(&s, &run, &body.reason, QuarantineDecision::Reopen).await
}

/// Close a quarantined run whose outcome will never be established.
///
/// Nothing is unwound — see [`QuarantineDecision::Abandon`]. What the run left
/// in the world stays there, and the doubt leaves the quarantine backlog for an
/// `agentplane audit` finding that no later action can clear.
async fn abandon_run(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<QuarantineRequest>>,
) -> Result<(StatusCode, Json<QuarantineAnswer>), ApiError> {
    let s = api.gate(&headers, action::RUN_ABANDON, &run).await?;
    decide_quarantine(&s, &run, &body.reason, QuarantineDecision::Abandon).await
}

/// The half the two decisions share, which is everything but the verb.
async fn decide_quarantine(
    s: &Session,
    run: &str,
    reason: &str,
    decision: QuarantineDecision,
) -> Result<(StatusCode, Json<QuarantineAnswer>), ApiError> {
    let id = RunId::parse(run).map_err(|_| bad("run"))?;
    // The decider is the authenticated caller; `QuarantineRequest` has no field
    // for one. Same rule as deciding a task or stopping a run.
    let outcome = s
        .plane
        .decide_quarantine(
            id,
            &crate::core::Operator::authenticated(s.caller.actor.clone())
                .map_err(|e| unusable_caller(&e))?,
            reason,
            decision,
        )
        .await
        .map_err(verdict_refused)?;
    Ok((
        StatusCode::OK,
        Json(QuarantineAnswer {
            decided_by: s.caller.actor.clone(),
            decision: decision.as_str().to_owned(),
            // What the run reached, which for a reopen is the whole answer: it
            // may have finished, failed, suspended, or come straight back to
            // the same quarantine on a doubt nobody answered.
            status: outcome.status.as_str().to_owned(),
            reason: outcome.status.reason().map(std::borrow::Cow::into_owned),
        }),
    ))
}

/// Assert, out of band, what happened to one effect the runtime could not decide.
///
/// Records the fact and changes no status: the run stays quarantined until
/// somebody reopens or abandons it. That is deliberate — several doubts can be
/// answered before the run is judged again, and answering one of three is not a
/// decision.
async fn reconcile_effect(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(run)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<ReconcileRequest>>,
) -> Result<(StatusCode, Json<ReconcileAnswer>), ApiError> {
    let s = api.gate(&headers, action::EFFECT_RECONCILE, &run).await?;
    let id = RunId::parse(&run).map_err(|_| bad("run"))?;
    let effect = crate::core::EffectKey::from_hex(&body.effect).map_err(|_| bad("effect"))?;

    // Paired here rather than in serde, so the refusal says which half is
    // wrong. A `landed` with no output is a run told to read back nothing; a
    // `did_not_happen` carrying one is a request whose two halves disagree, and
    // silently dropping the value would honour the half the sender did not mean.
    let assertion = match (body.disposition.as_str(), body.output) {
        ("landed", Some(output)) => Assertion::Landed(output),
        ("landed", None) => {
            return Err(invalid(
                "'landed' needs an 'output': a landed verdict is the result the run reads back",
            ));
        }
        ("did_not_happen", None) => Assertion::DidNotHappen,
        ("did_not_happen", Some(_)) => {
            return Err(invalid(
                "'did_not_happen' takes no 'output': a call that never took returned nothing",
            ));
        }
        _ => {
            return Err(invalid(
                "'disposition' must be 'landed' or 'did_not_happen'",
            ));
        }
    };

    s.plane
        .reconcile_effect(
            id,
            effect,
            assertion,
            &crate::core::Operator::authenticated(s.caller.actor.clone())
                .map_err(|e| unusable_caller(&e))?,
            &body.note,
        )
        .await
        .map_err(verdict_refused)?;

    Ok((
        StatusCode::OK,
        Json(ReconcileAnswer {
            asserted_by: s.caller.actor,
            effect: body.effect,
        }),
    ))
}

/// Classify why an operator's word about a run was refused, rather than
/// collapsing it.
///
/// A mistyped run id is a 404 and a store outage a 500; answering either as 409
/// tells the operator the run refused them, which sends them to read a state
/// that does not exist or teaches them a retryable outage is permanent.
fn verdict_refused(e: crate::core::RuntimeError) -> ApiError {
    match e {
        crate::core::RuntimeError::Store(crate::core::StoreError::NotFound(_)) => not_found("run"),
        crate::core::RuntimeError::Store(_) => store_failed(),
        other => ApiError(StatusCode::CONFLICT, other.to_string()),
    }
}

/// Runs that ended a given way — in practice, *what is quarantined right now*.
///
/// A quarantine is the most serious conclusion this runtime reaches, and a
/// status, an `error!` and a counter are not things an operator can ask for. A
/// run started with `spawn` returns before its status exists, so for those there
/// is nothing else to read.
///
/// One of the backlogs, and each is delivered by its own route because each has
/// a different party to reach: [`cases_by_status`], [`breached_obligations`],
/// [`worklist`], [`dead_letters`]. Counting them here would be a number that
/// goes stale the next time one is added, which is how a doc comment starts
/// lying about the thing it sits on.
async fn runs_by_outcome(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Query(q)): Uniform<Query<OutcomeQuery>>,
) -> Result<Json<RunList>, ApiError> {
    let outcome = q.outcome.unwrap_or_else(|| "quarantined".to_owned());
    let s = api.gate(&headers, action::RUN_LIST, &outcome).await?;

    // One more than the page — see the module doc on cursored lists.
    let mut found = s
        .plane
        .journal()
        .runs_by_outcome(&outcome, api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let truncated = found.len() > api.limit;
    found.truncate(api.limit);

    Ok(Json(RunList {
        outcome,
        runs: found.iter().map(ToString::to_string).collect(),
        truncated,
    }))
}

/// What is executing right now, and under whose authority.
///
/// The listing that makes `POST /runs/{run}/cancel` usable: `GET /runs` answers
/// from the journal's outcome index, which only *concluded* runs are in.
///
/// Each entry carries what a responder keys on — the declared agent and
/// revision, and the delegation subject the run was admitted under — because an
/// incident is rarely *cancel this run* but a revoked credential or a bad
/// deploy. `stranded` marks a lapsed lease: the recovery sweep's to resume, not
/// an operator's to cancel.
async fn live_runs(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Query(q)): Uniform<Query<LiveQuery>>,
) -> Result<Json<LiveRuns>, ApiError> {
    let s = api.gate(&headers, action::RUN_LIVE, "*").await?;
    quota_wired(&s)?;
    let mut found = s
        .plane
        .running_runs(api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    // **Filtered after the page, and the page is the bound.** `?subject=` is
    // what turns *withdraw an authority* into *and here is what is still acting
    // under it*, which is the whole reason the listing carries a subject. It
    // narrows what the caller reads and never widens it — the gate above
    // answered for the listing, not for a subject.
    //
    // `truncated` is decided before the filter, because the bound is on the
    // page read, not on the matches: a filter applied to a truncated page that
    // then reported `false` would tell a responder nothing else is acting
    // under a withdrawn authority when the runs past the page were never
    // looked at.
    let truncated = found.len() > api.limit;
    found.truncate(api.limit);
    if let Some(subject) = q.subject.as_deref() {
        found.retain(|live| live.subject.as_deref() == Some(subject));
    }

    Ok(Json(LiveRuns {
        runs: found
            .into_iter()
            .map(|live| LiveRunView {
                run: live.run.to_string(),
                agent: live.governed_by.map(|id| AgentView {
                    digest: id.digest.to_hex(),
                    name: id.name,
                    version: id.version,
                }),
                subject: live.subject,
                stranded: live.stranded,
            })
            .collect(),
        truncated,
    }))
}

/// What is waiting, and for what.
///
/// The listing the recovery runbook's last step needs: after a restore the
/// timers and subscriptions are gone — an export carries neither — so the runs
/// that were waiting are inert, and re-arming each one is what repairs its
/// waits. Answered from the journal rather than from the registrations,
/// precisely because the registrations are what is missing.
///
/// **Soonest due first**, so the runs whose instant has already passed sort to
/// the front. An ascending page is legitimate here because resuming a run
/// removes it from the listing.
async fn waiting_runs(
    State(api): State<Api>,
    headers: HeaderMap,
) -> Result<Json<WaitingRuns>, ApiError> {
    let s = api.gate(&headers, action::RUN_WAITING, "*").await?;
    let mut found = s
        .plane
        .waiting_runs(api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let truncated = found.len() > api.limit;
    found.truncate(api.limit);

    Ok(Json(WaitingRuns {
        runs: found
            .into_iter()
            .map(|w| WaitingRunView {
                run: w.run.to_string(),
                until: w.reason.until().to_string(),
                // The reason serialises as its own tagged shape, so a caller
                // reads `reason` to tell a timer from a correlation — the two
                // fail differently, and an instant that has not arrived is the
                // system working.
                waiting_for: w.reason,
            })
            .collect(),
        truncated,
    }))
}

/// Does anything on this plane need a person right now, and which thing.
///
/// The one request a dashboard makes. Each condition is **named** rather than
/// summed, because an operator acts on which one — three quarantines and one
/// dead letter is not "four" of anything — and `not_checked` says which
/// backlogs this plane has no store for, so an empty answer from a plane that
/// looked and one that could not are different sentences.
async fn attention(
    State(api): State<Api>,
    headers: HeaderMap,
) -> Result<Json<AttentionView>, ApiError> {
    let s = api.gate(&headers, action::ATTENTION, "*").await?;
    let found = s
        .plane
        .attention(now_for_account(), api.limit)
        .await
        .map_err(|_| store_failed())?;
    Ok(Json(AttentionView {
        needs_attention: found.any(),
        conditions: found
            .conditions
            .iter()
            .map(|c| ConditionView {
                condition: c.kind.to_owned(),
                found: c.found,
                at_least: c.at_least,
                subjects: c.subjects.clone(),
                unlisted: c.unlisted,
                // In this API's routes: a remedy naming a terminal verb to a
                // dashboard is a prescription its reader cannot fill here.
                remedy: c.remedy.http.to_owned(),
            })
            .collect(),
        not_checked: found.not_checked.iter().map(|&n| n.to_owned()).collect(),
    }))
}

/// **When this plane last rehearsed recovery, and whether it passed.**
///
/// The half that makes `drill` evidence rather than a command. Left to the
/// process that ran the verb, the answer is a CI log — the artifact this
/// project argues against relying on everywhere else.
///
/// A plane that has never rehearsed answers `{"drilled": false}` rather than
/// 404: *nobody has drilled this* is a finding an auditor came for, and a
/// missing resource reads as a missing feature.
async fn last_drill(
    State(api): State<Api>,
    headers: HeaderMap,
) -> Result<Json<DrillView>, ApiError> {
    let s = api.gate(&headers, action::DRILL_READ, "*").await?;
    let found = s.plane.last_drill().await.map_err(|e| match e {
        crate::core::RuntimeError::PlanContract(detail) => ApiError(StatusCode::NOT_FOUND, detail),
        _ => store_failed(),
    })?;
    Ok(Json(match found {
        None => DrillView::default(),
        Some(d) => DrillView {
            drilled: true,
            at: Some(d.at.to_string()),
            sound: Some(d.sound),
            cases: Some(d.cases),
            findings: Some(d.findings),
            // Kept beside `sound` rather than folded into it: a pass over
            // nothing is not a pass, and a reader who sees only the verdict
            // cannot tell the two apart.
            not_checked: Some(d.not_checked),
            // Which store it ran against, from the plane's own checkpoint —
            // so a rehearsal over a restored copy cannot be read as one over
            // production.
            origin: Some(d.origin),
            log_size: Some(d.size),
        },
    }))
}

/// Narrowing the live listing.
///
/// Absent means every run this tenant holds a slot for. `subject` is the
/// delegation subject a run was admitted under, so *what is still running for
/// the credential I just withdrew* is one query rather than a read-and-grep.
#[derive(serde::Deserialize, JsonSchema)]
struct LiveQuery {
    subject: Option<String>,
}

/// What the document says a run outcome holds. Not an enumeration: the
/// listing takes any text, and an outcome no run concluded with lists none.
const OUTCOME_HOLDS: &str = "The status a run concluded with, as `GET /runs/{run}` reports it — \
`quarantined`, `succeeded`, `cancelled`, `abandoned`, among others; `quarantined` when absent. \
An outcome no run concluded with lists no runs.";

/// Every case status, as the document enumerates it.
fn case_statuses() -> Vec<&'static str> {
    CaseStatus::ALL.iter().map(|c| c.as_str()).collect()
}

/// The `?state=` forms of the hold listing.
fn hold_states() -> Vec<&'static str> {
    vec!["standing", "released"]
}

/// The `?state=` forms of the halt listing.
fn halt_states() -> Vec<&'static str> {
    vec!["standing", "lifted"]
}

/// What the document says a halt scope holds: the forms the parser accepts.
fn halt_scope_holds() -> String {
    format!("A halt scope, one of {}.", crate::quota::HaltScope::forms())
}

/// Which ending to list. Defaults to the one somebody is looking for.
#[derive(serde::Deserialize, JsonSchema)]
struct OutcomeQuery {
    #[schemars(extend("x-agentplane-holds" = OUTCOME_HOLDS))]
    outcome: Option<String>,
}

async fn worklist(State(api): State<Api>, headers: HeaderMap) -> Result<Json<Worklist>, ApiError> {
    let s = api.gate(&headers, action::TASK_LIST, "*").await?;
    let tasks = s.plane.tasks().ok_or_else(|| unavailable("task"))?;

    // Filtered by the caller's *authenticated* roles. A caller cannot widen the
    // queue by asking for one they do not hold, because there is nowhere in the
    // request to ask.
    //
    // One more than the page — see the module doc on cursored lists.
    let mut queued = tasks
        .queue(&s.caller.roles, api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let mut held = tasks
        .held(&s.caller.actor, api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let truncated = queued.len() > api.limit || held.len() > api.limit;
    queued.truncate(api.limit);
    held.truncate(api.limit);

    let shown = |tasks: Vec<Task>| {
        tasks
            .into_iter()
            .map(|t| TaskView::of(t, &s.caller))
            .collect()
    };
    Ok(Json(Worklist {
        tasks: shown(queued),
        held: shown(held),
        truncated,
    }))
}

async fn task_view(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(task)): Uniform<Path<String>>,
) -> Result<Json<TaskView>, ApiError> {
    let s = api.gate(&headers, action::TASK_READ, &task).await?;
    let id = TaskId::parse(&task).map_err(|_| bad("task"))?;
    let tasks = s.plane.tasks().ok_or_else(|| unavailable("task"))?;

    let found = tasks
        .task(id)
        .await
        .map_err(|_| store_failed())?
        .ok_or_else(|| not_found("task"))?;

    // Eligibility is not a reason to hide a task: a reviewer barred by four-eyes
    // still needs to see that the item exists and why they cannot act on it.
    // `decidable_by_you` carries that, and the store — not this handler —
    // remains the thing that refuses the decision.
    Ok(Json(TaskView::of(found, &s.caller)))
}

/// Reserve a task, so two reviewers do not both work it.
///
/// Not merely advisory: `TaskStore::claim` enforces four-eyes and role
/// eligibility in the same transaction that reserves, so a reviewer who is not
/// permitted to decide is refused *here*, before they read the case — rather
/// than after they have made up their mind.
///
/// There is no body. The claimant is the authenticated caller, for the same
/// reason the decider is.
async fn claim(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(task)): Uniform<Path<String>>,
) -> Result<Json<TaskView>, ApiError> {
    let s = api.gate(&headers, action::TASK_CLAIM, &task).await?;
    let id = TaskId::parse(&task).map_err(|_| bad("task"))?;
    let tasks = s.plane.tasks().ok_or_else(|| unavailable("task"))?;

    let claimed = tasks
        .claim(id, &s.caller.actor, &s.caller.roles, now_for_account())
        .await
        .map_err(|e| claim_refused(&e))?;
    Ok(Json(TaskView::of(claimed, &s.caller)))
}

/// Give a task back without deciding it.
///
/// The endpoint that makes claiming safe to use. Without it a reviewer who
/// claims something and then cannot decide it has parked the item until an
/// operator edits the database — so the queue develops a habit of not claiming,
/// and the reservation stops meaning anything.
async fn release(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(task)): Uniform<Path<String>>,
) -> Result<StatusCode, ApiError> {
    let s = api.gate(&headers, action::TASK_RELEASE, &task).await?;
    let id = TaskId::parse(&task).map_err(|_| bad("task"))?;
    let tasks = s.plane.tasks().ok_or_else(|| unavailable("task"))?;

    // Only the holder may release. The store enforces it by matching the
    // assignee in the `UPDATE`, so a caller cannot free somebody else's work.
    tasks
        .release(id, &s.caller.actor)
        .await
        .map_err(|e| claim_refused(&e))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Take a task over from a holder who is not coming back.
///
/// The body names the holder being displaced, and the store treats that as a
/// compare-and-swap: a take-over decided from a stale queue view fails rather
/// than displacing whoever holds the task now. Eligibility — four-eyes
/// exclusion included — is re-checked in full for the caller, who is the new
/// holder for the same reason the claimant and the decider are the
/// authenticated caller and never a body field.
async fn take_over(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(task)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<TakeOverBody>>,
) -> Result<Json<TaskView>, ApiError> {
    let s = api.gate(&headers, action::TASK_TAKEOVER, &task).await?;
    let id = TaskId::parse(&task).map_err(|_| bad("task"))?;
    let tasks = s.plane.tasks().ok_or_else(|| unavailable("task"))?;

    let taken = tasks
        .take_over(
            id,
            &body.from,
            &s.caller.actor,
            &s.caller.roles,
            now_for_account(),
        )
        .await
        .map_err(|e| claim_refused(&e))?;
    Ok(Json(TaskView::of(taken, &s.caller)))
}

/// The one field a take-over carries: whose claim is being displaced.
#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TakeOverBody {
    from: String,
}

/// How a refused claim reaches the wire.
///
/// Ineligibility is a `403` and contention is a `409`, because the two ask
/// different things of the person reading them: one is "this is not yours to
/// decide", the other is "try again, or ask Bob". Collapsing them into one
/// status is how a reviewer retries something that will never succeed.
fn claim_refused(e: &crate::case::ClaimError) -> ApiError {
    use crate::case::ClaimError;
    let status = match *e {
        ClaimError::Excluded { .. } | ClaimError::WrongRole { .. } => StatusCode::FORBIDDEN,
        ClaimError::NotFound(_) => StatusCode::NOT_FOUND,
        ClaimError::AlreadyClaimed { .. }
        | ClaimError::NotPending { .. }
        | ClaimError::WindowClosed { .. }
        | ClaimError::NotHeld { .. }
        | ClaimError::AlreadyAnswered { .. } => StatusCode::CONFLICT,
        ClaimError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    // The store's own words: "you proposed this action" and "you hold the wrong
    // role" call for different fixes, and a generic denial sends an operator
    // hunting through a policy set for which of forty rules fired.
    let detail = if status == StatusCode::INTERNAL_SERVER_ERROR {
        "the store is unavailable".to_owned()
    } else {
        e.to_string()
    };
    ApiError(status, detail)
}

async fn decide(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(task)): Uniform<Path<String>>,
    Uniform(Json(body)): Uniform<Json<DecisionRequest>>,
) -> Result<Json<DecideAnswer>, ApiError> {
    let s = api.gate(&headers, action::TASK_DECIDE, &task).await?;
    let id = TaskId::parse(&task).map_err(|_| bad("task"))?;
    // A decision is stored as a task's answer and delivered as an event.
    s.plane.tasks().ok_or_else(|| unavailable("task"))?;
    s.plane.events().ok_or_else(|| unavailable("event"))?;

    // The actor is the authenticated caller. There is no other source for it:
    // `DecisionRequest` has no such field, so this is not a convention being
    // followed but the only construction available. `authenticated` is the
    // honest basis on this surface and only on this surface — an
    // `Authenticator` named the caller before the route ran.
    let verdict = match (body.approved, body.answer) {
        (Some(true), None) => crate::core::TaskVerdict::Approved,
        (Some(false), None) => crate::core::TaskVerdict::Rejected,
        (None, Some(answer)) => crate::core::TaskVerdict::Answered(answer),
        _ => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "a decision carries exactly one of `approved` and `answer`".to_owned(),
            ));
        }
    };
    let decision = Decision {
        verdict,
        decided: crate::core::Decided::By(
            crate::core::Operator::authenticated(s.caller.actor.clone())
                .map_err(|e| unusable_caller(&e))?,
        ),
        reason: body.reason,
        amendment: body.amendment,
        // Stamped by `decide_task` from the stored task, never from the body.
        reviewed: None,
    };

    // Roles likewise, and `decide_task` re-runs the four-eyes and eligibility
    // checks against the store. The control lives there, not in this handler —
    // an HTTP surface that enforced it itself would be a second copy that can
    // disagree with the one the in-process caller goes through.
    let delivery = s
        .plane
        .decide_task_at(id, &decision, &s.caller.roles, body.digest)
        .await
        .map_err(|e| match e {
            // The same classification the claim route answers with, from the
            // same function: an ineligible decider is a 403 with the store's
            // own reason, an unknown task a 404, contention a 409, and a store
            // outage a 500 — not one status a client cannot act on.
            crate::core::RuntimeError::TaskClaim(claim) => claim_refused(&claim),
            crate::core::RuntimeError::PolicyDenied(_) => {
                ApiError(StatusCode::FORBIDDEN, e.to_string())
            }
            // An outage while recording the answer, after the claim held. Not
            // a 409: a conflict tells the decider their verdict lost a race,
            // and this one was simply not written yet.
            crate::core::RuntimeError::Store(_) => store_failed(),
            // Not a conflict: nobody else holds the task, and retrying the
            // same approval here fails the same way. The body names the reason
            // and the two ways on — a plane holding the key ring, or a
            // rejection.
            // A verdict that does not decide this task is the same answer:
            // the body says which verdicts would, and nothing was recorded.
            crate::core::RuntimeError::ProposalWithheld { .. }
            | crate::core::RuntimeError::DecisionRefused { .. } => {
                ApiError(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
            }
            // The named version is not the row's: read it again.
            crate::core::RuntimeError::TaskChanged { .. } => {
                ApiError(StatusCode::PRECONDITION_FAILED, e.to_string())
            }
            other => ApiError(StatusCode::CONFLICT, other.to_string()),
        })?;

    Ok(Json(DecideAnswer {
        decided_by: s.caller.actor,
        recorded: delivery != crate::core::Delivery::Duplicate,
        verdict: decision.verdict,
    }))
}

/// Cases in a given state — in practice, *what is escalated right now*.
///
/// An escalation is the sweeper's most consequential conclusion: an obligation
/// was missed and somebody was told. Until this route, "told" meant a status
/// written onto the case and a metric, and the only way to read it back was
/// [`case_view`] — which needs the case id. So the answer was available to
/// anyone who already knew which case had escalated, which is the one group
/// that did not need to ask.
///
/// That is detection without delivery, and the sibling route listing quarantined
/// runs claimed the opposite in as many words: *every other backlog here is
/// findable by whoever must clear it — escalated cases, overdue tasks, breached
/// obligations*. Overdue tasks were, through the worklist. Escalated cases were
/// not, and the claim was made in a comment on the route that had just fixed the
/// same hole one surface over.
///
/// `status` defaults to `escalated` for the same reason the run listing defaults
/// to `quarantined`: the default should be what somebody is looking for.
async fn cases_by_status(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Query(q)): Uniform<Query<StatusQuery>>,
) -> Result<Json<CaseList>, ApiError> {
    let asked = q
        .status
        .unwrap_or_else(|| CaseStatus::Escalated.as_str().to_owned());
    let s = api.gate(&headers, action::CASE_LIST, &asked).await?;
    let status = CaseStatus::parse(&asked).ok_or_else(|| invalid("not a case status"))?;
    let cases = s.plane.cases().ok_or_else(|| unavailable("case"))?;

    // One more than the page — see the module doc on cursored lists.
    let mut found = cases
        .by_status(status, api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let truncated = found.len() > api.limit;
    found.truncate(api.limit);

    Ok(Json(CaseList {
        status: status.as_str().to_owned(),
        cases: found,
        truncated,
    }))
}

/// Which case state to list. Defaults to the one somebody is looking for.
#[derive(serde::Deserialize, JsonSchema)]
struct StatusQuery {
    #[schemars(extend("enum" = case_statuses()))]
    status: Option<String>,
}

/// Obligations that were missed, longest-overdue first.
///
/// Reads the obligation's own row rather than the status of the case it
/// escalated, so it still answers after that case is closed — `close` admits a
/// case once nothing is still *outstanding*, and a breach is not outstanding.
///
/// No status parameter: a breach is the only obligation state anyone has to be
/// told about, the rest being either still watched by the sweep or answered.
async fn breached_obligations(
    State(api): State<Api>,
    headers: HeaderMap,
) -> Result<Json<ObligationList>, ApiError> {
    let s = api
        .gate(&headers, action::OBLIGATION_LIST, "breached")
        .await?;
    let cases = s.plane.cases().ok_or_else(|| unavailable("case"))?;

    // One more than the page, for the reason the sibling routes take one more:
    // a backlog of 140 shown as 100 reads as a backlog of 100.
    let mut found = cases
        .breached(api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let truncated = found.len() > api.limit;
    found.truncate(api.limit);

    Ok(Json(ObligationList {
        obligations: found,
        truncated,
    }))
}

/// Messages that arrived, matched no waiter, and aged out.
///
/// `agentplane.event.dead_lettered` says *how many*; this says *which*. A count
/// with no listing behind it sends an operator to the database, which is the
/// same as not telling them.
///
/// A non-empty list means a correlation key is wrong somewhere. That failure
/// otherwise presents as a process silently never completing, which is the
/// most expensive shape a bug can take here.
async fn dead_letters(
    State(api): State<Api>,
    headers: HeaderMap,
) -> Result<Json<DeadLetters>, ApiError> {
    let s = api.gate(&headers, action::DEADLETTER_LIST, "*").await?;
    let events = s.plane.events().ok_or_else(|| unavailable("event"))?;

    // One more than the page, for the reason every sibling listing takes one
    // more: a backlog of 140 shown as 100 reads as a backlog of 100.
    let mut found = events
        .dead_letters(api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let truncated = found.len() > api.limit;
    found.truncate(api.limit);

    Ok(Json(DeadLetters {
        dead_letters: found.iter().map(DeadLetterView::of).collect(),
        truncated,
    }))
}

/// Account for a missed obligation, taking it off the listing.
///
/// The verb that empties this backlog. Without one the listing is a level that
/// only rises: ordered longest-overdue first and bounded by a page, its head
/// becomes permanent and every breach after it — including the ones somebody
/// could still act on — is unreachable.
///
/// Idempotent by design, and it says which happened: `recorded` is false when
/// somebody had already answered, because the first account stands and a retry
/// must not rewrite who looked or when.
async fn acknowledge_obligation(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Json(body)): Uniform<Json<AcknowledgeRequest>>,
) -> Result<(StatusCode, Json<AcknowledgeAnswer>), ApiError> {
    let s = api
        .gate(&headers, action::OBLIGATION_ACKNOWLEDGE, &body.case)
        .await?;
    let cases = s.plane.cases().ok_or_else(|| unavailable("case"))?;
    let case = crate::core::CaseId::parse(&body.case).map_err(|_| bad("case"))?;

    let note = crate::core::BreachNote {
        by: crate::core::Operator::authenticated(s.caller.actor.clone())
            .map_err(|e| unusable_caller(&e))?,
        note: body.note,
        at: now_for_account(),
    };
    let recorded = cases
        .acknowledge_breach(case, &body.obligation, &note)
        .await
        .map_err(acknowledge_refused)?;

    Ok((
        StatusCode::OK,
        Json(AcknowledgeAnswer {
            acknowledged_by: note.by,
            obligation: body.obligation,
            recorded,
        }),
    ))
}

/// Every matter preserved against erasure, oldest hold first.
///
/// The half that makes a hold a control rather than a flag: `CaseStore::hold`
/// answers for a matter somebody already named, and the question whoever signs
/// off on retention has — *what are we still keeping, and on whose instruction*
/// — cannot be asked by case id.
///
/// Ascending by the instant each hold was placed: releasing removes entries, so
/// the head is not permanent, and the longest-standing unlifted hold is the one
/// that most needs a question asked about it.
async fn standing_holds(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Query(q)): Uniform<Query<HoldStateQuery>>,
) -> Result<Json<HoldList>, ApiError> {
    let s = api.gate(&headers, action::HOLD_LIST, "*").await?;
    let cases = s.plane.cases().ok_or_else(|| unavailable("case"))?;
    match q.state.as_deref().unwrap_or("standing") {
        "standing" => {}
        "released" => {
            let mut found = s
                .plane
                .released_holds(api.limit.saturating_add(1))
                .await
                .map_err(|_| store_failed())?;
            let truncated = found.len() > api.limit;
            found.truncate(api.limit);
            return Ok(Json(HoldList {
                holds: Vec::new(),
                released: found.iter().filter_map(hold_release_view).collect(),
                truncated,
            }));
        }
        _ => return Err(invalid("'state' is one of standing, released")),
    }

    // One more than the page, for the reason every sibling listing takes one
    // more: a register of 140 shown as 100 reads as a register of 100.
    let mut found = cases
        .holds(None, api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let truncated = found.len() > api.limit;
    found.truncate(api.limit);

    Ok(Json(HoldList {
        holds: found
            .into_iter()
            .map(|(case, hold)| HoldView {
                case: case.to_string(),
                placed_at: hold.placed_at.unix_timestamp(),
                reason: hold.reason,
                by: hold.by.actor().to_owned(),
                basis: hold.by.basis().as_str().to_owned(),
            })
            .collect(),
        released: Vec::new(),
        truncated,
    }))
}

/// A release record as the listing shows it; the runtime answers only
/// `HoldReleased` records here, so nothing else reaches the `None` arm.
fn hold_release_view(record: &crate::journal::Record) -> Option<HoldReleaseView> {
    let crate::journal::RecordKind::HoldReleased {
        by,
        at,
        placed_by,
        placed_at,
    } = record.kind()
    else {
        return None;
    };
    Some(HoldReleaseView {
        case: record.body.case.map(|c| c.to_string()).unwrap_or_default(),
        by: by.actor().to_owned(),
        basis: by.basis().as_str().to_owned(),
        released_at: at.unix_timestamp(),
        placed_by: placed_by.actor().to_owned(),
        placed_basis: placed_by.basis().as_str().to_owned(),
        placed_at: placed_at.unix_timestamp(),
        record: record.body.run.to_string(),
    })
}

/// A lift record as the listing shows it; the runtime answers only
/// `HaltLifted` records here, so nothing else reaches the `None` arm.
fn halt_lift_view(record: &crate::journal::Record) -> Option<HaltLiftView> {
    let crate::journal::RecordKind::HaltLifted {
        scope,
        by,
        at,
        reason,
        thrown_by,
        thrown_at,
    } = record.kind()
    else {
        return None;
    };
    Some(HaltLiftView {
        scope: scope.clone(),
        by: by.actor().to_owned(),
        basis: by.basis().as_str().to_owned(),
        lifted_at: at.unix_timestamp(),
        reason: reason.clone(),
        thrown_by: thrown_by.actor().to_owned(),
        thrown_basis: thrown_by.basis().as_str().to_owned(),
        thrown_at: thrown_at.unix_timestamp(),
        record: record.body.run.to_string(),
    })
}

/// Preserve one matter against every erasure verb.
///
/// Idempotent, and the response says which call placed what is in force: a
/// second placement does not move the instant or rewrite the reason, so a
/// caller who assumed theirs won would otherwise report an instruction that is
/// not the one the store is acting on.
async fn place_hold(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Json(body)): Uniform<Json<PlaceHoldRequest>>,
) -> Result<(StatusCode, Json<PlaceHoldAnswer>), ApiError> {
    let s = api.gate(&headers, action::HOLD_PLACE, &body.case).await?;
    let cases = s.plane.cases().ok_or_else(|| unavailable("case"))?;
    let case = crate::core::CaseId::parse(&body.case).map_err(|_| bad("case"))?;
    if body.reason.trim().is_empty() {
        return Err(invalid("a non-empty 'reason' is required"));
    }

    // The actor is the authenticated caller; `PlaceHoldRequest` has no field
    // for it, for the reason a cancellation's has none.
    let by = crate::core::Operator::authenticated(s.caller.actor.clone())
        .map_err(|e| unusable_caller(&e))?;
    let placed = cases
        .place_hold(
            case,
            &crate::core::LegalHold {
                placed_at: now_for_account(),
                reason: body.reason,
                by,
            },
        )
        .await
        .map_err(|e| hold_refused(&e))?;
    let in_force = cases.hold(case).await.map_err(|_| store_failed())?;

    Ok((
        StatusCode::OK,
        Json(PlaceHoldAnswer {
            case: body.case,
            placed,
            in_force: in_force.map(|h| HoldInForce {
                placed_at: h.placed_at.unix_timestamp(),
                by: h.by.actor().to_owned(),
                basis: h.by.basis().as_str().to_owned(),
                reason: h.reason,
            }),
        }),
    ))
}

/// Lift one, and let the next retention pass reach the matter.
async fn release_hold(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Json(body)): Uniform<Json<ReleaseHoldRequest>>,
) -> Result<(StatusCode, Json<ReleaseHoldAnswer>), ApiError> {
    let s = api.gate(&headers, action::HOLD_RELEASE, &body.case).await?;
    s.plane.cases().ok_or_else(|| unavailable("case"))?;
    let case = crate::core::CaseId::parse(&body.case).map_err(|_| bad("case"))?;
    // The releaser is the authenticated caller, refused before anything is
    // read; the release is journaled under that name before the row goes.
    let by = crate::core::Operator::authenticated(s.caller.actor.clone())
        .map_err(|e| unusable_caller(&e))?;

    let record = s
        .plane
        .release_hold(case, &by, now_for_account())
        .await
        .map_err(|e| match e {
            crate::core::RuntimeError::Store(e) => hold_refused(&e),
            e => control_stands(&e),
        })?;
    tracing::info!(target: "agentplane::api", actor = %s.caller.actor, case = %body.case, record = ?record.map(|r| r.record.to_string()), "legal hold released");
    Ok((
        StatusCode::OK,
        Json(ReleaseHoldAnswer {
            case: body.case,
            lifted: record.is_some(),
            by: by.actor().to_owned(),
            basis: by.basis().as_str().to_owned(),
            record: record.map(|r| r.record.to_string()),
            removed: record.is_some_and(|r| r.removed),
        }),
    ))
}

/// What is stopped right now, and why.
///
/// The question a per-scope lookup cannot answer without already knowing the
/// answer — which is [`I13`]'s distinction between indexed and delivered,
/// applied to the control an incident reaches for first.
///
/// [`I13`]: crate::journal
async fn standing_halts(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Query(q)): Uniform<Query<HaltStateQuery>>,
) -> Result<Json<HaltList>, ApiError> {
    let s = api.gate(&headers, action::HALT_LIST, "*").await?;
    quota_wired(&s)?;
    match q.state.as_deref().unwrap_or("standing") {
        "standing" => {}
        "lifted" => {
            let mut found = s
                .plane
                .lifted_halts(api.limit.saturating_add(1))
                .await
                .map_err(|_| store_failed())?;
            let truncated = found.len() > api.limit;
            found.truncate(api.limit);
            return Ok(Json(HaltList {
                halts: Vec::new(),
                lifted: found.iter().filter_map(halt_lift_view).collect(),
                truncated,
            }));
        }
        _ => return Err(invalid("'state' is one of standing, lifted")),
    }
    let halts = s.plane.halts().await.map_err(|_| store_failed())?;
    Ok(Json(HaltList {
        halts: halts
            .into_iter()
            .map(|halt| HaltView {
                scope: halt.scope.key(),
                covers: halt.scope.to_string(),
                reason: halt.reason,
                by: halt.by.actor().to_owned(),
                basis: halt.by.basis().as_str().to_owned(),
                thrown_at: halt.at.unix_timestamp(),
            })
            .collect(),
        lifted: Vec::new(),
        truncated: false,
    }))
}

/// Throw it.
///
/// **Says how far it reaches, and that answer depends on the scope.** Three
/// scopes name a workload and close admission only: cutting the runs already
/// executing mid-saga leaves reversals unrun and turns one incident into two,
/// so `POST /runs/{run}/cancel` is the verb that reaches those. The subject
/// scope names an *authority* and does reach work in flight, pausing each run
/// at its next step boundary with its completed work intact.
///
/// The response carries the sentence for the scope it was given rather than
/// leaving an operator to discover the shape of the control during the outage —
/// and a single sentence for all four would be false for the one that matters
/// most, telling somebody who withdrew a credential to cancel, which unwinds
/// exactly the work the withdrawal was careful to preserve.
async fn place_halt(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Json(body)): Uniform<Json<PlaceHaltRequest>>,
) -> Result<(StatusCode, Json<PlaceHaltAnswer>), ApiError> {
    let s = api.gate(&headers, action::HALT_PLACE, &body.scope).await?;
    quota_wired(&s)?;
    let scope =
        crate::quota::HaltScope::parse(&body.scope).ok_or_else(|| invalid("not a halt scope"))?;
    if body.reason.trim().is_empty() {
        return Err(invalid("a non-empty 'reason' is required"));
    }
    // The actor is the authenticated caller; `PlaceHaltRequest` has no field
    // for it. The whole weight of a stop is the name beside it, and a name the
    // requester supplies is a name the requester chose.
    let by = crate::core::Operator::authenticated(s.caller.actor.clone())
        .map_err(|e| unusable_caller(&e))?;
    s.plane
        .set_halt(&scope, &by, now_for_account(), &body.reason)
        .await
        .map_err(|_| store_failed())?;
    // Derived from the scope; the doc comment above says why one sentence for
    // all four is false in the direction that costs the most.
    let reach = if scope.withdrawn_subject().is_some() {
        "runs already executing for this principal, or delegated from it, \
             pause at their next step boundary; their completed work stands, \
             and lifting this halt continues them — cancel only if the work \
             itself must be reversed"
    } else {
        "runs already executing, and suspended runs resuming — cancel a run to \
             reach work in flight"
    };
    Ok((
        StatusCode::OK,
        Json(PlaceHaltAnswer {
            scope: scope.key(),
            halted: true,
            reason: body.reason,
            by: by.actor().to_owned(),
            basis: by.basis().as_str().to_owned(),
            reach: reach.to_owned(),
        }),
    ))
}

/// Lift it.
async fn lift_halt(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Json(body)): Uniform<Json<LiftHaltRequest>>,
) -> Result<(StatusCode, Json<LiftHaltAnswer>), ApiError> {
    let s = api.gate(&headers, action::HALT_LIFT, &body.scope).await?;
    quota_wired(&s)?;
    let scope =
        crate::quota::HaltScope::parse(&body.scope).ok_or_else(|| invalid("not a halt scope"))?;
    // The lifter is the authenticated caller, refused before anything is read;
    // the lift is journaled under that name before the row goes.
    let by = crate::core::Operator::authenticated(s.caller.actor.clone())
        .map_err(|e| unusable_caller(&e))?;
    let record = s
        .plane
        .lift_halt(&scope, &by, now_for_account())
        .await
        .map_err(|e| control_stands(&e))?;
    let was_standing = record.is_some();
    tracing::info!(target: "agentplane::api", actor = %s.caller.actor, scope = %scope.key(), record = ?record.map(|r| r.record.to_string()), "halt lifted");
    Ok((
        StatusCode::OK,
        // `was_standing: false` is the answer to *did I clear the right one*,
        // which during an incident is the question. A lift that found nothing
        // is not an error and must not read as success either.
        Json(LiftHaltAnswer {
            scope: scope.key(),
            halted: false,
            was_standing,
            by: by.actor().to_owned(),
            basis: by.basis().as_str().to_owned(),
            record: record.map(|r| r.record.to_string()),
            removed: record.is_some_and(|r| r.removed),
        }),
    ))
}

/// A lift or release whose record was written while its control still stands
/// answers naming that record's run, because acting again writes a second
/// one; any other failure is the store's.
fn control_stands(e: &crate::core::RuntimeError) -> ApiError {
    match e {
        crate::core::RuntimeError::ControlStands { run, .. } => ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "the act was recorded in run {run}, but the control still stands; read the \
                 standing state before acting again"
            ),
        ),
        _ => store_failed(),
    }
}

/// A matter that is not there, told apart from a store that could not be
/// reached — the two call for different next steps, and a hold on a missing
/// case would read as effective while preserving nothing.
fn hold_refused(e: &crate::core::StoreError) -> ApiError {
    match e {
        crate::core::StoreError::NotFound(_) => {
            ApiError(StatusCode::NOT_FOUND, "no such case".to_owned())
        }
        crate::core::StoreError::CaseErased { .. } => ApiError(StatusCode::CONFLICT, e.to_string()),
        _ => store_failed(),
    }
}

/// When an operator's account was recorded.
///
/// An ambient clock read, and legitimately one: this stamps an operator's action
/// on a case row and never enters a run's history, so nothing replays it. The
/// deterministic zone still reaches a clock only through `StepCtx`, which
/// journals what it read — the same distinction admission's own stamp draws.
#[allow(clippy::disallowed_methods)]
fn now_for_account() -> crate::core::Timestamp {
    crate::core::Timestamp::now_utc()
}

/// Tell the three refusals apart, because they call for three different next
/// steps: a name that matches nothing, an obligation that has not been missed,
/// and a store that could not be reached.
fn acknowledge_refused(e: crate::core::StoreError) -> ApiError {
    use crate::core::StoreError;
    match e {
        StoreError::NotFound(what) => {
            ApiError(StatusCode::NOT_FOUND, format!("no such obligation: {what}"))
        }
        StoreError::NotBreached { .. } => ApiError(StatusCode::CONFLICT, e.to_string()),
        _ => store_failed(),
    }
}

/// Webhook registrations a delivery worker gave up on.
///
/// Parked rather than deleted, because the cursor is the only record of how far
/// a receiver got. That makes it a backlog, and this is the door: the count in
/// `PushSweepReport::parked` says how many receivers stopped accepting
/// deliveries, and an operator who has fixed one re-arms it at
/// `POST /push/rearm`.
#[cfg(feature = "push")]
async fn parked_push(
    State(api): State<Api>,
    headers: HeaderMap,
) -> Result<Json<ParkedPush>, ApiError> {
    let s = api.gate(&headers, action::PUSH_LIST, "*").await?;
    let push = s.plane.push().ok_or_else(|| unavailable("push"))?;

    let mut found = push
        .parked(api.limit.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let truncated = found.len() > api.limit;
    found.truncate(api.limit);

    Ok(Json(ParkedPush {
        parked: found
            .iter()
            .map(|r| ParkedPushView {
                config: r.config.redacted(),
                next_seq: r.next_seq,
                attempts: r.attempts,
                last_error: r.last_error.clone(),
            })
            .collect(),
        truncated,
    }))
}

/// Re-arm one, once its receiver is answering again.
///
/// Delivery resumes at the first record the receiver never acknowledged rather
/// than at the head of the run — the cursor is untouched, which is why parking
/// is not deletion.
///
/// `rearmed: false` means no *parked* registration by that name: already live,
/// or never there. Told plainly rather than swallowed, because an operator left
/// waiting for a sweep with nothing to do cannot tell the difference.
#[cfg(feature = "push")]
async fn rearm_push(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Json(body)): Uniform<Json<RearmRequest>>,
) -> Result<Json<RearmAnswer>, ApiError> {
    let s = api.gate(&headers, action::PUSH_REARM, &body.run).await?;
    s.plane.push().ok_or_else(|| unavailable("push"))?;
    let run = RunId::parse(&body.run).map_err(|_| bad("run"))?;

    let rearmed = s
        .plane
        .rearm_push(run, &body.id)
        .await
        .map_err(|e| match e {
            crate::core::RuntimeError::Store(_) => store_failed(),
            other => ApiError(StatusCode::CONFLICT, other.to_string()),
        })?;

    Ok(Json(RearmAnswer { rearmed }))
}

/// The webhook listing in a build without the `push` feature.
///
/// Served, so the document describes every build: the same gate as the built
/// route, so 401 and 403 answer as they would there, then 501.
#[cfg(not(feature = "push"))]
async fn parked_push(
    State(api): State<Api>,
    headers: HeaderMap,
) -> Result<Json<ParkedPush>, ApiError> {
    api.gate(&headers, action::PUSH_LIST, "*").await?;
    Err(unavailable("push"))
}

/// Re-arming in a build without the `push` feature: gated, then 501.
#[cfg(not(feature = "push"))]
async fn rearm_push(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Json(body)): Uniform<Json<RearmRequest>>,
) -> Result<Json<RearmAnswer>, ApiError> {
    api.gate(&headers, action::PUSH_REARM, &body.run).await?;
    Err(unavailable("push"))
}

async fn case_view(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(Path(case)): Uniform<Path<String>>,
) -> Result<Json<CaseAnswer>, ApiError> {
    let s = api.gate(&headers, action::CASE_READ, &case).await?;
    let id = CaseId::parse(&case).map_err(|_| bad("case"))?;
    let cases = s.plane.cases().ok_or_else(|| unavailable("case"))?;

    let found = cases
        .case(id)
        .await
        .map_err(|_| store_failed())?
        .ok_or_else(|| not_found("case"))?;
    let deadlines = cases.deadlines(id).await.map_err(|_| store_failed())?;

    // "Why is this escalated" is the question that follows "what is this", and
    // the state alone cannot answer it: a breached deadline looks the same
    // whether the sweep set it at 02:00 or somebody edited it. The history can.
    //
    // A scan over the matter rather than a walk over its runs, because a sweep
    // belongs to no case and its record would otherwise be unreachable from
    // the very case it escalated.
    // One more than the page, exactly as the list routes ask: truncation is a
    // fact about the history, not an inference from a full page — a matter
    // with exactly the limit's worth of records is complete, not cut off.
    let mut history = s
        .plane
        .journal()
        .case_history(id, api.history.saturating_add(1))
        .await
        .map_err(|_| store_failed())?;
    let history_truncated = history.len() > api.history;
    history.truncate(api.history);

    Ok(Json(CaseAnswer {
        case: found,
        // Shown with the case because "when does this stop being my problem" is
        // the question that follows "what is this".
        deadlines,
        history: history
            .iter()
            .map(crate::journal::view::record_view)
            .collect(),
        // Said out loud: a truncated history is shaped exactly like a complete
        // one, and a reader who cannot tell will read absence as evidence.
        history_truncated,
    }))
}

/// An event as a caller may state it, in this plane's own shape.
///
/// Deliberately **not** [`InboundEvent`]: that carries a `source`, and a caller
/// does not get to choose one. The source is half the deduplication identity and
/// the sender's name in provenance, so a body that set it would let one
/// counterparty deduplicate against another's messages, or post under a name a
/// policy trusts. It comes from the authenticated caller instead.
///
/// Any other field is refused: a misspelt `corelation` accepted silently is an
/// event that correlates with nothing while its sender believes it did.
#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DeliverBody {
    id: String,
    kind: String,
    #[serde(default)]
    correlation: Vec<crate::core::CorrelationKey>,
    #[schemars(extend("x-agentplane-holds" = "The sender's message, handed to the run that waits for it."))]
    payload: Value,
    /// Accepted and never read. A caller that sends one is mistaken rather
    /// than hostile — it is the field every event shape it knows carries — and
    /// refusing it would only teach it to strip the field; reading it is what
    /// would be wrong.
    #[serde(default)]
    #[allow(dead_code)]
    #[schemars(extend("x-agentplane-holds" = "Accepted and never read: an event's source is the authenticated caller, whatever the body says."))]
    source: Option<Value>,
}

/// The two shapes this route accepts, and what each becomes.
///
/// A bus speaks [`CloudEvents`](`CloudEvent`); an operator's `curl` speaks
/// whatever this plane documents. Before both were accepted here, a deployment
/// whose producers emit `CloudEvents` — which is every deployment that also
/// **receives** this plane's own `RunCompleted` output — had to translate the
/// envelope itself, and the translations in the field got the deduplication
/// identity wrong in the same way each time: they keyed on `id` alone, which
/// is unique only within one producer, so two counterparties numbering their
/// messages from one silently collapsed into one.
///
/// Both forms end up as an [`InboundEvent`] whose `source` is the
/// **authenticated caller**, for the reason [`DeliverBody`] gives.
enum DeliverInput {
    Native(DeliverBody),
    Cloud(CloudEvent),
}

impl DeliverInput {
    /// Which event kind the policy gate is asked about.
    fn kind(&self) -> &str {
        match self {
            Self::Native(body) => &body.kind,
            Self::Cloud(event) => event.event_type(),
        }
    }

    fn into_event(self, source: String) -> InboundEvent {
        match self {
            Self::Native(body) => {
                let mut event = InboundEvent::new(source, body.id, body.kind, body.payload);
                event.correlation = body.correlation;
                event
            }
            // The correlation keys of a CloudEvent are the ones a run declared
            // interest in, and a CloudEvents extension attribute is a flat
            // lowercase string with no namespace — so there is nothing here to
            // map them from that would not be this plane inventing a
            // convention and calling it the spec. A bus that must correlate
            // posts the native shape, where the keys are stated.
            Self::Cloud(event) => event.into_inbound(source),
        }
    }
}

/// Read the body as whichever shape it announced.
///
/// The `Content-Type` decides, and a `CloudEvent` in *binary* content mode
/// announces itself with `ce-` headers instead — which is why this takes the
/// whole header map and not just one value.
fn parse_delivery(headers: &HeaderMap, body: &[u8]) -> Result<DeliverInput, ApiError> {
    // The one predicate the CloudEvents parser itself uses. A second
    // spelling here is free to disagree about which mode a message is in,
    // and the caller then sees a native-shape "missing field" error for a
    // conformant CloudEvents post.
    let structured = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::core::is_cloudevent_media_type);
    let binary = headers.keys().any(|name| {
        name.as_str()
            .starts_with(crate::core::CLOUDEVENT_HEADER_PREFIX)
    });
    if structured || binary {
        let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(headers.len());
        for (name, value) in headers {
            match value.to_str() {
                Ok(value) => pairs.push((name.as_str(), value)),
                // Dropped silently, a raw-UTF8 `ce-source` reads as a
                // *missing* source rather than as the illegal header it is
                // (the binding says to percent-encode it).
                Err(_)
                    if name
                        .as_str()
                        .starts_with(crate::core::CLOUDEVENT_HEADER_PREFIX) =>
                {
                    return Err(ApiError(
                        StatusCode::BAD_REQUEST,
                        format!(
                            "header '{name}' is not visible ASCII — the CloudEvents HTTP \
                             binding percent-encodes non-ASCII attribute values"
                        ),
                    ));
                }
                Err(_) => {}
            }
        }
        return CloudEvent::from_http(pairs, body)
            .map(DeliverInput::Cloud)
            .map_err(|error| ApiError(StatusCode::BAD_REQUEST, error.to_string()));
    }
    let body = serde_json::from_slice::<DeliverBody>(body)
        .map_err(|error| ApiError(StatusCode::BAD_REQUEST, error.to_string()))?;
    // The same non-emptiness the CloudEvents shape enforces: an empty id
    // collapses every one of a caller's events into one deduplication key,
    // and an empty kind can never match a waiter.
    if body.id.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "an event needs a non-empty 'id'".to_owned(),
        ));
    }
    if body.kind.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "an event needs a non-empty 'kind'".to_owned(),
        ));
    }
    Ok(DeliverInput::Native(body))
}

async fn deliver(
    State(api): State<Api>,
    headers: HeaderMap,
    Uniform(body): Uniform<axum::body::Bytes>,
) -> Result<Response, ApiError> {
    // Authenticated before the body is read: the parser's refusals describe
    // the shapes this route accepts, and a caller with no identity is owed
    // none of them. Authorization waits for the kind, which is in the body.
    let caller = api.auth.authenticate(&headers).await?;
    let input = parse_delivery(&headers, &body)?;

    // Authorized on the event *kind*, so a policy set can let a counterparty
    // gateway post `acknowledgement.received` without also letting it post
    // whatever else the plane happens to wait on. A CloudEvent's `type` is that
    // kind — the same question, asked of whichever envelope arrived.
    let s = api.authorize(caller, action::EVENT_DELIVER, input.kind())?;
    s.plane.events().ok_or_else(|| unavailable("event"))?;

    // The source is who the transport says they are, never who the body claims.
    // A self-asserted source would make `(source, id)` a pair a caller controls
    // both halves of — so one counterparty could deduplicate against another's
    // messages by naming them. Spelled `peer:{actor}` like every other door a
    // counterparty's data enters through — see [`peer_source`].
    let event = input.into_event(peer_source(&s.caller.actor));
    let start = s.plane.starts(&event).map(|agent| {
        api.authorize(s.caller.clone(), action::EVENT_START, agent)
            .map(drop)
    });
    Ok(accept_event(&s.plane, &event, start).await)
}

/// Hand a sender's event over and say what became of it.
///
/// `start` is the policy's answer on starting the agent the event names, where
/// it names one. A refusal keeps the event for a run that waits for it.
async fn accept_event(
    plane: &Arc<Runtime>,
    event: &InboundEvent,
    start: Option<Result<(), ApiError>>,
) -> Response {
    use crate::core::{RuntimeError, StoreError};
    use crate::quota::QuotaError;

    /// When to come back to a plane that is full, halted or going away.
    const LATER: u64 = 10;

    // The policy set could not be evaluated: nothing is delivered on a guess.
    let refused = match start {
        Some(Err(error)) if error.0 != StatusCode::FORBIDDEN => return error.into_response(),
        Some(Err(error)) => Some(error),
        _ => None,
    };
    let delivered = plane.deliver_from_outside(event, refused.is_none()).await;
    if let (Some(refused), Ok(Delivery::Buffered)) = (refused, &delivered) {
        return refused.into_response();
    }
    let (status, why, retry) = match delivered {
        Ok(delivery) => {
            // Spelled out rather than `Debug`-formatted: this is a wire
            // contract, and a client keying on it should not break when
            // someone renames a field.
            let (delivery, run) = match delivery {
                Delivery::Resumed { run } => ("resumed", Some(run.to_string())),
                Delivery::Started { run } => ("started", Some(run.to_string())),
                Delivery::Buffered => ("buffered", None),
                Delivery::Duplicate => ("duplicate", None),
            };
            return Json(DeliveryAnswer {
                delivery: delivery.to_owned(),
                run,
            })
            .into_response();
        }
        // An erased case is a statement about the request: no retry reopens it.
        Err(e @ RuntimeError::Store(StoreError::CaseErased { .. })) => {
            (StatusCode::CONFLICT, e.to_string(), None)
        }
        // A store outage is the plane's problem, answered 503 so a conformant
        // bus retries.
        Err(RuntimeError::Store(e)) => {
            tracing::error!(target: "agentplane::api", error = %e, "an event could not be delivered");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "the store is unavailable; retry".to_owned(),
                Some(LATER),
            )
        }
        Err(RuntimeError::QuotaExceeded(QuotaError::RateLimited { ceiling, .. })) => (
            StatusCode::TOO_MANY_REQUESTS,
            format!("this sender may start {ceiling}; retry later"),
            // The mean time until one place in the window is free again.
            Some(
                ceiling
                    .window_seconds
                    .div_ceil(u64::from(ceiling.count.max(1))),
            ),
        ),
        Err(RuntimeError::QuotaExceeded(QuotaError::Halted { .. })) => (
            StatusCode::SERVICE_UNAVAILABLE,
            crate::quota::HALTED_MESSAGE.to_owned(),
            Some(LATER),
        ),
        Err(RuntimeError::QuotaExceeded(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            crate::quota::QUOTA_EXHAUSTED_MESSAGE.to_owned(),
            Some(LATER),
        ),
        Err(RuntimeError::Draining) => (
            StatusCode::SERVICE_UNAVAILABLE,
            crate::quota::DRAINING_MESSAGE.to_owned(),
            Some(LATER),
        ),
        // A kind this plane mints for itself is forbidden rather than
        // conflicting: it is a statement about who may send it.
        Err(
            e @ (RuntimeError::ReservedEventKind { .. }
            | RuntimeError::PolicyDenied(_)
            | RuntimeError::Delegation(_)),
        ) => (StatusCode::FORBIDDEN, e.to_string(), None),
        Err(e @ RuntimeError::EventInputMissing { .. }) => {
            (StatusCode::UNPROCESSABLE_ENTITY, e.to_string(), None)
        }
        Err(e) => (StatusCode::CONFLICT, e.to_string(), None),
    };
    let mut response = ApiError(status, why).into_response();
    if let Some(seconds) = retry {
        response
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, seconds.into());
    }
    response
}
