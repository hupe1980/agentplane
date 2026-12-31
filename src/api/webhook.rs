//! Signed webhooks: the door for a sender that holds no token.
//!
//! `POST /webhooks/{sender}` takes a [Standard Webhooks] delivery, checks its
//! signature against the secret configured for that sender, and delivers the
//! event as `POST /events` does: to the run that waits for it, or to the agent
//! that declares it in `spec.triggers`.
//!
//! The body is `{"type": …, "data": …}`, the shape the specification
//! recommends, or a `CloudEvent`, which is what this plane's own push worker
//! sends. The event's id is the signed `webhook-id`, so a repeat is a repeat.
//!
//! [Standard Webhooks]: https://www.standardwebhooks.com

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use serde_json::{Value, json};

use super::{ApiError, Caller, Uniform, invalid, peer_source, to_completion};
use crate::core::{InboundEvent, PolicyDecision, PolicyRequest};
use crate::push::WebhookVerifier;
use crate::runtime::Runtime;

/// What a policy rule on this surface keys on.
pub mod action {
    /// Handing an event over. The resource is the event's kind.
    pub const EVENT_DELIVER: &str = "webhook:event.deliver";
    /// Starting an agent with it. The resource is the agent.
    pub const EVENT_START: &str = "webhook:event.start";

    /// Every action this surface asks about.
    pub const ALL: &[&str] = &[EVENT_DELIVER, EVENT_START];
}

/// Why the surface could not be built.
#[derive(Debug, thiserror::Error)]
pub enum WebhookSetupError {
    /// Without rules, a signature alone would start work.
    #[error("the webhook surface needs a policy engine — `RuntimeBuilder::policy` wires one")]
    NoPolicy,
    /// A rule this surface cannot evaluate would refuse every sender.
    #[error("the policy set cannot evaluate this surface's requests: {problems}")]
    PolicyUnevaluable { problems: String },
    #[error("the webhook surface needs an event store — `RuntimeBuilder::events` wires one")]
    NoEvents,
}

/// The senders of one plane, each with the secret that proves it.
#[derive(Clone)]
pub struct WebhookServer {
    runtime: Arc<Runtime>,
    policy: Arc<dyn crate::core::PolicyEngine>,
    senders: BTreeMap<String, (Caller, WebhookVerifier)>,
}

impl std::fmt::Debug for WebhookServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookServer")
            .field("senders", &self.senders.keys())
            .finish_non_exhaustive()
    }
}

impl WebhookServer {
    /// Serve `runtime`'s events. It accepts nobody until a
    /// [`sender`](Self::sender) is named.
    ///
    /// # Errors
    ///
    /// [`WebhookSetupError`], before anything is served.
    pub fn new(runtime: Arc<Runtime>) -> Result<Self, WebhookSetupError> {
        let policy = runtime.policy().ok_or(WebhookSetupError::NoPolicy)?.clone();
        let mut problems = policy_problems(policy.as_ref());
        problems.extend(runtime.served_policy_problems());
        if !problems.is_empty() {
            return Err(WebhookSetupError::PolicyUnevaluable {
                problems: problems.join("; "),
            });
        }
        if runtime.events().is_none() {
            return Err(WebhookSetupError::NoEvents);
        }
        Ok(Self {
            runtime,
            policy,
            senders: BTreeMap::new(),
        })
    }

    /// Accept deliveries `verifier` verifies as `name`'s, at
    /// `/webhooks/{name}`.
    ///
    /// The name is the policy's principal, the events' source and what
    /// `spec.triggers[].from` names.
    #[must_use]
    pub fn sender(mut self, name: &str, verifier: WebhookVerifier) -> Self {
        let caller = Caller::new(name, Vec::new()).in_tenant(self.runtime.tenant().clone());
        self.senders.insert(name.to_owned(), (caller, verifier));
        self
    }

    /// The senders accepted, by the name in the path.
    pub fn senders(&self) -> impl Iterator<Item = &str> {
        self.senders.keys().map(String::as_str)
    }

    /// The routes.
    pub fn router(self) -> Router {
        Router::new()
            .route("/webhooks/{sender}", post(receive))
            // A sender that hangs up stops listening and stops no run.
            .layer(axum::middleware::from_fn(
                |request: Request, next: axum::middleware::Next| to_completion(next.run(request)),
            ))
            .with_state(self)
    }

    fn authorize(&self, sender: &Caller, action: &str, resource: &str) -> Result<(), ApiError> {
        let (malformed, reason) = match self.policy.authorize(&PolicyRequest {
            principal: &sender.actor,
            principal_kind: crate::core::PrincipalKind::Subject,
            action,
            resource,
            context: &context(sender),
        }) {
            PolicyDecision::Permit => return Ok(()),
            PolicyDecision::Deny { reason } => (false, reason),
            PolicyDecision::Malformed { reason } => (true, reason),
        };
        tracing::warn!(
            target: "agentplane::webhook",
            sender = sender.actor,
            action,
            resource,
            reason,
            policy_error = malformed,
            "webhook refused"
        );
        Err(ApiError(
            StatusCode::FORBIDDEN,
            "this sender may not do this".to_owned(),
        ))
    }
}

async fn receive(
    State(server): State<WebhookServer>,
    Uniform(Path(sender)): Uniform<Path<String>>,
    headers: HeaderMap,
    Uniform(body): Uniform<axum::body::Bytes>,
) -> Result<Response, ApiError> {
    // One answer for a name nobody configured and a signature that is wrong,
    // so a stranger cannot list the senders.
    let refused = || {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "this delivery is not signed by a sender accepted here".to_owned(),
        )
    };
    let (caller, verifier) = server.senders.get(&sender).ok_or_else(refused)?;
    let pairs: Vec<(&str, &str)> = headers
        .iter()
        .filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)))
        .collect();
    let delivery = verifier
        .verify(pairs.iter().copied(), &body, super::now_for_account())
        .map_err(|why| {
            tracing::warn!(target: "agentplane::webhook", sender, %why, "webhook refused");
            refused()
        })?;
    let mut event = read(&pairs, &body, peer_source(&caller.actor))?;
    event.id = delivery.id;

    server.authorize(caller, action::EVENT_DELIVER, &event.kind)?;
    let start = server
        .runtime
        .starts(&event)
        .map(|agent| server.authorize(caller, action::EVENT_START, agent));
    Ok(super::accept_event(&server.runtime, &event, start).await)
}

/// The event a verified body holds. Its id is the caller's to set.
fn read(headers: &[(&str, &str)], body: &[u8], source: String) -> Result<InboundEvent, ApiError> {
    let cloud = headers.iter().any(|(name, value)| {
        (name.eq_ignore_ascii_case("content-type") && crate::core::is_cloudevent_media_type(value))
            || name.starts_with(crate::core::CLOUDEVENT_HEADER_PREFIX)
    });
    if cloud {
        return crate::core::CloudEvent::from_http(headers.iter().copied(), body)
            .map(|event| event.into_inbound(source))
            .map_err(|why| invalid(&why.to_string()));
    }
    let mut body: Value = serde_json::from_slice(body).map_err(|why| invalid(&why.to_string()))?;
    let kind = body["type"]
        .as_str()
        .filter(|kind| !kind.is_empty())
        .ok_or_else(|| invalid("the body needs a `type` that says what happened"))?
        .to_owned();
    let data = body.get_mut("data").map(Value::take).unwrap_or(body);
    Ok(InboundEvent::new(source, String::new(), kind, data))
}

/// What stops a policy set from answering this surface's questions.
#[must_use]
pub fn policy_problems(engine: &dyn crate::core::PolicyEngine) -> Vec<String> {
    let sender = Caller::new("preflight", Vec::new());
    let context = context(&sender);
    let requests: Vec<_> = action::ALL
        .iter()
        .map(|action| PolicyRequest {
            principal: &sender.actor,
            principal_kind: crate::core::PrincipalKind::Subject,
            action,
            resource: "preflight.resource",
            context: &context,
        })
        .collect();
    engine.preflight(&requests)
}

/// The policy context: the same members the other peer surfaces ask under.
fn context(sender: &Caller) -> Value {
    json!({
        "roles": sender.roles,
        "peer": sender.actor,
        "tenant": sender.tenant.as_str(),
    })
}
