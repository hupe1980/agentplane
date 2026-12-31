//! The two doors an event may start an agent through: a caller with a token at
//! `/events`, and a sender that signs at `/webhooks/{sender}`.

#![cfg(all(
    feature = "push",
    feature = "http",
    feature = "redb",
    feature = "manifest"
))]
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use agentplane::api::webhook::{WebhookServer, WebhookSetupError};
use agentplane::api::{Api, AuthError, Authenticator, Caller};
use agentplane::case::{CaseStore, EventStore};
use agentplane::core::{
    Digest, PolicyBundleIdentity, PolicyDecision, PolicyEngine, PolicyRequest, Secret, Timestamp,
};
use agentplane::journal::JournalStore;
use agentplane::manifest::Manifest;
use agentplane::push::WebhookVerifier;
use agentplane::quota::{HaltScope, QuotaStore, TenantQuota};
use agentplane::runtime::{Agent, Runtime};
use agentplane::store::RedbStore;
use agentplane::tools::{Destination, ToolClient, ToolError, ToolId};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine as _;
use hmac::{KeyInit as _, Mac as _};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const KEY: &[u8] = b"a-signing-key-of-32-bytes-or-so!";

#[derive(Debug)]
struct Answers;

#[async_trait::async_trait]
impl ToolClient for Answers {
    async fn call(
        &self,
        _tool: &ToolId,
        _arguments: &Value,
        _provenance: Option<&agentplane::core::Provenance>,
    ) -> Result<Value, ToolError> {
        Ok(json!({ "ok": true }))
    }

    fn destination(&self, _tool: &ToolId) -> Destination {
        Destination::Local
    }
}

#[derive(Debug)]
struct HeaderAuth;

#[async_trait::async_trait]
impl Authenticator for HeaderAuth {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError> {
        let who = headers.get("x-actor").ok_or(AuthError::Missing)?;
        Ok(Caller::new(who.to_str().unwrap(), Vec::new()))
    }
}

/// `reader` may deliver and start nothing; `stranger` may do neither.
#[derive(Debug)]
struct Grants;

impl PolicyEngine for Grants {
    fn authorize(&self, request: &PolicyRequest<'_>) -> PolicyDecision {
        let refused = match request.principal {
            "reader" => request.action.ends_with(":event.start") && request.resource == "orders",
            "stranger" => request.action.contains(":event."),
            _ => false,
        };
        if refused {
            PolicyDecision::deny("not granted")
        } else {
            PolicyDecision::Permit
        }
    }

    fn bundle(&self) -> PolicyBundleIdentity {
        PolicyBundleIdentity::new(Digest::of(b"grants"), "agentplane-test/webhook-policy-v1")
    }
}

fn plane(store: &Arc<RedbStore>) -> Arc<Runtime> {
    let orders = Manifest::parse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: orders, version: "1.0.0" }
spec:
  identity: { role: Look an order up. }
  capabilities: { provides: [orders.open] }
  execution: { kind: call }
  input:
    schema:
      type: object
      additionalProperties: false
      properties: { no: { type: string } }
  tools:
    - { ref: "tool://orders/find", mutates: false, max_sensitivity: internal }
  triggers:
    - { event: order.placed, input: /order, rate_limit: { count: 2, window_seconds: 60 } }
  budgets: {}
"#,
    )
    .expect("the manifest parses");
    Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .quota(store.clone() as Arc<dyn QuotaStore>, TenantQuota::default())
        .policy(Arc::new(Grants))
        .tool_server("orders", Arc::new(Answers) as Arc<dyn ToolClient>)
        .agent(Agent::new(&orders))
        .build()
}

fn webhooks(rt: &Arc<Runtime>) -> axum::Router {
    let mut server = WebhookServer::new(Arc::clone(rt)).unwrap();
    for sender in ["shop", "reader", "stranger"] {
        let secret = Secret::new(std::str::from_utf8(KEY).unwrap());
        server = server.sender(sender, WebhookVerifier::new(&secret).unwrap());
    }
    server.router()
}

/// Signed as the Standard Webhooks specification writes it, not by this crate.
fn signed(sender: &str, id: &str, at: i64, body: &[u8]) -> Request<Body> {
    let mut mac = hmac::SimpleHmac::<sha2::Sha256>::new_from_slice(KEY).unwrap();
    mac.update(format!("{id}.{at}.").as_bytes());
    mac.update(body);
    let signature = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    Request::post(format!("/webhooks/{sender}"))
        .header("content-type", "application/json")
        .header("webhook-id", id)
        .header("webhook-timestamp", at.to_string())
        .header("webhook-signature", format!("v1,{signature}"))
        .body(Body::from(body.to_vec()))
        .unwrap()
}

fn posted(actor: &str, id: &str) -> Request<Body> {
    let event = json!({ "id": id, "kind": "order.placed", "payload": { "order": { "no": id } } });
    Request::post("/events")
        .header("content-type", "application/json")
        .header("x-actor", actor)
        .body(Body::from(event.to_string()))
        .unwrap()
}

async fn send(router: &axum::Router, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let answer = router.clone().oneshot(request).await.unwrap();
    let (status, headers) = (answer.status(), answer.headers().clone());
    let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}

fn body(no: &str) -> Vec<u8> {
    json!({ "type": "order.placed", "data": { "order": { "no": no } } })
        .to_string()
        .into_bytes()
}

async fn runs(store: &RedbStore) -> usize {
    store.recent_runs(None, 100).await.unwrap().len()
}

/// **A sender proves itself on every delivery and needs a grant to start an
/// agent.** A changed body, another secret's signature, an old timestamp and
/// an unknown name get one answer, and none of them reaches the store.
#[tokio::test]
async fn a_sender_needs_a_grant_and_a_fresh_signature() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = plane(&store);
    let router = webhooks(&rt);
    let now = Timestamp::now_utc().unix_timestamp();

    let mut changed = signed("shop", "m-1", now, &body("1"));
    *changed.body_mut() = Body::from(body("2"));
    let mut renamed = signed("shop", "m-1", now, &body("1"));
    renamed
        .headers_mut()
        .insert("webhook-id", "m-2".parse().unwrap());
    let mut bare = signed("shop", "m-1", now, &body("1"));
    bare.headers_mut().remove("webhook-signature");
    let mut answers = Vec::new();
    for request in [
        changed,
        renamed,
        bare,
        signed("shop", "m-1", now - 3600, &body("1")),
        signed("nobody", "m-1", now, &body("1")),
    ] {
        let (status, _, answer) = send(&router, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
        answers.push(answer);
    }
    answers.dedup();
    assert_eq!(
        answers.len(),
        1,
        "the refusals tell a stranger apart: {answers:?}"
    );
    let (status, ..) = send(&router, signed("stranger", "m-1", now, &body("1"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let events: &dyn EventStore = store.as_ref();
    for sender in ["peer:shop", "peer:nobody", "peer:stranger"] {
        for id in ["m-1", "m-2"] {
            assert!(!events.erase_payload(sender, id).await.unwrap(), "{sender}");
        }
    }

    // Granted delivery and not the start: refused, and kept for a waiting run.
    let (status, ..) = send(&router, signed("reader", "m-1", now, &body("1"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(runs(&store).await, 0);
    assert!(
        events.erase_payload("peer:reader", "m-1").await.unwrap(),
        "the event of a refused start was not kept"
    );

    let (status, _, first) = send(&router, signed("shop", "m-1", now, &body("1"))).await;
    assert_eq!(
        (status, &first["delivery"]),
        (StatusCode::OK, &json!("started")),
        "{first}"
    );
    let (_, _, again) = send(&router, signed("shop", "m-1", now, &body("1"))).await;
    assert_eq!(again, first, "a repeat is told about the same run");
    assert_eq!(runs(&store).await, 1);
}

/// **The token door asks the same question**, tells a sender past its window
/// when to come back, and a halted plane is one to retry.
#[tokio::test]
async fn the_event_door_answers_what_a_sender_can_act_on() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let router = Api::new(plane(&store), Arc::new(HeaderAuth))
        .unwrap()
        .router();

    assert_eq!(
        send(&router, posted("reader", "e-0")).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(runs(&store).await, 0);

    let quotas: &dyn QuotaStore = store.as_ref();
    let by = agentplane::core::Operator::asserted("carol").unwrap();
    quotas
        .set_halt(&HaltScope::Tenant, &by, Timestamp::now_utc(), "incident")
        .await
        .unwrap();
    let (status, headers, _) = send(&router, posted("shop", "e-1")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key("retry-after"));
    quotas.lift_halt(&HaltScope::Tenant).await.unwrap();

    for id in ["e-1", "e-2"] {
        let (status, _, answer) = send(&router, posted("shop", id)).await;
        assert_eq!(
            (status, &answer["delivery"]),
            (StatusCode::OK, &json!("started")),
            "{answer}"
        );
    }
    let (status, headers, answer) = send(&router, posted("shop", "e-3")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{answer}");
    assert_eq!(headers["retry-after"], "30");
    let (status, ..) = send(&router, posted("else", "e-3")).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "one sender's window filled another's"
    );

    let empty = json!({ "id": "e-9", "kind": "order.placed", "payload": {} });
    let request = Request::post("/events")
        .header("content-type", "application/json")
        .header("x-actor", "third")
        .body(Body::from(empty.to_string()))
        .unwrap();
    assert_eq!(
        send(&router, request).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(runs(&store).await, 3);
}

/// This plane's own push worker sends `CloudEvents`; the door reads them, and
/// the id that counts is the signed one.
#[tokio::test]
async fn a_signed_cloud_event_is_read_and_named_by_its_signed_id() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let router = webhooks(&plane(&store));
    let now = Timestamp::now_utc().unix_timestamp();
    let event = |unsigned: &str| {
        json!({
            "specversion": "1.0", "id": unsigned, "source": "urn:shop",
            "type": "order.placed", "data": { "order": { "no": "1" } }
        })
        .to_string()
        .into_bytes()
    };
    let mut ids = Vec::new();
    for unsigned in ["a", "b"] {
        let mut request = signed("shop", "m-1", now, &event(unsigned));
        request.headers_mut().insert(
            "content-type",
            "application/cloudevents+json".parse().unwrap(),
        );
        let (status, _, answer) = send(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        ids.push(answer["run"].clone());
    }
    assert!(ids[0].is_string());
    assert_eq!(ids[0], ids[1]);
}

/// Without rules a signature alone would start work, so it does not serve.
#[test]
fn the_listener_needs_a_policy() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .events(store as Arc<dyn EventStore>)
        .build();
    assert!(matches!(
        WebhookServer::new(rt),
        Err(WebhookSetupError::NoPolicy)
    ));
}
