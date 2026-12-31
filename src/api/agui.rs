//! AG-UI 1.0 over HTTP: a person's conversation with a declared agent, in a
//! web page.
//!
//! `POST /agents/{agent}` takes a `RunAgentInput` and answers with server-sent
//! events. Everything sent is read from the journal, so any instance can serve
//! any request and a page that reloads misses nothing.
//!
//! **A thread is one conversation**, found by the authenticated caller, the
//! agent and `threadId` together. Somebody else's thread id finds nothing.
//!
//! **A user message is one turn.** The client sends its whole message list each
//! time and only the last user message is read; the history shown to the model
//! is the journal's. A message id the thread already holds starts nothing: the
//! answer is the thread as recorded, then whatever is still to come. That is
//! how a page reattaches, with the client's ordinary call.
//!
//! **Text appears as it is written** when a [`LiveText`] is wired and the
//! agent's answers need no approval. It is progress and is not recorded; the
//! recorded answer replaces it wherever the two differ.
//!
//! Tool calls are shown by name and by whether they succeeded. Their arguments
//! and results, and the model's reasoning, are not sent.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use futures_util::{Stream, StreamExt as _};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::streams::{STREAMS_PER_CALLER, StreamSlots, next_append};
use super::{ApiError, Authenticator, Caller, Uniform, bad, invalid, not_found};
use crate::core::conversation::words;
use crate::core::{
    CorrelationKey, Message, PolicyDecision, PolicyRequest, RunId, RuntimeError, SourceId,
    StoreError, SuspendReason, Tainted,
};
use crate::journal::{Conversation, Floor, Record, RecordKind, Speaker};
use crate::manifest::{Approval, Manifest};
use crate::model::ModelStreamEvent;
use crate::quota::{DRAINING_MESSAGE, HALTED_MESSAGE, QUOTA_EXHAUSTED_MESSAGE};
use crate::runtime::{RunStreamObserver, RunTerms, Runtime};

/// The protocol revision this surface speaks.
pub const PROTOCOL_VERSION: &str = "1.0";

/// The name of the `CUSTOM` event that says what a thread is waiting for, or
/// why it takes no further message.
pub const STATUS_EVENT: &str = "agentplane.status";

/// What a policy rule on this surface keys on.
pub mod action {
    /// Starting, continuing or reading a thread. The resource is the agent.
    pub const THREAD_RUN: &str = "agui:thread.run";

    /// Every action this surface asks about.
    pub const ALL: &[&str] = &[THREAD_RUN];
}

/// How long a stream may be silent before it says it is still there. Shorter
/// than the idle limit of common proxies.
const QUIET: Duration = Duration::from_secs(15);

/// The longest thread or message id taken.
const MAX_ID_BYTES: usize = 200;

/// The declared conversations of one plane, served to web pages.
#[derive(Clone)]
pub struct AgUiServer {
    runtime: Arc<Runtime>,
    auth: Arc<dyn Authenticator>,
    policy: Arc<dyn crate::core::PolicyEngine>,
    agents: Arc<BTreeMap<String, Served>>,
    live: Option<Arc<LiveText>>,
    streams: StreamSlots,
    origins: Arc<[HeaderValue]>,
}

impl std::fmt::Debug for AgUiServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgUiServer")
            .field("agents", &self.agents.keys())
            .field("origins", &self.origins)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Served {
    capability: String,
    /// A reviewer sees each answer first, so none may be shown while written.
    reviewed: bool,
}

/// Why the surface could not be built.
#[derive(Debug, thiserror::Error)]
pub enum AgUiSetupError {
    /// Without rules, whoever can authenticate can start work.
    #[error("the AG-UI surface needs a policy engine — `RuntimeBuilder::policy` wires one")]
    NoPolicy,
    /// A rule this surface cannot evaluate would refuse every caller.
    #[error("the policy set cannot evaluate this surface's requests: {problems}")]
    PolicyUnevaluable { problems: String },
    /// A thread is a case, so that its messages can be erased together.
    #[error("the AG-UI surface needs a case store — `RuntimeBuilder::cases` wires one")]
    NoCases,
    #[error(
        "no agent here declares `spec.conversation`, so a page would get one answer and no \
         second turn. Add `conversation: {{ idle_seconds: 86400, max_messages: 50 }}` to the \
         agent's spec"
    )]
    NoConversation,
    #[error(
        "agent '{agent}' provides {count} capabilities, and a page names only the agent — \
         declare one"
    )]
    SeveralCapabilities { agent: String, count: usize },
    #[error("'{origin}' is not an origin; write it as `scheme://host[:port]`")]
    Origin { origin: String },
}

impl AgUiServer {
    /// Serve every agent among `manifests` that declares `spec.conversation`.
    ///
    /// # Errors
    ///
    /// [`AgUiSetupError`], before anything is served.
    pub fn new(
        runtime: Arc<Runtime>,
        auth: Arc<dyn Authenticator>,
        manifests: &[&Manifest],
    ) -> Result<Self, AgUiSetupError> {
        let policy = runtime.policy().ok_or(AgUiSetupError::NoPolicy)?.clone();
        let mut problems = policy_problems(policy.as_ref());
        problems.extend(runtime.served_policy_problems());
        if !problems.is_empty() {
            return Err(AgUiSetupError::PolicyUnevaluable {
                problems: problems.join("; "),
            });
        }
        if runtime.cases().is_none() {
            return Err(AgUiSetupError::NoCases);
        }
        let mut agents = BTreeMap::new();
        for manifest in manifests.iter().filter(|m| m.spec.conversation.is_some()) {
            let agent = manifest.metadata.name.clone();
            let [capability] = manifest.spec.capabilities.provides.as_slice() else {
                return Err(AgUiSetupError::SeveralCapabilities {
                    agent,
                    count: manifest.spec.capabilities.provides.len(),
                });
            };
            let reviewed = manifest
                .spec
                .oversight
                .as_ref()
                .is_some_and(|o| matches!(o.approval, Approval::Required));
            let served = Served {
                capability: capability.clone(),
                reviewed,
            };
            agents.insert(agent, served);
        }
        if agents.is_empty() {
            return Err(AgUiSetupError::NoConversation);
        }
        Ok(Self {
            runtime,
            auth,
            policy,
            agents: Arc::new(agents),
            live: None,
            streams: StreamSlots::new(STREAMS_PER_CALLER),
            origins: Arc::new([]),
        })
    }

    /// Show answers while they are written.
    ///
    /// `live` must be the observer the plane was built with, through
    /// [`RuntimeBuilder::observe_model_streams`]. Without it an answer appears
    /// whole.
    ///
    /// [`RuntimeBuilder::observe_model_streams`]: crate::runtime::RuntimeBuilder::observe_model_streams
    #[must_use]
    pub fn live(mut self, live: Arc<LiveText>) -> Self {
        self.live = Some(live);
        self
    }

    /// Let pages from this origin call the surface, as `scheme://host[:port]`.
    ///
    /// None are allowed by default: a page served from the surface's own
    /// origin, or an application's own backend, needs no entry.
    ///
    /// # Errors
    ///
    /// [`AgUiSetupError::Origin`] for anything but a plain origin.
    pub fn allow_origin(mut self, origin: &str) -> Result<Self, AgUiSetupError> {
        let refused = || AgUiSetupError::Origin {
            origin: origin.to_owned(),
        };
        let (scheme, host) = origin.split_once("://").ok_or_else(refused)?;
        if !matches!(scheme, "http" | "https")
            || host.is_empty()
            || host.contains(|c: char| c == '/' || c == '*' || c.is_whitespace())
        {
            return Err(refused());
        }
        let value = HeaderValue::from_str(origin).map_err(|_| refused())?;
        self.origins = self.origins.iter().cloned().chain([value]).collect();
        Ok(self)
    }

    /// Bound how many streams one caller holds open here. The default is 8.
    #[must_use]
    pub fn streams_per_caller(mut self, limit: usize) -> Self {
        self.streams = StreamSlots::new(limit.max(1));
        self
    }

    /// The agents served, by the name a page puts in the path.
    pub fn agents(&self) -> impl Iterator<Item = &str> {
        self.agents.keys().map(String::as_str)
    }

    /// The routes.
    pub fn router(self) -> Router {
        Router::new()
            .route("/agents/{agent}", post(run_agent))
            .layer(axum::middleware::from_fn_with_state(self.clone(), cors))
            .with_state(self)
    }

    /// Who is calling, from the credential, and only if it is this tenant.
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, ApiError> {
        let caller = self.auth.authenticate(headers).await?;
        // The same answer as for any other credential not accepted here: a
        // tenant named in it would say the token is good somewhere else.
        if caller.tenant != *self.runtime.tenant() {
            return Err(crate::api::AuthError::Rejected.into());
        }
        Ok(caller)
    }

    fn authorize(&self, caller: &Caller, agent: &str) -> Result<(), ApiError> {
        let context = context(caller);
        let (malformed, reason) = match self.policy.authorize(&PolicyRequest {
            principal: &caller.actor,
            principal_kind: crate::core::PrincipalKind::Subject,
            action: action::THREAD_RUN,
            resource: agent,
            context: &context,
        }) {
            PolicyDecision::Permit => return Ok(()),
            PolicyDecision::Deny { reason } => (false, reason),
            PolicyDecision::Malformed { reason } => (true, reason),
        };
        tracing::warn!(
            target: "agentplane::agui",
            agent,
            reason,
            policy_error = malformed,
            "AG-UI request refused"
        );
        Err(declined())
    }

    /// Start the thread's conversation with its first message.
    async fn start(
        &self,
        caller: &Caller,
        served: &Served,
        key: String,
        message: &Message,
    ) -> Result<RunId, ApiError> {
        let source = super::peer_source(&caller.actor);
        let input = Tainted::from_source(message.content.clone(), SourceId::new(&source));
        let terms = RunTerms::served(caller.acting_as.clone())
            .admitted_by(&caller.actor)
            .conversing(&message.id)
            .correlated("agui.thread", &[CorrelationKey::new("agui-thread", &key)]);
        self.runtime
            .start(&served.capability, input)
            .terms(terms)
            .once(key)
            .spawn()
            .await
            .map(|started| started.run)
            .map_err(|e| refused("starting a thread", e))
    }
}

/// Whether `engine` can evaluate every request this surface puts to it.
#[must_use]
pub fn policy_problems(engine: &dyn crate::core::PolicyEngine) -> Vec<String> {
    let caller = Caller::new("preflight", vec!["preflight".to_owned()]);
    engine.preflight(&[PolicyRequest {
        principal: &caller.actor,
        principal_kind: crate::core::PrincipalKind::Subject,
        action: action::THREAD_RUN,
        resource: "preflight.resource",
        context: &context(&caller),
    }])
}

/// The policy context: the same members the A2A surface asks under.
fn context(caller: &Caller) -> Value {
    json!({
        "roles": caller.roles,
        "peer": caller.actor,
        "tenant": caller.tenant.as_str(),
    })
}

/// The admission key of a thread. The caller is part of it, so nobody can
/// spell another caller's.
fn thread_key(caller: &Caller, agent: &str, thread: &str) -> String {
    let source = format!("agui/{agent}/{}", super::peer_source(&caller.actor));
    crate::core::origin_key(&source, thread)
}

fn declined() -> ApiError {
    ApiError(
        StatusCode::FORBIDDEN,
        "this request was not permitted".to_owned(),
    )
}

/// What a caller is told when the runtime takes no message.
fn refused(doing: &str, error: RuntimeError) -> ApiError {
    let unavailable = |why: &str| ApiError(StatusCode::SERVICE_UNAVAILABLE, why.to_owned());
    match error {
        RuntimeError::PolicyDenied(_) | RuntimeError::Delegation(_) => declined(),
        RuntimeError::QuotaExceeded(crate::quota::QuotaError::Halted { .. }) => {
            unavailable(HALTED_MESSAGE)
        }
        RuntimeError::QuotaExceeded(_) => ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            QUOTA_EXHAUSTED_MESSAGE.to_owned(),
        ),
        RuntimeError::Draining => unavailable(DRAINING_MESSAGE),
        RuntimeError::Store(StoreError::NotFound(_)) => not_found("thread"),
        e @ RuntimeError::PayloadsErased { .. } => ApiError(StatusCode::GONE, e.to_string()),
        e @ (RuntimeError::ConversationBusy { .. } | RuntimeError::ConversationOver { .. }) => {
            ApiError(StatusCode::CONFLICT, e.to_string())
        }
        e @ RuntimeError::SubjectUnbound { .. } => invalid(&e.to_string()),
        e => ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::core::withheld_fault("agui", doing, &e).to_owned(),
        ),
    }
}

/// Answer a browser's cross-origin question for the origins allowed, and say
/// nothing to any other. The browser is what refuses the page.
async fn cors(State(server): State<AgUiServer>, request: Request, next: Next) -> Response {
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .filter(|origin| server.origins.contains(origin))
        .cloned();
    let asking = request.method() == Method::OPTIONS;
    let mut response = if asking && origin.is_some() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("origin"));
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        if asking {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("POST"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("authorization, content-type"),
            );
            headers.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("600"),
            );
        }
    }
    response
}

/// `RunAgentInput`, as far as it is read. Members the protocol may add are
/// ignored, as it asks.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunAgentInput {
    thread_id: String,
    run_id: String,
    messages: Vec<InputMessage>,
    #[serde(default)]
    state: Option<Value>,
    #[serde(default)]
    tools: Vec<Value>,
    #[serde(default)]
    context: Vec<Value>,
    #[serde(default)]
    resume: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct InputMessage {
    id: String,
    role: String,
    #[serde(default)]
    content: Value,
}

impl RunAgentInput {
    /// Refuse what this surface would otherwise have to ignore: a page whose
    /// tool or state silently does nothing is broken in a way nobody sees.
    fn supported(&self) -> Result<(), ApiError> {
        if self.thread_id.is_empty() || self.thread_id.len() > MAX_ID_BYTES {
            return Err(bad("threadId"));
        }
        let given = |v: &Value| {
            !(v.is_null()
                || v.as_object().is_some_and(serde_json::Map::is_empty)
                || v.as_array().is_some_and(Vec::is_empty)
                || v.as_str().is_some_and(str::is_empty))
        };
        let unsupported = if !self.tools.is_empty() {
            "`tools`: this agent uses the tools its declaration grants, and none that run in \
             the page"
        } else if self.state.as_ref().is_some_and(given) {
            "`state`: no state is shared with this agent; put what it needs in the message"
        } else if !self.context.is_empty() {
            "`context`: put what the agent needs in the message"
        } else if !self.resume.is_empty() {
            "`resume`: no interrupt of this agent is answered here; approvals are decided on \
             the plane's worklist"
        } else {
            return Ok(());
        };
        Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("not supported here — {unsupported}"),
        ))
    }

    /// The last thing the person said. The rest of the list is the page's own
    /// copy, and the journal's is the one that counts.
    fn said(&self, caller: &Caller) -> Result<Option<Message>, ApiError> {
        let Some(last) = self.messages.iter().rev().find(|m| m.role == "user") else {
            return Ok(None);
        };
        if last.id.is_empty() || last.id.len() > MAX_ID_BYTES {
            return Err(bad("message id"));
        }
        let text = match &last.content {
            Value::String(text) => text.clone(),
            Value::Array(parts) => parts
                .iter()
                .map(|part| {
                    part.get("text")
                        .filter(|_| part["type"] == "text")
                        .and_then(Value::as_str)
                        .ok_or_else(|| invalid("only text is taken in a message here"))
                })
                .collect::<Result<Vec<_>, _>>()?
                .join("\n"),
            _ => return Err(invalid("a message needs its `content`")),
        };
        if text.trim().is_empty() {
            return Err(invalid("a message needs its `content`"));
        }
        Ok(Some(Message::new(&caller.actor, &last.id, json!(text))))
    }
}

async fn run_agent(
    State(server): State<AgUiServer>,
    headers: HeaderMap,
    Uniform(Path(agent)): Uniform<Path<String>>,
    Uniform(Json(input)): Uniform<Json<RunAgentInput>>,
) -> Result<Response, ApiError> {
    let caller = server.authenticate(&headers).await?;
    server.authorize(&caller, &agent)?;
    let talker = server
        .agents
        .get(&agent)
        .ok_or_else(|| not_found("agent"))?;
    input.supported()?;
    let message = input.said(&caller)?;
    let slot = server.streams.claim(&caller.actor).ok_or_else(|| {
        ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "too many open streams for this caller; close one".to_owned(),
        )
    })?;

    let key = thread_key(&caller, &agent, &input.thread_id);
    let known = server
        .runtime
        .journal()
        .admitted_as(&key)
        .await
        .map_err(|e| refused("finding a thread", e.into()))?;
    let run = match (known, &message) {
        (Some(run), _) => run,
        (None, Some(message)) => server.start(&caller, talker, key, message).await?,
        (None, None) => return Err(not_found("thread")),
    };
    let talk = server
        .runtime
        .conversation_of(run, &caller.actor)
        .await
        .map_err(|e| refused("reading a thread", e))?;

    let live = server
        .live
        .as_ref()
        .filter(|_| !talker.reviewed)
        .map(|live| live.follow(run));
    let awaited = message.as_ref().map(|m| m.id.clone());
    let saying = match message.filter(|m| !talk.heard(&m.id)) {
        None => None,
        Some(message) => {
            match talk.floor {
                Floor::Person { .. } => {}
                Floor::Agent => {
                    return Err(refused("", RuntimeError::ConversationBusy { run }));
                }
                Floor::Closed(why) => {
                    return Err(refused("", RuntimeError::ConversationOver { run, why }));
                }
            }
            Some(say(&server.runtime, run, message, live.clone()))
        }
    };
    let turn = Turn {
        runtime: Arc::clone(&server.runtime),
        run,
        thread: input.thread_id,
        asked: input.run_id,
        awaited,
        saying,
        live,
    };
    let events = turn.events().map(move |event| {
        let _held = &slot;
        Ok::<_, std::convert::Infallible>(event.map_or_else(
            || Event::default().comment(""),
            |event| Event::default().data(event.to_string()),
        ))
    });
    // Otherwise a common proxy collects the stream and delivers it at the end.
    let unbuffered = [("x-accel-buffering", "no")];
    Ok((unbuffered, Sse::new(events)).into_response())
}

/// Send `message` on a task of its own, so the turn finishes whether or not
/// the page stays. Holds `live`, so a page that comes back finds the words
/// written so far.
fn say(runtime: &Arc<Runtime>, run: RunId, message: Message, live: Option<Arc<Writing>>) -> Saying {
    use tracing::Instrument as _;
    let runtime = Arc::clone(runtime);
    if let Some(live) = &live {
        live.send_modify(|written| written.text.clear());
    }
    let turn = async move {
        let said = runtime.say(run, &message).await;
        drop(live);
        said.map(drop)
    };
    tokio::spawn(turn.in_current_span())
}

type Saying = tokio::task::JoinHandle<Result<(), RuntimeError>>;

/// One request's view of a thread, until the thread rests.
struct Turn {
    runtime: Arc<Runtime>,
    run: RunId,
    thread: String,
    /// The client's name for this request. Echoed, and never read.
    asked: String,
    /// The message to wait for, when the request brought one.
    awaited: Option<String>,
    saying: Option<Saying>,
    live: Option<Arc<Writing>>,
}

impl Turn {
    /// The events, and `None` where the stream only says it is still there.
    fn events(mut self) -> impl Stream<Item = Option<Value>> {
        async_stream::stream! {
            yield Some(json!({
                "type": "RUN_STARTED",
                "threadId": self.thread,
                "runId": self.asked,
                "protocolVersion": PROTOCOL_VERSION,
            }));
            // Subscribed before the first read, so an append between the two
            // still wakes the loop.
            let mut follower = self.runtime.journal().watch(self.run).await;
            let mut live = self.live.as_ref().map(|live| live.subscribe());
            let mut history: Vec<Record> = Vec::new();
            let mut screen = Screen::new(self.run);
            let mut last_sent = Instant::now();
            loop {
                // Asked before the read: what the send recorded is then read.
                let sent = match self.saying.take() {
                    Some(saying) if saying.is_finished() => Some(saying.await),
                    waiting => { self.saying = waiting; None }
                };
                let next = history.last().map_or(1, |r| r.seq() + 1);
                let Ok(fresh) = self.runtime.journal().read(self.run, next).await else {
                    yield Some(failed("unavailable", "the thread could not be read; ask again"));
                    return;
                };
                history.extend(fresh);
                let Some(talk) = crate::journal::conversation(&history) else { return };
                let heard = self.awaited.as_deref().is_none_or(|id| talk.heard(id));
                if heard {
                    let mut events = screen.recorded(shown(self.run, &history, &talk));
                    events.extend(screen.status(status(&history, &talk)));
                    let ended = self.ending(&history, &talk);
                    if ended.is_some() {
                        events.extend(screen.close());
                    }
                    for event in events {
                        last_sent = Instant::now();
                        yield Some(event);
                    }
                    if let Some(end) = ended {
                        yield Some(end);
                        return;
                    }
                }
                match sent {
                    Some(Ok(Err(e))) => {
                        let ApiError(status, why) = refused("continuing a thread", e);
                        let code = if status == StatusCode::CONFLICT { "busy" } else { "failed" };
                        yield Some(failed(code, &why));
                        return;
                    }
                    Some(Err(_)) => {
                        yield Some(failed("failed", "the agent stopped unexpectedly"));
                        return;
                    }
                    _ => {}
                }
                // The turn goes on without this process's streams, and the
                // same request finds it on another instance.
                if self.runtime.is_draining() {
                    yield Some(failed("draining", "the server is restarting; ask again"));
                    return;
                }

                let moved = next_append(&mut follower);
                tokio::pin!(moved);
                loop {
                    if heard && let Some(live) = &mut live {
                        let events = screen.written(&live.borrow_and_update());
                        for event in events {
                            last_sent = Instant::now();
                            yield Some(event);
                        }
                    }
                    tokio::select! {
                        biased;
                        () = &mut moved => break,
                        () = changed(&mut live) => {}
                    }
                }
                if last_sent.elapsed() > QUIET {
                    last_sent = Instant::now();
                    yield None;
                }
            }
        }
    }

    /// The event that ends the stream, once the thread rests.
    fn ending(&self, history: &[Record], talk: &Conversation) -> Option<Value> {
        let why = match talk.floor {
            Floor::Agent => return None,
            Floor::Person { .. } => None,
            Floor::Closed(why) => Some(why),
        };
        let mut finished = json!({
            "type": "RUN_FINISHED",
            "threadId": self.thread,
            "runId": self.asked,
        });
        if talk.lines.last().is_some_and(|l| l.by == Speaker::Agent) {
            return Some(finished);
        }
        // The last message got no answer.
        let cancelled = matches!(
            history.last().map(Record::kind),
            Some(RecordKind::RunConcluded { outcome, .. }) if outcome == "cancelled"
        );
        if cancelled {
            finished["outcome"] = json!({ "type": "cancelled" });
            return Some(finished);
        }
        Some(why.map_or_else(
            || failed("failed", "the message got no answer"),
            |why| {
                failed(
                    "ended",
                    &format!("the thread ended without an answer: {why}"),
                )
            },
        ))
    }
}

/// Wait for more live text, forever when there is none to wait for.
async fn changed(live: &mut Option<watch::Receiver<Written>>) {
    if let Some(rx) = live
        && rx.changed().await.is_ok()
    {
        return;
    }
    std::future::pending::<()>().await;
}

fn failed(code: &str, message: &str) -> Value {
    json!({ "type": "RUN_ERROR", "code": code, "message": message })
}

/// One entry of a thread as a page sees it.
#[derive(Debug, Clone, PartialEq)]
enum Shown {
    Person { id: String, text: String },
    Answer { id: String, text: String },
    Call { id: String, tool: String },
    Called { id: String, worked: bool },
}

impl Shown {
    /// The entry in a `MESSAGES_SNAPSHOT`.
    fn message(&self) -> Value {
        match self {
            Self::Person { id, text } => json!({ "id": id, "role": "user", "content": text }),
            Self::Answer { id, text } => {
                json!({ "id": id, "role": "assistant", "content": text })
            }
            Self::Call { id, tool } => json!({
                "id": id,
                "role": "assistant",
                "toolCalls": [{
                    "id": id,
                    "type": "function",
                    "function": { "name": tool, "arguments": "{}" },
                }],
            }),
            Self::Called { id, worked } => json!({
                "id": format!("{id}-result"),
                "role": "tool",
                "toolCallId": id,
                "content": outcome(*worked),
            }),
        }
    }

    /// The events that build the same entry in a client.
    fn events(&self) -> Vec<Value> {
        match self {
            // Only a snapshot can carry a person's message.
            Self::Person { .. } => Vec::new(),
            Self::Answer { id, text } => vec![
                json!({ "type": "TEXT_MESSAGE_START", "messageId": id, "role": "assistant" }),
                json!({ "type": "TEXT_MESSAGE_CONTENT", "messageId": id, "delta": text }),
                json!({ "type": "TEXT_MESSAGE_END", "messageId": id }),
            ],
            Self::Call { id, tool } => vec![
                json!({
                    "type": "TOOL_CALL_START",
                    "toolCallId": id,
                    "toolCallName": tool,
                    "parentMessageId": id,
                }),
                json!({ "type": "TOOL_CALL_ARGS", "toolCallId": id, "delta": "{}" }),
                json!({ "type": "TOOL_CALL_END", "toolCallId": id }),
            ],
            Self::Called { id, worked } => vec![json!({
                "type": "TOOL_CALL_RESULT",
                "messageId": format!("{id}-result"),
                "toolCallId": id,
                "content": outcome(*worked),
            })],
        }
    }
}

const fn outcome(worked: bool) -> &'static str {
    if worked { "done" } else { "failed" }
}

/// A thread's entries, in the order they were recorded. Only ever grows.
fn shown(run: RunId, history: &[Record], talk: &Conversation) -> Vec<Shown> {
    let mut answers = 0;
    let mut entries: Vec<(u64, Shown)> = talk
        .lines
        .iter()
        .map(|line| {
            let text = words(&line.content);
            let entry = match line.by {
                Speaker::Person => Shown::Person {
                    id: line
                        .id
                        .clone()
                        .unwrap_or_else(|| format!("{run}-{}", line.seq)),
                    text,
                },
                Speaker::Agent => {
                    answers += 1;
                    Shown::Answer {
                        id: answer_id(run, answers),
                        text,
                    }
                }
            };
            (line.seq, entry)
        })
        .collect();
    let mut calls = BTreeMap::new();
    for (at, record) in history.iter().enumerate() {
        let Some(key) = record.effect_key() else {
            continue;
        };
        match record.kind() {
            RecordKind::EffectStarted { descriptor, .. } if !calls.contains_key(&key) => {
                let named = match descriptor.kind.as_str() {
                    crate::tools::TOOL_CALL_KIND => "tool",
                    "a2a.peer/call" => "capability",
                    _ => continue,
                };
                let id = key.to_string();
                let tool = descriptor.args[named].as_str().unwrap_or("tool").to_owned();
                calls.insert(key, id.clone());
                entries.push((record.seq(), Shown::Call { id, tool }));
            }
            RecordKind::EffectDone { .. } | RecordKind::EffectFailed { .. } => {
                let worked = matches!(record.kind(), RecordKind::EffectDone { .. });
                // A failure followed by another attempt is not how it ended,
                // and one that is the last record may still be followed.
                let settled = worked
                    || history
                        .get(at + 1)
                        .is_some_and(|next| next.effect_key() != Some(key));
                if settled && let Some(id) = calls.get(&key) {
                    let id = id.clone();
                    entries.push((record.seq(), Shown::Called { id, worked }));
                }
            }
            _ => {}
        }
    }
    entries.sort_by_key(|(seq, _)| *seq);
    entries.into_iter().map(|(_, entry)| entry).collect()
}

/// The id of a thread's `nth` answer, known before the answer is.
fn answer_id(run: RunId, nth: usize) -> String {
    format!("{run}-answer-{nth}")
}

/// What the thread is waiting for, or why it is over. Never what a waiting
/// call would do: that is for whoever decides it.
fn status(history: &[Record], talk: &Conversation) -> Option<Value> {
    let waiting = |on: &str| Some(json!({ "status": "waiting", "on": on }));
    match talk.floor {
        Floor::Person { .. } => None,
        Floor::Closed(why) => Some(json!({ "status": "ended", "why": why })),
        Floor::Agent => match history.last()?.kind() {
            RecordKind::RunSuspended { reason } if reason.awaited_task().is_some() => {
                waiting("approval")
            }
            RecordKind::RunSuspended {
                reason: SuspendReason::AwaitingTime { .. },
            } => waiting("time"),
            RecordKind::RunSuspended { .. } => waiting("event"),
            RecordKind::RunConcluded { .. } => waiting("authority"),
            _ => None,
        },
    }
}

/// What one stream has put on its page.
#[derive(Debug)]
struct Screen {
    run: RunId,
    /// The entries sent. `None` until the first snapshot.
    sent: Option<Vec<Shown>>,
    status: Option<Value>,
    /// The live answer being shown: its message id.
    open: Option<String>,
    attempt: u32,
    text: String,
}

impl Screen {
    const fn new(run: RunId) -> Self {
        Self {
            run,
            sent: None,
            status: None,
            open: None,
            attempt: 0,
            text: String::new(),
        }
    }

    fn snapshot(&self) -> Value {
        let messages: Vec<Value> = self.sent.iter().flatten().map(Shown::message).collect();
        json!({ "type": "MESSAGES_SNAPSHOT", "messages": messages })
    }

    /// Bring the page up to the recorded entries.
    fn recorded(&mut self, all: Vec<Shown>) -> Vec<Value> {
        let Some(sent) = self.sent.as_ref().map(Vec::len) else {
            self.sent = Some(all);
            return vec![self.snapshot()];
        };
        let new = all[sent.min(all.len())..].to_vec();
        self.sent = Some(all);
        if new.is_empty() {
            return Vec::new();
        }
        // The answer that was being written is the one recorded.
        if let ([Shown::Answer { id, text }], Some(open)) = (new.as_slice(), &self.open)
            && id == open
            && let Some(rest) = text.strip_prefix(self.text.as_str())
        {
            let mut events = Vec::new();
            if !rest.is_empty() {
                events.push(
                    json!({ "type": "TEXT_MESSAGE_CONTENT", "messageId": id, "delta": rest }),
                );
            }
            events.push(json!({ "type": "TEXT_MESSAGE_END", "messageId": id }));
            self.open = None;
            return events;
        }
        if self.open.is_some() {
            return self.close();
        }
        if new
            .iter()
            .any(|entry| matches!(entry, Shown::Person { .. }))
        {
            return vec![self.snapshot()];
        }
        new.iter().flat_map(Shown::events).collect()
    }

    /// Show what is being written.
    fn written(&mut self, now: &Written) -> Vec<Value> {
        let mut events = Vec::new();
        if now.attempt != self.attempt {
            events.extend(self.close());
            self.attempt = now.attempt;
            self.text.clear();
        }
        // An answer already recorded is not being written.
        let answering = !matches!(self.sent.as_deref(), Some([.., Shown::Answer { .. }]));
        let Some(more) = now
            .text
            .strip_prefix(self.text.as_str())
            .filter(|more| answering && !more.is_empty())
        else {
            return events;
        };
        let id = self.open.clone().unwrap_or_else(|| {
            let answers = self
                .sent
                .iter()
                .flatten()
                .filter(|entry| matches!(entry, Shown::Answer { .. }))
                .count();
            answer_id(self.run, answers + 1)
        });
        if self.open.is_none() {
            events.push(json!({
                "type": "TEXT_MESSAGE_START", "messageId": id, "role": "assistant",
            }));
        }
        events.push(json!({ "type": "TEXT_MESSAGE_CONTENT", "messageId": id, "delta": more }));
        self.open = Some(id);
        now.text.clone_into(&mut self.text);
        events
    }

    /// Take back live text that did not become the recorded answer.
    fn close(&mut self) -> Vec<Value> {
        let Some(id) = self.open.take() else {
            return Vec::new();
        };
        vec![
            json!({ "type": "TEXT_MESSAGE_END", "messageId": id }),
            self.snapshot(),
        ]
    }

    /// Say what the thread waits for, when that changed.
    fn status(&mut self, now: Option<Value>) -> Option<Value> {
        if now == self.status {
            return None;
        }
        self.status.clone_from(&now);
        let value = now.unwrap_or_else(|| json!({ "status": "working" }));
        Some(json!({ "type": "CUSTOM", "name": STATUS_EVENT, "value": value }))
    }
}

/// One run's answer as it is written.
#[derive(Debug, Default, Clone)]
struct Written {
    /// Which model call, counted since somebody began to look.
    attempt: u32,
    text: String,
}

type Writing = watch::Sender<Written>;

/// The words each conversation's model is writing right now, on this instance.
///
/// Give one to [`RuntimeBuilder::observe_model_streams`] and to
/// [`AgUiServer::live`]. It keeps text only for runs a page or a turn in
/// progress is holding on to, and never slows the model down: a page that reads
/// slowly gets larger pieces.
///
/// [`RuntimeBuilder::observe_model_streams`]: crate::runtime::RuntimeBuilder::observe_model_streams
#[derive(Debug, Default)]
pub struct LiveText {
    runs: Mutex<HashMap<RunId, Weak<Writing>>>,
}

impl LiveText {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    fn follow(&self, run: RunId) -> Arc<Writing> {
        let mut runs = crate::core::poison::recover(&self.runs);
        if let Some(writing) = runs.get(&run).and_then(Weak::upgrade) {
            return writing;
        }
        runs.retain(|_, writing| writing.strong_count() > 0);
        let writing = Arc::new(Writing::default());
        runs.insert(run, Arc::downgrade(&writing));
        writing
    }
}

impl RunStreamObserver for LiveText {
    fn event(&self, run: RunId, event: Tainted<ModelStreamEvent>) {
        let Some(writing) = crate::core::poison::recover(&self.runs)
            .get(&run)
            .and_then(Weak::upgrade)
        else {
            return;
        };
        match event.peek() {
            ModelStreamEvent::Started => writing.send_modify(|written| {
                written.attempt += 1;
                written.text.clear();
            }),
            // Before `Started` the beginning was missed, and half a sentence
            // without its first half is not shown.
            ModelStreamEvent::TextDelta(delta) => {
                writing.send_if_modified(|written| {
                    let whole = written.attempt > 0;
                    if whole {
                        written.text.push_str(delta);
                    }
                    whole
                });
            }
            _ => {}
        }
    }
}
