//! Serving MCP.
//!
//! This plane's agents as tools, and their reviewed instructions as prompts.
//!
//! The other direction from this crate as an MCP *host*. A host calls in, this
//! plane admits and dispatches through the same funnel an A2A message takes,
//! and the gate stays where it always is — inside effect dispatch. That is what
//! separates serving from the oversight wires, which sit beside work this plane
//! does not execute and can honestly produce only a record.
//!
//! # What is served, and what deliberately is not
//!
//! **Tools** — one per capability a manifest declares. **Prompts** — the
//! reviewed system prompt of each agent that has one.
//!
//! **Resources — the declaration, and nothing that carries a payload.** A
//! resource read is an egress into a model's context, not an operator reading
//! their own journal: sensitivity governs what may leave a *run*, so a read
//! verb that answers for an operator answers the wrong question for a model.
//! The protocol's caching directives compound it — a cached payload is a copy
//! no erasure reaches. A manifest raises neither question: it is the reviewed,
//! content-addressed document `agentplane card` already publishes, served with
//! its digest. Journals, cases and audit reports are not served.
//!
//! # An offered schema is a reviewed artifact, in both directions
//!
//! This crate refuses to consume a server's own tool schemas: the shape a model
//! is offered is the manifest's declaration. Serving holds the same rule from
//! the other end, and enforces it — an agent with no `spec.input` cannot be
//! served, because `Tool::input_schema` is required and the only honest thing
//! to put there is something somebody reviewed.

use std::borrow::Cow;
use std::future::Future;
use std::sync::Arc;

use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResult, CancelTaskParams, ContentBlock,
    CreateTaskResult, DetailedTask, GetPromptRequestParams, GetPromptResult, GetTaskParams,
    GetTaskResult, Implementation, InitializeResult, ListPromptsResult, ListResourcesResult,
    ListToolsResult, PaginatedRequestParams, Prompt, PromptMessage, ProtocolVersion,
    ReadResourceRequestParams, ReadResourceResult, Resource, ResourceContents, Role,
    ServerCapabilities, Task, TaskPayload, TaskStatus, Tool,
};
use rmcp::model::{CallToolResponse, GetPromptResponse, ReadResourceResponse};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};

use crate::core::RunId;
use crate::core::{RuntimeError, SourceId, Tainted};
use crate::manifest::{Identity, Manifest};
use crate::runtime::{Admission, RunStatus, RunTerms, Runtime};

/// Why a plane could not be served over MCP.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServeError {
    /// An agent declares a capability and no argument shape.
    ///
    /// Refused at construction rather than at the first call, because the
    /// alternative is discovering at `tools/list` that a model is being offered
    /// an unreviewed shape — and by then the catalogue has been published.
    #[error(
        "agent '{agent}' provides '{capability}' and declares no `spec.input`, so there is \
         no reviewed argument shape to offer a model. Declare one, or leave the agent off \
         this catalogue"
    )]
    NoInputSchema { agent: String, capability: String },
    /// Two agents offer the same tool name.
    #[error("'{name}' is offered by two agents, so a call to it names no agent in particular")]
    Duplicate { name: String },
    /// A manifest declares a capability this plane has no skill for.
    #[error(
        "agent '{agent}' declares '{capability}' and nothing on this plane provides it, so \
         the tool would be offered to a model and refused at every call"
    )]
    NoProvider { agent: String, capability: String },
    /// The runtime has no [`PolicyEngine`](crate::core::PolicyEngine).
    ///
    /// Refused at build, as the operator API and the A2A server refuse it: a
    /// catalogue offered to any host that connects, admitting runs under no
    /// rule at all, is a plane somebody believes is governed.
    #[error("this plane has no policy engine, so nothing would govern what a host may run")]
    NoPolicy,
    /// The policy engine cannot evaluate a request this surface's runs make.
    ///
    /// A host acts under no chain, so every run this catalogue admits asks
    /// the engine under a context with no identity in it — a shape a plane
    /// holding a chain of its own never builds for itself.
    #[error("the policy set cannot evaluate a run a host admits: {problems}")]
    PolicyUnevaluable { problems: String },
    /// Protected-resource metadata was asked for naming no authorization
    /// server, which the specification forbids and no client can act on.
    #[error(
        "protected-resource metadata must name at least one authorization server whose \
         tokens this plane verifies"
    )]
    NoAuthorizationServer,
}

/// The `source` an unauthenticated (stdio) admission is keyed under.
///
/// What makes a run this surface's: `tasks/get` and `tasks/cancel` act only on
/// runs whose admission key carries the asker's source, so a task id is not a
/// handle on whatever the plane happens to be running. An authenticated
/// caller's source is `mcp/peer:<actor>` instead.
const ADMISSION_SOURCE: &str = "mcp/client";

/// Prefixed to an authenticated caller's provenance source to make its
/// admission source — this surface's own namespace, as A2A has `a2a/`.
const CALLER_NAMESPACE: &str = "mcp/";

/// Actions this surface asks the policy engine about, for an authenticated
/// caller. Over stdio there is no principal to ask about.
pub mod action {
    pub const TOOL_LIST: &str = "mcp:tool.list";
    /// Asked on the tool's name.
    pub const TOOL_CALL: &str = "mcp:tool.call";
    pub const TASK_READ: &str = "mcp:task.read";
    pub const TASK_CANCEL: &str = "mcp:task.cancel";
    /// `prompts/list` and `prompts/get`.
    pub const PROMPT_READ: &str = "mcp:prompt.read";
    /// `resources/list` and `resources/read`.
    pub const RESOURCE_READ: &str = "mcp:resource.read";

    /// Every action this surface can ask about, so a deployment can enumerate
    /// what it must write rules for.
    pub const ALL: &[&str] = &[
        TOOL_LIST,
        TOOL_CALL,
        TASK_READ,
        TASK_CANCEL,
        PROMPT_READ,
        RESOURCE_READ,
    ];
}

/// Whether `engine` can evaluate every request this surface puts to an
/// authenticated caller — one probe per [`action::ALL`] verb, in the context
/// each is asked under.
#[must_use]
pub fn policy_problems(engine: &dyn crate::core::PolicyEngine) -> Vec<String> {
    let caller = Authenticated {
        actor: "preflight".to_owned(),
        source: "peer:preflight".to_owned(),
        roles: vec!["preflight".to_owned()],
        tenant: "preflight".to_owned(),
        acting_as: None,
    };
    let context = caller.context();
    let requests: Vec<crate::core::PolicyRequest<'_>> = action::ALL
        .iter()
        .map(|action| crate::core::PolicyRequest {
            principal: &caller.actor,
            principal_kind: crate::core::PrincipalKind::Subject,
            action,
            resource: "preflight.resource",
            context: &context,
        })
        .collect();
    engine.preflight(&requests)
}

/// An authenticated caller, as this surface needs it.
#[derive(Debug, Clone)]
struct Authenticated {
    actor: String,
    /// The provenance source this caller's data enters under — the one
    /// spelling every door shares, so a protected field naming a caller
    /// matches whichever door the value came through.
    source: String,
    roles: Vec<String>,
    tenant: String,
    acting_as: Option<crate::core::Delegation>,
}

impl Authenticated {
    /// What a rule on this surface can key on — the shape A2A asks under.
    fn context(&self) -> serde_json::Value {
        serde_json::json!({ "roles": self.roles, "peer": self.actor, "tenant": self.tenant })
    }
}

/// Who a request is from, as far as this surface can say.
#[derive(Debug, Clone)]
struct Asker {
    /// The admission key's source — and the owner `our_run` compares.
    admission: String,
    /// What the call's input is labelled as coming from.
    input: String,
    /// `None` over stdio, where no principal is authenticated.
    caller: Option<Authenticated>,
}

/// The request `_meta` key a host sets to make a retried `tools/call` one run.
///
/// The protocol carries no idempotency key of its own, and a JSON-RPC request
/// id is unique only within one session — a host that retries after a lost
/// response sends a new one. A host that wants a retry to be the same call
/// names the call here; the same value answers with the run it already
/// admitted.
///
/// **Scoped to whoever is asking.** Served over HTTP, the authenticated caller
/// owns the key on any request or session; another caller's same key is
/// another run. Over stdio no host is authenticated, so the session is the
/// only thing that says whose key it is, and a host that reconnects before
/// retrying makes a new call.
pub const IDEMPOTENCY_META_KEY: &str = "io.agentplane/idempotencyKey";

/// One agent, as this catalogue offers it.
#[derive(Debug, Clone)]
struct Served {
    /// The capability a call starts — and the tool's name, because
    /// a second spelling is a second thing to keep in step.
    capability: String,
    agent: String,
    description: Option<String>,
    input_schema: Arc<rmcp::model::JsonObject>,
    output_schema: Option<Arc<rmcp::model::JsonObject>>,
    /// The reviewed instruction, served verbatim. `None` where the agent has
    /// none to serve.
    prompt: Option<String>,
    /// The declaration itself, as the canonical JSON its digest covers.
    document: String,
    digest: Option<String>,
    /// Whether a run of this agent may suspend, so whether a host that cannot
    /// hold a task may be offered it.
    may_suspend: bool,
}

/// This plane, as an MCP server.
///
/// Built from the manifests whose agents are wired into `runtime`; an agent the
/// runtime cannot serve is a build-time refusal rather than a call-time one.
#[derive(Debug)]
pub struct McpServer {
    runtime: Arc<Runtime>,
    served: Vec<Served>,
    /// This session, so neither a request id nor a host's key collides with
    /// another session's.
    ///
    /// Minted per value, and **fresh on every clone**: a transport serving
    /// several sessions clones the server once per session, and a clone that
    /// copied the id would key two hosts' calls into one run — the second
    /// host handed the first one's output.
    session: String,
    /// Set when served behind an authenticator: a request that arrives with
    /// no caller is then refused rather than served as an anonymous host.
    authenticated: bool,
}

impl Clone for McpServer {
    fn clone(&self) -> Self {
        Self {
            runtime: Arc::clone(&self.runtime),
            served: self.served.clone(),
            session: RunId::generate().to_string(),
            authenticated: self.authenticated,
        }
    }
}

impl McpServer {
    /// Offer these agents.
    ///
    /// # Errors
    ///
    /// [`ServeError::NoPolicy`] for a runtime with no policy engine,
    /// [`ServeError::PolicyUnevaluable`] for one whose rules cannot evaluate a
    /// run admitted under no chain,
    /// [`ServeError::NoInputSchema`] for an agent with no reviewed argument
    /// shape, and [`ServeError::Duplicate`] where two agents would answer to
    /// one tool name.
    pub fn new(runtime: Arc<Runtime>, manifests: &[Manifest]) -> Result<Self, ServeError> {
        if runtime.policy().is_none() {
            return Err(ServeError::NoPolicy);
        }
        let problems = runtime.served_policy_problems();
        if !problems.is_empty() {
            return Err(ServeError::PolicyUnevaluable {
                problems: problems.join("; "),
            });
        }
        let mut served: Vec<Served> = Vec::new();
        for manifest in manifests {
            // The description a model reads is the *reviewed* one: `role` is
            // "what the agent is for, in one line", declared in the manifest and
            // covered by its digest. Anything composed here would be this crate
            // putting words in an agent's mouth that no reviewer saw.
            let identity = manifest.spec.identity.as_ref();
            let description = identity.map(|i| i.role.clone());
            let prompt = identity
                .map(Identity::system_prompt)
                .filter(|p| !p.trim().is_empty());
            for capability in &manifest.spec.capabilities.provides {
                let Some(schema) = manifest.input_schema() else {
                    return Err(ServeError::NoInputSchema {
                        agent: manifest.metadata.name.clone(),
                        capability: capability.clone(),
                    });
                };
                if served.iter().any(|s| &s.capability == capability) {
                    return Err(ServeError::Duplicate {
                        name: capability.clone(),
                    });
                }
                // Refused here rather than at the first call. A catalogue is
                // published once and read by a model that cannot tell an
                // unwired capability from a working one — it composes a call,
                // the call fails at admission, and the error names the plane
                // instead of the declaration that offered it.
                if !runtime.provides(capability) {
                    return Err(ServeError::NoProvider {
                        agent: manifest.metadata.name.clone(),
                        capability: capability.clone(),
                    });
                }
                served.push(Served {
                    document: serde_json::to_string_pretty(manifest)
                        .unwrap_or_else(|_| String::new()),
                    digest: manifest.digest().ok().map(crate::core::Digest::to_hex),
                    capability: capability.clone(),
                    agent: manifest.metadata.name.clone(),
                    description: description.clone(),
                    input_schema: Arc::new(object(schema)),
                    output_schema: manifest.output_schema().map(|s| Arc::new(object(s))),
                    prompt: prompt.clone(),
                    may_suspend: manifest.may_suspend(|server| runtime.wires_peer(server)),
                });
            }
        }
        Ok(Self {
            runtime,
            served,
            session: RunId::generate().to_string(),
            authenticated: false,
        })
    }

    /// Refuse every request that arrives without an authenticated caller.
    #[cfg(feature = "mcp-server-http")]
    pub(crate) fn authenticated(mut self) -> Self {
        self.authenticated = true;
        self
    }

    /// Who is asking: the authenticated caller the HTTP layer put on the
    /// request, or — over stdio — the anonymous host of this session.
    ///
    /// A request that arrived over HTTP with no caller is refused, whoever
    /// mounted the catalogue: the anonymous host is the one process at the
    /// other end of a pipe, and a socket has no such single party.
    fn asker(&self, context: &RequestContext<RoleServer>) -> Result<Asker, McpError> {
        if let Some(caller) = authenticated_caller(context) {
            return Ok(Asker {
                admission: format!("{CALLER_NAMESPACE}{}", caller.source),
                input: caller.source.clone(),
                caller: Some(caller),
            });
        }
        let over_http = context.extensions.get::<http::request::Parts>().is_some();
        if self.authenticated || over_http {
            return Err(McpError::invalid_request(
                "this request was not authenticated",
                None,
            ));
        }
        Ok(Asker {
            admission: ADMISSION_SOURCE.to_owned(),
            input: "mcp://client".to_owned(),
            caller: None,
        })
    }

    /// Ask the policy engine whether this caller may take `action` on
    /// `resource`. Over stdio there is no caller to ask about, and the runtime's
    /// own gates still run underneath.
    fn gate(&self, asker: &Asker, action: &str, resource: &str) -> Result<(), McpError> {
        let Some(caller) = asker.caller.as_ref() else {
            return Ok(());
        };
        let Some(policy) = self.runtime.policy() else {
            return Err(McpError::invalid_request(
                "this request was not permitted",
                None,
            ));
        };
        let context = caller.context();
        match policy.authorize(&crate::core::PolicyRequest {
            principal: &caller.actor,
            principal_kind: crate::core::PrincipalKind::Subject,
            action,
            resource,
            context: &context,
        }) {
            crate::core::PolicyDecision::Permit => Ok(()),
            // The reason stays operator-side: a Cedar denial names the
            // policies that fired, which is a probe-able map for a caller.
            crate::core::PolicyDecision::Deny { reason }
            | crate::core::PolicyDecision::Malformed { reason } => {
                tracing::warn!(
                    target: "agentplane::mcp",
                    action,
                    resource,
                    reason,
                    "MCP request denied by policy"
                );
                Err(McpError::invalid_request(
                    "this request was not permitted",
                    None,
                ))
            }
        }
    }

    /// The plane this catalogue admits into.
    #[cfg(feature = "mcp-server-http")]
    pub(crate) fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    fn find(&self, name: &str) -> Option<&Served> {
        self.served.iter().find(|s| s.capability == name)
    }

    /// The admission key for one call to one tool, under the asker's source:
    /// the host's own key, when it named one, or the request id. A request id is unique
    /// only within a session, so it is always scoped to this one; a named key
    /// is scoped to the session only when no caller is authenticated.
    fn admission_key(
        &self,
        asker: &Asker,
        capability: &str,
        request: &CallToolRequestParams,
        context: &RequestContext<RoleServer>,
    ) -> String {
        let named = request
            .meta
            .as_ref()
            .and_then(|meta| meta.get(IDEMPOTENCY_META_KEY))
            .or_else(|| context.meta.get(IDEMPOTENCY_META_KEY))
            .and_then(serde_json::Value::as_str)
            .filter(|key| !key.trim().is_empty());
        let id = match named {
            None => format!("request:{}/{}", self.session, context.id),
            Some(key) if asker.caller.is_some() => format!("host:{key}"),
            Some(key) => format!("host:{}/{key}", self.session),
        };
        // The tool is part of the key, length-prefixed, so one key sent to two
        // tools is two calls — never the second answered with the first's run.
        let id = crate::core::origin_key(capability, &id);
        crate::core::origin_key(&asker.admission, &id)
    }

    /// The run a task id names, if this asker admitted it.
    ///
    /// A run another surface or another caller admitted — a peer's A2A task,
    /// the embedder's own — answers exactly as one that does not exist. The
    /// history handed back stops at the run's first ending, so a task reported
    /// finished stays as it was reported whatever an operator resumes later.
    ///
    /// **Over stdio, not bound to the admitting session.** No host is
    /// authenticated there, and a task outlives its session by design — a
    /// host polls after a reconnect or a restart — so a session binding would
    /// strand every task that survived one. The task id is a bearer
    /// capability: a run id's eighty random bits are what stand between one
    /// host and another's task. Served over HTTP, the run belongs to the
    /// caller whose key admitted it.
    async fn our_run(
        &self,
        asker: &Asker,
        task_id: &str,
    ) -> Result<(RunId, Vec<crate::journal::Record>), McpError> {
        let run =
            RunId::parse(task_id).map_err(|_| McpError::invalid_params("no such task", None))?;
        let records = self
            .runtime
            .journal()
            .read(run, 1)
            .await
            .map_err(|e| internal("reading a task's journal", &e))?;
        if records
            .first()
            .and_then(crate::journal::Record::admission_source)
            != Some(asker.admission.as_str())
        {
            return Err(McpError::invalid_params("no such task", None));
        }
        Ok((run, crate::runtime::until_first_ending(records)))
    }
}

/// The caller the HTTP layer authenticated and put on this request.
#[cfg(feature = "mcp-server-http")]
fn authenticated_caller(context: &RequestContext<RoleServer>) -> Option<Authenticated> {
    let caller = context
        .extensions
        .get::<axum::http::request::Parts>()?
        .extensions
        .get::<crate::api::Caller>()?;
    Some(Authenticated {
        actor: caller.actor.clone(),
        source: crate::api::peer_source(&caller.actor),
        roles: caller.roles.clone(),
        tenant: caller.tenant.as_str().to_owned(),
        acting_as: caller.acting_as.clone(),
    })
}

/// No HTTP layer in this build, so no request carries a caller.
#[cfg(not(feature = "mcp-server-http"))]
fn authenticated_caller(_context: &RequestContext<RoleServer>) -> Option<Authenticated> {
    None
}

/// Whether this host can hold a task: it negotiated the revision that carries
/// the Tasks extension and declared the extension. A `2025-11-25` session
/// never can — that revision's experimental tasks are a different shape.
fn host_has_tasks(context: &RequestContext<RoleServer>) -> bool {
    context.protocol_version() == Some(crate::tools::MCP_REVISION)
        && context
            .client_capabilities()
            .is_some_and(|c| c.supports_tasks())
}

/// What a call answers when its run is waiting and the host cannot hold a
/// task: an error naming the run, never a success and never a failure — the
/// run has concluded neither way, and stays listed among the waiting runs.
fn waiting_without_tasks(run: RunId) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(format!(
        "The goal was not reached. run {run} is waiting on this plane and has not concluded; this host did not \
         negotiate the {} extension, so the call cannot be handed back as a task",
        rmcp::model::TASKS_EXTENSION_ID
    ))])
}

/// A fault on this plane's side, told to the host in one fixed sentence —
/// see [`withheld_fault`](crate::core::withheld_fault).
fn internal(doing: &str, error: &dyn std::fmt::Display) -> McpError {
    McpError::internal_error(crate::core::withheld_fault("mcp", doing, error), None)
}

/// What a finished call answers with, for `tools/call` and `tasks/get` alike.
///
/// Every non-success is `isError`, and the reason is the run's status word —
/// a refusal, an exhausted ceiling and a quarantine are different facts to an
/// operator, and to a calling model they are all *this did not happen*. What
/// must not happen is a failure rendered as an empty success.
fn finished(
    run: RunId,
    status: &RunStatus,
    output: Option<&Tainted<serde_json::Value>>,
) -> CallToolResult {
    match status {
        RunStatus::Succeeded => {
            CallToolResult::structured(output.map_or(serde_json::Value::Null, |o| o.peek().clone()))
        }
        other => CallToolResult::error(vec![ContentBlock::text(format!(
            "The goal was not reached. run {run} did not succeed: {}",
            other.as_str()
        ))]),
    }
}

/// The one answer a declined call gets: the reason stays operator-side.
fn declined() -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(
        "The goal was not reached. This agent declined the request.",
    )])
}

/// A call no run was admitted for: a tool error the model reads, not a
/// protocol fault its host retries.
fn refused(why: &str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(format!(
        "The goal was not reached: {why}."
    ))])
}

/// The URI an agent's declaration is served at.
fn manifest_uri(agent: &str) -> String {
    format!("agentplane://manifest/{agent}")
}

/// The wall clock, for the protocol's own timestamps.
///
/// A `Task` carries ISO 8601 `createdAt` and `lastUpdatedAt` so a client can
/// pace its polling. They are chrome about the *response*, not evidence about
/// the run — what happened and when it happened are journaled as effects, under
/// the run's own clock. So this reads the host clock, and nothing derived from
/// it is ever written down.
#[allow(clippy::disallowed_methods)]
fn protocol_now() -> String {
    crate::core::format_timestamp(crate::core::Timestamp::now_utc())
}

/// A declared schema as the wire's object type.
///
/// What every cacheable result says, and the only thing this plane can stand
/// behind.
///
/// `private`, because everything served derives from an operator's reviewed
/// manifests under one tenant's authority: a shared intermediary holding it for
/// a second principal is a copy no erasure reaches.
///
/// `0` — immediately stale — because a freshness window is a promise to
/// *invalidate*, and nothing here reaches a copy it does not hold. A lifetime
/// this plane cannot honour would be a declared control enforced by the party
/// it binds. Zero says *ask again*, which is true.
const CACHE_SCOPE: CacheScope = CacheScope::Private;
const CACHE_TTL_MS: u64 = 0;

/// Both schemas reached here through `Manifest::validate`, which refuses
/// anything that is not a non-empty object — so the fallback is unreachable and
/// is an empty object rather than a panic, because a catalogue is not worth
/// aborting a process over.
fn object(schema: &serde_json::Value) -> rmcp::model::JsonObject {
    schema.as_object().cloned().unwrap_or_default()
}

impl ServerHandler for McpServer {
    /// **The revisions this crate speaks, as a client does — one constant.**
    ///
    /// The SDK's default would advertise every version it knows and negotiate
    /// down to whatever a client offered, silently. The promise is per
    /// extension: a host on `2025-11-25`, or one that does not declare the
    /// Tasks extension, is offered only the tools whose runs can never suspend.
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Owned(crate::tools::McpClient::SPOKEN_REVISIONS.to_vec())
    }

    /// **Refuse an unsupported revision here, rather than on the next call.**
    ///
    /// The SDK's default would answer with this server's own version and let
    /// the session continue, so the refusal would arrive on the first real
    /// request, long after the handshake a reader would look at. Refused here,
    /// naming the revisions this plane speaks.
    fn initialize(
        &self,
        request: rmcp::model::InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<InitializeResult, McpError>> + Send + '_ {
        let supported = self.supported_protocol_versions();
        std::future::ready(if supported.contains(&request.protocol_version) {
            let mut info = self.get_info();
            info.protocol_version = request.protocol_version.clone();
            // The extension is declared only on the revision that carries it.
            if info.protocol_version != crate::tools::MCP_REVISION
                && let Some(extensions) = info.capabilities.extensions.as_mut()
            {
                extensions.remove(rmcp::model::TASKS_EXTENSION_ID);
            }
            context.peer.set_peer_info(request);
            Ok(info)
        } else {
            Err(McpError::unsupported_protocol_version(
                request.protocol_version,
                &supported,
            ))
        })
    }

    fn get_info(&self) -> InitializeResult {
        // Tools and prompts only. `resources` is absent rather than empty: a
        // declared capability with nothing behind it is the advisory shape this
        // design refuses everywhere else.
        let mut info = InitializeResult::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .enable_resources()
                // The Tasks extension, because a governed suspension has no
                // other expression on this wire.
                .enable_tasks()
                .build(),
        )
        .with_server_info(Implementation::new("agentplane", env!("CARGO_PKG_VERSION")))
        .with_instructions(
            "Each tool runs one governed agent: the call is admitted, journaled and \
             dispatched under the agent's declared authority and budget. A refusal is \
             an answer, not an outage.",
        );
        info.protocol_version = crate::tools::MCP_REVISION;
        info
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        let asked = self
            .asker(&context)
            .and_then(|asker| self.gate(&asker, action::TOOL_LIST, "catalogue"));
        // A host that cannot hold a task is offered only what never needs one.
        let tasks = host_has_tasks(&context);
        std::future::ready(asked.map(|()| {
            ListToolsResult {
                tools: self
                    .served
                    .iter()
                    .filter(|s| tasks || !s.may_suspend)
                    .map(|s| {
                        let mut tool = Tool::new_with_raw(
                            Cow::Owned(s.capability.clone()),
                            s.description.clone().map(Cow::Owned),
                            Arc::clone(&s.input_schema),
                        );
                        tool.title = Some(s.agent.clone());
                        tool.output_schema.clone_from(&s.output_schema);
                        tool
                    })
                    .collect(),
                ttl_ms: Some(CACHE_TTL_MS),
                cache_scope: Some(CACHE_SCOPE),
                ..ListToolsResult::default()
            }
        }))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let asker = self.asker(&context)?;
        if self.gate(&asker, action::TOOL_CALL, &request.name).is_err() {
            return Ok(declined().into());
        }
        let Some(served) = self.find(&request.name) else {
            return Err(McpError::invalid_params(
                format!("no agent provides '{}'", request.name),
                None,
            ));
        };
        let tasks = host_has_tasks(&context);
        // The Tasks extension's own answer for a call that cannot be served
        // without a task: `-32021`, naming the capability in `data`, so a host
        // can tell "declare the extension" from "your arguments are wrong".
        if served.may_suspend && !tasks {
            return Err(McpError::missing_required_client_capability(
                rmcp::model::ClientCapabilities::builder()
                    .enable_tasks()
                    .build(),
            ));
        }

        // Untrusted, and named for who composed it. A caller's arguments get
        // the same admission any other caller's input gets, which is why the
        // sink gates downstream are not decorative.
        let key = self.admission_key(&asker, &served.capability, &request, &context);
        let input = Tainted::from_source(
            serde_json::Value::Object(request.arguments.unwrap_or_default()),
            SourceId::new(asker.input.clone()),
        );
        // Keyed, so a retry of one call is one run; and acting under the
        // caller's own chain or none — never the plane's, which is for the
        // runs its embedder starts.
        let terms = match &asker.caller {
            Some(caller) => RunTerms::served(caller.acting_as.clone()).admitted_by(&caller.actor),
            None => RunTerms::served(None),
        };
        let admission = match self
            .runtime
            .start(&served.capability, input)
            .terms(terms)
            .once(key)
            .run()
            .await
        {
            Ok(admission) => admission,
            // The agent declining is an answer, not an outage, and its reason
            // stays on the operator's side.
            Err(RuntimeError::PolicyDenied(_) | RuntimeError::Delegation(_)) => {
                return Ok(declined().into());
            }
            // Nor is a plane that will not take the call now: the model is
            // told whether trying again can help, and never the arithmetic.
            Err(RuntimeError::QuotaExceeded(crate::quota::QuotaError::Halted { .. })) => {
                return Ok(refused(crate::quota::HALTED_MESSAGE).into());
            }
            Err(RuntimeError::QuotaExceeded(_)) => {
                return Ok(refused(crate::quota::QUOTA_EXHAUSTED_MESSAGE).into());
            }
            Err(RuntimeError::Draining) => {
                return Ok(refused(crate::quota::DRAINING_MESSAGE).into());
            }
            // The arguments lack what the agent declares it reads. The error
            // names the binding, never a subject, and the model can correct it.
            Err(e @ RuntimeError::SubjectUnbound { .. }) => {
                return Ok(refused(&e.to_string()).into());
            }
            Err(e) => return Err(internal("admitting a tool call", &e)),
        };

        let outcome = match admission {
            // A retry of a call that already rested. The journal answers what
            // happened, not the value, so a success is re-derived by strict
            // replay — no effect is performed — and the retry gets the answer
            // the first call got rather than an empty success.
            Admission::Replayed(outcome) if matches!(outcome.status, RunStatus::Succeeded) => {
                crate::runtime::RunOutcome {
                    output: self
                        .runtime
                        .succeeded_output(outcome.run_id)
                        .await
                        .map_err(|e| internal("replaying a retried call", &e))?,
                    ..outcome
                }
            }
            Admission::Fresh(outcome) | Admission::Replayed(outcome) => outcome,
            // The same call is executing right now, here or on another
            // instance: a task the host can poll, never a failure it retries.
            Admission::InFlight(run) if !tasks => return Ok(waiting_without_tasks(run).into()),
            Admission::InFlight(run) => {
                let now = protocol_now();
                return Ok(CreateTaskResult::new(
                    Task::new(run.to_string(), TaskStatus::Working, &now, &now)
                        .with_status_message("already in flight"),
                )
                .into());
            }
        };

        Ok(match outcome.status {
            RunStatus::Suspended(_) | RunStatus::Withheld { .. } if !tasks => {
                waiting_without_tasks(outcome.run_id).into()
            }
            // A pause is a task, and the id is the run's own — never a
            // generated handle. See `get_task` for what that buys.
            ref paused @ (RunStatus::Suspended(_) | RunStatus::Withheld { .. }) => {
                let now = protocol_now();
                let why = match paused {
                    RunStatus::Suspended(why) => why.to_string(),
                    // Whose authority, and why, are the operator's.
                    _ => "paused until this deployment restores the agent's authority".to_owned(),
                };
                CreateTaskResult::new(
                    Task::new(outcome.run_id.to_string(), TaskStatus::Working, &now, &now)
                        .with_status_message(why),
                )
                .into()
            }
            ref status => finished(outcome.run_id, status, outcome.output.as_ref()).into(),
        })
    }

    fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListPromptsResult, McpError>> + Send + '_ {
        let asked = self
            .asker(&context)
            .and_then(|asker| self.gate(&asker, action::PROMPT_READ, "catalogue"));
        // One prompt per agent, as one resource per agent: the instruction
        // is the agent's, however many capabilities it serves.
        let mut listed = std::collections::BTreeSet::new();
        std::future::ready(asked.map(|()| {
            ListPromptsResult {
                prompts: self
                    .served
                    .iter()
                    .filter(|s| s.prompt.is_some())
                    .filter(|s| listed.insert(s.agent.clone()))
                    // **No arguments, deliberately.** A declared argument is a
                    // string spliced into reviewed text, and the digest then covers
                    // bytes nobody approved. The instruction is served as it was
                    // reviewed or not at all.
                    .map(|s| Prompt::new(s.agent.clone(), s.description.clone(), None))
                    .collect(),
                ttl_ms: Some(CACHE_TTL_MS),
                cache_scope: Some(CACHE_SCOPE),
                ..ListPromptsResult::default()
            }
        }))
    }

    /// **Only what carries no labelled payload.**
    ///
    /// One resource per agent: the declaration itself, which is the reviewed,
    /// content-addressed document `agentplane card` already publishes.
    ///
    /// **The line is the kind, not the request.** A resource read is an egress
    /// into a model's context, and a kind may cross only where the runtime can
    /// bound what crosses *without reading it* — where it cannot carry a
    /// caller's payload by construction. Deciding per request would need a
    /// sink gate, and a sink gate needs a declared ceiling for the
    /// destination; a resource read names no agent, so there is none to apply.
    ///
    /// Journals and cases are refused by that rule: records and case state
    /// exist to carry the caller's data. An **audit report** passes it —
    /// identifiers, checkpoints, digests and this runtime's own findings — and
    /// is still not here, which is a different sentence. A model reads a
    /// resource to do its work, and *did this history check out* is an
    /// operator's question asked of `audit` on a store; serving it would buy
    /// reach and no capability, over an artifact that grows with the plane.
    fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourcesResult, McpError>> + Send + '_ {
        let asked = self
            .asker(&context)
            .and_then(|asker| self.gate(&asker, action::RESOURCE_READ, "catalogue"));
        let mut seen = std::collections::BTreeSet::new();
        std::future::ready(asked.map(|()| {
            ListResourcesResult {
                resources: self
                    .served
                    .iter()
                    .filter(|s| seen.insert(s.agent.clone()))
                    .map(|s| {
                        let resource = Resource::new(manifest_uri(&s.agent), s.agent.clone())
                            .with_mime_type("application/json");
                        match &s.description {
                            Some(role) => resource.with_description(role.clone()),
                            None => resource,
                        }
                    })
                    .collect(),
                ttl_ms: Some(CACHE_TTL_MS),
                cache_scope: Some(CACHE_SCOPE),
                ..ListResourcesResult::default()
            }
        }))
    }

    fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ReadResourceResponse, McpError>> + Send + '_ {
        if let Err(refused) = self
            .asker(&context)
            .and_then(|asker| self.gate(&asker, action::RESOURCE_READ, &request.uri))
        {
            return std::future::ready(Err(refused));
        }
        std::future::ready(
            self.served
                .iter()
                .find(|s| manifest_uri(&s.agent) == request.uri)
                .map_or_else(
                    || {
                        Err(McpError::invalid_params(
                            format!("no resource at '{}'", request.uri),
                            None,
                        ))
                    },
                    |s| {
                        let mut contents =
                            ResourceContents::text(s.document.clone(), request.uri.clone())
                                .with_mime_type("application/json");
                        // The digest travels with the document, so a reader can
                        // say *which* declaration they were shown rather than
                        // only what it said.
                        if let Some(digest) = &s.digest {
                            let mut meta = rmcp::model::MetaObject::new();
                            meta.insert("digest".to_owned(), serde_json::json!(digest));
                            contents = contents.with_meta(meta);
                        }
                        let mut result = ReadResourceResult::new(vec![contents]);
                        result.ttl_ms = Some(CACHE_TTL_MS);
                        result.cache_scope = Some(CACHE_SCOPE);
                        Ok(result.into())
                    },
                ),
        )
    }

    /// **`tasks/get` answers by reading the run.**
    ///
    /// There is no table of tasks. The id a caller holds is the run id, so the
    /// answer comes from the journal — which means it survives a restart,
    /// reads the same from any instance sharing the store, and cannot drift
    /// from what the run actually did. A task table beside the journal would be
    /// a second account of one run, and the first one to go stale would be the
    /// one nobody checks against the records.
    async fn get_task(
        &self,
        request: GetTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, McpError> {
        let asker = self.asker(&context)?;
        let (run, records) = self.our_run(&asker, &request.task_id).await?;
        self.gate(&asker, action::TASK_READ, &request.task_id)?;

        // A run with records and no conclusion is still working. `None` here is
        // *in flight*, not *unknown*: the records exist, so the run does.
        let status = crate::runtime::observed_status(&records);
        let payload = match &status {
            Some(RunStatus::Cancelled { .. }) => TaskPayload::Cancelled,
            // A pause is not a conclusion. The run is parked on a timer, an
            // event, somebody's decision or a withdrawn authority, and
            // *working* is what that is to a caller polling it.
            Some(RunStatus::Suspended(_) | RunStatus::Withheld { .. }) | None => {
                TaskPayload::Working
            }
            // The call's own result, exactly as `tools/call` would have
            // answered it — for a run that did not succeed too. The extension
            // keeps `failed` for a call that ended in a JSON-RPC error, and a
            // goal not reached is an `isError` result on both doors. A success
            // is recovered by strict replay; nothing is re-run.
            Some(ended) => {
                let output = if matches!(ended, RunStatus::Succeeded) {
                    self.runtime
                        .succeeded_output(run)
                        .await
                        .map_err(|e| internal("replaying a completed task", &e))?
                } else {
                    None
                };
                let result = serde_json::to_value(finished(run, ended, output.as_ref()))
                    .map_err(|e| internal("encoding a task's result", &e))?;
                TaskPayload::Completed {
                    result: result.as_object().cloned().unwrap_or_default(),
                }
            }
        };
        let now = protocol_now();
        Ok(GetTaskResult::new(DetailedTask::new(
            Task::new(request.task_id, TaskStatus::Working, &now, &now),
            payload,
        )))
    }

    /// **`tasks/cancel` is the runtime's own cancellation**, recorded in the
    /// journal and honoured before the run's next effect. Cooperative, as the
    /// specification asks and as this runtime already works: nothing is
    /// interrupted mid-effect.
    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        let asker = self.asker(&context)?;
        let (run, records) = self.our_run(&asker, &request.task_id).await?;
        self.gate(&asker, action::TASK_CANCEL, &request.task_id)?;
        // A finished task has nothing left to cancel. The run behind it may
        // still be the operator's to unwind, over the operator API.
        if records
            .last()
            .is_some_and(crate::runtime::ends_for_its_caller)
        {
            return Err(McpError::invalid_params(
                "this task has already finished",
                None,
            ));
        }
        // An authenticated caller is named as such. Over stdio the actor is the
        // *channel*: a host is identified by the connection this runtime
        // accepted and nothing else, so a reader is not told a credential
        // named anybody.
        let operator = match &asker.caller {
            Some(caller) => crate::core::Operator::authenticated(caller.actor.clone()),
            None => crate::core::Operator::connected("mcp://client"),
        }
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        self.runtime
            .request_cancel(run, &operator, "cancelled by the calling host")
            .await
            .map(|_| ())
            .map_err(|e| match e {
                RuntimeError::Store(_) => internal("requesting a cancellation", &e),
                other => McpError::invalid_params(other.to_string(), None),
            })
    }

    fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<GetPromptResponse, McpError>> + Send + '_ {
        std::future::ready(
            self.asker(&context)
                .and_then(|asker| self.gate(&asker, action::PROMPT_READ, &request.name))
                .and_then(|()| self.prompt_for(request)),
        )
    }
}

impl McpServer {
    /// The reviewed instruction for one agent, or a refusal naming why.
    fn prompt_for(&self, request: GetPromptRequestParams) -> Result<GetPromptResponse, McpError> {
        let Some(served) = self
            .served
            .iter()
            .find(|s| s.agent == request.name && s.prompt.is_some())
        else {
            return Err(McpError::invalid_params(
                format!("no agent named '{}' serves a prompt", request.name),
                None,
            ));
        };
        if request.arguments.is_some_and(|a| !a.is_empty()) {
            return Err(McpError::invalid_params(
                "this prompt takes no arguments: it is a reviewed instruction, and a \
                 value spliced into it would be text nobody approved under a digest that \
                 covers text somebody did",
                None,
            ));
        }
        let text = served.prompt.clone().unwrap_or_default();
        let mut result = GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)]);
        result.description.clone_from(&served.description);
        Ok(result.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A waiting run is never reported as an outcome to a host that cannot
    /// hold a task**: the answer is an error naming the run, so the host
    /// neither retries a call that is underway nor reports one that has not
    /// happened.
    #[test]
    fn a_suspension_for_a_host_without_tasks_is_an_error_naming_the_run() {
        let run = RunId::generate();
        let answer = waiting_without_tasks(run);
        assert_eq!(answer.is_error, Some(true), "a waiting run read as success");
        assert!(answer.structured_content.is_none(), "{answer:?}");
        let said = serde_json::to_string(&answer.content).expect("content");
        assert!(
            said.contains(&run.to_string()) && said.contains("waiting"),
            "the answer does not name the run and that it is waiting: {said}"
        );
    }
}
