//! One Rust tool behind one manifest grant.
//!
//! No model, no network and no key: `execution.kind: call` hands the run's
//! input to the granted tool. The manifest says what may be called and on what
//! terms, the type says what it does, and the build refuses the two when they
//! disagree.
//!
//! Run it: `cargo run --example first_tool --features manifest`

use std::sync::Arc;

use agentplane::manifest::Manifest;
use agentplane::prelude::*;
use agentplane::runtime::Agent;
use agentplane::tools::ToolFailure;
use serde_json::{Value, json};

const MANIFEST: &str = r"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: tickets, version: '1.0.0' }
spec:
  identity: { role: Look up a support ticket. }
  capabilities: { provides: [tickets.lookup] }
  execution: { kind: call }
  input:
    schema:
      type: object
      properties: { id: { type: string } }
      required: [id]
      additionalProperties: false
  tools:
    - { ref: 'tool://tickets/read', mutates: false }
  budgets: {}
";

/// Read a ticket by id.
#[derive(Debug, serde::Deserialize, agentplane::schemars::JsonSchema)]
#[schemars(crate = "agentplane::schemars")]
struct ReadTicket {
    id: String,
}

#[async_trait]
impl Tool for ReadTicket {
    const SERVER: &'static str = "tickets";
    const NAME: &'static str = "read";

    fn mutates() -> bool {
        false
    }

    async fn call(self) -> Result<Value, ToolFailure> {
        println!("reading {}", self.id);
        Ok(json!({ "id": self.id, "title": "printer on fire" }))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Runtime::builder(Arc::new(RedbStore::open_in_memory()?))
        .agent(Agent::new(&Manifest::parse(MANIFEST)?))
        .toolbox(ToolBox::new().with::<ReadTicket>())
        .try_build()?;

    let outcome = runtime
        .start("tickets.lookup", Tainted::trusted(json!({ "id": "T-1" })))
        .run()
        .await?;
    let answer = outcome.output.as_ref().ok_or("the run gave no answer")?;
    println!("{:?}: {}", outcome.status, answer.peek());

    // The tool prints once: a strict replay reads its result from the journal.
    let replayed = runtime.replay(outcome.run_id, Mode::Strict).await?;
    assert_eq!(outcome.output, replayed.output);
    println!("replayed without calling the tool");
    Ok(())
}
