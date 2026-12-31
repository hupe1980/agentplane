//! Run a skill and check that strict replay returns the same greeting and
//! timestamp. The journal stores the time read through `StepCtx::now`.
//!
//! Run with `cargo run --example hello_skill`.

use std::sync::Arc;

use agentplane::prelude::*;
use serde_json::{Value, json};

#[derive(Debug)]
struct Greet;

#[async_trait]
impl Skill for Greet {
    // The skill name is the default capability.
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("greet")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        // Mapping the input preserves its label.
        let at = cx.now().await?;
        Ok(Outcome::done(
            input.map(|v| json!({ "greeted": v, "at": at.to_string() })),
        ))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store: Arc<dyn JournalStore> = Arc::new(RedbStore::open_in_memory()?);
    let runtime = Runtime::builder(Arc::clone(&store)).skill(Greet).build();

    let outcome = runtime
        .start("greet", Tainted::trusted(json!({ "name": "world" })))
        .run()
        .await?;

    // Strict replay reuses the recorded time.
    let replayed = runtime.replay(outcome.run_id, Mode::Strict).await?;
    assert_eq!(outcome.output, replayed.output, "replay reproduced the run");

    // A failed run returns a typed error with its ID and status.
    let answer = outcome.success()?;
    println!("live:    {}", answer.peek());
    println!("replay:  {}", replayed.success()?.peek());

    println!("\nSame answer, and the second time nothing happened.");
    Ok(())
}
