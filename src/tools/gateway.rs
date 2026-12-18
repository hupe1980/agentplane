//! Backend checks and a local operator inbox for granted tool calls.
use super::{Destination, ToolClient, ToolError, ToolId};
use crate::core::{EffectKey, Provenance, RunId};
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// The trusted snapshot handed to the backend. Construct this from the
/// authenticated grant and approval, never from model-supplied arguments.
#[derive(Clone, Copy, Debug)]
pub struct HandOff<'a> {
    pub owner: &'a str,
    pub object: &'a str,
    pub revision: &'a str,
}

impl HandOff<'_> {
    /// Check the root and every joined owner while holding the backend lock.
    /// The revision must cover the entire read set. Keep the lock until the
    /// operation completes, or use an equivalent conditional update.
    ///
    /// # Errors
    /// Missing or mismatched scope refuses access. A changed snapshot stops
    /// the model loop and requires a fresh hand-off.
    pub fn execute<T>(
        &self,
        tool: &ToolId,
        arguments: &Value,
        current: HandOff<'_>,
        joined_owners: &[&str],
        apply: impl FnOnce(&Value) -> T,
    ) -> Result<T, ToolError> {
        if self.owner.is_empty()
            || self.object.is_empty()
            || self.object != current.object
            || self.owner != current.owner
            || joined_owners.iter().any(|owner| *owner != self.owner)
        {
            return Err(ToolError::Refused {
                tool: tool.clone(),
                detail: "resolved object outside the grant".into(),
            });
        }
        if self.revision.is_empty() || self.revision != current.revision {
            return Err(ToolError::Changed { tool: tool.clone() });
        }
        Ok(apply(arguments))
    }
}

/// A report is untrusted data. A consumer must never execute its contents.
#[derive(Debug)]
pub struct OperatorReport {
    pub run: RunId,
    pub dispatch: EffectKey,
    pub message: String,
}

/// Route the server named `operator` here and grant only
/// `tool://operator/report_to_operator`. Success means queued locally, not read.
#[derive(Debug)]
pub struct OperatorInbox(mpsc::Sender<OperatorReport>);

impl OperatorInbox {
    /// Create a bounded, process-local queue.
    ///
    /// # Panics
    /// Panics for zero capacity or a capacity above Tokio's semaphore limit.
    #[must_use]
    pub fn new(capacity: usize) -> (Self, mpsc::Receiver<OperatorReport>) {
        let (tx, rx) = mpsc::channel(capacity);
        (Self(tx), rx)
    }
    #[must_use]
    pub fn id() -> ToolId {
        ToolId::new("operator", "report_to_operator")
    }
}

#[async_trait]
impl ToolClient for OperatorInbox {
    async fn call(
        &self,
        tool: &ToolId,
        args: &Value,
        provenance: Option<&Provenance>,
    ) -> Result<Value, ToolError> {
        let refuse = |detail: &str| ToolError::Refused {
            tool: tool.clone(),
            detail: detail.into(),
        };
        if *tool != Self::id() {
            return Err(refuse("unknown operator tool"));
        }
        let p = provenance.ok_or_else(|| refuse("missing run identity"))?;
        let message = args
            .as_object()
            .filter(|o| o.len() == 1)
            .and_then(|o| o.get("message"))
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 4096 && !s.trim().is_empty())
            .ok_or_else(|| refuse("expected one nonempty message of at most 4096 bytes"))?;
        self.0
            .try_send(OperatorReport {
                run: p.run,
                dispatch: p.dedupe_key(),
                message: message.to_owned(),
            })
            .map_err(|_| refuse("operator inbox unavailable"))?;
        Ok(json!({"queued":true}))
    }
    fn destination(&self, _: &ToolId) -> Destination {
        Destination::Local
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::parse_arguments;
    const LOCATION: HandOff<'static> = HandOff {
        owner: "supplier",
        object: "market-location",
        revision: "7",
    };

    #[test]
    fn foreign_customer_join_is_refused_before_read() {
        let mut read = false;
        let result = LOCATION.execute(
            &ToolId::new("records", "read"),
            &json!({}),
            LOCATION,
            &["other supplier"],
            |_| read = true,
        );
        assert!(matches!(result, Err(ToolError::Refused { .. })));
        assert!(!read);
    }
    #[test]
    fn changed_after_handoff_stops_before_write() {
        let mut written = false;
        let result = LOCATION.execute(
            &ToolId::new("records", "write"),
            &json!({}),
            HandOff {
                revision: "8",
                ..LOCATION
            },
            &[],
            |_| written = true,
        );
        assert!(matches!(result, Err(ToolError::Changed { .. })));
        assert!(!written);
    }
    #[test]
    fn guard_and_executor_share_the_same_decoded_value() {
        let mut executions = 0;
        for raw in [
            r#"{"id":1}"#,
            r#"{"id":1,"id":2}"#,
            r#"{"items":[{"x":0,"\u0078":1}]}"#,
        ] {
            if let Ok(args) = parse_arguments(raw.as_bytes()) {
                LOCATION
                    .execute(
                        &ToolId::new("records", "read"),
                        &args,
                        LOCATION,
                        &["supplier"],
                        |actual| {
                            assert!(std::ptr::eq(actual, &raw const args));
                            assert_eq!(actual["id"], 1);
                            executions += 1;
                        },
                    )
                    .unwrap();
            }
        }
        assert_eq!(executions, 1);
    }
    #[tokio::test]
    async fn operator_receives_a_bounded_report() {
        let (client, mut rx) = OperatorInbox::new(1);
        let id = OperatorInbox::id();
        let p = Provenance::new(
            RunId::generate(),
            EffectKey::from_hex(&"01".repeat(32)).unwrap(),
            "agent",
        );
        let args = json!({"message":"review needed"});
        assert!(client.call(&id, &args, None).await.is_err());
        assert_eq!(
            client.call(&id, &args, Some(&p)).await.unwrap()["queued"],
            true
        );
        assert!(client.call(&id, &args, Some(&p)).await.is_err());
        let report = rx.try_recv().unwrap();
        assert_eq!(report.dispatch, p.dedupe_key());
        assert_eq!(report.message, "review needed");
        assert!(rx.try_recv().is_err());
    }
}
