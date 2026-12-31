//! One run a person keeps talking to.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The event kind a person's next message reaches a waiting run as.
///
/// In the plane's own namespace, so no event intake can deliver one. A message
/// goes through `Runtime::say`, which checks who started the conversation.
pub const CONVERSATION_MESSAGE: &str = "agentplane.message";

/// The effect kind under which a run records each answer it gave.
pub(crate) const CONVERSATION_TURN: &str = "conversation.turn";

/// A message to a run that is a conversation.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// The authenticated sender, as the run's admission named its caller.
    pub from: String,
    /// The sender's id for this message. Sending it again is the same message.
    pub id: String,
    /// What was said: text, or JSON the model reads as it is.
    pub content: Value,
}

impl Message {
    /// A message from `from`.
    pub fn new(from: impl Into<String>, id: impl Into<String>, content: impl Into<Value>) -> Self {
        Self {
            from: from.into(),
            id: id.into(),
            content: content.into(),
        }
    }
}

/// What a person did, as the wait it answered records it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Spoken {
    pub(crate) id: String,
    /// Absent when the person ended the conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) content: Option<Value>,
}

/// The words of a message: its text, or its JSON when it is more than text.
///
/// Members named `$…` are an envelope a protocol door added, not something a
/// person said.
#[cfg(feature = "manifest")]
pub(crate) fn words(content: &Value) -> String {
    let Value::Object(members) = content else {
        return match content {
            Value::String(text) => text.clone(),
            other => json(other),
        };
    };
    let said: serde_json::Map<String, Value> = members
        .iter()
        .filter(|(name, value)| {
            !name.starts_with('$') && !matches!(value, Value::Array(items) if items.is_empty())
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    match said.get("text") {
        Some(Value::String(text)) if said.len() == 1 => text.clone(),
        _ => json(&Value::Object(said)),
    }
}

/// Canonical, so a replay in a build that keeps member order asks the model
/// the same thing.
#[cfg(feature = "manifest")]
fn json(value: &Value) -> String {
    String::from_utf8_lossy(&super::canon::value_bytes(value)).into_owned()
}

#[cfg(all(test, feature = "manifest"))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_message_reads_as_what_was_said() {
        assert_eq!(words(&json!("and tomorrow?")), "and tomorrow?");
        assert_eq!(
            words(
                &json!({"text": "and tomorrow?", "data": [], "$a2a_message": {"messageId": "m"}})
            ),
            "and tomorrow?"
        );
        assert_eq!(
            words(&json!({"text": "this one", "data": [{"id": 7}]})),
            r#"{"data":[{"id":7}],"text":"this one"}"#
        );
    }
}
