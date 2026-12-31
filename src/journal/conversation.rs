//! A conversation, read back from its run's journal.

use serde::Serialize;
use serde_json::Value;

use super::{Record, RecordKind};
use crate::core::conversation::{CONVERSATION_MESSAGE, CONVERSATION_TURN, Spoken};
use crate::core::event::AWAIT_KIND;
use crate::core::{Seq, SuspendReason, Timestamp};

/// Who said a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Speaker {
    /// The person who started the run.
    Person,
    /// The agent, after any approval its answer needed.
    Agent,
}

/// One line of a conversation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Line {
    pub by: Speaker,
    /// The sender's id for a person's message. Absent on an answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The record that holds it.
    pub seq: Seq,
    pub content: Value,
}

/// Why a conversation takes no further message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Ending {
    /// Nobody wrote within the declared idle time.
    Idle,
    /// The person ended it.
    Asked,
    /// Its declared messages, or its budget, are used up.
    Full,
    /// The run ended some other way: it failed, or was stopped.
    Stopped,
}

impl std::fmt::Display for Ending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Idle => "nobody wrote within its idle time",
            Self::Asked => "the person who started it ended it",
            Self::Full => "it is full: its declared messages or its budget are used up",
            Self::Stopped => "its run ended",
        })
    }
}

/// Whether a conversation takes a message now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Floor {
    /// The agent is working on an answer, or a person must approve one.
    Agent,
    /// The next message is awaited until this instant.
    Person { until: Timestamp },
    /// Nothing more is taken.
    Closed(Ending),
}

/// A run that is a conversation: what was said, and whose turn it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Conversation {
    pub lines: Vec<Line>,
    pub floor: Floor,
}

impl Conversation {
    /// Whether the message `id` is part of this conversation.
    #[must_use]
    pub fn heard(&self, id: &str) -> bool {
        self.lines.iter().any(|line| line.id.as_deref() == Some(id))
    }

    /// The agent's latest answer.
    #[must_use]
    pub fn answer(&self) -> Option<&Value> {
        self.lines
            .iter()
            .rev()
            .find(|line| line.by == Speaker::Agent)
            .map(|line| &line.content)
    }
}

/// Read the conversation `history` holds. `None` for a run that is not one.
///
/// An answer appears once it is recorded, which is after any approval it
/// needed: a held answer is not here.
#[must_use]
pub fn conversation(history: &[Record]) -> Option<Conversation> {
    let mut lines = Vec::new();
    let mut ending = None;
    let mut floor = Floor::Agent;
    let mut begun = false;
    let mut waits = std::collections::BTreeSet::new();
    let mut turns = std::collections::BTreeSet::new();
    for record in history {
        let line = |by, id, content: &Value| Line {
            by,
            id,
            seq: record.seq(),
            content: content.clone(),
        };
        match record.kind() {
            RecordKind::RunAdmitted {
                conversation: Some(opening),
                input,
                ..
            } => {
                begun = true;
                lines.push(line(Speaker::Person, Some(opening.clone()), input));
            }
            RecordKind::EffectStarted { descriptor, .. } => {
                let Some(key) = record.effect_key() else {
                    continue;
                };
                floor = Floor::Agent;
                if descriptor.kind == CONVERSATION_TURN {
                    turns.insert(key);
                } else if descriptor.kind == AWAIT_KIND
                    && descriptor.args.get("kind").and_then(Value::as_str)
                        == Some(CONVERSATION_MESSAGE)
                {
                    waits.insert(key);
                }
            }
            RecordKind::EffectDone { output, .. } => {
                let Some(key) = record.effect_key() else {
                    continue;
                };
                if turns.contains(&key) {
                    lines.push(line(Speaker::Agent, None, output));
                } else if waits.contains(&key) {
                    floor = Floor::Agent;
                    match serde_json::from_value::<Spoken>(output.clone()) {
                        Ok(Spoken {
                            id,
                            content: Some(content),
                        }) => lines.push(line(Speaker::Person, Some(id), &content)),
                        Ok(_) => ending = Some(Ending::Asked),
                        // The wait's timer answered it.
                        Err(_) => ending = Some(Ending::Idle),
                    }
                }
            }
            RecordKind::RunSuspended {
                reason: SuspendReason::AwaitingEvent { kind, until, .. },
            } if kind == CONVERSATION_MESSAGE => floor = Floor::Person { until: *until },
            RecordKind::RunConcluded { outcome, .. } => {
                floor = match outcome.as_str() {
                    "succeeded" => Floor::Closed(ending.unwrap_or(Ending::Full)),
                    // Its budget ran out in the middle of an answer.
                    "exhausted" => Floor::Closed(Ending::Full),
                    // Paused until its authority is restored, not over.
                    "withheld" => Floor::Agent,
                    _ => Floor::Closed(Ending::Stopped),
                };
            }
            _ => {}
        }
    }
    begun.then_some(Conversation { lines, floor })
}
