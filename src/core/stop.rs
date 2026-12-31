//! What a stopped run does with the work it finished.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Whether stopping a run takes its finished work back.
///
/// Chosen by the person who stops the run and recorded with their name. An
/// effect whose outcome is unknown is neither undone nor kept: the run is
/// quarantined under both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StopMode {
    /// Compensate what the run did, newest first.
    #[default]
    Undo,
    /// End the run where it stands: nothing more is sent, nothing is reversed.
    Keep,
}

impl StopMode {
    /// Every mode.
    pub const ALL: [Self; 2] = [Self::Undo, Self::Keep];

    /// The spelling every store and every record writes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Undo => "undo",
            Self::Keep => "keep",
        }
    }

    /// The inverse of [`as_str`](Self::as_str).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|m| m.as_str() == s)
    }
}

impl std::fmt::Display for StopMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
