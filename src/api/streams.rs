//! What every listener that streams a run shares: how many streams one caller
//! holds open, and how a stream learns that its run moved.

use std::sync::Arc;
use std::time::Duration;

/// How often a stream looks for new records when no append woke it.
///
/// Short enough that a missed wake-up feels live, long enough that a hundred
/// subscribers are not a hundred reads per millisecond.
const POLL: Duration = Duration::from_millis(200);

/// Open streams one caller may hold, unless the server says otherwise.
pub(super) const STREAMS_PER_CALLER: usize = 8;

/// How many streams each caller holds open on this server.
#[derive(Debug, Clone)]
pub(super) struct StreamSlots {
    limit: usize,
    open: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
}

impl StreamSlots {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            open: Arc::default(),
        }
    }

    /// One more stream for `actor`, or `None` at its ceiling.
    pub(super) fn claim(&self, actor: &str) -> Option<StreamSlot> {
        let mut open = crate::core::poison::recover(&self.open);
        let held = open.entry(actor.to_owned()).or_default();
        if *held >= self.limit {
            return None;
        }
        *held += 1;
        Some(StreamSlot {
            open: Arc::clone(&self.open),
            actor: actor.to_owned(),
        })
    }
}

/// One open stream, given back when the stream is dropped — whether it ended
/// or its client went away.
#[derive(Debug)]
pub(super) struct StreamSlot {
    open: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
    actor: String,
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        let mut open = crate::core::poison::recover(&self.open);
        if let Some(held) = open.get_mut(&self.actor) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                open.remove(&self.actor);
            }
        }
    }
}

/// Wait for the next append, or for the poll if the hint never comes: the poll
/// is what keeps a missed wake-up a delay and not a stall.
pub(super) async fn next_append(follower: &mut Option<crate::journal::AppendWatch>) {
    match follower.as_mut() {
        Some(watch) => {
            if let Ok(None) = tokio::time::timeout(POLL, watch.changed()).await {
                *follower = None;
            }
        }
        None => tokio::time::sleep(POLL).await,
    }
}
