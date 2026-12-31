use crate::core::{Digest, Signer, StoreError};
use crate::journal::{RecordBody, RecordKind};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

type Key = Arc<dyn Signer>;

#[derive(Debug, Clone, Default)]
pub(super) enum Signing {
    #[default]
    Unsigned,
    Plane(Key),
    /// Each agent's own key for its runs, and the plane's for the records no
    /// agent writes.
    Agents {
        plane: Key,
        agents: Arc<BTreeMap<Digest, Key>>,
    },
}

impl Signing {
    pub(super) fn agents(plane: Key, agents: BTreeMap<Digest, Key>) -> Result<Self, StoreError> {
        let mut ids = BTreeSet::new();
        if agents.is_empty()
            || std::iter::once(&plane).chain(agents.values()).any(|k| {
                let id = k.key_id();
                id.trim().is_empty() || !ids.insert(id)
            })
        {
            return Err(StoreError::Backend(
                "provide a signing key for each manifest digest, and a key ID the plane and \
                 every agent hold alone"
                    .into(),
            ));
        }
        Ok(Self::Agents {
            plane,
            agents: Arc::new(agents),
        })
    }

    pub(super) const fn needs_admission(&self, seq: u64) -> bool {
        seq != 0 && matches!(self, Self::Agents { .. })
    }

    /// The key for a run, chosen by its first record.
    pub(super) fn select(&self, first: &RecordBody) -> Result<Option<Key>, StoreError> {
        match self {
            Self::Unsigned => Ok(None),
            Self::Plane(key) => Ok(Some(key.clone())),
            Self::Agents { plane, agents } => match &first.kind {
                RecordKind::RunAdmitted { governed_by, .. } => governed_by
                    .as_ref()
                    .and_then(|agent| agents.get(&agent.digest))
                    .cloned()
                    .map(Some)
                    .ok_or_else(|| StoreError::Corrupt {
                        seq: first.seq,
                        detail: "agent signing admits only a run under a registered manifest \
                                 digest"
                            .into(),
                    }),
                // A sweep, a lifted halt, a released hold, an assessment: the
                // plane's own act, in a run of its own.
                _ => Ok(Some(plane.clone())),
            },
        }
    }
}
