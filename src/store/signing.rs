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
    Agents(Arc<BTreeMap<Digest, Key>>),
}

impl Signing {
    pub(super) fn agents(keys: BTreeMap<Digest, Key>) -> Result<Self, StoreError> {
        let mut ids = BTreeSet::new();
        if keys.is_empty()
            || keys.values().any(|k| {
                let id = k.key_id();
                id.trim().is_empty() || !ids.insert(id)
            })
        {
            return Err(StoreError::Backend(
                "provide a distinct signing key ID for each manifest digest".into(),
            ));
        }
        Ok(Self::Agents(Arc::new(keys)))
    }

    pub(super) fn needs_admission(&self, seq: u64) -> bool {
        seq != 0 && matches!(self, Self::Agents(_))
    }

    pub(super) fn select(&self, body: &RecordBody) -> Result<Option<Key>, StoreError> {
        match self {
            Self::Unsigned => Ok(None),
            Self::Plane(key) => Ok(Some(key.clone())),
            Self::Agents(keys) => {
                if let RecordKind::RunAdmitted {
                    governed_by: Some(agent),
                    ..
                } = &body.kind
                    && body.seq == 1
                    && let Some(key) = keys.get(&agent.digest)
                {
                    return Ok(Some(key.clone()));
                }
                Err(StoreError::Corrupt {
                    seq: body.seq,
                    detail: "agent signing requires admission with a registered manifest digest"
                        .into(),
                })
            }
        }
    }
}
