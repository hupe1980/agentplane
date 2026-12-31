//! Which of a run's changes to the outside world still stand.

use std::collections::{BTreeMap, BTreeSet};

use crate::core::{Disposition, EffectKey, GroupOutcome, Seq, Standing, StepId};
use crate::journal::{Record, RecordKind};

/// What a [`RecordKind::StepCompensated`] says when the undo succeeded.
pub(crate) const COMPENSATED: &str = "compensated";

/// One mutating forward effect, and what the record says became of it.
pub(crate) struct Touch {
    pub(crate) step: StepId,
    kind: String,
    seq: Seq,
    /// `None` while nothing says whether it reached the world.
    disposition: Option<Disposition>,
}

impl Touch {
    /// Whether the effect may have changed anything: everything except a call
    /// that provably did not happen.
    pub(crate) fn may_have_landed(&self) -> bool {
        self.disposition != Some(Disposition::DidNotHappen)
    }
}

/// Every mutating forward effect the run announced.
///
/// **The announcement alone is not evidence that anything changed.** An effect
/// classified `DidNotHappen` — a peer that refused before acting, a call that
/// never left — changed nothing. Everything else may have: an announcement with
/// no terminal record is in doubt, and each new attempt starts from doubt
/// again.
///
/// **A member of a group that settled `Aborted` is absent.** That settlement is
/// written only once every landed member was reversed.
pub(crate) fn touches(records: &[Record]) -> BTreeMap<EffectKey, Touch> {
    let mut touches: BTreeMap<EffectKey, Touch> = BTreeMap::new();
    // The mutating effects of the group each step has open. A step holds at
    // most one open group, so the step is the key.
    let mut grouped: BTreeMap<StepId, Vec<EffectKey>> = BTreeMap::new();
    for r in records {
        let Some(step) = r.body.step else { continue };
        let key = r.effect_key();
        let forward = r.body.phase.is_forward();
        match r.kind() {
            RecordKind::EffectStarted {
                mutates: true,
                descriptor,
                ..
            } if forward => {
                if let Some(key) = key {
                    touches.insert(
                        key,
                        Touch {
                            step,
                            kind: descriptor.kind.clone(),
                            seq: r.body.seq,
                            disposition: None,
                        },
                    );
                    if let Some(members) = grouped.get_mut(&step) {
                        members.push(key);
                    }
                }
            }
            RecordKind::GroupOpened { .. } if forward => {
                grouped.insert(step, Vec::new());
            }
            RecordKind::GroupSettled { outcome, .. } if forward => {
                let members = grouped.remove(&step).unwrap_or_default();
                if *outcome == GroupOutcome::Aborted {
                    for member in members {
                        touches.remove(&member);
                    }
                }
            }
            RecordKind::EffectDone { .. } => {
                if let Some(touch) = key.and_then(|k| touches.get_mut(&k)) {
                    touch.disposition = Some(Disposition::Landed);
                }
            }
            RecordKind::EffectFailed { disposition, .. }
            | RecordKind::EffectReconciled { disposition, .. } => {
                if let Some(touch) = key.and_then(|k| touches.get_mut(&k)) {
                    touch.disposition = Some(*disposition);
                }
            }
            _ => {}
        }
    }
    touches
}

/// The steps whose compensation succeeded.
pub(crate) fn undone_steps(records: &[Record]) -> BTreeSet<StepId> {
    records
        .iter()
        .filter(|r| {
            matches!(r.kind(), RecordKind::StepCompensated { outcome, .. } if outcome == COMPENSATED)
        })
        .filter_map(|r| r.body.step)
        .collect()
}

/// The changes a run made that are known to have landed and were not reversed,
/// in the order they were made.
///
/// What a run stopped with [`StopMode::Keep`](crate::core::StopMode::Keep)
/// leaves behind, and equally what a failed or exhausted run left standing.
/// Derived from the journal, so it is never a second copy of it. A change whose
/// outcome is unknown is not here: [`undecided_effects`](crate::journal::undecided_effects)
/// lists those.
#[must_use]
pub fn standing_effects(records: &[Record]) -> Vec<Standing> {
    let undone = undone_steps(records);
    let mut standing: Vec<_> = touches(records)
        .into_iter()
        .filter(|(_, t)| t.disposition == Some(Disposition::Landed) && !undone.contains(&t.step))
        .collect();
    standing.sort_by_key(|(_, t)| t.seq);
    standing
        .into_iter()
        .map(|(effect, t)| Standing {
            effect,
            step: t.step,
            kind: t.kind,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Digest, EffectDescriptor, Phase, Recovery, RunId};
    use crate::journal::RecordBody;

    fn record(seq: Seq, kind: RecordKind) -> Record {
        let step = StepId(0);
        let effect = EffectKey::derive(step, Phase::Forward, 0, 1, "ledger.post", b"");
        Record::seal(
            RecordBody {
                run: RunId::generate(),
                seq,
                epoch: 1,
                case: None,
                step: Some(step),
                phase: Phase::Forward,
                effect_key: Some(effect),
                kind,
                v: 1,
            },
            Digest::ZERO,
        )
        .unwrap()
    }

    fn announced(seq: Seq, attempt: u32) -> Record {
        record(
            seq,
            RecordKind::EffectStarted {
                descriptor: EffectDescriptor::new("ledger.post", serde_json::json!({})),
                recovery: Recovery::Retry,
                mutates: true,
                attempt,
                backoff_ms: 0,
                outbound_label: None,
                outbound_bytes: None,
                content_rules: None,
                credential: None,
            },
        )
    }

    /// An announced change counts as made until a record says it did not
    /// happen, and a new attempt puts it back in doubt.
    #[test]
    fn an_announced_change_may_have_landed() {
        let landed = |records: &[Record]| touches(records).values().all(Touch::may_have_landed);
        let refused = record(
            2,
            RecordKind::EffectFailed {
                error: "refused".into(),
                spend: crate::core::Spend::default(),
                disposition: Disposition::DidNotHappen,
                permanent: false,
                code: None,
                account: false,
                unreproducible: None,
                elapsed_ms: None,
            },
        );
        assert!(landed(&[announced(1, 1)]));
        assert!(!landed(&[announced(1, 1), refused.clone()]));
        assert!(landed(&[announced(1, 1), refused, announced(3, 2)]));
        // In doubt is not known to stand.
        assert_eq!(standing_effects(&[announced(1, 1)]), []);
    }
}
