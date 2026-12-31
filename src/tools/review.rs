//! Holding a server's tool listing to the grants an operator reviewed.
//!
//! One comparison, used at startup, by the runtime builder and by
//! `agentplane mcp check`. It answers in local references and fixed codes: a
//! listing is peer text, and none of it is copied into a result.

use serde::Serialize;

use super::{Discovered, Drift, ToolId};
use crate::manifest::{Manifest, ToolGrant};

pub use super::ReviewProblem;

/// What one pinned field of a grant was found to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FieldReview {
    /// The grant states no value, so nothing was compared. Not a pass.
    Unpinned,
    /// The server lists exactly the reviewed value.
    Verified,
    /// The server lists another value, or none.
    Mismatch,
    /// Pinned, and there was no single listed tool to compare with.
    Unknown,
}

/// One grant held to a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantReview {
    /// The grant, as `tool://server/name`.
    #[serde(rename = "ref")]
    pub reference: String,
    /// The manifest that grants it, by `metadata.name`.
    pub agent: String,
    pub verdict: ReviewVerdict,
    pub authority: FieldReview,
    pub description: FieldReview,
    pub arguments: FieldReview,
    pub problems: Vec<ReviewProblem>,
}

/// The answer for a grant, or for a whole server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewVerdict {
    /// Everything pinned is what was reviewed.
    Match,
    /// A complete listing disagrees with the review.
    Mismatch,
    /// There was no complete listing to compare with.
    Incomplete,
}

impl ReviewVerdict {
    fn of(problems: &[ReviewProblem]) -> Self {
        if problems.iter().any(|p| p.is_incomplete()) {
            Self::Incomplete
        } else if problems.is_empty() {
            Self::Match
        } else {
            Self::Mismatch
        }
    }
}

impl GrantReview {
    /// Hold `grant` to the server's listing, or to why there is none.
    #[must_use]
    pub fn of(
        agent: &str,
        grant: &ToolGrant,
        listing: Result<&[Discovered], ReviewProblem>,
    ) -> Self {
        let found = listing.and_then(|tools| {
            let id = ToolId::parse(&grant.reference);
            let mut matches = tools.iter().filter(|tool| Some(&tool.id) == id.as_ref());
            match (matches.next(), matches.next()) {
                (None, _) => Err(ReviewProblem::ToolMissing),
                (Some(_), Some(_)) => Err(ReviewProblem::DuplicateTool),
                (Some(tool), None) => Ok(tool),
            }
        });
        let drift = found.map(|tool| tool.drift(grant));
        let field = |pinned: bool, moved: Drift| match &drift {
            _ if !pinned => FieldReview::Unpinned,
            Err(_) => FieldReview::Unknown,
            Ok(drift) if drift.contains(&moved) => FieldReview::Mismatch,
            Ok(_) => FieldReview::Verified,
        };
        let problems = match &drift {
            Err(problem) => vec![*problem],
            Ok(drift) => drift
                .iter()
                .map(|moved| match moved {
                    Drift::Authority if found.is_ok_and(|t| t.authority_level.is_none()) => {
                        ReviewProblem::AuthorityMissing
                    }
                    Drift::Authority => ReviewProblem::AuthorityMismatch,
                    Drift::Description => ReviewProblem::DescriptionMismatch,
                    Drift::Arguments => ReviewProblem::ArgumentsMismatch,
                })
                .collect(),
        };
        Self {
            reference: grant.reference.clone(),
            agent: agent.to_owned(),
            verdict: ReviewVerdict::of(&problems),
            authority: field(grant.reviewed_authority.is_some(), Drift::Authority),
            description: field(grant.description.is_some(), Drift::Description),
            arguments: field(grant.arguments.is_some(), Drift::Arguments),
            problems,
        }
    }

    /// Why a pinned `reviewed_authority` is not verified, if it is not.
    ///
    /// This is what refuses to wire a server. A moved description or schema is
    /// reported and does not: the reviewed text is what the model is given.
    #[must_use]
    pub fn unverified_authority(&self) -> Option<ReviewProblem> {
        match self.authority {
            FieldReview::Unpinned | FieldReview::Verified => None,
            FieldReview::Unknown => self.problems.first().copied(),
            FieldReview::Mismatch => self.problems.iter().copied().find(|p| {
                matches!(
                    p,
                    ReviewProblem::AuthorityMissing | ReviewProblem::AuthorityMismatch
                )
            }),
        }
    }
}

/// Every grant on one server held to its listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServerReview {
    /// The shape of this document.
    pub version: u32,
    /// The local name the server is wired under.
    pub server: String,
    pub verdict: ReviewVerdict,
    /// What is wrong with the listing as a whole.
    pub problems: Vec<ReviewProblem>,
    /// How many tools the server listed, when the listing is complete.
    pub listed: Option<usize>,
    /// How many of those no grant names. A count, because the names are the
    /// server's.
    pub ungranted: Option<usize>,
    /// Sorted by reference, then agent.
    pub grants: Vec<GrantReview>,
}

impl ServerReview {
    /// Hold every grant the manifests make on `server` to its listing, or to
    /// why there is none.
    #[must_use]
    pub fn of(
        server: &str,
        manifests: &[Manifest],
        listing: Result<&[Discovered], ReviewProblem>,
    ) -> Self {
        let mut grants: Vec<GrantReview> = manifests
            .iter()
            .flat_map(|m| m.spec.tools.iter().map(move |g| (m, g)))
            .filter(|(_, g)| ToolId::parse(&g.reference).is_some_and(|id| id.server == server))
            .map(|(m, g)| GrantReview::of(&m.metadata.name, g, listing))
            .collect();
        grants.sort_by(|a, b| (&a.reference, &a.agent).cmp(&(&b.reference, &b.agent)));

        let mut problems = Vec::new();
        let mut ungranted = None;
        match listing {
            Err(problem) => problems.push(problem),
            Ok(tools) => {
                let names: std::collections::BTreeSet<String> =
                    tools.iter().map(|tool| tool.id.reference()).collect();
                if names.len() != tools.len() {
                    problems.push(ReviewProblem::DuplicateTool);
                }
                ungranted = Some(
                    names
                        .iter()
                        .filter(|name| !grants.iter().any(|g| &g.reference == *name))
                        .count(),
                );
            }
        }
        let verdict = grants
            .iter()
            .map(|g| g.verdict)
            .fold(ReviewVerdict::of(&problems), Ord::max);
        Self {
            version: 1,
            server: server.to_owned(),
            verdict,
            problems,
            listed: listing.ok().map(<[Discovered]>::len),
            ungranted,
            grants,
        }
    }
}
