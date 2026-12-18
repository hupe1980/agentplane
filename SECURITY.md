# Security

Report vulnerabilities privately through [GitHub security advisories](https://github.com/hupe1980/agentplane/security/advisories/new). If private reporting is unavailable, contact the maintainer through the [repository owner's profile](https://github.com/hupe1980) to arrange a private channel. Keep exploit details, credentials, personal information and live journal data out of public issues.

Include the revision, enabled features, deployment boundary, smallest synthetic reproduction, expected decision and observed effect. Flag suspected disclosure or unintended writes. Development fixes target the main branch.

## Deployment boundaries

- Treat provider responses, peer data and operator reports as untrusted. Grant only the tools and destinations needed for each run. Resolve and authorize every joined object inside the backend transaction.
- Protect journal signing keys outside model and tool reach. Verify the manifest digest and key identity against an independent registry. Hashes alone cannot identify the writer.
- Stop on uncertain writes and reconcile against the backend before retrying. Redact incident evidence before sharing it.

See the [security model](https://hupe1980.github.io/agentplane/docs/security/) and [assurance guide](https://hupe1980.github.io/agentplane/docs/assurance/).
