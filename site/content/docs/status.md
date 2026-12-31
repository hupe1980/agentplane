+++
title = "Compatibility"
description = "Pin a pre-alpha deployment and keep the artifacts you need to verify older exports."
weight = 23

[extra]
search_title = "Pre-alpha status and compatibility"
group = "Operate"
+++

Pin the binary or crate version, container image digest, manifest and policy used for each deployment. Keep the matching verifier with exported evidence. Pre-alpha builds can change the journal, API and storage schemas. [Upgrade procedure](@/docs/upgrading.md#procedure)

## What to pin {#what-to-pin-and-what-will-move}

| Surface | Operator action |
|---|---|
| Binary and stores | Drain active work and export before changing builds. A new build can require a fresh SQL or redb store. |
| Operator API and manifest | Generate clients from the deployed build’s OpenAPI document. Validate each declaration with that build. |
| Effects and policies | Record the manifest and policy digests. A change to an effect’s arguments can change its replay key. |
| Interoperability | Match both ends of a connection to a supported protocol revision. [Protocol revisions](@/docs/interop.md#protocol-revisions) |

## Format freeze {#format-freeze}

The journal and export formats are pre-freeze. The release that wrote an export can verify it offline. Keep the original export, its reader, trusted verification keys and independently obtained checkpoint together with your operating records. [Format and canonical vectors](@/docs/format.md#vectors)

### Compatibility scope {#what-the-freeze-promises}

A verifier can depend on the encoding and record types of the build that wrote an export. Verify older evidence with that build before changing the store or upgrading the API client. [Reading older evidence](@/docs/upgrading.md)

## Deployment boundaries {#deliberately-not-built}

The runtime governs effects dispatched through its gate. Tool implementations are responsible for operations inside the tool. A group’s resource footprint applies within one run. External systems provide cross-run locking when required. [Effect semantics](@/docs/effects.md)

## Check a build {#how-to-check-any-of-this}

Run `just ci` on the checkout. Use `just ci-full` for the formal specifications and browser checks. The Postgres and Vault recipes exercise those backends against running services. [Assurance methods](@/docs/assurance.md)
