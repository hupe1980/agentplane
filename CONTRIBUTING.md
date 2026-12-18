# 🤝 Contributing

Thanks for looking. This project has an unusual amount of machinery aimed at one
question — *can this guarantee actually fail a test?* — so the useful thing to
know before changing anything is how that machinery works and what it will ask of
you.

---

## ⚡ The loop

```sh
just              # every recipe, with what it costs
just anchors      # milliseconds — run this constantly
just ci           # what CI runs, in one pass
just ci-full      # release checks including TLA+ and browser tests
```

`just ci` runs the same commands CI runs, through the same recipes, so a check
cannot drift between your machine and the pipeline. When they differ, the
pipeline is right and you find out late; the justfile exists so they cannot, and
a guard in `tests/guards/docs.rs` holds every recipe the workflows invoke to
either `just ci` or a named exemption.

Run `just python-bindings 3.10` to build the Python wheel and source distribution, install each outside the checkout, and check its public types. Qualified artifacts are written to `target/python-bindings-dist/` and are downloadable from each successful Python CI job. To choose another directory, run `python3 tools/python-bindings.py --python 3.10 --out-dir PATH`. Use `just python-bindings-audit` to scan the binding’s dependency lock.

For feature work, use Spec Kit with the Codex integration and ThreatSpec. The commands below use Specify CLI 1.4.8. On a fresh checkout, initialize the project and install the extension.

```sh
specify init --here --integration codex
specify extension add threatspec --from https://github.com/hupe1980/spec-kit-threatspec/archive/refs/tags/v0.5.0.zip
```

On an initialized checkout, use `specify integration install codex` and `specify integration use codex` to activate Codex. The local planning artifacts are gitignored. Run Spec Kit Analyze after generating tasks and ThreatSpec convergence against the implementation. [Spec Kit](https://github.com/github/spec-kit) · [ThreatSpec](https://github.com/hupe1980/spec-kit-threatspec)

**Additional checks.** CI verifies TLA+ models separately. `just test-postgres` needs a PostgreSQL container and runs
as its own CI job, so the local gate does not depend on Docker. `just test-vault`
needs a Vault container and is not run by CI at all. Run `test-postgres` before
touching a store backend and `test-vault` before touching the key ring. The full
exemption list, each with its reason, is `OWN_JOB` in `tests/guards/docs.rs`.

**What to run when:**

| | cost | when |
|---|---|---|
| `just anchors` | milliseconds | constantly — after any refactor |
| `just test` | seconds | while working |
| `just audit` | seconds | before pushing; part of `just ci` |
| `just ci` | ~5 minutes | before pushing |
| `just mutants` | hours | optional, for testing changes to guarantees |
| `just specs` | ~2 minutes | after changing anything [`tla/README.md`](tla/README.md) names a spec for |
| `just test-live` | seconds, and real money | after touching a model driver or a schema this crate sends |

`just audit` needs `cargo-audit` (`cargo install cargo-audit`, or
`brew install cargo-audit`). Run it on the candidate lockfile. Inspect a finding with
`cargo tree --locked --all-features -i <crate>` and verify the updated graph with
`just ci` and the MSRV job. Tag builds repeat the warning-denying audit, then
confirm every locked registry version, checksum and yank status against the public
index. Missing index data or a changed tag lockfile stops publication. Retry
a source outage against the same commit once the source is available.

`just site-check` needs [zola](https://www.getzola.org) (`brew install zola`),
pinned in CI to the version the docs site deploys with — a heading's generated
id is that version's slugification rule, so two versions would be two rules. It
runs `zola check`, which refuses a broken internal link or anchor and also
checks external links — so it needs network access, and an unreachable
external site fails it.

**Optional mutation tests.** Run `just mutants` for Rust or `just model-mutants` for TLA+.
Use `MUTANTS_SHARD=1/14 just mutants` for one slice. To run both suites on GitHub,
choose **Actions → Mutation tests → Run workflow**. Routine CI checks the mutation
anchors and named tests without running the sweep.

## 🧪 What a change is expected to come with

**A test that could fail without it.** Not a test that passes — one that would
*fail* if the change were reverted. If you cannot construct that, the change may
not be doing what you think.

**A mutation, if you added a guarantee.** `tools/mutants.py` holds a table: each
row breaks one guarantee on purpose and names the **one** test that must fail.
Add a row when you add a rule that could silently stop holding.

```python
"YourGuaranteeIsGone": (
    "src/where/it/lives.rs",
    "the_test_that_must_fail",
    "what breaking it would do, in the failure's own terms",
    "the exact code that enforces it",     # must appear exactly once
    "the code with the guarantee removed",  # must still compile
),
```

Then check it actually bites:

```sh
python3 tools/mutants.py YourGuaranteeIsGone --apply
cargo test --all-features --test <target> the_test_that_must_fail   # must FAIL
python3 tools/mutants.py YourGuaranteeIsGone --revert
```

Two outcomes are errors rather than skips, and both mean the row is testing
nothing: an anchor that no longer matches, and a mutation that does not compile.
The mutation has to *remove the guarantee*, not break the file.

**After changing a function signature, check what it broke.** `just anchors`
reads only the *find* half, so it cannot see a **replacement** that stopped
compiling — and the replacement is the half that calls into the code. Add a
parameter and every mutation whose replacement calls that function becomes an
error: reported by a sweep as *not pinned*, which reads identically to a
guarantee that genuinely lost its test, and invisible until the hour-long CI job.

```sh
python3 tools/mutants.py --affected          # against the working tree
python3 tools/mutants.py --affected HEAD~1   # or since a commit
```

It lists rather than judges — a parameter count parsed out of Rust by regex
would be a check that answers wrongly — so `--verify` what it names. It reads
signature *spans*, not `fn` lines, so a parameter on a line of its own is seen.

`just anchors` checks that each mutation matches its source exactly once. It exits 2 during an active sweep. Use `--verify` to run a mutation’s named test.

**Examples and docs.** Run `just doc-examples` after changing the getting-started guide. It compiles and runs the example in a fresh crate. Update the relevant page in `site/content/docs/` when behavior changes.

**Changelog.** Add user-visible changes under the candidate version in `CHANGELOG.md`. For a breaking change, state what users need to do.

## Dependency review

Run `just audit` and `python3 tools/release/audit.py --deny` to apply the same reviewed lockfile policy as CI. A changed digest or version expires the exception. Plain `cargo deny check advisories` shows the unfiltered result. Generate the release inventory with `python3 tools/release/inventory.py`. It includes all packages in the root lockfile, including development, optional and build dependencies. It excludes Python and OS dependencies. CLI binary metadata describes the compiled graph.

## 📦 Releases

Tag a commit with `v<version>` after `just ci-full` passes. The release workflow publishes the crate, CLI archives, Homebrew formula, signed images and Python distributions. Both registries trust `hupe1980/agentplane` and `release.yml`. The crate uses the tag-restricted `crates-io` environment and Python uses `pypi`.

### Recover a Python upload

If a PyPI upload stops partway through, rerun **prepare-pypi** in the original Release run. With the GitHub CLI, use its numeric job ID.

```sh
gh run view "$RUN_ID" --json jobs --jq '.jobs[] | select(.name == "prepare-pypi") | .databaseId'
gh run rerun --job "$PREPARE_JOB_ID"
```

Preparation checks the tag and compares the original four wheels and source archive with PyPI by filename and SHA-256. It stages the missing files. If all five match, the upload job is skipped. **verify-pypi** checks the resulting release. A yanked file, a different digest or an unexpected file blocks the handoff. If the original workflow artifacts have expired, use a new version for a new build.

## 🚫 Things that will be pushed back on

**Reading the clock, RNG, or generating an id directly.** These are denied
crate-wide by `clippy.toml`. The runtime has three legitimate escapes, each
carrying an explicit `#[allow]` and a comment naming what captures the value,
and a guard counts them. A fourth needs to argue for itself — including for instrumentation, which
is the most plausible-sounding reason to want one and would make a replayed run
re-measure calls it never made.

**A new `Trust::Trusted` effect.** A trusted effect opts out of the taint gate,
the egress ceiling *and* the replan refusal at once, silently. There is a guard
that counts them and fails the build when the count changes.

**An assertion that accepts two outcomes.** `assert!(matches!(x, A(_)) || x.is_b())`
passes while either half hides a bug. `||` between "right" and
"also acceptable", `all()` over a possibly-empty slice, and `is_ok()` without
checking the value are three ways to write a test that cannot fail.

**Silent anything.** No silent truncation, plan repair, replay divergence, budget
degradation, compensation failure, or unmatched inbound event. Each is a loud,
typed, journaled event someone can be paged on. If your change makes something
fail quietly, it will be asked to fail loudly instead.

## 🖼️ The site

`just site` builds it; `just site-serve` runs it with reload. Two things are
generated rather than committed by hand:

- `site/static/og.png` — the social card, rasterised from `site/assets/og.svg`
  by `just og`. The SVG is the source, so the card is reviewable in a diff
  rather than an opaque binary.

  The PNG is **committed** rather than built in CI, because the pipeline has no
  rasteriser and a social card is not worth adding one for. That does make it a
  second copy: **edit the SVG and it is stale until you run `just og`.** Nothing
  checks this, so it is on you.
- `site/public/` — the build output.

Diagrams are **hand-authored inline SVG**, not a diagram-as-code toolchain.
A few diagrams do not justify a Node build step, and inline SVG inherits the
page's colours through `currentColor`, so it themes for free and costs nothing
at runtime. Every one needs `<title>` and `<desc>` — a diagram a screen reader
cannot read is decoration.

`just site` runs `zola check`, which fails on a broken internal link *or
anchor* — the check the prose most often gets wrong.

## 🧭 Finding your way

| | |
|---|---|
| 🧠 | [Concepts](site/content/docs/concepts.md) — read this first |
| 🏗️ | [Architecture](site/content/docs/architecture.md) — how each mechanism works |
| 🔐 | [Security model](site/content/docs/security.md) — the trust boundary and its limits |
| 📋 | [Status](site/content/docs/status.md) — what will move, and what is deliberately not built |

The module layout, and the one discipline that matters (`core/` has zero I/O
dependencies, enforced by a test), is in
[architecture](site/content/docs/architecture.md#module-layout).

## 🐛 Reporting something

**A bug in a guarantee** is the most valuable thing you can report — that a
mechanism does not do what the docs say. Include what you expected, from which
document, and what happened. If a mutation survives that shouldn't, say which.

**Report security issues privately** using [SECURITY.md](SECURITY.md). The threat model, including
what is deliberately *not* covered, is in [security](site/content/docs/security.md#what-is-not-covered)
— please check there first, since several gaps are known and recorded rather than
undiscovered.

## 📄 License

By contributing you agree that your work is licensed under MIT OR Apache-2.0, the
same terms as the project.
