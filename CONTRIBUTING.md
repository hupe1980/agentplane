# Contributing to agentplane

Start with the [architecture guide](https://hupe1980.github.io/agentplane/docs/architecture/) for the module layout and the [security model](https://hupe1980.github.io/agentplane/docs/security/) for trust boundaries. Include a regression test for behavior changes and update the corresponding guide.

## Local checks

Install Rust, Python 3, [just](https://just.systems/) and [Zola](https://www.getzola.org/). Run `just` for the full recipe list. The local CI recipe and GitHub Actions share the same commands. Jobs that require separate infrastructure are listed in `tests/guards/docs.rs`.

| Command | When to run it |
|---|---|
| `just anchors` | After a refactor, to check that each mutation still matches its source |
| `just test` | During development, to run the all-features test suite |
| `just site` | After changing the site, examples or navigation |
| `just ci` | Before pushing, to run the main CI checks |
| `just ci-full` | Before release, to include TLA+, browser and AG-UI checks |
| `just specs` | After changing a protocol in the [model index](tla/README.md) |
| `just test-postgres` or `just test-vault` | After changing the corresponding backend, with Docker running |
| `just test-live` | To exercise live model providers with credentials. These calls may incur charges. |

Run `just python-bindings 3.10` to build the Python wheel and source distribution, install each outside the checkout, and check its public types. Qualified artifacts are written to `target/python-bindings-dist/` and are downloadable from each successful Python CI job. To choose another directory, run `python3 tools/python-bindings.py --python 3.10 --out-dir PATH`. Use `just python-bindings-audit` to scan the binding’s dependency lock.

For feature work, use Spec Kit with the Codex integration and ThreatSpec. The commands below use Specify CLI 1.4.8. On a fresh checkout, initialize the project and install the extension.

```sh
specify init --here --integration codex
specify extension add threatspec --from https://github.com/hupe1980/spec-kit-threatspec/archive/refs/tags/v0.5.0.zip
```

On an initialized checkout, use `specify integration install codex` and `specify integration use codex` to activate Codex. The local planning artifacts are gitignored. Run Spec Kit Analyze after generating tasks and ThreatSpec convergence against the implementation. [Spec Kit](https://github.com/github/spec-kit) · [ThreatSpec](https://github.com/hupe1980/spec-kit-threatspec)

`just audit` needs `cargo-audit` (`cargo install cargo-audit`, or
`brew install cargo-audit`). Run it on the candidate lockfile. Inspect a finding with
`cargo tree --locked --all-features -i <crate>` and verify the updated graph with
`just ci` and the MSRV job. Tag builds repeat the warning-denying audit, then
confirm every locked registry version, checksum and yank status against the public
index. Missing index data or a changed tag lockfile stops publication. Retry
a source outage against the same commit once the source is available.

**Optional mutation tests.** Run `just mutants` for Rust or `just model-mutants` for TLA+.
Use `MUTANTS_SHARD=1/14 just mutants` for one slice. To run both suites on GitHub,
choose **Actions → Mutation tests → Run workflow**. Routine CI checks the mutation
anchors and named tests without running the sweep.

## Regression tests and mutations

A regression test should fail when the change is reverted. For a new guarantee, add a row in `tools/mutants.py` that removes the guarantee and names the test that must fail.

```python
"YourGuaranteeIsGone": (
    "src/where/it/lives.rs",
    "the_test_that_must_fail",
    "what breaking it would do, in the failure's own terms",
    "the exact code that enforces it",     # must appear exactly once
    "the code with the guarantee removed",  # must still compile
),
```

Use `--verify` to apply the mutation, run its named test and restore the file. The replacement must compile. After changing a signature, list affected mutations and verify them individually. `just anchors` only checks the text being replaced.

```sh
python3 tools/mutants.py YourGuaranteeIsGone --verify
python3 tools/mutants.py --affected
python3 tools/mutants.py --affected HEAD~1
```

**Examples and docs.** Run `just doc-examples` after changing the getting-started guide. It compiles and runs the example in a fresh crate. Update the relevant page in `site/content/docs/` when behavior changes.

**Changelog.** Add user-visible changes under the candidate version in `CHANGELOG.md`. For a breaking change, state what users need to do.

## Dependency review

Run `just audit` and `python3 tools/release/audit.py --deny` to apply the same reviewed lockfile policy as CI. A changed digest or version expires the exception. Plain `cargo deny check advisories` shows the unfiltered result. Generate the release inventory with `python3 tools/release/inventory.py`. It includes all packages in the root lockfile, including development, optional and build dependencies. It excludes Python and OS dependencies. CLI binary metadata describes the compiled graph.

## Releases

Tag a commit with `v<version>` after `just ci-full` passes. The release workflow publishes the crate, CLI archives, Homebrew formula, signed images and Python distributions. Both registries trust `hupe1980/agentplane` and `release.yml`. The crate uses the tag-restricted `crates-io` environment and Python uses `pypi`.

### Recover a Python upload

If a PyPI upload stops partway through, rerun **prepare-pypi** in the original Release run. With the GitHub CLI, use its numeric job ID.

```sh
gh run view "$RUN_ID" --json jobs --jq '.jobs[] | select(.name == "prepare-pypi") | .databaseId'
gh run rerun --job "$PREPARE_JOB_ID"
```

Preparation checks the tag and compares the original four wheels and source archive with PyPI by filename and SHA-256. It stages the missing files. If all five match, the upload job is skipped. **verify-pypi** checks the resulting release. A yanked file, a different digest or an unexpected file blocks the handoff. If the original workflow artifacts have expired, use a new version for a new build.

## Review checklist

- Route clock, RNG and ID reads through the runtime. Document any Clippy exception and the record that captures its result.
- Review any new `Trust::Trusted` effect against the taint, egress and replanning checks.
- Assert the expected outcome and value. Check collection sizes before assertions that could pass on an empty set.
- Surface budget limits, compensation failures, replay divergence and unmatched events where an operator can diagnose them.

## Documentation site

Zola builds `site/` for GitHub Pages under `/agentplane/`. CI and Pages pin the same version. The site build requires no JavaScript package manager.

```sh
just site-serve                         # live preview
just site-check                         # internal and external links
just site                               # check, build and verify rendered HTML
(cd site && zola check --skip-external-links)  # offline editing
```

1. Edit guides in `site/content/docs/`. Give each a descriptive title, a short answer in `description`, a unique weight and a navigation group from `site/config.toml`. Keep the weights in group order for adjacent-page navigation.
2. Use `@/docs/filename.md` for Markdown links and `get_url` in templates. Preserve existing anchor IDs when changing headings. Add new guides to the README and mirror titles and descriptions in `site/static/llms.txt`.
3. Check light and dark modes, keyboard navigation and a narrow viewport. Give meaningful SVG diagrams a title and description. Zola generates syntax themes at build time.
4. After changing `site/assets/og.svg`, run `just og` with librsvg installed and include `site/static/og.png` in the change. Leave the generated `site/public/` directory out of version control.

## Reporting issues

For a bug, include the build, expected behavior, observed result and a minimal reproduction. Report security issues privately using [SECURITY.md](SECURITY.md). See the [security scope](https://hupe1980.github.io/agentplane/docs/security/#what-is-not-covered).

## License

Contributions use the project’s MIT OR Apache-2.0 license.
