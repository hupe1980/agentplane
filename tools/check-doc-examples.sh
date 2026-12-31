#!/usr/bin/env bash
#
# Compile the five Rust blocks selected below from the getting-started guide.
# The harness supplies free variables for the tool and human-task fragments.
# Other Markdown examples are outside this check.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${TMPDIR:-/tmp}/agentplane-doc-examples"
rm -rf "$WORK"; mkdir -p "$WORK/src"

# Match the exact MSRV in Cargo.toml. Installation examples use cargo add
# because the checkout can be ahead of the published crate.
python3 - "$ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
# Keep this usable with Python 3.9, which has no tomllib.
manifest = (root / "Cargo.toml").read_text()
package = manifest[manifest.index("[package]") : manifest.index("\n[", manifest.index("[package]") + 1)]
msrv = re.search(r'^rust-version\s*=\s*"([^"]+)"', package, re.M).group(1)

bad = []

pattern = re.compile(r'agentplane\s*=\s*(?:\{[^}]*?version\s*=\s*)?"[0-9]+\.[0-9]+')
pages = (
    sorted((root / "site/content").rglob("*.md"))
    + sorted((root / "site/templates").rglob("*.html"))
    + [root / "README.md"]
)
for page in pages:
    for n, line in enumerate(page.read_text().splitlines(), 1):
        if pattern.search(line):
            bad.append(
                f"{page.relative_to(root)}:{n}: writes a crate version by hand; "
                f"use `cargo add agentplane` so it cannot go stale"
            )

# Wherever a Rust version is pinned or advertised, it is this one. Each pattern
# is anchored to its own file so a stray version number elsewhere — a dependency
# requirement, a changelog line — is not mistaken for an MSRV claim.
for rel, pat, what in [
    ("justfile", r'cargo \+([0-9][0-9.]*) check', "the msrv recipe"),
    (".github/workflows/ci.yml", r'rust-toolchain@([0-9][0-9.]*)', "the CI toolchain pin"),
    ("README.md", r'rustc-([0-9][0-9.]*)%2B', "the MSRV badge"),
    ("README.md", r'Rust \*\*([0-9][0-9.]*)\+\*\*', "the prose MSRV"),
    ("Dockerfile", r'ARG RUST_VERSION=([0-9][0-9.]*)', "the Dockerfile toolchain"),
]:
    path = root / rel
    for n, line in enumerate(path.read_text().splitlines(), 1):
        for found in re.findall(pat, line):
            if found != msrv:
                bad.append(f"{rel}:{n}: {what} says {found}, rust-version is {msrv}")

# Catch bare JSON passed to runtime methods in HTML examples.
for page in sorted((root / "site/templates").rglob("*.html")):
    for n, line in enumerate(page.read_text().splitlines(), 1):
        for call in re.findall(r'\.run\(\s*"[^"]*"\s*,\s*([A-Za-z_:]+)', line):
            if call.startswith("json"):
                bad.append(
                    f"{page.relative_to(root)}:{n}: passes a bare `{call}!` to `run`, "
                    f"which takes `Tainted<Value>` — the first example a reader "
                    f"copies does not compile"
                )

if bad:
    print("REFUSED:")
    print("\n".join("  " + b for b in bad))
    raise SystemExit(1)
print(f"ok: no page pins a crate version by hand, every MSRV says {msrv}")
PY

cat > "$WORK/Cargo.toml" <<EOF
[package]
name = "doc-examples"
version = "0.0.0"
edition = "2024"

[dependencies]
# The tool grant example needs manifest support.
agentplane = { path = "$ROOT", features = ["redb", "testkit", "manifest"] }
serde_json = "1"
serde = { version = "1", features = ["derive"] }
async-trait = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
EOF

python3 - "$ROOT" "$WORK" <<'PY'
import pathlib, re, sys
root, work = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
gs = (root / "site/content/docs/getting-started.md").read_text()
blocks = re.findall(r"```rust\n(.*?)```", gs, flags=re.S)

def one(marker):
    """The single block carrying `marker`, or a loud failure.

    `next(...)` would silently take the first of several, which is how a page
    that grows a second `Runtime::builder` block starts checking the wrong one.
    """
    found = [b for b in blocks if marker in b]
    if len(found) != 1:
        sys.exit(
            f"REFUSED: expected exactly one getting-started block containing "
            f"{marker!r}, found {len(found)}. Update this harness rather than "
            f"letting it check whichever one comes first."
        )
    return found[0]

skill = one("impl Skill")
wiring = one("Runtime::builder")
typed_tool = one("impl Tool for")
tool_call = one(".call_tool(ToolId")
task = one("cx.task(")


def split_uses(block):
    uses = "\n".join(l for l in block.splitlines() if l.startswith("use "))
    body = "\n".join(l for l in block.splitlines() if not l.startswith("use "))
    return uses, body


def indent(text, n):
    return "\n".join(" " * n + l if l else l for l in text.splitlines())


tool_uses, tool_body = split_uses(tool_call)
task_uses, task_body = split_uses(task)

# Compile the complete program as printed. Isolate fragments in modules
# so their imports do not conflict with those of the running example.
(work / "src/main.rs").write_text(f"""{skill}

{wiring}

/// The typed tool, verbatim.
#[allow(dead_code)]
mod typed_tool {{
{indent(typed_tool, 4)}
}}

/// The tool-call fragment, verbatim, with the names the page leaves to the reader.
#[allow(dead_code, unused_variables, unused_imports)]
mod governed_tool_call {{
    use agentplane::prelude::*;
    use serde_json::json;
{indent(tool_uses, 4)}

    pub async fn call(
        cx: &mut StepCtx<'_>,
        model_written_memo: Tainted<serde_json::Value>,
    ) -> Result<(), SkillError> {{
{indent(tool_body, 8)}
        let _ = result;
        Ok(())
    }}
}}

/// The human-task fragment, verbatim.
#[allow(dead_code, unused_variables, unused_imports)]
mod human_task {{
    use agentplane::prelude::*;
{indent(task_uses, 4)}

    pub async fn ask(
        cx: &mut StepCtx<'_>,
        justification: agentplane::core::Justification,
    ) -> Result<(), SkillError> {{
{indent(task_body, 8)}
        let _ = decision;
        Ok(())
    }}
}}

""")
print("assembled the getting-started skill, wiring, typed tool, tool call and task")
PY
cd "$WORK"
cargo run --quiet
echo "ok: the first example a reader copies compiles and runs"
