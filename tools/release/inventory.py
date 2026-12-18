"""Generate the root Cargo.lock inventory including build, optional and test edges."""

import json
import tomllib
from pathlib import Path


def inventory(lock):
    components = []
    vulnerabilities = []
    for package in lock["package"]:
        name, version = package["name"], package["version"]
        ref = f"pkg:cargo/{name}@{version}"
        component = {"type": "library", "name": name, "version": version,
                     "purl": ref, "bom-ref": ref}
        if "checksum" in package:
            component["hashes"] = [{"alg": "SHA-256", "content": package["checksum"]}]
        components.append(component)
        if name == "chrono":
            vulnerabilities.append({
                "id": "RUSTSEC-2026-0543",
                "source": {"name": "RustSec", "url": "https://rustsec.org/advisories/RUSTSEC-2026-0543.html"},
                "affects": [{"ref": ref}],
                "analysis": {"state": "in_triage", "detail":
                    "Unmaintained dependency in Cedar and the independent A2A test SDK. "
                    "The review does not establish non-exploitability."},
            })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"properties": [{"name": "agentplane:scope",
            "value": "Root Cargo.lock including dev, build and optional packages for all targets. Excludes the Python lock and OS packages."}]},
        "components": components, "vulnerabilities": vulnerabilities,
    }


if __name__ == "__main__":
    print(json.dumps(inventory(tomllib.loads(Path("Cargo.lock").read_text())), indent=2))
