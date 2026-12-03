#!/bin/bash
# In-job SLSA v1 statement and SPDX SBOM. No network and no GitHub API.
# Predicate-type URIs below are identifiers. This script does not fetch them.

set -euo pipefail

if [ "$#" -ne 2 ]; then
  printf 'usage: provenance-materials.sh <binary> <sha256-file>\n' >&2
  exit 2
fi

binary=$1
digest_file=$2
root=$(cd "$(dirname "$0")/.." && pwd)

if ! command -v python3 >/dev/null 2>&1; then
  printf 'python3 is required to write the in-toto statement and SBOM\n' >&2
  exit 1
fi

actual=$(sha256sum "$binary" | awk 'NR==1 { print $1 }')
expected=$(awk 'NR==1 { print $1 }' "$digest_file")
if [ "$actual" != "$expected" ]; then
  printf 'binary digest does not match %s\n' "$digest_file" >&2
  exit 1
fi
case "$actual" in
  *[!0-9a-f]* | "")
    printf 'SHA-256 digest is not lowercase hex\n' >&2
    exit 1
    ;;
esac
if [ "${#actual}" -ne 64 ]; then
  printf 'SHA-256 digest must be 64 hex characters\n' >&2
  exit 1
fi

if [ -z "${GITHUB_SHA:-}" ]; then
  GITHUB_SHA=$(git -C "$root" rev-parse HEAD)
fi
if [ -z "${GITHUB_REPOSITORY:-}" ]; then
  GITHUB_REPOSITORY=chadwick-code/enki-private
fi
if [ -z "${GITHUB_REF:-}" ]; then
  GITHUB_REF=$(git -C "$root" rev-parse --abbrev-ref HEAD)
fi
if [ -z "${GITHUB_RUN_ID:-}" ]; then
  GITHUB_RUN_ID=local
fi

created=$(git -C "$root" log -1 --format=%cI 2>/dev/null || printf '%s\n' "1970-01-01T00:00:00Z")
finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)

export PROVENANCE_ROOT="$root"
export PROVENANCE_DIGEST="$actual"
export PROVENANCE_SHA="$GITHUB_SHA"
export PROVENANCE_REPOSITORY="$GITHUB_REPOSITORY"
export PROVENANCE_REF="$GITHUB_REF"
export PROVENANCE_RUN_ID="$GITHUB_RUN_ID"
export PROVENANCE_CREATED="$created"
export PROVENANCE_FINISHED="$finished"

python3 - <<'PY'
import json
import os
from pathlib import Path

root = Path(os.environ["PROVENANCE_ROOT"])
digest = os.environ["PROVENANCE_DIGEST"]
sha = os.environ["PROVENANCE_SHA"]
repository = os.environ["PROVENANCE_REPOSITORY"]
ref = os.environ["PROVENANCE_REF"]
run_id = os.environ["PROVENANCE_RUN_ID"]
created = os.environ["PROVENANCE_CREATED"].strip()
finished = os.environ["PROVENANCE_FINISHED"].strip()
lock_path = root / "Cargo.lock"
lock_text = lock_path.read_text()

def unquote(value):
    value = value.strip().rstrip(",")
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return value

packages = []
current = None
in_deps = False
for line in lock_text.splitlines():
    if line.startswith("[[package]]"):
        if current is not None:
            packages.append(current)
        current = {"name": "", "version": "", "source": "", "checksum": "", "deps": []}
        in_deps = False
        continue
    if current is None:
        continue
    if line.startswith("dependencies = ["):
        in_deps = True
        continue
    if in_deps:
        if line.strip() == "]":
            in_deps = False
        else:
            item = unquote(line.strip())
            if item:
                current["deps"].append(item)
        continue
    if line.startswith("name = "):
        current["name"] = unquote(line.split("=", 1)[1])
    elif line.startswith("version = "):
        current["version"] = unquote(line.split("=", 1)[1])
    elif line.startswith("source = "):
        current["source"] = unquote(line.split("=", 1)[1])
    elif line.startswith("checksum = "):
        current["checksum"] = unquote(line.split("=", 1)[1])
if current is not None:
    packages.append(current)

if not packages:
    raise SystemExit("Cargo.lock has no packages")

def spdx_id(name, version):
    raw = f"{name}-{version}"
    safe = "".join(ch if ch.isalnum() or ch in ".-" else "-" for ch in raw)
    return f"SPDXRef-Package-{safe}"

def resolve(dep):
    parts = dep.split()
    name = parts[0]
    version = None
    if len(parts) > 1 and not parts[1].startswith("("):
        version = parts[1]
    matches = [
        package
        for package in packages
        if package["name"] == name and (version is None or package["version"] == version)
    ]
    if not matches:
        return None
    return matches[0]

seen = {}
spdx_packages = []
for package in packages:
    identifier = spdx_id(package["name"], package["version"])
    if identifier in seen:
        continue
    seen[identifier] = package
    entry = {
        "SPDXID": identifier,
        "name": package["name"],
        "versionInfo": package["version"],
        "downloadLocation": package["source"] or "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
    }
    if package["checksum"]:
        entry["checksums"] = [
            {"algorithm": "SHA256", "checksumValue": package["checksum"]}
        ]
    spdx_packages.append(entry)

binary_id = "SPDXRef-Binary-enki-server"
spdx_packages.insert(
    0,
    {
        "SPDXID": binary_id,
        "name": "enki-server",
        "versionInfo": sha,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "summary": "cargo build --locked --release -p enki-server --bin enki-server",
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
    },
)

relationships = [
    {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": binary_id,
    }
]
server = next((package for package in packages if package["name"] == "enki-server"), None)
if server is None:
    raise SystemExit("Cargo.lock is missing the enki-server package")
for dep in server["deps"]:
    resolved = resolve(dep)
    if resolved is None:
        raise SystemExit(f"Cargo.lock dependency was not resolved: {dep}")
    relationships.append(
        {
            "spdxElementId": binary_id,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id(resolved["name"], resolved["version"]),
        }
    )

source = "git+https://origin.cursor.com/" + repository + "@" + sha
sbom = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "enki-server",
    "documentNamespace": "urn:enki:sbom:enki-server:" + sha,
    "creationInfo": {
        "created": created,
        "creators": ["Tool: enki-provenance-materials"],
    },
    "packages": spdx_packages,
    "relationships": relationships,
}
statement = {
    "_type": "https://in-toto.io/Statement/v1",
    "subject": [{"name": "enki-server", "digest": {"sha256": digest}}],
    "predicateType": "https://slsa.dev/provenance/v1",
    "predicate": {
        "buildDefinition": {
            "buildType": "urn:enki:depot-ci:locked-cargo-release:v1",
            "externalParameters": {
                "workflow": ".depot/workflows/ci.yml",
                "repository": repository,
                "ref": ref,
                "sha": sha,
                "source": source,
            },
            "internalParameters": {
                "toolchain": "1.83.0",
                "command": "cargo build --locked --release -p enki-server --bin enki-server",
                "doubleBuild": True,
                "sourceDateEpoch": "0",
            },
            "resolvedDependencies": [
                {"uri": source, "digest": {"gitCommit": sha}}
            ],
        },
        "runDetails": {
            "builder": {"id": "urn:depot.dev:ci:workflow:.depot/workflows/ci.yml"},
            "metadata": {
                "invocationId": run_id,
                "startedOn": finished,
                "finishedOn": finished,
            },
        },
    },
}

if statement["predicateType"] != "https://slsa.dev/provenance/v1":
    raise SystemExit("predicate type drifted")
if statement["_type"] != "https://in-toto.io/Statement/v1":
    raise SystemExit("statement type drifted")
if statement["subject"][0]["digest"]["sha256"] != digest:
    raise SystemExit("statement subject digest drifted")

(root / "enki-server.provenance.json").write_text(json.dumps(statement, indent=2) + "\n")
(root / "sbom.spdx.json").write_text(json.dumps(sbom, indent=2) + "\n")
print("wrote enki-server.provenance.json and sbom.spdx.json")
PY
