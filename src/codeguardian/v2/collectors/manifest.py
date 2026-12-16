"""The manifest an export writes next to its files, and its check at ingest.

An export is complete only if its manifest exists, names its files, and every file still
has the SHA-256 the manifest recorded. A file from a failed or half-written export, or
one edited by hand, does not match and is refused.
"""

import hashlib
import json
from pathlib import Path

from ..schema import ESTATE, estate_name, ts
from . import CollectorError

FORMAT = "codeguardian.export/v1"
FILES = {
    "aws": {"iam": "iam.json", "buckets": "s3-buckets.json", "tags": "s3-tags.json"},
    "k8s": {"k8s": "k8s.json"},
    "github": {"github": "github.json"},
    "entra": {"entra": "entra.json"},
}
MANIFEST = {"aws": "aws-manifest.json", "k8s": "k8s-manifest.json", "github": "github-manifest.json",
            "entra": "entra-manifest.json"}
# Google Cloud (slice 10a): one file, and a manifest that names the project.
FILES["gcp"] = {"gcp": "gcp.json"}
MANIFEST["gcp"] = "gcp-manifest.json"
# The key of each kind's manifest that names its estate. An AWS export of an account with no
# role, user, group or policy of its own names none, so its account_id may be null.
ESTATE_KEY = {"aws": "account_id", "k8s": "cluster", "github": "owner", "entra": "tenant_id", "gcp": "project_id"}
ESTATE_WORDS = {kind: ESTATE[f"{kind}.state"] for kind in ESTATE_KEY}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read(directory, kind):
    """Returns (paths by role, manifest). Raises CollectorError if anything is off. Once the
    manifest reads as one of this kind, the error carries it as `manifest`, so that ingest can
    see which estate an export names though a file of it is missing or changed."""
    d = Path(directory)
    what = f"{kind} export in {d}"
    try:
        m = json.loads((d / MANIFEST[kind]).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        # ValueError: not JSON, not UTF-8, or a number of more digits than Python reads.
        raise CollectorError(f"{what}: no readable {MANIFEST[kind]}: {exc}") from exc
    if not isinstance(m, dict) or m.get("format") != FORMAT or m.get("kind") != kind:
        raise CollectorError(f"{what}: {MANIFEST[kind]} is not a {FORMAT} {kind} manifest")
    try:
        return _checked(d, kind, m, what)
    except CollectorError as exc:
        exc.manifest = m
        raise


def named(m, kind):
    """The estate a manifest of this kind names, or None: when it names none, or names it with a
    value that is not text that can be written (slice 10c), which _checked refuses."""
    value = m.get(ESTATE_KEY[kind])
    return value if estate_name(value) else None


def _checked(d, kind, m, what):
    try:
        m["exported_at"] = ts(m["exported_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise CollectorError(f"{what}: manifest has no valid exported_at") from exc
    # Slice 10c: a name that is empty, or not text that can be written, is refused before the
    # model keeps it or a line prints it. Only an AWS export may name no estate (null or no key).
    key = ESTATE_KEY[kind]
    if named(m, kind) is None and not (kind == "aws" and m.get(key) is None):
        raise CollectorError(f"{what}: manifest has no {key} that names its {ESTATE_WORDS[kind]}, or one that is empty"
                             " or not text that can be written")
    files = m.get("files")
    if not isinstance(files, dict) or set(files) != set(FILES[kind].values()):
        raise CollectorError(f"{what}: manifest must list exactly {sorted(FILES[kind].values())}")
    paths = {}
    for role, name in FILES[kind].items():
        try:
            data = (d / name).read_bytes()
        except OSError as exc:
            raise CollectorError(f"{what}: {name} is missing") from exc
        if sha256(data) != files[name]:
            raise CollectorError(f"{what}: {name} does not match the manifest; the export is incomplete or changed")
        paths[role] = d / name
    if kind == "github":
        ne = m.get("not_evaluated", {})
        if not (isinstance(ne, dict) and all(isinstance(v, dict) and all(isinstance(c, str) for c in v.values())
                                             for v in ne.values())):
            raise CollectorError(f"{what}: manifest not_evaluated is not a map of repository to part to code")
    if kind == "entra":
        ne = m.get("not_evaluated", {})
        if not (isinstance(ne, dict) and all(isinstance(v, str) for v in ne.values())):
            raise CollectorError(f"{what}: manifest not_evaluated is not a map of item to code")
    if kind == "gcp":
        unread = m.get("not_evaluated", {})
        if not isinstance(unread, dict) or not all(isinstance(code, str) for code in unread.values()):
            raise CollectorError(f"{what}: manifest not_evaluated is not a map of an item to its code")
    return paths, m
