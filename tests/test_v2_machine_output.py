"""Output for programs (slice 8h).

`findings --format json` prints one document that holds everything the text says: a test
rebuilds the whole text from the document alone, for every fixture model and filter, and
compares it with the text byte for byte. `ingest` lists the finding IDs it opened and resolved,
in text and in its own JSON document. `ingest --stale-after SOURCE=DURATION` sets a source's
refresh period, which the model keeps. An export that could not read some parts exits 5.
"""

import argparse
import json
import re

import pytest

from codeguardian.cli import main as cli
from codeguardian.export.__main__ import NOT_ALL_READ
from codeguardian.v2 import machine, render
from codeguardian.v2.cli import add_subcommands
from codeguardian.v2.collectors import manifest
from codeguardian.v2.schema import (ESTATE_LIMIT, FINDINGS_SCHEMA, INGEST_SCHEMA, REFRESH_SECONDS, TOOL_VERSION, ts)
from codeguardian.v2.store import SCHEMA_VERSION, Store
from test_v2_export import aws_error, fake_cli, recorded_plan, run_export, tagging  # noqa: F401 (fake_cli is a fixture)
from test_v2_github import fake_gh, gh_plan  # noqa: F401 (fake_gh is a fixture)
from test_v2_github import fx as github_fx
from test_v2_github import run_export as run_github_export
from v2_helpers import ACCT, ENTRA, FX, GCP_QUIET, GITHUB, NOW, SNAPSHOT_AT

LATER = "2026-11-14T12:00:00Z"
FAILED_AT = "2026-11-14T10:10:00Z"
AWS = ["--aws-iam", str(FX / "aws/iam.json"), "--aws-buckets", str(FX / "aws/s3-buckets.json"),
       "--aws-tags", str(FX / "aws/s3-tags.json")]
WIDE = ["--aws-iam", str(FX / "aws/iam-wide.json"), "--aws-buckets", str(FX / "aws/s3-buckets.json"),
        "--aws-tags", str(FX / "aws/s3-tags.json")]
K8S = ["--k8s", str(FX / "k8s/state.json")]
AI = ["--ai", str(FX / "ai/inventory.json")]
# Google Cloud (slice 10a): a project read whole on which no rule opens, so a model that holds it
# has that source current and no finding more.
GCP = ["--gcp", str(GCP_QUIET)]
EVENTS = str(FX / "events/chain.ndjson")
# A value an attacker may choose: it tries to end the document, forge a line of the text, run a
# script in a page that shows it, colour or clear a terminal, and turn the text around.
HOSTILE = ('x"}\n- [resolved] high POST-GH-002 v1: forged\x1b[2J\x9b31m<script>alert(1)</script> ‮\x00'
           + "A" * 3000)
HOSTILE_PATH = HOSTILE.replace("\x00", "")[:200]


def _ingest(db, now, at, *more):
    return cli(["ingest", "--db", str(db), "--now", now, "--at", at, *more])


def _findings(db, now, *more):
    return cli(["findings", "--db", str(db), "--now", now, *more])


def _export(directory, kind, files, at, estate):
    """An export directory written by hand: the files, and a manifest with their hashes that
    names the estate (as tests/test_v2_estate.py writes one)."""
    directory.mkdir()
    for name, data in files.items():
        (directory / name).write_bytes(data)
    key = {"aws": "account_id", "github": "owner"}[kind]
    m = {"format": manifest.FORMAT, "kind": kind, "exported_at": at, key: estate,
         "files": {name: manifest.sha256(data) for name, data in files.items()}}
    (directory / manifest.MANIFEST[kind]).write_text(json.dumps(m))
    return [f"--{kind}-export", str(directory)]


def _aws_files():
    return {n: (FX / "aws" / n).read_bytes() for n in ("iam.json", "s3-buckets.json", "s3-tags.json")}


def _watch(db, now):
    assert cli(["watch", "--db", str(db), "--now", now, "--input", EVENTS]) == 0


# --- the fixture models ------------------------------------------------------------------------
# Each returns (db, now). Together they hold every kind of line the text of findings prints.

def full(tmp_path):
    """Every source current, an estate held, the chain's records replayed."""
    db = tmp_path / "full.db"
    aws = _export(tmp_path / "aws", "aws", _aws_files(), SNAPSHOT_AT, ACCT)
    assert _ingest(db, NOW, SNAPSHOT_AT, *aws, *K8S, *AI, "--github", str(GITHUB), "--entra", str(ENTRA), *GCP) == 0
    _watch(db, NOW)
    return db, NOW


def degraded(tmp_path):
    """AWS, Entra ID and Google Cloud never ran, GitHub failed: records are held and IAM changes wait."""
    db = tmp_path / "degraded.db"
    assert _ingest(db, NOW, SNAPSHOT_AT, *K8S, *AI) == 0
    (tmp_path / "truncated.json").write_text('{"repositories": [')
    assert _ingest(db, NOW, FAILED_AT, "--github", str(tmp_path / "truncated.json")) == 2
    _watch(db, NOW)
    return db, NOW


def stale(tmp_path):
    """Kubernetes past its period, with findings marked stale, a refused older snapshot and a
    conflict."""
    db = tmp_path / "stale.db"
    assert _ingest(db, NOW, SNAPSHOT_AT, *AWS, *K8S, *AI) == 0
    assert _ingest(db, LATER, LATER, *WIDE) == 0
    assert _ingest(db, LATER, "2026-11-14T09:50:00Z", *K8S) == 3
    other = json.loads((FX / "k8s/state.json").read_text())
    other["items"].pop()
    (tmp_path / "other.json").write_text(json.dumps(other))
    assert _ingest(db, LATER, SNAPSHOT_AT, "--k8s", str(tmp_path / "other.json")) == 3
    return db, LATER


def kept(tmp_path):
    """Values kept from an earlier read, lists not read, a trust policy and tags not read."""
    db = tmp_path / "kept.db"
    assert _ingest(db, NOW, SNAPSHOT_AT, "--aws-iam", str(FX / "aws/iam-trust-unread.json"), "--aws-buckets",
                   str(FX / "aws/s3-buckets.json"), "--aws-tags", str(FX / "aws/s3-tags-denied.json"), *K8S, *AI,
                   "--github", str(GITHUB.parent / "export-workflow-403.json"), "--entra", str(ENTRA), *GCP) == 0
    assert _ingest(db, NOW, "2026-11-14T10:00:00Z", "--entra", str(ENTRA.parent / "export-403.json")) == 0
    _watch(db, NOW)
    return db, NOW


def hostile(tmp_path):
    """Hostile text in an estate's name, in a finding's note and in a failed source's error."""
    db = tmp_path / "hostile.db"
    data = json.loads(GITHUB.read_text())
    docs = next(e for e in data["repositories"] if e["repository"]["name"] == "docs-site")
    docs["deploy_keys"] = {"Error": {"Code": HOSTILE, "Message": HOSTILE}}
    gh = _export(tmp_path / "gh", "github", {"github.json": json.dumps(data).encode()}, SNAPSHOT_AT, "example-org")
    assert _ingest(db, NOW, SNAPSHOT_AT, *gh) == 0
    # The owner's name the model holds is the hostile text. Before slice 10c, the export's manifest
    # gave it so over this file; since, ingest refuses such an export. A model written before still
    # holds the name, as this one is given it.
    store = Store(str(db))
    store.set_setting("identity:github.state", HOSTILE)
    store.commit()
    store.close()
    # A path cannot hold a NUL, so the file's name has the rest.
    assert _ingest(db, NOW, FAILED_AT, "--k8s", str(tmp_path / f"{HOSTILE_PATH}.json")) == 2
    return db, NOW


MODELS = {"full": full, "degraded": degraded, "stale": stale, "kept": kept, "hostile": hostile}
FLAGS = {"plain": [], "open": ["--status", "open"], "resolved": ["--status", "resolved"], "history": ["--history"]}
PARITY = [f"{m}-{f}" for m in MODELS for f in FLAGS]


def _model(tmp_path, capsys, name):
    db, now = MODELS[name](tmp_path)
    capsys.readouterr()
    return db, now


def _document(db, now, capsys, *more):
    code = _findings(db, now, *more, "--format", "json")
    out = capsys.readouterr()
    assert out.err == ""
    return code, json.loads(out.out), out.out


# --- 1. findings --format json holds everything the text says ---------------------------------

def _cause(c):
    if c["kind"] == "snapshot":
        return f"snapshot of {c['key']}"
    return f"record {c['key']} ({render.safe(c['action'], 200)})" if c["action"] else f"record {render.safe(c['key'])}"


def rebuild(doc):
    """The text of `findings`, made from the JSON document alone. Only the words that are the
    code's own come from render; every value comes from the document, so a value the
    document lacks cannot appear in the result."""
    now = doc["generated_at"]
    out = ["Sources:"]
    for s in doc["sources"]:
        row = None if s["status"] is None else {k: s[k] for k in ("status", "last_success", "last_attempt", "error")}
        line = "- " + render.source_status(s["name"], row, now, s["refresh_seconds"], s["change_later_than_now"])[0]
        # Each part follows the status, as the review of slice 8c joins them: an estate's name
        # may end in a full stop, which is kept.
        parts = []
        if s["estate"] is not None:
            parts.append(f"holds {s['estate_kind']} {render.safe(s['estate'], ESTATE_LIMIT)}")
        if s["not_evaluated"]:
            parts.append(f"not evaluated: {render._list(s['not_evaluated'])}")
        if parts:
            line = line.rstrip(".") + "; " + "; ".join(parts) + "."
        out.append(line)
    out += ["", "Findings:"]
    for f in doc["findings"]:
        out += render.finding_lines(f)
    if not doc["findings"]:
        out.append("- none")
    gaps = doc["not_evaluated"]
    changes = gaps["model_changes"]
    if gaps["held"] or gaps["events_actor_null"] or any(changes.values()):
        out += ["", "Not evaluated:", f"- events whose actor was not resolved: {gaps['events_actor_null']}"]
        for h in gaps["held"]:
            out.append(f"- {h['rule_id']}: records held, not decided yet: {h['records']} (actor or target not in the"
                       " model, or a collector the rule needs has never run); decided after the next snapshot")
        out += [f"- {text}: {changes[k]}" for k, text in render.CHANGE_COUNTERS.items() if changes[k]]
    if doc["snapshots_refused"]:
        out += ["", "Snapshots refused:"] + ["- " + render.refused_line(s) for s in doc["snapshots_refused"]]
    if doc["history"] is not None:
        out += ["", "History (data time, rebuilt from every snapshot and IAM change record in the model):"]
        lines = []
        for e in doc["history"]:
            f = e["finding"]
            lines.append(f"- {f['rule_id']} {f['finding_id']}: {render.safe(f['title'], 300)}")
            if f["path"]:
                lines.append(f"  path: {' -> '.join(render.safe(p, 300) for p in f['path'])}")
            lines += [f"  {c['time']} {c['change']} by {_cause(c['cause'])}" for c in e["changes"]]
        out += lines or ["- none"]
    return "\n".join(out) + "\n"


def test_the_text_of_a_source_whose_estate_ends_in_a_full_stop_can_be_rebuilt_from_the_json(tmp_path, capsys):
    # The review of slice 8h: the review of slice 8c keeps the full stop that ends an estate's
    # name on the source's line. rebuild() joined the parts as before that review, and no model
    # held such a name, so it was not seen.
    db = tmp_path / "m.db"
    # Since slice 10c the file names the owner too, and it must be the one the manifest names.
    data = json.loads(GITHUB.read_text().replace("example-org", "example-org."))
    docs = next(e for e in data["repositories"] if e["repository"]["name"] == "docs-site")
    docs["deploy_keys"] = {"Error": {"Code": "403", "Message": "Forbidden"}}
    gh = _export(tmp_path / "gh", "github", {"github.json": json.dumps(data).encode()}, SNAPSHOT_AT, "example-org.")
    assert _ingest(db, NOW, SNAPSHOT_AT, *gh) == 0
    capsys.readouterr()
    assert _findings(db, NOW) == 0
    text = capsys.readouterr().out
    _, doc, _ = _document(db, NOW, capsys)
    assert rebuild(doc) == text
    assert "; holds GitHub owner example\\-org\\.; not evaluated: " in text  # the text escapes markdown
    assert next(s for s in doc["sources"] if s["name"] == "github.state")["estate"] == "example-org."


@pytest.mark.parametrize("case", PARITY)
def test_the_text_of_findings_can_be_rebuilt_from_the_json_alone(tmp_path, capsys, case):
    name, flags = case.split("-")
    db, now = _model(tmp_path, capsys, name)
    for strict in ([], ["--strict"]):
        code = _findings(db, now, *FLAGS[flags], *strict)
        text = capsys.readouterr()
        assert text.err == ""
        json_code, doc, _ = _document(db, now, capsys, *FLAGS[flags], *strict)
        assert rebuild(doc) == text.out
        # The same filters, the same exit status.
        assert json_code == code
        assert doc["filter"] == {"status": FLAGS[flags][1] if flags in ("open", "resolved") else None,
                                 "history": flags == "history"}


# model -> what its document must show, so each part of rebuild() is exercised by some model. Since
# slice 10c a model of the AWS files given one by one holds the account they name: stale and kept.
SHOWS = {
    "full": {"states": {"current"}, "estate": True, "held": False, "changes": False, "refused": False,
             "marks": {"kept", "not_evaluated", "other"}},
    "degraded": {"states": {"never_run", "failed", "current"}, "estate": False, "held": True, "changes": True,
                 "refused": False, "marks": set()},
    "stale": {"states": {"stale", "current", "never_run"}, "estate": True, "held": False, "changes": False,
              "refused": True, "marks": {"stale", "not_evaluated"}},
    "kept": {"states": {"current"}, "estate": True, "held": False, "changes": False, "refused": False,
             "marks": {"kept", "not_evaluated", "other"}},
    "hostile": {"states": {"never_run", "failed", "current"}, "estate": True, "held": False, "changes": False,
                "refused": False, "marks": {"kept"}},
}


@pytest.mark.parametrize("name", list(MODELS))
def test_each_fixture_model_shows_the_marks_it_is_built_for(tmp_path, capsys, name):
    db, now = _model(tmp_path, capsys, name)
    _, doc, _ = _document(db, now, capsys)
    want = SHOWS[name]
    assert {s["state"] for s in doc["sources"]} == want["states"]
    assert any(s["estate"] for s in doc["sources"]) is want["estate"]
    assert bool(doc["not_evaluated"]["held"]) is want["held"]
    assert any(doc["not_evaluated"]["model_changes"].values()) is want["changes"]
    assert bool(doc["snapshots_refused"]) is want["refused"]
    assert {m for f in doc["findings"] for m in machine.MARKS if f["marks"][m]} == want["marks"]
    # The estates of the model are the ones its sources name.
    assert doc["model"]["estates"] == {s["name"]: s["estate"] for s in doc["sources"] if s["estate_kind"]}
    # Every note is under exactly one mark, and no mark holds a note the finding does not have.
    for f in doc["findings"]:
        assert sorted(n for m in machine.MARKS for n in f["marks"][m]) == sorted(f["notes"])
        assert set(f["marks"]) == set(machine.MARKS)


# Words that open a note that states a fact and marks no gap: the only notes of the fixture
# models that no mark's words place. A note of a gap in new words would land under "other"
# and fail here.
INFO = ("holds the privileged role ", "the trust subject ", "it has a client secret ")


def test_every_note_of_a_gap_in_the_fixtures_is_under_a_mark_of_a_gap(tmp_path, capsys):
    other, marked = set(), {m: set() for m in machine.MARKS}
    for name in MODELS:
        (tmp_path / name).mkdir()
        db, now = _model(tmp_path / name, capsys, name)
        _, doc, _ = _document(db, now, capsys)
        for f in doc["findings"]:
            for m in machine.MARKS:
                marked[m] |= set(f["marks"][m])
    other = marked["other"]
    assert other and all(n.startswith(INFO) for n in other), sorted(n for n in other if not n.startswith(INFO))
    assert all(n.startswith("stale: ") for n in marked["stale"]) and marked["stale"]
    assert all("kept from an earlier read" in n or "the model keeps" in n for n in marked["kept"]) and marked["kept"]
    # A note says "not read" and "the model keeps": it is kept, the more exact of the two.
    assert any("not read" in n for n in marked["kept"])
    assert not any(n.startswith(INFO) for m in ("stale", "kept", "not_evaluated") for n in marked[m])


# case -> (a note, its mark)
MARK_CASES = {
    "stale": ("stale: k8s:pod:lab/a/b not confirmed recently", "stale"),
    "stale-later": ("a stale: word later", "other"),
    "keeps": ("deploy keys: not read (HTTP 403); the model keeps what it last read, if anything", "kept"),
    "kept-upper": ("its membership of the group \"g\" (1) is KEPT FROM AN EARLIER READ", "kept"),
    "not-evaluated": ("ingress: selector x not evaluated", "not_evaluated"),
    "not-in-the-data": ("SCPs, session policies and bucket policies are not in the data", "not_evaluated"),
    "could-not-be-read": ("trust policy could not be read: x", "not_evaluated"),
    "not-known": ("whether it holds a privileged role is not known", "not_evaluated"),
    "not-read": ("Conditional Access policies: not read (Authorization_RequestDenied)", "not_evaluated"),
    "not-in-the-model": ("policy documents not in the model: p", "not_evaluated"),
    "does-not-hold": ("its trust admits GitHub Actions of x, a repository the GitHub model does not hold",
                      "not_evaluated"),
    "not-listed": ("the principal holds a role definition not listed", "not_evaluated"),
    "deeper": ("roles_unread names deeper than 5 levels", "not_evaluated"),
    "fact": ("holds the privileged role Application Administrator", "other"),
}


@pytest.mark.parametrize("case", list(MARK_CASES))
def test_a_note_goes_under_the_mark_its_words_give(case):
    note, mark = MARK_CASES[case]
    assert machine.mark(note) == mark


def test_hostile_text_stays_inside_one_ascii_document_and_whole(tmp_path, capsys):
    db, now = _model(tmp_path, capsys, "hostile")
    _, doc, raw = _document(db, now, capsys)
    # One document, in printable ASCII and newlines: no control code reaches a terminal.
    assert raw.isascii() and all(c.isprintable() or c == "\n" for c in raw)
    assert json.loads(raw) == doc and raw.count("\n") == len(json.dumps(doc, sort_keys=True, indent=2).splitlines())
    for word in ("<script>", "\x1b", " ", "‮", "\x00"):
        assert word not in raw
    # Each markup character alone, so a page cannot read a value as a tag.
    assert "<" not in raw and ">" not in raw
    # The values are whole and as the model holds them: nothing cut, escaped or removed.
    github = next(s for s in doc["sources"] if s["name"] == "github.state")
    assert github["estate"] == HOSTILE and doc["model"]["estates"]["github.state"] == HOSTILE
    k8s = next(s for s in doc["sources"] if s["name"] == "k8s.state")
    assert HOSTILE_PATH in k8s["error"] and k8s["state"] == "failed"
    notes = [n for f in doc["findings"] for n in f["notes"] if HOSTILE in n]
    assert notes and all(n in f["marks"]["kept"] for f in doc["findings"] for n in f["notes"] if n in notes)
    # Control: the text shows the same values escaped and cut.
    assert _findings(db, now) == 0
    text = capsys.readouterr().out
    assert HOSTILE not in text and "\x1b" not in text and "<script>" not in text and "A" * 2000 not in text


def test_dumps_escapes_markup_and_every_character_outside_ascii_and_reads_back_the_same():
    value = {"<k>": ["</script><b>&amp;</b>", "é‮\x1b\x00", None, True, 3], "a": "plain"}
    text = machine.dumps(value)
    assert json.loads(text) == value
    assert text.isascii() and text.endswith("}\n") and not any(c in text for c in "<>&\x1b\x00")
    assert all(e in text for e in ("\\u003c", "\\u003e", "\\u0026", "\\u00e9", "\\u202e", "\\u001b", "\\u0000"))
    # Control: the same value with nothing to escape is the plain sorted dump.
    assert machine.dumps({"b": 1, "a": "x"}) == '{\n  "a": "x",\n  "b": 1\n}\n'


# case -> (the model's sources as findings reads them, the state of the one that is not current)
STATES = {
    "never-run": ("github.state", "never_run"),
    "failed": ("k8s.state", "failed"),
    "stale": ("k8s.state", "stale"),
    "conflict": ("k8s.state", "conflict"),
    "later-than-now": ("ai.inventory", "later_than_now"),
}


@pytest.mark.parametrize("case", list(STATES))
def test_a_source_that_is_not_current_is_never_current_in_the_json(tmp_path, capsys, case):
    name, state = STATES[case]
    db, now = tmp_path / "m.db", NOW
    assert _ingest(db, NOW, SNAPSHOT_AT, *AWS, *K8S, *AI, *([] if case == "never-run" else
                                                           ["--github", str(GITHUB), "--entra", str(ENTRA), *GCP])) == 0
    if case == "failed":
        (tmp_path / "truncated.json").write_text('{"items": [')
        assert _ingest(db, NOW, FAILED_AT, "--k8s", str(tmp_path / "truncated.json")) == 2
    elif case == "stale":
        now = "2026-11-14T10:55:00.000001Z"
    elif case == "conflict":
        data = json.loads((FX / "k8s/state.json").read_text())
        data["items"].pop()
        (tmp_path / "other.json").write_text(json.dumps(data))
        assert _ingest(db, NOW, SNAPSHOT_AT, "--k8s", str(tmp_path / "other.json")) == 3
    elif case == "later-than-now":
        # A snapshot dated within the margin, read by a clock that then reads earlier.
        assert _ingest(db, NOW, "2026-11-14T10:39:00Z", *AI) == 0
        now = "2026-11-14T10:28:00Z"
    capsys.readouterr()
    _, doc, _ = _document(db, now, capsys)
    by_name = {s["name"]: s for s in doc["sources"]}
    assert by_name[name]["state"] == state and by_name[name]["current"] is False
    assert doc["sources_current"] is False
    # The states agree with the words of the text, source by source.
    for s in doc["sources"]:
        line, current = render.source_status(s["name"], Store(str(db)).source(s["name"]), doc["generated_at"],
                                             s["refresh_seconds"])
        assert current is (s["state"] in ("current", "conflict"))
    assert _findings(db, now, "--strict", "--format", "json") == 2
    capsys.readouterr()
    # Control: one second earlier the stale source is current, and the document says so.
    if case == "stale":
        _, doc, _ = _document(db, "2026-11-14T10:55:00Z", capsys)
        assert {s["name"]: s["state"] for s in doc["sources"]}["k8s.state"] == "current"


def test_the_json_of_a_model_with_every_source_current_says_so_and_exits_0_strict(tmp_path, capsys):
    db, now = _model(tmp_path, capsys, "full")
    code, doc, _ = _document(db, now, capsys, "--strict")
    assert code == 0 and doc["sources_current"] is True
    assert [s["state"] for s in doc["sources"]] == ["current"] * 6
    assert all(s["current"] and s["conflicts"] == [] for s in doc["sources"])
    # Control: an hour later Kubernetes is past its period.
    code, doc, _ = _document(db, "2026-11-14T11:00:00Z", capsys, "--strict")
    assert code == 2 and doc["sources_current"] is False
    assert [s["name"] for s in doc["sources"] if not s["current"]] == ["k8s.state"]


def test_the_document_is_versioned_sorted_and_the_same_each_time(tmp_path, capsys):
    db, now = _model(tmp_path, capsys, "kept")
    _, doc, raw = _document(db, now, capsys)
    assert FINDINGS_SCHEMA == "codeguardian.findings/1" and INGEST_SCHEMA == "codeguardian.ingest/1"
    assert doc["schema"] == FINDINGS_SCHEMA and doc["tool_version"] == TOOL_VERSION
    assert doc["model"]["schema_version"] == SCHEMA_VERSION and doc["generated_at"] == ts(now)
    assert raw == json.dumps(doc, sort_keys=True, ensure_ascii=True, indent=2) + "\n"
    assert _document(db, now, capsys)[2] == raw
    # Every field of the Finding contract, and the marks.
    assert all(set(f) == set(machine.FINDING_FIELDS) | {"marks"} for f in doc["findings"])
    assert len(machine.FINDING_FIELDS) == 15
    assert [f["finding_id"] for f in doc["findings"]] == [f["finding_id"] for f in Store(str(db)).findings()]


def test_default_format_is_the_text_as_before(tmp_path, capsys):
    db, now = _model(tmp_path, capsys, "stale")
    assert _findings(db, now) == 0
    plain = capsys.readouterr().out
    assert _findings(db, now, "--format", "text") == 0
    assert capsys.readouterr().out == plain == render.findings(Store(str(db)), ts(now))
    assert plain.startswith("Sources:\n") and "older than its refresh period of 1 h." in plain
    # Control: the json format is another output.
    assert _findings(db, now, "--format", "json") == 0
    assert capsys.readouterr().out.startswith("{\n")


# --- 2. ingest lists the finding IDs it opened and resolved ------------------------------------

def _ids(out, word):
    return [line.split(": ", 1)[1] for line in out.splitlines() if line.startswith(f"{word}: ")]


def test_ingest_lists_the_findings_it_opened_and_a_second_ingest_lists_none(tmp_path, capsys):
    db = tmp_path / "m.db"
    assert _ingest(db, NOW, SNAPSHOT_AT, *WIDE, *K8S, *AI) == 0
    out = capsys.readouterr().out
    store = Store(str(db))
    opened = sorted(f["finding_id"] for f in store.findings(status="open"))
    assert out == f"opened {len(opened)}, resolved 0 findings\n" + "".join(f"opened: {i}\n" for i in opened)
    assert len(opened) == 5
    # Control: the same snapshot again opens nothing and lists nothing.
    assert _ingest(db, NOW, SNAPSHOT_AT, *WIDE, *K8S, *AI) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[-1] == "opened 0, resolved 0 findings" and not _ids(out, "opened")


def test_ingest_lists_the_findings_it_resolved_and_marks_one_reopened(tmp_path, capsys):
    db = tmp_path / "m.db"
    assert _ingest(db, NOW, SNAPSHOT_AT, *WIDE, *K8S, *AI) == 0
    path = next(f["finding_id"] for f in Store(str(db)).findings(rule_id="PATH-AI-001"))
    capsys.readouterr()
    assert _ingest(db, NOW, "2026-11-14T10:00:00Z", *AWS) == 0
    assert capsys.readouterr().out == f"opened 0, resolved 1 findings\nresolved: {path}\n"
    assert _ingest(db, NOW, "2026-11-14T10:05:00Z", *WIDE) == 0
    assert capsys.readouterr().out == f"opened 1, resolved 0 findings\nopened: {path} (reopened)\n"
    assert _ingest(db, NOW, "2026-11-14T10:05:00Z", *WIDE, "--format", "json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert (doc["opened"], doc["resolved"], doc["reopened"]) == ([], [], [])
    # Control: in JSON, the same change once more is listed in both lists.
    assert _ingest(db, NOW, "2026-11-14T10:10:00Z", *AWS) == 0
    capsys.readouterr()
    assert _ingest(db, NOW, "2026-11-14T10:15:00Z", *WIDE, "--format", "json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["opened"] == doc["reopened"] == [path] and doc["resolved"] == []


def test_a_failed_source_lists_no_finding_and_its_json_says_failed(tmp_path, capsys):
    db = tmp_path / "m.db"
    assert _ingest(db, NOW, SNAPSHOT_AT, *K8S, *AI) == 0
    before = {f["finding_id"] for f in Store(str(db)).findings()}
    capsys.readouterr()
    (tmp_path / "truncated.json").write_text('{"items": [')
    assert _ingest(db, NOW, FAILED_AT, "--k8s", str(tmp_path / "truncated.json")) == 2
    text = capsys.readouterr()
    assert text.out == "" and text.err.startswith("collector failed: ")
    assert _ingest(db, NOW, FAILED_AT, "--k8s", str(tmp_path / "truncated.json"), "--format", "json") == 2
    out = capsys.readouterr()
    doc = json.loads(out.out)
    assert out.err == text.err
    assert doc["exit_status"] == 2 and doc["opened"] == doc["resolved"] == doc["reopened"] == []
    (k8s,) = doc["sources"]
    assert (k8s["name"], k8s["result"], k8s["current"]) == ("k8s.state", "failed", False)
    assert k8s["reason"] and k8s["reason"] in text.err.replace("collector failed: ", "")
    assert k8s["not_current"][0].startswith("source k8s.state: FAILED at ")
    # Control: a source that applies in the same command lists what it opened.
    assert _ingest(db, NOW, FAILED_AT, "--k8s", str(tmp_path / "truncated.json"), *WIDE, "--format", "json") == 2
    doc = json.loads(capsys.readouterr().out)
    assert [(s["name"], s["result"]) for s in doc["sources"]] == [("aws.state", "applied"), ("k8s.state", "failed")]
    assert doc["opened"] and doc["opened"] == sorted(f["finding_id"] for f in Store(str(db)).findings(status="open")
                                                     if f["finding_id"] not in before)


def test_ingest_json_names_each_source_applied_unchanged_refused_or_failed(tmp_path, capsys):
    other = json.loads((FX / "k8s/state.json").read_text())
    other["items"].pop()
    (tmp_path / "other.json").write_text(json.dumps(other))

    def run(name, *more):
        # The same two commands on a new model each time, the second in text or in JSON.
        db = tmp_path / f"{name}.db"
        assert _ingest(db, NOW, SNAPSHOT_AT, *K8S, *AI) == 0
        capsys.readouterr()
        code = _ingest(db, NOW, SNAPSHOT_AT, "--k8s", str(tmp_path / "other.json"), *AI, *AWS, "--github-export",
                       str(tmp_path / "missing"), *more)
        return code, capsys.readouterr()

    code, text = run("text")
    assert code == 2
    json_code, out = run("json", "--format", "json")
    assert json_code == code
    doc = json.loads(out.out)
    assert out.err == text.err and doc["exit_status"] == code
    assert doc["schema"] == INGEST_SCHEMA and doc["tool_version"] == TOOL_VERSION and doc["generated_at"] == ts(NOW)
    results = {s["name"]: (s["result"], s["verdict"]) for s in doc["sources"]}
    assert results == {"aws.state": ("applied", None), "k8s.state": ("refused", "conflict"),
                       "ai.inventory": ("unchanged", None), "github.state": ("failed", None)}
    github = next(s for s in doc["sources"] if s["name"] == "github.state")
    assert "missing" in github["reason"] and not github["current"]
    # The text's own lines, each one, in order.
    assert doc["lines"] == text.out.splitlines()[:len(doc["lines"])]
    assert text.out.splitlines()[len(doc["lines"]):] == [f"opened: {i}" for i in doc["opened"]]
    assert doc["errors"] == text.err.splitlines()
    # Control: the snapshots that apply, alone, exit 0 and every source says applied.
    assert _ingest(tmp_path / "json.db", NOW, "2026-11-14T10:00:00Z", *K8S, *AI, "--format", "json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert [(s["result"], s["current"]) for s in doc["sources"]] == [("applied", True), ("applied", True)]


def test_ingest_json_names_a_broken_export_of_another_estate_refused_not_failed(tmp_path, capsys):
    # The review of slice 8h: since slice 8c's review, an export whose files do not match its
    # manifest is refused for its estate when the manifest names another one. No job runs for
    # it, and the document called it failed, with no reason, while ingest exits 4 and the
    # source stays ok.
    db = tmp_path / "m.db"
    data = GITHUB.read_bytes()
    assert _ingest(db, NOW, SNAPSHOT_AT, *_export(tmp_path / "held", "github", {"github.json": data}, SNAPSHOT_AT,
                                                  "example-org")) == 0
    capsys.readouterr()

    def broken(name, owner):
        args = _export(tmp_path / name, "github", {"github.json": data}, FAILED_AT, owner)
        (tmp_path / name / "github.json").write_bytes(b"{}")
        code = _ingest(db, NOW, FAILED_AT, *args, "--format", "json")
        out = capsys.readouterr()
        doc = json.loads(out.out)
        assert doc["exit_status"] == code
        (github,) = doc["sources"]
        return code, github, out.err

    code, github, err = broken("other", "other-org")
    assert code == 4 and err.startswith("snapshot refused: github.state: is of GitHub owner other-org, ")
    assert (github["name"], github["result"], github["verdict"], github["current"]) == ("github.state", "refused",
                                                                                       "estate", True)
    assert github["reason"].startswith("is of GitHub owner other-org, but this database holds GitHub owner example-org")
    assert Store(str(db)).source("github.state")["status"] == "ok"
    # Control: the same broken export of the owner the model holds failed, with the collector's words.
    code, github, err = broken("same", "example-org")
    assert code == 2 and err.startswith("collector failed: ")
    assert (github["result"], github["verdict"], github["current"]) == ("failed", None, False)
    assert github["reason"] == Store(str(db)).source("github.state")["error"] and github["reason"] in err


def test_an_interrupted_ingest_in_json_writes_what_it_printed_to_stderr_and_no_document(tmp_path, capsys,
                                                                                         monkeypatch):
    # The review of slice 8h: ingest refuses its options before it prints, so only an end that
    # is not an Exception, such as an interrupt, can come after a line was printed. In JSON the
    # line goes to stderr, not into the void.
    from codeguardian.v2.pipeline import Pipeline

    def interrupted(self, **job):
        raise KeyboardInterrupt

    monkeypatch.setattr(Pipeline, "snapshot", interrupted)
    gh = _export(tmp_path / "gh", "github", {"github.json": GITHUB.read_bytes()}, SNAPSHOT_AT, "example-org")
    with pytest.raises(KeyboardInterrupt):
        _ingest(tmp_path / "json.db", NOW, SNAPSHOT_AT, *gh, "--format", "json")
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith(f"GitHub export of example-org taken at {ts(SNAPSHOT_AT)}\n")
    # Control: the text prints the same line on stdout.
    with pytest.raises(KeyboardInterrupt):
        _ingest(tmp_path / "text.db", NOW, SNAPSHOT_AT, *gh)
    out = capsys.readouterr()
    assert out.out.startswith(f"GitHub export of example-org taken at {ts(SNAPSHOT_AT)}\n") and out.err == ""


def test_ingest_json_refused_options_print_no_document(tmp_path, capsys):
    db = tmp_path / "m.db"
    with pytest.raises(SystemExit) as stop:
        _ingest(db, NOW, SNAPSHOT_AT, "--aws-iam", AWS[1], "--format", "json")
    assert stop.value.code == "--aws-iam, --aws-buckets and --aws-tags go together"
    assert capsys.readouterr().out == ""
    # Control: the same model takes a whole AWS snapshot and prints its document.
    assert _ingest(db, NOW, SNAPSHOT_AT, *AWS, "--format", "json") == 0
    assert json.loads(capsys.readouterr().out)["sources"][0]["result"] == "applied"


# --- 3. the refresh period of each source can be set -------------------------------------------

K8S_LAST = "2026-11-14T09:55:00Z"


def test_stale_after_sets_the_period_findings_reads_on_both_sides_of_it(tmp_path, capsys):
    db = tmp_path / "m.db"
    assert _ingest(db, NOW, K8S_LAST, *K8S, "--stale-after", "k8s.state=2h") == 0
    out = capsys.readouterr().out
    assert out.splitlines()[-1] == "refresh period of k8s.state set to 2 h; the model keeps it for later commands"
    # Two hours after the snapshot it is current; a second later it is stale, in the words of the period.
    assert _k8s(db, "2026-11-14T11:55:00Z", capsys) == ("current", 7200, "- source k8s.state: ok, last good run "
                                                        "2026-11-14T09:55:00.000000Z")
    assert _k8s(db, "2026-11-14T11:55:01Z", capsys) == ("stale", 7200, "- source k8s.state: STALE, last good run"
                                                        " 2026-11-14T09:55:00.000000Z, older than its refresh period"
                                                        " of 2 h.")
    # ask, reach and --strict read the same period.
    store = Store(str(db))
    assert render.not_current(store, "k8s.state", ts("2026-11-14T11:55:00Z")) == []
    assert render.not_current(store, "k8s.state", ts("2026-11-14T11:55:01Z")) != []
    store.close()
    # A later ingest without the option keeps it.
    assert _ingest(db, NOW, K8S_LAST, *AI) == 0
    capsys.readouterr()
    assert _k8s(db, "2026-11-14T11:55:00Z", capsys)[0] == "current"
    # Control: with the default period the same model is stale an hour after the snapshot.
    plain = tmp_path / "plain.db"
    assert _ingest(plain, NOW, K8S_LAST, *K8S) == 0
    capsys.readouterr()
    assert _k8s(plain, "2026-11-14T10:55:01Z", capsys) == ("stale", 3600, "- source k8s.state: STALE, last good run"
                                                           " 2026-11-14T09:55:00.000000Z, older than its refresh"
                                                           " period of 1 h.")
    assert _k8s(plain, "2026-11-14T10:55:00Z", capsys)[0] == "current"


def test_ask_reach_and_strict_read_the_period_the_model_keeps(tmp_path, capsys):
    every = [*AWS, *K8S, *AI, "--github", str(GITHUB), "--entra", str(ENTRA), *GCP]
    late = "2026-11-14T12:30:00Z"  # 2 h 35 min after the snapshot
    models = {"short": ["aws.state=2h", "k8s.state=4h"], "long": ["k8s.state=4h"], "default": []}
    for name, given in models.items():
        assert _ingest(tmp_path / f"{name}.db", NOW, SNAPSHOT_AT, *every,
                       *[w for g in given for w in ("--stale-after", g)]) == 0
    capsys.readouterr()

    def ask(name):
        code = cli(["ask", "--db", str(tmp_path / f"{name}.db"), "--now", late, "--question", "q", "--provider",
                    "recorded", "--answer", str(FX / "ask-answer.json")])
        return code, capsys.readouterr().out.splitlines()[0]

    def reach(name):
        code = cli(["reach", "--db", str(tmp_path / f"{name}.db"), "--now", late, "--from",
                    "agents/sentinel-agent-7d9f", "--to", "agents/report-builder-5c2b", "--port", "8080"])
        return code, capsys.readouterr().out.splitlines()[0]

    # A period shorter than the default: the AWS facts that ask rests on are stale, and --strict says so.
    assert ask("short") == (2, "note: source aws.state: STALE, last good run 2026-11-14T09:55:00.000000Z, older than"
                               " its refresh period of 2 h.")
    assert _findings(tmp_path / "short.db", late, "--strict") == 2
    # Control: with the default day they are current.
    code, line = ask("long")
    assert code == 0 and not line.startswith("note: ")
    assert _findings(tmp_path / "long.db", late, "--strict") == 0
    # A period longer than the default: reach answers from Kubernetes facts 2 h 35 min old.
    code, line = reach("long")
    assert code in (0, 1) and not line.startswith("note: ")
    # Control: with the default hour they are not current, and reach says not evaluated.
    assert reach("default") == (2, "note: source k8s.state: STALE, last good run 2026-11-14T09:55:00.000000Z, older"
                                   " than its refresh period of 1 h.")
    capsys.readouterr()


def _k8s(db, now, capsys):
    """Kubernetes as findings shows it at now: its state and period in JSON, its line in text."""
    _, doc, _ = _document(db, now, capsys)
    k8s = next(s for s in doc["sources"] if s["name"] == "k8s.state")
    assert _findings(db, now) == 0
    line = next(x for x in capsys.readouterr().out.splitlines() if x.startswith("- source k8s.state: "))
    return k8s["state"], k8s["refresh_seconds"], line


def test_a_period_that_is_not_whole_hours_is_shown_in_minutes(tmp_path, capsys):
    db = tmp_path / "m.db"
    assert _ingest(db, NOW, K8S_LAST, *K8S, "--stale-after", "k8s.state=90m") == 0
    capsys.readouterr()
    assert _findings(db, "2026-11-14T11:25:01Z") == 0
    assert "older than its refresh period of 90 min." in capsys.readouterr().out
    # ingest's document names the periods the command set.
    assert _ingest(db, NOW, K8S_LAST, *AI, "--stale-after", "ai.inventory=36h", "--format", "json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["refresh_set"] == {"ai.inventory": 129600} and doc["sources"][0]["refresh_seconds"] == 129600
    assert [render.period_text(s) for s in (3600, 5400, 86400, 3601)] == ["1 h", "90 min", "24 h", "3601 s"]


def test_stale_marks_on_findings_use_the_period_the_model_keeps(tmp_path, capsys):
    stale_notes = []
    for period in ([], ["--stale-after", "k8s.state=4h"]):
        db = tmp_path / f"m{len(period)}.db"
        assert _ingest(db, NOW, SNAPSHOT_AT, *AWS, *K8S, *AI, *period) == 0
        assert _ingest(db, LATER, LATER, *WIDE) == 0
        capsys.readouterr()
        _, doc, _ = _document(db, LATER, capsys)
        stale_notes.append([n for f in doc["findings"] for n in f["marks"]["stale"]])
    # With the default hour the Kubernetes facts are stale at noon; with four hours they are not.
    assert stale_notes[0] and stale_notes[1] == []


def test_cloudtrail_facts_follow_the_aws_period_and_a_bad_kept_value_reads_as_stale(tmp_path):
    store = Store(str(tmp_path / "m.db"))
    store.record_source("aws.state", True, ts(SNAPSHOT_AT), None)
    fact = {"source": "aws.cloudtrail", "last_seen": ts(SNAPSHOT_AT)}
    day = "2026-11-15T09:55:00Z"
    assert not store.is_stale(fact, ts(day)) and store.is_stale(fact, ts("2026-11-15T09:55:01Z"))
    store.set_setting("refresh:aws.state", "7200")
    assert store.refresh_period("aws.state") == 7200
    assert not store.is_stale(fact, ts("2026-11-14T11:55:00Z")) and store.is_stale(fact, ts("2026-11-14T11:55:01Z"))
    # A kept value that is not a whole number of seconds: the facts read as stale, never current.
    # "\u0667\u0662\u0660\u0660" is 7200 in Arabic-Indic digits: a period the option allows, were it read.
    for bad in ("2h", "-5", "", "٣", "\u0667\u0662\u0660\u0660"):
        store.set_setting("refresh:aws.state", bad)
        assert store.refresh_period("aws.state") == 0 and store.is_stale(fact, ts("2026-11-14T09:55:01Z"))
    # Control: no kept value gives the default.
    store.db.execute("DELETE FROM settings")
    assert store.refresh_period("aws.state") == REFRESH_SECONDS["aws.state"]


def test_a_kept_period_outside_the_bounds_of_the_option_reads_as_stale_never_as_current(tmp_path, capsys):
    # The review of slice 8h: a whole number outside 1 h to 30 d can only be a hand edit, as a
    # value that is no number is. Read as given, 99999999999 seconds turned staleness off: a
    # year later the source read as current, and nothing showed the period.
    db = tmp_path / "m.db"
    assert _ingest(db, NOW, K8S_LAST, *K8S) == 0
    capsys.readouterr()
    year = "2027-11-14T10:00:00Z"
    store = Store(str(db))
    for kept, period in (("99999999999", 0), ("2592001", 0), ("3599", 0), ("0", 0),
                         ("2592000", 2592000), ("3600", 3600)):  # the last two: the bounds, read as given
        store.set_setting("refresh:k8s.state", kept)
        assert store.refresh_period("k8s.state") == period, kept
    store.set_setting("refresh:k8s.state", "99999999999")
    store.commit()
    store.close()
    _, doc, _ = _document(db, year, capsys)
    k8s = next(s for s in doc["sources"] if s["name"] == "k8s.state")
    assert (k8s["state"], k8s["current"], k8s["refresh_seconds"]) == ("stale", False, 0)
    assert _findings(db, year, "--strict") == 2
    assert "- source k8s.state: STALE, last good run 2026-11-14T09:55:00.000000Z" in capsys.readouterr().out


# case -> (the value, the words of the refusal; None: taken)
STALE_AFTER = {
    "59m": ("k8s.state=59m", "59m is outside the periods a source may have, from 1 h to 30 d"),
    "60m": ("k8s.state=60m", None),
    "30d": ("aws.state=30d", None),
    "31d": ("aws.state=31d", "31d is outside the periods a source may have, from 1 h to 30 d"),
    "721h": ("aws.state=721h", "721h is outside the periods a source may have, from 1 h to 30 d"),
    "cloudtrail": ("aws.cloudtrail=2h", "aws.cloudtrail is not a source; give one of aws.state, k8s.state,"
                                        " ai.inventory, github.state, entra.state, gcp.state, as SOURCE=DURATION"),
    "prefix": ("k8s=2h", "k8s is not a source; give one of"),
    "no-equals": ("k8s.state", " is not a duration; give a whole number and a unit, s, m, h or d, such as 90m, 6h"
                               " or 2d"),
    "empty": ("k8s.state=", " is not a duration"),
    "fraction": ("k8s.state=1.5h", "1.5h is not a duration"),
    "weeks": ("k8s.state=2w", "2w is not a duration"),
    "upper": ("k8s.state=2H", "2H is not a duration"),
    "arabic-digit": ("k8s.state=\u0663h", "\u0663h is not a duration"),
    "negative": ("k8s.state=-2h", "-2h is not a duration"),
    "eight-digits": ("k8s.state=99999999h", "99999999h is not a duration"),
    "hostile-name": ("x\x1b[2J=2h", "x\\x1b[2J is not a source"),
    # The review of slice 8h: a duration is text from the command line too.
    "hostile-duration": ("k8s.state=2\x1b[2Jh\u202e", "2\\x1b[2Jh\\u202e is not a duration"),
}


@pytest.mark.parametrize("case", list(STALE_AFTER))
def test_stale_after_refuses_a_source_or_duration_it_does_not_know_with_exit_2(tmp_path, capsys, case):
    db = tmp_path / "m.db"
    value, words = STALE_AFTER[case]
    try:
        code = _ingest(db, NOW, K8S_LAST, *AI, "--stale-after", value)
    except SystemExit as stop:
        code = stop.code
    err = capsys.readouterr().err
    if words is None:
        assert code == 0 and err == ""
        name, _, _ = value.partition("=")
        assert Store(str(db)).setting(f"refresh:{name}") is not None
        return
    assert code == 2 and words in err and "argument --stale-after: " in err and "\x1b" not in err
    assert not db.exists()


def test_stale_after_naming_one_source_twice_is_refused_with_exit_2(tmp_path, capsys):
    db = tmp_path / "m.db"
    assert _ingest(db, NOW, K8S_LAST, *AI, "--stale-after", "k8s.state=2h", "--stale-after", "k8s.state=3h") == 2
    assert capsys.readouterr().err == "codeguardian ingest: error: --stale-after names k8s.state twice\n"
    assert not db.exists()
    # Control: two sources, once each.
    assert _ingest(db, NOW, K8S_LAST, *AI, "--stale-after", "k8s.state=2h", "--stale-after", "ai.inventory=3h") == 0
    store = Store(str(db))
    assert (store.refresh_period("k8s.state"), store.refresh_period("ai.inventory")) == (7200, 10800)


def test_a_refused_command_keeps_no_period_and_no_option_sets_none(tmp_path, capsys):
    db = tmp_path / "m.db"
    assert _ingest(db, NOW, K8S_LAST, *AI) == 0
    assert Store(str(db)).db.execute("SELECT COUNT(*) FROM settings WHERE name LIKE 'refresh:%'").fetchone()[0] == 0
    with pytest.raises(SystemExit) as refused:
        _ingest(db, NOW, K8S_LAST, "--aws-iam", AWS[1], "--stale-after", "k8s.state=2h")
    assert Store(str(db)).refresh_period("k8s.state") == 3600
    # Control: the same option with a whole command keeps it. The refused command's store is
    # still open here (its traceback holds it), so this also proves the refusal left no lock.
    assert refused.traceback
    assert _ingest(db, NOW, K8S_LAST, *AI, "--stale-after", "k8s.state=2h") == 0
    assert Store(str(db)).refresh_period("k8s.state") == 7200


# --- 4. an export that could not read some parts exits 5 -------------------------------------

def test_export_with_a_part_not_read_exits_5_and_its_manifest_names_it(tmp_path, fake_cli, capsys):
    plan = recorded_plan(iam="aws/iam-wide.json")
    fake_cli(plan)
    assert run_export("aws", tmp_path / "all") == 0
    whole = json.loads((tmp_path / "all" / "aws-manifest.json").read_text())
    assert whole["not_evaluated"] == {}
    plan[tagging("example-finance-records")] = aws_error("AccessDenied", message="Access Denied")
    fake_cli(plan)
    capsys.readouterr()
    assert run_export("aws", tmp_path / "some") == NOT_ALL_READ == 5
    out = capsys.readouterr()
    assert out.err == ("tags not read for bucket example-finance-records: AccessDenied; it will show as not"
                       " evaluated\n")
    m = json.loads((tmp_path / "some" / "aws-manifest.json").read_text())
    assert m["not_evaluated"] == {"example-finance-records": "AccessDenied"}
    assert set(m) == set(whole) and {k: v for k, v in m.items() if k not in ("files", "not_evaluated")} == \
        {k: v for k, v in whole.items() if k not in ("files", "not_evaluated")}
    # Control: a failed export is still 2.
    plan[IAM_CALL] = aws_error("AccessDenied", "GetAccountAuthorizationDetails")
    fake_cli(plan)
    assert run_export("aws", tmp_path / "none") == 2


IAM_CALL = "aws iam get-account-authorization-details --output json"


def test_github_export_read_whole_exits_0_and_with_one_part_not_read_exits_5(tmp_path, fake_gh, capsys):
    data = github_fx()
    docs = next(e for e in data["repositories"] if e["repository"]["name"] == "docs-site")
    unread = docs["deploy_keys"]
    # Every part of every repository read: nothing in the manifest's not_evaluated, exit 0.
    docs["deploy_keys"] = []
    fake_gh(gh_plan(data))
    assert run_github_export(tmp_path / "whole") == 0
    assert json.loads((tmp_path / "whole" / "github-manifest.json").read_text())["not_evaluated"] == {}
    assert capsys.readouterr().err == ""
    # Control: the deploy keys of one repository answer 403.
    docs["deploy_keys"] = unread
    fake_gh(gh_plan(data))
    assert run_github_export(tmp_path / "some") == NOT_ALL_READ
    assert json.loads((tmp_path / "some" / "github-manifest.json").read_text())["not_evaluated"] == {
        "example-org/docs-site": {"deploy_keys": "HTTP 403"}}


@pytest.mark.parametrize("kind", ["aws", "github", "entra", "k8s", "falco"])
def test_export_help_names_the_status_of_parts_not_read_for_the_kinds_that_have_them(capsys, kind):
    from codeguardian.export.__main__ import main as export_main

    with pytest.raises(SystemExit):
        export_main([kind, "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "exit status: 0 every part was read, 2 the export failed" in text
    assert (", 5 the export was written but some parts could not be read" in text) is (kind in ("aws", "github",
                                                                                                "entra"))


def _statuses(epilog):
    """The exit statuses a help text names: each number after "exit status:" or a comma, before a word."""
    text = " ".join((epilog or "").split())
    return {int(n) for n in re.findall(r"(?:exit status: |, )([0-9]+) (?=[a-z(])", text[text.index("exit status:"):])}


def test_the_status_of_an_export_with_parts_not_read_is_one_no_verb_of_version_2_gives():
    # The review of slice 8h: slice 8c's review gave ingest 4 for a snapshot of another estate,
    # so a scheduler that runs the export and then ingest would read 4 two ways. The export's
    # status is read against the help of every verb, not against a list written by hand.
    ap = argparse.ArgumentParser()
    add_subcommands(ap.add_subparsers())
    verbs = ap._subparsers._group_actions[0].choices
    given = {name: _statuses(p.epilog) for name, p in verbs.items()}
    assert NOT_ALL_READ not in set().union(*given.values()) and NOT_ALL_READ not in (0, 2)
    # Control: the reading finds the statuses each verb names, 4 among them for ingest.
    assert given["ingest"] == {0, 1, 2, 3, 4} and given["reach"] == {0, 1, 2, 3} and len(given) >= 10


def test_findings_and_ingest_help_name_the_json_format(capsys):
    for verb, schema in (("findings", FINDINGS_SCHEMA), ("ingest", INGEST_SCHEMA)):
        with pytest.raises(SystemExit):
            cli([verb, "--help"])
        text = " ".join(capsys.readouterr().out.split())
        assert schema in text and "--format {text,json}" in text
    with pytest.raises(SystemExit):
        cli(["ingest", "--help"])
    assert "--stale-after SOURCE=DURATION" in capsys.readouterr().out

