"""What the journal keeps, what reads it, and how prune bounds it (slice 8g).

Only `findings --history` reads a snapshot's content; every other read verb reads the journal's
other columns, so its work does not grow with the size of the snapshots. `prune --before T`
removes the content that only the history before T needs, keeps the last snapshot of each
source before T, and the history from T on is the one the whole journal gives. A Kubernetes
input is scrubbed of the objects and values the collector never reads before it is journaled, so
the database file never holds them; prune scrubs the rows written before. The synthetic estate of
synth.py is deterministic and changes a little each day. Each claim has a control. Every test
here must have a mutant in tests/mutants.py.
"""

import copy
import gc
import json
import sqlite3

import pytest

from codeguardian.cli import main as cli
from codeguardian.export import _strip as export_strip
from codeguardian.v2 import history as history_module
from codeguardian.v2 import pipeline as pipeline_module
from codeguardian.v2 import prune as prune_module
from codeguardian.v2 import render, synth
from codeguardian.v2.collectors import k8s as k8s_collector
from codeguardian.v2.history import history
from codeguardian.v2.pipeline import Pipeline
from codeguardian.v2.rules import load_rules
from codeguardian.v2.schema import FixedClock, TOOL_VERSION, ts
from codeguardian.v2.store import JOURNAL_START, PRUNED, Store
from test_v2_order import later_iam, records as order_records
from v2_helpers import FX, NOW, dump, fixture

RULES = load_rules()
BUCKETS, TAGS = FX / "aws" / "s3-buckets.json", FX / "aws" / "s3-tags.json"
AI = ["--ai", str(FX / "ai/inventory.json")]
SECRET = "example-secret-0f3a9c"  # a value only the scrubbed parts of a file hold
LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"
# verb -> the rest of its command line after --db PATH: the read verbs that read the journal
READ_JOURNAL = {
    "findings": ["--now", NOW],
    "ask": ["--now", NOW, "--question", "q", "--provider", "recorded", "--answer", str(FX / "ask-answer.json")],
    "reach": ["--now", NOW, "--from", "agents/sentinel-agent-7d9f", "--to", "agents/report-builder-5c2b",
              "--port", "8080"],
}


def _run(*argv):
    """A command through the real entry: its exit status, or what it raised SystemExit with."""
    try:
        return cli([str(a) for a in argv])
    except SystemExit as stop:
        return stop.code


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


def _aws(iam="aws/iam.json"):
    return ["--aws-iam", str(FX / iam), "--aws-buckets", str(BUCKETS), "--aws-tags", str(TAGS)]


def _ingest(db, at, *sources, now=NOW):
    return _run("ingest", "--db", db, "--now", now, "--at", at, *sources)


def _settled(db):
    """The bytes of a database file and its write-ahead log once every connection this process
    left open is closed and the log is folded in."""
    gc.collect()
    con = sqlite3.connect(str(db))
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    wal = db.parent / f"{db.name}-wal"
    return db.read_bytes() + (wal.read_bytes() if wal.exists() else b"")


def _sql(db, query):
    gc.collect()
    con = sqlite3.connect(str(db))
    try:
        return con.execute(query).fetchall()
    finally:
        con.close()


def _hook(monkeypatch, install):
    """Call install(store) on every store opened from now on, the commands' own included."""
    original = Store.__init__

    def init(self, *args, **kwargs):
        original(self, *args, **kwargs)
        install(self)

    monkeypatch.setattr(Store, "__init__", init)


def _k8s_with(secret_in, value=SECRET):
    """The fixture's Kubernetes state with a value put where the collector does not read it:
    the last-applied annotation, a container's env value, or (the control) an annotation the
    collector keeps."""
    data = fixture("k8s/state.json")
    pod = next(i for i in data["items"] if i["kind"] == "Pod")
    if secret_in == "annotation":
        pod["metadata"].setdefault("annotations", {})[LAST_APPLIED] = json.dumps({"data": {"password": value}})
    elif secret_in == "env":
        pod["spec"]["containers"][0]["env"] = [{"name": "API_TOKEN", "value": value}]
    else:
        pod["metadata"].setdefault("annotations", {})["notes.example.com/kept"] = value
    return data


# --- 1. the read verbs read no content ---------------------------------------------------------

def _journal_db(tmp_path):
    """A model whose journal holds applied snapshots, one refused as older and one as a conflict."""
    db = tmp_path / "journal.db"
    # Within the hour before now, so that no Kubernetes snapshot is past its refresh period.
    for at in ("2026-11-14T09:40:00Z", "2026-11-14T09:50:00Z", "2026-11-14T10:00:00Z"):
        assert _ingest(db, at, *_aws(), "--k8s", FX / "k8s/state.json", *AI) == 0
    assert _ingest(db, "2026-11-14T09:31:00Z", *_aws()) == 3  # older
    other = _k8s_with("kept", "a conflict")
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", _write(tmp_path, "other.json", other)) == 3  # conflict
    return db


def _deny(action, table, column, *_):
    # The content, and tool_version after it, which SQLite reaches by walking the content's pages.
    if action == sqlite3.SQLITE_READ and table == "snapshots" and column in ("content", "tool_version"):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


@pytest.mark.parametrize("verb", sorted(READ_JOURNAL))
def test_a_read_verb_reads_no_journal_content_nor_the_column_after_it(tmp_path, capsys, monkeypatch, verb):
    # The engine itself refuses to read the two columns: a query that names them, or "*", fails
    # to prepare, whatever its text looks like and whether or not a row is returned.
    db = _journal_db(tmp_path)
    capsys.readouterr()
    free = _run(verb, "--db", db, *READ_JOURNAL[verb]), capsys.readouterr()
    assert free[0] in (0, 1, 2) and free[1].out
    _hook(monkeypatch, lambda store: store.db.set_authorizer(_deny))
    assert (_run(verb, "--db", db, *READ_JOURNAL[verb]), capsys.readouterr()) == free
    if verb == "findings":
        assert "older than the last applied snapshot" in free[1].out and "other content" in free[1].out
    # Control: the history replays the content, so it cannot be read without it.
    with pytest.raises(sqlite3.DatabaseError, match="prohibited"):
        cli(["findings", "--db", str(db), "--now", NOW, "--history"])


def test_findings_runs_the_same_statements_however_long_the_journal(tmp_path, capsys, monkeypatch):
    short, long = tmp_path / "short.db", tmp_path / "long.db"
    files = (*_aws(), "--k8s", FX / "k8s/state.json", *AI)
    assert _ingest(short, "2026-11-14T10:00:00Z", *files) == 0
    for minute in range(31, 56, 2):
        assert _ingest(long, f"2026-11-14T09:{minute:02d}:00Z", *files) == 0
    assert _ingest(long, "2026-11-14T10:00:00Z", *files) == 0
    assert len(_sql(long, "SELECT 1 FROM snapshots")) == 14 * 3 and len(_sql(short, "SELECT 1 FROM snapshots")) == 3
    capsys.readouterr()
    statements = []
    _hook(monkeypatch, lambda store: store.db.set_trace_callback(statements.append))

    def run(db, *more):
        statements.clear()
        assert _run("findings", "--db", db, "--now", NOW, *more) == 0
        return len(statements), capsys.readouterr().out

    # The same model in both, so the same findings: only the times they were first seen differ.
    (n_short, out_short), (n_long, out_long) = run(short), run(long)
    assert n_short == n_long and out_short.count("\n- [") == out_long.count("\n- [") > 0
    # Control: the history replays every snapshot, so its statements grow with the journal.
    assert run(long, "--history")[0] > run(short, "--history")[0] + 13 * 3


def test_the_history_reads_each_snapshot_when_it_applies_it(tmp_path, monkeypatch):
    db = _journal_db(tmp_path)  # 09:40, 09:50, 10:00 of each of three sources; aws at 09:31 older
    events = []
    read, apply = Store.snapshot_content, Pipeline.apply_snapshot
    monkeypatch.setattr(Store, "snapshot_content", lambda self, source, at, d: events.append(("read", at))
                        or read(self, source, at, d))
    monkeypatch.setattr(Pipeline, "apply_snapshot", lambda self, contents, at, **kw: events.append(("apply", at))
                        or apply(self, contents, at, **kw))

    def replayed():
        events.clear()
        store = Store(str(db), create=False)
        history(store, RULES, ts(NOW))
        store.close()
        applies = [i for i, e in enumerate(events) if e[0] == "apply"]
        # Each content is read just before its time is applied, never ahead: one time in memory.
        for i, (kind, at) in enumerate(events):
            if kind == "read":
                assert events[next(j for j in applies if j > i)][1] == at
        return sum(kind == "read" for kind, _ in events)

    assert replayed() == 10
    # Control: after prune the replay reads no content prune removed.
    assert _run("prune", "--db", db, "--now", NOW, "--before", "2026-11-14T09:45:00Z") == 0
    assert replayed() == 9


# --- 2. prune ----------------------------------------------------------------------------------

def _meta(db):
    return _sql(db, "SELECT source, at, digest, status, received_at, tool_version FROM snapshots ORDER BY at, source")


def _pruned(db):
    return [(s, at) for s, at in _sql(db, f"SELECT source, at FROM snapshots WHERE content = '{PRUNED}'"
                                          " ORDER BY at, source")]


PRUNE_LINES = """\
journal: 12 snapshots, {size} bytes of content, 0 of them already without it
remove the content of 5 snapshots dated before 2026-11-14T09:55:00.000000Z, {removed} bytes:
- ai.inventory: 1 snapshots, taken from 2026-11-14T09:40:00.000000Z to 2026-11-14T09:40:00.000000Z
- aws.state: 2 snapshots, taken from 2026-11-14T09:31:00.000000Z to 2026-11-14T09:40:00.000000Z
- k8s.state: 2 snapshots, taken from 2026-11-14T09:40:00.000000Z to 2026-11-14T09:50:00.000000Z
keep the content of the last snapshot of each source before 2026-11-14T09:55:00.000000Z, from which the history starts:
- ai.inventory taken at 2026-11-14T09:50:00.000000Z
- aws.state taken at 2026-11-14T09:50:00.000000Z
- k8s.state taken at 2026-11-14T09:52:00.000000Z
what this costs: findings --history starts at 2026-11-14T09:55:00.000000Z; a finding open then is shown as open from it,\
 and a change before it is not shown, but a detection is shown from its first record; the model, and every other verb,\
 are as they were (they read no content)
a snapshot sent later and dated before 2026-11-14T09:55:00.000000Z is ordered by ingest as it would be without the\
 prune, and the history uses it at most for what held at 2026-11-14T09:55:00.000000Z
kept for every snapshot: its source, time, digest, status, time received and tool version, so the same file sent again\
 is still known, and other content at a time already taken is still refused as a conflict; the IAM change records are\
 kept whole
no kept snapshot of k8s.state holds a value the collector never writes to the model (an object of a kind it does\
 not read, the kubectl.kubernetes.io/last-applied-configuration annotation or a container env value)
"""


def test_prune_removes_the_content_before_a_time_but_the_last_of_each_source(tmp_path, capsys):
    db = _journal_db(tmp_path)  # 09:40, 09:50, 10:00 of each; aws at 09:31 older; k8s at 10:00 conflict
    # A k8s snapshot refused as older, dated after the last applied k8s one before the time: it is the base.
    assert _ingest(db, "2026-11-14T09:52:00Z", "--k8s", FX / "k8s/state.json") == 3
    before_meta, model = _meta(db), dump(Store(str(db), create=False))
    sizes = {(s, at): n for s, at, n in _sql(db, "SELECT source, at, length(content) FROM snapshots WHERE status != 'conflict'")}
    total = _sql(db, "SELECT sum(length(content)) FROM snapshots")[0][0]
    removed = [("ai.inventory", "2026-11-14T09:40:00.000000Z"), ("aws.state", "2026-11-14T09:31:00.000000Z"),
               ("aws.state", "2026-11-14T09:40:00.000000Z"), ("k8s.state", "2026-11-14T09:40:00.000000Z"),
               ("k8s.state", "2026-11-14T09:50:00.000000Z")]
    lines = PRUNE_LINES.format(size=total, removed=sum(sizes[r] for r in removed))
    # A dry run prints the lines and changes no byte of the file.
    capsys.readouterr()
    bytes_before = _settled(db)
    assert _run("prune", "--db", db, "--now", NOW, "--before", "2026-11-14T09:55:00Z", "--dry-run") == 0
    out = capsys.readouterr().out
    assert out.startswith(lines) and out[len(lines):].startswith("dry run: nothing was changed; the file is ")
    assert _settled(db) == bytes_before
    # The prune prints the same lines and removes that content, and nothing else.
    assert _run("prune", "--db", db, "--now", NOW, "--before", "2026-11-14T09:55:00Z") == 0
    out = capsys.readouterr().out
    assert out.startswith(lines) and out[len(lines):].startswith("done: the file was ")
    assert "(VACUUM ran)" in out
    assert sorted(_pruned(db)) == sorted(removed)
    assert _meta(db) == before_meta and _meta(db)[0][5] == TOOL_VERSION
    assert _sql(db, f"SELECT value FROM settings WHERE name = '{JOURNAL_START}'") == [("2026-11-14T09:55:00.000000Z",)]
    assert dump(Store(str(db), create=False)) == model
    # Control: a prune at an earlier time removes less, and the history keeps the later start.
    assert _run("prune", "--db", db, "--now", NOW, "--before", "2026-11-14T09:35:00Z") == 0
    out = capsys.readouterr().out
    assert "remove the content of 0 snapshots dated before 2026-11-14T09:35:00.000000Z, 0 bytes:" in out
    assert "the history already starts at 2026-11-14T09:55:00.000000Z, as an earlier prune left it" in out
    assert sorted(_pruned(db)) == sorted(removed)
    assert _sql(db, f"SELECT value FROM settings WHERE name = '{JOURNAL_START}'") == [("2026-11-14T09:55:00.000000Z",)]


T = ["2026-11-14T09:32:00Z", "2026-11-14T09:38:00Z", "2026-11-14T09:44:00Z", "2026-11-14T09:50:00Z",
     "2026-11-14T10:00:00Z"]
START = "2026-11-14T09:47:00Z"


def test_prune_starts_the_history_from_an_applied_snapshot_never_from_a_conflict(tmp_path, capsys):
    # At the last time before --before, a collector has its applied snapshot and others refused
    # as conflicts, which no replay reads. The applied one is kept, whatever the digests' order.
    db = tmp_path / "conflict.db"
    at = "2026-11-14T09:50:00Z"
    assert _ingest(db, at, "--k8s", FX / "k8s/state.json", *AI) == 0
    for n in range(4):
        other = _write(tmp_path, f"other-{n}.json", _k8s_with("kept", f"a conflict {n}"))
        assert _ingest(db, at, "--k8s", other) == 3
    rows = _sql(db, "SELECT status, digest FROM snapshots WHERE source = 'k8s.state'")
    applied = next(d for s, d in rows if s == "applied")
    # Control: a conflict's digest sorts after the applied one's, so the order alone does not decide.
    assert any(s == "conflict" and d > applied for s, d in rows)
    assert _run("prune", "--db", db, "--now", NOW, "--before", "2026-11-14T10:00:00Z") == 0
    kept = _sql(db, "SELECT status, content != '' FROM snapshots WHERE source = 'k8s.state'")
    assert sorted(kept) == [("applied", 1)] + [("conflict", 0)] * 4
    capsys.readouterr()
    # The history starts from the applied snapshot: the privileged container it holds is open at the start.
    assert _run("findings", "--db", db, "--now", NOW, "--history") == 0
    assert "privileged container\n  2026-11-14T10:00:00.000000Z open at the start of the history" in capsys.readouterr().out


def _timeline(tmp_path, name):
    """Five snapshots of AWS and Kubernetes: the wide IAM grant (a path) comes and goes before the
    start, and the privileged container comes and goes on both sides of it. Then an AWS snapshot
    with the wide grant, sent late and refused as older, which the history replays at its time."""
    plain = _k8s_with("kept", "plain")
    for item in plain["items"]:
        for c in (item.get("spec") or {}).get("containers") or []:
            c.pop("securityContext", None)
    k8s = {True: FX / "k8s/state.json", False: _write(tmp_path, f"{name}-plain.json", plain)}
    db = tmp_path / f"{name}.db"
    for at, wide, privileged in zip(T, (False, True, False, False, False), (True, False, True, True, False)):
        assert _ingest(db, at, *_aws("aws/iam-wide.json" if wide else "aws/iam.json"), "--k8s", k8s[privileged],
                       *AI) == 0
    assert _ingest(db, "2026-11-14T09:35:00Z", *_aws("aws/iam-wide.json")) == 3
    return db


def _changes(db):
    store = Store(str(db), create=False)
    try:
        out = {e["finding"]["finding_id"]: [(c["time"], c["change"], c["cause"]) for c in e["changes"]]
               for e in history(store, RULES, ts(NOW))}
    finally:
        store.close()
    return out


def _heads(db):
    """What the history prints of each finding above its changes: rule, title and path."""
    store = Store(str(db), create=False)
    try:
        return {e["finding"]["finding_id"]: (e["finding"]["rule_id"], e["finding"]["title"], e["finding"]["path"])
                for e in history(store, RULES, ts(NOW))}
    finally:
        store.close()


def _agrees_from_start(full, after, start):
    """Assert that a pruned history is the whole one from its start on: from the start each finding
    changes as the whole journal says, and at the start a finding is shown open exactly when its
    last change before it opened it. Returns the findings open at the start."""
    later = {f: [c for c in cs if c[0] >= start] for f, cs in full.items()}
    assert {f: [c for c in cs if c[2][0] != "start"] for f, cs in after.items()} == {f: cs for f, cs in later.items()
                                                                                    if cs or f in after}
    open_then = {f for f, cs in full.items() if [c for c in cs if c[0] < start][-1:]
                 and [c for c in cs if c[0] < start][-1][1] in ("opened", "reopened")}
    shown_open = {f for f, cs in after.items() if cs and cs[0][2][0] == "start"}
    assert shown_open == open_then and all(after[f][0][:2] == (start, "open") for f in shown_open)
    return open_then


def test_history_after_prune_is_the_whole_history_from_the_start_on(tmp_path, capsys):
    whole, pruned = _timeline(tmp_path, "whole"), _timeline(tmp_path, "pruned")
    full = _changes(whole)
    assert _run("prune", "--db", pruned, "--now", NOW, "--before", START) == 0
    after = _changes(pruned)
    start = ts(START)
    open_then = _agrees_from_start(full, after, start)
    heads = _heads(pruned)
    assert heads == {f: _heads(whole)[f] for f in heads}
    # The case is not empty: a finding open at the start, one that changes after it, and one
    # whose whole life (opened, resolved) is before it, which the pruned history leaves out.
    assert open_then and any(c[0] >= start for cs in full.values() for c in cs)
    gone = [f for f, cs in full.items() if cs and cs[-1][0] < start and cs[-1][1] == "resolved"]
    assert gone and not set(gone) & set(after)
    capsys.readouterr()
    assert _run("findings", "--db", pruned, "--now", NOW, "--history") == 0
    out = capsys.readouterr().out
    assert (f"- the journal before {start} was pruned, so the history starts there: a finding open then is shown as"
            " open from it, and a change before it is not shown, but a detection is shown from its first record, which"
            " prune keeps\n") in out
    assert f"  {start} open at the start of the history, as the journal before it was pruned\n" in out
    # Control: the whole journal shows the changes before the start, and no such line.
    assert _run("findings", "--db", whole, "--now", NOW, "--history") == 0
    out = capsys.readouterr().out
    assert "was pruned" not in out and any(c[0] < start for cs in full.values() for c in cs)


def _with_records(tmp_path, name):
    """Snapshots at 09:45 (the wide grant) and 09:55, then the IAM change records of the order
    tests: a put (10:00), an attach (10:05) and a detach (10:10) of the role's policies, an AWS
    snapshot at 10:15 that holds the put, and a delete (10:20). Pruned before 10:12, the records
    between the last snapshot kept and the start decide what held at the start."""
    db = tmp_path / f"{name}.db"
    store = Store(str(db))
    pipe = Pipeline(store, RULES, FixedClock(NOW))
    for at, iam in (("2026-11-14T09:45:00Z", "aws/iam-wide.json"), ("2026-11-14T09:55:00Z", "aws/iam.json")):
        pipe.snapshot(aws=(FX / iam, BUCKETS, TAGS), k8s=FX / "k8s/state.json", ai=FX / "ai/inventory.json", at=at)
    recs = order_records()
    for key in ("put", "attach", "detach"):
        pipe.process(copy.deepcopy(recs[key]))
    pipe.snapshot(aws=(later_iam(tmp_path), BUCKETS, TAGS), at="2026-11-14T10:15:00Z")
    pipe.process(copy.deepcopy(recs["delete"]))
    store.commit()
    store.close()
    return db


def test_history_after_prune_replays_the_change_records_kept_whole(tmp_path, capsys):
    whole, pruned = _with_records(tmp_path, "whole"), _with_records(tmp_path, "pruned")
    start = ts("2026-11-14T10:12:00Z")
    assert _run("prune", "--db", pruned, "--now", NOW, "--before", start) == 0
    assert sorted(_pruned(pruned)) == [(s, "2026-11-14T09:45:00.000000Z") for s in ("ai.inventory", "aws.state",
                                                                                     "k8s.state")]
    assert len(_sql(pruned, "SELECT 1 FROM model_changes")) == 4
    full, after = _changes(whole), _changes(pruned)
    # A detection is not replayed: it keeps the time of its first record, which prune keeps.
    store = Store(str(pruned), create=False)
    detections = {f["finding_id"] for f in store.findings(kind="detection")}
    store.close()
    assert detections and all(after[f] == full[f] and full[f][0][0] < start for f in detections)
    open_then = _agrees_from_start({f: cs for f, cs in full.items() if f not in detections},
                                   {f: cs for f, cs in after.items() if f not in detections}, start)
    heads = _heads(pruned)
    assert heads == {f: _heads(whole)[f] for f in heads}
    # The path the put opened at 10:00 is open at the start, and closes at 10:20 by the delete.
    path = [f for f, cs in full.items() if any(c[1] == "reopened" and c[2][0] == "record" for c in cs)]
    assert path and set(path) <= open_then
    assert [(c[1], c[2][0]) for c in after[path[0]]] == [("open", "start"), ("resolved", "record")]
    # Control: the whole journal shows the record that reopened it, before the start.
    assert any(c[0] < start and c[2][0] == "record" for c in full[path[0]])


def _finding(fid):
    return {"finding_id": fid, "kind": "posture", "rule_id": "POST-K8S-001", "rule_version": 1, "severity": "high",
            "title": fid, "primary_entity": fid, "entities": [], "path": [], "events": [], "first_seen": T[0],
            "last_seen": T[0], "status": "open", "frameworks": [], "notes": []}


def test_a_pruned_history_shows_the_status_at_its_start_not_the_changes_before(monkeypatch):
    # The replay's log as the start sees it: what changed before it counts only by where it ended.
    start, cause, later = ts(START), ("snapshot", "aws.state", T[0]), ("snapshot", "k8s.state", T[4])
    store, scratch = Store(), Store()
    store.set_setting(JOURNAL_START, start)
    at_start = ("snapshot", "k8s.state", START)
    for fid in ("gone", "kept", "late", "at-start"):
        scratch.put_finding(_finding(fid))
    log = [("gone", ts(T[0]), "opened", cause), ("gone", ts(T[1]), "resolved", cause),
           ("kept", ts(T[0]), "opened", cause), ("kept", ts(T[1]), "resolved", cause),
           ("kept", ts(T[2]), "reopened", cause), ("kept", ts(T[4]), "resolved", later),
           ("late", ts(T[4]), "opened", later), ("at-start", start, "opened", at_start)]
    monkeypatch.setattr(history_module, "replay", lambda *args: (scratch, log))
    out = {e["finding"]["finding_id"]: e["changes"] for e in history_module.history(store, RULES, ts(NOW))}
    # Opened and resolved before the start: not in the pruned history.
    assert "gone" not in out
    # Control: open at the start, it is shown open from it, then as it changed.
    assert out["kept"] == [{"time": start, "change": "open", "cause": ("start", None, start)},
                           {"time": ts(T[4]), "change": "resolved", "cause": later}]
    assert out["late"] == [{"time": ts(T[4]), "change": "opened", "cause": later}]
    # A change at the start itself is one of the history's own, shown with its cause.
    assert out["at-start"] == [{"time": start, "change": "opened", "cause": at_start}]
    # And with no start, every change is shown.
    store.db.execute("DELETE FROM settings")
    out = {e["finding"]["finding_id"]: e["changes"] for e in history_module.history(store, RULES, ts(NOW))}
    assert [c["change"] for c in out["gone"]] == ["opened", "resolved"] and len(out["kept"]) == 4


def test_a_snapshot_sent_after_prune_is_ordered_as_before(tmp_path, capsys):
    whole, pruned = _timeline(tmp_path, "whole"), _timeline(tmp_path, "pruned")
    assert _run("prune", "--db", pruned, "--now", NOW, "--before", START) == 0
    later = {f: [c for c in cs if c[2][0] != "start"] for f, cs in _changes(pruned).items()}
    other = _write(tmp_path, "other-k8s.json", _k8s_with("kept", "other content"))
    # Each kind of late snapshot gets the verdict it gets from the whole journal: one sent again
    # whose content was pruned, one at a pruned time with other content, one older than the base.
    for at, files, code in ((T[0], (*_aws(), "--k8s", FX / "k8s/state.json", *AI), 3),
                            (T[1], ("--k8s", other), 3),
                            ("2026-11-14T09:31:00Z", _aws("aws/iam-wide.json"), 3)):
        for db in (whole, pruned):
            capsys.readouterr()
            assert _ingest(db, at, *files) == code, (db.name, at)
            err = capsys.readouterr().err
            assert err.startswith("snapshot refused:") and "nothing changed" in err
    assert dump(Store(str(whole), create=False)) == dump(Store(str(pruned), create=False))
    assert _meta(pruned) == _meta(whole)
    # The history from the start on is as it was: none of them changes it.
    assert {f: [c for c in cs if c[2][0] != "start"] for f, cs in _changes(pruned).items()} == later
    open_before = {f for f, cs in _changes(pruned).items() if cs and cs[0][2][0] == "start"}
    # One dated between the last snapshot kept before the start and the start is replayed, so it
    # decides what held at the start, as in the whole journal: the wide grant is open there now.
    for db in (whole, pruned):
        assert _ingest(db, "2026-11-14T09:46:00Z", *_aws("aws/iam-wide.json")) == 3
    open_after = _agrees_from_start(_changes(whole), _changes(pruned), ts(START))
    assert open_after - open_before and dump(Store(str(whole), create=False)) == dump(Store(str(pruned), create=False))
    # findings says where an older one stands: before the start of the history, or in it.
    capsys.readouterr()
    assert _run("findings", "--db", pruned, "--now", NOW) == 0
    out = capsys.readouterr().out
    assert ("- aws.state taken at 2026-11-14T09:31:00.000000Z: refused, older than the last applied snapshot; dated"
            f" before {ts(START)}, where the history starts since the journal was pruned, so the history uses it at"
            " most for what held at that start\n") in out
    # Control: the whole journal uses it for the history.
    assert _run("findings", "--db", whole, "--now", NOW) == 0
    assert ("- aws.state taken at 2026-11-14T09:31:00.000000Z: refused, older than the last applied snapshot; used for"
            " the history only\n") in capsys.readouterr().out


PRUNE_REFUSED = {
    "missing": ("--db does not exist, and prune creates none: {db}", []),
    "in-memory": ("--db does not exist, and prune creates none: :memory:", []),
    "later-than-now": ("--before 2026-11-14T11:00:00.000000Z is later than now (2026-11-14T10:30:00.000000Z); nothing"
                       " was changed", ["--before", "2026-11-14T11:00:00Z"]),
    "not-a-time": ("--before yesterday is not an RFC 3339 time; nothing was changed", ["--before", "yesterday"]),
    "now-not-a-time": ("--now \\x1b[2Jtomorrow is not an RFC 3339 time; nothing was changed",
                       ["--now", "\x1b[2Jtomorrow"]),
    "locked": ("--db could not be pruned (database is locked); nothing was changed: {db}", ["--before", NOW]),
    "dry-run-older": ("--db was written by an older version of the tool (its schema version is 0, and this tool reads"
                      " version 1), and a verb that only reads does not change it; run ingest or watch on it once to"
                      " bring it up to date (watch with an empty --input changes nothing else): {db}", ["--dry-run"]),
}


@pytest.mark.parametrize("case", sorted(PRUNE_REFUSED))
def test_prune_refuses_what_ingest_refuses_and_changes_nothing(tmp_path, capsys, monkeypatch, case):
    words, more = PRUNE_REFUSED[case]
    db = tmp_path / "model.db"
    if case == "dry-run-older":
        db.write_bytes((FX.parent / "v2" / "model-3170fd5.sqlite").read_bytes())
    elif case != "missing":
        for at in ("2026-11-14T09:00:00Z", "2026-11-14T09:20:00Z", "2026-11-14T10:00:00Z"):
            assert _ingest(db, at, *AI) == 0
    path = ":memory:" if case == "in-memory" else db
    before = _settled(db) if db.exists() else None
    holder = None
    if case == "locked":
        monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: sqlite3.Connection(*a, **{**k, "timeout": 0}))
        holder = sqlite3.Connection(str(db))
        holder.execute("BEGIN IMMEDIATE")
    capsys.readouterr()
    code = _run("prune", "--db", path, "--now", NOW, *more)
    assert code == words.format(db=db) and capsys.readouterr().out == ""
    if holder is not None:
        holder.rollback()
        holder.close()
    assert (_settled(db) if db.exists() else None) == before
    assert db.exists() == (case != "missing")
    # Control: the same file with a command line prune takes.
    if case == "dry-run-older":
        assert _run("prune", "--db", db, "--now", NOW) == 0
        assert _sql(db, "PRAGMA user_version") == [(1,)]
    else:
        if case == "missing":
            for at in ("2026-11-14T09:00:00Z", "2026-11-14T09:20:00Z", "2026-11-14T10:00:00Z"):
                assert _ingest(db, at, *AI) == 0
        assert _run("prune", "--db", db, "--now", NOW, "--before", "2026-11-14T09:30:00Z") == 0
        assert _pruned(db) == [("ai.inventory", "2026-11-14T09:00:00.000000Z")]


# --- 3. the journal keeps no value the collector drops -------------------------------------------

@pytest.mark.parametrize("secret_in", ["annotation", "env"])
def test_a_raw_kubectl_file_leaves_no_value_the_collector_drops_in_the_database_file(tmp_path, secret_in):
    db = tmp_path / "raw.db"
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", _write(tmp_path, "raw.json", _k8s_with(secret_in))) == 0
    assert SECRET.encode() not in _settled(db)
    # The file with another value there, at that time, is the same snapshot: the journal keeps one.
    other = _write(tmp_path, "raw-other.json", _k8s_with(secret_in, "another-value"))
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", other) == 0 and len(_meta(db)) == 1
    # Control: the same value in an annotation the collector keeps is in the file, in the model,
    # and another value there is another snapshot, refused as a conflict.
    kept = tmp_path / "kept.db"
    assert _ingest(kept, "2026-11-14T10:00:00Z", "--k8s", _write(tmp_path, "kept.json", _k8s_with("kept"))) == 0
    assert SECRET.encode() in _settled(kept)
    other = _write(tmp_path, "kept-other.json", _k8s_with("kept", "another-value"))
    assert _ingest(kept, "2026-11-14T10:00:00Z", "--k8s", other) == 3 and len(_meta(kept)) == 2


def _raw_everywhere():
    """The fixture as kubectl gives it to someone who applied it: every object with its
    last-applied annotation, and env values in a container, an init container and an ephemeral
    container."""
    data = fixture("k8s/state.json")
    for item in data["items"]:
        md = item["metadata"]
        md.setdefault("annotations", {})[LAST_APPLIED] = json.dumps({"kind": item["kind"], "secret": SECRET})
        if item["kind"] == "Pod":
            item["spec"]["containers"][0]["env"] = [{"name": "TOKEN", "value": SECRET}, {"name": "EMPTY", "value": ""},
                                                    {"name": "REF", "valueFrom": {"secretKeyRef": {"name": "s"}}}]
            item["spec"]["initContainers"] = [{"name": "init", "env": [{"name": "TOKEN", "value": SECRET}]}]
            item["spec"]["ephemeralContainers"] = [{"name": "debug", "env": [{"name": "TOKEN", "value": SECRET}]}]
    return data


def test_the_journal_keeps_what_the_export_keeps_and_the_model_is_the_same(tmp_path):
    raw = _raw_everywhere()
    pods = sum(1 for i in raw["items"] if i["kind"] == "Pod")
    scrubbed, removed = k8s_collector.scrub(copy.deepcopy(raw))
    exported = {**raw, "items": [export_strip(i) for i in copy.deepcopy(raw)["items"]]}
    assert scrubbed == exported and removed == len(raw["items"]) + 4 * pods
    assert k8s_collector.scrub(exported) == (exported, 0)
    assert SECRET not in json.dumps(scrubbed)
    # The raw file and the export's give one model and one journal row.
    dbs = []
    for name, data in (("raw", raw), ("exported", exported)):
        db = tmp_path / f"{name}.db"
        assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", _write(tmp_path, f"{name}.json", data)) == 0
        store = Store(str(db), create=False)
        dbs.append((dump(store), [(s["source"], s["at"], s["digest"]) for s in store.snapshots()],
                    [store.snapshot_content(s["source"], s["at"], s["digest"]) for s in store.snapshots()]))
        store.close()
    assert dbs[0] == dbs[1]
    assert dbs[0][1][0][2] == pipeline_module.digest(json.loads(dbs[0][2][0]))
    # Control: the fixture without the values gives the same model too, which holds the other
    # annotations (the IRSA one names the role) and labels as before.
    plain = tmp_path / "plain.db"
    assert _ingest(plain, "2026-11-14T10:00:00Z", "--k8s", FX / "k8s/state.json") == 0
    store = Store(str(plain), create=False)
    assert dump(store)["entities"] == dbs[0][0]["entities"]
    sa = store.entity("k8s:service_account:lab/agents/sentinel-agent")
    assert sa["labels"]["annotations"] == {"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/sentinel-agent"}
    store.close()


def _raw_with_other_kinds():
    """The fixture as a wider `kubectl get` gives it: with objects of kinds the collector does not
    read (and the export does not ask for), each holding the value: a Secret, a ConfigMap, and a
    Deployment and a CronJob whose pod templates hold it in an env value."""
    data = fixture("k8s/state.json")
    template = {"spec": {"containers": [{"name": "app", "image": "registry.example.com/app:1",
                                         "env": [{"name": "TOKEN", "value": SECRET}]}]}}
    data["items"] += [
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "db-credentials", "namespace": "agents"},
         "type": "Opaque", "data": {"password": SECRET}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "settings", "namespace": "agents"},
         "data": {"api_token": SECRET}},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "sentinel-agent", "namespace": "agents"},
         "spec": {"template": copy.deepcopy(template)}},
        {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "nightly", "namespace": "agents"},
         "spec": {"jobTemplate": {"spec": {"template": copy.deepcopy(template)}}}},
    ]
    return data


def test_an_object_of_a_kind_the_collector_does_not_read_is_not_journaled(tmp_path, capsys, monkeypatch):
    # The collector reads pods, Services, service accounts, NetworkPolicies and namespaces, the
    # kinds the export asks for. An object of another kind gives the model nothing, so the journal
    # keeps none: the file holds no value of it, and the model and the journal's row are those of
    # the file without it.
    raw = _write(tmp_path, "raw.json", _raw_with_other_kinds())
    db, plain = tmp_path / "raw.db", tmp_path / "plain.db"
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", raw) == 0
    assert _ingest(plain, "2026-11-14T10:00:00Z", "--k8s", FX / "k8s/state.json") == 0
    assert SECRET.encode() not in _settled(db)
    assert dump(Store(str(db), create=False)) == dump(Store(str(plain), create=False))
    assert [m[:4] for m in _meta(db)] == [m[:4] for m in _meta(plain)]
    assert _sql(db, "SELECT content FROM snapshots") == _sql(plain, "SELECT content FROM snapshots")
    # Control: the namespaces, which the collector reads, are kept, and the model holds what they say.
    assert '"kind": "Namespace"' in _sql(db, "SELECT content FROM snapshots")[0][0]
    # A row journaled before slice 8g holds them; prune takes them out, and counts each one, and
    # the same file sent again is still known by the row's digest.
    old = tmp_path / "old.db"
    assert _old_ingest(monkeypatch, old, "2026-11-14T10:00:00Z", raw) == 0
    assert SECRET.encode() in _settled(old)
    capsys.readouterr()
    assert _run("prune", "--db", old, "--now", NOW) == 0
    assert "scrub 1 kept snapshots of k8s.state of 4 objects and values" in capsys.readouterr().out
    assert SECRET.encode() not in _settled(old)
    assert _sql(old, "SELECT content FROM snapshots") == _sql(plain, "SELECT content FROM snapshots")
    assert _ingest(old, "2026-11-14T10:00:00Z", "--k8s", raw) == 0
    assert "already in the model" in capsys.readouterr().out


def test_the_scrub_keeps_a_part_of_another_shape_as_it_is(tmp_path):
    # The collector does not read a namespace's spec nor a container's env, so their shapes are
    # not checked: the scrub must not stop on one, nor make a list of a string.
    data = fixture("k8s/state.json")
    next(i for i in data["items"] if i["kind"] == "Namespace")["spec"] = ["finalizers"]
    pod = next(i for i in data["items"] if i["kind"] == "Pod")
    pod["spec"]["containers"][0]["env"] = "TOKEN=plain"
    pod["spec"]["initContainers"] = [{"name": "init", "env": ["TOKEN=plain", {"name": "A", "value": SECRET}]}]
    db = tmp_path / "shapes.db"
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", _write(tmp_path, "shapes.json", data)) == 0
    kept = json.loads(_sql(db, "SELECT content FROM snapshots")[0][0])["data"]["items"]
    spec = next(i for i in kept if i["kind"] == "Pod")["spec"]
    assert next(i for i in kept if i["kind"] == "Namespace")["spec"] == ["finalizers"]
    assert spec["containers"][0]["env"] == "TOKEN=plain"
    # Control: an env entry that is an object still loses its value.
    assert spec["initContainers"][0]["env"] == ["TOKEN=plain", {"name": "A", "value": k8s_collector.REMOVED}]
    assert SECRET.encode() not in _settled(db)


def _old_ingest(monkeypatch, db, at, path):
    """Ingest as the tool did before slice 8g: the content journaled, and its digest taken, unscrubbed."""
    with monkeypatch.context() as before_8g:
        original = pipeline_module.snapshot_content
        before_8g.setattr(pipeline_module, "snapshot_content",
                          lambda source, data, cluster, outside, scrub=True: original(source, data, cluster, outside,
                                                                                      scrub=False))
        before_8g.setattr(pipeline_module, "earlier_digests", lambda *args: ())
        return _ingest(db, at, "--k8s", path)


def test_a_file_journaled_before_the_scrub_is_known_when_sent_again(tmp_path, capsys, monkeypatch):
    raw = _write(tmp_path, "raw.json", _raw_everywhere())
    db = tmp_path / "old.db"
    assert _old_ingest(monkeypatch, db, "2026-11-14T10:00:00Z", raw) == 0
    assert SECRET.encode() in _settled(db)
    journal = _meta(db)
    capsys.readouterr()
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", raw) == 0
    assert "k8s.state: this snapshot is already in the model; nothing changed" in capsys.readouterr().out
    assert _meta(db) == journal
    # Control: a file at that time that differs in what the collector reads is another snapshot.
    changed = _raw_everywhere()
    changed["items"][-1]["metadata"].setdefault("labels", {})["tier"] = "changed"
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", _write(tmp_path, "changed.json", changed)) == 3
    assert "differs from the snapshot of k8s.state already taken" in capsys.readouterr().err


def test_a_file_journaled_before_the_scrub_puts_no_dropped_value_in_the_model(tmp_path, monkeypatch):
    """The collector drops the last-applied annotation itself: a row journaled before slice 8g
    holds the file unscrubbed, and the model written from it holds no value of it."""
    db = tmp_path / "old.db"
    assert _old_ingest(monkeypatch, db, "2026-11-14T10:00:00Z", _write(tmp_path, "raw.json", _raw_everywhere())) == 0
    # Control: the journal row does hold the value, so the collector was given it.
    assert SECRET in _sql(db, "SELECT content FROM snapshots WHERE source = 'k8s.state'")[0][0]
    entities = json.dumps(dump(Store(str(db), create=False))["entities"])
    assert SECRET not in entities and LAST_APPLIED not in entities
    plain = tmp_path / "plain.db"
    assert _ingest(plain, "2026-11-14T10:00:00Z", "--k8s", str(FX / "k8s/state.json")) == 0
    assert dump(Store(str(db), create=False))["entities"] == dump(Store(str(plain), create=False))["entities"]


# A NetworkPolicy that selects no pod, so no answer changes (as in the tests of slice 8e).
NETPOL = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
          "metadata": {"name": "agents-none-8g", "namespace": "agents"},
          "spec": {"podSelector": {"matchLabels": {"app": "no-such-pod-8g"}}, "policyTypes": ["Ingress"]}}
ROW_KINDS = {"service": ("Service", "k8s:service:lab/agents/sentinel-agent"),
             "network-policy": ("NetworkPolicy", "k8s:network_policy:lab/agents/agents-none-8g")}


@pytest.mark.parametrize("case", sorted(ROW_KINDS))
def test_a_row_journaled_before_the_scrub_puts_no_last_applied_annotation_of_a_service_or_policy_in_the_model(
        tmp_path, monkeypatch, case):
    """The review of slice 8e made the collector drop the annotation from a Service and from a
    NetworkPolicy too. Since the scrub, ingest gives the collector no file that holds it, so only
    a row journaled before slice 8g shows that the collector drops it itself."""
    kind, eid = ROW_KINDS[case]
    data = fixture("k8s/state.json")
    if kind == "NetworkPolicy":
        data["items"].append(copy.deepcopy(NETPOL))
    item = next(i for i in data["items"] if i["kind"] == kind)
    item["metadata"].setdefault("annotations", {})[LAST_APPLIED] = json.dumps({"data": {"password": SECRET}})
    db = tmp_path / "old.db"
    assert _old_ingest(monkeypatch, db, "2026-11-14T10:00:00Z", _write(tmp_path, "raw.json", data)) == 0
    # Control: the journal row holds the annotation, so the collector was given it.
    assert SECRET in _sql(db, "SELECT content FROM snapshots WHERE source = 'k8s.state'")[0][0]
    store = Store(str(db), create=False)
    entity = store.entity(eid)
    store.close()
    assert entity is not None and LAST_APPLIED not in entity["labels"]["annotations"]
    assert SECRET not in json.dumps(entity)


DIGEST_KEPT = ("each keeps its digest, which was taken of the file as sent, values and all, so that the same file sent"
               " again is still known: a value short enough to guess, in a file whose other content is known, could be"
               " tested against it\n")


def test_prune_scrubs_the_rows_written_before_and_the_file_no_longer_holds_the_value(tmp_path, capsys, monkeypatch):
    raw = _write(tmp_path, "raw.json", _raw_everywhere())
    db = tmp_path / "old.db"
    assert _old_ingest(monkeypatch, db, "2026-11-14T10:00:00Z", raw) == 0
    journal, model = _meta(db), dump(Store(str(db), create=False))
    raw_items = _raw_everywhere()["items"]
    values = len(raw_items) + 4 * sum(1 for i in raw_items if i["kind"] == "Pod")
    line = (f"scrub 1 kept snapshots of k8s.state of {values} objects and values the collector never writes to the"
            f" model (objects of a kind it does not read, the {LAST_APPLIED} annotation and container env values), as a"
            " new snapshot is scrubbed before it is journaled\n")
    capsys.readouterr()
    # Control: a dry run says so and leaves the value in the file.
    before = _settled(db)
    assert SECRET.encode() in before
    assert _run("prune", "--db", db, "--now", NOW, "--dry-run") == 0
    assert line in capsys.readouterr().out and _settled(db) == before
    assert _run("prune", "--db", db, "--now", NOW) == 0
    out = capsys.readouterr().out
    assert line in out and "no --before: nothing of the history is removed\n" in out
    assert line + DIGEST_KEPT in out
    assert SECRET.encode() not in _settled(db)
    assert _meta(db) == journal and dump(Store(str(db), create=False)) == model
    # The row keeps the digest it was taken in with: the file sent again is still a repeat.
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", raw) == 0
    assert "already in the model" in capsys.readouterr().out
    # Control: once scrubbed, prune finds nothing to scrub and says nothing of the digests.
    assert _run("prune", "--db", db, "--now", NOW) == 0
    out = capsys.readouterr().out
    assert "no kept snapshot of k8s.state holds a value the collector never writes to the model" in out
    assert "each keeps its digest" not in out


class _NoVacuum:
    """A connection whose VACUUM fails as it does when a writer came in between."""

    def __init__(self, db):
        self._db = db

    def execute(self, sql, *args):
        if sql == "VACUUM":
            raise sqlite3.OperationalError("database is locked")
        return self._db.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._db, name)


def test_a_file_journaled_before_the_scrub_and_sent_after_a_newer_one_adds_no_row(tmp_path, capsys, monkeypatch):
    raw = _write(tmp_path, "raw.json", _raw_everywhere())
    db = tmp_path / "old.db"
    assert _old_ingest(monkeypatch, db, "2026-11-14T09:50:00Z", raw) == 0
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", FX / "k8s/state.json") == 0
    journal = _meta(db)
    # Sent again it is older now, and the journal keeps the one row it has of it.
    capsys.readouterr()
    assert _ingest(db, "2026-11-14T09:50:00Z", "--k8s", raw) == 3
    assert "is older than the last applied snapshot of k8s.state" in capsys.readouterr().err
    assert _meta(db) == journal
    assert _run("findings", "--db", db, "--now", NOW) == 0
    assert "Snapshots refused:" not in capsys.readouterr().out
    # Control: other content at that time is another snapshot, which the journal adds and findings lists.
    changed = _raw_everywhere()
    changed["items"][-1]["metadata"].setdefault("labels", {})["tier"] = "changed"
    assert _ingest(db, "2026-11-14T09:50:00Z", "--k8s", _write(tmp_path, "changed.json", changed)) == 3
    assert len(_meta(db)) == len(journal) + 1
    assert _run("findings", "--db", db, "--now", NOW) == 0
    assert "Snapshots refused:" in capsys.readouterr().out


def test_a_value_pruned_is_overwritten_where_it_lay_and_gone_once_vacuum_runs(tmp_path, capsys, monkeypatch):
    db = tmp_path / "model.db"
    assert _old_ingest(monkeypatch, db, "2026-11-14T09:40:00Z", _write(tmp_path, "raw.json", _raw_everywhere())) == 0
    assert _ingest(db, "2026-11-14T09:50:00Z", "--k8s", FX / "k8s/state.json") == 0
    assert _ingest(db, "2026-11-14T10:00:00Z", "--k8s", FX / "k8s/state.json") == 0
    copies = _settled(db).count(SECRET.encode())
    assert copies > 10
    # When VACUUM cannot run, the row's content is overwritten with zeros where it lay. A copy
    # that SQLite left in a page's free space when it moved the row before is not: prune says so.
    with monkeypatch.context() as locked:
        _hook(locked, lambda store: setattr(store, "db", _NoVacuum(store.db)))
        capsys.readouterr()
        assert _run("prune", "--db", db, "--now", NOW, "--before", "2026-11-14T09:55:00Z") == 0
    out = capsys.readouterr().out
    assert _pruned(db) == [("k8s.state", "2026-11-14T09:40:00.000000Z")]
    assert ("; it was not made smaller, as VACUUM could not run (database is locked); what was removed is overwritten"
            " with zeros where it lay, but the file's free space may still hold copies of it until VACUUM runs: run"
            " prune again\n") in out
    assert _settled(db).count(SECRET.encode()) < copies / 2
    # Control: the next prune that can run VACUUM leaves none, though it removes nothing.
    assert _run("prune", "--db", db, "--now", NOW, "--before", "2026-11-14T09:55:00Z") == 0
    out = capsys.readouterr().out
    assert "remove the content of 0 snapshots" in out and "(VACUUM ran)" in out
    assert SECRET.encode() not in _settled(db)


# --- 4. the synthetic estate, and the bound prune gives the file ----------------------------------

def test_the_synthetic_estate_is_the_same_for_a_seed_and_changes_a_little_each_day():
    assert synth.counts(1.0) == {"roles": 2000, "repositories": 500, "pods": 5000, "principals": 10000,
                                 "buckets": 200, "namespaces": 50, "service_accounts": 500, "services": 250,
                                 "groups": 100}
    day3 = synth.estate(100, seed=7, scale=0.2)
    assert json.dumps(synth.estate(100, seed=7, scale=0.2)) == json.dumps(day3)
    day4 = synth.estate(101, seed=7, scale=0.2)
    pods = [{i["metadata"]["name"] for i in d["k8s"]["items"] if i["kind"] == "Pod"} for d in (day3, day4)]
    roles = [{json.dumps(r, sort_keys=True) for r in d["iam"]["RoleDetailList"]} for d in (day3, day4)]
    users = [{json.dumps(u, sort_keys=True) for u in d["entra"]["users"]} for d in (day3, day4)]
    repos = [{json.dumps(r, sort_keys=True) for r in d["github"]["repositories"]} for d in (day3, day4)]
    assert len(pods[0]) == 1000 and len(roles[0]) == 400 and len(users[0]) == 2000 and len(repos[0]) == 100
    for (a, b), low, high in ((pods, 0.01, 0.04), (roles, 0.003, 0.03), (users, 0.001, 0.015), (repos, 0.005, 0.05)):
        assert low <= len(a - b) / len(a) <= high, (len(a - b), len(a))
    # Every value the journal scrubs is there, so the scrub is measured too.
    assert k8s_collector.scrub(day3["k8s"])[1] > len(pods[0])
    # Control: another seed gives other policies.
    assert synth.estate(100, seed=8, scale=0.2)["iam"] != day3["iam"]


def test_prune_bounds_the_file_and_findings_reads_the_same(tmp_path):
    days = 16

    def run(db, n):
        store = Store(str(db))
        clock = FixedClock(synth.day_time(0))
        pipe = Pipeline(store, RULES, clock)
        for day in range(n):
            clock.set(synth.day_time(day))
            pipe.snapshot(at=synth.day_time(day), **synth.write(tmp_path, synth.estate(day, seed=7, scale=0.02)))
        store.close()

    one, year = tmp_path / "one.db", tmp_path / "many.db"
    run(one, 1)
    run(year, days)
    now = synth.day_time(days - 1)
    store = Store(str(year), create=False)
    shown = render.findings(store, now)
    store.close()
    assert shown.count("\n- [") > 20
    one_size, many_size = len(_settled(one)), len(_settled(year))
    # Control: without prune the file grows with the days.
    assert many_size > 4 * one_size
    store = Store(str(year), create=False, write=True)
    plan, vacuum, held = prune_module.prune(store, now)
    store.close()
    assert vacuum == "ran" and not held and len(plan["remove"]) == 4 * (days - 2)
    pruned_size = len(_settled(year))
    # After prune: the content of two days (the last one, and the last of each source before
    # it), the model with what the days deleted, and the journal's other columns.
    assert pruned_size < 2 * one_size
    store = Store(str(year), create=False)
    assert render.findings(store, now) == shown
    store.close()
