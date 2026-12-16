"""Time bounds (slice 8b): no time in the data may be later than the clock by more than a
margin (schema.FUTURE_MARGIN_SECONDS).

A snapshot dated in 2099, once applied, refuses every honest snapshot after it as "older" and
never goes stale; a change record dated in 2099 stays on top of every snapshot. So such a
snapshot is refused and leaves no trace but a counter, and such a record is skipped when it
carries a model change (an alert or an audit record is processed whatever its time). A model
that already holds such a snapshot says so and is not changed: nothing is rewritten, since it
looks that way whenever the clock reads early, and it reads normally once the clock is right.
Each claim has a control. Every test here, and every parametrized case, must have a mutant in
tests/mutants.py.
"""

import json
import re

import pytest

from codeguardian.cli import main as cli
from codeguardian.render import safe as markdown_safe
from codeguardian.v2 import render
from codeguardian.v2.collectors import CollectorError
from codeguardian.v2.history import history
from codeguardian.v2.pipeline import Pipeline
from codeguardian.v2.rules import load_rules
from codeguardian.v2.schema import FUTURE_MARGIN_SECONDS, FixedClock, event_id, later_than_now, shift, ts
from codeguardian.v2.store import Store
from v2_helpers import (ENTRA, FX, GITHUB, NOW, POD, ROLE, SNAPSHOT_AT, build, chain, dump, fixture, get_object,
                        iam_event)

RULES = load_rules()
NOW_TS = ts(NOW)
FUTURE = "2099-01-01T00:00:00Z"
FUTURE_TS = ts(FUTURE)
# Written out, not worked out from the constant: a wider margin must fail these tests.
AT_MARGIN = "2026-11-14T10:40:00.000000Z"  # now + 10 minutes, the last time that is taken
INSIDE = "2026-11-14T10:39:59.000000Z"
OUTSIDE = "2026-11-14T10:40:01.000000Z"
HONEST_AT = "2026-11-14T10:20:00Z"  # after the fixture snapshot, before now
BUCKETS, TAGS = FX / "aws" / "s3-buckets.json", FX / "aws" / "s3-tags.json"
IAM, WIDE = FX / "aws" / "iam.json", FX / "aws" / "iam-wide.json"
K8S_FILE, AI_FILE = FX / "k8s" / "state.json", FX / "ai" / "inventory.json"
AWS = ["--aws-iam", str(IAM), "--aws-buckets", str(BUCKETS), "--aws-tags", str(TAGS)]
AWS_WIDE = ["--aws-iam", str(WIDE), *AWS[2:]]
K8S = ["--k8s", str(K8S_FILE)]
AI = ["--ai", str(AI_FILE)]
# kind -> (the source it writes, the argument of Pipeline.snapshot)
KINDS = {
    "aws": ("aws.state", (IAM, BUCKETS, TAGS)),
    "k8s": ("k8s.state", K8S_FILE),
    "ai": ("ai.inventory", AI_FILE),
    "github": ("github.state", GITHUB),
    "entra": ("entra.state", ENTRA),
}
LATER_THAN_NOW = "more than 10 minutes later than now"
TIME = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z"
# watch's line for a skipped record, which escapes Markdown as every line of v1's safe() does.
SKIPPED = markdown_safe(f"aws.cloudtrail record: dated {FUTURE_TS}, {LATER_THAN_NOW} ({NOW_TS})")
AGENT_PODS = {"find": "agent", "where": [], "related": [{"edge": "contains", "dir": "in", "to": "pod"}], "limit": 20}
REACH = ["--from", "agents/report-builder-5c2b", "--to", "agents/sentinel-agent-7d9f", "--port", "8080"]


def fresh(now=NOW):
    store = Store()
    return store, Pipeline(store, RULES, FixedClock(now))


def _ingest(db, *args, at=SNAPSHOT_AT, now=NOW):
    return cli(["ingest", "--db", db, "--now", now, "--at", at, *args])


def _findings(db, capsys, now=NOW):
    capsys.readouterr()
    assert cli(["findings", "--db", db, "--now", now]) == 0
    return capsys.readouterr().out


def _reach(db, now=NOW):
    return cli(["reach", "--db", db, "--now", now, *REACH])


def _ask(tmp_path, db, now=NOW):
    answer = tmp_path / "answer.json"
    answer.write_text(json.dumps({"query": AGENT_PODS, "note": "written by the test"}))
    return cli(["ask", "--db", db, "--now", now, "--question", "q", "--provider", "recorded", "--answer", str(answer)])


def _chain_db(tmp_path, capsys, name="chain.db"):
    db = str(tmp_path / name)
    assert _ingest(db, *AWS, *K8S, *AI) == 0
    capsys.readouterr()
    return db


def _model(store):
    """Everything a rule or a person reads, and the health of each source."""
    return {k: v for k, v in dump(store).items() if k in ("entities", "edges", "events", "findings", "incidents",
                                                           "sources")}


def _journal(store):
    return [(s["source"], s["at"], s["status"]) for s in store.snapshots()]


def _tables(db):
    """Every row of the model, of the health of its sources and of the snapshot journal."""
    store = Store(db)
    out = {t: [tuple(r) for r in store.db.execute(f"SELECT * FROM {t} ORDER BY 1, 2, 3")]
           for t in ("entities", "edges", "events", "findings", "incidents", "sources", "snapshots")}
    store.close()
    return out


def _not_current(source, last=None, now=None):
    return (f"source {source}: NOT CURRENT, its last applied snapshot is dated {last or FUTURE_TS}, {LATER_THAN_NOW}"
            f" ({now or NOW_TS}). When its facts held is not known: either the clock of this machine reads early, or"
            " the snapshot was dated wrongly, in which case the model is rebuilt by ingesting into a new database"
            " file.")


def _held(source, line):
    """A source line as findings prints it for a model of the recorded files: since slice 10c the
    model holds the account the AWS file names, and the line of aws.state ends by naming it."""
    return line.rstrip(".") + "; holds AWS account 111122223333." if source == "aws.state" else line


def _other_k8s(tmp_path, name="other-k8s.json"):
    """Another k8s snapshot: the fixture without its last item."""
    data = fixture("k8s/state.json")
    data["items"].pop()
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


def _truncated(tmp_path):
    path = tmp_path / "truncated.json"
    path.write_text('{"items": [')
    return ["--k8s", str(path)]


def _refused(pipe, **job):
    with pytest.raises(CollectorError) as stop:
        pipe.snapshot(**job)
    return stop.value


def _delete_at(time, n=930):
    ev = iam_event("DeleteRolePolicy")
    ev.update(eventTime=time, eventID=f"6f1c2a9e-0000-4000-8000-{n:012d}")
    return ev


def _inline(store):
    return sorted(store.entity(ROLE)["attrs"]["inline_policies"])


# --- the margin ----------------------------------------------------------------------------------

def test_margin_is_ten_minutes_and_a_time_at_the_margin_is_not_later_than_now():
    assert FUTURE_MARGIN_SECONDS == 600
    assert AT_MARGIN == shift(NOW, FUTURE_MARGIN_SECONDS)
    assert later_than_now(shift(AT_MARGIN, 0.000001), NOW_TS) and later_than_now(FUTURE_TS, NOW_TS)
    # Control: the margin itself, now, and any time before now.
    assert not later_than_now(AT_MARGIN, NOW_TS) and not later_than_now(NOW_TS, NOW_TS)
    assert not later_than_now(ts(SNAPSHOT_AT), NOW_TS)


# --- a snapshot dated later than now ---------------------------------------------------------------

def test_snapshot_dated_later_than_now_is_refused_with_both_times_and_the_next_honest_one_applies(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    before = _model(Store(db))
    assert _ingest(db, *AWS_WIDE, at=FUTURE) == 2
    out, err = capsys.readouterr()
    assert err == (f"collector failed: aws.state: the snapshot of aws.state is dated {FUTURE_TS}, {LATER_THAN_NOW}"
                   f" ({NOW_TS}); refused\n")
    assert out == ""  # no "opened", no "already in the model", and the source is not said to be stale
    store = Store(db)
    assert _model(store) == before
    assert store.source("aws.state")["last_success"] == ts(SNAPSHOT_AT)
    assert store.counters()["snapshot_future"] == 1
    assert FUTURE_TS not in [at for _, at, _ in _journal(store)]
    text = _findings(db, capsys)
    # The line names the account the AWS file names (slice 10c).
    assert f"- source aws.state: ok, last good run {ts(SNAPSHOT_AT)}; holds AWS account 111122223333.\n" in text
    assert "Snapshots refused" not in text and "2099" not in text
    # The history is rebuilt without it.
    assert all(c["time"] <= NOW_TS for e in history(store, RULES, NOW) for c in e["changes"])
    store.close()
    # The next honest snapshot applies as if the refused one had never come.
    assert _ingest(db, *AWS_WIDE, at=HONEST_AT) == 0
    store = Store(db)
    (opened,) = [f["finding_id"] for f in store.findings(status="open") if f["rule_id"] == "PATH-AI-001"]
    assert capsys.readouterr() == (f"opened 1, resolved 0 findings\nopened: {opened}\n", "")
    assert store.source("aws.state")["last_success"] == ts(HONEST_AT)
    assert "reports-read" in _inline(store)
    # Control: the same snapshot dated one second inside the margin, on a model like the first.
    control = _chain_db(tmp_path, capsys, "control.db")
    assert _ingest(control, *AWS_WIDE, at=INSIDE) == 0
    cstore = Store(control)
    (opened,) = [f["finding_id"] for f in cstore.findings(status="open") if f["rule_id"] == "PATH-AI-001"]
    assert capsys.readouterr() == (f"opened 1, resolved 0 findings\nopened: {opened}\n", "")
    assert cstore.source("aws.state")["last_success"] == INSIDE and "reports-read" in _inline(cstore)
    assert "snapshot_future" not in cstore.counters()


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_every_collector_refuses_a_snapshot_dated_later_than_now_and_takes_one_at_the_margin(kind):
    source, files = KINDS[kind]
    store, pipe = fresh()
    for n, at in enumerate((FUTURE_TS, OUTSIDE), 1):
        exc = _refused(pipe, **{kind: files}, at=at)
        assert str(exc) == f"{source}: the snapshot of {source} is dated {at}, {LATER_THAN_NOW} ({NOW_TS}); refused"
        # Not marked stale, and neither applied nor passed over as a refusal a script may ignore.
        assert exc.marked_stale is False
        assert exc.changes == {"opened": [], "resolved": [], "refused": [], "unchanged": [], "applied": [],
                               "unchecked": []}
        assert store.entities() == [] and store.edges() == [] and store.findings() == [] and store.sources() == []
        assert store.counters() == {"snapshot_future": n}
    assert _journal(store) == []
    # Control: the same files dated at the margin are applied, and the source is current.
    changes = pipe.snapshot(**{kind: files}, at=AT_MARGIN)
    assert changes["applied"] == [source] and changes["refused"] == []
    assert store.source(source)["status"] == "ok" and store.source(source)["last_success"] == AT_MARGIN
    assert store.entities(source=source) != []
    assert render.not_current(store, source, NOW_TS) == []


def test_refused_snapshot_dated_later_than_now_leaves_no_journal_entry_and_is_a_new_snapshot_later(tmp_path):
    at = "2026-11-14T11:00:00Z"
    store, pipe = fresh()
    _refused(pipe, k8s=K8S_FILE, at=at)
    assert _journal(store) == [] and store.counters() == {"snapshot_future": 1}
    assert "Snapshots refused" not in render.findings(store, NOW_TS)
    # Once the clock has reached its time, the same snapshot is simply a new one.
    pipe.clock.set(at)
    assert pipe.snapshot(k8s=K8S_FILE, at=at)["applied"] == ["k8s.state"]
    assert _journal(store) == [("k8s.state", ts(at), "applied")]
    assert store.snapshots()[0]["received_at"] == ts(at)
    assert pipe.snapshot(k8s=K8S_FILE, at=at)["unchanged"] == ["k8s.state"]
    assert "Snapshots refused" not in render.findings(store, ts(at))
    # A refused one says nothing of its time: another snapshot at that time is no conflict with it.
    other, opipe = fresh()
    _refused(opipe, k8s=K8S_FILE, at=at)
    opipe.clock.set(at)
    assert opipe.snapshot(k8s=_other_k8s(tmp_path), at=at)["applied"] == ["k8s.state"]
    assert _journal(other) == [("k8s.state", ts(at), "applied")]
    # Control: a snapshot refused as older than the last applied one still leaves its entry.
    r = opipe.snapshot(k8s=K8S_FILE, at=HONEST_AT)
    assert [x[:2] for x in r["refused"]] == [("k8s.state", "older")]
    assert _journal(other) == [("k8s.state", ts(HONEST_AT), "older"), ("k8s.state", ts(at), "applied")]
    assert f"Snapshots refused:\n- k8s.state taken at {ts(HONEST_AT)}: refused, older" in render.findings(other, ts(at))


def test_broken_export_dated_later_than_now_does_not_mark_the_source_failed(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    before = _model(Store(db))
    assert _ingest(db, *_truncated(tmp_path), at=FUTURE) == 2
    out, err = capsys.readouterr()
    assert err.startswith("collector failed: ") and err.count("\n") == 1 and "marked stale" not in err
    assert err.endswith(f" (the snapshot of k8s.state is dated {FUTURE_TS}, {LATER_THAN_NOW} ({NOW_TS});"
                        " nothing changed)\n")
    store = Store(db)
    assert _model(store) == before and store.source("k8s.state")["status"] == "ok"
    assert store.counters()["snapshot_future_failed"] == 1
    store.close()
    # So the next honest snapshot makes the source current, as it would had that export never come.
    assert _ingest(db, "--k8s", str(_other_k8s(tmp_path)), at=HONEST_AT) == 0
    assert Store(db).source("k8s.state")["last_success"] == ts(HONEST_AT)
    # Control: the same broken export dated inside the margin marks the source failed.
    control = _chain_db(tmp_path, capsys, "control.db")
    assert _ingest(control, *_truncated(tmp_path), at=INSIDE) == 2
    assert "its facts are now marked stale" in capsys.readouterr().err
    row = Store(control).source("k8s.state")
    assert (row["status"], row["last_attempt"], row["last_success"]) == ("failed", INSIDE, ts(SNAPSHOT_AT))


# --- a record dated later than now -------------------------------------------------------------------

def test_record_dated_later_than_now_is_skipped_and_counted_and_the_records_around_it_are_processed(tmp_path, capsys):
    put = iam_event("PutRolePolicy")
    put["requestParameters"]["policyName"] = "added-before"
    after = iam_event("PutRolePolicy")
    after["requestParameters"]["policyName"] = "added-after"
    after.update(eventID="6f1c2a9e-0000-4000-8000-000000000931", eventTime="2026-11-14T10:05:00Z")
    for n, time in enumerate((FUTURE, OUTSIDE)):
        (tmp_path / str(n)).mkdir()
        store, pipe = build(tmp_path / str(n))
        assert _inline(store) == ["kb-read", "reports-read"]
        future = _delete_at(time)
        results = [pipe.process(r) for r in (put, future, after)]
        assert [r["status"] for r in results] == ["processed", "unparseable", "processed"]
        assert results[1] == {"status": "unparseable",
                              "error": f"aws.cloudtrail record: dated {ts(time)}, {LATER_THAN_NOW} ({NOW_TS})"}
        counters = store.counters()
        assert (counters["unparseable"], counters["record_future"], counters["events"]) == (1, 1, 2)
        assert not store.has_event(event_id("aws.cloudtrail", future["eventID"])) and store.count_events() == 2
        assert [c["event_id"] for c in store.model_changes()] == [event_id("aws.cloudtrail", r["eventID"])
                                                                   for r in (put, after)]
        # The role holds what the two good records added, and still the policy the skipped one deletes.
        assert _inline(store) == ["added-after", "added-before", "kb-read", "reports-read"]
        assert "policy_changes" in store.entity(ROLE)["attrs"]
        assert "inline:reports-read" not in store.entity(ROLE)["attrs"]["policy_changes"]
    # The same from the command line: watch says so, counts it as skipped, and goes on.
    db = _chain_db(tmp_path, capsys)
    feed = tmp_path / "feed.ndjson"
    feed.write_text("".join(json.dumps(r) + "\n" for r in (put, _delete_at(FUTURE), after)))
    assert cli(["watch", "--db", db, "--now", NOW, "--input", str(feed)]) == 0
    err = capsys.readouterr().err
    assert f"skipped a record: {SKIPPED}\n" in err
    assert err.endswith("records read 3, duplicates 0, skipped 1\n")
    assert Store(db).count_events() == 2
    # Control: the same record one second inside the margin is applied: the policy is gone.
    (tmp_path / "c").mkdir()
    control, cpipe = build(tmp_path / "c")
    results = [cpipe.process(r) for r in (put, _delete_at(INSIDE), after)]
    assert [r["status"] for r in results] == ["processed"] * 3
    assert _inline(control) == ["added-after", "added-before", "kb-read"]
    assert control.count_events() == 3 and "record_future" not in control.counters()


def test_record_with_no_model_change_dated_later_than_now_is_processed_and_a_falco_alert_opens_its_detection(tmp_path):
    alert = next(e for e in chain() if e.get("rule") == "Read service account token")
    alert["time"] = "2099-01-01T00:00:00.123456789Z"
    read = get_object("sentinel-agent", "example-agent-kb")  # a plain CloudTrail read
    read["eventTime"] = FUTURE
    store, pipe = build(tmp_path)
    assert pipe.process(alert)["status"] == "processed"
    found = store.findings(kind="detection")
    assert [f["rule_id"] for f in found] == ["DET-RT-002"]
    assert (found[0]["first_seen"], found[0]["status"]) == ("2099-01-01T00:00:00.123456Z", "open")
    assert len(store.incidents()) == 1
    assert pipe.process(read)["status"] == "processed"
    assert store.count_events() == 2 and store.has_event(event_id("aws.cloudtrail", read["eventID"]))
    assert "record_future" not in store.counters() and "unparseable" not in store.counters()
    # Control: a record of that time that carries a model change is skipped, and changes nothing.
    assert pipe.process(_delete_at(FUTURE))["status"] == "unparseable"
    assert store.count_events() == 2 and store.counters()["record_future"] == 1
    assert _inline(store) == ["kb-read", "reports-read"]


def test_refusal_messages_are_built_from_parsed_times_not_from_the_text_given(tmp_path, capsys):
    # The same instant in a form the parser reads: another offset, and whitespace around it.
    given = "\n 2099-01-01T01:00:00+01:00\t"
    store, pipe = build(tmp_path)
    r = pipe.process(_delete_at(given))
    assert re.fullmatch(rf"aws\.cloudtrail record: dated {TIME}, {LATER_THAN_NOW} \({TIME}\)", r["error"])
    assert FUTURE_TS in r["error"] and "+01:00" not in r["error"]
    exc = _refused(pipe, k8s=_other_k8s(tmp_path), at=given)
    assert re.fullmatch(rf"k8s\.state: the snapshot of k8s\.state is dated {TIME}, {LATER_THAN_NOW} \({TIME}\);"
                        " refused", str(exc))
    assert FUTURE_TS in str(exc) and "+01:00" not in str(exc)
    # A time with an escape or a line of its own in it is no time: the record takes the path of
    # any record that cannot be read, which escapes its text, and no line is forged.
    hostile = "2099-01-01T00:00:00Z\x1b[2J\nsource aws.state: ok"
    bad = pipe.process(_delete_at(hostile, 932))
    assert bad["status"] == "unparseable" and "dated" not in bad["error"]
    feed = tmp_path / "feed.ndjson"
    feed.write_text(json.dumps(_delete_at(hostile, 933)) + "\n" + json.dumps(_delete_at(given, 934)) + "\n")
    db = _chain_db(tmp_path, capsys)
    assert cli(["watch", "--db", db, "--now", NOW, "--input", str(feed)]) == 0
    err = capsys.readouterr().err
    assert "\x1b" not in err and err.count("\n") == 3 and "\nsource aws.state" not in err
    assert err.splitlines()[1] == f"skipped a record: {SKIPPED}"
    with pytest.raises(ValueError):
        pipe.snapshot(k8s=K8S_FILE, at=hostile)
    # Control: the same forms of a time that is not later than now are taken.
    assert pipe.process(_delete_at("\n 2026-11-14T11:20:00+01:00\t", 935))["status"] == "processed"
    assert _inline(store) == ["kb-read"]


# --- a model that already holds a snapshot dated later than now -----------------------------------------

def test_model_holding_a_snapshot_dated_later_than_now_says_so_and_counts_as_not_current(tmp_path, capsys):
    words = _not_current("k8s.state")
    assert "\n" not in words and len(re.findall(TIME, words)) == 2
    db = _chain_db(tmp_path, capsys)
    _ingest(db, *K8S, at=FUTURE, now=FUTURE)  # as a host whose clock read 2099 left it
    assert f"- {words}\n" in _findings(db, capsys)
    assert _reach(db) == 2
    out = capsys.readouterr().out
    assert out.startswith(f"note: {words}\nnote: the answer below is the one the last good snapshot of k8s.state gives")
    assert _ask(tmp_path, db) == 2
    out = capsys.readouterr().out
    assert f"note: {words}\n" in out and "counts as not evaluated" in out
    # The same snapshot sent again proves nothing, and says so.
    assert _ingest(db, *K8S, at=FUTURE) == 2
    assert LATER_THAN_NOW in capsys.readouterr().err
    store = Store(db)
    assert store.is_stale(store.entity(POD), NOW_TS) and render.not_current(store, "k8s.state", NOW_TS) == [words]
    assert not store.is_stale(store.entity(ROLE), NOW_TS)  # another collector's fact
    # Control: a healthy model's lines and exit codes are as they were.
    control = _chain_db(tmp_path, capsys, "control.db")
    text = _findings(control, capsys)
    assert f"- source k8s.state: ok, last good run {ts(SNAPSHOT_AT)}\n" in text and "NOT CURRENT" not in text
    assert _reach(control) == 0
    assert capsys.readouterr().out.startswith("allowed: ")
    assert _ask(tmp_path, control) == 0
    assert "note:" not in capsys.readouterr().out
    assert _ingest(control, *K8S) == 0
    assert capsys.readouterr() == ("k8s.state: this snapshot is already in the model; nothing changed\n"
                                   "opened 0, resolved 0 findings\n", "")
    cstore = Store(control)
    assert not cstore.is_stale(cstore.entity(POD), NOW_TS) and render.not_current(cstore, "k8s.state", NOW_TS) == []


def test_model_dated_later_than_the_clock_is_not_rewritten_and_reads_normally_once_the_clock_is_right(tmp_path, capsys):
    # A model whose every snapshot is dated 2099, read by a machine whose clock says 2026: either
    # the clock reads early or the snapshots were dated wrongly, and the tool cannot tell which.
    db = str(tmp_path / "early.db")
    assert _ingest(db, *AWS, *K8S, *AI, at=FUTURE, now=FUTURE) == 0
    capsys.readouterr()
    written = _tables(db)
    assert [(s[0], s[1], s[3]) for s in written["snapshots"]] == [(n, FUTURE_TS, "applied") for n in
                                                                  ("ai.inventory", "aws.state", "k8s.state")]
    text = _findings(db, capsys)
    for source in ("aws.state", "k8s.state", "ai.inventory"):
        assert f"- {_held(source, _not_current(source))}\n" in text
    assert _reach(db) == 2
    assert f"note: {_not_current('k8s.state')}\n" in capsys.readouterr().out
    assert _ask(tmp_path, db) == 2
    assert f"note: {_not_current('k8s.state')}\n" in capsys.readouterr().out
    assert _ingest(db, *K8S, at=FUTURE) == 2  # the same snapshot again
    assert LATER_THAN_NOW in capsys.readouterr().err
    assert _tables(db) == written
    # An honest snapshot older than the one dated 2099 is refused as older, as any older one is.
    # Applying it would throw away true data whenever it is the clock that is wrong.
    assert _ingest(db, "--k8s", str(_other_k8s(tmp_path)), at=HONEST_AT) == 3
    out, err = capsys.readouterr()
    assert err == (f"snapshot refused: k8s.state: is older than the last applied snapshot of k8s.state, taken at"
                   f" {FUTURE_TS}; nothing changed\n")
    after = _tables(db)
    added = [s for s in after["snapshots"] if s not in written["snapshots"]]
    assert [(s[0], s[1], s[3]) for s in added] == [("k8s.state", ts(HONEST_AT), "older")]
    # Nothing else is touched: every row of every table is as it was, and the journal only gained that entry.
    assert {**after, "snapshots": [s for s in after["snapshots"] if s not in added]} == written
    # Nor does a broken export of an honest time mark the source failed.
    assert _ingest(db, *_truncated(tmp_path), at=HONEST_AT) == 2
    assert "older than the last applied snapshot of k8s.state; nothing changed" in capsys.readouterr().err
    assert _tables(db) == after
    # With the clock past the snapshots' time the same model reads normally, and nothing was rewritten.
    later = "2099-01-01T00:20:00Z"
    text = _findings(db, capsys, now=later)
    for source in ("aws.state", "k8s.state", "ai.inventory"):
        assert f"- {_held(source, f'source {source}: ok, last good run {FUTURE_TS}')}\n" in text
    assert "NOT CURRENT" not in text
    assert _reach(db, now=later) == 0
    assert capsys.readouterr().out.startswith("allowed: ")
    assert _ask(tmp_path, db, now=later) == 0
    assert "note:" not in capsys.readouterr().out
    assert _tables(db) == after
    store = Store(db)
    assert not store.is_stale(store.entity(POD), ts(later)) and store.is_stale(store.entity(POD), NOW_TS)
    # Control: a model written and read under one clock refuses the same older snapshot the same way.
    control = _chain_db(tmp_path, capsys, "control.db")
    assert _ingest(control, "--k8s", str(_other_k8s(tmp_path)), at="2026-11-14T09:50:00Z") == 3
    assert "is older than the last applied snapshot of k8s.state" in capsys.readouterr().err


# --- found by the review of 2026-12-11 -------------------------------------------------------------------

def test_history_of_a_model_dated_later_than_the_clock_replays_every_snapshot_it_holds(tmp_path, capsys):
    # The journal holds only snapshots the model admitted, so the history replays each of them
    # whatever the clock reads now: it shows what the model holds, beside the NOT CURRENT lines.
    db = str(tmp_path / "early.db")
    assert _ingest(db, *AWS_WIDE, *K8S, *AI, at=FUTURE, now=FUTURE) == 0
    later = "2099-01-01T00:20:00Z"
    store = Store(db)
    open_ids = sorted(f["finding_id"] for f in store.findings(status="open"))
    assert len(open_ids) == 5

    def changes(now):
        return sorted((e["finding"]["finding_id"], [(c["time"], c["change"]) for c in e["changes"]])
                      for e in history(store, RULES, now))

    assert changes(NOW) == changes(later) == [(fid, [(FUTURE_TS, "opened")]) for fid in open_ids]
    store.close()
    capsys.readouterr()
    assert cli(["findings", "--db", db, "--now", NOW, "--history"]) == 0
    text = capsys.readouterr().out
    assert f"- {_not_current('k8s.state')}\n" in text
    section = text.split("History (data time", 1)[1]
    assert "- none" not in section
    assert section.count(f"  {FUTURE_TS} opened by snapshot of aws.state,k8s.state,ai.inventory\n") == 5
    # Control: a snapshot refused at ingest as dated later than now is in neither the journal nor the history.
    assert _ingest(db, "--k8s", str(_other_k8s(tmp_path)), at="2100-01-01T00:00:00Z", now=later) == 2
    capsys.readouterr()
    store = Store(db)
    assert "2100" not in str(_journal(store))
    assert changes(NOW) == [(fid, [(FUTURE_TS, "opened")]) for fid in open_ids]


def _broken_k8s(tmp_path, name):
    """The k8s fixture with one pod whose spec is not an object, so the collector names the pod."""
    data = fixture("k8s/state.json")
    pod = next(i for i in data["items"] if i["kind"] == "Pod")
    pod["metadata"]["name"], pod["spec"] = name, "not an object"
    path = tmp_path / f"broken-{len(name)}.json"
    path.write_text(json.dumps(data))
    return ["--k8s", str(path)]


@pytest.mark.parametrize("case", ["future", "older"])
def test_a_long_name_in_a_broken_export_cannot_push_the_reason_out_of_the_line(tmp_path, capsys, case):
    # The collector's words quote the pod's name. Where a reason follows them (dated later than now;
    # older than the last snapshot), they are cut first, so the one line ingest prints keeps the reason.
    at, reason = {"future": (FUTURE, f"(the snapshot of k8s.state is dated {FUTURE_TS}, {LATER_THAN_NOW}"
                                     f" ({NOW_TS}); nothing changed)"),
                  "older": ("2026-11-14T09:00:00Z",
                            "(older than the last applied snapshot of k8s.state; nothing changed)")}[case]
    db = _chain_db(tmp_path, capsys)
    before = _model(Store(db))
    hostile = "x" * 1200 + "\n- source k8s.state: ok\x1b[2J"
    assert _ingest(db, *_broken_k8s(tmp_path, hostile), at=at) == 2
    err = capsys.readouterr().err
    assert err.startswith("collector failed: k8s: Pod 'xxx") and err.endswith(f"xxx {reason}\n")
    assert err.count("\n") == 1 and "\x1b" not in err and "marked stale" not in err
    store = Store(db)
    assert _model(store) == before and store.source("k8s.state")["status"] == "ok"
    store.close()
    # Control: a name the limit does not reach is shown whole, with the collector's words after it.
    assert _ingest(db, *_broken_k8s(tmp_path, "evil\n- source k8s.state: ok"), at=at) == 2
    assert capsys.readouterr().err == (f"collector failed: k8s: Pod 'evil\\n- source k8s.state: ok' has a bad spec"
                                       f" {reason}\n")


def test_a_clock_near_the_end_of_the_time_range_is_no_error(tmp_path, capsys):
    end, now = "9999-12-31T23:59:59.999999Z", ts("9999-12-31T23:55:00Z")
    assert not later_than_now(end, now) and later_than_now(end, ts("9999-12-31T23:49:00Z"))
    db = str(tmp_path / "end.db")
    assert _ingest(db, *K8S, at="9999-12-31T23:59:00Z", now=now) == 0
    store = Store(db)
    opened = sorted(f["finding_id"] for f in store.findings(status="open"))
    store.close()
    assert capsys.readouterr() == ("opened 3, resolved 0 findings\n" + "".join(f"opened: {i}\n" for i in opened), "")
    text = _findings(db, capsys, now=now)
    assert "- source k8s.state: ok, last good run 9999-12-31T23:59:00.000000Z\n" in text
    # Control: a snapshot more than ten minutes past such a now is still refused.
    assert _ingest(db, "--k8s", str(_other_k8s(tmp_path)), at=end, now="9999-12-31T23:45:00Z") == 2
    assert capsys.readouterr().err == (f"collector failed: k8s.state: the snapshot of k8s.state is dated {end},"
                                       f" {LATER_THAN_NOW} (9999-12-31T23:45:00.000000Z); refused\n")


def test_a_kept_fact_of_a_source_whose_last_snapshot_is_dated_later_than_now_is_stale(tmp_path):
    # A list the export leaves out keeps its entities as last read (slice 8a), with their own honest
    # time. They are facts of the same source, so they count as stale with the rest of it.
    alice = {"Path": "/", "UserName": "alice", "UserId": "EXAMPLE-USER-ALICE", "GroupList": [], "Tags": [],
             "Arn": "arn:aws:iam::111122223333:user/alice", "CreateDate": "2026-09-01T12:00:00+00:00",
             "AttachedManagedPolicies": []}
    uid = "aws:iam_user:arn:aws:iam::111122223333:user/alice"
    lacking = fixture("aws/iam-wide.json")
    del lacking["UserDetailList"]
    path = tmp_path / "lacking.json"
    path.write_text(json.dumps(lacking))
    for when, stale in ((FUTURE, True), (HONEST_AT, False)):
        (tmp_path / when[:4]).mkdir()
        store, pipe = build(tmp_path / when[:4], edit_iam=lambda data: data.update(UserDetailList=[alice]))
        pipe.clock.set(when)  # a host whose clock read 2099 wrote the first model
        pipe.snapshot(aws=(path, BUCKETS, TAGS), at=when)
        user = store.entity(uid)
        assert user is not None and user["last_seen"] == ts(SNAPSHOT_AT)
        # Read under the right clock. Control: the same export dated honestly keeps the user current.
        assert store.is_stale(user, NOW_TS) is stale and store.is_stale(store.entity(ROLE), NOW_TS) is stale


def test_ingest_help_names_the_refusal_of_a_snapshot_dated_later_than_now(capsys):
    with pytest.raises(SystemExit):
        cli(["ingest", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    epilog = text[text.index("exit status: "):]
    assert "a snapshot dated later than now is refused with exit status 2 and changes nothing" in epilog
    # Control: the code of the other refusals, which a script may pass over, is still 3.
    assert "3 a snapshot was refused," in epilog


def test_a_failed_source_whose_last_snapshot_is_dated_later_than_now_reads_as_failed(tmp_path, capsys):
    # The failure is the newest thing known of the source: its line names it first.
    db = _chain_db(tmp_path, capsys)
    _ingest(db, *K8S, at=FUTURE, now=FUTURE)  # as a host whose clock read 2099 left it
    later = "2099-01-01T01:00:00Z"
    assert _ingest(db, *_truncated(tmp_path), at=later, now=later) == 2
    capsys.readouterr()
    row = Store(db).source("k8s.state")
    assert (row["status"], row["last_success"]) == ("failed", FUTURE_TS)
    line = next(x for x in render.sources(Store(db), NOW_TS) if x.startswith("- source k8s.state"))
    assert line.startswith(f"- source k8s.state: FAILED at {ts(later)}: ") and "NOT CURRENT" not in line
    # Control: without the failure the same model reads NOT CURRENT.
    control = _chain_db(tmp_path, capsys, "control.db")
    _ingest(control, *K8S, at=FUTURE, now=FUTURE)
    assert f"- {_not_current('k8s.state')}" in render.sources(Store(control), NOW_TS)


def test_a_held_change_record_dated_later_than_now_sent_again_is_skipped_as_such_not_as_a_duplicate(tmp_path):
    # A model written before slice 8b, or under a clock that read late, can hold such a record. Sent
    # again under the right clock it is skipped for its time, which is what is wrong with it.
    store, pipe = build(tmp_path)
    record = _delete_at(FUTURE)
    pipe.clock.set(FUTURE)
    assert pipe.process(record)["status"] == "processed"
    pipe.clock.set(NOW)
    r = pipe.process(record)
    assert r == {"status": "unparseable",
                 "error": f"aws.cloudtrail record: dated {FUTURE_TS}, {LATER_THAN_NOW} ({NOW_TS})"}
    assert "duplicates" not in store.counters() and store.counters()["record_future"] == 1
    # Control: under a clock past its time it is a duplicate, as any record sent twice.
    pipe.clock.set("2099-01-01T00:20:00Z")
    assert pipe.process(record)["status"] == "duplicate" and store.counters()["duplicates"] == 1


def test_a_skipped_record_dated_later_than_now_stays_counted_when_it_ends_the_feed(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    feed = tmp_path / "feed.ndjson"
    feed.write_text(json.dumps(_delete_at(FUTURE)) + "\n")
    assert cli(["watch", "--db", db, "--now", NOW, "--input", str(feed)]) == 0
    assert capsys.readouterr().err.endswith("records read 1, duplicates 0, skipped 1\n")
    counters = Store(db).counters()
    assert (counters["record_future"], counters["unparseable"]) == (1, 1)
    # Control: the same record inside the margin is processed, and neither counter is written.
    feed.write_text(json.dumps(_delete_at(INSIDE, 931)) + "\n")
    assert cli(["watch", "--db", db, "--now", NOW, "--input", str(feed)]) == 0
    counters = Store(db).counters()
    assert (counters["record_future"], counters["unparseable"], counters["events"]) == (1, 1, 1)
