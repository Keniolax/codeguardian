"""A model that holds an IAM change record dated later than the clock (slice 8n).

Slice 8b skips such a record when it arrives. A model that already holds one said nothing: one
written before slice 8b, or by a host whose clock read late. The change is newer than every later
snapshot, so collectors/aws.py applies it again over each, and every source line read `ok`. Now,
while the model holds an applied change record dated later than the clock by more than the margin,
aws.state reads NOT CURRENT, in the words slice 8b uses for a snapshot, with the record's time. The
facts of aws.state and aws.cloudtrail count as stale, and the reads that rest on them exit 2.
Nothing in the model is rewritten: when the clock passes the record's time, the source reads as it
did. Each claim has a control. Every test here, and every parametrized case, must have a mutant in
tests/mutants.py.
"""

import fnmatch
import json
import sqlite3

from codeguardian.cli import main as cli
from codeguardian.v2 import machine, render
from codeguardian.v2.schema import ts
from codeguardian.v2.store import Store
from test_v2_console import _read
from v2_helpers import AGENT, ENTRA, FINANCE, FX, GCP_QUIET, GITHUB, NOW, POD, ROLE, SNAPSHOT_AT, build, iam_event

NOW_TS = ts(NOW)
FUTURE = "2099-01-01T00:00:00Z"
LATE_CLOCK = "2099-01-01T00:05:00Z"  # the clock of a host that read late, under which the record was applied
INSIDE = "2026-11-14T10:39:59Z"  # now + 9 min 59 s: inside the margin
AT_MARGIN = "2026-11-14T10:40:00Z"  # now + 10 min, the last time that is not later than now
OUTSIDE = "2026-11-14T10:40:01Z"  # now + 10 min 1 s
HONEST_AT = "2026-11-14T10:20:00Z"  # an honest AWS snapshot after the fixture's, before now
BUCKETS, TAGS = FX / "aws" / "s3-buckets.json", FX / "aws" / "s3-tags.json"
WIDE = FX / "aws" / "iam-wide.json"
AWS = ["--aws-iam", str(WIDE), "--aws-buckets", str(BUCKETS), "--aws-tags", str(TAGS)]
REST = ["--k8s", str(FX / "k8s" / "state.json"), "--ai", str(FX / "ai" / "inventory.json"), "--github", str(GITHUB),
        "--entra", str(ENTRA), "--gcp", str(GCP_QUIET)]
OTHERS = ("k8s.state", "ai.inventory", "github.state", "entra.state", "gcp.state")
ANSWER = FX / "ask-answer.json"  # sensitive buckets and the roles with a permission edge to them: aws.state
AGENT_PODS = {"find": "agent", "where": [], "related": [{"edge": "contains", "dir": "in", "to": "pod"}], "limit": 20}
REACH = ["--from", "agents/report-builder-5c2b", "--to", "agents/sentinel-agent-7d9f", "--port", "8080"]


def line(record=FUTURE, now=NOW):
    """The words of slice 8b's line on a snapshot dated later than now, for a change record."""
    return (f"source aws.state: NOT CURRENT, an IAM change record applied to its facts is dated {ts(record)}, more"
            f" than 10 minutes later than now ({ts(now)}). When its facts held is not known: either the clock of this"
            " machine reads early, or the record was dated wrongly, in which case the model is rebuilt by ingesting"
            " into a new database file.")


def held(source_line):
    """A source line of aws.state as findings prints it for these models: since slice 10c the model
    holds the account that the AWS file names, and the line ends by naming it."""
    return source_line.rstrip(".") + "; holds AWS account 111122223333."


def _delete(time, n=940, policy="reports-read"):
    ev = iam_event("DeleteRolePolicy")
    ev.update(eventTime=time, eventID=f"6f1c2a9e-0000-4000-8000-{n:012d}")
    ev["requestParameters"]["policyName"] = policy
    return ev


def _watch(db, tmp_path, records, now):
    feed = tmp_path / "feed.ndjson"
    feed.write_text("".join(json.dumps(r) + "\n" for r in records))
    return cli(["watch", "--db", str(db), "--now", now, "--input", str(feed)])


def _model(tmp_path, capsys, record, clock=LATE_CLOCK, name="m.db"):
    """The chain's six sources at the fixture's time; the chain's own PutRolePolicy (10:00) and a
    DeleteRolePolicy dated `record`, both applied under `clock`; then an honest AWS snapshot under
    the right clock. The honest record is applied too, so the newest one is the one that counts.
    Returns the database and what that last ingest printed and exited with."""
    db = tmp_path / name
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", SNAPSHOT_AT, *AWS, *REST]) == 0
    assert _watch(db, tmp_path, [iam_event("PutRolePolicy"), _delete(record)], clock) == 0
    assert capsys.readouterr().err == "records read 2, duplicates 0, skipped 0\n"
    code = cli(["ingest", "--db", str(db), "--now", NOW, "--at", HONEST_AT, *AWS])
    out, err = capsys.readouterr()
    return db, code, out, err


def _findings(db, capsys, now=NOW, *more):
    capsys.readouterr()
    code = cli(["findings", "--db", str(db), "--now", now, *more])
    return code, capsys.readouterr().out


def _source_lines(text):
    return {ln.split()[2].rstrip(":"): ln[2:] for ln in text.split("\n") if ln.startswith("- source ")}


def _ask(db, tmp_path, capsys, query=None, now=NOW):
    answer = ANSWER
    if query is not None:
        answer = tmp_path / "answer.json"
        answer.write_text(json.dumps({"query": query, "note": "written by the test"}))
    capsys.readouterr()
    code = cli(["ask", "--db", str(db), "--now", now, "--question", "q", "--provider", "recorded",
                "--answer", str(answer)])
    return code, capsys.readouterr().out


def _tables(db):
    """Every row of every table of the model, the journal and the settings included."""
    con = sqlite3.connect(db)
    try:
        names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {t: sorted(map(tuple, con.execute(f"SELECT * FROM {t}"))) for t in names}
    finally:
        con.close()


def _inline(db):
    store = Store(str(db))
    try:
        return sorted(store.entity(ROLE)["attrs"]["inline_policies"])
    finally:
        store.close()


# --- the probe of the WAITING.md entry --------------------------------------------------------------------

def test_a_model_holding_an_applied_change_record_dated_later_than_now_reads_aws_state_not_current(tmp_path, capsys):
    db, code, out, err = _model(tmp_path, capsys, FUTURE)
    # The honest snapshot is applied, and the record stays on top of it, as before: nothing is rewritten.
    assert _inline(db) == ["kb-read"]
    # But it says so, in the words of a snapshot dated later than now, and exits 2 as for one.
    assert code == 2 and err == ""
    assert out == (f"note: {render.term(line())}\nnote: aws.state was applied, but its facts may not hold now\n"
                   "opened 0, resolved 0 findings\n")
    code, text = _findings(db, capsys)
    lines = _source_lines(text)
    assert code == 0 and lines["aws.state"] == held(line())
    assert all(lines[name].startswith(f"source {name}: ok, last good run ") for name in OTHERS)
    # Control: the same record dated one second inside the margin. It is applied as well, and the source holds.
    cdb, ccode, cout, cerr = _model(tmp_path, capsys, INSIDE, name="control.db")
    assert _inline(cdb) == ["kb-read"]
    assert (ccode, cout, cerr) == (0, "opened 0, resolved 0 findings\n", "")
    clines = _source_lines(_findings(cdb, capsys)[1])
    assert clines["aws.state"] == held(f"source aws.state: ok, last good run {ts(HONEST_AT)}")
    assert all(clines[name] == lines[name] for name in OTHERS)


def test_a_record_one_second_past_the_margin_counts_and_one_at_the_margin_does_not(tmp_path, capsys):
    # A clock ten minutes and a second late is enough; the record's own time is named.
    db, code, out, _ = _model(tmp_path, capsys, OUTSIDE, clock=OUTSIDE)
    assert code == 2 and f"note: {render.term(line(OUTSIDE))}\n" in out
    assert _source_lines(_findings(db, capsys)[1])["aws.state"] == held(line(OUTSIDE))
    # Control: at the margin itself the record is not later than now, as for a snapshot (slice 8b).
    cdb, ccode, cout, _ = _model(tmp_path, capsys, AT_MARGIN, clock=AT_MARGIN, name="control.db")
    assert (ccode, cout) == (0, "opened 0, resolved 0 findings\n")
    assert _source_lines(_findings(cdb, capsys)[1])["aws.state"] == held(f"source aws.state: ok, last good run {ts(HONEST_AT)}")


# --- its facts count as stale ------------------------------------------------------------------------------

def test_its_facts_and_those_of_aws_cloudtrail_count_as_stale_and_the_facts_of_other_sources_do_not(tmp_path):
    for record, stale in ((FUTURE, True), (INSIDE, False)):
        (tmp_path / record[:4]).mkdir()
        store, pipe = build(tmp_path / record[:4])
        pipe.clock.set(LATE_CLOCK)
        assert pipe.process(_delete(record))["status"] == "processed"
        pipe.clock.set(NOW)
        pipe.snapshot(aws=(WIDE, BUCKETS, TAGS), at=HONEST_AT)
        written = [e for e in store.edges(etype="has_permission") if e["source"] == "aws.cloudtrail"]
        assert written and all(e["src"] == ROLE for e in written)
        # The role, a bucket, and the edges the record wrote, read under the right clock.
        assert store.is_stale(store.entity(ROLE), NOW_TS) is stale
        assert store.is_stale(store.entity(FINANCE), NOW_TS) is stale
        assert all(store.is_stale(e, NOW_TS) is stale for e in written)
        # Control: a fact of another collector is current either way.
        assert not store.is_stale(store.entity(POD), NOW_TS) and not store.is_stale(store.entity(AGENT), NOW_TS)
        assert store.change_later_than_now("aws.state", NOW_TS) == (ts(record) if stale else None)
        # Only aws.state takes change records: no other collector reads one, whatever it is asked.
        assert all(store.change_later_than_now(name, NOW_TS) is None for name in (*OTHERS, "aws.cloudtrail"))


def test_a_finding_on_its_facts_says_stale_and_the_same_finding_under_the_control_does_not(tmp_path, capsys):
    deployer = "aws:iam\\_role:arn:aws:iam::111122223333:role/deployer"
    for record, noted in ((FUTURE, True), (INSIDE, False)):
        db, *_ = _model(tmp_path, capsys, record, name=f"{record[:4]}.db")
        text = _findings(db, capsys)[1]
        block = text[text.index("POST-IAM-001 v1"):]
        block = block[:block.index("\n- [")]
        assert (f"note: stale: {deployer} not confirmed recently" in block) is noted


# --- the reads that rest on its facts ----------------------------------------------------------------------

def test_the_reads_that_rest_on_its_facts_exit_2_and_the_reads_that_do_not_exit_as_before(tmp_path, capsys):
    db, *_ = _model(tmp_path, capsys, FUTURE)
    cdb, *_ = _model(tmp_path, capsys, INSIDE, name="control.db")
    # ask: a question about the roles that can read a sensitive bucket rests on aws.state.
    code, out = _ask(db, tmp_path, capsys)
    assert code == 2 and out.startswith(f"note: {render.term(line())}\n")
    ccode, cout = _ask(cdb, tmp_path, capsys)
    assert ccode == 0 and "note:" not in cout
    # Control: a question about pods and their agents rests on k8s.state and ai.inventory only.
    assert _ask(db, tmp_path, capsys, AGENT_PODS) == _ask(cdb, tmp_path, capsys, AGENT_PODS)
    assert _ask(db, tmp_path, capsys, AGENT_PODS)[0] == 0
    # reach rests on k8s.state only.
    for model in (db, cdb):
        capsys.readouterr()
        assert cli(["reach", "--db", str(model), "--now", NOW, *REACH]) == 0
        assert capsys.readouterr().out.startswith("allowed: ")
    # findings --strict: every other source is current, so the record alone makes it exit 2.
    assert _findings(db, capsys, NOW, "--strict")[0] == 2
    assert _findings(cdb, capsys, NOW, "--strict")[0] == 0
    store, control = Store(str(db)), Store(str(cdb))
    assert render.not_current(store, "aws.state", NOW_TS) == [line()]
    assert render.not_current(control, "aws.state", NOW_TS) == []
    assert all(render.not_current(store, name, NOW_TS) == [] for name in OTHERS)


def test_the_json_names_the_records_time_and_the_state_of_a_time_later_than_now(tmp_path, capsys):
    db, *_ = _model(tmp_path, capsys, FUTURE)
    cdb, *_ = _model(tmp_path, capsys, INSIDE, name="control.db")
    code, out = _findings(db, capsys, NOW, "--format", "json")
    doc = json.loads(out)
    entries = {s["name"]: s for s in doc["sources"]}
    aws = entries["aws.state"]
    assert (aws["state"], aws["current"], aws["change_later_than_now"]) == ("later_than_now", False, ts(FUTURE))
    assert aws["last_success"] == ts(HONEST_AT) and doc["sources_current"] is False
    assert all(entries[name]["current"] and entries[name]["change_later_than_now"] is None for name in OTHERS)
    # The same entry in the HTTP API's sources and in the MCP server's: both read machine.source_entry.
    assert machine.source_entry(Store(str(db)), "aws.state", NOW_TS) == aws
    # Control: the record inside the margin; the field is null and the source current.
    centry = machine.source_entry(Store(str(cdb)), "aws.state", NOW_TS)
    assert (centry["state"], centry["current"], centry["change_later_than_now"]) == ("current", True, None)


# --- nothing is rewritten ----------------------------------------------------------------------------------

def test_nothing_is_rewritten_and_aws_state_reads_as_it_did_once_the_clock_passes_the_record(tmp_path, capsys):
    # A record dated half an hour after now, applied by a host whose clock read half an hour late.
    record = "2026-11-14T11:00:00Z"
    db, code, _, _ = _model(tmp_path, capsys, record, clock=record)
    assert code == 2
    written = _tables(db)
    ok = held(f"source aws.state: ok, last good run {ts(HONEST_AT)}")
    assert _source_lines(_findings(db, capsys)[1])["aws.state"] == held(line(record))
    assert _ask(db, tmp_path, capsys)[0] == 2
    assert _findings(db, capsys, NOW, "--format", "json")[0] == 0
    assert _findings(db, capsys, NOW, "--history")[0] == 0
    # One microsecond before the margin is passed it still holds; at the margin it reads as it did.
    before = "2026-11-14T10:50:00.000001Z"
    lines = _source_lines(_findings(db, capsys, "2026-11-14T10:49:59.999999Z")[1])
    assert lines["aws.state"] == held(line(record, "2026-11-14T10:49:59.999999Z"))
    lines = _source_lines(_findings(db, capsys, "2026-11-14T10:50:00Z")[1])
    assert lines["aws.state"] == ok
    assert _source_lines(_findings(db, capsys, before)[1])["aws.state"] == ok
    assert _ask(db, tmp_path, capsys, now="2026-11-14T10:50:00Z")[0] == 0
    # Not one row of the model, of its journal or of its settings was changed by any of it.
    assert _tables(db) == written
    # Control: the model with the record inside the margin reads, at the earlier clock, as this one at the later.
    cdb, *_ = _model(tmp_path, capsys, INSIDE, name="control.db")
    assert _source_lines(_findings(cdb, capsys)[1])["aws.state"] == ok


# --- only an applied record counts -------------------------------------------------------------------------

def test_a_record_held_for_a_role_the_model_lacks_counts_once_a_snapshot_brings_the_role(tmp_path, capsys):
    iam = json.loads(WIDE.read_text())
    iam["RoleDetailList"] = [r for r in iam["RoleDetailList"] if r["RoleName"] != "sentinel-agent"]
    lacking = tmp_path / "lacking.json"
    lacking.write_text(json.dumps(iam))
    db = tmp_path / "m.db"
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", SNAPSHOT_AT, "--aws-iam", str(lacking), *AWS[2:],
                *REST]) == 0
    assert _watch(db, tmp_path, [_delete(FUTURE)], LATE_CLOCK) == 0
    store = Store(str(db))
    assert [c["status"] for c in store.model_changes()] == ["pending"]
    store.close()
    # Held, it has changed nothing yet: the source holds.
    assert _source_lines(_findings(db, capsys)[1])["aws.state"] == held(f"source aws.state: ok, last good run {ts(SNAPSHOT_AT)}")
    # A snapshot that brings the role applies it, and from then on the model holds it.
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", HONEST_AT, *AWS]) == 2
    assert f"note: {render.term(line())}\n" in capsys.readouterr().out
    store = Store(str(db))
    assert [c["status"] for c in store.model_changes()] == ["applied"]
    store.close()
    assert _source_lines(_findings(db, capsys)[1])["aws.state"] == held(line())


def test_a_record_that_could_not_be_ordered_marks_its_role_and_leaves_the_source_current(tmp_path, capsys):
    # A DeleteRolePolicy that names no policy cannot be ordered: it marks the role as not evaluated, with
    # its time, and applies nothing. The mark already reads as not known, and the source holds.
    nameless = _delete(FUTURE)
    del nameless["requestParameters"]["policyName"]
    db = tmp_path / "m.db"
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", SNAPSHOT_AT, *AWS, *REST]) == 0
    assert _watch(db, tmp_path, [nameless], LATE_CLOCK) == 0
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", HONEST_AT, *AWS]) == 0
    store = Store(str(db))
    assert [c["status"] for c in store.model_changes()] == ["not_evaluated"]
    assert [m["time"] for m in store.entity(ROLE)["attrs"]["change_markers"]] == [ts(FUTURE)]
    store.close()
    lines = _source_lines(_findings(db, capsys)[1])
    assert lines["aws.state"] == held(f"source aws.state: ok, last good run {ts(HONEST_AT)}")
    # Control: the same record with its policy named is applied, and the source is not current.
    cdb, *_ = _model(tmp_path, capsys, FUTURE, name="control.db")
    assert _source_lines(_findings(cdb, capsys)[1])["aws.state"] == held(line())


# --- where the line stands among the others ----------------------------------------------------------------

def test_a_failed_run_and_a_snapshot_dated_later_than_now_are_named_first_and_the_record_before_stale(tmp_path, capsys):
    # A failed export of aws.state is named as such, as for a snapshot dated later than now (slice 8b).
    db, *_ = _model(tmp_path, capsys, FUTURE)
    broken = tmp_path / "broken.json"
    broken.write_text('{"RoleDetailList": [')
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", "2026-11-14T10:25:00Z", "--aws-iam", str(broken),
                *AWS[2:]]) == 2
    capsys.readouterr()
    assert _source_lines(_findings(db, capsys)[1])["aws.state"].startswith("source aws.state: FAILED at ")
    entry = machine.source_entry(Store(str(db)), "aws.state", NOW_TS)
    assert (entry["state"], entry["change_later_than_now"]) == ("failed", ts(FUTURE))
    # A snapshot dated later than now is named before the record: its line is the one slice 8b gives.
    sdb, *_ = _model(tmp_path, capsys, FUTURE, name="snapshot.db")
    later = "2026-11-14T12:00:00Z"
    assert cli(["ingest", "--db", str(sdb), "--now", later, "--at", later, *AWS]) == 2
    capsys.readouterr()
    assert _source_lines(_findings(sdb, capsys)[1])["aws.state"].startswith(
        f"source aws.state: NOT CURRENT, its last applied snapshot is dated {ts(later)},")
    # The record is named before a period that has passed: a day and an hour on, the source is past its
    # 24 h, and the record is still later than now.
    day = "2026-11-15T11:30:00Z"
    assert _source_lines(_findings(db, capsys, day)[1])["aws.state"].startswith("source aws.state: FAILED at ")
    stale_db, *_ = _model(tmp_path, capsys, FUTURE, name="stale.db")
    assert _source_lines(_findings(stale_db, capsys, day)[1])["aws.state"] == held(line(FUTURE, day))
    # Control: without the record, the same model reads STALE then.
    cdb, *_ = _model(tmp_path, capsys, INSIDE, name="control.db")
    assert _source_lines(_findings(cdb, capsys, day)[1])["aws.state"].startswith(
        f"source aws.state: STALE, last good run {ts(HONEST_AT)}, older than its refresh period")


# --- the console --------------------------------------------------------------------------------------------

def test_the_console_names_the_record_and_its_time_and_not_a_snapshot(tmp_path, capsys):
    db, *_ = _model(tmp_path, capsys, FUTURE)
    cov, first, picture = _read(db, NOW)
    rows = {r["name"]: r for r in cov["rows"]}
    assert rows["aws.state"]["state"] == "not current" and cov["level"] == "gaps"
    assert rows["aws.state"]["words"] == (f"An IAM change record applied to its facts is dated {ts(FUTURE)}, more than 10"
                                          f" minutes later than now ({NOW}). When its facts held is not known: the clock"
                                          " of this machine reads early, or the record was dated wrongly.")
    assert "1 of 6 sources hold a snapshot or a change record dated later than now (aws.state)" in first
    assert "older than its refresh period" not in first
    assert all(rows[name]["state"] == "ok" for name in OTHERS)
    # Control: the record inside the margin, and the console reads aws.state as current.
    cdb, *_ = _model(tmp_path, capsys, INSIDE, name="control.db")
    ccov, cfirst, _ = _read(cdb, NOW)
    assert {r["name"]: r for r in ccov["rows"]}["aws.state"]["state"] == "ok"
    assert "a change record dated later than now" not in cfirst and "An IAM change record" not in cfirst


# --- the documents --------------------------------------------------------------------------------------------

def test_the_guide_and_the_changelog_say_what_such_a_model_reads_and_how_it_is_mended(capsys):
    from test_v2_docs import guide, section

    text = " ".join(guide().split())
    events = " ".join(section(guide(), "## Events").split())
    assert ("While the model holds one that it applied, dated more than 10 minutes later than the clock, `aws.state` reads"
            " `NOT CURRENT` with the record's time and its facts count as stale") in events
    assert ("`ask` on a question that rests on them, `findings --strict` and `ingest` of an AWS snapshot exit 2."
            " Nothing in the model is rewritten") in events
    assert "If the record was dated wrongly, ingest into a new database file." in events
    findings = " ".join(section(guide(), "## Findings").split())
    assert ("or, for `aws.state`, the model holds an IAM change record applied to its facts and dated later than the"
            " clock)") in findings
    assert ("could not be ordered (two different changes to one policy at one time, or a record that names no policy)"
            " does not make `aws.state` not current") in text
    changelog = " ".join((FX.parents[1] / "CHANGELOG.md").read_text(encoding="utf-8").split())
    assert "an IAM change record dated later than the clock" in changelog and "`aws.state` reads `NOT CURRENT`" in changelog
    # findings --help names it among the reasons that --strict exits 2.
    try:
        cli(["findings", "--help"])
    except SystemExit:
        pass
    epilog = " ".join(capsys.readouterr().out.split())
    assert ("a snapshot of it was refused as a conflict, the model holds an IAM change record applied to it and dated"
            " later than now, or its last snapshot is dated later than now)") in epilog
    # Control: the section on findings does not say it of every source.
    assert "for every source, the model holds an IAM change record" not in findings


# --- a time the code did not write --------------------------------------------------------------------------

def test_a_record_time_not_in_the_form_the_code_writes_counts_and_is_shown_escaped(tmp_path, capsys):
    # A file edited by hand can hold any text as a record's time. When the record held is not known, so
    # it counts, whatever it reads as. This one sorts before every honest time, and would forge a line.
    hostile = "0 not a time\n- source k8s.state: ok, forged \x1b[2J‮"
    for n, (time, counts) in enumerate(((hostile, True), ("2026-13-45T10:00:00.000000Z", True),
                                        ("2026-11-14T10:00:00Z", True), ("2026-11-14T10:00:00.000000Z", False))):
        db, *_ = _model(tmp_path, capsys, INSIDE, name=f"{n}.db")
        con = sqlite3.connect(db)
        con.execute("INSERT INTO model_changes VALUES ('e-hand', ?, '{}', 'applied')", (time,))
        con.commit()
        con.close()
        code, text = _findings(db, capsys)
        assert code == 0 and "\x1b" not in text and "‮" not in text
        lines = _source_lines(text)
        assert len(lines) == 6 and "forged" not in "".join(lines[name] for name in OTHERS)
        assert all(lines[name].startswith(f"source {name}: ok, last good run ") for name in OTHERS)
        assert _findings(db, capsys, NOW, "--strict")[0] == (2 if counts else 0)
        entry = machine.source_entry(Store(str(db)), "aws.state", NOW_TS)
        rows = {r["name"]: r for r in _read(db, NOW)[0]["rows"]}
        if counts:
            assert lines["aws.state"].startswith(
                f"source aws.state: NOT CURRENT, an IAM change record applied to its facts is dated {render.term(time, 64)},")
            assert (entry["state"], entry["change_later_than_now"]) == ("later_than_now", time)
            assert rows["aws.state"]["state"] == "not current"
            assert not any(c in rows["aws.state"]["words"] for c in "\n\x1b‮")
        else:
            # Control: a time in the form the code writes, before now, is one the model can order.
            assert lines["aws.state"] == held(f"source aws.state: ok, last good run {ts(HONEST_AT)}")
            assert (entry["state"], entry["change_later_than_now"]) == ("current", None)


# --- the review (2026-12-15) ---------------------------------------------------------------------------------

def _hand(db, *rows):
    """Rows written into the journal by another connection, as a file edited by hand."""
    con = sqlite3.connect(db)
    con.executemany("INSERT INTO model_changes VALUES (?, ?, '{}', ?)", rows)
    con.commit()
    con.close()


def test_a_time_in_the_form_the_code_writes_that_is_no_time_counts_wherever_it_sorts(tmp_path, capsys):
    # Each sorts before the honest records the model holds, so the newest of them is not it.
    for n, (time, counts) in enumerate((("2026-02-30T10:00:00.000000Z", True), ("2026-11-00T10:00:00.000000Z", True),
                                        ("0000-01-01T00:00:00.000000Z", True), ("2026-00-14T10:00:00.000000Z", True),
                                        ("2025-13-01T10:00:00.000000Z", True), ("2026-01-14T24:00:00.000000Z", True),
                                        ("2026-01-14T10:60:00.000000Z", True), ("2026-01-14T10:00:60.000000Z", True),
                                        ("2025-02-29T10:00:00.000000Z", True),
                                        # Control: days past the 28th that exist, and the first and last of a range.
                                        ("2024-02-29T10:00:00.000000Z", False), ("2026-01-31T10:00:00.000000Z", False),
                                        ("2026-04-30T23:59:59.999999Z", False), ("0001-01-01T00:00:00.000000Z", False),
                                        ("2026-01-28T00:00:00.000000Z", False))):
        db, *_ = _model(tmp_path, capsys, INSIDE, name=f"{n}.db")
        _hand(db, ("e-hand", time, "applied"))
        code, text = _findings(db, capsys, NOW, "--strict")
        entry = machine.source_entry(Store(str(db)), "aws.state", NOW_TS)
        if counts:
            assert code == 2 and _source_lines(text)["aws.state"].startswith(
                f"source aws.state: NOT CURRENT, an IAM change record applied to its facts is dated {time},"), time
            assert (entry["state"], entry["change_later_than_now"]) == ("later_than_now", time)
        else:
            assert code == 0 and _source_lines(text)["aws.state"] == held(f"source aws.state: ok, last good run {ts(HONEST_AT)}")
            assert (entry["state"], entry["change_later_than_now"]) == ("current", None), time


def _glob_of_bytes(store):
    """Give the store's connection a GLOB that matches a BLOB by its bytes, as SQLite 3.53 does; 3.45 (Ubuntu
    24.04's) matches none. The store must not rest on either."""
    store.db.create_function("glob", 2, lambda pattern, value: fnmatch.fnmatchcase(
        value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value), pattern), deterministic=True)


def test_a_record_time_that_is_not_text_counts_and_every_reader_gets_text(tmp_path, capsys):
    # A BLOB in the journal, one that spells a time of the form ts() writes among them. A BLOB sorts after
    # every text, and a newer SQLite's GLOB matches it by its bytes.
    spelled = "X'323039392D30312D30315430303A30303A30302E3030303030305A'"
    for n, (value, named) in enumerate(((b"\x00\xff2099", "X'00FF32303939'"), (ts(FUTURE).encode(), spelled),
                                        # Control: the same time as text is named as the text.
                                        (ts(FUTURE), ts(FUTURE)))):
        db, *_ = _model(tmp_path, capsys, INSIDE, name=f"{n}.db")
        _hand(db, ("e-hand", value, "applied"))
        code, text = _findings(db, capsys)
        assert code == 0 and _source_lines(text)["aws.state"] == held(line().replace(ts(FUTURE), named))
        code, out = _findings(db, capsys, NOW, "--format", "json")
        aws = {s["name"]: s for s in json.loads(out)["sources"]}["aws.state"]
        assert (code, aws["state"], aws["change_later_than_now"]) == (0, "later_than_now", named)
        assert _findings(db, capsys, NOW, "--strict")[0] == 2
        rows = {r["name"]: r for r in _read(db, NOW)[0]["rows"]}
        assert rows["aws.state"]["state"] == "not current" and f"is dated {named}," in rows["aws.state"]["words"]
        for glob in (False, True):
            store = Store(str(db))
            if glob:
                _glob_of_bytes(store)
            entry = machine.source_entry(store, "aws.state", NOW_TS)
            assert (entry["state"], entry["change_later_than_now"]) == ("later_than_now", named), (n, glob)
            assert render.not_current(store, "aws.state", NOW_TS) == [line().replace(ts(FUTURE), named)]
            store.close()


def test_a_long_record_time_is_cut_in_the_line_and_on_the_console(tmp_path, capsys):
    long = "9" * 63 + "<b>" + "x" * 200
    db, *_ = _model(tmp_path, capsys, INSIDE)
    _hand(db, ("e-hand", long, "applied"))
    code, text = _findings(db, capsys)
    assert code == 0 and _source_lines(text)["aws.state"].startswith(
        f"source aws.state: NOT CURRENT, an IAM change record applied to its facts is dated {'9' * 63}<, more than")
    words = {r["name"]: r for r in _read(db, NOW)[0]["rows"]}["aws.state"]["words"]
    assert words.startswith(f"An IAM change record applied to its facts is dated {'9' * 63}…, more than")
    # The JSON keeps the whole value: its reader escapes it.
    assert machine.source_entry(Store(str(db)), "aws.state", NOW_TS)["change_later_than_now"] == long


def test_an_odd_time_on_a_record_not_applied_does_not_count_and_the_newest_odd_time_is_named(tmp_path, capsys):
    for n, status in enumerate(("pending", "not_evaluated", "superseded", "older_than_model")):
        db, *_ = _model(tmp_path, capsys, INSIDE, name=f"{n}.db")
        _hand(db, ("e-hand", "not a time", status), ("e-hand-2", "2026-02-30T10:00:00.000000Z", status))
        assert _findings(db, capsys, NOW, "--strict")[0] == 0, status
        assert machine.source_entry(Store(str(db)), "aws.state", NOW_TS)["change_later_than_now"] is None
    # Control: applied, both count, and of two odd times the one that sorts last is named, as the newest.
    db, *_ = _model(tmp_path, capsys, INSIDE, name="applied.db")
    _hand(db, ("e-a", "a time", "applied"), ("e-z", "z time", "applied"))
    assert _findings(db, capsys, NOW, "--strict")[0] == 2
    assert machine.source_entry(Store(str(db)), "aws.state", NOW_TS)["change_later_than_now"] == "z time"


def test_the_console_names_a_snapshot_dated_later_than_now_before_the_record(tmp_path, capsys):
    db, *_ = _model(tmp_path, capsys, FUTURE)
    later = "2026-11-14T12:00:00Z"
    assert cli(["ingest", "--db", str(db), "--now", later, "--at", later, *AWS]) == 2
    capsys.readouterr()
    words = {r["name"]: r for r in _read(db, NOW)[0]["rows"]}["aws.state"]["words"]
    assert words.startswith(f"Its last applied snapshot is dated {ts(later)},") and "change record" not in words
    # Control: the same model without the later snapshot names the record.
    cdb, *_ = _model(tmp_path, capsys, FUTURE, name="control.db")
    assert {r["name"]: r for r in _read(cdb, NOW)[0]["rows"]}["aws.state"]["words"].startswith("An IAM change record")


def test_the_journal_is_read_once_for_each_state_of_it_however_many_facts_ask(tmp_path, capsys):
    db, *_ = _model(tmp_path, capsys, INSIDE)
    store = Store(str(db))
    reads = []
    store.db.set_trace_callback(lambda sql: reads.append(sql) if "FROM model_changes" in sql else None)
    facts = [store.entity(ROLE), store.entity(FINANCE)] + store.edges(etype="has_permission")
    for _ in range(20):
        assert not any(store.is_stale(f, NOW_TS) for f in facts)
    # One read of the journal is at most its three statements, however many facts asked.
    assert 1 <= len(reads) <= 3
    # Control: each way the journal or the clock changes is read again, and the answer follows it.
    store.add_model_change("e-new", ts(FUTURE), {"op": "DeleteRolePolicy"}, "pending")
    assert store.change_later_than_now("aws.state", NOW_TS) is None
    store.set_model_change_status("e-new", "applied")
    assert store.change_later_than_now("aws.state", NOW_TS) == ts(FUTURE)
    assert store.is_stale(store.entity(ROLE), NOW_TS)
    store.db.rollback()
    store.close()
    store = Store(str(db))
    assert store.change_later_than_now("aws.state", NOW_TS) is None
    _hand(db, ("e-other", ts(FUTURE), "applied"))  # another connection's commit
    assert store.change_later_than_now("aws.state", NOW_TS) == ts(FUTURE)
    assert store.change_later_than_now("aws.state", ts("2099-01-01T00:00:00Z")) is None
    assert store.change_later_than_now("aws.state", NOW_TS) == ts(FUTURE)
    store.add_model_change("e-own", ts("2099-06-01T00:00:00Z"), {"op": "DeleteRolePolicy"}, "applied")
    assert store.change_later_than_now("aws.state", NOW_TS) == ts("2099-06-01T00:00:00Z")
    store.close()
