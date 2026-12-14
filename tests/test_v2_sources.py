"""Answers that rest on a source whose facts may not hold now say so (slices 2e and 2f).

A collector that never ran, failed, is past its refresh period, or had a snapshot refused
as a conflict leaves the model holding old facts or none. `findings` names it. `reach`
(slice 1b), `ask` and a repeated snapshot name it too, in the same words, and exit 2, so
a script cannot read "no rows" or "already in the model" as "nothing has changed".
"""

import json
import re

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import ask as ask_module
from codeguardian.v2 import render
from codeguardian.v2.collectors import manifest
from codeguardian.v2.ask import sources
from codeguardian.v2.explain import RecordedProvider
from codeguardian.v2.pipeline import Pipeline
from codeguardian.v2.render import COLLECTORS, safe
from codeguardian.v2.rules import load_rules
from codeguardian.v2.schema import EDGE_SOURCES, ENTITY_TYPES, TYPE_SOURCES, FixedClock
from codeguardian.v2.store import Store
from test_v2_netpol import LAYOUT
from v2_helpers import ENTRA, GCP, GITHUB
from test_v2_users import group, user, with_iam
from v2_helpers import AGENT, FX, NOW, POD, SA, SNAPSHOT_AT, build, chain, dump

FAILED_AT = "2026-11-14T10:10:00Z"
LATER = "2026-11-14T10:15:00Z"
AWS = ["--aws-iam", str(FX / "aws/iam.json"), "--aws-buckets", str(FX / "aws/s3-buckets.json"),
       "--aws-tags", str(FX / "aws/s3-tags.json")]
K8S = ["--k8s", str(FX / "k8s/state.json")]
AI = ["--ai", str(FX / "ai/inventory.json")]
AGENT_ROW = f"- {safe(AGENT)}"
POD_ROW = f"- {safe(POD)} (from {safe(AGENT)})"
NOT_EVALUATED = "note: the answer below rests on facts that may not hold now, so it counts as not evaluated"
AGENTS = {"find": "agent", "where": [], "related": [], "limit": 20}
AGENT_PODS = {"find": "agent", "where": [], "related": [{"edge": "contains", "dir": "in", "to": "pod"}], "limit": 20}
# case -> (the time `ask` treats as now, and the start of the note in the words `findings` uses)
NOT_CURRENT = {
    "failed": (NOW, "source k8s.state: FAILED at 2026-11-14T10:10:00.000000Z: "),
    "stale": ("2026-11-14T11:00:00Z", "source k8s.state: STALE, last good run 2026-11-14T09:55:00.000000Z,"
                                      " older than its refresh period of 1 h."),
    "conflict": (NOW, "k8s.state taken at 2026-11-14T09:55:00.000000Z: refused, another snapshot of k8s.state"
                      " with that time has other content"),
}


def _ingest(db, *args, at=SNAPSHOT_AT, now=NOW):
    return cli(["ingest", "--db", db, "--now", now, "--at", at, *args])


def _ask(tmp_path, db, query, now=NOW):
    answer = tmp_path / "answer.json"
    answer.write_text(json.dumps({"query": query, "note": "written by the test"}))
    return cli(["ask", "--db", db, "--now", now, "--question", "q", "--provider", "recorded", "--answer", str(answer)])


def _truncated(tmp_path, name="truncated.json"):
    path = tmp_path / name
    path.write_text('{"items": [')
    return ["--k8s", str(path)]


def _other_k8s(tmp_path):
    data = json.loads((FX / "k8s/state.json").read_text())
    data["items"].pop()
    path = tmp_path / "other-k8s.json"
    path.write_text(json.dumps(data))
    return ["--k8s", str(path)]


def _chain_db(tmp_path, capsys):
    db = str(tmp_path / "chain.db")
    assert _ingest(db, *AWS, *K8S, *AI) == 0
    capsys.readouterr()
    return db


# --- which sources an answer rests on ----------------------------------------------------------

def test_type_sources_name_the_collector_of_every_entity_and_edge_in_the_models(tmp_path):
    assert set(TYPE_SOURCES) == set(ENTITY_TYPES)
    assert all(n in COLLECTORS for names in (*TYPE_SOURCES.values(), *EDGE_SOURCES.values()) for n in names)
    chain_store, pipe = build(tmp_path, edit_iam=with_iam([user("dev", groups=["devs"])], [group("devs")]))
    for record in chain():
        pipe.process(record)
    course = Store()
    Pipeline(course, load_rules(), FixedClock(NOW), cluster="course").snapshot(k8s=LAYOUT, at=SNAPSHOT_AT)
    github = Store()
    Pipeline(github, load_rules(), FixedClock(NOW)).snapshot(github=GITHUB, at=SNAPSHOT_AT)
    entra = Store()
    Pipeline(entra, load_rules(), FixedClock(NOW)).snapshot(entra=ENTRA, at=SNAPSHOT_AT)
    gcp = Store()
    Pipeline(gcp, load_rules(), FixedClock(NOW)).snapshot(gcp=GCP, at=SNAPSHOT_AT)
    seen = set()
    for store in (chain_store, course, github, entra, gcp):
        for e in store.entities():
            seen.add(e["type"])
            assert e["source"] in TYPE_SOURCES[e["type"]] or (e["source"] == "builtin"
                                                              and TYPE_SOURCES[e["type"]] == ()), e["id"]
        for x in store.edges():
            # "link" edges are recomputed from facts of the listed collectors; a CloudTrail
            # change record is confirmed by the next aws.state snapshot.
            listed = EDGE_SOURCES[x["type"]]
            assert x["source"] in listed or (x["source"] == "link" and listed) \
                or (x["source"] == "aws.cloudtrail" and "aws.state" in listed), x["id"]
    assert seen == set(ENTITY_TYPES)


def test_an_answer_rests_on_the_find_type_each_edge_and_each_step_end(monkeypatch):
    def q(find, *steps):
        return {"find": find, "where": [], "limit": 20,
                "related": [dict(zip(("edge", "dir", "to"), s)) for s in steps]}

    assert sources(q("internet")) == []
    assert sources(q("agent")) == ["ai.inventory"]
    # A step's far end counts: its "to" type, in the order findings lists the sources.
    assert sources(q("agent", ("contains", "in", "pod"))) == ["k8s.state", "ai.inventory"]
    # Without a "to", every type the edge joins at that end.
    assert sources(q("agent", ("contains", "in"))) == ["k8s.state", "ai.inventory"]
    # A "to" the edge does not join still counts; the walk rests on it.
    assert sources(q("agent", ("contains", "in", "s3_bucket"))) == ["aws.state", "ai.inventory"]
    # An edge no collector writes adds nothing.
    assert sources(q("internet", ("holds", "out"))) == []
    # The far end is the end the step walks to: "in" reaches the edge's source type.
    monkeypatch.setitem(ask_module.EDGE_SOURCES, "reads", ())
    assert sources(q("s3_bucket", ("reads", "in"))) == ["aws.state", "ai.inventory"]
    assert sources(q("tool", ("reads", "out"))) == ["aws.state", "ai.inventory"]
    assert sources(q("s3_bucket", ("reads", "out"))) == ["aws.state"]
    # An edge counts on its own: one written by a collector that writes neither end, as a
    # SaaS collector will write deploys_to (slice 4).
    monkeypatch.setitem(ask_module.EDGE_SOURCES, "reachable_from", ("ai.inventory",))
    assert sources(q("internet", ("reachable_from", "in", "service"))) == ["k8s.state", "ai.inventory"]


# --- ask ----------------------------------------------------------------------------------------

def test_ask_on_a_collector_that_never_ran_notes_it_and_exits_2(tmp_path, capsys):
    db = str(tmp_path / "no-ai.db")
    assert _ingest(db, *AWS, *K8S) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENTS) == 2
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "note: source ai.inventory: NEVER RUN. Nothing from it is in the model; findings do not cover it."
    assert out[1] == NOT_EVALUATED
    assert out[2].startswith("Query (written by recorded answer") and out[-1] == "- no rows"
    # Control: once the inventory ran, the same query gives the agent, no note, and exit 0.
    assert _ingest(db, *AI, at=LATER) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENTS) == 0
    out = capsys.readouterr().out
    assert out.startswith("Query (written by recorded answer") and "note: " not in out
    assert out.splitlines()[-1] == AGENT_ROW


@pytest.mark.parametrize("case", sorted(NOT_CURRENT))
def test_ask_notes_a_failed_stale_or_conflicting_source_it_rests_on_and_exits_2(tmp_path, capsys, case):
    now, words = NOT_CURRENT[case]
    db = _chain_db(tmp_path, capsys)
    if case == "failed":
        assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
    elif case == "conflict":
        assert _ingest(db, *_other_k8s(tmp_path)) == 3
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENT_PODS, now) == 2
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith(f"note: {words}"), out
    assert out[1] == NOT_EVALUATED
    assert out[2].startswith("Query (written by recorded answer")
    # The answer the model holds is still printed, under the note.
    assert out[-1] == POD_ROW
    # Control: a query that does not touch k8s.state gives no note and exit 0.
    assert _ask(tmp_path, db, AGENTS, now) == 0
    assert "note: " not in capsys.readouterr().out
    # Control: a good k8s snapshot taken later removes the note. A conflict older than the
    # snapshot the model holds is history.
    assert _ingest(db, *K8S, at=LATER) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENT_PODS, now) == 0
    out = capsys.readouterr().out
    assert "note: " not in out and out.splitlines()[-1] == POD_ROW


def test_ask_note_and_findings_on_a_failed_source_cannot_forge_a_line(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    assert _ingest(db, *_truncated(tmp_path, "bad\n- k8s:pod:x\x1b[2J\x9b\u200f.json"), at=FAILED_AT) == 2
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENT_PODS) == 2
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0].startswith("note: source k8s.state: FAILED at ") and lines[1] == NOT_EVALUATED
    assert lines[2].startswith("Query (written by recorded answer")
    assert not any(c in out for c in "\x1b\x9b\r\u200f") and "\n- k8s:pod:x" not in out
    # findings names the same failure on one line of its own. The note goes through safe()
    # in the words findings uses and through term() when ask prints it.
    listed = render.findings(Store(db), NOW)
    assert not any(c in listed for c in "\x1b\x9b\r\u200f") and "\n- k8s:pod:x" not in listed


def test_ask_refused_query_exits_2_with_nothing_on_stdout_even_from_a_failed_source(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
    capsys.readouterr()
    assert _ask(tmp_path, db, {**AGENT_PODS, "find": "bucket"}) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("query refused: unknown entity type 'bucket'")
    # Control: the same query with a known type is answered, with the note.
    assert _ask(tmp_path, db, AGENT_PODS) == 2
    assert capsys.readouterr().out.startswith("note: source k8s.state: FAILED at ")


def test_ask_query_that_cannot_match_exits_2(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    args = ["ask", "--db", db, "--now", NOW, "--question", "Which roles can read sensitive buckets?",
            "--provider", "recorded", "--answer"]
    assert cli([*args, str(FX / "ask-answer-wrong-edge.json")]) == 2
    out = capsys.readouterr().out
    assert "Not an answer: the model holds no reads edge" in out and "note: " not in out
    # Control: the same question on the right edge is an answer from current sources.
    assert cli([*args, str(FX / "ask-answer.json")]) == 0
    assert "Not an answer" not in capsys.readouterr().out


# --- found by the review of 2026-11-25 ----------------------------------------------------------

IRSA_VERIFIED = {"find": "service_account", "where": [{"attr": "irsa_status", "op": "eq", "value": "trust verified"}],
                 "related": [], "limit": 20}
SA_BY_NAME = {"find": "service_account", "where": [{"attr": "name", "op": "eq", "value": "sentinel-agent"}],
              "related": [], "limit": 20}


def test_every_step_of_a_walk_adds_the_sources_of_its_far_end():
    # Which pods run an agent that can call this tool: the second step reaches pods.
    two_steps = {"find": "tool", "where": [], "limit": 20,
                 "related": [{"edge": "can_call", "dir": "in", "to": "agent"},
                             {"edge": "contains", "dir": "in", "to": "pod"}]}
    assert sources(two_steps) == ["k8s.state", "ai.inventory"]
    # Control: the first step alone rests on the AI inventory only.
    assert sources({**two_steps, "related": two_steps["related"][:1]}) == ["ai.inventory"]


def test_ask_filter_on_irsa_status_rests_on_the_aws_collector_too(tmp_path, capsys):
    # irsa_status says whether the role a service account names exists and trusts it. The
    # pipeline computes it from the AWS roles, so with none read "no rows" must not read as
    # "no service account can take a role".
    db = str(tmp_path / "no-aws.db")
    assert _ingest(db, *K8S, *AI) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, IRSA_VERIFIED) == 2
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "note: source aws.state: NEVER RUN. Nothing from it is in the model; findings do not cover it."
    assert out[1] == NOT_EVALUATED and out[-1] == "- no rows"
    # Control: a filter on an attr the k8s collector writes rests on k8s.state only.
    assert _ask(tmp_path, db, SA_BY_NAME) == 0
    out = capsys.readouterr().out
    assert "note: " not in out and out.splitlines()[-1] == f"- {safe(SA)}"
    # Control: once the AWS export ran, the same filter is an answer from current sources.
    assert _ingest(db, *AWS, at=LATER) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, IRSA_VERIFIED) == 0
    out = capsys.readouterr().out
    assert "note: " not in out and out.splitlines()[-1] == f"- {safe(SA)}"


def test_ask_names_every_source_it_rests_on_that_is_not_current(tmp_path, capsys):
    db = str(tmp_path / "no-ai.db")
    assert _ingest(db, *AWS, *K8S) == 0
    assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENT_PODS) == 2
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith(f"note: {NOT_CURRENT['failed'][1]}"), out
    assert out[1] == "note: source ai.inventory: NEVER RUN. Nothing from it is in the model; findings do not cover it."
    assert out[2] == NOT_EVALUATED
    # Control: once the inventory ran, only the failed k8s.state is named.
    assert _ingest(db, *AI, at=LATER) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENT_PODS) == 2
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith(f"note: {NOT_CURRENT['failed'][1]}") and out[1] == NOT_EVALUATED


def test_ask_names_every_reason_a_source_is_not_current(tmp_path, capsys):
    # A conflict at the time of the snapshot the model holds, then a failed export: two
    # reasons, two notes, as findings would list them.
    db = _chain_db(tmp_path, capsys)
    assert _ingest(db, *_other_k8s(tmp_path)) == 3
    assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENT_PODS) == 2
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith(f"note: {NOT_CURRENT['failed'][1]}"), out
    assert out[1].startswith(f"note: {NOT_CURRENT['conflict'][1]}")
    assert out[2] == NOT_EVALUATED
    # Control: a good snapshot taken later clears both; the conflict before it is history.
    assert _ingest(db, *K8S, at=LATER) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, AGENT_PODS) == 0
    assert "note: " not in capsys.readouterr().out


def test_ask_failed_model_call_is_no_answer_and_exits_2(tmp_path, capsys, monkeypatch):
    db = _chain_db(tmp_path, capsys)
    # A saved answer that is not JSON, and one that is not there: no answer, exit 2.
    broken = tmp_path / "broken.json"
    broken.write_text('{"query": ')
    for path in (broken, tmp_path / "missing.json"):
        assert cli(["ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "recorded",
                    "--answer", str(path)]) == 2
        out = capsys.readouterr()
        assert out.out == "" and out.err.startswith("no answer: ") and out.err.count("\n") == 1
    # A model call that fails with hostile text in its error cannot forge a line.
    def failing(self, system, user, schema):
        raise RuntimeError("model down\n- k8s:pod:x\x1b[2J\x9b\u200f")

    monkeypatch.setattr(RecordedProvider, "complete_json", failing)
    assert _ask(tmp_path, db, AGENTS) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("no answer: RuntimeError: model down") and out.err.count("\n") == 1
    assert not any(c in out.err for c in "\x1b\x9b\r\u200f") and "\n- k8s:pod:x" not in out.err
    monkeypatch.undo()
    # A usage error of ask exits 2 as well.
    assert cli(["ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "recorded"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err == "codeguardian ask: error: --provider recorded needs --answer\n"
    # Control: a saved answer that reads is an answer from current sources.
    assert _ask(tmp_path, db, AGENTS) == 0
    assert capsys.readouterr().out.splitlines()[-1] == AGENT_ROW


def test_every_filter_of_a_query_adds_the_sources_of_its_attr(tmp_path, capsys):
    # irsa_status as the second filter: the answer still rests on the AWS roles.
    named_and_verified = {**IRSA_VERIFIED, "where": SA_BY_NAME["where"] + IRSA_VERIFIED["where"]}
    db = str(tmp_path / "no-aws.db")
    assert _ingest(db, *K8S, *AI) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, named_and_verified) == 2
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "note: source aws.state: NEVER RUN. Nothing from it is in the model; findings do not cover it."
    assert out[1] == NOT_EVALUATED and out[-1] == "- no rows"
    # Control: once the AWS export ran, the same query is an answer from current sources.
    assert _ingest(db, *AWS, at=LATER) == 0
    capsys.readouterr()
    assert _ask(tmp_path, db, named_and_verified) == 0
    out = capsys.readouterr().out
    assert "note: " not in out and out.splitlines()[-1] == f"- {safe(SA)}"


# --- a snapshot sent again -----------------------------------------------------------------------

REPEAT = "k8s.state: this snapshot is already in the model; nothing changed"
AGAIN = "note: sending this snapshot again does not show that the facts of k8s.state still hold"
NONE_OPENED = "opened 0, resolved 0 findings"


def _model(db):
    store = Store(db)
    return {k: v for k, v in dump(store).items() if k != "counters"}, [tuple(r.values()) for r in store.snapshots()]


@pytest.mark.parametrize("case", sorted(NOT_CURRENT))
def test_repeat_of_a_source_that_is_not_current_notes_it_and_exits_2(tmp_path, capsys, case):
    now, words = NOT_CURRENT[case]
    db = _chain_db(tmp_path, capsys)
    if case == "failed":
        assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
    elif case == "conflict":
        assert _ingest(db, *_other_k8s(tmp_path)) == 3
    capsys.readouterr()
    before = _model(db)
    # The snapshot the model holds, sent again.
    assert _ingest(db, *K8S, now=now) == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines[0] == REPEAT
    assert lines[1].startswith(f"note: {words}"), lines
    assert lines[2:] == [AGAIN, NONE_OPENED]
    assert out.err == ""
    assert _model(db) == before
    # findings still names the same reason.
    assert words.rstrip(": ") in render.findings(Store(db), now)
    # Control: a good snapshot taken later, then sent again, is a repeat with no note.
    assert _ingest(db, *K8S, at=LATER, now=now) == 0
    capsys.readouterr()
    assert _ingest(db, *K8S, at=LATER, now=now) == 0
    assert capsys.readouterr().out.splitlines() == [REPEAT, NONE_OPENED]


def test_noted_repeat_exits_2_before_a_refusal_in_the_same_ingest(tmp_path, capsys):
    def setup(name, fail):
        db = str(tmp_path / f"{name}.db")
        assert _ingest(db, *AWS, *K8S) == 0
        assert _ingest(db, *AI, at=LATER) == 0
        if fail:
            assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
        capsys.readouterr()
        return db

    # One ingest: the k8s snapshot the model holds, sent again after a failed export, and an
    # AI inventory older than the one applied.
    db = setup("failed", True)
    assert _ingest(db, *K8S, *AI) == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines[0] == REPEAT and lines[1].startswith("note: source k8s.state: FAILED at ")
    assert lines[2:] == [AGAIN, NONE_OPENED]
    assert out.err.startswith("snapshot refused: ai.inventory: ")
    # Control: with no failure the repeat has no note and the refusal's exit 3 stands.
    db = setup("ok", False)
    assert _ingest(db, *K8S, *AI) == 3
    out = capsys.readouterr()
    assert out.out.splitlines() == [REPEAT, NONE_OPENED] and out.err.startswith("snapshot refused: ai.inventory: ")


def _other_ai(tmp_path):
    data = json.loads((FX / "ai/inventory.json").read_text())
    data["agents"] = []
    path = tmp_path / "other-ai.json"
    path.write_text(json.dumps(data))
    return ["--ai", str(path)]


def _truncated_aws(tmp_path):
    path = tmp_path / "truncated-iam.json"
    path.write_text('{"Users": [')
    return ["--aws-iam", str(path), *AWS[2:]]


def test_repeat_names_every_source_and_every_reason_that_is_not_current(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    # A conflict for k8s.state and for ai.inventory at 09:55, then a failed export of
    # aws.state and k8s.state at 10:10: k8s.state is not current for two reasons.
    assert _ingest(db, *_other_k8s(tmp_path)) == 3
    assert _ingest(db, *_other_ai(tmp_path)) == 3
    assert _ingest(db, *_truncated_aws(tmp_path), *_truncated(tmp_path), at=FAILED_AT) == 2
    capsys.readouterr()
    before = _model(db)
    # One ingest sends again the three snapshots the model holds.
    assert _ingest(db, *AWS, *K8S, *AI) == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    conflict = "taken at 2026-11-14T09:55:00.000000Z: refused, another snapshot of"
    expected = [
        ("aws.state", ["note: source aws.state: FAILED at 2026-11-14T10:10:00.000000Z: aws iam: "]),
        ("k8s.state", ["note: source k8s.state: FAILED at 2026-11-14T10:10:00.000000Z: k8s: ",
                       f"note: k8s.state {conflict} k8s.state "]),
        ("ai.inventory", [f"note: ai.inventory {conflict} ai.inventory "]),
    ]
    at = 0
    for name, notes in expected:
        assert lines[at] == f"{name}: this snapshot is already in the model; nothing changed", lines
        for i, words in enumerate(notes, at + 1):
            assert lines[i].startswith(words), lines
        at += len(notes) + 1
        assert lines[at] == f"note: sending this snapshot again does not show that the facts of {name} still hold"
        at += 1
    assert lines[at:] == [NONE_OPENED]
    assert out.err == ""
    assert _model(db) == before
    # Control: good snapshots taken later, then sent again, are repeats with no note.
    assert _ingest(db, *AWS, *K8S, *AI, at=LATER) == 0
    capsys.readouterr()
    assert _ingest(db, *AWS, *K8S, *AI, at=LATER) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"{name}: this snapshot is already in the model; nothing changed" for name, _ in expected] + [NONE_OPENED]


def test_ingest_help_names_every_code_ingest_exits_with(tmp_path, capsys):
    codes = set()
    db = _chain_db(tmp_path, capsys)
    codes.add(0)
    codes.add(_ingest(db, *K8S, at="2026-11-14T09:50:00Z"))  # older: refused
    codes.add(_ingest(db, *_truncated(tmp_path), at=FAILED_AT))  # failed
    before = _model(db)
    for refused in (["--aws-iam", AWS[1]], ["--outside-source", "198.51.100.0/40"]):
        with pytest.raises(SystemExit) as stop:
            _ingest(db, *refused)
        assert isinstance(stop.value.code, str)  # the interpreter prints it and exits 1
        codes.add(1)
    assert _model(db) == before
    with pytest.raises(SystemExit) as stop:
        _ingest(db, "--k8s")
    codes.add(stop.value.code)
    assert codes == {0, 1, 2, 3}
    capsys.readouterr()
    with pytest.raises(SystemExit):
        cli(["ingest", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    epilog = text[text.index("exit status: "):]
    assert re.findall(r"(?:status:|,) (\d) ", epilog) == ["0", "1", "2", "3", "4"], epilog
    # Each code's words cover the ways out taken above: 2 is also argparse's code for a
    # command line it cannot read, as `ingest --k8s` with no value showed.
    parts = re.split(r"(?:status:|,) (\d) ", epilog)
    meaning = dict(zip(parts[1::2], parts[2::2]))
    assert "command line was not understood" in meaning["2"], epilog
    # Slice 2h: an applied snapshot of a source that is not current exits 2 too.
    assert "a snapshot applied or sent again is of a source that is not current" in meaning["2"], epilog
    # Slice 8c: a snapshot of another estate than the database holds has a code of its own.
    assert "of another estate" in meaning["4"] and "2 comes before 4, and 4 before 3" in meaning["4"], epilog


def test_noted_repeat_is_named_when_another_collector_fails_in_the_same_ingest(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
    broken_ai = tmp_path / "broken-ai.json"
    broken_ai.write_text('{"format": ')
    capsys.readouterr()
    # One ingest: the k8s snapshot the model holds, sent again after a failed export, and an
    # AI inventory that cannot be read.
    assert _ingest(db, *K8S, "--ai", str(broken_ai)) == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines[0] == REPEAT and lines[1].startswith("note: source k8s.state: FAILED at ")
    assert lines[2:] == [AGAIN]
    assert out.err.startswith("collector failed: ai inventory: ")
    # Control: with no k8s failure, the repeat has no note; the AI failure still exits 2.
    db = str(tmp_path / "ok.db")
    assert _ingest(db, *AWS, *K8S, *AI) == 0
    capsys.readouterr()
    assert _ingest(db, *K8S, "--ai", str(broken_ai), at=SNAPSHOT_AT) == 2
    out = capsys.readouterr()
    assert out.out.splitlines() == [REPEAT] and out.err.startswith("collector failed: ai inventory: ")


# --- a snapshot applied while its source is not current (slice 2h) -------------------------------

COURSE = ["--cluster", "course", "--k8s", str(LAYOUT)]
COURSE_NO_POLICY = ["--cluster", "course", "--k8s", str(LAYOUT.parent / "shop-no-policy.json")]
COURSE_AT = "2026-11-14T09:50:00Z"
TWO_DAYS_LATER = "2026-11-16T09:55:00Z"
STALE_K8S = ("note: source k8s.state: STALE, last good run 2026-11-14T09:55:00.000000Z, older than its refresh"
             " period of 1 h.")
STALE_AWS = ("note: source aws.state: STALE, last good run 2026-11-14T09:55:00.000000Z, older than its refresh"
             " period of 24 h.")


def applied(name):
    return f"note: {name} was applied, but its facts may not hold now"


def _open_rules(db):
    return sorted(f["rule_id"] for f in Store(db).findings(status="open"))


def _lines(out):
    """What ingest printed before slice 8h, which added a line for each finding opened or resolved."""
    return [line for line in out.splitlines() if not line.startswith(("opened: ", "resolved: "))]


def _aws_export(directory, at):
    """An AWS export directory written by hand: the chain's three files and a manifest."""
    directory.mkdir()
    files = {}
    for name in manifest.FILES["aws"].values():  # the export's file names are the fixture's
        data = (FX / "aws" / name).read_bytes()
        (directory / name).write_bytes(data)
        files[name] = manifest.sha256(data)
    (directory / manifest.MANIFEST["aws"]).write_text(json.dumps({
        "format": manifest.FORMAT, "kind": "aws", "exported_at": at, "account_id": "111122223333", "files": files}))
    return ["--aws-export", str(directory)]


def test_snapshot_applied_after_a_newer_failed_export_notes_it_and_exits_2(tmp_path, capsys):
    def course(name, fail):
        db = str(tmp_path / f"{name}.db")
        assert _ingest(db, *COURSE, at=COURSE_AT) == 0
        if fail:
            assert _ingest(db, "--cluster", "course", *_truncated(tmp_path), at=FAILED_AT) == 2
        capsys.readouterr()
        return db

    # The course layout at 09:50, a broken export at 10:10, then the layout without its
    # policies at 09:55: applied, but the 10:10 failure still stands.
    db = course("failed", True)
    assert _ingest(db, *COURSE_NO_POLICY) == 2
    out = capsys.readouterr()
    lines = _lines(out.out)
    assert lines[0].startswith("note: source k8s.state: FAILED at 2026-11-14T10:10:00.000000Z: k8s: "), lines
    assert lines[1:] == [applied("k8s.state"), "opened 1, resolved 1 findings"]
    assert out.err == ""
    # The model holds the 09:55 state: the open path replaced the one held back by policy.
    assert _open_rules(db) == ["PATH-EXPOSED-001"]
    health = Store(db).source("k8s.state")
    assert (health["status"], health["last_success"]) == ("failed", "2026-11-14T09:55:00.000000Z")
    assert "source k8s.state: FAILED at 2026-11-14T10:10:00.000000Z" in render.findings(Store(db), NOW)
    # Control: the same two snapshots with no failed export between them.
    db = course("ok", False)
    assert _ingest(db, *COURSE_NO_POLICY) == 0
    assert _lines(capsys.readouterr().out) == ["opened 1, resolved 1 findings"]
    assert _open_rules(db) == ["PATH-EXPOSED-001"]


def test_snapshot_applied_past_its_refresh_period_notes_it_and_exits_2(tmp_path, capsys):
    # The course layout at 09:55 with --now 11:00 is past the one-hour refresh period.
    db = str(tmp_path / "stale.db")
    assert _ingest(db, *COURSE, now="2026-11-14T11:00:00Z") == 2
    out = capsys.readouterr()
    assert _lines(out.out) == [STALE_K8S, applied("k8s.state"), "opened 1, resolved 0 findings"]
    assert out.err == ""
    assert _open_rules(db) == ["PATH-EXPOSED-001-NP"]
    # The first send now says as much as the second (slice 2f).
    assert _ingest(db, *COURSE, now="2026-11-14T11:00:00Z") == 2
    assert _lines(capsys.readouterr().out) == [REPEAT, STALE_K8S, AGAIN, NONE_OPENED]
    # Control: with --now 10:30 the snapshot is current.
    db = str(tmp_path / "current.db")
    assert _ingest(db, *COURSE, now="2026-11-14T10:30:00Z") == 0
    assert _lines(capsys.readouterr().out) == ["opened 1, resolved 0 findings"]


def test_aws_snapshot_two_days_older_than_now_is_applied_with_the_stale_note(tmp_path, capsys):
    # A backfill counts: an AWS export two days old is past its 24-hour refresh period.
    db = str(tmp_path / "old.db")
    assert _ingest(db, *AWS, now=TWO_DAYS_LATER) == 2
    stale = capsys.readouterr()
    lines = _lines(stale.out)
    assert lines[:2] == [STALE_AWS, applied("aws.state")] and lines[2].startswith("opened ")
    assert stale.err == ""
    # Control: one hour older than --now exits 0 with no note, and opens the same findings.
    db = str(tmp_path / "hour.db")
    assert _ingest(db, *AWS, now="2026-11-14T10:55:00Z") == 0
    assert _lines(capsys.readouterr().out) == lines[2:]
    # Two applied sources in one snapshot, both past their period: each is named, in the
    # order findings lists the sources.
    db = str(tmp_path / "both.db")
    assert _ingest(db, *AWS, *K8S, now=TWO_DAYS_LATER) == 2
    lines = _lines(capsys.readouterr().out)
    assert lines[:4] == [STALE_AWS, applied("aws.state"), STALE_K8S, applied("k8s.state")], lines
    assert lines[4].startswith("opened ") and len(lines) == 5


def test_one_ingest_notes_only_the_applied_source_that_is_not_current(tmp_path, capsys):
    # A k8s snapshot taken 35 minutes before --now and an AWS export two days old, in one
    # ingest: only aws.state is noted.
    db = str(tmp_path / "mixed.db")
    assert _ingest(db, *_aws_export(tmp_path / "old", "2026-11-12T09:55:00Z"), *K8S) == 2
    out = capsys.readouterr()
    lines = _lines(out.out)
    assert lines[0] == "AWS export of account 111122223333 taken at 2026-11-12T09:55:00.000000Z"
    assert lines[1] == ("note: source aws.state: STALE, last good run 2026-11-12T09:55:00.000000Z, older than its"
                        " refresh period of 24 h.")
    assert lines[2] == applied("aws.state") and lines[3].startswith("opened ") and len(lines) == 4
    assert "k8s.state" not in out.out and out.err == ""
    # Control: the same export taken 40 minutes before --now gives no note.
    db = str(tmp_path / "current.db")
    assert _ingest(db, *_aws_export(tmp_path / "new", "2026-11-14T09:50:00Z"), *K8S) == 0
    lines = _lines(capsys.readouterr().out)
    assert lines[0] == "AWS export of account 111122223333 taken at 2026-11-14T09:50:00.000000Z"
    assert lines[1].startswith("opened ") and len(lines) == 2


def test_noted_applied_snapshot_exits_2_before_a_refusal_in_the_same_ingest(tmp_path, capsys):
    def setup(name, fail):
        db = str(tmp_path / f"{name}.db")
        assert _ingest(db, *AWS, *K8S) == 0
        assert _ingest(db, *AI, at=LATER) == 0
        if fail:
            assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
        capsys.readouterr()
        return db

    # One ingest at 10:00: a k8s snapshot newer than the one the model holds but older than
    # the failed export, and an AI inventory older than the one applied.
    db = setup("failed", True)
    assert _ingest(db, *K8S, *AI, at="2026-11-14T10:00:00Z") == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines[0].startswith("note: source k8s.state: FAILED at "), lines
    assert lines[1:] == [applied("k8s.state"), NONE_OPENED]
    assert out.err.startswith("snapshot refused: ai.inventory: ")
    # Control: with no failure the applied snapshot has no note and the refusal's 3 stands.
    db = setup("ok", False)
    assert _ingest(db, *K8S, *AI, at="2026-11-14T10:00:00Z") == 3
    out = capsys.readouterr()
    assert out.out.splitlines() == [NONE_OPENED] and out.err.startswith("snapshot refused: ai.inventory: ")


def test_conflict_at_or_after_an_applied_snapshot_is_noted_on_it(tmp_path, capsys):
    # Through ingest, a conflict is recorded only at a time the journal already holds, so a
    # snapshot applied later makes it history. The journal entry is written here, to show
    # that an applied snapshot is checked for a conflict too, in the words findings uses.
    db = _chain_db(tmp_path, capsys)
    store = Store(db)
    store.add_snapshot("k8s.state", "2026-11-14T10:20:00.000000Z", "0" * 64, "conflict", NOW, "{}")
    store.commit()
    assert _ingest(db, *K8S, at=LATER) == 2
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == ("note: k8s.state taken at 2026-11-14T10:20:00.000000Z: refused, another snapshot of k8s.state"
                        " with that time has other content; which one held is not known (not evaluated)")
    assert lines[1:] == [applied("k8s.state"), NONE_OPENED]
    assert "k8s.state taken at 2026-11-14T10:20:00.000000Z: refused" in render.findings(Store(db), NOW)
    # Control: the 2e conflict, at the time of the snapshot the model holds, is history once a
    # later snapshot is applied: no note, exit 0.
    db = str(tmp_path / "2e.db")
    assert _ingest(db, *AWS, *K8S, *AI) == 0
    assert _ingest(db, *_other_k8s(tmp_path)) == 3
    capsys.readouterr()
    assert _ingest(db, *K8S, at=LATER) == 0
    assert capsys.readouterr().out.splitlines() == [NONE_OPENED]
    # Two reasons: the same journal entry, with the snapshot applied 75 minutes before now.
    # Each reason gets its line, in the order findings lists them.
    db = str(tmp_path / "two.db")
    assert _ingest(db, *AWS, *K8S, *AI) == 0
    store = Store(db)
    store.add_snapshot("k8s.state", "2026-11-14T10:20:00.000000Z", "0" * 64, "conflict", NOW, "{}")
    store.commit()
    capsys.readouterr()
    assert _ingest(db, *K8S, at=LATER, now="2026-11-14T11:30:00Z") == 2
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == ("note: source k8s.state: STALE, last good run 2026-11-14T10:15:00.000000Z, older than its"
                        " refresh period of 1 h.")
    assert lines[1].startswith("note: k8s.state taken at 2026-11-14T10:20:00.000000Z: refused, another snapshot")
    assert lines[2:] == [applied("k8s.state"), NONE_OPENED]


def test_applied_snapshot_note_on_a_failed_source_cannot_forge_a_line(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    assert _ingest(db, *_truncated(tmp_path, "bad\n- k8s:pod:x\x1b[2J\x9b‏.json"), at=FAILED_AT) == 2
    capsys.readouterr()
    assert _ingest(db, *K8S, at="2026-11-14T10:00:00Z") == 2
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0].startswith("note: source k8s.state: FAILED at ") and lines[1:] == [applied("k8s.state"),
                                                                                      NONE_OPENED]
    assert not any(c in out for c in "\x1b\x9b\r‏") and "\n- k8s:pod:x" not in out
    # The note is in the words findings uses, which pass through safe() there.
    listed = render.findings(Store(db), NOW)
    assert "- " + lines[0].removeprefix("note: ") in listed.splitlines()
    assert not any(c in listed for c in "\x1b\x9b\r‏") and "\n- k8s:pod:x" not in listed


def test_noted_applied_snapshot_is_named_when_another_collector_fails_in_the_same_ingest(tmp_path, capsys):
    broken_ai = tmp_path / "broken-ai.json"
    broken_ai.write_text('{"format": ')
    # One ingest: a k8s snapshot older than a failed export but newer than the one the model
    # holds, and an AI inventory that cannot be read.
    db = _chain_db(tmp_path, capsys)
    assert _ingest(db, *_truncated(tmp_path), at=FAILED_AT) == 2
    capsys.readouterr()
    assert _ingest(db, *K8S, "--ai", str(broken_ai), at="2026-11-14T10:00:00Z") == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines[0].startswith("note: source k8s.state: FAILED at 2026-11-14T10:10:00.000000Z: ")
    assert lines[1:] == [applied("k8s.state")]
    assert out.err.startswith("collector failed: ai inventory: ")
    assert Store(db).source("k8s.state")["last_success"] == "2026-11-14T10:00:00.000000Z"
    # Control: with no k8s failure the applied snapshot has no note; the AI failure still exits 2.
    db = str(tmp_path / "ok.db")
    assert _ingest(db, *AWS, *K8S, *AI) == 0
    capsys.readouterr()
    assert _ingest(db, *K8S, "--ai", str(broken_ai), at="2026-11-14T10:00:00Z") == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("collector failed: ai inventory: ")


def test_applied_snapshots_of_every_source_are_noted_in_the_order_findings_lists_them(tmp_path, capsys):
    # One typed ingest of all four collectors, two days after the snapshot was taken: each
    # is past its refresh period, and each is named, in the order findings lists the sources.
    every = [*AWS, *K8S, *AI, "--github", str(GITHUB)]
    db = str(tmp_path / "late.db")
    assert _ingest(db, *every, now=TWO_DAYS_LATER) == 2
    out = capsys.readouterr()
    lines = _lines(out.out)
    expected = []
    for name, hours in (("aws.state", 24), ("k8s.state", 1), ("ai.inventory", 24), ("github.state", 24)):
        expected += [f"note: source {name}: STALE, last good run 2026-11-14T09:55:00.000000Z, older than its refresh"
                     f" period of {hours} h.", applied(name)]
    assert lines[:-1] == expected, lines
    assert lines[-1].startswith("opened ") and out.err == ""
    # Control: the same snapshot 35 minutes after it was taken gives no note and exits 0.
    db = str(tmp_path / "current.db")
    assert _ingest(db, *every) == 0
    assert _lines(capsys.readouterr().out) == lines[-1:]


def test_one_snapshot_applied_and_one_sent_again_in_one_ingest_are_each_noted_in_their_own_words(tmp_path, capsys):
    # The model holds k8s at 09:55 and AWS at 09:50. One ingest at 09:55 applies the AWS
    # snapshot and sends the k8s snapshot again. Two days later both are past their
    # refresh period: AWS gets the applied note, k8s the repeat's, in the order findings
    # lists the sources.
    def setup(name):
        db = str(tmp_path / f"{name}.db")
        assert _ingest(db, *K8S) == 0
        assert _ingest(db, *AWS, at="2026-11-14T09:50:00Z") == 0
        capsys.readouterr()
        return db

    db = setup("late")
    assert _ingest(db, *AWS, *K8S, now=TWO_DAYS_LATER) == 2
    out = capsys.readouterr()
    assert out.out.splitlines() == [STALE_AWS, applied("aws.state"), REPEAT, STALE_K8S, AGAIN, NONE_OPENED]
    assert out.err == ""
    # Control: the same ingest 35 minutes after the snapshot: the repeat line only, exit 0.
    db = setup("current")
    assert _ingest(db, *AWS, *K8S) == 0
    assert capsys.readouterr().out.splitlines() == [REPEAT, NONE_OPENED]
