"""An open path finding stays open, with a note, while the cause of its going is a read that failed
(slice 6m).

A path finding resolves when the walk of its rule no longer gives its path. Before this slice it
resolved also when the walk failed only because a read failed: the tags of a bucket on the path
could not be read, or a grant of the role on the path sat in a policy document the export does not
hold. Nothing was fixed, and in the second case nothing on the path said why it went. Now the
pipeline walks the finding's stored path again. When every entity of it is still in the model, and
each hop that fails, fails only on a value not known (a test of the rule on an entity, the test ask
uses to mark a row) or on an edge out of a role or user whose admin_wildcard is not known, the
finding stays open. It takes one note for each such entity: the words that name the entity before
its lines (slice 6h), then slice 6j's words. Its last_seen stays the last walk that gave it. A twin
rule opens beside it as before. A hop that fails on what was read resolves it, as before.
"""

import copy
import json
import time

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import paths, posture, render
from codeguardian.v2.ask import unknown
from codeguardian.v2.machine import mark
from codeguardian.v2.pipeline import Pipeline
from codeguardian.v2.rules import load_rules, validate
from codeguardian.v2.schema import KEPT_MEMBERSHIP, NOT_LISTED, UNKNOWN_ATTRS, FixedClock, finding_id, not_known
from codeguardian.v2.store import Store
from test_v2_entra import BOB, DEPLOY_APP, G, HOSTILE, fx, model, snap
from test_v2_entra import app as entra_app
from test_v2_netpol import DENY
from v2_helpers import (ACCT, AGENT, FINANCE, FX, INTERNET, KB, NOW, POD, ROLE, SA, SNAPSHOT_AT, SVC, build, fixture,
                        k8s_item, role_entry)

LATER, AFTER, LAST = "2026-11-14T10:00:00Z", "2026-11-14T10:05:00Z", "2026-11-14T10:10:00Z"
AI_PATH = [INTERNET, SVC, POD, SA, ROLE, FINANCE]
AI_ID = finding_id("PATH-AI-001", FINANCE, AI_PATH)
TWIN_ID = finding_id("PATH-AI-002", FINANCE, AI_PATH)
# The words before a line about each entity (slice 6h), as the note must begin.
BUCKET_WORDS = '"example-finance-records" (arn:aws:s3:::example-finance-records): '
ROLE_WORDS = f'"sentinel-agent" (arn:aws:iam::{ACCT}:role/sentinel-agent): '
REPORTS_ARN = f"arn:aws:iam::{ACCT}:policy/reports-read"


def note(words, *attrs):
    """The note a kept path finding takes for one entity: its words, then slice 6j's words."""
    return (f"{words}not evaluated: {', '.join(attrs)} not known in the model; the finding is kept open from the last"
            " time the rule could be evaluated")


def kept_notes(f):
    return [n for n in f["notes"] if paths.KEPT_NOTE.match(n)]


# --- edits of the chain's exports -----------------------------------------------------------------

def reports_read(role):
    return next(p for p in role["RolePolicyList"] if p["PolicyName"] == "reports-read")


def _grant_in_a_document_not_held(data):
    # reports-read is attached as a managed policy whose document the export does not hold.
    role = role_entry(data, "sentinel-agent")
    role["RolePolicyList"].remove(reports_read(role))
    role["AttachedManagedPolicies"] = [{"PolicyName": "reports-read", "PolicyArn": REPORTS_ARN}]


def _grant_in_a_statement_not_evaluated(data):
    # The statement that grants s3:GetObject on the bucket names its actions with NotAction,
    # which the resolver does not read: it grants nothing from it and writes a line.
    statement = reports_read(role_entry(data, "sentinel-agent"))["PolicyDocument"]["Statement"][0]
    statement["NotAction"] = statement.pop("Action")


def _grant_removed(data):
    role = role_entry(data, "sentinel-agent")
    role["RolePolicyList"].remove(reports_read(role))


def _kb_in_a_document_not_held(data):
    # Another policy of the role, which does not grant the path's bucket, is not held.
    role = role_entry(data, "sentinel-agent")
    role["RolePolicyList"] = [p for p in role["RolePolicyList"] if p["PolicyName"] != "kb-read"]
    role["AttachedManagedPolicies"] = [{"PolicyName": "kb-read", "PolicyArn": f"arn:aws:iam::{ACCT}:policy/kb-read"}]


def _tags_denied(tags):
    tags["example-finance-records"] = {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}


def _not_sensitive(tags):
    tags["example-finance-records"] = {"TagSet": [{"Key": "data-classification", "Value": "internal"}]}


def again(tmp_path, pipe, at, iam=None, tags=None, buckets=None, k8s=None, ai=None):
    """A later snapshot of the chain: each export the fixture's, after an optional edit."""
    files = {}
    for key, rel, edit in (("iam", "aws/iam-wide.json", iam), ("tags", "aws/s3-tags.json", tags),
                           ("buckets", "aws/s3-buckets.json", buckets), ("k8s", "k8s/state.json", k8s),
                           ("ai", "ai/inventory.json", ai)):
        data = fixture(rel)
        if edit:
            edit(data)
        files[key] = tmp_path / f"{key}-{at[11:13]}{at[14:16]}.json"
        files[key].write_text(json.dumps(data))
    return pipe.snapshot(aws=(files["iam"], files["buckets"], files["tags"]), k8s=files["k8s"], ai=files["ai"], at=at)


def status(store, fid):
    f = store.finding(fid)
    return f and f["status"]


# --- the two cases of the user's answer -------------------------------------------------------------

def test_path_ai_001_stays_open_with_a_note_while_the_buckets_tags_are_not_read(tmp_path):
    store, pipe = build(tmp_path)
    first = store.finding(AI_ID)
    assert first["status"] == "open" and first["path"] == AI_PATH and kept_notes(first) == []
    # The tags of the bucket answer AccessDenied: whether it is sensitive is not known.
    changes = again(tmp_path, pipe, LATER, tags=_tags_denied)
    assert store.entity(FINANCE)["attrs"]["sensitive"] is None
    kept = store.finding(AI_ID)
    assert kept["status"] == "open" and kept["notes"] == sorted(first["notes"] + [note(BUCKET_WORDS, "sensitive")])
    # Its times stay those of the last walk that gave it; ingest counts it neither opened nor resolved.
    assert (kept["first_seen"], kept["last_seen"]) == (first["first_seen"], first["last_seen"])
    assert AI_ID not in changes["opened"] + changes["resolved"]
    # The twin opens beside it as before, and POST-S3-001 names the cause.
    assert status(store, TWIN_ID) == "open" and TWIN_ID in changes["opened"]
    assert [f["status"] for f in store.findings(rule_id="POST-S3-001")] == ["open"]
    # Read again and still sensitive: open, the note gone, last_seen moved; the twin resolves.
    again(tmp_path, pipe, AFTER)
    back = store.finding(AI_ID)
    assert back["status"] == "open" and back["notes"] == first["notes"] and back["last_seen"] > first["last_seen"]
    assert status(store, TWIN_ID) == "resolved"
    # Control: read whole and no longer sensitive: the walk fails on what was read, so it resolves.
    changes = again(tmp_path, pipe, LAST, tags=_not_sensitive)
    assert status(store, AI_ID) == "resolved" and AI_ID in changes["resolved"]
    assert kept_notes(store.finding(AI_ID)) == []


GRANT_NOT_KNOWN = {  # case -> the edit, and the posture finding that names the cause on the role
    "a-policy-document-not-in-the-model": (_grant_in_a_document_not_held, "POST-IAM-002"),
    "a-statement-not-evaluated": (_grant_in_a_statement_not_evaluated, "POST-IAM-003"),
}


@pytest.mark.parametrize("case", list(GRANT_NOT_KNOWN))
def test_path_ai_001_stays_open_with_a_note_while_the_roles_grants_are_not_known(tmp_path, case):
    edit, cause = GRANT_NOT_KNOWN[case]
    store, pipe = build(tmp_path)
    first = store.finding(AI_ID)
    changes = again(tmp_path, pipe, LATER, iam=edit)
    # The edge from the role to the bucket is gone, and what the role is granted is not known.
    assert store.edges(ROLE, "has_permission") and FINANCE not in {e["dst"] for e in store.edges(ROLE, "has_permission")}
    assert not_known("iam_role", "admin_wildcard", store.entity(ROLE)["attrs"])
    kept = store.finding(AI_ID)
    assert kept["status"] == "open" and kept["notes"] == sorted(first["notes"] + [note(ROLE_WORDS, "admin_wildcard")])
    assert kept["last_seen"] == first["last_seen"] and AI_ID not in changes["opened"] + changes["resolved"]
    # No twin reads a grant not known; the posture finding on the role names the cause.
    assert status(store, TWIN_ID) is None
    assert [(f["status"], f["primary_entity"]) for f in store.findings(rule_id=cause)] == [("open", ROLE)]
    # Read whole again: open, no note.
    again(tmp_path, pipe, AFTER)
    assert store.finding(AI_ID)["notes"] == first["notes"] and store.finding(AI_ID)["last_seen"] == AFTER[:-1] + ".000000Z"


def test_a_grant_removed_in_an_export_read_whole_resolves_the_path(tmp_path):
    store, pipe = build(tmp_path)
    changes = again(tmp_path, pipe, LATER, iam=_grant_removed)
    assert not not_known("iam_role", "admin_wildcard", store.entity(ROLE)["attrs"])
    assert status(store, AI_ID) == "resolved" and AI_ID in changes["resolved"]
    assert kept_notes(store.finding(AI_ID)) == []
    # Control: the same grant removed while another policy of the role is not held. What the role
    # is granted is not known, so the grant may be in that policy: the path stays open.
    store, pipe = build(tmp_path)
    again(tmp_path, pipe, LATER, iam=lambda d: (_grant_removed(d), _kb_in_a_document_not_held(d)))
    assert status(store, AI_ID) == "open"
    assert kept_notes(store.finding(AI_ID)) == [note(ROLE_WORDS, "admin_wildcard")]


# --- a hop that fails on what was read decides --------------------------------------------------

def _not_exposed(k8s):
    k8s_item(k8s, "Service", "sentinel-agent")["spec"]["selector"] = {"app": "nothing-runs-this"}


def _denied(k8s):
    k8s["items"].append(copy.deepcopy(DENY))


def _other_account(k8s):
    k8s_item(k8s, "Pod", "sentinel-agent-7d9f")["spec"]["serviceAccountName"] = "default"


def _no_agent(ai):
    ai["agents"] = []


def _bucket_gone(buckets):
    buckets["Buckets"] = [b for b in buckets["Buckets"] if b["Name"] != "example-finance-records"]


BREAKS = {  # case -> the export it edits, and the edit
    "the-service-no-longer-exposes-the-pod": ("k8s", _not_exposed),
    "a-networkpolicy-denies-the-pod": ("k8s", _denied),
    "the-pod-runs-as-another-service-account": ("k8s", _other_account),
    "the-agent-is-gone": ("ai", _no_agent),
    "the-bucket-is-not-sensitive": ("tags", _not_sensitive),
    "the-bucket-is-gone": ("buckets", _bucket_gone),
}


@pytest.mark.parametrize("case", list(BREAKS))
def test_a_hop_that_fails_on_what_was_read_resolves_the_path_beside_a_grant_not_known(tmp_path, case):
    key, edit = BREAKS[case]
    store, pipe = build(tmp_path)
    again(tmp_path, pipe, LATER, iam=_grant_in_a_document_not_held)
    assert status(store, AI_ID) == "open"
    # The grant is still not known, and another hop now fails on what was read: resolved.
    changes = again(tmp_path, pipe, AFTER, iam=_grant_in_a_document_not_held, **{key: edit})
    assert not_known("iam_role", "admin_wildcard", store.entity(ROLE)["attrs"])
    assert status(store, AI_ID) == "resolved" and AI_ID in changes["resolved"]
    assert kept_notes(store.finding(AI_ID)) == []
    # Control: the path's other entities are still in the model where the case does not remove one.
    if case != "the-bucket-is-gone":
        assert all(store.entity(n) for n in AI_PATH)


def test_an_entity_of_the_path_that_is_gone_resolves_it_whatever_is_not_known(tmp_path):
    store, pipe = build(tmp_path)
    again(tmp_path, pipe, LATER, tags=_tags_denied)
    assert status(store, AI_ID) == "open"

    def no_role(data):
        data["RoleDetailList"] = [r for r in data["RoleDetailList"] if r["RoleName"] != "sentinel-agent"]

    # The bucket's tags still not read, and the role gone from the export read whole.
    again(tmp_path, pipe, AFTER, tags=_tags_denied, iam=no_role)
    assert store.entity(ROLE) is None and status(store, AI_ID) == "resolved"
    # Control: the role still there keeps it open.
    store, pipe = build(tmp_path)
    again(tmp_path, pipe, LATER, tags=_tags_denied)
    again(tmp_path, pipe, AFTER, tags=_tags_denied)
    assert status(store, AI_ID) == "open"


# --- the note: one per entity, replaced, never added twice --------------------------------------------

def test_the_note_names_each_entity_whose_value_is_not_known_and_is_replaced_when_that_changes(tmp_path):
    store, pipe = build(tmp_path)
    first = store.finding(AI_ID)
    again(tmp_path, pipe, LATER, tags=_tags_denied)
    once = store.finding(AI_ID)
    # The same again adds no second note and writes nothing.
    again(tmp_path, pipe, AFTER, tags=_tags_denied)
    assert store.finding(AI_ID) == once
    # Both not known: a note for each entity.
    again(tmp_path, pipe, LAST, tags=_tags_denied, iam=_grant_in_a_document_not_held)
    both = store.finding(AI_ID)
    assert kept_notes(both) == sorted([note(BUCKET_WORDS, "sensitive"), note(ROLE_WORDS, "admin_wildcard")])
    assert both["notes"] == sorted(first["notes"] + kept_notes(both))
    # The tags read again: the bucket's note goes, the role's stays.
    again(tmp_path, pipe, "2026-11-14T10:15:00Z", iam=_grant_in_a_document_not_held)
    assert kept_notes(store.finding(AI_ID)) == [note(ROLE_WORDS, "admin_wildcard")]
    assert store.finding(AI_ID)["last_seen"] == first["last_seen"]


def test_a_finding_never_open_does_not_open_while_its_path_is_not_known(tmp_path):
    # The first snapshot cannot read the tags: no PATH-AI-001, only the twin.
    store, pipe = build(tmp_path, edit_tags=_tags_denied)
    assert store.finding(AI_ID) is None and status(store, TWIN_ID) == "open"
    again(tmp_path, pipe, LATER, tags=_tags_denied)
    assert store.finding(AI_ID) is None
    # Read: it opens. Fixed (no longer sensitive), then not known again: it stays resolved.
    again(tmp_path, pipe, AFTER)
    assert status(store, AI_ID) == "open"
    again(tmp_path, pipe, LAST, tags=_not_sensitive)
    assert status(store, AI_ID) == "resolved"
    changes = again(tmp_path, pipe, "2026-11-14T10:15:00Z", tags=_tags_denied)
    assert status(store, AI_ID) == "resolved" and AI_ID not in changes["opened"] + changes["resolved"]
    assert kept_notes(store.finding(AI_ID)) == []


def test_a_model_written_before_the_slice_keeps_a_path_resolved_this_way_until_the_walk_gives_it(tmp_path):
    store, pipe = build(tmp_path)
    again(tmp_path, pipe, LATER, tags=_tags_denied)
    # The code before this slice resolved the finding here. Such a model is left as it is.
    f = store.finding(AI_ID)
    store.put_finding({**f, "status": "resolved", "notes": [n for n in f["notes"] if not paths.KEPT_NOTE.match(n)]})
    again(tmp_path, pipe, AFTER, tags=_tags_denied)
    assert status(store, AI_ID) == "resolved" and kept_notes(store.finding(AI_ID)) == []
    # Control: the tags read again: the walk gives the path, and it opens again.
    again(tmp_path, pipe, LAST)
    assert status(store, AI_ID) == "open"


def test_a_stored_path_the_rule_cannot_walk_resolves(tmp_path):
    # A path stored by another version of the rule, or with an entity of another type at a hop,
    # is not this rule's walk: it resolves as before, whatever is not known.
    for path in (AI_PATH + [KB], [INTERNET, SVC, POD, SA, FINANCE], [INTERNET, SVC, POD, AGENT, ROLE, FINANCE]):
        store, pipe = build(tmp_path)
        again(tmp_path, pipe, LATER, tags=_tags_denied)
        fid = finding_id("PATH-AI-001", FINANCE, path)
        store.put_finding({**store.finding(AI_ID), "finding_id": fid, "path": path})
        again(tmp_path, pipe, AFTER, tags=_tags_denied)
        assert status(store, fid) == "resolved", path
        # Control: the finding with the path the rule walks stays open.
        assert status(store, AI_ID) == "open"


# --- every path rule that a read that failed can close ----------------------------------------------

def _rule(rule_id):
    return next(r for r in load_rules() if r["id"] == rule_id)


def _passing(conds):
    """Attrs that pass each condition."""
    value = {"eq": lambda c: c["value"], "ne": lambda c: "open", "nonempty": lambda c: ["x"], "empty": lambda c: [],
             "in": lambda c: c["value"][0], "prefix": lambda c: c["value"] + "x"}
    return {c["attr"]: value[c["op"]](c) for c in conds}


SENSITIVE = ({"sensitive": None}, {"sensitive": False}, ["sensitive"])
GRANT = ({"admin_wildcard": False, "unknown_policy_documents": ["p"]},
         {"admin_wildcard": False, "unknown_policy_documents": [], "not_evaluated": []}, ["admin_wildcard"])
# A principal whose roles are kept from an earlier read: the one it names may no longer hold.
OWNER = ({"privileged_roles": ["Global Administrator"], "roles_unread": [KEPT_MEMBERSHIP]},
         {"privileged_roles": ["Global Administrator"], "roles_unread": []}, ["privileged_roles"])
HOLDS = ({"privileged_roles": [], "roles_unread": [NOT_LISTED]}, {"privileged_roles": [], "roles_unread": []},
         ["privileged_roles"])
NOT_KNOWN = ({"privileged_roles": ["Global Administrator"], "roles_unread": [KEPT_MEMBERSHIP]},
             {"privileged_roles": [], "roles_unread": []}, ["privileged_roles"])
# (rule, what fails) -> (attrs that make it not known, attrs read that fail, the attrs the note names).
# "start" is the rule's start_where on the path's first entity, "where" a hop's where on the entity
# it enters, and "grant" the has_permission hop's edge, gone, out of a role whose grants are not known.
ROWS = {
    ("PATH-AI-001", "where"): SENSITIVE, ("PATH-AI-001", "grant"): GRANT,
    ("PATH-AI-001-NP", "where"): SENSITIVE, ("PATH-AI-001-NP", "grant"): GRANT,
    ("PATH-AI-002", "grant"): GRANT, ("PATH-AI-002-NP", "grant"): GRANT,
    ("PATH-DEPLOY-001", "where"): SENSITIVE, ("PATH-DEPLOY-001", "grant"): GRANT,
    ("PATH-DEPLOY-002", "grant"): GRANT,
    ("PATH-ENTRA-001", "start"): OWNER, ("PATH-ENTRA-001", "where"): HOLDS,
    ("PATH-ENTRA-002", "where"): HOLDS,
    ("PATH-ENTRA-003", "where"): NOT_KNOWN,
    ("PATH-ENTRA-004", "start"): OWNER, ("PATH-ENTRA-004", "where"): NOT_KNOWN,
}
ROW_IDS = [f"{r}-{what}" for r, what in ROWS]


def test_the_table_holds_every_path_rule_that_a_read_that_failed_can_close():
    held = set()
    for r in load_rules():
        if r["kind"] != "path":
            continue
        starts = [(t, c) for t in paths.R.types(r["start"]) for c in r.get("start_where", [])]
        if any((t, c["attr"]) in UNKNOWN_ATTRS for t, c in starts):
            held.add((r["id"], "start"))
        if any((t, c["attr"]) in UNKNOWN_ATTRS for h in r["hops"] for t in paths.R.types(h["to"]) for c in h.get("where", [])):
            held.add((r["id"], "where"))
        froms = [paths.R.types(r["start"])] + [paths.R.types(h["to"]) for h in r["hops"]]
        if any((t, "admin_wildcard") in UNKNOWN_ATTRS for h, src, dst in zip(r["hops"], froms, froms[1:])
               for t in (src if h["dir"] == "out" else dst)):
            held.add((r["id"], "grant"))
    assert held == set(ROWS)


def walked(rule):
    """A model with no collector that holds one walk of the rule, and a pipeline over the rule."""
    store = Store()
    nodes = [f"test:{paths.R.types(rule['start'])[0]}:0"]
    store.upsert_entity(nodes[0], paths.R.types(rule["start"])[0], _passing(rule.get("start_where", [])), {}, "builtin",
                        LATER)
    for n, hop in enumerate(rule["hops"], 1):
        etype = paths.R.types(hop["to"])[0]
        nodes.append(f"test:{etype}:{n}")
        store.upsert_entity(nodes[n], etype, _passing(hop.get("where", [])), {}, "builtin", LATER)
        attrs = {**_passing(hop.get("edge_where", [])), **({"actions": hop["edge_allows"]} if "edge_allows" in hop else {})}
        ends = (nodes[n - 1], nodes[n]) if hop["dir"] == "out" else (nodes[n], nodes[n - 1])
        store.upsert_edge(hop["edge"], *ends, attrs, "builtin", LATER)
        for m, s in enumerate(hop.get("require", [])):
            other = f"test:{s['to']}:{n}.{m}"
            store.upsert_entity(other, s["to"], {}, {}, "builtin", LATER)
            store.upsert_edge(s["edge"], *((nodes[n], other) if s["dir"] == "out" else (other, nodes[n])), {}, "builtin",
                              LATER)
    return store, Pipeline(store, [rule], FixedClock(NOW)), nodes


def _at(rule, what):
    """The index on the path of the entity whose value the row makes not known."""
    if what == "start":
        return 0
    if what == "where":
        return next(n for n, h in enumerate(rule["hops"], 1) if h.get("where"))
    return next(n for n, h in enumerate(rule["hops"]) if h["edge"] == "has_permission")


def _put(store, nodes, n, attrs, at, rule, what):
    ent = store.entity(nodes[n])
    store.upsert_entity(ent["id"], ent["type"], {**ent["attrs"], **attrs}, {}, "builtin", at)
    if what == "grant":
        (edge,) = store.edges(nodes[n], "has_permission")
        store.delete_edge(edge["id"], at)


@pytest.mark.parametrize("row", list(ROWS), ids=ROW_IDS)
def test_each_path_rule_keeps_its_open_finding_with_a_note_while_the_cause_is_a_read_that_failed(row):
    rule_id, what = row
    not_known_attrs, read, named = ROWS[row]
    rule = _rule(rule_id)
    store, pipe, nodes = walked(rule)
    fid = finding_id(rule_id, nodes[-1], nodes)
    assert pipe.evaluate_all(LATER)["opened"] == [fid]
    first = store.finding(fid)
    n = _at(rule, what)
    _put(store, nodes, n, not_known_attrs, AFTER, rule, what)
    assert pipe.evaluate_all(AFTER) == {"opened": [], "resolved": []}
    kept = store.finding(fid)
    ent = store.entity(nodes[n])
    assert kept["status"] == "open" and kept["last_seen"] == first["last_seen"]
    assert kept_notes(kept) == [paths.named(ent) + posture.kept_note(named)]
    assert paths.unread(store, rule, nodes) == [(ent, named)]
    # The attrs the note names are those ask marks the row with, or the role's grants not known.
    if what == "grant":
        assert not_known(ent["type"], "admin_wildcard", ent["attrs"])
    else:
        where = rule.get("start_where", []) if what == "start" else rule["hops"][n - 1]["where"]
        assert unknown({"find": ent["type"], "where": where}, ent["attrs"]) == named
    # Read whole and failing: resolved, and the note goes.
    _put(store, nodes, n, read, LAST, rule, "read")
    assert pipe.evaluate_all(LAST) == {"opened": [], "resolved": [fid]}
    assert store.finding(fid)["status"] == "resolved" and kept_notes(store.finding(fid)) == []
    # Control: a finding that is not open does not open, or take the note, while its value is not known.
    _put(store, nodes, n, not_known_attrs, "2026-11-14T10:15:00Z", rule, "read")
    assert pipe.evaluate_all("2026-11-14T10:15:00Z") == {"opened": [], "resolved": []}
    assert store.finding(fid)["status"] == "resolved" and kept_notes(store.finding(fid)) == []


def test_the_role_or_user_named_is_the_one_the_gone_edge_went_out_of():
    # A rule that walks from a bucket back to the role that can read it (has_permission "in"):
    # the role is the hop's far end, and the note names it.
    back = validate({"id": "TEST-BACK", "version": 1, "kind": "path", "severity": "low", "title": "t", "frameworks": [],
                     "start": "s3_bucket", "hops": [{"edge": "has_permission", "dir": "in", "to": "iam_role"}]})
    store, pipe, nodes = walked(back)
    fid = finding_id("TEST-BACK", nodes[-1], nodes)
    pipe.evaluate_all(LATER)
    role = store.entity(nodes[1])
    store.upsert_entity(role["id"], "iam_role", GRANT[0], {}, "builtin", AFTER)
    (edge,) = store.edges(nodes[1], "has_permission")
    store.delete_edge(edge["id"], AFTER)
    pipe.evaluate_all(AFTER)
    assert status(store, fid) == "open" and kept_notes(store.finding(fid)) == [
        paths.named(store.entity(nodes[1])) + posture.kept_note(["admin_wildcard"])]
    # Control: an edge into a role whose grants are not known (a service account's assumes) that
    # goes resolves the path: the role's policies do not make that edge.
    assumes = validate({"id": "TEST-ASSUMES", "version": 1, "kind": "path", "severity": "low", "title": "t",
                        "frameworks": [], "start": "service_account",
                        "hops": [{"edge": "assumes", "dir": "out", "to": "iam_role"}]})
    store, pipe, nodes = walked(assumes)
    fid = finding_id("TEST-ASSUMES", nodes[-1], nodes)
    pipe.evaluate_all(LATER)
    store.upsert_entity(nodes[1], "iam_role", GRANT[0], {}, "builtin", AFTER)
    (edge,) = store.edges(nodes[0], "assumes")
    store.delete_edge(edge["id"], AFTER)
    assert pipe.evaluate_all(AFTER)["resolved"] == [fid]



def test_an_edge_of_another_type_between_the_two_entities_of_a_hop_does_not_hold_it():
    # A service principal can own the application it represents: two edges of different types
    # join the two. PATH-ENTRA-004 opens from it. Then the owner's roles are not known and the owns
    # edge goes on what was read. The represents edge does not stand for the owns hop: resolved.
    rule = _rule("PATH-ENTRA-004")

    def model(owns=True):
        store = Store()
        sp, app = "test:service_principal:0", "test:entra_application:1"
        store.upsert_entity(sp, "service_principal", {"privileged_roles": [], "roles_unread": []}, {}, "builtin", LATER)
        store.upsert_entity(app, "entra_application", {"privileged_roles": [], "roles_unread": [NOT_LISTED]}, {},
                            "builtin", LATER)
        store.upsert_edge("owns", sp, app, {}, "builtin", LATER)
        store.upsert_edge("represents", sp, app, {}, "builtin", LATER)
        pipe = Pipeline(store, [rule], FixedClock(NOW))
        fid = finding_id("PATH-ENTRA-004", app, [sp, app])
        assert pipe.evaluate_all(LATER)["opened"] == [fid]
        store.upsert_entity(sp, "service_principal", OWNER[0], {}, "builtin", AFTER)
        if not owns:
            (edge,) = store.edges(sp, "owns")
            store.delete_edge(edge["id"], AFTER)
        return store, pipe.evaluate_all(AFTER), fid

    store, changes, fid = model(owns=False)
    assert store.edges("test:service_principal:0", "represents") and changes["resolved"] == [fid]
    # Control: the owns edge still there, only the owner's roles not known: kept, with the note.
    store, changes, fid = model()
    assert changes == {"opened": [], "resolved": []} and status(store, fid) == "open"
    assert kept_notes(store.finding(fid)) == [paths.named(store.entity("test:service_principal:0"))
                                             + posture.kept_note(["privileged_roles"])]

# --- Entra ID, from the fixture --------------------------------------------------------------------

DEPLOY_WORDS = f'"deploy-bot" ({G("d1")}): '


def _deploy_role_not_listed(data):
    # deploy-bot's service principal holds a role whose definition the snapshot does not list.
    (a,) = [a for a in data["role_assignments"] if a["principalId"] == G("f1")]
    a["roleDefinitionId"] = G("9999")


def _deploy_role_removed(data):
    data["role_assignments"] = [a for a in data["role_assignments"] if a["principalId"] != G("f1")]


def test_path_entra_001_stays_open_while_the_applications_roles_are_not_known_and_path_entra_004_opens(tmp_path):
    store, pipe = model()
    data = fx()
    snap(tmp_path, pipe, data)
    fid = finding_id("PATH-ENTRA-001", DEPLOY_APP, [BOB, DEPLOY_APP])
    twin = finding_id("PATH-ENTRA-004", DEPLOY_APP, [BOB, DEPLOY_APP])
    first = store.finding(fid)
    assert first["status"] == "open" and store.finding(twin) is None
    _deploy_role_not_listed(data)
    changes = snap(tmp_path, pipe, data, at=LATER, name="not-listed.json")
    assert store.entity(DEPLOY_APP)["attrs"]["roles_unread"] == [NOT_LISTED]
    kept = store.finding(fid)
    assert kept["status"] == "open" and kept_notes(kept) == [note(DEPLOY_WORDS, "privileged_roles")]
    assert kept["last_seen"] == first["last_seen"] and fid not in changes["opened"] + changes["resolved"]
    assert status(store, twin) == "open" and twin in changes["opened"]
    # Control: the role removed, read whole: the application holds none, and both resolve.
    data = fx()
    _deploy_role_removed(data)
    changes = snap(tmp_path, pipe, data, at=AFTER, name="removed.json")
    assert status(store, fid) == "resolved" and status(store, twin) == "resolved"
    assert {fid, twin} <= set(changes["resolved"])


# --- the note's words, whatever the names hold --------------------------------------------------------

def test_the_note_names_the_entity_escaped_and_no_name_forges_a_line_or_a_note(tmp_path, capsys):
    def hostile(data):
        entra_app(data, "deploy-bot")["application"]["displayName"] = HOSTILE

    db = tmp_path / "hostile.db"
    store = Store(str(db))
    pipe = Pipeline(store, load_rules(), FixedClock(NOW))
    data = fx()
    hostile(data)
    snap(tmp_path, pipe, data)
    _deploy_role_not_listed(data)
    snap(tmp_path, pipe, data, at=LATER, name="hostile.json")
    fid = finding_id("PATH-ENTRA-001", DEPLOY_APP, [BOB, DEPLOY_APP])
    (kept,) = kept_notes(store.finding(fid))
    words = paths.named(store.entity(DEPLOY_APP))
    assert kept == note(words, "privileged_roles") and "\n" not in kept and "\x1b" not in kept and HOSTILE not in kept
    assert words.startswith(json.dumps(HOSTILE)[:40])
    store.close()
    # One line in findings, escaped as any note: the name forges no finding line.
    assert cli(["findings", "--db", str(db), "--now", NOW]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert f"  note: {render.safe(kept)}" in lines
    assert not any(line.startswith("- [resolved] high POST-ENTRA-001 v1: forged") for line in lines)
    # The pattern takes a kept path note for any name, and nothing else.
    assert paths.KEPT_NOTE.match(note(BUCKET_WORDS, "sensitive"))
    assert paths.KEPT_NOTE.match(note('"a \\" b" (x\\\\y): ', "admin_wildcard"))
    assert paths.KEPT_NOTE.match(note("null (0): ", "sensitive", "admin_wildcard"))
    assert not paths.KEPT_NOTE.match(posture.kept_note(["sensitive"]))
    assert not paths.KEPT_NOTE.match(note(BUCKET_WORDS, "sensitive") + "\n- [resolved] high X")
    assert not paths.KEPT_NOTE.match(note(BUCKET_WORDS, '"sensitive"'))
    assert not paths.KEPT_NOTE.match(BUCKET_WORDS + "the tags could not be read")
    assert not paths.KEPT_NOTE.match(note('"a" (x"y): ', "sensitive"))
    # A posture finding's note of slice 6j is not one of these, and the other way round.
    assert not posture.KEPT_NOTE.match(note(BUCKET_WORDS, "sensitive"))
    # findings --format json puts the note under not_evaluated.
    assert mark(note(BUCKET_WORDS, "sensitive")) == "not_evaluated"



def test_the_notes_pattern_reads_no_more_than_named_writes_so_a_long_line_from_an_export_is_read_quickly(tmp_path):
    # The longest words named writes, with every character of the name and the ID escaped, make a
    # kept note.
    for name, native in (('"' * 200, '"' * 1000), ("\u0001" * 200, "\\" * 1000), ({"k": [0] * 99}, "a" * 1000)):
        words = paths.named({"id": f"aws:iam_role:{native}", "attrs": {"name": name}})
        assert paths.KEPT_NOTE.match(note(words, "admin_wildcard")), words[:20]
    # One character of name, or of ID, more than named writes is no such note.
    assert paths.KEPT_NOTE.match(note('"' + "a" * 118 + '" (x): ', "sensitive"))
    assert not paths.KEPT_NOTE.match(note('"' + "a" * 119 + '" (x): ', "sensitive"))
    assert paths.KEPT_NOTE.match(note('"a" (' + "b" * 718 + "): ", "sensitive"))
    assert not paths.KEPT_NOTE.match(note('"a" (' + "b" * 719 + "): ", "sensitive"))

    # A statement whose Effect is 20,000 characters of " (" puts that text, uncut, in a line of the
    # role on the path, and the path finding takes the line as a note. Every note is read at each
    # resolve: with a pattern of no bound, this one took seconds.
    def odd(data):
        role_entry(data, "sentinel-agent")["RolePolicyList"].append({"PolicyName": "odd", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": [{"Effect": " (" * 10000, "Action": "s3:GetObject", "Resource": "*"}]}})

    store, pipe = build(tmp_path, edit_iam=odd)
    (line,) = [n for n in store.finding(AI_ID)["notes"] if len(n) > 20000]
    assert line.startswith(ROLE_WORDS)
    start = time.perf_counter()
    assert not paths.KEPT_NOTE.match(line)
    assert time.perf_counter() - start < 0.5
    # Control: the path resolves on what was read, and the line stays whole in its notes.
    changes = again(tmp_path, pipe, LATER, iam=odd, k8s=_not_exposed)
    assert AI_ID in changes["resolved"] and line in store.finding(AI_ID)["notes"]

# --- the command line -----------------------------------------------------------------------------------

def test_ingest_findings_and_history_show_a_kept_path_finding_as_neither_opened_nor_resolved(tmp_path, capsys):
    db = tmp_path / "kept.db"
    tags = tmp_path / "tags-denied.json"
    data = fixture("aws/s3-tags.json")
    _tags_denied(data)
    tags.write_text(json.dumps(data))
    aws = ["--aws-iam", str(FX / "aws" / "iam-wide.json"), "--aws-buckets", str(FX / "aws" / "s3-buckets.json")]
    rest = ["--k8s", str(FX / "k8s" / "state.json"), "--ai", str(FX / "ai" / "inventory.json")]
    base = ["--db", str(db), "--now", NOW]
    assert cli(["ingest", *base, "--at", SNAPSHOT_AT, *aws, "--aws-tags", str(FX / "aws" / "s3-tags.json"), *rest]) == 0
    assert f"opened: {AI_ID}" in capsys.readouterr().out.splitlines()
    assert cli(["ingest", *base, "--at", LATER, *aws, "--aws-tags", str(tags), *rest, "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    # The twin and POST-S3-001 open; the kept finding is in no list.
    assert AI_ID not in doc["opened"] + doc["resolved"] + doc["reopened"] and TWIN_ID in doc["opened"]
    assert cli(["findings", *base]) == 0
    lines = capsys.readouterr().out.splitlines()
    (head,) = [n for n, line in enumerate(lines) if line.startswith("- [open] critical PATH-AI-001 ")]
    assert f"  note: {render.safe(note(BUCKET_WORDS, 'sensitive'))}" in lines[head:head + 12]
    assert cli(["findings", *base, "--format", "json"]) == 0
    (f,) = [f for f in json.loads(capsys.readouterr().out)["findings"] if f["finding_id"] == AI_ID]
    assert f["status"] == "open" and note(BUCKET_WORDS, "sensitive") in f["marks"]["not_evaluated"]
    # The history rebuilt from the journal shows it opened, and never resolved.
    assert cli(["findings", *base, "--history", "--format", "json"]) == 0
    (entry,) = [e for e in json.loads(capsys.readouterr().out)["history"] if e["finding"]["finding_id"] == AI_ID]
    assert [c["change"] for c in entry["changes"]] == ["opened"]
    # Control: read whole and not sensitive: ingest resolves it and says so.
    _not_sensitive(data)
    tags.write_text(json.dumps(data))
    assert cli(["ingest", *base, "--at", AFTER, *aws, "--aws-tags", str(tags), *rest, "--format", "json"]) == 0
    assert AI_ID in json.loads(capsys.readouterr().out)["resolved"]


def test_the_diary_commands_keep_path_ai_001_open_while_the_buckets_tags_are_not_read(tmp_path, capsys):
    # The diary's commands for this slice: the chain, then its AWS export with the bucket's tags
    # answered AccessDenied (fixtures/chain/aws/s3-tags-denied.json), then the AWS export again.
    denied = json.loads((FX / "aws" / "s3-tags-denied.json").read_text())
    tags = fixture("aws/s3-tags.json")
    _tags_denied(tags)
    assert denied == tags
    base = ["--db", str(tmp_path / "paths.db"), "--now", NOW]
    aws = ["--aws-iam", str(FX / "aws" / "iam-wide.json"), "--aws-buckets", str(FX / "aws" / "s3-buckets.json")]
    assert cli(["ingest", *base, "--at", SNAPSHOT_AT, *aws, "--aws-tags", str(FX / "aws" / "s3-tags.json"),
                "--k8s", str(FX / "k8s" / "state.json"), "--ai", str(FX / "ai" / "inventory.json")]) == 0
    assert capsys.readouterr().out.splitlines()[0] == "opened 5, resolved 0 findings"
    # PATH-AI-002 and POST-S3-001 open; PATH-AI-001 stays open. Before this slice the line read
    # "opened 2, resolved 1 findings".
    assert cli(["ingest", *base, "--at", LATER, *aws, "--aws-tags", str(FX / "aws" / "s3-tags-denied.json")]) == 0
    assert capsys.readouterr().out.splitlines() == ["opened 2, resolved 0 findings", *sorted(
        f"opened: {fid}" for fid in (TWIN_ID, finding_id("POST-S3-001", FINANCE, [])))]
    assert cli(["findings", *base]) == 0
    lines = capsys.readouterr().out.splitlines()
    (head,) = [n for n, line in enumerate(lines) if line.startswith("- [open] critical PATH-AI-001 ")]
    assert lines[head + 3] == f"  note: {render.safe(note(BUCKET_WORDS, 'sensitive'))}"
    assert lines[head + 5] == "  first seen 2026-11-14T09:55:00.000000Z, last seen 2026-11-14T09:55:00.000000Z, events 0"
    # Read again: the twin and POST-S3-001 resolve, and PATH-AI-001 is no longer reopened.
    assert cli(["ingest", *base, "--at", AFTER, *aws, "--aws-tags", str(FX / "aws" / "s3-tags.json")]) == 0
    assert capsys.readouterr().out.splitlines()[0] == "opened 0, resolved 2 findings"


def test_a_deny_statement_on_the_role_keeps_the_path_open_after_its_grant_goes(tmp_path):
    # A Deny statement grants nothing, but the resolver writes a line that is not evaluated for it,
    # and such a line makes the role's grants not known (slice 2g), as it keeps POST-IAM-001 open
    # (slice 6j). The operator guide names this as a limit.
    def deny(data):
        role_entry(data, "sentinel-agent")["RolePolicyList"].append({"PolicyName": "deny-delete", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}]}})

    store, pipe = build(tmp_path, edit_iam=deny)
    assert status(store, AI_ID) == "open"
    again(tmp_path, pipe, LATER, iam=lambda d: (deny(d), _grant_removed(d)))
    attrs = store.entity(ROLE)["attrs"]
    assert attrs["unknown_policy_documents"] == [] and [line[:30] for line in attrs["not_evaluated"]] == [
        "Deny statements not subtracted"]
    assert status(store, AI_ID) == "open" and kept_notes(store.finding(AI_ID)) == [note(ROLE_WORDS, "admin_wildcard")]
    # Control: the same grant removed with no Deny statement on the role resolves the path.
    store, pipe = build(tmp_path)
    again(tmp_path, pipe, LATER, iam=_grant_removed)
    assert status(store, AI_ID) == "resolved"
