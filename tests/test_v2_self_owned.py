"""Slice 6p: an application's own service principal that owns it opens no owner path, and an owner
whose own roles are not known opens PATH-ENTRA-001 or PATH-ENTRA-004 with a note that says why.

The user chose on 2026-12-14 (choice (a) of the entry on an owner whose roles are not known, build
of slice 6i) that both rules keep reading such an owner as one that holds no privileged role. The
finding opens, and its notes name the owner and each mark of its roles_unread. Before this slice an
owner marked only "unread role-holding group" (slice 6l) got no line of its own, so nothing on the
finding said why its roles were not known.

One case goes. A service principal is the instance of its application in the tenant (the
represents edge), and the application holds the roles of its service principals. An owner that is
the owned application's own service principal signs in as that application already: it gains no
role by the ownership. Both rules' owns hop now names represents in unless_edge, a hop key the
rule loader reads: the hop does not enter an entity that such an edge joins to the entity it
leaves. Only an edge the model holds counts. A service principal whose appId could not be read
joins no application, so it opens the path as before.

The fixture is the slice 5 export, edited in each test. Entra ID holds one service principal for an
application in a tenant, so a service principal that holds no role cannot be the own service
principal of an application that holds one: for PATH-ENTRA-001 the case is a model written in the
test. Nothing here calls Microsoft.
"""

import copy
import json

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import paths, posture, render
from codeguardian.v2 import rules as R
from codeguardian.v2.collectors import CollectorError, Delta
from codeguardian.v2.pipeline import Pipeline
from codeguardian.v2.rules import RuleError, load_rules, validate
from codeguardian.v2.schema import (DEEPER, KEPT_MEMBERSHIP, NOT_LISTED, UNJOINED, UNREAD_GROUP, FixedClock,
                                     finding_id)
from codeguardian.v2.store import Store
from test_v2_entra import (BOB, CI_SP, DEPLOY_APP, DOCS_SP, G, HOSTILE, REPORTS_APP, REPORTS_SP, app, fx, model, snap,
                           user)
from v2_helpers import ENTRA, NOW

LATER, AFTER = "2026-11-14T10:00:00Z", "2026-11-14T10:05:00Z"
SP_TYPE, USER_TYPE = "#microsoft.graph.servicePrincipal", "#microsoft.graph.user"
WORDS = "its privileged roles are not known"
# helpdesk-tool's service principal: no application of the tenant joins it.
HELPDESK_SP = f"entra:service_principal:{G('f5')}"
# The owns hop's key in both rules, as the rule file writes it.
UNLESS = [{"edge": "represents", "dir": "out"}]


def rule(rule_id):
    return next(r for r in load_rules() if r["id"] == rule_id)


def before(rule_id):
    """The rule as it was before this slice: version 1, its owns hop with no unless_edge."""
    old = copy.deepcopy(rule(rule_id))
    for h in old["hops"]:
        h.pop("unless_edge", None)
    return validate({**old, "version": 1})


def opened(store, rule_id):
    return sorted(tuple(f["path"]) for f in store.findings(status="open", rule_id=rule_id))


def finding(store, rule_id, path):
    return store.finding(finding_id(rule_id, path[-1], list(path)))


def owner_note(store, eid, mark=None):
    words = paths.named(store.entity(eid)) + WORDS
    return words if mark is None else f"{words}; roles_unread names {mark}"


# --- the fixture: reports-app owned by its own service principal -------------------------------------

def reports_not_known(data, owner):
    """reports-app's own service principal holds a role whose definition the snapshot does not list,
    in place of its own, so reports-app holds no role that was read and takes the mark; docs-sync's
    service principal loses its own role. owner (a user or service principal) is reports-app's one
    owner."""
    for a in data["role_assignments"]:
        if a["principalId"] == G("f2"):
            a["roleDefinitionId"] = G("9999")
    data["role_assignments"] = [a for a in data["role_assignments"] if a["principalId"] != G("f3")]
    kind, tail = owner
    app(data, "reports-app")["owners"] = [{"@odata.type": kind, "id": G(tail)}]
    return data


def built(tmp_path, data, name="entra.json"):
    store, pipe = model()
    snap(tmp_path, pipe, data, name=name)
    return store, pipe


def test_an_applications_own_service_principal_that_owns_it_opens_no_path_entra_004(tmp_path):
    store, _ = built(tmp_path, reports_not_known(fx(), (SP_TYPE, "f2")))
    assert [e["dst"] for e in store.edges(REPORTS_SP, "represents")] == [REPORTS_APP]
    assert store.entity(REPORTS_APP)["attrs"]["roles_unread"] == [NOT_LISTED]
    assert [e["dst"] for e in store.edges(REPORTS_SP, "owns")] == [REPORTS_APP]
    assert opened(store, "PATH-ENTRA-004") == []
    assert opened(store, "PATH-ENTRA-001") == sorted([(BOB, CI_SP), (BOB, DEPLOY_APP)])
    # Control: another application's own service principal, which holds no role, owns reports-app:
    # it is not reports-app's, so the path opens, as before.
    store, _ = built(tmp_path, reports_not_known(fx(), (SP_TYPE, "f3")), name="other-sp.json")
    assert store.edges(DOCS_SP, "represents") and store.entity(DOCS_SP)["attrs"]["privileged_roles"] == []
    assert opened(store, "PATH-ENTRA-004") == [(DOCS_SP, REPORTS_APP)]
    # Control: a user that holds no role owns it: the path opens, as before.
    store, _ = built(tmp_path, reports_not_known(fx(), (USER_TYPE, "b2")), name="user.json")
    assert opened(store, "PATH-ENTRA-004") == [(BOB, REPORTS_APP)]


def test_an_applications_own_service_principal_still_opens_the_path_to_another_application(tmp_path):
    # reports-app's own service principal holds no role that was read and owns deploy-bot, which
    # holds Application Administrator through its own service principal: PATH-ENTRA-001 opens.
    data = reports_not_known(fx(), (SP_TYPE, "f2"))
    app(data, "deploy-bot")["owners"].append({"@odata.type": SP_TYPE, "id": G("f2")})
    store, _ = built(tmp_path, data)
    assert opened(store, "PATH-ENTRA-001") == sorted([(BOB, CI_SP), (BOB, DEPLOY_APP), (REPORTS_SP, DEPLOY_APP)])
    assert opened(store, "PATH-ENTRA-004") == []
    f = finding(store, "PATH-ENTRA-001", (REPORTS_SP, DEPLOY_APP))
    assert owner_note(store, REPORTS_SP, NOT_LISTED) in f["notes"]


def second_service_principal(data, app_id):
    """helpdesk-tool's service principal, which no application of the tenant joins, holds no role, takes
    app_id as its appId, and is an owner of deploy-bot, which holds Application Administrator through
    its own service principal."""
    data["role_assignments"] = [a for a in data["role_assignments"] if a["principalId"] != G("f5")]
    next(e for e in data["service_principals"] if e["service_principal"]["id"] == G("f5"))[
        "service_principal"]["appId"] = app_id
    app(data, "deploy-bot")["owners"].append({"@odata.type": SP_TYPE, "id": G("f5")})
    return data


def test_an_export_with_two_service_principals_of_one_appid_is_refused(tmp_path):
    # The review of slice 6p. A tenant holds one service principal for an application (appId is an
    # alternate key of servicePrincipal in Graph), and the owns hop's unless_edge reads a represents
    # edge as the owned application's own service principal. A file in which helpdesk-tool's service
    # principal took deploy-bot's appId was read: two represents edges went into deploy-bot, and the
    # PATH-ENTRA-001 that opened from helpdesk-tool before the slice closed, with nothing said. Now the
    # file is refused, as one with two applications of one appId is, in either letter case, and the
    # model stands.
    store, pipe = built(tmp_path, fx())
    before_paths = opened(store, "PATH-ENTRA-001")
    for i, app_id in enumerate((G("e1"), G("e1").upper())):
        with pytest.raises(CollectorError, match="service_principals: two service principals have one appId"):
            snap(tmp_path, pipe, second_service_principal(fx(), app_id), at=LATER, name=f"two-{i}.json")
        assert store.source("entra.state")["status"] == "failed"
        assert opened(store, "PATH-ENTRA-001") == before_paths and store.edges(HELPDESK_SP, "represents") == []
    # Control: with an appId of its own, which no application of the tenant holds, the file is read,
    # and PATH-ENTRA-001 opens from helpdesk-tool to deploy-bot.
    store, _ = built(tmp_path, second_service_principal(fx(), G("e9")), name="own.json")
    assert store.edges(HELPDESK_SP, "represents") == []
    assert (HELPDESK_SP, DEPLOY_APP) in opened(store, "PATH-ENTRA-001")
    # Control: two appIds that could not be read are no appId: each joins nothing, and the file is read.
    data = second_service_principal(fx(), "not-a-guid")
    next(e for e in data["service_principals"] if e["service_principal"]["id"] == G("f3"))[
        "service_principal"]["appId"] = "not-a-guid"
    store, _ = built(tmp_path, data, name="unread.json")
    assert store.source("entra.state")["status"] == "ok" and (HELPDESK_SP, DEPLOY_APP) in opened(store, "PATH-ENTRA-001")


def test_a_service_principal_whose_appid_could_not_be_read_opens_the_path_as_before(tmp_path):
    # Its appId is not a GUID, so the collector joins it to no application: no represents edge, and
    # reports-app may hold its roles (unjoined service principal, roles None). Whether it is
    # reports-app's own is not known, so the path opens, the wider side, with both entities' notes.
    data = reports_not_known(fx(), (SP_TYPE, "f2"))
    next(e for e in data["service_principals"] if e["service_principal"]["id"] == G("f2"))[
        "service_principal"]["appId"] = "not-a-guid"
    store, _ = built(tmp_path, data)
    assert store.edges(REPORTS_SP, "represents") == []
    assert store.entity(REPORTS_APP)["attrs"]["privileged_roles"] is None
    assert opened(store, "PATH-ENTRA-004") == [(REPORTS_SP, REPORTS_APP)]
    notes = finding(store, "PATH-ENTRA-004", (REPORTS_SP, REPORTS_APP))["notes"]
    assert owner_note(store, REPORTS_SP, NOT_LISTED) in notes
    assert "the application's privileged roles are not known; roles_unread names unjoined service principal" in notes


# --- PATH-ENTRA-001, on a model written here -----------------------------------------------------------

def owner_model(edges, roles=("Global Administrator",)):
    """A service principal that holds no role, an application that holds roles, and the given
    edges, each (type, src, dst) by short name."""
    store = Store()
    ids = {"sp": "test:service_principal:sp", "app": "test:entra_application:app",
           "other": "test:entra_application:other"}
    store.upsert_entity(ids["sp"], "service_principal", {"name": "sp", "privileged_roles": [], "roles_unread": []},
                        {}, "builtin", LATER)
    for key in ("app", "other"):
        store.upsert_entity(ids[key], "entra_application",
                            {"name": key, "privileged_roles": list(roles), "roles_unread": []}, {}, "builtin", LATER)
    for etype, src, dst in edges:
        store.upsert_edge(etype, ids[src], ids[dst], {}, "builtin", LATER)
    return store, ids


def test_an_applications_own_service_principal_that_owns_it_opens_no_path_entra_001():
    rules = [rule("PATH-ENTRA-001")]
    store, ids = owner_model([("owns", "sp", "app"), ("represents", "sp", "app")])
    assert Pipeline(store, rules, FixedClock(NOW)).evaluate_all(LATER)["opened"] == []
    # Control: it represents another application, not the one it owns: the path opens.
    store, ids = owner_model([("owns", "sp", "app"), ("represents", "sp", "other")])
    assert Pipeline(store, rules, FixedClock(NOW)).evaluate_all(LATER)["opened"] == [
        finding_id("PATH-ENTRA-001", ids["app"], [ids["sp"], ids["app"]])]
    # Control: the rule as it was before the slice opens it, so the hop's key is what keeps it.
    store, ids = owner_model([("owns", "sp", "app"), ("represents", "sp", "app")])
    assert len(Pipeline(store, [before("PATH-ENTRA-001")], FixedClock(NOW)).evaluate_all(LATER)["opened"]) == 1


# --- an owner whose own roles are not known --------------------------------------------------------------

def marked_owner(marks, name="owner"):
    """A user that holds no role that was read, with marks as its roles_unread (None: no list, a
    model written before slice 5's rework), who owns an application that holds a role and one whose
    roles are not known."""
    store = Store()
    u, held, unknown = "test:entra_user:u", "test:entra_application:held", "test:entra_application:unknown"
    attrs = {"name": name, "privileged_roles": []}
    if marks is not None:
        attrs["roles_unread"] = marks if isinstance(marks, str) else list(marks)
    store.upsert_entity(u, "entra_user", attrs, {}, "builtin", LATER)
    store.upsert_entity(held, "entra_application", {"name": "held", "privileged_roles": ["Global Administrator"],
                                                     "roles_unread": []}, {}, "builtin", LATER)
    store.upsert_entity(unknown, "entra_application", {"name": "unknown", "privileged_roles": [],
                                                        "roles_unread": [NOT_LISTED]}, {}, "builtin", LATER)
    store.upsert_edge("owns", u, held, {}, "builtin", LATER)
    store.upsert_edge("owns", u, unknown, {}, "builtin", LATER)
    Pipeline(store, load_rules(), FixedClock(NOW)).evaluate_all(LATER)
    return store, u, held, unknown


def owner_notes(store, u, held, unknown):
    """The notes of the two findings from the owner that start with its words, 001 then 004."""
    words = paths.named(store.entity(u))
    return [sorted(n for n in finding(store, rid, (u, end))["notes"] if n.startswith(words))
            for rid, end in (("PATH-ENTRA-001", held), ("PATH-ENTRA-004", unknown))]


def test_an_owner_whose_roles_are_not_known_opens_both_rules_and_the_notes_name_each_mark():
    for marks in ([UNREAD_GROUP], [NOT_LISTED], [DEEPER], [KEPT_MEMBERSHIP], [DEEPER, UNREAD_GROUP]):
        store, u, held, unknown = marked_owner(marks)
        assert opened(store, "PATH-ENTRA-001") == [(u, held)] and opened(store, "PATH-ENTRA-004") == [(u, unknown)]
        want = sorted(owner_note(store, u, m) for m in marks)
        assert owner_notes(store, u, held, unknown) == [want, want], marks
    # A user written before slice 5's rework has no roles_unread: its roles are not known, and the
    # note says so with no mark.
    store, u, held, unknown = marked_owner(None)
    assert owner_notes(store, u, held, unknown) == [[owner_note(store, u)], [owner_note(store, u)]]
    # A roles_unread that is not a list (a file edited by hand) is read as no list, not letter by letter.
    store, u, held, unknown = marked_owner(KEPT_MEMBERSHIP)
    assert owner_notes(store, u, held, unknown) == [[owner_note(store, u)], [owner_note(store, u)]]
    # Control: an owner whose roles were read whole gets no such note on either finding.
    store, u, held, unknown = marked_owner([])
    assert opened(store, "PATH-ENTRA-001") == [(u, held)] and owner_notes(store, u, held, unknown) == [[], []]


def test_the_owners_note_comes_from_the_tenant_on_each_mark_that_gives_it_no_line(tmp_path):
    # The slice 6l fixture: tier0-admins' members answer a 403, so Bob names "unread role-holding
    # group" and has no not_evaluated line. PATH-ENTRA-004 opens from him, and now says why.
    data = json.loads((ENTRA.parent / "export-unread-group.json").read_text())
    store, _ = built(tmp_path, data)
    assert store.entity(BOB)["attrs"]["not_evaluated"] == []
    for end in (DEPLOY_APP, CI_SP):
        assert owner_note(store, BOB, UNREAD_GROUP) in finding(store, "PATH-ENTRA-004", (BOB, end))["notes"]
    # Control: the slice 5 export, read whole: Bob's PATH-ENTRA-001 findings carry no such note.
    store, _ = built(tmp_path, fx(), name="whole.json")
    for end in (DEPLOY_APP, CI_SP):
        assert not any(WORDS in n for n in finding(store, "PATH-ENTRA-001", (BOB, end))["notes"])


def test_the_owners_note_names_it_escaped_and_cannot_forge_a_line(tmp_path, capsys):
    data = json.loads((ENTRA.parent / "export-unread-group.json").read_text())
    user(data, "Bob")["displayName"] = HOSTILE
    db = tmp_path / "hostile.db"
    store = Store(str(db))
    pipe = Pipeline(store, load_rules(), FixedClock(NOW))
    snap(tmp_path, pipe, data)
    (note,) = [n for n in finding(store, "PATH-ENTRA-004", (BOB, DEPLOY_APP))["notes"] if WORDS in n]
    assert note == owner_note(store, BOB, UNREAD_GROUP) and "\n" not in note and "\x1b" not in note
    assert note.startswith(json.dumps(HOSTILE)[:40]) and HOSTILE not in note
    store.close()
    assert cli(["findings", "--db", str(db), "--now", NOW]) in (0, 2)
    lines = capsys.readouterr().out.splitlines()
    assert f"  note: {render.safe(note)}" in lines
    assert not any(line.startswith("- [resolved] high POST-ENTRA-001 v1: forged") for line in lines)


# --- a model written before the slice ---------------------------------------------------------------------

def stored_before(tmp_path, owner, edit=None):
    """reports-app owned by owner, with the open PATH-ENTRA-004 finding the rule wrote before this
    slice, then the pipeline with today's rules after edit (a change to the model)."""
    store, _ = built(tmp_path, reports_not_known(fx(), owner))
    old = Pipeline(store, [before("PATH-ENTRA-004")], FixedClock(NOW))
    old.evaluate_all(LATER)
    owner_id = REPORTS_SP if owner[1] == "f2" else DOCS_SP
    fid = finding_id("PATH-ENTRA-004", REPORTS_APP, [owner_id, REPORTS_APP])
    assert store.finding(fid)["status"] == "open" and store.finding(fid)["rule_version"] == 1
    if edit:
        edit(store)
    return store, Pipeline(store, load_rules(), FixedClock(NOW)).evaluate_all(AFTER), fid


def kept_membership(store):
    # reports-app's list now names a role through a membership kept from an earlier read: the hop's
    # where fails on a value that is not known (slice 6m would keep the path with a note).
    ent = store.entity(REPORTS_APP)
    store.upsert_entity(REPORTS_APP, "entra_application", {**ent["attrs"], "privileged_roles": ["Global Administrator"],
                                                           "roles_unread": [KEPT_MEMBERSHIP]}, {}, "builtin", AFTER)


def test_an_open_path_from_an_applications_own_service_principal_resolves_on_the_next_evaluation(tmp_path):
    store, changes, fid = stored_before(tmp_path, (SP_TYPE, "f2"))
    assert changes["resolved"] == [fid] and store.finding(fid)["status"] == "resolved"
    # A value on its path that is not known does not keep it: the edge that was read decides.
    # Nor does PATH-ENTRA-001 open on it now that reports-app's list names a role.
    store, changes, fid = stored_before(tmp_path, (SP_TYPE, "f2"), kept_membership)
    assert changes == {"opened": [], "resolved": [fid]}
    assert paths.unread(store, rule("PATH-ENTRA-004"), [REPORTS_SP, REPORTS_APP]) == []
    # Control: another application's service principal as the owner: the walk gives it again (v2).
    store, changes, fid = stored_before(tmp_path, (SP_TYPE, "f3"))
    assert changes == {"opened": [], "resolved": []} and store.finding(fid)["rule_version"] == 2
    # Control: and with the value not known, slice 6m keeps it open with its note, as before, and
    # PATH-ENTRA-001 opens beside it.
    store, changes, fid = stored_before(tmp_path, (SP_TYPE, "f3"), kept_membership)
    kept = store.finding(fid)
    assert changes == {"opened": [finding_id("PATH-ENTRA-001", REPORTS_APP, [DOCS_SP, REPORTS_APP])], "resolved": []}
    assert kept["status"] == "open"
    assert [n for n in kept["notes"] if paths.KEPT_NOTE.match(n)] == [
        paths.named(store.entity(REPORTS_APP)) + posture.kept_note(["privileged_roles"])]


def test_a_change_of_only_the_edge_that_keeps_a_hop_runs_the_rule_again():
    for rid in ("PATH-ENTRA-001", "PATH-ENTRA-004"):
        assert "represents" in R.touched_types(rule(rid))[1]
    store, ids = owner_model([("owns", "sp", "app")])
    pipe = Pipeline(store, [rule("PATH-ENTRA-001")], FixedClock(NOW))
    (fid,) = pipe.evaluate_all(LATER)["opened"]
    store.upsert_edge("represents", ids["sp"], ids["app"], {}, "builtin", AFTER)
    # Control: a delta of an edge type the rule does not read runs nothing.
    other = Delta()
    other.edge("holds")
    assert pipe.evaluate_delta(other, AFTER) == {"opened": [], "resolved": []} and pipe.evals["PATH-ENTRA-001"] == 1
    delta = Delta()
    delta.edge("represents")
    assert pipe.evaluate_delta(delta, AFTER)["resolved"] == [fid] and pipe.evals["PATH-ENTRA-001"] == 2


def test_unless_edge_reads_each_of_its_edges_and_the_two_entities_of_its_own_hop():
    # The review of slice 6p. No shipped rule names two edges in unless_edge or holds it on a hop after
    # the first, so a walk that read only the first edge of the list, or that looked for the edge out
    # of the path's first entity in place of the one the hop leaves, left every test green.
    two = validate({"id": "TEST-TWO", "version": 1, "kind": "path", "severity": "low", "title": "t",
                    "frameworks": [], "start": "service_principal",
                    "hops": [{"edge": "owns", "dir": "out", "to": "entra_application",
                              "unless_edge": [{"edge": "member_of", "dir": "out"}, UNLESS[0]]}]})
    assert {"member_of", "represents"} <= R.touched_types(two)[1]
    store, ids = owner_model([("owns", "sp", "app"), ("represents", "sp", "app")])
    assert Pipeline(store, [two], FixedClock(NOW)).evaluate_all(LATER)["opened"] == []
    # Control: it represents another application: the walk takes the one it owns.
    store, ids = owner_model([("owns", "sp", "app"), ("represents", "sp", "other")])
    assert Pipeline(store, [two], FixedClock(NOW)).evaluate_all(LATER)["opened"] == [
        finding_id("TEST-TWO", ids["app"], [ids["sp"], ids["app"]])]
    # The key on a second hop: from a user, over the service principal it owns, to the application that
    # service principal owns, unless the service principal represents it. The edge goes out of the
    # entity the second hop leaves, not out of the user.
    second = validate({"id": "TEST-SECOND", "version": 1, "kind": "path", "severity": "low", "title": "t",
                       "frameworks": [], "start": "entra_user",
                       "hops": [{"edge": "owns", "dir": "out", "to": "service_principal"},
                                {"edge": "owns", "dir": "out", "to": "entra_application", "unless_edge": UNLESS}]})
    for represented, want in (("app", False), ("other", True)):
        store, ids = owner_model([("owns", "sp", "app"), ("represents", "sp", represented)])
        user = "test:entra_user:u"
        store.upsert_entity(user, "entra_user", {"name": "u", "privileged_roles": [], "roles_unread": []}, {},
                            "builtin", LATER)
        store.upsert_edge("owns", user, ids["sp"], {}, "builtin", LATER)
        assert Pipeline(store, [second], FixedClock(NOW)).evaluate_all(LATER)["opened"] == (
            [finding_id("TEST-SECOND", ids["app"], [user, ids["sp"], ids["app"]])] if want else []), represented


def test_a_start_where_test_that_start_note_attrs_does_not_name_gives_no_note():
    # The review of slice 6p. Only a user's and a service principal's privileged_roles have words in
    # START_NOTE_ATTRS, and only the two owner rules test them in start_where. A rule of the test's own
    # starts at an application whose roles are not known, which no words name: the walk opens it, with
    # no note of the start, and does not stop on the words it lacks.
    back = validate({"id": "TEST-APP", "version": 1, "kind": "path", "severity": "low", "title": "t",
                     "frameworks": [], "start": "entra_application",
                     "start_where": [{"attr": "privileged_roles", "op": "empty"}],
                     "hops": [{"edge": "owns", "dir": "in", "to": "service_principal"}]})
    store, ids = owner_model([("owns", "sp", "app")])
    store.upsert_entity(ids["app"], "entra_application", {"name": "app", "privileged_roles": None,
                                                          "roles_unread": [UNJOINED]},
                        {}, "builtin", LATER)
    fid = finding_id("TEST-APP", ids["sp"], [ids["app"], ids["sp"]])
    assert Pipeline(store, [back], FixedClock(NOW)).evaluate_all(LATER)["opened"] == [fid]
    assert store.finding(fid)["notes"] == []


def test_unless_edge_with_dir_in_reads_an_edge_into_the_entity_the_hop_leaves():
    # No shipped rule walks this way. A rule of the test's own walks from an application back to an
    # owner (owns, in), unless the owner represents it: the represents edge goes into the application,
    # the entity the hop leaves, from the owner, the one it enters.
    back = validate({"id": "TEST-BACK", "version": 1, "kind": "path", "severity": "low", "title": "t",
                     "frameworks": [], "start": "entra_application",
                     "hops": [{"edge": "owns", "dir": "in", "to": "service_principal",
                               "unless_edge": [{"edge": "represents", "dir": "in"}]}]})
    store, ids = owner_model([("owns", "sp", "app"), ("represents", "sp", "app")])
    assert Pipeline(store, [back], FixedClock(NOW)).evaluate_all(LATER)["opened"] == []
    # Control: the owner represents another application: the walk takes it.
    store, ids = owner_model([("owns", "sp", "app"), ("represents", "sp", "other")])
    assert Pipeline(store, [back], FixedClock(NOW)).evaluate_all(LATER)["opened"] == [
        finding_id("TEST-BACK", ids["sp"], [ids["app"], ids["sp"]])]


# --- the rule loader ------------------------------------------------------------------------------------

def test_the_rule_loader_reads_unless_edge_and_refuses_any_other_form():
    base = copy.deepcopy(rule("PATH-ENTRA-001"))
    assert base["hops"][0]["unless_edge"] == UNLESS and rule("PATH-ENTRA-004")["hops"][0]["unless_edge"] == UNLESS
    assert base["version"] == 2 and rule("PATH-ENTRA-004")["version"] == 2
    bad = {
        "a table": {"edge": "represents", "dir": "out"},
        "an empty list": [],
        "a step with a to type": [{"edge": "represents", "dir": "out", "to": "entra_application"}],
        "an unknown key": [{"edge": "represents", "dir": "out", "why": "x"}],
        "an unknown edge type": [{"edge": "is", "dir": "out"}],
        "no edge type": [{"dir": "out"}],
        "an unknown direction": [{"edge": "represents", "dir": "both"}],
        "an item that is not a table": ["represents"],
        # The review of slice 6p: each item is checked, not only the first.
        "a second item of an unknown edge type": UNLESS + [{"edge": "is", "dir": "out"}],
    }
    for case, value in bad.items():
        r = copy.deepcopy(base)
        r["hops"][0]["unless_edge"] = value
        try:
            validate(r)
        except RuleError:
            continue
        raise AssertionError(f"unless_edge as {case} was accepted")
    # Control: the form the rule file uses, and one with two edges, are accepted.
    r = copy.deepcopy(base)
    r["hops"][0]["unless_edge"] = UNLESS + [{"edge": "member_of", "dir": "in"}]
    assert validate(r)["hops"][0]["unless_edge"][1] == {"edge": "member_of", "dir": "in"}
