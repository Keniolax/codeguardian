"""A line that cannot hide a grant of every action no longer keeps POST-IAM-001 or POST-IAM-004
open (slice 6o).

The resolver writes a line in a role's or user's not_evaluated for each part of its policies
it did not evaluate. Before this slice every such line made admin_wildcard not known (slice 2g),
so POST-IAM-001 and POST-IAM-004 stayed open after the grant of every action went (slice 6j),
and ask marked the row, while the role had a Deny statement, a permissions boundary, or an S3
Resource whose "*" may expand past the colon (slice 8m). None of the three can add an action, by
AWS's policy evaluation logic: an explicit deny overrides an allow, a boundary "does not provide
permissions on its own", and such a "*" widens only the resources that a Resource other than "*"
names. Their lines now stay in not_evaluated, where POST-IAM-003 and POST-IAM-006 name them, and
are left out of admin_not_evaluated, which is what admin_wildcard reads. Every other line, a list
kept from an earlier read and a change record that cannot be ordered still make it not known.
"""

import json

from codeguardian.v2 import policy, schema
from codeguardian.v2.schema import not_known
from test_v2_path_open import AI_ID, ROLE_WORDS, kept_notes
from test_v2_path_open import _grant_removed
from test_v2_path_open import again as chain_again
from test_v2_path_open import note as path_note
from test_v2_stays_open import ADMIN_ARN, DEPLOYER, _admin_detached, again, finding, note, status
from test_v2_unknown import FINANCE_REPORTS, _ask, _aws, _boundary, _db, cond, query, row
from test_v2_users import ADMIN, group, uid, user, with_iam
from v2_helpers import ACCT, ROLE, build, iam_event, role_entry

LATER = "2026-11-14T10:05:00Z"
LAST = "2026-11-14T10:10:00Z"
BOUNDARY_ARN = f"arn:aws:iam::{ACCT}:policy/example-boundary"
BOUNDARY = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": BOUNDARY_ARN}
DENY = {"Effect": "Deny", "Action": "iam:DeleteRole", "Resource": "*"}
# A "*" that ends the region field may expand past the colon; the Resource reaches no bucket of the
# chain field by field, so no grant of the chain changes.
PAST = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:*:*:example-other/*"}
NOT_ACTION = {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}
# A Deny statement written with NotAction, as a guard on regions is: it still cannot add an action.
DENY_NOT_ACTION = {"Effect": "Deny", "NotAction": ["iam:*", "sts:*"], "Resource": "*",
                   "Condition": {"StringNotEquals": {"aws:RequestedRegion": "eu-west-1"}}}


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


# kind -> an edit of a role or user entry that adds one line of that kind and no grant
APART = {
    "deny": lambda e, key: e[key].append({"PolicyName": "deny-delete", "PolicyDocument": doc(DENY)}),
    "boundary": lambda e, key: e.update(PermissionsBoundary=BOUNDARY),
    "past-colon": lambda e, key: e[key].append({"PolicyName": "read-other", "PolicyDocument": doc(PAST)}),
    "deny-not-action": lambda e, key: e[key].append({"PolicyName": "region-guard", "PolicyDocument": doc(DENY_NOT_ACTION)}),
}
HIDES = lambda e, key: e[key].append({"PolicyName": "not-iam", "PolicyDocument": doc(NOT_ACTION)})  # noqa: E731


def resolve(*statements, ref="inline:p", boundary=False):
    hiding = set()
    _, markers, admin, _ = policy.resolve([(ref, doc(*statements))], ["example-other"], boundary, hiding)
    return markers, hiding, admin


def test_resolve_keeps_the_lines_of_a_deny_a_boundary_and_a_resource_past_the_colon_apart():
    for statements, boundary in (((DENY,), False), ((), True), ((PAST,), False), ((DENY, PAST), True),
                                 ((DENY_NOT_ACTION,), False)):
        markers, hiding, admin = resolve(*statements, boundary=boundary)
        assert len(markers) == len(statements) + boundary and hiding == set() and admin is False, statements
    # More Resources past the colon than the role takes lines for: the line that counts the rest too.
    many = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [f"arn:aws:s3:*:*:other-{n}/*" for n in range(11)]}
    markers, hiding, _ = resolve(many)
    assert len(markers) == policy.PAST_COLON_LINES + 1 and hiding == set()
    # Control: every other line the resolver writes may hide a grant of every action, beside one of the three.
    others = ({"Effect": "Allow", "NotResource": "x", "Action": "*"}, {"Effect": "Allow ", "Action": "*", "Resource": "*"},
              {"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
              "not an object", {"Effect": "Allow", "Action": 7, "Resource": "*"})
    for other in others:
        markers, hiding, admin = resolve(DENY, other, boundary=True)
        assert len(markers) == 3 and len(hiding) == 1 and hiding < set(markers) and admin is False, other
    _, markers, _, _ = policy.resolve([("inline:p", {"Statement": "x"})], [], True, hiding := set())
    assert len(markers) == 2 and hiding == {"Statement of inline:p: not an object or a list, not evaluated"}
    # Without a set to fill, resolve gives what it gave before.
    assert policy.resolve([("inline:p", doc(DENY, NOT_ACTION))], [], True)[1] == sorted(resolve(DENY, NOT_ACTION,
                                                                                            boundary=True)[0])


def test_a_line_that_may_hide_a_grant_is_known_by_where_it_comes_from_not_by_its_words(tmp_path):
    # A policy whose name reads as the start of a Deny's line, a boundary's or a Resource's past the
    # colon still gives its NotAction line as one that may hide a grant of every action.
    for ref in ("Deny statements not subtracted: inline:x statement 0", "permissions boundary not evaluated",
                "S3 Resource 'arn:aws:s3:*:*:x/*' in policy 'inline:p'"):
        markers, hiding, _ = resolve(NOT_ACTION, ref=ref)
        assert hiding == set(markers) and markers[0].startswith(ref), ref

    def edit(data):
        role_entry(data, "deployer")["RolePolicyList"].append(
            {"PolicyName": "Deny statements not subtracted: inline:x statement 0", "PolicyDocument": doc(NOT_ACTION)})

    store, pipe = build(tmp_path, edit_iam=edit)
    again(tmp_path, pipe, lambda data: (edit(data), _admin_detached(data)), LATER)
    attrs = store.entity(DEPLOYER)["attrs"]
    assert attrs["admin_not_evaluated"] == attrs["not_evaluated"] and len(attrs["not_evaluated"]) == 1
    assert attrs["not_evaluated"][0].startswith("inline:Deny statements not subtracted: ")
    assert status(store, "POST-IAM-001", DEPLOYER) == "open"


def test_post_iam_001_resolves_when_the_grant_goes_beside_a_line_that_cannot_add_an_action(tmp_path):
    for kind, add in APART.items():
        def edit(data, add=add):
            add(role_entry(data, "deployer"), "RolePolicyList")

        (tmp_path / kind).mkdir()
        store, pipe = build(tmp_path / kind, edit_iam=edit)
        assert status(store, "POST-IAM-001", DEPLOYER) == "open", kind
        again(tmp_path / kind, pipe, lambda data: (edit(data), _admin_detached(data)), LATER)
        attrs = store.entity(DEPLOYER)["attrs"]
        (line,) = attrs["not_evaluated"]
        assert attrs["admin_wildcard"] is False and attrs["admin_not_evaluated"] == [], kind
        assert status(store, "POST-IAM-001", DEPLOYER) == "resolved", kind
        # POST-IAM-003 names the line.
        (named,) = [f for f in store.findings(status="open", rule_id="POST-IAM-003") if f["primary_entity"] == DEPLOYER]
        assert line in named["notes"], kind
    # Control: a statement that is not an object may hide a grant of every action: the finding stays
    # open with slice 6j's note, beside the line of its last match, in the order notes sort (the line
    # sorts after the note).
    (tmp_path / "control").mkdir()

    def hides(data):
        role_entry(data, "deployer")["RolePolicyList"].append({"PolicyName": "odd", "PolicyDocument": doc("x")})

    store, pipe = build(tmp_path / "control", edit_iam=hides)
    (said,) = store.entity(DEPLOYER)["attrs"]["not_evaluated"]
    assert said == "statement 0 of inline:odd: not an object, not evaluated"
    assert finding(store, "POST-IAM-001", DEPLOYER)["notes"] == [said]
    again(tmp_path / "control", pipe, lambda data: (hides(data), _admin_detached(data)), LATER)
    attrs = store.entity(DEPLOYER)["attrs"]
    assert attrs["admin_not_evaluated"] == attrs["not_evaluated"] == [said]
    kept = finding(store, "POST-IAM-001", DEPLOYER)
    assert kept["status"] == "open" and kept["notes"] == [note("admin_wildcard"), said]


def test_ask_answers_a_role_with_only_such_a_line_as_known(tmp_path, capsys):
    q = query("iam_role", cond("admin_wildcard", "eq", False))
    for kind, add in APART.items():
        (tmp_path / kind).mkdir()
        db = _db(tmp_path / kind, capsys, _aws(tmp_path / kind, edit_iam=lambda data, add=add: add(
            role_entry(data, "sentinel-agent"), "RolePolicyList")))
        code, out = _ask(tmp_path / kind, capsys, db, q)
        assert code == 0 and [line for line in out.splitlines() if line.startswith("- ")] == [
            row(FINANCE_REPORTS), row(ROLE)], kind
    # Slice 2g's case of a permissions boundary on sentinel-agent beside a policy not read on deployer,
    # whose grant of every action was read: before this slice the row was marked and ask exited 2.
    (tmp_path / "2g").mkdir()
    db = _db(tmp_path / "2g", capsys, _aws(tmp_path / "2g", edit_iam=_boundary))
    code, out = _ask(tmp_path / "2g", capsys, db, q)
    assert code == 0 and [line for line in out.splitlines() if line.startswith("- ")] == [row(FINANCE_REPORTS), row(ROLE)]
    # Control: a NotAction line marks the row, and ask exits 2.
    db = _db(tmp_path, capsys, _aws(tmp_path, edit_iam=lambda data: HIDES(role_entry(data, "sentinel-agent"),
                                                                          "RolePolicyList")))
    code, out = _ask(tmp_path, capsys, db, q)
    assert code == 2 and [line for line in out.splitlines() if line.startswith("- ")] == [
        row(FINANCE_REPORTS), row(ROLE, "admin_wildcard")]


def users(*extra, groups=(), boundary=False, detached=False):
    alice = user("alice", attached=() if detached else (ADMIN,), **({"PermissionsBoundary": BOUNDARY} if boundary else {}))
    if extra:
        alice["UserPolicyList"] = [{"PolicyName": f"p{n}", "PolicyDocument": doc(s)} for n, s in enumerate(extra)]
    return with_iam([alice], list(groups))


def test_post_iam_004_resolves_when_the_grant_goes_beside_a_line_that_cannot_add_an_action(tmp_path):
    for kind, args in (("deny", {"extra": (DENY,)}), ("boundary", {"boundary": True}), ("past-colon", {"extra": (PAST,)})):
        (tmp_path / kind).mkdir()
        extra = args.pop("extra", ())
        store, pipe = build(tmp_path / kind, edit_iam=users(*extra, **args))
        assert status(store, "POST-IAM-004", uid("alice")) == "open", kind
        again(tmp_path / kind, pipe, users(*extra, detached=True, **args), LATER)
        attrs = store.entity(uid("alice"))["attrs"]
        assert len(attrs["not_evaluated"]) == 1 and attrs["admin_not_evaluated"] == [], kind
        assert status(store, "POST-IAM-004", uid("alice")) == "resolved", kind
        assert status(store, "POST-IAM-006", uid("alice")) == "open", kind
    # Control: a NotAction line keeps it open with the note.
    store, pipe = build(tmp_path, edit_iam=users(NOT_ACTION))
    again(tmp_path, pipe, users(NOT_ACTION, detached=True), LATER)
    kept = finding(store, "POST-IAM-004", uid("alice"))
    assert kept["status"] == "open" and note("admin_wildcard") in kept["notes"]


def test_a_group_list_kept_from_an_earlier_read_still_makes_a_users_grant_not_known(tmp_path):
    staff = group("staff")
    (tmp_path / "kept").mkdir()
    store, pipe = build(tmp_path / "kept", edit_iam=users(DENY, groups=[staff]))
    # The next export reads the users, alice's grant detached and still in staff, and holds no group list.
    alice = user("alice", groups=["staff"])
    alice["UserPolicyList"] = [{"PolicyName": "p0", "PolicyDocument": doc(DENY)}]

    def kept_groups(data):
        data["UserDetailList"] = [alice]
        data.pop("GroupDetailList", None)

    again(tmp_path / "kept", pipe, kept_groups, LATER)
    attrs = store.entity(uid("alice"))["attrs"]
    assert attrs["admin_wildcard"] is False and [line[:26] for line in attrs["admin_not_evaluated"]] == [
        "IAM groups (GroupDetailLis"]
    kept = finding(store, "POST-IAM-004", uid("alice"))
    assert kept["status"] == "open" and note("admin_wildcard") in kept["notes"]
    # Control: the group list read again: the Deny's line alone, and the finding resolves.
    again(tmp_path / "kept", pipe, with_iam([alice], [staff]), LAST)
    assert store.entity(uid("alice"))["attrs"]["admin_not_evaluated"] == []
    assert status(store, "POST-IAM-004", uid("alice")) == "resolved"


def test_a_user_list_kept_from_an_earlier_read_still_makes_a_users_grant_not_known(tmp_path):
    # Review of slice 6o. alice holds every action through the group staff. The next export holds the
    # groups, with AdministratorAccess detached from staff, and no user list: alice is kept as last
    # read, and what was attached to her since is not known.
    alice = user("alice", groups=["staff"], inline={"p0": doc(DENY)})
    store, pipe = build(tmp_path, edit_iam=with_iam([alice], [group("staff", attached=(ADMIN,))]))
    assert status(store, "POST-IAM-004", uid("alice")) == "open"

    def kept_users(data):
        data["GroupDetailList"] = [group("staff")]
        data.pop("UserDetailList", None)

    again(tmp_path, pipe, kept_users, LATER)
    attrs = store.entity(uid("alice"))["attrs"]
    assert attrs["admin_wildcard"] is False and [line[:25] for line in attrs["admin_not_evaluated"]] == [
        "IAM users (UserDetailList"]
    kept = finding(store, "POST-IAM-004", uid("alice"))
    assert kept["status"] == "open" and note("admin_wildcard") in kept["notes"]
    # Control: the user list read again, alice as before: the Deny's line alone, and the finding resolves.
    again(tmp_path, pipe, with_iam([alice], [group("staff")]), LAST)
    assert store.entity(uid("alice"))["attrs"]["admin_not_evaluated"] == []
    assert status(store, "POST-IAM-004", uid("alice")) == "resolved"


def test_a_change_record_that_cannot_be_ordered_still_makes_a_roles_grant_not_known(tmp_path):
    def admin(data):
        role_entry(data, "sentinel-agent")["AttachedManagedPolicies"].append(
            {"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN})

    for clash in (True, False):
        (tmp_path / str(clash)).mkdir()
        store, pipe = build(tmp_path / str(clash), edit_iam=admin)
        assert status(store, "POST-IAM-001", ROLE) == "open"
        # Two different puts to reports-read at 10:00 when clash: their order is not known, and the
        # role is marked while AdministratorAccess still grants every action.
        put = iam_event("PutRolePolicy")
        records = [put]
        if clash:
            other = json.loads(json.dumps(put))
            other.update(eventID="6f1c2a9e-0000-4000-8000-000000000960")
            narrow = json.loads(put["requestParameters"]["policyDocument"])
            narrow["Statement"][0]["Action"] = "s3:ListBucket"
            other["requestParameters"]["policyDocument"] = json.dumps(narrow)
            records.append(other)
        for record in records:
            pipe.process(record)
        assert status(store, "POST-IAM-001", ROLE) == "open"
        # A snapshot of 09:58, older than the records, with AdministratorAccess detached: the records
        # and the mark are newer, so they stay.
        again(tmp_path / str(clash), pipe, lambda data: None, "2026-11-14T09:58:00Z")
        attrs = store.entity(ROLE)["attrs"]
        assert attrs["admin_wildcard"] is False and attrs["unknown_policy_documents"] == []
        if clash:
            (line,) = attrs["admin_not_evaluated"]
            assert "order unknown" in line and line in attrs["not_evaluated"]
            kept = finding(store, "POST-IAM-001", ROLE)
            assert kept["status"] == "open" and note("admin_wildcard") in kept["notes"]
        else:
            # Control: one change, read whole: resolved.
            assert attrs["admin_not_evaluated"] == [] and status(store, "POST-IAM-001", ROLE) == "resolved"


def test_an_entity_written_before_the_slice_reads_every_line_of_not_evaluated():
    old = {"admin_wildcard": False, "unknown_policy_documents": [], "not_evaluated": ["Deny statements not subtracted: x"]}
    assert not_known("iam_role", "admin_wildcard", old) and not_known("iam_user", "admin_wildcard", old)
    assert not_known("iam_role", "admin_wildcard", {**old, "admin_not_evaluated": None})
    assert not_known("iam_role", "admin_wildcard", {**old, "admin_not_evaluated": ""})
    # Control: the same entity written by the slice, whose line cannot add an action, is known.
    assert not not_known("iam_role", "admin_wildcard", {**old, "admin_not_evaluated": []})
    assert not_known("iam_role", "admin_wildcard", {**old, "admin_not_evaluated": ["x: NotAction/NotResource not evaluated"]})
    assert not_known("iam_role", "admin_wildcard", {**old, "admin_not_evaluated": [], "unknown_policy_documents": ["a"]})
    assert not not_known("iam_role", "admin_wildcard", {**old, "admin_wildcard": True, "admin_not_evaluated": ["a"]})


def test_a_model_written_before_the_slice_takes_the_lines_at_its_next_snapshot(tmp_path, monkeypatch):
    # Review of slice 6o. A model written before the slice: POST-IAM-001 was kept open beside a Deny
    # statement after the grant went, and the role holds no admin_not_evaluated. The same export
    # again writes the attr, though nothing else about the role changed, and the finding resolves.
    for kind, add in (("deny", APART["deny"]), ("control", HIDES)):
        (tmp_path / kind).mkdir()

        def edit(data, add=add):
            add(role_entry(data, "deployer"), "RolePolicyList")

        store, pipe = build(tmp_path / kind, edit_iam=edit)
        # Every line read as one that may hide a grant, as before the slice.
        monkeypatch.setattr(schema, "ADMIN_LINES", "no_such_attr")
        again(tmp_path / kind, pipe, lambda data: (edit(data), _admin_detached(data)), LATER)
        assert finding(store, "POST-IAM-001", DEPLOYER)["status"] == "open", kind
        monkeypatch.undo()
        attrs = {k: v for k, v in store.entity(DEPLOYER)["attrs"].items() if k != "admin_not_evaluated"}
        store.set_attrs(DEPLOYER, attrs)
        assert not_known("iam_role", "admin_wildcard", attrs) and attrs["admin_wildcard"] is False, kind
        again(tmp_path / kind, pipe, lambda data: (edit(data), _admin_detached(data)), LAST)
        after = store.entity(DEPLOYER)["attrs"]
        assert {k: v for k, v in after.items() if k != "admin_not_evaluated"} == attrs, kind
        if kind == "deny":
            assert after["admin_not_evaluated"] == [] and status(store, "POST-IAM-001", DEPLOYER) == "resolved"
            assert status(store, "POST-IAM-003", DEPLOYER) == "open"
        else:
            # Control: a NotAction line may hide a grant of every action, and the finding stays open.
            assert after["admin_not_evaluated"] == after["not_evaluated"] and len(after["not_evaluated"]) == 1
            kept = finding(store, "POST-IAM-001", DEPLOYER)
            assert kept["status"] == "open" and note("admin_wildcard") in kept["notes"]


def test_a_path_resolves_when_its_grant_goes_beside_a_line_that_cannot_add_an_action(tmp_path):
    for kind, add in APART.items():
        (tmp_path / kind).mkdir()

        def edit(data, add=add):
            add(role_entry(data, "sentinel-agent"), "RolePolicyList")

        store, pipe = build(tmp_path / kind, edit_iam=edit)
        assert status_of(store) == "open", kind
        chain_again(tmp_path / kind, pipe, LATER, iam=lambda d: (edit(d), _grant_removed(d)))
        assert status_of(store) == "resolved", kind
    # Control: a NotAction line keeps the path open with slice 6m's note.
    store, pipe = build(tmp_path, edit_iam=lambda d: HIDES(role_entry(d, "sentinel-agent"), "RolePolicyList"))
    chain_again(tmp_path, pipe, LATER, iam=lambda d: (HIDES(role_entry(d, "sentinel-agent"), "RolePolicyList"),
                                                      _grant_removed(d)))
    assert status_of(store) == "open"
    assert kept_notes(store.finding(AI_ID)) == [path_note(ROLE_WORDS, "admin_wildcard")]


def status_of(store):
    f = store.finding(AI_ID)
    return f and f["status"]
