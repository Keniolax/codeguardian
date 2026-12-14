"""A posture finding whose answer is no longer known stays open, with a note (slice 6j).

When an attr that a posture rule's "where" tests goes from a value to not known (the test ask
uses to mark a row), the rule gives no finding. Before this slice the open finding then
resolved, though nothing was fixed: the check could not run. Now it stays open, with one note
of fixed words that names the attr, and its last_seen stays the last time the rule matched. It
resolves when the rule is evaluated and does not match, or its entity is gone. A not-known attr
never opens a finding that was not open.
"""

import json

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import posture, render
from codeguardian.v2.ask import unknown
from codeguardian.v2.pipeline import Pipeline
from codeguardian.v2.rules import load_rules
from codeguardian.v2.schema import UNKNOWN_ATTRS, FixedClock, finding_id
from codeguardian.v2.store import Store
from test_v2_entra import (AFTER_LATER, DEPLOY_APP, GH_PAY, HOSTILE, LATER, PAY_NAME, PAY_SUB, app, cred, creds_of,
                           dead_words, error, fx, gh_repo, gh_unread, linked, snap)
from v2_helpers import ACCT, ENTRA, FX, GITHUB, NOW, SNAPSHOT_AT, build, oidc_model, role_entry

AT = "2026-11-14T09:00:00Z"


def note(*attrs):
    """The one note a kept finding takes: fixed words and the attrs, no free text."""
    return (f"not evaluated: {', '.join(attrs)} not known in the model; the finding is kept open from the last time"
            " the rule could be evaluated")


def finding(store, rule_id, primary):
    return store.finding(finding_id(rule_id, primary, []))


def status(store, rule_id, primary):
    f = finding(store, rule_id, primary)
    return f and f["status"]


# --- Entra ID: POST-ENTRA-007 and POST-ENTRA-006 (slice 6e and slice 6) ------------------------

NAME_FORM = cred(f"{PAY_NAME}:ref:refs/heads/main")
DEAD = dead_words("payments-api", PAY_NAME, "name", PAY_SUB, "ID")


def _credentials_not_read(tmp_path, store, pipe, at):
    data = fx()
    creds_of("deploy-bot", NAME_FORM)(data)
    app(data, "deploy-bot").update(federated_credentials=error())
    return snap(tmp_path, pipe, data, at=at, name=f"credentials-not-read-{at[11:13]}{at[14:16]}.json")


def _form_not_read(tmp_path, store, pipe, at):
    data, gh = fx(), json.loads(GITHUB.read_text())
    creds_of("deploy-bot", NAME_FORM)(data)
    gh_unread("payments-api")(gh)
    stamp = f"{at[11:13]}{at[14:16]}"
    entra, github = tmp_path / f"entra-form-not-read-{stamp}.json", tmp_path / f"github-form-not-read-{stamp}.json"
    entra.write_text(json.dumps(data))
    github.write_text(json.dumps(gh))
    return pipe.snapshot(entra=entra, github=github, at=at)


# case -> what makes whether deploy-bot's credential is dead not known, and the finding that names it
NOT_READ_007 = {
    "the-repositorys-subject-form-not-read": (_form_not_read, "POST-GH-005", GH_PAY),
    "the-credentials-not-read": (_credentials_not_read, "POST-ENTRA-005", None),
}


@pytest.mark.parametrize("case", list(NOT_READ_007))
def test_post_entra_007_stays_open_with_a_note_while_whether_the_credential_is_dead_is_not_known(tmp_path, case):
    make_unknown, cause, on = NOT_READ_007[case]
    store, pipe = linked(tmp_path, NAME_FORM)
    first = finding(store, "POST-ENTRA-007", DEPLOY_APP)
    assert first["status"] == "open" and first["notes"] == ["its " + DEAD] and first["last_seen"] < LATER
    # The answer is not read: the finding stays open, keeps its notes, and takes one note more.
    changes = make_unknown(tmp_path, store, pipe, LATER)
    kept = finding(store, "POST-ENTRA-007", DEPLOY_APP)
    attrs = store.entity(DEPLOY_APP)["attrs"]
    assert attrs["github_trust_dead"] is None and posture.unread(pipe.by_id["POST-ENTRA-007"], store.entity(DEPLOY_APP))
    assert kept["status"] == "open" and kept["notes"] == ["its " + DEAD, note("github_trust_dead")]
    # last_seen stays the last time the rule matched; first_seen too.
    assert (kept["first_seen"], kept["last_seen"]) == (first["first_seen"], first["last_seen"])
    assert finding_id("POST-ENTRA-007", DEPLOY_APP, []) not in changes["resolved"] + changes["opened"]
    # Another finding names the cause, as before this slice.
    assert [f["status"] for f in store.findings(rule_id=cause) if on in (None, f["primary_entity"])] == ["open"]
    # Read again and still dead: open, the note gone, last_seen moved.
    linked(tmp_path, NAME_FORM, at=AFTER_LATER, into=(store, pipe))
    again = finding(store, "POST-ENTRA-007", DEPLOY_APP)
    assert again["status"] == "open" and again["notes"] == ["its " + DEAD] and again["last_seen"] > first["last_seen"]
    # Control: the credential rewritten in the form the repository uses: the rule is evaluated
    # and does not match, so the finding resolves.
    linked(tmp_path, cred(f"{PAY_SUB}:ref:refs/heads/main"), at="2026-11-14T10:10:00Z", into=(store, pipe))
    assert status(store, "POST-ENTRA-007", DEPLOY_APP) == "resolved"


def test_post_entra_006_stays_open_with_a_note_while_the_credentials_are_not_read(tmp_path):
    outside = cred(f"repo:example-org/agent-infra:ref:refs/heads/main")
    store, pipe = linked(tmp_path, outside)
    first = finding(store, "POST-ENTRA-006", DEPLOY_APP)
    assert first["status"] == "open" and len(first["notes"]) == 1
    data = fx()
    creds_of("deploy-bot", outside)(data)
    app(data, "deploy-bot").update(federated_credentials=error())
    snap(tmp_path, pipe, data, at=LATER, name="credentials-not-read.json")
    kept = finding(store, "POST-ENTRA-006", DEPLOY_APP)
    assert store.entity(DEPLOY_APP)["attrs"]["github_trust_outside"] is None
    assert kept["status"] == "open" and kept["notes"] == first["notes"] + [note("github_trust_outside")]
    assert kept["last_seen"] == first["last_seen"]
    # Control: the credentials read again with nothing outside the model: resolved.
    linked(tmp_path, NAME_FORM, at=AFTER_LATER, into=(store, pipe))
    assert status(store, "POST-ENTRA-006", DEPLOY_APP) == "resolved"


# --- AWS: POST-IAM-001 and POST-DEPLOY-001 ----------------------------------------------------

DEPLOYER = f"aws:iam_role:arn:aws:iam::{ACCT}:role/deployer"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def again(tmp_path, pipe, edit, at, iam="aws/iam-wide.json"):
    data = json.loads((FX / iam).read_text())
    edit(data)
    path = tmp_path / f"iam-{at[11:13]}{at[14:16]}.json"
    path.write_text(json.dumps(data))
    return pipe.snapshot(aws=(path, FX / "aws" / "s3-buckets.json", FX / "aws" / "s3-tags.json"), at=at)


def _without_admin_document(data):
    data["Policies"] = [p for p in data["Policies"] if p["Arn"] != ADMIN_ARN]


def _admin_detached(data):
    role_entry(data, "deployer")["AttachedManagedPolicies"] = []


def test_post_iam_001_stays_open_with_a_note_while_a_policy_document_is_not_in_the_model(tmp_path):
    store, pipe = build(tmp_path)
    first = finding(store, "POST-IAM-001", DEPLOYER)
    assert first["status"] == "open"
    # The next export does not hold AdministratorAccess's document: whether the role holds every
    # action is not known. POST-IAM-002 names the cause.
    again(tmp_path, pipe, _without_admin_document, LATER)
    attrs = store.entity(DEPLOYER)["attrs"]
    assert attrs["admin_wildcard"] is not True and attrs["unknown_policy_documents"] == [ADMIN_ARN]
    kept = finding(store, "POST-IAM-001", DEPLOYER)
    assert kept["status"] == "open" and kept["notes"] == sorted(first["notes"] + [note("admin_wildcard")])
    assert kept["last_seen"] == first["last_seen"] and status(store, "POST-IAM-002", DEPLOYER) == "open"
    # Read again: open, no note.
    again(tmp_path, pipe, lambda d: None, AFTER_LATER)
    assert finding(store, "POST-IAM-001", DEPLOYER)["notes"] == first["notes"]
    assert status(store, "POST-IAM-002", DEPLOYER) == "resolved"
    # Control: the policy detached, read whole: the rule is evaluated and does not match.
    again(tmp_path, pipe, _admin_detached, "2026-11-14T10:10:00Z")
    assert status(store, "POST-IAM-001", DEPLOYER) == "resolved"


# The review of this slice: three lines the resolver writes on a role grant nothing, a Deny statement,
# a permissions boundary and an S3 Resource with a "*" at the end of an ARN field (slice 8k). Each
# still makes admin_wildcard not known (UNREAD_POLICIES reads every line, slice 2g), so POST-IAM-001
# stays open after the grant of every action goes, with the note, while the line is there. The
# operator guide names this as a limit; which lines should count is a choice for the user.
GRANTS_NOTHING = {  # case -> an edit of deployer that adds one such line
    "a-deny-statement": lambda role: role["RolePolicyList"][0]["PolicyDocument"]["Statement"].append(
        {"Effect": "Deny", "Action": "iam:DeleteRole", "Resource": "*"}),
    "a-permissions-boundary": lambda role: role.update(PermissionsBoundary={
        "PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": f"arn:aws:iam::{ACCT}:policy/example-boundary"}),
    "an-s3-resource-past-the-colon": lambda role: role["RolePolicyList"][0]["PolicyDocument"]["Statement"].append(
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:*:*:example-agent-kb/*"}),
}


@pytest.mark.parametrize("case", list(GRANTS_NOTHING))
def test_a_line_that_grants_nothing_keeps_post_iam_001_open_after_the_grant_of_every_action_goes(tmp_path, case):
    def line(data):
        GRANTS_NOTHING[case](role_entry(data, "deployer"))

    store, pipe = build(tmp_path, edit_iam=line)
    first = finding(store, "POST-IAM-001", DEPLOYER)
    (said,) = store.entity(DEPLOYER)["attrs"]["not_evaluated"]
    assert first["status"] == "open" and first["notes"] == [said]
    # AdministratorAccess detached, and the export read whole: no document is missing.
    again(tmp_path, pipe, lambda data: (line(data), _admin_detached(data)), LATER)
    attrs = store.entity(DEPLOYER)["attrs"]
    assert attrs["admin_wildcard"] is False and attrs["unknown_policy_documents"] == []
    assert attrs["not_evaluated"] == [said]
    # The kept finding keeps the line of its last match, beside the note, in the order
    # posture.evaluate sorts notes ("permissions boundary not evaluated" sorts after the note).
    kept = finding(store, "POST-IAM-001", DEPLOYER)
    assert kept["status"] == "open" and kept["notes"] == sorted([said, note("admin_wildcard")])
    # POST-IAM-003 names the line.
    assert status(store, "POST-IAM-003", DEPLOYER) == "open"
    # Control: the same change on the role without the line resolves the finding.
    store, pipe = build(tmp_path)
    again(tmp_path, pipe, _admin_detached, LATER)
    assert status(store, "POST-IAM-001", DEPLOYER) == "resolved"
    assert status(store, "POST-IAM-003", DEPLOYER) is None


INFRA = f"aws:iam_role:arn:aws:iam::{ACCT}:role/infra-deploy"


def oidc_again(tmp_path, pipe, edit, at):
    data = json.loads((FX.parent / "oidc" / "iam.json").read_text())
    edit(data)
    path = tmp_path / f"oidc-{at[11:13]}{at[14:16]}.json"
    path.write_text(json.dumps(data))
    pipe.snapshot(aws=(path, FX / "aws" / "s3-buckets.json", FX / "aws" / "s3-tags.json"), at=at)


def test_post_deploy_001_stays_open_with_a_note_while_the_trust_policy_is_not_read(tmp_path):
    store, pipe = oidc_model(tmp_path)
    first = finding(store, "POST-DEPLOY-001", INFRA)
    assert first["status"] == "open"
    oidc_again(tmp_path, pipe, lambda d: role_entry(d, "infra-deploy").update(AssumeRolePolicyDocument="%7Bnot json"),
               LATER)
    attrs = store.entity(INFRA)["attrs"]
    assert attrs["github_trust"] is None and attrs["github_trust_outside"] is None
    kept = finding(store, "POST-DEPLOY-001", INFRA)
    assert kept["status"] == "open" and kept["notes"] == sorted(first["notes"] + [note("github_trust_outside")])
    assert kept["last_seen"] == first["last_seen"] and status(store, "POST-IAM-007", INFRA) == "open"
    # Read again and still outside: open, no note.
    oidc_again(tmp_path, pipe, lambda d: None, AFTER_LATER)
    assert finding(store, "POST-DEPLOY-001", INFRA)["notes"] == first["notes"]
    # Control: the role's trust no longer names the repository outside the model: resolved.
    oidc_again(tmp_path, pipe, lambda d: role_entry(d, "infra-deploy")["AssumeRolePolicyDocument"].update(
        Statement=[]), "2026-11-14T10:10:00Z")
    assert status(store, "POST-DEPLOY-001", INFRA) == "resolved"


# --- GitHub: POST-GH-001 --------------------------------------------------------------------------

WEB = "github:repository:example-org/web-frontend"


def gh_again(tmp_path, pipe, edit, at):
    data = json.loads(GITHUB.read_text())
    edit(next(e for e in data["repositories"] if e["repository"]["full_name"] == "example-org/web-frontend"))
    path = tmp_path / f"github-{at[11:13]}{at[14:16]}.json"
    path.write_text(json.dumps(data))
    pipe.snapshot(github=path, at=at)


def _level_not_read(web):
    web["branch"]["protection"].update(enabled=True)
    web["branch"]["protection"]["required_status_checks"]["enforcement_level"] = "sometimes"


def _check_required(web):
    web["branch"]["protection"].update(enabled=True)
    web["branch"]["protection"]["required_status_checks"].update(
        enforcement_level="everyone", contexts=["build"], checks=[{"context": "build", "app_id": None}])


def test_post_gh_001_stays_open_with_a_note_while_the_default_branchs_checks_are_not_evaluated(tmp_path):
    store, pipe = oidc_model(tmp_path)
    first = finding(store, "POST-GH-001", WEB)
    assert first["status"] == "open" and first["notes"] == []
    gh_again(tmp_path, pipe, _level_not_read, LATER)
    assert store.entity(WEB)["attrs"]["default_branch_checks"] == "not evaluated"
    kept = finding(store, "POST-GH-001", WEB)
    assert kept["status"] == "open" and kept["notes"] == [note("default_branch_checks")]
    assert kept["last_seen"] == first["last_seen"] and status(store, "POST-GH-005", WEB) == "open"
    # Read again and still no check: open, no note.
    gh_again(tmp_path, pipe, lambda web: None, AFTER_LATER)
    assert finding(store, "POST-GH-001", WEB)["notes"] == []
    # Control: a check is required now: resolved.
    gh_again(tmp_path, pipe, _check_required, "2026-11-14T10:10:00Z")
    assert status(store, "POST-GH-001", WEB) == "resolved"


def test_a_value_the_github_collector_keeps_from_its_last_read_keeps_the_finding_open_as_it_matches(tmp_path):
    # Slice 3b: a part not read keeps its last value, marked in unread_parts. The rule still
    # matches it, so the finding stays open as before this slice, with no note of this slice:
    # POST-GH-005 and the repository's own line say what was not read.
    store, pipe = oidc_model(tmp_path)
    first = finding(store, "POST-GH-004", WEB)
    gh_again(tmp_path, pipe, lambda web: web.update(workflow_permissions=error_403()), LATER)
    attrs = store.entity(WEB)["attrs"]
    assert attrs["default_workflow_permissions"] == "write" and "workflow_permissions" in attrs["unread_parts"]
    kept = finding(store, "POST-GH-004", WEB)
    assert kept["status"] == "open" and not any(posture.KEPT_NOTE.match(n) for n in kept["notes"])
    assert kept["last_seen"] > first["last_seen"]


def error_403():
    return {"Error": {"Code": "HTTP 403", "Message": "gh: Resource not accessible by integration (HTTP 403)"}}


# --- every posture rule on an attr in UNKNOWN_ATTRS -------------------------------------------------

# rule -> (attrs that match, attrs that make it not known, attrs read whole that do not match,
#          the attrs the note names). The third holds a known attr that decides the rule beside
#          one not known where the rule has more than one condition.
ROLES = {"privileged_roles": ["Global Administrator"], "roles_unread": []}
ROLES_UNKNOWN = {"privileged_roles": [], "roles_unread": ["role definition not listed"]}
NONE = {"privileged_roles": [], "roles_unread": []}
RULES = {
    "POST-IAM-001": ({"admin_wildcard": True}, {"admin_wildcard": False, "unknown_policy_documents": ["p"]},
                     {"admin_wildcard": False}, ["admin_wildcard"]),
    "POST-IAM-004": ({"admin_wildcard": True}, {"admin_wildcard": False, "not_evaluated": ["statement 0"]},
                     {"admin_wildcard": False}, ["admin_wildcard"]),
    "POST-DEPLOY-001": ({"github_trust_outside": ["x"]}, {"github_trust_outside": None}, {"github_trust_outside": []},
                        ["github_trust_outside"]),
    # Slice 6k.
    "POST-DEPLOY-002": ({"github_trust_dead": ["x"]}, {"github_trust_dead": None}, {"github_trust_dead": []},
                        ["github_trust_dead"]),
    "POST-GH-001": ({"default_branch_checks": "none", "unread_parts": []},
                    {"default_branch_checks": "not evaluated", "unread_parts": []},
                    {"default_branch_checks": "required", "unread_parts": []}, ["default_branch_checks"]),
    "POST-GH-003": ({"actions_can_approve_pull_requests": True, "unread_parts": []},
                    {"actions_can_approve_pull_requests": None, "unread_parts": []},
                    {"actions_can_approve_pull_requests": False, "unread_parts": []}, ["actions_can_approve_pull_requests"]),
    "POST-GH-004": ({"default_workflow_permissions": "write", "unread_parts": []},
                    {"default_workflow_permissions": None, "unread_parts": []},
                    {"default_workflow_permissions": "read", "unread_parts": []}, ["default_workflow_permissions"]),
    "POST-ENTRA-001": (ROLES, ROLES_UNKNOWN, NONE, ["privileged_roles"]),
    # account_enabled false, read, decides the rule beside the roles that are not known.
    "POST-ENTRA-002": ({"account_enabled": True, "user_type": "Guest", **ROLES},
                       {"account_enabled": True, "user_type": "Guest", **ROLES_UNKNOWN},
                       {"account_enabled": False, "user_type": "Guest", **ROLES_UNKNOWN}, ["privileged_roles"]),
    "POST-ENTRA-003": ({"mfa_tenant_wide": "not required", "mfa_kept": False},
                       {"mfa_tenant_wide": "not evaluated", "mfa_kept": False},
                       {"mfa_tenant_wide": "required", "mfa_kept": False}, ["mfa_tenant_wide"]),
    "POST-ENTRA-004": ({"long_lived_secrets": ["x"], "secrets_unread": False}, {"long_lived_secrets": None},
                       {"long_lived_secrets": [], "secrets_unread": False}, ["long_lived_secrets"]),
    "POST-ENTRA-006": ({"github_trust_outside": ["x"]}, {"github_trust_outside": None}, {"github_trust_outside": []},
                       ["github_trust_outside"]),
    "POST-ENTRA-007": ({"github_trust_dead": ["x"]}, {"github_trust_dead": None}, {"github_trust_dead": []},
                       ["github_trust_dead"]),
    # Google Cloud (slice 10a): a bucket's policy, or a service account's keys, that could not be read.
    "POST-GCP-003": ({"public_roles": ["x"]}, {"public_roles": None}, {"public_roles": []}, ["public_roles"]),
    "POST-GCP-004": ({"user_managed_keys": ["x"]}, {"user_managed_keys": None}, {"user_managed_keys": []},
                     ["user_managed_keys"]),
}


def rule(rule_id):
    return next(r for r in load_rules() if r["id"] == rule_id)


def one(rule_id):
    """A model with no collector, one entity of the rule's type, and a pipeline over that rule."""
    store = Store()
    r = rule(rule_id)
    return store, Pipeline(store, [r], FixedClock(NOW)), r, f"test:{r['entity']}:one"


def put(store, eid, etype, attrs, at):
    store.upsert_entity(eid, etype, attrs, {}, "builtin", at)


def test_the_table_holds_every_posture_rule_on_an_attr_in_unknown_attrs():
    held = {r["id"] for r in load_rules() if r["kind"] == "posture"
            and any((r["entity"], c["attr"]) in UNKNOWN_ATTRS for c in r["where"])}
    assert held == set(RULES)


@pytest.mark.parametrize("rule_id", list(RULES))
def test_each_posture_rule_on_an_attr_not_known_keeps_its_open_finding_with_a_note(rule_id):
    matching, not_known, read, named = RULES[rule_id]
    store, pipe, r, eid = one(rule_id)
    fid = finding_id(rule_id, eid, [])
    put(store, eid, r["entity"], matching, AT)
    assert pipe.evaluate_all(AT)["opened"] == [fid]
    first = store.finding(fid)
    put(store, eid, r["entity"], not_known, SNAPSHOT_AT)
    assert pipe.evaluate_all(SNAPSHOT_AT) == {"opened": [], "resolved": []}
    kept = store.finding(fid)
    assert kept["status"] == "open" and note(*named) in kept["notes"] and kept["last_seen"] == first["last_seen"]
    # The attrs the note names are those ask marks the row with.
    assert unknown({"find": r["entity"], "where": r["where"]}, not_known) == named
    # Read whole and not matching: resolved.
    put(store, eid, r["entity"], read, LATER)
    assert pipe.evaluate_all(LATER) == {"opened": [], "resolved": [fid]}
    assert store.finding(fid)["status"] == "resolved" and note(*named) not in store.finding(fid)["notes"]
    # Control: a finding that is not open does not open while its attr is not known.
    put(store, eid, r["entity"], not_known, AFTER_LATER)
    assert pipe.evaluate_all(AFTER_LATER) == {"opened": [], "resolved": []}
    assert store.finding(fid)["status"] == "resolved"


def test_a_known_attr_that_fails_decides_the_rule_beside_one_not_known():
    # POST-ENTRA-002: a guest that is now disabled is not this rule's, whatever its roles are.
    store, pipe, r, eid = one("POST-ENTRA-002")
    guest = {"account_enabled": True, "user_type": "Guest", **ROLES}
    put(store, eid, r["entity"], guest, AT)
    pipe.evaluate_all(AT)
    put(store, eid, r["entity"], {**guest, **ROLES_UNKNOWN, "account_enabled": False}, LATER)
    assert pipe.evaluate_all(LATER)["resolved"] == [finding_id("POST-ENTRA-002", eid, [])]
    # Control: still enabled, the roles not known keep it open.
    store, pipe, r, eid = one("POST-ENTRA-002")
    put(store, eid, r["entity"], guest, AT)
    pipe.evaluate_all(AT)
    put(store, eid, r["entity"], {**guest, **ROLES_UNKNOWN}, LATER)
    assert pipe.evaluate_all(LATER)["resolved"] == []
    assert store.finding(finding_id("POST-ENTRA-002", eid, []))["notes"][-1] == note("privileged_roles")


def test_the_note_names_the_attrs_in_the_order_ask_names_them():
    # The review of this slice: UNKNOWN_ATTRS lists an entra_user's user_type before its
    # privileged_roles, the other way round from the alphabet. The note names them as ask does.
    store, pipe, r, eid = one("POST-ENTRA-002")
    guest = {"account_enabled": True, "user_type": "Guest", **ROLES}
    put(store, eid, r["entity"], guest, AT)
    pipe.evaluate_all(AT)
    both = {**guest, **ROLES_UNKNOWN, "user_type": None}
    put(store, eid, r["entity"], both, LATER)
    assert pipe.evaluate_all(LATER) == {"opened": [], "resolved": []}
    named = unknown({"find": r["entity"], "where": r["where"]}, both)
    assert named == ["user_type", "privileged_roles"]
    notes = store.finding(finding_id("POST-ENTRA-002", eid, []))["notes"]
    assert [n for n in notes if posture.KEPT_NOTE.match(n)] == [note("user_type", "privileged_roles")]


def test_an_entity_that_is_gone_resolves_a_kept_finding(tmp_path):
    store, pipe = build(tmp_path)
    again(tmp_path, pipe, _without_admin_document, LATER)
    assert note("admin_wildcard") in finding(store, "POST-IAM-001", DEPLOYER)["notes"]

    def gone(data):
        _without_admin_document(data)
        data["RoleDetailList"] = [r for r in data["RoleDetailList"] if r["RoleName"] != "deployer"]

    again(tmp_path, pipe, gone, AFTER_LATER)
    assert store.entity(DEPLOYER) is None and status(store, "POST-IAM-001", DEPLOYER) == "resolved"
    # The same through a change of the model that names only the entity: it is gone.
    store, pipe, r, eid = one("POST-IAM-001")
    put(store, eid, "iam_role", {"admin_wildcard": True}, AT)
    pipe.evaluate_all(AT)
    put(store, eid, "iam_role", RULES["POST-IAM-001"][1], SNAPSHOT_AT)
    pipe.evaluate_all(SNAPSHOT_AT)
    store.delete_entity(eid, LATER)
    from codeguardian.v2.collectors import Delta
    delta = Delta()
    delta.entity(eid, "iam_role")
    assert pipe.evaluate_delta(delta, LATER)["resolved"] == [finding_id("POST-IAM-001", eid, [])]


def test_a_finding_never_open_does_not_open_while_its_attr_is_not_known(tmp_path):
    # The first snapshots: the subject form of payments-api not read.
    store, pipe = linked(tmp_path, NAME_FORM, github=gh_unread("payments-api"))
    assert store.entity(DEPLOY_APP)["attrs"]["github_trust_dead"] is None
    assert finding(store, "POST-ENTRA-007", DEPLOY_APP) is None
    # Read: it opens. Fixed, then the answer not read: it stays resolved.
    linked(tmp_path, NAME_FORM, at=LATER, into=(store, pipe))
    assert status(store, "POST-ENTRA-007", DEPLOY_APP) == "open"
    linked(tmp_path, cred(f"{PAY_SUB}:ref:refs/heads/main"), at=AFTER_LATER, into=(store, pipe))
    assert status(store, "POST-ENTRA-007", DEPLOY_APP) == "resolved"
    linked(tmp_path, NAME_FORM, github=gh_unread("payments-api"), at="2026-11-14T10:10:00Z", into=(store, pipe))
    assert status(store, "POST-ENTRA-007", DEPLOY_APP) == "resolved"
    assert note("github_trust_dead") not in finding(store, "POST-ENTRA-007", DEPLOY_APP)["notes"]


def test_a_second_snapshot_with_the_attr_still_not_known_adds_no_second_note(tmp_path):
    store, pipe = linked(tmp_path, NAME_FORM)
    _form_not_read(tmp_path, store, pipe, LATER)
    once = finding(store, "POST-ENTRA-007", DEPLOY_APP)
    _form_not_read(tmp_path, store, pipe, AFTER_LATER)
    twice = finding(store, "POST-ENTRA-007", DEPLOY_APP)
    assert twice == once and twice["notes"].count(note("github_trust_dead")) == 1
    # When what is not known changes, the note is replaced, not added to.
    store, pipe, r, eid = one("POST-ENTRA-002")
    guest = {"account_enabled": True, "user_type": "Guest", **ROLES}
    put(store, eid, r["entity"], guest, AT)
    pipe.evaluate_all(AT)
    put(store, eid, r["entity"], {**guest, **ROLES_UNKNOWN}, SNAPSHOT_AT)
    pipe.evaluate_all(SNAPSHOT_AT)
    put(store, eid, r["entity"], {**guest, **ROLES_UNKNOWN, "account_enabled": None}, LATER)
    pipe.evaluate_all(LATER)
    notes = store.finding(finding_id("POST-ENTRA-002", eid, []))["notes"]
    assert [n for n in notes if posture.KEPT_NOTE.match(n)] == [note("account_enabled", "privileged_roles")]


def test_a_model_written_before_the_slice_keeps_a_finding_resolved_this_way_until_the_rule_matches(tmp_path):
    store, pipe = linked(tmp_path, NAME_FORM)
    _form_not_read(tmp_path, store, pipe, LATER)
    # The code before this slice resolved the finding here. Such a model is left as it is.
    f = finding(store, "POST-ENTRA-007", DEPLOY_APP)
    store.put_finding({**f, "status": "resolved", "notes": ["its " + DEAD]})
    _form_not_read(tmp_path, store, pipe, AFTER_LATER)
    assert status(store, "POST-ENTRA-007", DEPLOY_APP) == "resolved"
    assert finding(store, "POST-ENTRA-007", DEPLOY_APP)["notes"] == ["its " + DEAD]
    # Control: the answer read again and the credential still dead: it opens again.
    linked(tmp_path, NAME_FORM, at="2026-11-14T10:10:00Z", into=(store, pipe))
    assert status(store, "POST-ENTRA-007", DEPLOY_APP) == "open"


def test_ingest_counts_a_kept_finding_as_neither_opened_nor_resolved(tmp_path, capsys):
    db = tmp_path / "kept.db"
    entra, github = tmp_path / "entra.json", tmp_path / "github.json"
    data = fx()
    creds_of("deploy-bot", NAME_FORM)(data)
    entra.write_text(json.dumps(data))
    github.write_text(GITHUB.read_text())
    base = ["ingest", "--db", str(db), "--now", NOW, "--entra", str(entra)]
    assert cli([*base, "--github", str(github), "--at", SNAPSHOT_AT]) == 0
    fid = finding_id("POST-ENTRA-007", DEPLOY_APP, [])
    assert f"opened: {fid}" in capsys.readouterr().out.splitlines()
    gh = json.loads(GITHUB.read_text())
    gh_unread("payments-api")(gh)
    github.write_text(json.dumps(gh))
    assert cli([*base, "--github", str(github), "--at", LATER]) == 0
    out = capsys.readouterr().out.splitlines()
    # POST-GH-005 opens on payments-api; the kept finding is in neither list.
    assert out[0] == "opened 1, resolved 0 findings"
    assert not any(fid in line for line in out)
    assert cli([*base, "--github", str(github), "--at", AFTER_LATER, "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert (doc["opened"], doc["resolved"], doc["reopened"]) == ([], [], [])
    # Control: the credential rewritten: the finding resolves, and ingest says so.
    creds_of("deploy-bot", cred(f"{PAY_SUB}:ref:refs/heads/main"))(data)
    entra.write_text(json.dumps(data))
    assert cli([*base, "--github", str(GITHUB), "--at", "2026-11-14T10:10:00Z", "--format", "json"]) == 0
    assert fid in json.loads(capsys.readouterr().out)["resolved"]


def test_findings_history_and_json_show_the_note_as_any_note(tmp_path, capsys):
    db = tmp_path / "kept.db"
    entra, github = tmp_path / "entra.json", tmp_path / "github.json"
    data = fx()
    creds_of("deploy-bot", NAME_FORM)(data)
    entra.write_text(json.dumps(data))
    github.write_text(GITHUB.read_text())
    base = ["ingest", "--db", str(db), "--now", NOW, "--entra", str(entra), "--github", str(github)]
    assert cli([*base, "--at", SNAPSHOT_AT]) == 0
    gh = json.loads(GITHUB.read_text())
    gh_unread("payments-api")(gh)
    github.write_text(json.dumps(gh))
    assert cli([*base, "--at", LATER]) == 0
    capsys.readouterr()
    assert cli(["findings", "--db", str(db), "--now", NOW, "--history"]) == 0
    text = capsys.readouterr().out
    lines = text.splitlines()
    (head,) = [n for n, line in enumerate(lines) if line.startswith("- [open] low POST-ENTRA-007 ")]
    # As any note: one line, escaped as markdown.
    assert f"  note: {render.safe(note('github_trust_dead'))}" in lines[head:head + 5], text
    # The history rebuilt from the journal shows it opened, and never resolved.
    fid = finding_id("POST-ENTRA-007", DEPLOY_APP, [])
    assert cli(["findings", "--db", str(db), "--now", NOW, "--history", "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    (entry,) = [e for e in doc["history"] if e["finding"]["finding_id"] == fid]
    assert [c["change"] for c in entry["changes"]] == ["opened"]
    (f,) = [f for f in doc["findings"] if f["finding_id"] == fid]
    assert f["status"] == "open" and f["marks"]["not_evaluated"] == [note("github_trust_dead")]


def test_the_note_is_fixed_words_and_attr_names_whatever_the_names_hold(tmp_path, capsys):
    def hostile(data):
        creds_of("deploy-bot", NAME_FORM)(data)
        app(data, "deploy-bot")["application"]["displayName"] = HOSTILE

    data = fx()
    hostile(data)
    store, pipe = linked(tmp_path, NAME_FORM)
    path = tmp_path / "hostile.json"
    path.write_text(json.dumps(data))
    pipe.snapshot(entra=path, at=LATER)
    _form_not_read(tmp_path, store, pipe, AFTER_LATER)
    (kept,) = [n for n in finding(store, "POST-ENTRA-007", DEPLOY_APP)["notes"] if posture.KEPT_NOTE.match(n)]
    assert kept == note("github_trust_dead") and "\n" not in kept and HOSTILE not in kept
    # Only an attr's name fills the note: a name of another shape is not a note of this slice.
    assert all(posture.KEPT_NOTE.match(note(a)) for _, a in UNKNOWN_ATTRS)
    assert posture.KEPT_NOTE.match(note("github_trust_dead", "privileged_roles"))
    assert not posture.KEPT_NOTE.match(note('"deploy-bot"'))
    assert not posture.KEPT_NOTE.match(note("github_trust_dead") + "\n- [resolved] high X")
    assert not posture.KEPT_NOTE.match("x" + note("github_trust_dead"))


# The diary's commands for this slice: export-dead.json (slice 6e) and the GitHub export, then the
# GitHub export with the subject settings of payments-api answered 403, then the GitHub export again.
OIDC_403 = GITHUB.parent / "export-oidc-403.json"


def test_the_diary_commands_keep_post_entra_007_open_while_the_subject_form_is_not_read(tmp_path, capsys):
    # The fixture is the GitHub export with that one answer a 403, and nothing else changed.
    gh, gh403 = json.loads(GITHUB.read_text()), json.loads(OIDC_403.read_text())
    error = gh_repo(gh403, "payments-api")["oidc_subject"]
    assert list(error) == ["Error"] and error["Error"]["Code"] == "HTTP 403"
    gh_repo(gh, "payments-api")["oidc_subject"] = error
    assert gh == gh403
    db, base = tmp_path / "kept.db", ["--db", str(tmp_path / "kept.db"), "--now", NOW]
    assert cli(["ingest", *base, "--at", SNAPSHOT_AT, "--entra", str(ENTRA.parent / "export-dead.json"),
                "--github", str(GITHUB)]) == 0
    assert capsys.readouterr().out.splitlines()[0] == "opened 17, resolved 0 findings"
    fid = finding_id("POST-ENTRA-007", DEPLOY_APP, [])
    assert Store(str(db)).finding(fid)["status"] == "open"
    # POST-GH-005 opens on payments-api; POST-ENTRA-007 stays open with the note. Before this
    # slice the line read "opened 1, resolved 1 findings".
    assert cli(["ingest", *base, "--at", LATER, "--github", str(OIDC_403)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "opened 1, resolved 0 findings" and not any(fid in line for line in out)
    f = Store(str(db)).finding(fid)
    assert f["status"] == "open" and f["notes"][-1] == note("github_trust_dead") and f["last_seen"] < LATER
    assert cli(["findings", *base]) == 0
    assert sum(line.startswith("- [open] ") for line in capsys.readouterr().out.splitlines()) == 18
    # Read again: POST-GH-005 resolves on payments-api, and the note goes.
    assert cli(["ingest", *base, "--at", AFTER_LATER, "--github", str(GITHUB)]) == 0
    assert capsys.readouterr().out.splitlines()[0] == "opened 0, resolved 1 findings"
    f = Store(str(db)).finding(fid)
    assert f["status"] == "open" and note("github_trust_dead") not in f["notes"]
