"""GitHub OIDC (slice 4): the trust from a workflow to an AWS role, and the first path that
starts in SaaS and ends in cloud.

A role's trust policy can let GitHub Actions workflows take the role through GitHub's OIDC
provider. Pipeline.link_deploys writes a deploys_to edge from each repository the trust
admits to the role, with a gate (oidc.py): open, not evaluated or closed. PATH-DEPLOY-001
walks an edge whose gate is not closed to a sensitive bucket the role has S3 permissions
on. The plan's controls: a trust pinned to a protected branch or to an environment, and a
ruleset that requires the check.

The model holds fixtures/oidc/iam.json (six roles, written by hand for the documentation
account), the chain's buckets and tags, and the GitHub fixture of slice 3.
"""

import json

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import render
from codeguardian.v2.detect import step_sources
from codeguardian.v2.rules import RuleError, validate
from codeguardian.v2.schema import EDGE_MEANINGS, edge_sources
from codeguardian.v2.store import Store
from test_v2_github import entry, error
from test_v2_unknown import QueryModel
from v2_helpers import ACCT, FINANCE, FX, GITHUB, NOW, OIDC, SNAPSHOT_AT, decisions, oidc_model, role_entry

ORG = "example-org"
SUB = "token.actions.githubusercontent.com:sub"
PROVIDER = f"arn:aws:iam::{ACCT}:oidc-provider/token.actions.githubusercontent.com"
WEB_ASSETS = "aws:s3_bucket:arn:aws:s3:::example-web-assets"
LATER = "2026-11-14T10:00:00Z"
HOSTILE = "web\x1b[2J\x9b31m<b>x\n- [resolved] critical PATH-DEPLOY-001 v1: forged"


def rid(name):
    return f"aws:iam_role:arn:aws:iam::{ACCT}:role/{name}"


def repo(name):
    return f"github:repository:{ORG}/{name}"


def short(eid):
    return eid.split(":::", 1)[1] if ":::" in eid else eid.rsplit("/", 1)[-1]


def deploys(store):
    """(repository name, role name) -> the attrs of the deploys_to edge between them."""
    return {(short(e["src"]), short(e["dst"])): e["attrs"] for e in store.edges(etype="deploys_to")}


def paths(store, rule="PATH-DEPLOY-001"):
    return sorted((short(f["path"][0]), short(f["path"][1]), short(f["path"][2]))
                  for f in store.findings(status="open", rule_id=rule))


def notes(store, repository, role, rule="PATH-DEPLOY-001"):
    (f,) = [f for f in store.findings(status="open", rule_id=rule)
            if short(f["path"][0]) == repository and short(f["path"][1]) == role]
    return f["notes"]


def statement(data, role):
    return role_entry(data, role)["AssumeRolePolicyDocument"]["Statement"][0]


def subject(role, value, op="StringEquals", key=SUB):
    """An edit: the role's only condition on sub becomes op with this value."""
    def edit(data):
        st = statement(data, role)
        cond = {o: {k: v for k, v in block.items() if k != SUB} for o, block in st["Condition"].items()}
        cond = {o: block for o, block in cond.items() if block}
        cond.setdefault(op, {})[key] = value
        st["Condition"] = cond
    return edit


def grant(role, *buckets):
    def edit(data):
        doc = role_entry(data, role)["RolePolicyList"][0]["PolicyDocument"]
        doc["Statement"][0]["Resource"] = [f"arn:aws:s3:::{b}{s}" for b in buckets for s in ("", "/*")]
    return edit


def both(*edits):
    def edit(data):
        for e in edits:
            e(data)
    return edit


def require_check(name):
    def edit(data):
        entry(data, name)["branch_rules"].append(
            {"type": "required_status_checks", "ruleset_source_type": "Repository", "ruleset_id": 102,
             "ruleset_source": f"{ORG}/{name}",
             "parameters": {"strict_required_status_checks_policy": False, "required_status_checks": [{"context": "build"}]}})
    return edit


# --- the path rule fires on its case and not on its controls ----------------------------------------

def test_trust_pinned_to_the_default_branch_opens_only_while_no_status_check_is_required_on_it(tmp_path):
    store, _ = oidc_model(tmp_path)
    # web-deploy trusts main of web-frontend, whose rules and protection require no check.
    edge = deploys(store)[("web-frontend", "web-deploy")]
    assert edge["gate"] == "open" and edge["triggers"] == [{"trigger": "branch", "ref": "main", "gate": "open"}]
    assert edge["subjects"] == [f"StringEquals:repo:{ORG}/web-frontend:ref:refs/heads/main"]
    # The aud condition does not narrow which workflow can take the role, and is not noted.
    assert edge["not_evaluated"] == [] and edge["wildcards"] == []
    assert ("web-frontend", "web-deploy", "example-finance-records") in paths(store)
    assert (f"the trust subject StringEquals:repo:{ORG}/web-frontend:ref:refs/heads/main admits main, the default"
            f" branch of {ORG}/web-frontend, and no ruleset or branch protection requires a status check on it"
            in notes(store, "web-frontend", "web-deploy"))
    # Control: payments-api's ruleset requires two checks on main. The edge is there, closed.
    assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "payments-deploy"] == []
    # Control: a ruleset that requires the check on web-frontend closes its gate too.
    store, _ = oidc_model(tmp_path, edit_github=require_check("web-frontend"))
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "closed"
    assert ("web-frontend", "web-deploy", "example-finance-records") not in paths(store)


def test_trust_that_admits_pull_requests_opens_even_while_the_default_branch_requires_a_check(tmp_path):
    store, _ = oidc_model(tmp_path)
    # docs-preview trusts main of docs-site, which classic protection guards, and its pull requests.
    edge = deploys(store)[("docs-site", "docs-preview")]
    assert edge["gate"] == "open"
    assert edge["triggers"] == [{"trigger": "branch", "ref": "main", "gate": "closed"},
                                {"trigger": "pull_request", "ref": None, "gate": "open"}]
    assert ("docs-site", "docs-preview", "example-finance-records") in paths(store)
    assert (f"the trust subject StringLike:repo:{ORG}/docs-site:pull_request admits pull request workflows of"
            f" {ORG}/docs-site" in notes(store, "docs-site", "docs-preview"))
    # Control: without pull_request the same trust is closed.
    store, _ = oidc_model(tmp_path, edit_iam=subject("docs-preview", [f"repo:{ORG}/docs-site:ref:refs/heads/main"],
                                                     "StringLike"))
    assert deploys(store)[("docs-site", "docs-preview")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "docs-preview"] == []


WILD = {
    "any-branch": (None, {"payments-api": "open", "web-frontend": "open", "docs-site": "open"},
                   [{"trigger": "branch", "ref": None, "gate": "open"}],
                   ["any branch of {full} ({s})", "other repositories of example-org ({s})"]),
    "any-owner": ("repo:*:ref:refs/heads/main", {"payments-api": "closed", "web-frontend": "open", "docs-site": "closed"},
                  None, ["repositories of other owners ({s})"]),
    "every-workflow": (f"repo:{ORG}/payments-api:*", {"payments-api": "open"},
                       [{"trigger": "any", "ref": None, "gate": "open"}], ["every workflow of {full} ({s})"]),
    # The first wildcard, here a ?, is where the subject stops naming one repository.
    "question-mark": (f"repo:{ORG}/web-?rontend:ref:refs/heads/*", {"web-frontend": "open"},
                      [{"trigger": "branch", "ref": None, "gate": "open"}],
                      ["any branch of {full} ({s})", "other repositories of example-org ({s})"]),
}


@pytest.mark.parametrize("case", list(WILD))
def test_wildcard_that_admits_any_branch_or_other_repositories_is_recorded_on_the_edge(tmp_path, case):
    value, gates, triggers, wild = WILD[case]
    edit = subject("org-assets", value, "StringLike") if value else None
    s = f"StringLike:{value or f'repo:{ORG}/*:ref:refs/heads/*'}"
    store, _ = oidc_model(tmp_path, edit_iam=edit)
    edges = {r: a for (r, role), a in deploys(store).items() if role == "org-assets"}
    assert {r: a["gate"] for r, a in edges.items()} == gates
    for name, attrs in edges.items():
        assert attrs["wildcards"] == sorted(w.format(full=f"{ORG}/{name}", s=s) for w in wild)
        assert triggers is None or attrs["triggers"] == triggers
    # Control: org-assets has S3 permissions only on a bucket that is not sensitive.
    assert [p for p in paths(store) if p[1] == "org-assets"] == []
    # With the finance bucket, each open edge opens the path.
    store, _ = oidc_model(tmp_path, edit_iam=both(*[e for e in (edit,) if e], grant("org-assets", "example-finance-records")))
    assert [p[0] for p in paths(store) if p[1] == "org-assets"] == sorted(r for r, g in gates.items() if g == "open")


def test_string_equals_reads_a_wildcard_as_itself(tmp_path):
    star = f"repo:{ORG}/web-frontend:ref:refs/heads/*"
    store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", star))
    # Git refuses * in a branch name, so no workflow's sub claim equals the subject. Nor one
    # with a newline.
    assert ("web-frontend", "web-deploy") not in deploys(store)
    assert [p for p in paths(store) if p[1] == "web-deploy"] == []
    store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", f"repo:{ORG}/web-frontend:ref:refs/heads/ma\nin"))
    assert ("web-frontend", "web-deploy") not in deploys(store)
    # Nor one with ? or * in the repository name, read as themselves, nor an empty branch name.
    for value in (f"repo:{ORG}/web-fronten?:ref:refs/heads/main", f"repo:{ORG}/web-*frontend:ref:refs/heads/main",
                  f"repo:{ORG}/web-frontend:ref:refs/heads/"):
        store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", value))
        assert ("web-frontend", "web-deploy") not in deploys(store), value
    # Control: StringLike reads it as a wildcard that admits any branch.
    store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", star, "StringLike"))
    assert deploys(store)[("web-frontend", "web-deploy")]["triggers"] == [{"trigger": "branch", "ref": None, "gate": "open"}]


PAY_DEPLOY = f"repo:{ORG}/payments-api:"
NOT_READ = {
    "other-branch": (subject("payments-deploy", PAY_DEPLOY + "ref:refs/heads/release"), None,
                     {"trigger": "branch", "ref": "release", "gate": "not evaluated"},
                     "the protection of a branch other than the default branch is not in the GitHub export"),
    "branch-pattern": (subject("payments-deploy", PAY_DEPLOY + "ref:refs/heads/release-*", "StringLike"), None,
                       {"trigger": "branch", "ref": None, "gate": "not evaluated"},
                       f"admits branches of {ORG}/payments-api other than main"),
    "tag": (subject("payments-deploy", PAY_DEPLOY + "ref:refs/tags/v1.0"), None,
            {"trigger": "tag", "ref": "v1.0", "gate": "not evaluated"}, "who may push a tag is not in the GitHub export"),
    "environment-pattern": (subject("payments-deploy", PAY_DEPLOY + "environment:prod*", "StringLike"), None,
                            {"trigger": "environment", "ref": None, "gate": "not evaluated"},
                            "a workflow that names an environment that does not exist creates it"),
    "checks-not-read": (None, lambda d: (entry(d, "payments-api").update(branch_rules=error(), branch=error())),
                        {"trigger": "branch", "ref": "main", "gate": "not evaluated"},
                        "whether a status check is required on it was not read"),
    "default-branch-not-known": (None, lambda d: entry(d, "payments-api")["repository"].pop("default_branch"),
                                 {"trigger": "branch", "ref": None, "gate": "not evaluated"},
                                 "whose default branch is not known"),
}


@pytest.mark.parametrize("case", list(NOT_READ))
def test_branch_tag_or_environment_whose_protection_is_not_read_keeps_the_path_open(tmp_path, case):
    edit_iam, edit_github, trigger, words = NOT_READ[case]
    store, _ = oidc_model(tmp_path, edit_iam=edit_iam, edit_github=edit_github)
    edge = deploys(store)[("payments-api", "payments-deploy")]
    assert edge["gate"] == "not evaluated" and edge["triggers"] == [trigger] and edge["reasons"] == []
    # Missing knowledge does not read as safe: the path opens, and its note says what was not read.
    assert ("payments-api", "payments-deploy", "example-finance-records") in paths(store)
    assert any(words in n for n in notes(store, "payments-api", "payments-deploy")), notes(store, "payments-api",
                                                                                           "payments-deploy")
    # Control: the trust as recorded, main with its two required checks, is closed.
    store, _ = oidc_model(tmp_path)
    assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "payments-deploy"] == []


def test_trust_pinned_to_an_environment_named_in_full_is_closed_and_says_its_protection_was_not_read(tmp_path):
    store, _ = oidc_model(tmp_path)
    edge = deploys(store)[("payments-api", "payments-release")]
    assert edge["gate"] == "closed"
    assert edge["triggers"] == [{"trigger": "environment", "ref": "production", "gate": "closed"}]
    assert edge["not_evaluated"] == [f"the trust subject StringEquals:repo:{ORG}/payments-api:environment:production"
                                     f" admits the environment production of {ORG}/payments-api, taken as protected;"
                                     " its protection rules are not in the GitHub export"]
    assert [p for p in paths(store) if p[1] == "payments-release"] == []
    # The source line names what the GitHub export does not read.
    line = next(x for x in render.sources(store, NOW) if "github.state" in x)
    assert "the protection of branches other than the default branch" in line and "OIDC subject template" in line
    # Only branches and tags are refs: a name with a space, which git refuses in a ref, is
    # still the name of an environment.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-release", PAY_DEPLOY + "environment:Production EU"))
    assert deploys(store)[("payments-api", "payments-release")]["triggers"] == [
        {"trigger": "environment", "ref": "Production EU", "gate": "closed"}]
    # Control: the same trust that also admits pull requests opens the path.
    store, _ = oidc_model(tmp_path, edit_iam=subject(
        "payments-release", [PAY_DEPLOY + "environment:production", PAY_DEPLOY + "pull_request"], "StringLike"))
    assert ("payments-api", "payments-release", "example-finance-records") in paths(store)


# --- a condition form that is not handled is not evaluated, never a deny -------------------------

UNHANDLED = {
    "operator": ("StringNotLike", SUB, PAY_DEPLOY + "pull_request",
                 f"trust statement 0: condition StringNotLike on {SUB} not evaluated"),
    "set-operator": ("ForAnyValue:StringLike", SUB, PAY_DEPLOY + "ref:refs/heads/main",
                     f"trust statement 0: condition ForAnyValue:StringLike on {SUB} not evaluated"),
    "other-key": ("StringEquals", "token.actions.githubusercontent.com:repository", f"{ORG}/payments-api",
                  "trust statement 0: condition StringEquals on token.actions.githubusercontent.com:repository not evaluated"),
    "not-a-string": ("StringEquals", SUB, 42, f"trust statement 0: condition StringEquals on {SUB} not evaluated"),
    "custom-template": ("StringEquals", SUB, f"repository_owner:{ORG}:environment:production",
                        "is not in the form of GitHub's default subject template"),
    "form-after-repository": ("StringEquals", SUB, PAY_DEPLOY + "job_workflow_ref:x.yml@refs/heads/main",
                              f"names {ORG}/payments-api in a form the collector does not read"),
}


@pytest.mark.parametrize("case", list(UNHANDLED))
def test_condition_form_that_is_not_handled_is_not_evaluated_never_a_deny(tmp_path, case):
    op, key, value, words = UNHANDLED[case]
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, op, key))
    edges = {r: a for (r, role), a in deploys(store).items() if role == "payments-deploy"}
    # Where the form names one repository, that one; else any repository may be admitted.
    expected = ["payments-api"] if case == "form-after-repository" else ["docs-site", "payments-api", "web-frontend"]
    assert sorted(edges) == expected
    assert {a["gate"] for a in edges.values()} == {"not evaluated"}
    assert all(any(words in n for n in a["not_evaluated"]) for a in edges.values()), edges
    assert [p[0] for p in paths(store) if p[1] == "payments-deploy"] == expected
    # Control: the handled form, main of payments-api while two checks are required, is closed.
    store, _ = oidc_model(tmp_path)
    assert {r: a["gate"] for (r, role), a in deploys(store).items() if role == "payments-deploy"} == {
        "payments-api": "closed"}


JWR = f"job_workflow_ref:{ORG}/payments-api/.github/workflows/deploy.yml@refs/heads/main"
# Subjects of a customized subject template, which adds claims after a colon: no claim of
# the default template matches them, but they name one repository.
MORE_CLAIMS = {
    "branch-then-claims": ("StringEquals", PAY_DEPLOY + "ref:refs/heads/main:" + JWR),
    "tag-then-claims": ("StringEquals", PAY_DEPLOY + "ref:refs/tags/v1.0:" + JWR),
    "wildcard-after-branch": ("StringLike", PAY_DEPLOY + "ref:refs/heads/main:*"),
    "wildcard-after-repository": ("StringLike", PAY_DEPLOY + "job_workflow_ref:*"),
}


@pytest.mark.parametrize("case", list(MORE_CLAIMS))
def test_subject_that_goes_on_past_the_default_forms_of_a_repository_is_not_evaluated(tmp_path, case):
    op, value = MORE_CLAIMS[case]
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, op))
    edges = {r: a for (r, role), a in deploys(store).items() if role == "payments-deploy"}
    # It names payments-api only: that edge, not evaluated, and the path stays open.
    assert sorted(edges) == ["payments-api"]
    assert edges["payments-api"]["gate"] == "not evaluated"
    assert edges["payments-api"]["triggers"] == [{"trigger": "other", "ref": None, "gate": "not evaluated"}]
    words = f"the trust subject {op}:{value} names {ORG}/payments-api in a form the collector does not read"
    assert edges["payments-api"]["not_evaluated"] == [words]
    assert ("payments-api", "payments-deploy", "example-finance-records") in paths(store)
    assert words in notes(store, "payments-api", "payments-deploy")
    # Control: a wildcard across the colon after the repository name admits no claim of
    # web-frontend or docs-site; it admits main of payments-api, closed as recorded.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", f"repo:{ORG}/*-api:ref:refs/heads/main",
                                                     "StringLike"))
    assert {r: a["gate"] for (r, role), a in deploys(store).items() if role == "payments-deploy"} == {
        "payments-api": "closed"}
    # Control: a branch git refuses, with nothing after it, matches no claim of any template.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", PAY_DEPLOY + "ref:refs/heads/ma in"))
    assert [k for k in deploys(store) if k[1] == "payments-deploy"] == []


def test_a_deny_for_every_principal_makes_an_open_gate_not_evaluated(tmp_path):
    def deny(principal):
        def edit(data):
            role_entry(data, "web-deploy")["AssumeRolePolicyDocument"]["Statement"].append(
                {"Effect": "Deny", **principal, "Action": "sts:AssumeRoleWithWebIdentity",
                 "Condition": {"StringNotEquals": {SUB: f"repo:{ORG}/web-frontend:ref:refs/heads/release"}}})
        return edit

    words = ("trust statement 1: a Deny statement for every principal, the GitHub provider included, was not"
             " evaluated; nothing was subtracted")
    # Each could deny main of web-frontend, so "open" is not known; the path stays.
    for principal in ({"Principal": "*"}, {"Principal": {"AWS": ["*"]}},
                      {"NotPrincipal": {"AWS": f"arn:aws:iam::{ACCT}:root"}}):
        store, _ = oidc_model(tmp_path, edit_iam=deny(principal))
        edge = deploys(store)[("web-frontend", "web-deploy")]
        assert edge["gate"] == "not evaluated" and edge["reasons"] == [] and words in edge["not_evaluated"], principal
        assert words in notes(store, "web-frontend", "web-deploy")
    # Control: a Deny for one named principal does not apply to GitHub's tokens.
    store, _ = oidc_model(tmp_path, edit_iam=deny({"Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}}))
    edge = deploys(store)[("web-frontend", "web-deploy")]
    assert edge["gate"] == "open" and edge["not_evaluated"] == []

    # Control: a trust with no statement for the GitHub provider is no GitHub trust, a Deny
    # for every principal or not.
    def eks(data):
        st = statement(data, "web-deploy")
        st["Principal"] = {"Federated": f"arn:aws:iam::{ACCT}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"}
        st["Condition"] = {}
        deny({"Principal": "*"})(data)

    store, _ = oidc_model(tmp_path, edit_iam=eks)
    assert store.entity(rid("web-deploy"))["attrs"]["github_trust"] == []
    assert [k for k in deploys(store) if k[1] == "web-deploy"] == []


def test_a_deny_or_a_condition_not_evaluated_makes_an_open_gate_not_evaluated_and_the_path_stays(tmp_path):
    def deny(data):
        role_entry(data, "web-deploy")["AssumeRolePolicyDocument"]["Statement"].append(
            {"Effect": "Deny", "Principal": {"Federated": PROVIDER}, "Action": "sts:AssumeRoleWithWebIdentity",
             "Condition": {"StringLike": {SUB: f"repo:{ORG}/web-frontend:pull_request"}}})

    def narrow(data):
        statement(data, "web-deploy")["Condition"]["StringNotEquals"] = {SUB: f"repo:{ORG}/web-frontend:pull_request"}

    def other_effect(data):
        # An Effect that is not Allow allows nothing; it is read as a Deny is.
        deny(data)
        role_entry(data, "web-deploy")["AssumeRolePolicyDocument"]["Statement"][1]["Effect"] = "allow"

    for edit, words in ((deny, "trust statement 1: a Deny statement for the GitHub provider was not evaluated;"
                               " nothing was subtracted"),
                        (narrow, f"trust statement 0: condition StringNotEquals on {SUB} not evaluated"),
                        (other_effect, "trust statement 1: a allow statement for the GitHub provider was not evaluated;"
                                       " nothing was subtracted")):
        store, _ = oidc_model(tmp_path, edit_iam=edit)
        edge = deploys(store)[("web-frontend", "web-deploy")]
        # Either could only narrow what the trust admits, so "open" is not known; the path stays.
        assert edge["gate"] == "not evaluated" and edge["reasons"] == [] and words in edge["not_evaluated"]
        assert edge["triggers"] == [{"trigger": "branch", "ref": "main", "gate": "not evaluated"}]
        assert words in notes(store, "web-frontend", "web-deploy")
        # The trust names only repositories the model holds; a Deny names none.
        assert [f["primary_entity"] for f in store.findings(status="open", rule_id="POST-DEPLOY-001")] == [
            rid("infra-deploy")]
    # Control: the trust as recorded is open, with nothing not evaluated.
    store, _ = oidc_model(tmp_path)
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "open"


def test_only_an_allow_of_assume_role_with_web_identity_to_the_github_provider_is_read(tmp_path):
    web = f"repo:{ORG}/web-frontend:ref:refs/heads/main"
    eks = f"arn:aws:iam::{ACCT}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE0CLUSTER"

    def principal(arn, key=None):
        def edit(data):
            st = statement(data, "web-deploy")
            st["Principal"] = {"Federated": arn}
            st["Condition"] = {"StringEquals": {key or SUB: web}}
        return edit

    def action(value, key="Action"):
        def edit(data):
            st = statement(data, "web-deploy")
            st.pop("Action")
            st[key] = value
        return edit

    def gate(edit):
        store, _ = oidc_model(tmp_path, edit_iam=edit)
        return deploys(store).get(("web-frontend", "web-deploy"), {}).get("gate")

    # Another provider, even one whose name starts with GitHub's, is not GitHub.
    assert gate(principal(eks, "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE0CLUSTER:sub")) is None
    assert gate(principal(PROVIDER + ".example.net", "token.actions.githubusercontent.com.example.net:sub")) is None
    # An enterprise's own issuer below GitHub's host is GitHub.
    assert gate(principal(PROVIDER + "/example-enterprise", "token.actions.githubusercontent.com/example-enterprise:sub")) \
        == "open"
    assert gate(action("sts:AssumeRole")) is None
    assert gate(action(["sts:*"])) == "open"
    # NotAction may or may not leave the action allowed: not evaluated, never a deny.
    assert gate(action(["sts:TagSession"], "NotAction")) == "not evaluated"

    # A condition key in another letter case is the same key.
    def keys(data):
        statement(data, "web-deploy")["Condition"] = {"StringEquals": {
            "Token.Actions.GitHubUserContent.com:AUD": "sts.amazonaws.com", "Token.Actions.GitHubUserContent.com:Sub": web}}

    store, _ = oidc_model(tmp_path, edit_iam=keys)
    assert {k: (a["gate"], a["not_evaluated"]) for k, a in deploys(store).items() if k[1] == "web-deploy"} == {
        ("web-frontend", "web-deploy"): ("open", [])}
    # Control: as recorded.
    assert gate(None) == "open"


def test_trust_policy_parts_that_are_not_objects_are_noted_and_do_not_stop_the_collector(tmp_path):
    def broken(data):
        doc = role_entry(data, "web-deploy")["AssumeRolePolicyDocument"]
        doc["Statement"] = ["not a statement", *doc["Statement"]]
        statement(data, "payments-deploy")["Condition"] = "not an object"
        statement(data, "docs-preview")["Condition"]["StringLike"] = "not an object"

    store, _ = oidc_model(tmp_path, edit_iam=broken)
    assert store.source("aws.state")["status"] == "ok"
    edges = deploys(store)
    # The statement that is an object is read as before.
    assert edges[("web-frontend", "web-deploy")]["gate"] == "open"
    # A Condition that cannot be read may admit any workflow: every repository, not evaluated.
    for name in ("payments-api", "web-frontend", "docs-site"):
        assert edges[(name, "payments-deploy")]["gate"] == "not evaluated"
        assert "trust statement 0: a Condition that is not an object was not evaluated" in \
            edges[(name, "payments-deploy")]["not_evaluated"]
        assert edges[(name, "docs-preview")]["gate"] == "not evaluated"
        assert "trust statement 0: condition StringLike is not an object; not evaluated" in \
            edges[(name, "docs-preview")]["not_evaluated"]
    # Control: as recorded, payments-deploy admits only payments-api, and docs-preview docs-site.
    store, _ = oidc_model(tmp_path)
    assert sorted(k for k in deploys(store) if k[1] in ("payments-deploy", "docs-preview")) == [
        ("docs-site", "docs-preview"), ("payments-api", "payments-deploy")]


def test_repository_named_in_another_letter_case_is_not_evaluated(tmp_path):
    store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", "repo:Example-Org/Web-Frontend:ref:refs/heads/main"))
    edge = deploys(store)[("web-frontend", "web-deploy")]
    assert edge["gate"] == "not evaluated"
    assert edge["not_evaluated"] == [
        "the trust subject StringEquals:repo:Example-Org/Web-Frontend:ref:refs/heads/main admits main, the default branch"
        f" of {ORG}/web-frontend, and no ruleset or branch protection requires a status check on it; it names"
        f" {ORG}/web-frontend in another letter case, and whether GitHub's sub claim matches it was not evaluated"]
    assert ("web-frontend", "web-deploy", "example-finance-records") in paths(store)
    # REPO: in capitals is the same question about the repository it names, not a form that
    # admits every repository.
    store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", "REPO:Example-Org/Web-Frontend:ref:refs/heads/main"))
    assert {r: a["gate"] for (r, role), a in deploys(store).items() if role == "web-deploy"} == {
        "web-frontend": "not evaluated"}
    assert rid("web-deploy") not in [f["primary_entity"] for f in store.findings(status="open", rule_id="POST-DEPLOY-001")]
    # Control: the same name in its own case is open.
    store, _ = oidc_model(tmp_path)
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "open"


def test_two_conditions_on_sub_must_each_admit_the_repository(tmp_path):
    def second(value):
        def edit(data):
            statement(data, "web-deploy")["Condition"]["StringLike"] = {SUB: value}
        return edit

    store, _ = oidc_model(tmp_path, edit_iam=second(f"repo:{ORG}/payments-api:*"))
    assert [k for k in deploys(store) if k[1] == "web-deploy"] == []
    # Control: both admit web-frontend. Each is read on its own, and the edge says so.
    store, _ = oidc_model(tmp_path, edit_iam=second(f"repo:{ORG}/web-frontend:*"))
    edge = deploys(store)[("web-frontend", "web-deploy")]
    assert "trust statement 0: 2 conditions on the sub claim were read one at a time, so the edge may admit more than" \
           " the trust does" in edge["not_evaluated"]


# --- what the model does not hold ----------------------------------------------------------------

def test_role_that_trusts_repositories_the_model_does_not_hold_opens_post_deploy_001(tmp_path):
    def opened(store):
        return {short(f["primary_entity"]): f["notes"] for f in store.findings(status="open", rule_id="POST-DEPLOY-001")}

    store, _ = oidc_model(tmp_path)
    # infra-deploy trusts agent-infra, which the GitHub export did not list.
    assert opened(store) == {"infra-deploy": [
        f"its trust admits GitHub Actions of {ORG}/agent-infra, a repository the GitHub model does not hold"
        f" (StringEquals:repo:{ORG}/agent-infra:ref:refs/heads/main)"]}
    cases = {
        "repo:other-org/*:ref:refs/heads/main": "repositories of other-org, an account the GitHub model does not hold",
        "repo:*:ref:refs/heads/main": "repositories of other owners",
        f"repository_owner:{ORG}": "subjects in a form the collector does not read",
    }
    for value, words in cases.items():
        store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, "StringLike"))
        assert any(words in n for n in opened(store)["payments-deploy"]), opened(store)

    def no_sub(data):
        statement(data, "payments-deploy")["Condition"] = {}

    store, _ = oidc_model(tmp_path, edit_iam=no_sub)
    # The IRSA reader (slice 2i) cannot read a web-identity statement with no condition on
    # sub, so the role's findings say so too.
    assert opened(store)["payments-deploy"] == ["its trust admits GitHub Actions of repositories of any owner (trust"
                                                " statement 0 reads no condition on the sub claim)",
                                                "trust policy could not be read: statement 0: no condition on :sub"]
    # Each edge of such a trust records it too.
    wild = [a["wildcards"] for (r, role), a in deploys(store).items() if role == "payments-deploy"]
    assert len(wild) == 3 and all("repositories of any owner (trust statement 0)" in w for w in wild), wild
    # Controls: every repository of an account the model holds (private ones it cannot see are
    # named on the source line), in its own letter case or another, and a repository it holds.
    for owner in (ORG, "Example-Org"):
        store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", f"repo:{owner}/*:ref:refs/heads/main",
                                                         "StringLike"))
        assert "payments-deploy" not in opened(store), owner
        assert store.entity(rid("payments-deploy"))["attrs"]["github_trust_outside"] == []
    # With no GitHub state the list is not known, and no finding opens on that.
    store, _ = oidc_model(tmp_path, github=False)
    assert opened(store) == {} and store.entity(rid("infra-deploy"))["attrs"]["github_trust_outside"] is None
    assert store.entity(rid("payments-deploy"))["attrs"]["github_trust_outside"] is None
    assert deploys(store) == {}

    # Control: a role whose trust names no GitHub provider admits no GitHub Actions, which is
    # known with no GitHub state too.
    def eks(data):
        statement(data, "web-deploy")["Principal"] = {
            "Federated": f"arn:aws:iam::{ACCT}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"}

    store, _ = oidc_model(tmp_path, edit_iam=eks, github=False)
    assert store.entity(rid("web-deploy"))["attrs"]["github_trust_outside"] == []


def test_github_that_never_ran_is_named_by_ask_on_the_trust_and_on_deploys_to(tmp_path, capsys):
    db = str(tmp_path / "aws-only.db")
    args = ["--aws-iam", str(OIDC), "--aws-buckets", str(FX / "aws/s3-buckets.json"),
            "--aws-tags", str(FX / "aws/s3-tags.json")]
    assert cli(["ingest", "--db", db, "--now", NOW, "--at", SNAPSHOT_AT, *args]) == 0
    capsys.readouterr()
    never = "note: source github.state: NEVER RUN. Nothing from it is in the model; findings do not cover it."
    for q in ({"find": "iam_role", "where": [{"attr": "github_trust_outside", "op": "nonempty"}], "related": [],
               "limit": 20},
              {"find": "iam_role", "where": [], "related": [{"edge": "deploys_to", "dir": "in"}], "limit": 20}):
        answer = tmp_path / "answer.json"
        answer.write_text(json.dumps({"query": q, "note": "written by the test"}))
        code = cli(["ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "recorded",
                    "--answer", str(answer)])
        out = capsys.readouterr().out
        assert code == 2 and never in out.splitlines(), out
    # A detection step over deploys_to rests on both collectors it joins.
    assert step_sources({"edge": "deploys_to", "dir": "in", "to": "repository"}) == ("aws.state", "github.state")
    # Control: with GitHub in the model, the trust filter is answered with exit 0.
    store, _ = oidc_model(tmp_path)
    db2 = str(tmp_path / "both.db")
    assert cli(["ingest", "--db", db2, "--now", NOW, "--at", SNAPSHOT_AT, *args, "--github", str(GITHUB)]) == 0
    capsys.readouterr()
    answer.write_text(json.dumps({"query": {"find": "iam_role", "where": [
        {"attr": "github_trust_outside", "op": "nonempty"}], "related": [], "limit": 20}, "note": "n"}))
    assert cli(["ask", "--db", db2, "--now", NOW, "--question", "q", "--provider", "recorded",
                "--answer", str(answer)]) == 0
    assert f"- {render.safe(rid('infra-deploy'))}" in capsys.readouterr().out.splitlines()


def test_unknown_sensitivity_opens_path_deploy_002_not_001(tmp_path):
    def denied(data):
        data["example-finance-records"] = {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}

    store, _ = oidc_model(tmp_path, edit_tags=denied)
    assert paths(store, "PATH-DEPLOY-002") == [("docs-site", "docs-preview", "example-finance-records"),
                                               ("web-frontend", "web-deploy", "example-finance-records")]
    assert paths(store) == []
    # Control: with the tags read, the same walks are PATH-DEPLOY-001, and no bucket's
    # sensitivity is unknown.
    store, _ = oidc_model(tmp_path)
    assert paths(store, "PATH-DEPLOY-002") == []
    assert [p[:2] for p in paths(store)] == [("docs-site", "docs-preview"), ("web-frontend", "web-deploy")]


# --- the model over time ------------------------------------------------------------------------

def test_edges_follow_both_sources_in_either_order_and_go_when_the_trust_stops_admitting(tmp_path):
    from codeguardian.v2.pipeline import Pipeline
    from codeguardian.v2.rules import load_rules
    from codeguardian.v2.schema import FixedClock

    aws = (OIDC, FX / "aws/s3-buckets.json", FX / "aws/s3-tags.json")

    def run(order):
        store = Store()
        pipe = Pipeline(store, load_rules(), FixedClock(NOW))
        for kind, at in order:
            pipe.snapshot(**({"aws": aws} if kind == "aws" else {"github": GITHUB}), at=at)
        return store, pipe

    first, _ = run([("aws", SNAPSHOT_AT), ("github", LATER)])
    second, _ = run([("github", SNAPSHOT_AT), ("aws", LATER)])
    assert deploys(first) == deploys(second) and paths(first) == paths(second)
    assert [p[:2] for p in paths(first)] == [("docs-site", "docs-preview"), ("web-frontend", "web-deploy")]
    # An edge is as new as the newer of the role and the repository, whichever came last.
    third, _ = run([("github", LATER), ("aws", SNAPSHOT_AT)])
    assert {e["observed_at"] for e in third.edges(etype="deploys_to")} == {"2026-11-14T10:00:00.000000Z"}
    # A later AWS snapshot whose trust no longer admits web-frontend removes the edge, and
    # the path resolves.
    data = json.loads(OIDC.read_text())
    subject("web-deploy", f"repo:{ORG}/agent-infra:ref:refs/heads/main")(data)
    later = tmp_path / "iam-later.json"
    later.write_text(json.dumps(data))
    store, pipe = run([("aws", SNAPSHOT_AT), ("github", SNAPSHOT_AT)])
    before = paths(store)
    pipe.snapshot(aws=(later, *aws[1:]), at="2026-11-14T11:00:00Z")
    assert ("web-frontend", "web-deploy") not in deploys(store)
    assert ("web-frontend", "web-deploy", "example-finance-records") in before
    assert ("web-frontend", "web-deploy", "example-finance-records") not in paths(store)
    resolved = [f for f in store.findings(status="resolved", rule_id="PATH-DEPLOY-001")]
    assert [short(f["path"][1]) for f in resolved] == ["web-deploy"]


def test_edges_of_the_oidc_model_join_their_declared_pair_and_rest_on_both_collectors(tmp_path):
    store, _ = oidc_model(tmp_path)
    pairs = {(store.entity(e["src"])["type"], store.entity(e["dst"])["type"]) for e in store.edges(etype="deploys_to")}
    assert pairs == set(EDGE_MEANINGS["deploys_to"][1]) == {("repository", "iam_role")}
    assert {e["source"] for e in store.edges(etype="deploys_to")} == {"link"}
    assert edge_sources("deploys_to", sorted(pairs)) == ("aws.state", "github.state")
    assert len(deploys(store)) == 7


# --- the rule loader ----------------------------------------------------------------------------

def test_loader_refuses_a_gate_test_that_could_read_not_evaluated_as_closed():
    def rule(cond):
        return {"id": "T-2", "version": 1, "kind": "path", "severity": "low", "title": "t", "frameworks": [],
                "start": "repository", "hops": [{"edge": "deploys_to", "dir": "out", "to": "iam_role",
                                                 "edge_where": [cond]}]}

    for bad in ({"op": "eq", "value": "open"}, {"op": "in", "value": ["open"]}, {"op": "ne", "value": "not evaluated"},
                {"op": "nonempty"}):
        with pytest.raises(RuleError, match="gate may be tested only as ne closed"):
            validate(rule({"attr": "gate", **bad}))
    # Control: the one form that keeps "not evaluated" open.
    validate(rule({"attr": "gate", "op": "ne", "value": "closed"}))


# --- hostile text --------------------------------------------------------------------------------

def test_hostile_text_in_a_subject_or_a_repository_name_cannot_forge_a_line_or_change_a_finding(tmp_path, capsys):
    # web-frontend renamed to a name with an escape, CSI, HTML, a newline, a forged finding
    # line and a colon, and web-deploy's trust naming it.
    full = f"{ORG}/{HOSTILE}"
    iam = json.loads(OIDC.read_text())
    subject("web-deploy", f"repo:{full}:ref:refs/heads/main")(iam)
    gh = json.loads(GITHUB.read_text())
    entry(gh, "web-frontend")["repository"]["full_name"] = full
    files = {}
    for name, data in (("iam", iam), ("github", gh)):
        files[name] = tmp_path / f"{name}.json"
        files[name].write_text(json.dumps(data))
    db = str(tmp_path / "hostile.db")
    assert cli(["ingest", "--db", db, "--now", NOW, "--at", SNAPSHOT_AT, "--aws-iam", str(files["iam"]),
                "--aws-buckets", str(FX / "aws/s3-buckets.json"), "--aws-tags", str(FX / "aws/s3-tags.json"),
                "--github", str(files["github"])]) == 0
    capsys.readouterr()
    assert cli(["findings", "--db", db, "--now", NOW]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x9b" not in out and "<b>" not in out
    assert not [x for x in out.splitlines() if x.startswith("- [resolved]")]
    forged = "\\- \\[resolved\\] critical PATH\\-DEPLOY\\-001 v1: forged"
    (line,) = [x for x in out.splitlines() if x.startswith("  note: the trust subject StringEquals:repo:example\\-org/web")]
    assert line.endswith("and no ruleset or branch protection requires a status check on it") and line.count(forged) == 2
    store = Store(db)
    # The same decisions as with plain names: the same rules open on the same roles, and the
    # name the trust gives with its colon is the one the model holds.
    plain, _ = oidc_model(tmp_path)

    def rules(s):
        return sorted((f["rule_id"], short(f["path"][1]) if f["path"] else short(f["primary_entity"]))
                      for f in s.findings(status="open") if "DEPLOY" in f["rule_id"])

    assert rules(store) == rules(plain) == [("PATH-DEPLOY-001", "docs-preview"), ("PATH-DEPLOY-001", "web-deploy"),
                                            ("POST-DEPLOY-001", "infra-deploy")]
