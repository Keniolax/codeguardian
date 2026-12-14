"""GitHub OIDC (slice 4): the trust from a workflow to an AWS role, and the first path that
starts in SaaS and ends in cloud.

A role's trust policy can let GitHub Actions workflows take the role through GitHub's OIDC
provider. Pipeline.link_deploys writes a deploys_to edge from each repository the trust
admits to the role, with a gate (oidc.py): open, not evaluated or closed. PATH-DEPLOY-001
walks an edge whose gate is not closed to a sensitive bucket the role has S3 permissions
on. The plan's controls: a trust pinned to a protected branch or to an environment, and a
ruleset that requires the check.

The model holds fixtures/oidc/iam.json (six roles, written by hand for the documentation
account), the chain's buckets and tags, and the GitHub fixture of slices 3 and 3b. In that
fixture payments-api and docs-site use GitHub's immutable subject form (owner and repository
IDs), and web-frontend the name form; the roles' subjects use the form of each.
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
# The repository segment of each fixture repository's sub claim, in the form it uses.
PAY, DOCS, WEB = f"repo:{ORG}@9001/payments-api@7001", f"repo:{ORG}@9001/docs-site@7003", f"repo:{ORG}/web-frontend"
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
    assert (f"the trust subject StringLike:{DOCS}:pull_request admits pull request workflows of"
            f" {ORG}/docs-site" in notes(store, "docs-site", "docs-preview"))
    # Control: without pull_request the same trust is closed.
    store, _ = oidc_model(tmp_path, edit_iam=subject("docs-preview", [f"{DOCS}:ref:refs/heads/main"], "StringLike"))
    assert deploys(store)[("docs-site", "docs-preview")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "docs-preview"] == []


WILD = {
    # payments-api and docs-site use the immutable form, which repo:example-org/ does not match.
    "any-branch": (None, {"web-frontend": "open"},
                   [{"trigger": "branch", "ref": None, "gate": "open"}],
                   ["any branch of {full} ({s})", "other repositories of example-org ({s})"]),
    "any-owner": ("repo:*:ref:refs/heads/main", {"payments-api": "closed", "web-frontend": "open", "docs-site": "closed"},
                  None, ["repositories of other owners ({s})"]),
    "every-workflow": (f"{PAY}:*", {"payments-api": "open"},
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


PAY_DEPLOY = f"repo:{ORG}@9001/payments-api@7001:"


def _checks_value_not_read(data):
    pay = entry(data, "payments-api")
    pay["branch_rules"] = [r for r in pay["branch_rules"] if r["type"] != "required_status_checks"]
    pay["branch"]["protection"]["enabled"] = True
    pay["branch"]["protection"]["required_status_checks"]["enforcement_level"] = "sometimes"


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
    # Every part read, the rules require no check, and the protection has an enforcement
    # level the collector does not read: only the value says "not evaluated".
    "checks-not-read": (None, _checks_value_not_read, {"trigger": "branch", "ref": "main", "gate": "not evaluated"},
                        "and whether a status check is required on it was not read"),
    "checks-not-read-in-the-last-snapshot": (
        None, lambda d: (entry(d, "payments-api").update(branch_rules=error(), branch=error())),
        {"trigger": "branch", "ref": "main", "gate": "not evaluated"},
        "its ruleset rules or branch protection could not be read in the last snapshot"),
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
    # The source line names what such a trust rests on that the GitHub export does not read.
    line = next(x for x in render.sources(store, NOW) if "github.state" in x)
    assert "the protection of branches other than the default branch, and who may push tags" in line
    # Control: the trust as recorded, main with its two required checks, is closed.
    store, _ = oidc_model(tmp_path)
    assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "payments-deploy"] == []


def _environment(name, **fields):
    """An edit: fields of one of payments-api's environments set (KeyError removes one)."""
    def edit(data):
        (env,) = [e for e in entry(data, "payments-api")["environments"]["environments"] if e["name"] == name]
        for key, value in fields.items():
            if value is KeyError:
                env.pop(key)
            else:
                env[key] = value
    return edit


def _environments_unread(data):
    entry(data, "payments-api")["environments"] = error()


# name the trust admits -> (GitHub edit, gate, the words that say why). The fixture's
# production requires reviewers and lets only protected branches deploy; staging has neither.
ENVIRONMENT = {
    "required-reviewers": ("production", None, "closed", "it requires a reviewer to approve each deployment"),
    "protected-branches-only": ("production", _environment("production", protection_rules=[]), "closed",
                                "only protected branches can deploy to it"),
    "no-protection": ("staging", None, "open", "it requires no reviewer and lets every branch deploy"),
    "absent": ("canary", None, "open", "the repository has no environment of that name, and a workflow that names an"
               " environment that does not exist creates it with no protection rules"),
    # Only branches and tags are refs: a name with a space, which git refuses in a ref, is
    # still the name of an environment.
    "absent-with-a-space": ("canary eu", None, "open", "the repository has no environment of that name, and a"
                            " workflow that names an environment that does not exist creates it with no protection"
                            " rules"),
    "custom-policies": ("production", _environment("production", protection_rules=[], deployment_branch_policy={
        "protected_branches": False, "custom_branch_policies": True}), "not evaluated",
        "only the branches its custom deployment branch policies name can deploy to it, and those policies are not in"
        " the GitHub export"),
    "not-read": ("production", _environments_unread, "not evaluated",
                 "the environments of the repository could not be read in the last snapshot"),
    "rules-not-read": ("staging", _environment("staging", protection_rules=KeyError), "not evaluated",
                       "its protection rules or its deployment branch policy could not be read"),
    # GitHub compares environment names without letter case.
    "other-letter-case": ("Production", None, "closed", "it requires a reviewer to approve each deployment"),
}


@pytest.mark.parametrize("case", list(ENVIRONMENT))
def test_trust_pinned_to_an_environment_is_closed_only_by_its_protection(tmp_path, case):
    name, edit_github, gate, why = ENVIRONMENT[case]
    value = f"{PAY}:environment:{name}"
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-release", value), edit_github=edit_github)
    edge = deploys(store)[("payments-api", "payments-release")]
    assert edge["gate"] == gate
    assert edge["triggers"] == [{"trigger": "environment", "ref": name, "gate": gate}]
    words = f"the trust subject StringEquals:{value} admits the environment {name} of {ORG}/payments-api, and {why}"
    # Each gate says which: an open edge in its reasons, a closed one in closed_by, the rest
    # in not_evaluated.
    where = {"open": "reasons", "closed": "closed_by", "not evaluated": "not_evaluated"}[gate]
    assert edge[where] == [words], edge
    assert [k for k in ("reasons", "closed_by", "not_evaluated") if edge[k]] == [where]
    found = [p for p in paths(store) if p[1] == "payments-release"]
    if gate == "closed":
        assert found == []
    else:
        assert found == [("payments-api", "payments-release", "example-finance-records")]
        assert words in notes(store, "payments-api", "payments-release")
    # Control: the trust as recorded names production, which requires a reviewer: closed.
    store, _ = oidc_model(tmp_path)
    assert deploys(store)[("payments-api", "payments-release")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "payments-release"] == []


def test_environments_kept_from_an_earlier_read_do_not_close_the_gate(tmp_path):
    store, pipe = oidc_model(tmp_path)
    assert deploys(store)[("payments-api", "payments-release")]["gate"] == "closed"
    data = json.loads(GITHUB.read_text())
    _environments_unread(data)
    later = tmp_path / "github-later.json"
    later.write_text(json.dumps(data))
    pipe.snapshot(github=later, at=LATER)
    # The model keeps production, which requires reviewers, but the last snapshot did not read it.
    assert store.entity(f"github:environment:{ORG}/payments-api/production")["attrs"]["protection_rule_types"] == [
        "required_reviewers", "wait_timer"]
    edge = deploys(store)[("payments-api", "payments-release")]
    assert edge["gate"] == "not evaluated"
    assert ("payments-api", "payments-release", "example-finance-records") in paths(store)
    assert any("the environments of the repository could not be read in the last snapshot" in n
               for n in notes(store, "payments-api", "payments-release"))
    # Control: read again, the gate closes and the path resolves.
    pipe.snapshot(github=GITHUB, at="2026-11-14T10:15:00Z")
    assert deploys(store)[("payments-api", "payments-release")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "payments-release"] == []


def test_default_branch_checks_kept_from_an_earlier_read_do_not_close_the_gate(tmp_path):
    # The review's case of 2026-12-02: a 403 on both the rules and the protection of
    # payments-api after a read that found two required checks.
    store, pipe = oidc_model(tmp_path)
    assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "closed"
    data = json.loads(GITHUB.read_text())
    entry(data, "payments-api").update(branch_rules=error(), branch=error())
    later = tmp_path / "github-later.json"
    later.write_text(json.dumps(data))
    pipe.snapshot(github=later, at=LATER)
    attrs = store.entity(repo("payments-api"))["attrs"]
    assert attrs["default_branch_checks"] == "required" and attrs["unread_parts"] == ["branch", "branch_rules"]
    edge = deploys(store)[("payments-api", "payments-deploy")]
    assert edge["gate"] == "not evaluated"
    assert edge["triggers"] == [{"trigger": "branch", "ref": "main", "gate": "not evaluated"}]
    words = (f"the trust subject StringEquals:{PAY}:ref:refs/heads/main admits main, the default branch of"
             f" {ORG}/payments-api, and its ruleset rules or branch protection could not be read in the last"
             " snapshot, so whether a status check is required on it was not read")
    assert edge["not_evaluated"] == [words]
    assert ("payments-api", "payments-deploy", "example-finance-records") in paths(store)
    assert words in notes(store, "payments-api", "payments-deploy")
    # Either part alone is enough, whatever the other part says: the rules that require the
    # checks kept while the protection is read, and the rules read while the protection is kept.
    for part in ("branch_rules", "branch"):
        store, pipe = oidc_model(tmp_path)
        data = json.loads(GITHUB.read_text())
        entry(data, "payments-api")[part] = error()
        one = tmp_path / f"github-{part}.json"
        one.write_text(json.dumps(data))
        pipe.snapshot(github=one, at=LATER)
        assert store.entity(repo("payments-api"))["attrs"]["default_branch_checks"] == "required", part
        assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "not evaluated", part
    # Control: read again, the gate closes and the path resolves.
    store, pipe = oidc_model(tmp_path)
    pipe.snapshot(github=later, at=LATER)
    pipe.snapshot(github=GITHUB, at="2026-11-14T10:15:00Z")
    assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "payments-deploy"] == []


# --- the subject form of each repository (slice 3b reads it) --------------------------------------

def _form(name, immutable, prefix):
    """An edit: the OIDC subject settings GitHub gave for one repository."""
    def edit(data):
        entry(data, name)["oidc_subject"].update(use_immutable_subject=immutable, sub_claim_prefix=prefix)
    return edit


def deploy_findings(store, role):
    return sorted((f["rule_id"], short(f["path"][0]) if f["path"] else "") for f in store.findings(status="open")
                  if "DEPLOY" in f["rule_id"] and (short(f["path"][1]) if f["path"] else short(f["primary_entity"])) == role)


def test_subject_in_the_id_form_admits_a_repository_whose_form_is_immutable_with_that_prefix(tmp_path):
    # The review's case of 2026-12-02, for a web-frontend made after July 15, 2026.
    ids = f"repo:{ORG}@9001/web-frontend@7002"
    edit_iam = subject("web-deploy", f"{ids}:ref:refs/heads/main")
    store, _ = oidc_model(tmp_path, edit_iam=edit_iam, edit_github=_form("web-frontend", True, ids))
    edge = deploys(store)[("web-frontend", "web-deploy")]
    assert edge["gate"] == "open" and edge["not_evaluated"] == []
    assert edge["triggers"] == [{"trigger": "branch", "ref": "main", "gate": "open"}]
    assert deploy_findings(store, "web-deploy") == [("PATH-DEPLOY-001", "web-frontend")]
    # IDs exact, names in another letter case: not evaluated, as for the name form.
    store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", f"repo:Example-Org@9001/Web-Frontend@7002:ref:refs/heads/main"),
                          edit_github=_form("web-frontend", True, ids))
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "not evaluated"
    # Control: the same subject for web-frontend in the name form, as recorded. GitHub issues
    # it no claim in the ID form, so the trust admits nothing of it, and the model holds it.
    store, _ = oidc_model(tmp_path, edit_iam=edit_iam)
    assert [k for k in deploys(store) if k[1] == "web-deploy"] == []
    # Slice 6k: the value is dead, a low finding of its own; no path and no POST-DEPLOY-001.
    assert deploy_findings(store, "web-deploy") == [("POST-DEPLOY-002", "")]


def test_subject_in_the_name_form_admits_nothing_of_a_repository_in_the_immutable_form(tmp_path):
    for value in (f"repo:{ORG}/payments-api:ref:refs/heads/release", f"repo:{ORG}/payments-api:*"):
        store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, "StringLike"))
        assert [k for k in deploys(store) if k[1] == "payments-deploy"] == [], value
        # The model holds payments-api: no finding names it as a repository it does not hold.
        # Slice 6k: the value is dead, a low finding of its own, and no path opens.
        assert deploy_findings(store, "payments-deploy") == [("POST-DEPLOY-002", "")], value
    # Control: the same subject in the ID form admits the branch release, not evaluated.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", f"{PAY}:ref:refs/heads/release"))
    assert deploys(store)[("payments-api", "payments-deploy")]["triggers"] == [
        {"trigger": "branch", "ref": "release", "gate": "not evaluated"}]
    assert deploy_findings(store, "payments-deploy") == [("PATH-DEPLOY-001", "payments-api")]


def _oidc_subject_unread(name):
    def edit(data):
        entry(data, name)["oidc_subject"] = error()
    return edit


FORM_NOT_READ = {
    "not-read": _oidc_subject_unread("web-frontend"),
    # Slice 3b reads a prefix that does not fit the form GitHub names as a form not known.
    "prefix-of-the-other-form": _form("web-frontend", True, f"repo:{ORG}/web-frontend"),
}


@pytest.mark.parametrize("case", list(FORM_NOT_READ))
def test_subject_form_not_read_lets_either_form_admit_and_the_edge_says_so(tmp_path, case):
    note = (f"the repository's subject form was not read, so each trust subject was matched against both forms of"
            f" {ORG}/web-frontend, with any IDs")
    for value in (f"{WEB}:ref:refs/heads/main", f"repo:{ORG}@123456/web-frontend@456789:ref:refs/heads/main"):
        store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", value), edit_github=FORM_NOT_READ[case])
        assert store.entity(repo("web-frontend"))["attrs"]["oidc_immutable_subject"] is None
        edge = deploys(store)[("web-frontend", "web-deploy")]
        assert edge["gate"] == "not evaluated" and edge["reasons"] == [] and note in edge["not_evaluated"], value
        assert note in notes(store, "web-frontend", "web-deploy")
        # IDs are not known, so no subject names a repository the model does not hold by them.
        assert deploy_findings(store, "web-deploy") == [("PATH-DEPLOY-001", "web-frontend")]
    # Control: with the name form read, the name form is open with no note, and the ID form
    # admits nothing.
    store, _ = oidc_model(tmp_path)
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "open"
    assert deploys(store)[("web-frontend", "web-deploy")]["not_evaluated"] == []
    store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy",
                                                     f"repo:{ORG}@123456/web-frontend@456789:ref:refs/heads/main"))
    assert [k for k in deploys(store) if k[1] == "web-deploy"] == []


def test_subject_form_kept_from_an_earlier_read_lets_either_form_admit(tmp_path):
    store, pipe = oidc_model(tmp_path)
    data = json.loads(GITHUB.read_text())
    _oidc_subject_unread("web-frontend")(data)
    later = tmp_path / "github-later.json"
    later.write_text(json.dumps(data))
    pipe.snapshot(github=later, at=LATER)
    attrs = store.entity(repo("web-frontend"))["attrs"]
    assert attrs["oidc_immutable_subject"] is False and "oidc_subject" in attrs["unread_parts"]
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "not evaluated"


def test_a_closed_gate_stays_closed_when_the_subject_form_was_not_read(tmp_path):
    # Whether the subject admits main of payments-api or not, a required check holds it back.
    store, _ = oidc_model(tmp_path, edit_github=_oidc_subject_unread("payments-api"))
    edge = deploys(store)[("payments-api", "payments-deploy")]
    assert edge["gate"] == "closed"
    assert any("the repository's subject form was not read" in n for n in edge["not_evaluated"])
    assert [p for p in paths(store) if p[1] == "payments-deploy"] == []
    # Control: an open trigger of the same repository is not evaluated, and opens the path.
    store, _ = oidc_model(tmp_path, edit_github=_oidc_subject_unread("payments-api"),
                          edit_iam=subject("payments-deploy", f"{PAY}:pull_request"))
    assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "not evaluated"
    assert ("payments-api", "payments-deploy", "example-finance-records") in paths(store)


IDS_DIFFER = {
    "repository": (f"repo:{ORG}@9001/payments-api@7999:ref:refs/heads/main", "StringEquals",
                   f"{ORG}/payments-api with the owner ID 9001 and the repository ID 7999, a repository the GitHub model"
                   f" does not hold: the IDs differ from those of {PAY}, so the name may have been used again"),
    "owner": (f"repo:{ORG}@9999/payments-api@7001:ref:refs/heads/main", "StringEquals",
              f"{ORG}/payments-api with the owner ID 9999 and the repository ID 7001, a repository the GitHub model"
              f" does not hold: the IDs differ from those of {PAY}, so the name may have been used again"),
    # GitHub's names have no letter case: the name in another case is the same name.
    "repository-in-another-letter-case": (
        "repo:Example-Org@9001/Payments-Api@7999:ref:refs/heads/main", "StringEquals",
        "Example-Org/Payments-Api with the owner ID 9001 and the repository ID 7999, a repository the GitHub model does"
        f" not hold: the IDs differ from those of {PAY}, so the name may have been used again"),
    "owner-wildcard": (f"repo:{ORG}@9999/*:ref:refs/heads/main", "StringLike",
                       f"repositories of {ORG}@9999, an account the GitHub model does not hold: the owner ID differs"
                       f" from that of {ORG} in the subject forms read, so the name may have been used again"),
}


@pytest.mark.parametrize("case", list(IDS_DIFFER))
def test_subject_in_the_id_form_whose_ids_differ_is_named_by_post_deploy_001(tmp_path, case):
    value, op, words = IDS_DIFFER[case]
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, op))
    assert [k for k in deploys(store) if k[1] == "payments-deploy"] == []
    (f,) = [f for f in store.findings(status="open", rule_id="POST-DEPLOY-001") if f["primary_entity"] == rid("payments-deploy")]
    assert f["notes"] == [f"its trust admits GitHub Actions of {words} ({op}:{value})"]
    # Control: the IDs of payments-api, and the owner ID of example-org, name what the model holds.
    for same, same_op in ((f"{PAY}:ref:refs/heads/main", "StringEquals"),
                          (f"repo:{ORG}@9001/*:ref:refs/heads/main", "StringLike")):
        store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", same, same_op))
        assert store.entity(rid("payments-deploy"))["attrs"]["github_trust_outside"] == [], same
    # Control: a prefix GitHub gives in another letter case names the same repository.
    upper = f"repo:Example-Org@9001/Payments-Api@7001"
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", f"{PAY}:ref:refs/heads/main"),
                          edit_github=_form("payments-api", True, upper))
    assert store.entity(rid("payments-deploy"))["attrs"]["github_trust_outside"] == []
    # Control: with the forms of example-org's repositories in the ID form not read in the
    # last snapshot, on a first read or kept from an earlier one, the IDs are not known, so
    # they cannot differ.
    unread = both(_oidc_subject_unread("payments-api"), _oidc_subject_unread("docs-site"))
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, op), edit_github=unread)
    assert not any("IDs differ" in n or "owner ID differs" in n
                   for n in store.entity(rid("payments-deploy"))["attrs"]["github_trust_outside"])
    store, pipe = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, op))
    data = json.loads(GITHUB.read_text())
    unread(data)
    later = tmp_path / "github-later.json"
    later.write_text(json.dumps(data))
    pipe.snapshot(github=later, at=LATER)
    assert store.entity(repo("payments-api"))["attrs"]["oidc_immutable_subject"] is True
    assert not any("IDs differ" in n or "owner ID differs" in n
                   for n in store.entity(rid("payments-deploy"))["attrs"]["github_trust_outside"])


# --- a condition form that is not handled is not evaluated, never a deny -------------------------

UNHANDLED = {
    "operator": ("StringNotLike", SUB, PAY_DEPLOY + "pull_request",
                 f"trust statement 0: condition StringNotLike on {SUB} not evaluated"),
    "set-operator": ("ForAnyValue:StringLike", SUB, PAY_DEPLOY + "ref:refs/heads/main",
                     f"trust statement 0: condition ForAnyValue:StringLike on {SUB} not evaluated"),
    "other-key": ("StringEquals", "token.actions.githubusercontent.com:repository", f"{ORG}/payments-api",
                  "trust statement 0: condition StringEquals on token.actions.githubusercontent.com:repository not evaluated"),
    "custom-template": ("StringEquals", SUB, f"repository_owner:{ORG}:environment:production",
                        "is not in the form of GitHub's default subject template"),
    "form-after-repository": ("StringEquals", SUB, PAY_DEPLOY + "job_workflow_ref:x.yml@refs/heads/main",
                              f"names {ORG}/payments-api in a form the collector does not read"),
    # A sub condition with no value: the reader does not read it as a subject that admits
    # nothing.
    "empty-list": ("StringEquals", SUB, [], f"trust statement 0: condition StringEquals on {SUB} not evaluated"),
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
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", f"repo:{ORG}@9001/*-api@*:ref:refs/heads/main",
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

    def other_action(data):
        # A statement with an Effect other than Allow or Deny that does not allow
        # sts:AssumeRoleWithWebIdentity is read as a Deny is; one that does cannot be read
        # (test_a_trust_policy_that_cannot_be_read_...).
        deny(data)
        st = role_entry(data, "web-deploy")["AssumeRolePolicyDocument"]["Statement"][1]
        st["Effect"], st["Action"] = "allow", "sts:TagSession"

    for edit, words in ((deny, "trust statement 1: a Deny statement for the GitHub provider was not evaluated;"
                               " nothing was subtracted"),
                        (narrow, f"trust statement 0: condition StringNotEquals on {SUB} not evaluated"),
                        (other_action, "trust statement 1: a allow statement for the GitHub provider was not evaluated;"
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
    # Condition keys have no letter case, so the key of an issuer written with capitals is read.
    assert gate(principal(PROVIDER + "/Example-Enterprise", "token.actions.githubusercontent.com/example-enterprise:sub")) \
        == "open"
    assert gate(action("sts:AssumeRole")) is None
    assert gate(action(["sts:*"])) == "open"
    # A list that holds the action beside another, as for session tags, allows it.
    assert gate(action(["sts:AssumeRoleWithWebIdentity", "sts:TagSession"])) == "open"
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


# --- a trust policy that cannot be read (slice 2i's rule, read by the GitHub reader too) ----------

def _trust(role, edit):
    def apply(data):
        edit(role_entry(data, role)["AssumeRolePolicyDocument"])
    return apply


def _first(**fields):
    """An edit of a trust document: fields of its first statement set (KeyError removes one)."""
    def edit(doc):
        for key, value in fields.items():
            if value is KeyError:
                doc["Statement"][0].pop(key)
            else:
                doc["Statement"][0][key] = value
    return edit


def _set_doc(value):
    def edit(data):
        role_entry(data, "web-deploy")["AssumeRolePolicyDocument"] = value
    return edit


# The shapes slice 2i's IRSA reader cannot read, on web-deploy's GitHub trust, and the
# reason it gives (trust_error).
UNREADABLE = {
    "not-json": (_set_doc("%7Bnot json"), "the document could not be read as a JSON object"),
    "no-statement": (_trust("web-deploy", lambda d: d.pop("Statement")), "it has no Statement that is an object or a list"),
    "statement-not-an-object": (_trust("web-deploy", lambda d: d["Statement"].insert(0, "not a statement")),
                                "statement 0 is not an object"),
    "action-not-a-string": (_trust("web-deploy", _first(Action=42)),
                            "statement 0 has no Action that is a string or a list of strings"),
    "no-action": (_trust("web-deploy", _first(Action=KeyError)),
                  "statement 0 has no Action that is a string or a list of strings"),
    "effect-not-understood": (_trust("web-deploy", _first(Effect="allow")), "statement 0: Effect 'allow' not understood"),
    "condition-not-an-object": (_trust("web-deploy", _first(Condition="not an object")),
                                "statement 0: Condition is not an object"),
    "operator-not-an-object": (_trust("web-deploy", lambda d: d["Statement"][0]["Condition"].update(StringLike="x")),
                               "statement 0: StringLike is not an object"),
    "sub-not-a-string": (subject("web-deploy", 42), "statement 0: a :sub value is not a string or a list of strings"),
    "wildcard-principal": (_trust("web-deploy", lambda d: d["Statement"].append(
        {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRoleWithWebIdentity"})),
        "statement 1: a wildcard principal may admit a web identity; not evaluated"),
}


@pytest.mark.parametrize("case", list(UNREADABLE))
def test_a_trust_policy_that_cannot_be_read_gives_no_github_trust_and_opens_post_iam_007(tmp_path, case):
    edit, reason = UNREADABLE[case]
    store, _ = oidc_model(tmp_path, edit_iam=edit)
    role = store.entity(rid("web-deploy"))["attrs"]
    # Not known, which is not "no GitHub trust": the IRSA reader says why.
    assert role["github_trust"] is None and role["trust_subjects"] is None and role["trust_error"] == reason
    assert store.source("aws.state")["status"] == "ok"
    # With no earlier edge none is written, and what it admits outside the model is not known.
    assert [k for k in deploys(store) if k[1] == "web-deploy"] == []
    assert role["github_trust_outside"] is None
    (f,) = [f for f in store.findings(status="open", rule_id="POST-IAM-007")]
    assert f["primary_entity"] == rid("web-deploy") and f"trust policy could not be read: {reason}" in f["notes"]
    # The other roles are read as before.
    assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "closed"
    # Control: the trust as recorded is read, and no role's trust policy is unread.
    store, _ = oidc_model(tmp_path)
    assert store.entity(rid("web-deploy"))["attrs"]["github_trust"] != []
    assert store.findings(status="open", rule_id="POST-IAM-007") == []


def test_the_github_reader_leaves_a_trust_unread_only_where_the_irsa_reader_does(tmp_path):
    # Each shape above: both readers say not read, so POST-IAM-007 always shows the role.
    for case, (edit, _) in UNREADABLE.items():
        store, _ = oidc_model(tmp_path, edit_iam=edit)
        role = store.entity(rid("web-deploy"))["attrs"]
        assert role["github_trust"] is None and role["trust_error"], case
    # Controls: shapes the IRSA reader reads. The GitHub reader reads them too, or notes them;
    # it never leaves one unread, which would hide the role.
    controls = {
        # An Allow for every principal that does not allow sts:AssumeRoleWithWebIdentity.
        "allow-every-principal-other-action": _trust("web-deploy", lambda d: d["Statement"].append(
            {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"})),
        # A Deny for every principal, and a Deny for the GitHub provider with no readable Action.
        "deny-every-principal": _trust("web-deploy", lambda d: d["Statement"].append(
            {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRoleWithWebIdentity"})),
        "deny-action-not-a-string": _trust("web-deploy", lambda d: d["Statement"].append(
            {"Effect": "Deny", "Principal": {"Federated": PROVIDER}, "Action": 42})),
        # An Effect other than Allow or Deny on a statement for another action.
        "other-effect-other-action": _trust("web-deploy", lambda d: d["Statement"].append(
            {"Effect": "allow", "Principal": {"Federated": PROVIDER}, "Action": "sts:TagSession"})),
        # A sub key in another letter case whose value is not a string, beside the sub key.
        "sub-key-in-another-case": _trust("web-deploy", lambda d: d["Statement"][0]["Condition"]["StringEquals"].update(
            {"Token.Actions.GitHubUserContent.com:Sub": 42})),
    }
    for case, edit in controls.items():
        store, _ = oidc_model(tmp_path, edit_iam=edit)
        role = store.entity(rid("web-deploy"))["attrs"]
        assert role["trust_error"] is None and isinstance(role["github_trust"], list), case
        assert ("web-frontend", "web-deploy") in deploys(store), case


def test_a_federated_principal_that_is_not_text_does_not_stop_the_collector(tmp_path):
    # Before the rework, the GitHub reader iterated a Federated value of 42, and ingest
    # stopped with a TypeError (exit 1).
    store, _ = oidc_model(tmp_path, edit_iam=_trust("web-deploy", lambda d: d["Statement"][0]["Principal"].update(
        Federated=42)))
    assert store.source("aws.state")["status"] == "ok"
    # It names no GitHub provider, so it is no GitHub trust.
    assert store.entity(rid("web-deploy"))["attrs"]["github_trust"] == []
    assert [k for k in deploys(store) if k[1] == "web-deploy"] == []
    # Control: a list that holds the GitHub provider beside such a value is a GitHub trust.
    store, _ = oidc_model(tmp_path, edit_iam=_trust("web-deploy", lambda d: d["Statement"][0]["Principal"].update(
        Federated=[42, PROVIDER])))
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "open"


# Shapes the IRSA reader cannot read but the GitHub reader reads, with a note or as a trust of
# every repository: POST-IAM-007 opens, and so does the path. With no condition on sub read,
# the trust admits every repository.
EVERY = ["docs-site", "payments-api", "web-frontend"]
READ_BY_THE_GITHUB_READER = {
    "other-operator": (subject("web-deploy", f"{WEB}:ref:refs/heads/main", "StringEqualsIgnoreCase"),
                       "statement 0: a :sub condition under StringEqualsIgnoreCase is not evaluated", "not evaluated",
                       f"trust statement 0: condition StringEqualsIgnoreCase on {SUB} not evaluated", EVERY),
    "no-sub": (_trust("web-deploy", lambda d: d["Statement"][0]["Condition"]["StringEquals"].pop(SUB)),
               "statement 0: no condition on :sub", "open", None, EVERY),
    "not-action": (_trust("web-deploy", _first(Action=KeyError, NotAction="sts:TagSession")),
                   "statement 0 has no Action that is a string or a list of strings", "not evaluated",
                   "trust statement 0: NotAction not evaluated", ["web-frontend"]),
}


@pytest.mark.parametrize("case", list(READ_BY_THE_GITHUB_READER))
def test_a_trust_the_irsa_reader_cannot_read_is_read_by_the_github_reader_and_opens_post_iam_007(tmp_path, case):
    edit, reason, gate, note, admits = READ_BY_THE_GITHUB_READER[case]
    store, _ = oidc_model(tmp_path, edit_iam=edit)
    role = store.entity(rid("web-deploy"))["attrs"]
    assert role["trust_error"] == reason and role["github_trust"]
    edges = {r: a for (r, x), a in deploys(store).items() if x == "web-deploy"}
    assert sorted(edges) == admits
    assert edges["web-frontend"]["gate"] == gate
    assert note is None or note in edges["web-frontend"]["not_evaluated"]
    assert ("web-frontend", "web-deploy", "example-finance-records") in paths(store)
    assert [f["primary_entity"] for f in store.findings(status="open", rule_id="POST-IAM-007")] == [rid("web-deploy")]
    # Control: as recorded, one edge, open, and no POST-IAM-007.
    store, _ = oidc_model(tmp_path)
    assert [k for k in deploys(store) if k[1] == "web-deploy"] == [("web-frontend", "web-deploy")]
    assert store.findings(status="open", rule_id="POST-IAM-007") == []


def test_a_trust_that_cannot_be_read_keeps_the_edges_of_its_last_readable_trust_marked(tmp_path):
    store, pipe = oidc_model(tmp_path)
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "open"
    assert deploys(store)[("payments-api", "payments-release")]["gate"] == "closed"
    data = json.loads(OIDC.read_text())
    for name in ("web-deploy", "payments-release"):
        role_entry(data, name)["AssumeRolePolicyDocument"] = "%7Bnot json"
    later = tmp_path / "iam-later.json"
    later.write_text(json.dumps(data))
    pipe.snapshot(aws=(later, FX / "aws/s3-buckets.json", FX / "aws/s3-tags.json"), at=LATER)
    for repository, role, trigger in (("web-frontend", "web-deploy", "branch"),
                                      ("payments-api", "payments-release", "environment")):
        edge = deploys(store)[(repository, role)]
        note = (f"trust policy of arn:aws:iam::{ACCT}:role/{role} could not be read; this edge is the one its last"
                " readable trust gave")
        # What the trust admits now is not known: the gate is not evaluated, open or closed before.
        assert edge["gate"] == "not evaluated" and edge["reasons"] == [] and edge["closed_by"] == []
        assert [t["gate"] for t in edge["triggers"]] == ["not evaluated"] and edge["triggers"][0]["trigger"] == trigger
        assert note in edge["not_evaluated"]
        assert (repository, role, "example-finance-records") in paths(store)
        assert note in notes(store, repository, role)
        assert store.entity(rid(role))["attrs"]["github_trust_outside"] is None
    assert sorted(short(f["primary_entity"]) for f in store.findings(status="open", rule_id="POST-IAM-007")) == [
        "payments-release", "web-deploy"]
    # An edge kept to a repository the model no longer holds goes: web-frontend is public, so
    # a listing that leaves it out deletes it.
    gone, gpipe = oidc_model(tmp_path)
    gpipe.snapshot(aws=(later, FX / "aws/s3-buckets.json", FX / "aws/s3-tags.json"), at=LATER)
    gh = json.loads(GITHUB.read_text())
    gh["repositories"] = [e for e in gh["repositories"] if e["repository"]["name"] != "web-frontend"]
    left_out = tmp_path / "github-left-out.json"
    left_out.write_text(json.dumps(gh))
    gpipe.snapshot(github=left_out, at="2026-11-14T10:05:00Z")
    assert gone.entity(repo("web-frontend")) is None
    assert ("web-frontend", "web-deploy") not in deploys(gone)
    assert ("payments-api", "payments-release") in deploys(gone)
    # The same snapshot again keeps them as they are.
    pipe.snapshot(aws=(later, FX / "aws/s3-buckets.json", FX / "aws/s3-tags.json"), at="2026-11-14T10:05:00Z")
    assert deploys(store)[("web-frontend", "web-deploy")]["not_evaluated"] == [
        f"trust policy of arn:aws:iam::{ACCT}:role/web-deploy could not be read; this edge is the one its last"
        " readable trust gave"]
    # Control: the trust readable again gives the edges as read, with no note, and the
    # path of the environment that requires a reviewer resolves.
    pipe.snapshot(aws=(OIDC, FX / "aws/s3-buckets.json", FX / "aws/s3-tags.json"), at="2026-11-14T10:15:00Z")
    assert deploys(store)[("web-frontend", "web-deploy")]["gate"] == "open"
    assert deploys(store)[("web-frontend", "web-deploy")]["not_evaluated"] == []
    assert deploys(store)[("payments-api", "payments-release")]["gate"] == "closed"
    assert [p for p in paths(store) if p[1] == "payments-release"] == []
    assert store.findings(status="open", rule_id="POST-IAM-007") == []


def test_a_repository_with_no_list_of_unread_parts_counts_as_not_read():
    # A model written before slice 3b: its repositories hold no unread_parts, so the checks,
    # the environments and the subject form they hold may be kept values.
    from codeguardian.v2.oidc import edge, read_trust

    doc = {"Statement": [{"Effect": "Allow", "Principal": {"Federated": PROVIDER},
                          "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {SUB: [
                              f"{WEB}:ref:refs/heads/main", f"{WEB}:environment:production"]}}}]}
    trust = read_trust(doc)
    env = {"attrs": {"name": "production", "protection_rule_types": ["required_reviewers"],
                     "protected_branches_only": True, "custom_branch_policies": False}}
    attrs = {"name": f"{ORG}/web-frontend", "default_branch": "main", "default_branch_checks": "required",
             "oidc_subject_prefix": WEB, "oidc_immutable_subject": False}
    old = edge(trust, {"attrs": attrs}, [env])
    assert old["gate"] == "not evaluated"
    assert old["triggers"] == [{"trigger": "branch", "ref": "main", "gate": "not evaluated"},
                               {"trigger": "environment", "ref": "production", "gate": "not evaluated"}]
    assert any("the repository's subject form was not read" in n for n in old["not_evaluated"])
    # Control: the same repository with an empty list was read in full: closed both ways.
    new = edge(trust, {"attrs": {**attrs, "unread_parts": []}}, [env])
    assert new["gate"] == "closed" and new["not_evaluated"] == []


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
    # The same with a wildcard: REPO: in capitals names the default template's form.
    store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", "REPO:Example-Org/Web-*:ref:refs/heads/main", "StringLike"))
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


# The review of slice 6e: the leading repo: of the ID form, as a trust may write it.
REPO_SPELLINGS = {"capitals": "REPO:", "mixed-case": "Repo:"}


@pytest.mark.parametrize("case", sorted(REPO_SPELLINGS))
def test_subject_in_the_id_form_with_repo_in_another_letter_case_names_a_held_repository_not_one_outside(tmp_path, case):
    def read(value, op="StringEquals"):
        store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", value, op))
        found = [f["notes"] for f in store.findings(status="open", rule_id="POST-DEPLOY-001")
                 if f["primary_entity"] == rid("web-deploy")]
        return store.entity(rid("web-deploy"))["attrs"]["github_trust_outside"], found

    repo_ = REPO_SPELLINGS[case]
    # web-frontend uses the name form: no token of it matches this subject, and the model holds it. It was listed as
    # "example-org@9001/web-frontend@7002, a repository the GitHub model does not hold".
    assert read(f"{repo_}{ORG}@9001/web-frontend@7002:ref:refs/heads/main") == ([], [])
    # The same with a wildcard after the repository.
    assert read(f"{repo_}{ORG}@9001/web-frontend@7002:*", "StringLike") == ([], [])
    for spelling in (repo_, "repo:"):
        # Other IDs under a name the model holds in the ID form are outside it, in the words the lower-case repo: gets.
        value = f"{spelling}{ORG}@9001/payments-api@7999:ref:refs/heads/main"
        words = (f"{ORG}/payments-api with the owner ID 9001 and the repository ID 7999, a repository the GitHub model"
                 f" does not hold: the IDs differ from those of {PAY}, so the name may have been used again"
                 f" (StringEquals:{value})")
        assert read(value) == ([words], [[f"its trust admits GitHub Actions of {words}"]]), spelling
        # A wildcard inside the repository segment reads as it did: an owner the model holds, and one whose ID differs.
        assert read(f"{spelling}{ORG}@9001/web-*:ref:refs/heads/main", "StringLike") == ([], []), spelling
        value = f"{spelling}{ORG}@9999/*:ref:refs/heads/main"
        words = (f"repositories of {ORG}@9999, an account the GitHub model does not hold: the owner ID differs from that of"
                 f" {ORG} in the subject forms read, so the name may have been used again (StringLike:{value})")
        assert read(value, "StringLike") == ([words], [[f"its trust admits GitHub Actions of {words}"]]), spelling
        # Control: the same subject for a repository the model does not hold is listed, and POST-DEPLOY-001 opens.
        for tail, op in (("ref:refs/heads/main", "StringEquals"), ("*", "StringLike")):
            value = f"{spelling}{ORG}@9001/agent-infra@7555:{tail}"
            words = f"{ORG}@9001/agent-infra@7555, a repository the GitHub model does not hold ({op}:{value})"
            assert read(value, op) == ([words], [[f"its trust admits GitHub Actions of {words}"]]), (spelling, op)
    # Control: the lower-case repo: for web-frontend reads as it did.
    assert read(f"repo:{ORG}@9001/web-frontend@7002:ref:refs/heads/main") == ([], [])
    assert read(f"repo:{ORG}@9001/web-frontend@7002:*", "StringLike") == ([], [])


# The review of slice 8l: only the start of a subject is its repository segment.
@pytest.mark.parametrize("case", sorted(REPO_SPELLINGS))
def test_an_id_form_segment_later_in_a_subject_does_not_stand_for_the_repository_it_names(tmp_path, case):
    def read(value):
        store, _ = oidc_model(tmp_path, edit_iam=subject("web-deploy", value))
        found = [f["notes"] for f in store.findings(status="open", rule_id="POST-DEPLOY-001")
                 if f["primary_entity"] == rid("web-deploy")]
        return store.entity(rid("web-deploy"))["attrs"]["github_trust_outside"], found

    for spelling in (REPO_SPELLINGS[case], "repo:"):
        # agent-infra is not in the model. The environment's name holds web-frontend's segment in the ID form, which
        # the model holds in the name form: read as the subject's repository segment, it would hide agent-infra.
        value = f"{spelling}{ORG}/agent-infra:environment:repo:{ORG}@9001/web-frontend@7002:x"
        words = f"{ORG}/agent-infra, a repository the GitHub model does not hold (StringEquals:{value})"
        assert read(value) == ([words], [[f"its trust admits GitHub Actions of {words}"]]), spelling
        # Control: the same segment at the start names web-frontend, and nothing is listed.
        assert read(f"{spelling}{ORG}@9001/web-frontend@7002:environment:x") == ([], []), spelling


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
    # Since slice 6 an Entra ID application's federated credentials give the edge too.
    assert step_sources({"edge": "deploys_to", "dir": "in", "to": "repository"}) == (
        "aws.state", "github.state", "entra.state")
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
    pipe.clock.set("2026-11-14T11:00:00Z")  # a snapshot dated later than now is refused (slice 8b)
    pipe.snapshot(aws=(later, *aws[1:]), at="2026-11-14T11:00:00Z")
    assert ("web-frontend", "web-deploy") not in deploys(store)
    assert ("web-frontend", "web-deploy", "example-finance-records") in before
    assert ("web-frontend", "web-deploy", "example-finance-records") not in paths(store)
    resolved = [f for f in store.findings(status="resolved", rule_id="PATH-DEPLOY-001")]
    assert [short(f["path"][1]) for f in resolved] == ["web-deploy"]


def test_edges_of_the_oidc_model_join_their_declared_pair_and_rest_on_both_collectors(tmp_path):
    store, _ = oidc_model(tmp_path)
    pairs = {(store.entity(e["src"])["type"], store.entity(e["dst"])["type"]) for e in store.edges(etype="deploys_to")}
    assert pairs == {("repository", "iam_role")} and pairs < set(EDGE_MEANINGS["deploys_to"][1])
    assert {e["source"] for e in store.edges(etype="deploys_to")} == {"link"}
    assert edge_sources("deploys_to", sorted(pairs)) == ("aws.state", "github.state")
    assert len(deploys(store)) == 5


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


def test_loader_takes_a_test_of_the_wildcards_of_a_deploys_to_edge():
    # The edge's attrs that a rule may test are its gate and its wildcards (EDGE_ATTRS).
    def rule(cond):
        return {"id": "T-3", "version": 1, "kind": "path", "severity": "low", "title": "t", "frameworks": [],
                "start": "repository", "hops": [{"edge": "deploys_to", "dir": "out", "to": "iam_role",
                                                 "edge_where": [cond]}]}

    validate(rule({"attr": "wildcards", "op": "nonempty"}))
    # Control: an attr of the edge that is not declared is refused.
    with pytest.raises(RuleError, match="edge type deploys_to has no attr 'subjects'"):
        validate(rule({"attr": "subjects", "op": "nonempty"}))


# --- hostile text --------------------------------------------------------------------------------

def test_hostile_text_in_a_subject_or_a_repository_name_cannot_forge_a_line_or_change_a_finding(tmp_path, capsys):
    # web-frontend renamed to a name with an escape, CSI, HTML, a newline, a forged finding
    # line and a colon, and web-deploy's trust naming it.
    full = f"{ORG}/{HOSTILE}"
    iam = json.loads(OIDC.read_text())
    subject("web-deploy", f"repo:{full}:ref:refs/heads/main")(iam)
    gh = json.loads(GITHUB.read_text())
    web = entry(gh, "web-frontend")
    web["repository"]["full_name"] = full
    # GitHub's subject prefix names the repository too, so the form is read and the subject
    # is matched against the hostile prefix.
    web["oidc_subject"]["sub_claim_prefix"] = f"repo:{full}"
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
    # The hostile name's own form was read: its edge is open, as with the plain name.
    (web_edge,) = [e for e in store.edges(etype="deploys_to") if e["dst"] == rid("web-deploy")]
    assert web_edge["attrs"]["gate"] == "open" and web_edge["attrs"]["not_evaluated"] == []
    # The same decisions as with plain names: the same rules open on the same roles, and the
    # name the trust gives with its colon is the one the model holds.
    plain, _ = oidc_model(tmp_path)

    def rules(s):
        return sorted((f["rule_id"], short(f["path"][1]) if f["path"] else short(f["primary_entity"]))
                      for f in s.findings(status="open") if "DEPLOY" in f["rule_id"])

    assert rules(store) == rules(plain) == [("PATH-DEPLOY-001", "docs-preview"), ("PATH-DEPLOY-001", "web-deploy"),
                                            ("POST-DEPLOY-001", "infra-deploy")]


# --- a gate's text in findings ----------------------------------------------------------------------

# 100 characters, the most GitHub allows in a repository's name.
LONG = "payments-api-" + "x" * 87
# More than an export from GitHub holds.
HUGE = "payments-api-" + "x" * 2000


def _renamed(name, edit=None):
    """An edit of the GitHub export: optional other edits of payments-api, then payments-api
    renamed, with its prefix in the ID form."""
    def apply(data):
        if edit:
            edit(data)
        pay = entry(data, "payments-api")
        pay["repository"].update(full_name=f"{ORG}/{name}", name=name)
        pay["oidc_subject"]["sub_claim_prefix"] = f"repo:{ORG}@9001/{name}@7001"
    return apply


def _environment_canary(t, name):
    return oidc_model(t, edit_iam=subject("payments-release", f"repo:{ORG}@9001/{name}@7001:environment:canary"),
                      edit_github=_renamed(name))[0]


def _checks_unread(t, name):
    unread = lambda d: entry(d, "payments-api").update(branch_rules=error(), branch=error())  # noqa: E731
    return oidc_model(t, edit_iam=subject("payments-deploy", f"repo:{ORG}@9001/{name}@7001:ref:refs/heads/main"),
                      edit_github=_renamed(name, unread))[0]


def _left_out_of_listing(t, name):
    """payments-api renamed, then the GitHub export that leaves it out (slice 3d): its subject
    form is kept from the earlier read, so the edge notes that the form was not read."""
    store, pipe = oidc_model(t, edit_iam=subject("payments-deploy", f"repo:{ORG}@9001/{name}@7001:ref:refs/heads/main"),
                             edit_github=_renamed(name))
    pipe.snapshot(github=GITHUB.parent / "export-left-out.json", at=LATER)
    return store


def _no_sub_condition(t, name):
    """payments-deploy's trust with no condition on the sub claim, and payments-api, renamed,
    the only repository of the GitHub export."""
    def iam(data):
        st = statement(data, "payments-deploy")
        st["Condition"] = {o: {k: v for k, v in block.items() if k != SUB} for o, block in st["Condition"].items()}

    def only(data):
        data["repositories"] = [e for e in data["repositories"] if e["repository"]["full_name"] == f"{ORG}/payments-api"]

    return oidc_model(t, edit_iam=iam, edit_github=_renamed(name, only))[0]


def _other_case(t, name):
    return oidc_model(t, edit_iam=subject("payments-deploy", f"repo:Example-Org@9001/{name.upper()}@7001:pull_request"),
                      edit_github=_renamed(name))[0]


def _default_branch(t, branch):
    def edit(data):
        entry(data, "web-frontend")["repository"]["default_branch"] = branch
    return oidc_model(t, edit_iam=subject("web-deploy", f"{WEB}:ref:refs/heads/{branch}"), edit_github=edit)[0]


def _arn(t, path):
    """web-deploy with a path in its ARN, then its trust policy not readable."""
    def arn(data):
        role_entry(data, "web-deploy")["Arn"] = f"arn:aws:iam::{ACCT}:role/{path}web-deploy"

    store, pipe = oidc_model(t, edit_iam=arn)
    data = json.loads(OIDC.read_text())
    arn(data)
    role_entry(data, "web-deploy")["AssumeRolePolicyDocument"] = "%7Bnot json"
    later = t / "iam-later.json"
    later.write_text(json.dumps(data))
    pipe.snapshot(aws=(later, FX / "aws/s3-buckets.json", FX / "aws/s3-tags.json"), at=LATER)
    return store


def _named(role, form):
    def build(t, name):
        return oidc_model(t, edit_iam=subject(role, form.format(name)))[0]
    return build


def _effect(principal):
    """web-deploy with one more statement, for sts:TagSession, whose Effect is given."""
    def build(t, effect):
        def edit(data):
            role_entry(data, "web-deploy")["AssumeRolePolicyDocument"]["Statement"].append(
                {"Effect": effect, **principal, "Action": "sts:TagSession"})
        return oidc_model(t, edit_iam=edit)[0]
    return build


X = "x" * 2000
# case -> (build the model from a name, the long name, the same name as the fixture has it,
# the role of the path, the words its note must end with, what of the long name the note
# shows, or None when it shows it whole)
GATE_TEXT = {
    "absent-environment": (_environment_canary, LONG, "payments-api", "payments-release",
                           "a workflow that names an environment that does not exist creates it with no protection rules",
                           None),
    "checks-not-read": (_checks_unread, LONG, "payments-api", "payments-deploy",
                        "so whether a status check is required on it was not read", None),
    "other-letter-case": (_other_case, LONG, "payments-api", "payments-deploy",
                          "and whether GitHub's sub claim matches it was not evaluated", None),
    "name-of-2000-characters": (_environment_canary, HUGE, "payments-api", "payments-release",
                                "creates it with no protection rules", f"{ORG}/{HUGE}"[:300]),
    # The note on a subject form not read, which a repository the listing left out gives.
    "form-not-read-name-of-2000-characters": (_left_out_of_listing, HUGE, "payments-api", "payments-deploy",
                                              "with any IDs", f"{ORG}/{HUGE}"[:300]),
    "no-sub-condition-name-of-2000-characters": (_no_sub_condition, HUGE, "payments-api", "payments-deploy",
                                                 "included", f"{ORG}/{HUGE}"[:300]),
    "default-branch-of-2000-characters": (_default_branch, "main" + X, "main", "web-deploy",
                                          "and no ruleset or branch protection requires a status check on it",
                                          ("main" + X)[:200]),
    "environment-of-2000-characters": (_named("payments-release", PAY + ":environment:{}"), "canary" + X, "canary",
                                       "payments-release", "creates it with no protection rules", ("canary" + X)[:200]),
    "branch-of-2000-characters": (_named("payments-deploy", PAY + ":ref:refs/heads/{}"), "release" + X, "release",
                                  "payments-deploy", "the protection of a branch other than the default branch is not in"
                                  " the GitHub export", ("release" + X)[:200]),
    "tag-of-2000-characters": (_named("payments-deploy", PAY + ":ref:refs/tags/{}"), "v1.0" + X, "v1.0",
                               "payments-deploy", "who may push a tag is not in the GitHub export", ("v1.0" + X)[:200]),
    "effect-of-2000-characters": (_effect({"Principal": {"Federated": PROVIDER}}), "allow" + X, "allow", "web-deploy",
                                  "statement for the GitHub provider was not evaluated; nothing was subtracted",
                                  ("allow" + X)[:20]),
    "effect-for-every-principal-of-2000-characters": (
        _effect({"Principal": "*"}), "Denied" + X, "Denied", "web-deploy",
        "statement for every principal, the GitHub provider included, was not evaluated; nothing was subtracted",
        ("Denied" + X)[:20]),
    "arn-of-2000-characters": (_arn, "p/" * 1000, "", "web-deploy",
                               "could not be read; this edge is the one its last readable trust gave",
                               f"arn:aws:iam::{ACCT}:role/" + ("p/" * 1000)[:700 - len(f"arn:aws:iam::{ACCT}:role/")]),
}


def _note_line(store, role, words):
    (f,) = [f for f in store.findings(status="open", rule_id="PATH-DEPLOY-001") if short(f["path"][1]) == role]
    lines = [x for x in render.finding_lines(f) if x.startswith("  note: ") and render.safe(words) in x]
    assert len(lines) == 1, render.finding_lines(f)
    return lines[0]


@pytest.mark.parametrize("case", list(GATE_TEXT))
def test_a_long_name_cannot_push_the_reason_out_of_a_path_note(tmp_path, case):
    # findings showed the first 400 characters of a note, and a name GitHub allows was long
    # enough to cut the words that say why a gate is open or not evaluated.
    build, long, plain, role, words, shown = GATE_TEXT[case]
    line = _note_line(build(tmp_path, long), role, words)
    assert line.endswith(render.safe(words)), line
    if shown is None:
        assert render.safe(long) in line
    else:
        # A name longer than any GitHub gives is cut: the note shows its first part only.
        assert render.safe(shown) in line and len(line) < len(render.safe(long))
    # Control: with the fixture's own name, the same note ends with the same words.
    assert _note_line(build(tmp_path, plain), role, words).endswith(render.safe(words))

def test_a_workflow_of_a_repository_does_not_decide_the_gate_of_an_environment_of_its_name(tmp_path):
    # A repository contains its workflows and its environments. payments-api has a workflow
    # named ci and no environment of that name: a trust that names the environment ci is open.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-release", f"{PAY}:environment:ci"))
    edge = deploys(store)[("payments-api", "payments-release")]
    assert edge["gate"] == "open" and edge["triggers"] == [{"trigger": "environment", "ref": "ci", "gate": "open"}]
    assert any("the repository has no environment of that name" in r for r in edge["reasons"])
    # Control: the environment staging, which the repository has, is read for its protection.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-release", f"{PAY}:environment:staging"))
    assert deploys(store)[("payments-api", "payments-release")]["reasons"] == [
        f"the trust subject StringEquals:{PAY}:environment:staging admits the environment staging of {ORG}/payments-api,"
        " and it requires no reviewer and lets every branch deploy"]


# --- a repository the last listing left out (slice 3d) ---------------------------------------------

LEFT_OUT = GITHUB.parent / "export-left-out.json"
LEFT_OUT_FORM = (f"the repository's subject form was not read, so each trust subject was matched against both forms of"
                 f" {ORG}/payments-api, with any IDs")


def test_repository_the_listing_left_out_keeps_no_gate_closed(tmp_path):
    # The case of the design entry of 2026-12-04: the OIDC model, then the GitHub fixture without
    # the private payments-api. The model keeps its checks, environments and subject form, but the
    # last snapshot read none of them.
    store, pipe = oidc_model(tmp_path)
    pipe.snapshot(github=LEFT_OUT, at=LATER)
    edges = deploys(store)
    assert edges[("payments-api", "payments-deploy")]["triggers"] == [
        {"trigger": "branch", "ref": "main", "gate": "not evaluated"}]
    assert edges[("payments-api", "payments-deploy")]["not_evaluated"] == [
        LEFT_OUT_FORM, f"the trust subject StringEquals:{PAY}:ref:refs/heads/main admits main, the default branch of"
        f" {ORG}/payments-api, and its ruleset rules or branch protection could not be read in the last snapshot, so"
        " whether a status check is required on it was not read"]
    assert edges[("payments-api", "payments-release")]["triggers"] == [
        {"trigger": "environment", "ref": "production", "gate": "not evaluated"}]
    assert edges[("payments-api", "payments-release")]["not_evaluated"] == [
        LEFT_OUT_FORM, f"the trust subject StringEquals:{PAY}:environment:production admits the environment production"
        f" of {ORG}/payments-api, and the environments of the repository could not be read in the last snapshot"]
    assert all(edges[("payments-api", r)]["closed_by"] == [] for r in ("payments-deploy", "payments-release"))
    # Missing knowledge does not read as safe: both paths open, each with its gate's note.
    assert [p for p in paths(store) if p[0] == "payments-api"] == [
        ("payments-api", "payments-deploy", "example-finance-records"),
        ("payments-api", "payments-release", "example-finance-records")]
    assert edges[("payments-api", "payments-release")]["not_evaluated"][1] in notes(store, "payments-api",
                                                                                    "payments-release")
    # The kept form is not current, so the name-form subject of org-assets may admit it too.
    assert edges[("payments-api", "org-assets")]["gate"] == "not evaluated"
    assert edges[("payments-api", "org-assets")]["not_evaluated"][0] == LEFT_OUT_FORM
    # Control: with payments-api listed, both stay closed, no path opens, and org-assets admits it not.
    store, pipe = oidc_model(tmp_path)
    pipe.snapshot(github=GITHUB, at=LATER)
    edges = deploys(store)
    assert [edges[("payments-api", r)]["gate"] for r in ("payments-deploy", "payments-release")] == ["closed"] * 2
    assert [p for p in paths(store) if p[0] == "payments-api"] == [] and ("payments-api", "org-assets") not in edges


# --- slice 6h: a line a path finding takes from an IAM role names the role -------------------------

BOUNDARY_LINE = "permissions boundary not evaluated"
H_ARNS = {
    "plain": ("web-deploy", f"arn:aws:iam::{ACCT}:role/web-deploy"),
    # As long as IAM's quotas let a role's ARN be: a path of 512 characters and a name of 64. Read on
    # 2026-12-11 in the IAM User Guide, "IAM and AWS STS quotas".
    "longest-arn": ("r" * 64, f"arn:aws:iam::{ACCT}:role/" + "p" * 510 + "/" + "r" * 64),
    # A path IAM accepts may hold " and \ (CreateRole's Path pattern, ! to ~, read on 2026-12-11).
    # JSON writes each as two characters, so this ARN of 552 characters is 1062 as JSON, and it is cut.
    "escaped-path": ("web-deploy", f"arn:aws:iam::{ACCT}:role/" + '"\\' * 255 + "/web-deploy"),
    # Text no export of IAM holds: the export's text is the environment's all the same.
    "hostile-arn": (HOSTILE, f"arn:aws:iam::{ACCT}:role/{HOSTILE}" + "é" * 5000),
}


def _boundary_role(name, arn):
    """web-deploy, under this name and ARN, with a permissions boundary, which the resolver does not
    evaluate: the role's not_evaluated holds one line."""
    def edit(data):
        role_entry(data, "web-deploy").update(RoleName=name, Arn=arn, PermissionsBoundary={
            "PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": f"arn:aws:iam::{ACCT}:policy/boundary"})
    return edit


@pytest.mark.parametrize("case", list(H_ARNS))
def test_a_line_a_path_finding_takes_from_an_iam_role_names_the_role_and_its_arn(tmp_path, case):
    name, arn = H_ARNS[case]
    store, _ = oidc_model(tmp_path, edit_iam=_boundary_role(name, arn))
    role = f"aws:iam_role:{arn}"
    assert store.entity(role)["attrs"]["not_evaluated"] == [BOUNDARY_LINE]
    (f,) = [f for f in store.findings(status="open", rule_id="PATH-DEPLOY-001") if f["path"][1] == role]
    (line,) = [n for n in f["notes"] if n.endswith("): " + BOUNDARY_LINE)]
    shown_name, rest = line.split(" (", 1)
    shown_arn = rest[:-len("): " + BOUNDARY_LINE)]
    if case == "hostile-arn":
        # The name and the ARN are each one escaped value, cut, so the role's line keeps its words.
        assert shown_name == json.dumps(HOSTILE)
        assert arn.startswith(json.loads(f'"{shown_arn}"')) and 700 <= len(shown_arn) <= 718
        assert all(c.isprintable() for c in line)
    elif case == "escaped-path":
        # The ARN is cut by its length as JSON: its start shows, escaped, and its end, the role's name, does not.
        # The role's line still ends the note, after its name in quotes.
        assert shown_name == json.dumps(name) and len(arn) <= 613 < len(json.dumps(arn))
        assert arn.startswith(json.loads(f'"{shown_arn}"')) and 700 <= len(shown_arn) <= 718
        assert not shown_arn.endswith("web-deploy") and shown_arn.startswith(f"arn:aws:iam::{ACCT}:role/\\\"\\\\")
    else:
        assert line == f"{json.dumps(name)} ({arn}): {BOUNDARY_LINE}"
    out = render.findings(store, NOW)
    out = out if isinstance(out, str) else "\n".join(out)
    lines = out.splitlines()
    assert "\x1b" not in out and "\x9b" not in out and "<b>" not in out
    assert not any(n.startswith("- [resolved]") for n in lines)
    assert sum(n.startswith("- [open]") for n in lines) == len(store.findings())
    # The has_permission edge carries the resolver's line as its own, and an edge's lines take no name.
    # Every other note is the path's notes without the boundary.
    plain, _ = oidc_model(tmp_path, edit_iam=lambda data: role_entry(data, "web-deploy").update(RoleName=name, Arn=arn))
    (g,) = [g for g in plain.findings(status="open", rule_id="PATH-DEPLOY-001") if g["path"][1] == role]
    assert f["notes"] == sorted({*g["notes"], line, BOUNDARY_LINE})
    # Control: no posture finding names the role before its line.
    (p,) = [p for p in store.findings(status="open", rule_id="POST-IAM-003") if p["primary_entity"] == role]
    assert BOUNDARY_LINE in p["notes"] and not any(n.endswith("): " + BOUNDARY_LINE) for n in p["notes"])
