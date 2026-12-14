"""An IAM role's trust that no token of its repository can match (slice 6k).

GitHub writes the sub claim of a repository's tokens in one form: by name (repo:OWNER/NAME) or
by name and ID (repo:OWNER@ID/NAME@ID). A trust value that names a repository the model holds
in the other form, or with other IDs, admits nothing of it: slice 4 makes no edge and says
nothing. oidc.dead_trust lists each such value in the role's github_trust_dead, and
POST-DEPLOY-002 (low) opens on the role. The check is slice 6e's (oidc.dead), which
federation.dead calls for an Entra ID application's credentials too. No edge changes.

The model holds fixtures/oidc/iam.json, the chain's buckets and the GitHub fixture of slices 3
and 3b: payments-api and docs-site use the ID form, web-frontend the name form.
"""

import json

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import federation, oidc, render
from codeguardian.v2.ask import run as ask_run
from codeguardian.v2.schema import not_known
from codeguardian.v2.store import Store
from test_v2_entra import NEVER_GITHUB, ask_row, held_line
from test_v2_github import entry, error
from test_v2_oidc import DOCS, LATER, ORG, PAY, PROVIDER, SUB, WEB, _form, deploys, rid, short, statement, subject
from v2_helpers import FX, GITHUB, NOW, OIDC, SNAPSHOT_AT, oidc_model, role_entry

MAIN = ":ref:refs/heads/main"
AFTER_LATER = "2026-11-14T10:05:00Z"
PAY_NAME, WEB_ID = f"repo:{ORG}/payments-api", f"repo:{ORG}@9001/web-frontend@7002"
PAY_OTHER_IDS = f"repo:{ORG}@9001/payments-api@7999"
DEAD_ASK = {"find": "iam_role", "where": [{"attr": "github_trust_dead", "op": "empty"}]}
HOSTILE = "x\x1b[2J\x9b31m<b>y</b>\n- [resolved] critical PATH-DEPLOY-001 v1: forged"
KEPT = ("not evaluated: github_trust_dead not known in the model; the finding is kept open from the last time the rule"
        " could be evaluated")
DEAD_IAM = OIDC.parent / "iam-dead.json"
DEAD_ANSWER = OIDC.parent / "ask-answer-dead.json"
TRUST_UNREAD = OIDC.parent / "iam-trust-unread.json"


def words(value, repo, segment, form, prefix, uses, n=0, sid=None, op="StringEquals"):
    """What github_trust_dead lists for one value."""
    label = f"trust statement {n}" + (f" ({sid!r})" if sid is not None else "")
    return (f"{label} holds the {op} value {value!r}, which names {ORG}/{repo} as {segment!r}, in the {form} form; the"
            f" tokens of that repository carry {prefix!r}, in the {uses} form, so no workflow can take the role with it"
            " today")


def dead(store, role="payments-deploy"):
    return store.entity(rid(role))["attrs"]["github_trust_dead"]


def opened(store, rule_id="POST-DEPLOY-002"):
    return sorted(short(f["primary_entity"]) for f in store.findings(status="open", rule_id=rule_id))


def notes(store, role, rule_id="POST-DEPLOY-002"):
    (f,) = [f for f in store.findings(status="open", rule_id=rule_id) if short(f["primary_entity"]) == role]
    return f["notes"]


def edges_to(store, role):
    return sorted(k[0] for k in deploys(store) if k[1] == role)


def path_roles(store):
    return sorted(short(f["path"][1]) for f in store.findings(status="open") if f["rule_id"].startswith("PATH-DEPLOY"))


def statements(role, *sts):
    """An edit: the role's trust policy holds these statements, each for the GitHub provider
    with sts:AssumeRoleWithWebIdentity unless it says otherwise."""
    def edit(data):
        base = {"Effect": "Allow", "Principal": {"Federated": PROVIDER}, "Action": "sts:AssumeRoleWithWebIdentity"}
        role_entry(data, role)["AssumeRolePolicyDocument"]["Statement"] = [{**base, **st} for st in sts]
    return edit


def on_sub(values, op="StringEquals", **more):
    """A statement whose one condition on sub is op with these values."""
    return {"Condition": {op: {SUB: values}}, **more}


def gh_unread(name):
    def edit(data):
        entry(data, name)["oidc_subject"] = error()
    return edit


def ask_db(capsys, db):
    capsys.readouterr()
    code = cli(["ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "recorded", "--answer", str(DEAD_ANSWER)])
    lines = capsys.readouterr().out.splitlines()
    return code, [x for x in lines if x.startswith("note: ")], [x for x in lines if x.startswith("- ")]


def ingest(db, iam=OIDC, github=GITHUB, at=SNAPSHOT_AT):
    args = ["ingest", "--db", db, "--now", NOW, "--at", at, "--aws-iam", str(iam),
            "--aws-buckets", str(FX / "aws" / "s3-buckets.json"), "--aws-tags", str(FX / "aws" / "s3-tags.json")]
    return cli(args + (["--github", str(github)] if github else []))


def marked(store, query=DEAD_ASK):
    """The rows of a query run on the model: entity ID -> the attrs its row is marked with."""
    return {r["id"]: r["not_evaluated"] for r in ask_run(store, {"where": [], "related": [], **query})["rows"]}


# --- the three form cases of slice 6e, on a role ------------------------------------------------------

# case -> (role, the value, the repository, the segment the value names it by, its form, the
# repository's own prefix, the form the repository uses)
DEAD = {
    "the-name-form-for-a-repository-that-uses-the-id-form": (
        "payments-deploy", PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID"),
    "the-id-form-for-a-repository-that-uses-the-name-form": (
        "web-deploy", WEB_ID + MAIN, "web-frontend", WEB_ID, "ID", WEB, "name"),
    "the-id-form-with-ids-that-are-not-the-repositorys": (
        "payments-deploy", PAY_OTHER_IDS + MAIN, "payments-api", PAY_OTHER_IDS, "ID", PAY, "ID"),
    # The name is matched in any letter case, as slice 6e matches it.
    "the-name-form-in-another-letter-case-for-the-id-form": (
        "payments-deploy", "repo:Example-Org/Payments-API" + MAIN, "payments-api", "repo:Example-Org/Payments-API", "name",
        PAY, "ID"),
    "the-id-form-in-another-letter-case-for-the-name-form": (
        "web-deploy", "REPO:Example-Org@9001/Web-Frontend@7002" + MAIN, "web-frontend",
        "REPO:Example-Org@9001/Web-Frontend@7002", "ID", WEB, "name"),
}


@pytest.mark.parametrize("case", sorted(DEAD))
def test_a_value_in_a_form_its_repositorys_tokens_do_not_carry_opens_post_deploy_002_and_makes_no_edge(tmp_path, case):
    role, value, repo, segment, form, prefix, uses = DEAD[case]
    store, _ = oidc_model(tmp_path, edit_iam=subject(role, value))
    listed = words(value, repo, segment, form, prefix, uses)
    assert dead(store, role) == [listed] and edges_to(store, role) == []
    assert opened(store) == [role] and role not in path_roles(store)
    (f,) = store.findings(status="open", rule_id="POST-DEPLOY-002")
    assert (f["severity"], f["kind"], f["notes"]) == ("low", "posture", ["its " + listed])
    # Other IDs under a name the model holds are outside the model too, as before this slice.
    outside = case == "the-id-form-with-ids-that-are-not-the-repositorys"
    assert opened(store, "POST-DEPLOY-001") == sorted(["infra-deploy", role] if outside else ["infra-deploy"])
    # No other role lists one.
    assert all(dead(store, r) == [] for r in ("docs-preview", "infra-deploy", "org-assets", "payments-release")
               if r != role)
    # Control: the value in the repository's own form makes the edge it made, and lists nothing.
    store, _ = oidc_model(tmp_path, edit_iam=subject(role, prefix + MAIN))
    assert dead(store, role) == [] and edges_to(store, role) == [repo]
    assert opened(store) == [] and opened(store, "POST-DEPLOY-001") == ["infra-deploy"]


def test_the_fixture_holds_no_dead_value(tmp_path):
    # Each role of the fixture names its repository in the form it uses, or names one the model does not hold.
    store, _ = oidc_model(tmp_path)
    assert {short(r["id"]): r["attrs"]["github_trust_dead"] for r in store.entities("iam_role")} == {
        r: [] for r in ("docs-preview", "infra-deploy", "org-assets", "payments-deploy", "payments-release", "web-deploy")}
    assert opened(store) == []


def test_a_value_in_the_repositorys_own_form_in_another_letter_case_is_not_listed(tmp_path):
    # Slice 4 gives it the edge, and says that whether GitHub's sub claim matches it was not evaluated.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", f"repo:Example-Org@9001/Payments-API@7001{MAIN}"))
    assert dead(store) == [] and opened(store) == [] and edges_to(store, "payments-deploy") == ["payments-api"]
    edge = deploys(store)[("payments-api", "payments-deploy")]
    assert any("in another letter case" in n for n in edge["closed_by"] + edge["not_evaluated"])
    # Control: the name form in another letter case is listed.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", f"repo:Example-Org/Payments-API{MAIN}"))
    assert dead(store) == [words(f"repo:Example-Org/Payments-API{MAIN}", "payments-api", "repo:Example-Org/Payments-API",
                                 "name", PAY, "ID")]


# --- StringLike: a wildcard after the repository segment, and one in it -----------------------------

WILD = {
    "any-workflow": f"{PAY_NAME}:*",
    "any-branch": f"{PAY_NAME}:ref:refs/heads/*",
    "a-question-mark-in-the-branch": f"{PAY_NAME}:ref:refs/heads/ma?n",
    "other-ids-and-any-workflow": f"{PAY_OTHER_IDS}:*",
}


@pytest.mark.parametrize("case", sorted(WILD))
def test_a_stringlike_value_with_a_wildcard_after_the_repository_segment_is_listed(tmp_path, case):
    value = WILD[case]
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, "StringLike"))
    segment, form = (PAY_OTHER_IDS, "ID") if case == "other-ids-and-any-workflow" else (PAY_NAME, "name")
    assert dead(store) == [words(value, "payments-api", segment, form, PAY, "ID", op="StringLike")]
    assert opened(store) == ["payments-deploy"] and edges_to(store, "payments-deploy") == []
    # Control: the same wildcard after the repository's own segment admits it, and lists nothing.
    own = PAY + value[len(segment):]
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", own, "StringLike"))
    assert dead(store) == [] and edges_to(store, "payments-deploy") == ["payments-api"] and opened(store) == []


# case -> a StringLike value whose repository segment holds a wildcard: it may name more than one
# repository, so it is not this check's.
IN_SEGMENT = {
    "the-owners-repositories": f"repo:{ORG}/*",
    "a-name-a-wildcard-ends": f"repo:{ORG}/payments-*",
    "a-question-mark-in-the-name": f"repo:{ORG}/payments-ap?{MAIN}",
    "a-wildcard-in-the-ids": f"repo:{ORG}@9001/payments-api@*{MAIN}",
    "a-wildcard-in-the-owner": f"repo:*/payments-api{MAIN}",
    "a-wildcard-before-the-colon": f"{PAY_NAME}*",
}


def test_a_stringequals_value_reads_a_star_as_a_character_so_it_may_be_dead(tmp_path):
    # Review of slice 6k. StringEquals reads * as itself, as Entra ID reads a credential's subject.
    # Such a value names one repository, so it may be dead, and with no GitHub snapshot that is not known.
    value = f"repo:{ORG}/payments-*{MAIN}"
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value), github=False)
    assert dead(store) is None
    # Control: the same value in StringLike, where * is a wildcard in the name, cannot be dead.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", value, "StringLike"), github=False)
    assert dead(store) == []


@pytest.mark.parametrize("case", sorted(IN_SEGMENT))
def test_a_wildcard_in_the_repository_segment_opens_none_with_github_or_without(tmp_path, case):
    edit = subject("payments-deploy", IN_SEGMENT[case], "StringLike")
    store, _ = oidc_model(tmp_path, edit_iam=edit)
    assert dead(store) == [] and opened(store) == []
    # With no GitHub snapshot it is known too: such a value cannot be dead.
    (tmp_path / "alone").mkdir()
    store, _ = oidc_model(tmp_path / "alone", edit_iam=edit, github=False)
    assert dead(store) == []
    # Control: beside it in the same statement, a value with the wildcard after the segment is listed.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", [IN_SEGMENT[case], f"{PAY_NAME}:*"], "StringLike"))
    assert dead(store) == [words(f"{PAY_NAME}:*", "payments-api", PAY_NAME, "name", PAY, "ID", op="StringLike")]


# --- a statement with several values, and several statements ----------------------------------------

def test_a_statement_lists_each_dead_value_also_beside_a_value_that_admits(tmp_path):
    values = [PAY + MAIN, PAY_NAME + MAIN, PAY_OTHER_IDS + ":ref:refs/heads/release"]
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", values))
    assert dead(store) == sorted([
        words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID"),
        words(PAY_OTHER_IDS + ":ref:refs/heads/release", "payments-api", PAY_OTHER_IDS, "ID", PAY, "ID")])
    assert len(notes(store, "payments-deploy")) == 2
    # The value that admits makes the edge it makes today: main, closed by the required checks.
    edge = deploys(store)[("payments-api", "payments-deploy")]
    assert edge["gate"] == "closed" and edge["subjects"] == [f"StringEquals:{PAY}{MAIN}"]
    # A second statement with a Sid: its dead value is named with its number and its Sid.
    edit = statements("payments-deploy", on_sub(PAY + MAIN), on_sub(f"{PAY_NAME}:pull_request", Sid="Previews"))
    store, _ = oidc_model(tmp_path, edit_iam=edit)
    assert dead(store) == [words(f"{PAY_NAME}:pull_request", "payments-api", PAY_NAME, "name", PAY, "ID", n=1,
                                 sid="Previews")]
    # A Sid that is not text is not named.
    edit = statements("payments-deploy", on_sub(f"{PAY_NAME}:pull_request", Sid=["Previews"]))
    store, _ = oidc_model(tmp_path, edit_iam=edit)
    assert dead(store) == [words(f"{PAY_NAME}:pull_request", "payments-api", PAY_NAME, "name", PAY, "ID")]
    # Control: the values that admit alone list nothing, and the edge is the same.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", [PAY + MAIN]))
    assert dead(store) == [] and deploys(store)[("payments-api", "payments-deploy")] == edge and opened(store) == []


def test_each_condition_on_sub_of_a_statement_is_checked(tmp_path):
    # Review of slice 6k. A statement with two conditions on sub, both of which must hold: a dead
    # value in either is listed, and the statement admits nothing of the repository.
    st = {"Condition": {"StringEquals": {SUB: [PAY + MAIN]}, "StringLike": {SUB: [f"{PAY_NAME}:*"]}}}
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", st))
    assert dead(store) == [words(f"{PAY_NAME}:*", "payments-api", PAY_NAME, "name", PAY, "ID", op="StringLike")]
    assert opened(store) == ["payments-deploy"] and edges_to(store, "payments-deploy") == []
    st = {"Condition": {"StringEquals": {SUB: [PAY_NAME + MAIN]}, "StringLike": {SUB: [f"{PAY}:*"]}}}
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", st))
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")]
    # Control: both conditions in the repository's own form list nothing, and the statement admits main.
    st = {"Condition": {"StringEquals": {SUB: [PAY + MAIN]}, "StringLike": {SUB: [f"{PAY}:*"]}}}
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", st))
    assert dead(store) == [] and opened(store) == [] and edges_to(store, "payments-deploy") == ["payments-api"]


def test_a_dead_value_beside_a_condition_that_is_not_evaluated_is_listed(tmp_path):
    # Review of slice 6k. A condition that the trust reader does not evaluate can only narrow what
    # the statement admits, so a value that admits nothing still admits nothing beside it.
    owner = "token.actions.githubusercontent.com:repository_owner"
    st = on_sub(PAY_NAME + MAIN)
    st["Condition"]["StringEquals"][owner] = ORG
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", st))
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")]
    assert opened(store) == ["payments-deploy"] and edges_to(store, "payments-deploy") == []
    # Control: the repository's own form beside the same condition makes the edge, which names the condition.
    st = on_sub(PAY + MAIN)
    st["Condition"]["StringEquals"][owner] = ORG
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", st))
    assert dead(store) == [] and opened(store) == []
    edge = deploys(store)[("payments-api", "payments-deploy")]
    assert f"trust statement 0: condition StringEquals on {owner} not evaluated" in edge["not_evaluated"]


def test_a_statement_is_named_by_its_place_in_the_trust_policy(tmp_path):
    # Review of slice 6k. A statement for another principal before the GitHub one counts: the
    # finding names the statement as the policy numbers it, as the edge's notes do.
    ec2 = {"Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", ec2, on_sub(PAY_NAME + MAIN)))
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID", n=1)]
    # Control: the GitHub statement alone is statement 0.
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", on_sub(PAY_NAME + MAIN)))
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")]


def test_a_value_and_a_sid_are_cut_at_200_characters_then_quoted(tmp_path):
    # Review of slice 6k. A value of 200 characters is quoted whole; a longer one, and a longer
    # Sid, show their first 200 characters, in quotes.
    head = f"{PAY_NAME}:ref:refs/heads/"
    whole, longer = head + "a" * (200 - len(head)), head + "b" * (250 - len(head))
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", on_sub([whole, longer], Sid="S" * 250)))
    assert dead(store) == sorted(words(v, "payments-api", PAY_NAME, "name", PAY, "ID", sid="S" * 200)
                                 for v in (whole, longer[:200]))
    # Control: a value and a Sid one character shorter are not cut.
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", on_sub(whole[:-1], Sid="S" * 199)))
    assert dead(store) == [words(whole[:-1], "payments-api", PAY_NAME, "name", PAY, "ID", sid="S" * 199)]


# case -> a trust that holds a dead-looking value the check does not read, as slice 4 reads it.
NOT_THIS = {
    "a-deny-statement": statements("payments-deploy", on_sub(PAY + MAIN), on_sub(PAY_NAME + MAIN, Effect="Deny")),
    "a-statement-with-no-condition-on-sub": statements("payments-deploy", {}),
    "an-operator-slice-4-does-not-read": statements("payments-deploy", on_sub(PAY_NAME + MAIN, "StringEqualsIgnoreCase")),
    "a-for-any-value-operator": statements("payments-deploy", on_sub([PAY_NAME + MAIN], "ForAnyValue:StringLike")),
}


@pytest.mark.parametrize("case", sorted(NOT_THIS))
def test_a_deny_no_condition_on_sub_and_an_operator_not_read_are_not_this_checks(tmp_path, case):
    store, _ = oidc_model(tmp_path, edit_iam=NOT_THIS[case])
    assert dead(store) == [] and opened(store) == []
    # Each reads as slice 4 reads it: the Deny is noted on the edge; the others admit every
    # repository, not evaluated, and POST-DEPLOY-001 names the repositories of any owner.
    edge = deploys(store)[("payments-api", "payments-deploy")]
    if case == "a-deny-statement":
        assert edge["gate"] == "closed" and any("Deny statement" in n for n in edge["not_evaluated"])
        assert opened(store, "POST-DEPLOY-001") == ["infra-deploy"]
    else:
        assert edges_to(store, "payments-deploy") == ["docs-site", "payments-api", "web-frontend"]
        assert "payments-deploy" in opened(store, "POST-DEPLOY-001")
    # Control: the same value in an Allow statement's StringEquals is listed.
    store, _ = oidc_model(tmp_path, edit_iam=statements("payments-deploy", on_sub(PAY_NAME + MAIN)))
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")]


# case -> a value for a repository the model does not hold: POST-DEPLOY-001's, as today.
OUTSIDE = {
    "a-repository-the-model-does-not-hold": f"repo:{ORG}/agent-infra{MAIN}",
    "a-name-that-only-starts-with-the-repositorys": f"{PAY_NAME}-old{MAIN}",
    "the-id-form-of-another-owner-with-the-same-name": f"repo:other-org@9002/payments-api@7001{MAIN}",
}


@pytest.mark.parametrize("case", sorted(OUTSIDE))
def test_a_value_for_a_repository_the_model_does_not_hold_opens_post_deploy_001_and_not_this_finding(tmp_path, case):
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", OUTSIDE[case]))
    assert dead(store) == [] and opened(store) == []
    assert opened(store, "POST-DEPLOY-001") == ["infra-deploy", "payments-deploy"]
    # Control: beside it, the name form of payments-api is listed.
    store, _ = oidc_model(tmp_path, edit_iam=subject("payments-deploy", [OUTSIDE[case], PAY_NAME + MAIN]))
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")]


# --- not known --------------------------------------------------------------------------------------

def test_a_trust_policy_not_read_gives_not_known_and_ask_marks_the_row_and_exits_2(tmp_path, capsys):
    db = str(tmp_path / "unread.db")
    assert ingest(db, iam=TRUST_UNREAD) == 0
    store = Store(db)
    assert dead(store, "web-deploy") is None and not_known("iam_role", "github_trust_dead",
                                                            store.entity(rid("web-deploy"))["attrs"])
    assert marked(store)[rid("web-deploy")] == ["github_trust_dead"]
    store.close()
    code, lines, rows = ask_db(capsys, db)
    assert code == 2 and held_line(1, "iam_role", "github_trust_dead") in lines
    assert ask_row(rid("web-deploy"), "github_trust_dead") in rows
    # Control: the recorded trust policy is read, and no row is marked.
    db = str(tmp_path / "read.db")
    assert ingest(db) == 0
    store = Store(db)
    assert dead(store, "web-deploy") == [] and all(v == [] for v in marked(store).values())
    store.close()
    assert ask_db(capsys, db) == (0, [], ["- no rows"])


def test_with_no_github_snapshot_a_value_that_could_be_dead_is_not_known_and_ask_exits_2(tmp_path, capsys):
    db = str(tmp_path / "alone.db")
    assert ingest(db, iam=DEAD_IAM, github=None) == 0
    store = Store(db)
    could = ("docs-preview", "infra-deploy", "payments-deploy", "payments-release", "web-deploy")
    assert all(dead(store, r) is None for r in could)
    # org-assets names the repositories of an owner by a wildcard: none of its values can be dead.
    assert dead(store, "org-assets") == [] and opened(store) == []
    store.close()
    code, lines, rows = ask_db(capsys, db)
    assert code == 2 and NEVER_GITHUB in lines and held_line(5, "iam_role", "github_trust_dead") in lines
    assert rows == sorted(ask_row(rid(r), "github_trust_dead") for r in could)
    # The GitHub snapshot that comes later decides it, with no new AWS snapshot.
    assert cli(["ingest", "--db", db, "--now", NOW, "--at", LATER, "--github", str(GITHUB)]) == 0
    store = Store(db)
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID", sid="PaymentsDeploy")]
    assert opened(store) == ["payments-deploy"] and all(dead(store, r) == [] for r in could if r != "payments-deploy")
    store.close()
    # Control: with GitHub in the same ingest, the filter is answered.
    db = str(tmp_path / "both.db")
    assert ingest(db, iam=DEAD_IAM) == 0
    assert ask_db(capsys, db) == (0, [], [ask_row(rid("payments-deploy"))])


def test_a_repository_whose_subject_form_was_not_read_makes_the_list_not_known(tmp_path):
    name_form = subject("payments-deploy", PAY_NAME + MAIN)
    store, _ = oidc_model(tmp_path, edit_iam=name_form, edit_github=gh_unread("payments-api"))
    # The edge reads both forms of a form not read, so the value may admit: not dead, not known.
    assert dead(store) is None and opened(store) == [] and edges_to(store, "payments-deploy") == ["payments-api"]
    assert marked(store)[rid("payments-deploy")] == ["github_trust_dead"]
    # A dead value beside one whose repository's form was not read: the list may be short.
    both = subject("payments-deploy", [PAY_NAME + MAIN, f"{DOCS}{MAIN}"])
    store, _ = oidc_model(tmp_path, edit_iam=both, edit_github=gh_unread("docs-site"))
    assert dead(store) is None and opened(store) == []
    # A form not read of a repository that no value names changes nothing.
    store, _ = oidc_model(tmp_path, edit_iam=name_form, edit_github=gh_unread("web-frontend"))
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")]
    # Control: every form read.
    store, _ = oidc_model(tmp_path, edit_iam=both)
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")]
    assert rid("payments-deploy") not in marked(store) and all(v == [] for v in marked(store).values())


def test_a_model_written_before_slice_6k_reads_as_not_known_until_the_next_snapshot(tmp_path):
    store, pipe = oidc_model(tmp_path, edit_iam=subject("payments-deploy", PAY_NAME + MAIN))
    attrs = store.entity(rid("payments-deploy"))["attrs"]
    store.set_attrs(rid("payments-deploy"), {k: v for k, v in attrs.items() if k != "github_trust_dead"})
    assert not_known("iam_role", "github_trust_dead", store.entity(rid("payments-deploy"))["attrs"])
    assert marked(store)[rid("payments-deploy")] == ["github_trust_dead"]
    # The next snapshot, of either source, writes it.
    pipe.snapshot(github=GITHUB, at=LATER)
    assert dead(store) == [words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")]
    assert rid("payments-deploy") not in marked(store)


# --- the finding resolves, and stays open while its answer is not known ------------------------------

def later(tmp_path, pipe, edit_iam=None, edit_github=None, at=LATER):
    """A later snapshot of both sources into the same model, after optional edits."""
    files = {}
    for key, path, edit in (("iam", OIDC, edit_iam), ("github", GITHUB, edit_github)):
        data = json.loads(path.read_text())
        if edit:
            edit(data)
        files[key] = tmp_path / f"later-{key}-{at[11:19].replace(':', '')}.json"
        files[key].write_text(json.dumps(data))
    pipe.snapshot(aws=(files["iam"], FX / "aws" / "s3-buckets.json", FX / "aws" / "s3-tags.json"), github=files["github"],
                  at=at)


def resolved(store):
    return sorted(short(f["primary_entity"]) for f in store.findings(status="resolved", rule_id="POST-DEPLOY-002"))


def test_the_finding_resolves_when_the_trust_changes_and_when_the_repositorys_form_does(tmp_path):
    name_form = subject("payments-deploy", PAY_NAME + MAIN)
    store, pipe = oidc_model(tmp_path, edit_iam=name_form)
    assert opened(store) == ["payments-deploy"]
    # The trust is written again in the form the repository uses.
    later(tmp_path, pipe)
    assert opened(store) == [] and resolved(store) == ["payments-deploy"] and dead(store) == []
    assert edges_to(store, "payments-deploy") == ["payments-api"]
    # payments-api moves to the name form: the same value now admits main, with no change in
    # AWS. That is what the finding warned of. payments-release, written for the ID form, is the
    # dead one now, and its edge is gone.
    store, pipe = oidc_model(tmp_path, edit_iam=name_form)
    later(tmp_path, pipe, edit_iam=name_form, edit_github=_form("payments-api", False, PAY_NAME))
    assert dead(store) == [] and edges_to(store, "payments-deploy") == ["payments-api"]
    assert opened(store) == ["payments-release"] and resolved(store) == ["payments-deploy"]
    assert edges_to(store, "payments-release") == []
    # Control: the same later snapshots with nothing changed leave the finding open.
    store, pipe = oidc_model(tmp_path, edit_iam=name_form)
    later(tmp_path, pipe, edit_iam=name_form)
    assert opened(store) == ["payments-deploy"] and resolved(store) == []


def test_an_open_finding_stays_open_with_a_note_while_its_answer_is_not_known(tmp_path):
    name_form = subject("payments-deploy", PAY_NAME + MAIN)
    listed = "its " + words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID")
    # A later GitHub snapshot does not read payments-api's subject form (slice 6j): the finding
    # stays open with the note, and POST-GH-005 on the repository names the cause.
    store, pipe = oidc_model(tmp_path, edit_iam=name_form)
    later(tmp_path, pipe, edit_iam=name_form, edit_github=gh_unread("payments-api"))
    assert dead(store) is None and opened(store) == ["payments-deploy"]
    assert notes(store, "payments-deploy") == [listed, KEPT]
    assert "github:repository:example-org/payments-api" in {f["primary_entity"] for f in store.findings(
        status="open", rule_id="POST-GH-005")}
    # The form is read again and is the same: the note goes.
    later(tmp_path, pipe, edit_iam=name_form, at=AFTER_LATER)
    assert opened(store) == ["payments-deploy"] and notes(store, "payments-deploy") == [listed]
    # A later AWS snapshot cannot read the trust policy: the same, and POST-IAM-007 names it.
    store, pipe = oidc_model(tmp_path, edit_iam=name_form)

    def unreadable(data):
        role_entry(data, "payments-deploy")["AssumeRolePolicyDocument"] = "%7Bnot json"
    later(tmp_path, pipe, edit_iam=unreadable)
    assert dead(store) is None and opened(store) == ["payments-deploy"]
    assert notes(store, "payments-deploy") == [listed, KEPT]
    assert "payments-deploy" in opened(store, "POST-IAM-007")
    # Control: later snapshots with everything read leave the finding open with no note.
    store, pipe = oidc_model(tmp_path, edit_iam=name_form)
    later(tmp_path, pipe, edit_iam=name_form)
    assert notes(store, "payments-deploy") == [listed]


# --- hostile text, and the one check -----------------------------------------------------------------

def test_hostile_text_in_a_statement_id_or_a_value_forges_no_line(tmp_path):
    edit = statements("payments-deploy", on_sub(f"{PAY_NAME}:{HOSTILE}", Sid=HOSTILE))
    store, _ = oidc_model(tmp_path, edit_iam=edit)
    assert opened(store) == ["payments-deploy"]
    text = render.findings(store, NOW)
    lines = text.splitlines()
    assert "\x1b" not in text and "\x9b" not in text and "<b>" not in text
    assert not any(line.startswith("- [resolved]") for line in lines)
    assert sum("POST-DEPLOY-002" in line for line in lines if line.startswith("- [")) == 1
    # A long Sid and a long value are cut, and the words after them stay in the note.
    long = "\U000e0001" * 5000
    edit = statements("payments-deploy", on_sub(f"{PAY_NAME}:{long}", Sid=long))
    store, _ = oidc_model(tmp_path, edit_iam=edit)
    (listed,) = dead(store)
    assert len("its " + listed) < render.NOTE_LIMIT and listed.endswith("so no workflow can take the role with it today")
    assert listed.startswith("trust statement 0 ('\\U000e0001")


def test_the_check_is_slice_6es_and_the_entra_side_calls_it(monkeypatch):
    # federation.dead hands its credentials to oidc.dead, as StringEquals values; it has no check of its own.
    seen = []

    def spy(entries, repos, accounts, verb):
        seen.append(([(label, s.op, s.value) for label, s in entries], verb))
        return ["spied"]
    monkeypatch.setattr(oidc, "dead", spy)
    creds = [{"name": "c", "issuer": federation.ISSUER, "subject": PAY_NAME + MAIN, "audiences": [federation.AUDIENCE]}]
    assert federation.dead(creds, [], {"example-org"}) == ["spied"]
    assert seen == [([("federated credential 'c'", "StringEquals", PAY_NAME + MAIN)], "sign in")]
    assert not hasattr(federation, "_segment")
    # The role side hands every value of an Allow statement's sub conditions.
    trust = oidc.read_trust({"Statement": [{"Effect": "Allow", "Principal": {"Federated": PROVIDER},
                                            "Action": "sts:AssumeRoleWithWebIdentity",
                                            "Condition": {"StringLike": {SUB: [PAY_NAME + ":*"]}}}]})
    assert oidc.dead_trust(trust, [], {"example-org"}) == ["spied"]
    assert seen[1] == ([(f"trust statement 0 holds the StringLike value {PAY_NAME + ':*'!r}, which", "StringLike",
                         PAY_NAME + ":*")], "take the role")


# --- the diary's commands ----------------------------------------------------------------------------

def test_the_diary_export_holds_one_dead_value_and_its_commands_answer_as_the_diary_says(tmp_path, capsys):
    data = json.loads(OIDC.read_text())
    st = statement(data, "payments-deploy")
    st["Condition"]["StringEquals"][SUB] = [PAY + MAIN, PAY_NAME + MAIN]
    role_entry(data, "payments-deploy")["AssumeRolePolicyDocument"]["Statement"][0] = {"Sid": "PaymentsDeploy", **st}
    assert json.loads(DEAD_IAM.read_text()) == data
    assert json.loads(DEAD_ANSWER.read_text())["query"] == {**DEAD_ASK, "where": [
        {"attr": "github_trust_dead", "op": "nonempty"}], "related": [], "limit": 20}
    db = str(tmp_path / "dead.db")
    assert ingest(db, iam=DEAD_IAM) == 0
    store = Store(db)
    listed = words(PAY_NAME + MAIN, "payments-api", PAY_NAME, "name", PAY, "ID", sid="PaymentsDeploy")
    assert dead(store) == [listed] and opened(store) == ["payments-deploy"]
    # The value the fixture had still makes its edge, closed, and the dead one adds none.
    assert edges_to(store, "payments-deploy") == ["payments-api"]
    assert deploys(store)[("payments-api", "payments-deploy")]["gate"] == "closed"
    found = sorted((f["rule_id"], f["primary_entity"], f["notes"]) for f in store.findings(status="open"))
    store.close()
    assert ask_db(capsys, db) == (0, [], [ask_row(rid("payments-deploy"))])
    # Control: the recorded export opens the same findings but this one.
    db = str(tmp_path / "base.db")
    assert ingest(db) == 0
    base = Store(db)
    assert sorted((f["rule_id"], f["primary_entity"], f["notes"]) for f in base.findings(status="open")) == [
        f for f in found if f[0] != "POST-DEPLOY-002"]
    assert len(found) == 9
