"""Slice 10b: what `ask` says of a Google Cloud allow policy that could not be read, the mark
the collector writes for it, and a key's disabled flag.

A grant is a has_role edge from its holder to the resource whose policy binds it. When the
policy of a bucket or of a service account answers an error, the model holds none of its
grants, or only the ones it kept from an earlier read, and no row of a walk says so. Before
this slice `ask` printed `no rows`, or the kept rows, and exited 0. Now the collector marks
the resource (policy_unread), and `ask` names it and exits 2.

The data is the hand-written fixture of slice 10a. Nothing here calls Google.
"""

import json

from codeguardian import export
from codeguardian.cli import main as cli
from codeguardian.v2 import ask as asking
from codeguardian.v2 import machine, mcp, render
from codeguardian.v2.ask import run
from codeguardian.v2.collectors import gcp as gcp_collector
from codeguardian.v2.mcp import open_model
from codeguardian.v2.schema import ENTITY_TYPES, UNKNOWN_ATTRS, not_known
from codeguardian.v2.store import Store
from codeguardian.v2.ui import app
from codeguardian.v2.ui.guide import GUIDE
from test_v2_api import serving  # noqa: F401  (a fixture)
from test_v2_console import Seen, context
from test_v2_gcp import (DEPLOY, EVERYONE, GCP, HOSTILE, LATER, LEDGER, LEGACY, PROJECT, REPORTS, SCRATCH, SITE, P,
                         account, attrs, bind, bucket, bucket_id, built, email, error, fake_gcloud, fx,  # noqa: F401
                         gcloud_plan, ingest, key_list, model, notes, opened, principal, run_export, snap)
from test_v2_machine_output import MODELS, _ingest
from test_v2_mcp import call
from v2_helpers import NOW, SNAPSHOT_AT

READ = "2026-11-14T10:10:00Z"
TIMES = (SNAPSHOT_AT, LATER, READ)
COUNTS = "note: the answer below rests on facts that may not hold now, so it counts as not evaluated"
NO_ROWS = ["- no rows"]
# The two questions of the design entry: who holds a role on a bucket, and which buckets are
# open to everyone.
OPEN = {"find": "gcp_principal", "where": [{"attr": "kind", "op": "in", "value": ["allUsers", "allAuthenticatedUsers"]}],
        "related": [{"edge": "has_role", "dir": "out", "to": "gcp_bucket"}]}
CONVENIENCE = [principal(f"project{kind}:{P}") for kind in ("Editor", "Owner", "Viewer")]


def holders(name):
    return {"find": "gcp_bucket", "where": [{"attr": "name", "op": "eq", "value": name}],
            "related": [{"edge": "has_role", "dir": "in", "to": "gcp_principal"}]}


def unread_note(what):
    return (f"note: the allow policy of {what} could not be read in the last snapshot, so the answer may leave out who"
            " holds a role on it, and may list a grant kept from an earlier read")


def no_mark_note(what):
    return (f"note: whether the allow policy of {what} was read in the last snapshot is not known (the model holds no"
            " mark for it), so the answer may leave out who holds a role on it")


def row(eid, frm=None):
    return f"- {render.safe(eid, 300)}" + (f" (from {render.safe(frm, 300)})" if frm else "")


def changed(*edits):
    """The fixture with each edit made."""
    data = fx()
    for edit in edits:
        edit(data)
    return data


def bucket_unread(name, code="PERMISSION_DENIED"):
    return lambda d: bucket(d, name).update(policy=error(code))


def account_unread(name, code="PERMISSION_DENIED"):
    return lambda d: account(d, name).update(policy=error(code))


def gcp_db(tmp_path, *exports, name="m"):
    """A model file that holds each file in turn: at SNAPSHOT_AT, then LATER, then READ."""
    db = str(tmp_path / f"{name}.db")
    for n, (data, at) in enumerate(zip(exports, TIMES)):
        path = tmp_path / f"{name}-{n}.json"
        path.write_text(json.dumps(data))
        assert cli(["ingest", "--db", db, "--now", NOW, "--at", at, "--gcp", str(path)]) == 0
    return db


def answer_file(tmp_path, query, name="answer.json"):
    path = tmp_path / name
    path.write_text(json.dumps({"query": {"where": [], "related": [], "limit": 50, **query}, "note": "n"}))
    return path


def ask_gcp(tmp_path, capsys, db, query):
    """ask with a recorded answer that holds the query: the exit code, the note lines and the row lines."""
    capsys.readouterr()
    code = cli(["ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "recorded", "--answer",
                str(answer_file(tmp_path, query))])
    lines = capsys.readouterr().out.splitlines()
    return code, [x for x in lines if x.startswith("note: ")], [x for x in lines if x.startswith("- ")]


def edit_attrs(db, eid, change):
    """Change one entity's stored attrs by hand, as no input can: for a model written before the mark."""
    store = Store(db)
    values = dict(store.entity(eid)["attrs"])
    change(values)
    assert store.set_attrs(eid, values)
    store.commit()
    store.close()


# --- the mark ---------------------------------------------------------------------------------------

def test_a_bucket_and_a_service_account_say_whether_their_own_policy_could_not_be_read(tmp_path):
    store, pipe = built(tmp_path, lambda d: (bucket_unread("example-scratch")(d), account_unread("deploy-bot", "NOT_FOUND")(d)))
    assert attrs(store, SCRATCH)["policy_unread"] is True and attrs(store, DEPLOY)["policy_unread"] is True
    # Controls: every policy that was read says so, each with False and not with nothing.
    for eid in (SITE, LEDGER, REPORTS, LEGACY):
        assert attrs(store, eid)["policy_unread"] is False, eid
    # The project's own policy has no mark, since a file without that policy is refused; nor has a principal.
    assert "policy_unread" not in attrs(store, PROJECT) and "policy_unread" not in attrs(store, EVERYONE)
    marked = {t for t, v in ENTITY_TYPES.items() if "policy_unread" in v[2]}
    assert marked == set(gcp_collector.POLICY_TYPES) == set(asking.POLICY_TYPES) == {"gcp_bucket", "gcp_service_account"}
    assert asking.POLICY_TYPES == tuple(gcp_collector.POLICY_TYPES)
    # A mark that was written is known; a query can filter on it, and finds the bucket not read.
    assert all((t, "policy_unread") in UNKNOWN_ATTRS for t in marked)
    assert not not_known("gcp_bucket", "policy_unread", attrs(store, SCRATCH))
    found = run(store, {"find": "gcp_bucket", "where": [{"attr": "policy_unread", "op": "eq", "value": True}],
                        "related": [], "limit": 20})
    assert [r["id"] for r in found["rows"]] == [SCRATCH] and found["not_evaluated"] is None
    found = run(store, {"find": "gcp_service_account", "where": [{"attr": "policy_unread", "op": "eq", "value": True}],
                        "related": [], "limit": 20})
    assert [r["id"] for r in found["rows"]] == [DEPLOY]
    # An error of another part of a service account is not its policy's: the mark stays False.
    keys, _ = built(tmp_path, lambda d: account(d, "reports").update(keys=error()))
    assert attrs(keys, REPORTS)["policy_unread"] is False and attrs(keys, REPORTS)["user_managed_keys"] is None
    # A resource read again without an error loses the mark.
    snap(tmp_path, pipe, fx(), at=LATER, name="later.json")
    assert attrs(store, SCRATCH)["policy_unread"] is False and attrs(store, DEPLOY)["policy_unread"] is False


# --- ask: the two models and the two questions of the design entry -----------------------------------

def test_ask_on_a_first_read_that_could_not_read_a_policy_names_it_and_exits_2(tmp_path, capsys):
    # A first snapshot in which the policies of two buckets answered an error. The model holds
    # no grant on either. Before the slice both questions printed `no rows` and exited 0.
    db = gcp_db(tmp_path, changed(bucket_unread("example-scratch"), bucket_unread("example-public-site", "HTTP 403")))
    said = [unread_note("bucket example-public-site"), unread_note("bucket example-scratch"), COUNTS]
    for query in (holders("example-scratch"), OPEN):
        code, lines, rows = ask_gcp(tmp_path, capsys, db, query)
        assert rows == NO_ROWS and lines == said and code == 2, query["find"]
    # The two recorded answers that the build diary's commands replay hold these two queries.
    for name, query in (("ask-scratch-holders.json", holders("example-scratch")), ("ask-open-buckets.json", OPEN)):
        assert json.loads((GCP.parent / name).read_text(encoding="utf-8"))["query"] == {"limit": 20, **query}, name
    # Control: the same project with every policy read answers as before, with no note.
    whole = gcp_db(tmp_path, fx(), name="whole")
    code, lines, rows = ask_gcp(tmp_path, capsys, whole, holders("example-scratch"))
    assert rows == NO_ROWS and lines == [] and code == 0
    code, lines, rows = ask_gcp(tmp_path, capsys, whole, OPEN)
    assert rows == [row(SITE, EVERYONE)] and lines == [] and code == 0
    code, lines, rows = ask_gcp(tmp_path, capsys, whole, holders("example-public-site"))
    assert rows == [row(p, SITE) for p in [EVERYONE] + CONVENIENCE] and lines == [] and code == 0


def test_ask_on_grants_kept_from_an_earlier_read_names_the_policy_and_a_later_read_takes_the_note_away(tmp_path, capsys):
    # The fixture, then the same file with the policy of one bucket an error. The model keeps
    # the four grants it last read. Before the slice they were listed as plain rows with exit 0.
    kept = changed(bucket_unread("example-public-site"))
    db = gcp_db(tmp_path, fx(), kept)
    said = [unread_note("bucket example-public-site"), COUNTS]
    code, lines, rows = ask_gcp(tmp_path, capsys, db, holders("example-public-site"))
    assert rows == [row(p, SITE) for p in [EVERYONE] + CONVENIENCE] and lines == said and code == 2
    code, lines, rows = ask_gcp(tmp_path, capsys, db, OPEN)
    assert rows == [row(SITE, EVERYONE)] and lines == said and code == 2
    # No row is marked one by one: the line that names the resource says that a grant may be kept.
    assert "kept from an earlier read" in said[0] and not any("not evaluated" in r for r in rows)
    # Control: a third snapshot that reads the policy again takes the note away.
    again = gcp_db(tmp_path, fx(), kept, fx(), name="again")
    code, lines, rows = ask_gcp(tmp_path, capsys, again, holders("example-public-site"))
    assert rows == [row(p, SITE) for p in [EVERYONE] + CONVENIENCE] and lines == [] and code == 0
    code, lines, rows = ask_gcp(tmp_path, capsys, again, OPEN)
    assert rows == [row(SITE, EVERYONE)] and lines == [] and code == 0


def test_ask_names_a_policy_not_read_for_a_walk_over_has_role_or_a_query_that_can_reach_a_principal_only(tmp_path, capsys):
    db = gcp_db(tmp_path, changed(bucket_unread("example-scratch")))
    said = [unread_note("bucket example-scratch"), COUNTS]
    named = {
        # A principal is in the model only through a binding: one that only the unread policy binds is not there.
        "a principal, no walk": {"find": "gcp_principal"},
        "a walk with no end type": {"find": "gcp_bucket", "related": [{"edge": "has_role", "dir": "in"}]},
        # A walk over has_role is named whatever it ends at: the type does not narrow the line.
        "a walk to the project": {"find": "gcp_service_account",
                                  "related": [{"edge": "has_role", "dir": "out", "to": "gcp_project"}]},
        "a walk from the project": {"find": "gcp_project",
                                    "related": [{"edge": "has_role", "dir": "in", "to": "gcp_service_account"}]},
    }
    for name, query in named.items():
        code, lines, rows = ask_gcp(tmp_path, capsys, db, query)
        assert lines == said and code == 2 and rows and rows != NO_ROWS, name
    # Controls: a query that walks no grant and can reach no principal rests on the lists, which
    # were read whole: no note, exit 0.
    for find, count in (("gcp_bucket", 3), ("gcp_service_account", 3), ("gcp_project", 1)):
        code, lines, rows = ask_gcp(tmp_path, capsys, db, {"find": find})
        assert lines == [] and code == 0 and len(rows) == count, find
    code, lines, rows = ask_gcp(tmp_path, capsys, db, {"find": "gcp_bucket", "where": [
        {"attr": "name", "op": "eq", "value": "example-scratch"}]})
    assert rows == [row(SCRATCH)] and lines == [] and code == 0
    result = run(Store(db), {"find": "gcp_bucket", "where": [], "related": [], "limit": 5})
    assert result["unread_policies"] == []
    # A step that names a principal as its end can reach one, by any edge: the policy is named,
    # though no edge of that type joins the two and the query cannot match. Control: the same
    # step with no end type reaches none.
    elsewhere = {"find": "gcp_project", "where": [], "related": [{"edge": "contains", "dir": "out", "to": "gcp_principal"}],
                 "limit": 5}
    result = run(Store(db), elsewhere)
    assert [u["resource"] for u in result["unread_policies"]] == [SCRATCH] and result["cannot_match"]
    result = run(Store(db), {**elsewhere, "related": [{"edge": "contains", "dir": "out"}]})
    assert result["unread_policies"] == [] and result["cannot_match"]
    # What run gives for a query that is named: the resource, its type, its name and the mark.
    result = run(Store(db), {"find": "gcp_principal", "where": [], "related": [], "limit": 5})
    assert result["unread_policies"] == [{"resource": SCRATCH, "type": "gcp_bucket", "name": "bucket example-scratch",
                                          "policy_unread": True}]


def test_ask_names_a_service_account_whose_policy_could_not_be_read_and_not_one_whose_keys_could_not(tmp_path, capsys):
    who = {"find": "gcp_service_account", "where": [{"attr": "email", "op": "eq", "value": email("deploy-bot")}],
           "related": [{"edge": "has_role", "dir": "in"}]}
    alice = principal("user:alice@example.com")
    # On a first read the model holds no grant on the account: who can act as it is not known.
    db = gcp_db(tmp_path, changed(account_unread("deploy-bot", "NOT_FOUND")))
    code, lines, rows = ask_gcp(tmp_path, capsys, db, who)
    assert rows == NO_ROWS and lines == [unread_note(f"service account {email('deploy-bot')}"), COUNTS] and code == 2
    # Controls: with the policy read, the one holder and no note; keys that could not be read
    # are another part, which a walk does not rest on.
    code, lines, rows = ask_gcp(tmp_path, capsys, gcp_db(tmp_path, fx(), name="whole"), who)
    assert rows == [row(alice, DEPLOY)] and lines == [] and code == 0
    keys = gcp_db(tmp_path, changed(lambda d: account(d, "deploy-bot").update(keys=error())), name="keys")
    code, lines, rows = ask_gcp(tmp_path, capsys, keys, who)
    assert rows == [row(alice, DEPLOY)] and lines == [] and code == 0


def test_neither_the_filter_nor_the_type_a_walk_ends_at_narrows_the_note_and_its_order_is_fixed(tmp_path, capsys):
    db = gcp_db(tmp_path, changed(bucket_unread("example-scratch"), bucket_unread("example-public-site"),
                                  account_unread("reports"), account_unread("deploy-bot")))
    # Buckets, then service accounts, each in the order of the entity ID, whatever the file's order.
    said = [unread_note("bucket example-public-site"), unread_note("bucket example-scratch"),
            unread_note(f"service account {email('deploy-bot')}"), unread_note(f"service account {email('reports')}"), COUNTS]
    # The filter names a bucket whose policy was read, and the walk ends at principals: every
    # resource not read is named all the same, the service accounts too.
    code, lines, rows = ask_gcp(tmp_path, capsys, db, holders("example-finance-ledger"))
    assert lines == said and code == 2 and rows == [row(principal("group:finance@example.com"), LEDGER)]
    # A walk that ends at service accounts names the buckets too.
    code, lines, rows = ask_gcp(tmp_path, capsys, db, {"find": "gcp_principal", "related": [
        {"edge": "has_role", "dir": "out", "to": "gcp_service_account"}]})
    assert lines == said and code == 2
    # Control: one bucket alone is one line.
    one = gcp_db(tmp_path, changed(bucket_unread("example-scratch")), name="one")
    code, lines, rows = ask_gcp(tmp_path, capsys, one, holders("example-finance-ledger"))
    assert lines == [unread_note("bucket example-scratch"), COUNTS] and code == 2


def test_a_resource_with_no_mark_is_named_as_not_known_and_never_reads_as_read(tmp_path, capsys):
    # A model written before the slice holds buckets and service accounts with no policy_unread.
    db = gcp_db(tmp_path, fx())
    edit_attrs(db, SCRATCH, lambda a: a.pop("policy_unread"))
    edit_attrs(db, REPORTS, lambda a: a.pop("policy_unread"))
    said = [no_mark_note("bucket example-scratch"), no_mark_note(f"service account {email('reports')}"), COUNTS]
    code, lines, rows = ask_gcp(tmp_path, capsys, db, OPEN)
    assert lines == said and code == 2 and rows == [row(SITE, EVERYONE)]
    # The line does not say that a read failed, which the model does not know.
    assert not any("could not be read" in line for line in lines)
    assert not_known("gcp_bucket", "policy_unread", attrs(Store(db), SCRATCH))
    result = run(Store(db), {"find": "gcp_principal", "where": [], "related": [], "limit": 5})
    assert [(u["resource"], u["policy_unread"]) for u in result["unread_policies"]] == [(SCRATCH, None), (REPORTS, None)]
    # A mark that is not true or false is not known either: 0 is not False, and 1 is not True.
    for odd in (None, 0, 1, "false", "", []):
        edit_attrs(db, SCRATCH, lambda a: a.update(policy_unread=odd))
        code, lines, _ = ask_gcp(tmp_path, capsys, db, OPEN)
        assert lines == said and code == 2, repr(odd)
    # Control: with both marks written as False, no note and exit 0.
    edit_attrs(db, SCRATCH, lambda a: a.update(policy_unread=False))
    edit_attrs(db, REPORTS, lambda a: a.update(policy_unread=False))
    code, lines, rows = ask_gcp(tmp_path, capsys, db, OPEN)
    assert lines == [] and code == 0 and rows == [row(SITE, EVERYONE)]


def test_a_hostile_or_a_long_name_cannot_forge_a_line_or_push_the_notes_words_out(tmp_path, capsys):
    last = "and may list a grant kept from an earlier read"
    long_plain = "b" * 300  # the longest name a note writes as it is
    for n, name in enumerate((HOSTILE, "\x9b" * 3000, "x" * 3000, long_plain, "é" * 3000)):
        db = gcp_db(tmp_path, changed(lambda d: d["buckets"].append({"bucket": {"name": name}, "policy": error()})),
                    name=f"n{n}")
        capsys.readouterr()
        code = cli(["ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "recorded", "--answer",
                    str(answer_file(tmp_path, {"find": "gcp_principal"}))])
        out = capsys.readouterr().out
        said = [line for line in out.splitlines() if line.startswith("note: ")]
        # One line for the bucket and the closing line: no line of the answer is forged.
        assert code == 2 and len(said) == 2 and said[1] == COUNTS, name[:20]
        assert said[0].startswith("note: the allow policy of bucket ") and said[0].endswith(last), name[:20]
        assert "\x1b" not in out and "\x9b" not in out and "\n- [resolved]" not in out
        assert not any(line.startswith(("- [", "note: ignore")) for line in out.splitlines())
        # A name of Google's letters is written as it is, whole; any other is quoted and cut.
        assert (f"bucket {long_plain} could not" in said[0]) is (name == long_plain)
        assert len(said[0]) <= len("note: ") + 500
    db = gcp_db(tmp_path, changed(lambda d: d["buckets"].append({"bucket": {"name": HOSTILE}, "policy": error()})), name="h")
    (named,) = run(Store(db), {"find": "gcp_principal", "where": [], "related": [], "limit": 5})["unread_policies"]
    assert named["name"] == "bucket " + json.dumps(HOSTILE[:100]) and named["resource"] == bucket_id(HOSTILE)
    # The longest email that a note writes as it is, on a service account: each of the two lines
    # is whole, with its last words, inside what one terminal line keeps.
    long_email = "a" * 259 + "@" + "p" * 40
    db = gcp_db(tmp_path, changed(lambda d: d["service_accounts"].append(
        {"service_account": {"email": long_email}, "keys": [], "policy": error()})), name="sa")
    code, lines, _ = ask_gcp(tmp_path, capsys, db, {"find": "gcp_principal"})
    assert len(long_email) == 300 and lines == [unread_note(f"service account {long_email}"), COUNTS] and code == 2
    edit_attrs(db, f"gcp:gcp_service_account:{long_email}", lambda a: a.pop("policy_unread"))
    code, lines, _ = ask_gcp(tmp_path, capsys, db, {"find": "gcp_principal"})
    assert lines == [no_mark_note(f"service account {long_email}"), COUNTS] and code == 2
    assert all(len(line) <= len("note: ") + 500 for line in lines)
    # A resource is named by the native part of its entity ID: a service account that the file
    # lists in capitals is one entity, and its line gives the email in small letters.
    db = gcp_db(tmp_path, changed(lambda d: account(d, "reports")["service_account"].update(email=email("reports").upper()),
                                  lambda d: d["service_accounts"][1].update(policy=error())), name="ids")
    code, lines, _ = ask_gcp(tmp_path, capsys, db, {"find": "gcp_principal"})
    assert lines == [unread_note(f"service account {email('reports')}"), COUNTS] and code == 2


def test_the_note_of_a_policy_stands_after_the_sources_and_before_the_groups_and_the_lists_in_ask_and_the_question_box(
        tmp_path, capsys):
    # One model with every kind of note: a role-holding group whose members were not read, a
    # repository whose deploy keys were not read, and then a snapshot of the project in which
    # the policy of one bucket answered an error. Two days on, two sources are stale as well.
    db, now = MODELS["kept"](tmp_path)
    (tmp_path / "gcp-unread.json").write_text(json.dumps(changed(bucket_unread("example-scratch"))))
    assert _ingest(db, now, LATER, "--gcp", str(tmp_path / "gcp-unread.json")) == 0
    answers = tmp_path / "answers"
    answers.mkdir()
    # A query that can reach a deploy key and a user and walks has_role rests on all of them.
    answer_file(answers, {"find": "deploy_key", "related": [{"edge": "has_role", "dir": "out", "to": "entra_user"}]},
                "ask-answer-all.json")

    def asked(when):
        capsys.readouterr()
        code = cli(["ask", "--db", str(db), "--now", when, "--question", "q", "--provider", "recorded", "--answer",
                    str(answers / "ask-answer-all.json")])
        said = [line[len("note: "):] for line in capsys.readouterr().out.splitlines() if line.startswith("note: ")]
        store = open_model(db)
        try:
            page = Seen(str(app.ask_post(context(db, when, answers=answers), store,
                                         {"question": "q", "answer": "ask-answer-all.json"})))
        finally:
            store.close()
        return code, said, [text for path, text in page.texts if path[-2:] == ("ul", "li") and text.strip()]

    policy = unread_note("bucket example-scratch")[len("note: "):]
    kinds = (("source", "source "), ("policy", "the allow policy of "), ("group", "the members of the group "),
             ("list", "the deploy keys of "), ("counts", COUNTS[len("note: "):]))

    def kind(line):
        return next(name for name, start in kinds if line.startswith(start))

    code, said, shown = asked("2026-11-16T12:00:00Z")
    assert code == 2 and [kind(line) for line in said] == ["source", "source", "policy", "group", "list", "counts"]
    assert said[2] == policy and "github.state" in said[0] and "entra.state" in said[1]
    # The question box gives the same lines in the same order, and then its own line for a query that cannot match.
    assert shown[:len(said)] == said and len(shown) == len(said) + 1 and shown[-1].startswith("Not an answer: ")
    # Controls: with the sources current, the other notes stand as they did; with the policy read
    # again, its note alone is gone.
    code, said, shown = asked(now)
    assert code == 2 and [kind(line) for line in said] == ["policy", "group", "list", "counts"] and shown[:len(said)] == said
    (tmp_path / "gcp-read.json").write_text(json.dumps(fx()))
    assert _ingest(db, now, READ, "--gcp", str(tmp_path / "gcp-read.json")) == 0
    code, said, shown = asked(now)
    assert code == 2 and [kind(line) for line in said] == ["group", "list", "counts"] and shown[:len(said)] == said


# --- the console, the MCP server and the HTTP API ----------------------------------------------------

def test_the_consoles_question_box_gives_the_note_and_the_exit_code_that_ask_gives(tmp_path, capsys):
    answers = tmp_path / "answers"
    answers.mkdir()
    answer_file(answers, OPEN, "ask-answer-open.json")

    def asked(db):
        code, lines, _ = ask_gcp(tmp_path, capsys, db, OPEN)
        store = open_model(db)
        try:
            page = str(app.ask_post(context(db, NOW, answers=answers), store, {"question": "q", "answer": "ask-answer-open.json"}))
        finally:
            store.close()
        seen = Seen(page)
        (shown,) = [text for path, text in seen.texts if path[-1:] == ("span",) and path[-2:-1] == ("p",)
                    and text in ("0", "2")]
        return code, [line[len("note: "):] for line in lines], int(shown), seen.text

    code, lines, shown, text = asked(gcp_db(tmp_path, changed(bucket_unread("example-scratch"))))
    assert code == shown == 2 and len(lines) == 2 and "the allow policy of bucket example-scratch could not be read" in lines[0]
    for line in lines:
        assert line in text
    assert "not evaluated" in text
    # Control: with every policy read the page shows the answer, exit 0, and no such line.
    code, lines, shown, text = asked(gcp_db(tmp_path, fx(), name="whole"))
    assert code == shown == 0 and lines == [] and "the allow policy of" not in text


def test_the_consoles_entity_page_shows_the_mark_and_says_not_known_of_an_entity_without_one(tmp_path):
    db = gcp_db(tmp_path, changed(bucket_unread("example-scratch"), account_unread("reports")))

    def shown(eid):
        """The texts that follow the attr's name on the entity's page, up to the next attr's name."""
        store = open_model(db)
        try:
            texts = [text for _, text in Seen(str(app.entity(context(db, NOW), store, {"id": eid}))).texts if text.strip()]
        finally:
            store.close()
        at = texts.index("policy_unread")
        return texts[at + 1:at + 3]

    # A mark that was written is a value the page shows as it is, with no chip.
    assert shown(SCRATCH)[0] == "true" and shown(REPORTS)[0] == "true" and shown(SITE)[0] == "false" == shown(DEPLOY)[0]
    assert "not known" not in shown(SCRATCH)[:1] + shown(SITE)[:1] and shown(SITE)[1] == "public_roles"
    # An entity written before the slice has no mark: the page says absent, not known, for a bucket and an account.
    edit_attrs(db, SITE, lambda a: a.pop("policy_unread"))
    edit_attrs(db, DEPLOY, lambda a: a.pop("policy_unread"))
    assert shown(SITE) == ["absent", "not known"] == shown(DEPLOY)
    # Control: the bucket whose mark was left stands as before.
    assert shown(SCRATCH)[0] == "true"


def test_the_mcp_servers_ask_gives_the_note_the_status_and_the_list_of_policies_not_read(tmp_path, capsys):
    query = {"where": [], "limit": 50, **OPEN}

    def asked(db):
        capsys.readouterr()
        code = cli(["ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "recorded", "--answer",
                    str(answer_file(tmp_path, OPEN))])
        out = capsys.readouterr().out
        result = call(db, NOW, "ask", query=query)
        return code, out.splitlines(), result

    db = gcp_db(tmp_path, changed(bucket_unread("example-scratch")))
    code, lines, result = asked(db)
    got = result["structuredContent"]
    mine = [line.replace("written by the MCP client", "written by recorded answer") for line in got["lines"]]
    # The server's own lines differ from the command's in the model's note alone, which it has none of.
    assert [x for x in mine if not x.startswith("Note: ")] == [x for x in lines if not x.startswith("Note: ")]
    assert unread_note("bucket example-scratch") in got["lines"] and COUNTS in got["lines"]
    assert got["exit_status"] == code == 2 and result["isError"] is True
    assert got["unread_policies"] == [{"resource": SCRATCH, "type": "gcp_bucket", "name": "bucket example-scratch",
                                       "policy_unread": True}]
    # The sources are current: only the policy that was not read makes this no answer.
    assert got["sources_current"] is True and got["rests_on"] == ["gcp.state"]
    # Control: with every policy read, the same query is an answer.
    code, lines, result = asked(gcp_db(tmp_path, fx(), name="whole"))
    got = result["structuredContent"]
    assert got["exit_status"] == code == 0 and result["isError"] is False and got["unread_policies"] == []
    assert not any("the allow policy of" in line for line in got["lines"])
    # The tool's own words name the case among those that set isError: a client reads them.
    assert "a list it reads or an allow policy it rests on could not be read" in " ".join(mcp.TOOLS["ask"]["description"].split())


def test_the_http_api_answers_no_question_and_its_findings_name_each_policy_not_read(tmp_path, serving):  # noqa: F811
    from codeguardian.v2 import api

    # The API serves the findings, the paths and the sources, and no query: it has no line of
    # `ask` to give. What it gives of a policy that could not be read is the coverage finding.
    assert sorted(api.ENDPOINTS) == ["findings", "paths", "sources"]
    s = serving(gcp_db(tmp_path, changed(bucket_unread("example-scratch"), account_unread("reports"))))
    assert s.doc("/api/v1/ask")[0] == 404
    status, doc = s.doc("/api/v1/findings")
    (gap,) = [f for f in doc["findings"] if f["rule_id"] == "POST-GCP-006"]
    assert status == 200 and len(gap["marks"]["kept"]) == 2
    assert any(n.startswith("bucket example-scratch: its allow policy: not read (PERMISSION_DENIED)") for n in gap["marks"]["kept"])
    assert any(n.startswith(f"service account {email('reports')}: its allow policy: not read") for n in gap["marks"]["kept"])
    # Control: with every policy read, the API gives no such finding.
    whole = serving(gcp_db(tmp_path, fx(), name="whole"))
    assert not [f for f in whole.doc("/api/v1/findings")[1]["findings"] if f["rule_id"] == "POST-GCP-006"]


# --- a key's disabled flag ---------------------------------------------------------------------------

def key(kid, kind="USER_MANAGED", **more):
    return {"name": f"projects/{P}/serviceAccounts/{email('reports')}/keys/{kid}", "keyType": kind,
            "validAfterTime": "2026-05-01T00:00:00Z", "validBeforeTime": "2027-05-01T00:00:00Z", **more}


VALID = "valid from 2026-05-01T00:00:00.000000Z to 2027-05-01T00:00:00.000000Z"
NO_FLAG = "whether it is disabled is not known: the export kept no flag"


def test_a_disabled_user_managed_key_still_counts_and_each_note_says_live_or_disabled(tmp_path):
    store, _ = built(tmp_path, lambda d: account(d, "reports").update(keys=[key("k1", disabled=False),
                                                                            key("k2", disabled=True)]))
    assert opened(store, "POST-GCP-004") == [DEPLOY, REPORTS]
    assert attrs(store, REPORTS)["user_managed_keys"] == [
        f'user-managed key "k1" (live), {VALID}', f'user-managed key "k2" (disabled; it can be enabled again), {VALID}']
    assert [n for n in notes(store, "POST-GCP-004", REPORTS) if "key" in n] == [
        f'it has a user-managed key "k1" (live), {VALID}',
        f'it has a user-managed key "k2" (disabled; it can be enabled again), {VALID}']
    # A disabled key can be enabled again: an account whose only user-managed key is disabled still opens the finding.
    store, _ = built(tmp_path, lambda d: account(d, "reports").update(keys=[key("k2", disabled=True)]))
    assert opened(store, "POST-GCP-004") == [DEPLOY, REPORTS]
    assert attrs(store, REPORTS)["user_managed_keys"] == [f'user-managed key "k2" (disabled; it can be enabled again), {VALID}']
    # Neither line is of something not read: the coverage rule stays closed, and the JSON marks neither.
    assert opened(store, "POST-GCP-006") == []
    assert {machine.mark("it has a " + line) for line in attrs(store, REPORTS)["user_managed_keys"]} == {"other"}
    # Controls: a system-managed key is no user-managed key, disabled or not; an account with no key opens nothing.
    store, _ = built(tmp_path, lambda d: account(d, "reports").update(keys=[key("s1", "SYSTEM_MANAGED", disabled=True),
                                                                            key("s2", "SYSTEM_MANAGED", disabled=False)]))
    assert opened(store, "POST-GCP-004") == [DEPLOY] and attrs(store, REPORTS)["user_managed_keys"] == []


def test_a_key_with_no_flag_or_a_flag_of_another_form_is_not_known_never_live_or_disabled(tmp_path):
    # A file of an export made before the slice holds keys with no flag.
    store, _ = built(tmp_path, lambda d: account(d, "reports").update(keys=[key("k1")]))
    assert attrs(store, REPORTS)["user_managed_keys"] == [f'user-managed key "k1" ({NO_FLAG}), {VALID}']
    assert opened(store, "POST-GCP-004") == [DEPLOY, REPORTS]
    (line,) = [n for n in notes(store, "POST-GCP-004", REPORTS) if "key" in n]
    assert machine.mark(line) == "not_evaluated" and "(live)" not in line and "(disabled;" not in line
    # A flag that is not true or false is not read as either: 1 is not true, 0 and null are not false.
    for odd in ("true", "false", None, 1, 0, [], {"value": True}):
        store, _ = built(tmp_path, lambda d: account(d, "reports").update(keys=[key("k1", disabled=odd)]))
        (line,) = attrs(store, REPORTS)["user_managed_keys"]
        shown = json.dumps(odd)
        assert line == (f'user-managed key "k1" (whether it is disabled is not known: disabled {shown} is not a value'
                        f" the collector reads), {VALID}"), repr(odd)
        assert opened(store, "POST-GCP-004") == [DEPLOY, REPORTS] and machine.mark("it has a " + line) == "not_evaluated"
        # The key counts whatever the flag is, so no finding may be short: the coverage rule stays closed.
        assert opened(store, "POST-GCP-006") == [] and attrs(store, REPORTS)["not_evaluated"] == []
    # A long or hostile flag is quoted and cut, and the line keeps its words.
    store, _ = built(tmp_path, lambda d: account(d, "reports").update(keys=[key("k1", disabled=HOSTILE * 50)]))
    (line,) = attrs(store, REPORTS)["user_managed_keys"]
    assert line.endswith(f"is not a value the collector reads), {VALID}") and len(line) < 300
    assert json.dumps(HOSTILE[:20]) in line
    # Controls: the two values the collector reads.
    store, _ = built(tmp_path, lambda d: account(d, "reports").update(keys=[key("k1", disabled=False)]))
    assert attrs(store, REPORTS)["user_managed_keys"] == [f'user-managed key "k1" (live), {VALID}']
    assert gcp_collector.LIVE == "live" and gcp_collector.NO_FLAG == NO_FLAG


def test_the_export_keeps_each_keys_disabled_flag_and_writes_false_where_gcloud_gave_none(tmp_path, fake_gcloud, capsys):  # noqa: F811
    address = email("reports")
    served = [{**key("k-live"), "keyAlgorithm": "KEY_ALG_RSA_2048", "privateKeyData": "not-a-real-private-key"},
              {**key("k-off", disabled=True), "disableReason": "SERVICE_ACCOUNT_KEY_DISABLE_REASON_USER_INITIATED"},
              key("k-false", disabled=False), key("k-odd", disabled="yes")]
    fake_gcloud({**gcloud_plan(fx()), key_list(address): {"stdout": json.dumps(served)}})
    out = tmp_path / "out"
    assert run_export(out) == 0
    capsys.readouterr()
    written = account(json.loads((out / "gcp.json").read_text()), "reports")["keys"]
    # gcloud gave the first key no flag: the export writes false. A flag of another form is kept as it came.
    assert [(k["name"].rsplit("/", 1)[-1], k["disabled"]) for k in written] == [
        ("k-live", False), ("k-off", True), ("k-false", False), ("k-odd", "yes")]
    assert all(set(k) == {"name", "keyType", "validAfterTime", "validBeforeTime", "disabled"} for k in written)
    assert export.GCP_KEY_KEYS == ("name", "keyType", "validAfterTime", "validBeforeTime", "disabled")
    raw = (out / "gcp.json").read_text()
    assert "not-a-real" not in raw and "disableReason" not in raw and "keyAlgorithm" not in raw
    # Every key of every account in the file has a flag, so none reads as "the export kept no flag".
    whole = json.loads(raw)
    assert all("disabled" in k for e in whole["service_accounts"] for k in e["keys"])
    db = tmp_path / "m.db"
    assert ingest(db, "--gcp-export", str(out)) == 0
    capsys.readouterr()
    lines = attrs(Store(str(db)), REPORTS)["user_managed_keys"]
    assert [line.split(", valid from")[0] for line in lines] == [
        'user-managed key "k-false" (live)', 'user-managed key "k-live" (live)',
        'user-managed key "k-odd" (whether it is disabled is not known: disabled "yes" is not a value the collector reads)',
        'user-managed key "k-off" (disabled; it can be enabled again)']
    # Control: the fixture's own keys carry the flag, one of them true.
    flags = [k["disabled"] for e in fx()["service_accounts"] for k in e["keys"]]
    assert flags.count(True) == 1 and flags.count(False) == 3 and GCP.name == "export.json"


def test_live_says_only_that_a_key_is_not_disabled_whatever_its_times_or_its_account_a_known_limit(tmp_path):
    # The word rests on the key's flag alone. The line gives the key's two times and does not
    # compare them with the snapshot's time, and the account's own flag is another attr.
    ended = key("k1", disabled=False, validAfterTime="2019-01-01T00:00:00Z", validBeforeTime="2020-01-01T00:00:00Z")
    times = "valid from 2019-01-01T00:00:00.000000Z to 2020-01-01T00:00:00.000000Z"
    store, _ = built(tmp_path, lambda d: (account(d, "reports").update(keys=[ended]),
                                          account(d, "reports")["service_account"].update(disabled=True)))
    assert attrs(store, REPORTS)["disabled"] is True and SNAPSHOT_AT > "2020-01-01T00:00:00Z"
    assert attrs(store, REPORTS)["user_managed_keys"] == [f'user-managed key "k1" (live), {times}']
    assert opened(store, "POST-GCP-004") == [DEPLOY, REPORTS]
    # Control: the flag decides the word, for the same times and the same account.
    store, _ = built(tmp_path, lambda d: (account(d, "reports").update(keys=[{**ended, "disabled": True}]),
                                          account(d, "reports")["service_account"].update(disabled=True)))
    assert attrs(store, REPORTS)["user_managed_keys"] == [f'user-managed key "k1" (disabled; it can be enabled again), {times}']
    guide = (GCP.parents[2] / "docs" / "operator-guide.md").read_text(encoding="utf-8")
    limits = " ".join(guide[guide.index("\n## Known limits\n"):].split())
    assert ("`live` means only that the key is not disabled. The note gives a key's two times and does not compare them"
            " with the time of the snapshot, and it does not look at whether the service account itself is disabled. So a"
            " key past its end time, or a key of a disabled account, is still called live.") in limits


# --- two known limits, each a choice the plan has not made -------------------------------------------------

def test_a_filter_on_conditions_reads_a_policy_not_read_as_one_with_no_condition_a_known_limit(tmp_path, capsys):
    # The fixture binds a role on example-finance-ledger to the service account reports under a
    # condition. conditions is a list written from the bindings that were read, so on a first
    # read that could not read that policy it is empty on both ends, and a filter takes it as known.
    def empty(find, attr="conditions"):
        return {"find": find, "where": [{"attr": attr, "op": "empty"}]}

    db = gcp_db(tmp_path, changed(bucket_unread("example-finance-ledger")))
    code, lines, rows = ask_gcp(tmp_path, capsys, db, empty("gcp_bucket"))
    assert row(LEDGER) in rows and lines == [] and code == 0
    code, lines, rows = ask_gcp(tmp_path, capsys, db, empty("gcp_service_account"))
    assert row(REPORTS) in rows and lines == [] and code == 0
    # Controls. With the policy read, neither is listed. The same filter on public_roles, which
    # is None on that bucket, marks its row and exits 2. A filter on the mark finds the bucket.
    whole = gcp_db(tmp_path, fx(), name="whole")
    code, lines, rows = ask_gcp(tmp_path, capsys, whole, empty("gcp_bucket"))
    assert row(LEDGER) not in rows and rows and code == 0
    code, lines, rows = ask_gcp(tmp_path, capsys, whole, empty("gcp_service_account"))
    assert row(REPORTS) not in rows and rows and code == 0
    code, lines, rows = ask_gcp(tmp_path, capsys, db, empty("gcp_bucket", "public_roles"))
    assert f"{row(LEDGER)} (not evaluated: public_roles)" in rows and code == 2
    code, lines, rows = ask_gcp(tmp_path, capsys, db, {"find": "gcp_bucket", "where": [
        {"attr": "policy_unread", "op": "eq", "value": True}]})
    assert rows == [row(LEDGER)] and code == 0
    guide = (GCP.parents[2] / "docs" / "operator-guide.md").read_text(encoding="utf-8")
    limits = " ".join(guide[guide.index("\n## Known limits\n"):].split())
    assert ("a filter on `conditions` does not say when a policy could not be read" in limits
            and "`ask` lists each with exit 0 for a question about entities with no condition. Filter on `policy_unread`"
                " to find the resources that were not read." in limits)


def test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read(tmp_path, capsys):
    # Until slice 10d this was a known limit: a workload identity pool that holds a role on a
    # bucket, and a deleted principal that holds Owner on the project, were members of a form the
    # collector did not read, and a walk left each out with exit 0. Each is a principal now.
    pool = "principalSet://iam.googleapis.com/projects/111122223333/locations/global/workloadIdentityPools/example-pool/*"
    gone = f"deleted:serviceAccount:{email('old-batch')}?uid=100000000000000000001"
    db = gcp_db(tmp_path, changed(lambda d: bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin", pool),
                                  lambda d: bind(d["policy"], "roles/owner", gone)))
    code, lines, rows = ask_gcp(tmp_path, capsys, db, holders("example-scratch"))
    assert rows == [row(principal(pool), SCRATCH)] and lines == [] and code == 0
    on_project = {"find": "gcp_project", "related": [{"edge": "has_role", "dir": "in"}]}
    code, lines, rows = ask_gcp(tmp_path, capsys, db, on_project)
    assert len(rows) == 8 and row(principal(gone), PROJECT) in rows and lines == [] and code == 0
    store = Store(db)
    assert attrs(store, SCRATCH)["policy_unread"] is False and attrs(store, SCRATCH)["forms_unread"] is False
    # The coverage finding still names each member with its role: who stands behind it is not known.
    said = notes(store, "POST-GCP-006", PROJECT)
    assert any("roles/storage.admin" in n and "workloadIdentityPools/example-pool" in n for n in said)
    assert any("roles/owner" in n and "old-batch" in n for n in said)
    # A member of a form still not read, the older form of a GKE service account, marks the
    # bucket, and ask names it and exits 2.
    legacy = f"serviceAccount:{P}.svc.id.goog[agents/sentinel-agent]"
    marked = gcp_db(tmp_path, changed(lambda d: bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin",
                                                     legacy)), name="legacy")
    code, lines, rows = ask_gcp(tmp_path, capsys, marked, holders("example-scratch"))
    assert rows == NO_ROWS and code == 2 and lines == [
        "note: the allow policy of bucket example-scratch binds a role to a member of a form the collector does not"
        " read, so the answer leaves out who holds that role through the member; findings names it under POST-GCP-006",
        COUNTS]
    # Controls: the fixture alone gives seven rows on the project and opens no such finding;
    # and once the bucket's own policy could not be read, ask says so and exits 2.
    whole = gcp_db(tmp_path, fx(), name="whole")
    code, lines, again = ask_gcp(tmp_path, capsys, whole, on_project)
    assert len(again) == 7 and code == 0 and opened(Store(whole), "POST-GCP-006") == []
    unread = gcp_db(tmp_path, changed(bucket_unread("example-scratch")), name="unread")
    code, lines, rows = ask_gcp(tmp_path, capsys, unread, holders("example-scratch"))
    assert rows == NO_ROWS and lines == [unread_note("bucket example-scratch"), COUNTS] and code == 2
    guide = (GCP.parents[2] / "docs" / "operator-guide.md").read_text(encoding="utf-8")
    limits = " ".join(guide[guide.index("\n## Known limits\n"):].split())
    assert "leaves it out, with no note and exit status 0" not in limits
    assert ("For a question that walks `has_role`, or that can reach a `gcp_principal`, `ask` names each project, bucket"
            " and service account whose policy binds a member of a form the collector does not read, and exits 2.") in limits


# --- the documents ---------------------------------------------------------------------------------------

def test_the_guide_says_what_ask_does_with_a_policy_not_read_and_that_a_disabled_key_counts():
    guide = (GCP.parents[2] / "docs" / "operator-guide.md").read_text(encoding="utf-8")
    limits = " ".join(guide[guide.index("\n## Known limits\n"):].split())
    for said in ("for a question that walks `has_role`, or that can reach a `gcp_principal`, `ask` names each bucket and"
                 " each service account whose own allow policy the last snapshot could not read, and exits 2",
                 "whatever the question filters on and whichever kind of resource it asks about",
                 "`POST-GCP-004` counts a user-managed key that is disabled",
                 "writes `false` where gcloud gave none",
                 "The HTTP API answers no question"):
        assert said in limits, said
    # The limit that slice 10a wrote is gone: `ask` no longer exits 0 there.
    assert "`ask` does not say when a walk passes" not in limits and "`ask` exits 0" not in limits
    body = " ".join(guide[guide.index("\n### Google Cloud\n"):guide.index("\n## Export\n")].split())
    assert "the name, type, two times and disabled flag of each, and no key material" in body
    assert "gives a folder as the lowest resource on which `roles/resourcemanager.folderAdmin` can be granted" in body
    # The console's words for the key finding say that a disabled key counts, and why.
    fix = GUIDE["POST-GCP-004"][2]
    assert "still counts, since it can be enabled again" in fix and "the tool does not read that flag" not in fix
    # And that a note may say neither: a file of an older export holds no flag.
    assert "or that this is not known when the snapshot's file holds no flag for the key" in fix
    changes = " ".join((GCP.parents[2] / "CHANGELOG.md").read_text(encoding="utf-8").split())
    assert "`policy_unread`" in changes and "fourteen" in changes
