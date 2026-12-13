"""Slice 8a: input that is hostile or broken must cost little and must never read as a clean
environment. A wildcard pattern from a policy file is matched in bounded steps; a Resource with
a wildcard before the bucket name still reaches the bucket; a feed record or a file that cannot
be read is counted as that and the rest is read; an IAM export without a user or group list
keeps the users and groups the model holds. Everything here is written by hand."""

import copy
import itertools
import json
import random
import re

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import policy, render
from codeguardian.v2.collectors import events, manifest
from codeguardian.v2.store import Store
from v2_helpers import (ACCT, CONTROL_ROLE, FINANCE, FX, KB, NOW, ROLE, SNAPSHOT_AT, build, find_event, iam_event,
                        role_entry)

LATER = "2026-11-14T10:20:00Z"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


# --- 1. the wildcard matcher ---------------------------------------------------------------------

def reference(pattern, text, ignore_case):
    """The matcher this slice replaced: a backtracking regular expression. It stays here only as
    the answer the new matcher must give; it is never run on a hostile pattern."""
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.compile(rx, re.IGNORECASE if ignore_case else 0).fullmatch(text) is not None


# (pattern, text, ignore case, whether the old matcher matched)
DECIDED = (
    ("", "", False, True), ("", "a", False, False), ("a", "", False, False),
    ("*", "", False, True), ("*", "anything at all", False, True), ("**", "", False, True),
    ("?", "", False, False), ("?", "a", False, True), ("?", "ab", False, False), ("??", "ab", False, True),
    ("a*", "a", False, True), ("*a", "a", False, True), ("a*b", "ab", False, True), ("a*b", "a-x-b", False, True),
    ("a*b", "a-x-b-", False, False), ("a?b", "ab", False, False), ("*?", "", False, False), ("*?", "a", False, True),
    ("s3:Get*", "s3:GetObject", False, True), ("s3:Get*", "s3:PutObject", False, False),
    # Characters a regular expression reads as more than themselves are themselves here.
    ("a.c", "a.c", False, True), ("a.c", "abc", False, False), ("[ab]", "[ab]", False, True), ("[ab]", "a", False, False),
    ("(a)", "(a)", False, True), ("(a)", "a", False, False), ("a\\b", "a\\b", False, True), ("\\d", "1", False, False),
    ("a+", "a+", False, True), ("a+", "aa", False, False), ("a|b", "a", False, False), ("^a$", "a", False, False),
    ("a{2}", "aa", False, False), ("a{2}", "a{2}", False, True), ("\\*", "\\anything", False, True),
    # A line break in the text: neither wildcard takes it, and a literal one is itself.
    ("*", "a\nb", False, False), ("?", "\n", False, False), ("a\nb", "a\nb", False, True), ("a*", "a\n", False, False),
    ("*\n*", "a\nb", False, True), ("a", "a\n", False, False),
    # Letter case: only when asked for, and never for a wildcard's sake.
    ("S3:getobject", "s3:GetObject", True, True), ("S3:getobject", "s3:GetObject", False, False),
    ("s3:GET*", "s3:getObject", True, True), ("s3:GET*", "s3:getObject", False, False),
    ("A?c", "abC", True, True), ("A?c", "abC", False, False),
    # Two letters whose case partner the old expression found by one side only: a long s, whose
    # upper case is S, and the Kelvin sign, whose lower case is k.
    ("\u017f3:GetObject", "s3:GetObject", True, True), ("\u017f3:GetObject", "s3:GetObject", False, False),
    ("\u212aMS:Decrypt", "kms:Decrypt", True, True), ("\u212aMS:Decrypt", "kms:Decrypt", False, False),
)


def test_wildcard_matcher_decides_every_listed_case_as_the_regex_it_replaced_did():
    for pattern, text, ignore_case, expected in DECIDED:
        case = (pattern, text, ignore_case)
        # The table is what the old matcher said, not what this file's author thinks it said.
        assert reference(*case) is expected, case
        assert policy._glob(*case) is expected, case
    # Each caller: actions without letter case, resources and service-account subjects with it.
    assert policy.action_matches("S3:GETOBJECT", "s3:GetObject")
    assert not policy.action_matches("s3:GetObjec", "s3:GetObject")
    assert policy._bucket_scope("arn:aws:s3:::Secret-*", "Secret-bucket") == ("bucket-and-objects",)
    assert policy._bucket_scope("arn:aws:s3:::secret-*", "Secret-bucket") == ()
    assert policy.trusts_service_account(["StringLike:system:serviceaccount:agents:*"], "agents", "reader")
    assert not policy.trusts_service_account(["StringLike:system:serviceaccount:Agents:*"], "agents", "reader")
    # A StringLike value matches the whole subject: one that names a shorter account is not a prefix.
    assert policy.trusts_service_account(["StringLike:system:serviceaccount:agents:read?r"], "agents", "reader")
    assert not policy.trusts_service_account(["StringLike:system:serviceaccount:agents:read"], "agents", "reader")
    # StringEquals reads a wildcard as itself, as before.
    assert not policy.trusts_service_account(["StringEquals:system:serviceaccount:agents:*"], "agents", "reader")


def test_wildcard_matcher_agrees_with_the_reference_regex_on_random_short_inputs():
    rng = random.Random(20261209)
    alphabet = "abAB.\n"
    matched = with_break = 0
    for n in range(6000):
        pattern = "".join(rng.choice(alphabet + "**??") for _ in range(rng.randrange(0, 8)))
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 8)))
        ignore_case = bool(n % 2)
        want = reference(pattern, text, ignore_case)
        assert policy._scan(pattern, text, ignore_case)[0] is want, (pattern, text, ignore_case)
        matched += want
        with_break += "\n" in text
    # The comparison is of both answers, and of texts with and without a line break.
    assert 300 < matched < 5700 and 300 < with_break < 5700


def hostile(stars):
    return "*?" * stars + "!"


def scope_cost(monkeypatch, resource, bucket):
    """(the scopes of the Resource on the bucket, the steps of every scan that decided them)."""
    steps, real = [], policy._scan

    def counted(*args):
        out = real(*args)
        steps.append(out[1])
        return out

    policy._glob.cache_clear()  # an answer kept from an earlier call would cost nothing here
    with monkeypatch.context() as m:
        m.setattr(policy, "_scan", counted)
        return policy._bucket_scope(resource, bucket), sum(steps)


def test_hostile_pattern_of_many_wildcards_is_scanned_in_bounded_steps(monkeypatch):
    text = "a" * 30
    for stars in (10, 40):
        pattern = hostile(stars)
        found, steps = policy._scan(pattern, text, False)
        # One pass: at most one step for each place in the pattern, for each character and once
        # before the first. The regex took three times longer for each "*?" (447 ms at ten).
        assert not found and steps <= len(pattern) * (len(text) + 1), (stars, steps)
        # Every place of the pattern stays open to the end here, so the scan takes the whole bound:
        # 2,511 steps for forty pairs. A count that stopped counting would pass the line above.
        assert steps == len(pattern) * (len(text) + 1), (stars, steps)
        assert policy._scan(pattern, text, True) == (False, steps)
    # Control: the same wildcards with an end the text has do match, at the same cost.
    found, steps = policy._scan("*?" * 10 + "a", text, False)
    assert found and steps <= 21 * 31
    assert not policy._scan("*?" * 31, text, False)[0] and policy._scan("*?" * 30, text, False)[0]
    # Every caller takes the forty-star pattern from a policy file and answers.
    big = hostile(40)
    assert not policy.action_matches(big, "s3:GetObject")
    assert not policy.trusts_service_account(["StringLike:" + big], "agents", "a" * 30)
    # A Resource is held against the bucket's ARN and against the bucket's ARN and a "/": two scans
    # of the whole pattern when it has no fields, each of at most one step for each place and
    # character, and here of exactly that. The pattern does reach an object: one whose key ends "!".
    arn = policy.S3_PREFIX + "secret-bucket"
    for pattern in (big, "*?" * 40 + "*", "?*" * 40):
        found, steps = scope_cost(monkeypatch, pattern, "secret-bucket")
        assert steps == len(pattern) * (2 * len(arn) + 3), (pattern, steps)
        assert found == ("objects-prefix",), (pattern, found)
    # With fields, the last one is scanned against the name, and each field before it against its own.
    for pattern, reach in (("arn:aws:s3:::" + big, ("objects-prefix",)), ("arn:aws:s3:::" + big + "/*", ("objects-prefix",)),
                           ("arn:aws:s3:::" + "*?" * 13 + "*", ("bucket-and-objects",)),
                           ("arn:aws:sqs:::" + big, ()), (":".join([big] * 6), ())):
        found, steps = scope_cost(monkeypatch, pattern, "secret-bucket")
        assert 0 < steps <= len(pattern) * (2 * len(arn) + 3), (pattern, steps)
        assert found == reach, (pattern, found)
    doc = {"Statement": [{"Effect": "Allow", "Action": [big, "s3:GetObject"],
                          "Resource": [big, "arn:aws:sqs:::" + big, "arn:aws:s3:::secret-bucket/*"]}]}
    grants, markers, admin, unknown = policy.resolve([("inline:hostile", doc)], ["secret-bucket", "a" * 30])
    assert {b: g["scopes"] for b, g in grants.items()} == {"secret-bucket": ["objects", "objects-prefix"],
                                                           "a" * 30: ["objects-prefix"]}
    assert (markers, admin, unknown) == ([], False, [])


# --- 2. a Resource with a wildcard before the bucket name ----------------------------------------

def user(name, groups=(), attached=(), inline=None):
    u = {"Path": "/", "UserName": name, "UserId": f"EXAMPLE-USER-{name.upper()}",
         "Arn": f"arn:aws:iam::{ACCT}:user/{name}", "CreateDate": "2026-09-01T12:00:00+00:00",
         "GroupList": list(groups), "Tags": [],
         "AttachedManagedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in attached]}
    if inline:
        u["UserPolicyList"] = [{"PolicyName": n, "PolicyDocument": d} for n, d in inline.items()]
    return u


def group(name, attached=()):
    return {"Path": "/", "GroupName": name, "GroupId": f"EXAMPLE-GROUP-{name.upper()}",
            "Arn": f"arn:aws:iam::{ACCT}:group/{name}", "CreateDate": "2026-09-01T12:00:00+00:00",
            "AttachedManagedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in attached]}


def with_iam(users=(), groups=()):
    def apply(data):
        data["UserDetailList"], data["GroupDetailList"] = list(users), list(groups)
    return apply


def uid(name):
    return f"aws:iam_user:arn:aws:iam::{ACCT}:user/{name}"


def gid(name):
    return f"aws:iam_group:arn:aws:iam::{ACCT}:group/{name}"


def read(resource):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": resource}]}


def scopes(store, name):
    return {e["dst"]: e["attrs"]["scopes"] for e in store.edges(uid(name), "has_permission")}


def test_resource_with_a_wildcard_before_the_bucket_name_reaches_the_bucket_at_the_scope_its_key_gives(tmp_path):
    scope = policy._bucket_scope
    # The written-out form, and the same Resource with a wildcard in a field before the name.
    # Since slice 8k a wildcard that can take in the "/" and a key reaches objects as well: one at
    # the end of the name every object, and one in a Resource of no fields those whose key ends so.
    for name, alone in (("arn:aws:s3:::secret-bucket", ("bucket",)), ("arn:*:s3:::secret-bucket", ("bucket",)),
                        ("arn:aws:s3:*:*:secret-bucket", ("bucket",)), ("arn:aws:*:::secret-bucket", ("bucket",)),
                        ("arn:?ws:s3:::secret-bucket", ("bucket",)), ("*:secret-bucket", ("bucket", "objects-prefix")),
                        ("*secret-bucket", ("bucket", "objects-prefix")), ("arn:*:s3:::secret-*", ("bucket-and-objects",)),
                        ("**", ("bucket-and-objects",))):
        assert scope(name, "secret-bucket") == alone, name
        assert scope(name + "/*", "secret-bucket") == ("objects",), name
        assert scope(name + "/reports/*", "secret-bucket") == ("objects-prefix",), name
    assert scope("*", "secret-bucket") == ("bucket-and-objects",)
    # Controls: another bucket, another service, and a head that is not the whole ARN.
    for resource in ("arn:*:s3:::other-bucket/*", "arn:*:s3:::secret-bucket-2/*", "arn:*:s3:::secret/*",
                     f"arn:aws:iam::{ACCT}:role/secret-bucket", f"arn:aws:iam::{ACCT}:role/*",
                     "arn:aws:sqs:::secret-bucket/*", "arn:aws:sqs:::secret-bucket", "secret-bucket/*", "arn:*:s3:::/*",
                     "arn:aws:s3::secret-bucket/*", "/*", ""):
        assert scope(resource, "secret-bucket") == (), resource
    # Through the collector: the grant gives the edge the written-out form gives, to that bucket only.
    finance = FINANCE.rsplit(":", 1)[1]
    store, _ = build(tmp_path, edit_iam=with_iam(users=[
        user("any-partition", inline={"read": read(f"arn:*:s3:::{finance}/*")}),
        user("written-out", inline={"read": read(f"arn:aws:s3:::{finance}/*")}),
        user("another-service", inline={"read": read(f"arn:*:sqs:::{finance}/*")})]))
    assert scopes(store, "any-partition") == scopes(store, "written-out") == {FINANCE: ["objects"]}
    assert scopes(store, "another-service") == {}


# --- 3. a feed record that cannot be read --------------------------------------------------------

def model(tmp_path):
    db = tmp_path / "m.db"
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", SNAPSHOT_AT, "--aws-iam", str(FX / "aws/iam.json"),
                "--aws-buckets", str(FX / "aws/s3-buckets.json"), "--aws-tags", str(FX / "aws/s3-tags.json"),
                "--k8s", str(FX / "k8s/state.json"), "--ai", str(FX / "ai/inventory.json")]) == 0
    return db


def alert(minute):
    a = find_event(lambda e: e.get("rule") == "Read service account token")
    a["time"] = f"2026-11-14T10:{minute:02d}:00Z"
    a.pop("uuid", None)
    return a


def audit(username):
    return {"apiVersion": "audit.k8s.io/v1", "kind": "Event", "auditID": f"audit-{username}",
            "stage": "ResponseComplete", "verb": "get", "user": {"username": username},
            "objectRef": {"resource": "pods", "namespace": "agents", "name": "sentinel-agent-7d9f"},
            "requestReceivedTimestamp": "2026-11-14T10:02:00Z", "responseStatus": {"code": 200}}


def watch(db, tmp_path, lines, capsys):
    feed = tmp_path / "feed.ndjson"
    feed.write_text("".join((line if isinstance(line, str) else json.dumps(line)) + "\n" for line in lines))
    capsys.readouterr()
    code = cli(["watch", "--db", str(db), "--now", NOW, "--input", str(feed)])
    return code, capsys.readouterr().err


def stored(db, raw):
    return Store(str(db)).has_event(events.parse(copy.deepcopy(raw), "lab")[0]["event_id"])


def test_record_with_a_field_of_the_wrong_type_is_skipped_and_the_next_record_is_read(tmp_path, capsys):
    db = model(tmp_path)
    identity = iam_event("PutRolePolicy")
    identity.update(eventID="identity-a-string", userIdentity="root")
    before, between, after = alert(1), alert(2), alert(3)
    code, err = watch(db, tmp_path, [before, identity, between, audit(7), after], capsys)
    assert code == 0 and "Traceback" not in err
    assert "records read 5, duplicates 0, skipped 2" in err, err
    assert err.count("skipped a record: aws\\.cloudtrail record: ") == 1
    assert err.count("skipped a record: k8s\\.audit record: ") == 1
    assert all(stored(db, a) for a in (before, between, after))
    assert Store(str(db)).counters()["unparseable"] == 2
    # Control: the audit record with a name that is text is read, not skipped.
    good = audit("system:serviceaccount:agents:sentinel-agent")
    code, err = watch(db, tmp_path, [good], capsys)
    assert code == 0 and "records read 1, duplicates 0, skipped 0" in err and stored(db, good)


def test_line_with_a_number_too_long_to_read_is_skipped_and_the_next_record_is_read(tmp_path, capsys):
    db = model(tmp_path)
    before, after = alert(1), alert(2)
    long_number = json.dumps(alert(3))[:-1] + ', "n": ' + "1" * 5000 + "}"
    code, err = watch(db, tmp_path, [before, long_number, after], capsys)
    assert code == 0 and "Traceback" not in err
    assert "records read 2, duplicates 0, skipped 1" in err and err.count("skipped a line that is not JSON") == 1, err
    assert stored(db, before) and stored(db, after)
    # Control: the same line with a number Python reads is a record.
    code, err = watch(db, tmp_path, [long_number.replace("1" * 5000, "1" * 40)], capsys)
    assert code == 0 and "records read 1, duplicates 0, skipped 0" in err


def test_change_record_whose_policy_document_cannot_be_read_leaves_it_unknown_and_the_next_record_is_read(
        tmp_path, capsys):
    role = CONTROL_ROLE

    def put(doc):
        ev = iam_event("PutRolePolicy")
        ev.update(eventID=f"put-{len(doc)}", eventTime="2026-11-14T10:05:00Z")
        ev["requestParameters"].update(roleName="finance-reports", policyName="from-the-feed", policyDocument=doc)
        return ev

    readable = json.dumps(read("arn:aws:s3:::example-agent-kb/*"))
    for name, doc in (("number", readable[:-1] + ', "n": ' + "1" * 5000 + "}"),
                      ("nested", '{"Statement": ' + "[" * 100000 + "]" * 100000 + "}")):
        (tmp_path / name).mkdir()
        db = model(tmp_path / name)
        after = alert(6)
        code, err = watch(db, tmp_path, [put(doc), after], capsys)
        assert code == 0 and "Traceback" not in err and "records read 2, duplicates 0, skipped 0" in err, (name, err)
        assert stored(db, after)
        attrs = Store(str(db)).entity(role)["attrs"]
        # A document that was not read is not an empty one: the role names it as unknown.
        assert attrs["inline_policies"]["from-the-feed"] is None, name
        assert "inline:from-the-feed" in attrs["unknown_policy_documents"], name
    # Control: the same record with a document that can be read gives the role its grant.
    (tmp_path / "control").mkdir()
    db = model(tmp_path / "control")
    code, err = watch(db, tmp_path, [put(readable)], capsys)
    assert code == 0
    store = Store(str(db))
    assert store.entity(role)["attrs"]["inline_policies"]["from-the-feed"] == json.loads(readable)
    assert "inline:from-the-feed" not in store.entity(role)["attrs"]["unknown_policy_documents"]
    assert KB in [e["dst"] for e in store.edges(role, "has_permission")]


# --- 4. a file that cannot be read ---------------------------------------------------------------

UNREADABLE = {
    "not-utf-8": b'{"RoleDetailList": [], "Policies": [], "note": "caf\xe9"}',
    "nested-too-deep": b'{"RoleDetailList": [], "Policies": [], "deep": ' + b"[" * 100000 + b"]" * 100000 + b"}",
    "number-too-long": b'{"RoleDetailList": [], "Policies": [], "n": ' + b"1" * 5000 + b"}",
}
# The same bytes in a form that can be read, so only the unreadable part differs.
READABLE = {
    "not-utf-8": UNREADABLE["not-utf-8"].replace(b"\xe9", b"e"),
    "nested-too-deep": UNREADABLE["nested-too-deep"].replace(b"[" * 100000 + b"]" * 100000, b"[]"),
    "number-too-long": UNREADABLE["number-too-long"].replace(b"1" * 5000, b"1"),
}


def aws_export(directory, exported_at, iam=None, manifest_bytes=None):
    """An AWS export directory in the form the export command writes: three files and a manifest
    that names each with its SHA-256."""
    directory.mkdir(exist_ok=True)
    files = {"iam.json": (FX / "aws" / "iam-wide.json").read_bytes() if iam is None else iam,
             "s3-buckets.json": (FX / "aws" / "s3-buckets.json").read_bytes(),
             "s3-tags.json": (FX / "aws" / "s3-tags.json").read_bytes()}
    for name, data in files.items():
        (directory / name).write_bytes(data)
    m = {"format": manifest.FORMAT, "kind": "aws", "exported_at": exported_at, "account_id": ACCT,
         "files": {name: manifest.sha256(data) for name, data in files.items()}, "not_evaluated": {}}
    (directory / "aws-manifest.json").write_bytes(json.dumps(m).encode() if manifest_bytes is None else manifest_bytes)
    return directory


def ingest_export(db, directory, capsys):
    capsys.readouterr()
    code = cli(["ingest", "--db", str(db), "--now", NOW, "--aws-export", str(directory)])
    out = capsys.readouterr()
    return code, out.out, out.err


def model_state(db):
    store = Store(str(db))
    return (sorted(e["id"] for e in store.entities()), sorted((f["rule_id"], f["status"]) for f in store.findings()))


@pytest.mark.parametrize("case", sorted(UNREADABLE))
def test_data_file_that_cannot_be_read_fails_its_source_and_ingest_exits_2(tmp_path, capsys, case):
    db = tmp_path / "m.db"
    assert ingest_export(db, aws_export(tmp_path / "first", SNAPSHOT_AT), capsys)[0] == 0
    before = model_state(db)
    assert before[0] and Store(str(db)).source("aws.state")["status"] == "ok"
    # The file's bytes are the ones its manifest names, so only reading it can refuse it.
    code, out, err = ingest_export(db, aws_export(tmp_path / "bad", LATER, iam=UNREADABLE[case]), capsys)
    assert code == 2 and "Traceback" not in err, err
    assert err.count("collector failed: aws iam: ") == 1 and "iam.json" in err and "marked stale" in err
    source = Store(str(db)).source("aws.state")
    assert source["status"] == "failed" and source["error"].startswith("aws iam: ")
    # Nothing was written or swept: a file that cannot be read is not an empty account.
    assert model_state(db) == before
    # Control: the same bytes without the part that cannot be read reach the shape check, which
    # names what the file lacks; the read itself no longer fails.
    (tmp_path / "control").mkdir()
    db2 = tmp_path / "control" / "m.db"
    code, out, err = ingest_export(db2, aws_export(tmp_path / "good", LATER, iam=READABLE[case]), capsys)
    assert code == 0 and "collector failed" not in err, err
    assert Store(str(db2)).source("aws.state")["status"] == "ok"


@pytest.mark.parametrize("case", sorted(UNREADABLE))
def test_manifest_that_cannot_be_read_fails_its_source_and_ingest_exits_2(tmp_path, capsys, case):
    db = tmp_path / "m.db"
    assert ingest_export(db, aws_export(tmp_path / "first", SNAPSHOT_AT), capsys)[0] == 0
    before = model_state(db)
    code, out, err = ingest_export(db, aws_export(tmp_path / "bad", LATER, manifest_bytes=UNREADABLE[case]), capsys)
    assert code == 2 and "Traceback" not in err, err
    assert err.count("collector failed: aws export in ") == 1 and "no readable aws-manifest.json" in err
    source = Store(str(db)).source("aws.state")
    assert source["status"] == "failed" and "no readable aws-manifest.json" in source["error"]
    assert model_state(db) == before
    # Control: the same bytes without the part that cannot be read are read, and then refused as
    # JSON that is not a manifest, in other words.
    code, out, err = ingest_export(db, aws_export(tmp_path / "plain", LATER, manifest_bytes=READABLE[case]), capsys)
    assert code == 2 and "is not a codeguardian.export/v1 aws manifest" in err and "no readable" not in err


# --- 5. an IAM export without a user or a group list ---------------------------------------------

def again(tmp_path, pipe, edit, at=LATER):
    """The fixture export with an edit, sent as a later snapshot."""
    data = json.loads((FX / "aws" / "iam-wide.json").read_text())
    edit(data)
    path = tmp_path / "later-iam.json"
    path.write_text(json.dumps(data))
    pipe.clock.set(at)
    pipe.snapshot(aws=(path, FX / "aws" / "s3-buckets.json", FX / "aws" / "s3-tags.json"), at=at)


def flagged(store, rule_id):
    return sorted(f["primary_entity"] for f in store.findings(status="open", rule_id=rule_id))


def statuses(store, rule_id):
    return sorted(f["status"] for f in store.findings(rule_id=rule_id))


def aws_line(store):
    return next(line for line in render.sources(store, NOW) if line.startswith("- source aws.state"))


def test_iam_export_without_a_user_list_keeps_the_users_and_their_findings_open(tmp_path):
    first = with_iam(users=[user("ops-admin", attached=[ADMIN]), user("kb-reader", inline={"read": read(
        "arn:aws:s3:::example-agent-kb/*")})], groups=[group("staff")])

    def lacking(data):
        first(data)
        del data["UserDetailList"]
        # A role the export leaves out of a list it does hold is still gone.
        data["RoleDetailList"] = [r for r in data["RoleDetailList"] if r["RoleName"] != "finance-reports"]

    store, pipe = build(tmp_path, edit_iam=first)
    assert flagged(store, "POST-IAM-004") == [uid("ops-admin")] and store.entity(CONTROL_ROLE) is not None
    again(tmp_path, pipe, lacking)
    assert store.entity(uid("ops-admin")) is not None and store.entity(uid("kb-reader")) is not None
    assert flagged(store, "POST-IAM-004") == [uid("ops-admin")] and statuses(store, "POST-IAM-004") == ["open"]
    assert scopes(store, "kb-reader") == {KB: ["objects"]} and FINANCE in scopes(store, "ops-admin")
    # The users were kept, not read: the entity keeps the time of the snapshot that held it, and
    # the source line says the list is not in the export.
    assert store.entity(uid("ops-admin"))["last_seen"] < store.entity(gid("staff"))["last_seen"]
    assert aws_line(store).endswith("; not evaluated: IAM users \\(not in the export\\)."), aws_line(store)
    assert store.entity(CONTROL_ROLE) is None
    # Control: an export that holds the list, empty, says there are no users.
    store, pipe = build(tmp_path, edit_iam=first)
    again(tmp_path, pipe, lambda data: (first(data), data.update(UserDetailList=[])))
    assert store.entity(uid("ops-admin")) is None and store.entity(uid("kb-reader")) is None
    assert flagged(store, "POST-IAM-004") == [] and statuses(store, "POST-IAM-004") == ["resolved"]
    assert "not in the export" not in aws_line(store)


def test_iam_export_without_a_group_list_keeps_the_groups_and_what_their_members_hold(tmp_path):
    first = with_iam(users=[user("alice", groups=["admins"])], groups=[group("admins", attached=[ADMIN])])

    def lacking(data):
        first(data)
        del data["GroupDetailList"]

    store, pipe = build(tmp_path, edit_iam=first)
    assert flagged(store, "POST-IAM-004") == [uid("alice")] and flagged(store, "POST-IAM-005") == []
    again(tmp_path, pipe, lacking)
    assert store.entity(gid("admins")) is not None and store.entity(uid("alice")) is not None
    assert flagged(store, "POST-IAM-004") == [uid("alice")] and statuses(store, "POST-IAM-004") == ["open"]
    assert flagged(store, "POST-IAM-005") == []
    assert store.entity(gid("admins"))["last_seen"] < store.entity(uid("alice"))["last_seen"]
    assert aws_line(store).endswith("; not evaluated: IAM groups \\(not in the export\\), access keys of 1 IAM user"
                                    " \\(not in this export\\)."), aws_line(store)
    assert KEPT_ADMIN not in kept_notes(store, "alice")
    # Control: an export that holds the list, empty, says there are no groups, so the group is
    # gone and what its member holds through it is no longer known. Since slice 6j POST-IAM-004
    # stays open with a note while it is not known (before, it resolved).
    store, pipe = build(tmp_path, edit_iam=first)
    again(tmp_path, pipe, lambda data: (first(data), data.update(GroupDetailList=[])))
    assert store.entity(gid("admins")) is None and store.entity(uid("alice")) is not None
    assert flagged(store, "POST-IAM-004") == [uid("alice")] and flagged(store, "POST-IAM-005") == [uid("alice")]
    assert KEPT_ADMIN in kept_notes(store, "alice")


# Slice 6j: a user's admin_wildcard that is not True beside a document or statement not read is not
# known (UNKNOWN_ATTRS), so an open POST-IAM-004 stays open with this note.
KEPT_ADMIN = ("not evaluated: admin_wildcard not known in the model; the finding is kept open from the last time the"
              " rule could be evaluated")


def kept_notes(store, name):
    return [n for f in store.findings(rule_id="POST-IAM-004") if f["primary_entity"] == uid(name) for n in f["notes"]]


# The review of this slice: a user that rests on a list the export does not hold says so, and a
# user that was kept is read again against the snapshot's policies.
OPS = f"arn:aws:iam::{ACCT}:policy/ops-access"
EVERYTHING = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
ONE_BUCKET = read("arn:aws:s3:::example-agent-kb/*")
THIRD = "2026-11-14T10:25:00Z"
# The time is that of the first snapshot (SNAPSHOT_AT), as the model writes a time.
USERS_KEPT = "IAM users (UserDetailList) not in the export: this user was last read at 2026-11-14T09:55:00.000000Z"
GROUPS_KEPT = ("IAM groups (GroupDetailList) not in the export: the groups of this user were last read at"
               " 2026-11-14T09:55:00.000000Z")


def account(document, users, groups, lacking=None):
    """The users and groups, the managed policy OPS with this document, and one list left out."""
    def edit(data):
        with_iam(users, groups)(data)
        data["Policies"].append({"PolicyName": "ops-access", "Arn": OPS, "PolicyVersionList": [
            {"Document": document, "VersionId": "v1", "IsDefaultVersion": True}]})
        if lacking:
            del data[lacking]
    return edit


def marks(store, name):
    return store.entity(uid(name))["attrs"]["not_evaluated"]


def test_user_read_against_a_group_list_the_export_lacks_says_so_until_the_list_is_read_again(tmp_path):
    # bob is in no group; his own policy reads one bucket.
    who = ([user("alice", groups=["ops"]), user("bob", inline={"read": ONE_BUCKET})], [group("ops", attached=[OPS])])
    for before, after, open_after in ((EVERYTHING, ONE_BUCKET, []), (ONE_BUCKET, EVERYTHING, [uid("alice")])):
        store, pipe = build(tmp_path, edit_iam=account(before, *who))
        assert flagged(store, "POST-IAM-004") == ([] if open_after else [uid("alice")])
        assert statuses(store, "POST-IAM-006") == []
        again(tmp_path, pipe, account(after, *who, lacking="GroupDetailList"))
        # The kept group's documents count: admin_wildcard follows the policy as it is now. Where
        # it is no longer True, the group's own attachments were not read, so whether alice holds
        # every action is not known: since slice 6j the open finding stays open with a note.
        assert flagged(store, "POST-IAM-004") == [uid("alice")]
        assert (KEPT_ADMIN in kept_notes(store, "alice")) is not bool(open_after)
        assert store.entity(uid("alice"))["attrs"]["admin_wildcard"] is bool(open_after)
        assert (KB in scopes(store, "alice"), FINANCE in scopes(store, "alice")) == (True, bool(open_after))
        # The group's own attachments were not read, and alice says so.
        assert marks(store, "alice") == [GROUPS_KEPT] and flagged(store, "POST-IAM-006") == [uid("alice")]
        # A user in no group rests on no group, though the model keeps one.
        assert store.entity(gid("ops")) is not None and marks(store, "bob") == []
        # The list is read again: the line goes and the finding resolves.
        again(tmp_path, pipe, account(after, *who), at=THIRD)
        assert marks(store, "alice") == [] and statuses(store, "POST-IAM-006") == ["resolved"]
        assert flagged(store, "POST-IAM-004") == open_after and KEPT_ADMIN not in kept_notes(store, "alice")
        # Control: the same change in an export that holds the list marks no one.
        store, pipe = build(tmp_path, edit_iam=account(before, *who))
        again(tmp_path, pipe, account(after, *who))
        assert flagged(store, "POST-IAM-004") == open_after and statuses(store, "POST-IAM-006") == []
        assert marks(store, "alice") == [] and marks(store, "bob") == []


def test_user_kept_without_a_user_list_is_read_again_and_says_so_until_the_list_is_read_again(tmp_path):
    who = ([user("alice", attached=[OPS])], [group("staff")])
    store, pipe = build(tmp_path, edit_iam=account(ONE_BUCKET, *who))
    assert flagged(store, "POST-IAM-004") == [] and statuses(store, "POST-IAM-006") == []
    assert scopes(store, "alice") == {KB: ["objects"]}
    again(tmp_path, pipe, account(EVERYTHING, *who, lacking="UserDetailList"))
    # Her attachment is the one the model kept; the document is this snapshot's.
    assert store.entity(uid("alice"))["attrs"]["admin_wildcard"] is True and FINANCE in scopes(store, "alice")
    assert flagged(store, "POST-IAM-004") == [uid("alice")]
    assert marks(store, "alice") == [USERS_KEPT] and flagged(store, "POST-IAM-006") == [uid("alice")]
    assert store.entity(uid("alice"))["last_seen"] < store.entity(gid("staff"))["last_seen"]
    # The list is read again: the line goes and the finding resolves.
    again(tmp_path, pipe, account(EVERYTHING, *who), at=THIRD)
    assert marks(store, "alice") == [] and statuses(store, "POST-IAM-006") == ["resolved"]
    assert flagged(store, "POST-IAM-004") == [uid("alice")]
    # Control: the same change in an export that holds the list opens the same finding, unmarked.
    store, pipe = build(tmp_path, edit_iam=account(ONE_BUCKET, *who))
    again(tmp_path, pipe, account(EVERYTHING, *who))
    assert flagged(store, "POST-IAM-004") == [uid("alice")] and statuses(store, "POST-IAM-006") == []
    assert marks(store, "alice") == []


# The second review of this slice: both lists left out of one export, a list read more than once
# before it is left out, and a user in a group the model never read beside a group it kept.
FOURTH, FIFTH = "2026-11-14T10:27:00Z", "2026-11-14T10:29:00Z"


def kept_at(line, when):
    """The line, with the time the model last read the list."""
    return line.replace("2026-11-14T09:55:00.000000Z", when)


def test_user_with_both_lists_left_out_says_each_with_its_last_read_and_each_line_goes_with_its_list(tmp_path):
    who = ([user("alice", groups=["ops"]), user("bob", inline={"read": ONE_BUCKET})], [group("ops", attached=[OPS])])

    def both(data):
        account(ONE_BUCKET, *who)(data)
        del data["UserDetailList"], data["GroupDetailList"]

    for lacking in (True, False):
        # Read twice, so the first read (09:55) and the last (10:20) differ.
        store, pipe = build(tmp_path, edit_iam=account(EVERYTHING, *who))
        again(tmp_path, pipe, account(EVERYTHING, *who))
        assert flagged(store, "POST-IAM-004") == [uid("alice")]
        again(tmp_path, pipe, both if lacking else account(ONE_BUCKET, *who), at=THIRD)
        # The kept group's policy is this export's, narrowed. With the lists read, POST-IAM-004
        # resolves. With them left out, whether alice holds every action is not known: since
        # slice 6j it stays open with a note (before, it resolved either way).
        assert flagged(store, "POST-IAM-004") == ([uid("alice")] if lacking else [])
        assert (KEPT_ADMIN in kept_notes(store, "alice")) is lacking
        if not lacking:
            # Control: an export that holds both lists marks no one.
            assert marks(store, "alice") == [] and marks(store, "bob") == []
            assert statuses(store, "POST-IAM-006") == []
            continue
        # Each line names its list and the time the model last read it, not the first.
        last = "2026-11-14T10:20:00.000000Z"
        users, groups = kept_at(USERS_KEPT, last), kept_at(GROUPS_KEPT, last)
        assert marks(store, "alice") == [groups, users] and marks(store, "bob") == [users]
        assert flagged(store, "POST-IAM-006") == [uid("alice"), uid("bob")]
        # The user list is read again, the group list is not: only the group line stays.
        again(tmp_path, pipe, account(ONE_BUCKET, *who, lacking="GroupDetailList"), at=FOURTH)
        assert marks(store, "alice") == [groups] and marks(store, "bob") == []
        assert flagged(store, "POST-IAM-006") == [uid("alice")]
        assert flagged(store, "POST-IAM-004") == [uid("alice")] and KEPT_ADMIN in kept_notes(store, "alice")
        # Both lists are read again: no line, and POST-IAM-006 resolves on both, and POST-IAM-004.
        again(tmp_path, pipe, account(ONE_BUCKET, *who), at=FIFTH)
        assert marks(store, "alice") == [] and statuses(store, "POST-IAM-006") == ["resolved", "resolved"]
        assert statuses(store, "POST-IAM-004") == ["resolved"] and KEPT_ADMIN not in kept_notes(store, "alice")


def test_user_in_a_kept_group_and_in_a_group_never_read_says_both(tmp_path):
    first = account(EVERYTHING, [user("alice", groups=["ops"])], [group("ops", attached=[OPS])])
    # The next export has no group list, and alice is now in audit too, a group the model never read.
    # audit sorts before ops, so it is the first of her groups.
    for groups, line in ((["audit", "ops"], [GROUPS_KEPT]), (["audit"], [])):
        store, pipe = build(tmp_path, edit_iam=first)
        again(tmp_path, pipe, account(ONE_BUCKET, [user("alice", groups=groups)], [group("ops", attached=[OPS])],
                                      lacking="GroupDetailList"))
        attrs = store.entity(uid("alice"))["attrs"]
        # The group never read is a document not in the model, as before: POST-IAM-005 opens.
        assert attrs["unknown_policy_documents"] == ["group:audit"] and flagged(store, "POST-IAM-005") == [uid("alice")]
        # The kept group is read as the model holds it, and the line says so. Control: in the group
        # never read alone, no group of hers was kept, so she takes no line.
        assert attrs["not_evaluated"] == line
        assert flagged(store, "POST-IAM-006") == ([uid("alice")] if line else [])


# --- 6. a field of the wrong type in an export file ----------------------------------------------
# Found by the review of this slice, older than it: each of these stopped ingest half-way with a
# traceback, and the source was not marked failed, as a file that cannot be read did (part 4).

# case: (option, fixture, where in the file, a value of the wrong type there, words of the refusal)
WRONG_TYPE = {
    "aws-policy-version": ("--aws-iam", "chain/aws/iam-wide.json", ("Policies", 0, "PolicyVersionList", 0), None,
                           "an entry of PolicyVersionList is not an object"),
    "aws-tags": ("--aws-iam", "chain/aws/iam-wide.json", ("RoleDetailList", 0, "Tags"), 1.5, "Tags is not a list"),
    "k8s-containers": ("--k8s", "chain/k8s/state.json", ("items", 4, "spec", "containers"), 1.5,
                       "has containers that are not a list"),
    "k8s-container": ("--k8s", "chain/k8s/state.json", ("items", 4, "spec", "containers", 0), "sentinel-agent",
                      "has a container that is not an object"),
    "k8s-security-context": ("--k8s", "chain/k8s/state.json", ("items", 7, "spec", "containers", 0, "securityContext"),
                             "privileged", "has a bad securityContext"),
    "k8s-ports": ("--k8s", "chain/k8s/state.json", ("items", 4, "spec", "containers", 0, "ports"), 8080,
                  "has container ports that are not a list"),
    "k8s-status": ("--k8s", "chain/k8s/state.json", ("items", 8, "status"), "ready", "has a bad status"),
    "k8s-load-balancer": ("--k8s", "chain/k8s/state.json", ("items", 8, "status", "loadBalancer"), "203.0.113.10",
                          "has a bad status.loadBalancer"),
    "k8s-selector": ("--k8s", "chain/k8s/state.json", ("items", 8, "spec", "selector"), ["app=sentinel-agent"],
                     "has a bad selector"),
    "k8s-source-ranges": ("--k8s", "chain/k8s/state.json", ("items", 8, "spec", "loadBalancerSourceRanges"), 1.5,
                          "has loadBalancerSourceRanges that are not a list"),
    "github-listing": ("--github", "github/export.json", ("listing",), ["organization"], "listing must be one of"),
    "entra-member-type": ("--entra", "entra/export.json", ("groups", 0, "members", 0, "@odata.type"),
                          ["#microsoft.graph.user"], "an entry has an @odata.type that is not text"),
    "entra-owner-type": ("--entra", "entra/export.json", ("applications", 0, "owners", 0, "@odata.type"),
                         {"type": "#microsoft.graph.user"}, "an entry has an @odata.type that is not text"),
}
SOURCE_OF = {"--aws-iam": "aws.state", "--k8s": "k8s.state", "--github": "github.state", "--entra": "entra.state"}


def with_value(data, where, value):
    data = copy.deepcopy(data)
    place = data
    for key in where[:-1]:
        place = place[key]
    place[where[-1]] = value
    return data


def ingest_file(db, option, data, at, path, capsys):
    path.write_text(json.dumps(data))
    args = [option, str(path)]
    if option == "--aws-iam":
        args += ["--aws-buckets", str(FX / "aws/s3-buckets.json"), "--aws-tags", str(FX / "aws/s3-tags.json")]
    capsys.readouterr()
    code = cli(["ingest", "--db", str(db), "--now", NOW, "--at", at, *args])
    return code, capsys.readouterr().err


@pytest.mark.parametrize("case", sorted(WRONG_TYPE))
def test_export_file_with_a_field_of_the_wrong_type_fails_its_source_and_ingest_exits_2(tmp_path, capsys, case):
    option, rel, where, value, words = WRONG_TYPE[case]
    data = json.loads((FX.parent / rel).read_text())
    db = tmp_path / "m.db"
    assert ingest_file(db, option, data, SNAPSHOT_AT, tmp_path / "first.json", capsys)[0] == 0
    before = model_state(db)
    assert before[0] and Store(str(db)).source(SOURCE_OF[option])["status"] == "ok"
    code, err = ingest_file(db, option, with_value(data, where, value), LATER, tmp_path / "bad.json", capsys)
    assert code == 2 and "Traceback" not in err, err
    assert err.count("collector failed: ") == 1 and words in err, err
    assert Store(str(db)).source(SOURCE_OF[option])["status"] == "failed"
    # Nothing was written or swept: a file that cannot be read whole is not an empty source.
    assert model_state(db) == before
    # Control: the same file with the value the fixture holds there is applied.
    db2 = tmp_path / "control.db"
    assert ingest_file(db2, option, data, SNAPSHOT_AT, tmp_path / "first.json", capsys)[0] == 0
    good = with_value(data, where, GOOD[case] if case in GOOD else _at(data, where))
    code, err = ingest_file(db2, option, good, LATER, tmp_path / "good.json", capsys)
    assert code == 0 and "collector failed" not in err, err
    assert Store(str(db2)).source(SOURCE_OF[option])["status"] == "ok"


# The fixture holds no source ranges, so the control writes a list of one.
GOOD = {"k8s-source-ranges": ["0.0.0.0/0"]}


def _at(data, where):
    for key in where:
        data = data[key]
    return data


# --- 6. slice 8k: a wildcard in a Resource takes in the "/" --------------------------------------
# IAM reads "*" in a Resource as any run of characters and "?" as any one, "/" included. A Resource
# was split at its first "/" and the part before it held against the bucket's ARN, so a wildcard in
# or after the name was read as stopping at the "/": a grant read as narrower than it is.

B, BO, O, OP = "bucket", "bucket-and-objects", "objects", "objects-prefix"
APP = "arn:aws:s3:::app"
# (Resource, bucket name, the scopes at which the one reaches the other)
REACH = (
    (APP, "app", (B,)), (APP + "/*", "app", (O,)), (APP + "/reports/*", "app", (OP,)), (APP + "/*.csv", "app", (OP,)),
    # A wildcard after the name takes in the "/" and the key: the bucket and every object of it.
    (APP + "*", "app", (BO,)), (APP + "*", "apple", (BO,)), (APP + "*", "ap", ()), ("arn:aws:s3:::*", "app", (BO,)),
    (APP + "?", "app", ()), (APP + "?", "apps", (B,)), (APP + "?x", "app", (OP,)), (APP + "?x", "appx", ()),
    ("arn:aws:s3:::a*p", "app", (B, OP)), ("arn:aws:s3:::a*p", "apq", (OP,)), ("arn:aws:s3:::a*p", "bpp", ()),
    # A wildcard before a "/" reaches into the key of a bucket the part before the "/" does not name.
    ("arn:aws:s3:::*/*", "app", (O,)), ("arn:aws:s3:::*-logs/*", "app", (OP,)), ("arn:aws:s3:::*-logs/*", "app-logs", (O,)),
    ("arn:aws:s3:::app-*.csv", "app-data", (OP,)), ("arn:aws:s3:::app-*.csv", "app", ()),
    ("arn:aws:s3:::ap?/x", "app", (OP,)), ("arn:aws:s3:::ap?/x", "ap", (OP,)), ("arn:aws:s3:::ap?/x", "a", ()),
    # Every object or only some: what is left of the pattern after the bucket and the "/".
    (APP + "/", "app", ()), (APP + "/?", "app", (OP,)), (APP + "/?*", "app", (O,)), (APP + "/*?", "app", (O,)),
    (APP + "/??*", "app", (OP,)), (APP + "*??", "app", (O,)), (APP + "*?*?", "app", (O,)), (APP + "*?*?*", "app", (O,)),
    (APP + "/a*", "app", (OP,)),
    (APP + "/**", "app", (O,)), (APP + "/*/*", "app", (OP,)), (APP + "/a:b", "app", (OP,)), (APP + "/*:*", "app", (OP,)),
    # Another bucket, another letter case, another service.
    ("arn:aws:s3:::appx", "app", ()), ("arn:aws:s3:::appx/*", "app", ()), ("arn:aws:s3:::APP/*", "app", ()),
    ("arn:AWS:s3:::app/*", "app", ()), ("ARN:aws:S3:::app", "app", ()),
    ("arn:aws:sqs:::app", "app", ()), ("arn:aws:sqs:::app*", "app", ()), ("arn:aws:sqs:::*", "app", ()),
    ("arn:aws:s3-object-lambda:::app/*", "app", ()), ("arn:aws:s3-object-lambda:us-east-1:111122223333:accesspoint/app", "app", ()),
    ("arn:aws:s3:us-east-1::app", "app", ()), ("arn:aws:s3::111122223333:app", "app", ()), ("arn:aws:s3::app", "app", ()),
    # A first field other than "arn", where every other field is the bucket's. A wildcard there may stand for "arn".
    ("xrn:aws:s3:::app", "app", ()), ("xrn:aws:s3:::app/*", "app", ()), ("arn :aws:s3:::app/*", "app", ()),
    ("*rn:aws:s3:::app/*", "app", (O,)), ("?rn:aws:s3:::app", "app", (B,)),
    # A wildcard in a field before the name stays in its field: it reaches the bucket named, and no key.
    ("arn:*:s3:::app/*", "app", (O,)), ("arn:aws:s3:*:*:app*", "app", (BO,)), ("arn:*:s3:::app", "app", (B,)),
    ("arn:*:s3:::other/*", "app", ()), ("arn:*:sqs:::app/*", "app", ()), ("arn:*:*:*:*:*", "app", (BO,)),
    ("arn:*:s3:::app/a:b", "app", (OP,)), ("arn:*:s3:::app/a:b", "other", ()),
    ("arn:aws:s?:::app", "app", (B,)), ("arn:aws:s3*:::app", "app", (B,)), ("arn:aws:*3:::app/*", "app", (O,)),
    # A Resource of fewer fields has none to hold it to, so it is matched whole, as a string.
    ("*", "app", (BO,)), ("*", "odd\nname", (BO,)), ("**", "app", (BO,)), ("*??", "app", (BO,)), ("*app", "app", (B, OP)),
    ("*:app", "app", (B, OP)), ("*/x", "app", (OP,)), ("arn:aws:s3*", "app", (BO,)), ("arn:aws:s3::*", "app", (BO,)),
    ("arn:aws:sqs*", "app", ()), ("app", "app", ()), ("app/*", "app", ()), ("", "app", ()),
    # So a wildcard at its start takes in the bucket and part of a key, whatever it names after that,
    ("*other/*", "app", (OP,)), ("*:sqs:::app/*", "app", (OP,)), ("*:sqs:::app/*", "other", (OP,)),
    # until it holds five ":", which make it a Resource of six fields whose first is not "arn".
    ("*app/a:b:c:d:e", "app", (OP,)), ("*app/a:b:c:d:e:f", "app", ()),
)


def test_resource_pattern_reaches_a_bucket_and_its_objects_as_iam_reads_its_wildcards():
    for resource, bucket, reach in REACH:
        assert policy._bucket_scope(resource, bucket) == reach, (resource, bucket)
    # Each answer the code can give is in the table, and so is no reach at all.
    assert {reach for _, _, reach in REACH} == {(), (B,), (O,), (OP,), (BO,), (B, OP)}


def grant(resource, action="s3:GetObject"):
    return [("inline:p", {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]})]


def reached(resource, buckets=("app", "app-logs", "other")):
    return {b: g["scopes"] for b, g in policy.resolve(grant(resource), list(buckets))[0].items()}


def test_wildcard_in_or_after_a_bucket_name_reaches_the_objects_it_takes_in(tmp_path):
    # The three readings that were too narrow, each with the Resource it was read as beside it.
    # "arn:aws:s3:::*" was read as every bucket and no object.
    assert reached("arn:aws:s3:::*") == {"app": [BO], "app-logs": [BO], "other": [BO]}
    # "*-logs/*" was read as reaching no bucket but one named so; it reaches app/x-logs/y.
    assert reached("arn:aws:s3:::*-logs/*") == {"app": [OP], "app-logs": [O], "other": [OP]}
    # "app*" was read as the bucket alone; it reaches every object of app, and of app-logs.
    assert reached("arn:aws:s3:::app*") == {"app": [BO], "app-logs": [BO]}
    # Controls: the same three with no wildcard to take in the "/" are read as before.
    assert reached("arn:aws:s3:::app") == {"app": [B]}
    assert reached("arn:aws:s3:::app-logs/*") == {"app-logs": [O]}
    assert reached("arn:aws:s3:::app/x") == {"app": [OP]}
    # A Resource that reaches the bucket and only some of its objects says both.
    assert reached("arn:aws:s3:::a*p") == {"app": [B, OP], "app-logs": [OP]}
    assert reached(["arn:aws:s3:::other", "arn:aws:s3:::a*p", "arn:aws:s3:::app/*"]) == {
        "app": [B, O, OP], "app-logs": [OP], "other": [B]}

    # Through the collector, to the edge that carries the scopes and the finding that rests on the edge.
    # example-*.csv names no bucket, and reaches example-finance-records/q3.csv.
    def csv(pattern):
        def apply(data):
            role_entry(data, "sentinel-agent")["RolePolicyList"].append({"PolicyName": "csv-read", "PolicyDocument": read(pattern)})
            with_iam(users=[user("every-bucket", inline={"read": read("arn:aws:s3:::*")}),
                            user("by-prefix", inline={"read": read("arn:aws:s3:::example-fin*")}),
                            user("by-name", inline={"read": read("arn:aws:s3:::example-finance-records")})])(data)
        return apply

    store, _ = build(tmp_path, iam="aws/iam.json", edit_iam=csv("arn:aws:s3:::example-*.csv"))
    edges = {e["dst"]: e["attrs"] for e in store.edges(ROLE, "has_permission")}
    assert {dst: a["scopes"] for dst, a in edges.items()} == {
        KB: [B, O, OP], FINANCE: [OP], "aws:s3_bucket:arn:aws:s3:::example-web-assets": [OP]}
    assert edges[FINANCE]["resources"] == ["arn:aws:s3:::example-*.csv"] and edges[FINANCE]["policies"] == ["inline:csv-read"]
    found = store.findings(status="open", rule_id="PATH-AI-001")
    assert len(found) == 1 and found[0]["path"][-2:] == [ROLE, FINANCE]
    assert sorted(scopes(store, "every-bucket").values()) == [[BO]] * 3
    assert scopes(store, "by-prefix") == {FINANCE: [BO]} and scopes(store, "by-name") == {FINANCE: [B]}
    # Control: the same policy for files of buckets named otherwise gives no edge and no finding.
    (tmp_path / "control").mkdir()
    store, _ = build(tmp_path / "control", iam="aws/iam.json", edit_iam=csv("arn:aws:s3:::sample-*.csv"))
    assert {e["dst"]: e["attrs"]["scopes"] for e in store.edges(ROLE, "has_permission")} == {KB: [B, O]}
    assert store.findings(rule_id="PATH-AI-001") == []


def every_key(resource, bucket, keys):
    """(the bucket, every object, some object): the answer by trying the bucket's ARN and each
    key in turn, with the regular expression slice 8a's matcher replaced."""
    fields = resource.split(":", 5)
    name = policy.S3_PREFIX + bucket
    if len(fields) == 6:
        if not all(reference(f, part, False) for f, part in zip(fields, ("arn", "aws", "s3", "", ""))):
            return False, False, False
        resource, name = fields[5], bucket
    rx = re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in resource))
    hits = sum(rx.fullmatch(f"{name}/{key}") is not None for key in keys)
    return rx.fullmatch(name) is not None, hits == len(keys), hits > 0


def test_scopes_of_random_short_resources_are_those_found_by_trying_every_key():
    rng = random.Random(20261210)
    # Every key of up to five characters: one the patterns name, the "/", the ":" and one they do
    # not name. No pattern here leaves more than four characters for the key, so a key it matches
    # at all is among them, and one of five characters no pattern names is matched only by a "*".
    keys = ["".join(k) for n in range(1, 6) for k in itertools.product("a/:z", repeat=n)]
    heads = ("arn:aws:s3:::", "arn:aws:s3:::", "arn:aws:s3:::", "arn:*:s3:::", "arn:aws:s?:*:*:", "arn:aws:sqs:::",
             "arn:aws:s3::", "arn:aws:s3*", "*:", "*", "")
    seen = {}
    for _ in range(600):
        bucket = rng.choice(("a", "aa"))
        tail = "".join(rng.choice("aa/:**??") for _ in range(rng.randrange(0, 5)))
        if rng.random() < 0.6:
            tail = (bucket + tail)[:4]
        resource = rng.choice(heads) + tail
        whole, every, some = every_key(resource, bucket, keys)
        want = (BO,) if whole and every else ((B,) if whole else ()) + ((O,) if every else (OP,) if some else ())
        assert policy._bucket_scope(resource, bucket) == want, (resource, bucket)
        seen[want] = seen.get(want, 0) + 1
    # Every answer was compared, each more than a few times.
    assert set(seen) == {(), (B,), (O,), (OP,), (BO,), (B, OP)} and min(seen.values()) >= 15, seen


# What the unchanged resolver (dc05394) gave for every principal of every AWS IAM fixture, on the
# three buckets of the fixtures: printed by it, not written by hand.
SCOPES_BEFORE = {
    'chain/aws/iam-trust-unread.json:role/deployer': {"example-agent-kb": ["bucket-and-objects"], "example-finance-records": ["bucket-and-objects"], "example-web-assets": ["bucket-and-objects"]},
    'chain/aws/iam-trust-unread.json:role/finance-reports': {"example-finance-records": ["bucket", "objects", "objects-prefix"]},
    'chain/aws/iam-trust-unread.json:role/sentinel-agent': {"example-agent-kb": ["bucket", "objects"], "example-finance-records": ["objects"], "example-web-assets": ["objects"]},
    'chain/aws/iam-wide.json:role/deployer': {"example-agent-kb": ["bucket-and-objects"], "example-finance-records": ["bucket-and-objects"], "example-web-assets": ["bucket-and-objects"]},
    'chain/aws/iam-wide.json:role/finance-reports': {"example-finance-records": ["bucket", "objects", "objects-prefix"]},
    'chain/aws/iam-wide.json:role/sentinel-agent': {"example-agent-kb": ["bucket", "objects"], "example-finance-records": ["objects"], "example-web-assets": ["objects"]},
    'chain/aws/iam.json:role/deployer': {"example-agent-kb": ["bucket-and-objects"], "example-finance-records": ["bucket-and-objects"], "example-web-assets": ["bucket-and-objects"]},
    'chain/aws/iam.json:role/finance-reports': {"example-finance-records": ["bucket", "objects", "objects-prefix"]},
    'chain/aws/iam.json:role/sentinel-agent': {"example-agent-kb": ["bucket", "objects"]},
    'oidc/iam-trust-unread.json:role/docs-preview': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam-trust-unread.json:role/infra-deploy': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam-trust-unread.json:role/org-assets': {"example-web-assets": ["bucket", "objects"]},
    'oidc/iam-trust-unread.json:role/payments-deploy': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam-trust-unread.json:role/payments-release': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam-trust-unread.json:role/web-deploy': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam.json:role/docs-preview': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam.json:role/infra-deploy': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam.json:role/org-assets': {"example-web-assets": ["bucket", "objects"]},
    'oidc/iam.json:role/payments-deploy': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam.json:role/payments-release': {"example-finance-records": ["bucket", "objects"]},
    'oidc/iam.json:role/web-deploy': {"example-finance-records": ["bucket", "objects"]},
}

# The same for every Resource written anywhere in the fixtures, the feed's policy documents
# included, on each of the three buckets in turn: what the unchanged _bucket_scope gave.
RESOURCES_BEFORE = {
    '*': ('bucket-and-objects', 'bucket-and-objects', 'bucket-and-objects'),
    'arn:aws:iam::111122223333:role/sentinel-agent': (None, None, None),
    'arn:aws:s3:::example-*/*': ('objects', 'objects', 'objects'),
    'arn:aws:s3:::example-agent-kb': ('bucket', None, None),
    'arn:aws:s3:::example-agent-kb/*': ('objects', None, None),
    'arn:aws:s3:::example-finance-records': (None, 'bucket', None),
    'arn:aws:s3:::example-finance-records/*': (None, 'objects', None),
    'arn:aws:s3:::example-finance-records/exports/*': (None, 'objects-prefix', None),
    'arn:aws:s3:::example-web-assets': (None, None, 'bucket'),
    'arn:aws:s3:::example-web-assets/*': (None, None, 'objects'),
}


def resources_in(value):
    """Every Resource in a parsed fixture, and in a policy document it holds as a string."""
    if isinstance(value, dict):
        for key, inner in value.items():
            if key == "Resource":
                yield from ([inner] if isinstance(inner, str) else inner)
            yield from resources_in(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from resources_in(inner)
    elif isinstance(value, str) and '"Resource"' in value:
        yield from resources_in(json.loads(value))


def test_every_scope_the_fixtures_produce_is_what_it_was_before_slice_8k():
    root = FX.parent
    buckets = sorted(b["Name"] for b in json.loads((FX / "aws/s3-buckets.json").read_text())["Buckets"])
    assert buckets == ["example-agent-kb", "example-finance-records", "example-web-assets"]
    files, now = [], {}
    for path in sorted(root.rglob("*.json")):
        data = json.loads(path.read_text())
        if not (isinstance(data, dict) and "RoleDetailList" in data):
            continue
        files.append(str(path.relative_to(root)))
        managed = {p["Arn"]: next(v["Document"] for v in p["PolicyVersionList"] if v["IsDefaultVersion"])
                   for p in data.get("Policies", [])}
        groups = {g["GroupName"]: g for g in data.get("GroupDetailList", [])}
        for kind, name, inline in (("role", "RoleName", "RolePolicyList"), ("user", "UserName", "UserPolicyList")):
            for entry in data.get(f"{kind.capitalize()}DetailList", []):
                holders = [(entry, inline)] + [(groups[g], "GroupPolicyList") for g in entry.get("GroupList", [])]
                pols = [(f"{n}:inline:{p['PolicyName']}", p["PolicyDocument"])
                        for n, (holder, key) in enumerate(holders) for p in holder.get(key, [])]
                pols += [(f"{n}:{a['PolicyArn']}", managed.get(a["PolicyArn"]))
                         for n, (holder, _) in enumerate(holders) for a in holder.get("AttachedManagedPolicies", [])]
                grants = policy.resolve(pols, buckets)[0]
                now[f"{files[-1]}:{kind}/{entry[name]}"] = {b: g["scopes"] for b, g in grants.items()}
    assert files == ["chain/aws/iam-trust-unread.json", "chain/aws/iam-wide.json", "chain/aws/iam.json",
                     "oidc/iam-dead.json", "oidc/iam-trust-unread.json", "oidc/iam.json"]
    # Slice 6k's fixture is oidc/iam.json with one trust policy changed: the same scopes.
    dead = {k: v for k, v in now.items() if k.startswith("oidc/iam-dead.json:")}
    assert {k.replace("iam-dead.json", "iam.json", 1): v for k, v in dead.items()} == {
        k: v for k, v in now.items() if k.startswith("oidc/iam.json:")}
    assert {k: v for k, v in now.items() if k not in dead} == SCOPES_BEFORE
    written, in_feed = set(), set()
    for path in sorted(p for p in root.rglob("*") if p.suffix in (".json", ".ndjson")):
        for text in (path.read_text().splitlines() if path.suffix == ".ndjson" else [path.read_text()]):
            found = set(resources_in(json.loads(text))) if text.strip() else set()
            written |= found
            in_feed |= found if path.suffix == ".ndjson" else set()
    assert in_feed == {"arn:aws:s3:::example-*/*"} and written == set(RESOURCES_BEFORE)
    for resource, before in RESOURCES_BEFORE.items():
        assert tuple(policy._bucket_scope(resource, b) for b in buckets) == tuple((b,) if b else () for b in before), resource
    # Control: the comparison is of real answers, and a wider reading of one Resource would show in it.
    assert sum(len(v) for k, v in now.items() if k not in dead) == 31
    assert {s for g in now.values() for v in g.values() for s in v} == {B, BO, O, OP}
    wide = policy.resolve(grant("arn:aws:s3:::example-finance-records*"), buckets)[0]
    assert {b: g["scopes"] for b, g in wide.items()} == {"example-finance-records": [BO]} != now["chain/aws/iam.json:role/finance-reports"]
