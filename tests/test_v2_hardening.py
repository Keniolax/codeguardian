"""Slice 8a: input that is hostile or broken must cost little and must never read as a clean
environment. A wildcard pattern from a policy file is matched in bounded steps; a Resource with
a wildcard before the bucket name still reaches the bucket; a feed record or a file that cannot
be read is counted as that and the rest is read; an IAM export without a user or group list
keeps the users and groups the model holds. Everything here is written by hand."""

import copy
import json
import random
import re

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import policy, render
from codeguardian.v2.collectors import events, manifest
from codeguardian.v2.store import Store
from v2_helpers import ACCT, CONTROL_ROLE, FINANCE, FX, KB, NOW, SNAPSHOT_AT, build, find_event, iam_event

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
    assert policy._bucket_scope("arn:aws:s3:::Secret-*", "Secret-bucket") == "bucket"
    assert policy._bucket_scope("arn:aws:s3:::secret-*", "Secret-bucket") is None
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


def test_hostile_pattern_of_many_wildcards_is_scanned_in_bounded_steps():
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
    assert policy._bucket_scope(big, "secret-bucket") is None
    assert policy._bucket_scope("arn:aws:s3:::" + big + "/*", "secret-bucket") is None
    assert not policy.trusts_service_account(["StringLike:" + big], "agents", "a" * 30)
    doc = {"Statement": [{"Effect": "Allow", "Action": [big, "s3:GetObject"],
                          "Resource": [big, "arn:aws:s3:::" + big, "arn:aws:s3:::secret-bucket/*"]}]}
    grants, markers, admin, unknown = policy.resolve([("inline:hostile", doc)], ["secret-bucket", "a" * 30])
    assert sorted(grants) == ["secret-bucket"] and grants["secret-bucket"]["scopes"] == ["objects"]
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
    for name in ("arn:aws:s3:::secret-bucket", "arn:*:s3:::secret-bucket", "arn:aws:s3:*:*:secret-bucket",
                 "arn:aws:*:::secret-bucket", "*:secret-bucket", "*secret-bucket", "arn:*:s3:::secret-*",
                 "arn:?ws:s3:::secret-bucket", "**"):
        assert scope(name, "secret-bucket") == "bucket", name
        assert scope(name + "/*", "secret-bucket") == "objects", name
        assert scope(name + "/reports/*", "secret-bucket") == "objects-prefix", name
    assert scope("*", "secret-bucket") == "bucket-and-objects"
    # Controls: another bucket, another service, and a head that is not the whole ARN.
    for resource in ("arn:*:s3:::other-bucket/*", "arn:*:s3:::secret-bucket-2/*", "arn:*:s3:::secret/*",
                     f"arn:aws:iam::{ACCT}:role/secret-bucket", f"arn:aws:iam::{ACCT}:role/*",
                     "arn:aws:sqs:::secret-bucket/*", "arn:aws:sqs:::secret-bucket", "secret-bucket/*", "arn:*:s3:::/*",
                     "arn:aws:s3::secret-bucket/*", "/*", ""):
        assert scope(resource, "secret-bucket") is None, resource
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
    # Control: an export that holds the list, empty, says there are no groups, so the group is
    # gone and what its member holds through it is no longer known.
    store, pipe = build(tmp_path, edit_iam=first)
    again(tmp_path, pipe, lambda data: (first(data), data.update(GroupDetailList=[])))
    assert store.entity(gid("admins")) is None and store.entity(uid("alice")) is not None
    assert flagged(store, "POST-IAM-004") == [] and flagged(store, "POST-IAM-005") == [uid("alice")]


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
        # The kept group's documents count: the finding follows the policy as it is now.
        assert flagged(store, "POST-IAM-004") == open_after
        assert store.entity(uid("alice"))["attrs"]["admin_wildcard"] is bool(open_after)
        assert (KB in scopes(store, "alice"), FINANCE in scopes(store, "alice")) == (True, bool(open_after))
        # The group's own attachments were not read, and alice says so.
        assert marks(store, "alice") == [GROUPS_KEPT] and flagged(store, "POST-IAM-006") == [uid("alice")]
        # A user in no group rests on no group, though the model keeps one.
        assert store.entity(gid("ops")) is not None and marks(store, "bob") == []
        # The list is read again: the line goes and the finding resolves.
        again(tmp_path, pipe, account(after, *who), at=THIRD)
        assert marks(store, "alice") == [] and statuses(store, "POST-IAM-006") == ["resolved"]
        assert flagged(store, "POST-IAM-004") == open_after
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
        # The kept group's policy is this export's, narrowed: POST-IAM-004 resolves either way.
        assert flagged(store, "POST-IAM-004") == [] and statuses(store, "POST-IAM-004") == ["resolved"]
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
        # Both lists are read again: no line, and POST-IAM-006 resolves on both.
        again(tmp_path, pipe, account(ONE_BUCKET, *who), at=FIFTH)
        assert marks(store, "alice") == [] and statuses(store, "POST-IAM-006") == ["resolved", "resolved"]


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
