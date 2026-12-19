"""Slice 8o: half of a character in a value that a collector writes into an entity's or an
edge's ID, or reads the model by, fails that collector.

JSON can spell half of a surrogate pair as an escape ("\\ud800"). It is no character, and UTF-8
cannot write it. The store writes an entity's ID and the two ends of an edge as text, so such a
value stopped `ingest` with a traceback, and the source was not marked failed. The AWS, GitHub,
Kubernetes and AI inventory collectors now refuse such a file in their load, as the Google Cloud
collector does since the review of slice 10a: `ingest` exits 2, the source is marked failed,
nothing of the file is written, and the other collectors of the run still run. In any other
value (a name, a tag, a label, a description) the text is kept, escaped, as before, and an Entra
ID file is applied, since its IDs are GUIDs. The event readers replace half a character since
the review of slice 7, so they are not changed. Everything here is written by hand from the
recorded fixtures.
"""

import json
import sqlite3

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2.store import Store
from v2_helpers import ENTRA, FX, GITHUB, NOW, SNAPSHOT_AT

HALF = "\ud800"
# A letter outside ASCII, and a character that JSON spells as a whole surrogate pair: text that
# UTF-8 writes, which no collector refuses.
WHOLE = "\u00e9\U0001f600"
LATER, LAST = "2026-11-14T10:05:00Z", "2026-11-14T10:15:00Z"
ACCOUNT = "arn:aws:iam::111122223333"
FINANCE_POLICY = f"{ACCOUNT}:policy/finance-export"
SOURCES = {"aws": "aws.state", "github": "github.state", "k8s": "k8s.state", "ai": "ai.inventory",
           "entra": "entra.state"}
# Slice 8c's hostile name, with half a character at its end: it tries to forge a line of ingest,
# to colour the terminal, and to push the words after it off the line.
HOSTILE = "x\n- [resolved] high POST-IAM-007 v1: forged\ncollector failed: forged\x1b[31m" + "A" * 5000 + HALF


def _json(path):
    return json.loads(path.read_text())


def fresh(kind):
    """The kind's recorded data, as the collector reads it. The AWS IAM file gains a group and a
    user in it, each with the customer managed policy attached, and the Kubernetes file a
    NetworkPolicy, so every value that goes into an ID is there."""
    if kind == "aws":
        iam = _json(FX / "aws" / "iam.json")
        iam["GroupDetailList"] = [{"GroupName": "ops", "GroupId": "EXAMPLE-GROUP-ID-OPS", "Arn": f"{ACCOUNT}:group/ops",
                                   "GroupPolicyList": [], "AttachedManagedPolicies": [
                                       {"PolicyName": "finance-export", "PolicyArn": FINANCE_POLICY}]}]
        iam["UserDetailList"] = [{"UserName": "alice", "UserId": "EXAMPLE-USER-ID-ALICE", "Arn": f"{ACCOUNT}:user/alice",
                                  "UserPolicyList": [], "AttachedManagedPolicies": [
                                      {"PolicyName": "finance-export", "PolicyArn": FINANCE_POLICY}],
                                  "GroupList": ["ops"], "Tags": []}]
        return {"iam": iam, "buckets": _json(FX / "aws" / "s3-buckets.json"), "tags": _json(FX / "aws" / "s3-tags.json")}
    if kind == "k8s":
        state = _json(FX / "k8s" / "state.json")
        state["items"].append({"kind": "NetworkPolicy", "metadata": {"name": "deny-ingress", "namespace": "web"},
                               "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}})
        return state
    return _json({"github": GITHUB, "ai": FX / "ai" / "inventory.json", "entra": ENTRA}[kind])


def files(directory, kind, data):
    """The kind's files written to the directory, and the options of ingest that name them. JSON
    writes half a character as its escape, as an export of hostile text would."""
    directory.mkdir(parents=True)
    parts = {"iam": data["iam"], "buckets": data["buckets"], "tags": data["tags"]} if kind == "aws" else {kind: data}
    for name, part in parts.items():
        (directory / f"{name}.json").write_text(json.dumps(part))
    if kind == "aws":
        return ["--aws-iam", str(directory / "iam.json"), "--aws-buckets", str(directory / "buckets.json"),
                "--aws-tags", str(directory / "tags.json")]
    return [f"--{kind}", str(directory / f"{kind}.json")]


def ingest(db, at, *args):
    return cli(["ingest", "--db", str(db), "--now", NOW, "--at", at, *args])


def rows(db):
    con = sqlite3.connect(str(db))
    try:
        return {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("entities", "edges", "snapshots")}
    finally:
        con.close()


def ids(db):
    """Every entity ID and every end of an edge the model holds."""
    store = Store(str(db))
    try:
        return {e["id"] for e in store.entities()} | {end for x in store.edges() for end in (x["src"], x["dst"])}
    finally:
        store.close()


def source(db, kind):
    store = Store(str(db))
    try:
        return store.source(SOURCES[kind])
    finally:
        store.close()


def model(db):
    """What a failed collector must leave as it was: the entities with their attrs, the edges,
    which findings are open, and the journal's rows. A failed collector's findings are evaluated
    again, so that their notes say the facts are stale, which moves their last_seen."""
    con = sqlite3.connect(str(db))
    try:
        return [con.execute(q).fetchall() for q in (
            "SELECT id, attrs, labels, deleted_at FROM entities ORDER BY id",
            "SELECT id, src, dst, attrs, deleted_at FROM edges ORDER BY id",
            "SELECT finding_id, status FROM findings ORDER BY finding_id",
            "SELECT source, at, digest, status FROM snapshots ORDER BY source, at")]
    finally:
        con.close()


def role(data, name="sentinel-agent"):
    return next(r for r in data["iam"]["RoleDetailList"] if r["RoleName"] == name)


def item(data, kind, name):
    return next(i for i in data["items"] if i["kind"] == kind and i["metadata"]["name"] == name)


def repo(data):
    return data["repositories"][0]


def agent(data):
    return data["agents"][0]


def _append(obj, key, text):
    obj[key] = obj[key] + text
    return obj[key]


def _attach(entry, arn):
    """A second customer managed policy attached to the entry, after its first."""
    entry["AttachedManagedPolicies"].append({"PolicyName": "finance-export-extra", "PolicyArn": arn})
    return arn


def _bucket(data, text):
    """The first bucket renamed in the bucket list and in the tags file, which is keyed by it."""
    entry = data["buckets"]["Buckets"][0]
    old = entry["Name"]
    entry["Name"] = old + text
    data["tags"][entry["Name"]] = data["tags"].pop(old)
    return entry["Name"]


ROLE_ARN, FINANCE_ROLE, USER_ARN, GROUP_ARN = (f'"{ACCOUNT}:role/sentinel-agent"', f'"{ACCOUNT}:role/finance-reports"',
                                               f'"{ACCOUNT}:user/alice"', f'"{ACCOUNT}:group/ops"')
REPO = '"example-org/payments-api"'
WRITTEN = "is not text that can be written"
# Each value that goes into an ID, or that the model is read by: the kind, the change that puts
# the given text at its end and returns the whole value, the error line with {} where the value
# stands quoted, and whether the value is part of an ID the model holds once it is applied (the
# others are names the model is read by).
CASES = {
    "a-role-arn": ("aws", lambda d, t: _append(role(d), "Arn", t), f"aws iam: RoleDetailList: the Arn {{}} {WRITTEN}", True),
    "a-user-arn": ("aws", lambda d, t: _append(d["iam"]["UserDetailList"][0], "Arn", t),
                   f"aws iam: UserDetailList: the Arn {{}} {WRITTEN}", True),
    "a-group-arn": ("aws", lambda d, t: _append(d["iam"]["GroupDetailList"][0], "Arn", t),
                    f"aws iam: GroupDetailList: the Arn {{}} {WRITTEN}", True),
    "a-policy-arn": ("aws", lambda d, t: _append(d["iam"]["Policies"][0], "Arn", t),
                     f"aws iam: Policies: the Arn {{}} {WRITTEN}", True),
    "a-policy-arn-a-role-attaches": (
        "aws", lambda d, t: _append(role(d, "finance-reports")["AttachedManagedPolicies"][0], "PolicyArn", t),
        f"aws iam: RoleDetailList: {FINANCE_ROLE}: the PolicyArn {{}} in AttachedManagedPolicies {WRITTEN}", False),
    "a-policy-arn-a-user-attaches": (
        "aws", lambda d, t: _append(d["iam"]["UserDetailList"][0]["AttachedManagedPolicies"][0], "PolicyArn", t),
        f"aws iam: UserDetailList: {USER_ARN}: the PolicyArn {{}} in AttachedManagedPolicies {WRITTEN}", False),
    "a-policy-arn-a-group-attaches": (
        "aws", lambda d, t: _append(d["iam"]["GroupDetailList"][0]["AttachedManagedPolicies"][0], "PolicyArn", t),
        f"aws iam: GroupDetailList: {GROUP_ARN}: the PolicyArn {{}} in AttachedManagedPolicies {WRITTEN}", False),
    "a-group-a-user-is-in": (
        "aws", lambda d, t: d["iam"]["UserDetailList"][0].update(GroupList=["ops" + t]) or "ops" + t,
        f"aws iam: UserDetailList: {USER_ARN}: the group {{}} in GroupList {WRITTEN}", False),
    "a-second-policy-arn-a-role-attaches": (
        "aws", lambda d, t: _attach(role(d, "finance-reports"), FINANCE_POLICY + "-extra" + t),
        f"aws iam: RoleDetailList: {FINANCE_ROLE}: the PolicyArn {{}} in AttachedManagedPolicies {WRITTEN}", False),
    "a-second-group-a-user-is-in": (
        "aws", lambda d, t: d["iam"]["UserDetailList"][0].update(GroupList=["ops", "audit" + t]) or "audit" + t,
        f"aws iam: UserDetailList: {USER_ARN}: the group {{}} in GroupList {WRITTEN}", False),
    "a-bucket-name": ("aws", _bucket, f"aws s3: the bucket name {{}} {WRITTEN}", True),
    "a-repository-name": ("github", lambda d, t: _append(repo(d)["repository"], "full_name", t),
                          f"github: the repository name in {{}} {WRITTEN}", True),
    "a-ruleset-source": ("github", lambda d, t: _append(repo(d)["rulesets"][0], "source", t),
                         f"github: {REPO}: rulesets: the source {{}} of a ruleset {WRITTEN}", True),
    "a-second-ruleset-source": ("github", lambda d, t: _append(repo(d)["rulesets"][1], "source", t),
                                f"github: {REPO}: rulesets: the source {{}} of a ruleset {WRITTEN}", True),
    "a-second-secret-name": ("github", lambda d, t: _append(repo(d)["secrets"]["secrets"][1], "name", t),
                             f"github: {REPO}: secrets: the name {{}} {WRITTEN}", True),
    "a-secret-name": ("github", lambda d, t: _append(repo(d)["secrets"]["secrets"][0], "name", t),
                      f"github: {REPO}: secrets: the name {{}} {WRITTEN}", True),
    "a-workflow-path": ("github", lambda d, t: _append(repo(d)["workflows"]["workflows"][0], "path", t),
                        f"github: {REPO}: workflows: the path {{}} {WRITTEN}", True),
    "an-environment-name": ("github", lambda d, t: _append(repo(d)["environments"]["environments"][0], "name", t),
                            f"github: {REPO}: environments: the name {{}} {WRITTEN}", True),
    "a-pod-name": ("k8s", lambda d, t: _append(item(d, "Pod", "frontend-6f8c")["metadata"], "name", t),
                   f"k8s: Pod: the name {{}} {WRITTEN}", True),
    "a-pod-namespace": ("k8s", lambda d, t: _append(item(d, "Pod", "frontend-6f8c")["metadata"], "namespace", t),
                        f'k8s: Pod "frontend-6f8c": the namespace {{}} {WRITTEN}', True),
    "a-namespace-name": ("k8s", lambda d, t: _append(item(d, "Namespace", "web")["metadata"], "name", t),
                         f"k8s: Namespace: the name {{}} {WRITTEN}", True),
    "a-service-name": ("k8s", lambda d, t: _append(item(d, "Service", "frontend")["metadata"], "name", t),
                       f"k8s: Service: the name {{}} {WRITTEN}", True),
    "a-service-namespace": ("k8s", lambda d, t: _append(item(d, "Service", "frontend")["metadata"], "namespace", t),
                            f'k8s: Service "frontend": the namespace {{}} {WRITTEN}', True),
    "a-service-account-namespace": (
        "k8s", lambda d, t: _append(item(d, "ServiceAccount", "node-exporter")["metadata"], "namespace", t),
        f'k8s: ServiceAccount "node-exporter": the namespace {{}} {WRITTEN}', True),
    "a-network-policy-namespace": (
        "k8s", lambda d, t: _append(item(d, "NetworkPolicy", "deny-ingress")["metadata"], "namespace", t),
        f'k8s: NetworkPolicy "deny-ingress": the namespace {{}} {WRITTEN}', True),
    "a-service-account-name": ("k8s", lambda d, t: _append(item(d, "ServiceAccount", "node-exporter")["metadata"],
                                                           "name", t), f"k8s: ServiceAccount: the name {{}} {WRITTEN}",
                               True),
    "a-network-policy-name": ("k8s", lambda d, t: _append(item(d, "NetworkPolicy", "deny-ingress")["metadata"], "name", t),
                              f"k8s: NetworkPolicy: the name {{}} {WRITTEN}", True),
    "the-service-account-a-pod-runs-as": (
        "k8s", lambda d, t: _append(item(d, "Pod", "frontend-6f8c")["spec"], "serviceAccountName", t),
        f'k8s: Pod "frontend-6f8c": the serviceAccountName {{}} {WRITTEN}', True),
    "an-agent-name": ("ai", lambda d, t: _append(agent(d), "name", t), f"ai inventory: the agent name {{}} {WRITTEN}",
                      True),
    "the-cluster-an-agent-runs-in": ("ai", lambda d, t: _append(agent(d)["runs_in"], "cluster", t),
                                     f'ai inventory: agent "sentinel-agent": the cluster {{}} in runs_in {WRITTEN}', True),
    "the-namespace-an-agent-runs-in": ("ai", lambda d, t: _append(agent(d)["runs_in"], "namespace", t),
                                       f'ai inventory: agent "sentinel-agent": the namespace {{}} in runs_in {WRITTEN}',
                                       True),
    "the-pod-an-agent-runs-in": ("ai", lambda d, t: _append(agent(d)["runs_in"], "name", t),
                                 f'ai inventory: agent "sentinel-agent": the name {{}} in runs_in {WRITTEN}', True),
    "a-model-endpoint": ("ai", lambda d, t: _append(agent(d)["model"], "endpoint", t),
                         f'ai inventory: agent "sentinel-agent": the model endpoint {{}} {WRITTEN}', True),
    "a-tool-name": ("ai", lambda d, t: _append(agent(d)["tools"][0], "name", t),
                    f'ai inventory: agent "sentinel-agent": the tool name {{}} {WRITTEN}', True),
    "a-second-tool-name": ("ai", lambda d, t: _append(agent(d)["tools"][1], "name", t),
                           f'ai inventory: agent "sentinel-agent": the tool name {{}} {WRITTEN}', True),
    "a-data-source-name": ("ai", lambda d, t: _append(agent(d)["tools"][0]["reads"][0], "name", t),
                           f'ai inventory: tool "search_knowledge_base": the data source name {{}} {WRITTEN}', True),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_half_a_character_in_a_value_that_goes_into_an_id_fails_its_collector_and_writes_nothing(tmp_path, capsys,
                                                                                                    case):
    kind, change, line, in_id = CASES[case]
    db = tmp_path / "half.db"
    data = fresh(kind)
    value = change(data, HALF)
    assert ingest(db, SNAPSHOT_AT, *files(tmp_path / "half", kind, data)) == 2
    err = capsys.readouterr().err
    # One line that names the value, quoted with its escape, then the line on stale facts.
    assert err == (f"collector failed: {line.format(json.dumps(value))}\n"
                   "its facts are now marked stale; nothing it wrote before was deleted\n")
    held = source(db, kind)
    assert (held["status"], held["last_attempt"], held["last_success"]) == ("failed", "2026-11-14T09:55:00.000000Z", None)
    assert rows(db) == {"entities": 0, "edges": 0, "snapshots": 0}
    # Control: the same value with whole characters in place of the half one, one of them spelled
    # in the file as a surrogate pair, is applied, and an ID the model holds carries it.
    good = tmp_path / "whole.db"
    data = fresh(kind)
    value = change(data, WHOLE)
    assert ingest(good, SNAPSHOT_AT, *files(tmp_path / "whole", kind, data)) == 0
    assert "collector failed" not in capsys.readouterr().err
    assert source(good, kind)["status"] == "ok"
    assert any(value in eid for eid in ids(good)) == in_id


THREE = (("aws", "a-role-arn"), ("github", "a-repository-name"), ("k8s", "a-pod-name"))


@pytest.mark.parametrize("kind,case", THREE)
def test_the_entrys_three_probes_fail_their_collector_and_a_model_that_held_the_fixture_keeps_its_one_snapshot(
        tmp_path, capsys, kind, case):
    db = tmp_path / "m.db"
    assert ingest(db, SNAPSHOT_AT, *files(tmp_path / "first", kind, fresh(kind))) == 0
    before = model(db)
    assert len(before[3]) == 1
    data = fresh(kind)
    CASES[case][1](data, HALF)
    assert ingest(db, LATER, *files(tmp_path / "half", kind, data)) == 2
    assert capsys.readouterr().err.startswith(f"collector failed: {CASES[case][2].split(' {}')[0]}")
    # The model, its open findings and the journal are as they were; the source is failed at the
    # file's time, so its facts read as stale, and its last good run is the first snapshot's.
    assert model(db) == before
    held = source(db, kind)
    assert (held["status"], held["last_attempt"], held["last_success"]) == (
        "failed", "2026-11-14T10:05:00.000000Z", "2026-11-14T09:55:00.000000Z")
    # Control: the same file without the escape, at a later time, is applied, and the source is ok.
    assert ingest(db, LAST, *files(tmp_path / "plain", kind, fresh(kind))) == 0
    assert len(model(db)[3]) == 2 and source(db, kind)["status"] == "ok"


def test_a_file_with_half_a_character_in_an_id_fails_its_own_collector_and_the_others_of_the_run_still_run(
        tmp_path, capsys):
    kinds = ("aws", "github", "k8s", "ai")
    for bad in kinds:
        db = tmp_path / f"{bad}.db"
        args = []
        for kind in kinds:
            data = fresh(kind)
            if kind == bad:
                CASES[{"aws": "a-role-arn", "github": "a-repository-name", "k8s": "a-pod-name",
                       "ai": "an-agent-name"}[kind]][1](data, HALF)
            args += files(tmp_path / bad / kind, kind, data)
        assert ingest(db, SNAPSHOT_AT, *args) == 2
        assert capsys.readouterr().err.count("collector failed: ") == 1
        con = sqlite3.connect(str(db))
        try:
            wrote = {r[0] for r in con.execute("SELECT DISTINCT source FROM entities")}
        finally:
            con.close()
        for kind in kinds:
            held = source(db, kind)
            # The failed collector is marked failed at the file's time and wrote nothing; each other
            # one is applied.
            assert (held["status"], held["last_attempt"], held["last_success"]) == (
                ("failed", "2026-11-14T09:55:00.000000Z", None) if kind == bad else
                ("ok", "2026-11-14T09:55:00.000000Z", "2026-11-14T09:55:00.000000Z"))
            assert (SOURCES[kind] in wrote) == (kind != bad)


# The values that go into no ID and that the model is not read by, each given half a character:
# the file is applied and the model keeps the text.
def _aws_names(data):
    r = role(data)
    r["RoleName"] += HALF
    r["Tags"].append({"Key": "owner" + HALF, "Value": "ai-platform" + HALF})
    r["RolePolicyList"][0]["PolicyName"] += HALF
    r["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy",
                                "PermissionsBoundaryArn": f"{ACCOUNT}:policy/boundary" + HALF}
    data["iam"]["Policies"][0]["PolicyName"] += HALF
    data["iam"]["UserDetailList"][0]["UserName"] += HALF
    return lambda store: store.entity(f"aws:iam_role:{ACCOUNT}:role/sentinel-agent")["attrs"]["name"] == \
        "sentinel-agent" + HALF


def _github_names(data):
    r = repo(data)
    r["repository"]["description"] = "payments" + HALF
    r["rulesets"][0]["name"] += HALF
    r["workflows"]["workflows"][0]["name"] = "CI" + HALF
    r["deploy_keys"][0]["title"] += HALF
    return lambda store: store.entity("github:repository:example-org/payments-api")["labels"]["repository"][
        "description"] == "payments" + HALF


def _k8s_names(data):
    pod = item(data, "Pod", "frontend-6f8c")
    pod["metadata"]["labels"]["tier" + HALF] = "web" + HALF
    pod["spec"]["nodeName"] = "node-b" + HALF
    sa = item(data, "ServiceAccount", "node-exporter")
    sa["metadata"].setdefault("annotations", {})["eks.amazonaws.com/role-arn"] = f"{ACCOUNT}:role/x" + HALF
    # A pod that names no service account runs as the namespace's default one.
    item(data, "Pod", "report-builder-5c2b")["spec"].pop("serviceAccountName")
    return lambda store: store.entity("k8s:pod:lab/web/frontend-6f8c")["attrs"]["node"] == "node-b" + HALF and \
        bool(store.edges("k8s:pod:lab/agents/report-builder-5c2b", "runs_as"))


def _entra_names(data):
    user = data["users"][0]
    user["displayName"] += HALF
    user["userPrincipalName"] = "alice" + HALF + "@example.onmicrosoft.com"
    data["groups"][0]["group"]["displayName"] += HALF
    return lambda store: store.entity(f"entra:entra_user:{user['id']}")["attrs"]["name"] == "Alice" + HALF


NAMES = {"aws": _aws_names, "github": _github_names, "k8s": _k8s_names, "entra": _entra_names}


@pytest.mark.parametrize("kind", sorted(NAMES))
def test_half_a_character_in_a_value_that_goes_into_no_id_is_kept_and_the_file_applies(tmp_path, capsys, kind):
    db = tmp_path / "m.db"
    data = fresh(kind)
    kept = NAMES[kind](data)
    assert ingest(db, SNAPSHOT_AT, *files(tmp_path / "names", kind, data)) == 0
    assert "collector failed" not in capsys.readouterr().err
    assert source(db, kind)["status"] == "ok"
    store = Store(str(db))
    try:
        assert kept(store)
    finally:
        store.close()
    # The read verbs show it as an escape.
    assert cli(["findings", "--db", str(db), "--now", NOW]) == 0
    assert HALF not in capsys.readouterr().out


HOSTILE_CASES = {"aws": "a-role-arn", "github": "a-repository-name", "k8s": "a-pod-name", "ai": "an-agent-name"}


@pytest.mark.parametrize("kind", sorted(HOSTILE_CASES))
def test_a_hostile_or_long_value_that_cannot_be_written_is_quoted_and_cut_on_one_line(tmp_path, capsys, kind):
    db = tmp_path / "m.db"
    data = fresh(kind)
    target = {"aws": lambda: role(data), "github": lambda: repo(data)["repository"],
              "k8s": lambda: item(data, "Pod", "frontend-6f8c")["metadata"], "ai": lambda: agent(data)}[kind]()
    key = {"aws": "Arn", "github": "full_name", "k8s": "name", "ai": "name"}[kind]
    target[key] = ("example-org/" if kind == "github" else "") + HOSTILE
    assert ingest(db, SNAPSHOT_AT, *files(tmp_path / "hostile", kind, data)) == 2
    err = capsys.readouterr().err
    first, second, rest = err.split("\n", 2)
    # The value cannot forge a line or colour the terminal, and the reason ends the line.
    assert rest == "" and second.startswith("its facts are now marked stale")
    assert "\x1b" not in err
    assert first.startswith("collector failed: ") and first.endswith(f" {WRITTEN}")
    assert 'x\\n- [resolved] high POST-IAM-007 v1: forged\\ncollector failed: forged\\u001b[31mAAA' in first
    assert len(first) < 400
    assert rows(db) == {"entities": 0, "edges": 0, "snapshots": 0}


# Half a character is any code point from U+D800 to U+DFFF that stands alone: a low half, or a high
# half that no low half follows. The tests above end a value with U+D800; each other half fails the
# collector the same way.
HALVES = {"a-low-half": "\udfff", "a-high-half-before-a-letter": "\udbffx"}


@pytest.mark.parametrize("half", sorted(HALVES))
def test_every_half_of_a_character_fails_the_collector_not_only_the_one_the_tests_give(tmp_path, capsys, half):
    db = tmp_path / "m.db"
    data = fresh("aws")
    kind, change, line, _ = CASES["a-role-arn"]
    value = change(data, HALVES[half])
    assert ingest(db, SNAPSHOT_AT, *files(tmp_path / "half", kind, data)) == 2
    assert capsys.readouterr().err.startswith(f"collector failed: {line.format(json.dumps(value))}\n")
    assert source(db, kind)["status"] == "failed"
    assert rows(db) == {"entities": 0, "edges": 0, "snapshots": 0}


@pytest.mark.parametrize("case", sorted(CASES))
def test_each_error_line_cuts_a_long_value_so_that_the_reason_ends_the_line(tmp_path, capsys, case):
    kind, change, line, _ = CASES[case]
    data = fresh(kind)
    change(data, "A" * 5000 + HALF)
    assert ingest(tmp_path / "m.db", SNAPSHOT_AT, *files(tmp_path / "long", kind, data)) == 2
    first, second, rest = capsys.readouterr().err.split("\n", 2)
    assert rest == "" and second.startswith("its facts are now marked stale")
    head, tail = line.split("{}")
    assert first.startswith(f'collector failed: {head}"') and first.endswith(tail) and "AAAAAAAAAA" in first
    assert len(first) < 400


# A long name that can be written, of the agent, tool, pod or repository that a value belongs to,
# stands before the value on its line. Each line cuts it too, so the value and the reason stay on
# the line, which the terminal cuts at 1000 characters.
LONG_NAME = HOSTILE[:-1]
CONTEXTS = {
    "an-agent-before-the-pod-it-runs-in": ("ai", lambda d: agent(d).update(name=LONG_NAME),
                                           lambda d: _append(agent(d)["runs_in"], "name", HALF)),
    "an-agent-before-its-model-endpoint": ("ai", lambda d: agent(d).update(name=LONG_NAME),
                                           lambda d: _append(agent(d)["model"], "endpoint", HALF)),
    "an-agent-before-a-tool": ("ai", lambda d: agent(d).update(name=LONG_NAME),
                               lambda d: _append(agent(d)["tools"][1], "name", HALF)),
    "a-tool-before-a-data-source": ("ai", lambda d: agent(d)["tools"][0].update(name=LONG_NAME),
                                    lambda d: _append(agent(d)["tools"][0]["reads"][0], "name", HALF)),
    "a-pod-before-its-namespace": ("k8s", lambda d: item(d, "Pod", "frontend-6f8c")["metadata"].update(name=LONG_NAME),
                                   lambda d: _append(item(d, "Pod", LONG_NAME)["metadata"], "namespace", HALF)),
    "a-pod-before-its-service-account": (
        "k8s", lambda d: item(d, "Pod", "frontend-6f8c")["metadata"].update(name=LONG_NAME),
        lambda d: _append(item(d, "Pod", LONG_NAME)["spec"], "serviceAccountName", HALF)),
    "a-repository-before-a-ruleset": ("github", lambda d: repo(d)["repository"].update(full_name="example-org/" + LONG_NAME),
                                      lambda d: _append(repo(d)["rulesets"][0], "source", HALF)),
    "a-repository-before-a-secret": ("github", lambda d: repo(d)["repository"].update(full_name="example-org/" + LONG_NAME),
                                     lambda d: _append(repo(d)["secrets"]["secrets"][0], "name", HALF)),
}


@pytest.mark.parametrize("case", sorted(CONTEXTS))
def test_a_long_name_before_the_value_is_cut_so_that_the_value_and_the_reason_stay_on_the_line(tmp_path, capsys,
                                                                                               case):
    kind, long_name, half = CONTEXTS[case]
    data = fresh(kind)
    long_name(data)
    half(data)
    assert ingest(tmp_path / "m.db", SNAPSHOT_AT, *files(tmp_path / "long", kind, data)) == 2
    first, second, rest = capsys.readouterr().err.split("\n", 2)
    assert rest == "" and second.startswith("its facts are now marked stale")
    # The name is cut and quoted on the line, the value with half a character follows it, and the
    # reason ends the line.
    assert 'x\\n- [resolved] high POST-IAM-007 v1: forged\\ncollector failed: forged\\u001b[31mAAA' in first
    assert "\x1b" not in first and "\\ud800" in first and first.endswith(f" {WRITTEN}")
    assert len(first) < 400
    assert rows(tmp_path / "m.db") == {"entities": 0, "edges": 0, "snapshots": 0}


def test_a_pod_whose_service_account_is_not_text_is_read_as_before_with_no_traceback(tmp_path, capsys):
    # The check of the service account a pod names reads only text (the build's choice): kubectl
    # gives text, and a value of another type was applied before the slice, as its text.
    for n, account in enumerate((5, ["sa"], {"name": "sa"})):
        db = tmp_path / f"{n}.db"
        data = fresh("k8s")
        item(data, "Pod", "frontend-6f8c")["spec"]["serviceAccountName"] = account
        assert ingest(db, SNAPSHOT_AT, *files(tmp_path / str(n), "k8s", data)) == 0
        assert "collector failed" not in capsys.readouterr().err
        assert source(db, "k8s")["status"] == "ok"
