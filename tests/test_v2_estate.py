"""Slice 8c: one database holds one estate.

A collector sweeps everything of its source that a new snapshot does not list, so a newer
snapshot of another AWS account, cluster, GitHub owner or Entra ID tenant would delete the
first one's part of the model and resolve its findings. An export's manifest names its
estate. The first applied snapshot that names one sets the estate the model holds for its
collector, and a snapshot that names another is refused before its files are read.

Since slice 10c the file of an AWS, GitHub, Entra ID or Google Cloud snapshot names its estate
too, and is checked once it is read (tests/test_v2_estate_file.py). The tests here give each
snapshot a file of the estate its manifest names. A snapshot that names no estate at all is now
a Kubernetes file or an AWS file that lists nothing of the account's own.
"""

import json
import sqlite3

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2.collectors import manifest
from codeguardian.v2.pipeline import Pipeline
from codeguardian.v2.rules import load_rules
from codeguardian.v2.schema import FixedClock
from codeguardian.v2.store import Store
from v2_helpers import ENTRA, FX, GITHUB, NOW

FIRST_AT, OTHER_AT, OLDER_AT = "2026-11-14T09:55:00Z", "2026-11-14T10:05:00Z", "2026-11-14T09:50:00Z"
FIRST_TS = "2026-11-14T09:55:00.000000Z"
TENANT, OTHER_TENANT = "00000000-0000-0000-0000-0000000000a1", "00000000-0000-0000-0000-00000000aaa2"
REFUSED = ("snapshot refused: {source}: is of {words} {other}, but this database holds {words} {held}; one database"
           " holds one estate, so another estate goes into another database file (--db); nothing changed\n")
UNCHECKED = ("note: {source}: this snapshot names no {words}, so it could not be checked against the {words} this"
             " database holds, {held}")
# A name an attacker may choose: it tries to forge a line of `findings` and one of `ingest`,
# to colour the terminal, and to push the words after it off the line.
HOSTILE_HEAD = "x\n- [resolved] high POST-IAM-007 v1: forged\nsnapshot refused: forged\x1b[31m"
HOSTILE = HOSTILE_HEAD + "A" * 5000
# Its first 100 characters as ingest shows them, and as findings does: render.safe() removes
# the ESC before it cuts, so one more "A" fits.
SHOWN = ("x\\x0a- [resolved] high POST-IAM-007 v1: forged\\x0asnapshot refused: forged\\x1b[31m"
         + "A" * (100 - len(HOSTILE_HEAD)))
SHOWN_SAFE = ("x \\- \\[resolved\\] high POST\\-IAM\\-007 v1: forged snapshot refused: forged\\[31m"
              + "A" * (101 - len(HOSTILE_HEAD)))


def _aws(iam, account=None):
    data = (FX / "aws" / iam).read_bytes()
    if account:
        data = data.replace(b"111122223333", account.encode())
    return {"iam.json": data, "s3-buckets.json": (FX / "aws" / "s3-buckets.json").read_bytes(),
            "s3-tags.json": (FX / "aws" / "s3-tags.json").read_bytes()}


def _aws_unnamed():
    """AWS files that name no account: the IAM file lists no role, user, group or policy of the
    account's own, only an AWS managed policy, whose ARN names no account (slice 10c)."""
    iam = {"RoleDetailList": [], "UserDetailList": [], "GroupDetailList": [],
           "Policies": [p for p in json.loads((FX / "aws" / "iam.json").read_text())["Policies"]
                        if p["Arn"].startswith("arn:aws:iam::aws:")]}
    assert len(iam["Policies"]) == 1
    return {**_aws("iam.json"), "iam.json": json.dumps(iam).encode()}


def _k8s(privileged=True):
    data = json.loads((FX / "k8s" / "state.json").read_text())
    if not privileged:
        data["items"] = [i for i in data["items"] if i["metadata"]["name"] != "node-exporter-x2kq"]
    return {"k8s.json": json.dumps(data).encode()}


def _github(owner=None, repositories=True):
    data = json.loads(GITHUB.read_text().replace("example-org", owner or "example-org"))
    if not repositories:
        data["repositories"] = []
    return {"github.json": json.dumps(data).encode()}


def _entra(tenant=TENANT, security_defaults=False):
    data = json.loads(ENTRA.read_text())
    data["organization"]["id"] = tenant
    data["security_defaults"] = {"isEnabled": security_defaults}
    return {"entra.json": json.dumps(data).encode()}


# For each kind of export: the manifest key that names the estate, two estates, the files of
# the first (which open the finding; given the estate, as the export spells it, since slice 10c
# reads the file's own), of the other, and of the first with the finding fixed.
KINDS = {
    "aws": {"source": "aws.state", "key": "account_id", "words": "AWS account", "held": "111122223333",
            "other": "444455556666", "rule": "POST-IAM-007",
            "primary": "aws:iam_role:arn:aws:iam::111122223333:role/sentinel-agent",
            "first": lambda e: _aws("iam-trust-unread.json", e), "second": lambda: _aws("iam.json", "444455556666"),
            "fixed": lambda: _aws("iam.json")},
    "k8s": {"source": "k8s.state", "key": "cluster", "words": "Kubernetes cluster", "held": "prod-east",
            "other": "prod-west", "rule": "POST-K8S-001", "primary": "k8s:pod:prod-east/monitoring/node-exporter-x2kq",
            "first": lambda e: _k8s(), "second": _k8s, "fixed": lambda: _k8s(privileged=False)},
    "github": {"source": "github.state", "key": "owner", "words": "GitHub owner", "held": "example-org",
               "other": "other-org", "rule": "POST-GH-001", "primary": "github:repository:example-org/web-frontend",
               "first": lambda e: _github(e), "second": lambda: _github("other-org"),
               "fixed": lambda: _github(repositories=False)},
    "entra": {"source": "entra.state", "key": "tenant_id", "words": "Entra ID tenant", "held": TENANT,
              "other": OTHER_TENANT, "rule": "POST-ENTRA-003", "primary": f"entra:entra_tenant:{TENANT}",
              "first": lambda e: _entra(e), "second": lambda: _entra(OTHER_TENANT),
              "fixed": lambda: _entra(security_defaults=True)},
}
NO_ESTATE = object()


def _export(directory, kind, files, at, estate):
    """An export directory written by hand: the files, and a manifest with their hashes that
    names the estate (or has no such key at all)."""
    directory.mkdir()
    for name, data in files.items():
        (directory / name).write_bytes(data)
    m = {"format": manifest.FORMAT, "kind": kind, "exported_at": at,
         "files": {name: manifest.sha256(data) for name, data in files.items()}}
    if estate is not NO_ESTATE:
        m[KINDS[kind]["key"]] = estate
    (directory / manifest.MANIFEST[kind]).write_text(json.dumps(m))
    return [f"--{kind}-export", str(directory)]


def _raw(directory, kind, files, at):
    """The same files given to ingest one by one, with no manifest."""
    directory.mkdir()
    for name, data in files.items():
        (directory / name).write_bytes(data)
    if kind == "aws":
        return ["--at", at, "--aws-iam", str(directory / "iam.json"), "--aws-buckets",
                str(directory / "s3-buckets.json"), "--aws-tags", str(directory / "s3-tags.json")]
    return ["--at", at, f"--{kind}", str(directory / f"{kind}.json")]


def _ingest(db, *args):
    return cli(["ingest", "--db", db, "--now", NOW, *args])


def _tables(db):
    """Every row of every table of the database file."""
    con = sqlite3.connect(db)
    names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY 1")]
    out = {n: sorted(con.execute(f"SELECT * FROM {n}").fetchall(), key=repr) for n in names}
    con.close()
    assert {"entities", "edges", "findings", "sources", "settings", "snapshots"} <= set(out)
    return out


def _status(db, kind, estate=None):
    """The status of the kind's finding on its primary entity, whose ID holds the estate's name
    as the file spells it (the table's, unless another is given)."""
    k = KINDS[kind]
    primary = k["primary"] if estate is None else k["primary"].replace(k["held"], estate)
    return [f["status"] for f in Store(db).findings(rule_id=k["rule"]) if f["primary_entity"] == primary]


def _estate(db, kind):
    return Store(db).setting(f"identity:{KINDS[kind]['source']}")


def _first(tmp_path, kind, db=None, spelled=None):
    """A database whose model holds the first estate's snapshot, from an export that names it
    (as the kind's table spells it, or as given), with its finding open. Since slice 10c the file
    names the estate too: as the table spells it when the given name differs from that only in
    letter case (the model then keeps the manifest's spelling), else as given."""
    db = db or str(tmp_path / f"{kind}.db")
    k = KINDS[kind]
    spelled = spelled or k["held"]
    in_file = k["held"] if spelled.lower() == k["held"].lower() else spelled
    assert _ingest(db, *_export(tmp_path / f"first-{kind}", kind, k["first"](in_file), FIRST_AT, spelled)) == 0
    assert _status(db, kind, in_file) == ["open"] and _estate(db, kind) == spelled
    return db


@pytest.mark.parametrize("kind", list(KINDS), ids=list(KINDS))
def test_newer_snapshot_of_another_estate_is_refused_with_exit_4_and_changes_nothing(tmp_path, capsys, kind):
    k = KINDS[kind]
    db = _first(tmp_path, kind)
    before = _tables(db)
    capsys.readouterr()
    assert _ingest(db, *_export(tmp_path / "other", kind, k["second"](), OTHER_AT, k["other"])) == 4
    out = capsys.readouterr()
    assert out.err == REFUSED.format(**k) and out.out.splitlines()[-1] == "opened 0, resolved 0 findings"
    # Nothing swept, nothing resolved, the source not failed and its last good run not moved,
    # the estate kept, and no entry in the journal that a later snapshot could conflict with.
    assert _tables(db) == before and _status(db, kind) == ["open"] and _estate(db, kind) == k["held"]
    # An older one of another estate is refused for its estate too, not as older: journalled as
    # older, the history would replay it into the first estate's.
    assert _ingest(db, *_export(tmp_path / "other-older", kind, k["second"](), OLDER_AT, k["other"])) == 4
    assert capsys.readouterr().err == REFUSED.format(**k) and _tables(db) == before
    # Control: the same export applies to a database that holds no estate, so it is whole.
    assert _ingest(str(tmp_path / "empty.db"), *_export(tmp_path / "other-2", kind, k["second"](), OTHER_AT,
                                                        k["other"])) == 0
    assert _estate(str(tmp_path / "empty.db"), kind) == k["other"]
    # Control: a snapshot of the estate the model holds, taken at the time of the refused one,
    # applies and resolves the finding.
    assert _ingest(db, *_export(tmp_path / "fixed", kind, k["fixed"](), OTHER_AT, k["held"])) == 0
    assert _status(db, kind) == ["resolved"] and capsys.readouterr().err == ""


def test_snapshot_of_another_estate_is_refused_before_its_files_are_read(tmp_path, capsys):
    # The other estate's file is not one the collector reads. Read, it would mark the first
    # estate's source failed and its facts stale, with exit 2.
    broken = {"github.json": b"{}"}
    k = KINDS["github"]
    db = _first(tmp_path, "github")
    before = _tables(db)
    capsys.readouterr()
    assert _ingest(db, *_export(tmp_path / "other", "github", broken, OTHER_AT, k["other"])) == 4
    assert capsys.readouterr().err == REFUSED.format(**k)
    assert _tables(db) == before and Store(db).source("github.state")["status"] == "ok"
    # Control: the same file as an export of the estate the model holds fails the collector.
    assert _ingest(db, *_export(tmp_path / "same", "github", broken, OTHER_AT, k["held"])) == 2
    assert Store(db).source("github.state")["status"] == "failed" and "collector failed" in capsys.readouterr().err
    # The line of a source that failed ends in a full stop; the estate goes before it.
    assert ". Its facts are stale; results that depend on it are incomplete; holds GitHub owner example\\-org; not" \
        " evaluated: " in _source_lines(db, capsys)[3]


# The estate the model holds, the one the next snapshot names, and whether they are the same.
# An AWS account ID has no letters, so its control is an ID that differs only past a prefix.
SPELLINGS = {
    "github-owner": ("github", "example-org", "Example-ORG", True),
    "github-owner-held-in-capitals": ("github", "Example-ORG", "example-org", True),
    "entra-tenant": ("entra", TENANT, TENANT.upper(), True),
    "entra-tenant-held-in-capitals": ("entra", TENANT.upper(), TENANT, True),
    "k8s-cluster-is-not": ("k8s", "prod-east", "Prod-East", False),
    "aws-account-is-compared-whole": ("aws", "111122223333", "1111222233334", False),
    # The review of slice 8c: a space is part of the name. A cluster's pods are named after it.
    "k8s-cluster-with-a-space-is-not": ("k8s", "prod-east", "prod-east ", False),
    "github-owner-with-a-space-is-not": ("github", "example-org", "example-org ", False),
    "github-owner-that-begins-with-the-one-held-is-not": ("github", "example-org", "example-org2", False),
}


@pytest.mark.parametrize("kind,held,named,same", list(SPELLINGS.values()), ids=list(SPELLINGS))
def test_owner_or_tenant_in_another_letter_case_is_the_same_estate(tmp_path, capsys, kind, held, named, same):
    k = KINDS[kind]
    assert held != named and TENANT.upper() != TENANT
    db = _first(tmp_path, kind, spelled=held)
    capsys.readouterr()
    code = _ingest(db, *_export(tmp_path / "fixed", kind, k["fixed"](), OTHER_AT, named))
    if same:
        # The estate keeps the spelling of the first snapshot that named it.
        assert code == 0 and _status(db, kind) == ["resolved"] and _estate(db, kind) == held
    else:
        assert code == 4 and _status(db, kind) == ["open"] and _estate(db, kind) == held
        assert capsys.readouterr().err == REFUSED.format(**{**k, "other": named})


# Since slice 10c a GitHub, Entra ID or Google Cloud file names its estate, and so does an AWS
# file that lists anything of the account's own: tests/test_v2_estate_file.py checks those. The
# cases here name none in the manifest or in the file. (An account_id that is not text is refused
# there too.)
@pytest.mark.parametrize("kind,how", [("aws", None), ("aws", NO_ESTATE), ("aws", "raw"), ("k8s", "raw")],
                         ids=["aws-account-id-null", "aws-manifest-without-the-key", "aws-files-one-by-one",
                              "k8s-file"])
def test_snapshot_that_names_no_estate_is_applied_with_a_line_that_it_was_not_checked(tmp_path, capsys, kind, how):
    k = KINDS[kind]
    db = _first(tmp_path, kind)
    capsys.readouterr()
    files = _aws_unnamed() if kind == "aws" else k["fixed"]()
    args = (_raw(tmp_path / "unnamed", kind, files, OTHER_AT) if how == "raw"
            else _export(tmp_path / "unnamed", kind, files, OTHER_AT, how))
    assert _ingest(db, *args) == 0
    out = capsys.readouterr()
    assert out.out.count("could not be checked") == 1 and UNCHECKED.format(**k) in out.out.splitlines()
    assert out.err == "" and _status(db, kind) == ["resolved"] and _estate(db, kind) == k["held"]
    # Control: sent with its estate named, to a database in the same state, it has no such line.
    other_db = _first(tmp_path / "control", kind) if (tmp_path / "control").mkdir() is None else None
    capsys.readouterr()
    assert _ingest(other_db, *_export(tmp_path / "named", kind, files, OTHER_AT, k["held"])) == 0
    assert "could not be checked" not in capsys.readouterr().out and _status(other_db, kind) == ["resolved"]


def _source_lines(db, capsys):
    capsys.readouterr()
    assert cli(["findings", "--db", db, "--now", NOW]) == 0
    return [line for line in capsys.readouterr().out.splitlines() if line.startswith("- source ")]


def _forget(db, kind):
    """The model no longer holds an estate for the kind's collector, as one written before this
    slice: since slice 10c a GitHub file names its owner, so ingest of one alone holds it."""
    con = sqlite3.connect(db)
    con.execute("DELETE FROM settings WHERE name = ?", (f"identity:{KINDS[kind]['source']}",))
    con.commit()
    con.close()


def test_model_that_holds_no_estate_takes_it_from_the_next_applied_snapshot_only(tmp_path, capsys):
    k = KINDS["github"]
    db = str(tmp_path / "m.db")
    # A model as one written before this slice: its snapshot named no estate, so it holds none,
    # nothing is said about checking, and its source line is the one it always was.
    assert _ingest(db, *_raw(tmp_path / "raw", "github", _github(), FIRST_AT)) == 0
    _forget(db, "github")
    assert _estate(db, "github") is None and "could not be checked" not in capsys.readouterr().out
    before = _source_lines(db, capsys)
    assert before[3].startswith(f"- source github.state: ok, last good run {FIRST_TS}; not evaluated: private")
    assert "holds" not in "".join(before)
    # A snapshot that is refused (older) or fails (not a file the collector reads) sets none.
    assert _ingest(db, *_export(tmp_path / "older", "github", _github("other-org"), OLDER_AT, "other-org")) == 3
    assert _estate(db, "github") is None
    assert _ingest(db, *_export(tmp_path / "failed", "github", {"github.json": b"{}"}, OTHER_AT, "other-org")) == 2
    assert _estate(db, "github") is None
    # Until one names an estate nothing is checked: the next applied snapshot sets it, here
    # another owner's than the one the model's facts came from.
    assert _ingest(db, *_export(tmp_path / "next", "github", _github("other-org"), "2026-11-14T10:15:00Z",
                                "other-org")) == 0
    assert _estate(db, "github") == "other-org"
    # The source line of the collector names it, and no other line changes.
    named = before[3].replace(f"{FIRST_TS};", "2026-11-14T10:15:00.000000Z; holds GitHub owner other\\-org;")
    assert _source_lines(db, capsys) == before[:3] + [named.replace("of example\\-org", "of other\\-org")] + before[4:]
    # From then on it is held: the first owner's newer export is refused.
    assert _ingest(db, *_export(tmp_path / "back", "github", _github(), "2026-11-14T10:20:00Z", "example-org")) == 4
    assert capsys.readouterr().err == REFUSED.format(**{**k, "held": "other-org", "other": "example-org"})
    assert _estate(db, "github") == "other-org"


@pytest.mark.parametrize("kind", ["k8s", "github", "aws", "entra"],
                         ids=["k8s-cluster", "github-owner", "aws-account-id", "entra-tenant-id"])
def test_hostile_estate_name_in_a_refused_manifest_forges_no_line_and_is_cut(tmp_path, capsys, kind):
    k = KINDS[kind]
    db = _first(tmp_path, kind)
    before = _tables(db)
    capsys.readouterr()
    assert _ingest(db, *_export(tmp_path / "hostile", kind, k["second"](), OTHER_AT, HOSTILE)) == 4
    out = capsys.readouterr()
    # One line, which starts as a refusal of this source and still ends in its own words.
    assert out.err == REFUSED.format(**{**k, "other": SHOWN}) and out.err.count("\n") == 1
    assert not [x for x in out.out.splitlines() if x.startswith(("- [resolved]", "snapshot refused"))]
    assert "\x1b" not in out.out + out.err and _tables(db) == before
    # Control: a plain name of another estate reads as it is.
    assert _ingest(db, *_export(tmp_path / "plain", kind, k["second"](), OTHER_AT, k["other"])) == 4
    assert capsys.readouterr().err == REFUSED.format(**k)


def _hold(db, kind, estate):
    """The model holds the estate for the kind's collector, as a model written before slice 10c
    may: then a manifest could name it over a file that names another."""
    con = sqlite3.connect(db)
    con.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (f"identity:{KINDS[kind]['source']}", estate))
    con.commit()
    con.close()


def test_hostile_estate_name_the_model_holds_is_escaped_and_cut_wherever_it_is_shown(tmp_path, capsys):
    k = KINDS["github"]
    db = str(tmp_path / "m.db")
    # The model holds the hostile name. Before slice 10c the manifest named it over a file whose own
    # login is plain; since, that export is refused, and the model is given the name as one written
    # before.
    assert _ingest(db, *_export(tmp_path / "first", "github", _github(), FIRST_AT, "example-org")) == 0
    _hold(db, "github", HOSTILE)
    assert _estate(db, "github") == HOSTILE
    # findings: one source line, in the words of render.safe(), and no forged finding line.
    capsys.readouterr()
    assert cli(["findings", "--db", db, "--now", NOW]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[4].startswith(f"- source github.state: ok, last good run {FIRST_TS}; holds GitHub owner {SHOWN_SAFE};"
                               " not evaluated: ")
    assert not [line for line in lines if line.startswith(("- [resolved]", "snapshot refused"))]
    assert lines.index("Findings:") == 8 and not [line for line in lines if "\x1b" in line or "A" * 30 in line]
    # ingest of a file that names its owner (slice 10c): the refusal, which names the one held.
    assert _ingest(db, *_raw(tmp_path / "raw", "github", _github(), OTHER_AT)) == 4
    assert capsys.readouterr().err == REFUSED.format(**{**k, "held": SHOWN, "other": "example-org"})
    # ingest of a snapshot that names no estate: the line that it was not checked. Since slice 10c
    # a GitHub file always names its owner, so an AWS model that holds the name shows it.
    a = KINDS["aws"]
    aws_db = _first(tmp_path, "aws")
    _hold(aws_db, "aws", HOSTILE)
    capsys.readouterr()
    assert _ingest(aws_db, *_raw(tmp_path / "raw-aws", "aws", _aws_unnamed(), OTHER_AT)) == 0
    out = capsys.readouterr().out.splitlines()
    assert UNCHECKED.format(**{**a, "held": SHOWN}) in out and not [x for x in out if x.startswith("snapshot refused")]
    # ingest of another estate's snapshot: the refusal.
    assert _ingest(db, *_export(tmp_path / "other", "github", _github("other-org"), "2026-11-14T10:10:00Z",
                                "other-org")) == 4
    assert capsys.readouterr().err == REFUSED.format(**{**k, "held": SHOWN})
    # Control: a plain name is shown as it is in each of the three (the tests above).


def test_ingest_of_two_kinds_applies_the_one_of_the_estate_held_and_refuses_the_other(tmp_path, capsys):
    aws, gh = KINDS["aws"], KINDS["github"]
    db = _first(tmp_path, "github", _first(tmp_path, "aws", str(tmp_path / "m.db")))
    github_rows = [r for r in _tables(db)["entities"] if "github.state" in r]
    assert github_rows
    capsys.readouterr()
    # The AWS export comes first in ingest's order and is of another account; the GitHub one
    # after it is of the owner held. As with a snapshot refused as older, the other still applies.
    assert _ingest(db, *_export(tmp_path / "aws-other", "aws", aws["second"](), OTHER_AT, aws["other"]),
                   *_export(tmp_path / "gh-fixed", "github", gh["fixed"](), OTHER_AT, gh["held"])) == 4
    out = capsys.readouterr()
    assert out.err == REFUSED.format(**aws)
    assert _status(db, "aws") == ["open"] and _status(db, "github") == ["resolved"]
    assert Store(db).source("aws.state")["last_success"] == FIRST_TS
    # Control: with the AWS export of the account held, both apply and the exit is 0.
    db2 = _first(tmp_path / "c", "github", _first(tmp_path / "c", "aws", str(tmp_path / "c.db"))) \
        if (tmp_path / "c").mkdir() is None else None
    assert _ingest(db2, *_export(tmp_path / "aws-fixed", "aws", aws["fixed"](), OTHER_AT, aws["held"]),
                   *_export(tmp_path / "gh-fixed-2", "github", gh["fixed"](), OTHER_AT, gh["held"])) == 0
    assert _status(db2, "aws") == ["resolved"] and _status(db2, "github") == ["resolved"]
    # The same in one call of the pipeline, where both collectors share one time.
    store = Store(":memory:")
    pipe = Pipeline(store, load_rules(), FixedClock(NOW))
    first, other = tmp_path / "p-first", tmp_path / "p-other"
    for d, files in ((first, {**aws["first"](aws["held"]), **gh["first"](gh["held"])}),
                     (other, {**aws["fixed"](), **_github("other-org")})):
        d.mkdir()
        for name, data in files.items():
            (d / name).write_bytes(data)
    paths = lambda d: {"aws": (d / "iam.json", d / "s3-buckets.json", d / "s3-tags.json"), "github": d / "github.json"}
    held = {"aws.state": aws["held"], "github.state": gh["held"]}
    assert pipe.snapshot(**paths(first), at=FIRST_AT, identities=held)["applied"] == ["aws.state", "github.state"]
    changes = pipe.snapshot(**paths(other), at=OTHER_AT, identities={**held, "github.state": "other-org"})
    assert changes["applied"] == ["aws.state"] and [r[:2] for r in changes["refused"]] == [("github.state", "estate")]
    assert store.entity(gh["primary"]) is not None and store.source("github.state")["last_success"] == FIRST_TS
    assert [f["status"] for f in store.findings(rule_id="POST-IAM-007")] == ["resolved"]


# The review of slice 8c. Exit status 3 means a snapshot was refused as older or as a conflict,
# which a script may pass over. A snapshot of another estate is a job sent to the wrong database.
@pytest.mark.parametrize("why", ["file-missing", "file-changed", "time-not-valid"])
def test_export_of_another_estate_whose_files_do_not_match_its_manifest_is_refused_for_its_estate(tmp_path, capsys,
                                                                                                  why):
    k = KINDS["github"]
    db = _first(tmp_path, "github")
    before = _tables(db)
    capsys.readouterr()

    def broken(name, estate):
        args = _export(tmp_path / name, "github", _github(estate), OTHER_AT, estate)
        d = tmp_path / name
        if why == "file-missing":
            (d / "github.json").unlink()
        elif why == "file-changed":
            (d / "github.json").write_bytes(b"{}")
        else:
            m = json.loads((d / manifest.MANIFEST["github"]).read_text())
            (d / manifest.MANIFEST["github"]).write_text(json.dumps({**m, "exported_at": "not a time"}))
        return args

    # Its manifest names the other owner, so it is refused as of another estate: the source
    # the model holds is not marked failed, and nothing else changes.
    assert _ingest(db, *broken("other", k["other"])) == 4
    assert capsys.readouterr().err == REFUSED.format(**k)
    assert _tables(db) == before and Store(db).source("github.state")["status"] == "ok"
    # Control: a manifest that is not a manifest of this kind names no estate it can be held to,
    # so its export is a failed read, as before.
    d = tmp_path / "not-github"
    _export(d, "github", _github(k["other"]), OTHER_AT, k["other"])
    (d / manifest.MANIFEST["github"]).write_text(json.dumps({"kind": "github", "owner": k["other"]}))
    assert _ingest(db, "--github-export", str(d)) == 2
    assert Store(db).source("github.state")["status"] == "failed" and "collector failed" in capsys.readouterr().err
    # Control: the same broken export of the owner the model holds fails its collector, exit 2.
    db = _first(tmp_path / "same", "github") if (tmp_path / "same").mkdir() is None else None
    capsys.readouterr()
    assert _ingest(db, *broken("same-owner", k["held"])) == 2
    assert Store(db).source("github.state")["status"] == "failed" and "collector failed" in capsys.readouterr().err


def test_refusal_for_the_estate_exits_4_before_an_older_snapshot_and_2_before_it(tmp_path, capsys):
    aws, gh = KINDS["aws"], KINDS["github"]
    db = _first(tmp_path, "github", _first(tmp_path, "aws", str(tmp_path / "m.db")))
    capsys.readouterr()
    other_account = _export(tmp_path / "aws-other", "aws", aws["second"](), OTHER_AT, aws["other"])
    older = _export(tmp_path / "gh-older", "github", _github(), OLDER_AT, gh["held"])
    # A snapshot of another account and an older one of the owner held, in one run: 4, not 3.
    assert _ingest(db, *other_account, *older) == 4
    err = capsys.readouterr().err.splitlines()
    assert err[0] == REFUSED.format(**aws).rstrip("\n") and err[1].startswith("snapshot refused: github.state: is older")
    # Control: the older one alone exits 3.
    assert _ingest(db, *older) == 3
    # A source that is not current comes first: the GitHub export the model holds, sent again
    # after a failed one, is noted, and the run exits 2 with the refusal still on its line.
    broken = _export(tmp_path / "gh-broken", "github", {"github.json": b"{}"}, OTHER_AT, gh["held"])
    assert _ingest(db, *broken) == 2
    capsys.readouterr()
    assert _ingest(db, *other_account, "--github-export", str(tmp_path / "first-github")) == 2
    out = capsys.readouterr()
    assert out.err == REFUSED.format(**aws) and "note: github.state was applied" not in out.out
    assert "sending this snapshot again does not show" in out.out
    # Control: the other account's export alone exits 4.
    assert _ingest(db, *other_account) == 4


def test_refusal_names_both_estates_and_its_advice_when_no_character_of_either_name_is_printable(tmp_path, capsys):
    # term() shows such a character in up to 8 characters, so two names cut to 100 characters
    # make a reason of some 1,800: cut at 500, the line lost the estate held and the advice.
    k = KINDS["github"]
    held, other = "\U0010fffd" * 100, "\U000e0001" * 5000
    db = _first(tmp_path, "github", spelled=held)
    before = _tables(db)
    capsys.readouterr()
    assert _ingest(db, *_export(tmp_path / "other", "github", _github("other-org"), OTHER_AT, other)) == 4
    err = capsys.readouterr().err
    assert err == REFUSED.format(**{**k, "held": "\\u10fffd" * 100, "other": "\\ue0001" * 100})
    assert err.count("\n") == 1 and _tables(db) == before
    # Control: the line is bounded, here by the cut of each name; plain names read as they are.
    assert len(err) < 2000
    assert _ingest(db, *_export(tmp_path / "plain", "github", _github("other-org"), OTHER_AT, "other-org")) == 4
    assert capsys.readouterr().err == REFUSED.format(**{**k, "held": "\\u10fffd" * 100})


def test_held_estate_whose_name_ends_in_full_stops_keeps_them_on_its_source_line(tmp_path, capsys):
    db = _first(tmp_path, "github", spelled="example-org...")
    line = _source_lines(db, capsys)[3]
    # The source line goes on after the name, with what is not evaluated: the name keeps its
    # three full stops, and no escape is left hanging before the semicolon.
    assert line.startswith(f"- source github.state: ok, last good run {FIRST_TS}; holds GitHub owner"
                           " example\\-org\\.\\.\\.; not evaluated: private")
    # Control: a source that failed ends in a full stop of its own, which still goes before the parts.
    assert _ingest(db, *_export(tmp_path / "failed", "github", {"github.json": b"{}"}, OTHER_AT,
                                "example-org...")) == 2
    line = _source_lines(db, capsys)[3]
    assert " incomplete; holds GitHub owner example\\-org\\.\\.\\.; not evaluated: private" in line
    assert line.endswith(".") and not line.endswith("..")


def test_snapshot_not_checked_is_noted_when_another_collector_of_the_same_run_fails(tmp_path, capsys):
    k = KINDS["aws"]
    db = _first(tmp_path, "aws")
    broken = tmp_path / "github.json"
    broken.write_bytes(b"{}")
    # AWS files that name no account (since slice 10c one that lists the account's roles names it).
    args = _raw(tmp_path / "raw", "aws", _aws_unnamed(), OTHER_AT) + ["--github", str(broken)]
    capsys.readouterr()
    # The AWS files are applied and the GitHub file fails, in one run: the note that the AWS
    # snapshot could not be checked against the account held is still printed.
    assert _ingest(db, *args) == 2
    out = capsys.readouterr()
    assert UNCHECKED.format(**k) in out.out.splitlines() and out.err.startswith("collector failed: ")
    assert _status(db, "aws") == ["resolved"] and _estate(db, "aws") == k["held"]
    # Control: on a model that holds no estate, the same run has no such note.
    db = str(tmp_path / "none.db")
    assert _ingest(db, *_raw(tmp_path / "raw-first", "aws", _aws_unnamed(), FIRST_AT)) == 0
    assert _estate(db, "aws") is None
    capsys.readouterr()
    assert _ingest(db, *args) == 2
    assert "could not be checked" not in capsys.readouterr().out
