"""Slice 10c: a snapshot file that names its estate is checked against the model, with or without
a manifest.

Slice 8c took a snapshot's estate from the export's manifest alone, so a file given alone was
applied to any model, and an export whose manifest named one estate over a file of another was
applied as the manifest's. The file of a Google Cloud, GitHub or Entra ID snapshot names its estate
(the project's ID, the account's login, the organization's ID), and so does an AWS IAM file, in
the ARN of each role, user, group and policy of the account's own. The pipeline now reads that
name once the file is read and before anything is applied. Another estate than the model holds
is refused with exit 4, and so is a manifest that names another estate than its file; nothing is
written. An estate's name that is empty, or is not text that can be written, is refused before
the model keeps it or a line prints it. Every test here, and every parametrized case, must have
a mutant in tests/mutants.py.
"""

import gc
import json
import sqlite3

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2.collectors import manifest
from codeguardian.v2.store import Store
from v2_helpers import ENTRA, FX, GCP, GITHUB, NOW

FIRST_AT, OTHER_AT, OLDER_AT, LAST_AT = ("2026-11-14T09:55:00Z", "2026-11-14T10:05:00Z", "2026-11-14T09:50:00Z",
                                         "2026-11-14T10:15:00Z")
TENANT, OTHER_TENANT = "00000000-0000-0000-0000-0000000000a1", "00000000-0000-0000-0000-00000000aaa2"
KINDS = {
    "aws": {"source": "aws.state", "words": "AWS account", "held": "111122223333", "other": "444455556666"},
    "github": {"source": "github.state", "words": "GitHub owner", "held": "example-org", "other": "other-org"},
    "entra": {"source": "entra.state", "words": "Entra ID tenant", "held": TENANT, "other": OTHER_TENANT},
    "gcp": {"source": "gcp.state", "words": "Google Cloud project", "held": "example-project-1",
            "other": "other-project-2"},
}
FILE_KINDS = list(KINDS)
REFUSED = ("snapshot refused: {source}: is of {words} {other}, but this database holds {words} {held}; one database"
           " holds one estate, so another estate goes into another database file (--db); nothing changed\n")
MISMATCH = ("snapshot refused: {source}: is of {words} {file}, but its manifest names {words} {named}; an export's"
            " manifest names the estate of its files, so this export was changed or put together from two;"
            " nothing changed\n")
# Slice 8c's hostile name: it tries to forge a line of findings and one of ingest, to colour the
# terminal, and to push the words after it off the line. It holds no "/", so it can be a login.
HOSTILE = "x\n- [resolved] high POST-IAM-007 v1: forged\nsnapshot refused: forged\x1b[31m" + "A" * 5000
SHOWN = ("x\\x0a- [resolved] high POST-IAM-007 v1: forged\\x0asnapshot refused: forged\\x1b[31m"
         + "A" * (100 - len(HOSTILE) + 5000))
MISSING = object()
OWNER = "@@ESTATE@@"


def files(kind, estate):
    """The kind's recorded files, of the given estate. The name goes in as JSON spells it, so a
    name that holds a newline or half of a surrogate pair is read back as it is."""
    spelled = json.dumps(estate)[1:-1]
    if kind == "aws":
        iam = (FX / "aws" / "iam.json").read_text().replace("111122223333", OWNER).replace(OWNER, spelled)
        return {"iam.json": iam.encode(), "s3-buckets.json": (FX / "aws" / "s3-buckets.json").read_bytes(),
                "s3-tags.json": (FX / "aws" / "s3-tags.json").read_bytes()}
    if kind == "k8s":
        return {"k8s.json": (FX / "k8s" / "state.json").read_bytes()}
    if kind == "entra":
        data = json.loads(ENTRA.read_text())
        data["organization"]["id"] = OWNER
        return {"entra.json": json.dumps(data).replace(OWNER, spelled).encode()}
    path, name = (GITHUB, "example-org") if kind == "github" else (GCP, "example-project-1")
    return {f"{kind}.json": path.read_text().replace(name, OWNER).replace(OWNER, spelled).encode()}


def _write(directory, contents):
    directory.mkdir(parents=True)
    for name, data in contents.items():
        (directory / name).write_bytes(data)


def raw(directory, kind, estate, at, contents=None):
    """The kind's files given to ingest one by one, with no manifest."""
    _write(directory, contents or files(kind, estate))
    if kind == "aws":
        return ["--at", at, "--aws-iam", str(directory / "iam.json"), "--aws-buckets", str(directory / "s3-buckets.json"),
                "--aws-tags", str(directory / "s3-tags.json")]
    return ["--at", at, f"--{kind}", str(directory / f"{kind}.json")]


def export(directory, kind, in_file, named, at):
    """An export directory written by hand: the files of the estate in_file, and a manifest with
    their hashes that names the estate named (or has no such key, for MISSING)."""
    contents = files(kind, in_file)
    _write(directory, contents)
    m = {"format": manifest.FORMAT, "kind": kind, "exported_at": at,
         "files": {name: manifest.sha256(data) for name, data in contents.items()}}
    if named is not MISSING:
        m[manifest.ESTATE_KEY[kind]] = named
    (directory / manifest.MANIFEST[kind]).write_text(json.dumps(m))
    return [f"--{kind}-export", str(directory)]


def ingest(db, *args):
    return cli(["ingest", "--db", str(db), "--now", NOW, *args])


def settled(db):
    """The bytes of a database file that no connection has yet to write to (as in the exit-code
    tests): a later change to them is a write by the command under test."""
    gc.collect()
    con = sqlite3.connect(str(db))
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    return (db).read_bytes()


def estate(db, kind):
    store = Store(str(db))
    try:
        return store.setting(f"identity:{KINDS.get(kind, {'source': f'{kind}.state'})['source']}")
    finally:
        store.close()


def rows(db):
    """How many rows the model, the journal and the sources hold, and the settings."""
    con = sqlite3.connect(str(db))
    try:
        counts = {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("entities", "snapshots", "sources")}
        return counts, sorted(con.execute("SELECT name, value FROM settings").fetchall())
    finally:
        con.close()


def hold(db, kind, name):
    """The model holds the estate for the kind's collector, as a model written by slice 8c may
    hold one that only a manifest named."""
    con = sqlite3.connect(str(db))
    con.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (f"identity:{KINDS[kind]['source']}", name))
    con.commit()
    con.close()


def first(tmp_path, kind, name="m.db"):
    """A database whose model holds the kind's first estate, from an export that names it."""
    db = tmp_path / name
    k = KINDS[kind]
    assert ingest(db, *export(tmp_path / f"first-{kind}-{name}", kind, k["held"], k["held"], FIRST_AT)) == 0
    assert estate(db, kind) == k["held"]
    return db


# --- the three cases of the WAITING.md entry --------------------------------------------------------------------

@pytest.mark.parametrize("kind", FILE_KINDS)
def test_a_file_of_another_estate_than_the_model_holds_is_refused_with_exit_4_and_changes_nothing(tmp_path, capsys,
                                                                                                    kind):
    k = KINDS[kind]
    db = first(tmp_path, kind)
    before = settled(db)
    capsys.readouterr()
    # The file alone, with --at: it is read, its estate is another, and nothing is written.
    assert ingest(db, *raw(tmp_path / "other", kind, k["other"], OTHER_AT)) == 4
    out = capsys.readouterr()
    assert out.err == REFUSED.format(**k) and out.out.splitlines()[-1] == "opened 0, resolved 0 findings"
    assert settled(db) == before
    # An older one is refused for its estate too, not as older: journalled as older, the history
    # would replay it into the first estate's.
    assert ingest(db, *raw(tmp_path / "older", kind, k["other"], OLDER_AT)) == 4
    assert capsys.readouterr().err == REFUSED.format(**k) and settled(db) == before
    # The JSON document says the same.
    assert ingest(db, *raw(tmp_path / "json", kind, k["other"], OTHER_AT), "--format", "json") == 4
    doc = json.loads(capsys.readouterr().out)
    entry = next(s for s in doc["sources"] if s["name"] == k["source"])
    assert (entry["result"], entry["verdict"]) == ("refused", "estate") and settled(db) == before
    # Control: the file of the estate the model holds is checked and applied, with no line that it
    # could not be checked.
    assert ingest(db, *raw(tmp_path / "same", kind, k["held"], OTHER_AT)) == 0
    out = capsys.readouterr()
    assert out.err == "" and "could not be checked" not in out.out and settled(db) != before


@pytest.mark.parametrize("kind", FILE_KINDS)
def test_an_export_whose_file_is_of_another_estate_than_its_manifest_is_refused_with_exit_4(tmp_path, capsys, kind):
    k = KINDS[kind]
    words = {"source": k["source"], "words": k["words"], "file": k["other"], "named": k["held"]}
    # On a model that holds the estate the manifest names: refused once the file is read.
    db = first(tmp_path, kind)
    before = settled(db)
    capsys.readouterr()
    assert ingest(db, *export(tmp_path / "mixed", kind, k["other"], k["held"], OTHER_AT)) == 4
    assert capsys.readouterr().err == MISMATCH.format(**words) and settled(db) == before
    # On a model that holds nothing: refused the same way, and nothing of it is written.
    empty = tmp_path / "empty.db"
    assert ingest(empty, *export(tmp_path / "mixed-2", kind, k["other"], k["held"], OTHER_AT)) == 4
    assert capsys.readouterr().err == MISMATCH.format(**words)
    assert rows(empty)[0] == {"entities": 0, "snapshots": 0, "sources": 0}
    assert not [name for name, _ in rows(empty)[1] if name.startswith("identity:")]
    # Control: a manifest that names the estate of its file applies, and the model holds it.
    assert ingest(empty, *export(tmp_path / "whole", kind, k["other"], k["other"], OTHER_AT)) == 0
    assert estate(empty, kind) == k["other"] and capsys.readouterr().err == ""


@pytest.mark.parametrize("case", ["github", "entra", "gcp-is-not"])
def test_a_manifest_and_its_file_that_spell_one_estate_in_another_letter_case_are_one(tmp_path, capsys, case):
    kind = case.split("-")[0]
    k = KINDS[kind]
    named = k["held"].upper()
    assert named != k["held"]
    db = tmp_path / "m.db"
    code = ingest(db, *export(tmp_path / "first", kind, k["held"], named, FIRST_AT))
    if case == "gcp-is-not":
        # A project ID is compared whole, as slice 8c compares it with the one held.
        assert code == 4
        assert capsys.readouterr().err == MISMATCH.format(source=k["source"], words=k["words"], file=k["held"],
                                                          named=named)
        assert estate(db, kind) is None
        return
    # A login and a tenant ID are compared without regard to letter case, and the model keeps the
    # manifest's spelling, as before this slice.
    assert code == 0 and estate(db, kind) == named and capsys.readouterr().err == ""
    # The file alone, in either spelling, is the same estate.
    assert ingest(db, *raw(tmp_path / "raw", kind, k["held"], OTHER_AT)) == 0
    assert ingest(db, *raw(tmp_path / "raw-2", kind, named, LAST_AT)) == 0
    assert estate(db, kind) == named and capsys.readouterr().err == ""


# kind -> the cases of a manifest's estate name that are refused. An AWS export of an account with
# nothing of its own names none, so its account_id may be missing or null.
BAD_NAMES = {"empty": "", "half-character": "\ud800", "not-text": 111122223333, "missing": MISSING}
FORM_CASES = [f"{kind}-{what}" for kind in ("aws", "k8s", "github", "entra", "gcp") for what in BAD_NAMES
              if (kind, what) != ("aws", "missing")]
GOOD = {"aws": "111122223333", "k8s": "prod-east", "github": "example-org", "entra": TENANT, "gcp": "example-project-1"}


@pytest.mark.parametrize("case", FORM_CASES)
def test_a_manifest_whose_estate_name_is_empty_or_not_text_is_refused_before_anything_is_applied(tmp_path, capsys,
                                                                                                    case):
    kind, what = case.split("-", 1)
    key = manifest.ESTATE_KEY[kind]
    db = tmp_path / "m.db"
    args = export(tmp_path / "bad", kind, GOOD[kind], BAD_NAMES[what], FIRST_AT)
    assert ingest(db, *args) == 2
    out = capsys.readouterr()
    assert out.err.startswith(f"collector failed: {kind} export in ")
    assert f": manifest has no {key} that names its " in out.err and "or not text that can be written" in out.err
    # Nothing of it was applied or kept, and the line that names the export is not printed.
    assert rows(db)[0]["entities"] == 0 and rows(db)[0]["snapshots"] == 0 and estate(db, kind) is None
    assert " taken at " not in out.out
    # Control: the same export with its name applies.
    good = tmp_path / "good.db"
    assert ingest(good, *export(tmp_path / "good", kind, GOOD[kind], GOOD[kind], FIRST_AT)) == 0
    assert estate(good, kind) == GOOD[kind] and capsys.readouterr().err == ""
    # On a model that holds an estate, such a name is not compared with it as another estate's: it
    # names none, and the export is a failed read, as one whose manifest has no name at all.
    assert ingest(good, *export(tmp_path / "bad-again", kind, GOOD[kind], BAD_NAMES[what], OTHER_AT)) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"collector failed: {kind} export in ") and "snapshot refused" not in err
    assert estate(good, kind) == GOOD[kind]


def test_a_file_that_names_its_estate_with_no_text_that_can_be_written_fails_its_collector(tmp_path, capsys):
    db = tmp_path / "m.db"
    # A GitHub file whose login is half of a surrogate pair: the collector reads any login that is
    # text, and the store cannot write this one.
    assert ingest(db, *raw(tmp_path / "half", "github", "\ud800", FIRST_AT)) == 2
    out = capsys.readouterr()
    assert out.err.startswith("collector failed: github.state: the GitHub owner that the file names is not text that"
                              " can be written\n")
    assert rows(db)[0]["entities"] == 0 and rows(db)[0]["snapshots"] == 0 and estate(db, "github") is None
    # Control: the same file with a plain login applies.
    assert ingest(db, *raw(tmp_path / "plain", "github", "example-org", OTHER_AT)) == 0
    assert estate(db, "github") == "example-org"


def test_a_file_whose_name_cannot_be_written_fails_its_own_collector_and_the_others_still_run(tmp_path, capsys):
    db = first(tmp_path, "github")
    capsys.readouterr()
    # One run: the GitHub file names its owner with half of a surrogate pair, and the Google Cloud
    # file after it in the pipeline's order is whole. The GitHub source is marked failed at the
    # file's time, as any collector that cannot read its file, and Google Cloud is still applied.
    args = raw(tmp_path / "half", "github", "\ud800", OTHER_AT) + raw(tmp_path / "gcp", "gcp", "example-project-1",
                                                                      OTHER_AT)[2:]
    assert ingest(db, *args) == 2
    err = capsys.readouterr().err
    assert err.startswith("collector failed: github.state: the GitHub owner that the file names is not text that"
                          " can be written\n")
    store = Store(str(db))
    try:
        gh = store.source("github.state")
        assert (gh["status"], gh["last_attempt"], gh["last_success"]) == (
            "failed", "2026-11-14T10:05:00.000000Z", "2026-11-14T09:55:00.000000Z")
        assert (store.source("gcp.state") or {}).get("last_success") == "2026-11-14T10:05:00.000000Z"
        assert store.setting("identity:github.state") == "example-org"
    finally:
        store.close()
    # Control: with a plain login of the owner held, both are applied and the GitHub source is ok.
    args = raw(tmp_path / "plain", "github", "example-org", LAST_AT) + raw(tmp_path / "gcp-2", "gcp",
                                                                           "example-project-1", LAST_AT)[2:]
    assert ingest(db, *args) == 0
    store = Store(str(db))
    try:
        assert store.source("github.state")["status"] == "ok"
    finally:
        store.close()


# --- a model made before this slice ------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", FILE_KINDS)
def test_a_model_made_before_this_slice_takes_its_own_next_snapshot(tmp_path, capsys, kind):
    k = KINDS[kind]
    # Before this slice, an export whose manifest named the first estate over a file of the other
    # was applied, and the model held the manifest's: the facts are the other's, the estate the first.
    db = tmp_path / "m.db"
    assert ingest(db, *export(tmp_path / "before", kind, k["other"], k["other"], FIRST_AT)) == 0
    hold(db, kind, k["held"])
    capsys.readouterr()
    # Its own next snapshot, given alone or as an export, is applied and checked.
    assert ingest(db, *raw(tmp_path / "raw", kind, k["held"], OTHER_AT)) == 0
    out = capsys.readouterr()
    assert out.err == "" and "could not be checked" not in out.out
    assert ingest(db, *export(tmp_path / "next", kind, k["held"], k["held"], LAST_AT)) == 0
    assert estate(db, kind) == k["held"] and capsys.readouterr().err == ""
    # A model whose estate a manifest spelled in other letters takes its file too (a login, a tenant).
    if kind in ("github", "entra"):
        hold(db, kind, k["held"].upper())
        assert ingest(db, *raw(tmp_path / "spelled", kind, k["held"], "2026-11-14T10:20:00Z")) == 0
        assert estate(db, kind) == k["held"].upper()
    # Control: the file of the estate its facts came from is another estate's now, and is refused.
    before = settled(db)
    assert ingest(db, *raw(tmp_path / "facts", kind, k["other"], "2026-11-14T10:25:00Z")) == 4
    assert settled(db) == before


@pytest.mark.parametrize("kind", FILE_KINDS + ["k8s-pins-nothing"])
def test_a_file_given_alone_pins_the_estate_of_a_model_that_holds_none(tmp_path, capsys, kind):
    db = tmp_path / "m.db"
    if kind == "k8s-pins-nothing":
        # A Kubernetes file does not name its cluster, so it pins none, as before this slice.
        assert ingest(db, *raw(tmp_path / "raw", "k8s", None, FIRST_AT)) == 0
        assert estate(db, "k8s") is None
        assert ingest(db, *export(tmp_path / "other", "k8s", None, "prod-west", OTHER_AT)) == 0
        assert estate(db, "k8s") == "prod-west"
        return
    k = KINDS[kind]
    assert ingest(db, *raw(tmp_path / "raw", kind, k["held"], FIRST_AT)) == 0
    assert estate(db, kind) == k["held"]
    before = settled(db)
    capsys.readouterr()
    # Before this slice the next export of another estate was applied over it.
    assert ingest(db, *export(tmp_path / "other", kind, k["other"], k["other"], OTHER_AT)) == 4
    assert capsys.readouterr().err == REFUSED.format(**k) and settled(db) == before


# --- AWS: the account of the ARNs --------------------------------------------------------------------------------

AWS_ENTRIES = {
    "role": ("RoleDetailList", {"RoleName": "r", "Arn": "arn:aws:iam::{a}:role/r", "RolePolicyList": [],
                                "AttachedManagedPolicies": [], "AssumeRolePolicyDocument": {}}),
    "user": ("UserDetailList", {"UserName": "u", "Arn": "arn:aws:iam::{a}:user/u"}),
    "group": ("GroupDetailList", {"GroupName": "g", "Arn": "arn:aws:iam::{a}:group/g"}),
    "policy": ("Policies", {"Arn": "arn:aws:iam::{a}:policy/p", "PolicyVersionList": []}),
}


def _aws_with(directory, entries, at):
    """AWS files whose IAM file lists the given (list, entry) pairs and an AWS managed policy."""
    iam = {"RoleDetailList": [], "UserDetailList": [], "GroupDetailList": [],
           "Policies": [{"Arn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "PolicyVersionList": []}]}
    for key, entry in entries:
        iam[key].append(entry)
    contents = {**files("aws", "111122223333"), "iam.json": json.dumps(iam).encode()}
    return raw(directory, "aws", None, at, contents)


def _entry(what, account):
    key, entry = AWS_ENTRIES[what]
    return key, json.loads(json.dumps(entry).replace("{a}", account))


@pytest.mark.parametrize("what", list(AWS_ENTRIES))
def test_an_aws_file_names_the_account_of_each_role_user_group_and_policy_of_its_own(tmp_path, capsys, what):
    k = KINDS["aws"]
    db = first(tmp_path, "aws")
    before = settled(db)
    capsys.readouterr()
    # The one entity of the account's own is of another account: the file is of that account.
    assert ingest(db, *_aws_with(tmp_path / "other", [_entry(what, k["other"])], OTHER_AT)) == 4
    assert capsys.readouterr().err == REFUSED.format(**k) and settled(db) == before
    # Control: of the account held, it is applied, with no line that it could not be checked.
    assert ingest(db, *_aws_with(tmp_path / "same", [_entry(what, k["held"])], OTHER_AT)) == 0
    assert "could not be checked" not in capsys.readouterr().out


def test_an_aws_file_whose_arns_name_two_accounts_fails_its_collector(tmp_path, capsys):
    db = tmp_path / "m.db"
    entries = [_entry("role", "111122223333"), _entry("user", "444455556666")]
    assert ingest(db, *_aws_with(tmp_path / "two", entries, FIRST_AT)) == 2
    assert capsys.readouterr().err.startswith(
        "collector failed: aws iam: the ARNs of its roles, users, groups and policies name 2 accounts (111122223333,"
        " 444455556666); an export is of one account\n")
    assert rows(db)[0]["entities"] == 0 and estate(db, "aws") is None
    # Control: the same file with both of one account is read, and the model holds that account;
    # the AWS managed policy's ARN names no account.
    entries = [_entry("role", "111122223333"), _entry("user", "111122223333")]
    assert ingest(db, *_aws_with(tmp_path / "one", entries, OTHER_AT)) == 0
    assert estate(db, "aws") == "111122223333"


def _second(what, account):
    """A second entry of the kind's list, with a name of its own, in the given account."""
    key, entry = _entry(what, account)
    name_key = {"role": "RoleName", "user": "UserName", "group": "GroupName"}[what]
    entry[name_key] = "second"
    entry["Arn"] = entry["Arn"].rsplit("/", 1)[0] + "/second"
    return key, entry


@pytest.mark.parametrize("what", ["role", "user", "group"])
def test_an_aws_file_whose_second_role_user_or_group_is_of_another_account_fails_its_collector(tmp_path, capsys,
                                                                                               what):
    # Each entry of a list is read, not only the first: the second of another account makes the
    # file name two accounts.
    db = tmp_path / "m.db"
    entries = [_entry(what, "111122223333"), _second(what, "444455556666")]
    assert ingest(db, *_aws_with(tmp_path / "two", entries, FIRST_AT)) == 2
    assert capsys.readouterr().err.startswith(
        "collector failed: aws iam: the ARNs of its roles, users, groups and policies name 2 accounts (111122223333,"
        " 444455556666); an export is of one account\n")
    assert rows(db)[0]["entities"] == 0 and estate(db, "aws") is None
    # Control: both of the one account are read, and the model holds it.
    entries = [_entry(what, "111122223333"), _second(what, "111122223333")]
    assert ingest(db, *_aws_with(tmp_path / "one", entries, OTHER_AT)) == 0
    assert estate(db, "aws") == "111122223333"


@pytest.mark.parametrize("partition", ["aws-us-gov", "aws-cn"])
def test_an_aws_file_of_another_partition_names_the_account_of_its_arns(tmp_path, capsys, partition):
    # An ARN of AWS GovCloud or China, arn:aws-us-gov:iam::ACCOUNT:..., names its account in the
    # same field, as the export reads it for its manifest.
    k = KINDS["aws"]
    db = first(tmp_path, "aws")
    before = settled(db)
    capsys.readouterr()

    def role(account):
        key, entry = _entry("role", account)
        entry["Arn"] = entry["Arn"].replace("arn:aws:", f"arn:{partition}:", 1)
        return key, entry

    assert ingest(db, *_aws_with(tmp_path / "other", [role(k["other"])], OTHER_AT)) == 4
    assert capsys.readouterr().err == REFUSED.format(**k) and settled(db) == before
    # Control: of the account held, it is applied, with no line that it could not be checked.
    assert ingest(db, *_aws_with(tmp_path / "same", [role(k["held"])], OTHER_AT)) == 0
    out = capsys.readouterr()
    assert out.err == "" and "could not be checked" not in out.out


# --- the words of a refusal --------------------------------------------------------------------------------------

def test_a_hostile_name_in_a_file_or_its_manifest_forges_no_line_and_is_cut(tmp_path, capsys):
    k = KINDS["github"]
    db = first(tmp_path, "github")
    before = settled(db)
    capsys.readouterr()
    # A file of a hostile login, alone: the refusal names it escaped and cut, on one line.
    assert ingest(db, *raw(tmp_path / "hostile", "github", HOSTILE, OTHER_AT)) == 4
    out = capsys.readouterr()
    assert out.err == REFUSED.format(**{**k, "other": SHOWN}) and out.err.count("\n") == 1
    assert "\x1b" not in out.out + out.err and settled(db) == before
    # A manifest that names it over a plain file, and a plain manifest over its file.
    words = {"source": k["source"], "words": k["words"]}
    for name, in_file, named in (("m1", "other-org", HOSTILE), ("m2", HOSTILE, "other-org")):
        assert ingest(tmp_path / f"{name}.db", *export(tmp_path / name, "github", in_file, named, OTHER_AT)) == 4
        err = capsys.readouterr().err
        assert err == MISMATCH.format(**words, file=SHOWN if in_file == HOSTILE else in_file,
                                      named=SHOWN if named == HOSTILE else named)
        assert err.count("\n") == 1 and "\x1b" not in err
    # Control: plain names read as they are.
    assert ingest(db, *raw(tmp_path / "plain", "github", "other-org", OTHER_AT)) == 4
    assert capsys.readouterr().err == REFUSED.format(**k)


def test_ingest_of_two_files_applies_the_one_of_the_estate_held_and_refuses_the_other(tmp_path, capsys):
    db = first(tmp_path, "github", name="m.db")
    assert ingest(db, *export(tmp_path / "gcp", "gcp", "example-project-1", "example-project-1", FIRST_AT)) == 0
    capsys.readouterr()
    # One run: a GitHub file of another owner, and after it in the pipeline's order the Google
    # Cloud file of the project held. As with any refusal, the other is still applied.
    args = raw(tmp_path / "gh", "github", "other-org", OTHER_AT) + raw(tmp_path / "gcp-next", "gcp", "example-project-1",
                                                                       OTHER_AT)[2:]
    assert ingest(db, *args) == 4
    assert capsys.readouterr().err == REFUSED.format(**KINDS["github"])
    store = Store(str(db))
    assert store.source("gcp.state")["last_success"] == "2026-11-14T10:05:00.000000Z"
    assert store.source("github.state")["last_success"] == "2026-11-14T09:55:00.000000Z"
    store.close()
    # Control: with the GitHub file of the owner held, both apply.
    args = raw(tmp_path / "gh-2", "github", "example-org", LAST_AT) + raw(tmp_path / "gcp-last", "gcp",
                                                                          "example-project-1", LAST_AT)[2:]
    assert ingest(db, *args) == 0


@pytest.mark.parametrize("how", ["account-id-null", "manifest-without-the-key"])
def test_an_aws_export_whose_manifest_names_no_account_is_checked_by_its_file(tmp_path, capsys, how):
    named = None if how == "account-id-null" else MISSING
    k = KINDS["aws"]
    db = first(tmp_path, "aws")
    before = settled(db)
    capsys.readouterr()
    # The manifest names no account, but the files are another account's: refused for the estate.
    assert ingest(db, *export(tmp_path / "other", "aws", k["other"], named, OTHER_AT)) == 4
    assert capsys.readouterr().err == REFUSED.format(**k) and settled(db) == before
    # On a model that holds none, the account the files name is the one it holds from then on.
    empty = tmp_path / "empty.db"
    assert ingest(empty, *export(tmp_path / "first-empty", "aws", k["held"], named, FIRST_AT)) == 0
    assert estate(empty, "aws") == k["held"] and "could not be checked" not in capsys.readouterr().out


def test_ingest_help_says_a_file_of_another_estate_than_its_manifest_exits_4(capsys):
    with pytest.raises(SystemExit):
        cli(["ingest", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    four = text[text.index(", 4 a snapshot was refused"):text.index("2 comes before 4")]
    assert "or its file is of another estate than its manifest names" in four
