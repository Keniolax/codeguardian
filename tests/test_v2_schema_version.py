"""The store records the version of its layout, and each journal row the version of the tool
that wrote it (slice 8f).

A model written before the version was recorded (version 0) is brought up to date, in one
transaction, by a verb that writes, and is refused by a verb that only reads. A model of a
newer version is refused by every verb. A refused file keeps its bytes.

fixtures/v2/model-3170fd5.sqlite is a model written by the code of commit 3170fd5; the text
file beside it gives the commands. Each test works on a copy.
"""

import gc
import hashlib
import importlib
import json
import shutil
import sqlite3
import threading
import tomllib

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import store as store_module
from codeguardian.v2.schema import TOOL_VERSION, TOOL_VERSION_NOT_KNOWN
from codeguardian.v2.store import SCHEMA_VERSION, Store, StoreError
from v2_helpers import FX, NOW, SNAPSHOT_AT

OLD = FX.parent / "v2" / "model-3170fd5.sqlite"
OLD_FINDINGS = FX.parent / "v2" / "model-3170fd5.findings.txt"
OLD_NOTES = FX.parent / "v2" / "model-3170fd5.txt"
LATER = "2026-11-14T10:00:00Z"
AWS = ["--aws-iam", str(FX / "aws/iam.json"), "--aws-buckets", str(FX / "aws/s3-buckets.json"),
       "--aws-tags", str(FX / "aws/s3-tags.json")]
K8S = ["--k8s", str(FX / "k8s/state.json")]
AI = ["--ai", str(FX / "ai/inventory.json")]
EVENTS = str(FX / "events/chain.ndjson")
JOURNAL = ["source", "at", "digest", "status", "received_at", "content"]  # the columns of version 0
BEFORE_THE_JOURNAL = ("snapshots", "model_changes", "held", "settings")  # tables commit 327b3eb did not make
OLDER = ("--db was written by an older version of the tool (its schema version is 0, and this tool reads version 1),"
         " and a verb that only reads does not change it; run ingest or watch on it once to bring it up to date"
         " (watch with an empty --input changes nothing else): ")
NEWER = ("--db was written by a newer version of the tool (its schema version is 2, and this tool reads version 1),"
         " so it is not read: ")
FAILED = "--db could not be brought to schema version 1 (OperationalError); nothing in it was changed: "
# verb -> the rest of its command line after --db PATH
VERBS = {
    "ingest": ["--now", NOW, "--at", LATER, *AI],
    "watch": ["--now", NOW, "--input", EVENTS],
    "findings": ["--now", NOW],
    "incidents": ["--now", NOW],
    "plan": ["--now", NOW, "--incident", "83db"],
    "explain": ["--now", NOW, "--incident", "83db", "--provider", "recorded", "--answer",
                str(FX / "explain-answer.json")],
    "ask": ["--now", NOW, "--question", "q", "--provider", "recorded", "--answer", str(FX / "ask-answer.json")],
    "reach": ["--now", NOW, "--from", "agents/sentinel-agent-7d9f", "--to", "agents/report-builder-5c2b",
              "--port", "8080"],
    "bench": ["--events", "5"],
    "prune": ["--now", NOW],
}
# Named here, not taken from cli.py: a verb dropped there must fail its case, not remove it.
READERS = ("findings", "incidents", "plan", "explain", "ask", "reach")
WRITERS = ("ingest", "watch", "bench", "prune")
ANSWERED = {"reach": (0, 1, 2)}  # the statuses of a verb that was not refused; 0 for the others


def _run(verb, db, *rest):
    """The verb through the real entry: its exit status, or what it raised SystemExit with. An
    error that is not a SystemExit (a traceback for the person) fails the test."""
    try:
        return cli([verb, "--db", str(db), *(rest or VERBS[verb])])
    except SystemExit as stop:
        return stop.code


def _refused(verb, words, path, code, capsys):
    """Whether the verb refused the --db path with these words and nothing on stdout: exit 1
    and the words (the interpreter prints a SystemExit's text); for ask 2, as 1 is not one of
    its statuses; for reach 3, as 1 means "denied"."""
    out = capsys.readouterr()
    if out.out:
        return False
    if verb == "ask":
        return code == 2 and out.err == f"codeguardian ask: error: {words}{path}\n"
    if verb == "reach":
        return code == 3 and out.err == f"no answer: StoreError: {words}{path}\n"
    return code == f"{words}{path}" and out.err == ""


def _empty(tmp_path):
    path = tmp_path / "no-records.ndjson"
    path.write_text("")
    return ["--now", NOW, "--input", str(path)]


def _old(tmp_path, name="old.db"):
    """A copy of the model commit 3170fd5 wrote, in a directory of its own."""
    home = tmp_path / name.replace(".", "-")
    home.mkdir()
    return shutil.copyfile(OLD, home / name)


def _new(tmp_path, capsys, name="new.db"):
    """The same model written by this code, with the commands that made the fixture."""
    home = tmp_path / name.replace(".", "-")
    home.mkdir()
    db = home / name
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", SNAPSHOT_AT, *AWS, *K8S, *AI]) == 0
    assert cli(["watch", "--db", str(db), "--now", NOW, "--input", EVENTS]) == 0
    capsys.readouterr()
    return db


def _settled(db):
    """The bytes of a database file that no connection has yet to write to: the stores the
    commands before left open are closed and the write-ahead log is folded in, so a change
    to the bytes is a write by the command under test, committed or not rolled back."""
    gc.collect()
    con = sqlite3.connect(str(db))
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    return db.read_bytes()


def _sql(db, query):
    gc.collect()
    con = sqlite3.connect(str(db))
    try:
        return con.execute(query).fetchall()
    finally:
        con.close()


def _version(db):
    return _sql(db, "PRAGMA user_version")[0][0]


def _columns(db, table):
    return [r[1] for r in _sql(db, f"PRAGMA table_info({table})")]


def _tables(db):
    return sorted(r[0] for r in _sql(db, "SELECT name FROM sqlite_master WHERE type='table'"))


def _rows(db, layout):
    """Every row of the tables of a layout (table -> columns), those columns only."""
    return {t: sorted(_sql(db, f"SELECT {', '.join(cols)} FROM {t}"), key=repr) for t, cols in layout.items()}


def _without_dead(rows):
    """Rows of the entities table, each role's attrs less the github_trust_dead that slice 6k
    writes: the empty list, or None for deployer, whose trust names a repository while the
    model holds no GitHub account, as its github_trust_outside is. Each role's and user's attrs
    are also less the admin_not_evaluated that slice 6o writes: the lines of its not_evaluated
    that may hide a grant of every action, none in this model."""
    out = []
    for r in rows:
        if r[1] in ("iam_role", "iam_user"):
            attrs = json.loads(r[3])
            if r[1] == "iam_role":
                assert attrs.pop("github_trust_dead") == ([] if attrs["github_trust_outside"] == [] else None)
            assert attrs.pop("admin_not_evaluated") == [] and isinstance(attrs["not_evaluated"], list)
            r = (*r[:3], json.dumps(attrs, sort_keys=True), *r[4:])
        out.append(r)
    return sorted(out, key=repr)


def _written_by(db):
    return [r[0] for r in _sql(db, "SELECT tool_version FROM snapshots ORDER BY at, source, digest")]


def _findings(db, capsys):
    capsys.readouterr()
    assert _run("findings", db) == 0
    out = capsys.readouterr()
    assert out.err == ""
    return out.out


# --- a model written before the version was recorded ------------------------------------------

def test_watch_brings_a_model_of_3170fd5_up_to_date_and_changes_no_row(tmp_path, capsys):
    digest = hashlib.sha256(OLD.read_bytes()).hexdigest()
    assert f"sha256 of {OLD.name}: {digest}\n" in OLD_NOTES.read_text()
    db = _old(tmp_path)
    assert _version(db) == 0 and _columns(db, "snapshots") == JOURNAL
    layout = {t: _columns(db, t) for t in _tables(db)}
    before = _rows(db, layout)
    assert len(layout) == 11 and len(before["snapshots"]) == 3
    assert [t for t, rows in before.items() if not rows] == ["held"]
    assert _run("watch", db, *_empty(tmp_path)) == 0
    assert capsys.readouterr().err == "records read 0, duplicates 0, skipped 0\n"
    assert _version(db) == SCHEMA_VERSION == 1
    assert _tables(db) == sorted(layout) and _columns(db, "snapshots") == JOURNAL + ["tool_version"]
    assert _rows(db, layout) == before
    assert _written_by(db) == [TOOL_VERSION_NOT_KNOWN] * 3 and TOOL_VERSION_NOT_KNOWN == "not known"
    # findings prints what the code of 3170fd5 printed for this model, and one line more: the
    # source that slice 10a added, which that model never ran.
    recorded = OLD_FINDINGS.read_text()
    assert recorded.count("\n\nFindings:\n") == 1 and "gcp.state" not in recorded
    never_ran = "- source gcp.state: NEVER RUN. Nothing from it is in the model; findings do not cover it.\n"
    shown = recorded.replace("\n\nFindings:\n", "\n" + never_ran + "\nFindings:\n")
    assert _findings(db, capsys) == shown
    assert hashlib.sha256(OLD.read_bytes()).hexdigest() == digest  # the fixture itself is never written
    # Control: the same commands on a new database give the same rows and the same findings.
    new = _new(tmp_path, capsys)
    assert _version(new) == SCHEMA_VERSION
    timeless = {t: [c for c in cols if c not in ("ingested_at", "received_at")] for t, cols in layout.items()}
    rows = _rows(new, timeless)
    # Slice 6k writes github_trust_dead on every role, and slice 6o admin_not_evaluated on every role
    # and user. A model of 3170fd5 holds neither until its next snapshot: the first reads as not
    # known till then, and the second as every line of not_evaluated, as before slice 6o.
    assert timeless["entities"][1:4] == ["type", "domain", "attrs"]
    rows["entities"] = _without_dead(rows["entities"])
    # Slice 10c: the new database holds the account that the AWS file names, and its source line
    # says so. A model of 3170fd5 holds none until its next snapshot.
    assert ("identity:aws.state", "111122223333") in rows["settings"]
    rows["settings"] = [r for r in rows["settings"] if r[0] != "identity:aws.state"]
    assert rows == _rows(db, timeless)
    aws_line = next(ln for ln in shown.splitlines() if ln.startswith("- source aws.state: "))
    assert _findings(new, capsys) == shown.replace(aws_line + "\n", aws_line.rstrip(".")
                                                   + "; holds AWS account 111122223333.\n")


def test_a_new_journal_row_names_the_tool_version_and_a_migrated_one_says_not_known(tmp_path, capsys):
    db = _old(tmp_path)
    before = _sql(db, f"SELECT {', '.join(JOURNAL)} FROM snapshots ORDER BY at, source, digest")
    assert _run("ingest", db) == 0
    rows = _sql(db, f"SELECT {', '.join(JOURNAL)}, tool_version FROM snapshots ORDER BY at, source, digest")
    assert [r[:6] for r in rows[:3]] == before and [r[6] for r in rows[:3]] == ["not known"] * 3
    assert len(rows) == 4 and rows[3][:2] == ("ai.inventory", "2026-11-14T10:00:00.000000Z")
    assert rows[3][6] == TOOL_VERSION and TOOL_VERSION not in ("", "not known")
    store = Store(str(db))
    assert [s["tool_version"] for s in store.snapshots(written_by=True)] == ["not known"] * 3 + [TOOL_VERSION]
    store.close()
    # Control: on a new database every row names the tool's version, refused ones too.
    new = _new(tmp_path, capsys)
    assert _run("ingest", new) == 0
    assert _run("ingest", new, "--now", NOW, "--at", "2026-11-14T09:00:00Z", *AI) == 3  # refused as older
    assert _sql(new, "SELECT status, tool_version FROM snapshots ORDER BY at, source, digest") == [
        ("older", TOOL_VERSION), ("applied", TOOL_VERSION), ("applied", TOOL_VERSION), ("applied", TOOL_VERSION),
        ("applied", TOOL_VERSION)]


@pytest.mark.parametrize("verb", WRITERS)
def test_every_verb_that_writes_brings_an_older_model_up_to_date(tmp_path, capsys, verb):
    db = _old(tmp_path)
    assert _run(verb, db) == 0
    assert _version(db) == SCHEMA_VERSION
    first = "SELECT tool_version FROM snapshots WHERE at = '2026-11-14T09:55:00.000000Z'"  # the fixture's three
    assert _sql(db, first) == [(TOOL_VERSION_NOT_KNOWN,)] * 3
    assert _findings(db, capsys).count("\n- [") == 11
    # Control: the same verb on a model this code wrote leaves its version and its rows' versions.
    new = _new(tmp_path, capsys)
    assert _run(verb, new) == 0
    assert _version(new) == SCHEMA_VERSION and _sql(new, first) == [(TOOL_VERSION,)] * 3


@pytest.mark.parametrize("verb", READERS)
def test_a_verb_that_only_reads_refuses_an_older_model_and_leaves_its_bytes(tmp_path, capsys, verb):
    db = _old(tmp_path)
    before = _settled(db)
    assert before == OLD.read_bytes()
    capsys.readouterr()
    code = _run(verb, db)
    assert _refused(verb, OLDER, db, code, capsys)
    assert db.read_bytes() == before and _settled(db) == before
    assert _version(db) == 0 and _columns(db, "snapshots") == JOURNAL
    # Control: once a verb that writes has run on it, the same command is answered.
    assert _run("watch", db, *_empty(tmp_path)) == 0
    capsys.readouterr()
    assert _run(verb, db) in ANSWERED.get(verb, (0,))
    out = capsys.readouterr()
    assert out.out and "--db" not in out.err


def test_a_model_from_before_the_journal_is_refused_by_a_reader_and_given_its_tables_by_a_writer(tmp_path, capsys):
    # The layout of commit 327b3eb: the fixture without the tables added since.
    db = _old(tmp_path)
    con = sqlite3.connect(str(db))
    for table in BEFORE_THE_JOURNAL:
        con.execute(f"DROP TABLE {table}")
    con.commit()
    con.close()
    before = _settled(db)
    assert len(_tables(db)) == 7
    capsys.readouterr()
    for verb in READERS:
        code = _run(verb, db)
        assert _refused(verb, OLDER, db, code, capsys), verb
    assert _settled(db) == before
    assert _run("watch", db, *_empty(tmp_path)) == 0
    assert _version(db) == SCHEMA_VERSION and len(_tables(db)) == 11
    assert _columns(db, "snapshots") == JOURNAL + ["tool_version"] and _written_by(db) == []
    assert _findings(db, capsys).count("\n- [") == 11
    # Control: with its journal, the same file keeps the journal's rows.
    whole = _old(tmp_path, "whole.db")
    assert _run("watch", whole, *_empty(tmp_path)) == 0
    assert _written_by(whole) == [TOOL_VERSION_NOT_KNOWN] * 3


# --- a model of a newer version ---------------------------------------------------------------

@pytest.mark.parametrize("verb", sorted(VERBS))
def test_every_verb_refuses_a_model_of_a_newer_version_and_leaves_its_bytes(tmp_path, capsys, verb):
    db = _new(tmp_path, capsys)

    def stamp(version):
        con = sqlite3.connect(str(db))
        con.execute(f"PRAGMA user_version={version}")
        con.commit()
        con.close()

    stamp(SCHEMA_VERSION + 1)
    before = _settled(db)
    written = tmp_path / "events.ndjson"
    more = [*VERBS[verb], "--write-events", str(written)] if verb == "bench" else VERBS[verb]
    code = _run(verb, db, *more)
    assert _refused(verb, NEWER, db, code, capsys)
    assert db.read_bytes() == before and _settled(db) == before
    assert _version(db) == SCHEMA_VERSION + 1 and not written.exists()
    with pytest.raises(StoreError):
        Store(str(db))
    with pytest.raises(StoreError):
        Store(str(db), create=False)
    assert _settled(db) == before
    # Control: the same file at this version is not refused.
    stamp(SCHEMA_VERSION)
    assert _run(verb, db, *more) in ANSWERED.get(verb, (0,))
    assert "--db" not in capsys.readouterr().err


# --- bringing a model up to date: all of it or none, and once ----------------------------------

def test_a_migration_that_fails_midway_leaves_the_file_as_it_was(tmp_path, capsys, monkeypatch):
    db = _old(tmp_path)
    before = _settled(db)
    # The journal's new column is added first; then a statement of the layout fails.
    assert store_module.JOURNAL_TO_1.startswith("ALTER TABLE snapshots ADD COLUMN tool_version ")
    with monkeypatch.context() as broken:
        broken.setattr(store_module, "SCHEMA", store_module.SCHEMA + "CREATE TABLE entities (again);\n")
        for verb in WRITERS:
            assert _run(verb, db) == f"{FAILED}{db}", verb
            out = capsys.readouterr()
            assert out.out == "" and out.err == ""
            assert _settled(db) == before, verb
        assert _version(db) == 0 and _columns(db, "snapshots") == JOURNAL
        # The store that refused has let go of the file, with its half-made change undone:
        # another writer can start at once, while the refusal is still held.
        for create in (True, False):
            with pytest.raises(StoreError) as refused:
                Store(str(db), create=create)
            other = sqlite3.connect(str(db), timeout=0)
            other.execute("BEGIN IMMEDIATE")
            other.rollback()
            other.close()
            assert ("could not be brought" if create else "older version") in str(refused.value)
            del refused
        assert _settled(db) == before
    # Control: the same file and verb with the layout as it is.
    assert _run("watch", db, *_empty(tmp_path)) == 0
    assert _version(db) == SCHEMA_VERSION and _columns(db, "snapshots") == JOURNAL + ["tool_version"]


def test_bringing_a_model_up_to_date_twice_changes_nothing_the_second_time(tmp_path, capsys):
    db = _old(tmp_path)
    old = _settled(db)
    assert _run("watch", db, *_empty(tmp_path)) == 0
    once = _settled(db)
    assert once != old
    for verb in ("watch", "findings"):
        assert _run(verb, db, *(_empty(tmp_path) if verb == "watch" else VERBS[verb])) == 0
        assert _settled(db) == once, verb
    store = Store(str(db))
    store.close()
    assert _settled(db) == once
    # Control: a model this code wrote is not changed by opening it either.
    new = _new(tmp_path, capsys)
    first = _settled(new)
    assert _run("watch", new, *_empty(tmp_path)) == 0
    assert _settled(new) == first


# --- a new database, and a file that is no model -----------------------------------------------

@pytest.mark.parametrize("case", ["new-file", "empty-file", "empty-file-read", "in-memory"])
def test_a_new_database_is_at_this_version_and_its_journal_has_the_column(tmp_path, case):
    assert SCHEMA_VERSION >= 1  # 0 is every file written before the version was recorded
    path = ":memory:" if case == "in-memory" else str(tmp_path / "new.db")
    if case.startswith("empty-file"):
        (tmp_path / "new.db").write_bytes(b"")
    store = Store(path, create=case != "empty-file-read")
    assert store.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert [r[1] for r in store.db.execute("PRAGMA table_info(snapshots)")] == JOURNAL + ["tool_version"]
    store.add_snapshot("ai.inventory", "t", "d", "applied", "r", "{}")
    assert store.snapshots(written_by=True)[0]["tool_version"] == TOOL_VERSION
    store.commit()
    store.close()
    if case != "in-memory":
        # It opens again, for a writer and for a reader, with what it held.
        for create in (True, False):
            store = Store(path, create=create)
            assert len(store.snapshots()) == 1
            store.close()
        assert _version(tmp_path / "new.db") == SCHEMA_VERSION
    # Control: a path with no file is still refused for a reader, and none is made.
    with pytest.raises(StoreError):
        Store(str(tmp_path / "typo.db"), create=False)
    assert not (tmp_path / "typo.db").exists()


def test_a_file_that_is_no_model_is_treated_as_before_and_never_as_an_older_one(tmp_path, capsys):
    # A SQLite file of something else, at version 0: as before this slice, the model's tables
    # are added beside its own and it reads as a model with nothing in it. It is not an older
    # model, so a reader is not told to bring it up to date.
    other = tmp_path / "other.db"
    con = sqlite3.connect(str(other))
    con.execute("CREATE TABLE notes (text)")
    con.execute("INSERT INTO notes VALUES ('kept')")
    con.commit()
    con.close()
    assert _findings(other, capsys).splitlines()[-1] == "- none"
    assert _sql(other, "SELECT * FROM notes") == [("kept",)]
    assert len(_tables(other)) == 12 and _version(other) == SCHEMA_VERSION
    assert _findings(other, capsys).splitlines()[-1] == "- none"
    # A table of its own that has the journal's name is not the journal of an older model: no
    # column is added to it, by a reader or a writer.
    for create in (False, True):
        shadow = tmp_path / f"shadow-{create}.db"
        con = sqlite3.connect(str(shadow))
        con.execute("CREATE TABLE snapshots (theirs)")
        con.commit()
        con.close()
        Store(str(shadow), create=create).close()
        assert _columns(shadow, "snapshots") == ["theirs"] and _version(shadow) == SCHEMA_VERSION
    # A file that is not SQLite is SQLite's own error, as before, and keeps its bytes.
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"not a database, " * 64)
    for create in (True, False):
        with pytest.raises(sqlite3.DatabaseError, match="file is not a database"):
            Store(str(junk), create=create)
    gc.collect()
    assert junk.read_bytes() == b"not a database, " * 64
    # Control: an older model, which holds entities, is refused for a reader.
    old = _old(tmp_path)
    assert _refused("findings", OLDER, old, _run("findings", old), capsys)


# --- found by the review of slice 8f ----------------------------------------------------------

@pytest.mark.parametrize("case", ["no-model", "model-without-a-table"])
def test_a_file_at_this_version_that_lacks_a_table_of_the_model_is_given_the_layout(tmp_path, capsys, case):
    # Many programs set user_version to 1 in files of their own. Such a file, and a model at this
    # version that has lost a table, are given the layout as every file was before the version
    # was recorded: by a reader too, keeping what they hold. Neither is an older model.
    if case == "no-model":
        db = tmp_path / "other.db"
        con = sqlite3.connect(str(db))
        con.execute("CREATE TABLE notes (text)")
        con.execute("INSERT INTO notes VALUES ('kept')")
        con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        con.commit()
        con.close()
        expected = None
    else:
        db = _new(tmp_path, capsys)
        expected = _findings(db, capsys)
        con = sqlite3.connect(str(db))
        con.execute("DROP TABLE held")  # empty in this model
        con.commit()
        con.close()
    assert _version(db) == SCHEMA_VERSION and "held" not in _tables(db)
    out = _findings(db, capsys)
    assert out == expected if expected else out.splitlines()[-1] == "- none"
    assert set(_tables(db)) >= {"entities", "snapshots", "held", "settings"} and _version(db) == SCHEMA_VERSION
    if case == "no-model":
        assert _sql(db, "SELECT * FROM notes") == [("kept",)]
        assert _run("ingest", db) == 0 and _written_by(db) == [TOOL_VERSION]
    # Control: once whole, the file is opened as it is, by a reader and a writer.
    whole = _settled(db)
    assert _findings(db, capsys) and _run("watch", db, *_empty(tmp_path)) == 0
    assert _settled(db) == whole


@pytest.mark.parametrize("case", ["this-version", "migrated"])
def test_a_dump_of_a_model_of_this_version_is_brought_up_to_date_and_keeps_what_its_rows_say(tmp_path, capsys, case):
    # A dump (sqlite3's iterdump, or the shell's .dump) does not keep user_version: reloaded, a
    # model of this version reads as version 0 with the journal's column already there.
    if case == "this-version":
        source = _new(tmp_path, capsys)
    else:
        source = _old(tmp_path)
        assert _run("watch", source, *_empty(tmp_path)) == 0
    said = _written_by(source)
    assert said == ([TOOL_VERSION] * 3 if case == "this-version" else [TOOL_VERSION_NOT_KNOWN] * 3)
    expected = _findings(source, capsys)
    db = tmp_path / "reloaded.db"
    gc.collect()
    old = sqlite3.connect(str(source))
    new = sqlite3.connect(str(db))
    new.executescript("\n".join(old.iterdump()))
    old.close()
    new.close()
    assert _version(db) == 0 and _columns(db, "snapshots") == JOURNAL + ["tool_version"]
    assert _refused("findings", OLDER, db, _run("findings", db), capsys)
    assert _run("watch", db, *_empty(tmp_path)) == 0
    assert _version(db) == SCHEMA_VERSION and _columns(db, "snapshots") == JOURNAL + ["tool_version"]
    assert _written_by(db) == said and _findings(db, capsys) == expected
    # Control: a model whose journal lacks the column is given it, and its rows say not known.
    plain = _old(tmp_path, "plain.db")
    assert _run("watch", plain, *_empty(tmp_path)) == 0
    assert _columns(plain, "snapshots") == JOURNAL + ["tool_version"]
    assert _written_by(plain) == [TOOL_VERSION_NOT_KNOWN] * 3


def test_a_writer_that_waited_while_another_brought_the_model_up_to_date_opens_it(tmp_path, monkeypatch):
    # Two writers open one older model at once (a scheduled ingest and watch). The first holds the
    # write lock while it brings the file up to date; the second read the file before that commit,
    # waits for the lock, and must then read the file again, not repeat the change.
    db = _old(tmp_path)
    first = sqlite3.connect(str(db), isolation_level=None, check_same_thread=False)
    first.execute("BEGIN IMMEDIATE")
    first.execute(store_module.JOURNAL_TO_1)
    first.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    reads = []
    steps = Store._steps

    def read(self, write):
        out = steps(self, write)
        reads.append(out is not None)
        if len(reads) == 1:
            # The first writer commits while the second is waiting for the lock (or before, on a
            # slow machine: the outcome is the same).
            timer = threading.Timer(0.2, first.execute, ("COMMIT",))
            timer.start()
            reads.append(timer)
        return out

    monkeypatch.setattr(Store, "_steps", read)
    store = Store(str(db))
    reads[1].join()
    first.close()
    assert [reads[0], reads[2]] == [True, False]  # the second read, under the lock, finds nothing to do
    assert len(store.snapshots()) == 3
    store.close()
    assert _version(db) == SCHEMA_VERSION and _columns(db, "snapshots") == JOURNAL + ["tool_version"]
    assert _written_by(db) == [TOOL_VERSION_NOT_KNOWN] * 3
    # Control: with no other writer, the read under the lock finds the change still to make, and
    # the writer makes it.
    again = []
    monkeypatch.setattr(Store, "_steps", lambda self, write: again.append(steps(self, write)) or again[-1])
    other = _old(tmp_path, "other.db")
    Store(str(other)).close()
    assert [bool(s) for s in again] == [True, True]
    assert _version(other) == SCHEMA_VERSION and _written_by(other) == [TOOL_VERSION_NOT_KNOWN] * 3


def test_the_tool_version_a_journal_row_names_is_the_package_version(tmp_path, capsys):
    # The version the package is built with must be this constant, or every row would name a
    # version that was never released. Since the packaging slice, pyproject.toml has no version of
    # its own: it names the constant setuptools reads it from.
    pyproject = tomllib.loads((FX.parents[1] / "pyproject.toml").read_text())
    version = pyproject["project"].get("version")
    if version is None:
        assert pyproject["project"]["dynamic"] == ["version"]
        module, name = pyproject["tool"]["setuptools"]["dynamic"]["version"]["attr"].rsplit(".", 1)
        version = getattr(importlib.import_module(module), name)
    assert TOOL_VERSION == version
    db = _new(tmp_path, capsys)
    assert set(_written_by(db)) == {version}
    # Control: the words a row written before this slice holds are no version.
    assert TOOL_VERSION_NOT_KNOWN != version and not TOOL_VERSION_NOT_KNOWN[0].isdigit()
