"""What a scheduler reads from the exit status and the files of each version 2 verb (slice 8d).

A verb that only reads does not create the database it was asked to read. No verb follows a
link at --db. `findings --strict` exits 2 when a source is not current. A failed model call
in `explain` is one line and exit 2, as in `ask`. `ingest` with no source is refused. Every
verb's --help states its exit statuses.
"""

import gc
import json
import os
import sqlite3
import stat

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2.cli import COMMANDS, READ_ONLY, SOURCE_OPTIONS
from codeguardian.v2.explain import RecordedProvider
from codeguardian.v2.store import Store, StoreError
from v2_helpers import ENTRA, FX, GCP_QUIET, GITHUB, NOW, SNAPSHOT_AT, dump

FAILED_AT = "2026-11-14T10:10:00Z"
AWS = ["--aws-iam", str(FX / "aws/iam.json"), "--aws-buckets", str(FX / "aws/s3-buckets.json"),
       "--aws-tags", str(FX / "aws/s3-tags.json")]
K8S = ["--k8s", str(FX / "k8s/state.json")]
AI = ["--ai", str(FX / "ai/inventory.json")]
SAAS = ["--github", str(GITHUB), "--entra", str(ENTRA), "--gcp", str(GCP_QUIET)]
EVENTS = str(FX / "events/chain.ndjson")
MISSING = "--db does not exist, and reading a model creates none: "
LINK = "--db is a symbolic link, which the store does not follow: "
NO_SOURCE = ("ingest needs a source: --aws-export, --k8s-export, --github-export, --entra-export, --gcp-export,"
             " --aws-iam with --aws-buckets and --aws-tags, --k8s, --ai, --github, --entra or --gcp")
# verb -> the rest of its command line after --db PATH
VERBS = {
    "ingest": ["--now", NOW, "--at", SNAPSHOT_AT, *AI],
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


def _run(verb, db, *more):
    """The verb through the real entry: its exit status, or what it raised SystemExit with."""
    try:
        return cli([verb, "--db", str(db), *VERBS[verb], *more])
    except SystemExit as stop:
        return stop.code


def _refusal(verb, words, path, capsys):
    """The exit status and the one line on stderr of a refused --db path, for this verb: 1
    and the words (the interpreter prints a SystemExit's text); for ask 2, as 1 is not one
    of its statuses; for reach 3, as 1 means "denied"."""
    out = capsys.readouterr()
    assert out.out == ""
    if verb == "ask":
        return 2, out.err == f"codeguardian ask: error: {words}{path}\n"
    if verb == "reach":
        return 3, out.err == f"no answer: StoreError: {words}{path}\n"
    return f"{words}{path}", out.err == ""


def _ingest(db, *sources, at=SNAPSHOT_AT, now=NOW):
    return cli(["ingest", "--db", str(db), "--now", now, "--at", at, *sources])


def _chain_db(tmp_path, capsys, *more):
    """The chain's model: AWS, Kubernetes and the AI inventory; GitHub and Entra ID never ran."""
    db = tmp_path / "chain.db"
    assert _ingest(db, *AWS, *K8S, *AI, *more) == 0
    capsys.readouterr()
    return db


def _incident_db(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys)
    assert cli(["watch", "--db", str(db), "--now", NOW, "--input", EVENTS]) == 0
    capsys.readouterr()
    return db


def _model(db):
    store = Store(str(db))
    try:
        return dump(store), [tuple(r.values()) for r in store.snapshots()]
    finally:
        store.close()


def _settled(db):
    """The bytes of a database file that no connection has yet to write to: the stores the
    commands before left open are closed, and the write-ahead log is folded in, so a later
    change to the bytes is a write by the command under test."""
    gc.collect()
    con = sqlite3.connect(str(db))
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    return db.read_bytes()


def _files(directory):
    return sorted(p.name for p in directory.iterdir())


# --- 1. a verb that only reads does not create the database ------------------------------------

# The cases are named here, not taken from cli.py: a verb or an option dropped there must fail
# its case, not remove it.
READERS = ("findings", "incidents", "plan", "explain", "ask", "reach")


def test_the_verbs_that_only_read_are_the_six_that_write_nothing():
    assert set(READ_ONLY) == set(READERS)
    # forward (slice 9c) writes a file of its own and opens the model as the MCP server does; its
    # refusals of a --db path are in tests/test_v2_forward.py. serve (slice 9b) opens it the same
    # way for each request; its refusals are in tests/test_v2_api.py. console (slice 9d) does the
    # same; its refusals are in tests/test_v2_console.py.
    assert set(COMMANDS) - set(READ_ONLY) == {"ingest", "watch", "bench", "prune", "forward", "serve", "console"}
    assert set(COMMANDS) - {"forward", "serve", "console"} == set(VERBS)


@pytest.mark.parametrize("verb", READERS)
def test_a_read_verb_refuses_a_db_that_does_not_exist_and_creates_none(tmp_path, capsys, verb):
    empty = tmp_path / "empty"
    empty.mkdir()
    typo = empty / "typo.db"
    code = _run(verb, typo)
    expected, said = _refusal(verb, MISSING, typo, capsys)
    assert code == expected and said
    assert _files(empty) == []
    # Control: the same command on the model it meant to read is not refused.
    db = _incident_db(tmp_path, capsys)
    assert _run(verb, db) in ({"reach": (0, 1, 2)}.get(verb, (0,)))
    out = capsys.readouterr()
    assert out.out and "--db" not in out.err


@pytest.mark.parametrize("verb", ["findings", "incidents"])
def test_a_read_verb_reads_an_empty_file_as_a_model_with_nothing_in_it(tmp_path, capsys, verb):
    db = tmp_path / "empty.db"
    db.write_bytes(b"")
    assert _run(verb, db) == 0
    first = capsys.readouterr()
    assert first.err == ""
    assert first.out.splitlines()[-1] == {"findings": "- none", "incidents": "No incidents."}[verb]
    # The file is now a database with no model in it; it reads the same.
    assert db.stat().st_size > 0
    assert _run(verb, db) == 0
    assert capsys.readouterr() == first
    # Control: with no file there, the verb is refused.
    db.unlink()
    for side in tmp_path.iterdir():
        side.unlink()
    assert _run(verb, db) == f"{MISSING}{db}"
    assert _files(tmp_path) == []


def test_a_read_verb_refuses_a_model_in_memory_and_a_write_verb_takes_it_as_before(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert _run("findings", ":memory:") == f"{MISSING}:memory:"
    assert capsys.readouterr().out == ""
    # Control: ingest takes the name as it did, and no verb makes a file of it.
    assert _run("ingest", ":memory:") == 0
    assert _files(tmp_path) == []


def test_a_refused_db_path_cannot_forge_a_line_or_send_a_control_code(tmp_path, capsys):
    typo = tmp_path / "typo\n- none\x1b[2J.db"
    said = f"{MISSING}{tmp_path}/typo\\x0a- none\\x1b[2J.db"
    assert _run("findings", typo) == said
    for verb, code, start in (("ask", 2, "codeguardian ask: error: "), ("reach", 3, "no answer: StoreError: ")):
        capsys.readouterr()
        assert _run(verb, typo) == code
        assert capsys.readouterr().err == f"{start}{said}\n"
    # A link's name is escaped the same way.
    link = tmp_path / "link\x1b[2J.db"
    link.symlink_to(tmp_path / "nowhere.db")
    assert _run("ingest", link) == f"{LINK}{tmp_path}/link\\x1b[2J.db"
    # Control: a name with nothing to escape is printed as it is.
    assert _run("findings", tmp_path / "plain.db") == f"{MISSING}{tmp_path}/plain.db"


@pytest.mark.parametrize("verb", ["ingest", "watch", "bench"])
def test_a_write_verb_still_creates_the_db_owner_only(tmp_path, capsys, verb):
    db = tmp_path / "new.db"
    assert _run(verb, db) == 0
    assert db.is_file() and stat.S_IMODE(db.stat().st_mode) == 0o600
    # Control: and it opens the file again.
    assert _run(verb, db) == 0


# --- 2. no verb follows a link ----------------------------------------------------------------

def test_store_refuses_a_link_and_opens_a_file_or_a_new_path_owner_only(tmp_path):
    real = tmp_path / "real.db"
    store = Store(str(real))
    store.set_setting("probe", "1")
    store.commit()
    store.close()
    os.chmod(real, 0o644)
    before = real.read_bytes()
    link = tmp_path / "link.db"
    link.symlink_to(real)
    for create in (True, False):
        with pytest.raises(StoreError) as refused:
            Store(str(link), create=create)
        assert str(refused.value) == "is a symbolic link, which the store does not follow"
    assert real.read_bytes() == before and stat.S_IMODE(real.stat().st_mode) == 0o644
    # A link to nothing is not followed to make its target.
    dangling = tmp_path / "dangling.db"
    dangling.symlink_to(tmp_path / "target.db")
    with pytest.raises(StoreError):
        Store(str(dangling))
    assert not (tmp_path / "target.db").exists()
    # A reader makes no file.
    with pytest.raises(StoreError) as refused:
        Store(str(tmp_path / "typo.db"), create=False)
    assert str(refused.value) == "does not exist, and reading a model creates none"
    assert not (tmp_path / "typo.db").exists()
    # Any other failure to open is the system's own error, not a refusal of a link.
    with pytest.raises(IsADirectoryError):
        Store(str(tmp_path))
    with pytest.raises(FileNotFoundError):
        Store(str(tmp_path / "no-such-directory" / "new.db"))
    # Control: the file itself and a new path open, each with mode 0600, for a reader too.
    for path, create in ((real, True), (tmp_path / "new.db", True), (real, False)):
        os.chmod(real, 0o644)
        store = Store(str(path), create=create)
        assert store.setting("probe") == ("1" if path == real else None)
        store.close()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("verb", sorted(VERBS))
def test_every_verb_refuses_a_link_at_db_and_leaves_its_target(tmp_path, capsys, verb):
    db = _incident_db(tmp_path, capsys)
    model = _model(db)
    before = _settled(db)
    os.chmod(db, 0o644)
    link = tmp_path / "link.db"
    link.symlink_to(db)
    dangling = tmp_path / "dangling.db"
    dangling.symlink_to(tmp_path / "target.db")
    written = tmp_path / "events.ndjson"
    more = ["--write-events", str(written)] if verb == "bench" else []
    for path in (link, dangling):
        code = _run(verb, path, *more)
        expected, said = _refusal(verb, LINK, path, capsys)
        assert code == expected and said, path
    gc.collect()
    assert db.read_bytes() == before and stat.S_IMODE(db.stat().st_mode) == 0o644
    assert link.is_symlink() and dangling.is_symlink()
    assert not (tmp_path / "target.db").exists() and not written.exists()
    assert _model(db) == model
    # Control: the same command on the file itself is not refused.
    assert _run(verb, db, *more) in ({"reach": (0, 1, 2)}.get(verb, (0,)))
    assert "symbolic link" not in capsys.readouterr().err


# --- 3. findings --strict ---------------------------------------------------------------------

# case -> (the time findings treats as now, and words of the line that names the source)
STRICT = {
    "never-run": (NOW, "source github.state: NEVER RUN."),
    "failed": (NOW, "source k8s.state: FAILED at 2026-11-14T10:10:00.000000Z: "),
    "stale": ("2026-11-14T11:00:00Z", "source k8s.state: STALE, last good run 2026-11-14T09:55:00.000000Z,"),
    "conflict": (NOW, "k8s.state taken at 2026-11-14T09:55:00.000000Z: refused, another snapshot of k8s.state"),
    # The review of 2026-12-11: the reason slice 8b gives, which the help did not name.
    "later-than-now": (NOW, "source ai.inventory: NOT CURRENT, its last applied snapshot is dated"
                            " 2026-11-14T10:45:00.000000Z, more than 10 minutes later than now"),
}
LATER = "2026-11-14T10:45:00Z"


def _findings(db, now, *more):
    return cli(["findings", "--db", str(db), "--now", now, *more])


@pytest.mark.parametrize("case", sorted(STRICT))
def test_findings_strict_exits_2_when_a_source_is_not_current(tmp_path, capsys, case):
    now, words = STRICT[case]
    db = _chain_db(tmp_path, capsys, *([] if case == "never-run" else SAAS))
    if case == "failed":
        (tmp_path / "truncated.json").write_text('{"items": [')
        assert _ingest(db, "--k8s", str(tmp_path / "truncated.json"), at=FAILED_AT) == 2
    elif case == "conflict":
        data = json.loads((FX / "k8s/state.json").read_text())
        data["items"].pop()
        (tmp_path / "other.json").write_text(json.dumps(data))
        assert _ingest(db, "--k8s", str(tmp_path / "other.json")) == 3
    elif case == "later-than-now":
        # Taken under a clock that read a quarter of an hour later than the one findings reads.
        assert _ingest(db, *AI, at=LATER, now=LATER) == 0
    capsys.readouterr()
    # Without the flag the status is 0, as it always was.
    assert _findings(db, now) == 0
    plain = capsys.readouterr()
    assert words in plain.out and plain.err == ""
    # Only the one source is not current (three never ran in the chain's model).
    assert plain.out.count(": ok, last good run ") == {"never-run": 3, "conflict": 6}.get(case, 5)
    # With it the status is 2, and what is printed is the same.
    assert _findings(db, now, "--strict") == 2
    assert capsys.readouterr() == plain
    for more in (["--status", "open"], ["--history"]):
        assert _findings(db, now, *more) == 0
        plain = capsys.readouterr()
        assert _findings(db, now, "--strict", *more) == 2
        assert capsys.readouterr() == plain


def test_findings_strict_exits_0_when_every_source_is_current(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys, *SAAS)
    assert _findings(db, NOW) == 0
    plain = capsys.readouterr()
    assert plain.out.count(": ok, last good run ") == 6 and "refused" not in plain.out
    assert _findings(db, NOW, "--strict") == 0
    assert capsys.readouterr() == plain
    # Open findings do not change the status: it speaks of the sources only.
    assert "- [open] " in plain.out
    # Control: the same model an hour later, when the Kubernetes snapshot is past its period.
    assert _findings(db, "2026-11-14T11:00:00Z", "--strict") == 2


# The review of 2026-12-11: each collector, alone not current, makes --strict exit 2.
EACH = {"aws.state": AWS, "k8s.state": K8S, "ai.inventory": AI, "github.state": ["--github", str(GITHUB)],
        "entra.state": ["--entra", str(ENTRA)], "gcp.state": ["--gcp", str(GCP_QUIET)]}


@pytest.mark.parametrize("name", sorted(EACH))
def test_findings_strict_reads_every_collector(tmp_path, capsys, name):
    db = tmp_path / "m.db"
    assert _ingest(db, *[arg for other, args in EACH.items() if other != name for arg in args]) == 0
    capsys.readouterr()
    assert _findings(db, NOW, "--strict") == 2
    out = capsys.readouterr().out
    assert f"source {name}: NEVER RUN." in out and out.count(": ok, last good run ") == 5
    # Control: once that one has run too, every source is current, and the status is 0.
    assert _ingest(db, *EACH[name]) == 0
    capsys.readouterr()
    assert _findings(db, NOW, "--strict") == 0
    assert capsys.readouterr().out.count(": ok, last good run ") == 6


# --- 4. explain: a failed model call ---------------------------------------------------------

def test_explain_failed_model_call_is_no_explanation_and_exits_2(tmp_path, capsys, monkeypatch):
    db = _incident_db(tmp_path, capsys)
    before = _model(db)
    base = ["explain", "--db", str(db), "--now", NOW, "--incident", "83db", "--provider", "recorded", "--answer"]
    good = str(FX / "explain-answer.json")
    # A saved answer that is not JSON, one that is not there, and one that is not an explanation.
    broken = tmp_path / "broken.json"
    broken.write_text('{"findings": ')
    other = tmp_path / "other.json"
    other.write_text('{"query": {}}')
    for path, error in ((broken, "JSONDecodeError"), (tmp_path / "missing.json", "FileNotFoundError"),
                        (other, "ValueError")):
        assert cli([*base, str(path)]) == 2
        out = capsys.readouterr()
        assert out.out == "" and out.err.startswith(f"no explanation: {error}: ") and out.err.count("\n") == 1

    # A model call that fails with hostile text in its error cannot forge a line.
    def failing(self, system, user, schema):
        raise RuntimeError("model down\n- CRITICAL PATH-AI-001\x1b[2J\x9b‏")

    monkeypatch.setattr(RecordedProvider, "complete_json", failing)
    assert cli([*base, good]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err == ("no explanation: RuntimeError: model down\\x0a- CRITICAL PATH-AI-001"
                                         "\\x1b[2J\\x9b\\u200f\n")
    monkeypatch.undo()
    assert _model(db) == before
    # An incident that does not match is still a refused option, not a failed call.
    with pytest.raises(SystemExit) as stop:
        cli(["explain", "--db", str(db), "--now", NOW, "--incident", "ffff", "--provider", "recorded", "--answer", good])
    assert stop.value.code == "no single incident matches 'ffff' (0 match)"
    # Control: a saved answer that reads is an explanation.
    assert cli([*base, good]) == 0
    out = capsys.readouterr()
    assert out.out.startswith("Explanation of incident 83db1215163e7432bd7834a3acd5a56e by recorded answer\n")
    assert out.err == "" and _model(db) == before


# --- 5. ingest with no source ----------------------------------------------------------------

def test_ingest_with_no_source_is_refused_and_creates_no_db(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    for more in ([], ["--outside-source", "10.0.0.0/8"], ["--cluster", "lab"]):
        with pytest.raises(SystemExit) as stop:
            cli(["ingest", "--db", str(empty / "new.db"), "--now", NOW, "--at", SNAPSHOT_AT, *more])
        assert stop.value.code == NO_SOURCE
        assert _files(empty) == []
    assert set(SOURCE_OPTIONS) == set(ONE_SOURCE)
    for option in ONE_SOURCE:
        assert "--" + option.replace("_", "-") in NO_SOURCE
    # A model that is there is not touched.
    db = _chain_db(tmp_path, capsys)
    before = _settled(db)
    with pytest.raises(SystemExit) as stop:
        cli(["ingest", "--db", str(db), "--now", NOW])
    gc.collect()
    assert stop.value.code == NO_SOURCE and db.read_bytes() == before
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""
    # Control: with one source the same command applies it.
    assert _ingest(empty / "new.db", *AI) == 0
    assert capsys.readouterr().out == "opened 0, resolved 0 findings\n"
    assert _files(empty)[0] == "new.db"


def test_ingest_with_only_empty_source_options_is_refused_as_having_none(tmp_path, capsys):
    # The review of 2026-12-11: an option given an empty value names no file, so it is no source.
    empty = tmp_path / "empty"
    empty.mkdir()
    for option in ("--k8s", "--ai", "--aws-export", "--github"):
        with pytest.raises(SystemExit) as stop:
            cli(["ingest", "--db", str(empty / "new.db"), "--now", NOW, "--at", SNAPSHOT_AT, option, ""])
        assert stop.value.code == NO_SOURCE and _files(empty) == [], option
    # Control: the same option with a file is a source, and ingest applies it.
    assert _ingest(empty / "new.db", *AI) == 0
    assert capsys.readouterr().out == "opened 0, resolved 0 findings\n"


# option -> its value, and how ingest ends when it is the only source given
ONE_SOURCE = {
    "aws_export": (str(FX), 2), "k8s_export": (str(FX), 2), "github_export": (str(FX), 2),
    "entra_export": (str(FX), 2), "gcp_export": (str(FX), 2), "gcp": (str(GCP_QUIET), 0),
    "aws_iam": (AWS[1], "--aws-iam, --aws-buckets and --aws-tags go together"),
    "aws_buckets": (AWS[3], "--aws-iam, --aws-buckets and --aws-tags go together"),
    "aws_tags": (AWS[5], "--aws-iam, --aws-buckets and --aws-tags go together"),
    "k8s": (K8S[1], 0), "ai": (AI[1], 0), "github": (str(GITHUB), 0), "entra": (str(ENTRA), 0),
}


@pytest.mark.parametrize("option", sorted(ONE_SOURCE))
def test_ingest_with_any_one_source_option_is_not_refused_as_having_none(tmp_path, capsys, option):
    value, end = ONE_SOURCE[option]
    db = tmp_path / "one.db"
    try:
        code = cli(["ingest", "--db", str(db), "--now", NOW, "--at", SNAPSHOT_AT, "--" + option.replace("_", "-"), value])
    except SystemExit as stop:
        code = stop.code
    assert code == end
    assert db.exists()
    # Control: without the option there is no source, and no database.
    db.unlink()
    for side in tmp_path.iterdir():
        side.unlink()
    with pytest.raises(SystemExit) as stop:
        cli(["ingest", "--db", str(db), "--now", NOW, "--at", SNAPSHOT_AT])
    assert stop.value.code == NO_SOURCE and _files(tmp_path) == []


# --- 6. every verb's --help states its exit statuses -----------------------------------------

@pytest.mark.parametrize("verb", sorted(VERBS))
def test_every_v2_verb_help_states_its_exit_status(capsys, verb):
    with pytest.raises(SystemExit) as stop:
        cli([verb, "--help"])
    assert stop.value.code == 0
    text = " ".join(capsys.readouterr().out.split())
    assert "exit status: 0 " in text, text
    epilog = text[text.index("exit status: 0 "):]
    # The statuses a refused --db path and a failed call leave with are named.
    assert ", 2 " in epilog
    if verb in ("ingest", "watch", "findings", "incidents", "plan", "explain", "bench", "prune"):
        assert ", 1 the " in epilog and "refused" in epilog
    if verb == "findings":
        assert "2 with --strict a source is not current" in epilog and "--strict " in text[:text.index("exit status")]
        assert "or its last snapshot is dated later than now)" in epilog
    if verb == "explain":
        assert "2 no explanation (the model call failed" in epilog


# --- 7. the review of 2026-12-11: a --db path the store cannot open as a model -----------------

NOT_A_MODEL = "--db cannot be opened as a model ({}): "
PRUNE_GONE = "--db does not exist, and prune creates none: "
NOT_OPENED = {
    # case -> the reason the line gives, for a verb that writes and for one that only reads
    "directory": ("Is a directory", "Is a directory"),
    "not-a-database": ("file is not a database", "file is not a database"),
    "no-such-directory": ("No such file or directory", None),
}


@pytest.mark.parametrize("case", sorted(NOT_OPENED))
def test_a_db_path_that_cannot_be_opened_as_a_model_is_refused_in_one_line(tmp_path, capsys, case):
    # A traceback exits 1, which ask's help does not name and its refusals do not use. Each
    # verb refuses such a path as it refuses a link: one line, its status for a refused --db
    # path, and nothing written. A name in the path is escaped.
    for verb in VERBS:
        where = tmp_path / verb
        where.mkdir()
        if case == "directory":
            db = where / "model\x1b[2J.db"
            db.mkdir()
        elif case == "not-a-database":
            db = where / "model\x1b[2J.db"
            db.write_text("not a database\n")
        else:
            db = where / "gone" / "model\x1b[2J.db"
        before = _files(where)
        written = tmp_path / f"{verb}.ndjson"
        more = ["--write-events", str(written)] if verb == "bench" else []
        code = _run(verb, db, *more)
        writer, reader = NOT_OPENED[case]
        why = writer if verb not in READERS else reader
        words = MISSING if why is None else NOT_A_MODEL.format(why)
        if verb == "prune" and case == "no-such-directory":
            # prune writes but creates no model, so a path with no file is refused in its own words.
            words = PRUNE_GONE
        shown = str(db).replace("\x1b", "\\x1b")
        expected, said = _refusal(verb, words, shown, capsys)
        assert code == expected and said, (verb, code)
        assert _files(where) == before and not written.exists(), verb
        if case == "not-a-database":
            assert db.read_text() == "not a database\n"
    # Control: a model that the store can open is read as before, and is not refused.
    db = tmp_path / "model.db"
    assert _run("ingest", db) == 0
    capsys.readouterr()
    for verb in ("findings", "incidents", "ask"):
        assert _run(verb, db) in (0, 2)
        assert "cannot be opened" not in capsys.readouterr().err


def test_ask_help_names_each_refusal_it_exits_2_with(tmp_path, capsys):
    # ask has no status 1: a refused --db path, --provider recorded with no --answer and a
    # command line not understood each exit 2, and its help says so, as the other verbs' do.
    with pytest.raises(SystemExit):
        cli(["ask", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    epilog = text[text.index("exit status: 0 "):]
    assert ("or the options were refused (the --db path, or --provider recorded with no --answer) or not"
            " understood") in epilog
    # Control: the status of the refusals is the one the help names, and ask never exits 1.
    assert ", 1 " not in epilog
    db = tmp_path / "empty.db"
    db.write_bytes(b"")
    with pytest.raises(SystemExit) as stop:
        cli(["ask", "--db", str(db), "--question", "q", "--no-such-option"])
    assert stop.value.code == 2
    capsys.readouterr()
    assert cli(["ask", "--db", str(db), "--question", "q", "--provider", "recorded"]) == 2
    assert capsys.readouterr().err == "codeguardian ask: error: --provider recorded needs --answer\n"


@pytest.mark.parametrize("case", ["directory", "missing"])
def test_watch_refuses_an_input_it_cannot_read_in_one_line(tmp_path, capsys, case):
    # The help named 1 for a refused --db path only, and an input that could not be opened
    # ended in a traceback. It is one line now, with the system's reason and the name escaped.
    db = _chain_db(tmp_path, capsys)
    model = _model(db)
    source = tmp_path / f"{case}\x1b[2J.ndjson"
    if case == "directory":
        source.mkdir()
    why = {"directory": "Is a directory", "missing": "No such file or directory"}[case]
    assert cli(["watch", "--db", str(db), "--now", NOW, "--input", str(source)]) == 1
    out = capsys.readouterr()
    shown = str(source).replace("\x1b", "\\x1b")
    assert out.out == "" and out.err == (f"--input cannot be read ({why}): {shown}\n"
                                         "records read 0, duplicates 0, skipped 0\n")
    assert _model(db) == model
    with pytest.raises(SystemExit):
        cli(["watch", "--help"])
    assert "1 the --db path was refused or the --input file could not be read," in " ".join(
        capsys.readouterr().out.split())
    # Control: an input that can be read is read to its end, with status 0.
    assert cli(["watch", "--db", str(db), "--now", NOW, "--input", EVENTS]) == 0
    assert "cannot be read" not in capsys.readouterr().err
