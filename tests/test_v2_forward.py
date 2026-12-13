"""Findings out to a SIEM (slice 9c): `codeguardian forward`.

forward appends one NDJSON line for each finding that opened, changed or resolved, and one for
each source whose state changed, to a file a SIEM's agent tails; a second run with no change
writes none. With --push it also POSTs the lines the collector has not taken to an HTTP
collector: a local test server here, which records what reaches it on the wire. Every model is
recorded data from the fixtures.
"""

import gc
import json
import os
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import forward, machine
from codeguardian.v2.schema import FORWARD_SCHEMA, TOOL_VERSION
from codeguardian.v2.store import Store
from test_v2_machine_output import (AI, AWS, ENTRA, FAILED_AT, GITHUB, HOSTILE, K8S, LATER, NOW, SNAPSHOT_AT, WIDE,
                                    _ingest, hostile)

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "test-token-0123456789"
SOURCE_KEYS = {"schema", "tool_version", "type", "change", "time", "previous", "fields_changed", "name", "state",
               "current", "status", "last_success", "last_attempt", "error", "refresh_seconds", "estate_kind",
               "estate", "not_evaluated", "conflicts"}
FINDING_KEYS = {"schema", "tool_version", "type", "change", "time", "previous", "fields_changed", "sources_current",
                "sources_not_current", *machine.FINDING_FIELDS, "marks"}


def _forward(db, out, now=NOW, *more):
    return cli(["forward", "--db", str(db), "--now", now, "--out", str(out), *more])


def _lines(out):
    return [json.loads(line) for line in out.read_bytes().split(b"\n")[:-1]]


def _document(db, now):
    store = Store(str(db), create=False)
    try:
        return machine.findings_document(store, now)
    finally:
        store.close()


def _settled(db):
    """The model's bytes and rows once the write-ahead log is folded in."""
    gc.collect()
    con = sqlite3.connect(str(db))
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    rows = list(con.iterdump())
    con.close()
    return db.read_bytes(), rows


def _small(tmp_path):
    db = tmp_path / "model.db"
    assert _ingest(db, NOW, SNAPSHOT_AT, *K8S, *AI) == 0
    return db


class Collector:
    """A local HTTP collector that records each request that reaches it, and answers with the
    status it is given, after a delay, with a Location when it is given one."""

    def __init__(self, status=200, delay=0, location=None):
        self.requests, self.status, self.delay, self.location = [], status, delay, location
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self):
                n = int(self.headers.get("Content-Length") or 0)
                outer.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                                       "body": self.rfile.read(n)})
                time.sleep(outer.delay)
                self.send_response(outer.status)
                if outer.location:
                    self.send_header("Location", outer.location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = do_GET = _record

            def log_message(self, *args):
                pass

        class Server(ThreadingHTTPServer):
            def handle_error(self, request, client_address):  # a client that timed out and went
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/services/collector/raw?channel=x"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def bodies(self):
        return b"".join(r["body"] for r in self.requests)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def collector():
    made = []

    def make(**kw):
        made.append(Collector(**kw))
        return made[-1]
    yield make
    for c in made:
        c.close()


# --- 1. opened, changed and resolved each give one line; a second run gives none ---------------

def test_opened_changed_and_resolved_each_give_one_line_and_a_second_run_with_no_change_gives_none(tmp_path, capsys):
    db, out = tmp_path / "model.db", tmp_path / "findings.ndjson"
    assert _ingest(db, NOW, SNAPSHOT_AT, *WIDE, *K8S, *AI, "--github", str(GITHUB), "--entra", str(ENTRA)) == 0
    assert _forward(db, out) == 0
    first = _lines(out)
    doc = _document(db, NOW)
    assert [x["name"] for x in first if x["type"] == "source"] == [s["name"] for s in doc["sources"]]
    findings = [x for x in first if x["type"] == "finding"]
    assert len(findings) == len(doc["findings"]) == 22
    assert {x["change"] for x in findings} == {"opened"} and all(x["previous"] is None for x in first)
    for x, f in zip(findings, doc["findings"]):
        assert {k: x[k] for k in machine.FINDING_FIELDS} == json.loads(json.dumps({k: f[k] for k in
                                                                                     machine.FINDING_FIELDS}))
        assert x["marks"] == f["marks"] and x["time"] == "2026-11-14T10:30:00.000000Z"
    # A second run on the same model writes nothing.
    size = out.stat().st_size
    assert _forward(db, out) == 0
    assert out.stat().st_size == size and "wrote 0 lines" in capsys.readouterr().out
    # Entra ID's next export cannot read some lists: three findings change their notes, one opens.
    assert _ingest(db, NOW, "2026-11-14T10:00:00Z", "--entra", str(ENTRA.parent / "export-403.json")) == 0
    assert _forward(db, out) == 0
    second = _lines(out)[len(first):]
    assert sorted(x["change"] for x in second) == ["changed", "changed", "changed", "opened"]
    changed = next(x for x in second if x["rule_id"] == "POST-ENTRA-001")
    assert changed["fields_changed"] == ["notes"] and changed["previous"] == "open" and changed["status"] == "open"
    assert changed["marks"]["kept"]
    # A later AWS snapshot without the wide grant resolves PATH-AI-001. That the snapshot finds
    # the other findings again (their last_seen moves) is no change.
    capsys.readouterr()
    assert _ingest(db, LATER, LATER, *AWS) == 0
    assert _forward(db, out, LATER) == 0
    third = _lines(out)[len(first) + len(second):]
    resolved = [x for x in third if x["type"] == "finding" and x["change"] == "resolved"]
    assert [x["rule_id"] for x in resolved] == ["PATH-AI-001"]
    assert resolved[0]["previous"] == "open" and resolved[0]["fields_changed"] == ["status"]
    assert sorted(x["change"] for x in third if x["type"] == "finding") == ["changed", "changed", "changed",
                                                                            "resolved"]
    assert [x["name"] for x in third if x["type"] == "source"] == ["k8s.state"]
    # Control: the same run again writes nothing, and every finding the model holds has a line.
    assert _forward(db, out, LATER) == 0
    assert len(_lines(out)) == len(first) + len(second) + len(third)
    assert {x["finding_id"] for x in _lines(out) if x["type"] == "finding"} == {
        f["finding_id"] for f in _document(db, LATER)["findings"]}


# --- 2. a source that fails, goes stale or never ran gives its line ----------------------------

def test_a_source_that_fails_goes_stale_or_never_ran_gives_its_line(tmp_path, capsys):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    assert _forward(db, out) == 0
    states = {x["name"]: x for x in _lines(out) if x["type"] == "source"}
    assert {n: (x["state"], x["current"]) for n, x in states.items()} == {
        "aws.state": ("never_run", False), "k8s.state": ("current", True), "ai.inventory": ("current", True),
        "github.state": ("never_run", False), "entra.state": ("never_run", False)}
    assert all(x["sources_not_current"] == ["aws.state", "github.state", "entra.state"]
               and x["sources_current"] is False for x in _lines(out) if x["type"] == "finding")
    n = len(_lines(out))
    (tmp_path / "truncated.json").write_text('{"items": [')
    assert _ingest(db, NOW, FAILED_AT, "--k8s", str(tmp_path / "truncated.json")) == 2
    assert _forward(db, out) == 0
    failed = _lines(out)[n:]
    assert [(x["name"], x["state"], x["previous"]) for x in failed if x["type"] == "source"] == [
        ("k8s.state", "failed", "current")]
    assert failed[0]["error"] and "error" in failed[0]["fields_changed"] and failed[0]["current"] is False
    # Its three findings are marked stale, which changes their notes.
    assert [(x["change"], x["fields_changed"], bool(x["marks"]["stale"])) for x in failed[1:]] == [
        ("changed", ["notes"], True)] * 3
    n += len(failed)
    # Two days on, the AI inventory is past its period.
    assert _forward(db, out, "2026-11-16T10:30:00Z") == 0
    stale = _lines(out)[n:]
    assert [(x["name"], x["state"], x["previous"], x["fields_changed"]) for x in stale] == [
        ("ai.inventory", "stale", "current", ["state"])]
    # Control: the same states again give no line, and a good snapshot gives the current one.
    assert _forward(db, out, "2026-11-16T10:30:00Z") == 0
    assert len(_lines(out)) == n + 1
    assert _ingest(db, "2026-11-16T10:30:00Z", "2026-11-16T10:00:00Z", *K8S, *AI) == 0
    assert _forward(db, out, "2026-11-16T10:30:00Z") == 0
    back = [x for x in _lines(out)[n + 1:] if x["type"] == "source"]
    assert [(x["name"], x["state"], x["previous"]) for x in back] == [
        ("k8s.state", "current", "failed"), ("ai.inventory", "current", "stale")]


# --- 3. a hostile name cannot break a line or forge a field ------------------------------------

def test_a_hostile_name_cannot_break_a_line_or_forge_a_field(tmp_path, capsys):
    db, now = hostile(tmp_path)
    out = tmp_path / "findings.ndjson"
    capsys.readouterr()
    assert _forward(db, out, now) == 0
    raw = out.read_bytes()
    assert raw.isascii() and not any(c in raw for c in b"<>&\r\x1b\x00")
    text = raw.decode()
    assert text.count("\n") == len(text.splitlines()) == len(_lines(out))
    doc = json.loads(json.dumps(_document(db, now)))
    lines = _lines(out)
    for x in lines:
        assert set(x) == (SOURCE_KEYS if x["type"] == "source" else FINDING_KEYS)
        assert x["schema"] == FORWARD_SCHEMA and x["tool_version"] == TOOL_VERSION
    sources = {x["name"]: x for x in lines if x["type"] == "source"}
    # The hostile values are there whole, as values: the estate's name, an error and a note.
    assert sources["github.state"]["estate"] == HOSTILE
    assert HOSTILE.replace("\x00", "")[:200] in sources["k8s.state"]["error"]
    assert any(HOSTILE in note for x in lines if x["type"] == "finding" for note in x["notes"])
    for x in lines:
        if x["type"] == "source":
            assert {k: x[k] for k in SOURCE_KEYS & set(doc["sources"][0])} == next(
                s for s in doc["sources"] if s["name"] == x["name"])
    # Control: the hostile text is in the model, so a line that dropped it would be wrong.
    assert doc["sources"][3]["estate"] == HOSTILE


# --- 4. a crash between two lines leaves whole lines only -------------------------------------

CRASH = """
import os, sys
from codeguardian.cli import main
real, n = os.write, int(sys.argv[1])
def write(fd, data):
    global n
    if fd > 2:
        if n == 0:
            os._exit(9)
        n -= 1
    return real(fd, data)
os.write = write
sys.exit(main(sys.argv[2:]))
"""


def test_a_crash_between_two_lines_leaves_whole_lines_and_the_next_run_writes_the_rest(tmp_path, capsys):
    db = _small(tmp_path)
    clean = tmp_path / "clean.ndjson"
    assert _forward(db, clean) == 0
    whole = clean.read_bytes()
    total = whole.count(b"\n")
    assert total == 8
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT / "src")}
    for after in (1, 2, 7):
        out = tmp_path / f"crash-{after}.ndjson"
        run = subprocess.run([sys.executable, "-c", CRASH, str(after), "forward", "--db", str(db), "--now", NOW,
                              "--out", str(out)], env=env, capture_output=True, timeout=120)
        assert run.returncode == 9, run.stderr
        raw = out.read_bytes()
        assert raw.endswith(b"\n") and raw.count(b"\n") == after and whole.startswith(raw)
        assert all(json.loads(line) for line in raw.split(b"\n")[:-1])
        # The next run writes the rest, and the file is what one run writes.
        assert _forward(db, out) == 0
        assert out.read_bytes() == whole
    # Control: a run that is not stopped writes every line.
    assert subprocess.run([sys.executable, "-c", CRASH, "999", "forward", "--db", str(db), "--now", NOW, "--out",
                           str(tmp_path / "whole.ndjson")], env=env, timeout=120).returncode == 0
    assert (tmp_path / "whole.ndjson").read_bytes() == whole


def test_a_line_written_in_part_is_taken_back_and_the_next_run_writes_it(tmp_path, capsys, monkeypatch):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    real = os.write
    calls = []

    def half(fd, data):  # a full disk: the call takes only part of the line
        calls.append(fd)
        return real(fd, data[:len(data) // 2]) if len(calls) == 3 else real(fd, data)
    monkeypatch.setattr(os, "write", half)
    capsys.readouterr()
    assert _forward(db, out) == 1
    err = capsys.readouterr().err
    assert "could not take line 3 of 8" in err and "the 2 lines before it are whole" in err
    raw = out.read_bytes()
    assert raw.count(b"\n") == 2 and raw.endswith(b"\n")
    monkeypatch.setattr(os, "write", real)
    # Control: the next run writes the rest.
    assert _forward(db, out) == 0
    assert out.read_bytes().count(b"\n") == 8


# --- 5. the file: mode 0600, appended, refused when it is not one forward writes ---------------

def test_the_file_is_mode_0600_and_only_appended(tmp_path, capsys):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    assert _forward(db, out) == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    first = out.read_bytes()
    os.chmod(out, 0o644)
    assert _forward(db, out, "2026-11-16T10:30:00Z") == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    # Control: the first run's bytes are still the file's first bytes, and more came after them.
    assert out.read_bytes().startswith(first) and len(out.read_bytes()) > len(first)


def test_a_file_that_is_not_one_forward_writes_is_refused_and_left_as_it_is(tmp_path, capsys):
    db = _small(tmp_path)
    good = tmp_path / "good.ndjson"
    assert _forward(db, good) == 0
    whole = good.read_bytes()
    target = tmp_path / "target.ndjson"
    target.write_bytes(whole)
    cases = {
        "torn": whole[:-20],
        "not ours": whole + b'{"type": "finding", "finding_id": "x"}\n',
        "not json": b"root:x:0:0:root:/root:/bin/sh\n",
        "no newline": whole[:-1],
    }
    for name, data in cases.items():
        path = tmp_path / f"{name}.ndjson"
        path.write_bytes(data)
        os.chmod(path, 0o644)
        capsys.readouterr()
        assert _forward(db, path) == 1, name
        assert path.read_bytes() == data and stat.S_IMODE(path.stat().st_mode) == 0o644, name
        assert "codeguardian forward: error: --out " in capsys.readouterr().err
    link = tmp_path / "link.ndjson"
    link.symlink_to(target)
    fifo = tmp_path / "fifo.ndjson"
    os.mkfifo(fifo)
    held = tmp_path / "held.ndjson"
    held.write_bytes(whole)
    import fcntl

    with open(held, "rb") as other:
        fcntl.flock(other, fcntl.LOCK_EX)
        for path, words in ((link, "symbolic link"), (fifo, "is not a file"), (tmp_path, "cannot be opened"),
                            (held, "another forward")):
            capsys.readouterr()
            assert _forward(db, path) == 1, path
            assert words in capsys.readouterr().err, path
    assert target.read_bytes() == whole and held.read_bytes() == whole and link.is_symlink()
    # A --db that is not there: refused, and neither it nor the file is made.
    assert _forward(tmp_path / "typo.db", tmp_path / "new.ndjson") == 1
    assert not (tmp_path / "typo.db").exists() and not (tmp_path / "new.ndjson").exists()
    # Control: the file forward wrote, whole, is taken, and the same run adds nothing to it.
    assert _forward(db, target) == 0 and target.read_bytes() == whole


# --- 6. the push sends exactly the lines of the file ------------------------------------------

def test_the_push_sends_exactly_the_lines_of_the_file(tmp_path, capsys, monkeypatch, collector):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    c = collector()
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    capsys.readouterr()
    assert _forward(db, out, NOW, "--push", c.url) == 0
    said = capsys.readouterr()
    assert len(c.requests) == 1 and c.bodies() == out.read_bytes()
    r = c.requests[0]
    assert r["method"] == "POST" and r["path"] == "/services/collector/raw?channel=x"
    assert r["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert r["headers"]["Content-Type"] == "application/x-ndjson"
    host = c.url.split("/")[2]
    assert f"notice: forward is about to send 8 lines of findings and source states, {len(c.bodies())} bytes in" \
           f" all, off this machine, to the collector {host}\n" in said.err
    assert TOKEN not in said.out + said.err and "channel" not in said.err and TOKEN.encode() not in out.read_bytes()
    # A run with no change sends nothing; a run with changes sends only the new lines.
    assert _forward(db, out, NOW, "--push", c.url) == 0
    assert len(c.requests) == 1 and "holds every line already" in capsys.readouterr().out
    assert _forward(db, out, "2026-11-16T10:30:00Z", "--push", c.url, "--push-auth", "splunk") == 0
    assert len(c.requests) == 2 and c.requests[1]["headers"]["Authorization"] == f"Splunk {TOKEN}"
    assert c.bodies() == out.read_bytes() and c.requests[1]["body"].count(b"\n") == 2
    # Lines past the batch size go in more POSTs, each of whole lines.
    monkeypatch.setattr(forward, "BATCH_BYTES", 1000)
    other = tmp_path / "other.ndjson"
    d = collector()
    assert _forward(db, other, NOW, "--push", d.url) == 0
    assert len(d.requests) > 3 and d.bodies() == other.read_bytes()
    assert all(r["body"].endswith(b"\n") and (len(r["body"]) <= 1000 or r["body"].count(b"\n") == 1)
               for r in d.requests)
    # Control: the file forward writes without --push is the same, and nothing is sent.
    plain = tmp_path / "plain.ndjson"
    assert _forward(db, plain) == 0 and plain.read_bytes() == other.read_bytes()


# --- 7. a refused push, a timeout and a redirect exit 3 and change nothing in the model -------

PUSH_FAILS = {
    "refused": ({"status": 403}, "the collector answered 403 Forbidden"),
    "timeout": ({"delay": 3}, "the collector did not answer within 1 s"),
    "redirect": ({"status": 302}, "the collector answered 302, a redirect, which forward does not follow"),
}


@pytest.mark.parametrize("case", sorted(PUSH_FAILS))
def test_a_refused_push_a_timeout_and_a_redirect_exit_3_and_change_nothing_in_the_model(tmp_path, capsys, monkeypatch,
                                                                                        collector, case):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    elsewhere = collector()
    kw, words = PUSH_FAILS[case]
    bad = collector(**kw, location=elsewhere.url if case == "redirect" else None)
    model = _settled(db)
    capsys.readouterr()
    assert _forward(db, out, NOW, "--push", bad.url, "--push-timeout", "1") == 3
    err = capsys.readouterr().err
    assert f"push failed: {words}. The file holds every line; the next run sends again the 8 lines" in err
    assert _settled(db) == model
    assert out.read_bytes().count(b"\n") == 8 and not Path(forward.pushed_path(str(out))).exists()
    assert len(bad.requests) == 1 and elsewhere.requests == [] and TOKEN not in err
    # Control: the next run, to a collector that takes them, sends every line of the file.
    good = collector()
    assert _forward(db, out, NOW, "--push", good.url) == 0
    assert good.bodies() == out.read_bytes() and _settled(db) == model


def test_tls_is_checked_no_redirect_is_followed_and_the_token_goes_to_this_machine_or_over_https(monkeypatch):
    o = forward.opener()
    https = next(h for h in o.handlers if isinstance(h, urllib.request.HTTPSHandler))
    assert https._context.verify_mode == ssl.CERT_REQUIRED and https._context.check_hostname
    assert any(isinstance(h, forward._NoRedirect) for h in o.handlers)
    assert not any(type(h) is urllib.request.HTTPRedirectHandler for h in o.handlers)
    for url in ("http://collector.example.com/x", "https://user:pw@collector.example.com/x", "ftp://192.0.2.10/x",
                "https:///x", "https://collector.example.com/x\n", "https://collector.example.com:99999/x",
                "http://192.0.2.10:8088/x", "https://" + "a" * 2000 + ".example.com/"):
        with pytest.raises(forward.Refused):
            forward.check_url(url)
    # Control: https anywhere, and http to this machine, are taken.
    for url in ("https://collector.example.com:8088/services/collector/raw", "http://127.0.0.1:8088/x",
                "http://localhost/x", "http://[::1]:8088/x", "https://198.51.100.7/x"):
        assert forward.check_url(url) == url
    # http to this machine through a proxy would carry the token off it in clear; https through it
    # is taken, and so is a host the proxy is not used for.
    monkeypatch.setenv("http_proxy", "http://192.0.2.1:3128")
    monkeypatch.setenv("https_proxy", "http://192.0.2.1:3128")
    with pytest.raises(forward.Refused, match="192.0.2.1:3128"):
        forward.check_url("http://127.0.0.1:8088/x")
    assert forward.check_url("https://collector.example.com/x") == "https://collector.example.com/x"
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    assert forward.check_url("http://127.0.0.1:8088/x") == "http://127.0.0.1:8088/x"


def test_the_token_comes_from_the_environment_and_is_never_shown(tmp_path, capsys, monkeypatch, collector):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    c = collector()
    model = _settled(db)
    for value in (None, "", "two words", "line\nbreak", "café"):
        if value is None:
            monkeypatch.delenv(forward.TOKEN_VARIABLE, raising=False)
        else:
            monkeypatch.setenv(forward.TOKEN_VARIABLE, value)
        capsys.readouterr()
        assert _forward(db, out, NOW, "--push", c.url) == 1, value
        err = capsys.readouterr().err
        assert forward.TOKEN_VARIABLE in err and (not value or value not in err)
        assert not out.exists() and c.requests == []
    assert _settled(db) == model
    # Control: with a token, the lines are written and sent.
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    assert _forward(db, out, NOW, "--push", c.url) == 0 and c.bodies() == out.read_bytes()


def test_the_push_record_follows_the_file_and_a_record_that_cannot_be_read_is_refused(tmp_path, capsys, monkeypatch,
                                                                                     collector):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    c = collector()
    assert _forward(db, out, NOW, "--push", c.url) == 0
    record = Path(forward.pushed_path(str(out)))
    assert stat.S_IMODE(record.stat().st_mode) == 0o600
    assert json.loads(record.read_text())["offset"] == out.stat().st_size
    # The file is moved away and a new one started: the new file is sent whole.
    out.rename(tmp_path / "old.ndjson")
    assert _forward(db, out, NOW, "--push", c.url) == 0
    assert len(c.requests) == 2 and c.requests[1]["body"] == out.read_bytes()
    kept = record.read_bytes()
    for data in (b"{", b'{"schema": "codeguardian.forward-pushed/1"}',
                 json.dumps({**json.loads(kept), "offset": 7}).encode(),
                 json.dumps({**json.loads(kept), "offset": out.stat().st_size + 1}).encode()):
        record.write_bytes(data)
        size = out.stat().st_size
        capsys.readouterr()
        assert _forward(db, out, "2026-11-16T10:30:00Z", "--push", c.url) == 1, data
        assert "push record" in capsys.readouterr().err
        assert out.stat().st_size == size and len(c.requests) == 2
    # A record that cannot be read is refused before the file is opened, so none is made.
    out.rename(tmp_path / "older.ndjson")
    record.write_bytes(b"{")
    assert _forward(db, out, NOW, "--push", c.url) == 1
    assert not out.exists() and len(c.requests) == 2
    (tmp_path / "older.ndjson").rename(out)
    # Control: the record as forward wrote it is taken.
    record.write_bytes(kept)
    assert _forward(db, out, "2026-11-16T10:30:00Z", "--push", c.url) == 0
    assert c.requests[2]["body"].count(b"\n") == 2 and b"".join(r["body"] for r in c.requests[1:]) == out.read_bytes()


# --- 8. the guide ------------------------------------------------------------------------------

def test_the_guide_names_each_field_of_a_line():
    from test_v2_docs import guide, rows, section

    text = section(guide(), "## Forward to a SIEM")
    named = {r[0] for r in rows(text) if r[0] != "Field"}
    assert named == SOURCE_KEYS | FINDING_KEYS
    for row in rows(text):
        if row[0] != "Field":
            assert row[1] in ("both", "finding", "source"), row
            assert (row[1] in ("both", "finding")) == (row[0] in FINDING_KEYS), row
            assert (row[1] in ("both", "source")) == (row[0] in SOURCE_KEYS), row
    assert f"`{forward.TOKEN_VARIABLE}`" in text and f"`{FORWARD_SCHEMA}`" in text
    # Control: the two sets differ, so the column is read.
    assert SOURCE_KEYS - FINDING_KEYS and FINDING_KEYS - SOURCE_KEYS
