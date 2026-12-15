"""Findings out to a SIEM (slice 9c): `codeguardian forward`.

forward appends one NDJSON line for each finding that opened, changed or resolved, and one for
each source whose state changed, to a file a SIEM's agent tails; a second run with no change
writes none. With --push it also POSTs the lines the collector has not taken to an HTTP
collector: a local test server here, which records what reaches it on the wire. Every model is
recorded data from the fixtures.
"""

import argparse
import errno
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
                                    _ingest, degraded, hostile)

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "test-token-0123456789"
SOURCE_KEYS = {"schema", "tool_version", "type", "change", "time", "previous", "fields_changed", "name", "state",
               "current", "status", "last_success", "last_attempt", "error", "refresh_seconds", "estate_kind",
               "estate", "not_evaluated", "conflicts", "change_later_than_now"}
FINDING_KEYS = {"schema", "tool_version", "type", "change", "time", "previous", "fields_changed", "sources_current",
                "sources_not_current", *machine.FINDING_FIELDS, "marks"}
MODEL_KEYS = {"schema", "tool_version", "type", "change", "time", "previous", "fields_changed", "events_actor_null",
              "held", "model_changes", "snapshots_refused"}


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

    def __init__(self, status=200, delay=0, location=None, fail_from=None):
        # fail_from: how many requests it takes before it answers 503 to each.
        self.requests, self.status, self.delay, self.location = [], status, delay, location
        self.fail_from = fail_from
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self):
                n = int(self.headers.get("Content-Length") or 0)
                outer.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                                       "body": self.rfile.read(n)})
                time.sleep(outer.delay)
                failing = outer.fail_from is not None and len(outer.requests) > outer.fail_from
                self.send_response(503 if failing else outer.status)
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
        "github.state": ("never_run", False), "entra.state": ("never_run", False), "gcp.state": ("never_run", False)}
    assert all(x["sources_not_current"] == ["aws.state", "github.state", "entra.state", "gcp.state"]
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
    # A failed source is not current, as one that never ran is not.
    assert all(x["sources_not_current"] == ["aws.state", "k8s.state", "github.state", "entra.state", "gcp.state"]
               and x["sources_current"] is False for x in failed[1:])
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
    assert total == 9  # six sources and three findings
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT / "src")}
    for after in (1, 2, 8):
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
    assert "could not take line 3 of 9" in err and "the 2 lines before it are whole" in err
    raw = out.read_bytes()
    assert raw.count(b"\n") == 2 and raw.endswith(b"\n")
    monkeypatch.setattr(os, "write", real)
    # Control: the next run writes the rest.
    assert _forward(db, out) == 0
    assert out.read_bytes().count(b"\n") == 9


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
        "type a list": whole + b'{"schema": "codeguardian.forward/1", "type": [], "finding_id": "x"}\n',
        "type an object": whole + b'{"schema": "codeguardian.forward/1", "type": {}, "finding_id": "x"}\n',
        "nested too deep": whole + b"[" * 100_000 + b"\n",
        "no key": whole + b'{"schema": "codeguardian.forward/1", "type": "finding"}\n',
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
    assert f"notice: forward is about to send 9 lines of findings and source states, {len(c.bodies())} bytes in" \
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
    assert f"push failed: {words}. The file holds every line; the next run sends again the 9 lines" in err
    assert _settled(db) == model
    assert out.read_bytes().count(b"\n") == 9 and not Path(forward.pushed_path(str(out))).exists()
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
                "http://192.0.2.10:8088/x", "https://" + "a" * 2000 + ".example.com/",
                "https://" + "a" * 64 + ".example.com/x", "https://collector..example.com/x",
                "https://collector.example.com/a b"):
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
    for data in (b"{", b'{"schema": "codeguardian.forward-pushed/1"}', b"[" * 10_000,
                 json.dumps({**json.loads(kept), "offset": -1}).encode(),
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
    assert named == SOURCE_KEYS | FINDING_KEYS | MODEL_KEYS
    for row in rows(text):
        if row[0] != "Field":
            assert row[1] in ("every", "finding and source", "finding", "source", "model"), row
            assert (row[1] in ("every", "finding and source", "finding")) == (row[0] in FINDING_KEYS), row
            assert (row[1] in ("every", "finding and source", "source")) == (row[0] in SOURCE_KEYS), row
            assert (row[1] in ("every", "model")) == (row[0] in MODEL_KEYS), row
    assert f"`{forward.TOKEN_VARIABLE}`" in text and f"`{FORWARD_SCHEMA}`" in text
    # Control: the three sets differ, so the column is read.
    assert SOURCE_KEYS - FINDING_KEYS and FINDING_KEYS - SOURCE_KEYS and MODEL_KEYS - SOURCE_KEYS - FINDING_KEYS


# --- 9. what the review of 2026-12-13 found ---------------------------------------------------

def test_an_empty_push_url_is_refused_and_not_read_as_no_push(tmp_path, capsys, monkeypatch, collector):
    # A schedule that gives --push "$URL" with the variable unset must not go on as if no push was
    # asked: it would exit 0 and the collector would get nothing, with nothing said.
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    capsys.readouterr()
    assert _forward(db, out, NOW, "--push", "") == 1
    assert "--push must be an https URL with a host" in capsys.readouterr().err and not out.exists()
    # Control: with no --push at all, the lines are written and nothing is said of a push.
    assert _forward(db, out) == 0
    said = capsys.readouterr()
    assert out.read_bytes().count(b"\n") == 9 and "push:" not in said.out and said.err == ""


def test_what_the_model_could_not_evaluate_gives_a_line_when_it_changes(tmp_path, capsys):
    # Records held, IAM changes not applied and events whose actor was not resolved are the
    # findings document's not_evaluated block; a SIEM that reads only the lines must see them too.
    db, now = degraded(tmp_path)
    out = tmp_path / "findings.ndjson"
    capsys.readouterr()
    assert _forward(db, out, now) == 0
    assert "1 model states" in capsys.readouterr().out
    doc = json.loads(json.dumps(_document(db, now)))
    models = [x for x in _lines(out) if x["type"] == "model"]
    assert len(models) == 1 and set(models[0]) == MODEL_KEYS
    line = models[0]
    assert {k: line[k] for k in ("events_actor_null", "held", "model_changes")} == doc["not_evaluated"]
    assert line["held"] and line["events_actor_null"] and line["model_changes"]["model_change_role_not_in_model"]
    assert line["snapshots_refused"] == doc["snapshots_refused"] and line["fields_changed"] is None
    assert line["change"] == "state" and line["previous"] is None and line["time"] == "2026-11-14T10:30:00.000000Z"
    # The same model again: no line.
    n = len(_lines(out))
    assert _forward(db, out, now) == 0 and len(_lines(out)) == n
    # AWS's snapshot gives the roles the changes and records wait for: the model line changes.
    assert _ingest(db, now, SNAPSHOT_AT, *AWS) == 0
    assert _forward(db, out, now) == 0
    after = [x for x in _lines(out)[n:] if x["type"] == "model"]
    doc = json.loads(json.dumps(_document(db, now)))
    assert len(after) == 1 and {k: after[0][k] for k in ("events_actor_null", "held", "model_changes")} == \
        doc["not_evaluated"]
    assert after[0]["fields_changed"] and set(after[0]["fields_changed"]) <= {"held", "model_changes"}
    # Control: a model with nothing held, nothing unapplied and nothing refused gives no model line.
    (tmp_path / "small").mkdir()
    small = _small(tmp_path / "small")
    clean = tmp_path / "clean.ndjson"
    assert _forward(small, clean) == 0
    assert [x for x in _lines(clean) if x["type"] == "model"] == []


def test_a_refused_snapshot_gives_a_model_line(tmp_path, capsys):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    assert _forward(db, out) == 0
    n = len(_lines(out))
    # A Kubernetes snapshot older than the one the model holds is refused.
    assert _ingest(db, NOW, "2026-11-14T09:00:00Z", *K8S) == 3
    assert _forward(db, out) == 0
    models = [x for x in _lines(out)[n:] if x["type"] == "model"]
    assert len(models) == 1 and models[0]["fields_changed"] is None
    assert [(r["source"], r["status"]) for r in models[0]["snapshots_refused"]] == [("k8s.state", "older")]
    # Control: the same run again writes nothing.
    n = len(_lines(out))
    assert _forward(db, out) == 0 and len(_lines(out)) == n
    # A second refused snapshot, of the AI inventory, changes the model line.
    assert _ingest(db, NOW, "2026-11-14T09:00:00Z", *AI) == 3
    assert _forward(db, out) == 0
    models = [x for x in _lines(out)[n:] if x["type"] == "model"]
    assert len(models) == 1 and models[0]["fields_changed"] == ["snapshots_refused"]
    assert sorted(r["source"] for r in models[0]["snapshots_refused"]) == ["ai.inventory", "k8s.state"]


class Trickle:
    """A collector that reads the request whole, then answers 200 one byte at a time: it answers,
    but slowly."""

    def __init__(self, pause):
        self.pause, self.requests = pause, 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}/services/collector/raw"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        with conn:
            try:
                conn.settimeout(30)
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                head, body = data.split(b"\r\n\r\n", 1)
                length = next(int(h.split(b":")[1]) for h in head.split(b"\r\n")
                              if h.lower().startswith(b"content-length"))
                while len(body) < length:
                    body += conn.recv(65536)
                self.requests += 1
                for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n" + b"x" * 10:
                    conn.sendall(bytes([byte]))
                    time.sleep(self.pause)
            except OSError:
                pass

    def close(self):
        self.sock.close()


def test_a_collector_that_answers_a_byte_at_a_time_is_cut_off_at_the_timeout_and_the_file_is_let_go(tmp_path, capsys,
                                                                                                  monkeypatch):
    # urllib's timeout bounds each read only: a collector that sends a byte each 0.1 s would hold
    # the push, and the lock on the file, for as long as it likes, and every later forward would
    # be refused.
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    slow = Trickle(0.1)
    try:
        capsys.readouterr()
        started = time.monotonic()
        assert _forward(db, out, NOW, "--push", slow.url, "--push-timeout", "2") == 3
        assert time.monotonic() - started < 4.5
        assert "push failed: the collector did not answer within 2 s" in capsys.readouterr().err
        assert slow.requests == 1 and not Path(forward.pushed_path(str(out))).exists()
        # The file is let go: the next forward is not refused.
        assert _forward(db, out, "2026-11-16T10:30:00Z") == 0
    finally:
        slow.close()
    # Control: the same answer, fast enough to end within the timeout, is taken.
    fast = Trickle(0.002)
    try:
        assert _forward(db, out, "2026-11-16T10:30:00Z", "--push", fast.url, "--push-timeout", "2") == 0
        assert json.loads(Path(forward.pushed_path(str(out))).read_text())["offset"] == out.stat().st_size
    finally:
        fast.close()


def test_the_push_timeout_is_a_whole_number_of_seconds_from_1_to_300(tmp_path, capsys):
    for text in ("0", "301", "-1", "1.5", "x", "", "100000"):
        with pytest.raises(argparse.ArgumentTypeError):
            forward._seconds(text)
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    with pytest.raises(SystemExit) as stop:
        _forward(db, out, NOW, "--push-timeout", "301")
    assert stop.value.code == 2 and not out.exists()
    # Control: the two ends are taken.
    assert forward._seconds("1") == 1 and forward._seconds("300") == 300


def test_a_push_whose_place_cannot_be_recorded_exits_3_and_the_next_run_sends_again(tmp_path, capsys, monkeypatch,
                                                                                   collector):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    c = collector()
    real = forward.write_pushed

    def full(*args):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(forward, "write_pushed", full)
    capsys.readouterr()
    assert _forward(db, out, NOW, "--push", c.url) == 3
    err = capsys.readouterr().err
    assert "push failed: the collector took 9 lines, but where its copy ends could not be recorded" in err
    assert c.bodies() == out.read_bytes() and not Path(forward.pushed_path(str(out))).exists()
    # Control: with the record written, the next run sends the lines again, and then records them.
    monkeypatch.setattr(forward, "write_pushed", real)
    assert _forward(db, out, NOW, "--push", c.url) == 0
    assert len(c.requests) == 2 and c.requests[1]["body"] == out.read_bytes()
    assert json.loads(Path(forward.pushed_path(str(out))).read_text())["offset"] == out.stat().st_size


def test_a_push_that_fails_after_some_batches_records_the_end_of_the_last_batch_taken(tmp_path, capsys, monkeypatch,
                                                                                     collector):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    monkeypatch.setattr(forward, "BATCH_BYTES", 1000)
    c = collector(fail_from=2)
    capsys.readouterr()
    assert _forward(db, out, NOW, "--push", c.url) == 3
    assert len(c.requests) == 3 and "push failed: the collector answered 503" in capsys.readouterr().err
    taken = len(c.requests[0]["body"]) + len(c.requests[1]["body"])
    assert json.loads(Path(forward.pushed_path(str(out))).read_text())["offset"] == taken < out.stat().st_size
    # Control: the next run sends the rest, and no line twice.
    d = collector()
    assert _forward(db, out, NOW, "--push", d.url) == 0
    assert c.requests[0]["body"] + c.requests[1]["body"] + d.bodies() == out.read_bytes()


def test_the_notice_names_the_proxy_the_push_goes_through(tmp_path, capsys, monkeypatch, collector):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    proxy = collector()  # it does not open tunnels: the push fails after the notice
    where = proxy.url.split("/")[2]
    for name in ("no_proxy", "NO_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("https_proxy", f"http://{where}")
    capsys.readouterr()
    assert _forward(db, out, NOW, "--push", "https://collector.example.com:8088/services/collector/raw") == 3
    err = capsys.readouterr().err
    assert f"to the collector collector.example.com:8088, through the proxy {where}\n" in err
    assert TOKEN not in err and proxy.requests == []
    # Control: with no proxy, the notice names the collector alone.
    monkeypatch.delenv("https_proxy")
    c = collector()
    assert _forward(db, tmp_path / "other.ndjson", NOW, "--push", c.url) == 0
    assert "through the proxy" not in capsys.readouterr().err


def test_a_finding_resolved_before_the_first_run_gets_a_resolved_line(tmp_path, capsys):
    db, out = tmp_path / "model.db", tmp_path / "findings.ndjson"
    assert _ingest(db, NOW, SNAPSHOT_AT, *WIDE, *K8S, *AI) == 0
    assert _ingest(db, LATER, LATER, *AWS) == 0
    assert _forward(db, out, LATER) == 0
    findings = {x["rule_id"]: x for x in _lines(out) if x["type"] == "finding"}
    assert (findings["PATH-AI-001"]["change"], findings["PATH-AI-001"]["previous"],
            findings["PATH-AI-001"]["fields_changed"]) == ("resolved", None, None)
    # Control: the findings still open get an opened line.
    assert {x["change"] for r, x in findings.items() if r != "PATH-AI-001"} == {"opened"}


def test_an_error_inside_the_push_is_a_failed_push_and_never_one_taken(tmp_path, capsys, monkeypatch, collector):
    db, out = _small(tmp_path), tmp_path / "findings.ndjson"
    monkeypatch.setenv(forward.TOKEN_VARIABLE, TOKEN)
    c = collector()
    real = forward._exchange

    def broken(*args):
        raise ValueError("an error the push does not expect")
    monkeypatch.setattr(forward, "_exchange", broken)
    capsys.readouterr()
    assert _forward(db, out, NOW, "--push", c.url) == 3
    assert "push failed: the collector could not be reached (ValueError)" in capsys.readouterr().err
    assert not Path(forward.pushed_path(str(out))).exists()
    # Control: the push as it is sends every line.
    monkeypatch.setattr(forward, "_exchange", real)
    assert _forward(db, out, NOW, "--push", c.url) == 0 and c.bodies() == out.read_bytes()
