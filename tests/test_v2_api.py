"""A read-only HTTP API on 127.0.0.1 (slice 9b): `codeguardian serve`.

The server gives the JSON of `findings --format json` at /api/v1/findings, the same document
with the path findings only at /api/v1/paths, and the sources' entries at /api/v1/sources. It
has a console's controls: a Host check, a token, and no response that a browser can run as a
page. Each test starts the server on a port the system picks and talks to it with http.client
or a raw socket. Every model is recorded data from the fixtures.
"""

import argparse
import gc
import http.client
import json
import re
import os
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import api, machine
from codeguardian.v2.schema import API_SCHEMA, FINDINGS_SCHEMA, TOOL_VERSION
from test_v2_machine_output import (AWS, FLAGS, HOSTILE, K8S, MODELS, NOW, SNAPSHOT_AT, AI, _findings, _ingest, full,
                                    hostile)

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "test-token-" + "0123456789" * 3
GUIDE = ROOT / "docs" / "operator-guide.md"
# Each response's headers that keep a browser from reading it as a page or running it.
SAFE = {"Content-Type": "application/json", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; sandbox",
        "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin"}


class Running:
    """A server on 127.0.0.1, on a port the system picked, answering in a thread."""

    def __init__(self, db, now=NOW, idle=None):
        self.server = api.serve(str(db), TOKEN, 0, now)
        if idle is not None:
            self.server.idle = idle
        self.port = self.server.server_address[1]
        self.host = f"127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def get(self, path, token=TOKEN, host=None, method="GET", headers=()):
        """(status, headers, body). host=False sends no Host header, token=None no token."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            if host is not False:
                c.putheader("Host", self.host if host is None else host)
            if token is not None:
                c.putheader("Authorization", f"Bearer {token}")
            for key, value in headers:
                c.putheader(key, value)
            c.endheaders()
            r = c.getresponse()
            return r.status, r.headers, r.read()
        finally:
            c.close()

    def doc(self, path, **kw):
        status, _, body = self.get(path, **kw)
        return status, json.loads(body)

    def raw(self, data, wait=30):
        """Send bytes as they are and read until the server closes the connection."""
        out = b""
        with socket.create_connection(("127.0.0.1", self.port), timeout=wait) as s:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            try:
                while chunk := s.recv(65536):
                    out += chunk
            except ConnectionResetError:
                pass
        return out

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def serving():
    started = []

    def start(db, **kw):
        started.append(Running(db, **kw))
        return started[-1]

    yield start
    for s in started:
        s.close()


def _small(tmp_path):
    db = tmp_path / "model.db"
    assert _ingest(db, NOW, SNAPSHOT_AT, *K8S, *AI) == 0
    return db


def _cli_json(capsys, db, now, *flags):
    assert _findings(db, now, *flags, "--format", "json") == 0
    return capsys.readouterr().out.encode("ascii")


def _query(flag):
    return {"plain": "", "open": "?status=open", "resolved": "?status=resolved", "history": "?history=true"}[flag]


# --- the three paths ----------------------------------------------------------------------------

def test_findings_is_the_document_findings_format_json_prints(tmp_path, capsys, serving):
    for name, build in MODELS.items():
        (tmp_path / name).mkdir()
        db, now = build(tmp_path / name)
        capsys.readouterr()
        s = serving(db, now=now)
        for flag, args in FLAGS.items():
            status, _, body = s.get("/api/v1/findings" + _query(flag))
            assert status == 200, (name, flag)
            assert body == _cli_json(capsys, db, now, *args), (name, flag)
        # Control: the parameters reach the document, and history=false is no history.
        assert s.get("/api/v1/findings?history=false")[2] == _cli_json(capsys, db, now)
    db, now = full(tmp_path)
    s = serving(db, now=now)
    plain, opened = s.doc("/api/v1/findings")[1], s.doc("/api/v1/findings?status=open")[1]
    assert opened["filter"] == {"status": "open", "history": False} and plain["schema"] == FINDINGS_SCHEMA
    assert {f["status"] for f in plain["findings"]} == {"open", "resolved"}
    assert s.doc("/api/v1/findings?history=true")[1]["history"]


def test_paths_is_the_findings_document_with_the_path_findings_only(tmp_path, capsys, serving):
    db, now = full(tmp_path)
    s = serving(db, now=now)
    for flag in FLAGS:
        status, paths = s.doc("/api/v1/paths" + _query(flag))
        whole = s.doc("/api/v1/findings" + _query(flag))[1]
        assert status == 200
        kept = [f for f in whole["findings"] if f["kind"] == "path"]
        assert paths["findings"] == kept and paths["filter"] == {**whole["filter"], "kind": "path"}
        assert {k: v for k, v in paths.items() if k not in ("findings", "filter", "history")} == \
            {k: v for k, v in whole.items() if k not in ("findings", "filter", "history")}
        if flag == "history":
            ids = {f["finding_id"] for f in whole["findings"] if f["kind"] == "path"}
            assert paths["history"] == [e for e in whole["history"] if e["finding"]["finding_id"] in ids]
            # Control: the whole history holds entries of other findings, and that of paths some.
            assert paths["history"] and len(paths["history"]) < len(whole["history"])
    # Control: the model holds findings of every kind, and an open and a resolved path finding.
    whole = s.doc("/api/v1/findings")[1]
    assert {f["kind"] for f in whole["findings"]} == {"posture", "path", "detection"}
    assert {f["status"] for f in s.doc("/api/v1/paths")[1]["findings"]} == {"open", "resolved"}
    assert [f["status"] for f in s.doc("/api/v1/paths?status=resolved")[1]["findings"]] == ["resolved"]


def test_sources_is_each_sources_entry_of_the_findings_document(tmp_path, capsys, serving):
    for name in ("full", "degraded", "stale"):
        (tmp_path / name).mkdir()
        db, now = MODELS[name](tmp_path / name)
        s = serving(db, now=now)
        status, doc = s.doc("/api/v1/sources")
        whole = s.doc("/api/v1/findings")[1]
        assert status == 200 and doc == {"schema": API_SCHEMA, "tool_version": TOOL_VERSION,
                                         "generated_at": whole["generated_at"], "sources": whole["sources"],
                                         "sources_current": whole["sources_current"]}
        assert doc["generated_at"].startswith(now[:-1])
        # Control: every source is current on the full model only.
        assert doc["sources_current"] is (name == "full")


def test_a_stale_failed_or_never_run_source_is_not_current_in_every_document(tmp_path, capsys, serving):
    states = {}
    for name in ("degraded", "stale", "full"):
        (tmp_path / name).mkdir()
        db, now = MODELS[name](tmp_path / name)
        s = serving(db, now=now)
        for path in ("findings", "paths", "sources"):
            doc = s.doc(f"/api/v1/{path}")[1]
            states[name, path] = ({x["name"]: x["state"] for x in doc["sources"]}, doc["sources_current"])
    for path in ("findings", "paths", "sources"):
        assert states["degraded", path] == ({"aws.state": "never_run", "k8s.state": "current", "ai.inventory":
                                            "current", "github.state": "failed", "entra.state": "never_run",
                                            "gcp.state": "never_run"}, False)
        assert states["stale", path][0]["k8s.state"] == "stale" and states["stale", path][1] is False
        # Control: on the model where every source ran and is current, each says so.
        assert set(states["full", path][0].values()) == {"current"} and states["full", path][1] is True


# --- the Host check -------------------------------------------------------------------------------

def test_the_host_header_must_name_this_server_and_is_checked_before_the_token(tmp_path, serving):
    s = serving(_small(tmp_path))
    port = s.port
    for host in (f"evil.example:{port}", f"127.0.0.1:{port + 1}", "127.0.0.1", "localhost", f"[::1]:{port}",
                 f"127.0.0.1:{port}.evil.example", f"evil.example:{port}@127.0.0.1:{port}", f"0.0.0.0:{port}",
                 f"127.0.0.2:{port}", ""):
        status, headers, body = s.get("/api/v1/findings", host=host)
        assert status == 403, host
        assert json.loads(body)["error"] == {"status": 403, "message": "the Host header must name this server, as"
                                             " 127.0.0.1:PORT or localhost:PORT"}
        # Checked first: a page that a DNS server points at this machine learns nothing of its token.
        assert s.get("/api/v1/findings", host=host, token=None)[0] == 403, host
    assert s.get("/api/v1/findings", host=False)[0] == 403
    two = s.raw(f"GET /api/v1/findings HTTP/1.0\r\nHost: {s.host}\r\nHost: evil.example\r\nAuthorization: Bearer"
                f" {TOKEN}\r\n\r\n".encode())
    assert two.startswith(b"HTTP/1.0 403 ")
    # Control: this server's own names are served, in any letter case.
    for host in (s.host, f"localhost:{port}", f"LocalHost:{port}"):
        assert s.get("/api/v1/findings", host=host)[0] == 200, host


# --- the token ---------------------------------------------------------------------------------

def test_every_request_needs_the_token_in_the_authorization_header(tmp_path, serving):
    s = serving(_small(tmp_path))
    wrong = TOKEN[:-1] + ("1" if TOKEN[-1] != "1" else "2")
    for headers in ([], [("Authorization", f"Bearer {wrong}")], [("Authorization", f"Bearer {TOKEN[:-1]}")],
                    [("Authorization", f"Bearer {TOKEN}x")], [("Authorization", f"Basic {TOKEN}")],
                    [("Authorization", TOKEN)], [("Authorization", "Bearer")], [("Authorization", "Bearer ")],
                    [("Authorization", f"Bearer  {TOKEN}")], [("Authorization", f"Bearer {TOKEN}é")],
                    [("Authorization", f"Bearer {TOKEN}"), ("Authorization", f"Bearer {wrong}")],
                    [("Authorization", f"Bearer {TOKEN}"), ("Authorization", f"Bearer {TOKEN}")]):
        status, got, body = s.get("/api/v1/findings", token=None, headers=headers)
        assert status == 401, headers
        assert got["WWW-Authenticate"] == 'Bearer realm="codeguardian"' and b"finding_id" not in body
        assert TOKEN.encode() not in body
    # The token is never read from the URL: there it would reach logs and a browser's history.
    for query in (f"?token={TOKEN}", f"?access_token={TOKEN}"):
        assert s.get("/api/v1/findings" + query, token=None)[0] == 401
    # Control: the token, after the scheme in any letter case, is served.
    assert s.get("/api/v1/findings")[0] == 200
    assert s.get("/api/v1/findings", token=None, headers=[("Authorization", f"bearer {TOKEN}")])[0] == 200


def test_the_token_comes_from_the_environment_and_a_missing_or_weak_one_is_refused(tmp_path, capsys, monkeypatch):
    db = _small(tmp_path)
    capsys.readouterr()
    taken = socket.socket()
    taken.bind(("127.0.0.1", 0))
    taken.listen()
    port = str(taken.getsockname()[1])
    try:
        for value in (None, "", "a" * 31, "a" * 513, "a" * 31 + " " + "a", "a" * 40 + "é", "a" * 40 + "\n",
                      "a" * 20 + "=" + "a" * 20, "a" * 40 + '"', "a" * 40 + "%"):
            if value is None:
                monkeypatch.delenv(api.TOKEN_VARIABLE, raising=False)
            else:
                monkeypatch.setenv(api.TOKEN_VARIABLE, value)
            assert cli(["serve", "--db", str(db), "--port", port]) == 1, repr(value)
            out = capsys.readouterr()
            assert out.out == "" and out.err.startswith(f"codeguardian serve: error: {api.TOKEN_VARIABLE} ")
            assert out.err.count("\n") == 1 and (not value or value not in out.err)
        # Control: a token of the form, at either length bound, passes, and the next check (the
        # port, which another socket holds) refuses; its line names no token.
        for value in ("a" * 32, "a" * 510 + "==", "Az09-._~+/" * 4):
            monkeypatch.setenv(api.TOKEN_VARIABLE, value)
            assert cli(["serve", "--db", str(db), "--port", port]) == 1
            err = capsys.readouterr().err
            assert err.startswith(f"codeguardian serve: error: 127.0.0.1:{port} could not be taken")
            assert value not in err
    finally:
        taken.close()


# --- no page, no script ------------------------------------------------------------------------

def test_every_response_is_json_that_a_browser_cannot_run_or_render_as_a_page(tmp_path, serving):
    db, now = hostile(tmp_path)
    s = serving(db, now=now)
    answers = [s.get("/api/v1/findings"), s.get("/api/v1/paths"), s.get("/api/v1/sources"),
               s.get("/api/v1/findings?status=x"), s.get("/api/v1/findings", token="x"),
               s.get("/api/v1/findings", host="evil.example"), s.get("/api/v1/x"),
               s.get("/api/v1/findings", method="POST")]
    assert [a[0] for a in answers] == [200, 200, 200, 400, 401, 403, 404, 405]
    for status, headers, body in answers:
        for key, value in SAFE.items():
            assert headers[key] == value, (status, key)
        assert headers["Cache-Control"] == "no-store" and "Access-Control-Allow-Origin" not in headers
        assert headers["Server"] == "codeguardian"
        assert body.isascii() and not set(body) & set(b"<>&\x00\x1b") and json.loads(body)
        assert int(headers["Content-Length"]) == len(body)
    # http.server's own refusals are JSON with the same headers, not its page of HTML.
    # (Each long request ends where the server stops reading, so no byte is left unread.)
    first = b"GET /api/v1/findings HTTP/1.0\r\n"
    for request, code in ((b"NOT A REQUEST LINE AT ALL\r\n\r\n", 400), (b"FOO /api/v1/findings HTTP/1.0\r\n\r\n", 501),
                          (b"GET /api/v1/findings HTTP/2.0\r\n\r\n", 505), (b"GET\r\n\r\n", 400),
                          (b"GET /" + b"a" * (65537 - 5), 414), (first + b"X: " + b"a" * (65537 - 3), 431),
                          (first + b"X: y\r\n" * 101, 431), (b"GET /api/v1/findings\r\n\r\n", 505)):
        reply = s.raw(request)
        head, _, body = reply.partition(b"\r\n\r\n")
        assert head.startswith(f"HTTP/1.0 {code} ".encode()), (request[:40], head[:60])
        for key, value in SAFE.items():
            assert f"\r\n{key}: {value}".encode() in head, (code, key)
        assert b"\r\nServer: codeguardian\r\n" in head
        assert json.loads(body)["error"] == {"status": code, "message": api.REFUSED[code]} and b"<" not in body
    # HEAD gets the headers and no body.
    head = s.raw(f"HEAD /api/v1/findings HTTP/1.0\r\nHost: {s.host}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n".encode())
    assert head.startswith(b"HTTP/1.0 405 ") and head.endswith(b"\r\n\r\n") and b"\r\nContent-Type: application/json\r\n" in head
    # Control: the hostile text is there, read back whole, so the checks above bite.
    gh = next(x for x in s.doc("/api/v1/sources")[1]["sources"] if x["name"] == "github.state")
    assert gh["estate"] == HOSTILE and "<script>" in gh["estate"]


def test_a_hostile_name_cannot_break_the_document_forge_a_field_or_a_log_line(tmp_path, capsys, serving):
    db, now = hostile(tmp_path)
    (tmp_path / "plain").mkdir()
    plain_db, _ = full(tmp_path / "plain")
    s, p = serving(db, now=now), serving(plain_db, now=now)
    for path in ("findings", "paths", "sources"):
        doc, other = s.doc(f"/api/v1/{path}")[1], p.doc(f"/api/v1/{path}")[1]
        assert set(doc) == set(other) and [set(x) for x in doc["sources"]] == [set(x) for x in other["sources"]]
        assert all(set(f) == set(other["findings"][0]) for f in doc.get("findings", []))
    k8s = next(x for x in s.doc("/api/v1/sources")[1]["sources"] if x["name"] == "k8s.state")
    assert "\n- [resolved] high POST-GH-002" in k8s["error"]
    # A request line with a terminal's control codes is one escaped log line.
    capsys.readouterr()
    reply = s.raw(b"GET /api/v1/\x1b[2J\x9bforged\x07x HTTP/1.0\r\n\r\n")
    assert reply.startswith(b"HTTP/1.0 403 ")
    time.sleep(0.2)
    err = capsys.readouterr().err
    line = next(x for x in err.split("\n") if "forged" in x)
    assert line.startswith("codeguardian serve: GET /api/v1/") and "\x1b" not in err and "\x9b" not in err
    assert "\\x1b[2J" in line and "\\x07x" in line and "\x07" not in err
    # Control: the hostile model's text is in the document, whole.
    assert s.doc("/api/v1/findings")[1]["model"]["estates"]["github.state"] == HOSTILE


# --- read-only ------------------------------------------------------------------------------------

def test_only_get_is_served_and_no_request_changes_the_model_file(tmp_path, serving):
    db, now = full(tmp_path)
    os.chmod(db, 0o644)
    # A connection that building the model left open is closed now, not while the requests run: its close folds
    # the write-ahead log into the file, and that is no request's doing.
    gc.collect()
    before = (db.read_bytes(), stat.S_IMODE(db.stat().st_mode))
    s = serving(db, now=now)
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"):
        for path in ("findings", "paths", "sources"):
            status, headers, body = s.get(f"/api/v1/{path}", method=method, headers=[("Content-Length", "0")])
            assert status == 405 and headers["Allow"] == "GET" and b"finding_id" not in body, (method, path)
    for path in ("findings", "findings?history=true", "findings?status=open", "paths?history=true", "sources",
                 "nothing", "findings?x=1"):
        s.get(f"/api/v1/{path}")
    assert (db.read_bytes(), stat.S_IMODE(db.stat().st_mode)) == before
    # Control: GET is served.
    assert [s.get(f"/api/v1/{p}")[0] for p in ("findings", "paths", "sources")] == [200, 200, 200]


# --- what is refused ------------------------------------------------------------------------------

def test_a_path_or_a_query_the_api_does_not_serve_is_refused(tmp_path, serving):
    s = serving(_small(tmp_path))
    for path in ("/", "/api/v1", "/api/v1/", "/api/v1/findings/", "/api/v2/findings", "/api/v1/%66indings",
                 "/API/v1/findings", "/api/v1/findings/../sources", "/api/v1/model",
                 f"http://{s.host}/api/v1/findings", "/x/api/v1/findings"):
        assert s.doc(path)[0] == 404, path
    for query in ("?status=OPEN", "?status=", "?status", "?status=open&status=resolved", "?history=1",
                  "?history=yes", "?kind=path", "?status=open;history=true", "?status=open&&history=true",
                  "?status=open&history=true&x=1", "?st%61tus=open&status=open", "?=open", "?status=open&",
                  "?&status=open"):
        status, doc = s.doc("/api/v1/findings" + query)
        assert status == 400 and doc["error"]["message"].startswith("/api/v1/findings takes status"), query
    assert s.doc("/api/v1/sources?status=open")[1]["error"]["message"] == "/api/v1/sources takes no parameter"
    # Control: the parameters each path takes are served, in either order.
    for path in ("/api/v1/findings?status=open&history=true", "/api/v1/paths?history=false&status=resolved",
                 "/api/v1/sources?", "/api/v1/findings?st%61tus=open"):
        assert s.doc(path)[0] == 200, path


def test_a_request_the_server_cannot_read_is_refused_in_json_and_the_next_is_answered(tmp_path, serving):
    s = serving(_small(tmp_path))
    for request in (b"\r\n\r\n", b"GET\r\n\r\n", b"\xff\xfe /api/v1/findings HTTP/1.0\r\n\r\n",
                    b"GET /api/v1/findings HTTP/1.0\r\nbad header\r\n", b"GET /api/v1/findings HTTP/1.0\r\n",
                    b"G" * 65537):
        reply = s.raw(request)
        assert reply == b"" or reply.startswith((b"HTTP/1.0 4", b"HTTP/1.0 5")), request[:40]
        if reply:
            assert json.loads(reply.partition(b"\r\n\r\n")[2])["error"]
    # One request to a connection: what follows a request is never read as the next one.
    second = f"GET /api/v1/findings HTTP/1.1\r\nHost: {s.host}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n".encode()
    reply = s.raw(f"GET /api/v1/sources HTTP/1.1\r\nHost: {s.host}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length:"
                  f" {len(second)}\r\n\r\n".encode() + second)
    assert reply.count(b"HTTP/1.0 ") == 1 and b'"sources_current"' in reply and b'"findings"' not in reply
    # Control: the server still answers.
    assert s.get("/api/v1/sources")[0] == 200


def test_a_client_that_sends_nothing_holds_one_connection_for_the_idle_time_not_the_server(tmp_path, serving):
    s = serving(_small(tmp_path), idle=2)
    with socket.create_connection(("127.0.0.1", s.port), timeout=10) as idle:
        idle.sendall(b"GET /api/v1/sources HTTP/1.0\r\n")  # and nothing more
        started = time.monotonic()
        assert s.get("/api/v1/sources")[0] == 200
        assert time.monotonic() - started < 1.5
        # The idle connection is closed after its time, with nothing sent on it.
        assert idle.recv(100) == b""
        assert 1.0 < time.monotonic() - started < 8
    # A burst of clients, each of which sends its request and closes its end at once, is each
    # answered: none is reset before the server takes its connection.
    request = f"GET /api/v1/sources HTTP/1.0\r\nHost: {s.host}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n".encode()
    with ThreadPoolExecutor(100) as pool:
        replies = list(pool.map(lambda _: s.raw(request)[:13], range(300)))
    assert replies == [b"HTTP/1.0 200 "] * 300


def test_a_db_path_that_is_not_a_model_is_refused_at_start_and_nothing_is_created(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(api.TOKEN_VARIABLE, TOKEN)
    db = _small(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    (tmp_path / "link.db").symlink_to(db)
    (tmp_path / "text.db").write_text("not a model\n" * 100)
    (tmp_path / "zero.db").write_bytes(b"")
    taken = socket.socket()
    taken.bind(("127.0.0.1", 0))
    taken.listen()
    port = str(taken.getsockname()[1])
    capsys.readouterr()
    try:
        for path in (empty / "typo.db", empty, tmp_path / "link.db", tmp_path / "text.db", tmp_path / "zero.db"):
            assert cli(["serve", "--db", str(path), "--port", port]) == 1, path
            err = capsys.readouterr().err
            assert err.startswith("codeguardian serve: error: --db ") and err.count("\n") == 1, err
        assert sorted(p.name for p in empty.iterdir()) == []
        assert (tmp_path / "zero.db").read_bytes() == b""
        # Control: the model itself passes, and the port another socket holds is refused next.
        assert cli(["serve", "--db", str(db), "--port", port]) == 1
        assert capsys.readouterr().err.startswith(f"codeguardian serve: error: 127.0.0.1:{port} could not be taken")
    finally:
        taken.close()


def test_each_request_reads_the_model_again_so_a_new_snapshot_or_a_missing_file_shows(tmp_path, serving,
                                                                                       monkeypatch):
    db = _small(tmp_path)
    s = serving(db)
    states = lambda: {x["name"]: x["state"] for x in s.doc("/api/v1/sources")[1]["sources"]}  # noqa: E731
    assert states()["aws.state"] == "never_run"
    # A snapshot ingested while the server runs is in the next answer.
    assert _ingest(db, NOW, SNAPSHOT_AT, *AWS) == 0
    assert states()["aws.state"] == "current"
    db.rename(tmp_path / "away.db")
    status, doc = s.doc("/api/v1/findings")
    assert status == 503 and doc["error"]["message"].startswith("the model could not be read: it does not exist")
    assert not db.exists()
    # Control: the file back in its place is read again.
    (tmp_path / "away.db").rename(db)
    assert s.doc("/api/v1/findings")[0] == 200
    # A request that fails as it is read is no answer, and says nothing of the failure's text.
    def fails(*args):
        raise RuntimeError("x\n<script>")

    monkeypatch.setattr(machine, "findings_document", fails)
    status, doc = s.doc("/api/v1/findings")
    assert status == 500 and doc["error"] == {"status": 500, "message": "no answer: RuntimeError"}
    monkeypatch.undo()
    assert s.doc("/api/v1/findings")[0] == 200


# --- the command ----------------------------------------------------------------------------------

def test_it_listens_on_127_0_0_1_only_and_takes_no_option_for_another_address(tmp_path, capsys, serving):
    s = serving(_small(tmp_path))
    assert s.server.socket.getsockname()[0] == "127.0.0.1" and s.server.socket.family == socket.AF_INET
    for option in (["--host", "0.0.0.0"], ["--bind", "0.0.0.0"], ["--address", "::"], ["--listen", "0.0.0.0"]):
        with pytest.raises(SystemExit) as stop:
            cli(["serve", "--db", "x.db", *option])
        assert stop.value.code == 2, option
    for port in ("80", "1023", "65536", "-1", "x", ""):
        with pytest.raises(SystemExit) as stop:
            cli(["serve", "--db", "x.db", "--port", port])
        assert stop.value.code == 2, port
    capsys.readouterr()
    # Control: the parser's options are these and no other.
    ap = api.add_parser(argparse.ArgumentParser().add_subparsers())
    assert sorted(o for a in ap._actions for o in a.option_strings) == ["--db", "--help", "--now", "--port", "-h"]
    assert api._port("0") == 0 and api._port("1024") == 1024 and api._port("65535") == 65535
    # No second listener can take the port, not even one that asks to share it.
    other = socket.socket()
    try:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        with pytest.raises(OSError):
            other.bind(("127.0.0.1", s.port))
    finally:
        other.close()


def _start(db, env, *more):
    proc = subprocess.Popen([sys.executable, "-m", "codeguardian", "serve", "--db", str(db), "--now", NOW,
                             "--port", "0", *more], cwd=ROOT, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    line = proc.stderr.readline()
    assert line.startswith("codeguardian serve: listening on http://127.0.0.1:"), line
    return proc, int(line.split("http://127.0.0.1:", 1)[1].split("/", 1)[0]), line


def test_serve_runs_as_a_command_answers_and_stops_with_status_0(tmp_path):
    db = _small(tmp_path)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT / "src"), "HOME": str(tmp_path),
           api.TOKEN_VARIABLE: TOKEN}
    for sig in (signal.SIGTERM, signal.SIGINT):
        proc, port, first = _start(db, env)
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            c.request("GET", "/api/v1/sources?status=" + TOKEN, headers={"Authorization": f"Bearer {TOKEN}"})
            assert c.getresponse().status == 400
            c.close()
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            c.request("GET", "/api/v1/findings", headers={"Authorization": f"Bearer {TOKEN}"})
            r = c.getresponse()
            assert r.status == 200 and json.loads(r.read())["generated_at"].startswith(NOW[:-1])
            c.close()
        finally:
            proc.send_signal(sig)
            out, err = proc.communicate(timeout=30)
        assert proc.returncode == 0 and out == "", (sig, err)
        assert err.split("\n") == ["codeguardian serve: GET /api/v1/sources 400",
                                   "codeguardian serve: GET /api/v1/findings 200", "codeguardian serve: stopped", ""]
        # The token is never printed: not in the first line, not from a query that held it.
        assert TOKEN not in first + err and api.TOKEN_VARIABLE in first


# --- the guide ------------------------------------------------------------------------------------

def test_the_guide_gives_the_apis_paths_parameters_and_controls(capsys):
    text = GUIDE.read_text(encoding="utf-8")
    part = text[text.index("## HTTP API\n"):]
    part = part[:part.index("\n## ", 5)]
    listed = {}
    for line in part.split("\n"):
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if line.startswith("| `/api/v1/"):
            listed[cells[0].strip("`")[len(api.PREFIX):]] = {
                key: tuple(re.findall(r"`([a-z]+)`", values)) for key, values in re.findall(r"`([a-z]+)` \(([^)]*)\)",
                                                                                            cells[1])}
    assert listed == api.ENDPOINTS
    words = " ".join(part.split())
    assert f"`{api.TOKEN_VARIABLE}`" in words and f"{api.TOKEN_MIN} characters" in words
    assert f"`{api.ADDRESS}`" in words and f"default `{api.DEFAULT_PORT}`" in words
    assert f"{api.TIMEOUT} seconds" in words
    # The review of slice 9b: the word the log writes in place of the token.
    assert f"`{api.TOKEN_IN_LOG}` in its place" in words
    # Control: a table that drops a value is a difference.
    assert {**listed, "findings": {"status": ("open",), "history": ("true", "false")}} != api.ENDPOINTS


# --- the review (2026-12-14) ----------------------------------------------------------------------

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _answers(port, n=3):
    out = []
    for _ in range(n):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            c.request("GET", "/api/v1/sources", headers={"Authorization": f"Bearer {TOKEN}"})
            r = c.getresponse()
            out.append((r.status, b'"sources_current"' in r.read()))
        except (OSError, http.client.HTTPException) as exc:
            out.append(type(exc).__name__)
        finally:
            c.close()
    return out


def test_a_log_that_cannot_be_written_stops_no_answer_and_the_server_still_stops_with_status_0(tmp_path):
    db = _small(tmp_path)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT / "src"), "HOME": str(tmp_path),
           api.TOKEN_VARIABLE: TOKEN}
    # The reader of the log goes away after the first lines, as `serve 2>&1 | head -2` does.
    r, w = os.pipe()
    proc = subprocess.Popen([sys.executable, "-m", "codeguardian", "serve", "--db", str(db), "--now", NOW, "--port",
                             "0"], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=w)
    os.close(w)
    try:
        with os.fdopen(r, "rb") as log:
            first = log.readline()
            port = int(first.split(b"http://127.0.0.1:", 1)[1].split(b"/", 1)[0])
            # Control: while the log is read, each answer has its line.
            assert _answers(port, 1) == [(200, True)]
            assert log.readline() == b"codeguardian serve: GET /api/v1/sources 200\n"
        assert _answers(port) == [(200, True)] * 3
    finally:
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 0 and out == b""
    # A server started with no stderr at all answers too, and writes nothing on stdout.
    port = _free_port()
    proc = subprocess.Popen(["sh", "-c", 'exec "$0" -m codeguardian serve --db "$1" --now "$2" --port "$3" 2>&-',
                             sys.executable, str(db), NOW, str(port)], cwd=ROOT, env=env, stdout=subprocess.PIPE)
    try:
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        assert _answers(port) == [(200, True)] * 3
    finally:
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 0 and out == b""


def test_the_log_never_holds_the_token_not_even_from_a_path_that_holds_it(tmp_path, capsys, serving):
    s = serving(_small(tmp_path))
    capsys.readouterr()
    other = "x" * len(TOKEN)
    for path in (f"/api/v1/findings/{TOKEN}", f"/api/v1/{TOKEN}{TOKEN}", f"/api/v1/findings;access_token={TOKEN}",
                 f"/api/v1/findings/{other}"):
        assert s.get(path)[0] == 404, path
    assert s.raw(f"GET /{TOKEN} HTTP/1.0\r\nHost: evil.example\r\n\r\n".encode()).startswith(b"HTTP/1.0 403 ")
    time.sleep(0.2)
    lines = capsys.readouterr().err.split("\n")
    assert TOKEN not in "\n".join(lines)
    assert "codeguardian serve: GET /api/v1/findings/[token] 404" in lines
    assert "codeguardian serve: GET /api/v1/[token][token] 404" in lines
    assert "codeguardian serve: GET /api/v1/findings;access_token=[token] 404" in lines
    assert "codeguardian serve: GET /[token] 403" in lines
    # Control: a path that holds another text of the token's length is written as it came.
    assert f"codeguardian serve: GET /api/v1/findings/{other} 404" in lines


def test_a_model_that_fails_to_open_in_another_way_still_gets_a_json_answer(tmp_path, serving, monkeypatch):
    s = serving(_small(tmp_path))
    real = api.open_model
    for exc in (FileNotFoundError(2, "No such file or directory: /secret\n<script>"),
                sqlite3.OperationalError("unable to open database file <script>"), MemoryError()):
        def fails(path, exc=exc):
            raise exc

        monkeypatch.setattr(api, "open_model", fails)
        status, headers, body = s.get("/api/v1/findings")
        assert status == 503, exc
        assert json.loads(body)["error"] == {"status": 503, "message": "the model could not be read: it cannot be"
                                             f" opened as a model ({type(exc).__name__})"}
        for key, value in SAFE.items():
            assert headers[key] == value
    # Control: the model itself is read.
    monkeypatch.setattr(api, "open_model", real)
    assert s.get("/api/v1/findings")[0] == 200


def test_each_answer_is_read_from_one_state_of_the_model(tmp_path, serving, monkeypatch):
    db = _small(tmp_path)
    s = serving(db)
    real = api.check
    wrote = []

    def check_then_ingest(store):
        real(store)
        if not wrote:  # once: a snapshot is applied after the read began and before the document
            wrote.append(_ingest(db, NOW, SNAPSHOT_AT, *AWS))

    monkeypatch.setattr(api, "check", check_then_ingest)
    states = lambda: {x["name"]: x["state"] for x in s.doc("/api/v1/sources")[1]["sources"]}  # noqa: E731
    assert states()["aws.state"] == "never_run" and wrote == [0]
    # Control: the snapshot is in the model, and the next answer reads it.
    assert states()["aws.state"] == "current"


def test_a_model_brought_to_another_version_after_it_was_opened_is_not_read(tmp_path, serving, monkeypatch):
    db = _small(tmp_path)
    s = serving(db)
    real = api.open_model
    versions = []

    def open_then_change(path):
        store = real(path)
        other = sqlite3.connect(db)  # a newer tool brings the model to its version
        try:
            versions.append(other.execute("PRAGMA user_version").fetchone()[0])
            other.execute(f"PRAGMA user_version={versions[0] + 1}")
        finally:
            other.close()
        return store

    monkeypatch.setattr(api, "open_model", open_then_change)
    status, doc = s.doc("/api/v1/findings")
    assert status == 503 and doc["error"]["message"].startswith("the model could not be read: it was written by a"
                                                                " newer version of the tool")
    # Control: the version put back, the model is read.
    monkeypatch.setattr(api, "open_model", real)
    other = sqlite3.connect(db)
    try:
        other.execute(f"PRAGMA user_version={versions[0]}")
    finally:
        other.close()
    assert s.doc("/api/v1/findings")[0] == 200


def test_the_token_is_compared_in_a_time_that_does_not_say_how_much_of_it_was_right(tmp_path, serving, monkeypatch):
    s = serving(_small(tmp_path))
    real, seen = api.hmac.compare_digest, []

    def compare(a, b):
        seen.append((a, b))
        return real(a, b)

    monkeypatch.setattr(api.hmac, "compare_digest", compare)
    wrong = "x" * len(TOKEN)
    assert s.get("/api/v1/sources", token=wrong)[0] == 401 and s.get("/api/v1/sources")[0] == 200
    assert seen == [(wrong.encode(), TOKEN.encode()), (TOKEN.encode(), TOKEN.encode())]


def test_the_server_stops_at_once_while_a_client_holds_a_connection(tmp_path, serving):
    s = serving(_small(tmp_path), idle=30)
    with socket.create_connection(("127.0.0.1", s.port), timeout=10) as held:
        held.sendall(b"GET /api/v1/sources HTTP/1.0\r\n")  # and nothing more, for the idle time
        assert s.get("/api/v1/sources")[0] == 200
        started = time.monotonic()
        s.close()
        # The thread that waits on the held connection does not hold the stop.
        assert time.monotonic() - started < 5
        # Control: the server is stopped.
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", s.port), timeout=2).close()
    # The held connection's thread ends now, and its line is written within this test.
    time.sleep(0.5)


def test_an_error_in_a_connection_is_one_escaped_line_never_a_traceback(tmp_path, capsys, serving, monkeypatch):
    s = serving(_small(tmp_path))

    def fails(*args):
        raise RuntimeError("x\n\x1b[2J<script> Traceback")

    monkeypatch.setattr(api.App, "respond", fails)
    capsys.readouterr()
    assert s.raw(f"GET /api/v1/sources HTTP/1.0\r\nHost: {s.host}\r\n\r\n".encode()) == b""
    time.sleep(0.2)
    err = capsys.readouterr().err
    assert err == "codeguardian serve: a connection ended early (RuntimeError)\n"
    # Control: the server goes on answering.
    monkeypatch.undo()
    assert s.get("/api/v1/sources")[0] == 200
