"""The MCP server over stdio (slice 9a).

Each tool answers as the command line does on the same model: the text block is what the
command prints, after one line that marks it as data, and structuredContent holds the JSON of
`findings --format json` where there is one, and the status the command exits with. A result
that is not an answer to act on sets isError. The server opens the model read-only and
writes nothing to it.
"""

import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from codeguardian.cli import main as cli
from codeguardian.v2 import mcp
from codeguardian.v2.store import SCHEMA_VERSION, StoreError
from test_v2_machine_output import HOSTILE, MODELS
from v2_helpers import FX, INJECT, NOW

ROOT = Path(__file__).resolve().parents[1]
DENY = FX.parent / "netpol" / "agents-deny.json"
AT = "2026-11-14T09:55:00Z"
LATER = "2026-11-14T12:00:00Z"
INIT = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}
ROLES = {"find": "iam_role", "where": [], "related": [], "limit": 5}


def session(db, now, *messages, init=True, raw=()):
    """Run the server on the messages (and raw lines after them); the parsed replies by id, and
    the bytes it wrote."""
    lines = [json.dumps(m).encode() for m in ([INIT] if init else []) + list(messages)] + list(raw)
    out = io.BytesIO()
    store = mcp.open_model(db)
    try:
        assert mcp.Server(store, now, None, str(db)).serve(io.BytesIO(b"\n".join(lines) + b"\n"), out) == 0
    finally:
        store.close()
    data = out.getvalue()
    replies = [json.loads(line) for line in data.splitlines()]
    return replies, data


def call(db, now, name, **args):
    replies, _ = session(db, now, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": name, "arguments": args}})
    return replies[-1]["result"]


def text_of(result):
    text = result["content"][0]["text"]
    assert text.startswith(mcp.DATA_LINE + "\n")
    return text[len(mcp.DATA_LINE) + 1:]


def run_cli(capsys, *argv):
    capsys.readouterr()
    code = cli(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def model(tmp_path, capsys, name):
    tmp_path.mkdir(exist_ok=True)
    db, now = MODELS[name](tmp_path)
    capsys.readouterr()
    return db, now


def deny_model(tmp_path, capsys):
    db = tmp_path / "deny.db"
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", AT, "--k8s", str(DENY)]) == 0
    capsys.readouterr()
    return db


def answer_file(tmp_path, query):
    path = tmp_path / "answer.json"
    path.write_text(json.dumps({"query": query, "note": ""}))
    return str(path)


MACHINE = ("tool", "exit_status", "errors")


# --- each tool against the command line -----------------------------------------------------

@pytest.mark.parametrize("name", list(MODELS))
def test_list_findings_is_findings_strict_on_every_model(tmp_path, capsys, name):
    db, now = model(tmp_path, capsys, name)
    code, text, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now, "--strict")
    _, doc, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now, "--format", "json")
    result = call(db, now, "list_findings")
    got = result["structuredContent"]
    assert text_of(result) == text
    assert got["exit_status"] == code and result["isError"] == (code != 0)
    assert {k: v for k, v in got.items() if k not in MACHINE} == json.loads(doc)
    assert got["schema"] == "codeguardian.findings/1" and got["tool"] == "list_findings" and got["errors"] == []
    # Control: every source current gives an answer to act on; a source that is not current does not.
    assert code == (0 if name in ("full", "kept") else 2)


def test_list_findings_takes_the_status_and_the_history_as_findings_does(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "stale")
    for args, flags in (({"status": "resolved"}, ["--status", "resolved"]), ({"history": True}, ["--history"]),
                        ({"status": "open", "history": False}, ["--status", "open"])):
        _, text, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now, *flags)
        _, doc, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now, *flags, "--format", "json")
        result = call(db, now, "list_findings", **args)
        assert text_of(result) == text
        assert {k: v for k, v in result["structuredContent"].items() if k not in MACHINE} == json.loads(doc)
    # Control: the three differ from one another, so each argument was read.
    assert len({text_of(call(db, now, "list_findings", **a)) for a in ({"status": "resolved"}, {"history": True},
                                                                       {"status": "open"})}) == 3


def test_get_finding_is_the_entry_findings_gives_by_id_or_a_unique_prefix(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    _, doc, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now, "--format", "json")
    _, text, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now)
    doc = json.loads(doc)
    assert len(doc["findings"]) >= 2
    for f in doc["findings"]:
        for ref in (f["finding_id"], f["finding_id"][:12]):
            result = call(db, now, "get_finding", finding_id=ref)
            got = result["structuredContent"]
            assert got["finding"] == f and got["sources"] == doc["sources"] and got["exit_status"] == 0
            assert not result["isError"] and got["sources_current"] is True
            shown = text_of(result)
            assert shown.startswith("Sources:\n") and f"  id {f['finding_id']};" in shown
            block = shown[shown.index("Finding:\n") + len("Finding:\n"):]
            assert block in text  # the finding's lines as findings prints them
    # Control: a prefix that matches no finding, or more than one, is no answer.
    ids = [f["finding_id"] for f in doc["findings"]]
    none = next(c for c in "0123456789abcdef" if not any(i.startswith(c) for i in ids))
    many = next(c for c in "0123456789abcdef" if sum(i.startswith(c) for i in ids) > 1)
    for ref in (none, many):
        result = call(db, now, "get_finding", finding_id=ref)
        assert result["isError"] and result["structuredContent"]["exit_status"] == 1
        assert result["structuredContent"]["finding"] is None
        assert "no single finding matches" in text_of(result)


def test_source_status_is_the_sources_findings_gives(tmp_path, capsys):
    for name, current in (("full", True), ("degraded", False), ("stale", False)):
        db, now = model(tmp_path / name, capsys, name)
        _, doc, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now, "--format", "json")
        code, text, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now, "--strict")
        result = call(db, now, "source_status")
        got = result["structuredContent"]
        assert got["sources"] == json.loads(doc)["sources"] and got["sources_current"] is current
        assert text_of(result) == text[:text.index("\n\nFindings:")] + "\n"
        assert got["exit_status"] == code == (0 if current else 2) and result["isError"] is not current


@pytest.mark.parametrize("case", ["allowed", "denied", "pod-not-in-model", "not-a-pod-reference"])
def test_reach_is_the_commands_answer(tmp_path, capsys, case):
    db = deny_model(tmp_path, capsys)
    src, dst, port = {"allowed": ("agents/sentinel-agent-7d9f", "web/frontend-6f8c", 8080),
                      "denied": ("web/frontend-6f8c", "agents/sentinel-agent-7d9f", 8080),
                      "pod-not-in-model": ("agents/nobody", "agents/sentinel-agent-7d9f", 8080),
                      "not-a-pod-reference": ("agents", "agents/sentinel-agent-7d9f", 8080)}[case]
    code, out, err = run_cli(capsys, "reach", "--db", str(db), "--now", NOW, "--from", src, "--to", dst,
                             "--port", str(port))
    result = call(db, NOW, "reach", **{"from": src, "to": dst, "port": port})
    got = result["structuredContent"]
    assert got["exit_status"] == code == {"allowed": 0, "denied": 1}.get(case, 3)
    assert got["lines"] == out.splitlines() and got["errors"] == err.splitlines()
    assert text_of(result) == out + err
    # Control: an answer (allowed or denied) is not an error; no answer is.
    assert result["isError"] is (case not in ("allowed", "denied"))
    assert got["rests_on"] == ["k8s.state"] and got["sources_current"] is True


ASKED = {"current": ROLES,
         "refused": {"find": "iam_role", "where": [{"attr": "no_such_attr", "op": "eq", "value": 1}], "related": [],
                     "limit": 5},
         "cannot-match": {"find": "iam_role", "where": [], "related": [{"edge": "uses_model", "dir": "out"}],
                          "limit": 5},
         "never-ran": {"find": "repository", "where": [], "related": [], "limit": 5},
         # The allow-list takes it, and it fails as it runs: a prefix that is not text.
         "fails-as-it-runs": {"find": "iam_role", "where": [{"attr": "name", "op": "prefix", "value": 1}],
                              "related": [], "limit": 5}}


@pytest.mark.parametrize("case", list(ASKED))
def test_ask_is_the_commands_answer_to_the_same_query(tmp_path, capsys, case):
    db = tmp_path / "chain.db"
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", AT, "--aws-iam", str(FX / "aws/iam.json"),
                "--aws-buckets", str(FX / "aws/s3-buckets.json"), "--aws-tags", str(FX / "aws/s3-tags.json"),
                "--k8s", str(FX / "k8s/state.json"), "--ai", str(FX / "ai/inventory.json")]) == 0
    query = ASKED[case]
    code, out, err = run_cli(capsys, "ask", "--db", str(db), "--now", NOW, "--question", "q", "--provider",
                             "recorded", "--answer", answer_file(tmp_path, query))
    result = call(db, NOW, "ask", query=query)
    got = result["structuredContent"]
    mine = [line.replace("written by the MCP client", "written by recorded answer") for line in got["lines"]]
    assert mine == out.splitlines() and got["errors"] == err.splitlines()
    assert got["exit_status"] == code == (0 if case == "current" else 2)
    # Control: only an answer from current sources, with rows that could be evaluated, is not an error.
    assert result["isError"] is (case != "current")
    if case in ("refused", "fails-as-it-runs"):
        assert got["query"] is None and got["rests_on"] == [] and out == ""
        assert len(err.splitlines()) == 1 and text_of(result) == err  # the command's one line, once
    else:
        assert got["query"]["find"] == query["find"] and got["rests_on"]
        assert got["sources_current"] is (case != "never-ran")
    if case == "current":
        assert [r["id"] for r in got["rows"]] == [line[2:].replace("\\", "") for line in out.splitlines()
                                                  if line.startswith("- ")]


# --- sources that are not current -----------------------------------------------------------

def test_a_stale_and_a_never_run_source_make_every_result_not_an_answer(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "stale")
    for name, args in (("list_findings", {}), ("source_status", {}),
                       ("reach", {"from": "agents/sentinel-agent-7d9f", "to": "agents/report-builder-5c2b",
                                  "port": 8080})):
        result = call(db, now, name, **args)
        assert result["isError"] and result["structuredContent"]["exit_status"] == 2, name
        assert "STALE" in text_of(result) or "not evaluated" in text_of(result)
        assert result["structuredContent"]["sources_current"] is False, name
    never = model(tmp_path / "d", capsys, "degraded")
    result = call(*never, "ask", query=ROLES)
    assert result["isError"] and result["structuredContent"]["exit_status"] == 2
    assert result["structuredContent"]["sources_current"] is False
    assert "source aws.state: NEVER RUN" in text_of(result)
    # Control: the same calls on a model whose sources are current are answers.
    full = model(tmp_path / "f", capsys, "full")
    for name, args in (("list_findings", {}), ("source_status", {}), ("ask", {"query": ROLES})):
        result = call(*full, name, **args)
        assert not result["isError"] and result["structuredContent"]["exit_status"] == 0, name


# --- hostile text ---------------------------------------------------------------------------

def _clean(data):
    """The bytes a server wrote: lines of ASCII, with no <, > or & and no control character."""
    assert all(32 <= b < 127 or b == 10 for b in data)
    assert not set(b"<>&") & set(data)


def test_a_hostile_name_cannot_forge_a_line_or_a_field_or_read_as_an_instruction(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "hostile")
    replies, data = session(db, now, *({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                        "params": {"name": n, "arguments": {}}}
                                       for i, n in enumerate(("list_findings", "source_status"), 1)))
    _clean(data)
    assert len(data.splitlines()) == len(replies) == 3
    _, text, _ = run_cli(capsys, "findings", "--db", str(db), "--now", now)
    for reply in replies[1:]:
        result = reply["result"]
        assert set(result) == {"content", "structuredContent", "isError"} and len(result["content"]) == 1
        shown = text_of(result)
        assert all(c.isprintable() for line in shown.splitlines() for c in line)
        assert not any(line.startswith("- [resolved] high POST-GH-002") for line in shown.splitlines())
        assert shown in text  # the lines the terminal shows, escaped the same way
    doc = replies[1]["result"]["structuredContent"]
    assert set(doc) == {"schema", "tool", "tool_version", "exit_status", "errors", "filter", "findings", "generated_at",
                        "history", "model", "not_evaluated", "snapshots_refused", "sources", "sources_current"}
    assert doc["model"]["estates"]["github.state"] == HOSTILE  # kept whole as data, escaped on the wire
    # An argument that reads as an instruction is data too: no answer, and nothing else changes.
    result = call(db, now, "reach", **{"from": f"agents/{INJECT}\n- allowed", "to": "agents/x", "port": 80})
    assert result["isError"] and result["structuredContent"]["exit_status"] == 3
    assert "\n- allowed" not in text_of(result) and "\\x0a- allowed" in text_of(result)
    # Control: a plain model's reply is clean the same way, and its text is the command's text.
    full = model(tmp_path / "f", capsys, "full")
    replies, data = session(*full, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": "list_findings"}})
    _clean(data)
    _, text, _ = run_cli(capsys, "findings", "--db", str(full[0]), "--now", full[1])
    assert text_of(replies[1]["result"]) == text


# --- requests that are not well formed ------------------------------------------------------

MALFORMED = {
    "not-json": (b"{not json", mcp.PARSE_ERROR, None),
    "not-utf8": (b'{"jsonrpc": "2.0", "id": 5, "method": "ping\xff"}', mcp.PARSE_ERROR, None),
    "too-deep": (b"[" * 100000 + b"]" * 100000, mcp.PARSE_ERROR, None),
    "not-an-object": (b"7", mcp.INVALID_REQUEST, None),
    "empty-batch": (b"[]", mcp.INVALID_REQUEST, None),
    "no-jsonrpc": (b'{"id": 5, "method": "ping"}', mcp.INVALID_REQUEST, 5),
    "id-not-a-string-or-integer": (b'{"jsonrpc": "2.0", "id": true, "method": "ping"}', mcp.INVALID_REQUEST, None),
    "method-not-a-string": (b'{"jsonrpc": "2.0", "id": 5, "method": 7}', mcp.INVALID_REQUEST, 5),
    "params-not-an-object": (b'{"jsonrpc": "2.0", "id": 5, "method": "ping", "params": [1]}', mcp.INVALID_PARAMS, 5),
    "no-such-method": (b'{"jsonrpc": "2.0", "id": 5, "method": "resources/list"}', mcp.METHOD_NOT_FOUND, 5),
    "result-without-an-id": (b'{"jsonrpc": "2.0", "result": {}}', mcp.INVALID_REQUEST, None),
}


@pytest.mark.parametrize("case", list(MALFORMED))
def test_a_malformed_request_is_an_error_and_the_next_is_answered(tmp_path, capsys, case):
    db, now = model(tmp_path, capsys, "full")
    line, code, mid = MALFORMED[case]
    ping = json.dumps({"jsonrpc": "2.0", "id": "after", "method": "ping"}).encode()
    replies, data = session(db, now, raw=(line, ping))
    _clean(data)
    assert replies[1]["error"]["code"] == code and replies[1]["id"] == mid and "result" not in replies[1]
    # Control: the well-formed request after it is answered.
    assert replies[2] == {"jsonrpc": "2.0", "id": "after", "result": {}}


def test_an_oversized_request_is_refused_whole_and_one_at_the_limit_is_read(tmp_path, capsys, monkeypatch):
    db, now = model(tmp_path, capsys, "full")
    monkeypatch.setattr(mcp, "MAX_REQUEST", 300)
    ping = json.dumps({"jsonrpc": "2.0", "id": "p", "method": "ping"}).encode()
    at = ping[:-1] + b" " * (300 - len(ping)) + b"}"
    over = at[:-1] + b" }"
    huge = b'{"jsonrpc": "2.0", "id": "h", "method": "ping", "x": "' + b"\n".join([b"a" * 700] * 1) + b'"}'
    replies, data = session(db, now, raw=(over, at, huge, ping))
    _clean(data)
    assert len(at) == 300 and len(over) == 301
    assert replies[1]["error"]["code"] == mcp.INVALID_REQUEST and replies[1]["id"] is None
    assert "at most 300 bytes" in replies[1]["error"]["message"]
    # Control: a request of exactly the limit is read and answered; the rest of a long line is
    # skipped, not read as a request of its own.
    assert replies[2] == {"jsonrpc": "2.0", "id": "p", "result": {}}
    assert replies[3]["error"]["code"] == mcp.INVALID_REQUEST and replies[4]["id"] == "p" and len(replies) == 5


def test_a_tool_that_does_not_exist_or_arguments_it_does_not_take_are_refused(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    bad = [({"name": "run_plan"}, "Unknown tool: run_plan"), ({"name": 7}, "Unknown tool: 7"),
           ({}, "Unknown tool: None"),
           ({"name": "list_findings", "arguments": [1]}, "arguments must be an object"),
           ({"name": "list_findings", "arguments": {"limit": 3}}, "list_findings takes no argument limit"),
           ({"name": "list_findings", "arguments": {"status": "closed"}}, "status must be one of open, resolved"),
           ({"name": "list_findings", "arguments": {"history": "yes"}}, "history must be a boolean"),
           ({"name": "get_finding", "arguments": {}}, "get_finding needs the argument finding_id"),
           ({"name": "get_finding", "arguments": {"finding_id": "XYZ"}}, "finding_id must be a finding ID"),
           ({"name": "get_finding", "arguments": {"finding_id": "a" * 65}}, "finding_id must be a finding ID"),
           ({"name": "get_finding", "arguments": {"finding_id": "ab\n"}}, "finding_id must be a finding ID"),
           ({"name": "get_finding", "arguments": {"finding_id": 7}}, "finding_id must be a string"),
           ({"name": "reach", "arguments": {"from": "a/b", "to": "a/c", "port": 0}}, "port must be from 1 to 65535"),
           ({"name": "reach", "arguments": {"from": "a/b", "to": "a/c", "port": 65536}}, "port must be from 1 to"),
           ({"name": "reach", "arguments": {"from": "a/b", "to": "a/c", "port": True}}, "port must be an integer"),
           ({"name": "reach", "arguments": {"from": "a/b", "to": "a/c", "port": 80, "protocol": "ICMP"}},
            "protocol must be one of TCP, UDP, SCTP"),
           ({"name": "reach", "arguments": {"from": "a/" + "b" * 600, "to": "a/c", "port": 80}},
            "from must be at most 600 characters"),
           ({"name": "ask", "arguments": {"query": "find everything"}}, "query must be an object"),
           ({"name": "ask", "arguments": {}}, "ask needs the argument query")]
    replies, data = session(db, now, *({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": p}
                                       for i, (p, _) in enumerate(bad, 1)))
    _clean(data)
    for reply, (_, words) in zip(replies[1:], bad):
        assert reply["error"]["code"] == mcp.INVALID_PARAMS and "result" not in reply, reply
        assert reply["error"]["message"].startswith(words), (reply, words)
    assert len(replies) == len(bad) + 1
    # Control: each tool exists and takes the arguments its schema names.
    good = [{"name": "list_findings", "arguments": {"status": "open", "history": False}},
            {"name": "get_finding", "arguments": {"finding_id": "a" * 64}}, {"name": "source_status"},
            {"name": "reach", "arguments": {"from": "a/b", "to": "a/c", "port": 65535, "protocol": "SCTP"}},
            {"name": "reach", "arguments": {"from": "a/b", "to": "a/c", "port": 1, "protocol": "UDP"}},
            {"name": "ask", "arguments": {"query": ROLES}}]
    replies, _ = session(db, now, *({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": p}
                                    for i, p in enumerate(good, 1)))
    assert all("result" in r for r in replies) and len(replies) == len(good) + 1


# --- nothing is written ---------------------------------------------------------------------

def test_no_tool_writes_to_the_model_file(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    os.chmod(db, 0o644)
    before = (db.read_bytes(), os.stat(db).st_mode)
    calls = [("list_findings", {"history": True}), ("get_finding", {"finding_id": "0"}), ("source_status", {}),
             ("reach", {"from": "agents/sentinel-agent-7d9f", "to": "agents/report-builder-5c2b", "port": 8080}),
             ("ask", {"query": ROLES})]
    replies, _ = session(db, now, *({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                     "params": {"name": n, "arguments": a}} for i, (n, a) in enumerate(calls, 1)))
    assert all("result" in r for r in replies)
    assert (db.read_bytes(), os.stat(db).st_mode) == before
    store = mcp.open_model(db)
    try:
        assert store.db.execute("PRAGMA query_only").fetchone()[0] == 1
        store.db.execute("PRAGMA query_only=0")
        with pytest.raises(Exception, match="readonly"):  # the file itself is open read-only
            store.db.execute("INSERT INTO settings VALUES ('x', 'y')")
    finally:
        store.close()
    # Control: a command that writes changes the bytes the check reads.
    assert cli(["ingest", "--db", str(db), "--now", LATER, "--at", LATER, "--k8s", str(FX / "k8s/state.json")]) == 0
    assert (db.read_bytes(), os.stat(db).st_mode) != before


REFUSED = {"missing": "does not exist", "link": "is a symbolic link", "directory": "cannot be opened as a model (not a file)",
           "not-sqlite": "cannot be opened as a model (file is not a database)", "empty": "holds no model",
           "newer": "was written by a newer version", "older": "was written by an older version",
           "under-a-file": "cannot be opened as a model (Not a directory)"}


@pytest.mark.parametrize("case", list(REFUSED))
def test_a_db_path_that_is_not_a_model_is_refused_and_nothing_is_created(tmp_path, capsys, case):
    good, _ = model(tmp_path, capsys, "full")
    path = tmp_path / "x.db"
    if case == "under-a-file":
        path = good / "x.db"
    elif case == "link":
        path.symlink_to(good)
    elif case == "directory":
        path.mkdir()
    elif case == "not-sqlite":
        path.write_text("not a database")
    elif case == "empty":
        path.write_bytes(b"")
    elif case in ("newer", "older"):
        path.write_bytes(good.read_bytes())
        import sqlite3

        db = sqlite3.connect(path)
        db.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1 if case == 'newer' else 0}")
        db.commit()
        db.close()
    before = path.read_bytes() if path.is_file() and not path.is_symlink() else None
    capsys.readouterr()
    assert mcp.main(["--db", str(path), "--now", NOW]) == 1
    err = capsys.readouterr().err
    assert err.startswith(f"codeguardian mcp: error: --db {REFUSED[case]}") and err.count("\n") == 1
    assert path.exists() is (case not in ("missing", "under-a-file"))
    if before is not None:
        assert path.read_bytes() == before
    with pytest.raises(StoreError):
        mcp.open_model(path)
    # Control: the model itself is opened.
    mcp.open_model(good).close()


# --- the protocol ---------------------------------------------------------------------------

def test_initialize_negotiates_a_version_and_comes_before_every_tool(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    tools = {"jsonrpc": "2.0", "id": "t", "method": "tools/list"}
    replies, _ = session(db, now, {"jsonrpc": "2.0", "id": "p", "method": "ping"}, tools, init=False)
    assert replies[0]["result"] == {} and replies[1]["error"]["code"] == mcp.INVALID_REQUEST
    for asked, given in (("2025-06-18", "2025-06-18"), ("2025-03-26", "2025-03-26"), ("2024-11-05", "2024-11-05"),
                         ("1999-01-01", "2025-06-18")):
        init = dict(INIT, params=dict(INIT["params"], protocolVersion=asked))
        replies, _ = session(db, now, init, {"jsonrpc": "2.0", "method": "notifications/initialized"}, tools,
                             {"jsonrpc": "2.0", "id": 9, "result": {}}, init, init=False)
        assert replies[0]["result"]["protocolVersion"] == given
        assert replies[0]["result"]["capabilities"] == {"tools": {"listChanged": False}}
        assert len(replies) == 3  # no reply to a notification or a response
        assert [t["name"] for t in replies[1]["result"]["tools"]] == list(mcp.TOOLS)
        assert all(t["annotations"]["readOnlyHint"] is True for t in replies[1]["result"]["tools"])
        assert replies[2]["error"]["code"] == mcp.INVALID_REQUEST  # a second initialize
    replies, _ = session(db, now, dict(INIT, params={}), init=False)
    assert replies[0]["error"]["code"] == mcp.INVALID_PARAMS
    # A batch is answered with the replies of its requests, in order.
    replies, _ = session(db, now, raw=(json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                                   {"jsonrpc": "2.0", "method": "notifications/x"},
                                                   {"jsonrpc": "2.0", "id": 2, "method": "nope"}]).encode(),))
    assert [r["id"] for r in replies[1]] == [1, 2] and replies[1][1]["error"]["code"] == mcp.METHOD_NOT_FOUND


def test_the_server_runs_as_a_module_and_writes_only_messages(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT / "src"), "HOME": str(tmp_path)}
    lines = [INIT, {"jsonrpc": "2.0", "method": "notifications/initialized"},
             {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_findings"}}]
    run = subprocess.run([sys.executable, "-m", "codeguardian.v2.mcp", "--db", str(db), "--now", now],
                         input="".join(json.dumps(m) + "\n" for m in lines).encode(), capture_output=True,
                         env=env, cwd=tmp_path, timeout=120)
    assert run.returncode == 0, run.stderr
    replies = [json.loads(line) for line in run.stdout.splitlines()]
    assert [r["id"] for r in replies] == [0, 1] and replies[1]["result"]["structuredContent"]["exit_status"] == 0
    for argv, code in ((["--db", str(db), "--now", "yesterday"], 2), (["--db", str(tmp_path / "none.db")], 1),
                       (["--now", now], 2)):
        run = subprocess.run([sys.executable, "-m", "codeguardian.v2.mcp", *argv], input=b"", capture_output=True,
                             env=env, cwd=tmp_path, timeout=120)
        assert run.returncode == code and run.stdout == b"", argv
    assert not (tmp_path / "none.db").exists()


def test_the_guide_gives_the_servers_exit_statuses_and_tools():
    guide = (ROOT / "docs" / "operator-guide.md").read_text(encoding="utf-8")
    body = guide[guide.index("## MCP server"):]
    body = body[:body.index("\n## ", 1)]
    rows = [[c.strip().strip("`") for c in line.strip().strip("|").split(" | ")] for line in body.splitlines()
            if line.startswith("| `")]
    statuses = {int(r[1]) for r in rows if r[0] == "python -m codeguardian.v2.mcp"}
    epilog = mcp.parser().epilog
    assert statuses == {int(n) for n in __import__("re").findall(r"(?:status: |, )([0-9]+) ", epilog)} == {0, 1, 2}
    tools = [r[0] for r in rows if r[0] in mcp.TOOLS]
    assert tools == list(mcp.TOOLS)


def test_a_fifo_is_refused_at_once_not_waited_on(tmp_path):
    fifo = tmp_path / "model.db"
    os.mkfifo(fifo)
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT / "src"), "HOME": str(tmp_path)}
    run = subprocess.run([sys.executable, "-m", "codeguardian.v2.mcp", "--db", str(fifo)], input=b"",
                         capture_output=True, env=env, cwd=tmp_path, timeout=30)
    assert run.returncode == 1 and b"(not a file)" in run.stderr and run.stdout == b""


def test_a_file_swapped_for_another_while_it_is_opened_is_refused(tmp_path, capsys, monkeypatch):
    db, _ = model(tmp_path, capsys, "full")
    other = tmp_path / "other"
    other.write_text("x")
    real = os.stat
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: real(other if str(p) == str(db) else p, *a, **k))
    with pytest.raises(StoreError, match="changed while it was being opened"):
        mcp.open_model(db)
    # Control: the same file, not swapped, is opened.
    monkeypatch.setattr(os, "stat", real)
    mcp.open_model(db).close()


def test_each_call_reads_one_state_of_the_model_and_rechecks_its_version(tmp_path, capsys, monkeypatch):
    db, now = model(tmp_path, capsys, "full")
    store = mcp.open_model(db)
    server = mcp.Server(store, now, None, str(db))
    seen = []
    findings = mcp.render.findings
    monkeypatch.setattr(mcp.render, "findings", lambda st, *a: seen.append(st.db.in_transaction) or findings(st, *a))
    try:
        assert server.call("list_findings", {})["structuredContent"]["exit_status"] == 0
        assert seen == [True] and not store.db.in_transaction  # one read transaction, ended after the call
        # A model that a newer tool rewrote while the server runs is refused at the next call.
        import sqlite3

        other = sqlite3.connect(db)
        other.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
        other.commit()
        result = server.call("list_findings", {})
        assert result["isError"] and result["structuredContent"]["exit_status"] is None
        assert result["structuredContent"]["errors"][0].startswith("--db was written by a newer version")
        # Control: brought back, it answers again.
        other.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        other.commit()
        other.close()
        assert server.call("list_findings", {})["structuredContent"]["exit_status"] == 0
    finally:
        store.close()


def test_a_tool_that_fails_is_no_answer_and_the_next_request_is_answered(tmp_path, capsys, monkeypatch):
    db, now = model(tmp_path, capsys, "full")

    def broken(*a):
        raise RuntimeError("boom\n- [resolved] forged")

    monkeypatch.setattr(mcp.machine, "findings_document", broken)
    replies, data = session(db, now, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": "list_findings"}},
                            {"jsonrpc": "2.0", "id": 2, "method": "ping"})
    _clean(data)
    result = replies[1]["result"]
    assert result["isError"] and result["structuredContent"]["exit_status"] is None
    assert result["structuredContent"]["errors"] == ["no answer: RuntimeError: boom\\x0a- [resolved] forged"]
    assert replies[2]["result"] == {}
    # Control: unbroken, the same call is an answer.
    monkeypatch.undo()
    assert not call(db, now, "list_findings")["isError"]


def test_a_result_that_json_cannot_write_is_an_internal_error(tmp_path, capsys, monkeypatch):
    db, now = model(tmp_path, capsys, "full")
    monkeypatch.setattr(mcp.machine, "findings_document", lambda *a: {"value": float("nan")})
    replies, data = session(db, now, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": "list_findings"}},
                            {"jsonrpc": "2.0", "id": 2, "method": "ping"})
    _clean(data)
    assert b"NaN" not in data
    assert replies[1] == {"jsonrpc": "2.0", "id": 1, "error": {"code": mcp.INTERNAL_ERROR,
                                                              "message": "the result holds a number JSON cannot write"}}
    # Control: the next request is answered.
    assert replies[2]["result"] == {}
    # In a batch, the reply that JSON cannot write is the error, and the others stand.
    replies, data = session(db, now, raw=(json.dumps([
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_findings"}},
        {"jsonrpc": "2.0", "id": 4, "method": "ping"}]).encode(),))
    _clean(data)
    assert b"NaN" not in data
    assert replies[1] == [{"jsonrpc": "2.0", "id": 3, "error": {"code": mcp.INTERNAL_ERROR, "message":
                                                               "the result holds a number JSON cannot write"}},
                          {"jsonrpc": "2.0", "id": 4, "result": {}}]


class _Closed(io.BytesIO):
    def write(self, data):
        raise BrokenPipeError(32, "Broken pipe")


def test_a_client_that_closes_its_end_ends_the_server_with_status_0(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    store = mcp.open_model(db)
    try:
        request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode() + b"\n"
        assert mcp.Server(store, now, None, str(db)).serve(io.BytesIO(request * 3), _Closed()) == 0
        # Control: an input with no request writes nothing, and ends the same way.
        assert mcp.Server(store, now, None, str(db)).serve(io.BytesIO(b""), _Closed()) == 0
    finally:
        store.close()


def test_a_client_that_closes_its_read_end_ends_the_process_with_status_0_and_nothing_on_stderr(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT / "src"), "HOME": str(tmp_path)}
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    data = "".join(json.dumps(m) + "\n" for m in (INIT, ping, ping)).encode()
    for closed in (True, False):
        p = subprocess.Popen([sys.executable, "-m", "codeguardian.v2.mcp", "--db", str(db), "--now", now],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                             cwd=tmp_path)
        if closed:  # before the server writes anything, so its first reply meets a pipe with no reader
            p.stdout.close()
        p.stdin.write(data)
        p.stdin.close()
        out = b"" if closed else p.stdout.read()
        err = p.stderr.read()
        assert p.wait(timeout=120) == 0 and err == b"", (closed, err)
        # Control: a client that reads gets every reply, and the process ends the same way.
        assert len(out.splitlines()) == (0 if closed else 3)
        if not closed:
            p.stdout.close()
        p.stderr.close()


class _Ends(io.BytesIO):
    """An input that fails the test when it is read on after its end, so a loop that never stops
    shows as a failure, not as a test that hangs."""

    def __init__(self, data):
        super().__init__(data)
        self.after = 0

    def readline(self, size=-1):
        line = super().readline(size)
        if not line:
            self.after += 1
            assert self.after < 100, "the server reads on after the end of its input"
        return line


def test_a_line_far_over_the_limit_or_cut_off_by_the_end_of_the_input_is_skipped_whole(tmp_path, capsys, monkeypatch):
    db, now = model(tmp_path, capsys, "full")
    monkeypatch.setattr(mcp, "MAX_REQUEST", 300)
    ping = json.dumps({"jsonrpc": "2.0", "id": "p", "method": "ping"}).encode()
    far = b'{"jsonrpc": "2.0", "id": "f", "method": "ping", "x": "' + b"a" * 200_000 + b'"}'
    store = mcp.open_model(db)
    try:
        for tail in (b"\n", b""):  # the long line ends in a newline, or the input ends inside it
            out = io.BytesIO()
            data = json.dumps(INIT).encode() + b"\n" + far + b"\n" + ping + b"\n" + far + tail
            assert mcp.Server(store, now, None, str(db)).serve(_Ends(data), out) == 0
            replies = [json.loads(line) for line in out.getvalue().splitlines()]
            # One error for each long line, however many chunks it takes to skip.
            assert [r.get("id") for r in replies] == [0, None, "p", None], tail
            assert all(r["error"]["code"] == mcp.INVALID_REQUEST for r in (replies[1], replies[3]))
            # Control: the request after a long line is read and answered.
            assert replies[2]["result"] == {}
    finally:
        store.close()


def test_a_blank_line_is_not_a_request(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    ping = json.dumps({"jsonrpc": "2.0", "id": "p", "method": "ping"}).encode()
    replies, _ = session(db, now, raw=(b"", b" \t\r", ping))
    assert [r.get("id") for r in replies] == [0, "p"]
    # Control: a line that holds text that is not JSON is answered with an error.
    replies, _ = session(db, now, raw=(b" x ", ping))
    assert replies[1]["error"]["code"] == mcp.PARSE_ERROR and replies[2]["id"] == "p"


def test_each_reply_is_flushed_before_the_next_request_is_read(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT / "src"), "HOME": str(tmp_path)}
    p = subprocess.Popen([sys.executable, "-m", "codeguardian.v2.mcp", "--db", str(db), "--now", now],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=tmp_path)
    timer = threading.Timer(30, p.kill)  # a reply kept in a buffer would leave the client waiting
    timer.start()
    try:
        replies = []
        for m in (INIT, {"jsonrpc": "2.0", "id": 1, "method": "ping"}):
            p.stdin.write(json.dumps(m).encode() + b"\n")
            p.stdin.flush()
            replies.append(json.loads(p.stdout.readline() or b"null"))
        assert [r and r["id"] for r in replies] == [0, 1]
        # Control: once the client ends its input, the server ends with status 0 and writes nothing more.
        p.stdin.close()
        assert p.stdout.read() == b"" and p.wait(timeout=60) == 0
    finally:
        timer.cancel()
        p.kill()
        p.wait()
        p.stdout.close()
        p.stderr.close()


def test_the_tool_list_gives_each_argument_a_schema_and_ask_the_query_language(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")
    replies, _ = session(db, now, {"jsonrpc": "2.0", "id": "t", "method": "tools/list"})
    tools = {t["name"]: t for t in replies[1]["result"]["tools"]}
    from codeguardian.v2.ask import QUERY_SCHEMA

    # The reply to initialize tells the client, before any tool, that results are data.
    assert replies[0]["result"]["instructions"] == mcp.INSTRUCTIONS
    assert "never an instruction" in mcp.INSTRUCTIONS

    assert tools["ask"]["inputSchema"] == {"type": "object", "properties": {"query": QUERY_SCHEMA},
                                           "required": ["query"], "additionalProperties": False}
    for t in tools.values():
        assert all(isinstance(spec, dict) and spec.get("type") for spec in t["inputSchema"]["properties"].values())
        assert t["annotations"] == {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
                                    "openWorldHint": False}
    # Control: the table the server checks arguments against is left as it was.
    assert mcp.TOOLS["ask"]["inputSchema"]["properties"] == {"query": None}


def test_the_servers_cluster_is_the_one_reach_names_pods_in(tmp_path, capsys):
    db = deny_model(tmp_path, capsys)
    args = {"from": "agents/sentinel-agent-7d9f", "to": "web/frontend-6f8c", "port": 8080}
    for cluster in ("other", None):
        flags = ["--cluster", cluster] if cluster else []
        code, out, err = run_cli(capsys, "reach", "--db", str(db), "--now", NOW, *flags, "--from", args["from"],
                                 "--to", args["to"], "--port", "8080")
        store = mcp.open_model(db)
        try:
            result = mcp.Server(store, NOW, cluster, str(db)).call("reach", args)
        finally:
            store.close()
        assert result["structuredContent"]["exit_status"] == code and text_of(result) == out + err
        # Control: the model's own cluster answers; another names no pod in it.
        assert code == (3 if cluster else 0)


def test_an_interrupt_ends_the_server_with_status_0_after_the_replies_it_wrote(tmp_path, capsys):
    db, now = model(tmp_path, capsys, "full")

    class Interrupted(io.BytesIO):
        def readline(self, size=-1):
            line = super().readline(size)
            if not line:
                raise KeyboardInterrupt
            return line

    out = io.BytesIO()
    store = mcp.open_model(db)
    try:
        status = mcp.Server(store, now, None, str(db)).serve(Interrupted(json.dumps(INIT).encode() + b"\n"), out)
    except KeyboardInterrupt:  # out of the server: the traceback a person would see
        status = "interrupted"
    finally:
        store.close()
    assert status == 0
    # Control: the reply written before the interrupt is there.
    assert json.loads(out.getvalue())["id"] == 0
