"""A read-only HTTP API on this machine (slice 9b): `codeguardian serve --db FILE`.

It listens on 127.0.0.1 and on no other address, and gives the JSON of `findings --format
json` (slice 8h) at three versioned paths:

- /api/v1/findings: the document `findings --format json` prints, byte for byte, with the
  query parameters status (open, resolved) and history (true, false);
- /api/v1/paths: the same document with the path findings only;
- /api/v1/sources: each source's entry of that document.

It has the three controls a local console needs. The Host header must name this server
(127.0.0.1:PORT or localhost:PORT), so a page whose name a DNS server points at 127.0.0.1 is
refused. Every request needs the token that CODEGUARDIAN_API_TOKEN gives the server, in an
Authorization header; never in the URL. And no response is a page: each is a JSON document
with nosniff and a Content-Security-Policy that lets nothing load or run, and <, > and & are
JSON escapes, so a name from the estate cannot become markup or script in a browser.

Each request opens the model read-only (SQLite's mode=ro and query_only, as the MCP server
does) and reads one state of it in one transaction, so the server can run while `ingest`
writes, and a model swapped for another is read again. Only GET is served; nothing changes
the model, and no response action is reachable.
"""

import argparse
import hmac
import http.server
import os
import re
import signal
import socketserver
import sys
from urllib.parse import parse_qsl

from . import machine, render
from .mcp import check, let_go, open_model
from .render import term
from .schema import API_SCHEMA, TOOL_VERSION, FixedClock, SystemClock
from .store import StoreError

# The one address the server listens on. There is no option for another: the user has not
# allowed one, and a listener on another address would take requests from other machines.
ADDRESS = "127.0.0.1"
DEFAULT_PORT = 8765
PORT_MIN, PORT_MAX = 1024, 65535
TOKEN_VARIABLE = "CODEGUARDIAN_API_TOKEN"
TOKEN_MIN, TOKEN_MAX = 32, 512
# RFC 6750's b64token: what may follow "Bearer " in an Authorization header.
TOKEN_FORM = re.compile(r"[A-Za-z0-9._~+/-]+=*")
# What the log writes where a request's path holds the token.
TOKEN_IN_LOG = "[token]"
PREFIX = "/api/v1/"
# Each path, and the query parameters it takes with the values each may have.
FINDINGS_PARAMS = {"status": ("open", "resolved"), "history": ("true", "false")}
ENDPOINTS = {"findings": FINDINGS_PARAMS, "paths": FINDINGS_PARAMS, "sources": {}}
# How long a connection may wait for its next bytes, in seconds. A client that sends nothing
# holds one thread for this long, never the server.
TIMEOUT = 10
# Sent with every response, an error included: the body is JSON, a browser may not read it as
# anything else, and if one shows it, nothing in it may load or run.
HEADERS = (("Content-Type", "application/json"), ("X-Content-Type-Options", "nosniff"),
           ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox"),
           ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"),
           ("Cross-Origin-Resource-Policy", "same-origin"))
# What the server says when http.server refuses a request before it reaches the API.
REFUSED = {400: "the request could not be read", 408: "the request was not sent in time",
           414: "the request line is too long", 431: "a header line is too long or there are too many",
           501: "only GET is served: this API only reads", 505: "this HTTP version is not served"}


def own_hosts(port):
    """The two names a request may give a listener of this machine in its Host header."""
    return {f"{ADDRESS}:{port}", f"localhost:{port}"}


def names_this_server(headers, own):
    """Whether a request's Host header names this server: one header, and its value one of the
    server's own names, in any letter case. A page whose name a DNS server points at 127.0.0.1
    sends its own name, and is refused. The console (slice 9d) asks this of each request too."""
    hosts = headers.get_all("Host") or []
    return len(hosts) == 1 and hosts[0].lower() in own


def error(status, message):
    return {"schema": API_SCHEMA, "tool_version": TOOL_VERSION, "error": {"status": status, "message": message}}


def say(line):
    """One line on stderr. A log that cannot be written never stops an answer: the line is
    dropped. When the reader of the log has gone (`serve 2>&1 | head`), stderr points at
    os.devnull from then on, as the MCP server does with its output, so the server still stops
    with status 0. A process started with no stderr writes nothing, not even on stdout."""
    stream = sys.stderr
    if stream is None:
        return
    try:
        stream.write(line + "\n")
        stream.flush()
    except BrokenPipeError:
        let_go(stream)
    except (OSError, ValueError):  # a full disk, or a stream that was closed
        pass


def token_problem(token):
    """Why the token cannot be used, or None. The words never hold the token."""
    if not token:
        return (f"{TOKEN_VARIABLE} is not set: set it to a random token of {TOKEN_MIN} characters or more, such as"
                " the output of python3 -c 'import secrets; print(secrets.token_urlsafe(32))'")
    if not TOKEN_MIN <= len(token) <= TOKEN_MAX or not TOKEN_FORM.fullmatch(token):
        return (f"{TOKEN_VARIABLE} must be {TOKEN_MIN} to {TOKEN_MAX} characters of A-Z, a-z, 0-9 and - . _ ~ + /,"
                " with = only at its end")
    return None


class App:
    """The API without the network: what to answer to one request. Each answer is (status, a
    document, more headers)."""

    def __init__(self, db, token, port, now=None):
        from .rules import load_rules

        self.db, self.token = db, token.encode("ascii")
        self.hosts = own_hosts(port)
        self.clock = FixedClock(now) if now else SystemClock()
        self.rules = load_rules()

    def respond(self, method, target, headers):
        # The Host first: a page that a DNS server points at this machine learns nothing, not
        # even whether its token is right.
        if not names_this_server(headers, self.hosts):
            return 403, error(403, "the Host header must name this server, as 127.0.0.1:PORT or localhost:PORT"), {}
        given = headers.get_all("Authorization") or []
        if len(given) != 1 or not self.authorized(given[0]):
            return 401, error(401, f"send the token that {TOKEN_VARIABLE} gives the server, as Authorization:"
                                   " Bearer TOKEN"), {"WWW-Authenticate": 'Bearer realm="codeguardian"'}
        if method != "GET":
            return 405, error(405, "only GET is served: this API only reads"), {"Allow": "GET"}
        path, _, query = target.partition("?")
        name = path[len(PREFIX):] if path.startswith(PREFIX) else None
        if name not in ENDPOINTS:
            return 404, error(404, "no such path: this API serves " + ", ".join(PREFIX + e for e in ENDPOINTS)), {}
        params, why = self.params(name, query)
        if why:
            return 400, error(400, why), {}
        try:
            store = open_model(self.db)
        except StoreError as exc:
            return 503, error(503, f"the model could not be read: it {exc}"), {}
        except Exception as exc:  # a file gone between two calls, an error of SQLite: still an answer
            return 503, error(503, f"the model could not be read: it cannot be opened as a model"
                                   f" ({term(type(exc).__name__)})"), {}
        try:
            store.db.execute("BEGIN")
            check(store)
            return 200, self.document(store, name, params, self.clock.now()), {}
        except StoreError as exc:
            return 503, error(503, f"the model could not be read: it {exc}"), {}
        except Exception as exc:  # no answer, never a part of one
            return 500, error(500, f"no answer: {term(type(exc).__name__)}"), {}
        finally:
            try:
                store.db.rollback()
            finally:
                store.close()

    def authorized(self, value):
        scheme, _, given = value.partition(" ")
        try:
            given = given.encode("ascii")
        except UnicodeEncodeError:
            return False
        # compare_digest: how long the comparison takes does not say how much of the token was right.
        return scheme.lower() == "bearer" and hmac.compare_digest(given, self.token)

    @staticmethod
    def params(name, query):
        """The query's parameters, or the reason they are refused. A parameter the path does not
        take, one given twice, or a value it may not have is refused, not passed over."""
        allowed = ENDPOINTS[name]
        if not query:
            return {}, None
        try:
            pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, max_num_fields=len(allowed) or 1)
        except ValueError:
            pairs = None
        if not allowed:
            return None, f"{PREFIX}{name} takes no parameter"
        takes = f"{PREFIX}{name} takes " + " and ".join(f"{k} ({', '.join(v)})" for k, v in allowed.items())
        if pairs is None or len({k for k, _ in pairs}) != len(pairs) or any(k not in allowed for k, _ in pairs):
            return None, f"{takes}, each at most once"
        if any(v not in allowed[k] for k, v in pairs):
            return None, takes
        return dict(pairs), None

    def document(self, store, name, params, now):
        if name == "sources":
            sources = [machine.source_entry(store, n, now) for n in render.COLLECTORS]
            return {"schema": API_SCHEMA, "tool_version": TOOL_VERSION, "generated_at": now, "sources": sources,
                    "sources_current": all(s["current"] for s in sources)}
        from .history import history

        hist = history(store, self.rules, now) if params.get("history") == "true" else None
        doc = machine.findings_document(store, now, params.get("status"), hist)
        if name == "paths":
            paths = {f["finding_id"] for f in store.findings() if f["kind"] == "path"}
            doc["filter"]["kind"] = "path"
            doc["findings"] = [f for f in doc["findings"] if f["finding_id"] in paths]
            if doc["history"] is not None:
                doc["history"] = [e for e in doc["history"] if e["finding"]["finding_id"] in paths]
        return doc


class Handler(http.server.BaseHTTPRequestHandler):
    # One request to a connection: bytes sent after a request (a body with a GET) are never
    # read as the next one.
    protocol_version = "HTTP/1.0"

    def setup(self):
        self.timeout = self.server.idle
        super().setup()

    def version_string(self):
        return "codeguardian"

    def _serve(self):
        if self.request_version == "HTTP/0.9":  # a request with no version, which carries no header
            self.answer(505, error(505, REFUSED[505]))
            return
        status, doc, more = self.server.app.respond(self.command, self.path, self.headers)
        self.answer(status, doc, more)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _serve

    def answer(self, status, doc, more=None):
        body = machine.dumps(doc).encode("ascii")
        # http.server sends no status line and no header to a request it reads as HTTP/0.9, and
        # to one whose version it could not read: every response here has both.
        if self.request_version == "HTTP/0.9":
            self.request_version = "HTTP/1.0"
        self.send_response(status)
        for key, value in HEADERS + tuple((more or {}).items()):
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        """http.server's own refusals (a request line or header it cannot read, a method it has
        no handler for) as JSON too: its page of HTML would be a response that is not JSON."""
        self.close_connection = True
        self.answer(int(code), error(int(code), REFUSED.get(int(code), "the request could not be read")))

    def log_request(self, code="-", size="-"):
        """One line on stderr for each response: the method, the path and the status. Never the
        query, a header or the token, and the text is escaped for a terminal."""
        path = (getattr(self, "path", "") or "").partition("?")[0]
        self.log_message("%s %s %s", self.command or "-", path or "-", code)

    def log_message(self, format, *args):
        # A client that puts the token in its path does not put it in the log.
        text = (format % args).replace(self.server.app.token.decode("ascii"), TOKEN_IN_LOG)
        say(f"codeguardian serve: {term(text, 300)}")


class Server(http.server.ThreadingHTTPServer):
    # Each connection has a thread of its own, so a client that sends nothing holds one thread
    # for `idle` seconds and the others are answered.
    daemon_threads = True
    idle = TIMEOUT
    # Connections the system holds until the server takes them. socketserver's 5 lost some of a
    # burst of 50 to a reset, at once (a probe of the build).
    request_queue_size = 128
    # No second listener on the port, by this user or any other.
    allow_reuse_port = False
    # The name before each line this listener writes on stderr. The console (slice 9d) is this
    # listener under another name.
    log_name = "codeguardian serve"

    def server_bind(self):
        # HTTPServer.server_bind looks the address up by name; the name is known.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = ADDRESS, self.server_address[1]

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        say(f"{self.log_name}: a connection ended early ({term(type(exc).__name__)})")


def serve(db, token, port, now=None):
    """The server, bound and ready, with its app; serve_forever answers."""
    server = Server((ADDRESS, port), Handler)
    server.app = App(db, token, server.server_address[1], now)
    return server


# --- the command -------------------------------------------------------------------------------

def add_parser(sub):
    p = sub.add_parser("serve", help="serve the findings, the path findings and the sources as JSON over HTTP on"
                                     " 127.0.0.1, read-only, to a client that holds the token")
    p.add_argument("--db", required=True, help="SQLite file holding the model; opened read-only for each request,"
                                               " never created")
    p.add_argument("--now", type=_time, help="RFC 3339 time to treat as now; default: the system clock")
    p.add_argument("--port", type=_port, default=DEFAULT_PORT,
                   help=f"the port on {ADDRESS}, {PORT_MIN} to {PORT_MAX}, or 0 for one the system picks (the line"
                        f" on stderr names it); default: {DEFAULT_PORT}. The server listens on {ADDRESS} only")
    p.epilog = (f"exit status: 0 the server was interrupted or stopped, 1 the options were refused (the token in"
                f" {TOKEN_VARIABLE}, the --db path, or a port that could not be taken) and nothing was served, 2 the"
                " command line was not understood")
    return p


def _time(text):
    try:
        FixedClock(text)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"{term(text, 100)} is not an RFC 3339 time") from None
    return text


def _port(text):
    try:
        value = int(text)
    except ValueError:
        value = None
    if value is None or not (value == 0 or PORT_MIN <= value <= PORT_MAX):
        raise argparse.ArgumentTypeError(f"{term(text, 100)} is not 0 or a port from {PORT_MIN} to {PORT_MAX}")
    return value


def _stop(signum, frame):
    raise KeyboardInterrupt


def run(a):
    token = os.environ.get(TOKEN_VARIABLE)
    why = token_problem(token)
    if why:
        say(f"codeguardian serve: error: {why}")
        return 1
    try:
        open_model(a.db).close()
    except StoreError as exc:
        say(f"codeguardian serve: error: --db {exc}: {term(a.db)}")
        return 1
    try:
        server = serve(a.db, token, a.port, a.now)
    except OSError as exc:
        say(f"codeguardian serve: error: {ADDRESS}:{a.port} could not be taken ({term(exc.strerror or exc)})")
        return 1
    port = server.server_address[1]
    say(f"codeguardian serve: listening on http://{ADDRESS}:{port}{PREFIX} ({', '.join(ENDPOINTS)}), read-only;"
        f" each request needs the header Authorization: Bearer and the token in {TOKEN_VARIABLE}")
    before = signal.signal(signal.SIGTERM, _stop)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, before)
        server.server_close()
    say("codeguardian serve: stopped")
    return 0
