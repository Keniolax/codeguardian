"""The console's HTTP server (slice 9d): `codeguardian console --db FILE`.

It listens on 127.0.0.1 only and serves pages it builds from the model, which it opens
read-only for each request and reads in one transaction.

- A request whose Host is not this server's own address gets 421, so a web page elsewhere
  cannot reach the console through a name that resolves to 127.0.0.1.
- Every answer, a refusal included, carries a Content-Security-Policy that allows this
  server's stylesheet and nothing else: no script, no image from elsewhere, no frame.
- The one POST is the question box. It needs this server's Origin and a token made when the
  process started, so another site cannot make the browser ask a question.
- Every other method and path is refused, in this server's own words: http.server's page
  for a request it cannot read would repeat the request's text and carry no policy.
- A model that cannot be read answers 503 and a page that cannot be built 500, neither with
  a word of the model's data. The terminal gets one escaped line, never a traceback.
- Referrer-Policy is same-origin, not no-referrer: under no-referrer a browser sends
  "Origin: null" with the console's own form, and the Origin check would refuse it. Nothing
  goes to another origin either way, and the pages link to none.

The listener is the HTTP API's (slice 9b): api.Server binds the one address, api.own_hosts
and api.names_this_server are the Host check, mcp.open_model opens the model, api.say writes
the log, and the port and the time are read by the API's option readers. What differs is
what a console needs: pages of HTML, a form in place of a bearer token, and 421 for a Host
that is not its own.
"""

import hmac
import secrets
import signal
import traceback
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs

from .. import api
from ..mcp import check, open_model
from ..render import term
from ..schema import FixedClock, SystemClock
from ..store import StoreError
from . import app
from .style import CSS

LOG = "codeguardian console"
DEFAULT_PORT = 8787
CSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
# Sent with every answer, a refusal included.
HEADERS = (("Content-Security-Policy", CSP), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
           ("Referrer-Policy", "same-origin"), ("Cache-Control", "no-store"),
           ("Cross-Origin-Resource-Policy", "same-origin"))
FORM_TYPE = "application/x-www-form-urlencoded"
# The longest form the question box may send, in bytes, and the most fields a form or an
# address may hold. The question is cut to 1,000 characters, which are at most 4,000 bytes.
MAX_FORM = 8192
FORM_FIELDS = 8
QUERY_FIELDS = 20
PROVIDERS = ("anthropic", "ollama")
# What the console says when http.server refuses a request before it reaches a page.
REFUSED = {400: "The request could not be read.", 408: "The request was not sent in time.",
           414: "The request line is too long.", 431: "A header line is too long, or there are too many.",
           501: "This console serves GET and HEAD, and one POST for a question.",
           505: "This HTTP version is not served."}


class Context:
    """What a page needs beside the model: the clock, the server's port and token, and what
    stands behind the question box."""

    def __init__(self, db, clock, port, provider=None, answers=None):
        self.db, self.db_name, self.clock, self.port = Path(db), Path(db).name, clock, port
        self.provider, self.token = provider, secrets.token_urlsafe(32)
        self.recorded = {p.name: p for p in sorted(Path(answers).rglob("ask-answer*.json"))} if answers else {}

    def now(self):
        return self.clock.now()

    def make_provider(self, chosen):
        if self.recorded:
            from ..explain import RecordedProvider

            if chosen not in self.recorded:
                raise ValueError("choose a recorded answer")
            return RecordedProvider(str(self.recorded[chosen]))
        if not self.provider:
            raise app.NoModel("This console was started without a model, so the question was sent nowhere.")
        from ... import providers
        from ..cli import NO_ANTHROPIC, NotInstalled

        try:
            return providers.get_provider(self.provider)
        except ModuleNotFoundError as exc:  # as `ask` says it: the anthropic package is an extra
            if exc.name != "anthropic":
                raise
            raise NotInstalled(NO_ANTHROPIC) from None


def _missing(ctx, store, query):
    raise app.NotFound("this console has no such page")


class Handler(BaseHTTPRequestHandler):
    # One request to a connection, as the API's listener: bytes sent after a request are never
    # read as the next one.
    protocol_version = "HTTP/1.0"

    def setup(self):
        self.timeout = self.server.idle
        super().setup()

    def version_string(self):
        return "codeguardian-console"

    def _send(self, status, body, ctype="text/html; charset=utf-8", more=()):
        data = body.encode("utf-8")
        # http.server sends no status line and no header to a request it reads as HTTP/0.9:
        # every answer here has both.
        if self.request_version == "HTTP/0.9":
            self.request_version = "HTTP/1.0"
        self.send_response(status)
        for name, value in (("Content-Type", ctype), ("Content-Length", str(len(data))), *HEADERS, *more):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _plain(self, status, words, more=()):
        self._send(status, words + "\n", "text/plain; charset=utf-8", more)

    def send_error(self, code, message=None, explain=None):
        """http.server's own refusals (a request line or a header it cannot read, a method it
        has no handler for) in this console's words, with the headers of every answer."""
        self.close_connection = True
        self._plain(int(code), REFUSED.get(int(code), REFUSED[400]))

    def log_request(self, code="-", size="-"):
        """One line for each answer: the method, the path and the status. Never the query: the
        words of a filter and the ID of an entity stay out of the log."""
        path = (getattr(self, "path", "") or "").partition("?")[0]
        self.log_message("%s %s %s", self.command or "-", path or "-", code)

    def log_message(self, format, *args):
        api.say(f"{LOG}: {term(format % args, 300)}")

    def _own(self):
        """Whether the request names this server. One with no version carries no header, so
        it names nothing."""
        if self.request_version == "HTTP/0.9":
            self._plain(505, REFUSED[505])
            return False
        if not api.names_this_server(self.headers, self.server.hosts):
            self._plain(421, "This console answers only on its own address.")
            return False
        return True

    def _page(self, build):
        """A page built from one state of the model, or the reason there is none."""
        ctx = self.server.ctx
        try:
            store = open_model(ctx.db)
        except StoreError as exc:
            return self._plain(503, f"The console could not read the model: it {exc}.")
        except Exception as exc:  # a file gone between two calls, an error of SQLite: still an answer
            return self._plain(503, "The console could not read the model: it cannot be opened as a model"
                                    f" ({term(type(exc).__name__)}).")
        try:
            store.db.execute("BEGIN")
            check(store)
            try:
                answer = 200, build(store)
            except app.NotFound as exc:
                answer = 404, app.not_found(ctx, store, str(exc))
        except StoreError as exc:
            answer = 503, f"The console could not read the model: it {exc}.\n", "text/plain; charset=utf-8"
        except Exception as exc:  # no page, never a part of one
            self._failed(exc)
            answer = (500, f"The console could not build this page ({term(type(exc).__name__)}). The terminal has"
                           " one line on it.\n", "text/plain; charset=utf-8")
        finally:
            try:
                store.db.rollback()
            finally:
                store.close()
        self._send(*answer)

    def _failed(self, exc):
        """One line for a page that could not be built: the error's type, where it rose and its
        words, escaped and cut. A traceback's text can hold a name from the model, and a
        terminal obeys the control characters in it."""
        frames = traceback.extract_tb(exc.__traceback__)
        where = f"{Path(frames[-1].filename).name}:{frames[-1].lineno}" if frames else "?"
        path = (self.path or "").partition("?")[0]
        api.say(f"{LOG}: could not build {term(path, 100)}: {term(type(exc).__name__)} at {term(where, 100)}:"
                f" {term(exc, 300)}")

    def do_GET(self):
        if not self._own():
            return
        path, _, query = self.path.partition("?")
        if path == "/static/app.css":
            return self._send(200, CSS, "text/css; charset=utf-8")
        try:
            fields = parse_qs(query, max_num_fields=QUERY_FIELDS)
        except ValueError:
            return self._plain(400, f"An address of this console holds at most {QUERY_FIELDS} fields.")
        build = app.ROUTES.get(path, _missing)
        given = {k: v[-1] for k, v in fields.items()}
        self._page(lambda store: build(self.server.ctx, store, given))

    do_HEAD = do_GET

    def do_POST(self):
        if not self._own():
            return
        ctx = self.server.ctx
        if self.path.partition("?")[0] != "/ask":
            return self._plain(405, "This console takes a POST only for a question.", (("Allow", "GET, HEAD"),))
        origins = self.headers.get_all("Origin") or []
        if len(origins) != 1 or origins[0] not in self.server.origins:
            return self._plain(403, "The question did not come from this console's own page.")
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not (lengths[0].isascii() and lengths[0].isdigit()):
            return self._plain(411, "A question needs its length.")
        length = int(lengths[0])
        if not 0 < length <= MAX_FORM or self.headers.get("Content-Type", "").split(";")[0].strip() != FORM_TYPE:
            return self._plain(400, "The question is not a form this console reads.")
        body = self.rfile.read(length)
        try:
            fields = parse_qs(body.decode("utf-8", "replace"), max_num_fields=FORM_FIELDS) if len(body) == length else None
        except ValueError:
            fields = None
        if fields is None:
            return self._plain(400, "The question is not a form this console reads.")
        form = {k: v[-1] for k, v in fields.items()}
        # compare_digest: how long the comparison takes does not say how much of the token was right.
        if not hmac.compare_digest(form.get("token", "").encode("utf-8", "replace"), ctx.token.encode("ascii")):
            return self._plain(403, "The question did not carry this console's token. Load the page again.")
        self._page(lambda store: app.ask_post(ctx, store, form))

    def _other(self):
        if self._own():
            self._plain(405, REFUSED[501], (("Allow", "GET, HEAD, POST"),))

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _other


class Server(api.Server):
    """The API's listener under the console's name: 127.0.0.1 and no other address, one thread
    to a connection, and a connection that sends nothing held for the idle time only."""

    log_name = LOG


def make(ctx):
    """The server, bound and ready; serve_forever answers. ctx.port becomes the port it took."""
    server = Server((api.ADDRESS, ctx.port), Handler)
    ctx.port = server.server_address[1]
    server.ctx = ctx
    server.hosts = api.own_hosts(ctx.port)
    server.origins = {"http://" + host for host in server.hosts}
    return server


# --- the command -------------------------------------------------------------------------------

def options(p):
    p.add_argument("--db", required=True, help="SQLite file holding the model; opened read-only for each request,"
                                               " never created")
    p.add_argument("--now", type=api._time, help="RFC 3339 time to read the model at; default: the system clock")
    p.add_argument("--port", type=api._port, default=DEFAULT_PORT,
                   help=f"the port on {api.ADDRESS}, {api.PORT_MIN} to {api.PORT_MAX}, or 0 for one the system picks"
                        f" (the line on stderr names it); default: {DEFAULT_PORT}. The console listens on"
                        f" {api.ADDRESS} only")
    p.add_argument("--provider", choices=PROVIDERS,
                   help="the model behind the question box; default: none, and the question box then sends nothing"
                        " anywhere. ollama sends each question to OLLAMA_HOST, which is this machine unless it is set"
                        " to another or a proxy is set for it; anthropic sends it to the Claude API. A question goes"
                        " with the query language, never with data from the model")
    p.add_argument("--answers", metavar="DIR", help="a directory of recorded ask-answer*.json files that the question"
                                                    " box replays in place of a model; nothing is sent")
    p.epilog = ("exit status: 0 the console was interrupted or stopped, 1 the options were refused (the --db path,"
                " --provider with --answers, an --answers directory with no recorded answer, or a port that could not"
                " be taken) and nothing was served, 2 the command line was not understood")
    return p


def add_parser(sub):
    return options(sub.add_parser("console", help="serve a read-only view of the model as pages on 127.0.0.1: what to"
                                                  " fix first, the findings, the incidents and the sources"))


def run(a):
    try:
        open_model(a.db).close()
    except StoreError as exc:
        api.say(f"{LOG}: error: --db {exc}: {term(a.db)}")
        return 1
    if a.provider and a.answers:
        api.say(f"{LOG}: error: use --provider or --answers, not both")
        return 1
    ctx = Context(a.db, FixedClock(a.now) if a.now else SystemClock(), a.port, a.provider, a.answers)
    if a.answers and not ctx.recorded:
        api.say(f"{LOG}: error: --answers holds no ask-answer*.json file: {term(a.answers)}")
        return 1
    try:
        server = make(ctx)
    except OSError as exc:
        api.say(f"{LOG}: error: {api.ADDRESS}:{a.port} could not be taken ({term(exc.strerror or exc)})")
        return 1
    api.say(f"{LOG}: listening on http://{api.ADDRESS}:{ctx.port}/, read-only, on the model {term(a.db)};"
            f" {term(app.asking(ctx)[0], 300)} Ctrl-C stops it")
    before = signal.signal(signal.SIGTERM, api._stop)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, before)
        server.server_close()
    api.say(f"{LOG}: stopped")
    return 0
