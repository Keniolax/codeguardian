"""The console's HTTP server. It listens on 127.0.0.1 only and serves pages it builds from the
model, one read-only connection per request.

- A request whose Host is not this server's own address is refused, so a web page elsewhere
  cannot reach the console through a name that resolves to 127.0.0.1.
- Every answer carries a Content-Security-Policy that allows this server's stylesheet and
  nothing else: no script, no image from elsewhere, no frame.
- The one POST is the question box. It needs this server's Origin and a token made when the
  process started, so another site cannot make the browser ask a question.
- Referrer-Policy is same-origin, not no-referrer: under no-referrer a browser sends
  "Origin: null" with the console's own form, and the Origin check would refuse it. Nothing
  goes to another origin either way, and the pages link to none.
"""

import secrets
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import app
from .html import clean

STATIC = Path(__file__).resolve().parent / "static"
CSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
MAX_FORM = 8192


class Context:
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
            raise ValueError("this console was started without a model")
        from ...providers import get_provider

        return get_provider(self.provider)


def handler(ctx):
    hosts = {f"127.0.0.1:{ctx.port}", f"localhost:{ctx.port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "codeguardian-console"
        sys_version = ""

        def _send(self, status, body, ctype="text/html; charset=utf-8"):
            data = body.encode("utf-8")
            self.send_response(status)
            for name, value in (("Content-Type", ctype), ("Content-Length", str(len(data))), ("Content-Security-Policy", CSP),
                                ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                                ("Referrer-Policy", "same-origin"), ("Cache-Control", "no-store"),
                                ("Cross-Origin-Resource-Policy", "same-origin")):
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _plain(self, status, words):
            self._send(status, words + "\n", "text/plain; charset=utf-8")

        def _page(self, build):
            store = app.ReadOnlyStore(ctx.db)
            try:
                try:
                    self._send(200, build(store))
                except app.NotFound as exc:
                    self._send(404, app.not_found(ctx, store, str(exc)))
            except Exception as exc:  # the page could not be built; say so, and say nothing of the data
                traceback.print_exc(file=sys.stderr)
                self._plain(500, f"The console could not build this page: {clean(type(exc).__name__, 80)}. See the terminal.")
            finally:
                store.close()

        def _own_host(self):
            if self.headers.get("Host") in hosts:
                return True
            self._plain(421, "This console answers only on its own address.")
            return False

        def do_GET(self):
            if not self._own_host():
                return
            parts = urlsplit(self.path)
            if parts.path == "/static/app.css":
                return self._send(200, (STATIC / "app.css").read_text(encoding="utf-8"), "text/css; charset=utf-8")
            build = app.ROUTES.get(parts.path)
            if build is None:
                return self._page(lambda store: (_ for _ in ()).throw(app.NotFound("this console has no such page")))
            query = {k: v[-1] for k, v in parse_qs(parts.query, max_num_fields=20).items()}
            self._page(lambda store: build(ctx, store, query))

        do_HEAD = do_GET

        def do_POST(self):
            if not self._own_host():
                return
            if urlsplit(self.path).path != "/ask":
                return self._plain(405, "This console takes a POST only for a question.")
            if self.headers.get("Origin") not in {"http://" + h for h in hosts}:
                return self._plain(403, "The question did not come from this console's own page.")
            try:
                length = int(self.headers.get("Content-Length") or "")
            except ValueError:
                return self._plain(411, "A question needs its length.")
            if not 0 < length <= MAX_FORM or self.headers.get("Content-Type", "").split(";")[0].strip() != "application/x-www-form-urlencoded":
                return self._plain(400, "The question is not a form this console reads.")
            form = {k: v[-1] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace"), max_num_fields=8).items()}
            if not secrets.compare_digest(form.get("token", ""), ctx.token):
                return self._plain(403, "The question did not carry this console's token. Load the page again.")
            self._page(lambda store: app.ask_post(ctx, store, form))

        def log_message(self, fmt, *args):
            sys.stderr.write("console: " + clean(fmt % args, 300) + "\n")

    return Handler


def serve(ctx):
    server = ThreadingHTTPServer(("127.0.0.1", ctx.port), handler(ctx))
    server.daemon_threads = True
    print(f"CodeGuardian console, read-only, on http://127.0.0.1:{ctx.port}/ (model: {ctx.db}). Ctrl-C stops it.", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
