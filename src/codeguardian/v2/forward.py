"""Findings out to a SIEM (slice 9c): `codeguardian forward --db FILE --out FILE`.

forward appends to an NDJSON file that a SIEM's agent can tail (the Splunk universal
forwarder, the Azure Monitor agent, Wazuh) one line for each finding that opened, changed or
resolved since the last line the file holds for it, one line for each source whose state
changed, and a line when what the model as a whole could not evaluate changes (records held, IAM
changes not applied, snapshots refused): a SIEM can then alert on "the tool stopped looking" (a
source failed, stale or never run), not only on findings. Each line holds a finding or a source
as `findings --format json` gives it (slice 8h), with the time and the sources' state.

The file is the record. forward reads what it last wrote from the file itself, so a second run
with no change writes nothing, and a run that stopped between two lines is finished by the
next one. Lines are only ever added: each is written with one call at the end of the file, so
it is whole or absent. The file is mode 0600 and locked while forward writes it.

With --push, forward also sends the lines the collector has not yet taken to an HTTP collector
(Splunk HEC and the like), one POST for each batch, after it has written them to the file. The
token comes from the environment, never from the model or the data. No redirect is followed,
TLS is checked, and the command says on stderr what leaves the machine, and to which host,
before it sends anything. A push that fails exits 3 and loses no line: the file holds them, and
the next run sends them again. forward opens the model read-only and changes nothing in it.
"""

import argparse
import errno
import fcntl
import http.client
import json
import os
import ssl
import stat
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from . import machine
from .render import term
from .schema import FORWARD_SCHEMA, TOOL_VERSION, FixedClock, SystemClock
from .store import StoreError

PUSH_FAILED = 3
TOKEN_VARIABLE = "CODEGUARDIAN_PUSH_TOKEN"
# The word before the token in the Authorization header: Splunk's HTTP Event Collector reads
# "Splunk", most other collectors "Bearer".
AUTH_WORDS = {"bearer": "Bearer", "splunk": "Splunk"}
# The most bytes of whole lines one POST carries. A longer line goes alone.
BATCH_BYTES = 500_000
MAX_URL = 2000
TIMEOUT_MIN, TIMEOUT_MAX = 1, 300
PUSHED_SUFFIX = ".pushed"
PUSHED_SCHEMA = "codeguardian.forward-pushed/1"
# A finding's fields that make a line when they change. last_seen moves at each snapshot that
# finds the finding again, which is no change; marks follow from the notes.
FINDING_COMPARED = tuple(f for f in machine.FINDING_FIELDS if f != "last_seen")
SOURCE_COMPARED = ("state", "error", "not_evaluated")
# What the model as a whole could not evaluate: the document's not_evaluated block, its three
# keys put at the top of the line, and the snapshots refused. Each name is one that no finding or
# source line uses, so a SIEM that maps a field's type from its first value maps each one once.
MODEL_COMPARED = ("events_actor_null", "held", "model_changes", "snapshots_refused")
KEYS = {"finding": "finding_id", "source": "name", "model": "type"}


class Refused(Exception):
    """The options or the file were refused: nothing was written or sent."""


# --- lines -----------------------------------------------------------------------------------

def encode(line):
    """One line: keys sorted, no space, every character outside ASCII escaped, and <, > and &
    too (as machine.dumps), so no value can end the line, forge a field or read as markup."""
    text = json.dumps(line, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return (text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026") + "\n").encode("ascii")


def _plain(value):
    """A value as it reads back from a line, so a value of the model and one of the file compare."""
    return json.loads(json.dumps(value))


def _differs(previous, current, fields):
    return sorted(f for f in fields if previous.get(f) != current.get(f))


def _model(doc):
    """The model line's own fields, from a findings document."""
    return _plain({**doc["not_evaluated"], "snapshots_refused": doc["snapshots_refused"]})


def _empty(model):
    """Whether the model holds nothing that was not evaluated: no record held, no IAM change left
    unapplied, no event without its actor and no snapshot refused."""
    return (not model["events_actor_null"] and not model["held"] and not any(model["model_changes"].values())
            and not model["snapshots_refused"])


def lines(doc, last):
    """The lines a run writes, from a findings document (machine.findings_document) and the last
    line the file holds for each finding and source: every source whose state changed, the model's
    line when what it could not evaluate changed, then every finding that opened, changed or
    resolved, in the order the document lists them."""
    now = doc["generated_at"]
    not_current = [s["name"] for s in doc["sources"] if not s["current"]]
    out = []
    for s in doc["sources"]:
        s = _plain(s)
        previous = last.get(("source", s["name"]))
        changed = None if previous is None else _differs(previous, s, SOURCE_COMPARED)
        if changed == []:
            continue
        out.append({**s, "schema": FORWARD_SCHEMA, "tool_version": TOOL_VERSION, "type": "source", "change": "state",
                    "time": now, "previous": previous and previous.get("state"), "fields_changed": changed})
    model = _model(doc)
    previous = last.get(("model", "model"))
    if previous is None:
        changed = None if not _empty(model) else []
    else:
        changed = _differs(previous, model, MODEL_COMPARED)
    if changed != []:
        out.append({**model, "schema": FORWARD_SCHEMA, "tool_version": TOOL_VERSION, "type": "model", "change": "state",
                    "time": now, "previous": None, "fields_changed": changed})
    for f in doc["findings"]:
        f = _plain(f)
        previous = last.get(("finding", f["finding_id"]))
        changed = None if previous is None else _differs(previous, f, FINDING_COMPARED)
        if changed == []:
            continue
        if previous is not None and previous.get("status") == f["status"]:
            change = "changed"
        else:
            change = "opened" if f["status"] == "open" else "resolved"
        out.append({**f, "schema": FORWARD_SCHEMA, "tool_version": TOOL_VERSION, "type": "finding", "change": change,
                    "time": now, "previous": previous and previous.get("status"), "fields_changed": changed,
                    "sources_current": not not_current, "sources_not_current": not_current})
    return out


# --- the file --------------------------------------------------------------------------------

def open_out(path):
    """The NDJSON file, opened to append and locked; created, mode 0600, when it is not there. A
    link, a path that is not a file, and a file another forward holds are refused."""
    try:
        # O_NONBLOCK: a FIFO is refused at once, not waited on.
        fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise Refused("is a symbolic link, which forward does not follow") from None
        raise Refused(f"cannot be opened ({term(exc.strerror or exc)})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused("is not a file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("is being written by another forward") from None
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_out(fd):
    """The last line the file holds for each finding and each source, by (type, key). A file
    whose last line is not whole, or that holds a line forward does not write, is refused: it is
    not appended to."""
    last = {}
    with os.fdopen(os.dup(fd), "rb") as f:
        f.seek(0)
        for number, raw in enumerate(f, 1):
            if not raw.endswith(b"\n"):
                raise Refused(f"ends in a line that is not whole (line {number}, with no newline at its end):"
                              " a write was cut; forward appends to no such file")
            try:
                line = json.loads(raw)
            except (ValueError, RecursionError):
                line = None
            kind = line.get("type") if isinstance(line, dict) else None
            if (not isinstance(kind, str) or kind not in KEYS or line.get("schema") != FORWARD_SCHEMA
                    or not isinstance(line.get(KEYS[kind]), str)):
                raise Refused(f"holds a line that forward does not write (line {number})")
            last[(kind, line[KEYS[kind]])] = line
    return last


def narrow(fd):
    """Mode 0600 for a file forward has read and will append to; a file it refused keeps its mode."""
    try:
        os.fchmod(fd, 0o600)
    except OSError as exc:
        raise Refused(f"cannot be made mode 0600 ({term(exc.strerror or exc)})") from None


def _append(fd, data):
    """Add one line at the end of the file with one call. A call that writes only part of it (a
    full disk) is taken back, so the line is whole or absent."""
    size = os.fstat(fd).st_size
    try:
        written = os.write(fd, data)
    except OSError:
        os.ftruncate(fd, size)
        raise
    if written != len(data):
        os.ftruncate(fd, size)
        raise OSError(errno.ENOSPC, "only part of a line could be written, and it was taken back")


# --- the push --------------------------------------------------------------------------------

def check_url(url):
    """The collector's URL, or Refused: https, or http to this machine only, with no user name or
    password in it (the token would go in clear, or into a log)."""
    from .cli import _loopback, _proxy, _where

    if len(url) > MAX_URL or any(not c.isprintable() or c.isspace() for c in url):
        raise Refused("--push is not a URL forward sends to")
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise Refused("--push is not a URL forward sends to") from None
    if parts.scheme not in ("https", "http") or not host:
        raise Refused("--push must be an https URL with a host")
    try:  # what the resolver is asked for: a label that is empty or longer than 63 is not a host
        host.encode("idna")
    except UnicodeError:
        raise Refused("--push names a host that cannot be looked up") from None
    if parts.username is not None or parts.password is not None:
        raise Refused(f"--push holds a user name or password; give the token in {TOKEN_VARIABLE}")
    if parts.scheme == "http" and not _loopback(url):
        raise Refused("--push is http to a host that is not this machine, so the token would go in clear: use https")
    if parts.scheme == "http" and _proxy(url):
        raise Refused(f"--push is http, and a proxy is set for it ({_where(_proxy(url))}), so the token would leave"
                      " this machine in clear: use https, or name the host in no_proxy")
    return url


def token():
    """The token from the environment. Its value is never printed."""
    value = os.environ.get(TOKEN_VARIABLE, "")
    if not value:
        raise Refused(f"--push needs the collector's token in the environment variable {TOKEN_VARIABLE}")
    if not (value.isascii() and value.isprintable()) or " " in value:
        raise Refused(f"the token in {TOKEN_VARIABLE} holds a character that is not printable ASCII, or a space")
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is not followed: urllib would send the token on to the host it names."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def opener():
    """urllib's opener with TLS checked (the system's trust store, the host name checked) and no
    redirect followed. A proxy set in the environment is used, and named before the push."""
    context = ssl.create_default_context()
    return urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=context))


def pushed_path(out):
    return out + PUSHED_SUFFIX


def load_pushed(out):
    """The push record of the file, None when there is none, or Refused when it cannot be read.
    It is read before the file is opened, so a refusal creates no file."""
    path = pushed_path(out)
    try:
        cfd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Refused(f"its push record {term(path)} cannot be opened ({term(exc.strerror or exc)})") from None
    try:
        if not stat.S_ISREG(os.fstat(cfd).st_mode):
            raise Refused(f"its push record {term(path)} is not a file")
        with os.fdopen(os.dup(cfd), "rb") as f:
            raw = f.read(10_000)
    finally:
        os.close(cfd)
    try:
        rec = json.loads(raw)
        ok = (rec["schema"] == PUSHED_SCHEMA and all(type(rec[k]) is int and rec[k] >= 0
                                                     for k in ("device", "inode", "offset")))
    except (ValueError, TypeError, KeyError, RecursionError):
        ok = False
    if not ok:
        raise Refused(f"its push record {term(path)} cannot be read; remove it to send the whole file again")
    return {**rec, "path": path}


def read_pushed(rec, fd):
    """Where the collector's copy ends: the byte of the file after the last line it took. 0 when
    no push has been taken yet or the file is a new one (another inode)."""
    if rec is None:
        return 0
    path = rec["path"]
    st = os.fstat(fd)
    if (rec["device"], rec["inode"]) != (st.st_dev, st.st_ino):
        return 0
    offset = rec["offset"]
    if offset > st.st_size or (offset and os.pread(fd, 1, offset - 1) != b"\n"):
        raise Refused(f"its push record {term(path)} names a place that is not the end of a line of it; remove the"
                      " record to send the whole file again")
    return offset


def write_pushed(out, fd, offset):
    """Record where the collector's copy ends, in a new file put in place whole."""
    st = os.fstat(fd)
    path = pushed_path(out)
    tfd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", dir=os.path.dirname(os.path.abspath(path)))
    try:
        os.write(tfd, json.dumps({"schema": PUSHED_SCHEMA, "device": st.st_dev, "inode": st.st_ino,
                                  "offset": offset}).encode())
        os.fsync(tfd)
    finally:
        os.close(tfd)
    os.replace(tmp, path)


def batches(fd, start, end):
    """The lines of the file from start to end, in batches of whole lines of at most BATCH_BYTES
    (a longer line alone), each with the place where it ends."""
    batch, at = [], start
    with os.fdopen(os.dup(fd), "rb") as f:
        f.seek(start)
        while at < end:
            line = f.readline()
            if not line:
                break
            if batch and sum(map(len, batch)) + len(line) > BATCH_BYTES:
                yield b"".join(batch), at
                batch = []
            batch.append(line)
            at += len(line)
    if batch:
        yield b"".join(batch), at


def send(url, body, auth, value, timeout, open_=None):
    """POST one batch. None when the collector took it (a 2xx status), else why not, in words.
    The whole exchange ends within the timeout: urllib's own timeout bounds each read and write
    only, so a collector that answers a byte at a time would hold the push, and the file's lock,
    for as long as it likes."""
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/x-ndjson", "Authorization": f"{AUTH_WORDS[auth]} {value}",
        "User-Agent": f"codeguardian/{TOOL_VERSION}"})
    answer = []

    def exchange():
        try:
            answer.append(_exchange(request, timeout, open_))
        except BaseException as exc:  # never read as taken
            answer.append(f"the collector could not be reached ({term(type(exc).__name__)})")

    worker = threading.Thread(target=exchange, name="forward-push", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive() or not answer:
        return f"the collector did not answer within {timeout} s"
    return answer[0]


def _exchange(request, timeout, open_):
    try:
        with (open_ or opener().open)(request, timeout=timeout) as response:
            response.read(65_536)
            return None
    except urllib.error.HTTPError as exc:
        exc.close()
        if 300 <= exc.code < 400:
            return f"the collector answered {exc.code}, a redirect, which forward does not follow"
        return f"the collector answered {exc.code} {term(exc.reason, 200)}"
    except TimeoutError:
        return f"the collector did not answer within {timeout} s"
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            return f"the collector did not answer within {timeout} s"
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            return f"the collector's certificate could not be checked ({term(exc.reason.verify_message, 200)})"
        return f"the collector could not be reached ({term(exc.reason, 200)})"
    except (OSError, http.client.HTTPException) as exc:
        return f"the collector could not be reached ({term(type(exc).__name__)}: {term(exc, 200)})"


def notice(url, n, size):
    """What leaves the machine, and to which host, said on stderr before the first POST: never the
    URL's path or query, nor the token."""
    from .cli import _proxy, _where

    to = _where(url)
    proxy = _proxy(url)
    if proxy:
        to += f", through the proxy {_where(proxy)}"
    print(f"notice: forward is about to send {n} lines of findings and source states, {size} bytes in all, off this"
          f" machine, to the collector {term(to)}", file=sys.stderr, flush=True)


# --- the command -----------------------------------------------------------------------------

def add_parser(sub):
    p = sub.add_parser("forward", help="append the findings and sources that changed to an NDJSON file a SIEM"
                                       " tails, and optionally push them to an HTTP collector")
    p.add_argument("--db", required=True, help="SQLite file holding the model; opened read-only, never created")
    p.add_argument("--now", type=_time, help="RFC 3339 time to treat as now; default: the system clock")
    p.add_argument("--out", required=True, help="the NDJSON file: appended, never rewritten, mode 0600; created when"
                                                " it is not there")
    p.add_argument("--push", metavar="URL", help="also POST the lines the collector has not taken to this https"
                                                 f" URL, with the token in {TOKEN_VARIABLE}")
    p.add_argument("--push-auth", choices=sorted(AUTH_WORDS), default="bearer",
                   help="the word before the token: splunk for Splunk's HTTP Event Collector; default: bearer")
    p.add_argument("--push-timeout", type=_seconds, default=30, metavar="SECONDS",
                   help=f"how long each POST may take, its answer included, {TIMEOUT_MIN} to {TIMEOUT_MAX};"
                        " default: 30")
    p.epilog = ("exit status: 0 the file holds a line for every change, and with --push the collector took every"
                " line, 1 the options or the file were refused (the --db path, the --out path, a file whose last"
                " line is not whole or that holds a line forward does not write, the --push URL or its token) and"
                " nothing was written or sent, or a line could not be written (each line written is whole, and the"
                " next run writes the rest), 2 the command line was not understood, 3 the push failed (the"
                " collector refused it, answered with a redirect, did not answer in time, or could not be reached"
                " or its certificate checked): the file holds every line, and the next run sends again those the"
                " collector did not take")
    return p


def _time(text):
    try:
        FixedClock(text)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"{term(text, 100)} is not an RFC 3339 time") from None
    return text


def _seconds(text):
    try:
        value = int(text)
    except ValueError:
        value = None
    if value is None or not TIMEOUT_MIN <= value <= TIMEOUT_MAX:
        raise argparse.ArgumentTypeError(f"{term(text, 100)} is not a whole number of seconds from {TIMEOUT_MIN} to"
                                         f" {TIMEOUT_MAX}")
    return value


def run(a):
    from .mcp import check, open_model

    def refused(why):
        print(f"codeguardian forward: error: {why}", file=sys.stderr)
        return 1

    try:
        value = (check_url(a.push) and token()) if a.push is not None else None
    except Refused as exc:
        return refused(exc)
    try:
        store = open_model(a.db)
    except StoreError as exc:
        return refused(f"--db {exc}: {term(a.db)}")
    fd = None
    try:
        try:
            rec = load_pushed(a.out) if a.push is not None else None
            fd = open_out(a.out)
            last = read_out(fd)
            start = read_pushed(rec, fd) if a.push is not None else None
            narrow(fd)
        except Refused as exc:
            return refused(f"--out {exc}: {term(a.out)}")
        now = (FixedClock(a.now) if a.now else SystemClock()).now()
        db = store.db
        try:  # one read of the model
            db.execute("BEGIN")
            check(store)
            new = lines(machine.findings_document(store, now), last)
        except StoreError as exc:
            return refused(f"--db {exc}: {term(a.db)}")
        finally:
            db.rollback()
        for done, line in enumerate(new):
            try:
                _append(fd, encode(line))
            except OSError as exc:
                return refused(f"--out could not take line {done + 1} of {len(new)} ({term(exc.strerror or exc)}):"
                               f" {term(a.out)}; the {done} lines before it are whole, and the next run writes"
                               " the rest")
        os.fsync(fd)
        counts = {k: sum(1 for x in new if x["type"] == "finding" and x["change"] == k)
                  for k in ("opened", "changed", "resolved")}
        sources = sum(1 for x in new if x["type"] == "source")
        model = sum(1 for x in new if x["type"] == "model")
        print(f"wrote {len(new)} {'line' if len(new) == 1 else 'lines'} to {term(a.out)}: {counts['opened']} opened,"
              f" {counts['changed']} changed,"
              f" {counts['resolved']} resolved, {sources} source states, {model} model states")
        if a.push is None:
            return 0
        return push(a, fd, start, value)
    finally:
        if fd is not None:
            os.close(fd)
        store.close()


def push(a, fd, start, value):
    end = os.fstat(fd).st_size
    if start >= end:
        print("push: the collector holds every line already")
        return 0
    todo = list(batches(fd, start, end))
    n = sum(b.count(b"\n") for b, _ in todo)
    notice(a.push, n, end - start)
    sent = 0
    for body, upto in todo:
        why = send(a.push, body, a.push_auth, value, a.push_timeout)
        if why is not None:
            print(f"push failed: {why}. The file holds every line; the next run sends again the {n - sent} lines the"
                  " collector did not take", file=sys.stderr)
            return PUSH_FAILED
        sent += body.count(b"\n")
        try:
            write_pushed(a.out, fd, upto)
        except OSError as exc:
            print(f"push failed: the collector took {sent} lines, but where its copy ends could not be recorded"
                  f" ({term(exc.strerror or exc)}); the next run sends them again", file=sys.stderr)
            return PUSH_FAILED
    print(f"push: the collector took {sent} lines")
    return 0
