"""Command line for version 2: ingest, watch, findings, incidents, plan, explain, ask, reach, bench, prune, forward,
serve, console."""

import ipaddress
import json
import platform
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

COMMANDS = ("ingest", "watch", "findings", "incidents", "plan", "explain", "ask", "reach", "bench", "prune", "forward",
            "serve", "console")
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "chain"
# The files bench reads from the chain fixture.
BENCH_FILES = ("events/chain.ndjson", "aws/iam.json", "aws/s3-buckets.json", "aws/s3-tags.json", "k8s/state.json",
               "ai/inventory.json")
# reach's exit codes. Nothing that is not an answer exits 0, 1 or 2, so a script cannot
# read a failure or "not evaluated" as an answer.
REACH_EXIT = {"allowed": 0, "denied": 1, "not evaluated": 2}
NO_ANSWER = 3
# ingest's exit code when a snapshot of another estate than the database holds was refused: a
# job sent to the wrong database, which a script must not pass over as it may an older snapshot.
# Since slice 10c also when a file is of another estate than its manifest names.
ESTATE_EXIT = 4
# How much of a refusal's reason ingest prints. The pipeline cuts each estate's name in a reason
# to ESTATE_LIMIT characters, and term() shows a character that is not printable in up to 8, so
# a reason that names two estates is at most about 1,800 characters.
REFUSAL_LIMIT = 2000
# The verbs that only read the model. They open the file --db names and never create it.
READ_ONLY = ("findings", "incidents", "plan", "explain", "ask", "reach")
SOURCE_OPTIONS = ("aws_export", "k8s_export", "github_export", "entra_export", "aws_iam", "aws_buckets", "aws_tags",
                  "k8s", "ai", "github", "entra")
SOURCE_OPTIONS += ("gcp_export", "gcp")


def add_subcommands(sub):
    def common(p):
        p.add_argument("--db", required=True, help="SQLite file holding the model")
        p.add_argument("--now", help="RFC 3339 time to treat as now (for recorded data); default: the system clock")
        p.add_argument("--cluster", help="Kubernetes cluster name used in entity IDs; default: the name of"
                                         " the last k8s snapshot applied, else lab")
        return p

    p = common(sub.add_parser("ingest", help="read exported snapshots into the model"))
    p.add_argument("--aws-iam", help="aws iam get-account-authorization-details output")
    p.add_argument("--aws-buckets", help="aws s3api list-buckets output")
    p.add_argument("--aws-tags", help="bucket name -> get-bucket-tagging output")
    p.add_argument("--k8s", help="kubectl get pods,services,serviceaccounts,networkpolicies,namespaces -A -o json"
                                 " output")
    p.add_argument("--outside-source", action="append", metavar="CIDR",
                   help="an address range that a connection from outside the cluster may come from, as the pods"
                        " see it; repeat for more; default: every IPv4 and IPv6 address")
    p.add_argument("--ai", help="declared AI inventory")
    p.add_argument("--at", help="time the snapshot was taken (RFC 3339); default: now")
    p.add_argument("--aws-export", help="directory written by `python -m codeguardian.export aws`;"
                                        " its manifest gives the time")
    p.add_argument("--k8s-export", help="directory written by `python -m codeguardian.export k8s`;"
                                        " its manifest gives the time and the cluster name")
    p.add_argument("--github", help="github.json written by `python -m codeguardian.export github`; --at gives"
                                    " the time")
    p.add_argument("--github-export", help="directory written by `python -m codeguardian.export github`;"
                                           " its manifest gives the time")
    p.add_argument("--entra", help="entra.json written by `python -m codeguardian.export entra`; --at gives"
                                   " the time")
    p.add_argument("--entra-export", help="directory written by `python -m codeguardian.export entra`;"
                                          " its manifest gives the time")
    p.add_argument("--gcp", help="gcp.json written by `python -m codeguardian.export gcp`; --at gives"
                                 " the time")
    p.add_argument("--gcp-export", help="directory written by `python -m codeguardian.export gcp`;"
                                        " its manifest gives the time")
    p.add_argument("--stale-after", action="append", metavar="SOURCE=DURATION", type=_stale_after,
                   help="the refresh period of a source, after which its facts are stale, such as k8s.state=2h;"
                        " a whole number of s, m, h or d, from 1 h to 30 d; the model keeps it for every later"
                        " command; repeat for more sources")
    p.add_argument("--format", choices=["text", "json"], default="text",
                   help="json: one codeguardian.ingest/1 document on stdout in place of the text")
    p.epilog = ("exit status: 0 every snapshot applied or already in the model, 1 the options were refused"
                " and the model is unchanged, 2 a collector failed, a snapshot applied or sent again is of a"
                " source that is not current (a note says why), or the command line was not understood, 3 a"
                " snapshot was refused, 4 a snapshot was refused because it is of another estate (AWS account,"
                " cluster, GitHub owner, Entra ID tenant or Google Cloud project) than the one this database"
                " holds, or its file is of another estate than its manifest names; 2 comes before 4,"
                " and 4 before 3; a snapshot dated later than now is refused with exit status 2 and changes"
                " nothing")

    p = common(sub.add_parser("watch", help="process events one by one as they arrive"))
    p.add_argument("--input", default="-", help="NDJSON file, or - for stdin")
    p.add_argument("--follow", action="store_true", help="keep reading a file as it grows")
    p.epilog = ("exit status: 0 the input was read to its end or the command was interrupted (a line or record"
                " that was skipped is named on stderr), 1 the --db path was refused or the --input file could not"
                " be read, 2 the command line was not understood")

    p = common(sub.add_parser("findings", help="list findings"))
    p.add_argument("--status", choices=["open", "resolved"])
    p.add_argument("--history", action="store_true",
                   help="also show each finding's status changes in data time, rebuilt from the journal")
    p.add_argument("--strict", action="store_true",
                   help="exit 2 when a source is not current; the output is the same")
    p.add_argument("--format", choices=["text", "json"], default="text",
                   help="json: one codeguardian.findings/1 document on stdout, with every mark the text shows")
    p.epilog = ("exit status: 0 the findings were printed (without --strict that says nothing of the sources: read"
                " their lines), 1 the --db path was refused and nothing was read, 2 with --strict a source is not"
                " current (it never ran, its last run failed, it is past its refresh period, a snapshot of it"
                " was refused as a conflict, the model holds an IAM change record applied to it and dated later than"
                " now, or its last snapshot is dated later than now), or the command line was"
                " not understood")
    p = common(sub.add_parser("incidents", help="list incidents with their timelines"))
    p.epilog = ("exit status: 0 the incidents were printed, 1 the --db path was refused and nothing was read, 2 the"
                " command line was not understood")
    p = common(sub.add_parser("plan", help="print the dry-run response plan for an incident"))
    p.add_argument("--incident", required=True, help="incident ID or a unique prefix of it")
    p.epilog = ("exit status: 0 the plan was printed, 1 the --db path was refused or no single incident matches"
                " --incident, 2 the command line was not understood")
    p = common(sub.add_parser("explain", help="ask the model to explain an incident"))
    p.epilog = ("exit status: 0 an explanation was printed, 1 the options were refused (the --db path, --provider"
                " recorded with no --answer, or no single incident matches --incident), 2 no explanation (the model"
                " call failed or its answer could not be read), or the command line was not understood")
    p.add_argument("--incident", required=True)
    p.add_argument("--provider", choices=["anthropic", "ollama", "recorded"],
                   help="required. recorded replays a saved answer and sends nothing; ollama sends the"
                        " incident's data to OLLAMA_HOST, which is this machine unless it is set to another or"
                        " a proxy is set for it; anthropic sends it to the Claude API")
    p.add_argument("--answer", help="with --provider recorded: a saved model answer to replay")

    p = common(sub.add_parser("ask", help="ask a question; the model writes a query, code checks and runs it",
                              epilog="exit status: 0 an answer from sources that are current, 2 no answer to act on"
                                     " (the model call failed, the query was refused or cannot match anything, a"
                                     " note names a source the answer rests on that is not current or a GitHub list"
                                     " the last snapshot could not read, a note names an Entra ID group whose members"
                                     " the last snapshot could not read, or a row could not be evaluated for an attr"
                                     " the query filters on), or the options were refused (the --db path, or"
                                     " --provider recorded with no --answer) or not understood"))
    p.add_argument("--question", required=True)
    p.add_argument("--provider", default="anthropic", choices=["anthropic", "ollama", "recorded"])
    p.add_argument("--answer", help="with --provider recorded: a saved model answer to replay")

    p = common(sub.add_parser("reach", help="whether NetworkPolicy lets one pod connect to another",
                              epilog="exit status: 0 allowed, 1 denied, 2 not evaluated, 3 no answer (a pod or"
                                     " port the model does not hold, or a model that could not be read)"))
    p.error = _no_answer(p)
    p.add_argument("--from", dest="src", required=True, metavar="NAMESPACE/POD", help="the pod that connects")
    p.add_argument("--to", dest="dst", required=True, metavar="NAMESPACE/POD", help="the pod it connects to")
    p.add_argument("--port", type=_port_number, required=True, help="the port on the destination pod (1 to 65535)")
    p.add_argument("--protocol", default="TCP", choices=["TCP", "UDP", "SCTP"])

    p = sub.add_parser("bench", help="replay the chain mixed with seeded noise and time each event")
    p.add_argument("--events", type=int, default=10_000, help="noise events to add to the chain")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--fixtures", help="the chain fixture directory; default: fixtures/chain of the source tree, which"
                                      " an installed package does not hold")
    p.add_argument("--db", help="SQLite file; default: a new file in a temporary directory")
    p.add_argument("--write-events", help="also save the generated NDJSON here")
    p.epilog = ("exit status: 0 the replay ran and its timings were printed, 1 the --db path was refused and nothing"
                " was written, 2 the command line was not understood or the chain fixture is not there (nothing was"
                " written)")

    p = sub.add_parser("prune", help="remove from the journal the snapshot content that only the history before a"
                                     " time needs, and the values a collector drops; print what that costs")
    p.add_argument("--db", required=True, help="SQLite file holding the model; prune creates none")
    p.add_argument("--now", help="RFC 3339 time to treat as now; default: the system clock")
    p.add_argument("--before", help="RFC 3339 time: remove the content of the snapshots dated before it but the"
                                    " last of each source, so that findings --history starts at it; default:"
                                    " remove nothing of the history")
    p.add_argument("--dry-run", action="store_true", help="print the same lines and change nothing")
    p.epilog = ("exit status: 0 the journal was pruned, or with --dry-run what a prune would do was printed, 1 the"
                " options were refused (the --db path, or a --before that is not a time or is later than now) or"
                " another command holds the model, and nothing was changed, 2 the command line was not understood")

    from .api import add_parser as serve
    from .forward import add_parser as forward
    from .ui.server import add_parser as console

    forward(sub)
    serve(sub)
    console(sub)


def _no_answer(parser):
    """reach's usage errors exit NO_ANSWER, not argparse's 2, which means "not evaluated"."""
    def error(message):
        parser.print_usage(sys.stderr)
        parser.exit(NO_ANSWER, f"{parser.prog}: error: {message}\n")
    return error


def refuse_extra(a, extra):
    """An option no parser knows reaches the top-level parser, whose error exits 2. For
    reach that would read as "not evaluated", so reach exits NO_ANSWER instead."""
    if getattr(a, "cmd", None) == "reach":
        from .render import term

        print(f"codeguardian reach: error: unrecognized arguments: {term(' '.join(extra))}", file=sys.stderr)
        raise SystemExit(NO_ANSWER)


def _open(cmd, path):
    """The store at the path --db gives. A verb that only reads does not create it, and no
    verb follows a link. StoreError says why a path was refused, and names it, escaped. A
    path the store cannot open as a model (a directory, a file that is not SQLite, a
    directory that is not there) is refused the same way: a traceback would exit 1, which
    for ask is no status at all."""
    import sqlite3

    from .render import term
    from .store import Store, StoreError

    try:
        if cmd in READ_ONLY and path == ":memory:":
            raise StoreError("does not exist, and reading a model creates none")
        return Store(path, create=cmd not in READ_ONLY)
    except StoreError as exc:
        raise StoreError(f"--db {exc}: {term(path)}") from None
    except (OSError, sqlite3.DatabaseError) as exc:
        why = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        raise StoreError(f"--db cannot be opened as a model ({term(why)}): {term(path)}") from None


def _setup(a):
    from .pipeline import Pipeline
    from .rules import load_rules
    from .schema import FixedClock, SystemClock

    clock = FixedClock(a.now) if a.now else SystemClock()
    # The MCP server (slice 9a) gives the model it opened read-only; a command opens the file --db names.
    store = a.model if getattr(a, "model", None) is not None else _open(a.cmd, a.db)
    cluster = a.cluster or store.setting("cluster") or "lab"
    return store, Pipeline(store, load_rules(), clock, cluster), clock


def _incident(store, ref):
    hits = [i for i in store.incidents() if i["incident_id"].startswith(ref)]
    if len(hits) != 1:
        raise SystemExit(f"no single incident matches {ref!r} ({len(hits)} match)")
    return hits[0]


def run(a):
    if a.cmd == "bench":
        return _bench(a)
    if a.cmd == "prune":
        return _prune(a)
    if a.cmd == "reach":
        return _reach(a)
    if a.cmd == "forward":
        from .forward import run as forward

        return forward(a)
    if a.cmd == "serve":
        from .api import run as serve

        return serve(a)
    if a.cmd == "console":
        from .ui.server import run as console

        return console(a)
    if a.cmd == "explain" and a.provider is None:
        # explain sends the incident's data to the provider, so it never picks one itself.
        print(NO_PROVIDER, file=sys.stderr)
        return 2
    from . import render
    from .collectors import CollectorError
    from .store import StoreError

    if a.cmd == "ingest" and not any(getattr(a, option) for option in SOURCE_OPTIONS):
        raise SystemExit("ingest needs a source: --aws-export, --k8s-export, --github-export, --entra-export,"
                         " --gcp-export, --aws-iam with --aws-buckets and --aws-tags, --k8s, --ai, --github, --entra"
                         " or --gcp")
    if a.cmd == "ingest":
        from .machine import periods

        stale, wrong = periods(a.stale_after)
        if wrong:  # before the model is opened, as for any command line not understood
            print(f"codeguardian ingest: error: {wrong}", file=sys.stderr)
            return 2
    try:
        store, pipe, clock = _setup(a)
    except StoreError as exc:  # the path names no model to read, or is a link: refused, nothing changed
        if a.cmd == "ask":  # for ask, 1 is not a status: its refusals exit 2
            print(f"codeguardian ask: error: {exc}", file=sys.stderr)
            return 2
        raise SystemExit(str(exc)) from None
    if a.cmd == "ingest":
        from .machine import ingest

        try:
            return ingest(a, store, pipe, clock, _ingest, stale)
        except SystemExit:
            # A refused command line: what it wrote and did not commit (a refresh period) is taken
            # back now, not when the process ends, so a caller in the same process finds no lock.
            store.db.rollback()
            raise
    if a.cmd == "watch":
        return _watch(a, store, pipe)
    if a.cmd == "findings":
        hist = None
        if a.history:
            from .history import history

            hist = history(store, pipe.rules, clock.now())
        now = clock.now()
        if a.format == "json":
            from .machine import dumps, findings_document

            sys.stdout.write(dumps(findings_document(store, now, a.status, hist)))
        else:
            sys.stdout.write(render.findings(store, now, a.status, hist))
        # The default status is 0 whatever the sources say. --strict is for a scheduler: the
        # same notion of "not current" that ask and reach exit 2 on.
        return 2 if a.strict and any(render.not_current(store, name, now) for name in render.COLLECTORS) else 0
    if a.cmd == "incidents":
        sys.stdout.write(render.incidents(store))
        return 0
    if a.cmd == "plan":
        from .respond import plan

        sys.stdout.write(render.plan(plan(store, _incident(store, a.incident))))
        return 0
    if a.cmd in ("explain", "ask"):
        from .explain import RecordedProvider, explain

        def provider():
            if a.provider == "query":  # the MCP server's ask (slice 9a): the query its client gave, no model
                return a.query
            if a.provider == "recorded":
                return RecordedProvider(a.answer)
            from ..providers import get_provider

            try:
                return get_provider(a.provider)
            except ModuleNotFoundError as exc:  # the anthropic package is an extra the install may not have
                if exc.name != "anthropic":
                    raise
                raise NotInstalled(NO_ANTHROPIC) from None

        if a.provider == "recorded" and not a.answer:
            if a.cmd == "ask":
                print("codeguardian ask: error: --provider recorded needs --answer", file=sys.stderr)
                return 2
            raise SystemExit("--provider recorded needs --answer")
        if a.cmd == "explain":
            incident = _incident(store, a.incident)
            try:
                p = provider()
                notice = None if _stays_here(a.provider, p) else _leaving(a.provider, p)
                result = explain(store, incident, p, notice)
            except Exception as exc:  # as for ask: a failed model call, or an answer that cannot be read
                print(f"no explanation: {render.term(type(exc).__name__)}: {render.term(exc)}", file=sys.stderr)
                return 2
            sys.stdout.write(render.explanation(result))
            return 0
        from .ask import QueryError, ask, sources
        from .collectors.github import PARTS
        from .render import not_current, term

        try:
            result = ask(store, a.question, provider())
        except QueryError as exc:
            print(f"query refused: {term(exc)}", file=sys.stderr)
            return 2
        except Exception as exc:  # a failed model call, or an answer that cannot be read, is no answer
            print(f"no answer: {term(type(exc).__name__)}: {term(exc)}", file=sys.stderr)
            return 2
        # An answer from facts that may not hold now is not one to act on: "no rows" from a
        # collector that never ran would read as "none". Nor is one from a GitHub list that could
        # not be read: the model holds none of its entries to mark. Nor is one from a Google Cloud
        # allow policy that could not be read: the model holds none of its grants, or old ones.
        held = [line for name in sources(result["query"]) for line in not_current(store, name, clock.now())]
        held += [_forms_line(u) for u in result["unread_forms"]]
        held += [_policy_line(u) for u in result["unread_policies"]]
        held += [f"the members of the group {_group_name(u)} could not be read in the last snapshot, and"
                 + (" whether it holds a privileged role is not known, so the answer may leave out who holds a role"
                    " through it" if u["roles"] is None else
                    f" it holds {', '.join(u['roles'])}, so the answer may leave out who holds them through it")
                 for u in result["unread_members"]]
        held += [f"the {PARTS[u['part']]} of {_repository_name(store, u['repository'])} could not be read in the"
                 " last snapshot, so the answer may leave some out" for u in result["unread_lists"]]
        for line in held:
            print(f"note: {term(line)}")
        if held:
            print("note: the answer below rests on facts that may not hold now, so it counts as not evaluated")
        sys.stdout.write(render.answer(result))
        # "Not an answer" (a query that cannot match anything) is not one to act on either, nor
        # one with a row whose filtered attr the model does not know.
        return 2 if held or result["cannot_match"] or result["not_evaluated"] else 0
    return 1


class NotInstalled(RuntimeError):
    """A provider whose package this install does not have."""


NO_ANTHROPIC = ("the anthropic provider needs the anthropic package, which is not installed: install"
                " codeguardian[anthropic], or use --provider ollama or recorded")
NO_PROVIDER = ("codeguardian explain: error: --provider is required, one of: recorded (replays a saved answer;"
               " nothing leaves this machine), ollama (the incident's data goes to OLLAMA_HOST, which is this"
               " machine unless it is set to another or a proxy is set for it), anthropic (the incident's data"
               " goes to the Claude API)")


def _stays_here(name, provider):
    """Whether the input stays on this machine: a recorded answer sends nothing, and Ollama
    keeps it here only when its host is a loopback address that the request reaches without
    a proxy. Anything else leaves."""
    if name == "recorded":
        return True
    if name == "ollama":
        host = getattr(provider, "host", None)
        return _loopback(host) and _proxy(host) is None
    return False


def _proxy(url):
    """The proxy that urlopen sends a request for this URL to, or None when it goes straight
    to the host. Its ProxyHandler takes the proxy for the URL's scheme from getproxies() (the
    *_proxy variables, and on macOS the system's settings) unless proxy_bypass() exempts the
    host (no_proxy). This asks the same two, so a proxy on localhost's way is not missed."""
    try:
        request = urllib.request.Request(url)
    except (AttributeError, TypeError, ValueError):  # urlopen cannot send it anywhere
        return None
    proxy = urllib.request.getproxies().get(request.type)
    if not proxy or (request.host and urllib.request.proxy_bypass(request.host)):
        return None
    return proxy


def _where(url):
    """The host and port of a URL, for the notice: never the user name or password that a
    proxy setting or OLLAMA_HOST can carry."""
    try:
        parts = urlsplit(url if "//" in url else "//" + url)
        host, port = parts.hostname, parts.port
    except (TypeError, ValueError):
        host = None
    if not host:
        return "a host that cannot be read"
    host = f"[{host}]" if ":" in host else host
    return host if port is None else f"{host}:{port}"


def _loopback(url):
    """Whether a URL names this machine: the host localhost or a loopback address. A host that
    cannot be read does not."""
    try:
        host = urlsplit(url).hostname
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except (TypeError, ValueError):
        return False


def _leaving(name, provider):
    """The notice explain prints before an input leaves this machine, counted from that input.
    It says to whom: the provider and, for Ollama, its host and the proxy on the way, if any."""
    to = name
    if name == "ollama":
        host = getattr(provider, "host", None)
        to = f"ollama at {_where(host)}"
        proxy = _proxy(host)
        if proxy:
            to += f", through the proxy {_where(proxy)}"

    def notice(user):
        from .explain import sent
        from .render import term

        n = sent(user)
        print(f"notice: explain is about to send this incident's data off this machine, to the provider {term(to)}:"
              f" {n['findings']} findings, {n['entities']} entities and {n['timeline']} timeline events,"
              f" {n['bytes']} bytes in all", file=sys.stderr, flush=True)
    return notice


# term() keeps the first 500 characters of a note. The note on a list that could not be read
# puts the repository's name before its own words, so a longer name would push the words out
# and the note would end in text from the environment. The name is cut first.
NOTE_NAME_LIMIT = 300


def _repository_name(store, rid):
    """A repository's name as GitHub gives it, for a note, cut to NOTE_NAME_LIMIT characters;
    its entity ID if the model holds no name. The name is the environment's text: the caller
    escapes it."""
    e = store.entity(rid)
    name = e["attrs"].get("name") if e else None
    return (name if isinstance(name, str) else rid)[:NOTE_NAME_LIMIT]


def _group_name(u):
    """An Entra ID group for a note: its name quoted and cut (a display name need not be unique,
    and may hold anything), then its ID, as the collector names it on the tenant. The note puts
    the name before its own words, so a long name is cut to keep them. The caller escapes it."""
    from .collectors.github import _shown

    return f"{_shown(u['name'])} ({u['group'].split(':', 2)[2]})"


def _policy_line(u):
    """The note for a Google Cloud bucket or service account whose own allow policy an answer
    cannot rest on (ask.unread_policies, slice 10b). The name is the environment's text, cut by
    the collector's rule so that the words after it stay inside what term() keeps; the caller
    escapes it. A resource with no mark (written before the slice) is not said to have failed."""
    if u["policy_unread"] is None:
        return (f"whether the allow policy of {u['name']} was read in the last snapshot is not known (the model"
                " holds no mark for it), so the answer may leave out who holds a role on it")
    return (f"the allow policy of {u['name']} could not be read in the last snapshot, so the answer may leave out"
            " who holds a role on it, and may list a grant kept from an earlier read")


def _forms_line(u):
    """The note for a Google Cloud project, bucket or service account whose allow policy binds a
    member of a form the collector does not read (ask.unread_forms, slice 10d). The name is cut
    as _policy_line's is; the caller escapes it. A resource with no mark (written before the
    slice) is not said to bind one. Each line, with the longest name written whole (a service
    account's email of 300 characters), stays within the 500 characters that the terminal's
    escape keeps, so it keeps its last words (review of slice 10d)."""
    if u["forms_unread"] is None:
        return (f"whether the allow policy of {u['name']} binds a member of a form the collector does not read is not"
                " known (the model holds no mark for it), so the answer may leave out who holds a role on it")
    return (f"the allow policy of {u['name']} binds a role to a member of a form the collector does not read, so the"
            " answer leaves out who holds that role through it; findings names it under POST-GCP-006")


def _estate_named(m, kind):
    """The estate an export's manifest names (m is the manifest), or None. An AWS export of an
    account with no role, user, group or policy of its own names none, and a name that is empty
    or not text that can be written names none either (slice 10c): manifest.read refuses it."""
    from .collectors import manifest

    return manifest.named(m, kind)


def _ingest(a, store, pipe, clock, outcomes=None):
    """outcomes, when given, takes what became of each export whose manifest could not be read:
    no job runs for it, so `ingest --format json` learns it here (slice 8h's review)."""
    import ipaddress

    from .collectors import CollectorError, manifest
    from .pipeline import SNAPSHOT_ORDER
    from .render import not_current, term

    if a.outside_source:
        for cidr in a.outside_source:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                raise SystemExit(f"--outside-source {term(cidr)} is not an address range") from None
        pipe.outside = tuple(a.outside_source)

    aws = (a.aws_iam, a.aws_buckets, a.aws_tags)
    if any(aws) and not all(aws):
        raise SystemExit("--aws-iam, --aws-buckets and --aws-tags go together")
    if a.aws_export and any(aws):
        raise SystemExit("use --aws-export or the --aws-* files, not both")
    if a.k8s_export and a.k8s:
        raise SystemExit("use --k8s-export or --k8s, not both")
    if a.github_export and a.github:
        raise SystemExit("use --github-export or --github, not both")
    if a.entra_export and a.entra:
        raise SystemExit("use --entra-export or --entra, not both")
    if a.gcp_export and a.gcp:
        raise SystemExit("use --gcp-export or --gcp, not both")
    jobs, errors, refused = [], [], []
    for kind, directory, source in (("k8s", a.k8s_export, "k8s.state"), ("aws", a.aws_export, "aws.state"),
                                    ("github", a.github_export, "github.state"),
                                    ("entra", a.entra_export, "entra.state"), ("gcp", a.gcp_export, "gcp.state")):
        if not directory:
            continue
        try:
            paths, m = manifest.read(directory, kind)
        except CollectorError as exc:
            # A manifest that names another estate than the one the model holds refuses its
            # export though a file of it is missing or changed: it is not this estate's failure.
            reason = pipe._other_estate(source, _estate_named(getattr(exc, "manifest", None) or {}, kind))
            if reason is not None:
                refused.append((source, "estate", reason))
                if outcomes is not None:
                    outcomes[source] = ("refused", "estate", reason)
                continue
            store.record_source(source, False, clock.now(), str(exc))
            errors.append(str(exc))
            if outcomes is not None:
                outcomes[source] = ("failed", None, str(exc))
            continue
        if kind == "k8s":
            if a.cluster and a.cluster != m["cluster"]:
                raise SystemExit(f"--cluster {term(a.cluster)} does not match the export's cluster"
                                 f" {term(m['cluster'])}")
            # The pipeline keeps the name as the default only if it applies the snapshot.
            pipe.cluster = m["cluster"]
            jobs.append({"k8s": paths["k8s"], "at": m["exported_at"]})
        elif kind == "github":
            jobs.append({"github": paths["github"], "at": m["exported_at"]})
            print(f"GitHub export of {term(m['owner'])} taken at {m['exported_at']}")
            for repo, parts in sorted((m.get("not_evaluated") or {}).items()):
                for part, code in sorted(parts.items()):
                    print(f"repository {term(repo)}: {term(part)} not read ({term(code)}); shown as not evaluated")
        elif kind == "gcp":
            jobs.append({"gcp": paths["gcp"], "at": m["exported_at"]})
            print(f"Google Cloud export of project {term(m['project_id'])} taken at {m['exported_at']}")
            for what, code in sorted((m.get("not_evaluated") or {}).items()):
                print(f"{term(what)} not read ({term(code)}); shown as not evaluated")
        elif kind == "entra":
            jobs.append({"entra": paths["entra"], "at": m["exported_at"]})
            print(f"Entra ID export of tenant {term(m['tenant_id'])} taken at {m['exported_at']}")
            for item, code in sorted((m.get("not_evaluated") or {}).items()):
                print(f"{term(item)} not read ({term(code)}); shown as not evaluated")
        else:
            jobs.append({"aws": (paths["iam"], paths["buckets"], paths["tags"]), "at": m["exported_at"]})
            print(f"AWS export of account {term(m.get('account_id'))} taken at {m['exported_at']}")
            for bucket, code in sorted((m.get("not_evaluated") or {}).items()):
                print(f"bucket {term(bucket)}: tags not read ({term(code)}); shown as not evaluated")
        # The estate the manifest names, which the pipeline checks against the one the model holds.
        jobs[-1]["identities"] = {source: _estate_named(m, kind)}
    typed = {"aws": aws if all(aws) else None, "k8s": a.k8s, "ai": a.ai, "github": a.github, "entra": a.entra,
             "gcp": a.gcp}
    if any(typed.values()):
        jobs.append({**typed, "at": a.at and _ts(a.at)})
    opened = resolved = 0
    stale, noted = bool(errors), []
    for job in jobs:
        try:
            changes = pipe.snapshot(**job)
        except CollectorError as exc:
            errors.append(str(exc))
            stale = stale or getattr(exc, "marked_stale", True)
            changes = getattr(exc, "changes", None) or {"opened": [], "resolved": [], "refused": [], "unchanged": [],
                                                        "applied": [], "unchecked": []}
        opened, resolved = opened + len(changes["opened"]), resolved + len(changes["resolved"])
        refused += changes["refused"]
        for name, line in changes["unchecked"]:  # the pipeline escaped and cut the name in the line
            print(f"note: {name}: {line}")
        for name in [n for n in SNAPSHOT_ORDER if n in changes["unchanged"] or n in changes["applied"]]:
            repeat = name in changes["unchanged"]
            if repeat:
                print(f"{name}: this snapshot is already in the model; nothing changed")
            # A repeat proves nothing new, and an applied snapshot does not make its source
            # current: when the source failed, is stale or holds a conflict, the model's facts
            # may not hold now, as findings says. A backfill past its refresh period counts.
            held = not_current(store, name, clock.now())
            for line in held:
                print(f"note: {term(line)}")
            if held:
                print(f"note: sending this snapshot again does not show that the facts of {name} still hold" if repeat
                      else f"note: {name} was applied, but its facts may not hold now")
                noted.append(name)
    store.commit()
    for name, verdict, reason in refused:
        print(f"snapshot refused: {name}: {term(reason, REFUSAL_LIMIT)}; nothing changed", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"collector failed: {term(e, 1000)}", file=sys.stderr)
        if stale:
            print("its facts are now marked stale; nothing it wrote before was deleted", file=sys.stderr)
        return 2
    print(f"opened {opened}, resolved {resolved} findings")
    if not noted and any(verdict == "estate" for _, verdict, _ in refused):
        return ESTATE_EXIT
    return 2 if noted else 3 if refused else 0


def _stale_after(text):
    from .machine import stale_after

    return stale_after(text)


def _port_number(text):
    import argparse

    value = int(text)
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError(f"{value} is not a port number (1 to 65535)")
    return value


def _reach(a):
    """Exit REACH_EXIT[answer], or NO_ANSWER with the reason on stderr when there is no
    answer to give. An error escaping here would exit 1, which reads as "denied"."""
    from .collectors.k8s import SOURCE as K8S
    from .netpol import pod_to_pod
    from .render import not_current, term
    from .schema import entity_id

    try:
        store, pipe, clock = _setup(a)
        ids = []
        for ref in (a.src, a.dst):
            if ref.count("/") != 1 or not all(ref.split("/")):
                print(f"no answer: {term(ref)}: give a pod as NAMESPACE/NAME", file=sys.stderr)
                return NO_ANSWER
            pid = entity_id("pod", f"{pipe.cluster}/{ref}")
            if store.entity(pid) is None:
                print(f"no answer: pod {term(ref)} is not in the model (cluster {term(pipe.cluster)})", file=sys.stderr)
                return NO_ANSWER
            ids.append(pid)
        answer, notes = pod_to_pod(store, ids[0], ids[1], a.port, a.protocol)
        # The model's Kubernetes facts may not hold now: reach still prints the answer the
        # last good snapshot gives, but exits as not evaluated, so a script never reads an
        # old "denied" as safe.
        held = not_current(store, K8S, clock.now())
    except Exception as exc:  # any failure is "no answer", never an answer
        print(f"no answer: {term(type(exc).__name__)}: {term(exc)}", file=sys.stderr)
        return NO_ANSWER
    for line in held:
        print(f"note: {term(line)}")
    if held:
        print("note: the answer below is the one the last good snapshot of k8s.state gives; it may not hold now,"
              " so it counts as not evaluated")
    print(f"{answer}: {term(a.src)} -> {term(a.dst)} on {a.protocol} {a.port}")
    for n in notes:
        print(f"  note: {term(n)}")
    print("  this assumes the cluster's network plugin enforces NetworkPolicy; the model cannot see that")
    code = REACH_EXIT.get(answer, NO_ANSWER)
    return REACH_EXIT["not evaluated"] if held and code != NO_ANSWER else code


def _ts(value):
    from .schema import ts

    return ts(value)


def _decoded(line):
    """A whole line of a file as text. A byte that is not UTF-8 is kept as an escape, which
    the event parser replaces, so one such byte costs neither the record nor the feed."""
    return line.decode("utf-8", "surrogateescape") if isinstance(line, bytes) else line


def _lines(path, follow):
    """Each line of the input. A line is passed on once its newline is there, as a writer
    can be caught half-way through one when watch follows a file; a last line with no
    newline is passed on at the end of an input that is not followed. A file is read as
    bytes and decoded a whole line at a time, as the writer can also be caught half-way
    through a character."""
    stream = sys.stdin if path == "-" else open(path, "rb")
    newline = b"\n" if stream is not sys.stdin else "\n"
    part = newline[:0]
    try:
        while True:
            line = stream.readline()
            if line:
                part += line
                if part.endswith(newline):
                    whole, part = part, newline[:0]
                    yield _decoded(whole)
            elif follow and path != "-":
                time.sleep(0.5)
            else:
                last, part = part, newline[:0]
                if last:
                    yield _decoded(last)
                return
    finally:
        if part:
            print("note: the last line had no newline yet, so it was not read", file=sys.stderr)
        if stream is not sys.stdin:
            stream.close()


def _watch(a, store, pipe):
    from ..render import safe
    from .render import term

    seen = dup = bad = 0
    try:
        for line in _lines(a.input, a.follow):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except ValueError as exc:  # not JSON, or a number of more digits than Python reads
                bad += 1
                print(f"skipped a line that is not JSON: {exc}", file=sys.stderr)
                continue
            except RecursionError:
                bad += 1
                print("skipped a line of JSON nested too deep to read", file=sys.stderr)
                continue
            r = pipe.process(raw)
            seen += 1
            if r["status"] == "duplicate":
                dup += 1
                continue
            if r["status"] == "unparseable":
                bad += 1
                print(f"skipped a record: {safe(r['error'])}", file=sys.stderr)
                continue
            for verb in ("opened", "resolved", "alerts"):
                for fid in r[verb]:
                    f = store.finding(fid)
                    print(f"{safe(r['action'], 120)}: {verb[:-1] if verb == 'alerts' else verb} {f['rule_id']}"
                          f" {fid} {safe(f['title'], 160)}")
            sys.stdout.flush()
    except KeyboardInterrupt:
        pass
    except OSError as exc:  # the input could not be opened or read: one line, not a traceback
        print(f"--input cannot be read ({term(exc.strerror or exc)}): {term(a.input)}", file=sys.stderr)
        print(f"records read {seen}, duplicates {dup}, skipped {bad}", file=sys.stderr)
        return 1
    print(f"records read {seen}, duplicates {dup}, skipped {bad}", file=sys.stderr)
    return 0


PRUNE_MISSING = "does not exist, and prune creates none"


def _prune(a):
    """prune: a verb that writes, under the rules of ingest (slice 8f): an older model is brought
    up to date, a newer one refused, and the change is one transaction. A dry run only reads."""
    import sqlite3

    from . import prune
    from .render import term
    from .schema import FixedClock, SystemClock, later_than_now, ts
    from .store import Store, StoreError

    try:
        now = (FixedClock(a.now) if a.now else SystemClock()).now()
    except (TypeError, ValueError):  # as --before: one line, and nothing changed
        raise SystemExit(f"--now {term(a.now)} is not an RFC 3339 time; nothing was changed") from None
    before = None
    if a.before is not None:
        try:
            before = ts(a.before)
        except (TypeError, ValueError):
            raise SystemExit(f"--before {term(a.before)} is not an RFC 3339 time; nothing was changed") from None
        if later_than_now(before, now):
            # Every snapshot is dated before it, so the history would start where nothing is known yet.
            raise SystemExit(f"--before {before} is later than now ({now}); nothing was changed")
    try:
        if a.db == ":memory:":
            raise StoreError(PRUNE_MISSING)
        store = Store(a.db, create=False, write=not a.dry_run, missing=PRUNE_MISSING)
    except StoreError as exc:
        raise SystemExit(f"--db {exc}: {term(a.db)}") from None
    except (OSError, sqlite3.DatabaseError) as err:  # a directory, or a file that is not SQLite: as _open says it
        why = err.strerror if isinstance(err, OSError) and err.strerror else str(err)
        raise SystemExit(f"--db cannot be opened as a model ({term(why)}): {term(a.db)}") from None
    try:
        if a.dry_run:
            for line in prune.lines(prune.plan(store, before)):
                print(line)
            print(f"dry run: nothing was changed; the file is {prune.size(a.db)} bytes")
            return 0
        first = prune.size(a.db)
        try:
            p, vacuum, held = prune.prune(store, before)
        except sqlite3.OperationalError as exc:  # another command holds the write lock
            raise SystemExit(f"--db could not be pruned ({term(exc)}); nothing was changed: {term(a.db)}") from None
        for line in prune.lines(p):
            print(line)
        last = prune.size(a.db)
        if vacuum == "ran":
            print(f"done: the file was {first} bytes and is {last} bytes (VACUUM ran)")
        elif vacuum is None:
            print(f"done: the file was {first} bytes and is {last} bytes (it held no free space to give back)")
        else:
            print(f"done: the file was {first} bytes and is {last} bytes; it was not made smaller, as VACUUM could"
                  f" not run ({term(vacuum)}); what was removed is overwritten with zeros where it lay, but the file's"
                  " free space may still hold copies of it until VACUUM runs: run prune again")
        if held:
            print("note: another command has the file open, so its write-ahead log could not be folded in: the file"
                  " on disk may hold what was removed, and keeps its size, until that command lets go of it")
        return 0
    finally:
        store.close()


def _bench(a):
    from . import correlate
    from .gen import bench, generate
    from .pipeline import Pipeline
    from .rules import load_rules
    from .schema import FixedClock
    from .store import StoreError

    # The chain fixture lives in the source tree, not in the package, so an installed bench needs
    # --fixtures. Checked before the --db file is made, so a missing fixture writes nothing.
    fx = Path(a.fixtures) if a.fixtures else FIXTURES
    missing = [name for name in BENCH_FILES if not (fx / name).is_file()]
    if missing:
        from .render import term

        print(f"codeguardian bench: error: no chain fixture at {term(fx)} (missing {', '.join(missing)}); pass"
              " --fixtures with the fixtures/chain directory of the source tree", file=sys.stderr)
        return 2
    db = a.db or str(Path(tempfile.mkdtemp(prefix="codeguardian-bench-")) / "bench.db")
    try:
        store = _open("bench", db)
    except StoreError as exc:  # refused before anything is written, --write-events included
        raise SystemExit(str(exc)) from None
    lines = generate((fx / "events" / "chain.ndjson").read_text(encoding="utf-8").splitlines(), a.events, a.seed)
    if a.write_events:
        Path(a.write_events).write_text("".join(lines), encoding="utf-8")
    pipe = Pipeline(store, load_rules(), FixedClock("2026-11-14T10:30:00Z"))
    pipe.snapshot(aws=(fx / "aws" / "iam.json", fx / "aws" / "s3-buckets.json", fx / "aws" / "s3-tags.json"),
                  k8s=fx / "k8s" / "state.json", ai=fx / "ai" / "inventory.json", at="2026-11-14T09:00:00.000000Z")
    result = bench(pipe, lines)
    chain_incident = next((i for i in store.incidents()
                           if any(store.finding(f)["rule_id"] == "DET-AI-001" for f in i["finding_ids"])), None)
    result.update(
        seed=a.seed, noise_events=a.events, chain_events=len(lines) - a.events,
        store=f"SQLite file on disk ({db}), WAL, one commit per event",
        machine=f"{platform.machine()} {platform.processor() or ''} {platform.platform()}".strip(),
        python=platform.python_version(),
        path_findings={f["status"]: 1 for f in store.findings(rule_id="PATH-AI-001")},
        chain_incident_rules=sorted({store.finding(f)["rule_id"] for f in chain_incident["finding_ids"]})
        if chain_incident else [],
        chain_incident_timeline_events=len(correlate.timeline(store, chain_incident)) if chain_incident else 0,
        incidents=len(store.incidents()), counters=store.counters(),
        note="Pipeline time only. It does not include the source's own delivery delay; CloudTrail delivers"
             " records minutes after the call.",
    )
    print(json.dumps(result, indent=2))
    return 0
