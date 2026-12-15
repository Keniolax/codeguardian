"""Output for programs (slice 8h): `findings --format json`, `ingest --format json`, and the
`--stale-after` setting of `ingest`.

The rule for the JSON is the one for the text: nothing the text says may be missing. A source
that never ran, failed, is stale or holds a conflict; a list the collector could not read; a
note on a finding; a record held undecided; a refused snapshot: each is a field, so a program
never reads "clean" where the text says "not known". Values are the model's own, not escaped
or cut as the text's are, and json.dumps writes every character that is not ASCII as an
escape, so a hostile name cannot break the document or a terminal it is printed on.
"""

import argparse
import contextlib
import io
import json
import re
import sys

from . import render
from .schema import (ESTATE, FINDINGS_SCHEMA, INGEST_SCHEMA, STALE_AFTER_MAX_SECONDS, STALE_AFTER_MIN_SECONDS,
                     TOOL_VERSION)
from .store import SCHEMA_VERSION

FINDING_FIELDS = ("finding_id", "kind", "rule_id", "rule_version", "severity", "title", "primary_entity", "entities",
                  "path", "events", "first_seen", "last_seen", "status", "frameworks", "notes")

# A finding's notes are free text written by many rules and collectors. Each note is put under
# one mark by its words, in this order: "stale" (the prefix posture.py and paths.py write), "kept"
# (a value kept from an earlier read), "not_evaluated" (something not read, not known or not
# evaluated), else "other". "other" is a note these words do not place: a program that must not
# miss a gap reads it too. The notes field itself is always whole.
STALE_PREFIX = "stale: "
KEPT_WORDS = ("kept from an earlier read", "the model keeps")
NOT_EVALUATED_WORDS = ("not evaluated", "not known", "not read", "could not be read", "not in the data",
                       "not in the model", "does not hold", "not listed", "deeper than")
MARKS = ("stale", "kept", "not_evaluated", "other")

DURATION = re.compile(r"([0-9]{1,7})([smhd])")
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def dumps(doc):
    """One JSON document: keys sorted, every character outside ASCII escaped, and <, > and &
    too, so a page that shows the document cannot read a value as markup. The three occur only
    inside strings, where the escape reads back as the same character."""
    text = json.dumps(doc, sort_keys=True, ensure_ascii=True, indent=2)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026") + "\n"


def mark(note):
    """The one mark a finding's note goes under (see MARKS)."""
    if note.startswith(STALE_PREFIX):
        return "stale"
    words = note.lower()
    if any(w in words for w in KEPT_WORDS):
        return "kept"
    if any(w in words for w in NOT_EVALUATED_WORDS):
        return "not_evaluated"
    return "other"


def marks(notes):
    out = {m: [] for m in MARKS}
    for n in notes:
        out[mark(n)].append(n)
    return out


def conflicts(store, name):
    """The snapshots refused as conflicts that make a source not current: those taken at or
    after its last good run, as render.not_current reads them."""
    last = (store.source(name) or {}).get("last_success") or ""
    return [{"source": r["source"], "at": r["at"], "status": r["status"]}
            for r in store.snapshots(statuses=("conflict",)) if r["source"] == name and r["at"] >= last]


def source_entry(store, name, now):
    s = store.source(name)
    period = store.refresh_period(name)
    change = store.change_later_than_now(name, now)
    state = render.source_state(s, now, period, change)
    held = conflicts(store, name)
    if state == "current" and held:
        state = "conflict"
    return {
        "name": name, "state": state, "current": state == "current",
        "status": s and s["status"], "last_success": s and s["last_success"], "last_attempt": s and s["last_attempt"],
        "error": s and s["error"], "refresh_seconds": period,
        "estate_kind": ESTATE.get(name), "estate": store.setting(f"identity:{name}"),
        # The lists of the last snapshot that could not be read, which the text adds to the
        # source's line. A source that never ran has none to show.
        "not_evaluated": json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else [],
        "conflicts": held,
        # The time of the newest IAM change record applied to its facts, when it is dated later
        # than now (slice 8n): the time the text's NOT CURRENT line names. Else null.
        "change_later_than_now": change,
    }


def _cause(store, cause):
    kind, key, _ = cause
    ev = store.event(key) if kind == "record" and key else None
    return {"kind": kind, "key": key, "action": ev["action"] if ev else None}


def findings_document(store, now, status=None, history=None):
    """What `findings` prints, as one document (render.findings is the text)."""
    sources = [source_entry(store, name, now) for name in render.COLLECTORS]
    counts = store.counters()
    held = {}
    for h in store.held():
        held[h["rule_id"]] = held.get(h["rule_id"], 0) + 1
    changes = {k: int(counts.get(k, 0)) for k in render.CHANGE_COUNTERS}
    changes["model_change_role_not_in_model"] = len(store.model_changes(status="pending"))
    doc = {
        "schema": FINDINGS_SCHEMA, "tool_version": TOOL_VERSION, "generated_at": now,
        "model": {"schema_version": SCHEMA_VERSION,
                  "estates": {name: store.setting(f"identity:{name}") for name in ESTATE}},
        "filter": {"status": status, "history": history is not None},
        "sources": sources,
        # The test --strict exits 2 on: every source current, no conflict at or after its last run.
        "sources_current": all(s["current"] for s in sources),
        "findings": [{**{k: f[k] for k in FINDING_FIELDS}, "marks": marks(f["notes"])}
                     for f in store.findings(status=status)],
        "not_evaluated": {
            "events_actor_null": int(counts.get("events_actor_null", 0)),
            "held": [{"rule_id": r, "records": n} for r, n in sorted(held.items())],
            "model_changes": changes,
        },
        "snapshots_refused": [{"source": s["source"], "at": s["at"], "status": s["status"]}
                              for s in store.snapshots(statuses=("older", "conflict"))],
        "history": None,
    }
    if history is not None:
        doc["history"] = [{"finding": {k: e["finding"][k] for k in ("finding_id", "rule_id", "title", "path")},
                           "changes": [{"time": c["time"], "change": c["change"], "cause": _cause(store, c["cause"])}
                                       for c in e["changes"]]}
                          for e in history]
    return doc


# --- --stale-after ---------------------------------------------------------------------------

def stale_after(text):
    """argparse type of --stale-after: SOURCE=DURATION, as (source, seconds). Any error is
    argparse's, so the command exits 2 before the model is opened."""
    name, _, value = text.partition("=")
    if name not in render.COLLECTORS:
        raise argparse.ArgumentTypeError(f"{render.term(name, 100)} is not a source; give one of"
                                         f" {', '.join(render.COLLECTORS)}, as SOURCE=DURATION")
    m = DURATION.fullmatch(value)
    if m is None:
        raise argparse.ArgumentTypeError(f"{render.term(value, 100)} is not a duration; give a whole number and"
                                         " a unit, s, m, h or d, such as 90m, 6h or 2d")
    seconds = int(m[1]) * UNITS[m[2]]
    if not STALE_AFTER_MIN_SECONDS <= seconds <= STALE_AFTER_MAX_SECONDS:
        raise argparse.ArgumentTypeError(
            f"{render.term(value, 100)} is outside the periods a source may have, from"
            f" {render.period_text(STALE_AFTER_MIN_SECONDS)} to {STALE_AFTER_MAX_SECONDS // 86400} d")
    return name, seconds


def periods(given):
    """The --stale-after values as a dict, or the error line when one source is named twice:
    two periods for one source in one command are a mistake, not a choice of the last."""
    out = {}
    for name, seconds in given or []:
        if name in out:
            return None, f"--stale-after names {name} twice"
        out[name] = seconds
    return out, None


# --- ingest ----------------------------------------------------------------------------------

JOB_SOURCES = {"aws": "aws.state", "k8s": "k8s.state", "ai": "ai.inventory", "github": "github.state",
               "entra": "entra.state"}
JOB_SOURCES["gcp"] = "gcp.state"
# The export options of ingest and the source each fills.
EXPORT_SOURCES = {"aws_export": "aws.state", "k8s_export": "k8s.state", "github_export": "github.state",
                  "entra_export": "entra.state"}
EXPORT_SOURCES["gcp_export"] = "gcp.state"


class Recorder:
    """Watches one ingest: wraps the pipeline's snapshot to keep, for each job, the sources it
    named, what became of them, and the finding IDs it opened and resolved. A finding opened
    that the model held before the job (resolved) was reopened."""

    def __init__(self, store, pipe):
        self.store, self.jobs = store, []
        # What ingest did with each export whose manifest could not be read (cli._ingest fills it).
        self.manifests = {}
        snapshot = pipe.snapshot

        def recorded(**job):
            known = {f["finding_id"] for f in store.findings()}
            entry = {"sources": [JOB_SOURCES[k] for k in JOB_SOURCES if job.get(k) is not None], "known": known,
                     "changes": None, "error": None}
            self.jobs.append(entry)
            try:
                entry["changes"] = snapshot(**job)
            except Exception as exc:
                entry["changes"], entry["error"] = getattr(exc, "changes", None), str(exc)
                raise
            return entry["changes"]

        pipe.snapshot = recorded

    def ids(self):
        """The finding IDs the run opened, resolved and reopened, each list sorted. A finding that
        two jobs of one run changed is named once for each change."""
        opened, resolved, reopened = [], [], []
        for j in self.jobs:
            c = j["changes"] or {}
            opened += c.get("opened", [])
            resolved += c.get("resolved", [])
            reopened += [fid for fid in c.get("opened", []) if fid in j["known"]]
        return sorted(opened), sorted(resolved), sorted(reopened)

    def lines(self):
        """The lines the text adds after what ingest printed before slice 8h."""
        opened, resolved, reopened = self.ids()
        # "opened:" and not "opened ", so a script that reads the count line finds only it.
        return ([f"opened: {fid}" + (" (reopened)" if fid in reopened else "") for fid in opened]
                + [f"resolved: {fid}" for fid in resolved])

    def sources(self, a, now):
        """Each source the command named, in the order findings lists them, with what became of
        it: applied, unchanged (already in the model), refused (with the reason) or failed (with
        the collector's error; one job's errors come as one text)."""
        out = {}
        for option, name in EXPORT_SOURCES.items():
            if getattr(a, option) and not any(name in j["sources"] for j in self.jobs):
                # An export whose manifest could not be read: no job ran for it. ingest refused it
                # for its estate when the manifest names another one (slice 8c's review), else it
                # recorded the source as failed with the reason.
                result, verdict, reason = self.manifests.get(name) or (
                    "failed", None, (self.store.source(name) or {}).get("error"))
                out[name] = {"result": result, "reason": reason, "verdict": verdict}
        for j in self.jobs:
            c = j["changes"] or {}
            refused = {name: (verdict, reason) for name, verdict, reason in c.get("refused", [])}
            for name in j["sources"]:
                if name in c.get("applied", []):
                    out[name] = {"result": "applied", "reason": None}
                elif name in c.get("unchanged", []):
                    out[name] = {"result": "unchanged", "reason": None}
                elif name in refused:
                    out[name] = {"result": "refused", "reason": refused[name][1], "verdict": refused[name][0]}
                else:
                    out[name] = {"result": "failed", "reason": j["error"]}
        entries = []
        for name in render.COLLECTORS:
            if name in out:
                held = render.not_current(self.store, name, now)
                entries.append({"name": name, "verdict": None, **out[name], "current": not held, "not_current": held,
                                "refresh_seconds": self.store.refresh_period(name)})
        return entries


def ingest(a, store, pipe, clock, run, set_periods):
    """Run ingest (run is cli._ingest) as the text does, then add what slice 8h adds: in text,
    a line for each finding opened and resolved, and one for each refresh period set; in JSON,
    one document in place of all of stdout. stderr is the same in both."""
    recorder = Recorder(store, pipe)
    for name, seconds in set_periods.items():
        # Written before any snapshot, so its findings' stale marks use it; committed with the
        # run, so a refused command line leaves the model as it was.
        store.set_setting(f"refresh:{name}", str(seconds))
    if a.format == "text":
        code = run(a, store, pipe, clock, recorder.manifests)
        for line in recorder.lines() + _period_lines(set_periods):
            print(line)
        return code
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run(a, store, pipe, clock, recorder.manifests)
    except BaseException:
        # A refusal (exit 1): no document. What the text would have printed goes to stderr.
        sys.stderr.write(out.getvalue() + err.getvalue())
        raise
    sys.stderr.write(err.getvalue())
    opened, resolved, reopened = recorder.ids()
    now = clock.now()
    sys.stdout.write(dumps({
        "schema": INGEST_SCHEMA, "tool_version": TOOL_VERSION, "generated_at": now, "exit_status": code,
        "sources": recorder.sources(a, now), "opened": opened, "resolved": resolved, "reopened": reopened,
        "refresh_set": set_periods,
        "lines": out.getvalue().splitlines(), "errors": err.getvalue().splitlines(),
    }))
    return code


def _period_lines(set_periods):
    return [f"refresh period of {name} set to {render.period_text(seconds)}; the model keeps it for later commands"
            for name, seconds in set_periods.items()]
