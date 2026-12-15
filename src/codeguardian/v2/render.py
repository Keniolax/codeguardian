"""Text output for people. Every string that came from the environment or the model goes
through safe(): v1's, which escapes Markdown and HTML and breaks links and @-mentions, after
every character that is not printable is removed, since this output goes to a terminal.
Entity IDs are escaped too: they carry names an attacker may have chosen. Rule IDs,
hex IDs, severities and normalised times are produced by this code and printed as they are.

The one exception is a response plan's commands and manifest. Escaping would corrupt
them, so respond.py instead accepts only values that match strict patterns, and quotes
them for the shell.
"""

import json

from ..render import safe as markdown_safe
from . import respond
from .schema import ESTATE, ESTATE_LIMIT, FUTURE_MARGIN_TEXT, REFRESH_SECONDS, later_than_now, seconds_between
from .correlate import all_entities, members, timeline
from .store import JOURNAL_START

COLLECTORS = ("aws.state", "k8s.state", "ai.inventory", "github.state", "entra.state")
COLLECTORS += ("gcp.state",)  # Google Cloud (slice 10a)
# How much of one finding note is shown. The longest note, a deploy gate's text (oidc.py),
# holds a trust subject, a name and a repository name, each cut, then its reason.
NOTE_LIMIT = 1500
CHANGE_COUNTERS = {
    "model_change_role_not_in_model": "IAM change records for a role the model does not hold (not applied)",
    "model_change_not_evaluated": "IAM change records that could not be ordered (role marked not evaluated)",
    "model_change_superseded": "IAM change records older than a change already applied to the same policy",
    "model_change_older_than_model": "IAM change records older than the snapshot that confirmed the role",
}


def safe(text, limit=1500):
    """v1's safe(), with every character that is not printable removed first, as term()
    escapes them. Whitespace stays, and v1 folds it into single spaces. v1 removes the C0
    controls and the bidi overrides but keeps C1 (U+0080 to U+009F) and format characters
    such as U+200F. In ECMA-48, U+009B is CSI, the same as ESC [."""
    return markdown_safe("".join(c for c in str(text) if c.isprintable() or c.isspace()), limit)


def term(text, limit=500):
    """Text from the environment, made safe for one terminal line: every character that is
    not printable (newline, escape, bidi controls) is shown as an escape, so a value cannot
    break a line, forge one, or send terminal control codes."""
    out = []
    for c in str(text)[:limit]:
        if c.isprintable():
            out.append(c)
        elif ord(c) < 0x100:
            out.append(f"\\x{ord(c):02x}")
        else:
            out.append(f"\\u{ord(c):04x}")
    return "".join(out)


def _list(values, limit=400):
    return ", ".join(safe(v, limit) for v in values) or "none"


def period_text(seconds):
    """A refresh period in words: whole hours as before slice 8h, else minutes, else seconds."""
    for unit, size in (("h", 3600), ("min", 60)):
        if seconds % size == 0:
            return f"{seconds // size} {unit}"
    return f"{seconds} s"


def source_status(name, s, now, period=None, change=None):
    """The words `sources` prints for one collector (s is its row, or None), and whether
    results that depend on it hold now. They do not when it never ran, its last run
    failed, its last good run is dated later than now (the clock reads early, or the model
    was written before such a snapshot was refused), the model holds an IAM change record
    applied to its facts and dated later than now (change, its time: Store.change_later_than_now),
    or its last good run is older than its refresh period: the one given (the model's,
    Store.refresh_period), else the default."""
    period = REFRESH_SECONDS[name] if period is None else period
    if s is None:
        return f"source {name}: NEVER RUN. Nothing from it is in the model; findings do not cover it.", False
    elif s["status"] != "ok":
        return (f"source {name}: FAILED at {s['last_attempt']}: {safe(s['error'] or '')}."
                " Its facts are stale; results that depend on it are incomplete."), False
    elif later_than_now(s["last_success"], now):
        return (f"source {name}: NOT CURRENT, its last applied snapshot is dated {s['last_success']},"
                f" {FUTURE_MARGIN_TEXT} ({now}). When its facts held is not known: either the clock of"
                " this machine reads early, or the snapshot was dated wrongly, in which case the model is"
                " rebuilt by ingesting into a new database file."), False
    elif change is not None:
        # Slice 8n: in the words of a snapshot so dated, with the record's time.
        return (f"source {name}: NOT CURRENT, an IAM change record applied to its facts is dated {term(change, 64)},"
                f" {FUTURE_MARGIN_TEXT} ({now}). When its facts held is not known: either the clock of"
                " this machine reads early, or the record was dated wrongly, in which case the model"
                " is rebuilt by ingesting into a new database file."), False
    elif seconds_between(s["last_success"], now) > period:
        return (f"source {name}: STALE, last good run {s['last_success']}, older than its refresh"
                f" period of {period_text(period)}."), False
    return f"source {name}: ok, last good run {s['last_success']}", True


def source_state(s, now, period, change=None):
    """source_status's verdict as one word, for a machine reader: never_run, failed,
    later_than_now, stale or current. Read in the same order, so the two always agree. A
    change record dated later than now is later_than_now too: what its facts rest on is."""
    if s is None:
        return "never_run"
    if s["status"] != "ok":
        return "failed"
    if later_than_now(s["last_success"], now):
        return "later_than_now"
    if change is not None:
        return "later_than_now"
    return "stale" if seconds_between(s["last_success"], now) > period else "current"


def not_current(store, source, now):
    """Why the model's facts from one collector may not hold now, one line per reason in
    the words `findings` uses: it never ran, its last run failed, its last good run is
    older than its refresh period, or a snapshot taken at or after that run was refused as
    a conflict. An empty list means they hold. A conflict older than the snapshot the model
    holds is history."""
    s = store.source(source)
    line, current = source_status(source, s, now, store.refresh_period(source),
                                  store.change_later_than_now(source, now))
    held = [] if current else [line]
    last = (s or {}).get("last_success") or ""
    for r in store.snapshots(statuses=("conflict",)):
        if r["source"] == source and r["at"] >= last:
            held.append(refused_line(r))
    return held


def sources(store, now):
    """Every collector, including one that never ran or has not run lately: a source
    with no recent good run means the findings do not cover it."""
    lines = []
    for name in COLLECTORS:
        s = store.source(name)
        lines.append("- " + source_status(name, s, now, store.refresh_period(name),
                                          store.change_later_than_now(name, now))[0])
        # Each part is added to the words of the status, not to a part before it: a name may
        # end in a full stop, which must not be taken for the end of the line.
        parts = []
        estate = store.setting(f"identity:{name}")
        if estate is not None:
            parts.append(f"holds {ESTATE[name]} {safe(estate, ESTATE_LIMIT)}")
        unread = json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else []
        if unread:
            parts.append(f"not evaluated: {_list(unread)}")
        if parts:
            lines[-1] = lines[-1].rstrip(".") + "; " + "; ".join(parts) + "."
    return lines


def finding_lines(f):
    lines = [f"- [{f['status']}] {f['severity']} {f['rule_id']} v{int(f['rule_version'])}: {safe(f['title'], 300)}",
             f"  id {f['finding_id']}; primary {safe(f['primary_entity'], 300)}"]
    if f["path"]:
        lines.append(f"  path: {' -> '.join(safe(p, 300) for p in f['path'])}")
    if f["frameworks"]:
        lines.append(f"  frameworks: {_list(f['frameworks'])}")
    for n in f["notes"]:
        lines.append(f"  note: {safe(n, NOTE_LIMIT)}")
    lines.append(f"  first seen {f['first_seen']}, last seen {f['last_seen']}, events {len(f['events'])}")
    return lines


def refused_snapshots(store):
    """Snapshots the model did not apply. An older one is kept for the history only; two
    different ones at one time mean the model may not match what held then."""
    start = store.setting(JOURNAL_START)
    return ["- " + refused_line(s, start) for s in store.snapshots(statuses=("older", "conflict"))]


def refused_line(s, start=None):
    if s["status"] == "older" and start is not None and s["at"] < start:
        return (f"{s['source']} taken at {s['at']}: refused, older than the last applied snapshot; dated before"
                f" {start}, where the history starts since the journal was pruned, so the history uses it at most for"
                " what held at that start")
    if s["status"] == "older":
        return f"{s['source']} taken at {s['at']}: refused, older than the last applied snapshot; used for the history only"
    return (f"{s['source']} taken at {s['at']}: refused, another snapshot of {s['source']} with that"
            " time has other content; which one held is not known (not evaluated)")


def findings(store, now, status=None, history=None):
    out = ["Sources:"] + sources(store, now) + ["", "Findings:"]
    rows = store.findings(status=status)
    for f in rows:
        out += finding_lines(f)
    if not rows:
        out.append("- none")
    counts = store.counters()
    held = {}
    for h in store.held():
        held[h["rule_id"]] = held.get(h["rule_id"], 0) + 1
    changes = {k: counts.get(k, 0) for k in CHANGE_COUNTERS}
    # Records for a role the model does not hold wait for a snapshot; count the ones waiting now.
    changes["model_change_role_not_in_model"] = len(store.model_changes(status="pending"))
    if held or counts.get("events_actor_null") or any(changes.values()):
        out += ["", "Not evaluated:"]
        out.append(f"- events whose actor was not resolved: {int(counts.get('events_actor_null', 0))}")
        for rule_id, n in sorted(held.items()):
            out.append(f"- {rule_id}: records held, not decided yet: {n} (actor or target not in the model, or a"
                       " collector the rule needs has never run); decided after the next snapshot")
        for k, text in CHANGE_COUNTERS.items():
            if changes[k]:
                out.append(f"- {text}: {int(changes[k])}")
    refused = refused_snapshots(store)
    if refused:
        out += ["", "Snapshots refused:"] + refused
    if history is not None:
        out += ["", "History (data time, rebuilt from every snapshot and IAM change record in the model):"]
        start = store.setting(JOURNAL_START)
        if start is not None:
            out.append(f"- the journal before {start} was pruned, so the history starts there: a finding open then"
                       " is shown as open from it, and a change before it is not shown, but a detection is shown from"
                       " its first record, which prune keeps")
        out += history_lines(store, history) or ["- none"]
    return "\n".join(out) + "\n"


def cause_text(store, cause):
    kind, key, _ = cause
    if kind == "snapshot":
        return f"snapshot of {key}"
    ev = store.event(key) if key else None
    return f"record {key} ({safe(ev['action'], 200)})" if ev else f"record {safe(key)}"


def history_lines(store, entries):
    out = []
    for e in entries:
        f = e["finding"]
        out.append(f"- {f['rule_id']} {f['finding_id']}: {safe(f['title'], 300)}")
        if f["path"]:
            out.append(f"  path: {' -> '.join(safe(p, 300) for p in f['path'])}")
        for c in e["changes"]:
            if c["cause"][0] == "start":  # history.py: open when a pruned history starts
                out.append(f"  {c['time']} open at the start of the history, as the journal before it was pruned")
                continue
            out.append(f"  {c['time']} {c['change']} by {cause_text(store, c['cause'])}")
    return out


def event_line(ev):
    actor = safe(ev["actor"], 300) if ev["actor"] else "unresolved"
    ua = ev["attrs"].get("user_agent")
    extra = f"; user agent: {safe(ua, 300)}" if ua else ""
    return f"- {ev['time']} {safe(ev['action'], 200)} by {actor} ({ev['outcome']}){extra}"


def incident(store, inc):
    out = [f"Incident {inc['incident_id']} [{inc['status']}], {inc['first_seen']} to {inc['last_seen']}",
           f"Shared entities: {_list(inc['entities'], 300)}", "", "Findings:"]
    for f in members(store, inc):
        out += finding_lines(f)
    out += ["", "Entities (labels are text from the environment):"]
    for eid in sorted(all_entities(store, inc)):
        ent = store.entity(eid)
        if ent is None:
            continue
        flat = []
        for group, values in sorted(ent["labels"].items()):
            flat += [f"{group}.{k}={v}" for k, v in sorted(values.items())]
        out.append(f"- {safe(eid, 300)}" + (f": {_list(flat, 300)}" if flat else ""))
    out += ["", "Timeline:"] + [event_line(ev) for ev in timeline(store, inc)]
    return "\n".join(out) + "\n"


def incidents(store):
    rows = store.incidents()
    if not rows:
        return "No incidents.\n"
    return "\n".join(incident(store, i) for i in rows)


def plan(p):
    out = [f"Response plan for incident {p['incident_id']} (dry run: nothing has been executed)", ""]
    for n, step in enumerate(p["steps"], 1):
        r = respond.render(step)
        out.append(f"{n}. {step['action_id']}: {respond.CATALOG[step['action_id']]['summary']}")
        out.append(f"   because of: {_list(step.get('because', []))}")
        out += [f"   $ {c}" for c in r["commands"]]
        if r["manifest"]:
            out.append("   codeguardian-quarantine.yaml:")
            out += [f"     {line}" for line in r["manifest"].splitlines()]
        out.append(f"   note: {r['note']}")
    if not p["steps"]:
        out.append("No steps: no open finding in this incident has a catalog action.")
    for r in p["refused"]:
        out.append(f"- refused {safe(r['action_id'])}: {safe(r['reason'])}")
    return "\n".join(out) + "\n"


def explanation(result):
    out = [f"Explanation of incident {result['incident_id']} by {safe(result.get('served_by') or 'no model')}",
           "", safe(result["summary"], 1200), ""]
    for item in result["items"]:
        out.append(f"- {item['severity']} {item['rule_id']} [{item['status']}] {safe(item['title'], 300)}"
                   f" ({item['finding_id']})")
        if item["explained"]:
            out.append(f"  why it matters: {safe(item['explanation'])}")
            out.append(f"  next: {safe(item['next_step'])}")
        else:
            out.append("  not explained by the model")
    for a in result["actions"]:
        params = ", ".join(f"{k}={safe(v)}" for k, v in sorted(a["params"].items()))
        out.append(f"- model suggests {safe(a['action_id'])} ({params}); checked against the catalog, not executed")
    out.append(f"Entries dropped by validation: {len(result['dropped'])}. Findings come from rules; the model"
               " cannot add, close or change one.")
    return "\n".join(out) + "\n"


def answer(result):
    out = [f"Query (written by {safe(result.get('served_by') or 'no model')}, checked and run read-only):",
           safe(json.dumps(result["query"], sort_keys=True), 2000), f"Note: {safe(result.get('note', ''), 500)}", ""]
    # The attr names of a mark come from UNKNOWN_ATTRS in schema.py, never from the data.
    out += [f"- {safe(r['id'], 300)}" + (f" (from {safe(r['from'], 300)})" if r["from"] != r["id"] else "")
            + (f" (not evaluated: {', '.join(r['not_evaluated'])})" if r.get("not_evaluated") else "")
            for r in result["rows"]] or ([] if result.get("cannot_match") else ["- no rows"])
    if result["truncated"]:
        out.append("(stopped at the limit)")
    unknown = result.get("not_evaluated")
    if unknown:
        n = unknown["entities"]
        out.append(f"note: {n} {result['query']['find']} {'entity' if n == 1 else 'entities'} could not be evaluated"
                   f" for {', '.join(unknown['attrs'])}, so the answer counts as not evaluated")
    gap = result.get("cannot_match")
    if gap:
        joins = gap["joins"]
        ends = f"{safe(gap['edge'])} joins " + " or ".join(f"{safe(a)} to {safe(b)}" for a, b in joins) if joins \
            else "no collector writes this edge yet"
        out.append(f"Not an answer: the model holds no {safe(gap['edge'])} edge from {safe(gap['from'])} to"
                   f" {safe(gap['to'])} ({ends}), so this query cannot find anything. An empty answer here"
                   " does not mean none.")
    return "\n".join(out) + "\n"
