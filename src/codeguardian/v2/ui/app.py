"""The console's pages. Each one reads the model through a read-only connection and says what
the CLI says: the same source words, the same "not evaluated" lines, the same verdict for an
answer. It adds layout, never a second opinion.

Prototype: no test or mutant names this module yet.
"""

import json
import sqlite3
from pathlib import Path
from urllib.parse import quote

from .. import render, respond
from ..correlate import all_entities, members, timeline
from ..schema import REFRESH_SECONDS, UNKNOWN_ATTRS, not_known
from ..store import Store
from .html import Safe, clean, el, join, pre, text, url

SEVERITIES = ("critical", "high", "medium", "low")
KINDS = ("path", "posture", "detection")
NAME_LIMIT = 300
NAV = (("/", "Overview"), ("/findings", "Findings"), ("/incidents", "Incidents"), ("/ask", "Ask"))


class ReadOnlyStore(Store):
    """The model, opened so that nothing can write to it: SQLite's read-only mode, and
    query_only for any statement that would still try."""

    def __init__(self, path):
        self.db = sqlite3.connect("file:" + quote(str(Path(path).resolve())) + "?mode=ro", uri=True)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA query_only=ON")


class NotFound(Exception):
    pass


# --- small parts ---------------------------------------------------------------------------

def plural(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


CHIP_KINDS = {"plain", "noteval", "sev-critical", "sev-high", "sev-medium", "sev-low", "src-ok", "src-failed", "src-stale",
              "src-never-run", "gate-open", "gate-closed", "gate-not-evaluated", "st-open", "st-resolved", "st-closed"}


def chip(word, kind="plain"):
    """A word in a box. The class comes from a fixed set: a status or a gate the console does
    not know is shown plain, in its own word."""
    return el("span", word, cls="chip chip-" + (kind if kind in CHIP_KINDS else "plain"))


def sev(word):
    return chip(word, f"sev-{word}")


def when(stamp):
    """A normalised time as the model holds it, with the date and the time apart so a
    column of them lines up."""
    if not stamp:
        return el("span", "never", cls="muted")
    s = str(stamp)
    return el("time", el("span", s[:10], cls="date"), " ", s[11:19], el("span", "Z", cls="muted"), datetime=s)


def parts(eid):
    """An entity ID is domain:type:native name."""
    bits = str(eid).split(":", 2)
    return (bits + ["", "", ""])[:3]


def display_name(store, eid):
    ent = store.entity(eid, include_deleted=True)
    native = parts(eid)[2]
    if ent:
        for key in ("name", "display_name", "full_name"):
            v = ent["attrs"].get(key)
            if isinstance(v, str) and v and v != native and v not in native:
                return f"{v} ({native})"
    return native or str(eid)


def ent(store, eid, link=True):
    domain, etype, _ = parts(eid)
    inner = [el("span", etype or domain, cls="tag"), " ", el("span", clean(display_name(store, eid), NAME_LIMIT), cls="mono")]
    return el("a", *inner, cls="ent", href=url("/entity", id=eid)) if link else el("span", *inner, cls="ent")


def table(head, rows, cls="grid", empty=None):
    if not rows:
        return el("p", empty or "None.", cls="empty")
    return el("div", el("table", el("thead", el("tr", *[el("th", h, scope="col") for h in head])),
                        el("tbody", *[el("tr", *[c if isinstance(c, Safe) and c.startswith("<td") else el("td", c)
                                                 for c in r]) for r in rows]), cls=cls), cls="scroll")


def td(kid, cls):
    return el("td", kid, cls=cls)


def section(title, *kids, note=None, id=None):
    return el("section", el("h2", title), el("p", note, cls="lede") if note else None, *kids, id=id)


def value(v, limit=600):
    """An attr value: text as it is, anything else as compact JSON."""
    if v is None:
        return el("span", "null", cls="muted")
    if isinstance(v, bool):
        return el("span", "true" if v else "false", cls="mono")
    if isinstance(v, str):
        return el("span", clean(v, limit), cls="mono")
    if isinstance(v, list) and v and all(isinstance(x, str) for x in v) and len(v) <= 12:
        return el("ul", *[el("li", el("span", clean(x, limit), cls="mono")) for x in v], cls="plain")
    return el("span", clean(json.dumps(v, sort_keys=True), limit), cls="mono")


# --- sources: the CLI's words, laid out ----------------------------------------------------------

def source_rows(store, now):
    """One row per collector, decided as render.source_status decides it."""
    out = []
    for name in render.COLLECTORS:
        s = store.source(name)
        period = REFRESH_SECONDS[name] // 3600
        current = render.source_status(name, s, now)[1]
        if current:
            state, words = "ok", ""
        elif s is None:
            state, words = "never run", "Nothing from it is in the model; findings do not cover it."
        elif s["status"] != "ok":
            state = "failed"
            words = f"Failed at {s['last_attempt']}: {clean(s['error'] or '', 600)}. Its facts are stale; results that depend on it are incomplete."
        else:
            state, words = "stale", f"Last good run is older than its refresh period of {period} h."
        unread = json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else []
        conflicts = [render.refused_line(r) for r in store.snapshots(statuses=("conflict",))
                     if r["source"] == name and r["at"] >= ((s or {}).get("last_success") or "")]
        out.append({"name": name, "state": state, "words": words, "last": (s or {}).get("last_success"),
                    "period": period, "unread": unread, "conflicts": conflicts})
    return out


def not_evaluated_lines(store):
    """The "Not evaluated" block of `findings`, in its words."""
    counts = store.counters()
    held = {}
    for h in store.held():
        held[h["rule_id"]] = held.get(h["rule_id"], 0) + 1
    changes = {k: counts.get(k, 0) for k in render.CHANGE_COUNTERS}
    changes["model_change_role_not_in_model"] = len(store.model_changes(status="pending"))
    lines = []
    if held or counts.get("events_actor_null") or any(changes.values()):
        lines.append(f"events whose actor was not resolved: {int(counts.get('events_actor_null', 0))}")
        for rule_id, n in sorted(held.items()):
            lines.append(f"{rule_id}: records held, not decided yet: {n} (actor or target not in the model, or a"
                         " collector the rule needs has never run); decided after the next snapshot")
        for k, words in render.CHANGE_COUNTERS.items():
            if changes[k]:
                lines.append(f"{words}: {int(changes[k])}")
    return lines


# --- the frame -------------------------------------------------------------------------------------

def strip(ctx, store):
    cells = []
    for s in source_rows(store, ctx.now()):
        cells.append(el("a", el("span", s["name"], cls="mono"), " ", chip(s["state"], "src-" + s["state"].replace(" ", "-")),
                        el("span", f"+{len(s['unread'])} not read", cls="muted small") if s["unread"] else None,
                        href="/#sources", cls="src"))
    return el("nav", *cells, cls="strip", aria_label="Source health")


def page(ctx, store, title, current, *body):
    nav = [el("a", label, href=path, aria_current="page" if path == current else None) for path, label in NAV]
    head = el("head", el("meta", charset="utf-8"), el("meta", name="viewport", content="width=device-width, initial-scale=1"),
              el("meta", name="color-scheme", content="light dark"), el("title", f"{title} · CodeGuardian"),
              el("link", rel="stylesheet", href="/static/app.css"))
    top = el("header", el("a", el("span", "", cls="lamp"), "CodeGuardian", href="/", cls="mark"),
             el("nav", *nav, aria_label="Sections", cls="tabs"),
             el("div", el("span", "read-only", cls="chip chip-plain"), " ",
                el("span", clean(ctx.db_name, 80), cls="mono", title=str(ctx.db)), " ",
                el("span", "model time ", cls="muted"), when(ctx.now()), cls="where"), cls="top")
    foot = el("footer", "Local console on 127.0.0.1. It never writes the model file. "
              "Names, labels and notes are text from the environment, shown as text.")
    return Safe("<!doctype html>") + el("html", head, el("body", top, strip(ctx, store), el("main", el("h1", title), *body), foot),
                                        lang="en")


# --- overview ----------------------------------------------------------------------------------------

def path_line(store, f):
    hops = []
    for i, eid in enumerate(f["path"]):
        if i:
            hops.append(el("span", "→", cls="arrow", aria_hidden="true"))
        hops.append(ent(store, eid, link=False))
    return el("span", *hops, cls="pathline")


def overview(ctx, store, q):
    rows = store.findings()
    open_rows = [f for f in rows if f["status"] == "open"]
    matrix = []
    for kind in KINDS:
        cells = [el("th", kind, scope="row")]
        for s in SEVERITIES:
            n = sum(1 for f in open_rows if f["kind"] == kind and f["severity"] == s)
            cells.append(td(el("a", str(n), href=url("/findings", kind=kind, severity=s)) if n else el("span", "0", cls="muted"), "num"))
        total = sum(1 for f in open_rows if f["kind"] == kind)
        cells.append(td(el("a", str(total), href=url("/findings", kind=kind)) if total else el("span", "0", cls="muted"), "num total"))
        matrix.append(el("tr", *cells))
    counts = el("div", el("table", el("thead", el("tr", el("th", "open findings", scope="col"),
                                                  *[el("th", sev(s), scope="col", cls="num") for s in SEVERITIES],
                                                  el("th", "all", scope="col", cls="num"))),
                          el("tbody", *matrix), cls="grid matrix"), cls="scroll")
    resolved = len(rows) - len(open_rows)
    incidents = store.incidents()
    tail = el("p", el("a", f"{resolved} resolved", href=url("/findings", status="resolved")), " · ",
              el("a", f"{sum(1 for i in incidents if i['status'] == 'open')} open incidents", href="/incidents"),
              " · ", f"{len(store.entities())} entities in the model", cls="lede")

    paths = [f for f in open_rows if f["kind"] == "path"]
    paths.sort(key=lambda f: (SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 9, f["rule_id"]))
    path_rows = [[sev(f["severity"]), el("a", f["rule_id"], href=url("/finding", id=f["finding_id"]), cls="mono"),
                  el("div", el("div", clean(f["title"], 300)), path_line(store, f)),
                  el("span", plural(len(f["notes"]), "note") if f["notes"] else "", cls="muted")] for f in paths]

    src_rows = []
    for s in source_rows(store, ctx.now()):
        detail = [el("div", s["words"]) if s["words"] else None]
        if s["unread"]:
            detail.append(el("details", el("summary", f"{plural(len(s['unread']), 'thing')} it does not read"),
                             el("ul", *[el("li", clean(u, 400)) for u in s["unread"]], cls="notes")))
        detail += [el("div", chip("not evaluated", "noteval"), " ", c) for c in s["conflicts"]]
        src_rows.append([el("span", s["name"], cls="mono"), chip(s["state"], "src-" + s["state"].replace(" ", "-")),
                         when(s["last"]), f"{s['period']} h", el("div", *detail)])
    held = not_evaluated_lines(store)
    refused = [render.refused_line(s) for s in store.snapshots(statuses=("older", "conflict"))]
    down = [f"source {s['name']}: {s['state']}. {s['words']}" for s in source_rows(store, ctx.now()) if s["state"] != "ok"]
    lines = down + held + [f"snapshot refused: {r}" for r in refused]
    gaps = el("ul", *[el("li", line) for line in lines], cls="notes") \
        if lines else el("p", "Every source ran and is current, no event is waiting for its actor, no record is held, and no "
                         "snapshot was refused. What each source does not read is listed with the source above.", cls="empty")
    return page(ctx, store, "Overview", "/",
                section("Findings", counts, tail),
                section("Attack paths", table(["severity", "rule", "path", ""], path_rows,
                                              empty="No path rule has an open finding. That holds only for the sources that ran."),
                        note="Chains across sources that are open now. Each hop is an entity; each link is an edge the model holds."),
                section("Sources", table(["source", "state", "last good run", "refresh", "what to know"], src_rows), id="sources",
                        note="A finding covers only what its sources read. A source that failed, never ran or is stale leaves a gap, not a clean result."),
                section("Not evaluated", gaps))


# --- findings ------------------------------------------------------------------------------------------

def select(name, label, options, current, blank="any"):
    """A select. blank names the empty choice; None leaves it out."""
    choices = (() if blank is None else ("",)) + tuple(options)
    return el("label", el("span", label), el("select", *[el("option", o or blank, value=o, selected=(o == (current or "")) or None)
                                                         for o in choices], name=name))


def findings(ctx, store, q):
    status = q.get("status") if q.get("status") in ("open", "resolved", "all") else "open"
    rows = store.findings(status=None if status == "all" else status)
    kind, severity, rule, needle = q.get("kind"), q.get("severity"), q.get("rule", "").strip(), q.get("q", "").strip().lower()
    rules = sorted({f["rule_id"] for f in store.findings()})
    if kind in KINDS:
        rows = [f for f in rows if f["kind"] == kind]
    if severity in SEVERITIES:
        rows = [f for f in rows if f["severity"] == severity]
    if rule in rules:
        rows = [f for f in rows if f["rule_id"] == rule]
    if needle:
        rows = [f for f in rows if needle in " ".join([f["title"], f["primary_entity"], *f["path"], *f["notes"]]).lower()]
    rows.sort(key=lambda f: (SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 9, f["rule_id"], f["first_seen"]))
    form = el("form", select("status", "status", ("open", "resolved", "all"), status, blank=None), select("kind", "kind", KINDS, kind),
              select("severity", "severity", SEVERITIES, severity), select("rule", "rule", rules, rule),
              el("label", el("span", "contains"), el("input", type="search", name="q", value=q.get("q", ""), maxlength="200")),
              el("button", "Filter", type="submit"), el("a", "Reset", href="/findings", cls="reset"),
              method="get", action="/findings", cls="filters")
    body = [[sev(f["severity"]), el("a", f["rule_id"], href=url("/finding", id=f["finding_id"]), cls="mono"),
             el("div", el("a", clean(f["title"], 300), href=url("/finding", id=f["finding_id"]), cls="title"),
                path_line(store, f) if f["path"] else ent(store, f["primary_entity"], link=False)),
             chip(f["status"], "st-" + f["status"]), el("span", f["kind"], cls="muted"),
             td(str(len(f["notes"])) if f["notes"] else el("span", "0", cls="muted"), "num"), when(f["first_seen"])] for f in rows]
    return page(ctx, store, "Findings", "/findings", form,
                el("p", f"{len(rows)} shown.", cls="lede"),
                table(["severity", "rule", "finding", "status", "kind", "notes", "first seen"], body,
                      empty="No finding matches this filter. An empty list covers only the sources that ran; see the strip above."))


def hop_edges(store, a, b):
    """The edges the model holds between two neighbours on a path, in either direction, the
    removed ones too: a resolved path still shows the edge that went."""
    out = [(e, True) for e in store.edges(a, None, "out", include_deleted=True) if e["dst"] == b]
    out += [(e, False) for e in store.edges(a, None, "in", include_deleted=True) if e["src"] == b]
    return out


def edge_block(e, forward):
    attrs = e["attrs"]
    facts = []
    if "gate" in attrs:
        facts.append(el("div", "gate ", chip(attrs["gate"], "gate-" + str(attrs["gate"]).replace(" ", "-"))))
    for t in attrs.get("triggers") or []:
        if isinstance(t, dict):
            facts.append(el("div", "trigger ", el("span", clean(f"{t.get('trigger')} {t.get('ref') or ''}".strip(), 200), cls="mono"), " ",
                            chip(str(t.get("gate")), "gate-" + str(t.get("gate")).replace(" ", "-"))))
    for r in attrs.get("reasons") or []:
        facts.append(el("div", clean(r, 1500), cls="why"))
    for n in attrs.get("not_evaluated") or []:
        facts.append(el("div", chip("not evaluated", "noteval"), " ", clean(n, 1500), cls="why"))
    rest = {k: v for k, v in attrs.items() if k not in ("gate", "triggers", "reasons", "not_evaluated") and v not in ([], None, "")}
    if rest:
        facts.append(el("dl", *[join([el("dt", k), el("dd", value(v, 400))]) for k, v in sorted(rest.items())], cls="kv"))
    gone = el("span", chip("removed", "st-resolved"), " at ", when(e["deleted_at"])) if e["deleted_at"] else None
    return el("li", el("div", el("span", "↓" if forward else "↑", cls="dir", aria_hidden="true"),
                       el("span", e["type"], cls="verb mono"),
                       el("span", "" if forward else "(the edge runs from the next hop to this one)", cls="muted small"),
                       el("span", "from ", el("span", e["source"], cls="mono"), ", seen ", when(e["observed_at"]), cls="muted small"),
                       gone, cls="link-head"), *facts, cls="link" + (" gone" if e["deleted_at"] else ""))


def path_ladder(store, f):
    items = []
    for i, eid in enumerate(f["path"]):
        if i:
            edges = hop_edges(store, f["path"][i - 1], eid)
            items += [edge_block(e, fwd) for e, fwd in edges] or [
                el("li", el("div", el("span", "↓", cls="dir", aria_hidden="true"),
                            el("span", "The model holds no single edge for this step; the rule joins the two.", cls="muted"),
                            cls="link-head"), cls="link")]
        e = store.entity(eid, include_deleted=True)
        meta = [el("span", e["source"], cls="mono"), ", seen ", when(e["observed_at"])] if e else ["not in the model"]
        items.append(el("li", el("span", str(i + 1), cls="hop-n"), el("div", ent(store, eid), el("div", *meta, cls="muted small")),
                        cls="hop" + (" gone" if e and e["deleted_at"] else "")))
    return el("ol", *items, cls="ladder")


def finding(ctx, store, q):
    f = store.finding(q.get("id", ""))
    if not f:
        raise NotFound("no finding has this ID")
    facts = el("dl", el("dt", "finding"), el("dd", el("span", f["finding_id"], cls="mono")),
               el("dt", "rule"), el("dd", el("span", f"{f['rule_id']} v{int(f['rule_version'])}", cls="mono"), " ", el("span", f["kind"], cls="muted")),
               el("dt", "primary"), el("dd", ent(store, f["primary_entity"])),
               el("dt", "first seen"), el("dd", when(f["first_seen"])), el("dt", "last seen"), el("dd", when(f["last_seen"])),
               el("dt", "frameworks"), el("dd", ", ".join(f["frameworks"]) or el("span", "none", cls="muted")), cls="kv facts")
    notes = el("ul", *[el("li", clean(n, render.NOTE_LIMIT)) for n in f["notes"]], cls="notes") if f["notes"] \
        else el("p", "The rule wrote no note on this finding.", cls="empty")
    events = [store.event(e) for e in f["events"]]
    ev_rows = [[when(ev["time"]), el("span", clean(ev["action"], 200), cls="mono"),
                ent(store, ev["actor"]) if ev["actor"] else chip("unresolved", "noteval"),
                ev["outcome"], el("span", ev["source"], cls="mono")] for ev in events if ev]
    in_incidents = [i for i in store.incidents() if f["finding_id"] in i["finding_ids"]]
    others = [e for e in f["entities"] if e not in f["path"] and e != f["primary_entity"]]
    return page(ctx, store, clean(f["title"], 300), "/findings",
                el("p", sev(f["severity"]), " ", chip(f["status"], "st-" + f["status"]), " ",
                   *[el("a", f"in incident {i['incident_id'][:8]}", href=url("/incident", id=i["incident_id"])) for i in in_incidents],
                   cls="badges"),
                facts,
                section("Path", path_ladder(store, f),
                        note="Read down. A numbered row is an entity; the row between two is the edge that joins them, with the source that wrote it.")
                if f["path"] else None,
                section("Notes", notes, note="What the rule could not decide, or wants read with the finding."),
                section("Records", table(["time", "action", "actor", "outcome", "source"], ev_rows)) if ev_rows else None,
                section("Other entities", el("ul", *[el("li", ent(store, e)) for e in others], cls="plain")) if others else None)


# --- entity ----------------------------------------------------------------------------------------------

def entity(ctx, store, q):
    eid = q.get("id", "")
    e = store.entity(eid, include_deleted=True)
    if not e:
        raise NotFound("the model holds no entity with this ID")
    rows = []
    for k, v in sorted(e["attrs"].items()):
        unknown = (e["type"], k) in UNKNOWN_ATTRS and not_known(e["type"], k, e["attrs"])
        rows.append([el("span", k, cls="mono"), el("div", value(v), " ", chip("not known", "noteval") if unknown else None)])
    for etype, attr in sorted(UNKNOWN_ATTRS):
        if etype == e["type"] and attr not in e["attrs"] and not_known(etype, attr, e["attrs"]):
            rows.append([el("span", attr, cls="mono"), el("div", el("span", "absent", cls="muted"), " ", chip("not known", "noteval"))])
    labels = [[el("div", el("span", clean(f"{group}.{k}", 300), cls="mono")), el("span", clean(v, 600))]
              for group, values in sorted(e["labels"].items()) for k, v in sorted(values.items())]

    def edge_rows(direction):
        out = []
        for x in store.edges(eid, None, direction):
            other = x["dst"] if direction == "out" else x["src"]
            gate = x["attrs"].get("gate")
            out.append([el("span", x["type"], cls="mono"), ent(store, other),
                        chip(gate, "gate-" + str(gate).replace(" ", "-")) if gate else "", el("span", x["source"], cls="mono"),
                        when(x["observed_at"])])
        return out

    named = [f for f in store.findings() if eid in f["entities"] or eid == f["primary_entity"] or eid in f["path"]]
    f_rows = [[sev(f["severity"]), el("a", f["rule_id"], href=url("/finding", id=f["finding_id"]), cls="mono"),
               clean(f["title"], 300), chip(f["status"], "st-" + f["status"])] for f in named]
    facts = el("dl", el("dt", "id"), el("dd", el("span", clean(eid, 600), cls="mono")),
               el("dt", "type"), el("dd", el("span", e["type"], cls="mono"), " ", el("span", e["domain"], cls="muted")),
               el("dt", "source"), el("dd", el("span", e["source"], cls="mono"), ", seen ", when(e["observed_at"])),
               el("dt", "first seen"), el("dd", when(e["first_seen"])), el("dt", "last seen"), el("dd", when(e["last_seen"])),
               el("dt", "removed"), el("dd", when(e["deleted_at"])) if e["deleted_at"] else el("dd", el("span", "no", cls="muted")),
               cls="kv facts")
    return page(ctx, store, clean(display_name(store, eid), 200), None,
                el("p", el("span", e["type"], cls="tag"), cls="badges"), facts,
                section("Findings that name it", table(["severity", "rule", "finding", "status"], f_rows,
                                                       empty="No finding names this entity.")),
                section("Attrs", table(["attr", "value"], rows, empty="The collector wrote no attr.")),
                section("Edges out", table(["edge", "to", "gate", "source", "seen"], edge_rows("out"), empty="No edge leaves it.")),
                section("Edges in", table(["edge", "from", "gate", "source", "seen"], edge_rows("in"), empty="No edge reaches it.")),
                section("Labels", table(["label", "text"], labels), note="Text from the environment. Anyone who can label the resource chose it.")
                if labels else None)


# --- incidents -------------------------------------------------------------------------------------------

def incidents(ctx, store, q):
    rows = []
    for inc in store.incidents():
        fs = members(store, inc)
        worst = min((SEVERITIES.index(f["severity"]) for f in fs if f["severity"] in SEVERITIES), default=3)
        rows.append([el("a", inc["incident_id"][:8], href=url("/incident", id=inc["incident_id"]), cls="mono"),
                     chip(inc["status"], "st-" + inc["status"]), sev(SEVERITIES[worst]), td(str(len(fs)), "num"),
                     when(inc["first_seen"]), when(inc["last_seen"]),
                     el("ul", *[el("li", ent(store, e, link=False)) for e in inc["entities"][:4]], cls="plain")])
    return page(ctx, store, "Incidents", "/incidents",
                el("p", "An incident joins findings that share entities inside one window of time.", cls="lede"),
                table(["incident", "status", "worst", "findings", "first seen", "last seen", "shared entities"], rows,
                      empty="No incident. Incidents come from records read by `watch`; a model built from snapshots alone has none."))


def incident(ctx, store, q):
    inc = store.incident(q.get("id", ""))
    if not inc:
        raise NotFound("no incident has this ID")
    fs = members(store, inc)
    f_rows = [[sev(f["severity"]), el("a", f["rule_id"], href=url("/finding", id=f["finding_id"]), cls="mono"),
               clean(f["title"], 300), chip(f["status"], "st-" + f["status"]), when(f["first_seen"])] for f in fs]
    in_findings = {e for f in fs for e in f["events"]}
    t_rows = []
    for ev in timeline(store, inc):
        ua = ev["attrs"].get("user_agent")
        t_rows.append([when(ev["time"]), el("span", clean(ev["action"], 200), cls="mono"),
                       ent(store, ev["actor"]) if ev["actor"] else chip("unresolved", "noteval"),
                       el("ul", *[el("li", ent(store, t)) for t in ev["targets"][:4]], cls="plain"), ev["outcome"],
                       el("span", ev["source"], cls="mono"),
                       el("span", "in a finding" if ev["event_id"] in in_findings else "same actor, same window", cls="muted small"),
                       el("span", clean(ua, 200), cls="muted small") if ua else ""])
    p = respond.plan(store, inc)
    steps = []
    for n, step in enumerate(p["steps"], 1):
        r = respond.render(step)
        steps.append(el("li", el("div", el("span", step["action_id"], cls="mono verb"), " ", respond.CATALOG[step["action_id"]]["summary"]),
                        el("div", "because of ", join([el("a", fid[:8], href=url("/finding", id=fid), cls="mono") for fid in step.get("because", [])], ", "),
                           cls="muted small"),
                        el("pre", pre("\n".join("$ " + c for c in r["commands"]))),
                        el("pre", pre(r["manifest"])) if r["manifest"] else None,
                        el("div", r["note"], cls="why")))
    refused = [el("li", "refused ", el("span", clean(r["action_id"], 100), cls="mono"), ": ", clean(r["reason"], 600)) for r in p["refused"]]
    plan = [el("p", chip("dry run", "noteval"), " Nothing has been executed. These are commands for a person to read and run.", cls="lede"),
            el("ol", *steps, cls="steps") if steps else el("p", "No steps: no open finding in this incident has a catalog action.", cls="empty"),
            el("ul", *refused, cls="notes") if refused else None]
    facts = el("dl", el("dt", "incident"), el("dd", el("span", inc["incident_id"], cls="mono")),
               el("dt", "window"), el("dd", when(inc["first_seen"]), " to ", when(inc["last_seen"])),
               el("dt", "shared"), el("dd", el("ul", *[el("li", ent(store, e)) for e in inc["entities"]], cls="plain")), cls="kv facts")
    return page(ctx, store, f"Incident {inc['incident_id'][:8]}", "/incidents",
                el("p", chip(inc["status"], "st-" + inc["status"]), cls="badges"), facts,
                section("Timeline", table(["time", "action", "actor", "targets", "outcome", "source", "why here", "user agent"], t_rows),
                        note="Records of the member findings, and every record by an entity the incident touches, inside its window."),
                section("Findings", table(["severity", "rule", "finding", "status", "first seen"], f_rows)),
                section("Response plan", *plan))


# --- ask ---------------------------------------------------------------------------------------------------

def ask_form(ctx, question="", chosen=""):
    fields = [el("label", el("span", "question"), el("textarea", question, name="question", rows="2", maxlength="1000", required=True))]
    if ctx.recorded:
        fields.append(select("answer", "recorded answer", tuple(ctx.recorded), chosen, blank="choose one"))
    fields += [el("input", type="hidden", name="token", value=ctx.token), el("button", "Ask", type="submit")]
    return el("form", *fields, method="post", action="/ask", cls="ask")


def ask_page(ctx, store, q, result=None, held=(), error=None, question="", chosen=""):
    if ctx.provider is None and not ctx.recorded:
        how = el("p", "No model is set for this console. Start it with --provider NAME, or with --answers DIR to replay recorded answers.",
                 cls="empty")
    else:
        served = "a recorded answer file stands in for the model" if ctx.recorded else f"the provider {ctx.provider}"
        how = el("p", f"A model writes a query from your question and the model's schema; code checks the query and runs it read-only. "
                      f"The model never sees the data. Here {served}.", cls="lede")
    out = [how, ask_form(ctx, question, chosen)]
    if error:
        out.append(section("No answer", el("p", chip("not evaluated", "noteval"), " ", error)))
    if result:
        verdict = "not evaluated" if held or result["not_evaluated"] else ("not an answer" if result["cannot_match"] else "answer")
        lines = [el("li", line) for line in held]
        if held:
            lines.append(el("li", "the answer below rests on facts that may not hold now, so it counts as not evaluated"))
        unknown = result.get("not_evaluated")
        if unknown:
            n = unknown["entities"]
            lines.append(el("li", f"{n} {result['query']['find']} {'entity' if n == 1 else 'entities'} could not be evaluated for "
                                  f"{', '.join(unknown['attrs'])}, so the answer counts as not evaluated"))
        gap = result.get("cannot_match")
        if gap:
            joins = gap["joins"]
            ends = f"{gap['edge']} joins " + " or ".join(f"{a} to {b}" for a, b in joins) if joins else "no collector writes this edge yet"
            lines.append(el("li", f"Not an answer: the model holds no {gap['edge']} edge from {gap['from']} to {gap['to']} ({ends}), "
                                  "so this query cannot find anything. An empty answer here does not mean none."))
        rows = [[ent(store, r["id"]), ent(store, r["from"]) if r["from"] != r["id"] else "",
                 join([chip("not evaluated", "noteval"), " ", ", ".join(r["not_evaluated"])]) if r.get("not_evaluated") else ""]
                for r in result["rows"]]
        out.append(section("Verdict", el("p", chip(verdict, "noteval" if verdict != "answer" else "src-ok"),
                                         " exit code the CLI would give: ", el("span", "0" if verdict == "answer" else "2", cls="mono")),
                           el("ul", *lines, cls="notes") if lines else None))
        out.append(section("Rows", table(["entity", "reached from", ""], rows,
                                         empty="No rows." if not gap else "Nothing to list: the query cannot match."),
                           el("p", "Stopped at the limit.", cls="muted") if result["truncated"] else None))
        out.append(section("Query", el("p", "Written by ", el("span", clean(result.get("served_by") or "no model", 100), cls="mono"),
                                       ", checked and run read-only."),
                           el("pre", pre(json.dumps(result["query"], indent=2, sort_keys=True))),
                           el("p", clean(result.get("note", ""), 500), cls="why") if result.get("note") else None))
    return page(ctx, store, "Ask", "/ask", *out)


def ask_post(ctx, store, form):
    """What `ask` does in cli.py, to the line: the same notes, the same verdict."""
    from ..ask import QueryError, ask, sources
    from ..cli import _group_name, _repository_name
    from ..collectors.github import PARTS

    question, chosen = form.get("question", "").strip()[:1000], form.get("answer", "")
    if not question:
        return ask_page(ctx, store, {}, error="Write a question first.", chosen=chosen)
    try:
        result = ask(store, question, ctx.make_provider(chosen))
    except QueryError as exc:
        return ask_page(ctx, store, {}, error=f"query refused: {clean(exc, 500)}", question=question, chosen=chosen)
    except Exception as exc:  # a failed model call, or an answer that cannot be read, is no answer
        return ask_page(ctx, store, {}, error=f"no answer: {type(exc).__name__}: {clean(exc, 500)}", question=question, chosen=chosen)
    now = ctx.now()
    held = [line for name in sources(result["query"]) for line in render.not_current(store, name, now)]
    held += [f"the members of the group {_group_name(u)} could not be read in the last snapshot, and"
             + (" whether it holds a privileged role is not known, so the answer may leave out who holds a role"
                " through it" if u["roles"] is None else
                f" it holds {', '.join(u['roles'])}, so the answer may leave out who holds them through it")
             for u in result["unread_members"]]
    held += [f"the {PARTS[u['part']]} of {_repository_name(store, u['repository'])} could not be read in the"
             " last snapshot, so the answer may leave some out" for u in result["unread_lists"]]
    return ask_page(ctx, store, {}, result=result, held=held, question=question, chosen=chosen)


def not_found(ctx, store, message):
    return page(ctx, store, "Not found", None, el("p", message, cls="empty"), el("p", el("a", "Back to the overview", href="/")))


ROUTES = {"/": overview, "/findings": findings, "/finding": finding, "/entity": entity, "/incidents": incidents,
          "/incident": incident, "/ask": ask_page}
