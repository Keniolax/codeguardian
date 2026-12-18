"""The console's pages. Each one reads the model through a read-only connection and says what
the CLI says: the same source words, the same "not evaluated" lines, the same verdict for an
answer. It adds layout, never a second opinion.

Every name, label, note and attr value is text from the environment. A page is a tree of
html.el() calls, which escape it; no function here writes markup by hand.
"""

import json
import re

from .. import render, respond
from ..correlate import members, timeline
from ..schema import FUTURE_MARGIN_TEXT, UNKNOWN_ATTRS, later_than_now, not_known
from .html import Safe, clean, el, join, pre, url
from .guide import explain

SEVERITIES = ("critical", "high", "medium", "low")
KINDS = ("path", "posture", "detection")
STATUSES = ("open", "resolved", "all")
NAME_LIMIT = 120
NAV = (("/", "Start here"), ("/findings", "Findings"), ("/incidents", "Incidents"), ("/ask", "Ask"), ("/overview", "Full picture"))
# The collector that writes each domain of entity ID.
SOURCE_OF_DOMAIN = {"aws": "aws.state", "k8s": "k8s.state", "ai": "ai.inventory", "github": "github.state",
                    "entra": "entra.state"}
SOURCE_OF_DOMAIN["gcp"] = "gcp.state"


def feeds(store):
    """Each record feed the model holds records from, with how many and the newest time.
    The model keeps no health for a feed: this is what arrived, not whether it is connected."""
    return [dict(r) for r in store.db.execute(
        "SELECT source, COUNT(*) AS records, MAX(time) AS newest FROM events GROUP BY source ORDER BY source")]


class NotFound(Exception):
    pass


class NoModel(Exception):
    """The question box was used on a console that has no model to send a question to."""


# --- small parts ---------------------------------------------------------------------------

CHIP_KINDS = {"plain", "noteval", "part", "new", "sev-critical", "sev-high", "sev-medium", "sev-low", "src-ok", "src-ok-part", "src-failed",
              "src-stale", "src-not-current", "src-never-run", "gate-open", "gate-closed", "gate-not-evaluated", "st-open", "st-resolved",
              "st-closed", "verdict-none", "kind"}


def plural(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def chip(word, kind="plain"):
    """A word in a box. The class comes from a fixed set: a status or a gate the console does
    not know is shown plain, in its own word."""
    return el("span", word, cls="chip chip-" + (kind if kind in CHIP_KINDS else "plain"))


def sev(word):
    return chip(word, f"sev-{word}")


def status_chip(word):
    return chip(word, f"st-{word}")


def gate_chip(word):
    """A gate's state, with the word "gate" inside the box: "open" alone is also a finding's status."""
    return chip(f"gate {word}", "gate-" + str(word).replace(" ", "-"))


def src_chip(state):
    return chip(state, "src-" + state.replace(" ", "-"))


def vh(words):
    """Words for a screen reader only."""
    return el("span", words, cls="vh")


# A time as schema.ts() writes it. Only such a time goes in a datetime attribute.
TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")


def when(stamp):
    """A normalised time as the model holds it, with the date and the time apart so a
    column of them lines up. In a narrow table cell the date may stand over the time;
    neither breaks inside itself."""
    if not stamp:
        return el("span", "never", cls="muted")
    s = str(stamp)
    if not TIME.fullmatch(s):  # not a time in the form the model writes: text, in no attribute
        return el("span", clean(s, 40), cls="mono")
    return el("time", el("span", s[:10], cls="date"), " ", el("span", s[11:19], el("span", "Z", cls="muted"), cls="clock"), datetime=s)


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


def soft(name):
    """A name that may go on to a second line after a colon or a slash, and nowhere else: each
    piece is kept whole, and the break adds no character, so a copy of the name is the name."""
    pieces = [x for x in re.split(r"(?<=[:/])(?=[^:/])", name) if x]
    out = []
    for i, x in enumerate(pieces):
        out += [el("wbr")] if i else []
        out.append(el("span", x))
    return join(out)


def ent(store, eid, link=True, breaks=False):
    """An entity: its type as a tag, then its name. With `breaks`, for a table with two columns of
    long names, the name may break after a colon or a slash."""
    domain, etype, _ = parts(eid)
    name = clean(display_name(store, eid), NAME_LIMIT)
    inner = [el("span", etype or domain, cls="tag"), " ",
             el("span", soft(name), cls="mono soft") if breaks else el("span", name, cls="mono")]
    return el("a", *inner, cls="ent", href=url("/entity", id=eid)) if link else el("span", *inner, cls="ent")


def table(head, rows, label, cls=None, empty=None, why=None):
    """A table in a region that scrolls sideways and can take the keyboard's focus to do so.
    A head cell is a word, or a th this module built. With no row it is a box that says so.
    `why` is the reason an empty list of results does not mean none: the box is then dashed,
    as every mark for "no answer" is."""
    if not rows:
        return el("p", empty or "None.", " ", why, cls="empty unanswered") if why else el("p", empty or "None.", cls="empty")
    ths = [h if isinstance(h, Safe) and h.startswith("<th") else el("th", h, scope="col") for h in head]
    body = [el("tr", *[c if isinstance(c, Safe) and c.startswith("<td") else el("td", c) for c in r]) for r in rows]
    return el("div", el("table", el("caption", label, cls="vh"), el("thead", el("tr", *ths)), el("tbody", *body), cls=cls),
              cls="scroll", tabindex="0", role="region", aria_label=label)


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


def headline(f):
    """A finding's name for a list: the guide's plain words, or the rule's title for a rule the
    guide does not know."""
    known = explain(f["rule_id"])
    return known["headline"] if known else clean(f["title"], 300)


def title_link(f):
    """A finding is opened by its name. Where that is the guide's wording, the rule's own title
    is the link's tooltip, and the rule ID stands in the row beside it."""
    return el("a", headline(f), href=url("/finding", id=f["finding_id"]), cls="title",
              title=clean(f["title"], 300) if explain(f["rule_id"]) else None)


def rule_link(rule_id, status="open"):
    """A rule ID always opens the list of that rule's findings: the open ones, unless the
    page it is on is about a wider set and says so in `status`."""
    return el("a", rule_id, href=url("/findings", rule=rule_id, status=status if status != "open" else None), cls="mono")


# --- sources: the CLI's words, laid out ----------------------------------------------------------

# The posture rules that open when the model records something it could not read or did not
# evaluate: a read that was refused, a policy document the export does not hold, a statement
# the resolver skipped. An open finding of one means the model covers that entity only in
# part, so its source is "covered in part" and no page says "read in full". The set is
# written out, not found by the shape of a rule: POST-IAM-002 and POST-IAM-005 test
# unknown_policy_documents, which a test on the attr's name (not_evaluated, or one that ends
# in _error) left out. A test holds that every posture rule whose one condition is `nonempty`
# is either here or in NOT_COVERAGE_RULES, so a new rule of that shape must be placed.
COVERAGE_RULES = frozenset({"POST-IAM-002", "POST-IAM-003", "POST-IAM-005", "POST-IAM-006", "POST-IAM-007",
                            "POST-S3-001", "POST-GH-005", "POST-ENTRA-005"})
# Rules of the same shape that say what was read: a trust that reaches outside the model, a
# trust that is dead, a role that is held, a secret that lives long.
NOT_COVERAGE_RULES = frozenset({"POST-DEPLOY-001", "POST-DEPLOY-002", "POST-ENTRA-001", "POST-ENTRA-004",
                                "POST-ENTRA-006", "POST-ENTRA-007"})
# Google Cloud (slice 10a): the project names every part that could not be read, and POST-GCP-006
# opens on it. The four others of the shape say what was read: a role held, a role granted to
# everyone, a key that exists.
COVERAGE_RULES |= {"POST-GCP-006"}
NOT_COVERAGE_RULES |= {"POST-GCP-001", "POST-GCP-002", "POST-GCP-003", "POST-GCP-004"}


def coverage_rules():
    return COVERAGE_RULES


def coverage_findings(store):
    """The open findings of the coverage rules, by the collector that writes their entity.
    One on an entity no collector here writes is kept under None, so it is never dropped."""
    gaps = {}
    for f in store.findings(status="open"):
        if f["rule_id"] in coverage_rules():
            gaps.setdefault(SOURCE_OF_DOMAIN.get(parts(f["primary_entity"])[0]), []).append(f)
    return gaps


def source_rows(store, now, gaps=None):
    """One row per collector. render.source_status decides whether its facts hold now; the
    console only names which way they do not, in the order source_status reads them. The
    refresh period is the one the model keeps (`ingest --stale-after`), as for `findings`:
    under the default a source that the CLI calls stale would read as current here. `gaps`
    are the open findings of the coverage rules on that collector's entities: it ran, and
    part of what it reads was refused or not evaluated."""
    gaps = coverage_findings(store) if gaps is None else gaps
    out = []
    for name in render.COLLECTORS:
        s = store.source(name)
        seconds = store.refresh_period(name)
        period = render.period_text(seconds)
        change = store.change_later_than_now(name, now)
        current = render.source_status(name, s, now, seconds, change)[1]
        if current:
            state, words = "ok", ""
        elif s is None:
            state, words = "never run", "Nothing from it is in the model; findings do not cover it."
        elif s["status"] != "ok":
            state = "failed"
            words = f"Failed at {s['last_attempt']}: {clean(s['error'] or '', 600)}. Its facts are stale; results that depend on it are incomplete."
        elif later_than_now(s["last_success"], now):
            state = "not current"
            words = (f"Its last applied snapshot is dated {s['last_success']}, {FUTURE_MARGIN_TEXT} ({now}). When its facts "
                     "held is not known: the clock of this machine reads early, or the snapshot was dated wrongly.")
        elif change is not None:
            state = "not current"
            words = (f"An IAM change record applied to its facts is dated {clean(change, 64)}, {FUTURE_MARGIN_TEXT} ({now}). When "
                     "its facts held is not known: the clock of this machine reads early, or the record was dated wrongly.")
        else:
            state, words = "stale", f"Last good run is older than its refresh period of {period}."
        never = json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else []
        conflicts = [render.refused_line(r) for r in store.snapshots(statuses=("conflict",))
                     if r["source"] == name and r["at"] >= ((s or {}).get("last_success") or "")]
        out.append({"name": name, "state": state, "words": words, "last": (s or {}).get("last_success"),
                    "period": period, "never": never, "conflicts": conflicts, "gaps": gaps.get(name, [])})
    return out


def in_part(row):
    """A source that ran and holds now, but with part of what it reads refused or not evaluated."""
    return row["state"] == "ok" and bool(row["gaps"] or row["conflicts"])


def undecided_lines(store):
    """The CLI's "Not evaluated" block and its refused snapshots, as one list of lines."""
    return not_evaluated_lines(store) + [f"snapshot refused: {render.refused_line(s)}"
                                         for s in store.snapshots(statuses=("older", "conflict"))]


def coverage(store, now):
    """Everything that says how much of the environment the model covers: the source rows,
    coverage findings on entities no collector here writes, and the undecided lines. `level`
    is the lamp: "whole" when every source is current and covered in full, "part" when every
    source is current and the model is covered in part (a source, or entities that no collector
    here writes), "gaps" when a source never ran, failed, is dated later than now or is stale. The undecided lines are named on the page but do not turn the lamp,
    which shows source health."""
    gaps = coverage_findings(store)
    rows = source_rows(store, now, gaps)
    unplaced = gaps.get(None, [])
    whole = all(r["state"] == "ok" and not in_part(r) for r in rows) and not unplaced
    level = "gaps" if any(r["state"] != "ok" for r in rows) else ("whole" if whole else "part")
    return {"rows": rows, "unplaced": unplaced, "undecided": undecided_lines(store), "whole": whole, "level": level}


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


def gap_parts(findings):
    """Coverage findings: the rule, then the finding itself as a link named by its entity."""
    return [join([rule_link(f["rule_id"]), " ",
                  el("a", "on ", el("span", clean(parts(f["primary_entity"])[2], 80), cls="mono"),
                     f", {plural(len(f['notes']), 'note')}" if f["notes"] else None, href=url("/finding", id=f["finding_id"]),
                     title=clean(f["title"], 300))]) for f in findings]


COVERAGE_VERBS = {"never run": "never ran", "failed": "failed on the last run",
                  "not current": "hold a snapshot or a change record dated later than now",
                  "stale": "hold facts older than the refresh period"}


def source_clauses(cov):
    """Which sources did not run or do not hold now, and which are covered in part."""
    rows, bits = cov["rows"], []
    for state, verb in COVERAGE_VERBS.items():
        names = [r["name"] for r in rows if r["state"] == state]
        if names:
            bits.append(join([f"{len(names)} of {len(rows)} sources {verb} (",
                              join([el("span", n, cls="mono") for n in names], ", "), "). "]))
    for r in rows:
        if in_part(r):
            bits.append(join([el("span", r["name"], cls="mono"), " ran but is covered in part (",
                              join(gap_parts(r["gaps"]) + list(r["conflicts"]), "; "), "). "]))
    if cov["unplaced"]:
        bits.append(join(["Part of the model was not read or evaluated (", join(gap_parts(cov["unplaced"]), "; "), "). "]))
    return bits


# Sources of a fact that no collector's health covers. "builtin" is a constant of the model and
# "link" joins two facts that collectors wrote, so neither adds a source of its own.
DERIVED_SOURCES = ("builtin", "link")
# A record feed whose facts rest on a collector's health, as store.is_stale reads it.
FEED_COLLECTOR = {"aws.cloudtrail": "aws.state"}


def scope_of(store, entity_ids=(), sources=()):
    """Where everything a page shows comes from: the collectors, the record feeds the model
    keeps no health for, and whether anything could not be placed. `entity_ids` must be every
    entity the page shows, the far end of each edge included: a derived edge has no collector
    of its own, and its two ends say where it comes from. `sources` are the sources of the
    edges and records shown."""
    names = [s for s in sources]
    for eid in entity_ids:
        e = store.entity(eid, include_deleted=True) if eid else None
        names.append(e["source"] if e else None)
    known_feeds = {f["source"] for f in feeds(store)} | set(FEED_COLLECTOR)
    collectors, shown, unplaced = set(), set(), False
    for s in names:
        if s in known_feeds:
            shown.add(s)
            s = FEED_COLLECTOR.get(s)
            if s is None:
                continue
        if s in render.COLLECTORS:
            collectors.add(s)
        elif s not in DERIVED_SOURCES:
            unplaced = True
    return {"collectors": [c for c in render.COLLECTORS if c in collectors], "feeds": sorted(shown), "unplaced": unplaced}


def listed(names):
    """Names in mono, joined as a sentence joins them."""
    spans = [el("span", n, cls="mono") for n in names]
    if len(spans) < 2:
        return join(spans)
    return join([join(spans[:-1], ", "), " and ", spans[-1]])


def not_none(cov, rows=None):
    """Why an empty list of results does not mean none, in one plain sentence, or None when
    every source is current and covered in full. `rows` limits it to some of the sources."""
    rows = cov["rows"] if rows is None else rows
    bits = []
    for state, verb in COVERAGE_VERBS.items():
        names = [r["name"] for r in rows if r["state"] == state]
        if names:
            bits.append(f"{', '.join(names)} {verb}")
    part = [r["name"] for r in rows if in_part(r)]
    if part:
        bits.append(f"{', '.join(part)} {'is' if len(part) == 1 else 'are'} covered in part")
    if cov["unplaced"] and rows is cov["rows"]:
        bits.append("part of the model was not read or evaluated")
    return "This does not mean none: " + "; ".join(bits) + "." if bits else None


NO_RECORD = "The model holds no record, and these come from records: this does not mean none."


def coverage_line(cov, scope=None):
    """What the top of a page says when the model does not cover everything, in proportion to
    the gap. A source that never ran, failed, is dated later than now or is stale gives the filled block on every page.
    A model whose only gaps are sources covered in part gives one line, unless the page's own
    entities and edges come from such a source: then the block names it. `scope` is scope_of()
    for a page about one finding, entity or incident. The line says where the page's facts come
    from, never that the page is complete. A page that shows a fact from a source whose health
    the model does not keep gets the filled block whatever the sources say. None when there is
    nothing to say."""
    placed = not (scope and scope["unplaced"])
    if cov["whole"] and not cov["undecided"] and placed:
        return None
    waiting = join([el("a", plural(len(cov["undecided"]), "line") + " under Not evaluated", href="/overview#not-evaluated"), ". "]) \
        if cov["undecided"] else None
    sources = el("a", "Sources", href="/overview#sources")
    covers = "What this page shows covers only what was read. "
    if cov["level"] == "gaps" or not placed:
        # A fact whose source is no collector and no record feed: no health says whether it holds now.
        odd = None if placed else "A fact on this page comes from a source whose health the model does not keep. "
        return el("p", chip("not evaluated", "noteval"), " ", *source_clauses(cov), odd, waiting, covers, sources, cls="coverage")
    if not scope or not scope["collectors"]:
        return el("p", chip("in part", "part") if not cov["whole"] else None, " ", *source_clauses(cov), waiting, sources,
                  cls="coverage-note")
    rows = cov["rows"]
    own = [r for r in rows if r["name"] in scope["collectors"]]
    own_part = [r for r in own if in_part(r)]
    else_part = [r["name"] for r in rows if in_part(r) and r not in own]
    lead = ["The entities and edges on this page come from ", listed([r["name"] for r in own])]
    records = join([" It also shows records from ", listed(scope["feeds"]),
                    ": the model keeps no health for a record feed."]) if scope["feeds"] else None
    elsewhere = []
    if else_part:
        elsewhere.append(join([listed(else_part), " is" if len(else_part) == 1 else " are", " covered in part"]))
    if cov["unplaced"]:
        elsewhere.append("part of the model was not read or evaluated")
    elsewhere = join([" Elsewhere, ", join(elsewhere, ", and "), ". "]) if elsewhere else " "
    if own_part:
        named = [join([el("span", r["name"], cls="mono"), " ran but is covered in part (",
                       join(gap_parts(r["gaps"]) + list(r["conflicts"]), "; "), "). "]) for r in own_part]
        return el("p", chip("in part", "part"), " ", *lead, ". ", *named, records, elsewhere, waiting, covers, sources,
                  cls="coverage")
    if not else_part and not cov["unplaced"] and not cov["undecided"]:
        return None
    full = ", which is current and covered in full." if len(own) == 1 else (
        ", both current and covered in full." if len(own) == 2 else ", all current and covered in full.")
    return el("p", *lead, full, records, elsewhere, waiting, sources, cls="coverage-note")


# --- the frame -------------------------------------------------------------------------------------

LEGEND = (
    (lambda: sev("critical"), "Severity, in the rule's own word: critical, high, medium or low."),
    (lambda: status_chip("open"), "A finding or incident that holds now. A resolved one is shown muted."),
    (lambda: gate_chip("open"), "A deploy gate on an edge: open, closed, or not evaluated."),
    (lambda: src_chip("ok"), "A source whose last good run is inside its refresh period."),
    (lambda: src_chip("failed"), "Dashed red: a source whose last run failed, or a question the model cannot answer."),
    (lambda: chip("not evaluated", "noteval"), "Dashed purple: something the model could not read or decide. "
                                                "Never run, stale, not current, not known and covered in part all look like this. "
                                                "A dashed border is never a clean result."),
    (lambda: chip("in part", "part"), "Beside a source that ran: an open finding says part of it was not read or not evaluated. "
                                      "Its border is solid, as the lamp's ring is: the source did answer."),
    (lambda: chip("new", "new"), "First seen at or after the last snapshot."),
    (lambda: chip("removed", "st-resolved"), "An entity or edge the model no longer holds, kept on a resolved path."),
    (lambda: el("span", "type", cls="tag"), "A filled label with no border names an entity's type. It is not a state."),
    (lambda: join([lamp("whole"), " ", lamp("part"), " ", lamp("gaps")]),
     "The lamp by the name: filled when every source is current and covered in full, a solid ring when every source is "
     "current and the model is covered in part, a dashed ring when a source never ran, failed, is stale or is dated later "
     "than now."),
)


def strip(rows):
    cells = [el("li", el("span", s["name"], cls="mono"), " ", src_state(s)) for s in rows]
    return el("nav", el("ul", *cells), el("a", "Sources", href="/overview#sources"), cls="strip", aria_label="Source health")


def src_state(s):
    """A source's state in the CLI's word. One that ran but is covered in part keeps "ok",
    without the green fill, and gains the mark "in part"."""
    if in_part(s):
        return join([chip("ok", "src-ok-part"), " ", chip("in part", "part")])
    return src_chip(s["state"])


LAMPS = {"whole": ("lamp-ok", "Every source is current and covered in full."),
         "part": ("lamp-part", "Every source is current; the model is covered in part."),
         "gaps": ("lamp-gaps", "A source never ran, failed, is stale or is dated later than now.")}


def lamp(level):
    """The one light, in three shapes as well as colours: filled green, a solid purple ring,
    a dashed purple ring."""
    cls, words = LAMPS[level]
    return el("span", vh(words + " "), cls="lamp " + cls, title=words)


def page(ctx, store, title, current, *body, crumbs=(), show_coverage=False, cov=None, scope=None):
    cov = cov or coverage(store, ctx.now())
    rows = cov["rows"]
    nav = [el("a", label, href=path, aria_current="page" if path == current else None) for path, label in NAV]
    head = el("head", el("meta", charset="utf-8"), el("meta", name="viewport", content="width=device-width, initial-scale=1"),
              el("meta", name="color-scheme", content="light dark"), el("title", f"{title} · CodeGuardian"),
              el("link", rel="stylesheet", href="/static/app.css"))
    top = el("header", el("a", lamp(cov["level"]), "CodeGuardian", href="/", cls="mark"),
             el("nav", *nav, aria_label="Sections", cls="tabs"),
             el("div", el("span", "read-only", cls="chip chip-plain"), " ",
                el("span", clean(ctx.db_name, 80), cls="mono", title=str(ctx.db)), " ",
                el("span", "model time ", cls="muted"), when(ctx.now()), cls="where"), cls="top")
    trail = el("nav", *[join([el("a", label, href=href), el("span", " / ", aria_hidden="true")]) for label, href in crumbs],
               cls="crumbs", aria_label="Where this page sits") if crumbs else None
    legend = el("details", el("summary", "What the marks mean"),
                el("dl", *[join([el("dt", make()), el("dd", words)]) for make, words in LEGEND], cls="kv legend"))
    foot = el("footer", el("p", "Local console on 127.0.0.1. It never writes the model file. "
                                "Names, labels and notes are text from the environment, shown as text."), legend)
    main = el("main", trail, el("h1", title), coverage_line(cov, scope) if show_coverage else None, *body, id="main")
    return Safe("<!doctype html>") + el("html", head, el("body", el("a", "Skip to the page", href="#main", cls="skip"),
                                                        el("div", top, strip(rows), cls="frame"), main, foot), lang="en")


# --- findings: order, and what is new ------------------------------------------------------------

def rule_of(f):
    """The rule link for a row about one finding: a resolved finding's rule opens the wider list."""
    return rule_link(f["rule_id"], "open" if f["status"] == "open" else "all")


def sev_rank(f):
    return SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else len(SEVERITIES)


SORTS = {"severity": lambda f: (sev_rank(f), f["rule_id"], f["first_seen"], f["finding_id"]),
         "rule": lambda f: (f["rule_id"], sev_rank(f), f["first_seen"], f["finding_id"]),
         "first_seen": lambda f: (f["first_seen"], f["finding_id"])}


def last_snapshot(store):
    """The time of the newest snapshot the model applied, and the sources taken at it. None
    for a model with no snapshot."""
    applied = store.snapshots(statuses=("applied",))
    if not applied:
        return None
    at = max(s["at"] for s in applied)
    return {"at": at, "sources": sorted({s["source"] for s in applied if s["at"] == at})}


def is_new(f, cut):
    """First seen at or after the last snapshot: a comparison of two stored times. A finding
    that was resolved and opened again keeps its first time, so it does not count."""
    return bool(cut) and f["first_seen"] >= cut["at"]


def marks_new(store, cut):
    """Whether "new" says anything: not when the model has no snapshot, and not when every
    finding it holds was first seen at or after the last one."""
    return bool(cut) and not all(is_new(f, cut) for f in store.findings())


def snapshot_words(cut):
    return join(["the last snapshot (", join([el("span", s, cls="mono") for s in cut["sources"]], ", "), " at ", when(cut["at"]), ")"])


def path_line(store, f):
    hops = []
    for i, eid in enumerate(f["path"]):
        if i:
            hops.append(el("span", "→", vh(" to "), cls="arrow"))
        hops.append(ent(store, eid, link=False))
    return el("span", *hops, cls="pathline")


def where_line(store, f):
    """The path of a finding, or its one entity on a line of its own."""
    return path_line(store, f) if f["path"] else el("span", ent(store, f["primary_entity"], link=False), cls="pathline")


# --- start here: what to fix first -----------------------------------------------------------------

FIRST = 5
KIND_ORDER = {"path": 0, "detection": 1, "posture": 2}
KIND_WORDS = {"path": "attack path", "posture": "weak setting", "detection": "activity seen"}
TYPE_WORDS = {"iam_role": "role", "iam_user": "user", "s3_bucket": "bucket", "service_account": "service account",
              "service_principal": "service principal", "repo": "repository", "app": "application", "netpol": "network policy"}
SOURCE_WORDS = {"aws.state": "AWS account", "k8s.state": "Kubernetes cluster", "ai.inventory": "AI agent inventory",
                "github.state": "GitHub", "entra.state": "Entra ID"}
SOURCE_WORDS["gcp.state"] = "Google Cloud"
ORDER_WORDS = ("Open findings only. The most severe come first. At the same severity an attack path comes before activity "
               "that was seen, and that before a single weak setting; then what is new since the last snapshot; then the "
               "oldest. Findings of one rule stand together, at the place of the first of them. This is a sort of what the "
               "model holds. It is not a score, and it knows nothing of what matters most to your business.")


def fix_order(open_rows, cut, marking):
    """The open findings in the order to work through them. Every part of the key is a value
    the model holds; the finding ID ends it, so two runs give one order."""
    return sorted(open_rows, key=lambda f: (sev_rank(f), KIND_ORDER.get(f["kind"], len(KIND_ORDER)),
                                            0 if marking and is_new(f, cut) else 1, f["first_seen"], f["finding_id"]))


def fix_groups(ordered):
    """The ordered findings, those of one rule together, each rule at the place of its first."""
    groups = {}
    for f in ordered:
        groups.setdefault(f["rule_id"], []).append(f)
    return list(groups.values())


def short_name(store, eid):
    """A short name for a list: the display name without the native ID after it, or the last
    piece of an ARN. The whole ID is on the entity's page and in the link's tooltip."""
    native = parts(eid)[2]
    shown = display_name(store, eid)
    if native and shown.endswith(f" ({native})"):
        return clean(shown[: -len(native) - 3], 80)
    if native.startswith("arn:"):
        return clean(native.rsplit(":", 1)[-1].rsplit("/", 1)[-1] or native, 80)
    return clean(native or str(eid), 80)


def type_word(eid):
    domain, etype, _ = parts(eid)
    word = TYPE_WORDS.get(etype, etype.replace("_", " ") or domain)
    return word.removeprefix(domain + " ") if domain else word


def place(store, f):
    """Where one finding is, as a link to it: the two ends of a path, or the one entity."""
    if len(f["path"]) > 1:
        a, b = f["path"][0], f["path"][-1]
        words = [el("span", type_word(a), cls="muted"), " ", el("b", short_name(store, a)), el("span", " → ", vh("to "), cls="arrow"),
                 el("span", type_word(b), cls="muted"), " ", el("b", short_name(store, b))]
    else:
        e = f["primary_entity"]
        words = [el("span", type_word(e), cls="muted"), " ", el("b", short_name(store, e))]
    return el("a", *words, href=url("/finding", id=f["finding_id"]), cls="place")


def fix_item(store, fs, cut, marking):
    f = fs[0]
    known = explain(f["rule_id"])
    more = len(fs) - 3
    where = [el("li", place(store, x)) for x in fs[:3]]
    if more > 0:
        where.append(el("li", el("a", f"and {more} more", href=url("/findings", rule=f["rule_id"]))))
    head = el("a", headline(f), href=url("/finding", id=f["finding_id"]) if len(fs) == 1 else url("/findings", rule=f["rule_id"]))
    marks = [sev(f["severity"]), " ", chip(KIND_WORDS.get(f["kind"], f["kind"]), "kind")]
    if marking and any(is_new(x, cut) for x in fs):
        marks += [" ", chip("new", "new")]
    if f["rule_id"] in coverage_rules():
        marks += [" ", chip("not evaluated", "noteval")]
    body = [el("p", known["why"]), el("p", el("b", "Next step. "), known["fix"], cls="do")] if known else [
        el("p", clean(f["title"], 300)),
        el("p", "This console has no plain-words guide for this rule yet. Open the finding for its notes.", cls="muted")]
    return el("li", el("h3", head), el("p", *marks, cls="marks"), *body,
              el("div", el("span", "Where" if len(fs) == 1 else f"Where ({len(fs)} places)", cls="label"), el("ul", *where, cls="plain"),
                 cls="where-list"),
              el("p", "Rule ", rule_link(f["rule_id"]), cls="rule-ref"), cls="fix")


def checked(cov, records):
    """Each source in a short sentence, in the CLI's own state words. `records` is whether the
    model holds any record."""
    items = []
    for s in cov["rows"]:
        if s["state"] != "ok":
            words = s["words"]
        elif in_part(s):
            words = "It ran, but part of what it reads was refused or not evaluated. Findings may be missing."
        elif s["never"]:
            # `findings` ends this source's line with "not evaluated:" and the list.
            words = f"It ran. Not evaluated: {plural(len(s['never']), 'thing')} that its collector does not read."
        else:
            words = "Read in full."
        items.append(el("li", el("span", SOURCE_WORDS.get(s["name"], s["name"]), cls="src-name"), " ", el("span", src_state(s), cls="nw"),
                        el("span", words, cls="src-words"),
                        el("span", el("span", s["name"], cls="mono"), " · last good run ", when(s["last"]), cls="muted small")))
    no_record = None if records else el(
        "p", chip("not evaluated", "noteval"), " No activity record has been read. This page can say how things are set up; "
        "it cannot say what has happened. ", cls="qualifier")
    return section("What was checked", el("ul", *items, cls="checked"), no_record,
                   el("p", el("a", "Source detail and what each collector never reads", href="/overview#sources"), cls="more"),
                   note="A finding covers only what was read. Anything not read is a gap, not a clean result.", id="checked")


def start(ctx, store, q):
    rows = store.findings()
    open_rows = [f for f in rows if f["status"] == "open"]
    cut = last_snapshot(store)
    marking = marks_new(store, cut)
    groups = fix_groups(fix_order(open_rows, cut, marking))
    cov = coverage(store, ctx.now())
    unread = any(r["never"] for r in cov["rows"])
    clean_read = cov["whole"] and not cov["undecided"] and not unread
    open_incidents = [i for i in store.incidents() if i["status"] == "open"]

    if groups:
        lead = el("p", f"{plural(len(open_rows), 'finding')} {'is' if len(open_rows) == 1 else 'are'} open, from "
                       f"{plural(len(groups), 'rule')}. Work down the list: it is in the order to fix them.", cls="lead")
    elif clean_read:
        lead = el("p", "Nothing is open. Every source was read in full, and no rule has an open finding.", cls="lead")
    else:
        lead = el("p", "No finding is open in what was read. That is not a clean result: part of the environment was not "
                       "read, as the line above and the list under What was checked say." if coverage_line(cov) else
                       "No finding is open in what was read. That is not a clean result: part of the environment was not "
                       "read, as the list under What was checked says.", cls="lead unanswered")
    alarm = el("p", el("b", f"{plural(len(open_incidents), 'incident')} open. "),
               "An incident is several findings that share the same things inside a short time: the nearest this tool comes "
               "to saying something is happening now. ",
               el("a", "Look at the incident" if len(open_incidents) == 1 else "Look at the incidents",
                  href=url("/incident", id=open_incidents[0]["incident_id"]) if len(open_incidents) == 1 else "/incidents"),
               cls="alarm") if open_incidents else None
    shown = groups[:FIRST]
    rest = len(groups) - len(shown)
    todo = el("ol", *[fix_item(store, fs, cut, marking) for fs in shown], cls="fixes") if shown else None
    after = [el("a", f"See all {len(open_rows)} open findings" if len(open_rows) > 1 else "See the finding", href="/findings")]
    if rest > 0:
        after = [f"{plural(rest, 'more rule')} {'has' if rest == 1 else 'have'} open findings. "] + after
    counts = [join([el("a", f"{n} {s}", href=url("/findings", severity=s)) if n else el("span", f"0 {s}", cls="muted")])
              for s in SEVERITIES for n in [sum(1 for f in open_rows if f["severity"] == s)]]
    tally = el("p", "Open now: ", join(counts, " · "), " · ",
               el("a", f"{len(rows) - len(open_rows)} resolved", href=url("/findings", status="resolved")), ". ",
               el("a", "The full picture", href="/overview"), " has the table by kind, every source and the record feeds.",
               cls="tally")
    return page(ctx, store, "Start here", "/", lead, alarm,
                section("Fix first", todo, el("p", *after, cls="more"),
                        el("details", el("summary", "How this order is made"), el("p", ORDER_WORDS)), id="fix-first") if shown else None,
                checked(cov, feeds(store)), tally, show_coverage=True, cov=cov)


# --- overview ----------------------------------------------------------------------------------------

def overview(ctx, store, q):
    rows = store.findings()
    open_rows = [f for f in rows if f["status"] == "open"]
    matrix = []
    for kind in KINDS:
        cells = [el("th", kind, scope="row")]
        for s in SEVERITIES:
            n = sum(1 for f in open_rows if f["kind"] == kind and f["severity"] == s)
            cells.append(td(el("a", str(n), vh(f" open {s} {kind} findings"), href=url("/findings", kind=kind, severity=s)) if n
                            else el("span", "0", cls="muted"), "num"))
        total = sum(1 for f in open_rows if f["kind"] == kind)
        cells.append(td(el("a", str(total), vh(f" open {kind} findings"), href=url("/findings", kind=kind)) if total
                        else el("span", "0", cls="muted"), "num total"))
        matrix.append(el("tr", *cells))
    counts = el("div", el("table", el("caption", "Open findings by kind and severity", cls="vh"),
                          el("thead", el("tr", el("th", "open findings", scope="col"),
                                         *[el("th", sev(s), scope="col", cls="num") for s in SEVERITIES],
                                         el("th", "all", scope="col", cls="num"))),
                          el("tbody", *matrix), cls="matrix"), cls="scroll", tabindex="0", role="region",
                aria_label="Open findings by kind and severity")
    resolved = len(rows) - len(open_rows)
    incidents = store.incidents()
    cut = last_snapshot(store)
    tail = [el("a", f"{resolved} resolved", href=url("/findings", status="resolved")), " · ",
            el("a", plural(sum(1 for i in incidents if i["status"] == "open"), "open incident"), href="/incidents"),
            " · ", f"{len(store.entities())} entities in the model"]
    if marks_new(store, cut):
        fresh = sum(1 for f in open_rows if is_new(f, cut))
        tail = [el("a", f"{fresh} new", href=url("/findings", new="1")), " since ", snapshot_words(cut), " · "] + tail

    paths = sorted((f for f in open_rows if f["kind"] == "path"), key=SORTS["severity"])
    path_rows = [[sev(f["severity"]), rule_link(f["rule_id"]), el("div", title_link(f), path_line(store, f)),
                  el("span", plural(len(f["notes"]), "note") if f["notes"] else "", cls="muted nw")] for f in paths]

    cov = coverage(store, ctx.now())
    lines = cov["undecided"]
    # The top of the page already says this. It is said again under the counts only when the
    # "Not evaluated" section stands between the two.
    qualifier = el("p", chip("not evaluated", "noteval") if cov["level"] == "gaps" else chip("in part", "part"), " ", *source_clauses(cov),
                   "A 0 here counts what was read; it does not mean none.", cls="qualifier") if lines and not cov["whole"] else None
    feed_rows = [[el("span", f["source"], cls="mono"), td(str(f["records"]), "num"), when(f["newest"])] for f in feeds(store)]
    no_record = None if feed_rows else el(
        "p", chip("not evaluated", "noteval"), " The model holds no record, so no detection or incident could open. "
        "A 0 for detections or incidents does not mean none.", cls="qualifier")
    src_rows = []
    for s in cov["rows"]:
        detail = [el("div", s["words"]) if s["words"] else None]
        detail += [el("div", part) for part in gap_parts(s["gaps"])]
        detail += [el("div", chip("not evaluated", "noteval"), " ", c) for c in s["conflicts"]]
        if s["never"]:
            detail.append(el("details", el("summary", chip("not evaluated", "noteval"), " ",
                                              f"{plural(len(s['never']), 'thing')} this collector never reads"),
                             el("ul", *[el("li", clean(u, 400)) for u in s["never"]], cls="notes")))
        src_rows.append([el("span", s["name"], cls="mono"), src_state(s), when(s["last"]), s["period"],
                         el("div", *detail)])
    undecided = section("Not evaluated", el("ul", *[el("li", line) for line in lines], cls="notes") if lines
                        else el("p", "The CLI prints nothing under this heading: every event's actor was resolved, no record is held "
                                     "undecided, no IAM change record was left unapplied, and no snapshot was refused. A source that did "
                                     "not run, or ran and is covered in part, is named in Sources.", cls="empty"),
                        id="not-evaluated",
                        note="What the CLI prints under this heading: records and snapshots the model could not decide." if lines else None)
    return page(ctx, store, "Full picture", "/overview",
                undecided if lines else None,
                section("Findings", counts, qualifier, no_record, el("p", *tail, cls="lede")),
                section("Attack paths", table(["severity", "rule", "path", "notes"], path_rows, "Open attack paths",
                                              empty="No path rule has an open finding.", why=not_none(cov)),
                        note="Chains across sources that are open now. Each hop is an entity; each link is an edge the model holds."),
                section("Sources", table(["source", "state", "last good run", "refresh", "what to know"], src_rows, "Sources"),
                        id="sources",
                        note="A finding covers only what its sources read. A source that failed, never ran, is stale, is dated later "
                             "than now or is covered in part leaves a gap, not a clean result."),
                section("Record feeds",
                        table(["feed", el("th", "records", scope="col", cls="num"), "newest record"], feed_rows, "Record feeds",
                              empty="The model holds no record. Detections and incidents come from records, so there are none to show.",
                              why="This does not mean nothing happened."),
                        note="Detections and incidents come from records that the watch command reads. The model keeps no health "
                             "for a feed: a feed that is absent here, or whose newest record is old, may be quiet or may not be connected."),
                None if lines else undecided, show_coverage=True, cov=cov)


# --- findings ------------------------------------------------------------------------------------------

def select(name, label, options, current, blank="any", required=False):
    """A select. blank names the empty choice; None leaves it out. An option is a value, or a
    pair of value and words."""
    choices = [("", blank)] if blank is not None else []
    choices += [o if isinstance(o, tuple) else (o, o) for o in options]
    return el("label", el("span", label),
              el("select", *[el("option", words, value=v, selected=(v == (current or "")) or None) for v, words in choices],
                 name=name, required=required or None))


def sort_head(label, key, keep, sort, direction):
    """A column head that sorts by its column: a link that reloads the list, since the console
    has no script. Every value in the link was checked against a fixed set first."""
    active = sort == key
    nxt = "desc" if active and direction == "asc" else "asc"
    arrow = (" ↑" if direction == "asc" else " ↓") if active else ""
    return el("th", el("a", label + arrow, vh(f", sort {'descending' if nxt == 'desc' else 'ascending'}"),
                       href=url("/findings", **{**keep, "sort": key, "dir": nxt})), scope="col",
              aria_sort=("ascending" if direction == "asc" else "descending") if active else None)


def findings(ctx, store, q):
    status = q.get("status") if q.get("status") in STATUSES else "open"
    kind = q.get("kind") if q.get("kind") in KINDS else None
    severity = q.get("severity") if q.get("severity") in SEVERITIES else None
    rules = sorted({f["rule_id"] for f in store.findings()})
    rule = q.get("rule") if q.get("rule") in rules else None
    words = q.get("q", "").strip()[:200]
    sort = q.get("sort") if q.get("sort") in SORTS else "severity"
    direction = q.get("dir") if q.get("dir") in ("asc", "desc") else "asc"
    cut = last_snapshot(store)
    marking = marks_new(store, cut)
    only_new = q.get("new") == "1" and marking

    rows = store.findings(status=None if status == "all" else status)
    rows = [f for f in rows if (not kind or f["kind"] == kind) and (not severity or f["severity"] == severity)
            and (not rule or f["rule_id"] == rule) and (not only_new or is_new(f, cut))
            and (not words or words.lower() in " ".join([f["title"], headline(f), f["primary_entity"], *f["path"], *f["notes"]]).lower())]
    rows.sort(key=SORTS[sort], reverse=direction == "desc")
    keep = {"status": status if status != "open" else None, "kind": kind, "severity": severity, "rule": rule, "q": words,
            "new": "1" if only_new else None}

    form = el("form", select("status", "status", STATUSES, status, blank=None), select("kind", "kind", KINDS, kind),
              select("severity", "severity", SEVERITIES, severity), select("rule", "rule", rules, rule),
              select("new", "first seen", (("1", "since the last snapshot"),), "1" if only_new else "", blank="any time") if marking else None,
              el("label", el("span", "contains"), el("input", type="search", name="q", value=words, maxlength="200")),
              el("input", type="hidden", name="sort", value=sort), el("input", type="hidden", name="dir", value=direction),
              el("button", "Filter", type="submit"), el("a", "Reset", href="/findings", cls="reset"),
              method="get", action="/findings", cls="filters")
    order = {"severity": "severity, then rule", "rule": "rule, then severity", "first_seen": "first seen"}[sort]
    # A column that would say the same word on every row is left out, and the summary says the word once.
    what = " ".join(w for w in (status if status != "all" else None, kind, "finding" if len(rows) == 1 else "findings") if w)
    summary = [f"{len(rows)} {what} shown, by {order}{', descending' if direction == 'desc' else ''}. "]
    if sort != "first_seen":
        summary.append("The CLI lists by first seen; the first seen column sorts that way. ")
    if cut and not marking:
        summary += ["Every finding was first seen at or after ", snapshot_words(cut), ", so none is marked new."]
    elif marking:
        summary += [f"{sum(1 for f in rows if is_new(f, cut))} of them new: first seen at or after ", snapshot_words(cut),
                    ". A finding that was resolved and opened again keeps its first time and is not counted."]
    body = [[sev(f["severity"]), rule_link(f["rule_id"], status),
             el("div", title_link(f), join([" ", chip("new", "new")]) if marking and is_new(f, cut) else None, where_line(store, f)),
             status_chip(f["status"]) if status == "all" else None, None if kind else el("span", f["kind"], cls="muted"),
             td(str(len(f["notes"])) if f["notes"] else el("span", "0", cls="muted"), "num"), when(f["first_seen"])] for f in rows]
    body = [[c for c in row if c is not None] for row in body]
    head = [sort_head("severity", "severity", keep, sort, direction), sort_head("rule", "rule", keep, sort, direction),
            "finding", "status" if status == "all" else None, None if kind else "kind", el("th", "notes", scope="col", cls="num"),
            sort_head("first seen", "first_seen", keep, sort, direction)]
    head = [h for h in head if h is not None]
    cov = coverage(store, ctx.now())
    why = not_none(cov) or (NO_RECORD if kind == "detection" and not feeds(store) else None)
    return page(ctx, store, "Findings", "/findings", form, el("p", *summary, cls="lede"),
                table(head, body, "Findings", empty="No finding matches this filter.", why=why),
                show_coverage=True, cov=cov)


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
        facts.append(el("div", gate_chip(attrs["gate"])))
    for t in attrs.get("triggers") or []:
        if isinstance(t, dict):
            facts.append(el("div", "trigger ", el("span", clean(f"{t.get('trigger')} {t.get('ref') or ''}".strip(), 200), cls="mono"), " ",
                            gate_chip(str(t.get("gate")))))
    for r in attrs.get("reasons") or []:
        facts.append(el("div", clean(r, 1500), cls="why"))
    for n in attrs.get("not_evaluated") or []:
        facts.append(el("div", chip("not evaluated", "noteval"), " ", clean(n, 1500), cls="why"))
    rest = {k: v for k, v in attrs.items() if k not in ("gate", "triggers", "reasons", "not_evaluated") and v not in ([], None, "")}
    if rest:
        facts.append(el("dl", *[join([el("dt", k), el("dd", value(v, 400))]) for k, v in sorted(rest.items())], cls="kv"))
    gone = el("span", chip("removed", "st-resolved"), " at ", when(e["deleted_at"])) if e["deleted_at"] else None
    return el("li", el("div", el("span", "↓" if forward else "↑", cls="dir", aria_hidden="true"), vh("edge: "),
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
        if e and e["deleted_at"]:
            meta += [" ", chip("removed", "st-resolved"), " at ", when(e["deleted_at"])]
        items.append(el("li", el("span", vh("hop "), str(i + 1), cls="hop-n"), el("div", ent(store, eid), el("div", *meta, cls="muted small")),
                        cls="hop" + (" gone" if e and e["deleted_at"] else "")))
    return el("ul", *items, cls="ladder")


def finding(ctx, store, q):
    f = store.finding(q.get("id", ""))
    if not f:
        raise NotFound("no finding has this ID")
    cut = last_snapshot(store)
    wider = "open" if f["status"] == "open" else "all"
    facts = el("dl", el("dt", "finding"), el("dd", el("span", f["finding_id"], cls="mono")),
               el("dt", "rule"), el("dd", rule_link(f["rule_id"], wider), el("span", f" v{int(f['rule_version'])}", cls="mono"), " ",
                                    el("span", f["kind"], cls="muted")),
               el("dt", "primary"), el("dd", ent(store, f["primary_entity"])),
               el("dt", "first seen"), el("dd", when(f["first_seen"])), el("dt", "last seen"), el("dd", when(f["last_seen"])),
               el("dt", "frameworks"), el("dd", ", ".join(f["frameworks"]) or el("span", "none", cls="muted")), cls="kv facts")
    notes = el("ul", *[el("li", clean(n, render.NOTE_LIMIT)) for n in f["notes"]], cls="notes") if f["notes"] \
        else el("p", "The rule wrote no note on this finding.", cls="empty")
    notes_section = section("Notes", notes, note="What the rule could not decide, or wants read with the finding.", id="notes")
    events = [store.event(e) for e in f["events"]]
    ev_rows = [[when(ev["time"]), el("span", clean(ev["action"], 200), cls="mono"),
                ent(store, ev["actor"]) if ev["actor"] else chip("actor not resolved", "noteval"),
                ev["outcome"], el("span", ev["source"], cls="mono")] for ev in events if ev]
    in_incidents = [i for i in store.incidents() if f["finding_id"] in i["finding_ids"]]
    others = [e for e in f["entities"] if e not in f["path"] and e != f["primary_entity"]]
    steps = [e["source"] for a, b in zip(f["path"], f["path"][1:]) for e, _ in hop_edges(store, a, b)]
    scope = scope_of(store, [f["primary_entity"], *f["path"], *f["entities"], *[ev["actor"] for ev in events if ev and ev["actor"]]],
                     steps + [ev["source"] for ev in events if ev])
    known = explain(f["rule_id"])
    plain = el("div", el("p", el("span", "The rule says", cls="label"), " ", clean(f["title"], 300), cls="rule-says"),
               el("div", el("h2", "Why it matters"), el("p", known["why"])),
               el("div", el("h2", "What to do"), el("p", known["fix"])), cls="explain") if known else None
    return page(ctx, store, headline(f), "/findings",
                el("p", sev(f["severity"]), " ", status_chip(f["status"]), " ",
                   join([chip("new", "new"), " "]) if marks_new(store, cut) and is_new(f, cut) else None,
                   join([chip("not evaluated", "noteval"), " "]) if f["status"] == "open" and f["rule_id"] in coverage_rules() else None,
                   join([el("a", plural(len(f["notes"]), "note"), href="#notes"), " "]) if f["notes"] and f["path"] else None,
                   *[el("a", f"in incident {i['incident_id'][:8]} ({plural(len(i['finding_ids']), 'finding')})",
                        href=url("/incident", id=i["incident_id"])) for i in in_incidents], cls="badges"),
                plain,
                el("h2", "The evidence", cls="evidence") if known else None,
                facts,
                notes_section if f["notes"] else None,
                section("Path", path_ladder(store, f),
                        note="Read down. A numbered row is an entity; the row between two is the edge that joins them, with the source that wrote it.")
                if f["path"] else None,
                None if f["notes"] else notes_section,
                section("Records", table(["time", "action", "actor", "outcome", "source"], ev_rows, "Records of this finding")) if ev_rows else None,
                section("Other entities", el("ul", *[el("li", ent(store, e)) for e in others], cls="plain")) if others else None,
                crumbs=(("Findings", "/findings"),
                        (f["rule_id"], url("/findings", rule=f["rule_id"], status=wider if wider != "open" else None))),
                show_coverage=True, scope=scope)


# --- entity ----------------------------------------------------------------------------------------------

def entity(ctx, store, q):
    eid = q.get("id", "")
    e = store.entity(eid, include_deleted=True)
    if not e:
        raise NotFound("the model holds no entity with this ID")
    rows = []
    for k, v in sorted(e["attrs"].items()):
        unknown = (e["type"], k) in UNKNOWN_ATTRS and not_known(e["type"], k, e["attrs"])
        rows.append([el("span", k, cls="mono"), el("div", value(v), " ", chip("not known", "noteval") if unknown else None, cls="val")])
    for etype, attr in sorted(UNKNOWN_ATTRS):
        if etype == e["type"] and attr not in e["attrs"] and not_known(etype, attr, e["attrs"]):
            rows.append([el("span", attr, cls="mono"), el("div", el("span", "absent", cls="muted"), " ", chip("not known", "noteval"))])
    labels = [[el("div", el("span", clean(f"{group}.{k}", 300), cls="mono")), el("span", clean(v, 600), cls="env")]
              for group, values in sorted(e["labels"].items()) for k, v in sorted(values.items())]

    def edge_rows(direction):
        out = []
        for x in store.edges(eid, None, direction):
            other = x["dst"] if direction == "out" else x["src"]
            gate = x["attrs"].get("gate")
            out.append([el("span", x["type"], cls="mono"), ent(store, other), gate_chip(gate) if gate else "",
                        el("span", x["source"], cls="mono"), when(x["observed_at"])])
        return out

    named = sorted((f for f in store.findings() if eid in f["entities"] or eid == f["primary_entity"] or eid in f["path"]),
                   key=SORTS["severity"])
    f_rows = [[sev(f["severity"]), rule_of(f), title_link(f), status_chip(f["status"])] for f in named]
    facts = el("dl", el("dt", "id"), el("dd", el("span", clean(eid, 600), cls="mono")),
               el("dt", "type"), el("dd", el("span", e["type"], cls="mono"), " ", el("span", e["domain"], cls="muted")),
               el("dt", "source"), el("dd", el("span", e["source"], cls="mono"), ", seen ", when(e["observed_at"])),
               el("dt", "first seen"), el("dd", when(e["first_seen"])), el("dt", "last seen"), el("dd", when(e["last_seen"])),
               el("dt", "removed"), el("dd", when(e["deleted_at"])) if e["deleted_at"] else el("dd", el("span", "no", cls="muted")),
               cls="kv facts")
    cov = coverage(store, ctx.now())
    around = [x for d in ("out", "in") for x in store.edges(eid, None, d)]
    scope = scope_of(store, [eid, *[x["src"] for x in around], *[x["dst"] for x in around]], [x["source"] for x in around])
    # An empty list of edges rests on the entity's own collector; an empty list of findings on every source.
    own = not_none(cov) if scope["unplaced"] else not_none(cov, [r for r in cov["rows"] if r["name"] in scope["collectors"]])
    return page(ctx, store, clean(display_name(store, eid), 200), None,
                el("p", el("span", e["type"], cls="tag"), cls="badges"), facts,
                section("Findings that name it", table(["severity", "rule", "finding", "status"], f_rows, "Findings that name this entity",
                                                       empty="No finding names this entity.", why=not_none(cov))),
                section("Attrs", table(["attr", "value"], rows, "Attrs", empty="The collector wrote no attr.")),
                section("Edges out", table(["edge", "to", "gate", "source", "seen"], edge_rows("out"), "Edges out", empty="No edge leaves it.",
                                           why=own)),
                section("Edges in", table(["edge", "from", "gate", "source", "seen"], edge_rows("in"), "Edges in", empty="No edge reaches it.",
                                          why=own)),
                section("Labels", table(["label", "text"], labels, "Labels"),
                        note="Text from the environment. Anyone who can label the resource chose it.") if labels else None,
                crumbs=(("Overview", "/"),), show_coverage=True, cov=cov, scope=scope)


# --- incidents -------------------------------------------------------------------------------------------

def incidents(ctx, store, q):
    rows = []
    for inc in store.incidents():
        fs = members(store, inc)
        worst = min((sev_rank(f) for f in fs), default=len(SEVERITIES) - 1)
        rows.append([el("a", inc["incident_id"][:8], href=url("/incident", id=inc["incident_id"]), cls="mono"),
                     status_chip(inc["status"]), sev(SEVERITIES[min(worst, len(SEVERITIES) - 1)]), td(str(len(fs)), "num"),
                     when(inc["first_seen"]), when(inc["last_seen"]),
                     el("ul", *[el("li", ent(store, e, link=False)) for e in inc["entities"][:4]], cls="plain") if inc["entities"]
                     else el("span", "none", cls="muted")])
    cov = coverage(store, ctx.now())
    return page(ctx, store, "Incidents", "/incidents",
                el("p", "An incident joins findings that share entities inside one window of time. "
                        "Incidents come from records that the watch command reads.", cls="lede"),
                table(["incident", "status", "worst", el("th", "findings", scope="col", cls="num"), "first seen", "last seen",
                       "shared entities"], rows, "Incidents", empty="No incident.",
                      why=not_none(cov) if feeds(store) else NO_RECORD),
                show_coverage=True, cov=cov)


def incident(ctx, store, q):
    inc = store.incident(q.get("id", ""))
    if not inc:
        raise NotFound("no incident has this ID")
    fs = members(store, inc)
    by_id = {f["finding_id"]: f for f in fs}
    f_rows = [[sev(f["severity"]), rule_of(f), title_link(f), status_chip(f["status"]), when(f["first_seen"])]
              for f in sorted(fs, key=SORTS["first_seen"])]
    in_findings = {e for f in fs for e in f["events"]}
    t_rows = []
    records = timeline(store, inc)
    for ev in records:
        ua = ev["attrs"].get("user_agent")
        why = "in a finding" if ev["event_id"] in in_findings else "same actor, same window"
        t_rows.append([el("div", when(ev["time"]), el("div", why, ", from ", el("span", ev["source"], cls="mono"), cls="muted small")),
                       el("div", el("span", clean(ev["action"], 200), cls="mono"),
                          el("div", "user agent: ", el("span", clean(ua, 200), cls="env"), cls="muted small ua") if ua else None),
                       ev["outcome"],
                       ent(store, ev["actor"], breaks=True) if ev["actor"] else chip("actor not resolved", "noteval"),
                       el("ul", *[el("li", ent(store, t, breaks=True)) for t in ev["targets"][:4]], cls="plain")])
    p = respond.plan(store, inc)
    steps = []
    for step in p["steps"]:
        r = respond.render(step)
        because = [el("li", rule_of(by_id[fid]), " ", title_link(by_id[fid])) if fid in by_id
                   else el("li", "finding ", el("span", fid[:8], cls="mono")) for fid in step.get("because", [])]
        steps.append(el("li", el("div", el("span", step["action_id"], cls="mono verb"), " ", respond.CATALOG[step["action_id"]]["summary"]),
                        el("div", "because of", el("ul", *because, cls="plain"), cls="muted small because"),
                        el("p", el("span", "Read first: ", cls="verb"), r["note"], cls="caution") if r["note"] else None,
                        el("pre", *[el("code", pre(c), cls="cmd") for c in r["commands"]]),
                        el("pre", pre(r["manifest"])) if r["manifest"] else None))
    refused = [el("li", "refused ", el("span", clean(r["action_id"], 100), cls="mono"), ": ", clean(r["reason"], 600)) for r in p["refused"]]
    plan = [el("p", chip("dry run"), " Nothing has been executed. These are commands for a person to read and run.", cls="lede"),
            el("ol", *steps, cls="steps") if steps else el("p", "No steps: no open finding in this incident has a catalog action.", cls="empty"),
            el("ul", *refused, cls="notes") if refused else None]
    facts = el("dl", el("dt", "incident"), el("dd", el("span", inc["incident_id"], cls="mono")),
               el("dt", "window"), el("dd", when(inc["first_seen"]), " to ", when(inc["last_seen"])),
               el("dt", "shared"), el("dd", el("ul", *[el("li", ent(store, e)) for e in inc["entities"]], cls="plain")
                                      if inc["entities"] else el("span", "none", cls="muted")), cls="kv facts")
    return page(ctx, store, f"Incident {inc['incident_id'][:8]}", "/incidents",
                el("p", status_chip(inc["status"]), " ", plural(len(fs), "finding"), cls="badges"), facts,
                section("Timeline", table(["time", "action", "outcome", "actor", "targets"], t_rows, "Timeline"),
                        note="Records of the member findings, and every record by an entity the incident touches, inside its window."),
                section("Findings", table(["severity", "rule", "finding", "status", "first seen"], f_rows, "Findings of this incident"),
                        note="In the order they were first seen."),
                section("Response plan", *plan), crumbs=(("Incidents", "/incidents"),), show_coverage=True,
                scope=scope_of(store, [*inc["entities"], *[e for f in fs for e in (f["primary_entity"], *f["path"], *f["entities"])],
                                       *[e for ev in records for e in (ev["actor"], *ev["targets"]) if e]],
                               [ev["source"] for ev in records]))


# --- ask ---------------------------------------------------------------------------------------------------

def ask_form(ctx, question="", chosen=""):
    fields = [el("label", el("span", "question"), el("textarea", question, name="question", rows="2", maxlength="1000", required=True))]
    if ctx.recorded:
        fields.append(select("answer", "recorded answer", tuple(ctx.recorded), chosen, blank="choose one", required=True))
    fields += [el("input", type="hidden", name="token", value=ctx.token), el("button", "Ask", type="submit")]
    return el("form", *fields, method="post", action="/ask#verdict", cls="ask")


def asking(ctx):
    """Where the question box sends a question, and whether that is off this machine: the words
    the page shows beside the box and the console prints when it starts, so the reader knows
    before a question goes (slice 8e's rule for `explain`). What goes is the question and the
    query language, as for `ask`: never a name or a value from the model."""
    if ctx.recorded:
        return "A recorded answer file stands in for the model: a question is sent nowhere.", False
    if not ctx.provider:
        return "No model is set for this console, so the question box sends nothing anywhere.", False
    if ctx.provider != "ollama":
        return "Each question leaves this machine: it goes to the Claude API, with the query language.", True
    from ...providers import OllamaProvider
    from ..cli import _loopback, _proxy, _where

    host = OllamaProvider().host
    proxy = _proxy(host)
    to = f"Ollama at {_where(host)}" + (f", through the proxy {_where(proxy)}" if proxy else "")
    if _loopback(host) and proxy is None:
        return f"Each question goes to {to}, which is this machine, with the query language.", False
    return f"Each question leaves this machine: it goes to {to}, with the query language.", True


def ask_page(ctx, store, q, result=None, held=(), error=None, question="", chosen=""):
    words, leaves = asking(ctx)
    if ctx.provider is None and not ctx.recorded:
        out = [el("p", words, " Start the console with --provider NAME to ask a model, or with --answers DIR to replay "
                       "recorded answers.", cls="empty")]
    else:
        out = [el("p", "A model writes a query from your question and the query language; code checks the query and runs it "
                       "read-only. The model never sees the data.", cls="lede"),
               el("p", chip("leaves this machine", "part") if leaves else None, " ", words, cls="qualifier", id="asking"),
               ask_form(ctx, question, chosen)]
    if error:
        out.append(section("No answer", el("p", error)))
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
        rows = [[ent(store, r["id"]), ent(store, r["from"]) if r["from"] != r["id"] else el("span", "itself", cls="muted"),
                 join([chip("not evaluated", "noteval"), " ", ", ".join(r["not_evaluated"])]) if r.get("not_evaluated") else ""]
                for r in result["rows"]]
        kind = {"answer": "src-ok", "not evaluated": "noteval", "not an answer": "verdict-none"}[verdict]
        out.append(section("Verdict", el("p", chip(verdict, kind), " exit code the CLI would give: ",
                                         el("span", "0" if verdict == "answer" else "2", cls="mono", id="exit-code")),
                           el("ul", *lines, cls="notes") if lines else None, id="verdict"))
        whole = verdict == "answer"
        if whole or rows:
            listing = table(["result", "from", "marks"], rows, "Rows of the answer", empty="No rows.")
            if not whole:
                listing = el("div", listing, cls="incomplete")
        else:
            # Nothing found, and the verdict is not "answer": the box stays dashed and says what an empty list means here.
            listing = el("p", "Nothing to list: the query cannot match. " if gap else "No rows in what the model could read. ",
                         "This does not mean none: read the verdict above.", cls="empty unanswered")
        out.append(section("Rows" if whole else "Rows (incomplete)",
                           el("p", "These rows are not an answer to act on: read the verdict above first.", cls="lede") if not whole and rows else None,
                           listing,
                           el("p", "Stopped at the limit.", cls="muted") if result["truncated"] else None, id="rows"))
        out.append(section("Query", el("p", "Written by ", el("span", clean(result.get("served_by") or "no model", 100), cls="mono"),
                                       ", checked and run read-only."),
                           el("pre", pre(json.dumps(result["query"], indent=2, sort_keys=True))),
                           el("p", el("span", "The model's own note, not checked: ", cls="verb"), clean(result.get("note", ""), 500),
                              cls="why muted") if result.get("note") else None))
    return page(ctx, store, "Ask", "/ask", *out, show_coverage=True)


def ask_post(ctx, store, form):
    """What `ask` does in cli.py, to the line: the same notes, the same verdict."""
    from ..ask import QueryError, ask, sources
    from ..cli import _forms_line, _group_name, _policy_line, _repository_name
    from ..collectors.github import PARTS

    question, chosen = form.get("question", "").strip()[:1000], form.get("answer", "")
    if not question:
        return ask_page(ctx, store, {}, error="Write a question first.", chosen=chosen)
    try:
        result = ask(store, question, ctx.make_provider(chosen))
    except NoModel as exc:
        return ask_page(ctx, store, {}, error=str(exc))
    except QueryError as exc:
        return ask_page(ctx, store, {}, error=f"query refused: {clean(exc, 500)}", question=question, chosen=chosen)
    except Exception as exc:  # a failed model call, or an answer that cannot be read, is no answer
        return ask_page(ctx, store, {}, error=f"no answer: {type(exc).__name__}: {clean(exc, 500)}", question=question, chosen=chosen)
    now = ctx.now()
    held = [line for name in sources(result["query"]) for line in render.not_current(store, name, now)]
    held += [_forms_line(u) for u in result["unread_forms"]]
    held += [_policy_line(u) for u in result["unread_policies"]]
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


ROUTES = {"/": start, "/overview": overview, "/findings": findings, "/finding": finding, "/entity": entity, "/incidents": incidents,
          "/incident": incident, "/ask": ask_page}
