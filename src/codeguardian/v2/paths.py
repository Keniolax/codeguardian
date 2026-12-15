"""Path rules: a fixed sequence of typed hops, walked depth-first from every live entity of
the start type. Each complete walk is one finding. A rule's own notes go on each of its
findings (the `-NP` twins in rules.py carry theirs this way). When a hop's `where` tests a
list attr of PATH_NOTE_ATTRS on the entity it enters, each item of that list is a note too
(slice 6g: why an application's privileged roles are not known). Since slice 6h each
not_evaluated line a finding takes from an entity it passes names that entity first, as the
Entra ID collector names a principal before its line on the tenant, so a line about the path's
end does not read as one about its start.

The rule loader caps a rule at MAX_HOPS hops, so every walk is bounded. A node is never
entered twice in one walk, so a rule whose hops lead back to a node it passed (out over
one edge type and back over another) cannot loop.

Since slice 6m an open path finding that the walk no longer gives stays open, with a note,
while the cause of its going is a read that failed (unread, kept). The pipeline decides.

Since slice 6p a hop does not enter an entity that an edge its unless_edge names joins to the
entity it leaves (joined): an application's own service principal that owns it opens no owner
path. And a path whose first entity's value that start_where tests is not known says why, with
that entity's marks (START_NOTE_ATTRS): an owner whose own roles are not known still opens
PATH-ENTRA-001 or PATH-ENTRA-004, as one that holds none, and the finding names the owner and
each mark.
"""

import re

from . import posture
from . import rules as R
from .ask import unknown
from .collectors.github import _shown
from .policy import NOT_IN_DATA, action_matches
from .schema import PATH_NOTE_ATTRS, START_NOTE_ATTRS, finding_id, not_known, undecided

# Types whose not_evaluated notes go on every path finding that passes them.
NODE_NOTES = ("iam_role", "entra_user", "entra_group", "entra_application", "service_principal")
# How much of an entity's native ID goes before its lines. An Entra ID object's is a GUID; an
# IAM role's is its ARN, at most about 613 characters (a path of 512 and a name of 64, IAM's
# quotas page), but the export's text is the environment's. The cut counts the ID as JSON, and
# IAM lets a path hold a quote or a backslash, which JSON writes as two characters: an ARN with
# many of them is cut too (the review of slice 6h).
ID_LIMIT = 700


def named(ent):
    """The words before each not_evaluated line a path finding takes from ent: its name, quoted
    and cut by the collector's _shown, then its native ID in brackets, the form the Entra ID
    collector uses on the tenant ("ci-runner" (ID): ...). The ID goes through _shown too, less
    its quotes, so a GUID, or an ARN with no quote or backslash, reads as it is, and any other
    stays one bounded value."""
    native = ent["id"].split(":", 2)[2]
    return f"{_shown(ent['attrs'].get('name'))} ({_shown(native, ID_LIMIT)[1:-1]}): "


def _edge_ok(hop, edge):
    if not all(R.check(c, edge["attrs"]) for c in hop.get("edge_where", [])):
        return False
    allows = hop.get("edge_allows")
    if not allows:
        return True
    patterns = edge["attrs"].get("actions", [])
    return all(any(action_matches(p, a) for p in patterns) for a in allows)


def joined(store, hop, here, there):
    """Slice 6p. Whether an edge of a type that the hop's unless_edge names joins the entity the hop
    leaves (here) to the one it enters (there), in the direction named: out of here for "out", into
    here for "in". Then the hop does not enter it. Only an edge the model holds counts."""
    return any((e["dst"] if s["dir"] == "out" else e["src"]) == there
               for s in hop.get("unless_edge", []) for e in store.edges(here, s["edge"], s["dir"]))


def start_notes(rule, ent):
    """Slice 6p. For each start_where test of the rule whose value is not known on the path's first
    entity (schema.undecided, the test ask marks a row with) and that START_NOTE_ATTRS names: the
    entity's words (named), then the words of the table and each item of the list it names, or the
    words alone when that list is empty or not a list. An owner that holds no role that was read,
    and whose list may be short, opens PATH-ENTRA-001 as one that holds none; the finding says why."""
    out = set()
    for c in rule.get("start_where", []):
        marks, words = START_NOTE_ATTRS.get((ent["type"], c["attr"]), (None, None))
        if marks is None or not undecided(ent["type"], c, ent["attrs"]):
            continue
        items = ent["attrs"].get(marks)
        if isinstance(items, list) and items:
            out.update(f"{named(ent)}{words}; {marks} names {item}" for item in items)
        else:
            out.add(named(ent) + words)
    return out


def _node_ok(store, hop, ent):
    if ent["type"] not in R.types(hop["to"]):
        return False, set()
    if not all(R.check(c, ent["attrs"]) for c in hop.get("where", [])):
        return False, set()
    extra = set()
    for s in hop.get("require", []):
        found = R.step(store, {ent["id"]}, s)
        if not found:
            return False, set()
        extra |= found
    return True, extra


def evaluate(store, rule, now):
    hops, found = rule["hops"], []

    def dfs(node, i, nodes, edges, extra):
        if i == len(hops):
            found.append((list(nodes), list(edges), set(extra)))
            return
        hop = hops[i]
        for e in store.edges(node, hop["edge"], hop["dir"]):
            other = e["dst"] if hop["dir"] == "out" else e["src"]
            if other in nodes or not _edge_ok(hop, e) or joined(store, hop, node, other):
                continue
            ent = store.entity(other)
            if ent is None:
                continue
            ok, more = _node_ok(store, hop, ent)
            if not ok:
                continue
            nodes.append(other)
            edges.append(e)
            dfs(other, i + 1, nodes, edges, extra | more)
            nodes.pop()
            edges.pop()

    for etype in R.types(rule["start"]):
        for start in store.entities(etype):
            if all(R.check(c, start["attrs"]) for c in rule.get("start_where", [])):
                dfs(start["id"], 0, [start["id"]], [], set())

    out = []
    for nodes, edges, extra in found:
        notes = set(rule.get("notes", []))
        for e in edges:
            notes.update(e["attrs"].get("not_evaluated", []))
            # Why an edge is open, where its collector or linker says (a deploys_to gate).
            notes.update(e["attrs"].get("reasons", []))
            if e["type"] == "has_permission":
                notes.add(NOT_IN_DATA)
            if store.is_stale(e, now):
                notes.add(f"stale: {e['type']} edge {e['src']} -> {e['dst']} not confirmed recently")
        for n in nodes + sorted(extra):
            ent = store.entity(n)
            if ent and store.is_stale(ent, now):
                notes.add(f"stale: {n} not confirmed recently")
            if ent and ent["type"] in NODE_NOTES:
                notes.update(named(ent) + line for line in ent["attrs"].get("not_evaluated", []))
        # Why the value that start_where tests on the first entity is not known (slice 6p).
        notes.update(start_notes(rule, store.entity(nodes[0])))
        # A list attr a hop tests on the entity it enters, whose items say why the path stands.
        for hop, n in zip(hops, nodes[1:]):
            ent = store.entity(n)
            for c in hop.get("where", []):
                prefix = PATH_NOTE_ATTRS.get((ent["type"], c["attr"]))
                if prefix:
                    notes.update(prefix + str(item) for item in ent["attrs"].get(c["attr"]) or [])
        primary = nodes[-1]
        out.append({
            "finding_id": finding_id(rule["id"], primary, nodes), "kind": "path", "rule_id": rule["id"],
            "rule_version": rule["version"], "severity": rule["severity"], "title": rule["title"],
            "primary_entity": primary, "entities": sorted(set(nodes) | extra), "path": nodes,
            "events": [], "frameworks": rule["frameworks"], "notes": sorted(notes),
        })
    return out


# Slice 6m. The note a kept path finding takes for each entity whose value not known may be why
# the walk no longer gives it: the words before the entity's lines (named), then slice 6j's note.
# The name and ID are the estate's text, JSON-escaped and cut by named, so they hold no newline.
# named writes at most NAME_SHOWN characters of name (_shown's default cut of 100, and the 20 it
# lets quotes and escapes add) and ID_SHOWN of ID (its cut of ID_LIMIT, less the two quotes), and
# the pattern reads no more. A note is matched at every resolve and at every walk that keeps a
# finding, and a line of a note can be the export's text, uncut: with no bound, a line of 64,000
# characters of " (" took 29 s to read (the review of slice 6m). Bounded, it takes milliseconds.
NAME_SHOWN, ID_SHOWN = 100 + 20, ID_LIMIT + 20 - 2
KEPT_NOTE = re.compile(r'.{1,%d} \((?:[^"\\]|\\.){0,%d}\): ' % (NAME_SHOWN, ID_SHOWN) + posture.KEPT_NOTE.pattern)


def unread(store, rule, path):
    """Slice 6m. Why the stored path of an open finding that the walk no longer gives may still
    hold, as (entity, attrs) pairs: an entity on the path whose test of the rule fails only on a
    value not known (start_where on the first, a hop's where on the entity it enters; the test
    ask uses to mark a row, so the attrs are named as ask names them), and the entity a hop's edge
    goes out of, when that edge is gone or fails the hop's tests while the entity's admin_wildcard
    is not known: a role or user with a policy document not in the model or a line not evaluated.
    Every edge out of a role or user is has_permission, the resolver's reading of its policies
    (schema.EDGE_MEANINGS), so what it is granted may be in what was not read. [] when the path
    resolves: an entity on it is gone, a test or a hop fails on what was read, a hop's unless_edge
    joins its two entities (slice 6p: what was read keeps the hop from it), or nothing fails."""
    hops, ents = rule["hops"], [store.entity(n) for n in path]
    if len(ents) != len(hops) + 1 or None in ents:
        return []
    out = []
    for ent, where in zip(ents, [rule.get("start_where", [])] + [h.get("where", []) for h in hops]):
        if all(R.check(c, ent["attrs"]) for c in where):
            continue
        attrs = unknown({"find": ent["type"], "where": where}, ent["attrs"])
        if not attrs:
            return []
        out.append((ent, attrs))
    for hop, src, dst in zip(hops, ents, ents[1:]):
        # An entity's type is in its ID, and every edge type joins fixed pairs of types
        # (schema.EDGE_MEANINGS), so an edge of the hop's type to dst is to an entity of its type.
        if any(not R.step(store, {dst["id"]}, s) for s in hop.get("require", [])):
            return []
        if joined(store, hop, src["id"], dst["id"]):
            return []
        if any((e["dst"] if hop["dir"] == "out" else e["src"]) == dst["id"] and _edge_ok(hop, e)
               for e in store.edges(src["id"], hop["edge"], hop["dir"])):
            continue
        holder = src if hop["dir"] == "out" else dst
        if not not_known(holder["type"], "admin_wildcard", holder["attrs"]):
            return []
        out.append((holder, ["admin_wildcard"]))
    return out


def kept(finding, unread):
    """The open path finding as it stays while the cause of its going is a read that failed: its
    notes from the last walk that gave it, and one note for each pair of unread, which names the
    entity as its lines are named and then says what is not known in slice 6j's words, in place
    of the notes of this kind it held before."""
    notes = {n for n in finding["notes"] if not KEPT_NOTE.match(n)}
    return {**finding, "notes": sorted(notes | {named(ent) + posture.kept_note(attrs) for ent, attrs in unread})}
