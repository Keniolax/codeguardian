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
"""

from . import rules as R
from .collectors.github import _shown
from .policy import NOT_IN_DATA, action_matches
from .schema import PATH_NOTE_ATTRS, finding_id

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
            if other in nodes or not _edge_ok(hop, e):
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
