"""ask: the model turns a plain-English question into a query; code checks the query and
runs it read-only.

The model sees the question and the query language, never the store. Its query is a JSON
document:

    {"find": "<entity type>",
     "where": [{"attr": "<typed attr>", "op": "eq|ne|nonempty|empty|in|prefix", "value": ...}],
     "related": [{"edge": "<edge type>", "dir": "out|in", "to": "<entity type>"}],
     "limit": 1-100}

"where" filters entities of the "find" type by their typed attrs (never labels).
"related" walks edges from each match; the answer is the entities the walk reaches.
Anything else in the document, or any unknown type, attr, op or edge, refuses the query.

The language tells the model what each edge type means and which entity types it joins.
An empty answer from a walk step that no edge in the model can take says nothing about
the data, so the answer names that step instead of reading as "none". An answer also rests
on the collectors that write the types and edges the query names; `sources` lists them, so
the command can say when one of them is not current. A filter on an attr whose value the
collector could not read (UNKNOWN_ATTRS in schema.py) neither matches nor drops an entity:
its rows are listed, marked with that attr, so the answer counts as not evaluated. So does a
filter on a list that may be short (SHORT_ATTRS) that what was read does not decide: "eq" a
list of one role, when a walk that stopped past five levels may have missed another, or when an
application may also be that of a service principal whose appId could not be read. A GitHub
list that could not be read (a repository's deploy keys answered 403) holds no entity to mark,
so `unread_lists` names the repository and the list, and the answer counts as not evaluated.
An Entra ID group whose member list could not be read in the last snapshot may hold members
the model does not know, so `unread_members` names each such group that holds a privileged
role, or whose own roles are not known, for a query that can reach a type a member list holds,
or an application, which holds the roles of its service principals. A Google Cloud bucket or
service account whose own allow policy could not be read in the last snapshot holds no grant
to mark, or only grants kept from an earlier read, so `unread_policies` names each one for a
query that walks has_role or can reach a gcp_principal, and the answer counts as not evaluated.
For the same queries, a Google Cloud project, bucket or service account whose policy was read
and binds a member of a form the collector does not read holds no grant for that member, so
`unread_forms` names each one (slice 10d), and the answer counts as not evaluated.
"""

import json

from . import rules as R
from .collectors.gcp import marked_name, resource_name
from .schema import (ATTR_SOURCES, CHILD_PARTS, EDGE_MEANINGS, EDGE_SOURCES, EDGE_TYPES, ENTITY_TYPES,
                     TYPE_SOURCES, UNKNOWN_ATTRS, edge_sources, not_known, undecided)

MAX_LIMIT = 100
# The entity types an Entra ID group's member list holds (MEMBER_TYPES in collectors/entra.py).
MEMBER_TYPES = ("entra_user", "entra_group", "service_principal")
# The types whose privileged roles a member list that could not be read may leave short: those a
# member list holds, and an application, which holds the roles of its service principals.
ROLE_HOLDERS = MEMBER_TYPES + ("entra_application",)
KEYS = {"find", "where", "related", "limit"}

QUERY_SCHEMA = {
    "type": "object",
    "properties": {
        "find": {"type": "string", "enum": sorted(ENTITY_TYPES)},
        "where": {"type": "array", "items": {
            "type": "object",
            "properties": {"attr": {"type": "string"}, "op": {"type": "string", "enum": list(R.OPS)},
                           "value": {"anyOf": [{"type": "string"}, {"type": "boolean"}, {"type": "number"},
                                               {"type": "array", "items": {"type": "string"}}]}},
            "required": ["attr", "op"], "additionalProperties": False}},
        "related": {"type": "array", "items": {
            "type": "object",
            "properties": {"edge": {"type": "string", "enum": list(EDGE_TYPES)},
                           "dir": {"type": "string", "enum": ["out", "in"]},
                           "to": {"type": "string", "enum": sorted(ENTITY_TYPES)}},
            "required": ["edge", "dir"], "additionalProperties": False}},
        "limit": {"type": "integer"},
    },
    "required": ["find", "where", "related", "limit"],
    "additionalProperties": False,
}

ANSWER_SCHEMA = {"type": "object", "properties": {"query": QUERY_SCHEMA, "note": {"type": "string"}},
                 "required": ["query", "note"], "additionalProperties": False}

SYSTEM = """You translate a security analyst's question into one query for CodeGuardian.
You do not see the data and you cannot run anything. Return JSON with the query and a short
note on what it asks. Use only the entity types, attrs and edge types listed.
The steps in "related" form one chain: each step starts from the entities the step before
it reached, and the answer is where the last step ends. Each edge type joins the two
entity types listed for it, in that direction: walk "out" from its "from" type and "in"
from its "to" type. "where" filters only the "find" type, so start from the type whose
attrs the question names. Each answer row shows the entity the walk reached and the "find"
entity it started from, so a question about one type with a condition on another starts
from the type with the condition and walks to the type asked about."""


class QueryError(ValueError):
    pass


def _either(types):
    """Types in first-seen order, as "a or b"."""
    return " or ".join(dict.fromkeys(types))


def language():
    edges = {}
    for t in EDGE_TYPES:
        means, pairs = EDGE_MEANINGS[t]
        edges[t] = {"means": means, "from": _either(p[0] for p in pairs), "to": _either(p[1] for p in pairs)} \
            if pairs else {"means": means}
    return json.dumps({"entity_types": {t: list(v[2]) for t, v in ENTITY_TYPES.items()},
                       "edge_types": edges, "ops": list(R.OPS), "max_limit": MAX_LIMIT}, indent=1)


def check_query(q):
    """Validate a query document. Raises QueryError; never repairs or guesses."""
    if not isinstance(q, dict):
        raise QueryError("query is not a JSON object")
    extra = set(q) - KEYS
    if extra:
        raise QueryError(f"unknown query keys {sorted(extra)}")
    if not isinstance(q.get("find"), str) or q["find"] not in ENTITY_TYPES:
        raise QueryError(f"unknown entity type {q.get('find')!r}")
    where, related, limit = q.get("where", []), q.get("related", []), q.get("limit", 20)
    if not isinstance(where, list) or not isinstance(related, list):
        raise QueryError("where and related must be lists")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_LIMIT:
        raise QueryError(f"limit must be an integer from 1 to {MAX_LIMIT}")
    try:
        for c in where:
            R._cond(c, {"id": "query"}, q["find"])
        for s in related:
            R._step(s, {"id": "query"})
    except R.RuleError as exc:
        raise QueryError(str(exc)) from exc
    return {"find": q["find"], "where": where, "related": related, "limit": limit}


def unknown(q, attrs):
    """The attrs, named as UNKNOWN_ATTRS names them, that the "where" of a checked query
    filters on and whose value on this entity is not known to one of its conditions
    (schema.undecided: the value is not known, or it is a list that may be short and the
    condition turns on what was not read); None when a condition on another attr does not hold.
    A condition on an attr that is not known neither matches nor drops, and nor does any other
    condition on that attr: one undecided condition marks the row, whatever the others on the
    attr say (slice 5b)."""
    held = {c["attr"] for c in q["where"] if undecided(q["find"], c, attrs)}
    if all(c["attr"] in held or R.check(c, attrs) for c in q["where"]):
        return [a for t, a in UNKNOWN_ATTRS if t == q["find"] and a in held]
    return None


def held(q, rows):
    """How many "find" entities gave rows that carry attrs not known, and those attrs in
    the order UNKNOWN_ATTRS lists them for the "find" type; None when every row was
    evaluated."""
    marked = [r for r in rows if r["not_evaluated"]]
    if not marked:
        return None
    names = {a for r in marked for a in r["not_evaluated"]}
    return {"entities": len({r["from"] for r in marked}),
            "attrs": [a for t, a in UNKNOWN_ATTRS if t == q["find"] and a in names]}


def run(store, q):
    """Run a checked query. It only reads: entities by type, and edges by node. An entity
    whose filtered attr is not known gives its rows marked with that attr, so a filter on
    a value the collector could not read does not read as "no such entity"."""
    q = check_query(q)
    rows, truncated = [], False
    for e in store.entities(q["find"]):
        marks = unknown(q, e["attrs"])
        if marks is None:
            continue
        reached = R.walk(store, {e["id"]}, q["related"]) if q["related"] else {e["id"]}
        for rid in sorted(reached):
            rows.append({"from": e["id"], "id": rid, "not_evaluated": marks})
            if len(rows) >= q["limit"]:
                truncated = True
                break
        if truncated:
            break
    gap = None
    if not rows and q["related"]:
        gap = cannot_match(store, q)
    return {"query": q, "rows": rows, "truncated": truncated, "cannot_match": gap, "not_evaluated": held(q, rows),
            "unread_policies": unread_policies(store, q),
            "unread_forms": unread_forms(store, q),
            "unread_lists": unread_lists(store, q), "unread_members": unread_members(store, q)}


def cannot_match(store, q):
    """The first walk step that no live edge in the model can take from the types the walk
    is at, or None. A query with such a step finds nothing whatever the data holds. The
    walk starts at the "find" type. After a step with no "to", it is at the types that
    step's edges reach in the model, not at any type: a pod reached through exposes cannot
    take an assumes edge, whatever other entities can."""
    at = {q["find"]}
    for s in q["related"]:
        etype, to = s["edge"], s.get("to")
        near, far = ("src", "dst") if s["dir"] == "out" else ("dst", "src")
        reached = set()
        for e in store.edges(etype=etype):
            a, b = store.entity(e[near]), store.entity(e[far])
            if a is None or b is None:
                continue
            if a["type"] in at and (to is None or b["type"] == to):
                reached.add(b["type"])
        if not reached:
            here = " or ".join(sorted(at))
            src, dst = (here, to) if s["dir"] == "out" else (to, here)
            return {"edge": etype, "from": src or "any type", "to": dst or "any type",
                    "joins": EDGE_MEANINGS[etype][1]}
        at = reached
    return None


def sources(q):
    """The collectors an answer to a checked query rests on: those that write the "find"
    type and each attr its "where" filters on, each walked edge, and the types at the far
    end of each step (its "to" type, or without one every type the edge joins at that end),
    in the order `findings` lists them. A step counts only the pairs of types its edge
    joins from where the walk is, so a walk from a pod to its agent rests on the AI
    inventory, not on the GitHub export that writes other contains edges. Of those pairs it
    counts the ones that end at a type the step can end at (slice 6): a walk from a
    repository to the roles it deploys to does not wait for the Entra ID export, which gives
    the edges to applications."""
    from .render import COLLECTORS

    names = set(TYPE_SOURCES[q["find"]])
    for c in q["where"]:
        names.update(ATTR_SOURCES.get((q["find"], c["attr"]), ()))
    for s, pairs, far in _steps(q):
        end = 1 if s["dir"] == "out" else 0
        pairs = [p for p in pairs if p[end] in far]
        names.update(edge_sources(s["edge"], pairs))
        for t in far:
            names.update(TYPE_SOURCES[t])
    order = {n: i for i, n in enumerate(COLLECTORS)}
    return sorted(names, key=lambda n: (order.get(n, len(order)), n))


def _steps(q):
    """Each step of a checked query's walk, with the (source type, target type) pairs its edge
    joins from where the walk is, and the types the step can end at: its "to" type, or without
    one every type those pairs join at the far end. The walk starts at the "find" type.
    `sources` and `unread_lists` both follow the walk from here, so they cannot part."""
    at = {q["find"]}
    for s in q["related"]:
        near = 0 if s["dir"] == "out" else 1
        pairs = [p for p in EDGE_MEANINGS[s["edge"]][1] or () if p[near] in at]
        far = [s["to"]] if s.get("to") else [p[1 - near] for p in pairs]
        at = set(far)
        yield s, pairs, far


def unread_lists(store, q):
    """The GitHub lists an answer to a checked query may leave entries out of. The query can
    reach its "find" type and each type a step can end at. For each such type in CHILD_PARTS,
    every repository the model holds whose last snapshot could not read the part that lists
    that type is named, and so is one with no list of unread parts (written before slice 3b,
    as not_known reads it). The filter does not narrow this: a list that could not be read may
    hold the very entity the filter would match. A list of {"repository", "part"}, in the order
    of the repository's entity ID, then of the part."""
    types = {q["find"]}
    for _, _, far in _steps(q):
        types.update(far)
    parts = sorted({CHILD_PARTS[t] for t in types if t in CHILD_PARTS})
    out = []
    for repo in store.entities("repository"):
        unread = repo["attrs"].get("unread_parts")
        out += [{"repository": repo["id"], "part": p} for p in parts if not isinstance(unread, list) or p in unread]
    return out


def unread_members(store, q):
    """The Entra ID groups whose members an answer to a checked query may leave out, as a list
    of {"group", "name", "roles"} in the order of the group's entity ID. The query can reach its "find"
    type and each type a step can end at, as `unread_lists` works it out. When one of them
    holds privileged roles that a member list can leave short (ROLE_HOLDERS: an application
    holds those of its service principals), every group the model holds whose member list could not be read
    in the last snapshot (members_unread), and that holds a privileged role or whose own roles are
    not known (not_known with no filter: roles None), is named: who holds a role through it may be
    missing from the answer. A group whose list may be short is named with the roles it is known
    to hold. A group with no members_unread (written before the rework of 2026-12-06) counts as
    not read, as unread_lists counts a repository with no list of unread parts. The filter does
    not narrow this."""
    reach = {q["find"]}.union(*(far for _, _, far in _steps(q)))
    if reach.isdisjoint(ROLE_HOLDERS):
        return []
    out = []
    for g in store.entities("entra_group"):
        if g["attrs"].get("members_unread") is False:
            continue
        roles = None if not_known("entra_group", "privileged_roles", g["attrs"]) else g["attrs"]["privileged_roles"]
        if roles is None or roles:
            out.append({"group": g["id"], "name": g["attrs"].get("name"), "roles": roles})
    return out


# The Google Cloud types with an allow policy of their own that one call of the export reads,
# and may fail to read (POLICY_TYPES in collectors/gcp.py; a test compares the two).
POLICY_TYPES = ("gcp_bucket", "gcp_service_account")
# The edge those policies give, and the type the model holds only through a binding.
POLICY_EDGE, BOUND_TYPE = "has_role", "gcp_principal"


def _asks_grants(q):
    """Whether a checked query walks has_role, or can reach a gcp_principal (its "find" type and
    each type a step can end at, as `unread_lists` works it out): the queries whose answer a
    policy not read, or a member of a form not read, may leave a grant out of (slices 10b, 10d)."""
    reach = {q["find"]} | {t for _, _, far in _steps(q) for t in far}
    if BOUND_TYPE not in reach and not any(s["edge"] == POLICY_EDGE for s in q["related"]):
        return False
    return True


def unread_policies(store, q):
    """The Google Cloud buckets and service accounts whose own allow policy an answer to a
    checked query cannot rest on (slice 10b), as a list of {"resource", "type", "name",
    "policy_unread"}: the buckets, then the service accounts, each in the order of the entity
    ID. A grant is a has_role edge from its holder
    to the resource whose policy binds it. When that policy could not be read in the last
    snapshot, the model holds no such edge, or only edges kept from an earlier read, and no row
    of a walk says so; a principal that only such a policy binds is not in the model at all.
    So for a query that walks has_role, or that can reach a gcp_principal (its "find" type and
    each type a step can end at, as `unread_lists` works it out), every bucket and service
    account the model holds whose policy_unread is not False is named. policy_unread is True
    for a policy that could not be read, and None for an entity with no such mark (written
    before slice 10b), or with one that is not true or false: whether its policy was read is
    not known. The filter does not narrow this, and nor does the type a step ends at."""
    if not _asks_grants(q):
        return []
    out = []
    for etype in POLICY_TYPES:
        for e in store.entities(etype):
            mark = e["attrs"].get("policy_unread")
            if mark is not False:
                out.append({"resource": e["id"], "type": etype, "name": resource_name(etype, e["id"]),
                            "policy_unread": True if mark is True else None})
    return out


# The Google Cloud types whose allow policy may bind a member of a form the collector does not
# read (slice 10d): the project and the two of POLICY_TYPES.
FORM_TYPES = ("gcp_project",) + POLICY_TYPES


def unread_forms(store, q):
    """The Google Cloud projects, buckets and service accounts whose allow policy, as last read,
    binds a member of a form the collector does not read (slice 10d), as a list of {"resource",
    "type", "name", "forms_unread"}: the project, then the buckets, then the service accounts,
    each in the order of the entity ID. The model holds no grant for such a member, and no row
    of a walk says so. The queries are those of `unread_policies`. forms_unread is True for a
    policy that binds such a member, and None for an entity with no such mark (written before
    slice 10d), or with one that is not true or false. A bucket or a service account that
    `unread_policies` names (its policy_unread is not False) is not named again here: that note
    already says the answer may leave out who holds a role on it. The filter does not narrow
    this."""
    if not _asks_grants(q):
        return []
    out = []
    for etype in FORM_TYPES:
        for e in store.entities(etype):
            mark = e["attrs"].get("forms_unread")
            if mark is False or (etype in POLICY_TYPES and e["attrs"].get("policy_unread") is not False):
                continue
            out.append({"resource": e["id"], "type": etype, "name": marked_name(etype, e["id"]),
                        "forms_unread": True if mark is True else None})
    return out


def ask(store, question, provider):
    user = ("<question>\n" + str(question)[:2000] + "\n</question>\n\n<query_language>\n" + language()
            + "\n</query_language>")
    raw, meta = provider.complete_json(SYSTEM, user, ANSWER_SCHEMA)
    if not isinstance(raw, dict):
        raise QueryError("model answer is not a JSON object")
    result = run(store, raw.get("query"))
    note = raw.get("note") if isinstance(raw.get("note"), str) else ""
    result.update(note=note[:500], served_by=meta.get("served_by"))
    return result
