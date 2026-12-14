"""Posture rules: conditions on one entity's typed attrs."""

import re

from . import rules as R
from .ask import unknown
from .schema import NOTE_ATTRS, finding_id

PRINCIPALS = ("iam_role", "iam_user")
# Types whose finding names what the collector could not read about the entity.
NOTED = PRINCIPALS + ("repository",)
NOTED += ("entra_tenant", "entra_user", "entra_group", "entra_application", "service_principal")
NOTED += ("gcp_project", "gcp_service_account", "gcp_bucket")
# Google Cloud (slice 10a): a finding on one of these names each role binding with a condition
# that the entity is the resource or the member of. The condition is not evaluated, and the grant
# is kept.
CONDITIONED = ("gcp_project", "gcp_service_account", "gcp_bucket", "gcp_principal")


def evaluate(store, rule, ent, now):
    """Returns the finding this entity raises under the rule, or None."""
    if ent is None or ent["type"] != rule["entity"]:
        return None
    if not all(R.check(c, ent["attrs"]) for c in rule["where"]):
        return None
    notes = [f"stale: {ent['id']} not confirmed recently"] if store.is_stale(ent, now) else []
    # A role's or user's finding says what the resolver could not read, not only that it could not.
    notes += ent["attrs"].get("not_evaluated", []) if ent["type"] in NOTED else []
    notes += ent["attrs"].get("conditions", []) if ent["type"] in CONDITIONED else []
    unknown = ent["attrs"].get("unknown_policy_documents") if ent["type"] in PRINCIPALS else None
    if unknown:
        notes.append("policy documents not in the model: " + ", ".join(unknown))
    # A list attr the rule tests whose items say what the finding is about.
    for c in rule["where"]:
        prefix = NOTE_ATTRS.get((ent["type"], c["attr"]))
        if prefix:
            notes += [prefix + str(item) for item in ent["attrs"].get(c["attr"]) or []]
    if ent["type"] == "iam_role" and ent["attrs"].get("trust_error"):
        notes.append(f"trust policy could not be read: {ent['attrs']['trust_error']}")
    return {
        "finding_id": finding_id(rule["id"], ent["id"], []), "kind": "posture", "rule_id": rule["id"],
        "rule_version": rule["version"], "severity": rule["severity"], "title": rule["title"],
        "primary_entity": ent["id"], "entities": [ent["id"]], "path": [], "events": [],
        "frameworks": rule["frameworks"], "notes": sorted(set(notes)),
    }


# Slice 6j. An open finding whose rule gives none, because an attr its "where" tests is not
# known on the entity, stays open with this note: fixed words and attr names, no free text.
KEPT_OPEN = "; the finding is kept open from the last time the rule could be evaluated"
KEPT_NOTE = re.compile(r"not evaluated: [a-z0-9_]+(?:, [a-z0-9_]+)* not known in the model" + re.escape(KEPT_OPEN) + r"\Z")


def unread(rule, ent):
    """The attrs of the rule's "where" that are not known on this entity, in the order
    UNKNOWN_ATTRS lists them, when no condition on a known attr fails: the test ask uses to mark
    a row (ask.unknown). [] when the rule could be evaluated, and for an entity that is gone."""
    if ent is None or ent["type"] != rule["entity"]:
        return []
    return unknown({"find": rule["entity"], "where": rule["where"]}, ent["attrs"]) or []


def kept_note(attrs):
    return f"not evaluated: {', '.join(attrs)} not known in the model{KEPT_OPEN}"


def kept(finding, attrs):
    """The open finding as it stays while its rule cannot be evaluated: its notes from the last
    time the rule matched, and one note that names the attrs not known in place of an earlier one."""
    notes = {n for n in finding["notes"] if not KEPT_NOTE.match(n)}
    return {**finding, "notes": sorted(notes | {kept_note(attrs)})}
