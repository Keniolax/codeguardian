"""Posture rules: conditions on one entity's typed attrs."""

from . import rules as R
from .schema import NOTE_ATTRS, finding_id

PRINCIPALS = ("iam_role", "iam_user")
# Types whose finding names what the collector could not read about the entity.
NOTED = PRINCIPALS + ("repository",)
NOTED += ("entra_tenant", "entra_user", "entra_group", "entra_application", "service_principal")


def evaluate(store, rule, ent, now):
    """Returns the finding this entity raises under the rule, or None."""
    if ent is None or ent["type"] != rule["entity"]:
        return None
    if not all(R.check(c, ent["attrs"]) for c in rule["where"]):
        return None
    notes = [f"stale: {ent['id']} not confirmed recently"] if store.is_stale(ent, now) else []
    # A role's or user's finding says what the resolver could not read, not only that it could not.
    notes += ent["attrs"].get("not_evaluated", []) if ent["type"] in NOTED else []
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
