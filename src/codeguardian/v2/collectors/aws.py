"""AWS state from three exports:

- `aws iam get-account-authorization-details` (roles, users and groups, their inline and
  attached policies, and the managed policies with their versions),
- `aws s3api list-buckets`,
- a JSON object mapping each bucket name to its `aws s3api get-bucket-tagging` output.
  An untagged bucket is recorded as {"TagSet": []}. A bucket whose tags could not be read
  is recorded as {"Error": {"Code": ..., "Message": ...}}: it stays in the model with
  unknown sensitivity and a tags_error, which rules report. A missing entry means the
  tags were not collected at all, and the collector refuses the snapshot.

Bucket sensitivity comes from the tag `data-classification`.

A user's permissions are its own policies plus those of its groups. Access keys are not in
this export, so the source line says they were not read. Any other part of the IAM export
the collector does not read is named there too, so it cannot read as "no findings".

An export without UserDetailList or GroupDetailList did not read that list, which is not an
empty list: the users or groups the model holds stay, unconfirmed, and the source line says
the list is not in the export. A list that is there and empty removes them. A user that was kept
is read again against this snapshot's policies and buckets, and a user read against groups that
were kept still holds what they give; each says so in its not_evaluated, with the time the model
last read the list, so POST-IAM-006 is open on it until the list is read again.

The ARN of each role, user, group and policy, the ARN of each policy an entry attaches, each
group a user is in and each bucket name go into an ID, or the model is read by them. A file in
which one is not text that UTF-8 can write (half a character, which a JSON escape can give) is
refused (slice 8o).
"""

import json
import re
from urllib.parse import unquote

from .. import oidc, policy
from ..schema import entity_id, ts
from . import CollectorError, Delta, need, read_json, written
from .github import _shown

SOURCE = "aws.state"
SENSITIVE_VALUES = {"sensitive", "restricted", "confidential"}
# The account an ARN of an IAM entity names, as the export reads it for its manifest. An AWS managed
# policy's ARN names "aws" in that field, which is no account.
ACCOUNT_ARN = re.compile(r"arn:aws[a-z-]*:iam::([0-9]{12}):")
ACCOUNT_LISTS = ("RoleDetailList", "UserDetailList", "GroupDetailList", "Policies")


def decode_document(doc):
    """Policy documents arrive as objects (CLI), URL-encoded JSON (raw API) or JSON text
    (CloudTrail). Returns None when the document cannot be read."""
    if isinstance(doc, dict):
        return doc
    if not isinstance(doc, str):
        return None
    for text in (doc, unquote(doc)):
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            # Not JSON, a number of more digits than Python reads, or nested too deep.
            continue
        if isinstance(value, dict):
            return value
    return None


def _check_entry(key, e, pol_key, arns):
    """The parts of one role, user or group entry that apply reads. An entry listed twice,
    or two inline policies of one name, would read as one, so the last would hide the
    first; a policy entry or boundary that is not an object, or tags that are not a list,
    would stop the collector half-way. Each refuses the snapshot instead."""
    arn = e["Arn"]
    need(written(arn), "aws iam", f"{key}: the Arn {_shown(arn)} is not text that can be written")
    need(arn not in arns, "aws iam", f"{key} lists {arn!r} twice")
    arns.add(arn)
    names = [p.get("PolicyName") if isinstance(p, dict) else None for p in e.get(pol_key) or []]
    need(all(isinstance(n, str) for n in names), "aws iam",
         f"{arn!r}: an entry of {pol_key} is not an object with a PolicyName")
    need(len(set(names)) == len(names), "aws iam", f"{arn!r}: two entries of {pol_key} have one PolicyName")
    need(all(isinstance(p, dict) and isinstance(p.get("PolicyArn"), str) for p in e.get("AttachedManagedPolicies") or []),
         "aws iam", f"{arn!r}: an entry of AttachedManagedPolicies is not an object with a PolicyArn")
    # An attached policy's ARN is the ID the model is read by (recompute_role).
    for p in e.get("AttachedManagedPolicies") or []:
        need(written(p["PolicyArn"]), "aws iam", f"{key}: {_shown(arn)}: the PolicyArn {_shown(p['PolicyArn'])} in"
                                                 " AttachedManagedPolicies is not text that can be written")
    need(isinstance(e.get("PermissionsBoundary") or {}, dict), "aws iam", f"{arn!r}: PermissionsBoundary is not an object")
    need(isinstance(e.get("Tags") or [], list), "aws iam", f"{arn!r}: Tags is not a list")


def load(iam_path, buckets_path, tags_path):
    iam = read_json(iam_path, "aws iam")
    need(isinstance(iam, dict) and isinstance(iam.get("RoleDetailList"), list)
         and isinstance(iam.get("Policies"), list), "aws iam",
         "expected get-account-authorization-details output with RoleDetailList and Policies")
    # One page of a longer listing would read as the whole account, and the sweep would
    # delete what is on the other pages.
    need(not any(iam.get(k) for k in ("IsTruncated", "Marker", "NextToken")), "aws iam",
         "the export is one page of a longer listing (IsTruncated, Marker or NextToken); export every page")
    roles = set()
    for r in iam["RoleDetailList"]:
        need(isinstance(r, dict) and isinstance(r.get("RoleName"), str) and isinstance(r.get("Arn"), str)
             and isinstance(r.get("RolePolicyList"), list) and isinstance(r.get("AttachedManagedPolicies"), list),
             "aws iam", "a role entry lacks RoleName, Arn, RolePolicyList or AttachedManagedPolicies")
        _check_entry("RoleDetailList", r, "RolePolicyList", roles)
    policies = set()
    for p in iam["Policies"]:
        need(isinstance(p, dict) and isinstance(p.get("Arn"), str) and isinstance(p.get("PolicyVersionList"), list),
             "aws iam", "a policy entry lacks Arn or PolicyVersionList")
        need(written(p["Arn"]), "aws iam", f"Policies: the Arn {_shown(p['Arn'])} is not text that can be written")
        need(p["Arn"] not in policies, "aws iam", f"Policies lists {p['Arn']!r} twice")
        need(all(isinstance(v, dict) for v in p["PolicyVersionList"]), "aws iam",
             f"{p['Arn']!r}: an entry of PolicyVersionList is not an object")
        policies.add(p["Arn"])
    # AWS leaves out a user's or group's policy list when it is empty.
    for key, name_key, pol_key in (("UserDetailList", "UserName", "UserPolicyList"),
                                   ("GroupDetailList", "GroupName", "GroupPolicyList")):
        if key not in iam:
            continue
        need(isinstance(iam[key], list), "aws iam", f"{key} is not a list")
        arns = set()
        for e in iam[key]:
            need(isinstance(e, dict) and isinstance(e.get(name_key), str) and isinstance(e.get("Arn"), str)
                 and isinstance(e.get(pol_key, []), list) and isinstance(e.get("AttachedManagedPolicies", []), list)
                 and isinstance(e.get("GroupList", []), list)
                 and all(isinstance(g, str) for g in e.get("GroupList", [])),
                 "aws iam", f"an entry of {key} lacks {name_key} or Arn, or a policy or group list is not a list")
            _check_entry(key, e, pol_key, arns)
            # A group the user is in is read from the model by its name (recompute_role).
            for g in e.get("GroupList", []):
                need(written(g), "aws iam", f"{key}: {_shown(e['Arn'])}: the group {_shown(g)} in GroupList is not text"
                                            " that can be written")
    buckets = read_json(buckets_path, "aws s3")
    need(isinstance(buckets, dict) and isinstance(buckets.get("Buckets"), list), "aws s3",
         "expected list-buckets output with Buckets")
    names = []
    for b in buckets["Buckets"]:
        need(isinstance(b, dict) and isinstance(b.get("Name"), str), "aws s3", "a bucket entry lacks Name")
        need(written(b["Name"]), "aws s3", f"the bucket name {_shown(b['Name'])} is not text that can be written")
        names.append(b["Name"])
    tags = read_json(tags_path, "aws s3 tags")
    need(isinstance(tags, dict), "aws s3 tags", "expected an object of bucket name to get-bucket-tagging output")
    for name in names:
        entry = tags.get(name)
        ok = isinstance(entry, dict) and (isinstance(entry.get("TagSet"), list) or (
            isinstance(entry.get("Error"), dict) and isinstance(entry["Error"].get("Code"), str)))
        need(ok, "aws s3 tags", f"no tagging output for bucket {name!r}; tags were not collected")
    accounts = _accounts(iam)
    need(len(accounts) <= 1, "aws iam", f"the ARNs of its roles, users, groups and policies name {len(accounts)}"
                                        f" accounts ({', '.join(accounts)}); an export is of one account")
    return {"iam": iam, "buckets": names, "tags": tags}


def _accounts(iam):
    """Every account that the ARN of a role, user, group or policy of the export names, sorted."""
    return sorted({m.group(1) for key in ACCOUNT_LISTS for e in iam.get(key) or []
                   if (m := ACCOUNT_ARN.match(e["Arn"])) is not None})


def estate(data):
    """The account the IAM file names (slice 10c), or None: get-account-authorization-details
    holds no field for it, but the ARN of each of the account's own roles, users, groups and
    policies does, and load() refused a file whose ARNs name two. A file that lists none of them
    names none."""
    accounts = _accounts(data["iam"])
    return accounts[0] if accounts else None


def _tags(tag_list):
    return {str(t.get("Key")): str(t.get("Value")) for t in tag_list or [] if isinstance(t, dict)}


def _inline(policy_list):
    return {str(p.get("PolicyName")): decode_document(p.get("PolicyDocument")) for p in policy_list or []}


def _attached(policy_list):
    return sorted(str(p.get("PolicyArn")) for p in policy_list or [])


# admin_not_evaluated (slice 6o) is the part of not_evaluated that may hide a grant of every action:
# every line but those of a Deny statement, a permissions boundary and an S3 Resource whose "*"
# may expand past the colon (policy.resolve's hiding), so POST-IAM-001 and POST-IAM-004 resolve
# when the grant goes while only such a line is there. not_evaluated keeps every line, and
# POST-IAM-003 and POST-IAM-006 name them.
DERIVED = ("admin_wildcard", "unknown_policy_documents", "not_evaluated", "admin_not_evaluated")


def _groups(store, entries, at, delta, seen, principals):
    for g in entries:
        gid = entity_id("iam_group", g["Arn"])
        attrs = {"name": g["GroupName"], "arn": g["Arn"], "inline_policies": _inline(g.get("GroupPolicyList")),
                 "attached_policies": _attached(g.get("AttachedManagedPolicies"))}
        if store.upsert_entity(gid, "iam_group", attrs, {}, SOURCE, at):
            delta.entity(gid, "iam_group")
        seen.add(gid)


def _users(store, entries, at, delta, seen, principals):
    for u in entries:
        uid = entity_id("iam_user", u["Arn"])
        attrs = {"name": u["UserName"], "arn": u["Arn"], "inline_policies": _inline(u.get("UserPolicyList")),
                 "attached_policies": _attached(u.get("AttachedManagedPolicies")),
                 "groups": sorted(u.get("GroupList", [])),
                 "permissions_boundary": (u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")}
        old = store.entity(uid)
        if old:
            attrs.update({k: old["attrs"][k] for k in DERIVED if k in old["attrs"]})
        if store.upsert_entity(uid, "iam_user", attrs, {"tags": _tags(u.get("Tags"))}, SOURCE, at):
            delta.entity(uid, "iam_user")
        seen.add(uid)
        principals.append(uid)


# Parts of the IAM export beyond roles and policies, each with the code that reads it.
SECTIONS = (("GroupDetailList", _groups), ("UserDetailList", _users))
LABELS = {"UserDetailList": "IAM users", "GroupDetailList": "IAM groups"}
SECTION_TYPES = {"UserDetailList": "iam_user", "GroupDetailList": "iam_group"}


USERS_KEPT = "IAM users (UserDetailList) not in the export: this user was last read at {}"
GROUPS_KEPT = "IAM groups (GroupDetailList) not in the export: the groups of this user were last read at {}"


def kept_lines(store, uid, read):
    """The not_evaluated lines of a user that rests on a list this export does not hold: its own
    entry, or the groups it is in. Fixed words and the time of the snapshot that last held them."""
    user, lines = store.entity(uid), []
    if "UserDetailList" not in read:
        lines.append(USERS_KEPT.format(ts(user["last_seen"])))
    if "GroupDetailList" not in read:
        held = [g for g in (store.find_by_name("iam_group", n) for n in user["attrs"].get("groups") or []) if g]
        if held:
            lines.append(GROUPS_KEPT.format(ts(min(g["last_seen"] for g in held))))
    return lines


def unread(iam, read):
    """What the IAM export holds, or lacks, that the model does not read, for the source line."""
    out = [f"{LABELS[k]} (not in the export)" for k in ("UserDetailList", "GroupDetailList") if k not in iam]
    out += [f"{len(v)} {LABELS.get(k, k)}" for k, v in sorted(iam.items())
            if k not in read and isinstance(v, list) and v]
    users = len(iam.get("UserDetailList") or []) if "UserDetailList" in read else 0
    if users:
        out.append(f"access keys of {users} IAM user{'' if users == 1 else 's'} (not in this export)")
    return out


def apply(store, data, at):
    delta, seen_entities = Delta(), set()
    for name in data["buckets"]:
        entry = data["tags"][name]
        bid = entity_id("s3_bucket", f"arn:aws:s3:::{name}")
        if "Error" in entry:
            # Not read is not untagged: sensitivity is unknown, and the error says why.
            err = entry["Error"]
            tags, attrs = {}, {"name": name, "sensitive": None,
                               "tags_error": f"{err['Code']}: {str(err.get('Message', ''))[:200]}"}
        else:
            tags = _tags(entry["TagSet"])
            sensitive = tags.get("data-classification", "").strip().lower() in SENSITIVE_VALUES
            attrs = {"name": name, "sensitive": sensitive, "tags_error": None}
        if store.upsert_entity(bid, "s3_bucket", attrs, {"tags": tags}, SOURCE, at):
            delta.entity(bid, "s3_bucket")
        seen_entities.add(bid)
    for p in data["iam"]["Policies"]:
        default = next((v for v in p["PolicyVersionList"] if v.get("IsDefaultVersion")), None)
        doc = decode_document(default.get("Document")) if default else None
        pid = entity_id("iam_policy", p["Arn"])
        if store.upsert_entity(pid, "iam_policy", {"name": p.get("PolicyName", ""), "arn": p["Arn"], "document": doc},
                               {}, SOURCE, at):
            delta.entity(pid, "iam_policy")
        seen_entities.add(pid)
    roles = []
    for r in data["iam"]["RoleDetailList"]:
        rid = entity_id("iam_role", r["Arn"])
        inline = {str(p.get("PolicyName")): decode_document(p.get("PolicyDocument")) for p in r["RolePolicyList"]}
        # A trust policy that cannot be read gives None, not an empty list, and says why.
        subjects, trust_error = policy.read_irsa_trust(decode_document(r.get("AssumeRolePolicyDocument")))
        attrs = {
            "name": r["RoleName"], "arn": r["Arn"],
            "inline_policies": inline,
            "attached_policies": sorted(str(p.get("PolicyArn")) for p in r["AttachedManagedPolicies"]),
            "permissions_boundary": (r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
            "trust_subjects": subjects, "trust_error": trust_error,
            "github_trust": oidc.read_trust(decode_document(r.get("AssumeRolePolicyDocument"))),
        }
        old = store.entity(rid)
        # Changes from CloudTrail newer than this snapshot are not in it yet: re-apply them
        # on top, in time order. Older ones, and their tombstones, the snapshot supersedes.
        # A change at the snapshot's own time counts after it, as when the snapshot arrives
        # first (Pipeline._apply_change), so the result does not depend on arrival order.
        pending = {k: e for k, e in (old["attrs"].get("policy_changes") or {}).items()
                   if e["time"] >= at} if old else {}
        for key, e in sorted(pending.items(), key=lambda kv: (kv[1]["time"], kv[0])):
            attrs = apply_policy_change(attrs, key, e)
        attrs["policy_changes"] = pending
        attrs["change_markers"] = [m for m in (old["attrs"].get("change_markers") or [])
                                   if m["time"] >= at] if old else []
        # Keep the derived attrs from the last resolve so an unchanged role is not a change.
        if old:
            for k in DERIVED:
                if k in old["attrs"]:
                    attrs[k] = old["attrs"][k]
        # The attrs then describe the time of the newest change applied, as they would had
        # the snapshot arrived first and the record after it.
        observed = max([at] + [e["time"] for e in pending.values()])
        if store.upsert_entity(rid, "iam_role", attrs, {"tags": _tags(r.get("Tags"))}, SOURCE, at, observed):
            delta.entity(rid, "iam_role")
        seen_entities.add(rid)
        roles.append((rid, observed, "aws.cloudtrail" if pending else SOURCE))
    read, users = {"RoleDetailList", "Policies"}, []
    for key, section in SECTIONS:
        if key in data["iam"]:
            section(store, data["iam"][key], at, delta, seen_entities, users)
            read.add(key)
        else:
            # A list the export does not hold was not read, which is not an empty list: its
            # entities stay as the model holds them. They are not confirmed, so they go
            # stale, but they are not deleted, and the source line names the list.
            seen_entities.update(e["id"] for e in store.entities(SECTION_TYPES[key], SOURCE))
    store.set_setting(f"unread:{SOURCE}", json.dumps(unread(data["iam"], read)))
    gone_entities, gone_edges = store.sweep(SOURCE, seen_entities, keep_edges(store), at)
    for eid, etype in gone_entities:
        delta.entity(eid, etype)
    for _, etype in gone_edges:
        delta.edge(etype)
    for rid, observed, source in roles:
        delta.merge(recompute_role(store, rid, observed, source))
    if "UserDetailList" not in read:
        # The users that were kept are read again: the policies and buckets are this snapshot's.
        users = [u["id"] for u in store.entities("iam_user", SOURCE)]
    for uid in users:
        delta.merge(recompute_role(store, uid, at, SOURCE, kept_lines(store, uid, read)))
    return delta


def keep_edges(store):
    # has_permission edges are recomputed per role below, not swept by source.
    return {e["id"] for e in store.edges(etype="has_permission")}


def recompute_role(store, rid, at, source, kept=()):
    """Rebuild one role's or user's has_permission edges from the policies the model holds.
    A user's groups add their policies; a group the model does not hold is an unknown
    document, so the user's permissions are marked not fully known. kept holds the lines of a
    user that rests on a list the export did not hold (kept_lines), for this read only."""
    delta = Delta()
    role = store.entity(rid)
    if role is None:
        return delta
    a = role["attrs"]
    pols = [(f"inline:{name}", doc) for name, doc in sorted(a.get("inline_policies", {}).items())]
    for arn in a.get("attached_policies", []):
        p = store.entity(entity_id("iam_policy", arn))
        pols.append((arn, p["attrs"].get("document") if p else None))
    for name in a.get("groups") or []:
        g = store.find_by_name("iam_group", name)
        if g is None:
            pols.append((f"group:{name}", None))
            continue
        pols += [(f"group:{name}:inline:{n}", d) for n, d in sorted((g["attrs"].get("inline_policies") or {}).items())]
        for arn in g["attrs"].get("attached_policies") or []:
            p = store.entity(entity_id("iam_policy", arn))
            pols.append((f"group:{name}:{arn}", p["attrs"].get("document") if p else None))
    buckets = {b["attrs"]["name"]: b["id"] for b in store.entities("s3_bucket")}
    hiding = set()
    grants, markers, admin, unknown = policy.resolve(pols, sorted(buckets), bool(a.get("permissions_boundary")),
                                                     hiding)
    keep = set()
    for name, g in grants.items():
        xid, changed = store.upsert_edge("has_permission", rid, buckets[name], g, source, at)
        keep.add(xid)
        if changed:
            delta.edge("has_permission")
    for e in store.edges(rid, "has_permission"):
        if e["id"] not in keep and store.delete_edge(e["id"], at):
            delta.edge("has_permission")
    markers = sorted(set(markers) | set(kept) | {m["text"] for m in a.get("change_markers") or []})
    # A list kept from an earlier read and a change record that cannot be ordered may each hide any
    # grant, so their lines count for admin_wildcard as well (slice 6o).
    held = set(kept) | {m["text"] for m in a.get("change_markers") or []}
    derived = {"admin_wildcard": admin, "unknown_policy_documents": unknown, "not_evaluated": markers,
               "admin_not_evaluated": sorted(hiding | held)}
    if any(a.get(k) != v for k, v in derived.items()):
        store.set_attrs(rid, {**a, **derived})
        delta.entity(rid, role["type"])
    return delta


CHANGE_OPS = {"PutRolePolicy": "put", "DeleteRolePolicy": "delete", "AttachRolePolicy": "attach",
              "DetachRolePolicy": "detach"}


def change_key(change):
    """The policy a CloudTrail change is about: inline policies by name, managed by ARN."""
    if change["op"] in ("PutRolePolicy", "DeleteRolePolicy"):
        return f"inline:{change['policy_name']}" if change.get("policy_name") else None
    return change.get("policy_arn") or None


def apply_policy_change(attrs, key, entry):
    """One policy change applied to a copy of the role's attrs. A delete or detach of a
    policy the role does not hold changes nothing here, but its entry stays as a
    tombstone, so an older put that arrives later is not applied."""
    inline = dict(attrs.get("inline_policies") or {})
    attached = set(attrs.get("attached_policies") or [])
    if entry["op"] == "put":
        inline[key[len("inline:"):]] = entry["doc"]
    elif entry["op"] == "delete":
        inline.pop(key[len("inline:"):], None)
    elif entry["op"] == "attach":
        attached.add(key)
    elif entry["op"] == "detach":
        attached.discard(key)
    return {**attrs, "inline_policies": inline, "attached_policies": sorted(attached)}


def role_id_from_arn(arn):
    """An assumed-role session ARN or a role ARN, as the role's entity ID."""
    if not isinstance(arn, str):
        return None
    if ":assumed-role/" in arn:
        # arn:aws:sts::ACCOUNT:assumed-role/NAME/SESSION -> arn:aws:iam::ACCOUNT:role/NAME
        head, _, rest = arn.partition(":assumed-role/")
        account = head.rsplit(":", 1)[-1]
        name = rest.split("/", 1)[0]
        return entity_id("iam_role", f"arn:aws:iam::{account}:role/{name}")
    if ":role/" in arn and arn.startswith("arn:aws:iam::"):
        return entity_id("iam_role", arn)
    return None


__all__ = ["CollectorError", "load", "apply", "recompute_role", "decode_document", "role_id_from_arn",
           "change_key", "apply_policy_change"]
