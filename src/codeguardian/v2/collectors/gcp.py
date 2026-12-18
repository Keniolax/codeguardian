"""Google Cloud state of one project from the file `python -m codeguardian.export gcp` writes:
the answers of seven gcloud calls, as gcloud prints them with --format=json, cut to the fields
listed here:

    {"format": "codeguardian.gcp-export/v1",
     "project": <gcloud projects describe: projectId, projectNumber, name>,
     "policy": {"bindings": [<gcloud projects get-iam-policy: role, members, condition>]},
     "service_accounts": [{"service_account": <gcloud iam service-accounts list: email, uniqueId,
                                               displayName, disabled>,
                           "keys": [<gcloud iam service-accounts keys list: name, keyType,
                                     validAfterTime, validBeforeTime, disabled>],
                           "policy": {"bindings": [<gcloud iam service-accounts get-iam-policy>]}}],
     "buckets": [{"bucket": <gcloud storage buckets list: name, labels>,
                  "policy": {"bindings": [<gcloud storage buckets get-iam-policy>]}}]}

A call about one service account (its keys, its policy) or one bucket (its policy) that failed,
or that the export did not send because the name does not fit Google's form, is {"Error":
{"Code": ..., "Message": ...}}. That item is "not evaluated": the entity and the project name
it, POST-GCP-006 opens on the project, the value read from it is None (a bucket's public_roles,
a service account's user_managed_keys), and the model keeps the has_role edges it last read on
that bucket or service account, so a policy it could not read again does not read as emptied. A
kept grant stays only while its holder does: a service account that the project no longer lists
is gone, and its grants go with it. Each end of a kept grant still names the grant's condition.
Each bucket and each service account says in policy_unread whether its own allow policy could
not be read in this snapshot (slice 10b): True then, False when it was read. A grant is an edge,
and nothing else that a walk reads says that a resource's edges could not be read, so `ask`
names each such resource (ask.unread_policies). The project's own policy has no mark: a file
without it is refused.
A failed describe, project policy, service account list or bucket list stops the export, so a
file without one is refused. So is a file in which an email or a bucket name is not text that
UTF-8 can write: a JSON escape can give half a character, and the name is part of an entity's ID.

Each member of a binding holds the binding's role on the resource the policy is of (has_role).
A member that is a service account of the project, by its email in any letter case, is that
service account. Any other member of a form in MEMBER, and allUsers and allAuthenticatedUsers,
is a gcp_principal. Since slice 10d a member of a workload identity pool (WORKLOAD: one identity,
principal://, or a set of them, principalSet://) and a deleted principal (DELETED) are each a
gcp_principal too, of the kind principal, principalSet or deleted, as the member's text names
it. Who stands behind such a member is not known: the principal says so in its not_evaluated,
and the resource names the member with its role, so POST-GCP-006 opens as it did before the
slice. A member of any other form (a workforce identity pool, a set of a project's service
accounts, an agent identity, the older form of a GKE service account, or text of no form) is
not read: the resource names it, with its role, as not evaluated, so POST-GCP-006 opens, and
the resource's forms_unread is True, so `ask` names it (ask.unread_forms). Nothing is dropped
silently. The forms are those of Google's page of principal identifiers
(docs.cloud.google.com/iam/docs/principal-identifiers, read 2026-12-18).

A binding's condition is not evaluated. The grant is kept, as the resolver keeps an AWS grant
under a Condition: the edge names the condition in not_evaluated and holds its text in
conditions, and the resource and the member each name the binding in their conditions, which a
finding on either shows. A condition does not open POST-GCP-006: nothing was left unread.

A policy read as version 1 does not show its conditions. IAM writes a binding with a condition
there with the role ROLE_withcond_HASH and no condition, and a gcloud older than 263.0.0 asks for
version 1 (docs.cloud.google.com/iam/docs/troubleshooting-withcond, read 2026-12-15). Such a role
is read as ROLE with a condition that was not shown: the grant is kept and named as any other
binding with a condition, so a privileged role bound under a condition still counts.

Privileged roles are those of PRIVILEGED, each with the reason it is on the list, from Google's
IAM reference (read 2026-12-14 and 2026-12-15). Only the project's own policy counts: a role
bound on a folder or the organisation above the project, or held through a group, is not read,
and the source line says so (NEVER_READ).

A key of a service account is metadata only: its name, its type, its two times and whether it
is disabled. The export asks for no key material and keeps none. A user-managed key counts
whether it is disabled or not, since a disabled key can be enabled again, and its line says
which it is (slice 10b). The export writes the flag on every key, false where gcloud gave none.
A key with no flag comes from an export made before the flag was kept: whether it is disabled
is not known, and its line says so. It is never read as live or as disabled.

A bucket's sensitivity comes from its label `data-classification`, the key and the values the
AWS collector reads from a bucket's tags. A bucket with no labels is not sensitive. Labels of a
form the collector does not read leave it not known (None), and noted.
"""

import json
import re

from ..schema import entity_id, ts
from . import need, read_json
from .aws import SENSITIVE_VALUES
from .github import _shown

SOURCE = "gcp.state"
FORMAT = "codeguardian.gcp-export/v1"
SENSITIVITY_LABEL = "data-classification"
PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
PUBLIC = ("allUsers", "allAuthenticatedUsers")
# role -> why it is on the list, in the words of Google's reference where it gives some
# (docs.cloud.google.com/iam/docs/roles-overview, .../service-account-permissions and the role
# pages of IAM, Resource Manager and Cloud Storage, read 2026-12-14). The first two are the
# legacy basic roles and the next two the basic roles that Google now puts in their place: the
# entry of this slice named only the legacy ones. The last four joined in slice 10b, from the
# role pages of IAM and Resource Manager (read 2026-12-15). Google's page gives a folder as the
# lowest resource roles/resourcemanager.folderAdmin can be granted on, so a project's own policy
# may never hold it; it counts if one does.
PRIVILEGED = {
    "roles/owner": "legacy basic role: every Editor permission, and managing roles and permissions for the project",
    "roles/editor": "legacy basic role: permissions for actions that modify state, on most services",
    "roles/admin": "basic role: every Writer permission, and managing roles and permissions for the project",
    "roles/writer": "basic role: permissions for actions that modify state, on most services",
    "roles/resourcemanager.projectIamAdmin": "it can set the project's allow policy, so it can grant itself any role",
    "roles/iam.securityAdmin": "it can get and set any allow policy",
    "roles/iam.serviceAccountTokenCreator": "it can create short-lived credentials for a service account",
    "roles/iam.serviceAccountKeyAdmin": "it can create a key for a service account",
    "roles/iam.serviceAccountUser": "it can attach a service account to a resource, and so act as it",
    "roles/storage.admin": "full control of buckets and objects, and of each bucket's allow policy",
    "roles/iam.workloadIdentityUser": "it can impersonate a service account from a federated workload",
    "roles/resourcemanager.organizationAdmin": "it can manage the allow policies of organisations, folders and projects",
    "roles/resourcemanager.folderAdmin": "it can set the allow policy of a project in its folder",
    "roles/iam.serviceAccountAdmin": "it can set a service account's allow policy, and so let itself act as the account",
}
# The members the collector reads beside allUsers and allAuthenticatedUsers: a kind, a colon,
# and an email address, a domain or (Cloud Storage's convenience values) a project ID.
_EMAIL = r"[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}"
MEMBER = re.compile(rf"(?:user|group|serviceAccount):{_EMAIL}|domain:[A-Za-z0-9.-]{{1,253}}"
                    rf"|project(?:Owner|Editor|Viewer):{PROJECT.pattern}")
# A principal outside the project, for POST-GCP-005: a service account the project does not
# list, or a whole domain.
OUTSIDE = ("serviceAccount", "domain")
# Slice 10d. A member of a workload identity pool, as Google's page of principal identifiers
# writes one: principal:// for one identity, principalSet:// for a set of them, then the pool of
# a project (by its number), then the part the page gives for that kind and a value of letters
# that can stand in a line and an ID as they are. One identity is a subject, or a GKE pod's
# service account by its ID; a set is a group, the identities with one attribute value, a GKE
# namespace or cluster, or every identity of the pool (*). A GKE pod's own form names the pool
# PROJECT_ID.svc.id.goog. A part the page does not give for the kind is a form not read.
_POOL = r"://iam\.googleapis\.com/projects/[0-9]{1,20}/locations/global/workloadIdentityPools/[a-z0-9.-]{1,63}/"
_VALUE = r"/[A-Za-z0-9._~%:/@+=-]{1,200}"
WORKLOAD = re.compile(rf"(principal){_POOL}(?:subject|kubernetes\.serviceaccount\.uid){_VALUE}"
                      rf"|(principalSet){_POOL}(?:\*|(?:group|attribute\.[A-Za-z0-9_]{{1,64}}|namespace|kubernetes\.cluster)"
                      rf"{_VALUE})")
# A deleted principal: a Google Account, a service account or a group with its unique ID, or one
# identity of a workforce identity pool.
DELETED = re.compile(rf"deleted:(?:(user|group|serviceAccount):({_EMAIL})\?uid=[0-9]{{1,40}}"
                     r"|principal://iam\.googleapis\.com/locations/global/workforcePools/[a-z0-9.-]{1,63}/subject/"
                     r"[A-Za-z0-9._~%:/@+=-]{1,200})")
# The longest member read as a principal: its entity ID then stays within the 300 characters a
# row of `ask` shows whole. A longer one is a member of a form not read.
HELD_LIMIT = 280
# What a principal of the kinds of slice 10d says of itself, and the words a resource's line
# gives the member.
BEHIND = {
    "principal": ("one identity of a workload identity pool",
                  "who stands behind it is not known: the collector does not read the pool or its providers"),
    "principalSet": ("a set of the identities of a workload identity pool",
                     "who is in the set is not known: the collector does not read the pool or its providers"),
    "deleted": ("a deleted principal", "it was deleted: who it was is known only by the text of the member"),
}
# A role as Google writes one: a predefined role, or a custom role of a project or an
# organisation. Any other text is quoted and cut where a note or a list names it.
ROLE = re.compile(r"[A-Za-z0-9_./-]{1,128}")
# A name that a note can hold as it is: an email or a bucket name of the letters Google allows.
PLAIN = re.compile(r"[a-z0-9@._-]{1,300}")
KEY_TYPES = ("USER_MANAGED", "SYSTEM_MANAGED")
# What IAM puts between a role and a hash, in a version 1 policy, for a binding with a condition.
WITHCOND = "_withcond_"
PRINCIPAL_ID = entity_id("gcp_principal", "")
# An error code as the export writes it (export/__init__.py, _gcp_part).
CODE = re.compile(r"[A-Za-z0-9_. ]{1,40}")
TEXT_LIMIT = 1000
# How much of a member a note shows: the forms of a workload identity pool run past 100 characters.
MEMBER_LIMIT = 200
NEVER_READ = (
    "roles granted on a folder or the organisation above the project (they hold in the project too)",
    "the members of a group (a role held through a group does not show on its members)",
    "what a custom role allows and what a predefined role allows beyond the privileged list",
    "deny policies",
    "the condition of a role binding (the grant is kept and its edge names the condition)",
    "bucket and object ACLs (only allow policies are read)",
    "workforce identity pools, sets of a project's service accounts, agent identities and the older form of a GKE"
    " service account (a member of such a form is named as not evaluated and marks its resource), and who stands"
    " behind a member of a workload identity pool or a deleted principal (each is named as not evaluated)",
    "every service but IAM and Cloud Storage",
)


def _error(part):
    return isinstance(part, dict) and set(part) == {"Error"} and isinstance(part["Error"], dict) \
        and isinstance(part["Error"].get("Code"), str)


def _code(part):
    """The code of an answer that could not be read, for a note: as the export writes it, or
    quoted and cut, so the note keeps its own words after it."""
    code = part["Error"]["Code"]
    return code if CODE.fullmatch(code) else _shown(code, 40)


def _policy(policy, what):
    """The shape of an allow policy as the export writes one. apply reads each binding's role
    and members, so each is checked here: a file with another shape is refused whole."""
    need(isinstance(policy, dict) and isinstance(policy.get("bindings"), list), "gcp",
         f"{what} must be an object with a list of bindings, or an error")
    for b in policy["bindings"]:
        need(isinstance(b, dict) and isinstance(b.get("role"), str) and b["role"]
             and isinstance(b.get("members", []), list) and all(isinstance(m, str) for m in b.get("members", [])),
             "gcp", f"{what}: a binding is not a role and a list of members")
    # A part that names an error beside its bindings is neither. Read as a policy, it would say
    # that the policy was read (policy_unread False, no public role) where the file says it was
    # not. The export writes an error alone, so such a file is refused whole. The check stands
    # after the two above: a part with an error and no list of bindings is theirs to refuse.
    need("Error" not in policy, "gcp", f"{what} names an error beside its bindings")


def _written(text):
    """Whether UTF-8 can write the text. A JSON escape can give a lone surrogate, which is half a
    character: the store cannot hold it in an ID."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def estate(data):
    """The project the file names (slice 10c): its projectId, which load() checked."""
    return data["project"]["projectId"]


def load(path):
    data = read_json(path, "gcp")
    need(isinstance(data, dict) and data.get("format") == FORMAT, "gcp", f"format must be {FORMAT}")
    project = data.get("project")
    need(isinstance(project, dict) and isinstance(project.get("projectId"), str)
         and PROJECT.fullmatch(project["projectId"]) is not None, "gcp", "the project needs a projectId of Google's form")
    missing = [k for k in ("policy", "service_accounts", "buckets") if k not in data]
    need(not missing, "gcp", f"{', '.join(missing)} not collected")
    _policy(data["policy"], "the project's policy")
    need(isinstance(data["service_accounts"], list) and isinstance(data["buckets"], list), "gcp",
         "service_accounts and buckets must be lists")
    # Two entries of one name would read as one entity, and the last would hide the first.
    emails = set()
    for e in data["service_accounts"]:
        account = e.get("service_account") if isinstance(e, dict) else None
        need(isinstance(account, dict) and isinstance(account.get("email"), str) and account["email"]
             and "keys" in e and "policy" in e, "gcp", "service_accounts: an entry lacks its email, its keys or its policy")
        email = account["email"]
        need(_written(email), "gcp", f"service_accounts: the email {_shown(email)} is not text that can be written")
        need(email.lower() not in emails, "gcp", f"service_accounts: {_shown(email)} is listed twice")
        emails.add(email.lower())
        need(_error(e["keys"]) or (isinstance(e["keys"], list) and all(isinstance(k, dict) for k in e["keys"])), "gcp",
             f"service_accounts: the keys of {_shown(email)} must be a list of objects, or an error")
        if not _error(e["policy"]):
            _policy(e["policy"], f"service_accounts: the policy of {_shown(email)}")
    names = set()
    for e in data["buckets"]:
        bucket = e.get("bucket") if isinstance(e, dict) else None
        need(isinstance(bucket, dict) and isinstance(bucket.get("name"), str) and bucket["name"] and "policy" in e,
             "gcp", "buckets: an entry lacks its name or its policy")
        need(_written(bucket["name"]), "gcp",
             f"buckets: the name {_shown(bucket['name'])} is not text that can be written")
        need(bucket["name"] not in names, "gcp", f"buckets: {_shown(bucket['name'])} is listed twice")
        names.add(bucket["name"])
        if not _error(e["policy"]):
            _policy(e["policy"], f"buckets: the policy of {_shown(bucket['name'])}")
    return data


def _text(value):
    return value if isinstance(value, str) else None


def _named(name):
    return name if PLAIN.fullmatch(name) else _shown(name)


def _role(role):
    return role if ROLE.fullmatch(role) else _shown(role)


# The types that have an allow policy of their own which one call reads, and may fail to read
# (slice 10b), each with the word that stands before its name.
POLICY_TYPES = {"gcp_bucket": "bucket", "gcp_service_account": "service account"}


def resource_name(etype, eid):
    """A bucket or a service account for a note: the word, then the native part of its entity
    ID, which is the bucket's name or the service account's email in small letters. It is
    written as it is when it holds only the letters Google allows, else quoted and cut."""
    return f"{POLICY_TYPES[etype]} {_named(eid.split(':', 2)[2])}"


def marked_name(etype, eid):
    """A project, a bucket or a service account for a note (slice 10d): the project by its ID,
    which load() checked against Google's form, else as resource_name names it."""
    return f"the project {eid.split(':', 2)[2]}" if etype == "gcp_project" else resource_name(etype, eid)


def _time(value):
    try:
        return ts(value)
    except (TypeError, ValueError):
        return "a time that could not be read"


# What a key's line says of its disabled flag (slice 10b). A disabled key can be enabled again,
# so it counts as a live one does.
LIVE, DISABLED = "live", "disabled; it can be enabled again"
NO_FLAG = "whether it is disabled is not known: the export kept no flag"


def _state(key):
    """Whether a key is live or disabled, in words. A key with no flag, or with one that is not
    true or false, is neither: not known."""
    if "disabled" not in key:
        return NO_FLAG
    flag = key["disabled"]
    if isinstance(flag, bool):
        return DISABLED if flag else LIVE
    return f"whether it is disabled is not known: disabled {_shown(flag, 20)} is not a value the collector reads"


def _keys(keys, notes):
    """The user-managed keys of a service account, one line each, or None when none was read as
    one and the type of a key could not be read: an empty list would read as "no such key". A
    line says whether the key is live or disabled; a disabled key is still listed."""
    out, unread = [], False
    for k in keys:
        name = k.get("name")
        key = _shown(name.rsplit("/", 1)[-1] if isinstance(name, str) else name, 60)
        if k.get("keyType") not in KEY_TYPES:
            notes.append(f"its key {key}: the type {_shown(k.get('keyType'), 40)} is not a value the collector reads,"
                         " so whether the key is user-managed is not known")
            unread = True
        elif k["keyType"] == "USER_MANAGED":
            out.append(f"user-managed key {key} ({_state(k)}), valid from {_time(k.get('validAfterTime'))} to"
                       f" {_time(k.get('validBeforeTime'))}")
    return sorted(out) if out or not unread else None


def _sensitive(bucket, notes):
    """Whether the bucket's labels mark it sensitive (None when they could not be read as
    labels), and the labels. gcloud gives a bucket with no labels none."""
    labels = bucket.get("labels")
    if labels is None:
        return False, {}
    if not (isinstance(labels, dict) and all(isinstance(v, str) for v in labels.values())):
        notes.append("its labels have a form the collector does not read, so whether it holds sensitive data is not"
                     " known")
        return None, {}
    return labels.get(SENSITIVITY_LABEL, "").strip().lower() in SENSITIVE_VALUES, labels


def _disabled(account, notes):
    """gcloud leaves the flag out of an account that is not disabled."""
    value = account.get("disabled", False)
    if isinstance(value, bool):
        return value
    notes.append(f"disabled {_shown(value, 20)} is not a value the collector reads, so whether the account is"
                 " disabled is not known")
    return None


def _condition(binding, role, member, where):
    """The line for a binding with a condition, and what the edge keeps of the condition. role is
    the role the binding grants; a version 1 policy writes another, and shows no condition."""
    cond = binding.get("condition")
    title, expression = (cond.get(k) if isinstance(cond, dict) else None for k in ("title", "expression"))
    named = f"titled {_shown(title, 60)}" if isinstance(title, str) else "of a form the collector does not read"
    if "condition" not in binding:
        named = f"not shown: the policy was read as version 1, which writes the role as {_shown(binding['role'], 80)}"
    line = (f"the binding of the role {_role(role)} to {_shown(member, MEMBER_LIMIT)} on {where} has a condition"
            f" ({named}), which"
            " is not evaluated: the grant is kept")
    return line, {"role": role, "title": _text(title), "expression": _text(expression) and expression[:TEXT_LIMIT]}


def apply(store, data, at):
    """Write one snapshot. The pipeline runs every rule again after a snapshot, so this returns
    nothing for it to narrow that by."""
    seen_e, seen_x = set(), set()
    project = data["project"]
    pid = entity_id("gcp_project", project["projectId"])
    types, attrs, labels = {pid: "gcp_project"}, {pid: {}}, {}
    names = {pid: "the project"}
    notes = {pid: []}  # entity ID -> what the collector could not read about it
    conditions = {pid: set()}  # entity ID -> the bindings with a condition it is the resource or the member of
    privileged = {}  # entity ID -> the privileged roles the project's policy binds to it
    grants = {}  # (holder, resource) -> the attrs of the has_role edge

    def node(eid, etype, name, values):
        types[eid], names[eid], attrs[eid] = etype, name, values
        notes.setdefault(eid, [])
        conditions.setdefault(eid, set())
        return eid

    accounts = {}
    for e in data["service_accounts"]:
        account = e["service_account"]
        email = account["email"]
        sid = node(entity_id("gcp_service_account", email.lower()), "gcp_service_account",
                   f"service account {_named(email)}", {})
        accounts[email.lower()] = sid
        attrs[sid] = {"name": _text(account.get("displayName")), "email": email,
                      "unique_id": _text(account.get("uniqueId")), "disabled": _disabled(account, notes[sid])}

    listed = set(accounts.values())

    behind = {}  # entity ID -> what is not known about the principal (slice 10d)

    def holder(member):
        """The entity a member of a binding is: a service account of the project, a principal,
        or None for a member of a form the collector does not read."""
        pool = WORKLOAD.fullmatch(member) if len(member) <= HELD_LIMIT else None
        gone = DELETED.fullmatch(member) if len(member) <= HELD_LIMIT else None
        if member in PUBLIC:
            kind, native = member, member
        elif MEMBER.fullmatch(member):
            kind, rest = member.split(":", 1)
            if kind == "serviceAccount" and rest.lower() in accounts:
                return accounts[rest.lower()]
            # An email address, a domain and a project ID read the same in either letter case.
            native = f"{kind}:{rest.lower()}"
        elif pool:
            # The part after the pool is the provider's text, which may tell letter cases apart.
            kind, native = pool.group(1) or pool.group(2), member
        elif gone:
            kind = "deleted"
            # An email address reads the same in either letter case; the pool's subject may not.
            native = member if gone.group(2) is None else \
                f"deleted:{gone.group(1)}:{gone.group(2).lower()}{member[gone.end(2):]}"
        else:
            return None
        if kind in BEHIND:
            behind[entity_id("gcp_principal", native)] = BEHIND[kind][1]
        return node(entity_id("gcp_principal", native), "gcp_principal", native, {"name": native, "kind": kind})

    unread_forms = {}  # resource entity ID -> whether its policy binds a member of a form not read

    def bind(policy, rid):
        """Read one allow policy onto its resource: each member of each binding holds the role.
        Returns each role it binds to everyone."""
        public = set()
        unread_forms[rid] = False
        for b in policy["bindings"]:
            # Version 1 of a binding with a condition names ROLE_withcond_HASH: ROLE is granted.
            role, hidden, _ = b["role"].partition(WITHCOND)
            if not (role and hidden):
                role, hidden = b["role"], ""
            for member in b.get("members", []):
                src = holder(member)
                if src is None:
                    notes[rid].append(f"its policy binds the role {_role(role)} to a member of a form the collector"
                                      f" does not read, {_shown(member, MEMBER_LIMIT)}: who holds the role through it is not"
                                      " evaluated")
                    unread_forms[rid] = True
                    continue
                if src in behind:
                    notes[rid].append(f"its policy binds the role {_role(role)} to {_shown(member, MEMBER_LIMIT)},"
                                      f" {BEHIND[attrs[src]['kind']][0]}: who holds the role through it is not evaluated")
                grant = grants.setdefault((src, rid), {"roles": set(), "conditions": {}, "not_evaluated": set()})
                grant["roles"].add(role)
                if "condition" in b or hidden:
                    line, kept = _condition(b, role, member, names[rid])
                    grant["conditions"][json.dumps(kept, sort_keys=True)] = kept
                    grant["not_evaluated"].add(line)
                    conditions[src].add(line)
                    conditions[rid].add(line)
                if member in PUBLIC:
                    public.add(f"the role {_role(role)} to {member}")
                if rid == pid and role in PRIVILEGED:
                    privileged.setdefault(src, set()).add(role)
        return sorted(public)

    def unread(rid, part, more):
        """A policy that could not be read: the grants the model last read on the resource
        stay, unconfirmed, so they go stale but are not deleted, and so does each principal
        that holds one. A grant whose holder is gone goes with it. Each end of a kept grant
        still names the grant's condition."""
        notes[rid].append(f"its allow policy: not read ({_code(part)}); the model keeps the grants it last read{more}")
        for x in store.edges(rid, "has_role", "in"):  # only this collector writes the edge
            src = x["src"]
            # The holder must still be there: a service account that the project lists now, or
            # a principal, which the model holds only for its grants and which is kept with them.
            if src not in listed and not (src.startswith(PRINCIPAL_ID) and holder(src[len(PRINCIPAL_ID):]) == src):
                continue
            seen_x.add(x["id"])
            for line in x["attrs"]["not_evaluated"]:
                conditions[src].add(line)
                conditions[rid].add(line)

    attrs[pid] = {"name": _text(project.get("name")), "project_id": project["projectId"],
                  "project_number": _text(project.get("projectNumber")),
                  "public_roles": bind(data["policy"], pid)}
    attrs[pid]["forms_unread"] = unread_forms[pid]
    for e in data["service_accounts"]:
        sid = accounts[e["service_account"]["email"].lower()]
        if _error(e["keys"]):
            notes[sid].append(f"its keys: not read ({_code(e['keys'])}), so whether it has a user-managed key is not"
                              " known")
            attrs[sid]["user_managed_keys"] = None
        else:
            attrs[sid]["user_managed_keys"] = _keys(e["keys"], notes[sid])
        if _error(e["policy"]):
            unread(sid, e["policy"], ", and who else can act as it is not known")
        else:
            bind(e["policy"], sid)
        attrs[sid]["policy_unread"] = _error(e["policy"])
        attrs[sid]["forms_unread"] = unread_forms.get(sid)
    for e in data["buckets"]:
        name = e["bucket"]["name"]
        bid = node(entity_id("gcp_bucket", name), "gcp_bucket", f"bucket {_named(name)}", {"name": name})
        attrs[bid]["sensitive"], labels[bid] = _sensitive(e["bucket"], notes[bid])
        if _error(e["policy"]):
            unread(bid, e["policy"], ", and whether it is public is not known")
            attrs[bid]["public_roles"] = None
        else:
            attrs[bid]["public_roles"] = bind(e["policy"], bid)
        attrs[bid]["policy_unread"] = _error(e["policy"])
        attrs[bid]["forms_unread"] = unread_forms.get(bid)

    # Write the model. The project names every item that could not be read, under its entity.
    for eid in sorted(attrs, key=lambda i: i == pid):
        etype = types[eid]
        if etype != "gcp_project":
            notes[pid] += [f"{names[eid]}: {n}" for n in notes[eid]]
        if etype in ("gcp_service_account", "gcp_principal"):
            attrs[eid]["privileged_project_roles"] = sorted(privileged.get(eid, ()))
        attrs[eid]["conditions"] = sorted(conditions[eid])
        if etype != "gcp_principal":
            attrs[eid]["not_evaluated"] = sorted(set(notes[eid]))
        else:
            # A principal's own line does not go to the project: the resource's line names it.
            attrs[eid]["not_evaluated"] = [behind[eid]] if eid in behind else []
    for eid, values in attrs.items():
        store.upsert_entity(eid, types[eid], values, {"labels": labels[eid]} if eid in labels else {}, SOURCE, at)
        seen_e.add(eid)
    for (src, rid), grant in grants.items():
        xid, _ = store.upsert_edge("has_role", src, rid, {
            "roles": sorted(grant["roles"]), "conditions": [c for _, c in sorted(grant["conditions"].items())],
            "not_evaluated": sorted(grant["not_evaluated"])}, SOURCE, at)
        seen_x.add(xid)
    store.set_setting(f"unread:{SOURCE}", json.dumps(list(NEVER_READ)))
    store.sweep(SOURCE, seen_e, seen_x, at)
