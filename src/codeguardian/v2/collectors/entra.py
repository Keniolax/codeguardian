"""Microsoft Entra ID state from the file `python -m codeguardian.export entra` writes: the
answers of Microsoft Graph v1.0 calls, as the API gives them, cut to the fields listed here:

    {"format": "codeguardian.entra-export/v3",
     "organization": <GET organization: id, displayName>,
     "users": [<GET users: id, userPrincipalName, displayName, accountEnabled, userType>],
     "groups": [{"group": <GET groups: id, displayName, securityEnabled, isAssignableToRole>,
                 "members": [<GET groups/{id}/members: id, @odata.type>, then
                             <GET groups/{id}/members/microsoft.graph.servicePrincipal: id>, typed]}],
     "applications": [{"application": <GET applications: id, appId, displayName,
                                       passwordCredentials, keyCredentials>,
                       "owners": [<GET applications/{id}/owners: id, @odata.type>],
                       "federated_credentials": [<GET applications/{id}/federatedIdentityCredentials:
                                                  name, issuer, subject, audiences>]}],
     "service_principals": [{"service_principal": <GET servicePrincipals: id, appId, displayName,
                                                   servicePrincipalType, accountEnabled>,
                             "owners": [<GET servicePrincipals/{id}/owners: id, @odata.type>]}],
     "role_definitions": [<GET roleManagement/directory/roleDefinitions: id, displayName,
                           isBuiltIn, templateId>],
     "role_assignments": [<GET roleManagement/directory/roleAssignments: principalId,
                           roleDefinitionId, directoryScopeId>],
     "security_defaults": <GET policies/identitySecurityDefaultsEnforcementPolicy: isEnabled>,
     "conditional_access": [<GET identity/conditionalAccess/policies>]}

A v1 file (FORMAT_V1, written before slice 5d) has only the first of a group's two member
calls. On a real tenant that call left out every service principal, so for a v1 file the tenant
names each group that holds a privileged role, and the source line says what may be missing.
A v2 file holds both answers; a member list it read is whole as far as the export can tell,
and neither is said. Nothing else differs between the two formats.

A v3 file (slice 6) also holds each application's federated identity credentials. Those of
GitHub's issuer become the application's github_trust, which the pipeline links to the
repositories they admit (federation.py); every credential is kept in federated_credentials,
and one the collector does not evaluate is noted. A v1 or v2 file holds none, so for it an
application's federated_credentials and github_trust are None, the edges the model last
linked stay, marked, and the source line says the credentials were not read. A credential
whose name or issuer is not text, whose audiences are not a list of texts, or whose subject is
neither text nor null, is not one Graph gives: the snapshot is refused.

A call about one object (its members or owners) or one policy answer that failed (a 403 or
404, a timeout, output that is not JSON, a next page the export would not follow) is
{"Error": {"Code": ..., "Message": ...}}. That item is "not evaluated": the entity and the
tenant name it, POST-ENTRA-005 opens, and the model keeps the member and owner edges it last
read for it, so a list it could not read again does not read as emptied. A failed top-level
list stops the export, so a snapshot without one is refused.

What a principal's privileged roles rest on is marked for `ask` (the rework of 2026-12-06):
each user, group and service principal names in roles_unread why its list may not be whole
(a membership kept from an earlier read, or groups past MAX_DEPTH levels), an application
those of its service principals, and each group says in members_unread whether its member
list could not be read in this snapshot. An application that holds no role, and that may be
the application of a service principal whose appId could not be read and that holds a role
or may hold one, has privileged_roles None: not known. One that holds a role in that case
also names "unjoined service principal" in roles_unread (slice 5c): its list may be short.
Since slice 6d one that holds none names it too, beside the None, so the mark says why.
A role assignment at the tenant scope that names a role definition the snapshot does not
list is noted on the tenant, and since slice 6c the principal names "role definition not
listed" in roles_unread, as does each principal that holds roles through it: it holds a role
the list cannot name. Since slice 6l, while a group that holds a privileged role, or whose own
list may not be whole, could not have its members read and the model holds none of them from an
earlier read, every other user, group and service principal names "unread role-holding group"
in roles_unread, and so every application through its service principals: any of them may be a
member. The tenant names the group.

When multi-factor sign-in is "not evaluated" only because security defaults or the
Conditional Access policies answered an error, and the tenant in the model holds "not
required", that answer is kept and marked (mfa_kept), so a 403 does not resolve POST-ENTRA-003.
"Required" is never kept, and an answer of a form the collector does not read keeps nothing.

A credential of an application is metadata only: keyId, displayName, endDateTime and type.
The export keeps no hint, no key and no other value.

Privileged roles are the five built-in roles of PRIVILEGED, by template ID, from Microsoft's
"Microsoft Entra built-in roles" page (ms.date 2026-11-03). A principal holds a role
tenant-wide when an assignment at the directory scope "/" names it or a group it belongs to,
walking group membership up to MAX_DEPTH levels. An assignment at another scope is kept on its
edge, noted on the principal, and does not count.
"""

import json
import re

from .. import federation
from ..schema import DEEPER, KEPT_MEMBERSHIP, NOT_LISTED, UNJOINED, UNREAD_GROUP, entity_id, seconds_between, ts
from . import Delta, need, read_json
from .github import _shown

SOURCE = "entra.state"
FORMAT_V1, FORMAT_V2, FORMAT = (f"codeguardian.entra-export/v{n}" for n in (1, 2, 3))
FORMATS = (FORMAT_V1, FORMAT_V2, FORMAT)
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# Template ID -> name, from "Microsoft Entra built-in roles" (learn.microsoft.com, ms.date
# 2026-11-03), each marked privileged there.
PRIVILEGED = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
}
TENANT_SCOPE = "/"
MAX_DEPTH = 5
LONG_LIVED_SECONDS = 365 * 24 * 3600
USER_TYPES = ("Member", "Guest")
# @odata.type of a member or owner -> entity type. A device or an organisational contact can
# be a group member but can hold no directory role and own nothing, so it is skipped.
MEMBER_TYPES = {"#microsoft.graph.user": "entra_user", "#microsoft.graph.group": "entra_group",
                "#microsoft.graph.servicePrincipal": "service_principal"}
OWNER_TYPES = {"#microsoft.graph.user": "entra_user", "#microsoft.graph.servicePrincipal": "service_principal"}
SKIPPED_MEMBERS = ("#microsoft.graph.device", "#microsoft.graph.orgContact")
# Conditional Access conditions other than users and applications that narrow where a policy
# applies. Any of them set means the policy does not cover every sign-in.
WIDE_CLIENT_APPS = (None, [], ["all"])
# A grant's controls besides its built-in ones, and a policy's exclusions: lists of IDs.
OTHER_GRANTS = ("termsOfUse", "customAuthenticationFactors")
EXCLUSIONS = ("excludeUsers", "excludeGroups", "excludeRoles")
NEVER_READ = (
    "Azure RBAC role assignments (Azure Resource Manager, not Microsoft Graph)",
    "eligible role assignments (Privileged Identity Management)",
    "sign-in and audit logs",
    "each user's authentication methods",
    "administrative unit membership",
    "the permissions of custom directory roles (only the five built-in roles of the privileged list count)",
    # Slice 6 reads the federated credentials of applications. A managed identity can hold
    # them too, as an Azure resource.
    "federated identity credentials of managed identities (Azure Resource Manager, not Microsoft Graph)",
)
# A v1 file only: its member lists come from the one call that leaves service principals out.
NEVER_READ_V1 = (
    "service principals that are members of a group: Microsoft Graph v1.0 member lists may leave them out"
    " (a known issue), so a role a service principal holds through a group may not show",
)
# A v1 or v2 file only: the export wrote it before it read federated credentials.
NEVER_READ_BEFORE_V3 = (
    "federated identity credentials of applications: this file was written before the export read them, so a"
    " GitHub Actions workflow that can sign in as an application does not show",
)
# An error code as the export writes it (export/__init__.py, GRAPH_ERROR).
CODE = re.compile(r"[A-Za-z0-9_.]{1,80}")
LISTS = ("users", "groups", "applications", "service_principals", "role_definitions", "role_assignments")


def _guid(value):
    return isinstance(value, str) and GUID.fullmatch(value) is not None


def _error(part):
    return isinstance(part, dict) and set(part) == {"Error"} and isinstance(part["Error"], dict) \
        and isinstance(part["Error"].get("Code"), str)


def _code(part):
    """The code of an answer that could not be read, for a note. The export writes a code of
    the form CODE; any other text is quoted and cut, so it stays one value and the note keeps
    its own words after it."""
    code = part["Error"]["Code"]
    return code if CODE.fullmatch(code) else _shown(code, 80)


def _strings(value):
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _refs(items, what):
    need(isinstance(items, list) and all(isinstance(i, dict) and _guid(i.get("id")) for i in items), "entra",
         f"{what} must be a list of objects with an id of GUID form")
    # apply looks the type up in a table, so a list or an object there would stop it half-way.
    need(all(i.get("@odata.type") is None or isinstance(i["@odata.type"], str) for i in items), "entra",
         f"{what}: an entry has an @odata.type that is not text")


def estate(data):
    """The tenant the file names (slice 10c): the ID of its organization, which load() checked."""
    return data["organization"]["id"]


def load(path):
    data = read_json(path, "entra")
    need(isinstance(data, dict) and data.get("format") in FORMATS, "entra", f"format must be one of {', '.join(FORMATS)}")
    org = data.get("organization")
    need(isinstance(org, dict) and _guid(org.get("id")), "entra", "the organization needs an id of GUID form")
    missing = [k for k in (*LISTS, "security_defaults", "conditional_access") if k not in data]
    need(not missing, "entra", f"{', '.join(missing)} not collected")
    for key in LISTS:
        need(isinstance(data[key], list), "entra", f"{key} must be a list")
    seen = set()

    def one(obj, what):
        need(isinstance(obj, dict) and _guid(obj.get("id")), "entra", f"{what}: an entry lacks an id of GUID form")
        need(obj["id"].lower() not in seen, "entra", f"{what}: the id {obj['id']} is listed twice")
        seen.add(obj["id"].lower())

    for u in data["users"]:
        one(u, "users")
    for key, inner in (("groups", "group"), ("applications", "application"),
                       ("service_principals", "service_principal")):
        list_key = "members" if key == "groups" else "owners"
        for e in data[key]:
            need(isinstance(e, dict) and inner in e and list_key in e, "entra",
                 f"{key}: an entry lacks its {inner} or its {list_key}")
            one(e[inner], key)
            if not _error(e[list_key]):
                _refs(e[list_key], f"{key}: the {list_key} of {e[inner]['id']}")
    if data["format"] == FORMAT:
        for e in data["applications"]:
            what = f"applications: the federated credentials of {e['application']['id']}"
            need("federated_credentials" in e, "entra", f"{what} are not in the file")
            creds = e["federated_credentials"]
            need(_error(creds) or isinstance(creds, list), "entra", f"{what} must be a list or an error")
            for c in () if _error(creds) else creds:
                need(isinstance(c, dict) and isinstance(c.get("name"), str) and isinstance(c.get("issuer"), str)
                     and _strings(c.get("audiences")) and (c.get("subject") is None or isinstance(c["subject"], str)),
                     "entra", f"{what}: an entry is not a name, an issuer, a subject (or null) and a list of audiences")
    app_ids = [e["application"].get("appId").lower() for e in data["applications"]
               if _guid(e["application"].get("appId"))]
    need(len(app_ids) == len(set(app_ids)), "entra", "applications: two applications have one appId")
    # A service principal's appId is an alternate key too (Graph's servicePrincipal page): a tenant
    # holds one service principal for an application. The owner rules read a represents edge as the
    # owned application's own service principal and skip it (slice 6p), so a file in which two hold
    # one appId is refused: else one that holds no role and owns the application would take the
    # place of the one that holds the application's roles, and the path would close unseen.
    sp_app_ids = [e["service_principal"].get("appId").lower() for e in data["service_principals"]
                  if _guid(e["service_principal"].get("appId"))]
    need(len(sp_app_ids) == len(set(sp_app_ids)), "entra",
         "service_principals: two service principals have one appId")
    roles = set()
    for d in data["role_definitions"]:
        need(isinstance(d, dict) and _guid(d.get("id")), "entra", "role_definitions: an entry lacks an id of GUID form")
        need(d["id"].lower() not in roles, "entra", f"role_definitions: the id {d['id']} is listed twice")
        roles.add(d["id"].lower())
    for a in data["role_assignments"]:
        need(isinstance(a, dict) and _guid(a.get("principalId")) and _guid(a.get("roleDefinitionId"))
             and isinstance(a.get("directoryScopeId"), str) and a["directoryScopeId"], "entra",
             "role_assignments: an entry lacks a principalId, a roleDefinitionId or a directoryScopeId")
    need(_error(data["security_defaults"]) or isinstance(data["security_defaults"], dict), "entra",
         "security_defaults must be an object or an error")
    # An answer that could not be read is {"Error": {...}} and nothing more (_error). The export
    # writes no other object with an Error key, and an isEnabled beside one would read as on.
    need(_error(data["security_defaults"]) or "Error" not in data["security_defaults"], "entra",
         "security_defaults holds an Error beside another key")
    need(_error(data["conditional_access"]) or isinstance(data["conditional_access"], list), "entra",
         "conditional_access must be a list or an error")
    return data


def _name(obj):
    value = obj.get("displayName")
    return value if isinstance(value, str) else None


def _bool(obj, key, label, notes):
    value = obj.get(key)
    if isinstance(value, bool):
        return value
    notes.append(f"{label} {_shown(value, 20)} is not a value the collector reads")
    return None


def _role_name(d):
    """The role's name on the privileged list, by its template ID or its ID, or None."""
    key = d.get("templateId") if _guid(d.get("templateId")) else d["id"]
    return PRIVILEGED.get(key.lower()) or PRIVILEGED.get(d["id"].lower())


def _long_lived(app, at, notes):
    """The client secrets of an application that end more than 365 days after the snapshot, or
    None when it has none that the collector could read as such and one it could not read: an
    empty list would read as "no long-lived secret". Then whether the end date of a client secret
    could not be read (secrets_unread, slice 5b), so that a list that names a secret may be short:
    True too when the list itself could not be read, as no end date in it was read."""
    creds = app.get("passwordCredentials")
    if not (isinstance(creds, list) and all(isinstance(c, dict) for c in creds)):
        notes.append("client secrets: not in the answer, or of a form the collector does not read")
        return None, True
    out, unread = [], False
    for c in creds:
        key = _shown(c.get("keyId"), 40)
        try:
            end = ts(c["endDateTime"])
        except (KeyError, TypeError, ValueError):
            notes.append(f"client secret {key}: its end date {_shown(c.get('endDateTime'), 40)} could not be read")
            unread = True
            continue
        if seconds_between(at, end) > LONG_LIVED_SECONDS:
            out.append(f"client secret {key}, which ends {end}, more than 365 days after the snapshot")
    secrets = sorted(out) if out or not unread else None
    return secrets, unread


def _grant(grant):
    """Whether a grant asks for multi-factor sign-in: ("required", None), ("unread", what) when it
    rests on a control the collector does not read (an authentication strength or a custom
    control), or (None, None). The operator joins every control of the grant: its built-in
    controls, terms of use, custom controls and authentication strength (the Graph v1.0
    conditionalAccessGrantControls page, 2026-04-06). With OR any one of them is enough, so a
    terms of use or another built-in control beside mfa is a way past it."""
    controls, operator = grant["builtInControls"], grant["operator"]
    unread = ((["an authentication strength"] if grant.get("authenticationStrength") not in (None, {}) else [])
              + (["a custom control"] if grant.get("customAuthenticationFactors") else []))
    if operator == "OR" and (set(controls) - {"mfa"} or grant.get("termsOfUse")):
        return None, None
    if "mfa" in controls and (operator == "AND" or not unread):
        return "required", None
    if not unread:
        return None, None
    if "mfa" in controls:
        return "unread", f"multi-factor sign-in or {' or '.join(unread)}"
    return "unread", " and ".join(unread)


def _policy(p, tenant_notes):
    """Whether one Conditional Access policy requires multi-factor sign-in for all users on all
    applications: "required", "unread" when it has a form the collector does not read and could,
    or None."""
    if not isinstance(p, dict):
        tenant_notes.append("Conditional Access: a policy that is not an object could not be read")
        return "unread"
    label = f"Conditional Access policy {_shown(p.get('displayName'))}"
    state = p.get("state")
    if not isinstance(state, str):
        tenant_notes.append(f"{label}: its state {_shown(state, 40)} could not be read")
        return "unread"
    if state != "enabled":
        return None
    cond, grant = p.get("conditions"), p.get("grantControls")
    users = cond.get("users") if isinstance(cond, dict) else None
    apps = cond.get("applications") if isinstance(cond, dict) else None
    inc_users = users.get("includeUsers") if isinstance(users, dict) else None
    inc_apps = apps.get("includeApplications") if isinstance(apps, dict) else None
    if not (_strings(inc_users) and _strings(inc_apps)):
        tenant_notes.append(f"{label}: its users or applications have a form the collector does not read")
        return "unread"
    if "All" not in inc_users or "All" not in inc_apps:
        return None
    if grant is None:
        return None
    controls = grant.get("builtInControls") if isinstance(grant, dict) else None
    operator = grant.get("operator") if isinstance(grant, dict) else None
    if not (_strings(controls) and operator in ("AND", "OR")
            and all(grant.get(k) is None or _strings(grant[k]) for k in OTHER_GRANTS)):
        tenant_notes.append(f"{label}: its grant controls have a form the collector does not read")
        return "unread"
    narrowing = sorted(k for k, v in cond.items() if k not in ("users", "applications", "clientAppTypes")
                       and v not in (None, [], {}))
    if cond.get("clientAppTypes") not in WIDE_CLIENT_APPS:
        narrowing.append("clientAppTypes")
    verdict, what = _grant(grant)
    if verdict is None:
        return None
    if narrowing:
        if verdict == "required":
            tenant_notes.append(f"{label}: it requires multi-factor sign-in for all users only under further"
                                f" conditions ({', '.join(_shown(k, 40) for k in sorted(narrowing))}), so it does"
                                " not count as tenant-wide")
        return None
    if verdict == "unread":
        tenant_notes.append(f"{label}: it requires {what}, which the collector does not read")
        return "unread"
    # Required tenant-wide: name whom and what it leaves out. An exclusion is noted, not counted
    # against the policy; one of a form the collector does not read leaves it not evaluated.
    lists = [users.get(k) for k in EXCLUSIONS] + [apps.get("excludeApplications")]
    app_filter = apps.get("applicationFilter")
    if not (all(v is None or _strings(v) for v in lists) and (app_filter in (None, {}) or (
            isinstance(app_filter, dict) and app_filter.get("mode") in ("include", "exclude")))):
        tenant_notes.append(f"{label}: what it excludes has a form the collector does not read")
        return "unread"
    excluded = [f"{len(users[k])} {k[7:].lower()}" for k in EXCLUSIONS if users.get(k)]
    if users.get("excludeGuestsOrExternalUsers") not in (None, {}):
        excluded.append("guests or external users")
    if apps.get("excludeApplications"):
        excluded.append(f"{len(apps['excludeApplications'])} applications")
    # A filter in include mode adds to All, which the policy already holds.
    if isinstance(app_filter, dict) and app_filter.get("mode") == "exclude":
        excluded.append("the applications its filter matches")
    if excluded:
        tenant_notes.append(f"{label}: it requires multi-factor sign-in for all users but excludes "
                            f"{', '.join(excluded)}; it is not required for them")
    return "required"


def _mfa(data, tenant_notes):
    """Security defaults (True, False or None), whether multi-factor sign-in is required
    tenant-wide (required, not required, or not evaluated), and the answers that could not be
    read when they are the only reason it is not evaluated. A readable answer that shows it is
    required decides; else an answer that could not be read leaves it not evaluated."""
    sd = data["security_defaults"]
    errors = []
    if _error(sd):
        tenant_notes.append(f"security defaults: not read ({_code(sd)})")
        defaults = None
        errors.append("security defaults")
    else:
        defaults = _bool(sd, "isEnabled", "security defaults: isEnabled", tenant_notes)
    ca = data["conditional_access"]
    if _error(ca):
        tenant_notes.append(f"Conditional Access policies: not read ({_code(ca)})")
        answers = None
        errors.append("Conditional Access policies")
    else:
        answers = [_policy(p, tenant_notes) for p in ca]
    if defaults is True or "required" in (answers or []):
        return defaults, "required", []
    if defaults is None or answers is None or "unread" in answers:
        # A form the collector does not read is a current answer: it is not an error.
        only_errors = (defaults is not None or _error(sd)) and "unread" not in (answers or [])
        return defaults, "not evaluated", errors if only_errors else []
    return defaults, "not required", []


def apply(store, data, at):
    delta, seen_e, seen_x = Delta(), set(), set()

    def ent(eid, etype, attrs):
        if store.upsert_entity(eid, etype, attrs, {}, SOURCE, at):
            delta.entity(eid, etype)
        seen_e.add(eid)

    def edge(etype, src, dst, attrs=None):
        xid, changed = store.upsert_edge(etype, src, dst, attrs or {}, SOURCE, at)
        if changed:
            delta.edge(etype)
        seen_x.add(xid)

    def keep(eid, etype):
        """A member or owner list that could not be read: the edges the model last read for
        it stay, unconfirmed, so they go stale but are not deleted."""
        for e in store.edges(eid, etype, "in"):
            if e["source"] == SOURCE:
                seen_x.add(e["id"])

    tenant_notes = []
    org = data["organization"]
    tid = org["id"].lower()
    kinds = {}  # lower-case id -> entity type
    names = {}  # entity ID -> name for a note
    notes = {}  # entity ID -> what the collector could not read about it
    scoped = {}  # entity ID -> its role assignments at a narrower scope than the tenant
    attrs = {}

    def node(etype, obj, extra):
        oid = obj["id"].lower()
        eid = entity_id(etype, oid)
        kinds[oid] = etype
        names[eid] = f"{_shown(_name(obj))} ({oid})"
        notes[eid], scoped[eid] = [], []
        attrs[eid] = {"name": _name(obj), **extra(obj, notes[eid])}
        return eid

    def user_attrs(u, n):
        utype = u.get("userType")
        if utype not in USER_TYPES:
            n.append(f"userType {_shown(utype, 20)} is not a value the collector reads")
            utype = None
        upn = u.get("userPrincipalName")
        return {"user_principal_name": upn if isinstance(upn, str) else None,
                "account_enabled": _bool(u, "accountEnabled", "accountEnabled", n), "user_type": utype}

    def group_attrs(g, n):
        # Graph gives isAssignableToRole true only for a group made role-assignable, which cannot
        # be changed later, and null for a group made without the property. So null, and no key
        # at all, are "not role-assignable". Any other value is not known, and noted.
        assignable = False if g.get("isAssignableToRole") is None else \
            _bool(g, "isAssignableToRole", "isAssignableToRole", n)
        return {"security_enabled": _bool(g, "securityEnabled", "securityEnabled", n), "assignable_to_role": assignable}

    def app_id(obj, n):
        if _guid(obj.get("appId")):
            return obj["appId"].lower()
        n.append(f"appId {_shown(obj.get('appId'), 40)} is not a value the collector reads")
        return None

    def sp_attrs(s, n):
        sptype = s.get("servicePrincipalType")
        if not isinstance(sptype, str):
            n.append(f"servicePrincipalType {_shown(sptype, 20)} is not a value the collector reads")
            sptype = None
        return {"app_id": app_id(s, n), "service_principal_type": sptype,
                "account_enabled": _bool(s, "accountEnabled", "accountEnabled", n)}

    def application_attrs(a, n):
        out = {"app_id": app_id(a, n)}
        out["long_lived_secrets"], out["secrets_unread"] = _long_lived(a, at, n)
        return out

    def federated(e, n):
        """What the application's federated credentials are and which GitHub workflows they
        admit (federation.py); None for both when the list was not read, by this file's
        format or by an error."""
        creds = e["federated_credentials"] if data["format"] == FORMAT else None
        if creds is None:
            return {"federated_credentials": None, "github_trust": None}
        if _error(creds):
            n.append(f"its federated credentials: not read ({_code(creds)}); the model keeps the deploys_to edges it"
                     " last linked, not evaluated")
            return {"federated_credentials": None, "github_trust": None}
        trust, unevaluated = federation.read(creds)
        n.extend(unevaluated)
        return {"federated_credentials": [{k: c.get(k) for k in ("name", "issuer", "subject", "audiences")}
                                          for c in creds], "github_trust": trust}

    for u in data["users"]:
        node("entra_user", u, user_attrs)
    groups = [(node("entra_group", e["group"], group_attrs), e) for e in data["groups"]]
    apps = [(node("entra_application", e["application"], application_attrs), e) for e in data["applications"]]
    for aid, e in apps:
        attrs[aid].update(federated(e, notes[aid]))
    sps = [(node("service_principal", e["service_principal"], sp_attrs), e) for e in data["service_principals"]]

    # Directory roles and their assignments.
    defs = {}
    for d in data["role_definitions"]:
        builtin = d.get("isBuiltIn") if isinstance(d.get("isBuiltIn"), bool) else None
        native = d["templateId"].lower() if builtin and _guid(d.get("templateId")) else d["id"].lower()
        rid = entity_id("directory_role", native)
        privileged = _role_name(d)
        defs[d["id"].lower()] = (rid, privileged or _shown(_name(d)), privileged is not None)
        ent(rid, "directory_role", {"name": _name(d), "template_id": d["templateId"].lower()
                                    if _guid(d.get("templateId")) else None, "built_in": builtin,
                                    "privileged": privileged is not None})
    scopes, direct, unlisted = {}, {}, set()
    for a in data["role_assignments"]:
        pid, did, scope = a["principalId"].lower(), a["roleDefinitionId"].lower(), a["directoryScopeId"]
        if did not in defs:
            tenant_notes.append(f"a role assignment of principal {pid} names the role definition {did}, which the"
                                " snapshot does not list; who holds that role is not known")
            # Tenant-wide, the role may be a privileged one that the principal's list cannot
            # name (slice 6c). At another scope it would not count, as a listed role does not.
            if scope == TENANT_SCOPE and pid in kinds:
                unlisted.add(entity_id(kinds[pid], pid))
            continue
        rid, role, privileged = defs[did]
        if pid not in kinds or kinds[pid] == "entra_application":
            tenant_notes.append(f"the role {role} is assigned to {pid}, which is not a user, group or service principal"
                                " in the snapshot; who holds it through that assignment is not known")
            continue
        peid = entity_id(kinds[pid], pid)
        scopes.setdefault((peid, rid), set()).add(scope)
        if scope != TENANT_SCOPE:
            scoped[peid].append(f"the role {role} is assigned at the scope {_shown(scope)}, which does not count as"
                                " tenant-wide")
        elif privileged:
            direct.setdefault(peid, set()).add(role)

    # Group membership, as each group's member list gives it.
    parents, kept = {}, set()
    for gid, e in groups:
        if _error(e["members"]):
            notes[gid].append(f"its members: not read ({_code(e['members'])}); the model keeps the members it last"
                              " read")
            kept.add(gid)
            keep(gid, "member_of")
            for x in store.edges(gid, "member_of", "in"):
                if x["source"] == SOURCE:
                    parents.setdefault(x["src"], set()).add(gid)
            continue
        for m in e["members"]:
            mtype, mid = m.get("@odata.type"), m["id"].lower()
            if mtype in SKIPPED_MEMBERS:
                continue
            etype = MEMBER_TYPES.get(mtype)
            if etype is None or kinds.get(mid) != etype:
                why = "is of a type the collector does not read" if etype is None else "is not in the snapshot"
                notes[gid].append(f"its member {mid} ({_shown(mtype, 60)}) {why}")
                continue
            parents.setdefault(entity_id(etype, mid), set()).add(gid)

    # Owners of applications and service principals.
    owners = []
    for target, e in apps + sps:
        if _error(e["owners"]):
            notes[target].append(f"its owners: not read ({_code(e['owners'])}); the model keeps the owners"
                                 " it last read, and who else can add a credential to it is not known")
            keep(target, "owns")
            continue
        for o in e["owners"]:
            otype, oid = o.get("@odata.type"), o["id"].lower()
            etype = OWNER_TYPES.get(otype)
            if etype is None or kinds.get(oid) != etype:
                why = "is of a type the collector does not read" if etype is None else "is not in the snapshot"
                notes[target].append(f"its owner {oid} ({_shown(otype, 60)}) {why}")
                continue
            owners.append((entity_id(etype, oid), target))

    # The privileged roles each principal holds tenant-wide, directly or through its groups, and
    # why that list may not be whole (roles_unread, which ask reads). Since slice 6f a principal
    # with the mark NOT_LISTED also says why in its not_evaluated, as it does for a kept
    # membership, so a path finding that starts at it carries the line. An application takes the
    # mark from its service principals below and gets no line.
    for eid in attrs:
        if kinds[eid.split(":", 2)[2]] == "entra_application":
            continue
        # Groups that are members of each other end in a frontier the walk has passed.
        held, frontier, passed = set(direct.get(eid, ())), {eid}, set()
        why = {NOT_LISTED} if eid in unlisted else set()
        if eid in unlisted:
            notes[eid].append("it holds a role whose definition the snapshot does not list")
        for _ in range(MAX_DEPTH):
            frontier = {g for x in frontier for g in parents.get(x, ())}
            passed |= frontier
            for g in frontier:
                held |= direct.get(g, set())
                if g in unlisted:
                    why.add(NOT_LISTED)
                    notes[eid].append(f"its membership of the group {names[g]}, which holds such a role")
                if g in kept:
                    notes[eid].append(f"its membership of the group {names[g]} is kept from an earlier read")
                    why.add(KEPT_MEMBERSHIP)
        if any(g not in passed for x in frontier for g in parents.get(x, ())):
            notes[eid].append(f"group membership deeper than {MAX_DEPTH} levels is not evaluated, so it may hold more"
                              " roles")
            why.add(DEEPER)
        attrs[eid]["privileged_roles"] = sorted(held)
        attrs[eid]["roles_unread"] = sorted(why)
    # A group whose members could not be read in this snapshot, of whose members the model holds
    # none from an earlier read, and that holds a privileged role or whose own list may not be
    # whole (a mark, as slice 5c reads a service principal it cannot join): who is in it is not
    # known, so any principal may hold what it holds (slice 6l). Each user, group and service
    # principal but the group itself names UNREAD_GROUP, read before any such mark is written, and
    # each application takes it from its service principals below. The tenant names the group.
    with_member = {g for eid in attrs for g in parents.get(eid, ())}
    unread_groups = [gid for gid, _ in groups if gid in kept and gid not in with_member
                     and (attrs[gid]["privileged_roles"] or attrs[gid]["roles_unread"])]
    for gid in unread_groups:
        tenant_notes.append(f"group {names[gid]}: its members could not be read and the model holds none from an"
                            f" earlier read, so every other user, group and service principal names \"{UNREAD_GROUP}\""
                            " in roles_unread: any of them may hold its roles")
    for eid in attrs:
        if kinds[eid.split(":", 2)[2]] != "entra_application" and any(g != eid for g in unread_groups):
            attrs[eid]["roles_unread"] = sorted({*attrs[eid]["roles_unread"], UNREAD_GROUP})
    for aid, _ in apps:
        app = attrs[aid]["app_id"]
        attrs[aid]["privileged_roles"] = sorted({r for sid, _ in sps if app and attrs[sid]["app_id"] == app
                                                 for r in attrs[sid]["privileged_roles"]})
        attrs[aid]["roles_unread"] = sorted({w for sid, _ in sps
                                             if app and attrs[sid]["app_id"] == app for w in attrs[sid]["roles_unread"]})
    # An appId that could not be read joins nothing, so an application may hold the roles of a
    # service principal the collector could not join to it: one whose appId could not be read,
    # or, when its own could not be read, any that no application joins. When such a service
    # principal holds a privileged role, or its list may not be whole, an application that
    # holds none is not known to hold none (None, which ask marks). One that holds a role keeps
    # its list, read in this snapshot, and since slice 5c names UNJOINED in its roles_unread: the
    # list may be short. Since slice 6d one that holds none names UNJOINED too, so the mark says
    # why its list is not known, and a filter on roles_unread does not read it as whole. An
    # application whose own appId could not be read holds no role by a join, so it takes the
    # mark only beside None.
    app_ids = {attrs[aid]["app_id"] for aid, _ in apps} - {None}
    for aid, _ in apps:
        own = attrs[aid]["app_id"]
        loose = [sid for sid, _ in sps if attrs[sid]["app_id"] is None
                 or (own is None and attrs[sid]["app_id"] not in app_ids)]
        if any(attrs[s]["privileged_roles"] or attrs[s]["roles_unread"] for s in loose):
            attrs[aid]["roles_unread"] = sorted({*attrs[aid]["roles_unread"], UNJOINED})
            if not attrs[aid]["privileged_roles"]:
                attrs[aid]["privileged_roles"] = None
    for gid, e in groups:
        attrs[gid]["members_unread"] = gid in kept
        held = attrs[gid]["privileged_roles"]
        if held and gid in kept:
            tenant_notes.append(f"group {names[gid]}: its members could not be read, and it holds {', '.join(held)},"
                                " so who holds them through it is not known")
        elif held and data["format"] == FORMAT_V1:
            tenant_notes.append(f"group {names[gid]} holds {', '.join(held)}; Microsoft Graph v1.0 member lists may"
                                " leave out service principals, so a service principal may hold them through it unseen")

    # Write the model.
    for eid in attrs:
        attrs[eid]["not_evaluated"] = sorted(set(notes[eid] + scoped[eid]))
        tenant_notes += [f"{names[eid]}: {n}" for n in notes[eid]]
        ent(eid, kinds[eid.split(":", 2)[2]], attrs[eid])
    for (peid, rid), where in scopes.items():
        edge("assigned_role", peid, rid, {"directory_scope_ids": sorted(where)})
    for child, gs in parents.items():
        for gid in gs:
            if gid not in kept:
                edge("member_of", child, gid)
    for owner, target in owners:
        edge("owns", owner, target)
    for sid, _ in sps:
        app = attrs[sid]["app_id"]
        for aid, _ in apps:
            if app and attrs[aid]["app_id"] == app:
                edge("represents", sid, aid)
    defaults, mfa, errors = _mfa(data, tenant_notes)
    tenant = entity_id("entra_tenant", tid)
    # Not evaluated only because an answer could not be read: "not required", read or kept
    # before, stays, marked, so a 403 does not resolve POST-ENTRA-003. "Required" is not kept.
    before = store.entity(tenant)
    kept_mfa = bool(errors) and before is not None and before["attrs"].get("mfa_tenant_wide") == "not required"
    if kept_mfa:
        mfa = "not required"
        tenant_notes.append(f"multi-factor sign-in: \"not required\" is kept from an earlier read, as"
                            f" {' and '.join(errors)} could not be read")
    ent(tenant, "entra_tenant",
        {"name": _name(org), "tenant_id": tid, "security_defaults": defaults, "mfa_tenant_wide": mfa,
         "mfa_kept": kept_mfa, "not_evaluated": sorted(set(tenant_notes))})
    store.set_setting(f"unread:{SOURCE}", json.dumps(unread(data)))
    gone_e, gone_x = store.sweep(SOURCE, seen_e, seen_x, at)
    for eid, etype in gone_e:
        delta.entity(eid, etype)
    for _, etype in gone_x:
        delta.edge(etype)
    return delta


def unread(data):
    """What the export did not read, for the source line."""
    return list(NEVER_READ) + (list(NEVER_READ_V1) if data["format"] == FORMAT_V1 else []) \
        + (list(NEVER_READ_BEFORE_V3) if data["format"] != FORMAT else [])

