"""The fixed data contracts: entity and edge types, sources, IDs and time.

Every ID is derived from data, never from a counter, so two collectors that see the same
thing write the same ID and a replay gives the same IDs.
"""

import hashlib
import json
from datetime import datetime, timedelta, timezone

DOMAINS = ("cloud", "kubernetes", "identity", "ai", "saas", "code")

# type -> (provider prefix of the ID, domain, typed attrs the rules may name)
ENTITY_TYPES = {
    "internet": ("net", "cloud", ()),
    "s3_bucket": ("aws", "cloud", ("name", "sensitive", "tags_error")),
    "iam_role": ("aws", "identity", ("name", "arn", "inline_policies", "attached_policies",
                                     "admin_wildcard", "unknown_policy_documents", "not_evaluated",
                                     "admin_not_evaluated",
                                     "trust_subjects", "trust_error", "permissions_boundary", "policy_changes",
                                     "change_markers", "github_trust", "github_trust_outside", "github_trust_dead")),
    "iam_policy": ("aws", "identity", ("name", "arn", "document")),
    "iam_user": ("aws", "identity", ("name", "arn", "inline_policies", "attached_policies", "groups",
                                     "admin_wildcard", "unknown_policy_documents", "not_evaluated",
                                     "admin_not_evaluated",
                                     "permissions_boundary")),
    "iam_group": ("aws", "identity", ("name", "arn", "inline_policies", "attached_policies")),
    "service": ("k8s", "kubernetes", ("name", "namespace", "service_type", "selector", "internet_facing", "ports")),
    "pod": ("k8s", "kubernetes", ("name", "namespace", "service_account", "privileged", "node", "pod_labels",
                                  "container_ports", "host_network")),
    "network_policy": ("k8s", "kubernetes", ("name", "namespace", "pod_selector", "policy_types", "ingress",
                                             "egress_rules")),
    "namespace": ("k8s", "kubernetes", ("name", "namespace_labels")),
    "service_account": ("k8s", "identity", ("name", "namespace", "irsa_role_arn", "irsa_status")),
    "agent": ("ai", "ai", ("name",)),
    "model_endpoint": ("ai", "ai", ("endpoint",)),
    "tool": ("ai", "ai", ("name", "agent")),
    # GitHub (slice 3). A repository's checks and Actions settings are None when the export
    # could not read them; not_evaluated says which parts and why. unread_parts names the
    # parts that answered an error in the last snapshot, whose values the model kept from an
    # earlier read (slice 3b).
    "github_account": ("github", "saas", ("name", "account_type", "repositories_listed")),
    "repository": ("github", "saas", ("name", "default_branch", "private", "archived", "ruleset_checks",
                                      "protection_checks", "default_branch_checks", "default_workflow_permissions",
                                      "actions_can_approve_pull_requests", "oidc_subject_prefix",
                                      "oidc_immutable_subject", "oidc_default_template", "unread_parts",
                                      "not_evaluated")),
    "ruleset": ("github", "saas", ("name", "ruleset_id", "source", "source_type", "target", "enforcement")),
    "workflow": ("github", "saas", ("name", "path", "state", "repository")),
    "deploy_key": ("github", "saas", ("name", "key_id", "read_only", "repository")),
    "actions_secret": ("github", "saas", ("name", "repository")),
    "environment": ("github", "saas", ("name", "repository", "protected_branches_only", "custom_branch_policies",
                                       "protection_rule_types", "unread_parts")),
    # Microsoft Entra ID (slice 5). privileged_roles names the roles of the privileged list
    # (collectors/entra.py) a principal holds tenant-wide, directly or through its groups; an
    # application holds those of its service principals. not_evaluated says what the
    # collector could not read about the entity; the tenant's names every such item. Since the
    # rework of 2026-12-06: roles_unread says why privileged_roles may not be whole (ROLES_ATTRS
    # below), members_unread whether a group's member list could not be read in the last
    # snapshot, and mfa_kept whether mfa_tenant_wide is kept from an earlier read. Since slice
    # 5b: secrets_unread whether the end date of one of an application's client secrets could not
    # be read, so its long_lived_secrets may be short (SHORT_ATTRS below).
    "entra_tenant": ("entra", "identity", ("name", "tenant_id", "security_defaults", "mfa_tenant_wide",
                                           "mfa_kept", "not_evaluated")),
    "entra_user": ("entra", "identity", ("name", "user_principal_name", "account_enabled", "user_type",
                                         "privileged_roles", "roles_unread", "not_evaluated")),
    "entra_group": ("entra", "identity", ("name", "security_enabled", "assignable_to_role", "privileged_roles",
                                          "roles_unread", "members_unread", "not_evaluated")),
    "entra_application": ("entra", "identity", ("name", "app_id", "long_lived_secrets", "secrets_unread",
                                                "privileged_roles", "roles_unread", "federated_credentials",
                                                "github_trust", "github_trust_outside", "github_trust_dead",
                                                "not_evaluated")),
    "service_principal": ("entra", "identity", ("name", "app_id", "service_principal_type", "account_enabled",
                                                "privileged_roles", "roles_unread", "not_evaluated")),
    "directory_role": ("entra", "identity", ("name", "template_id", "built_in", "privileged")),
}

EDGE_TYPES = ("contains", "runs_as", "assumes", "has_permission", "exposes", "reachable_from",
              "uses_model", "can_call", "holds", "reads", "deploys_to", "protects", "member_of", "assigned_role",
              "owns", "represents")

# edge type -> (what it means, the (source type, target type) pairs the collectors write
# it between, or None when no collector writes it yet). ask sends this to the model, so a
# query can name the edge that answers the question, not one whose name only sounds right.
EDGE_MEANINGS = {
    "contains": ("a pod runs an AI agent, from the AI inventory; a GitHub account owns a repository, or a"
                 " repository holds a workflow file or a deployment environment, from the GitHub export",
                 (("pod", "agent"), ("github_account", "repository"), ("repository", "workflow"),
                  ("repository", "environment"))),
    "runs_as": ("a pod runs as a Kubernetes service account", (("pod", "service_account"),)),
    "assumes": ("a service account can take an IAM role through IRSA", (("service_account", "iam_role"),)),
    "has_permission": ("the IAM policies of a role, or of a user and its groups, allow S3 actions on the"
                       " bucket, such as reading its objects; bucket policies and SCPs are not evaluated",
                       (("iam_role", "s3_bucket"), ("iam_user", "s3_bucket"))),
    "exposes": ("a Kubernetes Service sends traffic to a pod", (("service", "pod"),)),
    "reachable_from": ("a Service can be reached from the internet", (("service", "internet"),)),
    "uses_model": ("an AI agent calls a model endpoint", (("agent", "model_endpoint"),)),
    "can_call": ("an AI agent can call a tool", (("agent", "tool"),)),
    "reads": ("a bucket that an AI tool declares as its data source in the AI inventory; not an"
              " IAM permission and not a read seen in logs", (("tool", "s3_bucket"),)),
    "holds": ("a GitHub repository holds an Actions secret (its name only, never a value) or a deploy key",
              (("repository", "actions_secret"), ("repository", "deploy_key"))),
    "deploys_to": ("GitHub Actions workflows of a repository can take an IAM role through GitHub's OIDC provider,"
                   " as the role's trust policy admits them, or sign in as a Microsoft Entra ID application, as"
                   " its federated credentials admit them; the edge says which workflows (branch, tag,"
                   " environment, pull request) and whether a required status check holds them back",
                   (("repository", "iam_role"), ("repository", "entra_application"))),
    "protects": ("a GitHub ruleset is configured for a repository, at the repository or the organisation level;"
                 " whether its rules require a status check on the default branch is on the repository",
                 (("ruleset", "repository"),)),
    # Microsoft Entra ID (slice 5).
    "member_of": ("a user, group or service principal is a direct member of an Entra ID group, as the group's"
                  " member list gives it",
                  (("entra_user", "entra_group"), ("entra_group", "entra_group"), ("service_principal", "entra_group"))),
    "assigned_role": ("a user, group or service principal is assigned an Entra ID directory role;"
                      " directory_scope_ids says where (/ is the whole tenant). Members of a group hold its roles",
                      (("entra_user", "directory_role"), ("entra_group", "directory_role"),
                       ("service_principal", "directory_role"))),
    "owns": ("a user or service principal is an owner of an Entra ID application or service principal, so it can"
             " add a credential to it and sign in as it",
             (("entra_user", "entra_application"), ("entra_user", "service_principal"),
              ("service_principal", "entra_application"), ("service_principal", "service_principal"))),
    "represents": ("a service principal is the instance of an Entra ID application in this tenant (the same"
                   " appId); roles are assigned to the service principal", (("service_principal", "entra_application"),)),
}

# edge type -> typed attrs a path rule may name in edge_where. exposes carries the
# NetworkPolicy answer for a connection from outside the cluster (see netpol.py).
EDGE_ATTRS = {
    "exposes": ("ingress_from_outside",),
    # deploys_to carries the gate of a GitHub OIDC trust (see oidc.py): open, not evaluated
    # or closed.
    "deploys_to": ("gate", "wildcards"),
    # assigned_role carries the scopes of the assignments of one role to one principal.
    "assigned_role": ("directory_scope_ids",),
}

# edge type -> the collectors whose snapshots write it. A detection that walks an edge
# whose collector has never run cannot tell "no such edge" from "not looked at yet".
EDGE_SOURCES = {
    "contains": ("ai.inventory", "github.state"),
    "uses_model": ("ai.inventory",),
    "can_call": ("ai.inventory",),
    "reads": ("ai.inventory",),
    "runs_as": ("k8s.state",),
    "exposes": ("k8s.state",),
    "reachable_from": ("k8s.state",),
    "assumes": ("aws.state", "k8s.state"),
    "deploys_to": ("aws.state", "github.state"),
    "has_permission": ("aws.state",),
    "holds": ("github.state",),
    "protects": ("github.state",),
    "member_of": ("entra.state",),
    "assigned_role": ("entra.state",),
    "owns": ("entra.state",),
    "represents": ("entra.state",),
}

# (edge type, source type, target type) -> the collectors that write the edge between those
# types, for an edge that more than one collector writes. A walk from a pod to its agent
# rests on the AI inventory, not on the GitHub export, though both write contains edges.
PAIR_SOURCES = {
    ("contains", "pod", "agent"): ("ai.inventory",),
    ("contains", "github_account", "repository"): ("github.state",),
    ("contains", "repository", "workflow"): ("github.state",),
    ("contains", "repository", "environment"): ("github.state",),
    # An edge to an application comes from its federated credentials, not from a role's trust.
    ("deploys_to", "repository", "entra_application"): ("entra.state", "github.state"),
}


def edge_sources(etype, pairs=None):
    """The collectors that write an edge type. Given the (source type, target type) pairs a
    walk can take, only those that write it between such types; no pair, no collector."""
    if pairs is None:
        return tuple(EDGE_SOURCES.get(etype, ()))
    names = []
    for src, dst in pairs:
        for name in PAIR_SOURCES.get((etype, src, dst), EDGE_SOURCES.get(etype, ())):
            if name not in names:
                names.append(name)
    return tuple(names)

# entity type -> the collectors whose snapshots write it. The internet node is built in, so
# it rests on none. ask names a source its answer rests on that is not current.
TYPE_SOURCES = {
    "internet": (),
    "s3_bucket": ("aws.state",),
    "iam_role": ("aws.state",),
    "iam_policy": ("aws.state",),
    "iam_user": ("aws.state",),
    "iam_group": ("aws.state",),
    "service": ("k8s.state",),
    "pod": ("k8s.state",),
    "network_policy": ("k8s.state",),
    "namespace": ("k8s.state",),
    "service_account": ("k8s.state",),
    "agent": ("ai.inventory",),
    "model_endpoint": ("ai.inventory",),
    "tool": ("ai.inventory",),
    "github_account": ("github.state",),
    "repository": ("github.state",),
    "ruleset": ("github.state",),
    "workflow": ("github.state",),
    "deploy_key": ("github.state",),
    "actions_secret": ("github.state",),
    "environment": ("github.state",),
    "entra_tenant": ("entra.state",),
    "entra_user": ("entra.state",),
    "entra_group": ("entra.state",),
    "entra_application": ("entra.state",),
    "service_principal": ("entra.state",),
    "directory_role": ("entra.state",),
}

# (entity type, attr) -> the other collectors whose facts the pipeline computes the attr
# from. irsa_status says whether the IAM role a service account names exists and trusts
# it, so a filter on it rests on the AWS collector as well as on the k8s one. A role's
# github_trust_outside lists what its GitHub trust admits that the GitHub model does not
# hold, so a filter on it rests on the GitHub collector as well as on the AWS one, and so
# does its github_trust_dead (slice 6k).
ATTR_SOURCES = {
    ("service_account", "irsa_status"): ("aws.state",),
    ("entra_application", "github_trust_dead"): ("github.state",),
    ("entra_application", "github_trust_outside"): ("github.state",),
    ("iam_role", "github_trust_outside"): ("github.state",),
    ("iam_role", "github_trust_dead"): ("github.state",),
}

# (entity type, attr) -> when the value its collector wrote means "not read", so a filter
# on it can neither match nor drop the entity. Most are None: the tags of a bucket, a
# policy document, a NetworkPolicy's egress rules or a GitHub answer could not be read. A
# repository's default_branch_checks is the text "not evaluated". admin_wildcard is True
# only when a policy the collector read grants every action on every resource, so any other
# value is not known while the entity has a policy document it could not read or a part
# it did not evaluate that may hide such a grant (UNREAD_POLICIES). A Deny statement, a
# permissions boundary and an S3 Resource whose "*" may expand past the colon cannot add an
# action, so their lines are in not_evaluated and not in admin_not_evaluated, and False is known
# beside them (slice 6o). An entity written before slice 6o has no admin_not_evaluated: every
# line of its not_evaluated counts, as before. A role's trust_subjects is None when its trust policy
# could not be read (trust_error says why), and so is its github_trust, the GitHub part of
# that policy. Then a service account whose IRSA annotation names that role has irsa_status
# "not evaluated". A role's github_trust_outside
# is None while its trust admits GitHub Actions and the model holds no GitHub account, or
# while its trust policy could not be read. An attr whose None has a
# meaning of its own, such as irsa_status None (no IRSA annotation), is not known only for
# the value listed here. A repository attr that the GitHub collector keeps from an earlier
# read, when the part it comes from could not be read again, is not known whatever its value
# (PART_ATTRS).
NOT_EVALUATED = "not evaluated"
UNREAD_POLICIES = ("unknown_policy_documents", "not_evaluated")
ADMIN_LINES = "admin_not_evaluated"
UNKNOWN_ATTRS = {
    ("s3_bucket", "sensitive"): None,
    ("iam_policy", "document"): None,
    ("iam_role", "admin_wildcard"): UNREAD_POLICIES,
    ("iam_user", "admin_wildcard"): UNREAD_POLICIES,
    ("iam_role", "trust_subjects"): None,
    ("iam_role", "github_trust"): None,
    ("iam_role", "github_trust_outside"): None,
    # Slice 6k. Which subject values of a role's GitHub trust no token of the repository they
    # name can match is None while the trust policy could not be read, while the model holds no
    # GitHub account and a value could be dead, and while a repository a value names has a
    # subject form the last snapshot did not read. A role written before the slice has no such
    # attr, which reads as None too.
    ("iam_role", "github_trust_dead"): None,
    # Slice 6o. Which lines of a role's or user's not_evaluated may hide a grant of every action
    # is a list the AWS collector writes on every role and user. One written before the slice has
    # no such attr, which reads as None: a filter on it neither matches nor drops the entity.
    ("iam_role", "admin_not_evaluated"): None,
    ("iam_user", "admin_not_evaluated"): None,
    ("service_account", "irsa_status"): NOT_EVALUATED,
    ("network_policy", "egress_rules"): None,
    ("repository", "private"): None,
    ("repository", "archived"): None,
    ("repository", "default_branch"): None,
    ("repository", "ruleset_checks"): None,
    ("repository", "protection_checks"): None,
    ("repository", "default_branch_checks"): NOT_EVALUATED,
    ("repository", "default_workflow_permissions"): None,
    ("repository", "actions_can_approve_pull_requests"): None,
    ("repository", "oidc_subject_prefix"): None,
    ("repository", "oidc_immutable_subject"): None,
    ("repository", "oidc_default_template"): None,
    ("environment", "protected_branches_only"): None,
    ("environment", "custom_branch_policies"): None,
    ("environment", "protection_rule_types"): None,
    ("workflow", "state"): None,
    ("ruleset", "source_type"): None,
    ("ruleset", "target"): None,
    ("ruleset", "enforcement"): None,
    # Entra ID (slice 5): a value the export could not read, or one of a form the collector
    # does not read. mfa_tenant_wide is "not evaluated" when an answer it needs could not be read.
    ("entra_tenant", "security_defaults"): None,
    ("entra_tenant", "mfa_tenant_wide"): NOT_EVALUATED,
    ("entra_user", "account_enabled"): None,
    ("entra_user", "user_type"): None,
    ("entra_group", "security_enabled"): None,
    ("entra_group", "assignable_to_role"): None,
    ("entra_application", "app_id"): None,
    # None when a client secret could not be read and none read ends past a year.
    ("entra_application", "long_lived_secrets"): None,
    ("service_principal", "app_id"): None,
    ("service_principal", "service_principal_type"): None,
    ("service_principal", "account_enabled"): None,
    # Not known when its roles_unread says the list may not be whole (ROLES_ATTRS). An
    # application's is also None when it holds none and may be the application of a service
    # principal whose appId could not be read (collectors/entra.py).
    ("entra_user", "privileged_roles"): None,
    ("entra_group", "privileged_roles"): None,
    ("entra_application", "privileged_roles"): None,
    ("service_principal", "privileged_roles"): None,
    # Marks that say what another attr rests on (slice 6b). The collector writes each on every
    # entity of its type, so an entity without one was written before the mark's slice, and
    # what the mark would say is not known. A mark that was written is known, whatever it holds.
    # mfa_kept is not here: a tenant without it was read (KEPT_ATTRS, below).
    ("entra_application", "secrets_unread"): None,
    ("entra_user", "roles_unread"): None,
    ("entra_group", "roles_unread"): None,
    ("entra_application", "roles_unread"): None,
    ("service_principal", "roles_unread"): None,
    ("entra_group", "members_unread"): None,
    ("repository", "unread_parts"): None,
    # Slice 6. An application's federated credentials are None when the list could not be
    # read, or the file was written before the export read them, and so is its github_trust,
    # which is read from them. What its GitHub trust admits outside the model is None then
    # too, and while the model holds no GitHub account.
    ("entra_application", "federated_credentials"): None,
    ("entra_application", "github_trust"): None,
    # Slice 6e. Which of its credentials no token of the repository they name can match is None
    # while the credentials are not read, while the model holds no GitHub account, and while a
    # repository one of them names has a subject form the last snapshot did not read. An
    # application written before the slice has no such attr, which reads as None too.
    ("entra_application", "github_trust_dead"): None,
    ("entra_application", "github_trust_outside"): None,
}

# (entity type, attr) -> the attr that is True while the value is kept from an earlier read
# (slice 5's rework). Such a value is not current, so it is not known. A tenant written before
# the rework has no mark: that code never kept the answer, so its value was read.
KEPT_ATTRS = {("entra_tenant", "mfa_tenant_wide"): "mfa_kept"}

# Why a principal's privileged_roles may not be whole, as its roles_unread names it (slice 5's
# rework). KEPT_MEMBERSHIP: a group membership the walk passed is kept from an earlier read, so
# the list is not current, whatever it holds. DEEPER: the walk stopped at five levels with groups
# left (MAX_DEPTH in collectors/entra.py); what it found was read in this snapshot, so a list that
# names a role is known and an empty one is not. UNJOINED (slice 5c), on an application only: its
# list names a role, and a service principal it cannot be joined to (an appId that could not be
# read) holds a privileged role or has a mark of its own, so the application may hold more; what
# the list names was read through its own service principals in this snapshot. Since slice 6d
# an application that holds none in that case names it too, beside privileged_roles None, so the
# mark says why the list is not known. NOT_LISTED
# (slice 6c): a role assignment at the tenant scope, to the principal or to a group the walk
# passed, names a role definition the snapshot does not list, so the principal holds a role the
# list cannot name; the roles it does name were read in this snapshot. Since slice 6f such a
# principal also says why in its not_evaluated, as for a kept membership; an application, which
# takes the mark from its service principals, does not. UNREAD_GROUP (slice 6l): a group that
# holds a privileged role, or whose own list may not be whole, could not have its members read in
# this snapshot, and the model holds none of them from an earlier read, so any principal may be
# one; every user, group and service principal but that group names it, and each application
# takes it from its service principals; the roles the list names were read in this snapshot, and
# no principal gets a not_evaluated line for it (the tenant's names the group). SHORT_MARKS are
# read alike. An entity with no roles_unread list (written before the rework) may hold kept
# memberships, so its list is not known.
KEPT_MEMBERSHIP = "kept membership"
DEEPER = "deeper than 5 levels"
UNJOINED = "unjoined service principal"
NOT_LISTED = "role definition not listed"
UNREAD_GROUP = "unread role-holding group"
SHORT_MARKS = (DEEPER, UNJOINED, NOT_LISTED, UNREAD_GROUP)
ROLES_ATTRS = {(t, "privileged_roles") for t in ("entra_user", "entra_group", "entra_application", "service_principal")}

# A list read in this snapshot that may be short (slice 5b): it holds at least what it names,
# and maybe more that was not read. A principal's privileged_roles that names a role and has a
# mark of SHORT_MARKS (past five levels, since slice 5c an unjoined service principal, since
# slice 6c a role definition not listed, or since slice 6l a role-holding group whose members
# are not known) and no
# KEPT_MEMBERSHIP, and an application's long_lived_secrets that names a secret while the end date
# of another could not be read (secrets_unread; an application with no secrets_unread, written
# before slice 5b, counts as True). An empty one is not known whatever the filter (not_known).
# Such a list is known only to a filter that what was read decides (decides_short).
SHORT_ATTRS = ROLES_ATTRS | {("entra_application", "long_lived_secrets")}


def may_be_short(etype, attr, attrs):
    """Whether the value of attr on this entity is a list read in this snapshot that names
    something but may leave out more. Read with not_known: a value not known is not short."""
    if (etype, attr) not in SHORT_ATTRS or not attrs.get(attr):
        return False
    if (etype, attr) in ROLES_ATTRS:
        marks = attrs.get("roles_unread")
        return isinstance(marks, list) and any(mark in marks for mark in SHORT_MARKS)
    return attrs.get("secrets_unread") is not False


def decides_short(cond):
    """Whether a filter's answer on a list that may be short is decided by what was read:
    empty and nonempty, and eq or ne against [], ask only whether the list names something,
    and it does. eq or ne against any other value, in and prefix may turn on what was not read."""
    if cond["op"] in ("empty", "nonempty"):
        return True
    value = cond.get("value")
    return cond["op"] in ("eq", "ne") and isinstance(value, list) and not value


def undecided(etype, cond, attrs):
    """Whether a filter can neither match nor drop this entity: its attr is not known, or the
    attr is a list that may be short and the filter is not one that what was read decides."""
    attr = cond["attr"]
    return not_known(etype, attr, attrs) or (may_be_short(etype, attr, attrs) and not decides_short(cond))


# (entity type, attr) -> the parts of a GitHub export the attr comes from. When the last
# snapshot could not read one of them, the collector keeps the value it read before, and the
# entity's unread_parts names the part: the repository's own, and each environment the model
# kept when the repository's environments could not be read. A repository the last listing
# left out names every part, and its environments name theirs (slice 3d). Such a value is not
# current, so it is not known.
PART_ATTRS = {
    ("repository", "ruleset_checks"): ("branch_rules",),
    ("repository", "protection_checks"): ("branch",),
    ("repository", "default_branch_checks"): ("branch_rules", "branch"),
    ("repository", "default_workflow_permissions"): ("workflow_permissions",),
    ("repository", "actions_can_approve_pull_requests"): ("workflow_permissions",),
    ("repository", "oidc_subject_prefix"): ("oidc_subject",),
    ("repository", "oidc_immutable_subject"): ("oidc_subject",),
    ("repository", "oidc_default_template"): ("oidc_subject",),
    ("environment", "protected_branches_only"): ("environments",),
    ("environment", "custom_branch_policies"): ("environments",),
    ("environment", "protection_rule_types"): ("environments",),
}

# GitHub child type -> the part of a repository's export that lists it (slice 3c). When that
# part could not be read on a first read, the model holds none of the repository's children of
# the type, and only the repository says so in its unread_parts. So ask, for a query that can
# reach the type, names each such repository: its answer may leave some out. It must match
# CHILDREN in collectors/github.py; a test checks that.
CHILD_PARTS = {
    "ruleset": "rulesets",
    "deploy_key": "deploy_keys",
    "actions_secret": "secrets",
    "workflow": "workflows",
    "environment": "environments",
}


# (entity type, attr) -> the words before each item of a list attr that a posture finding
# names when its rule tests that attr.
NOTE_ATTRS = {
    ("iam_role", "github_trust_outside"): "its trust admits GitHub Actions of ",
    ("iam_role", "github_trust_dead"): "its ",
    ("entra_application", "github_trust_outside"): "its federated credentials admit GitHub Actions of ",
    ("entra_application", "github_trust_dead"): "its ",
    ("service_principal", "privileged_roles"): "holds the privileged role ",
    ("entra_user", "privileged_roles"): "holds the privileged role ",
    ("entra_application", "long_lived_secrets"): "it has a ",
}

# (entity type, attr) -> the words before each item of a list attr that a path finding names
# when a hop of its rule tests that attr on the entity the hop enters (slice 6g: the marks that
# say why an application's privileged roles are not known; slice 6i: a service principal's,
# which PATH-ENTRA-004's hop can enter too). Kept apart from NOTE_ATTRS, whose
# privileged_roles entries PATH-ENTRA-001's hop tests too, so no older path finding changes.
PATH_NOTE_ATTRS = {
    ("entra_application", "roles_unread"): "the application's privileged roles are not known; roles_unread names ",
    ("service_principal", "roles_unread"): "the service principal's privileged roles are not known; roles_unread names ",
}

# (entity type, attr) -> the list attr whose items say why the attr is not known, and the words
# after the entity's name, for a path rule's start_where test on the path's first entity (slice
# 6p). PATH-ENTRA-001 and PATH-ENTRA-004 take an owner whose list is empty and may be short (or is
# kept) as one that holds no role, as the user chose on 2026-12-14; the finding names the owner and
# each of its marks. A mark of UNREAD_GROUP gives the principal no not_evaluated line of its own,
# so without this nothing on the finding said why the owner's roles were not known.
START_NOTE_ATTRS = {
    ("entra_user", "privileged_roles"): ("roles_unread", "its privileged roles are not known"),
    ("service_principal", "privileged_roles"): ("roles_unread", "its privileged roles are not known"),
}


def not_known(etype, attr, attrs):
    """Whether an entity of etype, with these attrs, holds no known value of attr."""
    if (etype, attr) not in UNKNOWN_ATTRS:
        return False
    if (etype, attr) in KEPT_ATTRS and attrs.get(KEPT_ATTRS[(etype, attr)]) is True:
        return True
    if (etype, attr) in ROLES_ATTRS:
        why = attrs.get("roles_unread")
        short = isinstance(why, list) and any(mark in why for mark in SHORT_MARKS)
        if not isinstance(why, list) or KEPT_MEMBERSHIP in why or (short and not attrs.get(attr)):
            return True
    if (etype, attr) in PART_ATTRS:
        # An entity with no list of unread parts (written before slice 3b) may hold kept values.
        unread = attrs.get("unread_parts")
        if not isinstance(unread, list) or any(part in unread for part in PART_ATTRS[(etype, attr)]):
            return True
    when, value = UNKNOWN_ATTRS[(etype, attr)], attrs.get(attr)
    if when == UNREAD_POLICIES:
        if isinstance(attrs.get(ADMIN_LINES), list):
            # Slice 6o: only the part of not_evaluated that may hide a grant of every action counts.
            attrs = {**attrs, "not_evaluated": attrs[ADMIN_LINES]}
        return value is not True and any(attrs.get(k) for k in UNREAD_POLICIES)
    return value is None if when is None else value == when

EVENT_SOURCES = {
    "aws.cloudtrail": "cloud",
    "k8s.audit": "kubernetes",
    "k8s.runtime": "kubernetes",
    "github.audit": "saas",
    "ai.agent_trace": "ai",
    "code.gate": "code",
}

# How long a fact stays fresh without its collector confirming it again. A fact written
# by an event is confirmed by the next AWS snapshot, so it shares the snapshot's period.
# "builtin" (the internet node) and "link" (edges recomputed from other facts whenever
# those change) do not expire on their own.
REFRESH_SECONDS = {
    "aws.state": 24 * 3600,
    "aws.cloudtrail": 24 * 3600,
    "k8s.state": 3600,
    "ai.inventory": 24 * 3600,
    "github.state": 24 * 3600,
    "entra.state": 24 * 3600,
    "builtin": None,
    "link": None,
}

# What pins a collector's part of the model to one estate, in words: a snapshot of another one
# would sweep everything the first one brought. An export's manifest names it, and since slice
# 10c the file of every source but Kubernetes and the AI inventory does too (estate_of_file in
# pipeline.py).
ESTATE = {
    "aws.state": "AWS account",
    "k8s.state": "Kubernetes cluster",
    "github.state": "GitHub owner",
    "entra.state": "Entra ID tenant",
}
# GitHub compares logins without regard to letter case, and a GUID reads the same in either.
ESTATE_ANY_CASE = ("github.state", "entra.state")
# How much of an estate's name a line shows, so that the words after it are never cut off.
ESTATE_LIMIT = 100

# Google Cloud (slice 10a): one project, its service accounts and its Cloud Storage buckets, from
# the gcloud export. A member of a role binding that is not a service account of the project is
# a gcp_principal; kind is the form of the member (user, group, domain, serviceAccount for
# another project's, allUsers, allAuthenticatedUsers, or Cloud Storage's projectOwner,
# projectEditor and projectViewer). privileged_project_roles names the roles of the privileged list
# (collectors/gcp.py) that the project's own policy binds to the principal. public_roles names
# each role a policy binds to allUsers or allAuthenticatedUsers; a bucket's is None when its
# policy could not be read. user_managed_keys names each user-managed key of a service account,
# None when its keys could not be read. conditions names each binding with a condition that the
# entity is the resource or the member of: the condition is not evaluated and the grant is kept.
# not_evaluated says what the collector could not read about the entity; the project's names
# every such item. policy_unread (slice 10b) is True on a bucket or a service account whose own
# allow policy the last snapshot could not read, and False when it was read: the has_role edges
# into it are then missing, or kept from an earlier read, and nothing on an edge says so.
# Slice 10d: a principal may also be of the kind principal or principalSet (a member of a
# workload identity pool) or deleted, and its not_evaluated says what is not known about who
# stands behind it (empty for every other kind). forms_unread is True on a project, a bucket or a
# service account whose own allow policy, as last read, binds a member of a form the collector
# does not read, False when it binds none, and None when the policy could not be read.
ENTITY_TYPES.update({
    "gcp_project": ("gcp", "cloud", ("name", "project_id", "project_number", "public_roles", "forms_unread",
                                     "conditions", "not_evaluated")),
    "gcp_service_account": ("gcp", "identity", ("name", "email", "unique_id", "disabled", "privileged_project_roles",
                                                "forms_unread",
                                                "user_managed_keys", "policy_unread", "conditions", "not_evaluated")),
    "gcp_bucket": ("gcp", "cloud", ("name", "sensitive", "public_roles", "policy_unread", "conditions",
                                    "forms_unread", "not_evaluated")),
    "gcp_principal": ("gcp", "identity", ("name", "kind", "privileged_project_roles", "conditions", "not_evaluated")),
})
GCP_HOLDERS, GCP_RESOURCES = ("gcp_service_account", "gcp_principal"), ("gcp_project", "gcp_bucket", "gcp_service_account")
EDGE_TYPES += ("has_role",)
EDGE_MEANINGS["has_role"] = (
    "a service account of the project, or another principal, holds one or more roles on a Google Cloud project,"
    " on a Cloud Storage bucket or on a service account, as that resource's own allow policy binds them; roles"
    " lists them. A binding's condition is not evaluated: the grant is kept, and not_evaluated names the"
    " condition. Roles granted on a folder or the organisation, or held through a group, are not read",
    tuple((holder, resource) for holder in GCP_HOLDERS for resource in GCP_RESOURCES))
EDGE_SOURCES["has_role"] = ("gcp.state",)
TYPE_SOURCES.update({t: ("gcp.state",) for t in ("gcp_project", "gcp_service_account", "gcp_bucket", "gcp_principal")})
# A value the export could not read, or one of a form the collector does not read.
UNKNOWN_ATTRS.update({
    ("gcp_service_account", "disabled"): None,
    ("gcp_service_account", "user_managed_keys"): None,
    ("gcp_bucket", "sensitive"): None,
    ("gcp_bucket", "public_roles"): None,
    # Slice 10b. A mark the collector writes on every bucket and service account. One written
    # before the slice has none, and what the mark would say is not known (as for slice 6b's marks).
    ("gcp_service_account", "policy_unread"): None,
    ("gcp_bucket", "policy_unread"): None,
    # Slice 10d: the same for the mark of a member of a form not read, which a resource whose
    # policy could not be read holds as None.
    ("gcp_project", "forms_unread"): None,
    ("gcp_service_account", "forms_unread"): None,
    ("gcp_bucket", "forms_unread"): None,
})
NOTE_ATTRS.update({
    ("gcp_service_account", "privileged_project_roles"): "holds on the project the privileged role ",
    ("gcp_principal", "privileged_project_roles"): "holds on the project the privileged role ",
    ("gcp_service_account", "user_managed_keys"): "it has a ",
    ("gcp_project", "public_roles"): "its policy grants ",
    ("gcp_bucket", "public_roles"): "its policy grants ",
})
REFRESH_SECONDS["gcp.state"] = 24 * 3600
ESTATE["gcp.state"] = "Google Cloud project"


def estate_name(value):
    """Whether a value may be kept or shown as the name of an estate (slice 10c): text that is not
    empty and is well formed, so that it can be written to the database and printed. Half of a
    surrogate pair, which JSON can spell as an escape, is not; the rest of what is not printable
    (a newline, an escape) is shown as an escape wherever the name is printed."""
    if not isinstance(value, str) or value == "":
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True

SEVERITIES = ("critical", "high", "medium", "low", "info")
OUTCOMES = ("success", "failure", "unknown")

INTERNET = "net:internet:any"


def entity_id(etype, native):
    provider = ENTITY_TYPES[etype][0]
    return f"{provider}:{etype}:{native}"


def _hash(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def edge_id(etype, src, dst):
    return _hash("edge", etype, src, dst)


def event_id(source, native):
    return _hash("event", source, native)


def raw_ref(raw):
    return _hash("raw", raw)


def finding_id(rule_id, primary, path):
    return _hash("finding", rule_id, primary, list(path))


def incident_id(first_finding, first_seen):
    return _hash("incident", first_finding, first_seen)


# --- time --------------------------------------------------------------------------------
# All times are stored as fixed-width UTC strings, so string order is time order.

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def parse_ts(value):
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        # Falco writes nanoseconds; datetime holds microseconds.
        if "." in text:
            head, rest = text.split(".", 1)
            n = 0
            while n < len(rest) and rest[n].isdigit():
                n += 1
            frac, tz = rest[:n], rest[n:]
            text = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp without a time zone: {value!r}")
    try:
        return dt.astimezone(timezone.utc)
    except OverflowError as exc:  # such as year 1 at +01:00: a time with no UTC time is not a time
        raise ValueError("timestamp out of range in UTC") from exc


def ts(value):
    dt = parse_ts(value)
    # %Y writes a year before 1000 with fewer than four digits, and then string order is not
    # time order.
    return f"{dt.year:04d}{dt.strftime(TS_FORMAT[2:])}"


def shift(value, seconds):
    return ts(parse_ts(value) + timedelta(seconds=seconds))


def seconds_between(a, b):
    return (parse_ts(b) - parse_ts(a)).total_seconds()


# How far past the clock a time in the data may be and still be taken. A snapshot, or a record
# that carries a model change, dated later than now by more than this is refused: once applied
# it would stay newer than every honest input after it. Ten minutes covers a host whose clock is a little off (an
# export is stamped on one machine and ingested on another), and is well under the shortest
# refresh period (one hour), so a time taken inside the margin cannot hide a stale source.
FUTURE_MARGIN_SECONDS = 600
FUTURE_MARGIN_TEXT = f"more than {FUTURE_MARGIN_SECONDS // 60} minutes later than now"


def later_than_now(value, now):
    """Whether a normalised time (ts) is later than now by more than the margin. The two are
    subtracted, not now shifted, so that a now near the end of the time range is no error."""
    return seconds_between(now, value) > FUTURE_MARGIN_SECONDS


# The version of the tool, which the store writes on each journal row. It is the one source of the
# version: pyproject.toml reads it for the package, and codeguardian.__version__ and --version are it.
TOOL_VERSION = "0.1.0"
# What a journal row written before the store recorded versions holds instead: which version
# wrote it is not known, and none is made up for it.
TOOL_VERSION_NOT_KNOWN = "not known"

# The documents `findings --format json` and `ingest --format json` print (slice 8h). The number
# after the "/" changes when a field is removed or changes its meaning; a field added keeps it.
FINDINGS_SCHEMA = "codeguardian.findings/1"
INGEST_SCHEMA = "codeguardian.ingest/1"
# The lines `forward` writes (slice 9c), one finding or source to a line.
FORWARD_SCHEMA = "codeguardian.forward/1"
# The documents of the HTTP API (slice 9b) that are not a findings document: the sources, and an
# error.
API_SCHEMA = "codeguardian.api/1"

# The refresh period `ingest --stale-after` may set for a collector. The shortest is the shortest
# default (k8s.state's hour): FUTURE_MARGIN_SECONDS must stay well under every period, or a
# snapshot dated a little later than now could hide a stale source. The longest keeps a typo
# such as 3650d from turning staleness off without anyone seeing it.
STALE_AFTER_MIN_SECONDS = 3600
STALE_AFTER_MAX_SECONDS = 30 * 24 * 3600


class FixedClock:
    """The only clock the logic sees. Tests and replays set it; the CLI may pass --now."""

    def __init__(self, now):
        self.value = ts(now)

    def now(self):
        return self.value

    def set(self, now):
        self.value = ts(now)


class SystemClock:
    def now(self):
        return datetime.now(timezone.utc).strftime(TS_FORMAT)
