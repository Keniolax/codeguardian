"""A synthetic estate, and a benchmark of a year of daily snapshots of it (slice 8g).

`estate(day)` gives the files of one day's snapshot of every collector but the AI inventory:
at scale 1, 2,000 IAM roles, 500 GitHub repositories, 5,000 pods and 10,000 principals (Entra ID
users), with what joins them: buckets, namespaces, service accounts, Services, NetworkPolicies
and groups. Every ID is an example one (account 111122223333, GUIDs of zeros). The same seed,
scale and day give the same bytes.

Each day changes a little, as a real estate does: about 2% of the pods are replaced, 1% of the
roles change a policy, 2% of the repositories are pushed to, and 0.5% of the users are turned
on or off. The Kubernetes file is raw `kubectl ... -o json`, so it carries the last-applied
annotation and env values that the journal scrubs.

    python -m codeguardian.v2.synth --days 365 --scale 1 --dir DIR

ingests the days into DIR/bench.db and prints, at each checkpoint day, the time of that day's
ingest, the time of `findings`, and the file's size; then the same after `prune --before` the
last day. It also times the wildcard matcher of slice 8a (policy._scan) during each ingest.
"""

import argparse
import json
import os
import random
import sys
import time
from datetime import timedelta
from pathlib import Path

from .schema import parse_ts, ts

ACCOUNT = "111122223333"
ORG = "example-org"
ORG_ID = 9001
START = "2026-01-01T06:00:00Z"
SIZES = {"roles": 2000, "repositories": 500, "pods": 5000, "principals": 10000}
# Around them, per the sizes above: one bucket per 10 roles, one namespace per 100 pods, one
# service account per 10 pods, one Service per 20 pods, one group per 100 principals.
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"  # the built-in role's template ID, the same in every tenant


def counts(scale):
    n = {k: max(1, round(v * scale)) for k, v in SIZES.items()}
    n["buckets"] = max(1, n["roles"] // 10)
    n["namespaces"] = max(1, n["pods"] // 100)
    n["service_accounts"] = max(n["namespaces"], n["pods"] // 10)
    n["services"] = max(1, n["pods"] // 20)
    n["groups"] = max(1, n["principals"] // 100)
    return n


def day_time(day):
    return ts(parse_ts(START) + timedelta(days=day))


def _guid(kind, i):
    return f"00000000-0000-4000-{kind:04x}-{i:012x}"


def _epoch(i, day, period):
    """Which version of item i holds on a day, when each item changes once every period days,
    at a day of its own: about 1/period of the items change each day."""
    return (day + i * 7919) // period


# --- AWS --------------------------------------------------------------------------------------

def _bucket(j):
    return f"example-data-{j:04d}"


def _role(i, n, day, rng_seed):
    """Role i: an IRSA role, a GitHub OIDC role, or a service role, each with S3 policies whose
    Resources use the wildcards of slice 8a."""
    name = f"role-{i:05d}"
    kind = i % 4
    b = n["buckets"]
    version = _epoch(i, day, 100)
    if kind == 0:  # IRSA: trusts one service account, which names it
        sa = (i // 4) % n["service_accounts"]
        trust = {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                 "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/"
                                            "EXAMPLE0CLUSTER"},
                 "Condition": {"StringEquals": {
                     "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE0CLUSTER:sub":
                         f"system:serviceaccount:ns-{sa % n['namespaces']:03d}:sa-{sa:04d}",
                     "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE0CLUSTER:aud": "sts.amazonaws.com"}}}
    elif kind == 1:  # GitHub OIDC: one repository's main branch, or every repository of the owner
        r = (i // 4) % n["repositories"]
        sub = f"repo:{ORG}@{ORG_ID}/*" if i % 400 == 1 else f"repo:{ORG}@{ORG_ID}/repo-{r:04d}@{20000 + r}:ref:refs/heads/main"
        condition = {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}
        if "*" in sub:
            condition["StringLike"] = {"token.actions.githubusercontent.com:sub": sub}
        else:
            condition["StringEquals"]["token.actions.githubusercontent.com:sub"] = sub
        trust = {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                 "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"},
                 "Condition": condition}
    else:
        trust = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ecs-tasks.amazonaws.com"}}
    rng = random.Random(f"{rng_seed}:role:{i}:{version}")
    statements = [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{_bucket(i % b)}", f"arn:aws:s3:::{_bucket(i % b)}/*"]},
        {"Effect": "Allow", "Action": "s3:Get*", "Resource": f"arn:aws:s3:::example-data-{rng.randrange(10)}*/reports/*"},
        {"Effect": "Allow", "Action": ["s3:PutObject"],
         "Resource": f"arn:*:s3:::{_bucket(rng.randrange(b))[:-1]}?/incoming/*"},
    ]
    if i % 97 == 0:
        statements.append({"Effect": "Allow", "Action": "*", "Resource": "*"})
    if i % 13 == 0:
        statements.append({"Effect": "Allow", "Action": "s3:*", "Resource": "*",
                           "Condition": {"Bool": {"aws:SecureTransport": "true"}}})
    return {
        "Path": "/", "RoleName": name, "RoleId": f"EXAMPLE-ROLE-ID-{i:05d}",
        "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}", "CreateDate": "2025-12-01T12:00:00+00:00",
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [trust]},
        "InstanceProfileList": [],
        "RolePolicyList": [{"PolicyName": f"data-{version}", "PolicyDocument": {"Version": "2012-10-17",
                                                                                "Statement": statements}}],
        "AttachedManagedPolicies": [], "Tags": [{"Key": "team", "Value": f"team-{i % 40:02d}"}], "RoleLastUsed": {},
    }


def _aws(n, day, seed):
    iam = {"UserDetailList": [], "GroupDetailList": [], "Policies": [],
           "RoleDetailList": [_role(i, n, day, seed) for i in range(n["roles"])]}
    buckets = {"Buckets": [{"Name": _bucket(j), "CreationDate": "2025-12-01T12:00:00+00:00"} for j in range(n["buckets"])],
               "Owner": {"DisplayName": "example-owner", "ID": "EXAMPLE-CANONICAL-USER-ID"}}
    tags = {_bucket(j): {"TagSet": [{"Key": "data-classification", "Value": "sensitive" if j % 5 == 0 else "internal"}]}
            for j in range(n["buckets"])}
    return iam, buckets, tags


# --- Kubernetes --------------------------------------------------------------------------------

def _meta(name, namespace, uid, labels=None, annotations=None):
    md = {"name": name, "uid": uid, "creationTimestamp": "2025-12-01T12:00:00Z", "resourceVersion": "1000"}
    if namespace is not None:
        md["namespace"] = namespace
    if labels:
        md["labels"] = labels
    if annotations:
        md["annotations"] = annotations
    return md


def _applied(kind, name, namespace):
    """What kubectl apply leaves in its annotation: the object as written, env value and all."""
    return json.dumps({"apiVersion": "v1", "kind": kind, "metadata": {"name": name, "namespace": namespace},
                       "data": {"DATABASE_PASSWORD": f"example-not-a-secret-{name}"}}, sort_keys=True)


def _k8s(n, day):
    items = []
    ns = n["namespaces"]
    for k in range(ns):
        items.append({"apiVersion": "v1", "kind": "Namespace",
                      "metadata": _meta(f"ns-{k:03d}", None, _guid(1, k), {"team": f"team-{k % 40:02d}"})})
    for j in range(n["service_accounts"]):
        name, space = f"sa-{j:04d}", f"ns-{j % ns:03d}"
        ann = {"kubectl.kubernetes.io/last-applied-configuration": _applied("ServiceAccount", name, space)}
        if j % 4 == 0 and j * 4 < n["roles"]:  # the IRSA role that trusts it
            ann["eks.amazonaws.com/role-arn"] = f"arn:aws:iam::{ACCOUNT}:role/role-{j * 4:05d}"
        items.append({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": _meta(name, space, _guid(2, j), None, ann)})
    for i in range(n["pods"]):
        space, app = f"ns-{i % ns:03d}", f"app-{i // 10:04d}"
        generation = _epoch(i, day, 50)
        name = f"{app}-{i:05d}-{generation:04x}"
        container = {"name": "main", "image": f"registry.example.com/{app}:1.{generation % 9}.0",
                     "ports": [{"containerPort": 8080, "protocol": "TCP"}],
                     "env": [{"name": "LOG_LEVEL", "value": "info"},
                             {"name": "API_TOKEN", "value": f"example-not-a-secret-{i:05d}"},
                             {"name": "DB_HOST", "valueFrom": {"configMapKeyRef": {"name": "db", "key": "host"}}}]}
        if i % 100 == 0:
            container["securityContext"] = {"privileged": True}
        items.append({"apiVersion": "v1", "kind": "Pod",
                      "metadata": _meta(name, space, _guid(3, i * 4096 + generation % 4096), {"app": app}),
                      "spec": {"serviceAccountName": f"sa-{i % n['service_accounts']:04d}", "nodeName": f"node-{i % 40}",
                               "containers": [container]},
                      "status": {"phase": "Running", "podIP": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"}})
    for s in range(n["services"]):
        app = f"app-{(2 * s) % max(1, n['pods'] // 10):04d}"
        space = f"ns-{(2 * s * 10) % ns:03d}"
        exposed = s % 10 == 0
        svc = {"apiVersion": "v1", "kind": "Service",
               "metadata": _meta(f"svc-{s:04d}", space, _guid(4, s), None,
                                 {"kubectl.kubernetes.io/last-applied-configuration": _applied("Service", f"svc-{s:04d}",
                                                                                               space)}),
               "spec": {"type": "LoadBalancer" if exposed else "ClusterIP", "selector": {"app": app},
                        "ports": [{"port": 443, "targetPort": 8080, "protocol": "TCP"}]},
               "status": {"loadBalancer": {"ingress": [{"ip": f"203.0.113.{s % 250}"}]} if exposed else {}}}
        items.append(svc)
    for k in range(0, ns, 2):
        items.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                      "metadata": _meta("same-namespace", f"ns-{k:03d}", _guid(5, k)),
                      "spec": {"podSelector": {}, "policyTypes": ["Ingress"],
                               "ingress": [{"from": [{"podSelector": {}}]}]}})
    return {"apiVersion": "v1", "kind": "List", "items": items}


# --- GitHub ------------------------------------------------------------------------------------

def _repo(r, day):
    name, rid = f"repo-{r:04d}", 20000 + r
    full = f"{ORG}/{name}"
    api = f"https://api.github.com/repos/{full}"
    pushed = day_time(max(0, day - (day + r * 7919) % 50))  # the last day it was pushed to: 2% a day
    return {
        "repository": {"id": rid, "node_id": f"R_example{rid}", "name": name, "full_name": full, "private": True,
                       "owner": {"login": ORG, "id": ORG_ID, "type": "Organization"},
                       "html_url": f"https://github.com/{full}", "description": f"Service {r}", "fork": False,
                       "url": api, "archived": False, "disabled": False, "visibility": "private",
                       "default_branch": "main", "created_at": "2025-12-01T12:00:00Z",
                       "updated_at": "2025-12-01T12:00:00Z", "pushed_at": pushed},
        "rulesets": [{"id": 100000 + r, "name": "main needs ci", "target": "branch", "source_type": "Repository",
                      "source": full, "enforcement": "active"}],
        "branch_rules": [{"type": "pull_request", "ruleset_source_type": "Repository", "ruleset_source": full,
                          "ruleset_id": 100000 + r,
                          "parameters": {"required_approving_review_count": 1 if r % 3 else 0}},
                         {"type": "required_status_checks", "ruleset_source_type": "Repository",
                          "ruleset_source": full, "ruleset_id": 100000 + r,
                          "parameters": {"required_status_checks": [{"context": "ci/test"}]}}],
        "branch": {"name": "main", "protected": False,
                   "protection": {"enabled": False,
                                  "required_status_checks": {"enforcement_level": "off", "contexts": [], "checks": []}}},
        "workflow_permissions": {"default_workflow_permissions": "write" if r % 7 == 0 else "read",
                                 "can_approve_pull_request_reviews": r % 11 == 0},
        "deploy_keys": [{"id": 200000 + r, "title": "release reader", "read_only": r % 5 != 0,
                         "created_at": "2025-12-01T12:00:00Z"}],
        "secrets": {"total_count": 1, "secrets": [{"name": "DEPLOY_ROLE_ARN", "created_at": "2025-12-01T12:00:00Z",
                                                   "updated_at": "2025-12-01T12:00:00Z"}]},
        "workflows": {"total_count": 1, "workflows": [{"id": 300000 + r, "name": "deploy",
                                                       "path": ".github/workflows/deploy.yml", "state": "active"}]},
        "oidc_subject": {"use_default": False, "use_immutable_subject": True,
                         "sub_claim_prefix": f"repo:{ORG}@{ORG_ID}/{name}@{rid}"},
        "environments": {"total_count": 1, "environments": [{"name": "production", "protection_rules": [],
                                                               "deployment_branch_policy": None}]},
    }


def _github(n, day):
    return {"format": "codeguardian.github-export/v1",
            "account": {"login": ORG, "type": "Organization", "public_repos": 0}, "listing": "organization",
            "repositories": [_repo(r, day) for r in range(n["repositories"])]}


# --- Entra ID ----------------------------------------------------------------------------------

def _entra(n, day):
    users = [{"id": _guid(0xB, u), "userPrincipalName": f"user{u:05d}@example.onmicrosoft.com",
              "displayName": f"User {u:05d}", "accountEnabled": _epoch(u, day, 200) % 2 == 0, "userType": "Member"}
             for u in range(n["principals"])]
    groups = [{"group": {"id": _guid(0xC, g), "displayName": f"group-{g:03d}", "securityEnabled": True,
                         "isAssignableToRole": g == 0},
               "members": [{"@odata.type": "#microsoft.graph.user", "id": _guid(0xB, u)}
                           for u in range(g, n["principals"], n["groups"])]}
              for g in range(n["groups"])]
    return {"format": "codeguardian.entra-export/v3",
            "organization": {"id": _guid(0xA, 1), "displayName": "Example Synthetic"},
            "users": users, "groups": groups, "applications": [], "service_principals": [],
            "role_definitions": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator", "isBuiltIn": True,
                                  "templateId": GLOBAL_ADMIN}],
            "role_assignments": [{"principalId": _guid(0xB, u), "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"}
                                 for u in range(0, n["principals"], max(1, n["principals"] // 20))]
                                + [{"principalId": _guid(0xC, 0), "roleDefinitionId": GLOBAL_ADMIN,
                                    "directoryScopeId": "/"}],
            "security_defaults": {"isEnabled": False}, "conditional_access": []}


def estate(day, seed=7, scale=1.0):
    """The data of each file of one day's snapshot: iam, buckets, tags, k8s, github, entra."""
    n = counts(scale)
    iam, buckets, tags = _aws(n, day, seed)
    return {"iam": iam, "buckets": buckets, "tags": tags, "k8s": _k8s(n, day), "github": _github(n, day),
            "entra": _entra(n, day)}


def write(directory, files):
    """Write the files of one day; returns the arguments of Pipeline.snapshot."""
    paths = {}
    for key, data in files.items():
        path = Path(directory) / f"{key}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        paths[key] = path
    return {"aws": (paths["iam"], paths["buckets"], paths["tags"]), "k8s": paths["k8s"], "github": paths["github"],
            "entra": paths["entra"]}


# --- the benchmark -------------------------------------------------------------------------------

class Matcher:
    """Times policy._scan, the wildcard matcher of slice 8a, while it is installed."""

    def __init__(self):
        from . import policy

        self.policy, self.original, self.calls, self.seconds = policy, policy._scan, 0, 0.0

    def __enter__(self):
        original = self.original

        def timed(*args, **kwargs):
            t = time.perf_counter()
            try:
                return original(*args, **kwargs)
            finally:
                self.seconds += time.perf_counter() - t
                self.calls += 1

        self.policy._glob.cache_clear()
        self.policy._scan = timed
        return self

    def __exit__(self, *exc):
        self.policy._scan = self.original


def findings_seconds(db, now):
    """The time of `findings` on the file, as the command reads it: a new connection that only reads."""
    from . import render
    from .store import Store

    t = time.perf_counter()
    store = Store(db, create=False)
    try:
        text = render.findings(store, now)
    finally:
        store.close()
    return time.perf_counter() - t, text.count("\n- [")


def file_size(db):
    """The bytes of the database file, and of its write-ahead log beside it."""
    return {"file_bytes": os.path.getsize(db),
            "wal_bytes": os.path.getsize(f"{db}-wal") if os.path.exists(f"{db}-wal") else 0}


class _Untimed:
    calls, seconds = 0, 0.0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


def history_seconds(db, now):
    """The time of `findings --history`, which replays the journal's content."""
    from .history import history
    from .rules import load_rules
    from .store import Store

    t = time.perf_counter()
    store = Store(db, create=False)
    try:
        entries = history(store, load_rules(), now)
    finally:
        store.close()
    return time.perf_counter() - t, len(entries)


def bench(days, scale, seed, directory, checkpoints, out=sys.stdout, time_matcher=True, with_history=False):
    from . import prune
    from .pipeline import Pipeline
    from .rules import load_rules
    from .schema import FixedClock
    from .store import Store

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    db = str(directory / "bench.db")
    for p in (db, f"{db}-wal", f"{db}-shm"):
        if os.path.exists(p):
            os.remove(p)
    n = counts(scale)
    report = {"scale": scale, "seed": seed, "days": days, "counts": n, "checkpoints": []}
    print(json.dumps({"counts": n}), file=out, flush=True)
    store = Store(db)
    clock = FixedClock(day_time(0))
    pipe = Pipeline(store, load_rules(), clock)
    for day in range(days):
        at = day_time(day)
        clock.set(ts(parse_ts(at) + timedelta(minutes=30)))
        t = time.perf_counter()
        files = estate(day, seed, scale)
        args = write(directory, files)
        made = time.perf_counter() - t
        with Matcher() if time_matcher else _Untimed() as m:
            t = time.perf_counter()
            pipe.snapshot(at=at, identities={}, **args)
            store.commit()
            ingest = time.perf_counter() - t
        if day + 1 in checkpoints or day == days - 1:
            now = clock.now()
            f_seconds, f_count = findings_seconds(db, now)
            row = {"day": day + 1, "ingest_seconds": round(ingest, 2), "generate_seconds": round(made, 2),
                   "matcher_calls": m.calls, "matcher_seconds": round(m.seconds, 2),
                   "findings_seconds": round(f_seconds, 2), "findings": f_count, **file_size(db),
                   "journal_rows": len(store.snapshots())}
            report["checkpoints"].append(row)
            print(json.dumps(row), file=out, flush=True)
    store.close()
    now = clock.now()
    if with_history:
        h_seconds, h_count = history_seconds(db, now)
        report["history_before_prune"] = {"seconds": round(h_seconds, 2), "findings": h_count}
        print(json.dumps({"history_before_prune": report["history_before_prune"]}), file=out, flush=True)
    last = day_time(days - 1)
    store = Store(db, create=False, write=True)
    t = time.perf_counter()
    p, vacuum, _ = prune.prune(store, last)
    pruned = time.perf_counter() - t
    store.close()
    f_seconds, f_count = findings_seconds(db, now)
    report["prune"] = {"before": last, "prune_seconds": round(pruned, 2), "vacuum": vacuum,
                       "removed_rows": len(p["remove"]), "removed_bytes": sum(r["size"] for r in p["remove"]),
                       "scrubbed_rows": len(p["scrub"]), "findings_seconds": round(f_seconds, 2), "findings": f_count,
                       **file_size(db)}
    if with_history:
        h_seconds, h_count = history_seconds(db, now)
        report["prune"].update(history_seconds=round(h_seconds, 2), history_findings=h_count)
    print(json.dumps({"after_prune": report["prune"]}), file=out, flush=True)
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m codeguardian.v2.synth", description=__doc__.split("\n\n")[0])
    ap.add_argument("--days", type=int, default=365)
    ap.add_argument("--scale", type=float, default=1.0, help="1 is 2,000 roles, 500 repositories, 5,000 pods and"
                                                             " 10,000 principals")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--dir", required=True, help="a directory for the day's files and bench.db")
    ap.add_argument("--checkpoints", default="1,30,365", help="days to measure findings and the file at")
    ap.add_argument("--no-matcher-timing", action="store_true", help="do not wrap the matcher in a timer, whose"
                                                                     " own cost is in the ingest time")
    ap.add_argument("--history", action="store_true", help="also time findings --history before and after prune")
    a = ap.parse_args(argv)
    checkpoints = {int(c) for c in a.checkpoints.split(",") if c}
    report = bench(a.days, a.scale, a.seed, a.dir, checkpoints, time_matcher=not a.no_matcher_timing,
                   with_history=a.history)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
