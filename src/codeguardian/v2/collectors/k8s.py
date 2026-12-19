"""Kubernetes state from
`kubectl get pods,services,serviceaccounts,networkpolicies,namespaces -A -o json`.

That output does not name the cluster, so the caller passes it. Entity IDs are
`k8s:<type>:<cluster>/<namespace>/<name>`, and `k8s:namespace:<cluster>/<name>`.

Reachability is deliberately narrow: a Service of type LoadBalancer with an assigned
address, no internal-scheme annotation and no source-range limit is internet-facing.
NodePort Services, Ingress objects and cloud security groups are not modelled.

Each exposes edge (Service to pod) records whether NetworkPolicy lets a connection from
outside the cluster reach the pod on one of the Service's target ports: allowed, denied,
or not evaluated, with notes. netpol.py says what "from outside" means and what it cannot
know. A path rule passes the edge unless the answer is denied.

The name and namespace of each object the collector reads, and the service account a pod names,
go into IDs. A file in which one is not text that UTF-8 can write (half a character, which a
JSON escape can give) is refused (slice 8o). Its error line quotes and cuts the value, and the
name of the object it belongs to, so that a long name cannot push the value and the reason off
the line.
"""

from .. import netpol
from ..schema import INTERNET, entity_id
from . import Delta, need, read_json, written
from .github import _shown

SOURCE = "k8s.state"
IRSA_ANNOTATION = "eks.amazonaws.com/role-arn"
INTERNAL_ANNOTATIONS = {
    "service.beta.kubernetes.io/aws-load-balancer-scheme": {"internal"},
    "service.beta.kubernetes.io/aws-load-balancer-internal": {"true", "0.0.0.0/0"},
}
KINDS = ("Pod", "Service", "ServiceAccount", "NetworkPolicy")
NAMESPACE = "Namespace"


def load(path):
    data = read_json(path, "k8s")
    need(isinstance(data, dict) and isinstance(data.get("items"), list), "k8s",
         "expected `kubectl get ... -o json` output with items")
    for item in data["items"]:
        md = item.get("metadata") if isinstance(item, dict) else None
        need(isinstance(md, dict) and isinstance(item.get("kind"), str) and isinstance(md.get("name"), str),
             "k8s", "an item lacks kind or metadata.name")
        if item["kind"] in KINDS or item["kind"] == NAMESPACE:
            # Slice 8o: the name and the namespace are part of the object's ID.
            need(written(md["name"]), "k8s", f"{item['kind']}: the name {_shown(md['name'])} is not text that can be"
                                             " written")
            for key in ("labels", "annotations"):
                need(isinstance(md.get(key) or {}, dict), "k8s", f"{item['kind']} {md['name']!r} has bad {key}")
        if item["kind"] in KINDS:
            need(isinstance(md.get("namespace"), str), "k8s", f"{item['kind']} {md['name']!r} lacks a namespace")
            need(written(md["namespace"]), "k8s", f"{item['kind']} {_shown(md['name'])}: the namespace"
                                                  f" {_shown(md['namespace'])} is not text that can be written")
            need(isinstance(item.get("spec", {}), dict), "k8s", f"{item['kind']} {md['name']!r} has a bad spec")
            _check_shape(item, f"{item['kind']} {md['name']!r}")
    return data


def _check_shape(item, what):
    """The parts of a pod or a Service that apply reads beyond its metadata. A value of the
    wrong type there would stop the collector half-way, with no source marked failed, so
    each refuses the snapshot instead."""
    spec = item.get("spec") or {}
    if item["kind"] == "Pod":
        containers = spec.get("containers") or []
        need(isinstance(containers, list), "k8s", f"{what} has containers that are not a list")
        need(all(isinstance(c, dict) for c in containers), "k8s", f"{what} has a container that is not an object")
        for c in containers:
            need(isinstance(c.get("securityContext") or {}, dict), "k8s", f"{what} has a bad securityContext")
            need(isinstance(c.get("ports") or [], list), "k8s", f"{what} has container ports that are not a list")
        # The pod's service account is part of the ID its runs_as edge ends at.
        account = spec.get("serviceAccountName")
        need(not isinstance(account, str) or written(account), "k8s",
             f"Pod {_shown(item['metadata']['name'])}: the serviceAccountName {_shown(account)} is not text that can"
             " be written")
    elif item["kind"] == "Service":
        status = item.get("status") or {}
        need(isinstance(status, dict), "k8s", f"{what} has a bad status")
        need(isinstance(status.get("loadBalancer") or {}, dict), "k8s", f"{what} has a bad status.loadBalancer")
        need(isinstance(spec.get("selector") or {}, dict), "k8s", f"{what} has a bad selector")
        need(isinstance(spec.get("loadBalancerSourceRanges") or [], list), "k8s",
             f"{what} has loadBalancerSourceRanges that are not a list")


def _native(cluster, md):
    return f"{cluster}/{md['namespace']}/{md['name']}"


def _container_ports(spec):
    out = []
    for c in spec.get("containers") or []:
        for port in (c.get("ports") or []) if isinstance(c, dict) else []:
            if isinstance(port, dict):
                out.append({"name": port.get("name"), "port": port.get("containerPort"),
                            "protocol": port.get("protocol") or "TCP"})
    return out


# kubectl apply keeps a copy of the whole object in this annotation, env values and all. The
# export removes it; raw kubectl output still carries it, so it is dropped here as well.
LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"


def _labels(md):
    return {"labels": dict(md.get("labels") or {}),
            "annotations": {k: v for k, v in (md.get("annotations") or {}).items() if k != LAST_APPLIED}}


# What the export writes in place of a container's env value, which this collector never reads.
REMOVED = "<removed by export>"
CONTAINER_GROUPS = ("containers", "initContainers", "ephemeralContainers")
# The kinds the collector reads, which are the kinds the export asks kubectl for. An object of
# another kind (a Secret, a ConfigMap, a Deployment whose pod template holds env values) gives the
# model nothing, and no export holds one.
READ_KINDS = KINDS + (NAMESPACE,)


def scrub(data):
    """The input as the journal keeps it: what the export keeps of it, so raw kubectl output does
    not put in the database file a value the collector never writes to the model (an object of a
    kind it does not read, the last-applied annotation, and each container's env value, any of
    which can hold a secret). Returns a copy and the number of objects and values taken out; an
    export's own file comes back equal, with 0. The model written from either is the same: the
    collector reads none of them. What else of an object the collector does not read, such as a
    container's arguments, is kept, as the export keeps it."""
    items, removed = [], 0
    for item in data.get("items") or []:
        md = item.get("metadata") if isinstance(item, dict) else None
        if not isinstance(md, dict):
            items.append(item)
            continue
        if item.get("kind") not in READ_KINDS:
            removed += 1
            continue
        item = dict(item)
        ann = md.get("annotations")
        if isinstance(ann, dict) and LAST_APPLIED in ann:
            item["metadata"] = {**md, "annotations": {k: v for k, v in ann.items() if k != LAST_APPLIED}}
            removed += 1
        spec = item.get("spec")
        if isinstance(spec, dict):
            spec = dict(spec)
            for group in CONTAINER_GROUPS:
                if not isinstance(spec.get(group), list):
                    continue
                containers = []
                for c in spec[group]:
                    if isinstance(c, dict) and isinstance(c.get("env"), list):
                        env = []
                        for e in c["env"]:
                            if isinstance(e, dict) and "value" in e and e["value"] != REMOVED:
                                e, removed = {**e, "value": REMOVED}, removed + 1
                            env.append(e)
                        c = {**c, "env": env}
                    containers.append(c)
                spec[group] = containers
            item["spec"] = spec
        items.append(item)
    return {**data, "items": items}, removed


def _selects(selector, labels):
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def _internet_facing(svc):
    spec, md = svc.get("spec") or {}, svc["metadata"]
    if spec.get("type") != "LoadBalancer":
        return False
    if not ((svc.get("status") or {}).get("loadBalancer") or {}).get("ingress"):
        return False
    ann = md.get("annotations") or {}
    for key, internal in INTERNAL_ANNOTATIONS.items():
        if str(ann.get(key, "")).lower() in internal:
            return False
    ranges = spec.get("loadBalancerSourceRanges") or []
    return not ranges or "0.0.0.0/0" in ranges


def apply(store, data, cluster, at, outside=netpol.OUTSIDE):
    delta, seen_e, seen_x = Delta(), set(), set()

    def ent(eid, etype, attrs, labels):
        if store.upsert_entity(eid, etype, attrs, labels, SOURCE, at):
            delta.entity(eid, etype)
        seen_e.add(eid)

    def edge(etype, src, dst, attrs=None):
        xid, changed = store.upsert_edge(etype, src, dst, attrs or {}, SOURCE, at)
        if changed:
            delta.edge(etype)
        seen_x.add(xid)

    if store.upsert_entity(INTERNET, "internet", {}, {}, "builtin", at):
        delta.entity(INTERNET, "internet")
    for item in data["items"]:
        if item["kind"] == NAMESPACE:
            md = item["metadata"]
            ent(entity_id("namespace", f"{cluster}/{md['name']}"), "namespace",
                {"name": md["name"], "namespace_labels": dict(md.get("labels") or {})}, _labels(md))
    items = [i for i in data["items"] if i["kind"] in KINDS]
    pods = []
    netpols = []
    for item in items:
        md, spec, kind = item["metadata"], item.get("spec") or {}, item["kind"]
        native = _native(cluster, md)
        if kind == "ServiceAccount":
            ann = md.get("annotations") or {}
            ent(entity_id("service_account", native), "service_account",
                {"name": md["name"], "namespace": md["namespace"], "irsa_role_arn": ann.get(IRSA_ANNOTATION)},
                _labels(md))
        elif kind == "Pod":
            containers = spec.get("containers") or []
            privileged = any(((c.get("securityContext") or {}).get("privileged") is True) for c in containers)
            sa = spec.get("serviceAccountName") or "default"
            pid = entity_id("pod", native)
            attrs = {"name": md["name"], "namespace": md["namespace"], "service_account": sa,
                     "privileged": privileged, "node": spec.get("nodeName"),
                     "pod_labels": dict(md.get("labels") or {}), "container_ports": _container_ports(spec),
                     "host_network": spec.get("hostNetwork") is True}
            ent(pid, "pod", attrs, _labels(md))
            edge("runs_as", pid, entity_id("service_account", f"{cluster}/{md['namespace']}/{sa}"))
            pods.append((pid, md, attrs))
        elif kind == "NetworkPolicy":
            # A missing podSelector is an empty one, which selects every pod in the namespace.
            sel = spec.get("podSelector")
            egress = spec.get("egress")
            attrs = {"name": md["name"], "namespace": md["namespace"], "pod_selector": {} if sel is None else sel,
                     "policy_types": spec.get("policyTypes"), "ingress": spec.get("ingress"),
                     "egress_rules": len(egress) if isinstance(egress, list) else (0 if egress is None else None)}
            ent(entity_id("network_policy", native), "network_policy", attrs, _labels(md))
            netpols.append(attrs)
    source = netpol.outside(outside)
    for item in items:
        if item["kind"] != "Service":
            continue
        md, spec = item["metadata"], item.get("spec") or {}
        sid = entity_id("service", _native(cluster, md))
        selector = dict(spec.get("selector") or {})
        facing = _internet_facing(item)
        ports = spec.get("ports")
        ent(sid, "service", {"name": md["name"], "namespace": md["namespace"], "service_type": spec.get("type"),
                             "selector": selector, "internet_facing": facing, "ports": ports}, _labels(md))
        if facing:
            edge("reachable_from", sid, INTERNET)
        for pid, pmd, pattrs in pods:
            plabels = pmd.get("labels") or {}
            if pmd["namespace"] == md["namespace"] and _selects(selector, plabels):
                answer, names, notes = netpol.service_ingress(netpols, pattrs, ports, source)
                attrs = {"ingress_from_outside": netpol.verdict(answer), "network_policies": names}
                if notes:
                    attrs["not_evaluated"] = sorted(notes)
                edge("exposes", sid, pid, attrs)
    gone_e, gone_x = store.sweep(SOURCE, seen_e, seen_x, at)
    for eid, etype in gone_e:
        delta.entity(eid, etype)
    for _, etype in gone_x:
        delta.edge(etype)
    return delta
