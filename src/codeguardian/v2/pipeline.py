"""The pipeline: snapshots and events both change the one model, and each change re-runs
only the rules that can see it.

Per event: parse, skip if already seen, resolve actor and targets against the model, store
the event, apply any model change it carries, re-run the affected posture and path rules,
run the detection rules for its action, and correlate what opened.

Records arrive out of order, so each input is ordered by the time in its data:

- A snapshot older than the last one applied from the same collector is refused and
  changes nothing, even one that was applied before a newer one came. The last one
  applied, sent again, is a no-op. Other content at the time of a snapshot already
  taken is refused and marked.
- A snapshot whose export names another estate (AWS account, cluster, GitHub owner, Entra ID
  tenant, Google Cloud project) than the one the model holds for its collector is refused
  before it is read, and
  changes nothing: one model holds one estate. A file that names its estate (slice 10c) is
  checked once it is read and before anything is applied: against the one the model holds, and
  against the one its manifest names.
- An IAM change record older than the snapshot that last confirmed its role is history;
  one for a role the model does not hold yet waits for a snapshot that brings the role.
- A detection that cannot be evaluated yet is held, and decided after the next snapshot.

No time in the data may be later than the clock by more than a margin (schema.py,
FUTURE_MARGIN_SECONDS). Such a snapshot is refused, and such a record is skipped when it
carries a model change, since either would stay newer than every honest input after it. A
record that carries none (an alert, an audit record) is processed whatever its time: a
detection dropped is worse than one dated wrongly. A model whose last snapshot of a collector
is dated later than the clock is reported as not current and is not changed.

Every snapshot and change record is kept in a journal, refused ones included (but for a
snapshot dated later than the clock, which is only counted), so the history of each finding
can be rebuilt in data time (history.py). A snapshot is journaled, and its digest taken, after
a Kubernetes input is scrubbed of values the collector never reads (snapshot_content). `prune`
removes the content that only the history before a time needs (prune.py).
"""

import hashlib
import json
from collections import Counter, defaultdict

from . import correlate, detect, federation, netpol, oidc, paths, posture
from . import rules as R
from .collectors import CollectorError, Delta
from .collectors import ai as ai_collector
from .collectors import aws as aws_collector
from .collectors import entra as entra_collector
from .collectors import gcp as gcp_collector
from .collectors import github as github_collector
from .collectors import k8s as k8s_collector
from .collectors.events import ParseError, parse
from .policy import trusts_service_account
from .render import term
from .schema import (ESTATE, ESTATE_ANY_CASE, ESTATE_LIMIT, FUTURE_MARGIN_TEXT, NOT_EVALUATED, entity_id, estate_name,
                     finding_id, later_than_now, ts)

SNAPSHOT_ORDER = (aws_collector.SOURCE, k8s_collector.SOURCE, ai_collector.SOURCE, github_collector.SOURCE,
                  entra_collector.SOURCE)
SNAPSHOT_ORDER += (gcp_collector.SOURCE,)
# A collector's own words can quote a name from its file. Where a reason follows them, they are
# cut first, so that the reason still shows in the one line ingest prints for a run (cut at 1000).
ERROR_LIMIT = 300
# The collectors whose facts a deploys_to edge joins.
DEPLOY_SOURCES = (aws_collector.SOURCE, github_collector.SOURCE)
# Slice 10c: the collectors whose file names its estate, and how to read it from what load()
# returns. A Kubernetes file does not name its cluster, and the AI inventory pins no estate.
ESTATE_OF_FILE = {aws_collector.SOURCE: aws_collector.estate, github_collector.SOURCE: github_collector.estate,
                  entra_collector.SOURCE: entra_collector.estate, gcp_collector.SOURCE: gcp_collector.estate}


def snapshot_content(source, data, cluster, outside, scrub=True):
    """What a snapshot is, for comparing two of them and replaying one: the collector's
    input, plus the settings that change what the k8s collector writes. A Kubernetes input is
    scrubbed first (k8s.scrub): the journal keeps this content, and its digest is taken of it,
    so neither holds a value the collector drops (a digest of a document whose other parts the
    journal holds would let a short secret be guessed). scrub=False gives the content as the
    journal kept it before slice 8g."""
    if source == k8s_collector.SOURCE:
        return {"data": k8s_collector.scrub(data)[0] if scrub else data, "cluster": cluster, "outside": list(outside)}
    return {"data": data}


def earlier_digests(source, data, cluster, outside):
    """The digest the same input had before slice 8g scrubbed it, when the scrub changed it. A
    journal row written then holds that digest, so a file sent again must still be known by it:
    as the same snapshot, not as another one at that time."""
    if source != k8s_collector.SOURCE or not k8s_collector.scrub(data)[1]:
        return ()
    return (digest(snapshot_content(source, data, cluster, outside, scrub=False)),)


def digest(content):
    return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def same_estate(source, identity, held):
    """Whether two names of a collector's estate name the same one (ESTATE_ANY_CASE): a snapshot's
    and the model's, or since slice 10c a file's and its manifest's."""
    same = identity.lower() == held.lower() if source in ESTATE_ANY_CASE else identity == held
    return same


def estate_of_file(source, data):
    """The estate a collector's file names (slice 10c), or None for a collector whose file names
    none. Raises CollectorError when the name is not text that can be written, before anything
    keeps or prints it."""
    read = ESTATE_OF_FILE.get(source)
    named = read(data) if read else None
    if named is not None and not estate_name(named):
        raise CollectorError(f"{source}: the {ESTATE[source]} that the file names is not text that can be written")
    return named


class Pipeline:
    def __init__(self, store, rules, clock, cluster="lab", outside=netpol.OUTSIDE):
        self.store, self.clock, self.cluster = store, clock, cluster
        self.rules = rules
        self.by_id = {r["id"]: r for r in rules}
        self.outside = tuple(outside)  # address ranges a connection from outside may come from
        self.recorder = None  # a list while history.py replays the journal: (finding, time, change, cause)
        self.cause = None
        self.posture = [r for r in rules if r["kind"] == "posture"]
        self.paths = [r for r in rules if r["kind"] == "path"]
        self.detections = defaultdict(list)
        for r in rules:
            if r["kind"] == "detection":
                for action in r["match"]["actions"]:
                    self.detections[(r["match"]["source"], action)].append(r)
        self.touched = {r["id"]: R.touched_types(r) for r in rules}
        self.evals = Counter()  # rule ID -> evaluations, so tests can prove what re-ran

    # --- snapshots -----------------------------------------------------------------------

    def _other_estate(self, source, identity):
        """Why a snapshot is of another estate than the one the model holds for its collector,
        or None. A snapshot that names no estate, or a model that holds none, is not checked."""
        held = self.store.setting(f"identity:{source}")
        if identity is None or held is None:
            return None
        if same_estate(source, identity, held):
            return None
        kind = ESTATE[source]
        return (f"is of {kind} {term(identity, ESTATE_LIMIT)}, but this database holds {kind}"
                f" {term(held, ESTATE_LIMIT)}; one database holds one estate, so another estate goes into"
                " another database file (--db)")

    def _file_estate(self, source, named, manifest):
        """Why a file that names its estate (slice 10c) is refused, or None: its manifest names
        another estate, or the model holds another. named is the file's estate, or None when the
        file names none; manifest is the one its manifest names, or None."""
        if named is None:
            return None
        if manifest is not None and not same_estate(source, named, manifest):
            kind = ESTATE[source]
            return (f"is of {kind} {term(named, ESTATE_LIMIT)}, but its manifest names {kind}"
                    f" {term(manifest, ESTATE_LIMIT)}; an export's manifest names the estate of its files, so this"
                    " export was changed or put together from two")
        return self._other_estate(source, named)

    def _hold_estates(self, applied, identities):
        """After snapshots were applied: the first one of a collector that names its estate sets
        the one the model holds. Returns a line for each applied to a model that holds an estate
        without naming one, so that nothing checked it."""
        unchecked = []
        for name in applied:
            held, named = self.store.setting(f"identity:{name}"), identities.get(name)
            if held is None and named is not None:
                self.store.set_setting(f"identity:{name}", named)
            elif held is not None and named is None:
                unchecked.append((name, f"this snapshot names no {ESTATE[name]}, so it could not be checked against"
                                        f" the {ESTATE[name]} this database holds, {term(held, ESTATE_LIMIT)}"))
        return unchecked

    def snapshot(self, aws=None, k8s=None, ai=None, at=None, github=None, entra=None, identities=None,
                 gcp=None):
        """Run the given collectors. aws = (iam, buckets, tags) paths; k8s, ai, github, entra and
        gcp are paths. identities = source -> the estate its export's manifest names, for the
        ones that name one.

        A snapshot of another estate than the model holds is refused before its files are read,
        so it changes nothing, whether or not they are whole: it is not journalled, and its
        source is neither swept nor marked failed. A file that names its estate (ESTATE_OF_FILE,
        slice 10c) is refused in the same way once it is read, when that estate is another than
        the model holds or than its manifest names; else the model holds the file's estate. A
        file that names one that is not text that can be written fails its collector.

        A collector that fails is recorded as failed, so its facts read as stale, and the
        others still run. The errors are raised together at the end, with the changes on
        the exception. Returns opened and resolved finding IDs, and the sources whose
        snapshot was refused (with the reason), was already applied, or was applied now, and
        of the applied ones those that no estate could be checked for (with a line).
        """
        at = ts(at) if at else self.clock.now()
        loaded, errors = {}, []
        loaders = []
        if aws is not None:
            loaders.append((aws_collector.SOURCE, lambda: aws_collector.load(*aws)))
        if k8s is not None:
            loaders.append((k8s_collector.SOURCE, lambda: k8s_collector.load(k8s)))
        if ai is not None:
            loaders.append((ai_collector.SOURCE, lambda: ai_collector.load(ai)))
        if github is not None:
            loaders.append((github_collector.SOURCE, lambda: github_collector.load(github)))
        if entra is not None:
            loaders.append((entra_collector.SOURCE, lambda: entra_collector.load(entra)))
        if gcp is not None:
            loaders.append((gcp_collector.SOURCE, lambda: gcp_collector.load(gcp)))
        identities = identities or {}
        estate = [(name, "estate", reason) for name, _ in loaders
                  if (reason := self._other_estate(name, identities.get(name))) is not None]
        loaders = [(name, load) for name, load in loaders if name not in {e[0] for e in estate}]
        marked = False
        named = {}  # source -> the estate its file names, when it names one (slice 10c)
        for name, load in loaders:
            try:
                data = load()
                in_file = estate_of_file(name, data)
            except CollectorError as exc:
                if later_than_now(at, self.clock.now()):
                    # Its time is not one to keep: a failure recorded at it would outlast
                    # every honest snapshot after it.
                    self.store.bump("snapshot_future_failed")
                    errors.append(f"{str(exc)[:ERROR_LIMIT]} ({self._future(name, at)}; nothing changed)")
                    continue
                last = (self.store.source(name) or {}).get("last_success")
                if last is not None and at < last:
                    # Older than the last good snapshot: it could not change the model, so
                    # its failure does not make the newer facts stale either.
                    self.store.bump("snapshot_older_failed")
                    errors.append(f"{str(exc)[:ERROR_LIMIT]} (older than the last applied snapshot of {name};"
                                  " nothing changed)")
                else:
                    self.store.record_source(name, False, at, str(exc))
                    errors.append(str(exc))
                    marked = True
                continue
            reason = self._file_estate(name, in_file, identities.get(name))
            if reason is not None:
                estate.append((name, "estate", reason))
                continue
            loaded[name] = data
            if in_file is not None:
                named[name] = in_file
        contents = {name: snapshot_content(name, data, self.cluster, self.outside) for name, data in loaded.items()}
        earlier = {name: earlier_digests(name, data, self.cluster, self.outside) for name, data in loaded.items()}
        # A failed collector makes its facts stale, which the rules' notes must show.
        changes = self.apply_snapshot(contents, at, reevaluate=marked, earlier=earlier)
        changes["refused"] = estate + changes["refused"]
        # The model keeps the estate as the manifest spells it, when it names one: a file's own
        # name may differ from it only in letter case (ESTATE_ANY_CASE), or it was refused.
        changes["unchecked"] = self._hold_estates(changes["applied"],
                                                  {**named, **{n: i for n, i in identities.items() if i is not None}})
        self.store.commit()
        # A snapshot dated later than now is an error of this run, not a refusal a script may
        # pass over. The source is not marked failed: the model's facts are as good as before.
        errors += [f"{name}: {reason}" for name, verdict, reason in changes["refused"] if verdict == "future"]
        changes["refused"] = [r for r in changes["refused"] if r[1] != "future"]
        if errors:
            exc = CollectorError("; ".join(errors))
            exc.changes, exc.marked_stale = changes, marked
            raise exc
        return changes

    def _future(self, source, at):
        """The words for a snapshot dated later than now. Both times are normalised ones."""
        return f"the snapshot of {source} is dated {at}, {FUTURE_MARGIN_TEXT} ({self.clock.now()})"

    def _admit(self, source, at, content, earlier=(), journaled=False):
        """Whether a snapshot may change the model: apply, unchanged, older, conflict or future.

        A repeat is the last snapshot applied, sent again. A snapshot applied before a newer
        one is older now and is refused like any older one, though the journal holds its
        exact content: the model no longer holds it, so "unchanged" would tell a script its
        old export is current. The journal keeps one entry per snapshot (source, time and
        digest), so that refusal adds none, and every other snapshot that is not a repeat
        goes into it.

        A snapshot dated later than now is refused before anything else and is not journaled,
        only counted: it says nothing of what held at its time, so it is no conflict with
        another snapshot at that time, and the same snapshot sent again once the clock has
        reached it is a new snapshot.

        earlier: other digests the same input is known by in the journal (earlier_digests).

        A last applied snapshot that is itself dated later than now (the clock reads early, or
        the model was written before this check) still orders the others: an honest snapshot
        older than it is refused as older, and nothing is rewritten. The history replays such
        a snapshot as the model holds it (journaled)."""
        d = digest(content)
        now = self.clock.now()
        if not journaled and later_than_now(at, now):
            self.store.bump("snapshot_future")
            return "future", self._future(source, at) + "; refused"
        same = {d, *earlier}
        same_time = self.store.snapshot_entries(source, at)
        # A row written before slice 8g knows this input by its earlier digest: the journal keeps
        # that row's key, so a refusal adds no second row for the same snapshot.
        d = next((e["digest"] for e in same_time if e["digest"] in same), d)
        health = self.store.source(source)
        last = health["last_success"] if health else None
        if at == last and any(e["digest"] in same and e["status"] == "applied" for e in same_time):
            self.store.bump("snapshot_unchanged")
            return "unchanged", None
        # A snapshot refused before is refused again for the same reason: it is not in the
        # model, so it must not read as a repeat of one that is.
        others = [e for e in same_time if e["digest"] not in same]
        if any(e["digest"] in same and e["status"] == "applied" for e in same_time):
            # Applied before a newer one came, so older now, even when another snapshot
            # was refused at its time: the journal already holds it, and the model a newer one.
            others = []
        if others or (last is not None and at == last):
            # Two different snapshots of one collector at one time: which one holds is unknown.
            verdict, reason = "conflict", (f"differs from the snapshot of {source} already taken at {at};"
                                           " which one holds is not known")
        elif last is not None and at < last:
            verdict, reason = "older", f"is older than the last applied snapshot of {source}, taken at {last}"
        else:
            verdict, reason = "applied", None
        self.store.add_snapshot(source, at, d, verdict, now, json.dumps(content, sort_keys=True))
        if verdict != "applied":
            self.store.bump(f"snapshot_{verdict}")
        return verdict, reason

    def apply_snapshot(self, contents, at, reevaluate=False, earlier=None, journaled=False):
        """Apply snapshot contents (source -> snapshot_content) taken at one time. earlier:
        source -> the other digests its input is known by (earlier_digests). journaled
        means they come from the journal (history.py): each was admitted when it arrived, so
        the clock does not refuse one again, whatever the clock reads now."""
        changes = {"opened": [], "resolved": [], "refused": [], "unchanged": [], "applied": []}
        admitted = changes["applied"]
        for name in SNAPSHOT_ORDER:
            if name not in contents:
                continue
            verdict, reason = self._admit(name, at, contents[name], (earlier or {}).get(name, ()),
                                          journaled)
            if verdict == "applied":
                admitted.append(name)
            elif verdict == "unchanged":
                changes["unchanged"].append(name)
            else:
                changes["refused"].append((name, verdict, reason))
        if not admitted and not reevaluate:
            return changes
        for name in admitted:
            content = contents[name]
            if name == aws_collector.SOURCE:
                aws_collector.apply(self.store, content["data"], at)
            elif name == k8s_collector.SOURCE:
                k8s_collector.apply(self.store, content["data"], content["cluster"], at, tuple(content["outside"]))
                # The cluster name in the model's pod IDs, the default of the commands that name
                # a pod. Only an applied snapshot sets it: a refused one changes nothing.
                self.store.set_setting("cluster", content["cluster"])
            elif name == github_collector.SOURCE:
                github_collector.apply(self.store, content["data"], at)
            elif name == entra_collector.SOURCE:
                entra_collector.apply(self.store, content["data"], at)
            elif name == gcp_collector.SOURCE:
                gcp_collector.apply(self.store, content["data"], at)
            else:
                ai_collector.apply(self.store, content["data"], at)
            self.store.record_source(name, True, at)
        if aws_collector.SOURCE in admitted:
            self._apply_pending()
        self.link(self._link_time(at))
        self.link_deploys(self._link_time(at, DEPLOY_SOURCES))
        found = self.evaluate_all(self._model_time(at))
        changes["opened"], changes["resolved"] = found["opened"], found["resolved"]
        self._decide_held(changes)
        return changes

    def _model_time(self, at):
        """The time a re-evaluation is stamped with. After an older snapshot or record lands
        on a newer snapshot of another collector, the model mixes both, and a finding it
        shows is known only from the newer one: never date it earlier than its data."""
        times = [at] + [s["last_success"] for s in self.store.sources() if s["last_success"]]
        return max(times)

    def _link_time(self, at, names=(aws_collector.SOURCE, k8s_collector.SOURCE)):
        """IRSA edges come from the role and the service account together, so they are as
        new as the newer of the two collectors' last snapshots. deploys_to edges come from
        the role and the repository, so from the AWS and GitHub collectors."""
        times = [at] + [(self.store.source(n) or {}).get("last_success") for n in names]
        return max(t for t in times if t)

    def _apply_pending(self):
        """Change records that arrived before any snapshot held their role."""
        for c in self.store.model_changes(status="pending"):
            status, _ = self._apply_change({"time": c["time"], "event_id": c["event_id"]}, c["change"])
            if status != "pending":
                self.store.set_model_change_status(c["event_id"], status)
                self.store.bump("model_change_role_found_later")

    def _decide_held(self, changes):
        """Decide the detections that could not be evaluated when their record arrived, now
        that a snapshot may have brought what they need. A record is decided against the
        model as it is now, not as it was at the record's own time."""
        for h in self.store.held():
            ev = self.store.event(h["event_id"])
            rule = self.by_id.get(h["rule_id"])
            if ev is None or rule is None:
                continue
            actor = self._resolve_ref(h["hints"]["actor"])
            targets = [self._resolve_ref(t) for t in h["hints"]["targets"]]
            ev = {**ev, "actor": actor, "targets": targets}
            self.evals[rule["id"]] += 1
            f = detect.evaluate(self.store, rule, ev)
            if f == detect.UNEVALUABLE:
                continue
            self.store.set_event_refs(ev["event_id"], actor, targets)
            self.store.unhold(h["event_id"], h["rule_id"])
            self.store.bump("held_decided")
            if f:
                f, _ = self._open(f, ev["time"], changes)
                correlate.add_detection(self.store, f, ev["time"])

    def link(self, at):
        """IRSA: a service account assumes a role when its annotation names the role and
        the role's trust policy names the service account. Either alone is not enough.

        A role whose trust policy could not be read (trust_subjects None) may trust the
        service account or not. The pair keeps its edge, marked, so a path through it stays
        open with a note, and the service account's irsa_status is "not evaluated"."""
        delta, keep = Delta(), set()
        roles = self.store.entities("iam_role")
        for sa in self.store.entities("service_account"):
            a = sa["attrs"]
            arn = a.get("irsa_role_arn")
            trusting = [r for r in roles
                        if trusts_service_account(r["attrs"].get("trust_subjects") or [], a["namespace"], a["name"])]
            linked = [r for r in trusting if r["attrs"]["arn"] == arn]
            unread = [r for r in roles if r["attrs"]["arn"] == arn and r["attrs"].get("trust_subjects") is None]
            if not arn:
                status = None
            elif not any(r["attrs"]["arn"] == arn for r in roles):
                status = "role not in model"
            elif unread:
                status = NOT_EVALUATED
            elif not linked:
                status = "role trust policy does not name this service account"
            else:
                status = "trust verified"
            pairs = [(r, {"via": "irsa"}) for r in linked]
            pairs += [(r, {"via": "irsa", "not_evaluated": [f"trust policy of {r['attrs']['arn']} could not be read"]})
                      for r in unread]
            for role, attrs in pairs:
                xid, changed = self.store.upsert_edge("assumes", sa["id"], role["id"], attrs, "link", at)
                keep.add(xid)
                if changed:
                    delta.edge("assumes")
            if self.store.set_attrs(sa["id"], {**a, "irsa_status": status}):
                delta.entity(sa["id"], "service_account")
        for e in self.store.edges(etype="assumes"):
            if e["source"] == "link" and e["id"] not in keep and self.store.delete_edge(e["id"], at):
                delta.edge("assumes")
        return delta

    def link_deploys(self, at):
        """GitHub OIDC: a repository deploys to a role when the role's trust policy admits a
        workflow of the repository (oidc.py). The edge carries the gate a path rule reads.
        Each role also lists what its GitHub trust admits that the model does not hold; while
        the model holds no GitHub account, that list is not known (None). A role whose trust
        policy could not be read (github_trust None) keeps the edges its last readable trust
        gave, marked, and what it admits outside the model is not known. Its github_trust_dead
        lists the subject values that no token of the repository they name can match (slice 6k),
        and is None while that is not known.

        An Entra ID application is linked the same way from its federated credentials
        (federation.py, slice 6): its github_trust is None while the credentials are not read.
        Its github_trust_dead lists the credentials that no token of the repository they name
        can match (slice 6e), and is None while that is not known.
        An edge to an application is as new as the newest of `at` and the Entra ID collector's
        last snapshot. The caller's `at` is already the newest of this snapshot and the AWS and
        GitHub collectors' last ones."""
        delta, keep = Delta(), set()
        repos = self.store.entities("repository")
        environments = {r["id"]: [v for v in (self.store.entity(e["dst"]) for e in self.store.edges(r["id"], "contains"))
                                  if v is not None and v["type"] == "environment"] for r in repos}
        accounts = {a["attrs"]["name"].lower() for a in self.store.entities("github_account")}
        for role in self.store.entities("iam_role"):
            trust = role["attrs"].get("github_trust")
            # Which of its trust's subject values no token of the repository they name can match (slice 6k).
            dead = oidc.dead_trust(trust, [r["attrs"] for r in repos], accounts)
            if trust is None:
                for e in self.store.edges(role["id"], "deploys_to", "in"):
                    if self.store.entity(e["src"]) is None:
                        continue
                    attrs = oidc.unread(e["attrs"], role["attrs"].get("arn"))
                    xid, changed = self.store.upsert_edge("deploys_to", e["src"], role["id"], attrs, "link", at)
                    keep.add(xid)
                    if changed:
                        delta.edge("deploys_to")
                if self.store.set_attrs(role["id"], {**role["attrs"], "github_trust_outside": None,
                                                     "github_trust_dead": dead}):
                    delta.entity(role["id"], "iam_role")
                continue
            for repo in repos:
                attrs = oidc.edge(trust, repo, environments[repo["id"]])
                if attrs is None:
                    continue
                xid, changed = self.store.upsert_edge("deploys_to", repo["id"], role["id"], attrs, "link", at)
                keep.add(xid)
                if changed:
                    delta.edge("deploys_to")
            outside = oidc.outside(trust, [r["attrs"] for r in repos], accounts) if accounts or not trust else None
            if self.store.set_attrs(role["id"], {**role["attrs"], "github_trust_outside": outside,
                                                 "github_trust_dead": dead}):
                delta.entity(role["id"], "iam_role")
        entra_at = self._link_time(at, (entra_collector.SOURCE,))
        for app in self.store.entities("entra_application"):
            trust = app["attrs"].get("github_trust")
            # Which of its credentials no token of the repository they name can match (slice 6e).
            dead = federation.dead(app["attrs"].get("federated_credentials"), [r["attrs"] for r in repos], accounts)
            if trust is None:
                admits = [(e["src"], federation.unread(e["attrs"], app["attrs"].get("name")))
                          for e in self.store.edges(app["id"], "deploys_to", "in") if self.store.entity(e["src"])]
                outside = None
            else:
                admits = [(r["id"], federation.edge(trust, r, environments[r["id"]])) for r in repos]
                # With no GitHub account in the model, only an application with no GitHub
                # credential is known to admit nothing outside it.
                outside = federation.outside(trust, [r["attrs"] for r in repos], accounts) \
                    if accounts or trust == [] else None
            for src, attrs in admits:
                if attrs is None:
                    continue
                xid, changed = self.store.upsert_edge("deploys_to", src, app["id"], attrs, "link", entra_at)
                keep.add(xid)
                if changed:
                    delta.edge("deploys_to")
            linked = {**app["attrs"], "github_trust_outside": outside}
            linked["github_trust_dead"] = dead
            if self.store.set_attrs(app["id"], linked):
                delta.entity(app["id"], "entra_application")
        for e in self.store.edges(etype="deploys_to"):
            if e["source"] == "link" and e["id"] not in keep and self.store.delete_edge(e["id"], at):
                delta.edge("deploys_to")
        return delta

    # --- rule evaluation -----------------------------------------------------------------

    def evaluate_all(self, at):
        changes = {"opened": [], "resolved": []}
        for rule in self.posture:
            for ent in self.store.entities(rule["entity"]):
                self._posture(rule, ent["id"], at, changes)
            for f in self.store.findings(status="open", rule_id=rule["id"]):
                if self.store.entity(f["primary_entity"]) is None:
                    self._resolve(f, at, changes)
        for rule in self.paths:
            self._path(rule, at, changes)
        return changes

    def evaluate_delta(self, delta, at):
        changes = {"opened": [], "resolved": []}
        if not delta:
            return changes
        for rule in self.posture:
            for eid, etype in delta.entities.items():
                if etype == rule["entity"]:
                    self._posture(rule, eid, at, changes)
        for rule in self.paths:
            ents, edges = self.touched[rule["id"]]
            if ents & delta.entity_types or edges & delta.edge_types:
                self._path(rule, at, changes)
        return changes

    def _posture(self, rule, eid, at, changes):
        """A posture finding opens when its rule matches the entity, and resolves when the rule
        is evaluated and does not match, or the entity is gone. While an attr the rule tests is
        not known (slice 6j), an open one stays open, with a note, and its last_seen stays the
        last time the rule matched: neither opened nor resolved. Nothing opens on an attr not known."""
        self.evals[rule["id"]] += 1
        ent = self.store.entity(eid)
        f = posture.evaluate(self.store, rule, ent, self.clock.now())
        if f:
            self._open(f, at, changes)
            return
        old = self.store.finding(finding_id(rule["id"], eid, []))
        if not old or old["status"] != "open":
            return
        unread = posture.unread(rule, ent)
        if not unread:
            self._resolve(old, at, changes)
            return
        kept = posture.kept(old, unread)
        if kept["notes"] != old["notes"]:
            self.store.put_finding(kept)

    def _path(self, rule, at, changes):
        """A path finding opens for each walk the rule gives, and resolves when the walk no longer
        gives it. While the cause is a read that failed (slice 6m: an entity on its stored path whose
        value the rule tests is not known, or a role or user whose grants are not known on a hop of
        has_permission that went), an open one stays open, with a note, and its last_seen stays the
        last walk that gave it: neither opened nor resolved, as slice 6j keeps a posture finding."""
        self.evals[rule["id"]] += 1
        produced = {f["finding_id"]: f for f in paths.evaluate(self.store, rule, self.clock.now())}
        for f in produced.values():
            self._open(f, at, changes)
        for old in self.store.findings(status="open", rule_id=rule["id"]):
            if old["finding_id"] in produced:
                continue
            unread = paths.unread(self.store, rule, old["path"])
            if not unread:
                self._resolve(old, at, changes)
                continue
            kept = paths.kept(old, unread)
            if kept["notes"] != old["notes"]:
                self.store.put_finding(kept)

    def _open(self, f, at, changes, event=None):
        old = self.store.finding(f["finding_id"])
        was_open = bool(old and old["status"] == "open")
        events = list(old["events"]) if old else []
        added = [eid for eid in f["events"] if eid not in events]
        events += added
        first = old["first_seen"] if old else at
        if f["kind"] == "detection":
            # A detection's times are its records' times, whatever order they arrived in.
            # The list is kept in record time; records mostly arrive in order, so it is
            # sorted again only when a new record is older than the last one it holds.
            if old and old["events"] and added:
                times = self.store.event_times(added + old["events"][-1:])

                def key(eid):
                    return times.get(eid, ""), eid

                if min(map(key, added)) < key(old["events"][-1]):
                    times = self.store.event_times(events)
                    events.sort(key=key)
            first = min(first, at)
            if old:
                # A detection's notes are about its records: a later record keeps an earlier one's.
                f = {**f, "notes": list(old["notes"]) + [n for n in f["notes"] if n not in old["notes"]]}
        f = {**f, "events": events, "status": "open", "first_seen": first,
             "last_seen": max(at, old["last_seen"]) if old else at}
        self.store.put_finding(f)
        if not was_open:
            changes["opened"].append(f["finding_id"])
            if self.recorder is not None:
                self.recorder.append((f["finding_id"], at, "reopened" if old else "opened", self.cause))
        return f, was_open

    def _resolve(self, f, at, changes):
        # A resolved finding is not kept open: the note of slice 6j or 6m that says so goes.
        notes = [n for n in f["notes"] if not posture.KEPT_NOTE.match(n) and not paths.KEPT_NOTE.match(n)]
        self.store.put_finding({**f, "status": "resolved", "notes": notes, "last_seen": max(at, f["last_seen"])})
        changes["resolved"].append(f["finding_id"])
        if self.recorder is not None:
            self.recorder.append((f["finding_id"], at, "resolved", self.cause))

    # --- events --------------------------------------------------------------------------

    def _resolve_ref(self, hint):
        if hint is None:
            return None
        kind, etype, value = hint
        if kind == "id":
            eid = value
        elif kind == "arn":
            eid = entity_id(etype, value)
        elif kind == "session_arn":
            eid = aws_collector.role_id_from_arn(value)
        elif kind == "name":
            ent = self.store.find_by_name(etype, value)
            eid = ent["id"] if ent else None
        else:
            eid = None
        return eid if eid and self.store.entity(eid) else None

    def _apply_change(self, ev, change):
        """Apply what an IAM CloudTrail record says changed.

        CloudTrail delivers records out of order, so each policy keeps the time of its
        last applied change, deletes and detaches included. A record applies only if it
        is newer than the last change to that policy and not older than the snapshot that
        last confirmed the role. A record that cannot be ordered marks the role as not
        evaluated, so it is never dropped silently.

        The record holds a policy's document only for PutRolePolicy; AttachRolePolicy
        names an ARN, and the document is known only if the last snapshot held it."""
        role = self.store.find_by_name("iam_role", change["role_name"])
        if role is None:
            # Kept, not dropped: a snapshot that brings the role applies it if it is newer.
            return "pending", Delta()
        if ev["time"] < role["last_seen"]:
            # A snapshot taken after this record already shows its outcome.
            self.store.bump("model_change_older_than_model")
            return "older_than_model", Delta()
        a = dict(role["attrs"])
        key = aws_collector.change_key(change)
        if key is None:
            return "not_evaluated", self._mark(role, a, ev, f"{change['op']} at {ev['time']} names no policy;"
                                                            " not evaluated")
        entry = {"time": ev["time"], "op": aws_collector.CHANGE_OPS[change["op"]],
                 "doc": aws_collector.decode_document(change["document"]) if change["op"] == "PutRolePolicy" else None}
        changes = dict(a.get("policy_changes") or {})
        last = changes.get(key)
        if last and ev["time"] < last["time"]:
            # A newer change to this policy is already applied; this one is history.
            self.store.bump("model_change_superseded")
            return "superseded", Delta()
        if last and ev["time"] == last["time"] and (last["op"], last["doc"]) != (entry["op"], entry["doc"]):
            return "not_evaluated", self._mark(role, a, ev, f"two different changes to {key} at {ev['time']};"
                                                            " order unknown, not evaluated")
        changes[key] = entry
        new = aws_collector.apply_policy_change(a, key, entry)
        new["policy_changes"] = changes
        delta = Delta()
        if self.store.set_attrs(role["id"], new, observed_at=ev["time"]):
            delta.entity(role["id"], "iam_role")
        self.store.bump("model_changes_applied")
        return "applied", delta.merge(aws_collector.recompute_role(self.store, role["id"], ev["time"],
                                                                   "aws.cloudtrail"))

    def apply_change_record(self, ev, change):
        """One IAM change record: journal it, apply it if its order allows, and re-run the
        rules it can affect. Returns the opened and resolved finding IDs."""
        status, delta = self._apply_change(ev, change)
        if status == "pending":
            self.store.bump("model_change_role_not_in_model")
        self.store.add_model_change(ev["event_id"], ev["time"], change, status)
        return self.evaluate_delta(delta, self._model_time(ev["time"]))

    def _mark(self, role, a, ev, text):
        self.store.bump("model_change_not_evaluated")
        marks = list(a.get("change_markers") or []) + [{"time": ev["time"], "text": text}]
        delta = Delta()
        if self.store.set_attrs(role["id"], {**a, "change_markers": marks}, observed_at=ev["time"]):
            delta.entity(role["id"], "iam_role")
        return delta.merge(aws_collector.recompute_role(self.store, role["id"], ev["time"], "aws.cloudtrail"))

    def process(self, raw):
        """Process one record fully. Returns a summary of what it changed."""
        try:
            ev, hints, change = parse(raw, self.cluster)
        except ParseError as exc:
            self.store.bump("unparseable")
            self.store.commit()
            return {"status": "unparseable", "error": str(exc)}
        if change is not None and later_than_now(ev["time"], self.clock.now()):
            # A record that carries a model change is skipped as one that cannot be read: applied,
            # it would stay newer than every snapshot after it. A record that carries none is
            # processed as any other. The time in the message is the parsed one, not the record's text.
            self.store.bump("unparseable")
            self.store.bump("record_future")
            self.store.commit()
            return {"status": "unparseable", "error": f"{ev['source']} record: dated {ev['time']},"
                                                      f" {FUTURE_MARGIN_TEXT} ({self.clock.now()})"}
        if self.store.has_event(ev["event_id"]):
            self.store.bump("duplicates")
            return {"status": "duplicate", "event_id": ev["event_id"]}
        ev["ingested_at"] = self.clock.now()
        ev["actor"] = self._resolve_ref(hints["actor"])
        ev["targets"] = [self._resolve_ref(t) for t in hints["targets"]]
        if hints["actor"] is not None and ev["actor"] is None:
            ev["attrs"]["actor_ref"] = str(hints["actor"][2])
        if ev["actor"] is None:
            self.store.bump("events_actor_null")
        if any(t is None for t in ev["targets"]):
            self.store.bump("events_target_unresolved")
        self.store.add_event(ev)
        self.store.bump("events")
        at = ev["time"]
        changes = {"opened": [], "resolved": []}
        if change:
            self.cause = ev["event_id"]
            changes = self.apply_change_record(ev, change)
        alerts = []
        for rule in [*self.detections.get((ev["source"], ev["action"]), []),
                     *self.detections.get((ev["source"], R.ANY_ACTION), [])]:
            self.evals[rule["id"]] += 1
            f = detect.evaluate(self.store, rule, ev)
            if f == detect.UNEVALUABLE:
                self.store.bump(f"unevaluable:{rule['id']}")
                self.store.hold(ev["event_id"], rule["id"], hints)
                continue
            if f:
                f, was_open = self._open(f, at, changes)
                alerts.append(f["finding_id"])
                correlate.add_detection(self.store, f, at)
        for fid in changes["opened"]:
            f = self.store.finding(fid)
            if f["kind"] != "detection":
                correlate.add_state(self.store, f, at)
        self.store.commit()
        return {"status": "processed", "event_id": ev["event_id"], "action": ev["action"], "actor": ev["actor"],
                "opened": changes["opened"], "resolved": changes["resolved"], "alerts": alerts}
