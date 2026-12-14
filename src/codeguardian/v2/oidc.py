"""GitHub Actions OIDC: which repositories, and which of their workflows, an IAM role's
trust policy lets take the role.

A workflow job can ask GitHub for a token whose sub claim names its repository and what
ran it. With GitHub's default subject template the claim has one of four forms:

    REPO:ref:refs/heads/BRANCH     a branch, when the job names no environment
    REPO:ref:refs/tags/TAG         a tag, when the job names no environment
    REPO:environment:NAME          a job that names an environment
    REPO:pull_request              a pull request, when the job names no environment

REPO is the repository segment, in the form the repository uses (slice 3b reads it):
repo:OWNER/NAME, or, for a repository with the immutable form (the default for one made
after July 15, 2026), repo:OWNER@OWNER-ID/NAME@REPO-ID, which is the repository's
sub_claim_prefix. GitHub issues a claim only in the form the repository uses, so a subject
in the other form admits nothing of it. When the form was not read, a subject in either
form may admit the repository, with any IDs, and the edge says the form was not read.

AWS lets the job take the role when an Allow statement of the trust policy names the
provider token.actions.githubusercontent.com as a Federated principal, allows
sts:AssumeRoleWithWebIdentity, and its conditions hold. This module reads the conditions
on the provider's sub key with StringEquals and StringLike (the wildcards * and ?), and
works out, per repository the model holds, what the trust admits and what holds it back.
That answer is the edge's gate:

- open: the trust admits pull requests, any branch, the default branch while no ruleset
  or branch protection requires a status check on it, or an environment with no required
  reviewer that lets every branch deploy, or that the repository does not have (a workflow
  that names a missing environment creates it with no protection rules).
- not evaluated: the trust admits something whose protection the model does not hold: a
  branch other than the default branch, a tag, an environment named by a wildcard, the
  default branch when its checks were not read in the last snapshot, an environment when
  the environments were not read or its custom branch policies decide, or a subject in
  another form.
- closed: the trust admits only the default branch while a status check is required on
  it, or an environment that requires a reviewer or lets only protected branches deploy.

Each gate says which: an open edge's reasons, a closed edge's closed_by, and what was not
evaluated in not_evaluated.

What it does not read, and how each shows instead of a silent deny:
- Another operator on the sub key, another condition key, a Deny statement (for the GitHub
  provider or for every principal), NotAction: each can only narrow what the trust admits,
  so the edge keeps what the conditions read admit and says what was not evaluated, and an
  open gate becomes not evaluated.
- A subject in another form (a customized subject template): the trust may admit any
  repository, so every repository gets an edge marked not evaluated. A subject that names
  one repository and goes on past the default forms (more claims after a colon) marks that
  repository's edge.
- A trust policy that cannot be read (slice 2i's rule): read_trust gives None, so what the
  trust admits is not known. The edges its last readable trust gave stay, not evaluated and
  marked; with none, no edge is written, and the role's trust_error opens POST-IAM-007.

A subject value that names a repository the model holds, in a form that repository's tokens
do not carry, admits nothing of it (slice 6k): it makes no edge, and dead_trust() lists it.
The check is slice 6e's for an Entra ID application's federated credentials (federation.py),
which calls dead() here too. A value of StringLike is the check's only when the text before
its first wildcard holds the whole repository segment and the colon after it, so it names one
repository.
"""

import re

from .policy import _list, _strings, _wildcard, action_matches
from .schema import CHILD_PARTS, PART_ATTRS, not_known

ISSUER = "token.actions.githubusercontent.com"
HANDLED = ("StringEquals", "StringLike")
WEB_IDENTITY = "sts:AssumeRoleWithWebIdentity"
OPEN, NOT_EVALUATED, CLOSED = "open", "not evaluated", "closed"
GATE_ORDER = (OPEN, NOT_EVALUATED, CLOSED)
WILDCARDS = "*?"
DIGITS = "0123456789"
# Characters git refuses in a ref name, so no branch or tag of a sub claim holds one.
NOT_IN_REFS = set(" ~^:?*[\\")
# A repository segment in the immutable form, up to the colon after it.
ID_SEGMENT = re.compile(r"repo:([^@/]*)@([0-9]+)/([^@/]*)@([0-9]+):")
# How much of a repository's name and of a role's ARN a gate's text holds. GitHub allows 140
# characters in OWNER/NAME and IAM about 600 in a role's ARN; an export can hold more.
NAME_LIMIT, ARN_LIMIT = 300, 700


def _provider(arn):
    """The GitHub issuer path of a Federated principal ARN, or None for another provider."""
    if not isinstance(arn, str) or ":oidc-provider/" not in arn:
        return None
    path = arn.split(":oidc-provider/", 1)[1]
    # GitHub Enterprise Cloud can give an enterprise its own issuer below the same host.
    return path if path == ISSUER or path.startswith(ISSUER + "/") else None


def read_trust(doc):
    """The statements of a trust policy that concern the GitHub provider, in a form the
    linker reads. Each is {"statement", "effect", "groups", "not_evaluated"}: groups is a
    list of [operator, values] on the sub key, all of which must hold (each holds when one
    of its values matches); None when no condition on sub was read, so any subject holds.

    None when the trust policy cannot be read, as slice 2i's IRSA reader (policy.py) says
    for the same shapes: a document that is not an object, a Statement missing or not an
    object or a list, a statement that is not an object; and, in a statement for the
    GitHub provider that is not a Deny, an Action that is not a string or a list of
    strings (or neither Action nor NotAction), an Effect other than Allow or Deny on a
    statement that may allow sts:AssumeRoleWithWebIdentity, or, in an Allow statement that
    allows it, a Condition or an operator block that is not an object or a sub value that
    is not a string or a list of strings. So is an Allow statement for every principal that
    may allow it: it may admit GitHub's tokens, and the reader handles only a Federated
    principal. Each of these also gives the IRSA reader's trust_error, so POST-IAM-007
    shows the role."""
    if not isinstance(doc, dict) or not isinstance(doc.get("Statement"), (dict, list)):
        return None
    sts = [doc["Statement"]] if isinstance(doc["Statement"], dict) else doc["Statement"]
    if not all(isinstance(st, dict) for st in sts):
        return None
    out, anyone = [], []
    for n, st in enumerate(sts):
        principal = st.get("Principal")
        federated = principal.get("Federated") if isinstance(principal, dict) else None
        named = federated if isinstance(federated, list) else [federated]
        providers = [p for p in (_provider(a) for a in named) if p]
        where = f"trust statement {n}"
        effect = st.get("Effect")
        if not providers:
            if _wildcard(principal) and effect != "Deny" and (not _strings(st.get("Action")) or _may_allow(st)):
                # As slice 2i reads it: a wildcard principal may admit GitHub's tokens, and
                # the reader handles only a Federated principal.
                return None
            if effect != "Allow" and _every_principal(st):
                # A Deny for every principal applies to GitHub's tokens too.
                anyone.append({"statement": n, "effect": str(effect)[:20], "groups": None,
                               "not_evaluated": [f"{where}: a {str(effect)[:20]} statement for every principal,"
                                                 " the GitHub provider included, was not evaluated; nothing was"
                                                 " subtracted"]})
            continue
        if effect != "Deny" and not (_strings(st.get("Action")) or ("NotAction" in st and "Action" not in st)):
            return None
        if effect not in ("Allow", "Deny") and _may_allow(st):
            return None
        if effect != "Allow":
            out.append({"statement": n, "effect": str(effect)[:20], "groups": None,
                        "not_evaluated": [f"{where}: a {str(effect)[:20]} statement for the GitHub provider was not"
                                          " evaluated; nothing was subtracted"]})
            continue
        notes = []
        if "NotAction" in st and "Action" not in st:
            notes.append(f"{where}: NotAction not evaluated")
        elif not _may_allow(st):
            continue
        groups, subs = [], {f"{p.lower()}:sub" for p in providers}
        auds = {f"{p.lower()}:aud" for p in providers}
        condition = st.get("Condition", {})
        if not isinstance(condition, dict):
            return None
        for op, block in sorted(condition.items(), key=lambda kv: str(kv[0])):
            if not isinstance(block, dict):
                return None
            for key, value in sorted(block.items(), key=lambda kv: str(kv[0])):
                k = str(key).lower()
                if k in auds:
                    # Any workflow can ask for a token with any audience, so aud does not
                    # narrow which workflow can take the role.
                    continue
                if k in subs and op in HANDLED and _strings(value) and _list(value):
                    groups.append([op, sorted(set(_list(value)))])
                elif str(key).endswith(":sub") and not _strings(value):
                    # The IRSA reader cannot read it either (it reads the key in this case only).
                    return None
                else:
                    notes.append(f"{where}: condition {str(op)[:60]} on {str(key)[:120]} not evaluated")
        # Slice 6k's finding names the statement's Sid; a statement without one keeps the form it had.
        sid = {"sid": st["Sid"]} if isinstance(st.get("Sid"), str) else {}
        out.append({"statement": n, "effect": "Allow", "groups": groups or None,
                    "not_evaluated": sorted(notes), **sid})
    # Only a trust that names the GitHub provider is a GitHub trust.
    return sorted(out + anyone, key=lambda s: s["statement"]) if out else []


def _may_allow(st):
    """Whether a statement's actions may take in sts:AssumeRoleWithWebIdentity: an Action
    that matches it, or a NotAction, which is not evaluated."""
    if "NotAction" in st and "Action" not in st:
        return True
    action = st.get("Action")
    return _strings(action) and any(action_matches(a, WEB_IDENTITY) for a in _list(action))


def _every_principal(st):
    """Whether a statement names every principal: "*", {"AWS": "*"} and the like, or NotPrincipal."""
    principal = st.get("Principal")
    if "NotPrincipal" in st or principal == "*":
        return True
    return isinstance(principal, dict) and any(v == "*" or (isinstance(v, list) and "*" in v)
                                               for v in principal.values())


# --- matching one subject pattern -------------------------------------------------------------

def _close(pattern, states, literal):
    """Add the positions after each * a state stands on, since * can match nothing."""
    out, todo = set(states), list(states)
    while todo and not literal:
        i = todo.pop()
        if i < len(pattern) and pattern[i] == "*" and i + 1 not in out:
            out.add(i + 1)
            todo.append(i + 1)
    return frozenset(out)


def _read(pattern, states, text, literal, fold=False):
    """The positions in pattern reachable after reading text from the given positions."""
    for c in text:
        if not states:
            break
        nxt = set()
        for i in states:
            if i >= len(pattern):
                continue
            p = pattern[i]
            if not literal and p == "*":
                nxt.add(i)
            elif (not literal and p == "?") or p == c or (fold and p.lower() == c.lower()):
                nxt.add(i + 1)
        states = _close(pattern, nxt, literal)
    return states


class Subject:
    """One value of a sub condition. StringEquals reads * and ? as themselves."""

    def __init__(self, op, value):
        self.op, self.value = op, value
        self.literal = op == "StringEquals" or not any(c in value for c in WILDCARDS)
        self.text = f"{op}:{value[:200]}"

    def start(self):
        return _close(self.value, {0}, self.literal)

    def read(self, states, text, fold=False):
        return _read(self.value, states, text, self.literal, fold)

    def read_id(self, states):
        """The positions reachable after reading an ID that is not known: one digit or more."""
        out, todo = set(), set(states)
        while todo:
            nxt = set()
            for d in DIGITS:
                nxt |= self.read(todo, d)
            todo = nxt - out
            out |= nxt
        return frozenset(out)

    def accepts(self, states):
        return len(self.value) in states

    def universal(self, states):
        """Whether every continuation matches: a state from which only * remain."""
        return not self.literal and any(i < len(self.value) and set(self.value[i:]) == {"*"} for i in states)

    def names(self, states):
        """The names a state set can still match: None when a wildcard is left, else the
        literal texts that remain. A name in a sub claim holds no colon (git refuses one in
        a ref, and the claim uses it as a separator), so a state that needs one names nothing."""
        rests = {self.value[i:] for i in states}
        rests = {r for r in rests if r and ":" not in r}
        if not self.literal and any(any(c in r for c in WILDCARDS) for r in rests):
            return None
        return rests

    def refs(self, states):
        """As names, for a branch or a tag: a literal name git would refuse names nothing."""
        rests = self.names(states)
        return None if rests is None else {r for r in rests if r.isprintable() and not set(r) & NOT_IN_REFS}


def _first_wildcard(value):
    hits = [value.find(c) for c in WILDCARDS if c in value]
    return min(hits) if hits else None


def custom_form(subject):
    """Whether a subject cannot be a claim of GitHub's default template for any repository:
    it may come from a customized subject template, which the export does not read."""
    if subject.literal:
        owner, slash, rest = subject.value[len("repo:"):].partition("/")
        name, colon, trigger = rest.partition(":")
        return not (subject.value.lower().startswith("repo:") and owner and slash and name and colon and trigger)
    return not subject.read(subject.start(), "repo:", fold=True)


# --- what one subject admits for one repository -------------------------------------------------

def form_known(attrs):
    """Whether the last snapshot read the repository's subject form (slice 3b): its
    sub_claim_prefix, in the name form or the immutable form."""
    return (not not_known("repository", "oidc_immutable_subject", attrs)
            and isinstance(attrs.get("oidc_subject_prefix"), str))


def after_repository(subject, attrs, fold=False):
    """The positions of a subject after the repository segment of a claim of this
    repository, and the colon after it. A known form reads its sub_claim_prefix, IDs
    included. A form not read reads both: repo:OWNER/NAME, and repo:OWNER@ID/NAME@ID with
    any IDs."""
    if form_known(attrs):
        return subject.read(subject.start(), attrs["oidc_subject_prefix"] + ":", fold)
    full = attrs["name"]
    owner, _, name = full.partition("/")
    ids = subject.read_id(subject.read(subject.start(), f"repo:{owner}@", fold))
    ids = subject.read_id(subject.read(ids, f"/{name}@", fold))
    return frozenset(subject.read(subject.start(), f"repo:{full}:", fold)) | frozenset(subject.read(ids, ":", fold))


def _unread(attrs, part):
    """Whether the last snapshot did not read this part of the repository's export. A
    repository with no list of unread parts (written before slice 3b) counts as not read."""
    unread = attrs.get("unread_parts")
    return not isinstance(unread, list) or part in unread


def _checks_gate(repo):
    """The gate of the default branch: closed only while a status check is required on it,
    by an answer the last snapshot read."""
    attrs = repo["attrs"]
    checks = attrs.get("default_branch_checks")
    if any(_unread(attrs, p) for p in PART_ATTRS[("repository", "default_branch_checks")]):
        # The collector keeps the last answer when a part fails (slice 3b): it is not current.
        return NOT_EVALUATED, ("its ruleset rules or branch protection could not be read in the last snapshot,"
                               " so whether a status check is required on it was not read")
    if checks == "required":
        return CLOSED, "a status check is required on it"
    if checks == "none":
        return OPEN, "no ruleset or branch protection requires a status check on it"
    return NOT_EVALUATED, "whether a status check is required on it was not read"


def _environment_gate(name, repo, environments):
    """The gate of an environment named in full, and why: closed only for an environment
    the last snapshot read that requires a reviewer or lets only protected branches deploy.
    A value the collector could not read is None (slice 3b)."""
    if _unread(repo["attrs"], CHILD_PARTS["environment"]):
        return NOT_EVALUATED, "the environments of the repository could not be read in the last snapshot"
    # GitHub compares environment names without letter case.
    env = next((e["attrs"] for e in environments if str(e["attrs"].get("name")).lower() == name.lower()), None)
    if env is None:
        return OPEN, ("the repository has no environment of that name, and a workflow that names an environment"
                      " that does not exist creates it with no protection rules")
    # An environment kept from an earlier read is not current; its repository says so above.
    rules, protected, custom = (env.get(k) for k in ("protection_rule_types", "protected_branches_only",
                                                     "custom_branch_policies"))
    if rules is not None and "required_reviewers" in rules:
        return CLOSED, "it requires a reviewer to approve each deployment"
    if protected is True:
        return CLOSED, "only protected branches can deploy to it"
    if custom is True:
        return NOT_EVALUATED, ("only the branches its custom deployment branch policies name can deploy to it, and"
                               " those policies are not in the GitHub export")
    if rules is None or protected is None or custom is None:
        return NOT_EVALUATED, "its protection rules or its deployment branch policy could not be read"
    return OPEN, "it requires no reviewer and lets every branch deploy"


def admitted(subject, repo, environments=()):
    """What one subject admits of one repository: a list of {"trigger", "ref", "gate",
    "text", "wildcard"}, empty when it admits nothing of it. text is the reason when the
    gate is open and the note otherwise; wildcard names what a wildcard let in, if any.
    environments are the repository's environment entities."""
    # The names in a text are cut, so the words after them (why the gate is what it is)
    # stay inside the note that findings shows (render.NOTE_LIMIT).
    full = repo["attrs"]["name"][:NAME_LIMIT]
    branch = repo["attrs"].get("default_branch")
    shown = None if branch is None else branch[:200]
    states = after_repository(subject, repo["attrs"])
    folded = False
    if not states:
        states = after_repository(subject, repo["attrs"], fold=True)
        folded = bool(states)
    if not states:
        return []
    unknown_form = not form_known(repo["attrs"])
    out, by = [], f"the trust subject {subject.text}"
    case = (f"; it names {full} in another letter case, and whether GitHub's sub claim matches it was not"
            " evaluated") if folded else ""

    def add(trigger, ref, gate, text, wildcard=None, caveat=None):
        # A subject matched in a form the repository may not use, or in another letter
        # case, may admit nothing: open is not known.
        gate = NOT_EVALUATED if (folded or unknown_form) and gate == OPEN else gate
        out.append({"trigger": trigger, "ref": ref, "gate": gate, "text": text + case, "wildcard": wildcard,
                    "caveat": gate == NOT_EVALUATED if caveat is None else caveat})

    if subject.universal(states):
        add("any", None, OPEN, f"{by} admits every workflow of {full}, pull requests and every branch included",
            "every workflow")
        return out
    if subject.accepts(subject.read(states, "pull_request")):
        add("pull_request", None, OPEN, f"{by} admits pull request workflows of {full}")
    heads = subject.read(states, "ref:refs/heads/")
    names = subject.refs(heads)
    if subject.universal(heads):
        add("branch", None, OPEN, f"{by} admits any branch of {full}", "any branch")
    elif names is None or names:
        if branch is None:
            add("branch", None, NOT_EVALUATED, f"{by} admits a branch of {full}, whose default branch is not known")
        else:
            if subject.accepts(subject.read(heads, branch)):
                gate, why = _checks_gate(repo)
                add("branch", branch, gate, f"{by} admits {shown}, the default branch of {full}, and {why}")
            if names is None:
                add("branch", None, NOT_EVALUATED, f"{by} admits branches of {full} other than {shown}; the"
                    " protection of a branch other than the default branch is not in the GitHub export", "branches")
            for name in sorted(n for n in names or () if n != branch):
                add("branch", name, NOT_EVALUATED, f"{by} admits the branch {name[:200]} of {full}; the protection"
                    " of a branch other than the default branch is not in the GitHub export")
    tags = subject.read(states, "ref:refs/tags/")
    names = subject.refs(tags)
    if names is None:
        add("tag", None, NOT_EVALUATED, f"{by} admits tags of {full} that a wildcard names; who may push a tag is"
            " not in the GitHub export", "tags")
    for name in sorted(names or set()):
        add("tag", name, NOT_EVALUATED, f"{by} admits the tag {name[:200]} of {full}; who may push a tag is not in"
            " the GitHub export")
    envs = subject.read(states, "environment:")
    names = subject.names(envs)
    if names is None:
        add("environment", None, NOT_EVALUATED, f"{by} admits environments of {full} that a wildcard names; which"
            " of them it admits was not evaluated, and a workflow that names an environment that does not exist"
            " creates it with no protection rules", "environments")
    for name in sorted(names or set()):
        gate, why = _environment_gate(name, repo, environments)
        add("environment", name, gate, f"{by} admits the environment {name[:200]} of {full}, and {why}")
    if not out and _more_claims(subject, states):
        add("other", None, NOT_EVALUATED, f"{by} names {full} in a form the collector does not read")
    return out


REFS = ("ref:refs/heads/", "ref:refs/tags/")


def _more_claims(subject, states):
    """Whether a subject that names a repository, but none of the default template's four
    forms of it, may match a claim of a customized subject template, which adds claims after
    a colon (such as repo:O/N:ref:refs/heads/main:job_workflow_ref:...). It may once the
    pattern itself has read the colon after the repository name, not a wildcard across it,
    unless what follows is a branch or a tag with no colon after it: git refuses that name,
    so no template gives it."""
    for i in states:
        if subject.value[i - 1:i] != ":":
            continue
        rest = subject.value[i:]
        ref = next((r for r in REFS if rest.startswith(r)), None)
        if ref is None or ":" in rest[len(ref):]:
            return True
    return False


def wildcards(subject, owner):
    """What a wildcard in the repository part of one subject lets in besides the repository."""
    k = None if subject.literal else _first_wildcard(subject.value)
    if k is None:
        return []
    head = subject.value[:k].lower()
    if len(head) <= len("repo:") or "/" not in head[len("repo:"):]:
        return [f"repositories of other owners ({subject.text})"]
    if ":" not in head[len("repo:") + len(owner) + 1:]:
        return [f"other repositories of {owner} ({subject.text})"]
    return []


# --- the edge from one repository to one role -------------------------------------------------

def edge(trust, repo, environments=()):
    """The attrs of the deploys_to edge from a repository to a role with this GitHub trust,
    or None when the trust admits nothing of the repository. environments are the
    repository's environment entities."""
    full = repo["attrs"]["name"]
    owner = full.split("/", 1)[0]
    # A text that puts the name before its own words cuts the name, as admitted() does, so the
    # words stay inside the note that findings shows (render.NOTE_LIMIT).
    cut_name = full[:NAME_LIMIT]
    found, subjects, marks, wild = [], set(), set(), set()
    denied = [n for s in trust if s["effect"] != "Allow" for n in s["not_evaluated"]]
    for st in trust:
        if st["effect"] != "Allow":
            continue
        if st["groups"] is None:
            hits = [{"trigger": "any", "ref": None, "gate": OPEN, "wildcard": None, "caveat": False,
                     "text": f"trust statement {st['statement']} reads no condition on the sub claim, so it admits"
                             f" every workflow of every repository, {cut_name} included"}]
            subjects.add(f"trust statement {st['statement']}")
            wild.add(f"repositories of any owner (trust statement {st['statement']})")
        else:
            hits = None
            for op, values in st["groups"]:
                group = []
                for v in values:
                    subject = Subject(op, v)
                    got = admitted(subject, repo, environments)
                    if not got and custom_form(subject):
                        got = [{"trigger": "other", "ref": None, "gate": NOT_EVALUATED, "wildcard": None, "caveat": True,
                                "text": f"the trust subject {subject.text} is not in the form of GitHub's default"
                                        " subject template, so which repositories it admits was not evaluated"}]
                    if got:
                        group += got
                        subjects.add(subject.text)
                        wild.update(wildcards(subject, owner))
                        wild.update(f"{g['wildcard']} of {full} ({subject.text})" for g in got if g["wildcard"])
                # Every group must hold. Each is read on its own and the first is kept, so the
                # edge can admit more than the trust does, never less.
                if not group:
                    hits = None
                    break
                hits = group if hits is None else hits
            if hits is None:
                continue
            if len(st["groups"]) > 1:
                marks.add(f"trust statement {st['statement']}: {len(st['groups'])} conditions on the sub claim were"
                          " read one at a time, so the edge may admit more than the trust does")
        narrowed = st["not_evaluated"] + denied
        for h in hits:
            # A condition not evaluated, or a Deny, can only narrow what the trust admits: it
            # may close what reads as open, so open is not known.
            if narrowed and h["gate"] == OPEN:
                h = {**h, "gate": NOT_EVALUATED, "caveat": True}
            found.append(h)
        marks.update(narrowed)
    if not found:
        return None
    if not form_known(repo["attrs"]):
        marks.add(f"the repository's subject form was not read, so each trust subject was matched against both"
                  f" forms of {cut_name}, with any IDs")
    gate = min((h["gate"] for h in found), key=GATE_ORDER.index)
    return {"via": "github-oidc", "gate": gate, "subjects": sorted(subjects), "wildcards": sorted(wild),
            "triggers": [{"trigger": t, "ref": r or None, "gate": g}
                         for t, r, g in sorted({(h["trigger"], h["ref"] or "", h["gate"]) for h in found})],
            "reasons": sorted({h["text"] for h in found if h["gate"] == OPEN}),
            "closed_by": sorted({h["text"] for h in found if h["gate"] == CLOSED}),
            "not_evaluated": sorted({h["text"] for h in found if h["caveat"]} | marks)}


def unread(attrs, arn):
    """The attrs of an edge kept from a trust policy that can no longer be read: what the
    trust admits is not known, so the gate and each trigger are not evaluated, and the edge
    says why."""
    note = (f"trust policy of {str(arn)[:ARN_LIMIT]} could not be read; this edge is the one its last readable"
            " trust gave")
    return {**attrs, "gate": NOT_EVALUATED, "reasons": [], "closed_by": [],
            "triggers": [{**t, "gate": NOT_EVALUATED} for t in attrs.get("triggers") or []],
            "not_evaluated": sorted(set(attrs.get("not_evaluated") or []) | {note})}


def _held(head, repos):
    """Whether a subject's text up to its first wildcard names a repository the model holds:
    in the name form, whatever form the repository uses (a subject in a form it does not use
    admits nothing of it), or by the prefix of the form it uses, IDs included. The same match
    as the edge's: a name the model holds may hold a colon."""
    h = head.lower()
    return any(h.startswith(f"repo:{a['name'].lower()}:")
               or (form_known(a) and h.startswith(a["oidc_subject_prefix"].lower() + ":")) for a in repos)


def outside(trust, repos, accounts):
    """What a role's GitHub trust admits that the model does not hold: a repository the
    GitHub model lacks, one whose name it holds with other IDs (a name used again), the
    repositories of an account it does not hold or of other owners, or a subject in a form
    the collector does not read. repos are the attrs of the repositories the model holds;
    accounts are lowercase logins."""
    out = set()
    # The owner IDs that the subject forms the model read give, per lowercase login.
    owner_ids = {}
    for a in repos:
        m = ID_SEGMENT.fullmatch(a["oidc_subject_prefix"] + ":") if form_known(a) else None
        if m:
            owner_ids.setdefault(m.group(1).lower(), set()).add(m.group(2))
    for st in trust:
        if st["effect"] != "Allow":
            continue
        if st["groups"] is None:
            out.add(f"repositories of any owner (trust statement {st['statement']} reads no condition on the"
                    " sub claim)")
            continue
        for op, values in st["groups"]:
            for v in values:
                subject = Subject(op, v)
                if custom_form(subject):
                    out.add(f"subjects in a form the collector does not read ({subject.text})")
                    continue
                k = None if subject.literal else _first_wildcard(v)
                head = v if k is None else v[:k]
                if _held(head, repos):
                    continue
                # The leading repo: is read in any letter case, as _held and the edge read it.
                m = ID_SEGMENT.match(head[:5].lower() + head[5:])
                same = [a for a in repos if m and a["name"].lower() == f"{m.group(1)}/{m.group(3)}".lower()]
                if same:
                    a = same[0]
                    if form_known(a) and a["oidc_immutable_subject"] is True:
                        out.add(f"{m.group(1)[:100]}/{m.group(3)[:100]} with the owner ID {m.group(2)[:20]} and the"
                                f" repository ID {m.group(4)[:20]}, a repository the GitHub model does not hold: the"
                                f" IDs differ from those of {a['oidc_subject_prefix'][:160]}, so the name may have"
                                f" been used again ({subject.text})")
                    # Else the model holds it in the name form, and GitHub issues it no claim
                    # in this form.
                    continue
                owner, slash, rest = head[len("repo:"):].partition("/")
                if len(head) <= len("repo:") or not slash:
                    out.add(f"repositories of other owners ({subject.text})")
                    continue
                name, colon, _ = rest.partition(":")
                login, at, oid = owner.partition("@")
                if colon:
                    out.add(f"{owner[:100]}/{name[:100]}, a repository the GitHub model does not hold ({subject.text})")
                elif login.lower() not in accounts:
                    out.add(f"repositories of {owner[:100]}, an account the GitHub model does not hold"
                            f" ({subject.text})")
                elif at and login.lower() in owner_ids and oid not in owner_ids[login.lower()]:
                    out.add(f"repositories of {owner[:100]}, an account the GitHub model does not hold: the owner ID"
                            f" differs from that of {login[:100]} in the subject forms read, so the name may have"
                            f" been used again ({subject.text})")
    return sorted(out)


# --- a subject that no token of the repository it names can match (slices 6e and 6k) ----------------

VALUE_LIMIT = 200  # how much of a value a dead subject's words quote


def cut(value, limit=VALUE_LIMIT):
    return value[:limit] if isinstance(value, str) else repr(value)[:limit]


def quoted(value, limit=VALUE_LIMIT):
    """cut in quotes, as repr writes it, cut again to the limit and the two quotes. repr writes
    a character that is not printable as an escape of up to ten characters, so a value cut only
    before repr can still push the words after it out of the note that findings shows
    (render.NOTE_LIMIT; the review of slice 6e)."""
    return repr(cut(value, limit))[:limit + 2]


def segment(subject, name):
    """The repository segment of a subject in GitHub's default form that names this repository
    by its name, in any letter case, and the form it is in; or None. In both forms the leading
    repo: is read in any letter case too, as the edge reads it (the review of slice 6e). The
    name form is matched as _held matches it: a name the model holds may hold a colon."""
    m = ID_SEGMENT.match("repo:" + subject[5:]) if subject[:5].lower() == "repo:" else None
    if m:
        return (subject[:m.end() - 1], "ID") if f"{m.group(1)}/{m.group(3)}".lower() == name.lower() else None
    head = f"repo:{name}"
    return (subject[:len(head)], "name") if subject.lower().startswith(head.lower() + ":") else None


def named_head(subject):
    """The text of a subject before its first wildcard: all of it when it holds none."""
    k = None if subject.literal else _first_wildcard(subject.value)
    return subject.value if k is None else subject.value[:k]


def may_be_dead(subject):
    """Whether a subject in GitHub's default form names one repository: the text before its
    first wildcard holds a repository segment, in the name form or the ID form, and the colon
    after it. Only such a subject can be dead; repo:OWNER/NAME:* can, repo:OWNER/* cannot. A
    subject that is not in the custom form reads repo: first, so the text after it is the
    segment (in the ID form, OWNER@ID/NAME@ID)."""
    if custom_form(subject):
        return False
    owner, slash, rest = named_head(subject)[len("repo:"):].partition("/")
    name, colon, _ = rest.partition(":")
    return bool(owner and slash and name and colon)


def dead(entries, repos, accounts, verb):
    """The subjects that no token of the repository they name can match, as the words a finding
    shows; None when that is not known. entries are (label, Subject) pairs, each label the words
    before "names"; verb is what a workflow cannot do with the subject. repos are the attrs of
    the repositories the model holds; accounts are lowercase logins.

    A subject is listed when it may be dead (may_be_dead), names a repository the model holds by
    its name (in the text before its first wildcard, as may_be_dead holds), and cannot read the
    repository segment of that repository's sub claim, in its own letter case or in another
    (after_repository, which the edge reads too): so a listed subject makes no edge to that
    repository. One that names a repository the model does not hold is not this check's:
    outside() names it.

    Not known (None): a subject could be dead and the model holds no GitHub account, so GitHub
    never ran; or a subject names a repository whose subject form the last snapshot did not
    read. One such subject makes the whole list not known, a dead one beside it included: a
    list that may be short is not written as a list."""
    out = set()
    for label, subject in entries:
        if not may_be_dead(subject):
            continue
        if not accounts:
            return None
        for a in repos:
            found = segment(subject.value, a["name"])
            if found is None:
                continue
            if not form_known(a):
                return None
            if after_repository(subject, a) or after_repository(subject, a, fold=True):
                continue
            uses = "ID" if a["oidc_immutable_subject"] is True else "name"
            out.add(f"{label} names {cut(a['name'])} as {quoted(found[0])}, in the {found[1]} form; the tokens of"
                    f" that repository carry {quoted(a['oidc_subject_prefix'])}, in the {uses} form, so no workflow"
                    f" can {verb} with it today")
    return sorted(out)


def dead_trust(trust, repos, accounts):
    """The subject values of a role's GitHub trust that no token of the repository they name
    can match (slice 6k), as the words a finding shows; None when that is not known: the trust
    policy could not be read, or dead() says so. Only the values of an Allow statement's
    conditions on the sub key that read_trust reads (StringEquals and StringLike) are this
    check's: read_trust keeps no condition of a Deny statement, and gives a statement with no
    condition on sub, or only with an operator it does not read, groups None. Each is read as
    the edge reads it, and is not listed here. Each value is checked on its own, so a statement
    lists every dead value, beside one that admits."""
    if trust is None:
        return None
    entries = []
    for st in trust:
        if st["groups"] is None:
            continue
        # read_trust keeps a Sid only when it is text.
        sid = f" ({quoted(st['sid'])})" if "sid" in st else ""
        for op, values in st["groups"]:
            entries += [(f"trust statement {st['statement']}{sid} holds the {op} value {quoted(v)}, which",
                         Subject(op, v)) for v in values]
    return dead(entries, repos, accounts, "take the role")
