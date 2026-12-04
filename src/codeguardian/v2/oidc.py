"""GitHub Actions OIDC: which repositories, and which of their workflows, an IAM role's
trust policy lets take the role.

A workflow job can ask GitHub for a token whose sub claim names its repository and what
ran it. With GitHub's default subject template the claim has one of four forms:

    repo:OWNER/NAME:ref:refs/heads/BRANCH     a branch, when the job names no environment
    repo:OWNER/NAME:ref:refs/tags/TAG         a tag, when the job names no environment
    repo:OWNER/NAME:environment:NAME          a job that names an environment
    repo:OWNER/NAME:pull_request              a pull request, when the job names no environment

AWS lets the job take the role when an Allow statement of the trust policy names the
provider token.actions.githubusercontent.com as a Federated principal, allows
sts:AssumeRoleWithWebIdentity, and its conditions hold. This module reads the conditions
on the provider's sub key with StringEquals and StringLike (the wildcards * and ?), and
works out, per repository the model holds, what the trust admits and whether a required
status check holds it back. That answer is the edge's gate:

- open: the trust admits pull requests, any branch, or the default branch while no
  ruleset or branch protection requires a status check on it.
- not evaluated: the trust admits something whose protection the model does not hold: a
  branch other than the default branch, a tag, an environment named by a wildcard, the
  default branch when its checks could not be read, or a subject in another form.
- closed: the trust admits only the default branch while a status check is required on
  it, or an environment named in full. The plan takes a named environment as protected;
  its protection rules are not in the GitHub export, and the edge says so.

What it does not read, and how each shows instead of a silent deny:
- Another operator on the sub key, another condition key, a Deny statement (for the GitHub
  provider or for every principal), NotAction: each can only narrow what the trust admits,
  so the edge keeps what the conditions read admit and says what was not evaluated, and an
  open gate becomes not evaluated.
- A subject in another form (a customized subject template): the trust may admit any
  repository, so every repository gets an edge marked not evaluated. A subject that names
  one repository and goes on past the default forms (more claims after a colon) marks that
  repository's edge.
- A trust policy that cannot be decoded reads as no GitHub trust (an open design choice
  in the plan, shared with IRSA).
"""

from .policy import _list, action_matches

ISSUER = "token.actions.githubusercontent.com"
HANDLED = ("StringEquals", "StringLike")
OPEN, NOT_EVALUATED, CLOSED = "open", "not evaluated", "closed"
GATE_ORDER = (OPEN, NOT_EVALUATED, CLOSED)
WILDCARDS = "*?"
# Characters git refuses in a ref name, so no branch or tag of a sub claim holds one.
NOT_IN_REFS = set(" ~^:?*[\\")


def statements(doc):
    st = doc.get("Statement", [])
    return [st] if isinstance(st, dict) else list(st)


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
    of its values matches); None when no condition on sub was read, so any subject holds."""
    out, anyone = [], []
    for n, st in enumerate(statements(doc if isinstance(doc, dict) else {})):
        if not isinstance(st, dict):
            continue
        principal = st.get("Principal")
        federated = principal.get("Federated") if isinstance(principal, dict) else None
        providers = [p for p in (_provider(a) for a in _list(federated) if isinstance(a, str)) if p]
        where = f"trust statement {n}"
        effect = st.get("Effect")
        if not providers:
            # A Deny for every principal applies to GitHub's tokens too.
            if effect != "Allow" and _every_principal(st):
                anyone.append({"statement": n, "effect": str(effect)[:20], "groups": None,
                               "not_evaluated": [f"{where}: a {str(effect)[:20]} statement for every principal,"
                                                 " the GitHub provider included, was not evaluated; nothing was"
                                                 " subtracted"]})
            continue
        if effect != "Allow":
            out.append({"statement": n, "effect": str(effect)[:20], "groups": None,
                        "not_evaluated": [f"{where}: a {str(effect)[:20]} statement for the GitHub provider was not"
                                          " evaluated; nothing was subtracted"]})
            continue
        notes = []
        if "NotAction" in st:
            notes.append(f"{where}: NotAction not evaluated")
        elif not any(isinstance(a, str) and action_matches(a, "sts:AssumeRoleWithWebIdentity")
                     for a in _list(st.get("Action"))):
            continue
        groups, subs = [], {f"{p.lower()}:sub" for p in providers}
        auds = {f"{p.lower()}:aud" for p in providers}
        condition = st.get("Condition", {})
        if not isinstance(condition, dict):
            notes.append(f"{where}: a Condition that is not an object was not evaluated")
            condition = {}
        for op, block in sorted(condition.items(), key=lambda kv: str(kv[0])):
            if not isinstance(block, dict):
                notes.append(f"{where}: condition {str(op)[:60]} is not an object; not evaluated")
                continue
            for key, value in sorted(block.items(), key=lambda kv: str(kv[0])):
                k = str(key).lower()
                if k in auds:
                    # Any workflow can ask for a token with any audience, so aud does not
                    # narrow which workflow can take the role.
                    continue
                values = _list(value) if isinstance(value, (str, list)) else None
                if k in subs and op in HANDLED and values and all(isinstance(v, str) for v in values):
                    groups.append([op, sorted(set(values))])
                else:
                    notes.append(f"{where}: condition {str(op)[:60]} on {str(key)[:120]} not evaluated")
        out.append({"statement": n, "effect": "Allow", "groups": groups or None, "not_evaluated": sorted(notes)})
    # Only a trust that names the GitHub provider is a GitHub trust.
    return sorted(out + anyone, key=lambda s: s["statement"]) if out else []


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

def _checks_gate(repo):
    """The gate of the default branch: closed only while a status check is required on it."""
    checks = repo["attrs"].get("default_branch_checks")
    if checks == "required":
        return CLOSED, "a status check is required on it"
    if checks == "none":
        return OPEN, "no ruleset or branch protection requires a status check on it"
    return NOT_EVALUATED, "whether a status check is required on it was not read"


def admitted(subject, repo):
    """What one subject admits of one repository: a list of {"trigger", "ref", "gate",
    "text", "wildcard"}, empty when it admits nothing of it. text is the reason when the
    gate is open and the note otherwise; wildcard names what a wildcard let in, if any."""
    full = repo["attrs"]["name"]
    branch = repo["attrs"].get("default_branch")
    prefix = f"repo:{full}:"
    states = subject.read(subject.start(), prefix)
    folded = False
    if not states:
        states = subject.read(subject.start(), prefix, fold=True)
        folded = bool(states)
    if not states:
        return []
    out, by = [], f"the trust subject {subject.text}"
    case = (f"; it names {full} in another letter case, and whether GitHub's sub claim matches it was not"
            " evaluated") if folded else ""

    def add(trigger, ref, gate, text, wildcard=None, caveat=None):
        gate = NOT_EVALUATED if folded and gate == OPEN else gate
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
                add("branch", branch, gate, f"{by} admits {branch}, the default branch of {full}, and {why}")
            if names is None:
                add("branch", None, NOT_EVALUATED, f"{by} admits branches of {full} other than {branch}; the"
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
        add("environment", None, NOT_EVALUATED, f"{by} admits environments of {full} that a wildcard names; their"
            " protection rules are not in the GitHub export, and a workflow that names an environment that does"
            " not exist creates it", "environments")
    for name in sorted(names or set()):
        add("environment", name, CLOSED, f"{by} admits the environment {name[:200]} of {full}, taken as protected;"
            " its protection rules are not in the GitHub export", caveat=True)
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

def edge(trust, repo):
    """The attrs of the deploys_to edge from a repository to a role with this GitHub trust,
    or None when the trust admits nothing of the repository."""
    full = repo["attrs"]["name"]
    owner = full.split("/", 1)[0]
    found, subjects, marks, wild = [], set(), set(), set()
    denied = [n for s in trust if s["effect"] != "Allow" for n in s["not_evaluated"]]
    for st in trust:
        if st["effect"] != "Allow":
            continue
        if st["groups"] is None:
            hits = [{"trigger": "any", "ref": None, "gate": OPEN, "wildcard": None, "caveat": False,
                     "text": f"trust statement {st['statement']} reads no condition on the sub claim, so it admits"
                             f" every workflow of every repository, {full} included"}]
            subjects.add(f"trust statement {st['statement']}")
            wild.add(f"repositories of any owner (trust statement {st['statement']})")
        else:
            hits = None
            for op, values in st["groups"]:
                group = []
                for v in values:
                    subject = Subject(op, v)
                    got = admitted(subject, repo)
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
    gate = min((h["gate"] for h in found), key=GATE_ORDER.index)
    return {"via": "github-oidc", "gate": gate, "subjects": sorted(subjects), "wildcards": sorted(wild),
            "triggers": [{"trigger": t, "ref": r or None, "gate": g}
                         for t, r, g in sorted({(h["trigger"], h["ref"] or "", h["gate"]) for h in found})],
            "reasons": sorted({h["text"] for h in found if h["gate"] == OPEN}),
            "not_evaluated": sorted({h["text"] for h in found if h["caveat"]} | marks)}


def outside(trust, repos, accounts):
    """What a role's GitHub trust admits that the model does not hold: a repository the
    GitHub model lacks, the repositories of an account it does not hold or of other owners,
    or a subject in a form the collector does not read. repos and accounts are lowercase."""
    out = set()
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
                # The same match as the edge's: a name the model holds may hold a colon.
                if any(head.lower().startswith(f"repo:{r}:") for r in repos):
                    continue
                owner, slash, rest = head[len("repo:"):].partition("/")
                if len(head) <= len("repo:") or not slash:
                    out.add(f"repositories of other owners ({subject.text})")
                    continue
                name, colon, _ = rest.partition(":")
                if colon:
                    out.add(f"{owner[:100]}/{name[:100]}, a repository the GitHub model does not hold ({subject.text})")
                elif not colon and owner.lower() not in accounts:
                    out.add(f"repositories of {owner[:100]}, an account the GitHub model does not hold"
                            f" ({subject.text})")
    return sorted(out)
