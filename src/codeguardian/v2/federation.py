"""Workload identity federation: which GitHub Actions workflows Microsoft Entra ID lets
sign in as an application (slice 6).

An application's federated identity credential names an issuer, a subject and an audience.
Entra ID takes a token of another identity provider for the application when the token's
iss, sub and aud claims match the three, case-sensitively (the "Workload identity
federation" page, read 2026-12-07). No wildcard is read in any of them. So a credential for
GitHub's issuer is what a trust statement with one StringEquals condition on the sub claim
is to an IAM role, and this module writes it as one: oidc.py then works out, per repository
the model holds, what the credential admits and what holds it back. The deploys_to edge
from a repository to an application carries the same attrs as the edge to a role.

What a credential says beyond that, and how each shows instead of a silent deny:
- Another issuer (a Kubernetes cluster, GitLab, GitHub Enterprise Server, a GitHub tenant
  on ghe.com, any other): not a trust of GitHub.com. The application keeps the credential
  and notes that who it admits was not evaluated.
- GitHub's issuer followed by one more path part: an enterprise can have GitHub write its
  slug into the iss claim (GitHub's OpenID Connect reference, "Customizing the issuer value
  for an enterprise", read 2026-12-07). The subject is in the same form. Whether the tokens
  of a repository carry that issuer is not in the GitHub export, and that can only narrow
  what the credential admits: it is read as an audience other than the default is, below.
- The issuer with a slash at its end: the reference's own command-line example writes
  GitHub's issuer that way, and whether Entra ID takes GitHub's tokens for it is not known.
  Both forms are read as GitHub's, so an edge can admit more than Entra ID does, never less.
- An audience other than api://AzureADTokenExchange: a workflow can ask GitHub for a token
  with any audience, so the credential still admits its subject. Which workflows ask for that
  audience is not read, and that can only narrow what the credential admits: the edge keeps
  what the subject admits, an open gate becomes not evaluated, and the edge says why.
- No subject (null, or no key): the beta reference says a credential that matches claims by
  an expression has a null subject, and GitHub is one of the issuers such a credential can
  name. The export reads v1.0, which does not give the expression, so which workflows it
  admits is not known: every repository the model holds gets an edge, not evaluated, and
  what it admits outside the model is noted. On a real tenant (2026-12-07) the v1.0 call
  listed such a credential with a null subject and no expression.
- A list of credentials that could not be read: the trust is None, as an IAM role's is when
  its trust policy cannot be read. The edges its last readable list gave stay, not evaluated
  and marked.
- A subject that names a repository the model holds, in a form that repository's tokens do
  not carry (slice 6e): it admits nothing, so it makes no edge, and dead() lists it. A
  repository's sub claim is in the name form (repo:OWNER/NAME) or in the ID form
  (repo:OWNER@ID/NAME@ID), never both (slice 3b). A credential written for the other form, or
  for other IDs, signs no workflow in today; a change of the repository's form would open it
  with no change in Entra ID. The check is in oidc.py, where slice 6k reads an IAM role's
  trust with it too.
"""

import re

from . import oidc
from .schema import NOT_EVALUATED

ISSUER = "https://" + oidc.ISSUER
ISSUERS = (ISSUER, ISSUER + "/")
# The issuer of an enterprise that has GitHub write its slug into the claim.
ENTERPRISE = re.compile(re.escape(ISSUER) + r"/([A-Za-z0-9][A-Za-z0-9-]{0,99})")
AUDIENCE = "api://AzureADTokenExchange"
NAME_LIMIT, VALUE_LIMIT = 120, 200  # a name is at most 120 characters in Entra ID
OTHER = {"trigger": "other", "ref": None, "gate": NOT_EVALUATED}


def _text(value, limit=VALUE_LIMIT):
    return oidc.cut(value, limit)


def _quoted(value, limit=VALUE_LIMIT):
    """oidc.quoted, with this module's limit (the review of slice 6e)."""
    return oidc.quoted(value, limit)


def read(credentials):
    """The GitHub trust of an application's federated credentials, in the form oidc.py reads
    (read_trust), and what the collector notes on the application. A credential with no
    subject is a statement with no groups: oidc.edge and oidc.outside pass it by, and edge()
    and outside() here read it."""
    trust, notes = [], []
    for c in credentials:
        label = f"federated credential {_quoted(c['name'], NAME_LIMIT)}"
        slug = ENTERPRISE.fullmatch(c["issuer"])
        if c["issuer"] not in ISSUERS and not slug:
            notes.append(f"{label}: its issuer {_quoted(c['issuer'])} is not the issuer of GitHub.com, so who it"
                         " admits was not evaluated")
            continue
        narrowed = []
        if slug:
            narrowed.append(f"{label}: its issuer is GitHub's for the enterprise {slug.group(1)!r}; whether the tokens"
                            " of a repository carry that issuer is not in the GitHub export")
        if c["audiences"] != [AUDIENCE]:
            narrowed.append(f"{label}: its audiences {_quoted(', '.join(c['audiences']))} are not {AUDIENCE} alone;"
                            " which workflows ask GitHub for a token with them was not evaluated")
        if c.get("subject") is None:
            blind = (f"{label} has no subject (it may match claims by an expression, which the export does not"
                     " read), so which workflows it admits was not evaluated")
            trust.append({"statement": c["name"], "effect": "Allow", "groups": [], "not_evaluated": [blind, *narrowed],
                          "outside": f"any repository ({label} has no subject)"})
            notes += [blind, *narrowed]
            continue
        trust.append({"statement": c["name"], "effect": "Allow", "groups": [["StringEquals", [c["subject"]]]],
                      "not_evaluated": narrowed})
        notes += narrowed
    return trust, notes


def _blind(trust):
    return sorted({n for st in trust if st["groups"] == [] for n in st["not_evaluated"]})


def edge(trust, repo, environments=()):
    """The attrs of the deploys_to edge from a repository to an application with this trust,
    or None when its credentials admit nothing of the repository. A credential with no subject
    may admit any workflow of any repository: the edge exists, an open gate stays open (a
    subject that was read opens it), and any other gate is not evaluated."""
    attrs, blind = oidc.edge(trust, repo, environments), _blind(trust)
    if not blind:
        return attrs
    if attrs is None:
        attrs = {"via": "github-oidc", "gate": NOT_EVALUATED, "subjects": [], "wildcards": [], "triggers": [],
                 "reasons": [], "closed_by": [], "not_evaluated": []}
    return {**attrs, "gate": oidc.OPEN if attrs["gate"] == oidc.OPEN else NOT_EVALUATED,
            "triggers": attrs["triggers"] + [t for t in (OTHER,) if t not in attrs["triggers"]],
            "not_evaluated": sorted({*attrs["not_evaluated"], *blind})}


def unread(attrs, name):
    """The attrs of an edge kept from a list of federated credentials that can no longer be
    read: what they admit is not known, so the gate and each trigger are not evaluated."""
    note = (f"the federated credentials of {_text(name)} were not read in the last snapshot; this edge is the one"
            " the last list read gave")
    return {**attrs, "gate": NOT_EVALUATED, "reasons": [], "closed_by": [],
            "triggers": [{**t, "gate": NOT_EVALUATED} for t in attrs.get("triggers") or []],
            "not_evaluated": sorted({*(attrs.get("not_evaluated") or []), note})}


def dead(credentials, repos, accounts):
    """The federated credentials that no token of the repository they name can match (slice
    6e), as the words a finding shows; None when that is not known. repos are the attrs of the
    repositories the model holds; accounts are lowercase logins.

    The check is oidc.dead(), which slice 6k reads an IAM role's trust with too. Only a
    credential of GitHub.com's issuer whose subject is text is given to it, as a StringEquals
    value: Entra ID reads no wildcard. A credential of another issuer or of an enterprise's
    issuer, and one with no subject, are not this check's: read() notes them. One that names a
    repository the model does not hold is outside()'s.

    Not known (None): the credentials were not read; or oidc.dead() says so: a credential could
    be dead and the model holds no GitHub account, or a credential names a repository whose
    subject form the last snapshot did not read."""
    if credentials is None:
        return None
    read = [c for c in credentials if c["issuer"] in ISSUERS and isinstance(c.get("subject"), str)]
    entries = [(f"federated credential {_quoted(c['name'], NAME_LIMIT)}", oidc.Subject("StringEquals", c["subject"]))
               for c in read]
    return oidc.dead(entries, repos, accounts, "sign in")


def outside(trust, repos, accounts):
    """What an application's GitHub trust admits that the model does not hold: oidc.outside,
    and the workflows a credential with no subject may admit."""
    return sorted({*oidc.outside(trust, repos, accounts), *(st["outside"] for st in trust if st["groups"] == [])})
