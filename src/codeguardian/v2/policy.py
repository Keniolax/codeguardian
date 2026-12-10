"""A small IAM policy resolver that turns a role's identity policies into has_permission
edges to the S3 buckets the model knows.

What it handles: Allow statements; Action and Resource given as a string or a list; the
"*" and "?" wildcards (actions match without case, resources with case); S3 bucket and
object ARNs.

What it does not handle, and how each shows up instead of a silent allow or deny:
- Condition blocks: the grant is kept, and the edge says "Condition ... not evaluated".
  A Condition on a grant of every action on every resource: admin_wildcard stays false,
  and the role carries a marker.
- Deny statements: nothing is subtracted; every edge of the role says a Deny was not
  evaluated.
- NotAction, NotResource: the statement is skipped and the role carries a marker.
- A Statement that is not an object or a list, a statement that is not an object, and an
  Action or Resource that is not a string or a list of strings: the policy grammar has no
  such shape, so the statement (or the whole policy) is skipped and the role carries a
  marker that names the policy and the statement's position.
- Permissions boundaries: the role carries a marker, and so does every edge.
- A policy whose document the model does not hold: the role lists it as unknown.
- Never visible in this data at all: SCPs and RCPs, session policies, bucket policies and
  ACLs, and access points. Output that lists permissions says so.
"""

from functools import lru_cache

S3_PREFIX = "arn:aws:s3:::"
NOT_IN_DATA = "SCPs, session policies and bucket policies are not in the data and were not evaluated"


def _scan(pattern, text, ignore_case, places=None):
    """(whether the pattern matches the whole text, the steps it took).

    "*" is any run of characters and "?" exactly one; neither takes a line break. Every other
    character is itself, in either letter case when ignore_case is set. The text is read once,
    and after each character the scan holds the set of places in the pattern it can stand at.
    So it takes at most len(pattern) steps for each character of the text and never goes back
    over the text, however many "*" the pattern holds. A policy file sets the pattern.

    places, when given, is a set that takes the places the scan can stand at after the text: the
    rest of the pattern from any of them is what a longer text would still have to match."""
    n = len(pattern)
    at = [True] + [False] * n
    steps = n
    for i in range(n):
        at[i + 1] = at[i] and pattern[i] == "*"  # a "*" can match nothing
    for c in text:
        nxt, alive = [False] * (n + 1), False
        for i in range(n):
            steps += 1
            p = pattern[i]
            if at[i]:
                if p == "*":
                    nxt[i] = nxt[i] or c != "\n"
                elif p == c or (p == "?" and c != "\n") or (
                        ignore_case and (p.lower() == c.lower() or p.upper() == c.upper())):
                    nxt[i + 1] = True
            if nxt[i]:
                alive = True
                if p == "*":
                    nxt[i + 1] = True
        at = nxt
        if not (alive or at[n]):
            return False, steps
    if places is not None:
        places.update(i for i in range(n + 1) if at[i])
    return at[n], steps


@lru_cache(maxsize=4096)
def _glob(pattern, text, ignore_case):
    return _scan(pattern, text, ignore_case)[0]


def action_matches(pattern, action):
    return _glob(pattern, action, True)


def _list(value):
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


def _bucket_scope(resource, bucket):
    """The scopes at which a Resource pattern reaches this bucket, as IAM reads the pattern;
    none when it does not. A "*" is any run of characters and a "?" any one, "/" included, so a
    wildcard in or after the bucket's name can take in the "/" and part of an object's key.

    The pattern is held against the bucket's ARN and against the ARN of each of its objects (the
    bucket's, "/", and a key of one character or more, taken to hold no line break):
    it matches the bucket's ARN and every object's: "bucket-and-objects";
    the bucket's ARN alone: "bucket"; every object's: "objects"; some object's and not every
    one's: "objects-prefix"; the bucket's ARN and some object's: "bucket" and "objects-prefix"."""
    if resource == "*":
        return ("bucket-and-objects",)
    name = S3_PREFIX + bucket
    fields = resource.split(":", 5)
    if len(fields) == 6:
        # The five fields before the name are matched one by one, so a wildcard in the partition,
        # region or account field ("arn:*:s3:::name/*") reaches the bucket as the written-out
        # form does and cannot take in a key, and a Resource of another service reaches nothing.
        # A Resource of fewer fields has none to hold it to: it is matched whole.
        if not all(_glob(field, part, False) for field, part in zip(fields, S3_PREFIX.split(":")[:5])):
            return ()
        resource, name = fields[5], bucket
    n, places = len(resource), set()
    _scan(resource, name + "/", False, places)
    whole = _glob(resource, name, False)
    # Some object: after the bucket and the "/" some of the pattern is left to match a key.
    some = any(i < n for i in places)
    # Every object: a key of characters the pattern does not name is matched by wildcards only,
    # and then only its length counts. From a place where only wildcards are left and one is a
    # "*", every key at least as long as the "?" left is matched; a shorter key needs a place
    # where exactly that many "?" are left and nothing else.
    star, wild = resource.rfind("*"), len(resource.rstrip("*?"))
    held = [i for i in places if wild <= i <= star]
    every = bool(held) and all(n - k in places for k in range(1, resource.count("?", max(held))))
    if whole and every:
        return ("bucket-and-objects",)
    return (("bucket",) if whole else ()) + (("objects",) if every else ("objects-prefix",) if some else ())


def _could_be_s3(action):
    return action == "*" or action.lower().startswith("s3:") or action_matches(action, "s3:GetObject")


def resolve(policies, buckets, has_boundary=False):
    """policies: list of (ref, document or None). buckets: bucket names.

    Returns (grants, role_markers, admin_wildcard, unknown). grants maps bucket name to
    {"actions", "resources", "policies", "scopes", "not_evaluated"} (sorted lists).
    """
    grants, markers, unknown, admin = {}, set(), [], False
    deny_refs = []
    if has_boundary:
        markers.add("permissions boundary not evaluated")
    for ref, doc in policies:
        if doc is None:
            unknown.append(ref)
            continue
        # IAM keeps no policy without a Statement, so a missing one was not read either.
        st_list = doc.get("Statement")
        if not isinstance(st_list, (dict, list)):
            markers.add(f"Statement of {ref}: not an object or a list, not evaluated")
            continue
        for n, st in enumerate([st_list] if isinstance(st_list, dict) else st_list):
            where = f"{ref} statement {n}"
            if not isinstance(st, dict):
                markers.add(f"statement {n} of {ref}: not an object, not evaluated")
                continue
            if st.get("Effect") == "Deny":
                deny_refs.append(where)
                continue
            if st.get("Effect") != "Allow":
                markers.add(f"{where}: Effect {st.get('Effect')!r} not understood")
                continue
            if "NotAction" in st or "NotResource" in st:
                markers.add(f"{where}: NotAction/NotResource not evaluated")
                continue
            bad = [k for k in ("Action", "Resource") if not _strings(st.get(k))]
            markers.update(f"statement {n} of {ref}: {k} is not a string or a list of strings, not evaluated" for k in bad)
            if bad:
                continue
            actions, resources = _list(st.get("Action")), _list(st.get("Resource"))
            conditional = "Condition" in st
            if "*" in actions and "*" in resources:
                # A Condition may or may not hold, so the grant of everything is not known:
                # admin_wildcard stays false and the role says why, as for NotAction.
                if conditional:
                    markers.add(f"{where}: Condition on a grant of every action on every resource not evaluated")
                else:
                    admin = True
            s3_actions = [a for a in actions if _could_be_s3(a)]
            if not s3_actions:
                continue
            for bucket in buckets:
                for res in resources:
                    scope = _bucket_scope(res, bucket)
                    if not scope:
                        continue
                    g = grants.setdefault(bucket, {"actions": set(), "resources": set(), "policies": set(),
                                                   "scopes": set(), "not_evaluated": set()})
                    g["actions"].update(s3_actions)
                    g["resources"].add(res)
                    g["policies"].add(ref)
                    g["scopes"].update(scope)
                    if conditional:
                        g["not_evaluated"].add(f"Condition in {where} not evaluated")
    if deny_refs:
        markers.add("Deny statements not subtracted: " + ", ".join(deny_refs))
    for g in grants.values():
        if deny_refs:
            g["not_evaluated"].add("a Deny statement on the role was not evaluated")
        if has_boundary:
            g["not_evaluated"].add("permissions boundary not evaluated")
    out = {b: {k: sorted(v) for k, v in g.items()} for b, g in grants.items()}
    return out, sorted(markers), admin, sorted(unknown)


# The operators whose ":sub" values the IRSA reader matches. Any other operator on ":sub"
# is not handled, so the trust policy is not read.
SUB_OPERATORS = ("StringEquals", "StringLike")


def _strings(value):
    """A policy field that holds a string or a list of strings."""
    return isinstance(value, str) or (isinstance(value, list) and all(isinstance(v, str) for v in value))


def _wildcard(principal):
    """A Principal of "*", or an AWS principal of "*" (alone or in a list): all principals."""
    aws = principal.get("AWS") if isinstance(principal, dict) else None
    return principal == "*" or aws == "*" or (isinstance(aws, list) and "*" in aws)


def read_irsa_trust(trust_doc):
    """(subjects, None): the Kubernetes service accounts a role's trust policy lets assume
    it through IRSA. (None, reason): the trust policy could not be read, so who can take
    the role is not known. An empty list is a policy that was read and names no one; it
    must not stand for one that was not read.

    Only Allow statements for sts:AssumeRoleWithWebIdentity with a Federated principal and
    a StringEquals or StringLike condition on an issuer's ":sub" key count. Anything else
    in a statement it can read is not evaluated here. It cannot read a document that is not
    an object, a missing Statement or one that is not an object or a list, a statement that
    is not an object, or, in an Allow statement for a Federated principal, a missing Action
    (such a statement uses NotAction, which is not evaluated), or an Action, a Condition,
    an operator block or a ":sub" value of a shape the policy grammar does not give. An
    empty Statement list is read: it trusts no one.

    A statement that allows sts:AssumeRoleWithWebIdentity to a Federated principal is read
    but not handled, so not read either, when a ":sub" condition is under an operator other
    than StringEquals or StringLike (StringEqualsIgnoreCase, ForAnyValue:StringLike), or
    when it has no ":sub" condition at all, which admits every service account of the
    cluster: either may admit the service account, and the reader cannot tell. So is such a
    statement whose Effect is neither Allow nor Deny, and one whose principal is a wildcard
    ("*", or "*" as the AWS principal), which names all principals: the reader handles only
    a Federated principal, so it cannot tell whether a web identity is among them.
    """
    if not isinstance(trust_doc, dict):
        return None, "the document could not be read as a JSON object"
    # IAM keeps no trust policy without a Statement, so one missing was not read either.
    st_list = trust_doc.get("Statement")
    if not isinstance(st_list, (dict, list)):
        return None, "it has no Statement that is an object or a list"
    subjects = []
    for n, st in enumerate([st_list] if isinstance(st_list, dict) else st_list):
        if not isinstance(st, dict):
            return None, f"statement {n} is not an object"
        principal = st.get("Principal")
        wildcard = _wildcard(principal)
        if not wildcard and (not isinstance(principal, dict) or "Federated" not in principal):
            continue
        if st.get("Effect") == "Deny":
            continue
        if not _strings(st.get("Action")):
            return None, f"statement {n} has no Action that is a string or a list of strings"
        if not any(action_matches(a, "sts:AssumeRoleWithWebIdentity") for a in _list(st.get("Action"))):
            continue
        if st.get("Effect") != "Allow":
            return None, f"statement {n}: Effect {st.get('Effect')!r} not understood"
        if wildcard:
            return None, f"statement {n}: a wildcard principal may admit a web identity; not evaluated"
        condition = st.get("Condition", {})
        if not isinstance(condition, dict):
            return None, f"statement {n}: Condition is not an object"
        on_sub = False
        for op, block in condition.items():
            if not isinstance(block, dict):
                return None, f"statement {n}: {op} is not an object"
            for key, value in block.items():
                if not key.endswith(":sub"):
                    continue
                if op not in SUB_OPERATORS:
                    return None, f"statement {n}: a :sub condition under {op} is not evaluated"
                if not _strings(value):
                    return None, f"statement {n}: a :sub value is not a string or a list of strings"
                on_sub = True
                subjects += [f"{op}:{v}" for v in _list(value)]
        if not on_sub:
            return None, f"statement {n}: no condition on :sub"
    return sorted(set(subjects)), None


def trusts_service_account(subjects, namespace, name):
    sub = f"system:serviceaccount:{namespace}:{name}"
    for s in subjects:
        op, _, value = s.partition(":")
        if op == "StringEquals" and value == sub:
            return True
        if op == "StringLike" and _glob(value, sub, False):
            return True
    return False
