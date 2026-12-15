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
  evaluated. A Deny, a permissions boundary and a "*" that may expand past the colon cannot
  add an action to what the role is granted (AWS's policy evaluation logic: an explicit deny
  overrides an allow; a boundary "does not provide permissions on its own"; such a "*" widens
  only which resources a Resource that is not "*" names). So their lines do not make
  admin_wildcard unknown: resolve gives every other role marker in hiding (slice 6o).
- NotAction, NotResource: the statement is skipped and the role carries a marker.
- A Statement that is not an object or a list, a statement that is not an object, and an
  Action or Resource that is not a string or a list of strings: the policy grammar has no
  such shape, so the statement (or the whole policy) is skipped and the role carries a
  marker that names the policy and the statement's position.
- Permissions boundaries: the role carries a marker, and so does every edge.
- A "*" at the end of one of the five fields before an S3 name, which AWS says can expand past
  the colon: the fields are read one by one, and the role carries a marker naming the policy and
  the Resource (_past_colon). Deny and NotResource statements are not read for it: a Deny is not
  subtracted at all, and a NotResource statement already carries its own marker.
- A policy variable ("${aws:username}", "${aws:PrincipalTag/team, 'default'}") in a Resource, in a
  policy whose Version is not "2008-10-17" and is given (null too): IAM replaces it with a value of the request,
  and only in the part of the ARN after the fifth colon. There it reads as "*", the widest value it
  can take: the grant is kept, and the edge names each variable and its statement as not evaluated,
  as for a Condition (_read_variables). "${*}", "${?}" and "${$}" read as the characters they stand
  for. In a policy of Version "2008-10-17", or of no Version, and before the fifth colon, a variable
  is plain text, as IAM reads it.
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
    if STAR in resource or QUESTION in resource:
        # A "${*}" or "${?}" of the Resource matches the character it stands for in the name.
        bucket = bucket.replace("*", STAR).replace("?", QUESTION)
    name = S3_PREFIX + bucket
    fields = resource.split(":", 5)
    if len(fields) == 6:
        # The five fields before the name are matched one by one, so a wildcard in the partition,
        # region or account field ("arn:*:s3:::name/*") reaches the bucket as the written-out
        # form does and cannot take in a key, and a Resource of another service reaches nothing.
        # AWS says a "*" that ends such a field may reach past the colon: resolve marks the
        # Resource (_past_colon) and reads it here as the written-out form all the same.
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


# A policy may hold thousands of Resources of the form _past_colon marks: past this many it gives
# one line that counts the rest, so the lines stay few whatever the policy holds.
PAST_COLON_LINES = 10
# Values from a policy file are cut to this many characters and quoted, so the words after them
# stay inside the note that findings shows (render.NOTE_LIMIT).
VALUE_LIMIT = 200
PAST_COLON = ("S3 Resource {} in policy {}: a '*' at the end of an ARN field may reach past the colon, so the objects"
              " it may reach in any bucket by a ':' in their key were not read")
PAST_COLON_MORE = ("{} more S3 Resources in policy {} have a '*' at the end of an ARN field; the objects they may"
                   " reach in any bucket by a ':' in their key were not read")


def _quoted(value):
    """The value cut, in quotes as repr writes it, and cut again: repr writes a character that is not
    printable (a line break, an escape) as an escape of up to ten characters."""
    return repr(value[:VALUE_LIMIT])[:VALUE_LIMIT + 2]


# IAM replaces a policy variable only in a policy of Version "2012-10-17", which added them; a policy of
# the older version, or of no Version, reads one as plain text (AWS's policy variables reference).
# A Version that is given and is neither, null included, is one IAM refuses: only an edited export
# holds it, and it reads variables, the wider reading. So a policy with no Version is told apart from
# one whose Version is null.
NO_VERSION = object()
PLAIN_VERSIONS = (NO_VERSION, "2008-10-17")
# "${*}" and "${?}" stand for the characters "*" and "?", not for the wildcards. The matcher reads
# every "*" and "?" of a pattern as a wildcard, so each is held as a character of its own here, one
# no S3 bucket name holds (a name holds lowercase letters, digits, "." and "-"). _bucket_scope reads
# a "*" or "?" in a bucket's name as that character too.
STAR, QUESTION = "\ue000", "\ue001"
SPECIAL = {"*": STAR, "?": QUESTION, "$": "$"}
# A statement whose Resources reach a bucket through many variables gives this many lines on the
# edge, then one line that counts the rest.
VARIABLE_LINES = 5
VARIABLE = "policy variable {} in policy {} statement {} not evaluated: read as any value it can take"
VARIABLE_MORE = "{} more policy variables in policy {} statement {} not evaluated: each read as any value it can take"


def _read_variables(resource):
    """(the Resource as the resolver matches it, the policy variables it holds, in order, each once).

    IAM replaces a variable only in the part of the ARN after the fifth colon, so a Resource of
    fewer fields, and the five fields before the name, keep theirs as plain text. A variable is "${",
    a name, and the first "}" after it; a default value in single quotes that holds a "}" runs to the
    "}" after its closing quote. Each reads as "*", but "${*}", "${?}" and "${$}", which read as their
    characters. A "${" with no "}" after it is plain text. The text is read once, left to right."""
    pieces = resource.split(":", 5)
    if len(pieces) < 6:
        return resource, ()
    head, name = pieces[:-1], pieces[-1]
    out, found, at = [], {}, 0
    while True:
        start = name.find("${", at)
        end = name.find("}", start + 2) if start >= 0 else -1
        if end < 0:
            break
        body = name[start + 2:end]
        if body.count("'") % 2:
            # A quote is open at the first "}": the default value runs to the next quote.
            quote = name.find("'", end + 1)
            close = name.find("}", quote + 1) if quote >= 0 else -1
            if close >= 0:
                end, body = close, name[start + 2:close]
        out.append(name[at:start])
        if body in SPECIAL:
            out.append(SPECIAL[body])
        else:
            out.append("*")
            found.setdefault(name[start:end + 1])
        at = end + 1
    out.append(name[at:])
    return ":".join(head + ["".join(out)]), tuple(found)


def _variable_lines(variables, ref, n):
    """The lines an edge takes for the variables of one statement that its Resources reach it by."""
    variables = sorted(variables)
    lines = {VARIABLE.format(_quoted(v), _quoted(ref), n) for v in variables[:VARIABLE_LINES]}
    if len(variables) > VARIABLE_LINES:
        lines.add(VARIABLE_MORE.format(len(variables) - VARIABLE_LINES, _quoted(ref), n))
    return lines


def _past_colon(resource):
    """Whether a Resource may reach S3 objects that _bucket_scope, which matches the five fields
    before the name one by one, does not read in it.

    AWS says a "*" that is the last character of a field of a Resource ARN can expand past the
    colon. Read so, the "*" takes in the rest of an object's ARN up to a ":" in its key, and the
    fields after it are matched from there: arn:*:s3:::other/* reaches, in any bucket, the objects
    whose key holds ":s3:::other/". A bucket's ARN holds no ":" past its five, so only objects with
    a ":" in their key are reached so. A Resource is marked when all of these hold:
    - it has five ":" or more (one of fewer is matched whole, a "*" across a ":" included);
    - one of its first five fields ends in a run of "*" and "?" that holds a "*" ("*", "aw*", and
      "aw*?", which is "aw?*"). A "*" with a character other than these after it in its field
      ("a*s") and a "?" are read as not expanding: AWS's words name only a "*" that ends the field;
    - the part of that field before the run's first "*" matches the start of the field of
      arn:aws:s3::: it stands for, and each field before it matches its field whole; otherwise no
      S3 ARN gets that far (arn:aws:iam::*:role/x, arn:aws:logs:*:*:*, arn:x*:s3:::b);
    - it is not the case that all five fields match and the name part starts with a run of "*" and
      "?" that holds a "*" (arn:*:s3:::*, arn:aws:s3:*:*:*/*, arn:*:s3:::*.csv). Such a name part
      matches any text that ends in what it matches, so it already takes in the whole bucket and
      key before what it reaches past the colon: the fields read one by one reach the same.
    In every other case some object is reached only past the colon. The one exception: a line break
    written in a field after the "*" needs a key that holds one, which the resolver takes no key to
    hold; such a Resource is marked though it need not be, the safe side."""
    parts = resource.split(":", 5)
    if len(parts) < 6:
        return False
    head = S3_PREFIX.split(":")[:5]
    for part, want in zip(parts, head):
        star = part.find("*", len(part.rstrip("*?")))
        if star >= 0 and _glob(part[:star + 1], want, False):
            break
        if not _glob(part, want, False):
            return False
    else:
        return False
    name = parts[5]
    lead = name[:len(name) - len(name.lstrip("*?"))]
    return not ("*" in lead and all(_glob(part, want, False) for part, want in zip(parts, head)))


def _could_be_s3(action):
    return action == "*" or action.lower().startswith("s3:") or action_matches(action, "s3:GetObject")


BOUNDARY = "permissions boundary not evaluated"


def resolve(policies, buckets, has_boundary=False, hiding=None):
    """policies: list of (ref, document or None). buckets: bucket names.

    Returns (grants, role_markers, admin_wildcard, unknown). grants maps bucket name to
    {"actions", "resources", "policies", "scopes", "not_evaluated"} (sorted lists).

    hiding, when given, is a set that takes the role markers that may hide a grant of every
    action on every resource: every marker but the lines of a Deny statement, a permissions
    boundary and an S3 Resource whose "*" may expand past the colon, which cannot add an action
    (slice 6o). A marker of the first kind is given whatever its text, also when an export's name
    makes it read as one of the second.
    """
    grants, markers, unknown, admin = {}, set(), [], False
    deny_refs, past = [], {}
    # The lines that cannot add an action, kept apart until every other marker is known.
    apart = {BOUNDARY} if has_boundary else set()
    for ref, doc in policies:
        if doc is None:
            unknown.append(ref)
            continue
        variables = doc.get("Version", NO_VERSION) not in PLAIN_VERSIONS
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
            # Each Resource as it is matched, and the variables it holds; the lines name it as written.
            read = {r: _read_variables(r) if variables else (r, ()) for r in resources}
            # Marked whether or not the fields read one by one reach a bucket: past the colon the
            # Resource may reach objects of any bucket.
            past.setdefault(ref, set()).update(r for r in resources if _past_colon(read[r][0]))
            for bucket in buckets:
                used = set()
                for res in resources:
                    scope = _bucket_scope(read[res][0], bucket)
                    if not scope:
                        continue
                    used.update(read[res][1])
                    g = grants.setdefault(bucket, {"actions": set(), "resources": set(), "policies": set(),
                                                   "scopes": set(), "not_evaluated": set()})
                    g["actions"].update(s3_actions)
                    g["resources"].add(res)
                    g["policies"].add(ref)
                    g["scopes"].update(scope)
                    if conditional:
                        g["not_evaluated"].add(f"Condition in {where} not evaluated")
                if used:
                    grants[bucket]["not_evaluated"].update(_variable_lines(used, ref, n))
    if deny_refs:
        apart.add("Deny statements not subtracted: " + ", ".join(deny_refs))
    for ref, found in past.items():
        found = sorted(found)
        apart.update(PAST_COLON.format(_quoted(r), _quoted(ref)) for r in found[:PAST_COLON_LINES])
        if len(found) > PAST_COLON_LINES:
            apart.add(PAST_COLON_MORE.format(len(found) - PAST_COLON_LINES, _quoted(ref)))
    if hiding is not None:
        hiding.update(markers)
    markers |= apart
    for g in grants.values():
        if deny_refs:
            g["not_evaluated"].add("a Deny statement on the role was not evaluated")
        if has_boundary:
            g["not_evaluated"].add(BOUNDARY)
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
