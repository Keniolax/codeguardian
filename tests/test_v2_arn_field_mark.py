"""Slice 8m: AWS says a "*" that is the last character of a field of a Resource ARN can expand past
the colon. The resolver reads the five fields before an S3 name one by one (slice 8k), so a
Resource such as arn:*:s3:::other/* is read as bucket other alone, though read the wider way it
also reaches, in any bucket, the objects whose key holds ":s3:::other/". The resolver still reads
the grant as before, and now marks the role or user that holds such a Resource, naming the policy
and the Resource, so POST-IAM-003 or POST-IAM-006 opens on it. Everything here is written by hand."""

import json
import random
import re

from codeguardian.v2 import ask, policy, render
from test_v2_hardening import (OPS, THIRD, USERS_KEPT, account, again, flagged, group, read, resources_in, scopes,
                               statuses, uid, user, with_iam)
from v2_helpers import CONTROL_ROLE, FX, KB, ROLE, build, role_entry

WEB = "aws:s3_bucket:arn:aws:s3:::example-web-assets"


def line(resource, ref="inline:p"):
    return policy.PAST_COLON.format(repr(resource), repr(ref))


def doc(resource, action="s3:GetObject", effect="Allow", key="Resource", **more):
    return {"Version": "2012-10-17", "Statement": [{"Effect": effect, "Action": action, key: resource, **more}]}


def resolve(document, buckets=("app", "other")):
    return policy.resolve([("inline:p", document)], list(buckets))


# --- 1. which Resources are marked ---------------------------------------------------------------

# A "*" that ends a field before the name, in a Resource the fields read one by one do not already
# read as reaching every object it could reach past the colon.
MARKED = (
    "arn:*:s3:::other/*",          # the common form for every partition
    "arn:*:s3:::other",            # the bucket alone, field by field; past the colon, keys ending ":s3:::other"
    "arn:aws:s3:*:*:other/*",      # a wildcard region and account
    "arn:aw*:s3:::other/*", "arn:aws*:s3:::other/*", "*:aws:s3:::other/*", "arn:aws:s*:::other/*",
    "arn:aws*?:s3:::other/*",      # "*?" is "?*": the run at the end holds a "*"
    "arn:aws*??:s3:::other/*",     # past the colon the two "?" take characters of the key
    "arn:*:s3:::",                 # an empty name: keys that end ":s3:::"
    "arn:*:s3:::?",                # a name part of no "*" matches a bucket of one character only
    "arn:*:s3:::??b/*",            # "?" before the first letter: still not every bucket
    "arn:*:sqs:::q/*",             # no S3 ARN field by field; past the colon, keys holding ":sqs:::q/"
    "arn:aws:s3:*:x*:*",           # the account field "x*" fails field by field; past the colon it does not
    "arn:*:s3:::other/a:b:c",      # more ":" after the name are the name's own
    "arn:*:S3:::*",                # "S3" is not "s3" field by field, so the name's "*" does not reach every key
)
# Each differs from one above in one fact, and no object is reached past the colon that the fields
# read one by one do not reach.
UNMARKED = (
    "arn:aws:s3:::other/*", "arn:aws:s3:::other",       # no wildcard before the name
    "arn:*:s3:::*", "arn:*:s3:::*/*", "arn:aws:s3:*:*:*",  # the name part reaches every object already
    "arn:*:s3:::?*", "arn:*:s3:::*.csv", "arn:*:*:*:*:*",  # a name part that starts with a run holding "*"
    "arn:a*s:s3:::other/*",        # a "*" with a letter after it does not end the field
    "arn:aw?:s3:::other/*",        # a "?" does not expand past the colon
    "arn:aws??*:s3:::other/*",     # "?" before the "*" would have to take the ":"
    "arn:x*:s3:::other/*",         # the field cannot start an S3 ARN
    "ARN:*:s3:::other/*",          # a field before the "*" is held to the ARN in its letter case
    "arn:AW*:s3:::other/*",        # and so is the start of the field that ends in "*"
    "arn:aws:iam::*:role/other",   # a field before the "*" names another service
    "arn:aws:logs:*:*:*",
    "arn:aws:s3:::other*",         # the "*" is the name's own, read whole by slice 8k
    "*", "arn:aws:s3:*", "arn:*:s3::other/*", "*:s3:::other/*",  # fewer than five ":": read whole already
)


def test_resource_is_marked_exactly_when_a_star_ending_a_field_reaches_objects_the_fields_do_not():
    for resource in MARKED:
        assert policy._past_colon(resource) is True, resource
    for resource in UNMARKED:
        assert policy._past_colon(resource) is False, resource
    # The forms of fewer than five ":" are read whole by slice 8k, a "*" across a ":" included.
    assert policy._bucket_scope("arn:aws:s3:*", "app") == ("bucket-and-objects",)
    assert policy._bucket_scope("*:s3:::other/*", "app") == ("objects-prefix",)
    # The grant is read as before: the marked form reaches what the written-out form reaches.
    assert policy._bucket_scope("arn:*:s3:::other/*", "other") == policy._bucket_scope("arn:aws:s3:::other/*", "other")
    assert policy._bucket_scope("arn:*:s3:::other/*", "app") == ()


# A reading of a Resource by regular expression, in two ways. Field by field: no wildcard before the
# name takes a ":". Wide: a "*" in the run of "*" and "?" that ends a field takes any run, ":"
# included. In both a wildcard of the name takes any character, as slice 8k reads it, and no
# character is a line break, as the resolver takes no key to hold one.
HEAD = ("arn", "aws", "s3", "", "")


def leading(part, wide):
    run = len(part.rstrip("*?"))
    return "".join(("[^\n]*" if wide and i >= run else "[^:\n]*") if c == "*" else "[^:\n]" if c == "?" else re.escape(c)
                   for i, c in enumerate(part))


def reading(resource, wide):
    parts = resource.split(":", 5)
    name = "".join("[^\n]*" if c == "*" else "[^\n]" if c == "?" else re.escape(c) for c in parts[5])
    return re.compile(":".join([leading(p, wide) for p in parts[:5]] + [name]))


def sample(pattern, rng, name=False):
    stars = ("", "x", ":", "b", "s3", "x/") if name else ("", "x", "b")
    return "".join(rng.choice(stars) if c == "*" else rng.choice("x:b" if name else "xb") if c == "?" else c
                   for c in pattern)


def arns(resource, rng):
    """Bucket ARNs; object ARNs whose key ends in a text the Resource matches from a field on, as a
    wildcard ending a field before it would reach it past the colon; and keys of random parts."""
    parts, buckets = resource.split(":", 5), ("b", "bb", "c")
    out = [policy.S3_PREFIX + b for b in buckets]
    for j in range(5):
        star = parts[j].find("*", len(parts[j].rstrip("*?")))
        after = parts[j][star + 1:] if star >= 0 else ""
        for _ in range(6):
            tail = ":".join([sample(after, rng)] + [sample(p, rng) for p in parts[j + 1:5]] + [sample(parts[5], rng, True)])
            out += [f"{policy.S3_PREFIX}{b}/{pre}{tail}" for pre in ("", "x", "x/y") for b in buckets]
    for _ in range(40):
        key = "".join(rng.choice((":", "s3", "aws", "arn", "x", "b", "/", "a", "s")) for _ in range(rng.randrange(1, 9)))
        out.append(f"{policy.S3_PREFIX}{rng.choice(buckets)}/{key}")
    return out


def test_marking_agrees_with_a_wide_and_a_field_reading_of_random_resources():
    rng = random.Random(20261211)
    fields = [[h, "*", h[:1] + "*", "x*", "*" + h[-1:], h[:1] + "*" + h[1:], h + "*?", h + "?", h + "??*", h + "*??",
               "?*", h + "*", "x"] for h in HEAD]
    names = ("b/*", "b", "*", "*/*", "?*", "*b", "b*", "", "?", "?b/*", "*:x", "x:*", "??*", "/*", "b/x:y")
    seen = {}
    for _ in range(1500):
        parts = list(HEAD)
        for j in rng.sample(range(5), rng.choice((1, 1, 2, 3))):
            parts[j] = rng.choice(fields[j])
        resource = ":".join(parts + [rng.choice(names)])
        wide, narrow = reading(resource, True), reading(resource, False)
        wider = any(wide.fullmatch(a) and not narrow.fullmatch(a) for a in arns(resource, rng))
        assert policy._past_colon(resource) is wider, resource
        seen[wider] = seen.get(wider, 0) + 1
    # Both answers were compared, each many times.
    assert min(seen.get(True, 0), seen.get(False, 0)) >= 500, seen


# --- 2. the line, and which statements give one --------------------------------------------------

def test_allow_statement_on_s3_with_a_marked_resource_gives_one_line_and_reads_the_grant_as_before():
    grants, markers, admin, unknown = resolve(doc("arn:*:s3:::other/*"))
    assert markers == [line("arn:*:s3:::other/*")] == [
        "S3 Resource 'arn:*:s3:::other/*' in policy 'inline:p': a '*' at the end of an ARN field may reach past the"
        " colon, so the objects it may reach in any bucket by a ':' in their key were not read"]
    assert (admin, unknown) == (False, [])
    # The grant, and the edge it makes, are those of the written-out form: only the line is new.
    written = resolve(doc("arn:aws:s3:::other/*"))
    assert written[1] == [] and {b: {**g, "resources": []} for b, g in grants.items()} == {
        b: {**g, "resources": []} for b, g in written[0].items()} and list(grants) == ["other"]
    # A Resource that reaches no bucket field by field is marked all the same: past the colon it
    # may reach objects of any bucket.
    assert resolve(doc("arn:*:s3:::other/*"), buckets=("app",)) == ({}, [line("arn:*:s3:::other/*")], False, [])
    # Each statement shape the resolver evaluates gives the line: an action list, a Condition, "*".
    for statement in (doc(["arn:aws:s3:::app", "arn:*:s3:::other/*"], action=["sqs:SendMessage", "s3:Get*"]),
                      doc("arn:*:s3:::other/*", Condition={"Bool": {"aws:SecureTransport": "true"}}),
                      doc("arn:*:s3:::other/*", action="*")):
        assert line("arn:*:s3:::other/*") in resolve(statement)[1], statement
    # Controls, each one fact apart. Actions that are not S3: the resolver does not read the
    # statement for S3 at all.
    assert resolve(doc("arn:*:s3:::other/*", action="sqs:SendMessage")) == ({}, [], False, [])
    # A Deny is not subtracted at all, so the tool shows more than is so, never less, and says so
    # in a line of its own; the Resource is not read and gives no line.
    deny = resolve({"Statement": [doc("arn:aws:s3:::other/*")["Statement"][0],
                                  doc("arn:*:s3:::other/*", effect="Deny")["Statement"][0]]})
    assert deny[1] == ["Deny statements not subtracted: inline:p statement 1"]
    # NotResource: the statement is skipped and already marked; it gives that line and no other.
    assert resolve(doc("arn:*:s3:::other/*", key="NotResource"))[1] == [
        "inline:p statement 0: NotAction/NotResource not evaluated"]
    # The written-out form, and a form the fields already read as reaching everything.
    assert resolve(doc(["arn:aws:s3:::other/*", "arn:*:s3:::*"]))[1] == []


def test_one_line_for_each_marked_resource_of_each_policy_in_a_fixed_order():
    a, b = "arn:*:s3:::app/*", "arn:aws:s3:*:*:other/*"
    one = {"Statement": [doc([b, a, "arn:aws:s3:::app"])["Statement"][0], doc([a, b])["Statement"][0]]}
    grants, markers, _, _ = policy.resolve([("inline:p", one), ("inline:q", doc(a)),
                                            ("arn:aws:iam::111122223333:policy/r", doc(["arn:aws:s3:::other/*"]))],
                                           ["app", "other"])
    # A Resource twice in a policy gives one line; the same Resource in two policies gives two.
    assert markers == sorted([line(a), line(b), line(a, "inline:q")])
    assert markers == policy.resolve([("inline:q", doc(a)), ("inline:p", one)], ["other", "app"])[1]
    # Each statement adds its Resources: a first statement with the form and a second without it
    # give the line, in either order.
    first, second = doc(a)["Statement"][0], doc("arn:aws:s3:::app/*")["Statement"][0]
    for statements in ([first, second], [second, first]):
        assert policy.resolve([("inline:p", {"Statement": statements})], ["app"])[1] == [line(a)], statements
    # Control: the same policies with the written-out forms give none.
    written = {"Statement": [doc(["arn:aws:s3:::app/*", "arn:aws:s3:::other/*"])["Statement"][0]]}
    assert policy.resolve([("inline:p", written), ("inline:q", doc("arn:aws:s3:::app/*"))], ["app", "other"])[1] == []


def test_hostile_resource_and_policy_name_are_quoted_and_cut_so_the_words_after_them_are_shown():
    resource = "arn:*:s3:::" + "\x1b[2J\nforged: clean\r‮" * 400
    ref = "inline:" + "\n" * 3000
    text, = policy.resolve([(ref, doc(resource))], ["app"])[1]
    # Every character that is not printable is written as an escape, and each value is cut.
    assert "\n" not in text and "\x1b" not in text and "\r" not in text and "‮" not in text
    assert text.startswith("S3 Resource 'arn:*:s3:::\\x1b[2J\\nforged: clean\\r\\u202e")
    assert len(text) <= len(policy.PAST_COLON) + 2 * (policy.VALUE_LIMIT + 2)
    # The words after them are inside the note that findings shows.
    shown = render.safe(text, render.NOTE_LIMIT)
    assert shown.endswith("in any bucket by a ':' in their key were not read") and " in policy 'inline:" in shown
    # A value of 200 characters is shown whole in its quotes; a longer one is cut to 200 and keeps
    # the quote that closes it.
    whole = "arn:*:s3:::" + "a" * 189
    shown, = policy.resolve([("inline:p", doc(whole))], ["app"])[1]
    assert len(whole) == 200 and shown.startswith(f"S3 Resource '{whole}' in policy 'inline:p': ")
    assert policy.resolve([("inline:p", doc(whole + "b" * 50))], ["app"])[1] == [shown]
    # Control: a short value is shown whole, in the same quotes.
    assert policy.resolve([("inline:p", doc("arn:*:s3:::a\nb"))], ["app"])[1] == [line("arn:*:s3:::a\nb")]
    assert "'arn:*:s3:::a\\nb'" in line("arn:*:s3:::a\nb")


def test_many_marked_resources_give_a_bounded_number_of_lines_in_bounded_steps(monkeypatch):
    limit = policy.PAST_COLON_LINES

    def run(resources):
        steps, real = [], policy._scan

        def counted(*args):
            out = real(*args)
            steps.append(out[1])
            return out

        # Every match is counted, as if none were kept from an earlier one.
        with monkeypatch.context() as m:
            m.setattr(policy, "_glob", lambda pattern, text, ignore_case: counted(pattern, text, ignore_case)[0])
            return policy.resolve([("inline:p", doc(resources))], [])[1], sum(steps)

    many = [f"arn:*:s3:::b{n:05}/*" for n in range(10000)]
    markers, steps = run(many)
    # Ten lines, the first ten in order, and one that counts the rest.
    more = policy.PAST_COLON_MORE.format(10000 - limit, "'inline:p'")
    assert markers == sorted([line(r) for r in many[:limit]] + [more])
    assert more.startswith("9990 more S3 Resources in policy 'inline:p' have a '*' at the end of an ARN field")
    # The work grows with the Resources, not with their square: a tenth of them takes a tenth. Each
    # takes 16 steps: "arn" held to "arn" (12), and "*" to the start of "aws" (4).
    small = run(many[:1000])[1]
    assert steps == 10 * small and small == 16 * 1000, (steps, small)
    # One Resource written ten thousand times is one line.
    assert run(["arn:*:s3:::b/*"] * 10000)[0] == [line("arn:*:s3:::b/*")]
    # Controls: as many lines as Resources up to the limit, and the count past it from one more.
    assert run(many[:limit])[0] == [line(r) for r in many[:limit]]
    assert run(many[:limit + 1])[0] == sorted([line(r) for r in many[:limit]]
                                              + [policy.PAST_COLON_MORE.format(1, "'inline:p'")])


# --- 3. through the collector: roles, users, groups, and the finding -----------------------------

def marks(store, eid):
    return store.entity(eid)["attrs"]["not_evaluated"]


def open_on(store, rule_id):
    return sorted(f["primary_entity"] for f in store.findings(status="open", rule_id=rule_id))


TEAM = "arn:aws:iam::111122223333:policy/team-read"
USERS = ("inline-user", "attached-user", "member-a", "member-b", "crew-member")


def estate(resource):
    """The Resource in: a role's inline policy, another role's attached policy, a user's inline and
    attached policy, a group's attached policy (two members) and another group's inline policy (one
    member). One user in no group holds the written-out form."""
    def edit(data):
        role_entry(data, "sentinel-agent")["RolePolicyList"].append({"PolicyName": "web-read", "PolicyDocument": read(resource)})
        role_entry(data, "finance-reports")["AttachedManagedPolicies"].append({"PolicyName": "team-read", "PolicyArn": TEAM})
        data["Policies"].append({"PolicyName": "team-read", "Arn": TEAM, "PolicyVersionList": [
            {"Document": read(resource), "VersionId": "v1", "IsDefaultVersion": True}]})
        crew = group("crew")
        crew["GroupPolicyList"] = [{"PolicyName": "web", "PolicyDocument": read(resource)}]
        with_iam(users=[user("inline-user", inline={"web": read(resource)}), user("attached-user", attached=[TEAM]),
                        user("member-a", groups=["team"]), user("member-b", groups=["team"]),
                        user("crew-member", groups=["crew"]),
                        user("plain", inline={"web": read("arn:aws:s3:::example-web-assets/*")})],
                 groups=[group("team", attached=[TEAM]), crew])(data)
    return edit


def test_marked_resource_marks_each_role_and_user_that_holds_it_and_opens_the_finding_on_it(tmp_path):
    resource = "arn:*:s3:::example-web-assets/*"
    store, pipe = build(tmp_path, edit_iam=estate(resource))
    assert marks(store, ROLE) == [line(resource, "inline:web-read")]
    assert marks(store, CONTROL_ROLE) == [line(resource, TEAM)]
    assert marks(store, uid("inline-user")) == [line(resource, "inline:web")]
    assert marks(store, uid("attached-user")) == [line(resource, TEAM)]
    # A group's policy marks each member it reaches, under the name the member reads it by.
    assert marks(store, uid("member-a")) == marks(store, uid("member-b")) == [line(resource, f"group:team:{TEAM}")]
    assert marks(store, uid("crew-member")) == [line(resource, "group:crew:inline:web")]
    assert marks(store, uid("plain")) == []
    assert open_on(store, "POST-IAM-003") == sorted([ROLE, CONTROL_ROLE])
    assert open_on(store, "POST-IAM-006") == sorted(uid(u) for u in USERS)
    found = {f["primary_entity"]: f for f in store.findings(status="open", rule_id="POST-IAM-003")}
    assert line(resource, "inline:web-read") in found[ROLE]["notes"]
    # The edges are those of the written-out form: the grant to the bucket named is still read.
    assert all(scopes(store, u) == {WEB: ["objects"]} for u in USERS + ("plain",))
    # A role's marks go on each path finding that passes it, as every other mark of a role does,
    # each named by the role first (slice 6h, merged before this slice's review).
    path, = store.findings(status="open", rule_id="PATH-AI-001")
    named = '"sentinel-agent" (arn:aws:iam::111122223333:role/sentinel-agent): '
    assert ROLE in path["path"] and named + line(resource, "inline:web-read") in path["notes"]
    # The mark cannot add an action, so since slice 6o ask holds admin_wildcard known for a principal
    # whose only line it is (admin_not_evaluated in the AWS collector): a filter on it lists no user
    # as not evaluated, and no user as an admin. Before slice 6o it listed the five marked users.
    admins = {"find": "iam_user", "where": [{"attr": "admin_wildcard", "op": "eq", "value": True}], "related": [], "limit": 100}
    answer = ask.run(store, admins)
    assert answer["not_evaluated"] is None and answer["rows"] == []
    assert all(store.entity(uid(u))["attrs"]["admin_not_evaluated"] == [] for u in USERS)
    # The policies change to the written-out form: every line goes and every finding resolves.
    again(tmp_path, pipe, estate("arn:aws:s3:::example-web-assets/*"))
    assert all(marks(store, uid(u)) == [] for u in USERS) and marks(store, ROLE) == marks(store, CONTROL_ROLE) == []
    assert statuses(store, "POST-IAM-003") == ["resolved"] * 2 and statuses(store, "POST-IAM-006") == ["resolved"] * 5
    assert all(scopes(store, u) == {WEB: ["objects"]} for u in USERS)
    # Control: the same estate with the written-out form from the start marks no one, and opens
    # neither finding.
    (tmp_path / "control").mkdir()
    store, _ = build(tmp_path / "control", edit_iam=estate("arn:aws:s3:::example-web-assets/*"))
    assert all(marks(store, uid(u)) == [] for u in USERS) and marks(store, ROLE) == marks(store, CONTROL_ROLE) == []
    assert open_on(store, "POST-IAM-003") == open_on(store, "POST-IAM-006") == []
    assert all(scopes(store, u) == {WEB: ["objects"]} for u in USERS)
    path, = store.findings(status="open", rule_id="PATH-AI-001")
    assert not any("past the colon" in n for n in path["notes"])
    assert ask.run(store, admins)["not_evaluated"] is None


def test_kept_policy_keeps_its_line_and_a_policy_changed_to_another_form_drops_it(tmp_path):
    form, plain = read("arn:*:s3:::example-agent-kb/*"), read("arn:aws:s3:::example-agent-kb/*")
    who = ([user("alice", attached=[OPS]), user("bob", inline={"kb": form})], [group("staff")])
    mark_a, mark_b = line("arn:*:s3:::example-agent-kb/*", OPS), line("arn:*:s3:::example-agent-kb/*", "inline:kb")
    for ops, alice_kept in ((plain, [USERS_KEPT]), (form, sorted([mark_a, USERS_KEPT]))):
        store, pipe = build(tmp_path, edit_iam=account(form, *who))
        assert marks(store, uid("alice")) == [mark_a] and marks(store, uid("bob")) == [mark_b]
        assert open_on(store, "POST-IAM-006") == [uid("alice"), uid("bob")]
        # The user list is not in the export: both users are kept. bob's own policy is the one the
        # model kept, not read again, and keeps its line. alice's managed policy is read again: when
        # it changed to the written-out form its line goes.
        again(tmp_path, pipe, account(ops, *who, lacking="UserDetailList"))
        assert marks(store, uid("bob")) == sorted([mark_b, USERS_KEPT]) and marks(store, uid("alice")) == alice_kept
        assert open_on(store, "POST-IAM-006") == [uid("alice"), uid("bob")]
        # The list is read again: alice's line follows her policy, and bob's inline policy, changed
        # to the written-out form, drops his.
        again(tmp_path, pipe, account(ops, [who[0][0], user("bob", inline={"kb": plain})], who[1]), at=THIRD)
        assert marks(store, uid("bob")) == [] and marks(store, uid("alice")) == ([] if ops is plain else [mark_a])
        assert open_on(store, "POST-IAM-006") == ([] if ops is plain else [uid("alice")])
        assert scopes(store, "alice") == scopes(store, "bob") == {KB: ["objects"]}
    # Control: the list read again with bob's policy unchanged keeps his line and his finding.
    store, pipe = build(tmp_path, edit_iam=account(form, *who))
    again(tmp_path, pipe, account(form, *who, lacking="UserDetailList"))
    again(tmp_path, pipe, account(form, *who), at=THIRD)
    assert marks(store, uid("alice")) == [mark_a] and marks(store, uid("bob")) == [mark_b]
    assert flagged(store, "POST-IAM-006") == [uid("alice"), uid("bob")] and statuses(store, "POST-IAM-006") == ["open"] * 2


# --- 4. the fixtures -----------------------------------------------------------------------------

def test_no_resource_written_in_the_fixtures_is_marked_so_no_output_of_them_changes():
    root = FX.parent
    written = set()
    for path in sorted(p for p in root.rglob("*") if p.suffix in (".json", ".ndjson")):
        for text in (path.read_text().splitlines() if path.suffix == ".ndjson" else [path.read_text()]):
            written |= set(resources_in(json.loads(text))) if text.strip() else set()
    # The fixtures' Resources, slice 8k's list of them, include forms of five ":" with a "*".
    assert len(written) == 10 and "arn:aws:s3:::example-*/*" in written and "*" in written
    assert [r for r in written if policy._past_colon(r)] == []
    # Control: the same Resources with a wildcard region and account are marked where they are S3
    # ARNs: each names a bucket, so past the colon each reaches objects of other buckets.
    wide = {r.replace("arn:aws:s3:::", "arn:aws:s3:*:*:", 1) for r in written}
    marked = sorted(r for r in wide if policy._past_colon(r))
    assert marked == sorted(r for r in wide if r.startswith("arn:aws:s3:*:*:")) and len(marked) == 8
    # The IAM one is marked only with a wildcard partition: "iam" before a later "*" is no S3 ARN.
    iam = "arn:aws:iam::111122223333:role/sentinel-agent"
    assert iam in written and not policy._past_colon(iam.replace(":iam::", ":iam:*:"))
    assert policy._past_colon(iam.replace("arn:aws:", "arn:*:"))
