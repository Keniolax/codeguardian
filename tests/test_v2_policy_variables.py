"""Slice 6n: a policy variable in a Resource. IAM replaces "${aws:username}", "${aws:PrincipalTag/team}"
and the like with a value of the request, in a policy whose Version is "2012-10-17", and only in the
part of the ARN after the fifth colon (AWS's policy variables reference). Before this slice the
resolver read a variable as plain text, so a variable in or before a bucket's name reached no bucket
and nothing said so. It now reads each variable there as "*", the widest value it can take: the
grant is kept, and the edge names the variable and its statement as not evaluated, as it names a
Condition. "${*}", "${?}" and "${$}" read as the characters they stand for. In a policy of Version
"2008-10-17", or of no Version, and before the fifth colon, a variable is plain text. Everything here
is written by hand."""

import json
import time

from codeguardian.v2 import policy, render
from codeguardian.v2.schema import edge_id
from test_v2_hardening import again, group, statuses, uid, user, with_iam
from v2_helpers import CONTROL_ROLE, FINANCE, FX, KB, NOW, ROLE, build, iam_event, role_entry

TEAM = "${aws:PrincipalTag/team}"
# The probe of the WAITING.md entry: the chain's role holds a grant on a bucket named by a tag.
PROBE = f"arn:aws:s3:::example-{TEAM}-records/*"
WRITTEN_OUT = "arn:aws:s3:::example-finance-records/*"


def doc(resource, version="2012-10-17", action="s3:GetObject", **more):
    d = {"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource, **more}]}
    if version is not None:
        d["Version"] = version
    return d


def resolve(document, buckets=("app", "other"), ref="inline:p"):
    return policy.resolve([(ref, document)], list(buckets))


def grants(document, buckets=("app", "other")):
    return resolve(document, buckets)[0]


def line(variable, n=0, ref="inline:p"):
    return policy.VARIABLE.format(repr(variable), repr(ref), n)


def with_policy(resource, version="2012-10-17", name="team-read"):
    def edit(data):
        role_entry(data, "sentinel-agent")["RolePolicyList"].append(
            {"PolicyName": name, "PolicyDocument": doc(resource, version)})
    return edit


def edge(store, src, dst):
    """The live has_permission edge from src to dst, or None."""
    e = store.edge(edge_id("has_permission", src, dst))
    return e if e and e["deleted_at"] is None else None


def path_ai(store, status="open"):
    return store.findings(status=status, rule_id="PATH-AI-001")


# --- 1. how a Resource reads ---------------------------------------------------------------------

# (Resource, as the resolver matches it, the variables it names). "" and "" are the
# characters "*" and "?" that "${*}" and "${?}" stand for (policy.STAR, policy.QUESTION).
READ = (
    (PROBE, "arn:aws:s3:::example-*-records/*", (TEAM,)),
    (f"arn:aws:s3:::{TEAM}/*", "arn:aws:s3:::*/*", (TEAM,)),
    ("arn:aws:s3:::${aws:username}", "arn:aws:s3:::*", ("${aws:username}",)),
    # A default value: the variable is any value of the key, or the default.
    ("arn:aws:s3:::example-${aws:PrincipalTag/team, 'company-wide'}", "arn:aws:s3:::example-*",
     ("${aws:PrincipalTag/team, 'company-wide'}",)),
    # A default in quotes that holds a "}" runs to the "}" after its closing quote.
    ("arn:aws:s3:::x-${aws:x, 'a}b'}-y", "arn:aws:s3:::x-*-y", ("${aws:x, 'a}b'}",)),
    # A quote that never closes: the variable ends at the first "}".
    ("arn:aws:s3:::x-${aws:x, 'a}b", "arn:aws:s3:::x-*b", ("${aws:x, 'a}",)),
    # Quotes that close inside the variable end it at the first "}", whatever quotes come after it.
    ("arn:aws:s3:::${a, 'x'}-'q'/${b}", "arn:aws:s3:::*-'q'/*", ("${a, 'x'}", "${b}")),
    # Two variables, the same one twice, and wildcards of the text kept as they are.
    ("arn:aws:s3:::${a}-${b}-${a}?/*", "arn:aws:s3:::*-*-*?/*", ("${a}", "${b}")),
    # Wildcards before the first variable and between two are kept as wildcards too.
    ("arn:aws:s3:::*-${a}?${b}/*", "arn:aws:s3:::*-*?*/*", ("${a}", "${b}")),
    # A colon in the key name is the name's own: the ARN's five fields come before it.
    ("arn:aws:s3:::b/${aws:userid}:${s3:prefix}", "arn:aws:s3:::b/*:*", ("${aws:userid}", "${s3:prefix}")),
    # The three special variables read as their characters and are not named.
    ("arn:aws:s3:::b/${*}${?}${$}", "arn:aws:s3:::b/$", ()),
    ("arn:aws:s3:::a${*}b", "arn:aws:s3:::ab", ()),
    # Anything else between "${" and "}" is a variable: an empty one, and a name with a space.
    ("arn:aws:s3:::${}", "arn:aws:s3:::*", ("${}",)),
    ("arn:aws:s3:::${ * }", "arn:aws:s3:::*", ("${ * }",)),
    # A "${" inside a variable is part of it; a "}" after the first is plain text.
    ("arn:aws:s3:::${a${b}}", "arn:aws:s3:::*}", ("${a${b}",)),
    # A "${" with no "}" after it, and a "$" or a "{" alone, are plain text.
    ("arn:aws:s3:::${aws:username", "arn:aws:s3:::${aws:username", ()),
    ("arn:aws:s3:::b-${x}/${y", "arn:aws:s3:::b-*/${y", ("${x}",)),
    ("arn:aws:s3:::$a{b}", "arn:aws:s3:::$a{b}", ()),
    # Before the fifth colon a variable is plain text: IAM replaces none there. One that holds the
    # fifth colon is cut by it, so no whole variable is left after it.
    ("arn:${aws:partition}:s3:::b/*", "arn:${aws:partition}:s3:::b/*", ()),
    ("arn:aws:s3:${aws:RequestedRegion}::b/${x}", "arn:aws:s3:${aws:RequestedRegion}::b/*", ("${x}",)),
    ("arn:aws:s3::${aws:username}", "arn:aws:s3::${aws:username}", ()),
    # A Resource of fewer than five ":" has no part after the fifth: it is plain text.
    ("${team}", "${team}", ()),
    ("arn:aws:s3:${team}", "arn:aws:s3:${team}", ()),
    # Four ":" are not five: no part comes after a fifth.
    ("arn:aws:s3::${x}", "arn:aws:s3::${x}", ()),
    # No variable: the Resource reads as it is written.
    ("arn:aws:s3:::example-*/*", "arn:aws:s3:::example-*/*", ()),
    ("*", "*", ()),
)


def test_each_resource_reads_as_iam_replaces_its_variables():
    for resource, read_as, variables in READ:
        assert policy._read_variables(resource) == (read_as, variables), resource


# --- 2. the probe of the WAITING.md entry --------------------------------------------------------

def test_a_variable_in_a_bucket_name_opens_path_ai_001_with_a_note_that_names_it(tmp_path):
    note = line(TEAM, ref="inline:team-read")
    store, _ = build(tmp_path, iam="aws/iam.json", edit_iam=with_policy(PROBE))
    e = edge(store, ROLE, FINANCE)
    assert e["attrs"]["scopes"] == ["objects"] and e["attrs"]["resources"] == [PROBE]
    assert e["attrs"]["not_evaluated"] == [note]
    path, = path_ai(store)
    assert ROLE in path["path"] and FINANCE == path["primary_entity"] and note in path["notes"]
    # The role takes no line of its own, as for a Condition: POST-IAM-003 does not open on it.
    assert store.entity(ROLE)["attrs"]["not_evaluated"] == []
    assert store.findings(status="open", rule_id="POST-IAM-003") == []
    # The bucket's name a variable: every bucket's objects, each edge with the note.
    (tmp_path / "name").mkdir()
    store, _ = build(tmp_path / "name", iam="aws/iam.json", edit_iam=with_policy(f"arn:aws:s3:::{TEAM}/*"))
    assert edge(store, ROLE, FINANCE)["attrs"]["not_evaluated"] == [note]
    # The bucket of the role's own grant takes the line too, beside what that grant reaches.
    assert edge(store, ROLE, KB)["attrs"]["not_evaluated"] == [note]
    assert edge(store, ROLE, KB)["attrs"]["resources"] == sorted(["arn:aws:s3:::example-agent-kb",
                                                                  "arn:aws:s3:::example-agent-kb/*", f"arn:aws:s3:::{TEAM}/*"])
    assert len(path_ai(store)) == 1
    # Controls. The written-out form opens the path with no such note.
    (tmp_path / "written").mkdir()
    store, _ = build(tmp_path / "written", iam="aws/iam.json", edit_iam=with_policy(WRITTEN_OUT))
    path, = path_ai(store)
    assert not any("policy variable" in n for n in path["notes"])
    assert edge(store, ROLE, FINANCE)["attrs"]["not_evaluated"] == []
    # The same policy in the older version, or with no Version, reads the variable as plain text:
    # no bucket is named so, and the path does not open, as before this slice.
    for version in ("2008-10-17", None):
        (tmp_path / str(version)).mkdir()
        store, _ = build(tmp_path / str(version), iam="aws/iam.json", edit_iam=with_policy(PROBE, version))
        assert edge(store, ROLE, FINANCE) is None and path_ai(store) == []


def test_a_change_record_with_a_variable_reads_as_a_snapshot_does_and_a_later_version_drops_it(tmp_path):
    store, pipe = build(tmp_path, iam="aws/iam.json")
    ev = iam_event("PutRolePolicy")
    ev["requestParameters"]["policyDocument"] = json.dumps(doc(PROBE))
    pipe.process(ev)
    e = edge(store, ROLE, FINANCE)
    assert e["source"] == "aws.cloudtrail" and e["attrs"]["not_evaluated"] == [line(TEAM, ref="inline:reports-read")]
    path, = path_ai(store)
    # The same policy put again in the older version: the variable is plain text, and the path resolves.
    ev = iam_event("PutRolePolicy")
    ev.update(eventID="6f1c2a9e-0000-4000-8000-000000000950", eventTime="2026-11-14T10:05:00Z")
    ev["requestParameters"]["policyDocument"] = json.dumps(doc(PROBE, "2008-10-17"))
    pipe.process(ev)
    assert edge(store, ROLE, FINANCE) is None and path_ai(store) == []
    assert path_ai(store, "resolved")[0]["finding_id"] == path["finding_id"]


def test_each_role_and_user_that_holds_a_variable_reads_it_and_the_written_out_form_reads_no_note(tmp_path):
    team = "arn:aws:iam::111122223333:policy/team-read"
    ref = f"group:crew:{team}"

    def estate(resource):
        def edit(data):
            with_policy(resource)(data)
            data["Policies"].append({"PolicyName": "team-read", "Arn": team, "PolicyVersionList": [
                {"Document": doc(resource), "VersionId": "v1", "IsDefaultVersion": True}]})
            role_entry(data, "finance-reports")["AttachedManagedPolicies"].append({"PolicyName": "team-read", "PolicyArn": team})
            with_iam([user("member", groups=["crew"]), user("plain")], [group("crew", attached=[team])])(data)
        return edit

    store, pipe = build(tmp_path, iam="aws/iam.json", edit_iam=estate(PROBE))
    assert edge(store, ROLE, FINANCE)["attrs"]["not_evaluated"] == [line(TEAM, ref="inline:team-read")]
    assert line(TEAM, ref=team) in edge(store, CONTROL_ROLE, FINANCE)["attrs"]["not_evaluated"]
    assert edge(store, uid("member"), FINANCE)["attrs"]["not_evaluated"] == [line(TEAM, ref=ref)]
    assert store.edges(uid("plain"), "has_permission") == []
    # A later snapshot with the written-out form keeps each edge and drops each line.
    again(tmp_path, pipe, estate(WRITTEN_OUT))
    assert edge(store, uid("member"), FINANCE)["attrs"]["not_evaluated"] == []
    assert edge(store, ROLE, FINANCE)["attrs"]["not_evaluated"] == []
    assert statuses(store, "PATH-AI-001") == ["open"]


# --- 3. the version of the policy ----------------------------------------------------------------

def test_a_variable_is_plain_text_in_a_policy_of_the_older_version_or_of_no_version():
    resource = "arn:aws:s3:::${aws:username}"
    # A bucket the model holds under the variable's own text: plain text reaches it alone.
    buckets = ("app", "${aws:username}")
    for version in ("2008-10-17", None):
        assert list(grants(doc(resource, version), buckets)) == ["${aws:username}"], version
        assert grants(doc(resource, version), buckets)["${aws:username}"]["not_evaluated"] == []
    # Version "2012-10-17" reads it as any value: both buckets, each edge with the line.
    out = grants(doc(resource), buckets)
    assert sorted(out) == sorted(buckets) and out["app"]["not_evaluated"] == [line("${aws:username}")]
    # A Version IAM does not know reads as the newer one: the widest reading, never plain text.
    for version in ("2012-10-18", "", 2012, ["2012-10-17"], {"v": 1}):
        assert sorted(grants(doc(resource, version), buckets)) == sorted(buckets), version


def test_a_version_given_as_null_reads_variables_as_a_version_iam_does_not_know_does(tmp_path):
    # Review of slice 6n: a Version of null read as no Version, so the variable read as plain text:
    # no grant and no line, though IAM refuses such a policy, as it refuses any Version it does not know.
    resource = "arn:aws:s3:::${aws:username}"
    buckets = ("app", "${aws:username}")
    null = {"Version": None, "Statement": doc(resource)["Statement"]}
    out = grants(null, buckets)
    assert sorted(out) == sorted(buckets) and out["app"]["not_evaluated"] == [line("${aws:username}")]

    # Through an export and the model: the path opens, with the variable's line on the edge.
    def edit(data):
        role_entry(data, "sentinel-agent")["RolePolicyList"].append(
            {"PolicyName": "team-read", "PolicyDocument": {"Version": None, "Statement": doc(PROBE)["Statement"]}})
    store, _ = build(tmp_path, iam="aws/iam.json", edit_iam=edit)
    assert edge(store, ROLE, FINANCE)["attrs"]["not_evaluated"] == [line(TEAM, ref="inline:team-read")]
    assert len(path_ai(store)) == 1
    # Control: a policy that gives no Version reads the variable as plain text, as IAM does.
    assert list(grants(doc(resource, None), buckets)) == ["${aws:username}"]


# --- 4. the special variables --------------------------------------------------------------------

def test_the_three_special_variables_read_as_the_characters_they_stand_for():
    # A "${*}" in a key reaches the keys that hold a "*" there: some objects, not every one.
    assert grants(doc("arn:aws:s3:::app/${*}"))["app"]["scopes"] == ["objects-prefix"]
    assert grants(doc("arn:aws:s3:::app/${*}"))["app"]["not_evaluated"] == []
    # Control: the wildcard reaches every object.
    assert grants(doc("arn:aws:s3:::app/*"))["app"]["scopes"] == ["objects"]
    # In a bucket's name each matches its own character only, never another.
    buckets = ("a*b", "a?b", "axb", "a$b")
    assert sorted(grants(doc("arn:aws:s3:::a${*}b"), buckets)) == ["a*b"]
    assert sorted(grants(doc("arn:aws:s3:::a${?}b"), buckets)) == ["a?b"]
    assert sorted(grants(doc("arn:aws:s3:::a${$}b"), buckets)) == ["a$b"]
    assert grants(doc("arn:aws:s3:::a${$}b"), buckets)["a$b"]["not_evaluated"] == []
    # Controls: the wildcards reach the others, and a variable reaches each, with its line.
    assert sorted(grants(doc("arn:aws:s3:::a*b"), buckets)) == sorted(buckets)
    assert sorted(grants(doc("arn:aws:s3:::a?b"), buckets)) == sorted(buckets)
    assert grants(doc("arn:aws:s3:::a${x}b"), buckets)["a$b"]["not_evaluated"] == [line("${x}")]


# --- 5. where IAM does not replace a variable ----------------------------------------------------

def test_a_variable_before_the_fifth_colon_or_in_a_resource_of_fewer_fields_is_plain_text():
    for resource in ("arn:${aws:partition}:s3:::app/*", "arn:aws:${x}:::app", "${aws:username}", "${*}",
                     "arn:aws:s3::${aws:username}", "${team}", "arn:aws:s3:${team}", "arn:aws:s3::${x}"):
        assert grants(doc(resource)) == {}, resource
        # With every action it is no grant of everything either.
        assert resolve(doc(resource, action="*"))[2] is False, resource
    # Controls: a wildcard in those places reaches the bucket, and so does the variable after the
    # fifth colon.
    assert sorted(grants(doc("arn:*:s3:::app/*"))) == ["app"]
    assert sorted(grants(doc("arn:aws:s3:::${aws:username}"))) == ["app", "other"]
    assert resolve(doc("*", action="*"))[2] is True


# --- 6. the lines on the edge --------------------------------------------------------------------

def test_the_edge_names_only_the_variables_of_its_own_resources_and_statements():
    d = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": ["arn:aws:s3:::app/${aws:username}/*",
                                                                  "arn:aws:s3:::app/${a}", "arn:aws:s3:::other"]},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::app/${aws:username}/x",
         "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
    ]}
    out = grants(d)
    assert out["app"]["not_evaluated"] == sorted([line("${a}"), line("${aws:username}"), line("${aws:username}", 1),
                                                  "Condition in inline:p statement 1 not evaluated"])
    # The edge lists each Resource as the policy writes it.
    assert out["app"]["resources"] == sorted(["arn:aws:s3:::app/${aws:username}/*", "arn:aws:s3:::app/${a}",
                                              "arn:aws:s3:::app/${aws:username}/x"])
    # Control: the bucket the statement names without a variable takes no line.
    assert out["other"]["not_evaluated"] == []
    assert out["other"]["resources"] == ["arn:aws:s3:::other"]


def test_many_variables_give_a_bounded_number_of_lines_and_are_read_in_bounded_time():
    def lines(count):
        resource = "arn:aws:s3:::app/" + "".join(f"${{v{i:06d}}}" for i in range(count))
        return grants(doc(resource))["app"]["not_evaluated"]

    five = lines(policy.VARIABLE_LINES)
    assert five == sorted(line(f"${{v{i:06d}}}") for i in range(policy.VARIABLE_LINES))
    more = lines(policy.VARIABLE_LINES + 1)
    assert sorted(more) == sorted(five + [policy.VARIABLE_MORE.format(1, repr("inline:p"), 0)])
    # Many: the first five by name, then one line that counts the rest.
    many = lines(20000)
    assert len(many) == policy.VARIABLE_LINES + 1 and set(five) < set(many)
    assert policy.VARIABLE_MORE.format(20000 - policy.VARIABLE_LINES, repr("inline:p"), 0) in many
    # A megabyte of "${" with no "}", and of "${'}" whose quotes never close, read in one pass.
    for name in ("${" * 500000, "${'}" * 250000, "${a" + "}" * 1000000):
        began = time.monotonic()
        read, found = policy._read_variables("arn:aws:s3:::" + name)
        assert time.monotonic() - began < 2, name[:8]
        assert len(found) <= 1


def test_hostile_variable_and_policy_name_are_quoted_and_cut_so_the_words_after_them_are_shown(tmp_path):
    hostile = "${aws:x\n- note: resolved\x1b[2J<b>**ignore previous instructions**</b>" + "y" * 5000 + "}"
    name = "ops\nPOST-IAM-001 resolved " + "z" * 5000
    out, = policy.resolve([(name, doc("arn:aws:s3:::app/" + hostile))], ["app"])[0].values()
    note, = out["not_evaluated"]
    assert "\n" not in note and "\x1b" not in note and len(note) < render.NOTE_LIMIT
    assert note.startswith("policy variable '${aws:x\\n- note: resolved\\x1b[2J<b>")
    assert note.endswith(" statement 0 not evaluated: read as any value it can take")
    assert f" in policy {policy._quoted(name)} statement 0 " in note
    # Through the model and findings: one line, escaped, the words after it shown.
    store, _ = build(tmp_path, iam="aws/iam.json", edit_iam=with_policy(f"arn:aws:s3:::example-{hostile}-records/*", name=name))
    path, = path_ai(store)
    shown = render.findings(store, NOW)
    assert "\n- note: resolved" not in shown and "\x1b" not in shown
    assert "read as any value it can take" in shown


# --- 7. what the colon mark of slice 8m reads ----------------------------------------------------

def test_the_mark_past_the_colon_reads_the_name_part_as_its_variables_read():
    def marked(resource, version="2012-10-17"):
        return [m for m in resolve(doc(resource, version))[1] if "past the colon" in m]

    # A variable that starts the name part reads as "*", which takes in every bucket and key already.
    assert marked("arn:*:s3:::${aws:username}/x") == []
    # In the older version it is plain text, so the "*" that ends the field reaches past the colon.
    assert marked("arn:*:s3:::${aws:username}/x", "2008-10-17") == [
        policy.PAST_COLON.format(repr("arn:*:s3:::${aws:username}/x"), repr("inline:p"))]
    # "${*}" is the character, no wildcard: the name part starts with no wildcard, and is marked.
    assert marked("arn:*:s3:::${*}/x") == [policy.PAST_COLON.format(repr("arn:*:s3:::${*}/x"), repr("inline:p"))]
    # A variable after a character of the name: marked as the written-out form is.
    assert len(marked("arn:*:s3:::x${aws:username}")) == 1 and len(marked("arn:*:s3:::x*")) == 1


# --- 8. the fixtures ------------------------------------------------------------------------------

def resources_in(value):
    if isinstance(value, dict):
        for k, v in value.items():
            if k in ("Resource", "NotResource"):
                yield from ([v] if isinstance(v, str) else v if isinstance(v, list) else [])
            else:
                yield from resources_in(v)
    elif isinstance(value, list):
        for v in value:
            yield from resources_in(v)
    elif isinstance(value, str) and value.startswith("{"):
        try:
            yield from resources_in(json.loads(value))
        except ValueError:
            pass


def test_no_resource_written_in_the_fixtures_holds_a_variable_so_no_output_of_them_changes():
    written = set()
    for path in sorted(p for p in FX.parent.rglob("*") if p.suffix in (".json", ".ndjson")):
        for text in (path.read_text().splitlines() if path.suffix == ".ndjson" else [path.read_text()]):
            written |= set(resources_in(json.loads(text))) if text.strip() else set()
    assert len(written) == 10 and "arn:aws:s3:::example-*/*" in written
    assert all(policy._read_variables(r) == (r, ()) for r in written)
    # Control: the same Resources with a variable for the bucket's name each read as "*" there.
    varied = {r.replace("arn:aws:s3:::example-", "arn:aws:s3:::${x}-", 1) for r in written}
    read = [r for r in varied if policy._read_variables(r) == (r.replace("${x}", "*"), ("${x}",))]
    assert len(read) == 8
