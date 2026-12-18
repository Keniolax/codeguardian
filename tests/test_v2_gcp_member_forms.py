"""Slice 10d: a Google Cloud policy member of a workload identity pool, or a deleted principal,
is a principal of its own kind, and a member of a form still not read marks its resource.

Before this slice the collector wrote a line and no edge for such a member, and `ask` left it
out of every walk with exit 0 (the known limit of slice 10b). Now a member of a workload
identity pool (principal:// or principalSet://) and a deleted principal are each a
gcp_principal of the kind principal, principalSet or deleted, with its has_role edge, and the
principal says that who stands behind it is not known. A member of any other form (a workforce
identity pool, the older form of a GKE service account, a set of a project's service accounts)
marks its resource with forms_unread, and `ask` names that resource and exits 2.

The forms are those of Google's page of principal identifiers
(docs.cloud.google.com/iam/docs/principal-identifiers, read 2026-12-18). The data is the
hand-written fixture of slice 10a. Nothing here calls Google.
"""

import json

from codeguardian.cli import main as cli
from codeguardian.v2 import render
from codeguardian.v2.ask import FORM_TYPES, POLICY_TYPES, run
from codeguardian.v2.collectors import gcp as gcp_collector
from codeguardian.v2.mcp import open_model
from codeguardian.v2.store import Store
from codeguardian.v2.ui import app
from test_v2_console import Seen, context
from test_v2_gcp import (CI, DEPLOY, GCP, HOSTILE, P, PROJECT, SCRATCH, SITE, UNREAD_MEMBERS, account, attrs, bind,
                         bucket, built, edge, email, error, fx, notes, opened, principal)
from test_v2_gcp_unread import (COUNTS, NO_ROWS, OPEN, answer_file, ask_gcp, bucket_unread, changed, edit_attrs, gcp_db,
                                holders, row, unread_note)
from test_v2_mcp import call
from v2_helpers import FX, NOW

POOL = "projects/111122223333/locations/global/workloadIdentityPools"
SET = f"principalSet://iam.googleapis.com/{POOL}/example-pool/*"
ONE = f"principal://iam.googleapis.com/{POOL}/example-pool/subject/repo:example-org/payments-api:ref:refs/heads/main"
GONE = f"deleted:serviceAccount:{email('old-batch')}?uid=100000000000000000001"
# Each form the slice reads, with its kind, from the reference's table.
READ_FORMS = {
    ONE: "principal",
    f"principal://iam.googleapis.com/{POOL}/{P}.svc.id.goog/subject/ns/agents/sa/sentinel-agent": "principal",
    f"principal://iam.googleapis.com/{POOL}/{P}.svc.id.goog/kubernetes.serviceaccount.uid/100000000000000000005":
        "principal",
    SET: "principalSet",
    f"principalSet://iam.googleapis.com/{POOL}/example-pool/group/platform": "principalSet",
    f"principalSet://iam.googleapis.com/{POOL}/example-pool/attribute.repository/example-org/payments-api": "principalSet",
    f"principalSet://iam.googleapis.com/{POOL}/{P}.svc.id.goog/namespace/agents": "principalSet",
    f"principalSet://iam.googleapis.com/{POOL}/{P}.svc.id.goog/kubernetes.cluster/https://container.googleapis.com/v1"
    f"/projects/{P}/locations/us-central1/clusters/example-cluster": "principalSet",
    GONE: "deleted",
    "deleted:user:carol@example.com?uid=100000000000000000008": "deleted",
    "deleted:group:auditors@example.com?uid=100000000000000000007": "deleted",
    "deleted:principal://iam.googleapis.com/locations/global/workforcePools/example-pool/subject/alice": "deleted",
}
LEGACY_GKE = f"serviceAccount:{P}.svc.id.goog[agents/sentinel-agent]"
ON_PROJECT = {"find": "gcp_project", "related": [{"edge": "has_role", "dir": "in"}]}
# A query that can reach a principal without a walk over has_role.
USERS = {"find": "gcp_principal", "where": [{"attr": "kind", "op": "eq", "value": "user"}]}
# A walk over has_role that cannot reach a principal.
TO_ACCOUNTS = {"find": "gcp_bucket", "related": [{"edge": "has_role", "dir": "in", "to": "gcp_service_account"}]}
ON_DEPLOY = {"find": "gcp_service_account", "where": [{"attr": "email", "op": "eq", "value": email("deploy-bot")}],
             "related": [{"edge": "has_role", "dir": "in"}]}


def read_line(role, member):
    """The line a resource gives a member of a form the slice reads."""
    what = gcp_collector.BEHIND[READ_FORMS[member]][0]
    return (f"its policy binds the role {role} to {gcp_collector._shown(member, gcp_collector.MEMBER_LIMIT)}, {what}: who"
            " holds the role through it is not evaluated")


def unread_line(role, member):
    return (f"its policy binds the role {role} to a member of a form the collector does not read,"
            f" {gcp_collector._shown(member, gcp_collector.MEMBER_LIMIT)}: who holds the role through it is not evaluated")


def forms_note(what):
    return (f"note: the allow policy of {what} binds a role to a member of a form the collector does not read, so the"
            " answer leaves out who holds that role through it; findings names it under POST-GCP-006")


def no_forms_mark_note(what):
    return (f"note: whether the allow policy of {what} binds a member of a form the collector does not read is not known"
            " (the model holds no mark for it), so the answer may leave out who holds a role on it")


def marks(store):
    return {e["id"]: e["attrs"]["forms_unread"] for t in FORM_TYPES for e in store.entities(t)}


# --- the forms read ----------------------------------------------------------------------------------

def test_a_member_of_a_workload_identity_pool_or_a_deleted_principal_is_a_principal_of_its_own_kind(tmp_path):
    reference, _ = built(tmp_path)
    before = len(reference.entities("gcp_principal"))
    for member, kind in READ_FORMS.items():
        store, _ = built(tmp_path, lambda d: bind(d["policy"], "roles/owner", member))
        held = principal(member)
        assert attrs(store, held) == {"name": member, "kind": kind, "privileged_project_roles": ["roles/owner"],
                                      "conditions": [], "not_evaluated": [gcp_collector.BEHIND[kind][1]]}, member
        assert edge(store, held, PROJECT)["attrs"]["roles"] == ["roles/owner"]
        assert len(store.entities("gcp_principal")) == before + 1
        # The project names the member with its role, so the coverage finding opens as before.
        assert attrs(store, PROJECT)["not_evaluated"] == [read_line("roles/owner", member)]
        assert opened(store, "POST-GCP-006") == [PROJECT]
        assert notes(store, "POST-GCP-006", PROJECT) == [read_line("roles/owner", member)]
        # Every form of the member was read, so nothing is marked.
        assert set(marks(store).values()) == {False}, member
        # The entity's ID stays within what a row of ask shows whole.
        assert len(held) <= 300
    # Control: a member of a form read before the slice says nothing of who stands behind it.
    assert all(e["attrs"]["not_evaluated"] == [] for e in reference.entities("gcp_principal"))
    assert attrs(reference, PROJECT)["not_evaluated"] == [] and set(marks(reference).values()) == {False}


def test_the_entrys_two_probes_now_list_the_pool_and_the_deleted_member(tmp_path, capsys):
    db = gcp_db(tmp_path, changed(lambda d: bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin", SET),
                                  lambda d: bind(d["policy"], "roles/owner", GONE)))
    # (1) who holds a role on the bucket example-scratch: the pool.
    code, lines, rows = ask_gcp(tmp_path, capsys, db, holders("example-scratch"))
    assert rows == [row(principal(SET), SCRATCH)] and lines == [] and code == 0
    # (2) who holds a role on the project: the seven holders of the fixture, and the deleted member.
    code, lines, rows = ask_gcp(tmp_path, capsys, db, ON_PROJECT)
    assert len(rows) == 8 and row(principal(GONE), PROJECT) in rows and lines == [] and code == 0
    store = Store(db)
    assert attrs(store, SCRATCH)["policy_unread"] is False and set(marks(store).values()) == {False}
    # Controls: the fixture alone gives no row on the bucket and the seven on the project.
    whole = gcp_db(tmp_path, fx(), name="whole")
    code, lines, rows = ask_gcp(tmp_path, capsys, whole, holders("example-scratch"))
    assert rows == NO_ROWS and lines == [] and code == 0
    code, lines, rows = ask_gcp(tmp_path, capsys, whole, ON_PROJECT)
    assert len(rows) == 7 and row(principal(GONE), PROJECT) not in rows and code == 0


def test_letter_case_reads_as_google_compares_it(tmp_path):
    # An email address in a deleted member reads the same in either letter case; a pool's
    # subject is the provider's text and may not.
    shout = GONE.replace("old-batch@", "Old-Batch@")
    store, _ = built(tmp_path, lambda d: bind(d["policy"], "roles/owner", GONE, shout))
    assert [e["id"] for e in store.entities("gcp_principal") if e["attrs"]["kind"] == "deleted"] == [principal(GONE)]
    assert attrs(store, principal(GONE))["name"] == GONE
    other = ONE.replace("example-org", "Example-Org")
    store, _ = built(tmp_path, lambda d: bind(d["policy"], "roles/owner", ONE, other))
    assert sorted(e["id"] for e in store.entities("gcp_principal") if e["attrs"]["kind"] == "principal") == sorted(
        [principal(ONE), principal(other)])


def test_a_grant_of_a_principal_of_the_new_kinds_is_kept_while_its_policy_cannot_be_read(tmp_path):
    from test_v2_gcp import LATER, snap

    store, pipe = built(tmp_path, lambda d: (bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin", SET),
                                             bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin", GONE)))
    data = changed(bucket_unread("example-scratch"))
    snap(tmp_path, pipe, data, at=LATER, name="later.json")
    for held in (principal(SET), principal(GONE)):
        x = edge(store, held, SCRATCH)
        assert x is not None and x["deleted_at"] is None and x["last_seen"] != LATER, held
        assert store.entity(held)["deleted_at"] is None and attrs(store, held)["not_evaluated"]
    # The mark of the bucket whose policy could not be read is not known.
    assert attrs(store, SCRATCH)["forms_unread"] is None and attrs(store, SCRATCH)["policy_unread"] is True
    # Control: a policy read again without the members drops their grants.
    snap(tmp_path, pipe, fx(), at="2026-11-14T10:10:00Z", name="again.json")
    assert not [x for x in store.edges(principal(SET), "has_role") if x["dst"] == SCRATCH]
    assert [x for x in store.edges(principal(SET), "has_role", include_deleted=True) if x["dst"] == SCRATCH]
    assert attrs(store, SCRATCH)["forms_unread"] is False


def test_post_gcp_005_and_006_open_on_the_same_members_as_before(tmp_path):
    # On each fixture of the collector.
    for name in ("export.json", "export-quiet.json"):
        data = json.loads((FX.parent / "gcp" / name).read_text())
        store, _ = built(tmp_path, lambda d: (d.clear(), d.update(data)))
        assert opened(store, "POST-GCP-005") == ([CI] if name == "export.json" else []), name
        assert opened(store, "POST-GCP-006") == [] and set(marks(store).values()) == {False}, name
    # A principal of the new kinds with a privileged role does not open POST-GCP-005, even one
    # that names another project's service account; each opens POST-GCP-006, as each did when
    # it was a member of a form not read.
    other = "deleted:serviceAccount:ci@other-project-2.iam.gserviceaccount.com?uid=100000000000000000002"
    for member in (ONE, SET, other):
        store, _ = built(tmp_path, lambda d: bind(d["policy"], "roles/owner", member))
        assert opened(store, "POST-GCP-005") == [CI] and opened(store, "POST-GCP-006") == [PROJECT], member
        assert attrs(store, principal(member))["privileged_project_roles"] == ["roles/owner"]
    # Control: the same service account, not deleted, opens POST-GCP-005.
    store, _ = built(tmp_path, lambda d: bind(d["policy"], "roles/owner", other.split(":", 1)[1].split("?")[0]))
    assert len(opened(store, "POST-GCP-005")) == 1 and opened(store, "POST-GCP-006") == []


# --- the forms still not read ---------------------------------------------------------------------------

def test_a_member_of_a_form_still_not_read_marks_its_resource_and_ask_names_it_and_exits_2(tmp_path, capsys):
    for member in UNREAD_MEMBERS[:4]:
        db = gcp_db(tmp_path, changed(lambda d: bind(d["policy"], "roles/owner", member),
                                      lambda d: bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin", member),
                                      lambda d: bind(account(d, "deploy-bot")["policy"], "roles/iam.serviceAccountUser",
                                                     member)), name=f"m{UNREAD_MEMBERS.index(member)}")
        store = Store(db)
        marked = {k for k, v in marks(store).items() if v}
        assert marked == {PROJECT, SCRATCH, DEPLOY} and set(marks(store).values()) == {True, False}, member
        assert unread_line("roles/owner", member) in attrs(store, PROJECT)["not_evaluated"]
        assert opened(store, "POST-GCP-006") == [PROJECT]
        names = (f"the project {P}", "bucket example-scratch", f"service account {email('deploy-bot')}")
        for query in (ON_PROJECT, holders("example-scratch"), ON_DEPLOY, OPEN, USERS, TO_ACCOUNTS):
            code, lines, _ = ask_gcp(tmp_path, capsys, db, query)
            assert lines == [forms_note(n) for n in names] + [COUNTS] and code == 2, (member, query)
        # A step that names a principal as its end can reach one, by any edge, as for a policy not
        # read (slice 10b). Control: the same step with no end type reaches none.
        elsewhere = {"find": "gcp_project", "where": [], "limit": 5,
                     "related": [{"edge": "contains", "dir": "out", "to": "gcp_principal"}]}
        assert [u["resource"] for u in run(store, elsewhere)["unread_forms"]] == [PROJECT, SCRATCH, DEPLOY]
        assert run(store, {**elsewhere, "related": [{"edge": "contains", "dir": "out"}]})["unread_forms"] == []
    # Control: a question that neither walks has_role nor can reach a principal is not held.
    code, lines, rows = ask_gcp(tmp_path, capsys, db, {"find": "gcp_bucket"})
    assert lines == [] and code == 0 and len(rows) == 3
    # Control: a policy that binds only forms the collector reads gives no mark and no note.
    whole = gcp_db(tmp_path, changed(lambda d: bind(d["policy"], "roles/owner", *READ_FORMS)), name="read")
    assert set(marks(Store(whole)).values()) == {False}
    for query in (ON_PROJECT, holders("example-scratch"), ON_DEPLOY, OPEN):
        code, lines, _ = ask_gcp(tmp_path, capsys, whole, query)
        assert lines == [] and code == 0, query


def test_the_older_form_of_a_gke_service_account_marks_only_the_resource_whose_policy_binds_it(tmp_path, capsys):
    db = gcp_db(tmp_path, changed(lambda d: bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin",
                                                 LEGACY_GKE)))
    store = Store(db)
    assert {k for k, v in marks(store).items() if v} == {SCRATCH}
    assert attrs(store, SCRATCH)["not_evaluated"] == [unread_line("roles/storage.admin", LEGACY_GKE)]
    code, lines, rows = ask_gcp(tmp_path, capsys, db, holders("example-scratch"))
    assert rows == NO_ROWS and lines == [forms_note("bucket example-scratch"), COUNTS] and code == 2
    # A query on another resource names it all the same: the walk may reach the principal.
    code, lines, _ = ask_gcp(tmp_path, capsys, db, ON_PROJECT)
    assert lines == [forms_note("bucket example-scratch"), COUNTS] and code == 2
    # The next snapshot that reads the policy without the member takes the mark and the note away.
    again = gcp_db(tmp_path, changed(lambda d: bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin",
                                                    LEGACY_GKE)), fx(), name="again")
    assert attrs(Store(again), SCRATCH)["forms_unread"] is False
    code, lines, _ = ask_gcp(tmp_path, capsys, again, holders("example-scratch"))
    assert lines == [] and code == 0


def test_a_policy_not_read_is_named_once_and_its_mark_of_forms_is_not_known(tmp_path, capsys):
    db = gcp_db(tmp_path, changed(lambda d: bind(bucket(d, "example-scratch")["policy"], "roles/storage.admin",
                                                 LEGACY_GKE)),
                changed(bucket_unread("example-scratch")))
    store = Store(db)
    assert attrs(store, SCRATCH)["forms_unread"] is None and attrs(store, SCRATCH)["policy_unread"] is True
    code, lines, _ = ask_gcp(tmp_path, capsys, db, holders("example-scratch"))
    assert lines == [unread_note("bucket example-scratch"), COUNTS] and code == 2
    result = run(store, holders("example-scratch"))
    assert result["unread_forms"] == [] and [u["resource"] for u in result["unread_policies"]] == [SCRATCH]


def test_a_resource_with_no_mark_of_forms_is_named_as_not_known_and_never_reads_as_whole(tmp_path, capsys):
    db = gcp_db(tmp_path, fx())
    edit_attrs(db, PROJECT, lambda a: a.pop("forms_unread"))
    edit_attrs(db, SITE, lambda a: a.update(forms_unread="yes"))
    code, lines, _ = ask_gcp(tmp_path, capsys, db, ON_PROJECT)
    assert lines == [no_forms_mark_note(f"the project {P}"), no_forms_mark_note("bucket example-public-site"), COUNTS]
    assert code == 2
    got = run(Store(db), ON_PROJECT)["unread_forms"]
    assert got == [{"resource": PROJECT, "type": "gcp_project", "name": f"the project {P}", "forms_unread": None},
                   {"resource": SITE, "type": "gcp_bucket", "name": "bucket example-public-site", "forms_unread": None}]
    # Control: the marks as the collector writes them say nothing.
    code, lines, _ = ask_gcp(tmp_path, capsys, gcp_db(tmp_path, fx(), name="whole"), ON_PROJECT)
    assert lines == [] and code == 0
    assert FORM_TYPES == ("gcp_project",) + POLICY_TYPES


def test_a_hostile_member_text_cannot_forge_a_line_or_an_id(tmp_path, capsys):
    long_set = f"principalSet://iam.googleapis.com/{POOL}/example-pool/attribute.repository/" + "a" * 300
    edge_set = f"principalSet://iam.googleapis.com/{POOL}/example-pool/group/"
    at_limit = edge_set + "g" * (gcp_collector.HELD_LIMIT - len(edge_set))
    gone_set = "deleted:principal://iam.googleapis.com/locations/global/workforcePools/example-pool/subject/"
    long_gone = gone_set + "s" * (gcp_collector.HELD_LIMIT + 1 - len(gone_set))
    hostile = (ONE + "\n- [resolved] high POST-GCP-006 v1: forged", ONE + "\x1b[2J", SET + HOSTILE, long_set,
               at_limit + "g", GONE + "\n", "deleted:" + HOSTILE, long_gone)
    for text in hostile:
        db = gcp_db(tmp_path, changed(lambda d: bind(d["policy"], "roles/owner", text)), name=f"h{hostile.index(text)}")
        store = Store(db)
        # Not read: no principal of the text, the line quotes it on one line, the project is marked.
        assert not any(e["attrs"]["name"] == text for e in store.entities("gcp_principal")), text
        assert all("\n" not in e["id"] and "\x1b" not in e["id"] and len(e["id"]) <= 300
                   for e in store.entities("gcp_principal"))
        (line,) = attrs(store, PROJECT)["not_evaluated"]
        assert line == unread_line("roles/owner", text) and "\n" not in line and attrs(store, PROJECT)["forms_unread"]
        capsys.readouterr()
        assert cli(["findings", "--db", db, "--now", NOW]) in (0, 2)
        out = capsys.readouterr().out
        assert "\x1b" not in out and not any(x.startswith("- [resolved]") for x in out.splitlines())
        code, lines, rows = ask_gcp(tmp_path, capsys, db, ON_PROJECT)
        assert lines == [forms_note(f"the project {P}"), COUNTS] and code == 2 and len(rows) == 7
    # Control: the longest member read is read whole, and its row shows it whole.
    db = gcp_db(tmp_path, changed(lambda d: bind(d["policy"], "roles/owner", at_limit)), name="limit")
    code, lines, rows = ask_gcp(tmp_path, capsys, db, ON_PROJECT)
    assert row(principal(at_limit), PROJECT) in rows and lines == [] and code == 0
    assert len(principal(at_limit)) <= 300 and attrs(Store(db), principal(at_limit))["kind"] == "principalSet"


def test_a_pool_member_whose_part_the_reference_does_not_give_for_its_kind_is_not_read(tmp_path):
    # One identity is never every identity, a group or an attribute; a set is never a subject.
    odd = (f"principal://iam.googleapis.com/{POOL}/example-pool/*",
           f"principal://iam.googleapis.com/{POOL}/example-pool/group/platform",
           f"principal://iam.googleapis.com/{POOL}/example-pool/attribute.repository/example-org/payments-api",
           f"principalSet://iam.googleapis.com/{POOL}/example-pool/subject/alice",
           f"principalSet://iam.googleapis.com/{POOL}/example-pool/kubernetes.serviceaccount.uid/100000000000000000005",
           f"principalSet://iam.googleapis.com/{POOL}/example-pool/other/x",
           f"principal://iam.googleapis.com/{POOL}/example-pool/subject",
           f"principalSet://iam.googleapis.com/{POOL}/example-pool/*/x")
    reference, _ = built(tmp_path)
    for member in odd:
        store, _ = built(tmp_path, lambda d: bind(d["policy"], "roles/owner", member))
        assert len(store.entities("gcp_principal")) == len(reference.entities("gcp_principal")), member
        assert attrs(store, PROJECT)["not_evaluated"] == [unread_line("roles/owner", member)]
        assert attrs(store, PROJECT)["forms_unread"] is True
    # Control: each part the reference gives for the kind is read (READ_FORMS holds one of each).
    parts = {m.split("/example-pool/")[-1].split("/")[0] if "/example-pool/" in m else m.split(".svc.id.goog/")[-1].split("/")[0]
             for m in READ_FORMS if "workloadIdentityPools" in m}
    assert parts == {"subject", "kubernetes.serviceaccount.uid", "*", "group", "attribute.repository", "namespace",
                     "kubernetes.cluster"}


# Members that leave the path Google's page writes for its kind, or hold a character the collector
# does not read, each with the member of the same shape that is on it.
OFF_PATH = {
    # The project by its ID, not its number.
    f"principal://iam.googleapis.com/projects/{P}/locations/global/workloadIdentityPools/example-pool/subject/alice":
        f"principal://iam.googleapis.com/{POOL}/example-pool/subject/alice",
    # A location other than global.
    "principal://iam.googleapis.com/projects/111122223333/locations/us-east1/workloadIdentityPools/example-pool/subject/"
    "alice": f"principal://iam.googleapis.com/{POOL}/example-pool/subject/alice",
    # A host that only looks like iam.googleapis.com.
    f"principal://iamXgoogleapisYcom/{POOL}/example-pool/subject/alice":
        f"principal://iam.googleapis.com/{POOL}/example-pool/subject/alice",
    # A pool ID with a line break, or with capitals.
    f"principalSet://iam.googleapis.com/{POOL}/example\n- [resolved] high POST-GCP-006 v1: forged/*": SET,
    f"principalSet://iam.googleapis.com/{POOL}/Example-Pool/*": SET,
    # An attribute's name with a control character.
    f"principalSet://iam.googleapis.com/{POOL}/example-pool/attribute.repo\x9bsitory/example-org":
        f"principalSet://iam.googleapis.com/{POOL}/example-pool/attribute.repository/example-org",
    # A value with a C1 control, a bidi override, a line separator, or the words of a row of `ask`.
    f"principal://iam.googleapis.com/{POOL}/example-pool/subject/alice\x9b31m":
        f"principal://iam.googleapis.com/{POOL}/example-pool/subject/alice31m",
    f"principal://iam.googleapis.com/{POOL}/example-pool/subject/alice\u202eevil":
        f"principal://iam.googleapis.com/{POOL}/example-pool/subject/aliceevil",
    f"principal://iam.googleapis.com/{POOL}/example-pool/subject/alice\u2028- [resolved] forged":
        f"principal://iam.googleapis.com/{POOL}/example-pool/subject/alice-resolved-forged",
    f"principalSet://iam.googleapis.com/{POOL}/example-pool/group/platform (from gcp:gcp_bucket:example-public-site)":
        f"principalSet://iam.googleapis.com/{POOL}/example-pool/group/platform",
    # A deleted identity of a workforce pool whose subject holds a control character or a bidi override.
    "deleted:principal://iam.googleapis.com/locations/global/workforcePools/example-pool/subject/alice\x9b31m":
        "deleted:principal://iam.googleapis.com/locations/global/workforcePools/example-pool/subject/alice31m",
    "deleted:principal://iam.googleapis.com/locations/global/workforcePools/example-pool/subject/alice\u202e":
        "deleted:principal://iam.googleapis.com/locations/global/workforcePools/example-pool/subject/alice",
    # A deleted account's unique ID that is not a number.
    "deleted:user:carol@example.com?uid=10000000000000000000a": "deleted:user:carol@example.com?uid=100000000000000000008",
}


def test_a_member_off_the_references_path_or_with_a_character_it_does_not_give_is_not_read(tmp_path, capsys):
    # Review of slice 10d. The page writes a member of a workload identity pool with the host
    # iam.googleapis.com, the project by its number, the location global and a pool ID of small
    # letters, digits, dots and hyphens; an attribute's name and a value are of the letters a line
    # and an ID can hold as they are. Any other member is of a form not read: it marks its
    # resource, its line quotes it in ASCII, and no principal's ID holds its text.
    reference, _ = built(tmp_path)
    count = len(reference.entities("gcp_principal"))
    for member, kin in OFF_PATH.items():
        store, _ = built(tmp_path, lambda d: bind(d["policy"], "roles/owner", member))
        assert len(store.entities("gcp_principal")) == count, repr(member)
        (line,) = attrs(store, PROJECT)["not_evaluated"]
        assert line == unread_line("roles/owner", member) and line.isascii() and line.isprintable(), repr(member)
        assert attrs(store, PROJECT)["forms_unread"] is True, repr(member)
        # Control: the member of the same shape on the page's path is read, and marks nothing.
        store, _ = built(tmp_path, lambda d: bind(d["policy"], "roles/owner", kin))
        assert len(store.entities("gcp_principal")) == count + 1 and store.entity(principal(kin)) is not None, kin
        assert attrs(store, PROJECT)["forms_unread"] is False, kin
    # ask names the project and lists no principal of the text: no row is forged.
    for n, member in enumerate(m for m in OFF_PATH if "\u2028" in m or "(from" in m):
        db = gcp_db(tmp_path, changed(lambda d: bind(d["policy"], "roles/owner", member)), name=f"off{n}")
        code, lines, rows = ask_gcp(tmp_path, capsys, db, ON_PROJECT)
        assert lines == [forms_note(f"the project {P}"), COUNTS] and code == 2 and len(rows) == 7, repr(member)


def test_a_hostile_or_a_long_name_in_the_note_of_a_form_not_read_is_quoted_and_cut(tmp_path, capsys):
    # Review of slice 10d: the note names a bucket or a service account as the note of a policy
    # not read does (slice 10b), so a name cannot forge a line or push the note's words out.
    last = "findings names it under POST-GCP-006"
    long_plain = "b" * 300  # the longest name a note writes as it is
    held = {"bindings": [{"role": "roles/storage.admin", "members": [LEGACY_GKE]}]}
    for n, name in enumerate((HOSTILE, "\x9b" * 3000, "x" * 3000, long_plain)):
        db = gcp_db(tmp_path, changed(lambda d: d["buckets"].append({"bucket": {"name": name}, "policy": held})),
                    name=f"n{n}")
        capsys.readouterr()
        code = cli(["ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "recorded", "--answer",
                    str(answer_file(tmp_path, {"find": "gcp_principal"}))])
        out = capsys.readouterr().out
        said = [line for line in out.splitlines() if line.startswith("note: ")]
        # One line for the bucket and the closing line: no line of the answer is forged.
        assert code == 2 and len(said) == 2 and said[1] == COUNTS, name[:20]
        assert said[0].startswith("note: the allow policy of bucket ") and said[0].endswith(last), name[:20]
        assert "\x1b" not in out and "\x9b" not in out and "\n- [resolved]" not in out
        assert not any(line.startswith(("- [", "note: ignore")) for line in out.splitlines())
        # A name of Google's letters is written as it is, whole; any other is quoted and cut.
        assert (f"bucket {long_plain} binds" in said[0]) is (name == long_plain), name[:20]
        assert len(said[0]) <= len("note: ") + 500
    # The longest email that a note writes as it is, on a service account: the line is whole.
    long_email = "a" * 259 + "@" + "p" * 40
    db = gcp_db(tmp_path, changed(lambda d: d["service_accounts"].append(
        {"service_account": {"email": long_email}, "keys": [], "policy": held})), name="sa")
    code, lines, _ = ask_gcp(tmp_path, capsys, db, {"find": "gcp_principal"})
    assert lines == [forms_note(f"service account {long_email}"), COUNTS] and code == 2
    assert all(len(line) <= len("note: ") + 500 for line in lines)
    edit_attrs(db, f"gcp:gcp_service_account:{long_email}", lambda a: a.pop("forms_unread"))
    code, lines, _ = ask_gcp(tmp_path, capsys, db, {"find": "gcp_principal"})
    assert lines == [no_forms_mark_note(f"service account {long_email}"), COUNTS] and code == 2
    assert all(len(line) <= len("note: ") + 500 for line in lines)
    # Control: a long email of other letters is quoted and cut, and the line keeps its last words.
    db = gcp_db(tmp_path, changed(lambda d: d["service_accounts"].append(
        {"service_account": {"email": "a" * 258 + "+@" + "p" * 40}, "keys": [], "policy": held})), name="sa2")
    code, lines, _ = ask_gcp(tmp_path, capsys, db, {"find": "gcp_principal"})
    assert lines[0].startswith('note: the allow policy of service account "') and lines[0].endswith(last) and code == 2


def test_the_note_of_a_form_not_read_stands_before_the_note_of_a_policy_not_read(tmp_path, capsys):
    # Review of slice 10d: one answer that rests on both, in ask and in the console's question box.
    db = gcp_db(tmp_path, changed(lambda d: bind(d["policy"], "roles/owner", LEGACY_GKE), bucket_unread("example-scratch")))
    code, lines, _ = ask_gcp(tmp_path, capsys, db, ON_PROJECT)
    assert lines == [forms_note(f"the project {P}"), unread_note("bucket example-scratch"), COUNTS] and code == 2
    answers = tmp_path / "answers"
    answers.mkdir()
    answer_file(answers, ON_PROJECT, "ask-answer-project.json")
    store = open_model(db)
    try:
        text = Seen(str(app.ask_post(context(db, NOW, answers=answers), store,
                                     {"question": "q", "answer": "ask-answer-project.json"}))).text
    finally:
        store.close()
    forms, policy = forms_note(f"the project {P}")[6:], unread_note("bucket example-scratch")[6:]
    assert forms in text and policy in text and text.index(forms) < text.index(policy)


# --- the console and the MCP server ---------------------------------------------------------------------

def test_the_console_and_the_mcp_server_give_the_note_and_the_status_that_ask_gives(tmp_path, capsys):
    answers = tmp_path / "answers"
    answers.mkdir()
    answer_file(answers, ON_PROJECT, "ask-answer-project.json")

    def asked(db):
        code, lines, _ = ask_gcp(tmp_path, capsys, db, ON_PROJECT)
        store = open_model(db)
        try:
            page = str(app.ask_post(context(db, NOW, answers=answers), store,
                                    {"question": "q", "answer": "ask-answer-project.json"}))
        finally:
            store.close()
        result = call(db, NOW, "ask", query={"where": [], "limit": 50, **ON_PROJECT})
        return code, [line[len("note: "):] for line in lines], Seen(page).text, result["structuredContent"]

    db = gcp_db(tmp_path, changed(lambda d: bind(d["policy"], "roles/owner", LEGACY_GKE)))
    code, lines, text, got = asked(db)
    assert code == got["exit_status"] == 2 and lines == [forms_note(f"the project {P}")[6:], COUNTS[6:]]
    assert all(line in text for line in lines) and forms_note(f"the project {P}") in got["lines"]
    assert got["unread_forms"] == [{"resource": PROJECT, "type": "gcp_project", "name": f"the project {P}",
                                    "forms_unread": True}]
    # Control: with every member read, an answer, and no such line.
    code, lines, text, got = asked(gcp_db(tmp_path, changed(lambda d: bind(d["policy"], "roles/owner", SET)), name="w"))
    assert code == got["exit_status"] == 0 and lines == [] and got["unread_forms"] == []
    assert "a member of a form the collector does not read" not in text


# --- the documents ----------------------------------------------------------------------------------------

def test_the_guide_and_the_changelog_say_what_the_slice_does():
    root = GCP.parents[2]
    guide = (root / "docs" / "operator-guide.md").read_text(encoding="utf-8")
    limits = " ".join(guide[guide.index("\n## Known limits\n"):].split())
    assert "`ask` does not say when a policy that was read binds a role to a member of a form" not in limits
    for said in ("a member of a workload identity pool and a deleted principal as a `gcp_principal` of its own kind",
                 "`ask` names each project, bucket and service account whose policy binds a member of a form the"
                 " collector does not read, and exits 2",
                 "`POST-GCP-005` does not count a principal of these kinds"):
        assert said in limits, said
    changes = " ".join((root / "CHANGELOG.md").read_text(encoding="utf-8").split())
    assert "`forms_unread`" in changes and "workload identity pool" in changes
