"""The console's first page: the plain-words guide, the order of the list, and what the page
says when part of the environment was not read. Recorded fixtures only; no network."""

import re

from codeguardian.cli import main as cli
from codeguardian.v2.rules import load_rules
from codeguardian.v2.schema import FixedClock
from codeguardian.v2.ui import app
from codeguardian.v2.ui.guide import GUIDE, explain
from codeguardian.v2.ui.server import Context
from v2_helpers import ENTRA, FX, GITHUB, NOW, SNAPSHOT_AT


def ingest(db, *args, at=SNAPSHOT_AT):
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", at, *map(str, args)]) in (0, 2, 3)


def model(tmp_path, github=False, entra=False, aws=True):
    db = tmp_path / "m.db"
    if aws:
        ingest(db, "--aws-iam", FX / "aws/iam.json", "--aws-buckets", FX / "aws/s3-buckets.json", "--aws-tags",
               FX / "aws/s3-tags.json", "--k8s", FX / "k8s/state.json", "--ai", FX / "ai/inventory.json")
    if github:
        ingest(db, "--github", GITHUB, at="2026-11-14T09:56:00Z")
    if entra:
        ingest(db, "--entra", ENTRA, at="2026-11-14T09:57:00Z")
    return db


def render_start(db):
    ctx = Context(db, FixedClock(NOW), 0)
    store = app.ReadOnlyStore(db)
    try:
        return str(app.start(ctx, store, {})), store.findings()
    finally:
        store.close()


def text_of(page):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))


def test_every_rule_has_plain_words_and_the_guide_names_no_rule_that_is_gone():
    rule_ids = {r["id"] for r in load_rules()}
    assert rule_ids == set(GUIDE)
    for rule_id in rule_ids:
        words = explain(rule_id)
        assert all(words[k].strip() for k in ("headline", "why", "fix")), rule_id
        assert len(words["headline"]) <= 100, rule_id
    assert explain("NO-SUCH-RULE") is None


def test_the_list_is_ordered_by_severity_then_kind_then_new_then_age_and_one_rule_stands_together():
    def f(fid, rule, sev, kind, first):
        return {"finding_id": fid, "rule_id": rule, "severity": sev, "kind": kind, "first_seen": first, "status": "open"}

    cut = {"at": "2026-11-14T10:00:00Z", "sources": ["aws.state"]}
    rows = [f("a", "POST-1", "high", "posture", "2026-11-14T09:00:00Z"),
            f("b", "PATH-1", "high", "path", "2026-11-14T09:30:00Z"),
            f("c", "DET-1", "high", "detection", "2026-11-14T09:00:00Z"),
            f("d", "POST-2", "critical", "posture", "2026-11-14T09:59:00Z"),
            f("e", "PATH-1", "high", "path", "2026-11-14T10:00:00Z"),
            f("g", "PATH-2", "high", "path", "2026-11-14T09:00:00Z"),
            f("h", "POST-1", "medium", "posture", "2026-11-14T08:00:00Z")]
    order = [x["finding_id"] for x in app.fix_order(rows, cut, True)]
    # critical first; then the high paths, the new one before the older two, those by age; then detection; then posture.
    assert order == ["d", "e", "g", "b", "c", "a", "h"]
    assert order == [x["finding_id"] for x in app.fix_order(list(reversed(rows)), cut, True)]
    # With nothing to mark as new, age alone orders the paths.
    assert [x["finding_id"] for x in app.fix_order(rows, cut, False)][1:4] == ["g", "b", "e"]
    groups = [[x["finding_id"] for x in g] for g in app.fix_groups(app.fix_order(rows, cut, True))]
    assert groups == [["d"], ["e", "b"], ["g"], ["c"], ["a", "h"]]


def test_the_first_page_lists_open_findings_in_that_order_with_why_and_next_step(tmp_path):
    page, rows = render_start(model(tmp_path, github=True, entra=True))
    open_rows = [f for f in rows if f["status"] == "open"]
    store = app.ReadOnlyStore(tmp_path / "m.db")
    cut = app.last_snapshot(store)
    marking = app.marks_new(store, cut)
    store.close()
    assert marking  # three snapshots at three times: "new" says something
    groups = app.fix_groups(app.fix_order(open_rows, cut, marking))
    assert len(groups) > app.FIRST
    heads = re.findall(r"<h3><a href=\"[^\"]+\">([^<]+)</a></h3>", page)
    assert heads == [GUIDE[g[0]["rule_id"]][0] for g in groups[: app.FIRST]]
    words = text_of(page)
    for g in groups[: app.FIRST]:
        headline, why, fix = GUIDE[g[0]["rule_id"]]
        assert why in words and fix in words and g[0]["rule_id"] in page
    assert f"{len(open_rows)} findings are open, from {len(groups)} rules." in words
    assert "It is not a score" in words
    # Every finding of a listed rule can be reached: by its own link, or by the rule's list.
    for g in groups[: app.FIRST]:
        for x in g[:3]:
            assert f'href="/finding?id={x["finding_id"]}"' in page


def test_no_open_finding_with_a_source_unread_is_said_to_be_no_clean_result(tmp_path):
    db = tmp_path / "m.db"
    ingest(db, "--ai", FX / "ai/inventory.json")
    page, rows = render_start(db)
    assert not [f for f in rows if f["status"] == "open"]
    words = text_of(page)
    assert "No finding is open in what was read. That is not a clean result" in words
    assert "Nothing is open." not in words
    assert 'class="coverage"' in page and "never run" in words
    assert "No activity record has been read." in words
    assert "<ol" not in page


def test_a_name_from_the_environment_is_text_on_the_first_page(tmp_path, monkeypatch):
    db = model(tmp_path)
    monkeypatch.setattr(app, "short_name", lambda store, eid: '<img src=x onerror=alert(1)>"\u202e')
    page, _ = render_start(db)
    assert "&lt;img src=x onerror=alert(1)&gt;&quot;" in page
    assert "<img" not in page
    assert "\u202e" not in page


def test_the_stylesheet_is_in_the_package_and_fetches_nothing():
    from codeguardian.v2.ui.style import CSS

    assert ".fixes" in CSS and ".coverage" in CSS
    for outside in ("url(", "@import", "http:", "https:", "//"):
        assert outside not in CSS, outside
    assert not list((app.Path(app.__file__).parent).rglob("*.css"))
