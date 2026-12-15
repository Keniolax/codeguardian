"""The documents of slice 8j against the code they describe.

The operator guide's tables (exit statuses, the calls each export may make, the rules, the
sources and their refresh periods) are read from the guide and compared with the code, so a
change to either that the other lacks fails a test. The guide's schedule script runs against
fake `aws` and `kubectl` programs. The README's first commands run on the recorded fixture. Every
relative link of the documents names a file, and a heading, that exist.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from codeguardian import export
from codeguardian.export.__main__ import main as export_main
from codeguardian.v2 import render
from codeguardian.v2.cli import COMMANDS, NO_ANSWER, REACH_EXIT, add_subcommands
from codeguardian.v2.rules import load_rules
from codeguardian.v2.schema import (ESTATE, FUTURE_MARGIN_SECONDS, REFRESH_SECONDS, STALE_AFTER_MAX_SECONDS,
                                    STALE_AFTER_MIN_SECONDS, TOOL_VERSION)
from test_v2_export import KUBECTL_GET, aws_error, fake_cli, recorded_plan, tagging  # noqa: F401 (a fixture)
from test_v2_machine_output import _statuses
from v2_helpers import fixture

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "operator-guide.md"
DOCUMENTS = ("README.md", "SECURITY.md", "CHANGELOG.md", "docs/operator-guide.md", "docs/build-diary.md")
EXPORT_KINDS = ("aws", "k8s", "github", "entra", "gcp", "falco")
# What each placeholder of the guide's call tables stands for: values of the form the export
# checks before it makes the call.
FILL = {"{bucket}": "example-bucket", "{region}": "eu-west-1", "{context}": "lab", "{namespace}": "falco",
        "{selector}": "app.kubernetes.io/name=falco", "{time}": "2026-12-05T09:00:00.000000Z",
        "{dir}": "/srv/exports", "{owner}": "example-org", "{repo}": "web-frontend", "{branch}": "main",
        "{n}": "1", "{id}": "00000000-0000-0000-0000-000000000001", "{project}": "example-project-1",
        "{email}": "reports@example-project-1.iam.gserviceaccount.com"}


def section(text, title):
    """The text under a heading, up to the next heading of the same or a higher level. A line in
    a fenced block is never a heading: the schedule script's comments start with "#"."""
    level = len(title) - len(title.lstrip("#"))
    lines = text.split("\n")
    start, fenced = lines.index(title) + 1, False
    for i in range(start, len(lines)):
        fenced ^= lines[i].startswith("```")
        heading = re.match(r"(#+) ", lines[i])
        if not fenced and heading and len(heading[1]) <= level:
            return "\n".join(lines[start:i])
    return "\n".join(lines[start:])


def rows(text):
    """The cells of each body row of the Markdown tables in a text, code marks taken off."""
    out = []
    for line in text.split("\n"):
        if line.startswith("|") and not re.fullmatch(r"\|(?:\s*:?-+:?\s*\|)+", line):
            out.append([c.strip().strip("`") for c in line.strip().strip("|").split(" | ")])
    return [r for r in out if r[0] not in ("Command", "Call", "Path", "Rule", "Source", "Version")]


def guide():
    return GUIDE.read_text(encoding="utf-8")


def code_statuses(capsys):
    """The statuses the help of each v2 verb and each export kind names."""
    ap = argparse.ArgumentParser()
    add_subcommands(ap.add_subparsers())
    out = {f"codeguardian {name}": _statuses(p.epilog) for name, p in ap._subparsers._group_actions[0].choices.items()}
    for kind in EXPORT_KINDS:
        with pytest.raises(SystemExit):
            export_main([kind, "--help"])
        out[f"codeguardian-export {kind}"] = _statuses(capsys.readouterr().out)
    return out


def table_statuses(text):
    out = {}
    for command, status, _meaning in rows(section(text, "## Exit statuses")):
        out.setdefault(command, set()).add(int(status))
    return out


def test_the_guide_gives_each_command_exactly_the_exit_statuses_its_help_names(capsys):
    expected = code_statuses(capsys)
    assert table_statuses(guide()) == expected
    # Control: the reading finds each command's statuses, and a table that leaves one out, or
    # gives the export's 5 to another command, differs.
    assert expected["codeguardian ingest"] == {0, 1, 2, 3, 4} and expected["codeguardian-export aws"] == {0, 2, 5}
    assert expected["codeguardian-export k8s"] == {0, 2} and len(expected) == 19
    assert expected["codeguardian-export gcp"] == {0, 2, 5}
    short = guide().replace("| `codeguardian ingest` | 4 |", "| `codeguardian ingest` | 3 |")
    assert table_statuses(short) != expected


def words(text):
    return set(re.findall(r"[a-z0-9-]+", text.lower().replace("`", "")))


def help_meanings(capsys):
    """What the help of each v2 verb and export kind says each status means: the words of the
    status's first clause, before a comma, a colon, a semicolon or a parenthesis."""
    ap = argparse.ArgumentParser()
    add_subcommands(ap.add_subparsers())
    texts = {f"codeguardian {name}": p.epilog for name, p in ap._subparsers._group_actions[0].choices.items()}
    for kind in EXPORT_KINDS:
        with pytest.raises(SystemExit):
            export_main([kind, "--help"])
        texts[f"codeguardian-export {kind}"] = capsys.readouterr().out
    out = {}
    for command, text in texts.items():
        text = " ".join((text or "").split())
        text = text[text.index("exit status:"):]
        starts = list(re.finditer(r"(?:exit status: |, )([0-9]+) (?=[a-z(])", text))
        for m, after in zip(starts, starts[1:] + [None]):
            said = text[m.end():after.start() if after else len(text)]
            out[(command, int(m[1]))] = words(re.split(r"[,:;(]", said)[0])
    return out


def test_the_guide_gives_each_status_the_meaning_its_help_gives(capsys):
    # The review of slice 8j: the test above reads the numbers only, so a table that gave
    # reach's 1 the meaning of 2 passed, and a script written from it reads "not evaluated" as
    # "denied". Each row's meaning holds every word of the first clause of its help's text.
    said = help_meanings(capsys)
    table = {(command, int(status)): meaning for command, status, meaning in rows(section(guide(), "## Exit statuses"))}
    assert set(table) == set(said)
    assert [key for key in table if not said[key] <= words(table[key])] == []
    # reach's statuses are answers: each row says the answer the code gives its status.
    for answer, status in {**REACH_EXIT, "no answer": NO_ANSWER}.items():
        assert table[("codeguardian reach", status)].startswith(answer), answer
    # Control: the first clauses tell ingest's 3 from its 4, and reach's 1 from its 2.
    assert not said[("codeguardian ingest", 4)] <= words(table[("codeguardian ingest", 3)])
    assert not said[("codeguardian reach", 2)] <= words(table[("codeguardian reach", 1)])
    assert said[("codeguardian reach", 1)] == {"denied"}


def test_the_guides_time_bounds_are_the_codes():
    # The review of slice 8j: the margin for a time later than the clock, and the bounds of a
    # refresh period, are figures an operator plans by.
    text = " ".join(guide().split())
    minutes = FUTURE_MARGIN_SECONDS // 60
    # ingest, watch, and a model that holds a change record so dated (slice 8n)
    assert text.count(f"more than {minutes} minutes later than the clock") == 3
    low, high = STALE_AFTER_MIN_SECONDS // 3600, STALE_AFTER_MAX_SECONDS // 86400
    assert f"from `{low}h` to `{high}d`" in text
    # Control: the margin is ten minutes, and a period runs from an hour to thirty days.
    assert (minutes, low, high) == (10, 1, 30)


def calls(text):
    """Each call the guide's tables list, as the argument list the export would pass."""
    out = []
    body = section(text, "## What each export runs")
    for title in ("### AWS, Kubernetes, Falco and local reads", "### GitHub", "### Microsoft Entra ID",
                  "### Google Cloud"):
        for row in rows(section(body, title)):
            call = row[0]
            if title == "### Google Cloud" and not call.startswith("gcloud "):
                continue  # the table of privileged roles, which test_v2_gcp.py reads
            for key, value in FILL.items():
                call = call.replace(key, value)
            out.append(["az", "rest", "--method", "get", "--url", export.GRAPH + call, "--output", "json"]
                       if title == "### Microsoft Entra ID" else call.split(" "))
    return out


def test_the_guide_lists_every_call_each_export_may_make_and_only_those():
    listed = calls(guide())
    refused = [c for c in listed if not export.allowed(c)]
    assert refused == []
    for prefix in export.READ_ONLY:
        assert any(tuple(c[:len(prefix)]) == prefix for c in listed), prefix
    gh = [c[2] for c in listed if c[:2] == ["gh", "api"]]
    az = [c[5] for c in listed if c[:2] == ["az", "rest"]]
    assert len(gh) == len(export.GH_READS) and len(az) == len(export.AZ_READS)
    assert all(sum(bool(p.fullmatch(path)) for path in gh) == 1 for p in export.GH_READS)
    assert all(sum(bool(p.fullmatch(url)) for url in az) == 1 for p in export.AZ_READS)
    assert sum(c[:2] == ["kubectl", "logs"] for c in listed) == 1
    gcloud = [c for c in listed if c[0] == "gcloud"]
    assert len(gcloud) == len(export.GCLOUD_READS) == 7
    assert all(sum(len(c) == len(read) and all(p.fullmatch(a) for p, a in zip(read, c)) for c in gcloud) == 1
               for read in export.GCLOUD_READS)
    # Control: the same check refuses a call that writes, and a call with an option gh reads as
    # a write; a guide that lists one would fail above.
    assert not export.allowed(["gh", "api", "-X", "DELETE", "repos/example-org/web-frontend"])
    assert not export.allowed(["gh", "api", "repos/example-org/web-frontend/collaborators"])
    assert not export.allowed(["aws", "s3api", "put-bucket-tagging", "--bucket", "example-bucket"])
    assert not export.allowed(["gcloud", "projects", "set-iam-policy", "example-project-1", "policy.json", "--format=json"])


def test_the_guide_lists_every_rule_with_its_kind_severity_and_title():
    listed = [tuple(r) for r in rows(section(guide(), "## Rules"))]
    loaded = [(r["id"], r["kind"], r["severity"], r["title"]) for r in load_rules()]
    assert sorted(listed) == sorted(loaded) and len(listed) == len(set(listed)) == 47
    # Control: one severity changed in the table is a difference.
    wrong = [("POST-K8S-001", "posture", "medium", t) if i == "POST-K8S-001" else (i, k, s, t)
             for i, k, s, t in listed]
    assert sorted(wrong) != sorted(loaded)
    # The README and the changelog count the rules of each kind.
    kinds = {k: sum(r[1] == k for r in loaded) for k in ("posture", "path", "detection")}
    counted = f"{kinds['posture']} posture, {kinds['path']} path and {kinds['detection']} detection"
    # Each count is read whole, so "140 rules" does not hold "40 rules" (the review of slice 6i).
    total, each = (re.compile(rf"(?<![0-9]){re.escape(s)}") for s in (f"{len(loaded)} rules", counted))
    for name in ("README.md", "CHANGELOG.md"):
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        assert total.search(text) and each.search(text), name
    # Control: a digit before either count is a different count.
    assert not total.search(f"1{len(loaded)} rules") and not each.search(f"1{counted}")
    assert total.search(f"- {len(loaded)} rules") and each.search(f": {counted}")


def test_the_guide_gives_each_source_its_estate_and_default_refresh_period():
    listed = rows(section(guide(), "## Sources and refresh periods"))
    expected = [[name, ESTATE.get(name, "none"), render.period_text(REFRESH_SECONDS[name])]
                for name in render.COLLECTORS]
    assert listed == expected
    # Control: the Kubernetes source's period is an hour, the others' a day.
    assert expected[1] == ["k8s.state", "Kubernetes cluster", "1 h"] and expected[0][2] == "24 h"


def schedule_script():
    body = section(guide(), "## Schedule")
    return re.search(r"```sh\n(#!/bin/sh\n.*?)```", body, re.S)[1]


def wrappers(bin_dir, findings_now=None, export_now=None):
    """`codeguardian`, `codeguardian-export` and `python3` as the wheel would put them on PATH.
    findings_now gives `codeguardian findings` a --now, and export_now gives each export one."""
    for name, args in (("codeguardian", "-m codeguardian"), ("codeguardian-export", "-m codeguardian.export"),
                       ("python3", "")):
        p = bin_dir / name
        later = ""
        if name == "codeguardian" and findings_now:
            later = f'[ "$1" = findings ] && set -- "$@" --now {findings_now}\n'
        if name == "codeguardian-export" and export_now:
            later = f'set -- "$@" --now {export_now}\n'
        p.write_text(f'#!/bin/sh\n{later}exec "{sys.executable}" {args} "$@"\n')
        p.chmod(0o755)


def run_schedule(tmp_path, script, cluster="lab"):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), CODEGUARDIAN_DB=str(tmp_path / "model.db"),
               CODEGUARDIAN_EXPORTS=str(tmp_path / "exports"), CODEGUARDIAN_CLUSTER=cluster)
    # umask 022, the common one, so the script's own umask is what keeps its files to its account.
    return subprocess.run(["sh", str(script)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=300,
                          umask=0o022)


def checked(stderr):
    """The lines the script's check writes: a source it exports that is not current, and why."""
    return re.findall(r"^(?:aws|k8s)\.state: [a-z_]+$", stderr, re.M)


@pytest.mark.parametrize("case", ["all-read", "aws-part-not-read", "k8s-fails-later", "another-cluster",
                                  "a-source-goes-stale", "ingest-refuses-an-older-export"])
def test_the_guides_schedule_script_ingests_what_it_may_and_exits_as_the_guide_says(tmp_path, fake_cli, case):
    later = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    wrappers(tmp_path / "fakebin", findings_now=later if case == "a-source-goes-stale" else None)
    script = tmp_path / "codeguardian-hourly"
    script.write_text(schedule_script())
    plan = recorded_plan()
    if case == "aws-part-not-read":
        plan[tagging(next(iter(fixture("aws/s3-tags.json"))))] = aws_error("AccessDenied")
    fake_cli(plan)
    first = run_schedule(tmp_path, script)
    findings = (tmp_path / "exports" / "findings.json").read_text()
    if case in ("all-read", "aws-part-not-read"):
        # Both sources applied and current; GitHub, Entra ID and the inventory never ran, and the
        # script does not count them. A part not read opens its finding.
        assert first.returncode == 0, first.stderr
        assert '"name": "github.state"' in findings and '"state": "never_run"' in findings
        assert ('"rule_id": "POST-S3-001"' in findings) == (case == "aws-part-not-read")
        # The review of slice 8j: the script's umask keeps what it writes to its own account, the
        # two documents and the directory the first export made, which hold the estate's names.
        made = [tmp_path / "exports", tmp_path / "exports" / "ingest.json", tmp_path / "exports" / "findings.json"]
        assert [oct(p.stat().st_mode & 0o777) for p in made] == ["0o700", "0o600", "0o600"]
        return
    ingested = json.loads((tmp_path / "exports" / "ingest.json").read_text())
    if case == "a-source-goes-stale":
        # The review of slice 8j: both exports were ingested, and findings reads the model two
        # hours on, past the Kubernetes source's period of one hour. Only the check fails the run.
        assert ingested["exit_status"] == 0
        assert first.returncode == 1 and checked(first.stderr) == ["k8s.state: stale"]
        return
    assert first.returncode == 0, first.stderr
    if case == "ingest-refuses-an-older-export":
        # The review of slice 8j: exports dated before the ones applied are refused (status 3),
        # and both sources are still current, so only ingest's status fails the run.
        wrappers(tmp_path / "fakebin", export_now="2026-01-01T00:00:00Z")
        second = run_schedule(tmp_path, script)
        assert json.loads((tmp_path / "exports" / "ingest.json").read_text())["exit_status"] == 3
        assert second.returncode == 1 and "ingest: see" in second.stderr and checked(second.stderr) == []
        return
    if case == "k8s-fails-later":
        fake_cli({**plan, KUBECTL_GET: {"code": 1, "stderr": "error: the server is not there\n"}})
        second = run_schedule(tmp_path, script)
        # The source is still current, so only the failed export makes the run fail.
        assert second.returncode == 1 and "k8s: the export failed" in second.stderr
        return
    second = run_schedule(tmp_path, script, cluster="other")
    assert second.returncode == 4 and "another estate" in second.stderr


def test_the_readmes_first_commands_print_what_the_readme_says(tmp_path):
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    body = section(text, "### Version 2 on the recorded data")
    block = re.search(r"```\n(.*?)```", body, re.S)[1].split("\n", 1)[1]  # without the install line
    (tmp_path / "src").symlink_to(ROOT / "src")
    (tmp_path / "fixtures").symlink_to(ROOT / "fixtures")
    block = block.replace(".venv/bin/python", f'"{sys.executable}"')
    run = subprocess.run(["sh", "-c", block], cwd=tmp_path, capture_output=True, text=True, timeout=300,
                         env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"})
    out = run.stdout
    said = set(re.findall(r"`((?:POST|PATH|DET)-[A-Z0-9-]+)`", body.split("```", 2)[2].split("\n\n")[1]))
    shown = re.findall(r"\[open\] \w+ (\S+) v", out)
    assert "opened 4, resolved 0 findings" in out and len(shown) == 4 and set(shown) == said
    # The review of slice 8j: the README's count and exit status are the ones printed.
    told = " ".join(body.split())
    assert f"The first command opens {len(shown)} findings" in told
    assert f"It ends with `exit {re.search(r'exit ([0-9]+)$', out.rstrip())[1]}`." in told
    assert out.rstrip().endswith("exit 2")
    assert "source github.state: NEVER RUN" in out and "source entra.state: NEVER RUN" in out
    assert "source gcp.state: NEVER RUN" in out and "GitHub, Entra ID and Google Cloud sources never ran" in told
    # Control: the rules the README names are the ones the model holds open, not any three.
    assert said == {"POST-IAM-001", "POST-K8S-001", "PATH-EXPOSED-001"}


def backup_command():
    body = section(guide(), "## Backup and restore")
    return re.search(r'^python3 (-c ".*") model\.db backup\.db$', body, re.M)[1]


def test_the_guides_backup_command_copies_the_model_and_creates_none(tmp_path):
    # The review of slice 8j: the command first given opened its source with sqlite3.connect,
    # which creates a file that is not there. Given a wrong path, it exited 0 and left an empty
    # model there and a backup that held nothing. A directory name that a URI must encode.
    here = tmp_path / "a b#c%d?e"
    here.mkdir()
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    f, now = ROOT / "fixtures" / "chain", "2026-11-14T10:30:00Z"

    def cg(*args):
        return subprocess.run([sys.executable, "-m", "codeguardian", *args], cwd=here, env=env, capture_output=True,
                              text=True, timeout=300)

    made = cg("ingest", "--db", "model.db", "--now", now, "--at", "2026-11-14T09:55:00Z", "--aws-iam",
              f / "aws" / "iam.json", "--aws-buckets", f / "aws" / "s3-buckets.json", "--aws-tags",
              f / "aws" / "s3-tags.json", "--k8s", f / "k8s" / "state.json", "--ai", f / "ai" / "inventory.json")
    assert made.returncode == 0, made.stderr

    def backup(src, dst):
        line = f'umask 077; "{sys.executable}" {backup_command()} {src} {dst}'
        return subprocess.run(["sh", "-c", line], cwd=here, env=env, capture_output=True, text=True, timeout=300)

    assert backup("model.db", "backup.db").returncode == 0
    assert oct((here / "backup.db").stat().st_mode & 0o777) == "0o600"
    held = cg("findings", "--db", "model.db", "--now", now).stdout
    assert cg("findings", "--db", "backup.db", "--now", now).stdout == held and held.count("[open]") == 4
    # Control: a path with no file at it ends the command with an error, and no file is written.
    missing = backup("modle.db", "other.db")
    assert missing.returncode == 1 and "unable to open database file" in missing.stderr
    assert not (here / "modle.db").exists() and not (here / "other.db").exists()


NOW_ARGS = {"ingest": ["--ai", "fixtures/chain/ai/inventory.json"], "watch": ["--input", os.devnull],
            "findings": [], "incidents": [], "plan": ["--incident", "0"],
            "explain": ["--provider", "recorded", "--answer", os.devnull, "--incident", "0"],
            "ask": ["--question", "x", "--provider", "recorded", "--answer", os.devnull],
            "reach": ["--from", "a/b", "--to", "c/d", "--port", "80"], "prune": [],
            "forward": ["--out", os.devnull], "serve": [], "console": []}


def test_the_guide_names_each_verb_that_a_now_not_a_time_stops_with_a_traceback(tmp_path):
    # The review of slice 8j: the known limits named five verbs, and plan and explain stop the
    # same way. Each verb that takes --now is run with one that is not a time.
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    db = str(tmp_path / "model.db")

    def cg(*args):
        return subprocess.run([sys.executable, "-m", "codeguardian", *args], cwd=ROOT, env=env, capture_output=True,
                              text=True, timeout=300)

    assert cg("ingest", "--db", db, "--now", "2026-11-14T10:30:00Z", *NOW_ARGS["ingest"]).returncode == 0
    ended = {}
    for verb, extra in NOW_ARGS.items():
        run = cg(verb, "--db", db, "--now", "not-a-time", *extra)
        ended[verb] = (run.returncode, "Traceback (most recent call last)" in run.stderr)
    limit = re.search(r"A `--now` that is not an RFC 3339 time ends (.*?) with a Python traceback",
                      " ".join(guide().split()))[1]
    assert set(re.findall(r"`([a-z]+)`", limit)) == {verb for verb, (code, trace) in ended.items() if trace}
    assert {code for code, trace in ended.values() if trace} == {1}
    # Control: reach answers 3 and prune refuses in one line, as the guide says, and forward, serve
    # and console exit 2; bench takes no --now.
    assert ended["reach"] == (3, False) and ended["prune"] == (1, False) and ended["forward"] == (2, False)
    assert ended["serve"] == (2, False) and ended["console"] == (2, False)
    assert set(NOW_ARGS) == set(COMMANDS) - {"bench"}


def slug(heading):
    """The anchor GitHub gives a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def broken_links(path, text):
    out = []
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if re.match(r"[a-z]+:", target):
            continue
        name, _, anchor = target.partition("#")
        dest = (path.parent / name).resolve() if name else path
        if not dest.exists():
            out.append(target)
        elif anchor and anchor not in {slug(h) for h in re.findall(r"^#+ (.+)$", dest.read_text(encoding="utf-8"), re.M)}:
            out.append(target)
    return out


def test_every_relative_link_of_the_documents_names_a_file_and_heading_that_exist():
    for name in DOCUMENTS:
        path = ROOT / name
        assert broken_links(path, path.read_text(encoding="utf-8")) == [], name
    # Control: a link to a file that is not there, and to a heading that is not there, are found.
    readme = ROOT / "README.md"
    assert broken_links(readme, "[a](docs/no-such-file.md) [b](docs/operator-guide.md#no-such-part)") == [
        "docs/no-such-file.md", "docs/operator-guide.md#no-such-part"]
    assert broken_links(readme, "[c](docs/operator-guide.md#least-privilege) [d](https://example.com/x)") == []


def test_the_license_changelog_and_security_policy_agree_with_the_package():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert meta["license"] == "MIT" and license_text.startswith("MIT License\n")
    assert "\nCopyright (c) 2026 Joseph Eniola\n" in license_text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert re.search(r"^## (\S+)", changelog, re.M)[1] == TOOL_VERSION
    supported = rows(section((ROOT / "SECURITY.md").read_text(encoding="utf-8"), "## Supported versions"))
    assert supported == [[TOOL_VERSION, "yes"]]
