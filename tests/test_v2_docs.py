"""The documents of slice 8j against the code they describe.

The operator guide's tables (exit statuses, the calls each export may make, the rules, the
sources and their refresh periods) are read from the guide and compared with the code, so a
change to either that the other lacks fails a test. The guide's schedule script runs against
fake `aws` and `kubectl` programs. The README's first commands run on the recorded fixture. Every
relative link of the documents names a file, and a heading, that exist.
"""

import argparse
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from codeguardian import export
from codeguardian.export.__main__ import main as export_main
from codeguardian.v2 import render
from codeguardian.v2.cli import add_subcommands
from codeguardian.v2.rules import load_rules
from codeguardian.v2.schema import ESTATE, REFRESH_SECONDS, TOOL_VERSION
from test_v2_export import KUBECTL_GET, aws_error, fake_cli, recorded_plan, tagging  # noqa: F401 (a fixture)
from test_v2_machine_output import _statuses
from v2_helpers import fixture

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "operator-guide.md"
DOCUMENTS = ("README.md", "SECURITY.md", "CHANGELOG.md", "docs/operator-guide.md", "docs/build-diary.md")
EXPORT_KINDS = ("aws", "k8s", "github", "entra", "falco")
# What each placeholder of the guide's call tables stands for: values of the form the export
# checks before it makes the call.
FILL = {"{bucket}": "example-bucket", "{region}": "eu-west-1", "{context}": "lab", "{namespace}": "falco",
        "{selector}": "app.kubernetes.io/name=falco", "{time}": "2026-12-05T09:00:00.000000Z",
        "{dir}": "/srv/exports", "{owner}": "example-org", "{repo}": "web-frontend", "{branch}": "main",
        "{n}": "1", "{id}": "00000000-0000-0000-0000-000000000001"}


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
    assert expected["codeguardian-export k8s"] == {0, 2} and len(expected) == 15
    short = guide().replace("| `codeguardian ingest` | 4 |", "| `codeguardian ingest` | 3 |")
    assert table_statuses(short) != expected


def calls(text):
    """Each call the guide's tables list, as the argument list the export would pass."""
    out = []
    body = section(text, "## What each export runs")
    for title in ("### AWS, Kubernetes, Falco and local reads", "### GitHub", "### Microsoft Entra ID"):
        for row in rows(section(body, title)):
            call = row[0]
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
    # Control: the same check refuses a call that writes, and a call with an option gh reads as
    # a write; a guide that lists one would fail above.
    assert not export.allowed(["gh", "api", "-X", "DELETE", "repos/example-org/web-frontend"])
    assert not export.allowed(["gh", "api", "repos/example-org/web-frontend/collaborators"])
    assert not export.allowed(["aws", "s3api", "put-bucket-tagging", "--bucket", "example-bucket"])


def test_the_guide_lists_every_rule_with_its_kind_severity_and_title():
    listed = [tuple(r) for r in rows(section(guide(), "## Rules"))]
    loaded = [(r["id"], r["kind"], r["severity"], r["title"]) for r in load_rules()]
    assert sorted(listed) == sorted(loaded) and len(listed) == len(set(listed)) == 39
    # Control: one severity changed in the table is a difference.
    wrong = [("POST-K8S-001", "posture", "medium", t) if i == "POST-K8S-001" else (i, k, s, t)
             for i, k, s, t in listed]
    assert sorted(wrong) != sorted(loaded)
    # The README and the changelog count the rules of each kind.
    kinds = {k: sum(r[1] == k for r in loaded) for k in ("posture", "path", "detection")}
    counted = f"{kinds['posture']} posture, {kinds['path']} path and {kinds['detection']} detection"
    for name in ("README.md", "CHANGELOG.md"):
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        assert f"{len(loaded)} rules" in text and counted in text, name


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


def wrappers(bin_dir):
    """`codeguardian`, `codeguardian-export` and `python3` as the wheel would put them on PATH."""
    for name, args in (("codeguardian", "-m codeguardian"), ("codeguardian-export", "-m codeguardian.export"),
                       ("python3", "")):
        p = bin_dir / name
        p.write_text(f'#!/bin/sh\nexec "{sys.executable}" {args} "$@"\n')
        p.chmod(0o755)


def run_schedule(tmp_path, script, cluster="lab"):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), CODEGUARDIAN_DB=str(tmp_path / "model.db"),
               CODEGUARDIAN_EXPORTS=str(tmp_path / "exports"), CODEGUARDIAN_CLUSTER=cluster)
    return subprocess.run(["sh", str(script)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=300)


@pytest.mark.parametrize("case", ["all-read", "aws-part-not-read", "k8s-fails-later", "another-cluster"])
def test_the_guides_schedule_script_ingests_what_it_may_and_exits_as_the_guide_says(tmp_path, fake_cli, case):
    wrappers(tmp_path / "fakebin")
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
        return
    assert first.returncode == 0, first.stderr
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
    assert out.rstrip().endswith("exit 2")
    assert "source github.state: NEVER RUN" in out and "source entra.state: NEVER RUN" in out
    # Control: the rules the README names are the ones the model holds open, not any three.
    assert said == {"POST-IAM-001", "POST-K8S-001", "PATH-EXPOSED-001"}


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
