"""The package installs and runs on its own, outside the source tree (slice 8i).

The version has one source, schema.TOOL_VERSION: pyproject.toml reads it, and --version and
codeguardian.__version__ show it. The rule files are package data. anthropic is an optional
extra: every module imports, and ingest and findings run, without it; ask and explain with the
anthropic provider then say how to install it. bench reads its fixture from the source tree, so
an installed bench is told where it is with --fixtures, and says so when it is not there.

The last test builds the wheel, installs it in a new venv outside the repository and runs it
there. It needs a directory holding the build backend (setuptools, as a wheel or its source
archive), named by CODEGUARDIAN_WHEELHOUSE (the CI package job fills it from
requirements-build.lock), and is skipped without it.
"""

import ast
import fnmatch
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

import codeguardian
import codeguardian.cli as cli_module
from codeguardian.cli import main as cli
from codeguardian.v2 import cli as v2_cli
from codeguardian.v2.rules import RULES_DIR, load_rules
from codeguardian.v2.schema import TOOL_VERSION
from codeguardian.v2.store import Store
from v2_helpers import FX, NOW, SNAPSHOT_AT

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
WHEELHOUSE = "CODEGUARDIAN_WHEELHOUSE"
VERSION_ATTR = "codeguardian.v2.schema.TOOL_VERSION"
AWS = ["--aws-iam", str(FX / "aws/iam.json"), "--aws-buckets", str(FX / "aws/s3-buckets.json"),
       "--aws-tags", str(FX / "aws/s3-tags.json")]
SOURCES = [*AWS, "--k8s", str(FX / "k8s/state.json"), "--ai", str(FX / "ai/inventory.json")]
# The finding the chain fixture's snapshots give: the deployer role's policy allows everything.
KNOWN = "2cb4975574a24aec0b1f5a6d21618ab0"
KNOWN_LINE = "- [open] high POST-IAM-001 v1: A role policy allows every action on every resource"
INSTALL_HINT = ("the anthropic provider needs the anthropic package, which is not installed: install"
                " codeguardian[anthropic], or use --provider ollama or recorded")
# Run first in a child: `import anthropic` then fails as it does where the package is not installed.
NO_ANTHROPIC = "import sys\nsys.modules['anthropic'] = None\n"


def _child(code, *args, cwd=ROOT, path=SRC):
    """Python code in a new interpreter on the source tree, or on `path`: (exit status, stdout, stderr)."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"),
           "PYTHONPATH": str(path), "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-c", code, *args], cwd=cwd, env=env, capture_output=True, text=True,
                          timeout=120)
    return done.returncode, done.stdout, done.stderr


def _static_attr(dotted):
    """The value of a module-level constant read from its source, as setuptools reads `attr:`
    without importing the package."""
    module, name = dotted.rsplit(".", 1)
    path = SRC / Path(*module.split(".")).with_suffix(".py")
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise LookupError(dotted)


def _chain_db(tmp_path, capsys, events=False):
    db = tmp_path / "chain.db"
    assert cli(["ingest", "--db", str(db), "--now", NOW, "--at", SNAPSHOT_AT, *SOURCES]) == 0
    if events:
        assert cli(["watch", "--db", str(db), "--now", NOW, "--input", str(FX / "events/chain.ndjson")]) == 0
    capsys.readouterr()
    return db


# --- 1. one version -----------------------------------------------------------------------------

def test_the_package_version_is_read_from_tool_version_and_nowhere_else():
    project = PYPROJECT["project"]
    assert "version" not in project and project["dynamic"] == ["version"]
    assert PYPROJECT["tool"]["setuptools"]["dynamic"]["version"] == {"attr": VERSION_ATTR}
    assert _static_attr(VERSION_ATTR) == TOOL_VERSION == codeguardian.__version__
    assert re.fullmatch(r"\d+\.\d+\.\d+", TOOL_VERSION)
    # Control: the reader is not blind to which constant it is pointed at.
    assert _static_attr("codeguardian.v2.schema.TOOL_VERSION_NOT_KNOWN") == "not known" != TOOL_VERSION


def test_version_flag_prints_the_tool_version_and_a_verb_is_still_required(capsys, monkeypatch):
    with pytest.raises(SystemExit) as stop:
        cli(["--version"])
    assert stop.value.code == 0 and capsys.readouterr().out == f"codeguardian {TOOL_VERSION}\n"
    code, out, err = _child("import runpy, sys\nsys.argv = ['codeguardian', '--version']\n"
                            "runpy.run_module('codeguardian', run_name='__main__')")
    assert (code, out, err) == (0, f"codeguardian {TOOL_VERSION}\n", "")
    # The flag shows the package's version, so the next version is shown with no second edit:
    # what it prints follows the name it reads, not a literal of today's value.
    monkeypatch.setattr(cli_module, "__version__", "9.8.7")
    with pytest.raises(SystemExit) as stop:
        cli(["--version"])
    assert stop.value.code == 0 and capsys.readouterr().out == "codeguardian 9.8.7\n"
    monkeypatch.undo()
    # Control: without the flag a verb is still required, and the usage line names the flag.
    with pytest.raises(SystemExit) as stop:
        cli([])
    said = capsys.readouterr()
    assert stop.value.code == 2 and said.out == ""
    assert said.err.startswith("usage: codeguardian [-h] [--version]") and "required: cmd" in said.err


# --- 2. the files the code reads at run time ------------------------------------------------------

def _package_of(path):
    """The nearest directory above a file that is a package, and the file's path inside it."""
    d = path.parent
    while not (d / "__init__.py").is_file():
        d = d.parent
    return ".".join(d.relative_to(SRC).parts), path.relative_to(d).as_posix()


def _declared(package, rel):
    globs = PYPROJECT["tool"]["setuptools"].get("package-data", {}).get(package, [])
    return any(fnmatch.fnmatchcase(rel, g) and rel.count("/") == g.count("/") for g in globs)


def test_every_data_file_in_the_package_is_package_data_and_the_rules_are_read_from_the_package(tmp_path):
    data = sorted(p for p in (SRC / "codeguardian").rglob("*") if p.is_file() and p.suffix not in (".py", ".pyc")
                  and "__pycache__" not in p.parts)
    undeclared = [str(p.relative_to(SRC)) for p in data if not _declared(*_package_of(p))]
    assert undeclared == []
    rules = sorted(RULES_DIR.glob("*.toml"))
    assert [p.name for p in rules] == ["detections.toml", "paths.toml", "posture.toml"] and set(rules) <= set(data)
    # The rules are read from beside the module, so they travel with it: the package alone, copied
    # where no source tree is, finds and loads them there.
    assert RULES_DIR == Path(v2_cli.__file__).resolve().parent / "rules"
    site = tmp_path / "site"
    shutil.copytree(SRC / "codeguardian", site / "codeguardian", ignore=shutil.ignore_patterns("__pycache__"))
    code, out, err = _child("from codeguardian.v2.rules import RULES_DIR, load_rules\n"
                            "print(RULES_DIR.resolve(), len(load_rules()))", cwd=tmp_path, path=site)
    assert (code, err, out) == (0, "", f"{(site / 'codeguardian/v2/rules').resolve()} {len(load_rules())}\n")
    assert {r["id"].split("-")[0] for r in load_rules()} == {"POST", "PATH", "DET"}
    # Every directory of modules is a package, so the package finder takes each one.
    assert PYPROJECT["tool"]["setuptools"]["packages"]["find"] == {"where": ["src"], "namespaces": False}
    dirs = {p.parent for p in (SRC / "codeguardian").rglob("*.py")}
    assert [d for d in dirs if not (d / "__init__.py").is_file()] == []
    # Control: a file the globs do not take is reported.
    assert not _declared("codeguardian.v2", "rules/extra.json")
    assert not _declared("codeguardian.v2", "rules/more/extra.toml")
    assert not _declared("codeguardian", "rules/posture.toml")


# --- 3. anthropic is an extra ---------------------------------------------------------------------

def test_anthropic_is_an_optional_extra_pinned_as_the_lock_pins_it():
    project = PYPROJECT["project"]
    assert not any(re.match(r"anthropic\b", d) for d in project["dependencies"])
    locked = re.findall(r"^anthropic==(\S+) \\$", (ROOT / "requirements.lock").read_text(), re.M)
    # Control: the lock pins it, so the comparison below has something to compare with.
    assert len(locked) == 1
    assert project["optional-dependencies"]["anthropic"] == [f"anthropic=={locked[0]}"]
    assert project["scripts"] == {"codeguardian": "codeguardian.cli:main",
                                  "codeguardian-export": "codeguardian.export.__main__:main"}


def test_every_module_imports_and_ingest_and_findings_run_without_anthropic(tmp_path):
    code = NO_ANTHROPIC + """
import importlib, pkgutil
import codeguardian
names = sorted(m.name for m in pkgutil.walk_packages(codeguardian.__path__, "codeguardian.")
               if not m.name.endswith("__main__"))
for name in names + ["codeguardian.export.__main__"]:
    importlib.import_module(name)
print(len(names))
from codeguardian.cli import main
db = sys.argv[1]
assert main(["ingest", "--db", db, "--now", sys.argv[2], "--at", sys.argv[3], *sys.argv[4:]]) == 0
assert main(["findings", "--db", db, "--now", sys.argv[2]]) == 0
assert sys.modules["anthropic"] is None
"""
    code_, out, err = _child(code, str(tmp_path / "m.db"), NOW, SNAPSHOT_AT, *SOURCES)
    assert (code_, err) == (0, ""), err
    count, rest = out.split("\n", 1)
    assert int(count) >= 30 and "opened 4, resolved 0 findings" in rest
    assert KNOWN_LINE in rest and f"  id {KNOWN};" in rest
    # Control: in that child anthropic cannot be imported at all.
    code_, out, err = _child(NO_ANTHROPIC + "import anthropic")
    assert code_ == 1 and "ModuleNotFoundError" in err


def test_ask_and_explain_with_anthropic_missing_say_how_to_install_it(tmp_path, capsys):
    db = _chain_db(tmp_path, capsys, events=True)
    incident = Store(str(db)).incidents()[0]["incident_id"]
    run = NO_ANTHROPIC + "from codeguardian.cli import main\nsys.exit(main(sys.argv[1:]))"
    explain = ["explain", "--db", str(db), "--now", NOW, "--incident", incident, "--provider"]
    ask = ["ask", "--db", str(db), "--now", NOW, "--question", "which roles", "--provider"]
    assert _child(run, *explain, "anthropic") == (2, "", f"no explanation: NotInstalled: {INSTALL_HINT}\n")
    assert _child(run, *ask, "anthropic") == (2, "", f"no answer: NotInstalled: {INSTALL_HINT}\n")
    # Control: the recorded provider needs no package and still answers.
    code, out, err = _child(run, *explain, "recorded", "--answer", str(FX / "explain-answer.json"))
    assert (code, err) == (0, "") and out.startswith(f"Explanation of incident {incident} by recorded answer\n")
    # Control: a module of another name missing under anthropic is not called a missing extra.
    other = ("import sys, types\nfake = types.ModuleType('anthropic')\n"
             "def Anthropic(**kw):\n    raise ModuleNotFoundError(\"No module named 'httpx'\", name='httpx')\n"
             "fake.Anthropic = Anthropic\nsys.modules['anthropic'] = fake\n"
             "from codeguardian.cli import main\nsys.exit(main(sys.argv[1:]))")
    assert _child(other, *explain, "anthropic") == (2, "", "no explanation: ModuleNotFoundError: No module named"
                                                           " 'httpx'\n")


# --- 4. bench and its fixture ---------------------------------------------------------------------

def test_bench_without_its_fixture_says_where_to_point_it_and_writes_nothing(tmp_path, capsys, monkeypatch):
    db, written = tmp_path / "b.db", tmp_path / "events.ndjson"
    more = ["--events", "5", "--db", str(db), "--write-events", str(written)]
    every = ("events/chain.ndjson, aws/iam.json, aws/s3-buckets.json, aws/s3-tags.json, k8s/state.json,"
             " ai/inventory.json")
    tail = "; pass --fixtures with the fixtures/chain directory of the source tree\n"
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli(["bench", "--fixtures", str(empty), *more]) == 2
    said = capsys.readouterr()
    head = "codeguardian bench: error: no chain fixture at "
    assert said.out == "" and said.err == f"{head}{empty} (missing {every}){tail}"
    # A fixture with one file gone names that file.
    part = tmp_path / "part"
    shutil.copytree(FX, part)
    (part / "k8s" / "state.json").unlink()
    assert cli(["bench", "--fixtures", str(part), *more]) == 2
    assert capsys.readouterr().err == f"{head}{part} (missing k8s/state.json){tail}"
    # A directory in the place of a fixture file is no file: it is named, and nothing is written.
    (part / "k8s" / "state.json").mkdir()
    (part / "events" / "chain.ndjson").unlink()
    (part / "events" / "chain.ndjson").mkdir()
    assert cli(["bench", "--fixtures", str(part), *more]) == 2
    assert capsys.readouterr().err == f"{head}{part} (missing events/chain.ndjson, k8s/state.json){tail}"
    # The path is the user's text: a line break or an escape in it is shown escaped, on one line.
    odd = tmp_path / "x\n\x1b[31mok: bench ran"
    assert cli(["bench", "--fixtures", str(odd), *more]) == 2
    said = capsys.readouterr().err
    assert said == f"{head}{tmp_path}/x\\x0a\\x1b[31mok: bench ran (missing {every}){tail}"
    assert said.count("\n") == 1 and "\x1b" not in said
    # Installed, the default is a path beside site-packages that holds nothing. With no --db,
    # not even the temporary directory for the database is made.
    nowhere = tmp_path / "lib" / "fixtures" / "chain"
    monkeypatch.setattr(v2_cli, "FIXTURES", nowhere)
    made = []
    monkeypatch.setattr(v2_cli.tempfile, "mkdtemp", lambda *args, **kw: made.append(kw) or str(tmp_path / "made"))
    assert cli(["bench", *more]) == 2
    assert capsys.readouterr().err.startswith(f"{head}{nowhere} (missing")
    assert cli(["bench", "--events", "5"]) == 2 and made == []
    capsys.readouterr()
    assert not db.exists() and not written.exists()
    monkeypatch.undo()
    # Control: from the source tree the default finds the fixture, and --fixtures names it too.
    assert cli(["bench", *more]) == 0
    assert json.loads(capsys.readouterr().out)["chain_incident_rules"][:1] == ["DET-AI-001"]
    assert db.is_file() and written.is_file()
    assert cli(["bench", "--fixtures", str(FX), "--events", "5"]) == 0
    capsys.readouterr()


# --- 5. the CI job --------------------------------------------------------------------------------

def _job(name):
    """The lines of one job in ci.yml."""
    m = re.search(rf"^  {re.escape(name)}:\n((?:    .*\n|\n)+)", CI, re.M)
    assert m, name
    return m.group(1)


def _pinned(job):
    """Each `uses:` of a job, which must name a full commit SHA and the tag it is."""
    uses = re.findall(r"^\s+- uses: (\S+)(.*)$", job, re.M)
    return all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) and re.fullmatch(r" # v[\d.]+", c) for u, c in uses)


def test_ci_package_job_is_pinned_least_privilege_hash_locked_and_runs_the_install_test():
    job, test = _job("package"), _job("test")
    uses = re.findall(r"- uses: (.+)", job)
    assert len(uses) == 2 and _pinned(job) and set(uses) <= set(re.findall(r"- uses: (.+)", test))
    assert "    permissions:\n      contents: read\n" in job and "secrets." not in job and "token" not in job
    assert "persist-credentials: false" in job
    installs = re.findall(r"pip (?:install|download)[^\n]*(?:\n {10}[^\n]*)?", job)
    assert len(installs) == 2 and all("--require-hashes" in i for i in installs)
    assert "-r requirements-build.lock" in installs[1] and "--no-deps" in installs[1]
    assert "python -m pytest -v -p no:cacheprovider tests/test_v2_packaging.py" in job
    assert f"          {WHEELHOUSE}: ${{{{ runner.temp }}}}/wheelhouse\n" in job
    # The build lock: one pinned setuptools with its hash, new enough for pyproject's floor.
    lock = (ROOT / "requirements-build.lock").read_text(encoding="utf-8")
    assert re.findall(r"^(\S+)==(\S+) \\\n    --hash=sha256:[0-9a-f]{64}$", lock, re.M) == [("setuptools", "80.9.0")]
    assert PYPROJECT["build-system"]["requires"] == ["setuptools>=77"]
    # The oldest Python the package accepts is the one CI tests and builds it on, in both jobs.
    pythons = [re.findall(r'^\s+python-version: "([\d.]+)"$', j, re.M) for j in (job, test)]
    assert len(pythons[0]) == 1 and pythons == [pythons[0], pythons[0]]
    assert PYPROJECT["project"]["requires-python"] == f">={pythons[0][0]}"
    # Control: a tag, or a SHA with no tag beside it, is not a pin.
    assert not _pinned("      - uses: actions/checkout@v7 # v7.0.1\n")
    assert not _pinned("      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n")


# --- 6. the built wheel, installed outside the repository -------------------------------------------

@pytest.mark.skipif(WHEELHOUSE not in os.environ, reason=f"needs {WHEELHOUSE}: a directory with the build backend")
def test_the_built_wheel_installs_outside_the_repo_without_anthropic_and_finds_the_known_finding(tmp_path):
    wheelhouse = Path(os.environ[WHEELHOUSE])
    assert any(wheelhouse.glob("setuptools-*")), wheelhouse
    # The temporary directory, where everything below happens, is not inside the repository.
    assert not tmp_path.resolve().is_relative_to(ROOT.resolve())
    # Built from a copy, so the build leaves nothing in the tree.
    tree = tmp_path / "tree"
    shutil.copytree(SRC, tree / "src", ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    shutil.copy(ROOT / "pyproject.toml", tree)
    shutil.copy(ROOT / "LICENSE", tree)

    def run(*cmd, cwd=tmp_path, env=None):
        return subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, capture_output=True, text=True, timeout=300)

    clean = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    built = run(sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-index", "--find-links", wheelhouse,
                "-w", tmp_path / "dist", tree, env=clean)
    assert built.returncode == 0, built.stdout + built.stderr
    (wheel,) = (tmp_path / "dist").glob("codeguardian-*.whl")
    assert wheel.name == f"codeguardian-{TOOL_VERSION}-py3-none-any.whl"
    names = set(zipfile.ZipFile(wheel).namelist())
    assert {f"codeguardian/v2/rules/{p.name}" for p in RULES_DIR.glob("*.toml")} <= names
    assert not any(n.startswith(("tests/", "fixtures/")) for n in names)
    # The license goes with the package (slice 8j), as `license = "MIT"` in pyproject.toml says.
    assert f"codeguardian-{TOOL_VERSION}.dist-info/licenses/LICENSE" in names

    venv = tmp_path / "venv"
    made = run(sys.executable, "-m", "venv", venv, env=clean)
    assert made.returncode == 0, made.stderr
    py, bin_ = venv / "bin" / "python", venv / "bin"
    added = run(py, "-m", "pip", "install", "--no-deps", "--no-index", wheel, env=clean)
    assert added.returncode == 0, added.stdout + added.stderr
    # Everything from here runs in a directory outside the repository, with no PYTHONPATH.
    work = tmp_path / "work"
    work.mkdir()
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path)}

    probe = run(py, "-c", "import codeguardian, importlib.metadata as m, importlib.util as u, json\n"
                "print(json.dumps([codeguardian.__file__, u.find_spec('anthropic') is None,"
                " m.version('codeguardian'), m.requires('codeguardian')]))", cwd=work, env=env)
    assert probe.returncode == 0, probe.stderr
    where, no_anthropic, version, requires = json.loads(probe.stdout)
    assert Path(where).resolve().is_relative_to(venv.resolve()) and no_anthropic
    assert version == TOOL_VERSION
    assert requires == ['anthropic==2.3.0; extra == "anthropic"', 'pytest==9.2.0; extra == "test"']

    for cmd in ([bin_ / "codeguardian", "--version"], [py, "-m", "codeguardian", "--version"]):
        done = run(*cmd, cwd=work, env=env)
        assert (done.returncode, done.stdout, done.stderr) == (0, f"codeguardian {TOOL_VERSION}\n", "")
    for cmd in ([bin_ / "codeguardian-export", "--help"], [py, "-m", "codeguardian.export", "--help"]):
        done = run(*cmd, cwd=work, env=env)
        assert done.returncode == 0 and "aws,k8s,github,entra,gcp,falco" in done.stdout, done.stderr

    db = work / "m.db"
    done = run(bin_ / "codeguardian", "ingest", "--db", db, "--now", NOW, "--at", SNAPSHOT_AT, *SOURCES, cwd=work,
               env=env)
    assert (done.returncode, done.stderr) == (0, "")
    # The count, then one line for each finding opened (slice 8h): four lines, each with a different id.
    first, *opened = done.stdout.splitlines()
    assert first == "opened 4, resolved 0 findings" and len(set(opened)) == 4
    assert all(re.fullmatch(r"opened: [0-9a-f]{32}", line) for line in opened), done.stdout
    done = run(bin_ / "codeguardian", "findings", "--db", db, "--now", NOW, cwd=work, env=env)
    assert done.returncode == 0 and done.stderr == ""
    assert KNOWN_LINE in done.stdout and f"  id {KNOWN};" in done.stdout

    # The console starts from the installed copy and serves its first page and its stylesheet, which
    # is text in the package (slice 9d).
    proc = subprocess.Popen([str(bin_ / "codeguardian"), "console", "--db", str(db), "--now", NOW, "--port", "0"],
                            cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stderr.readline()
        assert line.startswith("codeguardian console: listening on http://127.0.0.1:"), line + proc.stderr.read()
        port, got = int(line.split("http://127.0.0.1:", 1)[1].split("/", 1)[0]), {}
        for path in ("/", "/static/app.css"):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            c.request("GET", path)
            r = c.getresponse()
            got[path] = (r.status, r.headers["Content-Type"], r.read().decode("utf-8"))
            c.close()
    finally:
        proc.terminate()
        out, err = proc.communicate(timeout=30)
    assert proc.returncode == 0 and out == "" and err.endswith("codeguardian console: stopped\n"), err
    assert got["/"][:2] == (200, "text/html; charset=utf-8") and f'href="/finding?id={KNOWN}"' in got["/"][2]
    assert "4 findings are open, from 3 rules." in got["/"][2]
    assert got["/static/app.css"][:2] == (200, "text/css; charset=utf-8") and ".fixes" in got["/static/app.css"][2]

    done = run(bin_ / "codeguardian", "ask", "--db", db, "--now", NOW, "--question", "q", "--provider", "anthropic",
               cwd=work, env=env)
    assert (done.returncode, done.stdout) == (2, "") and "Traceback" not in done.stderr
    assert done.stderr == f"no answer: NotInstalled: {INSTALL_HINT}\n"

    done = run(bin_ / "codeguardian", "bench", "--events", "5", cwd=work, env=env)
    assert done.returncode == 2 and "codeguardian bench: error: no chain fixture at " in done.stderr
    done = run(bin_ / "codeguardian", "bench", "--events", "5", "--fixtures", FX, cwd=work, env=env)
    assert done.returncode == 0 and json.loads(done.stdout)["chain_incident_rules"][:1] == ["DET-AI-001"]
