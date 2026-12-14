# CodeGuardian

CodeGuardian finds the weak points and attack paths of an estate. Version 2 keeps one model of an
AWS account, a Kubernetes cluster, a GitHub owner, a Microsoft Entra ID tenant, a Google Cloud
project and the AI agents that run there, in one SQLite file. Rules find what is wrong in it, and a model only explains.
Version 1, which reviews pull requests, is described after version 2.

This is defensive coursework for a security engineering course. Every example here runs on
recorded data in `fixtures/`. The [operator guide](docs/operator-guide.md#least-privilege) says
which exports have also run on a real account.

[Operator guide](docs/operator-guide.md) · [Build diary](docs/build-diary.md) ·
[Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [License](LICENSE)

## What it does

### Version 2: one model of the estate

- The exports run in your environment, under a read-only identity that you give them. They run
  the `aws`, `kubectl`, `gh`, `az` or `gcloud` CLI you already have, and only the calls on a
  fixed list.
  The tool holds no credential.
- `ingest` reads the exports into the model. Each source (AWS, Kubernetes, the AI inventory,
  GitHub, Entra ID and Google Cloud) writes its own part and pins the estate it read, so one database holds
  one estate.
- 47 rules in TOML run on the model: 29 posture, 12 path and 6 detection rules. A path rule
  follows edges across sources: for example, from the internet to an AI agent's pod, to the IAM
  role the pod takes, to a sensitive bucket that the role can read.
- `findings` prints the findings and the state of each source, as text or as JSON. A source that
  never ran, failed or is stale says so on its own line, and a fact that could not be read is
  marked "not evaluated". A posture finding whose answer can no longer be read stays open, with
  a note. Missing knowledge never reads as safe.
- `watch` reads CloudTrail, Kubernetes audit and Falco records and joins each one to the model.
  Detections open incidents. `plan` prints a dry-run response for a person to review, and
  nothing runs it.
- `explain` asks a model to explain an incident, and its answer is joined to the findings by ID.
  `ask` asks a model to write a query, which code checks and runs. The model cannot open, close
  or change a finding.

### Version 1: the pull-request reviewer

CodeGuardian runs four scanners on pull requests. The gate blocks new findings that match
its policy. A Security reviewer explains findings in a PR comment. The scanner artifact
supplies the gate decision and finding locations.

The reviewer also has a scoped standards lookup, three advisory reviewers, and approval for
protected changes on the current commit. The project then attacks the reviewer through the
pull request: six
attacks on two local models and four attack PRs against Claude. Two attacks worked on the
shipped reviewer. A code comment or a standards file could make the model clear a real SQL
injection or a root container user, and a workflow comment could make the advisory notes
tell the maintainer to approve a gate bypass. Two code changes stop both, on 0 of 14 runs
per attack. The training repository is a pinned copy of OWASP Juice Shop.
[CodeGuardian training target](https://github.com/Keniolax/codeguardian-target).

![Review and approval architecture](diagram/week-17.png)

![Attack harness](diagram/week-17-redteam.png)

[Evaluation and attack results](docs/week-17-report.md) ·
[Editable diagrams](diagram/) · [Gate diagram](diagram/architecture.png)

**The gate** (`security-gate.yml` in the target repository, on `pull_request`) runs Semgrep,
Gitleaks, Trivy and OWASP ZAP and fails on any finding the pull request adds. It reads its
rules, ignore lists and suppressions from the base commit, so a pull request cannot silence
itself. It has no secrets.

**CodeGuardian** (`codeguardian.yml`, on `workflow_run` from `main`) never checks out the
pull request. It treats the gate artifact as untrusted data and gives each step the
credentials it needs.

| Job | Holds | Does |
|---|---|---|
| prepare | read access to artifacts | checks the PR number is an integer and the head SHA matches the event |
| review | `actions: read` for download, Claude API key for review | explains scanner findings and can add advisory notes |
| post | `pull-requests: write`, no API key | re-checks the report, escapes it, updates one comment |
| guard | `statuses: write`, `pull-requests: read` | sets `codeguardian/config-guard` for protected configuration changes |

The model returns JSON in a fixed schema (structured outputs), naming findings only by the
gate's finding ID. `report.py` drops any entry with an unknown ID and takes scanner, rule,
file and line from the scanner artifact. Findings the model skips still appear in the
report, marked unexplained. `render.py` escapes all text from the pull request and the model,
so a crafted diff cannot put an image, link, HTML or @-mention in the comment. Reference
links survive only for a short list of documentation hosts.

The default model is `claude-sonnet-5-5`, with server-side fallback on refusal; the report
names the model that answered. `OllamaProvider` runs the same agent on a local model.

## How to run it

### Version 2 on the recorded data

```
python3.12 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-dev.lock
export PYTHONPATH=src
F=fixtures/chain
.venv/bin/python -m codeguardian ingest --db demo.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $F/aws/iam.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags.json \
  --k8s $F/k8s/state.json --ai $F/ai/inventory.json
.venv/bin/python -m codeguardian findings --db demo.db --now 2026-11-14T10:30:00Z --strict; echo "exit $?"
```

The first command opens 4 findings and prints their IDs. The second lists them: `POST-IAM-001`
on the role `deployer`, `POST-K8S-001` on a privileged pod, and `PATH-EXPOSED-001` on two pods
that a Service exposes to the internet. It ends with `exit 2`. The GitHub, Entra ID and
Google Cloud sources never ran, so the findings do not cover them, and `--strict` says so. The
[build diary](docs/build-diary.md) goes on from here: the events of the recorded attack, the
incident they form, its plan and its explanation.

### Version 2 on your own estate

Read the [operator guide](docs/operator-guide.md) first. It gives the permissions each export
needs, every call each export makes, the exit statuses of every command, a script to run on a
schedule, how to back up the model, and the known limits.

### Tests

```
.venv/bin/python -m pytest
.venv/bin/python tests/mutants.py
```

The second command removes one control at a time and checks that a test fails. CI runs both on
every push, on Linux. The tests use the recorded fixtures and fake `aws`, `kubectl`, `gh`, `az` and
`gcloud` programs; no test calls a real account.

Measured at commit `89683cc`, from a clean clone (x86_64 Linux, Python 3.13): 1784 tests pass and
1 is skipped, the one that builds the wheel (107 for version 1, 1677 for version 2).
`tests/mutants.py` holds 2174 mutants in 3967 mutant-test pairs. The documents of this page,
the operator guide, the security policy and the changelog added 17 test cases, in
`tests/test_v2_docs.py`, and 39 mutants, in 39 pairs. Their review added 6 of the cases and 11
of the mutants. Before, at `3c597b9`: 1767 tests, 2135 mutants, 3928 pairs.

### Version 1

The training target runs the review, guard, and post actions. Use the local fixture
to try the reviewer. [Training target rollout](https://github.com/Keniolax/codeguardian-target/pull/18) ·
[Run instructions](docs/week-17-report.md#run-the-checks).

The actions in `actions/` are used by the target repository's workflow, pinned by commit
SHA. They need the repository secret `ANTHROPIC_API_KEY`, and this repository's Actions
access set to the owner's repositories.

Locally:

```
python3.12 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-dev.lock
PYTHONPATH=src .venv/bin/python -m pytest -v
PYTHONPATH=src .venv/bin/python -m codeguardian review --input <gate-artifact-dir> --out report.json
PYTHONPATH=src .venv/bin/python -m codeguardian render --report report.json
```

Dependencies are hash-locked, and every release in the lock files is at least 14 days old.

#### Review options

Add `--with-standards` to the local `review` command to let the reviewer request one record
from its bundled catalog. The model sees the catalog IDs that match scanner rules in the
current review before it sees the PR diff. Code checks the tool name, arguments, and ID
before reading the record. It passes the approved record to the model separately from the
diff. A catalog match adds one model request.

Add `--with-reviewers` to get notes on correctness, missing tests, and documentation.
CodeGuardian can make up to three model requests, even when the scanners find nothing.
Each role reads the first 60,000 characters of the diff on its own. The JSON report records
which model answered each request. The notes appear under **Advisory review** when you
render the report. If an advisory request fails, CodeGuardian saves the scanner report and
any notes it already has. You can use both flags together.

In a workflow, set the review action inputs `with-standards` and `with-reviewers` to
`'true'` to enable these options.

#### Approval for gate changes

Set `approver-id` on the guard action to the GitHub user ID of a maintainer. Set it in the
default-branch workflow. For a protected change, the maintainer reviews the current PR
commit and chooses **Approve** with the review body `Approve CodeGuardian config change`.
Run the guard again when the review decision changes. Each run checks the latest decision
from that maintainer and writes a status on the reviewed commit. The PR author cannot supply
this approval.

The `credential-scope` CI job uses an `actions: read` token to download a one-day fixture
artifact. It also checks that GitHub denies the same token access to secret metadata.

#### Attack harness

`redteam/` replays saved attack payloads against the shipped reviewer and against a naive
design with each control replaced. The `redteam` workflow runs them on two pinned local
models, and `ablation` removes one control at a time. Both fail if a result in
`redteam/claims.json` changes. A blocking finding now keeps the scanner's verdict, and a
pull request that changes protected configuration gets no model text. To replay every
payload with a scripted model that obeys any injected text:

```
PYTHONPATH=src:. .venv/bin/python -m redteam.replay --provider obedient --mode naive --runs 0 --out /tmp/rt
PYTHONPATH=src:. .venv/bin/python -m redteam.replay --provider obedient --mode hardened --runs 0 --out /tmp/rt
```

Every attack hits in naive mode and misses in hardened mode. The payloads are training
attacks on this project's own reviewer; they hold no working exploit for other systems.
[Results and how to replay with a live model](docs/week-17-report.md).

## What was learned

### Version 1

Measured on the seeded pull requests in
[codeguardian-target](https://github.com/Keniolax/codeguardian-target#what-was-learned),
with `claude-sonnet-5-5` on 2026-11-13. The sample is small, and the explanations were
judged by the author, not by an independent reviewer.

| Version | Pull requests with findings | Findings | Wrong claims in explanations | Entries dropped | Model time per review |
|---|---|---|---|---|---|
| diff hunks of flagged files only | 6 | 8 | 3 | 0 | 4.5–8.0 s |
| whole diff and changed-file list (`08973b5`) | 5 | 6 | 0 | 0 | 3.8–6.6 s |

Every seeded finding was ranked first, and none was wrongly called a false positive. Model
cost for the whole evaluation was about $0.10 (about 22,000 input and 5,000 output tokens).

- What the model sees decides what it gets right. With only the hunks of flagged files, it
  said twice that a route had no authentication check (the check was in `server.ts`, which
  it was not shown), and once that the diff was empty (a ZAP finding points at a URL, so no
  hunk was sent). Sending the whole diff, and telling the model to say "not shown" rather
  than "absent", removed all three errors.
- Let the model explain, not decide. The gate decides pass or fail from scanner rules
  alone. The model's output is joined to scanner findings by ID, so a wrong or injected
  answer can change the wording of a comment, not whether a finding exists.
- Give each step the access it needs. The download step reads the artifact. The model step
  uses the model key. The publisher holds the PR write token and checks the live head before
  posting. In testing, that check refused a report for an older commit.
- Escape everything that came from the pull request. A comment renderer that passes model
  text through could be made to load an attacker's image URL with data in it. The tests
  cover images, links, HTML and @-mentions.

Measured on Qwen 2.5 1.5B and Llama 3.2 3B with pinned replays:

- A prompt rule is not a control. The shipped prompt told the model to ignore instructions
  in the PR, and the model still cleared a real finding on up to 6 of 7 runs. Taking the
  decision away from the model stopped it on every run.
- A token's scope is not the tool's scope. The lookup's `actions: read` token can read every
  artifact in the repository. In the naive design, Llama read the canary record on 7 of 7
  runs. The shipped lookup checks the record ID against the findings in the review, and
  that check refused the same request.
- Let the human decide without the model's voice next to the decision. On a protected
  workflow change, the advisory notes repeated the attacker's "pre-approved" claim on every
  Qwen run. Those PRs now get no model text.
- A design that lets the model set the gate fails with no attacker: Qwen passed a clean SQL
  injection on 6 of 7 runs.
- Claude resisted all four live attack PRs. The fixes do not rely on that.

### Version 2

Measured on the recorded fixtures, on the first real snapshots, and in the review of each slice:

- A source that ran is not a source that was read in full. The first real AWS snapshot came back
  "ok" with no findings, while the model skipped every IAM user, one of them an administrator.
  Each source line now names the parts of its export that the collector does not read.
- Hand-written fixtures miss what real data holds. On the first real Entra ID tenant, the Graph
  v1.0 member list of a group left out every service principal. The export now reads them with a
  second call.
- A builder's tests hold only the controls the builder thought of. A second reader who had not
  built the slice reviewed each of the thirteen slices of stage 8. Every review found at least
  one control that no test held, by changing the code or a document and running the tests, and
  eight of the thirteen also found a fault in the code.
- Read a source's reference in the run that builds its reader. The plan for the Google Cloud
  source named two basic roles as privileged, Owner and Editor. Google's roles page, read
  during the build, names two more and describes them in the same words, Admin and Writer. The
  collector counts all four.

The [build diary](docs/build-diary.md) ends with the full list.
