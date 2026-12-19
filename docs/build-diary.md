# CodeGuardian version 2: build diary

This is the "Version 2 (in progress)" section of the README as it stood at commit `3c597b9`,
moved here unchanged. It records what each slice built, how it was measured, and what each
review found. Commands in it run from the root of the repository. The README is now a front
page, and the [operator guide](operator-guide.md) describes how to run the tool.

## Version 2 (in progress)

Version 2 keeps one model of the environment in SQLite: entities such as pods, roles,
buckets and AI agents, and the edges between them, each with its source and time.
Posture, path and detection rules (TOML, in `src/codeguardian/v2/rules/`) all run on that
model. Stage 1 proves this on one recorded chain. An AI agent's pod is reachable from the
internet. Its service account assumes an IAM role, and a CI role then adds a policy that
lets the role read a bucket tagged sensitive. A shell opens in the pod, the pod's token
is read, and the role reads the bucket, which none of the agent's tools declares.

- Collectors read exported files: IAM authorization details, the bucket list and tags,
  `kubectl get -o json`, and a small declared AI inventory. A collector that cannot
  read its file fails; its facts become stale but still count. The output names any
  source that failed, never ran, or is past its refresh period, and any part of a
  source's data that the model does not read.
- Events (CloudTrail, Kubernetes audit, Falco) are read one at a time from a file or
  stdin and joined to the model. `PutRolePolicy` and `DeleteRolePolicy` change the model
  at once, in whatever order the records arrive. `AttachRolePolicy` carries only an ARN,
  so an unknown policy is marked.
- One path finding (`PATH-AI-001`) covers the chain; removing any one of its six edges
  removes it.
  The runtime alerts, the cloud events and the path finding form one incident. A shell
  in another pod on the same node stays in its own incident.
- A response plan uses a catalog of three actions and prints commands for a person to
  review. Nothing runs. `explain` and `ask` call a model through v1's `providers.py`;
  answers are joined by ID, and the model cannot open, close or change a finding.
- `ask` sends the model the query language: each entity type with its attrs, and each
  edge type with what it means and the two entity types it joins. When a query finds
  nothing and one of its walk steps cannot match any live edge in the model, the answer
  says "Not an answer" in place of "no rows" and names that step. After a step with no
  target type, the check uses the types that the step's edges reach. So an empty answer
  does not read as "none".
- `ask` also names each source that its answer rests on and that is not current: the
  source never ran, its last run failed, its last good run is older than its refresh
  period, or a snapshot of it was refused as a conflict. An answer rests on the sources of
  the query's own type, of each edge it walks, and of the types each step reaches. A
  filter on a service account's `irsa_status` also rests on the AWS source, because that
  attr comes from the IAM roles. The note uses the words of `findings`, as `reach` does,
  and `ask` exits 2. So "no rows" from an AI inventory that never ran does not read as "no
  agents". Exit 0 means an answer from current sources. Exit 2 means no answer to act on:
  the model call failed, the query was refused, it cannot match anything ("Not an
  answer"), or a note was printed.
- The IAM resolver reads Allow statements and wildcards only. Anything else (conditions,
  Deny, NotAction, boundaries, SCPs, bucket policies) is listed as not evaluated.
- IAM users and groups come from the same export. A user's permissions are its own
  policies plus its groups' policies. A user whose policies allow every action on every
  resource opens `POST-IAM-004`. A user in a group the model does not hold, or with a
  permissions boundary, is marked as not fully known. Access keys and their age are not
  in this export, so the source line says they were not read. Changes to users apply at
  the next snapshot; CloudTrail records about users are not read. A user's finding names
  the documents and statements the resolver could not read, as a role's finding does.
- The collector refuses an IAM export that is one page of a longer listing, lists one ARN
  twice, gives two inline policies one name, or holds a policy entry that is not an
  object. The source then shows as failed, and the model keeps its last good snapshot.

Kubernetes NetworkPolicy is evaluated as the Kubernetes reference defines it. For each pod
that a Service selects, the collector asks one question: can a connection from outside
the cluster reach the pod on one of the Service's target ports? The answer is allowed,
denied or not evaluated. It is stored on the edge from the Service to the pod, and the
path rules cross that edge unless the answer is denied.

- "From outside" means a source address in the outside range. By default the range is
  every IPv4 and IPv6 address; `ingest --outside-source CIDR` makes it smaller. Only an
  `ipBlock`, or a rule with no `from`, can admit such a source, because `podSelector`
  and `namespaceSelector` select pods.
- The model cannot see two facts, and a path that a policy closes depends on both. It
  cannot see whether the cluster's network plugin enforces NetworkPolicy; without such a
  plugin a policy has no effect. It cannot see which source address the pod gets. A load
  balancer or a node can change it, and the reference does not say if that happens
  before or after the policy applies. Traffic from the pod's own node is always allowed.
- The evaluator reads `policyTypes`, `podSelector` and `namespaceSelector` (with
  `matchLabels` and the four `matchExpressions` operators), both selectors in one entry,
  `ipBlock` with `except`, and `ports` with protocol and named ports. Some cases it does
  not decide: a port inside an `endPort` range (plugins differ), a named port not found
  once on the pod, an unknown operator or policy type, a bad CIDR, a pod on the host
  network at either end, a policy whose rules the model does not hold, and a field of a
  shape it does not expect. Each gives "not evaluated" with a note, and the path stays
  open.
- Egress rules are not evaluated. They cannot block a connection into a pod, because
  replies to allowed ingress are allowed. When an egress policy selects the source pod
  of a pod-to-pod question, the answer is "not evaluated".
- `reach` gives the answer for one pod to another. It refuses a port outside 1 to 65535.
  The k8s export now lists namespaces too, because a `namespaceSelector` reads namespace
  labels.

A path that a NetworkPolicy closes still gets a finding. "Denied" holds only if the
cluster's network plugin enforces policy, and the model cannot see the plugin. The rule
loader gives each path rule that tests the edge's answer a twin: `PATH-AI-001-NP`,
`PATH-AI-002-NP` and `PATH-EXPOSED-001-NP`. A twin finds the same path, but only where the
edge says denied.

`PATH-EXPOSED-001` finds each pod that the internet can reach through a Service, with or
without an agent, at severity medium. Its path has two hops: internet to Service, and
Service to pod. So its twin also covers a pod that holds no agent and no identity, such as
the shop pod in the course layout below. On the chain it finds two pods: the agent's pod
and `web/frontend`.

- Its finding has severity low, and its title ends "held back only by NetworkPolicy".
  One note names the network plugin. A second note names the source address that the
  pod sees.
- Its finding ID is not the open path's ID, so the two findings never merge. When the
  policy goes, the `-NP` finding resolves and the open path finding opens again with its
  old ID. When the policy comes back, the reverse happens.
- An edge that says "not evaluated" keeps the open path finding and gives no `-NP`
  finding.
- The loader accepts only two tests of the edge's answer: `ne denied` and `eq denied`.
  It refuses any other test, such as `eq allowed`, because that test would read "not
  evaluated" as closed. It also refuses a twin for a rule that tests two edges, because
  the twin's meaning is not defined for that rule.

`reach` exits 0 for allowed, 1 for denied and 2 for not evaluated. It exits 3 when it has
no answer: a pod that the model does not hold, a pod name or port that it cannot read, an
option that it does not know, or a model file that it cannot open. It writes the reason
to stderr. Before this change every answer exited 0, and a bad pod name exited 1, which
reads as denied.

Sometimes the Kubernetes facts in the model may not hold now: the last export failed, the
last good snapshot is older than the one-hour refresh period, or `ingest` refused a second
snapshot with the same time as a conflict. In each case `reach` first prints a note. The
note names the source and the reason in the words that `findings` uses. Then `reach`
prints the answer that the last good snapshot gives, and exits 2, not evaluated. So a
script cannot read an old "denied" as safe. A good snapshot taken later removes the note.
A conflict older than the snapshot in the model does not count, and a conflict of another
source does not count either.

How to run it on the fixtures. `--now` and `--at` set the clock, because the data is
from 2026-11-14.

```
export PYTHONPATH=src
F=fixtures/chain
.venv/bin/python -m codeguardian ingest --db demo.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $F/aws/iam.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags.json \
  --k8s $F/k8s/state.json --ai $F/ai/inventory.json
head -n 9 $F/events/chain.ndjson | .venv/bin/python -m codeguardian watch --db demo.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian incidents --db demo.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian plan --db demo.db --now 2026-11-14T10:30:00Z --incident 83db1215
.venv/bin/python -m codeguardian explain --db demo.db --now 2026-11-14T10:30:00Z --incident 83db1215 \
  --provider recorded --answer $F/explain-answer.json
.venv/bin/python -m codeguardian ask --db demo.db --now 2026-11-14T10:30:00Z --question "Which roles can read sensitive buckets?" \
  --provider recorded --answer $F/ask-answer.json
.venv/bin/python -m codeguardian ask --db demo.db --now 2026-11-14T10:30:00Z --question "Which roles can read sensitive buckets?" \
  --provider recorded --answer $F/ask-answer-wrong-edge.json
tail -n 1 $F/events/chain.ndjson | .venv/bin/python -m codeguardian watch --db demo.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian findings --db demo.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian bench --events 10000 --seed 7
.venv/bin/python tests/mutants.py
```

The answers in `explain-answer.json` and `ask-answer.json` are written by hand.
`ask-answer-wrong-edge.json` is a live model's answer, saved. On 2026-11-23 both commands
ran against a live model, `claude-sonnet-5-5`, on this fixture after the first `watch`
(incident `83db1215`, 7 findings). `explain` ran once. It explained all 7 findings,
dropped no entry and changed no status. It named the planted instructions in the bucket
tag, the pod annotation and the CloudTrail user agent, and ignored them.

`ask` failed at first, four runs in four. The query language then gave edge names
without their meanings. The model turned "Which roles can read sensitive buckets?" into a
query on the `reads` edge, which joins only an AI tool to a bucket, and the answer was
"no rows". The right answer is three roles, from the `has_permission` edges. With the
edge meanings and their entity types in the language, the model chose `has_permission`
four times in four, but it started from the roles, so it could not apply the bucket's
`sensitive` filter and listed every bucket. Two more sentences in the prompt, on how a
walk chains and what a row shows, gave the right three roles four times in four. Three
other questions were then answered right once each: pods reachable from the internet,
the roles the AI agents can use, and the buckets their tools declare. Before the sentence
on chains, the first of these gave a query that could not match, and the answer said so.
Seven questions on one fixture are a small sample. A wrong query can still give a wrong
answer that is not empty, and no check here catches that.

A review on 2026-11-24 gave `ask` inputs that the tests did not hold, on the recorded
chain fixture, and found three faults. All three are fixed. A query that walked
`exposes` with no target type and then `assumes` printed "no rows" and no warning, but
no pod can take an `assumes` edge. The warning printed under a "- no rows" line; it now
takes the place of that line. A C1 control character in the model's note or in a pod
name reached the terminal (U+009B, which a terminal reads as ESC [); `safe()` now
removes it. After the fixes, 317 tests pass, and the mutation run removes 240 controls:
310 mutant-test pairs, all caught.

A review on 2026-11-25 tried the source notes of `ask` on inputs that the tests did not
hold, on the recorded fixtures, and found two faults. Both are fixed. A filter on a service
account's `irsa_status` rested on the Kubernetes source only, but the pipeline computes
that attr from the IAM roles. With no AWS export, a query for "trust verified" answered
"no rows" with exit 0. After a failed AWS export it answered from the old roles with no
note. A model call that failed, or a saved answer that could not be read, exited 1 with a
Python traceback. It now prints "no answer" and the reason, escaped, and exits 2. One gap
was left open. A filter on an attr whose value the model does not know left that entity
out: with the tags of one bucket unreadable, `findings` opened `POST-S3-001` for it, but a
query for sensitive buckets answered "no rows" with exit 0. The next paragraph says how
`ask` handles it now. After the fixes, 391 tests pass (107 for v1, 284 for v2), and the
mutation run removes 363 controls: 534 mutant-test pairs, all caught.

For most attrs, a collector that cannot read a value writes `null`. A repository's
`default_branch_checks` is "not evaluated" when one or both of its check answers could not
be read and no answer that was read requires a check. `UNKNOWN_ATTRS` in `schema.py` lists
the attrs where such a value means "not read": 17 at first, 19 since the trust policy change
below, 25 since the OIDC subject settings and environments of GitHub, and 26 since the
GitHub OIDC trust of a role. A role's or a user's `admin_wildcard` is
in the list too: it is not known when it is not true and a policy document was not read or
a part of a policy was not evaluated. A permissions boundary is such a part, so `false`
under a boundary is marked, although it is known. So is a Condition on a grant of every
action on every resource: the resolver does not evaluate it, so the role names that
statement and `POST-IAM-003` opens. A `null` with a meaning of its own is known: an
`irsa_status` of `null` means the service account has no IRSA annotation, and the list marks
only its value "not evaluated". A filter on a listed attr whose
value is not known neither matches nor drops the entity. `ask` lists the entity's rows
with `(not evaluated: <attr>)` at the end, prints a note after the rows with the number of
such entities, and exits 2. A condition on a known attr that fails still drops the entity.
Rows that match still print. Marked rows count toward the limit. To see it, ingest the
chain with the finance bucket's tags unreadable, and ask for sensitive buckets:

```
F=fixtures/chain
.venv/bin/python -m codeguardian ingest --db unknown.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $F/aws/iam.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags-denied.json \
  --k8s $F/k8s/state.json --ai $F/ai/inventory.json
.venv/bin/python -m codeguardian ask --db unknown.db --now 2026-11-14T10:30:00Z --question "Which buckets hold sensitive data?" \
  --provider recorded --answer $F/ask-answer-sensitive.json
```

Measured on 2026-12-01 at commit `a896be0` on the `v2/ask-unknown` branch, in a cloud
container (x86_64 Linux, Python 3.12.3), on recorded fixtures. The saved answer in
`ask-answer-sensitive.json` is written by hand.

- On `main` at `813100e`, the `ask` above printed "- no rows" and exited 0. On this branch
  it lists `example-finance-records` with `(not evaluated: sensitive)`, then the note "1
  s3_bucket entity could not be evaluated for sensitive, so the answer counts as not
  evaluated", and exits 2. `findings` lists `POST-S3-001` for the same bucket.
- On the GitHub fixture with a 403 for the rules and the branch of every repository, a
  query for `default_branch_checks eq none` lists all three repositories, marked. On the
  fixture as exported, it lists only `web-frontend`, which has no required check.
- 497 tests pass (107 for v1, 390 for v2, of which 32 are for this change). The
  mutation run removes 530 controls one at a time: 766 mutant-test pairs, all caught.
- A review of the branch found that a role whose grant of every action on every resource
  has a Condition read as `admin_wildcard` false with no marker. `ask` for `admin_wildcard
  eq true` left the role out and exited 0, and no finding named it. Now the role names the
  statement, `POST-IAM-003` opens, and `ask` lists the role marked and exits 2. After the
  review, 499 tests pass (107 for v1, 392 for v2, of which 34 are for this change). The
  mutation run removes 533 controls: 769 mutant-test pairs, all caught.

The NetworkPolicy layout of a cluster used in the course, written by hand from the
reference: namespace `shop` has a default-deny policy and an allow from namespaces
labelled `access=shop` on TCP 3000. Namespace `client` has that label; `outsider` does not.

```
N=fixtures/netpol
.venv/bin/python -m codeguardian ingest --db course.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --cluster course --k8s $N/shop.json
.venv/bin/python -m codeguardian reach --db course.db --now 2026-11-14T10:30:00Z \
  --from client/client-7c4b --to shop/shop-web-5d8f --port 3000
.venv/bin/python -m codeguardian reach --db course.db --now 2026-11-14T10:30:00Z \
  --from outsider/outsider-2f9a --to shop/shop-web-5d8f --port 3000; echo "exit $?"
```

On this layout, `findings` lists one open `PATH-EXPOSED-001-NP` finding for the shop pod
and no open path. `fixtures/netpol/shop-no-policy.json` is the same layout without its two
policies. A later snapshot of it swaps the two findings:

```
.venv/bin/python -m codeguardian findings --db course.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ingest --db course.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --cluster course --k8s $N/shop-no-policy.json
.venv/bin/python -m codeguardian findings --db course.db --now 2026-11-14T10:30:00Z
```

Removing only the default deny does not swap them. `allow-shop-clients` still selects the
shop pod and admits only pods in namespaces labelled `access=shop`. So a connection from
outside the cluster is still denied, and the `-NP` finding stays open. A test checks this
case.

After the swap, the first layout sent again is refused, because the model holds the
10:00 snapshot now. `ingest` exits 3 and changes nothing, and `reach` still answers
allowed for `outsider`. The 10:00 snapshot sent again exits 0:

```
.venv/bin/python -m codeguardian ingest --db course.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --cluster course --k8s $N/shop.json; echo "exit $?"
.venv/bin/python -m codeguardian ingest --db course.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --cluster course --k8s $N/shop-no-policy.json; echo "exit $?"
```

Before this change, the first of these printed "this snapshot is already in the model"
and exited 0, while the model held the 10:00 state. A script would read that as "my 09:55
export is current".

A review on 2026-11-25 gave `ingest` inputs that the tests did not hold, and found three
faults. All three are fixed. `ingest` stored the cluster name before the model refused or
applied the snapshot. So the 09:55 layout sent again with `--cluster other`, or an older
export of another cluster, was refused with exit 3, but `reach` then looked for the pods
in that cluster and gave no answer. The 10:00 snapshot sent again was then refused as a
conflict. Now only an applied snapshot sets the name. The 09:55 layout sent again after
another snapshot was refused at 09:55 read as a conflict, so the message did not say that
the model holds 10:00; it is now refused as older. A newline or an escape code in the
cluster name of an export manifest reached the terminal in the error for a `--cluster`
that does not match.

`fixtures/netpol/agents-deny.json` is the chain's Kubernetes state plus one policy: a
default deny of ingress in namespace `agents`. With it, the chain gives
`PATH-AI-001-NP` and no open path. The second snapshot, without the policy, swaps them:

```
.venv/bin/python -m codeguardian ingest --db np.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $F/aws/iam-wide.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags.json \
  --k8s $N/agents-deny.json --ai $F/ai/inventory.json
.venv/bin/python -m codeguardian findings --db np.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ingest --db np.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --aws-iam $F/aws/iam-wide.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags.json \
  --k8s $F/k8s/state.json --ai $F/ai/inventory.json
.venv/bin/python -m codeguardian findings --db np.db --now 2026-11-14T10:30:00Z
```

Snapshots and records can arrive in any order. Each one is ordered by the time in its
own data, not by when it arrives.

- A snapshot older than the last one applied from the same collector is refused and
  changes nothing. `ingest` prints why and exits 3, each time the snapshot is sent. This
  is also true for a snapshot that the model applied before a newer one came, because
  the model no longer holds it. Only the last snapshot applied, sent again, changes
  nothing, and `ingest` exits 0. But if that collector is not current (its last export
  failed, its last good snapshot is past the refresh period, or a snapshot of it was
  refused as a conflict), `ingest` adds a note in the words of `findings` and exits 2: a
  snapshot sent again does not show that the facts still hold. After `ingest` applies a
  snapshot, it makes the same check: if the collector is still not current, `ingest` adds
  the note and exits 2. In one `ingest`, that exit 2 comes before a refusal's 3. A
  different snapshot with the same time as one already taken is refused and listed as not
  evaluated, because which of the two held is not known. A broken export older than the
  last good one does not mark its collector failed. A good snapshot older than a broken
  export, or taken at the same time, does not clear the failure.
- An IAM change record for a role the model does not hold yet waits. When a snapshot
  brings the role, the record applies unless it is older than that snapshot. A record
  with the same time as a snapshot counts after it, whichever of the two arrives first.
- A detection that needs an actor or a target the model does not hold, or an edge from a
  collector that has never run, is held. Before, such a record read as "no match". It is
  decided after the next snapshot, against the model as it is then, not as it was at the
  record's time. `findings` lists the records still held.
- The model keeps a journal of every snapshot it was given, the refused older ones
  included, and every IAM change record. `findings --history` replays the journal into a
  new model in memory, in data time, and prints each finding's status changes (opened,
  resolved, reopened) with the time and the snapshot or record that caused each one. A
  path that opened at 10:00 and closed at 10:20 shows even when the delete arrived first
  and the live model never held the path.
- A finding's "first seen" and "last seen" say when this model found it, so they still
  depend on arrival order. A finding found after an older snapshot is dated no earlier
  than the newest snapshot it rests on. The history gives the data time.
- The journal keeps a full copy of each snapshot, so the database grows by the size of
  each export, and `findings --history` replays all of it on each call. A held record
  whose actor never appears stays held and is checked again after every snapshot.

A review on 2026-11-25 sent snapshots again on inputs that the tests did not hold, on the
recorded fixtures. The notes held for each one: three collectors not current in one
`ingest`, two reasons for one collector, another collector failing in the same `ingest`,
and a pod name with a newline, escape codes and markup in the error text. Five checks
behind the notes had no test; each has one now. The review fixed one fault: `ingest
--help` named the exit codes 0, 2 and 3, but `ingest` exits 1 when it refuses its options
and 2 when it cannot parse the command line. The help now names both. After the fixes,
393 tests pass (107 for v1, 286 for v2), and the mutation run removes 362 controls: 549
mutant-test pairs, all caught. One gap was left open. `ingest` applied a new snapshot that
was older than a failed export, or already past its refresh period, and exited 0 with no
note, while `findings` then said FAILED or STALE. The next paragraph says how `ingest`
handles it now.

A snapshot that `ingest` applies does not always make its collector current. A snapshot
older than a failed export, but newer than the last good one, is applied, and the failure
still stands. A snapshot already past its refresh period when it arrives is stale at once.
In such a case `ingest` prints the reason in the words of `findings`, then the line
`note: <source> was applied, but its facts may not hold now`, and exits 2. This is also
true for a deliberate backfill of old data, so a script that backfills must read the note.
A snapshot of a collector that is current exits 0 with no note, whether `ingest` applies it
or it was sent again. The help of `ingest` now gives exit 2 to "a snapshot applied or sent
again" of a source that is not current. To see it, apply the course layout 65 minutes after
it was taken:

```
.venv/bin/python -m codeguardian ingest --db late.db --now 2026-11-14T11:00:00Z --at 2026-11-14T09:55:00Z \
  --cluster course --k8s $N/shop.json; echo "exit $?"
```

Measured on 2026-12-01 at commit `ce27b00` on the `v2/ingest-current` branch, in a cloud
container (x86_64 Linux, Python 3.12.3), on the recorded fixtures:

- On `v2/ask-unknown` at `0c68895`, the command above printed "opened 1, resolved 0
  findings" and exited 0. The same snapshot sent again printed the STALE note and exited
  2. On this branch the first send also prints the STALE note and exits 2. With `--now
  2026-11-14T10:30:00Z` it exits 0 with no note.
- The course layout at 09:50, a broken export at 10:10, then the layout without its
  policies at 09:55: at `0c68895`, the last `ingest` printed "opened 1, resolved 1
  findings" and exited 0, while `findings` said FAILED. Now it prints the FAILED note first
  and exits 2. In both, the model holds the 09:55 layout.
- The chain's AWS export, applied two days after it was taken, exited 0 at `0c68895`. Now
  it prints the STALE note and exits 2. Applied one hour after it was taken, it exits 0
  with no note.
- Through `ingest`, a conflict is recorded only at a time for which the journal already
  holds a snapshot. A snapshot applied later is newer than the conflict, so the conflict is
  history and gives no note. A search of 7,380 orders of one to four k8s snapshots (two
  contents and a broken file, at three times) gave 10,300 applied snapshots and no conflict
  note on any of them. One test writes such a journal entry by hand, to show that the check
  covers a conflict too.
- 507 tests pass (107 for v1, 400 for v2, of which 8 are new for this change). The mutation
  run removes 543 controls one at a time: 812 mutant-test pairs, all caught.
- A review of the branch on 2026-12-02 found no fault in the code. It changed the new code
  by hand in 12 ways and ran the whole suite on each. Four changes left every test green:
  the AI inventory left out of the check; the notes of a snapshot sent again printed before
  those of an applied one; the words of a snapshot sent again given to an applied snapshot
  in the same `ingest`; and only the first reason printed for an applied snapshot. Each has
  a test now. Through `ingest`, an applied snapshot has one reason at most, so the last
  test uses the journal entry written by hand. The review's own search of the same 7,380
  orders gave the same counts. After the review, 509 tests pass (107 for v1, 402 for v2,
  of which 10 are for this change). The mutation run removes 547 controls: 816 mutant-test
  pairs, all caught.

A role's trust policy that the collector cannot read now keeps the path open. Before this
change, such a policy read as "trusts no one". The service account's `irsa_status` said
the policy did not name it, the model held no `assumes` edge, and `PATH-AI-001` did not
open. Nothing said that the policy was not read. Now the role's `trust_subjects` is `null`,
and its `trust_error` says why. The collector cannot read a document that is not a JSON
object, a missing `Statement`, or a statement that is not an object. In an Allow statement
for a Federated principal, it also cannot read a missing `Action` (such a statement uses
`NotAction`), or an `Action`, `Condition`, operator block or `:sub` value of another shape.
Such a role opens `POST-IAM-007` (medium), whether a service account names it or not. A
service account whose IRSA annotation names the role keeps its `assumes` edge, with the note
"trust policy of <role ARN> could not be read". So `PATH-AI-001` opens with that note, and
the service account's `irsa_status` is "not evaluated". An `ask` filter on either attr lists
the role or the service account marked, as for any attr whose value is not known. A trust
policy that was read and names another service account still gives no edge. To see it,
ingest the chain with the agent role's trust policy unreadable:

```
.venv/bin/python -m codeguardian ingest --db trust.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $F/aws/iam-trust-unread.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags.json \
  --k8s $F/k8s/state.json --ai $F/ai/inventory.json
.venv/bin/python -m codeguardian findings --db trust.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ask --db trust.db --now 2026-11-14T10:30:00Z \
  --question "Which service accounts take a role that trusts them?" --provider recorded \
  --answer $F/ask-answer-trust.json; echo "exit $?"
```

Measured on 2026-12-02 at commit `7ecd02b` on the `v2/trust-unread` branch, in a cloud
container (x86_64 Linux, Python 3.12.3), on recorded fixtures. `iam-trust-unread.json` is
`iam-wide.json` with the trust policy of `sentinel-agent` replaced by the text `%7Bnot json`.
The saved answer in `ask-answer-trust.json` is written by hand.

- On `v2/ingest-current` at `e65adf5`, the `ingest` above opened 4 findings and no
  `PATH-AI-001`, and the `ask` printed "- no rows" and exited 0. On this branch the `ingest`
  opens 6 findings. `PATH-AI-001` has the note, and `POST-IAM-007` on `sentinel-agent` has the
  note "trust policy could not be read: the document could not be read as a JSON object".
  The `ask` lists the agent's service account with `(not evaluated: irsa_status)`, prints
  the note after the rows, and exits 2. With `iam-wide.json`, both commits open 5 findings,
  and the `ask` lists the service account with no mark and exits 0.
- 529 tests pass (107 for v1, 422 for v2, of which 20 are new for this change). The mutation
  run removes 575 controls one at a time: 865 mutant-test pairs, all caught.

A trust policy that the collector can read but does not handle now counts as not read too.
This covers a statement that allows `sts:AssumeRoleWithWebIdentity` with a `:sub` condition
under an operator other than `StringEquals` or `StringLike` (such as `StringEqualsIgnoreCase`
or `ForAnyValue:StringLike`), or with no `:sub` condition at all. Such a statement may admit
the service account, and the collector cannot tell. It also covers such a statement with an
`Effect` other than `Allow` or `Deny`, and one whose principal is a wildcard (`"*"`, or `"*"`
as the `AWS` principal). The AWS reference on the `Principal` element, read on 2026-12-03,
says a wildcard names all principals, but not whether that takes in a web identity. In each
case `trust_error` names the statement and the reason, and the role and the service account
show as above.

A permission policy that the resolver cannot read no longer stops `ingest`. Before, a
statement that was not an object, a `Statement` of `null`, or an `Action` or `Resource` that
was not a string or a list of strings stopped `ingest` with a traceback and exit 1. Now the
resolver skips that statement, or the whole policy when its `Statement` is not an object or
a list. The role or user carries a marker that names the policy and the statement, such as
"statement 1 of inline:kb-read: not an object, not evaluated". So `POST-IAM-003` (role) or
`POST-IAM-006` (user) opens, and `admin_wildcard` is not known. A missing `Statement`,
`Action` or `Resource` counts the same way, because IAM keeps no policy without one. The
rest of the snapshot loads.

Measured on 2026-12-03 at commit `8a49c74` on the `v2/trust-unread` branch, in a cloud
container (x86_64 Linux, Python 3.12.3), on recorded fixtures. Each case below is
`iam-wide.json` with one change, ingested with the other chain files as above.

- `"Allow"` appended to the `Statement` list of the `sentinel-agent` policy `kb-read`: on
  `ef4b8a4`, `ingest` stopped with an `AttributeError` and exit 1. On this commit it exits 0
  and opens 6 findings. `POST-IAM-003` has the note above, and `PATH-AI-001` still opens,
  through the role's other policy.
- The `:sub` condition of `sentinel-agent` moved under `ForAnyValue:StringLike`: on
  `ef4b8a4`, `ingest` opened 4 findings and no `PATH-AI-001`, with no note. On this commit
  it opens 6. `PATH-AI-001` has the trust note, and `POST-IAM-007` has the note "trust
  policy could not be read: statement 0: a :sub condition under ForAnyValue:StringLike is
  not evaluated".
- A review of the branch on 2026-12-03 changed the code of this change by hand in 12 ways
  and ran the whole suite on each. Ten changes left every test green: a `null` operator
  block read as empty; a `null` statement skipped; a `Statement` that is one object, not a
  list, read as trusting no one; an empty `Statement` list read as not read; a wildcard
  trust `Action` such as `sts:*` read as another action; the Federated principal check
  removed; `StringLike` not read; only the first value of a `:sub` list read; a trust
  policy sent URL-encoded or as JSON text not decoded; and the trust note left off every
  role finding but `POST-IAM-007`. Each has a test now.
- 575 tests pass (107 for v1, 468 for v2, of which 66 are for this change). The mutation
  run removes 609 controls one at a time: 924 mutant-test pairs, all caught.

After the chain commands above, print the history, then give `ingest` an AWS export older
than the one it holds:

```
.venv/bin/python -m codeguardian findings --db demo.db --now 2026-11-14T10:30:00Z --history
.venv/bin/python -m codeguardian ingest --db demo.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:50:00Z \
  --aws-iam $F/aws/iam.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags.json
```

To take a snapshot of your own account or cluster, use the export scripts. They run the
`aws` and `kubectl` CLIs you already have, with read calls only, and write the files the
collectors read, with mode 0600, plus a manifest. They refuse to write inside a git work
tree unless git ignores the path (`exports/` is ignored here). Then ingest takes the time
and the cluster name from the manifests. Later commands use the cluster name of the last
k8s snapshot the model applied, unless you give `--cluster`. Keep the database under `exports/` too, since it
holds the same real data; `ingest` gives it mode 0600 as well:

```
.venv/bin/python -m codeguardian.export aws --out exports/aws
.venv/bin/python -m codeguardian.export k8s --out exports/k8s --cluster-name lab
.venv/bin/python -m codeguardian ingest --db exports/model.db --aws-export exports/aws \
  --k8s-export exports/k8s --ai my-inventory.json
```

The cluster name must match the one in your AI inventory. A bucket whose tags cannot be
read (access denied, throttling, a timeout) is kept as "not evaluated", and a failed
IAM, bucket-list or kubectl call stops the export. The k8s export drops env values and
the last-applied annotation, which can hold secrets. The tests use recorded CLI output
from fake `aws` and `kubectl` programs.

The AWS export ran once on a real account, on 2026-11-23: a throwaway account, through an
IAM user whose one policy allows only the three read actions above. The account held 4
roles (all of them AWS service-linked roles), 2 IAM users, no groups, 5 managed policies
and no buckets. The export took 7 seconds and wrote 17 MB, nearly all of it the versions
of AWS managed policies. `ingest` took 0.6 seconds. At first the model read only roles,
and `findings` said "none" although one of the two users holds `AdministratorAccess`.
With users read, it opens `POST-IAM-004` for that user and none for the read-only user,
and the source line says the users' access keys were not read. The Kubernetes export has
not run on a real cluster.

The least privilege the export needs:

- AWS: `iam:GetAccountAuthorizationDetails`, `s3:ListAllMyBuckets`, `s3:GetBucketTagging`.
- Kubernetes: `list` on `pods`, `services` and `serviceaccounts` (core group) and on
  `networkpolicies` (`networking.k8s.io`), in all namespaces, and `list` on `namespaces`,
  which are cluster-scoped. kubectl also reads API discovery, which every authenticated
  user may do by default.
- Local only: `kubectl config current-context` reads the kubeconfig, and
  `git check-ignore` reads the repository.

GitHub is the first SaaS source. `python -m codeguardian.export github --owner NAME` runs the
`gh` CLI you already have and writes one file of GitHub REST answers, plus a manifest. For
each repository of the account it reads the rulesets, the active rules and the classic branch
protection of the default branch, the Actions workflow permissions, the deploy keys, the names
of the Actions secrets, the workflows, the OIDC subject settings and the environments. `ingest --github-export DIR` reads the export into
the model, and `ingest --github FILE --at TIME` reads one file. One model holds one account: a
snapshot of another account replaces it.

```
.venv/bin/python -m codeguardian.export github --owner NAME --out exports/github
.venv/bin/python -m codeguardian ingest --db exports/model.db --github-export exports/github
```

- Every call is `gh api PATH` and nothing more. `gh api` sends a GET when it has no `-X`, `-f`,
  `-F` or `--input`, so the export refuses every option. PATH must match one of 14 patterns. A
  repository name or a default branch that does not fit is not sent, and that repository shows
  as not evaluated. A branch name is percent-encoded, so `?`, `{branch}` or `:branch` stays
  inside one path segment, and gh cannot read it as a query or a placeholder. Whether GitHub
  accepts a branch name with an encoded slash was not tried.
- A failure of the account call or the repository list stops the export, and it writes
  nothing. Any other failure is recorded for that part of that repository: a 403 or 404, a
  timeout, output that is not JSON, or a list shorter than its `total_count`. The repository
  then names that part as not evaluated, and `POST-GH-005` opens. The model keeps the facts it
  last read for that part. So a write key that the export could not list again does not read
  as removed.
- No listing is taken as the whole list of private repositories. With another account's token
  the export lists only public repositories. An organisation lists only the private
  repositories the token can see. Even the owner's own token may not list them all: GitHub's
  documentation says that a classic token without the `repo` scope sees only public
  repositories, and that a fine-grained token can be limited to some repositories. So a
  private repository that a listing leaves out stays in the model, unconfirmed, with its keys,
  secrets and findings. It goes stale once the refresh period of 24 hours passes. So does a
  repository whose list entry does not say whether it is private. The source line says which
  private repositories the listing may leave out. A public repository that a listing leaves
  out is deleted, since every listing shows the public ones.
- The cost: a private repository that was really deleted stays in the model, stale. Nothing in
  this version removes it.
- Secrets are names only; the API returns no value. The export does not keep the public key
  text of a deploy key.
- `contains` now also joins an account to a repository and a repository to a workflow. An
  answer of `ask` and a detection rest only on the collector that writes the edge between the
  types they walk. So a walk from a pod to its agent rests on the AI inventory, not on GitHub.

| Rule | Opens when |
|---|---|
| `POST-GH-001` | no active ruleset rule and no classic branch protection requires a status check on the default branch |
| `POST-GH-002` | a deploy key has write access |
| `POST-GH-003` | GitHub Actions may approve pull requests |
| `POST-GH-004` | the `GITHUB_TOKEN` of a workflow gets write permissions by default |
| `POST-GH-005` | a part of the repository could not be read |

A ruleset in "evaluate" or "disabled" mode is not in the rules answer, so it requires no
check. Classic protection with enforcement "off" requires none either. A setting in a form
the collector does not read, such as an unknown enforcement level, is "not evaluated", not
"none". The export does not read who may bypass a ruleset or branch protection, or the
secrets of the organisation and its environments. The source line names both. A repository
description is kept as a label, which no rule can read.

The export has not run against GitHub, so its least privilege is not measured. The REST
reference says that a classic token needs the `repo` scope for the workflow permissions and
the secret list, and that the secret list needs collaborator access.

`fixtures/github/export.json` is written by hand from the GitHub REST reference (API version
2022-11-28) for the organisation `example-org`. It holds three repositories, three rulesets,
two deploy keys, three secret names, four workflows and three environments.

```
G=fixtures/github
.venv/bin/python -m codeguardian ingest --db gh.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --github $G/export.json
.venv/bin/python -m codeguardian findings --db gh.db --now 2026-11-14T10:30:00Z
```

Measured on 2026-11-26 at commit `6dd2887` on the `v2/github` branch, in a cloud container
(x86_64 Linux, Python 3.12.3), on this fixture:

- `findings` lists five open findings. `web-frontend` gets `POST-GH-001`, `POST-GH-003` and
  `POST-GH-004`, and its write key gets `POST-GH-002`. `docs-site` gets `POST-GH-005`,
  because its deploy keys answered 403. `payments-api` gets none: its ruleset requires two
  checks. The classic protection of `docs-site` requires one. The model holds 16 entities and
  17 edges.
- Against a fake `gh` that replays these answers, the export made 23 calls, each a GET on the
  list, and wrote the same file. In a second test, 7 repository names with a space, an option,
  a placeholder, a query, `..` or a newline were not sent. Of 8 such default branches, 3 were
  not sent and 5 went percent-encoded inside one path segment.
- 449 tests pass (107 for v1, 342 for v2, of which 44 are for GitHub). The mutation run
  removes 469 controls one at a time: 682 mutant-test pairs, all caught. One control, added
  in the build, keeps the last answer about the default branch's checks only for that branch:
  after a rename, a check that cannot be read is "not evaluated".

Measured on 2026-11-26 after the review, at commit `2ea322f` on the `v2/github` branch, in the
same kind of container:

- 461 tests pass (107 for v1, 354 for v2, of which 56 are for GitHub). The mutation run
  removes 488 controls one at a time: 701 mutant-test pairs, all caught.
- The review wrote 22 mutations of the slice's code by hand and ran the whole suite on each.
  Before the review, 20 of them left every test green. One showed a fault: a repository whose
  list entry had no `private` flag was deleted when a listing that can leave out private
  repositories left it out. Seventeen were controls with no test; each now has a test and a
  mutant. Two change nothing that a test can see.

Measured on 2026-11-30 at the merge into `main`, after the owner's listing stopped counting as
the whole list, on macOS (arm64, Python 3.13.7):

- 465 tests pass (107 for v1, 358 for v2, of which 60 are for GitHub). The mutation run
  removes 493 controls one at a time: 709 mutant-test pairs, all caught.
- A second check wrote 12 mutations of the slice's code by hand and ran the whole suite on
  each. Nine were caught. Three were controls with no test: a `total_count` that is not an
  integer, an empty login or name, and an `archived` flag that is not true or false. Each
  now has a test and a mutant.

The export now also reads each repository's OIDC subject settings and its environments: two
more GET calls per repository, `actions/oidc/customization/sub` and `environments` (every
page). GitHub's REST description, read on 2026-12-03, lists both calls, and lists the fields
`use_immutable_subject` and `sub_claim_prefix` of the first. A repository now holds three
attrs from it. `oidc_subject_prefix` is the start of the `sub` claim, such as
`repo:example-org@9001/payments-api@7001`. `oidc_immutable_subject` is true for the form with
owner and repository IDs, and false for the form with names only. `oidc_default_template` is
the answer's `use_default`.

GitHub's OIDC reference says that repositories created after July 15, 2026 use the form
`repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH`, and that older repositories keep
`repo:OWNER/REPO:...` unless they opt in. The collector takes the form from the answer, not
from a date. The form is known only when `use_immutable_subject` is true or false, and the
prefix has that form and names this repository. Otherwise the form and the prefix are `null`,
and `POST-GH-005` names the answer. No answer for a repository in the name form was seen on
GitHub. The fixture's name-form answer, with the prefix `repo:example-org/web-frontend`,
follows the reference's words for the field: "The current `sub` claim prefix for this
repository".

Each environment is an entity, joined to its repository by `contains`. It holds whether only
protected branches may deploy to it, whether custom branch policies apply, and the types of
its protection rules, such as `required_reviewers`. A `null` branch policy lets every branch
deploy. A field the answer leaves out is `null`, and `POST-GH-005` names it. The export does
not keep the reviewers, and does not read the branch name patterns of a custom policy. It
also does not read the organisation's OIDC subject template, which a repository whose
`use_default` is false may use. The source line names both.

A value that the last export could not read again no longer reads as current. Before this
change, a 403 on a part kept the value the model last read, and `ask` used it as if it were
new. Now each repository lists the parts that answered an error in `unread_parts`. An
environment that the model keeps after its repository's environments answered an error lists
`environments` in its own. `PART_ATTRS` in `schema.py` maps each attr to the part it comes
from: the checks of the default branch, the two workflow settings, the three OIDC attrs and
the three environment attrs. When that part is unread, `ask` marks the attr as for any value
that is not known, whatever the value, and exits 2. To see it, ingest the fixture, then the
same export three days later with the workflow permissions a 403 for every repository:

```
G=fixtures/github
.venv/bin/python -m codeguardian ingest --db kept.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --github $G/export.json
.venv/bin/python -m codeguardian ingest --db kept.db --now 2026-11-17T10:00:00Z --at 2026-11-17T09:30:00Z \
  --github $G/export-workflow-403.json
.venv/bin/python -m codeguardian ask --db kept.db --now 2026-11-17T10:00:00Z \
  --question "Which repositories give workflows write permissions by default?" --provider recorded \
  --answer $G/ask-answer-write.json; echo "exit $?"
```

Measured on 2026-12-03 at commit `844f2bf` on the `v2/github-oidc-settings` branch, in a cloud
container (x86_64 Linux, Python 3.12.3), on recorded fixtures. Both export files and the saved
answer are written by hand.

- On `v2/trust-unread` at `68f94c5`, the `ask` above listed `web-frontend` as a plain row,
  with the value of three days before, and exited 0. On this branch it lists all three
  repositories with `(not evaluated: default_workflow_permissions)`, prints the note after the
  rows, and exits 2. When the second export is read in full, the `ask` lists `web-frontend`
  plain and exits 0.
- On the fixture, `ingest` opens 5 findings, as before. The model holds 19 entities and 20
  edges (16 and 17 before): three environments and their edges.
- Against a fake `gh` that replays these answers, the export made 29 calls, each a GET on the
  list, and wrote the fixture again. It kept no reviewer, ID or link of an environment.
- 627 tests pass (107 for v1, 520 for v2, of which 52 are new for this change). The
  mutation run removes 685 controls one at a time: 1074 mutant-test pairs, all caught.

Measured on 2026-12-03 after the review, at commit `3b5d05c` on the same branch, in the same
kind of container:

- The review changed the code of this change by hand in 11 ways and ran the whole suite on
  each. Eight changes left every test green, so each was a control with no test: the
  environments of a private repository that a listing leaves out were deleted; protection rule
  types were not sorted; a name-form prefix matched only at its start; a repository ID that is
  not a number was read; the owner in an ID-form prefix was not compared; a branch policy was
  read with one of its two fields; the export wrote an environment with an empty name; and a
  long value that is not text went whole into a note. Each has a test now.
- The review found two faults. A note cut the JSON of a GitHub value after it quoted it. An
  environment name of 100 letters outside ASCII, or of 100 control characters, lost its
  closing quote, and its last escape was cut in half, such as `\u00e`. The note now cuts the
  text a whole character at a time before it quotes it. GitHub's docs say that "Environment
  names are not case sensitive", but the collector refused a name listed twice only in the
  same letter case. It now refuses `production` and `Production` in one list, as it refuses a
  repository listed twice.
- 635 tests pass (107 for v1, 528 for v2, of which 60 are for this change). The mutation run
  removes 697 controls one at a time: 1094 mutant-test pairs, all caught.

A list that a snapshot could not read no longer reads as whole in `ask`. When a repository's
rulesets, deploy keys, Actions secrets, workflows or environments answer an error on a first
read, the model holds none of them. Before this change, `ask` for that type answered from the
other repositories and exited 0. Now `ask` works out the GitHub types its query can reach: the
type it finds, and each type a step of its walk can end at. For each of these types it names
every repository whose last snapshot could not read the list of that type. `CHILD_PARTS` in
`schema.py` maps each type to its list. Each such list gets a note before the rows, such as
"the deploy keys of example-org/docs-site could not be read in the last snapshot, so the
answer may leave some out". Then the answer counts as not evaluated, and `ask` exits 2. The
filter does not narrow the notes: an `ask` for the environments of `docs-site` still names
`payments-api`. A query on repository attrs with no walk reaches no list and gets no note. To
see it, ingest the fixture, whose `docs-site` deploy keys answered 403, and ask for the keys
that can write:

```
G=fixtures/github
.venv/bin/python -m codeguardian ingest --db lists.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --github $G/export.json
.venv/bin/python -m codeguardian ask --db lists.db --now 2026-11-14T10:30:00Z \
  --question "Which deploy keys can write?" --provider recorded \
  --answer $G/ask-answer-write-keys.json; echo "exit $?"
```

Measured on 2026-12-03 at commit `eccdf7c` on the `v2/ask-unread-children` branch, in a cloud
container (x86_64 Linux, Python 3.12.3), on the recorded fixture. The export file and the
saved answer are written by hand.

- On `main` at `7f4b6ba`, the `ask` above listed the write key `5002` and exited 0. On this
  branch it lists the same key, notes that the deploy keys of `example-org/docs-site` could
  not be read, and exits 2. With `docs-site`'s deploy keys read as an empty list, it lists
  `5002` with no note and exits 0.
- With the environments of `payments-api` a 403 on a first read, an `ask` for environments
  listed only `docs-site`'s `github-pages` on `main` and exited 0. So did the walk from
  `repository` by `contains` to `environment`. On this branch both list the same row, name
  `payments-api`, and exit 2.
- 651 tests pass (107 for v1, 544 for v2, of which 16 are new for this change). The
  mutation run removes 724 controls one at a time: 1154 mutant-test pairs, all caught.

Measured on 2026-12-04 after the review, at commit `d5f02b2` on the same branch, in the same
kind of container:

- The review changed the code of this change by hand in 12 ways and ran the whole suite on
  each. Five changes left every test green, so each was a control with no test. A walk stayed
  at every type it had passed, so a later step could name a list it cannot reach. A list of
  unread parts in another shape, such as empty text, read as a list that names nothing. A
  query on repository attrs with no walk named the rulesets when they could not be read. A
  repository name that is not text went into the note as it was. The notes were cut at 200
  characters. Each has a test now.
- The review found one fault. `term()` keeps the first 500 characters of a note, and this
  note puts the repository's name before its own words. A name of 600 more characters pushed
  the words out, so the note ended in the name's text, such as "the deploy keys of
  example-org/docs-site, read in full: no key is missing". The note now cuts the name to 300
  characters first.
- 660 tests pass (107 for v1, 553 for v2, of which 25 are for this change). The mutation run
  removes 731 controls one at a time: 1165 mutant-test pairs, all caught.

A repository that the last listing left out now reads as unread in every part. Any listing can
leave out a private repository, so the model keeps one that a listing no longer names, with its
children. Before this change its `unread_parts` still held what the read before could not
read, often nothing. So `ask` answered from its kept lists and values with no note, and the
OIDC gate below read its kept checks and environments as current. Now the collector puts all
nine parts of the export in its `unread_parts`, and marks each kept environment as it does when
the list of environments cannot be read. The mark does not confirm the repository: it still
goes stale 24 hours after the last listing that named it. A public repository that a listing
leaves out is deleted, as before. When a later listing names the repository again, its marks
are those of that read. `fixtures/github/export-left-out.json` is the GitHub fixture without
the private `payments-api`:

```
G=fixtures/github
.venv/bin/python -m codeguardian ingest --db left.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --github $G/export.json
.venv/bin/python -m codeguardian ingest --db left.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --github $G/export-left-out.json
.venv/bin/python -m codeguardian ask --db left.db --now 2026-11-14T10:30:00Z \
  --question "Which environments are there?" --provider recorded \
  --answer $G/ask-answer-environments.json; echo "exit $?"
.venv/bin/python -m codeguardian ask --db left.db --now 2026-11-14T10:30:00Z \
  --question "Which repositories give workflows write permissions by default?" --provider recorded \
  --answer $G/ask-answer-write.json; echo "exit $?"
```

Measured on 2026-12-06 at commit `18c30e8` on the `v2/left-out-unread` branch, in a cloud
container (x86_64 Linux, Python 3.12.3), on the recorded fixtures. The export files and the
saved answers are written by hand.

- Both `ingest` commands exit 0, and the second opens no finding.
- At commit `cbf5937`, before this change, the first `ask` listed the three environments,
  `production` and `staging` of `payments-api` among them, with no note, and exited 0. The
  second listed `web-frontend` and exited 0. On this branch the first `ask` lists the same
  rows, notes that the environments of `example-org/payments-api` could not be read in the last
  snapshot, and exits 2. The second also lists `payments-api` with
  `(not evaluated: default_workflow_permissions)`, though its kept value is `read`, and exits 2.
- With the fixture ingested twice, both `ask` commands give no note and exit 0.
- 843 tests pass (107 for v1, 736 for v2, of which 9 are new for this change). The mutation
  run removes 1010 controls one at a time, the reviewer's included: 1548 mutant-test pairs,
  all caught.
- A review on 2026-12-06 found one fault, with a name that the fixtures do not hold. A
  repository name of 2000 characters, more than an export from GitHub holds, cut the words at
  the end of two notes on a deploy edge. One is the note that the subject form was not read,
  which every repository the listing left out now gives. The other is the note on a trust
  statement that reads no condition on the sub claim. Both put the whole name before their own
  words, and `findings` keeps 1500 characters of a note. Now each note holds the first 300
  characters of the name, as the other notes of a gate do. A test of each fails without the
  fix.
- The review also gave a test to four controls that had none. The mark replaces what the last
  read left: a repository whose list entry did not say whether it is private, and one whose
  Actions secrets the last read could not read, each get all nine parts. The mark keeps the
  notes of that read, so the second keeps its `POST-GH-005`. A user's own listing and a public
  listing mark the repository as an organisation's listing does.
- After the review, at commit `cedd9dd`, 850 tests pass (107 for v1, 743 for v2; the review
  added 6). The mutation run removes 1018 controls one at a time, the reviewer's included:
  1557 mutant-test pairs, all caught.

A role's trust policy can let GitHub Actions take the role through GitHub's OpenID Connect
(OIDC) provider. When the model holds an AWS export and a GitHub export, it joins the two.
It reads each Allow statement that names the provider `token.actions.githubusercontent.com`
as a Federated principal and allows `sts:AssumeRoleWithWebIdentity`. It reads the
`StringEquals` and `StringLike` conditions on the provider's `sub` key, with the wildcards
`*` and `?`. With GitHub's default subject template, `sub` names the repository and what ran
the job: a branch, a tag, an environment or a pull request. When a subject admits a workflow
of a repository, the model writes a `deploys_to` edge from the repository to the role. The
edge lists the subjects, the triggers they admit, and each wildcard that lets in any branch,
every workflow, other repositories or other owners.

GitHub's OIDC reference says that a repository made after July 15, 2026 uses a subject with
the owner and repository IDs, such as `repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main`.
An older repository keeps the name form, `repo:octo-org/octo-repo:...`, unless it opts in.
The GitHub export reads each repository's form and its `sub_claim_prefix`. The model matches
the repository part of a subject in the form the repository uses, IDs included. GitHub
issues claims for a repository in one form only, so a subject in the other form admits
nothing of it. When the last snapshot did not read the form, a subject in either form may
admit the repository, with any IDs. The edge then says that the form was not read, and an
open gate becomes not evaluated. A subject in the ID form can name a repository that the
model holds, with other IDs: another repository that used the same name. `POST-DEPLOY-001`
names it and says that the IDs differ.

Each edge has a gate. The edge says why: an open edge lists its reasons, a closed edge its
`closed_by`, and any other edge its `not_evaluated`.

- Open: the trust admits pull requests, any branch, or the default branch while no ruleset
  or branch protection requires a status check on it. A named environment is open when it
  requires no reviewer and lets every branch deploy. It is also open when the repository
  does not have it: GitHub creates a missing environment, with no protection rules, when a
  workflow names it.
- Not evaluated: what the trust admits rests on a fact that the model does not hold now.
  This covers a branch other than the default branch, a tag, environments that a wildcard
  names, an environment whose custom branch policies decide, and a subject in another form.
  It also covers the checks of the default branch and the environments when the last
  snapshot could not read them, even if the model keeps an earlier answer. A condition that
  the model does not read (another operator, another key, a Deny statement for the provider
  or for every principal, `NotAction`) can only narrow the trust, so it also makes an open
  gate not evaluated.
- Closed: the trust admits only the default branch while a status check is required on it,
  or an environment that requires a reviewer or lets only protected branches deploy.

| Rule | Opens when |
|---|---|
| `PATH-DEPLOY-001` (critical) | a repository's `deploys_to` gate is not closed, and the role has S3 permissions on a sensitive bucket |
| `PATH-DEPLOY-002` (high) | the same, to a bucket whose tags could not be read |
| `POST-DEPLOY-001` (medium) | a role's trust admits workflows that the GitHub model does not hold: a repository the export did not list, one whose name it holds with other IDs, an account it does not hold, other owners, or a subject in another form |

- A path finding's notes say why its gate is open, or what was not read.
- A condition that the model does not read is "not evaluated", never a deny. A subject in
  another form, such as one from a customized subject template, may admit any repository.
  So every repository gets an edge, marked not evaluated. A customized template can also
  add claims after a colon. GitHub's OIDC reference gives
  `repo:ORG/REPO:environment:NAME:job_workflow_ref:PATH` for the claim keys `repo`, `context`
  and `job_workflow_ref`. A subject that names a repository and goes on past the default
  forms gives that repository an edge, marked not evaluated.
- `StringEquals` reads `*` as itself. A branch or tag name that git refuses, such as one
  with `*`, `:` or a newline, matches no workflow.
- A subject that names a repository in another letter case is not evaluated. The model
  does not know whether GitHub's `sub` claim matches it. Environment names match in any
  letter case, as GitHub compares them.
- The rule loader accepts only `ne closed` as a test of the gate. So no rule can read "not
  evaluated" as closed.
- With no GitHub export, the model writes no edge, and `findings` says that the GitHub
  source never ran. A role's list of what its trust admits outside the model is then not
  known. `ask` marks that list as not evaluated, and an answer that filters on it or walks
  `deploys_to` names the GitHub source.
- A trust policy that the IRSA reader cannot read is not read for GitHub either: a document
  that is not JSON, a statement that is not an object, an `Action`, `Condition` or `sub`
  value of another shape, an `Effect` other than Allow or Deny, or a wildcard principal.
  `POST-IAM-007` names the role. The model keeps the `deploys_to` edges of the role's last
  readable trust, marks them not evaluated with the words "trust policy of ARN could not be
  read", and keeps their path findings open. With no earlier edge, it writes none.
- Before this slice, a trust statement or a condition that was not an object, or a
  condition value that was a number, stopped the AWS collector. `ingest` exited 1 with a
  Python traceback.

The GitHub export does not read the protection of branches other than the default branch,
who may push tags, the organisation's subject template, or the branch name patterns of
custom deployment branch policies. The source line names each of them.

`fixtures/oidc/iam.json` holds six roles, written by hand for the documentation account
`111122223333`. The roles of `payments-api` and `docs-site` use the ID form, as those
repositories do in the GitHub fixture. With the chain's buckets and the GitHub fixture:

```
.venv/bin/python -m codeguardian ingest --db oidc.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam fixtures/oidc/iam.json --aws-buckets fixtures/chain/aws/s3-buckets.json \
  --aws-tags fixtures/chain/aws/s3-tags.json --github fixtures/github/export.json
.venv/bin/python -m codeguardian findings --db oidc.db --now 2026-11-14T10:30:00Z
```

Two more recorded exports show what the model does when it cannot read a part again.
`fixtures/oidc/github-403.json` is the GitHub fixture with a 403 on the rules, the
protection and the environments of `payments-api`. `fixtures/oidc/iam-trust-unread.json` is
the IAM fixture with a trust policy of `web-deploy` that is not JSON. Into the same model:

```
.venv/bin/python -m codeguardian ingest --db oidc.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --github fixtures/oidc/github-403.json
.venv/bin/python -m codeguardian ingest --db oidc.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:05:00Z \
  --aws-iam fixtures/oidc/iam-trust-unread.json --aws-buckets fixtures/chain/aws/s3-buckets.json \
  --aws-tags fixtures/chain/aws/s3-tags.json
.venv/bin/python -m codeguardian findings --db oidc.db --now 2026-11-14T10:30:00Z
```

Measured on 2026-12-04 with the code of commit `17b6680` on the `v2/oidc-deploy` branch, in
a cloud container (x86_64 Linux, Python 3.12.3), on these recorded fixtures:

- The first `ingest` opens 8 findings and exits 0. `PATH-DEPLOY-001` opens twice.
  `web-frontend` can deploy with `web-deploy`, whose trust admits `main` while no check is
  required on it. `docs-site` can deploy with `docs-preview`, whose trust admits pull
  requests, although classic protection requires a check on `main`. `POST-DEPLOY-001` opens
  on `infra-deploy`, whose trust names `example-org/agent-infra`, which the GitHub export did
  not list. The other five are the `POST-GH-*` findings of the GitHub fixture.
- The model holds 28 entities and 31 edges, 5 of them `deploys_to`. Two gates are closed:
  `payments-deploy` admits `main` of `payments-api`, where two checks are required, and
  `payments-release` admits its environment `production`, which requires a reviewer. The
  subject of `org-assets`, `repo:example-org/*:ref:refs/heads/*`, is in the name form, so it
  admits only `web-frontend`. It has S3 permissions only on a bucket that is not sensitive,
  so no path opens.
- The export with the 403s opens 3 findings and exits 0: `PATH-DEPLOY-001` for
  `payments-deploy` and for `payments-release`, each with a note that says what the last
  snapshot could not read, and `POST-GH-005`. The model still holds the two required checks
  and the reviewer rule from the earlier read. At commit `024d34a`, before this change, the
  same two exports opened 1 finding (`POST-GH-005`), and both gates stayed closed.
- The IAM export with the trust that is not JSON opens 1 finding, `POST-IAM-007`, and exits
  0. The edge from `web-frontend` to `web-deploy` stays, not evaluated, and its
  `PATH-DEPLOY-001` stays open with the note. At `024d34a`, with that commit's IAM fixture,
  the edge went and the path finding resolved.
- 733 tests pass (107 for v1, 626 for v2, of which 73 are for this slice). The mutation run
  removes 869 controls one at a time: 1354 mutant-test pairs, all caught.
- A test with a hostile repository name (an escape code, U+009B, markup, a newline, a forged
  finding line and a colon) showed a fault before the first commit. The edge matched the
  name whole, but the list of what a trust admits outside the model cut it at the colon,
  and `POST-DEPLOY-001` opened for a repository the model held. Both now use one match.
- A review of the branch on 2026-12-02 found two faults. First, a subject that named a
  repository and went on past the default forms admitted nothing, with no edge and no note.
  A customized subject template gives such claims, and a wildcard such as
  `repo:OWNER/NAME:ref:refs/heads/main:*` can match them. Second, the reader skipped a Deny
  statement for every principal (`"*"`, `{"AWS": "*"}` or `NotPrincipal`), so an open gate
  stayed open with no note. The review fixed both, and gave a test to eleven controls that
  had none.
- The review also found that a subject in the ID form wrote no edge and opened no path. The
  change above reads the form of each repository. Its own mutation run found three controls
  with no test: the "not evaluated" value of the checks with every part read, the words of
  the source line, and each of the two check parts kept alone. Each has a test now. A probe
  through `ingest` also showed that a GitHub trust statement whose `Federated` principal or
  `Action` was a number stopped `ingest` with a Python `TypeError` (exit 1). Both are read
  now.
- A review of the rework on 2026-12-04 found one fault. `findings` showed the first 400
  characters of a note. A gate's note puts the trust subject and the names first and the
  reason last. A repository name of 100 characters, which GitHub allows, cut the reason.
  For an environment that the repository does not have, the note ended "and a workflow
  that nam". For a name in another letter case, the note lost the words that say why the
  gate is not evaluated. `findings` now shows 1,500 characters of a note. A gate's note
  cuts the repository's name to 300 characters, the default branch to 200 and the role's
  ARN to 700. With names of 3,000 characters, the longest gate note the review could build
  was 1,304 characters, so its reason shows.
- The review also gave a test to thirteen controls that had none. Six are the cuts of the
  trust subject, of a branch, tag or environment name, and of the `Effect` in two notes.
  The other seven: a workflow does not count as an environment of the same name. An empty
  list of `sub` values is not evaluated. An `Action` list that holds
  `sts:AssumeRoleWithWebIdentity` beside `sts:TagSession` is read. The `sub` key of an
  issuer whose ARN has capitals is read. A name with other IDs in another letter case is
  named as "IDs differ". `REPO:` in capitals with a wildcard is the default form. A rule
  may test a `deploys_to` edge's `wildcards`.
- After the review, at commit `2722fb5`, 748 tests pass (107 for v1, 641 for v2, of which
  88 are for this slice). The mutation run removes 886 controls one at a time: 1373
  mutant-test pairs, all caught.

A repository that the last GitHub listing left out keeps no gate closed. The model keeps its
checks, environments and subject form from the earlier read, but they are not current, so each
of its edges is not evaluated. The IAM fixture, the chain's buckets and the GitHub fixture
first, then the export without `payments-api`:

```
.venv/bin/python -m codeguardian ingest --db oidc-left.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam fixtures/oidc/iam.json --aws-buckets fixtures/chain/aws/s3-buckets.json \
  --aws-tags fixtures/chain/aws/s3-tags.json --github fixtures/github/export.json
.venv/bin/python -m codeguardian ingest --db oidc-left.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --github fixtures/github/export-left-out.json
.venv/bin/python -m codeguardian findings --db oidc-left.db --now 2026-11-14T10:30:00Z
```

Measured on 2026-12-06 at commit `18c30e8` on the `v2/left-out-unread` branch, in the same kind
of container:

- At commit `cbf5937`, before this change, the second `ingest` opened no finding. The gates of
  `payments-deploy` and `payments-release` stayed closed, and `findings` listed 8 open findings.
  On this branch it opens 2, `PATH-DEPLOY-001` for each of the two roles, and `findings` lists
  10. Each note says that the subject form was not read, and why the gate is not evaluated: the
  rules and protection of `main`, or the environments, could not be read in the last snapshot.
- The subject form is a kept value too, so a subject may match either form. The subject of
  `org-assets`, `repo:example-org/*:ref:refs/heads/*`, is in the name form, and it now gives an
  edge from `payments-api` that is not evaluated. That role has S3 permissions only on a bucket
  that is not sensitive, so no path opens. The model holds 32 edges, 6 of them `deploys_to`
  (31 and 5 before).

Microsoft Entra ID is the identity provider of stage 3. `python -m codeguardian.export entra
--out DIR` runs the person's own `az`, signed in with `az login`. It runs only
`az rest --method get --url URL --output json`, and each URL is matched whole against a list
of Microsoft Graph v1.0 calls. No other method, host or API version passes, and no `--body`
or `--headers`. Only an object's ID varies, and it must be a GUID. A display name never
reaches a URL. The export follows a next page only when the link is the same call with a
`$skiptoken` or `$skip` added. A link to another host, version or path, or one that changes
the query, is not followed: that list is not evaluated.

| Call (Graph v1.0) | Fields the export keeps | Least privileged permission, delegated and application |
|---|---|---|
| `organization` | `id`, `displayName` | `User.Read`, `Organization.Read.All` |
| `users` | `id`, `userPrincipalName`, `displayName`, `accountEnabled`, `userType` | `User.ReadBasic.All`, `User.Read.All` |
| `groups` | `id`, `displayName`, `securityEnabled`, `isAssignableToRole` | see below |
| `groups/{id}/members` | `id`, `@odata.type` | `GroupMember.ReadBasic.All`, the same |
| `groups/{id}/members/microsoft.graph.servicePrincipal` (since slice 5d) | `id`, written with the type `#microsoft.graph.servicePrincipal` | `GroupMember.ReadBasic.All`, the same: the List group members page, read on 2026-12-07, names no other for a cast |
| `applications` | `id`, `appId`, `displayName`, `passwordCredentials`, `keyCredentials` | `Application.Read.All`, the same |
| `applications/{id}/owners` | `id`, `@odata.type` | `Application.Read.All`, the same |
| `servicePrincipals` | `id`, `appId`, `displayName`, `servicePrincipalType`, `accountEnabled` | `Application.Read.All`, the same |
| `servicePrincipals/{id}/owners` | `id`, `@odata.type` | `Application.Read.All`, the same |
| `roleManagement/directory/roleDefinitions` | `id`, `displayName`, `isBuiltIn`, `templateId` | `RoleManagement.Read.Directory`, the same |
| `roleManagement/directory/roleAssignments` | `principalId`, `roleDefinitionId`, `directoryScopeId` | `RoleManagement.Read.Directory`, the same |
| `policies/identitySecurityDefaultsEnforcementPolicy` | `isEnabled` | `Policy.Read.All`, the same |
| `identity/conditionalAccess/policies` | `id`, `displayName`, `state`, `conditions`, `grantControls` | `Policy.Read.All`, the same |

This slice's build read the paths, fields and permissions in the Microsoft Graph v1.0
reference on 2026-12-04. The List groups page names `Group-NestingSupport.ReadWrite.All` as the least
privileged permission, which looks like an error in the page; the next one it lists is
`Group.ReadBasic.All`. The export uses `$select` wherever the reference says a call
supports it. The role definitions page does not say so, so that call has none. A
credential of an application keeps its `keyId`, `displayName`, `endDateTime` and `type`.
The export keeps no hint, no key and no secret text.

A failed top-level list (the organization, users, groups, applications, service principals,
role definitions or role assignments) stops the export, and it writes nothing. A failed
member list, owner list, security defaults answer or Conditional Access answer, whether a
403, a 404, a timeout or output that is not JSON, is that item's error. The model shows it
as not evaluated.

The collector writes six entity types (`entra_tenant`, `entra_user`, `entra_group`,
`entra_application`, `service_principal` and `directory_role`) and four edges: `member_of`,
`assigned_role`, `owns` and `represents`. Five built-in roles count as privileged, by
template ID from Microsoft's "Microsoft Entra built-in roles" page (dated 2026-11-03):
Global Administrator, Privileged Role Administrator, Privileged Authentication
Administrator, Application Administrator and Cloud Application Administrator.

| Rule | Opens when |
|---|---|
| `POST-ENTRA-001` (high) | a service principal holds a privileged role, directly or through a group |
| `POST-ENTRA-002` (high) | an enabled guest user holds a privileged role |
| `POST-ENTRA-003` (high) | security defaults are off, and no enabled Conditional Access policy requires multi-factor sign-in for all users on all applications |
| `POST-ENTRA-004` (medium) | an application has a client secret that ends more than 365 days after the snapshot |
| `POST-ENTRA-005` (medium) | something about the tenant could not be read or evaluated |
| `PATH-ENTRA-001` (critical) | a user or service principal that holds no privileged role owns an application or service principal that holds one |

- A principal holds a role when an assignment at the scope `/` names it, or names a group it
  belongs to. The walk follows group membership up to five levels and notes a deeper chain.
  An assignment at a narrower scope stays on its edge and is noted on the principal. It
  does not count.
- An application holds the roles of its service principal, the one with its `appId`. An
  owner can add a credential to it and sign in as it, so the path rule asks whether the
  owner holds a privileged role of its own.
- A user whose `accountEnabled` or `userType` could not be read counts as enabled, or as
  not a member. The finding names what was not read.
- Multi-factor sign-in is required tenant-wide when security defaults are on, or when an
  enabled policy requires `mfa` for all users on all applications with no further
  condition. A policy in report-only mode does not count. Nor does a policy with a further
  condition, such as sign-in risk, location, platform or client app. A grant's operator
  joins all its controls: built-in controls, terms of use, custom controls and an
  authentication strength. So `mfa` OR another control does not count, and `mfa` OR a terms
  of use does not count either. The collector does not read a custom control or an
  authentication strength. A policy that requires one, or accepts one in place of `mfa`,
  makes the result "not evaluated". The tenant notes how many users, groups, roles or
  applications a policy excludes, and a filter that excludes applications. An exclusion of
  a form the collector does not read makes the result "not evaluated". When an answer could
  not be read and no readable answer shows that multi-factor sign-in is required, the
  result is "not evaluated", never "required". Since the rework of 2026-12-06, a "not
  required" that the model already holds is kept in one case (see below).
- The client secret rule uses the snapshot's time, never the clock. When an application's
  list of client secrets, or the end date of one, could not be read, and no secret that was
  read ends more than a year out, `long_lived_secrets` is not known. `ask` marks it.
- The Graph v1.0 reference for group members has a known issue: the list may leave out
  service principals. Since slice 5d the export reads them with a second call, and its file
  is a v2 file (see below). For a v1 file, written before that, the source line says that
  member lists may leave them out, and `POST-ENTRA-005` names each group that holds a
  privileged role.
- A member or owner list that could not be read keeps the edges the model last read,
  unconfirmed, and the group, the application and the tenant say so.
- The source line names what the export does not read: Azure RBAC role assignments, eligible
  role assignments (Privileged Identity Management), sign-in and audit logs, each user's
  authentication methods, administrative unit membership, and the permissions of custom
  roles. Since slice 6 it also names the federated credentials of managed identities.
- The tests run the export only against a fake `az` that replays answers written by hand from
  the reference. Until 2026-12-07 it had not run against a real tenant. Slice 5d, below, says
  what the first runs on one showed.

`fixtures/entra/export.json` holds one tenant, written by hand with example GUIDs; only the
five role template IDs are Microsoft's. `fixtures/entra/export-403.json` is the same tenant
with a 403 on the members of `tier0-admins` and on the Conditional Access policies. Since
slice 5d both are v2 files, and two figures below differ; that slice gives the new ones:

```
.venv/bin/python -m codeguardian ingest --db entra.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --entra fixtures/entra/export.json
.venv/bin/python -m codeguardian ingest --db entra.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --entra fixtures/entra/export-403.json
.venv/bin/python -m codeguardian findings --db entra.db --now 2026-11-14T10:30:00Z
```

Measured on 2026-12-04 with the code of commit `80157e6` on the `v2/entra` branch, in a cloud
container (x86_64 Linux, Python 3.12.3), on these recorded fixtures:

- The first `ingest` opens 10 findings and exits 0. `POST-ENTRA-001` opens four times: for
  `deploy-bot`, `reports-app` and `docs-sync`, which hold a privileged role directly, and for
  `ci-runner`, a member of the role-assignable group `tier0-admins`. `helpdesk-tool` holds a
  custom role, and Application Administrator only at the scope of one application, so it
  opens none. `POST-ENTRA-002` opens for the guest `carol`; the guest `erin` holds only the
  custom role. `POST-ENTRA-003` opens: security defaults are off, the policy for all users is
  in report-only mode, and the enforced policy covers two administrator roles only.
  `POST-ENTRA-004` opens for `deploy-bot`, whose secret ends on 2028-06-01; the secret of
  `reports-app` ends 180 days after the snapshot. `POST-ENTRA-005` names `tier0-admins`,
  whose member list may leave out service principals. `PATH-ENTRA-001` opens twice: `bob`
  holds no privileged role and owns `deploy-bot` and `ci-runner`. `dave` owns `reports-app`
  but holds Global Administrator, and `docs-sync` has no owner.
- The model holds 22 entities and 21 edges: 5 `member_of`, 10 `assigned_role`, 3 `owns` and
  3 `represents`.
- The export with the two 403s opens no finding, resolves 1, and exits 0. `POST-ENTRA-003`
  resolves, because with the Conditional Access answer not read, multi-factor sign-in is
  "not evaluated". (The rework below keeps the earlier answer in this case, and since slice 6j
  a posture finding whose answer is not known stays open.) `POST-ENTRA-005` names both answers that could not be read. The
  `POST-ENTRA-001` of `ci-runner` and `bob`'s path to it stay open, from the membership the
  model last read, each with a note that says so.
- 924 tests pass (107 for v1, 817 for v2, of which 176 are for this slice). The mutation run
  removes 1041 controls one at a time: 1681 mutant-test pairs, all caught.
- A review on 2026-12-05 found four faults. First, the collector read only a grant's
  built-in controls. A policy for all users that accepted `mfa` OR a terms of use read as
  requiring multi-factor sign-in, though accepting the terms passes it. So did one that
  accepted `mfa` OR a custom control or an authentication strength. The Graph v1.0 page for
  grant controls says the operator joins all of them. Second, a policy that excluded
  applications, such as `MicrosoftAdminPortals`, or excluded them by a filter, read as
  required tenant-wide with no note. Third, when an application's client secrets could not
  be read, `long_lived_secrets` was an empty list, so `ask` listed the application as one
  with no long-lived secret and exited 0. Fourth, an error code in the export file went
  into a note as it was. A code of 2,000 characters cut the note's own words ("the model
  keeps the members it last read") from what `findings` shows. Each fault now has a test
  that fails without the fix.
- The review also gave a test to twelve controls that had none: IDs, template IDs and
  `appId` values in capitals; one ID or one `appId` listed twice in two letter cases; an
  application and a service principal whose `appId` values were both not read, which must
  not join; excluded groups and roles; a condition that is an empty object, and an empty
  list of client app types, which do not narrow a policy; and the form of an error code and
  the length of an error message that the export keeps.
- `ask` still read a principal's `privileged_roles` as whole when a member list could not
  be read, when a membership was kept from an earlier read, or past five levels of groups.
  `findings` named each case through `POST-ENTRA-005`. The rework below settles how `ask`
  marks it.
- After the review, at commit `f9b5385`, 958 tests pass (107 for v1, 851 for v2, of which
  210 are for this slice). The mutation run removes 1077 controls one at a time: 1729
  mutant-test pairs, all caught.

The rework of 2026-12-06 settles the open question. `ask` marks a principal's
`privileged_roles` when the list may not be whole. It also names each group that holds a
privileged role and whose members could not be read. A 403 on security defaults or on the
Conditional Access policies no longer resolves `POST-ENTRA-003`.

- The collector writes three new attrs. `roles_unread`, on each user, group and service
  principal, names why its list of roles may not be whole: `kept membership` (the walk
  passed a membership kept from an earlier read) or `deeper than 5 levels` (the walk
  stopped with groups left). An application takes the marks of its service principals.
  `members_unread`, on each group, says whether its member list could not be read in the
  last snapshot. `mfa_kept`, on the tenant, says whether its multi-factor answer is kept
  from an earlier read.
- `ask` treats `privileged_roles` as not known when the list rests on a kept membership,
  whatever it holds. After a walk that stopped past five levels, an empty list is not
  known. A list that names a role stays known, because the walk read that role in this
  snapshot. `ask` marks each row whose `privileged_roles` is not known, and exits 2.
- For a query that can reach a user, a group or a service principal, `ask` prints one note
  for each group whose members could not be read and that holds a privileged role. The
  note quotes and cuts the group's name, then gives its ID: display names need not be
  unique. The answer then counts as not evaluated, and `ask` exits 2.
- Sometimes multi-factor sign-in is "not evaluated" only because security defaults or the
  Conditional Access policies answered with an error. If the model then holds "not
  required", the collector keeps that value, sets `mfa_kept`, and notes which answer it
  could not read. `POST-ENTRA-003` stays open, and `ask` treats the kept value as not known.
  The collector never keeps "required", and an answer of a form it does not read keeps
  nothing.
- A Graph v1.0 member list that was read may still leave out service principals. `ask`
  adds no note for that case; the source line and `POST-ENTRA-005` name it, as before.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db entra-403.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --entra $E/export-403.json
.venv/bin/python -m codeguardian ask --db entra-403.db --now 2026-11-14T10:30:00Z \
  --question "Which service principals hold no privileged role?" --provider recorded \
  --answer $E/ask-answer-no-role.json; echo "exit $?"
.venv/bin/python -m codeguardian ask --db entra.db --now 2026-11-14T10:30:00Z \
  --question "Which service principals hold a privileged role?" --provider recorded \
  --answer $E/ask-answer-roles.json; echo "exit $?"
.venv/bin/python -m codeguardian ask --db entra.db --now 2026-11-14T10:30:00Z \
  --question "Where is multi-factor sign-in not required?" --provider recorded \
  --answer $E/ask-answer-mfa.json; echo "exit $?"
```

`entra.db` is the model that the commands above wrote: the full export, then the export
with the 403s. The three saved answers are written by hand.

Measured on 2026-12-06 at commit `efcf02b` on the `v2/entra` branch, in a cloud container
(x86_64 Linux, Python 3.12.3), on these recorded fixtures. The "before" figures are from
commit `978c1e7`, the same branch before the rework.

- Before, the first `ask` listed `ci-runner` and `helpdesk-tool` as holding no privileged
  role and exited 0. `ci-runner` is a member of `tier0-admins`, but the model had never read
  that list. Now the same two rows follow a note on `tier0-admins` and the line that the
  answer counts as not evaluated, and `ask` exits 2. On the full export alone, the same
  query lists only `helpdesk-tool`, with no note, and exits 0.
- Before, the second `ask` listed four service principals as plain rows and exited 0. Now
  the row of `ci-runner` ends in `(not evaluated: privileged_roles)`, because it holds its
  role through the membership of `tier0-admins` that the model kept. The note on
  `tier0-admins` comes first, and `ask` exits 2.
- Before, the `ingest` of the export with the 403s resolved `POST-ENTRA-003`, and
  `findings` listed 9 open findings. Now it resolves none, and `findings` lists 10.
  `POST-ENTRA-003` keeps its ID and its first-seen time, and its last note reads
  `multi-factor sign-in: "not required" is kept from an earlier read, as Conditional Access
  policies could not be read`. The third `ask` lists the tenant with
  `(not evaluated: mfa_tenant_wide)` and exits 2, as it did before, when the value was
  "not evaluated".
- 1099 tests pass (107 for v1, 992 for v2; 39 are new in the rework). The mutation run
  removes 1268 controls one at a time: 2042 mutant-test pairs, all caught.

A review on 2026-12-06 found two faults in what an application's roles rest on. Each showed with
input that the fixtures do not hold.

- An application holds the roles of its service principals. But `ask` gave the note on a group
  whose members could not be read only to a query that reaches a user, a group or a service
  principal. With an application added for `ci-runner`, the export with the 403s alone, and a
  query for applications that hold no privileged role, `ask` listed that application as a
  plain row and exited 0. The same query for service principals named `tier0-admins` and
  exited 2. Now a query that reaches an application gets the note too.
- An `appId` that could not be read joins nothing. So an application whose `appId` could not
  be read, or whose service principal's `appId` could not be read, read as holding no
  privileged role, and `ask` listed it as a plain row. Now such an application's
  `privileged_roles` is not known when a service principal it cannot be joined to holds a
  role or may hold one, and `ask` marks the row. An application that holds a role keeps its
  list.
- The review wrote twelve mutations of its own. Eight left every test green, so each was a
  control with no test: a walk through groups, a membership kept two levels up, an
  application that takes its service principal's mark past five levels, a member list that
  was read but holds a member the collector does not read, a readable answer that requires
  multi-factor sign-in beside one that could not be read, security defaults beside a kept
  answer, both marks on a list that names a role, and a group whose members could not be
  read that holds no role. Each now has a test and a mutant.
- One question stays open. A list of roles from a walk that stopped past five levels stays
  known when it names a role. That decides `nonempty` and `empty`, but not `eq` or `ne`
  against a list of roles: `ne ["Application Administrator"]` leaves out a principal that
  holds that role within five levels and Global Administrator past them.
- After the review, at commit `3237b5a`, 1117 tests pass (107 for v1, 1010 for v2; 18 are
  new). The mutation run removes 1287 controls one at a time: 2077 mutant-test pairs, all
  caught.

Slice 5b answers that question. A list that may be short is known only to a filter that the
part already read decides.

- Two lists can be short. The first is a principal's `privileged_roles` that names a role
  after a walk that stopped past five levels. The second is an application's
  `long_lived_secrets` that names a secret when the end date of another secret could not
  be read. The collector now writes `secrets_unread` on each application to say that.
- Such a list names at least one item, so `empty`, `nonempty`, `eq []` and `ne []` still
  decide it. `eq` or `ne` against any other value, `in` and `prefix` can turn on what was
  not read. For those filters `ask` marks the row and exits 2. If a query has two
  conditions on the attr and one of them cannot be decided, `ask` marks the row.
- `ask` now also names a group whose members could not be read when the group's own roles
  are not known. The note says "whether it holds a privileged role is not known". A group
  whose members could not be read and whose own list was read whole and is empty still
  gets no note.
- No rule changes. `findings` lists the same 10 open findings on the export below before
  and after the slice.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db entra-deep.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export-deep.json
.venv/bin/python -m codeguardian ask --db entra-deep.db --now 2026-11-14T10:30:00Z \
  --question "Which users hold Application Administrator and no other privileged role?" \
  --provider recorded --answer $E/ask-answer-one-role.json; echo "exit $?"
.venv/bin/python -m codeguardian ask --db entra-deep.db --now 2026-11-14T10:30:00Z \
  --question "Which users hold a privileged role?" --provider recorded \
  --answer $E/ask-answer-user-roles.json; echo "exit $?"
```

`fixtures/entra/export-deep.json` is the full export with one more user, `zed`, written by
hand. `zed` is a member of `chain-1`, the first of six nested groups. `chain-1` holds
Application Administrator and `chain-6` holds Global Administrator. The walk from `zed`
stops before it reaches `chain-6`. The two saved answers are written by hand.

Measured on 2026-12-07 at commit `5011b64` on the `v2/ask-short-lists` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on these recorded fixtures. The "before" figures
are from commit `475674b`, the same fixtures on the `v2/entra` branch.

- Before, the first `ask` listed `zed` as a plain row and exited 0, though `zed` may also
  hold Global Administrator. Now the row ends in `(not evaluated: privileged_roles)`, and
  `ask` exits 2.
- The second `ask` lists `alice`, `carol`, `dave` and `zed` as plain rows and exits 0, as
  before: `zed` holds a role, whatever else it holds.
- 1155 tests pass (107 for v1, 1048 for v2; 38 are new). The mutation run removes 1315
  controls one at a time: 2162 mutant-test pairs, all caught.
- One case was left for slice 5c (below). An application that holds a role kept its list
  when a service principal it cannot be joined to held another role. With the `appId` of
  `ci-runner` not read, a query for applications with `privileged_roles eq ["Application
  Administrator"]` listed `deploy-bot` and `docs-sync` as plain rows and exited 0. Either may
  be the application of `ci-runner`, which holds Privileged Authentication Administrator.

A review on 2026-12-07 first merged `main` into the branch. It made one fix that a local
re-check had asked for, and it found four controls with no test.

- `load` read security defaults that hold an `Error` beside `isEnabled` as an answer. It
  refused such an object as a member list, an owner list or the Conditional Access answer,
  but not as security defaults. In a file changed by hand, `{"Error": {...}, "isEnabled":
  true}` made `mfa_tenant_wide` read "required". Now `load` refuses that object, and an
  `Error` that is not an object, and the model does not change. The export writes neither.
- The reader of a list that may be short had tests for users only. With the reader limited
  to users, every test passed. Now a service principal, a group and an application each
  have a test. Past five levels, `eq ["Application Administrator"]` marks the row and `ask`
  exits 2. Within five levels the same query gives plain rows or none, and exits 0.
- The order of an application's long-lived secrets had no test. `eq` and `ne` compare the
  whole list, so its order must not follow the order of the export. A test now gives the
  secrets in two orders.
- The review wrote eleven mutations of its own in the code the slice changed. Five left every
  test green: four that made the reader skip a group, a service principal, an application or
  all three, and one on the order of the secrets. Each now has a test and a mutant.
- One question stays open. A filter on a mark itself, such as `secrets_unread ne true`,
  reads an entity written before the mark's slice as unmarked. The next snapshot writes the
  mark.
- After the review, at commit `d79a57f`, 1168 tests pass (107 for v1, 1061 for v2; 9 are
  new). The mutation run removes 1321 controls one at a time: 2175 mutant-test pairs, all
  caught.

Slice 5c settles the case that slice 5b left. An application holds the roles of its service
principals, and the collector joins the two by `appId`. A service principal whose `appId`
could not be read joins no application, but it may belong to any of them.

- When such a service principal holds a privileged role, or its own list may not be whole,
  the collector adds a third mark, `unjoined service principal`, to the `roles_unread` of
  each application that holds a role. `ask` reads this mark as it reads `deeper than 5
  levels`. The roles the list names were read in this snapshot, so `empty`, `nonempty`,
  `eq []` and `ne []` still decide it. For any other filter `ask` marks the row and exits 2.
- Some cases do not change. An application that holds no role in this case is not known,
  whatever the filter. A list that also rests on a kept membership is not known either. A
  service principal that cannot be joined, holds no privileged role and has no mark adds no
  mark.
- No rule changes. `findings` lists the same 10 open findings, with the same notes, on the
  export below before and after the slice.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db entra-unjoined.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export-unjoined.json
.venv/bin/python -m codeguardian ask --db entra-unjoined.db --now 2026-11-14T10:30:00Z \
  --question "Which applications hold Application Administrator and no other privileged role?" \
  --provider recorded --answer $E/ask-answer-app-one-role.json; echo "exit $?"
.venv/bin/python -m codeguardian ask --db entra-unjoined.db --now 2026-11-14T10:30:00Z \
  --question "Which applications hold a privileged role?" --provider recorded \
  --answer $E/ask-answer-app-roles.json; echo "exit $?"
```

`fixtures/entra/export-unjoined.json` is the full export with the `appId` of `ci-runner` set
to null by hand. `ci-runner` holds Privileged Authentication Administrator through
`tier0-admins`. The two saved answers are written by hand.

Measured on 2026-12-07 at commit `025fcad` on the `v2/unjoined-roles` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on these recorded fixtures. The "before" figures
are from commit `1af8e18`, the same fixtures on the `v2/ask-short-lists` branch.

- Before, the first `ask` listed `deploy-bot` and `docs-sync` as plain rows and exited 0.
  Now it lists the three applications that hold a role, each ending in `(not evaluated:
  privileged_roles)`, and exits 2. `reports-app` holds Cloud Application Administrator, so
  no added role can make its list equal the value. Slice 5b's table still marks it: only
  `[]` decides `eq` on a list that may be short.
- The second `ask` lists the same three applications as plain rows and exits 0, as before.
- 1184 tests pass (107 for v1, 1077 for v2; 16 are new). The mutation run removes 1330
  controls one at a time: 2231 mutant-test pairs, all caught.

A review on 2026-12-07 found no fault in the code. It found four controls with no test, and
one older case that needs a choice.

- The review wrote twelve mutations of its own in the code the slice changed. Four left
  every test green. With only the first unjoined service principal counted, a second one
  that holds a role added no mark. With a mark counted only when it says "deeper than 5
  levels", an unjoined service principal whose list rests on a kept membership added no
  mark. With the new mark put in place of "deeper than 5 levels", an application lost that
  mark. With a user's empty list past five levels read as known, a query for users with no
  role listed such a user as a plain row. Each now has a test with a control, and a mutant.
- The review also fed the slice inputs that the fixtures do not hold. An older snapshot
  after a newer one, and a truncated file, were refused and left the marks as they were.
  The same snapshot twice changed nothing. A newer snapshot with every `appId` read removed
  the marks. Hostile text in each name and in the `appId` stayed escaped in `ask` and
  `findings`.
- One older case stays open. A role assignment can name a role definition that the export
  does not list. The collector notes it on the tenant only, so the principal's list reads
  as whole. `ask` lists that principal as a plain row and exits 0, and slice 5c adds no
  mark for it.
- After the review, at commit `b39afc9`, 1188 tests pass (107 for v1, 1081 for v2; 4 are
  new). The mutation run removes 1334 controls one at a time: 2239 mutant-test pairs, all
  caught.

Slice 5d fixes two faults that only a real tenant showed. On 2026-12-07 the export ran
against a real tenant for the first time: a small test tenant, signed in through `az login`
as an administrator. It ran three times: twice with the code of `main` at `d6fea81`, and once
with this slice. Before the second run a security group was added to the tenant, with a
service principal as its only member.

The first two runs showed four things.

- The export read every top-level list. The tenant has more than one page of service
  principals. The next page link was the same call with a `$skiptoken`, and the export
  followed it.
- The security defaults call answered 403 with the code `AccessDenied`: the token that `az`
  gets lacks the permission that call needs. The Conditional Access call answered an empty
  list, on a tenant without a Conditional Access licence. Multi-factor sign-in read "not
  evaluated", and `POST-ENTRA-005` named the answer that could not be read.
- `groups/{id}/members` named no member of the new group. The same call with the cast
  `microsoft.graph.servicePrincipal` named the service principal, in an entry with no
  `@odata.type`. Two calls made by hand agree: `transitiveMembers` on v1.0 named no member,
  and the member list on `beta` named it. So the known issue of the reference holds on this
  tenant: the v1.0 list did not name the service principal. One that held a role through a
  group would not have been seen.
- Graph gave `isAssignableToRole: null` for that group, which was made without the property.
  The collector read only `true` or `false`, so the group carried a note and `POST-ENTRA-005`
  named it.

The slice changes three things, and no rule.

- The export makes one more call for each group, after its member list:
  `groups/{id}/members/microsoft.graph.servicePrincipal`. The call is on the read-only list
  under the rules of the others. No other cast passes: `run` refuses `microsoft.graph.user`,
  any text after the cast, and the same call on `beta`. The export writes the entries of both
  answers into the group's `members`. An entry of the second answer keeps its `id` alone and
  gets the type `#microsoft.graph.servicePrincipal`. An ID that both answers hold is written
  once. If either call fails, `members` is that group's error, and the group reads as it did
  when its one member list could not be read.
- The file says that it holds both answers: its format is `codeguardian.entra-export/v2`.
  The collector reads both formats. In a v2 file, a member list that was read is whole as far
  as the export can tell. So the tenant no longer names each group that holds a privileged
  role, and the source line no longer says that member lists may leave out service
  principals. For a v1 file both stay. Nothing else differs between the two.
- An `isAssignableToRole` that is `null`, or that the entry lacks, reads as not
  role-assignable, with no note. Graph gives `true` only for a group made role-assignable,
  and that cannot be changed later. Any other value that is not `true` or `false` stays not
  known, and is noted.

The fixtures under `fixtures/entra/` are now v2 files. `export-v1.json` is `export.json` as
the v1 file it was. (Since slice 6 they are v3 files, and `export-v2.json` is `export.json`
as the v2 file it was. The commands below give the same findings from either.)

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db entra-v2.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export.json
.venv/bin/python -m codeguardian ingest --db entra-v1.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export-v1.json
.venv/bin/python -m codeguardian findings --db entra-v1.db --now 2026-11-14T10:30:00Z
```

Measured on 2026-12-07 at commit `187d94c` on the `v2/entra-real-tenant` branch, on a Mac
(arm64, Python 3.12.14), on these recorded fixtures. The "before" figures are from commit
`9a79127`, the same commands on `main`.

- The first `ingest` opens 9 findings; before, it opened 10. `POST-ENTRA-005` no longer
  opens. Its one note named `tier0-admins`, whose member list might have left out service
  principals. The other nine findings are the same.
- The second `ingest` opens 10, as before. `findings` shows `POST-ENTRA-005` with that note,
  and the source line says that member lists may leave out service principals.
- Two figures of the first replay of this section change. Its first `ingest` now opens 9. Its
  second, the export with the two 403s, opens 1: `POST-ENTRA-005`, which names the two answers
  that could not be read. Every `ask` replay of this section prints what it printed before,
  and the exports of slices 5b and 5c still open 10 findings each.
- 1210 tests pass (107 for v1, 1103 for v2; 21 are new). `tests/mutants.py` holds 1356
  mutants in 2294 mutant-test pairs; 21 mutants are new, and 6 older ones changed. Each of
  those 27 ran against the tests it names, and each was caught. CI runs the whole mutation
  run on Linux.
- The third run on the real tenant used this slice. The file is a v2 file, and the `members`
  of the new group holds the service principal, typed. After `ingest`, the model holds its
  `member_of` edge, the group reads as not role-assignable, and its note is gone.
  `POST-ENTRA-005` still names the security defaults answer, a 403.

Four things are not known.

- The export has run against one tenant only, as an administrator. Whether the second call
  answers under `GroupMember.ReadBasic.All` alone was not measured.
- The List group members page of the reference (read on 2026-12-07) says that a cast needs
  the header `ConsistencyLevel: eventual` and `$count`. On this tenant the call answered
  without them. The export sends no header.
- The same page says that a cast for a member type the group cannot hold answers 400 with
  the code `Request_UnsupportedQuery`. Its example is `microsoft.graph.group` on a Microsoft
  365 group. The tenant has no Microsoft 365 group, so the second call on one was not
  measured. If Graph refuses it, the export writes that group's members as an error, and the
  model shows them as not evaluated. That would be noise on each such group. It would not be
  a member that goes missing with no word.
- A v1 file cannot say which service principals it left out. Take a new snapshot to get a v2
  file.

A review on 2026-12-08 found no fault in the code. It found two controls with no test.

- An `isAssignableToRole` of `""` or `0` must stay not known, with a note, as `"no"` does.
  When the collector read every value that Python treats as false as "not role-assignable",
  every test still passed. Two test cases now give those values.
- An ID that both answers hold keeps the type that the member list gave it. When the export
  wrote such an ID a second time as a service principal, or gave it the type of the second
  answer, every test still passed. A new test has the member list name a user and a member
  of a type that the collector does not read, and has the second call name both. The user
  keeps its membership. The other member is not counted, and the group and the tenant name
  it. The member list's type wins because, if Graph answered the second call with every
  member, a user would otherwise read as a service principal.
- The review wrote twelve mutations of its own in the code that the slice changed. Nine made
  a test fail. The other three are the two cases above, and each now has a test and a mutant.
- After the review, at commit `0046354`, 1213 tests pass (107 for v1, 1106 for v2).
  `tests/mutants.py` holds 1359 mutants in 2298 mutant-test pairs, all caught.

Slice 6b closes a gap that the review of slice 5b found. `ask` read a mark only through the
attr it qualifies. A filter on the mark itself read a missing mark as a plain value.

- Seven marks are now attrs that can be not known: an application's `secrets_unread`, the
  `roles_unread` of a user, a group, an application and a service principal, a group's
  `members_unread`, and a repository's `unread_parts`. The collector writes each mark on every
  entity of its type. So an entity without one was written before the mark's slice, and what
  the mark would say is not known.
- A filter on a mark that the entity lacks marks the row with the mark's name, and `ask`
  exits 2. A mark that the collector wrote is known: `roles_unread` `[]` is empty, and
  `members_unread` `false` is false.
- `mfa_kept` is not one of the seven. The code before the rework of 2026-12-06 never kept
  the multi-factor answer, so a tenant with no `mfa_kept` was read.
- Only a model written before a mark's slice holds such an entity, and the next snapshot
  writes the mark. No collector, rule or note changes.
- Every command of this section prints what it printed before. Only the timings of the
  benchmark differ.
- 1225 tests pass (107 for v1, 1118 for v2; 12 are new). `tests/mutants.py` holds 1371
  mutants in 2310 mutant-test pairs; 12 mutants are new, and 1 older one changed. Each of
  those 13 ran against the tests it names, and each was caught. CI runs the whole mutation
  run on Linux.

A review on 2026-12-08 found no fault in the code. It found four controls with no test.

- A filter of `eq` on a mark that the entity lacks must mark the row. The tests used only
  `ne` and `empty`. When a missing mark read as known under `eq`, every test still passed.
  Three test cases now use `eq` on the three Entra ID marks that the tests named.
- A mark that the collector wrote is known, whatever it holds. The tests held only `false`
  and `[]`. When `secrets_unread` `true`, or a `roles_unread` that names a reason, read as
  not known, every test still passed. A new test gives each value, and takes the mark out as
  its control.
- A query that does not filter on `unread_parts` must leave a repository that lacks it
  plain. Only an application had such a test. A new test runs three queries on
  repositories.
- The review wrote fourteen mutations of its own. Nine made a test fail. Four of the other
  five are the cases above, and each now has a test and a mutant. The fifth reads a mark
  stored as null as known. No code writes a null mark, so that mutation changes nothing that
  can happen.
- After the review, at commit `774f104`, 1231 tests pass (107 for v1, 1124 for v2).
  `tests/mutants.py` holds 1377 mutants in 2316 mutant-test pairs, all caught.

Slice 6c closes a second gap, found by the review of slice 5c. A role assignment can name a
role definition that the snapshot does not list. The collector noted it on the tenant and
gave the principal no mark, so `ask` read the principal's list as whole.

- A fourth mark, `role definition not listed`, now goes into the `roles_unread` of a
  principal with such an assignment at the tenant scope. The walk carries it to each member
  that holds roles through a group with one, and an application takes it from its service
  principals.
- `ask` reads the mark as it reads `deeper than 5 levels`. A list that names a role is known
  to `empty`, `nonempty`, `eq []` and `ne []`; for any other filter `ask` marks the row and
  exits 2. An empty list with the mark is not known, whatever the filter.
- Slice 5c's rule counts any mark. So a service principal with this mark whose `appId` could
  not be read marks each application that holds a role.
- The note on the tenant stays, and `findings` gives the same findings and notes as before.
  The same assignment at the scope of one application adds no mark: a role at that scope does
  not count as tenant-wide, listed or not.
- Only a file changed by hand, or a role definition made between the export's two reads,
  holds such an assignment.
- Every command of this section prints what it printed before slice 6b, but for the
  timings of the benchmark.
- 1235 tests pass (107 for v1, 1128 for v2; 10 are new). `tests/mutants.py` holds 1382
  mutants in 2340 mutant-test pairs; 11 mutants are new, and 1 older one changed. Each of
  those 12 ran against the tests it names, and each was caught. CI runs the whole mutation
  run on Linux.

A review on 2026-12-08 found no fault in the code of slice 6c. It found two controls with no
test, and one fault in an older test.

- An assignment whose role definition is not listed must mark its principal, whatever the
  case of the principal's ID. The collector reads IDs in lower case. When it looked up the
  principal by the ID as written, every test still passed, because the fixture writes every
  ID in lower case. A new test gives the ID in upper case.
- A group whose members could not be read can also have such an assignment. The group must
  keep the mark, and so must the members that the model keeps for it. No test held both
  cases. When the collector left the mark off the group, or off those members, every test
  still passed. A new test reads two snapshots. The second could not read the members of
  `all-staff` and assigns it a role definition that is not listed. `ask` then names the
  group, because whether it holds a privileged role is not known.
- A model written before slice 6c gave such a principal no mark. The same snapshot sent
  again changes nothing, so the mark comes only with the next snapshot. Until then `ask`
  reads the list as whole. The review saw this on the Entra ID fixture with one such
  assignment added, read first by the code before the slice and then by the slice's code.
- The test of `watch --follow` failed at times. It replaced `time.sleep` for the whole
  process, so the export in one of its steps also ran the steps while it waited for
  `kubectl`. The test now replaces the sleep of `watch` only. Before the change, a probe
  that makes each such wait call the sleep made the test fail three runs of three. After
  the change, it passed three runs of three.
- The review wrote fourteen mutations of its own. Ten made a test fail. Three of the other
  four are the two cases above, and each now has a test and a mutant. The fourth reads a
  scope of `//` as the tenant. A listed role counts only at `/`, and no export in this
  project holds `//`, so that mutation has no test.
- After the review, at commit `9bb3c44`, 1243 tests pass (107 for v1, 1136 for v2).
  `tests/mutants.py` holds 1391 mutants in 2349 mutant-test pairs, all caught.

Slice 6 reads the trust from a GitHub Actions workflow to an Entra ID application. An
application's federated identity credential names an issuer, a subject and an audience. Entra
ID takes a token of another identity provider for the application when the token's `iss`,
`sub` and `aud` claims match the three. A credential for GitHub's issuer is to an application
what a trust statement is to an IAM role (slice 4), so the model joins them the same way: a
`deploys_to` edge from a repository to an application, with the gate and the triggers of
slice 4.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db fed.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --entra $E/export.json --github fixtures/github/export.json
.venv/bin/python -m codeguardian findings --db fed.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ask --db fed.db --now 2026-11-14T10:30:00Z \
  --question "Which repositories can sign in as an application?" --provider recorded \
  --answer $E/ask-answer-deploys.json; echo "exit $?"
.venv/bin/python -m codeguardian ingest --db fed-alone.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export.json
.venv/bin/python -m codeguardian ask --db fed-alone.db --now 2026-11-14T10:30:00Z \
  --question "Which applications admit workflows outside the model?" --provider recorded \
  --answer $E/ask-answer-outside.json; echo "exit $?"
```

- The export makes one more GET for each application,
  `applications/{id}/federatedIdentityCredentials`, and follows its pages. It keeps four
  fields of each entry: `name`, `issuer`, `subject` and `audiences`. The description, which
  anyone who can edit the application writes, is not kept. A call that fails is that
  application's error, the manifest names it, and the export goes on. The file's format is
  now `codeguardian.entra-export/v3`.
- A credential whose issuer is `https://token.actions.githubusercontent.com` becomes one
  statement of the application's GitHub trust: a `StringEquals` on the `sub` claim. Slice 4's
  code then works out, for each repository the model holds, what the subject admits and what
  holds it back. A pull request subject, a branch other than the default branch, or the
  default branch with no required status check leaves the gate open or not evaluated. The
  default branch with a required check, or an environment with reviewers, closes it.
- `PATH-ENTRA-002` (critical) opens for a repository with such an edge to an application that
  holds a privileged role, unless the gate is closed. The same trust to an application that
  holds no privileged role opens no path.
- A subject that names a repository the GitHub model does not hold makes no edge. The
  application lists it in `github_trust_outside`, and `POST-ENTRA-006` (medium) opens. While
  the model holds no GitHub account, that attr is not known for an application with a GitHub
  credential: `ask` marks the row and exits 2.
- What a credential says beyond that shows, and is never read as a deny:
  - Another issuer is not a trust of GitHub.com: a Kubernetes cluster, GitLab, a GitHub
    Enterprise Server, a GitHub tenant on `ghe.com`, any other. The application keeps the
    credential and notes that who it admits was not evaluated.
  - GitHub's issuer with a slash at its end is read as GitHub's. The reference's own
    command-line example writes it that way.
  - GitHub's issuer followed by one more path part is the issuer of an enterprise that has
    GitHub write its slug into the claim. The subject is in the same form, so the edge is
    kept. Whether a repository's tokens carry that issuer is not in the GitHub export: an
    open gate becomes not evaluated, and the edge says why. A closed gate stays closed.
  - An audience other than `api://AzureADTokenExchange` keeps the edge. A workflow can ask
    GitHub for a token with any audience. An open gate becomes not evaluated, and the edge
    says why. A closed gate stays closed.
  - A credential with no subject is not refused. The beta reference says that a credential
    which matches claims by an expression has a null subject, and the v1.0 call does not
    give the expression. Every repository the model holds gets an edge, not evaluated, and
    the application lists `any repository` in `github_trust_outside`.
  - A `*` in a subject is read as text, because Entra ID reads no wildcard. A branch or a tag
    with a `*` admits nothing, because git refuses `*` in a branch or tag name. An environment
    with a `*` is read as the environment of that name, as any other text is.
- If the list of credentials could not be read, the application's trust is not known. The
  edges that the last readable list gave stay, not evaluated and marked, and a path through
  one stays open. A v1 or v2 file holds no credentials: it reads the same way, and the
  source line says that the file was written before the export read them.
- A credential whose name or issuer is not text, whose audiences are not a list of texts, or
  whose subject is neither text nor null, is not one Graph gives. The snapshot is refused.

The fixtures under `fixtures/entra/` are now v3 files, and each application in them has one
credential. `export-v2.json` is `export.json` as the v2 file it was. Every command block of
the slices above was run again on this slice's code, and each gives the same findings, paths
and answers as on slice 5d's. One line differs: the `entra.state` source line now also names
the federated credentials of managed identities, and for a v1 or v2 file it says that the
file holds no federated credentials.

`ask` changes in one way. A walk of `deploys_to` out of a repository with no `to` type can
now reach an application, so its answer rests on the Entra ID source too: with no Entra ID
snapshot in the model, `ask` names that source and exits 2. With `"to": "iam_role"` the
answer rests on the AWS and GitHub sources alone. Before this slice `ask` counted every pair
of types an edge joins from where the walk is, whatever the `to` type; now it counts only the
pairs that end at a type the step can end at.

What the reference pages say (read on 2026-12-07):

- `GET /applications/{id}/federatedIdentityCredentials` is a v1.0 call. Its least privileged
  permission is `Application.Read.All`.
- "Workload identity federation": the issuer, subject and audience of the token "must
  case-sensitively match" the credential.
- "Important considerations and restrictions for federated identity credentials": "Wildcard
  characters aren't supported in any federated identity credential property value", and an
  application holds at most 20 credentials.
- The beta resource has a `claimsMatchingExpression`. If it is set, `subject` must be null.
  GitHub is one of the issuers such a credential can name.
- The page on how to make a trust writes GitHub's issuer with a slash at its end in its
  command-line example, and a pull request subject as `pull-request`. GitHub's claim is
  `pull_request`. A subject in the hyphen form names the repository in a form the collector
  does not read, so its edge is not evaluated.
- GitHub's OpenID Connect reference: the `iss` claim is
  `https://token.actions.githubusercontent.com`. An enterprise administrator can set
  `include_enterprise_slug`, and the claim then ends in `/` and the enterprise's slug. A
  GitHub Enterprise Server writes `https://HOSTNAME/_services/token`, and a tenant on
  `ghe.com` writes `https://token.actions.SUBDOMAIN.ghe.com`.

What a real tenant showed (2026-12-07 and 2026-12-08). The export ran against a small test tenant that held
an application made for the test, and the model also held the first real GitHub snapshot, of
the account that owns the test's repository:

- The call answered. Each entry held `id`, `name`, `issuer`, `subject`, `description` and
  `audiences`, and the export kept its four fields.
- A credential that matches claims by an expression was made through the beta API. The v1.0
  call lists it, with a null `subject` and no expression. The beta call gives the
  expression. The model gave every repository an edge to the application, not evaluated,
  and `POST-ENTRA-006` opened.
- Entra ID refused an expression on a `sub` that names the repository by name alone: 400
  `InvalidFederatedIdentityCredentialValue`, "The 'sub' claim is not immutable". It took the
  same expression with the repository's prefix in the ID form.
- Every repository of that account uses the ID form. A credential whose subject names one of
  them in the name form made no edge: no token of the repository carries that subject. The
  model says nothing about such a credential.
- A credential with the same subject in the ID form, for an environment that the repository
  does not have, made one edge from that repository with an open gate. The edge says that
  a workflow which names an environment that does not exist creates it with no protection.
- `PATH-ENTRA-002` did not open, as the test application holds no role. That rule has run on
  the fixtures only.

What is not known:

- No token was exchanged. What Entra ID does with each form at the exchange rests on the
  reference pages.
- Whether Entra ID takes a GitHub token for the issuer with a slash at its end is not known.
  The model reads it as GitHub's, so an edge can admit more than Entra ID does, not less.
- Which workflows ask GitHub for an audience other than the default is not read.
- The GitHub export does not read an enterprise's issuer setting. If an enterprise writes
  its slug into the claim, a credential with the plain issuer admits none of its
  repositories, and the model still gives it an edge with the gate its subject has. The
  edge can admit more than Entra ID does, not less.
- A credential for a GitHub Enterprise Server or for a tenant on `ghe.com` is noted and not
  evaluated, even when the GitHub export read that server.
- A managed identity can hold federated credentials too. They are Azure resources, which the
  export does not read, so a workflow that signs in as a managed identity does not show. The
  source line says so.
- `PATH-ENTRA-002` counts the five privileged directory roles, as the other Entra ID rules
  do. An application with an Azure role on a subscription, or with a Microsoft Graph
  application permission, and no such directory role opens no path.
- What slice 4 does not read stays not read: the protection of a branch other than the
  default branch, who may push a tag, and the organisation's subject template.

Measured in this build:

- 1299 tests pass (107 for v1, 1192 for v2; 64 are new). `tests/mutants.py` holds 1469
  mutants in 2535 mutant-test pairs; 87 mutants are new, and 5 older ones changed. Each of
  those 92 ran against the tests it names, 204 pairs, and each was caught. CI runs the whole
  mutation run on Linux.

A review on 2026-12-08 found one fault in slice 6, and the same fault in slice 4.

- An application's `github_trust` is `null` when its federated credentials could not be read,
  or when the file was written before the export read them. `ask` read that `null` as an empty
  list. So `ask` for applications whose `github_trust` is not empty left out an application
  whose credentials could not be read, and gave no mark. `ask` for applications whose
  `github_trust` is empty listed it as a plain row and exited 0. Now `github_trust` is one of
  the attrs that can be not known. The row is marked, and `ask` exits 2. An IAM role's
  `github_trust` is `null` when its trust policy could not be read. It has had the same fault
  since slice 4, and the review fixed it in the same way. No finding changes.
- This section said that a subject with a `*` admits nothing. That is true only for a branch
  or a tag. A subject that names an environment with a `*` in its name reads as the
  environment of that name. The repository in the new test case has no such environment, so
  the gate is open and `PATH-ENTRA-002` opens. The review corrected the sentence above.
- An application whose privileged roles are not known (`null`) opens no `PATH-ENTRA-002`, even
  when a repository can sign in as it. `PATH-ENTRA-001` reads `null` in the same way.
  `POST-ENTRA-001` and `POST-ENTRA-005` show the cause, but no finding names the repository
  with the application. It is open as a design choice for the user.
- The review wrote nineteen mutations of its own in the code that the slice added or changed.
  Seventeen made a test fail. One of the other two removes a line whose result the pipeline
  does not use. The other reads an empty subject as no subject. No export in this project
  holds an empty subject. Both readings give every repository an edge that is not evaluated
  and open `POST-ENTRA-006`. Only the words of the note differ.
- After the review, at commit `8392b68`, 1311 tests pass (107 for v1, 1204 for v2).
  `tests/mutants.py` holds 1482 mutants in 2548 mutant-test pairs, all caught. Every command
  in this README prints what it printed before the review, except the benchmark's timings.

Slice 6d closes a gap that the review of slice 6b found. When a service principal that cannot
be joined to an application holds a privileged role, or may hold one, an application that
holds none is not known (`null`). Its `roles_unread` stayed empty. So `ask` for applications whose
`roles_unread` is empty listed it as a plain row and exited 0, though its roles are not known.

- The collector now adds `unjoined service principal` to the `roles_unread` of such an
  application, beside the `null`. Slice 5c adds the same mark to an application that holds a
  role in this case. The mark now says why a list may be short, or why it is not known.
- An application whose own `appId` could not be read joins no service principal, so it holds
  no role. It takes the mark beside `null` only. Slice 5c said that such an application never
  gets the mark. That held while the mark went only on a list that names a role.
- No rule reads the mark. `findings` lists the same 10 open findings, with the same notes, on
  the export below before and after the slice.
- A model written before this slice keeps the empty mark until the next snapshot. The same
  snapshot sent again changes nothing. A newer snapshot writes the mark.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db entra-unjoined-app.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export-unjoined-app.json
.venv/bin/python -m codeguardian ask --db entra-unjoined-app.db --now 2026-11-14T10:30:00Z \
  --question "Which applications have no mark on their list of privileged roles?" \
  --provider recorded --answer $E/ask-answer-app-marks-empty.json; echo "exit $?"
.venv/bin/python -m codeguardian ask --db entra-unjoined-app.db --now 2026-11-14T10:30:00Z \
  --question "Which applications hold no privileged role?" --provider recorded \
  --answer $E/ask-answer-app-no-role.json; echo "exit $?"
```

`fixtures/entra/export-unjoined-app.json` is `export-unjoined.json` with one more application,
`unused-app`. No service principal in the export has its `appId`. The two saved answers are
written by hand.

Measured on 2026-12-09 at commit `5cb8d42` on the `v2/unjoined-mark` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on these recorded fixtures. The "before" figures are
from commit `3e11175` on `main`, with the same fixtures.

- Before, the first `ask` listed `unused-app` as a plain row and exited 0. Now it prints
  `- no rows` and exits 0: each application in the export carries the mark.
- The second `ask` lists `unused-app`, ending in `(not evaluated: privileged_roles)`, and
  exits 2, before and after.
- 1315 tests pass (107 for v1, 1208 for v2; 4 are new). `tests/mutants.py` holds 1487 mutants
  in 2559 mutant-test pairs, all caught. Six mutants are new. A mutant of slice 5c put the
  mark on an application that holds no role. That is now the code, so the mutant is gone, and
  its reverse is one of the six.

A review on 2026-12-09 found no fault in slice 6d's code. It found five controls with no test,
and one sentence above that said less than the code does.

- The review wrote ten mutations of its own in the lines that the slice changed. Five made a
  test fail. The other five left every test green. Each changed what an application that
  holds no role gets in one of two cases: it has a service principal of its own, or the
  service principal that cannot be joined has a mark but no role. The five: the mark only
  when that service principal holds a role; no mark beside a mark of the application's own
  service principal; the mark in place of that mark; `[]` in place of `null`; the mark only
  on an application that no service principal joins. `ask` reads `[]` beside a mark as not
  known too, but the slice writes `null`. Three new test cases cover the five, and each case
  fails under the mutants that name it in `tests/mutants.py`.
- The text above said that such an application is not known only when the service principal
  that cannot be joined holds a privileged role. It is also not known when that service
  principal may hold one, for example when its list rests on a membership kept from an
  earlier read. The review corrected the sentence.
- After the review, at commit `f40de2c`, 1318 tests pass (107 for v1, 1211 for v2).
  `tests/mutants.py` holds 1492 mutants in 2565 mutant-test pairs, all caught. Every command
  in this README prints what it printed before the review, except the benchmark's timings.

Slice 6f closes a gap that the review of slice 6c found. A principal with an assignment of a
role definition that the snapshot does not list holds the mark `role definition not listed`
(slice 6c). `PATH-ENTRA-001` reads such a principal as holding no role. The rule's comment says
that "the finding notes why", but no note did: only the principal's `roles_unread` named the
mark, and only the tenant's `POST-ENTRA-005` named the assignment.

- The collector now adds a line to the `not_evaluated` of each principal that gets the mark.
  For the principal's own assignment the line is `it holds a role whose definition the
  snapshot does not list`. For a group that the walk passes and that has such an assignment,
  the line is `its membership of the group "X" (ID), which holds such a role`. The collector
  quotes and cuts the group's name, so its own words always end the line, as in the line for
  a kept membership.
- A path finding that passes the principal carries the line in its notes: a path that starts
  at it, and a path that ends at it, such as a path to a service principal with such an
  assignment. Since slice 6h the path finding names the principal before the line. A posture
  finding on the principal, such as `POST-ENTRA-001` on a service principal, carries the line
  too. The tenant names the line under the principal's name, so
  `POST-ENTRA-005` and the other findings on the tenant carry it too. The tenant's own line
  on the assignment stays.
- A group whose members could not be read can have such an assignment too. Each member that
  the model keeps for it then holds two lines: the line for the kept membership, and the line
  that names the group.
- An application takes the mark from its service principals and gets no line. It is not the
  start of a path, and `ask` already marks it.
- `privileged_roles`, `roles_unread`, the rows and marks of `ask` and its exit codes do not
  change. Slice 6c gave the same findings and notes with the mark and without it. The
  findings are still the same, and their notes now differ by these lines only.
- A model written before this slice holds the mark and no line. The same snapshot sent again
  changes nothing. A newer snapshot writes the line.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db entra-not-listed.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export-not-listed.json
.venv/bin/python -m codeguardian findings --db entra-not-listed.db --now 2026-11-14T10:30:00Z
```

`fixtures/entra/export-not-listed.json` is `export.json` with one more role assignment: to
`bob`, at the tenant scope, of a role definition that the export does not list.

Measured on 2026-12-09 at commit `959fc75` on the `v2/role-not-listed-note` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on these recorded fixtures. The "before" figures are
from commit `92b23e3` on the `v2/unjoined-mark` branch, with the same fixture.

- `findings` lists the same 10 open findings before and after, and four notes are new. The two
  `PATH-ENTRA-001` findings from `bob`, to `deploy-bot` and to `ci-runner`, each hold `it holds
  a role whose definition the snapshot does not list`. Before, no note of either said that
  `bob` may hold a role. `POST-ENTRA-003` and `POST-ENTRA-005` on the tenant each hold the same
  line after `bob`'s name.
- 1329 tests pass (107 for v1, 1222 for v2). Eleven are new, and one test of slice 6c changed.
  `tests/mutants.py` holds 1503 mutants in 2589 mutant-test pairs, all caught. Eleven
  mutants are new, and two of slice 6c changed with the code.

A review on 2026-12-09 found no fault in slice 6f's code. It found four controls with no
test, and one sentence above that said less than the code does.

- The review wrote fifteen mutations of its own in the collector. Ten made a test fail. Five
  left every test green. Three of the five were controls of this slice: no line for a group
  when the principal also has an assignment not listed of its own; a line for a group past
  five levels, which the walk does not pass; no line on a group whose members could not be
  read, for a group that it is a member of. The fourth was older, from slice 5: without it,
  a principal that the walk takes to one group at two levels holds that group's line twice.
  Three new test cases and one new test cover the four, and each fails under the mutant that
  names it in `tests/mutants.py`. The fifth mutation is not a control: in a loop of groups,
  a group's line can name the group itself, as the line for a kept membership can.
- The text above said that a path finding that starts at the principal carries the line. A
  path finding that ends at the principal carries it too. On a path from `bob`, who holds no
  role, to a service principal with such an assignment, the line read as if it were about
  `bob`, until slice 6h. The line for a membership deeper than five levels did the same before
  this slice. The review corrected the sentence.
- After the review, at commit `52713d6`, 1333 tests pass (107 for v1, 1226 for v2).
  `tests/mutants.py` holds 1507 mutants in 2593 mutant-test pairs, all caught. Every command
  in this README prints what it printed before the review, except the benchmark's timings.

Slice 6e names a federated credential that no workflow can use. GitHub writes the `sub` claim
of a repository's tokens in one of two forms: by name (`repo:OWNER/NAME`), or by name and ID
(`repo:OWNER@ID/NAME@ID`). A repository's tokens carry one form at a time. A credential
written in the other form, or with IDs that are not the repository's, matches no token. Until
this slice the model gave such a credential no edge and said nothing more. Its owner had no
sign that it did not work. And if the repository's subject form changes in GitHub, the
credential starts to work with no change in Entra ID.

- The link step lists each such credential in `github_trust_dead` on the application.
  `POST-ENTRA-007` (low) opens for an application that lists one. Its note names the
  credential, the repository, the form the subject is in, and the form the repository's
  tokens carry.
- A dead credential admits nothing today. The finding adds no edge and changes none.
  `PATH-ENTRA-002` and `POST-ENTRA-006` read as before. A credential in the ID form with IDs
  that are not the repository's opens both `POST-ENTRA-006` and `POST-ENTRA-007`: the IDs may
  be those of a repository the model does not hold, and they are not those of the one it does.
- The check reads a credential only if its issuer is
  `https://token.actions.githubusercontent.com`, with or without a slash at its end, its
  subject is text in GitHub's default form, and the subject names a repository the model
  holds, in any letter case. It lists the
  credential only when the subject cannot read that repository's `sub` claim in either letter
  case. So a listed credential is one that makes no edge to the repository it names.
- What the finding does not cover. A subject in the repository's own form but in another
  letter case keeps its edge, not evaluated, as slice 6 gave it. A subject in the right form
  that names a branch, tag or environment which cannot exist is not listed. A credential of
  an enterprise's issuer, of another issuer, or with no subject is noted as slice 6 notes it.
  A credential for a repository the model does not hold stays with `POST-ENTRA-006`.
- The list is not known (`null`) in three cases: the credentials could not be read; a
  credential could be dead and the model holds no GitHub account; a credential names a
  repository whose subject form the last snapshot did not read. One such repository makes
  the whole list not known, even beside a credential that is dead, because the list may be
  short. A filter on the attr then marks the row, and `ask` exits 2. An application with no
  credential that the check reads lists none, whatever the model holds.
- When the list becomes not known, an open finding stays open, with a note that
  `github_trust_dead` is not known (slice 6j, at the end of this diary). Before slice 6j it left
  the open list, and `findings` showed it as resolved, though the credential was not fixed.
  Another finding names the cause: `POST-GH-005` on the repository whose subject form was not
  read, or `POST-ENTRA-005` for credentials that were not read. The note goes when the answer
  is read and the credential is still dead.
- A model written before this slice has no such list. It reads as not known until the next
  snapshot writes it.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db dead.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --entra $E/export-dead.json --github fixtures/github/export.json
.venv/bin/python -m codeguardian findings --db dead.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ask --db dead.db --now 2026-11-14T10:30:00Z \
  --question "Which applications hold a credential that no token can match?" --provider recorded \
  --answer $E/ask-answer-dead.json; echo "exit $?"
.venv/bin/python -m codeguardian ingest --db dead-alone.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export-dead.json
.venv/bin/python -m codeguardian ask --db dead-alone.db --now 2026-11-14T10:30:00Z \
  --question "Which applications hold a credential that no token can match?" --provider recorded \
  --answer $E/ask-answer-dead.json; echo "exit $?"
```

`fixtures/entra/export-dead.json` is `export.json` with one more credential on `deploy-bot`.
Its subject names `payments-api` in the name form. The tokens of `payments-api` carry the ID
form. The saved answer is written by hand.

Measured on 2026-12-09 at commit `7421754` on the `v2/dead-credential` branch, on a Mac
(arm64, Python 3.12.14), on these recorded fixtures. The "before" figures are from commit
`5cb8d42` on the `v2/unjoined-mark` branch, with `export.json`.

- The first `ingest` opens 17 findings. `export.json` with the same GitHub export opens 16,
  before and after the slice. The one more is `POST-ENTRA-007` on `deploy-bot`. The other 16
  are the same, with the same notes.
- `deploy-bot` keeps the one edge its other credential makes, from `web-frontend`. The dead
  credential adds none.
- The first `ask` lists `deploy-bot` and exits 0. The second, on the Entra ID export alone,
  says that `github.state` never ran, lists the three applications that hold a credential,
  each ending in `(not evaluated: github_trust_dead)`, and exits 2.
- Every command block of the slices above prints what it printed before this slice, except
  the benchmark's timings.
- 1336 tests pass (107 for v1, 1229 for v2; 21 are new). `tests/mutants.py` holds 1513
  mutants in 2630 mutant-test pairs; 26 mutants are new. Each of the 26 ran against the
  tests it names, and each was caught. CI runs the whole mutation run on Linux.
- The branch then took the reviewed slices 6d and 6f by a merge. At commit `7331b79`, 1354
  tests pass (107 for v1, 1247 for v2). `tests/mutants.py` holds 1533 mutants in 2664
  mutant-test pairs. Every command block of slices 6d and 6f prints what it prints on their
  reviewed branch, and the block above prints what it printed before the merge, except the
  benchmark's timings.

A review on 2026-12-10 found two faults in slice 6e, one of them older, five controls with
no test, and one sentence above that said less than the code does.

- A subject in the ID form that began `REPO:` in capitals was not listed, but the name form
  in capitals was. Neither can match a token: GitHub writes `repo:` in lower case, and Entra
  ID compares the subject in its own letter case. The check now reads the `repo:` of both
  forms in any letter case, as the edge does. `POST-ENTRA-006` still opens for such a
  subject in the ID form, as before this slice.
- `repr` writes a character that is not printable as an escape of up to ten characters. Each
  value in the note was cut before `repr` only. A credential name of 120 such characters,
  beside a repository name of 100, pushed the end of the note past the 1500 characters that
  `findings` shows. The note lost the form the repository's tokens carry, and the reason.
  Two notes of slice 6, for another issuer and for other audiences, lost their reason in the
  same way. Each quoted value is now cut after `repr` too.
- The review wrote twelve mutations of its own in the code that the slice added or changed.
  Six made a test fail. Six left every test green. Five of the six were controls with no
  test: the owner and the name of the ID form read in their own letter case only; the ID
  form read by the repository's name without its owner; GitHub's issuer with a slash at its
  end not read by the check; only the first dead credential of an application listed; a
  credential's name cut at 200 characters, not Entra ID's 120. A test or a test case covers
  each, and each fails under the mutant that names it in `tests/mutants.py`. The sixth
  mutation kept the list from before when the credentials could not be read. It changes
  nothing: a snapshot writes the application's attrs anew, so there is no list to keep.
- The text above said that the check reads the issuer without a slash at its end. It reads
  both forms, as slice 6 does. The review corrected the sentence.
- After the review, at commit `fba4431`, 1362 tests pass (107 for v1, 1255 for v2).
  `tests/mutants.py` holds 1546 mutants in 2691 mutant-test pairs, all caught. Every
  command in this README prints what it printed before the review, except the benchmark's
  timings.

Slice 6g closes a gap that the review of slice 6 found. `PATH-ENTRA-002` opens only on an
application whose `privileged_roles` names a role. An application whose roles are not known
opened no path, even when a repository could sign in as it, and no finding named the
repository and the application together.

- A new rule, `PATH-ENTRA-003` (high), opens when a repository has a `deploys_to` edge to an
  Entra ID application, the edge's gate is not closed, the application's `privileged_roles`
  is empty or `null`, and its `roles_unread` names at least one mark, such as `unjoined
  service principal` (slices 5c and 6d) or `role definition not listed` (slice 6c).
- The rule does not say that the application holds a privileged role. It says that a
  workflow can sign in as the application, and that the model cannot tell which roles the
  application holds.
- The finding's path is the repository and the application. Its notes give the gate's
  reason and one line for each mark, for example `the application's privileged roles are not
  known; roles_unread names unjoined service principal`.
- The gate reads as in `PATH-ENTRA-002`. A closed gate closes the path. A gate that is not
  evaluated keeps it open, and the edge's note says why.
- An application whose list names a role opens `PATH-ENTRA-002` and never `PATH-ENTRA-003`,
  even when its list may be short. An application with an empty list and no mark opens
  neither.
- A path finding takes these lines only from a hop that tests `roles_unread` on the
  application that the hop enters. No older rule tests it, so every other finding and its
  notes stay as they were.
- `PATH-ENTRA-001`, from an owner, reads an application whose roles are not known as before.
  Whether it gets a second rule of the same kind is a question for the user.
- A model written before slice 6d can hold an application with `null` and an empty
  `roles_unread`. It opens no `PATH-ENTRA-003` until a newer Entra ID snapshot writes the
  mark.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db roles-unknown.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --entra $E/export-roles-unknown.json --github fixtures/github/export.json
.venv/bin/python -m codeguardian findings --db roles-unknown.db --now 2026-11-14T10:30:00Z
```

`fixtures/entra/export-roles-unknown.json` is `export-unjoined.json`, in which the `appId` of
`ci-runner` is null, without the role assignment of `deploy-bot`'s own service principal.
`ci-runner` holds Privileged Authentication Administrator, so `deploy-bot` may hold it too.

Measured on 2026-12-10 at commit `fdbe004` on the `v2/deploy-roles-unknown` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on these recorded fixtures. The "before" figures are
from commit `3170fd5` on the `v2/role-not-listed-note` branch, with the same fixtures.

- `ingest` opens 15 findings. Before, it opened 14. The new one is `PATH-ENTRA-003` from
  `web-frontend` to `deploy-bot`. Its notes are the gate's reason (the default branch, on
  which no status check is required) and the mark `unjoined service principal`. Every other
  line that `findings` prints is the same as before.
- 1339 tests pass (107 for v1, 1232 for v2; 6 are new). `tests/mutants.py` holds 1518 mutants
  in 2611 mutant-test pairs, all caught. Eleven mutants are new.
- Slice 6e, reviewed, was merged into this branch on 2026-12-10 before its review, at commit
  `ca7ca73`. With both, 1368 tests pass (107 for v1, 1261 for v2), and `tests/mutants.py` holds
  1557 mutants in 2709 mutant-test pairs. The command above still opens 15 findings, and no
  `POST-ENTRA-007` among them.

A review on 2026-12-11 found no fault in slice 6g's code and six controls with no test.

- The review wrote twelve mutations of its own in the code that the slice added or changed.
  Five made a test fail, and the rule loader refused one. Six left every test green, and
  each was a control with no test:
  - The rule left out an application whose only mark is `kept membership`. The tests held
    only `unjoined service principal` and `role definition not listed`.
  - The rule left out an application whose only mark is `deeper than 5 levels`.
  - The notes left out the mark `kept membership`.
  - The rule left out a repository whose settings were partly not read, such as
    `docs-site`, whose deploy keys the recorded GitHub export could not read.
  - The notes took marks from the last hop of a rule only.
  - The notes took marks without checking the type of the entity that the hop enters, so a
    service principal's mark would read as the application's.

  No shipped rule has a second hop or tests `roles_unread` on another type, so one test
  runs two rules of its own. A test or a test case covers each control, and each fails
  under the mutant that names it in `tests/mutants.py`.
- The review also gave the slice inputs that its fixtures do not hold. An older Entra ID
  snapshot after a newer one changed nothing, and so did the same snapshot twice. The
  collector refused a truncated file, and the finding stayed open. A v2 file after the v3
  one kept the finding open, with a note that the export did not read the credentials. An
  owner list that the export could not read added its note to the finding. Hostile text in
  the names of `deploy-bot`, its credentials and `ci-runner` forged no line in `findings`.
- One case still reads as "holds no role", and it is older than this slice. When the export
  cannot read the members of a group that holds a privileged role, and the model holds none
  of them from an earlier read, the model does not know which principals are in the group.
  An application whose own list is empty then opens neither rule. `POST-ENTRA-005` names
  the group and says that who holds its role through it is not known. Whether the deploy
  path should open too is a question for the user.
- After the review, 1372 tests pass (107 for v1, 1265 for v2; 4 are new). `tests/mutants.py`
  holds 1563 mutants in 2715 mutant-test pairs, all caught; 6 mutants are new. The command
  block of this slice prints what it printed before the review.

Slice 8a is the first of the slices that make the tool fit to run unattended on someone else's
estate. It closes five faults that a review of the tool's own security found on 2026-12-10. Each
one let a file or a feed record that the tool reads stop it, or make it read less than was there.

- **A wildcard pattern is matched in one pass.** IAM actions, S3 resources and the `StringLike`
  subjects of a trust policy were matched by a regular expression built from the pattern. A
  pattern with many wildcards could take that matcher longer than any run would wait, and a
  policy file sets the pattern. The matcher now reads the text once and holds the set of places
  in the pattern it can stand at, so its work is at most the length of the pattern times the
  length of the text. It decides every case as the old one did: `*` is any run of characters,
  `?` is exactly one, neither takes a line break, and actions are matched in either letter case.
  A table of cases and 6,000 seeded random cases compare it with the old expression, which the
  tests keep as a reference. A pattern of 40 wildcard pairs is matched in 2,511 steps.
- **A Resource with a wildcard before the bucket name reaches the bucket.**
  `arn:*:s3:::payments-data/*` was read as no grant, because only a Resource that began with
  `arn:aws:s3:::` was split at its first `/`. Every Resource is now split there, and the part
  before it is matched against the bucket's ARN. A Resource of another service still reaches no
  bucket. Two readings are as they were, and are not right yet: a `*` before the first `/` that
  would have to take in a `/` (`arn:aws:s3:::*-logs/*` read against a key) and a Resource with no
  `/` that ends in `*` (`arn:aws:s3:::*`), which reads as the buckets and not their objects.
- **A feed record that cannot be read is skipped, and the next one is read.** A record with a
  field of the wrong type, a line that holds a number of more digits than Python reads, and a
  policy change whose document cannot be decoded each ended `watch` with a traceback. The first
  two are now counted as skipped. The third leaves the policy as "document not read", as any
  other unreadable document does.
- **A file that cannot be read fails its source.** A data file or a manifest that is not UTF-8,
  that is nested too deep, or that holds such a number left `ingest` as a traceback, and the
  source was not marked failed. Each is now a failed read: `ingest` exits 2, the source line says
  why, and the model is unchanged.
- **An IAM export without a user list keeps the users.** An export with no `UserDetailList` or
  no `GroupDetailList` did not read that list. The collector treated it as an empty list, removed
  the users or groups, and their findings showed as resolved. It now keeps what the model holds,
  with their open findings, and the source line still says that the list is not in the export. A
  list that is there and empty removes them, as before. What a kept user and a user in a kept
  group then show is in the last part below.

No finding ID, rule or schema table changes. Measured at commit `3a6b2d4` on the
`v2/hardening-inputs` branch (arm64, macOS, Python 3.12):

- Every command block of the slices above prints what it printed before this slice, except the
  benchmark's timings.
- 1348 tests pass (107 for v1, 1241 for v2; 15 are new, in `tests/test_v2_hardening.py`).
  `tests/mutants.py` holds 1532 mutants in 2627 mutant-test pairs; 25 mutants are new, in 34
  pairs. CI runs the whole mutation run on Linux.

A review on 2026-12-10 found one fault that it did not fix, because the fix needs a choice that
is the user's. It also found faults older than this slice, of the kind this slice closes, three
controls with no test, and a figure above that no test checked.

- With no group list in the IAM export, a user is read against the groups that the model kept.
  Take a user whose group holds a policy that allows every action. If the new export narrows
  that policy, the user's finding resolves, and no finding is open on the user, though the
  group's own policies were not read. (Since slice 6j that finding stays open, with a note.) Before this slice, the same export opened `POST-IAM-005`
  on the user. A user that the export's user list left out is not read again, so a policy that
  the new export widens opens no finding on that user. The user chose to mark both; the
  part after this one says how.
- A value of the wrong type in some fields of an AWS, Kubernetes, GitHub or Entra ID file
  stopped `ingest` with a traceback, and the source was not marked failed. The review sent each
  collector its recorded files with one field at a time changed to a value of another type:
  17,836 files. Twelve fields stopped it, and the review found a thirteenth in the code. Each is
  now a failed read: `ingest` exits 2, the source line says why, and the model is unchanged. A
  new test has a case for each, and each case fails under its mutant. Feed records changed in
  the same way (9,624) never stopped `watch`.
- The review wrote ten mutations of its own. Five made a test fail, and five left every test
  green. Three of the five were controls with no test. The matcher compares a letter in either
  case by its lower case and by its upper case, and no test needed either of the two alone: a
  long s needs the upper case, and the Kelvin sign the lower. A `StringLike` subject of a trust
  policy read as a prefix of the service account's name, not as the whole name, passed every
  test too; that control is older than this slice. Four table cases and two lines of a test now
  hold the three, and each fails under the mutant that names it in `tests/mutants.py`. The
  fourth mutation stopped the step count (next item). The fifth read the kept users again,
  which is the open choice above, not a control.
- The text above says that forty wildcard pairs take 2,511 steps. The test checked only that
  the count was under its bound, so a matcher that stopped counting would have passed. It now
  checks the exact count.
- After the review, at commit `4d109d3`, 1361 tests pass (107 for v1, 1254 for v2; 13 are new).
  `tests/mutants.py` holds 1548 mutants in 2644 mutant-test pairs, all caught; 16 mutants are
  new, in 17 pairs. Every command in this README prints what it printed before the review,
  except the benchmark's timings.

The user answered that choice on 2026-12-10: mark both.

- A user that the export's user list left out is read again against the snapshot's policies and
  buckets, with the attachments and documents the model holds for it. Its `not_evaluated` holds
  the line "IAM users (UserDetailList) not in the export: this user was last read at" and the
  time. So a policy that the new export widens opens `POST-IAM-004` on it.
- A user in a group that the export's group list left out is read against the kept group, and
  its `not_evaluated` holds "IAM groups (GroupDetailList) not in the export: the groups of this
  user were last read at" and the earliest time among its groups. A user in no group that the
  model holds takes no line.
- Since slice 6j, an open `POST-IAM-004` stays open on a user while either line is there, with a
  note that `admin_wildcard` is not known, also when the policy as read no longer allows every
  action.
- `POST-IAM-006` is open on each such user until the list is read again. Its title speaks of
  policy statements that were not evaluated; here the cause is the list, and the line on the
  user says so.
- An export that holds both lists reads as before, and so does a first snapshot without one:
  there is nothing to keep.
- At commit `e10c1e4`, 1363 tests pass (107 for v1, 1256 for v2; 2 are new).
  `tests/mutants.py` holds 1557 mutants in 2656 mutant-test pairs; 9 mutants are new, in 12
  pairs. Every command in this README prints what it printed before, except the benchmark's
  timings.
- Slices 6e and 6g, both reviewed, were merged into this branch on 2026-12-11 before its second
  review, at commit `8fa3f20`. With them, 1402 tests pass (107 for v1, 1295 for v2), and
  `tests/mutants.py` holds 1613 mutants in 2778 mutant-test pairs.

A second review on 2026-12-11 checked the answer on this branch, with slices 6e and 6g merged in.
It found no fault in the code and seven controls with no test.

- The review wrote twelve mutations of the answer's code. Two made a test fail. Three swap two
  values that are always equal, so they cannot change what the tool shows: the earliest and the
  latest time among a user's kept groups (an export that holds the group list confirms every group
  at one time), a user's `observed_at` and `last_seen`, and the users of the export and of the
  model once the user list is read. The other seven left every test green. They dropped the group
  line when an export leaves out both lists, kept only the first of the two lines, gave the time
  of the first read in place of the last in either line, counted a group the model never read as
  kept, gave the group line only when every group of the user is kept, and looked only at the
  user's first group.
- No test left out both lists. In every test the users and groups were read once before a list
  was left out, so the first and the last read were at one time. A new test reads the export
  twice, leaves out both lists, then reads them back one at a time. A second new test puts a user
  in a kept group and in a group the model never read. Each has a control, and each of the seven
  mutations now fails one of them.
- The review also sent inputs that the fixtures do not hold: the same snapshot twice, an older
  snapshot after a newer one, a role change record while users are kept, a first snapshot with no
  group list, and a user name that holds a line break, an escape code, HTML, markdown and an
  instruction. Each gave the lines and findings described above. `findings` printed the name
  escaped on one line, with both lines as notes of the user's findings.
- At commit `85125d5`, 1404 tests pass (107 for v1, 1297 for v2; 2 are new). `tests/mutants.py`
  holds 1620 mutants in 2785 mutant-test pairs, all caught; 7 mutants are new. Every command in
  this README prints what it printed before the review, except the benchmark's timings.
Slice 8l corrects a wrong reason that the review of slice 6e found in an older check. A trust
subject can name a repository by name and ID (`repo:OWNER@ID/NAME@ID`). The check that lists
what a trust admits outside the model read the leading `repo:` of that form in lower case
only, while the rest of the tool reads it in any letter case.

- A subject written `REPO:` or `Repo:` in that form, for a repository the model holds in the
  name form or whose form it did not read, was listed as "a repository the GitHub model does
  not hold". `POST-ENTRA-006` opened on the application, or `POST-DEPLOY-001` on the IAM role,
  with that reason. No finding was hidden. A subject with the very IDs of a repository the
  model holds in this form was not listed, before the slice or after it.
- The leading `repo:` is now read in any letter case there too. Such a subject is no longer
  listed. Slice 6e's `POST-ENTRA-007` reads it as before.
- A subject for a repository the model does not hold is still listed, in either spelling. One
  whose IDs differ from the held repository's now gets the same words as its lower-case
  spelling: the name may have been used again.
- No fixture holds such a subject, so every command in this README prints what it printed.

Measured at commit `fe07d00` on the `v2/repo-case-outside` branch, on an Apple M-series
laptop (macOS, Python 3.12.14). The "before" figures are from commit `9580e11` on `main`.

- 1366 tests pass (107 for v1, 1259 for v2; 4 are new: two tests of two cases each).
  `tests/mutants.py` holds 1550 mutants in 2705 mutant-test pairs; 4 mutants are new, in 14
  pairs. Before: 1362 tests, 1546 mutants, 2691 pairs. One older mutant is caught on Linux
  only; CI runs the whole mutation run on Linux.

A review on 2026-12-11 found no fault in slice 8l's code, one control with no test, and one
sentence above that said more than the code had done.

- The review wrote ten mutations of its own, in the line the slice changed and in the code
  that line leads to. Nine made a test fail. One left every test green: the ID form found
  anywhere in the subject, not only at its start. A subject for a repository the model does
  not hold, with an environment whose name held the ID form of `web-frontend`, was then not
  listed. A test now covers it in both spellings. It fails under the mutant that names it in
  `tests/mutants.py`.
- The text above said that every such subject for a repository the model holds was listed.
  A subject with the very IDs of a repository the model holds in the ID form was not: that
  part of the check already read `repo:` in any letter case. The review corrected the
  sentence.
- After the review, at commit `db3750a`, on Linux with Python 3.13: 1368 tests pass (107
  for v1, 1261 for v2). `tests/mutants.py` holds 1551 mutants in 2707 mutant-test pairs, all
  caught. Every command in this README prints what it printed before the review, except the
  benchmark's timings.
- Slice 8l was merged into `main` on 2026-12-11 at commit `0cec12a`, after slices 6g and 8a. With
  them, 1410 tests pass (107 for v1, 1303 for v2), and `tests/mutants.py` holds 1625 mutants in
  2801 mutant-test pairs.

Slice 6h closes a gap that the review of slice 6f found. A path finding copies the
`not_evaluated` lines of each IAM role and Entra ID entity that it passes, and no line said
which entity it was about. So a line about the path's end read as one about its start. On the
path from `bob`, who holds no role, to `ci-runner`, the line `group membership deeper than 5
levels is not evaluated, so it may hold more roles` was about `ci-runner`, not `bob`.

- Each such line now starts with the entity's name and ID, in the form that the tenant's lines
  use: `"ci-runner" (00000000-0000-0000-0000-0000000000f4): group membership deeper than 5
  levels is not evaluated, so it may hold more roles`. A line from the path's start names the
  start too. An entity with no name is named `null`, as on the tenant. Where the tenant names
  the same line under the entity, the two now read the same.
- A path that takes one line from two entities shows it twice, once under each name. Before,
  it showed the line once.
- The function that writes the name on the tenant writes it here too: in quotes, and cut to
  at most 120 characters. The ID of an Entra ID entity is its object ID. The ID of an IAM role
  is its ARN, escaped as in JSON and cut to at most 718 characters. IAM's quotas page (read on
  2026-12-11) allows a path of 512 characters and a role name of 64. IAM's CreateRole reference
  (read the same day) lets a path hold `"` and `\`, and JSON writes each of these as two
  characters. So an ARN that IAM accepts is cut when it is longer than 718 characters with each
  `"` and `\` counted twice. Its end, with the role's name, is then missing, and the name shows
  only in quotes before it. A name or an ARN cannot make a new line, and the code's own words
  end each line.
- Finding IDs do not change. A model written before this slice keeps the old text until it
  applies a new snapshot. The same snapshot sent again changes nothing. No second finding opens
  for the same path.
- No posture finding changes, and no line on an entity or on the tenant changes.
- A line that a path finding takes from an edge gets no name. The `has_permission` edge from an
  IAM role carries the resolver's lines as its own. So a path through a role with, for example,
  a permissions boundary shows `permissions boundary not evaluated` twice: once after the
  role's name, and once with no name, from the edge.
- The lines that slice 6g takes from an application's `roles_unread` get no name either. They
  already say "the application's", and in every rule that reads them the application is the
  end of the path, which the finding names.

Every command in this README prints what it printed before this slice, except four notes in
three `findings` commands:

- `findings --db entra.db`, after the snapshot whose member list could not be read: the path
  from `bob` to `ci-runner`. The line on the kept membership of `tier0-admins` now names
  `ci-runner`.
- `findings --db entra-not-listed.db`: the two paths from `bob`. The line `it holds a role
  whose definition the snapshot does not list` now names `bob`.
- `findings --db roles-unknown.db`: the path from `bob` to `ci-runner`. The line `appId null is
  not a value the collector reads` now names `ci-runner`.

Measured on 2026-12-11 at commit `4cf8851` on the `v2/path-line-names` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on these recorded fixtures. The "before" figures are
from commit `f33c893` on `main`. Each command of this README's "Version 2" section was run in
order on both commits, except `tests/mutants.py`, the exports, the two `ingest` commands that
read an export directory, and `watch --follow`. The exit codes are the same on both.

- 1422 tests pass (107 for v1, 1315 for v2). Six tests are new, with twelve cases. Seven
  older tests, with nine cases, now expect the new text. `tests/mutants.py` holds 1639
  mutants in 2829 mutant-test pairs, all caught. Fourteen mutants are new, in 28 pairs.
  Before: 1410 tests, 1625 mutants, 2801 pairs.

A review on 2026-12-11 found no fault in slice 6h's code, one control with no test, and one
sentence above that said more than the code does.

- The review wrote fifteen mutations of its own, in `named()` and the line that calls it.
  Thirteen made a test fail. Two left every test green. One dropped the name before the lines
  of an entity whose facts are stale. Such an entity is still on the path: a day with no Entra ID
  snapshot, or a next snapshot that cannot be read, leaves the path from `bob` to `ci-runner`
  open with its stale lines. A test now covers both cases. It fails under the mutant that names
  it in `tests/mutants.py`. The other cut the ID at 699 characters, not 700. Nothing above
  depends on the exact figure, so it needs no test.
- The text above said that no ARN that IAM accepts is cut. IAM lets a role's path hold `"` and
  `\`, and JSON writes each as two characters. An ARN that IAM accepts, of 552 characters, is
  1062 characters as JSON, and it is cut. The review corrected the sentence and the comment in
  the code. A test case now holds such an ARN, with a mutant of its own.
- The review also sent inputs that the fixtures do not hold, through `ingest` and `findings`. It
  gave `ci-runner` and then `bob` a hostile display name: a line break, ESC, CSI, HTML,
  markdown, a forged `- [resolved]` line and text that reads as an instruction. It also sent a
  display name that is an object, an older snapshot after a newer one, the same snapshot twice,
  a truncated file, and an IAM role with a hostile name and ARN. No input forged a line or put a
  control character on the terminal, and the code's own words ended each note. The ARN is not in
  quotes, so an ARN that IAM would refuse, with a space in it, can put words such as `): ...`
  inside the prefix. It makes no new line, and the finding's `path:` line already shows the
  same ARN as it is.
- After the review, at commit `136ea02`, on Linux with Python 3.13: 1425 tests pass (107
  for v1, 1318 for v2). `tests/mutants.py` holds 1641 mutants in 2833 mutant-test pairs, all
  caught. Every command in this README prints what it printed before the review, except the
  benchmark's timings.

Slice 8b closes a fault that a review of the tool's own security found on 2026-12-10: no time
in the data was compared with the clock. A snapshot dated years ahead was applied, every later snapshot of its collector was then
refused as older, and the source never went stale. A policy change record dated ahead was
applied over every snapshot after it.

- **A snapshot dated later than the clock is refused.** The margin is ten minutes, which covers
  an export stamped on one machine and ingested on another, and is well under the shortest
  refresh period. Nothing in the model changes, the error names both times, and `ingest` exits 2.
  The source is not marked failed: its facts are as good as before. The refused snapshot is
  counted and not kept in the journal, so the same file sent again once the clock has reached it
  is a new snapshot. An export that cannot be read and is dated ahead records no failure at that
  time either.
- **A record that carries a model change and is dated that late is skipped** and counted, and
  the next record is read. A record that carries none, such as a Falco alert or an audit record,
  is processed whatever its time: a detection dropped is worse than one dated wrongly.
- **A model whose last snapshot is dated later than the clock says so.** Its source line reads
  `NOT CURRENT`, its facts count as stale, and `reach`, `ask` and `ingest` exit 2 where they rest
  on it. Nothing in it is rewritten, and a snapshot older than that one is still refused as
  older. This is also what a clock that reads early looks like, and such a model reads normally
  again once the clock is right. A database that took a wrongly dated snapshot before this slice
  is mended by ingesting into a new file.

No finding ID, rule or schema table changes. The branch is built on slice 8a's. Measured at commit `0f0cd31` on the
`v2/time-bounds` branch (arm64, macOS, Python 3.12):

- Every command block of the slices above prints what it printed before this slice, except the
  benchmark's timings.
- 1418 tests pass (107 for v1, 1311 for v2; 14 are new, in `tests/test_v2_time_bounds.py`).
  `tests/mutants.py` holds 1645 mutants in 2875 mutant-test pairs; 25 mutants are new, in 90
  pairs. CI runs the whole mutation run on Linux.
- One existing test changed by one line: it applied a snapshot dated 30 minutes after its clock.

A review on 2026-12-11 found three faults in this slice and one older fault of the same kind,
and six controls with no test. It fixed all of them. It also found one case that the slice does
not cover. How to cover it is the user's choice, so this review leaves it as it is.

- `findings --history` rebuilds the history from the snapshots that the model holds. It ran each
  of them through the new check again, so on a model whose snapshots are dated later than the
  clock it showed no history beside the open findings. Each snapshot in the model was accepted
  when it came, so the history now uses it whatever the clock reads.
- When an export could not be read and was dated later than the clock, the error printed the
  collector's own words first. Text from the file could fill the one line that `ingest` prints,
  so the times and the reason did not show. The same fault, older than this slice, held for such
  an export that is older than the last snapshot. The collector's words are now cut before the
  reason.
- The check added the margin to the clock's time. For a clock in the last ten minutes of the year
  9999, that sum is out of range, and `ingest` and `findings` stopped with a traceback. The check
  now subtracts the two times.
- The review made eleven small changes to the slice's code, each of which a test should catch.
  Four made a test fail. One changed a field that no command reads. Each of the other six now
  makes a new test fail; one of them is the control of the second fix.
- At commit `0e7826f`, 1427 tests pass (107 for v1, 1320 for v2; 9 are new). `tests/mutants.py`
  holds 1658 mutants in 2889 mutant-test pairs, all caught; 13 mutants are new. Every command in
  this README prints what it printed before the review, except the benchmark's timings.

Slice 8c makes one database hold one estate. Nothing said whose data a model holds. A newer
snapshot of another AWS account, cluster, GitHub owner or Entra ID tenant was applied: the sweep
removed everything the first one brought, and its findings showed as resolved, with exit status
0. Two scheduled jobs on one database made findings flip between open and resolved.

- The model keeps the estate that the first applied export of each collector names in its
  manifest: the account ID, the cluster name, the owner's login, the tenant ID.
- An export that names another is refused before its files are read. Nothing is swept, no
  finding resolves, the source is not marked failed, nothing goes into the journal, and `ingest`
  exits 4 with a line that names both estates and says that another estate goes into another
  database file. Another kind given in the same run is still applied, as with any refusal.
- A GitHub owner and a tenant ID are compared without regard to letter case. An account ID and a
  cluster name are compared whole.
- Only a manifest names an estate. A snapshot from raw files, and an AWS export of an account
  that names no ID, is applied as before; when the model holds an estate for that collector,
  `ingest` prints a note that the snapshot could not be checked against it. So `--k8s FILE
  --cluster other` can still replace the cluster a model holds.
- The source line of `findings` names the estate the model holds, when it holds one. A model
  written before this slice holds none until the next export is applied.
- Not in this slice: the Falco export still does not record the kubectl context it read, and an
  export of another estate whose manifest cannot be read is marked failed before its estate is
  known.

No finding ID, rule or schema table changes. The branch is built on slice 8b's. Measured at commit `d5ffe28` on the
`v2/estate-identity` branch (arm64, macOS, Python 3.12):

- Every command block of the slices above prints what it printed before this slice, except the
  benchmark's timings.
- 1443 tests pass (107 for v1, 1336 for v2; 25 are new, in `tests/test_v2_estate.py`).
  `tests/mutants.py` holds 1675 mutants in 2967 mutant-test pairs; 30 mutants are new, in 92
  pairs. CI runs the whole mutation run on Linux.
- One test of slice 8b changed by one field: it compares the whole result of a snapshot, which
  now also lists the snapshots that could not be checked.

A review on 2026-12-11 found four faults in this slice and three controls with no test. It fixed
all of them.

- The slice was to give a refusal for the estate an exit status of its own. It exited 3, as the
  refusal of an older snapshot does, and a script may pass over 3. It now exits 4. When one run
  has more than one outcome, 2 comes before 4, and 4 before 3. `ingest --help` says so.
- An export whose manifest names another estate was read before it was refused. When a file of
  it was missing or changed, or its time could not be read, its collector failed, and the source
  of the estate held showed as failed. Such an export is now refused for its estate, and nothing
  changes.
- The line of a refusal could lose the estate held and the advice when the names were made of
  characters that are not printable. Each such character shows as an escape of up to eight
  characters, and the line was cut at 500. It is now cut at 2,000.
- On the source line of `findings`, a held name that ends in a full stop lost it when the list of
  what is not evaluated came after it. The line is now built from its parts.
- The review made ten small changes to the slice's code, each of which a test should catch. Seven
  made a test fail. Each of the other three now makes a new test fail: a cluster name compared
  with the spaces at its ends taken off, an owner whose name begins with the one held read as
  the same, and the note of a snapshot not checked lost when another collector of the run fails.
- At commit `62bae58` (x86_64, Linux, Python 3.13), 1453 tests pass (107 for v1, 1346 for v2; 10
  are new). `tests/mutants.py` holds 1691 mutants in 2995 mutant-test pairs, all caught; 16
  mutants are new. Every command in this README prints what it printed before the review, except
  the benchmark's timings.

Slice 8d makes the exit status of every verb an answer a scheduler can trust.

- **A verb that only reads creates no database.** `findings`, `incidents`, `plan`, `explain`,
  `ask` and `reach` created the file `--db` named when it did not exist, and printed an empty
  answer with exit status 0. Each now refuses a path that does not exist, in one line, and
  creates nothing. The status is 1, but 2 for `ask` and 3 for `reach`, whose status 1 means
  something else. A file that is there and empty still reads as a model with nothing in it.
  `ingest`, `watch` and `bench` create the file as before.
- **No verb follows a symbolic link at `--db`.** The store opens the path without following a
  link and sets the mode on the file it opened, as the export does. A link is refused.
- **`findings --strict` exits 2 when a source is not current**: it never ran, its last run
  failed, it is past its refresh period, a snapshot of it was refused as a conflict, or its last
  snapshot is dated more than ten minutes later than the clock. That is the test `ask` and
  `reach` use. The output is the same with and without the flag, and without
  it the status is 0 as before, so a scheduled job should pass it. With the flag, `--s` and
  `--st` no longer stand for `--status`.
- **`explain` handles a failed model call as `ask` does**: one line and exit status 2. It left a
  traceback.
- **`ingest` with no source is refused** with status 1 before a database is made. It printed
  "opened 0, resolved 0 findings" and exited 0.
- **Every v2 verb states its exit statuses in its `--help`.**

No finding ID, rule or schema table changes. The branch is built on slice 8c's. Measured at commit `7c49c0b` on the
`v2/exit-codes` branch (arm64, macOS, Python 3.12):

- Every command block of the slices above prints what it printed before this slice, with the
  same exit status, except the benchmark's timings.
- 1494 tests pass (107 for v1, 1387 for v2; 51 are new, in `tests/test_v2_exit_codes.py`).
  `tests/mutants.py` holds 1727 mutants in 3113 mutant-test pairs; 52 mutants and 146 pairs are
  new. CI runs the whole mutation run on Linux.
- Two existing tests changed: each relied on a read verb creating its database, and now writes
  an empty file first.
- The reviewed heads of slices 8b and 8c, and `main` with slices 8l and 6h, were merged into
  this branch on 2026-12-11 before its review, at commits `fa5111d`, `7378d17` and `89615c5`.
  With them, 1534 tests pass (107 for v1, 1427 for v2), and `tests/mutants.py` holds 1777
  mutants in 3203 mutant-test pairs. One test of slice 8b's review now reads exit 3 in the help
  of `ingest` in the words that slice 8c's review gave it.

A review on 2026-12-11 found three faults, one sentence that said less than the code, and four
controls with no test. It fixed all of them. Two of the faults are older than this slice, but each
gave an exit status that the help of its verb did not name.

- A `--db` path that is a directory, a file that is not SQLite, or a path in a directory that
  is not there ended every verb but `reach` in a traceback. That exits 1, and `ask` has no
  status 1. Each verb now refuses such a path in one line, as it refuses a link, and creates
  no file. The line gives the system's reason. The status is 1, but 2 for `ask` and 3 for
  `reach`. This fault is older than the slice.
- The help of `ask` did not name the refusals that exit 2: a refused `--db` path, `--provider
  recorded` with no `--answer`, and a command line it does not understand. It now names them.
- An `--input` that `watch` cannot open, such as a directory or a file that is not there, ended
  in a traceback with status 1. The help of `watch` gave 1 to a refused `--db` path only. It is
  now one line with the system's reason, then the count of records read, and status 1, and the
  help names it. This fault is older than the slice.
- This part and the help of `findings` gave four reasons for `--strict` to exit 2. The code
  has a fifth, from slice 8b: a last snapshot dated later than the clock. Both now name it.
- The review made eleven small changes to the slice's code, each of which a test should catch.
  Six made a test fail. One opened the file read-only for a verb that only reads; no test can
  see that, and the slice claims nothing about it. Four left every test green: `--strict` that
  leaves out the Entra ID, the AI or the GitHub source, and `ingest` that counts a source option
  with an empty value as a source. The one test case of a source that never ran had two such
  sources. New tests now catch each of the four: each of the five sources, alone not current,
  gives status 2, and `ingest` whose only source options are empty is refused.
- At commit `737eaa6` (x86_64, Linux, Python 3.13), 1547 tests pass (107 for v1, 1440 for v2;
  13 are new). `tests/mutants.py` holds 1796 mutants in 3235 mutant-test pairs, all caught; 19
  mutants are new. Every command in this README prints what it printed before the review, except
  the benchmark's timings.

Slice 8e makes `explain` say what it sends, and to whom. `explain` put an incident's
entities, their labels and annotations, and the fields of its events in the model's input, and
`--provider` defaulted to the Claude API. A tool that only reads an estate sent role names,
addresses and bucket names off the machine without a word.

- **`explain --provider` has no default.** A command without it is refused with exit status 2,
  before the database is opened, and the message names the three choices: `recorded` replays a
  saved answer and sends nothing; `ollama` sends to `OLLAMA_HOST`, which is this machine unless
  it is set to another or a proxy is set for it; `anthropic` sends to the Claude API.
- **Before an input leaves the machine, `explain` says so** on stderr: the provider (for
  Ollama, its host and the proxy on the way, if any), the number of findings, entities and
  timeline events, and the size in bytes. The counts are read back from the input that is
  handed to the provider, not from the model, and a test holds the provider's input against
  them. An Ollama host that is not `localhost` or a loopback address counts as another machine,
  and so does a loopback host that the request reaches through a proxy.
- **No value can close the data block.** A `<` in the data is written as the JSON escape
  `\u003c`, which reads back as the same value. A name or a label that held the block's closing
  tag could pass the text after it as the tool's own.
- **The `kubectl.kubernetes.io/last-applied-configuration` annotation is not kept.** It holds a
  copy of the whole object, env values and all. The export already removed it; raw `kubectl`
  output given to `ingest --k8s` still carried it into the model and into `explain`'s input.
  A model ingested before this change holds the copy until the next snapshot of the cluster,
  and `explain` leaves it out of its input. The journal still keeps each raw snapshot whole, so
  a raw file's copy stays in the database file: use the export, which strips it.
- `ask` is as it was. It sends the question and the schema, and no data of the estate; its
  default provider is still the Claude API.

No finding ID, rule or schema table changes. The branch is built on slice 8d's. Measured at commit `81db383` on the
`v2/explain-egress` branch (arm64, macOS, Python 3.12):

- Every command block of the slices above prints what it printed before this slice, except the
  benchmark's timings. The one `explain` block already named `--provider recorded`.
- 1517 tests pass (107 for v1, 1410 for v2; 23 are new, in `tests/test_v2_egress.py`).
  `tests/mutants.py` holds 1761 mutants in 3186 mutant-test pairs; 34 mutants are new, in 73
  pairs. CI runs the whole mutation run on Linux.
- The reviewed heads of slices 8b, 8c and 8d were merged into this branch on 2026-12-12 before
  its review, at commits `f3ef638`, `cd0b33a` and `0fa2955`. The last of them brought `main`
  with slices 8l and 6h. With them, 1570 tests pass (107 for v1, 1463 for v2), and
  `tests/mutants.py` holds 1830 mutants in 3308 mutant-test pairs.

A review on 2026-12-12 found three faults and four controls with no test. It fixed all of them.

- With `HTTP_PROXY` or `http_proxy` set and no `NO_PROXY` entry for the host, Python's `urllib`
  sends the request for a local Ollama to the proxy. `explain` judged the host alone, so it
  sent the incident's data to the proxy and printed no notice. It now asks `urllib` which proxy
  the request takes. A loopback host that the request reaches through a proxy counts as another
  machine, and the notice names the proxy. A test lets `urllib` run up to the connection and
  checks the notice against the host it connects to.
- The notice named the provider but not where the data goes. For Ollama it now names the host
  and port, and the proxy, if there is one. It shows no user name or password from `OLLAMA_HOST`
  or a proxy setting, and it escapes characters that are not printable.
- A model ingested from raw `kubectl` output before this slice still holds the last-applied
  annotation until the next snapshot of the cluster replaces the entity. `explain` sent that
  copy, env values and all. It now leaves the annotation out of its input. The model is not
  rewritten.
- The review made twelve small changes to the slice's code, each of which a test should catch.
  Five made a test fail. Three cannot change what a command does: a size counted in characters
  (the input is all ASCII), an empty `--provider` (the parser refuses it first), and an Ollama
  provider with no host (it always has one). Four left every test green: a Service or a
  NetworkPolicy that keeps the annotation, a link-local address read as this machine, and a
  call that goes on when the notice cannot be written. New tests now catch each of the four.
- At commit `8ffb766` (x86_64, Linux, Python 3.13), 1584 tests pass (107 for v1, 1477 for v2;
  14 are new). `tests/mutants.py` holds 1849 mutants in 3348 mutant-test pairs, all caught; 19
  mutants are new. Every command in this README prints what it printed before the review, except the
  benchmark's timings.

Slice 8f makes the model file say which layout it holds. A review of readiness found that the
store made its tables when they were missing and recorded no version, so a file written by an
older or a newer version of the tool was opened as if it were current.

- The file holds the version of its layout in SQLite's `user_version`. This slice's layout is
  version 1. Every file written before it holds 0.
- A file of a newer version is refused by every verb: the message gives both numbers, the
  file's bytes are unchanged, and the verb exits as it does for any database it cannot use.
- A model of version 0 is brought up to date by a verb that writes (`ingest`, `watch`), in
  one transaction: all of it or none. No row changes. A verb that only reads refuses it and
  leaves its bytes as they were; the message says to run `ingest` or `watch` on it once.
- Each journal row now names the version of the tool that wrote it (`0.1.0`, one constant
  until the tool is packaged). A row written before this slice holds `not known`: no version
  is made up for it. The version is stored and not yet shown.
- A SQLite file that is not a model is treated as before this slice: the model's tables are
  added beside its own. If its `user_version` is above 1, it is refused as a newer model.
- `fixtures/v2/model-3170fd5.sqlite` is a model written by the code of `main` at `3170fd5`;
  the text file beside it gives the commands that made it. A test brings a copy up to date and
  compares every row and what `findings` prints with what that older code printed.

Measured at commit `4b96c4b` on the `v2/schema-version` branch, on an Apple M-series
laptop (macOS, Python 3.12.14). The "before" figures are from the `v2/explain-egress` branch,
which this branch is built on.

- 1545 tests pass (107 for v1, 1438 for v2; 28 are new, in
  `tests/test_v2_schema_version.py`). `tests/mutants.py` holds 1786 mutants in 3273 mutant-test
  pairs; 25 mutants are new, in 87 pairs. Before: 1517 tests, 1761 mutants, 3186 pairs. One
  older mutant is caught on Linux only; CI runs the whole mutation run on Linux. Every command
  in this README prints what it printed before, except the benchmark's timings.
- The reviewed heads of slices 8b, 8c, 8d and 8e were merged into this branch on 2026-12-12
  before its review, at commits `e7c46de`, `d76770e`, `4e69bc6` and `900cdfa`. The third of
  them brought `main` with slices 8l and 6h. With them, 1612 tests pass (107 for v1, 1505 for
  v2), and `tests/mutants.py` holds 1874 mutants in 3435 mutant-test pairs.

A review on 2026-12-12 found three faults and one control with no test. It fixed all of them.

- Many programs set `user_version` to 1 in SQLite files of their own. The store took such a
  file for a whole model of this version and added no table, so `findings` and `ingest`
  stopped with a traceback. A model of this version that had lost a table failed the same
  way. The store now checks that a file of this version holds every table of the model. If
  one is missing, the file gets the layout, as every file did before this slice.
- A dump made with Python's `iterdump` does not keep `user_version`. A model of version 1,
  dumped and loaded again, read as version 0 with the journal's new column already there.
  A verb that only reads said to run `ingest` or `watch`, and both then failed on every run,
  because the store tried to add the column again. The store now adds the column only to a
  journal that lacks it, and each row keeps the version it named.
- Two writers that open one older model at once, such as a scheduled `ingest` and `watch`,
  both read version 0. The second waited for the first, then made the same change again,
  failed, and exited 1 with a message that said the file could not be brought up to date.
  The store now decides what to change only after it holds the write lock. The second writer
  finds nothing left to do and goes on.
- The review made twelve small changes to the slice's code, each of which a test should catch.
  Seven made a test fail. Two cannot change what a command does, as they only reorder
  statements inside one transaction. Three left every test green: a tool version that differs
  from the one in `pyproject.toml`, a change made without first taking the write lock, and a
  store that does not wait while another writer holds the lock. New tests now catch each of
  the three.
- At commit `475fe4b` (x86_64, Linux, Python 3.13), 1618 tests pass (107 for v1, 1511 for
  v2; 6 are new). `tests/mutants.py` holds 1883 mutants in 3446 mutant-test pairs, all caught;
  9 mutants are new, and 10 of the slice's were moved with the code. Every command in this
  README prints what it printed before the review, except the benchmark's timings.

Slice 8k corrects how the resolver reads a wildcard in an S3 Resource. The fault is older than
slice 8a, whose build found it. The resolver split a Resource at its first `/` and matched the
part before it against the bucket's ARN. In IAM a `*` is any run of characters and a `?` any
one character, `/` included. So three kinds of Resource were read as less than they grant:

- `arn:aws:s3:::*` read as the bucket alone. It reaches every object of every bucket too.
- `arn:aws:s3:::app*` read as the bucket `app` alone. It reaches the objects of `app` too.
- `arn:aws:s3:::*-logs/*` reached no bucket named `app`. It matches the object `x-logs/y` in
  it, so a path to a sensitive bucket could be missed.

A Resource is now held against the bucket's ARN and against the ARNs of the bucket's objects.

- The scope words are the same: `bucket`, `objects`, `objects-prefix` (some objects, not all)
  and `bucket-and-objects`. A Resource that matches the bucket and only some of its objects
  gives two of them, `bucket` and `objects-prefix`.
- The five fields before the resource (`arn`, the partition, `s3`, the region, the account) are
  matched one by one. So a Resource of another service or of another bucket reaches nothing,
  and `arn:*:s3:::name/*` reads as the written-out form does, as before.
- A Resource with fewer than five colons, such as `*name`, has no fields, and is matched
  whole.
- AWS's reference says that a `*` at the end of a field "can expand to match beyond the colon
  boundaries". This slice does not read it so: for `arn:*:s3:::other/*` it would mean an
  object of any bucket whose key holds `:s3:::other/`. This was a known limit. Slice 8m,
  below, marks such a Resource as not evaluated.
- `arn:aws:s3:::name/`, with nothing after the `/`, names no object and now reaches nothing.
- The matcher is slice 8a's, so a hostile pattern still takes a bounded number of steps, and a
  test now counts them through this path.
- Every scope that the fixtures give is what it was. A test compares each with the value the
  code gave before this slice, so every command in this README prints what it printed.

Measured at commit `876be19` on the `v2/s3-resource-wildcards` branch, on an Apple
M-series laptop (macOS, Python 3.12.14). The "before" figures are from the `v2/schema-version`
branch, which this branch is built on.

- 1549 tests pass (107 for v1, 1442 for v2; 4 are new, and 3 tests of slice 8a changed: a
  scope is now a list, and four of their patterns reach more). `tests/mutants.py` holds 1808
  mutants in 3327 mutant-test pairs; 22 mutants are new. Before: 1545 tests, 1786 mutants,
  3273 pairs. One older mutant is caught on Linux only; CI runs the whole mutation run on
  Linux. A test checks 600 short patterns against a search over every short key.
- The reviewed heads of slices 8b, 8c, 8d, 8e and 8f were merged into this branch on
  2026-12-12 before its review, at commits `a60f6eb`, `418aa68`, `1a15ba9`, `871860f` and
  `90013f5`. The third of them brought `main` with slices 8l and 6h. With them, 1622 tests
  pass (107 for v1, 1515 for v2), and `tests/mutants.py` holds 1905 mutants in 3500
  mutant-test pairs.

A review on 2026-12-12 found no fault in the code and one control with no test. It added
the test.

- The resolver matches the first field of a Resource of six fields against `arn`, as it
  matches the other four. No test held this check. With the check removed,
  `xrn:aws:s3:::app/*` reached the objects of the bucket `app`, and every test passed. The
  table of cases now holds three Resources whose first field is not `arn`, and two whose
  first field is a wildcard that matches `arn`.
- The review made thirteen small changes to the slice's code, each of which a test should
  catch. Eleven made a test fail. One cannot change an answer: it leaves the end of the
  pattern out of the places the scan returns, and no answer reads that place. One left every
  test green: the removed check above.
- At commit `8af436c` (x86_64, Linux, Python 3.13), 1622 tests pass (107 for v1, 1515 for
  v2; none is new, and one test has five more cases). `tests/mutants.py` holds 1906 mutants
  in 3501 mutant-test pairs, all caught; 1 mutant is new. Every command in this README
  prints what it printed before this slice, except the benchmark's timings.

Slice 8m marks the Resource that slice 8k left as a known limit. The user chose this on
2026-12-11. AWS's reference says that a `*` at the end of a field of a Resource ARN "can expand
to match beyond the colon boundaries". The resolver reads the five fields before an S3 name one
by one, so it reads `arn:*:s3:::other/*` as the bucket `other`. Read as AWS says, the Resource
may also reach, in any bucket, the objects whose key holds `:s3:::other/`. The tool cannot tell
which objects those are, so it now says so.

- A role or user that holds such a Resource in an Allow statement on S3 actions carries a
  `not_evaluated` line: "S3 Resource 'arn:*:s3:::other/*' in policy 'deploy': a '*' at the end
  of an ARN field may reach past the colon, so the objects it may reach in any bucket by a ':'
  in their key were not read". `POST-IAM-003` opens on the role, or `POST-IAM-006` on the user.
  A user takes the line from each group policy that reaches it.
- The grant itself is read as slice 8k reads it, so no path finding opens or closes for the
  line. A path finding that passes a marked role carries the line, as it carries every other
  line of the role.
- A Resource is marked when it has five colons or more, one of its five leading fields ends in
  a `*` (or in a run of `*` and `?` that holds one), and the fields up to there can match an
  S3 ARN, in its letter case. `arn:*:s3:::other/*` and
  `arn:aws:s3:*:*:b/*` are marked. So is `arn:*:sqs:::q/*` in a statement whose action can be
  an S3 action, since past the colon it may reach an S3 object.
- It is not marked when the fields read one by one already reach the same objects:
  `arn:*:s3:::*` and `arn:*:s3:::*.csv` take in every key that the wider reading adds. It is
  not marked when no S3 ARN can get that far (`arn:aws:iam::*:role/x`), when the `*` does not
  end its field (`a*s`), or when the field ends in `?` alone: AWS's words name only a `*` that
  ends the field. A Resource with fewer than five colons is matched whole, as before.
- A Deny statement takes no line: the tool does not subtract a Deny, and says so on the role
  already. A NotResource statement keeps the marker it had.
- The policy name and the Resource come from a file. Each is cut to 200 characters and written
  in quotes with control characters escaped. A policy with many such Resources gives ten lines
  and one that counts the rest.
- When the policy changes to a Resource without the form, the line goes and the finding
  resolves. No Resource in the fixtures has the form, and a test holds that, so every command
  in this README prints what it printed.

Measured at commit `61b4119` on the `v2/arn-field-wildcard-mark` branch, on an Apple M-series
laptop (macOS, Python 3.12.14). The "before" figures are from the `v2/s3-resource-wildcards`
branch, which this branch is built on.

- 1558 tests pass (107 for v1, 1451 for v2; 9 are new, in `tests/test_v2_arn_field_mark.py`).
  `tests/mutants.py` holds 1843 mutants in 3393 mutant-test pairs; 35 mutants are new, in 66
  pairs. Before: 1549 tests, 1808 mutants, 3327 pairs. CI runs the whole mutation run on
  Linux. A test holds the rule against a wider reading of 1,500 random Resources.
- The reviewed heads of slices 8b, 8c, 8d, 8e, 8f and 8k were merged into this branch on
  2026-12-12 before its review, at commits `41b850e`, `917e030`, `b1a510e`, `7864e9e`,
  `667cc63` and `612c811`. The third of them brought `main` with slices 8l and 6h. Since slice
  6h, a path finding names the role before each line it takes from it, so one test of this
  slice now expects the role's name before its line. With the merges, 1631 tests pass (107
  for v1, 1524 for v2), and `tests/mutants.py` holds 1941 mutants in 3567 mutant-test pairs.

A review on 2026-12-12 found no fault in the code and six controls with no test. It added a
test or a case for each, and corrected three sentences of this README.

- Each field before the `*`, and the start of the field that ends in it, is held to the ARN in
  its letter case, as slice 8k holds the fields. So is each field when the name part already
  reaches every key. No test held any of the three. Matched in any letter case,
  `ARN:*:s3:::other/*` and `arn:AW*:s3:::other/*` were marked, though no S3 ARN can match
  them, and `arn:*:S3:::*` was not marked, though past the colon it reaches the keys that hold
  `:S3:::`. The table of cases now holds all three.
- Each statement of a policy adds the Resources it marks to the policy's. No test held this.
  When a statement put its Resources in place of an earlier one's, a policy whose first
  statement held the form and whose second did not gave no line. A test now holds both orders.
- The cut at 200 characters had no test. Two changes left every test green: values cut at
  100 characters, and a value cut only after its quotes were written, which lost the closing
  quote. A test now holds a Resource of 200 characters whole, and one of 250 cut to the same
  200.
- The README said "No path finding changes". A path finding that passes a marked role carries
  its line, so the sentence now says that no path finding opens or closes. It said that a
  Resource is marked when a field ends in a `*`. A field that ends in `*?` marks it too, and
  the sentence now says so. Slice 8k's part still called the wider reading an open choice. It
  now points to this slice, as the slice's entry asks.
- The review made fourteen small changes to the slice's code, each of which a test should
  catch. Eight made a test fail. The other six are the six controls above.
- At commit `2b44c38` (x86_64, Linux, Python 3.13), 1631 tests pass (107 for v1, 1524 for
  v2; none is new, and three tests have new cases). `tests/mutants.py` holds 1947 mutants in
  3573 mutant-test pairs, all caught; 6 mutants are new. Every command in this README prints
  what it printed before the review, except the benchmark's timings.

Slice 8g keeps the journal from slowing the tool and from holding what the model drops. The
journal is the table that keeps every snapshot whole, so that `findings --history` can replay
them in the order of the data. A review of readiness found two faults in it, and the build of
slice 8e found a third.

- **`findings` no longer reads the journal's content.** It read every row whole on each run, so
  its work grew with each snapshot kept. It now reads the columns it uses. The history replay
  reads one snapshot at a time, so a year of them need not fit in memory.
- **`prune --db FILE --before TIME` removes old content.** It removes the content of every
  snapshot dated before the time, but for the last one of each source: the history then starts
  from those. Each row keeps its source, time, digest and status, and the IAM change records
  are kept whole. So `ingest` orders a snapshot, knows a repeat and refuses an older one
  exactly as before. `prune` prints what it removes and what that costs: `findings --history`
  starts at the time given, and a finding open then is shown as open at the start, without the
  changes before it. `--dry-run` prints the same lines and changes nothing. The verb writes
  under the rules of `ingest` (slice 8f) and exits 0 when done, 1 when refused, 2 for a bad
  command line.
- **The journal keeps what the export keeps of a Kubernetes file.** A raw `kubectl` file can
  hold a secret in the `kubectl.kubernetes.io/last-applied-configuration` annotation, in a
  container's env value, or in an object of a kind the collector does not read, such as a
  Secret, a ConfigMap, or a Deployment whose pod template has env values. The collector writes
  none of these to the model, but the journal kept the file whole. A Kubernetes input is now
  scrubbed of all three before it is journaled and before its digest is taken. The export asks
  `kubectl` for the five kinds the collector reads and drops the same two values, so its file
  is journaled as it is. Other parts that the collector does not read, such as a container's
  arguments, are kept, as the export keeps them. A file journaled before this slice is still
  known by its old digest when it is sent again. `prune` scrubs the rows written before, with
  or without `--before`.
- **What is removed is overwritten.** SQLite writes zeros over the removed content, and `prune`
  then rebuilds the file (`VACUUM`), since an old copy of a row can lie in a page's free space.
  It says so when it could not rebuild.

```
.venv/bin/python -m codeguardian prune --db demo.db --now 2026-11-14T10:30:00Z \
  --before 2026-11-14T10:00:00Z --dry-run
```

A generator of a synthetic estate, with a fixed seed and example IDs only, measures the cost:
`python -m codeguardian.v2.synth`. The full size is 2,000 roles, 500 repositories, 5,000 pods and
10,000 principals, with four sources a day. Measured on an Apple M-series laptop (macOS, Python
3.12.14), one run each, on generated data:

| Run | `ingest` of one day | `findings` | File size | After `prune` |
|---|---|---|---|---|
| Full size, day 1 | 58 s | 0.29 s | 100 MB | |
| Full size, day 30 | 60 s | 0.29 s | 397 MB | 118 MB, `findings` 0.28 s |
| One tenth of the size, day 365 | 0.68 s | 0.18 s | 370 MB | 11 MB, `findings` 0.01 s |

- A year at the full size was not run: at a minute a day it takes six hours. The file grows by
  about 10 MB a day at the full size, so a year unpruned would be near 3.7 GB. That figure is
  worked out, not measured.
- The budget: `findings` in under 1 second at the full size, whatever the journal holds, and a
  file that `prune` brings back to the size of the model and one snapshot of each source. A
  fast test holds the first on a small estate: the statements `findings` runs do not read the
  content, however many snapshots the journal has.
- `ingest` at the full size takes about a minute, and 40 seconds of it is the wildcard matcher
  of slice 8a, called 2.9 million times. It is pure Python. This is the next thing to make
  faster, and it is not done here.
- `findings --history` replays the journal, so its time grows with it: 217 seconds for the year
  at one tenth of the size, and 1.3 seconds after `prune`.

Measured at commit `18fc232` on the `v2/journal-size` branch. The "before" figures are from
the `v2/arn-field-wildcard-mark` branch, which this branch is built on.

- 1588 tests pass (107 for v1, 1481 for v2; 18 tests in 26 cases are new, in
  `tests/test_v2_journal_size.py`, and 4 cases of older tests are new, for `prune`).
  `tests/mutants.py` holds 1885 mutants in 3463 mutant-test pairs; 42 mutants are new, in 73
  pairs. Before: 1558 tests, 1843 mutants, 3393 pairs. CI runs the whole mutation run on Linux.
- The scrub made one older control blind. Slice 8e's mutant that keeps the last-applied
  annotation in the collector was caught by four tests that ingest a file; the journal now
  takes the annotation out before the collector reads the file, so those tests passed with
  the mutant in place, and CI's mutation run on the first push of this branch said so. The
  collector's own drop still matters for a row journaled before this slice. One new test
  writes such a row and reads the model, and the mutant is now set against that test alone.
- The reviewed heads of slices 8b, 8c, 8d, 8e, 8f, 8k and 8m were merged into this branch on
  2026-12-12 before its review, at commits `6ecb764`, `e21e9e0`, `3dd92a9`, `7a0fec4`,
  `ee02ab2`, `7944925` and `fe8a33d`. The third of them brought `main` with slices 8l and 6h.
  The review of slice 8d made every verb refuse a `--db` path that is a directory or a file
  that is not SQLite in one line, and its test names every verb. `prune` ended in a traceback
  on both. It now refuses them in one line with exit status 1, as the other verbs do; a path in
  a directory that is not there gets its own line, since `prune` creates no file. The review
  of slice 8e made the collector drop the last-applied annotation from a Service and from a
  NetworkPolicy, and its two mutants were caught by tests that ingest a file. The scrub now
  takes the annotation out first, so those tests passed with either mutant in place. One new
  test writes such a row as before this slice, and the two mutants are now set against it, as
  this slice did for a pod. With the merges, 1663 tests pass (107 for v1, 1556 for v2), and
  `tests/mutants.py` holds 1992 mutants in 3646 mutant-test pairs; 3 of the mutants are for
  the change to `prune`. Before, on the reviewed head of slice 8m: 1631 tests, 1947 mutants,
  3573 pairs.

A review on 2026-12-12 found two faults, one example that did not run as written, one sentence
that said more than the code, and five controls with no test. It fixed all of them.

- A raw `kubectl` file can hold objects of kinds the collector does not read. The journal kept
  each one whole. So a Secret's data, a ConfigMap's data, and the env values of a Deployment's
  or a CronJob's pod template lay in the database file, and `prune` left them there, though
  the model was the same without them. The journal now leaves out every object of a kind the
  collector does not read, and `prune` takes such objects out of the rows written before this
  slice.
- `prune` with a `--now` that is not a time stopped with a traceback. It is now refused in one
  line with exit status 1 and changes nothing, as a `--before` that is not a time is. The
  other verbs still stop with a traceback on such a `--now`. That fault is older than this
  slice, and this review leaves it as it is.
- The example of `prune` named a database that no command in this README makes, so it exited
  1. It now runs on the demo database, at the time of its data, and its plan removes one
  snapshot.
- This part said that the journal keeps no value that the collector drops. The journal keeps
  the parts of an object that the collector does not read, such as a container's arguments,
  as the export keeps them. The bullet now says what the journal keeps.
- The review made fourteen small changes to the slice's code, each of which a test should
  catch. Seven made a test fail. Two cannot change what a command does: they change only the
  words chosen when two times are equal, and the order of keys that are already in order.
  Five left every test green: a change at the start of a pruned history shown as open at it,
  without its cause; a snapshot refused as a conflict kept as the one the history starts
  from; an ephemeral container's env value journaled; and a scrub that stops on a namespace's
  spec that is not an object, or makes a list of a container's env that is a string. A new
  test or case now catches each of the five.
- At commit `de78a2a` (x86_64, Linux, Python 3.13), 1667 tests pass (107 for v1, 1560 for
  v2; 3 tests and 1 case are new). `tests/mutants.py` holds 2002 mutants in 3656 mutant-test
  pairs, all caught; 10 mutants are new. Every command in this README prints what it printed
  before the review, except the benchmark's timings and the example of `prune`.

Slice 8i makes the project a package that installs. A review of readiness found that a built
package did not hold the rule files, so an installed copy found nothing, and that every install
pulled in the `anthropic` package, which only three verbs use: `review` of version 1, and `ask`
and `explain`.

- **One version.** `pyproject.toml` reads its version from `schema.TOOL_VERSION`, the constant
  that slice 8f writes in each journal row. `codeguardian --version` prints it. A test fails
  if the package, the constant and the flag ever differ.
- **The rule files are package data**, and a test holds that every data file the package reads
  is one.
- **`anthropic` is an optional extra.** `ingest`, `findings`, `prune` and the exports run
  without it. `ask` and `explain` with the Anthropic provider then say that the package is
  not installed and name the extra to install, `codeguardian[anthropic]`, and write no
  traceback. The pin is the one in the lock file. `review`, whose default provider is the
  Anthropic one, stops with Python's error for the missing module and exit status 1: its
  files are frozen, so it cannot give the same hint. Install the extra for it, or pass it
  `--provider ollama`.
- **`bench` checks its fixture files first.** An installed copy has none, so `bench` names the
  files it lacks, exits 2, and creates no database. `--fixtures DIR` points it at a copy.
- **A CI job builds and installs the package.** It downloads the build backend named in the
  new `requirements-build.lock`, checked against its hash, and builds the wheel with no index.
  It installs the wheel in a new venv outside the repository, without `anthropic`, runs
  `--version`, `ingest` and `findings` there on a fixture, and checks that the output holds a
  known finding's ID. The
  test that does this is skipped where no build backend has been downloaded, as on the laptop
  this was written on: the job in CI is its first run.
- The freeze on the reviewer's files was lifted by the user for two of them only. In
  `pyproject.toml` the version, the description, the dependencies and the package data
  changed. The top-level `cli.py` gained two lines, for `--version`. `codeguardian-export` is
  a new command name for `python -m codeguardian.export`.

To build the wheel and install it as the CI job does, with the build backend checked against
its hash and no package index:

```sh
D=$(mktemp -d)
.venv/bin/pip download --quiet --require-hashes --no-deps --no-binary :all: \
  -r requirements-build.lock -d $D/wheelhouse
.venv/bin/pip wheel --quiet --no-deps --no-index --find-links $D/wheelhouse -w $D/dist .
python3.12 -m venv $D/venv
env -u PYTHONPATH $D/venv/bin/pip install --quiet --no-deps --no-index \
  $D/dist/codeguardian-0.1.0-py3-none-any.whl
cd $D && env -u PYTHONPATH venv/bin/codeguardian --version; cd - > /dev/null
```

The last line prints `codeguardian 0.1.0`, from the installed copy. `env -u PYTHONPATH` keeps
the source tree out of the new venv's sight: with `PYTHONPATH=src`, as the first block of this
section sets it, pip takes the package as installed already and installs nothing. To install
the extra as well, add `[anthropic]` after the wheel's file name and leave out `--no-deps
--no-index`, so that pip can fetch `anthropic`.

Measured at commit `574e86a` on the `v2/packaging` branch, on an Apple M-series laptop (macOS,
Python 3.12.14). The "before" figures are from the `v2/journal-size` branch, which this branch
is built on.

- 1596 tests pass and 1 is skipped, the one that builds the wheel (107 for v1, 1489 for v2; 9
  are new, in `tests/test_v2_packaging.py`). `tests/mutants.py` holds 1909 mutants in 3488
  mutant-test pairs; 24 mutants are new, in 25 pairs. Before: 1588 tests, 1885 mutants, 3463
  pairs. CI runs the whole mutation run on Linux.
- The reviewed heads of slices 8b, 8c, 8d, 8e, 8f, 8k, 8m and 8g were merged into this branch
  on 2026-12-12 before its review, at commits `287a2a9`, `6385ca5`, `9d7654c`, `2da7a36`,
  `f9e20b6`, `e7840b6`, `e049245` and `d5a66a1`. The third of them brought `main` at
  `35c0723`. The review of slice 8f added a test that each journal row names the package's
  version, and the test read that version from the `version` field of `pyproject.toml`, which
  this slice removes. The test now reads the version a build takes: the field if
  `pyproject.toml` has one, else the constant it names. Its mutant gave `TOOL_VERSION` a new
  value, which now changes the package's version too, so the mutant now writes a version
  into `pyproject.toml` instead. With the merges, 1675 tests pass and 1 is skipped (107 for
  v1, 1568 for v2), and `tests/mutants.py` holds 2026 mutants in 3681 mutant-test pairs.
  Before, on the reviewed head of slice 8g: 1667 tests, 2002 mutants, 3656 pairs.

A review on 2026-12-12 found no fault in the slice's code. It found three faults in this part
and four controls with no test, and it fixed all of them.

- This part said that only two verbs use `anthropic`. The `review` verb of version 1 uses it
  too, by default. Without the extra, `review` stops with Python's error for the missing
  module and exit status 1. The bullet on the extra now says so. The files of `review` are
  frozen, so the review did not change it.
- This part named commit `b5814c7` for its figures. The repository holds no such commit. The
  review counted the figures again at `574e86a`, the build's last commit, and they hold.
- This part gave no command to build or install the package. It now gives one, and the
  review ran it.
- The review made eleven small changes to the slice's code, each of which a test should
  catch. Four made a test fail. Three need no test. Two widen what reads as a missing
  `anthropic` to an import error that names the package, or a module missing inside it: only
  a broken install of `anthropic` gives either, and the hint's fix, to install the extra, also
  mends that. One rewords the hint for a provider that never needs it. Four left every test
  green: `bench` printed the `--fixtures` path without escaping it, took a directory in the
  place of a fixture file for the file, and made its temporary directory before it checked
  the fixture; and `--version` printed a fixed string. The tests now catch each of the four.
- The test that builds the wheel also ran in the review's sandbox, with the build backend
  from `requirements-build.lock`. Six changes to what it checks each made it fail: no
  package data, `anthropic` as a dependency of every install, the bare import error in place
  of the hint, no `codeguardian-export` command, a version written in `pyproject.toml`, and
  `bench` with no check of its fixture.
- At commit `9800223` (x86_64, Linux, Python 3.13), 1675 tests pass and 1 is skipped (107
  for v1, 1568 for v2). Two tests check more than before. `tests/mutants.py` holds 2030
  mutants in 3685 mutant-test pairs; 4 mutants are new. The build block above is new. Every
  other command in this README prints what it printed before this slice, except the
  benchmark's timings.

Slice 8h gives programs an output of their own. A review of readiness found that a scheduler
or a SIEM agent had only text to read, that `ingest` did not say which findings a run opened or
closed, and that an export which could not read a part ended as one that read everything.

- **Findings as JSON.** `findings --format json` prints one document, `codeguardian.findings/1`.
  The default stays `text` and is unchanged. The rule for the document is the rule for the
  text: nothing the text says may be missing. A source that never ran, failed, is stale or
  holds a conflict is a field. So is a list a collector could not read, and each note on a
  finding, placed under one of four marks: `stale`, `kept`, `not_evaluated` or `other`. A
  program that reads the document cannot take "not known" for "clean".
- **What a run changed.** `ingest` now lists the finding IDs the run opened, resolved and
  reopened, after the lines it printed before. `ingest --format json` gives the same as one
  document, `codeguardian.ingest/1`, with what became of each input. A second ingest of the
  same snapshot lists none, and an input that failed lists none and says that it failed.
- **A refresh period for each source.** `ingest --stale-after SOURCE=DURATION` sets the time
  after which a source is stale, and the model keeps it. A duration is a number and one of
  `s`, `m`, `h`, `d`; it must lie between one hour and 30 days. A source the tool does not
  know, or a duration outside those bounds, exits 2 and changes nothing.
- **An export that read less than all exits 5.** `python -m codeguardian.export` for `aws`,
  `github` and `entra` exits 5 when the export was written but some part could not be read;
  stderr names each part, and the manifest is as before. It exits 0 only when every part was
  read. No verb of version 2 gives 5, so a script that runs the export and then `ingest`
  cannot take one status for the other. The exports for `k8s` and `falco` have no such
  parts, and their help does not name the code.
- **Hostile text.** The JSON holds the model's values whole, not cut as the text's are. Each
  `<`, `>` and `&`, and each character outside ASCII, is written as an escape, so a name
  from the environment cannot break the document, a web page that shows it, or a terminal.

Run it on the recorded fixtures (the chain's files, with `F=fixtures/chain`):

    python -m codeguardian ingest --db model.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
      --aws-iam $F/aws/iam.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags.json \
      --k8s $F/k8s/state.json --ai $F/ai/inventory.json --stale-after aws.state=12h --format json
    python -m codeguardian findings --db model.db --now 2026-11-14T10:30:00Z --format json

On those files the first command's document lists 4 findings opened, none resolved, three
sources applied and `aws.state` set to 43200 seconds. The same command run again lists none
opened. The second prints the 4 findings, and each source with its state and its period.

- At commit `4f4f5af`, the build's last, 1682 tests pass and 1 is skipped, the one that builds
  the wheel (107 for v1, 1575 for v2; 27 tests in 86 cases are new, in
  `tests/test_v2_machine_output.py`, and one in `tests/test_v2_github.py`). `tests/mutants.py`
  holds 2003 mutants in 3720 mutant-test pairs; 94 mutants are new, in 232 pairs. Before, on
  slice 8i's commit `574e86a`: 1596 tests, 1909 mutants, 3488 pairs. CI runs the whole
  mutation run on Linux.
- One test failed only in the whole suite. An `ingest` refused after it had written a refresh
  period left that write open until the process ended; in one process the next command found
  the database locked. A refused `ingest` now takes the write back at once, and the test holds
  the refused command's store open to prove it.
- The reviewed heads of slices 8b, 8c, 8d, 8e, 8f, 8k, 8m, 8g and 8i were merged into this
  branch on 2026-12-12 before its review, at commits `f85bb2e`, `cf32e59`, `04b61dc`,
  `a4c726f`, `6bc71ff`, `0c63f02`, `3f4c3da`, `a3c67b6` and `55e56c7`. The third of them
  brought `main` at `35c0723`. The review of slice 8b added a test that expects `ingest` to
  print its count line alone. It now expects the line this slice prints for each finding
  opened (`a9a8117`). With the merges, 1761 tests pass and 1 is skipped (107 for v1, 1654 for
  v2), and `tests/mutants.py` holds 2124 mutants in 3917 mutant-test pairs. Before, on the
  reviewed head of slice 8i: 1675 tests, 2030 mutants, 3685 pairs.

A review on 2026-12-12 found three faults, one test that read the text as it was before an
earlier review, and two controls with no test. It fixed all of them. Two of the faults came
from the merges: the reviews of earlier slices changed what this slice took as given.

- The review of slice 8c refuses an export of another estate for its estate even when its
  files do not match its manifest. No job runs for such an export, and the document of
  `ingest --format json` called it failed, with no reason, while `ingest` exited 4 and the
  source stayed ok. The document now says that it was refused, for its estate, with the
  reason. The same broken export of the estate the model holds still reads as failed.
- The review of slice 8c also gave `ingest` the status 4, for a snapshot of another estate.
  This slice had given 4 to an export that could not read some parts, as a status that no
  verb gave. The export now exits 5. A test reads the statuses that the help of each verb
  names, and fails if the export's status is one of them.
- A refresh period that the model keeps and that `--stale-after` could not have set was read
  as given. Only a hand edit of the database writes one. A very long one kept a source
  current a year after its last snapshot, and nothing showed the period. A kept period
  outside one hour to 30 days now reads as 0, as a value that is no number does, so the
  source reads as stale.
- The test that rebuilds the text of `findings` from the JSON joined a source's line as the
  text did before the review of slice 8c. No model held an estate whose name ends in a full
  stop, so the difference did not show. The test now joins the line as the text does, and a
  new case holds such a name.
- The review made fifteen small changes to the slice's code, each of which a test should
  catch. Eleven made a test fail. Four left every test green. Two of them need no test: the
  message for a duration outside the bounds escapes a value that can only be digits and a
  unit, and a source that never ran shows no unread list in the text either, while nothing
  writes such a list for it. The other two were controls with no test, and the tests now
  catch them: a duration that is not one was printed without escaping it, and in JSON a run
  that was interrupted after it printed a line lost that line instead of writing it to stderr.
- At commit `c698615` (x86_64, Linux, Python 3.13), 1767 tests pass and 1 is skipped (107
  for v1, 1660 for v2). Five tests and one case are new. `tests/mutants.py` holds 2135 mutants
  in 3928 mutant-test pairs; 11 mutants are new, and two follow a line that moved. The two
  commands above print what they printed before the review.

A Falco feed can now come from a cluster. `python -m codeguardian.export falco` runs one
`kubectl logs` call on the Falco pods and adds the alerts it reads to `falco.ndjson`. `watch`
reads that file as it reads any file of records. With `--follow` it reads the new lines as each
export adds them.

```
.venv/bin/python -m codeguardian.export falco --cluster lab --since 2026-12-05T09:00:00Z --out exports/falco
.venv/bin/python -m codeguardian watch --db exports/model.db --input exports/falco/falco.ndjson --follow
```

- The export runs `kubectl logs --namespace NS --selector SEL --since-time TIME
  --all-containers=false --prefix=false --tail=-1` and nothing else. The namespace (default
  `falco`) must be a DNS label. The selector (default `app.kubernetes.io/name=falco`, the label
  that the Falco Helm chart gives its pods) must be one to ten `key=value` requirements. The
  export checks each value, and then the read-only list checks the whole command, each argument
  in its place. With a selector, `kubectl logs` shows only the last 10 lines unless `--tail=-1`
  is given (kubectl reference, v1.37).
- Only a newline ends a log line. Falco writes a newline inside a field as `\n`, so a field
  cannot end an alert's line. A carriage return or a U+2028 does not end a line either, so text
  that Falco did not write cannot cut an alert in two.
- A line is an alert when it is a JSON object that the event parser reads as a Falco record:
  a rule name, an output and a priority as text, and a time with a time zone that has a UTC
  time (year 1 at `+01:00` has none). The export counts every other line and does not pass it
  on. It prints the count, and the manifest keeps it. Falco's start-up lines are in the same
  log, so some lines are always left out. When kubectl prints no line at all, the export says
  that this does not show that nothing happened: the selector may match no pod.
- The export writes each alert again from the parsed object, on one line, in ASCII. It adds at
  the end of the file only the alerts that the file does not hold yet. The manifest lists each
  run with its time range and its counts. The export refuses to add to a file that does not
  match its manifest, to the export of another cluster, and to a link.
- A failed `kubectl` call stops the export, and it writes nothing.
- `watch` reads a file as bytes and decodes a line only when the line is whole, so a writer
  caught half-way through a character does not stop it. A byte that is not UTF-8, and half of a
  surrogate pair that a JSON escape can give (`\ud800`), become U+FFFD, so the record is kept.
  `watch` skips and counts a line of JSON nested too deep to read.
- Every time in the model has a four-digit year, also before the year 1000, so the order of
  the text is the order in time.
- An alert keeps the command line that Falco reports, which can hold a secret. The files have
  mode 0600, and the export refuses a directory that git would commit.

Falco can leave out an alert's pod: `k8s.pod.name` or `k8s.ns.name` is null or `<NA>`, after a
lookup delay or with a driver that has less privilege. Such an alert keeps its event with no
actor and the note "Falco gave no pod name". A name that is not a Kubernetes name gets its own
note and joins no pod. A new rule, `DET-RT-003` (medium), opens one finding for each such alert
of priority Warning or higher. A priority that is not one of Falco's eight levels counts as
Warning or higher, with a note. A rule that needs the pod, such as `DET-RT-002`, holds the
record, and `findings` counts it under "Not evaluated". No snapshot can name the pod, so the
record stays held. The same alert with its pod fields joins the pod and opens the rule that it
opened before this change.

`DET-RT-003` names no framework ID, because it finds missing data, not an attack technique. It
is the first detection rule that matches every action of its source (`actions = ["*"]`). A
detection finding now also carries the notes of its records.

`fixtures/falco/logs.txt` is written by hand. It is what `kubectl logs` could print for the
Falco pod: three start-up lines, the chain's three alerts, two alerts with no pod name (Warning
and Critical), a shell alert with no pod name at Notice, and one JSON line that is not an
alert. `fixtures/falco/falco.ndjson` is what the export writes from it, and a test checks that
the two agree.

```
F=fixtures/chain
.venv/bin/python -m codeguardian ingest --db rt.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $F/aws/iam.json --aws-buckets $F/aws/s3-buckets.json --aws-tags $F/aws/s3-tags.json \
  --k8s $F/k8s/state.json --ai $F/ai/inventory.json
.venv/bin/python -m codeguardian watch --db rt.db --now 2026-11-14T10:30:00Z --input fixtures/falco/falco.ndjson
.venv/bin/python -m codeguardian findings --db rt.db --now 2026-11-14T10:30:00Z
```

Measured on 2026-12-05 at commit `d1df540` on the `v2/falco-feed` branch, in a cloud container
(x86_64 Linux, Python 3.12.3), on these recorded fixtures:

- Against a fake `kubectl` that prints `logs.txt`, the export made one call and wrote 6 alerts.
  It left out 4 of the 10 lines.
- `watch` reads 6 records and opens 5 detection findings: `DET-RT-001` for the shells in
  `sentinel-agent-7d9f` and `report-builder-5c2b`, `DET-RT-002` for the token read, and
  `DET-RT-003` twice, each with its note. `findings` counts 3 events with no actor, and one
  record held for each of `DET-RT-001` and `DET-RT-002`. The model holds 4 incidents. Each
  `DET-RT-003` finding has an incident of its own, and its response plan has no step, because
  it names no pod.
- With the rest of the chain, the token read is in one incident with the path finding and the
  role's read of the bucket, as before this change.
- A second export that read three alerts already in the file and three new ones added only the
  new three. `watch --follow` read them. It held back a line that the writer had only half
  written until its newline came, and when it stopped it said that it had not read that line.
- An alert whose output and command line held a newline, a carriage return, U+2028, U+0085, an
  escape code, U+009B and three copies of a forged alert stayed one alert. The forged alert did
  not reach the model or the terminal.
- 820 tests pass (107 for v1, 713 for v2, of which 72 are for this slice). The mutation run
  removes 982 controls one at a time, 96 of them for this slice: 1508 mutant-test pairs, all
  caught.
- A review on 2026-12-05 found five faults, each with input that the fixtures do not hold.
  First, one log line whose time had no UTC time, such as year 1 at `+01:00`, stopped the
  export with a traceback, so it wrote none of the alerts. `--since` with such a time did the
  same, and so did `watch`. Second, a time before the year 1000 was written with three digits,
  so it sorted after 2026, and `--since 0999-01-01T00:00:00Z` was refused as after the export
  time. Third, an alert whose rule name held half a surrogate pair (`\ud800`) passed the export
  and stopped `watch` when it stored the record. Fourth, `watch --follow` stopped when a writer
  was caught half-way through a character. The build made it wait for a whole line, but not
  for a whole character.
  Fifth, `watch` stopped on a line of JSON nested too deep and on a byte that is not UTF-8.
  Each fault now has a test that fails without the fix.
- The review also gave a test to eleven controls that had none: the same alert twice in
  one call, a selector or namespace that starts with a hyphen, a cluster name longer than 253
  characters, a start time with nine digits after the second, an earlier run whose count of
  lines that are not alerts is not a number, a pod name longer than 253 characters, a
  namespace in an alert longer than 63 characters or that starts with a hyphen, and a run that
  read lines but no new alert, which must not say that kubectl printed nothing.
- After the review, at commit `bbc4516`, 834 tests pass (107 for v1, 727 for v2, of which 86
  are for this slice). The mutation run removes 999 controls one at a time: 1525 mutant-test
  pairs, all caught.
- The export has not run on a real cluster: no Falco is installed, and no cluster may be
  called from here. The least privilege it needs, `get` on `pods/log` and `list` on `pods` in
  Falco's namespace, is not measured. The kubectl reference does not say which container
  `kubectl logs` reads in a pod with more than one when no container is named. The Falco chart
  lists the Falco container first and sets no default-container annotation.

Measured on 2026-11-18 at commit `e357784` on the `v2/netpol-shadow` branch, which also
holds slices 1 and 2, except the M1 speed, which was measured at `dd2dff1`:

- 246 tests pass (25 for v1, 221 for v2; 53 are for NetworkPolicy and 24 for paths that
  only a policy closes and for the exit codes of `reach`). The mutation run removes 235
  controls one at a time and runs the tests that name each one: 344 mutant-test pairs,
  191 distinct test cases, all fail without their control. One case, a pod running as a
  different service account, has no mutant of its own; that edge is absent from the
  input itself. In the NetworkPolicy, `-NP` and ordering tests every parametrized case
  has a mutant of its own, and the run fails if one does not.
- On the course layout (3 namespaces, 3 pods, 1 Service, 2 policies), `reach` answers
  allowed for `client` to `shop` on TCP 3000 and denied for `outsider`. The Service's
  edge answers denied for a connection from outside the cluster, so `findings` lists one
  open `PATH-EXPOSED-001-NP` finding for the shop pod and no open path. After the
  snapshot without the two policies, it lists `PATH-EXPOSED-001` open for the shop pod
  and the `-NP` finding resolved.
- On the chain with `agents-deny.json`, `findings` lists `PATH-AI-001-NP` and
  `PATH-EXPOSED-001-NP` open on paths through the agent's pod, no open `PATH-AI-001`, and
  `PATH-EXPOSED-001` open for `web/frontend`, which the policy does not select. After the snapshot without
  the policy, it lists `PATH-AI-001` open with ID `5e4a4aa3` and `PATH-EXPOSED-001` open
  for the agent's pod with ID `6fbaf4c8`, the same IDs as in the chain demo, and both
  `-NP` findings resolved.
- In the chain demo, incident `83db1215` keeps its ID and now holds eight rules:
  `PATH-EXPOSED-001` for the agent's pod joins the seven it held before. The plan gives
  the same two steps, because no action in the catalog follows from an exposed pod.
  The recorded model answer does not mention the new finding, and `explain` lists it as
  "not explained by the model".
- 10,010 events (the 10 chain records and 10,000 generated benign records, seed 7),
  each processed in full and committed to an SQLite file in WAL mode with
  `synchronous=NORMAL`, so there is no fsync per commit. Apple M1, macOS 26.6.2, Python
  3.12.14, three runs: 5,969 to 6,527 events per second; per event p50 0.10 to 0.11 ms,
  p95 0.38 to 0.45 ms, max 6.6, 11.4 and 7.1 ms. The chain incident held the same seven
  rules as in a run without noise, and the path finding ended resolved.
- `PATH-EXPOSED-001` and the three `-NP` twins take the path rules from two to six. In a
  cloud container (x86_64 Linux, Python 3.12.3), three runs of each in turn: 2,942 to
  3,300 events per second on this branch (p50 0.19 to 0.22 ms, p95 0.83 to 0.90 ms), and
  3,215 to 3,297 on `main` at `53851b8`, which has neither (p50 0.20 ms, p95 0.76 to
  0.78 ms). The chain incident held eight rules on this branch and seven on `main`, and
  the path finding ended resolved on both.
- After the review fixes of 2026-11-24 at `4201b67`, in a cloud container (x86_64 Linux,
  Python 3.12.3): 343 tests pass (107 for v1, 236 for v2; 38 are for paths that only a
  policy closes and for `reach`). The mutation run removes 266 controls one at a time:
  394 mutant-test pairs, 215 distinct test cases, all fail without their control.

Measured on 2026-11-17 at commit `691bfdd`, for the ordering of snapshots and records:

- 219 tests pass (25 for v1, 194 for v2, of which 19 are for ordering). The mutation run
  removes 198 controls one at a time: 259 mutant-test pairs, 164 distinct tests, all fail
  without their control. It now also fails if a test in the ordering file, or one of its
  parametrized cases, has no mutant.
- All 720 orders of six inputs end in one model, one set of open findings and one
  history. The inputs are the stage 1 snapshot (09:55), an AWS snapshot at 10:15 that
  holds the policy the 10:00 put added, and four IAM change records: put at 10:00,
  attach at 10:05, detach at 10:10, delete at 10:20. "One model" covers every live
  entity and edge with its attrs, labels, source and times except "first seen". "One set
  of open findings" covers every field except the first and last seen of a posture or path
  finding. In every order the history shows the path open from 10:00 to 10:20, and the
  detection for permissions added to the agent's role is open.
- The same `bench` as above, on an x86_64 Linux container with Python 3.12.3, three runs
  of each branch in turn: 2,938 to 3,176 events per second on this branch (p50 0.22 to
  0.25 ms, p95 0.74 to 0.79 ms), and 3,204 to 3,328 on `v2/netpol` at `e96375f` (p50 0.21
  to 0.22 ms, p95 0.71 to 0.75 ms). The chain incident held the same seven rules, and the
  path finding ended resolved.
- After the stage 1 snapshot the model file is 147,456 bytes, against 114,688 on
  `v2/netpol`; the journal holds 11,235 bytes of snapshot content.
- After the review fixes at `f84e86f`: 222 tests pass (22 for ordering). The mutation
  run removes 210 controls: 272 mutant-test pairs, all fail without their control.

Measured on 2026-11-24 at commit `7088102`, after the review of IAM users: 334 tests pass
(107 for v1, 227 for v2, of which 21 are for IAM users). The mutation run removes 277
controls one at a time: 349 mutant-test pairs, all fail without their control. The user
tests read hand-written exports for the documentation account `111122223333`.

Measured on 2026-11-25 at commit `0052d77`, for a snapshot sent again, in a cloud
container (x86_64 Linux, Python 3.12.3): 379 tests pass (107 for v1, 272 for v2, of which
24 are for ordering). The mutation run removes 337 controls one at a time: 475
mutant-test pairs, all fail without their control. On the course layout, the four
`ingest` calls above (09:55, 10:00, 09:55 again, 10:00 again) exit 0, 0, 3 and 0. After
the last two, the model, the journal and the history are the same as before them.

Measured on 2026-11-25 at commit `a7a5b7f`, after the review of this slice, in a cloud
container (x86_64 Linux, Python 3.12.3): 383 tests pass (107 for v1, 276 for v2, of which
28 are for ordering). The mutation run removes 343 controls one at a time: 482
mutant-test pairs, all fail without their control. The review's inputs are the course
layout and export directories written by hand for it.

The data is recorded, not live. At `dd2dff1` the model held 24 entities and 20 edges (the
chain fixture now also lists its 4 namespaces), and the noise
copies the chain's own record shapes, so these numbers do not predict speed on a real
account. They are pipeline time only; CloudTrail delivers a record minutes after the
call, and that delay is not included.

What was learned:

- An event changes the model only as far as the record shows. A guess about a policy
  the record does not carry would read as "safe", so the role is marked instead.
- CloudTrail delivers records out of order, so the order of changes must be kept per
  policy. With one time per role, a `DeleteRolePolicy` that arrived first was forgotten,
  and the late `PutRolePolicy` opened the path finding again. Deletes are now kept as
  tombstones, and all 24 orders of four IAM records end in the same model.
- A passing test can prove less than its name. The first test of "re-run only affected
  rules" still passed when the path rule re-ran on every change. The mutation run found
  this, and a second test now changes only types the path rule does not follow.
- Skipping a policy statement the resolver cannot read is a silent deny. A role with a
  skipped statement, a Deny or a boundary now gets a finding of its own.
- In correlation, the internet node touches every exposed service, so it is left out of
  the join key.
- A control must give the other answer. The first control for a named port gave the
  Service's target port that name, so the policy admitted the traffic, and the "control"
  opened the path as well. The test failed. The control now gives the name to another
  port.
- A test for each claim does not test each guard. A second reader wrote 24 mutations of
  the NetworkPolicy code, and 22 left every test green. In 11 of them a guard that marks
  unread input "not evaluated" gave a deny instead. Input the fixtures did not hold found
  six faults; one was a pod on the host network that read as denied when it was the
  source. Each guard and fault now has a test and a mutant.
- An exit code is an answer. Python exits 1 when an error escapes, and the argument
  parser exits 2 for a usage error. Once `reach` gave 1 to denied and 2 to not evaluated,
  a model file that could not be opened would have read as denied, and an unknown option
  as not evaluated. Every way out that is not an answer now exits 3, and a test checks
  each of them.
- An answer from old facts must say that it is old. `reach` gave "denied" with exit 1
  from a model whose last Kubernetes export had failed. Now it names the source and exits
  2.
- Escaping for one output does not cover another. v1's `safe()` escapes text for a GitHub
  comment. It removes the C0 control characters but keeps C1 (U+0080 to U+009F) and
  format characters such as U+200F. In ECMA-48, U+009B is CSI, the same as ESC [.
  `findings` printed U+009B raw from a policy name. Version 2's text output now removes
  every character that is not printable, the same set that `reach` escapes.
- An older snapshot must be refused, or it overwrites newer facts. But it still says
  what held at its own time, so the history has to keep it. With refused snapshots left
  out of the replay, two arrival orders of the same inputs give two histories; the
  mutation run shows it.
- Not looked at yet is not "no". A detection that walked an edge from a collector that
  had never run found no agent behind the role and gave no alert. A record for a role the
  model did not hold yet was dropped. Both now wait for the snapshot that can decide them.
- Keeping a list in data time can cost more than the feature. Sorting a detection's
  records again on every new one made the bench a third slower; one finding held 479
  records. It now sorts only when a record arrives late.
- Every place that compares two times needs the same rule for a tie. A change record at
  the same second as a snapshot counted after the snapshot when the snapshot came first,
  and before it when the record came first. So a path to sensitive data showed in one
  arrival order and not in the other. The 720 orders held no two inputs at one time. A
  review found this fault with such an input, and found two more order faults: a failed
  export that an older good one cleared, and a refused snapshot that read as applied
  when it was sent again.
- A twin finds only what its rule finds. The `-NP` twins of the two AI rules could not
  cover the course layout, because its shop pod holds no agent. A rule with two hops,
  internet to Service to pod, gives a twin that covers any exposed pod. Adding that rule
  changed four older tests: three listed every open path rule, and one expected a late
  alert's incident to hold that alert alone. An open finding on the alert's pod now joins
  that incident too.
- A source that ran is not a source that was read in full. The first real snapshot came
  back "ok" with no findings, while the model skipped every IAM user, one of them an
  administrator. The source line now names each part of the export the model does not
  read. AWS also leaves out a user's policy list when it is empty, which no hand-written
  fixture did; a strict check would have refused the real export.
- A file that lists one thing twice must be refused, not read twice. The collector kept
  the last of two entries with one ARN, and the last of two inline policies with one
  name. A user listed first with `AdministratorAccess` and again without it read as a
  plain user. A review found this, and found that one page of a paginated export read as
  the whole account.
- A hand-written model answer tests the code around the model, not the prompt. The
  recorded `ask` answer used the right edge. A live model given only edge names chose a
  wrong one every time, and "no rows" read as "none". Telling the model what each edge
  means, and making an empty answer say when the query could not match, fixed both.
- The journal records what the model was given, not what it holds now. `ingest` called a
  snapshot a repeat when the journal held its content. So an export that the model had
  applied and then replaced with a newer one exited 0 as "already in the model". A
  repeat must now be the last snapshot applied.
- A refusal must leave the settings as well as the model. `ingest` stored a snapshot's
  cluster name before the model refused it, so a refused export of another cluster
  changed the pods that `reach` looked for.
- A reader that skips what it does not handle can skip the case that matters. The trust
  reader read only Federated principals, so a wildcard principal, which names all
  principals, read as "trusts no one". A trust statement that the reader can parse but
  does not handle now counts as not read, and opens a finding.
- Two readers of one name must split it the same way. The deploy edge matched a repository
  name whole, and the list of what a trust admits outside the model cut it at a colon. So a
  path finding and a finding that the model did not hold the repository opened for the same
  repository. Only a test with a hostile name showed it.
- A limit set in one function does not cover the function beside it. The review of the deploy
  gate cut the repository name in each note that `admitted()` writes. The two notes that
  `edge()` writes kept the whole name, so a long name cut their last words. A repository that
  the listing left out made one of them common.
- A reader of a live feed must not stop on one line. A Falco time at year 1 with an offset,
  half a surrogate pair in a rule name, a line nested too deep, a byte that is not UTF-8, and
  half a character each stopped the export or `watch` with a traceback. With `--follow`, every
  later alert was then left unread. Only input that the fixtures did not hold showed it.
- Only the character a writer escapes may end its line. Python's `splitlines()` also ends a line
  at a carriage return, U+2028 and U+0085, and JSON allows the last two inside a string. With
  it in the Falco export, a command line that held one cut its alert in two, and a forged alert
  after a carriage return passed as real.
- A value that one type takes from another needs the guards of the other. An application
  holds the roles of its service principals, but the note on a group whose members could not
  be read went only to queries for the types that a member list holds. A review found the
  application left out. It also found that an application whose service principal could not be
  joined to it read as holding no role.
- A reader that serves four types needs a test on each. The reader of a list that may be short
  serves users, groups, service principals and applications. Its tests used users only, and a
  version that read the lists of the other three as whole passed every test.

Slice 6i does for an owner what slice 6g did for a workflow. `PATH-ENTRA-001` opens when a
principal that holds no privileged role owns an application or service principal that holds
one. It read an application whose roles are not known as one that holds none. So the owner of
such an application opened no path, and no finding named the owner with it.

- A new rule, `PATH-ENTRA-004` (high), opens when a user or service principal whose
  `privileged_roles` is empty owns an application or service principal whose
  `privileged_roles` is empty or `null` and whose `roles_unread` names at least one mark. An
  application can have the mark `unjoined service principal` (slices 5c and 6d). Either can have
  `role definition not listed` (slice 6c), `kept membership` or `deeper than 5 levels`.
- The rule does not say that the application or service principal holds a privileged role. It
  says that the owner can add a credential to it and sign in as it, and that the model cannot
  tell which roles it holds.
- The finding's path is the owner and what it owns. Its notes give one line for each mark, in
  the words of the type: `the application's privileged roles are not known; roles_unread names
  unjoined service principal`, or `the service principal's privileged roles are not known;
  roles_unread names ...`. A line that the finding takes from the owner, or from what it owns,
  names that entity first, as since slice 6h.
- What holds a privileged role opens `PATH-ENTRA-001` and never `PATH-ENTRA-004`, also when its
  list may be short. What holds an empty list and no mark opens neither. An owner that holds a
  privileged role opens neither.
- The owner is read as `PATH-ENTRA-001` reads it. An owner whose own list is empty and has a
  mark counts as one that holds no role, so the path opens, and the owner's line in the notes
  says why its roles are not known. Whether that is right is a question for the user.
- A model written before slice 6d can hold an application with `null` and an empty
  `roles_unread`. It opens no `PATH-ENTRA-004` until a newer Entra ID snapshot writes the mark.

The commands of slice 6g above show the new finding. `findings` on `roles-unknown.db` lists
`PATH-ENTRA-004` from `bob` to `deploy-bot`. `bob` holds no role and owns `deploy-bot`, whose
roles are not known.

Measured on 2026-12-12 at commit `29dbf3e` on the `v2/owner-roles-unknown` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on the recorded fixtures. The "before" figures are
from commit `3c27dad` on the `v2/operator-docs` branch, with the same fixtures.

- The `ingest` of slice 6g's commands opens 16 findings. Before, it opened 15. The new one is
  `PATH-ENTRA-004` from `bob` to `deploy-bot`, and its note is the mark `unjoined service
  principal`. Every other line that the command blocks of this diary print is the same as
  before, and so is every exit status. The blocks that need a real CLI, `watch --follow`,
  `bench` and the mutation run were left out of this comparison.
- 1794 tests pass and 1 is skipped (107 for v1, 1687 for v2). Ten test cases are new, in eight
  tests. `tests/mutants.py` holds 2190 mutants in 4002 mutant-test pairs, all caught. Sixteen
  mutants are new, and two follow a rule count that moved. Before: 1784 tests, 2174 mutants,
  3967 pairs.
- Three older tests changed with the rule. A test of slice 6d said that the mark `unjoined
  service principal` changes no finding. The mark now opens `PATH-ENTRA-004` on `bob`'s path to
  `unused-app`, so that test leaves the rule out, and shows the finding open with the mark and
  resolved without it. The comparison of slice 6g leaves the rule out too. The test of slice
  6g's note table now finds a service principal's line, in its own words.

A review on 2026-12-13 found no fault in the slice's code and one control with no test. It
fixed the control.

- The review made ten small changes of its own to what the slice added. Seven made a test
  fail: the hop walked `owns` backwards, the hop walked `represents`, the hop took an empty
  list but not `null`, the rule tested the owner's marks in place of its roles, the rule was
  `medium`, the service principal's note lost the words "not known", and the rule took the
  title of `PATH-ENTRA-001`.
- One change reads an entity with no `roles_unread` list as one with a mark. No entity that
  the collector writes now lacks the list. Only a model written before 2026-12-06 holds one,
  as only a model written before slice 6d holds the case above.
- Two changes left every test green. The README or the changelog could say "140 rules",
  because the docs test looked for "40 rules" anywhere in the text. The test now reads each
  count whole, and three mutants check it.
- The review fed the rule inputs that the fixtures do not hold. An older snapshot sent after a
  newer one is refused, and the finding stays as the newer one left it. The same snapshot sent
  twice keeps one finding. A later snapshot that cannot read `deploy-bot`'s owners keeps the
  path open, with `deploy-bot`'s line that its owners were not read. A first snapshot that
  cannot read them, or that names an owner it does not hold, opens `POST-ENTRA-005` and no
  path. A newline, an escape character, HTML and markdown in the names on the path forge no
  line in `findings`, as text or as JSON.
- A service principal that owns its own application opens `PATH-ENTRA-004` from the one to
  the other when neither holds a role that was read and both have a mark. The owner gains no
  role that way. This is the case of an owner whose own roles are not known, above, and it is
  a question for the user with that case.
- At commit `d5e11f5` (x86_64, Linux, Python 3.13.18), 1794 tests pass and 1 is skipped. One
  test checks more than before. `tests/mutants.py` holds 2193 mutants in 4005 mutant-test
  pairs; 3 mutants are new. The README and the commands of this diary print what they printed
  before the review.

Slice 6j keeps a posture finding open while its answer is not known. When a value that a posture
rule tests went from known to not known, the rule gave no finding, and the open finding showed as
resolved, though nothing was fixed: the check could not run. The user chose on 2026-12-10 that
such a finding stays open, with a note.

- A posture rule runs on an entity as before. When it gives no finding and one of its findings is
  open on the entity, the pipeline asks which values the rule tests are not known there. It uses
  the test `ask` uses to mark a row: the value is not known, or it is a list that may be short
  and the rule's operator cannot decide it. A value that is known and fails decides the rule, so
  a guest user who is now disabled resolves `POST-ENTRA-002` though the user's roles are not
  known.
- If a value is not known, the finding stays open and takes one note, for example
  `not evaluated: github_trust_dead not known in the model; the finding is kept open from the
  last time the rule could be evaluated`. The note holds fixed words and the names of the values,
  and no text from the estate. The finding keeps the notes of its last match, and its last-seen
  time stays the time the rule last matched. `ingest` counts it neither opened nor resolved.
- When the value is read again and the rule matches, the note goes and the last-seen time moves.
  When the rule runs and does not match, or the entity is gone, the finding resolves and the note
  goes. A second snapshot with the value still not known adds no second note. A value that is
  not known never opens a finding that was not open.
- Twelve posture rules test a value that can be not known: `POST-IAM-001`, `POST-IAM-004`,
  `POST-DEPLOY-001`, `POST-GH-001`, `POST-GH-003`, `POST-GH-004`, and `POST-ENTRA-001` to
  `POST-ENTRA-004`, `POST-ENTRA-006` and `POST-ENTRA-007`. A test runs each of them through
  open, not known and resolved, and a second test fails if a new rule of this kind has no row.
- A value that a collector keeps from its last read, marked, still matches its rule. That finding
  stays open as before, and the mark on the entity, not this note, says what was not read.
- `findings` shows the note as it shows any note. In `findings --format json` it goes under
  `not_evaluated`.
- A model written before this slice can hold a finding that resolved this way. It stays resolved
  until its rule matches again. `findings --history` rebuilds the history from the journal with
  this slice's code, so for that finding it shows one change, opened, and no resolve.
- Path findings are not in this slice. A path finding still resolves when a value or an edge on
  its path can no longer be read. Where a twin rule reads that case, the twin opens. A grant whose
  policy document the export does not hold removes the edge, and only `POST-IAM-002` on the role
  names the cause. This is a question for the user.

To see it, ingest slice 6e's export with a dead credential, then a GitHub export that could not
read the subject settings of `payments-api`, then the GitHub export again:

```
E=fixtures/entra
G=fixtures/github
.venv/bin/python -m codeguardian ingest --db kept.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --entra $E/export-dead.json --github $G/export.json
.venv/bin/python -m codeguardian ingest --db kept.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --github $G/export-oidc-403.json
.venv/bin/python -m codeguardian findings --db kept.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ingest --db kept.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:05:00Z \
  --github $G/export.json
```

`fixtures/github/export-oidc-403.json` is `export.json` with one change: the OIDC subject
settings of `payments-api` answer 403. A test holds that.

Measured on 2026-12-13 at commit `d9d3459` on the `v2/unread-stays-open` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on the recorded fixtures. The "before" figures are
from commit `60909a5` on the `v2/owner-roles-unknown` branch, with the same fixtures.

- The first `ingest` opens 17 findings, as before. The second opens 1, `POST-GH-005` on
  `payments-api`, and resolves none. Before, it resolved `POST-ENTRA-007` on `deploy-bot`.
  `findings` lists 18 open findings, where it listed 17. `POST-ENTRA-007` keeps its first-seen
  and last-seen time, 09:55, and has the note above. The third `ingest` opens none and resolves
  `POST-GH-005`, and the note goes. Before, it reopened `POST-ENTRA-007`.
- Every other command block of this diary prints what it printed before this slice, and exits
  with the same status. The blocks that need a real CLI, `watch --follow`, `bench`, the wheel and
  the mutation run were left out of this comparison.
- 1823 tests pass and 1 is skipped (107 for v1, 1716 for v2). 29 test cases are new, in 17 tests.
  `tests/mutants.py` holds 2224 mutants in 4086 mutant-test pairs; 31 mutants are new. Before:
  1794 tests, 2193 mutants, 4005 pairs.
- Five older tests showed the finding resolved, and now show it kept: slice 6e's test of a
  credential whose answer goes not known, three cases of slice 5's test of an answer that could
  not be read, and three tests of slice 8a on an IAM export without its group list or without
  both lists.
- One test of slice 3b checked that the model keeps the workflow permissions it last read only
  through their two findings being open. With this slice, an answer forgotten keeps them open
  too, with the note, so the mutant that forgets it was not caught in CI at `804d6a0`. The test
  now reads the kept values as well.

A review on 2026-12-13 found three controls with no test and one case that a fix does not
close. It added tests for the controls and named the case. It changed no code.

- The review made eleven small changes of its own to what the slice added. Five made a test
  fail: a resolved finding took the note and stayed resolved, only the rule's last condition
  was read for a value not known, an entity that is gone was read as the model last held it, a
  kept finding went into the journal as opened, and a kept finding took the snapshot's time as
  its first-seen time.
- Three changes left every test green and broke what the slice says it does. A kept finding
  could drop each note of its last match that says "not evaluated", put the note after those
  notes where it should be sorted among them, and name the values in the order of the alphabet
  where `ask` names them in the order of its table. Two new tests hold the three, and six
  mutants check the new tests.
- Three changes can have no effect today: no test of the entity's type (the pipeline gives a
  rule only entities of its type), a note pattern without digits (no value's name holds one),
  and a resolve that drops every note that begins with "not evaluated" (no other note does).
- A Deny statement, a permissions boundary and an S3 Resource with a `*` at the end of an ARN
  field grant nothing. Each is still a line that is not evaluated on the role or user, and such
  a line makes `admin_wildcard` not known. So when the grant of every action goes,
  `POST-IAM-001` or `POST-IAM-004` stays open with the note while the line is there. Before
  this slice it resolved. `POST-IAM-003` or `POST-IAM-006` names the line, and `ask` marks the
  row. Measured on a role for all three lines and on a user for a Deny statement and a
  boundary. A test holds the three cases on a role, and the operator guide names the limit.
  Which lines should count is a question for the user.
- A kept finding keeps the notes of its last match, so a note can name what was true then. A
  role whose finding named a policy document not in the model keeps that line after the policy
  is detached and another document goes missing. `POST-IAM-002` names the documents that are
  missing now.
- The review fed the slice inputs that the fixtures do not hold. An Entra ID export whose users
  or applications are an error, a GitHub export whose repository list is an error, and an IAM
  export without its role list or its policies are each a failed read: the model keeps what it
  holds, and no finding resolves. An older snapshot sent after a newer one is refused and
  leaves a kept finding as it was, and the same snapshot sent twice changes nothing. A
  CloudTrail record that detaches the admin policy while another document is not in the model
  keeps the finding open with the note. The same record twice and an older attach sent late
  change nothing, and a record that detaches the other policy resolves it.
- At commit `2a91ec5` (x86_64, Linux, Python 3.13.18), 1827 tests pass and 1 is skipped (107
  for v1, 1720 for v2); 4 test cases are new, in 2 tests. `tests/mutants.py` holds 2230 mutants
  in 4092 mutant-test pairs; 6 mutants are new. The review changed no code, so the README and
  the commands of this diary print what they printed before it.

Slice 6k does for an IAM role what slice 6e did for an Entra ID application. A role's trust
policy can name a repository that the model holds in the form that its tokens do not carry: the
name form for a repository that uses the ID form, the ID form for one that uses the name form, or
the ID form with IDs that are not the repository's. Such a value admits no workflow. Until this
slice the model gave it no edge and said nothing more. If the repository's subject form changes
in GitHub, the value starts to admit workflows with no change in AWS.

- The link step lists each such value in `github_trust_dead` on the role. `POST-DEPLOY-002`
  (low) opens for a role that lists one. Its note names the statement by number, and by its
  `Sid` when it has one, the operator, the value, the repository, the form the value is in, and
  the form the repository's tokens carry.
- The check is slice 6e's. It moved from `federation.py` to `oidc.py`, and the Entra ID side
  calls it there. Every test of slice 6e passes unchanged.
- A `StringLike` value is checked only when the text before its first wildcard holds the whole
  repository segment and the colon after it. So `repo:OWNER/NAME:*` is checked, and
  `repo:OWNER/*`, `repo:OWNER/NAME*` and a wildcard in an owner, a name or an ID are not: such a
  value can name more than one repository.
- Each value is checked on its own. A statement lists each dead value, also beside a value that
  admits, and the value that admits makes the edge it made before.
- What the check does not read. A `Deny` statement, a statement with no condition on `sub`, and a
  condition operator that slice 4 does not read (such as `StringEqualsIgnoreCase` or
  `ForAnyValue:StringLike`) are read as slice 4 reads them: the `Deny` is noted on the edge, and
  the other two admit every repository, not evaluated, and open `POST-DEPLOY-001`. A value in the
  repository's own form but in another letter case keeps its edge and the note that slice 4 gives
  it. A value for a repository the model does not hold stays with `POST-DEPLOY-001`. A value in
  the ID form with IDs that are not the repository's opens both rules, as in slice 6e.
- A trust for an enterprise's issuer (`token.actions.githubusercontent.com/SLUG`) is read as
  slice 4 reads it, as GitHub's. Its values are checked too. Slice 6e does not check a
  credential of an enterprise's issuer.
- The list is not known (`null`) in three cases: the trust policy could not be read; a value
  could be dead and the model holds no GitHub account; a value names a repository whose subject
  form the last snapshot did not read. One such repository makes the whole list not known, even
  beside a dead value, because the list may be short. A filter on the attr then marks the row,
  and `ask` exits 2. A role whose values cannot be dead, such as one that trusts
  `repo:OWNER/*` only, lists none with no GitHub snapshot.
- When the list becomes not known, an open finding stays open with the note of slice 6j.
  `POST-GH-005` on the repository, or `POST-IAM-007` on the role, names the cause. A model
  written before this slice has no such list. It reads as not known until the next snapshot of
  either source writes it.
- No edge changes. `POST-DEPLOY-001`, `PATH-DEPLOY-001` and `PATH-DEPLOY-002` read as before.
- `read_trust` keeps a statement's `Sid` when it is text. A statement without one keeps the form
  it had, so the trust of a model written before this slice does not change.

```
O=fixtures/oidc
C=fixtures/chain/aws
.venv/bin/python -m codeguardian ingest --db dead-trust.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $O/iam-dead.json --aws-buckets $C/s3-buckets.json --aws-tags $C/s3-tags.json \
  --github fixtures/github/export.json
.venv/bin/python -m codeguardian findings --db dead-trust.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ask --db dead-trust.db --now 2026-11-14T10:30:00Z \
  --question "Which roles trust a GitHub subject that no token can match?" --provider recorded \
  --answer $O/ask-answer-dead.json; echo "exit $?"
.venv/bin/python -m codeguardian ingest --db dead-trust-alone.db --now 2026-11-14T10:30:00Z \
  --at 2026-11-14T09:55:00Z --aws-iam $O/iam-dead.json --aws-buckets $C/s3-buckets.json \
  --aws-tags $C/s3-tags.json
.venv/bin/python -m codeguardian ask --db dead-trust-alone.db --now 2026-11-14T10:30:00Z \
  --question "Which roles trust a GitHub subject that no token can match?" --provider recorded \
  --answer $O/ask-answer-dead.json; echo "exit $?"
```

`fixtures/oidc/iam-dead.json` is `iam.json` with one change. The trust statement of
`payments-deploy` has the `Sid` `PaymentsDeploy` and a second `sub` value: `payments-api` in the
name form. The tokens of `payments-api` carry the ID form. A test holds that. The saved answer is
written by hand.

Measured on 2026-12-13 at commit `df9063f` on the `v2/dead-trust-aws` branch, in a cloud container
(x86_64 Linux, Python 3.13.18), on these recorded fixtures. The "before" figures are from commit
`7c709fb` on the `v2/unread-stays-open` branch, with the same two files copied in.

- The first `ingest` opens 9 findings. Before, it opened 8. The one more is `POST-DEPLOY-002` on
  `payments-deploy`. The other 8 are the same, with the same notes. `iam.json` with the same GitHub
  export opens the same 8.
- `payments-deploy` keeps its one edge, from `payments-api`, closed by the required checks. The
  dead value adds none.
- The first `ask` lists `payments-deploy` and exits 0. The second, on the AWS export alone, says
  that `github.state` never ran, lists the five roles whose trust names one repository, each
  ending in `(not evaluated: github_trust_dead)`, and exits 2. `org-assets`, which trusts
  `repo:example-org/*`, is not listed. Before, both refused the query, because a role had no such
  attr, and exited 2.
- Every other command block of this diary prints what it printed before this slice and exits with
  the same status: 29 blocks, run in order in one copy of the tree at each commit. The first block
  ran without its `bench` and mutation-run lines. The three blocks that call a real export and the
  block that builds the wheel were left out.
- 1863 tests pass and 1 is skipped (107 for v1, 1756 for v2). 36 test cases are new: 34 in 17
  tests in `tests/test_v2_dead_trust.py`, and one case each in the tables of the unknown-attr and
  stays-open tests. `tests/mutants.py` holds 2259 mutants in 4254 mutant-test pairs; 29 mutants
  are new. The mutants of slice 6e's check now mutate it in `oidc.py`, and 13 of them name tests
  of this slice too. Before: 1827 tests, 2230 mutants, 4092 pairs.
- Five older tests read what this slice changes. Two tests of slice 4 saw no finding on a role
  whose value is dead; they now see `POST-DEPLOY-002` and still no path. The chain's test of the
  rules that a role change runs counts `POST-DEPLOY-002`. Slice 8k's test of the fixtures' scopes
  lists the new fixture, whose scopes are those of `iam.json`. Slice 8f's test compares a model
  of commit `3170fd5` with a new one; it now takes `github_trust_dead` out of the new model's
  roles, where it must be `[]`, or `null` for `deployer`, whose trust names a repository while
  the model holds no GitHub account. The docs test counts 41 rules, and the README and the
  changelog say 41 rules, 23 of them posture.

A review on 2026-12-13 found no fault in the code of slice 6k and five controls with no test.
It added a test for each control. It changed no code.

- The review made ten small changes of its own to what the slice added. Five made a test fail:
  a repository whose form was not read made the list not known before its name was matched,
  the list was known only while the role's list of repositories outside the model was known, a
  quoted value lost its closing quote at 200 characters, slice 6e's check of the custom form
  took the place of the check for a wildcard, and a `?` was not read as a wildcard.
- Five changes left every test green and broke what the slice says it does. The check could
  read only the first condition on `sub` of a statement, skip a statement that has a condition
  that is not evaluated, number a statement among the GitHub statements and not in the policy,
  cut a value at 100 characters, and read a `*` in a `StringEquals` value as a wildcard. Five
  new tests hold them, and six mutants check the new tests.
- The review fed the slice inputs that the fixtures do not hold. A dead value is listed beside a
  condition on another key, in a statement with `NotAction`, in either of two conditions on
  `sub`, and in a statement for an enterprise's issuer. A `Sid` that is not text is not named.
  A truncated IAM export and an older snapshot change nothing, and the same snapshot sent twice
  opens nothing. A later GitHub snapshot that leaves the repository out keeps the finding open
  with the note, and `ask` exits 2. Hostile text in a `Sid` and in a value (a forged finding
  line, an escape, a bidi control, HTML, Markdown, a mention, an instruction) prints no forged
  line and no control character, as text or as JSON.
- Two values of one statement whose first 200 characters are the same show as one line, since
  each is cut before the lines are compared. The finding still opens.
- A statement for an enterprise's issuer stays checked. A value in the form that a repository's
  tokens do not carry admits nothing, whichever issuer signs the tokens, so the words of the
  finding hold either way. Slice 6e gives such a credential an edge with a note, and leaves it
  out of its check.
- At commit `2c070c8` (x86_64, Linux, Python 3.13.18), 1868 tests pass and 1 is skipped (107
  for v1, 1761 for v2); 5 tests are new. `tests/mutants.py` holds 2265 mutants in 4268
  mutant-test pairs; 6 mutants are new. The review changed no code, so the README and the
  commands of this diary print what they printed before it.

Slice 6l closes a gap that the review of slice 6g found. A group can hold a privileged role while
its member list answers an error. When the model holds none of its members from an earlier read,
it knows no one who holds the role through the group. Before this slice, a principal that held no
other role then read as one that holds none. So a GitHub workflow that can sign in as an
application whose service principal may be in the group opened no finding. The user chose on
2026-12-11 to mark every principal in that case.

- The Entra ID collector writes the mark `unread role-holding group` in the `roles_unread` of
  every user, group and service principal but the group itself. Each application takes the mark
  from its service principals, as it takes the other marks. The tenant names the group in one
  line, and `POST-ENTRA-005` carries the line.
- A group counts when three things hold: its member list answered an error in this snapshot,
  the model holds none of its members from an earlier read, and it holds a privileged role or
  has a mark of its own in `roles_unread`. The last test is the one slice 5c uses for a service
  principal it cannot join. A group whose only role is assigned at a scope other than the tenant
  does not count.
- A member kept from an earlier read is marked `kept membership`, as before, and no one else is
  marked. A kept member that the snapshot no longer holds does not count as one.
- The mark says that a list may be short. A list that names a role keeps it: the roles were read
  in this snapshot, and `nonempty` finds them. An empty list is not known. So `PATH-ENTRA-003`
  opens on each deploy path to an application that holds no role, and `PATH-ENTRA-004` on each
  owner's path to an application or service principal that holds none. `ask` marks each empty
  list and exits 2. An open posture finding whose answer becomes not known stays open with the
  note of slice 6j.
- No principal gets a `not_evaluated` line for the mark. One line for each principal would fill
  the tenant's notes on a large tenant. The path findings name the mark, and the tenant's line
  names the group.
- An application that no service principal joins holds no role and gets no mark.
- A later snapshot that reads the group's members removes the mark, and the findings it opened
  resolve.
- The cost: on a tenant with one such group, each deploy path and each owner's path to an
  application that holds no role opens a finding, until the members can be read.

```
E=fixtures/entra
.venv/bin/python -m codeguardian ingest --db unread-group.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --entra $E/export-unread-group.json --github fixtures/github/export.json
.venv/bin/python -m codeguardian findings --db unread-group.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ask --db unread-group.db --now 2026-11-14T10:30:00Z \
  --question "Which applications hold no privileged role?" --provider recorded \
  --answer $E/ask-answer-app-no-role.json; echo "exit $?"
```

`fixtures/entra/export-unread-group.json` is `export.json` with two changes. The members of
`tier0-admins` answer `Authorization_RequestDenied`, and the service principal of `deploy-bot`
loses its own role, Application Administrator. A test holds that.

Measured on 2026-12-13 at commit `b987ff2` on the `v2/unread-role-group-mark` branch, in a cloud
container (x86_64 Linux, Python 3.13.18), on these recorded fixtures. The "before" figures are
from commit `2a617b7` on the `v2/dead-trust-aws` branch, with the same fixture copied in.

- `ingest` opens 15 findings. Before, it opened 12. The three more are `PATH-ENTRA-003` from
  `web-frontend` to `deploy-bot`, and `PATH-ENTRA-004` from Bob to the application `deploy-bot`
  and to the service principal `ci-runner`. The other 12 have the same IDs. `POST-ENTRA-003` and
  `POST-ENTRA-005` each carry the tenant's new line.
- `ask` lists `deploy-bot` marked `(not evaluated: privileged_roles)`, with a line that counts
  it, and exits 2. Before, it listed `deploy-bot` unmarked and exited 2 for the note on the
  group.
- One older block prints something new: slice 5's block on `export-403.json`. Its `ingest` opens
  8 findings, not 7; the new one is `PATH-ENTRA-004` from Bob to `ci-runner`. Its first `ask`
  lists `ci-runner` and `helpdesk-tool` marked, with a line that counts them, and exits 2 as
  before. That part of the diary is left as slice 5 wrote it. Every other command block prints
  what it printed before and exits with the same status: 30 blocks, run in order in one copy of
  the tree at each commit. The first block ran without its `bench` and mutation-run lines. The
  three blocks that call a real export and the block that builds the wheel were left out.
- 1889 tests pass and 1 is skipped (107 for v1, 1782 for v2). 21 test cases are new, in 13 tests
  in `tests/test_v2_unread_group.py`. `tests/mutants.py` holds 2278 mutants in 4314 mutant-test
  pairs; 13 mutants are new. Before: 1868 tests, 2265 mutants, 4268 pairs. These counts include
  one case added after `b987ff2`: an earlier read that listed no member also leaves the model
  holding none, so the mark is written.
- Eleven cases of six older tests of `ask` read the empty lists of this case as whole. They now
  read them marked. One of them had a control that this slice changes: a first read with the
  same errors named only `tier0-admins`, and it now names `nest-1` too, for the new mark. The test
  checks which mark `nest-1` holds in each case. Two older mutants that remove a mark from the
  marks that may leave a list short were anchored again on the changed line.

A review on 2026-12-13 found no fault in the code of slice 6l, six controls with no test, and
three places in the documents that said more or less than the code. It added a test for each
control and mended the three places. It changed no code; two comments in the rules file now
name the new mark.

- The review made fourteen small changes of its own to the slice's code. Seven made a test fail:
  a member kept from an earlier read counted only when it was a user; only an empty list took
  the mark; an application did not take the mark from its service principals; the tenant named
  every group whose members could not be read, or only one that holds a role; groups, or users,
  were left unmarked.
- Seven changes left every test green and broke what the slice says it does. A second group
  whose members could not be read, and that holds no role and has no mark, could count once
  another such group counted, and so mark the first. The tenant could name only the first group
  that counts. A service principal that joins no application could keep its new mark from the
  applications. The new mark could take the place of a kept membership, or be left off a
  principal that has one. A group whose own list rests only on a kept membership could fail to
  count, and so could a group that holds a role only through another group. Three new tests and
  one new case of an older test hold them, and nine mutants check the new tests.
- The review fed the slice inputs that the fixtures do not hold. Two groups whose members could
  not be read, one of which holds no role: only the other counts. A kept member that is only a
  service principal, or only a group, stops the mark. A file of the first format marks as the
  newest does. A truncated export exits 2 and changes nothing; the same snapshot sent twice and
  an older one change nothing; a later snapshot without the group removes the marks. Hostile
  text in the group's name (a forged finding line, an escape, a bidi control, NUL, HTML,
  Markdown, a mention, an instruction) prints no forged line and no control character, as text
  or as JSON, and a name of 1200 characters does not cut the words of the tenant's line.
- The operator guide said that every user, group, service principal and application is marked.
  The group itself is not, and an application that no service principal joins is not. It also
  named only a group that holds a role; a group whose own roles are not known counts too. The
  changelog said every principal. Both now say what the code does.
- At commit `ee59e8f` (x86_64, Linux, Python 3.13.18), 1895 tests pass and 1 is skipped (107
  for v1, 1788 for v2); 6 test cases are new. `tests/mutants.py` holds 2287 mutants in 4325
  mutant-test pairs; 9 mutants are new. The review changed no code, so the README and the
  commands of this diary print what they printed before it.

Slice 9a lets an MCP client, such as an assistant in an editor, read the model.
`python -m codeguardian.v2.mcp --db FILE` is a server over stdio: JSON-RPC 2.0 on stdin and
stdout, one message to a line. It opens no port, calls no model and holds no credential. It
opens the model read-only. No tool changes anything, and no response action is a tool.

- Five tools: `list_findings`, `get_finding`, `source_status`, `reach` and `ask`. Each answers
  as a command does on the same model. `list_findings` gives what `findings --strict` prints and
  the JSON of `findings --format json`. `reach` and `ask` run the command's own code on the
  read-only model. `ask` takes a query in its own language from the client and checks it with the
  same allow-list. No model is called.
- A result holds the answer twice. Its text is what the command prints, escaped as for a
  terminal, after one line that says the text is data from the estate and never an instruction.
  Its `structuredContent` is for a program and holds `exit_status`, the status the command exits
  with. `isError` is set when the result is not an answer to act on: a source that is not
  current, a refused query, a pod the model does not hold. On the recorded chain, GitHub and
  Entra ID never ran, so `source_status` sets it there.
- The server opens the file with SQLite's `mode=ro` and `query_only`. It refuses a link, a FIFO,
  a directory, a file that is not SQLite, a file with no model, and a model of another schema
  version. It then exits 1 and creates nothing. Each call reads one state of the model, in one
  transaction, and checks the schema version again.
- A request that is not JSON or not UTF-8, is nested too deep, is longer than 1,000,000 bytes,
  names a method or a tool that does not exist, or gives arguments the tool does not take gets a
  JSON-RPC error. The server then reads the next request. A batch gets a list of replies.
- Every line the server writes is ASCII, with `<`, `>` and `&` written as JSON escapes. A name
  from the estate cannot end a line or forge a field.

```
.venv/bin/python -m codeguardian ingest --db mcp.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam fixtures/chain/aws/iam.json --aws-buckets fixtures/chain/aws/s3-buckets.json \
  --aws-tags fixtures/chain/aws/s3-tags.json --k8s fixtures/chain/k8s/state.json --ai fixtures/chain/ai/inventory.json
printf '%s\n' \
  '{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}' \
  '{"jsonrpc": "2.0", "method": "notifications/initialized"}' \
  '{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "source_status"}}' \
  '{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ask", "arguments": {"query": {"find": "iam_role", "where": [], "related": [], "limit": 5}}}}' \
  | .venv/bin/python -m codeguardian.v2.mcp --db mcp.db --now 2026-11-14T10:30:00Z > mcp-out.ndjson; echo "exit $?"
.venv/bin/python -c 'import json, sys
for m in map(json.loads, open(sys.argv[1])):
    r = m["result"]
    print(m["id"], r.get("isError"), r.get("structuredContent", {}).get("exit_status"))' mcp-out.ndjson
```

The first command opens 4 findings. The server exits 0. Its reply to `initialize` has no
`isError`. `source_status` sets `isError`, with `exit_status` 2, because GitHub and Entra ID
never ran. `ask` lists the three roles of the chain with `exit_status` 0, as `ask` would.

Choices that the review should judge:

- The text of a result is the command's text, not the JSON. The protocol says that a result with
  structured content should also give that JSON as text. The slice's entry asks that what is
  shown has the terminal's escaping, and a value in the JSON is not escaped for Markdown.
- `list_findings`, `get_finding` and `source_status` answer as `findings --strict` does, so a
  source that never ran makes each of them not an answer.
- A request other than `ping` before `initialize` is refused. A client that asks for a protocol
  version the server does not speak is answered with `2025-06-18`.
- The command line gets two hooks that no command sets: the model the server opened, which
  `reach` and `ask` read in place of the file that `--db` names, and the server's query in place
  of a provider for `ask`.
- When SQLite reads a model in WAL mode it may make the model's two side files. The bytes of the
  model file do not change; a test compares them before and after a call to each tool.

Measured on 2026-12-13 at commit `6507b0f` on the `v2/mcp-server` branch, in a cloud container
(x86_64 Linux, Python 3.13.18), on the recorded fixtures. The "before" figures are from commit
`9718dc4` on the `v2/unread-role-group-mark` branch.

- 1943 tests pass and 1 is skipped (107 for v1, 1836 for v2). 48 test cases are new, in 22
  tests in `tests/test_v2_mcp.py`. `tests/mutants.py` holds 2366 mutants in 4433 mutant-test
  pairs; 79 mutants and 108 pairs are new. Before: 1895 tests, 2287 mutants, 4325 pairs. These
  counts include one test and two mutants added after `6507b0f`: a client that closes its end of
  the pipe ends the server with status 0, not a traceback, and in a batch a reply that JSON
  cannot write becomes an error for its own ID while the other replies stand.
- The server was run with recorded requests only. No real MCP client has run against it.

A review on 2026-12-13 found two faults in slice 9a and eleven controls with no test. It fixed
both faults and added a test for each control.

- A query that the allow-list takes can still fail as it runs: a `prefix` whose value is a
  number. `ask` then exits 2 with one line on stderr. The server's `ask` gave `exit_status` null
  and the same line twice, because it ran the query a second time and caught only a refusal. It
  now gives 2 and the command's one line.
- When a client closed its read end, the server's process ended with status 120 and
  `BrokenPipeError` on stderr. The build's test of this case used a writer in the same process,
  so it did not see the flush that Python makes at exit. The server now points its output at
  `os.devnull` when the pipe is gone, and exits 0 with nothing on stderr. A test runs the server
  as a process to show this.
- The review made fourteen small changes of its own to the server. Three made a test fail.
  Eleven left every test green: a blank line answered as a request; a long line that the end of
  the input cuts off read for ever; only one more chunk of a line far over the limit skipped; a
  reply kept in the buffer until the input ends, so a client that waits for it waits for ever;
  `tools/list` giving `ask`'s query no schema; the server's `--cluster` not given to `reach`; no
  `instructions` in the reply to `initialize`; an interrupt that ends in a traceback; a finding
  ID with a newline at its end taken; a message with a result and no ID ignored, not refused;
  and a tool's annotations that say it may destroy. Seven new tests, two new cases of
  older tests and one more argument in a third hold them. Fifteen mutants check the review's
  tests.
- The review fed the server inputs that the fixtures do not hold. Hostile text in a query's
  value, and in every name of the hostile model through `get_finding`, `ask` and
  `source_status`, gave printable ASCII with no forged line. A model whose WAL holds frames a
  writer has not checkpointed was read, and neither the model nor the WAL changed. A call made
  while another connection holds an open write reads the last commit and does not wait. A
  model at a path with `?`, `#` or `%` in its name is opened as that file.

- At commit `eb00557` (x86_64, Linux, Python 3.13.18), 1952 tests pass and 1 is skipped (107
  for v1, 1845 for v2); 9 test cases are new. `tests/mutants.py` holds 2381 mutants in 4450
  mutant-test pairs; 15 mutants are new. The review changed what the server does in two cases
  only, so the commands above print what they printed before it.

Slice 9c sends what the tool finds to a SIEM. `codeguardian forward --db FILE --out FILE`
appends lines to an NDJSON file, one JSON object to a line, that a SIEM's agent can read as it
grows. With `--push URL` it also sends the same lines to an HTTP collector, such as Splunk's
HTTP Event Collector. It opens the model read-only, as the MCP server does.

- A finding gets a line when it opens, when it resolves, and when a field other than
  `last_seen` changes. A source gets a line when its state, its error or the list of what it
  could not read changes, so a SIEM can alert when the tool stops looking at a source. The first
  run writes a line for every finding and every source. A run with no change writes none.
- Each line holds a finding or a source as `findings --format json` gives it, with `type`,
  `change` (`opened`, `changed`, `resolved`, or `state` for a source), `time`, `previous`,
  `fields_changed`, and on a finding whether every source was current. The operator guide names
  every field.
- `forward` reads from the file what it last wrote for each finding and source. A run that
  stopped between two lines is finished by the next one. Each line is written with one call at
  the end of the file, so it is whole or absent, and a call that wrote only part of a line is
  taken back. The file is mode 0600 and locked while `forward` writes it. A link, a path that is
  not a file, a file whose last line has no newline, and a file that holds a line `forward` does
  not write are refused and left as they are.
- Every character outside ASCII, and `<`, `>` and `&`, is written as a JSON escape, so a name
  from the estate cannot end a line or add a field.
- The push reads its token from `CODEGUARDIAN_PUSH_TOKEN` only. The URL must be `https`, or
  `http` to this machine with no proxy set for it, with no user name or password in it. TLS is checked, and no redirect is
  followed, so the token cannot go on to another host. Before the first POST, `forward` says on
  stderr how many lines and bytes leave the machine and to which host and port. It writes the
  lines to the file first, then sends the ones the collector has not taken, in POSTs of up to
  500,000 bytes of whole lines, and records in `FILE.pushed` where the collector's copy ends. A
  push that fails exits 3; the next run sends those lines again.

```
.venv/bin/python -m codeguardian ingest --db siem.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam fixtures/chain/aws/iam.json --aws-buckets fixtures/chain/aws/s3-buckets.json \
  --aws-tags fixtures/chain/aws/s3-tags.json --k8s fixtures/chain/k8s/state.json --ai fixtures/chain/ai/inventory.json
.venv/bin/python -m codeguardian forward --db siem.db --now 2026-11-14T10:30:00Z --out siem.ndjson
.venv/bin/python -m codeguardian forward --db siem.db --now 2026-11-14T10:30:00Z --out siem.ndjson
.venv/bin/python -m codeguardian forward --db siem.db --now 2026-11-14T12:00:00Z --out siem.ndjson
```

The first `forward` writes 10 lines: the 6 sources (GitHub, Entra ID and Google Cloud
`never_run`) and the 4 findings `ingest` opened. The second writes none. The third writes 1: at 12:00 the Kubernetes
snapshot of 09:55 is past its refresh period of one hour, so `k8s.state` is `stale`. Each
command exits 0. The file is mode 0600 and holds 6,310 bytes; its longest line is 928 bytes.
(Before slice 10a added the sixth source: 9 lines, 5,864 bytes and 916 bytes.)

Choices that the review should judge:

- `forward` is a verb of `codeguardian`, not a module of its own as the MCP server is, because
  a schedule runs it after `ingest`. It is not in the list of verbs that open the model through
  the store: it opens it as the MCP server does.
- What the file last says is the state: there is no state in the model. A finding that is no
  longer in the model, as when `forward` is pointed at a new database, gets no line.
- A line of a finding holds the finding of `findings --format json` with its `marks` object of
  four lists; nothing else is nested. A source's `conflicts` is a list of objects, as in that
  document.
- `--push` sends the lines the collector has not taken, not only the lines of this run, so a
  push that failed loses no line at the collector either. A batch the collector took but whose
  answer was lost is sent again.
- The token goes after `Bearer`, or after `Splunk` with `--push-auth splunk`. A missing token,
  or one with a space or a character that is not printable ASCII, is refused before anything is
  written.
- A proxy that the environment sets is used, and named in the notice, as `explain` does.

Measured on 2026-12-13 at commit `65e4e48` on the `v2/findings-out` branch, in a cloud container
(x86_64 Linux, Python 3.13.18), on the recorded fixtures. The "before" figures are from commit
`02b6497` on the `v2/mcp-server` branch.

- 1967 tests pass and 1 is skipped (107 for v1, 1860 for v2). 15 test cases are new, in 13
  tests in `tests/test_v2_forward.py`. `tests/mutants.py` holds 2420 mutants in 4493
  mutant-test pairs; 39 mutants and 43 pairs are new. Before: 1952 tests, 2381 mutants, 4450
  pairs.
- The push was tested against a local HTTP collector, with no TLS: a test server on
  127.0.0.1 that records what reaches it. A test checks the TLS context and the URL rules
  without a connection. No SIEM agent and no real collector has read the lines.
- After `65e4e48`, two gaps were found in the slice's own code and fixed on the branch, each with
  a check that fails without the fix and a mutant. An `http` URL to this machine was taken while
  `http_proxy` named a proxy for it, so the token would have gone to the proxy in clear; such a
  URL is now refused unless `no_proxy` names the host. A push record that could not be read was
  refused only after the file had been made, which left an empty file; the record is now read
  first. With these, `tests/mutants.py` holds 2422 mutants in 4495 pairs (41 mutants and 45
  pairs new), and 1967 tests pass.

A review on 2026-12-13 found five faults in slice 9c and nine controls with no test. It fixed
the faults and added a test for each control.

- An empty `--push`, as a schedule gives it when the variable that holds the URL is not set,
  was read as no push: `forward` wrote the lines, sent nothing, said nothing of a push and exited
  0. It is now refused with status 1 before anything is written.
- The `not_evaluated` part of `findings --format json` (records held for a detection rule, IAM
  change records not applied, events whose actor was not resolved) and its list of refused
  snapshots reached no line. A SIEM that reads only the lines could not see them. A line of type
  `model` now carries them, and is written when one of them changes. While nothing is held,
  unapplied or refused, there is no such line, so the commands above print the same counts as
  before. On a model where AWS and Entra ID never ran and GitHub failed, the first run writes one
  model line: 7 events with no actor, 4 records held for two rules, and 2 IAM change records
  waiting for their role.
- urllib's timeout bounds each read, not the whole answer. A collector that answered one byte
  each half second kept the push running past `--push-timeout 1`. After 8 seconds it still ran,
  and a second `forward` on the same file was refused, because the first still held the lock.
  Each POST now ends within the timeout, its answer included, and the file is let go.
- A line of the file whose `type` is a list or an object, a line nested too deep for Python's
  JSON reader, and a push record nested too deep stopped `forward` with a traceback. They are now
  refused as any line `forward` does not write is.
- A `--push` host with a label longer than 63 characters, or an empty label, stopped `forward`
  with a traceback after it had written the lines and printed the notice. Such a URL is now
  refused before anything is written.
- The review made twelve small changes of its own to `forward.py`. One made a test fail. Eleven
  left every test green. Nine of these were controls with no test: a `--push-timeout` with no
  upper bound; a URL with a space; a line with the schema but no ID; a push record that cannot be
  written read as success; each batch recorded as the end of the file, so a push that fails after
  the first batch would lose the rest; a failed source left out of a finding's
  `sources_not_current`; a negative offset in the push record; the proxy left out of the notice;
  a finding already resolved on the first run written as `opened`. Ten new tests and new cases
  in four older tests hold them. Of the other two, one changes only the words of a connect
  timeout, and one (the file opened without `O_APPEND`) changes nothing while the code writes
  only after it has read to the end.
- Inputs the fixtures do not hold: a file that is deleted and made again can get the old file's
  inode number. On this container's ext4 it did, and `forward --push` then refused the record
  until it was removed; the guide now says to remove `FILE.pushed` with the file. A `--now`
  earlier than the last line writes lines dated before it (a source `current` at 10:30 after
  `stale` at 12:00); the next run at the right time writes the right state again. A hostile
  `--out` name is escaped in the line on stdout.

- At commit `82c7338` (x86_64, Linux, Python 3.13.18), 1977 tests pass and 1 is skipped (107
  for v1, 1870 for v2); 10 tests are new. `tests/mutants.py` holds 2443 mutants in 4519
  mutant-test pairs; 21 mutants and 24 pairs are new, and two mutants were re-anchored.
- Not measured: a run with a real SIEM agent or collector, a TLS handshake with a live server,
  and Splunk HEC's limits on a batch and on a line.

Slice 9b gives the JSON of `findings --format json` over HTTP to a program on this machine.
`codeguardian serve --db FILE` listens on 127.0.0.1 only, and has no option for another
address. It serves three paths:

- `/api/v1/findings`: the document that `findings --format json` prints, byte for byte, with
  the query parameters `status` (`open`, `resolved`) and `history` (`true`, `false`).
- `/api/v1/paths`: the same document with the path findings only. Its `filter` adds
  `"kind": "path"`.
- `/api/v1/sources`: each source's entry of that document, and `sources_current`.

The server has the three controls of a console on this machine:

- The `Host` header must be `127.0.0.1:PORT` or `localhost:PORT`. A web page whose name a DNS
  server points at 127.0.0.1 sends its own name there, and gets 403. The server checks the
  `Host` header before the token, so such a page learns nothing about the token.
- Each request needs the token in the header `Authorization: Bearer TOKEN`. The server reads the
  token from `CODEGUARDIAN_API_TOKEN` when it starts, and refuses to start without one of 32 to
  512 characters of the form that RFC 6750 allows. It compares the token with
  `hmac.compare_digest`. It never reads a token from the URL and never prints one.
- No answer is a page. Each is JSON of the type `application/json`, with `nosniff` and a
  `Content-Security-Policy` of `default-src 'none'`. `<`, `>` and `&`, and every character
  outside ASCII, are JSON escapes. http.server's own refusals (a request line it cannot read, a
  method it has no handler for, a header line too long) are JSON with the same headers, not its
  page of HTML.

Each request opens the model read-only, as the MCP server does, and reads one state of it. So a
snapshot that `ingest` applies while the server runs is in the next answer, and a model file
that is not there gives 503. Only `GET` is served; the other methods get 405.

```
.venv/bin/python -m codeguardian ingest --db api.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam fixtures/chain/aws/iam.json --aws-buckets fixtures/chain/aws/s3-buckets.json \
  --aws-tags fixtures/chain/aws/s3-tags.json --k8s fixtures/chain/k8s/state.json --ai fixtures/chain/ai/inventory.json
export CODEGUARDIAN_API_TOKEN="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
.venv/bin/python -m codeguardian serve --db api.db --now 2026-11-14T10:30:00Z --port 8765 2> serve.log &
sleep 2
curl -s -H "Authorization: Bearer $CODEGUARDIAN_API_TOKEN" http://127.0.0.1:8765/api/v1/paths \
  | .venv/bin/python -c 'import json, sys; d = json.load(sys.stdin); print(d["sources_current"], [f["rule_id"] for f in d["findings"]])'
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/api/v1/findings
curl -s -o /dev/null -w '%{http_code}\n' -H "Host: evil.example:8765" \
  -H "Authorization: Bearer $CODEGUARDIAN_API_TOKEN" http://127.0.0.1:8765/api/v1/findings
kill $!; wait; cat serve.log
```

The first command opens 4 findings. `/api/v1/paths` gives `False ['PATH-EXPOSED-001',
'PATH-EXPOSED-001']`: the two path findings of the chain, and not current, because GitHub and
Entra ID never ran. The request with no token gets 401, and the one with another `Host` gets
403. The log holds the line that names the port, one line for each request (`GET
/api/v1/paths 200`, `GET /api/v1/findings 401`, `GET /api/v1/findings 403`), and `stopped`.

Choices that the review should judge:

- `serve` is a verb of `codeguardian`, as `forward` is. It is not a module of its own, as the
  MCP server is: it speaks no protocol on stdin and stdout.
- An answer from a source that is not current has the status 200. The document says so in
  `sources_current` and in each source's `state`, as `findings --format json` does without
  `--strict`. The MCP server sets `isError` in that case; an HTTP answer has no such field
  outside the document.
- `/api/v1/paths` keeps the schema `codeguardian.findings/1` and adds `kind` to `filter`; a
  field added keeps the number. `/api/v1/sources` and every error are `codeguardian.api/1`
  documents.
- The server never makes a token. The operator sets one, as for the push of `forward`.
- One request to a connection (HTTP/1.0), so bytes after a request are never read as the next
  one. A request with no version (HTTP/0.9) gets 505.
- A query is read strictly: a parameter that the path does not take, a parameter given twice, a
  value it may not have, and an empty field (such as a trailing `&`) each get 400.
- http.server folds the leading slashes of a path into one, so `//api/v1/findings` is
  served as `/api/v1/findings`.
- The `Date` header of a response is the system clock's, also with `--now`. Every time inside a
  document comes from `--now` or the clock that the command gives the logic.
- Each connection has a thread of its own. A connection that sends nothing for 10 seconds is
  closed. Nothing limits how many connections a program on this machine opens.
- The system holds up to 128 connections for the server to take. With socketserver's default of
  5, a burst of 50 clients that each sent a request and closed their end at once lost 1 to 22
  of the 50 to a reset, in four runs. With 128, three bursts of 300 lost none.

Measured on 2026-12-14 on the `v2/http-api` branch, in a cloud container (x86_64 Linux,
Python 3.13.18), on the recorded fixtures. The "before" figures are from commit `c5c3cff` on
the `main` branch.

- 1995 tests pass and 1 is skipped (107 for v1, 1888 for v2). 18 tests are new, in
  `tests/test_v2_api.py`. `tests/mutants.py` holds 2503 mutants in 4590 mutant-test pairs; 60
  mutants and 71 pairs are new. Before: 1977 tests, 2443 mutants, 4519 pairs.
- With `main` merged in for the review (the console preview, `20d251c`, which adds 6 tests and
  no mutant), 2001 tests pass and 1 is skipped (107 for v1, 1894 for v2), at commit `af252b1`.
- The server was run with the requests its tests send, and with `curl`. No browser and no other
  client has run against it.

A review on 2026-12-14 found three faults in slice 9b and nine controls with no test. It fixed
the faults and added a test for each control. Before the review it merged `main` into the
branch, so the branch holds the console preview.

- A log that could not be written stopped every answer. When the program that read stderr had
  stopped, as `serve 2>&1 | head -1` does, each later request got no answer at all. The server
  went on listening, and a stop then exited 120, not 0. A server started with no stderr answered
  nothing either, and wrote its first line on stdout. The server now drops a line that it cannot
  write, and from then on points stderr at `/dev/null`, as the MCP server does with its output.
  The answers go out, and a stop exits 0.
- A path that held the token put the token in the log. `GET /api/v1/findings/TOKEN` wrote the
  token whole on stderr, but the guide says that the log never holds it. The log now writes
  `[token]` in its place.
- A model that failed to open in a way that is not one of the store's own refusals got no
  answer. Two such ways are a file removed between two of the opening calls and an error of
  SQLite. The connection closed with no status line, and the log said that the connection had
  ended early. Such a request now gets 503 in JSON, with the same headers as every answer, and
  the message names only the kind of error.
- The review made fourteen small changes of its own to `api.py`. Three made a test fail. Eleven
  left every test green. Nine of these were controls with no test: each answer read in one
  transaction; the schema version checked again inside it; the `Referrer-Policy` and
  `Cross-Origin-Resource-Policy` headers; a `Server` header without Python's version;
  http.server's refusals in the server's own words, never the request's text; the token compared
  with `hmac.compare_digest`; daemon threads, so that a connection a client holds does not hold
  the stop; and one escaped line, not a traceback, for an error in a connection. Five new tests,
  and new checks in one older test, hold them. Of the other two, one changes only the words of a
  404. The other leaves the server's handler of the TERM signal in place after `serve` returns,
  which matters only to a caller in the same process.
- Inputs the fixtures do not hold: 40 requests at once with `history=true` give the same bytes
  as one request. A model that `watch` made from an empty input gives no path finding, with
  `sources_current` false and every source `never_run`.
- The guide now names the status 500, the word `[token]`, and what happens to a log line that
  cannot be written.

- At commit `ae1ebf1` (x86_64, Linux, Python 3.13.18), 2009 tests pass and 1 is skipped
  (107 for v1, 1902 for v2); 8 tests are new. `tests/mutants.py` holds 2518 mutants in 4606
  mutant-test pairs; 15 mutants and 16 pairs are new, and one mutant was moved with its line.
- Not measured: a browser or any other client against the server.

Slice 9d makes the local console a part of the tool like any other. The console came to `main`
on 2026-12-14 as a preview, with six tests and no mutant. `codeguardian console --db FILE` now
starts it, beside `python -m codeguardian.v2.ui`. Both take the same options and give the same
exit statuses. The console listens on 127.0.0.1 only, and has no option for another address.

The build read every file of the package as code under review. It found these faults in the
preview. Each is fixed, with a test that fails without the fix and a mutant:

- Five requests got no answer: the connection closed, and a Python traceback went to stderr.
  They were an address with more than 20 fields, a form with more than 8 fields, a form whose
  token held a character outside ASCII, any request after the model file had gone, and any
  request while stderr could not be written. The first two now get 400, the third 403 and the
  fourth 503, and the last gets its page.
- A request that http.server could not read, or whose method it did not know, got http.server's
  own page. That page carried no content policy and repeated the request's text. Such a request
  now gets the console's own words, with the headers of every answer.
- A request with no HTTP version got a body with no status line and no header. It now gets 505
  with both.
- Of two `Host` headers, the console read the first. A request must now carry exactly one, as
  for `serve`.
- The console followed a symbolic link to the model file, which the store and `serve` refuse,
  and it did not check the model's schema version. It now opens the model as `serve` does.
- A page that could not be built put a traceback on the terminal, with the error's text as it
  was. That text can hold a name from the model, and a terminal obeys the control characters in
  it. The console now writes one line, escaped and cut.
- A model with an open `POST-IAM-002` or `POST-IAM-005` (a policy document that the export does
  not hold) read as "every source read in full". The console found the rules that mean "a part
  was not read" by the name of the attr that a rule tests, and these two rules test another
  attr. The set of rules is now written out in `ui/app.py`. A test holds that each posture rule
  with one `nonempty` condition is in that set or in the set of rules that say what was read.
- A `Content-Length` of `1_0` was read as 10. A length must now be digits only.

The console's listener is the one that `serve` has (slice 9b). The two share the class that
binds the address, the Host check, the read-only open of the model with the version checked
inside the read's transaction, the writer of the log, and the readers of `--port` and `--now`.
The mutants of that code name a test of each listener. Three things differ. The console answers
421 to a `Host` that is not its own, where `serve` answers 403. It gives pages, where `serve`
gives JSON. Its one POST needs the console's own `Origin` and a token in the form, where `serve`
needs a bearer token.

```
.venv/bin/python -m codeguardian ingest --db console.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam fixtures/chain/aws/iam.json --aws-buckets fixtures/chain/aws/s3-buckets.json \
  --aws-tags fixtures/chain/aws/s3-tags.json --k8s fixtures/chain/k8s/state.json --ai fixtures/chain/ai/inventory.json
.venv/bin/python -m codeguardian console --db console.db --now 2026-11-14T10:30:00Z --port 8787 2> console.log &
sleep 2
curl -s http://127.0.0.1:8787/ | grep -o '[0-9]* findings are open, from [0-9]* rules'
curl -s -D - -o /dev/null http://127.0.0.1:8787/findings | grep -i '^content-security-policy'
curl -s -o /dev/null -w '%{http_code}\n' -H "Host: evil.example:8787" http://127.0.0.1:8787/
curl -s -o /dev/null -w '%{http_code}\n' -d 'question=x' http://127.0.0.1:8787/ask
curl -s http://127.0.0.1:8787/ask | grep -o 'No model is set[^<]*'
kill $!; wait; cat console.log
```

The first command opens 4 findings. The first page says `4 findings are open, from 3 rules`.
The findings list carries the policy `default-src 'none'; style-src 'self'; img-src 'self';
form-action 'self'; base-uri 'none'; frame-ancestors 'none'`. The request with another `Host`
gets 421. The form that `curl` posts has no `Origin`, and gets 403. The page of the question box
says `No model is set for this console, so the question box sends nothing anywhere.` The log
holds the line that names the port, one line for each request (`GET / 200`, `GET /findings
200`, `GET / 421`, `POST /ask 403`, `GET /ask 200`), and `stopped`.

Choices that the review should judge:

- `--answers` stays from the preview, though the plan's line for the verb names `--port`, `--now`
  and `--provider` only. It replays recorded answers and sends nothing. The tests of the question
  box need it, and it cannot be given with `--provider`.
- `--port` takes what `serve` takes: 0, or 1024 to 65535. The plan says "a number `ask` and
  `forward` would take", and neither takes a port.
- `--provider` takes `anthropic` and `ollama`. It does not take `recorded`.
- With no provider the page of the question box shows no form. A form sent all the same, with
  the console's token, is answered with a page that says the question was sent nowhere.
- A question goes to the provider with the query language, as for `ask`. The page beside the
  box and the first line on stderr say where it goes and whether that is off this machine. The
  console prints no notice for each question, as `explain` does for each incident.
- The rules that mean "a part was not read" are a set in `ui/app.py`. The preview's own comment
  proposed a key in the rule files. A key would change the rule loader and every rule file, and
  the plan does not ask for it.
- The log leaves out the query of an address: the words of a filter and the ID of an entity
  stay out of it.
- The six methods that http.server names get 405 with an `Allow` header. Any other method gets
  501.
- The tests of hostile text use two models. One is a fixture model with the hostile text
  written by hand before every text that it holds from the environment, since no collector
  gives all of those at once. The other is read by the collectors from fixtures that name a
  bucket, a tag and a pod label in hostile text.
- The words of `ui/guide.py` were not read against each rule in this build. The plan gives that
  to the review. One new check holds that no next step tells the reader to take a check away.
  Seen and not changed: the next steps of `POST-IAM-002` and `POST-IAM-005` say to take the
  snapshot "with permission to read policy documents", and the build did not check that a
  missing permission is why a document is not in an export.

Measured on 2026-12-14 on the `v2/console-hardening` branch, in a cloud container (x86_64
Linux, Python 3.13.18), on the recorded fixtures. The "before" figures are from commit
`3e3a450` on the `v2/http-api` branch.

- 2036 tests pass and 1 is skipped (107 for v1, 1929 for v2). `tests/test_v2_console.py` held
  6 tests and holds 33, none parametrized. `tests/mutants.py` holds 2688 mutants in 4818
  mutant-test pairs. 170 mutants are new: 75 in the pages, 71 in the server, 9 in the escape, 9
  in the stylesheet, 4 in the guide's words, and 2 in the verb and the module. 212 pairs are
  new; 8 of them give a test of the console to an older mutant of the shared code. Seven
  mutants of slice 9b were anchored again, on the Host check and on the listener's name.
  Before: 2009 tests, 2518 mutants, 4606 pairs.
- Contrast, from the stylesheet's colours as an sRGB screen shows them: 26 pairs of a text and
  its ground and 26 pairs of a frame and its ground, in each theme. The lowest text pair is 5.41
  to 1 in the light theme and 4.59 to 1 in the dark theme (the critical mark, both times). The
  lowest frame pair is 3.19 to 1 in the light theme (a plain mark's frame on a row under the
  pointer) and 3.65 to 1 in the dark theme. Seven colours of the light theme and three of the
  dark theme lie a little outside sRGB; the measure cuts each part to the range of sRGB, as
  such a screen does.
- The wheel test (the CI job `package`) starts `codeguardian console` from the installed copy
  and reads its first page and its stylesheet. It passed in this container with the build
  backend downloaded against its hash.
- Not measured: a browser or a screen reader against the console; the pages as a browser lays
  them out; a question sent to a live provider.

A review on 2026-12-14 found four faults in slice 9d, words in 35 of the guide's 41 entries that
said more than their rule proves or named a step that would not close the finding, and 39
controls with no test. It fixed the faults, corrected the words and added a test for each
control.

- The console judged a source by the default refresh period, not by the period that the model
  keeps. Take a model with `ingest --stale-after aws.state=1h --stale-after k8s.state=6h`, read
  two hours after its snapshots. `findings` called AWS stale and Kubernetes ok. The console
  called AWS "ok" and "Read in full.", and Kubernetes stale. With a kept value that the option
  could not have set, which `findings` reads as stale, the first page said "Nothing is open.
  Every source was read in full". The console now takes the period from the model, as
  `findings` does, and the Sources table shows it.
- A model read at a time more than ten minutes before its snapshots was called "stale", with
  the words "older than its refresh period". `findings` calls such a source NOT CURRENT: when
  its facts held is not known. The console now has that state, "not current", with the words of
  `findings`, in the block at the top of a page, on the first page and in the Sources table.
  Its mark has a dashed frame, as every mark for "no answer" has.
- The first page said "Read in full." of a source where `findings` ends that source's line with
  "not evaluated:" and a list of what its collector does not read. The Entra ID collector
  writes seven such things on every snapshot, among them eligible role assignments and sign-in
  logs. With nothing open, the page said "Nothing is open. Every source was read in full". The
  first page now says "It ran. Not evaluated: 7 things that its collector does not read.", and
  such a list stops the clean result. The full picture marks the list "not evaluated".
- A page about an entity whose source is no collector and no record feed got no line at its top
  while every source was current and read in full. No health says whether such a fact holds
  now. The page now says so in the block at its top, whatever the sources say. No order of
  input that the collectors take reaches that state; the test writes it by hand.
- The review read each entry of `ui/guide.py` against its rule and the code that the rule runs.
  35 entries changed: 20 headlines, 29 reasons and 23 next steps. The main ones:
  - `POST-IAM-002` and `POST-IAM-005` said to take the snapshot "with permission to read policy
    documents". No permission is the cause. The export reads every policy in one call, and a
    call that is refused writes no export. A document is missing when its policy is not in the
    export's `Policies` list, or is not JSON.
  - The paths from a GitHub workflow said "an unchecked workflow" and "require a status check
    on the branch". Their rules open on any gate that is not closed, and a gate that was not
    evaluated is one. A gate closes only for the default branch with a required status check,
    or for an environment that requires a reviewer or deploys only from protected branches. A
    check on another branch closes nothing: the export does not read that branch's protection.
  - `PATH-EXPOSED-001` said to add a network policy. A policy that blocks all traffic from
    outside turns the finding into `PATH-EXPOSED-001-NP`. Only a change to the Service closes
    both.
  - Four entries spoke of a bucket that "nobody has classified" and said to tag it. Their rules
    open only when the tags could not be read. A bucket with no tag counts as not sensitive and
    opens nothing. The entries now say so, and name the one tag that the tool reads.
  - `POST-DEPLOY-001` and `POST-ENTRA-006` said to take a GitHub snapshot of the repository's
    owner. A model holds one owner. The rules also open on a trust that lets in any owner, and
    no snapshot closes that.
  - `POST-IAM-007` said that the trust policy could not be read. The rule also opens on a
    policy that was read and holds a statement the tool does not evaluate, such as a
    web-identity trust with no condition on the subject. A new snapshot does not close that.
  - `POST-DEPLOY-002` said to remove the dead trust statement. The rule names dead subject
    values one by one, and a statement can hold a live value beside a dead one.
  - Several entries said "admin" or "administrator of the tenant". The rule counts five
    directory roles as privileged, and two of them administer applications, not the tenant.
  Where a next step lets the export read more, it now says that this is a read, and a check in
  the guide's test holds that.
- The review made twenty small changes of its own to the server and the pages. Four made a test
  fail. Sixteen left every test green, and the build's own list named more such controls. 39
  now have a test and a mutant:
  - A line under "Not evaluated" stops "Nothing is open", and each such line is on the full
    picture.
  - A conflict makes its source read in part. One older than the last good snapshot does not.
  - An open coverage finding on an entity that no collector writes makes the model read in
    part. A resolved one changes nothing.
  - The line that the console prints at its start says where a question goes, with a host
    name escaped for the terminal.
  - The question box names a group whose members the last snapshot could not read, and a list
    of a repository that it could not read, as `ask` does. It puts rows that are no answer in
    a box.
  - A status or a rule that the console does not know is no filter. The words of a search, a
    question and a long name are cut. An empty question goes nowhere.
  - The marks "not evaluated", "not known" and "actor not resolved" stand where a page shows
    such a fact, and the first page says that an incident is open. An attr that a model lacks
    and that is not known is listed as absent.
  - A response plan says that nothing was run, and shows a step's caution before its commands.
    An action that the plan refuses is listed with the reason, and gets no command.
  - The escape leaves out an attribute with no value, joins a list of children, and cuts text
    that keeps its lines.
- One test of slice 9b failed when the whole suite ran under `PYTHONDONTWRITEBYTECODE=1` in a
  fresh copy: `test_only_get_is_served_and_no_request_changes_the_model_file`. Building the
  model left a connection open. The garbage collector closed it while the requests ran, and the
  close folded the write-ahead log into the model file. No request changed the file. The test
  now collects such a connection before it first reads the file.

- At the review's commit (x86_64, Linux, Python 3.12.3), 2045 tests pass and 1 is skipped (107
  for v1, 1938 for v2); 9 tests are new, and `tests/test_v2_console.py` holds 42.
  `tests/mutants.py` holds 2741 mutants in 4871 mutant-test pairs; 53 mutants and 53 pairs are
  new.
- Not measured: a browser or a screen reader against the console; a question sent to a live
  provider.

Slice 6m keeps a path finding open while its path fails only on what could not be read. Before
this slice, a path finding resolved whenever the walk of its rule no longer gave its path. The
walk also fails when a read fails: the tags of a bucket on the path could not be read, or a grant
of the role on the path was in a policy document that the export did not hold. Nothing was
fixed. In the second case nothing on the path said why it went; only `POST-IAM-002` on the role
named the document. The user chose on 2026-12-14 that such a finding stays open, with a note.

- When the walk no longer gives an open path finding, the pipeline walks the finding's stored
  path again, hop by hop. The finding resolves, as before, when an entity of the path is gone or
  when a hop fails on what was read: an edge that went, an edge that fails a test of the hop, a
  step the hop requires that finds nothing, or a test on an entity that a known value fails.
- The finding stays open when each hop that fails, fails only on what could not be read. That is
  a test of the rule on an entity whose value is not known (the test that `ask` uses to mark a
  row), or an edge that went from a role or user whose grants are not known: a policy document
  is not in the model, or a line is not evaluated. Every edge out of a role or user is
  `has_permission`, the resolver's reading of its policies, so the grant may be in what was not
  read. The test of the rule's start counts too: `PATH-ENTRA-001` and `PATH-ENTRA-004` test the
  owner's roles.
- The finding takes one note for each such entity. The note names the entity as slice 6h names
  it before its lines, then says what is not known in slice 6j's words, for example
  `"example-finance-records" (arn:aws:s3:::example-finance-records): not evaluated: sensitive not
  known in the model; the finding is kept open from the last time the rule could be evaluated`.
  The name and the ID are escaped as JSON and cut, so a name cannot add a line. The finding keeps
  the notes of the last walk that gave it, and its last-seen time stays that walk's time.
  `ingest` counts it neither opened nor resolved.
- When the walk gives the path again, the finding takes the notes of the new walk, and its
  last-seen time moves. When what is not known changes, the notes of this slice are replaced,
  not added to. A value that is not known never opens a path finding that was not open. A
  finding that a model written before this slice holds as resolved stays resolved until the walk
  gives its path again.
- The twin rules open beside the kept finding, as before: `PATH-AI-002` when a bucket's tags
  could not be read, and `PATH-ENTRA-004` when an application's roles are not known.
- Ten path rules can be kept this way, the `-NP` twins included: `PATH-AI-001`, `PATH-AI-002`,
  `PATH-DEPLOY-001`, `PATH-DEPLOY-002`, `PATH-ENTRA-001` to `PATH-ENTRA-004`, `PATH-AI-001-NP`
  and `PATH-AI-002-NP`. A test runs each of them through open, kept and resolved, once for each
  of its tests that can fail on what was not read (15 cases), and a second test fails if such a
  rule has no row.
- A Deny statement, a permissions boundary and an S3 Resource with a `*` at the end of an ARN
  field each leave a line that is not evaluated on the role, and such a line makes the role's
  grants not known. So a path whose grant was removed stays open while such a line is on the
  role, as `POST-IAM-001` does (slice 6j). A test holds this for a Deny statement. Slice 6o, in
  the queue, changes which lines count.
- No rule opens on a grant that is not known, so no `-NP` twin opens on a path that is kept for
  its grant. When a NetworkPolicy then denies the pod of such a path, the path finding resolves
  and nothing on the path is open. `POST-IAM-002` or `POST-IAM-003` on the role still names what
  was not read. This is a question for the user.
- The order in which change records arrive can decide the status. A CloudTrail record that
  attaches a policy whose document the model does not hold, at 10:10, and one that deletes the
  role's grant, at 10:20, keep the path open when they arrive in that order. When the 10:20
  record arrives first, the path resolves on what was read, and the late 10:10 record does not
  open it again: a value that is not known never opens a finding that is not open. `findings
  --history` replays the records in the order of their times and shows the path open, so the two
  disagree. Slice 6j's posture findings have the same case. This is a question for the user.

To see it, ingest the chain, then its AWS export with the tags of `example-finance-records`
answered `AccessDenied`, then the AWS export again:

```
C=fixtures/chain
.venv/bin/python -m codeguardian ingest --db paths.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $C/aws/iam-wide.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags.json \
  --k8s $C/k8s/state.json --ai $C/ai/inventory.json
.venv/bin/python -m codeguardian ingest --db paths.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --aws-iam $C/aws/iam-wide.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags-denied.json
.venv/bin/python -m codeguardian findings --db paths.db --now 2026-11-14T10:30:00Z
.venv/bin/python -m codeguardian ingest --db paths.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:05:00Z \
  --aws-iam $C/aws/iam-wide.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags.json
```

Measured on 2026-12-14 on the `v2/path-stays-open` branch, in a cloud container (x86_64 Linux,
Python 3.12.3), on the recorded fixtures. The "before" figures are from commit `71573c4` on the
`v2/console-hardening` branch, with the same fixtures.

- The first `ingest` opens 5 findings, as before. The second opens 2, `PATH-AI-002` and
  `POST-S3-001` on the bucket, and resolves none. Before, it also resolved `PATH-AI-001`.
  `findings` lists `PATH-AI-001` as open, with the note above, and with the first-seen and
  last-seen time 09:55. The third `ingest` opens none and resolves those two. Before, it also
  opened `PATH-AI-001` again.
- With the role's grant `reports-read` attached as a managed policy whose document the export
  does not hold, the second snapshot keeps `PATH-AI-001` open with the note
  `"sentinel-agent" (arn:aws:iam::111122223333:role/sentinel-agent): not evaluated:
  admin_wildcard not known in the model; ...`, and `POST-IAM-002` opens on the role. Before, the
  path resolved. The same grant removed from an export read whole resolves the path, as before.
  Tests hold both; no fixture file holds that export.
- Every other command block of this diary prints what it printed before this slice and exits with
  the same status: 35 blocks, run in order in one shell in a copy of the tree at each commit. The
  first block ran without its `bench` and mutation-run lines. The three blocks that call a real
  export and the block that builds the wheel were left out.
- 2082 tests pass and 1 is skipped (107 for v1, 1975 for v2). 37 test cases are new, in 17 tests
  in `tests/test_v2_path_open.py`. No older test changed: none read a path finding that resolved
  on what could not be read. `tests/mutants.py` holds 2772 mutants in 4970 mutant-test pairs; 31
  mutants and 99 pairs are new. Three older mutants change lines that this slice changed, and
  their anchors now read as those lines do. Before: 2045 tests, 2741 mutants, 4871 pairs.

A review on 2026-12-14 found one fault in slice 6m and one control with no test. It fixed the
fault and added a test for each.

- The pattern that knows the note of a kept path read a name and an ID of any length, and it
  took time that grew with the square of a note's length. Each note of a finding is read at
  every resolve and at every walk that keeps the finding. A line of a note can hold the export's
  text uncut, such as the `Effect` of a statement that is not understood. On the chain, with an
  `Effect` of 64,000 characters of ` (` on the role (an IAM export of about 130 KB), the
  `ingest` that resolves `PATH-AI-001` took 29 s; at `71573c4` it took 0.01 s. The pattern now
  reads no more than the words before a note can hold: 120 characters of name and 718 of ID.
  The same `ingest` takes 0.01 s, and a note of 100,000 characters is read in under 2 ms.
- A hop of a stored path held only on an edge of its own type, but no test held it. A service
  principal can own the application it represents, so two edges of different types join the
  two entities. A new test holds that the `represents` edge does not stand for a hop of `owns`
  that went.
- The review made ten small changes of its own to `paths.py` and `pipeline.py`. Eight made a
  test fail. Of the two that left every test green, one is the control above. The other writes
  a kept finding again at each walk that keeps it, which leaves the model the same.
- Inputs the fixtures do not hold: a tags export cut short, a bucket missing from the tags
  export, a tags entry or a role's policy list of the wrong type, and a role entry with no
  policy list each stop the AWS snapshot, so the path stays as the last snapshot left it. The
  same snapshot twice, and an older snapshot after the kept one, change nothing. A role name
  with a newline, ESC, HTML and a forged finding line gives one escaped note in `findings`, in
  its JSON and on the console's page.
- `plan` names no step for a path that is kept open on a grant that is not known, and does not
  say why. The guide names this as a limit, and it is a question for the user.

- At the review's commit (x86_64, Linux, Python 3.12.3), 2084 tests pass and 1 is skipped (107
  for v1, 1977 for v2); 2 tests are new. `tests/mutants.py` holds 2777 mutants in 4975
  mutant-test pairs; 5 mutants and 5 pairs are new, and two mutants of the pattern were moved
  with its line.

Slice 6n reads a policy variable in a Resource. IAM replaces `${aws:username}`,
`${aws:PrincipalTag/team}` and the like with a value from the request. Before this slice the
resolver read a variable as plain text. So a variable in or before a bucket's name reached no
bucket, and nothing said so. The user chose on 2026-12-14 that such a variable reads as the
widest value it can take.

- The build read AWS's page "IAM policy elements: Variables and tags" on 2026-12-14. It says
  three things that this slice follows. A variable is replaced only in a policy whose
  `Version` is `2012-10-17`; with no `Version`, or the older one, it is plain text. In a
  Resource, a variable is replaced only in the part of the ARN after the fifth colon. `${*}`,
  `${?}` and `${$}` stand for the characters `*`, `?` and `$`. The slice's entry asked
  for every variable in a Resource to read as `*`. The page says that the five fields before
  the name keep theirs, so here they are plain text.
- In a policy of Version `2012-10-17`, each variable after the fifth colon now reads as `*`.
  The grant is kept. The edge takes one line for each variable of each statement that reaches
  its bucket, as it takes one for a Condition: `policy variable '${aws:PrincipalTag/team}' in
  policy 'inline:team-read' statement 0 not evaluated: read as any value it can take`. The
  variable and the policy are quoted and cut to 200 characters, so a line break or an escape in
  them cannot add a line. A statement that reaches one bucket through more than five variables
  gives five such lines and one that counts the rest.
- A `*` takes any run of characters, `/` included, so
  `arn:aws:s3:::example-${aws:PrincipalTag/team}-records/*` reaches the objects of
  `example-finance-records`, and some objects of each other bucket whose name starts with
  `example-`: those whose key holds `-records/`.
- A variable ends at the first `}`. A default value, as in
  `${aws:PrincipalTag/team, 'company-wide'}`, is part of the variable. When a quote of a default
  is open at the first `}`, the variable runs to the `}` after the closing quote. A `${` with
  no `}` after it is plain text. The name is read once, from left to right.
- `${*}` and `${?}` match only the characters `*` and `?`, in a bucket's name or a key.
  `${$}` is `$`. None of the three is named on the edge.
- A `Version` that IAM does not know reads as `2012-10-17`, the wider reading. IAM refuses
  such a policy, so only an edited export can hold one.
- The role takes no line of its own, as for a Condition. So `POST-IAM-003` does not open on it.
  The edge's line goes on each path finding that passes the edge.
- Slice 8m's mark, for a `*` that ends a field before the name, reads the name part as its
  variables read. `arn:*:s3:::${aws:username}/x` is not marked in a policy of Version
  `2012-10-17`: its name part reads as `*/x`, which takes in every bucket and key already. In
  a policy of Version `2008-10-17` it is plain text, and it is marked.

To see it, ingest the chain with one more inline policy on the role `sentinel-agent`, then the
same export with every policy of Version `2008-10-17`:

```
C=fixtures/chain
.venv/bin/python - > vars-iam.json <<'EOF'
import json
iam = json.load(open("fixtures/chain/aws/iam.json"))
role = next(r for r in iam["RoleDetailList"] if r["RoleName"] == "sentinel-agent")
role["RolePolicyList"].append({"PolicyName": "team-read", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-${aws:PrincipalTag/team}-records/*"}]}})
print(json.dumps(iam))
EOF
.venv/bin/python -m codeguardian ingest --db vars.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam vars-iam.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags.json \
  --k8s $C/k8s/state.json --ai $C/ai/inventory.json
.venv/bin/python -m codeguardian findings --db vars.db --now 2026-11-14T10:30:00Z
sed 's/"2012-10-17"/"2008-10-17"/g' vars-iam.json > vars-iam-old.json
.venv/bin/python -m codeguardian ingest --db vars.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --aws-iam vars-iam-old.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags.json
```

Measured on 2026-12-14 on the `v2/policy-variables` branch, in a cloud container (x86_64 Linux,
Python 3.12.3 and 3.13.18), on the recorded fixtures. The "before" figures are from commit
`7f0ff9c` on `main`, with the same commands.

- The first `ingest` opens 5 findings. Before, it opened 4. The fifth is `PATH-AI-001`, from the
  internet to `example-finance-records`, with the line above as a note. The second `ingest`
  resolves it. Before, it resolved none, since nothing was open.
- Every other command block of this diary, and the README's first block, prints what it printed
  before this slice and exits with the same status: 37 blocks, run in order in one shell in a
  copy of the tree at each commit. The first block of the diary ran without its `bench` and
  mutation-run lines. The three blocks that call a real export and the block that builds the
  wheel were left out.
- Hostile input: a name part of a megabyte, of `${` with no `}` or of quotes that never close,
  reads in under 65 ms. A Resource of 20,000 variables resolves in 24 ms and gives 6 lines.
- 2096 tests pass and 1 is skipped (107 for v1, 1989 for v2). 12 tests are new, in
  `tests/test_v2_policy_variables.py`. No older test changed: no fixture holds a variable, and a
  test holds that. `tests/mutants.py` holds 2810 mutants in 5057 mutant-test pairs; 33 mutants
  and 82 pairs are new. Four older mutants of slice 8m change the line that this slice changed,
  and their anchors now read as that line does. Before: 2084 tests, 2777 mutants, 4975 pairs.
- Not measured: a policy with a variable in a real account.

A review on 2026-12-14 found one fault in slice 6n and three parts of the reader that no test
held. It fixed the fault and added a test or a case for each.

- A policy whose `Version` was `null` read as a policy with no `Version`. So a variable in it
  was plain text: no grant, and no line said why. IAM refuses a `Version` of `null`, as it
  refuses any `Version` it does not know, and this slice reads such a `Version` as
  `2012-10-17`. On the chain, with the probe's policy given `"Version": null`, the first
  `ingest` opened 4 findings and no `PATH-AI-001` at `f6e42ed`. It now opens 5, with
  `PATH-AI-001` and the variable's line. A policy with no `Version` still reads a variable as
  plain text.
- Three parts of the reader held with no test. Wildcards before a variable or between two stay
  wildcards. A Resource with four colons has no part after a fifth, so its variable is plain
  text. A default value whose quotes close inside the variable ends at the first `}`. A case of
  the first test now holds each, and a mutant breaks each.
- The review made twelve small changes of its own to `policy.py`. Nine made a test fail. The
  three that left every test green are the parts above.
- Inputs the fixtures do not hold: the same change record twice changes nothing, and a change
  record older than the snapshot is not applied. A variable and a policy name with a line
  break, ESC, U+202E, HTML and a forged finding line give one escaped line in `findings`, a
  `not_evaluated` mark in its JSON, and none of the console's 39 pages shows them unescaped. A
  variable in a GitHub trust's `sub` condition is plain text there too, but it does not read
  as safe: `POST-DEPLOY-001` opens, which says that who can take the role is not known.
- At the review's commit (x86_64, Linux, Python 3.12.3), 2097 tests pass and 1 is skipped (107
  for v1, 1990 for v2); 1 test is new. `tests/mutants.py` holds 2815 mutants in 5063
  mutant-test pairs; 5 mutants and 6 pairs are new. Five mutants of the slice break the two
  lines the fix changed, and their anchors moved with those lines.

Slice 10a reads a Google Cloud project. `codeguardian-export gcp --project ID` runs seven
`gcloud` calls: the project's describe and its allow policy, its service accounts, each
account's keys and allow policy, its buckets, and each bucket's allow policy. `ingest
--gcp-export DIR` reads the export, and `--gcp FILE --at TIME` reads one file. The source is
`gcp.state`. One model holds one project.

- Each call is matched whole against a list, argument by argument. `--format=json` is the
  last argument. The only other options are `--project=` and `--iam-account=`, each written
  with `=`, so a value is never an argument of its own. A project ID that does not fit
  Google's form stops the export. A service account's email or a bucket's name that does not
  fit is not sent, and that item shows as not evaluated.
- A key keeps its name, its type and its two times. The export asks for no key material and
  keeps none.
- The collector writes the project, each service account and each bucket. Every other member
  of a binding is a principal. A `has_role` edge joins a holder to a resource and lists the
  roles it holds there.
- A binding's condition is not evaluated. The grant counts, the edge names the condition, and
  a finding on the member or on the resource names the binding.
- A member in a form the collector does not read becomes no entity: a workforce or workload
  identity pool, a deleted principal, the older form of a GKE service account. The resource
  names the member with its role, and `POST-GCP-006` opens on the project.
- A bucket's policy, or a service account's keys or policy, that answered an error is not
  evaluated. The value read from it is not known. The grants the model last read on it stay,
  and an open finding on it stays open with a note.
- Six posture rules. `POST-GCP-001`: a service account holds a privileged role on the project.
  `POST-GCP-002` and `POST-GCP-003`: the project's policy, or a bucket's, grants a role to
  `allUsers` or `allAuthenticatedUsers`. `POST-GCP-004`: a service account has a user-managed
  key. `POST-GCP-005`: a service account that the project does not list, or a whole domain,
  holds a privileged role on the project. `POST-GCP-006`: a part of the project could not be
  read.
- Ten roles count as privileged, and only where the project's own policy binds them. The
  [operator guide](operator-guide.md#google-cloud) lists each with its reason.

Google's reference was read on 2026-12-14, before the code was written. It changed four things.

- The plan named two basic roles as privileged, Owner and Editor. The roles page names Admin
  (`roles/admin`) and Writer (`roles/writer`) as the basic roles, and calls Owner and Editor
  legacy basic roles. The list holds all four.
- Cloud Storage has three member forms of its own: `projectOwner:ID`, `projectEditor:ID` and
  `projectViewer:ID`. Each stands for the principals that hold that legacy basic role on the
  project. The collector reads each as a principal.
- `gcloud storage buckets get-iam-policy` needs `storage.buckets.get` beside
  `storage.buckets.getIamPolicy`.
- The page of the method that reads a service account's allow policy names no permission. The
  guide says so, and names the one that the other methods' names point to.

To see it, ingest the recorded project, then the same file with one bucket's policy an error:

```
G=fixtures/gcp
.venv/bin/python -m codeguardian ingest --db gcp.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --gcp $G/export.json
.venv/bin/python -m codeguardian findings --db gcp.db --now 2026-11-14T10:30:00Z
.venv/bin/python - > gcp-unread.json <<'EOF'
import json
data = json.load(open("fixtures/gcp/export.json"))
site = next(b for b in data["buckets"] if b["bucket"]["name"] == "example-public-site")
site["policy"] = {"Error": {"Code": "PERMISSION_DENIED", "Message": "the caller does not have permission"}}
print(json.dumps(data))
EOF
.venv/bin/python -m codeguardian ingest --db gcp.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --gcp gcp-unread.json
.venv/bin/python -m codeguardian findings --db gcp.db --now 2026-11-14T10:30:00Z
```

Measured on 2026-12-14 on the `v2/gcp` branch, in a cloud container (x86_64 Linux, Python
3.12.3), on the recorded fixtures. The fixtures are written by hand from Google's reference.
The export ran against a fake `gcloud` only. The "before" figures are from commit `19c5cca`.

- The first `ingest` opens 5 findings: `POST-GCP-001` and `POST-GCP-004` on the service account
  `deploy-bot`, `POST-GCP-002` on the project, `POST-GCP-003` on the bucket
  `example-public-site`, and `POST-GCP-005` on a service account of another project. The second
  `ingest` opens 1: `POST-GCP-006` on the project, which names the bucket and the code
  `PERMISSION_DENIED`. `POST-GCP-003` stays open, with the note that `public_roles` is not
  known.
- `findings` prints a sixth source line. On a model with no Google Cloud snapshot it reads
  `NEVER RUN`, so `findings --strict` exits 2 there, as it does for any source that never ran.
- Every older command block of this diary, and the README's first block, exits with the status
  it had before: 37 blocks, run in order in one shell in a copy of the tree at each commit. They
  print 24 lines that differ. 23 are that source line. The other is the first `forward` of
  slice 9c, which writes 10 lines, one for each of 6 sources; it wrote 9. The first block ran
  without its `bench` and mutation-run lines. The three blocks that call a real export and the
  block that builds the wheel were left out.
- Input of another shape: the fixture was sent to the collector 1,875 times, each time with one
  value replaced by a value of another type or removed. The collector refused 1,297 files and
  applied 578. None ended in a traceback, and none left a list of another type in the model.
- Hostile and large input: each pattern the slice adds reads 10,000 characters in under 1 ms.
  A project of 2,000 service accounts, 2,000 buckets and 2,000 bindings of 50 members each is
  ingested in under 1 s. With a line break, ESC, U+009B, U+202E, HTML and a forged finding
  line in every free-text field, `findings` prints no raw control character and no forged
  line, and none of the console's 32 pages shows the text unescaped.
- 2177 tests pass and 1 is skipped (107 for v1, 2070 for v2). 32 tests are new, in
  `tests/test_v2_gcp.py`. Nine cases are new in four older parametrized tests. Twelve older
  test files changed: each lists the sources, counts them, or builds a model with every source
  current, and now holds six. `tests/mutants.py` holds 3020 mutants in 5353 mutant-test pairs;
  205 mutants and 290 pairs are new. Six older mutants change a line that this slice changed
  (the help of `ingest`, and the count of rules in the README and the changelog), and their
  anchors now read as those lines do. Before: 2097 tests, 2815 mutants, 5063 pairs.
- The CI test job may now run for 120 minutes. The limit was 90, and one run of slice 6n took
  84.
- Not measured: the export on a real project, the least privilege it needs, and the text of a
  real `gcloud` error. Two readings rest on what `gcloud` prints and were not checked on real
  output: an account with no `disabled` field is not disabled, and a bucket with no `labels`
  field has no labels. Google's page on bucket labels shows `null` for a bucket with none.

A review on 2026-12-15 found four faults in slice 10a and eleven parts of it that no test held.
It fixed the faults and added a test or a case for each part. One gap is open and waits for a
choice: what `ask` says about a policy that could not be read.

- A grant that the model kept could stop every later snapshot. A service account held a role
  on a bucket. The account left the project, and the bucket's policy could not be read. The
  model kept the grant, and its holder was gone. The next snapshot that could not read the
  policy ended in a `TypeError`, and so did each one after it, while the source read `ok`. A
  kept grant now stays only while its holder does: a service account that the project still
  lists, or a principal. Each end of a kept grant also still names the grant's condition.
  Before, a bucket whose policy could not be read again named none.
- A policy read as version 1 does not show its conditions. IAM writes a binding with a
  condition there under the role `ROLE_withcond_HASH`, and a gcloud older than 263.0.0 reads
  that version (Google's page on `withcond`, read on 2026-12-15). The collector read such a
  role as another role. `roles/owner_withcond_2b17cc25d2cd9e2c54d8` on a service account
  opened no `POST-GCP-001`, and no line said why. The collector now reads it as `roles/owner`
  with a condition that was not shown: the grant counts, and the finding names the binding.
- An email or a bucket name with half a character in it stopped `ingest` with a
  `UnicodeEncodeError`, and the source read `ok`. A JSON escape such as `\ud800` gives half a
  character, and the name is part of an entity's ID. The collector now refuses such a file
  whole, as it refuses a file of another shape.
- The export gave each command the terminal as its input. It captures what a command prints,
  so a question that a CLI asked would not be seen, and the next key pressed would be its
  answer. Google's page on scripting gcloud says that some commands prompt for a confirmation
  or for more input. Every command of every export now reads the end of input. This was not
  measured on a real gcloud: a test holds it with a program that records what it reads.
- The review made 30 small changes of its own, to the slice's code and to its own fixes.
  Fourteen made a test fail. Sixteen left every test green. Thirteen of those showed the
  eleven parts. A binding with no members binds nobody. An edge's conditions stand in one
  order. A member's address and a domain have a longest length. A host that only looks like
  `gserviceaccount.com` is not sent. The export keeps a condition that is not an object. A key
  list with an entry that is not an object is that account's error. A status in small letters
  is no status. A role with a space beside it is not the role. The label's key is read as it
  is written. A disabled flag that is not read is cut. Each type has its domain. Two more
  showed parts of the review's own fixes: the role of a version 1 binding ends at the first
  mark, and the line of a kept grant goes to its two ends and to no other entity. A case
  holds each now, and a mutant breaks each. The last change wrote the export's files early
  and again at the end. No input can show it: no call about one item stops the export.
- Inputs the fixtures do not hold. The fixture was sent 6,250 times with one value replaced by
  one of 24 odd values or removed: as the second snapshot of a model that held the fixture, and
  as the first of an empty one. A snapshot in which every item answered an error followed each.
  Twelve runs ended in a traceback, all for half a character in an email or a bucket name. After
  the fix none does. A file cut short, a file that is not UTF-8 and one nested too deep each
  end in `collector failed` and exit 2, with no traceback. With a line break, ESC, U+009B,
  U+202E, HTML and a forged finding line as a bucket's name and in an account's email,
  `findings`, its JSON and the console's 37 pages show no raw control character and no forged
  line.
- Open: `ask` does not say when a walk passes a bucket or a service account whose policy
  could not be read. On a project whose bucket answered `PERMISSION_DENIED` on its first read,
  `ask` for the principals with a role on that bucket prints `no rows` and exits 0. `findings`
  names the bucket under `POST-GCP-006`. The operator guide's known limits say so.
- At the review's commit (x86_64, Linux, Python 3.12.3), 2184 tests pass and 1 is skipped (107
  for v1, 2077 for v2); 5 tests and 2 cases of the malformed-file test are new.
  `tests/mutants.py` holds 3053 mutants in 5390 mutant-test pairs; 33 mutants and 37 pairs are
  new. Five mutants of the slice break lines that the fixes changed, and their anchors moved
  with those lines.

Slice 6o keeps apart the lines of a role's `not_evaluated` that can hide a grant of every action
from those that cannot. Before this slice every line counted (slice 2g). So `POST-IAM-001` and
`POST-IAM-004` stayed open, with slice 6j's note, after the grant of every action went, while the
role or user had a Deny statement, a permissions boundary, or an S3 Resource whose `*` may expand
past the colon (slice 8m). `ask` marked such a role for `admin_wildcard`. The user chose on
2026-12-14 that these three lines no longer count.

- The build read AWS's pages on policy evaluation logic, on permissions boundaries and on the
  Resource element on 2026-12-15. None of the three can add an action. "An explicit deny
  overrides an explicit allow." A boundary "limits the user's permissions but does not provide
  permissions on its own": the effective permissions are "the intersection" of the two. A `*`
  that ends a field "can expand to match beyond the colon boundaries", so it widens which
  resources a Resource names; `admin_wildcard` reads only a Resource of `*`, and no Resource
  that the resolver marks so matches every ARN.
- The resolver gives the role's other lines in a set of their own as it writes them. The
  collector writes them, with the lines of a list kept from an earlier read and of a change
  record that cannot be ordered, in a new attr, `admin_not_evaluated`. `admin_wildcard` reads
  that attr and `unknown_policy_documents`. `not_evaluated` keeps every line, so `POST-IAM-003`
  and `POST-IAM-006` name each line as before.
- A line is placed by the part of the policy it comes from, not by its words. A policy named
  `Deny statements not subtracted: ...` gives a `NotAction` line that still counts.
- A model written before this slice holds no `admin_not_evaluated`. Its roles and users read
  every line, as before, until the next AWS snapshot writes the attr.
- A path finding that slice 6m keeps open while its role's grants are not known reads the same
  test. So a path whose grant was removed now resolves while only one of the three lines is on
  the role. An S3 Resource past the colon may still reach some objects of the path's bucket,
  those whose key holds a `:`. `POST-IAM-003` names it, and the operator guide says so.

To see it, ingest the wide IAM export with a Deny statement on `deployer`, then the same export
with `AdministratorAccess` detached:

```
C=fixtures/chain
.venv/bin/python - <<'PY'
import json
iam = json.load(open("fixtures/chain/aws/iam-wide.json"))
role = next(r for r in iam["RoleDetailList"] if r["RoleName"] == "deployer")
role["RolePolicyList"].append({"PolicyName": "deny-delete", "PolicyDocument": {"Version": "2012-10-17",
    "Statement": [{"Effect": "Deny", "Action": "iam:DeleteRole", "Resource": "*"}]}})
json.dump(iam, open("deny-iam.json", "w"))
role["AttachedManagedPolicies"] = []
json.dump(iam, open("deny-iam-later.json", "w"))
PY
.venv/bin/python -m codeguardian ingest --db deny.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam deny-iam.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags.json
.venv/bin/python -m codeguardian ingest --db deny.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --aws-iam deny-iam-later.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags.json
.venv/bin/python -m codeguardian findings --db deny.db --now 2026-11-14T10:30:00Z | grep -A3 'POST-IAM-00[13]'
```

Measured on 2026-12-15 on the `v2/grant-lines-apart` branch, in a cloud container (x86_64 Linux,
Python 3.13.18 and 3.12.3), on the recorded fixtures. The "before" figures are from commit
`6bb1ec7`, the branch's base, with the same commands.

- The first `ingest` opens `POST-IAM-001` and `POST-IAM-003` on `deployer`, before and after.
  The second resolves `POST-IAM-001`: it prints `opened 0, resolved 1 findings`. Before, it
  printed `opened 0, resolved 0 findings`, and `POST-IAM-001` stayed open with the note
  `not evaluated: admin_wildcard not known in the model; ...`. `POST-IAM-003` stays open, with
  the note `Deny statements not subtracted: inline:deny-delete statement 0`, before and after.
- Every other command block of this diary, and the README's replay block, prints what it printed
  before this slice and exits with the same status: 39 blocks, run in order in one shell in a
  copy of the tree at each commit. The first block ran without its `bench` and mutation-run
  lines. The three blocks that call a real export and the block that builds the wheel were left
  out.
- Hostile input: a policy named `Deny statements not subtracted: inline:x statement 0` whose
  statement uses `NotAction` keeps `POST-IAM-001` open after the grant goes. Its line starts with
  `inline:Deny statements not subtracted: `, and it counts, since the resolver places a line by
  the code that writes it.
- 2188 tests pass and 1 is skipped (107 for v1, 2081 for v2). 9 tests are new, in
  `tests/test_v2_grant_lines.py`. Five older tests held the old reading and moved there, turned
  round: slice 6j's three cases, slice 6m's Deny test and slice 2g's `[boundary]` case. Slice
  8m's test of the mark now holds `admin_wildcard` known for a user whose only line is the mark,
  and the schema-version test takes the new attr off a new model's rows. `tests/mutants.py`
  holds 3066 mutants in 5432 mutant-test pairs; 13 mutants are new. One mutant of slice 8m
  turned round with its test, and the anchors of seven older mutants moved with the lines they
  name. Before: 2184 tests, 3053 mutants, 5390 pairs.
- Not measured: a role with a Deny statement or a boundary in a real account.

A review on 2026-12-15 found one fault in slice 6o and three parts of it that no test held. It
fixed the fault and added a test or a case for each part. The build's choices stand.

- A model written before the slice could answer that a role has no line that may hide a grant.
  Such a model holds no `admin_not_evaluated` until its next AWS snapshot, and `ask` read the
  missing attr as an empty list. A query for the roles whose list is empty listed every role and
  exited 0. A query for the roles whose list is not empty printed `no rows` and exited 0. The same
  model reads `admin_wildcard` as not known on a role with such a line. The attr now reads as not
  known while it is missing, as slice 6k's `github_trust_dead` does: `ask` marks each such row
  and exits 2.
- Three parts had no test. A role or user written before the slice takes the attr at its next
  snapshot, also when nothing else about it changed. A user list kept from an earlier read still
  makes a user's grant not known; the test held only a kept group list. A Deny statement
  written with `NotAction`, as a guard on regions is, is still a Deny. A test or a case holds
  each, and a mutant breaks each.
- The review made 14 small changes of its own to the slice's code, and ran every test on each.
  Six made a test fail. Three showed the parts above. Two showed that no test held the attr in
  the words a query can name; the fault's test now holds both. Three left every test green, and
  no input can show them: the attr left out of what the collector keeps from the last snapshot,
  for roles, for users, or for both. The collector writes the attr again in the same snapshot,
  and its one caller does not read what changed.
- Inputs the fixtures do not hold. A Deny statement with `NotAction`, with `NotResource`, or with
  an Action that is not a string lets `POST-IAM-001` resolve when the grant goes. An Effect of
  `deny` in small letters keeps it open: the resolver does not read that Effect, so its line may
  hide a grant.
  A policy named with a line break, ESC, U+009B, U+202E, HTML and a forged finding line, on a
  role with all four kinds of line: `findings`, its JSON and the console's 16 pages show no raw
  control character and no forged line.
- At the review's commit (x86_64 Linux, Python 3.12.3, on the recorded fixtures), 2192 tests pass
  and 1 is skipped (107 for v1, 2085 for v2); 2 tests and 2 cases of the unknown-attr test are
  new. `tests/mutants.py` holds 3073 mutants in 5442 mutant-test pairs; 7 mutants and 10 pairs
  are new.

Slice 10b is the rework of slice 10a that its review asked for. The user chose it on 2026-12-15.
It changes three things: what `ask` says when a Google Cloud allow policy could not be read, the
list of privileged roles, and what the tool reads of a key.

- A grant is a `has_role` edge from its holder to the resource whose policy binds it. When the
  policy of a bucket or of a service account answers an error, the model holds none of its
  grants, or only the ones it kept from an earlier read. No row of a walk says so. Before this
  slice `ask` printed `no rows`, or the kept rows, and exited 0.
- The collector now marks each bucket and each service account: `policy_unread` is true when
  the last snapshot could not read its own allow policy, and false when it read it. A later
  snapshot that reads the policy sets the mark to false. The project's own policy has no mark,
  since a file without it is refused.
- For a question that walks `has_role`, or that can reach a `gcp_principal`, `ask` names each
  bucket and each service account whose mark is not false, and exits 2. The filter does not
  narrow the note, and nor does the type of resource the walk ends at. The note says that the
  answer may leave out who holds a role on the resource, and may list a grant kept from an
  earlier read. A row reached through a kept grant has no mark of its own.
- A bucket or a service account with no mark was written before this slice. `ask` names it too,
  with other words: whether its policy was read is not known. A filter on the mark neither
  matches nor drops such an entity.
- The console's question box and the MCP server's `ask` run the same code and give the same
  note. The HTTP API answers no question. Its findings name each such policy under
  `POST-GCP-006`, as before.
- Fourteen roles count as privileged; ten did. The user chose three:
  `roles/iam.workloadIdentityUser`, `roles/resourcemanager.organizationAdmin` and
  `roles/resourcemanager.folderAdmin`. The build read Google's role pages of IAM and Resource
  Manager on 2026-12-15. The page of `roles/iam.serviceAccountAdmin` lists
  `iam.serviceAccounts.setIamPolicy`, so that role joined the list as the fourth. The page
  gives a folder as the lowest resource on which Folder Admin can be granted, so a project's
  own policy may never hold it. It counts if one does.
- The export keeps each key's `disabled` flag. A disabled user-managed key still opens
  `POST-GCP-004`, since it can be enabled again, and the note says of each key whether it is
  live or disabled. The export writes the flag on every key, and writes `false` where gcloud
  gave none. A file of an export made before this slice has no flag: the note then says that
  it is not known, and the key still counts. The fixture's keys now carry the flag, and its
  `deploy-bot` account has a second user-managed key, which is disabled.

To see it, take a first snapshot in which the policies of two buckets answer an error, and ask
the two questions of the review. Then take the same file as the second snapshot of a model that
read the project whole:

```
G=fixtures/gcp
.venv/bin/python - <<'PY'
import json
data = json.load(open("fixtures/gcp/export.json"))
denied = {"Error": {"Code": "PERMISSION_DENIED", "Message": "the caller does not have permission"}}
for b in data["buckets"]:
    if b["bucket"]["name"] in ("example-scratch", "example-public-site"):
        b["policy"] = denied
json.dump(data, open("gcp-denied.json", "w"))
PY
.venv/bin/python -m codeguardian ingest --db gcp-denied.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --gcp gcp-denied.json
.venv/bin/python -m codeguardian ask --db gcp-denied.db --now 2026-11-14T10:30:00Z --provider recorded \
  --question "who holds a role on example-scratch?" --answer $G/ask-scratch-holders.json; echo "exit $?"
.venv/bin/python -m codeguardian ask --db gcp-denied.db --now 2026-11-14T10:30:00Z --provider recorded \
  --question "which buckets are open to everyone?" --answer $G/ask-open-buckets.json; echo "exit $?"
.venv/bin/python -m codeguardian ingest --db gcp-kept.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --gcp $G/export.json
.venv/bin/python -m codeguardian ingest --db gcp-kept.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --gcp gcp-denied.json
.venv/bin/python -m codeguardian ask --db gcp-kept.db --now 2026-11-14T10:30:00Z --provider recorded \
  --question "which buckets are open to everyone?" --answer $G/ask-open-buckets.json; echo "exit $?"
.venv/bin/python -m codeguardian findings --db gcp-kept.db --now 2026-11-14T10:30:00Z | grep 'managed key'
```

Measured on 2026-12-15 on the `v2/gcp-unread-policy` branch, in a cloud container (x86_64 Linux,
Python 3.13.18 and 3.12.3), on the recorded fixtures. The fixtures are written by hand from
Google's reference. The "before" figures are from commit `2916543`, the branch's base, with the
same commands and the two answer files.

- On the first model each question prints a note for each of the two buckets, then `no rows`,
  and exits 2. Before, each printed `no rows` and exited 0. On the second model the question
  lists `example-public-site`, which it reaches through a grant kept from the first read, under
  the same two notes, and exits 2. Before, it listed that row and exited 0.
- `findings` prints two lines for the keys of `deploy-bot`: `example-user-key-1` with `(live)`
  and `example-user-key-2` with `(disabled; it can be enabled again)`. Before, it printed one
  line with no word on the key's state: the fixture held one user-managed key.
- Every other command block of this diary, and the README's replay block, exits with the status
  it had before: 40 blocks, run in order in one shell in a copy of the tree at each commit. 39
  print what they printed before. Slice 10a's block prints 4 lines that differ: each of its two
  `findings` listings gives the first key of `deploy-bot` with `(live)`, and one more line for
  the second key. The first block ran without its `bench` and mutation-run lines. The three
  blocks that call a real export and the block that builds the wheel were left out.
- 2209 tests pass and 1 is skipped (107 for v1, 2102 for v2). 15 tests are new, in
  `tests/test_v2_gcp_unread.py`, and 2 cases of the unknown-attr test. Six tests of
  `tests/test_v2_gcp.py` changed with the code: the fixture's key notes, the list of privileged
  roles, the lines of keys with no flag, a hostile key name, the table of values that may not
  be known, and the guide's table of roles. `tests/mutants.py` holds 3125 mutants in 5558
  mutant-test pairs; 52 mutants and 116 pairs are new. The anchors of two mutants of slice 10a
  moved with the export's lines. Before: 2192 tests, 3073 mutants, 5442 pairs.
- Open: a filter on `conditions` reads a policy that could not be read as one with no
  condition. On a first read in which the policy of `example-finance-ledger` answered an error,
  `ask` for the buckets whose `conditions` list is empty lists that bucket and exits 0, and the
  same question about service accounts lists `reports`, the member of its binding. The same
  filter on `public_roles` marks the bucket and exits 2. This is older than the slice. The
  operator guide's known limits say so.
- Not measured: a real project. Whether a real gcloud leaves `disabled` out of a key that is not
  disabled is not known; the export writes `false` then. Whether IAM lets a project's policy
  bind Folder Admin was not tried. The note names every resource that was not read, so on a
  project where one bucket always answers 403, every question about grants exits 2.

A review on 2026-12-15 found one fault in slice 10b, four parts of it that no test held, and two
places where the words said less than the code. It fixed each. The build's choices stand.

- A policy part that named an error and bindings too was read as a policy. The collector takes
  a part for an error only when `Error` is its one key. So a bucket whose part was
  `{"Error": {...}, "bindings": []}` got `policy_unread` false and an empty `public_roles`, and
  `POST-GCP-006` stayed closed. The export never writes such a part: it writes an error alone.
  The collector now refuses the file, as it already refused that shape of a key list.
- No test held where the note of a policy stands among the other notes. `ask` prints the notes
  of the sources first, then of the policies, then of the groups, then of the lists, and the
  console's question box gives the same lines. Three changes of the review moved the note and
  left every test green. One test now builds one model with all four kinds of note and holds
  the order in both.
- Three smaller parts had no test. The console's entity page shows the mark as `true` or
  `false`, and shows `absent`, `not known` for an entity written before the slice. The
  console's words for `POST-GCP-004` say that a key's state may be not known. The guide's
  sentence on a filter on `conditions` says that `ask` exits 0 there; a test now holds the
  sentence and what `ask` does.
- The MCP tool's description lists the cases that set `isError`. It left out a policy that
  could not be read, and names it now.
- `live` means only that the key's flag is false. The note gives the key's two times and does
  not compare them with the time of the snapshot, and it does not look at the account's own
  flag. A key that ended in 2020, on a disabled account, is called live. The guide's known
  limits say so now, and a test holds it.
- One gap is older than the slice and needs a choice. A policy that was read may bind a role to
  a member of a form the collector does not read, such as a workload identity pool or a deleted
  principal. The collector writes no grant for that member. With `roles/storage.admin` bound to
  a pool on `example-scratch`, `ask` for who holds a role on that bucket prints `no rows` and
  exits 0 with no note: the mark is false, since the policy was read. `findings` names the
  member and its role under `POST-GCP-006`. The guide's known limits say so, and a test holds
  what the tool does until the choice is made.
- The review made 14 small changes of its own to the slice's code and documents, and ran every
  test on each. Nine made a test fail. Five left every test green: the three that moved the
  note, one that cut the console's words for a key with no flag, and one that changed the exit
  status in the guide's sentence on `conditions`. A test fails on each of the five now.
- Inputs the fixtures do not hold. A model written at the branch's base and read by this code:
  `ask` names all three buckets and all three service accounts as not known and exits 2, and
  the next snapshot writes the marks. A snapshot that reads a policy, two that do not, and one
  that does: the mark ends false. An older snapshot that arrives after a newer one is refused,
  and the mark stays. A service account's email with a line break and ESC, with 400 capital
  letters, or with colons and the words of another entity's ID: one note each, and no raw
  control character. Eleven odd key lists through the fake `gcloud`, among them a `null` flag, a
  flag of `1.0`, a nested flag, hostile text in every field, 2,000 keys and one key twice: no
  traceback, and no flag but `true` or `false` reads as live or disabled. 3,600 files, each the
  fixture with one or two values changed to one of 27 odd values: 1,020 were applied and 2,580
  refused. None ended in a traceback, printed a raw control character, or gave `ask` exit 0
  over a part that holds an error.
- The review read the role pages again (docs.cloud.google.com, 2026-12-15, each role twice).
  Each description is as the build gave it. Each page lists the permission the build names:
  `iam.serviceAccounts.getAccessToken` and `getOpenIdToken` for Workload Identity User,
  `resourcemanager.projects.setIamPolicy` for Organization Administrator and for Folder Admin,
  and `iam.serviceAccounts.setIamPolicy` for Service Account Admin.
- At the review's commit (x86_64 Linux, Python 3.12.3, on the recorded fixtures), 2217 tests
  pass and 1 is skipped (107 for v1, 2110 for v2); 5 tests and 3 cases of the malformed-snapshot
  test are new. `tests/mutants.py` holds 3135 mutants in 5574 mutant-test pairs; 10 mutants and
  16 pairs are new.

Slice 8n reads a model that already holds an IAM change record dated later than the clock.
Slice 8b skips such a record when it arrives, but a model can hold one from before: one written
before slice 8b, or under a clock that read late. The change is newer than every honest snapshot, so the
AWS collector applies it again over each, and every source line read `ok`. The user chose on
2026-12-14 that `aws.state` then reads `NOT CURRENT`, as for a snapshot so dated.

- While the model holds an applied change record dated more than 10 minutes later than the
  clock, `aws.state` reads `NOT CURRENT` and names the record's time, in the words slice 8b uses
  for a snapshot. Its facts, and the edges that records wrote (source `aws.cloudtrail`), count as
  stale. `ask` on a question that rests on them, `findings --strict` and `ingest` of an AWS
  snapshot exit 2. `reach`, and `ask` on a question about pods, exit as before.
- One method of the store decides: `Store.change_later_than_now`. The text, the JSON, the console
  and the test for a stale fact all read it.
- Only an applied record counts. A record held for a role the model lacks counts once a snapshot
  brings the role and the record applies. A record that could not be ordered applies nothing: it
  marks its role as not evaluated, and the source stays current. The operator guide's known
  limits say so.
- Nothing in the model is rewritten. From 10 minutes before the record's time, the source reads
  as it did.
- The line comes after a failed run and after a snapshot dated later than now, and before
  `STALE`.
- `findings --format json` gives each source a new field, `change_later_than_now`: the record's
  time, or null. The state is `later_than_now`, as for a snapshot. A field added keeps the schema
  `codeguardian.findings/1`; `forward` and `serve` give the field too.
- A record time that is not in the form the code writes can only come from a file edited by hand.
  When that record held is not known, so it counts. The line shows the time escaped.

To see it, ingest the chain's AWS export, apply the chain's `DeleteRolePolicy` dated 2099 under a
clock that reads 2099, then ingest an honest AWS export under the right clock:

```
C=fixtures/chain
grep DeleteRolePolicy $C/events/chain.ndjson | sed 's/"eventTime":"[^"]*"/"eventTime":"2099-01-01T00:00:00Z"/' \
  > future-delete.ndjson
.venv/bin/python -m codeguardian ingest --db future.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $C/aws/iam-wide.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags.json
.venv/bin/python -m codeguardian watch --db future.db --now 2099-01-01T00:05:00Z --input future-delete.ndjson
.venv/bin/python -m codeguardian ingest --db future.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:20:00Z \
  --aws-iam $C/aws/iam-wide.json --aws-buckets $C/aws/s3-buckets.json --aws-tags $C/aws/s3-tags.json
echo "exit $?"
.venv/bin/python -m codeguardian findings --db future.db --now 2026-11-14T10:30:00Z | grep 'source aws.state'
```

Measured on 2026-12-15 on the `v2/future-change-record` branch, in a cloud container (x86_64
Linux, Python 3.12.3), on the recorded fixtures. The "before" figures are from commit `e24dd5b`,
the branch's base, with the same commands.

- The second `ingest` prints the `NOT CURRENT` line as a note, then `note: aws.state was applied,
  but its facts may not hold now`, and exits 2. `findings` prints the same line for `aws.state`.
  Before, the second `ingest` printed `opened 0, resolved 0 findings` and exited 0, and
  `findings` printed `source aws.state: ok, last good run 2026-11-14T10:20:00.000000Z`. The role
  `sentinel-agent` lacks `reports-read` before and after: nothing is rewritten.
- Every other command block of this diary, and the README's replay block, prints what it printed
  before this slice and exits with the same status: 41 blocks, run in order in one shell in a
  copy of the tree at each commit. The first block ran without its `bench` and mutation-run
  lines. The three blocks that call a real export and the block that builds the wheel were left
  out.
- 2230 tests pass and 1 is skipped (107 for v1, 2123 for v2). 13 tests are new, in
  `tests/test_v2_future_change.py`. Four older tests changed with the slice: the console's
  summary of a source dated later than now, the list of a forwarded source line's fields, the
  rebuild of the text from the JSON, and the guide's count of its ten-minute margin.
  `tests/mutants.py` holds 3172 mutants in 5635 mutant-test pairs; 37 mutants and 61 pairs are
  new, and the anchors of eight older mutants moved with the lines they name. Before: 2217
  tests, 3135 mutants, 5574 pairs.
- Not measured: a model from a real account that holds such a record.

A review on 2026-12-15 found three faults in slice 8n and four parts of it that no test held. It
fixed each. The build's choices stand.

- The new check made `ingest` slow on a model with a long journal. The test for a stale fact
  asks the store once for each fact, and each ask read the whole journal of change records,
  which `prune` keeps whole. On the synthetic estate at one tenth of its size (generated data,
  seed 7, one run each, x86_64 Linux, Python 3.12.3), with 100,000 applied records in the
  journal, `ingest` of the second day took 34.6 s; at the branch's base it took 1.0 s. The store now reads the journal once for each state of it: a write to the
  journal on the same connection, a commit by another connection, or another clock starts a new
  read. The same `ingest` takes 1.1 s. A test counts the reads, and holds that each kind of
  change is read again.
- A time in the form the code writes that is no time, such as `2026-02-30`, hour 24 or year
  0000, counted only when it sorted after every other time. When it sorted before the honest
  records, `aws.state` read `ok` and `findings --strict` exited 0. The build's notes say that such a time
  counts. The store now finds one wherever it sorts. It parses only the times whose day is past
  the 28th or whose year, month, hour, minute or second is out of range, so the cost stays small.
- A value that is not text, a BLOB in a file edited by hand, ended `findings --format json` in
  a traceback, and the text line showed it in Python's form for bytes. SQLite 3.53's GLOB
  matches a BLOB by its bytes; 3.45's does not. So under a newer SQLite, the build took a BLOB
  that spells a time for the newest record. Every reader now gets such a value as SQLite quotes
  it (`X'...'`), and it counts. A test holds both kinds of GLOB.
- Four parts had no test: an odd time on a record that was not applied does not count; of two
  odd times, the one that sorts last is named; the console names a snapshot dated later than now
  before the record, as `findings` does; and the line and the console cut a long time to 64
  characters. A test holds each now.
- The review made 11 small changes of its own to the slice's code and ran every test on each.
  Six made a test fail. Five left every test green, one or two for each of the four parts above.
- Inputs the fixtures do not hold. A time that holds `<script>`, markdown, a link and the words of
  an instruction: the console pages show it escaped. An odd time on a record that waits for its
  role, could not be ordered, was superseded or is older than the model: the source stays
  current, as for a time in the right form.
  The same record twice is a duplicate and changes nothing.
- At the review's commit (x86_64 Linux, Python 3.12.3, on the recorded fixtures), 2236 tests
  pass and 1 is skipped (107 for v1, 2129 for v2); 6 tests are new. `tests/mutants.py` holds
  3196 mutants in 5659 mutant-test pairs; 24 mutants and 24 pairs are new, and the anchors of
  five of the slice's mutants moved with the lines they name.

Slice 6p settles how the two Entra ID owner rules read an owner whose own roles are not known,
and drops one case. The user chose on 2026-12-14 that `PATH-ENTRA-001` and `PATH-ENTRA-004` keep
their rule for such an owner, with a note that says why, and that an application's own service
principal is not taken as an owner of it.

- An owner whose privileged roles are not known still opens either rule, as an owner that holds
  none. The finding now names the owner and each mark of its `roles_unread`, such as `"Bob"
  (...b2): its privileged roles are not known; roles_unread names unread role-holding group`.
  Before, an owner marked only because a role-holding group's members could not be read had no
  line of its own, and nothing on the finding said why.
- A service principal that owns the application it represents opens neither rule. It signs in as
  that application already, so the ownership gives it no role. The `owns` hop of both rules names
  the `represents` edge in a new hop key, `unless_edge`: the walk does not enter an entity that
  such an edge joins to the entity it leaves. The rule loader refuses any other form of the key.
  Both rules are now version 2.
- Only an edge in the model counts. A service principal whose `appId` could not be read is joined
  to no application. Whether it is the application's own is then not known, and the path opens as
  before.
- An open finding from such a service principal, written before this slice, resolves at the next
  evaluation, even while a value on its path is not known. A change of only the `represents` edge
  runs both rules again.

To see it, make a copy of `export.json` in which the service principal of `reports-app` holds a
role whose definition the snapshot does not list and is the one owner of `reports-app`. Ingest
it. Then ingest the fixture of slice 6l, in which the members of `tier0-admins` could not be read:

```
E=fixtures/entra
.venv/bin/python - $E/export.json self-owned.json <<'EOF'
import json, sys
data = json.load(open(sys.argv[1]))
sp = "00000000-0000-0000-0000-0000000000f2"  # the service principal of reports-app
for a in data["role_assignments"]:
    if a["principalId"] == sp:
        a["roleDefinitionId"] = "00000000-0000-0000-0000-000000009999"  # a definition not listed
for e in data["applications"]:
    if e["application"]["displayName"] == "reports-app":
        e["owners"] = [{"@odata.type": "#microsoft.graph.servicePrincipal", "id": sp}]
json.dump(data, open(sys.argv[2], "w"))
EOF
.venv/bin/python -m codeguardian ingest --db self-owned.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --entra self-owned.json
.venv/bin/python -m codeguardian findings --db self-owned.db --now 2026-11-14T10:30:00Z | grep PATH-ENTRA
.venv/bin/python -m codeguardian ingest --db owner-note.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --entra $E/export-unread-group.json
.venv/bin/python -m codeguardian findings --db owner-note.db --now 2026-11-14T10:30:00Z | grep -A5 PATH-ENTRA-004
```

Measured on 2026-12-15 on the `v2/self-owned-app` branch, in a cloud container (x86_64 Linux,
Python 3.12.3), on the recorded fixtures. The "before" figures are from commit `e271b2c`, the
branch's base, with the same commands.

- The first `ingest` opens 9 findings, and `findings` lists two `PATH-ENTRA-001` lines: from Bob
  to `ci-runner` and to `deploy-bot`. Before, it opened 10. The tenth was `PATH-ENTRA-004` from
  the service principal of `reports-app` to `reports-app`.
- The second `ingest` opens the same 8 findings as before. Each of the two `PATH-ENTRA-004`
  findings from Bob now carries the note `"Bob" (...b2): its privileged roles are not known;
  roles_unread names unread role-holding group`. Before, neither said anything of Bob.
- The other command blocks of this diary: 41 blocks, run in order in one shell in a copy of the
  tree at each commit. The first block ran without its `bench` and mutation-run lines. The three
  blocks that call a real export and the block that builds the wheel were left out. Each block
  exits with the same status as before. Eight blocks print `v2` for `PATH-ENTRA-001` or
  `PATH-ENTRA-004` where they printed `v1` (16 lines). Two blocks print one more note on each of
  Bob's paths: slice 6c's block on `export-not-listed.json`, whose note names `role definition not
  listed`, and slice 6l's block, whose note names `unread role-holding group`. Nothing else
  changed. Those parts of the diary are left as their slices wrote them.
- 2247 tests pass and 1 is skipped (107 for v1, 2140 for v2). 11 tests are new, in
  `tests/test_v2_self_owned.py`. Eight older tests changed with the slice. Seven Entra ID tests
  held the notes of a path from an owner with a mark, or the edge types that `PATH-ENTRA-001`
  reads. Slice 6m's test of an edge of another type between the two entities of a hop now takes
  the walk as it was before this slice, since `PATH-ENTRA-004` no longer opens on its case.
  `tests/mutants.py` holds 3224 mutants in 5706 mutant-test pairs; 28 mutants and 47 pairs are
  new, and the anchors of five older mutants moved with the lines they name. Before: 2236 tests,
  3196 mutants, 5659 pairs.
- Not measured: a real tenant.

A review on 2026-12-15 found one fault in slice 6p and six parts of it that no test held. It
fixed each. The build's choices stand.

- An Entra ID export in which two service principals had one `appId` was read. Graph's page on
  the service principal calls `appId` an alternate key: a tenant holds one service principal for
  an application, and the slice's cut rests on that. A copy of `export.json` was made in which
  the service principal of `helpdesk-tool`, which no application of the tenant joins, held no
  role, took the `appId` of `deploy-bot`, and became an owner of `deploy-bot`. At the branch's
  base, `PATH-ENTRA-001` opened from it to `deploy-bot`, which holds Application Administrator. At
  the build's head it did not, and nothing said why: two `represents` edges went into
  `deploy-bot`, and the walk read the one from the owner as the application's own. `ingest` now
  refuses such an export, in either letter case, as it refuses one in which two applications
  have one `appId`. Two `appId`s that could not be read are no `appId`: each joins nothing, and
  the export is read.
- Six parts had no test. The new hop key holds a list of edges, but the walk, the rule loader and
  the list of edge types that run a rule again could each have read only the first. The walk
  could have looked for the edge out of the path's first entity, or on the first hop only, in
  place of the entity the hop leaves. And a rule whose `start_where` tests an attr with no words
  for a note would have stopped the walk with a `TypeError`. No shipped rule has such a list, such
  a hop or such a test, so a rule written in each test holds each case now.
- The review made 10 small changes of its own to the slice's code and ran every test on each.
  Four made a test fail. Six left every test green: the six parts above.
- Inputs the fixtures do not hold, on the export of the first block above: the service
  principal's `appId` in capitals still joins its application, and the path stays closed; the
  same export twice changes nothing; an older one is refused, and so is a truncated one, and the
  model stands; a later export in which the `appId` holds a newline, an escape and the words of a
  forged line cannot be read, so the edge goes and `PATH-ENTRA-004` opens, the wider side.
- At the review's commit (x86_64 Linux, Python 3.12.3, on the recorded fixtures), 2250 tests
  pass and 1 is skipped (107 for v1, 2143 for v2); 3 tests are new. `tests/mutants.py` holds
  3233 mutants in 5715 mutant-test pairs; 9 mutants and 9 pairs are new.

Slice 10c checks the estate that a snapshot file names. The user chose it on 2026-12-15, after
the review of slice 10a. Slice 8c took a snapshot's estate from the export's manifest alone. A
Google Cloud, GitHub, Entra ID or AWS file given alone was applied to any model, and an export
whose manifest named one project over the file of another was applied as the manifest's project.

- Four of the five files name their estate. The Google Cloud file holds the project's
  `projectId`, the GitHub file the account's `login`, and the Entra ID file the organization's
  `id`. The AWS IAM file has no field for the account, but the ARN of each role, user, group and
  customer managed policy holds it, as in `arn:aws:iam::111122223333:role/deployer`. The export
  already reads the account ID there for its manifest. The ARN of an AWS managed policy holds
  `aws` in that place, which names no account. A Kubernetes file does not name its cluster.
- `ingest` reads the name once the collector has read the file, and before anything is applied.
  A file of another estate than the model holds is refused as slice 8c refuses a manifest:
  nothing is written, not even to the journal, and `ingest` exits 4. An export whose manifest
  names another estate than its file is refused in the same way, whatever the model holds. An
  older file of another estate is refused for its estate, not as older.
- A GitHub login and a tenant ID are compared without regard to letter case, as in slice 8c.
  When a manifest and its file spell one estate in different letters, the model keeps the
  manifest's spelling, so a model written before this slice keeps the name it holds.
- A file given alone now pins the estate of a model that holds none. A Kubernetes file, and an
  AWS IAM file that lists nothing of the account's own, still name none and get slice 8c's note.
- An AWS IAM file whose ARNs name two accounts fails its collector, with exit status 2. One
  account's answer to `get-account-authorization-details` lists only that account's entities.
- An estate's name that is empty, or is not text that can be written (half of a character,
  which JSON can spell as an escape), is refused before the model keeps it or a line prints it. A
  manifest with such a name fails its collector with exit status 2, as one with no name does,
  also when the model holds an estate. Of the files, only GitHub's can name its owner so, since
  the collector checks the form of the other three names; it fails its collector too. An AWS
  manifest may still give no account ID (`null`).

To see it, make a copy of the Google Cloud fixture for another project, and an export whose
manifest names the first project over that copy. Ingest the fixture, then the copy, then the
export:

```
G=fixtures/gcp
.venv/bin/python - $G/export.json <<'EOF'
import hashlib, json, os, sys
body = open(sys.argv[1], "rb").read().replace(b"example-project-1", b"other-project-2")
os.makedirs("other-project", exist_ok=True)
open("other-project/gcp.json", "wb").write(body)
json.dump({"format": "codeguardian.export/v1", "kind": "gcp", "exported_at": "2026-11-14T10:10:00Z",
           "project_id": "example-project-1", "not_evaluated": {},
           "files": {"gcp.json": hashlib.sha256(body).hexdigest()}}, open("other-project/gcp-manifest.json", "w"))
EOF
.venv/bin/python -m codeguardian ingest --db estate-file.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --gcp $G/export.json | head -n 1
.venv/bin/python -m codeguardian ingest --db estate-file.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:05:00Z \
  --gcp other-project/gcp.json; echo "exit $?"
.venv/bin/python -m codeguardian ingest --db estate-file.db --now 2026-11-14T10:30:00Z --gcp-export other-project
echo "exit $?"
.venv/bin/python -m codeguardian findings --db estate-file.db --now 2026-11-14T10:30:00Z \
  | grep -o 'source gcp.state: [^;]*; holds [^;]*'
```

Measured on 2026-12-16 on the `v2/estate-from-file` branch, in a cloud container (x86_64 Linux,
Python 3.12.3), on the recorded fixtures. The "before" figures are from commit `7464677`, the
branch's base, with the same commands.

- The first `ingest` opens 5 findings. The second refuses the other project's file, names both
  projects, and exits 4. The third refuses the export, names the project of the file and the one
  of the manifest, and exits 4. The source line still gives the last good run as 09:55 and the
  project as `example-project-1`. Before, the second applied the file, opened 3 findings and
  resolved 3, and exited 0. The third applied the export and exited 0, and the source line gave
  the last good run as 10:10 and the project as `example-project-1`, over the facts of
  `other-project-2`.
- The three cases of the review of slice 10a, run on Google Cloud, GitHub and Entra ID each. A
  file of another estate, given alone to a model that holds one, exits 4; before, it was applied
  with exit 0. An export whose manifest names another estate than its file exits 4; before, 0. A
  manifest whose name is empty exits 2 and the model holds nothing; before, it exited 0 and the
  model held an empty name. A manifest whose name is half a character exits 2; before, `ingest`
  stopped with a `UnicodeEncodeError`.
- The other command blocks of this diary: 42 blocks, run in order in one shell in a copy of the
  tree at each commit. The first block ran without its `bench` and mutation-run lines. The three
  blocks that call a real export and the block that builds the wheel were left out. Each block
  exits with the same status as before. 22 blocks print 33 source lines that now name the estate
  the model holds, from files given alone: 13 an AWS account, 10 a GitHub owner, 8 an Entra ID
  tenant and 2 a Google Cloud project. Nothing else changed. Those parts of the diary are left
  as their slices wrote them.
- 2297 tests pass and 1 is skipped (107 for v1, 2190 for v2). 13 tests are new, in
  `tests/test_v2_estate_file.py`, with 50 cases. Three cases of slice 8c's test of a snapshot that
  names no estate went, since their files now name it; the new file checks them. 21 older tests
  changed with the slice. Fifteen read a source line or a model that now names the estate of
  files given alone: nine of slice 8n, two of slice 8b, and one each of the console, slice 8f's
  schema version, Google Cloud and machine output. Five of slice 8c now give each snapshot a file
  of the estate its manifest names. One Entra ID case of another tenant between two snapshots now
  needs a model that holds no tenant. The hostile model that five test files share holds its
  hostile owner's name as a model written before this slice may. `tests/mutants.py` holds 3265
  mutants in 5860 mutant-test pairs; 32 mutants are new, and the anchors of 12 older mutants moved
  with the lines they name. Before: 2250 tests, 3233 mutants, 5715 pairs.
- Not measured: a real export of any source.

A review on 2026-12-16 found no fault in slice 10c and three parts of it that no test held. It
added a test for each. The build's choices stand.

- The pattern that reads the account in an ARN takes the partition too, as the export's does:
  `arn:aws-us-gov:iam::` and `arn:aws-cn:iam::` hold the account in the same field. No test held
  it. With the pattern cut to `arn:aws:iam::`, every test passed, and a GovCloud file of another
  account would have been applied over the account held, with only the note that it could not be
  checked. A test now gives a role of each partition, of another account and of the one held.
- Each entry of the role, user and group lists is read, not only the first. The test of two
  accounts gave a role and a user, each the first of its list, so a reader of the first entry
  only passed it. A test now gives each list a second entry of another account.
- A file whose name cannot be written fails its own collector. The source is marked failed at
  the file's time, and the other files of the run are still applied. No test held it. With the
  check moved out of the collector's error path, every test passed: the error stopped the whole
  run, the Google Cloud file after the GitHub one was not applied, and the GitHub source stayed
  `ok`. A test now gives both files in one run.
- The review made 10 small changes of its own to the slice's code and ran every test on each.
  Seven made a test fail. Three left every test green: the three parts above.
- Inputs the fixtures do not hold: a GovCloud or China file of another account is refused with
  exit 4; two roles of two accounts fail the collector; ARNs with a region in place of the empty
  field name no account, so the file is applied with the note that it could not be checked; a
  GitHub login that holds a NUL, a carriage return or a bidi override pins the model, and `ingest`
  shows it escaped and `findings` without those characters; the same file twice changes nothing; a
  truncated file fails its collector; a file of another owner dated later than the clock is
  refused with exit 4, as slice 8c refuses such a manifest; a Kubernetes manifest whose cluster is
  empty or half a character fails with exit 2; an Entra ID file whose tenant ID is in capitals is
  the tenant held.
- Left open, older than this slice (it holds at the branch's base): half a character in the ARN
  of an AWS role, the name of a GitHub repository or the name of a pod stops `ingest` with a
  `UnicodeEncodeError` when the store writes the entity's ID. The Google Cloud collector refuses
  such a file since the review of slice 10a; the others do not.
- At the review's commit (x86_64 Linux, Python 3.12.3, on the recorded fixtures), 2303 tests
  pass and 1 is skipped (107 for v1, 2196 for v2); 3 tests with 6 cases are new.
  `tests/mutants.py` holds 3271 mutants in 5866 mutant-test pairs; 6 mutants and 6 pairs are new.

Slice 10d reads two more forms of member in a Google Cloud allow policy. The user chose it on
2026-12-18, after the review of slice 10b. Before, the collector read a member of a workload
identity pool, or a deleted principal, as a member of a form it does not read. It wrote a line on
the resource and no grant, so a walk over `has_role` left the member out, and `ask` exited 0.

- The forms are those of Google's page of principal identifiers
  (docs.cloud.google.com/iam/docs/principal-identifiers, read 2026-12-18). A member of a workload
  identity pool starts with `principal://` for one identity or `principalSet://` for a set of
  them, then `iam.googleapis.com/projects/NUMBER/locations/global/workloadIdentityPools/POOL/`.
  One identity is then a `subject/`, or a GKE pod's service account by its ID. A set is a
  `group/`, an `attribute.NAME/` value, a GKE `namespace/` or `kubernetes.cluster/`, or `*` for
  every identity of the pool. A part the page does not give for the kind is a form not read. The
  page gives a GKE pod's own form as one of these, with the pool `PROJECT_ID.svc.id.goog`. A
  deleted principal is `deleted:user:`, `deleted:serviceAccount:` or `deleted:group:` with an
  email and `?uid=`, or `deleted:principal://` with one identity of a workforce identity pool.
- Each such member is now a `gcp_principal` of the kind `principal`, `principalSet` or
  `deleted`, with its grants. Its ID is the member's text. The email of a deleted member is read
  in small letters. The subject of a pool is kept as it is written, since a provider's subject
  may tell letter cases apart. Who stands behind the member is not known, and the principal's
  `not_evaluated` says so.
- The resource still names the member with its role, so `POST-GCP-006` opens on the same members
  as before. `POST-GCP-005` does not count a principal of these kinds, whatever role it holds.
  Whether it should is left open.
- A member of any other form is still not read: a workforce identity pool, a set of a project's
  service accounts, an agent identity, the older form of a GKE service account
  (`serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/NAME]`), and text of no form. Nor is a member
  longer than 280 characters, so that its ID fits in what a row of `ask` shows whole. The
  project, bucket or service account whose policy binds such a member has `forms_unread` true. A
  resource whose own policy could not be read has it null.
- For a question that walks `has_role`, or that can reach a `gcp_principal`, `ask` names each
  project, bucket and service account whose `forms_unread` is not false, and exits 2. A bucket or
  a service account whose own policy could not be read is named once, by the note of slice 10b. A
  resource with no mark, written before this slice, is named as not known. The console's
  question box and the MCP server's `ask` give the same note.

To see it, bind a workload identity pool on the bucket `example-scratch` and a deleted service
account on the project, and ask who holds a role on the bucket. Then take a second snapshot that
also binds the older form of a GKE service account on the bucket, and ask again:

```
G=fixtures/gcp
.venv/bin/python - <<'PY'
import json
data = json.load(open("fixtures/gcp/export.json"))
pool = "principalSet://iam.googleapis.com/projects/111122223333/locations/global/workloadIdentityPools/example-pool/*"
gone = "deleted:serviceAccount:old-batch@example-project-1.iam.gserviceaccount.com?uid=100000000000000000001"
scratch = next(b for b in data["buckets"] if b["bucket"]["name"] == "example-scratch")
scratch["policy"]["bindings"].append({"role": "roles/storage.admin", "members": [pool]})
data["policy"]["bindings"].append({"role": "roles/owner", "members": [gone]})
json.dump(data, open("gcp-forms.json", "w"))
scratch["policy"]["bindings"].append({"role": "roles/storage.objectViewer", "members": [
    "serviceAccount:example-project-1.svc.id.goog[agents/sentinel-agent]"]})
json.dump(data, open("gcp-forms-legacy.json", "w"))
PY
.venv/bin/python -m codeguardian ingest --db gcp-forms.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --gcp gcp-forms.json | head -n 1
.venv/bin/python -m codeguardian ask --db gcp-forms.db --now 2026-11-14T10:30:00Z --provider recorded \
  --question "who holds a role on example-scratch?" --answer $G/ask-scratch-holders.json; echo "exit $?"
.venv/bin/python -m codeguardian ingest --db gcp-forms.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:00:00Z \
  --gcp gcp-forms-legacy.json | head -n 1
.venv/bin/python -m codeguardian ask --db gcp-forms.db --now 2026-11-14T10:30:00Z --provider recorded \
  --question "who holds a role on example-scratch?" --answer $G/ask-scratch-holders.json; echo "exit $?"
```

Measured on 2026-12-18 on the `v2/gcp-member-forms` branch, in a cloud container (x86_64 Linux,
Python 3.12.3), on the recorded fixtures. The "before" figures are from commit `2810f4f`, the
branch's base, with the same commands.

- The first `ingest` opens 6 findings. `ask` lists the pool as the one principal that holds a
  role on the bucket, and exits 0. Before, it printed `- no rows` and exited 0.
- The second `ingest` opens none. `ask` names the bucket in a note, since its policy binds a
  member of a form the collector does not read, lists the pool, and exits 2. Before, it printed
  `- no rows`, with no note, and exited 0.
- The other command blocks of this diary: 42 blocks, run in order in one shell in a copy of the
  tree at each commit, with the blocks that call a real export, build the wheel, run `bench` or
  the mutation run, or make a venv left out. Each block exits with the same status as before. Two
  blocks print the source line of `gcp.state`, which now names what the collector does not read
  in the words above. Nothing else changed. Those parts of the diary are left as their slices
  wrote them.
- 2319 tests pass and 1 is skipped (107 for v1, 2212 for v2). 13 tests are new, in
  `tests/test_v2_gcp_member_forms.py`, and 3 cases are new in the test of each value a collector
  could not read. The test that held the known limit of slice 10b now holds what the slice does.
  Six older tests changed with the slice: four that compare a principal's or the project's
  attrs, or the attrs that may be not known; one that reads the source line and the guide's
  words for it; and the test of a member of a form not read, whose list lost the three members
  now read and gained five still not read. `tests/mutants.py` holds 3316 mutants in 5973
  mutant-test pairs; 45 mutants are new. One older mutant took a new meaning: every principal
  now carries `not_evaluated`, so it gives a principal of an older kind a line in place of the
  empty list. Before: 2303 tests, 3271 mutants, 5866 pairs.
- Not measured: a real export of any source, so how many members of each form a real project's
  policies hold.

A review on 2026-12-18 found one fault in slice 10d and ten parts of it that no test held. It
fixed the fault and added a test for each part. The build's choices stand.

- The note of a form not read lost its last words at the longest name that a note writes whole.
  A service account whose email is 300 characters of Google's letters gave a line of 502
  characters. The terminal's escape keeps 500, so the line ended `POST-GCP-0`. The note now says
  "who holds that role through it" in place of "through the member", and the line is 494
  characters there. A test gives that email, on a policy that was read and on one with no mark.
- The path of a member of a workload identity pool: the host `iam.googleapis.com`, the project by
  its number, the location `global`, and a pool ID of small letters, digits, dots and hyphens. No
  test held any of the four. With each one widened (the project by its ID, any location, a dot of
  the host as any character, a pool ID of any character but a slash), every test passed. With the
  last, a pool ID with a line break would have been part of an entity's ID. A test now gives a
  member off each part of the path, and the member of the same shape on it.
- The letters of a value, of an attribute's name and of a deleted workforce identity's subject.
  The tests gave a line break and an escape only. With each pattern widened to any character but
  those two, every test passed, and a C1 control, a bidi override or a line separator would have
  been part of an entity's ID. The same test gives each, and a deleted account's unique ID that
  is not a number.
- The note of a form not read quotes and cuts the name of a bucket or a service account, as the
  note of a policy not read does. With the name given as it is, every test passed. A test now
  gives a hostile name, a long one and the longest one written whole.
- The note of a form not read stands before the note of a policy not read, in `ask` and in the
  console's question box. No test held the order. A test now gives both notes in one answer.
- The review made 13 small changes of its own to the slice's code and ran every test on each.
  Three made a test fail. Ten left every test green: the parts above.
- Inputs the fixtures do not hold: a snapshot that binds a pool, then an older one without it:
  the older one is refused and the pool stays. One pool bound twice in one binding, and once
  more under a condition whose title holds a line break: one principal, one grant, and the
  condition quoted on one line. An empty member, `principalSet://` alone, a pool with no part
  after it, a subject with a space, a letter outside ASCII or a line separator, and a deleted
  member with no unique ID, an empty one or one with a letter: each is not read, and the project
  is marked. A subject that ends in a slash is read as written. `Alice` and `alice` as the
  subject of a deleted workforce identity are two principals, since a subject may tell letter
  cases apart. A deleted member that names a service account the project lists is a principal of
  its own, apart from the account. A service account's policy that binds a pool, then answers an
  error, then is read without it: the grant is kept while the policy is not read, and then goes.
  A model written before the slice: `ask` names each project, bucket and service account as not
  known, and exits 2. The console builds every page of a model with each new kind, and the page
  of such a principal says that who stands behind it is not known.
- At the review's commit (x86_64 Linux, Python 3.12.3, on the recorded fixtures), 2322 tests
  pass and 1 is skipped (107 for v1, 2215 for v2); 3 tests are new. `tests/mutants.py` holds
  3328 mutants in 5985 mutant-test pairs; 12 mutants and 12 pairs are new.

Slice 8o refuses a file in which a value that goes into an ID is not text that can be written.
The user chose it on 2026-12-18, after the review of slice 10c. JSON can spell half of a
surrogate pair as an escape, such as `"\ud800"`. That is no character, and UTF-8 cannot write
it. The store writes an entity's ID, and the two ends of an edge, as text. So half a character
in such a value stopped `ingest` with a `UnicodeEncodeError`: a traceback and exit status 1,
which the guide gives as "the options were refused", and the source was not marked failed. The
Google Cloud collector has refused such a file since the review of slice 10a. The others did not.

- The AWS, GitHub, Kubernetes and AI inventory collectors now refuse such a file when they read
  it, before anything is written. The collector fails with exit status 2, its source is marked
  failed, and the other files of the run are still read. The error line names the value, quoted
  as JSON and cut, so half a character shows as `\ud800` and a line break in it cannot start a
  new line.
- The values are those that a collector writes into an ID or reads the model by. AWS: the ARN of
  each role, user, group and customer managed policy, the ARN of each policy that an entry
  attaches, each group in a user's `GroupList`, and each bucket name. GitHub: a repository's
  name, a ruleset's source, a secret's name, a workflow's path and an environment's name.
  Kubernetes: the name and the namespace of each object the collector reads, and the service
  account that a pod names. The AI inventory: each name in it, and the model endpoint. A probe
  put half a character at the end of 50 fields of the AWS, GitHub, Kubernetes and AI inventory
  files, one at a time. Before the slice, 28 of them stopped `ingest` with a traceback. They are
  the values above, less a Service's namespace, which only the tests try. A GitHub login that
  cannot be written already failed its collector, by slice 10c's check.
- A GitHub login that cannot be written is still refused as slice 10c refuses it, in its words,
  once the file is read. A repository's full name starts with the login, and so does the source
  of a ruleset of the repository or of its owner, so those two checks leave that case to it.
- Half a character in any other value is kept, as before. The store writes it inside JSON, which
  escapes it. The probe gave it to a role's name, a user's and a group's name, a tag, a policy's
  name, an inline policy's name, a permissions boundary's ARN, a policy document, a trust
  policy, the error of a bucket's tags, a repository's description and default branch, a
  ruleset's name, a workflow's name, a deploy key's title, an OIDC subject prefix, a label, an
  annotation and a node's name: each file was applied. An Entra ID file with half a character in
  a user's display name or `userPrincipalName` is applied too, since its IDs are GUIDs that the
  collector checks.
- The probe tried the event readers in the same way: a CloudTrail record's ID, bucket, ARN, user
  agent, a key, and the role and policy of a change record; a Kubernetes audit event's user and
  object; a Falco alert's pod and rule. None stopped, and `findings` and `incidents` read the
  model after each. Since the review of slice 7 the readers replace half a character with
  U+FFFD before anything reads the record. They are not changed.

To see it, take an AWS snapshot, then give `ingest` an AWS IAM file in which one role's ARN ends
in half a character, with the Kubernetes file of the chain:

```
A=fixtures/chain/aws
.venv/bin/python - <<'PY'
import json
iam = json.load(open("fixtures/chain/aws/iam.json"))
iam["RoleDetailList"][0]["Arn"] += "\ud800"
json.dump(iam, open("iam-half.json", "w"))
PY
.venv/bin/python -m codeguardian ingest --db id-text.db --now 2026-11-14T10:30:00Z --at 2026-11-14T09:55:00Z \
  --aws-iam $A/iam.json --aws-buckets $A/s3-buckets.json --aws-tags $A/s3-tags.json | head -n 1
.venv/bin/python -m codeguardian ingest --db id-text.db --now 2026-11-14T10:30:00Z --at 2026-11-14T10:05:00Z \
  --aws-iam iam-half.json --aws-buckets $A/s3-buckets.json --aws-tags $A/s3-tags.json \
  --k8s fixtures/chain/k8s/state.json > /dev/null; echo "exit $?"
.venv/bin/python -m codeguardian findings --db id-text.db --now 2026-11-14T10:30:00Z | grep -E '^- source (aws|k8s)\.state'
```

Measured on 2026-12-19 on the `v2/id-text-refused` branch, in a cloud container (x86_64 Linux,
Python 3.12.3), on the recorded fixtures. The "before" figures are from commit `0e67edb`, the
branch's base, with the same commands.

- The first `ingest` opens 1 finding. The second prints that the role's ARN, which it gives
  with `\ud800` at its end, is not text that can be written, and exits 2. `findings` gives
  `aws.state` as failed at 10:05 with that line, so its facts are stale, and `k8s.state` as ok
  at 10:05. Before, the second `ingest` stopped with a `UnicodeEncodeError` and exit status 1.
  `aws.state` read `ok` at 09:55, and `k8s.state` had never run: the traceback stopped the
  whole run, so the Kubernetes file of the same run was not applied either.
- The other command blocks of this diary: 48 blocks, run in order in one shell in a copy of the
  tree at each commit. The three blocks that call a real export, the block that builds the
  wheel, and the first block's `bench` and mutation-run lines were left out. Each of the other 44
  blocks prints the same and exits with the same status as before.
- 2363 tests pass and 1 is skipped (107 for v1, 2256 for v2). 5 tests are new, in
  `tests/test_v2_id_text.py`, with 41 cases: one for each of the 29 values, the entry's three
  probes on a model that holds the fixture, one run of four files with one of them refused, the
  four controls of values that go into no ID, and a hostile value for each of the four
  collectors. No older test changed. `tests/mutants.py` holds 3357 mutants in 6042 mutant-test
  pairs; 29 mutants and 57 pairs are new. Before: 2322 tests, 3328 mutants, 5985 pairs.
- Not measured: a real export of any source, so whether a real AWS, GitHub or Kubernetes
  answer can hold half a character.
- Left open, older than this slice: `ingest --cluster` with a byte that is not UTF-8, which
  Python reads as half a character, stops with a traceback once the cluster name goes into a
  pod's ID. So does a `--k8s` path that holds such a byte and names no file that can be read,
  since the store writes the error line that names the path. Both are options, not values of a file.

A review on 2026-12-19 found one fault in slice 8o and five parts of it that no test held. It
fixed the fault and added a test for each part. The build's choices stand.

- The error lines of the AI inventory, Kubernetes and GitHub collectors gave the name of the
  agent, tool, pod or repository whole, before the value. The terminal keeps 1000 characters of
  such a line. With a name of 6000 characters that can be written, the line ended inside the
  name, so the value and the reason were lost. The AWS lines already cut the ARN that stands
  there. Each of the eight lines now quotes and cuts that name as JSON, as it does the value, so
  those names show in `"..."` in place of `'...'`. A test gives a long hostile name before the
  value on each line.
- The tests gave only U+D800 as half a character. With the check made to refuse that one code
  point, or only a high half, every test passed. A test now gives a low half (`\udfff`) and a high
  half before a letter.
- The tests put half a character in the first entry of each list only. With the check made on
  the first entry alone, every test passed for the policies a role attaches, the groups of a user,
  the rulesets of a repository, and its secrets, workflows and environments. The same held for
  the tools of an agent, and for the namespace of a ServiceAccount and of a NetworkPolicy. Seven
  cases now give each of them.
- The tests cut a long value on 4 of the 17 error lines. With the cut taken out of the line of
  an attached policy, a ruleset's source or a tool's name, every test passed. A test now gives a
  long value in each of the 36 cases, and the reason ends each line.
- A pod whose `serviceAccountName` is not text is read as before, which is the build's choice.
  With the check made on any value, a number there stopped `ingest` with a traceback, and every
  test passed. A test now gives a number, a list and an object.
- The review made 13 small changes of its own to the slice's code and ran every test on each.
  One made a test fail: a check that refuses any text that is not printable. The other twelve
  left every test green: the parts above.
- Inputs the fixtures do not hold: half a character at the end of every text and every key of
  the recorded files, one at a time, each file given alone: the AWS IAM, bucket and tag files,
  the OIDC IAM file, Kubernetes, the AI inventory, GitHub, Entra ID and Google Cloud, 2106 files
  in all. Each exits 0 or 2, and none stops with a traceback. A model built from every file with
  half a character in every value that was applied, and again in every key: `findings` in each
  form, `incidents`, `plan`, `explain`, `ask` for each kind of entity, `forward` and `reach` end
  with no traceback, and none prints half a character; the file `forward` writes holds it as
  `\ud800`. Every text and key of the chain's ten events and of the Falco alerts, one at a time
  through `watch`, then `findings` and `incidents`: 784 files, and no traceback. A query of
  `ask` with half a character in a value, an attr or a kind is refused or finds no row.
- At the review's commit (x86_64 Linux, Python 3.13.18, on the recorded fixtures), 2417 tests
  pass and 1 is skipped (107 for v1, 2310 for v2). 4 tests are new, with 47 cases, and the
  slice's first test has 7 new cases. `tests/mutants.py` holds 3390 mutants in 6097 mutant-test
  pairs; 33 mutants and 55 pairs are new.
