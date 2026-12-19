# Changelog

Each version lists what changed for a person who runs the tool. The
[build diary](docs/build-diary.md) has the detail of each change and how it was measured.

## 0.1.0 (not tagged)

The first version with a number. `codeguardian --version` prints it, and each journal row of
the model records it. It is on `main` since 2026-12-12.

### Version 2: one model of the estate

- One SQLite model of entities and edges, each with its source and time. Collectors for AWS IAM
  and S3, Kubernetes (with NetworkPolicy), a declared AI inventory, GitHub, Microsoft Entra ID
  and Google Cloud. Events from CloudTrail, Kubernetes audit and Falco.
- Read-only exports for AWS, Kubernetes, GitHub, Entra ID, Google Cloud and Falco. Each runs only
  the calls on its list; the [operator guide](docs/operator-guide.md) names every one.
- 47 rules: 29 posture, 12 path and 6 detection. Paths cover an AI agent that the internet
  reaches and that can read sensitive data, a GitHub workflow that can take an AWS role or sign
  in as an Entra ID application, and an Entra ID owner of a privileged application.
- Google Cloud as a source. `codeguardian-export gcp --project ID` reads one project with seven
  `gcloud` calls: its allow policy, its service accounts with the name, type and times of each
  key, and its Cloud Storage buckets with their allow policies. `ingest --gcp-export DIR` reads
  the export. Six posture rules, `POST-GCP-001` to `POST-GCP-006`, open on a service account
  with a privileged role, a role granted to everyone, a user-managed key, an outside principal
  with a privileged role, and a part that could not be read. It has run on recorded data only.
  `findings` lists `gcp.state` with the other sources, so `findings --strict` exits 2 on a model
  with no Google Cloud snapshot, as it does for any source that never ran.
- Google Cloud: `ask` names each bucket and each service account whose own allow policy the last
  snapshot could not read, for a question that walks `has_role` or can reach a `gcp_principal`,
  and exits 2. Before, such an answer left the grants of that policy out, or listed the ones the
  model had kept, and exited 0. Each bucket and service account carries the mark
  `policy_unread`. The console's question box and the MCP server's `ask` give the same note.
- Google Cloud: the privileged list holds fourteen roles. It gained
  `roles/iam.workloadIdentityUser`, `roles/resourcemanager.organizationAdmin`,
  `roles/resourcemanager.folderAdmin` and `roles/iam.serviceAccountAdmin`, so `POST-GCP-001` and
  `POST-GCP-005` can open where they did not.
- Google Cloud: a member of a workload identity pool (`principal://` or `principalSet://`) and a
  deleted principal are each a `gcp_principal` of its own kind, with its grants, so `ask` lists
  them. Before, the model held no grant for them. Each project, bucket and service account
  carries the mark `forms_unread`: true when its policy binds a member of a form the collector
  still does not read, such as a workforce identity pool. `ask` then names that resource and
  exits 2. `POST-GCP-005` and `POST-GCP-006` open on the same members as before.
- Google Cloud: the export keeps each key's `disabled` flag. A disabled user-managed key still
  opens `POST-GCP-004`, and the note says of each key whether it is live or disabled. A file of
  an older export has no flag, and the note then says that it is not known.
- Commands: `ingest`, `watch`, `findings`, `incidents`, `plan`, `explain`, `ask`, `reach`,
  `bench`, `prune`, `forward`, `serve` and `console`.
- A local console: `codeguardian console --db FILE` serves a read-only view of the model as
  pages on 127.0.0.1. Its first page lists what to fix first, in plain words, with why each
  matters and the next step. It runs no script and fetches nothing. Its question box sends
  nothing anywhere unless `--provider` names a model.
- An MCP server over stdio, `python -m codeguardian.v2.mcp`, gives an MCP client the findings,
  one finding, the sources, `reach`, and `ask` for a query the client writes. It opens the model
  read-only, and each result says whether it is an answer to act on.
- `forward` appends each change of a finding, of a source, or of what the model could not
  evaluate to an NDJSON file that a SIEM's agent reads, and with `--push` sends the same lines to
  an HTTP collector, such as Splunk's HTTP Event Collector. It opens the model read-only.
- `serve` gives the JSON of `findings --format json`, the path findings and the sources over HTTP
  on 127.0.0.1, read-only, to a program that holds its token. It checks the `Host` header, and
  no answer is a page that a browser can run.

### Changed to run unattended

- Every verb names its exit statuses in its `--help`. A verb that only reads creates no
  database. `findings --strict` exits 2 when a source is not current.
- `findings --format json` and `ingest --format json` print documents for programs
  (`codeguardian.findings/1`, `codeguardian.ingest/1`). `ingest` lists the findings each run
  opened, resolved and reopened.
- `ingest --stale-after SOURCE=DURATION` sets a source's refresh period, and the model keeps it.
- An export that could not read some parts exits 5.
- One database holds one estate. `ingest` refuses an export of another, with exit status 4.
- The model file records the version of its layout. A newer one is refused. An older one is
  brought up to date by the next `ingest` or `watch`.
- `prune` removes old snapshot content from the journal.
- The project installs as a package. The rule files are package data, and `anthropic` is an
  optional extra.
- `explain` has no default provider, and it says on stderr what it sends, and where, before it
  sends it.
- A Resource whose wildcard takes in a `/` now reaches the objects it names. A Resource with a
  leading ARN field that ends in `*` marks its role or user as not evaluated.
- A trust subject in GitHub's ID form that begins `REPO:` in capitals is no longer listed as
  naming a repository that the model does not hold.
- An operator guide, this changelog, a security policy and a license. The README is a front
  page, and the record of the build moved to `docs/build-diary.md`.
- `POST-IAM-001` and `POST-IAM-004` resolve when the grant of every action goes, while the role
  or user has a Deny statement, a permissions boundary or an S3 Resource with a `*` at the end of
  an ARN field. None of these can add an action. Before, each kept the finding open with a note,
  and `ask` marked the role. `POST-IAM-003` and `POST-IAM-006` still name the line. A model
  written before this change counts every line until its next AWS snapshot, and `ask` marks a
  filter on the new attr `admin_not_evaluated` as not evaluated till then.
- `PATH-ENTRA-001` and `PATH-ENTRA-004` no longer open from an application's own service
  principal to that application when it is an owner of it. The service principal signs in as the
  application already, so the ownership gives it no role. Both rules are now version 2. An owner
  whose own roles are not known still opens either rule, as one that holds none. The finding's
  notes now name the owner and each reason. Before, an owner marked only because a group's
  members could not be read got no such note. An Entra ID export in which two service principals
  have one `appId` is refused, as one in which two applications have one is. A tenant holds one
  service principal for an application, and the two rules rely on that.
- A snapshot file that names its estate is checked against the model, with or without a
  manifest: the AWS IAM file (the account in its ARNs), and the GitHub, Entra ID and Google Cloud
  files. A file of another estate is refused with exit status 4, and so is an export whose
  manifest names another estate than its file. Before, a file given alone, or such an export,
  was applied over the estate the model held. A file given alone now pins the estate of a model
  that holds none. An estate's name that is empty or is not text that can be written is refused,
  with exit status 2; one such name stopped `ingest` with a traceback after the snapshot was
  applied.

### Security fixes

- A policy pattern with many wildcards could make matching take longer than any run would wait.
  The matcher now reads the text once.
- A Resource with a wildcard before the bucket name read as no grant. It now reaches the bucket.
- A feed record, a data file or a manifest of an unexpected form could stop `watch` or `ingest`
  with a traceback, and the source was not marked failed. Each is now a skipped record or a
  failed read.
- Half of a character, which JSON can spell as an escape (`\ud800`), in a value that goes into
  an entity's ID stopped `ingest` with a traceback, and the source was not marked failed. Such a
  value in an AWS IAM or S3 file, a GitHub file, a Kubernetes file or the AI inventory, such as
  a role's ARN, a repository's name or a pod's name, now fails its collector with exit status 2,
  as in a Google Cloud file. Nothing of the file is written, and the other files of the run are
  still read. In any other value it is kept, as before.
- An IAM export without a user list or a group list removed the users or groups, and their
  findings showed as resolved. The model now keeps them, marked.
- A snapshot or a change record dated far ahead could pin the model. Such input is now refused
  or skipped.
- A model that already held an IAM change record dated later than the clock said nothing: the
  change stayed on top of every honest snapshot, and every source read `ok`. While the model
  holds such a record that it applied, `aws.state` reads `NOT CURRENT` with the record's time, its
  facts count as stale, and the reads that rest on them exit 2. Nothing is rewritten.
- A snapshot of another estate replaced the model, and its findings showed as resolved. It is
  now refused.
- A posture finding whose answer could no longer be read showed as resolved. It now stays open,
  with a note that names the value that is not known.
- A path finding showed as resolved when its path failed only on what could not be read: the
  tags of a bucket on it, or a grant of its role in a policy document the export did not hold.
  In the second case nothing on the path said why. It now stays open, with a note that names the
  entity and what is not known.
- A policy variable in a Resource, such as `${aws:PrincipalTag/team}`, read as plain text. A
  grant to a bucket named through one read as no grant, and nothing said so. In a policy of
  Version `2012-10-17` it now reads as any value it can take, and the edge names it as not
  evaluated.
- An Entra ID group that holds a privileged role, whose members could not be read and had never
  been read, left every principal that held no other role reading as one that holds none, so no
  deploy path to such an application opened. Every other user, group and service principal is
  now marked while such a group's members are not known, and each application takes the mark
  from its service principals.
- A verb that only reads created the database it was given, and a link at `--db` was followed.
  Neither happens now.
- `explain` sent an incident's data to the Claude API by default, with no notice. Raw `kubectl`
  output could carry a secret into the model, the journal and `explain`'s input. The journal
  now keeps only what the export keeps.

## Before 0.1.0: version 1, the pull-request reviewer

The reviewer explains the findings of a security gate on a pull request. Scanners decide, and a
model explains. It has a scoped standards lookup, three advisory reviewers, approval for
protected changes, and an attack harness that replays saved attacks against it. Its files are
frozen; the [week 17 report](docs/week-17-report.md) has its results.
