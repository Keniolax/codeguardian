# CodeGuardian operator guide

This guide is for the person who runs CodeGuardian version 2 on an estate: an AWS account, a
Kubernetes cluster, a GitHub owner, a Microsoft Entra ID tenant and a Google Cloud project. It
describes version
`0.1.0`. Each command below names its exit statuses, and a test in
`tests/test_v2_docs.py` checks the tables of this guide against the code.

The examples use the recorded data in `fixtures/`: the documentation account `111122223333`,
example names and example addresses. Nothing in this guide was run against a real account.
The [build diary](build-diary.md) says which exports have run on real data, and when.

## How the parts fit

1. An export runs in your environment, under a read-only identity that you give it. It
   runs the `aws`, `kubectl`, `gh`, `az` or `gcloud` CLI you already have, and only the calls on
   its read-only list. It writes the files the collectors read and a manifest that records the
   SHA-256 of each file.
2. `ingest` reads an export into the model: one SQLite file. Each collector writes its
   own part, which is its source: `aws.state`, `k8s.state`, `ai.inventory`, `github.state`,
   `entra.state` and `gcp.state`.
3. Posture, path and detection rules run on the model. A rule opens a finding, and a
   later snapshot resolves it when the rule runs and no longer matches. When a posture rule
   cannot run because a value it tests is not known, its open finding stays open, with a note
   that names the value.
4. `findings` prints the findings and the state of each source, as text or as JSON.
5. `watch` reads events (CloudTrail, Kubernetes audit, Falco) one record at a time and
   joins each one to the model. `incidents`, `plan` and `explain` work on the incidents that
   detections open.
6. An MCP client, such as an assistant in an editor, can read the model through the
   [MCP server](#mcp-server). The server only reads.
7. `forward` writes each change of a finding or a source as one line of a file that a SIEM's
   agent reads, and can send the same lines to an HTTP collector. See
   [Forward to a SIEM](#forward-to-a-siem).
8. `serve` gives the JSON of `findings` over HTTP to a program on this machine that holds its
   token. See [HTTP API](#http-api). The server only reads.
9. `console` shows the model as pages to a browser on this machine. See [Console](#console).
   The server only reads.

The tool holds no credential. The core reads files and writes the model. Only the export
package starts a process, and only for a command on its list. No command changes anything in
the estate: `plan` prints commands for a person to review, and nothing runs them.

## What you need

- Python 3.12 or later. The tool uses the standard library only.
- The `anthropic` package only for `explain --provider anthropic`, `ask` with its default
  provider, and version 1's `review`. Install it as the extra `codeguardian[anthropic]`.
  `ingest`, `findings`, `watch`, `prune` and the exports do not need it.
- For each source you export, its CLI, signed in as an identity that holds the permissions in
  [Least privilege](#least-privilege): `aws` for AWS, `kubectl` for Kubernetes and Falco, `gh`
  for GitHub, `az` for Entra ID, `gcloud` for Google Cloud.
- A directory that only the account which runs the tool can read. Exports and the model hold
  real account IDs, names, pod specs and, from Falco, command lines. The tool creates the
  model and each file of an export with mode 0600, and each export directory with mode 0700.
- `git`, if the export directory is inside a git work tree: the export then refuses the
  directory unless `git check-ignore` says that git ignores it.

## Install

From a clone of the repository, with every dependency checked against its hash:

```
python3.12 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-dev.lock
export PYTHONPATH=src
.venv/bin/python -m codeguardian --version
```

The last command prints `codeguardian 0.1.0`. To build a wheel and install it in its own venv
with no package index, use the build block in the [build diary](build-diary.md) (slice 8i). The
wheel installs two commands: `codeguardian` and `codeguardian-export`. They are the same as
`python -m codeguardian` and `python -m codeguardian.export`. This guide uses the two short
names.

## Least privilege

| Source | What the identity needs | Measured |
|---|---|---|
| AWS | `iam:GetAccountAuthorizationDetails`, `s3:ListAllMyBuckets`, `s3:GetBucketTagging` | Yes: on 2026-11-23 the export ran on a throwaway account through an IAM user whose one policy allowed only these three actions. |
| Kubernetes | `list` on `pods`, `services` and `serviceaccounts` (core group) and on `networkpolicies` (`networking.k8s.io`) in all namespaces, and `list` on `namespaces`. kubectl also reads API discovery, which every authenticated user may do by default. | No. The export has not run on a real cluster. |
| Falco | `get` on `pods/log` and `list` on `pods` in Falco's namespace | No. The export has not run on a real cluster. |
| GitHub | The REST reference says that a classic token needs the `repo` scope for the workflow permissions and the secret list, and that the secret list needs collaborator access. | No. The export ran once on a real account. |
| Entra ID | One Microsoft Graph permission for each call: see the table under [Microsoft Entra ID](#microsoft-entra-id). Security defaults and Conditional Access need `Policy.Read.All`. | No. The export ran on one test tenant, signed in as an administrator. |
| Google Cloud | One IAM permission for each call: see the table under [Google Cloud](#google-cloud). | No. The export has not run on a real project. |

Give the export an identity of its own, with these permissions and no others. The tool does
not check what the identity can do: a wider identity works the same way, and the export still
makes only the calls below.

## What each export runs

Every call goes through one function. It refuses any command that is not on the list below,
and it passes an argument list, never a shell string. It gives the command no input, so a
question that a CLI asks gets no answer from your terminal. A value in braces is the only part that
varies. The export checks the form of a bucket name, a region, a namespace, a label selector, a
time, a login, a repository name, a branch name (percent-encoded), a page number, a GUID, a
project ID and a service account's email before it puts one in a call. The context is the name that `kubectl config current-context`
printed, and the directory is the export directory's full path.

### AWS, Kubernetes, Falco and local reads

| Call | What it reads |
|---|---|
| `aws iam get-account-authorization-details --output json` | roles, users, groups, policies and their documents, trust policies |
| `aws s3api list-buckets --output json` | the bucket list |
| `aws s3api get-bucket-tagging --bucket {bucket} --output json --region {region}` | one bucket's tags; `--region` only when the bucket list gives the bucket's region |
| `kubectl config current-context` | the context name, from the local kubeconfig |
| `kubectl get pods,services,serviceaccounts,networkpolicies,namespaces -A -o json --context {context}` | the five kinds the collector reads |
| `kubectl logs --namespace {namespace} --selector {selector} --since-time {time} --all-containers=false --prefix=false --tail=-1` | the Falco pods' logs since a time |
| `git check-ignore -q -- {dir}` | whether git ignores the export directory, in the local repository |

### GitHub

Each call is `gh api PATH` and nothing more, so `gh` sends a GET. The export refuses every
option. A list is read 100 entries at a time, page by page.

| Call | What it reads |
|---|---|
| `gh api users/{owner}` | whether the owner is a user or an organisation |
| `gh api user` | the token's own login, to know whether the owner is that account |
| `gh api orgs/{owner}/repos?type=all&per_page=100&page={n}` | an organisation's repositories |
| `gh api users/{owner}/repos?type=owner&per_page=100&page={n}` | another user's public repositories |
| `gh api user/repos?affiliation=owner&per_page=100&page={n}` | the token owner's own repositories |
| `gh api repos/{owner}/{repo}/rulesets?includes_parents=true&per_page=100&page={n}` | rulesets |
| `gh api repos/{owner}/{repo}/rules/branches/{branch}?per_page=100&page={n}` | the active rules of the default branch |
| `gh api repos/{owner}/{repo}/branches/{branch}` | classic branch protection of the default branch |
| `gh api repos/{owner}/{repo}/actions/permissions/workflow` | the default permissions of `GITHUB_TOKEN`, and whether Actions may approve pull requests |
| `gh api repos/{owner}/{repo}/keys?per_page=100&page={n}` | deploy keys (the export keeps no key text) |
| `gh api repos/{owner}/{repo}/actions/secrets?per_page=100&page={n}` | the names of Actions secrets (GitHub returns no value) |
| `gh api repos/{owner}/{repo}/actions/workflows?per_page=100&page={n}` | workflows |
| `gh api repos/{owner}/{repo}/actions/oidc/customization/sub` | the OIDC subject settings |
| `gh api repos/{owner}/{repo}/environments?per_page=100&page={n}` | environments |

### Microsoft Entra ID

Each call is `az rest --method get --url URL --output json` and nothing more, where URL is
`https://graph.microsoft.com/v1.0/` followed by a path below. The export follows a next page
only when its link is the same call with a `$skiptoken` or a `$skip` added. The permissions are
the least privileged ones that the Microsoft Graph v1.0 reference names (read on 2026-12-04 and
2026-12-07), for a delegated sign-in such as `az login` and for an application; one name stands
for both. They were not measured.

| Path | What it reads | Permission |
|---|---|---|
| `organization?$select=id,displayName` | the tenant | `User.Read` (delegated), `Organization.Read.All` (application) |
| `users?$select=id,userPrincipalName,displayName,accountEnabled,userType` | users | `User.ReadBasic.All` (delegated), `User.Read.All` (application) |
| `groups?$select=id,displayName,securityEnabled,isAssignableToRole` | groups | `Group.ReadBasic.All` (the reference's page names another first, which looks like an error in the page; see the build diary) |
| `applications?$select=id,appId,displayName,passwordCredentials,keyCredentials` | applications and the metadata of their credentials | `Application.Read.All` |
| `servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled` | service principals | `Application.Read.All` |
| `roleManagement/directory/roleDefinitions` | role definitions | `RoleManagement.Read.Directory` |
| `roleManagement/directory/roleAssignments?$select=principalId,roleDefinitionId,directoryScopeId` | role assignments | `RoleManagement.Read.Directory` |
| `groups/{id}/members` | one group's members | `GroupMember.ReadBasic.All` |
| `groups/{id}/members/microsoft.graph.servicePrincipal` | the service principals among one group's members | `GroupMember.ReadBasic.All` |
| `applications/{id}/owners` | one application's owners | `Application.Read.All` |
| `servicePrincipals/{id}/owners` | one service principal's owners | `Application.Read.All` |
| `applications/{id}/federatedIdentityCredentials` | one application's federated credentials | `Application.Read.All` |
| `policies/identitySecurityDefaultsEnforcementPolicy` | whether security defaults are on | `Policy.Read.All` |
| `identity/conditionalAccess/policies` | Conditional Access policies | `Policy.Read.All` |

### Google Cloud

Each call is one of the seven below, whole. `--format=json` is its last argument. It takes no
other option than `--project=` and `--iam-account=`, each written with `=`, so a value is never
an argument of its own. A project ID is 6 to 30 lowercase letters, digits and hyphens, and
starts with a letter. A service account's email or a bucket's name that does not fit Google's
form is not sent, and that item shows as not evaluated. The permissions are the ones that
Google's reference names (read on 2026-12-14). They were not measured: the export has not run
on a real project.

| Call | What it reads | Permission |
|---|---|---|
| `gcloud projects describe {project} --format=json` | the project's ID, number and name | `resourcemanager.projects.get` |
| `gcloud projects get-iam-policy {project} --format=json` | the project's allow policy | `resourcemanager.projects.getIamPolicy` |
| `gcloud iam service-accounts list --project={project} --format=json` | the project's service accounts | `iam.serviceAccounts.list` |
| `gcloud iam service-accounts keys list --iam-account={email} --project={project} --format=json` | one service account's keys: the name, type, two times and disabled flag of each, and no key material | `iam.serviceAccountKeys.list` |
| `gcloud iam service-accounts get-iam-policy {email} --project={project} --format=json` | one service account's allow policy | The reference's page for this method names none. By the names of the others it is `iam.serviceAccounts.getIamPolicy`, which was not checked. |
| `gcloud storage buckets list --project={project} --format=json` | the project's buckets and their labels | `storage.buckets.list` |
| `gcloud storage buckets get-iam-policy gs://{bucket} --format=json` | one bucket's allow policy | `storage.buckets.get` and `storage.buckets.getIamPolicy` |

The collector counts fourteen roles as privileged, and only where the project's own policy binds
them. The reasons are in the words of Google's reference where it gives some (the last four
rows were read on 2026-12-15). The reference gives a folder as the lowest resource on which
`roles/resourcemanager.folderAdmin` can be granted, so a project's own policy may never hold
it. It counts if one does.

| Role | Why it is on the list |
|---|---|
| `roles/owner` | legacy basic role: every Editor permission, and managing roles and permissions for the project |
| `roles/editor` | legacy basic role: permissions for actions that modify state, on most services |
| `roles/admin` | basic role: every Writer permission, and managing roles and permissions for the project |
| `roles/writer` | basic role: permissions for actions that modify state, on most services |
| `roles/resourcemanager.projectIamAdmin` | it can set the project's allow policy, so it can grant itself any role |
| `roles/iam.securityAdmin` | it can get and set any allow policy |
| `roles/iam.serviceAccountTokenCreator` | it can create short-lived credentials for a service account |
| `roles/iam.serviceAccountKeyAdmin` | it can create a key for a service account |
| `roles/iam.serviceAccountUser` | it can attach a service account to a resource, and so act as it |
| `roles/storage.admin` | full control of buckets and objects, and of each bucket's allow policy |
| `roles/iam.workloadIdentityUser` | it can impersonate a service account from a federated workload |
| `roles/resourcemanager.organizationAdmin` | it can manage the allow policies of organisations, folders and projects |
| `roles/resourcemanager.folderAdmin` | it can set the allow policy of a project in its folder |
| `roles/iam.serviceAccountAdmin` | it can set a service account's allow policy, and so let itself act as the account |

## Export

```
codeguardian-export aws --out exports/aws
codeguardian-export k8s --out exports/k8s --cluster-name prod
codeguardian-export github --owner example-org --out exports/github
codeguardian-export entra --out exports/entra
codeguardian-export gcp --project example-project-1 --out exports/gcp
codeguardian-export falco --cluster prod --since 2026-12-05T09:00:00Z --out exports/falco
```

- `--now` records another time as the export time. Without it, the export reads the system
  clock.
- An export writes its files, then its manifest, last. `ingest` refuses an export whose files
  do not match its manifest, so it never reads a partial or mixed set.
- A failure of a call that the whole export rests on stops it, and it writes nothing new: the
  IAM call, the bucket list, the kubectl call, the GitHub account or repository list, an Entra
  ID top-level list, a Google Cloud project's describe, policy, service account list or bucket
  list, or the Falco log call. The export exits 2, and an earlier export in that
  directory is unchanged.
- A failure of one part (one bucket's tags, one part of one repository, one group's members,
  one policy answer, one service account's keys or policy, one Cloud Storage bucket's policy) is
  recorded as that part's error. The export goes on, exits 5, and names
  each part on stderr. `ingest` shows each such part as not evaluated, and a finding opens on
  it: `POST-S3-001`, `POST-GH-005`, `POST-ENTRA-005` or `POST-GCP-006`. A part that could not be
  read never reads as safe.
- The k8s export drops each container's env values and the
  `kubectl.kubernetes.io/last-applied-configuration` annotation, which can hold secrets.
- The Falco export adds the alerts it has not seen yet to the end of `falco.ndjson`, so `watch
  --follow` can read the file as it grows.

## Ingest

```
codeguardian ingest --db model.db --aws-export exports/aws --k8s-export exports/k8s \
  --github-export exports/github --entra-export exports/entra --gcp-export exports/gcp \
  --ai inventory.json --format json
```

- `--ai FILE` reads the declared AI inventory (`codeguardian.ai-inventory/v1`; see
  `fixtures/chain/ai/inventory.json`). It names each agent, the pod it runs in and its tools.
  The cluster name in the inventory must match the one the k8s export gives.
- `ingest` also reads raw files: `--aws-iam`, `--aws-buckets`, `--aws-tags`, `--k8s`,
  `--github`, `--entra` and `--gcp`, with `--at` for the time they were taken.
- One model holds one estate. The first snapshot of each collector pins the estate it names: the
  AWS account ID, the cluster name, the GitHub owner, the Entra ID tenant ID or the Google Cloud
  project ID. A snapshot of another is refused, nothing in the model changes, and `ingest`
  exits 4. Use one database file for each estate.
- The manifest of an export names its estate, and so does the file of every source but
  Kubernetes: the GitHub file the account's login, the Entra ID file the organization's ID, the
  Google Cloud file the project's ID, and the AWS IAM file the account in the ARN of each of its
  own roles, users, groups and policies. `ingest` checks the file once it is read, with or
  without a manifest. A file of another estate than the model holds is refused, and so is an
  export whose manifest names another estate than its file: both exit 4. An AWS IAM file whose
  ARNs name two accounts fails its collector. A GitHub owner and a tenant ID are compared
  without regard to letter case, and the model keeps the manifest's spelling.
- A Kubernetes file does not name its cluster, and an AWS IAM file that lists no role, user,
  group or policy of the account's own names no account. Such a file given alone is not checked
  against the estate the model holds, and `ingest` prints a note that says so.
- An estate's name that is empty, or is not text that can be written (half of a character that
  JSON can spell as an escape), is refused before the model keeps it or a line prints it: the
  collector fails, with exit 2. An AWS manifest may give no account ID (`null`).
- A value that goes into an entity's ID, or that the model is read by, is refused in the same
  way when it is not text that can be written: the ARN of an AWS role, user, group or policy,
  the ARN of a policy an entry attaches, a group a user is in, a bucket name; a GitHub
  repository's name, a ruleset's source, a secret's name, a workflow's path, an environment's
  name; the name and namespace of a Kubernetes object, the service account a pod names; and
  each name and the endpoint of the AI inventory. The collector fails with exit 2 and its source
  is marked failed. Nothing of that file is written, and the other files of the run are still
  read. Half a character in any other value, such as a name, a tag, a label or a description,
  is kept and shown as an escape.
- Snapshots are applied in the order of their time. A snapshot older than the last one applied
  is refused (exit 3). The same snapshot sent again changes nothing. A snapshot dated more than
  10 minutes later than the clock is refused (exit 2), so a wrong clock cannot pin the model.
- `--stale-after SOURCE=DURATION` sets a source's refresh period, from `1h` to `30d`. The model
  keeps it for every later command.
- `--format json` prints one `codeguardian.ingest/1` document: what became of each input, and
  the IDs of the findings the run opened, resolved and reopened. The text output lists the same
  IDs.

## Findings

```
codeguardian findings --db model.db
codeguardian findings --db model.db --format json
codeguardian findings --db model.db --history
```

- Each source gets a line: `ok` with the time of its last good run, `NEVER RUN`, `FAILED`,
  `STALE` (its last good run is older than its refresh period) or `NOT CURRENT` (its last
  snapshot is dated later than the clock, or, for `aws.state`, the model holds an IAM change
  record applied to its facts and dated later than the clock). The line also names each part of the export that the
  collector does not read, and each list it could not read. A snapshot refused as a conflict, or
  as older than the one the model holds, gets a line of its own.
- `--format json` prints one `codeguardian.findings/1` document. It holds everything the text
  shows. Each source is an object with `state` and `current`. Each note on a finding is under
  one of four marks: `stale`, `kept`, `not_evaluated` or `other`. A program that reads it cannot
  take "not known" for "clean".
- `--strict` exits 2 when any source is not current, also a source you never export. Where you
  export only some sources, read the `sources` of the JSON instead, as the schedule example
  below does.
- `--history` shows each finding's changes in the time of the data, rebuilt from the journal.
- Text from the estate (names, tags, labels, descriptions) is escaped in the text and in the
  JSON, so it cannot add a line, a field or a terminal escape code.

## Events

```
codeguardian watch --db model.db --input cloudtrail.ndjson
codeguardian watch --db model.db --input exports/falco/falco.ndjson --follow
```

`watch` reads one JSON record per line, from a file or from stdin: a CloudTrail record, a
Kubernetes audit event or a Falco alert. A line it cannot read is skipped and named on stderr,
and the next line is read. A record that changes the model and is dated more than 10 minutes
later than the clock is skipped too. `PutRolePolicy` and `DeleteRolePolicy` change the model at
once, in whatever order the records arrive.

A model can still hold such a record: one written before the tool skipped such records, or
under a clock that read late. The change is newer than every honest snapshot, so it stays on top
of each. While the model holds one that it applied, dated more than 10 minutes later than the
clock, `aws.state` reads `NOT CURRENT` with the record's time and its facts count as stale, as
for a snapshot so dated. `ask` on a question that rests on them, `findings --strict` and
`ingest` of an AWS snapshot exit 2. Nothing in the model is rewritten: from 10 minutes before
the record's time the source reads as it did. If the record was dated wrongly, ingest into a new
database file.

## Sources and refresh periods

A fact that its collector has not confirmed within the source's refresh period is stale. A
stale fact still counts, and every answer that rests on it says so.

| Source | Estate it pins | Default refresh period |
|---|---|---|
| `aws.state` | AWS account | 24 h |
| `k8s.state` | Kubernetes cluster | 1 h |
| `ai.inventory` | none | 24 h |
| `github.state` | GitHub owner | 24 h |
| `entra.state` | Entra ID tenant | 24 h |
| `gcp.state` | Google Cloud project | 24 h |

Run each export more often than its period, or set a longer period with `--stale-after`.

## Rules

| Rule | Kind | Severity | Opens when |
|---|---|---|---|
| `DET-AI-001` | detection | high | An AI agent's role read an S3 bucket that none of the agent's tools declares |
| `DET-AI-002` | detection | high | Permissions were added to a role that an AI agent runs as |
| `DET-RT-001` | detection | medium | A shell started in a container |
| `DET-RT-002` | detection | high | A process read a service account token in a pod |
| `DET-RT-003` | detection | medium | A runtime alert of priority Warning or higher names no pod |
| `DET-K8S-001` | detection | medium | Someone ran a command in a pod through the API server (pods/exec) |
| `PATH-AI-001` | path | critical | An AI agent reachable from the internet runs with an identity that can read sensitive data |
| `PATH-AI-001-NP` | path | low | An AI agent reachable from the internet runs with an identity that can read sensitive data, held back only by NetworkPolicy |
| `PATH-AI-002` | path | high | An AI agent reachable from the internet runs with an identity that can read a bucket whose sensitivity is not known |
| `PATH-AI-002-NP` | path | low | An AI agent reachable from the internet runs with an identity that can read a bucket whose sensitivity is not known, held back only by NetworkPolicy |
| `PATH-EXPOSED-001` | path | medium | A pod reachable from the internet through a Service |
| `PATH-EXPOSED-001-NP` | path | low | A pod reachable from the internet through a Service, held back only by NetworkPolicy |
| `PATH-DEPLOY-001` | path | critical | GitHub Actions workflows that no required status check holds back can take an IAM role with S3 permissions on a sensitive bucket |
| `PATH-DEPLOY-002` | path | high | GitHub Actions workflows that no required status check holds back can take an IAM role with S3 permissions on a bucket whose sensitivity is not known |
| `PATH-ENTRA-001` | path | critical | A principal that holds no privileged Entra ID role owns an application or service principal that holds one |
| `PATH-ENTRA-002` | path | critical | GitHub Actions workflows that no required status check holds back can sign in as an Entra ID application that holds a privileged role |
| `PATH-ENTRA-003` | path | high | GitHub Actions workflows that no required status check holds back can sign in as an Entra ID application whose privileged roles are not known |
| `PATH-ENTRA-004` | path | high | A principal that holds no privileged Entra ID role owns an application or service principal whose privileged roles are not known |
| `POST-IAM-001` | posture | high | A role policy allows every action on every resource |
| `POST-IAM-002` | posture | medium | A role has policies whose documents the model does not hold, so its permissions are not fully known |
| `POST-IAM-003` | posture | medium | A role has policy statements the resolver did not evaluate, so its permissions may be wider than the model shows |
| `POST-IAM-004` | posture | high | An IAM user's policies, or its groups' policies, allow every action on every resource |
| `POST-IAM-005` | posture | medium | An IAM user has policies whose documents the model does not hold, so its permissions are not fully known |
| `POST-IAM-006` | posture | medium | An IAM user has policy statements the resolver did not evaluate, so its permissions may be wider than the model shows |
| `POST-IAM-007` | posture | medium | A role's trust policy could not be read, so who can take the role is not known |
| `POST-K8S-001` | posture | high | A pod runs a privileged container |
| `POST-S3-001` | posture | medium | A bucket's tags could not be read, so whether it holds sensitive data is not known |
| `POST-GH-001` | posture | medium | No ruleset or branch protection requires a status check on a repository's default branch |
| `POST-GH-002` | posture | high | A deploy key can write to its repository |
| `POST-GH-003` | posture | medium | GitHub Actions may approve pull requests in a repository |
| `POST-GH-004` | posture | medium | Workflows in a repository get a GITHUB_TOKEN that can write by default |
| `POST-GH-005` | posture | medium | Parts of a repository's GitHub settings could not be read, so its findings may be incomplete |
| `POST-DEPLOY-001` | posture | medium | An IAM role trusts GitHub Actions workflows that the GitHub model does not hold, so who can take it is not known |
| `POST-DEPLOY-002` | posture | low | An IAM role's trust holds a GitHub subject that no token of the repository it names can match, so it admits no workflow today and a change of that repository's subject form would open it |
| `POST-ENTRA-001` | posture | high | A service principal holds a privileged Entra ID role, directly or through a role-assignable group |
| `POST-ENTRA-002` | posture | high | An enabled guest user holds a privileged Entra ID role |
| `POST-ENTRA-003` | posture | high | Multi-factor sign-in is not required tenant-wide: security defaults are off and no enabled Conditional Access policy requires it for all users |
| `POST-ENTRA-004` | posture | medium | An application has a client secret that ends more than 365 days after the snapshot |
| `POST-ENTRA-005` | posture | medium | Parts of the Entra ID state could not be read or evaluated, so the tenant's findings may be incomplete |
| `POST-ENTRA-006` | posture | medium | An Entra ID application's federated credentials admit GitHub Actions workflows that the GitHub model does not hold, so who can sign in as it is not known |
| `POST-ENTRA-007` | posture | low | An Entra ID application has a federated credential that no token of the repository it names can match, so it signs no workflow in today and a change of that repository's subject form would open it |
| `POST-GCP-001` | posture | high | A service account holds a privileged role on its Google Cloud project |
| `POST-GCP-002` | posture | high | A Google Cloud project's policy grants a role to allUsers or allAuthenticatedUsers |
| `POST-GCP-003` | posture | high | A Cloud Storage bucket's policy grants a role to allUsers or allAuthenticatedUsers |
| `POST-GCP-004` | posture | medium | A service account has a user-managed key |
| `POST-GCP-005` | posture | medium | A service account of another project, or a whole domain, holds a privileged role on a Google Cloud project |
| `POST-GCP-006` | posture | medium | Parts of a Google Cloud project could not be read or evaluated, so its findings may be incomplete |

A rule whose ID ends in `-NP` finds the same path as the rule before it, but only where a
NetworkPolicy denies the step into the pod. "Denied" holds only if the cluster's network plugin
enforces NetworkPolicy, and the model cannot see the plugin.

`PATH-ENTRA-001` and `PATH-ENTRA-004` read an owner whose own privileged roles are not known as
an owner that holds none, so the finding opens. Its notes name the owner and each reason, as
`roles_unread` gives it. If the owner holds a privileged role that the snapshot could not read,
the finding is noise: check the owner's roles in Entra ID first. Neither rule opens from an
application's own service principal (the `represents` edge) to that application when it is an
owner of it. The service principal signs in as the application already, so the ownership gives
it no role. A service principal whose `appId` could not be read is joined to no application.
Whether it is the application's own is then not known, and the path opens. A tenant holds one
service principal for an application, so `ingest` refuses an Entra ID export in which two service
principals have one `appId`.

## Exit statuses

Each verb's `--help` gives the same statuses. A scheduler can act on each one.

| Command | Status | Meaning |
|---|---|---|
| `codeguardian ingest` | 0 | every snapshot was applied or was already in the model |
| `codeguardian ingest` | 1 | the options were refused, and the model is unchanged |
| `codeguardian ingest` | 2 | a collector failed, a snapshot applied or sent again is of a source that is not current (a note says why), a snapshot is dated later than now, or the command line was not understood |
| `codeguardian ingest` | 3 | a snapshot was refused, such as one older than the last one applied |
| `codeguardian ingest` | 4 | a snapshot was refused because it is of another estate than the one this database holds, or its file is of another estate than its manifest names |
| `codeguardian watch` | 0 | the input was read to its end, or the command was interrupted; skipped lines are named on stderr |
| `codeguardian watch` | 1 | the `--db` path was refused, or the `--input` file could not be read |
| `codeguardian watch` | 2 | the command line was not understood |
| `codeguardian findings` | 0 | the findings were printed; without `--strict` this says nothing of the sources |
| `codeguardian findings` | 1 | the `--db` path was refused, and nothing was read |
| `codeguardian findings` | 2 | with `--strict`, a source is not current; or the command line was not understood |
| `codeguardian incidents` | 0 | the incidents were printed |
| `codeguardian incidents` | 1 | the `--db` path was refused, and nothing was read |
| `codeguardian incidents` | 2 | the command line was not understood |
| `codeguardian plan` | 0 | the plan was printed |
| `codeguardian plan` | 1 | the `--db` path was refused, or no single incident matches `--incident` |
| `codeguardian plan` | 2 | the command line was not understood |
| `codeguardian explain` | 0 | an explanation was printed |
| `codeguardian explain` | 1 | the options were refused |
| `codeguardian explain` | 2 | no explanation (the model call failed or its answer could not be read), or the command line was not understood |
| `codeguardian ask` | 0 | an answer from sources that are current |
| `codeguardian ask` | 2 | no answer to act on, the options were refused, or the command line was not understood |
| `codeguardian reach` | 0 | allowed |
| `codeguardian reach` | 1 | denied |
| `codeguardian reach` | 2 | not evaluated |
| `codeguardian reach` | 3 | no answer: a pod or a port the model does not hold, a model that could not be read, or a command line that was not understood |
| `codeguardian bench` | 0 | the replay ran, and its timings were printed |
| `codeguardian bench` | 1 | the `--db` path was refused, and nothing was written |
| `codeguardian bench` | 2 | the command line was not understood, or the chain fixture is not there |
| `codeguardian prune` | 0 | the journal was pruned, or with `--dry-run` the plan was printed |
| `codeguardian prune` | 1 | the options were refused, or another command holds the model; nothing was changed |
| `codeguardian prune` | 2 | the command line was not understood |
| `codeguardian forward` | 0 | the file holds a line for every change, and with `--push` the collector took every line |
| `codeguardian forward` | 1 | the options or the file were refused, and nothing was written or sent; or a line could not be written, and the lines before it are whole |
| `codeguardian forward` | 2 | the command line was not understood |
| `codeguardian forward` | 3 | the push failed; the file holds every line, and the next run sends again the lines the collector did not take |
| `codeguardian serve` | 0 | the server was interrupted or stopped |
| `codeguardian serve` | 1 | the options were refused (the token, the `--db` path, or a port that could not be taken), and nothing was served |
| `codeguardian serve` | 2 | the command line was not understood |
| `codeguardian console` | 0 | the console was interrupted or stopped |
| `codeguardian console` | 1 | the options were refused (the `--db` path, `--provider` with `--answers`, an `--answers` directory with no recorded answer, or a port that could not be taken), and nothing was served |
| `codeguardian console` | 2 | the command line was not understood |
| `codeguardian-export aws` | 0 | every part was read |
| `codeguardian-export aws` | 2 | the export failed and wrote nothing new, or the command line was not understood |
| `codeguardian-export aws` | 5 | the export was written, but some parts could not be read |
| `codeguardian-export k8s` | 0 | every part was read |
| `codeguardian-export k8s` | 2 | the export failed and wrote nothing new, or the command line was not understood |
| `codeguardian-export github` | 0 | every part was read |
| `codeguardian-export github` | 2 | the export failed and wrote nothing new, or the command line was not understood |
| `codeguardian-export github` | 5 | the export was written, but some parts could not be read |
| `codeguardian-export entra` | 0 | every part was read |
| `codeguardian-export entra` | 2 | the export failed and wrote nothing new, or the command line was not understood |
| `codeguardian-export entra` | 5 | the export was written, but some parts could not be read |
| `codeguardian-export gcp` | 0 | every part was read |
| `codeguardian-export gcp` | 2 | the export failed and wrote nothing new, or the command line was not understood |
| `codeguardian-export gcp` | 5 | the export was written, but some parts could not be read |
| `codeguardian-export falco` | 0 | every part was read |
| `codeguardian-export falco` | 2 | the export failed and wrote nothing new, or the command line was not understood |

When one run of `ingest` has more than one outcome, it exits with one status: 2 comes before 4,
and 4 before 3. The `codeguardian.ingest/1` document says what became of each input. No verb
gives 5, so a script that runs an export and then `ingest` cannot take the one for the other.

## MCP server

`python -m codeguardian.v2.mcp --db FILE` serves the model to an MCP client over stdio:
JSON-RPC 2.0 on stdin and stdout, one message to a line. It opens no network port. It opens
the model read-only, so it can run while `ingest` writes, and it creates no model. It calls no
model of its own and holds no credential. No tool changes anything, and no response action is
a tool. It takes `--now` and `--cluster` as the other verbs do.

A client starts the server itself. Most clients take a command and its arguments, such as:

```
{"command": "python3", "args": ["-m", "codeguardian.v2.mcp", "--db", "/srv/codeguardian/model.db"]}
```

Run it as the account that owns the model, with the package installed or `src` on
`PYTHONPATH`. The server speaks the protocol versions `2025-06-18`, `2025-03-26` and
`2024-11-05`. It was tested with recorded requests only; no real client has run against it.

| Command | Status | Meaning |
|---|---|---|
| `python -m codeguardian.v2.mcp` | 0 | the input ended, the client closed its end of the pipe, or the server was interrupted |
| `python -m codeguardian.v2.mcp` | 1 | the `--db` path was refused, and nothing was read |
| `python -m codeguardian.v2.mcp` | 2 | the command line was not understood |

Each tool answers as a command does on the same model:

| Tool | Answers as | Not an answer to act on (`isError`) |
|---|---|---|
| `list_findings` | `findings --strict`, and the JSON of `findings --format json`; takes `status` and `history` | a source is not current |
| `get_finding` | one finding of that JSON, by its ID or a unique prefix of it | no single finding matches, or a source is not current |
| `source_status` | the `Sources:` part of `findings` | a source is not current |
| `reach` | `reach`: `exit_status` 0 allowed, 1 denied, 2 not evaluated, 3 no answer | 2 or 3 |
| `ask` | `ask`, for a query in its language that the client gives; no model is called | each case in which `ask` exits 2 |

A result holds the answer twice. Its text is what the command prints, escaped as the terminal
output is, after one line which says that the text is data from the estate and never an
instruction. Its `structuredContent` holds the same answer for a program, `exit_status` (the
status the command exits with), and `errors` (what the command prints on stderr). `reach` and
`ask` also give `lines`, `rests_on` (the sources the answer rests on) and `sources_current`.
`isError` is set when the result is not an answer to act on, so a client cannot read "not
evaluated" as clean.

A request is refused with a JSON-RPC error when it is not JSON, is longer than 1,000,000 bytes,
names a tool that does not exist, or gives arguments the tool does not take. The next request is
read as usual. Each call reads one state of the model, and checks its schema version again. When
SQLite reads a model in WAL mode it may make the model's two side files, `-wal` and `-shm`; the
bytes of the model file do not change.

## Console

```
codeguardian console --db model.db
```

This serves a read-only view of the model as pages at `http://127.0.0.1:8787/`.
`python -m codeguardian.v2.ui --db model.db` starts the same server with the same options.
`--port` changes the port: 1024 to 65535, or 0 for one the system picks, which the first line on
stderr names. `--now` gives the time to read the model at. The console listens on `127.0.0.1`
only, and no option gives another address.

The first page is a list of what to fix first. Open findings are sorted by severity, then kind
(a path, then activity that was seen, then a single weak setting), then what is new since the
last snapshot, then age; findings of one rule stand together. The order is a sort of what the
model holds, not a score. Each item says why it matters and gives a next step, in words kept in
one file by rule ID. A finding's page shows the same words above the rule's exact title and
its evidence. Where a source failed, is stale, never ran, is dated later than the clock or was
read in part, each page that shows findings says so at its top, and an empty list is then said
to be no clean result. A source is stale by the refresh period that the model keeps, the one
`ingest --stale-after` sets, as for `findings`. A source counts as read in part while a finding
is open that says a part of it was not read or not evaluated: `POST-IAM-002`, `POST-IAM-003`,
`POST-IAM-005`, `POST-IAM-006`, `POST-IAM-007`, `POST-S3-001`, `POST-GH-005`,
`POST-ENTRA-005` or `POST-GCP-006`. It also counts as read in part while a snapshot of it, taken at or after its
last good one, was refused as a conflict. Where `findings` ends a source's line with "not
evaluated:" and a list of what its collector does not read, the first page says so for that
source, and the full picture holds the list. The first page says "Nothing is open" only when
every source is current and read in full, no source has such a list, and `findings` would
print nothing under "Not evaluated" or "Snapshots refused".

What the server does with a request:

- It opens the model file again for each request, in SQLite's read-only mode with `query_only`
  set, and reads one state of it. It never writes the file and creates none. A path with no
  model at it, and a symbolic link, are refused when the console starts; after that such a
  path answers 503.
- A request whose `Host` header is not `127.0.0.1:PORT` or `localhost:PORT` gets 421. A page
  whose name a DNS server points at this machine therefore reads nothing.
- GET and HEAD read pages. The one POST is the question box. It must carry the console's own
  `Origin`, a token that the console made when it started, the type of an HTML form, and a
  length of at most 8,192 bytes. Any other method gets 405 or 501, and an address that is not a
  page gets 404.
- Every answer, a refusal included, carries a `Content-Security-Policy` that allows the
  console's own stylesheet and its own form and nothing else, with `X-Content-Type-Options:
  nosniff`, `X-Frame-Options: DENY` and `Cache-Control: no-store`. The pages run no script and
  fetch nothing from another host.
- A name, a label, a note, an attr value, a record's action and a file name are text from your
  environment. Each is shown as text: markup in it is escaped, and control characters and
  characters that turn text around are left out. No attribute takes such text but a link's
  address, a tooltip and a form field's value, and a link goes only to a page of the console.
- A page that cannot be built answers 500 with the kind of the error and nothing from the
  model. A connection that sends nothing is closed after 10 seconds.
- stderr gets one line for each request: the method, the path and the status, never the query.
  A page that could not be built gets one more line, escaped for a terminal, never a traceback.

The question box does what `ask` does, and shows the same notes, verdict and exit code. Without
`--provider` it sends nothing anywhere, and the page shows no form and says so. With
`--provider ollama` or `--provider anthropic`, each question goes to that provider with the
query language and with no data of the model. The page, and the first line on stderr, say where
a question goes and whether that is off this machine. `--answers` names a directory of
recorded answers that the box replays in place of a model; it sends nothing, and it cannot be
given with `--provider`.

A test measures the colours of the stylesheet in the light and the dark theme: text has a
contrast of at least 4.5 to 1 with its ground, and the frame of a mark at least 3 to 1 (WCAG
2.2, level AA). Each state has a word beside its colour, and each page can be used with the
keyboard alone.

## HTTP API

```
export CODEGUARDIAN_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
codeguardian serve --db /srv/codeguardian/model.db
curl -H "Authorization: Bearer $CODEGUARDIAN_API_TOKEN" http://127.0.0.1:8765/api/v1/findings
```

`serve` gives the JSON of `findings --format json` over HTTP to a program on this machine. It
listens on `127.0.0.1` only, on the port that `--port` names: default `8765`, from 1024 to 65535,
or 0 for a port the system picks, which the first line on stderr names. It has no option for
another address, so a program on another machine cannot reach it.

It opens the model read-only for each request, as the MCP server does. So it can run while
`ingest` writes, and each answer is read from the model as it is at that time. It creates no
model, calls no model of its own, and changes nothing. Only `GET` is served.

| Path | Parameters | Gives |
|---|---|---|
| `/api/v1/findings` | `status` (`open`, `resolved`), `history` (`true`, `false`) | the document that `findings --format json` prints with the same options, byte for byte |
| `/api/v1/paths` | `status` (`open`, `resolved`), `history` (`true`, `false`) | the same document with the path findings only; its `filter` adds `"kind": "path"` |
| `/api/v1/sources` | none | a `codeguardian.api/1` document: each source's entry of that document, and `sources_current` |

An answer that could be read has the status 200, also when a source is not current. Read
`sources_current` and each source's `state` before you act on an answer, as for `findings
--format json`.

Three controls keep other programs and web pages out:

- The `Host` header must be `127.0.0.1:PORT` or `localhost:PORT`. A web page whose name a DNS
  server points at `127.0.0.1` sends its own name in this header, and gets 403. The server
  checks the `Host` header before the token.
- Each request needs the token, in the header `Authorization: Bearer TOKEN`. The server reads
  the token from the environment variable `CODEGUARDIAN_API_TOKEN` when it starts. It refuses
  to start without one, or with one that is shorter than 32 characters or holds a character
  other than a letter, a digit, `-`, `.`, `_`, `~`, `+` and `/` (and `=` at its end). It never
  reads a token from the URL, and never prints it. A request without the right token gets 401.
- No answer is a page. Each is a JSON document of the type `application/json`, with the header
  `X-Content-Type-Options: nosniff` and a `Content-Security-Policy` that lets nothing load or
  run. Every character outside ASCII, and `<`, `>` and `&`, is a JSON escape, so a name from
  the estate cannot become markup or a script in a browser. No answer lets a page of another
  origin read it: the server sends no CORS header.

An error is a `codeguardian.api/1` document with `error.status` and `error.message`. The server
answers 400 for a parameter that the path does not take, a parameter given twice, or a value it
may not have; 401 and 403 as above; 404 for a path that it does not serve; 405 for a method
other than `GET`; 503 when the model cannot be read, such as when the file is not there; 500
when a read fails as it runs. The message of a 500 names only the kind of error. The server
reads one request on each connection. It closes a connection that sends nothing for 10 seconds.

For each request the server writes one line on stderr: the method, the path and the status. It
never writes the query, a header or the token: where a path holds the token, the line has
`[token]` in its place. The server drops a line that it cannot write, and still sends the
answer. This happens, for example, when the program that read stderr has stopped.

## Forward to a SIEM

```
codeguardian forward --db model.db --out /var/log/codeguardian/findings.ndjson
CODEGUARDIAN_PUSH_TOKEN=... codeguardian forward --db model.db --out /var/log/codeguardian/findings.ndjson \
  --push https://collector.example.com:8088/services/collector/raw --push-auth splunk
```

`forward` appends lines to the file `--out` names, in NDJSON: one JSON object to a line. A
SIEM's agent can read the file as it grows, as the Splunk universal forwarder, the Azure Monitor
agent and the Wazuh agent read a log file. None of them has been run against it. Run `forward`
after each `ingest` or `watch`, from the same schedule.

- A finding gets a line when it opens, when it resolves, and when a field of it other than
  `last_seen` changes (a note, a mark, the severity). A source gets a line when its state, its
  error or the list of what it could not read changes. The first run writes a line for every
  finding and every source. A run with no change writes nothing, and says `wrote 0 lines`.
- A line of type `model` says what the model as a whole could not evaluate: the records held for
  a detection rule, the IAM change records not applied, the events whose actor was not resolved,
  and the snapshots refused. These are the parts "Not evaluated" and "Snapshots refused" of
  `findings`. It is written when one of them changes. While nothing is held, unapplied or
  refused, there is no model line.
- `forward` reads from the file itself what it last wrote for each finding and source. So a run
  that stopped between two lines is finished by the next run, and the file is the record. A file
  moved away is started again whole by the next run.
- Each line is written with one call at the end of the file, so it is whole or absent. The file
  is created with mode 0600, and an older file is made mode 0600. While `forward` writes it, it
  holds a lock on it, and a second `forward` on the same file is refused. `forward` refuses a
  link, a path that is not a file, a file whose last line has no newline at its end, and a file
  that holds a line it does not write; it changes none of them.
- `forward` opens the model read-only, as the MCP server does, and changes nothing in it.
- Every value is the model's own, as in `findings --format json`. Each character outside ASCII,
  and `<`, `>` and `&`, is written as a JSON escape, so a name from the estate cannot end a line
  or add a field. Lines have no length limit: a long note gives a long line. Check the line
  limit of your SIEM's agent.

`--push URL` also sends to an HTTP collector, such as Splunk's HTTP Event Collector, each line of
the file that it has not taken yet: one POST of up to 500,000 bytes of whole lines for each
batch, with the type `application/x-ndjson`. For Splunk, use the collector's `raw` endpoint and
`--push-auth splunk`. The token is read from the environment variable `CODEGUARDIAN_PUSH_TOKEN`
only, and goes in the `Authorization` header after the word `Bearer` (or `Splunk`). It is never
printed, and never read from the model or from data.

- The URL must be `https`, or `http` to this machine (`localhost` or a loopback address) with no
  proxy set for it, since the token would go to the proxy in clear. It must not hold a user name
  or a password, and its host must be a name that can be looked up or an address. An empty
  `--push` is refused, not read as no push. TLS is checked against the system's trust store, with the
  host name. A redirect is not followed, so the token cannot be sent on to another host. A proxy
  that the environment sets (`https_proxy`) is used.
- Before the first POST, `forward` prints on stderr how many lines and bytes leave the machine,
  and the collector's host and port, and the proxy's if there is one. It never prints the URL's
  path or query.
- `forward` writes the lines to the file before it sends them. When the collector takes a batch
  (a 2xx status), `forward` records where its copy ends in `FILE.pushed`, mode 0600. A push that
  fails (another status, a redirect, a POST that has not ended, its answer read whole, within
  `--push-timeout` seconds, default 30, a certificate that cannot be checked, or a host that
  cannot be reached) exits 3. A collector that answers a byte at a time is cut off at the
  timeout too, and the file is let go. Nothing is
  lost: the next run sends the lines the collector did not take. A batch that the collector took
  but whose answer did not arrive is sent again, so a line can reach the collector twice.
- `FILE.pushed` follows one file and one collector. When you change the collector, remove it to
  send the whole file to the new one. When you delete the file, remove `FILE.pushed` too: the
  file system can give the new file the old one's inode number, and `forward --push` then refuses
  the record until you remove it.
- `forward` reads `FILE.pushed` before it opens the file, so a record that cannot be read is
  refused and no file is made.

Each line holds these fields. `type` is `finding`, `source` or `model`; a field is on the lines
the second column names.

| Field | Line | Meaning |
|---|---|---|
| `schema` | every | `codeguardian.forward/1`; the number changes when a field is removed or changes its meaning |
| `tool_version` | every | the version that wrote the line |
| `type` | every | `finding`, `source` or `model` |
| `change` | every | for a finding `opened`, `changed` or `resolved`; for a source and the model `state` |
| `time` | every | when `forward` wrote the line: `--now`, or the system clock |
| `previous` | every | the finding's status, or the source's state, on its last line; null on its first, and on a model line |
| `fields_changed` | every | the fields that differ from its last line; null on its first |
| `status` | finding and source | a finding's `open` or `resolved`; a source's `ok` or `failed`, null if it never ran |
| `sources_current` | finding | whether every source was current when the line was written |
| `sources_not_current` | finding | the sources that were not |
| `finding_id` | finding | the finding's ID |
| `kind` | finding | `posture`, `path` or `detection` |
| `rule_id` | finding | the rule that opened it |
| `rule_version` | finding | the version of that rule |
| `severity` | finding | `critical`, `high`, `medium` or `low` |
| `title` | finding | the rule's title |
| `primary_entity` | finding | the entity the finding is about |
| `entities` | finding | every entity it names |
| `path` | finding | for a path finding, the entities of the path in order |
| `events` | finding | for a detection, the records it rests on |
| `first_seen` | finding | when it first opened, in the time of the data |
| `last_seen` | finding | when a rule last found it, in the time of the data |
| `frameworks` | finding | the ATT&CK techniques the rule names |
| `notes` | finding | every note on it |
| `marks` | finding | the notes under the four marks of `findings --format json`: `stale`, `kept`, `not_evaluated`, `other` |
| `name` | source | the source, such as `aws.state` |
| `state` | source | `current`, `never_run`, `failed`, `stale`, `later_than_now` or `conflict` |
| `current` | source | whether results that rest on it hold now |
| `last_success` | source | its last good run, in the time of the data |
| `last_attempt` | source | its last run |
| `error` | source | why its last run failed |
| `refresh_seconds` | source | its refresh period |
| `estate_kind` | source | the kind of estate it pins |
| `estate` | source | the estate the model holds for it |
| `not_evaluated` | source | the lists of its last snapshot that could not be read |
| `conflicts` | source | the snapshots of it refused as a conflict since its last good run |
| `change_later_than_now` | source | for `aws.state`, the time of the newest IAM change record applied to its facts, when it is dated more than 10 minutes later than now; else null |
| `events_actor_null` | model | how many events had an actor that was not resolved |
| `held` | model | for each detection rule, how many records are held, not decided yet |
| `model_changes` | model | the IAM change records not applied, counted by why |
| `snapshots_refused` | model | each snapshot refused as older than the model or as a conflict |

An alert on `type=source` and `current=false` tells you when the tool stopped looking at a
source. A run that does not happen writes nothing, so alert also when no line has come for longer
than your schedule's period.

## Schedule

This script runs the AWS and Kubernetes exports, ingests what they wrote, and checks the
sources it exports. It exits 0 when both exports were ingested and both sources are current, 4
when an export is of another estate than the database holds, and 1 for anything else that a
person must look at. It writes the two JSON documents beside the exports for that person. Put it on the
`PATH` of the account that runs the tool, as `codeguardian-hourly`, make it executable, and change
the names at its top.

```sh
#!/bin/sh
# codeguardian-hourly: export, ingest, and check the sources this site exports.
set -u
DB=${CODEGUARDIAN_DB:-/var/lib/codeguardian/model.db}
OUT=${CODEGUARDIAN_EXPORTS:-/var/lib/codeguardian/exports}
CLUSTER=${CODEGUARDIAN_CLUSTER:-prod}
USED="aws.state k8s.state"
umask 077
fail=0
set --

codeguardian-export aws --out "$OUT/aws"
case $? in
  0|5) set -- "$@" --aws-export "$OUT/aws" ;;
  *) fail=1; echo "aws: the export failed; the model keeps its last snapshot" >&2 ;;
esac
codeguardian-export k8s --out "$OUT/k8s" --cluster-name "$CLUSTER"
case $? in
  0) set -- "$@" --k8s-export "$OUT/k8s" ;;
  *) fail=1; echo "k8s: the export failed; the model keeps its last snapshot" >&2 ;;
esac

if [ $# -gt 0 ]; then
  codeguardian ingest --db "$DB" "$@" --format json > "$OUT/ingest.json"
  case $? in
    0) ;;
    4) echo "ingest: an export is of another estate than $DB holds" >&2; exit 4 ;;
    *) fail=1; echo "ingest: see $OUT/ingest.json" >&2 ;;
  esac
fi

codeguardian findings --db "$DB" --format json > "$OUT/findings.json" || exit 1
python3 - "$OUT/findings.json" $USED <<'EOF' || fail=1
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
late = [s for s in doc["sources"] if s["name"] in sys.argv[2:] and not s["current"]]
for s in late:
    print(f"{s['name']}: {s['state']}", file=sys.stderr)
sys.exit(1 if late else 0)
EOF
exit $fail
```

An export that exits 5 is ingested: each part it could not read opens a finding, so nothing is
lost. A failed export is not ingested. The script still runs `findings`, and its check fails
once that source is past its refresh period. Run it each hour, since the Kubernetes source has a
period of one hour, for example from cron. cron gives a command a short `PATH`, so set one that
holds the tool's venv and the `aws` and `kubectl` CLIs (the directories here are examples):

```
PATH=/opt/codeguardian/venv/bin:/usr/local/bin:/usr/bin:/bin
7 * * * * codeguardian-hourly >> /var/log/codeguardian-hourly.log 2>&1
```

The script runs `python3` from that `PATH`; the venv's own `python3` comes first.

## Backup and restore

The model is one SQLite file. Copy it with SQLite's backup function, which makes a whole copy
even while another command reads the file:

```
umask 077
python3 -c "import pathlib, sqlite3, sys; src = sqlite3.connect(pathlib.Path(sys.argv[1]).absolute().as_uri() + '?mode=rw', uri=True); src.backup(sqlite3.connect(sys.argv[2]))" model.db backup.db
```

- The command opens the model as it is and never creates one. If no file is at the path it is
  given, it stops with an error and exit status 1, and it writes no file.
- The copy holds the same data as the exports. Keep it with mode 0600, as the tool keeps the
  model.
- To restore, put the copy in place of the model while no command runs. The file records the
  version of its layout. A file written by a newer version of the tool is refused, and its bytes
  are not changed. A file of an older layout is brought up to date by the next `ingest` or
  `watch`.
- The journal keeps each snapshot whole, so `findings --history` can replay them. It grows with
  each snapshot: about 10 MB a day for a synthetic estate of 2,000 roles, 500 repositories, 5,000
  pods and 10,000 principals with four sources a day (generated data; see slice 8g in the build
  diary). `prune --before TIME` removes the content of the snapshots dated before the time, but
  for the last one of each source. `--dry-run` prints what it would remove and what that costs:

```
codeguardian prune --db model.db --before 2026-11-01T00:00:00Z --dry-run
```

## Known limits

- The AWS export has run on one throwaway account, the GitHub export on one account and the
  Entra ID export on one test tenant. The Kubernetes and Falco exports have not run on a real
  cluster, and the Google Cloud export has not run on a real project.
- The IAM resolver reads Allow statements and wildcards. It lists conditions, Deny, `NotAction`,
  `NotResource` and permissions boundaries as not evaluated, and says that SCPs and bucket
  policies are not in the data. The export does not hold access keys, and the source line says
  so.
- A policy variable in a Resource, such as `${aws:PrincipalTag/team}`, reads as any value it can
  take, in a policy of Version `2012-10-17` and after the fifth colon of the ARN, where IAM
  replaces it. The edge names each variable and its statement as not evaluated, as it names a
  Condition, so a path that rests on it opens with that note. The role takes no line of its own,
  so `POST-IAM-003` does not open for it. The resolver does not narrow a variable to the tags
  or the name that the role holds.
- GitHub: the export does not read the bypass lists of rulesets and branch protection, the
  secrets of an organisation or an environment, the organisation's OIDC subject template, the
  branch patterns and reviewers of environments, or the protection of branches other than the
  default branch. The source line names each. A private repository that a listing leaves out
  stays in the model and goes stale; a repository that was really deleted stays too.
- Entra ID: the export does not read Azure RBAC role assignments, eligible role assignments
  (Privileged Identity Management), sign-in and audit logs, each user's authentication methods,
  administrative unit membership, the permissions of custom directory roles (only five built-in
  roles count as privileged), or the federated credentials of managed identities. The source
  line names each.
- Google Cloud: the collector reads the allow policy of the project, of each service account and
  of each bucket. It does not read roles granted on a folder or the organisation above the
  project, the members of a group, what a custom role allows, deny policies, bucket and object
  ACLs, or workforce identity pools. It reads a member of a workload identity pool and a deleted
  principal as a `gcp_principal` of its own kind (`principal`, `principalSet` or `deleted`), but
  not who stands behind a member of a workload identity pool or a deleted principal: the resource
  names the member with its role, and `POST-GCP-006` opens. A member of a binding in a form it
  does not read, such as the older form of a GKE service account, is named with its role too,
  `POST-GCP-006` opens, and the resource's `forms_unread` is true. The condition of a binding is
  not evaluated: the grant counts, and the finding names the binding. The source line names each.
- Google Cloud: `POST-GCP-005` opens on a service agent of Google's own that holds a privileged
  role, since the project does not list it. Google's reference says that the Google APIs
  service agent holds Editor on a project made before April 2026. The text of a real gcloud
  error has not been read, so a part that could not be read may carry the code `Failed` where a
  status would say more.
- Google Cloud: `POST-GCP-004` counts a user-managed key that is disabled, since a disabled key
  can be enabled again. Its note says of each key whether it is live or disabled. The export
  writes the flag on every key, and writes `false` where gcloud gave none: whether a real gcloud
  leaves the flag out of a key that is not disabled was not measured. A file of an export made
  before the flag was kept has none, and the note then says that it is not known.
  `live` means only that the key is not disabled. The note gives a key's two times and does not
  compare them with the time of the snapshot, and it does not look at whether the service
  account itself is disabled. So a key past its end time, or a key of a disabled account, is
  still called live.
- Google Cloud: a gcloud older than 263.0.0 reads an allow policy as version 1. That version
  writes a binding with a condition under the role `ROLE_withcond_HASH` and leaves the condition
  out. The collector reads such a binding as a grant of `ROLE` with a condition that it was not
  shown, so the grant counts. Update gcloud to see the condition's title.
- Google Cloud: for a question that walks `has_role`, or that can reach a `gcp_principal`, `ask`
  names each bucket and each service account whose own allow policy the last snapshot could not
  read, and exits 2. It names every one, whatever the question filters on and whichever kind of
  resource it asks about. So one bucket that answers 403 makes each such answer count as not
  evaluated until a snapshot reads that policy. A row that a walk reaches through a grant kept
  from an earlier read carries no mark of its own: the note names the resource. The console's
  question box and the MCP server's `ask` give the same note. The HTTP API answers no question:
  its findings name each such policy under `POST-GCP-006`.
- Google Cloud: a filter on `conditions` does not say when a policy could not be read. A bucket
  or a service account whose policy answered an error on its first read has an empty list
  there, and so has a member that only such a policy binds under a condition. `ask` lists each
  with exit 0 for a question about entities with no condition. Filter on `policy_unread` to
  find the resources that were not read.
- Google Cloud: the collector reads a member of a workload identity pool and a deleted principal
  as a `gcp_principal` of its own kind, so a walk over `has_role` lists it. Who stands behind it
  is not known, and the principal's `not_evaluated` says so. `POST-GCP-005` does not count a
  principal of these kinds as outside the project, whatever role it holds, and `POST-GCP-006`
  opens on the project and names the member with its role. For any other form the collector
  does not read, such as a workforce identity pool or the older form of a GKE service account,
  the model holds no grant. The project, bucket or service account whose policy binds such a
  member has `forms_unread` true. For a question that walks `has_role`, or that can reach a
  `gcp_principal`, `ask` names each project, bucket and service account whose policy binds a
  member of a form the collector does not read, and exits 2. A resource whose own policy could
  not be read has `forms_unread` null, and `ask` names it once, as a policy that could not be
  read. A resource written before the mark has none, and `ask` says that this is not known.
- An IAM change record dated later than the clock that could not be ordered (two different
  changes to one policy at one time, or a record that names no policy) does not make `aws.state`
  not current: the model applied nothing from it. It marks its role as not evaluated, with its
  time, until a snapshot dated after it, and the role's findings say so. A record held for a
  role the model does not hold counts once a snapshot brings the role and the record applies.
- The Falco export does not record which kubectl context it read. `--cluster` takes the name
  on your word.
- `findings --strict` counts every source, also one that you never export.
- An open path finding stays open, with a note, while it fails only on what could not be read:
  a value that its rule tests on an entity of the path is not known, or an edge from a role
  went while the role's grants are not known (a policy document not in the export, or a line
  that may hide a grant). The note names the entity. A Deny statement, a permissions boundary
  and an S3 Resource with a `*` at the end of an ARN field are not such lines, since none of them
  can add an action, so a path whose grant you removed resolves while only one of them is on the
  role. Such a Resource may still reach some objects of the path's bucket, those whose key holds
  a `:`; `POST-IAM-003` names it. No rule opens on a grant that is not known. So when a NetworkPolicy then denies the pod of such
  a path, the path finding resolves and its `-NP` twin does not open; `POST-IAM-002` or
  `POST-IAM-003` on the role still names what was not read.
- A finding that resolved on what was read is not opened again by an older change record that
  arrives later and makes a value not known. `findings --history` replays the records in the
  order of their times, so it can show such a finding as open while `findings` shows it as
  resolved.
- `plan` names no step for a path finding that is kept open on a grant that is not known: the
  model holds no grant of that role on that bucket to remove, and the plan does not say so. The
  finding's note names the role.
- When an Entra ID group that holds a privileged role, or whose own roles are not known, cannot
  have its members read, and the model holds none of them from an earlier read, every other
  user, group and service principal is marked: any of them may be a member. Each application
  takes the mark from its service principals, so an application that no service principal
  joins is not marked. `PATH-ENTRA-003` then opens on each deploy path to an application that holds
  no role, `PATH-ENTRA-004` on each owner's path to an application or service principal that
  holds none, and `ask` marks each empty list. One such group can open many findings. When a later export reads the group's
  members (the call needs `GroupMember.ReadBasic.All`), its `ingest` removes the marks, and those
  findings resolve.
- A `--now` that is not an RFC 3339 time ends `ingest`, `watch`, `findings`, `incidents`,
  `plan`, `explain` and `ask` with a Python traceback and exit status 1. `reach` answers 3 (no
  answer), `prune` refuses it in one line, and `forward`, `serve` and `console` exit 2.
- `forward` has been tested against a local HTTP collector only, with no TLS. No SIEM agent and
  no real collector has read its lines. A finding that is no longer in the model, as when you
  point `forward` at a new database, gets no line.
- `serve` has been tested with the requests its tests send from this machine. No browser and no
  other client has run against it. It speaks HTTP, not HTTPS: on `127.0.0.1` the token does not
  cross a network. Each connection has a thread of its own, and the server does not limit how
  many connections a program on this machine opens.
- `console` has been tested with the requests its tests send from this machine, and its pages
  have been read by a parser, not by a browser. No test runs a browser or a screen reader
  against it. Contrast is measured from the stylesheet's colours as an sRGB screen shows them.
  Like `serve`, it speaks HTTP and does not limit how many connections are open. The words of
  the plain-words guide for each rule were written by hand; a test holds that each rule has an
  entry, not that each entry says only what its rule proves.
- `ask` sends the question and the model's schema, but no data of the estate, to its provider.
  Its default provider is the Claude API. `explain` has no default: name its provider with
  `--provider`, and it says on stderr what it sends and to which host before it sends it.
- Version 1's `review` needs the `anthropic` extra, or `--provider ollama`. Without either it
  stops with a traceback and exit status 1.
- `ingest` of one day at the full size of the synthetic estate above takes about a minute; most
  of it is the wildcard matcher, which is pure Python.

Report a security problem in the tool as [`SECURITY.md`](../SECURITY.md) says.
