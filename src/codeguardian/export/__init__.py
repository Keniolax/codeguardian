"""Read-only snapshot export: runs the `aws`, `kubectl`, `gh`, `az` and `gcloud` CLIs the person
already has and writes exactly the files the collectors read, plus a manifest.

Every command goes through run(), which refuses anything not on the READ_ONLY list and
passes an argument list, never a shell string. A command is given no input: its output is
captured, so a question it asked would not be seen, and a key pressed at the terminal must
never be its answer. Google's page on scripting gcloud says that some of its commands prompt
for a confirmation or for more input (read 2026-12-15). A `gh` call must be `gh api PATH` and
nothing more, with PATH on the GH_READS list: no option, so no -X, -f, -F, --input or
--method, and `gh api` sends a GET. An `az` call must be `az rest --method get --url URL
--output json` and nothing more, with URL matched whole against the AZ_READS list: Microsoft
Graph v1.0 only, no --body and no --headers. A `gcloud` call must be one of the seven of
GCLOUD_READS, matched whole, argument by argument: a describe, a list or a get-iam-policy, with
--format=json and no other option. Nothing here writes to AWS, Kubernetes, GitHub, Microsoft
Entra ID or Google Cloud.

Missing knowledge must not read as safe:
- A bucket with no tags (NoSuchTagSet) is recorded as {"TagSet": []}.
- Any other failure on one bucket's tags (AccessDenied, throttling, a timeout, output
  that is not JSON) is recorded as {"Error": {...}} for that bucket. The collector turns
  that into "not evaluated", never into "untagged" and never into a missing bucket.
- A failure of the IAM, bucket-list or kubectl call stops the export with an error. The
  manifest is written last and records each file's SHA-256, so ingest refuses a partial
  or mixed set.
- GitHub: a failure of the account or repository list stops the export. Any failure of
  one call about one repository (a 403 or 404, a timeout, output that is not JSON, a list
  shorter than its total_count) is recorded as {"Error": {...}} for that part, and the
  collector shows it as not evaluated.
- Entra ID: a failure of a top-level list (the organization, users, groups, applications,
  service principals, role definitions or role assignments), or a next page it would not
  follow, stops the export. A failure of one object's members or owners, or of one policy
  answer, is recorded as {"Error": {...}} for that item. A next page is followed only when its
  link is the same call with a $skiptoken or a $skip added.
- Google Cloud: a failure of the project's describe, of its policy, of the service account
  list or of the bucket list stops the export. A failure of one call about one service account
  (its keys, its policy) or one bucket (its policy) is recorded as {"Error": {...}} for that
  item, and so is an email or a bucket name that does not fit Google's form for it: it is not
  sent. A key is metadata only; no key material is asked for or kept.
- Falco: one `kubectl logs` call, whole, with the namespace, label selector and start time
  checked against fixed patterns. A failure stops the export and it writes nothing. A log
  line that is not an alert is not passed on, and the manifest counts it.

Real exports hold real account IDs and pod specs. Output is refused inside a git work
tree unless git ignores the path, and every file is created with mode 0600.
"""

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

from ..v2.collectors.events import detect
from ..v2.collectors.manifest import FILES, FORMAT, MANIFEST, sha256
from ..v2.schema import ts

# Namespaces are cluster-scoped; their labels decide a NetworkPolicy namespaceSelector.
K8S_KINDS = "pods,services,serviceaccounts,networkpolicies,namespaces"

# Command prefixes run() accepts. Each is a read: AWS operations named get- or list-,
# `kubectl get`, `kubectl config current-context` (reads the local kubeconfig only), and
# `git check-ignore` (reads the local repository only).
READ_ONLY = (
    ("aws", "iam", "get-account-authorization-details"),
    ("aws", "s3api", "list-buckets"),
    ("aws", "s3api", "get-bucket-tagging"),
    ("kubectl", "config", "current-context"),
    ("kubectl", "get", K8S_KINDS),
    ("git", "check-ignore"),
)

BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]$")
AWS_ERROR = re.compile(r"An error occurred \(([A-Za-z0-9.]+)\)")
ACCOUNT = re.compile(r"^arn:aws[a-z-]*:iam::([0-9]{12}):")
TIMEOUT = 300
BUCKET_TIMEOUT = 60
# Pod specs can carry secrets in env values and in the last-applied annotation. The
# collector reads neither, so the export does not keep them.
DROP_ANNOTATION = "kubectl.kubernetes.io/last-applied-configuration"


class ExportError(RuntimeError):
    pass


class CommandFailed(ExportError):
    def __init__(self, argv, code, stderr, error_code):
        self.argv, self.code, self.stderr, self.error_code = argv, code, stderr or "", error_code
        super().__init__(f"{' '.join(argv[:3])} failed ({error_code or f'exit {code}'}): {self.stderr.strip()[:300]}")


# GitHub: the REST paths `gh api` may GET, whole. A login, a repository name and an encoded
# branch name hold no "{", ":", "?", "&" or "/" of their own, so gh cannot fill in a
# placeholder and a name cannot add a query or a path segment.
_LOGIN = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}"
_REPO = r"(?!\.\.?/)[A-Za-z0-9._-]{1,100}"
_BRANCH = r"(?!\.\.?(?:\?|$))[A-Za-z0-9._~%-]{1,800}"
_PAGE = r"per_page=100&page=[1-9][0-9]{0,2}"
GH_READS = tuple(re.compile(p) for p in (
    rf"users/{_LOGIN}",
    r"user",
    rf"orgs/{_LOGIN}/repos\?type=all&{_PAGE}",
    rf"users/{_LOGIN}/repos\?type=owner&{_PAGE}",
    rf"user/repos\?affiliation=owner&{_PAGE}",
    rf"repos/{_LOGIN}/{_REPO}/rulesets\?includes_parents=true&{_PAGE}",
    rf"repos/{_LOGIN}/{_REPO}/rules/branches/{_BRANCH}\?{_PAGE}",
    rf"repos/{_LOGIN}/{_REPO}/branches/{_BRANCH}",
    rf"repos/{_LOGIN}/{_REPO}/actions/permissions/workflow",
    rf"repos/{_LOGIN}/{_REPO}/keys\?{_PAGE}",
    rf"repos/{_LOGIN}/{_REPO}/actions/secrets\?{_PAGE}",
    rf"repos/{_LOGIN}/{_REPO}/actions/workflows\?{_PAGE}",
    rf"repos/{_LOGIN}/{_REPO}/actions/oidc/customization/sub",
    rf"repos/{_LOGIN}/{_REPO}/environments\?{_PAGE}",
))
LOGIN = re.compile(_LOGIN)
REPO_NAME = re.compile(r"(?!\.\.?$)[A-Za-z0-9._-]{1,100}")
HTTP_ERROR = re.compile(r"\(?HTTP ([0-9]{3})\)?")
GH_TIMEOUT = 60
PER_PAGE = 100
MAX_PAGES = 100


# Falco: `kubectl logs` is allowed in one form only, every argument in its place. A namespace is
# a DNS label. A selector is one to ten key=value requirements with no other operator, so it
# cannot start with "-" or hold a space. The start time is written as ts() writes it.
_NAMESPACE = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
_LABEL = r"[A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?"
_REQUIREMENT = rf"(?:{_NAMESPACE}(?:\.{_NAMESPACE})*/)?{_LABEL}=(?:{_LABEL})?"
NAMESPACE = re.compile(_NAMESPACE)
SELECTOR = re.compile(rf"{_REQUIREMENT}(?:,{_REQUIREMENT}){{0,9}}")
SINCE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
LOGS_FLAGS = ("--all-containers=false", "--prefix=false", "--tail=-1")


def _logs_allowed(argv):
    return (len(argv) == 11 and list(argv[:3]) == ["kubectl", "logs", "--namespace"]
            and NAMESPACE.fullmatch(argv[3]) is not None and argv[4] == "--selector"
            and SELECTOR.fullmatch(argv[5]) is not None and argv[6] == "--since-time"
            and SINCE.fullmatch(argv[7]) is not None and tuple(argv[8:]) == LOGS_FLAGS)


def allowed(argv):
    if tuple(argv[:1]) == ("gcloud",):
        return any(len(argv) == len(call) and all(part.fullmatch(arg) for part, arg in zip(call, argv))
                   for call in GCLOUD_READS)
    if tuple(argv[:2]) == ("gh", "api"):
        return len(argv) == 3 and any(p.fullmatch(argv[2]) for p in GH_READS)
    if tuple(argv[:2]) == ("az", "rest"):
        return (argv[2:5] == ["--method", "get", "--url"] and argv[6:] == ["--output", "json"]
                and any(p.fullmatch(argv[5]) for p in AZ_READS))
    if tuple(argv[:2]) == ("kubectl", "logs"):
        return _logs_allowed(argv)
    return any(tuple(argv[:len(p)]) == p for p in READ_ONLY)


def run(argv, timeout=TIMEOUT, cwd=None, binary=False):
    """Run one listed read. With binary, stdout comes back as bytes, cut nowhere and decoded
    by nobody; stderr is text either way."""
    argv = [str(a) for a in argv]
    if not allowed(argv):
        raise ExportError(f"refusing to run a command that is not on the read-only list: {argv[:3]}")
    try:
        proc = subprocess.run(argv, capture_output=True, text=not binary, timeout=timeout, check=False, cwd=cwd,
                              stdin=subprocess.DEVNULL)
    except FileNotFoundError as exc:
        raise ExportError(f"{argv[0]} is not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise CommandFailed(argv, None, f"no answer in {timeout} s", "Timeout") from exc
    stderr = proc.stderr.decode("utf-8", "replace") if binary else proc.stderr
    if proc.returncode != 0:
        m = AWS_ERROR.search(stderr or "")
        raise CommandFailed(argv, proc.returncode, stderr, m.group(1) if m else None)
    return proc.stdout


def run_json(argv, what, timeout=TIMEOUT):
    out = run(argv, timeout)
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise ExportError(f"{what}: the output is not complete JSON ({exc})") from exc


def _git_root(path):
    for p in [path, *path.parents]:
        if (p / ".git").exists():
            return p
    return None


def prepare_output(out):
    """Create the directory (mode 0700) and refuse it inside a git work tree unless ignored."""
    out = Path(out).resolve()
    created = not out.exists()
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    root = _git_root(out)
    if root is not None:
        try:
            run(["git", "check-ignore", "-q", "--", str(out)], timeout=30, cwd=root)
        except ExportError as exc:
            if created:
                try:
                    out.rmdir()
                except OSError:
                    pass
            raise ExportError(f"{out} is inside the git work tree {root} and git does not ignore it;"
                              " an export holds real account data and must never be committed") from exc
    return out


def _write(out, files, manifest_name, manifest):
    """Write every file to a temporary name first, then move them into place, manifest last."""
    temps = []
    try:
        for name, data in [*files.items(), (manifest_name, None)]:
            if data is None:
                manifest["files"] = {n: sha256(d) for n, d in files.items()}
                data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
            fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=out)  # mkstemp creates mode 0600
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.chmod(tmp, 0o600)
            temps.append((tmp, out / name))
        for tmp, final in temps:
            os.replace(tmp, final)
    finally:
        for tmp, _ in temps:
            if os.path.exists(tmp):
                os.unlink(tmp)


def _dump(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def account_id(iam):
    for key, arn_key in (("RoleDetailList", "Arn"), ("UserDetailList", "Arn"), ("GroupDetailList", "Arn"),
                         ("Policies", "Arn")):
        for item in iam.get(key) or []:
            m = ACCOUNT.match(str(item.get(arn_key, "")))
            if m:
                return m.group(1)
    return None


def _tags(bucket):
    name = bucket.get("Name")
    if not isinstance(name, str) or not BUCKET_NAME.fullmatch(name):
        return {"Error": {"Code": "InvalidBucketName", "Message": "the name was not passed to the CLI"}}
    argv = ["aws", "s3api", "get-bucket-tagging", "--bucket", name, "--output", "json"]
    region = bucket.get("BucketRegion")
    if isinstance(region, str) and REGION.fullmatch(region):
        argv += ["--region", region]
    try:
        data = run_json(argv, f"tags of {name}", BUCKET_TIMEOUT)
    except CommandFailed as exc:
        if exc.error_code == "NoSuchTagSet":
            return {"TagSet": []}
        return {"Error": {"Code": exc.error_code or "Failed", "Message": exc.stderr.strip()[:300]}}
    except ExportError as exc:
        return {"Error": {"Code": "BadOutput", "Message": str(exc)[:300]}}
    if not isinstance(data, dict) or not isinstance(data.get("TagSet"), list):
        return {"Error": {"Code": "BadOutput", "Message": "no TagSet list in the output"}}
    return {"TagSet": data["TagSet"]}


def export_aws(out, clock):
    out = prepare_output(out)
    iam = run_json(["aws", "iam", "get-account-authorization-details", "--output", "json"], "IAM")
    if not isinstance(iam, dict) or not isinstance(iam.get("RoleDetailList"), list):
        raise ExportError("IAM: the output has no RoleDetailList")
    buckets = run_json(["aws", "s3api", "list-buckets", "--output", "json"], "bucket list")
    if not isinstance(buckets, dict) or not isinstance(buckets.get("Buckets"), list):
        raise ExportError("bucket list: the output has no Buckets list")
    tags = {}
    for b in buckets["Buckets"]:
        tags[str(b.get("Name"))] = _tags(b)
    names = FILES["aws"]
    manifest = {"format": FORMAT, "kind": "aws", "exported_at": clock.now(), "account_id": account_id(iam),
                "not_evaluated": {n: t["Error"]["Code"] for n, t in sorted(tags.items()) if "Error" in t}}
    _write(out, {names["iam"]: _dump(iam), names["buckets"]: _dump(buckets), names["tags"]: _dump(tags)},
           MANIFEST["aws"], manifest)
    return manifest


def _strip(item):
    md = item.get("metadata") or {}
    (md.get("annotations") or {}).pop(DROP_ANNOTATION, None)
    spec = item.get("spec") or {}
    for group in ("containers", "initContainers", "ephemeralContainers"):
        for c in spec.get(group) or []:
            for env in c.get("env") or []:
                if "value" in env:
                    env["value"] = "<removed by export>"
    return item


def export_k8s(out, clock, cluster_name=None):
    out = prepare_output(out)
    context = run(["kubectl", "config", "current-context"], timeout=30).strip()
    if not context:
        raise ExportError("kubectl has no current context")
    # Pin the context just read, so a context switch during the export cannot mix clusters.
    data = run_json(["kubectl", "get", K8S_KINDS, "-A", "-o", "json", "--context", context], "kubectl")
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise ExportError("kubectl: the output has no items list")
    data["items"] = [_strip(i) for i in data["items"]]
    manifest = {"format": FORMAT, "kind": "k8s", "exported_at": clock.now(), "context": context,
                "cluster": cluster_name or context}
    _write(out, {FILES["k8s"]["k8s"]: _dump(data)}, MANIFEST["k8s"], manifest)
    return manifest


# --- GitHub --------------------------------------------------------------------------------

GH_PARTS = ("rulesets", "branch_rules", "branch", "workflow_permissions", "deploy_keys", "secrets", "workflows",
            "oidc_subject", "environments")
# What the export keeps of the OIDC subject answer and of each environment. An environment's
# reviewers and the ids and links of each item are not needed, so they are not kept.
OIDC_KEYS = ("use_default", "use_immutable_subject", "sub_claim_prefix", "include_claim_keys")
ENVIRONMENT_KEYS = ("name", "deployment_branch_policy", "protection_rules")
GH_FORMAT = "codeguardian.github-export/v1"


def _gh(path, what):
    return run_json(["gh", "api", path], what, GH_TIMEOUT)


def _pages(base, what, key=None):
    """Every page of a list. With key, each page is an object with total_count and a list
    under key, and the whole list must hold total_count items."""
    items, total = [], None
    for page in range(1, MAX_PAGES + 1):
        data = _gh(f"{base}per_page={PER_PAGE}&page={page}", what)
        if key is None:
            if not isinstance(data, list):
                raise ExportError(f"{what}: the answer is not a list")
            batch = data
        else:
            if not (isinstance(data, dict) and isinstance(data.get(key), list) and isinstance(data.get("total_count"), int)):
                raise ExportError(f"{what}: the answer has no total_count and {key} list")
            batch, total = data[key], data["total_count"]
        items += batch
        if len(batch) < PER_PAGE or (total is not None and len(items) >= total):
            break
    else:
        raise ExportError(f"{what}: more than {MAX_PAGES} pages")
    if key is None:
        return items
    if len(items) != total:
        raise ExportError(f"{what}: listed {len(items)} of {total}")
    return {"total_count": total, key: items}


def _object(path, what):
    data = _gh(path, what)
    if not isinstance(data, dict):
        raise ExportError(f"{what}: the answer is not an object")
    return data


def _part(fn):
    """One call about one repository. Any failure is that part's Error, never a gap."""
    try:
        return fn()
    except CommandFailed as exc:
        m = HTTP_ERROR.search(exc.stderr)
        code = f"HTTP {m.group(1)}" if m else (exc.error_code or "Failed")
        return {"Error": {"Code": code, "Message": exc.stderr.strip()[:300]}}
    except ExportError as exc:
        return _error("BadOutput", str(exc)[:300])


def _error(code, message):
    return {"Error": {"Code": code, "Message": message}}


def _branch_ok(branch):
    return isinstance(branch, str) and 0 < len(branch) <= 255 and branch not in (".", "..") and branch.isprintable()


def _oidc_subject(answer):
    return {k: answer[k] for k in OIDC_KEYS if k in answer}


def _environment(env, what):
    """Name, deployment branch policy and the type of each protection rule. A field the
    answer leaves out stays out, so the collector can tell it from a null."""
    if not isinstance(env, dict) or not isinstance(env.get("name"), str) or not env["name"]:
        raise ExportError(f"{what}: an environment without a name")
    out = {k: env[k] for k in ENVIRONMENT_KEYS if k in env}
    if isinstance(out.get("protection_rules"), list):
        out["protection_rules"] = [{"type": r.get("type")} if isinstance(r, dict) else r for r in out["protection_rules"]]
    return out


def _environments(base, what):
    data = _pages(base + "environments?", f"{what} environments", "environments")
    return {"total_count": data["total_count"],
            "environments": [_environment(e, f"{what} environments") for e in data["environments"]]}


def _drop_key(key):
    # A deploy key's public key is not needed, so the export does not keep it.
    return {k: v for k, v in key.items() if k != "key"} if isinstance(key, dict) else key


def _repository(repo):
    owner, name = repo["full_name"].split("/")
    entry = {"repository": repo}
    if not (LOGIN.fullmatch(owner) and REPO_NAME.fullmatch(name)):
        return {**entry, **{p: _error("InvalidName", "the name was not passed to the CLI") for p in GH_PARTS}}
    base, what = f"repos/{owner}/{name}/", repo["full_name"]
    entry["rulesets"] = _part(lambda: _pages(base + "rulesets?includes_parents=true&", f"{what} rulesets"))
    branch = repo.get("default_branch")
    if _branch_ok(branch):
        b = quote(branch, safe="")
        entry["branch_rules"] = _part(lambda: _pages(base + f"rules/branches/{b}?", f"{what} branch rules"))
        entry["branch"] = _part(lambda: _object(base + f"branches/{b}", f"{what} branch"))
    else:
        code = "NoDefaultBranch" if branch is None else "InvalidBranchName"
        entry["branch_rules"] = entry["branch"] = _error(code, "the default branch was not passed to the CLI")
    entry["workflow_permissions"] = _part(lambda: _object(base + "actions/permissions/workflow",
                                                          f"{what} workflow permissions"))
    entry["deploy_keys"] = _part(lambda: [_drop_key(k) for k in _pages(base + "keys?", f"{what} deploy keys")])
    entry["secrets"] = _part(lambda: _pages(base + "actions/secrets?", f"{what} secrets", "secrets"))
    entry["workflows"] = _part(lambda: _pages(base + "actions/workflows?", f"{what} workflows", "workflows"))
    entry["oidc_subject"] = _part(lambda: _oidc_subject(_object(base + "actions/oidc/customization/sub",
                                                                f"{what} OIDC subject settings")))
    entry["environments"] = _part(lambda: _environments(base, what))
    return entry


def export_github(out, clock, owner):
    if not isinstance(owner, str) or not LOGIN.fullmatch(owner):
        raise ExportError("the owner is not a GitHub login (letters, digits and hyphens, up to 39)")
    out = prepare_output(out)
    acct = _object(f"users/{owner}", "account")
    login = acct.get("login")
    if acct.get("type") not in ("User", "Organization") or not isinstance(login, str) or login.lower() != owner.lower():
        raise ExportError("account: the answer is not the User or Organization asked for")
    if acct["type"] == "Organization":
        listing, base = "organization", f"orgs/{login}/repos?type=all&"
    else:
        try:
            me = _object("user", "authenticated user").get("login")
        except ExportError:
            me = None
        own = isinstance(me, str) and me.lower() == login.lower()
        listing, base = ("owner", "user/repos?affiliation=owner&") if own else ("public", f"users/{login}/repos?type=owner&")
    repos = _pages(base, "repository list")
    for r in repos:
        full = r.get("full_name") if isinstance(r, dict) else None
        if not isinstance(full, str) or full.count("/") != 1 or not all(full.split("/")) \
                or full.split("/")[0].lower() != login.lower():
            raise ExportError(f"repository list: an entry is not a repository of {login}")
    data = {"format": GH_FORMAT, "account": {k: acct.get(k) for k in ("login", "type", "public_repos")},
            "listing": listing, "repositories": [_repository(r) for r in repos]}
    not_evaluated = {}
    for e in data["repositories"]:
        bad = {p: e[p]["Error"]["Code"] for p in GH_PARTS if isinstance(e[p], dict) and set(e[p]) == {"Error"}}
        if bad:
            not_evaluated[e["repository"]["full_name"]] = bad
    manifest = {"format": FORMAT, "kind": "github", "exported_at": clock.now(), "owner": login, "listing": listing,
                "not_evaluated": not_evaluated}
    _write(out, {FILES["github"]["github"]: _dump(data)}, MANIFEST["github"], manifest)
    return manifest


# --- Microsoft Entra ID (slice 5) ----------------------------------------------------------

GRAPH = "https://graph.microsoft.com/v1.0/"
_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
GUID = re.compile(_GUID)
# Each top-level call, whole, as the export makes it first. $select is used where the
# reference says the call supports it; the role definitions page names no $select.
ENTRA_LISTS = {
    "organization": "organization?$select=id,displayName",
    "users": "users?$select=id,userPrincipalName,displayName,accountEnabled,userType",
    "groups": "groups?$select=id,displayName,securityEnabled,isAssignableToRole",
    "applications": "applications?$select=id,appId,displayName,passwordCredentials,keyCredentials",
    "service_principals": "servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled",
    "role_definitions": "roleManagement/directory/roleDefinitions",
    "role_assignments": "roleManagement/directory/roleAssignments?$select=principalId,roleDefinitionId,directoryScopeId",
}
SECURITY_DEFAULTS = "policies/identitySecurityDefaultsEnforcementPolicy"
CONDITIONAL_ACCESS = "identity/conditionalAccess/policies"
# The calls about one object: its ID, a GUID, is the only part that varies. The last one reads
# the service principals among a group's members. On a real tenant (2026-12-07) the member list
# of Graph v1.0 left every service principal out, and this call gave them, in entries with no
# @odata.type. It is the only cast on the list: no other text after members/ passes. The fifth
# (slice 6) reads an application's federated identity credentials: which tokens of another
# identity provider Entra ID takes for it.
ENTRA_ITEMS = ("groups/{}/members", "applications/{}/owners", "servicePrincipals/{}/owners",
               "groups/{}/members/microsoft.graph.servicePrincipal",
               "applications/{}/federatedIdentityCredentials")
SERVICE_PRINCIPAL_TYPE = "#microsoft.graph.servicePrincipal"


def _paged(path):
    sep = "&" if "?" in path else r"\?"
    return path + rf"(?:{sep}\$skiptoken=[A-Za-z0-9%._~-]{{1,4096}}|{sep}\$skip=[0-9]{{1,9}})?"


AZ_READS = tuple(re.compile(re.escape(GRAPH) + p) for p in (
    *(_paged(re.escape(c)) for c in ENTRA_LISTS.values()),
    *(_paged(re.escape(i).replace(re.escape("{}"), _GUID)) for i in ENTRA_ITEMS),
    re.escape(SECURITY_DEFAULTS),
    _paged(re.escape(CONDITIONAL_ACCESS)),
))
GRAPH_ERROR = re.compile(r'"code"\s*:\s*"([A-Za-z0-9_.]{1,80})"')
AZ_TIMEOUT = 60
ENTRA_MAX_PAGES = 500
ENTRA_FORMAT = "codeguardian.entra-export/v3"
# What the export keeps of each answer. A credential keeps its metadata only: no hint, no
# key, no secret text.
USER_KEYS = ("id", "userPrincipalName", "displayName", "accountEnabled", "userType")
GROUP_KEYS = ("id", "displayName", "securityEnabled", "isAssignableToRole")
APPLICATION_KEYS = ("id", "appId", "displayName", "passwordCredentials", "keyCredentials")
SERVICE_PRINCIPAL_KEYS = ("id", "appId", "displayName", "servicePrincipalType", "accountEnabled")
ROLE_KEYS = ("id", "displayName", "isBuiltIn", "templateId")
ASSIGNMENT_KEYS = ("principalId", "roleDefinitionId", "directoryScopeId")
REF_KEYS = ("id", "@odata.type")
CREDENTIAL_KEYS = ("keyId", "displayName", "endDateTime", "type")
FEDERATED_KEYS = ("name", "issuer", "subject", "audiences")
POLICY_KEYS = ("id", "displayName", "state", "conditions", "grantControls")


class NextLinkRefused(ExportError):
    pass


def _az(url, what):
    return run_json(["az", "rest", "--method", "get", "--url", url, "--output", "json"], what, AZ_TIMEOUT)


def _next_url(path, link, what):
    """The URL of the next page: the same call with only its $skiptoken or $skip added. A link
    to another host, version or path, or one that changes the query, is not followed."""
    call = urlsplit(GRAPH + path)
    nxt = urlsplit(str(link))
    if (nxt.scheme, nxt.netloc, nxt.path, nxt.fragment) != (call.scheme, call.netloc, call.path, ""):
        raise NextLinkRefused(f"{what}: the next page link is not the same call, so it was not followed")
    params = parse_qsl(nxt.query, keep_blank_values=True)
    added = [(k, v) for k, v in params if k in ("$skiptoken", "$skip")]
    if len(added) != 1 or [kv for kv in params if kv not in added] != parse_qsl(call.query, keep_blank_values=True) \
            or not added[0][1] or (added[0][0] == "$skip" and not re.fullmatch(r"[0-9]{1,9}", added[0][1])):
        raise NextLinkRefused(f"{what}: the next page link changes the query, so it was not followed")
    return f"{GRAPH}{path}{'&' if call.query else '?'}{added[0][0]}={quote(added[0][1], safe='')}"


def _graph_list(path, what):
    """Every page of a Graph list."""
    url, items = GRAPH + path, []
    for _ in range(ENTRA_MAX_PAGES):
        data = _az(url, what)
        if not (isinstance(data, dict) and isinstance(data.get("value"), list)):
            raise ExportError(f"{what}: the answer has no value list")
        items += data["value"]
        if "@odata.nextLink" not in data:
            return items
        url = _next_url(path, data["@odata.nextLink"], what)
    raise ExportError(f"{what}: more than {ENTRA_MAX_PAGES} pages")


def _keep(obj, keys):
    return {k: obj[k] for k in keys if k in obj}


def _credentials(creds):
    if not (isinstance(creds, list) and all(isinstance(c, dict) for c in creds)):
        return None
    return [_keep(c, CREDENTIAL_KEYS) for c in creds]


def _objects(name, keys):
    """A top-level list, each entry an object with a GUID id, cut to keys."""
    items = _graph_list(ENTRA_LISTS[name], name)
    for i in items:
        if not (isinstance(i, dict) and isinstance(i.get("id"), str) and GUID.fullmatch(i["id"])):
            raise ExportError(f"{name}: an entry is not an object with an id of GUID form")
    return [_keep(i, keys) for i in items]


def _entra_part(fn):
    """One call about one object or one policy. Any failure is that item's Error."""
    try:
        return fn()
    except CommandFailed as exc:
        m = GRAPH_ERROR.search(exc.stderr)
        return _error(m.group(1) if m else (exc.error_code or "Failed"), exc.stderr.strip()[:300])
    except NextLinkRefused as exc:
        return _error("NextLinkRefused", str(exc)[:300])
    except ExportError as exc:
        return _error("BadOutput", str(exc)[:300])


def _refs(path, what):
    items = _graph_list(path, what)
    if not all(isinstance(i, dict) and isinstance(i.get("id"), str) and GUID.fullmatch(i["id"]) for i in items):
        raise ExportError(f"{what}: an entry is not an object with an id of GUID form")
    return [_keep(i, REF_KEYS) for i in items]


def _members(group_id, what):
    """A group's members: its member list, then the service principals among them, which that
    list leaves out. The second answer carries no type, so each of its entries gets one. An ID
    that both answers hold is written once, as the member list gave it."""
    members = _refs(ENTRA_ITEMS[0].format(group_id), what)
    seen = {m["id"].lower() for m in members}
    for m in _refs(ENTRA_ITEMS[3].format(group_id), f"{what} (service principals)"):
        if m["id"].lower() not in seen:
            seen.add(m["id"].lower())
            members.append({"id": m["id"], "@odata.type": SERVICE_PRINCIPAL_TYPE})
    return members


def _federated(app_id, what):
    """An application's federated identity credentials, cut to the four fields that say which
    token they admit. The description, which anyone who can edit the application writes, is
    not kept."""
    items = _graph_list(ENTRA_ITEMS[4].format(app_id), what)
    if not all(isinstance(i, dict) for i in items):
        raise ExportError(f"{what}: an entry is not an object")
    return [_keep(i, FEDERATED_KEYS) for i in items]


def _security_defaults():
    data = _az(GRAPH + SECURITY_DEFAULTS, "security defaults")
    if not isinstance(data, dict):
        raise ExportError("security defaults: the answer is not an object")
    return _keep(data, ("isEnabled",))


def _policies():
    items = _graph_list(CONDITIONAL_ACCESS, "Conditional Access policies")
    return [_keep(p, POLICY_KEYS) if isinstance(p, dict) else p for p in items]


def export_entra(out, clock):
    out = prepare_output(out)
    orgs = _objects("organization", ("id", "displayName"))
    if len(orgs) != 1:
        raise ExportError(f"organization: {len(orgs)} entries, not one")
    users = _objects("users", USER_KEYS)
    groups = _objects("groups", GROUP_KEYS)
    applications = _objects("applications", APPLICATION_KEYS)
    for a in applications:
        for key in ("passwordCredentials", "keyCredentials"):
            if key in a:
                a[key] = _credentials(a[key])
    service_principals = _objects("service_principals", SERVICE_PRINCIPAL_KEYS)
    roles = _objects("role_definitions", ROLE_KEYS)
    assignments = _graph_list(ENTRA_LISTS["role_assignments"], "role_assignments")
    if not all(isinstance(a, dict) for a in assignments):
        raise ExportError("role_assignments: an entry is not an object")
    not_evaluated = {}

    def items(kind, objs, read, label):
        entries = []
        for o in objs:
            what = f"{label} of {kind} {o['id']}"
            answer = _entra_part(lambda: read(o["id"], what))
            if isinstance(answer, dict):
                not_evaluated[what] = answer["Error"]["Code"]
            entries.append({kind: o, label: answer})
        return entries

    data = {"format": ENTRA_FORMAT, "organization": orgs[0], "users": users,
            "groups": items("group", groups, _members, "members"),
            "applications": items("application", applications,
                                  lambda i, what: _refs(ENTRA_ITEMS[1].format(i), what), "owners"),
            "service_principals": items("service_principal", service_principals,
                                        lambda i, what: _refs(ENTRA_ITEMS[2].format(i), what), "owners"),
            "role_definitions": roles, "role_assignments": [_keep(a, ASSIGNMENT_KEYS) for a in assignments],
            "security_defaults": _entra_part(_security_defaults),
            "conditional_access": _entra_part(_policies)}
    for e in data["applications"]:
        what = f"federated credentials of application {e['application']['id']}"
        e["federated_credentials"] = _entra_part(lambda: _federated(e["application"]["id"], what))
        if isinstance(e["federated_credentials"], dict):
            not_evaluated[what] = e["federated_credentials"]["Error"]["Code"]
    for key, label in (("security_defaults", "security defaults"), ("conditional_access", "Conditional Access policies")):
        if isinstance(data[key], dict) and set(data[key]) == {"Error"}:
            not_evaluated[label] = data[key]["Error"]["Code"]
    manifest = {"format": FORMAT, "kind": "entra", "exported_at": clock.now(), "tenant_id": orgs[0]["id"].lower(),
                "not_evaluated": not_evaluated}
    _write(out, {FILES["entra"]["entra"]: _dump(data)}, MANIFEST["entra"], manifest)
    return manifest


# --- Google Cloud (slice 10a) ------------------------------------------------------------------

# The forms of the three values a call may hold, from Google's reference (read 2026-12-14). A
# project ID: 6 to 30 lowercase letters, digits and hyphens, starting with a letter and not
# ending in a hyphen. A service account's email: a name of lowercase letters, digits and
# hyphens, then a host under gserviceaccount.com (NAME@PROJECT.iam.gserviceaccount.com,
# PROJECT@appspot.gserviceaccount.com, NUMBER-compute@developer.gserviceaccount.com). A bucket
# name: 3 to 222 lowercase letters, digits, hyphens, underscores and dots, starting and ending
# with a letter or a digit. None can start with "-", so none reads as an option, and a bucket
# name holds no "*", "?", "[" or "/", so its URL names one bucket and no object.
_GCP_PROJECT = r"[a-z][a-z0-9-]{4,28}[a-z0-9]"
_GCP_EMAIL = r"[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,200}\.gserviceaccount\.com"
_GCP_BUCKET = r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]"
GCP_PROJECT, GCP_EMAIL, GCP_BUCKET = (re.compile(p) for p in (_GCP_PROJECT, _GCP_EMAIL, _GCP_BUCKET))
# Every gcloud call the export may make, whole: each argument is these words or a value of its
# form, and the count of arguments is the call's. --format=json is the one option beside
# --project and --iam-account, each written with "=", so a value is never an argument of its own.
GCLOUD_READS = tuple(tuple(re.compile(part) for part in call) for call in (
    ("gcloud", "projects", "describe", _GCP_PROJECT, "--format=json"),
    ("gcloud", "projects", "get-iam-policy", _GCP_PROJECT, "--format=json"),
    ("gcloud", "iam", "service-accounts", "list", f"--project={_GCP_PROJECT}", "--format=json"),
    ("gcloud", "iam", "service-accounts", "keys", "list", f"--iam-account={_GCP_EMAIL}", f"--project={_GCP_PROJECT}",
     "--format=json"),
    ("gcloud", "iam", "service-accounts", "get-iam-policy", _GCP_EMAIL, f"--project={_GCP_PROJECT}", "--format=json"),
    ("gcloud", "storage", "buckets", "list", f"--project={_GCP_PROJECT}", "--format=json"),
    ("gcloud", "storage", "buckets", "get-iam-policy", f"gs://{_GCP_BUCKET}", "--format=json"),
))
GCP_FORMAT = "codeguardian.gcp-export/v1"
GCP_TIMEOUT = 60
# The status a failed call names, for the code of an item's Error: a status of Google's APIs, or
# the HTTP status `gcloud storage` prints. The real error text has not been read from a real
# project; any other failure has the code Failed, and a timeout Timeout.
GCP_STATUS = re.compile(r"\b(PERMISSION_DENIED|NOT_FOUND|UNAUTHENTICATED|INVALID_ARGUMENT|FAILED_PRECONDITION"
                        r"|RESOURCE_EXHAUSTED|DEADLINE_EXCEEDED|UNAVAILABLE|INTERNAL)\b")
GCP_HTTP = re.compile(r"\bHTTPError ([0-9]{3})\b")
# What the export keeps of each answer. A key keeps its name, its type, its two times and whether
# it is disabled (slice 10b): no private or public key data, which a list does not return and the
# export would drop if it did.
GCP_PROJECT_KEYS = ("projectId", "projectNumber", "name")
GCP_ACCOUNT_KEYS = ("email", "uniqueId", "displayName", "disabled")
GCP_KEY_KEYS = ("name", "keyType", "validAfterTime", "validBeforeTime", "disabled")
GCP_BUCKET_KEYS = ("name", "labels")
GCP_BINDING_KEYS = ("role", "members", "condition")
GCP_CONDITION_KEYS = ("title", "expression")


def _gcloud(args, what):
    return run_json(["gcloud", *args, "--format=json"], what, GCP_TIMEOUT)


def _gcp_policy(data, what):
    """An allow policy cut to its bindings: each one's role, members and condition, and of the
    condition its title and expression. A policy with no binding has no bindings key."""
    if not isinstance(data, dict) or not isinstance(data.get("bindings", []), list) \
            or not all(isinstance(b, dict) for b in data.get("bindings", [])):
        raise ExportError(f"{what}: the answer is not a policy with a list of bindings")
    bindings = []
    for b in data.get("bindings", []):
        kept = _keep(b, GCP_BINDING_KEYS)
        if isinstance(kept.get("condition"), dict):
            kept["condition"] = _keep(kept["condition"], GCP_CONDITION_KEYS)
        bindings.append(kept)
    return {"bindings": bindings}


def _gcp_keys(data, what):
    """A key list cut to the fields kept. Every key is written with its disabled flag: what
    gcloud gave, of any form, or false when it gave none. The reference gives the flag as a
    boolean ("The key status."), and a JSON answer may leave a false one out; this was not
    measured on a real project. So a key with no flag in a file is one an older export wrote."""
    if not (isinstance(data, list) and all(isinstance(k, dict) for k in data)):
        raise ExportError(f"{what}: the answer is not a list of keys")
    return [{"disabled": False, **_keep(k, GCP_KEY_KEYS)} for k in data]


def _gcp_part(fn):
    """One call about one service account or one bucket. Any failure is that item's Error."""
    try:
        return fn()
    except CommandFailed as exc:
        status, http = GCP_STATUS.search(exc.stderr), GCP_HTTP.search(exc.stderr)
        code = status.group(1) if status else f"HTTP {http.group(1)}" if http else (exc.error_code or "Failed")
        return _error(code, exc.stderr.strip()[:300])
    except ExportError as exc:
        return _error("BadOutput", str(exc)[:300])


def export_gcp(out, clock, project):
    if not isinstance(project, str) or not GCP_PROJECT.fullmatch(project):
        raise ExportError("the project is not a Google Cloud project ID (6 to 30 lowercase letters, digits and"
                          " hyphens, starting with a letter)")
    out = prepare_output(out)
    described = _gcloud(["projects", "describe", project], "project")
    if not isinstance(described, dict) or described.get("projectId") != project:
        raise ExportError("project: the answer is not the project asked for")
    policy = _gcp_policy(_gcloud(["projects", "get-iam-policy", project], "project policy"), "project policy")
    accounts = _gcloud(["iam", "service-accounts", "list", f"--project={project}"], "service account list")
    if not (isinstance(accounts, list)
            and all(isinstance(a, dict) and isinstance(a.get("email"), str) and a["email"] for a in accounts)):
        raise ExportError("service account list: the answer is not a list of service accounts with an email")
    buckets = _gcloud(["storage", "buckets", "list", f"--project={project}"], "bucket list")
    if not (isinstance(buckets, list)
            and all(isinstance(b, dict) and isinstance(b.get("name"), str) and b["name"] for b in buckets)):
        raise ExportError("bucket list: the answer is not a list of buckets with a name")
    not_evaluated = {}

    def part(what, fits, calls):
        """One item's answer: an Error when its name does not fit the form, so it is not sent,
        or when the call fails."""
        answer = _gcp_part(calls) if fits else _error("InvalidName", "the name was not passed to the CLI")
        if isinstance(answer, dict) and set(answer) == {"Error"}:
            not_evaluated[what] = answer["Error"]["Code"]
        return answer

    data = {"format": GCP_FORMAT, "project": _keep(described, GCP_PROJECT_KEYS), "policy": policy,
            "service_accounts": [], "buckets": []}
    for a in accounts:
        email = a["email"]
        fits = GCP_EMAIL.fullmatch(email) is not None
        keys = part(f"keys of service account {email}", fits, lambda: _gcp_keys(_gcloud(
            ["iam", "service-accounts", "keys", "list", f"--iam-account={email}", f"--project={project}"],
            f"keys of {email}"), f"keys of {email}"))
        allow = part(f"policy of service account {email}", fits, lambda: _gcp_policy(_gcloud(
            ["iam", "service-accounts", "get-iam-policy", email, f"--project={project}"],
            f"policy of {email}"), f"policy of {email}"))
        data["service_accounts"].append({"service_account": _keep(a, GCP_ACCOUNT_KEYS), "keys": keys, "policy": allow})
    for b in buckets:
        name = b["name"]
        allow = part(f"policy of bucket {name}", GCP_BUCKET.fullmatch(name) is not None, lambda: _gcp_policy(_gcloud(
            ["storage", "buckets", "get-iam-policy", f"gs://{name}"], f"policy of {name}"), f"policy of {name}"))
        data["buckets"].append({"bucket": _keep(b, GCP_BUCKET_KEYS), "policy": allow})
    manifest = {"format": FORMAT, "kind": "gcp", "exported_at": clock.now(), "project_id": project,
                "not_evaluated": not_evaluated}
    _write(out, {FILES["gcp"]["gcp"]: _dump(data)}, MANIFEST["gcp"], manifest)
    return manifest


# --- Falco -----------------------------------------------------------------------------------

FALCO_FILE, FALCO_MANIFEST = "falco.ndjson", "falco-manifest.json"
FALCO_NAMESPACE, FALCO_SELECTOR = "falco", "app.kubernetes.io/name=falco"  # the Falco chart's label
TEXT_KEYS = ("rule", "output", "priority")  # and a time, which ts() must read


def falco_alert(line):
    """The alert one log line holds, or None. An alert is a JSON object that the event parser
    takes as Falco's, whose rule, output and priority are text, with a rule name, and whose
    time reads as a time with a time zone."""
    try:
        obj = json.loads(line.decode("utf-8"))  # UnicodeDecodeError is a ValueError
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict) or not all(isinstance(obj.get(k), str) for k in TEXT_KEYS) or not obj["rule"]:
        return None
    try:
        ts(obj.get("time"))
    except ValueError:
        return None
    return obj if detect(obj) == "k8s.runtime" else None


def _falco_before(data_path, manifest_path, cluster):
    """The manifest and the alert lines of an earlier export in the directory, or (None, set())
    if there is none. An earlier export that is not whole, or of another cluster, is refused:
    appending to it would mix two sets."""
    if data_path.is_symlink():
        raise ExportError(f"{data_path} is a link; the export adds alerts to a plain file only")
    if not data_path.exists() and not manifest_path.exists():
        return None, set()
    what = f"the earlier Falco export in {data_path.parent}"
    try:
        m = json.loads(manifest_path.read_text(encoding="utf-8"))
        data = data_path.read_bytes()
    except (OSError, ValueError) as exc:
        raise ExportError(f"{what} has no readable {FALCO_FILE} and {FALCO_MANIFEST}; give another --out") from exc
    if not isinstance(m, dict) or m.get("format") != FORMAT or m.get("kind") != "falco" \
            or not isinstance(m.get("runs"), list) \
            or not all(isinstance(r, dict) and isinstance(r.get("alerts"), int) and isinstance(r.get("not_alerts"), int)
                       for r in m["runs"]):
        raise ExportError(f"{what}: {FALCO_MANIFEST} is not a {FORMAT} falco manifest; give another --out")
    if m.get("files") != {FALCO_FILE: sha256(data)}:
        raise ExportError(f"{what}: {FALCO_FILE} does not match {FALCO_MANIFEST}; an earlier export may have"
                          " stopped half-way or the file was changed; give another --out")
    if m.get("cluster") != cluster:
        raise ExportError(f"{what} holds alerts of another cluster; give another --out")
    return m, {line + b"\n" for line in data.split(b"\n")}


def _append(path, data):
    """Add whole lines at the end, so a reader that follows the file sees them come; create
    the file with mode 0600 if there is none."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
    finally:
        os.close(fd)


def export_falco(out, clock, cluster, since, namespace=FALCO_NAMESPACE, selector=FALCO_SELECTOR):
    """Read the Falco pods' logs since a time and add the alerts not yet in the directory's
    falco.ndjson, one JSON object a line, written again from the parsed alert. The manifest
    lists every run with its time range and counts."""
    if not 0 < len(cluster) <= 253 or not cluster.isprintable():
        raise ExportError("the cluster name must be printable text of 1 to 253 characters")
    if not NAMESPACE.fullmatch(namespace):
        raise ExportError("the namespace is not a Kubernetes namespace name (a DNS label)")
    if not SELECTOR.fullmatch(selector):
        raise ExportError("the selector is not one to ten key=value label requirements")
    try:
        start = ts(since)
    except ValueError as exc:
        raise ExportError("--since is not an RFC 3339 time with a time zone") from exc
    first = clock.now()
    if start > first:
        raise ExportError(f"--since {start} is after the export time {first}")
    out = prepare_output(out)
    data_path, manifest_path = out / FALCO_FILE, out / FALCO_MANIFEST
    before, seen = _falco_before(data_path, manifest_path, cluster)
    stdout = run(["kubectl", "logs", "--namespace", namespace, "--selector", selector, "--since-time", start,
                  *LOGS_FLAGS], binary=True)
    until = clock.now()  # after the call, so the range holds every line it can have read
    # Only a newline ends a line: Falco escapes it inside a JSON string, and a line it did not
    # write cannot cut an alert in two at a carriage return or U+2028.
    lines = stdout.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    new, not_alerts, repeats = [], 0, 0
    for line in lines:
        alert = falco_alert(line)
        if alert is None:
            not_alerts += 1
            continue
        text = (json.dumps(alert, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        if text in seen:
            repeats += 1
            continue
        seen.add(text)
        new.append(text)
    runs = [*(before["runs"] if before else []),
            {"since": start, "until": until, "namespace": namespace, "selector": selector, "log_lines": len(lines),
             "alerts": len(new), "repeats": repeats, "not_alerts": not_alerts}]
    _append(data_path, b"".join(new))
    manifest = {"format": FORMAT, "kind": "falco", "exported_at": until, "cluster": cluster, "runs": runs,
                "alerts": sum(r["alerts"] for r in runs), "not_alerts": sum(r["not_alerts"] for r in runs),
                "files": {FALCO_FILE: sha256(data_path.read_bytes())}}
    fd, tmp = tempfile.mkstemp(prefix=f".{FALCO_MANIFEST}.", dir=out)  # mkstemp creates mode 0600
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(_dump(manifest))
        os.replace(tmp, manifest_path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return {**manifest, "run": runs[-1]}
