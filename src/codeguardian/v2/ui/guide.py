"""Plain words for each rule: what it found, why it matters, and the next step.

The console reads this file and nothing else for those words, so a rule is explained in one
place. The words add to a rule; they never replace it. Every page that shows them shows the
rule's ID beside them, and the finding's own page shows the rule's exact title.

Each entry is (headline, why, next step). A headline is short enough for a list. The next
step is one a person who owns the system can take without being a security specialist; it
names what to change, not a product to buy.

Each entry says no more than its rule tests. A next step is one that makes the rule stop
matching, or it says that the finding stays open. Where a step lets the export read more, it
says that this is a read, for the identity that takes the snapshot.
"""

GUIDE = {
    # --- attack paths ---------------------------------------------------------------------
    "PATH-AI-001": (
        "An AI agent open to the internet can read sensitive data",
        "Anyone who can reach the agent can try to make it act for them. The identity it runs as can read a bucket "
        "marked sensitive, so one successful trick is a data leak.",
        "Break one link of the path: take the agent off the internet, or remove the role's read access to the "
        "sensitive bucket. If the agent needs that bucket, only the first closes the finding. The path below shows "
        "each link."),
    "PATH-AI-002": (
        "An AI agent open to the internet can read a bucket whose tags could not be read",
        "The agent's identity can read a bucket whose tags the snapshot could not read, so the tool cannot say whether "
        "the data in it is sensitive. Until that is known, treat it as if it is.",
        "The bucket's page shows the error. If it is AccessDenied, let the identity that takes the snapshot read the "
        "bucket's tags (s3:GetBucketTagging), and take a new snapshot. Or remove the role's access to the bucket. The "
        "tool reads one tag, data-classification."),
    "PATH-EXPOSED-001": (
        "A pod can be reached from the internet",
        "A Service sends internet traffic to this pod. That may be intended. It matters because whatever the pod can do, "
        "a stranger can now try to make it do.",
        "Check that this pod is meant to be public. If not, change the Service: make it ClusterIP, mark the load "
        "balancer internal, or limit its source ranges. A NetworkPolicy that blocks all traffic from outside turns "
        "this finding into PATH-EXPOSED-001-NP; it does not close it."),
    "PATH-DEPLOY-001": (
        "A GitHub workflow with no known safeguard can reach sensitive data in AWS",
        "A workflow that no gate the tool knows of holds back can take an AWS role, and that role has an S3 permission "
        "on a bucket marked sensitive. Depending on the permission, one merged change or one pushed branch may be "
        "enough to read or change that data.",
        "The notes say which workflows the trust lets in. The finding closes when all of them run from the default "
        "branch with a required status check, or from an environment that requires a reviewer or deploys only from "
        "protected branches. Narrow the trust to that. A status check on another branch does not close it: the tool "
        "does not read that branch's protection. Also cut the role's S3 permissions to what the deploy needs."),
    "PATH-DEPLOY-002": (
        "A GitHub workflow with no known safeguard can reach a bucket whose tags could not be read",
        "A workflow that no gate the tool knows of holds back can take an AWS role with an S3 permission on a bucket "
        "whose tags could not be read, so whether its data is sensitive is not known.",
        "Let the snapshot read the bucket's tags, as POST-S3-001 says, and narrow the role's trust as PATH-DEPLOY-001 "
        "says: to the default branch with a required status check, or to a protected environment."),
    "PATH-ENTRA-001": (
        "An owner with no known privileged role owns an application that holds one",
        "An owner of an application can add a password to it and sign in as it. The tool knows of no privileged role "
        "that this owner holds, but the application holds one, so the owner can take its rights whenever they like.",
        "Remove the owner, or move the privileged role off the application. Owners of a privileged application should "
        "be as trusted, and as well protected, as an administrator."),
    "PATH-ENTRA-002": (
        "A GitHub workflow with no known safeguard can sign in as a privileged Entra ID application",
        "The application trusts tokens from a GitHub workflow that no gate the tool knows of holds back, and the "
        "application holds a privileged directory role. Whoever can run that workflow can use that role.",
        "Narrow the federated credential to the default branch with a required status check, or to an environment "
        "that requires a reviewer or deploys only from protected branches. A status check on another branch does not "
        "close the finding. Review whether the application needs the privileged role at all."),
    "PATH-ENTRA-003": (
        "A GitHub workflow with no known safeguard can sign in as an application whose roles are not known",
        "The workflow can sign in as the application, and the tool could not work out which roles the application "
        "holds; the notes say why. It may be harmless or it may be an administrator.",
        "Read the notes. If they name a group whose members could not be read, let the export's sign-in read group "
        "members (the operator guide names the read-only permission) and take a new snapshot. For any other note, "
        "check the application's roles by hand in Entra ID: a new snapshot will not close the finding. Narrow the "
        "federated credential as PATH-ENTRA-002 says meanwhile."),
    "PATH-ENTRA-004": (
        "An owner with no known privileged role owns an application whose roles are not known",
        "The owner can sign in as the application. The tool could not work out which roles the application holds, so "
        "what the owner gains is not known.",
        "Read the notes, as for PATH-ENTRA-003: a group whose members could not be read needs a new snapshot that can "
        "read them, and any other note needs a check by hand. If the application is privileged, remove the owner."),

    # The same three paths where a NetworkPolicy is the only thing in the way.
    "PATH-AI-001-NP": (
        "Only a network policy keeps the internet from an AI agent that can read sensitive data",
        "The route from the internet to the agent exists, and only NetworkPolicy blocks it. If that is edited or "
        "deleted, or the cluster's network plugin does not enforce it, the agent and the sensitive bucket behind it are "
        "exposed.",
        "Do not rely on the policy alone: take the agent's Service off the internet, or remove the role's read access "
        "to the sensitive bucket."),
    "PATH-AI-002-NP": (
        "Only a network policy keeps the internet from an AI agent that can read a bucket with unread tags",
        "NetworkPolicy blocks the route to the agent, and the agent's identity can read a bucket whose tags could not "
        "be read, so whether its data is sensitive is not known.",
        "Let the snapshot read the bucket's tags, as POST-S3-001 says, and do not rely on the policy alone to keep the "
        "agent private."),
    "PATH-EXPOSED-001-NP": (
        "Only a network policy keeps the internet from a pod",
        "A Service would send internet traffic to this pod, and NetworkPolicy blocks it. Nothing else the tool reads "
        "stands between the pod and strangers.",
        "If the pod is not meant to be public, change the Service so it is not exposed, and keep the policy as a second "
        "barrier."),

    # --- posture: AWS ---------------------------------------------------------------------
    "POST-IAM-001": (
        "A policy on this role allows every action on every resource",
        "Whoever, or whatever, can take the role can do what that policy allows: data, users, billing and logs. A Deny "
        "statement, a permissions boundary or an organisation's policy may still limit it; the tool does not evaluate "
        "those.",
        "Replace the policy with one that lists the actions and resources the role needs. If it is a break-glass "
        "role, limit who can take it and alert when it is used."),
    "POST-IAM-002": (
        "A role's permissions are only partly known",
        "The role has policies whose documents the model does not hold, so it may be able to do more than the console "
        "shows. Other findings about this role may be missing.",
        "Take a new AWS snapshot with the tool's own export, which reads every policy in one call. If the finding "
        "stays, the notes name each policy: check that it is in the export's Policies list and that its document is "
        "JSON."),
    "POST-IAM-003": (
        "Some of a role's policy statements were not evaluated",
        "This role has policy lines the tool did not evaluate; the notes name each. With NotAction, NotResource or a "
        "statement it cannot read, the role may be able to do more than shown. With a Deny statement, a Condition or a "
        "permissions boundary, it may be able to do less.",
        "Read the lines the notes name and decide by hand whether they grant more than the role needs. The finding "
        "stays open while those lines are in the policy."),
    "POST-IAM-004": (
        "This user's policies allow every action on every resource",
        "The IAM user's policies, or its groups' policies, allow every action on every resource. A leaked password or "
        "access key for this user gives all of that away. A Deny statement or a permissions boundary may still limit "
        "it; the tool does not evaluate those.",
        "Give the user only what it needs. For people, prefer short-lived sign-in through a role, with multi-factor "
        "sign-in required."),
    "POST-IAM-005": (
        "A user's permissions are only partly known",
        "The user has policies whose documents the model does not hold, so it may be able to do more than shown.",
        "Take a new AWS snapshot with the tool's own export, which reads every policy in one call. If the finding "
        "stays, the notes name each policy: check that it is in the export's Policies list and that its document is "
        "JSON. A note that starts with group: names a group the export did not hold."),
    "POST-IAM-006": (
        "Some of a user's policy statements were not evaluated",
        "This user has policy lines the tool did not evaluate, or the export did not hold the list of users or of "
        "groups; the notes say which. Its permissions may be wider or narrower than shown.",
        "Read the lines the notes name and decide by hand whether they grant more than the user needs. If a note says "
        "a list was not in the export, take a snapshot that holds it."),
    "POST-IAM-007": (
        "The tool could not work out who may take this role",
        "The role's trust policy could not be read, or holds a statement the tool does not evaluate; the notes say "
        "which. The trust policy is the list of who can take the role, so paths that pass through this role may be "
        "missing.",
        "Read the notes. If the policy could not be read, take a new snapshot. If they name a statement, read it by "
        "hand: a web-identity trust with no condition on the token's subject, or a wildcard principal, lets in more "
        "than one workload. The finding stays open until that statement changes."),
    "POST-S3-001": (
        "A bucket's tags could not be read",
        "The tool reads a bucket's sensitivity from its tags. This bucket's tags could not be read, so whether it holds "
        "sensitive data is not known. Paths that end at this bucket are reported as 'sensitivity not known'.",
        "The bucket's page shows the error. If it is AccessDenied, let the identity that takes the snapshot read the "
        "bucket's tags (s3:GetBucketTagging), and take a new snapshot. The tool reads one tag, data-classification, "
        "with the value sensitive, restricted or confidential; a bucket without it counts as not sensitive."),
    "POST-DEPLOY-001": (
        "An AWS role's trust lets in GitHub workflows the tool cannot see",
        "The notes list what the trust lets in beyond the GitHub snapshot: one repository, a whole account, or "
        "repositories of any owner. Whether those workflows are protected is not known.",
        "Read the notes. If they say any owner or other owners, the trust is too wide: name one repository in it, and "
        "one branch or environment. If they name a repository of the owner you take snapshots of, export with a login "
        "that can read it. A repository of another owner cannot be added to this model: check it by hand, or take it "
        "out of the trust."),
    "POST-DEPLOY-002": (
        "An AWS role's trust names a GitHub subject that matches nothing today",
        "No workflow can take the role through this subject today. Other subjects in the same trust may still work; "
        "the notes name only the dead ones. A change to how the repository names its tokens could make this one match.",
        "Take the dead subject value out of the trust, or correct it to the subject you intend. A corrected subject "
        "lets a workflow take the role, so point it at the default branch with a required status check, or at a "
        "protected environment."),

    # --- posture: Kubernetes -----------------------------------------------------------------
    "POST-K8S-001": (
        "A pod runs a privileged container",
        "A privileged container has the rights of the node it runs on. If the program in it is taken over, the attacker "
        "is out of the container and on the machine.",
        "Remove `privileged: true` and grant only the capabilities the program needs. If it must be privileged, keep it "
        "off the internet and on its own nodes."),

    # --- posture: GitHub ---------------------------------------------------------------------
    "POST-GH-001": (
        "The default branch can be changed without a passing check",
        "Nothing requires a status check before a change lands on the default branch. A mistake or a hostile change "
        "can land with no automated check. The tool does not read whether a review is required.",
        "Add a ruleset or branch protection that requires at least one status check on the default branch."),
    "POST-GH-002": (
        "A deploy key can write to its repository",
        "A deploy key is an SSH key that never expires and belongs to no person. This one can push. Anyone who holds a "
        "copy can change the code.",
        "Make the key read-only, or replace it with a short-lived token from a workflow. Delete it if nothing uses it."),
    "POST-GH-003": (
        "GitHub Actions may approve pull requests",
        "A workflow can approve a pull request, so a required review can be met by automation and no person need look "
        "at the change.",
        "Turn off 'Allow GitHub Actions to create and approve pull requests' in the repository's Actions settings."),
    "POST-GH-004": (
        "Workflows get a write token by default",
        "A workflow that sets no permissions of its own starts with a token that can write to the repository. A "
        "compromised action or a careless script can push code or change releases.",
        "Set the default workflow permissions to read-only, and grant write in the few workflows that need it."),
    "POST-GH-005": (
        "Part of a repository's settings was not read or not understood",
        "Some GitHub settings were not returned, or came in a form the tool does not read, so findings for this "
        "repository may be missing. This is a gap in the picture, not a clean result.",
        "The notes say which settings and why. Where a read was refused, let the export's login read that setting and "
        "take a new snapshot. For anything else, check the setting by hand."),

    # --- posture: Entra ID ---------------------------------------------------------------------
    "POST-ENTRA-001": (
        "A service principal holds a privileged Entra ID role",
        "A service principal is a non-human identity. This one holds a privileged directory role, so whoever holds its "
        "credential can use that role, with no multi-factor step.",
        "Check the role is needed. If it is, keep its credentials short-lived, limit its owners, and watch its "
        "sign-ins. If not, remove the role."),
    "POST-ENTRA-002": (
        "A guest, or an account not known to be a member, holds a privileged Entra ID role",
        "A guest is an account from outside your organisation, and you do not control how it is protected. This "
        "account is a guest, or its type could not be read, and it holds a privileged directory role.",
        "Remove the role from the guest, or replace the guest with a member account that your own sign-in rules cover."),
    "POST-ENTRA-003": (
        "Multi-factor sign-in is not required for everyone",
        "Security defaults are off and no enabled Conditional Access policy requires a second factor for all users. A "
        "stolen or guessed password is then enough to sign in.",
        "Turn on security defaults, or add an enabled Conditional Access policy for all users and all applications, "
        "with no other condition, that requires multifactor authentication. The tool does not read an authentication "
        "strength: with one, this finding stays open with a note."),
    "POST-ENTRA-004": (
        "An application has a long-lived client secret",
        "The secret does not end until more than 365 days after the snapshot. A secret that lives that long is likely "
        "to be copied into places nobody remembers, and it works until it ends.",
        "Replace it with a federated credential or a certificate where you can. Otherwise issue a shorter secret and "
        "remove this one."),
    "POST-ENTRA-005": (
        "Part of the Entra ID tenant was not read or not evaluated",
        "Some of the tenant's state was not returned, or is in a form the tool does not evaluate, so findings may be "
        "missing. This is a gap in the picture, not a clean result.",
        "Read the notes. A note that says 'not read' with an error code is a call the export's sign-in was refused: "
        "the operator guide lists the read-only permission each call needs. Let the export's sign-in read it and take "
        "a new snapshot. Any other note is something the tool does not evaluate: check it by hand. The finding stays "
        "open while such a note stands."),
    "POST-ENTRA-006": (
        "An Entra ID application lets in GitHub workflows the tool cannot see",
        "The notes list what the application's federated credentials let in beyond the GitHub snapshot: one "
        "repository, a whole account, or any repository. Whether those workflows are protected is not known.",
        "Read the notes. If a credential lets in more than one repository, replace it with one that names a "
        "repository and a branch or environment. If they name a repository of the owner you take snapshots of, export "
        "with a login that can read it. A repository of another owner cannot be added to this model: check it by "
        "hand, or delete the credential."),
    "POST-ENTRA-007": (
        "A federated credential matches no GitHub workflow today",
        "No workflow can sign in with it now, so this is not urgent. But it is a leftover that a change to the "
        "repository's token subjects could bring to life.",
        "Delete the credential, or correct its subject to the one you intend. A corrected subject lets a workflow "
        "sign in, so point it at the default branch with a required status check, or at a protected environment."),
    # --- posture: Google Cloud -----------------------------------------------------------------
    "POST-GCP-001": (
        "A service account holds a privileged role on its Google Cloud project",
        "The project's own policy binds a role of the privileged list to this service account: a basic role that can "
        "change resources (Owner, Editor, Admin or Writer), or a role that can change who has access or act as other "
        "service accounts. Anything that runs as the service account, or holds a key of it, can do what the role "
        "allows.",
        "The notes name each role. In the project's policy, replace it with a role that grants only what the workload "
        "needs, or remove the binding. The finding closes when the project's policy binds no role of the privileged "
        "list to the service account. A binding with a condition counts: the tool does not evaluate conditions."),
    "POST-GCP-002": (
        "A Google Cloud project grants a role to everyone",
        "The project's policy binds a role to allUsers, which is anyone on the internet, or to allAuthenticatedUsers, "
        "which is anyone with a Google account. Whatever the role allows in the project, a stranger can do.",
        "The notes name each role and which of the two it is bound to. Remove those bindings from the project's "
        "policy, and bind the role to the people or service accounts that need it. The finding closes when no binding "
        "of the project's policy names allUsers or allAuthenticatedUsers."),
    "POST-GCP-003": (
        "A Cloud Storage bucket grants a role to everyone",
        "The bucket's policy binds a role to allUsers or allAuthenticatedUsers, so the bucket is open to strangers as "
        "far as the role allows. That may be intended, as for the files of a public website.",
        "Check that the bucket is meant to be public. If not, remove the bindings the notes name from the bucket's "
        "policy. The finding closes when no binding of the bucket's policy names allUsers or allAuthenticatedUsers. If "
        "a later snapshot cannot read the bucket's policy, the finding stays open with a note."),
    "POST-GCP-004": (
        "A service account has a user-managed key",
        "A user-managed key is a secret that signs in as the service account from anywhere until it is deleted. "
        "Whoever holds a copy of it holds the account.",
        "The notes name each key. Delete it, and let the workload sign in without a key: attach the service account "
        "to the resource the workload runs on. The finding closes when the service account has no user-managed key. A "
        "key that is only disabled still counts, since it can be enabled again: each note says whether its key is live "
        "or disabled, or that this is not known when the snapshot's file holds no flag for the key."),
    "POST-GCP-005": (
        "An identity outside the Google Cloud project holds a privileged role on it",
        "The project's policy binds a role of the privileged list to a service account that the project does not "
        "list, or to every account of a whole domain. The project does not decide who can use that service account "
        "or who joins that domain. A service agent of Google's own shows here too: it is a service account that the "
        "project does not list.",
        "The notes name each role. If the access is not intended, remove the binding. If it is, bind a role that "
        "grants only what is needed, and for a domain bind it to the people who need it. The finding closes when the "
        "project's policy binds no role of the privileged list to that principal."),
    "POST-GCP-006": (
        "Part of the Google Cloud project was not read or not evaluated",
        "The notes name each part: a bucket's policy, a service account's keys or policy, a member of a binding in a "
        "form the tool does not read, or a value in a form it does not read. What that part would show is not known, "
        "so the other findings on the project may be incomplete.",
        "For a part that answered an error such as PERMISSION_DENIED, let the identity that takes the snapshot read "
        "it (the operator guide names the permission for each call), and take a new snapshot. A member in a form the "
        "tool does not read, such as a workload identity pool or a deleted principal, stays named for as long as the "
        "binding stands: check it by hand."),

    # --- detections ---------------------------------------------------------------------------
    "DET-AI-001": (
        "An AI agent's role read a bucket none of the agent's tools declares",
        "The agent's role read from a bucket that is not in any of the agent's declared tools. The inventory is out of "
        "date, or the agent was made to do something it was not built for, or something else that uses the same role "
        "read it.",
        "Look at the records below: what was read, and when. If it was not expected, treat it as an incident and cut "
        "the role's access to that bucket."),
    "DET-AI-002": (
        "Someone added or replaced a policy on an AI agent's role",
        "A policy was added to, or replaced on, a role that an AI agent runs as. This is how an attacker turns a "
        "foothold in the agent into wider access, and it is also an ordinary admin task.",
        "Check who made the change and whether it was planned. If nobody owns it, remove the added policy."),
    "DET-RT-001": (
        "A shell was started inside a container",
        "Containers in production seldom need an interactive shell. One appearing is a common first sign that someone "
        "is inside, and also what an engineer debugging looks like.",
        "Find who started it. If nobody on the team did, isolate the pod and look at what the shell ran."),
    "DET-RT-002": (
        "A process read a service account token in a pod",
        "The token lets its holder call the Kubernetes API, and sometimes cloud APIs, as the pod. A program that reads "
        "it unexpectedly may be collecting credentials.",
        "Check which process read it. If it is not the application's own, replace the pod and review what its service "
        "account is allowed to do."),
    "DET-RT-003": (
        "A runtime alert names no pod",
        "The alert is of priority Warning or higher, or its priority could not be read, and it names no pod the tool "
        "can use, so it could not be joined to the rest of the picture.",
        "Read the record below for the host and the process, and find the workload from those."),
    "DET-K8S-001": (
        "Someone ran a command in a pod through the Kubernetes API",
        "This is `kubectl exec` or the same call from a program. It is a normal debugging step, and also how someone "
        "with stolen cluster access moves into a workload.",
        "Check the actor in the record below. If the actor is a service account or an unexpected person, treat it as "
        "an incident."),
}


def explain(rule_id):
    """The three texts for a rule, or None for a rule this file does not know."""
    entry = GUIDE.get(rule_id)
    return dict(zip(("headline", "why", "fix"), entry)) if entry else None
