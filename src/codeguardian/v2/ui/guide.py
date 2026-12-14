"""Plain words for each rule: what it found, why it matters, and the next step.

The console reads this file and nothing else for those words, so a rule is explained in one
place. The words add to a rule; they never replace it. Every page that shows them shows the
rule's ID beside them, and the finding's own page shows the rule's exact title.

Each entry is (headline, why, next step). A headline is short enough for a list. The next
step is one a person who owns the system can take without being a security specialist; it
names what to change, not a product to buy.
"""

GUIDE = {
    # --- attack paths ---------------------------------------------------------------------
    "PATH-AI-001": (
        "An AI agent open to the internet can read sensitive data",
        "Anyone who can reach the agent can try to make it act for them. The identity it runs as can read a bucket "
        "marked sensitive, so one successful trick is a data leak.",
        "Break one link of the path: take the agent off the internet, or cut its role down to the buckets its tools "
        "declare. The path below shows each link."),
    "PATH-AI-002": (
        "An AI agent open to the internet can read a bucket nobody has classified",
        "The agent's identity can read a bucket whose tags could not be read, so nobody can say whether the data in it "
        "is sensitive. Until that is known, treat it as if it is.",
        "Let the snapshot read the bucket's tags and tag the bucket, or remove the role's access to it. Then take a new "
        "snapshot."),
    "PATH-EXPOSED-001": (
        "A pod can be reached from the internet",
        "A Service sends internet traffic to this pod. That may be intended. It matters because whatever the pod can do, "
        "a stranger can now try to make it do.",
        "Check that this pod is meant to be public. If not, change the Service type or add a network policy that "
        "limits who can reach it."),
    "PATH-DEPLOY-001": (
        "An unchecked GitHub workflow can reach sensitive data in AWS",
        "A workflow on a branch that needs no passing check can take an AWS role, and that role can work on a bucket "
        "marked sensitive. One merged change, or one pushed branch, is enough to read or change that data.",
        "Require a status check on the branch the role trusts, or narrow the role's trust to a protected branch or "
        "environment. Also cut the role's S3 permissions to what the deploy needs."),
    "PATH-DEPLOY-002": (
        "An unchecked GitHub workflow can reach an unclassified AWS bucket",
        "A workflow that no required check holds back can take an AWS role with S3 permissions on a bucket whose "
        "sensitivity is not known.",
        "Tag the bucket so its sensitivity is known, and require a status check on the branch the role trusts."),
    "PATH-ENTRA-001": (
        "An ordinary account owns an application with admin rights",
        "An owner of an application can add a password to it and sign in as it. This owner holds no privileged role, "
        "but the application does, so the owner can take those rights whenever they like.",
        "Remove the owner, or move the privileged role off the application. Owners of a privileged application should "
        "be as trusted, and as well protected, as an administrator."),
    "PATH-ENTRA-002": (
        "An unchecked GitHub workflow can sign in to Entra ID as an admin application",
        "The application trusts tokens from a GitHub workflow that no required check holds back, and the application "
        "holds a privileged role. Whoever can run that workflow can act as an administrator of the tenant.",
        "Require a status check on that branch, or bind the federated credential to a protected environment. Review "
        "whether the application needs the privileged role at all."),
    "PATH-ENTRA-003": (
        "An unchecked GitHub workflow can sign in as an application whose rights are unknown",
        "The workflow can sign in as the application, and the snapshot could not read which roles the application "
        "holds. It may be harmless or it may be an administrator.",
        "Let the snapshot read the application's roles (the notes say what was missing), then take a new snapshot. "
        "Require a status check on the branch meanwhile."),
    "PATH-ENTRA-004": (
        "An ordinary account owns an application whose rights are unknown",
        "The owner can sign in as the application. The snapshot could not read which roles the application holds, so "
        "what the owner gains is not known.",
        "Let the snapshot read the application's roles, then take a new snapshot. If the application is privileged, "
        "remove the owner."),

    # The same three paths where a NetworkPolicy is the only thing in the way.
    "PATH-AI-001-NP": (
        "Only a network policy keeps the internet from an AI agent that can read sensitive data",
        "The route from the internet to the agent exists, and one NetworkPolicy blocks it. If that policy is edited or "
        "deleted, or the cluster's network plugin does not enforce it, the agent and the sensitive bucket behind it are "
        "exposed.",
        "Do not rely on the policy alone: take the agent's Service off the internet, or cut its role down to the buckets "
        "its tools declare."),
    "PATH-AI-002-NP": (
        "Only a network policy keeps the internet from an AI agent that can read an unclassified bucket",
        "One NetworkPolicy blocks the route to the agent, and the agent's identity can read a bucket whose sensitivity "
        "is not known.",
        "Tag the bucket so its sensitivity is known, and do not rely on the policy alone to keep the agent private."),
    "PATH-EXPOSED-001-NP": (
        "Only a network policy keeps the internet from a pod",
        "A Service would send internet traffic to this pod, and one NetworkPolicy blocks it. That is a single setting "
        "between the pod and strangers.",
        "If the pod is not meant to be public, change the Service so it is not exposed, and keep the policy as a second "
        "barrier."),

    # --- posture: AWS ---------------------------------------------------------------------
    "POST-IAM-001": (
        "A role can do anything in the AWS account",
        "A policy on this role allows every action on every resource. Whoever, or whatever, can take the role owns the "
        "account: data, users, billing and logs.",
        "Replace the policy with one that lists the actions and resources the role needs. If it is a break-glass "
        "role, limit who can take it and alert when it is used."),
    "POST-IAM-002": (
        "A role's permissions are only partly known",
        "The role has policies whose documents the model does not hold, so it may be able to do more than the console "
        "shows. Other findings about this role may be missing.",
        "Take the snapshot again with permission to read policy documents. The notes name the policies."),
    "POST-IAM-003": (
        "Some of a role's policy statements were not evaluated",
        "The tool does not evaluate every form of policy statement. This role has some it skipped, so its permissions "
        "may be wider than shown.",
        "Read the statements the notes name and decide by hand whether they grant more than the role needs."),
    "POST-IAM-004": (
        "A user can do anything in the AWS account",
        "This IAM user's policies, or its groups' policies, allow every action on every resource. A leaked password or "
        "access key for this user is a full account takeover.",
        "Give the user only what it needs. For people, prefer short-lived sign-in through a role, with multi-factor "
        "sign-in required."),
    "POST-IAM-005": (
        "A user's permissions are only partly known",
        "The user has policies whose documents the model does not hold, so it may be able to do more than shown.",
        "Take the snapshot again with permission to read policy documents. The notes name the policies."),
    "POST-IAM-006": (
        "Some of a user's policy statements were not evaluated",
        "This user has policy statements in a form the tool skipped, so its permissions may be wider than shown.",
        "Read the statements the notes name and decide by hand whether they grant more than the user needs."),
    "POST-IAM-007": (
        "Nobody can say who may use this role",
        "The role's trust policy could not be read. The trust policy is the list of who can take the role, so any path "
        "that would pass through this role is hidden.",
        "Take the snapshot again and check the role's trust policy is returned. The notes say what failed."),
    "POST-S3-001": (
        "A bucket could not be classified",
        "The bucket's tags could not be read, so the tool cannot tell whether it holds sensitive data. Paths that end at "
        "this bucket are reported as 'sensitivity not known'.",
        "Allow the snapshot to read bucket tags, tag the bucket with its sensitivity, and take a new snapshot."),
    "POST-DEPLOY-001": (
        "An AWS role trusts a GitHub repository the tool has not seen",
        "The role can be taken by workflows of a repository that is not in the GitHub snapshot. Whether those workflows "
        "are protected is not known.",
        "Take a GitHub snapshot that includes that repository's owner. If the repository is not yours, remove it from "
        "the role's trust."),
    "POST-DEPLOY-002": (
        "An AWS role's trust names a GitHub subject that matches nothing today",
        "No workflow can take the role now, so this is not urgent. But the trust is a leftover: a change to how the "
        "repository names its tokens could make it match.",
        "Remove the dead trust statement, or correct it to the subject you intend."),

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
        "goes straight to what gets deployed.",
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
        "Every workflow run starts with a token that can write to the repository. A compromised action or a careless "
        "script can push code or change releases.",
        "Set the default workflow permissions to read-only, and grant write in the few workflows that need it."),
    "POST-GH-005": (
        "Part of a repository's settings could not be read",
        "Some GitHub settings were not returned, so findings for this repository may be missing. This is a gap in the "
        "picture, not a clean result.",
        "The notes say which settings. Give the snapshot's login access to read them and take a new snapshot."),

    # --- posture: Entra ID ---------------------------------------------------------------------
    "POST-ENTRA-001": (
        "A service principal holds an admin role",
        "A service principal is a non-human identity. This one holds a privileged directory role, so whoever holds its "
        "credential can administer the tenant, with no multi-factor step.",
        "Check the role is needed. If it is, keep its credentials short-lived, limit its owners, and watch its "
        "sign-ins. If not, remove the role."),
    "POST-ENTRA-002": (
        "A guest account holds an admin role",
        "A guest is an account from outside your organisation, and you do not control how it is protected. This one "
        "can administer your tenant.",
        "Remove the role from the guest, or replace the guest with a member account that your own sign-in rules cover."),
    "POST-ENTRA-003": (
        "Multi-factor sign-in is not required for everyone",
        "Security defaults are off and no enabled Conditional Access policy requires a second factor for all users. A "
        "stolen or guessed password is then enough to sign in.",
        "Turn on security defaults, or add a Conditional Access policy that requires multi-factor sign-in for all "
        "users."),
    "POST-ENTRA-004": (
        "An application has a long-lived client secret",
        "The secret is valid for more than a year. A secret that lives that long is likely to be copied into places "
        "nobody remembers, and it works until it ends.",
        "Replace it with a federated credential or a certificate where you can. Otherwise issue a shorter secret and "
        "remove this one."),
    "POST-ENTRA-005": (
        "Part of the Entra ID tenant could not be read",
        "Some of the tenant's state was not returned or not evaluated, so findings may be missing. This is a gap in the "
        "picture, not a clean result.",
        "The notes say what was missing, and often which permission would let the snapshot read it. Grant it and take a "
        "new snapshot."),
    "POST-ENTRA-006": (
        "An Entra ID application trusts a GitHub repository the tool has not seen",
        "Workflows of a repository outside the GitHub snapshot can sign in as this application. Whether they are "
        "protected is not known.",
        "Take a GitHub snapshot that includes that repository's owner. If the repository is not yours, delete the "
        "federated credential."),
    "POST-ENTRA-007": (
        "A federated credential matches no GitHub workflow today",
        "No workflow can sign in with it now, so this is not urgent. But it is a leftover that a change to the "
        "repository's token subjects could bring to life.",
        "Delete the credential, or correct its subject to the one you intend."),

    # --- detections ---------------------------------------------------------------------------
    "DET-AI-001": (
        "An AI agent read a bucket none of its tools declares",
        "The agent's role read from a bucket that is not in any of the agent's declared tools. Either the inventory is "
        "out of date, or the agent was made to do something it was not built for.",
        "Look at the records below: what was read, and when. If it was not expected, treat it as an incident and cut "
        "the role's access to that bucket."),
    "DET-AI-002": (
        "Someone widened the permissions of an AI agent's role",
        "A policy was added to a role that an AI agent runs as. This is how an attacker turns a foothold in the agent "
        "into wider access, and it is also an ordinary admin task.",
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
        "The alert is serious enough to keep but does not say which pod it came from, so it could not be joined to the "
        "rest of the picture.",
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
