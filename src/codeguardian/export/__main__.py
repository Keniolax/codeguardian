"""python -m codeguardian.export {aws,k8s,github,entra,gcp,falco} --out DIR"""

import argparse
import sys

from ..v2.render import term
from ..v2.schema import FixedClock, SystemClock
from . import (FALCO_NAMESPACE, FALCO_SELECTOR, ExportError, export_aws, export_entra, export_falco, export_gcp,
               export_github, export_k8s)

# The status of an export that was written but holds parts it could not read (slice 8h). The
# statuses 0 to 4 already mean something for some verb of version 2 (ingest: 1 options refused,
# 2 failed or not current, 3 refused, 4 refused for its estate; reach: 3 no answer), so a
# scheduler that runs the export and then ingest reads none of theirs here.
NOT_ALL_READ = 5
EXIT_STATUS = ("exit status: 0 every part was read, 2 the export failed and wrote nothing new, or the command line"
               " was not understood")
NOT_ALL_READ_TEXT = (f", {NOT_ALL_READ} the export was written but some parts could not be read: stderr names each,"
                     " the manifest's not_evaluated lists them, and ingest shows them as not evaluated")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m codeguardian.export",
                                 description="Take a read-only snapshot with the aws, kubectl, gh, az or gcloud"
                                             " CLI.")
    sub = ap.add_subparsers(dest="kind", required=True)
    for kind in ("aws", "k8s", "github", "entra", "gcp", "falco"):
        p = sub.add_parser(kind)
        p.add_argument("--out", default=f"exports/{kind}", help=f"output directory (default: exports/{kind})")
        p.add_argument("--now", help="RFC 3339 time to record as the export time; default: the system clock")
        # Only these three record parts they could not read; k8s and falco read all or fail.
        p.epilog = EXIT_STATUS + (NOT_ALL_READ_TEXT if kind in ("aws", "github", "entra") else "")
        if kind == "gcp":  # Google Cloud (slice 10a) records the parts it could not read too
            p.epilog += NOT_ALL_READ_TEXT
        if kind == "k8s":
            p.add_argument("--cluster-name", help="name for the cluster in entity IDs; default: the context name")
        if kind == "github":
            p.add_argument("--owner", required=True, help="the GitHub user or organisation whose repositories to read")
        if kind == "gcp":
            p.add_argument("--project", required=True, help="the ID of the Google Cloud project to read")
        if kind == "falco":
            p.add_argument("--cluster", required=True, help="the cluster's name, as the k8s export names it")
            p.add_argument("--since", required=True, help="RFC 3339 time: read the Falco logs written after it")
            p.add_argument("--namespace", default=FALCO_NAMESPACE, help=f"Falco's namespace (default: {FALCO_NAMESPACE})")
            p.add_argument("--selector", default=FALCO_SELECTOR,
                           help=f"label selector of the Falco pods, key=value[,key=value] (default: {FALCO_SELECTOR})")
            p.epilog += ("; the alerts not yet in OUT/falco.ndjson are added at its end, so `watch --input"
                        " OUT/falco.ndjson --follow` reads them as they come")
    a = ap.parse_args(argv)
    clock = FixedClock(a.now) if a.now else SystemClock()
    try:
        if a.kind == "aws":
            m = export_aws(a.out, clock)
            print(f"exported account {term(m['account_id'])} at {m['exported_at']} to {term(a.out)}")
            for name, code in m["not_evaluated"].items():
                print(f"tags not read for bucket {term(name)}: {term(code)}; it will show as not evaluated",
                      file=sys.stderr)
        elif a.kind == "entra":
            m = export_entra(a.out, clock)
            print(f"exported Entra ID tenant {term(m['tenant_id'])} at {m['exported_at']} to {term(a.out)}")
            for item, code in sorted(m["not_evaluated"].items()):
                print(f"{term(item)} not read: {term(code)}; it will show as not evaluated", file=sys.stderr)
        elif a.kind == "gcp":
            m = export_gcp(a.out, clock, a.project)
            print(f"exported Google Cloud project {term(m['project_id'])} at {m['exported_at']} to {term(a.out)}")
            for what, code in sorted(m["not_evaluated"].items()):
                print(f"{term(what)} not read: {term(code)}; it will show as not evaluated", file=sys.stderr)
        elif a.kind == "github":
            m = export_github(a.out, clock, a.owner)
            print(f"exported GitHub account {term(m['owner'])} (listing: {m['listing']}) at {m['exported_at']}"
                  f" to {term(a.out)}")
            for repo, parts in sorted(m["not_evaluated"].items()):
                for part, code in sorted(parts.items()):
                    print(f"repository {term(repo)}: {part} not read: {term(code)}; it will show as not evaluated",
                          file=sys.stderr)
        elif a.kind == "falco":
            m = export_falco(a.out, clock, a.cluster, a.since, a.namespace, a.selector)
            r = m["run"]
            print(f"exported {r['alerts']} new Falco alerts of cluster {term(m['cluster'])} logged from {r['since']} to"
                  f" {r['until']} to {term(a.out)}; {r['repeats']} were already in the file")
            print(f"{r['not_alerts']} of {r['log_lines']} log lines were not Falco alerts and were not passed on")
            if not r["log_lines"]:
                print("kubectl printed no log line: no pod may match the selector, or Falco wrote nothing in that"
                      " time; this does not show that nothing happened", file=sys.stderr)
        else:
            m = export_k8s(a.out, clock, a.cluster_name)
            print(f"exported context {term(m['context'])} as cluster {term(m['cluster'])} at {m['exported_at']}"
                  f" to {term(a.out)}")
    except ExportError as exc:
        print(f"export failed: {term(exc, 1000)}", file=sys.stderr)
        print("no new file was written; an earlier export in that directory, if any, is unchanged", file=sys.stderr)
        return 2
    return NOT_ALL_READ if m.get("not_evaluated") else 0


if __name__ == "__main__":
    sys.exit(main())
