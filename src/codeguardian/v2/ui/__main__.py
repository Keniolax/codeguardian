import argparse
import sys
from pathlib import Path

from ..schema import FixedClock, SystemClock
from .server import Context, serve


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m codeguardian.v2.ui", description="A local, read-only console on the model.")
    p.add_argument("--db", required=True, help="the model file that `ingest` wrote")
    p.add_argument("--now", help="RFC 3339 time to read the model at; default: the system clock")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--provider", help="the model provider for the question box; default: none")
    p.add_argument("--answers", help="a directory of recorded ask-answer*.json files to replay in place of a model")
    a = p.parse_args(argv)
    if not Path(a.db).is_file():
        p.error(f"no model file at {a.db}; the console does not create one")
    serve(Context(a.db, FixedClock(a.now) if a.now else SystemClock(), a.port, a.provider, a.answers))
    return 0


if __name__ == "__main__":
    sys.exit(main())
