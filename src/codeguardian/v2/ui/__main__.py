"""A local, read-only console on the model: `python -m codeguardian.v2.ui --db model.db`.

The same server, options and exit statuses as `codeguardian console`. It never writes the
model file. SQLite may create its -wal and -shm side files beside a model that has none,
when the directory can be written.
"""
import argparse
import sys

from .server import options, run


def main(argv=None):
    p = options(argparse.ArgumentParser(prog="python -m codeguardian.v2.ui",
                                        description="A local, read-only console on the model."))
    return run(p.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
