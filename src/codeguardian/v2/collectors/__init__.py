"""Collectors read exported files in the formats the real tools write.

A collector that cannot read its input raises CollectorError before it writes anything.
The caller records the source as failed, which makes all its facts stale. A bad file must
never look like an empty, clean environment.
"""

import json
from pathlib import Path


class CollectorError(RuntimeError):
    pass


class Delta:
    """What a model change touched, so the pipeline re-runs only the rules that can see it."""

    def __init__(self):
        self.entities = {}  # id -> type
        self.edge_types = set()

    def entity(self, eid, etype):
        self.entities[eid] = etype

    def edge(self, etype):
        self.edge_types.add(etype)

    def merge(self, other):
        self.entities.update(other.entities)
        self.edge_types |= other.edge_types
        return self

    @property
    def entity_types(self):
        return set(self.entities.values())

    def __bool__(self):
        return bool(self.entities or self.edge_types)


def read_json(path, what):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CollectorError(f"{what}: cannot read {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"{what}: {path} is not JSON: {exc}") from exc
    except ValueError as exc:
        # A number of more digits than Python reads.
        raise CollectorError(f"{what}: {path} holds JSON that cannot be read: {str(exc)[:200]}") from exc
    except RecursionError as exc:
        raise CollectorError(f"{what}: {path} holds JSON nested too deep to read") from exc


def need(cond, what, message):
    if not cond:
        raise CollectorError(f"{what}: {message}")


def written(text):
    """Whether UTF-8 can write the text (slice 8o). A JSON escape can give half of a surrogate
    pair ("\\ud800"), which is no character. The store writes an entity's ID and the two ends of
    an edge as text, and SQLite takes text only as UTF-8, so the store can neither write such a
    value there nor read the model by it: the collector would stop half-way, with a traceback.
    So each collector's load refuses a file that holds one in a value it writes into an ID or
    reads the model by, before anything is written, as gcp.load does since the review of slice
    10a. read_json does not refuse it: any other value (a name, a tag, a description) the store
    writes as JSON, which escapes it."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True
