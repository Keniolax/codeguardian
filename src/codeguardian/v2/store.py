"""SQLite store for the one model of the environment: entities, edges, events, findings,
incidents, and the health of each source.

A fact is never deleted because nobody looked. It is marked deleted only when a full
snapshot from its own collector no longer lists it, or when an event says it was removed.
Staleness is worked out on read from the source's last good run and refresh period, so a
collector that stops working makes its facts stale without any write.

The file records the version of its layout in SQLite's user_version. A file of a newer version
is refused, as its layout is not known here. A file of an older one is brought to this version
in one transaction by a verb that writes, and refused by a verb that only reads. What the
transaction does is decided again once it holds the write lock, as another writer may have
brought the file up to date in between.
"""

import errno
import json
import os
import re
import sqlite3

from .schema import (ENTITY_TYPES, EDGE_TYPES, REFRESH_SECONDS, STALE_AFTER_MAX_SECONDS, STALE_AFTER_MIN_SECONDS,
                     TOOL_VERSION, TOOL_VERSION_NOT_KNOWN, edge_id, later_than_now, parse_ts, seconds_between)

# The version of the layout below. A file written before the store recorded one holds 0.
#   1: each journal row (snapshots) names the version of the tool that wrote it.
SCHEMA_VERSION = 1
# The form of every time the code writes (schema.ts): a model time is text in this form, so that
# string order is time order.
TIME_GLOB = "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z"
WRITTEN_BY = f"tool_version TEXT NOT NULL DEFAULT '{TOOL_VERSION_NOT_KNOWN}'"
# Version 0 to 1, for a model whose journal lacks the column: its rows were written by a tool that
# did not say which version it was. A journal that has it (a model of version 1 copied by a dump,
# which does not keep user_version) keeps what its rows say. A table the model lacks is made by
# SCHEMA, at this version.
JOURNAL_TO_1 = f"ALTER TABLE snapshots ADD COLUMN {WRITTEN_BY};\n"

SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, domain TEXT NOT NULL, attrs TEXT NOT NULL,
  labels TEXT NOT NULL, source TEXT NOT NULL, observed_at TEXT NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, deleted_at TEXT);
CREATE INDEX IF NOT EXISTS entities_type ON entities(type);
CREATE TABLE IF NOT EXISTS edges (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL,
  attrs TEXT NOT NULL, source TEXT NOT NULL, observed_at TEXT NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, deleted_at TEXT);
CREATE INDEX IF NOT EXISTS edges_src ON edges(src, type);
CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst, type);
CREATE TABLE IF NOT EXISTS events (
  event_id TEXT PRIMARY KEY, time TEXT NOT NULL, ingested_at TEXT NOT NULL,
  source TEXT NOT NULL, domain TEXT NOT NULL, action TEXT NOT NULL, actor TEXT,
  targets TEXT NOT NULL, outcome TEXT NOT NULL, attrs TEXT NOT NULL, raw_ref TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_actor ON events(actor, time);
CREATE TABLE IF NOT EXISTS findings (
  finding_id TEXT PRIMARY KEY, kind TEXT NOT NULL, rule_id TEXT NOT NULL,
  rule_version INTEGER NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
  primary_entity TEXT NOT NULL, entities TEXT NOT NULL, path TEXT NOT NULL,
  events TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  status TEXT NOT NULL, frameworks TEXT NOT NULL, notes TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS findings_rule ON findings(rule_id, status);
CREATE TABLE IF NOT EXISTS incidents (
  incident_id TEXT PRIMARY KEY, finding_ids TEXT NOT NULL, entities TEXT NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sources (
  name TEXT PRIMARY KEY, status TEXT NOT NULL, last_success TEXT, last_attempt TEXT NOT NULL,
  error TEXT);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS snapshots (
  source TEXT NOT NULL, at TEXT NOT NULL, digest TEXT NOT NULL, status TEXT NOT NULL,
  received_at TEXT NOT NULL, content TEXT NOT NULL, """ + WRITTEN_BY + """,
  PRIMARY KEY (source, at, digest));
CREATE TABLE IF NOT EXISTS model_changes (
  event_id TEXT PRIMARY KEY, time TEXT NOT NULL, change TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS held (
  event_id TEXT NOT NULL, rule_id TEXT NOT NULL, hints TEXT NOT NULL, PRIMARY KEY (event_id, rule_id));
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
# The tables a file at this version holds. A file whose user_version says this version and that
# lacks one is no model, or not a whole one: it is given the layout, as every file was before the
# version was recorded.
MODEL_TABLES = frozenset(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", SCHEMA))


def _statements(script):
    """The statements of a script, one at a time, so that they run inside a transaction this
    connection opened (executescript would commit it first)."""
    out, part = [], ""
    for line in script.splitlines(keepends=True):
        part += line
        if sqlite3.complete_statement(part):
            out.append(part)
            part = ""
    return out

_J = json.dumps
# What a journal row's content holds once prune has removed it. A snapshot's own content is
# never empty: it is a JSON object. The time before which prune removed content is the
# setting JOURNAL_START.
PRUNED = ""
JOURNAL_START = "journal_pruned_before"


def _row(row, json_fields):
    if row is None:
        return None
    out = dict(row)
    for f in json_fields:
        out[f] = json.loads(out[f])
    return out


ENTITY_JSON = ("attrs", "labels")
EDGE_JSON = ("attrs",)
EVENT_JSON = ("targets", "attrs")
FINDING_JSON = ("entities", "path", "events", "frameworks", "notes")
INCIDENT_JSON = ("finding_ids", "entities")


READER_MISSING = "does not exist, and reading a model creates none"


class StoreError(Exception):
    """The path is not one the store opens. The message goes after the name of the path."""


class Store:
    def __init__(self, path=":memory:", create=True, write=None, missing=READER_MISSING):
        """write: whether an older model may be brought up to date; by default, as create.
        missing: the words for a path with no file, when create is False."""
        if str(path) != ":memory:":
            # The model holds the same real data as the export files, so it gets their mode.
            # Like the export, the store does not follow a link: the mode is set on the file
            # that was opened, never on a link's target. A reader passes create=False.
            try:
                fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | (os.O_CREAT if create else 0), 0o600)
            except FileNotFoundError:
                if create:
                    raise
                raise StoreError(missing) from None
            except OSError as exc:
                if exc.errno != errno.ELOOP:
                    raise
                raise StoreError("is a symbolic link, which the store does not follow") from None
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        try:
            self._layout(create if write is None else write)
        except StoreError:
            self.db.close()
            raise
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")

    def _layout(self, write):
        """Leave the file at SCHEMA_VERSION, or refuse it before anything is written to it. A
        file with no model in it is given the layout, by a reader too, and no table it holds is
        changed. A model of version 0 (every one written before the version was recorded holds
        entities) is brought up to date only when write is true. The change is one transaction:
        all of it or none. What it does is read again under the write lock."""
        if self._steps(write) is None:
            return
        try:
            self.db.execute("BEGIN IMMEDIATE")
            steps = self._steps(write)  # another writer may have changed the file since the first read
            for statement in _statements(steps or ""):
                self.db.execute(statement)
            self.db.commit()
        except sqlite3.Error as exc:  # the caller closes the connection, which rolls the transaction back
            raise StoreError(f"could not be brought to schema version {SCHEMA_VERSION}"
                             f" ({type(exc).__name__}); nothing in it was changed") from None

    def _steps(self, write):
        """The statements that bring the file to SCHEMA_VERSION, None when it is there, or
        StoreError when this verb does not use it."""
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise StoreError(f"was written by a newer version of the tool (its schema version is {version}, and"
                             f" this tool reads version {SCHEMA_VERSION}), so it is not read")
        tables = {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if version == SCHEMA_VERSION and tables >= MODEL_TABLES:
            return None
        older = version < SCHEMA_VERSION and "entities" in tables
        if older and not write:
            raise StoreError(f"was written by an older version of the tool (its schema version is {version}, and"
                             f" this tool reads version {SCHEMA_VERSION}), and a verb that only reads does not"
                             " change it; run ingest or watch on it once to bring it up to date (watch with an"
                             " empty --input changes nothing else)")
        journal = older and "snapshots" in tables and "tool_version" not in {
            r[1] for r in self.db.execute("PRAGMA table_info(snapshots)")}
        return (JOURNAL_TO_1 if journal else "") + SCHEMA + f"PRAGMA user_version={SCHEMA_VERSION};\n"

    def commit(self):
        self.db.commit()

    def close(self):
        self.db.close()

    # --- entities ------------------------------------------------------------------------

    def upsert_entity(self, eid, etype, attrs, labels, source, at, observed_at=None):
        """Write an entity. Returns True when anything a rule could see changed. observed_at
        is the time the attrs describe, when that is later than the snapshot (changes from
        records newer than the snapshot applied on top)."""
        observed_at = observed_at or at
        if etype not in ENTITY_TYPES:
            raise ValueError(f"unknown entity type {etype!r}")
        domain = ENTITY_TYPES[etype][1]
        old = self.entity(eid, include_deleted=True)
        a, lab = _J(attrs, sort_keys=True), _J(labels, sort_keys=True)
        if old is None:
            self.db.execute("INSERT INTO entities VALUES (?,?,?,?,?,?,?,?,?,NULL)",
                            (eid, etype, domain, a, lab, source, observed_at, at, at))
            return True
        changed = (old["deleted_at"] is not None or _J(old["attrs"], sort_keys=True) != a
                   or _J(old["labels"], sort_keys=True) != lab)
        self.db.execute(
            "UPDATE entities SET attrs=?, labels=?, source=?, observed_at=?, last_seen=MAX(last_seen, ?),"
            " deleted_at=NULL WHERE id=?", (a, lab, source, observed_at, at, eid))
        return changed

    def set_attrs(self, eid, attrs, observed_at=None):
        """Change derived or event-applied attrs without claiming the collector saw it again."""
        a = _J(attrs, sort_keys=True)
        old = self.db.execute("SELECT attrs FROM entities WHERE id=?", (eid,)).fetchone()
        if old is None or old["attrs"] == a:
            return False
        self.db.execute("UPDATE entities SET attrs=?, observed_at=COALESCE(?, observed_at) WHERE id=?",
                        (a, observed_at, eid))
        return True

    def entity(self, eid, include_deleted=False):
        q = "SELECT * FROM entities WHERE id=?" + ("" if include_deleted else " AND deleted_at IS NULL")
        return _row(self.db.execute(q, (eid,)).fetchone(), ENTITY_JSON)

    def find_by_name(self, etype, name):
        """The one live entity of a type with this name. CloudTrail names a role only by its
        name; with more than one match (two accounts) the answer is None, not a guess."""
        rows = self.db.execute("SELECT * FROM entities WHERE type=? AND deleted_at IS NULL"
                               " AND json_extract(attrs, '$.name')=? LIMIT 2", (etype, name)).fetchall()
        return _row(rows[0], ENTITY_JSON) if len(rows) == 1 else None

    def entities(self, etype=None, source=None):
        q, args = "SELECT * FROM entities WHERE deleted_at IS NULL", []
        if etype:
            q, args = q + " AND type=?", args + [etype]
        if source:
            q, args = q + " AND source=?", args + [source]
        return [_row(r, ENTITY_JSON) for r in self.db.execute(q + " ORDER BY id", args)]

    def delete_entity(self, eid, at):
        """Mark an entity deleted. Its edges stay as they are: traversal only enters live
        entities, and another collector's edge to it is that collector's fact."""
        self.db.execute("UPDATE entities SET deleted_at=? WHERE id=? AND deleted_at IS NULL", (at, eid))
        return []

    # --- edges ---------------------------------------------------------------------------

    def upsert_edge(self, etype, src, dst, attrs, source, at):
        if etype not in EDGE_TYPES:
            raise ValueError(f"unknown edge type {etype!r}")
        xid = edge_id(etype, src, dst)
        old = self.db.execute("SELECT attrs, deleted_at FROM edges WHERE id=?", (xid,)).fetchone()
        a = _J(attrs, sort_keys=True)
        if old is None:
            self.db.execute("INSERT INTO edges VALUES (?,?,?,?,?,?,?,?,?,NULL)",
                            (xid, etype, src, dst, a, source, at, at, at))
            return xid, True
        changed = old["deleted_at"] is not None or old["attrs"] != a
        self.db.execute("UPDATE edges SET attrs=?, source=?, observed_at=?, last_seen=MAX(last_seen, ?),"
                        " deleted_at=NULL WHERE id=?", (a, source, at, at, xid))
        return xid, changed

    def delete_edge(self, xid, at):
        cur = self.db.execute("UPDATE edges SET deleted_at=? WHERE id=? AND deleted_at IS NULL", (at, xid))
        return cur.rowcount > 0

    def edges(self, node=None, etype=None, direction="out", include_deleted=False):
        q, args = "SELECT * FROM edges WHERE 1=1", []
        if not include_deleted:
            q += " AND deleted_at IS NULL"
        if node is not None:
            q, args = q + (" AND src=?" if direction == "out" else " AND dst=?"), args + [node]
        if etype:
            q, args = q + " AND type=?", args + [etype]
        return [_row(r, EDGE_JSON) for r in self.db.execute(q + " ORDER BY id", args)]

    def edge(self, xid):
        return _row(self.db.execute("SELECT * FROM edges WHERE id=?", (xid,)).fetchone(), EDGE_JSON)

    def sweep(self, source, seen_entities, seen_edges, at):
        """After a full snapshot: what this source wrote before and did not list now is gone."""
        gone_entities, gone_edges = [], []
        for r in self.db.execute("SELECT id, type FROM entities WHERE source=? AND deleted_at IS NULL",
                                 (source,)).fetchall():
            if r["id"] not in seen_entities:
                gone_entities.append((r["id"], r["type"]))
        for eid, _ in gone_entities:
            gone_edges += self.delete_entity(eid, at)
        for r in self.db.execute("SELECT id, type FROM edges WHERE source=? AND deleted_at IS NULL",
                                 (source,)).fetchall():
            if r["id"] not in seen_edges:
                self.delete_edge(r["id"], at)
                gone_edges.append((r["id"], r["type"]))
        return gone_entities, gone_edges

    # --- sources and staleness -----------------------------------------------------------

    def record_source(self, name, ok, at, error=None):
        old = self.source(name)
        if ok and old and old["status"] == "failed" and old["last_attempt"] >= at:
            # An export at this time or later failed. This snapshot is older, so the failure
            # still stands and the facts stay stale, as they would had it arrived first.
            self.db.execute("UPDATE sources SET last_success=? WHERE name=?",
                            (max(at, old["last_success"] or at), name))
            return
        last_success = at if ok else (old["last_success"] if old else None)
        self.db.execute("INSERT OR REPLACE INTO sources VALUES (?,?,?,?,?)",
                        (name, "ok" if ok else "failed", last_success, at, error))

    def source(self, name):
        r = self.db.execute("SELECT * FROM sources WHERE name=?", (name,)).fetchone()
        return dict(r) if r else None

    def sources(self):
        return [dict(r) for r in self.db.execute("SELECT * FROM sources ORDER BY name")]

    def is_stale(self, fact, now):
        """A fact is stale when its collector failed, never ran, or has not confirmed it
        within the refresh period. Stale facts still count as present: not having looked
        must never read as safe."""
        source = fact["source"]
        if source in ("builtin", "link"):
            return False
        collector = "aws.state" if source == "aws.cloudtrail" else source
        health = self.source(collector)
        if health is None or health["status"] != "ok":
            return True
        if later_than_now(health["last_success"], now):
            return True  # its last snapshot is dated later than now: when its facts held is not known
        if self.change_later_than_now(collector, now) is not None:
            return True  # an IAM change record applied to its facts is dated later than now (slice 8n)
        # A fact written by an event is confirmed by the next AWS snapshot, so it takes that period.
        period = self.refresh_period(collector)
        return period is not None and seconds_between(fact["last_seen"], now) > period

    def change_later_than_now(self, collector, now):
        """The time of the newest IAM change record the model applied, when it is dated later than
        now by more than the margin, else None (slice 8n). Such a record stays on top of every
        snapshot after it (collectors/aws.py re-applies a change newer than the snapshot), so
        aws.state is not current while the model holds one, as with a snapshot so dated. Only an
        applied record counts: one held for a role the model lacks has changed nothing yet (it
        counts once a snapshot brings the role and it applies), one older than what the model holds
        is history, and one that could not be ordered marks its role as not evaluated. Only
        aws.state takes such records. Nothing is rewritten."""
        if collector != "aws.state":
            return None
        # is_stale asks once for each fact, and the journal grows with every record (prune keeps it
        # whole), so it is read once for each state of it: this connection's writes to it
        # (add_model_change, set_model_change_status) and another connection's commits
        # (data_version) each start a new read. A read kept across a rollback can only name a record
        # the rolled-back writes added: it errs to not current, never to current. The MCP server's
        # store is made without __init__.
        key = (now, getattr(self, "_journal_writes", 0), self.db.execute("PRAGMA data_version").fetchone()[0])
        kept = getattr(self, "_change_later", None)
        if kept is None or kept[0] != key:
            kept = self._change_later = (key, self._read_change_later_than_now(now))
        return kept[1]

    def _read_change_later_than_now(self, now):
        newest = self.db.execute("SELECT time FROM model_changes WHERE status='applied' AND typeof(time)='text'"
                                 " AND time GLOB ? ORDER BY time DESC LIMIT 1", (TIME_GLOB,)).fetchone()
        try:
            if newest is not None and later_than_now(newest[0], now):
                return newest[0]
        except ValueError:  # the form of a time, with a month or an hour that does not exist
            return newest[0]
        # A time not in the form ts() writes was not written by this code: the file was edited by
        # hand, and when the record held is not known. It counts, whatever it reads as. A value that
        # is not text (a BLOB) is given as SQLite quotes it, so that every reader gets text.
        odd = self.db.execute("SELECT CASE typeof(time) WHEN 'text' THEN time ELSE quote(time) END FROM model_changes"
                              " WHERE status='applied' AND (typeof(time) != 'text' OR NOT time GLOB ?)"
                              " ORDER BY time DESC LIMIT 1", (TIME_GLOB,)).fetchone()
        if odd is not None:
            return odd[0]
        # So does a time in that form that is no time (2026-02-30, hour 24, year 0), wherever it
        # sorts. Only one whose year is 0000, whose day is past the 28th, or whose month, hour,
        # minute or second is out of range can be one, so only those are parsed. (Every value that
        # is not text was given above.)
        for (value,) in self.db.execute(
                "SELECT DISTINCT time FROM model_changes WHERE status='applied' AND time GLOB ?"
                " AND (substr(time, 1, 4) = '0000' OR substr(time, 6, 2) NOT BETWEEN '01' AND '12'"
                " OR substr(time, 9, 2) NOT BETWEEN '01' AND '28' OR substr(time, 12, 2) > '23'"
                " OR substr(time, 15, 2) > '59' OR substr(time, 18, 2) > '59') ORDER BY time DESC", (TIME_GLOB,)):
            try:
                parse_ts(value)
            except ValueError:
                return value
        return None

    def refresh_period(self, collector):
        """Seconds after which a collector's facts are stale: the period `ingest --stale-after`
        kept in the model, else the default. A kept value that the option could not have set
        (the file was edited by hand) gives 0, so the facts read as stale, never as current: one
        that is not a whole number of seconds, or one outside the periods the option allows."""
        kept = self.setting(f"refresh:{collector}")
        if kept is None:
            return REFRESH_SECONDS.get(collector)
        period = int(kept) if kept.isascii() and kept.isdigit() else 0
        return period if STALE_AFTER_MIN_SECONDS <= period <= STALE_AFTER_MAX_SECONDS else 0

    # --- events --------------------------------------------------------------------------

    def has_event(self, eid):
        return self.db.execute("SELECT 1 FROM events WHERE event_id=?", (eid,)).fetchone() is not None

    def add_event(self, ev):
        cur = self.db.execute(
            "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (ev["event_id"], ev["time"], ev["ingested_at"], ev["source"], ev["domain"], ev["action"],
             ev["actor"], _J(ev["targets"]), ev["outcome"], _J(ev["attrs"], sort_keys=True), ev["raw_ref"]))
        return cur.rowcount > 0

    def event(self, eid):
        return _row(self.db.execute("SELECT * FROM events WHERE event_id=?", (eid,)).fetchone(), EVENT_JSON)

    def events_by_actor(self, actors, start, end):
        if not actors:
            return []
        marks = ",".join("?" * len(actors))
        rows = self.db.execute(f"SELECT * FROM events WHERE actor IN ({marks}) AND time>=? AND time<=?"
                               " ORDER BY time, event_id", [*actors, start, end])
        return [_row(r, EVENT_JSON) for r in rows]

    def event_times(self, eids):
        rows = self.db.execute("SELECT event_id, time FROM events WHERE event_id IN (SELECT value FROM json_each(?))",
                               (_J(list(eids)),))
        return {r["event_id"]: r["time"] for r in rows}

    def count_events(self):
        return self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    # --- findings ------------------------------------------------------------------------

    def finding(self, fid):
        return _row(self.db.execute("SELECT * FROM findings WHERE finding_id=?", (fid,)).fetchone(), FINDING_JSON)

    def findings(self, status=None, rule_id=None, kind=None):
        q, args = "SELECT * FROM findings WHERE 1=1", []
        for col, val in (("status", status), ("rule_id", rule_id), ("kind", kind)):
            if val:
                q, args = q + f" AND {col}=?", args + [val]
        return [_row(r, FINDING_JSON) for r in self.db.execute(q + " ORDER BY first_seen, finding_id", args)]

    def put_finding(self, f):
        self.db.execute(
            "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f["finding_id"], f["kind"], f["rule_id"], f["rule_version"], f["severity"], f["title"],
             f["primary_entity"], _J(f["entities"]), _J(f["path"]), _J(f["events"]), f["first_seen"],
             f["last_seen"], f["status"], _J(f["frameworks"]), _J(f["notes"])))

    # --- incidents -----------------------------------------------------------------------

    def incident(self, iid):
        return _row(self.db.execute("SELECT * FROM incidents WHERE incident_id=?", (iid,)).fetchone(),
                    INCIDENT_JSON)

    def incidents(self, status=None):
        q, args = "SELECT * FROM incidents", []
        if status:
            q, args = q + " WHERE status=?", [status]
        return [_row(r, INCIDENT_JSON) for r in self.db.execute(q + " ORDER BY first_seen, incident_id", args)]

    def put_incident(self, inc):
        self.db.execute("INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?)",
                        (inc["incident_id"], _J(inc["finding_ids"]), _J(inc["entities"]),
                         inc["first_seen"], inc["last_seen"], inc["status"]))

    def drop_incident(self, iid):
        self.db.execute("DELETE FROM incidents WHERE incident_id=?", (iid,))

    # --- the journal: every snapshot and IAM change record, for the history ---------------

    def snapshot_entries(self, source, at):
        rows = self.db.execute("SELECT digest, status FROM snapshots WHERE source=? AND at=?", (source, at))
        return [dict(r) for r in rows]

    def add_snapshot(self, source, at, digest, status, received_at, content):
        self.db.execute("INSERT OR IGNORE INTO snapshots VALUES (?,?,?,?,?,?,?)",
                        (source, at, digest, status, received_at, content, TOOL_VERSION))

    def snapshots(self, statuses=None, written_by=False):
        """The journal's rows, without their content, which only a replay reads (snapshots_to_replay).
        The content is a whole snapshot, so a read of every row's would grow with the journal.
        tool_version comes after the content in each row, and SQLite reaches it by walking the
        content's pages, so it is read only when asked for. The status is chosen in SQL."""
        cols = "source, at, digest, status, received_at" + (", tool_version" if written_by else "")
        q, args = f"SELECT {cols} FROM snapshots", []
        if statuses is not None:
            q, args = q + f" WHERE status IN ({','.join('?' * len(statuses))})", list(statuses)
        return [dict(r) for r in self.db.execute(q + " ORDER BY at, source, digest", args)]

    def snapshots_to_replay(self, statuses):
        """The journal's rows of these statuses that still hold their content, without it: a replay
        reads each row's content when it applies it (snapshot_content), so that a year of snapshots
        need not fit in memory. A row whose content prune removed holds PRUNED."""
        q = (f"SELECT source, at, digest FROM snapshots WHERE status IN ({','.join('?' * len(statuses))})"
             " AND content != ? ORDER BY at, source, digest")
        return [dict(r) for r in self.db.execute(q, [*statuses, PRUNED])]

    def snapshot_sizes(self):
        """Every journal row with the bytes of its content. octet_length gives them from the row's
        header, without reading the content; length counts characters, so it reads all of it, and
        is used only where SQLite is older than 3.43, which has no octet_length."""
        q = "SELECT source, at, digest, status, {}(content) AS size FROM snapshots ORDER BY at, source, digest"
        try:
            rows = self.db.execute(q.format("octet_length")).fetchall()
        except sqlite3.OperationalError:
            rows = self.db.execute(q.format("length")).fetchall()
        return [dict(r) for r in rows]

    def snapshot_content(self, source, at, digest):
        r = self.db.execute("SELECT content FROM snapshots WHERE source=? AND at=? AND digest=?",
                            (source, at, digest)).fetchone()
        return r["content"] if r else None

    def set_snapshot_content(self, source, at, digest, content):
        """Change only a row's content: its digest stays the one the snapshot was taken in with,
        so the same input sent again is still known by it."""
        self.db.execute("UPDATE snapshots SET content=? WHERE source=? AND at=? AND digest=?",
                        (content, source, at, digest))

    def add_model_change(self, event_id, time, change, status):
        self._journal_writes = getattr(self, "_journal_writes", 0) + 1  # change_later_than_now reads it again
        self.db.execute("INSERT OR IGNORE INTO model_changes VALUES (?,?,?,?)",
                        (event_id, time, _J(change, sort_keys=True), status))

    def set_model_change_status(self, event_id, status):
        self._journal_writes = getattr(self, "_journal_writes", 0) + 1
        self.db.execute("UPDATE model_changes SET status=? WHERE event_id=?", (status, event_id))

    def model_changes(self, status=None):
        q, args = "SELECT * FROM model_changes", []
        if status:
            q, args = q + " WHERE status=?", [status]
        return [_row(r, ("change",)) for r in self.db.execute(q + " ORDER BY time, event_id", args)]

    # --- detections held until the model holds what they need ------------------------------

    def hold(self, event_id, rule_id, hints):
        self.db.execute("INSERT OR IGNORE INTO held VALUES (?,?,?)", (event_id, rule_id, _J(hints)))

    def unhold(self, event_id, rule_id):
        self.db.execute("DELETE FROM held WHERE event_id=? AND rule_id=?", (event_id, rule_id))

    def held(self):
        rows = self.db.execute("SELECT held.event_id, held.rule_id, held.hints FROM held JOIN events"
                               " ON events.event_id = held.event_id ORDER BY events.time, held.event_id, held.rule_id")
        return [_row(r, ("hints",)) for r in rows]

    def set_event_refs(self, event_id, actor, targets):
        self.db.execute("UPDATE events SET actor=?, targets=? WHERE event_id=?", (actor, _J(targets), event_id))

    # --- counters ------------------------------------------------------------------------

    def bump(self, name, by=1):
        self.db.execute("INSERT INTO counters VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value=value+?",
                        (name, by, by))

    def setting(self, name):
        r = self.db.execute("SELECT value FROM settings WHERE name=?", (name,)).fetchone()
        return r["value"] if r else None

    def set_setting(self, name, value):
        self.db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (name, value))

    def counters(self):
        return {r["name"]: r["value"] for r in self.db.execute("SELECT * FROM counters ORDER BY name")}
