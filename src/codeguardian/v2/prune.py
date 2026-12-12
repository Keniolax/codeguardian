"""prune: remove from the journal what no later command can need, and say what that costs.

Why the journal keeps each snapshot's content: `findings --history` replays it (history.py).
Nothing else reads it. ingest orders a snapshot by the source, time, digest and status of the
rows before it (pipeline._admit): a repeat is known by its digest, an older snapshot by the
time of the source's last applied one, which the model keeps apart from the journal. So the
content can go and every verdict of ingest stays as it was.

The rule, with --before T. A snapshot is a whole copy of what its collector saw, so the model
replayed up to T holds, of each collector, its last snapshot before T (applied, or refused as
older: the replay takes both in data time) and the IAM change records after it. That last one
of each collector keeps its content, and the history starts at T from it. Every other content
dated before T goes, a snapshot refused as a conflict included (no replay reads one). Each row
keeps its source, time, digest, status, time received and tool version. The IAM change records
are kept whole: they are small, and a record before T may still apply after the last snapshot.

A snapshot dated before T that arrives after the prune is ordered by ingest as before. It goes
into the journal with its content: if it is the last of its collector before T, the history
starts from it; if not, its effect before T is not shown and the next prune removes it.

Every content kept of the Kubernetes collector is scrubbed (k8s.scrub) of objects and values the
collector never writes to the model and that can hold a secret; slice 8g scrubs a new snapshot before it
is journaled, and this takes them out of the rows written before. The row keeps its digest, so
the same file sent again is still known by it.

What is removed or scrubbed is overwritten with zeros where it lies (SQLite's secure_delete). That
is not all of it: when SQLite moved a row between pages before, it left the old bytes in the
page's free space. VACUUM writes a new file of what is left, so only then is no copy left; prune
runs it whenever the file has free pages, and says so when it could not.
"""

import json
import os
import sqlite3

from .collectors import k8s as k8s_collector
from .store import JOURNAL_START, PRUNED

REPLAYED = ("applied", "older")  # the statuses history.py replays


def plan(store, before):
    """What a prune removes and keeps. before is a normalised time or None."""
    rows = store.snapshot_sizes()
    start = store.setting(JOURNAL_START)
    base = {}
    if before is not None:
        for r in rows:  # in time order, so the last one kept per source is the latest
            if r["at"] < before and r["status"] in REPLAYED:
                base[r["source"]] = r
    kept = {id(r) for r in base.values()}
    remove = [r for r in rows if before is not None and r["at"] < before and r["size"] and id(r) not in kept]
    gone = {id(r) for r in remove}
    scrub = []
    for r in rows:
        if r["source"] == k8s_collector.SOURCE and r["size"] and id(r) not in gone:
            removed = _scrubbed(store, r)[1]
            if removed:
                scrub.append((r, removed))
    return {"rows": rows, "before": before, "start": start, "base": [base[s] for s in sorted(base)],
            "remove": remove, "scrub": scrub,
            "new_start": max(s for s in (start, before) if s is not None) if (start or before) else None}


def _scrubbed(store, r):
    """A Kubernetes row's content scrubbed, as the journal writes it, and the number of values taken
    out. One row at a time: a year of snapshots does not fit in memory at once."""
    content = json.loads(store.snapshot_content(r["source"], r["at"], r["digest"]))
    data, removed = k8s_collector.scrub(content["data"])
    return json.dumps({**content, "data": data}, sort_keys=True), removed


def lines(p):
    """The words for a plan, the same for a dry run and a prune."""
    rows, before = p["rows"], p["before"]
    out = [f"journal: {len(rows)} snapshots, {sum(r['size'] for r in rows)} bytes of content,"
           f" {sum(1 for r in rows if not r['size'])} of them already without it"]
    if before is None:
        out.append("no --before: nothing of the history is removed")
    else:
        out.append(f"remove the content of {len(p['remove'])} snapshots dated before {before},"
                   f" {sum(r['size'] for r in p['remove'])} bytes:")
        by_source = {}
        for r in p["remove"]:
            by_source.setdefault(r["source"], []).append(r)
        for source in sorted(by_source):
            rs = by_source[source]
            out.append(f"- {source}: {len(rs)} snapshots, taken from {rs[0]['at']} to {rs[-1]['at']}")
        if p["start"] is not None and p["start"] >= before:
            # The last snapshot of each source before the later start keeps its content: it is
            # dated after this time, or it is the last before this time too.
            out.append(f"the history already starts at {p['start']}, as an earlier prune left it")
        else:
            out.append(f"keep the content of the last snapshot of each source before {before}, from which the"
                       " history starts:")
            out += [f"- {r['source']} taken at {r['at']}" for r in p["base"]] or ["- none: no source has one"]
        out.append(f"what this costs: findings --history starts at {p['new_start']}; a finding open then is shown as"
                   " open from it, and a change before it is not shown, but a detection is shown from its first"
                   " record; the model, and every other verb, are as they were (they read no content)")
        out.append(f"a snapshot sent later and dated before {p['new_start']} is ordered by ingest as it would be"
                   f" without the prune, and the history uses it at most for what held at {p['new_start']}")
    out.append("kept for every snapshot: its source, time, digest, status, time received and tool version, so the same"
               " file sent again is still known, and other content at a time already taken is still refused as a"
               " conflict; the IAM change records are kept whole")
    if p["scrub"]:
        out.append(f"scrub {len(p['scrub'])} kept snapshots of {k8s_collector.SOURCE} of"
                   f" {sum(n for _, n in p['scrub'])} objects and values the collector never writes to the model"
                   f" (objects of a kind it does not read, the {k8s_collector.LAST_APPLIED} annotation and container"
                   " env values), as a new snapshot is scrubbed before it is journaled")
        out.append("each keeps its digest, which was taken of the file as sent, values and all, so that the same file"
                   " sent again is still known: a value short enough to guess, in a file whose other content is known,"
                   " could be tested against it")
    else:
        out.append(f"no kept snapshot of {k8s_collector.SOURCE} holds a value the collector never writes to the model"
                   f" (an object of a kind it does not read, the {k8s_collector.LAST_APPLIED} annotation or a"
                   " container env value)")
    return out


def size(path):
    """The bytes of a database file and its write-ahead log."""
    return sum(os.path.getsize(p) for p in (path, f"{path}-wal") if os.path.exists(p))


def prune(store, before):
    """Remove and scrub what the plan says, in one transaction, then make the file smaller if it
    has free space. Returns the plan; what became of VACUUM: "ran", None when the file had no
    free page, or SQLite's words for why it could not run; and whether another connection held
    the file open, so that the write-ahead log could not be folded into it yet."""
    db = store.db
    # A value removed is overwritten with zeros, not left in a free page of the file.
    db.execute("PRAGMA secure_delete=ON")
    db.execute("BEGIN IMMEDIATE")  # the plan is made under the write lock, so no ingest lands between
    try:
        p = plan(store, before)
        for r in p["remove"]:
            store.set_snapshot_content(r["source"], r["at"], r["digest"], PRUNED)
        for r, _ in p["scrub"]:
            store.set_snapshot_content(r["source"], r["at"], r["digest"], _scrubbed(store, r)[0])
        if p["new_start"] is not None and p["new_start"] != p["start"]:
            store.set_setting(JOURNAL_START, p["new_start"])
        db.commit()
    except BaseException:
        db.rollback()
        raise
    vacuum = None
    if db.execute("PRAGMA freelist_count").fetchone()[0]:
        try:
            # VACUUM writes a copy of what is left and puts it in place of the file, in one
            # transaction: if it cannot finish, the file is as the prune left it.
            db.execute("VACUUM")
            vacuum = "ran"
        except sqlite3.OperationalError as exc:  # a writer came between, or no room for the copy
            vacuum = str(exc)
    # Until the write-ahead log is folded in, the file itself still holds the old pages. A
    # connection that is reading stops that until it lets go.
    try:
        held = bool(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0])
    except sqlite3.OperationalError:
        held = True
    return p, vacuum, held
