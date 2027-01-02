"""Timed demo containment shared by the Gunicorn workers on one host."""
import json
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone


class LeaseStore:
    def __init__(self, path, clock=time.time):
        self.path = path
        self.clock = clock
        with closing(sqlite3.connect(path)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS leases (
                kind TEXT, target TEXT, expires REAL, details TEXT, PRIMARY KEY(kind, target)
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS expiry ON leases(expires)")

    def block(self, kind, target, details, seconds):
        if type(seconds) is not int or not 60 <= seconds <= 7200:
            raise ValueError("lease_seconds must be between 60 and 7200")
        now = self.clock()
        expires = now + seconds
        row = dict(details, blocked_at=datetime.fromtimestamp(now, timezone.utc).isoformat(),
                   expires_at=datetime.fromtimestamp(expires, timezone.utc).isoformat())
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT OR REPLACE INTO leases VALUES (?,?,?,?)",
                       (kind, target, expires, json.dumps(row)))
        return row

    def release(self, kind, target):
        with closing(sqlite3.connect(self.path)) as db, db:
            return bool(db.execute("DELETE FROM leases WHERE kind=? AND target=?", (kind, target)).rowcount)

    def active(self, kind, target=None):
        params = [kind, self.clock()]
        sql = "SELECT target,details FROM leases WHERE kind=? AND expires>?"
        if target is not None:
            sql += " AND target=?"
            params.append(target)
        with closing(sqlite3.connect(self.path)) as db:
            return {k: json.loads(v) for k, v in db.execute(sql, params)}

    def expire(self):
        """An expired row cannot block even if the next health poll is delayed."""
        with closing(sqlite3.connect(self.path)) as db, db:
            rows = db.execute("DELETE FROM leases WHERE expires<=? RETURNING kind,target,details",
                              (self.clock(),)).fetchall()
        return [(kind, target, json.loads(details)) for kind, target, details in rows]
