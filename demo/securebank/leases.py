"""Single-host containment with absolute expiry and transactional audit history."""
import json
import sqlite3
import time
from contextlib import contextmanager


class Leases:
    def __init__(self, path, ttl=7200):
        if not 60 <= ttl <= 7200:
            raise ValueError("Lease duration outside 60–7200 seconds")
        self.path, self.ttl = path, ttl
        with self.connection() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS leases (
                    kind TEXT, target TEXT, expires INTEGER, details TEXT,
                    PRIMARY KEY(kind, target));
                CREATE INDEX IF NOT EXISTS deadline ON leases(expires);
                CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY, timestamp INTEGER, action TEXT,
                    kind TEXT, target TEXT, details TEXT);
            """)

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=2)
        try:
            with db:
                yield db
        finally:
            db.close()

    def active(self, kind, target=None):
        with self.connection() as db:
            now = int(time.time())
            if db.execute("SELECT 1 FROM leases WHERE expires<=? LIMIT 1", (now,)).fetchone():
                db.execute("BEGIN IMMEDIATE")
                db.execute("INSERT INTO history(timestamp,action,kind,target,details) "
                           "SELECT expires,'expired',kind,target,details FROM leases WHERE expires<=?", (now,))
                db.execute("DELETE FROM leases WHERE expires<=?", (now,))
            if target is None:
                return {key: json.loads(data) for key, data in db.execute(
                    "SELECT target,details FROM leases WHERE kind=? AND expires>?", (kind, now))}
            row = db.execute("SELECT details FROM leases WHERE kind=? AND target=? AND expires>?",
                             (kind, target, now)).fetchone()
            return json.loads(row[0]) if row else None

    def change(self, kind, target, details=None):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            prior = db.execute("SELECT expires,details FROM leases WHERE kind=? AND target=?",
                               (kind, target)).fetchone()
            if prior and prior[0] <= now:
                db.execute("INSERT INTO history VALUES (NULL,?,'expired',?,?,?)",
                           (prior[0], kind, target, prior[1]))
                db.execute("DELETE FROM leases WHERE kind=? AND target=?", (kind, target))
                prior = None
            if details is None:
                if not prior:
                    return False
                db.execute("DELETE FROM leases WHERE kind=? AND target=?", (kind, target))
                action, data = "released", prior[1]
            else:
                action = "renewed" if prior else "blocked"
                details = dict(details, expires_at=now+self.ttl)
                data = json.dumps(details)
                db.execute("INSERT OR REPLACE INTO leases VALUES (?,?,?,?)", (kind, target, now+self.ttl, data))
            db.execute("INSERT INTO history VALUES (NULL,?,?,?,?,?)", (now, action, kind, target, data))
            return details or True
