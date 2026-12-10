"""SQLite helpers. Events are dated items (a CVE, an outage); metrics are
timestamped numbers (DDoS volume, C2 counts); kv holds small JSON blobs."""
import json
import os
import sqlite3
from contextlib import contextmanager

DB = os.environ.get("CYBERWALL_DB", "cyberwall.db")


def connect():
    con = sqlite3.connect(DB, timeout=30)
    con.execute("PRAGMA journal_mode=WAL")
    return con


@contextmanager
def session():
    con = connect()
    try:
        yield con
        con.commit()
    finally:
        con.close()


def init():
    with session() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY, source TEXT NOT NULL, ext_id TEXT NOT NULL,
            day TEXT NOT NULL, title TEXT NOT NULL, extra TEXT DEFAULT '',
            UNIQUE(source, ext_id));
        CREATE INDEX IF NOT EXISTS idx_events ON events(source, day);
        CREATE TABLE IF NOT EXISTS metrics(
            name TEXT NOT NULL, ts TEXT NOT NULL, value REAL NOT NULL,
            PRIMARY KEY(name, ts));
        CREATE TABLE IF NOT EXISTS digests(ts TEXT PRIMARY KEY, text TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        # Upgrade a database created by the first version of app.py.
        cols = [r[1] for r in con.execute("PRAGMA table_info(events)")]
        if "extra" not in cols:
            con.execute("ALTER TABLE events ADD COLUMN extra TEXT DEFAULT ''")


def kv_set(con, key, value):
    con.execute("INSERT OR REPLACE INTO kv(key, value) VALUES (?,?)",
                (key, json.dumps(value)))


def kv_get(con, key, default=None):
    row = con.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
    return json.loads(row[0]) if row else default
