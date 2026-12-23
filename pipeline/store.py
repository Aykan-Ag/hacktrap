"""Reads new log lines from both traps and saves them in one SQLite file.

Runs every two minutes. It remembers how far it has read, so every line is
counted exactly once, even when a log file is rotated in between."""

import glob
import ipaddress
import json
import os
import sqlite3
from datetime import datetime, timedelta

from . import classify

GAP = timedelta(minutes=30)      # AI requests of one IP within 30 min = one visit

SCHEMA = """
CREATE TABLE IF NOT EXISTS visits(
  id TEXT PRIMARY KEY, trap TEXT, ip TEXT, country TEXT, start TEXT, last TEXT,
  tool TEXT DEFAULT '', client TEXT DEFAULT '', logins INT DEFAULT 0,
  login_ok INT DEFAULT 0, actions INT DEFAULT 0, level TEXT DEFAULT 'scan');
CREATE INDEX IF NOT EXISTS visits_ip ON visits(trap, ip, last);
CREATE INDEX IF NOT EXISTS visits_start ON visits(start);
CREATE TABLE IF NOT EXISTS credentials(
  username TEXT, password TEXT, ip TEXT, n INT, PRIMARY KEY(username, password, ip));
CREATE TABLE IF NOT EXISTS actions(
  visit TEXT, time TEXT, kind TEXT, text TEXT, model TEXT);
CREATE INDEX IF NOT EXISTS actions_visit ON actions(visit);
CREATE TABLE IF NOT EXISTS techniques(visit TEXT, id TEXT, PRIMARY KEY(visit, id));
CREATE TABLE IF NOT EXISTS progress(log TEXT PRIMARY KEY, inode INT, offset INT);
CREATE TABLE IF NOT EXISTS geo(first INTEGER PRIMARY KEY, last INT, country TEXT);
"""


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def import_geo(db, rows):
    """rows: (first ip, last ip, country code), e.g. from the DB-IP Lite CSV."""
    with db:
        db.execute("DELETE FROM geo")
        db.executemany("INSERT OR REPLACE INTO geo VALUES(?,?,?)", (
            (int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b)), cc)
            for a, b, cc in rows if ":" not in a))
        unknown = db.execute("SELECT DISTINCT ip FROM visits WHERE country='??'").fetchall()
        db.executemany("UPDATE visits SET country=? WHERE ip=?",
                       [(country(db, r["ip"]), r["ip"]) for r in unknown])


def country(db, ip):
    try:
        number = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return "??"
    row = db.execute("SELECT last, country FROM geo WHERE first<=? ORDER BY first DESC LIMIT 1",
                     (number,)).fetchone()
    return row["country"] if row and row["last"] >= number and row["country"] != "ZZ" else "??"


def _read_from(path, offset):
    with open(path, "rb") as f:
        f.seek(offset)
        while line := f.readline():
            if not line.endswith(b"\n"):      # still being written, next time
                break
            offset += len(line)
            yield line, offset


def new_lines(db, log):
    """All complete lines since the last run, also from rotated files."""
    row = db.execute("SELECT inode, offset FROM progress WHERE log=?", (log,)).fetchone()
    files = sorted((p for p in glob.glob(glob.escape(log) + "*") if not p.endswith(".gz")),
                   key=lambda p: (os.stat(p).st_mtime_ns, p == log))
    inodes = [os.stat(p).st_ino for p in files]
    start, offset = 0, 0
    if row and row["inode"] in inodes:
        start, offset = inodes.index(row["inode"]), row["offset"]
        if offset > os.stat(files[start]).st_size:      # a new file got the old number
            offset = 0
    for path, inode in list(zip(files, inodes))[start:]:
        for line, offset in _read_from(path, offset):
            yield line
        db.execute("INSERT OR REPLACE INTO progress VALUES(?,?,?)", (log, inode, offset))
        offset = 0


def _add_techniques(db, visit, ids):
    db.executemany("INSERT OR IGNORE INTO techniques VALUES(?,?)", ((visit, t) for t in ids))


def add_ssh(db, e):
    visit, kind, time = e.get("session"), e.get("eventid", ""), e.get("timestamp", "")
    if not visit or not time:
        return
    if kind == "cowrie.session.connect":
        db.execute("INSERT OR IGNORE INTO visits(id,trap,ip,country,start,last) VALUES(?,?,?,?,?,?)",
                   (visit, "ssh", e["src_ip"], country(db, e["src_ip"]), time, time))
        return
    db.execute("UPDATE visits SET last=? WHERE id=?", (time, visit))
    if kind == "cowrie.client.version":
        db.execute("UPDATE visits SET client=? WHERE id=?", (str(e.get("version", ""))[:100], visit))
    elif kind == "cowrie.client.kex":
        db.execute("UPDATE visits SET tool=? WHERE id=?", (e.get("hassh", ""), visit))
    elif kind in ("cowrie.login.failed", "cowrie.login.success"):
        ok = kind.endswith("success")
        db.execute("UPDATE visits SET logins=logins+1, login_ok=max(login_ok,?), level=? WHERE id=?",
                   (ok, classify.ssh_level(1), visit))
        if "password" in e:
            db.execute("""INSERT INTO credentials VALUES(?,?,?,1) ON CONFLICT DO UPDATE SET n=n+1""",
                       (str(e.get("username", ""))[:100], str(e["password"])[:100], e["src_ip"]))
        _add_techniques(db, visit, {"T1110.001"} | ({"T1078"} if ok else set()))
    elif kind == "cowrie.command.input":
        text = str(e.get("input", ""))[:2000]
        if text.strip():
            db.execute("INSERT INTO actions VALUES(?,?,?,?,'')", (visit, time, "command", text))
            db.execute("UPDATE visits SET actions=actions+1 WHERE id=?", (visit,))
            _add_techniques(db, visit, classify.command_techniques(text))
    elif kind == "cowrie.direct-tcpip.request":
        _add_techniques(db, visit, {"T1090"})


def add_ai(db, e):
    ip, time = e["src_ip"], e["timestamp"]
    last = db.execute("SELECT id, last FROM visits WHERE trap='ai' AND ip=? ORDER BY last DESC LIMIT 1",
                      (ip,)).fetchone()
    if last and datetime.fromisoformat(time) - datetime.fromisoformat(last["last"]) <= GAP:
        visit = last["id"]
        db.execute("UPDATE visits SET last=max(last,?) WHERE id=?", (time, visit))
    else:
        visit = f"ai-{ip}-{time}"
        agent = e.get("user_agent", "")[:100]
        db.execute("""INSERT OR IGNORE INTO visits(id,trap,ip,country,start,last,tool,client)
                      VALUES(?,?,?,?,?,?,?,?)""",
                   (visit, "ai", ip, country(db, ip), time, time, agent, agent))
    kind = classify.ai_kind(e["method"], e["path"], e.get("body", ""))
    text = f"{e['method']} {e['path']}"
    said = e.get("prompt") or e.get("system")
    if said:
        text += f"  “{said}”"
    db.execute("INSERT INTO actions VALUES(?,?,?,?,?)", (visit, time, kind, text, e.get("model", "")))
    db.execute("UPDATE visits SET actions=actions+1 WHERE id=?", (visit,))
    if classify.ai_level(kind) == "attack":
        db.execute("UPDATE visits SET level='attack' WHERE id=?", (visit,))
    _add_techniques(db, visit, classify.ai_techniques(
        kind, e["path"], f"{e.get('prompt', '')} {e.get('system', '')}"))


def collect(db, ssh_log, ai_log, ignore=()):
    """Reads both logs. Returns how many lines were broken and skipped.
    ignore: our own IP addresses, so our own tests never count as attacks."""
    broken = 0
    with db:                                   # all or nothing
        for log, add in ((ssh_log, add_ssh), (ai_log, add_ai)):
            for line in new_lines(db, log):
                try:
                    event = json.loads(line)
                    if event["src_ip"] not in ignore:
                        add(db, event)
                except (ValueError, KeyError, TypeError, AttributeError):
                    broken += 1
    return broken
