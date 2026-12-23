"""Builds data.json, the only thing the public website ever sees.

Privacy rules:
  - never a full IP address, attackers only get a short made-up name
  - a password or user name is shown only if 3 or more IP addresses tried it,
    so a real person's password does not end up on the website
  - session replays are shown only if Aykan approved them by hand
"""

import hashlib
import hmac
import json
from datetime import datetime, timezone

from . import classify

MIN_IPS = 3


def nickname(salt, ip):
    """Same IP, same name. Without the secret salt nobody can turn it back."""
    return hmac.new(salt.encode(), ip.encode(), hashlib.sha256).hexdigest()[:5].upper()


def _rows(db, sql, *args):
    return [dict(r) for r in db.execute(sql, args)]


def _totals(db, trap):
    t = _rows(db, """SELECT COUNT(*) AS visits, COALESCE(SUM(level='attack'),0) AS attacks,
        COUNT(DISTINCT ip) AS ips, COUNT(DISTINCT CASE WHEN level='attack' THEN ip END) AS attack_ips,
        COALESCE(SUM(logins),0) AS logins, COALESCE(SUM(login_ok),0) AS logged_in,
        COALESCE(SUM(actions),0) AS actions, MIN(start) AS first FROM visits WHERE trap=?""", trap)[0]
    t["scans"] = t["visits"] - t["attacks"]
    return t


def _top_credentials(db, column, limit=12):
    return [{"text": classify.clean(r["v"], 40) or "(empty)", "n": r["n"]} for r in _rows(db, f"""
        SELECT {column} AS v, SUM(n) AS n FROM credentials GROUP BY {column}
        HAVING COUNT(DISTINCT ip) >= ? ORDER BY n DESC, v LIMIT ?""", MIN_IPS, limit)]


def _top_commands(db, limit=12):
    counts = {}
    for r in _rows(db, """SELECT a.text, COUNT(DISTINCT v.ip) AS ips FROM actions a
            JOIN visits v ON v.id=a.visit WHERE a.kind='command' GROUP BY a.text
            HAVING ips >= ? ORDER BY ips DESC LIMIT 200""", MIN_IPS):
        text = classify.clean(r["text"], 90)
        counts[text] = counts.get(text, 0) + r["ips"]
    top = sorted(counts.items(), key=lambda x: (-x[1], x[0]))[:limit]
    return [{"text": t, "n": n} for t, n in top]


def _groups(db, limit=8):
    """Visits that were made with the same tool. SSH: 'HASSH', a fingerprint of
    the attacker's SSH program. AI: the program name it sends. The same tool does
    NOT prove that it is the same person."""
    return [{"trap": r["trap"], "tool": r["tool"][:8] if r["trap"] == "ssh" else classify.clean(r["tool"], 40),
             "client": classify.clean(r["client"], 40), "ips": r["ips"], "visits": r["visits"],
             "countries": r["countries"]} for r in _rows(db, """
        SELECT trap, tool, MAX(client) AS client, COUNT(DISTINCT ip) AS ips, COUNT(*) AS visits,
               COUNT(DISTINCT country) AS countries
        FROM visits WHERE level='attack' AND tool<>'' GROUP BY trap, tool
        HAVING ips > 1 ORDER BY ips DESC, visits DESC LIMIT ?""", limit)]


def _what(row):
    if row["trap"] == "ai":
        return {"use": "tried to use the AI", "change": "tried to change a model",
                "exploit": "tried a known exploit"}.get(row["kind"], "looked around")
    if row["actions"]:
        return f"logged in and typed {row['actions']} command{'s' if row['actions'] > 1 else ''}"
    if row["logins"]:
        return f"tried {row['logins']} password{'s' if row['logins'] > 1 else ''}"
    return "looked around"


def _recent(db, salt, limit=60):
    rows = _rows(db, """SELECT v.*, (SELECT kind FROM actions a WHERE a.visit=v.id AND a.kind<>'look'
        ORDER BY CASE kind WHEN 'exploit' THEN 0 WHEN 'change' THEN 1 ELSE 2 END LIMIT 1) AS kind
        FROM visits v ORDER BY start DESC LIMIT ?""", limit)
    return [{"id": hashlib.sha256((salt + r["id"]).encode()).hexdigest()[:12], "time": r["start"],
             "trap": r["trap"], "level": r["level"], "country": r["country"],
             "who": nickname(salt, r["ip"]), "what": _what(r)} for r in rows]


def replay(db, visit, salt):
    """One session as a list of steps with pauses, for the replay player."""
    v = db.execute("SELECT * FROM visits WHERE id=?", (visit,)).fetchone()
    if not v:
        return None
    steps, before = [], None
    for a in db.execute("SELECT time, text FROM actions WHERE visit=? ORDER BY time LIMIT 60", (visit,)):
        now = datetime.fromisoformat(a["time"])
        pause = min(4.0, (now - before).total_seconds()) if before else 0.5
        steps.append({"wait": round(max(0.2, pause), 1), "text": classify.clean(a["text"], 220)})
        before = now
    return {"trap": v["trap"], "country": v["country"], "who": nickname(salt, v["ip"]),
            "time": v["start"], "steps": steps}


def build(db, salt, approved=(), test_data=False, now=None):
    now = now or datetime.now(timezone.utc)
    ssh, ai = _totals(db, "ssh"), _totals(db, "ai")
    starts = [t["first"] for t in (ssh, ai) if t["first"]]
    days = (now - datetime.fromisoformat(min(starts))).total_seconds() / 86400 if starts else 0
    ips = db.execute("SELECT COUNT(DISTINCT ip), COUNT(DISTINCT CASE WHEN level='attack' THEN ip END) FROM visits").fetchone()
    both = db.execute("""SELECT COUNT(*) FROM (SELECT ip FROM visits WHERE level='attack'
                         GROUP BY ip HAVING COUNT(DISTINCT trap)=2)""").fetchone()[0]
    return {
        "test_data": test_data,
        "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days": round(days, 1),
        "totals": {"attacks": ssh["attacks"] + ai["attacks"], "scans": ssh["scans"] + ai["scans"],
                   "ips": ips[0], "attack_ips": ips[1], "both_traps": both},
        "ssh": ssh, "ai": ai,
        "ai_kinds": {r["kind"]: r["n"] for r in _rows(
            db, "SELECT kind, COUNT(*) AS n FROM actions WHERE kind<>'command' GROUP BY kind")},
        "countries": _rows(db, """SELECT country, SUM(trap='ssh') AS ssh, SUM(trap='ai') AS ai,
            COUNT(DISTINCT ip) AS ips FROM visits WHERE level='attack'
            GROUP BY country ORDER BY COUNT(*) DESC"""),
        "daily": _rows(db, """SELECT substr(start,1,10) AS day, SUM(trap='ssh') AS ssh, SUM(trap='ai') AS ai
            FROM visits WHERE level='attack' GROUP BY day ORDER BY day"""),
        "passwords": _top_credentials(db, "password"),
        "usernames": _top_credentials(db, "username"),
        "commands": _top_commands(db),
        "techniques": [{"id": r["id"], "name": classify.TECHNIQUES[r["id"]], "n": r["n"]} for r in _rows(
            db, "SELECT id, COUNT(*) AS n FROM techniques GROUP BY id ORDER BY n DESC")],
        "groups": _groups(db),
        "recent": _recent(db, salt),
        "replays": [r for r in (replay(db, v, salt) for v in approved) if r and r["steps"]],
    }


def write(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
