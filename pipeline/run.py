"""Command line of the pipeline.

  python -m pipeline.run                    read new log lines, publish data.json
  python -m pipeline.run --geo FILE.csv.gz  load the DB-IP Lite country list
  python -m pipeline.run --candidates       list sessions that could become a replay
  python -m pipeline.run --approve ID       allow one session on the website
  python -m pipeline.run --backup           save a private copy of the database

Settings come from environment variables, see server/setup.sh."""

import argparse
import csv
import gzip
import json
import os
import sqlite3
from datetime import datetime, timezone

from . import classify, public, store

ENV = os.environ.get
DATA = ENV("HACKTRAP_DATA", "/var/lib/hacktrap")


def approved():
    try:
        with open(os.path.join(DATA, "approved.txt"), encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        return []


def upload(body, bucket, name, **more):
    """Copies a file to AWS storage. The server proves who it is with its own
    role, so there is no password or key anywhere on the disk."""
    import boto3                         # only the server has and needs this package
    boto3.client("s3").put_object(Bucket=bucket, Key=name, Body=body, **more)


def backup(db):
    """A copy of the whole database for the private bucket, one per weekday."""
    copy = sqlite3.connect(":memory:")
    db.backup(copy)
    name = f"hacktrap-{datetime.now(timezone.utc):%a}.sqlite.gz"
    upload(gzip.compress(copy.serialize()), os.environ["HACKTRAP_BACKUP_BUCKET"], name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--geo")
    parser.add_argument("--candidates", action="store_true")
    parser.add_argument("--approve")
    parser.add_argument("--backup", action="store_true")
    args = parser.parse_args()
    db = store.connect(os.path.join(DATA, "hacktrap.sqlite"))

    if args.geo:
        with gzip.open(args.geo, "rt", encoding="utf-8", newline="") as f:
            store.import_geo(db, csv.reader(f))
        print("country ranges:", db.execute("SELECT COUNT(*) FROM geo").fetchone()[0])
    elif args.candidates:
        for v in db.execute("""SELECT id, trap, country, actions FROM visits WHERE level='attack'
                               AND actions>=3 ORDER BY start DESC LIMIT 15""").fetchall():
            print(f"\n{v['id']}  ({v['trap']}, {v['country']}, {v['actions']} steps)")
            for step in public.replay(db, v["id"], "x")["steps"][:8]:
                print("   ", classify.clean(step["text"], 100))
    elif args.approve:
        if not public.replay(db, args.approve, "x"):
            parser.error("there is no session with this ID")
        with open(os.path.join(DATA, "approved.txt"), "a", encoding="utf-8") as f:
            f.write(args.approve + "\n")
    elif args.backup:
        backup(db)
    else:
        broken = store.collect(db, ENV("COWRIE_LOG", "/var/lib/cowrie/var/log/cowrie/cowrie.json"),
                               ENV("AI_TRAP_LOG", "/var/log/ai-trap/ai-trap.json"),
                               ignore={"127.0.0.1", *ENV("HACKTRAP_IGNORE", "").split(",")})
        if broken:
            print("skipped broken lines:", broken)
        out = os.path.join(DATA, "data.json")
        public.write(out, public.build(db, os.environ["HACKTRAP_SALT"], approved()))
        if ENV("HACKTRAP_BUCKET"):
            with open(out, "rb") as f:
                upload(f.read(), ENV("HACKTRAP_BUCKET"), "data.json",
                       ContentType="application/json", CacheControl="max-age=30")
    db.close()


if __name__ == "__main__":
    main()
