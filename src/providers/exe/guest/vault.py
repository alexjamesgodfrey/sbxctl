"""The exe.dev provider's vault: named secrets.

exe.dev has no store for them, so a profile's account keeps them on a VM of its own that no
sandbox can reach: nothing is attached to it and no sandbox has a way in. Whoever holds the
profile's exe.dev key can read it, as whoever holds a Modal token can read a Modal Secret.

One request on stdin, one answer on stdout, both JSON:
  {"op": "secret.has", "name": N}                -> bool
  {"op": "secret.put", "name": N, "values": {}}  -> null
  {"op": "secret.get", "name": N}                -> {} or null
  {"op": "secret.delete", "name": N}             -> bool (whether there was one)
"""

import json
import os
import sqlite3
import sys

DIRECTORY = "/var/lib/sbx-vault"


def main():
    request = json.load(sys.stdin)
    os.makedirs(DIRECTORY, mode=0o700, exist_ok=True)
    # Autocommit: each statement is its own transaction.
    db = sqlite3.connect(os.path.join(DIRECTORY, "vault.db"), timeout=15, isolation_level=None)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=15000")
    db.execute("CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, v TEXT NOT NULL)")
    os.chmod(os.path.join(DIRECTORY, "vault.db"), 0o600)
    op = request["op"]
    if op == "secret.has":
        answer = db.execute("SELECT 1 FROM secrets WHERE name = ?", (request["name"],)).fetchone() is not None
    elif op == "secret.put":
        db.execute("INSERT OR REPLACE INTO secrets (name, v) VALUES (?, ?)", (request["name"], json.dumps(request["values"])))
        answer = None
    elif op == "secret.get":
        row = db.execute("SELECT v FROM secrets WHERE name = ?", (request["name"],)).fetchone()
        answer = json.loads(row[0]) if row else None
    elif op == "secret.delete":
        answer = db.execute("DELETE FROM secrets WHERE name = ?", (request["name"],)).rowcount > 0
    else:
        raise SystemExit(f"vault: unknown op {op!r}")
    json.dump({"ok": answer}, sys.stdout)


if __name__ == "__main__":
    main()
