"""Investigation persistence in the existing SQLite database (CREATE IF NOT EXISTS; `cases` is untouched)."""
from __future__ import annotations

import json
import secrets

from .models import now_iso

MAX_NOTES = 200
MAX_BLOB = 2_000_000


def init(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS investigations (
        id TEXT PRIMARY KEY, title TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, data TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS ioc_index (
        obs_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, case_number TEXT NOT NULL, created_at TEXT NOT NULL)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_obs ON ioc_index(obs_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_case ON ioc_index(case_number)")


def index_case(conn, case_number: str, nodes) -> None:
    """Record which observables a case contained (artifact/technique/malware nodes are not searchable IOCs)."""
    rows = [(n["id"], n["type"], n["value"][:512], case_number, now_iso()) for n in nodes
            if n.get("type") in ("ipv4", "ipv6", "domain", "url", "email", "hash")][:300]
    if rows:
        conn.executemany("INSERT INTO ioc_index VALUES (?,?,?,?,?)", rows)


def related_cases(conn, obs_ids, exclude: str = "") -> dict:
    out: dict = {}
    for oid in list(obs_ids)[:200]:
        rows = conn.execute("SELECT DISTINCT case_number FROM ioc_index WHERE obs_id=? AND case_number<>? LIMIT 25", (oid, exclude)).fetchall()
        if rows:
            out[oid] = [r[0] for r in rows]
    return out


def cases_for_ioc(conn, value: str, limit: int = 25) -> list:
    rows = conn.execute("SELECT DISTINCT case_number FROM ioc_index WHERE lower(value)=lower(?) ORDER BY created_at DESC LIMIT ?",
                        (value.strip()[:512], limit)).fetchall()
    return [r[0] for r in rows]


def create(conn, title: str, data: dict) -> str:
    inv_id = "INV-" + secrets.token_hex(4).upper()
    now = now_iso()
    blob = json.dumps(data)
    if len(blob) > MAX_BLOB:
        raise ValueError("investigation too large")
    conn.execute("INSERT INTO investigations VALUES (?,?,?,?,?)", (inv_id, title[:200] or "Untitled investigation", now, now, blob))
    return inv_id


def load(conn, inv_id: str):
    r = conn.execute("SELECT id,title,created_at,updated_at,data FROM investigations WHERE id=?", (inv_id,)).fetchone()
    if not r:
        return None
    d = json.loads(r[4])
    return {"id": r[0], "title": r[1], "created_at": r[2], "updated_at": r[3], **d}


def save(conn, inv: dict):
    data = {k: v for k, v in inv.items() if k not in ("id", "title", "created_at", "updated_at")}
    blob = json.dumps(data)
    if len(blob) > MAX_BLOB:
        raise ValueError("investigation too large")
    conn.execute("UPDATE investigations SET title=?, updated_at=?, data=? WHERE id=?", (inv["title"][:200], now_iso(), blob, inv["id"]))


def add_note(inv: dict, text: str) -> dict:
    notes = inv.setdefault("notes", [])
    if len(notes) >= MAX_NOTES:
        raise ValueError("note limit reached")
    n = {"at": now_iso(), "text": str(text)[:4000]}
    notes.append(n)
    return n
