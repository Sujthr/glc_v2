"""Append-only SQLite audit log.

Every channel message, agent decision, policy verdict, and tool dispatch
lands here. Append-only is enforced at the application layer: only
`append()` is exposed; there is no update or delete function. The schema
ships with `audit_schema` version 1; bumping it requires a documented
migration step (see schema.sql).

Each append commits immediately so writes survive a hard kill.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

# Genesis hash — the prev_hash of the very first row.
_GENESIS = "0" * 64


def _row_hash(prev_hash: str, fields: tuple) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode())
    h.update(json.dumps(fields, default=str, sort_keys=True).encode())
    return h.hexdigest()

DEFAULT_DIR = Path(os.path.expanduser("~/.glc"))


def _resolve_path() -> str:
    """Resolve at call time, not import time, so tests that swap the env
    var see the change."""
    return os.getenv("GLC_AUDIT_DB", str(DEFAULT_DIR / "audit.sqlite"))


@contextmanager
def _conn():
    p = _resolve_path()
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(p, isolation_level=None)  # autocommit; each insert flushes
    c.row_factory = sqlite3.Row
    try:
        yield c
    finally:
        c.close()


_SCHEMA_PATH = Path(__file__).parent / "schema.sql"


def init_store() -> None:
    with _conn() as c:
        c.executescript(_SCHEMA_PATH.read_text())


def _jsonify(v: Any) -> str | None:
    if v is None:
        return None
    if isinstance(v, str):
        return v
    try:
        return json.dumps(v, default=str)
    except Exception:
        return json.dumps({"_repr": repr(v)})


class AuditStore:
    """Application-layer write-once store. The class deliberately exposes
    no update or delete methods. Reads (for the replay viewer) live in
    query() which is read-only."""

    def append(
        self,
        *,
        channel: str,
        channel_user_id: str,
        trust_level: str,
        event_type: str,
        session_id: str | None = None,
        tool: str | None = None,
        policy_verdict: str | None = None,
        params: Any = None,
        result: Any = None,
    ) -> int:
        ts = time.time()
        pj, rj = _jsonify(params), _jsonify(result)
        with _conn() as c:
            # Chain each row to the previous one (finding leak 2). Serialised by
            # a BEGIN IMMEDIATE so concurrent appends can't race the tip hash.
            c.execute("BEGIN IMMEDIATE")
            try:
                prev = c.execute(
                    "SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = (prev["row_hash"] if prev and prev["row_hash"] else None) or _GENESIS
                fields = (
                    ts, session_id, channel, channel_user_id, trust_level,
                    event_type, tool, policy_verdict, pj, rj,
                )
                rh = _row_hash(prev_hash, fields)
                cur = c.execute(
                    """INSERT INTO audit_log
                       (ts, session_id, channel, channel_user_id, trust_level,
                        event_type, tool, policy_verdict, params_json, result_json,
                        prev_hash, row_hash)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (*fields, prev_hash, rh),
                )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise
            return int(cur.lastrowid or 0)


_singleton: AuditStore | None = None


def get_store() -> AuditStore:
    global _singleton
    if _singleton is None:
        init_store()
        _singleton = AuditStore()
    return _singleton


def append(**kwargs: Any) -> int:
    return get_store().append(**kwargs)


def query(limit: int = 100, session_id: str | None = None, channel: str | None = None) -> list[dict]:
    q = "SELECT * FROM audit_log"
    where, args = [], []
    if session_id:
        where.append("session_id=?")
        args.append(session_id)
    if channel:
        where.append("channel=?")
        args.append(channel)
    if where:
        q += " WHERE " + " AND ".join(where)
    q += " ORDER BY ts DESC LIMIT ?"
    args.append(limit)
    with _conn() as c:
        return [dict(r) for r in c.execute(q, args).fetchall()]


def verify_chain() -> tuple[bool, str]:
    """Walk the audit log and verify the hash chain (finding leak 2).

    Returns (ok, detail). Any DELETE, UPDATE, or reorder breaks continuity:
    a recomputed row_hash won't match, or a prev_hash won't point at the
    prior row. This makes tampering *detectable* even though filesystem
    write access still exists until component separation lands (capstone)."""
    with _conn() as c:
        rows = c.execute(
            """SELECT id, ts, session_id, channel, channel_user_id, trust_level,
                      event_type, tool, policy_verdict, params_json, result_json,
                      prev_hash, row_hash
               FROM audit_log ORDER BY id ASC"""
        ).fetchall()
    expected_prev = _GENESIS
    for r in rows:
        if (r["prev_hash"] or _GENESIS) != expected_prev:
            return False, f"row id={r['id']}: prev_hash break (log truncated or reordered)"
        fields = (
            r["ts"], r["session_id"], r["channel"], r["channel_user_id"], r["trust_level"],
            r["event_type"], r["tool"], r["policy_verdict"], r["params_json"], r["result_json"],
        )
        if _row_hash(expected_prev, fields) != r["row_hash"]:
            return False, f"row id={r['id']}: row_hash mismatch (row was edited)"
        expected_prev = r["row_hash"]
    return True, f"chain intact across {len(rows)} rows"


def schema_version() -> int:
    with _conn() as c:
        row = c.execute("SELECT MAX(version) AS v FROM audit_schema").fetchone()
        return int(row["v"] or 0)
