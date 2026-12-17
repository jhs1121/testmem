from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def case_db_path(case_path: str | Path) -> Path:
    return Path(case_path).expanduser().resolve() / "macdfir.sqlite"


def connect(case_path: str | Path) -> sqlite3.Connection:
    root = Path(case_path).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(case_db_path(root))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    migrate(conn)
    return conn


def migrate(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            label TEXT NOT NULL,
            path TEXT NOT NULL,
            evidence_type TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            imported_at TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            evidence_id INTEGER REFERENCES evidence(id),
            job_type TEXT NOT NULL,
            status TEXT NOT NULL,
            progress REAL NOT NULL DEFAULT 0,
            message TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            result_json TEXT NOT NULL DEFAULT '{}',
            error TEXT
        );
        CREATE TABLE IF NOT EXISTS artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            evidence_id INTEGER REFERENCES evidence(id),
            job_id INTEGER REFERENCES jobs(id),
            artifact_type TEXT NOT NULL,
            parser TEXT NOT NULL,
            name TEXT NOT NULL,
            row_count INTEGER NOT NULL DEFAULT 0,
            storage_path TEXT NOT NULL,
            created_at TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS tool_installations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tool_id TEXT NOT NULL UNIQUE,
            version TEXT,
            install_path TEXT,
            status TEXT NOT NULL,
            installed_at TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS plugin_registry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tool TEXT NOT NULL,
            plugin TEXT NOT NULL,
            target_os TEXT,
            description TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            UNIQUE(tool, plugin)
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            artifact_id INTEGER REFERENCES artifacts(id),
            title TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT 'medium',
            tags TEXT NOT NULL DEFAULT '',
            row_index INTEGER,
            row_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            action TEXT NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS competition_questions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            manifest_name TEXT NOT NULL DEFAULT '',
            event TEXT NOT NULL DEFAULT '',
            number INTEGER NOT NULL DEFAULT 0,
            title TEXT NOT NULL DEFAULT '',
            category TEXT NOT NULL DEFAULT '',
            question TEXT NOT NULL DEFAULT '',
            answer TEXT NOT NULL DEFAULT '',
            evidence_id INTEGER REFERENCES evidence(id),
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS competition_hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            question_id INTEGER NOT NULL REFERENCES competition_questions(id),
            artifact_id INTEGER REFERENCES artifacts(id),
            evidence_id INTEGER REFERENCES evidence(id),
            row_index INTEGER,
            matched_answer TEXT NOT NULL DEFAULT '',
            context TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE(question_id, artifact_id, row_index, matched_answer)
        );
        CREATE TABLE IF NOT EXISTS artifact_ioc_cache (
            artifact_id INTEGER NOT NULL,
            ioc_type TEXT NOT NULL,
            value TEXT NOT NULL,
            count INTEGER NOT NULL,
            scanned_at TEXT NOT NULL,
            PRIMARY KEY(artifact_id, ioc_type, value)
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS artifact_fts USING fts5(
            artifact_id UNINDEXED,
            row_index UNINDEXED,
            artifact_name,
            parser,
            content,
            tokenize='trigram'
        );
        """
    )
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)",
        (str(SCHEMA_VERSION),),
    )
    conn.commit()


def row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {key: row[key] for key in row.keys()}


def audit(conn: sqlite3.Connection, action: str, details: dict[str, Any]) -> None:
    conn.execute(
        "INSERT INTO audit_log(ts, action, details_json) VALUES(?,?,?)",
        (utc_now(), action, json.dumps(details, ensure_ascii=False)),
    )
    conn.commit()


def create_case(case_path: str | Path, name: str) -> dict[str, Any]:
    root = Path(case_path).expanduser().resolve()
    for child in ["artifacts", "exports", "tmp", "toolchain-state"]:
        (root / child).mkdir(parents=True, exist_ok=True)
    conn = connect(root)
    existing = conn.execute("SELECT id, name, created_at FROM cases ORDER BY id LIMIT 1").fetchone()
    if existing:
        audit(conn, "case.open", {"case_id": existing["id"], "name": existing["name"]})
        return row_to_dict(existing)
    cur = conn.execute("INSERT INTO cases(name, created_at) VALUES(?,?)", (name, utc_now()))
    conn.commit()
    case_id = int(cur.lastrowid)
    audit(conn, "case.create", {"case_id": case_id, "name": name})
    return {"id": case_id, "case_id": case_id, "name": name, "created_at": utc_now()}


def get_case_id(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT id FROM cases ORDER BY id LIMIT 1").fetchone()
    if not row:
        raise ValueError("案件尚未创建")
    return int(row["id"])
