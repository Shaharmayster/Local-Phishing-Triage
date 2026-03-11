from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path

from phishing_engine import DEFAULT_HEURISTICS, PolicyRule, ScanResult

TRIAGE_STATUSES = [
    "New",
    "Under Review",
    "Confirmed Phishing",
    "False Positive",
    "Closed",
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    filename TEXT,
    sender_domain TEXT,
    sha256 TEXT NOT NULL,
    preview TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    executive_summary TEXT NOT NULL,
    triage_status TEXT NOT NULL DEFAULT 'New',
    triage_note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    weight INTEGER NOT NULL,
    explanation TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    suppressed INTEGER NOT NULL DEFAULT 0,
    policy_state TEXT NOT NULL DEFAULT 'none',
    policy_rule_id INTEGER,
    policy_rule_value TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    policy_state TEXT NOT NULL DEFAULT 'none',
    policy_rule_id INTEGER,
    policy_rule_value TEXT,
    policy_rule_note TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS policy_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK (kind IN ('allow', 'block')),
    match_type TEXT NOT NULL CHECK (match_type IN ('exact', 'suffix')),
    value TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS heuristic_settings (
    code TEXT PRIMARY KEY,
    weight INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS case_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE
);

CREATE TABLE IF NOT EXISTS scan_tags (
    scan_id INTEGER NOT NULL,
    tag_id INTEGER NOT NULL,
    PRIMARY KEY (scan_id, tag_id),
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (tag_id) REFERENCES tags(id) ON DELETE CASCADE
);
"""


def ensure_parent_dir(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)


def connect_db(db_path: str) -> sqlite3.Connection:
    ensure_parent_dir(db_path)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(connection: sqlite3.Connection) -> None:
    connection.executescript(SCHEMA)
    _apply_migrations(connection)
    for code, weight in DEFAULT_HEURISTICS.items():
        connection.execute(
            """
            INSERT INTO heuristic_settings (code, weight)
            VALUES (?, ?)
            ON CONFLICT(code) DO NOTHING
            """,
            (code, weight),
        )
    connection.commit()


def _apply_migrations(connection: sqlite3.Connection) -> None:
    migrations = {
        "findings": {
            "policy_rule_id": "ALTER TABLE findings ADD COLUMN policy_rule_id INTEGER",
            "policy_rule_value": "ALTER TABLE findings ADD COLUMN policy_rule_value TEXT",
        },
        "iocs": {
            "policy_rule_id": "ALTER TABLE iocs ADD COLUMN policy_rule_id INTEGER",
        },
    }
    for table_name, columns in migrations.items():
        existing = {
            row["name"]
            for row in connection.execute(f"PRAGMA table_info({table_name})").fetchall()
        }
        for column_name, statement in columns.items():
            if column_name not in existing:
                try:
                    connection.execute(statement)
                except sqlite3.OperationalError as exc:
                    if "duplicate column name" not in str(exc).lower():
                        raise


def create_scan(
    connection: sqlite3.Connection,
    result: ScanResult,
    initial_tags: list[str] | None = None,
) -> int:
    cursor = connection.execute(
        """
        INSERT INTO scans (
            filename, sender_domain, sha256, preview, verdict, score, severity, executive_summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result.filename,
            result.sender_domain,
            result.content_sha256,
            result.content_preview,
            result.verdict,
            result.score,
            result.severity,
            result.executive_summary,
        ),
    )
    scan_id = int(cursor.lastrowid)

    for finding in result.findings:
        connection.execute(
            """
            INSERT INTO findings (
                scan_id, code, title, weight, explanation, evidence, recommended_action,
                suppressed, policy_state, policy_rule_id, policy_rule_value
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                finding.code,
                finding.title,
                finding.weight,
                finding.why_it_matters,
                finding.evidence,
                finding.recommended_action,
                1 if finding.suppressed else 0,
                finding.policy_state,
                finding.policy_rule_id,
                finding.policy_rule_value,
            ),
        )

    for ioc in result.iocs:
        connection.execute(
            """
            INSERT INTO iocs (
                scan_id, type, value, source, policy_state, policy_rule_id, policy_rule_value, policy_rule_note
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                ioc.type,
                ioc.value,
                ioc.source,
                ioc.policy_state,
                ioc.policy_rule_id,
                ioc.policy_rule_value,
                ioc.policy_rule_note,
            ),
        )

    add_case_event(
        connection,
        scan_id,
        "scan_created",
        "Case created",
        result.executive_summary,
        {"score": result.score, "severity": result.severity},
    )

    for match in result.policy_matches:
        add_case_event(
            connection,
            scan_id,
            "policy_match",
            f"{str(match['policy_state']).title()} policy matched",
            f"{match['type']} {match['value']} matched rule '{match['policy_rule_value']}'",
            match,
        )

    for tag in initial_tags or []:
        add_tag_to_case(connection, scan_id, tag)

    connection.commit()
    return scan_id


def get_scan(connection: sqlite3.Connection, scan_id: int) -> dict[str, object] | None:
    scan_row = connection.execute(
        """
        SELECT
            id, created_at, updated_at, filename, sender_domain, sha256, preview,
            verdict, score, severity, executive_summary, triage_status, triage_note
        FROM scans
        WHERE id = ?
        """,
        (scan_id,),
    ).fetchone()
    if scan_row is None:
        return None

    findings = [
        {
            "code": row["code"],
            "title": row["title"],
            "weight": row["weight"],
            "why_it_matters": row["explanation"],
            "evidence": row["evidence"],
            "recommended_action": row["recommended_action"],
            "suppressed": bool(row["suppressed"]),
            "policy_state": row["policy_state"],
            "policy_rule_id": row["policy_rule_id"],
            "policy_rule_value": row["policy_rule_value"],
        }
        for row in connection.execute(
            """
            SELECT code, title, weight, explanation, evidence, recommended_action,
                   suppressed, policy_state, policy_rule_id, policy_rule_value
            FROM findings
            WHERE scan_id = ?
            ORDER BY id
            """,
            (scan_id,),
        ).fetchall()
    ]

    iocs = [
        {
            "type": row["type"],
            "value": row["value"],
            "source": row["source"],
            "policy_state": row["policy_state"],
            "policy_rule_id": row["policy_rule_id"],
            "policy_rule_value": row["policy_rule_value"],
            "policy_rule_note": row["policy_rule_note"],
        }
        for row in connection.execute(
            """
            SELECT type, value, source, policy_state, policy_rule_id, policy_rule_value, policy_rule_note
            FROM iocs
            WHERE scan_id = ?
            ORDER BY id
            """,
            (scan_id,),
        ).fetchall()
    ]

    tags = [
        dict(row)
        for row in connection.execute(
            """
            SELECT tags.id, tags.name
            FROM tags
            JOIN scan_tags ON scan_tags.tag_id = tags.id
            WHERE scan_tags.scan_id = ?
            ORDER BY tags.name COLLATE NOCASE
            """,
            (scan_id,),
        ).fetchall()
    ]

    timeline = [
        {
            "id": row["id"],
            "event_type": row["event_type"],
            "title": row["title"],
            "body": row["body"],
            "created_at": row["created_at"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
        }
        for row in connection.execute(
            """
            SELECT id, event_type, title, body, metadata_json, created_at
            FROM case_events
            WHERE scan_id = ?
            ORDER BY id DESC
            """,
            (scan_id,),
        ).fetchall()
    ]

    scan = dict(scan_row)
    scan["findings"] = findings
    scan["iocs"] = iocs
    scan["tags"] = tags
    scan["timeline"] = timeline
    scan["policy_matches"] = [
        {
            "type": ioc["type"],
            "value": ioc["value"],
            "source": ioc["source"],
            "policy_state": ioc["policy_state"],
            "policy_rule_id": ioc["policy_rule_id"],
            "policy_rule_value": ioc["policy_rule_value"],
            "policy_rule_note": ioc["policy_rule_note"],
        }
        for ioc in iocs
        if ioc["policy_state"] != "none"
    ]
    return scan


def list_scans(
    connection: sqlite3.Connection,
    severity: str | None = None,
    status: str | None = None,
    limit: int | None = None,
    tag: str | None = None,
) -> list[dict[str, object]]:
    query = """
        SELECT
            scans.id, scans.created_at, scans.updated_at, scans.filename, scans.sender_domain,
            scans.verdict, scans.score, scans.severity, scans.executive_summary, scans.triage_status,
            scans.preview,
            (SELECT COUNT(*) FROM findings WHERE scan_id = scans.id AND suppressed = 0) AS active_finding_count,
            COALESCE(
                (SELECT GROUP_CONCAT(tags.name, ', ')
                 FROM scan_tags
                 JOIN tags ON tags.id = scan_tags.tag_id
                 WHERE scan_tags.scan_id = scans.id),
                ''
            ) AS tag_list
        FROM scans
        WHERE 1 = 1
    """
    params: list[object] = []
    if severity:
        query += " AND scans.severity = ?"
        params.append(severity)
    if status:
        query += " AND scans.triage_status = ?"
        params.append(status)
    if tag:
        query += """
            AND EXISTS (
                SELECT 1
                FROM scan_tags
                JOIN tags ON tags.id = scan_tags.tag_id
                WHERE scan_tags.scan_id = scans.id AND tags.name = ?
            )
        """
        params.append(tag)
    query += " ORDER BY scans.created_at DESC, scans.id DESC"
    if limit is not None:
        query += " LIMIT ?"
        params.append(limit)

    rows = connection.execute(query, params).fetchall()
    results = []
    for row in rows:
        item = dict(row)
        item["tags"] = [
            {"name": name.strip()}
            for name in item.pop("tag_list").split(",")
            if name.strip()
        ]
        results.append(item)
    return results


def update_triage(connection: sqlite3.Connection, scan_id: int, status: str, note: str) -> None:
    current = connection.execute(
        "SELECT triage_status, triage_note FROM scans WHERE id = ?",
        (scan_id,),
    ).fetchone()
    connection.execute(
        """
        UPDATE scans
        SET triage_status = ?, triage_note = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (status, note, scan_id),
    )
    add_case_event(
        connection,
        scan_id,
        "triage_updated",
        "Triage updated",
        f"{current['triage_status']} -> {status}",
        {"from": current["triage_status"], "to": status, "note": note},
    )
    connection.commit()


def add_policy_rule(
    connection: sqlite3.Connection,
    kind: str,
    match_type: str,
    value: str,
    note: str,
) -> int:
    cursor = connection.execute(
        """
        INSERT INTO policy_rules (kind, match_type, value, note)
        VALUES (?, ?, ?, ?)
        """,
        (kind, match_type, value.lower(), note),
    )
    connection.commit()
    return int(cursor.lastrowid)


def delete_policy_rule(connection: sqlite3.Connection, rule_id: int) -> None:
    connection.execute("DELETE FROM policy_rules WHERE id = ?", (rule_id,))
    connection.commit()


def list_policy_rules(connection: sqlite3.Connection) -> list[dict[str, object]]:
    rows = connection.execute(
        """
        SELECT id, kind, match_type, value, note, created_at
        FROM policy_rules
        ORDER BY kind, value, id
        """
    ).fetchall()
    return [dict(row) for row in rows]


def get_policy_rule_objects(connection: sqlite3.Connection) -> list[PolicyRule]:
    rows = connection.execute(
        "SELECT id, kind, match_type, value, note FROM policy_rules ORDER BY id"
    ).fetchall()
    return [
        PolicyRule(
            kind=row["kind"],
            match_type=row["match_type"],
            value=row["value"],
            note=row["note"],
            rule_id=row["id"],
        )
        for row in rows
    ]


def get_heuristic_weights(connection: sqlite3.Connection) -> dict[str, int]:
    rows = connection.execute(
        "SELECT code, weight FROM heuristic_settings ORDER BY code"
    ).fetchall()
    weights = dict(DEFAULT_HEURISTICS)
    for row in rows:
        weights[row["code"]] = row["weight"]
    return weights


def update_heuristic_weights(connection: sqlite3.Connection, weights: dict[str, int]) -> None:
    for code, weight in weights.items():
        connection.execute(
            """
            INSERT INTO heuristic_settings (code, weight, updated_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(code) DO UPDATE SET weight = excluded.weight, updated_at = CURRENT_TIMESTAMP
            """,
            (code, int(weight)),
        )
    connection.commit()


def dashboard_snapshot(connection: sqlite3.Connection) -> dict[str, object]:
    total_scans = int(connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0])
    phishing_scans = int(
        connection.execute("SELECT COUNT(*) FROM scans WHERE verdict = 'YES'").fetchone()[0]
    )
    false_positive_count = int(
        connection.execute(
            "SELECT COUNT(*) FROM scans WHERE triage_status = 'False Positive'"
        ).fetchone()[0]
    )
    severity_rows = connection.execute(
        "SELECT severity, COUNT(*) AS count FROM scans GROUP BY severity"
    ).fetchall()
    triage_rows = connection.execute(
        "SELECT triage_status, COUNT(*) AS count FROM scans GROUP BY triage_status"
    ).fetchall()
    top_domains = connection.execute(
        """
        SELECT value, COUNT(*) AS count
        FROM iocs
        WHERE type IN ('domain', 'sender_domain')
        GROUP BY value
        ORDER BY count DESC, value ASC
        LIMIT 5
        """
    ).fetchall()
    top_indicators = connection.execute(
        """
        SELECT title, COUNT(*) AS count
        FROM findings
        WHERE suppressed = 0
        GROUP BY title
        ORDER BY count DESC, title ASC
        LIMIT 5
        """
    ).fetchall()
    rule_hits = connection.execute(
        """
        SELECT
            policy_rules.id,
            policy_rules.kind,
            policy_rules.match_type,
            policy_rules.value,
            COUNT(iocs.id) AS hit_count,
            COUNT(DISTINCT iocs.scan_id) AS case_count
        FROM policy_rules
        LEFT JOIN iocs ON iocs.policy_rule_id = policy_rules.id
        GROUP BY policy_rules.id, policy_rules.kind, policy_rules.match_type, policy_rules.value
        ORDER BY hit_count DESC, case_count DESC, policy_rules.value ASC
        LIMIT 8
        """
    ).fetchall()

    return {
        "total_scans": total_scans,
        "phishing_scans": phishing_scans,
        "false_positive_count": false_positive_count,
        "phishing_rate": round((phishing_scans / total_scans) * 100, 1) if total_scans else 0.0,
        "severity_distribution": {row["severity"]: row["count"] for row in severity_rows},
        "triage_distribution": {row["triage_status"]: row["count"] for row in triage_rows},
        "top_domains": [dict(row) for row in top_domains],
        "top_indicators": [dict(row) for row in top_indicators],
        "rule_hits": [dict(row) for row in rule_hits],
    }


def add_case_event(
    connection: sqlite3.Connection,
    scan_id: int,
    event_type: str,
    title: str,
    body: str = "",
    metadata: dict[str, object] | None = None,
) -> None:
    connection.execute(
        """
        INSERT INTO case_events (scan_id, event_type, title, body, metadata_json)
        VALUES (?, ?, ?, ?, ?)
        """,
        (scan_id, event_type, title, body, json.dumps(metadata or {})),
    )


def add_tag_to_case(connection: sqlite3.Connection, scan_id: int, tag_name: str) -> dict[str, object]:
    normalized = tag_name.strip()
    if not normalized:
        raise ValueError("Tag name is required.")
    connection.execute(
        "INSERT INTO tags (name) VALUES (?) ON CONFLICT(name) DO NOTHING",
        (normalized,),
    )
    tag_row = connection.execute(
        "SELECT id, name FROM tags WHERE name = ? COLLATE NOCASE",
        (normalized,),
    ).fetchone()
    cursor = connection.execute(
        "INSERT OR IGNORE INTO scan_tags (scan_id, tag_id) VALUES (?, ?)",
        (scan_id, tag_row["id"]),
    )
    created = cursor.rowcount > 0
    if created:
        add_case_event(
            connection,
            scan_id,
            "tag_added",
            "Tag added",
            tag_row["name"],
            {"tag_id": tag_row["id"], "tag_name": tag_row["name"]},
        )
    connection.commit()
    return {"tag": dict(tag_row), "created": created}


def remove_tag_from_case(connection: sqlite3.Connection, scan_id: int, tag_id: int) -> bool:
    tag_row = connection.execute(
        "SELECT id, name FROM tags WHERE id = ?",
        (tag_id,),
    ).fetchone()
    cursor = connection.execute(
        "DELETE FROM scan_tags WHERE scan_id = ? AND tag_id = ?",
        (scan_id, tag_id),
    )
    removed = cursor.rowcount > 0
    if removed and tag_row is not None:
        add_case_event(
            connection,
            scan_id,
            "tag_removed",
            "Tag removed",
            tag_row["name"],
            {"tag_id": tag_id, "tag_name": tag_row["name"]},
        )
    connection.commit()
    return removed


def list_all_tags(connection: sqlite3.Connection) -> list[dict[str, object]]:
    rows = connection.execute(
        """
        SELECT tags.id, tags.name, COUNT(scan_tags.scan_id) AS case_count
        FROM tags
        LEFT JOIN scan_tags ON scan_tags.tag_id = tags.id
        GROUP BY tags.id, tags.name
        ORDER BY tags.name COLLATE NOCASE
        """
    ).fetchall()
    return [dict(row) for row in rows]


def false_positive_cases(connection: sqlite3.Connection) -> list[dict[str, object]]:
    return list_scans(connection, status="False Positive")


def ioc_pivot_cases(connection: sqlite3.Connection, ioc_type: str, value: str) -> list[dict[str, object]]:
    rows = connection.execute(
        """
        SELECT DISTINCT
            scans.id, scans.created_at, scans.filename, scans.sender_domain, scans.score,
            scans.severity, scans.verdict, scans.triage_status, scans.executive_summary
        FROM iocs
        JOIN scans ON scans.id = iocs.scan_id
        WHERE iocs.type = ? AND iocs.value = ?
        ORDER BY scans.created_at DESC, scans.id DESC
        """,
        (ioc_type, value),
    ).fetchall()
    return [dict(row) for row in rows]


def compare_cases(connection: sqlite3.Connection, left_id: int, right_id: int) -> dict[str, object]:
    left = get_scan(connection, left_id)
    right = get_scan(connection, right_id)
    if left is None or right is None:
        raise ValueError("Both cases must exist.")

    left_iocs = {(ioc["type"], ioc["value"]) for ioc in left["iocs"]}
    right_iocs = {(ioc["type"], ioc["value"]) for ioc in right["iocs"]}
    left_findings = {finding["title"] for finding in left["findings"] if not finding["suppressed"]}
    right_findings = {finding["title"] for finding in right["findings"] if not finding["suppressed"]}
    left_tags = {tag["name"] for tag in left["tags"]}
    right_tags = {tag["name"] for tag in right["tags"]}

    return {
        "left": left,
        "right": right,
        "overlap_iocs": sorted(left_iocs & right_iocs),
        "left_only_iocs": sorted(left_iocs - right_iocs),
        "right_only_iocs": sorted(right_iocs - left_iocs),
        "overlap_findings": sorted(left_findings & right_findings),
        "left_only_findings": sorted(left_findings - right_findings),
        "right_only_findings": sorted(right_findings - left_findings),
        "overlap_tags": sorted(left_tags & right_tags),
        "sender_overlap": bool(left["sender_domain"] and left["sender_domain"] == right["sender_domain"]),
    }


def suppression_audit(connection: sqlite3.Connection) -> list[dict[str, object]]:
    rows = connection.execute(
        """
        SELECT
            scans.id AS scan_id,
            scans.filename,
            scans.created_at,
            findings.title,
            findings.evidence,
            findings.policy_rule_value,
            findings.policy_state
        FROM findings
        JOIN scans ON scans.id = findings.scan_id
        WHERE findings.suppressed = 1
        ORDER BY scans.created_at DESC, findings.id DESC
        """
    ).fetchall()
    return [dict(row) for row in rows]


def heuristic_rows(connection: sqlite3.Connection) -> list[dict[str, object]]:
    rows = connection.execute(
        "SELECT code, weight, updated_at FROM heuristic_settings ORDER BY code"
    ).fetchall()
    return [dict(row) for row in rows]


def scan_exists(connection: sqlite3.Connection, filename: str, sha256: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM scans WHERE filename = ? AND sha256 = ? LIMIT 1",
        (filename, sha256),
    ).fetchone()
    return row is not None


def executive_csv(connection: sqlite3.Connection) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["case_id", "created_at", "filename", "score", "severity", "verdict", "triage_status", "sender_domain", "top_indicators"]
    )
    rows = connection.execute(
        """
        SELECT
            scans.id,
            scans.created_at,
            scans.filename,
            scans.score,
            scans.severity,
            scans.verdict,
            scans.triage_status,
            scans.sender_domain,
            COALESCE(
                (SELECT GROUP_CONCAT(title, '; ')
                 FROM findings
                 WHERE scan_id = scans.id AND suppressed = 0),
                ''
            ) AS top_indicators
        FROM scans
        ORDER BY scans.created_at DESC, scans.id DESC
        """
    ).fetchall()
    for row in rows:
        writer.writerow(
            [
                row["id"],
                row["created_at"],
                row["filename"],
                row["score"],
                row["severity"],
                row["verdict"],
                row["triage_status"],
                row["sender_domain"],
                row["top_indicators"],
            ]
        )
    return output.getvalue()
