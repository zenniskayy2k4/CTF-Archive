from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, request

from db import get_connection


dashboard_bp = Blueprint("dashboard", __name__)


def scanner_status():
    return current_app.extensions["evidence_scanner"].status()


def evidence_rows(limit=10):
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT id, filename, content_type, size, sha256, status, created_at
        FROM evidence
        ORDER BY created_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    conn.close()
    return [
        {
            "id": row[0],
            "filename": row[1],
            "content_type": row[2],
            "size": row[3],
            "sha256": row[4],
            "status": row[5],
            "created_at": row[6],
        }
        for row in rows
    ]


def counts_summary():
    conn = get_connection()
    evidence = conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
    users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    iocs = conn.execute("SELECT COUNT(*) FROM history").fetchone()[0]
    scanned = conn.execute("SELECT COUNT(*) FROM evidence WHERE status = ?", ("scanned",)).fetchone()[0]
    conn.close()
    return {"evidence": evidence, "users": users, "iocs": iocs, "scanned": scanned}


@dashboard_bp.get("/api/v1/dashboard/summary")
def dashboard_summary():
    counts = counts_summary()
    scanner = scanner_status()
    return jsonify({
        "counts": counts,
        "scanner": scanner,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    })


@dashboard_bp.get("/api/v1/dashboard/timeline")
def dashboard_timeline():
    rows = evidence_rows(12)
    events = [
        {
            "id": row["id"],
            "title": row["filename"],
            "status": row["status"],
            "created_at": row["created_at"],
        }
        for row in rows
    ]
    return jsonify({"events": events})


@dashboard_bp.get("/api/v1/dashboard/alerts")
def dashboard_alerts():
    scanner = scanner_status()
    alerts = []
    if scanner["queued"]:
        alerts.append({"level": "medium", "message": "Evidence waiting for scan", "count": scanner["queued"]})
    if scanner["active_streams"]:
        alerts.append({"level": "low", "message": "Scanner streams active", "count": scanner["active_streams"]})
    return jsonify({"alerts": alerts})


@dashboard_bp.get("/api/v1/dashboard/metrics")
def dashboard_metrics():
    counts = counts_summary()
    total = max(counts["evidence"], 1)
    return jsonify({
        "metrics": {
            "scan_completion": round(counts["scanned"] / total, 2),
            "evidence": counts["evidence"],
            "users": counts["users"],
            "iocs": counts["iocs"],
        }
    })


@dashboard_bp.get("/api/v1/dashboard/queues")
def dashboard_queues():
    return jsonify({"scanner": scanner_status()})


@dashboard_bp.get("/api/v1/reports")
def list_reports():
    rows = evidence_rows(20)
    reports = [
        {
            "id": f"rpt-{idx + 1}",
            "title": f"Evidence review {idx + 1}",
            "artifact_id": row["id"],
            "status": row["status"],
            "created_at": row["created_at"],
        }
        for idx, row in enumerate(rows)
    ]
    return jsonify({"reports": reports})


@dashboard_bp.get("/api/v1/reports/<report_id>")
def get_report(report_id):
    return jsonify({
        "id": report_id,
        "title": report_id.replace("-", " ").title(),
        "sections": ["overview", "evidence", "ioc-match", "next-actions"],
        "status": "draft",
    })


@dashboard_bp.get("/api/v1/cases")
def list_cases():
    return jsonify({
        "cases": [
            {"id": "case-001", "name": "Malware triage", "severity": "high", "status": "open"},
            {"id": "case-002", "name": "Credential exposure", "severity": "medium", "status": "review"},
            {"id": "case-003", "name": "Suspicious archive", "severity": "low", "status": "closed"},
        ]
    })


@dashboard_bp.get("/api/v1/cases/<case_id>")
def get_case(case_id):
    return jsonify({
        "id": case_id,
        "name": case_id.replace("-", " ").title(),
        "severity": "medium",
        "status": "open",
        "owner": "incident-response",
    })


@dashboard_bp.get("/api/v1/assets")
def list_assets():
    return jsonify({
        "assets": [
            {"id": "asset-101", "hostname": "workstation-101", "risk": "medium"},
            {"id": "asset-204", "hostname": "mail-gateway", "risk": "high"},
            {"id": "asset-317", "hostname": "fileshare", "risk": "low"},
        ]
    })


@dashboard_bp.get("/api/v1/assets/<asset_id>")
def get_asset(asset_id):
    return jsonify({
        "id": asset_id,
        "hostname": asset_id,
        "risk": "medium",
        "last_seen": datetime.now(timezone.utc).isoformat(),
    })


@dashboard_bp.get("/api/v1/analysts")
def list_analysts():
    conn = get_connection()
    rows = conn.execute("SELECT username, role, created_at FROM users ORDER BY created_at DESC").fetchall()
    conn.close()
    return jsonify({
        "analysts": [
            {"username": row[0], "role": row[1], "created_at": row[2]}
            for row in rows
        ]
    })


@dashboard_bp.get("/api/v1/tags")
def list_tags():
    return jsonify({"tags": ["malware", "phishing", "lateral-movement", "exfiltration", "ransomware"]})


@dashboard_bp.get("/api/v1/notifications")
def list_notifications():
    return jsonify({
        "notifications": [
            {"id": "note-1", "kind": "scan", "message": "Scanner online"},
            {"id": "note-2", "kind": "case", "message": "Case review pending"},
        ]
    })


@dashboard_bp.get("/api/v1/triage/rules")
def triage_rules():
    return jsonify({
        "rules": [
            {"id": "rule-archive", "name": "Archive with executable content", "severity": "high"},
            {"id": "rule-script", "name": "Script attachment", "severity": "medium"},
            {"id": "rule-image", "name": "Image evidence", "severity": "low"},
        ]
    })


@dashboard_bp.post("/api/v1/triage/simulate")
def triage_simulate():
    data = request.get_json(silent=True) or {}
    filename = str(data.get("filename") or "sample.bin")
    score = 20
    if filename.lower().endswith((".exe", ".dll", ".so")):
        score = 90
    elif filename.lower().endswith((".zip", ".rar", ".7z")):
        score = 65
    return jsonify({"filename": filename, "score": score, "verdict": "review" if score >= 60 else "monitor"})
