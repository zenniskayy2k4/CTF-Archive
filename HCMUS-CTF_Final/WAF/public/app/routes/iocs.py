from flask import Blueprint, jsonify, request

from db import get_connection
from routes.auth import require_admin
from waf import waf_filter


iocs_bp = Blueprint("iocs", __name__)


@iocs_bp.get("/api/v1/iocs/search")
@iocs_bp.get("/search")
@require_admin
def search_iocs():
    ioc = request.args.get("ioc", "")
    if not waf_filter(ioc):
        return jsonify({"error": "WAF blocked"}), 403

    conn = get_connection()
    conn.enable_load_extension(True)

    sql = f"SELECT * FROM history WHERE id = {ioc}"

    try:
        results = conn.execute(sql).fetchall()
        return jsonify({"results": results})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
    finally:
        conn.close()
