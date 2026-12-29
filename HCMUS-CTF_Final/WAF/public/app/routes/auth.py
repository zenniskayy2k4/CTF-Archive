from functools import wraps

from flask import Blueprint, g, jsonify, request

import jwtutil
from db import get_connection, hash_password


auth_bp = Blueprint("auth", __name__)


@auth_bp.get("/api/v1/auth/pubkey")
@auth_bp.get("/pubkey")
def pubkey():
    return jwtutil.PUBLIC_PEM, 200, {"Content-Type": "application/x-pem-file"}


@auth_bp.post("/api/v1/auth/signup")
@auth_bp.post("/signup")
def signup():
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, hash_password(password), "analyst"),
        )
        conn.commit()
    except Exception:
        conn.close()
        return jsonify({"error": "username taken"}), 409
    conn.close()
    return jsonify({"status": "registered", "username": username, "role": "analyst"})


@auth_bp.post("/api/v1/auth/login")
@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    conn = get_connection()
    row = conn.execute(
        "SELECT role FROM users WHERE username = ? AND password = ?",
        (username, hash_password(password)),
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "invalid credentials"}), 401

    token = jwtutil.issue({"sub": username, "role": row[0]})
    return jsonify({"token": token, "role": row[0]})


def require_admin(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify({"error": "missing bearer token"}), 401
        token = header[len("Bearer "):].strip()
        try:
            claims = jwtutil.verify(token)
        except Exception:
            return jsonify({"error": "invalid token"}), 401
        if claims.get("role") != "admin":
            return jsonify({"error": "admin role required"}), 403
        g.user = claims.get("sub")
        return view(*args, **kwargs)

    return wrapper
