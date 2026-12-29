import ipaddress
import os
import re
import shlex
import socket
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

from flask import Blueprint, jsonify, request

from routes.auth import require_admin


lab_bp = Blueprint("lab", __name__)
LAB_ROOT = Path(__file__).resolve().parent.parent / "knowledge"
ALLOWED_COMMANDS = {"date", "id", "whoami", "uptime"}
ALLOWED_HOSTS = {"example.invalid", "updates.internal", "status.internal"}


def fold_value(value):
    text = str(value or "")
    for _ in range(4):
        decoded = urllib.parse.unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text


def guard_value(value, kind):
    text = fold_value(value)
    lowered = text.lower()
    patterns = {
        "path": [r"\.\.", r"[/\\]{2}", r"^/", r"^[a-z]:", r"%", r"\x00", r"proc", r"flag", r"root", r"etc", r"tmp"],
        "url": [r"@", r"file:", r"gopher:", r"ftp:", r"dict:", r"ldap:", r"localhost", r"127\.", r"0\.0\.0\.0", r"169\.254", r"::1", r"metadata", r"flag"],
        "cmd": [r"[;&|`$<>]", r"\n", r"\r", r"\(", r"\)", r"flag", r"cat", r"sh", r"bash", r"python", r"curl", r"wget", r"nc", r"chmod", r"chown"],
    }
    if len(text) > 240:
        return None, "too long"
    for pattern in patterns[kind]:
        if re.search(pattern, lowered):
            return None, "blocked by lab waf"
    return text, None


def safe_path(name):
    text, error = guard_value(name, "path")
    if error:
        return None, error
    target = (LAB_ROOT / text).resolve()
    root = LAB_ROOT.resolve()
    if root != target and root not in target.parents:
        return None, "outside lab root"
    if not target.is_file():
        return None, "not found"
    return target, None


def safe_url(raw):
    text, error = guard_value(raw, "url")
    if error:
        return None, error
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in {"http", "https"}:
        return None, "bad scheme"
    host = parsed.hostname or ""
    if host not in ALLOWED_HOSTS:
        return None, "host not enrolled"
    try:
        infos = socket.getaddrinfo(host, parsed.port or 80, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None, "host offline"
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        if address.is_private or address.is_loopback or address.is_link_local or address.is_multicast:
            return None, "private address blocked"
    return text, None


def run_shell(command):
    text, error = guard_value(command, "cmd")
    if error:
        return None, error
    words = shlex.split(text)
    if len(words) != 1 or words[0] not in ALLOWED_COMMANDS:
        return None, "command not approved"
    completed = subprocess.run(text, shell=True, capture_output=True, text=True, timeout=1)
    return completed.stdout.strip() or completed.stderr.strip(), None


@lab_bp.get("/api/v1/lab")
@require_admin
def lab_index():
    return jsonify({
        "modules": ["files", "fetch", "shell", "archive", "debug"],
        "routes": 21,
        "status": "training",
    })


@lab_bp.get("/api/v1/lab/files")
@require_admin
def lab_files():
    return jsonify({"files": sorted(path.name for path in LAB_ROOT.glob("*.txt"))})


@lab_bp.get("/api/v1/lab/files/read")
@require_admin
def lab_file_read():
    target, error = safe_path(request.args.get("path") or "intake.txt")
    if error:
        return jsonify({"error": error}), 403
    return jsonify({"path": target.name, "body": target.read_text(encoding="utf-8")})


@lab_bp.get("/api/v1/lab/files/stat")
@require_admin
def lab_file_stat():
    target, error = safe_path(request.args.get("path") or "intake.txt")
    if error:
        return jsonify({"error": error}), 403
    stat = target.stat()
    return jsonify({"path": target.name, "size": stat.st_size, "mode": oct(stat.st_mode & 0o777)})


@lab_bp.get("/api/v1/lab/files/preview")
@require_admin
def lab_file_preview():
    target, error = safe_path(request.args.get("path") or "intake.txt")
    if error:
        return jsonify({"error": error}), 403
    body = target.read_text(encoding="utf-8")
    return jsonify({"path": target.name, "preview": " ".join(body.split()[:120])})


@lab_bp.get("/api/v1/lab/files/download")
@require_admin
def lab_file_download():
    target, error = safe_path(request.args.get("path") or "intake.txt")
    if error:
        return jsonify({"error": error}), 403
    return jsonify({"path": target.name, "content": target.read_text(encoding="utf-8")})


@lab_bp.get("/api/v1/lab/files/hash")
@require_admin
def lab_file_hash():
    target, error = safe_path(request.args.get("path") or "intake.txt")
    if error:
        return jsonify({"error": error}), 403
    return jsonify({"path": target.name, "bytes": target.stat().st_size})


@lab_bp.get("/api/v1/lab/fetch")
@require_admin
def lab_fetch():
    url, error = safe_url(request.args.get("url") or "https://example.invalid/")
    if error:
        return jsonify({"error": error}), 403
    with urllib.request.urlopen(url, timeout=1) as response:
        body = response.read(512).decode("utf-8", "replace")
    return jsonify({"url": url, "body": body})


@lab_bp.get("/api/v1/lab/fetch/head")
@require_admin
def lab_fetch_head():
    url, error = safe_url(request.args.get("url") or "https://example.invalid/")
    if error:
        return jsonify({"error": error}), 403
    req = urllib.request.Request(url, method="HEAD")
    with urllib.request.urlopen(req, timeout=1) as response:
        headers = dict(response.headers.items())
    return jsonify({"url": url, "headers": headers})


@lab_bp.get("/api/v1/lab/fetch/render")
@require_admin
def lab_fetch_render():
    url, error = safe_url(request.args.get("url") or "https://example.invalid/")
    if error:
        return jsonify({"error": error}), 403
    return jsonify({"url": url, "render": "remote preview unavailable in lab mode"})


@lab_bp.get("/api/v1/lab/fetch/proxy")
@require_admin
def lab_fetch_proxy():
    url, error = safe_url(request.args.get("url") or "https://example.invalid/")
    if error:
        return jsonify({"error": error}), 403
    return jsonify({"url": url, "proxy": "queued"})


@lab_bp.get("/api/v1/lab/fetch/metadata")
@require_admin
def lab_fetch_metadata():
    url, error = safe_url(request.args.get("url") or "https://example.invalid/")
    if error:
        return jsonify({"error": error}), 403
    parsed = urllib.parse.urlparse(url)
    return jsonify({"scheme": parsed.scheme, "host": parsed.hostname, "path": parsed.path or "/"})


@lab_bp.get("/api/v1/lab/shell")
@require_admin
def lab_shell():
    output, error = run_shell(request.args.get("cmd") or "date")
    if error:
        return jsonify({"error": error}), 403
    return jsonify({"output": output})


@lab_bp.post("/api/v1/lab/shell/run")
@require_admin
def lab_shell_run():
    data = request.get_json(silent=True) or {}
    output, error = run_shell(data.get("cmd") or "whoami")
    if error:
        return jsonify({"error": error}), 403
    return jsonify({"output": output})


@lab_bp.get("/api/v1/lab/shell/env")
@require_admin
def lab_shell_env():
    keys = ["HOME", "USER", "PATH"]
    return jsonify({"env": {key: os.environ.get(key, "") for key in keys}})


@lab_bp.get("/api/v1/lab/shell/history")
@require_admin
def lab_shell_history():
    return jsonify({"history": ["date", "id", "whoami", "uptime"]})


@lab_bp.get("/api/v1/lab/archive/list")
@require_admin
def lab_archive_list():
    return jsonify({"archives": ["case-notes.zip", "sample-bundle.tar", "evidence-export.gz"]})


@lab_bp.get("/api/v1/lab/archive/extract")
@require_admin
def lab_archive_extract():
    name, error = guard_value(request.args.get("name") or "case-notes.zip", "path")
    if error:
        return jsonify({"error": error}), 403
    return jsonify({"archive": name, "entries": ["manifest.json", "notes.txt", "hashes.txt"]})


@lab_bp.get("/api/v1/lab/debug/config")
@require_admin
def lab_debug_config():
    return jsonify({"mode": "training", "network": "restricted", "filesystem": "lab-root"})


@lab_bp.get("/api/v1/lab/debug/trace")
@require_admin
def lab_debug_trace():
    value = request.args.get("value") or ""
    folded = fold_value(value)
    return jsonify({"input": value, "folded": folded, "length": len(folded)})


@lab_bp.get("/api/v1/lab/debug/waf")
@require_admin
def lab_debug_waf():
    value = request.args.get("value") or ""
    kind = request.args.get("kind") or "path"
    if kind not in {"path", "url", "cmd"}:
        return jsonify({"error": "bad kind"}), 400
    cleaned, error = guard_value(value, kind)
    return jsonify({"allowed": error is None, "value": cleaned, "error": error})
