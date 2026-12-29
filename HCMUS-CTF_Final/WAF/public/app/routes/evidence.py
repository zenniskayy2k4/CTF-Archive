from flask import Blueprint, current_app, jsonify, request


evidence_bp = Blueprint("evidence", __name__)


def services():
    return (
        current_app.extensions["evidence_store"],
        current_app.extensions["evidence_scanner"],
    )


@evidence_bp.post("/api/v1/evidence")
@evidence_bp.post("/api/v1/evidence/upload")
@evidence_bp.post("/upload")
def upload_evidence():
    if "file" not in request.files:
        return jsonify({"error": "missing file"}), 400

    store, scanner = services()
    try:
        artifact = store.save_upload(request.files["file"])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    scanner.submit(artifact)
    return jsonify({
        "status": "uploaded",
        "id": artifact.id,
        "filename": artifact.filename,
        "size": artifact.size,
    })


@evidence_bp.get("/api/v1/evidence")
def list_evidence():
    store, scanner = services()
    return jsonify({"evidence": store.list()})


@evidence_bp.get("/api/v1/evidence/<artifact_id>")
def get_evidence(artifact_id):
    store, scanner = services()
    artifact = store.get(artifact_id)
    if not artifact:
        return jsonify({"error": "not found"}), 404

    scan = scanner.get_status(artifact_id)
    if scan:
        artifact["scan"] = scan
    return jsonify(artifact)
