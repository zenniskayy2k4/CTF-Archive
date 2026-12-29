from flask import Flask, jsonify

from db import init_db
from routes.dashboard import dashboard_bp
from routes.auth import auth_bp
from routes.evidence import evidence_bp
from routes.frontend import frontend_bp
from routes.iocs import iocs_bp
from routes.knowledge import knowledge_bp
from routes.lab import lab_bp
from scanner import EvidenceScanner
from storage import EvidenceStore


def create_app():
    app = Flask(__name__)
    app.config.from_mapping(
        EVIDENCE_ROOT="/tmp/evidence",
        SCAN_STREAM_TTL=60,
    )

    init_db()

    store = EvidenceStore(app.config["EVIDENCE_ROOT"])
    scanner = EvidenceScanner(store, stream_ttl=app.config["SCAN_STREAM_TTL"])
    scanner.start()

    app.extensions["evidence_store"] = store
    app.extensions["evidence_scanner"] = scanner

    app.register_blueprint(frontend_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(iocs_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(knowledge_bp)
    app.register_blueprint(lab_bp)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "scanner": scanner.status()})

    @app.teardown_appcontext
    def shutdown_scanner(exc):
        return None

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
