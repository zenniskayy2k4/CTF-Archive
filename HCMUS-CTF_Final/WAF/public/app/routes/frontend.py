from flask import Blueprint, render_template


frontend_bp = Blueprint("frontend", __name__)


@frontend_bp.get("/")
@frontend_bp.get("/dashboard")
@frontend_bp.get("/evidence")
@frontend_bp.get("/iocs")
@frontend_bp.get("/reports")
@frontend_bp.get("/cases")
@frontend_bp.get("/assets")
@frontend_bp.get("/analysts")
@frontend_bp.get("/settings")
@frontend_bp.get("/help")
def workspace():
    return render_template("index.html")
