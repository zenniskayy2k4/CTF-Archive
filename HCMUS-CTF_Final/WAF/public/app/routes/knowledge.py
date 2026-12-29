from pathlib import Path

from flask import Blueprint, jsonify, request


knowledge_bp = Blueprint("knowledge", __name__)
CONTENT_ROOT = Path(__file__).resolve().parent.parent / "knowledge"


def read_article(name):
    path = CONTENT_ROOT / name
    return path.read_text(encoding="utf-8")


def article_data(slug):
    filename = f"{slug}.txt"
    path = CONTENT_ROOT / filename
    if not path.exists():
        return None
    body = path.read_text(encoding="utf-8")
    return {
        "slug": slug,
        "title": slug.replace("-", " ").title(),
        "words": len(body.split()),
        "body": body,
    }


@knowledge_bp.get("/api/v1/knowledge")
def list_knowledge():
    articles = []
    for path in sorted(CONTENT_ROOT.glob("*.txt")):
        body = path.read_text(encoding="utf-8")
        articles.append({
            "slug": path.stem,
            "title": path.stem.replace("-", " ").title(),
            "words": len(body.split()),
        })
    return jsonify({"articles": articles})


@knowledge_bp.get("/api/v1/knowledge/<slug>")
def get_knowledge(slug):
    article = article_data(slug)
    if article is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(article)


@knowledge_bp.get("/api/v1/knowledge/<slug>/summary")
def knowledge_summary(slug):
    article = article_data(slug)
    if article is None:
        return jsonify({"error": "not found"}), 404
    words = article["body"].split()
    return jsonify({
        "slug": slug,
        "title": article["title"],
        "words": article["words"],
        "summary": " ".join(words[:80]),
    })


@knowledge_bp.get("/api/v1/knowledge/<slug>/sections")
def knowledge_sections(slug):
    article = article_data(slug)
    if article is None:
        return jsonify({"error": "not found"}), 404
    lines = [line.strip() for line in article["body"].splitlines() if line.strip()]
    return jsonify({"slug": slug, "sections": lines[:20]})


@knowledge_bp.get("/api/v1/knowledge/search")
def search_knowledge():
    term = (request.args.get("q") or "").lower()
    matches = []
    for path in sorted(CONTENT_ROOT.glob("*.txt")):
        body = path.read_text(encoding="utf-8")
        if not term or term in body.lower() or term in path.stem:
            matches.append({
                "slug": path.stem,
                "title": path.stem.replace("-", " ").title(),
                "words": len(body.split()),
            })
    return jsonify({"query": term, "matches": matches})


@knowledge_bp.get("/api/v1/playbook/intake")
def playbook_intake():
    return jsonify({"name": "intake", "body": read_article("intake.txt")})


@knowledge_bp.get("/api/v1/playbook/triage")
def playbook_triage():
    return jsonify({"name": "triage", "body": read_article("triage.txt")})


@knowledge_bp.get("/api/v1/playbook/containment")
def playbook_containment():
    return jsonify({"name": "containment", "body": read_article("containment.txt")})


@knowledge_bp.get("/api/v1/playbook/reporting")
def playbook_reporting():
    return jsonify({"name": "reporting", "body": read_article("reporting.txt")})


@knowledge_bp.get("/api/v1/playbook/glossary")
def playbook_glossary():
    body = read_article("glossary.txt")
    return jsonify({"name": "glossary", "terms": body.split(), "words": len(body.split())})
