"""
Sites API — CRUD for managed sites
"""
from flask import Blueprint, request, jsonify
import uuid
from datetime import datetime
from store import store

sites_bp = Blueprint("sites", __name__)

@sites_bp.route("/", methods=["GET"])
def list_sites():
    return jsonify(list(store["sites"].values()))

@sites_bp.route("/", methods=["POST"])
def add_site():
    data = request.json
    required = ["name", "url", "type"]
    for field in required:
        if not data.get(field):
            return jsonify({"error": f"Missing field: {field}"}), 400

    site_id = str(uuid.uuid4())[:8].upper()
    site = {
        "id": site_id,
        "name": data["name"],
        "url": data["url"].rstrip("/"),
        "type": data["type"],  # wordpress, generic, database-only
        "environment": data.get("environment", "production"),
        "tags": data.get("tags", []),
        "created_at": datetime.utcnow().isoformat(),
        "status": "active",
        "last_scanned": None,
        "security_score": None,
    }
    store["sites"][site_id] = site
    return jsonify(site), 201

@sites_bp.route("/<site_id>", methods=["GET"])
def get_site(site_id):
    site = store["sites"].get(site_id)
    if not site:
        return jsonify({"error": "Site not found"}), 404
    return jsonify(site)

@sites_bp.route("/<site_id>", methods=["PUT"])
def update_site(site_id):
    site = store["sites"].get(site_id)
    if not site:
        return jsonify({"error": "Site not found"}), 404
    data = request.json
    site.update({k: v for k, v in data.items() if k not in ["id", "created_at"]})
    return jsonify(site)

@sites_bp.route("/<site_id>", methods=["DELETE"])
def delete_site(site_id):
    if site_id not in store["sites"]:
        return jsonify({"error": "Site not found"}), 404
    del store["sites"][site_id]
    return jsonify({"deleted": site_id})
