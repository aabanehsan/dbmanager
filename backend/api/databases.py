"""
Databases API — manage database connections across sites
"""
from flask import Blueprint, request, jsonify
import uuid
from datetime import datetime
from store import store

databases_bp = Blueprint("databases", __name__)

@databases_bp.route("/", methods=["GET"])
def list_databases():
    site_id = request.args.get("site_id")
    dbs = list(store["databases"].values())
    if site_id:
        dbs = [d for d in dbs if d.get("site_id") == site_id]
    return jsonify(dbs)

@databases_bp.route("/", methods=["POST"])
def add_database():
    data = request.json
    required = ["site_id", "name", "type", "host"]
    for field in required:
        if not data.get(field):
            return jsonify({"error": f"Missing field: {field}"}), 400

    if data["site_id"] not in store["sites"]:
        return jsonify({"error": "Site not found"}), 404

    db_id = str(uuid.uuid4())[:8].upper()
    db = {
        "id": db_id,
        "site_id": data["site_id"],
        "name": data["name"],
        "type": data["type"],  # mysql, postgresql, sqlite, mongodb
        "host": data["host"],
        "port": data.get("port", _default_port(data["type"])),
        "database_name": data.get("database_name", ""),
        "username": data.get("username", ""),
        "ssl_enabled": data.get("ssl_enabled", True),
        "created_at": datetime.utcnow().isoformat(),
        "status": "connected",
        "last_backup": None,
        "size_mb": data.get("size_mb", 0),
        "tables": data.get("tables", 0),
    }
    store["databases"][db_id] = db
    return jsonify(db), 201

@databases_bp.route("/<db_id>", methods=["GET"])
def get_database(db_id):
    db = store["databases"].get(db_id)
    if not db:
        return jsonify({"error": "Database not found"}), 404
    return jsonify(db)

@databases_bp.route("/<db_id>/test", methods=["POST"])
def test_connection(db_id):
    db = store["databases"].get(db_id)
    if not db:
        return jsonify({"error": "Database not found"}), 404
    # Simulate connection test
    return jsonify({
        "db_id": db_id,
        "status": "connected",
        "latency_ms": 12,
        "timestamp": datetime.utcnow().isoformat()
    })

@databases_bp.route("/<db_id>", methods=["DELETE"])
def delete_database(db_id):
    if db_id not in store["databases"]:
        return jsonify({"error": "Database not found"}), 404
    del store["databases"][db_id]
    return jsonify({"deleted": db_id})

def _default_port(db_type):
    return {"mysql": 3306, "postgresql": 5432, "mongodb": 27017, "sqlite": None}.get(db_type, 3306)
