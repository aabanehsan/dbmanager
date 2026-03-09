"""
Global in-memory store — replace with SQLite or PostgreSQL for production
"""

store = {
    "sites": {},       # site_id -> site config
    "databases": {},   # db_id -> db config
    "scans": {},       # scan_id -> scan results
    "pipelines": {},   # pipeline_id -> pipeline run
    "scripts": {},     # script_id -> script config
}
