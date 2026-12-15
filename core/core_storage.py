"""Persistent storage shared by the core services."""
import sqlite3
from contextlib import contextmanager


@contextmanager
def database(path):
    connection = sqlite3.connect(path, timeout=30)
    try:
        connection.execute("CREATE TABLE IF NOT EXISTS checks (name TEXT PRIMARY KEY, fingerprint TEXT, previous TEXT, checked REAL, error TEXT)")
        connection.execute("CREATE TABLE IF NOT EXISTS image_checks (name TEXT PRIMARY KEY, image TEXT NOT NULL, checked REAL NOT NULL, counts TEXT, findings TEXT, error TEXT)")
        connection.execute("CREATE TABLE IF NOT EXISTS builds (name TEXT PRIMARY KEY, state TEXT NOT NULL, image TEXT, commit_id TEXT, details TEXT, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS trials (name TEXT PRIMARY KEY, baseline_image TEXT, baseline_findings TEXT, candidate_image TEXT, candidate_findings TEXT, proposal TEXT, reason TEXT, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS scan_metadata (name TEXT PRIMARY KEY, image TEXT NOT NULL, family TEXT, release TEXT)")
        connection.execute("CREATE TABLE IF NOT EXISTS repair_trials (name TEXT PRIMARY KEY, reference_image TEXT, reference_id TEXT, distro TEXT, packages TEXT, command TEXT, image TEXT, state TEXT NOT NULL, findings TEXT, details TEXT, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS last_success (name TEXT PRIMARY KEY, snapshot TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS candidate_ids (name TEXT PRIMARY KEY, image TEXT NOT NULL, image_id TEXT NOT NULL, source_revision TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS candidate_specs (name TEXT PRIMARY KEY, image_id TEXT NOT NULL, spec_hash TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS scan_lifecycle (name TEXT PRIMARY KEY, image TEXT NOT NULL, eosl INTEGER)")
        connection.execute("CREATE TABLE IF NOT EXISTS publications (name TEXT PRIMARY KEY, image TEXT, image_id TEXT, state TEXT NOT NULL, details TEXT, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS renovate_checks (name TEXT PRIMARY KEY, state TEXT NOT NULL, updates TEXT, details TEXT, revision TEXT, checked REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS node_containers (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT, state TEXT NOT NULL, started REAL NOT NULL, finished REAL)")
        connection.execute("CREATE TABLE IF NOT EXISTS node_run (id INTEGER PRIMARY KEY, state TEXT NOT NULL, detail TEXT NOT NULL, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS notification_findings (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, data TEXT NOT NULL, active INTEGER NOT NULL, acknowledged_fingerprint TEXT, acknowledged_at REAL, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS notification_events (id TEXT PRIMARY KEY, finding_id TEXT, kind TEXT NOT NULL, data TEXT NOT NULL, created REAL NOT NULL, report_id TEXT)")
        connection.execute("CREATE TABLE IF NOT EXISTS notification_operations (operation_id TEXT PRIMARY KEY, observed REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS notification_outbox (id TEXT PRIMARY KEY, sequence INTEGER NOT NULL UNIQUE, created REAL NOT NULL, snapshot TEXT NOT NULL, body TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL, next_attempt REAL NOT NULL, last_error TEXT)")
        connection.execute("CREATE TABLE IF NOT EXISTS notification_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS scheduler_state (job_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, next_run REAL NOT NULL, last_run REAL, last_operation_id TEXT, last_state TEXT)")
        with connection:
            yield connection
    finally:
        connection.close()


