"""Entry points for operations shared by HTTP clients."""
import json
import logging
import threading
import time
import uuid


class OperationError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code



def _launch(db, lock, kind, target, worker, args):
    """Record execution, without claiming that the underlying checks succeeded."""
    operation_id = uuid.uuid4().hex
    with db() as con:
        con.execute("INSERT INTO operations VALUES (?, ?, ?, 'running', ?, NULL)",
                    (operation_id, kind, target, time.time()))

    def run():
        state = "finished"
        try:
            if worker(*args, release_lock=False) is False:
                state = "failed"
        except Exception:
            state = "failed"
            logging.getLogger("imageria").exception("Operation worker failed")
        finally:
            try:
                with db() as con:
                    con.execute("UPDATE operations SET state=?, finished=? WHERE id=?",
                                (state, time.time(), operation_id))
            finally:
                lock.release()

    try:
        threading.Thread(target=run, daemon=True).start()
    except Exception:
        with db() as con:
            con.execute("UPDATE operations SET state='failed', finished=? WHERE id=?", (time.time(), operation_id))
        raise
    return operation_id


def start_locked_publication(db, lock, worker, project, image_id, destination, credential):
    """Track a publication after its one-use confirmation acquired the lock."""
    return _launch(db, lock, "publication", project["name"], worker,
                   (project, image_id, destination, credential))


def get_operation(db, operation_id):
    with db() as con:
        row = con.execute("SELECT id, kind, target, state, started, finished FROM operations WHERE id=?", (operation_id,)).fetchone()
    return dict(zip(("id", "kind", "target", "state", "started_at", "finished_at"), row)) if row else None


def list_operations(db, limit=100):
    """Return the most recent executions, including scheduled checks."""
    with db() as con:
        rows = con.execute("SELECT id, kind, target, state, started, finished FROM operations ORDER BY started DESC, id DESC LIMIT ?", (limit,)).fetchall()
    fields = ("id", "kind", "target", "state", "started_at", "finished_at")
    return [dict(zip(fields, row)) for row in rows]


def run_scheduled_checks(db, worker):
    """Track only scheduler cycles that actually start a check."""
    operation_id = None
    def started():
        nonlocal operation_id
        candidate = uuid.uuid4().hex
        with db() as con:
            con.execute("INSERT INTO operations VALUES (?, 'scheduled_project_checks', NULL, 'running', ?, NULL)", (candidate, time.time()))
        operation_id = candidate
    state = "failed"
    try:
        if worker(on_start=started) is not False:
            state = "finished"
    finally:
        if operation_id:
            with db() as con:
                con.execute("UPDATE operations SET state=?, finished=? WHERE id=?", (state, time.time(), operation_id))


def interrupt_running(db):
    """Mark operations left by a previous process as interrupted on startup."""
    with db() as con:
        con.execute("UPDATE operations SET state='interrupted', finished=? WHERE state='running'", (time.time(),))
        con.execute("UPDATE node_run SET state='interrupted', updated=? WHERE id=1 AND state='running'", (time.time(),))

def start_all_project_checks(db, lock, worker):
    """Start the same global check used by the dashboard."""
    if not lock.acquire(blocking=False):
        raise OperationError("operation_in_progress")
    try:
        return _launch(db, lock, "project_checks", None, worker, (True, True))
    except Exception:
        lock.release()
        raise


def start_node_check(db, lock, worker, stack=None, *, scheduled_job=None):
    if not lock.acquire(blocking=False):
        raise OperationError("operation_in_progress")
    try:
        if stack:
            with db() as con:
                known = any(json.loads(row[0]).get("project") == stack for row in con.execute("SELECT data FROM node_containers"))
            if not known:
                raise OperationError("stack_not_found")
        kind = "scheduled_node_check" if scheduled_job else "node_check"
        return _launch(db, lock, kind, scheduled_job or stack, worker, (stack,))
    except Exception:
        lock.release()
        raise


def start_node_vulnerability_check(db, lock, worker, stack=None, missing_only=False, *, scheduled_job=None):
    if not lock.acquire(blocking=False):
        raise OperationError("operation_in_progress")
    try:
        if stack:
            with db() as con:
                known = any(json.loads(row[0]).get("project") == stack for row in con.execute("SELECT data FROM node_containers"))
            if not known:
                raise OperationError("stack_not_found")
        kind = "scheduled_node_trivy" if scheduled_job else "node_trivy"
        return _launch(db, lock, kind, scheduled_job or stack, worker, (stack, missing_only))
    except Exception:
        lock.release()
        raise


def start_project_operation(projects, name, kind, db, lock, workers):
    if kind not in ("source", "image", "renovate", "build"):
        raise OperationError("invalid_operation")
    project = next((p for p in projects if p["name"] == name), None)
    if not project or (kind in ("renovate", "build") and "build" not in project):
        raise OperationError("project_not_found")
    if kind == "image":
        with db() as con:
            candidate = con.execute("SELECT image FROM candidate_ids WHERE name=?", (name,)).fetchone()
            build = con.execute("SELECT state, image FROM builds WHERE name=?", (name,)).fetchone()
        if not ((candidate and build and build[0] == "ready" and candidate[0] == build[1]) or project.get("image")):
            raise OperationError("image_not_available")
    if not lock.acquire(blocking=False):
        raise OperationError("operation_in_progress")
    try:
        args = (project, kind) if kind in ("source", "image") else (project,)
        return _launch(db, lock, kind, name, workers[kind], args)
    except Exception:
        lock.release()
        raise
