"""Entry points for operations shared by HTTP clients."""
import json
import threading


class OperationError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def start_all_project_checks(lock, worker):
    """Start the same global check used by the dashboard."""
    if not lock.acquire(blocking=False):
        raise OperationError("operation_in_progress")
    try:
        threading.Thread(target=worker, args=(True, True), daemon=True).start()
    except Exception:
        lock.release()
        raise


def start_node_check(db, lock, worker, stack=None):
    if not lock.acquire(blocking=False):
        raise OperationError("operation_in_progress")
    try:
        if stack:
            with db() as con:
                known = any(json.loads(row[0]).get("project") == stack for row in con.execute("SELECT data FROM node_containers"))
            if not known:
                raise OperationError("stack_not_found")
        threading.Thread(target=worker, args=(stack,), daemon=True).start()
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
        threading.Thread(target=workers[kind], args=args, daemon=True).start()
    except Exception:
        lock.release()
        raise
