"""Entry points for operations shared by HTTP clients."""
import json
import threading


class OperationError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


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
