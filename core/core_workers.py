"""Workers for scheduled and manual checks."""
import time

from core import node_inventory


def check_all(force, already_locked, release_lock, *, check_lock, config_lock, validate, read_config, db, active, run_check, run_image_check, log, on_start=None):
    if not already_locked and not check_lock.acquire(blocking=False):
        if force:
            log.info("Manual check ignored: another operation is in progress")
        return
    try:
        if force:
            log.info("Manual check requested")
        with config_lock:
            projects = validate(read_config())["projects"]
        checked = 0
        successful = True
        started = False
        def start_if_needed():
            nonlocal started
            if not started:
                if on_start:
                    on_start()
                started = True
        for project in projects:
            with db() as con:
                row = con.execute("SELECT checked FROM checks WHERE name=?", (project["name"],)).fetchone()
            if force or not row or time.time() - row[0] >= project.get("interval_minutes", 60) * 60:
                start_if_needed()
                active(project["name"], "source", True)
                try:
                    successful = (run_check(project) is not False) and successful
                finally:
                    active(project["name"], "source", False)
                checked += 1
            if project.get("image"):
                with db() as con:
                    scan = con.execute("SELECT checked, image FROM image_checks WHERE name=?", (project["name"],)).fetchone()
                if force or not scan or scan[1] != project["image"] or time.time() - scan[0] >= project.get("interval_minutes", 60) * 60:
                    start_if_needed()
                    active(project["name"], "image", True)
                    try:
                        successful = (run_image_check(project) is not False) and successful
                    finally:
                        active(project["name"], "image", False)
        if checked or force:
            log.info("Check complete: %d projects checked", checked)
        return successful
    except Exception:
        log.exception("Could not complete the check")
        return False
    finally:
        if release_lock:
            check_lock.release()


def run_single_check(project, kind, release_lock, *, db, active, run_check, run_image_check, remember_success, check_lock, log):
    name = project["name"]
    active(name, kind, True)
    try:
        if kind == "source":
            return run_check(project)
        elif kind == "image":
            with db() as con:
                candidate = con.execute("SELECT image, image_id FROM candidate_ids WHERE name=?", (name,)).fetchone()
                build = con.execute("SELECT state, image FROM builds WHERE name=?", (name,)).fetchone()
            if candidate and build and build[0] == "ready" and candidate[0] == build[1]:
                success = run_image_check({"name": name, "image": candidate[0]}, source="docker", scan_ref=candidate[1])
                if success:
                    remember_success(name)
                return success
            elif project.get("image"):
                return run_image_check({"name": name, "image": project["image"]}, source="remote")
            else:
                log.warning("%s: no image available for Trivy", name)
                return False
    except Exception:
        log.exception("%s: %s check failed", name, kind)
        return False
    finally:
        active(name, kind, False)
        if release_lock:
            check_lock.release()


def run_node_check(stack, release_lock, *, active, db, lifecycle_check, renovate_dockerfile, check_lock, log):
    active("__node__", "inventory", True)
    log.info("Local node: Compose inventory and image checks started")
    try:
        node_inventory.perform(db, lifecycle_check, stack=stack, renovate=renovate_dockerfile)
        log.info("Local node: check complete")
        return True
    except Exception:
        log.exception("Local node: check interrupted")
        return False
    finally:
        active("__node__", "inventory", False)
        if release_lock:
            check_lock.release()


def run_node_vulnerability_check(stack, missing_only, release_lock, *, active, db, scan_image, check_lock, log):
    target = stack or "__node__"
    active(target, "trivy", True)
    scope = "missing or stale scans" if missing_only else "all scans"
    log.info("Local node: manual Trivy vulnerability scan started%s (%s)", " for " + stack if stack else "", scope)
    try:
        node_inventory.scan_existing(db, scan_image, stack=stack, missing_only=missing_only)
        log.info("Local node: manual Trivy vulnerability scan complete")
        return True
    except Exception:
        log.exception("Local node: manual Trivy scan interrupted")
        return False
    finally:
        active(target, "trivy", False)
        if release_lock:
            check_lock.release()


