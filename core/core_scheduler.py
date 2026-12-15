"""Cron-style, node-local scheduling for allowlisted API operations."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from core import core_operations

JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
FIELDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
MAX_SEARCH_DAYS = 366 * 8
ALLOWED_PATHS = {"/api/v1/node-checks", "/api/v1/node-scans"}


class CronExpressionError(ValueError):
    pass


def _field(source, minimum, maximum, *, weekday=False):
    if not isinstance(source, str) or not source:
        raise CronExpressionError("Cron fields must be non-empty strings.")
    selected = set()
    unrestricted = source == "*"
    for part in source.split(","):
        if not part:
            raise CronExpressionError("Invalid empty cron list item.")
        pieces = part.split("/")
        if len(pieces) > 2:
            raise CronExpressionError("Invalid cron step.")
        base = pieces[0]
        if len(pieces) == 2:
            if not pieces[1].isdigit() or int(pieces[1]) < 1:
                raise CronExpressionError("Cron steps must be positive integers.")
            step = int(pieces[1])
        else:
            step = 1
        if base == "*":
            start, end = minimum, maximum
        elif "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2 or not all(item.isdigit() for item in bounds):
                raise CronExpressionError("Invalid cron range.")
            start, end = map(int, bounds)
            if start < minimum or end > maximum or start > end:
                raise CronExpressionError("Cron range is outside the field limits.")
        elif base.isdigit():
            start = int(base)
            if start < minimum or start > maximum:
                raise CronExpressionError("Cron value is outside the field limits.")
            end = maximum if len(pieces) == 2 else start
        else:
            raise CronExpressionError("Cron fields support numbers, lists, ranges, and steps.")
        selected.update(range(start, end + 1, step))
    if weekday and 7 in selected:
        selected.remove(7)
        selected.add(0)
    return frozenset(selected), unrestricted


def parse_cron(expression):
    if not isinstance(expression, str) or len(expression) > 128:
        raise CronExpressionError("Cron must be a five-field string.")
    parts = expression.split()
    if len(parts) != 5:
        raise CronExpressionError("Cron must contain five fields: minute hour day month weekday.")
    parsed = [_field(part, low, high, weekday=index == 4) for index, (part, (low, high)) in
              enumerate(zip(parts, FIELDS))]
    return {
        "minute": parsed[0][0], "hour": parsed[1][0], "day": parsed[2][0],
        "month": parsed[3][0], "weekday": parsed[4][0],
        "day_unrestricted": parsed[2][1], "weekday_unrestricted": parsed[4][1],
    }


def _day_matches(schedule, value):
    if value.month not in schedule["month"]:
        return False
    day_match = value.day in schedule["day"]
    weekday = value.isoweekday() % 7  # Cron uses Sunday=0.
    weekday_match = weekday in schedule["weekday"]
    if schedule["day_unrestricted"] and schedule["weekday_unrestricted"]:
        return True
    if schedule["day_unrestricted"]:
        return weekday_match
    if schedule["weekday_unrestricted"]:
        return day_match
    return day_match or weekday_match


def next_occurrence(expression, timezone_name, after):
    """Return the first scheduled UTC timestamp strictly after ``after``."""
    cron = parse_cron(expression)
    try:
        zone = ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, TypeError, ValueError) as exc:
        raise ValueError("scheduler.timezone must be a valid IANA timezone.") from exc
    start = datetime.fromtimestamp(after, timezone.utc).astimezone(zone).date()
    minutes = sorted(cron["minute"])
    hours = sorted(cron["hour"])
    for offset in range(MAX_SEARCH_DAYS):
        day = start + timedelta(days=offset)
        if not _day_matches(cron, day):
            continue
        for hour in hours:
            for minute in minutes:
                local = datetime(day.year, day.month, day.day, hour, minute)
                candidate = local.replace(tzinfo=zone, fold=0)
                # Skip nonexistent local times at the spring DST transition.
                roundtrip = candidate.astimezone(timezone.utc).astimezone(zone).replace(tzinfo=None)
                if roundtrip != local:
                    continue
                timestamp = candidate.timestamp()
                if timestamp > after:
                    return timestamp
    raise ValueError("Cron expression has no occurrence in the next eight years.")


def validate_config(value):
    if value is None:
        return
    if not isinstance(value, dict) or set(value) - {"timezone", "jobs"}:
        raise ValueError("scheduler must contain only timezone and jobs.")
    timezone_name = value.get("timezone", "UTC")
    if not isinstance(timezone_name, str) or len(timezone_name) > 100:
        raise ValueError("scheduler.timezone must be a valid IANA timezone.")
    try:
        ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, TypeError, ValueError) as exc:
        raise ValueError("scheduler.timezone must be a valid IANA timezone.") from exc
    jobs = value.get("jobs", [])
    if not isinstance(jobs, list) or len(jobs) > 32:
        raise ValueError("scheduler.jobs must be a list of at most 32 jobs.")
    identifiers = set()
    for job in jobs:
        if not isinstance(job, dict) or set(job) != {"id", "cron", "request"}:
            raise ValueError("Each scheduler job must contain id, cron, and request.")
        identifier = job["id"]
        if not isinstance(identifier, str) or not JOB_ID.fullmatch(identifier) or identifier in identifiers:
            raise ValueError("Scheduler job IDs must be valid and unique.")
        identifiers.add(identifier)
        parse_cron(job["cron"])
        try:
            next_occurrence(job["cron"], timezone_name, time.time())
        except ValueError as exc:
            raise ValueError(f"{identifier}: cron expression has no valid occurrence.") from exc
        request = job["request"]
        if not isinstance(request, dict) or set(request) != {"method", "path", "body"}:
            raise ValueError(f"{identifier}: request must contain method, path, and body.")
        if request["method"] != "POST" or not isinstance(request["path"], str) or request["path"] not in ALLOWED_PATHS:
            raise ValueError(f"{identifier}: only POST node-checks and node-scans can be scheduled.")
        body = request["body"]
        if not isinstance(body, dict):
            raise ValueError(f"{identifier}: request.body must be a mapping.")
        if request["path"] == "/api/v1/node-checks" and body:
            raise ValueError(f"{identifier}: scheduled node-checks must target all stacks with an empty body.")
        if request["path"] == "/api/v1/node-scans" and (
                set(body) - {"missing_only"}
                or ("missing_only" in body and type(body["missing_only"]) is not bool)):
            raise ValueError(f"{identifier}: node-scans accepts only the missing_only boolean.")


def settings_from_document(document):
    value = document.get("scheduler") if isinstance(document, dict) else None
    validate_config(value)
    value = value or {}
    return {"timezone": value.get("timezone", "UTC"), "jobs": value.get("jobs", [])}


def _fingerprint(job, timezone_name):
    payload = {"timezone": timezone_name, **job}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _save_state(db, job_id, fingerprint, next_run, last_run=None, operation_id=None, last_state=None):
    with db() as con:
        con.execute("""INSERT OR REPLACE INTO scheduler_state
            (job_id, fingerprint, next_run, last_run, last_operation_id, last_state)
            VALUES (?, ?, ?, ?, ?, ?)""",
                    (job_id, fingerprint, next_run, last_run, operation_id, last_state))


def tick(db, document, dispatch, log, *, now=None):
    """Start at most one due job at a time; missed slots are coalesced."""
    now = datetime.now(timezone.utc).timestamp() if now is None else float(now)
    settings = settings_from_document(document)
    jobs = settings["jobs"]
    configured_ids = {job["id"] for job in jobs}
    due = []
    with db() as con:
        if configured_ids:
            placeholders = ",".join("?" for _ in configured_ids)
            con.execute(f"DELETE FROM scheduler_state WHERE job_id NOT IN ({placeholders})", tuple(configured_ids))
        else:
            con.execute("DELETE FROM scheduler_state")
        for job in jobs:
            fingerprint = _fingerprint(job, settings["timezone"])
            row = con.execute("SELECT fingerprint, next_run, last_operation_id FROM scheduler_state WHERE job_id=?", (job["id"],)).fetchone()
            if not row or row[0] != fingerprint:
                first = next_occurrence(job["cron"], settings["timezone"], now)
                con.execute("""INSERT OR REPLACE INTO scheduler_state
                    (job_id, fingerprint, next_run, last_run, last_operation_id, last_state)
                    VALUES (?, ?, ?, NULL, NULL, NULL)""", (job["id"], fingerprint, first))
                continue
            next_run = float(row[1])
            if row[2]:
                operation = con.execute("SELECT state FROM operations WHERE id=?", (row[2],)).fetchone()
                if operation and operation[0] == "interrupted" and next_run > now:
                    next_run = now
                    con.execute("UPDATE scheduler_state SET next_run=?, last_state='interrupted_retry_pending' WHERE job_id=?",
                                (next_run, job["id"]))
            if next_run <= now:
                due.append((next_run, job, fingerprint))
    for scheduled_for, job, fingerprint in sorted(due, key=lambda item: (item[0], item[1]["id"])):
        try:
            operation_id = dispatch(job)
        except core_operations.OperationError as exc:
            if exc.code == "operation_in_progress":
                with db() as con:
                    con.execute("UPDATE scheduler_state SET last_state=? WHERE job_id=? AND fingerprint=?",
                                ("waiting_for_active_operation", job["id"], fingerprint))
                continue
            next_run = next_occurrence(job["cron"], settings["timezone"], now)
            _save_state(db, job["id"], fingerprint, next_run, now, last_state="failed")
            log.warning("Scheduled job %s could not start (%s).", job["id"], exc.code)
        except Exception:
            next_run = next_occurrence(job["cron"], settings["timezone"], now)
            _save_state(db, job["id"], fingerprint, next_run, now, last_state="failed")
            log.exception("Scheduled job %s could not start.", job["id"])
        else:
            next_run = next_occurrence(job["cron"], settings["timezone"], now)
            _save_state(db, job["id"], fingerprint, next_run, now, operation_id, "started")
            log.info("Scheduled job %s started operation %s.", job["id"], operation_id)


def status(db, document, *, now=None):
    now = datetime.now(timezone.utc).timestamp() if now is None else float(now)
    settings = settings_from_document(document)
    result = []
    with db() as con:
        for job in settings["jobs"]:
            fingerprint = _fingerprint(job, settings["timezone"])
            row = con.execute("""SELECT fingerprint, next_run, last_run, last_operation_id, last_state
                FROM scheduler_state WHERE job_id=?""", (job["id"],)).fetchone()
            if row and row[0] == fingerprint:
                next_run, last_run, operation_id, last_state = row[1:]
            else:
                next_run = next_occurrence(job["cron"], settings["timezone"], now)
                last_run, operation_id, last_state = None, None, None
            if operation_id and last_state != "waiting_for_active_operation":
                operation = con.execute("SELECT state FROM operations WHERE id=?", (operation_id,)).fetchone()
                if operation:
                    last_state = operation[0]
            result.append({"id": job["id"], "cron": job["cron"], "method": job["request"]["method"],
                           "path": job["request"]["path"], "body": job["request"]["body"],
                           "next_run_at": float(next_run),
                           "last_run_at": float(last_run) if last_run is not None else None,
                           "last_operation_id": operation_id, "last_state": last_state})
    return {"timezone": settings["timezone"], "jobs": result}
