"""Node-owned notification state, report batching, and email delivery."""
import hashlib
import json
import re
import time
import uuid
from email.utils import parseaddr

from core import core_credentials
from core import core_node_status
from core import docker_usage
from core.notifications.providers import get as get_provider

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,99}$")
HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
FINDING_ID = re.compile(r"^[a-f0-9]{64}$")
REPORT_WINDOW_DEFAULT = 5
REMINDER_HOURS_DEFAULT = 24
DOCKER_DF_POLL_SECONDS = 300
DOCKER_DF_THRESHOLD_DEFAULT = 1024 ** 3
MAX_ATTEMPTS = 8


class NotificationError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _address(value):
    if not isinstance(value, str) or not value or len(value) > 320 or "\r" in value or "\n" in value:
        return False
    display, address = parseaddr(value)
    return bool(address and address == value and address.count("@") == 1 and not any(ch.isspace() for ch in address))


def validate_config(value):
    if value is None:
        return
    if not isinstance(value, dict):
        raise ValueError("notifications must be a mapping.")
    enabled = value.get("enabled", False)
    if type(enabled) is not bool:
        raise ValueError("notifications.enabled must be a boolean.")
    node_name = value.get("node_name", "")
    if not isinstance(node_name, str) or len(node_name) > 100 or "\r" in node_name or "\n" in node_name:
        raise ValueError("notifications.node_name must be at most 100 characters.")
    window = value.get("window_minutes", REPORT_WINDOW_DEFAULT)
    if type(window) is not int or not 0 <= window <= 1440:
        raise ValueError("notifications.window_minutes must be between 0 and 1440.")
    reminder = value.get("reminder_hours", REMINDER_HOURS_DEFAULT)
    if type(reminder) is not int or not 0 <= reminder <= 720:
        raise ValueError("notifications.reminder_hours must be between 0 and 720.")
    docker_df = value.get("docker_df", {})
    if not isinstance(docker_df, dict):
        raise ValueError("notifications.docker_df must be a mapping.")
    threshold = docker_df.get("minimum_reclaimable_bytes", DOCKER_DF_THRESHOLD_DEFAULT)
    if type(threshold) is not int or not 0 <= threshold <= 1024 ** 6:
        raise ValueError("notifications.docker_df.minimum_reclaimable_bytes must be between 0 and 1 EiB.")
    email = value.get("email", {})
    if not isinstance(email, dict):
        raise ValueError("notifications.email must be a mapping.")
    provider = value.get("provider", "email")
    if provider != "email":
        raise ValueError("notifications.provider must be email; no other provider is installed.")
    host = email.get("host", "")
    if not isinstance(host, str) or len(host) > 253 or (host and not HOST.fullmatch(host)):
        raise ValueError("notifications.email.host must be a hostname or IP address.")
    port = email.get("port", 587)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("notifications.email.port must be between 1 and 65535.")
    security = email.get("security", "starttls")
    if security not in ("starttls", "ssl", "none"):
        raise ValueError("notifications.email.security must be starttls, ssl, or none.")
    sender = email.get("sender", "")
    if sender and not _address(sender):
        raise ValueError("notifications.email.sender must be a valid email address.")
    recipients = email.get("recipients", [])
    if not isinstance(recipients, list) or len(recipients) > 20 or any(not _address(item) for item in recipients):
        raise ValueError("notifications.email.recipients must contain up to 20 valid email addresses.")
    auth_required = email.get("auth_required", False)
    if type(auth_required) is not bool:
        raise ValueError("notifications.email.auth_required must be a boolean.")
    if security == "none" and auth_required:
        raise ValueError("SMTP authentication requires TLS.")
    if enabled:
        if not NAME.fullmatch(node_name.strip()):
            raise ValueError("notifications.node_name is required when notifications are enabled.")
        if not host or not sender or not recipients:
            raise ValueError("Enabled email notifications require host, sender, and at least one recipient.")


def settings_from_document(document):
    value = document.get("notifications") if isinstance(document, dict) else None
    validate_config(value)
    value = value or {}
    email = value.get("email") or {}
    return {
        "enabled": value.get("enabled", False),
        "node_name": value.get("node_name", ""),
        "window_minutes": value.get("window_minutes", REPORT_WINDOW_DEFAULT),
        "reminder_hours": value.get("reminder_hours", REMINDER_HOURS_DEFAULT),
        "docker_df": {
            "minimum_reclaimable_bytes": (value.get("docker_df") or {}).get(
                "minimum_reclaimable_bytes", DOCKER_DF_THRESHOLD_DEFAULT),
        },
        "provider": value.get("provider", "email"),
        "email": {
            "host": email.get("host", ""),
            "port": email.get("port", 587),
            "security": email.get("security", "starttls"),
            "sender": email.get("sender", ""),
            "recipients": email.get("recipients", []),
            "auth_required": email.get("auth_required", False),
        },
    }


def _clean(value, limit=240):
    text = str(value or "")
    return "".join(ch if ch >= " " and ch not in "\x7f" else " " for ch in text).strip()[:limit]


def _issue_id(project, service, action):
    key = "runtime\0{}\0{}\0{}".format(project, service, action)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _append_issue(grouped, project, service, action, image, reason, evidence):
    key = (project, service, action)
    entry = grouped.setdefault(key, {"project": _clean(project), "service": _clean(service), "action": action,
                                    "images": set(), "reasons": set(), "evidence": []})
    if image:
        entry["images"].add(_clean(image))
    if reason:
        entry["reasons"].add(_clean(reason))
    entry["evidence"].append(evidence)


def _actionable_items(db):
    """Return current node actions only after a complete inventory run."""
    with db() as con:
        run = con.execute("SELECT state FROM node_run WHERE id=1").fetchone()
        if not run or run[0] != "complete":
            return None
        rows = [json.loads(row[0]) for row in con.execute("SELECT data FROM node_containers")]
    grouped = {}
    for item in rows:
        if not isinstance(item, dict):
            continue
        project = item.get("project")
        service = item.get("service")
        if not isinstance(project, str) or not isinstance(service, str):
            continue
        registry = item.get("registry") if isinstance(item.get("registry"), dict) else {}
        lifecycle = item.get("lifecycle") if isinstance(item.get("lifecycle"), dict) else {}
        source = item.get("source") if isinstance(item.get("source"), dict) else {}
        scan = item.get("scan") if isinstance(item.get("scan"), dict) else {}
        base = item.get("base_digest") if isinstance(item.get("base_digest"), dict) else {}
        from_pull = item.get("from_pull_check") if isinstance(item.get("from_pull_check"), dict) else {}
        compose_tag = item.get("compose_tag") if isinstance(item.get("compose_tag"), dict) else {}
        registry_state = registry.get("state", "unknown")
        stale_registry = registry.get("version") != 2 and registry_state in ("ok", "changed")
        assessed = core_node_status.assess(item, {"state": "unknown" if stale_registry else registry_state},
                                           scan, source, base, compose_tag, stale_registry)
        image = item.get("reference") or "unknown image"
        relation = item.get("image_relation", "unknown")
        origin = item.get("actual_origin", "unknown")

        lifecycle_state = lifecycle.get("state")
        if lifecycle_state == "unsupported":
            _append_issue(grouped, project, service, "support", image,
                          "Release is outside its supported lifecycle.",
                          {"lifecycle": lifecycle_state, "support_end": lifecycle.get("support_end"),
                           "eol_date": lifecycle.get("eol_date"), "cycle": lifecycle.get("cycle")})
        if scan.get("eosl") is True:
            _append_issue(grouped, project, service, "support", image,
                          "The operating system in this image is past end of support.",
                          {"os_family": scan.get("family"), "os_release": scan.get("release"), "eosl": True})

        configured_available = item.get("configured_image_available") is True
        if relation == "different" and configured_available:
            _append_issue(grouped, project, service, "recreate", image,
                          "The configured image is available locally; recreate the service to use it.",
                          {"image_relation": relation, "configured_reference": item.get("configured_reference"),
                           "configured_image_id": item.get("configured_image_id")})
        elif origin == "local" and base.get("method") == "provenance" and base.get("state") == "changed":
            _append_issue(grouped, project, service, "rebuild", image,
                          "A build input recorded in provenance changed; rebuild the image.",
                          {"from_pull_state": from_pull.get("state"), "base_state": base.get("state")})
        elif (assessed.get("pull_confirmed") and registry_state == "changed" and not stale_registry
              and relation not in ("different", "runtime_missing")):
            _append_issue(grouped, project, service, "pull", image,
                          "The registry confirms a newer image for the configured reference.",
                          {"registry_state": registry_state, "remote_manifest": registry.get("remote_manifest"),
                           "remote_config": registry.get("remote_config")})

        if assessed.get("status") == "incomplete":
            _append_issue(grouped, project, service, "verify", image,
                          "An essential image or registry check is incomplete; review the check and run it again.",
                          {"registry_state": registry_state, "origin": origin, "image_relation": relation,
                           "from_pull_state": from_pull.get("state", "unknown"),
                           "lifecycle_state": lifecycle_state or "unknown"})

    results = []
    for (project, service, action), value in sorted(grouped.items()):
        evidence = {json.dumps(item, sort_keys=True, separators=(",", ":")) for item in value["evidence"]}
        payload = {
            "id": _issue_id(project, service, action), "project": value["project"], "service": value["service"],
            "action": action, "images": sorted(value["images"]), "reasons": sorted(value["reasons"]),
            "evidence": [json.loads(item) for item in sorted(evidence)],
        }
        fingerprint_data = {key: payload[key] for key in ("project", "service", "action", "images", "evidence")}
        payload["fingerprint"] = hashlib.sha256(json.dumps(fingerprint_data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        results.append(payload)
    return results


def _docker_df_findings(summary, threshold):
    """Return Docker reclaimable-space alerts only from a complete, verified sample."""
    if not isinstance(summary, dict) or summary.get("state") != "complete":
        return None
    categories = summary.get("categories")
    if not isinstance(categories, list):
        return None
    values = []
    for category in categories:
        if not isinstance(category, dict) or not isinstance(category.get("name"), str):
            return None
        amount = category.get("reclaimable_bytes")
        if type(amount) is not int or amount < 0:
            return None
        values.append((category["name"], amount))
    total = sum(amount for _, amount in values)
    if total < threshold:
        return []
    findings = []
    for name, amount in values:
        if amount <= 0:
            continue
        project, service, action = "Docker", name, "review_disk"
        reason = "Docker reports {} reclaimable in {}; review the objects before cleanup.".format(
            _format_bytes(amount), name)
        data = {
            "id": _issue_id(project, service, action), "project": project, "service": service,
            "action": action, "images": [_format_bytes(amount) + " reclaimable"],
            "reasons": [reason], "evidence": [{"category": name, "threshold_bytes": threshold}],
        }
        fingerprint_data = {key: data[key] for key in ("project", "service", "action", "evidence")}
        data["fingerprint"] = hashlib.sha256(
            json.dumps(fingerprint_data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        findings.append(data)
    return findings


def _format_bytes(value):
    amount = float(value)
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB")
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} EiB"


def _stored_findings(db):
    with db() as con:
        rows = con.execute(
            "SELECT fingerprint, data FROM notification_findings WHERE active=1").fetchall()
    result = []
    for fingerprint, raw in rows:
        item = json.loads(raw)
        item["fingerprint"] = fingerprint
        result.append(item)
    return result


ACTION_ORDER = {"support": 0, "pull": 1, "recreate": 2, "rebuild": 3, "review_disk": 4, "verify": 5}
ACTION_LABELS = {"support": "Replace or review unsupported images", "pull": "Pull images", "recreate": "Recreate services", "rebuild": "Rebuild local images with --pull", "review_disk": "Review Docker disk usage", "verify": "Repeat or complete checks"}


def _sync_findings(db, current, now):
    events_created = False
    current_by_id = {item["id"]: item for item in current}
    with db() as con:
        old_rows = con.execute("SELECT id, fingerprint, data, active, acknowledged_fingerprint, acknowledged_at FROM notification_findings").fetchall()
        old = {row[0]: row for row in old_rows}
        for finding_id, fingerprint, raw, active, acknowledged, acknowledged_at in old_rows:
            if active and finding_id not in current_by_id:
                previous = json.loads(raw)
                event = {"finding_id": finding_id, "action": previous.get("action"), "service": previous.get("service"),
                         "project": previous.get("project"), "images": previous.get("images", [])}
                con.execute("UPDATE notification_findings SET active=0, acknowledged_fingerprint=NULL, acknowledged_at=NULL, updated=? WHERE id=?", (now, finding_id))
                con.execute("INSERT INTO notification_events VALUES (?, ?, 'resolved', ?, ?, NULL)",
                            (uuid.uuid4().hex, finding_id, json.dumps(event), now))
                events_created = True
        for item in current:
            row = old.get(item["id"])
            if row is None or not row[3]:
                kind = "opened" if row is None else "reopened"
                acknowledged, acknowledged_at = None, None
                events_created = True
            elif row[1] != item["fingerprint"]:
                kind = "changed"
                acknowledged, acknowledged_at = None, None
                events_created = True
            else:
                kind = None
                acknowledged, acknowledged_at = row[4], row[5]
                if acknowledged != item["fingerprint"]:
                    acknowledged = None
            data = {key: value for key, value in item.items() if key != "fingerprint"}
            if row is None:
                con.execute("INSERT INTO notification_findings VALUES (?, ?, ?, 1, ?, ?, ?)",
                            (item["id"], item["fingerprint"], json.dumps(data), acknowledged, acknowledged_at, now))
            else:
                con.execute("UPDATE notification_findings SET fingerprint=?, data=?, active=1, acknowledged_fingerprint=?, acknowledged_at=?, updated=? WHERE id=?",
                            (item["fingerprint"], json.dumps(data), acknowledged, acknowledged_at, now, item["id"]))
            if kind:
                event = {"finding_id": item["id"], "action": item["action"], "service": item["service"],
                         "project": item["project"], "images": item["images"], "reasons": item["reasons"]}
                con.execute("INSERT INTO notification_events VALUES (?, ?, ?, ?, ?, NULL)",
                            (uuid.uuid4().hex, item["id"], kind, json.dumps(event), now))
        if events_created:
            pending = con.execute("SELECT value FROM notification_meta WHERE key='batch_due'").fetchone()
            if not pending:
                con.execute("INSERT OR REPLACE INTO notification_meta VALUES ('batch_due', ?)", (str(now),))


def _current_rows(con):
    result = []
    for row in con.execute(
            "SELECT f.id, f.fingerprint, f.data, f.acknowledged_fingerprint, f.acknowledged_at, "
            "MAX(e.created) AS last_event_at "
            "FROM notification_findings AS f "
            "LEFT JOIN notification_events AS e "
            "ON e.finding_id=f.id AND e.kind IN ('opened', 'reopened', 'changed') "
            "WHERE f.active=1 GROUP BY f.id"):
        item = json.loads(row[2])
        item["fingerprint"] = row[1]
        item["acknowledged"] = row[3] == row[1]
        item["acknowledged_at"] = row[4] if item["acknowledged"] else None
        item["last_event_at"] = row[5]
        result.append(item)
    return sorted(result, key=lambda item: (ACTION_ORDER.get(item["action"], 99), item["project"], item["service"]))


def _event_text(event):
    data = json.loads(event[3])
    if event[1] in ("operation_failed", "operation_interrupted"):
        kind = "failed" if event[1] == "operation_failed" else "interrupted"
        target = f" on {data['target']}" if data.get("target") else ""
        return f"- Operation {data.get('operation', 'unknown')}{target} {kind}. Inspect its recorded results."
    verb = {"opened": "New", "reopened": "Reopened", "changed": "Changed", "resolved": "Resolved"}.get(event[1], "Updated")
    subject = f"{data.get('project', '')}/{data.get('service', '')}".strip("/")
    images = ", ".join(data.get("images") or [])
    reasons = "; ".join(data.get("reasons") or [])
    return f"- {verb}: {subject}" + (f" ({images})" if images else "") + (f" — {reasons}" if reasons else "")


def _sync_operation_events(db, now):
    with db() as con:
        rows = con.execute("SELECT id, kind, target, state, started, finished FROM operations WHERE state IN ('failed','interrupted') AND finished>=? ORDER BY finished, id", (now - 86400,)).fetchall()
        created = False
        for operation_id, kind, target, state, started, finished in rows:
            if con.execute("SELECT 1 FROM notification_operations WHERE operation_id=?", (operation_id,)).fetchone():
                continue
            data = {"operation": kind, "target": _clean(target), "state": state,
                    "started_at": started, "finished_at": finished}
            event_kind = "operation_failed" if state == "failed" else "operation_interrupted"
            con.execute("INSERT INTO notification_events VALUES (?, NULL, ?, ?, ?, NULL)",
                        (uuid.uuid4().hex, event_kind, json.dumps(data), now))
            con.execute("INSERT INTO notification_operations VALUES (?, ?)", (operation_id, now))
            created = True
        if created and not _meta(con, "batch_due"):
            _store_meta(con, "batch_due", now)


def _render_report(node_name, sequence, now, issues, events):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now))
    lines = [f"Imageria status report — {node_name}", f"Report {sequence} · snapshot {stamp}", "", "CURRENT ACTIONS"]
    active = [item for item in issues if not item["acknowledged"]]
    acknowledged = [item for item in issues if item["acknowledged"]]
    if not issues:
        lines.append("No outstanding actions are currently recorded.")
    else:
        for action in ACTION_ORDER:
            group = [item for item in issues if item["action"] == action]
            if not group:
                continue
            lines.extend(["", ACTION_LABELS[action]])
            for item in group:
                state = " [acknowledged]" if item["acknowledged"] else ""
                images = ", ".join(item["images"]) or "image unavailable"
                lines.append(f"- {item['project']}/{item['service']}: {images}{state}")
                for reason in item["reasons"][:2]:
                    lines.append(f"  {reason}")
    lines.extend(["", f"Outstanding: {len(issues)} · awaiting acknowledgement: {len(active)} · acknowledged: {len(acknowledged)}"])
    lines.extend(["", "RECENT CHANGES"])
    if events:
        lines.extend(_event_text(event) for event in events)
    else:
        lines.append("No new changes since the previous report.")
    lines.append("")
    return "\n".join(lines)


def _store_meta(con, key, value):
    con.execute("INSERT OR REPLACE INTO notification_meta VALUES (?, ?)", (key, str(value)))


def _meta(con, key):
    row = con.execute("SELECT value FROM notification_meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else None


def _create_report(db, settings, now):
    with db() as con:
        run = con.execute("SELECT state FROM node_run WHERE id=1").fetchone()
        operation = con.execute("""SELECT 1 FROM operations
            WHERE kind IN ('node_check', 'scheduled_node_check') AND state='running' LIMIT 1""").fetchone()
        if (run and run[0] == "running") or operation:
            return False
        pending = con.execute("SELECT 1 FROM notification_outbox WHERE state IN ('pending','sending','retrying') LIMIT 1").fetchone()
        if pending:
            return False
        issues = _current_rows(con)
        events = con.execute("SELECT id, kind, finding_id, data, created FROM notification_events WHERE report_id IS NULL ORDER BY created, id").fetchall()
        sequence = int(_meta(con, "sequence") or 0) + 1
        snapshot = {"node_name": settings["node_name"], "sequence": sequence, "created_at": now,
                    "issues": issues, "event_ids": [event[0] for event in events]}
        body = _render_report(settings["node_name"], sequence, now, issues, events)
        report_id = uuid.uuid4().hex
        con.execute("INSERT INTO notification_outbox VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, NULL)",
                    (report_id, sequence, now, json.dumps(snapshot), body, now))
        for event_id in snapshot["event_ids"]:
            con.execute("UPDATE notification_events SET report_id=? WHERE id=?", (report_id, event_id))
        _store_meta(con, "sequence", sequence)
        _store_meta(con, "batch_due", "")
    return True


def _ready_for_report(db, settings, now):
    with db() as con:
        run = con.execute("SELECT state FROM node_run WHERE id=1").fetchone()
        operation = con.execute("""SELECT 1 FROM operations
            WHERE kind IN ('node_check', 'scheduled_node_check') AND state='running' LIMIT 1""").fetchone()
        if (run and run[0] == "running") or operation:
            return False
        due = _meta(con, "batch_due")
        if due:
            return now >= float(due) + settings["window_minutes"] * 60
        if settings["reminder_hours"] <= 0:
            return False
        issues = _current_rows(con)
        if not any(not item["acknowledged"] for item in issues):
            return False
        last_report = float(_meta(con, "last_report") or 0)
        return now - last_report >= settings["reminder_hours"] * 3600


def _inventory_running(db):
    with db() as con:
        run = con.execute("SELECT state FROM node_run WHERE id=1").fetchone()
        operation = con.execute("""SELECT 1 FROM operations
            WHERE kind IN ('node_check', 'scheduled_node_check') AND state='running' LIMIT 1""").fetchone()
        return bool((run and run[0] == "running") or operation)


def _account_inventory_pauses(db, settings, now):
    """Extend open report deadlines by completed inventory runtime."""
    with db() as con:
        cursor = _meta(con, "inventory_run_cursor")
        if cursor is None:
            _store_meta(con, "inventory_run_cursor", now)
            return
        cursor = float(cursor)
        rows = con.execute("""SELECT started, finished FROM operations
            WHERE kind IN ('node_check', 'scheduled_node_check')
              AND state != 'running' AND finished>? AND finished<=?
            ORDER BY started, id""", (cursor, now)).fetchall()
        due = _meta(con, "batch_due")
        if due:
            window = settings["window_minutes"] * 60
            deadline = float(due) + window
            for started, finished in rows:
                started = float(started)
                finished = float(finished)
                if started < deadline:
                    deadline = finished + max(0, deadline - started)
                else:
                    deadline = max(deadline, finished)
            _store_meta(con, "batch_due", deadline - window)
        _store_meta(con, "inventory_run_cursor", now)


def _deliver_one(db, secrets_dir, settings, now):
    with db() as con:
        row = con.execute("SELECT id, attempts, body FROM notification_outbox WHERE state IN ('pending','retrying') AND next_attempt<=? ORDER BY sequence LIMIT 1", (now,)).fetchone()
        if not row:
            return False
        report_id, attempts, body = row
        attempts += 1
        con.execute("UPDATE notification_outbox SET state='sending', attempts=? WHERE id=?", (attempts, report_id))
    email = {**settings["email"], "node_name": settings["node_name"]}
    provider = get_provider(settings["provider"])
    credentials = core_credentials.notification_credential(secrets_dir)
    try:
        if email["auth_required"] and not credentials:
            raise provider.DeliveryError("SMTP credential is missing.", temporary=False)
        if credentials and not email["auth_required"]:
            # A saved credential is used only when the YAML explicitly opts in.
            credentials = None
        provider.send(email, credentials, body)
    except provider.DeliveryError as exc:
        temporary = exc.temporary and attempts < MAX_ATTEMPTS
        delay = min(86400, 30 * (2 ** min(attempts - 1, 10)))
        with db() as con:
            con.execute("UPDATE notification_outbox SET state=?, next_attempt=?, last_error=? WHERE id=?",
                        ("retrying" if temporary else "failed", now + delay if temporary else now,
                         str(exc), report_id))
        return True
    except (ValueError, KeyError, TypeError):
        with db() as con:
            con.execute("UPDATE notification_outbox SET state='failed', next_attempt=?, last_error='Invalid notification configuration.' WHERE id=?", (now, report_id))
        return True
    with db() as con:
        con.execute("UPDATE notification_outbox SET state='delivered', last_error=NULL WHERE id=?", (report_id,))
        _store_meta(con, "last_report", now)
    return True


def tick(db, read_config, validate, secrets_dir, log, *, now=None, read_docker_disk_usage=None):
    """Poll completed node inventory, batch changes, and deliver due reports."""
    now = time.time() if now is None else now
    try:
        settings = settings_from_document(validate(read_config()))
    except Exception:
        log.warning("Notification worker skipped: configuration is unavailable or invalid.")
        return
    current = _actionable_items(db)
    inventory_running = _inventory_running(db)
    _account_inventory_pauses(db, settings, now)
    if not inventory_running:
        docker_current = None
        with db() as con:
            last_sample = float(_meta(con, "docker_df_checked") or 0)
        if now - last_sample >= DOCKER_DF_POLL_SECONDS:
            reader = read_docker_disk_usage or docker_usage.read
            try:
                docker_current = _docker_df_findings(
                    reader(), settings["docker_df"]["minimum_reclaimable_bytes"])
            except Exception:
                log.warning("Docker disk-usage notification check failed; prior findings are retained.")
            with db() as con:
                _store_meta(con, "docker_df_checked", now)
        if current is not None or docker_current is not None:
            stored = _stored_findings(db)
            if current is None:
                current = [item for item in stored if item.get("action") != "review_disk"]
            if docker_current is None:
                docker_current = [item for item in stored if item.get("action") == "review_disk"]
            _sync_findings(db, current + docker_current, now)
        _sync_operation_events(db, now)
    # Current findings and their acknowledgement state back the Runtime UI as
    # well as email reports, so keep them synchronized even when email is off.
    if not settings["enabled"]:
        return
    with db() as con:
        # A process restart can occur after SMTP accepted a message but before
        # SQLite recorded success. Retry the immutable report (at-least-once).
        con.execute("UPDATE notification_outbox SET state='retrying', next_attempt=? WHERE state='sending'", (now,))
    if not inventory_running and _ready_for_report(db, settings, now):
        _create_report(db, settings, now)
    _deliver_one(db, secrets_dir, settings, now)


def _require_email_ready(settings):
    email = settings["email"]
    if not email["host"] or not email["sender"] or not email["recipients"]:
        raise NotificationError("email_not_configured")


def send_test(document, secrets_dir):
    settings = settings_from_document(document)
    _require_email_ready(settings)
    email = {**settings["email"], "node_name": settings["node_name"]}
    provider = get_provider(settings["provider"])
    credentials = core_credentials.notification_credential(secrets_dir)
    if email["auth_required"] and not credentials:
        raise NotificationError("email_credential_missing")
    if credentials and not email["auth_required"]:
        credentials = None
    body = (f"Imageria email test — {settings['node_name']}\n\n"
            "This message confirms that the configured email provider can deliver notifications.")
    try:
        provider.send(email, credentials, body)
    except provider.DeliveryError as exc:
        raise NotificationError("email_delivery_failed") from exc


def verify_connection(document, secrets_dir):
    settings = settings_from_document(document)
    _require_email_ready(settings)
    email = {**settings["email"], "node_name": settings["node_name"]}
    provider = get_provider(settings["provider"])
    credentials = core_credentials.notification_credential(secrets_dir)
    if email["auth_required"] and not credentials:
        raise NotificationError("email_credential_missing")
    if credentials and not email["auth_required"]:
        credentials = None
    try:
        provider.verify(email, credentials)
    except provider.DeliveryError as exc:
        raise NotificationError("email_connection_failed") from exc


def acknowledge(db, finding_id, fingerprint, acknowledged, *, now=None):
    if not isinstance(finding_id, str) or not FINDING_ID.fullmatch(finding_id) or not isinstance(fingerprint, str) or not re.fullmatch(r"[a-f0-9]{64}", fingerprint) or type(acknowledged) is not bool:
        raise NotificationError("invalid_request")
    now = time.time() if now is None else now
    with db() as con:
        row = con.execute("SELECT fingerprint, active FROM notification_findings WHERE id=?", (finding_id,)).fetchone()
        if not row or not row[1]:
            raise NotificationError("finding_not_found")
        if row[0] != fingerprint:
            raise NotificationError("finding_changed")
        con.execute("UPDATE notification_findings SET acknowledged_fingerprint=?, acknowledged_at=?, updated=? WHERE id=?",
                    (fingerprint if acknowledged else None, now if acknowledged else None, now, finding_id))
    return {"finding_id": finding_id, "fingerprint": fingerprint, "acknowledged": acknowledged,
            "acknowledged_at": now if acknowledged else None}


def retry(db, report_id, *, now=None):
    if not isinstance(report_id, str) or not re.fullmatch(r"[a-f0-9]{32}", report_id):
        raise NotificationError("invalid_request")
    now = time.time() if now is None else now
    with db() as con:
        cursor = con.execute("UPDATE notification_outbox SET state='pending', attempts=0, next_attempt=?, last_error=NULL WHERE id=? AND state='failed'", (now, report_id))
        if cursor.rowcount != 1:
            raise NotificationError("report_not_retryable")
    return {"state": "queued", "report_id": report_id}


def status(db, document, secrets_dir):
    settings = settings_from_document(document)
    with db() as con:
        issues = _current_rows(con)
        reports = [{"id": row[0], "sequence": row[1], "created_at": row[2], "state": row[3],
                    "attempts": row[4], "next_attempt": row[5], "last_error": row[6]}
                   for row in con.execute("SELECT id, sequence, created, state, attempts, next_attempt, last_error FROM notification_outbox ORDER BY sequence DESC LIMIT 50")]
        recent_events = [{"id": row[0], "kind": row[1], "created_at": row[2], "data": json.loads(row[3])}
                         for row in con.execute("SELECT id, kind, created, data FROM notification_events ORDER BY created DESC LIMIT 50")]
        last_report = _meta(con, "last_report")
    email = settings["email"]
    ready = bool(email["host"] and email["sender"] and email["recipients"])
    return {"enabled": settings["enabled"], "configured": ready, "provider": settings["provider"],
            "credential_configured": core_credentials.notification_credential(secrets_dir) is not None,
            "node_name": settings["node_name"], "current_actions": issues,
            "last_report_at": float(last_report) if last_report else None,
            "reports": reports, "events": recent_events}
