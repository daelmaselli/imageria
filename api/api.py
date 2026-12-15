"""Versioned, client-facing representations of node inventory."""
import json

from core import core_views
from core import core_node_status
from core import core_publication
from core import docker_usage as core_docker_usage



def _node_mapping(value, field):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f'Invalid inventory {field}')
    return value


def _node_list(value, field):
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(f'Invalid inventory {field}')
    return value


def _normalized_scan(value, field):
    scan = _node_mapping(value, field)
    counts = scan.get('counts')
    if counts is not None and (not isinstance(counts, dict) or
                               any(not isinstance(key, str) or type(count) is not int or count < 0
                                   for key, count in counts.items())):
        raise ValueError(f'Invalid inventory {field} counts')
    _node_list(scan.get('findings'), f'{field} findings')
    if scan.get('eosl') is not None and type(scan.get('eosl')) is not bool:
        return {**scan, 'eosl': None}
    return scan


def list_stacks(db, active=False, include_details=False):
    """Return inventory; optional details include paths needed for guidance."""
    run, items = core_views.node_results(db)
    stacks = {}
    for item in items:
        item = _node_mapping(item, 'record')
        registry = _node_mapping(item.get("registry"), 'registry')
        original_scan = _normalized_scan(item.get("scan"), 'scan')
        if original_scan.get("state") == "complete":
            scan_digest = original_scan.get("image_digest")
            # Migrate legacy scans conservatively: before scan subjects were
            # stored explicitly, completed results lived beside their image ID.
            if not scan_digest and item.get("image_id"):
                scan_digest = item["image_id"]
                original_scan = {**original_scan, "image_digest": scan_digest}
            if not scan_digest or scan_digest != item.get("image_id"):
                original_scan = {"state": "stale", "image_digest": scan_digest,
                                 "detail": "Stored Trivy findings belong to a different image digest; scan this image again."}
        scan = original_scan
        lifecycle = _node_mapping(item.get("lifecycle"), 'lifecycle') or {"state": "unknown"}
        configured_scan = _normalized_scan(item.get("configured_scan"), 'configured scan')
        source = _node_mapping(item.get("source"), 'source') or {"kind": "unknown"}
        compose_tag = _node_mapping(item.get("compose_tag"), 'compose tag') or {"state": "unknown"}
        base = _node_mapping(item.get("base_digest"), 'base')
        from_pull = _node_mapping(item.get("from_pull_check"), 'FROM pull check')
        _node_list(from_pull.get('checks'), 'FROM pull checks')
        if from_pull.get('state') not in ('current', 'pull_required', 'unknown'):
            from_pull = {**from_pull, 'state': 'unknown'}
        renovation = _node_mapping(item.get("renovate"), 'renovate')
        _node_list(base.get('materials'), 'base materials')
        _node_list(renovation.get('updates'), 'renovate updates')
        _node_list(compose_tag.get('updates'), 'compose updates')
        if not active:
            if registry.get("state") == "running":
                registry = {"state": "unknown"}
            if scan.get("state") == "running":
                scan = {"state": "error", "detail": "Trivy scan interrupted; run it again manually."}
            if configured_scan.get("state") == "running":
                configured_scan = {"state": "error"}
            if compose_tag.get("state") == "running":
                compose_tag = {"state": "unknown"}
            if source.get("kind") == "checking":
                source = {"kind": "unknown"}
        stale_registry = registry.get("version") != 2 and registry.get("state") in ("ok", "changed")
        if stale_registry:
            registry = {"state": "unknown"}
        assessment_item = {**item, 'from_pull_check': from_pull}
        assessment = core_node_status.assess(assessment_item, registry, scan, source,
                                             item.get("base_digest") or {"state": "unknown"},
                                             compose_tag, stale_registry)
        container_state = item.get("container_state", "unknown")
        if container_state not in ("created", "restarting", "running", "removing", "paused", "exited", "dead", "unknown"):
            container_state = "unknown"
        container_running = item.get("running")
        if type(container_running) is not bool:
            container_running = None
        image_available = item.get("image_available")
        if type(image_available) is not bool:
            image_available = None
        configured_image_available = item.get("configured_image_available")
        if type(configured_image_available) is not bool:
            configured_image_available = None
        image_relation = item.get("image_relation", "unknown")
        if image_relation not in ("same", "different", "runtime_missing", "configured_missing", "unavailable", "unknown"):
            image_relation = "unknown"
        configured_reference = item.get("configured_reference")
        if not isinstance(configured_reference, str) or not configured_reference:
            configured_reference = None
        configured_reference_state = item.get("configured_reference_state", "unknown")
        if configured_reference_state not in ("complete", "unknown"):
            configured_reference_state = "unknown"
        service = {
            "status": assessment["status"],
            "assessment": {key: assessment[key] for key in ("local", "third_party", "origin_unknown", "pull_confirmed", "core_complete", "extra_incomplete")},
            "id": item["id"], "name": item["service"],
            "container_name": item["name"], "image": item["reference"],
            "configured_reference": configured_reference,
            "configured_reference_state": configured_reference_state,
            "image_id": item["image_id"],
            "container_running": container_running,
            "container_state": container_state,
            "image_available": image_available,
            "configured_image_id": item.get("configured_image_id") or None,
            "configured_image_available": configured_image_available,
            "image_relation": image_relation,
            "platform": {"os": item.get("os"), "architecture": item.get("arch"), "variant": item.get("variant")},
            "registry_state": registry.get("state", "unknown"),
            "scan_state": scan.get("state", "unknown"),
            "lifecycle": {key: lifecycle.get(key) for key in ("state", "reference", "product", "cycle", "tag", "resolved_version", "version_source", "eol_date", "support_end", "is_eol", "is_maintained", "suggested_cycle", "suggested_cycles", "support_type", "source", "sources", "discrepancy", "detail", "checks") if key in lifecycle},
            "operating_system": {"family": original_scan.get("family"), "release": original_scan.get("release"), "end_of_support": original_scan.get("eosl")},
            "scan_image_digest": scan.get("image_digest") if scan.get("state") == "complete" else None,
            "vulnerabilities": scan.get("counts") if scan.get("state") == "complete" else None,
            "findings": scan.get("findings") or [],
            "registry": {key: registry.get(key) for key in ("state", "remote_manifest", "remote_config")},
            "origin": item.get("actual_origin", "unknown"),
            "base": {"state": (item.get("base_digest") or {}).get("state", "unknown"),
                     "materials": [{key: material.get(key) for key in ("reference", "state", "recorded_digest", "pinned")}
                                   for material in ((item.get("base_digest") or {}).get("materials") or [])]},
            "from_pull_state": from_pull.get("state", "unknown"),
            "tag_proposals": [{key: update.get(key) for key in ("old", "new", "kind")}
                              for update in (compose_tag.get("updates") or [])],
            "base_proposals": [{key: update.get(key) for key in ("dependency", "current", "new", "digest", "diff")}
                               for update in ((item.get("renovate") or {}).get("updates") or [])],
            "checked_at": item.get("checked"),
        }
        if include_details:
            # Only fields displayed in the dashboard are included. Compose file
            # paths are necessary to identify a proposed source change.
            detail_keys = ("registry", "scan", "lifecycle", "configured_scan", "renovate", "base_digest", "from_pull_check", "compose_tag",
                           "candidate_check", "previous", "compose_files")
            service["details"] = {key: item[key] for key in detail_keys if key in item}
            if from_pull:
                service["details"]["from_pull_check"] = from_pull
            if item.get('scan') is not None:
                service['details']['scan'] = original_scan
            if item.get('configured_scan') is not None:
                service['details']['configured_scan'] = configured_scan
            candidate = item.get('candidate_check')
            if candidate is not None:
                service['details']['candidate_check'] = _normalized_scan(candidate, 'candidate check')
            previous = item.get('previous')
            if previous is not None:
                previous = _node_mapping(previous, 'previous')
                if previous.get('scan') is not None:
                    previous = {**previous, 'scan': _normalized_scan(previous['scan'], 'previous scan')}
                if previous.get('configured_scan') is not None:
                    previous = {**previous, 'configured_scan': _normalized_scan(previous['configured_scan'], 'previous configured scan')}
                _node_mapping(previous.get('registry'), 'previous registry')
                previous_tag = _node_mapping(previous.get('compose_tag'), 'previous compose tag')
                _node_list(previous_tag.get('updates'), 'previous compose updates')
                service['details']['previous'] = previous
            if item.get("source"):
                service["details"]["source"] = {key: item["source"][key] for key in ("kind", "detail") if key in item["source"]}
        stacks.setdefault(item["project"], []).append(service)
    return {"stacks": [{"name": name, "services": sorted(services, key=lambda x: (x["name"], x["id"]))} for name, services in sorted(stacks.items())],
            "inventory": {"state": run[0] if run else "not_started", "updated_at": run[2] if run else None,
                          **({"detail": run[1] if run else None} if include_details else {})}}


def docker_disk_usage():
    """Return a bounded, read-only view of Docker's disk-usage report."""
    return core_docker_usage.read()


def snapshot_details(snapshot):
    """Expose old positional snapshots as named, decoded read models.

    Keep the stored snapshot unchanged for upgrades and existing clients.
    Malformed or incomplete historical records are reported as unavailable.
    """
    if not isinstance(snapshot, dict):
        return None
    shapes = {
        "build": ("state", "image", "source_revision", "details", "updated_at"),
        "scan": ("image", "checked_at", "counts", "findings", "error"),
        "trial": ("baseline_image", "baseline_findings", "candidate_image", "candidate_findings", "proposal", "reason"),
        "repair": ("reference_image", "reference_id", "distribution", "packages", "command", "image", "state", "findings", "details"),
        "lifecycle": ("image", "end_of_support"),
    }
    encoded = {"counts", "findings", "baseline_findings", "candidate_findings", "packages"}
    result = {}
    for key, fields in shapes.items():
        value = snapshot.get(key)
        if not isinstance(value, (list, tuple)) or len(value) != len(fields):
            result[key] = None
            continue
        record = dict(zip(fields, value))
        for field in encoded & record.keys():
            if record[field] is not None:
                try:
                    record[field] = json.loads(record[field])
                except (TypeError, ValueError):
                    record[field] = None
        if key == "lifecycle":
            record["end_of_support"] = core_views.support_value(record["end_of_support"])
        result[key] = record
    return result


def list_projects(projects, db):
    """Return configured projects and their latest persisted results.

    Source configuration and credentials are excluded. Results may contain
    diagnostic details. Missing records do not imply a successful check.
    """
    records = core_views.project_results(db)
    result = []
    for project in sorted(projects, key=lambda project: project["name"]):
        name = project["name"]
        candidate_spec = records["candidate_spec"].get(name)
        changed = None
        if candidate_spec and project.get("source"):
            changed = candidate_spec["spec_hash"] != core_publication.build_spec_hash(project)
        configuration = {
            "source_type": (project.get("source") or {}).get("type"),
            "image": project.get("image"),
            "build_configured": "build" in project,
            "publication_destination": (project.get("publish") or {}).get("image"),
            "candidate_configuration_changed": changed,
        }
        item = {"name": name, "configuration": configuration,
                **{kind: values.get(name) for kind, values in records.items()}}
        if item["last_success"] is not None:
            item["last_success"]["details"] = snapshot_details(item["last_success"]["snapshot"])
        result.append(item)
    return {"projects": result}
