"""Versioned, client-facing representations of node inventory."""
import core_views
import core_node_status


def list_stacks(db, active=False):
    """Return a stable subset of inventory, without internal paths or messages."""
    run, items = core_views.node_results(db)
    stacks = {}
    for item in items:
        registry = item.get("registry") or {}
        scan = item.get("scan") or {}
        source = item.get("source") or {"kind": "unknown"}
        compose_tag = item.get("compose_tag") or {"state": "unknown"}
        if not active:
            if registry.get("state") == "running":
                registry = {"state": "unknown"}
            if scan.get("state") == "running":
                scan = {"state": "error"}
            if compose_tag.get("state") == "running":
                compose_tag = {"state": "unknown"}
        stale_registry = registry.get("version") != 2 and registry.get("state") in ("ok", "changed")
        if stale_registry:
            registry = {"state": "unknown"}
        assessment = core_node_status.assess(item, registry, scan, source,
                                             item.get("base_digest") or {"state": "unknown"},
                                             compose_tag, stale_registry)
        service = {
            "status": assessment["status"],
            "id": item["id"], "name": item["service"],
            "container_name": item["name"], "image": item["reference"],
            "image_id": item["image_id"],
            "platform": {"os": item.get("os"), "architecture": item.get("arch"), "variant": item.get("variant")},
            "registry_state": (item.get("registry") or {}).get("state", "unknown"),
            "scan_state": (item.get("scan") or {}).get("state", "unknown"),
            "operating_system": {"family": (item.get("scan") or {}).get("family"), "release": (item.get("scan") or {}).get("release"), "end_of_support": (item.get("scan") or {}).get("eosl")},
            "vulnerabilities": (item.get("scan") or {}).get("counts"),
            "checked_at": item.get("checked"),
        }
        stacks.setdefault(item["project"], []).append(service)
    return {"stacks": [{"name": name, "services": sorted(services, key=lambda x: (x["name"], x["id"]))} for name, services in sorted(stacks.items())],
            "inventory": {"state": run[0] if run else "not_started", "updated_at": run[2] if run else None}}


def list_projects(projects, db):
    """Return configured projects and their latest persisted results.

    Source configuration and credentials are excluded. Results may contain
    diagnostic details. Missing records do not imply a successful check.
    """
    records = core_views.project_results(db)
    return {"projects": [{"name": project["name"],
                           **{kind: values.get(project["name"]) for kind, values in records.items()}}
                          for project in sorted(projects, key=lambda project: project["name"])]}
