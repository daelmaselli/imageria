"""Versioned, client-facing representations of node inventory."""
import core_views


def list_stacks(db):
    """Return a stable subset of inventory, without internal paths or messages."""
    run, items = core_views.node_results(db)
    stacks = {}
    for item in items:
        service = {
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
