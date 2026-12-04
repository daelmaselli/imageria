"""Versioned, client-facing representations of node inventory."""
import json


def list_stacks(db):
    """Return a stable subset of inventory, without internal paths or messages."""
    with db() as con:
        rows = con.execute("SELECT data FROM node_containers").fetchall()
        run = con.execute("SELECT state, updated FROM node_run WHERE id=1").fetchone()
    stacks = {}
    for (raw,) in rows:
        item = json.loads(raw)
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
            "inventory": {"state": run[0] if run else "not_started", "updated_at": run[1] if run else None}}


def list_projects(projects, db):
    """Return configured projects and their latest persisted results.

    Project source paths and credentials are intentionally excluded. Missing
    records remain null: they do not imply a successful check.
    """
    queries = {
        "source_check": ("SELECT name, fingerprint, previous, checked, error FROM checks", ("fingerprint", "previous", "checked_at", "error")),
        "image_check": ("SELECT name, image, checked, counts, findings, error FROM image_checks", ("image", "checked_at", "counts", "findings", "error")),
        "build": ("SELECT name, state, image, commit_id, details, updated FROM builds", ("state", "image", "source_revision", "details", "updated_at")),
        "renovate": ("SELECT name, state, updates, details, revision, checked FROM renovate_checks", ("state", "updates", "details", "revision", "checked_at")),
        "publication": ("SELECT name, image, image_id, state, details, updated FROM publications", ("image", "image_id", "state", "details", "updated_at")),
    }
    records = {}
    with db() as con:
        for kind, (query, fields) in queries.items():
            records[kind] = {}
            for row in con.execute(query):
                result = dict(zip(fields, row[1:]))
                for field in ("counts", "findings", "updates"):
                    if field in result and result[field] is not None:
                        try:
                            result[field] = json.loads(result[field])
                        except (TypeError, ValueError):
                            result[field] = None
                records[kind][row[0]] = result
    return {"projects": [{"name": project["name"],
                           **{kind: values.get(project["name"]) for kind, values in records.items()}}
                          for project in sorted(projects, key=lambda project: project["name"])]}
