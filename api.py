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
