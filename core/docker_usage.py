"""Read-only Docker disk-usage summary for the Runtime dashboard."""
from core.base_inspection import docker_api


MAX_OBJECTS_PER_CATEGORY = 50


def _integer(value):
    return value if type(value) is int and value >= 0 else None


def _string(value):
    return value if isinstance(value, str) else ""


def _items(section):
    values = section.get("Items")
    return values if isinstance(values, list) else []


def _category(data, name, modern_key, legacy_key, size_for_item, name_for_item,
              active_for_item, shared_for_item=lambda item: None, modern_aliases=(), include_all=False):
    section = next((data.get(key) for key in (modern_key, *modern_aliases)
                    if isinstance(data.get(key), dict)), None)
    modern = isinstance(section, dict)
    if not modern:
        legacy = data.get(legacy_key)
        available = isinstance(legacy, list)
        section = {"Items": legacy} if available else {}
    else:
        available = True
    objects = []
    for item in _items(section):
        if not isinstance(item, dict):
            continue
        size = _integer(size_for_item(item))
        shared = _integer(shared_for_item(item))
        active = active_for_item(item)
        objects.append({
            "id": _string(item.get("Id") or item.get("ID") or item.get("Name")),
            "name": name_for_item(item),
            "size_bytes": size,
            "shared_bytes": shared,
            "active": active if type(active) is bool else None,
        })
    objects.sort(key=lambda item: item["size_bytes"] or 0, reverse=True)
    total_count = _integer(section.get("TotalCount")) if modern else None
    active_count = _integer(section.get("ActiveCount")) if modern else None
    total_bytes = _integer(section.get("TotalSize")) if modern else None
    reclaimable = _integer(section.get("Reclaimable")) if modern else None
    if not modern:
        total_count = len(objects) if available else None
        active_count = (sum(1 for item in objects if item["active"])
                        if available and all(item["active"] is not None for item in objects) else None)
        known_sizes = [item["size_bytes"] for item in objects if item["size_bytes"] is not None]
        total_bytes = sum(known_sizes) if known_sizes else (0 if available else None)
    return {
        "name": name,
        "total_count": total_count if total_count is not None else (len(objects) if available else None),
        "active_count": active_count,
        "total_bytes": total_bytes,
        "reclaimable_bytes": reclaimable,
        "estimate": available and not modern,
        "objects": objects[:MAX_OBJECTS_PER_CATEGORY],
        "objects_truncated": len(objects) > MAX_OBJECTS_PER_CATEGORY,
        **({"all_objects": objects} if include_all else {}),
    }


def read():
    """Return aggregate usage, largest objects, and sizes keyed by image ID."""
    data = docker_api("/system/df?verbose=1")
    if not isinstance(data, dict):
        raise ValueError("Invalid Docker disk-usage response")
    categories = [
        _category(data, "Images", "ImageUsage", "Images",
                  lambda item: item.get("Size"),
                  lambda item: ", ".join(item.get("RepoTags") or []) or _string(item.get("Id"))[:19],
                  lambda item: (_integer(item.get("Containers")) > 0 if _integer(item.get("Containers")) is not None else None),
                  lambda item: item.get("SharedSize"), modern_aliases=("ImagesUsage",), include_all=True),
        _category(data, "Containers", "ContainerUsage", "Containers",
                  lambda item: item.get("SizeRw", item.get("SizeRootFs")),
                  lambda item: ", ".join(item.get("Names") or []) or _string(item.get("Id"))[:19],
                  lambda item: (item.get("State") == "running" if item.get("State") in
                                ("created", "restarting", "running", "removing", "paused", "exited", "dead") else None),
                  modern_aliases=("ContainersUsage",)),
        _category(data, "Volumes", "VolumeUsage", "Volumes",
                  lambda item: (item.get("UsageData") or {}).get("Size"),
                  lambda item: _string(item.get("Name")) or _string(item.get("Driver")),
                  lambda item: (_integer((item.get("UsageData") or {}).get("RefCount")) > 0
                                if _integer((item.get("UsageData") or {}).get("RefCount")) is not None else None),
                  modern_aliases=("VolumesUsage",)),
        _category(data, "Build cache", "BuildCacheUsage", "BuildCache",
                  lambda item: item.get("Size"),
                  lambda item: _string(item.get("Description")) or _string(item.get("ID")),
                  lambda item: item.get("InUse") if type(item.get("InUse")) is bool else None),
    ]
    if not any(key in data for key in ("ImageUsage", "ImagesUsage", "ContainerUsage", "ContainersUsage",
                                       "VolumeUsage", "VolumesUsage", "BuildCacheUsage",
                                       "Images", "Containers", "Volumes", "BuildCache")):
        raise ValueError("Docker disk-usage data unavailable")
    image_sizes = {
        item["id"]: {"size_bytes": item["size_bytes"], "shared_bytes": item["shared_bytes"]}
        for item in categories[0].pop("all_objects") if item["id"]
    }
    return {"state": "complete", "categories": categories, "image_sizes": image_sizes}
