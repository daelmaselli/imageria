"""Derive local inventory status without depending on presentation or CVE counts."""


def assess(item, registry, scan, source, base, compose_tag, stale_registry=False):
    registry_state = registry.get("state", "unknown")
    scan_state = scan.get("state")
    tag_state = compose_tag.get("state", "unknown")
    tag_updates = compose_tag.get("updates") or []
    local = item.get("actual_origin") == "local" or (source.get("kind") == "local" and item.get("actual_origin") != "remote")
    pull_confirmed = registry_state == "changed" and not stale_registry
    third_party = not local and (item.get("actual_origin") == "remote" or source.get("kind") == "remote" or pull_confirmed)
    origin_unknown = not local and not third_party
    needs_update = (base.get("state") == "changed") if local else (pull_confirmed or bool(tag_updates)) if third_party else False
    lifecycle_checked = (scan_state == "complete" and type(scan.get("eosl")) is bool
                         and scan.get("method") != "container_rootfs")
    core_complete = lifecycle_checked and (base.get("state") == "ok" if local else third_party or registry_state == "ok")
    extra_incomplete = True if local else tag_state not in ("complete", "updates")
    if origin_unknown or (local and any(m.get("pinned") for m in base.get("materials") or [])):
        extra_incomplete = True
    if needs_update:
        status = "update_available"
    elif scan_state == "complete" and scan.get("eosl") is True and (local or third_party):
        status = "end_of_support"
    elif registry_state == "running" or scan_state == "running" or tag_state == "running" or source.get("kind") == "checking":
        status = "running"
    elif not core_complete:
        status = "incomplete"
    else:
        status = "ok"
    return {"status": status, "local": local, "third_party": third_party,
            "origin_unknown": origin_unknown, "pull_confirmed": pull_confirmed,
            "core_complete": core_complete, "extra_incomplete": extra_incomplete}
