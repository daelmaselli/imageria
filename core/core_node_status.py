"""Derive local inventory status without depending on presentation or CVE counts."""


def assess(item, registry, scan, source, base, compose_tag, stale_registry=False):
    registry_state = registry.get("state", "unknown")
    scan_state = scan.get("state")
    tag_state = compose_tag.get("state", "unknown")
    tag_updates = compose_tag.get("updates") or []
    from_pull = item.get("from_pull_check") or {"state": "unknown"}
    renovation = item.get("renovate") or {"state": "unknown"}
    local = item.get("actual_origin") == "local" or (source.get("kind") == "local" and item.get("actual_origin") != "remote")
    pull_confirmed = registry_state == "changed" and not stale_registry
    third_party = not local and (item.get("actual_origin") == "remote" or source.get("kind") == "remote" or pull_confirmed)
    origin_unknown = not local and not third_party
    needs_update = (base.get("state") == "changed" or from_pull.get("state") == "pull_required") if local else pull_confirmed if third_party else False
    lifecycle_checked = (scan_state == "complete" and type(scan.get("eosl")) is bool
                         and scan.get("method") != "container_rootfs")
    # For local builds, a complete FROM tag comparison answers the actionable
    # question: would --pull select a newer base? Provenance remains separate
    # evidence and is shown as an additional limitation when unavailable.
    # Tag suggestions are useful, but they are advisory. A failed Renovate
    # lookup must not hide a successful same-tag registry comparison, a
    # completed build-input freshness check, or the runtime OS support result.
    # A known mismatch between the running and configured image remains
    # incomplete because the configured image has not been validated as runtime.
    runtime_matches_config = item.get("image_relation") not in ("different", "runtime_missing")
    core_complete = lifecycle_checked and (
        from_pull.get("state") == "current" if local else
        third_party and registry_state == "ok" and runtime_matches_config
    )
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
    elif tag_updates or (local and renovation.get("updates")):
        status = "warning"
    else:
        status = "ok"
    return {"status": status, "local": local, "third_party": third_party,
            "origin_unknown": origin_unknown, "pull_confirmed": pull_confirmed,
            "core_complete": core_complete, "extra_incomplete": extra_incomplete}
