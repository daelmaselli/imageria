"""Derive local inventory status without depending on presentation or CVE counts."""


def assess(item, registry, scan, source, base, compose_tag, stale_registry=False):
    registry_state = registry.get("state", "unknown")
    lifecycle = item.get("lifecycle") or {}
    lifecycle_state = lifecycle.get("state", "unknown")
    scan_state = scan.get("state")
    tag_state = compose_tag.get("state", "unknown")
    from_pull = item.get("from_pull_check") or {"state": "unknown"}
    local = item.get("actual_origin") == "local" or (source.get("kind") == "local" and item.get("actual_origin") != "remote")
    pull_confirmed = registry_state == "changed" and not stale_registry
    third_party = not local and (item.get("actual_origin") == "remote" or source.get("kind") == "remote" or pull_confirmed)
    origin_unknown = not local and not third_party
    has_build_image_inputs = bool(from_pull.get("checks") or from_pull.get("unchecked"))
    exact_base_record = base.get("method") == "provenance" and base.get("state") in ("ok", "changed")
    needs_update = (base.get("state") == "changed" and exact_base_record) if local else pull_confirmed if third_party else False
    # A tag/cache comparison describes what a future build would resolve; it
    # does not prove which digest produced the running image. Only provenance
    # bound to the running manifest can support a rebuild recommendation.
    # Tag suggestions are useful, but they are advisory. A failed Renovate
    # lookup must not hide a successful same-tag registry comparison, a
    # completed build-input freshness check, or the runtime OS support result.
    # A known mismatch between the running and configured image remains
    # incomplete because the configured image has not been validated as runtime.
    runtime_matches_config = item.get("image_relation") not in ("different", "runtime_missing")
    freshness_checked = (
        (exact_base_record if has_build_image_inputs else from_pull.get("state") == "current") if local else
        third_party and registry_state == "ok" and runtime_matches_config
    )
    # Lifecycle support and update freshness answer different questions. A
    # current image may be green when the support catalog has no exact match,
    # with that uncertainty disclosed in the service details.
    core_complete = freshness_checked
    extra_incomplete = True if local else tag_state not in ("complete", "updates")
    if origin_unknown or (local and any(m.get("pinned") for m in base.get("materials") or [])):
        extra_incomplete = True
    if lifecycle_state == "unsupported":
        status = "end_of_support"
    elif needs_update:
        # A confirmed digest change is a maintenance action, but it does not
        # require changing the configured image tag.
        status = "update_available"
    elif registry_state == "running" or tag_state == "running" or source.get("kind") == "checking":
        status = "running"
    elif not core_complete:
        status = "incomplete"
    else:
        status = "ok"
    return {"status": status, "local": local, "third_party": third_party,
            "origin_unknown": origin_unknown, "pull_confirmed": pull_confirmed,
            "core_complete": core_complete, "extra_incomplete": extra_incomplete,
            "lifecycle_state": lifecycle_state}
