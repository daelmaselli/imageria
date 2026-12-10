"""Local-node dashboard rendering, independent of HTTP and storage."""
import html
import re
import time

from core import core_node_status


def escape(value):
    return html.escape(str(value), quote=True)


def render_from_pull_check(check):
    state = {"current": "matches local image", "pull_required": "registry image changed",
             "unknown": "comparison unavailable"}.get(check.get("state"), "unverified")
    source = check.get("source", "FROM")
    detail = f'<li>{escape(source)} <code>{escape(check.get("reference", ""))}</code> · {escape(state)}'
    if check.get("local_config"):
        detail += f' · local <code>{escape(check["local_config"])}</code>'
    if check.get("remote_config"):
        detail += f' · registry <code>{escape(check["remote_config"])}</code>'
    if check.get("detail"):
        detail += f' · {escape(check["detail"])}'
    return detail + '</li>'


def confirmed_from_updates(renovation):
    """Only a recognized FROM diff establishes the proposed action."""
    return [u for u in renovation.get("updates") or []
            if isinstance(u, dict) and isinstance(u.get("diff"), str)
            and re.search(r"^\+\s*FROM\s+", u["diff"], re.IGNORECASE | re.MULTILINE)]


def node_next_steps(local, registry_state, scan, lifecycle, base, renovation, compose_tag, core_complete=False, origin_unknown=False, candidate=None, compose_files="", image_relation="unknown", from_pull_check=None, image_already_pulled=False):
    """Explain actionable evidence separately from missing checks and CVEs."""
    actions, missing = [], []
    lifecycle_candidates = lifecycle.get("suggested_cycles") or (
        [{"name": lifecycle["suggested_cycle"].get("name"),
          "latest": lifecycle["suggested_cycle"].get("latest"),
          "reference": lifecycle.get("reference")}]
        if lifecycle.get("suggested_cycle") else []
    )
    tag_updates = compose_tag.get("updates") or []
    from_pull_check = from_pull_check or {"state": "unknown"}
    if lifecycle.get("discrepancy"):
        actions.append("Lifecycle sources disagree. Review the source-by-source results before relying on this status.")
    if not local and not origin_unknown and registry_state == "changed":
        if image_already_pulled:
            actions.append("The current registry image is already present locally, but the running container still uses the previous image. Recreate the service to use it, then repeat the check. Imageria does not restart services.")
        else:
            actions.append("A new image is available for this tag: pull it and recreate the service, then repeat the check. It is not yet known whether this will fix the CVEs.")
    base_changed = local and base.get("state") == "changed"
    pull_state = from_pull_check.get("state")
    if base_changed and pull_state == "pull_required":
        actions.append("The running image records an older base, and at least one current FROM/COPY source differs from its local image. Rebuild with --pull, recreate the service and scan again.")
    elif base_changed and pull_state == "current":
        actions.append("The running image records an older base. Every checked FROM/COPY source is already current locally, so rebuild without --pull, recreate the service and scan again.")
    elif base_changed:
        actions.append("The running image records an older base, so a rebuild may be needed. The FROM/COPY freshness check is incomplete; see its details to determine whether --pull is needed.")
    elif local and pull_state == "pull_required":
        actions.append("A Dockerfile image source differs from the local image. Rebuild with --pull to use the current registry image, then scan again.")
    if local and confirmed_from_updates(renovation) and base.get("state") == "changed":
        actions.append("Renovate suggests a new tag for a base that has changed in the registry: review it, then consider a local rebuild and a new scan.")
    if lifecycle.get("state") == "unsupported":
        if lifecycle.get("support_end"):
            actions.append(f"{lifecycle.get('product', 'Image')} release {lifecycle.get('cycle', '')} is out of support (end date {lifecycle['support_end']}). Move to a supported release.")
        else:
            actions.append(f"{lifecycle.get('product', 'Image')} release {lifecycle.get('cycle', '')} is marked out of support. Move to a supported release.")
        if local:
            actions.append("For a local build, update the Dockerfile image sources and rebuild before applying it.")
        for suggestion in lifecycle_candidates:
            latest = f" (latest release {suggestion.get('latest')})" if suggestion.get("latest") else ""
            actions.append(f"A newer maintained lifecycle cycle is available: {suggestion.get('name', '')}{latest}. Verify the matching image tag and compatibility before updating.")
    elif lifecycle_candidates:
        for suggestion in lifecycle_candidates:
            latest = f" (latest release {suggestion.get('latest')})" if suggestion.get("latest") else ""
            actions.append(f"A newer maintained lifecycle cycle is suggested: {suggestion.get('name', '')}{latest}. Review it like a Renovate proposal; verify the image tag and compatibility before updating.")
    if scan.get("method") == "container_rootfs":
        missing.append("The image itself is unavailable; this scan covers the exported container filesystem and excludes mounted volumes.")
    if not local and not origin_unknown and compose_tag.get("updates"):
        updates = compose_tag["updates"]
        if compose_tag.get("scope") == "running":
            actions.append("Renovate suggests an alternative tag based on the running reference. Compose was not read: identify the file and line to update.")
        else:
            actions.append("Renovate suggests a different tag in Compose: review the proposal and compatibility; if adopted, update the file, pull and recreate the service.")
        for update in updates:
            actions.append(f"Candidate not applied: {update.get('old', '')} → {update.get('new', '')}.")
    elif lifecycle.get("state") == "unsupported" and not local:
        actions.append("No alternative tag has been verified: review the suggested release before changing the service.")
    if registry_state == "unknown" and not local:
        missing.append("The registry cannot be compared: check the stack again and verify network and registry access if needed.")
    if image_relation == "different":
        if registry_state == "ok":
            actions.append("The running image matches the registry, but the Compose tag resolves locally to a different image. The registry result validates the running image; compare the configured image scan before deciding whether to recreate the service.")
        missing.append("The image ID resolved from the Compose tag differs from the image ID used by the container.")
    elif image_relation == "runtime_missing":
        missing.append("The image used by the running container is unavailable locally; the configured image was checked separately.")
    if lifecycle.get("state") not in ("supported", "unsupported"):
        missing.append(lifecycle.get("detail") or "Release lifecycle could not be verified for this image tag.")
    if local and renovation.get("state") in (None, "unknown", "error"):
        missing.append("Other base versions were not checked. Make the Dockerfile accessible and retry to look for them.")
    elif local and renovation.get("state") == "partial":
        missing.append("Renovate completed only part of the Dockerfile analysis: see the check details.")
    if local and renovation.get("updates") and not confirmed_from_updates(renovation):
        missing.append("Renovate suggests changes, but a FROM change could not be confirmed: see the details.")
    if not local and compose_tag.get("state") not in ("complete", "updates", "running"):
        if compose_tag.get("scope") == "running":
            paths = ', '.join(p for p in compose_files.split(',') if p)
            missing.append("The Compose-based tag check did not complete; this proposal covers the running reference and may not identify a file change." + (" Docker reports: " + paths + "." if paths else "") + " See the check details and retry.")
        else:
            missing.append("Compose tag suggestions could not be verified. See the check details; if the files are mounted, check Compose resolution, Docker access and registry/network access, then retry.")
    if local:
        missing.append("Source changes are not yet compared with the running build.")
    if local and base.get("state") not in ("ok", "changed"):
        missing.append("The actual base is unverified: see provenance or layer details.")
    if local and pull_state == "unknown":
        detail = from_pull_check.get("detail") or "One or more Dockerfile image sources could not be compared."
        unchecked = from_pull_check.get("unchecked") or []
        if unchecked:
            detail += " Unchecked instructions: " + "; ".join(str(reason) for reason in unchecked[:5])
        missing.append("Build freshness is unverified: " + detail)
    if local and any(m.get("pinned") for m in base.get("materials") or []):
        missing.append("A base is pinned to a digest: later versions cannot be verified by comparing that fixed digest.")
    if origin_unknown:
        missing.append("Source type is unconfirmed: changes to build files have not been checked.")
    suggested = bool(tag_updates or (local and confirmed_from_updates(renovation)) or lifecycle.get("suggested_cycles") or lifecycle.get("suggested_cycle"))
    required_action = (not local and not origin_unknown and registry_state == "changed") or base.get("state") == "changed" or (local and pull_state == "pull_required") or lifecycle.get("state") == "unsupported"
    if registry_state == "running" or lifecycle.get("state") == "running" or compose_tag.get("state") == "running":
        heading = "Check in progress"
        actions.append("Wait for completion before deciding on an action.")
    elif core_complete and suggested and not required_action:
        heading = "Review suggested updates"
        actions.append("The current image source checks are complete. Review the lifecycle and Renovate suggestions; none has been applied.")
    elif actions:
        heading = "Action available"
    elif core_complete:
        heading = "No update detected"
        if local:
            actions.append("All checked Dockerfile image sources remain supported and the freshness check found no required --pull.")
        else:
            actions.append("The running image tag matches the registry and its release remains supported.")
    elif missing:
        heading = "Check incomplete"
        actions.append("There is not enough information to recommend a reliable action.")
    else:
        heading = "No action identified"
        actions.append("Completed checks did not identify updates or vulnerabilities.")
    body = ''.join(f'<li class="lifecycle-alert">{escape(action)}</li>' if "out of support" in action.lower()
                   else f'<li>{escape(action)}</li>' for action in actions)
    more = ''.join(f'<li>{escape(reason)}</li>' for reason in missing)
    notice = '<p>Other checks are incomplete: this result covers only the checks performed.</p>' if missing and core_complete else ''
    return f'<div class="next-steps"><strong>{heading}</strong><ul>{body}</ul>{notice}{f"<details><summary>How to complete the checks</summary><ul>{more}</ul></details>" if more else ""}</div>'


def inventory_view(response):
    """Adapt the detailed inventory API model to the HTML renderer."""
    inventory = response["inventory"]
    run = None if inventory["state"] == "not_started" else (inventory["state"], inventory["detail"], inventory["updated_at"])
    items = []
    for stack in response["stacks"]:
        for service in stack["services"]:
            platform = service["platform"]
            item = {"id": service["id"], "project": stack["name"], "service": service["name"],
                    "name": service["container_name"], "reference": service["image"], "image_id": service["image_id"],
                    "configured_reference": service.get("configured_reference"),
                    "configured_reference_state": service.get("configured_reference_state", "unknown"),
                    "running": service.get("container_running"),
                    "container_state": service.get("container_state", "unknown"),
                    "image_available": service.get("image_available"),
                    "configured_image_id": service.get("configured_image_id"),
                    "configured_image_available": service.get("configured_image_available"),
                    "image_relation": service.get("image_relation", "unknown"),
                    "os": platform["os"], "arch": platform["architecture"], "variant": platform["variant"],
                    "actual_origin": service["origin"], "checked": service["checked_at"]}
            item.update(service.get("details") or {})
            item["lifecycle"] = service.get("lifecycle") or item.get("lifecycle") or {"state": "unknown"}
            items.append(item)
    return run, items


def render_node(active, run, items, csrf_token):
    scanning = any(operation == "trivy" for _, operation in active)
    running = ("__node__", "inventory") in active or scanning
    status = "Vulnerability scan in progress" if scanning else "In progress" if running else ("Interrupted" if run and run[0] == "running" else {"complete": "Complete", "error": "Error"}.get(run[0], "Pending") if run else "Pending")
    detail = "Trivy scans vulnerabilities separately; inventory results are unchanged." if scanning else (run[1] + " Last status: " + time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(run[2])) + ".") if run else "Not yet detected. Checks are manual."
    if run and run[0] == "running" and not running:
        detail = "The previous check was interrupted; results may be incomplete."
    stacks = {}
    for item in sorted(items, key=lambda x: (x["project"], x["service"], x["name"])):
        registry = item.get("registry") or {}
        scan = item.get("scan") or {}
        lifecycle = item.get("lifecycle") or {"state": "unknown"}
        source = item.get("source") or {"kind": "unknown"}
        renovation = item.get("renovate") or {"state": "unknown"}
        previous = item.get("previous") or {}
        if not running:
            if registry.get("state") == "running": registry = {"state": "unknown", "detail": "Check interrupted."}
            if scan.get("state") == "running": scan = {"state": "error", "detail": "Scan interrupted."}
            if source.get("kind") == "checking": source = {"kind": "unknown", "detail": "Check interrupted."}
        stale_registry = registry.get("version") != 2 and registry.get("state") in ("ok", "changed")
        if stale_registry:
            registry = {"state": "unknown", "detail": "Previous result requires rechecking: the comparison method changed."}
        registry_state = registry.get("state", "unknown")
        registry_label = {"running": "In progress", "unknown": "Unverified", "changed": "Update available", "ok": "Current image", "not_applicable": "Not applicable"}.get(registry_state, "Unverified")
        scan_state = scan.get("state")
        counts_available = isinstance(scan.get("counts"), dict)
        counts = scan.get("counts") or {}
        total = sum(counts.values())
        if scan_state == "running": scan_label = "In progress"
        elif scan_state == "stale": scan_label = "Rescan required"
        elif scan_state != "complete": scan_label = "Not scanned"
        elif not counts_available: scan_label = "Unverified"
        elif counts.get("CRITICAL", 0) or counts.get("HIGH", 0): scan_label = "Severe CVEs"
        elif total: scan_label = "CVEs detected"
        else: scan_label = "No CVEs detected"
        ren_state = renovation.get("state", "unknown")
        base = item.get("base_digest") or {"state": "unknown"}
        compose_tag = item.get("compose_tag") or {"state": "unknown", "detail": "Check not yet performed."}
        if not running and compose_tag.get("state") == "running":
            compose_tag = {"state": "unknown", "detail": "Renovate check interrupted; retry."}
        tag_state = compose_tag.get("state", "unknown")
        tag_updates = compose_tag.get("updates") or []
        display_from_updates = confirmed_from_updates(renovation)
        assessment = core_node_status.assess(item, registry, scan, source, base, compose_tag, stale_registry)
        local, third_party, origin_unknown, pull_confirmed, core_complete, extra_incomplete = (
            assessment[key] for key in ("local", "third_party", "origin_unknown", "pull_confirmed", "core_complete", "extra_incomplete"))
        row_style, overall = {
            "update_available": ("warning", "Refresh needed"),
            "end_of_support": ("error", "System out of support"),
            "warning": ("warning", "Review suggested updates"),
            "running": ("running", "In progress"),
            "incomplete": ("pending", "Essential checks incomplete"),
            "ok": ("ok", "Up to date"),
        }[assessment["status"]]
        image_already_pulled = bool(
            item.get("configured_image_id")
            and item.get("configured_image_id") == registry.get("remote_config")
            and item.get("configured_image_id") != item.get("image_id")
        )
        if lifecycle.get("discrepancy"):
            row_next = "Lifecycle sources disagree: review details"
        elif lifecycle.get("state") == "unsupported":
            row_next = f"{lifecycle.get('product', 'Image')} {lifecycle.get('cycle', '')} out of support"
        elif lifecycle.get("suggested_cycles") or lifecycle.get("suggested_cycle"):
            row_next = "Newer lifecycle cycle suggested: open to review"
        elif third_party and pull_confirmed and image_already_pulled:
            row_next = "Image pulled: recreate service"
        elif third_party and pull_confirmed:
            row_next = "Pull available: open for details"
        elif local and (item.get("from_pull_check") or {}).get("state") == "pull_required":
            row_next = "Build image source changed: build with --pull"
        elif local and base.get("state") == "changed" and (item.get("from_pull_check") or {}).get("state") == "current":
            row_next = "Base changed: rebuild without --pull"
        elif local and base.get("state") == "changed" and (item.get("from_pull_check") or {}).get("state") == "unknown":
            row_next = "Base changed: --pull check incomplete"
        elif local and base.get("state") == "changed":
            row_next = "Base updated: rebuild; --pull unverified"
        elif local and display_from_updates:
            row_next = "Newer base tag suggested: open to review"
        elif third_party and tag_updates:
            row_next = "New tag suggested: open to review"
        elif row_style == "ok" and (
                lifecycle.get("state") not in ("supported", "unsupported")
                or (local and base.get("state") not in ("ok", "changed"))):
            support_unknown = lifecycle.get("state") not in ("supported", "unsupported")
            base_unknown = local and base.get("state") not in ("ok", "changed")
            if support_unknown and base_unknown:
                row_next = "Current build · support and base in use unverified"
            elif support_unknown:
                row_next = "Current image · support unverified"
            else:
                row_next = "Build inputs current · base in use unverified"
        elif row_style == "running":
            row_next = "Check in progress"
        elif row_style == "pending" and stale_registry:
            row_next = "Previous result: check the stack again"
        elif row_style == "pending":
            row_next = "Build freshness unverified: open details" if local and (item.get("from_pull_check") or {}).get("state") == "unknown" else "Check incomplete: open for details"
        else:
            row_next = "No update detected" + (" · other checks incomplete" if extra_incomplete else "")
        if scan_state == "complete" and counts_available:
            critical = counts.get("CRITICAL", 0)
            other = sum(counts.get(level, 0) for level in ("HIGH", "MEDIUM", "LOW", "UNKNOWN"))
            cve_summary = f'<span class="cve-label">CVE</span> <span class="cve-pill {"error" if critical else "ok"}">{critical} critical</span> <span class="cve-pill {"warning" if other else "ok"}">{other} other</span>'
        else:
            cve_summary = f'<span class="cve-pill pending">CVE: {"in progress" if scan_state == "running" else "rescan required" if scan_state == "stale" else "unverified"}</span>'
        scan_detail = (f"{total} findings · Critical {counts.get('CRITICAL', 0)} · High {counts.get('HIGH', 0)} · Medium {counts.get('MEDIUM', 0)} · Low {counts.get('LOW', 0)} · Unknown {counts.get('UNKNOWN', 0)}" if scan_state == "complete" and counts_available else "Scan results unavailable." if scan_state == "complete" else scan.get("detail", "Scan in progress."))
        scan_digest_html = (f'<p><b>Scan image digest:</b> <code>{escape(scan["image_digest"])}</code></p>'
                            if scan.get("image_digest") else "")
        findings = scan.get("findings") or []
        findings_html = "".join(f'<li>{escape(f.get("id", ""))} · {escape(f.get("severity", ""))} · {escape(f.get("package", ""))} {escape(f.get("installed", ""))} · fix: {escape(f.get("fixed") or "not specified")}</li>' for f in findings)
        previous_html = ''
        if previous:
            old_scan = previous.get("scan") or {}
            old_state = escape(old_scan.get("state", "unknown"))
            previous_html = (f'<p>Previous scan for the same image: {old_state}, {sum(old_scan["counts"].values())} findings.</p>' if isinstance(old_scan.get("counts"), dict) else f'<p>Previous scan for the same image: {old_state}, findings unavailable.</p>')
            old_tag = previous.get("compose_tag") or {}
            if old_tag.get("state") in ("complete", "updates", "partial"):
                old_updates = ''.join(f'<li><code>{escape(u.get("old", ""))}</code> → <code>{escape(u.get("new", ""))}</code></li>' for u in old_tag.get("updates") or [])
                previous_html += f'<p>Previous Compose Renovate check: {escape(old_tag.get("state"))}; previous result, not confirmed by the new check.</p>' + (f'<ul>{old_updates}</ul>' if old_updates else '')
        distro = f'{escape(scan.get("family"))} {escape(scan.get("release"))}' if scan.get("family") else "Unidentified"
        eosl = "Out of support according to lifecycle data" if lifecycle.get("state") == "unsupported" else "Supported according to lifecycle data" if lifecycle.get("state") == "supported" else "Lifecycle support unverified"
        lifecycle_summary = ""
        lifecycle_candidates = lifecycle.get("suggested_cycles") or ([{"name": lifecycle["suggested_cycle"].get("name"), "latest": lifecycle["suggested_cycle"].get("latest"), "reference": lifecycle.get("reference")}] if lifecycle.get("suggested_cycle") else [])
        if lifecycle.get("product"):
            product = escape(lifecycle.get("product"))
            cycle = escape(lifecycle.get("cycle", ""))
            if lifecycle.get("support_end"):
                eol_note = f' · EOL: {escape(lifecycle["eol_date"])}' if lifecycle.get("eol_date") and lifecycle.get("eol_date") != lifecycle.get("support_end") else ""
                lifecycle_summary = f'<p>Product: {product} · release: {cycle} · {escape(lifecycle.get("support_type", "Support"))} ends: {escape(lifecycle["support_end"])}{eol_note}</p>'
            elif lifecycle.get("eol_date"):
                lifecycle_summary = f'<p>Product: {product} · release: {cycle} · EOL: {escape(lifecycle["eol_date"])}; no end of support reported.</p>'
            elif lifecycle.get("is_eol") is True and lifecycle.get("is_maintained") is True:
                lifecycle_summary = f'<p>Product: {product} · release: {cycle} is EOL, but some level of support remains; no end date published.</p>'
            elif lifecycle.get("is_eol") is True:
                lifecycle_summary = f'<p>Product: {product} · release: {cycle} is marked EOL; no end date published.</p>'
            elif lifecycle.get("is_maintained") is True:
                lifecycle_summary = f'<p>Product: {product} · release: {cycle} · {escape(lifecycle.get("support_type", "Support"))}: actively maintained; no end date published.</p>'
            else:
                lifecycle_summary = f'<p>Product: {product} · release: {cycle} · no end date published.</p>'
        lifecycle_suggestions = ("<p><b>Newer maintained lifecycle cycles (check image tags and compatibility):</b></p><ul>" + "".join(
            f'<li>{"<code>" + escape(item.get("reference")) + "</code> → " if item.get("reference") else ""}{escape(item.get("name", ""))}{" · latest release " + escape(item.get("latest")) if item.get("latest") else ""}</li>'
            for item in lifecycle_candidates) + "</ul>") if lifecycle_candidates else ""
        lifecycle_sources = lifecycle.get("sources") or []
        def lifecycle_source_row(source):
            state_class = ' class="lifecycle-alert"' if source.get("state") == "unsupported" else ""
            return (f'<li>{escape(source.get("source_type", "FROM"))} <code>{escape(source.get("reference", ""))}</code> · '
                    f'<a href="{escape(source.get("source") or "#")}" target="_blank" rel="noopener">{escape(source.get("provider", "Lifecycle source"))}</a>: '
                    f'<b{state_class}>{escape(source.get("state", "unknown"))}</b>'
                    + (f' · {escape(source.get("support_type", "Support"))} ends {escape(source.get("support_end"))}' if source.get("support_end") else "")
                    + (f' · EOL {escape(source.get("eol_date"))}' if source.get("eol_date") and source.get("eol_date") != source.get("support_end") else "")
                    + (f' · {escape(source.get("detail"))}' if source.get("detail") else "") + "</li>")
        lifecycle_source_html = ("<h4>Source-by-source results</h4><ul>" + "".join(
            lifecycle_source_row(source) for source in lifecycle_sources) + "</ul>" if lifecycle_sources else "")
        lifecycle_discrepancy = ('<p class="warning-text"><b>Data discrepancy:</b> Lifecycle sources disagree. An end-of-support result is treated conservatively; review each source before acting.</p>'
                                 if lifecycle.get("discrepancy") else "")
        lifecycle_resolution = (f'<p>Image reference <code>{escape(lifecycle.get("tag"))}</code> resolved to published software version <code>{escape(lifecycle.get("resolved_version"))}</code> from <code>{escape(lifecycle.get("version_source"))}</code>.</p>'
                               if lifecycle.get("version_source") and lifecycle.get("resolved_version") else "")
        lifecycle_state_html = f'<b class="lifecycle-alert">{escape(lifecycle.get("state"))}</b>' if lifecycle.get("state") == "unsupported" else f'<b>{escape(lifecycle.get("state", "unknown"))}</b>'
        lifecycle_html = (f'<section><h4>Release lifecycle sources</h4><p>{lifecycle_state_html} · {escape(lifecycle.get("detail", ""))}</p>'
                          + lifecycle_discrepancy
                          + lifecycle_resolution
                          + lifecycle_summary
                          + lifecycle_suggestions
                          + lifecycle_source_html
                          + (f'<p><a href="{escape(lifecycle.get("source"))}" target="_blank" rel="noopener">Lifecycle source</a></p>' if lifecycle.get("source") else '') + '</section>')
        digests = f'<p>Remote manifest digest: <code>{escape(registry["remote_manifest"])}</code><br>Remote configuration digest: <code>{escape(registry["remote_config"])}</code></p>' if registry.get("remote_manifest") else ''
        cves = f'<details class="vulnerabilities" data-detail="cves-{escape(item["id"])}"><summary>CVE details (first {len(findings)})</summary><ul>{findings_html}</ul></details>' if findings else ''
        version = f'{escape(item.get("os") or "?")}/{escape(item.get("arch") or "?")}' + (f'/{escape(item["variant"])}' if item.get("variant") else '')
        container_label = "Running" if item.get("running") is True else "Not running" if item.get("running") is False else "State unavailable"
        runtime_note = " Image checks do not start containers." if item.get("running") is False else ""
        image_note = {
            "different": '<small>Configured tag points to a different image</small>',
            "runtime_missing": '<small>Running image unavailable; configured image checked separately</small>',
            "configured_missing": '<small>Configured tag unavailable locally</small>',
            "unavailable": '<small>No matching image available locally</small>',
        }.get(item.get("image_relation"), '<small>Compose image reference unavailable</small>' if item.get("configured_reference_state") == "unknown" else '<small>Running image unavailable locally</small>' if item.get("image_available") is False else '')
        origin = (("Local build confirmed by Docker" if item.get("actual_origin") == "local" else "Configured for a local build") if local else
                  "Image pulled · Docker" if item.get("actual_origin") == "remote" else
                  "Tag compared with registry" if registry_state == "ok" else
                  "Configured with image" if source.get("kind") == "remote" else "Source type unconfirmed")
        if local:
            ren_label = {"ok": "No update suggested", "updates": "Update suggested", "partial": "Partial analysis", "running": "In progress"}.get(ren_state, "Unverified")
            proposals = renovation.get("updates") or []
            proposed = ''.join(f'<li>{escape(u.get("dependency", ""))}: {escape(u.get("current", ""))} → {escape(u.get("new") or u.get("digest", ""))}' + (f'<pre>{escape(u["diff"])}</pre>' if u.get("diff") else '') + '</li>' for u in proposals)
            warnings = ''.join(f'<li>{escape(w)}</li>' for w in renovation.get("warnings") or [])
            updates_html = f'<ul>{proposed}</ul>' if proposed else ''
            if warnings: updates_html += f'<p>Incomplete checks:</p><ul>{warnings}</ul>'
            base_label = {"ok": "Provenance available · bases current", "changed": "Provenance available · update", "probable": "Likely base", "unknown": "Unidentified or unverified"}.get(base.get("state"), "Unverified")
            base_items = ''.join(f'<li><code>{escape(m.get("reference", ""))}</code> · {escape({"ok": "digest unchanged", "changed": "new digest available", "unknown": "comparison unverified"}.get(m.get("state"), "unverified"))} · recorded digest <code>{escape(m.get("recorded_digest", ""))}</code>{" · digest-pinned reference" if m.get("pinned") else ""}{f" · {escape(m.get('detail'))}" if m.get("detail") else ""}</li>' for m in base.get("materials") or [])
            candidate_items = ''.join(f'<li>{escape(", ".join(c.get("tags", [])))} · {int(c.get("layers", 0))} matching initial layers</li>' for c in base.get("candidates") or [])
            base_list = f'<ul>{base_items or candidate_items}</ul>' if base_items or candidate_items else ''
            declared_bases = ''.join(f'<li><code>{escape(reference)}</code></li>' for reference in base.get("declared_bases") or [])
            declared_html = f'<p>Dockerfile declared FROM (not proof of the running image):</p><ul>{declared_bases}</ul>' if declared_bases else ''
            from_pull = item.get("from_pull_check") or {"state": "unknown", "checks": [], "detail": "Check not yet performed."}
            from_pull_label = {"current": "No --pull needed for current FROM/COPY tags", "pull_required": "Build with --pull", "unknown": "Unverified"}.get(from_pull.get("state"), "Unverified")
            from_pull_checks = ''.join(render_from_pull_check(check) for check in from_pull.get("checks") or [])
            from_pull_html = f'<h4>Build image freshness · Skopeo</h4><p><b>{escape(from_pull_label)}.</b> {escape(from_pull.get("detail", "Comparison unavailable."))}</p>{f"<ul>{from_pull_checks}</ul>" if from_pull_checks else ""}'
            if base.get("incomplete"): base_list += '<p>Provenance includes unevaluated data: partial check.</p>'
            registry_html = f'<section><h4>FROM versions · Renovate</h4><p><b>{escape(ren_label)}</b>. {escape(renovation.get("detail", "Dockerfile analysis without modifications."))}</p>{updates_html}{from_pull_html}<h4>Build provenance · Docker / Skopeo</h4>{declared_html}<p><b>{escape(base_label)}.</b> {escape(base.get("detail", "Build provenance unavailable."))}</p>{base_list}<p>Compose specifies a local build: no destination registry required.</p></section>'

        else:
            tag_label = {"complete": "No update suggested", "updates": "Update suggested", "partial": "Partial analysis", "running": "In progress", "unknown": "Unverified"}.get(tag_state, "Unverified")
            tag_items = ''.join(f'<li><code>{escape(u.get("old", ""))}</code> → <code>{escape(u.get("new", ""))}</code> ({escape(u.get("kind") or "update")})</li>' for u in tag_updates)
            tag_warnings = ''.join(f'<li>{escape(w)}</li>' for w in compose_tag.get("warnings") or [])
            tag_file = f'<p>File: <code>{escape(compose_tag["file"])}</code> · configured reference: <code>{escape(compose_tag.get("configured", ""))}</code></p>' if compose_tag.get("file") else ''
            tag_caption = "Candidate tags from the running image — Compose file unverified:" if compose_tag.get("scope") == "running" else "Proposed changes — not applied:"
            tag_proposals = f'<p>{escape(tag_caption)}</p><ul>{tag_items}</ul>' if tag_items else ''
            tag_warnings_html = f'<p>Incomplete checks:</p><ul>{tag_warnings}</ul>' if tag_warnings else ''
            tag_detail = compose_tag.get("detail") or ("Renovate analyzes only image references; no files are modified." if tag_state != "running" else "Analysis in progress.")
            registry_html = f'<section><h4>Registry tag · Skopeo</h4><p><b>{escape(registry_label)}</b> · {escape(registry.get("detail", "Check in progress."))}</p>{digests}<h4>New tag versions · Renovate</h4><p><b>{escape(tag_label)}.</b> {escape(tag_detail)}</p>{tag_file}{tag_proposals}{tag_warnings_html}{f"<p>{escape(source.get('detail'))}</p>" if source.get("detail") else ""}</section>'
        candidate = item.get("candidate_check") or {}
        candidate_details = (f'<p>Verified candidate digest: <code>{escape(candidate.get("digest", ""))}</code> · platform: {escape(candidate.get("platform", ""))}. A scan does not verify service compatibility or behavior.</p>' if candidate.get("state") == "complete" else '')
        configured_scan = item.get("configured_scan") or {}
        rootfs_scan = scan.get("method") == "container_rootfs"
        scan_title = "Container filesystem · Trivy" if rootfs_scan else "Image · Trivy"
        scan_method_note = '<p>Fallback scan of the exported container filesystem. Mounted volumes and original image layers are not included; files may change during export and image provenance is unavailable.</p>' if rootfs_scan else ''
        configured_counts = configured_scan.get("counts") if isinstance(configured_scan.get("counts"), dict) else None
        configured_scan_summary = (' · '.join(f'{level.title()} {count}' for level, count in configured_counts.items()) if configured_counts is not None else configured_scan.get("detail", "Scan results unavailable."))
        configured_scan_html = (f'<section><h4>Configured image · Trivy</h4><p>Configured reference <code>{escape(item.get("configured_reference") or "unavailable")}</code> resolves to <code>{escape(item.get("configured_image_id") or "unavailable")}</code>. This scan does not describe the image ID used by the container.</p><p><b>{escape(configured_scan.get("state", "unknown"))}</b> · {escape(configured_scan_summary)}</p></section>' if configured_scan else '')
        configured_id_html = (f'<br><b>Configured image ID:</b> <code>{escape(item["configured_image_id"])}</code>' if item.get("configured_image_id") and item.get("image_relation") != "same" else '')
        configured_reference = item.get("configured_reference") or "Unavailable"
        displayed_reference = item.get("configured_reference") or item["reference"]
        suggestion = row_next in ("Newer base tag suggested: open to review", "New tag suggested: open to review", "Newer lifecycle cycle suggested: open to review")
        if suggestion:
            row_next_html = f'<span class="tag-suggestion">{escape(row_next)}</span>'
        elif lifecycle.get("state") == "unsupported" and "out of support" in row_next.lower():
            row_next_html = f'<span class="lifecycle-alert">{escape(row_next)}</span>'
        else:
            row_next_html = escape(row_next)
        row = f'''<details class="service-row" data-detail="service-{escape(item["id"])}"><summary class="service-summary"><span class="status-dot {row_style}" title="{overall}" aria-label="{overall}"></span><span class="service-name"><b>{escape(item["service"])}</b><small>{escape(item["name"])}</small><small>{container_label}</small>{image_note}</span><span class="service-image"><code>{escape(displayed_reference)}</code><small>{origin}</small></span><span class="service-checks">{f"<span>{cve_summary}</span>" if cve_summary else ""}<span>{row_next_html}</span></span></summary><div class="service-details"><p><b>Container state:</b> {container_label}.{runtime_note}<br><b>Running image reference:</b> <code>{escape(item["reference"])}</code><br><b>Compose image reference:</b> <code>{escape(configured_reference)}</code><br><b>Container image ID:</b> <code>{escape(item["image_id"])}</code>{configured_id_html}<br><b>Platform:</b> {version}<br><b>Last check:</b> {escape(time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(item["checked"])) if item.get("checked") else "Unavailable")}</p>{node_next_steps(local, registry_state, scan, lifecycle, base, renovation, compose_tag, core_complete, origin_unknown, item.get("candidate_check"), item.get("compose_files") or "", item.get("image_relation", "unknown"), item.get("from_pull_check"), image_already_pulled)}<details class="checks-more" data-detail="checks-{escape(item["id"])}"><summary>Check results and technical details</summary><div class="service-detail-columns">{registry_html}{lifecycle_html}<section><h4>{escape(scan_title)}</h4><p><b>{escape(scan_label)}</b> · {escape(scan_detail)}</p>{scan_digest_html}{scan_method_note}<p><b>System:</b> {distro} · {eosl}</p>{cves}</section>{configured_scan_html}</div>{candidate_details}{previous_html}</details></div></details>'''
        stacks.setdefault(item["project"], []).append((row, row_style))
    groups = []
    priority = {"error": 4, "warning": 3, "running": 2, "pending": 1, "ok": 0}
    for name, rows in stacks.items():
        label = "service" if len(rows) == 1 else "services"
        group_style = max((style for _, style in rows), key=lambda style: priority[style])
        groups.append(f'<article class="stack" data-status="{group_style}"><form class="stack-check" method="post" action="/node-check"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="stack" value="{escape(name)}"><button>Check stack</button></form><form class="stack-scan-missing" method="post" action="/node-scan"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="stack" value="{escape(name)}"><input type="hidden" name="missing_only" value="1"><button>Scan missing CVEs</button></form><form class="stack-scan" method="post" action="/node-scan"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="stack" value="{escape(name)}"><button>Scan stack CVEs</button></form><details class="stack-toggle" data-detail="stack-{escape(name)}"{' open' if group_style != "ok" else ''}><summary class="stack-title"><span class="status-dot {group_style}"></span><h3>{escape(name)}</h3><span>{len(rows)} {label}</span></summary><div class="stack-columns" aria-hidden="true"><span>Service</span><span>Image and origin</span><span>Status</span></div>{"".join(row for row, _ in rows)}</details></article>')
    content = "".join(groups) if groups else '<div class="empty">Inventory unavailable or no Compose containers detected.</div>'
    return f'<div class="bar"><h2>Compose stacks on the local node</h2><form method="post" action="/node-check"><input type="hidden" name="csrf" value="{csrf_token()}"><button>Check all stacks</button></form><form class="scan-missing" method="post" action="/node-scan"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="missing_only" value="1"><button>Scan missing CVEs</button></form><form method="post" action="/node-scan"><input type="hidden" name="csrf" value="{csrf_token()}"><button>Scan CVEs in all stacks</button></form></div><p>Status: <strong>{escape(status)}</strong> · {escape(detail)} The check does not pull, update or restart services. Registries are queried without credentials.</p><p><small>Status dots use release lifecycle dates and image freshness. Trivy CVE scans are separate and run only when requested; each result is tied to an image digest.</small></p><div class="stack-list">{content}</div><section class="status-legend"><h3>Status dot legend</h3><table><tbody><tr><th><span class="legend-dot error"></span> Red</th><td>The release is past its EOS date or explicitly marked unmaintained.</td></tr><tr><th><span class="legend-dot warning"></span> Yellow</th><td>Pull or rebuild needed with the current tag.</td></tr><tr><th><span class="legend-dot pending"></span> Gray</th><td>Release lifecycle or essential image checks are unverified.</td></tr><tr><th><span class="legend-dot running"></span> Blue</th><td>Check in progress.</td></tr><tr><th><span class="legend-dot ok"></span> Green</th><td>The release remains supported and no pull or rebuild is needed.</td></tr></tbody></table><p><small>CVE counts do not determine the dot. Stack color follows its most urgent service.</small></p></section>'

