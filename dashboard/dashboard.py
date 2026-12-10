"""Dashboard HTML rendering with explicitly supplied data and services."""
import hashlib
import html
import json

from dashboard.dashboard_i18n import tr
from core import core_version


def escape(value):
    return html.escape(str(value), quote=True)


def project_results_view(response):
    """Adapt the public project result models to the existing HTML renderer."""
    keys = ("source_check", "image_check", "build", "comparison", "repair",
            "last_success", "publication", "candidate_spec", "candidate", "lifecycle", "renovate")
    fields = {
        "source_check": ("fingerprint", "previous", "checked_at", "error"),
        "image_check": ("image", "checked_at", "counts", "findings", "error"),
        "build": ("state", "image", "source_revision", "details", "updated_at"),
        "comparison": ("baseline_image", "baseline_findings", "candidate_image", "candidate_findings", "proposal", "reason"),
        "repair": ("reference_image", "reference_id", "distribution", "packages", "command", "image", "state", "findings", "details"),
        "publication": ("image", "image_id", "state", "details", "updated_at"),
        "candidate_spec": ("image_id", "spec_hash"),
        "candidate": ("image", "image_id"),
        "lifecycle": ("image", "end_of_support"),
        "renovate": ("state", "updates", "details", "revision"),
    }
    encoded = {"counts", "findings", "baseline_findings", "candidate_findings", "packages", "updates"}
    records = {key: {} for key in keys}
    for project in response["projects"]:
        name = project["name"]
        for key in keys:
            record = project.get(key)
            if record is None:
                continue
            if key == "last_success":
                details = record.get("details")
                if details and details.get("build") and details.get("scan"):
                    mapping = {"build": fields["build"], "scan": fields["image_check"],
                               "trial": fields["comparison"], "repair": fields["repair"],
                               "lifecycle": fields["lifecycle"]}
                    records[key][name] = {
                        kind: (tuple(json.dumps(value[field]) if field in encoded and value[field] is not None
                                     else value[field] for field in columns) if value else None)
                        for kind, columns in mapping.items() for value in (details.get(kind),)
                    }
                else:
                    # Older or incomplete saved snapshots remain readable.
                    records[key][name] = record["snapshot"]
            else:
                records[key][name] = tuple(json.dumps(record[field]) if field in encoded and record[field] is not None else record[field]
                                           for field in fields[key])
    return tuple(records[key] for key in keys)


def render(view, message="", watch_check=False):
    (raw, projects, config_error, states, scans, builds, trials, repairs,
     snapshots, publications, candidate_specs, candidate_ids, lifecycles,
     renovations, active, csrf_token, render_node, compare_findings) = view
    cards = []
    for project in projects:
        state = states.get(project["name"])
        name = project["name"]
        latest_build = builds.get(name)
        snapshot = snapshots.get(name)
        use_saved = snapshot and latest_build and latest_build[0] != "ready"
        build = snapshot["build"] if use_saved else latest_build
        scan = snapshot["scan"] if use_saved else scans.get(name)
        lifecycle = snapshot.get("lifecycle") if use_saved else lifecycles.get(name)
        src = project["source"]
        is_remote = src["type"] == "git_remote"
        built_commit = build[2] if build and build[0] == "ready" else None
        remote_commit = state[0] if state and not state[3] else None
        stale = bool(remote_commit and built_commit and remote_commit != built_commit)
        if (project["name"], "source") in active:
            status, details, style = "In progress", "Source check in progress", "running"
        elif not state:
            status, details, style = "Pending", "Not checked yet", "pending"
        elif state[3]:
            status, details, style = "Error", f"{state[3]} Remote state unknown.", "error"
        elif not built_commit and "build" in project:
            label = "Remote commit" if is_remote else "Source fingerprint"
            status, details, style = "Build needed", f"{label}: {state[0][:12]} · no candidate available.", "warning"
        elif stale:
            label = "Remote commit" if is_remote else "Source fingerprint"
            status, details, style = "Changes available", f"{label}: {remote_commit[:12]} · last candidate: {built_commit[:12]}. A new build is needed.", "warning"
        elif built_commit and is_remote:
            status, details, style = "OK", f"Remote commit and last candidate: {remote_commit[:12]}", "ok"
        elif built_commit:
            status, details, style = "OK", f"Source and last candidate: {remote_commit[:12]}", "ok"
        elif state[1] and state[0] != state[1]:
            status, details, style = "Attention", f"Changes detected: {state[0][:12]} · initial baseline: {state[1][:12]}", "warning"
        else:
            status, details, style = "OK", f"No changes · baseline: {(state[0] or '')[:12]}", "ok"
        image = build[1] if build and build[1] and scan and scan[0] == build[1] else project.get("image")
        if not image:
            image_status, image_details, image_style = "Not configured", "Add image to the YAML file.", "pending"
        elif (project["name"], "image") in active:
            image_status, image_details, image_style = "In progress", "Trivy scan in progress.", "running"
        elif not scan or scan[0] != image:
            image_status, image_details, image_style = "Pending", "Image not checked yet.", "pending"
        elif scan[4]:
            image_status, image_details, image_style = "Error", scan[4], "error"
        else:
            counts = json.loads(scan[2])
            total = sum(counts.values())
            # This badge reports scan completion and lifecycle, not CVE count.
            image_status, image_style = "Scan complete", "ok"
            image_details = f"{total} findings · Critical {counts['CRITICAL']} · High {counts['HIGH']} · Medium {counts['MEDIUM']} · Low {counts['LOW']} · Unknown {counts['UNKNOWN']}"
            if lifecycle and lifecycle[0] == image and lifecycle[1]:
                image_status, image_style = "Out of support", "warning"
                image_details += " · Operating system out of support: the scan may be incomplete."
            elif not lifecycle or lifecycle[0] != image or lifecycle[1] is None:
                image_status, image_style = "Attention", "warning"
                image_details += " · Operating system support undetermined."
        findings_html = ""
        if scan and scan[0] == image and scan[3] and not scan[4]:
            findings = json.loads(scan[3])
            rows = ''.join(f'<li><b>{escape(f["id"])}</b> · {escape(f["severity"])} · {escape(f["package"])} {escape(f["installed"])} · fix: {escape(f["fixed"] or "not specified")}</li>' for f in findings[:100])
            if rows:
                findings_html = f'<details><summary>Vulnerability details (first {min(100, len(findings))})</summary><ul>{rows}</ul></details>'
        if (project["name"], "build") in active:
            build_status, build_style = "In progress", "running"
        elif latest_build and latest_build[0] == "error":
            build_status, build_style = "Error", "error"
        elif latest_build and latest_build[0] == "running":
            build_status, build_style = "Interrupted", "error"
        elif not build:
            build_status, build_style = "Pending", "pending"
        elif stale:
            build_status, build_style = "Update needed", "warning"
        elif project["candidate_configuration_changed"]:
            build_status, build_style = "Configuration changed", "warning"
        elif not remote_commit:
            build_status, build_style = ("Remote state unknown" if is_remote else "Source state unknown"), "pending"
        elif build[0] == "ready":
            build_status, build_style = "OK", "ok"
        elif build[0] == "running":
            build_status, build_style = "Interrupted", "error"
        else:
            build_status, build_style = "Error", "error"
        build_details = latest_build[3] if latest_build and latest_build[0] != "ready" else (build[3] if build else "No build performed.")
        if built_commit:
            build_details += f" Last successful candidate: {'commit' if is_remote else 'source fingerprint'} {built_commit[:12]}."
        if use_saved:
            build_details += " Results from the last successful candidate are retained."
        if stale:
            build_details += " The previous candidate does not include the detected source."
        if stale and scan and image == scan[0]:
            image_details += f" · Previous candidate result (commit {built_commit[:12]})."
        elif is_remote and built_commit and not remote_commit and scan and image == scan[0]:
            image_details += f" · Result for commit {built_commit[:12]}; remote state unknown."
        build_button = f'<form method="post" action="/build"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(project["name"])}"><button>Build the new version</button></form>' if "build" in project else "<small>Configure build in the YAML file.</small>"
        trial = snapshot.get("trial") if use_saved else trials.get(project["name"])
        comparison = ""
        if trial and trial[3] is not None:
            if trial[1] is None:
                comparison = "<p>Comparison unavailable: no successful reference scan.</p>"
            else:
                fixed, added, remaining = compare_findings(json.loads(trial[1]), json.loads(trial[3]))
                comparison = f'<p>Comparison with <code>{escape(trial[0])}</code>: fixed {len(fixed)}, new {len(added)}, remaining {len(remaining)} (CVE/package pairs).</p>'
            if trial[5]:
                comparison += f'<p>{escape(trial[5])}</p>'
            repair = snapshot.get("repair") if use_saved else repairs.get(project["name"])
            if repair and repair[0] == trial[2]:
                comparison += f'<p>Distribution: {escape(repair[2] or "not detected")} · proposal verification: {escape(repair[6])}</p>'
                if repair[3]:
                    comparison += f'<p>Packages: {escape(", ".join(json.loads(repair[3])))}</p>'
                if repair[5]:
                    comparison += f'<p>Verification candidate: <code>{escape(repair[5])}</code></p>'
            if trial[4]:
                comparison += f'<details><summary>Show proposed change — not applied</summary><pre>{escape(trial[4])}</pre></details><p>Applying the change is not yet available.</p>'
        publishing = ""
        if project.get("publish"):
            target = project["publish"]["image"]
            pub = publications.get(name)
            pub_result = f'<p>Last attempt ({escape(pub[2])}) per <code>{escape(pub[0])}</code>: {escape(pub[3])}</p>' if pub else "<p>No publication attempt recorded.</p>"
            cid = candidate_ids.get(name)
            published = bool(pub and pub[2] == "complete" and pub[0] == target and cid and build and cid[0] == build[1] and pub[1] == cid[1])
            if published:
                push_action = '<p><strong class="ok">Already published</strong> This candidate was published to this tag; current registry state is unverified.</p>'
            else:
                push_action = f'<form method="post" action="/publish-preview"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(name)}"><button>Review before push</button> <small>Does not publish: opens a preview only.</small></form>'
            publishing = f'<section><div><b>5 · Push to registry</b></div><p>Destination: <code>{escape(target)}</code></p><p>GHCR visibility is unverified; it may be public or private.</p>{pub_result}{push_action}</section>'
        renovation = renovations.get(name)
        renovation_state = "In progress" if (name, "renovate") in active else ("Interrupted" if renovation and renovation[0] == "running" else {"complete": "Complete", "partial": "Partial", "error": "Error"}.get(renovation[0], "Pending") if renovation else "Pending")
        renovation_details = renovation[2] if renovation else "Analyze the Dockerfile with Renovate without modifying it."
        if renovation and renovation_details == "Analisi parziale: Renovate ha segnalato avvisi o dipendenze non valutate.":
            renovation_details += " Run the check again to see causes and available previews."
        updates_html = ""
        if renovation and renovation[1]:
            updates = json.loads(renovation[1])
            items = ''.join(f'<li>{escape(u["dependency"])}: {escape(u["current"])} → {escape(u["new"] or u["digest"])} ({escape(u["kind"])})' + (f'<details><summary>Show proposed change — not applied</summary><pre>{escape(u["diff"])}</pre></details>' if u.get("diff") else '<p>No preview is available for this proposal: inspect the Dockerfile manually.</p>') + '</li>' for u in updates)
            empty = "No updates suggested for evaluated dependencies; some checks are incomplete." if renovation[0] == "partial" else "No updates suggested for evaluated dependencies."
            updates_html = f'<ul>{items}</ul>' if items else f"<p>{empty}</p>"
        if renovation and renovation[3] and state and not state[3] and renovation[3] != state[0]:
            renovation_details += " Result refers to an earlier source."
        renovate_html = f'<section><div><b>2 · Check dependencies with Renovate</b><strong>{escape(renovation_state)}</strong></div><p style="white-space:pre-line">{escape(renovation_details)}</p>{updates_html}<form method="post" action="/renovate"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(name)}"><button>Check with Renovate</button> <small>Analyzes without modifying files.</small></form></section>' if "build" in project else ""
        source_explanation = "Checks the remote branch without downloading it. Git pull is not yet available: builds clone the branch into a temporary copy." if is_remote else "Checks local files without modifying them."
        source_button = f'<form method="post" action="/source-check"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(name)}"><button>Check source</button></form>'
        has_scannable = bool((candidate_ids.get(name) and latest_build and latest_build[0] == "ready" and candidate_ids[name][0] == latest_build[1]) or project.get("image"))
        scan_button = f'<form method="post" action="/trivy-check"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(name)}"><button>Scan with Trivy</button> <small>Checks the image; does not publish.</small></form>' if has_scannable else "<p>To scan, build a candidate first or configure a public image.</p>"
        cards.append(f'<article><div><h3>{escape(project["name"])}</h3><span>{escape(src["type"])}</span></div><section><div><b>1 · Check source</b><strong class="{style}">{escape(status)}</strong></div><p>{escape(details)}</p><p>{escape(source_explanation)}</p>{source_button}</section>{renovate_html}<section><div><b>3 · Build candidate</b><strong class="{build_style}">{escape(build_status)}</strong></div><p>{escape(build_details)}</p><p>The build downloads or copies the source, builds the image and runs Trivy; it does not publish.</p>{build_button}{comparison}</section><section><div><b>4 · Trivy scan</b><strong class="{image_style}">{escape(image_status)}</strong></div>{f"<p><code>{escape(image)}</code></p>" if image else ""}<p>{escape(image_details)}</p>{findings_html}{scan_button}</section>{publishing}</article>')
    if not cards:
        cards.append('<div class="empty">No projects configured. Add one to the YAML file below.</div>')
    node_html = render_node(active)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    build = core_version.build_info()
    build_note = " · working tree modified" if build["dirty"] else " · working tree clean" if build["dirty"] is False else ""
    build_title = f'Commit {build["revision"]}{build_note}'
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Imageria</title><style>
    *{{box-sizing:border-box}}body{{margin:0;background:#f7f5f0;color:#242b28;font:15px system-ui,sans-serif}}main{{max-width:1080px;margin:auto;padding:42px 24px}}header{{display:flex;align-items:center;justify-content:space-between;gap:12px}}h1{{font-size:30px;margin:0}}h2{{margin:36px 0 15px}}h3{{margin:0}}.sub,p{{color:#5d6b62}}.badge{{background:#e5eee7;color:#285d3b;border-radius:20px;padding:7px 12px;font-size:12px;font-weight:bold}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}}article,.empty,.box{{background:white;border:1px solid #e1e6df;border-radius:12px;padding:20px}}article div{{display:flex;justify-content:space-between;gap:10px}}article span{{color:#77837a;font-size:12px}}article section{{margin-top:20px;border-top:1px solid #e1e6df;padding-top:14px}}article strong{{font-size:12px;border-radius:20px;padding:4px 9px}}.ok{{background:#e5eee7;color:#285d3b}}.warning{{background:#fff0c8;color:#805600}}.error{{background:#fbe2df;color:#9c3129}}.running{{background:#dcecff;color:#20558c}}.pending{{background:#eee;color:#555}}article p{{font-size:13px;overflow-wrap:anywhere}}details{{font-size:12px}}details ul{{padding-left:20px;max-height:250px;overflow:auto}}button{{border:0;background:#285c3e;color:white;border-radius:8px;padding:10px 16px;cursor:pointer}}textarea{{width:100%;min-height:260px;resize:vertical;font:13px monospace;border:1px solid #d6ddd6;border-radius:8px;padding:14px}}.bar{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}}.notice{{padding:14px;background:#fff2d6;border-radius:8px;margin:18px 0}}small{{color:#68756b}}a{{color:#285c3e}}
    .tabs{{display:flex;gap:4px;border-bottom:1px solid #d6ddd6;margin-top:25px}}.tab{{color:#6b786f;background:transparent;border-radius:0;padding:13px 22px;border-bottom:3px solid transparent;font-size:16px;font-weight:600}}.tab[aria-selected="true"]{{color:#285c3e;border-bottom-color:#285c3e}}.tab-panel[hidden]{{display:none}}.stack-list{{display:grid;gap:16px}}.stack{{padding:20px}}.stack .stack-title{{display:flex;align-items:center;margin-bottom:16px}}.stack-title span{{font-size:13px}}.stack .stack-columns{{display:grid;grid-template-columns:26% 32% 42%;padding:0 16px 8px 36px;color:#77837a;font-size:11px;text-transform:uppercase;font-weight:bold}}.service-row{{margin:6px 0;border-radius:8px;font-size:14px;overflow:hidden}}.service-row.ok{{background:#edf5ef}}.service-row.warning{{background:#fff5df}}.service-row.error{{background:#fce9e7}}.service-row.pending{{background:#eff1ef}}.service-row.running{{background:#e8f1fc}}.service-summary{{cursor:pointer;display:grid;grid-template-columns:20px 26% 32% 1fr;gap:0;align-items:center;padding:12px 16px;list-style:none;color:#242b28}}.service-summary::-webkit-details-marker{{display:none}}.service-summary::before{{content:"▸";color:currentColor;font-size:18px}}.service-row[open]>.service-summary::before{{content:"▾"}}.service-name{{font-size:15px;display:flex;flex-direction:column;gap:3px}}.service-name small{{overflow-wrap:anywhere}}.service-image{{overflow-wrap:anywhere;padding-right:10px}}.service-checks{{display:flex;flex-direction:column;gap:4px;color:#405046;font-size:12px}}.service-checks .tag-suggestion{{color:#237a4b;font-weight:750}}.service-checks .lifecycle-alert{{color:#b42318;font-weight:800}}.next-steps .lifecycle-alert{{color:#b42318;font-weight:800}}.stack .service-details{{display:block;border-top:1px solid #dce5dc;background:#fff;padding:14px 20px 20px 36px;overflow-wrap:anywhere}}.stack .service-details p{{font-size:13px}}.stack .service-detail-columns{{display:grid;grid-template-columns:1fr 1fr;gap:24px}}.stack .service-details section{{margin:0;padding:0;border:0}}.service-details h4{{margin:8px 0}}.vulnerabilities{{font-size:13px}}@media(max-width:700px){{.stack .stack-columns{{display:none}}.service-summary{{grid-template-columns:20px 1fr;gap:5px}}.service-image,.service-checks{{grid-column:2}}.stack .service-detail-columns{{grid-template-columns:1fr;gap:8px}}}}
    .stack .next-steps{{display:block;background:#f4f8f3;border:1px solid #dfe9dc;border-radius:8px;padding:12px 16px;margin:12px 0;color:#263c2d}}.next-steps ul{{margin:8px 0;padding-left:20px}}.next-steps li{{margin:4px 0}}.next-steps details,.checks-more{{font-size:13px}}.checks-more>summary{{cursor:pointer;color:#285c3e;font-weight:600;padding:8px 0}}
    .stack{{position:relative}}.stack .stack-title{{display:flex;align-items:center;gap:10px;margin-bottom:16px;cursor:pointer;padding-right:500px;list-style:none}}.stack-title::-webkit-details-marker{{display:none}}.stack-title::before{{content:"▸"}}.stack-toggle[open]>.stack-title::before{{content:"▾"}}.stack-check,.stack-scan,.stack-scan-missing{{position:absolute;top:15px;z-index:1}}.stack-check{{right:20px}}.stack-scan{{right:145px}}.stack-scan-missing{{right:320px}}.stack-check button,.stack-scan button,.stack-scan-missing button{{background:#fff;color:#285c3e;border:1px solid #adc4b3;padding:8px 12px}}.status-dot{{display:inline-block;width:12px;height:12px;min-width:12px;border-radius:50%}}.status-dot.ok{{background:#398b59}}.status-dot.warning{{background:#dca329}}.status-dot.error{{background:#c73c34}}.status-dot.pending{{background:#98a39c}}.status-dot.running{{background:#4286c5}}.service-row{{background:#fff;border:1px solid #e1e6df}}.service-summary{{grid-template-columns:20px 20px 25% 31% 1fr}}.service-image{{display:flex;flex-direction:column;gap:4px}}.cve-pill{{display:inline-block;border-radius:20px;padding:4px 8px;font-size:12px;font-weight:bold}}.cve-label{{font-weight:bold}}.service-details pre{{white-space:pre-wrap;overflow-wrap:anywhere}}@media(max-width:700px){{.service-summary{{grid-template-columns:20px 20px 1fr}}.service-image,.service-checks{{grid-column:3}}.stack .stack-title{{padding-right:500px}}.stack-check button,.stack-scan button,.stack-scan-missing button{{font-size:11px;padding:7px}}.stack-scan{{right:130px}}}}
    .status-legend{{margin-top:24px;padding:16px;background:#fff;border:1px solid #e1e6df;border-radius:10px}}.status-legend h3{{margin:0 0 10px}}.status-legend table{{width:100%;border-collapse:collapse;font-size:13px}}.status-legend th,.status-legend td{{text-align:left;padding:7px;border-top:1px solid #e8ece8;vertical-align:top}}.status-legend th{{white-space:nowrap}}.legend-dot{{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:6px;vertical-align:middle}}.legend-dot.error{{background:#c73c34}}.legend-dot.warning{{background:#dca329}}.legend-dot.pending{{background:#98a39c}}.legend-dot.running{{background:#4286c5}}.legend-dot.ok{{background:#398b59}}.stack[data-status="ok"]{{background:#f3faf4;border-color:#dbeadd}}.stack[data-status="warning"]{{background:#fffaf0;border-color:#f0e5c7}}.stack[data-status="error"]{{background:#fff5f3;border-color:#f0dfda}}.stack[data-status="running"]{{background:#f1f7fd;border-color:#dce9f5}}.stack[data-status="pending"]{{background:#f7f8f6;border-color:#e1e6df}}
    </style><noscript><style>.tabs{{display:none}}.tab-panel[hidden]{{display:block}}</style></noscript></head><body><main><header><div><h1>Imageria</h1><p class="sub">{escape(tr('Your container image workshop'))}</p></div><span class="badge" title="{escape(build_title)}">v{escape(build['version'])}</span></header>
    {f'<div class="notice">{escape(message)}</div>' if message else ''}{f'<div class="notice">Invalid configuration: {escape(config_error)}</div>' if config_error else ''}
    <div id="refresh-error" class="notice" role="alert" hidden></div>
    <nav class="tabs" aria-label="Dashboard sections"><button type="button" class="tab" id="tab-local" aria-controls="panel-local" aria-selected="true">Local</button><button type="button" class="tab" id="tab-remote" aria-controls="panel-remote" aria-selected="false">Remote</button></nav>
    <div class="tab-panel" id="panel-local"><div id="node-grid">{node_html}</div></div>
    <div class="tab-panel" id="panel-remote" hidden>
    <div class="bar"><h2>{escape(tr('Projects'))}</h2><form method="post" action="/check"><input type="hidden" name="csrf" value="{csrf_token()}"><button>{escape(tr('Check all sources and public images'))}</button></form></div><p>This check does not pull, run Renovate, build or push. Use the individual action buttons for those operations.</p><div class="grid" id="project-grid">{''.join(cards)}</div>
    <h2>{escape(tr('Configuration'))}</h2><div class="box"><p>The YAML file is shared with the server. Source directories are under <code>data/projects</code>.</p><form method="post" action="/config"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="revision" value="{digest}"><textarea name="config" spellcheck="false">{escape(raw)}</textarea><div class="bar"><small>Do not put passwords or tokens in this file.</small><button>{escape(tr('Save configuration'))}</button></div></form></div>
    <h2>{escape(tr('GHCR credentials'))}</h2><div class="box"><p>The token is stored in a private file on the server. Use HTTPS or an SSH tunnel: HTTP can expose it.</p><form method="post" action="/credentials"><input type="hidden" name="csrf" value="{csrf_token()}"><p><label>Credential name <input required name="credential" autocomplete="off" placeholder="personal-ghcr"></label></p><p><label>GitHub user <input required name="username" autocomplete="off"></label></p><p><label>Token <input required type="password" name="token" autocomplete="new-password"></label></p><button>{escape(tr('Save credential'))}</button></form></div>
    <p><small>GHCR publication requires confirmation. Private repositories and notifications are not yet available.</small></p></div></main>
    {'''<script>
    history.replaceState(null, "", "/");
    async function waitForCheck() {
      try {
        const response = await fetch('/api/v1/status', {cache: 'no-store'});
        if (!response.ok) throw new Error('status');
        const status = await response.json();
        if (!status.checking) { location.reload(); return; }
      } catch (_) {}
      setTimeout(waitForCheck, 1000);
    }
    setTimeout(waitForCheck, 500);
    </script>''' if watch_check else ''}<script>
    function showTab(name) {{
      for (const tab of ['local', 'remote']) {{
        const selected = tab === name;
        document.getElementById('tab-' + tab).setAttribute('aria-selected', String(selected));
        document.getElementById('panel-' + tab).hidden = !selected;
      }}
      try {{ sessionStorage.setItem('imageria-tab', name); }} catch (_) {{}}
    }}
    let selectedTab = 'local';
    try {{ if (sessionStorage.getItem('imageria-tab') === 'remote') selectedTab = 'remote'; }} catch (_) {{}}
    showTab(selectedTab);
    document.getElementById('tab-local').addEventListener('click', () => showTab('local'));
    document.getElementById('tab-remote').addEventListener('click', () => showTab('remote'));
    let nodeRefreshInFlight = false;
    let lastSnapshot = null;
    let lastProjects = null;
    let pendingProjectRefresh = false;
    async function refreshNodeInventory() {{
      if (nodeRefreshInFlight || document.hidden || !document.getElementById('node-grid')) return;
      nodeRefreshInFlight = true;
      try {{
        const endpoints = [
          {{name: 'local inventory', url: '/api/v1/stacks?details=true&poll=1'}},
          {{name: 'projects', url: '/api/v1/projects?poll=1'}},
          {{name: 'status', url: '/api/v1/status?poll=1'}}
        ];
        const results = await Promise.all(endpoints.map(async endpoint => {{
          try {{
            const response = await fetch(endpoint.url, {{cache: 'no-store'}});
            if (!response.ok) return {{name: endpoint.name, error: `HTTP ${{response.status}}`}};
            try {{ return {{name: endpoint.name, data: await response.json()}}; }}
            catch (_) {{ return {{name: endpoint.name, error: 'invalid JSON'}}; }}
          }} catch (error) {{ return {{name: endpoint.name, error: error?.name || 'request failed'}}; }}
        }}));
        const failures = results.filter(result => result.error).map(result => `${{result.name}}: ${{result.error}}`);
        if (!results[0].error && !Array.isArray(results[0].data?.stacks)) failures.push('local inventory: invalid response');
        if (!results[2].error && !Array.isArray(results[2].data?.active)) failures.push('status: invalid response');
        const inventory = results[0].data, projects = results[1].data, status = results[2].data;
        const errorBox = document.getElementById('refresh-error');
        if (!errorBox) return;
        errorBox.hidden = failures.length === 0;
        errorBox.textContent = failures.length ? `${{dashboardText('Could not refresh results')}}: ${{failures.join(', ')}}. ${{dashboardText('Displayed information may be out of date; retrying automatically.')}}` : '';
        if (!inventory || !Array.isArray(inventory.stacks) || !status || !Array.isArray(status.active)) return;
        const projectSnapshot = JSON.stringify([projects, status, window.dashboardMessages]);
        const current = document.getElementById('project-grid');
        if (projects?.projects && current && (projectSnapshot !== lastProjects || pendingProjectRefresh)) {{
          pendingProjectRefresh = Boolean(current.querySelector('details[open]'));
          if (!pendingProjectRefresh) {{
            const csrf = document.querySelector('form[action="/check"] input[name="csrf"]').value;
            current.innerHTML = renderProjects(projects, status, csrf);
            lastProjects = projectSnapshot;
          }}
        }}
        const snapshot = JSON.stringify([inventory, status, window.dashboardMessages]);
        if (snapshot === lastSnapshot) return;
        const nodeCurrent = document.getElementById('node-grid');
        if (!nodeCurrent) return;
        const nodeNext = document.createElement('div');
        nodeNext.id = 'node-grid';
        const csrf = document.querySelector('form[action="/check"] input[name="csrf"]').value;
        try {{ nodeNext.innerHTML = renderNode(inventory, status, csrf); }}
        catch (error) {{
          console.error('Could not render local inventory', error);
          errorBox.hidden = false;
          errorBox.textContent = `${{dashboardText('Could not display local inventory')}}: ${{error?.name || 'render error'}}. ${{dashboardText('Displayed information may be out of date; retrying automatically.')}}`;
          return;
        }}
        lastSnapshot = snapshot;
        if (nodeNext && nodeCurrent && !nodeNext.isEqualNode(nodeCurrent)) {{
          const scrollX = window.scrollX, scrollY = window.scrollY;
          const active = document.activeElement;
          const focused = active?.closest('details[data-detail]')?.dataset.detail;
          const focusWasInside = Boolean(focused && active?.matches('summary'));
          const open = new Map(Array.from(nodeCurrent.querySelectorAll('details[data-detail]'), d => [d.dataset.detail, d.open]));
          const replacement = nodeNext.cloneNode(true);
          for (const detail of replacement.querySelectorAll('details[data-detail]')) {{
            if (open.has(detail.dataset.detail)) detail.open = open.get(detail.dataset.detail);
          }}
          nodeCurrent.replaceWith(replacement);
          if (focusWasInside) replacement.querySelector(`[data-detail="${{CSS.escape(focused)}}"] > summary`)?.focus({{preventScroll: true}});
          window.scrollTo(scrollX, scrollY);
        }}
      }} catch (error) {{
        console.error('Could not refresh dashboard results', error);
        const errorBox = document.getElementById('refresh-error');
        if (errorBox) {{
          errorBox.hidden = false;
          errorBox.textContent = `${{dashboardText('Could not refresh results')}}: ${{error?.name || 'client error'}}. ${{dashboardText('Displayed information may be out of date; retrying automatically.')}}`;
        }}
      }} finally {{ nodeRefreshInFlight = false; }}
    }}
    setInterval(refreshNodeInventory, 5000);
    </script><script src="/dashboard-node.js" defer></script><script src="/dashboard-projects.js" defer></script><script src="/dashboard-actions.js" defer></script></body></html>'''

