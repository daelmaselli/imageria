"""Publication confirmation page; no publication side effects."""
import html


def escape(value):
    return html.escape(str(value), quote=True)


def render(ticket, project, candidate, csrf):
    counts = candidate["counts"]
    lifecycle = "The operating system is out of support; the scan may be incomplete." if candidate["eosl"] else ("Operating system support could not be determined." if candidate["eosl"] is None else "The operating system is supported according to Trivy.")
    high_risk = bool(candidate["eosl"] or counts.get("HIGH", 0) or counts.get("CRITICAL", 0))
    risk_color = "#ffe2df" if high_risk else "#fff3d4"
    body = f'''<!doctype html><html lang="en"><meta charset="utf-8"><title>Confirm publication</title><body style="font:16px system-ui;max-width:760px;margin:3rem auto;padding:0 1rem"><h1>Before publication</h1><p><strong>Nothing has been published yet.</strong></p><p>Project: <b>{escape(project['name'])}</b></p><p>Destination: <b>{escape(project['publish']['image'])}</b></p><p>Scanned image: <code>{escape(candidate['image'])}</code></p><p>Image ID: <code>{escape(candidate['image_id'])}</code></p><p>Source revision: <code>{escape(candidate['revision'])}</code></p><div style="background:{risk_color};border-left:6px solid {'#aa2921' if high_risk else '#a16d00'};padding:1rem"><strong>Trivy results</strong><p>Critical: {counts.get('CRITICAL', 0)} · High: {counts.get('HIGH', 0)} · Medium: {counts.get('MEDIUM', 0)} · Low: {counts.get('LOW', 0)} · Unknown: {counts.get('UNKNOWN', 0)}</p><p><strong>{escape(lifecycle)}</strong></p></div><p><strong>GHCR visibility is not verified:</strong> the package may be public or private. Check its GitHub settings before continuing. Publishing can update the remote tag.</p><form method="post" action="/publish"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="ticket" value="{escape(ticket)}"><p><label><input type="checkbox" name="visibility_confirmed" value="yes" required> I checked the package visibility and want to continue.</label></p><button type="submit">Publish to GHCR</button> <a href="/">Cancel</a></form><script src="/dashboard-actions.js" defer></script></body></html>'''.encode()
    return body

