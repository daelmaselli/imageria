"""Publication confirmation page; no publication side effects."""
import html


def escape(value):
    return html.escape(str(value), quote=True)


def render(ticket, project, candidate, csrf):
    counts = candidate["counts"]
    lifecycle = "Sistema operativo fuori supporto; la scansione potrebbe essere incompleta." if candidate["eosl"] else ("Supporto del sistema operativo non determinato." if candidate["eosl"] is None else "Sistema operativo rilevato come supportato da Trivy.")
    high_risk = bool(candidate["eosl"] or counts.get("HIGH", 0) or counts.get("CRITICAL", 0))
    risk_color = "#ffe2df" if high_risk else "#fff3d4"
    body = f'''<!doctype html><html lang="it"><meta charset="utf-8"><title>Conferma pubblicazione</title><body style="font:16px system-ui;max-width:760px;margin:3rem auto;padding:0 1rem"><h1>Prima della pubblicazione</h1><p><strong>Non è stato ancora pubblicato nulla.</strong></p><p>Progetto: <b>{escape(project['name'])}</b></p><p>Destinazione: <b>{escape(project['publish']['image'])}</b></p><p>Immagine scansionata: <code>{escape(candidate['image'])}</code></p><p>Identificativo: <code>{escape(candidate['image_id'])}</code></p><p>Sorgente: <code>{escape(candidate['revision'])}</code></p><div style="background:{risk_color};border-left:6px solid {'#aa2921' if high_risk else '#a16d00'};padding:1rem"><strong>Risultato Trivy</strong><p>Critiche: {counts.get('CRITICAL', 0)} · Alte: {counts.get('HIGH', 0)} · Medie: {counts.get('MEDIUM', 0)} · Basse: {counts.get('LOW', 0)} · Sconosciute: {counts.get('UNKNOWN', 0)}</p><p><strong>{escape(lifecycle)}</strong></p></div><p><strong>Visibilità GHCR non verificata:</strong> il pacchetto potrebbe essere pubblico o privato. Verifica le impostazioni su GitHub prima di continuare. La push può aggiornare il tag remoto.</p><form method="post" action="/publish"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="ticket" value="{escape(ticket)}"><p><label><input type="checkbox" name="visibility_confirmed" value="yes" required> Ho verificato la visibilità del pacchetto e desidero continuare.</label></p><button type="submit">Pubblica ora su GHCR</button> <a href="/">Annulla</a></form><script src="/dashboard-actions.js" defer></script></body></html>'''.encode()
    return body

