"""Local-node dashboard rendering, independent of HTTP and storage."""
import html
import re
import time


def escape(value):
    return html.escape(str(value), quote=True)


def confirmed_from_updates(renovation):
    """Only a recognized FROM diff establishes the proposed action."""
    return [u for u in renovation.get("updates") or []
            if isinstance(u, dict) and isinstance(u.get("diff"), str)
            and re.search(r"^\+\s*FROM\s+", u["diff"], re.IGNORECASE | re.MULTILINE)]


def node_next_steps(local, registry_state, scan, base, renovation, compose_tag, core_complete=False, origin_unknown=False, candidate=None, compose_files=""):
    """Explain actionable evidence separately from missing checks and CVEs."""
    actions, missing = [], []
    if not local and not origin_unknown and registry_state == "changed":
        actions.append("È disponibile una nuova immagine per questo tag: fai pull e ricrea il servizio, poi ripeti il controllo. Non è ancora noto se risolverà le CVE.")
    if local and base.get("state") == "changed":
        actions.append("Una base usata dalla build è cambiata: valuta una nuova build locale e ricrea il servizio, poi ripeti la scansione. La risoluzione delle CVE non è ancora verificata.")
    if local and confirmed_from_updates(renovation) and base.get("state") == "changed":
        actions.append("Renovate propone un nuovo tag per una base già cambiata nel registry: esamina la proposta, poi valuta una build locale e una nuova scansione.")
    if scan.get("state") == "complete" and scan.get("eosl") is True:
        os_name = ' '.join(filter(None, (scan.get("family"), scan.get("release")))) or "Il sistema operativo"
        actions.append(f"Trivy segnala {os_name} fuori supporto nell'immagine in esecuzione. Questo riguarda la distribuzione contenuta nell'immagine, non verifica il supporto del tag applicativo. Per rientrare nel supporto serve un'immagine con una versione supportata della distribuzione.")
        if local:
            actions.append("Per la build locale, valuta una base supportata nel Dockerfile e verifica una nuova build prima di applicarla.")
    if not local and not origin_unknown and compose_tag.get("updates"):
        updates = compose_tag["updates"]
        if compose_tag.get("scope") == "running":
            actions.append("Renovate propone un tag alternativo partendo dal riferimento in esecuzione. Il Compose non è stato letto: verifica quale file e quale riga aggiornare.")
        else:
            actions.append("Renovate propone un tag diverso nel Compose: esamina la proposta e la compatibilità; se la adotti, aggiorna il file, fai pull e ricrea il servizio.")
        for update in updates:
            actions.append(f"Candidata non applicata: {update.get('old', '')} → {update.get('new', '')}.")
        if candidate:
            if candidate.get("state") == "complete":
                system = ' '.join(filter(None, (candidate.get("family"), candidate.get("release")))) or "Sistema operativo non identificato"
                state = "supportato secondo Trivy" if candidate.get("eosl") is False else "fuori supporto secondo Trivy" if candidate.get("eosl") is True else "con supporto non determinato da Trivy"
                actions.append(f"Verifica della candidata {candidate.get('reference', '')}: {system}, {state}. La scansione riguarda il digest indicato nei dettagli e non verifica la compatibilità con il servizio.")
            else:
                actions.append(f"La candidata {candidate.get('reference', '')} non è stata verificata: {candidate.get('detail', 'ripeti il controllo.')}")
        else:
            actions.append("La candidata non è ancora stata verificata con Trivy: ripeti «Controlla stack».")
    elif scan.get("state") == "complete" and scan.get("eosl") is True and not local:
        actions.append("Non è ancora stata individuata una proposta verificata: premi «Controlla stack» per cercare un tag alternativo.")
    if registry_state == "unknown" and not local:
        missing.append("Il registry non è confrontabile: ripeti «Controlla stack» e, se serve, verifica rete e accesso al registry.")
    if scan.get("state") not in ("complete", "running"):
        missing.append("La scansione Trivy non è disponibile: ripeti «Controlla stack».")
    elif scan.get("state") == "complete" and scan.get("eosl") is None:
        missing.append("Trivy non ha determinato il supporto del sistema operativo: consulta i dettagli.")
    if local and renovation.get("state") in (None, "unknown", "error"):
        missing.append("Altre versioni della base non sono state verificate. Per cercarle, rendi accessibile il Dockerfile e ripeti il controllo.")
    elif local and renovation.get("state") == "partial":
        missing.append("Renovate ha completato solo parte dell'analisi del Dockerfile: consulta i dettagli del controllo.")
    if local and renovation.get("updates") and not confirmed_from_updates(renovation):
        missing.append("Renovate propone modifiche, ma non è stato possibile confermare un cambio nel FROM: verifica i dettagli.")
    if not local and compose_tag.get("state") not in ("complete", "updates", "running"):
        if compose_tag.get("scope") == "running":
            paths = ', '.join(p for p in compose_files.split(',') if p)
            missing.append("Il Compose non è accessibile: la proposta riguarda il riferimento in esecuzione e non identifica una modifica al file." + (" Docker indica: " + paths + "." if paths else "") + " Per individuare la riga da cambiare, rendi accessibile il file Compose e ripeti il controllo.")
        else:
            missing.append("Per cercare altri tag, verifica l'accesso al file Compose e ripeti il controllo; consulta i dettagli se Renovate segnala un'analisi parziale.")
    if local:
        missing.append("Le modifiche ai sorgenti non sono ancora confrontate con la build in esecuzione.")
    if local and base.get("state") not in ("ok", "changed"):
        missing.append("La base effettiva non è verificata: consulta i dettagli della provenienza o degli strati.")
    if local and any(m.get("pinned") for m in base.get("materials") or []):
        missing.append("Una base è fissata a un digest: la disponibilità di versioni successive non è stata verificata dal confronto del digest fissato.")
    if origin_unknown:
        missing.append("Il tipo di sorgente non è accertato: eventuali modifiche ai file di build non sono state controllate.")
    if actions:
        heading = "Puoi intervenire"
    elif registry_state == "running" or scan.get("state") == "running" or compose_tag.get("state") == "running":
        heading = "Controllo in corso"
        actions.append("Attendi il completamento prima di valutare gli interventi.")
    elif core_complete:
        heading = "Nessun aggiornamento rilevato"
        if local:
            actions.append("Le basi registrate risultano attuali. Non è stata individuata una build necessaria nei controlli eseguiti; i rilevamenti Trivy restano disponibili nel riepilogo e nei dettagli.")
        else:
            actions.append("Il tag in esecuzione coincide con il registry. Non è stato individuato un pull necessario nei controlli eseguiti; i risultati CVE sono disponibili nei dettagli.")
    elif missing:
        heading = "Verifica da completare"
        actions.append("Non ci sono abbastanza informazioni per indicare un intervento affidabile.")
    else:
        heading = "Nessun intervento individuato"
        actions.append("I controlli completati non hanno individuato aggiornamenti o vulnerabilità.")
    body = ''.join(f'<li>{escape(action)}</li>' for action in actions)
    more = ''.join(f'<li>{escape(reason)}</li>' for reason in missing)
    notice = '<p>Altre verifiche non sono state completate: il risultato riguarda soltanto i controlli eseguiti.</p>' if missing and core_complete else ''
    return f'<div class="next-steps"><strong>{heading}</strong><ul>{body}</ul>{notice}{f"<details><summary>Come completare i controlli</summary><ul>{more}</ul></details>" if more else ""}</div>'


def render_node(active, run, items, csrf_token):
    running = ("__node__", "inventory") in active
    status = "In corso" if running else ("Interrotto" if run and run[0] == "running" else {"complete": "Completato", "error": "Errore"}.get(run[0], "In attesa") if run else "In attesa")
    detail = (run[1] + " Ultimo stato: " + time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(run[2])) + ".") if run else "Non ancora rilevati. Il controllo è manuale."
    if run and run[0] == "running" and not running:
        detail = "Il controllo precedente è stato interrotto; i risultati potrebbero essere incompleti."
    stacks = {}
    for item in sorted(items, key=lambda x: (x["project"], x["service"], x["name"])):
        registry = item.get("registry") or {}
        scan = item.get("scan") or {}
        source = item.get("source") or {"kind": "unknown"}
        renovation = item.get("renovate") or {"state": "unknown"}
        previous = item.get("previous") or {}
        if not running:
            if registry.get("state") == "running": registry = {"state": "unknown", "detail": "Controllo interrotto."}
            if scan.get("state") == "running": scan = {"state": "error", "detail": "Scansione interrotta."}
        stale_registry = registry.get("version") != 2 and registry.get("state") in ("ok", "changed")
        if stale_registry:
            registry = {"state": "unknown", "detail": "Risultato precedente da ricontrollare: il metodo di confronto è cambiato."}
        registry_state = registry.get("state", "unknown")
        registry_label = {"running": "In corso", "unknown": "Non verificato", "changed": "Novità disponibili", "ok": "Immagine attuale", "not_applicable": "Non applicabile"}.get(registry_state, "Non verificato")
        scan_state = scan.get("state")
        counts = scan.get("counts") or {}
        total = sum(counts.values())
        if scan_state == "running": scan_label = "In corso"
        elif scan_state != "complete": scan_label = "Non verificato"
        elif scan.get("eosl"): scan_label = "Sistema fuori supporto"
        elif counts.get("CRITICAL", 0) or counts.get("HIGH", 0): scan_label = "CVE gravi"
        elif total: scan_label = "CVE rilevate"
        else: scan_label = "Nessuna CVE rilevata"
        local = item.get("actual_origin") == "local" or (source.get("kind") == "local" and item.get("actual_origin") != "remote")
        ren_state = renovation.get("state", "unknown")
        base = item.get("base_digest") or {"state": "unknown"}
        compose_tag = item.get("compose_tag") or {"state": "unknown", "detail": "Controllo non ancora eseguito."}
        if not running and compose_tag.get("state") == "running":
            compose_tag = {"state": "unknown", "detail": "Controllo Renovate interrotto; ripeti la verifica."}
        tag_state = compose_tag.get("state", "unknown")
        tag_updates = compose_tag.get("updates") or []
        # CVE findings are informational; color reflects updates, lifecycle,
        # and whether the essential checks have completed.
        # A confirmed digest comparison is sufficient evidence to report a
        # pull, even when Docker cannot classify the image's build origin.
        digest_change = registry_state == "changed"
        pull_confirmed = digest_change and not stale_registry
        third_party = not local and (item.get("actual_origin") == "remote" or source.get("kind") == "remote" or pull_confirmed)
        origin_unknown = not local and not third_party
        # A Renovate suggestion is actionable only if the running image can be
        # tied to the mounted Dockerfile. Compose describes the current source,
        # but does not prove that it produced the running image.
        from_updates = confirmed_from_updates(renovation) if base.get("state") in ("ok", "changed") else []
        display_from_updates = confirmed_from_updates(renovation)
        # A newer tag is a reviewable suggestion, not proof the current base
        # is unsupported or that an update is required.
        needs_update = ((base.get("state") == "changed") if local else
                        (pull_confirmed or bool(tag_updates)) if third_party else False)
        # An unknown lifecycle cannot be treated as supported. Vulnerability
        # counts do not influence this decision for either type of image.
        lifecycle_checked = scan_state == "complete" and scan.get("eosl") is not None
        core_complete = (lifecycle_checked and base.get("state") == "ok" if local else
                         lifecycle_checked and (third_party or registry_state == "ok"))
        # Runtime builds are not yet compared to the current source tree.
        extra_incomplete = True if local else tag_state not in ("complete", "updates")
        if origin_unknown or (local and any(m.get("pinned") for m in base.get("materials") or [])):
            extra_incomplete = True
        incomplete = not core_complete or extra_incomplete
        if needs_update:
            row_style, overall = "error", "Aggiornamento disponibile"
        elif scan_state == "complete" and scan.get("eosl") is True and (local or third_party):
            row_style, overall = "error", "Sistema fuori supporto"
        elif registry_state == "running" or scan_state == "running" or tag_state == "running" or source.get("kind") == "checking":
            row_style, overall = "running", "In corso"
        elif not core_complete:
            row_style, overall = "pending", "Controlli essenziali incompleti"
        else:
            row_style, overall = "ok", "Regolare"
        if third_party and pull_confirmed:
            row_next = "Disponibile un pull: apri per i dettagli"
        elif local and base.get("state") == "changed":
            row_next = "Base aggiornata: valuta una build locale"
        elif local and display_from_updates:
            row_next = "Tag base più recente proposto: apri per valutarlo"
        elif third_party and tag_updates:
            os_name = ' '.join(filter(None, (scan.get("family"), scan.get("release")))) or "Sistema operativo"
            row_next = f"{os_name} fuori supporto · tag proposto" if scan_state == "complete" and scan.get("eosl") else "Nuovo tag proposto: apri per valutarlo"
        elif (local or third_party) and scan_state == "complete" and scan.get("eosl"):
            os_name = ' '.join(filter(None, (scan.get("family"), scan.get("release")))) or "Sistema operativo"
            row_next = f"{os_name} nell'immagine è fuori supporto"
        elif row_style == "running":
            row_next = "Controllo in corso"
        elif row_style == "pending" and stale_registry:
            row_next = "Risultato precedente: premi Controlla stack"
        elif row_style == "pending":
            row_next = "Verifica da completare: apri per i dettagli"
        else:
            row_next = "Nessun aggiornamento rilevato" + (" · altre verifiche incomplete" if extra_incomplete else "")
        if scan_state == "complete":
            critical = counts.get("CRITICAL", 0)
            other = sum(counts.get(level, 0) for level in ("HIGH", "MEDIUM", "LOW", "UNKNOWN"))
            cve_summary = f'<span class="cve-label">CVE</span> <span class="cve-pill {"error" if critical else "ok"}">{critical} critiche</span> <span class="cve-pill {"warning" if other else "ok"}">{other} altre</span>'
        else:
            cve_summary = f'<span class="cve-pill pending">CVE: {"in corso" if scan_state == "running" else "non verificate"}</span>'
        scan_detail = (f"{total} rilevamenti · Critiche {counts.get('CRITICAL', 0)} · Alte {counts.get('HIGH', 0)} · Medie {counts.get('MEDIUM', 0)} · Basse {counts.get('LOW', 0)} · Sconosciute {counts.get('UNKNOWN', 0)}" if scan_state == "complete" else scan.get("detail", "Scansione in corso."))
        findings = scan.get("findings") or []
        findings_html = "".join(f'<li>{escape(f.get("id", ""))} · {escape(f.get("severity", ""))} · {escape(f.get("package", ""))} {escape(f.get("installed", ""))} · fix: {escape(f.get("fixed") or "non indicato")}</li>' for f in findings)
        previous_html = ''
        if previous:
            old_scan = previous.get("scan") or {}
            previous_html = f'<p>Scansione precedente per la stessa immagine: {escape(old_scan.get("state", "sconosciuto"))}, {sum((old_scan.get("counts") or {}).values())} rilevamenti.</p>'
            old_tag = previous.get("compose_tag") or {}
            if old_tag.get("state") in ("complete", "updates", "partial"):
                old_updates = ''.join(f'<li><code>{escape(u.get("old", ""))}</code> → <code>{escape(u.get("new", ""))}</code></li>' for u in old_tag.get("updates") or [])
                previous_html += f'<p>Renovate Compose precedente: {escape(old_tag.get("state"))}; risultato precedente, non confermato dal nuovo controllo.</p>' + (f'<ul>{old_updates}</ul>' if old_updates else '')
        distro = f'{escape(scan.get("family"))} {escape(scan.get("release"))}' if scan.get("family") else "Non identificato"
        eosl = "Fuori supporto" if scan.get("eosl") is True else "Supportato secondo Trivy" if scan.get("eosl") is False else "Non verificato"
        digests = f'<p>Digest manifest remoto: <code>{escape(registry["remote_manifest"])}</code><br>Digest configurazione remoto: <code>{escape(registry["remote_config"])}</code></p>' if registry.get("remote_manifest") else ''
        cves = f'<details class="vulnerabilities" data-detail="cves-{escape(item["id"])}"><summary>Dettagli CVE (prime {len(findings)})</summary><ul>{findings_html}</ul></details>' if findings else ''
        version = f'{escape(item.get("os") or "?")}/{escape(item.get("arch") or "?")}' + (f'/{escape(item["variant"])}' if item.get("variant") else '')
        origin = (("Build locale confermata da Docker" if item.get("actual_origin") == "local" else "Configurata per build locale") if local else
                  "Immagine scaricata · Docker" if item.get("actual_origin") == "remote" else
                  "Tag confrontato con il registry" if registry_state == "ok" else
                  "Configurata con image" if source.get("kind") == "remote" else "Tipo di sorgente non accertato")
        if local:
            ren_label = {"ok": "Nessun aggiornamento proposto", "updates": "Aggiornamento proposto", "partial": "Analisi parziale", "running": "In corso"}.get(ren_state, "Non verificato")
            proposals = renovation.get("updates") or []
            proposed = ''.join(f'<li>{escape(u.get("dependency", ""))}: {escape(u.get("current", ""))} → {escape(u.get("new") or u.get("digest", ""))}' + (f'<pre>{escape(u["diff"])}</pre>' if u.get("diff") else '') + '</li>' for u in proposals)
            warnings = ''.join(f'<li>{escape(w)}</li>' for w in renovation.get("warnings") or [])
            updates_html = f'<ul>{proposed}</ul>' if proposed else ''
            if warnings: updates_html += f'<p>Verifiche incomplete:</p><ul>{warnings}</ul>'
            base_label = {"ok": "Provenienza disponibile · basi attuali", "changed": "Provenienza disponibile · aggiornamento", "probable": "Base probabile", "unknown": "Non identificabile o non verificato"}.get(base.get("state"), "Non verificato")
            base_items = ''.join(f'<li><code>{escape(m.get("reference", ""))}</code> · {escape({"ok": "digest invariato", "changed": "nuovo digest disponibile", "unknown": "confronto non verificato"}.get(m.get("state"), "non verificato"))} · digest registrato <code>{escape(m.get("recorded_digest", ""))}</code>{" · riferimento fissato a digest" if m.get("pinned") else ""}{f" · {escape(m.get('detail'))}" if m.get("detail") else ""}</li>' for m in base.get("materials") or [])
            candidate_items = ''.join(f'<li>{escape(", ".join(c.get("tags", [])))} · {int(c.get("layers", 0))} strati iniziali coincidenti</li>' for c in base.get("candidates") or [])
            base_list = f'<ul>{base_items or candidate_items}</ul>' if base_items or candidate_items else ''
            if base.get("incomplete"): base_list += '<p>La provenienza contiene dati non valutati: controllo parziale.</p>'
            registry_html = f'<section><h4>Versioni dei FROM · Renovate</h4><p><b>{escape(ren_label)}</b>. {escape(renovation.get("detail", "Analisi del Dockerfile senza modifiche."))}</p>{updates_html}<h4>Basi usate nella build · Docker / Skopeo</h4><p><b>{escape(base_label)}.</b> {escape(base.get("detail", "Provenienza della build non disponibile."))}</p>{base_list}<p>Compose prevede una build locale: nessun registry di destinazione richiesto.</p></section>'

        else:
            tag_label = {"complete": "Nessun aggiornamento proposto", "updates": "Aggiornamento proposto", "partial": "Analisi parziale", "running": "In corso", "unknown": "Non verificato"}.get(tag_state, "Non verificato")
            tag_items = ''.join(f'<li><code>{escape(u.get("old", ""))}</code> → <code>{escape(u.get("new", ""))}</code> ({escape(u.get("kind") or "aggiornamento")})</li>' for u in tag_updates)
            tag_warnings = ''.join(f'<li>{escape(w)}</li>' for w in compose_tag.get("warnings") or [])
            tag_file = f'<p>File: <code>{escape(compose_tag["file"])}</code> · riferimento configurato: <code>{escape(compose_tag.get("configured", ""))}</code></p>' if compose_tag.get("file") else ''
            tag_caption = "Tag candidati dall'immagine in esecuzione — file Compose non verificato:" if compose_tag.get("scope") == "running" else "Modifiche proposte — non applicate:"
            tag_proposals = f'<p>{escape(tag_caption)}</p><ul>{tag_items}</ul>' if tag_items else ''
            tag_warnings_html = f'<p>Verifiche incomplete:</p><ul>{tag_warnings}</ul>' if tag_warnings else ''
            tag_detail = compose_tag.get("detail") or ("Renovate analizza solo i riferimenti alle immagini; nessun file viene modificato." if tag_state != "running" else "Analisi in corso.")
            registry_html = f'<section><h4>Tag nel registry · Skopeo</h4><p><b>{escape(registry_label)}</b> · {escape(registry.get("detail", "Controllo in corso."))}</p>{digests}<h4>Nuove versioni del tag · Renovate</h4><p><b>{escape(tag_label)}.</b> {escape(tag_detail)}</p>{tag_file}{tag_proposals}{tag_warnings_html}{f"<p>{escape(source.get('detail'))}</p>" if source.get("detail") else ""}</section>'
        candidate = item.get("candidate_check") or {}
        candidate_details = (f'<p>Digest della candidata verificata: <code>{escape(candidate.get("digest", ""))}</code> · piattaforma: {escape(candidate.get("platform", ""))}. Una scansione non verifica compatibilità o comportamento del servizio.</p>' if candidate.get("state") == "complete" else '')
        row = f'''<details class="service-row" data-detail="service-{escape(item["id"])}"><summary class="service-summary"><span class="status-dot {row_style}" title="{overall}" aria-label="{overall}"></span><span class="service-name"><b>{escape(item["service"])}</b><small>{escape(item["name"])}</small></span><span class="service-image"><code>{escape(item["reference"])}</code><small>{origin}</small></span><span class="service-checks">{f"<span>{cve_summary}</span>" if cve_summary else ""}<span>{escape(row_next)}</span></span></summary><div class="service-details"><p><b>Immagine in esecuzione:</b> <code>{escape(item["reference"])}</code><br><b>ID:</b> <code>{escape(item["image_id"])}</code><br><b>Piattaforma:</b> {version}<br><b>Ultimo controllo:</b> {escape(time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(item["checked"])) if item.get("checked") else "Non disponibile")}</p>{node_next_steps(local, registry_state, scan, base, renovation, compose_tag, core_complete, origin_unknown, item.get("candidate_check"), item.get("compose_files") or "")}<details class="checks-more" data-detail="checks-{escape(item["id"])}"><summary>Risultati dei controlli e dettagli tecnici</summary><div class="service-detail-columns">{registry_html}<section><h4>Immagine in esecuzione · Trivy</h4><p><b>{escape(scan_label)}</b> · {escape(scan_detail)}</p><p><b>Sistema:</b> {distro} · {eosl}</p>{cves}</section></div>{candidate_details}{previous_html}</details></div></details>'''
        stacks.setdefault(item["project"], []).append((row, row_style))
    groups = []
    priority = {"error": 4, "warning": 3, "running": 2, "pending": 1, "ok": 0}
    for name, rows in stacks.items():
        label = "servizio" if len(rows) == 1 else "servizi"
        group_style = max((style for _, style in rows), key=lambda style: priority[style])
        groups.append(f'<article class="stack" data-status="{group_style}"><form class="stack-check" method="post" action="/node-check"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="stack" value="{escape(name)}"><button>Controlla stack</button></form><details class="stack-toggle" data-detail="stack-{escape(name)}"{' open' if group_style != "ok" else ''}><summary class="stack-title"><span class="status-dot {group_style}"></span><h3>{escape(name)}</h3><span>{len(rows)} {label}</span></summary><div class="stack-columns" aria-hidden="true"><span>Servizio</span><span>Immagine e origine</span><span>Situazione</span></div>{"".join(row for row, _ in rows)}</details></article>')
    content = "".join(groups) if groups else '<div class="empty">Inventario non disponibile oppure nessun container Compose rilevato.</div>'
    return f'<div class="bar"><h2>Stack Compose sul nodo locale</h2><form method="post" action="/node-check"><input type="hidden" name="csrf" value="{csrf_token()}"><button>Controlla tutti gli stack</button></form></div><p>Stato: <strong>{escape(status)}</strong> · {escape(detail)} Il controllo non esegue pull, aggiornamenti o riavvii. I registry sono consultati senza credenziali.</p><p><small>I bollini indicano aggiornamenti e fine supporto; le etichette CVE indicano la gravità ma non cambiano il bollino. Le verifiche mancanti sono indicate separatamente. I conteggi Trivy possono includere la stessa CVE su più pacchetti.</small></p><div class="stack-list">{content}</div><section class="status-legend"><h3>Come leggere i bollini</h3><table><tbody><tr><th><span class="legend-dot error"></span> Rosso</th><td>Aggiornamento necessario: pull disponibile, base cambiata o sistema operativo fuori supporto.</td></tr><tr><th><span class="legend-dot warning"></span> Giallo</th><td>Rischio o condizione da valutare segnalata dal controllo, senza aggiornamento confermato.</td></tr><tr><th><span class="legend-dot pending"></span> Grigio</th><td>Verifiche essenziali incomplete o supporto del sistema non determinato.</td></tr><tr><th><span class="legend-dot running"></span> Blu</th><td>Controllo in corso.</td></tr><tr><th><span class="legend-dot ok"></span> Verde</th><td>Controlli essenziali completati: nessun aggiornamento necessario rilevato e sistema supportato.</td></tr></tbody></table><p><small>Il numero di CVE resta visibile nelle righe, ma non determina il bollino. Il colore dello stack segue il servizio con lo stato più urgente.</small></p></section>'

