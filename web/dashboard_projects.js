/* Render project cards from the public API. The server-rendered cards remain
   available as a fallback until the first successful API response. */
function renderProjects(model, status, csrf) {
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const formatMarkup = (message, values, codeKeys = []) => {
    const template = dashboardTemplate(message);
    let result = '', offset = 0;
    for (const match of template.matchAll(/\{([a-z_]+)\}/g)) {
      result += esc(template.slice(offset, match.index));
      const value = esc(values[match[1]] ?? '');
      result += codeKeys.includes(match[1]) ? `<code>${value}</code>` : value;
      offset = match.index + match[0].length;
    }
    return result + esc(template.slice(offset));
  };
  const active = (name, kind) => status.active.some(item => item.target === name && item.operation === kind);
  const short = value => String(value || '').slice(0, 12);
  const form = (action, name, label, note = '') => `<form method="post" action="${action}"><input type="hidden" name="csrf" value="${esc(csrf)}"><input type="hidden" name="name" value="${esc(name)}"><button>${esc(dashboardText(label))}</button>${note ? ' <small>' + esc(dashboardText(note)) + '</small>' : ''}</form>`;
  const card = p => {
    const cfg = p.configuration, name = p.name, state = p.source_check, latest = p.build;
    const saved = p.last_success?.details, useSaved = saved?.build && saved?.scan && latest && latest.state !== 'ready';
    const build = useSaved ? saved.build : latest, scan = useSaved ? saved.scan : p.image_check;
    const life = useSaved ? saved.lifecycle : p.lifecycle, remote = cfg.source_type === 'git_remote';
    const built = build?.state === 'ready' ? build.source_revision : null;
    const current = state && !state.error ? state.fingerprint : null;
    const stale = Boolean(current && built && current !== built);
    let sourceStatus, sourceDetail, sourceStyle;
    if (active(name, 'source')) [sourceStatus, sourceDetail, sourceStyle] = ['In progress', dashboardText('Source check in progress'), 'running'];
    else if (!state) [sourceStatus, sourceDetail, sourceStyle] = ['Pending', dashboardText('Not checked yet'), 'pending'];
    else if (state.error) [sourceStatus, sourceDetail, sourceStyle] = ['Error', dashboardFormat('{diagnostic} Remote state unknown.', {diagnostic: state.error}), 'error'];
    else if (!built && cfg.build_configured) [sourceStatus, sourceDetail, sourceStyle] = ['Build needed', dashboardFormat('{label}: {revision} · no candidate available.', {label: dashboardText(remote ? 'Remote commit' : 'Source fingerprint'), revision: short(state.fingerprint)}), 'warning'];
    else if (stale) [sourceStatus, sourceDetail, sourceStyle] = ['Changes available', dashboardFormat('{label}: {revision} · last candidate: {candidate}. A new build is needed.', {label: dashboardText(remote ? 'Remote commit' : 'Source fingerprint'), revision: short(current), candidate: short(built)}), 'warning'];
    else if (built) [sourceStatus, sourceDetail, sourceStyle] = ['OK', dashboardFormat('{label} and last candidate: {revision}', {label: dashboardText(remote ? 'Remote commit' : 'Source'), revision: short(current)}), 'ok'];
    else if (state.previous && state.fingerprint !== state.previous) [sourceStatus, sourceDetail, sourceStyle] = ['Attention', dashboardFormat('Changes detected: {revision} · initial baseline: {baseline}', {revision: short(state.fingerprint), baseline: short(state.previous)}), 'warning'];
    else [sourceStatus, sourceDetail, sourceStyle] = ['OK', dashboardFormat('No changes · baseline: {baseline}', {baseline: short(state.fingerprint)}), 'ok'];
    const image = build?.image && scan?.image === build.image ? build.image : cfg.image;
    let imageStatus, imageDetail, imageStyle;
    if (!image) [imageStatus, imageDetail, imageStyle] = ['Not configured', dashboardText('Add image to the YAML file.'), 'pending'];
    else if (active(name, 'image')) [imageStatus, imageDetail, imageStyle] = ['In progress', dashboardText('Trivy scan in progress.'), 'running'];
    else if (!scan || scan.image !== image) [imageStatus, imageDetail, imageStyle] = ['Pending', dashboardText('Image not checked yet.'), 'pending'];
    else if (scan.error) [imageStatus, imageDetail, imageStyle] = ['Error', scan.error, 'error'];
    else if (!scan.counts) [imageStatus, imageDetail, imageStyle] = ['Attention', dashboardText('Scan results are unavailable.'), 'warning'];
    else {
      const c = scan.counts, total = Object.values(c).reduce((a, b) => a + b, 0);
      imageStatus = 'Scan complete'; imageStyle = 'ok';
      imageDetail = dashboardFormat('{total} findings · Critical {critical} · High {high} · Medium {medium} · Low {low} · Unknown {unknown}', {total, critical: c.CRITICAL || 0, high: c.HIGH || 0, medium: c.MEDIUM || 0, low: c.LOW || 0, unknown: c.UNKNOWN || 0});
      if (life?.image === image && life.end_of_support) { imageStatus = 'Out of support'; imageStyle = 'warning'; imageDetail += dashboardText(' · Operating system out of support: the scan may be incomplete.'); }
      else if (!life || life.image !== image || life.end_of_support == null) { imageStatus = 'Attention'; imageStyle = 'warning'; imageDetail += dashboardText(' · Operating system support undetermined.'); }
    }
    if (stale && scan?.image === image) imageDetail += dashboardFormat(' · Previous candidate result (commit {revision}).', {revision: short(built)});
    else if (remote && built && !current && scan?.image === image) imageDetail += dashboardFormat(' · Result for commit {revision}; remote state unknown.', {revision: short(built)});
    const findings = scan?.image === image && !scan.error ? scan.findings : null;
    const findingsHtml = findings?.length ? `<details><summary>${esc(dashboardFormat('Vulnerability details (first {count})', {count: Math.min(100, findings.length)}))}</summary><ul>${findings.slice(0, 100).map(f => `<li><b>${esc(f.id)}</b> · ${esc(f.severity)} · ${esc(f.package)} ${esc(f.installed)} · ${esc(dashboardText('fix'))}: ${esc(f.fixed || dashboardText('not specified'))}</li>`).join('')}</ul></details>` : '';
    let buildStatus, buildStyle;
    if (active(name, 'build')) [buildStatus, buildStyle] = ['In progress', 'running'];
    else if (latest?.state === 'error') [buildStatus, buildStyle] = ['Error', 'error'];
    else if (latest?.state === 'running') [buildStatus, buildStyle] = ['Interrupted', 'error'];
    else if (!build) [buildStatus, buildStyle] = ['Pending', 'pending'];
    else if (stale) [buildStatus, buildStyle] = ['Update needed', 'warning'];
    else if (cfg.candidate_configuration_changed) [buildStatus, buildStyle] = ['Configuration changed', 'warning'];
    else if (!current) [buildStatus, buildStyle] = [remote ? 'Remote state unknown' : 'Source state unknown', 'pending'];
    else if (build.state === 'ready') [buildStatus, buildStyle] = ['OK', 'ok'];
    else [buildStatus, buildStyle] = [build.state === 'running' ? 'Interrupted' : 'Error', 'error'];
    let buildDetail = (latest && latest.state !== 'ready' ? latest.details : build?.details) || dashboardText('No build performed.');
    if (built) buildDetail += dashboardFormat(' Last successful candidate: {kind} {revision}.', {kind: dashboardText(remote ? 'commit' : 'source fingerprint'), revision: short(built)});
    if (useSaved) buildDetail += dashboardText(' Results from the last successful candidate are retained.');
    if (stale) buildDetail += dashboardText(' The previous candidate does not include the detected source.');
    const trial = useSaved ? saved.trial : p.comparison, repair = useSaved ? saved.repair : p.repair;
    let comparison = '';
    if (trial?.candidate_findings != null) {
      if (trial.baseline_findings == null) comparison = `<p>${esc(dashboardText('Comparison unavailable: no successful reference scan.'))}</p>`;
      else {
        const keys = list => new Set(list.map(f => JSON.stringify([f.id || '', f.package || ''])));
        const before = keys(trial.baseline_findings), after = keys(trial.candidate_findings);
        const fixed = [...before].filter(k => !after.has(k)).length, added = [...after].filter(k => !before.has(k)).length;
        comparison = `<p>${formatMarkup('Comparison with {image}: fixed {fixed}, new {added}, remaining {remaining} (CVE/package pairs).', {image: trial.baseline_image, fixed, added, remaining: before.size - fixed}, ['image'])}</p>`;
      }
      if (trial.reason) comparison += `<p>${esc(trial.reason)}</p>`;
      if (repair && repair.reference_image === trial.candidate_image) {
        comparison += `<p>${esc(dashboardFormat('Distribution: {distribution} · proposal verification: {state}', {distribution: repair.distribution || dashboardText('not detected'), state: repair.state}))}</p>`;
        if (repair.packages) comparison += `<p>${esc(dashboardFormat('Packages: {packages}', {packages: repair.packages.join(', ')}))}</p>`;
        if (repair.image) comparison += `<p>${formatMarkup('Verification candidate: {image}', {image: repair.image}, ['image'])}</p>`;
      }
      if (trial.proposal) comparison += `<details><summary>${esc(dashboardText('Show proposed change — not applied'))}</summary><pre>${esc(trial.proposal)}</pre></details><p>${esc(dashboardText('Applying the change is not yet available.'))}</p>`;
    }
    const ren = p.renovate;
    let renState = active(name, 'renovate') ? 'In progress' : ren?.state === 'running' ? 'Interrupted' : ({complete:'Complete',partial:'Partial',error:'Error'}[ren?.state] || 'Pending');
    let renDetail = ren?.details || dashboardText('Analyze the Dockerfile with Renovate without modifying it.');
    if (renDetail === 'Analisi parziale: Renovate ha segnalato avvisi o dipendenze non valutate.') renDetail += dashboardText(' Run the check again to see causes and available previews.');
    if (ren?.revision && current && ren.revision !== current) renDetail += dashboardText(' Result refers to an earlier source.');
    let updates = '';
    if (ren?.updates) updates = ren.updates.length ? `<ul>${ren.updates.map(u => `<li>${esc(u.dependency)}: ${esc(u.current)} → ${esc(u.new || u.digest)} (${esc(u.kind)})${u.diff ? `<details><summary>${esc(dashboardText('Show proposed change — not applied'))}</summary><pre>${esc(u.diff)}</pre></details>` : `<p>${esc(dashboardText('No preview is available for this proposal: inspect the Dockerfile manually.'))}</p>`}</li>`).join('')}</ul>` : `<p>${esc(dashboardText(ren.state === 'partial' ? 'No updates suggested for evaluated dependencies; some checks are incomplete.' : 'No updates suggested for evaluated dependencies.'))}</p>`;
    const renovate = cfg.build_configured ? `<section><div><b>${esc(dashboardText('2 · Check dependencies with Renovate'))}</b><strong>${esc(dashboardText(renState))}</strong></div><p style="white-space:pre-line">${esc(renDetail)}</p>${updates}${form('/renovate', name, 'Check with Renovate', 'Analyzes without modifying files.')}</section>` : '';
    let publishing = '';
    if (cfg.publication_destination) {
      const target = cfg.publication_destination, pub = p.publication, cid = p.candidate;
      const published = pub?.state === 'complete' && pub.image === target && cid && build && cid.image === build.image && pub.image_id === cid.image_id;
      const last = pub ? `<p>${formatMarkup('Last attempt ({state}) per {image}: {details}', {state: pub.state, image: pub.image, details: pub.details}, ['image'])}</p>` : `<p>${esc(dashboardText('No publication attempt recorded.'))}</p>`;
      const action = published ? `<p><strong class="ok">${esc(dashboardText('Already published'))}</strong> ${esc(dashboardText('This candidate was published to this tag; current registry state is unverified.'))}</p>` : form('/publish-preview', name, 'Review before push', 'Does not publish: opens a preview only.');
      publishing = `<section><div><b>${esc(dashboardText('5 · Push to registry'))}</b></div><p>${esc(dashboardText('Destination'))}: <code>${esc(target)}</code></p><p>${esc(dashboardText('GHCR visibility is unverified; it may be public or private.'))}</p>${last}${action}</section>`;
    }
    const scannable = (p.candidate && latest?.state === 'ready' && p.candidate.image === latest.image) || cfg.image;
    return `<article><div><h3>${esc(name)}</h3><span>${esc(cfg.source_type)}</span></div><section><div><b>${esc(dashboardText('1 · Check source'))}</b><strong class="${sourceStyle}">${esc(dashboardText(sourceStatus))}</strong></div><p>${esc(sourceDetail)}</p><p>${esc(remote ? dashboardText('Checks the remote branch without downloading it. Git pull is not yet available: builds clone the branch into a temporary copy.') : dashboardText('Checks local files without modifying them.'))}</p>${form('/source-check', name, 'Check source')}</section>${renovate}<section><div><b>${esc(dashboardText('3 · Build candidate'))}</b><strong class="${buildStyle}">${esc(dashboardText(buildStatus))}</strong></div><p>${esc(buildDetail)}</p><p>${esc(dashboardText('The build downloads or copies the source, builds the image and runs Trivy; it does not publish.'))}</p>${cfg.build_configured ? form('/build', name, 'Build the new version') : `<small>${esc(dashboardText('Configure build in the YAML file.'))}</small>`}${comparison}</section><section><div><b>${esc(dashboardText('4 · Trivy scan'))}</b><strong class="${imageStyle}">${esc(dashboardText(imageStatus))}</strong></div>${image ? `<p><code>${esc(image)}</code></p>` : ''}<p>${esc(imageDetail)}</p>${findingsHtml}${scannable ? form('/trivy-check', name, 'Scan with Trivy', 'Checks the image; does not publish.') : `<p>${esc(dashboardText('To scan, build a candidate first or configure a public image.'))}</p>`}</section>${publishing}</article>`;
  };
  return model.projects.length ? model.projects.map(card).join('') : `<div class="empty">${esc(dashboardText('No projects configured. Add one to the YAML file below.'))}</div>`;
}
