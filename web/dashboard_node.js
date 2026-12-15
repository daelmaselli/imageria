/* Render the local inventory from the detailed public API. */
function renderNode(model, status, csrf, dockerUsage) {
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const sum = counts => Object.values(counts || {}).reduce((a, n) => a + n, 0);
  const list = values => values.length ? `<ul>${values.map(v => `<li>${esc(v)}</li>`).join('')}</ul>` : '';
  const notificationActions = Array.isArray(window.dashboardCurrentActions) ? window.dashboardCurrentActions : [];
  const formatBytes = value => {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return dashboardText('Not reported');
    if (value < 1000) return `${value} B`;
    const units = ['kB', 'MB', 'GB', 'TB'];
    let amount = value, unit = -1;
    do { amount /= 1000; unit += 1; } while (amount >= 1000 && unit < units.length - 1);
    return `${amount.toFixed(amount < 10 ? 1 : 0)} ${units[unit]}`;
  };
  function imageSize(imageId) {
    const sizes = dockerUsage?.image_sizes;
    if (!sizes || typeof sizes !== 'object' || typeof imageId !== 'string') return null;
    const normalized = value => String(value || '').toLowerCase().replace(/^sha256:/, '');
    const wanted = normalized(imageId);
    if (!wanted) return null;
    const entries = Object.entries(sizes);
    const exact = entries.find(([id]) => normalized(id) === wanted);
    const matches = exact ? [exact] : entries.filter(([id]) => {
      const candidate = normalized(id);
      return candidate && (candidate.startsWith(wanted) || wanted.startsWith(candidate));
    });
    if (matches.length !== 1) return null;
    return matches[0][1];
  }
  function reclaimableSummary(report) {
    const categories = report?.state === 'complete' && Array.isArray(report.categories) ? report.categories : [];
    const known = categories.filter(category => typeof category.reclaimable_bytes === 'number' && Number.isFinite(category.reclaimable_bytes) && category.reclaimable_bytes >= 0);
    return {bytes: known.reduce((total, category) => total + category.reclaimable_bytes, 0), known: known.length, missing: categories.length - known.length};
  }
  const reclaimableWarningThreshold = 1024 * 1024 * 1024;
  function dockerUsagePanel(report) {
    if (report?.state === 'loading') {
      return `<details class="docker-usage" data-detail="docker-usage"><summary><strong>${esc(dashboardText('Docker disk usage'))}</strong><span>${esc(dashboardText('Loading Docker disk-usage details…'))}</span></summary></details>`;
    }
    if (!report || report.state !== 'complete' || !Array.isArray(report.categories)) {
      return `<details class="docker-usage" data-detail="docker-usage"><summary><strong>${esc(dashboardText('Docker disk usage'))}</strong><span>${esc(dashboardText('Disk-usage details unavailable'))}</span></summary><p>${esc(dashboardText('Docker could not provide disk-usage details. Check Docker access and retry.'))}</p></details>`;
    }
    const categories = report.categories;
    const sumReported = key => categories.length && categories.every(category => typeof category[key] === 'number' && Number.isFinite(category[key]) && category[key] >= 0)
      ? categories.reduce((total, category) => total + category[key], 0) : null;
    const totalBytes = sumReported('total_bytes');
    const reclaimable = reclaimableSummary(report);
    const details = categories.map(category => {
      const showShared = category.name === 'Images';
      const objects = (category.objects || []).map(object => `<tr><td>${esc(object.name || object.id || dashboardText('Unidentified'))}</td><td>${esc(object.active === true ? dashboardText('In use') : object.active === false ? dashboardText('Not in use') : dashboardText('Use unknown'))}</td><td>${esc(formatBytes(object.size_bytes))}</td>${showShared ? `<td>${esc(formatBytes(object.shared_bytes))}</td>` : ''}</tr>`).join('');
      const objectTable = objects ? `<table><thead><tr><th>${esc(dashboardText('Object'))}</th><th>${esc(dashboardText('Use'))}</th><th>${esc(dashboardText('Reported size'))}</th>${showShared ? `<th>${esc(dashboardText('Shared size'))}</th>` : ''}</tr></thead><tbody>${objects}</tbody></table>` : `<p>${esc(dashboardText('No object details reported.'))}</p>`;
      const truncated = category.objects_truncated ? `<p>${esc(dashboardText('Showing the 50 largest objects.'))}</p>` : '';
      const estimated = category.estimate ? ` <small>${esc(dashboardText('Totals estimated from an older Docker API response.'))}</small>` : '';
      const count = category.active_count == null || category.total_count == null ? dashboardText('Object count unavailable') : dashboardFormat('{active} / {total} in use', {active: category.active_count, total: category.total_count});
      return `<details class="docker-usage-category" data-detail="docker-usage-${esc(category.name.toLowerCase().replace(/\s+/g, '-'))}"><summary><strong>${esc(dashboardText(category.name))}</strong><span>${esc(formatBytes(category.total_bytes))}</span><small>${esc(dashboardFormat('{amount} reclaimable', {amount: formatBytes(category.reclaimable_bytes)}))}</small><small>${esc(count)}</small></summary>${truncated}${objectTable}${estimated}</details>`;
    }).join('');
    const reclaimableBadge = reclaimable.known
      ? `<strong class="disk-reclaimable${reclaimable.bytes >= reclaimableWarningThreshold ? ' warning' : ''}">${esc(dashboardFormat(reclaimable.missing ? 'Known reclaimable: {amount}' : '{amount} reclaimable', {amount: formatBytes(reclaimable.bytes)}))}</strong>`
      : `<strong class="disk-reclaimable">${esc(dashboardText('Reclaimable not reported'))}</strong>`;
    const notReported = reclaimable.missing ? `<span>${esc(dashboardFormat('Not reported for {count} categories', {count: reclaimable.missing}))}</span>` : '';
    const summary = `<span class="docker-usage-summary"><span>${esc(dashboardFormat('Reported total: {total}', {total: formatBytes(totalBytes)}))}</span>${reclaimableBadge}${notReported}</span>`;
    return `<details class="docker-usage" data-detail="docker-usage"><summary><strong>${esc(dashboardText('Docker disk usage'))}</strong><span>${esc(summary)}</span></summary><p>${esc(dashboardText('Docker-reported usage by resource category. Image sizes can include layers shared by other images; this total is the sum of reported categories, not a filesystem measurement. This view does not remove anything.'))}</p><div class="docker-usage-categories">${details}</div></details>`;
  }
  const scanning = status.active.some(item => item.operation === 'trivy');
  const running = status.active.some(item => item.operation === 'inventory') || scanning;
  const inventory = model.inventory;
  const invStatus = scanning ? 'Vulnerability scan in progress' : running ? 'In progress' : inventory.state === 'running' ? 'Interrupted' : ({complete:'Complete',error:'Error'}[inventory.state] || 'Pending');
  const date = value => value ? new Date(value * 1000).toLocaleString('en-GB') : dashboardText('Unavailable');
  const invDetail = scanning ? dashboardText('Trivy scans vulnerabilities separately; inventory results are unchanged.') : !running && inventory.state === 'running' ? dashboardText('The previous check was interrupted; results may be incomplete.') : inventory.state === 'not_started' ? dashboardText('Not yet detected. Checks are manual.') : dashboardFormat('{detail} Last status: {time}.', {detail: inventory.detail || '', time: date(inventory.updated_at)});
  const styles = {update_available:['warning','Refresh needed'], end_of_support:['error','System out of support'], warning:['warning','Review suggested updates'], running:['running','In progress'], incomplete:['pending','Essential checks incomplete'], ok:['ok','Up to date']};
  function steps(s, registry, scan, lifecycle, base, renovation, tag, candidate, files, fromPull) {
    const {local, origin_unknown: unknown, core_complete: complete} = s.assessment;
    const actions = [], missing = [], rs = registry.state || 'unknown';
    const lifecycleCandidates = lifecycle.suggested_cycles || (lifecycle.suggested_cycle ? [{reference:lifecycle.reference, ...lifecycle.suggested_cycle}] : []);
    if (lifecycle.discrepancy) actions.push(dashboardText('Lifecycle sources disagree. Review the source-by-source results before relying on this status.'));
    const alreadyPulled = s.configured_image_id && s.configured_image_id === registry.remote_config && s.configured_image_id !== s.image_id;
    const confirmed = (renovation.updates || []).some(u => typeof u.diff === 'string' && /^\+\s*FROM\s+/im.test(u.diff));
    if (!local && !unknown && rs === 'changed') actions.push(dashboardText(alreadyPulled ? 'The current registry image is already present locally, but the running container still uses the previous image. Recreate the service to use it, then repeat the check. Imageria does not restart services.' : 'A new image is available for this tag: pull it and recreate the service, then repeat the check. It is not yet known whether this will fix the CVEs.'));
    const baseChanged = local && base.method === 'provenance' && base.state === 'changed';
    const pullState = fromPull.state;
    const hasBuildImageInputs = Boolean((fromPull.checks || []).length || (fromPull.unchecked || []).length);
    const exactBaseRecord = base.method === 'provenance' && ['ok','changed'].includes(base.state);
    const baseCheckIncomplete = local && hasBuildImageInputs && !exactBaseRecord;
    const baseCheckReason = base.method === 'layers' && base.state === 'probable'
      ? 'Only matching image layers are available; the exact base digest is unknown.'
      : base.method === 'provenance'
        ? 'Provenance is linked to this image, but one or more recorded image digests could not be compared.'
        : 'No usable provenance linked to the running image manifest was found; its base digest cannot be verified.';
    if (baseChanged && pullState === 'pull_required') actions.push(dashboardText('The running image records an older base, and at least one current FROM/COPY source differs from its local image. Rebuild with --pull, recreate the service and scan again.'));
    else if (baseChanged && pullState === 'current') actions.push(dashboardText('The running image records an older base. Every checked FROM/COPY source is already current locally, so rebuild without --pull, recreate the service and scan again.'));
    else if (baseChanged) actions.push(dashboardText('The running image records an older base, so a rebuild may be needed. The FROM/COPY freshness check is incomplete; see its details to determine whether --pull is needed.'));
    else if (baseCheckIncomplete) actions.push(dashboardText(baseCheckReason));
    if (local && confirmed && base.method === 'provenance' && base.state === 'changed') actions.push(dashboardText('Renovate suggests a new tag for a base that has changed in the registry: review it, then consider a local rebuild and a new scan.'));
    if (lifecycle.state === 'unsupported') {
      actions.push(lifecycle.support_end
        ? dashboardFormat('The {product} release {cycle} is out of support (end date {date}). Move to a supported release.', {product: lifecycle.product || dashboardText('image'), cycle: lifecycle.cycle || '', date: lifecycle.support_end})
        : dashboardFormat('The {product} release {cycle} is marked out of support. Move to a supported release.', {product: lifecycle.product || dashboardText('image'), cycle: lifecycle.cycle || ''}));
      if (local) actions.push(dashboardText('For a local build, update the Dockerfile image sources and rebuild before applying it.'));
      for (const suggestion of lifecycleCandidates) actions.push(dashboardFormat('A newer maintained lifecycle cycle is available: {cycle}{latest}. Verify the matching image tag and compatibility before updating.', {cycle:suggestion.name || '',latest:suggestion.latest ? ` (latest release ${suggestion.latest})` : ''}));
    }
    else if (lifecycleCandidates.length) {
      for (const suggestion of lifecycleCandidates) actions.push(dashboardFormat('A newer maintained lifecycle cycle is suggested: {cycle}{latest}. Review it like a Renovate proposal; verify the image tag and compatibility before updating.', {cycle:suggestion.name || '',latest:suggestion.latest ? ` (latest release ${suggestion.latest})` : ''}));
    }
    if (scan.method === 'container_rootfs') missing.push(dashboardText('The image itself is unavailable; this scan covers the exported container filesystem and excludes mounted volumes.'));
    if (!local && !unknown && tag.updates?.length) {
      actions.push(dashboardText(tag.scope === 'running' ? 'Renovate suggests an alternative tag based on the running reference. Compose was not read: identify the file and line to update.' : 'Renovate suggests a different tag in Compose: review the proposal and compatibility; if adopted, update the file, pull and recreate the service.'));
      for (const u of tag.updates) actions.push(dashboardFormat('Candidate not applied: {old} → {new}.', {old: u.old || '', new: u.new || ''}));
    } else if (lifecycle.state === 'unsupported' && !local) actions.push(dashboardText('No alternative tag has been verified: review the suggested release before changing the service.'));
    if (rs === 'unknown' && !local) missing.push(dashboardText('The registry cannot be compared: check the stack again and verify network and registry access if needed.'));
    if (s.image_relation === 'different') {
      if (rs === 'ok') actions.push(dashboardText('The running image matches the registry, but the Compose tag resolves locally to a different image. The registry result validates the running image; compare the configured image scan before deciding whether to recreate the service.'));
      missing.push(dashboardText('The image ID resolved from the Compose tag differs from the image ID used by the container.'));
    } else if (s.image_relation === 'runtime_missing') missing.push(dashboardText('The image used by the running container is unavailable locally; the configured image was checked separately.'));
    if (!['supported','unsupported'].includes(lifecycle.state)) missing.push(dashboardText(lifecycle.detail || 'Lifecycle support could not be verified for this image tag.'));
    if (local && (!renovation.state || ['unknown','error'].includes(renovation.state))) missing.push(dashboardText('Other base versions were not checked. Make the Dockerfile accessible and retry to look for them.'));
    else if (local && renovation.state === 'partial') missing.push(dashboardText('Renovate completed only part of the Dockerfile analysis: see the check details.'));
    if (local && renovation.updates?.length && !confirmed) missing.push(dashboardText('Renovate suggests changes, but a FROM change could not be confirmed: see the details.'));
    if (!local && !['complete','updates','running'].includes(tag.state)) {
      if (tag.scope === 'running') missing.push(dashboardFormat('The Compose-based tag check did not complete; this proposal covers the running reference and may not identify a file change.{paths} See the check details and retry.', {paths: files ? dashboardFormat(' Docker reports: {paths}.', {paths: files.split(',').filter(Boolean).join(', ')}) : ''}));
      else missing.push(dashboardText('Compose tag suggestions could not be verified. See the check details; if the files are mounted, check Compose resolution, Docker access and registry/network access, then retry.'));
    }
    if (local) missing.push(dashboardText('Source changes are not yet compared with the running build.'));
    if (baseCheckIncomplete) missing.push(dashboardText(baseCheckReason));
    if (local && pullState === 'unknown') {
      let reason = fromPull.detail || 'One or more Dockerfile image sources could not be compared.';
      if (fromPull.unchecked?.length) reason += ` Unchecked instructions: ${fromPull.unchecked.slice(0, 5).join('; ')}`;
      missing.push(dashboardFormat('Build freshness is unverified: {reason}', {reason}));
    }
    if (local && (base.materials || []).some(m => m.pinned)) missing.push(dashboardText('A base is pinned to a digest: later versions cannot be verified by comparing that fixed digest.'));
    if (unknown) missing.push(dashboardText('Source type is unconfirmed: changes to build files have not been checked.'));
    let heading;
    const suggested = Boolean(tag.updates?.length || (local && confirmed) || lifecycleCandidates.length);
    const requiredAction = (!local && !unknown && rs === 'changed') || baseChanged || lifecycle.state === 'unsupported';
    if ([rs, tag.state].includes('running') || lifecycle.state === 'running') { heading = 'Check in progress'; actions.push(dashboardText('Wait for completion before deciding on an action.')); }
    else if (complete && suggested && !requiredAction) { heading = 'Review suggested updates'; actions.push(dashboardText('The current image source checks are complete. Review the lifecycle and Renovate suggestions; none has been applied.')); }
    else if (actions.length) heading = 'Action available';
    else if (complete) { heading = 'No update detected'; actions.push(dashboardText(local ? 'All checked build image sources remain supported and the freshness check found no required --pull.' : 'The running image tag matches the registry and its release remains supported.')); }
    else if (missing.length) { heading = 'Check incomplete'; actions.push(dashboardText('There is not enough information to recommend a reliable action.')); }
    else { heading = 'No action identified'; actions.push(dashboardText('Completed checks did not identify updates or vulnerabilities.')); }
    return `<div class="next-steps"><strong>${esc(dashboardText(heading))}</strong>${list(actions)}${missing.length && complete ? `<p>${esc(dashboardText('Other checks are incomplete: this result covers only the checks performed.'))}</p>` : ''}${missing.length ? `<details><summary>${esc(dashboardText('How to complete the checks'))}</summary>${list(missing)}</details>` : ''}</div>`;
  }
  function service(s, project) {
    const d = s.details || {}, a = s.assessment;
    const alreadyPulled = s.configured_image_id && s.configured_image_id === (d.registry || {}).remote_config && s.configured_image_id !== s.image_id;
    let registry = d.registry || {}, scan = d.scan || {}, lifecycle = s.lifecycle || d.lifecycle || {state:'unknown'}, source = d.source || {kind:'unknown'}, renovation = d.renovate || {state:'unknown'}, base = d.base_digest || {state:'unknown'}, tag = d.compose_tag || {state:'unknown',detail:dashboardText('Check not yet performed.')}, fromPull = d.from_pull_check || {state:'unknown',checks:[],detail:dashboardText('Check not yet performed.')};
    const lifecycleCandidates = lifecycle.suggested_cycles || (lifecycle.suggested_cycle ? [{reference:lifecycle.reference, ...lifecycle.suggested_cycle}] : []);
    const previous = d.previous || {}, candidate = d.candidate_check || {};
    if (!running) {
      if (registry.state === 'running') registry = {state:'unknown',detail:dashboardText('Check interrupted.')};
      if (scan.state === 'running') scan = {state:'error',detail:dashboardText('Scan interrupted.')};
      if (source.kind === 'checking') source = {kind:'unknown',detail:dashboardText('Check interrupted.')};
      if (tag.state === 'running') tag = {state:'unknown',detail:dashboardText('Renovate check interrupted; retry.')};
    }
    const stale = registry.version !== 2 && ['ok','changed'].includes(registry.state);
    if (stale) registry = {state:'unknown',detail:dashboardText('Previous result requires rechecking: the comparison method changed.')};
    const rs = registry.state || 'unknown', counts = scan.counts || {}, scanState = scan.state, tagState = tag.state || 'unknown';
    const [style, overall] = styles[s.status] || styles.incomplete;
    const imageBytes = imageSize(s.image_id);
    const imageSizeHtml = `<small>${esc(dashboardText('Image size:'))} ${esc(formatBytes(imageBytes?.size_bytes))} · ${esc(dashboardText('Shared:'))} ${esc(formatBytes(imageBytes?.shared_bytes))}</small>`;
    const serviceFindings = style === 'ok' ? [] : notificationActions.filter(finding =>
      finding.project === project && finding.service === s.name && finding.action !== 'review_disk');
    const findingLabels = {
      support: 'Replace or review unsupported images', pull: 'Pull images',
      recreate: 'Recreate services', rebuild: 'Rebuild local images with --pull',
      verify: 'Repeat or complete checks'
    };
    const findingHtml = serviceFindings.map(finding => `<section class="service-finding"><strong>${esc(dashboardText(findingLabels[finding.action] || 'Current action'))}</strong>${list([...(finding.images || []), ...(finding.reasons || [])])}</section>`).join('');
    const acknowledgedFindings = serviceFindings.filter(finding => finding.acknowledged).length;
    const acknowledgeBadge = acknowledgedFindings ? `<span class="ack-badge" role="status" title="${esc(dashboardText('Acknowledged findings remain active; their notification reminders are silenced until their state changes.'))}">${esc(acknowledgedFindings === serviceFindings.length ? dashboardFormat('Notifications silenced · {count}', {count: acknowledgedFindings}) : dashboardFormat('{acknowledged}/{total} acknowledged', {acknowledged: acknowledgedFindings, total: serviceFindings.length}))}</span>` : '';
    const allAcknowledged = serviceFindings.length > 0 && acknowledgedFindings === serviceFindings.length;
    const acknowledgeControls = serviceFindings.length ? `<button type="button" class="acknowledge-control" data-ack-project="${esc(project)}" data-ack-service="${esc(s.name)}" data-ack-mode="${allAcknowledged ? 'unacknowledge' : 'acknowledge'}">${esc(dashboardText(allAcknowledged ? 'Unacknowledge' : 'Acknowledge'))}</button>` : '';
    const serviceActions = acknowledgeControls ? `<div class="service-row-actions">${acknowledgeControls}</div>` : '';
    const from = (renovation.updates || []).filter(u => typeof u.diff === 'string' && /^\+\s*FROM\s+/im.test(u.diff));
    const hasBuildImageInputs = Boolean((fromPull.checks || []).length || (fromPull.unchecked || []).length);
    const exactBaseRecord = base.method === 'provenance' && ['ok','changed'].includes(base.state);
    const baseCheckIncomplete = a.local && hasBuildImageInputs && !exactBaseRecord;
    const os = [scan.family,scan.release].filter(Boolean).join(' ') || dashboardText('Operating system');
    let next;
    if (lifecycle.discrepancy) next = dashboardText('Lifecycle sources disagree: review details');
    else if (lifecycle.state === 'unsupported') next = dashboardFormat('{product} {cycle} out of support · move to a supported release', {product:lifecycle.product || dashboardText('Image'), cycle:lifecycle.cycle || ''});
    else if (a.third_party && a.pull_confirmed) next = dashboardText(alreadyPulled ? 'Image pulled: recreate service' : 'Pull available: open for details');
    else if (a.local && base.method === 'provenance' && base.state === 'changed' && fromPull.state === 'current') next = dashboardText('Base changed: rebuild without --pull');
    else if (a.local && base.method === 'provenance' && base.state === 'changed' && fromPull.state === 'unknown') next = dashboardText('Base changed: --pull check incomplete');
    else if (a.local && base.method === 'provenance' && base.state === 'changed') next = dashboardText('Base updated: rebuild; --pull unverified');
    else if (a.local && baseCheckIncomplete && base.method === 'layers' && base.state === 'probable') next = dashboardText('Only layer similarity found; exact base digest is unknown');
    else if (a.local && baseCheckIncomplete && base.method === 'provenance') next = dashboardText('Provenance found, but image digests could not all be checked');
    else if (a.local && baseCheckIncomplete) next = dashboardText('No provenance linked to the running image; base digest unknown');
    else if (lifecycleCandidates.length) next = dashboardText('Newer lifecycle cycle suggested: open to review');
    else if (a.local && from.length) next = dashboardText('Newer base tag suggested: open to review');
    else if (a.third_party && tag.updates?.length) next = dashboardText('New tag suggested: open to review');
    else if (style === 'running') next = dashboardText('Check in progress');
    else if (style === 'pending') next = dashboardText(stale ? 'Previous result: check the stack again' : a.local && fromPull.state === 'unknown' ? 'Build freshness unverified: open details' : 'Check incomplete: open for details');
    else next = dashboardText(a.extra_incomplete ? 'No update detected · other checks incomplete' : 'No update detected');
    const countsAvailable = scan.counts != null;
    const critical = counts.CRITICAL || 0, other = ['HIGH','MEDIUM','LOW','UNKNOWN'].reduce((n,k) => n + (counts[k] || 0), 0);
    const cves = scanState === 'complete' && countsAvailable ? `<span class="cve-label">CVE</span> <span class="cve-pill ${critical ? 'error' : 'ok'}">${esc(dashboardFormat('{count} critical', {count: critical}))}</span> <span class="cve-pill ${other ? 'warning' : 'ok'}">${esc(dashboardFormat('{count} other', {count: other}))}</span>` : `<span class="cve-pill pending">${esc(dashboardFormat('CVE: {state}', {state: dashboardText(scanState === 'running' ? 'in progress' : 'unverified')}))}</span>`;
    const scanLabel = scanState === 'running' ? 'In progress' : scanState !== 'complete' ? 'Not scanned' : !countsAvailable ? 'Unverified' : critical || counts.HIGH ? 'Severe CVEs' : sum(counts) ? 'CVEs detected' : 'No CVEs detected';
    const scanDetail = scanState === 'complete' && countsAvailable ? dashboardFormat('{total} findings · Critical {critical} · High {high} · Medium {medium} · Low {low} · Unknown {unknown}', {total: sum(counts), critical, high: counts.HIGH || 0, medium: counts.MEDIUM || 0, low: counts.LOW || 0, unknown: counts.UNKNOWN || 0}) : scanState === 'complete' ? dashboardText('Scan results unavailable.') : scan.detail || dashboardText('Scan in progress.');
    const scanTitle = scan.method === 'container_rootfs' ? 'Container filesystem · Trivy' : 'Image · Trivy';
    const scanMethodNote = scan.method === 'container_rootfs' ? `<p>${esc(dashboardText('Fallback scan of the exported container filesystem. Mounted volumes and original image layers are not included; files may change during export and image provenance is unavailable.'))}</p>` : '';
    const findings = scan.findings || [], findingRows = findings.map(f => `<li>${esc(f.id)} · ${esc(f.severity)} · ${esc(f.package)} ${esc(f.installed)} · ${esc(dashboardText('fix'))}: ${esc(f.fixed || dashboardText('not specified'))}</li>`).join('');
    const cveDetails = findings.length ? `<details class="vulnerabilities" data-detail="cves-${esc(s.id)}"><summary>${esc(dashboardFormat('CVE details (first {count})', {count: findings.length}))}</summary><ul>${findingRows}</ul></details>` : '';
    let previousHtml = '';
    if (Object.keys(previous).length) {
      previousHtml = `<p>${esc(previous.scan?.counts == null ? dashboardFormat('Previous scan for the same image: {state}, findings unavailable.', {state: dashboardText(previous.scan?.state || 'unknown')}) : dashboardFormat('Previous scan for the same image: {state}, {count} findings.', {state: dashboardText(previous.scan?.state || 'unknown'), count: sum(previous.scan.counts)}))}</p>`;
      const old = previous.compose_tag || {};
      if (['complete','updates','partial'].includes(old.state)) previousHtml += `<p>${esc(dashboardFormat('Previous Compose Renovate check: {state}; previous result, not confirmed by the new check.', {state: dashboardText(old.state)}))}</p>${old.updates?.length ? `<ul>${old.updates.map(u => `<li><code>${esc(u.old)}</code> → <code>${esc(u.new)}</code></li>`).join('')}</ul>` : ''}`;
    }
    const origin = a.local ? (s.origin === 'local' ? 'Docker build confirmed' : 'Configured for a build') : s.origin === 'remote' ? 'Image pulled · Docker' : rs === 'ok' ? 'Tag compared with registry' : source.kind === 'remote' ? 'Configured with image' : 'Source type unconfirmed';
    let registryHtml;
    if (a.local) {
      const renLabel = {ok:'No update suggested',updates:'Update suggested',partial:'Partial analysis',running:'In progress'}[renovation.state] || 'Unverified';
      const proposals = (renovation.updates || []).map(u => `<li>${esc(u.dependency)}: ${esc(u.current)} → ${esc(u.new || u.digest)}${u.diff ? `<pre>${esc(u.diff)}</pre>` : ''}</li>`).join('');
      const warnings = list(renovation.warnings || []);
      const exactBaseRecord = base.method === 'provenance' && ['ok','changed'].includes(base.state);
      const baseLabel = base.method === 'provenance'
        ? ({ok:'Provenance available · bases current',changed:'Provenance available · update'}[base.state] || 'Unidentified or unverified')
        : base.state === 'probable' ? 'Likely base' : 'Unidentified or unverified';
      const baseLabelClass = exactBaseRecord ? (base.state === 'changed' ? 'warning' : 'ok') : 'pending';
      const materials = (base.materials || []).map(m => `<li><code>${esc(m.reference)}</code> · ${esc(dashboardText(({ok:'digest unchanged',changed:'new digest available',unknown:'comparison unverified'})[m.state] || 'unverified'))} · ${esc(dashboardText('recorded digest'))} <code>${esc(m.recorded_digest)}</code>${m.pinned ? ' · ' + esc(dashboardText('digest-pinned reference')) : ''}${m.detail ? ' · ' + esc(m.detail) : ''}</li>`).join('');
      const candidates = (base.candidates || []).map(c => `<li>${esc((c.tags || []).join(', '))} · ${esc(dashboardFormat('{count} matching initial layers', {count: Number(c.layers || 0)}))}</li>`).join('');
      const declared = (base.declared_bases || []).map(reference => `<li><code>${esc(reference)}</code></li>`).join('');
      const declaredHtml = declared ? `<p>${esc(dashboardText('Dockerfile declared FROM (not proof of the running image):'))}</p><ul>${declared}</ul>` : '';
      const pullLabel = {current:'No stale local input detected for a future build',pull_required:'A future build should use --pull',unknown:'Unverified'}[fromPull.state] || 'Unverified';
      const pullChecks = (fromPull.checks || []).map(check => `<li>${esc(check.source || 'FROM')} <code>${esc(check.reference || '')}</code> · ${esc(dashboardText(({current:'matches local image',pull_required:'registry image changed',unknown:'comparison unavailable'})[check.state] || 'unverified'))}${check.local_config ? ` · local <code>${esc(check.local_config)}</code>` : ''}${check.remote_config ? ` · registry <code>${esc(check.remote_config)}</code>` : ''}${check.detail ? ` · ${esc(check.detail)}` : ''}</li>`).join('');
      const pullHtml = `<h4>${esc(dashboardText('Build image freshness · Skopeo'))}</h4><p><b>${esc(dashboardText(pullLabel))}.</b> ${esc(fromPull.detail || dashboardText('Comparison unavailable.'))}</p>${pullChecks ? `<ul>${pullChecks}</ul>` : ''}`;
      registryHtml = `<section><h4>${esc(dashboardText('FROM versions · Renovate'))}</h4><p><b>${esc(dashboardText(renLabel))}</b>. ${esc(renovation.detail || dashboardText('Dockerfile analysis without modifications.'))}</p>${proposals ? '<ul>' + proposals + '</ul>' : ''}${warnings ? `<p>${esc(dashboardText('Incomplete checks:'))}</p>` + warnings : ''}${pullHtml}<h4>${esc(dashboardText('Build provenance · Docker / Skopeo'))}</h4>${declaredHtml}<p><b class="${baseLabelClass}">${esc(dashboardText(baseLabel))}.</b> ${esc(base.detail || dashboardText('Build provenance unavailable.'))}</p>${materials || candidates ? '<ul>' + (materials || candidates) + '</ul>' : ''}${base.incomplete ? `<p>${esc(dashboardText('Provenance includes unevaluated data: partial check.'))}</p>` : ''}<p>${esc(dashboardText('Compose specifies a local build: no destination registry required.'))}</p></section>`;
    } else {
      const registryLabel = {running:'In progress',unknown:'Unverified',changed:'Update available',ok:'Current image',not_applicable:'Not applicable'}[rs] || 'Unverified';
      const tagLabel = {complete:'No update suggested',updates:'Update suggested',partial:'Partial analysis',running:'In progress',unknown:'Unverified'}[tagState] || 'Unverified';
      const updates = (tag.updates || []).map(u => `<li><code>${esc(u.old)}</code> → <code>${esc(u.new)}</code> (${esc(dashboardText(u.kind || 'update'))})</li>`).join('');
      const digest = registry.remote_manifest ? `<p>${esc(dashboardText('Remote manifest digest:'))} <code>${esc(registry.remote_manifest)}</code><br>${esc(dashboardText('Remote configuration digest:'))} <code>${esc(registry.remote_config)}</code></p>` : '';
      const file = tag.file ? `<p>${esc(dashboardText('File:'))} <code>${esc(tag.file)}</code> · ${esc(dashboardText('configured reference:'))} <code>${esc(tag.configured)}</code></p>` : '';
      const proposals = updates ? `<p>${esc(dashboardText(tag.scope === 'running' ? 'Candidate tags from the running image — Compose file unverified:' : 'Proposed changes — not applied:'))}</p><ul>${updates}</ul>` : '';
      const warnings = list(tag.warnings || []);
      registryHtml = `<section><h4>${esc(dashboardText('Registry tag · Skopeo'))}</h4><p><b>${esc(dashboardText(registryLabel))}</b> · ${esc(registry.detail || dashboardText('Check in progress.'))}</p>${digest}<h4>${esc(dashboardText('New tag versions · Renovate'))}</h4><p><b>${esc(dashboardText(tagLabel))}.</b> ${esc(tag.detail || (tagState === 'running' ? dashboardText('Analysis in progress.') : dashboardText('Renovate analyzes only image references; no files are modified.')))}</p>${file}${proposals}${warnings ? `<p>${esc(dashboardText('Incomplete checks:'))}</p>` + warnings : ''}${source.detail ? `<p>${esc(source.detail)}</p>` : ''}</section>`;
    }
    const system = scan.family ? `${esc(scan.family)} ${esc(scan.release)}` : esc(dashboardText('Unidentified'));
    const support = lifecycle.state === 'unsupported' ? dashboardText('Out of support according to lifecycle data') : lifecycle.state === 'supported' ? dashboardText('Supported according to lifecycle data') : dashboardText('Lifecycle support unverified');
    const lifecycleSummary = !lifecycle.product ? '' : lifecycle.support_end
      ? dashboardFormat('Product: {product} · release: {cycle} · {support_type} ends: {date}{eol}', {product:lifecycle.product,cycle:lifecycle.cycle || '',support_type:lifecycle.support_type || dashboardText('Support'),date:lifecycle.support_end,eol:lifecycle.eol_date && lifecycle.eol_date !== lifecycle.support_end ? ` · EOL: ${lifecycle.eol_date}` : ''})
      : lifecycle.eol_date
        ? dashboardFormat('Product: {product} · release: {cycle} · EOL: {date}; no end of support reported.', {product:lifecycle.product,cycle:lifecycle.cycle || '',date:lifecycle.eol_date})
      : lifecycle.is_eol === true && lifecycle.is_maintained === true
        ? dashboardFormat('Product: {product} · release: {cycle} is EOL, but some level of support remains; no end date published.', {product:lifecycle.product,cycle:lifecycle.cycle || ''})
        : lifecycle.is_eol === true
          ? dashboardFormat('Product: {product} · release: {cycle} is marked EOL; no end date published.', {product:lifecycle.product,cycle:lifecycle.cycle || ''})
          : lifecycle.is_maintained === true
            ? dashboardFormat('Product: {product} · release: {cycle} · {support_type}: actively maintained; no end date published.', {product:lifecycle.product,cycle:lifecycle.cycle || '',support_type:lifecycle.support_type || dashboardText('Support')})
            : dashboardFormat('Product: {product} · release: {cycle} · no end date published.', {product:lifecycle.product,cycle:lifecycle.cycle || ''});
    const lifecycleSuggestions = lifecycleCandidates.length ? `<p><b>${esc(dashboardText('Newer maintained lifecycle cycles (check image tags and compatibility):'))}</b></p><ul>${lifecycleCandidates.map(item => `<li>${item.reference ? `<code>${esc(item.reference)}</code> → ` : ''}${esc(item.name || '')}${item.latest ? ` · ${esc(dashboardFormat('latest release {version}', {version:item.latest}))}` : ''}</li>`).join('')}</ul>` : '';
    const lifecycleSources = (lifecycle.sources || []).map(source => `<li>${esc(source.source_type || 'FROM')} <code>${esc(source.reference || '')}</code> · <a href="${esc(source.source || '#')}" target="_blank" rel="noopener">${esc(source.provider || dashboardText('Lifecycle source'))}</a>: <b${source.state === 'unsupported' ? ' class="lifecycle-alert"' : ''}>${esc(source.state || 'unknown')}</b>${source.support_end ? ` · ${esc(source.support_type || dashboardText('Support'))} ends ${esc(source.support_end)}` : ''}${source.eol_date && source.eol_date !== source.support_end ? ` · EOL ${esc(source.eol_date)}` : ''}${source.detail ? ` · ${esc(source.detail)}` : ''}</li>`).join('');
    const lifecycleSourceHtml = lifecycleSources ? `<h4>${esc(dashboardText('Source-by-source results'))}</h4><ul>${lifecycleSources}</ul>` : '';
    const lifecycleDiscrepancy = lifecycle.discrepancy ? `<p class="warning-text"><b>${esc(dashboardText('Data discrepancy'))}:</b> ${esc(dashboardText('The sources disagree. An end-of-support result is treated conservatively; review each source before acting.'))}</p>` : '';
    const lifecycleResolution = lifecycle.version_source && lifecycle.resolved_version ? `<p>${esc(dashboardFormat('Image reference {tag} resolved to published software version {version} from {source}.', {tag:lifecycle.tag || '',version:lifecycle.resolved_version,source:lifecycle.version_source}))}</p>` : '';
    const lifecycleHtml = `<section><h4>${esc(dashboardText('Release lifecycle sources'))}</h4><p><b${lifecycle.state === 'unsupported' ? ' class="lifecycle-alert"' : ''}>${esc(dashboardText(lifecycle.state || 'unknown'))}</b> · ${esc(lifecycle.detail || '')}</p>${lifecycleDiscrepancy}${lifecycleResolution}${lifecycleSummary ? `<p>${esc(lifecycleSummary)}</p>` : ''}${lifecycleSuggestions}${lifecycleSourceHtml}${!lifecycleSources && lifecycle.source ? `<p><a href="${esc(lifecycle.source)}" target="_blank" rel="noopener">${esc(dashboardText('Lifecycle source'))}</a></p>` : ''}</section>`;
    const candidateHtml = candidate.state === 'complete' ? `<p>${dashboardMarkup('Verified candidate digest: {digest} · platform: {platform}. A scan does not verify service compatibility or behavior.', {digest: candidate.digest, platform: candidate.platform}, ['digest'])}</p>` : '';
    const platform = `${esc(s.platform.os || '?')}/${esc(s.platform.architecture || '?')}${s.platform.variant ? '/' + esc(s.platform.variant) : ''}`;
    const containerState = s.container_running === true ? 'Running' : s.container_running === false ? 'Not running' : 'State unavailable';
    const imageNote = s.configured_reference_state === 'unknown' ? 'Compose image reference unavailable' : ({different:'Configured tag points to a different image',runtime_missing:'Running image unavailable; configured image checked separately',configured_missing:'Configured tag unavailable locally',unavailable:'No matching image available locally'})[s.image_relation] || (s.image_available === false ? 'Running image unavailable locally' : '');
    const availability = imageNote ? `<small>${esc(dashboardText(imageNote))}</small>` : '';
    const runtimeNote = s.container_running === false ? `<br>${esc(dashboardText('Image checks do not start containers.'))}` : '';
    const configuredScan = d.configured_scan || null;
    const configuredCounts = configuredScan?.counts && typeof configuredScan.counts === 'object' ? Object.entries(configuredScan.counts).map(([level, count]) => `${level}: ${count}`).join(' · ') : configuredScan?.detail || 'Scan results unavailable.';
    const configuredScanHtml = configuredScan ? `<section><h4>${esc(dashboardText('Configured image · Trivy'))}</h4><p>${esc(dashboardFormat('Configured reference {reference} resolves to {image_id}. This scan does not describe the image ID used by the container.', {reference:s.configured_reference || 'unavailable', image_id:s.configured_image_id || 'unavailable'}))}</p><p><b>${esc(dashboardText(configuredScan.state || 'unknown'))}</b> · ${esc(configuredCounts)}</p></section>` : '';
    const configuredId = s.configured_image_id && s.image_relation !== 'same' ? `<br><b>${esc(dashboardText('Configured image ID:'))}</b> <code>${esc(s.configured_image_id)}</code>` : '';
    const suggestionText = ['Newer base tag suggested: open to review', 'New tag suggested: open to review', 'Newer lifecycle cycle suggested: open to review'];
    const nextClass = suggestionText.some(text => next === dashboardText(text)) ? 'tag-suggestion' : lifecycle.state === 'unsupported' && next.toLowerCase().includes('out of support') ? 'lifecycle-alert' : '';
    const nextHtml = `<small class="service-action-detail${nextClass ? ` ${nextClass}` : ''}">${esc(next)}</small>`;
    const actionBadge = `<span class="service-action ${style}">${esc(dashboardText(overall))}</span>`;
    const html = `<details class="service-row ${style}" data-detail="service-${esc(s.id)}"><summary class="service-summary"><span class="service-name"><b>${esc(s.name)}</b>${acknowledgeBadge}<small>${esc(s.container_name)}</small><small>${esc(dashboardText(containerState))}</small>${availability}</span><span class="service-image"><code>${esc(s.configured_reference || s.image)}</code><small>${esc(dashboardText(origin))}</small>${imageSizeHtml}</span><span class="service-checks">${actionBadge}${nextHtml}<span class="service-cves">${cves}</span></span></summary>${serviceActions}<div class="service-details"><p><b>${esc(dashboardText('Container state:'))}</b> ${esc(dashboardText(containerState))}.${runtimeNote}<br><b>${esc(dashboardText('Running image reference:'))}</b> <code>${esc(s.image)}</code><br><b>${esc(dashboardText('Compose image reference:'))}</b> <code>${esc(s.configured_reference || 'unavailable')}</code><br><b>${esc(dashboardText('Container image ID:'))}</b> <code>${esc(s.image_id)}</code>${configuredId}<br><b>${esc(dashboardText('Platform:'))}</b> ${platform}<br><b>${esc(dashboardText('Last check:'))}</b> ${esc(date(s.checked_at))}</p>${steps(s, registry, scan, lifecycle, base, renovation, tag, d.candidate_check || null, d.compose_files || '', fromPull)}${findingHtml}<details class="checks-more" data-detail="checks-${esc(s.id)}"><summary>${esc(dashboardText('Check results and technical details'))}</summary><div class="service-detail-columns">${registryHtml}${lifecycleHtml}<section><h4>${esc(dashboardText(scanTitle))}</h4><p><b>${esc(dashboardText(scanLabel))}</b> · ${esc(scanDetail)}</p>${scanMethodNote}<p><b>${esc(dashboardText('System:'))}</b> ${system} · ${esc(dashboardText(support))}</p>${cveDetails}</section>${configuredScanHtml}</div>${candidateHtml}${previousHtml}</details></div></details>`;
    return {html, style, checked: typeof s.checked_at === 'number' && Number.isFinite(s.checked_at)};
  }
  const priority = {error:4,warning:3,running:2,pending:1,ok:0};
  const findingRecency = window.dashboardFindingRecency || {};
  const sortedGroups = model.stacks.map(stack => {
    const rows = stack.services.map(item => service(item, stack.name)), style = rows.reduce((a,r) => priority[r.style] > priority[a] ? r.style : a, 'ok');
    const serviceTimes = stack.services.filter(item => item.status !== 'ok').map(item => item.checked_at).filter(value => typeof value === 'number' && Number.isFinite(value));
    const eventTime = typeof findingRecency[stack.name] === 'number' && Number.isFinite(findingRecency[stack.name]) ? findingRecency[stack.name] : null;
    const stackFindings = notificationActions.filter(finding => finding.project === stack.name && finding.action !== 'review_disk');
    const acknowledgedOnly = style !== 'ok' && stackFindings.length > 0 && stackFindings.every(finding => finding.acknowledged);
    const latestChecked = serviceTimes.length ? Math.max(...serviceTimes) : null;
    const latestTime = style === 'ok' ? null : eventTime ?? latestChecked;
    const latestLabel = latestTime == null ? '' : dashboardFormat(eventTime != null ? 'Latest finding · {time}' : 'Last checked · {time}', {time: date(latestTime)});
    const orderTime = style === 'ok' ? null : latestTime ?? -1;
    const stackControls = `<div class="stack-actions"><form class="stack-check" method="post" action="/node-check"><input type="hidden" name="csrf" value="${esc(csrf)}"><input type="hidden" name="stack" value="${esc(stack.name)}"><button>${esc(dashboardText('Check stack'))}</button></form><form class="stack-scan-missing" method="post" action="/node-scan"><input type="hidden" name="csrf" value="${esc(csrf)}"><input type="hidden" name="stack" value="${esc(stack.name)}"><input type="hidden" name="missing_only" value="1"><button>${esc(dashboardText('Scan missing CVEs'))}</button></form><form class="stack-scan" method="post" action="/node-scan"><input type="hidden" name="csrf" value="${esc(csrf)}"><input type="hidden" name="stack" value="${esc(stack.name)}"><button>${esc(dashboardText('Scan stack CVEs'))}</button></form></div>`;
    const html = `<article class="stack" data-status="${style}">${stackControls}<details class="stack-toggle" data-detail="stack-${esc(stack.name)}"${style !== 'ok' ? ' open' : ''}><summary class="stack-title"><span class="status-dot ${style}" aria-hidden="true"></span><h3>${esc(stack.name)}</h3><span>${esc(dashboardFormat(rows.length === 1 ? '{count} service' : '{count} services', {count: rows.length}))}</span>${latestLabel ? `<small class="stack-recency">${esc(latestLabel)}</small>` : ''}</summary>${rows.map(r => r.html).join('')}</details></article>`;
    return {html, style, orderTime, acknowledgedOnly, name: stack.name, serviceCount: rows.length, actionCount: rows.filter(row => row.style !== 'ok').length, checkedCount: rows.filter(row => row.checked).length};
  }).sort((a, b) => {
    const aGreen = a.style === 'ok', bGreen = b.style === 'ok';
    if (aGreen !== bGreen) return aGreen ? 1 : -1;
    if (aGreen) return a.name.localeCompare(b.name);
    if (a.acknowledgedOnly !== b.acknowledgedOnly) return a.acknowledgedOnly ? 1 : -1;
    return b.orderTime - a.orderTime || a.name.localeCompare(b.name);
  });
  const currentIndex = sortedGroups.findIndex(group => group.style === 'ok');
  const groups = sortedGroups.map((group, index) => `${index === currentIndex && currentIndex > 0 ? `<h3 class="stack-current-divider">${esc(dashboardText('All current'))}</h3>` : ''}${group.html}`).join('');
  const checkedCount = sortedGroups.reduce((total, group) => total + group.checkedCount, 0);
  const actionCount = sortedGroups.reduce((total, group) => total + group.actionCount, 0);
  const reclaimable = reclaimableSummary(dockerUsage);
  const reclaimableValue = reclaimable.known ? formatBytes(reclaimable.bytes) : dashboardText('Not reported');
  const reclaimableWarning = reclaimable.known && reclaimable.bytes >= reclaimableWarningThreshold;
  const reclaimableMetric = reclaimableWarning ? `<span class="reclaimable-metric-badge">${esc(reclaimableValue)}</span>` : esc(reclaimableValue);
  const reclaimableCaption = reclaimable.known && reclaimable.missing ? 'Known reclaimable by Docker' : 'Reclaimable by Docker';
  const metrics = `<section class="runtime-summary" aria-label="${esc(dashboardText('Runtime summary'))}"><div class="runtime-metric"><strong>${checkedCount}</strong><span>${esc(dashboardText('Services checked'))}</span></div><div class="runtime-metric"><strong>${model.stacks.length}</strong><span>${esc(dashboardText('Stacks'))}</span></div><div class="runtime-metric"><strong>${actionCount}</strong><span>${esc(dashboardText('Services need action'))}</span></div><div class="runtime-metric"><strong>${reclaimableMetric}</strong><span>${esc(dashboardText(reclaimableCaption))}</span></div></section>`;
  return `<div class="bar"><h2>${esc(dashboardText('Runtime: Compose stacks'))}</h2><form method="post" action="/node-check"><input type="hidden" name="csrf" value="${esc(csrf)}"><button>${esc(dashboardText('Check all stacks'))}</button></form><form method="post" action="/node-scan"><input type="hidden" name="csrf" value="${esc(csrf)}"><input type="hidden" name="missing_only" value="1"><button>${esc(dashboardText('Scan missing CVEs'))}</button></form><form method="post" action="/node-scan"><input type="hidden" name="csrf" value="${esc(csrf)}"><button>${esc(dashboardText('Scan CVEs in all stacks'))}</button></form></div><p>${esc(dashboardText('Status:'))} <strong>${esc(dashboardText(invStatus))}</strong> · ${esc(invDetail)} ${esc(dashboardText('The check does not pull, update or restart services. Registries are queried without credentials.'))}</p>${metrics}${dockerUsagePanel(dockerUsage)}<p><small>${esc(dashboardText('Status dots use release lifecycle dates and image freshness. Trivy CVE scans are separate and run only when requested.'))}</small></p><div class="stack-list">${groups || `<div class="empty">${esc(dashboardText('Inventory unavailable or no Compose containers detected.'))}</div>`}</div><section class="status-legend"><h3>${esc(dashboardText('Status dot legend'))}</h3><table><tbody><tr><th><span class="legend-dot error"></span> ${esc(dashboardText('Red'))}</th><td>${esc(dashboardText('The release is past its EOS date or explicitly marked unmaintained.'))}</td></tr><tr><th><span class="legend-dot warning"></span> ${esc(dashboardText('Yellow'))}</th><td>${esc(dashboardText('Pull or rebuild needed with the current tag.'))}</td></tr><tr><th><span class="legend-dot pending"></span> ${esc(dashboardText('Gray'))}</th><td>${esc(dashboardText('An essential image check is unverified. For local builds, Imageria could not compare exact base digests from provenance linked to the running image; matching layers alone are not proof.'))}</td></tr><tr><th><span class="legend-dot running"></span> ${esc(dashboardText('Blue'))}</th><td>${esc(dashboardText('Check in progress.'))}</td></tr><tr><th><span class="legend-dot ok"></span> ${esc(dashboardText('Green'))}</th><td>${esc(dashboardText('The release remains supported and no pull or rebuild is needed.'))}</td></tr></tbody></table><p><small>${esc(dashboardText('CVE counts do not determine the dot. Stack color follows its most urgent service.'))}</small></p></section>`;
}
