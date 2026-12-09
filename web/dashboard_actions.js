/* Dashboard forms use the public API when JavaScript is available. The
   existing form endpoints remain a fallback for browsers without scripts. */
function dashboardText(message) {
  const messages = window.dashboardMessages;
  const translated = messages && Object.hasOwn(messages, message) ? messages[message] : null;
  return typeof translated === 'string' && translated ? translated : message;
}

function dashboardTemplate(message) {
  const placeholders = text => Array.from(text.matchAll(/\{([a-z_]+)\}/g), match => match[1]).sort().join(',');
  const translated = dashboardText(message);
  // A faulty catalog must not hide a candidate, destination or diagnostic.
  return placeholders(translated) === placeholders(message) ? translated : message;
}

function dashboardFormat(message, values) {
  return dashboardTemplate(message).replace(/\{([a-z_]+)\}/g,
    (placeholder, key) => Object.hasOwn(values, key) ? String(values[key] ?? '') : placeholder);
}

function dashboardMarkup(message, values, codeKeys = []) {
  const escape = value => String(value ?? '').replace(/[&<>"']/g,
    c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const template = dashboardTemplate(message);
  let result = '', offset = 0;
  for (const match of template.matchAll(/\{([a-z_]+)\}/g)) {
    result += escape(template.slice(offset, match.index));
    const value = escape(values[match[1]] ?? '');
    result += codeKeys.includes(match[1]) ? `<code>${value}</code>` : value;
    offset = match.index + match[0].length;
  }
  return result + escape(template.slice(offset));
}

// Preserve arbitrary server diagnostics, but translate known validation text.
function dashboardErrorMessage(message) {
  const match = /^([A-Za-z0-9][A-Za-z0-9_-]{0,63}): (.+)$/.exec(message);
  if (match) {
    const project = match[1], detail = match[2];
    const templates = {
      'source.type must be directory or git_remote.': '{project}: source.type must be directory or git_remote.',
      'interval_minutes must be between 1 and 10080.': '{project}: interval_minutes must be between 1 and 10080.',
      'invalid image reference.': '{project}: invalid image reference.',
      'build must be a mapping.': '{project}: build must be a mapping.',
      'publish.image must be a GHCR reference with an explicit tag.': '{project}: publish.image must be a GHCR reference with an explicit tag.',
      'publish.credential must be a valid name.': '{project}: publish.credential must be a valid name.',
      'invalid source path.': '{project}: invalid source path.',
      'invalid HTTPS Git URL; do not include credentials.': '{project}: invalid HTTPS Git URL; do not include credentials.',
      'invalid branch.': '{project}: invalid branch.'
    };
    if (Object.hasOwn(templates, detail)) return dashboardFormat(templates[detail], {project});
    const build = /^build\.(context|dockerfile) must be a relative path without \.\.$/.exec(detail);
    if (build) return dashboardFormat('{project}: build.{field} must be a relative path without ..', {project, field: build[1]});
  }
  return dashboardText(message);
}

function showPublicationPreview(preview) {
  const candidate = preview.candidate;
  if (!candidate || !candidate.counts || !preview.ticket || !preview.project || !preview.destination) {
    throw new Error(dashboardText('Invalid publication preview.'));
  }
  const element = (tag, text) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = String(text);
    return node;
  };
  const page = element('main');
  page.style.cssText = 'font:16px system-ui;max-width:760px;margin:3rem auto;padding:0 1rem';
  page.append(element('h1', dashboardText('Before publication')));
  const notice = element('p'); notice.append(element('strong', dashboardText('Nothing has been published yet.'))); page.append(notice);
  for (const [label, value] of [[dashboardText('Project'), preview.project], [dashboardText('Destination'), preview.destination],
    [dashboardText('Scanned image'), candidate.image], [dashboardText('Image ID'), candidate.image_id], [dashboardText('Source revision'), candidate.revision]]) {
    const row = element('p', label + ': '); row.append(element('code', value)); page.append(row);
  }
  const counts = candidate.counts;
  const risk = candidate.eosl || counts.CRITICAL || counts.HIGH;
  const scan = element('div');
  scan.style.cssText = 'background:' + (risk ? '#ffe2df' : '#fff3d4') + ';border-left:6px solid ' + (risk ? '#aa2921' : '#a16d00') + ';padding:1rem';
  scan.append(element('strong', dashboardText('Trivy results')));
  scan.append(element('p', ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].map(level => level + ': ' + (counts[level] || 0)).join(' · ')));
  scan.append(element('p', candidate.eosl === true ? dashboardText('The operating system is out of support; the scan may be incomplete.') : candidate.eosl === false ? dashboardText('The operating system is supported according to Trivy.') : dashboardText('Operating system support could not be determined.')));
  page.append(scan);
  page.append(element('p', dashboardText('GHCR visibility is not verified: the package may be public or private. Check its settings on GitHub before continuing. Publishing can update the remote tag.')));
  const form = element('form'); form.method = 'post'; form.action = '/publish';
  const ticket = element('input'); ticket.type = 'hidden'; ticket.name = 'ticket'; ticket.value = preview.ticket; form.append(ticket);
  const label = element('label'); const checkbox = element('input'); checkbox.type = 'checkbox'; checkbox.name = 'visibility_confirmed'; checkbox.value = 'yes'; checkbox.required = true;
  label.append(checkbox, document.createTextNode(' ' + dashboardText('I checked the package visibility and want to continue.')));
  const row = element('p'); row.append(label); form.append(row);
  const button = element('button', dashboardText('Publish to GHCR')); button.type = 'submit'; form.append(button, document.createTextNode(' '));
  const cancel = element('a', dashboardText('Cancel')); cancel.href = '/'; form.append(cancel); page.append(form);
  document.body.replaceChildren(page);
  document.title = dashboardText('Confirm publication');
  window.scrollTo(0, 0);
}

document.addEventListener('submit', async (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  const path = new URL(form.action, window.location.href).pathname;
  const fields = new FormData(form);
  let endpoint, payload;
  const operations = {'/source-check': 'source', '/trivy-check': 'image', '/renovate': 'renovate', '/build': 'build'};
  if (Object.hasOwn(operations, path)) {
    endpoint = '/api/v1/project-operations';
    payload = {project: fields.get('name'), operation: operations[path]};
  } else if (path === '/node-check') {
    endpoint = '/api/v1/node-checks';
    const stack = fields.get('stack');
    payload = stack ? {stack} : {};
  } else if (path === '/node-scan') {
    endpoint = '/api/v1/node-scans';
    const stack = fields.get('stack');
    payload = {...(stack ? {stack} : {}), ...(fields.get('missing_only') === '1' ? {missing_only: true} : {})};
  } else if (path === '/check') {
    endpoint = '/api/v1/project-checks';
    payload = {};
  } else if (path === '/config') {
    endpoint = '/api/v1/configuration';
    payload = {content: fields.get('config'), revision: fields.get('revision')};
  } else if (path === '/credentials') {
    endpoint = '/api/v1/credentials';
    payload = {name: fields.get('credential'), username: fields.get('username'), token: fields.get('token')};
  } else if (path === '/publish-preview') {
    endpoint = '/api/v1/publication-previews';
    payload = {project: fields.get('name')};
  } else if (path === '/publish') {
    endpoint = '/api/v1/publications';
    payload = {ticket: fields.get('ticket'), visibility_confirmed: fields.get('visibility_confirmed') === 'yes'};
  } else {
    return;
  }
  event.preventDefault();
  const buttons = Array.from(form.querySelectorAll('button, input[type=submit]'));
  buttons.forEach(button => { button.disabled = true; });
  try {
    const response = await fetch(endpoint, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)});
    if (!response.ok) {
      let code = 'request_failed';
      let message;
      try { const error = (await response.json()).error; code = error?.code || code; message = error?.message; } catch (_) {}
      throw new Error(message || code);
    }
    if (path === "/publish-preview") showPublicationPreview(await response.json());
    else if (path === "/publish") window.location.assign("/");
    else window.location.reload();
  } catch (error) {
    const errors = {
      configuration_conflict: dashboardText('The configuration changed. Reload the page before saving.'),
      operation_in_progress: dashboardText('Another operation is already in progress.'),
      project_not_found: dashboardText('The project or its build configuration was not found.'),
      stack_not_found: dashboardText('The stack is not in the inventory. Run a full inventory first.'),
      image_not_available: dashboardText('No image is available for this scan.'),
      configuration_unavailable: dashboardText('The configuration is unavailable or invalid.'),
      invalid_operation: dashboardText('Invalid operation.'),
      storage_unavailable: dashboardText('Storage is unavailable.'),
      inventory_unavailable: dashboardText('Inventory is unavailable.'),
      origin_rejected: dashboardText('The request origin was rejected.'),
      not_found: dashboardText('The requested resource was not found.'),
      request_failed: dashboardText('The server could not complete the request.')
    };
    window.alert(errors[error.message] || dashboardText('The request could not be completed: ') + dashboardErrorMessage(error.message));
    buttons.forEach(button => { button.disabled = false; });
  }
});
