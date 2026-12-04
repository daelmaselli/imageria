/* Dashboard forms use the public API when JavaScript is available. The
   existing form endpoints remain a fallback for browsers without scripts. */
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
  } else if (path === '/check') {
    endpoint = '/api/v1/project-checks';
    payload = {};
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
      try { code = (await response.json()).error?.code || code; } catch (_) {}
      throw new Error(code);
    }
    window.location.reload();
  } catch (error) {
    window.alert('Could not start the operation: ' + error.message);
    buttons.forEach(button => { button.disabled = false; });
  }
});
