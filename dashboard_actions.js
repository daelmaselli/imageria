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
  } else if (path === '/config') {
    endpoint = '/api/v1/configuration';
    payload = {content: fields.get('config'), revision: fields.get('revision')};
  } else if (path === '/credentials') {
    endpoint = '/api/v1/credentials';
    payload = {name: fields.get('credential'), username: fields.get('username'), token: fields.get('token')};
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
    if (path === "/publish") window.location.assign("/");
    else window.location.reload();
  } catch (error) {
    window.alert(error.message === 'configuration_conflict' ? 'The configuration changed. Reload the page before saving.' : 'The request could not be completed: ' + error.message);
    buttons.forEach(button => { button.disabled = false; });
  }
});
