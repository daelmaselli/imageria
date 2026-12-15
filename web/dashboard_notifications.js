/* Notification configuration stays in YAML; this client manages email secrets and reports through the API. */
(() => {
  const text = value => dashboardText(value);
  const byId = id => document.getElementById(id);
  const status = byId('notification-status');
  const actions = byId('notification-actions');
  const reports = byId('notification-reports');

  async function request(path, body) {
    const response = await fetch(path, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body)
    });
    let data = {};
    try { data = await response.json(); } catch (_) {}
    if (!response.ok) throw new Error(data.error?.code || 'request_failed');
    return data;
  }

  function showMessage(message, error = false) {
    actions.textContent = text(message);
    actions.className = error ? 'notice' : '';
  }

  function render(data) {
    const nextActions = Array.isArray(data.current_actions) ? data.current_actions : [];
    const actionsChanged = JSON.stringify(window.dashboardCurrentActions || []) !== JSON.stringify(nextActions);
    const findingRecency = Object.create(null);
    for (const finding of nextActions) {
      if (typeof finding.project !== 'string' || typeof finding.last_event_at !== 'number' || !Number.isFinite(finding.last_event_at)) continue;
      findingRecency[finding.project] = Math.max(findingRecency[finding.project] || 0, finding.last_event_at);
    }
    const recencyChanged = JSON.stringify(window.dashboardFindingRecency || {}) !== JSON.stringify(findingRecency);
    window.dashboardCurrentActions = nextActions;
    window.dashboardFindingRecency = findingRecency;
    if (actionsChanged || recencyChanged) {
      window.refreshNodeInventory?.();
    }
    const enabled = data.enabled ? text('Email notifications are enabled.') : text('Email notifications are disabled.') + ' ' + text('Enable them in the YAML configuration.');
    const configured = data.configured ? text('Email settings are complete.') : text('Email settings are incomplete in the YAML configuration.');
    const credential = data.credential_configured ? text('SMTP credential is saved.') : text('No SMTP credential is saved.');
    status.textContent = `${enabled} ${configured} ${credential}`;

    actions.replaceChildren();
    for (const finding of nextActions.filter(item => item.action === 'review_disk')) {
      const row = document.createElement('section');
      row.style.cssText = 'border-top:1px solid #e1e6df;padding:12px 0';
      const heading = document.createElement('strong');
      const labels = {
        review_disk: 'Review Docker disk usage'
      };
      heading.textContent = `${text(labels[finding.action] || 'Current action')}: ${finding.project}/${finding.service}`;
      row.append(heading);
      for (const detail of [...(finding.images || []), ...(finding.reasons || [])]) {
        const paragraph = document.createElement('p');
        paragraph.textContent = detail;
        row.append(paragraph);
      }
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = finding.acknowledged ? text('Unacknowledge') : text('Acknowledge');
      button.addEventListener('click', async () => {
        button.disabled = true;
        try {
          await request('/api/v1/notifications/acknowledgements', {
            finding_id: finding.id, fingerprint: finding.fingerprint, acknowledged: !finding.acknowledged
          });
          await refresh();
        } catch (error) { showMessage(errorText(error), true); button.disabled = false; }
      });
      row.append(button);
      actions.append(row);
    }
    const guidance = document.createElement('p');
    guidance.textContent = text('Service findings and their acknowledge controls appear with non-green services. Docker-wide findings appear here.');
    actions.append(guidance);

    reports.replaceChildren();
    const reportStates = {
      pending: text('Pending'), sending: text('Sending'), delivered: text('Delivered'),
      retrying: text('Retrying'), failed: text('Failed'), cancelled: text('Cancelled')
    };
    for (const report of data.reports || []) {
      const row = document.createElement('p');
      row.textContent = `${text('Report')} ${report.sequence} · ${reportStates[report.state] || report.state} · ${new Date(report.created_at * 1000).toLocaleString()}`;
      if (report.last_error) row.append(document.createTextNode(` — ${report.last_error}`));
      if (report.state === 'failed') {
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = text('Retry delivery');
        button.addEventListener('click', async () => {
          button.disabled = true;
          try { await request('/api/v1/notifications/retry', {report_id: report.id}); await refresh(); }
          catch (error) { showMessage(errorText(error), true); button.disabled = false; }
        });
        row.append(document.createTextNode(' '), button);
      }
      reports.append(row);
    }
    if (!(data.reports || []).length) reports.textContent = text('No email reports have been sent yet.');
  }

  function errorText(error) {
    const messages = {
      finding_changed: 'This action changed. Refresh the report and review it again.',
      finding_not_found: 'This action is no longer current.',
      report_not_retryable: 'This report is not ready for retry.',
      request_failed: 'The server could not complete the request.'
    };
    return messages[error.message] || 'The notification request failed.';
  }

  async function refresh() {
    try {
      const response = await fetch('/api/v1/notifications', {cache: 'no-store'});
      if (!response.ok) throw new Error('request_failed');
      render(await response.json());
    } catch (error) { status.textContent = text(errorText(error)); }
  }

  document.addEventListener('click', async event => {
    const button = event.target.closest('[data-ack-project][data-ack-service][data-ack-mode]');
    if (!button) return;
    const targetAcknowledged = button.dataset.ackMode === 'acknowledge';
    const findings = (window.dashboardCurrentActions || []).filter(item =>
      item.project === button.dataset.ackProject && item.service === button.dataset.ackService &&
      item.action !== 'review_disk' && item.acknowledged !== targetAcknowledged);
    if (!findings.length) return;
    button.disabled = true;
    try {
      for (const finding of findings) {
        await request('/api/v1/notifications/acknowledgements', {
          finding_id: finding.id, fingerprint: finding.fingerprint, acknowledged: targetAcknowledged
        });
      }
      await refresh();
    } catch (error) {
      await refresh();
      showMessage(errorText(error), true);
      button.disabled = false;
    }
  });

  refresh();
  setInterval(refresh, 30000);
})();
