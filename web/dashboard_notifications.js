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
    const enabled = data.enabled ? text('Email notifications are enabled.') : text('Email notifications are disabled.') + ' ' + text('Enable them in the YAML configuration.');
    const configured = data.configured ? text('Email settings are complete.') : text('Email settings are incomplete in the YAML configuration.');
    const credential = data.credential_configured ? text('SMTP credential is saved.') : text('No SMTP credential is saved.');
    status.textContent = `${enabled} ${configured} ${credential}`;

    actions.replaceChildren();
    for (const finding of data.current_actions || []) {
      const row = document.createElement('section');
      row.style.cssText = 'border-top:1px solid #e1e6df;padding:12px 0';
      const heading = document.createElement('strong');
      const labels = {
        support: 'Replace or review unsupported images', pull: 'Pull images',
        recreate: 'Recreate services', rebuild: 'Rebuild local images with --pull',
        verify: 'Repeat or complete checks'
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
    if (!(data.current_actions || []).length) actions.textContent = text('No current actions are waiting for acknowledgement.');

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
      email_credential_missing: 'SMTP credential is required by this configuration.',
      email_not_configured: 'Complete the email settings in the YAML configuration first.',
      email_connection_failed: 'SMTP connection could not be verified.',
      email_delivery_failed: 'Email delivery failed. Check the report status and server logs.',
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

  byId('notification-credential-form').addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    try {
      await request('/api/v1/notification-credentials', {
        username: fields.get('username'), password: fields.get('password')
      });
      form.reset();
      showMessage('SMTP credential saved.');
      await refresh();
    } catch (error) { showMessage(errorText(error), true); }
  });

  byId('remove-notification-credential').addEventListener('click', async () => {
    try {
      await request('/api/v1/notification-credentials', {delete: true});
      showMessage('SMTP credential removed.');
      await refresh();
    } catch (error) { showMessage(errorText(error), true); }
  });

  byId('verify-notification-email').addEventListener('click', async () => {
    try { await request('/api/v1/notification-verify', {}); showMessage('SMTP connection verified; no email was sent.'); }
    catch (error) { showMessage(errorText(error), true); }
  });

  byId('send-notification-test').addEventListener('click', async () => {
    try { await request('/api/v1/notification-test', {}); showMessage('Test email sent.'); await refresh(); }
    catch (error) { showMessage(errorText(error), true); }
  });

  refresh();
  setInterval(refresh, 30000);
})();
