/* Scheduled job status is read through the API; YAML remains the source of configuration. */
(() => {
  const root = document.getElementById('scheduled-jobs');
  const text = value => dashboardText(value);

  function render(data) {
    root.replaceChildren();
    const jobs = Array.isArray(data.jobs) ? data.jobs : [];
    if (!jobs.length) {
      root.textContent = text('No scheduled checks configured.');
      return;
    }
    const formatter = new Intl.DateTimeFormat(undefined, {
      timeZone: data.timezone, dateStyle: 'medium', timeStyle: 'short'
    });
    const timezone = document.createElement('p');
    timezone.textContent = `${text('Timezone')}: ${data.timezone}`;
    root.append(timezone);
    for (const job of jobs) {
      const section = document.createElement('section');
      section.style.cssText = 'border-top:1px solid #e1e6df;padding:12px 0';
      const title = document.createElement('strong');
      title.textContent = `${job.id}: ${job.method} ${job.path}`;
      section.append(title);
      const schedule = document.createElement('p');
      schedule.textContent = `${text('Cron')}: ${job.cron}`;
      section.append(schedule);
      const scope = document.createElement('p');
      if (job.path === '/api/v1/node-checks') scope.textContent = text('Complete Runtime inventory');
      else scope.textContent = job.body?.missing_only ? text('Missing or stale CVE scans only') : text('CVE scans for all images');
      section.append(scope);
      const next = document.createElement('p');
      next.textContent = `${text('Next run')}: ${formatter.format(new Date(job.next_run_at * 1000))}`;
      section.append(next);
      const last = document.createElement('p');
      const lastRun = job.last_run_at == null ? text('Not run yet') : formatter.format(new Date(job.last_run_at * 1000));
      const state = job.last_state ? ` · ${job.last_state}` : '';
      last.textContent = `${text('Last run')}: ${lastRun}${state}`;
      section.append(last);
      root.append(section);
    }
  }

  async function refresh() {
    try {
      const response = await fetch('/api/v1/schedules', {cache: 'no-store'});
      if (!response.ok) throw new Error('schedule_status_unavailable');
      render(await response.json());
    } catch (_) {
      root.textContent = text('Could not load scheduled checks.');
    }
  }

  refresh();
  setInterval(refresh, 30000);
})();
