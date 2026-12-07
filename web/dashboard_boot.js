/* Load the editable configuration without overwriting an in-progress edit. */
async function loadConfiguration() {
  const form = document.querySelector('form[action="/config"]');
  const field = form.elements.config;
  try {
    const response = await fetch('/api/v1/configuration', {cache: 'no-store'});
    if (!response.ok) throw new Error('configuration unavailable');
    const data = await response.json();
    if (typeof data.content !== 'string' || typeof data.revision !== 'string') throw new Error('invalid configuration response');
    field.value = data.content;
    form.elements.revision.value = data.revision;
    field.disabled = false;
    form.querySelector('button').disabled = false;
  } catch (_) {
    field.dataset.i18nPlaceholder = 'Configuration could not be loaded. Reload to retry.';
    field.placeholder = dashboardText(field.dataset.i18nPlaceholder);
  }
}
loadConfiguration();
refreshNodeInventory();
document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshNodeInventory(); });

async function loadShellTranslations() {
  try {
    const response = await fetch('/dashboard-translations.json', {cache: 'no-store'});
    if (!response.ok) return;
    const messages = await response.json();
    window.dashboardMessages = messages;
    if (typeof messages._language === 'string' && /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/.test(messages._language)) {
      document.documentElement.lang = messages._language;
    }
    // Re-render API-driven views after the catalog arrives.
    lastSnapshot = null;
    lastProjects = null;
    refreshNodeInventory();
    for (const element of document.querySelectorAll('[data-i18n-aria-label]')) {
      const translated = messages[element.dataset.i18nAriaLabel];
      if (typeof translated === 'string') element.setAttribute('aria-label', translated);
    }
    for (const element of document.querySelectorAll('[data-i18n-placeholder]')) {
      const translated = messages[element.dataset.i18nPlaceholder];
      if (typeof translated === 'string') element.placeholder = translated;
    }
    for (const element of document.querySelectorAll('[data-i18n]')) {
      const translated = messages[element.dataset.i18n];
      if (typeof translated === 'string') element.textContent = translated;
    }
  } catch (_) { /* English text remains available. */ }
}
loadShellTranslations();
