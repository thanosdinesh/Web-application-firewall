// ShieldAI WAF — Blocked Page Script (external, CSP-compliant)
// No inline scripts allowed in extension pages

document.addEventListener('DOMContentLoaded', () => {
  const params = new URLSearchParams(window.location.search);
  const url    = decodeURIComponent(params.get('url')    || '');
  const score  = parseInt(params.get('score')            || '90');
  const reason = decodeURIComponent(params.get('reason') || 'Threat detected by AI model');

  document.getElementById('blockedUrl').textContent  = url || 'Unknown URL';
  document.getElementById('riskScore').textContent   = score + '/100';
  document.getElementById('reasonText').textContent  = reason;

  let level = 'MEDIUM';
  if (score >= 90) level = 'CRITICAL';
  else if (score >= 70) level = 'HIGH';
  document.getElementById('threatLevel').textContent = level;

  document.getElementById('btnBack').addEventListener('click', () => {
    history.back();
  });

  document.getElementById('btnProceed').addEventListener('click', () => {
    // eslint-disable-next-line no-alert
    const confirmed = window.confirm(
      '⚠️ WARNING: This site has been flagged as dangerous.\n' +
      'Proceeding may expose you to malware or phishing attacks.\n\n' +
      'Are you absolutely sure?'
    );
    if (confirmed && url) {
      window.location.href = url;
    }
  });
});
