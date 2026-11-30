const nodemailer = require('nodemailer');
const { all } = require('./database');

let transporter = null;
let cachedConfigKey = '';

async function getSmtpSettings() {
  const rows = await all("SELECT key, value FROM settings WHERE key LIKE 'smtp_%' OR key = 'company_name'");
  const settings = {};
  rows.forEach(r => { settings[r.key] = r.value; });
  return settings;
}

function resetTransporter() {
  transporter = null;
  cachedConfigKey = '';
}

async function createTransporter() {
  const s = await getSmtpSettings();
  if (!s.smtp_host || !s.smtp_host.trim()) {
    throw new Error('SMTP host not configured. Configure SMTP settings to send alert emails.');
  }
  const configKey = `${s.smtp_host}|${s.smtp_port}|${s.smtp_user}|${s.smtp_pass}`;
  if (transporter && cachedConfigKey === configKey) {
    return transporter;
  }

  const port = parseInt(s.smtp_port || '587', 10);
  transporter = nodemailer.createTransport({
    host: s.smtp_host.trim(),
    port,
    secure: port === 465,
    auth: s.smtp_user ? { user: s.smtp_user.trim(), pass: s.smtp_pass || '' } : undefined,
    connectionTimeout: 10000,
    greetingTimeout: 10000
  });
  cachedConfigKey = configKey;
  return transporter;
}

async function sendAlertEmail(subject, html, to) {
  const recipients = (to || '')
    .split(',')
    .map(e => e.trim())
    .filter(Boolean);

  if (recipients.length === 0) {
    return { sent: false, to: '', error: 'No recipient email configured for this alert.' };
  }

  try {
    const tr = await createTransporter();
    const s = await getSmtpSettings();
    const from = s.smtp_from || 'network-monitor@company.local';
    const company = s.company_name || 'Company Network Monitor';
    await tr.sendMail({
      from: `${company} <${from}>`,
      to: recipients.join(', '),
      subject,
      html
    });
    return { sent: true, to: recipients.join(', '), error: '' };
  } catch (err) {
    return { sent: false, to: recipients.join(', '), error: err.message || 'Email delivery failed.' };
  }
}

async function sendTestEmail(to) {
  const tr = await createTransporter();
  const s = await getSmtpSettings();
  const company = s.company_name || 'Company Network Monitor';
  await tr.sendMail({
    from: `${company} <${s.smtp_from || 'network-monitor@company.local'}>`,
    to,
    subject: `${company} - Test Email Alert`,
    html: `
      <div style="font-family:Arial,sans-serif;max-width:560px;padding:20px;border:1px solid #e2e8f0;border-radius:8px;">
        <h2 style="color:#0f172a;margin-top:0;">${company} — Email Alert Test</h2>
        <p style="color:#334155;">Your SMTP configuration is working properly. Device, router, and server alerts will be delivered to the assigned person(s) using this mail server.</p>
        <p style="color:#64748b;font-size:12px;">Sent at ${new Date().toLocaleString()}</p>
      </div>
    `
  });
}

module.exports = { sendAlertEmail, sendTestEmail, createTransporter, resetTransporter, getSmtpSettings };
