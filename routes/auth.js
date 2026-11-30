const express = require('express');
const router = express.Router();
const { get, run } = require('../database');
const bcrypt = require('bcryptjs');

function requireLogin(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ ok: false, error: { code: 'UNAUTHORIZED', message: 'Please log in.' } });
  }
  next();
}

function requireOperator(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ ok: false, error: { code: 'UNAUTHORIZED', message: 'Please log in.' } });
  }
  const role = req.session.user.role;
  if (!['Super Admin', 'Admin', 'Operator'].includes(role)) {
    return res.status(403).json({ ok: false, error: { code: 'FORBIDDEN', message: 'Operator or Admin access required.' } });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ ok: false, error: { code: 'UNAUTHORIZED', message: 'Please log in.' } });
  }
  if (!req.session.user.isAdmin) {
    return res.status(403).json({ ok: false, error: { code: 'FORBIDDEN', message: 'Admin access required.' } });
  }
  next();
}

router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Email and password are required.' } });
    }
    const user = await get('SELECT * FROM users WHERE email = ?', [email.trim()]);
    if (!user) {
      return res.status(401).json({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password.' } });
    }
    const valid = bcrypt.compareSync(password, user.password_hash);
    if (!valid) {
      return res.status(401).json({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password.' } });
    }
    req.session.user = {
      userId: user.user_id,
      email: user.email,
      name: user.full_name,
      role: user.role,
      isAdmin: user.role === 'Admin' || user.role === 'Super Admin'
    };
    await run(
      'INSERT INTO audit_logs (user_email, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)',
      [user.email, 'LOGIN', user.user_id, `Role: ${user.role}`, new Date().toISOString()]
    );
    return res.json({ ok: true, data: req.session.user });
  } catch (err) {
    return res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true, message: 'Logged out.' });
  });
});

router.get('/me', requireLogin, (req, res) => {
  res.json({ ok: true, data: req.session.user });
});

router.post('/change-password', requireLogin, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !newPassword || newPassword.length < 6) {
      return res.status(400).json({
        ok: false,
        error: { code: 'VALIDATION', message: 'Current password and new password (min 6 chars) are required.' }
      });
    }
    const user = await get('SELECT * FROM users WHERE user_id = ?', [req.session.user.userId]);
    if (!user || !bcrypt.compareSync(currentPassword, user.password_hash)) {
      return res.status(401).json({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'Current password is incorrect.' } });
    }
    const hash = bcrypt.hashSync(newPassword, 10);
    await run('UPDATE users SET password_hash = ? WHERE user_id = ?', [hash, user.user_id]);
    return res.json({ ok: true, message: 'Password updated successfully.' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

module.exports = router;
module.exports.requireLogin = requireLogin;
module.exports.requireOperator = requireOperator;
module.exports.requireAdmin = requireAdmin;
