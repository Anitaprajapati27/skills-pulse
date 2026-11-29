const express = require('express');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const pool = require('../db');
const { sendOtpEmail } = require('../mailer');
const requireAuth = require('../middleware/auth');

const router = express.Router();
const EXPIRY = parseInt(process.env.OTP_EXPIRY_MINUTES || '5', 10);
const MAX_ATTEMPTS = 5;
const RESEND_COOLDOWN_SEC = 60;

const isEmail = (e) => typeof e === 'string' && /^\S+@\S+\.\S+$/.test(e);
const isStrongPassword = (p) => typeof p === 'string' && p.length >= 8;
const findUser = async (email) =>
  (await pool.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase()])).rows[0];

// Generate, hash, store and email an OTP. purpose = 'verify' or 'reset'
async function issueOtp(user, purpose) {
  const otp = crypto.randomInt(100000, 1000000).toString();
  const otpHash = await bcrypt.hash(otp, 10);
  await pool.query(
    'UPDATE otps SET is_used = TRUE WHERE user_id = $1 AND purpose = $2 AND is_used = FALSE',
    [user.id, purpose]
  );
  await pool.query(
    `INSERT INTO otps (user_id, otp_hash, expires_at, purpose)
     VALUES ($1, $2, NOW() + ($3 || ' minutes')::interval, $4)`,
    [user.id, otpHash, EXPIRY, purpose]
  );
  await sendOtpEmail(user.email, user.name, otp, purpose);
}

// Checks the latest OTP. Returns null if valid (and marks it used), else {status, message}
async function checkOtp(userId, otp, purpose) {
  const { rows } = await pool.query(
    `SELECT *, (expires_at < NOW()) AS expired FROM otps
     WHERE user_id = $1 AND purpose = $2 ORDER BY created_at DESC LIMIT 1`,
    [userId, purpose]
  );
  const rec = rows[0];
  if (!rec) return { status: 400, message: 'No OTP found. Request one first' };
  if (rec.is_used) return { status: 400, message: 'OTP already used or replaced. Request a new one' };
  if (rec.expired) return { status: 400, message: 'OTP expired. Request a new one' };
  if (rec.attempts >= MAX_ATTEMPTS) return { status: 429, message: 'Too many attempts. Request a new OTP' };

  const match = await bcrypt.compare(otp, rec.otp_hash);
  if (!match) {
    await pool.query('UPDATE otps SET attempts = attempts + 1 WHERE id = $1', [rec.id]);
    return { status: 400, message: 'Incorrect OTP' };
  }
  await pool.query('UPDATE otps SET is_used = TRUE WHERE id = $1', [rec.id]);
  return null;
}

// POST /api/auth/register  { name, email, password }
router.post('/register', async (req, res, next) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !isEmail(email)) {
      return res.status(400).json({ success: false, message: 'Valid name and email are required' });
    }
    if (!isStrongPassword(password)) {
      return res.status(400).json({ success: false, message: 'Password must be at least 8 characters' });
    }
    const existing = await findUser(email);
    if (existing?.is_verified) {
      return res.status(409).json({ success: false, message: 'Email already registered and verified' });
    }
    const passwordHash = await bcrypt.hash(password, 10);
    if (existing) {
      // unverified user registering again: refresh their details
      await pool.query('UPDATE users SET name = $1, password_hash = $2 WHERE id = $3',
        [name.trim(), passwordHash, existing.id]);
      return res.json({ success: true, message: 'Registration updated, please verify your email' });
    }
    await pool.query('INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3)',
      [name.trim(), email.toLowerCase(), passwordHash]);
    res.status(201).json({ success: true, message: 'User registered' });
  } catch (err) { next(err); }
});

// POST /api/auth/send-otp  { email }
router.post('/send-otp', async (req, res, next) => {
  try {
    const { email } = req.body;
    if (!isEmail(email)) return res.status(400).json({ success: false, message: 'Valid email required' });
    const user = await findUser(email);
    if (!user) return res.status(404).json({ success: false, message: 'User not found. Register first' });
    if (user.is_verified) return res.status(400).json({ success: false, message: 'Email already verified' });
    await issueOtp(user, 'verify');
    res.json({ success: true, message: 'OTP sent to your email' });
  } catch (err) { next(err); }
});

// POST /api/auth/resend-otp  { email }
router.post('/resend-otp', async (req, res, next) => {
  try {
    const { email } = req.body;
    if (!isEmail(email)) return res.status(400).json({ success: false, message: 'Valid email required' });
    const user = await findUser(email);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    if (user.is_verified) return res.status(400).json({ success: false, message: 'Email already verified' });
    const recent = await pool.query(
      `SELECT 1 FROM otps WHERE user_id = $1 AND purpose = 'verify'
       AND created_at > NOW() - ($2 || ' seconds')::interval`,
      [user.id, RESEND_COOLDOWN_SEC]
    );
    if (recent.rows.length) {
      return res.status(429).json({ success: false, message: `Please wait ${RESEND_COOLDOWN_SEC} seconds before resending` });
    }
    await issueOtp(user, 'verify');
    res.json({ success: true, message: 'New OTP sent' });
  } catch (err) { next(err); }
});

// POST /api/auth/verify-otp  { email, otp }
router.post('/verify-otp', async (req, res, next) => {
  try {
    const { email, otp } = req.body;
    if (!isEmail(email) || !/^\d{6}$/.test(otp || '')) {
      return res.status(400).json({ success: false, message: 'Email and a 6-digit OTP are required' });
    }
    const user = await findUser(email);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    if (user.is_verified) return res.status(400).json({ success: false, message: 'Email already verified' });

    const problem = await checkOtp(user.id, otp, 'verify');
    if (problem) return res.status(problem.status).json({ success: false, message: problem.message });

    await pool.query('UPDATE users SET is_verified = TRUE WHERE id = $1', [user.id]);
    res.json({ success: true, message: 'Email verified successfully' });
  } catch (err) { next(err); }
});

// POST /api/auth/login  { email, password }  -> returns JWT
router.post('/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!isEmail(email) || !password) {
      return res.status(400).json({ success: false, message: 'Email and password are required' });
    }
    const user = await findUser(email);
    const ok = user && user.password_hash && await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ success: false, message: 'Invalid email or password' });
    if (!user.is_verified) {
      return res.status(403).json({ success: false, message: 'Please verify your email before logging in' });
    }
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '1h' }
    );
    res.json({
      success: true,
      message: 'Login successful',
      token,
      user: { id: user.id, name: user.name, email: user.email },
    });
  } catch (err) { next(err); }
});

// POST /api/auth/forgot-password  { email }
router.post('/forgot-password', async (req, res, next) => {
  try {
    const { email } = req.body;
    if (!isEmail(email)) return res.status(400).json({ success: false, message: 'Valid email required' });
    const generic = { success: true, message: 'If this email is registered, an OTP has been sent' };
    const user = await findUser(email);
    if (!user) return res.json(generic); // do not reveal whether the email exists

    const recent = await pool.query(
      `SELECT 1 FROM otps WHERE user_id = $1 AND purpose = 'reset'
       AND created_at > NOW() - ($2 || ' seconds')::interval`,
      [user.id, RESEND_COOLDOWN_SEC]
    );
    if (recent.rows.length) {
      return res.status(429).json({ success: false, message: `Please wait ${RESEND_COOLDOWN_SEC} seconds before requesting again` });
    }
    await issueOtp(user, 'reset');
    res.json(generic);
  } catch (err) { next(err); }
});

// POST /api/auth/reset-password  { email, otp, newPassword }
router.post('/reset-password', async (req, res, next) => {
  try {
    const { email, otp, newPassword } = req.body;
    if (!isEmail(email) || !/^\d{6}$/.test(otp || '')) {
      return res.status(400).json({ success: false, message: 'Email and a 6-digit OTP are required' });
    }
    if (!isStrongPassword(newPassword)) {
      return res.status(400).json({ success: false, message: 'Password must be at least 8 characters' });
    }
    const user = await findUser(email);
    if (!user) return res.status(400).json({ success: false, message: 'Invalid request' });

    const problem = await checkOtp(user.id, otp, 'reset');
    if (problem) return res.status(problem.status).json({ success: false, message: problem.message });

    const passwordHash = await bcrypt.hash(newPassword, 10);
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [passwordHash, user.id]);
    res.json({ success: true, message: 'Password changed successfully. You can now log in' });
  } catch (err) { next(err); }
});

// GET /api/auth/me  (protected, needs Authorization: Bearer <token>)
router.get('/me', requireAuth, async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, name, email, is_verified, created_at FROM users WHERE id = $1',
      [req.user.id]
    );
    if (!rows[0]) return res.status(404).json({ success: false, message: 'User not found' });
    res.json({ success: true, user: rows[0] });
  } catch (err) { next(err); }
});

module.exports = router;