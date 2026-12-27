import crypto from 'node:crypto';
import express from 'express';
import { config } from '../config.js';
import {
  hashPassword,
  verifyPassword,
  hashToken,
  signJwt,
  requireAuth,
  createRateLimiter,
  isValidEmail,
  isValidUsername,
} from '../security.js';

export function createAuthRouter(db) {
  const router = express.Router();
  const authLimiter = createRateLimiter({ windowMs: 60_000, max: 20, keyPrefix: 'auth' });

  function issueSession(user, deviceName = 'Android', platform = 'android') {
    const sid = crypto.randomUUID();
    const now = Date.now();
    const expiresAt = now + 1000 * 60 * 60 * 24 * 30;
    const token = signJwt({ sub: user.id, sid, username: user.username });
    db.prepare(
      `INSERT INTO sessions (id, user_id, token_hash, device_name, platform, last_active_at, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(sid, user.id, hashToken(token), deviceName.slice(0, 80), platform.slice(0, 30), now, expiresAt, now);
    return { token, sessionId: sid, expiresAt };
  }

  function createEmailToken(userId, purpose) {
    const rawCode = String(crypto.randomInt(100000, 999999));
    const id = crypto.randomUUID();
    const now = Date.now();
    db.prepare(
      `INSERT INTO email_tokens (id, user_id, purpose, token_hash, code, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, userId, purpose, hashToken(`${userId}:${purpose}:${rawCode}`), rawCode, now + 15 * 60_000, now);
    return rawCode;
  }

  router.post('/register', authLimiter, (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const username = String(req.body?.username || '').trim().toLowerCase();
    const displayName = String(req.body?.displayName || '').trim();
    const password = String(req.body?.password || '');
    const deviceName = String(req.body?.deviceName || 'Android');

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Valid email is required' });
    }
    if (!isValidUsername(username)) {
      return res.status(400).json({
        error: 'Username must be 3-24 characters (lowercase letters, numbers, underscore)',
      });
    }
    if (displayName.length < 2 || displayName.length > 60) {
      return res.status(400).json({ error: 'Display name must be 2-60 characters' });
    }
    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({ error: 'Password must be 8-128 characters' });
    }

    const existingEmail = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existingEmail) {
      return res.status(409).json({ error: 'Email already registered' });
    }
    const existingUsername = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
    if (existingUsername) {
      return res.status(409).json({ error: 'Username already taken' });
    }

    const id = crypto.randomUUID();
    const now = Date.now();
    const verified = config.autoVerifyEmailInDev ? 1 : 0;
    db.prepare(
      `INSERT INTO users (id, email, username, display_name, password_hash, email_verified, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, email, username, displayName, hashPassword(password), verified, now, now);

    const verificationCode = verified ? null : createEmailToken(id, 'verify_email');
    const user = { id, email, username, display_name: displayName, email_verified: verified };
    const session = issueSession(user, deviceName);

    res.status(201).json({
      user: {
        id,
        email,
        username,
        displayName,
        emailVerified: Boolean(verified),
        bio: '',
        statusText: 'Hey, I am using RINDA',
      },
      token: session.token,
      sessionId: session.sessionId,
      verificationRequired: !verified,
      // Returned only in non-production when SMTP is not configured so local E2E testing works
      devVerificationCode: config.env !== 'production' ? verificationCode : undefined,
    });
  });

  router.post('/verify-email', authLimiter, (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || '').trim();
    const user = db.prepare('SELECT id, email_verified FROM users WHERE email = ? AND is_deleted = 0').get(email);
    if (!user) return res.status(404).json({ error: 'Account not found' });
    if (user.email_verified) return res.json({ verified: true });

    const tokenRow = db
      .prepare(
        `SELECT id, expires_at, used_at FROM email_tokens
         WHERE user_id = ? AND purpose = 'verify_email' AND code = ?
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(user.id, code);

    if (!tokenRow || tokenRow.used_at || tokenRow.expires_at < Date.now()) {
      return res.status(400).json({ error: 'Invalid or expired verification code' });
    }
    const now = Date.now();
    db.prepare('UPDATE email_tokens SET used_at = ? WHERE id = ?').run(now, tokenRow.id);
    db.prepare('UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?').run(now, user.id);
    res.json({ verified: true });
  });

  router.post('/login', authLimiter, (req, res) => {
    const identifier = String(req.body?.identifier || req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const deviceName = String(req.body?.deviceName || 'Android');

    const user = db
      .prepare('SELECT * FROM users WHERE (email = ? OR username = ?) AND is_deleted = 0')
      .get(identifier, identifier);

    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const session = issueSession(user, deviceName);
    res.json({
      user: {
        id: user.id,
        email: user.email,
        username: user.username,
        displayName: user.display_name,
        bio: user.bio,
        statusText: user.status_text,
        avatarMediaId: user.avatar_media_id,
        emailVerified: Boolean(user.email_verified),
      },
      token: session.token,
      sessionId: session.sessionId,
    });
  });

  router.post('/forgot-password', authLimiter, (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const user = db.prepare('SELECT id FROM users WHERE email = ? AND is_deleted = 0').get(email);
    let code;
    if (user) {
      code = createEmailToken(user.id, 'reset_password');
    }
    res.json({
      message: 'If the email exists, a reset code has been issued.',
      devResetCode: config.env !== 'production' ? code : undefined,
    });
  });

  router.post('/reset-password', authLimiter, (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || '').trim();
    const newPassword = String(req.body?.newPassword || '');
    if (newPassword.length < 8 || newPassword.length > 128) {
      return res.status(400).json({ error: 'Password must be 8-128 characters' });
    }
    const user = db.prepare('SELECT id FROM users WHERE email = ? AND is_deleted = 0').get(email);
    if (!user) return res.status(400).json({ error: 'Invalid reset request' });

    const tokenRow = db
      .prepare(
        `SELECT id, expires_at, used_at FROM email_tokens
         WHERE user_id = ? AND purpose = 'reset_password' AND code = ?
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(user.id, code);
    if (!tokenRow || tokenRow.used_at || tokenRow.expires_at < Date.now()) {
      return res.status(400).json({ error: 'Invalid or expired reset code' });
    }

    const now = Date.now();
    db.prepare('UPDATE email_tokens SET used_at = ? WHERE id = ?').run(now, tokenRow.id);
    db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(
      hashPassword(newPassword),
      now,
      user.id
    );
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(now, user.id);
    res.json({ reset: true });
  });

  router.post('/logout', requireAuth(db), (req, res) => {
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ?').run(Date.now(), req.user.sessionId);
    res.json({ loggedOut: true });
  });

  router.get('/sessions', requireAuth(db), (req, res) => {
    const rows = db
      .prepare(
        `SELECT id, device_name, platform, last_active_at, created_at
         FROM sessions
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
         ORDER BY last_active_at DESC`
      )
      .all(req.user.id, Date.now());
    res.json({
      sessions: rows.map((r) => ({
        id: r.id,
        deviceName: r.device_name,
        platform: r.platform,
        lastActiveAt: r.last_active_at,
        createdAt: r.created_at,
        isCurrent: r.id === req.user.sessionId,
      })),
    });
  });

  router.delete('/sessions/:id', requireAuth(db), (req, res) => {
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ?').run(
      Date.now(),
      req.params.id,
      req.user.id
    );
    res.json({ revoked: true });
  });

  router.post('/fcm-token', requireAuth(db), (req, res) => {
    const fcmToken = String(req.body?.fcmToken || '').trim();
    db.prepare('UPDATE sessions SET fcm_token = ? WHERE id = ?').run(fcmToken || null, req.user.sessionId);
    res.json({ updated: true });
  });

  router.delete('/account', requireAuth(db), (req, res) => {
    const password = String(req.body?.password || '');
    const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Password confirmation failed' });
    }
    const now = Date.now();
    db.prepare('DELETE FROM location_shares WHERE owner_id = ? OR viewer_id = ?').run(req.user.id, req.user.id);
    db.prepare('DELETE FROM user_locations WHERE user_id = ?').run(req.user.id);
    db.prepare('DELETE FROM location_history WHERE user_id = ?').run(req.user.id);
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ?').run(now, req.user.id);
    db.prepare(
      `UPDATE users
       SET is_deleted = 1,
           email = ?,
           username = ?,
           display_name = 'Deleted User',
           bio = '',
           status_text = '',
           avatar_media_id = NULL,
           updated_at = ?
       WHERE id = ?`
    ).run(`deleted_${req.user.id}@deleted.rinda`, `deleted_${req.user.id.slice(0, 12)}`, now, req.user.id);

    res.json({ deleted: true });
  });

  return router;
}
