import crypto from 'node:crypto';
import { config } from './config.js';

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  const [salt, keyHex] = String(storedHash || '').split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

export function signJwt(payload, expiresInSec = 60 * 60 * 24 * 30) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(
    JSON.stringify({ ...payload, iat: now, exp: now + expiresInSec })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', config.jwtSecret)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

export function verifyJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', config.jwtSecret)
    .update(`${header}.${body}`)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (parsed.exp && Math.floor(Date.now() / 1000) > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function createRateLimiter({ windowMs, max, keyPrefix = 'rl' }) {
  const hits = new Map();
  return function rateLimit(req, res, next) {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const key = `${keyPrefix}:${req.user?.id || ip}`;
    const now = Date.now();
    let entry = hits.get(key);
    if (!entry || now > entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;
    if (entry.count > max) {
      return res.status(429).json({
        error: 'Too many requests, please try again later.',
        retryAfterSec: Math.ceil((entry.resetAt - now) / 1000),
      });
    }
    next();
  };
}

export function requireAuth(db) {
  return function authMiddleware(req, res, next) {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    const payload = verifyJwt(token);
    if (!payload?.sub || !payload?.sid) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    const tokenHash = hashToken(token);
    const session = db
      .prepare(
        `SELECT s.id, s.user_id, s.expires_at, s.revoked_at, u.username, u.email, u.display_name, u.is_deleted
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.id = ? AND s.token_hash = ?`
      )
      .get(payload.sid, tokenHash);

    if (!session || session.revoked_at || session.is_deleted || session.expires_at < Date.now()) {
      return res.status(401).json({ error: 'Session expired or revoked' });
    }

    db.prepare('UPDATE sessions SET last_active_at = ? WHERE id = ?').run(Date.now(), session.id);
    req.user = {
      id: session.user_id,
      sessionId: session.id,
      username: session.username,
      email: session.email,
      displayName: session.display_name,
    };
    next();
  };
}

export function isValidUsername(username) {
  return typeof username === 'string' && /^[a-z0-9_]{3,24}$/.test(username);
}

export function isValidEmail(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 160;
}

export function isBlockedBetween(db, userA, userB) {
  const row = db
    .prepare(
      'SELECT 1 FROM blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?) LIMIT 1'
    )
    .get(userA, userB, userB, userA);
  return Boolean(row);
}

export function validateMagicBytes(buffer, declaredMime) {
  if (!buffer || buffer.length === 0) return false;
  const hex = buffer.subarray(0, 12).toString('hex').toLowerCase();
  if (declaredMime === 'image/jpeg') return hex.startsWith('ffd8ff');
  if (declaredMime === 'image/png') return hex.startsWith('89504e47');
  if (declaredMime === 'image/webp') return hex.startsWith('52494646') && buffer.subarray(8, 12).toString('ascii') === 'WEBP';
  if (declaredMime === 'image/gif') return hex.startsWith('47494638');
  if (declaredMime === 'application/pdf') return buffer.subarray(0, 4).toString('ascii') === '%PDF';
  if (declaredMime === 'application/zip') return hex.startsWith('504b0304') || hex.startsWith('504b0506');
  return true;
}
