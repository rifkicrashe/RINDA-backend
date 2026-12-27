import { verifyToken } from './security.js';

export function createAuthMiddleware(db) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : req.query.token;
    if (!token) {
      return res.status(401).json({ error: 'Autentikasi diperlukan' });
    }
    const payload = verifyToken(token);
    if (!payload || !payload.sub || !payload.sid) {
      return res.status(401).json({ error: 'Token tidak valid atau kedaluwarsa' });
    }
    const session = db
      .prepare('SELECT id, user_id, revoked_at FROM sessions WHERE id = ? AND user_id = ?')
      .get(payload.sid, payload.sub);
    if (!session || session.revoked_at) {
      return res.status(401).json({ error: 'Sesi telah dicabut' });
    }
    const user = db
      .prepare('SELECT id, email, username, display_name, email_verified FROM users WHERE id = ?')
      .get(payload.sub);
    if (!user) {
      return res.status(401).json({ error: 'Pengguna tidak ditemukan' });
    }
    db.prepare('UPDATE sessions SET last_active_at = ? WHERE id = ?').run(Date.now(), session.id);
    req.user = user;
    req.sessionId = session.id;
    next();
  };
}

export function isBlockedBetween(db, userA, userB) {
  const row = db
    .prepare('SELECT 1 FROM blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?) LIMIT 1')
    .get(userA, userB, userB, userA);
  return Boolean(row);
}
