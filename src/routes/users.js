import crypto from 'node:crypto';
import express from 'express';
import { requireAuth, createRateLimiter, isBlockedBetween } from '../security.js';

export function createUsersRouter(db, wsHub) {
  const router = express.Router();
  const auth = requireAuth(db);
  const searchLimiter = createRateLimiter({ windowMs: 60_000, max: 60, keyPrefix: 'search' });

  router.get('/me', auth, (req, res) => {
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    res.json({
      user: {
        id: u.id,
        email: u.email,
        username: u.username,
        displayName: u.display_name,
        bio: u.bio,
        statusText: u.status_text,
        avatarMediaId: u.avatar_media_id,
        emailVerified: Boolean(u.email_verified),
        onlineVisibility: u.online_visibility,
        lastSeenVisibility: u.last_seen_visibility,
        photoVisibility: u.photo_visibility,
        lockscreenPreview: Boolean(u.lockscreen_preview),
      },
    });
  });

  router.patch('/me', auth, (req, res) => {
    const allowedVisibility = new Set(['everyone', 'contacts', 'nobody']);
    const displayName =
      req.body?.displayName !== undefined ? String(req.body.displayName).trim().slice(0, 60) : undefined;
    const bio = req.body?.bio !== undefined ? String(req.body.bio).trim().slice(0, 240) : undefined;
    const statusText =
      req.body?.statusText !== undefined ? String(req.body.statusText).trim().slice(0, 120) : undefined;
    const onlineVisibility = allowedVisibility.has(req.body?.onlineVisibility)
      ? req.body.onlineVisibility
      : undefined;
    const lastSeenVisibility = allowedVisibility.has(req.body?.lastSeenVisibility)
      ? req.body.lastSeenVisibility
      : undefined;
    const photoVisibility = allowedVisibility.has(req.body?.photoVisibility)
      ? req.body.photoVisibility
      : undefined;
    const lockscreenPreview =
      typeof req.body?.lockscreenPreview === 'boolean' ? (req.body.lockscreenPreview ? 1 : 0) : undefined;
    const avatarMediaId =
      req.body?.avatarMediaId !== undefined ? (req.body.avatarMediaId ? String(req.body.avatarMediaId) : null) : undefined;

    const current = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    db.prepare(
      `UPDATE users SET
         display_name = ?,
         bio = ?,
         status_text = ?,
         avatar_media_id = ?,
         online_visibility = ?,
         last_seen_visibility = ?,
         photo_visibility = ?,
         lockscreen_preview = ?,
         updated_at = ?
       WHERE id = ?`
    ).run(
      displayName && displayName.length >= 2 ? displayName : current.display_name,
      bio !== undefined ? bio : current.bio,
      statusText !== undefined ? statusText : current.status_text,
      avatarMediaId !== undefined ? avatarMediaId : current.avatar_media_id,
      onlineVisibility || current.online_visibility,
      lastSeenVisibility || current.last_seen_visibility,
      photoVisibility || current.photo_visibility,
      lockscreenPreview !== undefined ? lockscreenPreview : current.lockscreen_preview,
      Date.now(),
      req.user.id
    );

    const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    res.json({
      user: {
        id: updated.id,
        username: updated.username,
        displayName: updated.display_name,
        bio: updated.bio,
        statusText: updated.status_text,
        avatarMediaId: updated.avatar_media_id,
        onlineVisibility: updated.online_visibility,
        lastSeenVisibility: updated.last_seen_visibility,
        photoVisibility: updated.photo_visibility,
        lockscreenPreview: Boolean(updated.lockscreen_preview),
      },
    });
  });

  router.get('/search', auth, searchLimiter, (req, res) => {
    const q = String(req.query.q || '').trim().toLowerCase().replace(/^@/, '');
    if (q.length < 2) {
      return res.json({ users: [] });
    }
    const rows = db
      .prepare(
        `SELECT id, username, display_name, bio, status_text, avatar_media_id,
                online_visibility, last_seen_visibility, photo_visibility, last_seen_at
         FROM users
         WHERE is_deleted = 0 AND id != ? AND (username LIKE ? OR LOWER(display_name) LIKE ?)
         LIMIT 25`
      )
      .all(req.user.id, `%${q}%`, `%${q}%`);

    const users = rows
      .filter((u) => !isBlockedBetween(db, req.user.id, u.id))
      .map((u) => ({
        id: u.id,
        username: u.username,
        displayName: u.display_name,
        bio: u.bio,
        statusText: u.status_text,
        avatarMediaId: u.photo_visibility === 'nobody' ? null : u.avatar_media_id,
        online: u.online_visibility === 'nobody' ? false : wsHub.isUserOnline(u.id),
        lastSeenAt: u.last_seen_visibility === 'nobody' ? null : u.last_seen_at,
      }));

    res.json({ users });
  });

  router.get('/by-username/:username', auth, (req, res) => {
    const username = String(req.params.username || '').trim().toLowerCase().replace(/^@/, '');
    const u = db
      .prepare(
        `SELECT id, username, display_name, bio, status_text, avatar_media_id,
                online_visibility, last_seen_visibility, photo_visibility, last_seen_at
         FROM users WHERE username = ? AND is_deleted = 0`
      )
      .get(username);
    if (!u || isBlockedBetween(db, req.user.id, u.id)) {
      return res.status(404).json({ error: 'User not found' });
    }
    res.json({
      user: {
        id: u.id,
        username: u.username,
        displayName: u.display_name,
        bio: u.bio,
        statusText: u.status_text,
        avatarMediaId: u.photo_visibility === 'nobody' ? null : u.avatar_media_id,
        online: u.online_visibility === 'nobody' ? false : wsHub.isUserOnline(u.id),
        lastSeenAt: u.last_seen_visibility === 'nobody' ? null : u.last_seen_at,
      },
    });
  });

  router.post('/:userId/block', auth, (req, res) => {
    const targetId = req.params.userId;
    if (targetId === req.user.id) return res.status(400).json({ error: 'Cannot block yourself' });
    db.prepare('INSERT OR IGNORE INTO blocks (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)').run(
      req.user.id,
      targetId,
      Date.now()
    );
    // Revoke any location shares in both directions when blocked
    db.prepare(
      "UPDATE location_shares SET status = 'revoked', updated_at = ? WHERE (owner_id = ? AND viewer_id = ?) OR (owner_id = ? AND viewer_id = ?)"
    ).run(Date.now(), req.user.id, targetId, targetId, req.user.id);
    res.json({ blocked: true });
  });

  router.delete('/:userId/block', auth, (req, res) => {
    db.prepare('DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ?').run(req.user.id, req.params.userId);
    res.json({ blocked: false });
  });

  router.get('/blocks/list', auth, (req, res) => {
    const rows = db
      .prepare(
        `SELECT u.id, u.username, u.display_name, b.created_at
         FROM blocks b JOIN users u ON u.id = b.blocked_id
         WHERE b.blocker_id = ?`
      )
      .all(req.user.id);
    res.json({ blocks: rows });
  });

  router.post('/:userId/report', auth, (req, res) => {
    const reason = String(req.body?.reason || 'abuse').slice(0, 80);
    const details = String(req.body?.details || '').slice(0, 500);
    db.prepare(
      'INSERT INTO reports (id, reporter_id, target_user_id, reason, details, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.user.id, req.params.userId, reason, details, Date.now());
    res.status(201).json({ reported: true });
  });

  return router;
}
