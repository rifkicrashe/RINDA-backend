import crypto from 'node:crypto';
import express from 'express';
import { config } from '../config.js';
import { requireAuth, createRateLimiter, isBlockedBetween } from '../security.js';

export function createLocationRouter(db, wsHub) {
  const router = express.Router();
  const auth = requireAuth(db);
  const updateLimiter = createRateLimiter({ windowMs: 60_000, max: 60, keyPrefix: 'loc' });

  // Request or invite a family/partner relationship.
  // mode: 'share_mine' (I allow peer to view my location) or 'request_theirs' (I request to view peer's location; starts pending until peer accepts!)
  router.post('/invite', auth, (req, res) => {
    const peerId = String(req.body?.peerId || '').trim();
    const label = String(req.body?.label || 'Family').trim().slice(0, 32);
    const mode = req.body?.mode === 'share_mine' ? 'share_mine' : 'request_theirs';

    if (!peerId || peerId === req.user.id) {
      return res.status(400).json({ error: 'Valid peerId is required' });
    }
    const peer = db.prepare('SELECT id, is_deleted FROM users WHERE id = ?').get(peerId);
    if (!peer || peer.is_deleted) return res.status(404).json({ error: 'User not found' });
    if (isBlockedBetween(db, req.user.id, peerId)) {
      return res.status(403).json({ error: 'Cannot connect with blocked user' });
    }

    const ownerId = mode === 'share_mine' ? req.user.id : peerId;
    const viewerId = mode === 'share_mine' ? peerId : req.user.id;
    const status = mode === 'share_mine' ? 'active' : 'pending';
    const now = Date.now();
    const id = crypto.randomUUID();

    db.prepare(
      `INSERT INTO location_shares (id, owner_id, viewer_id, status, label, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(owner_id, viewer_id) DO UPDATE SET
         status = excluded.status,
         label = excluded.label,
         updated_at = excluded.updated_at`
    ).run(id, ownerId, viewerId, status, label, now, now);

    wsHub.sendToUser(peerId, {
      type: 'location:share_updated',
      ownerId,
      viewerId,
      status,
    });

    res.status(201).json({ ownerId, viewerId, status, label });
  });

  // Owner accepts a pending request from viewer_id
  router.post('/accept', auth, (req, res) => {
    const viewerId = String(req.body?.viewerId || '').trim();
    if (!viewerId) return res.status(400).json({ error: 'viewerId is required' });
    if (isBlockedBetween(db, req.user.id, viewerId)) {
      return res.status(403).json({ error: 'Blocked user' });
    }
    const share = db
      .prepare('SELECT * FROM location_shares WHERE owner_id = ? AND viewer_id = ?')
      .get(req.user.id, viewerId);
    if (!share) return res.status(404).json({ error: 'Share request not found' });

    const now = Date.now();
    db.prepare("UPDATE location_shares SET status = 'active', updated_at = ? WHERE id = ?").run(now, share.id);
    wsHub.sendToUser(viewerId, {
      type: 'location:share_updated',
      ownerId: req.user.id,
      viewerId,
      status: 'active',
    });
    res.json({ accepted: true, viewerId });
  });

  // Revoke or disconnect sharing in either direction
  router.delete('/shares/:peerId', auth, (req, res) => {
    const peerId = req.params.peerId;
    const now = Date.now();
    db.prepare(
      "UPDATE location_shares SET status = 'revoked', updated_at = ? WHERE (owner_id = ? AND viewer_id = ?) OR (owner_id = ? AND viewer_id = ?)"
    ).run(now, req.user.id, peerId, peerId, req.user.id);

    wsHub.sendToUser(peerId, {
      type: 'location:share_revoked',
      byUserId: req.user.id,
    });
    res.json({ revoked: true });
  });

  // Transparency: list who can see my location and whose location I can see
  router.get('/shares', auth, (req, res) => {
    const sharingWith = db
      .prepare(
        `SELECT ls.viewer_id AS peer_id, ls.status, ls.label, ls.updated_at,
                u.username, u.display_name, u.avatar_media_id
         FROM location_shares ls JOIN users u ON u.id = ls.viewer_id
         WHERE ls.owner_id = ? AND ls.status != 'revoked' AND u.is_deleted = 0`
      )
      .all(req.user.id);

    const viewingFrom = db
      .prepare(
        `SELECT ls.owner_id AS peer_id, ls.status, ls.label, ls.updated_at,
                u.username, u.display_name, u.avatar_media_id
         FROM location_shares ls JOIN users u ON u.id = ls.owner_id
         WHERE ls.viewer_id = ? AND ls.status != 'revoked' AND u.is_deleted = 0`
      )
      .all(req.user.id);

    res.json({
      sharingWith: sharingWith.map((r) => ({
        peerId: r.peer_id,
        username: r.username,
        displayName: r.display_name,
        avatarMediaId: r.avatar_media_id,
        status: r.status,
        label: r.label,
        updatedAt: r.updated_at,
      })),
      viewingFrom: viewingFrom.map((r) => ({
        peerId: r.peer_id,
        username: r.username,
        displayName: r.display_name,
        avatarMediaId: r.avatar_media_id,
        status: r.status,
        label: r.label,
        updatedAt: r.updated_at,
      })),
    });
  });

  // Update own location (validated & rate-limited; distinguishes recordedAt vs receivedAt)
  router.post('/update', auth, updateLimiter, (req, res) => {
    const lat = Number(req.body?.latitude);
    const lng = Number(req.body?.longitude);
    const accuracyM = Number(req.body?.accuracyM ?? 0);
    const speedMps = Number(req.body?.speedMps ?? 0);
    const bearing = Number(req.body?.bearing ?? 0);
    const provider = String(req.body?.provider || 'gps').slice(0, 24);
    const isMoving = Boolean(req.body?.isMoving) ? 1 : 0;
    const recordedAt = Number(req.body?.recordedAt || Date.now());
    const now = Date.now();

    if (
      !Number.isFinite(lat) ||
      !Number.isFinite(lng) ||
      lat < -90 ||
      lat > 90 ||
      lng < -180 ||
      lng > 180 ||
      (lat === 0 && lng === 0)
    ) {
      return res.status(400).json({ error: 'Invalid coordinates' });
    }
    if (!Number.isFinite(accuracyM) || accuracyM < 0 || accuracyM > 10000) {
      return res.status(400).json({ error: 'Invalid accuracy value' });
    }

    db.prepare(
      `INSERT INTO user_locations (user_id, latitude, longitude, accuracy_m, speed_mps, bearing, provider, is_moving, recorded_at, received_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         latitude = excluded.latitude,
         longitude = excluded.longitude,
         accuracy_m = excluded.accuracy_m,
         speed_mps = excluded.speed_mps,
         bearing = excluded.bearing,
         provider = excluded.provider,
         is_moving = excluded.is_moving,
         recorded_at = excluded.recorded_at,
         received_at = excluded.received_at`
    ).run(req.user.id, lat, lng, accuracyM, speedMps, bearing, provider, isMoving, recordedAt, now);

    db.prepare(
      `INSERT INTO location_history (id, user_id, latitude, longitude, accuracy_m, recorded_at, received_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(crypto.randomUUID(), req.user.id, lat, lng, accuracyM, recordedAt, now);

    // Retention cleanup
    const cutoff = now - config.locationRetentionHours * 3600 * 1000;
    db.prepare('DELETE FROM location_history WHERE user_id = ? AND received_at < ?').run(req.user.id, cutoff);

    // Broadcast ONLY to authorized active viewers who are not blocked
    const viewers = db
      .prepare("SELECT viewer_id FROM location_shares WHERE owner_id = ? AND status = 'active'")
      .all(req.user.id);

    for (const v of viewers) {
      if (isBlockedBetween(db, req.user.id, v.viewer_id)) continue;
      wsHub.sendToUser(v.viewer_id, {
        type: 'location:update',
        userId: req.user.id,
        latitude: lat,
        longitude: lng,
        accuracyM,
        speedMps,
        bearing,
        provider,
        isMoving: Boolean(isMoving),
        recordedAt,
        receivedAt: now,
      });
    }

    res.json({ updated: true, receivedAt: now });
  });

  // Fetch latest locations for authorized family/partner members only
  router.get('/family', auth, (req, res) => {
    const now = Date.now();
    const rows = db
      .prepare(
        `SELECT ls.owner_id, ls.label, u.username, u.display_name, u.avatar_media_id,
                ul.latitude, ul.longitude, ul.accuracy_m, ul.speed_mps, ul.bearing,
                ul.provider, ul.is_moving, ul.recorded_at, ul.received_at
         FROM location_shares ls
         JOIN users u ON u.id = ls.owner_id
         LEFT JOIN user_locations ul ON ul.user_id = ls.owner_id
         WHERE ls.viewer_id = ? AND ls.status = 'active' AND u.is_deleted = 0`
      )
      .all(req.user.id);

    const members = rows
      .filter((r) => !isBlockedBetween(db, req.user.id, r.owner_id))
      .map((r) => {
        const hasLocation = r.latitude !== null && r.longitude !== null;
        const ageSec = hasLocation ? Math.max(0, Math.round((now - r.recorded_at) / 1000)) : null;
        return {
          userId: r.owner_id,
          username: r.username,
          displayName: r.display_name,
          avatarMediaId: r.avatar_media_id,
          label: r.label,
          hasLocation,
          latitude: r.latitude,
          longitude: r.longitude,
          accuracyM: r.accuracy_m,
          speedMps: r.speed_mps,
          bearing: r.bearing,
          provider: r.provider,
          isMoving: Boolean(r.is_moving),
          recordedAt: r.recorded_at,
          receivedAt: r.received_at,
          isStale: ageSec !== null ? ageSec > 300 : true,
          ageSec,
        };
      });

    res.json({ members, serverTime: now });
  });

  return router;
}
