import express from 'express';
import { config } from '../config.js';
import { requireAuth } from '../security.js';

export function createCallsRouter(db) {
  const router = express.Router();
  const auth = requireAuth(db);

  router.get('/ice-servers', auth, (req, res) => {
    const iceServers = config.stunUrls.map((url) => ({ urls: url }));
    if (config.turnUrl) {
      iceServers.push({
        urls: config.turnUrl,
        username: config.turnUsername,
        credential: config.turnCredential,
      });
    }
    res.json({
      iceServers,
      turnConfigured: Boolean(config.turnUrl),
    });
  });

  router.get('/history', auth, (req, res) => {
    const rows = db
      .prepare(
        `SELECT c.*,
                caller.username AS caller_username, caller.display_name AS caller_name, caller.avatar_media_id AS caller_avatar,
                callee.username AS callee_username, callee.display_name AS callee_name, callee.avatar_media_id AS callee_avatar
         FROM calls c
         JOIN users caller ON caller.id = c.caller_id
         JOIN users callee ON callee.id = c.callee_id
         WHERE c.caller_id = ? OR c.callee_id = ?
         ORDER BY c.started_at DESC
         LIMIT 60`
      )
      .all(req.user.id, req.user.id);

    res.json({
      calls: rows.map((r) => {
        const isOutgoing = r.caller_id === req.user.id;
        return {
          id: r.id,
          callType: r.call_type,
          status: r.status,
          direction: isOutgoing ? 'outgoing' : 'incoming',
          peerId: isOutgoing ? r.callee_id : r.caller_id,
          peerUsername: isOutgoing ? r.callee_username : r.caller_username,
          peerName: isOutgoing ? r.callee_name : r.caller_name,
          peerAvatarMediaId: isOutgoing ? r.callee_avatar : r.caller_avatar,
          startedAt: r.started_at,
          answeredAt: r.answered_at,
          endedAt: r.ended_at,
          durationSec: r.duration_sec,
        };
      }),
    });
  });

  return router;
}
