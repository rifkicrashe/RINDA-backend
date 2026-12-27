import { WebSocketServer } from 'ws';
import { verifyToken, generateId } from './security.js';
import { isBlockedBetween } from './middleware.js';

export function attachRealtimeServer(server, db) {
  const wss = new WebSocketServer({ server, path: '/ws' });
  const userSockets = new Map(); // userId -> Set<WebSocket>

  function sendToUser(userId, event, data) {
    const sockets = userSockets.get(userId);
    if (!sockets) return false;
    const payload = JSON.stringify({ event, data, ts: Date.now() });
    let delivered = false;
    for (const ws of sockets) {
      if (ws.readyState === 1) {
        ws.send(payload);
        delivered = true;
      }
    }
    return delivered;
  }

  function broadcastToConversation(conversationId, event, data, excludeUserId = null) {
    const members = db
      .prepare('SELECT user_id FROM conversation_members WHERE conversation_id = ?')
      .all(conversationId);
    for (const m of members) {
      if (excludeUserId && m.user_id === excludeUserId) continue;
      sendToUser(m.user_id, event, data);
    }
  }

  function broadcastPresence(userId, isOnline) {
    const user = db
      .prepare('SELECT show_online_status, show_last_seen, last_seen_at FROM users WHERE id = ?')
      .get(userId);
    if (!user) return;
    const peers = db
      .prepare(`
        SELECT DISTINCT cm2.user_id
        FROM conversation_members cm1
        JOIN conversation_members cm2 ON cm1.conversation_id = cm2.conversation_id
        WHERE cm1.user_id = ? AND cm2.user_id != ?
      `)
      .all(userId, userId);
    const payload = {
      userId,
      isOnline: user.show_online_status ? isOnline : false,
      lastSeenAt: user.show_last_seen ? user.last_seen_at : 0,
    };
    for (const p of peers) {
      if (!isBlockedBetween(db, userId, p.user_id)) {
        sendToUser(p.user_id, 'presence', payload);
      }
    }
  }

  wss.on('connection', (ws, req) => {
    const url = new URL(req.url, 'http://localhost');
    const token = url.searchParams.get('token');
    const payload = verifyToken(token);
    if (!payload || !payload.sub || !payload.sid) {
      ws.close(4001, 'Unauthorized');
      return;
    }
    const session = db
      .prepare('SELECT id, revoked_at FROM sessions WHERE id = ? AND user_id = ?')
      .get(payload.sid, payload.sub);
    if (!session || session.revoked_at) {
      ws.close(4001, 'Session revoked');
      return;
    }

    const userId = payload.sub;
    ws.userId = userId;
    ws.sessionId = payload.sid;
    ws.isAlive = true;

    if (!userSockets.has(userId)) {
      userSockets.set(userId, new Set());
    }
    userSockets.get(userId).add(ws);

    const now = Date.now();
    db.prepare('UPDATE users SET is_online = 1, last_seen_at = ? WHERE id = ?').run(now, userId);
    broadcastPresence(userId, true);

    ws.send(JSON.stringify({ event: 'connected', data: { userId, serverTime: now } }));

    ws.on('pong', () => {
      ws.isAlive = true;
    });

    ws.on('message', (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString());
      } catch {
        return;
      }
      const { event, data } = msg || {};
      if (!event) return;

      if (event === 'ping') {
        ws.send(JSON.stringify({ event: 'pong', data: { ts: Date.now() } }));
        return;
      }

      if (event === 'typing' && data?.conversationId) {
        const member = db
          .prepare('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
          .get(data.conversationId, userId);
        if (member) {
          broadcastToConversation(
            data.conversationId,
            'typing',
            { conversationId: data.conversationId, userId, isTyping: Boolean(data.isTyping) },
            userId
          );
        }
        return;
      }

      // WebRTC Signaling
      if (event.startsWith('call_') && data?.targetUserId) {
        if (isBlockedBetween(db, userId, data.targetUserId)) {
          sendToUser(userId, 'call_error', { reason: 'blocked', callId: data.callId });
          return;
        }
        const nowTs = Date.now();
        if (event === 'call_offer') {
          const callId = data.callId || generateId('call');
          const caller = db.prepare('SELECT id, username, display_name, avatar_media_id FROM users WHERE id = ?').get(userId);
          db.prepare(
            'INSERT OR IGNORE INTO call_logs (id, conversation_id, caller_id, callee_id, call_type, status, started_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
          ).run(callId, data.conversationId || null, userId, data.targetUserId, data.callType === 'video' ? 'video' : 'voice', 'ringing', nowTs);

          const delivered = sendToUser(data.targetUserId, 'call_offer', {
            callId,
            fromUserId: userId,
            callerName: caller?.display_name || caller?.username || 'Pengguna RINDA',
            callerAvatarMediaId: caller?.avatar_media_id || null,
            conversationId: data.conversationId || null,
            callType: data.callType === 'video' ? 'video' : 'voice',
            sdp: data.sdp,
          });
          sendToUser(userId, 'call_ringing', { callId, targetOnline: delivered });
          return;
        }

        if (event === 'call_answer' && data.callId) {
          db.prepare('UPDATE call_logs SET status = ?, answered_at = ? WHERE id = ? AND callee_id = ?')
            .run('active', nowTs, data.callId, userId);
          sendToUser(data.targetUserId, 'call_answer', { callId: data.callId, fromUserId: userId, sdp: data.sdp });
          return;
        }

        if (event === 'call_ice' && data.callId) {
          sendToUser(data.targetUserId, 'call_ice', { callId: data.callId, fromUserId: userId, candidate: data.candidate });
          return;
        }

        if ((event === 'call_reject' || event === 'call_busy' || event === 'call_end') && data.callId) {
          const row = db.prepare('SELECT started_at, answered_at, status FROM call_logs WHERE id = ?').get(data.callId);
          const finalStatus =
            event === 'call_reject' ? 'rejected' : event === 'call_busy' ? 'busy' : row?.answered_at ? 'ended' : 'missed';
          const durationSec = row?.answered_at ? Math.max(0, Math.round((nowTs - row.answered_at) / 1000)) : 0;
          db.prepare('UPDATE call_logs SET status = ?, ended_at = ?, duration_sec = ? WHERE id = ?')
            .run(finalStatus, nowTs, durationSec, data.callId);
          sendToUser(data.targetUserId, event, { callId: data.callId, fromUserId: userId, durationSec });
          return;
        }
      }
    });

    ws.on('close', () => {
      const set = userSockets.get(userId);
      if (set) {
        set.delete(ws);
        if (set.size === 0) {
          userSockets.delete(userId);
          if (db.isOpen) {
            const lastSeen = Date.now();
            db.prepare('UPDATE users SET is_online = 0, last_seen_at = ? WHERE id = ?').run(lastSeen, userId);
            broadcastPresence(userId, false);
          }
        }
      }
    });
  });

  const heartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (!ws.isAlive) {
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
  }, 30000);
  heartbeat.unref();

  server.on('close', () => {
    clearInterval(heartbeat);
    for (const ws of wss.clients) ws.terminate();
    wss.close();
  });

  return {
    wss,
    sendToUser,
    broadcastToConversation,
    isUserOnline: (userId) => (userSockets.get(userId)?.size || 0) > 0,
  };
}
