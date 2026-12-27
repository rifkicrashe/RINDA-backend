import crypto from 'node:crypto';
import { WebSocketServer } from 'ws';
import { verifyJwt, hashToken, isBlockedBetween } from './security.js';

export function attachWebSocket(server, db) {
  const wss = new WebSocketServer({ noServer: true });
  const userSockets = new Map(); // userId -> Set<ws>

  function addSocket(userId, ws) {
    let set = userSockets.get(userId);
    const wasOffline = !set || set.size === 0;
    if (!set) {
      set = new Set();
      userSockets.set(userId, set);
    }
    set.add(ws);
    if (wasOffline) {
      broadcastPresence(userId, true);
    }
  }

  function removeSocket(userId, ws) {
    const set = userSockets.get(userId);
    if (!set) return;
    set.delete(ws);
    if (set.size === 0) {
      userSockets.delete(userId);
      const now = Date.now();
      try {
        db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(now, userId);
        broadcastPresence(userId, false, now);
      } catch {
        // Database may already be closed during server shutdown
      }
    }
  }

  function sendToUser(userId, event) {
    const set = userSockets.get(userId);
    if (!set) return false;
    const payload = JSON.stringify(event);
    let sent = false;
    for (const ws of set) {
      if (ws.readyState === 1) {
        ws.send(payload);
        sent = true;
      }
    }
    return sent;
  }

  function sendToConversation(conversationId, event, excludeUserId = null) {
    const members = db
      .prepare('SELECT user_id FROM conversation_members WHERE conversation_id = ?')
      .all(conversationId);
    for (const m of members) {
      if (excludeUserId && m.user_id === excludeUserId) continue;
      sendToUser(m.user_id, event);
    }
  }

  function isUserOnline(userId) {
    const set = userSockets.get(userId);
    return Boolean(set && set.size > 0);
  }

  function broadcastPresence(userId, online, lastSeenAt = Date.now()) {
    const user = db
      .prepare('SELECT online_visibility, last_seen_visibility FROM users WHERE id = ?')
      .get(userId);
    if (!user || user.online_visibility === 'nobody') return;

    const peers = db
      .prepare(
        `SELECT DISTINCT cm2.user_id
         FROM conversation_members cm1
         JOIN conversation_members cm2 ON cm1.conversation_id = cm2.conversation_id
         WHERE cm1.user_id = ? AND cm2.user_id != ?`
      )
      .all(userId, userId);

    for (const p of peers) {
      if (isBlockedBetween(db, userId, p.user_id)) continue;
      sendToUser(p.user_id, {
        type: 'presence',
        userId,
        online,
        lastSeenAt: user.last_seen_visibility === 'nobody' ? null : lastSeenAt,
      });
    }
  }

  server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url || '/', 'http://localhost');
    if (url.pathname !== '/ws') {
      socket.destroy();
      return;
    }
    const token =
      url.searchParams.get('token') ||
      (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();

    const payload = verifyJwt(token);
    if (!payload?.sub || !payload?.sid) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }

    const session = db
      .prepare(
        `SELECT s.id, s.user_id, s.expires_at, s.revoked_at, u.username, u.display_name, u.is_deleted
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.id = ? AND s.token_hash = ?`
      )
      .get(payload.sid, hashToken(token));

    if (!session || session.revoked_at || session.is_deleted || session.expires_at < Date.now()) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.user = {
        id: session.user_id,
        sessionId: session.id,
        username: session.username,
        displayName: session.display_name,
      };
      wss.emit('connection', ws, req);
    });
  });

  wss.on('connection', (ws) => {
    const userId = ws.user.id;
    addSocket(userId, ws);
    ws.send(JSON.stringify({ type: 'connected', userId, serverTime: Date.now() }));

    ws.on('message', (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString('utf8'));
      } catch {
        return;
      }
      handleWsMessage(ws, msg);
    });

    ws.on('close', () => {
      removeSocket(userId, ws);
    });
  });

  function handleWsMessage(ws, msg) {
    const userId = ws.user.id;
    switch (msg.type) {
      case 'ping':
        ws.send(JSON.stringify({ type: 'pong', serverTime: Date.now() }));
        break;

      case 'typing:start':
      case 'typing:stop': {
        if (!msg.conversationId) return;
        const member = db
          .prepare('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
          .get(msg.conversationId, userId);
        if (!member) return;
        sendToConversation(
          msg.conversationId,
          {
            type: msg.type,
            conversationId: msg.conversationId,
            userId,
            username: ws.user.username,
          },
          userId
        );
        break;
      }

      case 'call:initiate': {
        const { calleeId, callType = 'voice', conversationId = null, sdp } = msg;
        if (!calleeId || calleeId === userId) return;
        if (isBlockedBetween(db, userId, calleeId)) {
          ws.send(JSON.stringify({ type: 'call:error', error: 'Cannot call this user' }));
          return;
        }
        const callId = crypto.randomUUID();
        const now = Date.now();
        db.prepare(
          `INSERT INTO calls (id, conversation_id, caller_id, callee_id, call_type, status, started_at)
           VALUES (?, ?, ?, ?, ?, 'ringing', ?)`
        ).run(callId, conversationId, userId, calleeId, callType === 'video' ? 'video' : 'voice', now);

        const delivered = sendToUser(calleeId, {
          type: 'call:incoming',
          callId,
          callerId: userId,
          callerUsername: ws.user.username,
          callerName: ws.user.displayName,
          callType: callType === 'video' ? 'video' : 'voice',
          conversationId,
          sdp: sdp || null,
          startedAt: now,
        });

        ws.send(
          JSON.stringify({
            type: 'call:ringing',
            callId,
            calleeId,
            calleeOnline: delivered,
          })
        );
        break;
      }

      case 'call:offer':
      case 'call:answer':
      case 'call:ice': {
        const { callId, targetUserId } = msg;
        if (!callId || !targetUserId) return;
        const call = db.prepare('SELECT * FROM calls WHERE id = ?').get(callId);
        if (!call || (call.caller_id !== userId && call.callee_id !== userId)) return;
        sendToUser(targetUserId, {
          type: msg.type,
          callId,
          fromUserId: userId,
          sdp: msg.sdp || null,
          candidate: msg.candidate || null,
        });
        break;
      }

      case 'call:accept': {
        const { callId, sdp } = msg;
        if (!callId) return;
        const call = db.prepare('SELECT * FROM calls WHERE id = ?').get(callId);
        if (!call || call.callee_id !== userId) return;
        const now = Date.now();
        db.prepare("UPDATE calls SET status = 'accepted', answered_at = ? WHERE id = ?").run(now, callId);
        sendToUser(call.caller_id, {
          type: 'call:accepted',
          callId,
          calleeId: userId,
          sdp: sdp || null,
          answeredAt: now,
        });
        break;
      }

      case 'call:reject':
      case 'call:busy': {
        const { callId } = msg;
        if (!callId) return;
        const call = db.prepare('SELECT * FROM calls WHERE id = ?').get(callId);
        if (!call || (call.caller_id !== userId && call.callee_id !== userId)) return;
        const status = msg.type === 'call:busy' ? 'busy' : 'rejected';
        db.prepare('UPDATE calls SET status = ?, ended_at = ? WHERE id = ?').run(status, Date.now(), callId);
        const peerId = call.caller_id === userId ? call.callee_id : call.caller_id;
        sendToUser(peerId, { type: msg.type, callId, byUserId: userId });
        break;
      }

      case 'call:hangup': {
        const { callId } = msg;
        if (!callId) return;
        const call = db.prepare('SELECT * FROM calls WHERE id = ?').get(callId);
        if (!call || (call.caller_id !== userId && call.callee_id !== userId)) return;
        const now = Date.now();
        const durationSec = call.answered_at ? Math.max(0, Math.round((now - call.answered_at) / 1000)) : 0;
        const nextStatus = call.answered_at ? 'ended' : 'missed';
        db.prepare('UPDATE calls SET status = ?, ended_at = ?, duration_sec = ? WHERE id = ?').run(
          nextStatus,
          now,
          durationSec,
          callId
        );
        const peerId = call.caller_id === userId ? call.callee_id : call.caller_id;
        sendToUser(peerId, {
          type: 'call:ended',
          callId,
          byUserId: userId,
          durationSec,
          status: nextStatus,
        });
        break;
      }

      default:
        break;
    }
  }

  return { sendToUser, sendToConversation, isUserOnline };
}
