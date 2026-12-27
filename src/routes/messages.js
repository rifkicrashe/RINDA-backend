import crypto from 'node:crypto';
import express from 'express';
import { requireAuth, createRateLimiter } from '../security.js';

export function createMessagesRouter(db, wsHub) {
  const router = express.Router();
  const auth = requireAuth(db);
  const msgLimiter = createRateLimiter({ windowMs: 60_000, max: 120, keyPrefix: 'msg' });

  function ensureMember(convId, userId) {
    return db
      .prepare('SELECT role FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
      .get(convId, userId);
  }

  function hydrateMessages(rows) {
    return rows.map((m) => {
      const reactions = db
        .prepare('SELECT emoji, user_id FROM message_reactions WHERE message_id = ?')
        .all(m.id);
      const receipts = db
        .prepare('SELECT user_id, delivered_at, read_at FROM message_receipts WHERE message_id = ?')
        .all(m.id);
      const media = m.media_id
        ? db
            .prepare('SELECT id, original_name, mime_type, size_bytes, duration_ms FROM media_files WHERE id = ?')
            .get(m.media_id)
        : null;
      return {
        id: m.id,
        conversationId: m.conversation_id,
        senderId: m.sender_id,
        senderName: m.sender_name,
        senderUsername: m.sender_username,
        clientMsgId: m.client_msg_id,
        type: m.type,
        body: m.deleted_for_all ? '' : m.body,
        deletedForAll: Boolean(m.deleted_for_all),
        pinned: Boolean(m.pinned),
        editedAt: m.edited_at,
        replyToId: m.reply_to_id,
        forwardedFromId: m.forwarded_from_id,
        createdAt: m.created_at,
        media: media
          ? {
              id: media.id,
              name: media.original_name,
              mimeType: media.mime_type,
              sizeBytes: media.size_bytes,
              durationMs: media.duration_ms,
            }
          : null,
        reactions: reactions.map((r) => ({ emoji: r.emoji, userId: r.user_id })),
        receipts: receipts.map((r) => ({
          userId: r.user_id,
          deliveredAt: r.delivered_at,
          readAt: r.read_at,
        })),
      };
    });
  }

  router.get('/:conversationId', auth, (req, res) => {
    const convId = req.params.conversationId;
    if (!ensureMember(convId, req.user.id)) {
      return res.status(403).json({ error: 'Access denied' });
    }
    const before = Number(req.query.before || Date.now() + 1);
    const limit = Math.min(100, Math.max(1, Number(req.query.limit || 40)));
    const q = String(req.query.q || '').trim();

    let rows;
    if (q) {
      rows = db
        .prepare(
          `SELECT m.*, u.display_name AS sender_name, u.username AS sender_username
           FROM messages m JOIN users u ON u.id = m.sender_id
           WHERE m.conversation_id = ? AND m.deleted_for_all = 0 AND m.body LIKE ?
           ORDER BY m.created_at DESC LIMIT ?`
        )
        .all(convId, `%${q}%`, limit);
    } else {
      rows = db
        .prepare(
          `SELECT m.*, u.display_name AS sender_name, u.username AS sender_username
           FROM messages m JOIN users u ON u.id = m.sender_id
           WHERE m.conversation_id = ? AND m.created_at < ?
           ORDER BY m.created_at DESC LIMIT ?`
        )
        .all(convId, before, limit);
    }

    res.json({ messages: hydrateMessages(rows.reverse()) });
  });

  router.post('/:conversationId', auth, msgLimiter, (req, res) => {
    const convId = req.params.conversationId;
    const member = ensureMember(convId, req.user.id);
    if (!member) return res.status(403).json({ error: 'Access denied' });

    const conv = db.prepare('SELECT only_admins_send FROM conversations WHERE id = ?').get(convId);
    if (conv?.only_admins_send && member.role !== 'admin') {
      return res.status(403).json({ error: 'Only admins can send messages in this group' });
    }

    const type = ['text', 'image', 'video', 'audio', 'voice', 'file'].includes(req.body?.type)
      ? req.body.type
      : 'text';
    const body = String(req.body?.body || '').slice(0, 8000);
    const mediaId = req.body?.mediaId ? String(req.body.mediaId) : null;
    const replyToId = req.body?.replyToId ? String(req.body.replyToId) : null;
    const forwardedFromId = req.body?.forwardedFromId ? String(req.body.forwardedFromId) : null;
    const clientMsgId = req.body?.clientMsgId ? String(req.body.clientMsgId).slice(0, 80) : null;

    if (!body.trim() && !mediaId) {
      return res.status(400).json({ error: 'Message body or mediaId required' });
    }

    if (clientMsgId) {
      const existing = db
        .prepare(
          `SELECT m.*, u.display_name AS sender_name, u.username AS sender_username
           FROM messages m JOIN users u ON u.id = m.sender_id
           WHERE m.conversation_id = ? AND m.sender_id = ? AND m.client_msg_id = ?`
        )
        .get(convId, req.user.id, clientMsgId);
      if (existing) {
        return res.json({ message: hydrateMessages([existing])[0], deduplicated: true });
      }
    }

    const id = crypto.randomUUID();
    const now = Date.now();
    db.prepare(
      `INSERT INTO messages (id, conversation_id, sender_id, client_msg_id, type, body, media_id, reply_to_id, forwarded_from_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, convId, req.user.id, clientMsgId, type, body, mediaId, replyToId, forwardedFromId, now);

    if (mediaId) {
      db.prepare('UPDATE media_files SET conversation_id = ? WHERE id = ? AND uploader_id = ?').run(
        convId,
        mediaId,
        req.user.id
      );
    }

    db.prepare('UPDATE conversations SET updated_at = ? WHERE id = ?').run(now, convId);

    const row = db
      .prepare(
        `SELECT m.*, u.display_name AS sender_name, u.username AS sender_username
         FROM messages m JOIN users u ON u.id = m.sender_id WHERE m.id = ?`
      )
      .get(id);
    const hydrated = hydrateMessages([row])[0];

    wsHub.sendToConversation(convId, { type: 'message:new', message: hydrated });
    res.status(201).json({ message: hydrated });
  });

  router.patch('/:conversationId/:messageId', auth, (req, res) => {
    const { conversationId, messageId } = req.params;
    const msg = db
      .prepare('SELECT * FROM messages WHERE id = ? AND conversation_id = ?')
      .get(messageId, conversationId);
    if (!msg || msg.sender_id !== req.user.id) {
      return res.status(403).json({ error: 'Only sender can edit' });
    }
    if (msg.deleted_for_all) return res.status(400).json({ error: 'Cannot edit deleted message' });
    const body = String(req.body?.body || '').trim().slice(0, 8000);
    if (!body) return res.status(400).json({ error: 'Body cannot be empty' });

    const now = Date.now();
    db.prepare('UPDATE messages SET body = ?, edited_at = ? WHERE id = ?').run(body, now, messageId);
    wsHub.sendToConversation(conversationId, {
      type: 'message:edit',
      conversationId,
      messageId,
      body,
      editedAt: now,
    });
    res.json({ updated: true, editedAt: now });
  });

  router.delete('/:conversationId/:messageId', auth, (req, res) => {
    const { conversationId, messageId } = req.params;
    const msg = db
      .prepare('SELECT * FROM messages WHERE id = ? AND conversation_id = ?')
      .get(messageId, conversationId);
    if (!msg || msg.sender_id !== req.user.id) {
      return res.status(403).json({ error: 'Only sender can delete' });
    }
    db.prepare("UPDATE messages SET deleted_for_all = 1, body = '' WHERE id = ?").run(messageId);
    wsHub.sendToConversation(conversationId, {
      type: 'message:delete',
      conversationId,
      messageId,
    });
    res.json({ deleted: true });
  });

  router.post('/:conversationId/:messageId/react', auth, (req, res) => {
    const { conversationId, messageId } = req.params;
    if (!ensureMember(conversationId, req.user.id)) return res.status(403).json({ error: 'Access denied' });
    const emoji = String(req.body?.emoji || '').trim().slice(0, 16);
    if (!emoji) return res.status(400).json({ error: 'Emoji required' });

    const existing = db
      .prepare('SELECT 1 FROM message_reactions WHERE message_id = ? AND user_id = ? AND emoji = ?')
      .get(messageId, req.user.id, emoji);
    if (existing) {
      db.prepare('DELETE FROM message_reactions WHERE message_id = ? AND user_id = ? AND emoji = ?').run(
        messageId,
        req.user.id,
        emoji
      );
    } else {
      db.prepare('INSERT INTO message_reactions (message_id, user_id, emoji, created_at) VALUES (?, ?, ?, ?)').run(
        messageId,
        req.user.id,
        emoji,
        Date.now()
      );
    }
    const reactions = db
      .prepare('SELECT emoji, user_id FROM message_reactions WHERE message_id = ?')
      .all(messageId)
      .map((r) => ({ emoji: r.emoji, userId: r.user_id }));
    wsHub.sendToConversation(conversationId, {
      type: 'message:reaction',
      conversationId,
      messageId,
      reactions,
    });
    res.json({ reactions });
  });

  router.post('/:conversationId/:messageId/pin', auth, (req, res) => {
    const { conversationId, messageId } = req.params;
    if (!ensureMember(conversationId, req.user.id)) return res.status(403).json({ error: 'Access denied' });
    const pinned = req.body?.pinned !== false ? 1 : 0;
    db.prepare('UPDATE messages SET pinned = ? WHERE id = ? AND conversation_id = ?').run(
      pinned,
      messageId,
      conversationId
    );
    res.json({ pinned: Boolean(pinned) });
  });

  router.post('/:conversationId/read', auth, (req, res) => {
    const convId = req.params.conversationId;
    if (!ensureMember(convId, req.user.id)) return res.status(403).json({ error: 'Access denied' });
    const now = Date.now();
    db.prepare('UPDATE conversation_members SET last_read_at = ? WHERE conversation_id = ? AND user_id = ?').run(
      now,
      convId,
      req.user.id
    );

    const unreadMsgs = db
      .prepare('SELECT id FROM messages WHERE conversation_id = ? AND sender_id != ?')
      .all(convId, req.user.id);
    for (const m of unreadMsgs) {
      db.prepare(
        `INSERT INTO message_receipts (message_id, user_id, delivered_at, read_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(message_id, user_id) DO UPDATE SET
           delivered_at = COALESCE(delivered_at, excluded.delivered_at),
           read_at = COALESCE(read_at, excluded.read_at)`
      ).run(m.id, req.user.id, now, now);
    }

    wsHub.sendToConversation(
      convId,
      { type: 'message:read', conversationId: convId, userId: req.user.id, readAt: now },
      req.user.id
    );
    res.json({ readAt: now });
  });

  return router;
}
