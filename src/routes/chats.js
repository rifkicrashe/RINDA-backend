import express from 'express';
import crypto from 'node:crypto';
import { generateId, createRateLimiter } from '../security.js';
import { isBlockedBetween } from '../middleware.js';

export function createChatsRouter(db, authMiddleware, realtime) {
  const router = express.Router();
  const msgLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 120 });

  function ensureMember(conversationId, userId) {
    return db
      .prepare('SELECT role, muted_until, pinned FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
      .get(conversationId, userId);
  }

  function hydrateMessage(m) {
    const sender = db.prepare('SELECT id, username, display_name, avatar_media_id FROM users WHERE id = ?').get(m.sender_id);
    const reactions = db.prepare('SELECT user_id, emoji FROM message_reactions WHERE message_id = ?').all(m.id);
    const receipts = db.prepare('SELECT user_id, delivered_at, read_at FROM message_receipts WHERE message_id = ?').all(m.id);
    let media = null;
    if (m.media_id) {
      media = db.prepare('SELECT id, original_name, mime_type, size_bytes, duration_ms FROM media_files WHERE id = ?').get(m.media_id);
    }
    let replyTo = null;
    if (m.reply_to_id) {
      const r = db.prepare('SELECT id, sender_id, type, body, is_deleted FROM messages WHERE id = ?').get(m.reply_to_id);
      if (r) {
        const rs = db.prepare('SELECT display_name FROM users WHERE id = ?').get(r.sender_id);
        replyTo = {
          id: r.id,
          senderName: rs?.display_name || 'Pengguna',
          type: r.type,
          body: r.is_deleted ? 'Pesan dihapus' : r.body,
        };
      }
    }
    return {
      id: m.id,
      clientMsgId: m.client_msg_id,
      conversationId: m.conversation_id,
      senderId: m.sender_id,
      senderName: sender?.display_name || 'Pengguna',
      senderUsername: sender?.username || '',
      type: m.type,
      body: m.is_deleted ? 'Pesan ini telah dihapus' : m.body,
      replyToId: m.reply_to_id,
      replyTo,
      forwardedFromId: m.forwarded_from_id,
      media: m.is_deleted ? null : media,
      isEdited: Boolean(m.is_edited),
      isDeleted: Boolean(m.is_deleted),
      isPinned: Boolean(m.is_pinned),
      reactions,
      receipts,
      createdAt: m.created_at,
      updatedAt: m.updated_at,
    };
  }

  router.get('/', authMiddleware, (req, res) => {
    const convs = db
      .prepare(`
        SELECT c.*, cm.role, cm.muted_until, cm.pinned
        FROM conversations c
        JOIN conversation_members cm ON cm.conversation_id = c.id
        WHERE cm.user_id = ?
        ORDER BY cm.pinned DESC, c.updated_at DESC
      `)
      .all(req.user.id);

    const result = convs.map((c) => {
      const members = db
        .prepare(`
          SELECT u.id, u.username, u.display_name, u.avatar_media_id, u.is_online, u.last_seen_at, u.show_online_status, u.show_last_seen, cm.role
          FROM conversation_members cm
          JOIN users u ON u.id = cm.user_id
          WHERE cm.conversation_id = ?
        `)
        .all(c.id);

      const other = c.type === 'direct' ? members.find((m) => m.id !== req.user.id) : null;
      const lastMsg = db
        .prepare('SELECT id, sender_id, type, body, is_deleted, created_at FROM messages WHERE conversation_id = ? ORDER BY created_at DESC LIMIT 1')
        .get(c.id);

      const unreadRow = db
        .prepare(`
          SELECT COUNT(*) AS cnt
          FROM messages m
          LEFT JOIN message_receipts mr ON mr.message_id = m.id AND mr.user_id = ?
          WHERE m.conversation_id = ? AND m.sender_id != ? AND (mr.read_at IS NULL)
        `)
        .get(req.user.id, c.id, req.user.id);

      return {
        id: c.id,
        type: c.type,
        title: c.type === 'direct' ? (other?.display_name || 'Pengguna') : c.title,
        description: c.description,
        avatarMediaId: c.type === 'direct' ? other?.avatar_media_id : c.avatar_media_id,
        onlyAdminsSend: Boolean(c.only_admins_send),
        inviteCode: c.role === 'admin' ? c.invite_code : null,
        myRole: c.role,
        mutedUntil: c.muted_until,
        pinned: Boolean(c.pinned),
        unreadCount: unreadRow?.cnt || 0,
        lastMessage: lastMsg
          ? {
              id: lastMsg.id,
              senderId: lastMsg.sender_id,
              type: lastMsg.type,
              body: lastMsg.is_deleted ? 'Pesan dihapus' : lastMsg.body,
              createdAt: lastMsg.created_at,
            }
          : null,
        otherUser: other
          ? {
              id: other.id,
              username: other.username,
              displayName: other.display_name,
              isOnline: other.show_online_status ? Boolean(other.is_online) : false,
              lastSeenAt: other.show_last_seen ? other.last_seen_at : 0,
            }
          : null,
        members: members.map((m) => ({
          id: m.id,
          username: m.username,
          displayName: m.display_name,
          role: m.role,
          isOnline: m.show_online_status ? Boolean(m.is_online) : false,
        })),
        updatedAt: c.updated_at,
      };
    });

    res.json({ conversations: result });
  });

  router.post('/direct', authMiddleware, (req, res) => {
    const targetUserId = String(req.body?.userId || '').trim();
    if (!targetUserId || targetUserId === req.user.id) {
      return res.status(400).json({ error: 'Target pengguna tidak valid' });
    }
    if (isBlockedBetween(db, req.user.id, targetUserId)) {
      return res.status(403).json({ error: 'Tidak dapat memulai chat karena pengguna diblokir' });
    }
    const targetUser = db.prepare('SELECT id FROM users WHERE id = ?').get(targetUserId);
    if (!targetUser) return res.status(404).json({ error: 'Pengguna tidak ditemukan' });

    const existing = db
      .prepare(`
        SELECT c.id FROM conversations c
        JOIN conversation_members m1 ON m1.conversation_id = c.id AND m1.user_id = ?
        JOIN conversation_members m2 ON m2.conversation_id = c.id AND m2.user_id = ?
        WHERE c.type = 'direct'
        LIMIT 1
      `)
      .get(req.user.id, targetUserId);

    if (existing) {
      return res.json({ conversationId: existing.id, created: false });
    }

    const now = Date.now();
    const convId = generateId('conv');
    db.prepare('INSERT INTO conversations (id, type, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run(convId, 'direct', req.user.id, now, now);
    db.prepare('INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)')
      .run(convId, req.user.id, 'member', now);
    db.prepare('INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)')
      .run(convId, targetUserId, 'member', now);

    res.status(201).json({ conversationId: convId, created: true });
  });

  router.post('/group', authMiddleware, (req, res) => {
    const title = String(req.body?.title || '').trim().slice(0, 80);
    const description = String(req.body?.description || '').trim().slice(0, 300);
    const memberIds = Array.isArray(req.body?.memberIds) ? req.body.memberIds : [];
    if (title.length < 2) {
      return res.status(400).json({ error: 'Nama grup minimal 2 karakter' });
    }
    const now = Date.now();
    const convId = generateId('grp');
    const inviteCode = crypto.randomBytes(6).toString('hex');

    db.prepare(`
      INSERT INTO conversations (id, type, title, description, created_by, invite_code, created_at, updated_at)
      VALUES (?, 'group', ?, ?, ?, ?, ?, ?)
    `).run(convId, title, description, req.user.id, inviteCode, now, now);

    db.prepare('INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)')
      .run(convId, req.user.id, 'admin', now);

    for (const uid of new Set(memberIds)) {
      if (uid === req.user.id) continue;
      if (isBlockedBetween(db, req.user.id, uid)) continue;
      const exists = db.prepare('SELECT id FROM users WHERE id = ?').get(uid);
      if (exists) {
        db.prepare('INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)')
          .run(convId, uid, 'member', now);
      }
    }

    res.status(201).json({ conversationId: convId, inviteCode });
  });

  router.patch('/:id', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member) return res.status(403).json({ error: 'Akses ditolak' });
    if (member.role !== 'admin') return res.status(403).json({ error: 'Hanya admin grup yang dapat mengubah pengaturan' });

    const conv = db.prepare('SELECT * FROM conversations WHERE id = ? AND type = ?').get(req.params.id, 'group');
    if (!conv) return res.status(404).json({ error: 'Grup tidak ditemukan' });

    const title = req.body?.title !== undefined ? String(req.body.title).trim().slice(0, 80) : conv.title;
    const description = req.body?.description !== undefined ? String(req.body.description).trim().slice(0, 300) : conv.description;
    const onlyAdminsSend = req.body?.onlyAdminsSend !== undefined ? (req.body.onlyAdminsSend ? 1 : 0) : conv.only_admins_send;

    db.prepare('UPDATE conversations SET title = ?, description = ?, only_admins_send = ?, updated_at = ? WHERE id = ?')
      .run(title, description, onlyAdminsSend, Date.now(), req.params.id);
    res.json({ updated: true });
  });

  router.post('/:id/members', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member || member.role !== 'admin') return res.status(403).json({ error: 'Hanya admin yang dapat menambah anggota' });
    const targetId = String(req.body?.userId || '').trim();
    if (!targetId || isBlockedBetween(db, req.user.id, targetId)) {
      return res.status(400).json({ error: 'Pengguna tidak dapat ditambahkan' });
    }
    db.prepare('INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)')
      .run(req.params.id, targetId, 'member', Date.now());
    res.json({ added: true });
  });

  router.delete('/:id/members/:userId', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member || member.role !== 'admin') return res.status(403).json({ error: 'Hanya admin yang dapat mengeluarkan anggota' });
    db.prepare('DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
      .run(req.params.id, req.params.userId);
    res.json({ removed: true });
  });

  router.patch('/:id/members/:userId', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member || member.role !== 'admin') return res.status(403).json({ error: 'Hanya admin yang dapat mengubah peran' });
    const role = req.body?.role === 'admin' ? 'admin' : 'member';
    db.prepare('UPDATE conversation_members SET role = ? WHERE conversation_id = ? AND user_id = ?')
      .run(role, req.params.id, req.params.userId);
    res.json({ updated: true });
  });

  router.post('/:id/leave', authMiddleware, (req, res) => {
    db.prepare('DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
      .run(req.params.id, req.user.id);
    res.json({ left: true });
  });

  router.post('/join/:inviteCode', authMiddleware, (req, res) => {
    const conv = db.prepare('SELECT id FROM conversations WHERE invite_code = ? AND type = ?').get(req.params.inviteCode, 'group');
    if (!conv) return res.status(404).json({ error: 'Tautan undangan grup tidak valid' });
    db.prepare('INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)')
      .run(conv.id, req.user.id, 'member', Date.now());
    res.json({ joined: true, conversationId: conv.id });
  });

  router.patch('/:id/preferences', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member) return res.status(403).json({ error: 'Akses ditolak' });
    const pinned = req.body?.pinned !== undefined ? (req.body.pinned ? 1 : 0) : member.pinned;
    const mutedUntil = req.body?.mutedUntil !== undefined ? Number(req.body.mutedUntil) : member.muted_until;
    db.prepare('UPDATE conversation_members SET pinned = ?, muted_until = ? WHERE conversation_id = ? AND user_id = ?')
      .run(pinned, mutedUntil, req.params.id, req.user.id);
    res.json({ updated: true });
  });

  router.get('/:id/messages', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member) return res.status(403).json({ error: 'Anda bukan anggota percakapan ini' });

    const limit = Math.min(100, Math.max(1, Number(req.query.limit || 40)));
    const before = Number(req.query.before || Date.now() + 100000);
    const q = String(req.query.q || '').trim();
    const mediaOnly = req.query.mediaOnly === '1';

    let rows;
    if (q) {
      rows = db
        .prepare('SELECT * FROM messages WHERE conversation_id = ? AND is_deleted = 0 AND LOWER(body) LIKE ? ORDER BY created_at DESC LIMIT ?')
        .all(req.params.id, `%${q.toLowerCase()}%`, limit);
    } else if (mediaOnly) {
      rows = db
        .prepare('SELECT * FROM messages WHERE conversation_id = ? AND is_deleted = 0 AND media_id IS NOT NULL ORDER BY created_at DESC LIMIT ?')
        .all(req.params.id, limit);
    } else {
      rows = db
        .prepare('SELECT * FROM messages WHERE conversation_id = ? AND created_at < ? ORDER BY created_at DESC LIMIT ?')
        .all(req.params.id, before, limit);
    }

    res.json({
      messages: rows.reverse().map(hydrateMessage),
    });
  });

  router.post('/:id/messages', authMiddleware, msgLimiter, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member) return res.status(403).json({ error: 'Anda bukan anggota percakapan ini' });

    const conv = db.prepare('SELECT * FROM conversations WHERE id = ?').get(req.params.id);
    if (!conv) return res.status(404).json({ error: 'Percakapan tidak ditemukan' });
    if (conv.type === 'group' && conv.only_admins_send && member.role !== 'admin') {
      return res.status(403).json({ error: 'Hanya admin yang dapat mengirim pesan di grup ini' });
    }

    const clientMsgId = req.body?.clientMsgId ? String(req.body.clientMsgId).slice(0, 64) : null;
    if (clientMsgId) {
      const dup = db
        .prepare('SELECT * FROM messages WHERE conversation_id = ? AND sender_id = ? AND client_msg_id = ?')
        .get(req.params.id, req.user.id, clientMsgId);
      if (dup) {
        return res.json({ message: hydrateMessage(dup), deduplicated: true });
      }
    }

    const type = ['text', 'image', 'video', 'audio', 'voice_note', 'document', 'file'].includes(req.body?.type)
      ? req.body.type
      : 'text';
    const body = String(req.body?.body || '').trim().slice(0, 4000);
    const mediaId = req.body?.mediaId || null;
    const replyToId = req.body?.replyToId || null;
    const forwardedFromId = req.body?.forwardedFromId || null;

    if (type === 'text' && !body) {
      return res.status(400).json({ error: 'Pesan tidak boleh kosong' });
    }

    const now = Date.now();
    const msgId = generateId('msg');
    db.prepare(`
      INSERT INTO messages (id, client_msg_id, conversation_id, sender_id, type, body, reply_to_id, forwarded_from_id, media_id, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(msgId, clientMsgId, req.params.id, req.user.id, type, body, replyToId, forwardedFromId, mediaId, now, now);

    db.prepare('UPDATE conversations SET updated_at = ? WHERE id = ?').run(now, req.params.id);

    // Create delivery receipts for online recipients
    const members = db.prepare('SELECT user_id FROM conversation_members WHERE conversation_id = ? AND user_id != ?').all(req.params.id, req.user.id);
    for (const m of members) {
      const online = realtime.isUserOnline(m.user_id);
      db.prepare('INSERT OR IGNORE INTO message_receipts (message_id, user_id, delivered_at) VALUES (?, ?, ?)')
        .run(msgId, m.user_id, online ? now : null);
    }

    const rawMsg = db.prepare('SELECT * FROM messages WHERE id = ?').get(msgId);
    const hydrated = hydrateMessage(rawMsg);
    realtime.broadcastToConversation(req.params.id, 'message_new', hydrated);

    res.status(201).json({ message: hydrated });
  });

  router.patch('/:id/messages/:msgId', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member) return res.status(403).json({ error: 'Akses ditolak' });

    const msg = db.prepare('SELECT * FROM messages WHERE id = ? AND conversation_id = ?').get(req.params.msgId, req.params.id);
    if (!msg) return res.status(404).json({ error: 'Pesan tidak ditemukan' });

    const now = Date.now();
    if (req.body?.body !== undefined) {
      if (msg.sender_id !== req.user.id) return res.status(403).json({ error: 'Hanya pengirim yang dapat mengedit pesan' });
      const newBody = String(req.body.body).trim().slice(0, 4000);
      if (!newBody) return res.status(400).json({ error: 'Pesan tidak boleh kosong' });
      db.prepare('UPDATE messages SET body = ?, is_edited = 1, updated_at = ? WHERE id = ?').run(newBody, now, msg.id);
    }
    if (req.body?.isPinned !== undefined) {
      db.prepare('UPDATE messages SET is_pinned = ?, updated_at = ? WHERE id = ?').run(req.body.isPinned ? 1 : 0, now, msg.id);
    }

    const updated = hydrateMessage(db.prepare('SELECT * FROM messages WHERE id = ?').get(msg.id));
    realtime.broadcastToConversation(req.params.id, 'message_updated', updated);
    res.json({ message: updated });
  });

  router.delete('/:id/messages/:msgId', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member) return res.status(403).json({ error: 'Akses ditolak' });

    const msg = db.prepare('SELECT * FROM messages WHERE id = ? AND conversation_id = ?').get(req.params.msgId, req.params.id);
    if (!msg) return res.status(404).json({ error: 'Pesan tidak ditemukan' });
    if (msg.sender_id !== req.user.id && member.role !== 'admin') {
      return res.status(403).json({ error: 'Tidak berhak menghapus pesan ini' });
    }

    db.prepare('UPDATE messages SET is_deleted = 1, body = ?, updated_at = ? WHERE id = ?').run('', Date.now(), msg.id);
    const updated = hydrateMessage(db.prepare('SELECT * FROM messages WHERE id = ?').get(msg.id));
    realtime.broadcastToConversation(req.params.id, 'message_updated', updated);
    res.json({ deleted: true });
  });

  router.post('/:id/messages/:msgId/react', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member) return res.status(403).json({ error: 'Akses ditolak' });
    const emoji = String(req.body?.emoji || '').trim().slice(0, 12);
    if (!emoji) {
      db.prepare('DELETE FROM message_reactions WHERE message_id = ? AND user_id = ?').run(req.params.msgId, req.user.id);
    } else {
      db.prepare(`
        INSERT INTO message_reactions (message_id, user_id, emoji, created_at) VALUES (?, ?, ?, ?)
        ON CONFLICT(message_id, user_id) DO UPDATE SET emoji = excluded.emoji, created_at = excluded.created_at
      `).run(req.params.msgId, req.user.id, emoji, Date.now());
    }
    const updated = hydrateMessage(db.prepare('SELECT * FROM messages WHERE id = ?').get(req.params.msgId));
    realtime.broadcastToConversation(req.params.id, 'message_updated', updated);
    res.json({ message: updated });
  });

  router.post('/:id/read', authMiddleware, (req, res) => {
    const member = ensureMember(req.params.id, req.user.id);
    if (!member) return res.status(403).json({ error: 'Akses ditolak' });

    const now = Date.now();
    const unread = db
      .prepare(`
        SELECT m.id FROM messages m
        LEFT JOIN message_receipts mr ON mr.message_id = m.id AND mr.user_id = ?
        WHERE m.conversation_id = ? AND m.sender_id != ? AND mr.read_at IS NULL
      `)
      .all(req.user.id, req.params.id, req.user.id);

    for (const row of unread) {
      db.prepare(`
        INSERT INTO message_receipts (message_id, user_id, delivered_at, read_at) VALUES (?, ?, ?, ?)
        ON CONFLICT(message_id, user_id) DO UPDATE SET
          delivered_at = COALESCE(message_receipts.delivered_at, excluded.delivered_at),
          read_at = excluded.read_at
      `).run(row.id, req.user.id, now, now);
    }

    if (unread.length > 0) {
      realtime.broadcastToConversation(req.params.id, 'messages_read', {
        conversationId: req.params.id,
        userId: req.user.id,
        readAt: now,
        messageIds: unread.map((u) => u.id),
      });
    }

    res.json({ markedRead: unread.length });
  });

  return router;
}
