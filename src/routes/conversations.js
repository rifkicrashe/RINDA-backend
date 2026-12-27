import crypto from 'node:crypto';
import express from 'express';
import { requireAuth, isBlockedBetween } from '../security.js';

export function createConversationsRouter(db, wsHub) {
  const router = express.Router();
  const auth = requireAuth(db);

  router.get('/', auth, (req, res) => {
    const rows = db
      .prepare(
        `SELECT c.*, cm.role, cm.pinned, cm.muted_until, cm.last_read_at
         FROM conversations c
         JOIN conversation_members cm ON cm.conversation_id = c.id
         WHERE cm.user_id = ?
         ORDER BY cm.pinned DESC, c.updated_at DESC`
      )
      .all(req.user.id);

    const conversations = rows.map((c) => {
      const members = db
        .prepare(
          `SELECT u.id, u.username, u.display_name, u.avatar_media_id, u.online_visibility,
                  u.last_seen_visibility, u.photo_visibility, u.last_seen_at, cm.role
           FROM conversation_members cm
           JOIN users u ON u.id = cm.user_id
           WHERE cm.conversation_id = ?`
        )
        .all(c.id)
        .map((m) => ({
          id: m.id,
          username: m.username,
          displayName: m.display_name,
          role: m.role,
          avatarMediaId: m.photo_visibility === 'nobody' ? null : m.avatar_media_id,
          online: m.online_visibility === 'nobody' ? false : wsHub.isUserOnline(m.id),
          lastSeenAt: m.last_seen_visibility === 'nobody' ? null : m.last_seen_at,
        }));

      const lastMsg = db
        .prepare(
          `SELECT m.*, u.username AS sender_username, u.display_name AS sender_name
           FROM messages m JOIN users u ON u.id = m.sender_id
           WHERE m.conversation_id = ?
           ORDER BY m.created_at DESC LIMIT 1`
        )
        .get(c.id);

      const unreadRow = db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM messages
           WHERE conversation_id = ? AND sender_id != ? AND created_at > ?`
        )
        .get(c.id, req.user.id, c.last_read_at || 0);

      const peer = c.type === 'dm' ? members.find((m) => m.id !== req.user.id) : null;

      return {
        id: c.id,
        type: c.type,
        title: c.type === 'dm' ? peer?.displayName || 'Direct Chat' : c.title,
        description: c.description,
        avatarMediaId: c.type === 'dm' ? peer?.avatarMediaId || null : c.avatar_media_id,
        inviteCode: c.role === 'admin' ? c.invite_code : null,
        onlyAdminsSend: Boolean(c.only_admins_send),
        pinned: Boolean(c.pinned),
        mutedUntil: c.muted_until,
        myRole: c.role,
        unreadCount: unreadRow?.cnt || 0,
        updatedAt: c.updated_at,
        members,
        lastMessage: lastMsg
          ? {
              id: lastMsg.id,
              senderId: lastMsg.sender_id,
              senderName: lastMsg.sender_name,
              type: lastMsg.type,
              body: lastMsg.deleted_for_all ? 'Message deleted' : lastMsg.body,
              deletedForAll: Boolean(lastMsg.deleted_for_all),
              createdAt: lastMsg.created_at,
            }
          : null,
      };
    });

    res.json({ conversations });
  });

  router.post('/dm', auth, (req, res) => {
    const peerId = String(req.body?.peerId || '').trim();
    if (!peerId || peerId === req.user.id) {
      return res.status(400).json({ error: 'Valid peerId is required' });
    }
    const peer = db.prepare('SELECT id, is_deleted FROM users WHERE id = ?').get(peerId);
    if (!peer || peer.is_deleted) return res.status(404).json({ error: 'User not found' });
    if (isBlockedBetween(db, req.user.id, peerId)) {
      return res.status(403).json({ error: 'Cannot message blocked user' });
    }

    const existing = db
      .prepare(
        `SELECT c.id FROM conversations c
         JOIN conversation_members m1 ON m1.conversation_id = c.id AND m1.user_id = ?
         JOIN conversation_members m2 ON m2.conversation_id = c.id AND m2.user_id = ?
         WHERE c.type = 'dm' LIMIT 1`
      )
      .get(req.user.id, peerId);

    if (existing) {
      return res.json({ conversationId: existing.id, created: false });
    }

    const id = crypto.randomUUID();
    const now = Date.now();
    db.prepare(
      `INSERT INTO conversations (id, type, created_by, created_at, updated_at) VALUES (?, 'dm', ?, ?, ?)`
    ).run(id, req.user.id, now, now);
    db.prepare(
      `INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)`
    ).run(id, req.user.id, now);
    db.prepare(
      `INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)`
    ).run(id, peerId, now);

    res.status(201).json({ conversationId: id, created: true });
  });

  router.post('/group', auth, (req, res) => {
    const title = String(req.body?.title || '').trim().slice(0, 80);
    const description = String(req.body?.description || '').trim().slice(0, 240);
    const memberIds = Array.isArray(req.body?.memberIds) ? req.body.memberIds : [];

    if (title.length < 2) return res.status(400).json({ error: 'Group title must be at least 2 chars' });

    const id = crypto.randomUUID();
    const inviteCode = crypto.randomBytes(6).toString('hex');
    const now = Date.now();

    db.prepare(
      `INSERT INTO conversations (id, type, title, description, invite_code, created_by, created_at, updated_at)
       VALUES (?, 'group', ?, ?, ?, ?, ?, ?)`
    ).run(id, title, description, inviteCode, req.user.id, now, now);

    db.prepare(
      `INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'admin', ?)`
    ).run(id, req.user.id, now);

    const uniquePeers = [...new Set(memberIds)].filter((pid) => pid && pid !== req.user.id);
    for (const pid of uniquePeers.slice(0, 100)) {
      if (isBlockedBetween(db, req.user.id, pid)) continue;
      const exists = db.prepare('SELECT 1 FROM users WHERE id = ? AND is_deleted = 0').get(pid);
      if (exists) {
        db.prepare(
          `INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)`
        ).run(id, pid, now);
      }
    }

    wsHub.sendToConversation(id, { type: 'conversation:updated', conversationId: id });
    res.status(201).json({ conversationId: id, inviteCode });
  });

  router.post('/:id/members', auth, (req, res) => {
    const convId = req.params.id;
    const me = db
      .prepare('SELECT role FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
      .get(convId, req.user.id);
    if (!me || me.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });

    const userId = String(req.body?.userId || '').trim();
    if (!userId || isBlockedBetween(db, req.user.id, userId)) {
      return res.status(400).json({ error: 'Cannot add user' });
    }
    db.prepare(
      `INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)`
    ).run(convId, userId, Date.now());
    wsHub.sendToConversation(convId, { type: 'conversation:updated', conversationId: convId });
    res.json({ added: true });
  });

  router.delete('/:id/members/:userId', auth, (req, res) => {
    const convId = req.params.id;
    const targetId = req.params.userId;
    const me = db
      .prepare('SELECT role FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
      .get(convId, req.user.id);
    if (!me) return res.status(403).json({ error: 'Not a member' });
    if (targetId !== req.user.id && me.role !== 'admin') {
      return res.status(403).json({ error: 'Admin access required' });
    }
    db.prepare('DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?').run(convId, targetId);
    wsHub.sendToConversation(convId, { type: 'conversation:updated', conversationId: convId });
    wsHub.sendToUser(targetId, { type: 'conversation:removed', conversationId: convId });
    res.json({ removed: true });
  });

  router.post('/join/:inviteCode', auth, (req, res) => {
    const conv = db.prepare("SELECT id FROM conversations WHERE invite_code = ? AND type = 'group'").get(req.params.inviteCode);
    if (!conv) return res.status(404).json({ error: 'Invalid group invite' });
    db.prepare(
      `INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)`
    ).run(conv.id, req.user.id, Date.now());
    wsHub.sendToConversation(conv.id, { type: 'conversation:updated', conversationId: conv.id });
    res.json({ conversationId: conv.id, joined: true });
  });

  router.patch('/:id/settings', auth, (req, res) => {
    const convId = req.params.id;
    const me = db
      .prepare('SELECT role FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
      .get(convId, req.user.id);
    if (!me) return res.status(403).json({ error: 'Not a member' });

    if (typeof req.body?.pinned === 'boolean') {
      db.prepare('UPDATE conversation_members SET pinned = ? WHERE conversation_id = ? AND user_id = ?').run(
        req.body.pinned ? 1 : 0,
        convId,
        req.user.id
      );
    }
    if (typeof req.body?.mutedUntil === 'number') {
      db.prepare('UPDATE conversation_members SET muted_until = ? WHERE conversation_id = ? AND user_id = ?').run(
        req.body.mutedUntil,
        convId,
        req.user.id
      );
    }
    if (me.role === 'admin' && typeof req.body?.onlyAdminsSend === 'boolean') {
      db.prepare('UPDATE conversations SET only_admins_send = ?, updated_at = ? WHERE id = ?').run(
        req.body.onlyAdminsSend ? 1 : 0,
        Date.now(),
        convId
      );
    }
    res.json({ updated: true });
  });

  return router;
}
