import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import express from 'express';
import multer from 'multer';
import { config } from '../config.js';
import { requireAuth, validateMagicBytes } from '../security.js';

const ALLOWED_MIMES = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/gif',
  'video/mp4',
  'video/3gpp',
  'video/webm',
  'audio/mpeg',
  'audio/mp3',
  'audio/mp4',
  'audio/aac',
  'audio/ogg',
  'audio/wav',
  'application/pdf',
  'text/plain',
  'application/zip',
  'application/x-zip-compressed',
  'application/octet-stream',
]);

export function createMediaRouter(db) {
  const router = express.Router();
  const auth = requireAuth(db);
  fs.mkdirSync(config.uploadDir, { recursive: true });

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: config.maxUploadBytes },
  });

  router.post('/upload', auth, upload.single('file'), (req, res) => {
    const file = req.file;
    if (!file) return res.status(400).json({ error: 'File is required' });
    const mime = String(file.mimetype || 'application/octet-stream').toLowerCase();
    if (!ALLOWED_MIMES.has(mime)) {
      return res.status(415).json({ error: `Unsupported file type: ${mime}` });
    }
    if (!validateMagicBytes(file.buffer, mime)) {
      return res.status(400).json({ error: 'File content does not match declared MIME type' });
    }

    const id = crypto.randomUUID();
    const ext = path.extname(file.originalname || '').slice(0, 12).replace(/[^a-zA-Z0-9.]/g, '');
    const storedName = `${id}${ext}`;
    const dest = path.join(config.uploadDir, storedName);
    fs.writeFileSync(dest, file.buffer);

    const sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');
    const durationMs = Number(req.body?.durationMs || 0);
    const conversationId = req.body?.conversationId ? String(req.body.conversationId) : null;

    if (conversationId) {
      const member = db
        .prepare('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
        .get(conversationId, req.user.id);
      if (!member) {
        fs.unlinkSync(dest);
        return res.status(403).json({ error: 'Not a member of this conversation' });
      }
    }

    db.prepare(
      `INSERT INTO media_files (id, uploader_id, conversation_id, original_name, stored_name, mime_type, size_bytes, duration_ms, sha256, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      req.user.id,
      conversationId,
      path.basename(file.originalname || 'file').slice(0, 180),
      storedName,
      mime,
      file.size,
      durationMs,
      sha256,
      Date.now()
    );

    res.status(201).json({
      media: {
        id,
        name: path.basename(file.originalname || 'file'),
        mimeType: mime,
        sizeBytes: file.size,
        durationMs,
      },
    });
  });

  // Strictly authorized download: no unauthenticated public URL!
  router.get('/:mediaId', auth, (req, res) => {
    const media = db.prepare('SELECT * FROM media_files WHERE id = ?').get(req.params.mediaId);
    if (!media) return res.status(404).json({ error: 'Media not found' });

    let authorized = media.uploader_id === req.user.id;
    if (!authorized && media.conversation_id) {
      const member = db
        .prepare('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?')
        .get(media.conversation_id, req.user.id);
      authorized = Boolean(member);
    }
    if (!authorized) {
      return res.status(403).json({ error: 'Unauthorized media access' });
    }

    const filePath = path.join(config.uploadDir, media.stored_name);
    if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'File missing on server' });

    res.setHeader('Content-Type', media.mime_type);
    res.setHeader('Content-Disposition', `inline; filename="${encodeURIComponent(media.original_name)}"`);
    res.setHeader('Cache-Control', 'private, max-age=3600');
    res.sendFile(filePath);
  });

  return router;
}
