import http from 'node:http';
import express from 'express';
import cors from 'cors';
import { createDatabase } from './db.js';
import { attachWebSocket } from './ws.js';
import { createAuthRouter } from './routes/auth.js';
import { createUsersRouter } from './routes/users.js';
import { createConversationsRouter } from './routes/conversations.js';
import { createMessagesRouter } from './routes/messages.js';
import { createMediaRouter } from './routes/media.js';
import { createCallsRouter } from './routes/calls.js';
import { createLocationRouter } from './routes/location.js';

export function createRindaApp(dbPath) {
  const db = createDatabase(dbPath);
  const app = express();
  const server = http.createServer(app);
  const wsHub = attachWebSocket(server, db);

  app.use(cors());
  app.use(express.json({ limit: '2mb' }));

  app.get('/health', (req, res) => {
    res.json({ ok: true, service: 'rinda-backend', serverTime: Date.now() });
  });

  app.use('/api/auth', createAuthRouter(db));
  app.use('/api/users', createUsersRouter(db, wsHub));
  app.use('/api/conversations', createConversationsRouter(db, wsHub));
  app.use('/api/messages', createMessagesRouter(db, wsHub));
  app.use('/api/media', createMediaRouter(db));
  app.use('/api/calls', createCallsRouter(db));
  app.use('/api/location', createLocationRouter(db, wsHub));

  app.use((err, req, res, _next) => {
    if (err?.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({ error: 'File exceeds maximum upload size' });
    }
    res.status(500).json({ error: 'Internal server error' });
  });

  return { app, server, db, wsHub };
}
