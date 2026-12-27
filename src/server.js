import { config } from './config.js';
import { createRindaApp } from './app.js';

const { server, db } = createRindaApp(config.dbPath);

server.listen(config.port, config.host, () => {
  console.log(`RINDA backend listening on http://${config.host}:${config.port}`);
});

function shutdown(signal) {
  console.log(`Received ${signal}, closing RINDA server...`);
  server.close(() => {
    try {
      db.close();
    } catch {
      // ignore if already closed
    }
    process.exit(0);
  });
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
