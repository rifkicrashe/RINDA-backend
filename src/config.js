import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function loadOrWarnSecret() {
  if (process.env.RINDA_JWT_SECRET) return process.env.RINDA_JWT_SECRET;
  if (process.env.NODE_ENV === 'production') {
    throw new Error('RINDA_JWT_SECRET must be set in production');
  }
  return crypto.createHash('sha256').update(`rinda-dev-secret-${rootDir}`).digest('hex');
}

export const config = {
  env: process.env.NODE_ENV || 'development',
  port: Number(process.env.PORT || 3847),
  host: process.env.HOST || '0.0.0.0',
  jwtSecret: loadOrWarnSecret(),
  dataDir: process.env.RINDA_DATA_DIR || path.join(rootDir, 'data'),
  uploadDir: process.env.RINDA_UPLOAD_DIR || path.join(rootDir, 'data', 'uploads'),
  dbPath: process.env.RINDA_DB_PATH || path.join(rootDir, 'data', 'rinda.db'),
  maxUploadBytes: Number(process.env.RINDA_MAX_UPLOAD_MB || 25) * 1024 * 1024,
  locationRetentionHours: Number(process.env.RINDA_LOCATION_RETENTION_HOURS || 72),
  stunUrls: (process.env.RINDA_STUN_URLS || 'stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  turnUrl: process.env.RINDA_TURN_URL || '',
  turnUsername: process.env.RINDA_TURN_USERNAME || '',
  turnCredential: process.env.RINDA_TURN_CREDENTIAL || '',
  autoVerifyEmailInDev: process.env.RINDA_AUTO_VERIFY_DEV === '1',
};
