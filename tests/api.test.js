import test from 'node:test';
import assert from 'node:assert/strict';
import WebSocket from 'ws';
import { createRindaApp } from '../src/app.js';

function startServer() {
  const { server, db } = createRindaApp(':memory:');
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, db, baseUrl: `http://127.0.0.1:${addr.port}`, wsUrl: `ws://127.0.0.1:${addr.port}/ws` });
    });
  });
}

async function api(baseUrl, path, { method = 'GET', token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

function connectWs(wsUrl, token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${wsUrl}?token=${encodeURIComponent(token)}`);
    const events = [];
    ws.on('message', (buf) => {
      events.push(JSON.parse(buf.toString('utf8')));
    });
    ws.on('open', () => resolve({ ws, events }));
    ws.on('error', reject);
  });
}

function waitForEvent(events, predicate, timeoutMs = 2000) {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    const timer = setInterval(() => {
      const found = events.find(predicate);
      if (found) {
        clearInterval(timer);
        resolve(found);
      } else if (Date.now() - start > timeoutMs) {
        clearInterval(timer);
        reject(new Error('Timed out waiting for WS event'));
      }
    }, 20);
  });
}

test('RINDA end-to-end backend suite', async (t) => {
  const { server, db, baseUrl, wsUrl } = await startServer();
  t.after(async () => {
    wsAlice.ws.close();
    wsBob.ws.close();
    await new Promise((r) => setTimeout(r, 50));
    server.close();
    db.close();
  });

  // 1. Auth: register 3 users without SIM/phone, verify email, reject duplicate username
  const rAlice = await api(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: { email: 'alice@rinda.app', username: 'alice_r', displayName: 'Alice', password: 'Password123!' },
  });
  assert.equal(rAlice.status, 201);
  assert.ok(rAlice.data.token);
  assert.ok(rAlice.data.devVerificationCode);

  const dupUser = await api(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: { email: 'alice2@rinda.app', username: 'alice_r', displayName: 'Alice 2', password: 'Password123!' },
  });
  assert.equal(dupUser.status, 409);

  const vAlice = await api(baseUrl, '/api/auth/verify-email', {
    method: 'POST',
    body: { email: 'alice@rinda.app', code: rAlice.data.devVerificationCode },
  });
  assert.equal(vAlice.status, 200);
  assert.equal(vAlice.data.verified, true);

  const rBob = await api(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: { email: 'bob@rinda.app', username: 'bob_r', displayName: 'Bob', password: 'Password123!' },
  });
  assert.equal(rBob.status, 201);

  const rEve = await api(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: { email: 'eve@rinda.app', username: 'eve_r', displayName: 'Eve', password: 'Password123!' },
  });
  assert.equal(rEve.status, 201);

  const aliceToken = rAlice.data.token;
  const bobToken = rBob.data.token;
  const eveToken = rEve.data.token;
  const aliceId = rAlice.data.user.id;
  const bobId = rBob.data.user.id;

  // 2. Connect Alice & Bob via WebSocket
  const wsAlice = await connectWs(wsUrl, aliceToken);
  const wsBob = await connectWs(wsUrl, bobToken);

  // 3. DM & Realtime Chat + Edit + React + Read + Deduplication
  const dmRes = await api(baseUrl, '/api/conversations/dm', {
    method: 'POST',
    token: aliceToken,
    body: { peerId: bobId },
  });
  assert.equal(dmRes.status, 201);
  const dmId = dmRes.data.conversationId;

  const msgRes = await api(baseUrl, `/api/messages/${dmId}`, {
    method: 'POST',
    token: aliceToken,
    body: { type: 'text', body: 'Halo Bob dari RINDA!', clientMsgId: 'cmsg-1' },
  });
  assert.equal(msgRes.status, 201);
  const msgId = msgRes.data.message.id;

  // Deduplication check
  const dupMsg = await api(baseUrl, `/api/messages/${dmId}`, {
    method: 'POST',
    token: aliceToken,
    body: { type: 'text', body: 'Halo Bob dari RINDA!', clientMsgId: 'cmsg-1' },
  });
  assert.equal(dupMsg.status, 200);
  assert.equal(dupMsg.data.deduplicated, true);

  const bobWsMsg = await waitForEvent(wsBob.events, (e) => e.type === 'message:new' && e.message.id === msgId);
  assert.equal(bobWsMsg.message.body, 'Halo Bob dari RINDA!');

  // Eve cannot read Alice-Bob DM
  const eveRead = await api(baseUrl, `/api/messages/${dmId}`, { token: eveToken });
  assert.equal(eveRead.status, 403);

  // Read receipt
  const readRes = await api(baseUrl, `/api/messages/${dmId}/read`, { method: 'POST', token: bobToken });
  assert.equal(readRes.status, 200);
  await waitForEvent(wsAlice.events, (e) => e.type === 'message:read' && e.userId === bobId);

  // 4. Private Media Upload & Authorized Access
  const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
  const form = new FormData();
  form.append('file', new Blob([pngHeader], { type: 'image/png' }), 'test.png');
  form.append('conversationId', dmId);
  const upRes = await fetch(`${baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${aliceToken}` },
    body: form,
  });
  assert.equal(upRes.status, 201);
  const upData = await upRes.json();
  const mediaId = upData.media.id;

  const bobMedia = await fetch(`${baseUrl}/api/media/${mediaId}`, {
    headers: { Authorization: `Bearer ${bobToken}` },
  });
  assert.equal(bobMedia.status, 200);

  const eveMedia = await fetch(`${baseUrl}/api/media/${mediaId}`, {
    headers: { Authorization: `Bearer ${eveToken}` },
  });
  assert.equal(eveMedia.status, 403);

  // 5. Group Chat & Invite
  const grpRes = await api(baseUrl, '/api/conversations/group', {
    method: 'POST',
    token: aliceToken,
    body: { title: 'Keluarga RINDA', memberIds: [bobId] },
  });
  assert.equal(grpRes.status, 201);
  assert.ok(grpRes.data.inviteCode);

  // 6. Family Location: Authorization, Update, WS Push, Validation, Revoke
  const badLoc = await api(baseUrl, '/api/location/update', {
    method: 'POST',
    token: aliceToken,
    body: { latitude: 999, longitude: 106.8, accuracyM: 10 },
  });
  assert.equal(badLoc.status, 400);

  // Bob cannot see Alice before sharing
  const beforeShare = await api(baseUrl, '/api/location/family', { token: bobToken });
  assert.equal(beforeShare.data.members.length, 0);

  const shareRes = await api(baseUrl, '/api/location/invite', {
    method: 'POST',
    token: aliceToken,
    body: { peerId: bobId, mode: 'share_mine', label: 'Pasangan' },
  });
  assert.equal(shareRes.status, 201);

  const locRes = await api(baseUrl, '/api/location/update', {
    method: 'POST',
    token: aliceToken,
    body: { latitude: -6.2088, longitude: 106.8456, accuracyM: 12.5, isMoving: true, recordedAt: Date.now() },
  });
  assert.equal(locRes.status, 200);

  const wsLoc = await waitForEvent(wsBob.events, (e) => e.type === 'location:update' && e.userId === aliceId);
  assert.equal(wsLoc.latitude, -6.2088);

  const familyAfter = await api(baseUrl, '/api/location/family', { token: bobToken });
  assert.equal(familyAfter.data.members.length, 1);
  assert.equal(familyAfter.data.members[0].accuracyM, 12.5);

  // Eve still sees 0
  const eveFamily = await api(baseUrl, '/api/location/family', { token: eveToken });
  assert.equal(eveFamily.data.members.length, 0);

  // Revoke
  await api(baseUrl, `/api/location/shares/${bobId}`, { method: 'DELETE', token: aliceToken });
  const afterRevoke = await api(baseUrl, '/api/location/family', { token: bobToken });
  assert.equal(afterRevoke.data.members.length, 0);

  // 7. WebRTC Signaling Relay & Call History
  wsAlice.ws.send(JSON.stringify({ type: 'call:initiate', calleeId: bobId, callType: 'video', sdp: 'v=0...' }));
  const incoming = await waitForEvent(wsBob.events, (e) => e.type === 'call:incoming');
  assert.equal(incoming.callType, 'video');

  wsBob.ws.send(JSON.stringify({ type: 'call:accept', callId: incoming.callId, sdp: 'v=0-ans...' }));
  await waitForEvent(wsAlice.events, (e) => e.type === 'call:accepted' && e.callId === incoming.callId);

  wsAlice.ws.send(JSON.stringify({ type: 'call:hangup', callId: incoming.callId }));
  await waitForEvent(wsBob.events, (e) => e.type === 'call:ended' && e.callId === incoming.callId);

  const callHist = await api(baseUrl, '/api/calls/history', { token: aliceToken });
  assert.equal(callHist.status, 200);
  assert.equal(callHist.data.calls.length, 1);
  assert.equal(callHist.data.calls[0].status, 'ended');
});
