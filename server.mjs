import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const INDEX_HTML = readFileSync(join(__dirname, 'public', 'index.html'), 'utf8');

const MAX_ROOMS = 400;
const ROOM_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours in memory, zero disk
const MAX_BODY = 64 * 1024; // 64 KiB max sealed snapshot

// Blind in-memory mailbox: holds only AES-256-GCM ciphertext { rev, iv, ct, updatedAt }
const rooms = new Map();

function pruneRooms() {
  const now = Date.now();
  for (const [k, v] of rooms.entries()) {
    if (now - v.updatedAt > ROOM_TTL_MS) rooms.delete(k);
  }
  while (rooms.size > MAX_ROOMS) {
    const oldestKey = rooms.keys().next().value;
    rooms.delete(oldestKey);
  }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let len = 0;
    req.on('data', (c) => {
      len += c.length;
      if (len > MAX_BODY) {
        reject(Object.assign(new Error('Sealed note too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        reject(Object.assign(new Error('Malformed JSON'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, code, data) {
  const buf = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': buf.length,
    'Cache-Control': 'no-store'
  });
  res.end(buf);
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', 'http://localhost');

    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      const injected = INDEX_HTML.replace('</head>', '<script>window.__TABLETAB_LIVE__=true;</script>\n</head>');
      const buf = Buffer.from(injected, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': buf.length,
        'Cache-Control': 'no-cache'
      });
      res.end(buf);
      return;
    }

    if (req.method === 'GET' && url.pathname === '/healthz') {
      sendJson(res, 200, { ok: true });
      return;
    }

    const match = url.pathname.match(/^\/api\/box\/([a-f0-9]{24,64})$/);
    if (match) {
      const boxId = match[1];
      pruneRooms();

      if (req.method === 'GET') {
        const entry = rooms.get(boxId);
        if (!entry) {
          sendJson(res, 200, { exists: false });
        } else {
          sendJson(res, 200, { exists: true, rev: entry.rev, iv: entry.iv, ct: entry.ct, bytes: Math.round(entry.ct.length * 0.75) });
        }
        return;
      }

      if (req.method === 'POST') {
        const body = await readBody(req);
        const iv = String(body.iv || '');
        const ct = String(body.ct || '');
        const rev = Number(body.rev) || 1;
        if (!iv || !ct || iv.length > 64 || ct.length > 72000) {
          sendJson(res, 400, { error: 'Invalid ciphertext envelope' });
          return;
        }
        const cur = rooms.get(boxId);
        const nextRev = cur ? Math.max(cur.rev + 1, rev) : rev;
        rooms.set(boxId, { rev: nextRev, iv, ct, updatedAt: Date.now() });
        sendJson(res, 200, { ok: true, rev: nextRev });
        return;
      }
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    sendJson(res, err.statusCode || 500, { error: err.message || 'Server error' });
  }
});

const PORT = Number(process.env.PORT) || 3000;
server.listen(PORT, '0.0.0.0', () => {
  console.log(`TableTab relay listening on 0.0.0.0:${PORT}`);
});
