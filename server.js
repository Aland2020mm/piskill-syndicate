'use strict';
// PiSkill Syndicate API server. Serves the static app and persists state to a JSON file.
require('dotenv').config();
const express = require('express'), cors = require('cors'), axios = require('axios');
const fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const PI_API_KEY = process.env.PI_API_KEY || '';
const HMAC_SECRET = process.env.HMAC_SECRET || '';
// Vercel's deployment folder is read-only; /tmp is the only writable path there, and it is per-instance and not durable.
const DB = process.env.VERCEL ? '/tmp/data.json' : process.env.DATA_FILE ? path.resolve(process.env.DATA_FILE) : path.join(__dirname, 'data.json');
const ENABLE_PAYOUTS = process.env.ENABLE_PAYOUTS === 'true';
const PAYOUT_MAX_PI = +process.env.PAYOUT_MAX_PI || 10;
const TRUST_PROXY = process.env.TRUST_PROXY === undefined ? 1 : +process.env.TRUST_PROXY;

const Z = '0'.repeat(64);
// Pi Developer Portal domain validation key. Served from memory so it never depends on a file being bundled.
const VALIDATION_KEY = '1a4e73a2d81b1902dd56ebd3306da0f7ea66e9751';
const STATIC = { '/': ['index.html', 'text/html; charset=utf-8'], '/index.html': ['index.html', 'text/html; charset=utf-8'], '/logo.svg': ['logo.svg', 'image/svg+xml'] };
// process.cwd() is the project root on Vercel; __dirname can point into the bundled function directory.
const ROOT = process.cwd();
// Matches the policy in index.html. Inline scripts are required by the single-file frontend.
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' https://sdk.minepi.com https://minepi.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://*.minepi.com; frame-src https://*.minepi.com; object-src 'none'; base-uri 'none'; form-action 'none'";

// Escrow invariant: a state advances only along these edges. Pi never moves on any other transition.
const TR = { PI_LOCKED: ['PROOF_SUBMITTED', 'DISPUTE_OPEN'], PROOF_SUBMITTED: ['BUYER_REVIEW', 'VERIFIED_RELEASED', 'DISPUTE_OPEN'], BUYER_REVIEW: ['VERIFIED_RELEASED', 'DISPUTE_OPEN'], DISPUTE_OPEN: ['JURY_RESOLVED'] };
const FL = ['OPEN', 'PI_LOCKED', 'PROOF_SUBMITTED', 'BUYER_REVIEW', 'VERIFIED_RELEASED', 'DISPUTE_OPEN', 'JURY_RESOLVED'];
const CATS = ['AI/DataLab Tasks', 'Translation', 'Web/Code', 'Design', 'Local Services'];
const ID = /^[A-Za-z0-9_-]{1,40}$/, HEX64 = /^[a-f0-9]{64}$/, NONCE = /^[a-f0-9]{16,64}$/, UID = /^[A-Za-z0-9_-]{1,64}$/;
const fail = (code, msg) => Object.assign(new Error(msg), { code });
const r2 = x => Math.round(x * 100) / 100;
const str = (s, n) => typeof s === 'string' && s.length <= n;

let db = { bounties: [], escrows: [], credentials: [], ledger: [], payments: {}, nonces: [], idem: {}, referrals: {}, received: 0, paidTotal: 0 };
try {
  db = Object.assign(db, JSON.parse(fs.readFileSync(DB, 'utf8')));
} catch (e) {
  // A missing file is a first run. An unreadable one is kept aside so it is never overwritten.
  if (e.code !== 'ENOENT') { try { fs.renameSync(DB, DB + '.corrupt-' + Date.now()); } catch (x) {} console.error('data file unreadable, starting empty:', e.message); }
}
// Write, fsync, then rename: a crash leaves either the old file or the new one, never a partial file.
function persist() {
  const t = DB + '.tmp', fd = fs.openSync(t, 'w');
  try { fs.writeSync(fd, JSON.stringify(db)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(t, DB);
}

// Replay protection: each nonce is accepted once. The window is bounded.
function useNonce(n) {
  if (typeof n !== 'string' || !NONCE.test(n)) throw fail(400, 'Invalid nonce');
  if (db.nonces.includes(n)) throw fail(409, 'Replayed nonce');
  db.nonces.push(n); if (db.nonces.length > 5000) db.nonces.shift();
}
// Server receipts: HMAC-SHA256 over a canonical string. Forging one requires HMAC_SECRET.
function receipt(...parts) {
  if (!HMAC_SECRET) throw fail(503, 'HMAC_SECRET is not configured');
  return crypto.createHmac('sha256', HMAC_SECRET).update(parts.join('|')).digest('hex');
}
// Constant-time check: equal-length buffers go through timingSafeEqual, so timing does not reveal a matching prefix.
function receiptValid(parts, given) {
  if (typeof given !== 'string' || !HEX64.test(given)) return false;
  return crypto.timingSafeEqual(Buffer.from(receipt(...parts), 'hex'), Buffer.from(given, 'hex'));
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
async function piApi(method, p, body) {
  if (!PI_API_KEY) throw fail(503, 'PI_API_KEY is not configured');
  try {
    const r = await axios({ method, url: 'https://api.minepi.com/v2' + p, data: body, headers: { Authorization: 'Key ' + PI_API_KEY }, timeout: 10000 });
    return r.data;
  } catch (e) { throw fail(502, 'Pi API ' + (e.response ? e.response.status : 'unreachable')); }
}
const pid = s => typeof s === 'string' && /^[A-Za-z0-9_-]{4,100}$/.test(s) && !['__proto__', 'constructor', 'prototype'].includes(s);
// Count a completed payment once. The total backs the payout solvency check.
function markCompleted(id, txid, dto) {
  const prev = db.payments[id];
  if (!prev || prev.st !== 'completed') {
    const a = Number(dto && dto.amount);
    if (Number.isFinite(a) && a > 0 && a <= 1000) db.received = r2(db.received + a);
  }
  db.payments[id] = { st: 'completed', txid };
}

// Input schemas: every stored record is rebuilt from validated fields, so unknown keys never reach data.json.
function cleanBounty(x) {
  if (!x || !ID.test(x.id || '') || !CATS.includes(x.cat) || !['global', 'local'].includes(x.scope) || !str(x.title, 80) || !str(x.desc, 240) || !str(x.by, 40)) return null;
  if (typeof x.reward !== 'number' || !(x.reward >= 0.5 && x.reward <= 1000) || !FL.includes(x.st)) return null;
  return { id: x.id, cat: x.cat, scope: x.scope, title: x.title, desc: x.desc, reward: r2(x.reward), by: x.by, st: x.st, split: x.split === 1 ? 1 : 0 };
}
function cleanEscrow(x) {
  if (!x || !ID.test(x.id || '') || !str(x.title, 80) || !FL.includes(x.st) || typeof x.amt !== 'number' || !(x.amt > 0 && x.amt <= 1000)) return null;
  return { id: x.id, bid: str(x.bid, 40) ? x.bid : '', title: x.title, amt: r2(x.amt), st: x.st, v: Number.isInteger(x.v) && x.v >= 0 ? x.v : 0, split: x.split === 1 ? 1 : 0,
    proof: str(x.proof, 80) ? x.proof : '', reason: str(x.reason, 30) ? x.reason : '', res: str(x.res, 240) ? x.res : '', dl: Number.isFinite(x.dl) ? x.dl : 0 };
}
function cleanCred(c) {
  if (!c || !str(c.skill, 40) || !HEX64.test(c.hash || '') || !str(c.id, 20) || !str(c.ts, 40) || !Number.isInteger(c.score) || c.score < 0 || c.score > 3) return null;
  return { id: c.id, skill: c.skill, score: c.score, ts: c.ts, hash: c.hash, user: str(c.user, 40) ? c.user : '' };
}
// Escrow merge rule. A new escrow may only appear as PI_LOCKED. An existing one may only keep its state or take a legal
// successor, and its amount and payout flag are fixed after creation. Without this, a client could invent a released escrow.
function mergeEscrow(c) {
  const old = db.escrows.find(o => o.id === c.id);
  if (!old) return c.st === 'PI_LOCKED' ? c : null;
  if (c.st !== old.st && !(TR[old.st] || []).includes(c.st)) return old;
  return Object.assign({}, c, { amt: old.amt, paidOut: !!old.paidOut, uid: old.uid, lastTs: old.lastTs });
}
const upsert = (list, item, cap) => { const i = list.findIndex(o => o.id === item.id); if (i < 0) list.unshift(item); else list[i] = item; return list.slice(0, cap); };

// Ledger entry check: chain link, hash recomputation, then ECDSA P-256 over the hash (IEEE P1363 r||s, as Web Crypto emits it).
function checkEntry(e) {
  if (!e || !Number.isInteger(e.i) || ![e.prev, e.hash, e.sd].every(x => HEX64.test(x || '')) || !str(e.ev, 160) || !str(e.t, 40) || !NONCE.test(e.n || '') || typeof e.g !== 'string' || !e.k) throw fail(400, 'Malformed ledger entry');
  const last = db.ledger[db.ledger.length - 1];
  // An empty server ledger anchors on the first signed entry, because the browser's seed blocks are unsigned.
  if (last && (e.i !== last.i + 1 || e.prev !== last.hash)) throw fail(409, 'Chain link mismatch');
  // Times must not run backwards, otherwise an old block could be replayed into a newer position.
  if (Number.isNaN(Date.parse(e.t)) || (last && Date.parse(e.t) < Date.parse(last.t))) throw fail(409, 'Timestamp regression');
  if (sha([e.prev, e.n, e.t, e.ev, e.sd].join('|')) !== e.hash) throw fail(400, 'Hash mismatch');
  let ok = false;
  try { ok = crypto.verify('sha256', Buffer.from(e.hash), { key: crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: e.k.x, y: e.k.y }, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(e.g, 'hex')); } catch (x) { /* malformed key or signature */ }
  if (!ok) throw fail(400, 'Bad ECDSA signature');
}
function appendEntries(list) {
  if (!Array.isArray(list) || !list.length || list.length > 100) throw fail(400, 'Provide 1-100 entries');
  if (!HMAC_SECRET) throw fail(503, 'HMAC_SECRET is not configured');
  // All-or-nothing: if any entry in the batch is rejected, memory is rolled back so no half-applied batch lingers.
  const ledgerLen = db.ledger.length, nonces = db.nonces.slice(), out = [];
  try {
    for (const e of list) {
      checkEntry(e); useNonce(e.n);
      db.ledger.push({ i: e.i, t: e.t, n: e.n, ev: e.ev, prev: e.prev, sd: e.sd, hash: e.hash, g: e.g, k: { x: e.k.x, y: e.k.y } });
      out.push(receipt('LEDGER', e.i, e.hash));
    }
  } catch (x) { db.ledger.length = ledgerLen; db.nonces = nonces; throw x; }
  persist(); return { ok: true, accepted: out.length, receipts: out };
}

const routes = {
  'GET /api/health': async () => ({ ok: true, piKeyConfigured: !!PI_API_KEY, hmacConfigured: !!HMAC_SECRET, payoutsEnabled: ENABLE_PAYOUTS, ledgerEntries: db.ledger.length }),
  'GET /api/state': async () => ({ bounties: db.bounties, escrows: db.escrows.map(e => ({ id: e.id, bid: e.bid, title: e.title, amt: e.amt, st: e.st, v: e.v, split: e.split, proof: e.proof, reason: e.reason, res: e.res, dl: e.dl })), credentials: db.credentials, ledger: db.ledger.slice(-200) }),
  'POST /api/state/push': async b => {
    (Array.isArray(b.bounties) ? b.bounties.slice(0, 60) : []).forEach(x => { const c = cleanBounty(x); if (c) db.bounties = upsert(db.bounties, c, 200); });
    (Array.isArray(b.escrows) ? b.escrows.slice(0, 100) : []).forEach(x => { const c = cleanEscrow(x), m = c && mergeEscrow(c); if (m) db.escrows = upsert(db.escrows, m, 500); });
    (Array.isArray(b.credentials) ? b.credentials.slice(0, 100) : []).forEach(x => { const c = cleanCred(x); if (c && !db.credentials.some(o => o.hash === c.hash)) db.credentials = [c].concat(db.credentials).slice(0, 1000); });
    persist(); return { ok: true };
  },
  'POST /api/bounties': async b => {
    const r = r2(+b.reward);
    const o = cleanBounty({ id: 'b' + Date.now().toString(36) + crypto.randomBytes(2).toString('hex'), cat: b.cat, scope: b.scope, title: b.title, desc: b.desc, reward: r, by: String(b.by || 'Pioneer').slice(0, 40), st: 'OPEN', split: b.split });
    if (!o || o.title.length < 4 || o.desc.length < 8) throw fail(400, 'Invalid bounty');
    const rc = receipt('BOUNTY', o.id, o.reward); // before any state change, so a missing secret cannot leave a half-saved bounty
    db.bounties = upsert(db.bounties, o, 200); persist();
    return Object.assign({ receipt: rc }, o);
  },
  'POST /api/escrow/transition': async b => {
    const e = db.escrows.find(x => x.id === b.id);
    if (!e) throw fail(404, 'Unknown escrow');
    // A repeated idempotency key returns the stored answer and changes nothing.
    if (typeof b.key === 'string' && Object.prototype.hasOwnProperty.call(db.idem, b.key)) return db.idem[b.key];
    if (!NONCE.test(b.key || '')) throw fail(400, 'Idempotency key required');
    // Timestamps must be fresh (5 min skew) and strictly increasing per escrow.
    if (!Number.isInteger(b.ts) || Math.abs(Date.now() - b.ts) > 300000 || b.ts <= (e.lastTs || 0)) throw fail(409, 'Out-of-order timestamp');
    if (b.v !== (e.v || 0)) throw fail(409, 'Stale version');
    if (!(TR[e.st] || []).includes(b.to)) throw fail(409, 'Illegal transition ' + e.st + ' -> ' + b.to);
    const nv = (e.v || 0) + 1, rc = receipt('TRANSITION', e.id, b.to, nv, e.amt); // fails with 503 before the nonce is burned or state changes
    useNonce(b.nonce);
    e.st = b.to; e.v = nv; e.lastTs = b.ts;
    const out = { escrow: { id: e.id, st: e.st, v: e.v }, receipt: rc };
    db.idem[b.key] = out; const ks = Object.keys(db.idem); if (ks.length > 2000) delete db.idem[ks[0]];
    persist(); return out;
  },
  'POST /api/receipts/verify': async b => ({ valid: Array.isArray(b.parts) && b.parts.length <= 8 && receiptValid(b.parts.map(String), b.receipt) }),
  'POST /api/ledger/append': async b => appendEntries(b.entries || (b.entry ? [b.entry] : [])),
  'POST /api/ledger/sync': async b => appendEntries(b.entries),
  'POST /api/referral/hit': async b => { if (typeof b.code !== 'string' || !/^[a-f0-9]{8}$/.test(b.code)) throw fail(400, 'Bad code'); db.referrals[b.code] = (db.referrals[b.code] || 0) + 1; persist(); return { ok: true }; },
  'POST /api/payments/approve': async b => {
    if (!pid(b.paymentId)) throw fail(400, 'Bad paymentId');
    await piApi('POST', '/payments/' + b.paymentId + '/approve');
    db.payments[b.paymentId] = db.payments[b.paymentId] || { st: 'approved' }; persist(); return { ok: true };
  },
  'POST /api/payments/complete': async b => {
    if (!pid(b.paymentId) || !pid(b.txid)) throw fail(400, 'Bad payment fields');
    const rc = receipt('PAYMENT', b.paymentId, b.txid); // before the Pi call, so a 503 never follows a completed payment
    const dto = await piApi('POST', '/payments/' + b.paymentId + '/complete', { txid: b.txid });
    markCompleted(b.paymentId, b.txid, dto); persist();
    return { ok: true, receipt: rc };
  },
  'POST /api/payments/incomplete': async b => {
    const p = b.payment || {}; if (!pid(p.identifier)) throw fail(400, 'Bad payment');
    const tx = p.transaction && p.transaction.txid;
    // A txid means the chain step finished and only completion is missing; without one the payment stays unapproved.
    if (tx && pid(tx)) { const dto = await piApi('POST', '/payments/' + p.identifier + '/complete', { txid: tx }); markCompleted(p.identifier, tx, dto); persist(); }
    return { ok: true };
  },
  'POST /api/payments/payout': async b => {
    // Server-to-user payout. Off by default. Requires a released escrow this server holds, a single worker uid,
    // an amount under the cap, and total payouts that never exceed total completed payments received.
    if (!ENABLE_PAYOUTS) throw fail(403, 'Payouts are disabled');
    const e = db.escrows.find(x => x.id === b.escrowId);
    if (!e || e.st !== 'VERIFIED_RELEASED') throw fail(409, 'Escrow not released');
    if (e.paidOut) throw fail(409, 'Already paid out');
    if (typeof b.uid !== 'string' || !UID.test(b.uid)) throw fail(400, 'Missing worker uid');
    if (e.uid && e.uid !== b.uid) throw fail(409, 'Worker mismatch');
    if (e.amt > PAYOUT_MAX_PI) throw fail(409, 'Amount above payout cap');
    if (r2(db.paidTotal + e.amt) > db.received) throw fail(409, 'Payout exceeds received funds');
    const rc = receipt('PAYOUT', e.id, e.amt, b.uid); // computed first: a failure after the Pi call would roll back the claim and allow a double payout
    e.uid = b.uid; e.paidOut = true; db.paidTotal = r2(db.paidTotal + e.amt); persist(); // Claim first so a retry cannot double-pay.
    try {
      const pay = await piApi('POST', '/payments', { payment: { amount: e.amt, memo: ('PiSkill payout ' + e.id).slice(0, 60), metadata: { escrowId: e.id }, uid: b.uid } });
      return { ok: true, identifier: pay.identifier, receipt: rc };
    } catch (x) { e.paidOut = false; db.paidTotal = r2(db.paidTotal - e.amt); persist(); throw x; }
  }
};

// Sliding-window limiter: 120 requests per minute per client address.
const hits = new Map();
function limited(ip) { const n = Date.now(), a = (hits.get(ip) || []).filter(t => n - t < 60000); a.push(n); hits.set(ip, a); return a.length > 120; }
setInterval(() => { const n = Date.now(); hits.forEach((a, k) => { if (!a.some(t => n - t < 60000)) hits.delete(k); }); }, 60000).unref();

const app = express();
app.disable('x-powered-by');
app.disable('etag');
app.set('trust proxy', TRUST_PROXY); // Render terminates TLS at one proxy; req.ip is then the real client address.

// Pi Developer Portal domain validation. This is the FIRST handler on purpose: it runs before CORS, the security headers,
// the rate limiter and the body parser, so nothing can block, throttle, redirect or alter it.
// GET and HEAD both answer 200 with exactly the 41-byte key (no newline, no BOM); other methods get 405.
const VALIDATION_BODY = Buffer.from(VALIDATION_KEY, 'utf8');
app.all('/validation-key.txt', (req, res) => {
  res.set({
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': String(VALIDATION_BODY.length),
    'Access-Control-Allow-Origin': '*',
    'X-Content-Type-Options': 'nosniff'
  });
  if (req.method === 'GET') return res.status(200).end(VALIDATION_BODY);
  if (req.method === 'HEAD') return res.status(200).end();
  res.removeHeader('Content-Length'); // a 405 carries no body, so it must not advertise the key's length
  res.set('Allow', 'GET, HEAD');
  return res.status(405).end();
});

app.use(cors({ origin: false })); // The API is same-origin only.
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': CSP });
  if (limited(req.ip || '?')) return res.status(429).json({ error: 'Rate limit' });
  next();
});
app.use(express.json({ limit: '256kb' }));
Object.keys(STATIC).forEach(u => app.get(u, (req, res) => {
  try { res.type(STATIC[u][1]).send(fs.readFileSync(path.join(ROOT, STATIC[u][0]))); } catch (e) { res.status(404).send('Not found'); }
}));
Object.keys(routes).forEach(k => {
  const [m, p] = k.split(' ');
  app[m.toLowerCase()](p, async (req, res) => {
    try { res.json(await routes[k](req.body || {})); } catch (e) {
      const http = Number.isInteger(e.code) && e.code >= 400 && e.code < 600;
      if (!http) console.error(k, e);
      res.status(http ? e.code : 500).json({ error: http ? e.message : 'Server error' });
    }
  });
});
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, req, res, next) => {
  const c = err && Number.isInteger(err.status) && err.status >= 400 && err.status < 500 ? err.status : 0; // body-parser errors carry 4xx (400 bad JSON, 413 too large)
  if (!c) console.error(err);
  res.status(c || 500).json({ error: c === 413 ? 'Payload too large' : c ? 'Bad request' : 'Server error' });
});

if (require.main === module) {
  if (!PI_API_KEY) console.warn('PI_API_KEY is not set: Pi payment routes return 503.');
  if (!HMAC_SECRET) console.warn('HMAC_SECRET is not set: receipts and ledger sync return 503.');
  app.listen(PORT, () => console.log('PiSkill Syndicate listening on :' + PORT));
}
// Vercel invokes the exported Express app as the request handler.
module.exports = app;
app.routes = routes; // exposed for tests
