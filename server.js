'use strict';
// PiSkill Syndicate API server. Serves the static app and persists state to a JSON file.
require('dotenv').config();
const express = require('express'), cors = require('cors'), axios = require('axios');
const helmet = require('helmet'), rateLimit = require('express-rate-limit');
const legal = require('./legal');
const fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const PI_API_KEY = process.env.PI_API_KEY || '';
const HMAC_SECRET = process.env.HMAC_SECRET || '';
// Vercel's filesystem is read-only except /tmp, so state there is best-effort and resets on cold starts.
const DB = process.env.DATA_FILE ? path.resolve(process.env.DATA_FILE) : process.env.VERCEL ? '/tmp/data.json' : path.join(__dirname, 'data.json');
const PROTOCOL_VERSION = 'PiSkill/1.0';
const SESSION_TTL_MS = 12 * 3600 * 1000;
const ENABLE_PAYOUTS = process.env.ENABLE_PAYOUTS === 'true';
const PAYOUT_MAX_PI = +process.env.PAYOUT_MAX_PI || 10;
const TRUST_PROXY = process.env.TRUST_PROXY === undefined ? 1 : +process.env.TRUST_PROXY;

const Z = '0'.repeat(64);
const STATIC = { '/': ['index.html', 'text/html; charset=utf-8'], '/index.html': ['index.html', 'text/html; charset=utf-8'], '/logo.svg': ['logo.svg', 'image/svg+xml'], '/favicon.ico': ['logo.svg', 'image/svg+xml'] };
// Matches the policy in index.html. Inline scripts are required by the single-file frontend.
// minepi.com (apex) and *.minepi.com (sdk., api., sandbox.) are listed explicitly: a wildcard does not match the apex.
const CSP_DIRECTIVES = {
  defaultSrc: ["'self'"],
  scriptSrc: ["'self'", "'unsafe-inline'", 'https://sdk.minepi.com', 'https://minepi.com'],
  styleSrc: ["'self'", "'unsafe-inline'"],
  imgSrc: ["'self'", 'data:', 'blob:'],
  connectSrc: ["'self'", 'https://*.minepi.com', 'https://minepi.com'],
  frameSrc: ['https://*.minepi.com', 'https://minepi.com'],
  frameAncestors: ["'self'", 'https://*.minepi.com', 'https://minepi.com'],
  objectSrc: ["'none'"], baseUri: ["'none'"], formAction: ["'none'"]
};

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
  try {
    const t = DB + '.tmp', fd = fs.openSync(t, 'w');
    try { fs.writeSync(fd, JSON.stringify(db)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(t, DB);
  } catch (e) { console.error('persist failed (state kept in memory):', e.code || 'error'); }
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
async function piApi(method, p, body, auth) {
  if (!auth && !PI_API_KEY) throw fail(503, 'PI_API_KEY is not configured');
  try {
    const r = await axios({ method, url: 'https://api.minepi.com/v2' + p, data: body, headers: { Authorization: auth || ('Key ' + PI_API_KEY) }, timeout: 10000 });
    return r.data;
  } catch (e) { throw fail(e.response && e.response.status === 401 ? 401 : 502, 'Pi API ' + (e.response ? e.response.status : 'unreachable')); }
}
// Stable stringify: sorted keys, so a certificate digest never depends on property order.
function canon(o) { return Array.isArray(o) ? '[' + o.map(canon).join(',') + ']' : o && typeof o === 'object' ? '{' + Object.keys(o).sort().map(k => JSON.stringify(k) + ':' + canon(o[k])).join(',') + '}' : JSON.stringify(o); }
const b64u = b => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
// Signed session token: base64url(payload).HMAC-SHA256. Issued only after Pi /v2/me confirms the access token.
function mintSession(u) {
  const p = b64u(JSON.stringify({ uid: u.uid, un: u.username, w: u.wallet || '', exp: Date.now() + SESSION_TTL_MS }));
  return p + '.' + receipt('SESSION', p);
}
function readSession(tok) {
  if (typeof tok !== 'string' || tok.length > 1200) return null;
  const [p, g] = tok.split('.');
  if (!p || !g || !receiptValid(['SESSION', p], g)) return null;
  try { const o = JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); return o && o.exp > Date.now() ? o : null; } catch (e) { return null; }
}
const pid = s => typeof s === 'string' && /^[A-Za-z0-9_-]{4,100}$/.test(s);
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
function checkEntry(e, skipChain) {
  if (!e || !Number.isInteger(e.i) || ![e.prev, e.hash, e.sd].every(x => HEX64.test(x || '')) || !str(e.ev, 160) || !str(e.t, 40) || !NONCE.test(e.n || '') || typeof e.g !== 'string' || !e.k) throw fail(400, 'Malformed ledger entry');
  const last = skipChain ? null : db.ledger[db.ledger.length - 1];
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
  const out = [];
  for (const e of list) {
    // Idempotent re-sync: an entry already stored with the same hash returns its (deterministic) receipt again.
    const ex = db.ledger.find(x => x.i === e.i);
    if (ex && e && ex.hash === e.hash) { out.push(receipt('LEDGER', ex.i, ex.hash)); continue; }
    checkEntry(e); useNonce(e.n);
    db.ledger.push({ i: e.i, t: e.t, n: e.n, ev: e.ev, prev: e.prev, sd: e.sd, hash: e.hash, g: e.g, k: { x: e.k.x, y: e.k.y } });
    out.push(receipt('LEDGER', e.i, e.hash));
  }
  persist(); return { ok: true, accepted: out.length, receipts: out };
}

const routes = {
  'GET /api/health': async () => ({ ok: true, status: 'ok', timestamp: new Date().toISOString(), protocolVersion: PROTOCOL_VERSION, piApiConfigured: !!PI_API_KEY, piKeyConfigured: !!PI_API_KEY, hmacConfigured: !!HMAC_SECRET, payoutsEnabled: ENABLE_PAYOUTS, ledgerEntries: db.ledger.length }),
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
    db.bounties = upsert(db.bounties, o, 200); persist();
    return Object.assign({ receipt: receipt('BOUNTY', o.id, o.reward) }, o);
  },
  'POST /api/escrow/transition': async b => {
    const e = db.escrows.find(x => x.id === b.id);
    if (!e) throw fail(404, 'Unknown escrow');
    // A repeated idempotency key returns the stored answer and changes nothing.
    if (typeof b.key === 'string' && db.idem[b.key]) return db.idem[b.key];
    if (!NONCE.test(b.key || '')) throw fail(400, 'Idempotency key required');
    // Timestamps must be fresh (5 min skew) and strictly increasing per escrow.
    if (!Number.isInteger(b.ts) || Math.abs(Date.now() - b.ts) > 300000 || b.ts <= (e.lastTs || 0)) throw fail(409, 'Out-of-order timestamp');
    if (b.v !== (e.v || 0)) throw fail(409, 'Stale version');
    if (!(TR[e.st] || []).includes(b.to)) throw fail(409, 'Illegal transition ' + e.st + ' -> ' + b.to);
    useNonce(b.nonce);
    e.st = b.to; e.v = (e.v || 0) + 1; e.lastTs = b.ts;
    const out = { escrow: { id: e.id, st: e.st, v: e.v }, receipt: receipt('TRANSITION', e.id, e.st, e.v, e.amt) };
    db.idem[b.key] = out; const ks = Object.keys(db.idem); if (ks.length > 2000) delete db.idem[ks[0]];
    persist(); return out;
  },
  'POST /api/receipts/verify': async b => {
    const one = (parts, rc) => Array.isArray(parts) && parts.length <= 8 && receiptValid(parts.map(String), rc);
    // Batch form lets the browser check every ledger receipt in one request.
    if (Array.isArray(b.items)) { if (b.items.length > 100) throw fail(400, 'At most 100 items'); const r = b.items.map(x => !!x && one(x.parts, x.receipt)); return { valid: r.every(Boolean), results: r }; }
    return { valid: one(b.parts, b.receipt) };
  },
  'POST /api/auth/verify': async b => {
    // The Pi access token is the user's credential, so /v2/me takes it as a Bearer token. The server key is used for payments.
    if (typeof b.accessToken !== 'string' || b.accessToken.length < 8 || b.accessToken.length > 2000 || /[\s]/.test(b.accessToken)) throw fail(400, 'Bad access token');
    if (!HMAC_SECRET) throw fail(503, 'HMAC_SECRET is not configured');
    const me = await piApi('GET', '/me', undefined, 'Bearer ' + b.accessToken);
    if (!me || !UID.test(String(me.uid || '')) || !/^[A-Za-z0-9_.-]{1,40}$/.test(String(me.username || ''))) throw fail(502, 'Unexpected Pi response');
    const w = typeof me.wallet_address === 'string' && /^G[A-Z2-7]{55}$/.test(me.wallet_address) ? me.wallet_address : '';
    const token = mintSession({ uid: me.uid, username: me.username, wallet: w });
    return { ok: true, user: { uid: me.uid, username: me.username, wallet_address: w }, token, expiresIn: SESSION_TTL_MS, receipt: receipt('AUTH', me.uid, me.username) };
  },
  'POST /api/trust/verify': async b => {
    // Server co-signing: validate, canonicalise, SHA-256, then HMAC-SHA256. The browser adds its ECDSA signature to the same digest.
    if (!HMAC_SECRET) throw fail(503, 'HMAC_SECRET is not configured');
    if (b.mode === 'verify') {
      const c = b.cert; if (!c || typeof c !== 'object' || !str(c.type, 20) || !HEX64.test(c.digest || '') || !HEX64.test(c.hmac || '')) throw fail(400, 'Malformed certificate');
      const d = sha(canon({ v: c.v, type: c.type, data: c.data, issuedAt: c.issuedAt, sessionVerified: !!c.sessionVerified }));
      return { valid: d === c.digest && receiptValid(['CERT', c.type, c.digest], c.hmac), digestMatches: d === c.digest };
    }
    useNonce(b.nonce); // anti-replay: each certificate request carries a single-use nonce
    let data;
    if (b.kind === 'credential') {
      const c = b.data;
      if (!c || !str(c.skill, 40) || !HEX64.test(c.hash || '') || !str(c.id, 20) || !str(c.ts, 40) || Number.isNaN(Date.parse(c.ts)) || !Number.isInteger(c.score) || c.score < 0 || c.score > 3 || !str(c.user, 40)) throw fail(400, 'Invalid credential');
      data = { id: c.id, skill: c.skill, score: c.score, ts: c.ts, hash: c.hash, user: c.user };
    } else if (b.kind === 'proof') {
      const c = b.data;
      if (!c || !ID.test(c.escrowId || '') || !HEX64.test(c.proof || '') || (c.work !== '' && c.work !== undefined && !HEX64.test(c.work)) || !str(c.user, 40) || !str(c.title, 80)) throw fail(400, 'Invalid proof');
      data = { escrowId: c.escrowId, proof: c.proof, work: c.work || '', title: c.title, user: c.user };
    } else throw fail(400, 'Unknown certificate kind');
    const sess = readSession(b.token), body = { v: 1, type: b.kind, data, issuedAt: new Date().toISOString(), sessionVerified: !!(sess && sess.un === data.user) };
    persist();
    const digest = sha(canon(body));
    return Object.assign({ digest, hmac: receipt('CERT', b.kind, digest), alg: 'SHA-256 + HMAC-SHA256', issuer: 'piskill-syndicate' }, body);
  },
  // Stateless attestation: verifies hash and ECDSA signature of each entry and returns an HMAC receipt. No chain anchoring,
  // so every browser (and every new session key) can obtain receipts without touching the shared server ledger.
  'POST /api/ledger/attest': async b => {
    const l = b.entries; if (!Array.isArray(l) || !l.length || l.length > 100) throw fail(400, 'Provide 1-100 entries');
    return { ok: true, receipts: l.map(e => { checkEntry(e, true); return receipt('LEDGER', e.i, e.hash); }) };
  },
  'POST /api/ledger/append': async b => appendEntries(b.entries || (b.entry ? [b.entry] : [])),
  'POST /api/ledger/sync': async b => appendEntries(b.entries),
  'POST /api/referral/hit': async b => { if (typeof b.code !== 'string' || !/^[a-f0-9]{8}$/.test(b.code)) throw fail(400, 'Bad code'); db.referrals[b.code] = (db.referrals[b.code] || 0) + 1; persist(); return { ok: true }; },
  'POST /api/payments/approve': async b => {
    if (!pid(b.paymentId)) throw fail(400, 'Bad paymentId');
    // Idempotent: a payment that is already approved or completed is acknowledged without calling Pi again.
    if (db.payments[b.paymentId]) return { ok: true, idempotent: true };
    const dto = await piApi('GET', '/payments/' + b.paymentId);
    const a = Number(dto && dto.amount);
    if (!Number.isFinite(a) || a <= 0 || a > 1000) throw fail(409, 'Payment amount out of range');
    if (dto.metadata && dto.metadata.app && dto.metadata.app !== 'piskill-syndicate') throw fail(409, 'Payment is not for this app');
    await piApi('POST', '/payments/' + b.paymentId + '/approve');
    db.payments[b.paymentId] = { st: 'approved' }; persist(); return { ok: true };
  },
  'POST /api/payments/complete': async b => {
    if (!pid(b.paymentId) || !pid(b.txid)) throw fail(400, 'Bad payment fields');
    const prev = db.payments[b.paymentId];
    if (prev && prev.st === 'completed') return { ok: true, idempotent: true, receipt: receipt('PAYMENT', b.paymentId, prev.txid) };
    const dto = await piApi('POST', '/payments/' + b.paymentId + '/complete', { txid: b.txid });
    markCompleted(b.paymentId, b.txid, dto); persist();
    return { ok: true, receipt: receipt('PAYMENT', b.paymentId, b.txid) };
  },
  'POST /api/payments/incomplete': async b => {
    const p = b.payment || {}; if (!pid(p.identifier)) throw fail(400, 'Bad payment');
    const tx = p.transaction && p.transaction.txid;
    // A txid means the chain step finished and only completion is missing. Without one the payment is cancelled so the user is not blocked.
    if (tx && pid(tx)) { const prev = db.payments[p.identifier]; if (!prev || prev.st !== 'completed') { const dto = await piApi('POST', '/payments/' + p.identifier + '/complete', { txid: tx }); markCompleted(p.identifier, tx, dto); persist(); } }
    else { try { await piApi('POST', '/payments/' + p.identifier + '/cancel'); } catch (e) { /* already final */ } }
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
    e.uid = b.uid; e.paidOut = true; db.paidTotal = r2(db.paidTotal + e.amt); persist(); // Claim first so a retry cannot double-pay.
    try {
      const pay = await piApi('POST', '/payments', { payment: { amount: e.amt, memo: ('PiSkill payout ' + e.id).slice(0, 60), metadata: { escrowId: e.id }, uid: b.uid } });
      return { ok: true, identifier: pay.identifier, receipt: receipt('PAYOUT', e.id, e.amt, b.uid) };
    } catch (x) { e.paidOut = false; db.paidTotal = r2(db.paidTotal - e.amt); persist(); throw x; }
  }
};

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', TRUST_PROXY); // Render terminates TLS at one proxy; req.ip is then the real client address.

// --- Added for Pi Developer Portal domain verification (nothing else in this file was changed) ---
// First handler on purpose: runs before CORS, the security headers and the rate limiter.
// GET and HEAD answer 200 with exactly the key (no newline, no BOM).
const VALIDATION_BODY = Buffer.from('1a4e73a2d81b1902dd56ebd3306da0f7ea66e975191d8765607279664c1db79694f671cbea09d102b9ae60c686af5b61c5b8a65eb0fe57704d00608847d51c9d', 'utf8');
app.all('/validation-key.txt', (req, res) => {
  res.set({ 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': String(VALIDATION_BODY.length), 'Access-Control-Allow-Origin': '*' });
  if (req.method === 'GET') return res.status(200).end(VALIDATION_BODY);
  if (req.method === 'HEAD') return res.status(200).end();
  res.removeHeader('Content-Length'); res.set('Allow', 'GET, HEAD'); return res.status(405).end();
});
// --- end of addition ---
app.use(cors({ origin: false })); // The API is same-origin only.
app.use(helmet({
  contentSecurityPolicy: { useDefaults: false, directives: CSP_DIRECTIVES },
  frameguard: false, // frame-ancestors above allows Pi's sandbox frame and nothing else
  crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: 'no-referrer' },
  hsts: { maxAge: 15552000, includeSubDomains: true }
}));
const limiter = rateLimit({ windowMs: 60000, limit: 120, standardHeaders: true, legacyHeaders: false, handler: (req, res) => res.status(429).json({ error: 'Rate limit' }) });
const strict = rateLimit({ windowMs: 60000, limit: 30, standardHeaders: true, legacyHeaders: false, handler: (req, res) => res.status(429).json({ error: 'Rate limit' }) });
app.use(limiter);
app.use('/api/auth', strict); app.use('/api/trust', strict); app.use('/api/payments', strict);
app.use(express.json({ limit: '256kb' }));
// XSS hygiene: angle brackets and control characters never enter stored text (the browser applies the same rule before hashing).
const BAD_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
function scrub(v, d) {
  if (d > 8) return undefined;
  if (typeof v === 'string') return v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f<>]/g, ' ');
  if (Array.isArray(v)) return v.slice(0, 500).map(x => scrub(x, d + 1));
  if (v && typeof v === 'object') { const o = {}; Object.keys(v).forEach(k => { if (!BAD_KEYS.has(k)) o[k] = scrub(v[k], d + 1); }); return o; }
  return v;
}
app.use((req, res, next) => { if (req.body && typeof req.body === 'object') req.body = scrub(req.body, 0) || {}; next(); });
Object.keys(STATIC).forEach(u => app.get(u, (req, res) => {
  try { res.set('Cache-Control', 'no-cache').type(STATIC[u][1]).send(fs.readFileSync(path.join(__dirname, STATIC[u][0]))); } catch (e) { res.status(404).send('Not found'); }
}));
// Direct legal pages for Pi Developer Portal review. The in-app footer modals remain.
['privacy', 'terms', 'trademark'].forEach(k => app.get('/' + k, (req, res) => res.set('Cache-Control', 'public, max-age=300').type('text/html; charset=utf-8').send(legal.page(k))));
Object.keys(routes).forEach(k => {
  const [m, p] = k.split(' ');
  app[m.toLowerCase()](p, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try { res.json(await routes[k](req.body || {})); }
    catch (e) {
      // Only errors raised through fail() carry a public message. Anything else is reported generically, never with a stack or secret.
      const st = Number.isInteger(e && e.code) && e.code >= 400 && e.code < 600 ? e.code : 400;
      res.status(st).json({ error: Number.isInteger(e && e.code) ? e.message : 'Bad request' });
    }
  });
});
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use((req, res) => res.status(404).type('text/plain').send('Not found'));
app.use((err, req, res, next) => res.status(err && err.type === 'entity.too.large' ? 413 : 400).json({ error: err && err.type === 'entity.too.large' ? 'Payload too large' : 'Bad request' }));

if (require.main === module) {
  if (!PI_API_KEY) console.warn('PI_API_KEY is not set: Pi payment routes return 503.');
  if (!HMAC_SECRET) console.warn('HMAC_SECRET is not set: receipts and ledger sync return 503.');
  app.listen(PORT, () => console.log('PiSkill Syndicate listening on :' + PORT));
}
module.exports = { app, routes };

// --- Added for Vercel: its Node runtime needs the module to export a request handler (the Express app itself).
// The app is still available as .app and .routes, so anything that does require('./server').app keeps working.
module.exports = Object.assign(app, { app, routes });
// --- end of addition ---
