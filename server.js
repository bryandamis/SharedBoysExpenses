// Co-parent expenses: a private app for two parents to log shared kid expenses,
// keep the receipts, and see who owes whom each month.
// Settings come from Railway Variables (never from code):
//   DATABASE_URL     Postgres connection (Railway fills this in)
//   VISION_API_KEY   optional: Google Cloud Vision key, so uploaded receipts fill in the amount, date and provider
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
const { parseReceipt } = require('./receipt');

const PORT = process.env.PORT || 3000;
const VISION_API_KEY = process.env.VISION_API_KEY || '';
const SESSION_DAYS = 30;
const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB per receipt

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !/localhost|127\.0\.0\.1|\.railway\.internal/.test(process.env.DATABASE_URL)
    ? { rejectUnauthorized: false } : false,
});

// A dropped database connection must not take the whole app down: log it and carry on.
pool.on('error', (err) => console.error('Database connection error (will reconnect):', err.message));
process.on('unhandledRejection', (err) => console.error('Unhandled error:', err && err.message ? err.message : err));

const app = express();
app.set('trust proxy', 1);

// ---------- security basics ----------
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(self), geolocation=(), microphone=()');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; " +
    "connect-src 'self'; frame-src 'self' blob:; object-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  next();
});

// Every change must come from our own page: it sends this header, other websites cannot.
app.use('/api', (req, res, next) => {
  if (req.method !== 'GET' && req.get('x-cp') !== '1') return res.status(403).json({ error: 'forbidden' });
  next();
});

// ---------- helpers ----------
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MONTH_RE = /^\d{4}-\d{2}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}
function checkPassword(password, stored) {
  const [kind, saltHex, hashHex] = String(stored).split('$');
  if (kind !== 'scrypt' || !saltHex || !hashHex) return false;
  const hash = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), 64, { N: 16384, r: 8, p: 1 });
  const want = Buffer.from(hashHex, 'hex');
  return want.length === hash.length && crypto.timingSafeEqual(want, hash);
}
function passwordProblem(p) {
  if (typeof p !== 'string' || p.length < 10) return 'Passwords need at least 10 characters.';
  if (p.length > 200) return 'That password is too long.';
  return null;
}

// Money is worked in whole cents so halves round the same way every time (13.675 -> 13.68).
const toCents = (v) => Math.round(Number(v) * 100);
const owedFor = (amount, share) => Math.round((toCents(amount) * Number(share)) / 100) / 100;
const monthOf = (isoDate) => isoDate.slice(0, 7);

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function setSessionCookie(req, res, token, maxAgeSec) {
  const secure = req.secure ? '; Secure' : '';
  res.setHeader('Set-Cookie', `cp_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}${secure}`);
}

async function currentUser(req) {
  const token = parseCookies(req).cp_session;
  if (!token || token.length < 20) return null;
  const { rows } = await pool.query(
    `SELECT u.id, u.name, u.email FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > now()`, [sha256(token)]);
  return rows[0] || null;
}
const requireUser = (handler) => async (req, res) => {
  try {
    const user = await currentUser(req);
    if (!user) return res.status(401).json({ error: 'not_signed_in' });
    req.user = user;
    await handler(req, res);
  } catch (err) {
    console.error(req.method, req.path, err);
    res.status(500).json({ error: 'server_error' });
  }
};

// Slow down password guessing: 8 failed tries per email or address in 15 minutes.
const failures = new Map();
function tooManyFailures(key) {
  const now = Date.now();
  const list = (failures.get(key) || []).filter((t) => now - t < 15 * 60 * 1000);
  failures.set(key, list);
  return list.length >= 8;
}
const noteFailure = (key) => failures.set(key, [...(failures.get(key) || []), Date.now()]);

// ---------- receipt reading (Google Cloud Vision) ----------
async function readReceiptText(buffer, mime) {
  if (!VISION_API_KEY) return null;
  const content = buffer.toString('base64');
  const isPdf = mime === 'application/pdf';
  const url = `https://vision.googleapis.com/v1/${isPdf ? 'files' : 'images'}:annotate?key=${encodeURIComponent(VISION_API_KEY)}`;
  const body = isPdf
    ? { requests: [{ inputConfig: { content, mimeType: 'application/pdf' }, features: [{ type: 'DOCUMENT_TEXT_DETECTION' }], pages: [1, 2] }] }
    : { requests: [{ image: { content }, features: [{ type: 'DOCUMENT_TEXT_DETECTION' }] }] };
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { console.warn('Vision error', r.status, j.error && j.error.message); return null; }
  const first = j.responses && j.responses[0];
  if (!first) return null;
  if (isPdf) return (first.responses || []).map((p) => (p.fullTextAnnotation && p.fullTextAnnotation.text) || '').join('\n');
  return (first.fullTextAnnotation && first.fullTextAnnotation.text) || '';
}

// ---------- pages ----------
// The page lives in public/index.html (a copy at the top level of the repo also works).
const PAGE = [path.join(__dirname, 'public', 'index.html'), path.join(__dirname, 'index.html')].find((f) => fs.existsSync(f));
app.get(['/', '/index.html'], (req, res) => (PAGE ? res.sendFile(PAGE) : res.status(500).send('index.html is missing from the repo.')));

// ---------- setup (only works once, while there are no accounts) ----------
app.get('/api/setup-status', async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT count(*)::int AS n FROM users');
    res.json({ needsSetup: rows[0].n === 0, ocr: !!VISION_API_KEY });
  } catch (err) { console.error('setup-status', err.message); res.status(500).json({ error: 'server_error' }); }
});

app.post('/api/setup', express.json({ limit: '20kb' }), async (req, res) => {
  const { parents, children } = req.body || {};
  if (!Array.isArray(parents) || parents.length !== 2) return res.status(400).json({ error: 'Enter both parents.' });
  for (const p of parents) {
    if (!p || !String(p.name || '').trim()) return res.status(400).json({ error: 'Each parent needs a name.' });
    if (!EMAIL_RE.test(String(p.email || '').trim())) return res.status(400).json({ error: 'Check the email addresses.' });
    const prob = passwordProblem(p.password);
    if (prob) return res.status(400).json({ error: prob });
  }
  if (parents[0].email.trim().toLowerCase() === parents[1].email.trim().toLowerCase()) return res.status(400).json({ error: 'The two emails must be different.' });
  const kids = (Array.isArray(children) ? children : []).map((c) => String(c || '').trim()).filter(Boolean);
  if (!kids.length) return res.status(400).json({ error: 'Add at least one child.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('LOCK TABLE users IN EXCLUSIVE MODE');
    const { rows } = await client.query('SELECT count(*)::int AS n FROM users');
    if (rows[0].n > 0) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'Setup is already done.' }); }
    for (const p of parents) {
      await client.query('INSERT INTO users (name, email, pass_hash) VALUES ($1, $2, $3)',
        [p.name.trim(), p.email.trim().toLowerCase(), hashPassword(p.password)]);
    }
    for (const k of kids) await client.query('INSERT INTO children (name) VALUES ($1) ON CONFLICT DO NOTHING', [k]);
    await client.query(`INSERT INTO categories (name, default_share, sort_order) VALUES ('Health/Medical', 50, 1), ('Other', 50, 2) ON CONFLICT DO NOTHING`);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('setup', err);
    res.status(500).json({ error: 'server_error' });
  } finally { client.release(); }
});

// ---------- sign in / out ----------
app.post('/api/login', express.json({ limit: '5kb' }), async (req, res) => {
  try {
    const email = String((req.body && req.body.email) || '').trim().toLowerCase();
    const password = String((req.body && req.body.password) || '');
    if (tooManyFailures(`ip:${req.ip}`) || tooManyFailures(`em:${email}`)) return res.status(429).json({ error: 'Too many tries. Wait 15 minutes and try again.' });
    const { rows } = await pool.query('SELECT id, pass_hash FROM users WHERE email = $1', [email]);
    if (!rows[0] || !checkPassword(password, rows[0].pass_hash)) {
      noteFailure(`ip:${req.ip}`); noteFailure(`em:${email}`);
      return res.status(401).json({ error: 'That email and password do not match.' });
    }
    const token = crypto.randomBytes(32).toString('hex');
    await pool.query(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '${SESSION_DAYS} days')`, [sha256(token), rows[0].id]);
    await pool.query('DELETE FROM sessions WHERE expires_at < now()');
    setSessionCookie(req, res, token, SESSION_DAYS * 86400);
    res.json({ ok: true });
  } catch (err) { console.error('login', err); res.status(500).json({ error: 'server_error' }); }
});

app.post('/api/logout', async (req, res) => {
  const token = parseCookies(req).cp_session;
  if (token) await pool.query('DELETE FROM sessions WHERE token_hash = $1', [sha256(token)]).catch(() => {});
  setSessionCookie(req, res, '', 0);
  res.json({ ok: true });
});

app.post('/api/password', express.json({ limit: '5kb' }), requireUser(async (req, res) => {
  const { current, next } = req.body || {};
  const { rows } = await pool.query('SELECT pass_hash FROM users WHERE id = $1', [req.user.id]);
  if (!checkPassword(String(current || ''), rows[0].pass_hash)) return res.status(400).json({ error: 'Your current password is not right.' });
  const prob = passwordProblem(next);
  if (prob) return res.status(400).json({ error: prob });
  await pool.query('UPDATE users SET pass_hash = $1 WHERE id = $2', [hashPassword(next), req.user.id]);
  const token = parseCookies(req).cp_session;
  await pool.query('DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2', [req.user.id, sha256(token)]); // sign out other devices
  res.json({ ok: true });
}));

// ---------- reference data ----------
app.get('/api/meta', requireUser(async (req, res) => {
  const [users, children, categories] = await Promise.all([
    pool.query('SELECT id, name FROM users ORDER BY id'),
    pool.query('SELECT id, name FROM children ORDER BY id'),
    pool.query('SELECT id, name, default_share FROM categories ORDER BY sort_order, id'),
  ]);
  res.json({ me: req.user, users: users.rows, children: children.rows, categories: categories.rows.map((c) => ({ ...c, default_share: Number(c.default_share) })), ocr: !!VISION_API_KEY });
}));

// ---------- receipts ----------
app.post('/api/receipts', express.json({ limit: '15mb' }), requireUser(async (req, res) => {
  const { mime, data } = req.body || {};
  if (!['image/jpeg', 'image/png', 'image/webp', 'application/pdf'].includes(mime)) return res.status(400).json({ error: 'Use a photo (JPG or PNG) or a PDF.' });
  const buffer = Buffer.from(String(data || ''), 'base64');
  if (!buffer.length) return res.status(400).json({ error: 'The file was empty.' });
  if (buffer.length > MAX_FILE_BYTES) return res.status(400).json({ error: 'That file is over 10 MB.' });
  // Check the file really is what it says it is.
  const head = buffer.subarray(0, 5).toString('latin1');
  const okType = (mime === 'application/pdf' && head === '%PDF-') || (mime === 'image/jpeg' && buffer[0] === 0xff && buffer[1] === 0xd8) ||
    (mime === 'image/png' && buffer.subarray(1, 4).toString('latin1') === 'PNG') || (mime === 'image/webp' && buffer.subarray(8, 12).toString('latin1') === 'WEBP');
  if (!okType) return res.status(400).json({ error: 'That file does not look like a photo or PDF.' });

  let text = null;
  try { text = await readReceiptText(buffer, mime); } catch (e) { console.warn('Vision call failed', e.message); }
  const { rows } = await pool.query(
    'INSERT INTO receipt_files (mime, bytes, size, ocr_text, uploaded_by) VALUES ($1, $2, $3, $4, $5) RETURNING id',
    [mime, buffer, buffer.length, text, req.user.id]);
  res.json({ fileId: rows[0].id, read: text != null, suggestions: text ? parseReceipt(text) : null });
}));

app.get('/api/receipts/:id', requireUser(async (req, res) => {
  const { rows } = await pool.query('SELECT mime, bytes FROM receipt_files WHERE id = $1', [Number(req.params.id) || 0]);
  if (!rows[0]) return res.status(404).end();
  res.setHeader('Content-Type', rows[0].mime);
  res.setHeader('Cache-Control', 'private, max-age=3600');
  res.setHeader('Content-Disposition', 'inline');
  res.send(rows[0].bytes);
}));

// ---------- expenses ----------
async function isSettled(month, client = pool) {
  const { rows } = await client.query('SELECT 1 FROM settlements WHERE month = $1', [month]);
  return rows.length > 0;
}

function cleanExpense(b, users) {
  const e = {
    title: String(b.title || '').trim().slice(0, 120),
    categoryId: Number(b.categoryId),
    childIds: (Array.isArray(b.childIds) ? b.childIds : []).map(Number).filter((n) => Number.isInteger(n) && n > 0),
    provider: String(b.provider || '').trim().slice(0, 120) || null,
    purchaseDate: String(b.purchaseDate || ''),
    reportMonth: String(b.reportMonth || ''),
    amount: Math.round(Number(b.amount) * 100) / 100,
    paidBy: Number(b.paidBy),
    otherShare: Number(b.otherShare),
    notes: String(b.notes || '').trim().slice(0, 1000) || null,
    fileIds: (Array.isArray(b.fileIds) ? b.fileIds : []).map(Number).filter((n) => Number.isInteger(n) && n > 0),
  };
  if (!e.title) return { error: 'Give it a short title.' };
  if (!e.childIds.length) return { error: 'Pick which child (or both).' };
  if (!DATE_RE.test(e.purchaseDate) || isNaN(Date.parse(e.purchaseDate))) return { error: 'Check the date.' };
  if (!e.reportMonth) e.reportMonth = monthOf(e.purchaseDate);
  if (!MONTH_RE.test(e.reportMonth)) return { error: 'Check the month it counts toward.' };
  if (!(e.amount > 0 && e.amount < 100000)) return { error: 'Check the amount.' };
  if (!users.some((u) => u.id === e.paidBy)) return { error: 'Pick who paid.' };
  if (!(e.otherShare >= 0 && e.otherShare <= 100)) return { error: 'The split must be between 0% and 100%.' };
  return { e };
}

async function findDuplicates(e, excludeId) {
  const { rows } = await pool.query(
    `SELECT id, title, amount::float AS amount, to_char(purchase_date, 'YYYY-MM-DD') AS purchase_date FROM expenses
     WHERE deleted_at IS NULL AND amount = $1 AND purchase_date = $2 AND child_ids && $3::int[] AND id <> $4`,
    [e.amount, e.purchaseDate, e.childIds, excludeId || 0]);
  return rows;
}

const EXPENSE_COLS = `e.id, e.title, e.category_id, c.name AS category, e.child_ids, e.provider, to_char(e.purchase_date, 'YYYY-MM-DD') AS purchase_date,
  e.report_month, e.amount, e.paid_by, e.other_share, e.owed, e.status, e.notes, e.created_by, e.updated_by,
  e.created_at, e.updated_at, COALESCE((SELECT array_agg(f.id ORDER BY f.id) FROM receipt_files f WHERE f.expense_id = e.id), '{}') AS file_ids`;

app.get('/api/expenses', requireUser(async (req, res) => {
  const month = String(req.query.month || '');
  if (!MONTH_RE.test(month)) return res.status(400).json({ error: 'month' });
  const { rows } = await pool.query(
    `SELECT ${EXPENSE_COLS} FROM expenses e JOIN categories c ON c.id = e.category_id
     WHERE e.deleted_at IS NULL AND e.report_month = $1 ORDER BY e.purchase_date, e.id`, [month]);
  res.json({ expenses: rows.map(numify) });
}));
const numify = (r) => ({ ...r, amount: Number(r.amount), other_share: Number(r.other_share), owed: Number(r.owed) });

async function saveExpense(req, res, id) {
  const users = (await pool.query('SELECT id FROM users')).rows;
  const { e, error } = cleanExpense(req.body || {}, users);
  if (error) return res.status(400).json({ error });
  const cat = await pool.query('SELECT id FROM categories WHERE id = $1', [e.categoryId]);
  if (!cat.rows[0]) return res.status(400).json({ error: 'Pick a category.' });
  if (await isSettled(e.reportMonth)) return res.status(409).json({ error: `${e.reportMonth} is already marked as paid. Count this expense toward a later month, or undo that month's payment first.` });
  if (id) {
    const old = await pool.query('SELECT report_month, status FROM expenses WHERE id = $1 AND deleted_at IS NULL', [id]);
    if (!old.rows[0]) return res.status(404).json({ error: 'That expense is gone.' });
    if (await isSettled(old.rows[0].report_month)) return res.status(409).json({ error: 'That month is already marked as paid. Undo the payment to change it.' });
  }
  if (!req.body.confirmDuplicate) {
    const dups = await findDuplicates(e, id);
    if (dups.length) return res.status(409).json({ duplicate: dups });
  }
  const owed = owedFor(e.amount, e.otherShare);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    let expenseId = id;
    if (id) {
      await client.query(
        `UPDATE expenses SET title=$1, category_id=$2, child_ids=$3, provider=$4, purchase_date=$5, report_month=$6, amount=$7,
           paid_by=$8, other_share=$9, owed=$10, notes=$11, updated_by=$12, updated_at=now() WHERE id=$13`,
        [e.title, e.categoryId, e.childIds, e.provider, e.purchaseDate, e.reportMonth, e.amount, e.paidBy, e.otherShare, owed, e.notes, req.user.id, id]);
    } else {
      const { rows } = await client.query(
        `INSERT INTO expenses (title, category_id, child_ids, provider, purchase_date, report_month, amount, paid_by, other_share, owed, notes, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
        [e.title, e.categoryId, e.childIds, e.provider, e.purchaseDate, e.reportMonth, e.amount, e.paidBy, e.otherShare, owed, e.notes, req.user.id]);
      expenseId = rows[0].id;
    }
    if (e.fileIds.length) {
      // Attach only files nobody has attached yet (or already on this expense).
      await client.query('UPDATE receipt_files SET expense_id = $1 WHERE id = ANY($2::int[]) AND (expense_id IS NULL OR expense_id = $1)', [expenseId, e.fileIds]);
    }
    await client.query('COMMIT');
    const { rows } = await pool.query(`SELECT ${EXPENSE_COLS} FROM expenses e JOIN categories c ON c.id = e.category_id WHERE e.id = $1`, [expenseId]);
    res.json({ expense: numify(rows[0]) });
  } catch (err) { await client.query('ROLLBACK').catch(() => {}); throw err; } finally { client.release(); }
}
app.post('/api/expenses', express.json({ limit: '50kb' }), requireUser((req, res) => saveExpense(req, res, null)));
app.put('/api/expenses/:id', express.json({ limit: '50kb' }), requireUser((req, res) => saveExpense(req, res, Number(req.params.id) || -1)));

app.delete('/api/expenses/:id', requireUser(async (req, res) => {
  const id = Number(req.params.id) || 0;
  const { rows } = await pool.query('SELECT report_month FROM expenses WHERE id = $1 AND deleted_at IS NULL', [id]);
  if (!rows[0]) return res.status(404).json({ error: 'That expense is gone.' });
  if (await isSettled(rows[0].report_month)) return res.status(409).json({ error: 'That month is already marked as paid. Undo the payment to change it.' });
  await pool.query('UPDATE expenses SET deleted_at = now(), updated_by = $1 WHERE id = $2', [req.user.id, id]);
  res.json({ ok: true });
}));

// ---------- the month: who owes whom ----------
async function monthSummary(month) {
  const users = (await pool.query('SELECT id, name FROM users ORDER BY id')).rows;
  const { rows } = await pool.query(
    `SELECT paid_by, sum(owed) AS owed, sum(amount) AS total, count(*)::int AS n FROM expenses
     WHERE deleted_at IS NULL AND report_month = $1 GROUP BY paid_by`, [month]);
  const by = Object.fromEntries(rows.map((r) => [r.paid_by, r]));
  const [a, b] = users;
  // What each parent is owed back = the other parent's share of what they paid.
  const owedToA = Number((by[a.id] && by[a.id].owed) || 0);
  const owedToB = Number((by[b.id] && by[b.id].owed) || 0);
  const netCents = toCents(owedToA) - toCents(owedToB); // > 0: b owes a
  const settlement = (await pool.query(`SELECT month, from_user, to_user, amount, to_char(paid_on, 'YYYY-MM-DD') AS paid_on, note, created_by FROM settlements WHERE month = $1`, [month])).rows[0] || null;
  const earlierOpen = (await pool.query(
    `SELECT report_month, count(*)::int AS n FROM expenses e WHERE deleted_at IS NULL AND report_month < $1
       AND NOT EXISTS (SELECT 1 FROM settlements s WHERE s.month = e.report_month) GROUP BY report_month ORDER BY report_month`, [month])).rows;
  return {
    month,
    count: rows.reduce((n, r) => n + r.n, 0),
    total: rows.reduce((t, r) => t + Number(r.total), 0),
    owes: [
      { from: b, to: a, amount: owedToA },
      { from: a, to: b, amount: owedToB },
    ],
    net: netCents === 0 ? null : netCents > 0 ? { from: b, to: a, amount: netCents / 100 } : { from: a, to: b, amount: -netCents / 100 },
    settlement: settlement && { ...settlement, amount: Number(settlement.amount) },
    earlierOpen,
  };
}

app.get('/api/summary', requireUser(async (req, res) => {
  const month = String(req.query.month || '');
  if (!MONTH_RE.test(month)) return res.status(400).json({ error: 'month' });
  res.json(await monthSummary(month));
}));

app.post('/api/settle', express.json({ limit: '5kb' }), requireUser(async (req, res) => {
  const { month, paidOn, note } = req.body || {};
  if (!MONTH_RE.test(String(month || ''))) return res.status(400).json({ error: 'month' });
  if (!DATE_RE.test(String(paidOn || ''))) return res.status(400).json({ error: 'Check the payment date.' });
  const s = await monthSummary(month);
  if (s.settlement) return res.status(409).json({ error: 'That month is already marked as paid.' });
  if (!s.count) return res.status(400).json({ error: 'There are no expenses in that month.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      'INSERT INTO settlements (month, from_user, to_user, amount, paid_on, note, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)',
      [month, s.net ? s.net.from.id : null, s.net ? s.net.to.id : null, s.net ? s.net.amount : 0, paidOn, String(note || '').slice(0, 300) || null, req.user.id]);
    await client.query(`UPDATE expenses SET status = 'paid' WHERE report_month = $1 AND deleted_at IS NULL`, [month]);
    await client.query('COMMIT');
    res.json(await monthSummary(month));
  } catch (err) { await client.query('ROLLBACK').catch(() => {}); if (err.code === '23505') return res.status(409).json({ error: 'That month is already marked as paid.' }); throw err; } finally { client.release(); }
}));

app.delete('/api/settle/:month', requireUser(async (req, res) => {
  const month = String(req.params.month || '');
  if (!MONTH_RE.test(month)) return res.status(400).json({ error: 'month' });
  await pool.query('DELETE FROM settlements WHERE month = $1', [month]);
  await pool.query(`UPDATE expenses SET status = 'open' WHERE report_month = $1 AND deleted_at IS NULL`, [month]);
  res.json(await monthSummary(month));
}));

// Months that have expenses, newest first, with whether each is paid.
app.get('/api/months', requireUser(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT e.report_month AS month, count(*)::int AS n, bool_or(s.month IS NOT NULL) AS settled
     FROM expenses e LEFT JOIN settlements s ON s.month = e.report_month
     WHERE e.deleted_at IS NULL GROUP BY e.report_month ORDER BY e.report_month DESC`);
  res.json({ months: rows });
}));

// ---------- monthly export (opens in Excel or Google Sheets) ----------
app.get('/api/export', requireUser(async (req, res) => {
  const month = String(req.query.month || '');
  if (!MONTH_RE.test(month)) return res.status(400).end();
  const users = Object.fromEntries((await pool.query('SELECT id, name FROM users')).rows.map((u) => [u.id, u.name]));
  const kids = Object.fromEntries((await pool.query('SELECT id, name FROM children')).rows.map((k) => [k.id, k.name]));
  const userIds = Object.keys(users).map(Number);
  const { rows } = await pool.query(
    `SELECT ${EXPENSE_COLS} FROM expenses e JOIN categories c ON c.id = e.category_id
     WHERE e.deleted_at IS NULL AND e.report_month = $1 ORDER BY e.purchase_date, e.id`, [month]);
  const s = await monthSummary(month);
  const q = (v) => `"${String(v == null ? '' : v).replace(/"/g, '""')}"`;
  // A leading = + - @ would make a spreadsheet treat a cell as a formula: neutralize it.
  const safe = (v) => (/^[=+\-@]/.test(String(v)) ? `'${v}` : v);
  const lines = [];
  lines.push([q(`Shared expenses - ${month}`)].join(','));
  lines.push('');
  lines.push(['#', 'Title', 'Children', 'Category', 'Provider', 'Purchase Date', 'Amount ($)', 'Paid By', 'Split (%)', 'Owed ($)', 'Who Owes', 'Owed To', 'Status', 'Receipts', 'Notes'].map(q).join(','));
  rows.forEach((r, i) => {
    const other = users[userIds.find((id) => id !== r.paid_by)];
    lines.push([i + 1, safe(r.title), r.child_ids.map((id) => kids[id]).join(', '), r.category, safe(r.provider || ''), r.purchase_date,
      Number(r.amount).toFixed(2), users[r.paid_by], Number(r.other_share), Number(r.owed).toFixed(2), other, users[r.paid_by],
      r.status === 'paid' ? 'Paid' : 'Open', r.file_ids.length, safe(r.notes || '')].map(q).join(','));
  });
  lines.push('');
  for (const o of s.owes) lines.push([q(`Total owed by ${o.from.name} to ${o.to.name}`), q(o.amount.toFixed(2))].join(','));
  lines.push([q('Net balance'), q(s.net ? `${s.net.from.name} owes ${s.net.to.name} $${s.net.amount.toFixed(2)}` : 'Even')].join(','));
  lines.push([q('Number of expenses'), q(s.count)].join(','));
  lines.push([q('Total of expenses'), q(s.total.toFixed(2))].join(','));
  if (s.settlement) lines.push([q('Marked paid on'), q(s.settlement.paid_on)].join(','));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="shared-expenses-${month}.csv"`);
  res.send('﻿' + lines.join('\r\n'));
}));

app.get('/api/health', async (req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true, database: 'ok', receiptReading: VISION_API_KEY ? 'on' : 'off' }); }
  catch { res.status(500).json({ ok: false, database: 'error' }); }
});

// ---------- start ----------
(async () => {
  if (!process.env.DATABASE_URL) { console.error('DATABASE_URL is not set.'); process.exit(1); }
  // The table setup lives in db/schema.sql (a copy at the top level also works).
  const schemaFile = [path.join(__dirname, 'db', 'schema.sql'), path.join(__dirname, 'schema.sql')].find((f) => fs.existsSync(f));
  if (!schemaFile) { console.error('Could not find db/schema.sql in the repo. Add it in GitHub, inside a folder named db.'); process.exit(1); }
  await pool.query(fs.readFileSync(schemaFile, 'utf8'));
  app.listen(PORT, () => console.log(`Co-parent expenses listening on ${PORT}; receipt reading ${VISION_API_KEY ? 'on' : 'off'}`));
})().catch((err) => { console.error('Startup failed', err); process.exit(1); });

