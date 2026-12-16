// بک‌اند سایت دفترچه پزشکان — Express + Postgres (Neon) — قابل اجرا روی Vercel
// لاگین سمت سرور (PBKDF2-SHA256، 150000 دور) و توکن امضاشده برای همه‌ی درخواست‌ها.

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { promisify } = require('util');
const { Pool } = require('pg');

const pbkdf2 = promisify(crypto.pbkdf2);

const app = express();
app.use(cors());
app.use(express.json({ limit: '4mb' }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 3,
});

const ITERATIONS = 150000;
const KEYLEN = 32;
const DIGEST = 'sha256';

// ---------- رمز ----------
// نمک در سایت قبلی به صورت رشته‌ی متنی UTF-8 استفاده می‌شد، نه hex.
async function verifyPassword(password, saltStr, hashHex) {
  const derived = await pbkdf2(password, Buffer.from(saltStr, 'utf8'), ITERATIONS, KEYLEN, DIGEST);
  const expected = Buffer.from(hashHex, 'hex');
  return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

// ---------- توکن ----------
const SECRET =
  process.env.SESSION_SECRET ||
  crypto.createHash('sha256').update('doctor-notebook-v1|' + (process.env.DATABASE_URL || '')).digest('hex');
const TOKEN_TTL_MS = 30 * 24 * 3600 * 1000;

function b64u(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function mac(body) {
  return b64u(crypto.createHmac('sha256', SECRET).update(body).digest());
}
function signToken(payload) {
  const body = b64u(JSON.stringify(payload));
  return body + '.' + mac(body);
}
function verifyToken(t) {
  if (typeof t !== 'string') return null;
  const parts = t.split('.');
  if (parts.length !== 2) return null;
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(mac(parts[0]));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(parts[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    if (!p || !p.u || !p.exp || p.exp < Date.now()) return null;
    return p;
  } catch (e) {
    return null;
  }
}
function auth(req, res, next) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  const p = m && verifyToken(m[1]);
  if (!p) return res.status(401).json({ error: 'ورود لازم است' });
  req.auth = p;
  next();
}
const MANAGER_ROLES = ['ceo', 'manager', 'it'];
function isManager(a) {
  return MANAGER_ROLES.indexOf(String(a.role || '').toLowerCase()) >= 0;
}

// ---------- محدودیت تلاش ناموفق ----------
const fails = new Map();
function isLimited(key) {
  const r = fails.get(key);
  return !!r && r.reset > Date.now() && r.n >= 8;
}
function recordFail(key) {
  const now = Date.now();
  let r = fails.get(key);
  if (!r || r.reset < now) {
    r = { n: 0, reset: now + 10 * 60 * 1000 };
    fails.set(key, r);
  }
  r.n++;
}

function newId(prefix) {
  return prefix + '-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}
function serverError(res, e) {
  console.error(e);
  res.status(500).json({ error: 'خطای سرور' });
}

// ---------- جدول ذخیره‌ی اطلاعات هر کاربر ----------
let tablesReady = null;
function ensureTables() {
  if (!tablesReady) {
    tablesReady = pool
      .query(
        `CREATE TABLE IF NOT EXISTS kv_store (
           username   text        NOT NULL,
           key        text        NOT NULL,
           value      text        NOT NULL,
           updated_at timestamptz NOT NULL DEFAULT now(),
           PRIMARY KEY (username, key)
         )`
      )
      .catch((e) => {
        tablesReady = null;
        throw e;
      });
  }
  return tablesReady;
}

// ---------- login ----------
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
    return res.status(400).json({ error: 'نام کاربری و رمز لازم است' });
  }
  const ip = String(req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim();
  const limitKey = ip + '|' + username.trim().toLowerCase();
  if (isLimited(limitKey)) {
    return res.status(429).json({ error: 'تلاش‌های ناموفق زیاد بود. ۱۰ دقیقه بعد دوباره امتحان کنید.' });
  }
  try {
    const { rows } = await pool.query(
      'SELECT username, password_hash, display_name, role FROM users WHERE lower(username) = lower($1) LIMIT 1',
      [username.trim()]
    );
    const u = rows[0];
    let ok = false;
    if (u && u.password_hash) {
      const idx = String(u.password_hash).indexOf(':');
      const salt = String(u.password_hash).slice(0, idx);
      const hash = String(u.password_hash).slice(idx + 1);
      ok = idx > 0 && !!hash && (await verifyPassword(password, salt, hash));
    }
    if (!ok) {
      recordFail(limitKey);
      return res.status(401).json({ error: 'نام کاربری یا رمز اشتباه است' });
    }
    fails.delete(limitKey);
    const token = signToken({ u: u.username, role: u.role || '', exp: Date.now() + TOKEN_TTL_MS });
    res.json({ token, username: u.username, name: u.display_name, role: u.role });
  } catch (e) {
    serverError(res, e);
  }
});

// ---------- همگام‌سازی اطلاعات کاربر (تماس‌ها، یادداشت‌ها، CRM، تم) ----------
function keyAllowed(k, username) {
  const u = String(username).toLowerCase();
  if (k === 'dr_crm_v1') return true;
  if (typeof k !== 'string') return false;
  return k.toLowerCase() === 'dr_marks_' + u || k.toLowerCase() === 'dr_theme_' + u;
}

app.get('/api/sync', auth, async (req, res) => {
  try {
    await ensureTables();
    const { rows } = await pool.query(
      'SELECT key, value, updated_at FROM kv_store WHERE username = $1',
      [req.auth.u.toLowerCase()]
    );
    const items = {};
    rows.forEach((r) => {
      items[r.key] = { value: r.value, updated_at: r.updated_at };
    });
    res.json({ items });
  } catch (e) {
    serverError(res, e);
  }
});

app.put('/api/sync', auth, async (req, res) => {
  const items = req.body && req.body.items;
  if (!items || typeof items !== 'object') return res.status(400).json({ error: 'اطلاعات ناقص است' });
  const entries = Object.entries(items);
  if (!entries.length || entries.length > 10) return res.status(400).json({ error: 'اطلاعات ناقص است' });
  for (const [k, v] of entries) {
    if (!keyAllowed(k, req.auth.u) || typeof v !== 'string' || v.length > 3000000) {
      return res.status(400).json({ error: 'کلید یا مقدار نامعتبر است' });
    }
  }
  try {
    await ensureTables();
    const owner = req.auth.u.toLowerCase();
    for (const [k, v] of entries) {
      await pool.query(
        `INSERT INTO kv_store (username, key, value, updated_at) VALUES ($1,$2,$3,now())
         ON CONFLICT (username, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
        [owner, k, v]
      );
    }
    res.json({ ok: true });
  } catch (e) {
    serverError(res, e);
  }
});

// فقط مدیرعامل، مدیر فروش و آی‌تی: وضعیت تماس‌های همه‌ی همکاران برای گزارش تیم
app.get('/api/team', auth, async (req, res) => {
  if (!isManager(req.auth)) return res.status(403).json({ error: 'دسترسی ندارید' });
  try {
    await ensureTables();
    const { rows } = await pool.query("SELECT key, value FROM kv_store WHERE key LIKE 'dr_marks_%'");
    const users = {};
    rows.forEach((r) => {
      if (r.key.indexOf('dr_marks_') === 0) users[r.key.slice('dr_marks_'.length)] = r.value;
    });
    res.json({ users });
  } catch (e) {
    serverError(res, e);
  }
});

// ---------- doctors ----------
app.get('/api/doctors', auth, async (_req, res) => {
  try {
    const { rows } = await pool.query('SELECT * FROM doctors ORDER BY clinic');
    res.json(rows);
  } catch (e) {
    serverError(res, e);
  }
});

app.post('/api/doctors', auth, async (req, res) => {
  if (!isManager(req.auth)) return res.status(403).json({ error: 'دسترسی ندارید' });
  const { clinic, doctor, spec, city, phone, address, note, map_url, website, instagram, whatsapp } = req.body || {};
  if (!clinic) return res.status(400).json({ error: 'نام مطب/کلینیک لازم است' });
  try {
    const { rows } = await pool.query(
      `INSERT INTO doctors (id, clinic, doctor, spec, city, phone, address, note, map_url, website, instagram, whatsapp)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
      [newId('u'), clinic, doctor || null, spec || null, city || null, phone || null, address || null, note || null, map_url || null, website || null, instagram || null, whatsapp || null]
    );
    res.json(rows[0]);
  } catch (e) {
    serverError(res, e);
  }
});

app.delete('/api/doctors/:id', auth, async (req, res) => {
  if (!isManager(req.auth)) return res.status(403).json({ error: 'دسترسی ندارید' });
  try {
    await pool.query('DELETE FROM doctors WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (e) {
    serverError(res, e);
  }
});

// ---------- status / notes / announcements (همه با ورود) ----------
app.get('/api/status', auth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT ds.doctor_id, ds.status, ds.follow_up_date, ds.updated_at
       FROM doctor_status ds JOIN users u ON u.id = ds.user_id
       WHERE lower(u.username) = lower($1)`,
      [req.auth.u]
    );
    res.json(rows);
  } catch (e) {
    serverError(res, e);
  }
});

app.post('/api/status', auth, async (req, res) => {
  const { doctor_id, status, follow_up_date } = req.body || {};
  if (!doctor_id) return res.status(400).json({ error: 'doctor_id لازم است' });
  try {
    const u = await pool.query('SELECT id FROM users WHERE lower(username) = lower($1)', [req.auth.u]);
    if (!u.rows.length) return res.status(404).json({ error: 'کاربر یافت نشد' });
    const userId = u.rows[0].id;
    await pool.query(
      `INSERT INTO doctor_status (doctor_id, user_id, status, follow_up_date, updated_at)
       VALUES ($1,$2,$3,$4,now())
       ON CONFLICT (doctor_id, user_id)
       DO UPDATE SET status = EXCLUDED.status, follow_up_date = EXCLUDED.follow_up_date, updated_at = now()`,
      [doctor_id, userId, status || '', follow_up_date || null]
    );
    await pool.query('INSERT INTO doctor_status_log (doctor_id, user_id, status) VALUES ($1,$2,$3)', [doctor_id, userId, status || '']);
    res.json({ ok: true });
  } catch (e) {
    serverError(res, e);
  }
});

app.get('/api/notes', auth, async (req, res) => {
  const { doctor_id } = req.query;
  if (!doctor_id) return res.status(400).json({ error: 'doctor_id لازم است' });
  try {
    const { rows } = await pool.query(
      `SELECT n.id, n.text, n.created_at, u.display_name AS author
       FROM doctor_notes n JOIN users u ON u.id = n.user_id
       WHERE n.doctor_id = $1 ORDER BY n.created_at DESC`,
      [doctor_id]
    );
    res.json(rows);
  } catch (e) {
    serverError(res, e);
  }
});

app.post('/api/notes', auth, async (req, res) => {
  const { doctor_id, text } = req.body || {};
  if (!doctor_id || !text) return res.status(400).json({ error: 'اطلاعات ناقص است' });
  try {
    const u = await pool.query('SELECT id FROM users WHERE lower(username) = lower($1)', [req.auth.u]);
    if (!u.rows.length) return res.status(404).json({ error: 'کاربر یافت نشد' });
    const { rows } = await pool.query(
      'INSERT INTO doctor_notes (doctor_id, user_id, text) VALUES ($1,$2,$3) RETURNING *',
      [doctor_id, u.rows[0].id, text]
    );
    res.json(rows[0]);
  } catch (e) {
    serverError(res, e);
  }
});

app.get('/api/announcements', auth, async (_req, res) => {
  try {
    const { rows } = await pool.query('SELECT * FROM announcements ORDER BY created_at DESC LIMIT 50');
    res.json(rows);
  } catch (e) {
    serverError(res, e);
  }
});

app.post('/api/announcements', auth, async (req, res) => {
  if (!isManager(req.auth)) return res.status(403).json({ error: 'دسترسی ندارید' });
  const { title, body } = req.body || {};
  if (!title) return res.status(400).json({ error: 'عنوان لازم است' });
  try {
    const { rows } = await pool.query('INSERT INTO announcements (title, body) VALUES ($1,$2) RETURNING *', [title, body || null]);
    res.json(rows[0]);
  } catch (e) {
    serverError(res, e);
  }
});

app.get('/', (_req, res) => res.send('Doctor notebook API is running.'));

// خطای JSON خراب
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(400).json({ error: 'درخواست نامعتبر' });
});

// روی Vercel خودش اپ را اجرا می‌کند؛ فقط وقتی مستقیم با node اجرا شود listen می‌کنیم
if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log('Server listening on port ' + PORT));
}

module.exports = app;
