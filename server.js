// backend/server.js
// بک‌اند ساده برای سایت دفترچه پزشکان — وصل به Postgres (Neon)
// لاگین با همان روش قبلی (PBKDF2-SHA256, 150000 دور) ولی این‌بار سمت سرور چک می‌شود.

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

const ITERATIONS = 150000;
const KEYLEN = 32;
const DIGEST = 'sha256';

// مهم: در کد قبلی سایت، نمک (salt) به صورت رشته متنی با UTF-8 انکود می‌شد
// (enc.encode(salt))، نه این‌که از hex به بایت دیکد شود. برای سازگاری با
// هش‌های قبلی، همینجا هم باید دقیقاً همین کار را بکنیم.
function verifyPassword(password, saltHex, hashHex) {
  const salt = Buffer.from(saltHex, 'utf8');
  const derived = crypto.pbkdf2Sync(password, salt, ITERATIONS, KEYLEN, DIGEST);
  const expected = Buffer.from(hashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function newId(prefix) {
  return prefix + '-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}

// ---------- login ----------
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'نام کاربری و رمز لازم است' });
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    if (!rows.length) return res.status(401).json({ error: 'نام کاربری یا رمز اشتباه است' });
    const u = rows[0];
    const [saltHex, hashHex] = u.password_hash.split(':');
    if (!saltHex || !hashHex || !verifyPassword(password, saltHex, hashHex)) {
      return res.status(401).json({ error: 'نام کاربری یا رمز اشتباه است' });
    }
    res.json({ username: u.username, name: u.display_name, role: u.role });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

// ---------- doctors ----------
app.get('/api/doctors', async (_req, res) => {
  try {
    const { rows } = await pool.query('SELECT * FROM doctors ORDER BY clinic');
    res.json(rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

app.post('/api/doctors', async (req, res) => {
  const { clinic, doctor, spec, city, phone, address, note, map_url, website, instagram, whatsapp } = req.body || {};
  if (!clinic) return res.status(400).json({ error: 'نام مطب/کلینیک لازم است' });
  const id = newId('u');
  try {
    const { rows } = await pool.query(
      `INSERT INTO doctors (id, clinic, doctor, spec, city, phone, address, note, map_url, website, instagram, whatsapp)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
      [id, clinic, doctor || null, spec || null, city || null, phone || null, address || null, note || null, map_url || null, website || null, instagram || null, whatsapp || null]
    );
    res.json(rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

app.delete('/api/doctors/:id', async (req, res) => {
  try {
    await pool.query('DELETE FROM doctors WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

// ---------- status (marks) ----------
app.get('/api/status', async (req, res) => {
  const { username } = req.query;
  if (!username) return res.status(400).json({ error: 'username لازم است' });
  try {
    const { rows } = await pool.query(
      `SELECT ds.doctor_id, ds.status, ds.follow_up_date, ds.updated_at
       FROM doctor_status ds JOIN users u ON u.id = ds.user_id
       WHERE u.username = $1`,
      [username]
    );
    res.json(rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

app.post('/api/status', async (req, res) => {
  const { username, doctor_id, status, follow_up_date } = req.body || {};
  if (!username || !doctor_id) return res.status(400).json({ error: 'username و doctor_id لازم است' });
  try {
    const u = await pool.query('SELECT id FROM users WHERE username = $1', [username]);
    if (!u.rows.length) return res.status(404).json({ error: 'کاربر یافت نشد' });
    const userId = u.rows[0].id;
    await pool.query(
      `INSERT INTO doctor_status (doctor_id, user_id, status, follow_up_date, updated_at)
       VALUES ($1,$2,$3,$4,now())
       ON CONFLICT (doctor_id, user_id)
       DO UPDATE SET status = EXCLUDED.status, follow_up_date = EXCLUDED.follow_up_date, updated_at = now()`,
      [doctor_id, userId, status || '', follow_up_date || null]
    );
    await pool.query(
      `INSERT INTO doctor_status_log (doctor_id, user_id, status) VALUES ($1,$2,$3)`,
      [doctor_id, userId, status || '']
    );
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

// ---------- notes ----------
app.get('/api/notes', async (req, res) => {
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
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

app.post('/api/notes', async (req, res) => {
  const { username, doctor_id, text } = req.body || {};
  if (!username || !doctor_id || !text) return res.status(400).json({ error: 'اطلاعات ناقص است' });
  try {
    const u = await pool.query('SELECT id FROM users WHERE username = $1', [username]);
    if (!u.rows.length) return res.status(404).json({ error: 'کاربر یافت نشد' });
    const { rows } = await pool.query(
      `INSERT INTO doctor_notes (doctor_id, user_id, text) VALUES ($1,$2,$3) RETURNING *`,
      [doctor_id, u.rows[0].id, text]
    );
    res.json(rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

// ---------- announcements ----------
app.get('/api/announcements', async (_req, res) => {
  try {
    const { rows } = await pool.query('SELECT * FROM announcements ORDER BY created_at DESC LIMIT 50');
    res.json(rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

app.post('/api/announcements', async (req, res) => {
  const { title, body } = req.body || {};
  if (!title) return res.status(400).json({ error: 'عنوان لازم است' });
  try {
    const { rows } = await pool.query(
      'INSERT INTO announcements (title, body) VALUES ($1,$2) RETURNING *',
      [title, body || null]
    );
    res.json(rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطای سرور' });
  }
});

app.get('/', (_req, res) => res.send('Doctor notebook API is running.'));

// روی Vercel خودش اپ را اجرا می‌کند؛ فقط وقتی مستقیم با node اجرا شود listen می‌کنیم
if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log('Server listening on port ' + PORT));
}

module.exports = app;
