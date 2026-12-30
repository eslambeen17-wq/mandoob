// «مندوب» — a standalone courier app.
// Own server, own SQLite database, own logins. Shares nothing with TRASCO.
// Zero external dependencies: Node 22+ built-in http and sqlite only.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
const UPLOADS_DIR = process.env.UPLOADS_DIR || path.join(ROOT, 'uploads');
for (const dir of [DATA_DIR, UPLOADS_DIR]) fs.mkdirSync(dir, { recursive: true });

const SECRET_FILE = path.join(DATA_DIR, '.secret');
function getSecret() {
  if (process.env.APP_SECRET) return process.env.APP_SECRET;
  if (fs.existsSync(SECRET_FILE)) return fs.readFileSync(SECRET_FILE, 'utf8').trim();
  const s = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_FILE, s, { mode: 0o600 });
  return s;
}
const APP_SECRET = getSecret();

// ---- passwords & tokens ----
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${crypto.scryptSync(String(password), salt, 32).toString('hex')}`;
}
function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  const derived = crypto.scryptSync(String(password), salt, 32);
  const stored_ = Buffer.from(keyHex, 'hex');
  return derived.length === stored_.length && crypto.timingSafeEqual(derived, stored_);
}
function signToken(payload) {
  const data = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 30 * 24 * 60 * 60 * 1000 })).toString('base64url');
  return `${data}.${crypto.createHmac('sha256', APP_SECRET).update(data).digest('base64url')}`;
}
function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', APP_SECRET).update(data).digest('base64url');
  const a = Buffer.from(sig || ''), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!p.exp || Date.now() > p.exp) return null;
    return p;
  } catch { return null; }
}

// ---- database ----
const db = new DatabaseSync(path.join(DATA_DIR, 'mandoob.db'));
db.exec('PRAGMA journal_mode = WAL;');
db.exec(`
  CREATE TABLE IF NOT EXISTS couriers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    phone TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    active INTEGER DEFAULT 1,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS stops (
    id TEXT PRIMARY KEY,
    courier_id TEXT,
    customer_name TEXT NOT NULL,
    customer_phone TEXT NOT NULL,
    address TEXT NOT NULL,
    area TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    closed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS shipments (
    id TEXT PRIMARY KEY,
    stop_id TEXT NOT NULL,
    item TEXT NOT NULL,
    photo TEXT DEFAULT '',
    return_item TEXT DEFAULT '',
    cash REAL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    reason TEXT DEFAULT '',
    note TEXT DEFAULT '',
    closed_at TEXT,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE INDEX IF NOT EXISTS idx_shipments_stop ON shipments(stop_id);
  CREATE INDEX IF NOT EXISTS idx_stops_courier ON stops(courier_id, status);
`);

// A stop closes when every shipment inside it is closed.
const REASONS = [
  ['wrong_order', 'الاوردر غلط'],
  ['not_as_photo', 'غير اللي في الصورة'],
  ['mismatch', 'غير مطابق'],
  ['customer_absent', 'العميل مش موجود'],
  ['customer_unavailable', 'غير متاح'],
  ['customer_cancelled', 'العميل كنسل الاوردر'],
  ['cancel', 'كنسل']
];

function nowStamp() {
  const d = new Date(), p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function getSetting(k, fb) {
  const r = db.prepare('SELECT value FROM settings WHERE key = ?').get(k);
  if (!r) return fb;
  try { return JSON.parse(r.value); } catch { return r.value; }
}
function setSetting(k, v) { db.prepare('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(k, JSON.stringify(v)); }

// Admin password: the ADMIN_PASSWORD variable wins whenever it is set, so changing it
// in the dashboard changes the login. With no variable, one is generated and printed once.
const ENV_ADMIN_PASS = String(process.env.ADMIN_PASSWORD || '');
const storedAdmin = getSetting('adminPass', '');
if (!storedAdmin || (ENV_ADMIN_PASS && !verifyPassword(ENV_ADMIN_PASS, storedAdmin))) {
  const pass = ENV_ADMIN_PASS || crypto.randomBytes(4).toString('hex');
  setSetting('adminPass', hashPassword(pass));
  if (!ENV_ADMIN_PASS) console.log(`[مندوب] admin password: ${pass}`);
}

function saveDataUrlImage(dataUrl, prefix) {
  if (!dataUrl || typeof dataUrl !== 'string') return '';
  if (dataUrl.startsWith('/uploads/')) return dataUrl;
  const m = dataUrl.match(/^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return '';
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length > 4 * 1024 * 1024) throw new Error('الصورة كبيرة');
  const name = `${prefix}_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.${m[1] === 'jpeg' ? 'jpg' : m[1]}`;
  fs.writeFileSync(path.join(UPLOADS_DIR, name), buf);
  return `/uploads/${name}`;
}

function sendJson(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': body.length, 'Cache-Control': 'no-store' });
  res.end(body);
}
function readJson(req, max = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > max) { reject(new Error('too large')); req.destroy(); return; } chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch { resolve({}); } });
    req.on('error', reject);
  });
}

// ---- pages, gzipped once at startup ----
const pageCache = new Map();
function page(name, req) {
  if (!pageCache.has(name)) {
    let file = path.join(PUBLIC_DIR, name + '.html');
    if (!fs.existsSync(file)) file = path.join(ROOT, name + '.html');
    if (!fs.existsSync(file)) return null;
    const buf = fs.readFileSync(file);
    pageCache.set(name, { plain: buf, gzip: zlib.gzipSync(buf, { level: 9 }) });
  }
  const p = pageCache.get(name);
  return /\bgzip\b/.test(String(req.headers['accept-encoding'] || '')) ? { buf: p.gzip, gz: true } : { buf: p.plain, gz: false };
}

function user(req) {
  const h = req.headers.authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  const p = verifyToken(t);
  if (!p) return null;
  if (p.role === 'courier') {
    const c = db.prepare('SELECT * FROM couriers WHERE id = ?').get(p.uid);
    return c && c.active ? { role: 'courier', id: c.id, name: c.name } : null;
  }
  if (p.role === 'admin') return { role: 'admin', id: 'admin' };
  return null;
}

function shipmentOut(s) {
  return { id: s.id, item: s.item, photo: s.photo || '', ret: s.return_item || '', cash: Number(s.cash || 0), st: s.status, reason: s.reason || '', note: s.note || '' };
}
function stopOut(stop, shipments) {
  return {
    id: stop.id, name: stop.customer_name, phone: stop.customer_phone,
    addr: stop.address, area: stop.area || '', notes: stop.notes || '',
    st: stop.status, at: stop.closed_at || '', shipments: shipments.map(shipmentOut)
  };
}
function stopWithShipments(id) {
  const stop = db.prepare('SELECT * FROM stops WHERE id = ?').get(id);
  if (!stop) return null;
  return stopOut(stop, db.prepare('SELECT * FROM shipments WHERE stop_id = ? ORDER BY created_at ASC').all(id));
}
// Closing is a state machine on the shipments; the stop follows them.
function refreshStop(stopId) {
  const rows = db.prepare('SELECT status FROM shipments WHERE stop_id = ?').all(stopId);
  const allDone = rows.length > 0 && rows.every((r) => r.status !== 'open');
  const st = db.prepare('SELECT status FROM stops WHERE id = ?').get(stopId);
  if (!st) return;
  if (allDone && st.status !== 'done') {
    db.prepare("UPDATE stops SET status = 'done', closed_at = ?, updated_at = ? WHERE id = ?").run(nowStamp(), nowStamp(), stopId);
  } else if (!allDone && st.status === 'done') {
    db.prepare("UPDATE stops SET status = 'assigned', closed_at = NULL, updated_at = ? WHERE id = ?").run(nowStamp(), stopId);
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;
  const method = req.method;
  try {
    if (p.startsWith('/uploads/') && method === 'GET') {
      const file = path.join(UPLOADS_DIR, path.normalize(p.slice(9)).replace(/^(\.\.(\/|\\|$))+/, ''));
      if (!file.startsWith(UPLOADS_DIR) || !fs.existsSync(file)) return sendJson(res, 404, { error: 'not found' });
      const ext = path.extname(file).toLowerCase();
      const types = { '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp' };
      res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'Cache-Control': 'public, max-age=604800' });
      return fs.createReadStream(file).pipe(res);
    }

    if (method === 'GET' && (p === '/' || p === '/app')) {
      const pg = page('app', req);
      if (!pg) return sendJson(res, 500, { error: 'page missing' });
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...(pg.gz ? { 'Content-Encoding': 'gzip' } : {}), 'Content-Length': pg.buf.length, 'Cache-Control': 'no-cache', Vary: 'Accept-Encoding' });
      return res.end(pg.buf);
    }
    if (method === 'GET' && (p === '/admin' || p === '/admin/')) {
      const pg = page('admin', req);
      if (!pg) return sendJson(res, 500, { error: 'page missing' });
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...(pg.gz ? { 'Content-Encoding': 'gzip' } : {}), 'Content-Length': pg.buf.length, 'Cache-Control': 'no-cache', Vary: 'Accept-Encoding' });
      return res.end(pg.buf);
    }

    if (p === '/api/health' && method === 'GET') {
      return sendJson(res, 200, {
        ok: true, service: 'mandoob',
        couriers: db.prepare('SELECT COUNT(*) c FROM couriers').get().c,
        stops: db.prepare('SELECT COUNT(*) c FROM stops').get().c,
        shipments: db.prepare('SELECT COUNT(*) c FROM shipments').get().c
      });
    }

    // ---- login: courier (phone) or admin (password only) ----
    if (p === '/api/login' && method === 'POST') {
      const b = await readJson(req);
      const phone = String(b.phone || '').trim();
      const password = String(b.password || '');
      if (b.as === 'admin') {
        if (!verifyPassword(password, getSetting('adminPass', ''))) return sendJson(res, 401, { error: 'كلمة المرور غلط' });
        return sendJson(res, 200, { token: signToken({ uid: 'admin', role: 'admin' }), role: 'admin', name: 'الإدارة' });
      }
      const c = db.prepare('SELECT * FROM couriers WHERE phone = ?').get(phone);
      if (!c || !verifyPassword(password, c.password_hash)) return sendJson(res, 401, { error: 'الرقم أو كلمة المرور غلط' });
      if (!c.active) return sendJson(res, 403, { error: 'الحساب موقوف، كلم الإدارة' });
      return sendJson(res, 200, { token: signToken({ uid: c.id, role: 'courier' }), role: 'courier', name: c.name, courierId: c.id });
    }

    const me = user(req);
    if (!me) return sendJson(res, 401, { error: 'لازم تدخل الأول' });

    // ---- courier: one payload for the whole screen ----
    if (p === '/api/feed' && method === 'GET') {
      if (me.role !== 'courier') return sendJson(res, 403, { error: 'الطلب دا للمناديب' });
      const stops = db.prepare("SELECT * FROM stops WHERE courier_id = ? AND status != 'done' ORDER BY created_at ASC").all(me.id);
      const done = db.prepare("SELECT * FROM stops WHERE courier_id = ? AND status = 'done' ORDER BY closed_at DESC LIMIT 15").all(me.id);
      const shipOf = (id) => db.prepare('SELECT * FROM shipments WHERE stop_id = ? ORDER BY created_at ASC').all(id);
      return sendJson(res, 200, {
        courier: { name: me.name },
        stops: stops.map((s) => stopOut(s, shipOf(s.id))),
        done: done.map((s) => stopOut(s, shipOf(s.id))),
        reasons: REASONS
      });
    }

    // Close one shipment (with or without a reason). No location involved.
    if (p === '/api/shipment/close' && method === 'POST') {
      const b = await readJson(req);
      const sid = String(b.shipmentId || '');
      const reason = String(b.reason || '');
      const sh = db.prepare('SELECT * FROM shipments WHERE id = ?').get(sid);
      if (!sh) return sendJson(res, 404, { error: 'الشحنة مش موجودة' });
      const stop = db.prepare('SELECT * FROM stops WHERE id = ?').get(sh.stop_id);
      if (me.role === 'courier' && (!stop || stop.courier_id !== me.id)) return sendJson(res, 403, { error: 'الشحنة دي مش عليك' });
      if (reason && !REASONS.some((r) => r[0] === reason)) return sendJson(res, 400, { error: 'السبب غير معروف' });
      if (sh.status !== 'open') return sendJson(res, 409, { error: 'الشحنة دي اتقفلت خلاص' });
      db.prepare("UPDATE shipments SET status = ?, reason = ?, note = ?, closed_at = ? WHERE id = ?")
        .run(reason ? 'failed' : 'delivered', reason, String(b.note || '').slice(0, 300), nowStamp(), sid);
      refreshStop(sh.stop_id);
      return sendJson(res, 200, { stop: stopWithShipments(sh.stop_id) });
    }

    // Close the whole stop at once: every open shipment in it becomes delivered.
    if (p === '/api/stop/close' && method === 'POST') {
      const b = await readJson(req);
      const stop = db.prepare('SELECT * FROM stops WHERE id = ?').get(String(b.stopId || ''));
      if (!stop) return sendJson(res, 404, { error: 'العميل مش موجود' });
      if (me.role === 'courier' && stop.courier_id !== me.id) return sendJson(res, 403, { error: 'الشغل دا مش عليك' });
      db.prepare("UPDATE shipments SET status = 'delivered', closed_at = ? WHERE stop_id = ? AND status = 'open'").run(nowStamp(), stop.id);
      refreshStop(stop.id);
      return sendJson(res, 200, { stop: stopWithShipments(stop.id) });
    }

    // ---- admin ----
    if (p.startsWith('/api/admin/')) {
      if (me.role !== 'admin') return sendJson(res, 403, { error: 'للإدارة بس' });

      if (p === '/api/admin/overview' && method === 'GET') {
        const couriers = db.prepare('SELECT id, name, phone, active FROM couriers ORDER BY created_at ASC').all();
        const stops = db.prepare('SELECT * FROM stops ORDER BY created_at DESC LIMIT 200').all();
        const shipOf = (id) => db.prepare('SELECT * FROM shipments WHERE stop_id = ? ORDER BY created_at ASC').all(id);
        return sendJson(res, 200, {
          couriers: couriers.map((c) => ({ ...c, active: !!c.active })),
          stops: stops.map((s) => ({ ...stopOut(s, shipOf(s.id)), courierId: s.courier_id || '', courierName: (couriers.find((c) => c.id === s.courier_id) || {}).name || '' }))
        });
      }

      if (p === '/api/admin/courier' && method === 'POST') {
        const b = await readJson(req);
        const name = String(b.name || '').trim();
        const phone = String(b.phone || '').trim();
        const password = String(b.password || '');
        if (!name || !phone || password.length < 4) return sendJson(res, 400, { error: 'الاسم والموبايل وكلمة مرور ٤ حروف على الأقل' });
        if (db.prepare('SELECT id FROM couriers WHERE phone = ?').get(phone)) return sendJson(res, 409, { error: 'الرقم دا مسجل' });
        const id = `c-${Date.now()}`;
        db.prepare('INSERT INTO couriers (id, name, phone, password_hash, active, created_at) VALUES (?,?,?,?,1,?)').run(id, name, phone, hashPassword(password), nowStamp());
        return sendJson(res, 201, { id, name, phone, active: true });
      }

      if (p === '/api/admin/courier/toggle' && method === 'POST') {
        const b = await readJson(req);
        const c = db.prepare('SELECT * FROM couriers WHERE id = ?').get(String(b.id || ''));
        if (!c) return sendJson(res, 404, { error: 'مش موجود' });
        db.prepare('UPDATE couriers SET active = ? WHERE id = ?').run(c.active ? 0 : 1, c.id);
        return sendJson(res, 200, { id: c.id, active: !c.active });
      }

      // A stop arrives with its shipments in one request.
      if (p === '/api/admin/stop' && method === 'POST') {
        const b = await readJson(req);
        const name = String(b.customerName || '').trim();
        const phone = String(b.customerPhone || '').trim();
        const addr = String(b.address || '').trim();
        const items = Array.isArray(b.shipments) ? b.shipments : [];
        if (!name || !phone || !addr) return sendJson(res, 400, { error: 'اسم العميل وموبايله والعنوان مطلوبين' });
        if (!items.length) return sendJson(res, 400, { error: 'ضيف شحنة واحدة على الأقل' });
        const courierId = b.courierId ? String(b.courierId) : null;
        if (courierId && !db.prepare('SELECT id FROM couriers WHERE id = ?').get(courierId)) return sendJson(res, 400, { error: 'المندوب مش موجود' });
        const stopId = `s-${Date.now()}`;
        const ts = nowStamp();
        db.prepare('INSERT INTO stops (id, courier_id, customer_name, customer_phone, address, area, notes, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
          .run(stopId, courierId, name, phone, addr, String(b.area || ''), String(b.notes || ''), courierId ? 'assigned' : 'new', ts, ts);
        const ins = db.prepare('INSERT INTO shipments (id, stop_id, item, photo, return_item, cash, status, created_at) VALUES (?,?,?,?,?,?,?,?)');
        items.forEach((it, i) => {
          ins.run(`sh-${Date.now()}-${i}`, stopId, String(it.item || 'شحنة').slice(0, 200), saveDataUrlImage(it.photo, 'item'), String(it.returnItem || '').slice(0, 300), Number(it.cash) || 0, 'open', ts);
        });
        return sendJson(res, 201, { stop: stopWithShipments(stopId) });
      }

      // Attach or replace a product photo on any shipment.
      if (p === '/api/admin/shipment/photo' && method === 'POST') {
        const b = await readJson(req);
        const sid = String(b.shipmentId || '');
        if (!db.prepare('SELECT id FROM shipments WHERE id = ?').get(sid)) return sendJson(res, 404, { error: 'الشحنة مش موجودة' });
        const url = saveDataUrlImage(b.photo, 'item');
        if (!url) return sendJson(res, 400, { error: 'الصورة مش صالحة' });
        db.prepare('UPDATE shipments SET photo = ? WHERE id = ?').run(url, sid);
        return sendJson(res, 200, { id: sid, photo: url });
      }

      if (p === '/api/admin/stop/delete' && method === 'POST') {
        const b = await readJson(req);
        const stop = db.prepare('SELECT * FROM stops WHERE id = ?').get(String(b.stopId || ''));
        if (!stop) return sendJson(res, 404, { error: 'الشغل دا مش موجود' });
        db.prepare('DELETE FROM shipments WHERE stop_id = ?').run(stop.id);
        db.prepare('DELETE FROM stops WHERE id = ?').run(stop.id);
        return sendJson(res, 200, { deleted: stop.id });
      }

      if (p === '/api/admin/courier/delete' && method === 'POST') {
        const b = await readJson(req);
        const c = db.prepare('SELECT * FROM couriers WHERE id = ?').get(String(b.id || ''));
        if (!c) return sendJson(res, 404, { error: 'المندوب مش موجود' });
        // his stops stay, but they go back to unassigned so nothing is lost
        db.prepare("UPDATE stops SET courier_id = NULL, status = CASE WHEN status = 'done' THEN status ELSE 'new' END, updated_at = ? WHERE courier_id = ?").run(nowStamp(), c.id);
        db.prepare('DELETE FROM couriers WHERE id = ?').run(c.id);
        return sendJson(res, 200, { deleted: c.id });
      }

      if (p === '/api/admin/assign' && method === 'POST') {
        const b = await readJson(req);
        const stop = db.prepare('SELECT * FROM stops WHERE id = ?').get(String(b.stopId || ''));
        if (!stop) return sendJson(res, 404, { error: 'العميل مش موجود' });
        const courierId = b.courierId ? String(b.courierId) : null;
        if (courierId && !db.prepare('SELECT id FROM couriers WHERE id = ?').get(courierId)) return sendJson(res, 400, { error: 'المندوب مش موجود' });
        db.prepare("UPDATE stops SET courier_id = ?, status = CASE WHEN status = 'done' THEN status ELSE ? END, updated_at = ? WHERE id = ?")
          .run(courierId, courierId ? 'assigned' : 'new', nowStamp(), stop.id);
        return sendJson(res, 200, { stop: stopWithShipments(stop.id) });
      }
    }

    return sendJson(res, 404, { error: 'not found' });
  } catch (err) {
    console.error('[mandoob]', err);
    if (!res.headersSent) sendJson(res, 500, { error: err.message || 'server error' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`[مندوب] listening on http://${HOST}:${PORT}`);
  console.log(`[مندوب] db: ${path.join(DATA_DIR, 'mandoob.db')}`);
});
