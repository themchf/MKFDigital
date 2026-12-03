// MKF DIGITAL — single-file Worker (Phase 1). Contains the API, the website files and an auto-migrating D1 schema.
class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff', ...headers },
  });
const toB64 = (u8) => btoa(String.fromCharCode(...u8));
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (u8) => toB64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function sha256hex(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
function timingEqual(a, b) {
  a = new TextEncoder().encode(String(a)); b = new TextEncoder().encode(String(b));
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}
const LANGS = ['en', 'ckb', 'ar'];
const langOf = (url) => { const l = url.searchParams.get('lang'); return LANGS.includes(l) ? l : 'en'; };
async function readJson(req, max = 10_000) {
  const text = await req.text();
  if (text.length > max) throw new HttpError(413, 'too_large');
  try { return JSON.parse(text); } catch { throw new HttpError(400, 'bad_json'); }
}


const ITER = 100000;               // Workers' Web Crypto caps PBKDF2 at 100,000 iterations
const SESSION_TTL = 60 * 60 * 12;  // 12 hours
const COOKIE = 'mkf_session';
const MAX_ATTEMPTS = 5, WINDOW = 15 * 60;

async function hashPassword(pw, saltB64, iterations = ITER) {
  const salt = saltB64 ? fromB64(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256);
  return { hash: toB64(new Uint8Array(bits)), salt: toB64(salt), iterations };
}

const cookieHeader = (value, maxAge) =>
  `${COOKIE}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;

async function createSession(env, userId) {
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const csrf = b64url(crypto.getRandomValues(new Uint8Array(24)));
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare('INSERT INTO admin_sessions (id,user_id,csrf,expires_at) VALUES (?,?,?,?)')
    .bind(await sha256hex(token), userId, csrf, now + SESSION_TTL).run();
  return { csrf, setCookie: cookieHeader(token, SESSION_TTL) };
}

function readCookie(req) {
  const m = (req.headers.get('Cookie') || '').match(new RegExp(`(?:^|;\\s*)${COOKIE}=([\\w-]+)`));
  return m ? m[1] : null;
}

async function getSession(req, env) {
  const token = readCookie(req);
  if (!token) return null;
  const id = await sha256hex(token);
  const row = await env.DB.prepare(
    `SELECT s.id, s.csrf, s.expires_at, u.id AS user_id, u.email
     FROM admin_sessions s JOIN admin_users u ON u.id = s.user_id WHERE s.id = ?`).bind(id).first();
  if (!row) return null;
  if (row.expires_at < Math.floor(Date.now() / 1000)) {
    await env.DB.prepare('DELETE FROM admin_sessions WHERE id = ?').bind(id).run();
    return null;
  }
  return row;
}

function checkOrigin(req, url) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return;
  if (req.headers.get('Origin') !== url.origin) throw new HttpError(403, 'bad_origin');
}

/** Every /api/admin/* route except setup/login goes through here. */
async function requireAdmin(req, env, url) {
  const s = await getSession(req, env);
  if (!s) throw new HttpError(401, 'unauthorized');
  checkOrigin(req, url);
  if (!['GET', 'HEAD'].includes(req.method) &&
      !timingEqual(req.headers.get('X-CSRF-Token') || '', s.csrf)) throw new HttpError(403, 'bad_csrf');
  return s;
}

async function login(req, env, url, body) {
  checkOrigin(req, url);
  const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
  const now = Math.floor(Date.now() / 1000);
  const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE ip=? AND ts>?')
    .bind(ip, now - WINDOW).first();
  if (n >= MAX_ATTEMPTS) throw new HttpError(429, 'rate_limited');

  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const pw = typeof body.password === 'string' ? body.password : '';
  const user = email ? await env.DB.prepare('SELECT * FROM admin_users WHERE email=?').bind(email).first() : null;
  // Always run PBKDF2 so response time doesn't reveal whether the email exists.
  const calc = await hashPassword(pw.slice(0, 256), user?.salt ?? toB64(new Uint8Array(16)), user?.iterations ?? ITER);
  if (!user || !timingEqual(calc.hash, user.password_hash)) {
    await env.DB.batch([
      env.DB.prepare('INSERT INTO login_attempts (ip,ts) VALUES (?,?)').bind(ip, now),
      env.DB.prepare('DELETE FROM login_attempts WHERE ts<?').bind(now - 86400),
    ]);
    throw new HttpError(401, 'invalid_credentials');
  }
  await env.DB.prepare('DELETE FROM login_attempts WHERE ip=?').bind(ip).run();
  await env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at<?').bind(now).run();
  const { csrf, setCookie } = await createSession(env, user.id);
  return { csrf, email: user.email, setCookie };
}

async function logout(req, env) {
  const token = readCookie(req);
  if (token) await env.DB.prepare('DELETE FROM admin_sessions WHERE id=?').bind(await sha256hex(token)).run();
  return cookieHeader('', 0);
}

async function setupNeeded(env) {
  const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM admin_users').first();
  return n === 0;
}

/** One-time first-admin creation. Requires SETUP_TOKEN secret; locks once any admin exists. */
async function setupAdmin(req, env, url, body) {
  checkOrigin(req, url);
  if (!env.SETUP_TOKEN) throw new HttpError(503, 'setup_not_configured');
  if (!(await setupNeeded(env))) throw new HttpError(403, 'setup_locked');
  if (typeof body.token !== 'string' || !timingEqual(body.token, env.SETUP_TOKEN)) throw new HttpError(403, 'bad_token');
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  if (!/^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/.test(email)) throw new HttpError(400, 'invalid_email');
  if (typeof body.password !== 'string' || body.password.length < 12 || body.password.length > 256)
    throw new HttpError(400, 'weak_password');
  const p = await hashPassword(body.password);
  // Atomic: inserts only if the table is still empty (guards against a setup race).
  const r = await env.DB.prepare(
    `INSERT INTO admin_users (email,password_hash,salt,iterations)
     SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM admin_users)`)
    .bind(email, p.hash, p.salt, p.iterations).run();
  if (!r.meta.changes) throw new HttpError(403, 'setup_locked');
}


const CAT_SQL = `
SELECT c.id, c.slug, c.image_url,
  COALESCE(n.value, ne.value) AS name, COALESCE(d.value, de.value) AS description
FROM categories c
LEFT JOIN translations n  ON n.entity='category'  AND n.entity_id=c.id  AND n.field='name'        AND n.lang=?1
LEFT JOIN translations ne ON ne.entity='category' AND ne.entity_id=c.id AND ne.field='name'       AND ne.lang='en'
LEFT JOIN translations d  ON d.entity='category'  AND d.entity_id=c.id  AND d.field='description' AND d.lang=?1
LEFT JOIN translations de ON de.entity='category' AND de.entity_id=c.id AND de.field='description' AND de.lang='en'
WHERE c.is_active=1`;

async function publicRoutes(req, env, url, path) {
  if (req.method !== 'GET') return null;
  const lang = langOf(url);

  if (path === '/api/public/categories') {
    const { results } = await env.DB.prepare(CAT_SQL + ' ORDER BY c.sort_order, c.id').bind(lang).all();
    return json({ categories: results }, 200, { 'Cache-Control': 'public, max-age=30' });
  }
  const m = path.match(/^\/api\/public\/categories\/([a-z0-9-]{1,60})$/);
  if (m) {
    const row = await env.DB.prepare(CAT_SQL + ' AND c.slug=?2').bind(lang, m[1]).first();
    if (!row) throw new HttpError(404, 'not_found');
    return json({ category: row });
  }
  if (path === '/api/public/settings') {
    const { results } = await env.DB.prepare(
      "SELECT key, lang, value FROM settings WHERE lang IN ('en','all',?1)").bind(lang).all();
    const out = {};
    for (const r of results) if (r.lang === 'en' || r.lang === 'all') out[r.key] = r.value;
    for (const r of results) if (r.lang === lang) out[r.key] = r.value;
    return json({ settings: out }, 200, { 'Cache-Control': 'public, max-age=30' });
  }
  return null;
}


async function adminRoutes(req, env, url, path) {
  if (path === '/api/admin/setup-status' && req.method === 'GET')
    return json({ needed: await setupNeeded(env) });

  if (path === '/api/admin/setup' && req.method === 'POST') {
    await setupAdmin(req, env, url, await readJson(req));
    return json({ ok: true }, 201);
  }
  if (path === '/api/admin/login' && req.method === 'POST') {
    const r = await login(req, env, url, await readJson(req));
    return json({ ok: true, email: r.email, csrf: r.csrf }, 200, { 'Set-Cookie': r.setCookie });
  }
  if (path === '/api/admin/me' && req.method === 'GET') {
    const s = await getSession(req, env);
    if (!s) throw new HttpError(401, 'unauthorized');
    return json({ email: s.email, csrf: s.csrf });
  }
  if (path === '/api/admin/logout' && req.method === 'POST') {
    await requireAdmin(req, env, url);
    return json({ ok: true }, 200, { 'Set-Cookie': await logout(req, env) });
  }
  // Every future /api/admin/* route is registered below this line and is session-gated:
  await requireAdmin(req, env, url);
  return null;
}

const SCHEMA_SQL = `
CREATE TABLE admin_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  iterations INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE admin_sessions (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_sessions_expiry ON admin_sessions(expires_at);

CREATE TABLE login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  ts INTEGER NOT NULL
);
CREATE INDEX idx_attempts_ip_ts ON login_attempts(ip, ts);

CREATE TABLE categories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE CHECK (slug GLOB '[a-z0-9]*' AND length(slug) <= 60),
  image_url TEXT,
  sort_order INTEGER NOT NULL DEFAULT 0,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_categories_active_order ON categories(is_active, sort_order);

CREATE TABLE translations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  entity TEXT NOT NULL CHECK (entity IN ('category','portfolio')),
  entity_id INTEGER NOT NULL,
  field TEXT NOT NULL,
  lang TEXT NOT NULL CHECK (lang IN ('en','ckb','ar')),
  value TEXT NOT NULL,
  UNIQUE (entity, entity_id, field, lang)
);

CREATE TABLE projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ref TEXT NOT NULL UNIQUE,
  category_id INTEGER NOT NULL REFERENCES categories(id) ON DELETE RESTRICT,
  company TEXT NOT NULL,
  contact_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  whatsapp TEXT NOT NULL,
  email TEXT,
  description TEXT NOT NULL,
  budget TEXT CHECK (budget IN ('lt50','50-150','150-500','gt500','open')),
  deadline TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN
    ('new','reviewing','quoted','approved','in_progress','completed','delivered','cancelled')),
  idem_key TEXT UNIQUE,
  agreed_price REAL,
  freelancer TEXT,
  delivered_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_projects_status ON projects(status);
CREATE INDEX idx_projects_category ON projects(category_id);
CREATE INDEX idx_projects_created ON projects(created_at);

CREATE TABLE attachments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('reference','deliverable')),
  r2_key TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_attachments_project ON attachments(project_id);

CREATE TABLE status_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  changed_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_history_project ON status_history(project_id);

CREATE TABLE notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_notes_project ON notes(project_id);

CREATE TABLE finance (
  project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  quotation REAL NOT NULL DEFAULT 0 CHECK (quotation >= 0),
  customer_payment REAL NOT NULL DEFAULT 0 CHECK (customer_payment >= 0),
  freelancer_cost REAL NOT NULL DEFAULT 0 CHECK (freelancer_cost >= 0),
  freelancer_paid REAL NOT NULL DEFAULT 0 CHECK (freelancer_paid >= 0),
  expenses REAL NOT NULL DEFAULT 0 CHECK (expenses >= 0),
  payment_status TEXT NOT NULL DEFAULT 'unpaid' CHECK (payment_status IN ('unpaid','partial','paid'))
);

CREATE TABLE settings (
  key TEXT NOT NULL,
  lang TEXT NOT NULL CHECK (lang IN ('en','ckb','ar','all')),
  value TEXT NOT NULL,
  PRIMARY KEY (key, lang)
);

CREATE TABLE portfolio (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
  image_url TEXT,
  sort_order INTEGER NOT NULL DEFAULT 0,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1))
);

INSERT INTO categories (id, slug, sort_order) VALUES
 (1,'graphic-design',1),(2,'digital-marketing',2),(3,'web-development',3),(4,'video-production',4);

INSERT INTO translations (entity, entity_id, field, lang, value) VALUES
 ('category',1,'name','en','Graphic Design'),
 ('category',1,'name','ckb','دیزاینی گرافیک'),
 ('category',1,'name','ar','التصميم الجرافيكي'),
 ('category',1,'description','en','Logos, branding, print and social media visuals that make your business stand out.'),
 ('category',1,'description','ckb','لۆگۆ، براندینگ، چاپ و دیزاینی سۆشیاڵ میدیا بۆ ئەوەی کارەکەت جیاواز بێت.'),
 ('category',1,'description','ar','شعارات وهوية بصرية ومطبوعات وتصاميم وسائل التواصل التي تميّز عملك.'),
 ('category',2,'name','en','Digital Marketing'),
 ('category',2,'name','ckb','بازاڕگەری دیجیتاڵ'),
 ('category',2,'name','ar','التسويق الرقمي'),
 ('category',2,'description','en','Campaign strategy, social media management and advertising that reaches your audience.'),
 ('category',2,'description','ckb','ستراتیژیی کەمپەین، بەڕێوەبردنی سۆشیاڵ میدیا و ڕیکلام بۆ گەیشتن بە بینەرەکانت.'),
 ('category',2,'description','ar','استراتيجيات الحملات وإدارة وسائل التواصل والإعلانات التي تصل إلى جمهورك.'),
 ('category',3,'name','en','Web Development'),
 ('category',3,'name','ckb','گەشەپێدانی وێب'),
 ('category',3,'name','ar','تطوير المواقع'),
 ('category',3,'description','en','Fast, secure websites and web applications built for your business.'),
 ('category',3,'description','ckb','وێبسایت و ئەپی وێبی خێرا و پارێزراو بۆ کارەکەت.'),
 ('category',3,'description','ar','مواقع وتطبيقات ويب سريعة وآمنة مصممة لعملك.'),
 ('category',4,'name','en','Video Production'),
 ('category',4,'name','ckb','بەرهەمهێنانی ڤیدیۆ'),
 ('category',4,'name','ar','إنتاج الفيديو'),
 ('category',4,'description','en','Promotional videos, motion graphics and editing with a professional finish.'),
 ('category',4,'description','ckb','ڤیدیۆی ڕیکلامی، مۆشن گرافیک و مۆنتاژ بە کوالیتیی پیشەیی.'),
 ('category',4,'description','ar','فيديوهات ترويجية وموشن غرافيك ومونتاج بمستوى احترافي.');

INSERT INTO settings (key, lang, value) VALUES
 ('hero_title','en','Ideas into reality.'),
 ('hero_title','ckb','بیرۆکە دەکەین بە واقیع.'),
 ('hero_title','ar','نحوّل الأفكار إلى واقع.'),
 ('hero_desc','en','Your vision. Our expertise. One platform. Request professional creative, marketing and technology services.'),
 ('hero_desc','ckb','دیدگاکەت. شارەزایی ئێمە. یەک پلاتفۆرم. داوای خزمەتگوزاریی پیشەیی دیزاین، بازاڕگەری و تەکنەلۆجیا بکە.'),
 ('hero_desc','ar','رؤيتك. خبرتنا. منصة واحدة. اطلب خدمات إبداعية وتسويقية وتقنية احترافية.');`;
const ASSETS = {"/index.html": "<!doctype html>\n<html lang=\"en\" dir=\"ltr\" data-title-key=\"tagline\">\n<head>\n<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>MKF DIGITAL</title>\n<meta name=\"description\" content=\"MKF DIGITAL — Ideas into reality.\">\n<link rel=\"stylesheet\" href=\"/css/base.css\">\n</head>\n<body>\n<nav class=\"top\"><div class=\"wrap\">\n  <a class=\"brand\" href=\"/\">MKF <b>DIGITAL</b></a><span class=\"spacer\"></span>\n  <a class=\"link\" href=\"#services\" data-i18n=\"nav.services\"></a>\n  <a class=\"link\" href=\"#contact\" data-i18n=\"nav.contact\"></a>\n  <select id=\"lang\" aria-label=\"Language\"></select>\n</div></nav>\n<header class=\"hero\"><div class=\"wrap\">\n  <h1 id=\"hero-title\" data-i18n=\"hero.title\"></h1>\n  <p id=\"hero-desc\" data-i18n=\"hero.desc\"></p>\n  <div class=\"cta\">\n    <a class=\"btn\" href=\"#services\" data-i18n=\"hero.cta1\"></a>\n    <a class=\"btn ghost\" href=\"#services\" data-i18n=\"hero.cta2\"></a>\n  </div>\n</div></header>\n<main>\n<section id=\"services\"><div class=\"wrap\">\n  <h2 data-i18n=\"services.title\"></h2>\n  <div id=\"cats\" class=\"grid\" aria-live=\"polite\"><div class=\"spin\"></div></div>\n</div></section>\n<section id=\"contact\"><div class=\"wrap\"><h2 data-i18n=\"nav.contact\"></h2><p data-i18n=\"contact.soon\"></p></div></section>\n</main>\n<footer><div class=\"wrap\">© <span id=\"yr\"></span> MKF DIGITAL · MKF Innovations</div></footer>\n<script type=\"module\" src=\"/js/public.js\"></script>\n</body></html>\n", "/service.html": "<!doctype html>\n<html lang=\"en\" dir=\"ltr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>MKF DIGITAL</title><link rel=\"stylesheet\" href=\"/css/base.css\"></head>\n<body><main class=\"wrap\"><div class=\"panel\"><p data-i18n=\"services.phase2\"></p><a class=\"btn ghost\" href=\"/\" data-i18n=\"nav.home\"></a></div></main>\n<script type=\"module\" src=\"/js/service-stub.js\"></script></body></html>\n", "/admin/index.html": "<!doctype html>\n<html lang=\"en\" dir=\"ltr\" data-title-key=\"admin.title\">\n<head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\"><title>MKF DIGITAL Admin</title>\n<link rel=\"stylesheet\" href=\"/css/base.css\"></head>\n<body data-page=\"login\">\n<nav class=\"top\"><div class=\"wrap\"><a class=\"brand\" href=\"/admin/\">MKF <b>DIGITAL</b></a><span class=\"spacer\"></span><select id=\"lang\" aria-label=\"Language\"></select></div></nav>\n<main class=\"wrap\">\n<form id=\"login\" class=\"panel\" autocomplete=\"on\">\n  <h2 data-i18n=\"admin.login\"></h2>\n  <label for=\"email\" data-i18n=\"admin.email\"></label><input id=\"email\" name=\"email\" type=\"email\" required autocomplete=\"username\">\n  <label for=\"password\" data-i18n=\"admin.password\"></label><input id=\"password\" name=\"password\" type=\"password\" required autocomplete=\"current-password\">\n  <p><button class=\"btn\" type=\"submit\" data-i18n=\"admin.signin\"></button></p><div id=\"msg\" class=\"msg\" role=\"alert\"></div>\n</form>\n<div id=\"dash\" class=\"panel\" hidden>\n  <h2 data-i18n=\"admin.welcome\"></h2><p id=\"who\"></p>\n  <p class=\"state\" data-i18n=\"admin.phase3\"></p>\n  <button id=\"logout\" class=\"btn ghost\" type=\"button\" data-i18n=\"admin.logout\"></button>\n</div>\n</main>\n<script type=\"module\" src=\"/js/admin.js\"></script>\n</body></html>\n", "/admin/setup.html": "<!doctype html>\n<html lang=\"en\" dir=\"ltr\" data-title-key=\"setup.title\">\n<head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\"><title>MKF DIGITAL Setup</title>\n<link rel=\"stylesheet\" href=\"/css/base.css\"></head>\n<body data-page=\"setup\">\n<nav class=\"top\"><div class=\"wrap\"><a class=\"brand\" href=\"/\">MKF <b>DIGITAL</b></a><span class=\"spacer\"></span><select id=\"lang\" aria-label=\"Language\"></select></div></nav>\n<main class=\"wrap\">\n<form id=\"setup\" class=\"panel\" autocomplete=\"off\">\n  <h2 data-i18n=\"setup.title\"></h2><p class=\"hint\" data-i18n=\"setup.hint\"></p>\n  <label for=\"token\" data-i18n=\"setup.token\"></label><input id=\"token\" name=\"token\" type=\"password\" required>\n  <label for=\"email\" data-i18n=\"admin.email\"></label><input id=\"email\" name=\"email\" type=\"email\" required>\n  <label for=\"password\" data-i18n=\"setup.password\"></label><input id=\"password\" name=\"password\" type=\"password\" minlength=\"12\" required autocomplete=\"new-password\">\n  <p><button class=\"btn\" type=\"submit\" data-i18n=\"setup.submit\"></button></p><div id=\"msg\" class=\"msg\" role=\"alert\"></div>\n</form>\n<div id=\"locked\" class=\"panel\" hidden><p data-i18n=\"setup.locked\"></p><a class=\"btn ghost\" href=\"/admin/\" data-i18n=\"admin.login\"></a></div>\n</main>\n<script type=\"module\" src=\"/js/admin.js\"></script>\n</body></html>\n", "/css/base.css": ":root{--bg:#070b16;--bg2:#0d1424;--card:#111a2e;--line:#1f2b45;--text:#e8edf7;--mute:#8b98b5;\n--cyan:#22d3ee;--violet:#8b5cf6;--danger:#f87171;--ok:#34d399;--r:14px}\n*{box-sizing:border-box}\nhtml{scroll-behavior:smooth}\nbody{margin:0;background:radial-gradient(1200px 600px at 80% -10%,#14204a55,transparent),var(--bg);color:var(--text);\nfont:16px/1.6 \"Segoe UI\",system-ui,-apple-system,\"Noto Sans Arabic\",Tahoma,Arial,sans-serif;min-height:100vh}\na{color:var(--cyan);text-decoration:none}\n.wrap{max-width:1120px;margin-inline:auto;padding-inline:20px}\nnav.top{position:sticky;top:0;z-index:10;backdrop-filter:blur(10px);background:#070b16cc;border-block-end:1px solid var(--line)}\nnav.top .wrap{display:flex;align-items:center;gap:16px;min-height:64px;flex-wrap:wrap}\n.brand{font-weight:800;letter-spacing:.08em;color:var(--text)}\n.brand b{color:var(--cyan)}\n.spacer{flex:1}\nnav.top a.link{color:var(--mute)}nav.top a.link:hover{color:var(--text)}\nselect,input,textarea{background:var(--bg2);color:var(--text);border:1px solid var(--line);border-radius:10px;\npadding:11px 14px;font:inherit;width:100%}\nselect{width:auto;padding:8px 12px}\ninput:focus,select:focus,textarea:focus,.btn:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}\n.btn{display:inline-block;border:1px solid var(--cyan);background:var(--cyan);color:#04121a;font-weight:700;\npadding:12px 22px;border-radius:12px;cursor:pointer;font:inherit;font-weight:700}\n.btn.ghost{background:transparent;color:var(--cyan)}\n.btn:disabled{opacity:.6;cursor:wait}\n.hero{padding:96px 0 72px}\n.hero h1{font-size:clamp(2.4rem,7vw,4.4rem);line-height:1.1;margin:0 0 16px}\n.hero p{color:var(--mute);max-width:620px;font-size:1.1rem}\n.cta{display:flex;gap:12px;flex-wrap:wrap;margin-block-start:28px}\nsection{padding:56px 0}\nh2{font-size:1.8rem;margin:0 0 28px}\n.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:20px}\n.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);overflow:hidden;\nbox-shadow:0 10px 30px #0006;display:flex;flex-direction:column;transition:transform .2s,border-color .2s}\n.card:hover{transform:translateY(-4px);border-color:var(--cyan)}\n.card .vis{height:130px;background:linear-gradient(135deg,#0e3a55,#2b1a5e);display:grid;place-items:center;\nfont-size:2.6rem;font-weight:800;color:var(--cyan);background-size:cover;background-position:center}\n.card .body{padding:18px;display:flex;flex-direction:column;gap:10px;flex:1}\n.card h3{margin:0}.card p{margin:0;color:var(--mute);flex:1}\n.card .acts{display:flex;gap:8px;flex-wrap:wrap}.card .btn{padding:8px 14px;font-size:.9rem}\n.state{color:var(--mute);padding:24px;text-align:center;border:1px dashed var(--line);border-radius:var(--r)}\n.spin{width:28px;height:28px;border:3px solid var(--line);border-top-color:var(--cyan);border-radius:50%;\nanimation:s .8s linear infinite;margin:24px auto}@keyframes s{to{transform:rotate(360deg)}}\nfooter{border-block-start:1px solid var(--line);padding:32px 0;color:var(--mute);margin-block-start:40px}\n.panel{max-width:440px;margin:80px auto;background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:28px}\n.panel label{display:block;margin-block:14px 6px;color:var(--mute);font-size:.9rem}\n.msg{margin-block-start:14px;min-height:1.4em;color:var(--danger)}.msg.ok{color:var(--ok)}\n@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}\n\n.hint{color:var(--mute)}\n", "/js/i18n.js": "export const LANGS = { en: { dir: 'ltr', label: 'English' }, ckb: { dir: 'rtl', label: 'کوردی' }, ar: { dir: 'rtl', label: 'العربية' } };\nlet dict = {}, base = {}, lang = 'en';\nconst load = async (l) => (await fetch(`/js/locales/${l}.json`)).json();\n\nexport const getLang = () => lang;\nexport const t = (k) => dict[k] ?? base[k] ?? k;\n\nexport function apply(root = document) {\n  root.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });\n  root.querySelectorAll('[data-i18n-placeholder]').forEach((el) => { el.placeholder = t(el.dataset.i18nPlaceholder); });\n  if (document.documentElement.dataset.titleKey) document.title = 'MKF DIGITAL — ' + t(document.documentElement.dataset.titleKey);\n}\n\nexport async function setLang(l) {\n  if (!LANGS[l]) l = 'en';\n  if (!Object.keys(base).length) base = await load('en');\n  dict = l === 'en' ? base : await load(l);\n  lang = l;\n  try { localStorage.setItem('mkf_lang', l); } catch {}\n  document.documentElement.lang = l;\n  document.documentElement.dir = LANGS[l].dir;\n  apply();\n  document.dispatchEvent(new CustomEvent('langchange', { detail: l }));\n}\n\nexport async function initI18n(selectEl) {\n  let saved = 'en';\n  try { saved = localStorage.getItem('mkf_lang') || 'en'; } catch {}\n  if (!LANGS[saved]) saved = 'en';\n  if (selectEl) {\n    for (const [k, v] of Object.entries(LANGS)) selectEl.add(new Option(v.label, k));\n    selectEl.addEventListener('change', () => setLang(selectEl.value));\n    selectEl.value = saved;\n  }\n  await setLang(saved);\n}\n", "/js/public.js": "import { initI18n, t, getLang } from './i18n.js';\nimport { api } from './api.js';\n\nconst grid = document.getElementById('cats');\nconst el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; };\n\nasync function loadSettings() {\n  try {\n    const { settings } = await api(`/api/public/settings?lang=${getLang()}`);\n    if (settings.hero_title) document.getElementById('hero-title').textContent = settings.hero_title;\n    if (settings.hero_desc) document.getElementById('hero-desc').textContent = settings.hero_desc;\n  } catch { /* keep translated defaults */ }\n}\n\nasync function loadCategories() {\n  grid.replaceChildren(el('div', 'spin'));\n  try {\n    const { categories } = await api(`/api/public/categories?lang=${getLang()}`);\n    if (!categories.length) { grid.replaceChildren(el('div', 'state', t('services.empty'))); return; }\n    grid.replaceChildren(...categories.map((c) => {\n      const card = el('article', 'card');\n      const vis = el('div', 'vis', (c.name || '?').charAt(0));\n      if (c.image_url && /^https:\\/\\/|^\\//.test(c.image_url)) { vis.textContent = ''; vis.style.backgroundImage = `url(\"${encodeURI(c.image_url)}\")`; }\n      const body = el('div', 'body');\n      const acts = el('div', 'acts');\n      const a1 = el('a', 'btn ghost', t('services.explore')); a1.href = `/service.html?slug=${encodeURIComponent(c.slug)}`;\n      const a2 = el('a', 'btn', t('services.request')); a2.href = `/service.html?slug=${encodeURIComponent(c.slug)}#request`;\n      acts.append(a1, a2);\n      body.append(el('h3', '', c.name), el('p', '', c.description || ''), acts);\n      card.append(vis, body);\n      return card;\n    }));\n  } catch { grid.replaceChildren(el('div', 'state', t('error.generic'))); }\n}\n\ndocument.addEventListener('langchange', () => { loadSettings(); loadCategories(); });\ninitI18n(document.getElementById('lang'));\ndocument.getElementById('yr').textContent = new Date().getFullYear();\n", "/js/api.js": "let csrf = null;\nexport const setCsrf = (v) => { csrf = v; };\nexport async function api(path, { method = 'GET', body } = {}) {\n  const headers = {};\n  if (body !== undefined) headers['Content-Type'] = 'application/json';\n  if (csrf && method !== 'GET') headers['X-CSRF-Token'] = csrf;\n  const res = await fetch(path, { method, headers, credentials: 'same-origin', body: body !== undefined ? JSON.stringify(body) : undefined });\n  let data = {};\n  try { data = await res.json(); } catch {}\n  if (!res.ok) { const e = new Error(data.error || 'server_error'); e.status = res.status; throw e; }\n  return data;\n}\n", "/js/admin.js": "import { initI18n, t } from './i18n.js';\nimport { api, setCsrf } from './api.js';\n\nconst page = document.body.dataset.page;\nconst $ = (id) => document.getElementById(id);\nconst KNOWN = ['invalid_credentials', 'rate_limited', 'setup_locked', 'bad_token', 'weak_password', 'invalid_email', 'setup_not_configured'];\nlet lastMsg = '';\nconst say = (key, ok) => { lastMsg = key; const n = $('msg'); n.textContent = key ? t(key) : ''; n.className = 'msg' + (ok ? ' ok' : ''); };\nconst errKey = (e) => (KNOWN.includes(e.message) ? 'err.' + e.message : 'error.generic');\ndocument.addEventListener('langchange', () => { if (lastMsg && $('msg')) $('msg').textContent = t(lastMsg); });\n\nfunction bind(formId, fn) {\n  const f = $(formId), b = f.querySelector('button[type=submit]');\n  f.addEventListener('submit', async (ev) => {\n    ev.preventDefault(); if (b.disabled) return;\n    b.disabled = true; say('');\n    try { await fn(Object.fromEntries(new FormData(f))); } catch (e) { say(errKey(e)); }\n    b.disabled = false;\n  });\n}\nconst showDashboard = (email) => { $('login').hidden = true; $('dash').hidden = false; $('who').textContent = email; };\n\nasync function main() {\n  await initI18n($('lang'));\n  if (page === 'setup') {\n    const { needed } = await api('/api/admin/setup-status');\n    if (!needed) { $('setup').hidden = true; $('locked').hidden = false; return; }\n    bind('setup', async (d) => {\n      await api('/api/admin/setup', { method: 'POST', body: d });\n      say('setup.done', true); setTimeout(() => (location.href = '/admin/'), 1200);\n    });\n  } else {\n    try { const me = await api('/api/admin/me'); setCsrf(me.csrf); showDashboard(me.email); } catch {}\n    bind('login', async (d) => { const r = await api('/api/admin/login', { method: 'POST', body: d }); setCsrf(r.csrf); showDashboard(r.email); });\n    $('logout').addEventListener('click', async () => { try { await api('/api/admin/logout', { method: 'POST' }); } catch {} location.reload(); });\n  }\n}\nmain();\n", "/js/service-stub.js": "import{initI18n}from'/js/i18n.js';initI18n();\n", "/js/locales/ckb.json": "{\n \"tagline\": \"بیرۆکە دەکەین بە واقیع.\",\n \"nav.home\": \"سەرەکی\",\n \"nav.services\": \"خزمەتگوزارییەکان\",\n \"nav.contact\": \"پەیوەندی\",\n \"hero.title\": \"بیرۆکە دەکەین بە واقیع.\",\n \"hero.desc\": \"دیدگاکەت. شارەزایی ئێمە. یەک پلاتفۆرم.\",\n \"hero.cta1\": \"خزمەتگوزارییەکانمان بگەڕێ\",\n \"hero.cta2\": \"داوای پڕۆژە بکە\",\n \"services.title\": \"خزمەتگوزارییەکانمان\",\n \"services.explore\": \"گەڕان بە خزمەتگوزاری\",\n \"services.request\": \"داواکردنی خزمەتگوزاری\",\n \"services.empty\": \"لە ئێستادا هیچ خزمەتگوزارییەک بەردەست نییە.\",\n \"services.phase2\": \"پەڕەی خزمەتگوزاری و فۆڕمی داواکاری لە قۆناغی ٢ دێن.\",\n \"contact.soon\": \"زانیارییەکانی پەیوەندی لە داشبۆردی بەڕێوەبەر دەگۆڕدرێن.\",\n \"error.generic\": \"هەڵەیەک ڕوویدا. تکایە دووبارە هەوڵ بدەرەوە.\",\n \"admin.title\": \"بەڕێوەبەر\",\n \"admin.login\": \"چوونەژوورەوەی بەڕێوەبەر\",\n \"admin.email\": \"ئیمەیل\",\n \"admin.password\": \"وشەی نهێنی\",\n \"admin.signin\": \"چوونەژوورەوە\",\n \"admin.logout\": \"چوونەدەرەوە\",\n \"admin.welcome\": \"چوویتە ژوورەوە\",\n \"admin.phase3\": \"داشبۆرد لە قۆناغی ٣ دێت.\",\n \"err.invalid_credentials\": \"ئیمەیل یان وشەی نهێنی هەڵەیە.\",\n \"err.rate_limited\": \"زۆر هەوڵت دا. دوای ١٥ خولەک دووبارە هەوڵ بدەرەوە.\",\n \"err.setup_locked\": \"ڕێکخستن پێشتر تەواو بووە.\",\n \"err.bad_token\": \"تۆکنی ڕێکخستن هەڵەیە.\",\n \"err.weak_password\": \"وشەی نهێنی دەبێت لانیکەم ١٢ پیت بێت.\",\n \"err.invalid_email\": \"ئیمەیلێکی دروست بنووسە.\",\n \"err.setup_not_configured\": \"نهێنیی SETUP_TOKEN ڕێکنەخراوە.\",\n \"setup.title\": \"دروستکردنی بەڕێوەبەر\",\n \"setup.hint\": \"ڕێکخستنی یەکجار. ئەم پەڕەیە دوای دروستکردنی یەکەم ئەکاونت بۆ هەمیشە دادەخرێت.\",\n \"setup.token\": \"تۆکنی ڕێکخستن\",\n \"setup.password\": \"وشەی نهێنی (١٢+ پیت)\",\n \"setup.submit\": \"دروستکردنی ئەکاونت\",\n \"setup.done\": \"ئەکاونت دروست کرا. دەگوازرێیتەوە…\",\n \"setup.locked\": \"ڕێکخستن تەواو بووە و داخراوە.\"\n}", "/js/locales/en.json": "{\n \"tagline\": \"Ideas into reality.\",\n \"nav.home\": \"Home\",\n \"nav.services\": \"Services\",\n \"nav.contact\": \"Contact\",\n \"hero.title\": \"Ideas into reality.\",\n \"hero.desc\": \"Your vision. Our expertise. One platform.\",\n \"hero.cta1\": \"Explore Our Services\",\n \"hero.cta2\": \"Request a Project\",\n \"services.title\": \"Our Services\",\n \"services.explore\": \"Explore Service\",\n \"services.request\": \"Request Service\",\n \"services.empty\": \"No services are available right now.\",\n \"services.phase2\": \"Service pages and the request form arrive in Phase 2.\",\n \"contact.soon\": \"Contact details will be editable from the admin dashboard.\",\n \"error.generic\": \"Something went wrong. Please try again.\",\n \"admin.title\": \"Admin\",\n \"admin.login\": \"Administrator sign-in\",\n \"admin.email\": \"Email\",\n \"admin.password\": \"Password\",\n \"admin.signin\": \"Sign in\",\n \"admin.logout\": \"Sign out\",\n \"admin.welcome\": \"Signed in\",\n \"admin.phase3\": \"The dashboard arrives in Phase 3.\",\n \"err.invalid_credentials\": \"Incorrect email or password.\",\n \"err.rate_limited\": \"Too many attempts. Try again in 15 minutes.\",\n \"err.setup_locked\": \"Setup is already complete.\",\n \"err.bad_token\": \"Invalid setup token.\",\n \"err.weak_password\": \"Password must be at least 12 characters.\",\n \"err.invalid_email\": \"Enter a valid email address.\",\n \"err.setup_not_configured\": \"SETUP_TOKEN secret is not configured.\",\n \"setup.title\": \"Create administrator\",\n \"setup.hint\": \"One-time setup. This page locks permanently after the first account is created.\",\n \"setup.token\": \"Setup token\",\n \"setup.password\": \"Password (12+ characters)\",\n \"setup.submit\": \"Create account\",\n \"setup.done\": \"Account created. Redirecting…\",\n \"setup.locked\": \"Setup is complete and locked.\"\n}", "/js/locales/ar.json": "{\n \"tagline\": \"نحوّل الأفكار إلى واقع.\",\n \"nav.home\": \"الرئيسية\",\n \"nav.services\": \"الخدمات\",\n \"nav.contact\": \"تواصل معنا\",\n \"hero.title\": \"نحوّل الأفكار إلى واقع.\",\n \"hero.desc\": \"رؤيتك. خبرتنا. منصة واحدة.\",\n \"hero.cta1\": \"استكشف خدماتنا\",\n \"hero.cta2\": \"اطلب مشروعاً\",\n \"services.title\": \"خدماتنا\",\n \"services.explore\": \"استكشف الخدمة\",\n \"services.request\": \"اطلب الخدمة\",\n \"services.empty\": \"لا توجد خدمات متاحة حالياً.\",\n \"services.phase2\": \"صفحات الخدمات ونموذج الطلب تصل في المرحلة 2.\",\n \"contact.soon\": \"سيمكن تعديل بيانات التواصل من لوحة المسؤول.\",\n \"error.generic\": \"حدث خطأ ما. يرجى المحاولة مرة أخرى.\",\n \"admin.title\": \"المسؤول\",\n \"admin.login\": \"تسجيل دخول المسؤول\",\n \"admin.email\": \"البريد الإلكتروني\",\n \"admin.password\": \"كلمة المرور\",\n \"admin.signin\": \"تسجيل الدخول\",\n \"admin.logout\": \"تسجيل الخروج\",\n \"admin.welcome\": \"تم تسجيل الدخول\",\n \"admin.phase3\": \"لوحة التحكم تصل في المرحلة 3.\",\n \"err.invalid_credentials\": \"البريد الإلكتروني أو كلمة المرور غير صحيحة.\",\n \"err.rate_limited\": \"محاولات كثيرة. حاول بعد 15 دقيقة.\",\n \"err.setup_locked\": \"اكتمل الإعداد مسبقاً.\",\n \"err.bad_token\": \"رمز الإعداد غير صالح.\",\n \"err.weak_password\": \"يجب أن تتكون كلمة المرور من 12 حرفاً على الأقل.\",\n \"err.invalid_email\": \"أدخل بريداً إلكترونياً صالحاً.\",\n \"err.setup_not_configured\": \"لم يتم ضبط السر SETUP_TOKEN.\",\n \"setup.title\": \"إنشاء حساب المسؤول\",\n \"setup.hint\": \"إعداد لمرة واحدة. تُقفل هذه الصفحة نهائياً بعد إنشاء أول حساب.\",\n \"setup.token\": \"رمز الإعداد\",\n \"setup.password\": \"كلمة المرور (12+ حرفاً)\",\n \"setup.submit\": \"إنشاء الحساب\",\n \"setup.done\": \"تم إنشاء الحساب. جارٍ التحويل…\",\n \"setup.locked\": \"اكتمل الإعداد وتم القفل.\"\n}"};
const TYPES = { html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', json: 'application/json; charset=utf-8' };
const SEC = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data: https:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};

let ready = false;
async function ensureDb(env) {
  if (ready) return;
  const t = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='admin_users'").first();
  if (!t) {
    const stmts = SCHEMA_SQL.split(/;\s*\n/).map((s) => s.trim()).filter(Boolean);
    await env.DB.batch(stmts.map((s) => env.DB.prepare(s)));
  }
  ready = true;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    let path = url.pathname;
    if (path.startsWith('/api/')) {
      path = path.replace(/\/+$/, '');
      try {
        await ensureDb(env);
        const res = path.startsWith('/api/admin/') ? await adminRoutes(req, env, url, path) : await publicRoutes(req, env, url, path);
        return res ?? json({ error: 'not_found' }, 404);
      } catch (e) {
        if (e instanceof HttpError) return json({ error: e.code }, e.status);
        console.error(e);
        return json({ error: 'server_error' }, 500);
      }
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return new Response('Method not allowed', { status: 405 });
    if (path === '/') path = '/index.html';
    if (path === '/admin' || path === '/admin/') path = '/admin/index.html';
    const body = ASSETS[path];
    if (body === undefined) return new Response('Not found', { status: 404 });
    return new Response(req.method === 'HEAD' ? null : body, {
      headers: { 'Content-Type': TYPES[path.split('.').pop()] || 'text/plain', 'Cache-Control': 'no-cache', ...SEC },
    });
  },
};
