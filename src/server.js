"use strict";
/* لمة كافي — سيرفر المنصة المركزي
   Node.js بلا تبعيات + SQLite (node:sqlite). API + SSE للإشعارات الفورية. */
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "0.0.0.0";
const DB_PATH = process.env.DB_PATH || path.join(__dirname, "..", "data", "lamma.db");
const OWNER_USER = process.env.OWNER_USER || "owner";
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || "lamma-owner-2026";
const MANAGER_PASSWORD = process.env.MANAGER_PASSWORD || "lamma-manager-2026";
const TOKEN_TTL_MS = 1000 * 60 * 60 * 24 * 30;
const MAX_BODY = 12 * 1024 * 1024;

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT, role TEXT NOT NULL, username TEXT UNIQUE,
 phone TEXT UNIQUE, name TEXT NOT NULL, cafe_id TEXT, pass_hash TEXT, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cafes(
 id TEXT PRIMARY KEY, name TEXT NOT NULL, data TEXT NOT NULL, visible INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS configs(
 app TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL, updated_at INTEGER NOT NULL, updated_by INTEGER);
CREATE TABLE IF NOT EXISTS orders(
 id INTEGER PRIMARY KEY AUTOINCREMENT, cafe_id TEXT NOT NULL, customer_id INTEGER NOT NULL,
 data TEXT NOT NULL, status TEXT NOT NULL, total INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reservations(
 id INTEGER PRIMARY KEY AUTOINCREMENT, cafe_id TEXT NOT NULL, customer_id INTEGER NOT NULL,
 kind TEXT NOT NULL DEFAULT 'table', data TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
 id INTEGER PRIMARY KEY AUTOINCREMENT, cafe_id TEXT NOT NULL, customer_id INTEGER NOT NULL,
 sender_role TEXT NOT NULL, sender_id INTEGER NOT NULL, text TEXT NOT NULL DEFAULT '', image TEXT,
 created_at INTEGER NOT NULL, read_by_manager INTEGER NOT NULL DEFAULT 0, read_by_customer INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS notifications(
 id INTEGER PRIMARY KEY AUTOINCREMENT, audience TEXT NOT NULL, cafe_id TEXT, kind TEXT NOT NULL DEFAULT 'normal',
 title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '', options TEXT, created_by INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS notification_answers(
 notification_id INTEGER NOT NULL, user_id INTEGER NOT NULL, answer TEXT NOT NULL, created_at INTEGER NOT NULL,
 PRIMARY KEY(notification_id,user_id));
CREATE TABLE IF NOT EXISTS memories(
 id INTEGER PRIMARY KEY AUTOINCREMENT, cafe_id TEXT NOT NULL, author_role TEXT NOT NULL, author_id INTEGER,
 text TEXT NOT NULL DEFAULT '', image TEXT, views INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS memory_likes(
 memory_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(memory_id,user_id));
CREATE TABLE IF NOT EXISTS complaints(
 id INTEGER PRIMARY KEY AUTOINCREMENT, cafe_id TEXT NOT NULL, customer_id INTEGER NOT NULL,
 text TEXT NOT NULL, category TEXT, status TEXT NOT NULL DEFAULT 'جديدة', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, role TEXT, type TEXT NOT NULL, cafe_id TEXT, data TEXT, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS realtime_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, audience TEXT NOT NULL, cafe_id TEXT,
 customer_id INTEGER, title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '', data TEXT, created_at INTEGER NOT NULL);
`);

const now = () => Date.now();
const sha = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
function hashPass(pass) {
  const salt = crypto.randomBytes(16).toString("hex");
  return salt + ":" + crypto.scryptSync(String(pass), salt, 64).toString("hex");
}
function verifyPass(pass, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, hash] = stored.split(":");
  const got = crypto.scryptSync(String(pass), salt, 64);
  return crypto.timingSafeEqual(got, Buffer.from(hash, "hex"));
}
function seed() {
  const upsertUser = db.prepare(`INSERT INTO users(role,username,name,cafe_id,pass_hash,created_at)
    VALUES(?,?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET pass_hash=excluded.pass_hash,cafe_id=excluded.cafe_id`);
  upsertUser.run("owner", OWNER_USER, "مالك منصة لمة كافي", null, hashPass(OWNER_PASSWORD), now());
  const cafes = [
    ["yasmin", "كافتريا الياسمين"], ["nakhla", "كافتريا النخلة"],
    ["bahar", "كافتريا البحر"], ["qamar", "كافتريا القمر"]];
  const insCafe = db.prepare(`INSERT INTO cafes(id,name,data,visible,updated_at) VALUES(?,?,?,1,?)
    ON CONFLICT(id) DO NOTHING`);
  for (const [id, name] of cafes) {
    insCafe.run(id, name, JSON.stringify({ id, name }), now());
    upsertUser.run("manager", "manager-" + id, "إدارة " + name, id, hashPass(MANAGER_PASSWORD), now());
  }
  const insCfg = db.prepare(`INSERT INTO configs(app,version,data,updated_at) VALUES(?,0,'{}',?)
    ON CONFLICT(app) DO NOTHING`);
  insCfg.run("customer", now()); insCfg.run("management", now());
}
seed();

/* ---------- إشعارات فورية SSE ---------- */
const sseClients = new Set();
function eventVisibleTo(ev, user) {
  if (!user) return false;
  if (user.role === "owner") return true;
  if (ev.audience === "all") return true;
  if (ev.audience === user.role) {
    if (user.role === "manager") return !ev.cafe_id || ev.cafe_id === user.cafe_id;
    if (user.role === "customer") return !ev.customer_id || ev.customer_id === user.id;
    return true;
  }
  if (ev.audience === "cafe" && user.role === "manager") return ev.cafe_id === user.cafe_id;
  if (ev.audience === "customer" && user.role === "customer") return ev.customer_id === user.id;
  return false;
}
function emit(type, audience, opts = {}) {
  const ev = { type, audience, cafe_id: opts.cafeId || null, customer_id: opts.customerId || null,
    title: opts.title || "لمة كافي", body: opts.body || "", data: opts.data || {}, created_at: now() };
  const info = db.prepare(`INSERT INTO realtime_events(type,audience,cafe_id,customer_id,title,body,data,created_at)
    VALUES(?,?,?,?,?,?,?,?)`).run(ev.type, ev.audience, ev.cafe_id, ev.customer_id, ev.title, ev.body,
    JSON.stringify(ev.data), ev.created_at);
  ev.id = Number(info.lastInsertRowid);
  const payload = `id: ${ev.id}\nevent: lamma\ndata: ${JSON.stringify(ev)}\n\n`;
  for (const client of sseClients) {
    if (eventVisibleTo(ev, client.user)) { try { client.res.write(payload); } catch (_) {} }
  }
  return ev;
}

/* ---------- HTTP helpers ---------- */
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Authorization,Content-Type",
    "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
    "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" });
  res.end(body);
}
const fail = (res, status, msg) => send(res, status, { ok: false, error: msg });
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", (c) => { size += c.length; if (size > MAX_BODY) { reject(new Error("too_large")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))); }
      catch (_) { reject(new Error("bad_json")); }
    });
    req.on("error", reject);
  });
}
function authUser(req, url) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : (url && url.searchParams.get("token")) || "";
  if (!token) return null;
  const row = db.prepare(`SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
    WHERE s.token_hash=? AND s.expires_at>?`).get(sha(token), now());
  return row || null;
}
function issueToken(user) {
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)")
    .run(sha(token), user.id, now() + TOKEN_TTL_MS);
  return token;
}
const publicUser = (u) => ({ id: u.id, role: u.role, name: u.name, phone: u.phone || null,
  username: u.username || null, cafeId: u.cafe_id || null });
const parse = (s, d) => { try { return JSON.parse(s); } catch (_) { return d; } };
const rate = new Map();
function rateLimited(req) {
  const key = req.socket.remoteAddress || "?";
  const t = now(); const arr = (rate.get(key) || []).filter((x) => t - x < 60000);
  arr.push(t); rate.set(key, arr);
  return arr.length > 600;
}

function orderRow(r) { return { id: r.id, cafeId: r.cafe_id, customerId: r.customer_id,
  customerName: r.customer_name || "", status: r.status, total: r.total,
  data: parse(r.data, {}), createdAt: r.created_at, updatedAt: r.updated_at }; }
function resRow(r) { return { id: r.id, cafeId: r.cafe_id, customerId: r.customer_id,
  customerName: r.customer_name || "", kind: r.kind, status: r.status,
  data: parse(r.data, {}), createdAt: r.created_at, updatedAt: r.updated_at }; }

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const p = url.pathname.replace(/\/+$/, "") || "/";
  if (req.method === "OPTIONS") return send(res, 204, {});
  if (rateLimited(req)) return fail(res, 429, "طلبات كثيرة، جرّب بعد شوي");
  try {
    if (p === "/" || p === "/health") {
      return send(res, 200, { ok: true, service: "lamma-cafe-server", version: "1.0.0",
        time: new Date().toISOString(), realtime: "sse", clients: sseClients.size });
    }
    const body = ["POST", "PUT", "PATCH"].includes(req.method) ? await readBody(req) : {};
    const user = authUser(req, url);
    const need = (roles) => {
      if (!user) { fail(res, 401, "سجّل دخول أولاً"); return false; }
      if (roles && !roles.includes(user.role)) { fail(res, 403, "ما عندك صلاحية لهالعملية"); return false; }
      return true;
    };

    /* ---------- مصادقة وأدوار ---------- */
    if (p === "/api/auth/login" && req.method === "POST") {
      const u = db.prepare("SELECT * FROM users WHERE username=?").get(String(body.username || ""));
      if (!u || !verifyPass(body.password || "", u.pass_hash)) return fail(res, 401, "اسم المستخدم أو كلمة السر غلط");
      return send(res, 200, { ok: true, token: issueToken(u), user: publicUser(u) });
    }
    if (p === "/api/auth/customer" && req.method === "POST") {
      const phone = String(body.phone || "").replace(/[^\d+]/g, "");
      const name = String(body.name || "").trim();
      if (!/^09\d{8}$/.test(phone.replace(/^\+?963/, "0"))) return fail(res, 400, "رقم جوال سوري غير صحيح");
      if (name.split(/\s+/).length < 2 || /زبون|ضيف|مجهول|تجربة|أبو فلان/.test(name))
        return fail(res, 400, "الاسم الحقيقي الكامل مطلوب");
      let u = db.prepare("SELECT * FROM users WHERE phone=?").get(phone);
      if (!u) {
        const info = db.prepare("INSERT INTO users(role,phone,name,created_at) VALUES('customer',?,?,?)")
          .run(phone, name, now());
        u = db.prepare("SELECT * FROM users WHERE id=?").get(Number(info.lastInsertRowid));
        emit("customer_registered", "owner", { title: "زبون جديد 🎉", body: name + " سجّل بلّمة كافي" });
      } else if (u.name !== name) {
        return fail(res, 409, "هالرقم مسجل باسم تاني، تأكد من اسمك الحقيقي");
      }
      return send(res, 200, { ok: true, token: issueToken(u), user: publicUser(u),
        note: "تحقق الجوال بـSMS يُربط بمزود رسائل في الإنتاج" });
    }
    if (p === "/api/me") { if (!need()) return; return send(res, 200, { ok: true, user: publicUser(user) }); }

    /* ---------- إعدادات المالك ---------- */
    let m = p.match(/^\/api\/config\/(customer|management)$/);
    if (m && req.method === "GET") {
      const row = db.prepare("SELECT * FROM configs WHERE app=?").get(m[1]);
      return send(res, 200, { ok: true, app: m[1], version: row.version,
        config: parse(row.data, {}), updatedAt: row.updated_at });
    }
    if (m && (req.method === "PUT" || req.method === "POST")) {
      if (!need(["owner"])) return;
      const cfg = body.config && typeof body.config === "object" ? body.config : body;
      const cur = db.prepare("SELECT version FROM configs WHERE app=?").get(m[1]);
      const version = cur.version + 1;
      db.prepare("UPDATE configs SET version=?,data=?,updated_at=?,updated_by=? WHERE app=?")
        .run(version, JSON.stringify(cfg), now(), user.id, m[1]);
      emit("config_updated", m[1] === "customer" ? "customer" : "manager",
        { title: "تحديث جديد من مالك المنصة ✨", body: "اننشرت إعدادات جديدة، التطبيق عم يتحدث هلق",
          data: { app: m[1], version } });
      return send(res, 200, { ok: true, app: m[1], version, publishedAt: now() });
    }

    /* ---------- كافتريات ---------- */
    if (p === "/api/cafes" && req.method === "GET") {
      const rows = db.prepare("SELECT * FROM cafes ORDER BY name").all();
      return send(res, 200, { ok: true, cafes: rows.map((r) =>
        ({ id: r.id, name: r.name, visible: !!r.visible, data: parse(r.data, {}) })) });
    }
    if (p === "/api/cafes" && req.method === "POST") {
      if (!need(["owner"])) return;
      const id = String(body.id || "").trim().toLowerCase().replace(/[^a-z0-9-]/g, "");
      if (!id || !body.name) return fail(res, 400, "معرّف واسم الكافتريا مطلوبان");
      db.prepare(`INSERT INTO cafes(id,name,data,visible,updated_at) VALUES(?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data,visible=excluded.visible,updated_at=excluded.updated_at`)
        .run(id, String(body.name), JSON.stringify(body.data || body), body.visible === false ? 0 : 1, now());
      emit("cafes_updated", "all", { title: "تحديث الكافتريات ☕", body: String(body.name), cafeId: id });
      return send(res, 200, { ok: true, id });
    }

    /* ---------- طلبات ---------- */
    if (p === "/api/orders" && req.method === "POST") {
      if (!need(["customer"])) return;
      if (!body.cafeId) return fail(res, 400, "اختر الكافتريا");
      const info = db.prepare(`INSERT INTO orders(cafe_id,customer_id,data,status,total,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?)`).run(String(body.cafeId), user.id, JSON.stringify(body.data || body),
        String(body.status || "جديد"), Number(body.total || (body.data && body.data.total) || 0), now(), now());
      const id = Number(info.lastInsertRowid);
      emit("order_new", "manager", { cafeId: String(body.cafeId),
        title: "طلب جديد 🧾", body: user.name + " طلب من كافتريتك", data: { orderId: id } });
      emit("order_new", "owner", { cafeId: String(body.cafeId),
        title: "طلب جديد بالمنصة 🧾", body: user.name, data: { orderId: id } });
      return send(res, 201, { ok: true, id });
    }
    if (p === "/api/orders" && req.method === "GET") {
      if (!need()) return;
      let rows;
      const base = `SELECT o.*,u.name customer_name FROM orders o JOIN users u ON u.id=o.customer_id`;
      if (user.role === "owner") rows = db.prepare(base + " ORDER BY o.id DESC LIMIT 200").all();
      else if (user.role === "manager") rows = db.prepare(base + " WHERE o.cafe_id=? ORDER BY o.id DESC LIMIT 200").all(user.cafe_id);
      else rows = db.prepare(base + " WHERE o.customer_id=? ORDER BY o.id DESC LIMIT 200").all(user.id);
      return send(res, 200, { ok: true, orders: rows.map(orderRow) });
    }
    m = p.match(/^\/api\/orders\/(\d+)$/);
    if (m && req.method === "PATCH") {
      if (!need(["manager", "owner"])) return;
      const row = db.prepare("SELECT * FROM orders WHERE id=?").get(Number(m[1]));
      if (!row) return fail(res, 404, "الطلب مو موجود");
      if (user.role === "manager" && row.cafe_id !== user.cafe_id) return fail(res, 403, "طلب كافتريا تانية");
      const status = String(body.status || row.status);
      db.prepare("UPDATE orders SET status=?,updated_at=? WHERE id=?").run(status, now(), row.id);
      const closed = /تسكير|مسكّر|مدفوع/.test(status);
      emit(closed ? "bill_closed" : "order_status", "customer", { cafeId: row.cafe_id, customerId: row.customer_id,
        title: closed ? "تسكّر حسابك 🧾 قيّم قعدتك ⭐" : "تحديث طلبك 🧾",
        body: closed ? "شكراً لزيارتك، كيف كانت تجربتك؟ قيّمها الآن" : "صارت حالة طلبك: " + status,
        data: { orderId: row.id, status, rate: closed } });
      return send(res, 200, { ok: true, id: row.id, status });
    }

    /* ---------- حجوزات ومناسبات ---------- */
    if (p === "/api/reservations" && req.method === "POST") {
      if (!need(["customer"])) return;
      if (!body.cafeId) return fail(res, 400, "اختر الكافتريا");
      const info = db.prepare(`INSERT INTO reservations(cafe_id,customer_id,kind,data,status,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?)`).run(String(body.cafeId), user.id, String(body.kind || "table"),
        JSON.stringify(body.data || body), String(body.status || "بانتظار التأكيد"), now(), now());
      const id = Number(info.lastInsertRowid);
      emit("reservation_new", "manager", { cafeId: String(body.cafeId),
        title: body.kind === "occasion" ? "حجز مناسبة جديد 🎂" : "حجز جديد 📅",
        body: user.name + " حجز عندك", data: { reservationId: id, kind: body.kind || "table" } });
      return send(res, 201, { ok: true, id });
    }
    if (p === "/api/reservations" && req.method === "GET") {
      if (!need()) return;
      const base = `SELECT r.*,u.name customer_name FROM reservations r JOIN users u ON u.id=r.customer_id`;
      let rows;
      if (user.role === "owner") rows = db.prepare(base + " ORDER BY r.id DESC LIMIT 200").all();
      else if (user.role === "manager") rows = db.prepare(base + " WHERE r.cafe_id=? ORDER BY r.id DESC LIMIT 200").all(user.cafe_id);
      else rows = db.prepare(base + " WHERE r.customer_id=? ORDER BY r.id DESC LIMIT 200").all(user.id);
      return send(res, 200, { ok: true, reservations: rows.map(resRow) });
    }
    m = p.match(/^\/api\/reservations\/(\d+)$/);
    if (m && req.method === "PATCH") {
      if (!need(["manager", "owner", "customer"])) return;
      const row = db.prepare("SELECT * FROM reservations WHERE id=?").get(Number(m[1]));
      if (!row) return fail(res, 404, "الحجز مو موجود");
      if (user.role === "manager" && row.cafe_id !== user.cafe_id) return fail(res, 403, "حجز كافتريا تانية");
      if (user.role === "customer" && row.customer_id !== user.id) return fail(res, 403, "مو حجزك");
      const status = String(body.status || row.status);
      db.prepare("UPDATE reservations SET status=?,updated_at=? WHERE id=?").run(status, now(), row.id);
      emit("reservation_status", "customer", { cafeId: row.cafe_id, customerId: row.customer_id,
        title: "تحديث حجزك 📅", body: "صارت حالة حجزك: " + status, data: { reservationId: row.id, status } });
      return send(res, 200, { ok: true, id: row.id, status });
    }

    /* ---------- محادثات ---------- */
    if (p === "/api/chats" && req.method === "GET") {
      if (!need()) return;
      let rows;
      if (user.role === "customer")
        rows = db.prepare("SELECT * FROM messages WHERE customer_id=? ORDER BY id DESC LIMIT 500").all(user.id);
      else if (user.role === "manager")
        rows = db.prepare("SELECT * FROM messages WHERE cafe_id=? ORDER BY id DESC LIMIT 500").all(user.cafe_id);
      else rows = db.prepare("SELECT * FROM messages ORDER BY id DESC LIMIT 500").all();
      const names = {};
      for (const u of db.prepare("SELECT id,name FROM users").all()) names[u.id] = u.name;
      return send(res, 200, { ok: true, messages: rows.reverse().map((r) => ({
        id: r.id, cafeId: r.cafe_id, customerId: r.customer_id, customerName: names[r.customer_id] || "",
        senderRole: r.sender_role, text: r.text, image: r.image, createdAt: r.created_at })) });
    }
    if (p === "/api/chats" && req.method === "POST") {
      if (!need(["customer", "manager"])) return;
      const cafeId = user.role === "manager" ? user.cafe_id : String(body.cafeId || "");
      const customerId = user.role === "manager" ? Number(body.customerId) : user.id;
      if (!cafeId || !customerId || (!body.text && !body.image)) return fail(res, 400, "الرسالة ناقصة");
      const info = db.prepare(`INSERT INTO messages(cafe_id,customer_id,sender_role,sender_id,text,image,created_at)
        VALUES(?,?,?,?,?,?,?)`).run(cafeId, customerId, user.role, user.id,
        String(body.text || ""), body.image || null, now());
      const id = Number(info.lastInsertRowid);
      if (user.role === "customer")
        emit("chat_message", "manager", { cafeId, title: "رسالة جديدة 💬",
          body: user.name + ": " + String(body.text || "صورة").slice(0, 80), data: { messageId: id, customerId } });
      else
        emit("chat_message", "customer", { cafeId, customerId, title: "رد من إدارة الكافتريا 💬",
          body: String(body.text || "صورة").slice(0, 80), data: { messageId: id, cafeId } });
      return send(res, 201, { ok: true, id });
    }

    /* ---------- إشعارات مالك وتصويت ---------- */
    if (p === "/api/notifications" && req.method === "POST") {
      if (!need(["owner"])) return;
      const audience = ["customer", "manager", "all"].includes(body.audience) ? body.audience : "customer";
      const info = db.prepare(`INSERT INTO notifications(audience,cafe_id,kind,title,body,options,created_by,created_at)
        VALUES(?,?,?,?,?,?,?,?)`).run(audience, body.cafeId || null, String(body.kind || "normal"),
        String(body.title || "إشعار من لمة كافي"), String(body.body || ""),
        body.options ? JSON.stringify(body.options) : null, user.id, now());
      const id = Number(info.lastInsertRowid);
      emit("owner_notification", audience, { cafeId: body.cafeId || null,
        title: String(body.title || "إشعار من لمة كافي 🔔"), body: String(body.body || ""),
        data: { notificationId: id, kind: body.kind || "normal" } });
      return send(res, 201, { ok: true, id });
    }
    if (p === "/api/notifications" && req.method === "GET") {
      if (!need()) return;
      const rows = user.role === "owner"
        ? db.prepare("SELECT * FROM notifications ORDER BY id DESC LIMIT 100").all()
        : db.prepare(`SELECT * FROM notifications WHERE audience IN ('all',?)
            AND (cafe_id IS NULL OR cafe_id=?) ORDER BY id DESC LIMIT 100`)
            .all(user.role, user.cafe_id || "");
      return send(res, 200, { ok: true, notifications: rows.map((r) => {
        const answers = db.prepare("SELECT answer,COUNT(*) c FROM notification_answers WHERE notification_id=? GROUP BY answer").all(r.id);
        const mine = db.prepare("SELECT answer FROM notification_answers WHERE notification_id=? AND user_id=?").get(r.id, user.id);
        return { id: r.id, audience: r.audience, cafeId: r.cafe_id, kind: r.kind, title: r.title,
          body: r.body, options: parse(r.options, null), createdAt: r.created_at,
          results: Object.fromEntries(answers.map((a) => [a.answer, a.c])), myAnswer: mine ? mine.answer : null };
      }) });
    }
    m = p.match(/^\/api\/notifications\/(\d+)\/answer$/);
    if (m && req.method === "POST") {
      if (!need()) return;
      db.prepare(`INSERT INTO notification_answers(notification_id,user_id,answer,created_at) VALUES(?,?,?,?)
        ON CONFLICT(notification_id,user_id) DO UPDATE SET answer=excluded.answer`)
        .run(Number(m[1]), user.id, String(body.answer || ""), now());
      emit("poll_answer", "owner", { title: "جواب/تصويت جديد 🗳️",
        body: user.name + ": " + String(body.answer || ""), data: { notificationId: Number(m[1]) } });
      return send(res, 200, { ok: true });
    }

    /* ---------- ذكريات ---------- */
    if (p === "/api/memories" && req.method === "GET") {
      const cafeId = url.searchParams.get("cafeId");
      const rows = cafeId
        ? db.prepare("SELECT * FROM memories WHERE cafe_id=? ORDER BY id DESC LIMIT 100").all(cafeId)
        : db.prepare("SELECT * FROM memories ORDER BY id DESC LIMIT 100").all();
      return send(res, 200, { ok: true, memories: rows.map((r) => ({
        id: r.id, cafeId: r.cafe_id, authorRole: r.author_role, text: r.text, image: r.image,
        views: r.views, createdAt: r.created_at,
        likes: db.prepare("SELECT COUNT(*) c FROM memory_likes WHERE memory_id=?").get(r.id).c })) });
    }
    if (p === "/api/memories" && req.method === "POST") {
      if (!need(["manager", "owner"])) return;
      const cafeId = user.role === "manager" ? user.cafe_id : String(body.cafeId || "yasmin");
      const info = db.prepare(`INSERT INTO memories(cafe_id,author_role,author_id,text,image,created_at)
        VALUES(?,?,?,?,?,?)`).run(cafeId, user.role, user.id, String(body.text || ""), body.image || null, now());
      const id = Number(info.lastInsertRowid);
      emit("memory_new", "customer", { cafeId, title: "ذكرى جديدة 📸",
        body: String(body.text || "").slice(0, 80), data: { memoryId: id, cafeId } });
      return send(res, 201, { ok: true, id });
    }
    m = p.match(/^\/api\/memories\/(\d+)\/like$/);
    if (m && req.method === "POST") {
      if (!need(["customer"])) return;
      const id = Number(m[1]);
      const existing = db.prepare("SELECT 1 FROM memory_likes WHERE memory_id=? AND user_id=?").get(id, user.id);
      if (existing) db.prepare("DELETE FROM memory_likes WHERE memory_id=? AND user_id=?").run(id, user.id);
      else db.prepare("INSERT INTO memory_likes(memory_id,user_id) VALUES(?,?)").run(id, user.id);
      const likes = db.prepare("SELECT COUNT(*) c FROM memory_likes WHERE memory_id=?").get(id).c;
      return send(res, 200, { ok: true, liked: !existing, likes });
    }

    /* ---------- شكاوى سرية ---------- */
    if (p === "/api/complaints" && req.method === "POST") {
      if (!need(["customer"])) return;
      if (!body.cafeId || !body.text) return fail(res, 400, "الشكوى ناقصة");
      const info = db.prepare(`INSERT INTO complaints(cafe_id,customer_id,text,category,created_at,updated_at)
        VALUES(?,?,?,?,?,?)`).run(String(body.cafeId), user.id, String(body.text),
        body.category || null, now(), now());
      const id = Number(info.lastInsertRowid);
      emit("complaint_new", "manager", { cafeId: String(body.cafeId),
        title: "شكوى سرية جديدة 🤫", body: "وصلت شكوى سرية، راجعها من التطبيق", data: { complaintId: id } });
      emit("complaint_new", "owner", { cafeId: String(body.cafeId),
        title: "شكوى سرية جديدة 🤫", body: "وصلت شكوى سرية للمنصة", data: { complaintId: id } });
      return send(res, 201, { ok: true, id, tracking: "LC-C-" + id });
    }
    if (p === "/api/complaints" && req.method === "GET") {
      if (!need()) return;
      let rows;
      if (user.role === "owner") rows = db.prepare("SELECT * FROM complaints ORDER BY id DESC LIMIT 200").all();
      else if (user.role === "manager") rows = db.prepare("SELECT * FROM complaints WHERE cafe_id=? ORDER BY id DESC LIMIT 200").all(user.cafe_id);
      else rows = db.prepare("SELECT * FROM complaints WHERE customer_id=? ORDER BY id DESC LIMIT 200").all(user.id);
      return send(res, 200, { ok: true, complaints: rows.map((r) => ({
        id: r.id, cafeId: r.cafe_id, customerId: r.customer_id, text: r.text,
        category: r.category, status: r.status, createdAt: r.created_at })) });
    }
    m = p.match(/^\/api\/complaints\/(\d+)$/);
    if (m && req.method === "PATCH") {
      if (!need(["manager", "owner"])) return;
      const row = db.prepare("SELECT * FROM complaints WHERE id=?").get(Number(m[1]));
      if (!row) return fail(res, 404, "الشكوى مو موجودة");
      if (user.role === "manager" && row.cafe_id !== user.cafe_id) return fail(res, 403, "شكوى كافتريا تانية");
      db.prepare("UPDATE complaints SET status=?,updated_at=? WHERE id=?")
        .run(String(body.status || row.status), now(), row.id);
      emit("complaint_status", "customer", { cafeId: row.cafe_id, customerId: row.customer_id,
        title: "تحديث شكواك السرية 🤫", body: "صارت حالتها: " + String(body.status || row.status),
        data: { complaintId: row.id } });
      return send(res, 200, { ok: true });
    }

    /* ---------- طاولة فضيت / تسكير حساب (أحداث فورية) ---------- */
    if (p === "/api/tables/free" && req.method === "POST") {
      if (!need(["manager", "owner"])) return;
      const cafeId = user.role === "manager" ? user.cafe_id : String(body.cafeId || "");
      emit("table_free", "customer", { cafeId, customerId: body.customerId ? Number(body.customerId) : null,
        title: "فضيت طاولة 🪑", body: String(body.text || "في طاولة فاضية هلق، بدك تنتقل إلها؟"),
        data: { cafeId, table: body.table || null } });
      return send(res, 200, { ok: true });
    }

    /* ---------- إحصائيات ---------- */
    if (p === "/api/events" && req.method === "POST") {
      if (!need()) return;
      db.prepare("INSERT INTO events(user_id,role,type,cafe_id,data,created_at) VALUES(?,?,?,?,?,?)")
        .run(user.id, user.role, String(body.type || "event"), body.cafeId || user.cafe_id || null,
          JSON.stringify(body.data || {}), now());
      return send(res, 201, { ok: true });
    }
    if (p === "/api/stats" && req.method === "GET") {
      if (!need(["owner", "manager"])) return;
      const cafeFilter = user.role === "manager" ? " WHERE cafe_id=?" : "";
      const args = user.role === "manager" ? [user.cafe_id] : [];
      const count = (table) => db.prepare(`SELECT COUNT(*) c FROM ${table}${cafeFilter}`).get(...args).c;
      const revenue = db.prepare(`SELECT COALESCE(SUM(total),0) s FROM orders${cafeFilter}`).get(...args).s;
      const downloads = db.prepare("SELECT COUNT(*) c FROM events WHERE type IN ('app_download_first_open','app_open')").get().c;
      const customers = db.prepare("SELECT COUNT(*) c FROM users WHERE role='customer'").get().c;
      return send(res, 200, { ok: true, stats: {
        orders: count("orders"), reservations: count("reservations"),
        complaints: count("complaints"), memories: count("memories"),
        revenue, customers, appOpens: downloads,
        configVersions: Object.fromEntries(db.prepare("SELECT app,version FROM configs").all().map((r) => [r.app, r.version])) } });
    }

    /* ---------- مزامنة + أحداث فورية ---------- */
    if (p === "/api/sync" && req.method === "GET") {
      if (!need()) return;
      const since = Number(url.searchParams.get("since") || 0);
      const rows = db.prepare("SELECT * FROM realtime_events WHERE id>? ORDER BY id ASC LIMIT 100").all(since);
      const events = rows.filter((r) => eventVisibleTo(r, user)).map((r) => ({
        id: r.id, type: r.type, audience: r.audience, cafe_id: r.cafe_id,
        customer_id: r.customer_id, title: r.title, body: r.body,
        data: parse(r.data, {}), created_at: r.created_at }));
      const last = db.prepare("SELECT COALESCE(MAX(id),0) m FROM realtime_events").get().m;
      return send(res, 200, { ok: true, events, lastEventId: last,
        configVersions: Object.fromEntries(db.prepare("SELECT app,version FROM configs").all().map((r) => [r.app, r.version])) });
    }
    if (p === "/api/events/stream" && req.method === "GET") {
      if (!need()) return;
      res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache", Connection: "keep-alive",
        "Access-Control-Allow-Origin": "*", "X-Accel-Buffering": "no" });
      res.write(`event: ready\ndata: ${JSON.stringify({ ok: true, role: user.role })}\n\n`);
      const client = { res, user };
      sseClients.add(client);
      const ping = setInterval(() => { try { res.write(": ping\n\n"); } catch (_) {} }, 25000);
      req.on("close", () => { clearInterval(ping); sseClients.delete(client); });
      return;
    }

    return fail(res, 404, "المسار مو موجود");
  } catch (e) {
    if (e.message === "bad_json") return fail(res, 400, "JSON غير صحيح");
    if (e.message === "too_large") return fail(res, 413, "الحزمة كبيرة كتير");
    console.error(e);
    return fail(res, 500, "خطأ بالسيرفر");
  }
});

if (require.main === module) {
  server.listen(PORT, HOST, () => console.log(`lamma-cafe-server listening on http://${HOST}:${PORT} db=${DB_PATH}`));
}
module.exports = { server, db, emit };
