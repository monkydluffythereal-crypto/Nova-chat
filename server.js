const express = require("express");
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { WebSocketServer } = require("ws");

const PORT = process.env.PORT || 3000;
const ADMIN = (process.env.ADMIN_USER || "Owen").toLowerCase();
const DATA_FILE = path.join(__dirname, "data.json");
const MAX_TEXT = 500;
const HISTORY_LIMIT = 100;
const MAX_STORED = 5000;

let db = { users: {}, messages: [], reports: [], blocks: {}, bans: {}, mutes: {} };
try { db = { ...db, ...JSON.parse(fs.readFileSync(DATA_FILE, "utf8")) }; } catch {}

function save() {
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
}

function isAdmin(name) {
  return typeof name === "string" && name.toLowerCase() === ADMIN;
}

function isBanned(name) {
  return !!db.bans[name.toLowerCase()];
}

// Returns the time a mute ends, or 0 if the user isn't muted.
function muteUntil(name) {
  const key = name.toLowerCase();
  const until = db.mutes[key];
  if (!until) return 0;
  if (until <= Date.now()) {
    delete db.mutes[key];
    save();
    return 0;
  }
  return until;
}

function displayName(key) {
  return (db.users[key] && db.users[key].name) || key;
}

const sessions = new Map();   // token -> username
const sockets = new Map();    // username -> Set of websockets
const attempts = new Map();   // key -> timestamps

function rateOk(key, max, windowMs) {
  const now = Date.now();
  const list = (attempts.get(key) || []).filter(t => now - t < windowMs);
  const ok = list.length < max;
  if (ok) list.push(now);
  attempts.set(key, list);
  return ok;
}

function hashPassword(pw, salt) {
  return new Promise((resolve, reject) =>
    crypto.scrypt(pw, salt, 64, (err, key) => (err ? reject(err) : resolve(key.toString("hex")))));
}

function issueToken(name) {
  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, name);
  return { token, username: name };
}

const USERNAME_RE = /^[A-Za-z0-9_]{3,20}$/;
const app = express();
app.use(express.json({ limit: "4kb" }));
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.use(express.static(path.join(__dirname, "public")));

app.post("/api/signup", async (req, res) => {
  if (!rateOk("signup:" + req.ip, 5, 60000)) return res.status(429).json({ error: "Too many tries. Wait a minute." });
  const { username, password } = req.body || {};
  if (typeof username !== "string" || !USERNAME_RE.test(username)) return res.status(400).json({ error: "Invalid username." });
  if (typeof password !== "string" || password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters." });
  const key = username.toLowerCase();
  if (db.users[key]) return res.status(409).json({ error: "Username taken." });
  if (isBanned(username)) return res.status(403).json({ error: "This username can't be used." });
  const salt = crypto.randomBytes(16).toString("hex");
  db.users[key] = { name: username, salt, hash: await hashPassword(password, salt) };
  save();
  res.json(issueToken(username));
});

app.post("/api/login", async (req, res) => {
  if (!rateOk("login:" + req.ip, 10, 60000)) return res.status(429).json({ error: "Too many tries. Wait a minute." });
  const { username, password } = req.body || {};
  const user = typeof username === "string" ? db.users[username.toLowerCase()] : null;
  if (!user || typeof password !== "string") return res.status(401).json({ error: "Wrong username or password." });
  const hash = await hashPassword(password, user.salt);
  const same = crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(user.hash, "hex"));
  if (!same) return res.status(401).json({ error: "Wrong username or password." });
  if (isBanned(user.name)) return res.status(403).json({ error: "This account has been banned." });
  res.json(issueToken(user.name));
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws" });

function send(ws, obj) {
  if (ws.readyState === 1) ws.send(JSON.stringify(obj));
}

function sendTo(name, obj) {
  (sockets.get(name) || new Set()).forEach(ws => send(ws, obj));
}

function adminPayload() {
  const mutes = [];
  Object.keys(db.mutes).forEach(key => {
    const until = muteUntil(key);
    if (until) mutes.push({ name: displayName(key), until });
  });
  return {
    type: "admin",
    reports: db.reports,
    bans: Object.keys(db.bans).map(displayName),
    mutes,
  };
}

function sendAdmins() {
  const payload = adminPayload();
  wss.clients.forEach(c => {
    if (isAdmin(c.user)) send(c, payload);
  });
}

function kick(name) {
  const key = name.toLowerCase();
  for (const [token, user] of sessions) {
    if (user.toLowerCase() === key) sessions.delete(token);
  }
  for (const [user, set] of sockets) {
    if (user.toLowerCase() !== key) continue;
    set.forEach(ws => ws.close(4003, "Banned"));
  }
}

function isBlocked(a, b) {
  return (db.blocks[a] || []).includes(b) || (db.blocks[b] || []).includes(a);
}

function visibleHistory(me) {
  return db.messages
    .filter(m => m.type === "global" || (m.type === "dm" && (m.from === me || m.to === me)))
    .slice(-HISTORY_LIMIT);
}

function storeMessage(entry) {
  db.messages.push(entry);
  if (db.messages.length > MAX_STORED) db.messages = db.messages.slice(-MAX_STORED);
  save();
}

wss.on("connection", (ws, req) => {
  const token = new URL(req.url, "http://localhost").searchParams.get("token");
  const me = sessions.get(token);
  if (!me) return ws.close(4001, "Not signed in");
  if (isBanned(me)) return ws.close(4003, "Banned");

  ws.user = me;
  if (!sockets.has(me)) sockets.set(me, new Set());
  sockets.get(me).add(ws);
  send(ws, { type: "history", messages: visibleHistory(me), admin: isAdmin(me) });
  if (isAdmin(me)) send(ws, adminPayload());

  ws.on("message", (raw) => {
    if (!rateOk("msg:" + me, 20, 10000)) return send(ws, { type: "error", error: "You're sending too fast." });
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return send(ws, { type: "error", error: "Bad message." }); }
    handle(ws, me, msg);
  });

  ws.on("close", () => {
    const set = sockets.get(me);
    if (set) {
      set.delete(ws);
      if (set.size === 0) sockets.delete(me);
    }
  });
});

function handle(ws, me, msg) {
  if (msg.type === "global" || msg.type === "dm") {
    const text = typeof msg.text === "string" ? msg.text.trim() : "";
    if (!text || text.length > MAX_TEXT) {
      return send(ws, { type: "error", error: `Messages must be 1 to ${MAX_TEXT} characters.` });
    }
    const until = muteUntil(me);
    if (until) {
      return send(ws, { type: "error", error: `You're muted until ${new Date(until).toLocaleString()}.` });
    }
    const entry = { id: crypto.randomUUID(), type: msg.type, from: me, text, time: Date.now() };

    if (msg.type === "global") {
      storeMessage(entry);
      wss.clients.forEach(c => send(c, { type: "message", message: entry }));
      return;
    }

    const target = typeof msg.to === "string" ? db.users[msg.to.toLowerCase()] : null;
    if (!target) return send(ws, { type: "error", error: "No such user." });
    if (target.name === me) return send(ws, { type: "error", error: "You can't message yourself." });
    if (isBlocked(me, target.name)) return send(ws, { type: "error", error: "You can't message this user." });

    entry.to = target.name;
    storeMessage(entry);
    sendTo(target.name, { type: "message", message: entry });
    sendTo(me, { type: "message", message: entry });
  } else if (msg.type === "block") {
    const target = typeof msg.user === "string" ? db.users[msg.user.toLowerCase()] : null;
    if (!target) return;
    db.blocks[me] = [...new Set([...(db.blocks[me] || []), target.name])];
    save();
    send(ws, { type: "info", text: `Blocked ${target.name}.` });
  } else if (msg.type === "report") {
    if (isAdmin(me)) return;
    const m = db.messages.find(x => x.id === msg.id);
    if (!m) return send(ws, { type: "error", error: "That message no longer exists." });
    if (db.reports.some(r => r.messageId === m.id && r.reportedBy === me)) {
      return send(ws, { type: "info", text: "You already reported this message." });
    }
    db.reports.push({
      id: crypto.randomUUID(),
      messageId: m.id,
      from: m.from,
      text: m.text,
      reportedBy: me,
      time: Date.now(),
    });
    save();
    send(ws, { type: "info", text: "Thanks, the report was sent." });
    sendAdmins();
  } else if (msg.type === "get_admin") {
    if (isAdmin(me)) send(ws, adminPayload());
  } else if (msg.type === "delete") {
    if (!isAdmin(me)) return;
    db.messages = db.messages.filter(m => m.id !== msg.id);
    db.reports = db.reports.filter(r => r.messageId !== msg.id);
    save();
    wss.clients.forEach(c => send(c, { type: "deleted", id: msg.id }));
    sendAdmins();
  } else if (msg.type === "dismiss") {
    if (!isAdmin(me)) return;
    db.reports = db.reports.filter(r => r.id !== msg.id);
    save();
    sendAdmins();
  } else if (msg.type === "ban") {
    if (!isAdmin(me)) return;
    const target = typeof msg.user === "string" ? db.users[msg.user.toLowerCase()] : null;
    if (!target) return send(ws, { type: "error", error: "No such user." });
    if (isAdmin(target.name)) return send(ws, { type: "error", error: "You can't ban the admin." });
    db.bans[target.name.toLowerCase()] = true;
    save();
    kick(target.name);
    send(ws, { type: "info", text: `Banned ${target.name}.` });
    sendAdmins();
  } else if (msg.type === "unban") {
    if (!isAdmin(me)) return;
    delete db.bans[typeof msg.user === "string" ? msg.user.toLowerCase() : ""];
    save();
    send(ws, { type: "info", text: "User unbanned." });
    sendAdmins();
  } else if (msg.type === "mute") {
    if (!isAdmin(me)) return;
    const target = typeof msg.user === "string" ? db.users[msg.user.toLowerCase()] : null;
    if (!target) return send(ws, { type: "error", error: "No such user." });
    if (isAdmin(target.name)) return send(ws, { type: "error", error: "You can't mute the admin." });
    const minutes = Number(msg.minutes);
    if (!Number.isFinite(minutes) || minutes <= 0) {
      return send(ws, { type: "error", error: "Enter a number of minutes greater than 0." });
    }
    db.mutes[target.name.toLowerCase()] = Date.now() + minutes * 60000;
    save();
    sendTo(target.name, { type: "info", text: `You've been muted for ${minutes} minute(s).` });
    send(ws, { type: "info", text: `Muted ${target.name} for ${minutes} minute(s).` });
    sendAdmins();
  } else if (msg.type === "unmute") {
    if (!isAdmin(me)) return;
    delete db.mutes[typeof msg.user === "string" ? msg.user.toLowerCase() : ""];
    save();
    send(ws, { type: "info", text: "User unmuted." });
    sendAdmins();
  }
}

server.listen(PORT, () => console.log(`Nova chat server on port ${PORT}`));
