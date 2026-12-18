// ===== HALOAPP - chat ala WhatsApp =====
// Fitur: daftar/login, notifikasi, kirim foto (kamera/galeri),
//        voice note (mikrofon), kirim lokasi, bisa dipasang sebagai aplikasi (PWA)
//
// Cara pakai:
//   1. npm init -y
//   2. npm install express socket.io
//   3. node server.js
//   4. Buka http://localhost:3000
//
// Catatan: notifikasi, mikrofon, lokasi, dan instal aplikasi butuh https.
// Di localhost bisa dites langsung, di hosting otomatis https.
//
// ===== MODE ONLINE vs OFFLINE =====
// ONLINE (ada internet): chat, emoji, foto Super HD, voice note, lokasi, telepon suara,
//                        chat ke diri sendiri, wallpaper chat.
// OFFLINE TANPA INTERNET tapi satu WiFi/hotspot yang sama (LAN):
//     LAN=1 node server.js
//   Semua fitur tetap jalan, termasuk telepon suara. Server jalan di HP/laptop kamu,
//   teman buka alamat https://IP-KAMU:3000 (alamat dicetak saat server nyala).
//   Browser bilang "tidak aman" karena sertifikat buatan sendiri -> pilih Lanjutkan.
// OFFLINE TOTAL (tidak tersambung ke server sama sekali):
//   Ketik, emoji, foto, voice note, lokasi tetap bisa dibuat & disimpan di HP,
//   terkirim otomatis begitu tersambung lagi. Telepon butuh koneksi ke server.

const express = require("express");
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const https = require("https");
const os = require("os");
const { execFileSync } = require("child_process");
const { Server } = require("socket.io");

const LAN_MODE = process.env.LAN === "1"; // mode tanpa internet (jaringan lokal)

function lanIPs() {
  const out = [];
  const ifs = os.networkInterfaces();
  Object.keys(ifs).forEach((k) => {
    (ifs[k] || []).forEach((i) => {
      if (i.family === "IPv4" && !i.internal) out.push(i.address);
    });
  });
  return out;
}

// Sertifikat https buatan sendiri (supaya mikrofon & telepon jalan lewat alamat IP lokal)
function loadTLS() {
  const dir = path.join(__dirname, "certs");
  const keyF = path.join(dir, "key.pem");
  const crtF = path.join(dir, "cert.pem");
  try {
    return { key: fs.readFileSync(keyF), cert: fs.readFileSync(crtF) };
  } catch (e) {}
  try {
    fs.mkdirSync(dir, { recursive: true });
    const san = ["DNS:localhost", "IP:127.0.0.1"].concat(lanIPs().map((ip) => "IP:" + ip)).join(",");
    execFileSync(
      "openssl",
      ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", keyF, "-out", crtF,
       "-days", "3650", "-subj", "/CN=haloapp", "-addext", "subjectAltName=" + san],
      { stdio: "ignore" }
    );
    return { key: fs.readFileSync(keyF), cert: fs.readFileSync(crtF) };
  } catch (e) {
    return null;
  }
}

const tlsOpts = LAN_MODE ? loadTLS() : null;
const app = express();
const server = tlsOpts ? https.createServer(tlsOpts, app) : http.createServer(app);
// maxHttpBufferSize: izinkan foto Super HD (sampai ~30 MB per kiriman)
const io = new Server(server, { maxHttpBufferSize: 30e6, pingTimeout: 60000, pingInterval: 25000 });
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "200kb" }));

// ---------- DATA USER ----------
const USERS_FILE = path.join(__dirname, "users.json");
let users = {}; // key = username huruf kecil
try {
  users = JSON.parse(fs.readFileSync(USERS_FILE, "utf8"));
} catch (e) {
  users = {};
}
function saveUsers() {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}

function hashPassword(pw, salt) {
  return crypto.scryptSync(pw, salt, 64).toString("hex");
}
function checkPassword(pw, user) {
  const a = Buffer.from(hashPassword(pw, user.salt), "hex");
  const b = Buffer.from(user.hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;
function isTaken(name) {
  return !!users[name.toLowerCase()];
}

// Bikin saran username yang belum dipakai
function suggest(base) {
  base = base.slice(0, 16);
  const out = new Set();
  let tries = 0;
  while (out.size < 4 && tries < 60) {
    tries++;
    const r = Math.floor(Math.random() * 900) + 100;
    const pick = [
      base + r,
      base + "_" + r,
      base + "_" + (Math.floor(Math.random() * 90) + 10),
      base + "26",
    ][tries % 4];
    if (pick.length <= 20 && !isTaken(pick)) out.add(pick);
  }
  return Array.from(out);
}

// ---------- SESI (token login) ----------
const sessions = new Map(); // token -> username
function makeSession(username) {
  const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, username);
  return token;
}

// ---------- API ----------
app.get("/api/check", (req, res) => {
  const u = String(req.query.u || "").trim();
  if (!USERNAME_RE.test(u)) {
    return res.json({ valid: false, available: false, suggestions: [] });
  }
  const taken = isTaken(u);
  res.json({ valid: true, available: !taken, suggestions: taken ? suggest(u) : [] });
});

app.post("/api/register", (req, res) => {
  const username = String((req.body && req.body.username) || "").trim();
  const password = String((req.body && req.body.password) || "");

  if (!USERNAME_RE.test(username)) {
    return res.status(400).json({
      error: "Username 3-20 karakter, hanya huruf, angka, dan underscore (_).",
    });
  }
  if (password.length < 4) {
    return res.status(400).json({ error: "Password minimal 4 karakter." });
  }
  if (isTaken(username)) {
    return res.status(409).json({
      error: 'Username "' + username + '" sudah dipakai orang lain.',
      suggestions: suggest(username),
    });
  }

  const salt = crypto.randomBytes(16).toString("hex");
  users[username.toLowerCase()] = {
    username,
    salt,
    hash: hashPassword(password, salt),
    createdAt: Date.now(),
  };
  saveUsers();
  res.json({ username, token: makeSession(username) });
});

app.post("/api/login", (req, res) => {
  const username = String((req.body && req.body.username) || "").trim();
  const password = String((req.body && req.body.password) || "");
  const user = users[username.toLowerCase()];
  if (!user || !checkPassword(password, user)) {
    return res.status(401).json({ error: "Username atau password salah." });
  }
  res.json({ username: user.username, token: makeSession(user.username) });
});

app.get("/api/me", (req, res) => {
  const username = sessions.get(String(req.query.token || ""));
  if (!username) return res.status(401).json({ error: "Sesi tidak valid" });
  res.json({ username });
});

// ---------- PROFIL, CHAT PRIBADI (DM) ----------
function publicProfile(u) {
  return { username: u.username, name: u.name || u.username, about: u.about || "", avatar: u.avatar || "", lastSeen: u.lastSeen || 0 };
}

function debounce(fn, ms) {
  let t = null;
  return function () {
    if (t) return;
    t = setTimeout(() => {
      t = null;
      try { fn(); } catch (e) {}
    }, ms);
  };
}
const saveUsersSoon = debounce(saveUsers, 1000);

// Chat pribadi disimpan di dms.json (teks & lokasi). Foto/suara hanya di memori.
const DMS_FILE = path.join(__dirname, "dms.json");
let dms = {}; // key "a|b" (huruf kecil, urut) -> [pesan]
try {
  dms = JSON.parse(fs.readFileSync(DMS_FILE, "utf8"));
} catch (e) {
  dms = {};
}
function saveDms() {
  const out = {};
  for (const k of Object.keys(dms)) {
    out[k] = dms[k].map((m) => (m.data ? Object.assign({}, m, { data: undefined }) : m));
  }
  fs.writeFileSync(DMS_FILE, JSON.stringify(out));
}
const saveDmsSoon = debounce(saveDms, 2000);

function dmKey(a, b) {
  return [a.toLowerCase(), b.toLowerCase()].sort().join("|");
}
// Simpan isi foto/suara hanya untuk 'keep' pesan media terakhir (hemat memori)
function trimMedia(list, keep) {
  let n = 0;
  for (let i = list.length - 1; i >= 0; i--) {
    if (list[i].data) {
      n++;
      if (n > keep) delete list[i].data;
    }
  }
}
function markRead(username, key) {
  const u = users[username.toLowerCase()];
  if (!u) return;
  u.reads = u.reads || {};
  u.reads[key] = Date.now();
  saveUsersSoon();
}
// ---------- GRUP ----------
const AVATAR_RE = /^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/;
const GROUPS_FILE = path.join(__dirname, "groups.json");
let groups = {}; // id -> {id, name, about, avatar, members[], admins[], createdBy, created, msgs[]}
try {
  groups = JSON.parse(fs.readFileSync(GROUPS_FILE, "utf8"));
} catch (e) {
  groups = {};
}
function saveGroups() {
  const out = {};
  for (const id of Object.keys(groups)) {
    const g = groups[id];
    out[id] = Object.assign({}, g, {
      msgs: g.msgs.map((m) => (m.data ? Object.assign({}, m, { data: undefined }) : m)),
    });
  }
  fs.writeFileSync(GROUPS_FILE, JSON.stringify(out));
}
const saveGroupsSoon = debounce(saveGroups, 2000);

function newId() {
  return Date.now().toString(36) + crypto.randomBytes(3).toString("hex");
}
function nm(u) {
  const x = users[String(u).toLowerCase()];
  return x ? x.name || x.username : u;
}
function groupInfo(g) {
  return {
    id: g.id, name: g.name, about: g.about || "", avatar: g.avatar || "",
    members: g.members, admins: g.admins, createdBy: g.createdBy, created: g.created,
  };
}
function groupsOf(username) {
  return Object.values(groups).filter((g) => g.members.includes(username));
}
function emitToGroup(g, ev, d) {
  if (!g.members.length) return;
  let r = io;
  g.members.forEach((u) => { r = r.to("u:" + u); });
  r.emit(ev, d);
}
function sysMsg(g, text) {
  const m = { id: newId(), g: g.id, name: "", type: "sys", text, ts: Date.now(), time: timeNow() };
  g.msgs.push(m);
  if (g.msgs.length > 100) g.msgs.shift();
  return m;
}
function lastBrief(m) {
  return { name: m.name, type: m.type, text: m.text, ts: m.ts, deleted: !!m.deleted };
}

// Ringkasan semua chat (pribadi + grup): pesan terakhir & jumlah belum dibaca
function convSummaries(username) {
  const me = username.toLowerCase();
  const reads = (users[me] && users[me].reads) || {};
  const out = [];
  for (const key of Object.keys(dms)) {
    const parts = key.split("|");
    if (!parts.includes(me)) continue;
    const peerLower = parts[0] === me ? parts[1] : parts[0];
    const peer = users[peerLower];
    const list = dms[key].filter((m) => !(m.blk && m.name.toLowerCase() !== me));
    if (!peer || !list.length) continue;
    const last = list[list.length - 1];
    const lastRead = reads[key] || 0;
    const unread = list.filter((m) => m.name.toLowerCase() !== me && (m.ts || 0) > lastRead).length;
    out.push({ id: "dm:" + peerLower, peer: peer.username, last: lastBrief(last), unread });
  }
  for (const g of groupsOf(username)) {
    if (!g.msgs.length) continue;
    const lastRead = reads["g:" + g.id] || 0;
    const unread = g.msgs.filter((m) => m.type !== "sys" && m.name !== username && (m.ts || 0) > lastRead).length;
    out.push({ id: "g:" + g.id, last: lastBrief(g.msgs[g.msgs.length - 1]), unread });
  }
  return out;
}

// Semua pengguna terdaftar (untuk "Chat baru" dan foto profil)
app.get("/api/users", (req, res) => {
  if (!sessions.get(String(req.query.token || ""))) {
    return res.status(401).json({ error: "unauthorized" });
  }
  res.json(Object.values(users).map(publicProfile));
});

// Edit profil: nama tampilan, info, foto
app.post("/api/profile", (req, res) => {
  const b = req.body || {};
  const username = sessions.get(String(b.token || ""));
  if (!username) return res.status(401).json({ error: "Sesi tidak valid" });
  const u = users[username.toLowerCase()];
  if (!u) return res.status(404).json({ error: "Akun tidak ditemukan" });

  if (typeof b.name === "string") u.name = b.name.trim().slice(0, 25) || u.username;
  if (typeof b.about === "string") u.about = b.about.trim().slice(0, 80);
  if (typeof b.avatar === "string") {
    if (b.avatar === "") {
      u.avatar = "";
    } else if (/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(b.avatar) && b.avatar.length <= 80000) {
      u.avatar = b.avatar;
    } else {
      return res.status(400).json({ error: "Foto tidak valid." });
    }
  }
  saveUsers();
  const prof = publicProfile(u);
  io.emit("profile", prof);
  res.json(prof);
});

// Daftar server ICE untuk telepon. Tambah TURN lewat environment variable:
// TURN_URL (boleh banyak, pisah koma), TURN_USER, TURN_PASS
app.get("/api/ice", (req, res) => {
  if (!sessions.get(String(req.query.token || ""))) {
    return res.status(401).json({ error: "unauthorized" });
  }
  // Mode LAN: tanpa internet, jadi tidak perlu STUN (telepon lewat jaringan lokal)
  const servers = LAN_MODE ? [] : [{ urls: "stun:stun.l.google.com:19302" }];
  if (process.env.TURN_URL) {
    servers.push({
      urls: process.env.TURN_URL.split(",").map((x) => x.trim()),
      username: process.env.TURN_USER || "",
      credential: process.env.TURN_PASS || "",
    });
  }
  res.json({ iceServers: servers });
});

// ---------- PWA: manifest, ikon, service worker ----------
app.get("/manifest.json", (req, res) => {
  res.json({
    name: "Haloapp",
    short_name: "Haloapp",
    start_url: "/",
    display: "standalone",
    background_color: "#0f172a",
    theme_color: "#1e293b",
    icons: [
      { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any maskable" },
      { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any maskable" },
    ],
  });
});

app.get("/icon.svg", (req, res) => {
  res.type("image/svg+xml").send(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">' +
      '<rect width="512" height="512" rx="110" fill="#2563eb"/>' +
      '<path d="M128 150h256a30 30 0 0 1 30 30v140a30 30 0 0 1-30 30H250l-70 60v-60h-52a30 30 0 0 1-30-30V180a30 30 0 0 1 30-30z" fill="#fff"/>' +
      "</svg>"
  );
});

// Ikon PNG (192 & 512) disimpan langsung di dalam file ini
const ICON_192 = Buffer.from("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", "base64");
const ICON_512 = Buffer.from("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
