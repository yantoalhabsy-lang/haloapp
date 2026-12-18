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
// ONLINE (ada internet)      : chat, emoji, foto, voice note, lokasi, telepon suara.
// OFFLINE TANPA INTERNET tapi satu WiFi/hotspot yang sama (LAN):
//     LAN=1 node server.js
//   Semua fitur tetap jalan, termasuk telepon. Server jalan di HP/laptop kamu,
//   teman buka alamat https://IP-KAMU:3000 (alamat dicetak saat server nyala).
//   Browser akan bilang "tidak aman" karena sertifikat buatan sendiri -> pilih Lanjutkan.
// OFFLINE TOTAL (tidak terhubung ke server sama sekali):
//   Ketik, emoji, foto, voice note, lokasi tetap bisa dibuat dan disimpan di HP,
//   lalu terkirim otomatis begitu tersambung lagi. Telepon tidak mungkin tanpa koneksi.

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
const io = new Server(server, { maxHttpBufferSize: 5e6 }); // izinkan kiriman sampai ~5 MB
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || __dirname;

app.use(express.json());

// ---------- DATA USER ----------
const USERS_FILE = path.join(DATA_DIR, "users.json");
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
const SESSIONS_FILE = path.join(DATA_DIR, "sessions.json");
const sessions = new Map(); // token -> username
try {
  const obj = JSON.parse(fs.readFileSync(SESSIONS_FILE, "utf8"));
  Object.keys(obj).forEach((t) => sessions.set(t, obj[t]));
} catch (e) {}
let sessTimer = null;
function saveSessions() {
  clearTimeout(sessTimer);
  sessTimer = setTimeout(() => {
    try {
      const obj = {};
      sessions.forEach((u, t) => { obj[t] = u; });
      fs.writeFileSync(SESSIONS_FILE, JSON.stringify(obj));
    } catch (e) {}
  }, 500);
}
function makeSession(username) {
  const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, username);
  saveSessions();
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

// Cari username (butuh login)
app.get("/api/search", (req, res) => {
  const me = sessions.get(String(req.query.token || ""));
  if (!me) return res.status(401).json({ error: "Sesi tidak valid" });
  const q = String(req.query.q || "").trim().toLowerCase().slice(0, 20);
  if (!q) return res.json({ users: [] });
  const out = [];
  Object.keys(users).forEach((k) => {
    if (k.indexOf(q) !== -1 && k !== String(me).toLowerCase()) out.push(users[k].username);
  });
  out.sort((a, b) => {
    const as = a.toLowerCase().indexOf(q) === 0 ? 0 : 1;
    const bs = b.toLowerCase().indexOf(q) === 0 ? 0 : 1;
    return as - bs || a.localeCompare(b);
  });
  res.json({ users: out.slice(0, 20) });
});

// Ganti password (butuh login + password lama)
const pwFails = new Map(); // token -> { n, t }
app.post("/api/password", (req, res) => {
  const b = req.body || {};
  const token = String(b.token || "");
  const me = sessions.get(token);
  if (!me) return res.status(401).json({ error: "Sesi tidak valid, silakan masuk lagi." });
  const f = pwFails.get(token);
  if (f && f.n >= 8 && Date.now() - f.t < 15 * 60 * 1000) {
    return res.status(429).json({ error: "Terlalu banyak percobaan. Coba lagi beberapa menit lagi." });
  }
  const oldPw = String(b.oldPassword || "");
  const newPw = String(b.newPassword || "");
  const user = users[String(me).toLowerCase()];
  if (!user || !checkPassword(oldPw, user)) {
    pwFails.set(token, { n: (f && Date.now() - f.t < 15 * 60 * 1000 ? f.n : 0) + 1, t: Date.now() });
    return res.status(403).json({ error: "Password lama salah." });
  }
  if (newPw.length < 4) return res.status(400).json({ error: "Password baru minimal 4 karakter." });
  if (newPw === oldPw) return res.status(400).json({ error: "Password baru harus berbeda dari yang lama." });
  pwFails.delete(token);
  const salt = crypto.randomBytes(16).toString("hex");
  user.salt = salt;
  user.hash = hashPassword(newPw, salt);
  saveUsers();
  // Keluarkan perangkat lain (token lain milik user ini)
  sessions.forEach((u, t) => {
    if (String(u).toLowerCase() === String(me).toLowerCase() && t !== token) sessions.delete(t);
  });
  saveSessions();
  io.sockets.sockets.forEach((sk) => {
    if (sk.username && sk.username.toLowerCase() === String(me).toLowerCase() &&
        String((sk.handshake.auth || {}).token || "") !== token) sk.disconnect(true);
  });
  res.json({ ok: true });
});

// Daftar server ICE untuk telepon. Tambah TURN lewat environment variable:
// TURN_URL (boleh banyak, pisah koma), TURN_USER, TURN_PASS
app.get("/api/ice", (req, res) => {
  if (!sessions.get(String(req.query.token || ""))) {
    return res.status(401).json({ error: "unauthorized" });
  }
  // Mode LAN: tidak ada internet, jadi tidak perlu STUN (telepon lewat jaringan lokal)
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
const ICON_512 = Buffer.from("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", "base64");
app.get("/icon-192.png", (req, res) => res.type("image/png").send(ICON_192));
app.get("/icon-512.png", (req, res) => res.type("image/png").send(ICON_512));

const SW_JS = `
var CACHE = "chat-v4";
var FILES = ["/", "/socket.io/socket.io.js", "/manifest.json", "/icon-192.png", "/icon-512.png"];

self.addEventListener("install", function (e) {
  self.skipWaiting();
  e.waitUntil(
    caches.open(CACHE).then(function (c) {
      return Promise.all(FILES.map(function (f) { return c.add(f).catch(function () {}); }));
    })
  );
});

self.addEventListener("activate", function (e) {
  e.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.filter(function (k) { return k !== CACHE; }).map(function (k) { return caches.delete(k); }));
    }).then(function () { return self.clients.claim(); })
  );
});

// Halaman & file statis: coba internet dulu. Kalau gagal atau lambat (>4 detik),
// pakai salinan tersimpan, jadi aplikasi tetap bisa dibuka saat offline.
self.addEventListener("fetch", function (e) {
  var req = e.request;
  if (req.method !== "GET") return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.indexOf("/api/") === 0) return;
  if (url.pathname.indexOf("/socket.io/") === 0 && url.pathname !== "/socket.io/socket.io.js") return;

  var key = req.mode === "navigate" ? "/" : req;

  function store(res) {
    if (res && res.ok) {
      var copy = res.clone();
      caches.open(CACHE).then(function (c) { c.put(key, copy); });
    }
    return res;
  }

  var net = fetch(req);
  var timed = Promise.race([
    net,
    new Promise(function (resolve, reject) { setTimeout(reject, 4000); })
  ]);

  e.respondWith(
    timed.then(store).catch(function () {
      return caches.match(key).then(function (r) {
        if (r) { net.then(store).catch(function () {}); return r; }
        return net;
      });
    })
  );
});

// Saat notifikasi diketuk: buka / fokuskan aplikasi chat
self.addEventListener("notificationclick", function (e) {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(function (list) {
      for (var i = 0; i < list.length; i++) {
        if ("focus" in list[i]) return list[i].focus();
      }
      return self.clients.openWindow("/");
    })
  );
});
`;
app.get("/sw.js", (req, res) => {
  res.set("Content-Type", "application/javascript");
  res.set("Service-Worker-Allowed", "/");
  res.send(SW_JS);
});

// ---------- HALAMAN ----------
const HTML = `<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#1e293b">
<link rel="manifest" href="/manifest.json">
<link rel="icon" href="/icon.svg">
<link rel="apple-touch-icon" href="/icon-192.png">
<title>Haloapp</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  html,body{height:100%}
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;flex-direction:column}
  header{padding:14px 16px;background:#1e293b;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #334155;gap:10px}
  header h1{font-size:18px}
  .right{display:flex;align-items:center;gap:10px}
  #online{font-size:13px;color:#4ade80}
  #logout{width:100%;height:46px;background:#ef4444}
  #notifBar{display:none;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px;background:#1d4ed8;font-size:13px}
  #notifBtn{height:34px;padding:0 14px;background:#fff;color:#1d4ed8;font-size:13px;flex-shrink:0}
  #callsBtn{padding:6px 10px;font-size:16px;background:#334155;height:auto}
  #usersPanel{display:none;position:fixed;right:10px;top:58px;width:250px;max-height:50vh;overflow-y:auto;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:8px;z-index:6;box-shadow:0 8px 24px rgba(0,0,0,.4)}
  .uhead{font-size:12px;color:#94a3b8;padding:4px 6px}
  .uempty{font-size:13px;color:#94a3b8;padding:8px 6px}
  .urow{display:flex;justify-content:space-between;align-items:center;padding:6px;border-radius:10px}
  .urow button{height:34px;width:44px;padding:0;background:#22c55e;font-size:16px}
  #emojiPanel{display:none;position:fixed;left:10px;right:10px;bottom:calc(72px + env(safe-area-inset-bottom,0px));max-height:200px;overflow-y:auto;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:8px;flex-wrap:wrap;gap:2px;z-index:5;box-shadow:0 8px 24px rgba(0,0,0,.4)}
  #emojiPanel button{background:transparent;font-size:26px;width:44px;height:44px;padding:0;border-radius:10px}
  #emojiPanel button:active{background:#334155}
  #callUI{display:none;position:fixed;inset:0;background:linear-gradient(#0f172a,#1e3a8a);z-index:30;flex-direction:column;align-items:center;justify-content:center;gap:14px;padding:20px}
  #callAvatar{font-size:60px;width:120px;height:120px;border-radius:50%;background:#1e293b;display:flex;align-items:center;justify-content:center}
  #callName{font-size:24px;font-weight:700}
  #callStatus{font-size:15px;color:#cbd5e1;text-align:center}
  .callBtns{display:flex;gap:12px;margin-top:20px;flex-wrap:wrap;justify-content:center}
  .callBtns button{height:52px;padding:0 22px}
  #callAccept{background:#22c55e}
  #callHang{background:#ef4444}
  #callMute{background:#475569}
  #offBar{display:none;padding:8px 14px;background:#b45309;font-size:13px;text-align:center}
  .msg.pending{opacity:.6}
  #messages{flex:1;overflow-y:auto;padding:14px;display:flex;flex-direction:column;gap:8px}
  .msg{max-width:80%;padding:8px 12px;border-radius:14px;background:#1e293b;word-wrap:break-word}
  .msg.me{align-self:flex-end;background:#2563eb}
  .msg .name{font-size:12px;font-weight:600;color:#fbbf24;margin-bottom:2px}
  .msg.me .name{display:none}
  .msg .time{font-size:10px;opacity:.6;margin-top:2px;text-align:right}
  .msg .pic{display:block;width:230px;max-width:100%;border-radius:10px;cursor:pointer;margin:2px 0}
  .msg .aud{display:block;width:230px;max-width:100%;height:40px;margin:2px 0}
  .msg .loc{display:block;color:inherit;text-decoration:none;padding:8px 10px;border-radius:10px;background:rgba(0,0,0,.25);margin:2px 0}
  .msg .loc .coord{font-size:11px;opacity:.7;margin-top:2px}
  .sys{align-self:center;font-size:12px;color:#94a3b8;text-align:center}
  #typing{height:18px;padding:0 16px;font-size:12px;color:#94a3b8}

  #form,#recBar{display:flex;gap:8px;padding:10px;background:#1e293b;align-items:center;padding-bottom:calc(10px + env(safe-area-inset-bottom,0px))}
  #form input{flex:1;min-width:0;padding:12px;border-radius:22px;border:none;outline:none;background:#0f172a;color:#e2e8f0;font-size:16px}
  button{padding:0 18px;border:none;border-radius:22px;background:#22c55e;color:#fff;font-weight:600;font-size:15px;cursor:pointer}
  #form button{height:44px}
  .ico{width:44px;padding:0 !important;font-size:20px;border-radius:50% !important;flex-shrink:0}
  #attachBtn,#emojiBtn{background:#334155}
  #recBar{display:none;justify-content:space-between}
  #recTime{font-size:16px;font-weight:600}
  #recBar button{height:44px}
  #recCancel{background:#475569}

  #attachMenu{display:none;position:fixed;left:10px;bottom:calc(72px + env(safe-area-inset-bottom,0px));background:#1e293b;border:1px solid #334155;border-radius:16px;padding:6px;flex-direction:column;z-index:5;box-shadow:0 8px 24px rgba(0,0,0,.4)}
  #attachMenu button{background:transparent;text-align:left;height:46px;border-radius:12px;padding:0 16px;font-weight:500;color:#e2e8f0}
  #attachMenu button:active{background:#334155}

  #lightbox{display:none;position:fixed;inset:0;background:rgba(0,0,0,.92);z-index:20;align-items:center;justify-content:center;padding:10px}
  #lightbox img{max-width:100%;max-height:100%;border-radius:8px}

  /* Layar daftar / login */
  #auth{position:fixed;inset:0;background:#0f172a;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;z-index:10;padding:20px;overflow-y:auto}
  #auth h1{font-size:26px}
  .tabs{display:flex;width:100%;max-width:320px;background:#1e293b;border-radius:22px;padding:4px}
  .tab{flex:1;height:38px;background:transparent;color:#94a3b8}
  .tab.active{background:#2563eb;color:#fff}
  .box{width:100%;max-width:320px;display:flex;flex-direction:column;gap:10px}
  .box input{padding:13px;border-radius:12px;border:1px solid #334155;outline:none;background:#1e293b;color:#e2e8f0;font-size:16px;width:100%}
  .box input:focus{border-color:#2563eb}
  #submitBtn{height:46px;width:100%}
  #hint{font-size:13px;min-height:18px}
  .ok{color:#4ade80}
  .bad{color:#f87171}
  #chips{display:flex;flex-wrap:wrap;gap:8px}
  .chip{height:34px;padding:0 14px;background:#334155;color:#e2e8f0;font-size:14px;font-weight:500}
  #chipsLabel{font-size:12px;color:#94a3b8;display:none}
  body{height:100dvh}
  #bars{flex-shrink:0}
  .screen{display:none;flex:1;min-height:0;flex-direction:column}
  .screen.on{display:flex}
  #backBtn{width:40px;height:40px;padding:0;background:transparent;font-size:24px;color:#e2e8f0;flex-shrink:0}
  .rtitle{flex:1;min-width:0;display:flex;flex-direction:column}
  .rtitle h1{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  #online{font-size:12px;color:#4ade80}
  #messages.dm .msg .name{display:none}
  #nav{display:none;flex-shrink:0;background:#1e293b;border-top:1px solid #334155;padding-bottom:env(safe-area-inset-bottom,0px)}
  #nav button{flex:1;height:58px;background:transparent;color:#94a3b8;border-radius:0;font-size:12px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;position:relative;padding:0}
  #nav button .i{font-size:22px;line-height:1}
  #nav button.active{color:#60a5fa}
  .badge{background:#22c55e;color:#fff;font-size:11px;min-width:20px;height:20px;border-radius:10px;padding:0 6px;display:flex;align-items:center;justify-content:center;font-weight:700}
  #navBadge{position:absolute;top:4px;left:calc(50% + 8px)}
  #convList,#searchRes{flex:1;overflow-y:auto}
  .conv{display:flex;align-items:center;gap:12px;padding:12px 16px;border-bottom:1px solid #1e293b;cursor:pointer}
  .conv:active{background:#1e293b}
  .ava{width:48px;height:48px;border-radius:50%;background:#334155;display:flex;align-items:center;justify-content:center;font-size:20px;font-weight:700;flex-shrink:0;position:relative}
  .ava.g{background:#2563eb}
  .ava.big{width:64px;height:64px;font-size:28px}
  .ava .dot{position:absolute;right:0;bottom:0;width:13px;height:13px;border-radius:50%;background:#22c55e;border:2px solid #0f172a}
  .cmid{flex:1;min-width:0}
  .cname{font-weight:600;font-size:16px}
  .cprev{font-size:13px;color:#94a3b8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
  .cside{display:flex;flex-direction:column;align-items:flex-end;gap:4px;font-size:11px;color:#94a3b8;flex-shrink:0}
  .sbox{padding:10px 12px;background:#1e293b}
  .sbox input{width:100%;padding:12px 16px;border-radius:22px;border:none;outline:none;background:#0f172a;color:#e2e8f0;font-size:16px}
  .sbody{flex:1;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:14px}
  .prof{display:flex;align-items:center;gap:14px}
  .card{background:#1e293b;border-radius:16px;padding:14px;display:flex;flex-direction:column;gap:10px}
  .card h3{font-size:15px}
  .card input{padding:13px;border-radius:12px;border:1px solid #334155;outline:none;background:#0f172a;color:#e2e8f0;font-size:16px;width:100%}
  .card input:focus{border-color:#2563eb}
  .card button{height:44px;width:100%}
  #pwHint{font-size:13px;min-height:16px}
</style>
</head>
<body>

<div id="auth">
  <h1>💬 Haloapp</h1>
  <div class="tabs">
    <button class="tab active" id="tabLogin">Masuk</button>
    <button class="tab" id="tabReg">Daftar</button>
  </div>
  <div class="box">
    <input id="u" placeholder="Username" maxlength="20" autocomplete="username" autocapitalize="none">
    <input id="p" type="password" placeholder="Password" autocomplete="current-password">
    <div id="hint"></div>
    <div id="chipsLabel">Coba salah satu saran ini, atau ketik sendiri:</div>
    <div id="chips"></div>
    <button id="submitBtn">Masuk</button>
  </div>
</div>

<div id="bars">
  <div id="notifBar">
    <span>🔔 Aktifkan notifikasi supaya tahu kalau ada chat baru</span>
    <button id="notifBtn">Aktifkan</button>
  </div>
  <div id="offBar">📴 Offline. Pesan, emoji, foto, voice note &amp; lokasi tetap bisa dibuat dan akan terkirim otomatis saat tersambung lagi. Telepon butuh koneksi ke server (internet atau WiFi/hotspot yang sama).</div>
</div>

<div id="home" class="screen on">
  <header><h1>💬 Haloapp</h1></header>
  <div id="convList"></div>
</div>

<div id="searchScr" class="screen">
  <header><h1>🔍 Cari</h1></header>
  <div class="sbox"><input id="q" placeholder="Cari username..." maxlength="20" autocomplete="off" autocapitalize="none"></div>
  <div id="searchRes"></div>
</div>

<div id="settingsScr" class="screen">
  <header><h1>⚙️ Pengaturan</h1></header>
  <div class="sbody">
    <div class="prof">
      <div class="ava big" id="profAva">?</div>
      <div><div class="cname" id="profName"></div><div class="cprev">Username kamu</div></div>
    </div>
    <div class="card">
      <h3>Ganti password</h3>
      <input id="pwOld" type="password" placeholder="Password lama" autocomplete="current-password">
      <input id="pwNew" type="password" placeholder="Password baru (min. 4 karakter)" autocomplete="new-password">
      <input id="pwNew2" type="password" placeholder="Ulangi password baru" autocomplete="new-password">
      <div id="pwHint"></div>
      <button type="button" id="pwBtn">Simpan password</button>
    </div>
    <div class="card">
      <h3>Notifikasi</h3>
      <div class="cprev" id="notifState" style="white-space:normal"></div>
      <button type="button" id="notifBtn2">Aktifkan notifikasi</button>
    </div>
    <button type="button" id="logout">Keluar dari akun</button>
  </div>
</div>

<div id="room" class="screen">
  <header>
    <button type="button" id="backBtn">←</button>
    <div class="rtitle"><h1 id="roomTitle">Grup Umum</h1><span id="online">● 0 online</span></div>
    <button id="callsBtn" type="button">📞</button>
  </header>
  <div id="messages"></div>
  <div id="typing"></div>
  <form id="form">
    <button type="button" id="attachBtn" class="ico">📎</button>
    <button type="button" id="emojiBtn" class="ico">😊</button>
    <input id="input" placeholder="Ketik pesan..." autocomplete="off" maxlength="500">
    <button type="button" id="micBtn" class="ico">🎤</button>
    <button type="submit" id="sendBtn" style="display:none">Kirim</button>
  </form>
  <div id="recBar">
    <span id="recTime">🔴 0:00</span>
    <div style="display:flex;gap:8px">
      <button type="button" id="recCancel">Batal</button>
      <button type="button" id="recSend">Kirim</button>
    </div>
  </div>
</div>

<nav id="nav">
  <button type="button" id="navHome" class="active"><span class="i">💬</span>Chat<span id="navBadge" class="badge" style="display:none"></span></button>
  <button type="button" id="navSearch"><span class="i">🔍</span>Cari</button>
  <button type="button" id="navSettings"><span class="i">⚙️</span>Pengaturan</button>
</nav>

<div id="attachMenu">
  <button type="button" id="pickCamera">📷  Kamera</button>
  <button type="button" id="pickGallery">🖼️  Galeri</button>
  <button type="button" id="pickLoc">📍  Lokasi</button>
</div>

<input type="file" id="fileCamera" accept="image/*" capture="environment" style="display:none">
<input type="file" id="fileGallery" accept="image/*" style="display:none">

<div id="usersPanel"></div>
<div id="emojiPanel"></div>

<div id="callUI">
  <div id="callAvatar">📞</div>
  <div id="callName"></div>
  <div id="callStatus"></div>
  <div class="callBtns">
    <button type="button" id="callMute">🎙️ Bisukan</button>
    <button type="button" id="callAccept">Terima</button>
    <button type="button" id="callHang">Tutup</button>
  </div>
</div>
<audio id="remoteAudio" autoplay playsinline></audio>

<div id="lightbox"><img id="lbImg" alt=""></div>

<script src="/socket.io/socket.io.js"></script>
<script>
  var $ = function (id) { return document.getElementById(id); };
  var mode = "login"; // "login" atau "register"
  var myName = "";
  var socket = null;
  var box = $("messages");
  var curConv = null, curPeer = null;   // percakapan yang sedang dibuka ("g" = grup, "u:nama" = pribadi)
  var lastRead = {};                    // percakapan -> waktu pesan terakhir yang sudah dibaca
  var onlineCount = 0;
  var swReg = null;       // service worker (dipakai untuk notifikasi di HP)
  var unread = 0;
  var baseTitle = "Haloapp";

  function mk(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }

  // ----- Service worker (wajib supaya notifikasi jalan di HP) -----
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").then(function () {
      return navigator.serviceWorker.ready;
    }).then(function (reg) { swReg = reg; }).catch(function () {});
  }

  // ----- Izin notifikasi -----
  function updateNotifBar() {
    var supported = "Notification" in window;
    var show = supported && Notification.permission === "default" && socket;
    $("notifBar").style.display = show ? "flex" : "none";
  }
  $("notifBtn").onclick = function () {
    if (!("Notification" in window)) return;
    var done = function () {
      updateNotifBar();
      updateNotifState();
      if (Notification.permission === "granted") addSys("Notifikasi aktif ✓");
      else if (Notification.permission === "denied") addSys("Notifikasi diblokir. Aktifkan lewat pengaturan browser.");
    };
    var r = Notification.requestPermission(done);
    if (r && r.then) r.then(done);
  };

  function preview(m) {
    if (m.type === "image") return "📷 Foto";
    if (m.type === "audio") return "🎤 Pesan suara";
    if (m.type === "location") return "📍 Lokasi";
    return String(m.text || "").slice(0, 120);
  }

  function notify(m) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    if (!document.hidden) return; // kalau chat lagi dibuka, tidak perlu notifikasi
    var title = m.to ? m.name : "Grup · " + m.name;
    var opts = {
      body: preview(m),
      icon: "/icon-192.png",
      badge: "/icon-192.png",
      tag: m.to ? "dm-" + m.name : "chat",
      renotify: true,
      vibrate: [100, 50, 100]
    };
    if (swReg && swReg.showNotification) {
      swReg.showNotification(title, opts);
    } else {
      try { new Notification(title, opts); } catch (e) {}
    }
  }

  function updateTitle() {
    document.title = unread > 0 ? "(" + unread + ") " + baseTitle : baseTitle;
  }
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) { unread = 0; updateTitle(); }
  });

  // ----- Tab daftar / masuk -----
  function setMode(m) {
    mode = m;
    $("tabLogin").classList.toggle("active", m === "login");
    $("tabReg").classList.toggle("active", m === "register");
    $("submitBtn").textContent = m === "login" ? "Masuk" : "Daftar";
    $("p").setAttribute("autocomplete", m === "login" ? "current-password" : "new-password");
    $("hint").textContent = "";
    $("hint").className = "";
    showChips([]);
  }
  $("tabLogin").onclick = function () { setMode("login"); };
  $("tabReg").onclick = function () { setMode("register"); };

  function setHint(text, cls) {
    $("hint").textContent = text;
    $("hint").className = cls || "";
  }

  function showChips(list) {
    var c = $("chips");
    c.innerHTML = "";
    $("chipsLabel").style.display = list.length ? "block" : "none";
    list.forEach(function (name) {
      var b = document.createElement("button");
      b.type = "button";
      b.className = "chip";
      b.textContent = name;
      b.onclick = function () {
        $("u").value = name;
        showChips([]);
        setHint("Username tersedia ✓", "ok");
        $("p").focus();
      };
      c.appendChild(b);
    });
  }

  // ----- Cek username langsung saat mengetik (mode daftar) -----
  var checkTimer;
  $("u").addEventListener("input", function () {
    if (mode !== "register") return;
    clearTimeout(checkTimer);
    var v = $("u").value.trim();
    if (!v) { setHint(""); showChips([]); return; }
    checkTimer = setTimeout(function () {
      fetch("/api/check?u=" + encodeURIComponent(v))
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (!d.valid) {
            setHint("3-20 karakter: huruf, angka, atau _", "bad");
            showChips([]);
          } else if (d.available) {
            setHint("Username tersedia ✓", "ok");
            showChips([]);
          } else {
            setHint("Username sudah dipakai ✗", "bad");
            showChips(d.suggestions);
          }
        })
        .catch(function () {});
    }, 400);
  });

  // ----- Kirim daftar / login -----
  function submitAuth() {
    var username = $("u").value.trim();
    var password = $("p").value;
    if (!username || !password) { setHint("Isi username dan password dulu.", "bad"); return; }
    $("submitBtn").disabled = true;

    fetch(mode === "login" ? "/api/login" : "/api/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: username, password: password })
    })
      .then(function (r) {
        return r.json().then(function (d) { return { ok: r.ok, data: d }; });
      })
      .then(function (res) {
        $("submitBtn").disabled = false;
        if (!res.ok) {
          setHint(res.data.error || "Terjadi kesalahan.", "bad");
          showChips(res.data.suggestions || []);
          return;
        }
        if (localStorage.getItem("chat_user") !== res.data.username) {
          pending = []; savePending();
          cache = []; saveCache();
          lastRead = {}; saveLastRead();
        }
        localStorage.setItem("chat_user", res.data.username);
        localStorage.setItem("chat_token", res.data.token);
        startChat(res.data.username, res.data.token);
      })
      .catch(function () {
        $("submitBtn").disabled = false;
        setHint("Tidak bisa terhubung ke server.", "bad");
      });
  }
  $("submitBtn").onclick = submitAuth;
  $("p").addEventListener("keydown", function (e) { if (e.key === "Enter") submitAuth(); });
  $("u").addEventListener("keydown", function (e) { if (e.key === "Enter") $("p").focus(); });

  // ----- Tampilkan pesan -----
  function addMsg(m) {
    var d = mk("div", "msg" + (m.name === myName ? " me" : ""));
    d.appendChild(mk("div", "name", m.name));

    if (m.type === "image" && typeof m.data === "string" && m.data.indexOf("data:image/jpeg;base64,") === 0) {
      var img = mk("img", "pic");
      img.onload = function () { box.scrollTop = box.scrollHeight; };
      img.src = m.data;
      img.onclick = function () {
        $("lbImg").src = m.data;
        $("lightbox").style.display = "flex";
      };
      d.appendChild(img);

    } else if (m.type === "audio" && typeof m.data === "string" && m.data.indexOf("data:audio/") === 0) {
      var a = document.createElement("audio");
      a.className = "aud";
      a.controls = true;
      a.preload = "metadata";
      a.src = m.data;
      d.appendChild(a);

    } else if (m.type === "image") {
      d.appendChild(mk("div", "txt", "📷 Foto"));

    } else if (m.type === "audio") {
      d.appendChild(mk("div", "txt", "🎤 Pesan suara"));

    } else if (m.type === "location") {
      var lat = Number(m.lat), lng = Number(m.lng);
      var link = document.createElement("a");
      link.className = "loc";
      link.href = "https://www.google.com/maps?q=" + lat + "," + lng;
      link.target = "_blank";
      link.rel = "noopener";
      link.appendChild(mk("div", null, "📍 Lokasi (buka di peta)"));
      link.appendChild(mk("div", "coord", lat.toFixed(5) + ", " + lng.toFixed(5)));
      d.appendChild(link);

    } else {
      d.appendChild(mk("div", "txt", m.text || ""));
    }

    var sent = m.name === myName && m.time && String(m.time).indexOf("⏳") !== 0;
    d.appendChild(mk("div", "time", sent ? m.time + " ✓" : m.time));
    box.appendChild(d);
    box.scrollTop = box.scrollHeight;
    return d;
  }
  function addSys(t) {
    box.appendChild(mk("div", "sys", t));
    box.scrollTop = box.scrollHeight;
  }

  $("lightbox").onclick = function () { $("lightbox").style.display = "none"; };

  // ----- Menu lampiran (kamera, galeri, lokasi) -----
  function closeMenu() { $("attachMenu").style.display = "none"; }
  $("attachBtn").onclick = function (e) {
    e.stopPropagation();
    var m = $("attachMenu");
    m.style.display = m.style.display === "flex" ? "none" : "flex";
  };
  document.addEventListener("click", function (e) {
    var m = $("attachMenu");
    if (m.style.display === "flex" && !m.contains(e.target)) closeMenu();
  });

  $("pickCamera").onclick = function () { closeMenu(); $("fileCamera").click(); };
  $("pickGallery").onclick = function () { closeMenu(); $("fileGallery").click(); };

  // Kecilkan foto dulu sebelum dikirim (hemat kuota & server)
  function resizeImage(file, cb) {
    var reader = new FileReader();
    reader.onerror = function () { cb(null); };
    reader.onload = function () {
      var img = new Image();
      img.onerror = function () { cb(null); };
      img.onload = function () {
        var max = 900;
        var s = Math.min(1, max / Math.max(img.width, img.height));
        var c = document.createElement("canvas");
        c.width = Math.round(img.width * s);
        c.height = Math.round(img.height * s);
        c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
        cb(c.toDataURL("image/jpeg", 0.7));
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  function handleFile(inputEl) {
    inputEl.onchange = function () {
      var f = inputEl.files && inputEl.files[0];
      inputEl.value = "";
      if (!f || !socket) return;
      if (f.type.indexOf("image/") !== 0) { addSys("File harus berupa gambar."); return; }
      resizeImage(f, function (url) {
        if (!url) { addSys("Gagal memproses foto."); return; }
        send({ type: "image", data: url });
      });
    };
  }
  handleFile($("fileCamera"));
  handleFile($("fileGallery"));

  // ----- Kirim lokasi -----
  $("pickLoc").onclick = function () {
    closeMenu();
    if (!socket) return;
    if (!navigator.geolocation) { addSys("Browser tidak mendukung lokasi."); return; }
    addSys("Mencari lokasi kamu...");
    navigator.geolocation.getCurrentPosition(
      function (pos) {
        send({ type: "location", lat: pos.coords.latitude, lng: pos.coords.longitude });
      },
      function () {
        addSys("Izin lokasi ditolak atau lokasi tidak ditemukan. Lokasi butuh https dan izin dari browser.");
      },
      { enableHighAccuracy: true, timeout: 10000 }
    );
  };

  // ----- Voice note (mikrofon) -----
  var rec = null, recChunks = [], recTimer = null, recStart = 0, recCancelled = false;

  function pickMime() {
    var types = ["audio/webm;codecs=opus", "audio/webm", "audio/mp4", "audio/ogg;codecs=opus"];
    if (!window.MediaRecorder || !MediaRecorder.isTypeSupported) return "";
    for (var i = 0; i < types.length; i++) {
      if (MediaRecorder.isTypeSupported(types[i])) return types[i];
    }
    return "";
  }

  function showRecBar(on) {
    $("recBar").style.display = on ? "flex" : "none";
    $("form").style.display = on ? "none" : "flex";
  }

  function fmtTime(sec) {
    var m = Math.floor(sec / 60), s = sec % 60;
    return m + ":" + (s < 10 ? "0" : "") + s;
  }

  function startRec() {
    if (!socket) return;
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || !window.MediaRecorder) {
      addSys("Rekam suara tidak didukung. Butuh https dan browser terbaru.");
      return;
    }
    navigator.mediaDevices.getUserMedia({ audio: true }).then(function (stream) {
      var mime = pickMime();
      rec = mime ? new MediaRecorder(stream, { mimeType: mime }) : new MediaRecorder(stream);
      recChunks = [];
      recCancelled = false;

      rec.ondataavailable = function (e) { if (e.data && e.data.size) recChunks.push(e.data); };
      rec.onstop = function () {
        stream.getTracks().forEach(function (t) { t.stop(); });
        clearInterval(recTimer);
        showRecBar(false);
        var tooShort = Date.now() - recStart < 700;
        if (recCancelled || tooShort) return;
        var blob = new Blob(recChunks, { type: rec.mimeType || mime || "audio/webm" });
        if (blob.size > 2500000) { addSys("Voice note terlalu besar."); return; }
        var fr = new FileReader();
        fr.onload = function () {
          send({ type: "audio", data: fr.result });
        };
        fr.readAsDataURL(blob);
      };

      rec.start();
      recStart = Date.now();
      $("recTime").textContent = "🔴 0:00";
      showRecBar(true);
      recTimer = setInterval(function () {
        var sec = Math.floor((Date.now() - recStart) / 1000);
        $("recTime").textContent = "🔴 " + fmtTime(sec);
        if (sec >= 60) stopRec(false); // maksimal 60 detik, otomatis terkirim
      }, 250);
    }).catch(function () {
      addSys("Izin mikrofon ditolak. Aktifkan lewat pengaturan browser.");
    });
  }

  function stopRec(cancel) {
    recCancelled = !!cancel;
    if (rec && rec.state !== "inactive") rec.stop();
  }

  $("micBtn").onclick = startRec;
  $("recCancel").onclick = function () { stopRec(true); };
  $("recSend").onclick = function () { stopRec(false); };

  // ----- Kirim teks -----
  function toggleSendMic() {
    var has = $("input").value.trim().length > 0;
    $("micBtn").style.display = has ? "none" : "block";
    $("sendBtn").style.display = has ? "block" : "none";
  }

  $("form").addEventListener("submit", function (e) {
    e.preventDefault();
    var t = $("input").value.trim();
    if (!t || !socket) return;
    send({ type: "text", text: t });
    $("input").value = "";
    toggleSendMic();
  });
  $("input").addEventListener("input", function () {
    toggleSendMic();
    if (socket && socket.connected) socket.emit("typing", curPeer ? { to: curPeer } : {});
  });

  // ----- Mode offline: riwayat tersimpan + antrean pesan -----
  var offline = false;
  var cache = [];     // riwayat chat terakhir (tanpa isi foto/suara)
  var pending = [];   // pesan yang belum terkirim karena offline
  var pendingEls = [];
  // Penyimpanan: IndexedDB (jauh lebih besar dari localStorage, muat foto & voice note).
  var idb = null;
  function openDB() {
    return new Promise(function (resolve) {
      try {
        var rq = indexedDB.open("haloapp", 1);
        rq.onupgradeneeded = function () { rq.result.createObjectStore("kv"); };
        rq.onsuccess = function () { idb = rq.result; resolve(); };
        rq.onerror = function () { resolve(); };
      } catch (e) { resolve(); }
    });
  }
  function kvGet(key) {
    return new Promise(function (resolve) {
      if (!idb) return resolve(undefined);
      try {
        var rq = idb.transaction("kv", "readonly").objectStore("kv").get(key);
        rq.onsuccess = function () { resolve(rq.result); };
        rq.onerror = function () { resolve(undefined); };
      } catch (e) { resolve(undefined); }
    });
  }
  function kvSet(key, val) {
    return new Promise(function (resolve) {
      if (!idb) {
        try { localStorage.setItem("kv_" + key, JSON.stringify(val)); resolve(true); } catch (e) { resolve(false); }
        return;
      }
      try {
        var tx = idb.transaction("kv", "readwrite");
        tx.objectStore("kv").put(val, key);
        tx.oncomplete = function () { resolve(true); };
        tx.onerror = function () { resolve(false); };
        tx.onabort = function () { resolve(false); };
      } catch (e) { resolve(false); }
    });
  }
  // Dipanggil sekali sebelum chat dibuka: muat riwayat & antrean dari penyimpanan
  var storeReady = openDB().then(function () {
    return Promise.all([kvGet("cache"), kvGet("pending"), kvGet("lastRead")]);
  }).then(function (r) {
    cache = Array.isArray(r[0]) ? r[0] : [];
    pending = Array.isArray(r[1]) ? r[1] : [];
    lastRead = (r[2] && typeof r[2] === "object") ? r[2] : {};
    if (!idb) {
      try { if (!cache.length) cache = JSON.parse(localStorage.getItem("kv_cache") || "[]"); } catch (e) {}
      try { if (!pending.length) pending = JSON.parse(localStorage.getItem("kv_pending") || "[]"); } catch (e) {}
      try { if (!Object.keys(lastRead).length) lastRead = JSON.parse(localStorage.getItem("kv_lastRead") || "{}"); } catch (e) {}
    }
  });

  // Kunci percakapan: "g" untuk grup, "u:nama" untuk chat pribadi
  function convPeer(m) {
    return String(m.name).toLowerCase() === myName.toLowerCase() ? m.to : m.name;
  }
  function convKey(m) {
    return m.to ? "u:" + String(convPeer(m)).toLowerCase() : "g";
  }
  function trimCache() {
    var cnt = {};
    for (var i = cache.length - 1; i >= 0; i--) {
      var k = convKey(cache[i]);
      cnt[k] = (cnt[k] || 0) + 1;
      if (cnt[k] > 60) cache.splice(i, 1);
    }
  }
  function saveLastRead() { kvSet("lastRead", lastRead); }

  function saveCache() {
    trimCache();
    // jaga total ukuran tetap wajar (maks ~40 MB)
    var size = 0, i;
    for (i = 0; i < cache.length; i++) size += (cache[i].data ? cache[i].data.length : 100);
    while (size > 40000000 && cache.length > 1) {
      var o = cache.shift();
      size -= (o.data ? o.data.length : 100);
    }
    kvSet("cache", cache);
  }
  function savePending() { kvSet("pending", pending); return true; }

  // Simpan juga foto & voice note supaya tetap tampil saat dibuka offline
  function strip(m) {
    var o = { name: m.name, type: m.type || "text", text: m.text, lat: m.lat, lng: m.lng, time: m.time, cid: m.cid, to: m.to, ts: m.ts };
    if (m.type === "image" || m.type === "audio") o.data = m.data;
    return o;
  }

  function setOffline(v) {
    offline = v;
    $("offBar").style.display = v ? "block" : "none";
    updateRoomSub();
  }

  function showPending(p) {
    if (!curConv || convKey({ name: myName, to: p.to }) !== curConv) return;
    var el = addMsg({
      name: myName, type: p.type, text: p.text, data: p.data,
      lat: p.lat, lng: p.lng, time: "⏳ menunggu koneksi"
    });
    el.classList.add("pending");
    pendingEls.push(el);
  }

  function queueMsg(p) {
    pending.push(p);
    showPending(p);
    kvSet("pending", pending).then(function (ok) {
      if (!ok) addSys("Penyimpanan offline penuh. Pesan terakhir mungkin tidak tersimpan kalau aplikasi ditutup.");
    });
  }

  function flushPending() {
    if (!pending.length || !socket) return;
    var list = pending;
    pending = [];
    savePending();
    pendingEls.forEach(function (el) { if (el.parentNode) el.parentNode.removeChild(el); });
    pendingEls = [];
    list.forEach(function (p) { socket.emit("chat", p); });
  }

  // Kirim langsung kalau online. Kalau offline: semua jenis pesan masuk antrean.
  function send(payload) {
    if (!socket) return false;
    if (curPeer) payload.to = curPeer;
    if (!payload.cid) payload.cid = Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
    if (socket.connected) { socket.emit("chat", payload); return true; }
    queueMsg(payload);
    return true;
  }

  window.addEventListener("offline", function () { if (socket) setOffline(true); });
  window.addEventListener("online", function () { if (socket && !socket.connected) socket.connect(); });

  // ----- Emoji (jalan juga saat offline) -----
  var EMOJIS = ("😀 😃 😄 😁 😆 😅 😂 🤣 😊 😇 🙂 😉 😍 🥰 😘 😋 😛 😜 🤪 😎 🤩 🥳 😏 😒 😞 😔 😟 😕 🙁 😣 😖 😫 😩 🥺 😢 😭 😤 😠 😡 🤬 🤯 😳 🥵 🥶 😱 😨 😰 😥 😓 🤗 🤔 🤭 🤫 😶 😐 😑 😬 🙄 😯 😮 😲 🥱 😴 🤤 😷 🤒 🤕 🤢 🤮 🥴 😵 🤠 " +
    "👍 👎 👌 ✌️ 🤞 🤟 🤘 👏 🙌 🙏 💪 👋 🤝 ❤️ 🧡 💛 💚 💙 💜 🖤 💔 💕 💖 🔥 ✨ ⭐ 🎉 🎊 🎁 🏆 💯 ✅ ❌ ⚡ 💥 💤 💩 👀 🙈 🙉 🙊 " +
    "🍕 🍔 🍟 🍜 🍚 🍗 🍩 🍫 ☕ 🧋 🍺 🎮 🎵 🎧 📷 📱 💻 🚗 🏍️ ✈️ 🏠 🌙 ☀️ 🌧️ 🌈 🐱 🐶 🐔 🌸").split(" ");

  (function () {
    var panel = $("emojiPanel");
    EMOJIS.forEach(function (em) {
      var b = document.createElement("button");
      b.type = "button";
      b.textContent = em;
      b.onclick = function () {
        $("input").value += em;
        toggleSendMic();
      };
      panel.appendChild(b);
    });
  })();

  $("emojiBtn").onclick = function (e) {
    e.stopPropagation();
    closeMenu();
    $("usersPanel").style.display = "none";
    var p = $("emojiPanel");
    p.style.display = p.style.display === "flex" ? "none" : "flex";
  };

  document.addEventListener("click", function (e) {
    var p = $("emojiPanel");
    if (p.style.display === "flex" && !p.contains(e.target)) p.style.display = "none";
    var u = $("usersPanel");
    if (u.style.display === "block" && !u.contains(e.target)) u.style.display = "none";
  });

  // ----- Daftar user online -----
  var onlineUsers = [];
  function closeUsers() { $("usersPanel").style.display = "none"; }

  function renderUsers() {
    var p = $("usersPanel");
    p.innerHTML = "";
    p.appendChild(mk("div", "uhead", "Online sekarang"));
    var others = onlineUsers.filter(function (u) { return u !== myName; });
    if (!others.length) p.appendChild(mk("div", "uempty", "Belum ada orang lain yang online."));
    others.forEach(function (u) {
      var row = mk("div", "urow");
      row.appendChild(mk("span", null, u));
      var b = mk("button", null, "📞");
      b.type = "button";
      b.onclick = function () { closeUsers(); startCall(u); };
      row.appendChild(b);
      p.appendChild(row);
    });
  }

  $("callsBtn").onclick = function (e) {
    e.stopPropagation();
    if (curPeer) { startCall(curPeer); return; }   // di chat pribadi: langsung telepon orangnya
    $("emojiPanel").style.display = "none";
    closeMenu();
    var p = $("usersPanel");
    if (p.style.display === "block") { p.style.display = "none"; return; }
    renderUsers();
    p.style.display = "block";
  };

  // ----- Telepon suara (WebRTC) -----
  var call = null;
  var iceServers = [{ urls: "stun:stun.l.google.com:19302" }];

  function loadIce() {
    var t = localStorage.getItem("chat_token");
    if (!t) return;
    fetch("/api/ice?token=" + encodeURIComponent(t))
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d && d.iceServers) iceServers = d.iceServers; })
      .catch(function () {});
  }

  var ringCtx = null, ringTimer = null;
  function ringStart() {
    try {
      ringCtx = ringCtx || new (window.AudioContext || window.webkitAudioContext)();
      if (ringCtx.state === "suspended") ringCtx.resume();
    } catch (e) { return; }
    function beep() {
      try {
        var o = ringCtx.createOscillator(), g = ringCtx.createGain();
        o.frequency.value = 440;
        g.gain.value = 0.15;
        o.connect(g);
        g.connect(ringCtx.destination);
        o.start();
        o.stop(ringCtx.currentTime + 0.4);
      } catch (e) {}
      if (navigator.vibrate) navigator.vibrate([300, 200, 300]);
    }
    beep();
    ringTimer = setInterval(beep, 1500);
  }
  function ringStop() {
    clearInterval(ringTimer);
    ringTimer = null;
    if (navigator.vibrate) navigator.vibrate(0);
  }

  function showCallUI(name, status, kind) {
    $("callName").textContent = name;
    $("callStatus").textContent = status;
    $("callUI").style.display = "flex";
    $("callAccept").style.display = kind === "incoming" ? "block" : "none";
    $("callMute").style.display = kind === "active" ? "block" : "none";
    $("callHang").textContent = kind === "incoming" ? "Tolak" : "Tutup";
  }

  function newCall(peer, role) {
    return { peer: peer, role: role, pc: null, stream: null, ice: [], remoteSet: false,
             offer: null, timer: null, tick: null, startAt: 0 };
  }

  function getMic() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || !window.RTCPeerConnection) {
      return Promise.reject(new Error("unsupported"));
    }
    return navigator.mediaDevices.getUserMedia({ audio: true });
  }

  function makePC() {
    var pc = new RTCPeerConnection({ iceServers: iceServers });
    call.pc = pc;
    pc.onicecandidate = function (e) {
      if (e.candidate && socket && call) {
        var c = e.candidate;
        socket.emit("call:ice", {
          to: call.peer,
          candidate: { candidate: c.candidate, sdpMid: c.sdpMid, sdpMLineIndex: c.sdpMLineIndex }
        });
      }
    };
    pc.ontrack = function (e) {
      var a = $("remoteAudio");
      a.srcObject = e.streams[0];
      var pr = a.play();
      if (pr && pr.catch) pr.catch(function () {});
    };
    pc.onconnectionstatechange = function () {
      if (!call || call.pc !== pc) return;
      if (pc.connectionState === "connected") onConnected();
      else if (pc.connectionState === "failed") {
        endCall(true, "Panggilan gagal tersambung. Jaringan mungkin butuh server TURN.");
      }
    };
    return pc;
  }

  function onConnected() {
    if (!call || call.startAt) return;
    clearTimeout(call.timer);
    call.startAt = Date.now();
    showCallUI(call.peer, "Tersambung 0:00", "active");
    call.tick = setInterval(function () {
      if (!call) return;
      $("callStatus").textContent = "Tersambung " + fmtTime(Math.floor((Date.now() - call.startAt) / 1000));
    }, 500);
  }

  function flushIce() {
    if (!call || !call.pc) return;
    call.remoteSet = true;
    call.ice.forEach(function (c) { call.pc.addIceCandidate(c).catch(function () {}); });
    call.ice = [];
  }

  function startCall(peer) {
    if (call) return;
    if (!socket || !socket.connected) { addSys("Telepon butuh koneksi ke server (internet, atau WiFi/hotspot yang sama dengan server)."); return; }
    call = newCall(peer, "caller");
    var mine = call;
    showCallUI(peer, "Memanggil...", "calling");
    getMic().then(function (stream) {
      if (call !== mine) { stream.getTracks().forEach(function (t) { t.stop(); }); return; }
      mine.stream = stream;
      var pc = makePC();
      stream.getTracks().forEach(function (t) { pc.addTrack(t, stream); });
      return pc.createOffer().then(function (offer) {
        return pc.setLocalDescription(offer);
      }).then(function () {
        if (call !== mine) return;
        socket.emit("call:offer", {
          to: peer,
          sdp: { type: pc.localDescription.type, sdp: pc.localDescription.sdp }
        });
        mine.timer = setTimeout(function () {
          if (call === mine) endCall(true, peer + " tidak menjawab");
        }, 45000);
      });
    }).catch(function () {
      if (call === mine) endCall(false, "Tidak bisa memulai telepon. Izinkan mikrofon (butuh https).");
    });
  }

  function acceptCall() {
    if (!call || call.role !== "callee" || call.pc) return;
    var mine = call;
    ringStop();
    clearTimeout(mine.timer);
    showCallUI(mine.peer, "Menghubungkan...", "calling");
    getMic().then(function (stream) {
      if (call !== mine) { stream.getTracks().forEach(function (t) { t.stop(); }); return; }
      mine.stream = stream;
      var pc = makePC();
      stream.getTracks().forEach(function (t) { pc.addTrack(t, stream); });
      return pc.setRemoteDescription(mine.offer).then(function () {
        flushIce();
        return pc.createAnswer();
      }).then(function (ans) {
        return pc.setLocalDescription(ans);
      }).then(function () {
        if (call !== mine) return;
        socket.emit("call:answer", {
          to: mine.peer,
          sdp: { type: pc.localDescription.type, sdp: pc.localDescription.sdp }
        });
      });
    }).catch(function () {
      if (call === mine) endCall(true, "Tidak bisa menerima telepon. Izinkan mikrofon (butuh https).");
    });
  }

  function endCall(notifyPeer, msg) {
    if (!call) return;
    var c = call;
    call = null;
    clearTimeout(c.timer);
    clearInterval(c.tick);
    ringStop();
    if (notifyPeer && socket && socket.connected) socket.emit("call:end", { to: c.peer });
    try { if (c.pc) c.pc.close(); } catch (e) {}
    if (c.stream) c.stream.getTracks().forEach(function (t) { t.stop(); });
    $("remoteAudio").srcObject = null;
    $("callUI").style.display = "none";
    $("callMute").textContent = "🎙️ Bisukan";
    if (c.startAt) {
      addSys("📞 Panggilan dengan " + c.peer + " selesai (" + fmtTime(Math.floor((Date.now() - c.startAt) / 1000)) + ")");
    } else if (msg) {
      addSys(msg);
    }
  }

  function notifyCall(name) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    var opts = { body: "Panggilan masuk", icon: "/icon-192.png", tag: "call", renotify: true,
                 requireInteraction: true, vibrate: [300, 200, 300] };
    if (swReg && swReg.showNotification) swReg.showNotification("📞 " + name + " menelepon", opts);
    else { try { new Notification("📞 " + name + " menelepon", opts); } catch (e) {} }
  }

  $("callAccept").onclick = acceptCall;
  $("callHang").onclick = function () {
    if (!call) return;
    if (call.role === "callee" && !call.pc) {
      // menolak panggilan masuk
      if (socket) socket.emit("call:reject", { to: call.peer });
      endCall(false, null);
    } else {
      endCall(true, null);
    }
  };
  $("callMute").onclick = function () {
    if (!call || !call.stream) return;
    var tr = call.stream.getAudioTracks();
    var on = tr.length && tr[0].enabled;
    tr.forEach(function (t) { t.enabled = !on; });
    $("callMute").textContent = on ? "🔇 Dibisukan" : "🎙️ Bisukan";
  };

  // Menerima sinyal telepon dari server
  function bindCallEvents() {
    socket.on("call:offer", function (d) {
      if (call) { socket.emit("call:busy", { to: d.from }); return; }
      call = newCall(d.from, "callee");
      var mine = call;
      mine.offer = d.sdp;
      showCallUI(d.from, "Panggilan masuk...", "incoming");
      ringStart();
      if (document.hidden) notifyCall(d.from);
      mine.timer = setTimeout(function () {
        if (call === mine) endCall(true, "Panggilan tak terjawab dari " + d.from);
      }, 45000);
    });

    socket.on("call:answer", function (d) {
      if (!call || call.role !== "caller" || d.from !== call.peer || !call.pc) return;
      clearTimeout(call.timer);
      $("callStatus").textContent = "Menghubungkan...";
      call.pc.setRemoteDescription(d.sdp).then(flushIce).catch(function () {
        endCall(true, "Panggilan gagal.");
      });
    });

    socket.on("call:ice", function (d) {
      if (!call || d.from !== call.peer) return;
      if (call.remoteSet && call.pc) call.pc.addIceCandidate(d.candidate).catch(function () {});
      else call.ice.push(d.candidate);
    });

    socket.on("call:reject", function (d) {
      if (call && d.from === call.peer) endCall(false, d.from + " menolak panggilan");
    });
    socket.on("call:busy", function (d) {
      if (call && d.from === call.peer) endCall(false, d.from + " sedang dalam panggilan lain");
    });
    socket.on("call:end", function (d) {
      if (!call || d.from !== call.peer) return;
      endCall(false, d.reason === "offline" ? d.from + " sedang offline" : null);
    });
  }

  // ===== Layar: Beranda, Cari, Pengaturan, Ruang chat =====
  var SCREENS = { home: "home", search: "searchScr", settings: "settingsScr", room: "room" };

  function showScreen(name) {
    Object.keys(SCREENS).forEach(function (k) {
      $(SCREENS[k]).classList.toggle("on", k === name);
    });
    $("nav").style.display = name === "room" ? "none" : "flex";
    $("navHome").classList.toggle("active", name === "home");
    $("navSearch").classList.toggle("active", name === "search");
    $("navSettings").classList.toggle("active", name === "settings");
    closeMenu();
    $("emojiPanel").style.display = "none";
    $("usersPanel").style.display = "none";
  }

  function isOnline(name) {
    var n = String(name).toLowerCase();
    return onlineUsers.some(function (u) { return String(u).toLowerCase() === n; });
  }
  function isMine(m) { return String(m.name).toLowerCase() === myName.toLowerCase(); }

  function updateRoomSub() {
    var el = $("online");
    if (offline) { el.textContent = "● offline"; el.style.color = "#fbbf24"; return; }
    if (curPeer) {
      var on = isOnline(curPeer);
      el.textContent = on ? "● online" : "tidak online";
      el.style.color = on ? "#4ade80" : "#94a3b8";
    } else {
      el.textContent = "● " + onlineCount + " online";
      el.style.color = "#4ade80";
    }
  }

  // Penanda "sudah dibaca" per percakapan
  function markRead(key) {
    var mx = lastRead[key] || 0;
    cache.forEach(function (m) {
      if (convKey(m) === key && (m.ts || 0) > mx) mx = m.ts;
    });
    if (mx !== (lastRead[key] || 0)) { lastRead[key] = mx; saveLastRead(); }
  }
  function unreadCount(key) {
    var n = 0, lr = lastRead[key] || 0;
    cache.forEach(function (m) {
      if (convKey(m) === key && !isMine(m) && (m.ts || 0) > lr) n++;
    });
    return n;
  }

  // ----- Beranda: daftar percakapan -----
  function previewLine(m, isGroup) {
    var t = preview(m);
    if (isMine(m)) return "Kamu: " + t;
    return (isGroup ? m.name + ": " : "") + t;
  }

  function renderHome() {
    var list = $("convList");
    var map = { g: { key: "g", peer: null, last: null } };
    cache.forEach(function (m) {
      var k = convKey(m);
      if (!map[k]) map[k] = { key: k, peer: m.to ? convPeer(m) : null, last: null };
      map[k].last = m;
    });
    var rows = Object.keys(map).map(function (k) { return map[k]; });
    rows.sort(function (a, b) {
      if (a.key === "g") return -1;
      if (b.key === "g") return 1;
      return ((b.last && b.last.ts) || 0) - ((a.last && a.last.ts) || 0);
    });
    list.innerHTML = "";
    var total = 0;
    rows.forEach(function (c) {
      var n = unreadCount(c.key);
      total += n;
      var row = mk("div", "conv");
      var av = mk("div", "ava" + (c.peer ? "" : " g"), c.peer ? c.peer.charAt(0).toUpperCase() : "👥");
      if (c.peer && isOnline(c.peer)) av.appendChild(mk("span", "dot"));
      row.appendChild(av);
      var mid = mk("div", "cmid");
      mid.appendChild(mk("div", "cname", c.peer || "Grup Umum"));
      mid.appendChild(mk("div", "cprev", c.last ? previewLine(c.last, !c.peer) : "Ngobrol bareng semua orang"));
      row.appendChild(mid);
      var side = mk("div", "cside");
      side.appendChild(mk("span", null, c.last ? (c.last.time || "") : ""));
      if (n > 0) side.appendChild(mk("span", "badge", n > 99 ? "99+" : String(n)));
      row.appendChild(side);
      row.onclick = function () { openConv(c.key, c.peer); };
      list.appendChild(row);
    });
    if (rows.length === 1) {
      list.appendChild(mk("div", "uempty", "Mau chat pribadi? Buka tab Cari, lalu cari username temanmu."));
    }
    var nb = $("navBadge");
    nb.style.display = total > 0 ? "flex" : "none";
    nb.textContent = total > 99 ? "99+" : String(total);
  }

  // ----- Ruang chat -----
  function renderRoom() {
    box.innerHTML = "";
    pendingEls = [];
    cache.forEach(function (m) { if (convKey(m) === curConv) addMsg(m); });
    pending.forEach(showPending);
    markRead(curConv);
    renderHome();
  }

  function openConv(key, peer) {
    curConv = key;
    curPeer = peer || null;
    $("roomTitle").textContent = peer ? peer : "Grup Umum";
    $("input").placeholder = peer ? "Pesan untuk " + peer + "..." : "Ketik pesan...";
    box.className = peer ? "dm" : "";
    $("typing").textContent = "";
    showScreen("room");
    renderRoom();
    updateRoomSub();
    try { window.history.pushState({ room: 1 }, ""); } catch (e) {}
  }

  function closeRoom(fromPop) {
    curConv = null;
    curPeer = null;
    stopRec(true);
    showScreen("home");
    renderHome();
    if (!fromPop && window.history.state && window.history.state.room) {
      try { window.history.back(); } catch (e) {}
    }
  }
  window.addEventListener("popstate", function () { if (curConv) closeRoom(true); });
  $("backBtn").onclick = function () { closeRoom(false); };

  $("navHome").onclick = function () { showScreen("home"); renderHome(); };
  $("navSearch").onclick = function () {
    showScreen("search");
    doSearch();
    setTimeout(function () { $("q").focus(); }, 50);
  };
  $("navSettings").onclick = function () {
    showScreen("settings");
    updateProfile();
    updateNotifState();
  };

  // ----- Cari username -----
  function userRow(u) {
    var row = mk("div", "conv");
    var av = mk("div", "ava", u.charAt(0).toUpperCase());
    if (isOnline(u)) av.appendChild(mk("span", "dot"));
    row.appendChild(av);
    var mid = mk("div", "cmid");
    mid.appendChild(mk("div", "cname", u));
    mid.appendChild(mk("div", "cprev", isOnline(u) ? "Online" : "Ketuk untuk mulai chat"));
    row.appendChild(mid);
    row.onclick = function () { openConv("u:" + u.toLowerCase(), u); };
    return row;
  }

  function doSearch() {
    var q = $("q").value.trim();
    var res = $("searchRes");
    if (!q) {
      res.innerHTML = "";
      res.appendChild(mk("div", "uhead", "Online sekarang"));
      var others = onlineUsers.filter(function (u) { return String(u).toLowerCase() !== myName.toLowerCase(); });
      if (!others.length) res.appendChild(mk("div", "uempty", "Ketik username untuk mencari orang."));
      others.forEach(function (u) { res.appendChild(userRow(u)); });
      return;
    }
    var t = localStorage.getItem("chat_token");
    fetch("/api/search?q=" + encodeURIComponent(q) + "&token=" + encodeURIComponent(t))
      .then(function (r) { return r.ok ? r.json() : Promise.reject(new Error("x")); })
      .then(function (d) {
        if ($("q").value.trim() !== q) return;   // abaikan hasil lama
        res.innerHTML = "";
        if (!d.users.length) { res.appendChild(mk("div", "uempty", "Username tidak ditemukan.")); return; }
        d.users.forEach(function (u) { res.appendChild(userRow(u)); });
      })
      .catch(function () {
        if ($("q").value.trim() !== q) return;
        res.innerHTML = "";
        res.appendChild(mk("div", "uempty", "Tidak bisa mencari. Cek koneksi internet."));
      });
  }
  var searchTimer;
  $("q").addEventListener("input", function () {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(doSearch, 300);
  });

  // ----- Pengaturan -----
  function updateProfile() {
    $("profName").textContent = myName;
    $("profAva").textContent = myName ? myName.charAt(0).toUpperCase() : "?";
  }

  function updateNotifState() {
    var el = $("notifState"), b = $("notifBtn2");
    if (!("Notification" in window)) {
      el.textContent = "Browser ini tidak mendukung notifikasi.";
      b.style.display = "none";
      return;
    }
    var p = Notification.permission;
    if (p === "granted") {
      el.textContent = "Aktif ✓ Notifikasi muncul saat aplikasi sedang di latar belakang.";
      b.style.display = "none";
    } else if (p === "denied") {
      el.textContent = "Diblokir. Aktifkan lewat pengaturan browser/aplikasi.";
      b.style.display = "none";
    } else {
      el.textContent = "Belum aktif.";
      b.style.display = "block";
    }
  }
  $("notifBtn2").onclick = function () { $("notifBtn").onclick(); };

  function setPwHint(t, c) {
    $("pwHint").textContent = t;
    $("pwHint").className = c || "";
  }
  $("pwBtn").onclick = function () {
    var o = $("pwOld").value, n = $("pwNew").value, n2 = $("pwNew2").value;
    if (!o || !n || !n2) { setPwHint("Isi semua kolom dulu.", "bad"); return; }
    if (n.length < 4) { setPwHint("Password baru minimal 4 karakter.", "bad"); return; }
    if (n !== n2) { setPwHint("Password baru dan ulangannya tidak sama.", "bad"); return; }
    $("pwBtn").disabled = true;
    fetch("/api/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: localStorage.getItem("chat_token"), oldPassword: o, newPassword: n })
    })
      .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
      .then(function (res) {
        $("pwBtn").disabled = false;
        if (!res.ok) { setPwHint(res.data.error || "Gagal mengganti password.", "bad"); return; }
        $("pwOld").value = ""; $("pwNew").value = ""; $("pwNew2").value = "";
        setPwHint("Password berhasil diganti ✓", "ok");
      })
      .catch(function () {
        $("pwBtn").disabled = false;
        setPwHint("Tidak bisa terhubung ke server.", "bad");
      });
  };

  // ----- Mulai chat setelah login -----
  function startChat(username, token) {
    storeReady.then(function () { startChat2(username, token); });
  }
  function startChat2(username, token) {
    myName = username;
    $("auth").style.display = "none";
    curConv = null;
    curPeer = null;
    pendingEls = [];
    showScreen("home");
    updateProfile();
    renderHome();
    if (typeof io === "undefined") {
      $("convList").appendChild(mk("div", "uempty", "Gagal memuat. Buka ulang saat ada internet."));
      return;
    }
    if (socket) socket.disconnect();

    socket = io({ auth: { token: token } });
    updateNotifBar();
    updateNotifState();
    if (!navigator.onLine) setOffline(true);

    socket.on("connect", function () {
      setOffline(false);
      updateNotifBar();
      flushPending();
      loadIce();
    });
    socket.on("disconnect", function () {
      setOffline(true);
      if (call && !call.startAt) endCall(false, "Koneksi terputus");
    });
    socket.on("connect_error", function (err) {
      if (err && err.message === "unauthorized") {
        localStorage.removeItem("chat_token");
        socket.disconnect();
        socket = null;
        updateNotifBar();
        setOffline(false);
        if (curConv) closeRoom(false);
        $("auth").style.display = "flex";
        setMode("login");
        setHint("Sesi habis, silakan masuk lagi.", "bad");
      } else {
        setOffline(true);
      }
    });

    // Riwayat dari server: grup + semua chat pribadi milik kita
    socket.on("history2", function (d) {
      var g = d && Array.isArray(d.group) ? d.group : [];
      var dm = d && Array.isArray(d.dms) ? d.dms : [];
      cache = g.concat(dm).map(strip);
      if (!lastRead.__init) {   // pertama kali: riwayat lama dianggap sudah dibaca
        cache.forEach(function (m) {
          var k = convKey(m);
          if ((m.ts || 0) > (lastRead[k] || 0)) lastRead[k] = m.ts || 0;
        });
        lastRead.__init = 1;
        saveLastRead();
      }
      saveCache();
      if (curConv) renderRoom(); else renderHome();
    });

    socket.on("chat", function (m) {
      var k = convKey(m);
      cache.push(strip(m));
      saveCache();
      if (curConv === k) {
        addMsg(m);
        markRead(k);
      }
      if (!isMine(m)) {
        notify(m);
        if (document.hidden) { unread++; updateTitle(); }
      }
      renderHome();
    });

    socket.on("system", function (t) { if (curConv === "g") addSys(t); });

    socket.on("users", function (list) {
      onlineUsers = list;
      renderUsers();
      updateRoomSub();
      renderHome();
      if ($("searchScr").classList.contains("on") && !$("q").value.trim()) doSearch();
    });
    bindCallEvents();

    socket.on("online", function (n) { onlineCount = n; updateRoomSub(); });

    var typingTimer;
    socket.on("typing", function (d) {
      var name = d && d.name ? d.name : String(d);
      var inThisChat = d && d.dm
        ? (curPeer && curPeer.toLowerCase() === String(name).toLowerCase())
        : curConv === "g";
      if (!inThisChat) return;
      $("typing").textContent = curPeer ? "sedang mengetik..." : name + " sedang mengetik...";
      clearTimeout(typingTimer);
      typingTimer = setTimeout(function () { $("typing").textContent = ""; }, 1500);
    });
  }

  $("logout").onclick = function () {
    stopRec(true);
    endCall(true, null);
    localStorage.removeItem("chat_token");
    localStorage.removeItem("chat_user");
    pending = []; savePending();
    cache = []; saveCache();
    lastRead = {}; saveLastRead();
    setOffline(false);
    if (socket) socket.disconnect();
    socket = null;
    updateNotifBar();
    box.innerHTML = "";
    curConv = null; curPeer = null;
    showScreen("home");
    renderHome();
    $("u").value = "";
    $("p").value = "";
    setMode("login");
    $("auth").style.display = "flex";
  };

  // Auto-login: langsung masuk pakai akun tersimpan (jalan juga saat offline)
  var saved = localStorage.getItem("chat_token");
  var savedUser = localStorage.getItem("chat_user");
  if (saved && savedUser) {
    startChat(savedUser, saved);
  } else if (saved) {
    fetch("/api/me?token=" + encodeURIComponent(saved))
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (d) {
          localStorage.setItem("chat_user", d.username);
          startChat(d.username, saved);
        }
      })
      .catch(function () {});
  }
</script>
</body>
</html>`;

app.get("/", (req, res) => res.send(HTML));

// ---------- SOCKET (hanya user yang sudah login) ----------
const HISTORY_FILE = path.join(DATA_DIR, "messages.json");
const HISTORY_MAX = 60;
let history = []; // 60 pesan grup terakhir (juga disimpan ke disk, aman saat server restart)
let dms = {};     // chat pribadi: "userA|userB" (huruf kecil, urut abjad) -> 60 pesan terakhir
try {
  const h = JSON.parse(fs.readFileSync(HISTORY_FILE, "utf8"));
  if (Array.isArray(h)) {
    history = h.slice(-HISTORY_MAX);            // format lama (hanya grup)
  } else if (h && typeof h === "object") {
    if (Array.isArray(h.group)) history = h.group.slice(-HISTORY_MAX);
    if (h.dms && typeof h.dms === "object") {
      Object.keys(h.dms).forEach((k) => {
        if (Array.isArray(h.dms[k])) dms[k] = h.dms[k].slice(-HISTORY_MAX);
      });
    }
  }
} catch (e) {}
let histTimer = null;
function saveHistory() {
  clearTimeout(histTimer);
  histTimer = setTimeout(() => {
    try { fs.writeFileSync(HISTORY_FILE, JSON.stringify({ group: history, dms: dms })); } catch (e) {}
  }, 1000);
}
function dmKey(a, b) { return [String(a).toLowerCase(), String(b).toLowerCase()].sort().join("|"); }
// Semua chat pribadi milik satu user (untuk dikirim saat dia tersambung)
function dmsFor(username) {
  const me = String(username).toLowerCase();
  const out = [];
  Object.keys(dms).forEach((k) => {
    if (k.split("|").indexOf(me) !== -1) out.push.apply(out, dms[k]);
  });
  return out;
}
const seen = new Set(); // anti pesan dobel (kiriman ulang dari antrean offline)
function isDuplicate(username, cid) {
  if (!cid) return false;
  const k = username + ":" + cid;
  if (seen.has(k)) return true;
  seen.add(k);
  if (seen.size > 3000) seen.delete(seen.values().next().value);
  return false;
}

function timeNow() {
  return new Date().toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });
}

// Periksa & bersihkan kiriman dari client (jangan percaya data mentah)
function buildMessage(username, p) {
  if (typeof p === "string") p = { type: "text", text: p };
  if (!p || typeof p !== "object") return null;

  const msg = { name: username, type: "text", time: timeNow(), ts: Date.now() };
  // Chat pribadi: "to" harus user yang terdaftar dan bukan diri sendiri
  if (p.to !== undefined && p.to !== null && p.to !== "") {
    const target = users[String(p.to).toLowerCase()];
    if (!target || target.username.toLowerCase() === String(username).toLowerCase()) return null;
    msg.to = target.username;
  }
  if (typeof p.cid === "string" && /^[a-z0-9]{6,30}$/.test(p.cid)) msg.cid = p.cid;

  if (p.type === "image") {
    const d = String(p.data || "");
    if (d.length > 1500000) return null;
    if (!/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(d)) return null;
    msg.type = "image";
    msg.data = d;

  } else if (p.type === "audio") {
    const d = String(p.data || "");
    if (d.length > 3500000) return null;
    const m = /^data:audio\/[a-z0-9.+-]+(?:;[a-z0-9=.+-]+)*;base64,/i.exec(d.slice(0, 150));
    if (!m) return null;
    if (!/^[A-Za-z0-9+\/=]+$/.test(d.slice(m[0].length))) return null;
    msg.type = "audio";
    msg.data = d;

  } else if (p.type === "location") {
    const lat = Number(p.lat), lng = Number(p.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) return null;
    if (Math.abs(lat) > 90 || Math.abs(lng) > 180) return null;
    msg.type = "location";
    msg.lat = lat;
    msg.lng = lng;

  } else {
    const text = String(p.text || "").trim().slice(0, 500);
    if (!text) return null;
    msg.text = text;
  }
  return msg;
}

io.use((socket, next) => {
  const username = sessions.get(String((socket.handshake.auth || {}).token || ""));
  if (!username) return next(new Error("unauthorized"));
  socket.username = username;
  next();
});

function onlineUsers() {
  const set = new Set();
  for (const [, s] of io.sockets.sockets) if (s.username) set.add(s.username);
  return Array.from(set);
}
function broadcastUsers() {
  io.emit("users", onlineUsers());
}

const CALL_EVENTS = ["call:offer", "call:answer", "call:ice", "call:reject", "call:busy", "call:end"];

io.on("connection", (socket) => {
  socket.join("u:" + socket.username); // semua tab/perangkat milik user yang sama
  socket.emit("history2", { group: history, dms: dmsFor(socket.username) });
  io.emit("system", socket.username + " bergabung");
  io.emit("online", io.engine.clientsCount);
  broadcastUsers();

  socket.on("chat", (p) => {
    const msg = buildMessage(socket.username, p); // nama diambil dari akun, tidak bisa dipalsukan
    if (!msg) return;
    if (isDuplicate(socket.username, msg.cid)) return;
    if (msg.to) {
      // Chat pribadi: simpan, lalu kirim hanya ke pengirim & penerima (semua perangkat mereka)
      const k = dmKey(msg.name, msg.to);
      (dms[k] = dms[k] || []).push(msg);
      if (dms[k].length > HISTORY_MAX) dms[k].shift();
      saveHistory();
      io.to("u:" + msg.name).to("u:" + msg.to).emit("chat", msg);
      return;
    }
    history.push(msg);
    if (history.length > HISTORY_MAX) history.shift();
    saveHistory();
    io.emit("chat", msg);
  });

  socket.on("typing", (d) => {
    const target = d && typeof d.to === "string" ? users[d.to.toLowerCase()] : null;
    if (target) io.to("u:" + target.username).emit("typing", { name: socket.username, dm: true });
    else if (!d || !d.to) socket.broadcast.emit("typing", { name: socket.username, dm: false });
  });

  // Telepon (WebRTC): server hanya meneruskan sinyal ke user tujuan.
  // Suara mengalir langsung antar HP, tidak lewat server ini.
  CALL_EVENTS.forEach((ev) => {
    socket.on(ev, (d) => {
      if (!d || typeof d.to !== "string" || d.to === socket.username) return;
      if (JSON.stringify(d).length > 30000) return;
      const room = "u:" + d.to;
      if (ev === "call:offer" && !io.sockets.adapter.rooms.has(room)) {
        return socket.emit("call:end", { from: d.to, reason: "offline" });
      }
      const out = { from: socket.username };
      if (d.sdp) out.sdp = d.sdp;
      if (d.candidate) out.candidate = d.candidate;
      io.to(room).emit(ev, out);
    });
  });

  socket.on("disconnect", () => {
    io.emit("system", socket.username + " keluar");
    io.emit("online", io.engine.clientsCount);
    broadcastUsers();
  });
});

server.listen(PORT, () => {
  const proto = tlsOpts ? "https" : "http";
  console.log("Chat jalan di " + proto + "://localhost:" + PORT);
  if (LAN_MODE) {
    if (!tlsOpts) {
      console.log("PERINGATAN: sertifikat https gagal dibuat (openssl tidak ada).");
      console.log("Chat teks tetap jalan di jaringan lokal, tapi mikrofon & telepon butuh https.");
      console.log("Pasang openssl lalu hapus folder certs/ dan jalankan ulang.");
    }
    console.log("Teman di WiFi/hotspot yang sama buka salah satu alamat ini:");
    lanIPs().forEach((ip) => console.log("  " + proto + "://" + ip + ":" + PORT));
  }
});
