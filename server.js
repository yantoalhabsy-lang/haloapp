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

const express = require("express");
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 5e6 }); // izinkan kiriman sampai ~5 MB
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
  return { username: u.username, name: u.name || u.username, about: u.about || "", avatar: u.avatar || "" };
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
function convSummaries(username) {
  const me = username.toLowerCase();
  const reads = (users[me] && users[me].reads) || {};
  const out = [];
  for (const key of Object.keys(dms)) {
    const parts = key.split("|");
    if (!parts.includes(me)) continue;
    const peerLower = parts[0] === me ? parts[1] : parts[0];
    const peer = users[peerLower];
    const list = dms[key];
    if (!peer || !list.length) continue;
    const last = list[list.length - 1];
    const lastRead = reads[key] || 0;
    const unread = list.filter((m) => m.name.toLowerCase() !== me && (m.ts || 0) > lastRead).length;
    out.push({
      peer: peer.username,
      last: { name: last.name, type: last.type, text: last.text, ts: last.ts },
      unread,
    });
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
  const servers = [{ urls: "stun:stun.l.google.com:19302" }];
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
var CACHE = "chat-v2";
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
  #logout{padding:6px 12px;font-size:12px;background:#475569;height:auto}
  #notifBar{display:none;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px;background:#1d4ed8;font-size:13px}
  #notifBtn{height:34px;padding:0 14px;background:#fff;color:#1d4ed8;font-size:13px;flex-shrink:0}
  .screen{position:fixed;inset:0;display:none;flex-direction:column;background:#0f172a}
  #home{z-index:1}
  #conv{z-index:2}
  .overlay{z-index:3}
  .hbtn{background:transparent;color:#e2e8f0;height:38px;min-width:38px;padding:0 10px;font-size:22px;border-radius:50%}
  header h1{font-size:20px}
  .convhead{justify-content:flex-start;gap:10px;padding:10px 12px}
  .convinfo{flex:1;min-width:0}
  #convName{font-weight:700;font-size:16px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  #convStatus{font-size:12px;color:#4ade80;min-height:14px}
  #messages.dm .name{display:none}
  .avatar{width:48px;height:48px;border-radius:50%;background:#334155;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:20px;overflow:hidden;flex-shrink:0}
  .avatar img,#callAvatar img{width:100%;height:100%;object-fit:cover}
  .avatar.sm{width:38px;height:38px;font-size:16px}
  .avatar.big{width:110px;height:110px;font-size:44px}
  .avatar.huge{width:150px;height:150px;font-size:60px}
  .page{flex:1;overflow-y:auto;display:none}
  .searchbox{padding:10px 14px}
  .searchbox input{width:100%;padding:12px 16px;border-radius:24px;border:none;outline:none;background:#1e293b;color:#e2e8f0;font-size:16px}
  .crow{display:flex;align-items:center;gap:12px;padding:10px 16px;cursor:pointer}
  .crow:active{background:#1e293b}
  .cmid{flex:1;min-width:0}
  .cname{font-weight:600;font-size:16px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .cname.missed{color:#f87171}
  .cprev{font-size:14px;color:#94a3b8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
  .cright{display:flex;flex-direction:column;align-items:flex-end;gap:4px;flex-shrink:0}
  .ctime{font-size:12px;color:#94a3b8}
  .ctime.unread{color:#22c55e}
  .badge{min-width:22px;height:22px;border-radius:11px;background:#22c55e;color:#fff;font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:center;padding:0 6px}
  .cbtn{height:36px;width:44px;padding:0;background:#22c55e;font-size:16px}
  .sect{padding:14px 16px 4px;font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.5px}
  .empty{padding:24px 16px;text-align:center;color:#94a3b8;font-size:14px}
  #fab{position:absolute;right:18px;bottom:84px;width:58px;height:58px;border-radius:18px;background:#22c55e;font-size:26px;padding:0;display:flex;align-items:center;justify-content:center;box-shadow:0 6px 18px rgba(0,0,0,.45)}
  #tabs{display:flex;background:#1e293b;border-top:1px solid #334155;padding-bottom:env(safe-area-inset-bottom,0px)}
  .tabbtn{flex:1;background:transparent;color:#94a3b8;border-radius:0;height:64px;font-size:12px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;padding:0}
  .tabbtn span{font-size:20px;padding:2px 18px;border-radius:14px}
  .tabbtn.active{color:#fff}
  .tabbtn.active span{background:#334155}
  .pcard{display:flex;flex-direction:column;align-items:center;gap:8px;padding:36px 20px}
  #pName{font-size:22px;font-weight:700}
  #pUser{font-size:14px;color:#94a3b8}
  #pAbout{font-size:15px;color:#cbd5e1;text-align:center}
  #editProfileBtn{height:44px;margin-top:12px}
  #menu{display:none;position:fixed;right:10px;top:54px;min-width:200px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:6px;z-index:6;box-shadow:0 8px 24px rgba(0,0,0,.4)}
  #menu button{display:block;width:100%;background:transparent;text-align:left;height:46px;border-radius:10px;padding:0 14px;font-weight:500;color:#e2e8f0}
  #menu button:active{background:#334155}
  .epbody{display:flex;flex-direction:column;align-items:stretch;gap:8px;padding:24px 20px;overflow-y:auto}
  .avwrap{position:relative;align-self:center;margin-bottom:6px}
  #epCam{position:absolute;right:-4px;bottom:2px;background:#fff;color:#000;height:44px}
  #epUser{text-align:center;color:#94a3b8;font-size:14px;margin-bottom:10px}
  .epbody label{font-size:12px;color:#94a3b8;margin-top:6px}
  .epbody input{padding:13px;border-radius:12px;border:1px solid #334155;outline:none;background:#1e293b;color:#e2e8f0;font-size:16px;width:100%}
  .epbody input:focus{border-color:#2563eb}
  #epSave{height:46px;margin-top:14px}
  #epRemove{background:transparent;color:#f87171;height:40px}
  .offbar{display:none;padding:8px 14px;background:#b45309;font-size:13px;text-align:center}
  #toast{display:none;position:fixed;left:50%;transform:translateX(-50%);bottom:96px;max-width:90%;background:#334155;color:#fff;padding:10px 16px;border-radius:20px;font-size:14px;z-index:40;text-align:center;box-shadow:0 6px 18px rgba(0,0,0,.4)}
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

<div id="home" class="screen">
  <header>
    <h1>Haloapp</h1>
    <div class="right"><button id="menuBtn" class="hbtn" type="button">⋮</button></div>
  </header>
  <div id="notifBar">
    <span>🔔 Aktifkan notifikasi supaya tahu kalau ada chat baru</span>
    <button id="notifBtn">Aktifkan</button>
  </div>
  <div class="offbar">📴 Tidak ada koneksi. Pesan, foto, voice note &amp; lokasi tetap bisa dikirim dan akan terkirim otomatis saat online. Telepon butuh internet.</div>

  <div class="page" id="tabChat">
    <div class="searchbox"><input id="searchInput" placeholder="Cari..." autocomplete="off"></div>
    <div id="chatList"></div>
  </div>
  <div class="page" id="tabCalls">
    <div class="sect">Sedang online</div>
    <div id="onlineList"></div>
    <div class="sect">Riwayat panggilan</div>
    <div id="callList"></div>
  </div>
  <div class="page" id="tabProfile">
    <div class="pcard">
      <div id="pAvatar" class="avatar big"></div>
      <div id="pName"></div>
      <div id="pUser"></div>
      <div id="pAbout"></div>
      <button type="button" id="editProfileBtn">Edit profil</button>
    </div>
  </div>

  <button id="fab" type="button">💬</button>
  <nav id="tabs">
    <button type="button" class="tabbtn active" data-tab="tabChat"><span>💬</span>Chat</button>
    <button type="button" class="tabbtn" data-tab="tabCalls"><span>📞</span>Panggilan</button>
    <button type="button" class="tabbtn" data-tab="tabProfile"><span>👤</span>Profil</button>
  </nav>
</div>

<div id="conv" class="screen">
  <header class="convhead">
    <button id="backBtn" class="hbtn" type="button">←</button>
    <div id="convAvatar" class="avatar sm"></div>
    <div class="convinfo"><div id="convName"></div><div id="convStatus"></div></div>
    <button id="convCall" class="hbtn" type="button">📞</button>
  </header>
  <div class="offbar">📴 Tidak ada koneksi. Pesan, foto, voice note &amp; lokasi tetap bisa dikirim dan akan terkirim otomatis saat online. Telepon butuh internet.</div>
<div id="messages"></div>
<div id="typing"></div>

<div id="attachMenu">
  <button type="button" id="pickCamera">📷  Kamera</button>
  <button type="button" id="pickGallery">🖼️  Galeri</button>
  <button type="button" id="pickLoc">📍  Lokasi</button>
</div>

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

<input type="file" id="fileCamera" accept="image/*" capture="environment" style="display:none">
<input type="file" id="fileGallery" accept="image/*" style="display:none">

<div id="menu">
  <button type="button" id="mEdit">👤  Edit profil</button>
  <button type="button" id="mNotif">🔔  Notifikasi</button>
  <button type="button" id="mLogout">🚪  Keluar</button>
</div>

<div id="editProfile" class="screen overlay">
  <header>
    <button id="epBack" class="hbtn" type="button">←</button>
    <h1 style="flex:1;margin-left:10px">Edit profil</h1>
  </header>
  <div class="epbody">
    <div class="avwrap">
      <div id="epAvatar" class="avatar huge"></div>
      <button type="button" id="epCam" class="ico">📷</button>
    </div>
    <div id="epUser"></div>
    <label for="epName">Nama</label>
    <input id="epName" maxlength="25" autocomplete="off">
    <label for="epAbout">Info</label>
    <input id="epAbout" maxlength="80" autocomplete="off" placeholder="Hai, saya pakai Haloapp">
    <button type="button" id="epSave">Simpan</button>
    <button type="button" id="epRemove">Hapus foto</button>
  </div>
</div>
<input type="file" id="fileAvatar" accept="image/*" style="display:none">

<div id="newChat" class="screen overlay">
  <header>
    <button id="ncBack" class="hbtn" type="button">←</button>
    <h1 style="flex:1;margin-left:10px">Chat baru</h1>
  </header>
  <div class="searchbox"><input id="ncSearch" placeholder="Cari nama atau username..." autocomplete="off"></div>
  <div class="page" id="ncList" style="display:block"></div>
</div>

<div id="toast"></div>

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
    var opts = {
      body: preview(m),
      icon: "/icon-192.png",
      badge: "/icon-192.png",
      tag: "chat",
      renotify: true,
      vibrate: [100, 50, 100]
    };
    if (swReg && swReg.showNotification) {
      swReg.showNotification(dispName(m.name), opts);
    } else {
      try { new Notification(dispName(m.name), opts); } catch (e) {}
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
        if (localStorage.getItem("chat_user") !== res.data.username) wipeLocal();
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
    d.appendChild(mk("div", "name", dispName(m.name)));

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

    d.appendChild(mk("div", "time", m.ts ? clock(m.ts) : m.time));
    box.appendChild(d);
    box.scrollTop = box.scrollHeight;
    return d;
  }
  function addLine(t) {
    box.appendChild(mk("div", "sys", t));
    box.scrollTop = box.scrollHeight;
  }
  // Pemberitahuan singkat (toast); ikut tampil di chat kalau sedang dibuka
  function addSys(t) {
    toast(t);
    if (curConv) addLine(t);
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
    emitTyping();
  });

  // ----- Data lokal: profil, daftar chat, riwayat, antrean offline -----
  var offline = false;
  var profiles = {};    // username huruf kecil -> {username, name, about, avatar}
  var convs = {};       // id -> {id, type, peer, unread, last}
  var msgs = {};        // id -> [pesan]
  var calls = [];       // riwayat panggilan
  var curConv = null;   // chat yang sedang dibuka ("public" atau "dm:username")
  var onlineUsers = [];
  var pending = [];     // antrean offline: [{conv, p}]
  var pendingEls = [];
  var layers = [];      // layar yang terbuka di atas beranda (untuk tombol kembali)

  function loadJSON(k, def) {
    try { var v = JSON.parse(localStorage.getItem(k)); return v == null ? def : v; } catch (e) { return def; }
  }
  function saveJSON(k, v) {
    try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; }
  }
  function loadLocal() {
    convs = loadJSON("hc_convs", {});
    if (!convs["public"]) convs["public"] = { id: "public", type: "public", peer: "", unread: 0, last: null };
    msgs = loadJSON("hc_msgs", {});
    profiles = loadJSON("hc_profiles", {});
    pending = loadJSON("hc_pending", []);
    calls = loadJSON("hc_calls", []);
  }
  function wipeLocal() {
    ["hc_convs", "hc_msgs", "hc_profiles", "hc_pending", "hc_calls"].forEach(function (k) {
      localStorage.removeItem(k);
    });
    convs = {}; msgs = {}; profiles = {}; pending = []; calls = [];
  }
  function saveConvs() { saveJSON("hc_convs", convs); }
  function savePending() { return saveJSON("hc_pending", pending); }

  function strip(m) {
    return { name: m.name, to: m.to, type: m.type || "text", text: m.text, lat: m.lat, lng: m.lng, time: m.time, ts: m.ts };
  }
  var persistTimer = null;
  function persistMsgs() {
    if (persistTimer) return;
    persistTimer = setTimeout(function () {
      persistTimer = null;
      var out = {};
      Object.keys(msgs).forEach(function (id) { out[id] = msgs[id].slice(-60).map(strip); });
      saveJSON("hc_msgs", out);
    }, 600);
  }

  function setOffline(v) {
    offline = v;
    var bars = document.querySelectorAll(".offbar");
    for (var i = 0; i < bars.length; i++) bars[i].style.display = v ? "block" : "none";
  }

  var toastTimer;
  function toast(t) {
    var el = $("toast");
    el.textContent = t;
    el.style.display = "block";
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.style.display = "none"; }, 3000);
  }

  // ----- Nama, waktu, avatar -----
  function convIdOf(peer) { return "dm:" + peer.toLowerCase(); }
  function profileOf(u) {
    return profiles[String(u || "").toLowerCase()] || { username: u, name: u, about: "", avatar: "" };
  }
  function dispName(u) {
    var p = profiles[String(u || "").toLowerCase()];
    return p && p.name ? p.name : u;
  }
  function canon(u) {
    var p = profiles[String(u || "").toLowerCase()];
    return p ? p.username : u;
  }
  function pad(n) { return n < 10 ? "0" + n : "" + n; }
  function clock(ts) { var d = new Date(ts); return pad(d.getHours()) + ":" + pad(d.getMinutes()); }
  function listTime(ts) {
    if (!ts) return "";
    var d = new Date(ts), n = new Date();
    if (d.toDateString() === n.toDateString()) return clock(ts);
    var y = new Date(n.getTime() - 86400000);
    if (d.toDateString() === y.toDateString()) return "Kemarin";
    return pad(d.getDate()) + "/" + pad(d.getMonth() + 1) + "/" + String(d.getFullYear()).slice(2);
  }
  function hueOf(str) {
    var h = 0;
    for (var i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) % 360;
    return h;
  }
  function setAvatar(el, p, name) {
    el.innerHTML = "";
    if (p && typeof p.avatar === "string" && p.avatar.indexOf("data:image/jpeg;base64,") === 0) {
      var img = document.createElement("img");
      img.alt = "";
      img.src = p.avatar;
      el.appendChild(img);
      el.style.background = "#334155";
    } else {
      var nm = name || "?";
      el.textContent = nm.trim().charAt(0).toUpperCase() || "?";
      el.style.background = "hsl(" + hueOf(nm) + ",45%,38%)";
    }
  }

  // ----- Pesan tertunda (offline) -----
  function showPending(item) {
    var p = item.p;
    var el = addMsg({
      name: myName, type: p.type, text: p.text, data: p.data,
      lat: p.lat, lng: p.lng, time: "⏳ menunggu koneksi"
    });
    el.classList.add("pending");
    pendingEls.push(el);
  }

  function queueMsg(item) {
    pending.push(item);
    if (!savePending()) {
      pending.pop();
      addSys("Penyimpanan offline penuh. Pesan belum bisa disimpan.");
      return;
    }
    if (item.conv === curConv) showPending(item);
  }

  function emitMsg(conv, payload) {
    if (conv === "public") {
      socket.emit("chat", payload);
    } else {
      socket.emit("dm", Object.assign({ to: conv.slice(3) }, payload));
    }
  }

  function flushPending() {
    if (!pending.length || !socket) return;
    var list = pending;
    pending = [];
    savePending();
    pendingEls.forEach(function (el) { if (el.parentNode) el.parentNode.removeChild(el); });
    pendingEls = [];
    list.forEach(function (it) { emitMsg(it.conv, it.p); });
  }

  // Kirim langsung kalau online. Kalau offline: semua jenis pesan masuk antrean.
  function send(payload) {
    if (!socket || !curConv) return false;
    if (socket.connected) { emitMsg(curConv, payload); return true; }
    queueMsg({ conv: curConv, p: payload });
    return true;
  }

  function emitTyping() {
    if (!socket || !socket.connected || !curConv) return;
    if (curConv === "public") socket.emit("typing");
    else socket.emit("dm:typing", { to: curConv.slice(3) });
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
    var p = $("emojiPanel");
    p.style.display = p.style.display === "flex" ? "none" : "flex";
  };

  document.addEventListener("click", function (e) {
    var p = $("emojiPanel");
    if (p.style.display === "flex" && !p.contains(e.target)) p.style.display = "none";
    var mn = $("menu");
    if (mn.style.display === "block" && !mn.contains(e.target)) mn.style.display = "none";
  });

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
    setAvatar($("callAvatar"), profileOf(name), dispName(name));
    $("callName").textContent = dispName(name);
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
    if (!socket || !socket.connected) { addSys("Telepon butuh internet."); return; }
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
    logCall(c);
    if (c.startAt) {
      addSys("📞 Panggilan dengan " + c.peer + " selesai (" + fmtTime(Math.floor((Date.now() - c.startAt) / 1000)) + ")");
    } else if (msg) {
      addSys(msg);
    }
  }

  function notifyCall(name) {
    name = dispName(name);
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
      call.declined = true;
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

  // ----- Navigasi layar (tombol kembali HP ikut berfungsi) -----
  function pushLayer(name) {
    layers.push(name);
    history.pushState({ l: layers.length }, "");
  }
  function backLayer() {
    if (layers.length) history.back();
  }
  function hideLayerUI(name) {
    if (name === "conv") {
      $("conv").style.display = "none";
      if (rec && rec.state !== "inactive") stopRec(true);
      curConv = null;
      $("typing").textContent = "";
      $("emojiPanel").style.display = "none";
      closeMenu();
      renderChatList();
    } else if (name === "edit") {
      $("editProfile").style.display = "none";
    } else if (name === "new") {
      $("newChat").style.display = "none";
    }
  }
  window.addEventListener("popstate", function () {
    if (layers.length) hideLayerUI(layers.pop());
  });
  function hideAllScreens() {
    layers = [];
    ["home", "conv", "editProfile", "newChat"].forEach(function (id) { $(id).style.display = "none"; });
    curConv = null;
    closeHomeMenu();
  }

  // ----- Tab bawah -----
  function showTab(id) {
    ["tabChat", "tabCalls", "tabProfile"].forEach(function (t) {
      $(t).style.display = t === id ? "block" : "none";
    });
    var btns = document.querySelectorAll(".tabbtn");
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle("active", btns[i].getAttribute("data-tab") === id);
    }
    $("fab").style.display = id === "tabChat" ? "flex" : "none";
  }
  (function () {
    var btns = document.querySelectorAll(".tabbtn");
    for (var i = 0; i < btns.length; i++) {
      btns[i].onclick = function () { showTab(this.getAttribute("data-tab")); };
    }
  })();

  // ----- Menu titik tiga -----
  function closeHomeMenu() { $("menu").style.display = "none"; }
  $("menuBtn").onclick = function (e) {
    e.stopPropagation();
    var m = $("menu");
    m.style.display = m.style.display === "block" ? "none" : "block";
  };
  $("mEdit").onclick = function () { closeHomeMenu(); openEditProfile(); };
  $("mNotif").onclick = function () {
    closeHomeMenu();
    if (!("Notification" in window)) { toast("Browser tidak mendukung notifikasi."); return; }
    if (Notification.permission === "default") $("notifBtn").onclick();
    else if (Notification.permission === "granted") toast("Notifikasi sudah aktif ✓");
    else toast("Notifikasi diblokir. Aktifkan lewat pengaturan browser.");
  };
  $("mLogout").onclick = function () { closeHomeMenu(); doLogout(); };

  // ----- Daftar chat -----
  function prevText(c) {
    if (!c.last) return c.type === "public" ? "Obrolan untuk semua orang" : "";
    var who = "";
    if (c.last.mine) who = "Kamu: ";
    else if (c.type === "public" && c.last.who) who = dispName(c.last.who) + ": ";
    return who + c.last.preview;
  }
  function convTitle(c) { return c.type === "public" ? "Ruang Umum" : dispName(c.peer); }

  function chatRow(c) {
    var title = convTitle(c);
    var row = mk("div", "crow");
    var av = mk("div", "avatar");
    if (c.type === "public") { av.textContent = "💬"; av.style.background = "#2563eb"; }
    else setAvatar(av, profileOf(c.peer), title);
    var mid = mk("div", "cmid");
    mid.appendChild(mk("div", "cname", title));
    mid.appendChild(mk("div", "cprev", prevText(c)));
    var right = mk("div", "cright");
    right.appendChild(mk("div", "ctime" + (c.unread > 0 ? " unread" : ""), c.last ? listTime(c.last.ts) : ""));
    if (c.unread > 0) right.appendChild(mk("div", "badge", c.unread > 99 ? "99+" : String(c.unread)));
    row.appendChild(av);
    row.appendChild(mid);
    row.appendChild(right);
    row.onclick = function () { openConv(c.id, false); };
    return row;
  }

  function renderChatList() {
    var list = $("chatList");
    list.innerHTML = "";
    var q = $("searchInput").value.trim().toLowerCase();
    var ids = Object.keys(convs).filter(function (id) { return id !== "public" && convs[id].last; });
    ids.sort(function (a, b) { return (convs[b].last.ts || 0) - (convs[a].last.ts || 0); });
    ids.unshift("public");
    var shown = 0;
    ids.forEach(function (id) {
      var c = convs[id];
      if (q && convTitle(c).toLowerCase().indexOf(q) === -1) return;
      shown++;
      list.appendChild(chatRow(c));
    });
    if (!shown) list.appendChild(mk("div", "empty", "Tidak ditemukan."));
    else if (ids.length === 1 && !q) list.appendChild(mk("div", "empty", "Ketuk tombol 💬 untuk mulai chat pribadi."));
  }
  $("searchInput").addEventListener("input", renderChatList);

  function touchConv(id, m, peer) {
    var c = convs[id];
    if (!c) c = convs[id] = { id: id, type: id === "public" ? "public" : "dm", peer: peer || "", unread: 0, last: null };
    if (peer) c.peer = peer;
    c.last = { preview: preview(m), ts: m.ts || Date.now(), mine: m.name === myName, who: m.name };
    return c;
  }
  function pushMsg(id, m) {
    var arr = msgs[id] = msgs[id] || [];
    arr.push(m);
    if (arr.length > 100) arr.shift();
    persistMsgs();
  }

  // ----- Buka percakapan -----
  function renderConv() {
    box.innerHTML = "";
    box.className = curConv === "public" ? "" : "dm";
    (msgs[curConv] || []).forEach(addMsg);
    pendingEls = [];
    pending.forEach(function (it) { if (it.conv === curConv) showPending(it); });
    box.scrollTop = box.scrollHeight;
  }

  function updateConvHeader() {
    if (!curConv) return;
    var av = $("convAvatar");
    if (curConv === "public") {
      av.innerHTML = "";
      av.textContent = "💬";
      av.style.background = "#2563eb";
      $("convName").textContent = "Ruang Umum";
      $("convStatus").textContent = onlineUsers.length + " online";
      $("convCall").style.display = "none";
    } else {
      var peer = canon(curConv.slice(3));
      setAvatar(av, profileOf(peer), dispName(peer));
      $("convName").textContent = dispName(peer);
      var on = onlineUsers.some(function (u) { return u.toLowerCase() === peer.toLowerCase(); });
      $("convStatus").textContent = on ? "online" : "";
      $("convCall").style.display = "block";
    }
  }

  function openDm(id) {
    if (!socket || !socket.connected) return;
    socket.emit("dm:open", { with: id.slice(3) }, function (list) {
      list = list || [];
      msgs[id] = list;
      persistMsgs();
      if (list.length) {
        var last = list[list.length - 1];
        touchConv(id, last, last.name === myName ? last.to : last.name);
        saveConvs();
      }
      if (curConv === id) renderConv();
    });
  }

  function openConv(id, replace) {
    var c = convs[id];
    curConv = id;
    if (c) { c.unread = 0; saveConvs(); }
    if (replace) {
      layers.push("conv");
      history.replaceState({ l: layers.length }, "");
    } else {
      pushLayer("conv");
    }
    updateConvHeader();
    renderConv();
    $("conv").style.display = "flex";
    if (id !== "public") openDm(id);
    renderChatList();
  }

  $("backBtn").onclick = backLayer;
  $("convCall").onclick = function () {
    if (curConv && curConv !== "public") startCall(canon(curConv.slice(3)));
  };

  // ----- Chat baru -----
  function renderNewChat() {
    var list = $("ncList");
    list.innerHTML = "";
    var q = $("ncSearch").value.trim().toLowerCase();
    var arr = Object.keys(profiles).map(function (k) { return profiles[k]; }).filter(function (p) {
      if (p.username.toLowerCase() === myName.toLowerCase()) return false;
      return !q || p.username.toLowerCase().indexOf(q) > -1 || (p.name || "").toLowerCase().indexOf(q) > -1;
    });
    arr.sort(function (a, b) { return (a.name || a.username).toLowerCase() < (b.name || b.username).toLowerCase() ? -1 : 1; });
    if (!arr.length) list.appendChild(mk("div", "empty", q ? "Tidak ditemukan." : "Belum ada pengguna lain yang terdaftar."));
    arr.forEach(function (p) {
      var row = mk("div", "crow");
      var av = mk("div", "avatar");
      setAvatar(av, p, p.name || p.username);
      var mid = mk("div", "cmid");
      mid.appendChild(mk("div", "cname", p.name || p.username));
      mid.appendChild(mk("div", "cprev", p.about || "@" + p.username));
      row.appendChild(av);
      row.appendChild(mid);
      row.onclick = function () {
        $("newChat").style.display = "none";
        layers.pop();
        openConv(convIdOf(p.username), true);
      };
      list.appendChild(row);
    });
  }
  function openNewChat() {
    $("ncSearch").value = "";
    renderNewChat();
    $("newChat").style.display = "flex";
    pushLayer("new");
  }
  $("fab").onclick = openNewChat;
  $("ncBack").onclick = backLayer;
  $("ncSearch").addEventListener("input", renderNewChat);

  // ----- Tab Panggilan -----
  function logCall(c) {
    var status = c.startAt ? "ok" : (c.role === "callee" ? (c.declined ? "declined" : "missed") : "unanswered");
    calls.unshift({
      peer: c.peer, dir: c.role === "caller" ? "out" : "in", status: status,
      dur: c.startAt ? Math.floor((Date.now() - c.startAt) / 1000) : 0, ts: Date.now()
    });
    if (calls.length > 50) calls.pop();
    saveJSON("hc_calls", calls);
    renderCalls();
  }
  function callLabel(c) {
    if (c.status === "ok") return (c.dir === "out" ? "↗ Keluar" : "↙ Masuk") + " · " + fmtTime(c.dur);
    if (c.dir === "in") return "↙ " + (c.status === "declined" ? "Ditolak" : "Tak terjawab");
    return "↗ Tidak dijawab";
  }
  function callRow(peer, sub, c) {
    var row = mk("div", "crow");
    var av = mk("div", "avatar");
    setAvatar(av, profileOf(peer), dispName(peer));
    var mid = mk("div", "cmid");
    mid.appendChild(mk("div", "cname" + (c && c.dir === "in" && c.status !== "ok" ? " missed" : ""), dispName(peer)));
    mid.appendChild(mk("div", "cprev", sub));
    var right = mk("div", "cright");
    if (c) right.appendChild(mk("div", "ctime", listTime(c.ts)));
    var b = mk("button", "cbtn", "📞");
    b.type = "button";
    b.onclick = function () { startCall(canon(peer)); };
    right.appendChild(b);
    row.appendChild(av);
    row.appendChild(mid);
    row.appendChild(right);
    return row;
  }
  function renderCalls() {
    var ol = $("onlineList");
    ol.innerHTML = "";
    var others = onlineUsers.filter(function (u) { return u.toLowerCase() !== myName.toLowerCase(); });
    if (!others.length) ol.appendChild(mk("div", "empty", "Belum ada orang lain yang online."));
    others.forEach(function (u) { ol.appendChild(callRow(u, "Online", null)); });
    var cl = $("callList");
    cl.innerHTML = "";
    if (!calls.length) cl.appendChild(mk("div", "empty", "Belum ada riwayat panggilan."));
    calls.forEach(function (c) { cl.appendChild(callRow(c.peer, callLabel(c), c)); });
  }

  // ----- Tab Profil + Edit profil -----
  function renderProfile() {
    var p = profileOf(myName);
    setAvatar($("pAvatar"), p, p.name || myName);
    $("pName").textContent = p.name || myName;
    $("pUser").textContent = "@" + myName;
    $("pAbout").textContent = p.about || "Hai, saya pakai Haloapp";
  }
  function renderAll() {
    renderChatList();
    renderCalls();
    renderProfile();
  }

  var newAvatar; // undefined = tidak diubah, "" = hapus foto, data URL = foto baru
  function openEditProfile() {
    var p = profileOf(myName);
    newAvatar = undefined;
    $("epName").value = p.name || myName;
    $("epAbout").value = p.about || "";
    $("epUser").textContent = "@" + myName;
    setAvatar($("epAvatar"), p, p.name || myName);
    $("editProfile").style.display = "flex";
    pushLayer("edit");
  }
  $("editProfileBtn").onclick = openEditProfile;
  $("epBack").onclick = backLayer;
  $("epCam").onclick = function () { $("fileAvatar").click(); };
  $("epAvatar").onclick = function () { $("fileAvatar").click(); };

  function cropSquare(file, size, cb) {
    var r = new FileReader();
    r.onerror = function () { cb(null); };
    r.onload = function () {
      var img = new Image();
      img.onerror = function () { cb(null); };
      img.onload = function () {
        var sq = Math.min(img.width, img.height);
        var c = document.createElement("canvas");
        c.width = size;
        c.height = size;
        c.getContext("2d").drawImage(img, (img.width - sq) / 2, (img.height - sq) / 2, sq, sq, 0, 0, size, size);
        cb(c.toDataURL("image/jpeg", 0.8));
      };
      img.src = r.result;
    };
    r.readAsDataURL(file);
  }
  $("fileAvatar").onchange = function () {
    var f = this.files && this.files[0];
    this.value = "";
    if (!f) return;
    cropSquare(f, 128, function (url) {
      if (!url) { toast("Gagal memproses foto."); return; }
      newAvatar = url;
      setAvatar($("epAvatar"), { avatar: url }, $("epName").value || myName);
    });
  };
  $("epRemove").onclick = function () {
    newAvatar = "";
    setAvatar($("epAvatar"), { avatar: "" }, $("epName").value || myName);
  };
  $("epSave").onclick = function () {
    var body = { token: localStorage.getItem("chat_token"), name: $("epName").value, about: $("epAbout").value };
    if (newAvatar !== undefined) body.avatar = newAvatar;
    $("epSave").disabled = true;
    fetch("/api/profile", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    })
      .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); })
      .then(function (res) {
        $("epSave").disabled = false;
        if (!res.ok) { toast(res.d.error || "Gagal menyimpan."); return; }
        profiles[myName.toLowerCase()] = res.d;
        saveJSON("hc_profiles", profiles);
        renderAll();
        toast("Profil disimpan ✓");
        backLayer();
      })
      .catch(function () {
        $("epSave").disabled = false;
        toast("Butuh internet untuk menyimpan profil.");
      });
  };

  function loadProfiles() {
    var t = localStorage.getItem("chat_token");
    if (!t) return;
    fetch("/api/users?token=" + encodeURIComponent(t))
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (list) {
        if (!list) return;
        profiles = {};
        list.forEach(function (p) { profiles[p.username.toLowerCase()] = p; });
        saveJSON("hc_profiles", profiles);
        renderAll();
        updateConvHeader();
      })
      .catch(function () {});
  }

  // ----- Mulai chat setelah login -----
  function bumpHidden() {
    if (document.hidden) { unread++; updateTitle(); }
  }

  var typingTimer;
  function showTyping(text) {
    $("typing").textContent = text;
    clearTimeout(typingTimer);
    typingTimer = setTimeout(function () { $("typing").textContent = ""; }, 1500);
  }

  function startChat(username, token) {
    myName = username;
    $("auth").style.display = "none";
    if (typeof io === "undefined") {
      toast("Gagal memuat. Buka ulang saat ada internet.");
      return;
    }
    if (socket) socket.disconnect();

    loadLocal();
    hideAllScreens();
    $("home").style.display = "flex";
    showTab("tabChat");
    renderAll();

    socket = io({ auth: { token: token } });
    updateNotifBar();
    if (!navigator.onLine) setOffline(true);

    socket.on("connect", function () {
      setOffline(false);
      flushPending(); // kirim pesan yang tertunda
      loadIce();
      loadProfiles();
      if (curConv && curConv !== "public") openDm(curConv);
    });
    socket.on("disconnect", function () {
      setOffline(true);
      if (call && !call.startAt) endCall(false, "Koneksi terputus");
    });

    socket.on("connect_error", function (err) {
      if (err && err.message === "unauthorized") {
        // sesi tidak berlaku lagi (mis. server restart) -> login ulang
        localStorage.removeItem("chat_token");
        socket.disconnect();
        socket = null;
        hideAllScreens();
        updateNotifBar();
        setOffline(false);
        $("auth").style.display = "flex";
        setMode("login");
        setHint("Sesi habis, silakan masuk lagi.", "bad");
      } else {
        setOffline(true); // cuma masalah koneksi, akan dicoba lagi otomatis
      }
    });

    // Riwayat Ruang Umum
    socket.on("history", function (list) {
      msgs["public"] = list;
      persistMsgs();
      if (list.length) touchConv("public", list[list.length - 1]);
      saveConvs();
      if (curConv === "public") renderConv();
      renderChatList();
    });

    // Ringkasan chat pribadi (pesan terakhir + jumlah belum dibaca)
    socket.on("convs", function (list) {
      list.forEach(function (it) {
        var id = convIdOf(it.peer);
        var c = convs[id];
        if (!c) c = convs[id] = { id: id, type: "dm", peer: it.peer, unread: 0, last: null };
        c.peer = it.peer;
        c.unread = curConv === id ? 0 : it.unread;
        c.last = { preview: preview(it.last), ts: it.last.ts, mine: it.last.name === myName, who: it.last.name };
      });
      saveConvs();
      renderChatList();
    });

    // Pesan Ruang Umum
    socket.on("chat", function (m) {
      touchConv("public", m);
      pushMsg("public", m);
      if (curConv === "public") {
        addMsg(m);
      } else if (m.name !== myName) {
        convs["public"].unread = (convs["public"].unread || 0) + 1;
        toast(dispName(m.name) + ": " + preview(m));
      }
      saveConvs();
      renderChatList();
      if (m.name !== myName) { notify(m); bumpHidden(); }
    });

    // Pesan pribadi
    socket.on("dm", function (m) {
      var peer = m.name === myName ? m.to : m.name;
      var id = convIdOf(peer);
      if (!profiles[peer.toLowerCase()]) loadProfiles();
      var c = touchConv(id, m, peer);
      pushMsg(id, m);
      if (curConv === id) {
        addMsg(m);
        if (m.name !== myName && socket) socket.emit("read", { with: peer });
      } else if (m.name !== myName) {
        c.unread = (c.unread || 0) + 1;
        toast(dispName(m.name) + ": " + preview(m));
      }
      saveConvs();
      renderChatList();
      if (m.name !== myName) { notify(m); bumpHidden(); }
    });

    socket.on("users", function (list) {
      onlineUsers = list;
      renderCalls();
      updateConvHeader();
    });

    // Ada yang mengubah profilnya
    socket.on("profile", function (p) {
      profiles[p.username.toLowerCase()] = p;
      saveJSON("hc_profiles", profiles);
      renderAll();
      updateConvHeader();
    });

    socket.on("typing", function (name) {
      if (curConv === "public") showTyping(dispName(name) + " sedang mengetik...");
    });
    socket.on("dm:typing", function (d) {
      if (curConv && curConv === convIdOf(d.from)) showTyping("sedang mengetik...");
    });

    bindCallEvents();
  }

  function doLogout() {
    stopRec(true);
    endCall(true, null);
    localStorage.removeItem("chat_token");
    localStorage.removeItem("chat_user");
    wipeLocal();
    if (socket) socket.disconnect();
    socket = null;
    hideAllScreens();
    updateNotifBar();
    setOffline(false);
    box.innerHTML = "";
    $("u").value = "";
    $("p").value = "";
    setMode("login");
    $("auth").style.display = "flex";
  }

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
const history = []; // 60 pesan terakhir (di memori)
const HISTORY_MAX = 60;

function timeNow() {
  return new Date().toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });
}

// Periksa & bersihkan kiriman dari client (jangan percaya data mentah)
function buildMessage(username, p) {
  if (typeof p === "string") p = { type: "text", text: p };
  if (!p || typeof p !== "object") return null;

  const msg = { name: username, type: "text", time: timeNow(), ts: Date.now() };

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
  socket.emit("history", history);
  socket.emit("convs", convSummaries(socket.username));
  broadcastUsers();

  // ----- Ruang Umum -----
  socket.on("chat", (p) => {
    const msg = buildMessage(socket.username, p); // nama diambil dari akun, tidak bisa dipalsukan
    if (!msg) return;
    history.push(msg);
    if (history.length > HISTORY_MAX) history.shift();
    trimMedia(history, 8);
    io.emit("chat", msg);
  });
  socket.on("typing", () => socket.broadcast.emit("typing", socket.username));

  // ----- Chat pribadi 1 lawan 1 -----
  socket.on("dm", (p) => {
    if (!p || typeof p.to !== "string") return;
    const target = users[p.to.toLowerCase()];
    if (!target || target.username.toLowerCase() === socket.username.toLowerCase()) return;
    const msg = buildMessage(socket.username, p);
    if (!msg) return;
    msg.to = target.username;
    const key = dmKey(socket.username, target.username);
    const list = (dms[key] = dms[key] || []);
    list.push(msg);
    if (list.length > 100) list.shift();
    trimMedia(list, 8);
    saveDmsSoon();
    io.to("u:" + socket.username).to("u:" + target.username).emit("dm", msg);
  });

  // Buka percakapan: kirim riwayat + tandai sudah dibaca
  socket.on("dm:open", (d, cb) => {
    if (typeof cb !== "function") return;
    const t = d && typeof d.with === "string" ? users[d.with.toLowerCase()] : null;
    if (!t) return cb([]);
    const key = dmKey(socket.username, t.username);
    markRead(socket.username, key);
    cb((dms[key] || []).slice(-60));
  });
  socket.on("read", (d) => {
    const t = d && typeof d.with === "string" ? users[d.with.toLowerCase()] : null;
    if (t) markRead(socket.username, dmKey(socket.username, t.username));
  });
  socket.on("dm:typing", (d) => {
    const t = d && typeof d.to === "string" ? users[d.to.toLowerCase()] : null;
    if (t) io.to("u:" + t.username).emit("dm:typing", { from: socket.username });
  });

  // ----- Telepon (WebRTC): server hanya meneruskan sinyal -----
  CALL_EVENTS.forEach((ev) => {
    socket.on(ev, (d) => {
      if (!d || typeof d.to !== "string") return;
      const t = users[d.to.toLowerCase()];
      if (!t || t.username.toLowerCase() === socket.username.toLowerCase()) return;
      if (JSON.stringify(d).length > 30000) return;
      const room = "u:" + t.username;
      if (ev === "call:offer" && !io.sockets.adapter.rooms.has(room)) {
        return socket.emit("call:end", { from: t.username, reason: "offline" });
      }
      const out = { from: socket.username };
      if (d.sdp) out.sdp = d.sdp;
      if (d.candidate) out.candidate = d.candidate;
      io.to(room).emit(ev, out);
    });
  });

  socket.on("disconnect", () => broadcastUsers());
});

server.listen(PORT, () => console.log("Chat jalan di http://localhost:" + PORT));
