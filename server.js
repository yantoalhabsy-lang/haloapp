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
const ICON_192 = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAIAAADdvvtQAAAJSklEQVR42u2dW4xVVxnH/99ae5+zZ845DMPMUCi31AZS6IsK0ZLQaJoommh5KF6i1gep2sSGB1ATY2sTJSZGE0kvIqGGWPASm1BE21qMmBShDd4SrFSLUqKFUijMMGfPue69Ph/2UKEwdM5wOevM/H/PszI5a//2Wt9/r73WloVrToGQiWLYBYQCEQpEKBChQIRQIEKBCAUiFIgQCkQoEKFAhAIRQoEIBSIUiFAgQigQoUCEAhEKRCgQIRSIUCBCgQgFIoQCEQpEKBChQIRQIEKBCAUiFIgQCkQoEKFAhAIRCkQIBSIUiFAgQoEIoUCEAhEKRCgQIRSIUCDiJ0GH+S4QgcjkvBiqUIVTCnS1EYERpA6VhjabSHVyCmQEuQBRTqyBU6hSoKuBNWgkiKta6pLFc4NFc4O5/aY7P9lGoVpDj512h48lh4+nZ8raHUmUQ5pSoCsbeEQwGOuNfWbNyq5Vt+VvmRfYSV22KXD4WPrUgdovnqsfOZFOL0o2tfl7jbz9arMRpIqRmn76/dH6uwqzekfFSR0879MJ3y3ZcJsxGLuHfll97NlKPpAggHMUqMXeTFOkDt+9p7h6RQQgcTACM0nL5/NxCucQWADY/ZfG2k3DjQS5wNPi2sf5QABVJA6b7iutXhElKVQRmClhTzb0BhaqSFJ88N25ret6wgCJ8zR7+iiQMRiu6IbPFj60LN9MEdhJm9svPwYHFs0EyxeHG79YqtSVAo03cw2N6Efek//MHV1JitBiKhMGSFJ8eFn+7juiwVitpUBvR+pQjORrnyhkgzkxBqr48l2FWdNNowmhQJcffsoV/cC7cjfPtqmD4UILYAROMdBjVi3Px1X1rU/8u0SCO5fnVWnOBajio+/N50Pvnl94JJAImin6p8k73xGKcP66YBYTwZL5wZx+W0/8qqZ9EghoJHpjn53ZY4CpmLwu/1yjEMmCmbaR+HVr+TUCpSn6pxljOmxF+jqQdcjMHuPb6phfNZACAQvnsQkY48fjEOmgzuH9TigQoUCEAhEKRAgFIhSIUCBCgQihQIQCEQrULvTKNgi3tzkFaiepg9PRva2qo9sRO6V5BxFMyl+lOrrFM66qKkrdYgWq431Jrb3NKVD77RHB03+sb99TO3IidaoLBuzH3xd9bEWUzSficXMK1GacgzH45k/jh3dVcwHyoQA4frq552Bj/6Hm9+4pCQAz5lVsb3PWQO2ve4zB9j217z9ZGeiRad0SBggDlLpkVq/Zurv6yK6KMWMeVNDe5hTIgx9jUGvo5mcqPQXjHFI3moNShyRFf4/Z+tvqYOysuXQ4am9zCtTuyUshwOHj6aunXD5862v5qggtTp11B19JgEu8tN/e5hTIi9oZQLmqSaoy9hw3XFEPm1Og9pOF5Hn9phDJJW9xVUShLJhpLxmF2tucAnnwSwROMW/ALlsUDlc0vDBfBhZxTW9dYJfMD1Qvseu+vc0pkDcTGfD1TxamF2R4RAMLa2ANAouRmlqDBz5VzM5u8rM5BWr/IKSKxfOC7V/puWm2PT2sZ8p6pqynh/WGXrt1Xc9tt4Ru7AGgvc07lMn2INEInMOyReGzG3p3/7lx8GjinC6ZH6xcmp/WLe7tjoxpb3MK5MvTIKfoysmq5flVy/P/T9rju37tbU6BPJrLssPes3xkpIXr197mFMiXVG+lU5uziCZTBQpEKBChQIQCEQpECAUiFIhQIEKBCKFAhAIRCjR++ImMzuocjwRShRFUakqNxlInrnr34UufBAICixODrtZQ4TcP3nKdBKo4ftr59la1XyNQLpDjZ9zRkykAfnPu/J4B8PqQO3oyyYfiKNBYWINyVfe+2KRA55O93Pj8S803zqpvXyE2vt1qUYgd+2rOsQw6rwACRPDE3po13s3sxrdbrRDJX/+d/OpA3QiSlPKMHvqx71DzuRcbpS7x7XAP/74XpujKybd/PjIYu8BO9U8XZq/l1xr64PbYiI+bor0TyCmiHP5zKl23pZyVQc5NUXucwimM4P7H478dTYr+DT/w80l06tBblKcPNNb+sCwCY5CkU6umViBJYQTW4Bvb4m2/q80oip8TuqfbepIUfSV5Ym9tMHbf+VxpTp/JxMqeiIwWlmPUm9foil4Pa84dHZTtqD9Tdvf/ON6xvz6jJN6e8yoL15zy9kYMLIZivaHXrL2ze/XtUamrDSVAW3aUVhu664X6xp2VV06kvUXx+ZRgrwXK7sVGEyN1vXm2Xbk0d/utuYVzgr6ShIGM9fdXMf+/aU8zHX0WfC0HXR2M9V+vJfsPNX/zp/o//ptGOUQ58fyMad8FAiACI6g1UKlrYDG9aHqLkrtIIGtwtqLfuruwcmk+daMnNV/hNBpY7DvUfHBb7FRF5JoK1Ex1KNah2DUSdOXQlRfXCQfdd8DWZlWkilyIKCcK1Jt67A11F3WtNRiM9aqcIaeAcwgsduyrrX8sbiZ6HVagRBBYKURS7KjD7Ttmb3ymEQArsCEElxiBajkE5ir8IwWswQ9+Xdnws5FCJFGXZGdoXvMaWuG0w5aRO+9whayjL+5kyQ7EuOJHL0YgwAPb4s1PVWeURM+lPy7NTRKBrh1Z5VRt6NpN5Z3P1wZ6TJrSGwrUij0nh9znHxp+4aXmQI/hShwFai1w/fPVZM3G4SOvpX3ThPZQoJbj+r0PD58dcdOLtIcCjTtwOUVgsWN/ff2WskALEe1pDTOV7Xkzrt/36HBgkAsldVSCI9BE47qjPRSohbhe17Wbyzv31wd6hHGdAk04rrPooUCM6xTo+sX1vzfvfYRxnQK1FLjOra4/ub+2bksMxnXG+Nbiuo7G9S89Wg4M8ozrHIFajuuPx5ufqc4oMq5ToFbj+rnV9f5pxjnGdQrUij2vD7kvcHWdArUeuDQfCuM6BZpQ3eOQD4Wr6xRoInE9+ybyE3+offVHsQCM64zxrSX27kh+8vtaFtdzIRjXrzUdsC+sJYFummVfPpaGFsbwiCpOYa3eDYKXjyX5UMADzijQxMiHQnVYA13RLEYoEKFAhAIRQoEIBSIUiFAgQigQoUCEAhEKRAgFIhSIUCBCgQgFIoQCEQpEKBChQIRQIEKBCAUiFIgQCkQoEKFAhAIRQoEIBSIUiFAgQoEIoUCEAhEKRCgQIRSIUCBCgQgFIoQCEQpEKBCZjPwPEBhEohBgBWAAAAAASUVORK5CYII=", "base64");
const ICON_512 = Buffer.from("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", "base64");
app.get("/icon-192.png", (req, res) => res.type("image/png").send(ICON_192));
app.get("/icon-512.png", (req, res) => res.type("image/png").send(ICON_512));

const SW_JS = `
var CACHE = "chat-v5";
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
  .msg,.crow{-webkit-user-select:none;user-select:none;-webkit-touch-callout:none}
  .quote{background:rgba(0,0,0,.25);border-left:3px solid #fbbf24;border-radius:8px;padding:4px 8px;margin-bottom:4px;cursor:pointer}
  .qname{font-size:12px;font-weight:600;color:#fbbf24}
  .qtext{font-size:13px;opacity:.8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .fwdl{font-size:11px;opacity:.7;font-style:italic;margin-bottom:2px}
  .txt.del{font-style:italic;opacity:.7}
  .tick{color:#94a3b8;font-size:11px}
  .msg.me .tick{color:#bfdbfe}
  .msg.me .tick.rd{color:#4ade80}
  .reacts{display:flex;gap:4px;flex-wrap:wrap;margin-top:4px}
  .rchip{background:rgba(0,0,0,.3);border-radius:12px;padding:1px 8px;font-size:13px;cursor:pointer}
  .rchip.mine{outline:1px solid #22c55e}
  .msg.flash{outline:2px solid #fbbf24}
  #replyBar{display:none;align-items:center;gap:8px;padding:8px 14px;background:#1e293b;border-top:1px solid #334155;font-size:13px}
  #replyText{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#cbd5e1}
  #replyX{background:transparent;height:30px;padding:0 8px;color:#94a3b8;font-size:18px}
  #sheet{display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:25;align-items:flex-end;justify-content:center}
  #sheetBox{width:100%;max-width:480px;background:#1e293b;border-radius:20px 20px 0 0;padding:10px 8px calc(14px + env(safe-area-inset-bottom,0px));max-height:80vh;overflow-y:auto}
  .sreacts{display:flex;justify-content:space-around;padding:8px 4px 12px;border-bottom:1px solid #334155;margin-bottom:6px}
  .sreacts button{background:#334155;font-size:24px;width:48px;height:48px;border-radius:50%;padding:0}
  .sitem{display:block;width:100%;background:transparent;text-align:left;height:50px;padding:0 16px;font-weight:500;color:#e2e8f0;border-radius:12px;font-size:16px}
  .sitem:active{background:#334155}
  .sitem.danger{color:#f87171}
  .pin{font-size:12px;margin-left:4px;opacity:.8}
  #lsNameBox{display:none;align-items:center;gap:12px;padding:10px 16px}
  #lsName{flex:1;padding:12px;border-radius:12px;border:1px solid #334155;background:#1e293b;color:#e2e8f0;font-size:16px;outline:none}
  #lsDone{height:50px;margin:10px 16px}
  .check{width:26px;height:26px;border-radius:50%;border:2px solid #475569;display:flex;align-items:center;justify-content:center;font-size:14px;flex-shrink:0}
  .check.on{background:#22c55e;border-color:#22c55e}
  .infoname{font-size:22px;font-weight:700;text-align:center}
  .infosub{font-size:14px;color:#94a3b8;text-align:center}
  .dangerbtn{background:#ef4444;height:46px;margin-top:10px}
  .graybtn{background:#334155;height:46px;margin-top:6px}
  .adminbadge{font-size:11px;color:#22c55e;border:1px solid #22c55e;border-radius:8px;padding:1px 6px}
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

  /* ===== Pengaturan, wallpaper, emoji ===== */
  .srow{display:flex;align-items:center;gap:14px;padding:12px 16px;cursor:pointer}
  .srow:active{background:#1e293b}
  .srow .sic{font-size:22px;width:34px;text-align:center}
  .srow .stx{flex:1;min-width:0}
  .srow .stt{font-size:16px}
  .srow .sts{font-size:13px;color:#94a3b8;margin-top:2px}
  .stext{padding:4px 16px 10px;font-size:13px;color:#94a3b8;line-height:1.5}
  #netState{margin:8px 16px;padding:10px 12px;border-radius:12px;background:#1e293b;font-size:14px}
  .wpprev{height:200px;border-radius:16px;border:1px solid #334155;display:flex;flex-direction:column;justify-content:center;gap:8px;padding:14px;background-color:#0f172a}
  .wpprev .b{max-width:70%;padding:8px 12px;border-radius:14px;font-size:14px}
  .wpprev .b1{background:#1e293b;align-self:flex-start}
  .wpprev .b2{background:#2563eb;align-self:flex-end}
  .wpgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
  .wpsw{height:64px;border-radius:12px;border:2px solid transparent;cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:12px;color:#fff;background-color:#0f172a;text-shadow:0 1px 2px rgba(0,0,0,.6)}
  .wpsw.sel{border-color:#22c55e}
  #wpBody input[type=range]{padding:0;border:none;background:transparent;height:30px}
  #emojiPanel{flex-direction:column;flex-wrap:nowrap;max-height:290px;padding:0;gap:0}
  .emtabs{display:flex;gap:2px;padding:4px;border-bottom:1px solid #334155;background:#1e293b;flex:none;overflow-x:auto}
  #emojiPanel .emtabs button{width:40px;height:38px;font-size:20px;flex:none;border-radius:10px}
  #emojiPanel .emtabs button.on{background:#334155}
  .emgrid{display:flex;flex-wrap:wrap;padding:4px;overflow-y:auto}
  .emname{width:100%;padding:4px 8px;font-size:12px;color:#94a3b8}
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
  <div class="offbar">📴 Offline. Pesan, emoji, foto, voice note &amp; lokasi tetap bisa dibuat dan terkirim otomatis saat tersambung lagi. Telepon butuh koneksi ke server (internet, atau WiFi/hotspot yang sama).</div>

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

  <div class="page" id="tabSettings"></div>

  <button id="fab" type="button">💬</button>
  <nav id="tabs">
    <button type="button" class="tabbtn active" data-tab="tabChat"><span>💬</span>Chat</button>
    <button type="button" class="tabbtn" data-tab="tabCalls"><span>📞</span>Panggilan</button>
    <button type="button" class="tabbtn" data-tab="tabProfile"><span>👤</span>Profil</button>
    <button type="button" class="tabbtn" data-tab="tabSettings"><span>⚙️</span>Pengaturan</button>
  </nav>
</div>

<div id="conv" class="screen">
  <header class="convhead">
    <button id="backBtn" class="hbtn" type="button">←</button>
    <div id="convAvatar" class="avatar sm"></div>
    <div class="convinfo"><div id="convName"></div><div id="convStatus"></div></div>
    <button id="convCall" class="hbtn" type="button">📞</button>
    <button id="convMore" class="hbtn" type="button">⋮</button>
  </header>
  <div class="offbar">📴 Tidak ada koneksi. Pesan, foto, voice note &amp; lokasi tetap bisa dikirim dan akan terkirim otomatis saat online. Telepon butuh internet.</div>
<div id="messages"></div>
<div id="typing"></div>

<div id="attachMenu">
  <button type="button" id="pickCamera">📷  Kamera</button>
  <button type="button" id="pickGallery">🖼️  Galeri</button>
  <button type="button" id="pickLoc">📍  Lokasi</button>
</div>

<div id="replyBar"><div id="replyText"></div><button type="button" id="replyX">✕</button></div>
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
<input type="file" id="fileGallery" accept="image/*" multiple style="display:none">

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

<div id="wallpaperScreen" class="screen overlay">
  <header>
    <button id="wpBack" class="hbtn" type="button">←</button>
    <h1 id="wpTitle" style="flex:1;margin-left:10px">Wallpaper chat</h1>
  </header>
  <div class="epbody" id="wpBody"></div>
</div>
<input type="file" id="fileWallpaper" accept="image/*" style="display:none">

<div id="toast"></div>

<div id="infoScreen" class="screen overlay">
  <header>
    <button id="infoBack" class="hbtn" type="button">←</button>
    <h1 id="infoTitle" style="flex:1;margin-left:10px">Info</h1>
  </header>
  <div class="epbody" id="infoBody"></div>
</div>

<div id="listScreen" class="screen overlay">
  <header>
    <button id="lsBack" class="hbtn" type="button">←</button>
    <h1 id="lsTitle" style="flex:1;margin-left:10px"></h1>
  </header>
  <div id="lsNameBox">
    <div id="lsAvatar" class="avatar">👥</div>
    <input id="lsName" placeholder="Nama grup" maxlength="25" autocomplete="off">
  </div>
  <div class="searchbox"><input id="lsSearch" placeholder="Cari..." autocomplete="off"></div>
  <div class="page" id="lsList" style="display:block"></div>
  <button id="lsDone" type="button">Selesai</button>
</div>
<input type="file" id="fileGroup" accept="image/*" style="display:none">

<div id="sheet"><div id="sheetBox"></div></div>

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
    if (m.deleted) return "🚫 Pesan ini dihapus";
    if (m.type === "image") return "📷 Foto";
    if (m.type === "audio") return "🎤 Pesan suara";
    if (m.type === "location") return "📍 Lokasi";
    return String(m.text || "").slice(0, 120);
  }

  function notify(m, title) {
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
      swReg.showNotification(title || dispName(m.name), opts);
    } else {
      try { new Notification(title || dispName(m.name), opts); } catch (e) {}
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
  var hidden = {};      // id pesan yang dihapus "untuk saya"
  var replyTo = null;   // pesan yang sedang dibalas
  var editing = null;   // pesan yang sedang diedit

  // Tekan lama (HP) atau klik kanan (komputer)
  function bindLong(el, fn) {
    var t = null;
    function clear() { if (t) { clearTimeout(t); t = null; } }
    function fire() {
      el._lp = true;
      setTimeout(function () { el._lp = false; }, 700);
      if (navigator.vibrate) navigator.vibrate(20);
      fn();
    }
    el.addEventListener("touchstart", function () {
      clear();
      t = setTimeout(function () { t = null; fire(); }, 450);
    }, { passive: true });
    ["touchend", "touchmove", "touchcancel"].forEach(function (ev) {
      el.addEventListener(ev, clear, { passive: true });
    });
    el.addEventListener("contextmenu", function (e) { e.preventDefault(); fire(); });
    el.addEventListener("click", function (e) {
      if (el._lp) { el._lp = false; e.stopImmediatePropagation(); e.preventDefault(); }
    }, true);
  }

  function jumpTo(id) {
    if (!id) return;
    var el = box.querySelector('[data-id="' + id + '"]');
    if (!el) { toast("Pesan asli tidak ditemukan."); return; }
    el.scrollIntoView({ block: "center" });
    el.classList.add("flash");
    setTimeout(function () { el.classList.remove("flash"); }, 1200);
  }

  function addMsg(m) {
    if (m.id && hidden[m.id]) return null;
    if (m.type === "sys") {
      var s = mk("div", "sys", m.text);
      box.appendChild(s);
      box.scrollTop = box.scrollHeight;
      return s;
    }
    var mine = m.name === myName;
    var d = mk("div", "msg" + (mine ? " me" : ""));
    if (m.id) d.setAttribute("data-id", m.id);
    var nameEl = mk("div", "name", dispName(m.name));
    nameEl.style.color = "hsl(" + hueOf(m.name || "?") + ",70%,65%)";
    d.appendChild(nameEl);

    if (m.deleted) {
      d.appendChild(mk("div", "txt del", mine ? "🚫 Kamu menghapus pesan ini" : "🚫 Pesan ini dihapus"));
    } else {
      if (m.fwd) d.appendChild(mk("div", "fwdl", "↪ Diteruskan"));
      if (m.reply) {
        var q = mk("div", "quote");
        q.appendChild(mk("div", "qname", dispName(m.reply.name)));
        q.appendChild(mk("div", "qtext", m.reply.preview));
        q.onclick = function () { jumpTo(m.reply.id); };
        d.appendChild(q);
      }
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
    }

    var foot = mk("div", "time");
    if (m.ts) {
      foot.textContent = (m.edited && !m.deleted ? "diedit · " : "") + clock(m.ts);
      if (mine && m.to && !m.deleted) {
        // centang: ✓ terkirim, ✓✓ sampai, ✓✓ hijau = dibaca
        foot.appendChild(mk("span", "tick" + (m.rd ? " rd" : ""), m.rd || m.dl ? " ✓✓" : " ✓"));
      }
    } else {
      foot.textContent = m.time || "";
    }
    d.appendChild(foot);

    if (m.reactions && !m.deleted) {
      var keys = Object.keys(m.reactions);
      if (keys.length) {
        var rw = mk("div", "reacts");
        keys.forEach(function (em) {
          var us = m.reactions[em];
          var chip = mk("span", "rchip" + (us.indexOf(myName) > -1 ? " mine" : ""), em + (us.length > 1 ? " " + us.length : ""));
          chip.onclick = function () { react(curConv, m, em); };
          rw.appendChild(chip);
        });
        d.appendChild(rw);
      }
    }

    if (m.id && m.ts) bindLong(d, function () { msgActions(curConv, m); });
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
  // ----- Kualitas foto (Pengaturan -> Kualitas foto). Bawaan: Super HD -----
  var PHOTO_Q = {
    std: { max: 1280, q: 0.8, label: "Hemat data" },
    hd: { max: 2560, q: 0.9, label: "HD" },
    uhd: { max: 4096, q: 0.95, label: "Super HD" }
  };
  var MAX_PHOTO_CHARS = 8800000; // batas server ~9.000.000 karakter
  function photoMode() { return prefs.photoQ && PHOTO_Q[prefs.photoQ] ? prefs.photoQ : "uhd"; }

  function resizeImage(file, cb) {
    var mode = photoMode(), cfg = PHOTO_Q[mode];
    var reader = new FileReader();
    reader.onerror = function () { cb(null); };
    reader.onload = function () {
      var orig = reader.result;
      // Super HD: kalau sudah JPEG dan muat, kirim file asli tanpa kompres ulang
      if (mode === "uhd" && typeof orig === "string" && orig.indexOf("data:image/jpeg;base64,") === 0 && orig.length <= MAX_PHOTO_CHARS) {
        cb(orig);
        return;
      }
      var img = new Image();
      img.onerror = function () { cb(null); };
      img.onload = function () {
        var sc = Math.min(1, cfg.max / Math.max(img.width, img.height));
        var w = Math.round(img.width * sc), h = Math.round(img.height * sc);
        var q = cfg.q, out = "", tries = 0;
        function enc() {
          var c = document.createElement("canvas");
          c.width = w;
          c.height = h;
          var ctx = c.getContext("2d");
          ctx.fillStyle = "#ffffff";
          ctx.fillRect(0, 0, w, h);
          ctx.drawImage(img, 0, 0, w, h);
          return c.toDataURL("image/jpeg", q);
        }
        out = enc();
        while (out.length > MAX_PHOTO_CHARS && tries < 8) {
          if (q > 0.65) q -= 0.1;
          else { w = Math.round(w * 0.85); h = Math.round(h * 0.85); }
          out = enc();
          tries++;
        }
        cb(out.length > MAX_PHOTO_CHARS ? null : out);
      };
      img.src = orig;
    };
    reader.readAsDataURL(file);
  }

  // Kecilkan foto untuk wallpaper
  function shrinkImage(file, max, q, cb) {
    var reader = new FileReader();
    reader.onerror = function () { cb(null); };
    reader.onload = function () {
      var img = new Image();
      img.onerror = function () { cb(null); };
      img.onload = function () {
        var sc = Math.min(1, max / Math.max(img.width, img.height));
        var c = document.createElement("canvas");
        c.width = Math.round(img.width * sc);
        c.height = Math.round(img.height * sc);
        c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
        cb(c.toDataURL("image/jpeg", q));
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  // Foto dari kamera atau galeri (boleh pilih beberapa). Hanya foto, bukan file lain.
  function handleFile(inputEl) {
    inputEl.onchange = function () {
      var files = Array.prototype.slice.call(inputEl.files || [], 0, 10);
      inputEl.value = "";
      if (!files.length || !socket || !curConv) return;
      var conv = curConv;
      var i = 0;
      (function next() {
        if (i >= files.length) return;
        var f = files[i++];
        if (!f.type || f.type.indexOf("image/") !== 0) {
          addSys("Hanya foto yang bisa dikirim.");
          return next();
        }
        toast("Menyiapkan foto (" + PHOTO_Q[photoMode()].label + ")...");
        resizeImage(f, function (url) {
          if (!url) addSys("Foto gagal diproses atau terlalu besar.");
          else if (curConv === conv) send({ type: "image", data: url });
          else sendTo(conv, { type: "image", data: url });
          next();
        });
      })();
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
    submitText(t);
  });
  $("input").addEventListener("input", function () {
    toggleSendMic();
    emitTyping();
  });

  // ----- Data lokal: profil, grup, daftar chat, riwayat, antrean offline -----
  var offline = false;
  var profiles = {};    // username huruf kecil -> {username, name, about, avatar, lastSeen}
  var groups = {};      // id grup -> {id, name, about, avatar, members, admins, ...}
  var convs = {};       // id chat ("public" | "dm:x" | "g:id") -> {id, type, peer, unread, last}
  var msgs = {};        // id chat -> [pesan]
  var calls = [];       // riwayat panggilan
  var blocked = [];     // username (huruf kecil) yang kamu blokir
  var prefs = { pinned: {}, muted: {}, cleared: {} };
  var curConv = null;   // chat yang sedang dibuka
  var onlineUsers = [];
  var pending = [];     // antrean offline: [{conv, p}]
  var pendingEls = [];
  var layers = [];      // layar yang terbuka di atas beranda (untuk tombol kembali)

  // ----- Penyimpanan di HP: IndexedDB (besar, muat foto HD) + salinan di memori -----
  var HC_KEYS = ["hc_convs", "hc_msgs", "hc_profiles", "hc_groups", "hc_pending", "hc_calls", "hc_blocked", "hc_hidden", "hc_prefs"];
  var store = {};
  var idb = null;
  var dirty = {};
  var flushTimer = null;

  function openDB() {
    return new Promise(function (resolve) {
      try {
        var rq = indexedDB.open("haloapp", 1);
        rq.onupgradeneeded = function () { rq.result.createObjectStore("kv"); };
        rq.onsuccess = function () { idb = rq.result; resolve(); };
        rq.onerror = function () { resolve(); };
        rq.onblocked = function () { resolve(); };
      } catch (e) { resolve(); }
    });
  }
  function migrateOld() {
    HC_KEYS.forEach(function (k) {
      if (store[k] === undefined) {
        try {
          var raw = localStorage.getItem(k);
          if (raw != null) { store[k] = JSON.parse(raw); dirty[k] = 1; }
        } catch (e) {}
      }
    });
    if (Object.keys(dirty).length) scheduleFlush();
  }
  function loadAllStore() {
    return new Promise(function (resolve) {
      if (!idb) { migrateOld(); return resolve(); }
      var keys = [];
      try {
        var rq = idb.transaction("kv", "readonly").objectStore("kv").openKeyCursor();
        rq.onsuccess = function () {
          var cur = rq.result;
          if (cur) {
            var k = String(cur.key);
            if (k.indexOf("media:") !== 0) keys.push(k);
            cur.continue();
            return;
          }
          var os = idb.transaction("kv", "readonly").objectStore("kv");
          var left = keys.length;
          if (!left) { migrateOld(); return resolve(); }
          keys.forEach(function (k) {
            var g = os.get(k);
            g.onsuccess = function () { store[k] = g.result; if (--left === 0) { migrateOld(); resolve(); } };
            g.onerror = function () { if (--left === 0) { migrateOld(); resolve(); } };
          });
        };
        rq.onerror = function () { migrateOld(); resolve(); };
      } catch (e) { migrateOld(); resolve(); }
    });
  }
  var storeReady = openDB().then(loadAllStore);

  function flushStore() {
    flushTimer = null;
    var keys = Object.keys(dirty);
    dirty = {};
    if (!keys.length) return;
    if (!idb) {
      keys.forEach(function (k) {
        try { localStorage.setItem(k, JSON.stringify(store[k])); } catch (e) {}
      });
      return;
    }
    try {
      var tx = idb.transaction("kv", "readwrite");
      var os = tx.objectStore("kv");
      keys.forEach(function (k) {
        if (store[k] === undefined) os.delete(k); else os.put(store[k], k);
      });
      tx.onabort = function () { toast("Penyimpanan HP penuh. Sebagian data mungkin tidak tersimpan."); };
    } catch (e) {}
  }
  function scheduleFlush() { if (!flushTimer) flushTimer = setTimeout(flushStore, 300); }
  window.addEventListener("pagehide", flushStore);
  document.addEventListener("visibilitychange", function () { if (document.hidden) flushStore(); });

  function loadJSON(k, def) { var v = store[k]; return v == null ? def : v; }
  function saveJSON(k, v) { store[k] = v; dirty[k] = 1; scheduleFlush(); return true; }

  // Foto & voice note disimpan terpisah (per id pesan) supaya tetap ada saat offline
  function mediaPut(id, data) {
    if (!idb) return;
    try { idb.transaction("kv", "readwrite").objectStore("kv").put(data, "media:" + id); } catch (e) {}
  }
  function mediaGet(id) {
    return new Promise(function (resolve) {
      if (!idb) return resolve(null);
      try {
        var rq = idb.transaction("kv", "readonly").objectStore("kv").get("media:" + id);
        rq.onsuccess = function () { resolve(rq.result || null); };
        rq.onerror = function () { resolve(null); };
      } catch (e) { resolve(null); }
    });
  }
  function hydrateConv(id) {
    var arr = msgs[id] || [];
    var need = arr.filter(function (m) { return m.hm && !m.data && m.id && !m.deleted; });
    if (!need.length) return;
    Promise.all(need.map(function (m) {
      return mediaGet(m.id).then(function (d) { if (d) m.data = d; });
    })).then(function () { if (curConv === id) renderConv(true); });
  }
  function mergeOldMedia(id, list) {
    var old = {};
    (msgs[id] || []).forEach(function (m) { if (m.id) old[m.id] = m; });
    list.forEach(function (m) {
      var o = old[m.id];
      if (o && !m.data && !m.deleted && (o.data || o.hm)) {
        if (o.data) m.data = o.data;
        m.hm = o.hm || 0;
      }
    });
  }
  function pruneMedia() {
    if (!idb) return;
    var keep = {};
    Object.keys(msgs).forEach(function (id) {
      msgs[id].slice(-60).forEach(function (m) { if (m.id) keep["media:" + m.id] = 1; });
    });
    try {
      var rq = idb.transaction("kv", "readwrite").objectStore("kv").openCursor();
      rq.onsuccess = function () {
        var cur = rq.result;
        if (!cur) return;
        var k = String(cur.key);
        if (k.indexOf("media:") === 0 && !keep[k]) cur.delete();
        cur.continue();
      };
    } catch (e) {}
  }
  function loadLocal() {
    convs = loadJSON("hc_convs", {});
    if (!convs["public"]) convs["public"] = { id: "public", type: "public", peer: "", unread: 0, last: null };
    msgs = loadJSON("hc_msgs", {});
    profiles = loadJSON("hc_profiles", {});
    groups = loadJSON("hc_groups", {});
    pending = loadJSON("hc_pending", []);
    calls = loadJSON("hc_calls", []);
    blocked = loadJSON("hc_blocked", []);
    hidden = loadJSON("hc_hidden", {});
    prefs = loadJSON("hc_prefs", { pinned: {}, muted: {}, cleared: {} });
    prefs.pinned = prefs.pinned || {};
    prefs.muted = prefs.muted || {};
    prefs.cleared = prefs.cleared || {};
    prefs.wpChat = prefs.wpChat || {};
  }
  function wipeLocal() {
    ["hc_convs", "hc_msgs", "hc_profiles", "hc_groups", "hc_pending", "hc_calls", "hc_blocked", "hc_hidden", "hc_prefs"].forEach(function (k) {
      localStorage.removeItem(k);
    });
    store = {}; dirty = {};
    if (idb) { try { idb.transaction("kv", "readwrite").objectStore("kv").clear(); } catch (e) {} }
    convs = {}; msgs = {}; profiles = {}; groups = {}; pending = []; calls = []; blocked = [];
    hidden = {}; prefs = { pinned: {}, muted: {}, cleared: {} };
  }
  function saveConvs() { saveJSON("hc_convs", convs); }
  function savePending() { return saveJSON("hc_pending", pending); }
  function savePrefs() { saveJSON("hc_prefs", prefs); }

  function strip(m) {
    return {
      id: m.id, name: m.name, to: m.to, g: m.g, type: m.type || "text", text: m.text, lat: m.lat, lng: m.lng,
      time: m.time, ts: m.ts, reply: m.reply, fwd: m.fwd, edited: m.edited, deleted: m.deleted,
      reactions: m.reactions, dl: m.dl, rd: m.rd, hm: m.hm || (m.data ? 1 : 0)
    };
  }
  var persistTimer = null;
  function persistMsgs() {
    if (persistTimer) return;
    persistTimer = setTimeout(function () {
      persistTimer = null;
      var out = {};
      Object.keys(msgs).forEach(function (id) {
        var arr = msgs[id].slice(-60);
        arr.forEach(function (m) {
          if (m.data && m.id && !m.hm) { m.hm = 1; mediaPut(m.id, m.data); }
          // hemat memori: foto di chat yang tidak dibuka dilepas (dimuat lagi saat dibuka)
          if (m.hm && m.data && id !== curConv) m.data = undefined;
        });
        out[id] = arr.map(strip);
      });
      saveJSON("hc_msgs", out);
    }, 600);
  }

  function setOffline(v) {
    offline = v;
    var bars = document.querySelectorAll(".offbar");
    for (var i = 0; i < bars.length; i++) bars[i].style.display = v ? "block" : "none";
    if (typeof updateNetState === "function") updateNetState();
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
  function convType(id) { return id === "public" ? "public" : (id.indexOf("g:") === 0 ? "g" : "dm"); }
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
  function isBlockedPeer(u) { return blocked.indexOf(String(u).toLowerCase()) > -1; }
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
  function seenText(ts) {
    if (!ts) return "";
    var d = new Date(ts), n = new Date();
    if (d.toDateString() === n.toDateString()) return "terakhir dilihat hari ini " + clock(ts);
    var y = new Date(n.getTime() - 86400000);
    if (d.toDateString() === y.toDateString()) return "terakhir dilihat kemarin " + clock(ts);
    return "terakhir dilihat " + pad(d.getDate()) + "/" + pad(d.getMonth() + 1) + "/" + String(d.getFullYear()).slice(2);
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

  // ----- Preferensi chat: sematkan, bisukan -----
  function isPinned(id) {
    return prefs.pinned[id] !== undefined ? !!prefs.pinned[id] : id === "public";
  }
  function isMuted(id) { return !!prefs.muted[id]; }

  // ----- Pesan tertunda (offline) -----
  function showPending(item) {
    var p = item.p;
    var el = addMsg({
      name: myName, type: p.type, text: p.text, data: p.data, lat: p.lat, lng: p.lng,
      reply: p.reply, fwd: p.fwd, time: "⏳ menunggu koneksi"
    });
    if (el) {
      el.classList.add("pending");
      pendingEls.push(el);
    }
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
    } else if (conv.indexOf("g:") === 0) {
      socket.emit("gm", Object.assign({ g: conv.slice(2) }, payload));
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

  // Kirim ke chat tertentu. Kalau offline: semua jenis pesan masuk antrean.
  function sendTo(conv, payload) {
    if (!socket) return false;
    if (conv.indexOf("dm:") === 0 && isBlockedPeer(conv.slice(3))) {
      toast("Buka blokir kontak ini untuk mengirim pesan.");
      return false;
    }
    if (socket.connected) { emitMsg(conv, payload); return true; }
    queueMsg({ conv: conv, p: payload });
    return true;
  }

  // Kirim ke chat yang sedang dibuka (ikut membawa balasan kalau ada)
  function send(payload) {
    if (!socket || !curConv) return false;
    if (replyTo) {
      payload.reply = { id: replyTo.id, name: replyTo.name, preview: replyTo.preview };
      cancelReply();
    }
    return sendTo(curConv, payload);
  }

  function emitTyping() {
    if (!socket || !socket.connected || !curConv) return;
    if (curConv === "public") socket.emit("typing");
    else if (curConv.indexOf("dm:") === 0 && !isSelfPeer(curConv.slice(3))) socket.emit("dm:typing", { to: curConv.slice(3) });
  }

  window.addEventListener("offline", function () { if (socket) setOffline(true); });
  window.addEventListener("online", function () { if (socket && !socket.connected) socket.connect(); });

  // ----- Emoji (jalan juga saat offline) -----
  var EMOJI_CATS = [
    { icon: "😀", name: "Wajah", list: "😀 😃 😄 😁 😆 😅 😂 🤣 😊 😇 🙂 🙃 😉 😌 😍 🥰 😘 😗 😙 😚 😋 😛 😝 😜 🤪 🤨 🧐 🤓 😎 🤩 🥳 😏 😒 😞 😔 😟 😕 🙁 ☹️ 😣 😖 😫 😩 🥺 😢 😭 😤 😠 😡 🤬 🤯 😳 🥵 🥶 😱 😨 😰 😥 😓 🤗 🤔 🤭 🤫 🤥 😶 😐 😑 😬 🙄 😯 😦 😧 😮 😲 🥱 😴 🤤 😪 😵 🤐 🥴 🤢 🤮 🤧 😷 🤒 🤕 🤑 🤠 😈 👿 👹 👺 🤡 💩 👻 💀 ☠️ 👽 👾 🤖 🎃 😺 😸 😹 😻 😼 😽 🙀 😿 😾" },
    { icon: "👍", name: "Tangan & orang", list: "👍 👎 👌 ✌️ 🤞 🤟 🤘 🤙 👈 👉 👆 👇 ☝️ ✋ 🤚 🖐️ 🖖 👋 🤝 👏 🙌 👐 🤲 🙏 ✍️ 💅 🤳 💪 🦾 🦵 🦶 👂 👃 🧠 👀 👁️ 👅 👄 🙋 🙆 🙅 🙇 🤦 🤷 💁 🙎 🙍 💆 💇 🚶 🏃 💃 🕺 👯 🧘 👶 🧒 👦 👧 🧑 👨 👩 🧓 👴 👵" },
    { icon: "❤️", name: "Hati & simbol", list: "❤️ 🧡 💛 💚 💙 💜 🖤 🤍 🤎 💔 ❣️ 💕 💞 💓 💗 💖 💘 💝 💟 ☮️ ✝️ ☪️ 🕉️ ☯️ ✨ ⭐ 🌟 💫 ⚡ 🔥 💥 💢 💦 💨 💤 💯 ✅ ❌ ❎ ❓ ❗ ‼️ ⭕ 🔴 🟠 🟡 🟢 🔵 🟣 ⚫ ⚪ ➕ ➖ ➗ ✖️ ♻️ 🔔 🔕 🎵 🎶 💲 🆗 🆒 🆕 🆓 🔝 🔙 🔜 ⚠️ 🚫 ⛔ 📵 🔞" },
    { icon: "🐶", name: "Hewan & alam", list: "🐶 🐱 🐭 🐹 🐰 🦊 🐻 🐼 🐨 🐯 🦁 🐮 🐷 🐸 🐵 🙈 🙉 🙊 🐒 🐔 🐧 🐦 🐤 🦆 🦅 🦉 🦇 🐺 🐗 🐴 🦄 🐝 🐛 🦋 🐌 🐞 🐜 🐢 🐍 🦎 🐙 🦑 🦐 🦀 🐡 🐠 🐟 🐬 🐳 🐋 🦈 🐊 🐅 🐆 🦓 🦍 🐘 🦏 🐪 🐫 🦒 🦘 🐃 🐂 🐄 🐎 🐖 🐏 🐑 🐐 🦌 🐕 🐩 🐈 🐓 🦃 🕊️ 🐇 🐁 🐀 🌵 🎄 🌲 🌳 🌴 🌱 🌿 ☘️ 🍀 🍁 🍂 🍃 🌺 🌻 🌹 🌷 🌸 💐 🌼 🌞 🌝 🌙 ☀️ ⛅ ☁️ 🌧️ ⛈️ ❄️ ☃️ 🌈 🌊" },
    { icon: "🍔", name: "Makanan", list: "🍏 🍎 🍐 🍊 🍋 🍌 🍉 🍇 🍓 🍈 🍒 🍑 🥭 🍍 🥥 🥝 🍅 🍆 🥑 🥦 🥒 🌶️ 🌽 🥕 🥔 🍠 🥐 🍞 🥖 🧀 🥚 🍳 🥞 🥓 🥩 🍗 🍖 🌭 🍔 🍟 🍕 🥪 🌮 🌯 🥗 🍝 🍜 🍲 🍛 🍣 🍱 🥟 🍤 🍙 🍚 🍘 🍥 🍢 🍡 🍧 🍨 🍦 🥧 🧁 🍰 🎂 🍮 🍭 🍬 🍫 🍿 🍩 🍪 🌰 🥜 🍯 🥛 🍼 ☕ 🍵 🧃 🥤 🍶 🍺 🍻 🥂 🍷 🥃 🍸 🍹 🍴 🥄" },
    { icon: "⚽", name: "Aktivitas", list: "⚽ 🏀 🏈 ⚾ 🥎 🎾 🏐 🏉 🎱 🏓 🏸 🥅 🏒 🏑 🏏 ⛳ 🏹 🎣 🥊 🥋 ⛸️ 🎿 🏂 🏋️ 🤸 🤾 🏌️ 🏇 🧗 🏄 🏊 🚴 🏆 🥇 🥈 🥉 🏅 🎖️ 🎗️ 🎫 🎟️ 🎪 🎭 🎨 🎬 🎤 🎧 🎼 🎹 🥁 🎷 🎺 🎸 🎻 🎲 🎯 🎳 🎮 🕹️ 🧩 🎉 🎊 🎈 🎁 🎀" },
    { icon: "🚗", name: "Perjalanan", list: "🚗 🚕 🚙 🚌 🚎 🏎️ 🚓 🚑 🚒 🚐 🚚 🚛 🚜 🛵 🏍️ 🚲 🛴 🚨 🚔 🚍 🚘 🚖 🚡 🚠 🚟 🚃 🚋 🚞 🚝 🚄 🚅 🚈 🚂 🚆 🚇 🚊 🚉 ✈️ 🛫 🛬 🚀 🛸 🚁 🛶 ⛵ 🚤 🛳️ ⛴️ 🚢 ⚓ ⛽ 🚧 🚦 🗺️ 🗽 🗼 🏰 🏯 🏟️ 🎡 🎢 🎠 ⛲ ⛱️ 🏖️ 🏝️ 🏜️ 🌋 ⛰️ 🏔️ 🏕️ ⛺ 🏠 🏡 🏢 🏥 🏦 🏨 🏪 🏫 🕌 ⛪ 🌅 🌄 🌃 🌆 🌇 🌉" },
    { icon: "💡", name: "Benda", list: "⌚ 📱 💻 ⌨️ 🖥️ 🖨️ 🖱️ 💽 💾 💿 📷 📸 📹 🎥 📞 ☎️ 📺 📻 🎙️ ⏰ ⏳ ⌛ 🔋 🔌 💡 🔦 🕯️ 💸 💵 💰 💳 💎 🔧 🔨 🛠️ 🔩 ⚙️ 🔫 💣 🔪 🛡️ 🔮 💈 🔭 🔬 💊 💉 🌡️ 🚽 🚿 🛁 🔑 🗝️ 🚪 🛏️ 🛋️ 🧸 🖼️ 🛍️ 🛒 📦 ✉️ 📧 📝 📁 📅 📌 📍 📎 ✂️ 🔒 🔓 📚 📖 🔖 🧲 🧴 🧼 🧻 🧹 🧺" }
  ];
  var emojiCat = 1; // 0 = terakhir dipakai

  function recentEmojis() { return (prefs.recentEmoji || []).slice(0, 32); }
  function noteEmoji(em) {
    var r = (prefs.recentEmoji || []).filter(function (x) { return x !== em; });
    r.unshift(em);
    prefs.recentEmoji = r.slice(0, 32);
    savePrefs();
  }
  function insertEmoji(em) {
    var inp = $("input");
    var a = inp.selectionStart, b = inp.selectionEnd;
    if (typeof a === "number" && typeof b === "number") {
      inp.value = inp.value.slice(0, a) + em + inp.value.slice(b);
      var pos = a + em.length;
      try { inp.setSelectionRange(pos, pos); } catch (x) {}
    } else {
      inp.value += em;
    }
    noteEmoji(em);
    toggleSendMic();
  }

  function renderEmojiGrid(grid, idx) {
    grid.innerHTML = "";
    var list, title;
    if (idx === 0) { list = recentEmojis(); title = "Terakhir dipakai"; }
    else { list = EMOJI_CATS[idx - 1].list.split(" ").filter(Boolean); title = EMOJI_CATS[idx - 1].name; }
    grid.appendChild(mk("div", "emname", title));
    if (!list.length) grid.appendChild(mk("div", "emname", "Belum ada. Pilih emoji dulu 🙂"));
    list.forEach(function (em) {
      var b = document.createElement("button");
      b.type = "button";
      b.textContent = em;
      b.onclick = function () { insertEmoji(em); };
      grid.appendChild(b);
    });
    grid.scrollTop = 0;
  }

  function buildEmojiPanel() {
    var panel = $("emojiPanel");
    panel.innerHTML = "";
    var tabs = mk("div", "emtabs");
    var grid = mk("div", "emgrid");
    var icons = ["🕘"].concat(EMOJI_CATS.map(function (c) { return c.icon; }));
    icons.forEach(function (ic, i) {
      var b = document.createElement("button");
      b.type = "button";
      b.textContent = ic;
      if (i === emojiCat) b.className = "on";
      b.onclick = function () {
        emojiCat = i;
        var all = tabs.querySelectorAll("button");
        for (var k = 0; k < all.length; k++) all[k].className = k === i ? "on" : "";
        renderEmojiGrid(grid, i);
      };
      tabs.appendChild(b);
    });
    panel.appendChild(tabs);
    panel.appendChild(grid);
    renderEmojiGrid(grid, emojiCat);
  }

  $("emojiBtn").onclick = function (e) {
    e.stopPropagation();
    closeMenu();
    var p = $("emojiPanel");
    if (p.style.display !== "flex") buildEmojiPanel();
    p.style.display = p.style.display === "flex" ? "none" : "flex";
  };

  document.addEventListener("click", function (e) {
    var p = $("emojiPanel");
    if (p.style.display === "flex" && !p.contains(e.target)) p.style.display = "none";
    var mn = $("menu");
    if (mn.style.display === "block" && !mn.contains(e.target)) mn.style.display = "none";
  });

  // ----- Chat ke diri sendiri -----
  function isSelfPeer(pr) { return !!myName && String(pr || "").toLowerCase() === myName.toLowerCase(); }
  function selfConvId() { return "dm:" + myName.toLowerCase(); }

  // ----- Wallpaper chat (seperti WhatsApp) -----
  var WP_COLORS = ["#0b141a", "#111827", "#1e1b4b", "#14532d", "#7f1d1d", "#4a044e", "#0c4a6e", "#78350f", "#374151", "#e5ddd5"];
  var WP_GRADS = [
    "linear-gradient(160deg,#0f172a,#1e3a8a)",
    "linear-gradient(160deg,#134e4a,#0f172a)",
    "linear-gradient(160deg,#4c1d95,#0f172a)",
    "linear-gradient(160deg,#7c2d12,#1c1917)",
    "linear-gradient(160deg,#831843,#1e1b4b)",
    "linear-gradient(160deg,#064e3b,#022c22)",
    "linear-gradient(160deg,#fde68a,#f59e0b)",
    "linear-gradient(160deg,#bae6fd,#a78bfa)"
  ];
  var WP_PATS = [
    { id: "doodle", name: "Doodle", base: "#0b141a" },
    { id: "dots", name: "Titik", base: "#111827" },
    { id: "grid", name: "Kotak", base: "#1e1b4b" },
    { id: "hearts", name: "Hati", base: "#4a044e" }
  ];
  var wpTarget = null; // null = semua chat, atau id chat tertentu

  function patSvg(id) {
    var sv;
    if (id === "dots") {
      sv = '<svg xmlns="http://www.w3.org/2000/svg" width="36" height="36"><circle cx="9" cy="9" r="2" fill="#fff" fill-opacity="0.12"/><circle cx="27" cy="27" r="2" fill="#fff" fill-opacity="0.12"/></svg>';
    } else if (id === "grid") {
      sv = '<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><path d="M40 0H0V40" fill="none" stroke="#fff" stroke-opacity="0.07" stroke-width="1"/></svg>';
    } else if (id === "hearts") {
      sv = '<svg xmlns="http://www.w3.org/2000/svg" width="90" height="90"><text x="10" y="30" font-size="20" opacity="0.16">💜</text><text x="55" y="75" font-size="20" opacity="0.16">💗</text></svg>';
    } else {
      sv = '<svg xmlns="http://www.w3.org/2000/svg" width="140" height="140"><text x="8" y="30" font-size="22" opacity="0.14">💬</text><text x="80" y="24" font-size="22" opacity="0.14">☕</text><text x="40" y="78" font-size="22" opacity="0.14">🎵</text><text x="100" y="90" font-size="22" opacity="0.14">⭐</text><text x="10" y="125" font-size="22" opacity="0.14">🌙</text><text x="75" y="130" font-size="22" opacity="0.14">🍀</text></svg>';
    }
    return 'url("data:image/svg+xml,' + encodeURIComponent(sv) + '")';
  }

  function paintWallpaper(el, w, key) {
    el.style.backgroundColor = "";
    el.style.backgroundImage = "";
    el.style.backgroundSize = "";
    el.style.backgroundRepeat = "";
    el.style.backgroundPosition = "";
    el.style.boxShadow = "";
    if (!w || !w.t || w.t === "default") return;
    if (w.t === "color") {
      el.style.backgroundColor = w.v;
    } else if (w.t === "grad") {
      el.style.backgroundImage = w.v;
    } else if (w.t === "pat") {
      var pt = null;
      WP_PATS.forEach(function (x) { if (x.id === w.v) pt = x; });
      el.style.backgroundColor = pt ? pt.base : "#0f172a";
      el.style.backgroundImage = patSvg(w.v);
      el.style.backgroundRepeat = "repeat";
      el.style.backgroundSize = "auto";
    } else if (w.t === "img") {
      var u = loadJSON("hc_wpimg_" + key, "");
      if (u) {
        el.style.backgroundImage = 'url("' + u + '")';
        el.style.backgroundSize = "cover";
        el.style.backgroundPosition = "center";
        el.style.backgroundRepeat = "no-repeat";
      }
    }
    if (typeof w.dim === "number" && w.dim > 0) {
      el.style.boxShadow = "inset 0 0 0 9999px rgba(0,0,0," + (w.dim / 100) + ")";
    }
  }
  function wpKeyFor(conv) { return conv && prefs.wpChat && prefs.wpChat[conv] ? conv : "all"; }
  function wpOf(key) { return key === "all" ? (prefs.wp || null) : ((prefs.wpChat || {})[key] || null); }
  function applyWallpaper() {
    var key = curConv ? wpKeyFor(curConv) : "all";
    paintWallpaper($("conv"), wpOf(key), key);
  }
  function wpName(key) {
    var w = wpOf(key);
    if (!w || w.t === "default") return "Bawaan";
    if (w.t === "color") return "Warna polos";
    if (w.t === "grad") return "Gradasi";
    if (w.t === "pat") return "Pola";
    return "Foto dari galeri";
  }
  function setWp(w) {
    prefs.wpChat = prefs.wpChat || {};
    if (wpTarget) {
      if (w) prefs.wpChat[wpTarget] = w; else delete prefs.wpChat[wpTarget];
    } else {
      if (w) prefs.wp = w; else delete prefs.wp;
    }
    savePrefs();
    renderWallpaper();
    if (curConv) applyWallpaper();
    renderSettings();
  }
  function wpCurrent() { return wpOf(wpTarget || "all") || (wpTarget ? wpOf("all") : null); }

  function swatch(label, w, key, selected, fn) {
    var d = mk("div", "wpsw" + (selected ? " sel" : ""), label || "");
    paintWallpaper(d, w, key);
    d.onclick = fn;
    return d;
  }
  function sameWp(a, b) {
    if (!a && !b) return true;
    if (!a || !b) return false;
    return a.t === b.t && a.v === b.v;
  }

  function renderWallpaper() {
    var body = $("wpBody");
    body.innerHTML = "";
    var key = wpTarget || "all";
    var cur = wpOf(key);
    $("wpTitle").textContent = wpTarget ? "Wallpaper chat ini" : "Wallpaper chat";
    body.appendChild(mk("div", "stext", wpTarget ? "Berlaku hanya untuk chat ini." : "Berlaku untuk semua chat (kecuali yang punya wallpaper sendiri)."));

    var prev = mk("div", "wpprev");
    paintWallpaper(prev, wpCurrent(), wpOf(key) ? key : "all");
    prev.appendChild(mk("div", "b b1", "Halo! Wallpaper barunya bagus 😍"));
    prev.appendChild(mk("div", "b b2", "Iya, aku suka banget ✨"));
    body.appendChild(prev);

    body.appendChild(mk("div", "sect", "Bawaan"));
    var g0 = mk("div", "wpgrid");
    g0.appendChild(swatch("Bawaan", null, key, !cur, function () { setWp(null); }));
    body.appendChild(g0);

    body.appendChild(mk("div", "sect", "Warna polos"));
    var g1 = mk("div", "wpgrid");
    WP_COLORS.forEach(function (c) {
      var w = { t: "color", v: c, dim: cur && typeof cur.dim === "number" ? cur.dim : 0 };
      g1.appendChild(swatch("", { t: "color", v: c }, key, cur && cur.t === "color" && cur.v === c, function () { setWp(w); }));
    });
    body.appendChild(g1);

    body.appendChild(mk("div", "sect", "Gradasi"));
    var g2 = mk("div", "wpgrid");
    WP_GRADS.forEach(function (c) {
      var w = { t: "grad", v: c, dim: cur && typeof cur.dim === "number" ? cur.dim : 0 };
      g2.appendChild(swatch("", { t: "grad", v: c }, key, cur && cur.t === "grad" && cur.v === c, function () { setWp(w); }));
    });
    body.appendChild(g2);

    body.appendChild(mk("div", "sect", "Pola"));
    var g3 = mk("div", "wpgrid");
    WP_PATS.forEach(function (pt) {
      var w = { t: "pat", v: pt.id, dim: cur && typeof cur.dim === "number" ? cur.dim : 0 };
      g3.appendChild(swatch(pt.name, { t: "pat", v: pt.id }, key, cur && cur.t === "pat" && cur.v === pt.id, function () { setWp(w); }));
    });
    body.appendChild(g3);

    var gal = mk("button", "graybtn", "🖼️ Pilih foto dari galeri");
    gal.type = "button";
    gal.onclick = function () { $("fileWallpaper").click(); };
    gal.style.marginTop = "14px";
    body.appendChild(gal);

    var dimVal = cur && typeof cur.dim === "number" ? cur.dim : 0;
    var dl = mk("label", null, "Redupkan wallpaper: " + dimVal + "%");
    var sl = document.createElement("input");
    sl.type = "range";
    sl.min = "0";
    sl.max = "80";
    sl.value = String(dimVal);
    sl.disabled = !cur;
    sl.oninput = function () {
      dl.textContent = "Redupkan wallpaper: " + sl.value + "%";
      if (cur) {
        var tmp = Object.assign({}, cur, { dim: Number(sl.value) });
        paintWallpaper(prev, tmp, key);
      }
    };
    sl.onchange = function () {
      if (cur) setWp(Object.assign({}, cur, { dim: Number(sl.value) }));
    };
    body.appendChild(dl);
    body.appendChild(sl);
    if (!cur) body.appendChild(mk("div", "stext", "Pilih wallpaper dulu untuk mengatur tingkat redup."));

    var rs = mk("button", "graybtn", wpTarget ? "↩️ Pakai wallpaper umum" : "↩️ Kembalikan ke bawaan");
    rs.type = "button";
    rs.onclick = function () { setWp(null); toast("Wallpaper dikembalikan"); };
    body.appendChild(rs);
  }

  function openWallpaper(target) {
    wpTarget = target || null;
    renderWallpaper();
    $("wallpaperScreen").style.display = "flex";
    pushLayer("wall");
  }
  $("wpBack").onclick = backLayer;
  $("fileWallpaper").onchange = function () {
    var f = this.files && this.files[0];
    this.value = "";
    if (!f) return;
    var key = wpTarget || "all";
    shrinkImage(f, 1440, 0.82, function (url) {
      if (!url) { toast("Gagal memuat foto."); return; }
      saveJSON("hc_wpimg_" + key, url);
      var old = wpOf(key);
      setWp({ t: "img", v: String(Date.now()), dim: old && typeof old.dim === "number" ? old.dim : 25 });
    });
  };

  // ----- Pengaturan -----
  function srow(icon, title, sub, fn) {
    var r = mk("div", "srow");
    r.appendChild(mk("div", "sic", icon));
    var t = mk("div", "stx");
    t.appendChild(mk("div", "stt", title));
    if (sub) t.appendChild(mk("div", "sts", sub));
    r.appendChild(t);
    r.onclick = fn;
    return r;
  }
  function notifText() {
    if (!("Notification" in window)) return "Tidak didukung browser ini";
    if (Notification.permission === "granted") return "Aktif ✓";
    if (Notification.permission === "denied") return "Diblokir (aktifkan lewat pengaturan browser)";
    return "Ketuk untuk mengaktifkan";
  }
  function updateNetState() {
    var el = $("netState");
    if (!el) return;
    el.textContent = offline
      ? "📴 Offline: pesan akan antre (⏳) dan terkirim otomatis saat tersambung. Telepon belum bisa."
      : "🟢 Tersambung ke server: semua fitur aktif.";
  }
  function setPhotoQ(q) {
    prefs.photoQ = q;
    savePrefs();
    renderSettings();
    toast("Kualitas foto: " + PHOTO_Q[q].label);
  }
  function photoSheet() {
    var cur = photoMode();
    openSheet({ items: [
      { label: (cur === "std" ? "✓ " : "") + "📉 Hemat data (1280 px, cepat)", fn: function () { setPhotoQ("std"); } },
      { label: (cur === "hd" ? "✓ " : "") + "📷 HD (2560 px)", fn: function () { setPhotoQ("hd"); } },
      { label: (cur === "uhd" ? "✓ " : "") + "✨ Super HD (asli, sampai 4096 px)", fn: function () { setPhotoQ("uhd"); } }
    ] });
  }
  function renderSettings() {
    var pg = $("tabSettings");
    if (!pg || !myName) return;
    pg.innerHTML = "";
    var me = mk("div", "crow");
    var av = mk("div", "avatar");
    var pr = profileOf(myName);
    setAvatar(av, pr, pr.name || myName);
    var mid = mk("div", "cmid");
    mid.appendChild(mk("div", "cname", pr.name || myName));
    mid.appendChild(mk("div", "cprev", pr.about || "Hai, saya pakai Haloapp"));
    me.appendChild(av);
    me.appendChild(mid);
    me.onclick = function () { openEditProfile(); };
    pg.appendChild(me);

    pg.appendChild(mk("div", "sect", "Chat"));
    pg.appendChild(srow("🖼️", "Wallpaper chat", wpName("all"), function () { openWallpaper(null); }));
    pg.appendChild(srow("📸", "Kualitas foto", PHOTO_Q[photoMode()].label, photoSheet));
    pg.appendChild(srow("📝", "Chat ke diri sendiri", "Catatan, foto, voice note pribadi", function () { openConv(selfConvId(), false); }));
    pg.appendChild(srow("🔔", "Notifikasi", notifText(), function () { $("mNotif").onclick(); }));

    pg.appendChild(mk("div", "sect", "Koneksi"));
    var net = mk("div", null, "");
    net.id = "netState";
    pg.appendChild(net);
    updateNetState();
    pg.appendChild(mk("div", "stext", "Online: chat, emoji, foto Super HD, voice note, lokasi, dan telepon suara semua jalan."));
    pg.appendChild(mk("div", "stext", "Tanpa internet tapi satu WiFi/hotspot dengan server: semua tetap jalan, telepon suara juga."));
    pg.appendChild(mk("div", "stext", "Tidak tersambung sama sekali: kamu tetap bisa baca chat lama, ngetik, emoji, foto, voice note, dan lokasi. Semuanya antre dan terkirim otomatis nanti. Telepon butuh koneksi ke server."));

    pg.appendChild(mk("div", "sect", "Akun"));
    pg.appendChild(srow("🚪", "Keluar", "", function () { if (confirm("Keluar dari akun ini?")) doLogout(); }));
  }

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
    // suara saja (tanpa video), dengan peredam gema & bising supaya jernih
    return navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      video: false
    });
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
    if (isSelfPeer(peer)) { toast("Tidak bisa menelepon diri sendiri 🙂"); return; }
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
      replyTo = null;
      editing = null;
      $("replyBar").style.display = "none";
      $("typing").textContent = "";
      $("emojiPanel").style.display = "none";
      closeMenu();
      renderChatList();
    } else if (name === "edit") {
      $("editProfile").style.display = "none";
    } else if (name === "new") {
      $("newChat").style.display = "none";
    } else if (name === "info") {
      $("infoScreen").style.display = "none";
    } else if (name === "list") {
      $("listScreen").style.display = "none";
    } else if (name === "wall") {
      $("wallpaperScreen").style.display = "none";
    }
  }
  window.addEventListener("popstate", function () {
    if (layers.length) hideLayerUI(layers.pop());
  });
  function hideAllScreens() {
    layers = [];
    ["home", "conv", "editProfile", "newChat", "infoScreen", "listScreen", "wallpaperScreen", "sheet"].forEach(function (id) {
      $(id).style.display = "none";
    });
    curConv = null;
    closeHomeMenu();
  }

  // ----- Lembar aksi (muncul dari bawah) -----
  function openSheet(opts) {
    var sb = $("sheetBox");
    sb.innerHTML = "";
    if (opts.reacts) {
      var row = mk("div", "sreacts");
      ["👍", "❤️", "😂", "😮", "😢", "🙏"].forEach(function (em) {
        var b = mk("button", null, em);
        b.type = "button";
        b.onclick = function () { closeSheet(); opts.reacts(em); };
        row.appendChild(b);
      });
      sb.appendChild(row);
    }
    (opts.items || []).forEach(function (it) {
      var b = mk("button", "sitem" + (it.danger ? " danger" : ""), it.label);
      b.type = "button";
      b.onclick = function () { closeSheet(); it.fn(); };
      sb.appendChild(b);
    });
    $("sheet").style.display = "flex";
  }
  function closeSheet() { $("sheet").style.display = "none"; }
  $("sheet").onclick = function (e) { if (e.target === $("sheet")) closeSheet(); };

  function copyText(t) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(t).then(function () { toast("Disalin ✓"); }, function () { toast("Gagal menyalin."); });
    } else {
      var ta = document.createElement("textarea");
      ta.value = t;
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); toast("Disalin ✓"); } catch (e) { toast("Gagal menyalin."); }
      document.body.removeChild(ta);
    }
  }

  // ----- Tab bawah -----
  function showTab(id) {
    ["tabChat", "tabCalls", "tabProfile", "tabSettings"].forEach(function (t) {
      $(t).style.display = t === id ? "block" : "none";
    });
    var btns = document.querySelectorAll(".tabbtn");
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle("active", btns[i].getAttribute("data-tab") === id);
    }
    if (id === "tabSettings") renderSettings();
    $("fab").style.display = id === "tabChat" ? "flex" : "none";
  }
  (function () {
    var btns = document.querySelectorAll(".tabbtn");
    for (var i = 0; i < btns.length; i++) {
      btns[i].onclick = function () { showTab(this.getAttribute("data-tab")); };
    }
  })();

  // ----- Menu titik tiga (beranda) -----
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

  // ----- Chat: data -----
  function groupOf(id) { return groups[id.slice(2)]; }
  function ensureConv(id) {
    var c = convs[id];
    if (!c) {
      c = convs[id] = { id: id, type: convType(id), peer: "", unread: 0, last: null };
    }
    if (c.type === "dm" && !c.peer) c.peer = canon(id.slice(3));
    return c;
  }
  function convTitle(c) {
    if (c.type === "public") return "Ruang Umum";
    if (c.type === "g") { var g = groupOf(c.id); return g ? g.name : "Grup"; }
    return isSelfPeer(c.peer) ? dispName(c.peer) + " (Kamu)" : dispName(c.peer);
  }
  function setConvAvatar(el, c) {
    if (c.type === "public") {
      el.innerHTML = "";
      el.textContent = "💬";
      el.style.background = "#2563eb";
    } else if (c.type === "g") {
      var g = groupOf(c.id);
      setAvatar(el, g || { avatar: "" }, g ? g.name : "G");
    } else {
      setAvatar(el, profileOf(c.peer), dispName(c.peer));
    }
  }
  function visibleMsgs(id) {
    var cl = prefs.cleared[id] || 0;
    return (msgs[id] || []).filter(function (m) { return !cl || (m.ts || 0) > cl; });
  }
  function touchConv(c, m) {
    c.last = {
      preview: m.type === "sys" ? m.text : preview(m),
      ts: m.ts || Date.now(), mine: m.name === myName, who: m.name, sys: m.type === "sys"
    };
  }
  function refreshLast(id) {
    var c = ensureConv(id);
    var arr = visibleMsgs(id);
    if (!arr.length) { c.last = null; return; }
    touchConv(c, arr[arr.length - 1]);
  }
  function pushMsg(id, m) {
    var arr = msgs[id] = msgs[id] || [];
    arr.push(m);
    if (arr.length > 100) arr.shift();
    persistMsgs();
  }

  // ----- Daftar chat -----
  function prevText(c) {
    if (!c.last) return c.type === "public" ? "Obrolan untuk semua orang" : (c.type === "g" ? "Grup" : (isSelfPeer(c.peer) ? "📝 Catat apa saja untuk dirimu sendiri" : ""));
    if (c.last.sys) return c.last.preview;
    var who = "";
    if (c.last.mine) who = "Kamu: ";
    else if (c.type !== "dm" && c.last.who) who = dispName(c.last.who) + ": ";
    return who + c.last.preview;
  }

  function chatRow(c) {
    var row = mk("div", "crow");
    var av = mk("div", "avatar");
    setConvAvatar(av, c);
    var mid = mk("div", "cmid");
    var nameEl = mk("div", "cname", convTitle(c));
    if (isPinned(c.id)) nameEl.appendChild(mk("span", "pin", "📌"));
    if (isMuted(c.id)) nameEl.appendChild(mk("span", "pin", "🔇"));
    mid.appendChild(nameEl);
    mid.appendChild(mk("div", "cprev", prevText(c)));
    var right = mk("div", "cright");
    right.appendChild(mk("div", "ctime" + (c.unread > 0 ? " unread" : ""), c.last ? listTime(c.last.ts) : ""));
    if (c.unread > 0) right.appendChild(mk("div", "badge", c.unread > 99 ? "99+" : String(c.unread)));
    row.appendChild(av);
    row.appendChild(mid);
    row.appendChild(right);
    row.onclick = function () { openConv(c.id, false); };
    bindLong(row, function () { chatSheet(c.id); });
    return row;
  }

  function renderChatList() {
    var list = $("chatList");
    list.innerHTML = "";
    var q = $("searchInput").value.trim().toLowerCase();
    var selfId = selfConvId();
    ensureConv(selfId);
    var ids = Object.keys(convs).filter(function (id) {
      var c = convs[id];
      return id === "public" || c.type === "g" || c.last || id === selfId;
    });
    ids.sort(function (a, b) {
      var pa = isPinned(a) ? 1 : 0, pb = isPinned(b) ? 1 : 0;
      if (pa !== pb) return pb - pa;
      return ((convs[b].last && convs[b].last.ts) || 0) - ((convs[a].last && convs[a].last.ts) || 0);
    });
    var shown = 0;
    ids.forEach(function (id) {
      var c = convs[id];
      if (q && convTitle(c).toLowerCase().indexOf(q) === -1) return;
      shown++;
      list.appendChild(chatRow(c));
    });
    if (!shown) list.appendChild(mk("div", "empty", "Tidak ditemukan."));
    else if (ids.length <= 2 && !q) list.appendChild(mk("div", "empty", "Ketuk tombol 💬 untuk mulai chat pribadi atau buat grup."));
  }
  $("searchInput").addEventListener("input", renderChatList);

  function togglePin(id) { prefs.pinned[id] = !isPinned(id); savePrefs(); renderChatList(); }
  function toggleMute(id) { prefs.muted[id] = !isMuted(id); savePrefs(); renderChatList(); toast(isMuted(id) ? "Notifikasi dibisukan 🔇" : "Notifikasi aktif 🔔"); }
  function clearChat(id) {
    if (!confirm("Hapus semua pesan di chat ini dari HP kamu?")) return;
    prefs.cleared[id] = Date.now();
    savePrefs();
    var c = ensureConv(id);
    c.last = null;
    c.unread = 0;
    saveConvs();
    if (curConv === id) renderConv(false);
    renderChatList();
  }
  function setBlock(peer, on) {
    if (!socket || !socket.connected) { toast("Blokir butuh internet."); return; }
    socket.emit("block", { user: peer, on: on });
    toast(on ? "Kontak diblokir 🚫" : "Blokir dibuka");
  }
  function leaveGroup(gid) {
    if (!confirm("Keluar dari grup ini?")) return;
    if (!socket || !socket.connected) { toast("Keluar grup butuh internet."); return; }
    socket.emit("group:act", { g: gid, action: "leave" }, function (res) {
      if (res && res.error) toast(res.error);
    });
  }

  function chatSheet(id) {
    var c = ensureConv(id);
    var items = [
      { label: isPinned(id) ? "📌 Lepas sematan" : "📌 Sematkan chat", fn: function () { togglePin(id); } },
      { label: isMuted(id) ? "🔔 Aktifkan notifikasi" : "🔕 Bisukan notifikasi", fn: function () { toggleMute(id); } },
      { label: "🖼️ Wallpaper chat ini", fn: function () { openWallpaper(id); } }
    ];
    if (c.type !== "public") items.push({ label: "ℹ️ " + (c.type === "g" ? "Info grup" : "Info kontak"), fn: function () { openInfo(id); } });
    items.push({ label: "🧹 Hapus chat", fn: function () { clearChat(id); } });
    if (c.type === "dm" && !isSelfPeer(c.peer)) {
      var bl = isBlockedPeer(c.peer);
      items.push({ label: bl ? "✅ Buka blokir" : "🚫 Blokir", danger: !bl, fn: function () { setBlock(c.peer, !bl); } });
    }
    if (c.type === "g") items.push({ label: "🚪 Keluar grup", danger: true, fn: function () { leaveGroup(id.slice(2)); } });
    openSheet({ items: items });
  }

  // ----- Percakapan -----
  function renderConv(keep) {
    var top = box.scrollTop;
    var nearBottom = box.scrollHeight - top - box.clientHeight < 80;
    box.innerHTML = "";
    box.className = curConv && curConv.indexOf("dm:") === 0 ? "dm" : "";
    visibleMsgs(curConv).forEach(addMsg);
    pendingEls = [];
    pending.forEach(function (it) { if (it.conv === curConv) showPending(it); });
    if (keep && !nearBottom) box.scrollTop = top;
    else box.scrollTop = box.scrollHeight;
  }

  function updateConvHeader() {
    if (!curConv) return;
    var c = ensureConv(curConv);
    setConvAvatar($("convAvatar"), c);
    $("convName").textContent = convTitle(c);
    var st = "";
    if (c.type === "public") {
      st = onlineUsers.length + " online";
    } else if (c.type === "g") {
      var g = groupOf(c.id);
      st = g ? g.members.length + " anggota" : "";
    } else {
      var peer = canon(c.peer);
      var on = onlineUsers.some(function (u) { return u.toLowerCase() === peer.toLowerCase(); });
      st = isSelfPeer(peer) ? "Pesan ke diri sendiri · hanya kamu yang melihat" : (isBlockedPeer(peer) ? "diblokir" : (on ? "online" : seenText(profileOf(peer).lastSeen)));
    }
    $("convStatus").textContent = st;
    $("convCall").style.display = (c.type === "dm" && !isSelfPeer(c.peer)) ? "block" : "none";
  }

  function markReadUpTo(list, upTo) {
    list.forEach(function (m) {
      if (m.name === myName && (m.ts || 0) <= upTo) { m.rd = true; m.dl = true; }
    });
  }

  function openHistory(id) {
    if (!socket || !socket.connected || id === "public") return;
    var isG = id.indexOf("g:") === 0;
    socket.emit(isG ? "gm:open" : "dm:open", isG ? { g: id.slice(2) } : { with: id.slice(3) }, function (res) {
      var list = (res && res.list) || [];
      if (res && res.peerRead) markReadUpTo(list, res.peerRead);
      mergeOldMedia(id, list);
      msgs[id] = list;
      persistMsgs();
      hydrateConv(id);
      refreshLast(id);
      saveConvs();
      if (curConv === id) renderConv(true);
      renderChatList();
    });
  }

  function openConv(id, replace) {
    var c = ensureConv(id);
    curConv = id;
    c.unread = 0;
    saveConvs();
    if (replace) {
      layers.push("conv");
      history.replaceState({ l: layers.length }, "");
    } else {
      pushLayer("conv");
    }
    replyTo = null;
    editing = null;
    $("replyBar").style.display = "none";
    updateConvHeader();
    applyWallpaper();
    renderConv(false);
    hydrateConv(id);
    $("conv").style.display = "flex";
    if (id !== "public") openHistory(id);
    renderChatList();
  }

  $("backBtn").onclick = backLayer;
  $("convCall").onclick = function () {
    if (curConv && curConv.indexOf("dm:") === 0) startCall(canon(curConv.slice(3)));
  };
  $("convAvatar").onclick = function () { if (curConv && curConv !== "public") openInfo(curConv); };
  document.querySelector(".convinfo").onclick = function () { if (curConv && curConv !== "public") openInfo(curConv); };
  $("convMore").onclick = function () { if (curConv) chatSheet(curConv); };

  // ----- Balas, edit, reaksi, hapus, teruskan -----
  function setReply(m) {
    if (editing) { editing = null; $("input").value = ""; toggleSendMic(); }
    replyTo = { id: m.id, name: m.name, preview: preview(m).slice(0, 80) };
    $("replyText").textContent = "↩️ " + dispName(m.name) + ": " + replyTo.preview;
    $("replyBar").style.display = "flex";
    $("input").focus();
  }
  function cancelReply() {
    replyTo = null;
    if (!editing) $("replyBar").style.display = "none";
  }
  function startEdit(m) {
    replyTo = null;
    editing = { id: m.id };
    $("replyText").textContent = "✏️ Mengedit pesan";
    $("replyBar").style.display = "flex";
    $("input").value = m.text || "";
    toggleSendMic();
    $("input").focus();
  }
  function cancelEdit() {
    if (editing) { editing = null; $("input").value = ""; toggleSendMic(); }
    $("replyBar").style.display = replyTo ? "flex" : "none";
  }
  $("replyX").onclick = function () { if (editing) cancelEdit(); else cancelReply(); };

  function submitText(t) {
    if (editing) {
      if (!socket || !socket.connected) { toast("Edit pesan butuh internet."); return; }
      socket.emit("msg:act", { conv: curConv, id: editing.id, action: "edit", text: t });
      editing = null;
      $("replyBar").style.display = replyTo ? "flex" : "none";
    } else {
      send({ type: "text", text: t });
    }
    $("input").value = "";
    toggleSendMic();
  }

  function react(conv, m, em) {
    if (!socket || !socket.connected) { toast("Reaksi butuh internet."); return; }
    var cur = "";
    var r = m.reactions || {};
    Object.keys(r).forEach(function (k) { if (r[k].indexOf(myName) > -1) cur = k; });
    socket.emit("msg:act", { conv: conv, id: m.id, action: "react", emoji: cur === em ? "" : em });
  }

  function hideMsg(id) {
    hidden[id] = 1;
    saveJSON("hc_hidden", hidden);
    refreshLast(curConv);
    saveConvs();
    renderConv(true);
  }

  function forwardMsg(m) {
    if ((m.type === "image" || m.type === "audio") && !m.data) { toast("Media ini tidak tersedia untuk diteruskan."); return; }
    var items = [];
    Object.keys(convs).forEach(function (id) {
      var c = convs[id];
      if (id === "public" || c.type === "g" || c.last) {
        items.push({ id: id, title: convTitle(c), sub: c.type === "g" ? "Grup" : (c.type === "public" ? "Semua orang" : "@" + c.peer), conv: c });
      }
    });
    openList({
      title: "Teruskan ke...", items: items, multi: false,
      onPick: function (id) {
        var p = { type: m.type, fwd: true };
        if (m.type === "text") p.text = m.text;
        else if (m.type === "location") { p.lat = m.lat; p.lng = m.lng; }
        else p.data = m.data;
        backLayer();
        sendTo(id, p);
        toast("Diteruskan ✓");
      }
    });
  }

  function msgActions(conv, m) {
    var mine = m.name === myName;
    var items = [];
    if (!m.deleted) {
      items.push({ label: "↩️ Balas", fn: function () { setReply(m); } });
      if (m.type === "text") items.push({ label: "📋 Salin", fn: function () { copyText(m.text); } });
      items.push({ label: "↪️ Teruskan", fn: function () { forwardMsg(m); } });
      if (mine && m.type === "text" && Date.now() - m.ts < 900000) items.push({ label: "✏️ Edit", fn: function () { startEdit(m); } });
    }
    items.push({ label: "🗑️ Hapus untuk saya", fn: function () { hideMsg(m.id); } });
    if (mine && !m.deleted && Date.now() - m.ts < 172800000) {
      items.push({
        label: "🗑️ Hapus untuk semua", danger: true,
        fn: function () {
          if (!socket || !socket.connected) { toast("Butuh internet."); return; }
          socket.emit("msg:act", { conv: conv, id: m.id, action: "delete" });
        }
      });
    }
    openSheet({ reacts: m.deleted ? null : function (em) { react(conv, m, em); }, items: items });
  }

  // ----- Layar daftar generik (teruskan, pilih anggota, grup baru) -----
  var listCfg = null, listSel = {}, listAvatar = "";
  function openList(cfg) {
    listCfg = cfg;
    listSel = {};
    listAvatar = "";
    $("lsTitle").textContent = cfg.title;
    $("lsNameBox").style.display = cfg.needName ? "flex" : "none";
    $("lsName").value = "";
    $("lsAvatar").innerHTML = "";
    $("lsAvatar").textContent = "👥";
    $("lsAvatar").style.background = "#334155";
    $("lsSearch").value = "";
    $("lsDone").style.display = cfg.multi ? "block" : "none";
    $("lsDone").textContent = cfg.doneLabel || "Selesai";
    renderList();
    $("listScreen").style.display = "flex";
    pushLayer("list");
  }
  function renderList() {
    var list = $("lsList");
    list.innerHTML = "";
    var q = $("lsSearch").value.trim().toLowerCase();
    var shown = 0;
    listCfg.items.forEach(function (it) {
      if (q && it.title.toLowerCase().indexOf(q) === -1) return;
      shown++;
      var row = mk("div", "crow");
      var av = mk("div", "avatar");
      if (it.conv) setConvAvatar(av, it.conv);
      else setAvatar(av, it.prof || { avatar: "" }, it.title);
      var mid = mk("div", "cmid");
      mid.appendChild(mk("div", "cname", it.title));
      if (it.sub) mid.appendChild(mk("div", "cprev", it.sub));
      row.appendChild(av);
      row.appendChild(mid);
      var chk = null;
      if (listCfg.multi) {
        chk = mk("div", "check" + (listSel[it.id] ? " on" : ""), listSel[it.id] ? "✓" : "");
        row.appendChild(chk);
      }
      row.onclick = function () {
        if (!listCfg.multi) { listCfg.onPick(it.id); return; }
        if (listSel[it.id]) delete listSel[it.id]; else listSel[it.id] = 1;
        chk.className = "check" + (listSel[it.id] ? " on" : "");
        chk.textContent = listSel[it.id] ? "✓" : "";
      };
      list.appendChild(row);
    });
    if (!shown) list.appendChild(mk("div", "empty", "Tidak ada yang cocok."));
  }
  $("lsBack").onclick = backLayer;
  $("lsSearch").addEventListener("input", function () { if (listCfg) renderList(); });
  $("lsAvatar").onclick = function () { if (listCfg && listCfg.needName) $("fileGroup").click(); };
  $("fileGroup").onchange = function () {
    var f = this.files && this.files[0];
    this.value = "";
    if (!f) return;
    cropSquare(f, 128, function (url) {
      if (!url) { toast("Gagal memproses foto."); return; }
      if (listCfg && listCfg.needName) {
        listAvatar = url;
        setAvatar($("lsAvatar"), { avatar: url }, "G");
      } else if (infoGroupPhoto) {
        infoGroupPhoto(url);
      }
    });
  };
  $("lsDone").onclick = function () {
    if (!listCfg || !listCfg.multi) return;
    var ids = Object.keys(listSel);
    if (!ids.length) { toast("Pilih minimal 1 orang."); return; }
    var name = $("lsName").value.trim();
    if (listCfg.needName && !name) { toast("Isi nama grup dulu."); return; }
    listCfg.onDone(ids, name, listAvatar);
  };

  // ----- Chat baru + grup baru -----
  function otherProfiles() {
    return Object.keys(profiles).map(function (k) { return profiles[k]; }).filter(function (p) {
      return p.username.toLowerCase() !== myName.toLowerCase();
    }).sort(function (a, b) {
      return (a.name || a.username).toLowerCase() < (b.name || b.username).toLowerCase() ? -1 : 1;
    });
  }
  function userItems(exclude) {
    return otherProfiles().filter(function (p) {
      return !exclude || exclude.indexOf(p.username) === -1;
    }).map(function (p) {
      return { id: p.username, title: p.name || p.username, sub: p.about || "@" + p.username, prof: p };
    });
  }

  function newGroupFlow() {
    var items = userItems(null);
    if (!items.length) { toast("Belum ada pengguna lain."); return; }
    openList({
      title: "Grup baru", items: items, multi: true, needName: true, doneLabel: "Buat grup",
      onDone: function (ids, name, avatar) {
        if (!socket || !socket.connected) { toast("Buat grup butuh internet."); return; }
        $("lsDone").disabled = true;
        socket.emit("group:create", { name: name, members: ids, avatar: avatar }, function (res) {
          $("lsDone").disabled = false;
          if (!res || res.error) { toast((res && res.error) || "Gagal membuat grup."); return; }
          // tutup layar daftar & chat baru, lalu buka grupnya
          $("listScreen").style.display = "none";
          $("newChat").style.display = "none";
          layers = [];
          openConv("g:" + res.id, true);
        });
      }
    });
  }

  function renderNewChat() {
    var list = $("ncList");
    list.innerHTML = "";
    var q = $("ncSearch").value.trim().toLowerCase();
    if (!q) {
      var g = mk("div", "crow");
      var gav = mk("div", "avatar");
      gav.textContent = "👥";
      gav.style.background = "#22c55e";
      var gmid = mk("div", "cmid");
      gmid.appendChild(mk("div", "cname", "Grup baru"));
      g.appendChild(gav);
      g.appendChild(gmid);
      g.onclick = newGroupFlow;
      list.appendChild(g);
      var sf = mk("div", "crow");
      var sav = mk("div", "avatar");
      setAvatar(sav, profileOf(myName), dispName(myName));
      var smid = mk("div", "cmid");
      smid.appendChild(mk("div", "cname", dispName(myName) + " (Kamu)"));
      smid.appendChild(mk("div", "cprev", "Kirim pesan, foto, voice note ke diri sendiri"));
      sf.appendChild(sav);
      sf.appendChild(smid);
      sf.onclick = function () {
        $("newChat").style.display = "none";
        layers.pop();
        openConv(selfConvId(), true);
      };
      list.appendChild(sf);
    }
    var arr = otherProfiles().filter(function (p) {
      return !q || p.username.toLowerCase().indexOf(q) > -1 || (p.name || "").toLowerCase().indexOf(q) > -1;
    });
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

  // ----- Info kontak / info grup -----
  var infoConv = null;
  var infoGroupPhoto = null;
  function openInfo(id) {
    infoConv = id;
    renderInfo();
    $("infoScreen").style.display = "flex";
    pushLayer("info");
  }
  $("infoBack").onclick = backLayer;

  function infoRow(av, title, sub, badge) {
    var row = mk("div", "crow");
    row.style.padding = "8px 0";
    row.appendChild(av);
    var mid = mk("div", "cmid");
    mid.appendChild(mk("div", "cname", title));
    if (sub) mid.appendChild(mk("div", "cprev", sub));
    row.appendChild(mid);
    if (badge) row.appendChild(mk("span", "adminbadge", badge));
    return row;
  }
  function actBtn(label, cls, fn) {
    var b = mk("button", cls, label);
    b.type = "button";
    b.onclick = fn;
    return b;
  }

  function renderInfo() {
    var b = $("infoBody");
    b.innerHTML = "";
    infoGroupPhoto = null;
    if (!infoConv) return;
    if (convType(infoConv) === "dm") {
      var peer = canon(infoConv.slice(3));
      var p = profileOf(peer);
      $("infoTitle").textContent = "Info kontak";
      var av = mk("div", "avatar huge");
      av.style.alignSelf = "center";
      setAvatar(av, p, p.name || peer);
      b.appendChild(av);
      b.appendChild(mk("div", "infoname", p.name || peer));
      b.appendChild(mk("div", "infosub", "@" + peer));
      b.appendChild(mk("div", "infosub", p.about || "Hai, saya pakai Haloapp"));
      if (isSelfPeer(peer)) {
        b.appendChild(mk("div", "infosub", "Ini chat ke diri sendiri. Cocok untuk catatan, foto, dan voice note pribadi."));
        return;
      }
      b.appendChild(actBtn("📞 Telepon", "graybtn", function () { startCall(peer); }));
      var bl = isBlockedPeer(peer);
      b.appendChild(actBtn(bl ? "✅ Buka blokir" : "🚫 Blokir kontak", bl ? "graybtn" : "dangerbtn", function () { setBlock(peer, !bl); }));
      return;
    }
    var g = groupOf(infoConv);
    if (!g) { b.appendChild(mk("div", "empty", "Grup tidak ditemukan.")); return; }
    var admin = g.admins.indexOf(myName) > -1;
    $("infoTitle").textContent = "Info grup";
    var gav = mk("div", "avatar huge");
    gav.style.alignSelf = "center";
    setAvatar(gav, g, g.name);
    b.appendChild(gav);
    if (admin) {
      gav.style.cursor = "pointer";
      infoGroupPhoto = function (url) {
        if (!socket || !socket.connected) { toast("Butuh internet."); return; }
        socket.emit("group:act", { g: g.id, action: "avatar", avatar: url }, function (res) { if (res && res.error) toast(res.error); });
      };
      gav.onclick = function () { listCfg = null; $("fileGroup").click(); };
      b.appendChild(mk("div", "infosub", "Ketuk foto untuk mengganti"));
      var ni = document.createElement("input");
      ni.value = g.name; ni.maxLength = 25; ni.placeholder = "Nama grup";
      var ai = document.createElement("input");
      ai.value = g.about || ""; ai.maxLength = 120; ai.placeholder = "Deskripsi grup";
      b.appendChild(ni);
      b.appendChild(ai);
      b.appendChild(actBtn("Simpan", "graybtn", function () {
        if (!socket || !socket.connected) { toast("Butuh internet."); return; }
        socket.emit("group:act", { g: g.id, action: "rename", name: ni.value }, function (res) {
          if (res && res.error) { toast(res.error); return; }
          socket.emit("group:act", { g: g.id, action: "about", about: ai.value }, function () { toast("Grup disimpan ✓"); });
        });
      }));
    } else {
      b.appendChild(mk("div", "infoname", g.name));
      if (g.about) b.appendChild(mk("div", "infosub", g.about));
    }
    b.appendChild(mk("div", "infosub", "Dibuat oleh " + dispName(g.createdBy)));
    b.appendChild(mk("div", "sect", g.members.length + " anggota"));
    if (admin) {
      var addRow = infoRow((function () { var x = mk("div", "avatar", "➕"); x.style.background = "#22c55e"; return x; })(), "Tambah anggota", "", "");
      addRow.onclick = function () {
        var items = userItems(g.members);
        if (!items.length) { toast("Semua pengguna sudah jadi anggota."); return; }
        openList({
          title: "Tambah anggota", items: items, multi: true, doneLabel: "Tambahkan",
          onDone: function (ids) {
            if (!socket || !socket.connected) { toast("Butuh internet."); return; }
            ids.forEach(function (u) {
              socket.emit("group:act", { g: g.id, action: "add", user: u }, function (res) { if (res && res.error) toast(res.error); });
            });
            backLayer();
          }
        });
      };
      b.appendChild(addRow);
    }
    g.members.forEach(function (u) {
      var av2 = mk("div", "avatar sm");
      setAvatar(av2, profileOf(u), dispName(u));
      var isAd = g.admins.indexOf(u) > -1;
      var row = infoRow(av2, dispName(u) + (u === myName ? " (Kamu)" : ""), profileOf(u).about || "", isAd ? "Admin" : "");
      if (u !== myName) {
        row.onclick = function () {
          var items = [
            { label: "💬 Kirim pesan", fn: function () { $("infoScreen").style.display = "none"; layers.pop(); openConv(convIdOf(u), true); } },
            { label: "📞 Telepon", fn: function () { startCall(u); } }
          ];
          if (admin) {
            items.push({
              label: isAd ? "⬇️ Hapus dari admin" : "⬆️ Jadikan admin",
              fn: function () {
                socket.emit("group:act", { g: g.id, action: "admin", user: u, on: !isAd }, function (res) { if (res && res.error) toast(res.error); });
              }
            });
            items.push({
              label: "🚪 Keluarkan dari grup", danger: true,
              fn: function () {
                if (!confirm("Keluarkan " + dispName(u) + " dari grup?")) return;
                socket.emit("group:act", { g: g.id, action: "remove", user: u }, function (res) { if (res && res.error) toast(res.error); });
              }
            });
          }
          openSheet({ items: items });
        };
      }
      b.appendChild(row);
    });
    b.appendChild(actBtn("🚪 Keluar grup", "dangerbtn", function () { leaveGroup(g.id); }));
  }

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
    renderSettings();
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

  function markReadServer(conv) {
    if (!socket || !socket.connected) return;
    if (conv.indexOf("dm:") === 0) socket.emit("read", { with: conv.slice(3) });
    else if (conv.indexOf("g:") === 0) socket.emit("read", { g: conv.slice(2) });
  }

  // Pesan baru masuk (Ruang Umum, pribadi, atau grup)
  function onIncoming(conv, m) {
    var c = ensureConv(conv);
    if (c.type === "dm") c.peer = m.name === myName ? m.to : m.name;
    touchConv(c, m);
    pushMsg(conv, m);
    var mine = m.name === myName;
    var real = m.type !== "sys";
    if (curConv === conv) {
      addMsg(m);
      if (!mine && real) markReadServer(conv);
    } else if (!mine && real) {
      c.unread = (c.unread || 0) + 1;
      if (!isMuted(conv)) toast(dispName(m.name) + ": " + preview(m));
    }
    saveConvs();
    renderChatList();
    if (!mine && real && !isMuted(conv)) {
      notify(m, c.type === "g" ? convTitle(c) + " · " + dispName(m.name) : undefined);
      bumpHidden();
    }
  }

  function onMsgUpdate(u) {
    var arr = msgs[u.conv];
    if (!arr) return;
    for (var i = 0; i < arr.length; i++) {
      if (arr[i].id === u.id) {
        Object.assign(arr[i], u.patch);
        if (u.patch && u.patch.deleted) { arr[i].hm = 0; arr[i].data = ""; }
        break;
      }
    }
    persistMsgs();
    refreshLast(u.conv);
    saveConvs();
    if (curConv === u.conv) renderConv(true);
    renderChatList();
  }

  function onReceipt(r) {
    var arr = msgs[r.conv];
    if (!arr) return;
    arr.forEach(function (m) {
      if (m.name === myName && (m.ts || 0) <= r.upTo) {
        m.dl = true;
        if (r.status === "read") m.rd = true;
      }
    });
    persistMsgs();
    if (curConv === r.conv) renderConv(true);
  }

  function startChat(username, token) {
    storeReady.then(function () { startChat2(username, token); });
  }
  function startChat2(username, token) {
    myName = username;
    $("auth").style.display = "none";
    if (typeof io === "undefined") {
      toast("Gagal memuat. Buka ulang saat ada internet.");
      return;
    }
    if (socket) socket.disconnect();

    loadLocal();
    setTimeout(pruneMedia, 5000);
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
      if (curConv && curConv !== "public") openHistory(curConv);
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
      mergeOldMedia("public", list);
      msgs["public"] = list;
      persistMsgs();
      hydrateConv("public");
      refreshLast("public");
      saveConvs();
      if (curConv === "public") renderConv(true);
      renderChatList();
    });

    // Daftar grup yang kamu ikuti
    socket.on("groups", function (list) {
      groups = {};
      list.forEach(function (g) { groups[g.id] = g; });
      saveJSON("hc_groups", groups);
      Object.keys(convs).forEach(function (id) {
        if (convs[id].type === "g" && !groups[id.slice(2)]) delete convs[id];
      });
      list.forEach(function (g) { ensureConv("g:" + g.id); });
      saveConvs();
      renderChatList();
      updateConvHeader();
    });

    // Ringkasan chat (pesan terakhir + jumlah belum dibaca)
    socket.on("convs", function (list) {
      list.forEach(function (it) {
        var c = ensureConv(it.id);
        if (it.peer) c.peer = it.peer;
        c.unread = curConv === it.id ? 0 : it.unread;
        var cl = prefs.cleared[it.id] || 0;
        if (cl && it.last.ts <= cl) { c.last = null; c.unread = 0; return; }
        c.last = {
          preview: it.last.type === "sys" ? it.last.text : preview(it.last),
          ts: it.last.ts, mine: it.last.name === myName, who: it.last.name, sys: it.last.type === "sys"
        };
      });
      saveConvs();
      renderChatList();
    });

    socket.on("group:update", function (g) {
      groups[g.id] = g;
      saveJSON("hc_groups", groups);
      ensureConv("g:" + g.id);
      renderChatList();
      updateConvHeader();
      if (infoConv === "g:" + g.id && $("infoScreen").style.display === "flex") renderInfo();
    });
    socket.on("group:removed", function (d) {
      var id = "g:" + d.id;
      delete groups[d.id];
      delete convs[id];
      delete msgs[id];
      saveJSON("hc_groups", groups);
      saveConvs();
      persistMsgs();
      if (curConv === id || infoConv === id) {
        layers = [];
        ["conv", "infoScreen", "listScreen"].forEach(function (x) { $(x).style.display = "none"; });
        curConv = null;
        toast("Kamu tidak lagi ada di grup ini.");
      }
      renderChatList();
    });

    socket.on("chat", function (m) { onIncoming("public", m); });
    socket.on("dm", function (m) {
      var peer = m.name === myName ? m.to : m.name;
      if (!profiles[peer.toLowerCase()]) loadProfiles();
      onIncoming(convIdOf(peer), m);
    });
    socket.on("gm", function (m) { onIncoming("g:" + m.g, m); });
    socket.on("msg:update", onMsgUpdate);
    socket.on("receipt", onReceipt);

    socket.on("blocked", function (list) {
      blocked = list || [];
      saveJSON("hc_blocked", blocked);
      updateConvHeader();
      if ($("infoScreen").style.display === "flex") renderInfo();
    });
    socket.on("seen", function (d) {
      var p = profiles[String(d.username).toLowerCase()];
      if (p) { p.lastSeen = d.ts; updateConvHeader(); }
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

  const msg = { id: newId(), name: username, type: "text", time: timeNow(), ts: Date.now() };

  if (p.type === "image") {
    const d = String(p.data || "");
    if (d.length > 9000000) return null; // foto Super HD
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
  if (p.reply && typeof p.reply === "object") {
    msg.reply = {
      id: String(p.reply.id || "").slice(0, 40),
      name: String(p.reply.name || "").slice(0, 25),
      preview: String(p.reply.preview || "").slice(0, 80),
    };
  }
  if (p.fwd === true) msg.fwd = true;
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

// Tandai pesan masuk sebagai "sampai" (centang dua) saat penerima online
function markDelivered(username) {
  const me = username.toLowerCase();
  for (const key of Object.keys(dms)) {
    const parts = key.split("|");
    if (!parts.includes(me)) continue;
    let upTo = 0;
    const senders = new Set();
    dms[key].forEach((m) => {
      if (m.name.toLowerCase() !== me && !m.dl && !m.blk) {
        m.dl = true;
        senders.add(m.name);
        upTo = Math.max(upTo, m.ts || 0);
      }
    });
    senders.forEach((sn) => io.to("u:" + sn).emit("receipt", { conv: "dm:" + me, upTo, status: "delivered" }));
  }
  saveDmsSoon();
}

// Target & penyiaran untuk satu percakapan (Ruang Umum / pribadi / grup)
function convTargets(conv, username) {
  if (conv === "public") {
    return { list: history, emit: (ev, d) => io.emit(ev, Object.assign({ conv: "public" }, d)) };
  }
  if (conv.startsWith("dm:")) {
    const t = users[conv.slice(3).toLowerCase()];
    if (!t) return null;
    const key = dmKey(username, t.username);
    const list = dms[key] || (dms[key] = []);
    return {
      list,
      save: saveDmsSoon,
      emit: (ev, d) => {
        io.to("u:" + username).emit(ev, Object.assign({ conv: "dm:" + t.username.toLowerCase() }, d));
        if (t.username.toLowerCase() !== username.toLowerCase()) {
          io.to("u:" + t.username).emit(ev, Object.assign({ conv: "dm:" + username.toLowerCase() }, d));
        }
      },
    };
  }
  if (conv.startsWith("g:")) {
    const g = groups[conv.slice(2)];
    if (!g || !g.members.includes(username)) return null;
    return {
      list: g.msgs,
      save: saveGroupsSoon,
      emit: (ev, d) => emitToGroup(g, ev, Object.assign({ conv: "g:" + g.id }, d)),
    };
  }
  return null;
}

const CALL_EVENTS = ["call:offer", "call:answer", "call:ice", "call:reject", "call:busy", "call:end"];

io.on("connection", (socket) => {
  const username = socket.username;
  const meU = () => users[username.toLowerCase()];
  socket.join("u:" + username); // semua tab/perangkat milik user yang sama
  socket.emit("history", history);
  socket.emit("groups", groupsOf(username).map(groupInfo));
  socket.emit("convs", convSummaries(username));
  socket.emit("blocked", (meU() && meU().blocked) || []);
  markDelivered(username);
  broadcastUsers();

  // ----- Ruang Umum -----
  socket.on("chat", (p) => {
    const msg = buildMessage(username, p); // nama diambil dari akun, tidak bisa dipalsukan
    if (!msg) return;
    history.push(msg);
    if (history.length > HISTORY_MAX) history.shift();
    trimMedia(history, 5);
    io.emit("chat", msg);
  });
  socket.on("typing", () => socket.broadcast.emit("typing", username));

  // ----- Chat pribadi 1 lawan 1 -----
  socket.on("dm", (p) => {
    if (!p || typeof p.to !== "string") return;
    const target = users[p.to.toLowerCase()];
    const me = meU();
    if (!target || !me) return; // target === me diizinkan: chat ke diri sendiri
    if (target !== me && (me.blocked || []).includes(target.username.toLowerCase())) return; // kamu memblokir dia
    const msg = buildMessage(username, p);
    if (!msg) return;
    msg.to = target.username;
    const theyBlock = (target.blocked || []).includes(username.toLowerCase());
    const room = "u:" + target.username;
    if (theyBlock) msg.blk = true; // diblokir: hanya terlihat oleh pengirim
    else if (io.sockets.adapter.rooms.has(room)) msg.dl = true; // penerima online
    const key = dmKey(username, target.username);
    const list = (dms[key] = dms[key] || []);
    list.push(msg);
    if (list.length > 100) list.shift();
    trimMedia(list, 5);
    saveDmsSoon();
    if (theyBlock) io.to("u:" + username).emit("dm", msg);
    else io.to("u:" + username).to(room).emit("dm", msg);
  });

  // Buka percakapan: kirim riwayat + tandai sudah dibaca + centang biru untuk pengirim
  socket.on("dm:open", (d, cb) => {
    if (typeof cb !== "function") return;
    const t = d && typeof d.with === "string" ? users[d.with.toLowerCase()] : null;
    if (!t) return cb({ list: [] });
    const key = dmKey(username, t.username);
    markRead(username, key);
    io.to("u:" + t.username).emit("receipt", { conv: "dm:" + username.toLowerCase(), upTo: Date.now(), status: "read" });
    const list = (dms[key] || []).filter((m) => !(m.blk && m.name !== username)).slice(-60);
    const peerRead = (t.reads && t.reads[key]) || 0;
    cb({ list, peerRead });
  });
  socket.on("read", (d) => {
    if (!d) return;
    if (typeof d.with === "string") {
      const t = users[d.with.toLowerCase()];
      if (!t) return;
      markRead(username, dmKey(username, t.username));
      io.to("u:" + t.username).emit("receipt", { conv: "dm:" + username.toLowerCase(), upTo: Date.now(), status: "read" });
    } else if (typeof d.g === "string" && groups[d.g] && groups[d.g].members.includes(username)) {
      markRead(username, "g:" + d.g);
    }
  });
  socket.on("dm:typing", (d) => {
    const t = d && typeof d.to === "string" ? users[d.to.toLowerCase()] : null;
    if (t) io.to("u:" + t.username).emit("dm:typing", { from: username });
  });

  // ----- Grup -----
  socket.on("group:create", (d, cb) => {
    cb = typeof cb === "function" ? cb : () => {};
    const name = d && typeof d.name === "string" ? d.name.trim().slice(0, 25) : "";
    if (!name) return cb({ error: "Nama grup tidak boleh kosong." });
    const members = [username];
    (Array.isArray(d.members) ? d.members : []).slice(0, 49).forEach((n) => {
      const u = typeof n === "string" ? users[n.toLowerCase()] : null;
      if (u && !members.includes(u.username)) members.push(u.username);
    });
    if (members.length < 2) return cb({ error: "Pilih minimal 1 anggota." });
    const av = typeof d.avatar === "string" && AVATAR_RE.test(d.avatar) && d.avatar.length <= 80000 ? d.avatar : "";
    const id = newId();
    const g = (groups[id] = {
      id, name, about: "", avatar: av, members, admins: [username],
      createdBy: username, created: Date.now(), msgs: [],
    });
    const sm = sysMsg(g, nm(username) + " membuat grup \"" + name + "\"");
    saveGroupsSoon();
    emitToGroup(g, "group:update", groupInfo(g));
    emitToGroup(g, "gm", sm);
    cb({ ok: true, id });
  });

  socket.on("gm", (p) => {
    const g = p && typeof p.g === "string" ? groups[p.g] : null;
    if (!g || !g.members.includes(username)) return;
    const msg = buildMessage(username, p);
    if (!msg) return;
    msg.g = g.id;
    g.msgs.push(msg);
    if (g.msgs.length > 100) g.msgs.shift();
    trimMedia(g.msgs, 5);
    saveGroupsSoon();
    emitToGroup(g, "gm", msg);
  });

  socket.on("gm:open", (d, cb) => {
    if (typeof cb !== "function") return;
    const g = d && typeof d.g === "string" ? groups[d.g] : null;
    if (!g || !g.members.includes(username)) return cb({ list: [] });
    markRead(username, "g:" + g.id);
    cb({ list: g.msgs.slice(-60) });
  });

  socket.on("group:act", (d, cb) => {
    cb = typeof cb === "function" ? cb : () => {};
    const g = d && typeof d.g === "string" ? groups[d.g] : null;
    if (!g || !g.members.includes(username)) return cb({ error: "Grup tidak ditemukan." });
    const isAdmin = g.admins.includes(username);
    const target = typeof d.user === "string" ? users[d.user.toLowerCase()] : null;
    const notes = [];
    let removed = null;
    const deny = () => cb({ error: "Hanya admin yang bisa melakukan ini." });

    if (d.action === "rename") {
      if (!isAdmin) return deny();
      const n = String(d.name || "").trim().slice(0, 25);
      if (!n) return cb({ error: "Nama grup tidak boleh kosong." });
      if (n !== g.name) {
        g.name = n;
        notes.push(nm(username) + " mengganti nama grup menjadi \"" + n + "\"");
      }
    } else if (d.action === "about") {
      if (!isAdmin) return deny();
      g.about = String(d.about || "").trim().slice(0, 120);
    } else if (d.action === "avatar") {
      if (!isAdmin) return deny();
      const a = String(d.avatar || "");
      if (a !== "" && !(AVATAR_RE.test(a) && a.length <= 80000)) return cb({ error: "Foto tidak valid." });
      g.avatar = a;
      notes.push(nm(username) + " mengganti foto grup");
    } else if (d.action === "add") {
      if (!isAdmin) return deny();
      if (!target) return cb({ error: "Pengguna tidak ditemukan." });
      if (g.members.includes(target.username)) return cb({ error: "Sudah jadi anggota." });
      if (g.members.length >= 50) return cb({ error: "Anggota grup penuh (maks. 50)." });
      g.members.push(target.username);
      notes.push(nm(username) + " menambahkan " + nm(target.username));
    } else if (d.action === "remove") {
      if (!isAdmin) return deny();
      if (!target || !g.members.includes(target.username) || target.username === username) {
        return cb({ error: "Anggota tidak valid." });
      }
      g.members = g.members.filter((u) => u !== target.username);
      g.admins = g.admins.filter((u) => u !== target.username);
      removed = target.username;
      notes.push(nm(username) + " mengeluarkan " + nm(target.username));
    } else if (d.action === "admin") {
      if (!isAdmin) return deny();
      if (!target || !g.members.includes(target.username)) return cb({ error: "Bukan anggota grup." });
      const has = g.admins.includes(target.username);
      if (d.on && !has) {
        g.admins.push(target.username);
        notes.push(nm(target.username) + " sekarang admin");
      } else if (!d.on && has) {
        if (g.admins.length <= 1) return cb({ error: "Grup harus punya minimal 1 admin." });
        g.admins = g.admins.filter((u) => u !== target.username);
        notes.push(nm(target.username) + " bukan admin lagi");
      }
    } else if (d.action === "leave") {
      g.members = g.members.filter((u) => u !== username);
      g.admins = g.admins.filter((u) => u !== username);
      removed = username;
      notes.push(nm(username) + " keluar");
    } else {
      return cb({ error: "Aksi tidak dikenal." });
    }

    if (g.members.length === 0) {
      delete groups[g.id]; // anggota terakhir keluar -> grup dihapus
      saveGroupsSoon();
      if (removed) io.to("u:" + removed).emit("group:removed", { id: g.id });
      return cb({ ok: true });
    }
    if (!g.admins.length) {
      g.admins.push(g.members[0]);
      notes.push(nm(g.members[0]) + " sekarang admin");
    }
    const sms = notes.map((t) => sysMsg(g, t));
    saveGroupsSoon();
    emitToGroup(g, "group:update", groupInfo(g));
    sms.forEach((sm) => emitToGroup(g, "gm", sm));
    if (removed) io.to("u:" + removed).emit("group:removed", { id: g.id });
    cb({ ok: true });
  });

  // ----- Aksi pesan: hapus untuk semua, edit, reaksi -----
  socket.on("msg:act", (d) => {
    if (!d || typeof d.conv !== "string" || typeof d.id !== "string") return;
    const tg = convTargets(d.conv, username);
    if (!tg) return;
    const m = tg.list.find((x) => x.id === d.id);
    if (!m || m.type === "sys") return;
    let patch = null;
    if (d.action === "delete") {
      if (m.name !== username || m.deleted) return;
      if (Date.now() - (m.ts || 0) > 48 * 3600 * 1000) return;
      m.deleted = true;
      delete m.data;
      m.text = "";
      m.reactions = {};
      patch = { deleted: true, text: "", data: "", reactions: {} };
    } else if (d.action === "edit") {
      if (m.name !== username || m.type !== "text" || m.deleted) return;
      if (Date.now() - (m.ts || 0) > 15 * 60 * 1000) return;
      const t = String(d.text || "").trim().slice(0, 500);
      if (!t) return;
      m.text = t;
      m.edited = true;
      patch = { text: t, edited: true };
    } else if (d.action === "react") {
      if (m.deleted) return;
      const em = String(d.emoji || "").slice(0, 8);
      m.reactions = m.reactions || {};
      for (const k of Object.keys(m.reactions)) {
        m.reactions[k] = m.reactions[k].filter((u) => u !== username);
        if (!m.reactions[k].length) delete m.reactions[k];
      }
      if (em) (m.reactions[em] = m.reactions[em] || []).push(username);
      patch = { reactions: m.reactions };
    } else {
      return;
    }
    if (tg.save) tg.save();
    tg.emit("msg:update", { id: m.id, patch });
  });

  // ----- Blokir kontak -----
  socket.on("block", (d) => {
    const t = d && typeof d.user === "string" ? users[d.user.toLowerCase()] : null;
    const me = meU();
    if (!t || !me || t === me) return;
    me.blocked = me.blocked || [];
    const k = t.username.toLowerCase();
    const i = me.blocked.indexOf(k);
    if (d.on && i === -1) me.blocked.push(k);
    if (!d.on && i > -1) me.blocked.splice(i, 1);
    saveUsersSoon();
    io.to("u:" + username).emit("blocked", me.blocked);
  });

  // ----- Telepon (WebRTC): server hanya meneruskan sinyal -----
  CALL_EVENTS.forEach((ev) => {
    socket.on(ev, (d) => {
      if (!d || typeof d.to !== "string") return;
      const t = users[d.to.toLowerCase()];
      const me = meU();
      if (!t || !me || t === me) return;
      if (JSON.stringify(d).length > 30000) return;
      const room = "u:" + t.username;
      if (ev === "call:offer") {
        if ((me.blocked || []).includes(t.username.toLowerCase())) return;
        if ((t.blocked || []).includes(username.toLowerCase()) || !io.sockets.adapter.rooms.has(room)) {
          return socket.emit("call:end", { from: t.username, reason: "offline" });
        }
      }
      const out = { from: username };
      if (d.sdp) out.sdp = d.sdp;
      if (d.candidate) out.candidate = d.candidate;
      io.to(room).emit(ev, out);
    });
  });

  socket.on("disconnect", () => {
    if (!io.sockets.adapter.rooms.has("u:" + username)) {
      const me = meU();
      if (me) {
        me.lastSeen = Date.now();
        saveUsersSoon();
      }
      io.emit("seen", { username, ts: Date.now() });
    }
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
      console.log("Pasang openssl, hapus folder certs/, lalu jalankan ulang.");
    }
    console.log("Teman di WiFi/hotspot yang sama buka salah satu alamat ini:");
    lanIPs().forEach((ip) => console.log("  " + proto + "://" + ip + ":" + PORT));
  }
});
