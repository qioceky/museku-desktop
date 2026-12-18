"use strict";
const https = require("https");
const tls = require("tls");
const { SocksClient } = require("socks");
const { egressVerdict } = require("../shared/logic");

const IP_TARGETS = [
  { host: "api.ipify.org", path: "/?format=text" },
  { host: "icanhazip.com", path: "/" },
  { host: "ifconfig.me", path: "/ip" },
];

function looksLikeIp(text) {
  const ip = String(text || "").trim().split(/\s+/)[0];
  return ip && /^[\d.:a-fA-F]+$/.test(ip) ? ip : null;
}

function httpsGetDirect(host, path) {
  return new Promise((resolve, reject) => {
    const req = https.get({ host, path, timeout: 8000, headers: { "User-Agent": "MuseKuDesktop/0.1" } }, (res) => {
      let data = "";
      res.on("data", (c) => { data += c; });
      res.on("end", () => resolve(data));
    });
    req.on("error", reject);
    req.on("timeout", () => { req.destroy(); reject(new Error("timeout")); });
  });
}

async function directIp() {
  for (const t of IP_TARGETS) {
    try {
      const ip = looksLikeIp(await httpsGetDirect(t.host, t.path));
      if (ip) return ip;
    } catch { /* target berikutnya */ }
  }
  return "—";
}

function httpOverTls(socket, host, path) {
  return new Promise((resolve, reject) => {
    const secure = tls.connect({ socket, servername: host });
    const chunks = [];
    secure.setTimeout(12000, () => { secure.destroy(); reject(new Error("timeout")); });
    secure.once("secureConnect", () => {
      secure.write(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\nUser-Agent: MuseKuDesktop/0.1\r\n\r\n`);
    });
    secure.on("data", (c) => chunks.push(c));
    secure.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const splitAt = raw.indexOf("\r\n\r\n");
      let body = splitAt === -1 ? raw : raw.slice(splitAt + 4);
      if (/transfer-encoding:\s*chunked/i.test(raw.slice(0, splitAt))) {
        const m = body.match(/^[0-9a-fA-F]+\r?\n([\s\S]*?)\r?\n/);
        if (m) body = m[1];
      }
      resolve(body);
    });
    secure.on("error", reject);
  });
}

async function viaSocks(socksPort, host, path) {
  const { socket } = await SocksClient.createConnection({
    proxy: { host: "127.0.0.1", port: socksPort, type: 5 },
    command: "connect",
    destination: { host, port: 443 },
    timeout: 15000,
  });
  return httpOverTls(socket, host, path);
}

async function socksIp(socksPort) {
  if (!socksPort) return "—";
  for (const t of IP_TARGETS) {
    try {
      const ip = looksLikeIp(await viaSocks(socksPort, t.host, t.path));
      if (ip) return ip;
    } catch { /* target berikutnya */ }
  }
  return "—";
}

async function geoViaSocks(socksPort) {
  if (!socksPort) return null;
  try {
    const data = JSON.parse(await viaSocks(socksPort, "ipapi.co", "/json/"));
    if (data.ip) return { country: data.country_name || "", countryCode: data.country_code || "", isp: data.org || "" };
  } catch { /* coba berikutnya */ }
  try {
    const data = JSON.parse(await viaSocks(socksPort, "ip-api.com", "/json/?fields=status,country,countryCode,isp"));
    if (data.status === "success") return { country: data.country || "", countryCode: data.countryCode || "", isp: data.isp || "" };
  } catch { /* abaikan */ }
  return null;
}

/** IP yang benar-benar dilihat sesi Chromium akun (lapis ketiga). */
function sessionIp(net, sess) {
  const urls = ["https://api.ipify.org?format=text", "https://icanhazip.com/", "https://ifconfig.me/ip"];
  const attempt = (idx) => {
    if (idx >= urls.length) return Promise.resolve("—");
    return new Promise((resolve) => {
      let data = "";
      let done = false;
      const finish = (v) => { if (!done) { done = true; clearTimeout(timer); resolve(v); } };
      let req;
      try { req = net.request({ method: "GET", url: urls[idx], session: sess }); }
      catch { return finish(attempt(idx + 1)); }
      const timer = setTimeout(() => { try { req.abort(); } catch { /* abaikan */ } finish(attempt(idx + 1)); }, 12000);
      req.on("response", (res) => {
        res.on("data", (c) => { data += c.toString(); });
        res.on("end", () => finish(looksLikeIp(data) || attempt(idx + 1)));
      });
      req.on("error", () => finish(attempt(idx + 1)));
      req.end();
    });
  };
  return attempt(0);
}

async function egressProof({ net, sess, socksPort }) {
  const [direct, socks, session, geo] = await Promise.all([
    directIp(),
    socksIp(socksPort),
    sess ? sessionIp(net, sess) : Promise.resolve("—"),
    geoViaSocks(socksPort),
  ]);
  const verdict = egressVerdict({ directIp: direct, socksIp: socks, sessionIp: session });
  return { directIp: direct, socksIp: socks, sessionIp: session, geo, ...verdict };
}

module.exports = { egressProof, directIp, socksIp, sessionIp };
