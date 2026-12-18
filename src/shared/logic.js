"use strict";
const crypto = require("crypto");

const ALLOWED_HOST_SUFFIXES = [
  "muse.ai", "meta.ai", "meta.com", "facebook.com", "facebook.net",
  "instagram.com", "fb.com", "fbcdn.net", "google.com", "whatsapp.com", "oculus.com",
];

function isAllowedHttpsUrl(raw) {
  try {
    const url = new URL(String(raw));
    if (url.protocol !== "https:") return false;
    const host = url.hostname.toLowerCase();
    return ALLOWED_HOST_SUFFIXES.some((s) => host === s || host.endsWith("." + s));
  } catch { return false; }
}

function isSafeExternalUrl(raw) {
  try {
    const url = new URL(String(raw));
    return url.protocol === "https:" || url.protocol === "http:";
  } catch { return false; }
}

/** Fingerprint host key gaya OpenSSH: SHA256:<base64 tanpa padding>. */
function hostKeyFingerprint(keyBuffer) {
  const digest = crypto.createHash("sha256").update(keyBuffer).digest("base64").replace(/=+$/, "");
  return "SHA256:" + digest;
}

/** Keputusan TOFU: accept | confirm | block. */
function pinDecision(pinnedFingerprint, presentedFingerprint) {
  if (!pinnedFingerprint) return "confirm";
  return pinnedFingerprint === presentedFingerprint ? "accept" : "block";
}

/**
 * Kodek rahasia dengan enkriptor yang disuntikkan (safeStorage di main).
 * Tanpa enkripsi yang tersedia, rahasia TIDAK PERNAH jatuh ke plaintext:
 * fungsi melempar error agar pemanggil menolak menyimpan.
 */
function encodeSecret(plain, encryptor) {
  if (!plain) return "";
  if (!encryptor || !encryptor.available) {
    const err = new Error("Enkripsi sistem (DPAPI) tidak tersedia; kata sandi tidak disimpan.");
    err.code = "ENCRYPTION_UNAVAILABLE";
    throw err;
  }
  return "enc:v1:" + encryptor.encrypt(String(plain)).toString("base64");
}

function decodeSecret(stored, encryptor) {
  if (!stored) return "";
  if (!String(stored).startsWith("enc:v1:")) return ""; // format asing/plaintext lama: abaikan
  if (!encryptor || !encryptor.available) return "";
  try {
    return encryptor.decrypt(Buffer.from(String(stored).slice(7), "base64"));
  } catch { return ""; }
}

/** Parser permintaan CONNECT SOCKS5. Mengembalikan {addr, port, length} | null bila belum lengkap | {error}. */
function parseSocksConnect(buf) {
  if (buf.length < 4) return null;
  if (buf[0] !== 0x05) return { error: "versi" };
  if (buf[1] !== 0x01) return { error: "perintah" }; // hanya CONNECT
  const atyp = buf[3];
  if (atyp === 0x01) {
    if (buf.length < 10) return null;
    return { addr: `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`, port: buf.readUInt16BE(8), length: 10 };
  }
  if (atyp === 0x03) {
    if (buf.length < 5) return null;
    const n = buf[4];
    if (buf.length < 7 + n) return null;
    return { addr: buf.slice(5, 5 + n).toString("utf8"), port: buf.readUInt16BE(5 + n), length: 7 + n };
  }
  if (atyp === 0x04) {
    if (buf.length < 22) return null;
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(buf.readUInt16BE(4 + i * 2).toString(16));
    return { addr: parts.join(":"), port: buf.readUInt16BE(20), length: 22 };
  }
  return { error: "atyp" };
}

/** Pilih port lokal bebas berikutnya dari daftar yang sudah terpakai. */
function nextLocalPort(usedPorts, start = 18080) {
  const used = new Set([...usedPorts].map(Number));
  let port = start;
  while (used.has(port) && port < 65535) port += 1;
  return port;
}

/** Nama partisi akun yang aman: hanya pola museku-<uuid> yang diterima. */
function partitionNameFor(accountId) {
  const id = String(accountId || "");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) return null;
  return "museku-" + id.toLowerCase();
}

function egressVerdict({ directIp, socksIp, sessionIp }) {
  const known = (v) => v && v !== "—";
  if (!known(socksIp)) return { status: "gagal", title: "Tunnel tidak menghasilkan IP keluar" };
  if (known(directIp) && socksIp === directIp) return { status: "bocor", title: "IP tunnel sama dengan IP PC" };
  if (known(sessionIp) && known(directIp) && sessionIp === directIp) return { status: "bocor", title: "Jendela Muse memakai IP PC" };
  if (known(sessionIp) && sessionIp !== socksIp) return { status: "peringatan", title: "IP jendela Muse berbeda dari IP tunnel" };
  return { status: "aman", title: "Keluar lewat VPS" };
}

module.exports = {
  ALLOWED_HOST_SUFFIXES, isAllowedHttpsUrl, isSafeExternalUrl,
  hostKeyFingerprint, pinDecision, encodeSecret, decodeSecret,
  parseSocksConnect, nextLocalPort, partitionNameFor, egressVerdict,
};
