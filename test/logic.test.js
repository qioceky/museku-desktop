"use strict";
const test = require("node:test");
const assert = require("node:assert");
const {
  isAllowedHttpsUrl, isSafeExternalUrl, hostKeyFingerprint, pinDecision,
  encodeSecret, decodeSecret, parseSocksConnect, nextLocalPort,
  partitionNameFor, egressVerdict,
} = require("../src/shared/logic");

test("allowlist navigasi hanya HTTPS domain Muse/Meta", () => {
  assert.equal(isAllowedHttpsUrl("https://muse.ai/join"), true);
  assert.equal(isAllowedHttpsUrl("https://www.muse.ai/"), true);
  assert.equal(isAllowedHttpsUrl("https://accounts.google.com/"), true);
  assert.equal(isAllowedHttpsUrl("http://muse.ai/"), false);
  assert.equal(isAllowedHttpsUrl("https://muse.ai.evil.example/"), false);
  assert.equal(isAllowedHttpsUrl("https://evil.example/"), false);
  assert.equal(isAllowedHttpsUrl("file:///C:/Windows"), false);
});

test("openExternal hanya http/https", () => {
  assert.equal(isSafeExternalUrl("https://example.com"), true);
  assert.equal(isSafeExternalUrl("ms-calculator:"), false);
  assert.equal(isSafeExternalUrl("file:///etc/passwd"), false);
});

test("parser SOCKS5 CONNECT IPv4, domain, IPv6, dan potongan", () => {
  const v4 = Buffer.from([0x05, 0x01, 0x00, 0x01, 203, 0, 113, 7, 0x01, 0xbb]);
  assert.deepEqual(parseSocksConnect(v4), { addr: "203.0.113.7", port: 443, length: 10 });
  const host = Buffer.concat([
    Buffer.from([0x05, 0x01, 0x00, 0x03, 7]), Buffer.from("muse.ai"), Buffer.from([0x01, 0xbb]),
  ]);
  assert.deepEqual(parseSocksConnect(host), { addr: "muse.ai", port: 443, length: 14 });
  const v6 = Buffer.alloc(22);
  v6[0] = 0x05; v6[1] = 0x01; v6[3] = 0x04;
  v6.writeUInt16BE(0x2001, 4); v6.writeUInt16BE(0x0db8, 6); v6.writeUInt16BE(1, 18); v6.writeUInt16BE(443, 20);
  const parsed6 = parseSocksConnect(v6);
  assert.equal(parsed6.port, 443);
  assert.equal(parsed6.length, 22);
  assert.equal(parseSocksConnect(Buffer.from([0x05, 0x01])), null); // belum lengkap
  assert.equal(parseSocksConnect(Buffer.from([0x05, 0x03, 0x00, 0x01])).error, "perintah"); // UDP ditolak
});

test("fingerprint host key dan keputusan pin TOFU", () => {
  const fp = hostKeyFingerprint(Buffer.from("kunci-host-contoh"));
  assert.match(fp, /^SHA256:[A-Za-z0-9+/]+$/);
  assert.equal(pinDecision("", fp), "confirm");
  assert.equal(pinDecision(fp, fp), "accept");
  assert.equal(pinDecision(fp, "SHA256:lain"), "block");
});

test("rahasia tidak pernah jatuh ke plaintext saat enkripsi tidak tersedia", () => {
  const unavailable = { available: false, encrypt: () => Buffer.from("x"), decrypt: () => "x" };
  assert.throws(() => encodeSecret("sandi", unavailable), /tidak disimpan/);
  assert.equal(encodeSecret("", unavailable), "");
  const fake = {
    available: true,
    encrypt: (plain) => Buffer.from([...plain].reverse().join("")),
    decrypt: (buf) => [...buf.toString()].reverse().join(""),
  };
  const stored = encodeSecret("sandi-rahasia", fake);
  assert.ok(stored.startsWith("enc:v1:"));
  assert.ok(!stored.includes("sandi-rahasia"));
  assert.equal(decodeSecret(stored, fake), "sandi-rahasia");
  assert.equal(decodeSecret("plaintext-lama", fake), "");
});

test("port lokal otomatis menghindari yang terpakai", () => {
  assert.equal(nextLocalPort([]), 18080);
  assert.equal(nextLocalPort([18080, 18081]), 18082);
});

test("nama partisi hanya pola UUID aman", () => {
  assert.equal(
    partitionNameFor("123e4567-e89b-12d3-a456-426614174000"),
    "museku-123e4567-e89b-12d3-a456-426614174000",
  );
  assert.equal(partitionNameFor("../../Windows"), null);
  assert.equal(partitionNameFor(""), null);
});

test("putusan bukti egress", () => {
  assert.equal(egressVerdict({ directIp: "1.1.1.1", socksIp: "2.2.2.2", sessionIp: "2.2.2.2" }).status, "aman");
  assert.equal(egressVerdict({ directIp: "1.1.1.1", socksIp: "1.1.1.1", sessionIp: "1.1.1.1" }).status, "bocor");
  assert.equal(egressVerdict({ directIp: "1.1.1.1", socksIp: "2.2.2.2", sessionIp: "1.1.1.1" }).status, "bocor");
  assert.equal(egressVerdict({ directIp: "1.1.1.1", socksIp: "—", sessionIp: "—" }).status, "gagal");
  assert.equal(egressVerdict({ directIp: "1.1.1.1", socksIp: "2.2.2.2", sessionIp: "3.3.3.3" }).status, "peringatan");
});
