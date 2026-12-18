"use strict";
const fs = require("fs");
const net = require("net");
const { Client } = require("ssh2");
const { parseSocksConnect, hostKeyFingerprint, pinDecision, nextLocalPort } = require("../shared/logic");

function handleSocksClient(sock, dial) {
  let buffer = Buffer.alloc(0);
  let phase = 0;
  let upstream = null;
  const cleanup = () => {
    try { sock.destroy(); } catch { /* abaikan */ }
    if (upstream) { try { upstream.destroy(); } catch { /* abaikan */ } }
  };
  sock.setTimeout(30000, cleanup);
  sock.on("error", cleanup);

  const onData = (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    if (phase === 0) {
      if (buffer.length < 2) return;
      if (buffer[0] !== 0x05) return cleanup();
      const greetLen = 2 + buffer[1];
      if (buffer.length < greetLen) return;
      const methods = buffer.slice(2, greetLen);
      if (!methods.includes(0x00)) { // hanya no-auth; pendengar lokal saja
        sock.write(Buffer.from([0x05, 0xff]));
        return cleanup();
      }
      sock.write(Buffer.from([0x05, 0x00]));
      buffer = buffer.slice(greetLen);
      phase = 1;
    }
    if (phase === 1) {
      const req = parseSocksConnect(buffer);
      if (!req) return; // belum lengkap
      if (req.error) {
        sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return cleanup();
      }
      const rest = buffer.slice(req.length);
      buffer = Buffer.alloc(0);
      phase = 2;
      sock.off("data", onData);
      dial(req).then((stream) => {
        upstream = stream;
        sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
        if (rest.length) stream.write(rest);
        sock.setTimeout(0);
        sock.pipe(stream);
        stream.pipe(sock);
        stream.on("error", cleanup);
        stream.on("close", cleanup);
        sock.on("close", cleanup);
      }).catch(() => {
        try { sock.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch { /* abaikan */ }
        cleanup();
      });
    }
  };
  sock.on("data", onData);
}

/**
 * Banyak tunnel SSH -> SOCKS5 berjalan bersamaan, satu per profil VPS.
 * confirmHostKey(profile, fingerprint) -> Promise<boolean> untuk TOFU pertama kali.
 * onPin(profile, fingerprint) dipanggil setelah user menyetujui pin baru.
 */
class TunnelManager {
  constructor({ confirmHostKey, onPin, onChange }) {
    this.tunnels = new Map(); // profileId -> {client, server, port, status, error}
    this.confirmHostKey = confirmHostKey;
    this.onPin = onPin;
    this.onChange = onChange || (() => {});
  }

  state() {
    const out = {};
    for (const [id, t] of this.tunnels) out[id] = { status: t.status, port: t.port, error: t.error || "" };
    return out;
  }

  isRunning(profileId) {
    const t = this.tunnels.get(profileId);
    return !!t && t.status === "on";
  }

  portFor(profileId) {
    const t = this.tunnels.get(profileId);
    return t && t.status === "on" ? t.port : null;
  }

  async start(profile, secrets) {
    if (this.isRunning(profile.id)) return { ok: true, port: this.portFor(profile.id) };
    await this.stop(profile.id);

    if (!profile.host) return { ok: false, message: "Isi host/IP VPS dulu." };
    if (!profile.sshUser) return { ok: false, message: "Isi user SSH dulu." };

    const config = {
      host: profile.host,
      port: profile.sshPort || 22,
      username: profile.sshUser,
      readyTimeout: 20000,
      keepaliveInterval: 15000,
      keepaliveCountMax: 4,
      tryKeyboard: false,
    };
    if (profile.auth === "privateKey") {
      if (!profile.privateKeyPath || !fs.existsSync(profile.privateKeyPath)) {
        return { ok: false, message: "File private key tidak ditemukan." };
      }
      config.privateKey = fs.readFileSync(profile.privateKeyPath);
      if (secrets.keyPassphrase) config.passphrase = secrets.keyPassphrase;
    } else {
      if (!secrets.sshPassword) return { ok: false, message: "Kata sandi SSH belum tersimpan." };
      config.password = secrets.sshPassword;
    }

    let hostKeyBlocked = false;
    config.hostVerifier = (key, callback) => {
      const fingerprint = hostKeyFingerprint(key);
      const decision = pinDecision(profile.hostKeyPin, fingerprint);
      if (decision === "accept") return callback(true);
      if (decision === "block") { hostKeyBlocked = true; return callback(false); }
      // TOFU: minta konfirmasi user sebelum kredensial dikirim.
      Promise.resolve(this.confirmHostKey(profile, fingerprint))
        .then((approved) => {
          if (approved) this.onPin(profile, fingerprint);
          callback(!!approved);
        })
        .catch(() => callback(false));
    };

    const entry = { client: null, server: null, port: null, status: "starting", error: "" };
    this.tunnels.set(profile.id, entry);
    this.onChange();

    const client = new Client();
    entry.client = client;

    return new Promise((resolve) => {
      let settled = false;
      const finish = (result) => { if (!settled) { settled = true; resolve(result); } };

      client.on("ready", async () => {
        const used = [...this.tunnels.values()].map((t) => t.port).filter(Boolean);
        let port = nextLocalPort(used);
        // Coba beberapa port bila bentrok dengan aplikasi lain.
        for (let attempt = 0; attempt < 20; attempt++) {
          try {
            entry.server = await this.listenSocks(client, port);
            entry.port = port;
            entry.status = "on";
            entry.error = "";
            this.onChange();
            return finish({ ok: true, port });
          } catch (err) {
            if (err.code === "EADDRINUSE") { port = nextLocalPort([...used, port]); continue; }
            entry.status = "error"; entry.error = String(err.message || err);
            this.onChange();
            return finish({ ok: false, message: entry.error });
          }
        }
        entry.status = "error"; entry.error = "Tidak ada port lokal bebas untuk SOCKS5.";
        this.onChange();
        finish({ ok: false, message: entry.error });
      });

      client.on("error", (err) => {
        entry.status = "error";
        entry.error = hostKeyBlocked
          ? "Host key VPS BERUBAH dari pin tersimpan. Koneksi diblokir. Periksa VPS, lalu hapus pin di profil bila perubahan sah."
          : String(err.message || err);
        this.onChange();
        finish({ ok: false, message: entry.error });
      });

      client.on("close", () => {
        if (entry.status === "on") { entry.status = "off"; entry.port = null; this.onChange(); }
      });

      try { client.connect(config); }
      catch (err) {
        entry.status = "error"; entry.error = String(err.message || err);
        this.onChange();
        finish({ ok: false, message: entry.error });
      }
    });
  }

  listenSocks(client, port) {
    return new Promise((resolve, reject) => {
      const server = net.createServer((sock) => {
        handleSocksClient(sock, (dest) => new Promise((res, rej) => {
          client.forwardOut("127.0.0.1", 0, dest.addr, dest.port, (err, stream) => {
            if (err || !stream) rej(err || new Error("forward gagal"));
            else res(stream);
          });
        }));
      });
      server.once("error", reject);
      server.listen(port, "127.0.0.1", () => resolve(server));
    });
  }

  async stop(profileId) {
    const entry = this.tunnels.get(profileId);
    if (!entry) return;
    this.tunnels.delete(profileId);
    if (entry.server) { try { entry.server.close(); } catch { /* abaikan */ } }
    if (entry.client) {
      await new Promise((resolve) => {
        const timer = setTimeout(() => { try { entry.client.destroy(); } catch { /* abaikan */ } resolve(); }, 1500);
        entry.client.once("close", () => { clearTimeout(timer); resolve(); });
        try { entry.client.end(); } catch { clearTimeout(timer); resolve(); }
      });
    }
    this.onChange();
  }

  async stopAll() {
    await Promise.all([...this.tunnels.keys()].map((id) => this.stop(id)));
  }
}

module.exports = { TunnelManager, handleSocksClient };
