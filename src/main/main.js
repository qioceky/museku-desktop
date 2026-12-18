"use strict";
const fs = require("fs");
const path = require("path");

// Portable: data di folder sebelah .exe. Selain itu userData bawaan Electron.
const portableDir = process.env.PORTABLE_EXECUTABLE_DIR;
const dataDir = portableDir ? path.join(portableDir, "MuseKu-Desktop-data") : null;

const { app, BrowserWindow, ipcMain, dialog, safeStorage, session, net, Menu } = require("electron");
if (dataDir) app.setPath("userData", dataDir);

app.disableHardwareAcceleration();
app.commandLine.appendSwitch("disable-quic");
app.commandLine.appendSwitch("force-webrtc-ip-handling-policy", "disable_non_proxied_udp");
app.commandLine.appendSwitch("lang", "id");

const { Store } = require("./store");
const { TunnelManager } = require("./tunnel");
const { MuseWindows, WEB_PREFS, attachContextMenu } = require("./muse-windows");
const { egressProof } = require("./egress");
const { partitionNameFor } = require("../shared/logic");

let mainWindow = null;
let store = null;
let tunnels = null;
let museWindows = null;

function encryptor() {
  return {
    get available() {
      try { return safeStorage.isEncryptionAvailable(); } catch { return false; }
    },
    encrypt: (plain) => safeStorage.encryptString(plain),
    decrypt: (buf) => safeStorage.decryptString(buf),
  };
}

function pushState() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send("state:changed", store.publicState(tunnels.state(), museWindows.openIds()));
  }
}

async function confirmHostKey(profile, fingerprint) {
  const win = mainWindow && !mainWindow.isDestroyed() ? mainWindow : null;
  const { response } = await dialog.showMessageBox(win, {
    type: "warning",
    buttons: ["Batalkan", "Percaya & simpan pin"],
    defaultId: 0,
    cancelId: 0,
    noLink: true,
    title: "Host key SSH pertama kali",
    message: `VPS ${profile.host}:${profile.sshPort} belum pernah dipercaya.`,
    detail:
      `Fingerprint host key:\n${fingerprint}\n\n` +
      "Cocokkan dengan fingerprint di panel/konsol VPS Anda. " +
      "Bila cocok, pin disimpan dan perubahan host key berikutnya akan diblokir keras. " +
      "Kredensial belum dikirim sebelum Anda menyetujui.",
  });
  return response === 1;
}

function createMainWindow() {
  mainWindow = new BrowserWindow({
    width: 1120, height: 760, minWidth: 760, minHeight: 560,
    title: "MuseKu Desktop",
    autoHideMenuBar: true,
    backgroundColor: "#0e1118",
    webPreferences: {
      ...WEB_PREFS,
      preload: path.join(__dirname, "../preload/preload.js"),
    },
  });
  attachContextMenu(mainWindow.webContents);
  mainWindow.webContents.on("will-navigate", (event) => event.preventDefault());
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.loadFile(path.join(__dirname, "../renderer/index.html"));
  mainWindow.on("closed", () => { mainWindow = null; });
}

function requireMainSender(event) {
  if (!mainWindow || event.sender !== mainWindow.webContents) throw new Error("Pengirim IPC tidak dipercaya.");
  const frame = event.senderFrame;
  if (!frame || frame !== mainWindow.webContents.mainFrame) throw new Error("Frame IPC tidak dipercaya.");
}

function handle(channel, fn) {
  ipcMain.handle(channel, async (event, ...args) => {
    requireMainSender(event);
    try {
      const result = await fn(...args);
      pushState();
      return result;
    } catch (err) {
      return { ok: false, message: String(err.message || err) };
    }
  });
}

function registerIpc() {
  handle("app:getState", () => store.publicState(tunnels.state(), museWindows.openIds()));

  handle("profile:save", async (input) => {
    const before = input.id ? store.findProfile(input.id) : null;
    const connectionChanged = before && (
      before.host !== String(input.host || "").trim() ||
      before.sshPort !== (Number(input.sshPort) || 22) ||
      before.sshUser !== String(input.sshUser || "root").trim() ||
      before.auth !== (input.auth === "privateKey" ? "privateKey" : "password") ||
      before.privateKeyPath !== String(input.privateKeyPath || "").trim() ||
      !!input.sshPassword || !!input.keyPassphrase
    );
    const profile = store.upsertProfile(input || {});
    if (connectionChanged && tunnels.isRunning(profile.id)) {
      museWindows.closeForProfile(profile.id);
      await tunnels.stop(profile.id);
      return { ok: true, id: profile.id, message: "Profil disimpan. Tunnel dimatikan karena pengaturan koneksi berubah — nyalakan lagi." };
    }
    return { ok: true, id: profile.id, message: "Profil disimpan." };
  });

  handle("profile:delete", async (id) => {
    museWindows.closeForProfile(id);
    await tunnels.stop(id);
    store.deleteProfile(id);
    return { ok: true, message: "Profil dihapus. Akun yang memakainya kini tanpa profil." };
  });

  handle("profile:clearPin", async (id) => {
    await tunnels.stop(id);
    store.clearHostKeyPin(id);
    return { ok: true, message: "Pin host key dihapus. Koneksi berikutnya akan meminta konfirmasi lagi." };
  });

  handle("profile:pickKey", async () => {
    const result = await dialog.showOpenDialog(mainWindow, {
      title: "Pilih private key SSH",
      properties: ["openFile"],
      filters: [{ name: "Private key", extensions: ["pem", "key", "ppk"] }, { name: "Semua file", extensions: ["*"] }],
    });
    if (result.canceled || !result.filePaths[0]) return { ok: false };
    return { ok: true, path: result.filePaths[0] };
  });

  handle("tunnel:start", async (profileId) => {
    const profile = store.findProfile(profileId);
    if (!profile) return { ok: false, message: "Profil tidak ditemukan." };
    const result = await tunnels.start(profile, store.secretsFor(profile));
    return result.ok
      ? { ok: true, message: `Tunnel ${profile.name} aktif di 127.0.0.1:${result.port}.` }
      : { ok: false, message: result.message };
  });

  handle("tunnel:stop", async (profileId) => {
    museWindows.closeForProfile(profileId);
    await tunnels.stop(profileId);
    return { ok: true, message: "Tunnel dimatikan dan jendela Muse profil ini ditutup." };
  });

  handle("account:create", (label) => {
    const acc = store.createAccount(label);
    return { ok: true, id: acc.id, message: `Akun ${acc.label} dibuat.` };
  });

  handle("account:update", (id, patch) => {
    const acc = store.updateAccount(id, patch || {});
    return acc ? { ok: true, message: "Akun disimpan." } : { ok: false, message: "Akun tidak ditemukan." };
  });

  handle("account:delete", async (id) => {
    museWindows.close(id);
    const acc = store.deleteAccount(id);
    if (!acc) return { ok: false, message: "Akun tidak ditemukan." };
    const sess = session.fromPartition(acc.partition);
    try { await sess.clearStorageData(); await sess.clearCache(); } catch { /* abaikan */ }
    // Hapus folder partisi hanya bila namanya pola aman dan di dalam folder Partitions.
    const name = partitionNameFor(acc.id);
    if (name) {
      const root = path.join(app.getPath("userData"), "Partitions");
      const target = path.resolve(root, name);
      if (target.startsWith(path.resolve(root) + path.sep)) {
        setTimeout(() => fs.rm(target, { recursive: true, force: true }, () => {}), 1500);
      }
    }
    return { ok: true, message: `Akun ${acc.label} dan sesi loginnya dihapus.` };
  });

  handle("account:resetSession", async (id) => {
    const acc = store.findAccount(id);
    if (!acc) return { ok: false, message: "Akun tidak ditemukan." };
    museWindows.close(id);
    const sess = session.fromPartition(acc.partition);
    await sess.clearStorageData();
    await sess.clearCache();
    if (sess.closeAllConnections) sess.closeAllConnections();
    return { ok: true, message: `Sesi ${acc.label} dibersihkan. Login ulang diperlukan.` };
  });

  handle("account:open", async (id, mode) => {
    const acc = store.findAccount(id);
    if (!acc) return { ok: false, message: "Akun tidak ditemukan." };
    const gate = museWindows.canOpen(acc);
    if (!gate.ok) return { ok: false, message: gate.message };
    const url = mode === "join" ? "https://muse.ai/join" : "https://muse.ai/";
    const result = await museWindows.open(acc, url);
    if (result.ok && gate.direct) result.message += " PERINGATAN: mode langsung — keluar dari IP PC.";
    return result;
  });

  handle("account:egress", async (id) => {
    const acc = store.findAccount(id);
    if (!acc) return { ok: false, message: "Akun tidak ditemukan." };
    const port = acc.vpsProfileId ? tunnels.portFor(acc.vpsProfileId) : null;
    if (!port) return { ok: false, message: "Tunnel profil akun ini belum jalan, bukti egress belum bisa dibuat." };
    const sess = session.fromPartition(acc.partition);
    // Pastikan sesi memakai proxy tunnel sebelum diukur.
    await museWindows.applyNetwork(acc, sess);
    const proof = await egressProof({ net, sess, socksPort: port });
    return { ok: true, proof, message: proof.title };
  });

  handle("app:cleanCache", async () => {
    for (const acc of store.listAccounts()) {
      const sess = session.fromPartition(acc.partition);
      try { await sess.clearCache(); } catch { /* abaikan */ }
    }
    try { await session.defaultSession.clearCache(); } catch { /* abaikan */ }
    return { ok: true, message: "Cache dibersihkan. Login Muse tetap tersimpan." };
  });

  handle("app:closeAllMuse", () => {
    museWindows.closeAll();
    return { ok: true, message: "Semua jendela Muse ditutup." };
  });

  handle("settings:update", (patch) => {
    store.updateSettings(patch || {});
    return { ok: true, message: "Pengaturan disimpan." };
  });
}

app.whenReady().then(() => {
  const dir = dataDir || app.getPath("userData");
  store = new Store(dir, encryptor());
  tunnels = new TunnelManager({
    confirmHostKey,
    onPin: (profile, fingerprint) => store.setHostKeyPin(profile.id, fingerprint),
    onChange: pushState,
  });
  museWindows = new MuseWindows({ store, tunnels, onChange: pushState });
  Menu.setApplicationMenu(null);
  registerIpc();
  createMainWindow();
  app.on("activate", () => { if (BrowserWindow.getAllWindows().length === 0) createMainWindow(); });
});

let quitting = false;
app.on("before-quit", (event) => {
  if (quitting || !tunnels) return;
  quitting = true;
  event.preventDefault();
  Promise.race([
    (async () => { museWindows.closeAll(); await tunnels.stopAll(); })(),
    new Promise((r) => setTimeout(r, 4000)),
  ]).finally(() => app.quit());
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});
