"use strict";
const { BrowserWindow, Menu, shell } = require("electron");
const { isAllowedHttpsUrl, isSafeExternalUrl } = require("../shared/logic");

const WEB_PREFS = {
  contextIsolation: true,
  nodeIntegration: false,
  sandbox: true,
  webSecurity: true,
  allowRunningInsecureContent: false,
};

function attachContextMenu(wc) {
  wc.on("context-menu", (_event, params) => {
    const items = [];
    if (params.editFlags.canCut) items.push({ role: "cut", label: "Potong" });
    if (params.editFlags.canCopy) items.push({ role: "copy", label: "Salin" });
    if (params.editFlags.canPaste) items.push({ role: "paste", label: "Tempel" });
    if (params.editFlags.canSelectAll) items.push({ role: "selectAll", label: "Pilih semua" });
    // Tautan luar hanya dibuka untuk http/https, tidak pernah skema khusus Windows.
    if (params.linkURL && isSafeExternalUrl(params.linkURL)) {
      if (items.length) items.push({ type: "separator" });
      items.push({ label: "Buka tautan di browser", click: () => shell.openExternal(params.linkURL) });
    }
    if (!items.length) return;
    const win = BrowserWindow.fromWebContents(wc);
    Menu.buildFromTemplate(items).popup({ window: win || undefined });
  });
}

function hardenSession(sess) {
  if (sess.__musekuHardened) return;
  sess.__musekuHardened = true;
  // Tolak semua izin kecuali tulis clipboard hasil aksi user.
  sess.setPermissionRequestHandler((_wc, permission, callback) => {
    callback(permission === "clipboard-sanitized-write");
  });
  sess.setPermissionCheckHandler((_wc, permission) => permission === "clipboard-sanitized-write");
}

function guardNavigation(wc, partition) {
  wc.on("will-navigate", (event, url) => {
    if (url.startsWith("about:")) return;
    if (!isAllowedHttpsUrl(url)) event.preventDefault();
  });
  wc.on("will-redirect", (event, url) => {
    if (!isAllowedHttpsUrl(url)) event.preventDefault();
  });
  // Popup: hanya domain allowlist yang boleh membuka jendela anak;
  // domain lain ditolak total (bukan dialihkan ke browser sistem).
  wc.setWindowOpenHandler(({ url }) => {
    if (url === "about:blank") {
      return {
        action: "allow",
        overrideBrowserWindowOptions: {
          width: 520, height: 780, autoHideMenuBar: true,
          webPreferences: { ...WEB_PREFS, partition },
        },
      };
    }
    if (!isAllowedHttpsUrl(url)) return { action: "deny" };
    return {
      action: "allow",
      overrideBrowserWindowOptions: {
        width: 520, height: 780, autoHideMenuBar: true,
        webPreferences: { ...WEB_PREFS, partition },
      },
    };
  });
  wc.on("did-create-window", (child) => {
    attachContextMenu(child.webContents);
    guardNavigation(child.webContents, partition);
  });
}

class MuseWindows {
  constructor({ store, tunnels, onChange }) {
    this.store = store;
    this.tunnels = tunnels;
    this.onChange = onChange || (() => {});
    this.windows = new Map(); // accountId -> BrowserWindow
    this.idleTimers = new Map();
  }

  openIds() { return [...this.windows.keys()]; }

  sessionFor(account) {
    const { session } = require("electron");
    return session.fromPartition(account.partition);
  }

  async open(account, url) {
    const settings = this.store.settings();
    const existing = this.windows.get(account.id);
    if (existing && !existing.isDestroyed()) {
      existing.focus();
      await this.applyNetwork(account, existing.webContents.session);
      await existing.loadURL(url);
      this.bumpIdle(account.id);
      return { ok: true, message: `${account.label} dimuat ulang.` };
    }
    if (this.windows.size >= settings.maxWindows) {
      return { ok: false, message: `Maks ${settings.maxWindows} jendela Muse bersamaan. Tutup yang lain atau naikkan batas di Pengaturan.` };
    }
    if (!isAllowedHttpsUrl(url)) return { ok: false, message: "URL tujuan tidak diizinkan." };

    const win = new BrowserWindow({
      width: 540, height: 800, minWidth: 380, minHeight: 520,
      title: `Muse — ${account.label}`,
      autoHideMenuBar: true,
      backgroundColor: "#10131c",
      webPreferences: { ...WEB_PREFS, partition: account.partition, autoplayPolicy: "user-gesture-required" },
    });
    const sess = win.webContents.session;
    hardenSession(sess);
    try {
      await this.applyNetwork(account, sess);
    } catch (err) {
      win.close();
      return { ok: false, message: String(err.message || err) };
    }
    attachContextMenu(win.webContents);
    guardNavigation(win.webContents, account.partition);
    this.windows.set(account.id, win);
    win.on("closed", () => {
      this.windows.delete(account.id);
      this.clearIdle(account.id);
      this.onChange();
    });
    for (const ev of ["focus", "show"]) win.on(ev, () => this.bumpIdle(account.id));
    win.webContents.on("before-input-event", () => this.bumpIdle(account.id));
    win.webContents.on("did-navigate-in-page", () => this.bumpIdle(account.id));
    this.bumpIdle(account.id);
    this.onChange();
    try {
      await win.loadURL(url);
      return { ok: true, message: `${account.label} dibuka.` };
    } catch (err) {
      if (!win.isDestroyed()) win.close();
      return { ok: false, message: `${account.label}: ${String(err.message || err)}` };
    }
  }

  /**
   * Jaringan sesi akun: wajib lewat tunnel profilnya.
   * Mode langsung hanya bila user menyalakannya secara eksplisit.
   */
  async applyNetwork(account, sess) {
    const settings = this.store.settings();
    const profileId = account.vpsProfileId;
    if (profileId && this.tunnels.isRunning(profileId)) {
      const port = this.tunnels.portFor(profileId);
      await sess.setProxy({ mode: "fixed_servers", proxyRules: `socks5://127.0.0.1:${port}`, proxyBypassRules: "<-loopback>" });
      if (sess.closeAllConnections) sess.closeAllConnections();
      return;
    }
    if (settings.directMode) {
      await sess.setProxy({ mode: "direct" });
      if (sess.closeAllConnections) sess.closeAllConnections();
      return;
    }
    if (!profileId) throw new Error("Akun ini belum ditugaskan profil VPS. Tugaskan dulu, atau nyalakan Mode langsung di Pengaturan.");
    throw new Error("Tunnel profil akun ini belum jalan. Nyalakan tunnel dulu — Muse tidak dibuka dari IP PC.");
  }

  /** Boleh membuka Muse? Dipakai main untuk memblokir sebelum membuat jendela. */
  canOpen(account) {
    const settings = this.store.settings();
    if (account.vpsProfileId && this.tunnels.isRunning(account.vpsProfileId)) return { ok: true };
    if (settings.directMode) return { ok: true, direct: true };
    if (!account.vpsProfileId) return { ok: false, message: "Akun belum ditugaskan profil VPS. Tugaskan profil, nyalakan tunnel-nya, lalu buka Muse." };
    return { ok: false, message: "Tunnel profil akun ini mati. Nyalakan tunnel dulu — membuka Muse dari IP PC diblokir." };
  }

  bumpIdle(accountId) {
    this.clearIdle(accountId);
    const minutes = this.store.settings().idleMinutes;
    if (!minutes) return;
    const timer = setTimeout(() => this.close(accountId), minutes * 60 * 1000);
    this.idleTimers.set(accountId, timer);
  }

  clearIdle(accountId) {
    const t = this.idleTimers.get(accountId);
    if (t) clearTimeout(t);
    this.idleTimers.delete(accountId);
  }

  close(accountId) {
    const win = this.windows.get(accountId);
    this.windows.delete(accountId);
    this.clearIdle(accountId);
    if (win && !win.isDestroyed()) win.close();
    this.onChange();
  }

  closeAll() { for (const id of [...this.windows.keys()]) this.close(id); }

  closeForProfile(profileId) {
    for (const acc of this.store.listAccounts()) {
      if (acc.vpsProfileId === profileId) this.close(acc.id);
    }
  }
}

module.exports = { MuseWindows, WEB_PREFS, attachContextMenu };
