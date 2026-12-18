"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { encodeSecret, decodeSecret, partitionNameFor } = require("../shared/logic");

/**
 * Penyimpanan JSON tunggal. Rahasia (kata sandi SSH, passphrase kunci)
 * hanya pernah ditulis dalam bentuk terenkripsi safeStorage.
 */
class Store {
  constructor(dir, encryptor) {
    this.dir = dir;
    this.file = path.join(dir, "museku-desktop.json");
    this.encryptor = encryptor;
    this.data = this.load();
  }

  defaults() {
    return {
      version: 1,
      profiles: [],
      accounts: [],
      settings: { directMode: false, maxWindows: 4, idleMinutes: 10 },
    };
  }

  load() {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, "utf8"));
      const base = this.defaults();
      return {
        ...base, ...raw,
        profiles: Array.isArray(raw.profiles) ? raw.profiles : [],
        accounts: Array.isArray(raw.accounts) ? raw.accounts : [],
        settings: { ...base.settings, ...(raw.settings || {}) },
      };
    } catch { return this.defaults(); }
  }

  save() {
    fs.mkdirSync(this.dir, { recursive: true });
    const tmp = this.file + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), "utf8");
    fs.renameSync(tmp, this.file);
  }

  // ---- profil VPS ----
  listProfiles() { return this.data.profiles; }
  findProfile(id) { return this.data.profiles.find((p) => p.id === id) || null; }

  upsertProfile(input) {
    const now = new Date().toISOString();
    const existing = input.id ? this.findProfile(input.id) : null;
    const profile = existing || { id: crypto.randomUUID(), createdAt: now, hostKeyPin: "", sshPasswordEnc: "", keyPassphraseEnc: "" };
    profile.name = String(input.name || "Profil VPS").slice(0, 80);
    profile.host = String(input.host || "").trim().slice(0, 255);
    profile.sshPort = Math.min(65535, Math.max(1, Number(input.sshPort) || 22));
    profile.sshUser = String(input.sshUser || "root").trim().slice(0, 64);
    profile.auth = input.auth === "privateKey" ? "privateKey" : "password";
    profile.privateKeyPath = String(input.privateKeyPath || "").trim().slice(0, 1024);
    profile.updatedAt = now;
    // Kata sandi kosong = pertahankan yang tersimpan; clearPassword eksplisit untuk menghapus.
    if (input.clearPassword) profile.sshPasswordEnc = "";
    else if (input.sshPassword) profile.sshPasswordEnc = encodeSecret(input.sshPassword, this.encryptor);
    if (input.clearPassphrase) profile.keyPassphraseEnc = "";
    else if (input.keyPassphrase) profile.keyPassphraseEnc = encodeSecret(input.keyPassphrase, this.encryptor);
    if (!existing) this.data.profiles.push(profile);
    this.save();
    return profile;
  }

  deleteProfile(id) {
    this.data.profiles = this.data.profiles.filter((p) => p.id !== id);
    for (const acc of this.data.accounts) if (acc.vpsProfileId === id) acc.vpsProfileId = null;
    this.save();
  }

  setHostKeyPin(id, fingerprint) {
    const p = this.findProfile(id);
    if (!p) return;
    p.hostKeyPin = fingerprint;
    this.save();
  }

  clearHostKeyPin(id) { this.setHostKeyPin(id, ""); }

  secretsFor(profile) {
    return {
      sshPassword: decodeSecret(profile.sshPasswordEnc, this.encryptor),
      keyPassphrase: decodeSecret(profile.keyPassphraseEnc, this.encryptor),
    };
  }

  // ---- akun ----
  listAccounts() { return this.data.accounts; }
  findAccount(id) { return this.data.accounts.find((a) => a.id === id) || null; }

  createAccount(label) {
    const id = crypto.randomUUID();
    const account = {
      id,
      label: String(label || `Akun ${this.data.accounts.length + 1}`).slice(0, 80),
      email: "", notes: "", vpsProfileId: null,
      partition: "persist:" + partitionNameFor(id),
      createdAt: new Date().toISOString(),
    };
    this.data.accounts.push(account);
    this.save();
    return account;
  }

  updateAccount(id, patch) {
    const acc = this.findAccount(id);
    if (!acc) return null;
    if (patch.label !== undefined) acc.label = String(patch.label).slice(0, 80);
    if (patch.email !== undefined) acc.email = String(patch.email).slice(0, 120);
    if (patch.notes !== undefined) acc.notes = String(patch.notes).slice(0, 500);
    if (patch.vpsProfileId !== undefined) {
      acc.vpsProfileId = patch.vpsProfileId && this.findProfile(patch.vpsProfileId) ? patch.vpsProfileId : null;
    }
    this.save();
    return acc;
  }

  deleteAccount(id) {
    const acc = this.findAccount(id);
    this.data.accounts = this.data.accounts.filter((a) => a.id !== id);
    this.save();
    return acc;
  }

  // ---- pengaturan ----
  settings() { return this.data.settings; }
  updateSettings(patch) {
    const s = this.data.settings;
    if (patch.directMode !== undefined) s.directMode = !!patch.directMode;
    if (patch.maxWindows !== undefined) s.maxWindows = Math.min(12, Math.max(1, Number(patch.maxWindows) || 4));
    if (patch.idleMinutes !== undefined) s.idleMinutes = Math.min(240, Math.max(0, Number(patch.idleMinutes) || 0));
    this.save();
    return s;
  }

  /** Bentuk aman untuk renderer: tanpa rahasia, hanya penanda keberadaannya. */
  publicState(tunnels, openAccountIds) {
    return {
      profiles: this.data.profiles.map((p) => ({
        id: p.id, name: p.name, host: p.host, sshPort: p.sshPort, sshUser: p.sshUser,
        auth: p.auth, privateKeyPath: p.privateKeyPath,
        hasPassword: !!p.sshPasswordEnc, hasPassphrase: !!p.keyPassphraseEnc,
        hostKeyPin: p.hostKeyPin || "",
        tunnel: tunnels[p.id] || { status: "off", port: null, error: "" },
      })),
      accounts: this.data.accounts.map((a) => ({ ...a, windowOpen: openAccountIds.includes(a.id) })),
      settings: { ...this.data.settings },
      encryptionAvailable: !!this.encryptor.available,
    };
  }
}

module.exports = { Store };
