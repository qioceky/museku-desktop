"use strict";
const $ = (sel) => document.querySelector(sel);
let state = { profiles: [], accounts: [], settings: { directMode: false, maxWindows: 4, idleMinutes: 10 } };
let selectedProfileId = null;

function notice(message, kind) {
  const box = $("#notice");
  if (!message) { box.hidden = true; return; }
  box.hidden = false;
  box.textContent = message;
  box.className = "notice" + (kind ? " " + kind : "");
}

function report(result) {
  if (!result) return;
  notice(result.message || "", result.ok ? "ok" : "error");
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(label, className, onClick) {
  const btn = el("button", "btn btn-small " + (className || ""), label);
  btn.type = "button";
  btn.addEventListener("click", onClick);
  return btn;
}

async function act(promise) {
  try { report(await promise); } catch (err) { notice(String(err.message || err), "error"); }
  await refresh();
}

function tunnelLabel(tunnel) {
  if (tunnel.status === "on") return [`Aktif · 127.0.0.1:${tunnel.port}`, "on"];
  if (tunnel.status === "starting") return ["Menghubungkan…", "starting"];
  if (tunnel.status === "error") return ["Gagal", "error"];
  return ["Mati", "off"];
}

function renderProfiles() {
  const list = $("#profileList");
  list.textContent = "";
  $("#profileEmpty").hidden = state.profiles.length > 0;
  for (const profile of state.profiles) {
    const card = el("article", "card" + (profile.id === selectedProfileId ? " selected" : ""));
    const head = el("div", "card-head");
    const left = el("div");
    left.append(el("div", "card-title", profile.name));
    left.append(el("div", "card-sub", `${profile.sshUser}@${profile.host || "—"}:${profile.sshPort} · ${profile.auth === "privateKey" ? "private key" : "kata sandi"}`));
    if (profile.tunnel.error) left.append(el("div", "card-sub", profile.tunnel.error));
    const [label, cls] = tunnelLabel(profile.tunnel);
    head.append(left, el("span", "status " + cls, label));
    card.append(head);
    const actions = el("div", "card-actions");
    if (profile.tunnel.status === "on" || profile.tunnel.status === "starting") {
      actions.append(button("Matikan tunnel", "", () => act(window.museku.stopTunnel(profile.id))));
    } else {
      actions.append(button("Nyalakan tunnel", "btn-primary", () => act(window.museku.startTunnel(profile.id))));
    }
    actions.append(button("Ubah", "btn-ghost", () => fillProfileForm(profile)));
    card.append(actions);
    list.append(card);
  }
}

function renderAccounts() {
  const list = $("#accountList");
  list.textContent = "";
  $("#accountEmpty").hidden = state.accounts.length > 0;
  for (const account of state.accounts) {
    const card = el("article", "card");
    const head = el("div", "card-head");
    const left = el("div");
    left.append(el("div", "card-title", account.label));
    const profile = state.profiles.find((p) => p.id === account.vpsProfileId);
    const tunnelOn = profile && profile.tunnel.status === "on";
    left.append(el("div", "card-sub",
      (account.email || "email belum diisi") + " · " +
      (profile ? `lewat ${profile.name}${tunnelOn ? "" : " (tunnel mati)"}` : "belum ada profil VPS")));
    head.append(left, el("span", "status " + (account.windowOpen ? "on" : "off"), account.windowOpen ? "Jendela terbuka" : "Tertutup"));
    card.append(head);

    const assignRow = el("div", "row");
    assignRow.style.marginTop = "12px";
    const labelInput = document.createElement("input");
    labelInput.value = account.label; labelInput.placeholder = "Nama akun"; labelInput.className = "grow";
    const emailInput = document.createElement("input");
    emailInput.value = account.email || ""; emailInput.placeholder = "Email"; emailInput.className = "grow";
    const select = document.createElement("select");
    select.className = "grow";
    const none = document.createElement("option");
    none.value = ""; none.textContent = "Tanpa profil VPS";
    select.append(none);
    for (const p of state.profiles) {
      const opt = document.createElement("option");
      opt.value = p.id; opt.textContent = p.name;
      if (p.id === account.vpsProfileId) opt.selected = true;
      select.append(opt);
    }
    assignRow.append(labelInput, emailInput, select);
    card.append(assignRow);

    const actions = el("div", "card-actions");
    actions.append(
      button("Buka Muse", "btn-primary", () => act(window.museku.openAccount(account.id, "home"))),
      button("Buka daftar", "", () => act(window.museku.openAccount(account.id, "join"))),
      button("Bukti egress", "", async () => {
        notice("Mengukur IP langsung, tunnel, dan sesi akun…");
        const result = await window.museku.egress(account.id);
        report(result);
        if (result.ok && result.proof) showEgress(account, result.proof);
        await refresh();
      }),
      button("Simpan akun", "btn-ghost", () => act(window.museku.updateAccount(account.id, {
        label: labelInput.value, email: emailInput.value, vpsProfileId: select.value || null,
      }))),
      button("Reset sesi", "btn-ghost", () => {
        if (confirm(`Reset sesi ${account.label}? Login Muse akun ini akan terhapus.`)) act(window.museku.resetSession(account.id));
      }),
      button("Hapus akun", "btn-danger-ghost", () => {
        if (confirm(`Hapus akun ${account.label} beserta sesi loginnya?`)) act(window.museku.deleteAccount(account.id));
      }),
    );
    card.append(actions);
    list.append(card);
  }
}

function showEgress(account, proof) {
  const box = $("#egressBox");
  box.hidden = false;
  $("#egressTitle").textContent = `Bukti egress — ${account.label}: ${proof.title}`;
  const rows = $("#egressRows");
  rows.textContent = "";
  const entries = [
    ["IP PC langsung", proof.directIp],
    ["IP via tunnel SOCKS", proof.socksIp],
    ["IP sesi jendela Muse", proof.sessionIp],
    ["Negara keluar", proof.geo ? `${proof.geo.country} (${proof.geo.countryCode})` : "—"],
    ["Penyedia", proof.geo && proof.geo.isp ? proof.geo.isp : "—"],
    ["Putusan", proof.status.toUpperCase()],
  ];
  for (const [k, v] of entries) {
    rows.append(el("dt", "", k), el("dd", "", String(v)));
  }
}

function fillProfileForm(profile) {
  selectedProfileId = profile ? profile.id : null;
  $("#profileFormTitle").textContent = profile ? `Ubah profil — ${profile.name}` : "Profil baru";
  $("#pfId").value = profile ? profile.id : "";
  $("#pfName").value = profile ? profile.name : "";
  $("#pfHost").value = profile ? profile.host : "";
  $("#pfPort").value = profile ? profile.sshPort : 22;
  $("#pfUser").value = profile ? profile.sshUser : "root";
  $("#pfAuth").value = profile ? profile.auth : "password";
  $("#pfPassword").value = "";
  $("#pfPassphrase").value = "";
  $("#pfKeyPath").value = profile ? profile.privateKeyPath : "";
  $("#pfPasswordHint").textContent = profile && profile.hasPassword
    ? "Kata sandi tersimpan terenkripsi. Kosongkan bila tidak diubah."
    : "Tersimpan terenkripsi DPAPI Windows, tidak pernah plaintext.";
  $("#pfPinInfo").textContent = profile && profile.hostKeyPin
    ? `Pin host key: ${profile.hostKeyPin}`
    : "Pin host key belum ada; akan diminta konfirmasi saat tunnel pertama kali dinyalakan.";
  $("#btnDeleteProfile").hidden = !profile;
  $("#btnClearPin").hidden = !(profile && profile.hostKeyPin);
  syncAuthFields();
  renderProfiles();
}

function syncAuthFields() {
  const key = $("#pfAuth").value === "privateKey";
  $("#pfPasswordWrap").hidden = key;
  $("#pfKeyWrap").hidden = !key;
}

function render() {
  $("#directBadge").hidden = !state.settings.directMode;
  $("#setMaxWindows").value = state.settings.maxWindows;
  $("#setIdle").value = state.settings.idleMinutes;
  $("#setDirect").checked = !!state.settings.directMode;
  renderProfiles();
  renderAccounts();
}

async function refresh() {
  state = await window.museku.getState();
  render();
}

$("#pfAuth").addEventListener("change", syncAuthFields);
$("#btnNewProfile").addEventListener("click", () => fillProfileForm(null));
$("#btnPickKey").addEventListener("click", async () => {
  const result = await window.museku.pickKey();
  if (result.ok) $("#pfKeyPath").value = result.path;
});
$("#profileForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const result = await window.museku.saveProfile({
    id: $("#pfId").value || null,
    name: $("#pfName").value,
    host: $("#pfHost").value,
    sshPort: Number($("#pfPort").value) || 22,
    sshUser: $("#pfUser").value,
    auth: $("#pfAuth").value,
    sshPassword: $("#pfPassword").value,
    privateKeyPath: $("#pfKeyPath").value,
    keyPassphrase: $("#pfPassphrase").value,
  });
  report(result);
  $("#pfPassword").value = "";
  $("#pfPassphrase").value = "";
  await refresh();
  if (result.ok && result.id) {
    const saved = state.profiles.find((p) => p.id === result.id);
    if (saved) fillProfileForm(saved);
  }
});
$("#btnDeleteProfile").addEventListener("click", () => {
  const id = $("#pfId").value;
  if (id && confirm("Hapus profil VPS ini? Akun yang memakainya menjadi tanpa profil.")) {
    act(window.museku.deleteProfile(id)).then(() => fillProfileForm(null));
  }
});
$("#btnClearPin").addEventListener("click", () => {
  const id = $("#pfId").value;
  if (id && confirm("Hapus pin host key? Hanya lakukan bila host key VPS memang sah berubah.")) {
    act(window.museku.clearPin(id));
  }
});
$("#btnNewAccount").addEventListener("click", async () => {
  const label = prompt("Nama akun Muse baru:", `Akun ${state.accounts.length + 1}`);
  if (label === null) return;
  await act(window.museku.createAccount(label));
});
$("#btnCleanCache").addEventListener("click", () => act(window.museku.cleanCache()));
$("#btnCloseAll").addEventListener("click", () => act(window.museku.closeAllMuse()));
$("#settingsForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  if ($("#setDirect").checked && !state.settings.directMode) {
    if (!confirm("Mode langsung membuat Muse melihat IP PC Anda. Yakin menyalakan?")) {
      $("#setDirect").checked = false;
      return;
    }
  }
  await act(window.museku.updateSettings({
    maxWindows: Number($("#setMaxWindows").value) || 4,
    idleMinutes: Number($("#setIdle").value) || 0,
    directMode: $("#setDirect").checked,
  }));
});

window.museku.onState((next) => { state = next; render(); });
fillProfileForm(null);
refresh().catch((err) => notice(String(err.message || err), "error"));
