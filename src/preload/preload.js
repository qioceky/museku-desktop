"use strict";
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("museku", {
  getState: () => ipcRenderer.invoke("app:getState"),
  onState: (callback) => {
    const listener = (_event, state) => callback(state);
    ipcRenderer.on("state:changed", listener);
    return () => ipcRenderer.removeListener("state:changed", listener);
  },
  saveProfile: (profile) => ipcRenderer.invoke("profile:save", profile),
  deleteProfile: (id) => ipcRenderer.invoke("profile:delete", id),
  clearPin: (id) => ipcRenderer.invoke("profile:clearPin", id),
  pickKey: () => ipcRenderer.invoke("profile:pickKey"),
  startTunnel: (id) => ipcRenderer.invoke("tunnel:start", id),
  stopTunnel: (id) => ipcRenderer.invoke("tunnel:stop", id),
  createAccount: (label) => ipcRenderer.invoke("account:create", label),
  updateAccount: (id, patch) => ipcRenderer.invoke("account:update", id, patch),
  deleteAccount: (id) => ipcRenderer.invoke("account:delete", id),
  resetSession: (id) => ipcRenderer.invoke("account:resetSession", id),
  openAccount: (id, mode) => ipcRenderer.invoke("account:open", id, mode),
  egress: (id) => ipcRenderer.invoke("account:egress", id),
  cleanCache: () => ipcRenderer.invoke("app:cleanCache"),
  closeAllMuse: () => ipcRenderer.invoke("app:closeAllMuse"),
  updateSettings: (patch) => ipcRenderer.invoke("settings:update", patch),
});
