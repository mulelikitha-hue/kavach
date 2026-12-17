import { sha256Hex, classifyText } from "./triage.js";

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
const LOCK_KEY = "kavach_lock_v1";
const MAX_MB = 100;
let key = null, idleT = null, pending = null, lastResult = null, lastText = "", rec = null;

const toast = (m) => { const e = $("toast"); e.textContent = m; e.classList.remove("hidden"); clearTimeout(toast._t); toast._t = setTimeout(() => e.classList.add("hidden"), 2800); };
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const b64 = (buf) => { let s = ""; new Uint8Array(buf).forEach((b) => (s += String.fromCharCode(b))); return btoa(s); };
const unb64 = (t) => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
const size = (n) => (n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");

/* ---------- Locked folder (PIN + AES-GCM) ---------- */
const openDb = () => new Promise((res, rej) => {
  const r = indexedDB.open("kavach_locked", 1);
  r.onupgradeneeded = () => r.result.createObjectStore("items", { keyPath: "id" });
  r.onsuccess = () => res(r.result);
  r.onerror = () => rej(r.error);
});
async function dbDo(mode, fn) {
  const d = await openDb();
  return new Promise((res, rej) => {
    const t = d.transaction("items", mode);
    const rq = fn(t.objectStore("items"));
    t.oncomplete = () => res(rq && rq.result);
    t.onerror = () => rej(t.error);
  });
}
async function derive(pin, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 250000, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function seal(buf) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return { iv, ct: await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, buf) };
}
const unseal = (iv, ct) => crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);

async function unlockOrCreate() {
  const pin = $("pinInput").value.trim();
  if (pin.length < 4) return toast("PIN must have 4 or more numbers");
  const saved = JSON.parse(localStorage.getItem(LOCK_KEY) || "null");
  try {
    if (!saved) {
      if (pin !== $("pinInput2").value.trim()) return toast("Both PINs must match");
      const salt = crypto.getRandomValues(new Uint8Array(16));
      key = await derive(pin, salt);
      const s = await seal(enc.encode("KAVACH_OK"));
      localStorage.setItem(LOCK_KEY, JSON.stringify({ salt: b64(salt), iv: b64(s.iv), check: b64(s.ct) }));
    } else {
      const k = await derive(pin, unb64(saved.salt));
      try { await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(saved.iv) }, k, unb64(saved.check)); }
      catch { return toast("Wrong PIN"); }
      key = k;
    }
  } catch { return toast("Could not open. Please try again."); }
  $("pinInput").value = ""; $("pinInput2").value = "";
  bumpIdle(); await render();
  if (pending) { const p = pending; pending = null; await saveChat(p.text, p.source, true); }
}
function lock() { key = null; render(); }
function bumpIdle() { clearTimeout(idleT); if (key) idleT = setTimeout(lock, 120000); }
document.addEventListener("visibilitychange", () => { if (document.hidden && key) lock(); });
["click", "touchstart", "keydown"].forEach((ev) => document.addEventListener(ev, bumpIdle, { passive: true }));

/* ---------- Save items ---------- */
async function save(kind, name, mime, buf, extra = {}) {
  if (!key) throw new Error("locked");
  const hash = await sha256Hex(buf);
  const { iv, ct } = await seal(buf);
  const it = { id: Date.now() + "-" + Math.random().toString(36).slice(2, 7), kind, name, mime, size: buf.byteLength, time: new Date().toISOString(), hash, iv, ct, ...extra };
  await dbDo("readwrite", (s) => s.put(it));
  await render();
  return it;
}
async function saveChat(text, source, auto) {
  await save("chat", (auto ? "Auto-saved chat · " : "Chat · ") + source, "text/plain", enc.encode(text), { auto: !!auto });
  if (window.kavachCapture) await window.kavachCapture(source, text);
  toast("Chat saved in locked folder ✔");
}

/* ---------- Danger check ---------- */
const STEPS = {
  danger: ["Go to a safe place where other people are.", "Call 112 now. Safety is first.", "Do not reply to the person.", "Tell one person you trust.", "Keep the saved proof. Do not delete it."],
  money: ["Do not send money. Do not reply.", "Do not delete the chat. Proof is saved in the locked folder.", "If money was sent, call 1930 in the first hour.", "Report at cybercrime.gov.in. Save the number you get.", "After you report, block the person."],
  other: ["Do not fight or reply.", "Keep the chat and photos as proof.", "Tell a parent, friend or teacher you trust.", "Report at cybercrime.gov.in (women: 181, children: 1098).", "After you report, block the person."],
};
const stepKey = (r) => (r.immediateDanger ? "danger" : ["sextortion", "impersonation", "financial_fraud"].includes(r.category) ? "money" : "other");
const guideBranch = (r) => (r.immediateDanger ? "danger" : r.category === "sextortion" ? "sextortion" : "harassment");

async function checkChat(text, source) {
  text = text.trim();
  if (!text) return toast("Paste the chat first");
  const r = classifyText(text);
  lastResult = r; lastText = text;
  const risky = r.severity !== "low";
  const box = $("dangerBox");
  box.classList.remove("hidden");
  if (!risky) {
    box.innerHTML = `<div class="card-title"><span>No strong danger found</span><span class="badge ok">Safe?</span></div>
      <p class="card-desc">Kavach did not see clear danger words. If you still feel unsafe, trust your feeling and save it.</p>
      <div class="btn-row"><button id="gSaveAnyway" class="btn sm">Save in locked folder</button></div>`;
    $("gSaveAnyway").onclick = () => doSave(text, source, false);
    return;
  }
  box.innerHTML = `<div class="card-title"><span>⚠️ This chat looks risky</span><span class="badge high">${esc(r.label)}</span></div>
    <ul class="reason-list">${r.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
    <p id="gSaveState" class="small-note">Saving the chat in your locked folder…</p>`;
  await doSave(text, source, true);
  askConsent(source);
}
async function doSave(text, source, auto) {
  if (!key) { pending = { text, source }; $("gSaveState") && ($("gSaveState").textContent = "Open the locked folder below with your PIN. Kavach will save the chat right after."); toast("Open locked folder to save"); $("lockedCard").scrollIntoView({ behavior: "smooth" }); return; }
  await saveChat(text, source, auto);
  $("gSaveState") && ($("gSaveState").textContent = "✔ Chat is saved in your locked folder.");
}
function askConsent(source) {
  const c = $("consentBox");
  c.classList.remove("hidden");
  c.innerHTML = `<div class="card-title"><span>Who should do the next steps?</span></div>
    <p class="card-desc">You decide. Kavach will do nothing until you choose.</p>
    <div class="btn-row">
      <button id="gAuto" class="btn">Kavach does it for me</button>
      <button id="gSelf" class="btn secondary">I will do it myself</button>
    </div>
    <p class="small-note">Phone rule: Kavach cannot call or send an SMS alone. It gets everything ready, then you only tap Call or Send.</p>`;
  $("gAuto").onclick = () => runAuto(source);
  $("gSelf").onclick = runSelf;
}
function runSelf() {
  const s = STEPS[stepKey(lastResult)];
  $("consentBox").innerHTML = `<div class="card-title"><span>Your steps (do one by one)</span></div>` +
    s.map((t, i) => `<label class="step-line"><input type="checkbox" /> <span>${i + 1}. ${esc(t)}</span></label>`).join("") +
    `<div class="btn-row"><button id="gGuide" class="btn secondary sm">Open full guide</button></div>`;
  $("gGuide").onclick = openGuide;
}
function openGuide() {
  const sel = $("guideBranch"); if (sel) { sel.value = guideBranch(lastResult); sel.dispatchEvent(new Event("change")); }
  document.querySelector('[data-tab="guide"]').click();
}
async function runAuto(source) {
  const r = lastResult, done = [];
  done.push("Chat is in your locked folder");
  done.push("Added to your case packet");
  try { const d = $("complaintDraft").textContent; if (d) { await navigator.clipboard.writeText(d); done.push("Complaint letter is copied"); } } catch {}
  const st = JSON.parse(localStorage.getItem("kavach_vault_v1") || "{}");
  const phone = (st.trustedPhone || "").trim();
  const msg = encodeURIComponent("I need help. Please call me now. I am keeping proof of what is happening.");
  const calls = [];
  if (r.immediateDanger) calls.push(`<a class="btn danger" href="tel:112">📞 Call 112 now</a>`);
  if (r.paymentInvolved || stepKey(r) === "money") calls.push(`<a class="btn danger sm" href="tel:1930">📞 Call 1930 (money)</a>`);
  calls.push(phone ? `<a class="btn secondary sm" href="sms:${esc(phone)}?body=${msg}">💬 Send alert to ${esc(st.trustedName || "trusted person")}</a>` : `<span class="small-note">Add a trusted person in the Vault tab to send an alert.</span>`);
  $("consentBox").innerHTML = `<div class="card-title"><span>Done by Kavach</span></div>
    <ul class="reason-list">${done.map((d) => `<li>✔ ${esc(d)}</li>`).join("")}</ul>
    <p class="card-desc"><b>Now you tap:</b></p>
    <div class="btn-row">${calls.join("")}</div>
    <div class="btn-row"><button id="gGuide" class="btn secondary sm">Open full guide</button></div>`;
  $("gGuide").onclick = openGuide;
}

/* ---------- Photos, videos, voice ---------- */
async function addFile(file, forceKind) {
  if (!file) return;
  if (file.size > MAX_MB * 1048576) return toast(`File is too big (max ${MAX_MB} MB)`);
  const kind = forceKind || (file.type.startsWith("image/") ? "image" : file.type.startsWith("video/") ? "video" : file.type.startsWith("audio/") ? "audio" : "file");
  if (!key) return toast("Open the locked folder first");
  const buf = await file.arrayBuffer();
  await save(kind, file.name || kind, file.type || "application/octet-stream", buf);
  const nice = { image: "Photo", video: "Video", audio: "Voice / call recording", file: "File" }[kind];
  $("mediaNote").textContent = `Found: ${nice} (${size(file.size)}). Saved in locked folder ✔`;
}
async function toggleMic() {
  if (!key) return toast("Open the locked folder first");
  const b = $("btnMic");
  if (rec) { rec.stop(); return; }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const chunks = []; rec = new MediaRecorder(stream);
    rec.ondataavailable = (e) => chunks.push(e.data);
    rec.onstop = async () => {
      stream.getTracks().forEach((t) => t.stop()); rec = null; b.textContent = "🎙 Record voice";
      const blob = new Blob(chunks, { type: chunks[0]?.type || "audio/webm" });
      await addFile(new File([blob], "Voice " + new Date().toLocaleString(), { type: blob.type }), "audio");
    };
    rec.start(); b.textContent = "⏹ Stop recording"; toast("Recording… the mic is on");
  } catch { rec = null; toast("Mic is not allowed. Give mic permission to Kavach."); }
}

/* ---------- Screen ---------- */
async function render() {
  const has = !!localStorage.getItem(LOCK_KEY);
  $("lockView").classList.toggle("hidden", !!key);
  $("openView").classList.toggle("hidden", !key);
  $("pinInput2").classList.toggle("hidden", has);
  $("btnUnlock").textContent = has ? "Open locked folder" : "Make PIN & lock";
  $("lockHelp").textContent = has ? "Enter your PIN." : "Make a PIN. If you forget it, no one can get your proof back.";
  if (!key) return;
  const items = (await dbDo("readonly", (s) => s.getAll())) || [];
  items.sort((a, b) => b.time.localeCompare(a.time));
  const ico = { chat: "💬", image: "🖼️", video: "🎞️", audio: "🎙️", file: "📎" };
  $("lockedCount").textContent = items.length;
  $("lockedList").innerHTML = items.length ? items.map((i) => `<div class="item-row"><div><div>${ico[i.kind] || "📎"} ${esc(i.name)}</div><div class="small-note" style="margin:2px 0 0">${new Date(i.time).toLocaleString()} · ${size(i.size)} · ${i.hash.slice(0, 10)}…</div></div>
    <div class="btn-row" style="margin:0"><button class="btn secondary sm" data-v="${i.id}">Open</button><button class="btn secondary sm" data-d="${i.id}">Delete</button></div></div>`).join("") : `<p class="small-note">Nothing saved yet.</p>`;
  $("lockedList").querySelectorAll("[data-v]").forEach((b) => (b.onclick = () => view(b.dataset.v)));
  $("lockedList").querySelectorAll("[data-d]").forEach((b) => (b.onclick = async () => { if (confirm("Delete this proof for ever?")) { await dbDo("readwrite", (s) => s.delete(b.dataset.d)); render(); } }));
}
async function view(id) {
  const it = await dbDo("readonly", (s) => s.get(id));
  const buf = await unseal(it.iv, it.ct);
  const v = $("viewBox"); let url = null;
  let inner = "";
  if (it.kind === "chat") inner = `<pre class="draft">${esc(dec.decode(buf))}</pre>`;
  else { url = URL.createObjectURL(new Blob([buf], { type: it.mime })); inner = it.kind === "image" ? `<img src="${url}" style="max-width:100%">` : it.kind === "video" ? `<video src="${url}" controls style="max-width:100%"></video>` : it.kind === "audio" ? `<audio src="${url}" controls></audio>` : `<p class="small-note">This file type cannot be shown here.</p>`; }
  v.innerHTML = `<div class="modal-in"><div class="card-title"><span>${esc(it.name)}</span><button id="vClose" class="btn sm secondary">Close</button></div>${inner}<p class="small-note">SHA-256: ${it.hash}</p></div>`;
  v.classList.remove("hidden");
  $("vClose").onclick = () => { v.classList.add("hidden"); v.innerHTML = ""; if (url) URL.revokeObjectURL(url); };
}

export function initGuard() {
  $("btnUnlock").onclick = unlockOrCreate;
  $("btnLockNow").onclick = lock;
  $("btnCheckChat").onclick = () => checkChat($("chatPaste").value, $("chatSource").value);
  $("chatFile").onchange = async (e) => { const f = e.target.files[0]; if (f) { $("chatPaste").value = await f.text(); checkChat($("chatPaste").value, $("chatSource").value); } e.target.value = ""; };
  ["fPhoto", "fVideo", "fAudio"].forEach((id) => ($(id).onchange = async (e) => { try { await addFile(e.target.files[0]); } catch { toast("Could not save. Try again."); } e.target.value = ""; }));
  $("btnMic").onclick = toggleMic;
  render();
}
