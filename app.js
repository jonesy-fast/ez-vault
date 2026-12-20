// ez-vault page: unlock, new vault, lock. Classic script; all crypto and file-format work is in vault-core.js (EzVault).
"use strict";

const $ = (sel) => document.querySelector(sel);
const IDLE_MS = 300000;
const MESSAGES = {
  "wrong-or-damaged": "Wrong passphrase, or the file is damaged.",
  "newer-format": "This vault needs a newer copy of the app.",
  "not-a-vault": "This isn't a vault file.",
};

// The open vault. handle/fileName/recentId survive lock so the unlock screen can offer the same file again.
// gen counts sessions: work started in one session never touches the next one's state.
const state = { handle: null, fileName: "", key: null, kdf: null, plain: null, base: null, seenModified: 0, canWrite: "showOpenFilePicker" in window, recentId: null, gen: 0 };

// ---- IndexedDB: database "ez-vault", stores "recents" ({ id, name, fileName, handle, used }) and "pending", keyed by recent id.
let dbPromise;
function db() {
  return (dbPromise ||= new Promise((resolve, reject) => {
    const r = indexedDB.open("ez-vault", 1);
    r.onupgradeneeded = () => { r.result.createObjectStore("recents"); r.result.createObjectStore("pending"); };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  }));
}
async function idbDo(store, mode, fn) {
  const tx = (await db()).transaction(store, mode);
  const req = fn(tx.objectStore(store));
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve(req.result);
    tx.onerror = tx.onabort = () => reject(tx.error);
  });
}
const idbGet = (store, k) => idbDo(store, "readonly", (s) => s.get(k));
const idbPut = (store, k, v) => idbDo(store, "readwrite", (s) => s.put(v, k));
const idbDel = (store, k) => idbDo(store, "readwrite", (s) => s.delete(k));
const idbAll = (store) => idbDo(store, "readonly", (s) => s.getAll());

// ---- Unlock screen
let recents = []; // newest first; a file picked with "Open another vault…" joins this list in memory, and IndexedDB once it unlocks
let sel = null;   // computers: a recents record; phone: { file }
let busy = false;

function say(text) { $("#msg").textContent = text; }
const norm = EzVault.normPass; // the same normalization the key derivation uses
// Builds an element; string children become text nodes, so vault data never reaches innerHTML.
function el(tag, props = {}, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
}
function errorText(err) { return err instanceof EzVault.VaultError ? MESSAGES[err.code] : err.message || String(err); }

function view(id) { for (const s of document.querySelectorAll("#unlock, #create, #vault-view")) s.hidden = s.id !== id; } // #create is gone on the phone

async function showUnlock() {
  view("unlock");
  if (state.canWrite) {
    $("#create-form").reset();
    $("#created").hidden = true;
    $("#create-btns").hidden = false;
    for (const i of $("#create-form").querySelectorAll("input")) i.readOnly = false;
    $("#new-pass").classList.remove("shown");
    $("#new-show").textContent = "Show";
  }
  $("#pass").value = "";
  $("#pass").focus();
  if (!state.canWrite) return;
  try { recents = (await idbAll("recents")).sort((a, b) => b.used - a.used); } catch (e) { /* no IndexedDB (private mode etc.): keep this session's list */ }
  if (!sel || !recents.includes(sel)) sel = recents.find((r) => r.id === state.recentId) || recents[0] || null;
  renderRecents();
}

function renderRecents() {
  $("#recents").replaceChildren(...recents.map((r) => {
    const b = document.createElement("button");
    b.type = "button";
    b.setAttribute("aria-pressed", String(r === sel));
    b.append(r.name);
    if (r.name !== r.fileName) b.append(" ", Object.assign(document.createElement("small"), { textContent: "· " + r.fileName }));
    b.onclick = () => { sel = r; say(""); renderRecents(); $("#pass").focus(); };
    return b;
  }));
}

async function openOther() {
  let handle;
  try {
    [handle] = await showOpenFilePicker({ types: [{ description: "ez-vault", accept: { "application/json": [".ezv"] } }] });
  } catch (e) {
    if (e.name !== "AbortError") say(e.message);
    return;
  }
  recents = recents.filter((r) => r.used); // only one not-yet-unlocked pick at a time
  sel = null;
  for (const r of recents) if (await r.handle.isSameEntry(handle)) sel = r;
  if (!sel) recents.unshift((sel = { id: crypto.randomUUID(), name: handle.name, fileName: handle.name, handle, used: 0 }));
  say("");
  renderRecents();
  $("#pass").focus();
}

async function unlock(ev) {
  ev.preventDefault();
  if (busy) return;
  if (!sel) return say("Choose a vault file first.");
  const btn = $("#unlock-btn");
  busy = btn.disabled = true;
  btn.textContent = queued ? "Saving your last change…" : "Unlocking…";
  say("");
  try {
    const handle = sel.handle;
    // Asked before any wait: browsers only show the prompt soon after a click.
    if (handle && (await handle.requestPermission({ mode: "readwrite" })) !== "granted") throw new Error("The browser wasn't allowed to open the file.");
    await saveQ; // a write queued at lock must land before this session reads the file or replaces state
    btn.textContent = "Unlocking…";
    const file = handle ? await handle.getFile() : sel.file;
    const { plain, key, kdf } = await EzVault.openVault(await file.text(), $("#pass").value);
    $("#pass").value = "";
    const changed = await opened(handle ? sel : null, file, plain, key, kdf);
    showVault();
    if (changed) notice("Your passphrase was changed before the vault locked. Make sure it's on your break-glass sheet.");
    restorePending();
  } catch (e) {
    say(errorText(e));
    $("#pass").select();
  } finally {
    busy = btn.disabled = false;
    btn.textContent = "Unlock";
  }
}

// Sets state for a freshly opened vault and records it in recents (with the vault's name, which lives inside the file).
// Returns true once if a passphrase change finished after the last lock (the flag is dropped from the record here).
async function opened(rec, file, plain, key, kdf) {
  Object.assign(state, {
    handle: rec ? rec.handle : null, fileName: file.name, key, kdf, plain,
    base: structuredClone(plain), seenModified: file.lastModified, recentId: rec ? rec.id : null, gen: state.gen + 1,
  });
  locked = conflicted = restoring = false;
  older = null;
  stashUnread = false;
  armIdle();
  if (!rec) return false;
  if (!recents.includes(rec)) recents.unshift(rec); // without IndexedDB this list is all the unlock screen has
  const changed = !!rec.passChanged;
  delete rec.passChanged;
  Object.assign(rec, { name: plain.name, used: Date.now() });
  try { await idbPut("recents", rec.id, { id: rec.id, name: rec.name, fileName: rec.fileName, handle: rec.handle, used: rec.used }); } catch (e) { /* no IndexedDB: vault still opens */ }
  return changed;
}

// ---- New vault (computers)
function startCreate() {
  view("create");
  $("#new-msg").textContent = "";
  $("#new-pass").value = EzVault.suggestPassphrase();
  $("#new-name").focus();
}

async function create(ev) {
  ev.preventDefault();
  if (busy) return;
  const sayNew = (t) => { $("#new-msg").textContent = t; };
  const name = $("#new-name").value.trim();
  const fname = name.replace(/[/\\:*?"<>|\x00-\x1f\x7f]/g, "-").trim() + ".ezv"; // characters no file system takes
  const pass = $("#new-pass").value;
  if (fname === ".ezv") return sayNew("Give the vault a name.");
  const check = EzVault.checkPassphrase(pass);
  if (!check.ok) return sayNew(check.reason);
  if (norm(pass) !== norm($("#new-pass2").value)) return sayNew("The two passphrases don't match.");
  // A folder, then the name: Chrome's save dialog empties an existing file on "Replace" before the page sees it.
  let dir;
  try {
    dir = await showDirectoryPicker({ id: "ez-vault", mode: "readwrite" });
  } catch (e) {
    if (e.name !== "AbortError") sayNew(e.message);
    return;
  }
  busy = $("#create-btn").disabled = true;
  sayNew("");
  try {
    await saveQ; // as in unlock(): never replace state under a queued write
    const plain = EzVault.emptyPlain(name);
    const { text, key, kdf } = await EzVault.createVault(plain, pass); // the slow part, before the folder is touched
    const taken = await dir.getFileHandle(fname).then(() => true, (e) => { if (e.name === "NotFoundError") return false; throw e; });
    if (taken) return sayNew(`A vault named ${fname} already exists in that folder. Choose another name.`);
    const handle = await dir.getFileHandle(fname, { create: true });
    try {
      await writeFile(handle, text);
    } catch (e) {
      await removeIfEmpty(dir, handle);
      throw e;
    }
    const rec = { id: crypto.randomUUID(), name, fileName: handle.name, handle, used: 0 };
    sel = rec;
    await opened(rec, await handle.getFile(), plain, key, kdf);
    for (const i of $("#create-form").querySelectorAll("input")) i.readOnly = true;
    $("#create-btns").hidden = true;
    $("#created").hidden = false;
    $("#created-ok").focus();
  } catch (e) {
    sayNew(e.message);
  } finally {
    busy = $("#create-btn").disabled = false;
  }
}

// Clears up after a failed first write. Anything with content stays.
async function removeIfEmpty(dir, handle) {
  try { if (!(await handle.getFile()).size) await dir.removeEntry(handle.name); } catch (e) { /* the write error is the one to show */ }
}

// ---- Vault screen
const detail = $("#detail"); // in layout B it moves under the selected row, so keep a reference
const HINT = $("#hint").textContent;
const DOTS = "••••••••••";
const SEARCHED = ["title", "username", "url", "tag", "notes"];
const label = (e) => e.title || "(untitled)";
const hint = (t) => { $("#hint").textContent = t; };
const btn = (text, onclick, className = "g") => el("button", { type: "button", className, textContent: text, onclick });
let current = null; // id of the selected entry
let matches = [];

function showVault() {
  if (state.canWrite) $("#create-form").reset();
  view("vault-view");
  $("#banner").hidden = $("#notice").hidden = true; // a conflict found by the flush at lock belongs to the stashed edits
  $("#vault-name").textContent = state.plain.name;
  $("#vault-file").textContent = "· " + state.fileName;
  $("#status").textContent = "";
  $("#search").value = "";
  hint(HINT);
  current = null;
  renderList();
  $("#search").focus();
}

// Title matches rank first, so Enter copies the entry the user is most likely typing; then A to Z.
function findMatches(q) {
  q = q.trim().toLowerCase();
  const rank = (e) => (!q || e.title.toLowerCase().startsWith(q) ? 0 : e.title.toLowerCase().includes(q) ? 1 : 2);
  return state.plain.entries
    .filter((e) => !q || SEARCHED.some((k) => String(e[k]).toLowerCase().includes(q)))
    .sort((a, b) => rank(a) - rank(b) || a.title.localeCompare(b.title, undefined, { sensitivity: "base" }));
}

function renderList() {
  matches = findMatches($("#search").value);
  const sel = matches.find((x) => x.id === current) || matches[0];
  current = sel ? sel.id : null;
  const n = state.plain.entries.length;
  $("#search").placeholder = `Search… (all ${n} ${n === 1 ? "entry" : "entries"})`;
  let selRow = null;
  $("#results").replaceChildren(...matches.map((x) => {
    const b = el("button", { type: "button", ariaPressed: String(x === sel), onclick: () => { current = x.id; renderList(); } }, label(x), " ", el("small", {}, x.tag));
    if (x === sel) selRow = b;
    return b;
  }));
  renderDetail(sel);
  if (document.body.dataset.layout === "B" && selRow) selRow.after(detail);
  else $("#vault").append(detail);
}

// Only non-empty fields. A url stays text: nothing in the vault navigates.
function renderDetail(e) {
  if (!e) return detail.replaceChildren(el("p", { className: "muted" }, state.plain.entries.length ? "No entries match." : "This vault is empty."));
  detail.replaceChildren(el("h3", {}, label(e), " ", el("small", { className: "muted" }, e.tag)));
  const row = (name, value, ...btns) => { if (value) detail.append(el("div", { className: "f" }, el("b", {}, name), value, ...btns)); };
  row("Username", e.username, btn("Copy", () => copySecret(e.username)));
  const s = el("span", { className: "mono" }, DOTS);
  const show = (ev) => { const on = ev.target.textContent === "Show"; s.textContent = on ? e.secret : DOTS; ev.target.textContent = on ? "Hide" : "Show"; };
  row("Secret", e.secret && s, btn("Show", show), btn("Copy", () => copySecret(e.secret)));
  row("Web address", e.url);
  row("Notes", e.notes && el("span", { className: "notes" }, e.notes));
  if (state.canWrite) detail.append(btn("Edit", () => openEdit(e)), " ", btn("Delete", () => removeEntry(e)));
}

function onSearchKey(ev) {
  if (ev.key !== "Enter") return;
  ev.preventDefault();
  const top = matches[0];
  if (!top) return;
  if (top.secret) copySecret(top.secret);
  else hint(label(top) + " has no secret to copy.");
}

function setLayout() {
  let pick = null;
  try { pick = localStorage.getItem("ez-layout"); } catch (e) { /* storage blocked: the width decides */ }
  const l = pick === "A" || pick === "B" ? pick : innerWidth > 760 && state.canWrite ? "A" : "B";
  $("#layout").textContent = l === "A" ? "☰" : "▥";
  $("#layout").title = $("#layout").ariaLabel = l === "A" ? "Switch to one column" : "Switch to list beside details";
  if (document.body.dataset.layout === l) return;
  document.body.dataset.layout = l;
  if (state.plain) renderList();
}
function flipLayout() {
  try { localStorage.setItem("ez-layout", document.body.dataset.layout === "A" ? "B" : "A"); } catch (e) { /* not remembered */ }
  setLayout();
}

// ---- Editing (computers)
const EDIT = ["title", "username", "secret", "url", "notes", "tag"];
const BLANK = { title: "", username: "", secret: "", url: "", notes: "", tag: "login" }; // + New starts here
let editing = null; // id of the entry in the edit dialog; null for + New

function openEdit(e) {
  editing = e ? e.id : null;
  $("#edit-h").textContent = e ? "Edit entry" : "New entry";
  for (const k of EDIT) $("#e-" + k).value = (e || BLANK)[k];
  $("#edit-dlg").showModal();
  $("#e-title").focus();
}

const editFields = () => Object.fromEntries(EDIT.map((k) => [k, k === "secret" || k === "notes" ? $("#e-" + k).value : $("#e-" + k).value.trim()]));
// Lock keeps an open dialog's changes (a generated password included) instead of throwing them away.
function keepOpenEdit() {
  if (!state.canWrite || !$("#edit-dlg").open) return;
  const was = state.plain.entries.find((x) => x.id === editing) || BLANK;
  const f = editFields();
  if (EDIT.some((k) => was[k] !== f[k])) saveEdit();
}

function saveEdit(ev) {
  ev?.preventDefault();
  const f = editFields();
  const e = state.plain.entries.find((x) => x.id === editing);
  if (!e) {
    const n = EzVault.newEntry(f);
    state.plain.entries.push(n);
    current = n.id;
    $("#search").value = "";
    scheduleSave();
  } else if (EDIT.some((k) => e[k] !== f[k])) {
    EzVault.updateEntry(state.plain, e.id, f);
    scheduleSave();
  }
  $("#edit-dlg").close();
  renderList();
}

function removeEntry(e) {
  if (!confirm(`Delete “${label(e)}”?`)) return;
  EzVault.deleteEntry(state.plain, e.id);
  current = null;
  scheduleSave();
  renderList();
}

function generate() {
  $("#e-secret").value = EzVault.generatePassword();
  $("#e-secret").classList.add("shown");
  $("#e-show").textContent = "Hide";
}

// ---- Import (computers)
let importRows = [];
function openImport() {
  previewImport();
  $("#imp-dlg").showModal();
}
function previewImport() {
  const { rows, errors } = EzVault.parseImport($("#imp-text").value);
  importRows = rows;
  const tr = (tag, cells) => el("tr", {}, ...cells.map((c) => el(tag, {}, c)));
  $("#imp-errors").replaceChildren(...errors.map((t) => el("div", {}, t)));
  $("#imp-table").replaceChildren(...(rows.length ? [tr("th", ["Title", "Username", "Web address", "Notes"]), ...rows.map((r) => tr("td", [r.title, r.username, r.url, r.notes]))] : []));
  $("#imp-add").textContent = `Add ${rows.length} ${rows.length === 1 ? "entry" : "entries"}`;
  $("#imp-add").disabled = !rows.length;
}
function clearImport() {
  importRows = [];
  $("#imp-table").replaceChildren();
  $("#imp-errors").replaceChildren();
}
function addImport(ev) {
  ev.preventDefault();
  for (const r of importRows) state.plain.entries.push(EzVault.newEntry({ ...r, tag: "login" }));
  hint(`Added ${importRows.length} ${importRows.length === 1 ? "entry" : "entries"}.`);
  scheduleSave();
  $("#imp-dlg").close();
  renderList();
}

// ---- Change passphrase (computers)
function openChpass() {
  if (cpBusy) return $("#cp-dlg").showModal(); // a change is still running: show its passphrase, never a new suggestion
  $("#cp-pass").value = EzVault.suggestPassphrase();
  $("#cp-msg").textContent = "";
  $("#cp-btns").hidden = false;
  $("#cp-done").hidden = true;
  $("#cp-dlg").showModal();
  $("#cp-pass2").focus();
}

let cpBusy = false; // a new key is deriving or being written: the dialog can't be cancelled

async function changePass(ev) {
  ev.preventDefault();
  if (cpBusy) return;
  const b = $("#cp-btn");
  const lockForm = (on) => { for (const x of $("#cp-form").querySelectorAll("input, #cp-btns button")) x[x.tagName === "INPUT" ? "readOnly" : "disabled"] = on; };
  const sayCp = (t) => { $("#cp-msg").textContent = t; };
  const pass = $("#cp-pass").value;
  const check = EzVault.checkPassphrase(pass);
  if (!check.ok) return sayCp(check.reason);
  if (norm(pass) !== norm($("#cp-pass2").value)) return sayCp("The two passphrases don't match.");
  cpBusy = true;
  lockForm(true);
  b.textContent = "Changing…";
  sayCp("");
  const { gen, recentId } = state;
  let r;
  try {
    const { key, kdf } = await EzVault.createVault(state.plain, pass); // new salt, EzVault.ITER rounds
    // Locked during the key derivation: lock's clear is queued first, so save() finds no plaintext and nothing changes.
    r = await runSave(() => { if (state.gen !== gen) throw new Error("The vault was locked."); return save({ key, kdf }); });
  } catch (e) { r = e; }
  cpBusy = false;
  b.textContent = "Change passphrase";
  const dlg = $("#cp-dlg");
  if (locked || state.gen !== gen) { // lock already reset the form
    lockForm(false);
    $("#cp-form").reset();
    if (r === "saved") passChangedAfterLock(recentId);
    return;
  }
  if (r !== "saved") {
    lockForm(false);
    if (!dlg.open) $("#cp-form").reset();
    return sayCp(r === "conflict" ? "Not changed: finish the merge first." : "Not changed: " + r.message);
  }
  for (const x of $("#cp-btns").querySelectorAll("button")) x.disabled = false; // inputs stay read-only until the dialog closes
  $("#cp-btns").hidden = true;
  $("#cp-done").hidden = false;
  // The file now needs the new passphrase, so the reminder must be seen even if Chrome let Escape through.
  if (!dlg.open && !$("#vault-view").hidden) dlg.showModal();
  $("#cp-done button").focus();
}

// The write finished after Lock, so the reminder was never seen: say it now and again after the next unlock.
function passChangedAfterLock(id) {
  say("Your passphrase was changed just before the vault locked. Unlock with the new one.");
  const rec = recents.find((x) => x.id === id);
  if (!rec) return;
  rec.passChanged = true; // not secret: only says a reminder is owed
  idbPut("recents", id, { ...rec }).catch(() => { /* no IndexedDB: the message above is all we can do */ });
}

// ---- Saving. One write at a time; edits made during a write go out in one follow-up write.
const CONFLICT = "This vault changed on another computer since you opened it.";
let saveTimer = null;
let saveQ = Promise.resolve(); // tail of the write queue
let saveQueued = false;        // an autosave is waiting and hasn't read state.plain yet
let queued = 0;                // jobs in the write queue that haven't settled
let conflicted = false;        // autosave stops until a merge is confirmed
let locked = true;             // no open session (state may still hold one until lock's queued clear runs)

function scheduleSave() {
  if (!state.handle) return; // phone: never save
  clearTimeout(saveTimer);
  saveTimer = null;
  if (conflicted) return setStatus("Not saved");
  setStatus("Saving…");
  saveTimer = setTimeout(queueSave, 1000);
}
function setStatus(t) { $("#status").textContent = t; }

function queueSave() {
  clearTimeout(saveTimer);
  saveTimer = null;
  if (saveQueued) return;
  saveQueued = true;
  runSave(() => { saveQueued = false; return save(); });
}

// Queues fn (which returns save()'s result) behind any write in flight. Resolves to "saved", "conflict" or an Error.
function runSave(fn) {
  queued++;
  const p = saveQ.then(fn).then((r) => {
    if (r === "conflict") { conflicted = true; showConflict(restoring ? RESTORE : CONFLICT); }
    else if (!saveTimer && !saveQueued) setStatus("Saved");
    return r;
  }, (e) => { setStatus("Not saved: " + e.message); return e; }).finally(() => { queued--; });
  saveQ = p;
  return p;
}

// A failed write is aborted, so the browser doesn't leave its temporary copy beside the vault.
async function writeFile(handle, text) {
  const w = await handle.createWritable();
  try {
    await w.write(text);
    await w.close();
  } catch (e) {
    await w.abort().catch(() => {});
    throw e;
  }
}

// Writes the vault unless the file changed since we last read or wrote it.
// next = { key, kdf } re-encrypts with a new passphrase; a merge also passes { plain, seen } (the merged vault and the lastModified it was merged against).
async function save(next = null) {
  const { handle, gen } = state;
  const plain = structuredClone(next?.plain || state.plain);
  if (!handle || !plain) throw new Error("Nothing to save to.");
  const { key, kdf } = next || state;
  // While a conflict is open (including restored edits, whose seenModified matches the disk) only the merge may write.
  if ((conflicted && !next?.plain) || (await handle.getFile()).lastModified !== (next?.seen ?? state.seenModified)) return "conflict";
  const text = await EzVault.sealWithKey(plain, key, kdf);
  await writeFile(handle, text);
  const seen = (await handle.getFile()).lastModified;
  if (state.gen === gen && (next?.plain || !conflicted)) Object.assign(state, { seenModified: seen, base: plain, key, kdf }, next?.plain && { plain: structuredClone(plain) }); // unless reopened, or restored edits replaced state, meanwhile
  return "saved";
}

// ---- Conflicts and merge (spec 5.5). Nothing is written until Confirm.
const RESTORE = "You had unsaved changes when the vault locked.";
const FIELDS = { title: "Title", username: "Username", secret: "Secret", url: "Web address", notes: "Notes", tag: "Tag" };
let restoring = false; // the conflict holds edits stashed at the last lock; Confirm removes them from IndexedDB
let older = null;      // stashed edits sealed with an older passphrase that weren't opened; kept inside the next stash
let stashUnread = false; // the stash couldn't be read at unlock, so lock must not overwrite it
let merging = false;
let mgResolve = null;  // settles the open preview: choices on Confirm, null on close
let mgBusy = false;    // the merged vault is being written: the preview can't be cancelled

// The banner stays until a merge is confirmed. Cancel only takes itself away; the edits stay on screen, unsaved.
function showConflict(text, err = "") {
  setStatus("Not saved");
  const cancel = btn("Cancel", () => { cancel.remove(); $("#search").focus(); });
  $("#banner").replaceChildren(text, " ", btn("Merge", startMerge, ""), cancel, ...(err ? [el("div", { className: "err" }, err)] : []));
  $("#banner").hidden = false;
}

// Notices stack, so a later one never hides a one-time break-glass reminder. Each OK removes its own line.
function notice(text) {
  const n = $("#notice");
  if (n.hidden) n.replaceChildren();
  const line = el("div", {}, text, " ", btn("OK", () => { line.remove(); n.hidden = !n.childElementCount; }));
  n.append(line);
  n.hidden = false;
}

async function startMerge() {
  if (merging) return;
  merging = true;
  const { gen } = state;
  const live = () => state.gen === gen && !locked;
  const text0 = restoring ? RESTORE : CONFLICT;
  let note = restoring ? "Confirm saves your unsaved changes together with the changes below." : "";
  try {
    for (;;) {
      if (!live()) return; // a re-run after "changed again" must not prompt over the unlock screen
      const file = await state.handle.getFile();
      const text = await file.text();
      let { key, kdf } = state;
      let theirs;
      try {
        theirs = await EzVault.openWithKey(text, key);
      } catch (e) {
        if (!(e instanceof EzVault.VaultError && e.code === "wrong-or-damaged")) throw e;
        const o = await askPass("The other copy has a different passphrase. Enter it to merge.", (p) => EzVault.openVault(text, p));
        if (!o || !live()) return;
        ({ plain: theirs, key, kdf } = o); // the newer passphrase wins
      }
      if (!live()) return;
      const adopted = key !== state.key;
      const result = EzVault.merge(state.base, state.plain, theirs);
      const choices = await preview(result, [note, adopted && "This vault will switch to the other copy's passphrase."].filter(Boolean).join(" "));
      if (!choices || !live()) return;
      mgBusy = true;
      $("#mg-ok").textContent = "Saving…";
      $("#mg-ok").disabled = $("#mg-cancel").disabled = true;
      const r = await runSave(() => save({ plain: EzVault.resolveConflicts(result, choices), key, kdf, seen: file.lastModified }));
      mgBusy = false;
      $("#mg-ok").textContent = "Confirm";
      $("#mg-cancel").disabled = false;
      if (r === "conflict") { note = "The vault changed again while you were looking. Here is the new preview."; continue; }
      if (r !== "saved") return showConflict(text0, "Not saved: " + r.message);
      // Written: drop the stash (or put back the older one it carried) even if the vault locked during the write.
      const putBack = restoring && older;
      if (restoring) {
        restoring = false;
        older = null;
        await (putBack ? idbPut("pending", state.recentId, putBack) : idbDel("pending", state.recentId)).catch(() => {});
      }
      if (!live()) return;
      conflicted = false;
      $("#banner").hidden = true;
      $("#vault-name").textContent = state.plain.name;
      renderList();
      if (adopted) notice("This vault now uses the passphrase from the other copy. Make sure it's on your break-glass sheet.");
      if (putBack) restorePending();
      return;
    }
  } catch (e) {
    if (live()) showConflict(text0, errorText(e));
  } finally {
    merging = mgBusy = false;
    mgResolve = null;
    $("#mg-dlg").close(); // every way out, including Cancel on a second passphrase prompt
  }
}

// Shows what Confirm would do and resolves to { [id]: "mine" | "theirs" }, or null if the dialog closes first.
function preview(result, note) {
  const { adds, updates, deletes, conflicts } = result.preview;
  const side = (who, e, other) => el("div", {}, el("b", {}, who), ...(!e ? [el("div", { className: "muted" }, "Deleted")] :
    EDIT.filter((k) => e[k]).map((k) => el("div", {}, el("small", { className: "muted" }, FIELDS[k] + ": "),
      k === "secret" ? DOTS + (other && other.secret !== e.secret ? " (different)" : "") : e[k]))));
  const pick = (c, value, text) => el("label", {}, el("input", { type: "radio", name: c.id, value }), text);
  $("#mg-note").textContent = note;
  $("#mg-note").hidden = !note;
  $("#mg-msg").textContent = "";
  $("#mg-sum").textContent = `Adds ${adds.length}, updates ${updates.length}, deletes ${deletes.length}, conflicts ${conflicts.length}`;
  $("#mg-body").replaceChildren(
    ...[["Adds", adds], ["Updates", updates], ["Deletes", deletes]].filter(([, t]) => t.length).map(([n, t]) => el("p", {}, el("b", {}, n + ": "), t.join(", "))),
    ...conflicts.map((c) => el("fieldset", {}, el("legend", {}, c.title),
      el("div", { className: "cols" }, side("Mine", c.mine, c.theirs), side("Theirs", c.theirs, c.mine)),
      pick(c, "mine", "Keep mine"), pick(c, "theirs", "Keep theirs"))));
  const ok = $("#mg-ok");
  const count = () => { ok.disabled = $("#mg-body").querySelectorAll(":checked").length < conflicts.length; };
  $("#mg-body").onchange = count;
  count();
  if (!$("#mg-dlg").open) $("#mg-dlg").showModal();
  return new Promise((resolve) => { mgResolve = resolve; });
}

// Asks for a passphrase until tryIt(passphrase) resolves; resolves to its result, or null if the dialog closes first.
function askPass(title, tryIt) {
  $("#pp-h").textContent = title;
  $("#pp-msg").textContent = "";
  $("#pp-dlg").showModal();
  $("#pp-pass").focus();
  let closed = false; // a slow check finishing after Lock must not touch a later prompt
  return new Promise((resolve) => {
    $("#pp-form").onsubmit = async (ev) => {
      ev.preventDefault();
      if ($("#pp-btn").disabled) return;
      $("#pp-btn").disabled = true;
      $("#pp-msg").textContent = "Checking…";
      try {
        const r = await tryIt($("#pp-pass").value);
        if (closed) return;
        resolve(r);
        $("#pp-dlg").close();
      } catch (e) {
        if (closed) return;
        $("#pp-msg").textContent = errorText(e);
        $("#pp-pass").select();
      } finally { if (!closed) $("#pp-btn").disabled = false; }
    };
    $("#pp-dlg").onclose = () => { closed = true; $("#pp-btn").disabled = false; resolve(null); };
  });
}

// After unlock: edits stashed at the last lock come back as a merge against the file on disk.
async function restorePending() {
  const { recentId: id, gen } = state;
  let sealed = null;
  try { sealed = id && (await idbGet("pending", id)); } catch (e) { if (state.gen === gen) stashUnread = true; return; }
  if (!sealed) return;
  let p = null;
  try {
    p = await EzVault.openWithKey(sealed, state.key);
  } catch (e) {
    p = (await askPass("Your unsaved changes from before the vault locked use an older passphrase. Enter it to get them back.", (pass) => EzVault.openVault(sealed, pass)))?.plain;
  }
  if (state.gen !== gen || locked) return;
  if (!p) {
    older = sealed;
    return notice("Your unsaved changes from before the lock are kept. They're offered again the next time you unlock.");
  }
  Object.assign(state, { base: p.base, plain: p.mine });
  older = p.older || null;
  conflicted = restoring = true;
  $("#vault-name").textContent = state.plain.name;
  renderList();
  showConflict(RESTORE);
  startMerge();
}

// Lock-time: edits not on disk (a conflict, a failed write) are sealed with the session key, never kept in the clear.
async function stash() {
  const { recentId: id, plain, base, key, kdf } = state;
  if (!id || !plain || !key || JSON.stringify(plain) === JSON.stringify(base)) return;
  if (stashUnread) return say("Couldn't keep your unsaved edits. Any kept from an earlier lock are still there.");
  await idbPut("pending", id, await EzVault.sealWithKey({ base, mine: plain, older: older || undefined }, key, kdf));
}

// ---- Clipboard
let clipTimer;
let clipDue = false; // the 30 s are up but the clear hasn't succeeded yet

async function copySecret(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    return hint("Couldn't copy: " + e.message);
  }
  clipCopied = text;
  clipDue = false;
  clearTimeout(clipTimer);
  clipTimer = setTimeout(clearClip, 30000);
  hint("Copied. The clipboard clears in 30 seconds.");
}

// Clears the clipboard if it still holds what we copied (checked only when reading is already allowed), else clears it anyway.
async function clearClip() {
  if (clipCopied === null) return;
  clipDue = true;
  let readable = false;
  try { readable = (await navigator.permissions.query({ name: "clipboard-read" })).state === "granted"; } catch (e) { /* Safari doesn't know the name; old iOS has no navigator.permissions */ }
  try {
    const replaced = readable && (await navigator.clipboard.readText()) !== clipCopied;
    if (!replaced) await navigator.clipboard.writeText("");
    clipCopied = null;
    clipDue = false;
    hint(replaced ? HINT : "Clipboard cleared.");
  } catch (e) { /* no focus, or iOS refused: retried on the next focus or tap */ }
}

// ---- Locking
let idleTimer;
let passTimer; // empties a passphrase typed on the unlock screen and left there
let lastActive = 0;
let clipCopied = null; // the text this app last put on the clipboard

function armIdle() {
  lastActive = Date.now();
  clearTimeout(idleTimer);
  idleTimer = setTimeout(idleLock, IDLE_MS);
}
// The one-time "write this passphrase down" reminders stay until dismissed; only the Lock button closes them.
function idleLock() {
  const reminder = state.canWrite && (($("#cp-dlg").open && !$("#cp-done").hidden) || (!$("#create").hidden && !$("#created").hidden));
  if (reminder) armIdle();
  else lock();
}
// Timers can stall while the computer sleeps, so the wall clock decides on the next sign of life.
const idleTooLong = () => !locked && Date.now() - lastActive >= IDLE_MS;
function onActivity() {
  if (idleTooLong()) idleLock();
  else if (!locked) armIdle();
}

function lock() {
  clearTimeout(idleTimer);
  if (locked) return;
  keepOpenEdit(); // saved, or stashed below if a conflict is open
  locked = true;
  if (saveTimer) queueSave(); // write the last second's edits before the plaintext goes
  // Behind every queued write: whatever still isn't on disk is sealed into IndexedDB, then this session's secrets go.
  const { gen } = state;
  queued++;
  saveQ = saveQ.then(async () => {
    if (state.gen !== gen) return;
    try { await stash(); } catch (e) { say("Your unsaved changes couldn't be kept: " + e.message); } // the lock still clears
    Object.assign(state, { key: null, plain: null, base: null });
  }).finally(() => { queued--; });
  for (const d of document.querySelectorAll("dialog")) d.close();
  if (state.canWrite) $("#cp-form").reset(); // a passphrase change still running keeps its form until it ends
  $("#results").replaceChildren();
  detail.replaceChildren();
  matches = [];
  if (state.canWrite) clearImport();
  hint(HINT); // may name an entry
  $("#search").value = "";
  $("#banner").hidden = $("#notice").hidden = true;
  $("#vault-name").textContent = $("#vault-file").textContent = "";
  clearClip();
  showUnlock();
}

// ---- Wiring
for (const t of ["keydown", "pointerdown", "scroll"]) addEventListener(t, onActivity, { capture: true, passive: true });
for (const t of ["focus", "pointerdown"]) addEventListener(t, () => { if (clipDue) clearClip(); });
document.addEventListener("visibilitychange", () => { if (idleTooLong()) idleLock(); });
addEventListener("beforeunload", (e) => { if (/^(Saving|Not saved)/.test($("#status").textContent)) e.preventDefault(); });
addEventListener("resize", setLayout);
// Cmd+S / Ctrl+S would open Save Page As, which writes the secrets on screen to Downloads. Computers save the vault instead.
addEventListener("keydown", (ev) => {
  if (!(ev.metaKey || ev.ctrlKey) || ev.key.toLowerCase() !== "s" || $("#vault-view").hidden) return;
  ev.preventDefault();
  if (state.canWrite) queueSave();
});
$("#unlock-form").addEventListener("submit", unlock);
$("#pass").oninput = () => { clearTimeout(passTimer); passTimer = setTimeout(() => { $("#pass").value = ""; }, IDLE_MS); };
$("#lock").onclick = lock;
$("#layout").onclick = flipLayout;
$("#search").oninput = () => { current = null; renderList(); };
$("#search").onkeydown = onSearchKey;
$("#file").onchange = () => { const f = $("#file").files[0]; sel = f ? { file: f } : null; say(""); };
$("#ver").textContent = globalThis.EZ_VERSION || "dev";
if (!state.canWrite) {
  $("#phone-pick").hidden = false;
  for (const x of document.querySelectorAll(".w")) x.remove(); // every control that writes, creates or merges never exists on the phone
} else {
  $("#create-form").addEventListener("submit", create);
  $("#open-other").onclick = openOther;
  $("#new").onclick = startCreate;
  $("#new-cancel").onclick = showUnlock;
  $("#created-ok").onclick = showVault;
  $("#add").onclick = () => openEdit(null);
  $("#import").onclick = openImport;
  $("#chpass").onclick = openChpass;
  $("#e-gen").onclick = generate;
  $("#edit-form").addEventListener("submit", saveEdit);
  $("#imp-form").addEventListener("submit", addImport);
  $("#imp-text").oninput = previewImport;
  $("#cp-form").addEventListener("submit", changePass);
  $("#mg-form").addEventListener("submit", (ev) => { ev.preventDefault(); if (mgResolve) mgResolve(Object.fromEntries(new FormData($("#mg-form")))); });
}
for (const b of document.querySelectorAll("button[aria-controls]")) {
  b.onclick = () => { b.textContent = $("#" + b.getAttribute("aria-controls")).classList.toggle("shown") ? "Hide" : "Show"; };
}
for (const b of document.querySelectorAll("[data-close]")) b.onclick = () => b.closest("dialog").close();
// A closed dialog keeps nothing: values, revealed secrets and read-only states all reset.
if (state.canWrite) {
  $("#cp-dlg").addEventListener("cancel", (e) => { if (cpBusy) e.preventDefault(); });
  $("#imp-dlg").addEventListener("close", clearImport);
  $("#mg-dlg").addEventListener("cancel", (e) => { if (mgBusy) e.preventDefault(); });
  $("#mg-dlg").addEventListener("close", () => { if (mgResolve) mgResolve(null); $("#mg-body").replaceChildren(); });
}
for (const d of document.querySelectorAll("dialog")) {
  d.addEventListener("close", () => {
    if (d.id === "cp-dlg" && cpBusy) return; // keep the passphrase on screen for the reminder
    d.querySelector("form").reset();
    for (const i of d.querySelectorAll("input, textarea")) { i.readOnly = false; i.classList.remove("shown"); }
    for (const b of d.querySelectorAll("button[aria-controls]")) b.textContent = "Show";
  });
}
// The service worker only runs on the published https copy; file:// and localhost run without it.
if (location.protocol === "https:" && "serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => { /* no offline copy; the page still works */ });
setLayout();
showUnlock();
