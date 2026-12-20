// ez-vault crypto core: file format (spec 5.2), key derivation, seal/open. No dependencies.
(function (root) {
  "use strict";
  const ITER = 6000000;
  const FORMAT_V = 1;
  const MAX_ITER = 100000000; // ~16x the default; stops hostile files from hanging unlock
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  class VaultError extends Error {
    constructor(code) {
      super(code);
      this.name = "VaultError";
      this.code = code; // "not-a-vault" | "wrong-or-damaged" | "newer-format"
    }
  }

  function toB64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function fromB64(str) {
    const s = atob(str);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  // NFC (Mac and iPhone type accents differently), trimmed, and every whitespace run as one space (copied from paper).
  const normPass = (p) => String(p).normalize("NFC").trim().replace(/\s+/g, " ");

  async function deriveKey(passphrase, salt, iter) {
    const base = await crypto.subtle.importKey("raw", enc.encode(normPass(passphrase)), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: iter },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  // Key order is part of the format: the serialised header is the AES-GCM additional data.
  function headerBytes(kdf, iv) {
    return enc.encode(JSON.stringify({
      format: "ez-vault",
      v: FORMAT_V,
      kdf: { name: "PBKDF2-SHA256", iter: kdf.iter, salt: kdf.salt },
      cipher: { name: "AES-256-GCM", iv },
    }));
  }

  async function sealWithKey(plain, key, kdf) {
    const iv = toB64(crypto.getRandomValues(new Uint8Array(12)));
    const ad = headerBytes(kdf, iv);
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: fromB64(iv), additionalData: ad }, key, enc.encode(JSON.stringify(plain))));
    return JSON.stringify({ ...JSON.parse(dec.decode(ad)), ct: toB64(ct) });
  }

  async function createVault(plain, passphrase, iter = ITER) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(passphrase, salt, iter);
    const kdf = { name: "PBKDF2-SHA256", iter, salt: toB64(salt) };
    return { text: await sealWithKey(plain, key, kdf), key, kdf };
  }

  // Validates structure; throws not-a-vault / newer-format. Never decrypts.
  function parse(text) {
    let j;
    try { j = JSON.parse(text); } catch (e) { throw new VaultError("not-a-vault"); }
    if (!j || typeof j !== "object" || j.format !== "ez-vault") throw new VaultError("not-a-vault");
    if (typeof j.v === "number" && j.v > FORMAT_V) throw new VaultError("newer-format");
    const { kdf, cipher } = j;
    const ok = j.v === FORMAT_V && kdf && cipher && kdf.name === "PBKDF2-SHA256" && cipher.name === "AES-256-GCM" &&
      Number.isInteger(kdf.iter) && kdf.iter > 0 && kdf.iter <= MAX_ITER &&
      [kdf.salt, cipher.iv, j.ct].every((s) => typeof s === "string");
    if (!ok) throw new VaultError("not-a-vault");
    try { fromB64(kdf.salt); fromB64(cipher.iv); fromB64(j.ct); } catch (e) { throw new VaultError("not-a-vault"); }
    return { kdf: { name: kdf.name, iter: kdf.iter, salt: kdf.salt }, iv: cipher.iv, ct: j.ct };
  }

  async function decrypt(p, key) {
    try {
      const buf = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: fromB64(p.iv), additionalData: headerBytes(p.kdf, p.iv) }, key, fromB64(p.ct));
      return JSON.parse(dec.decode(buf));
    } catch (e) {
      throw new VaultError("wrong-or-damaged");
    }
  }

  async function openVault(text, passphrase) {
    const p = parse(text);
    const key = await deriveKey(passphrase, fromB64(p.kdf.salt), p.kdf.iter);
    return { plain: await decrypt(p, key), key, kdf: p.kdf };
  }

  async function openWithKey(text, key) {
    return decrypt(parse(text), key);
  }

  const emptyPlain = (name) => ({ name, entries: [], tombstones: [] });

  const ALPHABET = Array.from({ length: 94 }, (_, i) => String.fromCharCode(33 + i)).join("");

  // Uniform integer in [0, n) for n <= 65536 by rejection sampling over 16-bit draws (n <= 256 uses bytes).
  function randBelow(n) {
    const wide = n > 256;
    const range = wide ? 65536 : 256;
    const limit = range - (range % n);
    const buf = wide ? new Uint16Array(1) : new Uint8Array(1);
    for (;;) {
      crypto.getRandomValues(buf);
      if (buf[0] < limit) return buf[0] % n;
    }
  }

  function generatePassword(length = 20) {
    for (;;) {
      let p = "";
      for (let i = 0; i < length; i++) p += ALPHABET[randBelow(94)];
      if (/[A-Z]/.test(p) && /[a-z]/.test(p) && /[0-9]/.test(p) && /[^A-Za-z0-9]/.test(p)) return p;
    }
  }

  // Distinct words from the list minus hyphenated entries (t-shirt, yo-yo split into short words in
  // checkPassphrase). Only a duplicate pick is redrawn, so the loop ends for any valid input.
  function suggestPassphrase(words = 6, list = root.EFF_WORDS) {
    const pool = list.filter((w) => !w.includes("-"));
    if (words > pool.length) throw new RangeError("Not enough words in the list.");
    const picked = new Set();
    while (picked.size < words) picked.add(pool[randBelow(pool.length)]);
    return [...picked].join(" ");
  }

  // Spec 5.3: 6+ distinct words, or (no whitespace) a random-looking string of 77+ bits.
  // Known gaps: "Password123!" and "correct-horse-battery-staple" pass.
  function checkPassphrase(p) {
    p = normPass(p);
    const words = new Set(p.split(/[\s-]+/).filter((w) => /^\p{L}{3,}$/u.test(w)).map((w) => w.toLowerCase()));
    if (words.size >= 6) return { ok: true };
    if (!/\s/.test(p)) {
      const pool = (/[a-z]/.test(p) ? 26 : 0) + (/[A-Z]/.test(p) ? 26 : 0) + (/[0-9]/.test(p) ? 10 : 0) + (/[^A-Za-z0-9]/.test(p) ? 32 : 0);
      if (pool && p.length * Math.log2(pool) >= 77) return { ok: true };
    }
    return { ok: false, reason: "Use at least 6 random words (try the suggested one)." };
  }

  const FIELDS = ["id", "title", "username", "secret", "url", "notes", "tag", "updated"];
  const now = () => new Date().toISOString();

  function newEntry(fields = {}) {
    const e = {};
    for (const k of FIELDS) e[k] = fields[k] ?? "";
    return Object.assign(e, { id: crypto.randomUUID(), tag: fields.tag || "login", updated: now() });
  }

  function updateEntry(plain, id, fields) {
    const e = plain.entries.find((x) => x.id === id);
    if (!e) throw new RangeError("No entry with id " + id);
    Object.assign(e, fields, { id, updated: now() });
    return plain;
  }

  function deleteEntry(plain, id) {
    const n = plain.entries.length;
    plain.entries = plain.entries.filter((x) => x.id !== id);
    if (plain.entries.length < n) plain.tombstones.push({ id, deleted: now() });
    return plain;
  }

  // Key order differs between files, so compare with sorted keys. Entries are flat.
  const canon = (e) => (e ? JSON.stringify(e, Object.keys(e).sort()) : "null");
  const same = (x, y) => canon(x) === canon(y);
  const label = (e) => e.title || "(untitled)";

  // Spec 5.5 three-way merge, by id. Never trusts `updated` times. Pure: returns deep copies.
  // `tombstones` (every tombstone seen, latest per id) is kept for resolveConflicts.
  function merge(base, mine, theirs) {
    const index = (p) => new Map(p.entries.map((e) => [e.id, e]));
    const B = index(base), M = index(mine), T = index(theirs);
    const preview = { adds: [], updates: [], deletes: [], conflicts: [] };
    const entries = [];
    const order = [...M.keys(), ...[...T.keys()].filter((id) => !M.has(id))];
    for (const id of order) {
      const b = B.get(id) || null, m = M.get(id) || null, t = T.get(id) || null;
      let out = m; // theirs unchanged, both sides agree, or a conflict (mine until resolved)
      if (same(t, b)) { /* keep mine */ } else if (same(m, b)) {
        out = t;
        if (!t) preview.deletes.push(label(m));
        else (m ? preview.updates : preview.adds).push(label(t));
      } else if (!same(m, t)) {
        preview.conflicts.push(structuredClone({ id, title: label(m || t), mine: m, theirs: t }));
      }
      if (out) entries.push(structuredClone(out));
    }
    const tombstones = new Map();
    for (const tb of [...base.tombstones, ...mine.tombstones, ...theirs.tombstones]) {
      const had = tombstones.get(tb.id);
      if (!had || tb.deleted > had.deleted) tombstones.set(tb.id, { id: tb.id, deleted: tb.deleted });
    }
    const live = new Set(entries.map((e) => e.id));
    const name = mine.name === base.name ? theirs.name : mine.name;
    return {
      plain: { name, entries, tombstones: [...tombstones.values()].filter((tb) => !live.has(tb.id)) },
      preview,
      tombstones: [...tombstones.values()],
    };
  }

  // choices: { [id]: "mine" | "theirs" } for every conflict. Returns a new Plain; `result` is untouched.
  function resolveConflicts(result, choices) {
    const plain = structuredClone(result.plain);
    for (const c of result.preview.conflicts) {
      const pick = choices[c.id];
      if (pick !== "mine" && pick !== "theirs") throw new Error("Pick mine or theirs for every conflict.");
      const out = structuredClone(c[pick]);
      const i = plain.entries.findIndex((e) => e.id === c.id);
      plain.tombstones = plain.tombstones.filter((tb) => tb.id !== c.id);
      if (out && i >= 0) plain.entries[i] = out;
      else if (out) plain.entries.push(out);
      else {
        if (i >= 0) plain.entries.splice(i, 1);
        const tb = result.tombstones.find((x) => x.id === c.id);
        plain.tombstones.push(tb ? { ...tb } : { id: c.id, deleted: now() });
      }
    }
    return plain;
  }

  // CSV or tab-separated list of accounts (no secrets) -> { rows, errors }. Quoted fields keep their whitespace.
  function parseImport(text) {
    text = String(text).replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
    const first = text.match(/^.*\S.*$/m)?.[0] ?? ""; // the first line that isn't blank
    const delim = first.includes("\t") && !first.includes(",") ? "\t" : ",";
    const records = []; // { line, cells }
    let cells = [], cell = "", quoted = false, inQ = false, line = 1, start = 1;
    const endCell = () => { cells.push(quoted ? cell : cell.trim()); cell = ""; quoted = false; };
    const endRow = () => {
      endCell();
      if (!(cells.length === 1 && cells[0] === "")) records.push({ line: start, cells });
      cells = [];
      start = line;
    };
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (ch === "\n") line++;
      if (inQ) {
        if (ch !== '"') cell += ch;
        else if (text[i + 1] === '"') { cell += '"'; i++; }
        else inQ = false;
      } else if (ch === '"' && cell.trim() === "") { inQ = quoted = true; cell = ""; }
      else if (ch === delim) endCell();
      else if (ch === "\n") endRow();
      else cell += ch;
    }
    const unterminated = inQ ? start : 0; // an open quote swallows the rest, so drop that partial row
    if (!inQ) endRow();
    const cols = ["title", "username", "url", "notes"];
    let idx = [0, 1, 2, 3];
    if (records.length && records[0].cells.some((c) => c.trim().toLowerCase() === "title")) {
      const names = records.shift().cells.map((c) => c.trim().toLowerCase());
      idx = cols.map((c) => names.indexOf(c));
    }
    const rows = [], errors = [];
    for (const r of records) {
      const row = {};
      cols.forEach((c, k) => { row[c] = r.cells[idx[k]] ?? ""; });
      if (row.title.trim() === "") errors.push(`Line ${r.line}: missing title`);
      else rows.push(row);
    }
    if (unterminated) errors.push(`Line ${unterminated}: unterminated quote`);
    return { rows, errors };
  }

  const api = { ITER, FORMAT_V, VaultError, normPass, deriveKey, createVault, sealWithKey, openVault, openWithKey, emptyPlain, ALPHABET, generatePassword, suggestPassphrase, checkPassphrase, newEntry, updateEntry, deleteEntry, merge, resolveConflicts, parseImport };
  root.EzVault = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(globalThis);
