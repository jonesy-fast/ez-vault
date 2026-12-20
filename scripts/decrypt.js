// Opens an ez-vault file without the app: `node scripts/decrypt.js <file.ezv>` (or bun). Prints the vault as JSON.
// Standalone on purpose (does not load vault-core.js): it follows context/recovery.md, so it doubles as a check of that doc.
const fs = require("fs");
const { subtle } = globalThis.crypto || require("crypto").webcrypto;

const b64 = (s) => Buffer.from(s, "base64");

async function decryptVault(text, passphrase) {
  let j;
  try { j = JSON.parse(text); } catch (e) { j = null; }
  if (!j || j.format !== "ez-vault") throw new Error("This isn't a vault file.");
  if (typeof j.v === "number" && j.v > 1) throw new Error("This vault needs a newer copy of the app.");
  if (j.v !== 1 || !j.kdf || !j.cipher) throw new Error("This isn't a vault file.");
  // The header, serialised exactly like this (compact, this key order), is the AES-GCM additional data.
  const header = JSON.stringify({
    format: "ez-vault",
    v: 1,
    kdf: { name: "PBKDF2-SHA256", iter: j.kdf.iter, salt: j.kdf.salt },
    cipher: { name: "AES-256-GCM", iv: j.cipher.iv },
  });
  const pass = String(passphrase).normalize("NFC").trim().replace(/\s+/g, " ");
  const base = await subtle.importKey("raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveKey"]);
  const key = await subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64(j.kdf.salt), iterations: j.kdf.iter }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  try {
    // ct is the ciphertext with the 16-byte GCM tag on the end, which is the layout WebCrypto expects.
    const out = await subtle.decrypt({ name: "AES-GCM", iv: b64(j.cipher.iv), additionalData: new TextEncoder().encode(header) }, key, b64(j.ct));
    return JSON.parse(new TextDecoder().decode(out));
  } catch (e) {
    throw new Error("Wrong passphrase, or the file is damaged.");
  }
}

// Reads the passphrase without echo from a terminal; from a pipe, reads the first line.
function askPassphrase() {
  const { stdin, stderr } = process;
  return new Promise((resolve) => {
    let s = "";
    stdin.setEncoding("utf8");
    if (!stdin.isTTY) {
      stdin.on("data", (d) => { s += d; });
      stdin.on("end", () => resolve(s.split("\n")[0]));
      return;
    }
    stderr.write("Passphrase: ");
    stdin.setRawMode(true);
    stdin.resume();
    const done = (value) => { stdin.setRawMode(false); stdin.pause(); stdin.removeListener("data", onData); stderr.write("\n"); resolve(value); };
    const onData = (chunk) => {
      for (const c of chunk) {
        if (c === "\r" || c === "\n" || c === "\u0004") return done(s);
        if (c === "\u0003") { done(""); process.exit(130); }
        s = c === "\u007f" || c === "\b" ? [...s].slice(0, -1).join("") : s + c;
      }
    };
    stdin.on("data", onData);
  });
}

module.exports = { decryptVault };

if (require.main === module) {
  (async () => {
    const file = process.argv[2];
    if (!file) { console.error("Usage: node scripts/decrypt.js <file.ezv>"); process.exit(2); }
    const text = fs.readFileSync(file, "utf8");
    try {
      console.log(JSON.stringify(await decryptVault(text, await askPassphrase()), null, 2));
    } catch (e) {
      console.error(e.message);
      process.exit(1);
    }
  })();
}
