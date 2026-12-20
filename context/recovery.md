# Opening a vault without the app

If the published page is gone, a vault file (`*.ezv`) can still be opened with the passphrase and any tool that has PBKDF2 and AES-GCM. This page gives the exact recipe. `scripts/decrypt.js` follows it and needs nothing but node or bun:

```bash
node scripts/decrypt.js Family.ezv   # asks for the passphrase without echo, prints the vault as JSON
bun scripts/decrypt.js Family.ezv    # same with bun
echo "the six words" | node scripts/decrypt.js Family.ezv   # passphrase on stdin (first line)
```

The output holds every secret in the clear. Print it to the screen, not to a file in a synced folder.

## The file

The file is UTF-8 JSON text:

```json
{ "format": "ez-vault", "v": 1,
  "kdf":    { "name": "PBKDF2-SHA256", "iter": 6000000, "salt": "<base64, 16 bytes>" },
  "cipher": { "name": "AES-256-GCM", "iv": "<base64, 12 bytes>" },
  "ct": "<base64>" }
```

All base64 is standard base64 (`+` and `/`, with `=` padding).

## Step 1: normalise the passphrase

1. Unicode NFC (a Mac and an iPhone can type the same accented letter as different code points).
2. Trim whitespace from both ends.
3. Replace every run of whitespace inside it with one ASCII space (JavaScript `\s+`, which includes tabs, newlines and no-break spaces).
4. Encode as UTF-8.

In JavaScript: `p.normalize("NFC").trim().replace(/\s+/g, " ")`.

## Step 2: derive the key

PBKDF2 with HMAC-SHA-256, the salt from `kdf.salt` (base64-decoded, 16 bytes), `kdf.iter` iterations (6,000,000 in files the app writes today) and a 32-byte output. That output is the AES-256 key.

## Step 3: rebuild the additional data

The header is bound to the ciphertext as AES-GCM additional data. It is the UTF-8 bytes of this JSON, compact (no spaces or newlines), with the keys in exactly this order, and the salt and IV strings copied unchanged from the file:

```
{"format":"ez-vault","v":1,"kdf":{"name":"PBKDF2-SHA256","iter":<iter>,"salt":"<salt>"},"cipher":{"name":"AES-256-GCM","iv":"<iv>"}}
```

In JavaScript that is `JSON.stringify({ format, v, kdf: { name, iter, salt }, cipher: { name, iv } })`. A tool that reorders keys or adds spaces gets different bytes, and decryption fails as if the passphrase were wrong.

## Step 4: decrypt

AES-256-GCM with:
- the key from step 2,
- the IV from `cipher.iv` (base64-decoded, 12 bytes),
- the additional data from step 3,
- `ct` base64-decoded. Its last 16 bytes are the GCM tag and everything before them is the ciphertext. WebCrypto takes them joined as they are. Libraries that want the tag separately (Python's `cryptography` takes them joined too, OpenSSL wants them split) need the last 16 bytes passed as the tag.

A wrong passphrase and a damaged file both fail the tag check. There's no way to tell them apart.

## Step 5: read the plaintext

UTF-8 JSON:

```json
{ "name": "Personal",
  "entries":    [{ "id": "<uuid>", "title": "", "username": "", "secret": "", "url": "", "notes": "", "tag": "login", "updated": "<ISO time>" }],
  "tombstones": [{ "id": "<uuid>", "deleted": "<ISO time>" }] }
```

`entries` holds the live accounts. `tombstones` only records deletions for merging and can be ignored. Secrets keep their exact text, line breaks included.

## If a vault file was overwritten or deleted

OneDrive keeps earlier versions of every file, so a vault overwritten by mistake (or by a bad sync) can usually be brought back:

1. Sign in at onedrive.com and open the folder that holds the vault.
2. Select the `.ezv` file, open its menu (the three dots) and choose **Version history**.
3. Pick a version from before the damage and choose **Restore**. Restoring makes it the current version again; the newer one stays in the history.
4. A deleted file is in the **Recycle bin** (left-hand menu). Select it and choose **Restore**.

Windows File Explorer and the Mac Finder offer the same **Version history** on the file's right-click menu when the OneDrive app is installed. After restoring, open the vault in the app (or with `scripts/decrypt.js`) to check it.
