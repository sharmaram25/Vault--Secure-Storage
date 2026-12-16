# Vault security design

This document describes what Vault protects against, how, and what it does not protect against. It
reflects the code in this repository; where a claim is enforced by a test, the test is named.

> Vault has not had an independent security audit.

## 1. Threat model

**Protected against**

| Threat | Mitigation |
|---|---|
| Theft or copying of the vault file (lost laptop, backup leak, cloud upload) | Argon2id + cascade AEAD. Offline guessing costs about 1 s and 512 MiB of RAM per guess at the default settings. With the TPM second factor (§2.6), a copied file cannot be attacked at all without this PC's TPM or the recovery code. |
| Modification of the vault file (bit flips, truncation, appended data, edited header) | Header MAC, two authenticated encryption layers, strict structural checks (`VaultSessionTests`). |
| Replacing the vault with an older valid copy (undoing a password rotation) | Generation counter + MAC'd rollback anchor (`RollbackTests`). |
| Two diverged copies swapped in | Fork detection (`RollbackTests.Divergent_copies_…`). |
| A cryptanalytic break of one cipher, including a future one | AES-256-GCM inside XChaCha20-Poly1305 under independent keys (`CryptoTests.Cascade_*`). |
| Quantum computers | Symmetric-only design; see §2.4. |
| Shoulder-surfing or an unattended unlocked PC | Auto-lock on inactivity, Win+L, sleep and minimise; secrets are masked until revealed, and revealed values hide after 20 s. |
| Clipboard leakage (history, cloud sync, clipboard managers, lingering values) | Exclusion formats + auto-clear (§5.3). |
| Screenshots, screen recording, screen sharing, Windows Recall | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on every window. |
| Same-user, non-elevated malware reading the process's memory or injecting code | Restrictive process DACL, extension points disabled, untrusted DLL loads blocked (§6). Verified by opening the running app from a de-elevated process: memory read and write, thread creation, handle duplication and DACL rewrite were all denied. |
| Secrets in crash dumps sent to Microsoft | The executable is excluded from Windows Error Reporting; the dialog is suppressed. |
| Any network exfiltration by the app | No networking code (`ZeroNetworkTests`), network paths refused, optional firewall rules. |
| Tampered or substituted build dependencies | Lock files with content hashes; nuget.org repository signatures required (§7). |

**Not protected against.** No software vault can protect against these:

- Malware running as **administrator, SYSTEM or in the kernel** (it can bypass any DACL, read all memory, or install a driver).
- A **keylogger** or screen scraper active while you type the master password or view a secret.
- Someone who learns your master password **and** obtains the vault file or a copy of it.
- An attacker with full disk access who rolls back **both** the vault and its anchor (§4).
- Physical attacks on RAM while the vault is unlocked (cold boot, DMA from a malicious device without Kernel DMA Protection).
- Forgetting the master password: there is no recovery, by design.

Recommended platform settings: BitLocker (this also encrypts the page and hibernation files), Secure Boot, Kernel DMA
Protection, a standard (non-admin) daily account, and Windows Hello or a strong Windows password.

## 2. Cryptography

All primitives come from **libsodium 1.0.22** (official build), except AES-256-GCM, which comes from Windows CNG
through .NET's `AesGcm`.

### 2.1 Key hierarchy

```
master password (UTF-8, never a .NET string)
        │  Argon2id v1.3   salt: 16 random bytes, new on every password change
        │                  cost: t=3, m=512 MiB, p=1 by default (bounded to t 2–64, m 64 MiB–4 GiB)
        ▼
root key (32 B) ── wiped immediately after sub-key derivation
        │  crypto_kdf (BLAKE2b), context "VaultKDF"
        ├─ id 1 → XChaCha20-Poly1305 key   (outer layer)
        ├─ id 2 → header MAC key            (keyed BLAKE2b-256)
        └─ id 3 → inner-layer master key ─ BLAKE2b-512(key, "VaultAES" ‖ nonce) → AES-256-GCM key ‖ 96-bit nonce (new per save)

integrity key (32 random bytes, stored inside the encrypted payload, stable for the life of the vault)
        └─ keyed BLAKE2b-256 MAC over rollback anchors
```

### 2.2 Saving

For every save:
1. A fresh random 192-bit nonce is generated.
2. The payload is padded to a multiple of 4 KiB (ISO/IEC 7816-4), which hides its exact size.
3. The padded payload is encrypted with AES-256-GCM under the per-save derived key.
4. The result is encrypted again with XChaCha20-Poly1305.

Both layers use the complete 128-byte header as associated data. Total overhead is 32 bytes of tags.

Why a cascade: the two ciphers are structurally unrelated (an ARX stream cipher and an AES block cipher). With
independent keys, recovering the plaintext needs breaks of both. Deriving the AES key from the 192-bit nonce means
AES-GCM's 96-bit nonce-collision limit never applies. `Cascade_inner_layer_is_authenticated_independently_of_the_outer_layer`
re-wraps a modified inner layer under a valid outer layer and checks that it is still rejected.

### 2.3 Opening

Checks run in this order, failing fast and closed:
1. **Structure:** magic, version, suite and flags; KDF parameters within bounds *before* any work is done (so a
   modified header cannot cause a 4 TiB allocation); ciphertext length equal to file length.
2. **Argon2id**, then the **header MAC**. If the MAC fails, the result is "wrong password or modified header";
   the two cases cannot be told apart, because the MAC key comes from the password.
3. **Outer, then inner, AEAD.** If either fails, the result is "contents modified". The password must already have
   been correct, so this is unambiguously tampering or corruption.
4. **Strict payload decoding:** bounds-checked; unknown or duplicate fields are rejected (fuzzed in `PayloadCodecTests`).
5. **Rollback check** (§4).

### 2.4 Quantum resistance

- There is **no public-key cryptography**: no RSA, ECDH or signatures. Shor's algorithm therefore has nothing to break.
- Grover's algorithm at best halves symmetric security: 256-bit keys keep about 128-bit post-quantum security.
  AES-256 is in NIST's highest post-quantum security category.
- Poly1305 and GHASH are one-time MACs with information-theoretic forgery bounds. The keyed BLAKE2b-256 MACs keep
  about 128-bit security against quantum attacks.
- **The real limit is the master password.** Even a quadratic quantum speed-up does little against a memory-hard
  function, but a weak password stays weak. Use at least 80 bits of entropy, e.g. 7 random words from a diceware list.

### 2.5 Verification

`CryptoSelfTest` runs at every start-up and in `--self-test`. It checks:
- the RFC 7693 BLAKE2b-512 test vector;
- an Argon2id known answer, which was cross-checked against an independent pure-C# implementation
  (Konscious.Security.Cryptography.Argon2) and matches byte for byte;
- cascade round-trip, encryption and tamper rejection;
- the in-memory protector.

On startup, libsodium's compile-time constants are also checked against the loaded binary.

### 2.6 TPM second factor

When enabled (the default on PCs with a TPM), a random 256-bit **device secret** is mixed into the key:

```
root key = BLAKE2b-256(key = Argon2id(password, salt), "VaultHWKeyv1" ‖ device secret)
```

The device secret is stored in the header slot twice, never in the clear:

1. **TPM wrap:** RSA-OAEP-SHA256 under an RSA-2048 key created **inside the TPM** through the Windows "Microsoft
   Platform Crypto Provider". The key is non-exportable and bound to this TPM and Windows user.
2. **Recovery wrap:** XChaCha20-Poly1305 under `BLAKE2b-256(key = recovery code, "VaultRecoveryKEK" ‖ vault id)`,
   where the recovery code has 160 random bits. It is shown once, as 32 Crockford base-32 characters.

Unlocking therefore needs **the password and the TPM**, or **the password and the recovery code**. Properties:

- A copy of the vault file (backup, cloud, stolen disk image) is useless elsewhere, even with a weak password and
  unlimited guessing. Password guessing is only possible on this PC as this Windows user, at Argon2id speed.
- **Quantum:** RSA is not quantum-safe, but the TPM is an *added* factor. Breaking the wrap only reduces an attacker
  to the password-only case, which keeps its full symmetric, post-quantum strength. The combination is never weaker
  than the password alone.
- Not protection against malware running as you **on this PC**: it can use the TPM key just as Vault does. The TPM
  factor is device binding, not user presence.
- Enabling the factor, rotating the recovery code and changing the password all delete the `.bak` file, which
  would otherwise remain readable under the old factors. Re-binding to a new PC's TPM keeps the device secret and the
  recovery code. Disabling the factor deletes the TPM key.

## 3. File format

All integers are little-endian.

```
offset size  field
   0    8   magic 89 56 4C 54 0D 0A 1A 0A   ("\x89VLT\r\n\x1A\n": detects text-mode corruption)
   8    2   format version = 1
  10    1   cipher suite = 1  (Argon2id / AES-256-GCM ∘ XChaCha20-Poly1305 / BLAKE2b)
  11    1   flags (bit 0: TPM slot follows the fixed header)
  12    4   Argon2id passes
  16    4   Argon2id memory (KiB)
  20   16   Argon2id salt
  36   16   vault id (random)
  52    8   generation (+1 per save)
  60    8   saved-at (Unix ms)
  68   24   nonce
  92    4   ciphertext length
  96   32   header MAC = BLAKE2b-256(header MAC key, bytes 0–95 ‖ slot)
 128    …   [TPM slot: key name, TPM-wrapped secret, recovery nonce, recovery-wrapped secret]
   …    …   ciphertext = XChaCha20-Poly1305(AES-256-GCM(padded payload))
```

The payload is a length-prefixed binary encoding (`PayloadCodec`):
- format version;
- integrity key;
- settings (auto-lock, clipboard timeout, lock-on-minimise), stored here so they can't be weakened by editing a file;
- entries.

Each entry has a kind, an id, created and updated timestamps, and the fields title, username, URL, secret and notes.
A binary codec is used instead of JSON so that no serializer makes hidden copies of secrets.

**Writes are atomic.** Vault writes a temp file in the same directory with write-through, flushes it to the device,
and swaps it in with `ReplaceFile`. The previous version is kept as `.bak`. A `.lock` file (exclusive,
delete-on-close) prevents two instances from editing the same vault. Before every save, the on-disk header is
compared with the one loaded: if something else changed the file, the save is refused (`VaultConcurrencyException`).

## 4. Rollback and fork detection

After each successful open or save, Vault writes an **anchor** to `%LOCALAPPDATA%\OfflineVault\anchors\<vault-id>.anchor`:

```
magic "VLTANCH1" ‖ vault id ‖ generation ‖ BLAKE2b-256(header) ‖ BLAKE2b-256-MAC(integrity key, preceding 64 bytes)
```

On open, the file is compared with the anchor:

| Result | Meaning | Action |
|---|---|---|
| `Verified` | The file's generation is at or past the anchor, and the header matches if the generations are equal | open |
| `FirstSeenOnThisDevice` | No anchor yet | open, noted in the status bar |
| `RollbackDetected` | The file is older than a version this device saw | warn and ask |
| `ForkDetected` | Same generation, different contents | warn and ask |
| `AnchorInvalid` | The anchor is corrupt or forged | warn and ask |

If you accept a warning, later saves continue from the highest generation seen, so other devices still see progress.
The integrity key lives inside the payload, so anchors keep working across master-password changes
(`Rollback_is_detected_even_across_a_master_password_change`).

**Limitation:** an attacker who can replace both the vault and the anchor directory is not detected. Without
trusted hardware storage (such as a TPM NV counter), no local design can prevent that.

## 5. Memory handling

### 5.1 What is protected

| Data | Where it lives | Wiped |
|---|---|---|
| Argon2id root key, sub-keys, integrity key | `SecureBuffer` (`sodium_malloc`: outside the GC heap, `VirtualLock`ed, guard pages, canary) | on lock or dispose; the finaliser backs this up |
| Decrypted payload while opening and saving | `SecureBuffer` | immediately after use |
| Secret and notes of every entry while unlocked | **Sealed**: XChaCha20-Poly1305 under a random per-session key held in a `SecureBuffer` | the per-session key is destroyed on lock, which makes every sealed value unrecoverable; the ciphertext blobs are zeroed too |
| Master password while typing | WPF `PasswordBox` (`SecureString`, encrypted in memory) → unmanaged UTF-16 (zeroed with `ZeroFreeGlobalAllocUnicode`) → `SecureBuffer` UTF-8 | immediately after key derivation |
| A secret being copied | `SecureBuffer` → Win32 clipboard memory, with no managed string | buffer wiped immediately |

On lock, Vault destroys the session (keys, protector, sealed values), clears every UI field, closes every dialog,
clears the clipboard if it still holds a copied value, releases the file lock, and forces a garbage collection.

### 5.2 Residual exposure (managed runtime limits)

.NET strings are immutable and cannot be wiped. These values exist as strings while in use, and stay in freed
heap memory until it is reused:

- **Titles, usernames and URLs** of all entries while unlocked (they are needed for the list and search).
- A **revealed** secret (after *Reveal*) and **notes** you open or edit. WPF text boxes only accept strings.
  Copying never creates a string.

To minimise this, secrets are never pre-filled into editors (empty means "keep"), generated passwords go straight
into guarded memory, and reveals auto-hide. Use **Copy** instead of **Reveal** when you can.

The managed heap can be paged to disk; keys and payload buffers are locked in RAM, but managed strings are not.
With BitLocker enabled, Windows encrypts the page file and the hibernation file.

### 5.3 Clipboard

Copy uses `OpenClipboard`/`SetClipboardData` directly and also sets these formats:
- `ExcludeClipboardContentFromMonitorProcessing`
- `CanIncludeInClipboardHistory = 0`
- `CanUploadToCloudClipboard = 0`
- `Clipboard Viewer Ignore`

This keeps the value out of Win+V history, out of cross-device Cloud Clipboard sync, and away from well-behaved
clipboard managers. The clipboard is cleared after the timeout and on lock, but only if it still holds the value Vault
copied (checked with the clipboard sequence number). Any app that reads the clipboard while the value is present can
still see it.

## 6. Process hardening

Applied at start-up, before any secret is handled. The status is shown in Settings, and `--self-test` exits non-zero
if any step fails.

1. **Process DACL**: grants only `QUERY_LIMITED_INFORMATION | SYNCHRONIZE | TERMINATE` to your user and to
   `OWNER RIGHTS` (which stops the owner from simply rewriting the DACL), and full access to SYSTEM. Other
   non-elevated processes cannot read or write memory, create threads or duplicate handles. Administrators with
   `SeDebugPrivilege` are not affected; no DACL can stop them.
2. **Image-load policy**: no DLLs from remote (network) locations, none with a low mandatory label; System32 copies
   are preferred.
3. **Extension points disabled**: AppInit_DLLs, Winsock LSPs, global window-hook DLLs and legacy IMEs cannot load into
   the process. Modern TSF input methods are unaffected.
4. **Safe DLL search**: the working directory and `PATH` are removed from the search order.
5. **Crash data stays local**: the executable is excluded from Windows Error Reporting (a per-user registry
   setting) and the fault dialog is suppressed. Unhandled UI errors lock the vault first.

## 7. Zero network and supply chain

- **No networking code.** `ZeroNetworkTests` reads the metadata of `Vault.Core.dll` and `Vault.Desktop.dll`. The test
  fails on any `System.Net*`, `System.Web*` or `System.ServiceModel*` type or assembly reference, and on any P/Invoke
  outside an allow-list (`libsodium`, `kernel32`, `user32`, `advapi32`, `wer`).
- **Local storage only.** UNC paths, device paths and mapped network drives are refused before any file-system call
  (`LocalPathPolicy`). Defaults use `%LOCALAPPDATA%`, which does not roam.
- **OS backstop.** The installer (default option), or `scripts/Block-VaultNetwork.ps1`, adds inbound and outbound Windows Firewall block
  rules for the executable.
- **Dependencies.** At runtime, the only dependency is the official libsodium build (ISC licence, published by its
  author); the .NET runtime is bundled in the self-contained build. `packages.lock.json` pins exact versions and
  SHA-512 content hashes. `nuget.config` maps every package to nuget.org only and requires a valid nuget.org repository
  signature from pinned certificates. CI (`ContinuousIntegrationBuild=true`) and `scripts/publish.ps1` restore in
  locked mode. Release output gets a `SHA256SUMS.txt`.

## 8. Operational guidance

- Use a master password you use nowhere else, with ≥ 80 bits of entropy.
- Keep the default "Strong" Argon2id setting, or "Paranoid" if you have the RAM.
- Back up the `.vault` file to offline media. After a master-password change, older backups still open with the old password.
- Keep anchors in `%LOCALAPPDATA%` (the default) and the vault wherever you like. Keeping them apart is what makes rollback detection work.
- Run Vault from a standard (non-administrator) account.
