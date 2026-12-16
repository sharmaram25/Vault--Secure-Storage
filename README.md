<div align="center">

# 🔐 Vault

### An offline, hardware-bound password vault for Windows

**Passwords · API keys · Secure notes.** One encrypted file on your PC. No account, no cloud, no network.

[![Download for Windows](https://img.shields.io/badge/Download-Windows%20installer-0078D4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/sharmaram25/Vault--Secure-Storage/raw/master/release/Vault-Setup-x64.exe)

![.NET 10](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet&logoColor=white)
![Windows 10 | 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows&logoColor=white)
![Tests](https://img.shields.io/badge/tests-86%20passing-2ea44f)
![Network](https://img.shields.io/badge/network%20access-none-b31b1b)
![Crypto](https://img.shields.io/badge/crypto-libsodium%20%2B%20TPM%202.0-6f42c1)

</div>

---

Most password managers ask you to trust a server. **Vault doesn't have one.** It is a native Windows app that keeps
your secrets in a single encrypted file. The app contains no networking code, and an automated test enforces that.
With a TPM, the file is also bound to your PC's hardware, so a stolen copy can't be opened anywhere else, even by
someone willing to guess passwords forever.

## ✨ Highlights

| | |
|---|---|
| 🧱 **Two ciphers, not one** | Every save is encrypted with **AES-256-GCM inside XChaCha20-Poly1305**, under independent 256-bit keys. Reading your data means breaking both. |
| 🔑 **Memory-hard key derivation** | **Argon2id** at 512 MiB and 3 passes by default, so every password guess costs about a second and half a gigabyte of RAM. |
| 🖥️ **Bound to your hardware** | An optional **TPM second factor**: the key also needs a secret that only this PC's TPM can unwrap. A one-time **recovery code** covers a lost TPM or a new PC. |
| ⚛️ **Quantum-resistant by design** | No public-key crypto protects the vault, so Shor's algorithm has nothing to break. 256-bit symmetric keys keep about 128-bit strength against Grover. |
| 🧹 **Secrets don't linger in RAM** | Keys live in locked, guard-paged memory and are wiped on lock. Entries stay encrypted in memory until you copy one. The master password never becomes a .NET string. |
| 🕵️ **Tamper- and rollback-evident** | Any modified byte is detected. So is swapping in an **older** valid copy of the vault, for example to undo a password change. |
| 🔒 **Locks itself** | After inactivity, on Win+L, on sleep or hibernate, when minimised, and on any unexpected error. |
| 📋 **Careful clipboard** | Copies never enter Windows Clipboard History or Cloud Clipboard, and are cleared after 20 seconds. |
| 🙈 **Invisible to screen capture** | Windows are excluded from screenshots, recordings, screen sharing and **Windows Recall**. |
| 🛡️ **Hardened process** | Other programs running as you can't read Vault's memory or inject code into it. Crash dumps never leave the PC. |
| 📴 **Zero network** | No networking code, which a test enforces, plus an optional Windows Firewall block set up by the installer. |

## 🧬 How your data is protected

```mermaid
flowchart LR
    PW["Master password"] -->|"Argon2id · 512 MiB · 3 passes"| PK["Password key"]
    TPM["This PC's TPM"] -->|"unwraps (RSA-OAEP)"| DS["Device secret · 256-bit"]
    RC["Recovery code"] -.->|"only if TPM is unavailable"| DS
    PK --> MIX{{"BLAKE2b"}}
    DS --> MIX
    MIX --> ROOT["Root key"]
    ROOT -->|"BLAKE2b KDF"| K1["XChaCha20-Poly1305 key"]
    ROOT -->|"BLAKE2b KDF"| K2["AES-256-GCM key (fresh per save)"]
    ROOT -->|"BLAKE2b KDF"| K3["Header MAC key"]
    K1 --> FILE[("vault file")]
    K2 --> FILE
    K3 --> FILE
```

- **Without a TPM factor,** the vault is protected by the password alone, at Argon2id cost.
- **With it,** an attacker needs your password **and** either your PC's TPM or your recovery code.
- The TPM only ever **adds** protection: if its RSA wrap were broken, you'd be back to password-only strength, never below.

The full design (key hierarchy, file format, threat model and known limits) is in **[docs/SECURITY.md](docs/SECURITY.md)**.

## ✅ Verified, not just claimed

| Claim | How it's checked |
|---|---|
| Any change to the file is detected | Tests flip bits in every header field, the payload and the authentication tags; truncated and extended files are rejected. |
| Both cipher layers really authenticate | A test re-wraps a tampered AES-GCM layer inside a *valid* XChaCha20 layer, and Vault still rejects it. |
| Rolling back to an old copy is caught | Rollback and fork tests, including across a master-password change. |
| Argon2id is correct | A known-answer vector matches an independent pure-C# implementation byte for byte, and is re-checked at every start-up. |
| The TPM binding works on real hardware | A test creates a real TPM key, opens a bound vault, deletes the key, and confirms the vault no longer opens. |
| There is no networking code | A test reads the compiled assemblies' metadata and fails on any `System.Net` reference or unexpected native DLL. |
| Locking wipes everything | Tests check that keys, entries and sealed values are gone after lock. |
| The file parser is robust | 4,000 fuzzed and mutated payloads; the only outcome is a clean format error. |
| Other processes can't read its memory | Checked against the running app from a non-admin process: memory read and write, thread injection and handle theft were all denied. |
| Dependencies can't be swapped | Package hashes are pinned in lock files, and a clean restore requires nuget.org's signatures. |

86 automated tests, plus a cryptographic self-test every time the app starts.

## 🚀 Get started

1. **[Download the installer](https://github.com/sharmaram25/Vault--Secure-Storage/raw/master/release/Vault-Setup-x64.exe)** and run it. It verifies itself after installing.
   No .NET or other runtime is needed (Windows 10 2004+ or Windows 11, 64-bit).
2. **Create your vault** with a long master password. Five or more random words is a good choice.
3. Keep **"Also require this PC's TPM"** ticked, and **write down the recovery code** it shows you once.
4. Add passwords, API keys and notes. Every change is saved instantly; `Ctrl+L` locks, `Ctrl+F` searches.

> **"Windows protected your PC"?** The installer isn't code-signed yet. Click **More info → Run anyway**, after
> checking that `Get-FileHash .\Vault-Setup-x64.exe` matches [SHA256SUMS.txt](https://github.com/sharmaram25/Vault--Secure-Storage/raw/master/release/SHA256SUMS.txt)

<details>
<summary><b>Where is my data, and how do I back it up?</b></summary>

- **Default location:** `%LOCALAPPDATA%\OfflineVault\default.vault`. This folder stays local, unlike Documents and
  Desktop, which OneDrive often syncs. You can choose any local or removable drive; network locations are refused.
- **Backup:** copy the `.vault` file; it's fully encrypted. Restoring an older copy shows a *rollback* warning, which
  is expected.
- **New PC:** copy the file over, then unlock with your password plus the recovery code. Vault then offers to bind
  itself to the new PC's TPM.
- **Uninstalling** removes the app and its firewall rules. It never deletes your vaults.

</details>

## 🛠️ Build from source

Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download). Only the first build needs internet access, to fetch
packages; after that, building and running are fully offline.

```powershell
dotnet test Vault.Tests/Vault.Tests.csproj   # 86 tests
dotnet run --project Vault.Desktop           # run from source
./scripts/build-installer.ps1                # verified restore → tests → self-contained build → self-test → installer + zip
```

`build-installer.ps1` needs [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`). It writes
the installer, a portable zip and `SHA256SUMS.txt` to `artifacts/release/`, and copies the installer and its checksum
into `release/`; commit that folder to update the download link. Add `-Arch arm64` for ARM PCs.

## 🧩 Architecture

```
Vault.Core/        Cross-platform engine: no UI, no networking
  Crypto/          libsodium bindings, guarded memory, Argon2id, XChaCha20-Poly1305, BLAKE2b, TPM keys, self-test
  Storage/         File header and TPM slot, cascade cipher, payload format, atomic writes, rollback anchors
  Session/         Unlock / lock / save, auto-lock timer
Vault.Desktop/     WPF app (Fluent UI): secure clipboard, capture exclusion, process hardening
Vault.Tests/       xUnit: crypto, tampering, rollback, TPM, zeroisation, zero-network, UI
installer/         Inno Setup installer
scripts/           build-installer.ps1, publish.ps1, Block-VaultNetwork.ps1
docs/SECURITY.md   Threat model, cryptographic design, file format
```

**Built with:** C# / .NET 10 · WPF · libsodium 1.0.22 · Windows CNG and TPM 2.0 · AES-NI via CNG · xUnit · Inno Setup

## ⚖️ What Vault can't protect against

No vault can protect you from malware running as **administrator**, a **keylogger** active while you type, or
someone who has both your password and your recovery code. Values you choose to *reveal* on screen briefly exist as
ordinary .NET strings. All of this is detailed in [docs/SECURITY.md](docs/SECURITY.md). Vault has not been
independently audited.

---

<sub>Vault began as a Blazor + Supabase web app and was rebuilt from scratch as an offline desktop vault. The earlier
versions are in the git history and should not be used.</sub>
