# Vault: offline encrypted vault for Windows

A desktop vault for **passwords, API keys and sensitive notes** that never touches the network. Everything is
stored in one encrypted file on your PC; there is no account, no server, no sync, no telemetry and no update check.


## Security at a glance

| Area | What Vault does |
|---|---|
| **Key derivation** | Argon2id (memory-hard). Default 512 MiB, 3 passes (~1 s); presets from 256 MiB to 1 GiB. Random 128-bit salt. |
| **Encryption** | Cascade: **AES-256-GCM inside XChaCha20-Poly1305**, with independent 256-bit keys and a fresh AES key for every save. An attacker must break both ciphers. |
| **Quantum resistance** | No public-key cryptography anywhere, so Shor's algorithm has nothing to attack. 256-bit symmetric keys keep ~128-bit security against Grover. |
| **Tamper evidence** | Keyed BLAKE2b header MAC, both AEAD layers authenticate the full header, strict length checks, and **rollback/fork detection** with a generation counter and a MAC'd anchor stored apart from the vault. |
| **Memory** | Keys and decrypted data live in libsodium guarded memory (outside the GC heap, locked in RAM, guard pages, wiped on free). Secret fields stay *sealed* in memory under a per-session key until you copy or reveal one. The master password never becomes a .NET string. |
| **Auto-lock** | After inactivity (default 5 min), on Win+L / session disconnect, on sleep or hibernate (keys wiped before suspend), optionally on minimise, and on any unexpected error. |
| **Clipboard** | Copied via the raw Win32 API, excluded from Clipboard History, Cloud Clipboard and clipboard managers, and cleared automatically (default 20 s). |
| **Screen** | All windows are excluded from screenshots, screen recording, screen sharing and Windows Recall. |
| **Process** | Other non-admin processes running as you cannot read or write Vault's memory, inject threads or steal handles. Remote and low-integrity DLLs are blocked, the DLL search order is safe, legacy injection points are disabled, and crash reports stay local. |
| **Zero network** | No networking code, enforced by a test that inspects the compiled assemblies. Network paths are refused. An optional firewall script adds an OS-level block. |
| **Start-up checks** | Power-on self-test with known-answer tests (Argon2id, BLAKE2b) and cipher round-trip and tamper checks. Vault refuses to run if they fail. |
| **Supply chain** | One runtime dependency (official libsodium). Package versions and hashes are pinned in lock files, and nuget.org repository signatures are required. |

Full design, file format and threat model: **[docs/SECURITY.md](docs/SECURITY.md)**.

## Requirements

- Windows 10 version 2004 or later, or Windows 11; x64 or ARM64.
- To build: the [.NET 10 SDK](https://dotnet.microsoft.com/download). The first build downloads packages from nuget.org; after that, builds and the app itself work fully offline.

## Build, test, run

```powershell
dotnet test Vault.Tests/Vault.Tests.csproj     # 78 tests: crypto, tampering, rollback, zeroisation, zero-network, UI load
dotnet run --project Vault.Desktop             # run from source
./scripts/publish.ps1                          # locked restore → tests → self-contained build → self-test → SHA256SUMS
./scripts/Block-VaultNetwork.ps1 -ExePath artifacts/win-x64/Vault.Desktop.exe   # optional, as administrator
```

`scripts/publish.ps1` produces `artifacts/win-x64/` (or `-Runtime win-arm64`). The output is self-contained: copy the
folder anywhere, with no .NET install needed. Use the folder, not a single-file build: single-file builds extract native
DLLs to a temp directory at runtime. `Vault.Desktop.exe --self-test` re-runs the hardening and cryptographic checks
(exit code 0 = all passed).

## Using it

1. Start Vault. With no vault at the shown path, it offers to **create** one. Choose a long master password
   (at least 12 characters; five or more random words is better). **It cannot be recovered.**
2. Add **passwords**, **API keys** and **secure notes**. Every change is saved immediately and atomically.
3. **Copy** puts a secret on the clipboard for the configured time. **Reveal** shows it for 20 seconds.
4. The vault locks itself; `Ctrl+L` locks it now.

**Where data lives.** The default is `%LOCALAPPDATA%\OfflineVault\default.vault`. That folder is local and not
roamed, unlike Documents or Desktop, which OneDrive often syncs. You can pick any file on a local or removable
drive; network shares and mapped network drives are refused. Next to the vault you'll see `.bak` (the previous
version) and, while it's open, `.lock`. Rollback anchors are kept in `%LOCALAPPDATA%\OfflineVault\anchors`.

**Backups.** Copy the `.vault` file; it is fully encrypted. Opening an older backup shows a *rollback* warning,
which is expected after a restore.

**Changing the master password** re-encrypts the vault with a fresh salt and deletes the `.bak` file. Backups you
copied elsewhere can still be opened with the old password; delete them if the old password was compromised.

Shortcuts: `Ctrl+L` lock · `Ctrl+F` search · `Ctrl+N` new password.

## Project layout

```
Vault.Core/        Cross-platform library: no UI, no networking
  Crypto/          libsodium bindings, SecureBuffer, Argon2id, XChaCha20-Poly1305, BLAKE2b, MemoryProtector, self-test
  Storage/         File header, cascade cipher, payload codec, atomic I/O, local-path policy, rollback anchors
  Session/         VaultSession (unlock/lock/save), AutoLockTimer
  Model/           Entries, drafts, settings
  Security/        Password generator
Vault.Desktop/     WPF app: windows, secure clipboard, screen-capture exclusion, process hardening
Vault.Tests/       xUnit tests
scripts/           publish.ps1, Block-VaultNetwork.ps1
docs/SECURITY.md   Threat model, cryptographic design, file format
```

## Migrating from the web version

The previous version is in git history (`git log`), but it is not safe to keep using:

- The web client sent secret **content to Supabase in plaintext**. The project URL and anon key were hard-coded in the
  client. **Export anything you need from that Supabase project, then delete the project** (or at least the `secrets`
  table).
- The API encrypted with a **hard-coded AES key** (AES-CBC, no MAC). That key is in the repository, so any
  `vault.db` created by it, including the one that was committed, should be treated as plaintext.

There is no automatic importer; re-enter items through the app. If the repository has ever been public, consider
rewriting history to remove the old `vault.db` and secrets.
