using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Core.Storage;

namespace Vault.Core.Session;

/// <summary>
/// An unlocked vault. Every change is written to disk immediately (atomically), so auto-lock never loses work.
/// <see cref="Lock"/> (or <see cref="Dispose"/>) wipes the keys, the in-memory protector key and every sealed
/// value, and releases the file lock. Public members are thread-safe.
/// </summary>
public sealed class VaultSession : IDisposable
{
    private const int IntegrityKeyBytes = PayloadCodec.IntegrityKeyBytes;

    private readonly object _gate = new();
    private readonly RollbackAnchorStore _anchors;
    private readonly TimeProvider _time;
    private readonly List<VaultEntry> _entries = [];

    private FileStream? _fileLock;
    private VaultKeys? _keys;
    private SecureBuffer? _integrityKey;
    private MemoryProtector? _protector;

    private byte[] _vaultId = [];
    private byte[] _salt = [];
    private KdfParameters _kdf = KdfParameters.Default;
    private byte[]? _currentHeader;
    private ulong _highestKnownGeneration;

    // Second factor (TPM). The device secret is kept (guarded) while unlocked so the vault can be re-keyed on a
    // password change without touching the TPM again.
    private HardwareKeySlot? _hardwareSlot;
    private SecureBuffer? _deviceSecret;
    private SecureBuffer? _pendingRecoveryCode;

    private VaultSession(string path, RollbackAnchorStore anchors, TimeProvider? time)
    {
        FilePath = path;
        _anchors = anchors;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Raised once, after the session has been locked and wiped.</summary>
    public event EventHandler? Locked;

    public string FilePath { get; }

    /// <summary>The previous version of the vault, kept by every save.</summary>
    public string BackupPath => FilePath + ".bak";

    public bool IsLocked
    {
        get
        {
            lock (_gate)
            {
                return _keys is null;
            }
        }
    }

    public IntegrityReport Integrity { get; private set; } =
        new(IntegrityStatus.Verified, 0, null, DateTimeOffset.UnixEpoch);

    public VaultSettings Settings { get; private set; } = VaultSettings.Default;

    public KdfParameters Kdf => _kdf;

    public ulong Generation { get; private set; }

    public DateTimeOffset LastSavedAt { get; private set; }

    /// <summary>The vault requires a hardware (TPM) second factor or its recovery code.</summary>
    public bool HasHardwareKey => _hardwareSlot is not null;

    /// <summary>Name of the TPM key this vault is bound to, if any.</summary>
    public string? HardwareKeyName => _hardwareSlot?.KeyName;

    /// <summary>This session was unlocked with the recovery code instead of the TPM (offer to re-bind).</summary>
    public bool UnlockedWithRecoveryCode { get; private set; }

    /// <summary>A snapshot of the entries.</summary>
    public IReadOnlyList<VaultEntry> Entries
    {
        get
        {
            lock (_gate)
            {
                ThrowIfLocked();
                return _entries.ToArray();
            }
        }
    }

    /// <summary>Structural information about a vault file, read without any key (nothing secret).</summary>
    public static VaultFileInfo Inspect(string path)
    {
        path = LocalPathPolicy.Normalize(path);
        byte[]? header = VaultFileIO.TryReadHeader(path, VaultHeader.MaxHeaderSize, allowShorter: true);
        if (header is null)
        {
            throw new VaultFormatException("The file is too short to be a vault.");
        }

        VaultHeader parsed = VaultHeader.Parse(header);
        return new VaultFileInfo(parsed.HardwareKey is not null, parsed.Kdf, parsed.Generation, parsed.SavedAt);
    }

    /// <summary>
    /// Creates a new vault file. Fails if a file already exists at <paramref name="path"/>.
    /// With <paramref name="hardwareKey"/>, the vault is bound to that TPM as a second factor; collect the recovery
    /// code afterwards with <see cref="TakeNewRecoveryCode"/> and show it to the user.
    /// </summary>
    public static VaultSession Create(
        string path, ReadOnlySpan<byte> masterPassword, KdfParameters kdf, RollbackAnchorStore anchors,
        VaultSettings? settings = null, TimeProvider? time = null, IHardwareKeyProtector? hardwareKey = null)
    {
        ArgumentNullException.ThrowIfNull(kdf);
        ArgumentNullException.ThrowIfNull(anchors);
        kdf.Validate();
        settings ??= VaultSettings.Default;
        settings.Validate();

        path = LocalPathPolicy.Normalize(path);
        if (File.Exists(path))
        {
            throw new VaultPathException($"A file already exists at {path}. Open it instead, or choose another name.");
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var session = new VaultSession(path, anchors, time)
        {
            _vaultId = SecureRandom.GetBytes(VaultHeader.VaultIdSize),
            _salt = SecureRandom.GetBytes(Argon2id.SaltBytes),
            _kdf = kdf,
            Settings = settings,
        };

        string? createdKey = null;
        try
        {
            session._fileLock = AcquireFileLock(path);
            if (hardwareKey is not null)
            {
                session._deviceSecret = SecureBuffer.CreateRandom(HardwareKeySlot.DeviceSecretBytes);
                createdKey = hardwareKey.CreateKey();
                session._hardwareSlot = session.NewSlot(hardwareKey, createdKey, out session._pendingRecoveryCode);
            }

            session._keys = VaultKeys.Derive(masterPassword, session._salt, kdf, session.DeviceSecretSpan);
            session._integrityKey = SecureBuffer.CreateRandom(IntegrityKeyBytes);
            session._protector = new MemoryProtector();
            session.Persist(isNew: true);
            return session;
        }
        catch
        {
            session.ReleaseAll();
            if (createdKey is not null)
            {
                hardwareKey!.DeleteKey(createdKey);
            }

            throw;
        }
    }

    /// <summary>
    /// Opens and authenticates a vault. Check <see cref="Integrity"/> afterwards: if it
    /// <see cref="IntegrityReport.RequiresConfirmation"/>, warn the user and call
    /// <see cref="AcknowledgeIntegrityWarning"/> or <see cref="Lock"/>.
    /// </summary>
    /// <param name="hardwareKey">The TPM, for vaults bound to one.</param>
    /// <param name="recoveryCode">The recovery code as typed (UTF-8), to use instead of the TPM. Empty to use the TPM.</param>
    /// <exception cref="InvalidMasterPasswordException">Wrong password, or the header was modified.</exception>
    /// <exception cref="VaultTamperedException">The payload was modified.</exception>
    /// <exception cref="VaultFormatException">Not a vault, unsupported, or truncated.</exception>
    /// <exception cref="HardwareKeyUnavailableException">The vault needs a TPM key that is not available here.</exception>
    /// <exception cref="InvalidRecoveryCodeException">The recovery code is wrong.</exception>
    public static VaultSession Open(
        string path, ReadOnlySpan<byte> masterPassword, RollbackAnchorStore anchors, TimeProvider? time = null,
        IHardwareKeyProtector? hardwareKey = null, ReadOnlySpan<byte> recoveryCode = default)
    {
        ArgumentNullException.ThrowIfNull(anchors);
        path = LocalPathPolicy.Normalize(path);
        var session = new VaultSession(path, anchors, time);
        try
        {
            session._fileLock = AcquireFileLock(path);

            byte[] file = VaultFileIO.ReadAll(path);
            VaultHeader header = VaultHeader.Parse(file);
            int headerLength = header.Length;
            ReadOnlySpan<byte> headerBytes = file.AsSpan(0, headerLength);
            if (header.CiphertextLength != file.Length - headerLength)
            {
                throw new VaultFormatException("The file length does not match its header: data was truncated or appended.");
            }

            if (header.HardwareKey is { } slot)
            {
                session._hardwareSlot = slot;
                if (!recoveryCode.IsEmpty)
                {
                    using SecureBuffer code = RecoveryCode.Parse(recoveryCode);
                    session._deviceSecret = slot.UnwrapWithRecoveryCode(code.ReadOnlySpan, header.VaultId);
                    session.UnlockedWithRecoveryCode = true;
                }
                else
                {
                    if (hardwareKey is null)
                    {
                        throw new HardwareKeyUnavailableException(
                            "This vault requires the TPM of the PC it is bound to, and no TPM is available. Unlock it with your recovery code.");
                    }

                    session._deviceSecret = hardwareKey.Unwrap(slot.KeyName, slot.TpmWrapped);
                }
            }

            session._keys = VaultKeys.Derive(masterPassword, header.Salt, header.Kdf, session.DeviceSecretSpan);
            if (!session._keys.VerifyHeaderMac(headerBytes))
            {
                throw new InvalidMasterPasswordException();
            }

            session._protector = new MemoryProtector();
            PayloadCodec.Contents contents;
            using (var plaintext = new SecureBuffer((int)header.CiphertextLength - PayloadCipher.Overhead))
            {
                if (!PayloadCipher.TryDecrypt(session._keys, header.Nonce, file.AsSpan(headerLength), headerBytes, plaintext.Span))
                {
                    throw new VaultTamperedException();
                }

                contents = PayloadCodec.Decode(plaintext.ReadOnlySpan, session._protector);
            }

            session._integrityKey = contents.IntegrityKey;
            session._entries.AddRange(contents.Entries);
            session.Settings = contents.Settings;
            session._vaultId = header.VaultId;
            session._salt = header.Salt;
            session._kdf = header.Kdf;
            session._currentHeader = headerBytes.ToArray();
            session.Generation = header.Generation;
            session.LastSavedAt = header.SavedAt;

            Span<byte> headerHash = stackalloc byte[32];
            Blake2b.Hash(headerBytes, headerHash);
            IntegrityReport report = anchors.Check(header.VaultId, header.Generation, header.SavedAt, headerHash, session._integrityKey.ReadOnlySpan);
            session.Integrity = report;
            session._highestKnownGeneration = Math.Max(header.Generation, report.LastSeenGeneration ?? 0);
            if (!report.RequiresConfirmation)
            {
                session.TryRecordAnchor();
            }

            return session;
        }
        catch
        {
            session.ReleaseAll();
            throw;
        }
    }

    /// <summary>The user has seen the integrity warning and chose to continue: trust this file from now on.</summary>
    public void AcknowledgeIntegrityWarning()
    {
        lock (_gate)
        {
            ThrowIfLocked();
            Integrity = Integrity with { Acknowledged = true };
            TryRecordAnchor();
        }
    }

    public VaultEntry AddEntry(EntryDraft draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        lock (_gate)
        {
            ThrowIfLocked();
            draft.Validate();
            DateTimeOffset now = Now();
            var entry = new VaultEntry(Guid.NewGuid(), draft.Kind, now, now)
            {
                Title = draft.Title.Trim(),
                Username = draft.Username.Trim(),
                Url = draft.Url.Trim(),
                Secret = draft.NewSecret is { Length: > 0 } secret ? _protector!.Seal(secret.ReadOnlySpan) : null,
                Notes = draft.NewNotes is { Length: > 0 } notes ? _protector!.Seal(notes.ReadOnlySpan) : null,
            };

            _entries.Add(entry);
            try
            {
                Persist();
            }
            catch
            {
                _entries.Remove(entry);
                entry.Wipe();
                throw;
            }

            return entry;
        }
    }

    public void UpdateEntry(VaultEntry entry, EntryDraft draft)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(draft);
        lock (_gate)
        {
            ThrowIfLocked();
            draft.Validate();
            EnsureOwned(entry);

            var old = (entry.Kind, entry.Title, entry.Username, entry.Url, entry.Secret, entry.Notes, entry.Updated);
            SealedValue? newSecret = Replace(entry.Secret, draft.NewSecret);
            SealedValue? newNotes = Replace(entry.Notes, draft.NewNotes);

            entry.Kind = draft.Kind;
            entry.Title = draft.Title.Trim();
            entry.Username = draft.Username.Trim();
            entry.Url = draft.Url.Trim();
            entry.Secret = newSecret;
            entry.Notes = newNotes;
            entry.Updated = Now();

            try
            {
                Persist();
            }
            catch
            {
                (entry.Kind, entry.Title, entry.Username, entry.Url, entry.Secret, entry.Notes, entry.Updated) = old;
                WipeIfReplaced(newSecret, old.Secret);
                WipeIfReplaced(newNotes, old.Notes);
                throw;
            }

            WipeIfReplaced(old.Secret, newSecret);
            WipeIfReplaced(old.Notes, newNotes);
        }
    }

    public void DeleteEntry(VaultEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_gate)
        {
            ThrowIfLocked();
            int index = _entries.IndexOf(entry);
            if (index < 0)
            {
                throw new ArgumentException("The entry is not part of this vault.", nameof(entry));
            }

            _entries.RemoveAt(index);
            try
            {
                Persist();
            }
            catch
            {
                _entries.Insert(index, entry);
                throw;
            }

            entry.Wipe();
        }
    }

    public void UpdateSettings(VaultSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.Validate();
        lock (_gate)
        {
            ThrowIfLocked();
            VaultSettings old = Settings;
            Settings = settings;
            try
            {
                Persist();
            }
            catch
            {
                Settings = old;
                throw;
            }
        }
    }

    /// <summary>Decrypts the entry's secret into a guarded buffer the caller must dispose (empty if none).</summary>
    public SecureBuffer RevealSecret(VaultEntry entry) => Reveal(entry, static e => e.Secret);

    /// <summary>Decrypts the entry's notes into a guarded buffer the caller must dispose (empty if none).</summary>
    public SecureBuffer RevealNotes(VaultEntry entry) => Reveal(entry, static e => e.Notes);

    /// <summary>Checks a password against this vault (runs Argon2id; takes as long as unlocking).</summary>
    public bool VerifyMasterPassword(ReadOnlySpan<byte> password)
    {
        lock (_gate)
        {
            ThrowIfLocked();
            return VerifyMasterPasswordCore(password);
        }
    }

    /// <summary>
    /// Re-keys the vault under a new password and fresh salt (optionally with new Argon2id costs), then deletes
    /// the backup file, which would otherwise still be readable with the old password.
    /// </summary>
    /// <returns><c>false</c> if <paramref name="currentPassword"/> is wrong; nothing is changed.</returns>
    public bool ChangeMasterPassword(ReadOnlySpan<byte> currentPassword, ReadOnlySpan<byte> newPassword, KdfParameters kdf)
    {
        ArgumentNullException.ThrowIfNull(kdf);
        kdf.Validate();
        lock (_gate)
        {
            ThrowIfLocked();
            if (!VerifyMasterPasswordCore(currentPassword))
            {
                return false;
            }

            byte[] newSalt = SecureRandom.GetBytes(Argon2id.SaltBytes);
            VaultKeys newKeys = VaultKeys.Derive(newPassword, newSalt, kdf, DeviceSecretSpan);
            (VaultKeys oldKeys, byte[] oldSalt, KdfParameters oldKdf) = (_keys!, _salt, _kdf);
            (_keys, _salt, _kdf) = (newKeys, newSalt, kdf);
            try
            {
                Persist();
            }
            catch
            {
                (_keys, _salt, _kdf) = (oldKeys, oldSalt, oldKdf);
                newKeys.Dispose();
                throw;
            }

            oldKeys.Dispose();
            File.Delete(BackupPath);
            return true;
        }
    }

    /// <summary>
    /// The recovery code generated by <see cref="Create"/> (formatted ASCII, e.g. "7K2M-Q9XD-…"), handed out once.
    /// The caller must show it to the user and dispose the buffer. <c>null</c> if there is none.
    /// </summary>
    public SecureBuffer? TakeNewRecoveryCode()
    {
        lock (_gate)
        {
            SecureBuffer? code = _pendingRecoveryCode;
            _pendingRecoveryCode = null;
            return code;
        }
    }

    /// <summary>
    /// Binds the vault to a TPM as a second factor. From now on unlocking needs the password and this PC's TPM, or the
    /// password and the returned recovery code. The <c>.bak</c> file (protected by the password alone) is deleted.
    /// </summary>
    /// <returns>The formatted recovery code to show the user once, or <c>null</c> if the password is wrong.</returns>
    public SecureBuffer? EnableHardwareKey(ReadOnlySpan<byte> password, IHardwareKeyProtector hardwareKey)
    {
        ArgumentNullException.ThrowIfNull(hardwareKey);
        lock (_gate)
        {
            ThrowIfLocked();
            if (_hardwareSlot is not null)
            {
                throw new InvalidOperationException("The vault already has a hardware second factor.");
            }

            if (!VerifyMasterPasswordCore(password))
            {
                return null;
            }

            var deviceSecret = SecureBuffer.CreateRandom(HardwareKeySlot.DeviceSecretBytes);
            string keyName = hardwareKey.CreateKey();
            SecureBuffer? recoveryCode = null;
            VaultKeys? newKeys = null;
            VaultKeys oldKeys = _keys!;
            try
            {
                _deviceSecret = deviceSecret;
                _hardwareSlot = NewSlot(hardwareKey, keyName, out recoveryCode);
                newKeys = VaultKeys.Derive(password, _salt, _kdf, deviceSecret.ReadOnlySpan);
                _keys = newKeys;
                Persist();
            }
            catch
            {
                (_keys, _hardwareSlot, _deviceSecret) = (oldKeys, null, null);
                newKeys?.Dispose();
                deviceSecret.Dispose();
                recoveryCode?.Dispose();
                hardwareKey.DeleteKey(keyName);
                throw;
            }

            oldKeys.Dispose();
            File.Delete(BackupPath);
            return recoveryCode;
        }
    }

    /// <summary>Removes the hardware second factor (password only from now on) and deletes the TPM key.</summary>
    /// <returns><c>false</c> if the password is wrong; nothing is changed.</returns>
    public bool DisableHardwareKey(ReadOnlySpan<byte> password, IHardwareKeyProtector? hardwareKey)
    {
        lock (_gate)
        {
            ThrowIfLocked();
            if (_hardwareSlot is not { } slot)
            {
                return true;
            }

            if (!VerifyMasterPasswordCore(password))
            {
                return false;
            }

            VaultKeys newKeys = VaultKeys.Derive(password, _salt, _kdf);
            (VaultKeys oldKeys, SecureBuffer? oldSecret) = (_keys!, _deviceSecret);
            (_keys, _hardwareSlot, _deviceSecret) = (newKeys, null, null);
            try
            {
                Persist();
            }
            catch
            {
                (_keys, _hardwareSlot, _deviceSecret) = (oldKeys, slot, oldSecret);
                newKeys.Dispose();
                throw;
            }

            oldKeys.Dispose();
            oldSecret?.Dispose();
            UnlockedWithRecoveryCode = false;
            hardwareKey?.DeleteKey(slot.KeyName);
            return true;
        }
    }

    /// <summary>
    /// Re-binds the vault to this PC's TPM (after unlocking with the recovery code on a new PC or after a TPM clear).
    /// The device secret and recovery code are unchanged, so no password is needed and the vault key stays the same.
    /// </summary>
    public void RebindHardwareKey(IHardwareKeyProtector hardwareKey)
    {
        ArgumentNullException.ThrowIfNull(hardwareKey);
        lock (_gate)
        {
            ThrowIfLocked();
            if (_hardwareSlot is not { } oldSlot)
            {
                throw new InvalidOperationException("The vault has no hardware second factor.");
            }

            string keyName = hardwareKey.CreateKey();
            try
            {
                _hardwareSlot = oldSlot.WithTpmKey(keyName, hardwareKey.Wrap(keyName, _deviceSecret!.ReadOnlySpan));
                Persist();
            }
            catch
            {
                _hardwareSlot = oldSlot;
                hardwareKey.DeleteKey(keyName);
                throw;
            }

            hardwareKey.DeleteKey(oldSlot.KeyName); // stale key from before a TPM clear, if it still exists
            UnlockedWithRecoveryCode = false;
        }
    }

    /// <summary>
    /// Replaces the recovery code (e.g. if the old one may have been seen). The old code stops working for this file;
    /// the <c>.bak</c> file, which the old code could still open, is deleted.
    /// </summary>
    /// <returns>The new formatted recovery code, or <c>null</c> if the password is wrong.</returns>
    public SecureBuffer? RegenerateRecoveryCode(ReadOnlySpan<byte> password)
    {
        lock (_gate)
        {
            ThrowIfLocked();
            if (_hardwareSlot is not { } oldSlot)
            {
                throw new InvalidOperationException("The vault has no hardware second factor.");
            }

            if (!VerifyMasterPasswordCore(password))
            {
                return null;
            }

            using SecureBuffer code = RecoveryCode.Generate();
            _hardwareSlot = HardwareKeySlot.Create(oldSlot.KeyName, oldSlot.TpmWrapped, _deviceSecret!.ReadOnlySpan, code.ReadOnlySpan, _vaultId);
            try
            {
                Persist();
            }
            catch
            {
                _hardwareSlot = oldSlot;
                throw;
            }

            File.Delete(BackupPath);
            return RecoveryCode.Format(code.ReadOnlySpan);
        }
    }

    /// <summary>Wipes all key material and decrypted data and releases the file. Safe to call repeatedly.</summary>
    public void Lock()
    {
        bool wasUnlocked;
        lock (_gate)
        {
            wasUnlocked = _keys is not null;
            ReleaseAll();
        }

        if (wasUnlocked)
        {
            Locked?.Invoke(this, EventArgs.Empty);
        }
    }

    public void Dispose() => Lock();

    // -----------------------------------------------------------------------------------------

    private static FileStream AcquireFileLock(string path)
    {
        string lockPath = path + ".lock";
        try
        {
            // DeleteOnClose: the OS removes the lock file when the handle closes, even if the process crashes.
            return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, bufferSize: 1, FileOptions.DeleteOnClose);
        }
        catch (IOException) when (File.Exists(lockPath))
        {
            throw new VaultInUseException(path);
        }
    }

    private SecureBuffer Reveal(VaultEntry entry, Func<VaultEntry, SealedValue?> select)
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_gate)
        {
            ThrowIfLocked();
            EnsureOwned(entry);
            SealedValue? value = select(entry);
            return value is null ? new SecureBuffer(0) : _protector!.Unseal(value);
        }
    }

    private ReadOnlySpan<byte> DeviceSecretSpan => _deviceSecret is null ? default : _deviceSecret.ReadOnlySpan;

    private bool VerifyMasterPasswordCore(ReadOnlySpan<byte> password)
    {
        using VaultKeys candidate = VaultKeys.Derive(password, _salt, _kdf, DeviceSecretSpan);
        return candidate.VerifyHeaderMac(_currentHeader);
    }

    /// <summary>Wraps the current device secret with <paramref name="keyName"/> and with a fresh recovery code.</summary>
    private HardwareKeySlot NewSlot(IHardwareKeyProtector hardwareKey, string keyName, out SecureBuffer formattedRecoveryCode)
    {
        byte[] tpmWrapped = hardwareKey.Wrap(keyName, _deviceSecret!.ReadOnlySpan);
        using SecureBuffer code = RecoveryCode.Generate();
        HardwareKeySlot slot = HardwareKeySlot.Create(keyName, tpmWrapped, _deviceSecret.ReadOnlySpan, code.ReadOnlySpan, _vaultId);
        formattedRecoveryCode = RecoveryCode.Format(code.ReadOnlySpan);
        return slot;
    }

    private SealedValue? Replace(SealedValue? current, SecureBuffer? replacement) =>
        replacement is null ? current :
        replacement.Length == 0 ? null :
        _protector!.Seal(replacement.ReadOnlySpan);

    private static void WipeIfReplaced(SealedValue? candidate, SealedValue? keep)
    {
        if (candidate is not null && !ReferenceEquals(candidate, keep))
        {
            candidate.Wipe();
        }
    }

    private void EnsureOwned(VaultEntry entry)
    {
        if (!_entries.Contains(entry))
        {
            throw new ArgumentException("The entry is not part of this vault.", nameof(entry));
        }
    }

    private DateTimeOffset Now() => DateTimeOffset.FromUnixTimeMilliseconds(_time.GetUtcNow().ToUnixTimeMilliseconds());

    /// <summary>Encrypts and atomically writes the vault, then advances the rollback anchor.</summary>
    private void Persist(bool isNew = false)
    {
        // Never overwrite a file that changed underneath us (another tool, a sync client, an attacker).
        if (!isNew)
        {
            byte[]? onDisk = VaultFileIO.TryReadHeader(FilePath, _currentHeader!.Length);
            if (onDisk is null || !onDisk.AsSpan().SequenceEqual(_currentHeader))
            {
                throw new VaultConcurrencyException();
            }
        }

        ulong generation = checked(_highestKnownGeneration + 1);
        DateTimeOffset savedAt = Now();
        byte[] headerBytes;
        byte[] ciphertext;

        using (SecureBuffer plaintext = PayloadCodec.Encode(_integrityKey!.ReadOnlySpan, Settings, _entries, _protector!))
        {
            var header = new VaultHeader
            {
                Kdf = _kdf,
                Salt = _salt,
                VaultId = _vaultId,
                Generation = generation,
                SavedAt = savedAt,
                Nonce = SecureRandom.GetBytes(XChaCha20Poly1305.NonceSize),
                CiphertextLength = (uint)(plaintext.Length + PayloadCipher.Overhead),
                HardwareKey = _hardwareSlot,
            };

            headerBytes = header.ToBytesWithoutMac();
            _keys!.ComputeHeaderMac(headerBytes, headerBytes.AsSpan(VaultHeader.MacOffset, VaultHeader.MacSize));

            ciphertext = new byte[header.CiphertextLength];
            PayloadCipher.Encrypt(_keys, header.Nonce, plaintext.ReadOnlySpan, headerBytes, ciphertext);
        }

        VaultFileIO.WriteAtomic(FilePath, headerBytes, ciphertext, isNew ? null : BackupPath);

        _currentHeader = headerBytes;
        _highestKnownGeneration = generation;
        Generation = generation;
        LastSavedAt = savedAt;
        Integrity = new IntegrityReport(IntegrityStatus.Verified, generation, generation, savedAt);
        TryRecordAnchor();
    }

    private void TryRecordAnchor()
    {
        Span<byte> headerHash = stackalloc byte[32];
        Blake2b.Hash(_currentHeader, headerHash);
        try
        {
            _anchors.Record(_vaultId, Generation, headerHash, _integrityKey!.ReadOnlySpan);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The vault itself is safe; only rollback detection is degraded. Surface it instead of failing.
            Integrity = Integrity with { AnchorError = ex.Message };
        }
    }

    private void ThrowIfLocked()
    {
        if (_keys is null)
        {
            throw new VaultLockedException();
        }
    }

    private void ReleaseAll()
    {
        foreach (VaultEntry entry in _entries)
        {
            entry.Wipe();
        }

        _entries.Clear();
        _protector?.Dispose();
        _protector = null;
        _keys?.Dispose();
        _keys = null;
        _integrityKey?.Dispose();
        _integrityKey = null;
        _deviceSecret?.Dispose();
        _deviceSecret = null;
        _pendingRecoveryCode?.Dispose();
        _pendingRecoveryCode = null;
        _fileLock?.Dispose();
        _fileLock = null;
    }
}

/// <summary>What can be learned about a vault file without unlocking it.</summary>
public sealed record VaultFileInfo(bool RequiresHardwareKey, KdfParameters Kdf, ulong Generation, DateTimeOffset SavedAt);
