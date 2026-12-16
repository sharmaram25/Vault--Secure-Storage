using System.Buffers.Binary;
using Vault.Core.Crypto;

namespace Vault.Core.Storage;

/// <summary>
/// Vault header: a fixed 128-byte part, optionally followed by a hardware-key slot (all integers little-endian):
/// <code>
///   0   8  magic            89 56 4C 54 0D 0A 1A 0A  ("\x89VLT\r\n\x1A\n")
///   8   2  format version   1
///  10   1  cipher suite     1 = Argon2id / XChaCha20-Poly1305 ∘ AES-256-GCM cascade / BLAKE2b
///  11   1  flags            bit 0: a hardware-key (TPM) slot follows the fixed part; other bits 0
///  12   4  Argon2id passes
///  16   4  Argon2id memory  KiB
///  20  16  Argon2id salt
///  36  16  vault id         random, stable for the life of the vault
///  52   8  generation       +1 on every save (rollback detection)
///  60   8  saved at         Unix ms
///  68  24  payload nonce    random per save
///  92   4  ciphertext length
///  96  32  header MAC       keyed BLAKE2b-256 over bytes 0-95 and the whole slot
/// 128   …  hardware-key slot (see <see cref="HardwareKeySlot"/>), present only if flags bit 0 is set
/// </code>
/// The complete header (fixed part + slot) is also the associated data of both AEAD layers.
/// </summary>
internal sealed class VaultHeader
{
    internal const int FixedSize = 128;
    internal const int MacOffset = 96;
    internal const int MacSize = 32;
    internal const ushort CurrentFormatVersion = 1;
    internal const byte SuiteArgon2idXChaCha20Poly1305Blake2b = 1;
    internal const byte FlagHardwareKeySlot = 0x01;
    internal const int VaultIdSize = 16;
    internal const uint MaxCiphertextBytes = 256 * 1024 * 1024;

    /// <summary>Upper bound on the full header, so a reader never needs to load more than this to parse it.</summary>
    internal const int MaxHeaderSize = FixedSize + HardwareKeySlot.MaxSize;

    internal static ReadOnlySpan<byte> Magic => [0x89, (byte)'V', (byte)'L', (byte)'T', 0x0D, 0x0A, 0x1A, 0x0A];

    public required KdfParameters Kdf { get; init; }

    public required byte[] Salt { get; init; }

    public required byte[] VaultId { get; init; }

    public required ulong Generation { get; init; }

    public required DateTimeOffset SavedAt { get; init; }

    public required byte[] Nonce { get; init; }

    public required uint CiphertextLength { get; init; }

    public HardwareKeySlot? HardwareKey { get; init; }

    /// <summary>Fixed part plus slot.</summary>
    public int Length => FixedSize + (HardwareKey?.SerializedLength ?? 0);

    /// <summary>Serialises everything except the MAC, whose 32 bytes are left zero for the caller to fill.</summary>
    public byte[] ToBytesWithoutMac()
    {
        byte[] bytes = new byte[Length];
        Span<byte> d = bytes;
        Magic.CopyTo(d);
        BinaryPrimitives.WriteUInt16LittleEndian(d[8..], CurrentFormatVersion);
        d[10] = SuiteArgon2idXChaCha20Poly1305Blake2b;
        d[11] = HardwareKey is null ? (byte)0 : FlagHardwareKeySlot;
        BinaryPrimitives.WriteUInt32LittleEndian(d[12..], Kdf.Iterations);
        BinaryPrimitives.WriteUInt32LittleEndian(d[16..], Kdf.MemoryKiB);
        Salt.CopyTo(d[20..36]);
        VaultId.CopyTo(d[36..52]);
        BinaryPrimitives.WriteUInt64LittleEndian(d[52..], Generation);
        BinaryPrimitives.WriteInt64LittleEndian(d[60..], SavedAt.ToUnixTimeMilliseconds());
        Nonce.CopyTo(d[68..92]);
        BinaryPrimitives.WriteUInt32LittleEndian(d[92..], CiphertextLength);
        HardwareKey?.WriteTo(d[FixedSize..]);
        return bytes;
    }

    /// <summary>Structural validation only; authenticity is checked later with the derived keys.</summary>
    public static VaultHeader Parse(ReadOnlySpan<byte> source)
    {
        if (source.Length < FixedSize || !source.StartsWith(Magic))
        {
            throw new VaultFormatException("This is not a vault file.");
        }

        ushort version = BinaryPrimitives.ReadUInt16LittleEndian(source[8..]);
        if (version != CurrentFormatVersion)
        {
            throw new VaultFormatException($"Unsupported vault format version {version}.");
        }

        byte flags = source[11];
        if (source[10] != SuiteArgon2idXChaCha20Poly1305Blake2b || (flags & ~FlagHardwareKeySlot) != 0)
        {
            throw new VaultFormatException("Unsupported cipher suite or flags in the vault header.");
        }

        var kdf = new KdfParameters(
            BinaryPrimitives.ReadUInt32LittleEndian(source[12..]),
            BinaryPrimitives.ReadUInt32LittleEndian(source[16..]));

        // Bounds are enforced before any work is done, so a modified header cannot make us allocate
        // terabytes or spin for hours.
        if (!kdf.IsWithinBounds)
        {
            throw new VaultFormatException($"The key-derivation parameters in the header are out of range ({kdf}).");
        }

        long savedAtMs = BinaryPrimitives.ReadInt64LittleEndian(source[60..]);
        DateTimeOffset savedAt;
        try
        {
            savedAt = DateTimeOffset.FromUnixTimeMilliseconds(savedAtMs);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new VaultFormatException("The header timestamp is invalid.", ex);
        }

        uint ciphertextLength = BinaryPrimitives.ReadUInt32LittleEndian(source[92..]);
        if (ciphertextLength < PayloadCipher.Overhead || ciphertextLength > MaxCiphertextBytes)
        {
            throw new VaultFormatException("The header ciphertext length is invalid.");
        }

        return new VaultHeader
        {
            Kdf = kdf,
            Salt = source[20..36].ToArray(),
            VaultId = source[36..52].ToArray(),
            Generation = BinaryPrimitives.ReadUInt64LittleEndian(source[52..]),
            SavedAt = savedAt,
            Nonce = source[68..92].ToArray(),
            CiphertextLength = ciphertextLength,
            HardwareKey = (flags & FlagHardwareKeySlot) != 0 ? HardwareKeySlot.Parse(source[FixedSize..]) : null,
        };
    }
}

/// <summary>
/// Second-factor slot. A random 256-bit device secret is stored twice, never in the clear:
/// <list type="bullet">
///   <item>wrapped by a non-exportable RSA key inside this PC's TPM (RSA-OAEP-SHA256), for everyday unlocking;</item>
///   <item>wrapped with XChaCha20-Poly1305 under a key derived from a 160-bit recovery code, for when the TPM is
///   unavailable (new PC, cleared TPM).</item>
/// </list>
/// The device secret is mixed into the Argon2id output, so the vault key needs the password <em>and</em> either the
/// TPM or the recovery code.
/// <code>
///   u16 slot length (including this field)   u8 slot version (1)
///   u8  key-name length, key name (ASCII [A-Za-z0-9-])
///   u16 TPM-wrapped length, TPM-wrapped device secret
///   24  recovery nonce
///   48  recovery-wrapped device secret (32 + 16-byte tag)
/// </code>
/// </summary>
internal sealed class HardwareKeySlot
{
    internal const int DeviceSecretBytes = 32;
    private const byte SlotVersion = 1;
    private const int MaxKeyNameLength = 96;
    private const int MaxWrappedLength = 1024;
    private const int RecoveryWrappedLength = DeviceSecretBytes + XChaCha20Poly1305.TagSize;
    internal const int MaxSize = 2 + 1 + 1 + MaxKeyNameLength + 2 + MaxWrappedLength + XChaCha20Poly1305.NonceSize + RecoveryWrappedLength;

    public HardwareKeySlot(string keyName, byte[] tpmWrapped, byte[] recoveryNonce, byte[] recoveryWrapped)
    {
        if (keyName.Length is 0 or > MaxKeyNameLength || !keyName.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
        {
            throw new ArgumentException("Invalid hardware key name.", nameof(keyName));
        }

        if (tpmWrapped.Length is 0 or > MaxWrappedLength || recoveryNonce.Length != XChaCha20Poly1305.NonceSize ||
            recoveryWrapped.Length != RecoveryWrappedLength)
        {
            throw new ArgumentException("Invalid hardware key slot contents.");
        }

        KeyName = keyName;
        TpmWrapped = tpmWrapped;
        RecoveryNonce = recoveryNonce;
        RecoveryWrapped = recoveryWrapped;
    }

    public string KeyName { get; }

    public byte[] TpmWrapped { get; }

    public byte[] RecoveryNonce { get; }

    public byte[] RecoveryWrapped { get; }

    public int SerializedLength => 2 + 1 + 1 + KeyName.Length + 2 + TpmWrapped.Length + RecoveryNonce.Length + RecoveryWrapped.Length;

    /// <summary>Creates a slot for <paramref name="deviceSecret"/>: wraps it with the recovery code (the TPM wrap is supplied).</summary>
    public static HardwareKeySlot Create(
        string keyName, byte[] tpmWrapped, ReadOnlySpan<byte> deviceSecret, ReadOnlySpan<byte> recoveryCode, ReadOnlySpan<byte> vaultId)
    {
        byte[] nonce = SecureRandom.GetBytes(XChaCha20Poly1305.NonceSize);
        byte[] wrapped = new byte[RecoveryWrappedLength];
        using (SecureBuffer kek = RecoveryKek(recoveryCode, vaultId))
        {
            XChaCha20Poly1305.Encrypt(kek.ReadOnlySpan, nonce, deviceSecret, RecoveryAd(vaultId), wrapped);
        }

        return new HardwareKeySlot(keyName, tpmWrapped, nonce, wrapped);
    }

    public HardwareKeySlot WithTpmKey(string keyName, byte[] tpmWrapped) => new(keyName, tpmWrapped, RecoveryNonce, RecoveryWrapped);

    /// <summary>Recovers the device secret with the recovery code (its raw 20 bytes).</summary>
    /// <exception cref="InvalidRecoveryCodeException">The code does not unwrap this slot.</exception>
    public SecureBuffer UnwrapWithRecoveryCode(ReadOnlySpan<byte> recoveryCode, ReadOnlySpan<byte> vaultId)
    {
        var secret = new SecureBuffer(DeviceSecretBytes);
        using SecureBuffer kek = RecoveryKek(recoveryCode, vaultId);
        if (!XChaCha20Poly1305.TryDecrypt(kek.ReadOnlySpan, RecoveryNonce, RecoveryWrapped, RecoveryAd(vaultId), secret.Span))
        {
            secret.Dispose();
            throw new InvalidRecoveryCodeException();
        }

        return secret;
    }

    public void WriteTo(Span<byte> d)
    {
        int p = 0;
        BinaryPrimitives.WriteUInt16LittleEndian(d[p..], (ushort)SerializedLength);
        p += 2;
        d[p++] = SlotVersion;
        d[p++] = (byte)KeyName.Length;
        p += System.Text.Encoding.ASCII.GetBytes(KeyName, d[p..]);
        BinaryPrimitives.WriteUInt16LittleEndian(d[p..], (ushort)TpmWrapped.Length);
        p += 2;
        TpmWrapped.CopyTo(d[p..]);
        p += TpmWrapped.Length;
        RecoveryNonce.CopyTo(d[p..]);
        p += RecoveryNonce.Length;
        RecoveryWrapped.CopyTo(d[p..]);
    }

    public static HardwareKeySlot Parse(ReadOnlySpan<byte> s)
    {
        try
        {
            int length = BinaryPrimitives.ReadUInt16LittleEndian(s);
            if (length > MaxSize || length > s.Length || s[2] != SlotVersion)
            {
                throw new VaultFormatException("The hardware-key slot is invalid.");
            }

            ReadOnlySpan<byte> slot = s[..length];
            int p = 3;
            int nameLength = slot[p++];
            string keyName = System.Text.Encoding.ASCII.GetString(slot.Slice(p, nameLength));
            p += nameLength;
            int wrappedLength = BinaryPrimitives.ReadUInt16LittleEndian(slot[p..]);
            p += 2;
            byte[] tpmWrapped = slot.Slice(p, wrappedLength).ToArray();
            p += wrappedLength;
            byte[] nonce = slot.Slice(p, XChaCha20Poly1305.NonceSize).ToArray();
            p += XChaCha20Poly1305.NonceSize;
            byte[] recovery = slot.Slice(p, RecoveryWrappedLength).ToArray();
            p += RecoveryWrappedLength;
            if (p != length)
            {
                throw new VaultFormatException("The hardware-key slot length is inconsistent.");
            }

            return new HardwareKeySlot(keyName, tpmWrapped, nonce, recovery);
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException)
        {
            throw new VaultFormatException("The hardware-key slot is invalid.", ex);
        }
    }

    private static SecureBuffer RecoveryKek(ReadOnlySpan<byte> recoveryCode, ReadOnlySpan<byte> vaultId)
    {
        Span<byte> input = stackalloc byte[16 + VaultHeader.VaultIdSize];
        "VaultRecoveryKEK"u8.CopyTo(input);
        vaultId.CopyTo(input[16..]);
        var kek = new SecureBuffer(XChaCha20Poly1305.KeySize);
        Blake2b.Hash(input, kek.Span, recoveryCode);
        return kek;
    }

    private static byte[] RecoveryAd(ReadOnlySpan<byte> vaultId) => [.. "VaultRecovery"u8, .. vaultId];
}
