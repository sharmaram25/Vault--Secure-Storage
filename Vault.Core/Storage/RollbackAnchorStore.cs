using System.Buffers.Binary;
using System.Security.Cryptography;
using Vault.Core.Crypto;

namespace Vault.Core.Storage;

public enum IntegrityStatus
{
    /// <summary>The file is the version this device last saw, or a newer one.</summary>
    Verified,

    /// <summary>No anchor exists for this vault on this device (first open here, or the anchor was deleted).</summary>
    FirstSeenOnThisDevice,

    /// <summary>The file is older than the last version this device saw: it was replaced with an old copy.</summary>
    RollbackDetected,

    /// <summary>The file has the same generation as the last version seen, but different contents.</summary>
    ForkDetected,

    /// <summary>The anchor exists but is corrupt or does not authenticate.</summary>
    AnchorInvalid,
}

public sealed record IntegrityReport(
    IntegrityStatus Status,
    ulong FileGeneration,
    ulong? LastSeenGeneration,
    DateTimeOffset FileSavedAt,
    bool Acknowledged = false,
    string? AnchorError = null)
{
    /// <summary>The user should be warned and asked before the vault is used.</summary>
    public bool RequiresConfirmation =>
        !Acknowledged && Status is IntegrityStatus.RollbackDetected or IntegrityStatus.ForkDetected or IntegrityStatus.AnchorInvalid;

    public string Summary => Status switch
    {
        IntegrityStatus.Verified => $"Integrity verified (generation {FileGeneration})",
        IntegrityStatus.FirstSeenOnThisDevice => $"Authenticated; first open on this device (generation {FileGeneration})",
        IntegrityStatus.RollbackDetected => $"ROLLBACK: file is generation {FileGeneration}, this device last saw {LastSeenGeneration}",
        IntegrityStatus.ForkDetected => $"FORK: a different version with generation {FileGeneration} was seen before",
        IntegrityStatus.AnchorInvalid => "Integrity anchor is corrupt or was modified",
        _ => Status.ToString(),
    };

    public string Explanation => Status switch
    {
        IntegrityStatus.RollbackDetected =>
            $"This vault file authenticates correctly, but it is OLDER than the version this computer last opened " +
            $"(generation {FileGeneration}, saved {FileSavedAt.LocalDateTime:g}, versus generation {LastSeenGeneration}). " +
            "Someone may have replaced it with an old copy to undo a change, such as a password you rotated. " +
            "If you restored a backup yourself, this is expected.",
        IntegrityStatus.ForkDetected =>
            $"This vault file authenticates correctly, but this computer has already seen a different version with the same " +
            $"generation ({FileGeneration}). Two copies of the vault were edited separately, or the file was swapped.",
        IntegrityStatus.AnchorInvalid =>
            "The local record used to detect rollbacks of this vault is corrupt or has been modified. " +
            "The vault itself authenticated correctly, but rollback protection could not be checked.",
        _ => Summary,
    };
}

/// <summary>
/// Rollback detection. After every successful open or save, the store records the vault's generation and
/// header hash in a small "anchor" file kept outside the vault file, MAC'd with a random integrity key that lives
/// inside the encrypted payload (so it survives master-password changes and cannot be forged without the vault).
/// Replacing the vault with an older, validly encrypted copy is then detected on the next open.
/// </summary>
/// <remarks>
/// Rollback protection is only as strong as the anchor's separation from the vault: an attacker who can roll back
/// both files together is not detected. Keep anchors on the local profile (the default) and the vault wherever you like.
/// </remarks>
public sealed class RollbackAnchorStore(string directory)
{
    private const int AnchorSize = 96;

    public string Directory { get; } = Path.GetFullPath(directory);

    private static ReadOnlySpan<byte> Magic => "VLTANCH1"u8;

    internal string PathFor(ReadOnlySpan<byte> vaultId) =>
        Path.Combine(Directory, Convert.ToHexString(vaultId).ToLowerInvariant() + ".anchor");

    internal IntegrityReport Check(
        ReadOnlySpan<byte> vaultId, ulong generation, DateTimeOffset savedAt, ReadOnlySpan<byte> headerHash, ReadOnlySpan<byte> integrityKey)
    {
        byte[] anchor;
        try
        {
            anchor = File.ReadAllBytes(PathFor(vaultId));
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new IntegrityReport(IntegrityStatus.FirstSeenOnThisDevice, generation, null, savedAt);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new IntegrityReport(IntegrityStatus.AnchorInvalid, generation, null, savedAt, AnchorError: ex.Message);
        }

        Span<byte> expectedMac = stackalloc byte[32];
        bool valid = anchor.Length == AnchorSize && anchor.AsSpan().StartsWith(Magic) && anchor.AsSpan(8, 16).SequenceEqual(vaultId);
        if (valid)
        {
            Blake2b.Hash(anchor.AsSpan(0, 64), expectedMac, integrityKey);
            valid = CryptographicOperations.FixedTimeEquals(expectedMac, anchor.AsSpan(64, 32));
        }

        if (!valid)
        {
            return new IntegrityReport(IntegrityStatus.AnchorInvalid, generation, null, savedAt);
        }

        ulong lastSeen = BinaryPrimitives.ReadUInt64LittleEndian(anchor.AsSpan(24));
        IntegrityStatus status =
            lastSeen > generation ? IntegrityStatus.RollbackDetected :
            lastSeen == generation && !CryptographicOperations.FixedTimeEquals(anchor.AsSpan(32, 32), headerHash) ? IntegrityStatus.ForkDetected :
            IntegrityStatus.Verified;

        return new IntegrityReport(status, generation, lastSeen, savedAt);
    }

    internal void Record(ReadOnlySpan<byte> vaultId, ulong generation, ReadOnlySpan<byte> headerHash, ReadOnlySpan<byte> integrityKey)
    {
        Span<byte> anchor = stackalloc byte[AnchorSize];
        Magic.CopyTo(anchor);
        vaultId.CopyTo(anchor[8..24]);
        BinaryPrimitives.WriteUInt64LittleEndian(anchor[24..], generation);
        headerHash.CopyTo(anchor[32..64]);
        Blake2b.Hash(anchor[..64], anchor[64..96], integrityKey);

        System.IO.Directory.CreateDirectory(Directory);
        VaultFileIO.WriteSmallAtomic(PathFor(vaultId), anchor);
    }
}
