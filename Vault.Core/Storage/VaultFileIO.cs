using Vault.Core.Crypto;

namespace Vault.Core.Storage;

/// <summary>Crash-safe file I/O for the vault.</summary>
internal static class VaultFileIO
{
    public static byte[] ReadAll(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1, FileOptions.SequentialScan);
        long length = stream.Length;
        if (length < VaultHeader.FixedSize + PayloadCipher.Overhead)
        {
            throw new VaultFormatException("The file is too short to be a vault (truncated or not a vault).");
        }

        if (length > VaultHeader.MaxHeaderSize + (long)VaultHeader.MaxCiphertextBytes)
        {
            throw new VaultFormatException("The file is too large to be a vault.");
        }

        var data = new byte[length];
        stream.ReadExactly(data);
        return data;
    }

    /// <summary>
    /// The first <paramref name="length"/> bytes, or <c>null</c> if the file is missing or shorter. With
    /// <paramref name="allowShorter"/>, returns whatever is there (at least the fixed header) instead.
    /// </summary>
    public static byte[]? TryReadHeader(string path, int length, bool allowShorter = false)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1);
            var header = new byte[length];
            int read = stream.ReadAtLeast(header, header.Length, throwOnEndOfStream: false);
            return read == length ? header :
                   allowShorter && read >= VaultHeader.FixedSize ? header[..read] :
                   null;
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
    }

    /// <summary>
    /// Writes to a temporary file in the same directory, flushes it to the device, then atomically swaps it in
    /// (keeping the previous version as <paramref name="backupPath"/> if given). A crash at any point leaves
    /// either the old or the new vault intact, never a half-written one.
    /// </summary>
    public static void WriteAtomic(string path, ReadOnlySpan<byte> header, ReadOnlySpan<byte> body, string? backupPath)
    {
        string fullPath = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(fullPath)!;
        string tempPath = Path.Combine(directory, $".{Path.GetFileName(fullPath)}.{Convert.ToHexString(SecureRandom.GetBytes(6))}.tmp");

        try
        {
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 1, FileOptions.WriteThrough))
            {
                stream.Write(header);
                stream.Write(body);
                stream.Flush(flushToDisk: true);
            }

            RestrictToOwner(tempPath);

            if (File.Exists(fullPath))
            {
                File.Replace(tempPath, fullPath, backupPath, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(tempPath, fullPath, overwrite: false);
            }
        }
        finally
        {
            TryDelete(tempPath);
        }
    }

    /// <summary>Writes a small file atomically (temp file + rename), replacing any existing file.</summary>
    public static void WriteSmallAtomic(string path, ReadOnlySpan<byte> contents)
    {
        string tempPath = path + "." + Convert.ToHexString(SecureRandom.GetBytes(6)) + ".tmp";
        try
        {
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 1, FileOptions.WriteThrough))
            {
                stream.Write(contents);
                stream.Flush(flushToDisk: true);
            }

            RestrictToOwner(tempPath);
            File.Move(tempPath, path, overwrite: true);
        }
        finally
        {
            TryDelete(tempPath);
        }
    }

    private static void RestrictToOwner(string path)
    {
        // On Windows the per-user profile ACLs already apply; on Unix make the file 0600.
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

/// <summary>
/// Keeps the vault on local storage. Network shares and mapped network drives are refused, so opening or
/// saving a vault can never cause network traffic.
/// </summary>
public static class LocalPathPolicy
{
    public static string Normalize(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new VaultPathException("Choose a vault file.");
        }

        path = path.Trim();
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
        {
            throw new VaultPathException("Network (UNC) and device paths are not allowed. Keep the vault on a local disk.");
        }

        if (!Path.IsPathFullyQualified(path))
        {
            throw new VaultPathException("Use a full path to the vault file, including the drive.");
        }

        string fullPath = Path.GetFullPath(path);
        if (OperatingSystem.IsWindows())
        {
            string? root = Path.GetPathRoot(fullPath);
            DriveType type = string.IsNullOrEmpty(root) ? DriveType.Unknown : new DriveInfo(root).DriveType;
            if (type == DriveType.Network)
            {
                throw new VaultPathException("Mapped network drives are not allowed. Keep the vault on a local disk.");
            }

            if (type is DriveType.NoRootDirectory or DriveType.Unknown)
            {
                throw new VaultPathException($"The drive {root} does not exist.");
            }
        }

        if (Directory.Exists(fullPath))
        {
            throw new VaultPathException("That path is a folder. Choose a file name for the vault.");
        }

        return fullPath;
    }
}
