using System.Security.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>
/// A secret value held in memory as XChaCha20-Poly1305 ciphertext under a per-session key.
/// The blob is not sensitive by itself: without the session key, which lives only in a
/// <see cref="SecureBuffer"/>, it is indistinguishable from random bytes.
/// </summary>
public sealed class SealedValue
{
    internal const int Overhead = XChaCha20Poly1305.NonceSize + XChaCha20Poly1305.TagSize;

    internal SealedValue(byte[] blob) => Blob = blob;

    internal byte[] Blob { get; }

    /// <summary>Length of the plaintext in bytes.</summary>
    public int Length => Blob.Length - Overhead;

    internal void Wipe() => CryptographicOperations.ZeroMemory(Blob);
}

/// <summary>
/// Seals secret fields while the vault is unlocked, so plaintext passwords, API keys and notes are not
/// left lying in memory (or in a crash dump or swap file) for entries the user is not currently looking at.
/// Disposing the protector destroys its key, which makes every value it sealed permanently unreadable.
/// </summary>
public sealed class MemoryProtector : IDisposable
{
    private readonly SecureBuffer _key = SecureBuffer.CreateRandom(XChaCha20Poly1305.KeySize);

    public bool IsDisposed => _key.IsDisposed;

    public SealedValue Seal(ReadOnlySpan<byte> plaintext)
    {
        var blob = new byte[plaintext.Length + SealedValue.Overhead];
        Span<byte> nonce = blob.AsSpan(0, XChaCha20Poly1305.NonceSize);
        SecureRandom.Fill(nonce);
        XChaCha20Poly1305.Encrypt(_key.ReadOnlySpan, nonce, plaintext, default, blob.AsSpan(XChaCha20Poly1305.NonceSize));
        return new SealedValue(blob);
    }

    /// <summary>Decrypts into caller-owned memory, which must be exactly <see cref="SealedValue.Length"/> bytes.</summary>
    public void UnsealInto(SealedValue value, Span<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(value);
        ReadOnlySpan<byte> blob = value.Blob;
        if (!XChaCha20Poly1305.TryDecrypt(
                _key.ReadOnlySpan, blob[..XChaCha20Poly1305.NonceSize], blob[XChaCha20Poly1305.NonceSize..], default, destination))
        {
            throw new CryptographicException("An in-memory value failed authentication (memory corruption or tampering).");
        }
    }

    /// <summary>Decrypts into a new <see cref="SecureBuffer"/>; the caller must dispose it.</summary>
    public SecureBuffer Unseal(SealedValue value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var buffer = new SecureBuffer(value.Length);
        try
        {
            UnsealInto(value, buffer.Span);
            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    public void Dispose() => _key.Dispose();
}
