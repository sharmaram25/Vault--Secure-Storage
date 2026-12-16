using System.Security.Cryptography;
using Vault.Core.Crypto;

namespace Vault.Core.Storage;

/// <summary>
/// Keys derived from the master password: Argon2id produces a root key, then libsodium <c>crypto_kdf</c>
/// (BLAKE2b) derives independent sub-keys. The root key is wiped as soon as the sub-keys exist.
/// </summary>
internal sealed class VaultKeys : IDisposable
{
    private const ulong PayloadKeyId = 1;
    private const ulong HeaderMacKeyId = 2;
    private const ulong InnerLayerKeyId = 3;

    private VaultKeys(SecureBuffer payloadKey, SecureBuffer headerMacKey, SecureBuffer innerLayerKey)
    {
        PayloadKey = payloadKey;
        HeaderMacKey = headerMacKey;
        InnerLayerKey = innerLayerKey;
    }

    private static ReadOnlySpan<byte> Context => "VaultKDF"u8;

    /// <summary>Outer layer: XChaCha20-Poly1305 key.</summary>
    public SecureBuffer PayloadKey { get; }

    /// <summary>Keyed BLAKE2b-256 over the header.</summary>
    public SecureBuffer HeaderMacKey { get; }

    /// <summary>Inner layer: master key from which a fresh AES-256-GCM key and nonce are derived for every save.</summary>
    public SecureBuffer InnerLayerKey { get; }

    /// <param name="deviceSecret">
    /// The second factor (from the TPM or the recovery code), or empty for a password-only vault. When present the root
    /// key is <c>BLAKE2b-256(key = Argon2id(password), "VaultHWKeyv1" ‖ deviceSecret)</c>: a PRF of both inputs, so it
    /// stays secret as long as <em>either</em> factor does.
    /// </param>
    public static VaultKeys Derive(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters kdf, ReadOnlySpan<byte> deviceSecret = default)
    {
        using SecureBuffer passwordKey = Argon2id.DeriveKey(password, salt, kdf);
        using SecureBuffer root = new(32);
        if (deviceSecret.IsEmpty)
        {
            passwordKey.ReadOnlySpan.CopyTo(root.Span);
        }
        else
        {
            using var input = new SecureBuffer(12 + deviceSecret.Length);
            "VaultHWKeyv1"u8.CopyTo(input.Span);
            deviceSecret.CopyTo(input.Span[12..]);
            Blake2b.Hash(input.ReadOnlySpan, root.Span, passwordKey.ReadOnlySpan);
        }

        var payloadKey = new SecureBuffer(XChaCha20Poly1305.KeySize);
        var headerMacKey = new SecureBuffer(32);
        var innerLayerKey = new SecureBuffer(32);
        try
        {
            Blake2b.DeriveSubkey(root.ReadOnlySpan, PayloadKeyId, Context, payloadKey.Span);
            Blake2b.DeriveSubkey(root.ReadOnlySpan, HeaderMacKeyId, Context, headerMacKey.Span);
            Blake2b.DeriveSubkey(root.ReadOnlySpan, InnerLayerKeyId, Context, innerLayerKey.Span);
            return new VaultKeys(payloadKey, headerMacKey, innerLayerKey);
        }
        catch
        {
            payloadKey.Dispose();
            headerMacKey.Dispose();
            innerLayerKey.Dispose();
            throw;
        }
    }

    /// <summary>MAC over the fixed header up to the MAC field, followed by the hardware-key slot (if any).</summary>
    public void ComputeHeaderMac(ReadOnlySpan<byte> header, Span<byte> mac)
    {
        byte[] input = [.. header[..VaultHeader.MacOffset], .. header[VaultHeader.FixedSize..]];
        Blake2b.Hash(input, mac[..VaultHeader.MacSize], HeaderMacKey.ReadOnlySpan);
    }

    public bool VerifyHeaderMac(ReadOnlySpan<byte> header)
    {
        Span<byte> expected = stackalloc byte[VaultHeader.MacSize];
        ComputeHeaderMac(header, expected);
        return CryptographicOperations.FixedTimeEquals(expected, header.Slice(VaultHeader.MacOffset, VaultHeader.MacSize));
    }

    public void Dispose()
    {
        PayloadKey.Dispose();
        HeaderMacKey.Dispose();
        InnerLayerKey.Dispose();
    }
}

/// <summary>
/// Cascade encryption of the payload: AES-256-GCM inside XChaCha20-Poly1305, under independent keys.
/// <code>
///   k_aes ‖ n_aes = BLAKE2b-512(key = InnerLayerKey, "VaultAES" ‖ nonce)[0..44]   (fresh per save)
///   inner         = AES-256-GCM(k_aes, n_aes, plaintext, ad = header)
///   ciphertext    = XChaCha20-Poly1305(PayloadKey, nonce, inner, ad = header)
/// </code>
/// Both layers authenticate the whole header. Reading the payload requires breaking both ciphers, so a future
/// cryptanalytic break of either one alone does not expose the vault. Because the AES key is derived from the
/// random 192-bit nonce, AES-GCM's 96-bit nonce-reuse limits never come into play.
/// </summary>
internal static class PayloadCipher
{
    public const int Overhead = XChaCha20Poly1305.TagSize + AesTagSize;

    private const int AesKeySize = 32;
    private const int AesNonceSize = 12;
    private const int AesTagSize = 16;

    private static ReadOnlySpan<byte> Domain => "VaultAES"u8;

    public static void Encrypt(VaultKeys keys, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> header, Span<byte> output)
    {
        if (output.Length != plaintext.Length + Overhead)
        {
            throw new ArgumentException("Output must be plaintext length + overhead.", nameof(output));
        }

        byte[] inner = new byte[plaintext.Length + AesTagSize];
        using (SecureBuffer layer = DeriveInnerLayer(keys, nonce))
        using (var aes = new AesGcm(layer.ReadOnlySpan[..AesKeySize], AesTagSize))
        {
            aes.Encrypt(layer.ReadOnlySpan.Slice(AesKeySize, AesNonceSize), plaintext,
                inner.AsSpan(0, plaintext.Length), inner.AsSpan(plaintext.Length), header);
        }

        XChaCha20Poly1305.Encrypt(keys.PayloadKey.ReadOnlySpan, nonce, inner, header, output);
    }

    public static bool TryDecrypt(VaultKeys keys, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> header, Span<byte> plaintext)
    {
        if (ciphertext.Length < Overhead || plaintext.Length != ciphertext.Length - Overhead)
        {
            throw new ArgumentException("Output must be ciphertext length - overhead.", nameof(plaintext));
        }

        byte[] inner = new byte[ciphertext.Length - XChaCha20Poly1305.TagSize];
        if (!XChaCha20Poly1305.TryDecrypt(keys.PayloadKey.ReadOnlySpan, nonce, ciphertext, header, inner))
        {
            return false;
        }

        using SecureBuffer layer = DeriveInnerLayer(keys, nonce);
        using var aes = new AesGcm(layer.ReadOnlySpan[..AesKeySize], AesTagSize);
        try
        {
            aes.Decrypt(layer.ReadOnlySpan.Slice(AesKeySize, AesNonceSize),
                inner.AsSpan(0, plaintext.Length), inner.AsSpan(plaintext.Length), plaintext, header);
            return true;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return false;
        }
    }

    private static SecureBuffer DeriveInnerLayer(VaultKeys keys, ReadOnlySpan<byte> nonce)
    {
        Span<byte> input = stackalloc byte[Domain.Length + XChaCha20Poly1305.NonceSize];
        Domain.CopyTo(input);
        nonce.CopyTo(input[Domain.Length..]);

        var layer = new SecureBuffer(64);
        try
        {
            Blake2b.Hash(input, layer.Span, keys.InnerLayerKey.ReadOnlySpan);
            return layer;
        }
        catch
        {
            layer.Dispose();
            throw;
        }
    }
}
