using System.Security.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>Operating-system CSPRNG via libsodium (<c>BCryptGenRandom</c>/<c>RtlGenRandom</c> on Windows).</summary>
public static unsafe class SecureRandom
{
    public static void Fill(Span<byte> destination)
    {
        Sodium.EnsureInitialized();
        fixed (byte* p = destination)
        {
            Sodium.randombytes_buf(p, (nuint)destination.Length);
        }
    }

    public static byte[] GetBytes(int count)
    {
        var bytes = new byte[count];
        Fill(bytes);
        return bytes;
    }

    /// <summary>Uniform integer in [0, <paramref name="upperExclusive"/>) without modulo bias.</summary>
    public static int Uniform(int upperExclusive)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(upperExclusive, 1);
        Sodium.EnsureInitialized();
        return (int)Sodium.randombytes_uniform((uint)upperExclusive);
    }
}

/// <summary>Argon2id cost parameters. Lanes are fixed at 1 by libsodium.</summary>
public sealed record KdfParameters(uint Iterations, uint MemoryKiB)
{
    public const uint MinIterations = 2;
    public const uint MaxIterations = 64;
    public const uint MinMemoryKiB = 64 * 1024;        // 64 MiB
    public const uint MaxMemoryKiB = 4 * 1024 * 1024;  // 4 GiB

    /// <summary>256 MiB, 3 passes: about 0.5 s on a current desktop CPU.</summary>
    public static KdfParameters Standard { get; } = new(3, 256 * 1024);

    /// <summary>512 MiB, 3 passes: about 1 s on a current desktop CPU. Default.</summary>
    public static KdfParameters Strong { get; } = new(3, 512 * 1024);

    /// <summary>1 GiB, 4 passes: a few seconds. For machines with plenty of RAM.</summary>
    public static KdfParameters Paranoid { get; } = new(4, 1024 * 1024);

    public static KdfParameters Default => Strong;

    public bool IsWithinBounds =>
        Iterations is >= MinIterations and <= MaxIterations &&
        MemoryKiB is >= MinMemoryKiB and <= MaxMemoryKiB;

    public void Validate()
    {
        if (!IsWithinBounds)
        {
            throw new ArgumentOutOfRangeException(
                nameof(KdfParameters),
                $"Argon2id parameters must be {MinIterations}-{MaxIterations} passes and " +
                $"{MinMemoryKiB / 1024}-{MaxMemoryKiB / 1024} MiB (got {this}).");
        }
    }

    public override string ToString() => $"Argon2id t={Iterations}, m={MemoryKiB / 1024} MiB, p=1";
}

/// <summary>Argon2id (RFC 9106) password-based key derivation.</summary>
public static unsafe class Argon2id
{
    public const int KeyBytes = 32;
    public const int SaltBytes = Sodium.PwHashSaltBytes;

    public static SecureBuffer DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        parameters.Validate();
        if (salt.Length != SaltBytes)
        {
            throw new ArgumentException($"Salt must be {SaltBytes} bytes.", nameof(salt));
        }

        var key = new SecureBuffer(KeyBytes);
        try
        {
            nuint memoryBytes = checked((nuint)parameters.MemoryKiB * 1024u);
            int rc;
            fixed (byte* pw = password)
            fixed (byte* s = salt)
            {
                rc = Sodium.crypto_pwhash(
                    key.Pointer, KeyBytes, pw, (ulong)password.Length, s,
                    parameters.Iterations, memoryBytes, Sodium.PwHashAlgArgon2id13);
            }

            if (rc != 0)
            {
                throw new InsufficientMemoryException(
                    $"Argon2id could not allocate {parameters.MemoryKiB / 1024} MiB of working memory.");
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }
}

/// <summary>XChaCha20-Poly1305 (IETF) AEAD: 256-bit key, 192-bit random nonce, 128-bit tag.</summary>
public static unsafe class XChaCha20Poly1305
{
    public const int KeySize = Sodium.AeadKeyBytes;
    public const int NonceSize = Sodium.AeadNonceBytes;
    public const int TagSize = Sodium.AeadTagBytes;

    /// <param name="ciphertextAndTag">Must be exactly <c>plaintext.Length + TagSize</c> bytes.</param>
    public static void Encrypt(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData, Span<byte> ciphertextAndTag)
    {
        CheckSizes(key, nonce);
        if (ciphertextAndTag.Length != plaintext.Length + TagSize)
        {
            throw new ArgumentException("Output must be plaintext length + tag size.", nameof(ciphertextAndTag));
        }

        int rc;
        fixed (byte* k = key)
        fixed (byte* n = nonce)
        fixed (byte* m = plaintext)
        fixed (byte* ad = associatedData)
        fixed (byte* c = ciphertextAndTag)
        {
            ulong written;
            rc = Sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                c, &written, m, (ulong)plaintext.Length, ad, (ulong)associatedData.Length, null, n, k);
        }

        if (rc != 0)
        {
            throw new CryptographicException("Encryption failed.");
        }
    }

    /// <returns><c>false</c> if the tag does not authenticate the ciphertext, nonce and associated data.</returns>
    public static bool TryDecrypt(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertextAndTag,
        ReadOnlySpan<byte> associatedData, Span<byte> plaintext)
    {
        CheckSizes(key, nonce);
        if (ciphertextAndTag.Length < TagSize || plaintext.Length != ciphertextAndTag.Length - TagSize)
        {
            throw new ArgumentException("Output must be ciphertext length - tag size.", nameof(plaintext));
        }

        int rc;
        fixed (byte* k = key)
        fixed (byte* n = nonce)
        fixed (byte* c = ciphertextAndTag)
        fixed (byte* ad = associatedData)
        fixed (byte* m = plaintext)
        {
            ulong written;
            rc = Sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
                m, &written, null, c, (ulong)ciphertextAndTag.Length, ad, (ulong)associatedData.Length, n, k);
        }

        if (rc != 0)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return false;
        }

        return true;
    }

    private static void CheckSizes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"Key must be {KeySize} bytes.", nameof(key));
        }

        if (nonce.Length != NonceSize)
        {
            throw new ArgumentException($"Nonce must be {NonceSize} bytes.", nameof(nonce));
        }
    }
}

/// <summary>BLAKE2b hashing, keyed MAC and sub-key derivation.</summary>
public static unsafe class Blake2b
{
    /// <summary>Unkeyed or keyed BLAKE2b. Output 16-64 bytes; key empty or 16-64 bytes.</summary>
    public static void Hash(ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> key = default)
    {
        if (output.Length is < 16 or > 64)
        {
            throw new ArgumentException("Output must be 16-64 bytes.", nameof(output));
        }

        if (key.Length is not 0 and (< 16 or > 64))
        {
            throw new ArgumentException("Key must be empty or 16-64 bytes.", nameof(key));
        }

        Sodium.EnsureInitialized();
        int rc;
        fixed (byte* o = output)
        fixed (byte* i = input)
        fixed (byte* k = key)
        {
            rc = Sodium.crypto_generichash(o, (nuint)output.Length, i, (ulong)input.Length, k, (nuint)key.Length);
        }

        if (rc != 0)
        {
            throw new CryptographicException("BLAKE2b failed.");
        }
    }

    /// <summary>libsodium <c>crypto_kdf</c>: derives independent sub-keys from one 256-bit master key.</summary>
    public static void DeriveSubkey(ReadOnlySpan<byte> masterKey, ulong subkeyId, ReadOnlySpan<byte> context, Span<byte> subkey)
    {
        if (masterKey.Length != Sodium.KdfKeyBytes)
        {
            throw new ArgumentException("Master key must be 32 bytes.", nameof(masterKey));
        }

        if (context.Length != Sodium.KdfContextBytes)
        {
            throw new ArgumentException("Context must be 8 bytes.", nameof(context));
        }

        if (subkey.Length is < 16 or > 64)
        {
            throw new ArgumentException("Sub-key must be 16-64 bytes.", nameof(subkey));
        }

        Sodium.EnsureInitialized();
        int rc;
        fixed (byte* sk = subkey)
        fixed (byte* ctx = context)
        fixed (byte* mk = masterKey)
        {
            rc = Sodium.crypto_kdf_derive_from_key(sk, (nuint)subkey.Length, subkeyId, ctx, mk);
        }

        if (rc != 0)
        {
            throw new CryptographicException("Sub-key derivation failed.");
        }
    }
}
