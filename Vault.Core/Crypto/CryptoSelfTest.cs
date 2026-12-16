using System.Security.Cryptography;
using Vault.Core.Storage;

namespace Vault.Core.Crypto;

/// <summary>
/// Power-on self-test, run before the app handles any secret: known-answer tests for Argon2id and BLAKE2b, and
/// round-trip plus tamper-rejection checks for both AEAD layers. A wrong or broken crypto library fails closed.
/// </summary>
public static class CryptoSelfTest
{
    // Argon2id v1.3, t=2, m=64 MiB, p=1, password "vault-test-vector", salt 00..0F. Matches both libsodium and an
    // independent pure-C# implementation (Konscious.Security.Cryptography.Argon2).
    private const string Argon2idKnownAnswer = "2EE32EF214590004F4B464265B0732D12B6B0E67302ED6F8928C1A9733E1B070";

    // RFC 7693 Appendix A: BLAKE2b-512("abc").
    private const string Blake2bAbcKnownAnswer =
        "BA80A53F981C4D0D6A2797B69F12F6E94C212F14685AC4B74B12BB6FDBFFA2D1" +
        "7D87C5392AAB792DC252D5DE4533CC9518D38AA8DBF1925AB92386EDD4009923";

    /// <summary>Runs all checks; throws <see cref="CryptographicException"/> on any failure.</summary>
    public static void Run()
    {
        Span<byte> blake = stackalloc byte[64];
        Blake2b.Hash("abc"u8, blake);
        Require(Convert.ToHexString(blake) == Blake2bAbcKnownAnswer, "BLAKE2b known-answer test failed.");

        byte[] salt = new byte[Argon2id.SaltBytes];
        for (int i = 0; i < salt.Length; i++)
        {
            salt[i] = (byte)i;
        }

        var kdf = new KdfParameters(KdfParameters.MinIterations, KdfParameters.MinMemoryKiB);
        using (SecureBuffer key = Argon2id.DeriveKey("vault-test-vector"u8, salt, kdf))
        {
            Require(Convert.ToHexString(key.ReadOnlySpan) == Argon2idKnownAnswer, "Argon2id known-answer test failed.");
        }

        using VaultKeys keys = VaultKeys.Derive("self-test"u8, salt, kdf);
        byte[] nonce = SecureRandom.GetBytes(XChaCha20Poly1305.NonceSize);
        byte[] header = SecureRandom.GetBytes(VaultHeader.FixedSize);
        byte[] plaintext = SecureRandom.GetBytes(256);
        byte[] ciphertext = new byte[plaintext.Length + PayloadCipher.Overhead];
        PayloadCipher.Encrypt(keys, nonce, plaintext, header, ciphertext);
        Require(ciphertext.AsSpan().IndexOf(plaintext.AsSpan(0, 32)) < 0, "Cascade cipher did not encrypt.");

        byte[] decrypted = new byte[plaintext.Length];
        Require(PayloadCipher.TryDecrypt(keys, nonce, ciphertext, header, decrypted) && decrypted.AsSpan().SequenceEqual(plaintext),
            "Cascade cipher round-trip failed.");

        ciphertext[17] ^= 1;
        Require(!PayloadCipher.TryDecrypt(keys, nonce, ciphertext, header, decrypted), "Cascade cipher accepted modified ciphertext.");

        using var protector = new MemoryProtector();
        using SecureBuffer unsealed = protector.Unseal(protector.Seal(plaintext));
        Require(unsealed.ReadOnlySpan.SequenceEqual(plaintext), "In-memory protection round-trip failed.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new CryptographicException("Cryptographic self-test: " + message);
        }
    }
}
