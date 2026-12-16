using System.Security.Cryptography;
using System.Text;
using Vault.Core.Crypto;
using Vault.Core.Storage;

namespace Vault.Tests;

public class CryptoTests
{
    private static readonly KdfParameters Fast = VaultFixture.FastKdf;

    [Fact]
    public void Argon2id_is_deterministic_and_depends_on_password_and_salt()
    {
        byte[] salt = SecureRandom.GetBytes(Argon2id.SaltBytes);
        byte[] otherSalt = SecureRandom.GetBytes(Argon2id.SaltBytes);

        using SecureBuffer a = Argon2id.DeriveKey("password-one"u8, salt, Fast);
        using SecureBuffer b = Argon2id.DeriveKey("password-one"u8, salt, Fast);
        using SecureBuffer c = Argon2id.DeriveKey("password-two"u8, salt, Fast);
        using SecureBuffer d = Argon2id.DeriveKey("password-one"u8, otherSalt, Fast);

        Assert.Equal(32, a.Length);
        Assert.True(a.ReadOnlySpan.SequenceEqual(b.ReadOnlySpan));
        Assert.False(a.ReadOnlySpan.SequenceEqual(c.ReadOnlySpan));
        Assert.False(a.ReadOnlySpan.SequenceEqual(d.ReadOnlySpan));
    }

    [Fact]
    public void Argon2id_output_is_pinned()
    {
        // Known-answer vector: Argon2id v1.3, t=2, m=64 MiB, p=1, 32-byte output. Cross-checked against an
        // independent implementation (Konscious.Security.Cryptography.Argon2 1.3.1, pure C#), which produces the same
        // bytes. Also catches parameter-passing mistakes (e.g. memory in KiB instead of bytes) that would brick vaults.
        byte[] salt = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        using SecureBuffer key = Argon2id.DeriveKey("vault-test-vector"u8, salt, Fast);
        Assert.Equal(PinnedArgon2idHex, Convert.ToHexString(key.ReadOnlySpan));
    }

    private const string PinnedArgon2idHex = "2EE32EF214590004F4B464265B0732D12B6B0E67302ED6F8928C1A9733E1B070";

    [Theory]
    [InlineData(1u, KdfParameters.MinMemoryKiB)]
    [InlineData(KdfParameters.MaxIterations + 1, KdfParameters.MinMemoryKiB)]
    [InlineData(KdfParameters.MinIterations, 1024u)]
    [InlineData(KdfParameters.MinIterations, KdfParameters.MaxMemoryKiB + 1)]
    public void Argon2id_rejects_out_of_bounds_parameters(uint iterations, uint memoryKiB)
    {
        byte[] salt = new byte[Argon2id.SaltBytes];
        Assert.Throws<ArgumentOutOfRangeException>(() => Argon2id.DeriveKey("x"u8, salt, new KdfParameters(iterations, memoryKiB)));
    }

    [Fact]
    public void Power_on_self_test_passes() => CryptoSelfTest.Run();

    [Fact]
    public void Default_kdf_is_memory_hard()
    {
        Assert.True(KdfParameters.Default.MemoryKiB >= 256 * 1024);
        Assert.True(KdfParameters.Default.IsWithinBounds);
    }

    [Fact]
    public void XChaCha20Poly1305_round_trips()
    {
        byte[] key = SecureRandom.GetBytes(32), nonce = SecureRandom.GetBytes(24);
        byte[] plaintext = Encoding.UTF8.GetBytes("sk-live-ünïcødé-🔑"), ad = "header"u8.ToArray();
        byte[] ciphertext = new byte[plaintext.Length + 16];
        XChaCha20Poly1305.Encrypt(key, nonce, plaintext, ad, ciphertext);

        Assert.False(ciphertext.AsSpan(0, plaintext.Length).SequenceEqual(plaintext));
        byte[] decrypted = new byte[plaintext.Length];
        Assert.True(XChaCha20Poly1305.TryDecrypt(key, nonce, ciphertext, ad, decrypted));
        Assert.Equal(plaintext, decrypted);
    }

    [Theory]
    [InlineData("ciphertext")]
    [InlineData("tag")]
    [InlineData("nonce")]
    [InlineData("ad")]
    [InlineData("key")]
    public void XChaCha20Poly1305_rejects_any_modification_and_zeroes_output(string target)
    {
        byte[] key = SecureRandom.GetBytes(32), nonce = SecureRandom.GetBytes(24);
        byte[] plaintext = SecureRandom.GetBytes(100), ad = SecureRandom.GetBytes(20);
        byte[] ciphertext = new byte[plaintext.Length + 16];
        XChaCha20Poly1305.Encrypt(key, nonce, plaintext, ad, ciphertext);

        switch (target)
        {
            case "ciphertext": ciphertext[10] ^= 1; break;
            case "tag": ciphertext[^1] ^= 0x80; break;
            case "nonce": nonce[23] ^= 1; break;
            case "ad": ad[0] ^= 1; break;
            case "key": key[31] ^= 1; break;
        }

        byte[] output = Enumerable.Repeat((byte)0xAA, plaintext.Length).ToArray();
        Assert.False(XChaCha20Poly1305.TryDecrypt(key, nonce, ciphertext, ad, output));
        Assert.All(output, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Cascade_round_trips_and_both_layers_encrypt()
    {
        using VaultKeys keys = VaultKeys.Derive("pw"u8, new byte[Argon2id.SaltBytes], Fast);
        byte[] nonce = SecureRandom.GetBytes(24), header = SecureRandom.GetBytes(128), plaintext = SecureRandom.GetBytes(4096);
        byte[] ciphertext = new byte[plaintext.Length + PayloadCipher.Overhead];
        PayloadCipher.Encrypt(keys, nonce, plaintext, header, ciphertext);

        byte[] decrypted = new byte[plaintext.Length];
        Assert.True(PayloadCipher.TryDecrypt(keys, nonce, ciphertext, header, decrypted));
        Assert.Equal(plaintext, decrypted);

        // Peeling only the outer XChaCha20-Poly1305 layer still leaves AES-256-GCM ciphertext.
        byte[] inner = new byte[ciphertext.Length - XChaCha20Poly1305.TagSize];
        Assert.True(XChaCha20Poly1305.TryDecrypt(keys.PayloadKey.ReadOnlySpan, nonce, ciphertext, header, inner));
        Assert.False(inner.AsSpan(0, plaintext.Length).SequenceEqual(plaintext));
    }

    [Fact]
    public void Cascade_inner_layer_is_authenticated_independently_of_the_outer_layer()
    {
        using VaultKeys keys = VaultKeys.Derive("pw"u8, new byte[Argon2id.SaltBytes], Fast);
        byte[] nonce = SecureRandom.GetBytes(24), header = SecureRandom.GetBytes(128), plaintext = SecureRandom.GetBytes(1000);
        byte[] ciphertext = new byte[plaintext.Length + PayloadCipher.Overhead];
        PayloadCipher.Encrypt(keys, nonce, plaintext, header, ciphertext);

        // An attacker who could break XChaCha20-Poly1305 (simulated here with the real key) modifies the inner
        // layer and re-wraps it with a perfectly valid outer layer: the AES-256-GCM tag must still reject it.
        byte[] inner = new byte[ciphertext.Length - XChaCha20Poly1305.TagSize];
        Assert.True(XChaCha20Poly1305.TryDecrypt(keys.PayloadKey.ReadOnlySpan, nonce, ciphertext, header, inner));
        inner[5] ^= 1;
        XChaCha20Poly1305.Encrypt(keys.PayloadKey.ReadOnlySpan, nonce, inner, header, ciphertext);

        byte[] output = Enumerable.Repeat((byte)0xAA, plaintext.Length).ToArray();
        Assert.False(PayloadCipher.TryDecrypt(keys, nonce, ciphertext, header, output));
        Assert.All(output, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Blake2b_subkeys_are_independent_and_deterministic()
    {
        byte[] master = SecureRandom.GetBytes(32);
        byte[] k1 = new byte[32], k1Again = new byte[32], k2 = new byte[32], otherContext = new byte[32];
        Blake2b.DeriveSubkey(master, 1, "VaultKDF"u8, k1);
        Blake2b.DeriveSubkey(master, 1, "VaultKDF"u8, k1Again);
        Blake2b.DeriveSubkey(master, 2, "VaultKDF"u8, k2);
        Blake2b.DeriveSubkey(master, 1, "OtherCtx"u8, otherContext);

        Assert.Equal(k1, k1Again);
        Assert.NotEqual(k1, k2);
        Assert.NotEqual(k1, otherContext);
    }

    [Fact]
    public void Keyed_blake2b_depends_on_key()
    {
        byte[] a = new byte[32], b = new byte[32];
        Blake2b.Hash("message"u8, a, SecureRandom.GetBytes(32));
        Blake2b.Hash("message"u8, b, SecureRandom.GetBytes(32));
        Assert.NotEqual(a, b);
    }

    [Fact]
    public void SecureBuffer_is_unusable_after_dispose()
    {
        var buffer = SecureBuffer.CopyOf("secret"u8);
        Assert.Equal("secret"u8.ToArray(), buffer.ReadOnlySpan.ToArray());

        buffer.Dispose();
        Assert.True(buffer.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => buffer.Span.Length);
        buffer.Dispose(); // idempotent
    }

    [Fact]
    public void SecureBuffer_starts_zeroed_and_supports_empty()
    {
        using var buffer = new SecureBuffer(64);
        Assert.All(buffer.ReadOnlySpan.ToArray(), b => Assert.Equal(0, b));
        using var empty = new SecureBuffer(0);
        Assert.Equal(0, empty.Length);
    }

    [Fact]
    public void SecureRandom_is_not_constant()
    {
        Assert.NotEqual(SecureRandom.GetBytes(32), SecureRandom.GetBytes(32));
        Assert.All(Enumerable.Range(0, 1000).Select(_ => SecureRandom.Uniform(7)), v => Assert.InRange(v, 0, 6));
    }

    [Fact]
    public void MemoryProtector_round_trips_and_hides_plaintext()
    {
        using var protector = new MemoryProtector();
        byte[] secret = Encoding.UTF8.GetBytes("hunter2-hunter2-hunter2");
        SealedValue sealedValue = protector.Seal(secret);

        Assert.Equal(secret.Length, sealedValue.Length);
        Assert.Equal(-1, sealedValue.Blob.AsSpan().IndexOf(secret));
        using SecureBuffer opened = protector.Unseal(sealedValue);
        Assert.Equal(secret, opened.ReadOnlySpan.ToArray());
    }

    [Fact]
    public void MemoryProtector_values_are_unrecoverable_after_dispose()
    {
        var protector = new MemoryProtector();
        SealedValue sealedValue = protector.Seal("secret"u8);
        protector.Dispose();
        Assert.True(protector.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => protector.Unseal(sealedValue));
    }

    [Fact]
    public void MemoryProtector_detects_corruption()
    {
        using var protector = new MemoryProtector();
        SealedValue sealedValue = protector.Seal("secret"u8);
        sealedValue.Blob[^1] ^= 1;
        Assert.Throws<CryptographicException>(() => protector.Unseal(sealedValue));
    }
}
