using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>
/// A key held in hardware that can wrap (encrypt) and unwrap a small secret, but never reveals itself.
/// Used for the vault's second factor.
/// </summary>
public interface IHardwareKeyProtector
{
    /// <summary>Short display name, e.g. "TPM".</summary>
    string Name { get; }

    /// <summary>Creates a new non-exportable key and returns its name.</summary>
    string CreateKey();

    byte[] Wrap(string keyName, ReadOnlySpan<byte> secret);

    /// <exception cref="HardwareKeyUnavailableException">The key does not exist here or cannot unwrap the blob.</exception>
    SecureBuffer Unwrap(string keyName, ReadOnlySpan<byte> wrapped);

    /// <summary>Deletes the key if it exists. Never throws for a missing key.</summary>
    void DeleteKey(string keyName);
}

/// <summary>
/// RSA-2048 key generated inside the TPM through the Windows "Microsoft Platform Crypto Provider". The private key
/// never leaves the TPM; its wrapped blob in the user profile is only usable by this TPM, on this PC, for this
/// Windows user. Wrapping uses RSA-OAEP with SHA-256.
/// </summary>
/// <remarks>
/// RSA is not quantum-resistant. That is acceptable here because the TPM is an <em>additional</em> factor: the vault key
/// is derived from the password and the device secret together (see <c>VaultKeys</c>), so breaking the TPM wrap leaves
/// an attacker exactly where a password-only vault would. A quantum attack could weaken the second factor, never the first.
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class TpmKeyProtector : IHardwareKeyProtector
{
    private const string KeyNamePrefix = "OfflineVault-";
    private static readonly CngProvider PlatformProvider = new("Microsoft Platform Crypto Provider");
    private static readonly RSAEncryptionPadding Padding = RSAEncryptionPadding.OaepSHA256;

    private TpmKeyProtector()
    {
    }

    public string Name => "TPM";

    /// <summary>Returns a protector if this PC exposes a usable TPM key provider, otherwise <c>null</c>.</summary>
    public static TpmKeyProtector? TryCreate(out string? unavailableReason)
    {
        try
        {
            // Opening the provider and querying a name that cannot exist is a cheap reachability check.
            _ = CngKey.Exists(KeyNamePrefix + "availability-probe", PlatformProvider);
            unavailableReason = null;
            return new TpmKeyProtector();
        }
        catch (CryptographicException ex)
        {
            unavailableReason = ex.Message;
            return null;
        }
    }

    public string CreateKey()
    {
        string name = KeyNamePrefix + Convert.ToHexString(SecureRandom.GetBytes(16)).ToLowerInvariant();
        var parameters = new CngKeyCreationParameters
        {
            Provider = PlatformProvider,
            KeyUsage = CngKeyUsages.Decryption,
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.None,
        };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));

        try
        {
            using CngKey key = CngKey.Create(CngAlgorithm.Rsa, name, parameters);
            return name;
        }
        catch (CryptographicException ex)
        {
            throw new HardwareKeyUnavailableException($"The TPM could not create a key: {ex.Message}");
        }
    }

    public byte[] Wrap(string keyName, ReadOnlySpan<byte> secret)
    {
        using RSACng rsa = OpenRsa(keyName);
        byte[] wrapped = new byte[rsa.KeySize / 8];
        if (!rsa.TryEncrypt(secret, wrapped, Padding, out int written) || written != wrapped.Length)
        {
            throw new HardwareKeyUnavailableException("The TPM key could not wrap the device secret.");
        }

        return wrapped;
    }

    public SecureBuffer Unwrap(string keyName, ReadOnlySpan<byte> wrapped)
    {
        using RSACng rsa = OpenRsa(keyName);
        using var scratch = new SecureBuffer(rsa.KeySize / 8);
        try
        {
            if (!rsa.TryDecrypt(wrapped, scratch.Span, Padding, out int written))
            {
                throw new HardwareKeyUnavailableException("The TPM could not unwrap the device secret.");
            }

            return SecureBuffer.CopyOf(scratch.ReadOnlySpan[..written]);
        }
        catch (CryptographicException ex)
        {
            throw new HardwareKeyUnavailableException($"The TPM could not unwrap the device secret: {ex.Message}");
        }
    }

    public void DeleteKey(string keyName)
    {
        try
        {
            if (CngKey.Exists(keyName, PlatformProvider))
            {
                using CngKey key = CngKey.Open(keyName, PlatformProvider);
                key.Delete();
            }
        }
        catch (CryptographicException)
        {
            // Best effort: a key we cannot open cannot be used either.
        }
    }

    private static RSACng OpenRsa(string keyName)
    {
        try
        {
            if (!CngKey.Exists(keyName, PlatformProvider))
            {
                throw new HardwareKeyUnavailableException(
                    "This vault is bound to a TPM key that does not exist on this PC or for this Windows user " +
                    "(a different PC, or the TPM was cleared). Unlock it with your recovery code.");
            }

            using CngKey key = CngKey.Open(keyName, PlatformProvider);
            return new RSACng(key); // duplicates the handle
        }
        catch (CryptographicException ex)
        {
            throw new HardwareKeyUnavailableException($"The TPM is not available: {ex.Message}");
        }
    }
}

/// <summary>
/// Recovery codes: 160 random bits written as 32 Crockford base-32 characters in groups of four, e.g.
/// <c>7K2M-Q9XD-…</c>. Decoding ignores case, spaces and dashes, and reads O as 0 and I/L as 1, to forgive typos.
/// </summary>
public static class RecoveryCode
{
    public const int Bytes = 20;
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// <summary>A new random code (raw bytes) in a guarded buffer.</summary>
    public static SecureBuffer Generate() => SecureBuffer.CreateRandom(Bytes);

    /// <summary>Formats raw code bytes as ASCII "XXXX-XXXX-…" (39 characters) in a guarded buffer.</summary>
    public static SecureBuffer Format(ReadOnlySpan<byte> code)
    {
        if (code.Length != Bytes)
        {
            throw new ArgumentException($"A recovery code is {Bytes} bytes.", nameof(code));
        }

        var text = new SecureBuffer(39);
        Span<byte> output = text.Span;
        int bitBuffer = 0, bits = 0, symbols = 0, position = 0;
        foreach (byte b in code)
        {
            bitBuffer = (bitBuffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                if (symbols > 0 && symbols % 4 == 0)
                {
                    output[position++] = (byte)'-';
                }

                output[position++] = (byte)Alphabet[(bitBuffer >> bits) & 31];
                symbols++;
            }

            bitBuffer &= (1 << bits) - 1;
        }

        return text;
    }

    /// <summary>Parses user input (UTF-8) into the raw 20 code bytes.</summary>
    /// <exception cref="InvalidRecoveryCodeException">Wrong length or invalid characters.</exception>
    public static SecureBuffer Parse(ReadOnlySpan<byte> input)
    {
        var code = new SecureBuffer(Bytes);
        Span<byte> output = code.Span;
        int bitBuffer = 0, bits = 0, symbols = 0, position = 0;
        try
        {
            foreach (byte raw in input)
            {
                if (raw is (byte)'-' or (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
                {
                    continue;
                }

                int value = Decode(raw);
                if (value < 0 || ++symbols > 32)
                {
                    throw new InvalidRecoveryCodeException();
                }

                bitBuffer = (bitBuffer << 5) | value;
                bits += 5;
                if (bits >= 8)
                {
                    bits -= 8;
                    output[position++] = (byte)(bitBuffer >> bits);
                    bitBuffer &= (1 << bits) - 1;
                }
            }

            if (symbols != 32)
            {
                throw new InvalidRecoveryCodeException();
            }

            return code;
        }
        catch
        {
            code.Dispose();
            throw;
        }
    }

    private static int Decode(byte c)
    {
        char upper = char.ToUpperInvariant((char)c);
        upper = upper switch
        {
            'O' => '0',
            'I' or 'L' => '1',
            _ => upper,
        };
        return Alphabet.IndexOf(upper);
    }
}
