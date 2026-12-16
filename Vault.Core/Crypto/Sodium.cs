using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>
/// Minimal P/Invoke surface over libsodium. Only the primitives the vault uses are bound, and the
/// constants the code relies on are checked against the loaded library at start-up.
/// </summary>
internal static unsafe partial class Sodium
{
    private const string Library = "libsodium";

    internal const int AeadKeyBytes = 32;        // crypto_aead_xchacha20poly1305_ietf_KEYBYTES
    internal const int AeadNonceBytes = 24;      // crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
    internal const int AeadTagBytes = 16;        // crypto_aead_xchacha20poly1305_ietf_ABYTES
    internal const int PwHashSaltBytes = 16;     // crypto_pwhash_SALTBYTES
    internal const int PwHashAlgArgon2id13 = 2;  // crypto_pwhash_ALG_ARGON2ID13
    internal const int KdfKeyBytes = 32;         // crypto_kdf_KEYBYTES
    internal const int KdfContextBytes = 8;      // crypto_kdf_CONTEXTBYTES

    // An explicit static constructor (not a field initialiser) guarantees libsodium is initialised
    // before *any* member of this class runs, including the P/Invoke stubs.
    static Sodium()
    {
        if (sodium_init() < 0)
        {
            throw new CryptographicException("libsodium failed to initialise.");
        }

        if (crypto_aead_xchacha20poly1305_ietf_keybytes() != AeadKeyBytes ||
            crypto_aead_xchacha20poly1305_ietf_npubbytes() != AeadNonceBytes ||
            crypto_aead_xchacha20poly1305_ietf_abytes() != AeadTagBytes ||
            crypto_pwhash_saltbytes() != PwHashSaltBytes ||
            crypto_pwhash_alg_argon2id13() != PwHashAlgArgon2id13 ||
            crypto_kdf_keybytes() != KdfKeyBytes ||
            crypto_kdf_contextbytes() != KdfContextBytes)
        {
            throw new CryptographicException("The loaded libsodium build does not match the expected parameters.");
        }
    }

    /// <summary>Forces the static constructor (and therefore <c>sodium_init</c>) to run.</summary>
    internal static void EnsureInitialized()
    {
    }

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int sodium_init();

    // ---- guarded memory -------------------------------------------------------------------

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint sodium_malloc(nuint size);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void sodium_free(nint ptr);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void sodium_memzero(byte* pnt, nuint len);

    // ---- randomness -----------------------------------------------------------------------

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void randombytes_buf(byte* buf, nuint size);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint randombytes_uniform(uint upperBound);

    // ---- Argon2id -------------------------------------------------------------------------

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int crypto_pwhash(
        byte* output, ulong outputLength, byte* password, ulong passwordLength, byte* salt,
        ulong opsLimit, nuint memLimit, int algorithm);

    // ---- XChaCha20-Poly1305 (IETF) --------------------------------------------------------

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int crypto_aead_xchacha20poly1305_ietf_encrypt(
        byte* ciphertext, ulong* ciphertextLength, byte* message, ulong messageLength,
        byte* additionalData, ulong additionalDataLength, byte* nsec, byte* nonce, byte* key);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int crypto_aead_xchacha20poly1305_ietf_decrypt(
        byte* message, ulong* messageLength, byte* nsec, byte* ciphertext, ulong ciphertextLength,
        byte* additionalData, ulong additionalDataLength, byte* nonce, byte* key);

    // ---- BLAKE2b --------------------------------------------------------------------------

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int crypto_generichash(
        byte* output, nuint outputLength, byte* input, ulong inputLength, byte* key, nuint keyLength);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int crypto_kdf_derive_from_key(
        byte* subkey, nuint subkeyLength, ulong subkeyId, byte* context, byte* key);

    // ---- constant checks ------------------------------------------------------------------

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial nuint crypto_aead_xchacha20poly1305_ietf_keybytes();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial nuint crypto_aead_xchacha20poly1305_ietf_npubbytes();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial nuint crypto_aead_xchacha20poly1305_ietf_abytes();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial nuint crypto_pwhash_saltbytes();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int crypto_pwhash_alg_argon2id13();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial nuint crypto_kdf_keybytes();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial nuint crypto_kdf_contextbytes();
}
