namespace Vault.Core;

/// <summary>Base type for vault errors that are safe to show to the user.</summary>
public abstract class VaultException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The file is not a vault, is a newer/unsupported format, is truncated, or is structurally invalid.</summary>
public sealed class VaultFormatException(string message, Exception? inner = null) : VaultException(message, inner);

/// <summary>
/// The header authentication check failed. Either the master password is wrong or the header was modified;
/// the two cases cannot be told apart, because the header is authenticated with a key derived from the password.
/// </summary>
public sealed class InvalidMasterPasswordException()
    : VaultException("Wrong master password, or the vault header has been modified.");

/// <summary>The password was right (the header authenticated) but the encrypted payload did not authenticate.</summary>
public sealed class VaultTamperedException()
    : VaultException("The vault contents failed authentication. The file has been modified or corrupted, so it was not opened.");

/// <summary>Another process or window holds the vault open.</summary>
public sealed class VaultInUseException(string path)
    : VaultException($"The vault is already open in another window or process: {path}");

/// <summary>The vault file changed on disk while it was open here; saving would overwrite someone else's changes.</summary>
public sealed class VaultConcurrencyException()
    : VaultException("The vault file was changed by something else while it was open. Your change was not saved; lock and reopen the vault.");

/// <summary>The vault needs its TPM second factor, which is not usable here.</summary>
public sealed class HardwareKeyUnavailableException(string message) : VaultException(message);

/// <summary>The recovery code is malformed or does not belong to this vault.</summary>
public sealed class InvalidRecoveryCodeException()
    : VaultException("That recovery code is not valid for this vault. Check it for typos.");

/// <summary>The session has been locked; its keys and decrypted data are gone.</summary>
public sealed class VaultLockedException() : VaultException("The vault is locked.");

/// <summary>A path was rejected by <see cref="Storage.LocalPathPolicy"/> (e.g. a network share).</summary>
public sealed class VaultPathException(string message) : VaultException(message);
