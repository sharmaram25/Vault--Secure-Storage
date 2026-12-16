using Vault.Core.Crypto;

namespace Vault.Core.Model;

public enum EntryKind : byte
{
    Password = 1,
    ApiKey = 2,
    Note = 3,
}

/// <summary>
/// One item in the vault. Title, username and URL are kept as ordinary strings so the list can be shown and
/// searched; the secret and the notes are only ever held sealed (see <see cref="MemoryProtector"/>).
/// Entries are changed through <see cref="Session.VaultSession"/>, which persists every change.
/// </summary>
public sealed class VaultEntry
{
    public const int MaxTitleChars = 256;
    public const int MaxUsernameChars = 512;
    public const int MaxUrlChars = 2048;
    public const int MaxSecretBytes = 64 * 1024;
    public const int MaxNotesBytes = 1024 * 1024;

    internal VaultEntry(Guid id, EntryKind kind, DateTimeOffset created, DateTimeOffset updated)
    {
        Id = id;
        Kind = kind;
        Created = created;
        Updated = updated;
    }

    public Guid Id { get; }

    public EntryKind Kind { get; internal set; }

    public string Title { get; internal set; } = string.Empty;

    public string Username { get; internal set; } = string.Empty;

    public string Url { get; internal set; } = string.Empty;

    public DateTimeOffset Created { get; }

    public DateTimeOffset Updated { get; internal set; }

    public bool HasSecret => Secret is not null;

    public bool HasNotes => Notes is not null;

    internal SealedValue? Secret { get; set; }

    internal SealedValue? Notes { get; set; }

    internal void Wipe()
    {
        Secret?.Wipe();
        Notes?.Wipe();
        Secret = null;
        Notes = null;
        Title = Username = Url = string.Empty;
    }
}

/// <summary>
/// The user's requested change to an entry. Secret values are passed as <see cref="SecureBuffer"/>s, which the
/// draft owns and wipes when disposed. A <c>null</c> secret or notes value means "keep the current one".
/// </summary>
public sealed class EntryDraft : IDisposable
{
    public EntryKind Kind { get; set; } = EntryKind.Password;

    public string Title { get; set; } = string.Empty;

    public string Username { get; set; } = string.Empty;

    public string Url { get; set; } = string.Empty;

    /// <summary>Replacement secret (UTF-8). <c>null</c> keeps the existing secret.</summary>
    public SecureBuffer? NewSecret { get; set; }

    /// <summary>Replacement notes (UTF-8). <c>null</c> keeps the existing notes; an empty buffer removes them.</summary>
    public SecureBuffer? NewNotes { get; set; }

    internal void Validate()
    {
        if (!Enum.IsDefined(Kind))
        {
            throw new ArgumentException("Unknown entry type.");
        }

        if (string.IsNullOrWhiteSpace(Title))
        {
            throw new ArgumentException("A title is required.");
        }

        if (Title.Length > VaultEntry.MaxTitleChars)
        {
            throw new ArgumentException($"Title must be at most {VaultEntry.MaxTitleChars} characters.");
        }

        if (Username.Length > VaultEntry.MaxUsernameChars)
        {
            throw new ArgumentException($"Username must be at most {VaultEntry.MaxUsernameChars} characters.");
        }

        if (Url.Length > VaultEntry.MaxUrlChars)
        {
            throw new ArgumentException($"URL must be at most {VaultEntry.MaxUrlChars} characters.");
        }

        if (NewSecret is { Length: > VaultEntry.MaxSecretBytes })
        {
            throw new ArgumentException($"Secret must be at most {VaultEntry.MaxSecretBytes / 1024} KiB.");
        }

        if (NewNotes is { Length: > VaultEntry.MaxNotesBytes })
        {
            throw new ArgumentException($"Notes must be at most {VaultEntry.MaxNotesBytes / 1024 / 1024} MiB.");
        }
    }

    public void Dispose()
    {
        NewSecret?.Dispose();
        NewNotes?.Dispose();
        NewSecret = null;
        NewNotes = null;
    }
}

/// <summary>Per-vault behaviour settings. Stored inside the encrypted payload so they cannot be weakened by editing a file.</summary>
public sealed record VaultSettings(int AutoLockSeconds = 300, int ClipboardClearSeconds = 20, bool LockOnMinimize = true)
{
    public const int MinAutoLockSeconds = 30;
    public const int MaxAutoLockSeconds = 24 * 60 * 60;
    public const int MinClipboardClearSeconds = 5;
    public const int MaxClipboardClearSeconds = 600;

    public static VaultSettings Default { get; } = new();

    public bool IsValid =>
        AutoLockSeconds is >= MinAutoLockSeconds and <= MaxAutoLockSeconds &&
        ClipboardClearSeconds is >= MinClipboardClearSeconds and <= MaxClipboardClearSeconds;

    public void Validate()
    {
        if (!IsValid)
        {
            throw new ArgumentException(
                $"Auto-lock must be {MinAutoLockSeconds}-{MaxAutoLockSeconds} s and clipboard clearing " +
                $"{MinClipboardClearSeconds}-{MaxClipboardClearSeconds} s.");
        }
    }
}
