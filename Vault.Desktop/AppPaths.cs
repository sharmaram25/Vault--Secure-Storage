using System.IO;
using Vault.Core.Model;

namespace Vault.Desktop;

/// <summary>
/// Local, non-roaming locations. %LOCALAPPDATA% is used rather than %APPDATA% (which roams to a domain
/// server) and rather than Documents/Desktop (which OneDrive commonly syncs).
/// </summary>
internal static class AppPaths
{
    public static string DataDirectory { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify),
        "OfflineVault");

    public static string DefaultVaultPath => Path.Combine(DataDirectory, "default.vault");

    /// <summary>Rollback anchors live apart from the vault file so that replacing the vault alone is detectable.</summary>
    public static string AnchorDirectory => Path.Combine(DataDirectory, "anchors");

    private static string LastVaultFile => Path.Combine(DataDirectory, "last-vault.txt");

    public static string LoadLastVaultPath()
    {
        try
        {
            string path = File.ReadAllText(LastVaultFile).Trim();
            return path.Length > 0 ? path : DefaultVaultPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return DefaultVaultPath;
        }
    }

    public static void SaveLastVaultPath(string path)
    {
        try
        {
            Directory.CreateDirectory(DataDirectory);
            File.WriteAllText(LastVaultFile, path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Convenience only.
        }
    }
}

/// <summary>List-item wrapper for an entry.</summary>
internal sealed class EntryItem(VaultEntry entry)
{
    public VaultEntry Entry { get; } = entry;

    public string Title => Entry.Title;

    public string Glyph => Entry.Kind switch
    {
        EntryKind.ApiKey => "",  // Code
        EntryKind.Note => "",    // QuickNote
        _ => "",                 // Permissions (key)
    };

    public string Subtitle => Entry.Kind switch
    {
        EntryKind.ApiKey => string.IsNullOrEmpty(Entry.Username) ? "API key" : "API key · " + Entry.Username,
        EntryKind.Note => "Secure note",
        _ => !string.IsNullOrEmpty(Entry.Username) ? Entry.Username : !string.IsNullOrEmpty(Entry.Url) ? Entry.Url : "Password",
    };

    public static string KindName(EntryKind kind) => kind switch
    {
        EntryKind.ApiKey => "API key",
        EntryKind.Note => "Secure note",
        _ => "Password",
    };
}
