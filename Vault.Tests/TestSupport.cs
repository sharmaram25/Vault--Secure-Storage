using System.Text;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Core.Session;
using Vault.Core.Storage;

namespace Vault.Tests;

internal sealed class TempDir : IDisposable
{
    public TempDir()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "vault-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}

/// <summary>A fixture: a vault file, a separate anchor directory, and helpers.</summary>
internal sealed class VaultFixture : IDisposable
{
    /// <summary>The cheapest parameters the format accepts, to keep tests fast.</summary>
    public static readonly KdfParameters FastKdf = new(KdfParameters.MinIterations, KdfParameters.MinMemoryKiB);

    public static readonly byte[] Password = Encoding.UTF8.GetBytes("correct horse battery staple");

    private readonly TempDir _dir = new();

    public VaultFixture()
    {
        VaultPath = _dir.File("test.vault");
        Anchors = new RollbackAnchorStore(_dir.File("anchors"));
    }

    public string VaultPath { get; }

    public RollbackAnchorStore Anchors { get; }

    public string Dir => _dir.Path;

    public RollbackAnchorStore NewAnchorStore(string name) => new(_dir.File(name));

    public VaultSession Create() => VaultSession.Create(VaultPath, Password, FastKdf, Anchors);

    public VaultSession Open(byte[]? password = null, RollbackAnchorStore? anchors = null, string? path = null) =>
        VaultSession.Open(path ?? VaultPath, password ?? Password, anchors ?? Anchors);

    public static EntryDraft Draft(string title, string? secret = null, string? notes = null, EntryKind kind = EntryKind.Password,
        string username = "", string url = "") => new()
        {
            Kind = kind,
            Title = title,
            Username = username,
            Url = url,
            NewSecret = secret is null ? null : SecureBuffer.CopyOf(Encoding.UTF8.GetBytes(secret)),
            NewNotes = notes is null ? null : SecureBuffer.CopyOf(Encoding.UTF8.GetBytes(notes)),
        };

    public static string Text(SecureBuffer buffer)
    {
        using (buffer)
        {
            return Encoding.UTF8.GetString(buffer.ReadOnlySpan);
        }
    }

    public void Dispose() => _dir.Dispose();
}

/// <summary>Deterministic clock for timer tests.</summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private long _timestamp;
    private DateTimeOffset _now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => _timestamp;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by)
    {
        _timestamp += by.Ticks;
        _now += by;
    }
}
