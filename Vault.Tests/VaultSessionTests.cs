using System.Text;
using Vault.Core;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Core.Session;
using Vault.Core.Storage;

namespace Vault.Tests;

public class VaultSessionTests
{
    [Fact]
    public void Create_and_reopen_round_trips_every_field()
    {
        using var fx = new VaultFixture();
        Guid passwordId, apiKeyId, noteId;
        using (VaultSession session = fx.Create())
        {
            passwordId = session.AddEntry(VaultFixture.Draft("Bank", "p@ss w0rd!", "PIN hint", EntryKind.Password, "alice", "https://bank.example")).Id;
            apiKeyId = session.AddEntry(VaultFixture.Draft("OpenAI", "sk-proj-abc123", kind: EntryKind.ApiKey, username: "prod")).Id;
            noteId = session.AddEntry(VaultFixture.Draft("Recovery codes", notes: "ünïcødé ✓ 🔑\nline 2", kind: EntryKind.Note)).Id;
            session.UpdateSettings(new VaultSettings(600, 30, LockOnMinimize: false));
        }

        using VaultSession reopened = fx.Open();
        Assert.Equal(3, reopened.Entries.Count);
        Assert.Equal(new VaultSettings(600, 30, false), reopened.Settings);
        Assert.Equal(VaultFixture.FastKdf, reopened.Kdf);

        VaultEntry bank = reopened.Entries.Single(e => e.Id == passwordId);
        Assert.Equal((EntryKind.Password, "Bank", "alice", "https://bank.example"), (bank.Kind, bank.Title, bank.Username, bank.Url));
        Assert.Equal("p@ss w0rd!", VaultFixture.Text(reopened.RevealSecret(bank)));
        Assert.Equal("PIN hint", VaultFixture.Text(reopened.RevealNotes(bank)));

        VaultEntry key = reopened.Entries.Single(e => e.Id == apiKeyId);
        Assert.Equal(EntryKind.ApiKey, key.Kind);
        Assert.Equal("sk-proj-abc123", VaultFixture.Text(reopened.RevealSecret(key)));
        Assert.False(key.HasNotes);

        VaultEntry note = reopened.Entries.Single(e => e.Id == noteId);
        Assert.False(note.HasSecret);
        Assert.Equal("ünïcødé ✓ 🔑\nline 2", VaultFixture.Text(reopened.RevealNotes(note)));
        Assert.Equal(0, reopened.RevealSecret(note).Length);
    }

    [Fact]
    public void File_contains_no_plaintext_and_is_padded()
    {
        using var fx = new VaultFixture();
        using (VaultSession session = fx.Create())
        {
            session.AddEntry(VaultFixture.Draft("UniqueTitleMarker", "UniqueSecretMarker", "UniqueNotesMarker", username: "UniqueUserMarker"));
        }

        byte[] file = File.ReadAllBytes(fx.VaultPath);
        foreach (string marker in new[] { "UniqueTitleMarker", "UniqueSecretMarker", "UniqueNotesMarker", "UniqueUserMarker" })
        {
            Assert.Equal(-1, file.AsSpan().IndexOf(Encoding.UTF8.GetBytes(marker)));
            Assert.Equal(-1, file.AsSpan().IndexOf(Encoding.Unicode.GetBytes(marker)));
        }

        Assert.Equal(0, (file.Length - VaultHeader.FixedSize - PayloadCipher.Overhead) % PayloadCodec.PaddingBlock);
    }

    [Fact]
    public void Wrong_password_is_rejected()
    {
        using var fx = new VaultFixture();
        fx.Create().Dispose();
        Assert.Throws<InvalidMasterPasswordException>(() => fx.Open("correct horse battery stapler"u8.ToArray()));
        Assert.Throws<InvalidMasterPasswordException>(() => fx.Open([]));
    }

    [Theory]
    [InlineData(0)]     // first ciphertext byte
    [InlineData(2000)]  // middle of the padded payload
    [InlineData(-1)]    // last byte of the Poly1305 tag
    public void Any_payload_modification_is_detected(int offsetFromCiphertextStart)
    {
        using var fx = new VaultFixture();
        using (VaultSession session = fx.Create())
        {
            session.AddEntry(VaultFixture.Draft("x", "y"));
        }

        byte[] file = File.ReadAllBytes(fx.VaultPath);
        int offset = offsetFromCiphertextStart >= 0 ? VaultHeader.FixedSize + offsetFromCiphertextStart : file.Length - 1;
        file[offset] ^= 0x01;
        File.WriteAllBytes(fx.VaultPath, file);

        Assert.Throws<VaultTamperedException>(() => fx.Open());
    }

    [Theory]
    [InlineData(12)]  // Argon2id passes (still within bounds)
    [InlineData(20)]  // salt
    [InlineData(36)]  // vault id
    [InlineData(52)]  // generation
    [InlineData(60)]  // saved-at
    [InlineData(70)]  // nonce
    [InlineData(96)]  // header MAC
    [InlineData(127)] // header MAC, last byte
    public void Any_authenticated_header_modification_is_detected(int offset)
    {
        using var fx = new VaultFixture();
        fx.Create().Dispose();

        byte[] file = File.ReadAllBytes(fx.VaultPath);
        file[offset] ^= 0x01;
        File.WriteAllBytes(fx.VaultPath, file);

        Assert.Throws<InvalidMasterPasswordException>(() => fx.Open());
    }

    [Theory]
    [InlineData(0)]   // magic
    [InlineData(8)]   // format version
    [InlineData(10)]  // cipher suite
    [InlineData(11)]  // flags
    [InlineData(19)]  // Argon2id memory, high byte: out of bounds before any work is done
    [InlineData(95)]  // ciphertext length
    public void Structural_header_modification_is_rejected_before_key_derivation(int offset)
    {
        using var fx = new VaultFixture();
        fx.Create().Dispose();

        byte[] file = File.ReadAllBytes(fx.VaultPath);
        file[offset] ^= 0x40;
        File.WriteAllBytes(fx.VaultPath, file);

        Assert.Throws<VaultFormatException>(() => fx.Open());
    }

    [Fact]
    public void Truncated_or_extended_files_are_rejected()
    {
        using var fx = new VaultFixture();
        fx.Create().Dispose();
        byte[] original = File.ReadAllBytes(fx.VaultPath);

        File.WriteAllBytes(fx.VaultPath, original[..^1]);
        Assert.Throws<VaultFormatException>(() => fx.Open());

        File.WriteAllBytes(fx.VaultPath, [.. original, 0]);
        Assert.Throws<VaultFormatException>(() => fx.Open());

        File.WriteAllBytes(fx.VaultPath, original[..64]);
        Assert.Throws<VaultFormatException>(() => fx.Open());

        File.WriteAllBytes(fx.VaultPath, "not a vault at all, just some text"u8.ToArray());
        Assert.Throws<VaultFormatException>(() => fx.Open());
    }

    [Fact]
    public void Every_save_advances_the_generation_and_keeps_a_backup()
    {
        using var fx = new VaultFixture();
        using VaultSession session = fx.Create();
        Assert.Equal(1UL, session.Generation);
        Assert.False(File.Exists(session.BackupPath));

        VaultEntry entry = session.AddEntry(VaultFixture.Draft("a", "1"));
        Assert.Equal(2UL, session.Generation);
        Assert.True(File.Exists(session.BackupPath));

        using (EntryDraft draft = VaultFixture.Draft("a2"))
        {
            session.UpdateEntry(entry, draft);
        }

        session.DeleteEntry(entry);
        Assert.Equal(4UL, session.Generation);

        // The backup is the previous generation, and is a valid vault in its own right.
        session.Lock();
        using VaultSession backup = fx.Open(path: fx.VaultPath + ".bak", anchors: fx.NewAnchorStore("other"));
        Assert.Equal(3UL, backup.Generation);
    }

    [Fact]
    public void Update_keeps_or_replaces_secret_and_notes_as_requested()
    {
        using var fx = new VaultFixture();
        using VaultSession session = fx.Create();
        VaultEntry entry = session.AddEntry(VaultFixture.Draft("t", "old-secret", "old-notes"));

        using (EntryDraft keep = VaultFixture.Draft("t"))
        {
            session.UpdateEntry(entry, keep);
        }

        Assert.Equal("old-secret", VaultFixture.Text(session.RevealSecret(entry)));
        Assert.Equal("old-notes", VaultFixture.Text(session.RevealNotes(entry)));

        using (EntryDraft replace = VaultFixture.Draft("t", "new-secret", ""))
        {
            session.UpdateEntry(entry, replace);
        }

        Assert.Equal("new-secret", VaultFixture.Text(session.RevealSecret(entry)));
        Assert.False(entry.HasNotes);
    }

    [Fact]
    public void Invalid_drafts_are_rejected_without_saving()
    {
        using var fx = new VaultFixture();
        using VaultSession session = fx.Create();
        Assert.Throws<ArgumentException>(() => session.AddEntry(VaultFixture.Draft("   ")));
        Assert.Throws<ArgumentException>(() => session.AddEntry(VaultFixture.Draft(new string('x', VaultEntry.MaxTitleChars + 1))));
        Assert.Equal(1UL, session.Generation);
        Assert.Empty(session.Entries);
    }

    [Fact]
    public void Lock_wipes_keys_entries_and_releases_the_file()
    {
        using var fx = new VaultFixture();
        VaultSession session = fx.Create();
        VaultEntry entry = session.AddEntry(VaultFixture.Draft("Bank", "secret", "notes", username: "alice"));
        int lockedEvents = 0;
        session.Locked += (_, _) => lockedEvents++;

        session.Lock();
        session.Lock();

        Assert.True(session.IsLocked);
        Assert.Equal(1, lockedEvents);
        Assert.Throws<VaultLockedException>(() => session.Entries);
        Assert.Throws<VaultLockedException>(() => session.RevealSecret(entry));
        Assert.Throws<VaultLockedException>(() => session.AddEntry(VaultFixture.Draft("x")));
        Assert.Equal(string.Empty, entry.Title);
        Assert.Equal(string.Empty, entry.Username);
        Assert.False(entry.HasSecret);
        Assert.False(entry.HasNotes);
        Assert.False(File.Exists(fx.VaultPath + ".lock"));

        using VaultSession again = fx.Open();
        Assert.Single(again.Entries);
    }

    [Fact]
    public void A_vault_cannot_be_opened_twice()
    {
        using var fx = new VaultFixture();
        using VaultSession first = fx.Create();
        Assert.Throws<VaultInUseException>(() => fx.Open());
        first.Lock();
        fx.Open().Dispose();
    }

    [Fact]
    public void External_modification_is_detected_and_nothing_is_overwritten()
    {
        using var fx = new VaultFixture();
        using VaultSession session = fx.Create();
        session.AddEntry(VaultFixture.Draft("one"));

        // Something else rewrites the file while the session is open.
        byte[] foreign = File.ReadAllBytes(fx.VaultPath);
        foreign[52] ^= 1;
        File.WriteAllBytes(fx.VaultPath, foreign);

        Assert.Throws<VaultConcurrencyException>(() => session.AddEntry(VaultFixture.Draft("two")));
        Assert.Single(session.Entries);
        Assert.Equal(foreign, File.ReadAllBytes(fx.VaultPath));
    }

    [Fact]
    public void Change_master_password_rekeys_and_removes_backup()
    {
        using var fx = new VaultFixture();
        byte[] newPassword = "an entirely different passphrase"u8.ToArray();
        var newKdf = new KdfParameters(3, KdfParameters.MinMemoryKiB);
        using (VaultSession session = fx.Create())
        {
            session.AddEntry(VaultFixture.Draft("keep me", "s3cret"));
            Assert.True(File.Exists(session.BackupPath));

            Assert.False(session.ChangeMasterPassword("wrong"u8, newPassword, newKdf));
            Assert.True(session.VerifyMasterPassword(VaultFixture.Password));

            Assert.True(session.ChangeMasterPassword(VaultFixture.Password, newPassword, newKdf));
            Assert.False(File.Exists(session.BackupPath));
            Assert.Equal(newKdf, session.Kdf);
            Assert.True(session.VerifyMasterPassword(newPassword));
            Assert.False(session.VerifyMasterPassword(VaultFixture.Password));
        }

        Assert.Throws<InvalidMasterPasswordException>(() => fx.Open());
        using VaultSession reopened = fx.Open(newPassword);
        Assert.Equal("s3cret", VaultFixture.Text(reopened.RevealSecret(reopened.Entries.Single())));
        Assert.Equal(newKdf, reopened.Kdf);
    }

    [Fact]
    public void Create_refuses_to_overwrite_an_existing_file()
    {
        using var fx = new VaultFixture();
        File.WriteAllText(fx.VaultPath, "precious");
        Assert.Throws<VaultPathException>(() => fx.Create());
        Assert.Equal("precious", File.ReadAllText(fx.VaultPath));
    }

    [Theory]
    [InlineData(@"\\server\share\vault.vault")]
    [InlineData(@"\\?\UNC\server\share\vault.vault")]
    [InlineData("//server/share/vault.vault")]
    [InlineData(@"relative\vault.vault")]
    [InlineData("")]
    public void Network_and_relative_paths_are_refused(string path)
    {
        Assert.Throws<VaultPathException>(() => LocalPathPolicy.Normalize(path));
    }

    [Fact]
    public void Settings_out_of_range_are_rejected()
    {
        using var fx = new VaultFixture();
        using VaultSession session = fx.Create();
        Assert.Throws<ArgumentException>(() => session.UpdateSettings(new VaultSettings(AutoLockSeconds: 0)));
        Assert.Throws<ArgumentException>(() => session.UpdateSettings(new VaultSettings(ClipboardClearSeconds: 100_000)));
    }
}
