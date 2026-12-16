using System.Text;
using Vault.Core;
using Vault.Core.Crypto;
using Vault.Core.Session;
using Vault.Core.Storage;
using Xunit.Abstractions;

namespace Vault.Tests;

/// <summary>Software stand-in for a TPM: each instance is "one PC". Keys never leave the instance.</summary>
internal sealed class FakeHardwareKey : IHardwareKeyProtector
{
    private readonly Dictionary<string, byte[]> _keys = [];

    public string Name => "FakeTPM";

    public int KeyCount => _keys.Count;

    public bool Has(string keyName) => _keys.ContainsKey(keyName);

    public string CreateKey()
    {
        string name = "OfflineVault-fake-" + Convert.ToHexString(SecureRandom.GetBytes(8)).ToLowerInvariant();
        _keys[name] = SecureRandom.GetBytes(32);
        return name;
    }

    public byte[] Wrap(string keyName, ReadOnlySpan<byte> secret)
    {
        byte[] key = _keys.TryGetValue(keyName, out byte[]? k) ? k : throw new HardwareKeyUnavailableException("no such key");
        byte[] blob = new byte[24 + secret.Length + 16];
        SecureRandom.Fill(blob.AsSpan(0, 24));
        XChaCha20Poly1305.Encrypt(key, blob.AsSpan(0, 24), secret, default, blob.AsSpan(24));
        return blob;
    }

    public SecureBuffer Unwrap(string keyName, ReadOnlySpan<byte> wrapped)
    {
        if (!_keys.TryGetValue(keyName, out byte[]? key))
        {
            throw new HardwareKeyUnavailableException("no such key on this PC");
        }

        var secret = new SecureBuffer(wrapped.Length - 40);
        if (!XChaCha20Poly1305.TryDecrypt(key, wrapped[..24], wrapped[24..], default, secret.Span))
        {
            secret.Dispose();
            throw new HardwareKeyUnavailableException("unwrap failed");
        }

        return secret;
    }

    public void DeleteKey(string keyName) => _keys.Remove(keyName);
}

public class HardwareKeyTests(ITestOutputHelper output)
{
    private static string Code(SecureBuffer? formatted)
    {
        Assert.NotNull(formatted);
        using (formatted)
        {
            return Encoding.ASCII.GetString(formatted.ReadOnlySpan);
        }
    }

    private static VaultSession CreateBound(VaultFixture fx, FakeHardwareKey pc, out string recoveryCode)
    {
        VaultSession session = VaultSession.Create(fx.VaultPath, VaultFixture.Password, VaultFixture.FastKdf, fx.Anchors, hardwareKey: pc);
        recoveryCode = Code(session.TakeNewRecoveryCode());
        Assert.Null(session.TakeNewRecoveryCode()); // handed out once
        return session;
    }

    [Fact]
    public void A_bound_vault_needs_both_the_password_and_this_pcs_key()
    {
        using var fx = new VaultFixture();
        var pc = new FakeHardwareKey();
        using (VaultSession session = CreateBound(fx, pc, out string code))
        {
            Assert.True(session.HasHardwareKey);
            Assert.Matches("^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$", code);
            session.AddEntry(VaultFixture.Draft("bank", "s3cret"));
        }

        Assert.True(VaultSession.Inspect(fx.VaultPath).RequiresHardwareKey);

        using (VaultSession reopened = VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: pc))
        {
            Assert.Equal("s3cret", VaultFixture.Text(reopened.RevealSecret(reopened.Entries.Single())));
            Assert.False(reopened.UnlockedWithRecoveryCode);
        }

        Assert.Throws<HardwareKeyUnavailableException>(() => VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors));
        Assert.Throws<HardwareKeyUnavailableException>(() =>
            VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: new FakeHardwareKey()));
        Assert.Throws<InvalidMasterPasswordException>(() =>
            VaultSession.Open(fx.VaultPath, "wrong password!!"u8, fx.Anchors, hardwareKey: pc));
    }

    [Fact]
    public void Recovery_code_opens_on_another_pc_which_can_then_be_bound()
    {
        using var fx = new VaultFixture();
        var oldPc = new FakeHardwareKey();
        var newPc = new FakeHardwareKey();
        string code;
        using (VaultSession session = CreateBound(fx, oldPc, out code))
        {
            session.AddEntry(VaultFixture.Draft("x", "y"));
        }

        // Typed sloppily: lower case, no dashes, spaces.
        byte[] typed = Encoding.UTF8.GetBytes(" " + code.Replace("-", "").ToLowerInvariant() + " ");
        using (VaultSession recovered = VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: newPc, recoveryCode: typed))
        {
            Assert.True(recovered.UnlockedWithRecoveryCode);
            recovered.RebindHardwareKey(newPc);
            Assert.False(recovered.UnlockedWithRecoveryCode);
            Assert.Equal(1, newPc.KeyCount);
        }

        VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: newPc).Dispose();
        Assert.Throws<HardwareKeyUnavailableException>(() =>
            VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: oldPc));

        // The recovery code still works after re-binding, with the password.
        VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, recoveryCode: Encoding.UTF8.GetBytes(code)).Dispose();
        Assert.Throws<InvalidMasterPasswordException>(() =>
            VaultSession.Open(fx.VaultPath, "wrong password!!"u8, fx.Anchors, recoveryCode: Encoding.UTF8.GetBytes(code)));
    }

    [Fact]
    public void Wrong_or_malformed_recovery_codes_are_rejected()
    {
        using var fx = new VaultFixture();
        CreateBound(fx, new FakeHardwareKey(), out _).Dispose();

        using SecureBuffer other = RecoveryCode.Format(SecureRandom.GetBytes(RecoveryCode.Bytes));
        Assert.Throws<InvalidRecoveryCodeException>(() =>
            VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, recoveryCode: other.ReadOnlySpan.ToArray()));
        Assert.Throws<InvalidRecoveryCodeException>(() =>
            VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, recoveryCode: "ABCD-EFGH"u8.ToArray()));
        Assert.Throws<InvalidRecoveryCodeException>(() =>
            VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, recoveryCode: "UUUU-UUUU-UUUU-UUUU-UUUU-UUUU-UUUU-UUUU"u8.ToArray()));
    }

    [Fact]
    public void Recovery_codes_round_trip_and_forgive_lookalike_characters()
    {
        byte[] raw = SecureRandom.GetBytes(RecoveryCode.Bytes);
        string text = Encoding.ASCII.GetString(RecoveryCode.Format(raw).ReadOnlySpan);
        Assert.Equal(39, text.Length);

        using SecureBuffer parsed = RecoveryCode.Parse(Encoding.ASCII.GetBytes(text));
        Assert.Equal(raw, parsed.ReadOnlySpan.ToArray());

        string sloppy = text.Replace('0', 'O').Replace('1', 'l').ToLowerInvariant();
        using SecureBuffer forgiving = RecoveryCode.Parse(Encoding.ASCII.GetBytes(sloppy));
        Assert.Equal(raw, forgiving.ReadOnlySpan.ToArray());
    }

    [Fact]
    public void The_slot_is_authenticated_by_the_header_mac()
    {
        using var fx = new VaultFixture();
        var pc = new FakeHardwareKey();
        CreateBound(fx, pc, out _).Dispose();

        byte[] file = File.ReadAllBytes(fx.VaultPath);
        VaultHeader header = VaultHeader.Parse(file);
        int recoveryNonceOffset = header.Length - 48 - 24; // inside the slot, not used on the TPM path
        file[recoveryNonceOffset] ^= 1;
        File.WriteAllBytes(fx.VaultPath, file);

        Assert.Throws<InvalidMasterPasswordException>(() =>
            VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: pc));
    }

    [Fact]
    public void Enabling_and_disabling_the_second_factor_on_an_existing_vault()
    {
        using var fx = new VaultFixture();
        var pc = new FakeHardwareKey();
        using (VaultSession session = fx.Create())
        {
            session.AddEntry(VaultFixture.Draft("keep", "value"));
            Assert.True(File.Exists(session.BackupPath));

            Assert.Null(session.EnableHardwareKey("wrong password!!"u8, pc));
            Assert.Equal(0, pc.KeyCount);

            string code = Code(session.EnableHardwareKey(VaultFixture.Password, pc));
            Assert.True(session.HasHardwareKey);
            Assert.False(File.Exists(session.BackupPath)); // the password-only copy is gone
            Assert.Equal(1, pc.KeyCount);
            Assert.NotEmpty(code);
        }

        Assert.Throws<HardwareKeyUnavailableException>(() => fx.Open());

        using (VaultSession bound = VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: pc))
        {
            Assert.Equal("value", VaultFixture.Text(bound.RevealSecret(bound.Entries.Single())));
            Assert.False(bound.DisableHardwareKey("wrong password!!"u8, pc));
            Assert.True(bound.DisableHardwareKey(VaultFixture.Password, pc));
            Assert.False(bound.HasHardwareKey);
            Assert.Equal(0, pc.KeyCount);
        }

        using VaultSession plain = fx.Open();
        Assert.Single(plain.Entries);
        Assert.False(VaultSession.Inspect(fx.VaultPath).RequiresHardwareKey);
    }

    [Fact]
    public void Password_change_and_recovery_code_rotation_keep_the_second_factor()
    {
        using var fx = new VaultFixture();
        var pc = new FakeHardwareKey();
        byte[] newPassword = "a different master password"u8.ToArray();
        string oldCode;
        string newCode;
        using (VaultSession session = CreateBound(fx, pc, out oldCode))
        {
            Assert.True(session.ChangeMasterPassword(VaultFixture.Password, newPassword, VaultFixture.FastKdf));
            Assert.Null(session.RegenerateRecoveryCode(VaultFixture.Password));
            newCode = Code(session.RegenerateRecoveryCode(newPassword));
        }

        VaultSession.Open(fx.VaultPath, newPassword, fx.Anchors, hardwareKey: pc).Dispose();
        Assert.Throws<HardwareKeyUnavailableException>(() => VaultSession.Open(fx.VaultPath, newPassword, fx.Anchors));
        VaultSession.Open(fx.VaultPath, newPassword, fx.Anchors, recoveryCode: Encoding.UTF8.GetBytes(newCode)).Dispose();
        Assert.Throws<InvalidRecoveryCodeException>(() =>
            VaultSession.Open(fx.VaultPath, newPassword, fx.Anchors, recoveryCode: Encoding.UTF8.GetBytes(oldCode)));
    }

    [Fact]
    public void Real_tpm_round_trip_when_available()
    {
        TpmKeyProtector? tpm = TpmKeyProtector.TryCreate(out string? reason);
        if (tpm is null)
        {
            output.WriteLine("No usable TPM on this machine; skipped: " + reason);
            return;
        }

        using var fx = new VaultFixture();
        string? keyName = null;
        try
        {
            using (VaultSession session = VaultSession.Create(fx.VaultPath, VaultFixture.Password, VaultFixture.FastKdf, fx.Anchors, hardwareKey: tpm))
            {
                keyName = session.HardwareKeyName;
                session.TakeNewRecoveryCode()?.Dispose();
                session.AddEntry(VaultFixture.Draft("tpm", "bound"));
            }

            using (VaultSession reopened = VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: tpm))
            {
                Assert.Equal("bound", VaultFixture.Text(reopened.RevealSecret(reopened.Entries.Single())));
            }

            tpm.DeleteKey(keyName!);
            Assert.Throws<HardwareKeyUnavailableException>(() =>
                VaultSession.Open(fx.VaultPath, VaultFixture.Password, fx.Anchors, hardwareKey: tpm));
            output.WriteLine("Real TPM: create, unwrap and delete verified.");
        }
        finally
        {
            if (keyName is not null)
            {
                tpm.DeleteKey(keyName);
            }
        }
    }
}
