using Vault.Core.Session;
using Vault.Core.Storage;

namespace Vault.Tests;

public class RollbackTests
{
    [Fact]
    public void Normal_reopen_is_verified()
    {
        using var fx = new VaultFixture();
        fx.Create().Dispose();
        using VaultSession session = fx.Open();
        Assert.Equal(IntegrityStatus.Verified, session.Integrity.Status);
        Assert.False(session.Integrity.RequiresConfirmation);
    }

    [Fact]
    public void First_open_on_another_device_is_reported_but_allowed()
    {
        using var fx = new VaultFixture();
        fx.Create().Dispose();
        using VaultSession session = fx.Open(anchors: fx.NewAnchorStore("device-b"));
        Assert.Equal(IntegrityStatus.FirstSeenOnThisDevice, session.Integrity.Status);
        Assert.False(session.Integrity.RequiresConfirmation);
    }

    [Fact]
    public void Replacing_the_vault_with_an_older_copy_is_detected()
    {
        using var fx = new VaultFixture();
        string oldCopy = Path.Combine(fx.Dir, "old.copy");
        using (VaultSession session = fx.Create())
        {
            session.AddEntry(VaultFixture.Draft("password v1", "old-password"));    // gen 2
            File.Copy(fx.VaultPath, oldCopy);
            session.AddEntry(VaultFixture.Draft("rotated", "new-password"));        // gen 3
        }

        File.Copy(oldCopy, fx.VaultPath, overwrite: true);

        using VaultSession rolledBack = fx.Open();
        Assert.Equal(IntegrityStatus.RollbackDetected, rolledBack.Integrity.Status);
        Assert.Equal(2UL, rolledBack.Integrity.FileGeneration);
        Assert.Equal(3UL, rolledBack.Integrity.LastSeenGeneration);
        Assert.True(rolledBack.Integrity.RequiresConfirmation);

        // If the user accepts, later saves still move forward past everything this device has seen.
        rolledBack.AcknowledgeIntegrityWarning();
        Assert.False(rolledBack.Integrity.RequiresConfirmation);
        rolledBack.AddEntry(VaultFixture.Draft("after"));
        Assert.Equal(4UL, rolledBack.Generation);
        rolledBack.Lock();

        using VaultSession next = fx.Open();
        Assert.Equal(IntegrityStatus.Verified, next.Integrity.Status);
    }

    [Fact]
    public void Declining_a_rollback_warning_does_not_advance_the_anchor()
    {
        using var fx = new VaultFixture();
        string oldCopy = Path.Combine(fx.Dir, "old.copy");
        using (VaultSession session = fx.Create())
        {
            File.Copy(fx.VaultPath, oldCopy);
            session.AddEntry(VaultFixture.Draft("x"));
        }

        File.Copy(oldCopy, fx.VaultPath, overwrite: true);
        fx.Open().Dispose(); // warned, not acknowledged

        using VaultSession again = fx.Open();
        Assert.Equal(IntegrityStatus.RollbackDetected, again.Integrity.Status);
    }

    [Fact]
    public void Rollback_is_detected_even_across_a_master_password_change()
    {
        using var fx = new VaultFixture();
        string oldCopy = Path.Combine(fx.Dir, "old.copy");
        using (VaultSession session = fx.Create())
        {
            File.Copy(fx.VaultPath, oldCopy);
            Assert.True(session.ChangeMasterPassword(VaultFixture.Password, "a brand new master passphrase"u8, VaultFixture.FastKdf));
        }

        File.Copy(oldCopy, fx.VaultPath, overwrite: true);
        using VaultSession rolledBack = fx.Open(VaultFixture.Password);
        Assert.Equal(IntegrityStatus.RollbackDetected, rolledBack.Integrity.Status);
    }

    [Fact]
    public void Divergent_copies_with_the_same_generation_are_detected_as_a_fork()
    {
        using var fx = new VaultFixture();
        string copy = Path.Combine(fx.Dir, "copy.vault");
        RollbackAnchorStore deviceB = fx.NewAnchorStore("device-b");

        fx.Create().Dispose();                       // gen 1
        File.Copy(fx.VaultPath, copy);

        using (VaultSession a = fx.Open())          // device A edits the original: gen 2
        {
            a.AddEntry(VaultFixture.Draft("edited on A"));
        }

        using (VaultSession b = fx.Open(anchors: deviceB, path: copy))   // device B edits the copy: also gen 2
        {
            b.AddEntry(VaultFixture.Draft("edited on B"));
        }

        File.Copy(copy, fx.VaultPath, overwrite: true);
        using VaultSession swapped = fx.Open();
        Assert.Equal(IntegrityStatus.ForkDetected, swapped.Integrity.Status);
        Assert.True(swapped.Integrity.RequiresConfirmation);
    }

    [Fact]
    public void A_modified_anchor_is_reported()
    {
        using var fx = new VaultFixture();
        fx.Create().Dispose();
        string anchor = Directory.GetFiles(fx.Anchors.Directory, "*.anchor").Single();

        byte[] bytes = File.ReadAllBytes(anchor);
        bytes[24] ^= 0xFF; // generation
        File.WriteAllBytes(anchor, bytes);

        using VaultSession session = fx.Open();
        Assert.Equal(IntegrityStatus.AnchorInvalid, session.Integrity.Status);
        Assert.True(session.Integrity.RequiresConfirmation);
    }
}
