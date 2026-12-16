using System.Windows;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Core.Session;
using Vault.Desktop.Interop;

namespace Vault.Desktop;

public partial class SettingsWindow : Window
{
    private readonly VaultSession _session;
    private readonly TpmKeyProtector? _tpm;
    private readonly string? _tpmUnavailableReason;

    public SettingsWindow(VaultSession session, TpmKeyProtector? tpm = null, string? tpmUnavailableReason = null)
    {
        InitializeComponent();
        WindowHardening.Apply(this);
        _session = session;
        _tpm = tpm;
        _tpmUnavailableReason = tpmUnavailableReason;

        VaultSettings settings = session.Settings;
        AutoLockBox.Text = Math.Max(1, settings.AutoLockSeconds / 60).ToString();
        ClipboardBox.Text = settings.ClipboardClearSeconds.ToString();
        LockOnMinimizeCheck.IsChecked = settings.LockOnMinimize;
        InfoText.Text = $"Vault file: {session.FilePath}\nKey derivation: {session.Kdf}\n" +
                        "Encryption: AES-256-GCM inside XChaCha20-Poly1305 (independent 256-bit keys)\n" +
                        $"Second factor: {(session.HasHardwareKey ? "TPM (" + session.HardwareKeyName + ")" : "none")}\n" +
                        $"Generation: {session.Generation}\nProcess hardening: {ProcessHardening.Status}";
    }

    private void SecondFactor_Click(object sender, RoutedEventArgs e) =>
        new SecondFactorWindow(_session, _tpm, _tpmUnavailableReason) { Owner = this }.ShowDialog();

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(AutoLockBox.Text, out int minutes) || minutes is < 1 or > 1440)
        {
            ErrorText.Text = "Auto-lock must be between 1 and 1440 minutes.";
            return;
        }

        if (!int.TryParse(ClipboardBox.Text, out int seconds) ||
            seconds is < VaultSettings.MinClipboardClearSeconds or > VaultSettings.MaxClipboardClearSeconds)
        {
            ErrorText.Text = $"Clipboard clearing must be between {VaultSettings.MinClipboardClearSeconds} and {VaultSettings.MaxClipboardClearSeconds} seconds.";
            return;
        }

        try
        {
            _session.UpdateSettings(new VaultSettings(minutes * 60, seconds, LockOnMinimizeCheck.IsChecked == true));
            DialogResult = true;
        }
        catch (Exception ex) when (MainWindow.IsExpected(ex))
        {
            ErrorText.Text = ex.Message;
        }
    }
}
