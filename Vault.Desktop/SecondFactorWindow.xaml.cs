using System.Windows;
using Vault.Core.Crypto;
using Vault.Core.Session;
using Vault.Desktop.Interop;

namespace Vault.Desktop;

/// <summary>Enable, disable or rotate the recovery code of the TPM second factor. Every action needs the master password.</summary>
public partial class SecondFactorWindow : Window
{
    private readonly VaultSession _session;
    private readonly IHardwareKeyProtector? _tpm;
    private readonly string? _tpmUnavailableReason;
    private bool _busy;

    public SecondFactorWindow(VaultSession session, IHardwareKeyProtector? tpm, string? tpmUnavailableReason)
    {
        InitializeComponent();
        WindowHardening.Apply(this);
        _session = session;
        _tpm = tpm;
        _tpmUnavailableReason = tpmUnavailableReason;
        Loaded += (_, _) => PasswordBox.Focus();
        Closed += (_, _) => PasswordBox.Clear();
        RefreshState();
    }

    private void RefreshState()
    {
        bool enabled = _session.HasHardwareKey;
        StatusText.Text = enabled
            ? "Enabled: unlocking needs your master password and this PC's TPM (or the recovery code)."
            : _tpm is null
                ? "Not available: no usable TPM was found on this PC." + (_tpmUnavailableReason is null ? "" : $" ({_tpmUnavailableReason.Trim()})")
                : "Not enabled: the vault is protected by your master password only.";

        EnableButton.Visibility = !enabled && _tpm is not null ? Visibility.Visible : Visibility.Collapsed;
        RegenerateButton.Visibility = DisableButton.Visibility = enabled ? Visibility.Visible : Visibility.Collapsed;
        PasswordBox.IsEnabled = enabled || _tpm is not null;
    }

    private void Enable_Click(object sender, RoutedEventArgs e) =>
        Run("Creating a key in the TPM and re-encrypting the vault…", expectsCode: true, password => (true, _session.EnableHardwareKey(password.ReadOnlySpan, _tpm!)));

    private void Regenerate_Click(object sender, RoutedEventArgs e) =>
        Run("Creating a new recovery code…", expectsCode: true, password => (true, _session.RegenerateRecoveryCode(password.ReadOnlySpan)));

    private void Disable_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "Remove the TPM second factor? The vault will be protected by your master password only, and copies of the file could then be attacked by password guessing.",
                "TPM second factor", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
        {
            return;
        }

        Run("Re-encrypting the vault…", expectsCode: false, password => (_session.DisableHardwareKey(password.ReadOnlySpan, _tpm), null));
    }

    /// <param name="action">Returns (password accepted, recovery code to show). Enable/regenerate signal a wrong password with a null code.</param>
    private async void Run(string busyMessage, bool expectsCode, Func<SecureBuffer, (bool Accepted, SecureBuffer? Code)> action)
    {
        if (_busy)
        {
            return;
        }

        if (PasswordInput.Length(PasswordBox) == 0)
        {
            ErrorText.Text = "Enter your master password.";
            return;
        }

        SecureBuffer password = PasswordInput.ReadUtf8(PasswordBox);
        PasswordBox.Clear();
        SetBusy(true, busyMessage);
        try
        {
            (bool accepted, SecureBuffer? code) = await Task.Run(() =>
            {
                using (password)
                {
                    return action(password);
                }
            });

            if (!IsVisible)
            {
                code?.Dispose();
                return;
            }

            bool wrongPassword = !accepted || (expectsCode && code is null);
            if (wrongPassword)
            {
                ErrorText.Text = "The master password is incorrect.";
                return;
            }

            ErrorText.Text = string.Empty;
            RecoveryCodeWindow.ShowOnce(this, code);
            RefreshState();
            DialogResult = true;
        }
        catch (Exception ex) when (MainWindow.IsExpected(ex) || ex is InvalidOperationException)
        {
            if (IsVisible)
            {
                ErrorText.Text = ex.Message;
            }
        }
        finally
        {
            SetBusy(false, null);
        }
    }

    private void SetBusy(bool busy, string? message)
    {
        _busy = busy;
        BusyBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        EnableButton.IsEnabled = RegenerateButton.IsEnabled = DisableButton.IsEnabled = CloseButton.IsEnabled = PasswordBox.IsEnabled = !busy;
        if (message is not null)
        {
            ErrorText.Text = string.Empty;
            StatusText.Text = message;
        }
    }
}
