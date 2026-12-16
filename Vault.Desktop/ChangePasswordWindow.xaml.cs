using System.Security.Cryptography;
using System.Windows;
using Vault.Core.Crypto;
using Vault.Core.Session;
using Vault.Desktop.Interop;

namespace Vault.Desktop;

public partial class ChangePasswordWindow : Window
{
    private readonly VaultSession _session;
    private bool _busy;

    public ChangePasswordWindow(VaultSession session)
    {
        InitializeComponent();
        WindowHardening.Apply(this);
        _session = session;

        KdfParameters current = session.Kdf;
        KdfCombo.SelectedIndex =
            current == KdfParameters.Standard ? 0 :
            current == KdfParameters.Paranoid ? 2 : 1;

        Loaded += (_, _) => CurrentBox.Focus();
        Closed += (_, _) =>
        {
            CurrentBox.Clear();
            NewBox.Clear();
            ConfirmBox.Clear();
        };
    }

    private async void Change_Click(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }

        ErrorText.Text = string.Empty;
        if (PasswordInput.Length(NewBox) < MainWindow.MinMasterPasswordChars)
        {
            ErrorText.Text = $"Use at least {MainWindow.MinMasterPasswordChars} characters for the new password.";
            return;
        }

        SecureBuffer current = PasswordInput.ReadUtf8(CurrentBox);
        SecureBuffer replacement = PasswordInput.ReadUtf8(NewBox);
        using (SecureBuffer confirm = PasswordInput.ReadUtf8(ConfirmBox))
        {
            if (!CryptographicOperations.FixedTimeEquals(replacement.ReadOnlySpan, confirm.ReadOnlySpan))
            {
                current.Dispose();
                replacement.Dispose();
                ErrorText.Text = "The new passwords do not match.";
                return;
            }
        }

        KdfParameters kdf = KdfCombo.SelectedIndex switch
        {
            0 => KdfParameters.Standard,
            2 => KdfParameters.Paranoid,
            _ => KdfParameters.Strong,
        };

        SetBusy(true);
        try
        {
            bool changed = await Task.Run(() =>
            {
                using (current)
                using (replacement)
                {
                    return _session.ChangeMasterPassword(current.ReadOnlySpan, replacement.ReadOnlySpan, kdf);
                }
            });

            if (!IsVisible)
            {
                return; // closed by auto-lock while working
            }

            if (changed)
            {
                DialogResult = true;
            }
            else
            {
                ErrorText.Text = "The current password is incorrect.";
                CurrentBox.Clear();
                CurrentBox.Focus();
            }
        }
        catch (Exception ex) when (MainWindow.IsExpected(ex))
        {
            if (IsVisible)
            {
                ErrorText.Text = ex.Message;
            }
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        BusyBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        ChangeButton.IsEnabled = CancelButton.IsEnabled = CurrentBox.IsEnabled = NewBox.IsEnabled = ConfirmBox.IsEnabled = KdfCombo.IsEnabled = !busy;
    }
}
