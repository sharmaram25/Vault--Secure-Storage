using System.Text;
using System.Windows;
using Vault.Core.Crypto;
using Vault.Desktop.Interop;

namespace Vault.Desktop;

/// <summary>Shows a newly generated recovery code once and asks the user to confirm they stored it.</summary>
public partial class RecoveryCodeWindow : Window
{
    public RecoveryCodeWindow(SecureBuffer formattedCode)
    {
        InitializeComponent();
        WindowHardening.Apply(this);
        CodeBox.Text = Encoding.ASCII.GetString(formattedCode.ReadOnlySpan);
        Closed += (_, _) => CodeBox.Clear();
    }

    /// <summary>Shows the code modally over <paramref name="owner"/> and disposes the buffer.</summary>
    public static void ShowOnce(Window owner, SecureBuffer? formattedCode)
    {
        if (formattedCode is null)
        {
            return;
        }

        using (formattedCode)
        {
            new RecoveryCodeWindow(formattedCode) { Owner = owner }.ShowDialog();
        }
    }

    private void ConfirmCheck_Changed(object sender, RoutedEventArgs e) => DoneButton.IsEnabled = ConfirmCheck.IsChecked == true;

    private void Copy_Click(object sender, RoutedEventArgs e) =>
        SecureClipboard.CopyText(WindowHardening.HandleOf(this), CodeBox.Text, TimeSpan.FromSeconds(60));

    private void Done_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
